//! Native WOW64 queries and the cross-process emulator work-list ABI.
//!
//! The executable is AMD64. A 32-bit CPU area or thread context requires a
//! registered WOW64 emulator; exporting a symbol does not create that state.
//! The list operations are independent of the emulator and follow the native
//! 64-bit header protocol in Wine's `winternl.h` and `ntdll/process.c`.

use core::ffi::c_void;
use core::ptr;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use nt_wow64::context::{
    CONTEXT_I386_CONTROL, CONTEXT_I386_SEGMENTS, CODE_SELECTOR, DATA_SELECTOR, TEB_SELECTOR,
};
use nt_wow64::cpu_area::CpuAreaInfo;
use nt_wow64::peb::{Wow64Info, INFO_OFFSET};
use nt_wow64::selector::{descriptor, ThreadSelectors};
use nt_wow64::teb::{CPU_AREA_SLOT, TEB32_OFFSET};
use nt_wow64::{I386Context, Plain};

const STATUS_SUCCESS: u32 = 0;
const STATUS_INVALID_PARAMETER: u32 = 0xC000_000D;
#[cfg(not(all(target_arch = "x86_64", target_os = "windows")))]
const STATUS_NOT_SUPPORTED: u32 = 0xC000_00BB;
const STATUS_UNSUCCESSFUL: u32 = 0xC000_0001;
const STATUS_INFO_LENGTH_MISMATCH: u32 = 0xC000_0004;
const THREAD_BASIC_INFORMATION: u64 = 0;
const THREAD_WOW64_CONTEXT: u64 = 29;
const IMAGE_FILE_MACHINE_AMD64: u16 = 0x8664;
const PROCESS_WOW64_INFORMATION: u64 = 26;
const FLUSH: u32 = 0x8000_0000;

#[repr(C)]
pub struct CrossProcessWorkHeader {
    // Low ULONG: first relative entry offset plus FLUSH; high ULONG: generation.
    value: AtomicU64,
}

#[repr(C)]
pub struct CrossProcessWorkEntry {
    next: AtomicU32,
    id: u32,
    address: u64,
    size: u64,
    arguments: [u32; 4],
}

const _: () = assert!(core::mem::size_of::<CrossProcessWorkHeader>() == 8);
const _: () = assert!(core::mem::size_of::<CrossProcessWorkEntry>() == 40);

fn first(value: u64) -> u32 {
    value as u32
}

fn advance(value: u64, new_first: u32) -> u64 {
    (((value >> 32) as u32).wrapping_add(1) as u64) << 32 | u64::from(new_first)
}

fn entry_offset(
    list: *mut CrossProcessWorkHeader,
    entry: *mut CrossProcessWorkEntry,
) -> Option<u32> {
    if list.is_null() || entry.is_null() {
        return None;
    }
    let displacement = (entry as usize).checked_sub(list as usize)?;
    if displacement == 0 || displacement > u32::MAX as usize >> 1 {
        return None;
    }
    Some(displacement as u32)
}

/// The kernel's list of machines for `process` (0 for the system), zero-terminated.
fn supported_machines(process: usize) -> Result<[u32; 8], u32> {
    let mut entries = [0u32; 8];
    // SAFETY: the trap reads one handle and writes at most the given length, all local.
    let status = unsafe {
        nt_ntdll::trap_stubs::nt_query_system_information_ex(
            0xb5, // SystemSupportedProcessorArchitectures
            (&process as *const usize) as u64,
            core::mem::size_of::<usize>() as u64,
            entries.as_mut_ptr() as u64,
            core::mem::size_of_val(&entries) as u64,
            0,
        )
    } as u32;
    if status == STATUS_SUCCESS {
        Ok(entries)
    } else {
        Err(status)
    }
}

/// `RtlWow64GetCurrentMachine() -> USHORT`: the machine whose code the current thread runs, which
/// is the guest's in a WOW64 process.
#[export_name = "RtlWow64GetCurrentMachine"]
pub extern "system" fn rtl_wow64_get_current_machine() -> u16 {
    let mut machine = IMAGE_FILE_MACHINE_AMD64;
    #[cfg(target_arch = "x86_64")]
    if crate::wow64_process::is_wow64() {
        // SAFETY: the output is a local; a failure leaves it as it is.
        unsafe { rtl_wow64_get_current_cpu_area(&mut machine, ptr::null_mut(), ptr::null_mut()) };
    }
    machine
}

/// `RtlWow64GetProcessMachines(HANDLE, PUSHORT, PUSHORT) -> NTSTATUS`: the WOW64 machine of the
/// process, `IMAGE_FILE_MACHINE_UNKNOWN` for a native one, and the native machine.
///
/// # Safety
/// Output pointers, when non-null, must be writable.
#[export_name = "RtlWow64GetProcessMachines"]
pub unsafe extern "system" fn rtl_wow64_get_process_machines(
    process: *mut c_void,
    process_machine: *mut u16,
    native_machine: *mut u16,
) -> u32 {
    let entries = match supported_machines(process as usize) {
        Ok(entries) => entries,
        Err(status) => return status,
    };
    let (current, native) = nt_ntdll::rtl::wow64_machines::process_machines(&entries);
    // SAFETY: caller owns these output pointers.
    unsafe {
        if !process_machine.is_null() {
            ptr::write(process_machine, current);
        }
        if !native_machine.is_null() {
            ptr::write(native_machine, native);
        }
    }
    STATUS_SUCCESS
}

/// `RtlWow64GetSharedInfoProcess(HANDLE, BOOLEAN*, WOW64INFO*) -> NTSTATUS`: whether the process
/// is a WOW64 one, and the `WOW64INFO` behind its 32-bit PEB if it is.
///
/// # Safety
/// `is_wow64` must be writable, and so must `info` for a WOW64 process.
#[export_name = "RtlWow64GetSharedInfoProcess"]
pub unsafe extern "system" fn rtl_wow64_get_shared_info_process(
    process: *mut c_void,
    is_wow64: *mut u8,
    info: *mut Wow64Info,
) -> u32 {
    if is_wow64.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let mut peb32 = 0usize;
    // SAFETY: the trap copies one pointer-sized result into our local output.
    let mut status = unsafe {
        nt_ntdll::trap_stubs::nt_query_information_process(
            process as u64,
            PROCESS_WOW64_INFORMATION,
            &mut peb32 as *mut usize as u64,
            core::mem::size_of::<usize>() as u64,
            0,
        )
    } as u32;
    if status != STATUS_SUCCESS {
        return status;
    }
    if peb32 != 0 {
        // SAFETY: the trap checks the caller's `info` as it writes to it.
        status = unsafe {
            nt_ntdll::trap_stubs::nt_read_virtual_memory(
                process as u64,
                (peb32 + INFO_OFFSET) as u64,
                info as u64,
                core::mem::size_of::<Wow64Info>() as u64,
                0,
            )
        } as u32;
    }
    // SAFETY: the caller provided a writable one-byte BOOLEAN.
    unsafe { ptr::write(is_wow64, u8::from(peb32 != 0)) };
    status
}

/// `RtlWow64IsWowGuestMachineSupported(USHORT, BOOLEAN*) -> NTSTATUS`: whether the kernel
/// reports `machine` as a supported non-native architecture
/// (`NtQuerySystemInformationEx(SystemSupportedProcessorArchitectures)`, as Wine asks it).
///
/// # Safety
/// `supported` must be writable.
#[export_name = "RtlWow64IsWowGuestMachineSupported"]
pub unsafe extern "system" fn rtl_wow64_is_wow_guest_machine_supported(
    machine: u16,
    supported: *mut u8,
) -> u32 {
    if supported.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let entries = match supported_machines(0) {
        Ok(entries) => entries,
        Err(status) => return status,
    };
    let found = nt_ntdll::rtl::wow64_machines::guest_machine_supported(&entries, machine);
    // SAFETY: the caller provided a writable one-byte BOOLEAN.
    unsafe { ptr::write(supported, u8::from(found)) };
    0
}

/// `RtlWow64GetCpuAreaInfo(WOW64_CPURESERVED*, ULONG, WOW64_CPU_AREA_INFO*)`: where the parts of
/// the CPU area are.
///
/// # Safety
/// `cpu` is a CPU area and `info` is writable, unless null.
#[export_name = "RtlWow64GetCpuAreaInfo"]
pub unsafe extern "system" fn rtl_wow64_get_cpu_area_info(
    cpu: *mut c_void,
    _reserved: u32,
    info: *mut CpuAreaInfo,
) -> u32 {
    if cpu.is_null() || info.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: `WOW64_CPURESERVED` is { USHORT Flags; USHORT Machine; }.
    let machine = unsafe { ptr::read(cpu.cast::<u16>().add(1)) };
    match CpuAreaInfo::locate(cpu as u64, machine) {
        Some(located) => {
            // SAFETY: the caller owns the output.
            unsafe { ptr::write(info, located) };
            STATUS_SUCCESS
        }
        None => STATUS_INVALID_PARAMETER,
    }
}

/// `RtlWow64GetCurrentCpuArea(USHORT*, void**, void**)`: the machine, CONTEXT and CONTEXT_EX of
/// the current thread's guest.
///
/// # Safety
/// Output pointers, when non-null, must be writable.
#[export_name = "RtlWow64GetCurrentCpuArea"]
pub unsafe extern "system" fn rtl_wow64_get_current_cpu_area(
    machine: *mut u16,
    context: *mut *mut c_void,
    context_ex: *mut *mut c_void,
) -> u32 {
    #[cfg(target_arch = "x86_64")]
    // SAFETY: GS holds the current TEB; a non-null slot is the thread's CPU area.
    unsafe {
        let area: *mut c_void;
        core::arch::asm!(
            "mov {}, gs:[{}]",
            out(reg) area,
            const CPU_AREA_SLOT,
            options(nostack, preserves_flags, readonly)
        );
        let mut info = CpuAreaInfo::default();
        let status = rtl_wow64_get_cpu_area_info(area, 0, &mut info);
        if status == STATUS_SUCCESS {
            if !machine.is_null() {
                ptr::write(machine, info.machine);
            }
            if !context.is_null() {
                ptr::write(context, info.context as *mut c_void);
            }
            if !context_ex.is_null() {
                ptr::write(context_ex, ptr::read(info.context_ex as *const *mut c_void));
            }
        }
        status
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        let _ = (machine, context, context_ex, CPU_AREA_SLOT);
        STATUS_INVALID_PARAMETER
    }
}

/// `RtlWow64GetThreadContext(HANDLE, WOW64_CONTEXT*)`.
///
/// # Safety
/// The kernel checks both arguments.
#[export_name = "RtlWow64GetThreadContext"]
pub unsafe extern "system" fn rtl_wow64_get_thread_context(
    thread: *mut c_void,
    context: *mut I386Context,
) -> u32 {
    // SAFETY: the kernel validates the handle and the buffer.
    unsafe {
        nt_ntdll::trap_stubs::nt_query_information_thread(
            thread as u64,
            THREAD_WOW64_CONTEXT,
            context as u64,
            core::mem::size_of::<I386Context>() as u64,
            0,
        ) as u32
    }
}

/// `RtlWow64SetThreadContext(HANDLE, const WOW64_CONTEXT*)`.
///
/// # Safety
/// The kernel checks both arguments.
#[export_name = "RtlWow64SetThreadContext"]
pub unsafe extern "system" fn rtl_wow64_set_thread_context(
    thread: *mut c_void,
    context: *const I386Context,
) -> u32 {
    // SAFETY: the kernel validates the handle and the buffer.
    unsafe {
        nt_ntdll::trap_stubs::nt_set_information_thread(
            thread as u64,
            THREAD_WOW64_CONTEXT,
            context as u64,
            core::mem::size_of::<I386Context>() as u64,
        ) as u32
    }
}

/// `THREAD_DESCRIPTOR_INFORMATION`.
#[repr(C)]
pub struct ThreadDescriptorInformation {
    selector: u32,
    /// `LDT_ENTRY`.
    entry: [u32; 2],
}

const _: () = assert!(core::mem::size_of::<ThreadDescriptorInformation>() == 12);

/// `RtlWow64GetThreadSelectorEntry(HANDLE, THREAD_DESCRIPTOR_INFORMATION*, ULONG, ULONG*)`.
///
/// # Safety
/// `info` must be writable, and so must `return_length` when non-null.
#[export_name = "RtlWow64GetThreadSelectorEntry"]
pub unsafe extern "system" fn rtl_wow64_get_thread_selector_entry(
    thread: *mut c_void,
    info: *mut ThreadDescriptorInformation,
    size: u32,
    return_length: *mut u32,
) -> u32 {
    if size as usize != core::mem::size_of::<ThreadDescriptorInformation>() {
        return STATUS_INFO_LENGTH_MISMATCH;
    }
    if info.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let mut context = I386Context::zeroed();
    context.context_flags = CONTEXT_I386_CONTROL | CONTEXT_I386_SEGMENTS;
    // THREAD_BASIC_INFORMATION: TebBaseAddress is the second word.
    let mut basic = [0u64; 6];
    // SAFETY: the kernel writes to local buffers of the given sizes.
    let (registers, teb) = unsafe {
        (
            rtl_wow64_get_thread_context(thread, &mut context),
            nt_ntdll::trap_stubs::nt_query_information_thread(
                thread as u64,
                THREAD_BASIC_INFORMATION,
                basic.as_mut_ptr() as u64,
                core::mem::size_of_val(&basic) as u64,
                0,
            ) as u32,
        )
    };
    let selectors = if registers == STATUS_SUCCESS {
        ThreadSelectors { code: context.seg_cs, data: context.seg_ss, teb: context.seg_fs }
    } else {
        ThreadSelectors { code: CODE_SELECTOR, data: DATA_SELECTOR, teb: TEB_SELECTOR }
    };
    let teb32 = if teb == STATUS_SUCCESS { basic[1] as u32 + TEB32_OFFSET } else { 0 };
    // SAFETY: the caller owns the structure and the length.
    unsafe {
        let Some(entry) = descriptor((*info).selector, selectors, teb32) else {
            return STATUS_UNSUCCESSFUL;
        };
        (*info).entry = [entry as u32, (entry >> 32) as u32];
        if !return_length.is_null() {
            ptr::write(return_length, 8);
        }
    }
    STATUS_SUCCESS
}

/// `RtlWow64SuspendThread(HANDLE, PULONG) -> NTSTATUS`.
/// Suspend is a native thread operation even for a guest thread handle.
///
/// # Safety
/// `previous_count`, when non-null, must be writable.
#[export_name = "RtlWow64SuspendThread"]
pub unsafe extern "system" fn rtl_wow64_suspend_thread(
    thread: *mut c_void,
    previous_count: *mut u32,
) -> u32 {
    #[cfg(all(target_arch = "x86_64", target_os = "windows"))]
    {
        // SAFETY: kernel validates the handle and optional count pointer.
        unsafe {
            nt_ntdll::trap_stubs::nt_suspend_thread(thread as u64, previous_count as u64) as u32
        }
    }
    #[cfg(not(all(target_arch = "x86_64", target_os = "windows")))]
    {
        let _ = (thread, previous_count);
        STATUS_NOT_SUPPORTED
    }
}

/// `RtlWow64PopCrossProcessWorkFromFreeList(CROSS_PROCESS_WORK_HDR*)`.
///
/// # Safety
/// `list` and each linked entry must remain mapped during the operation.
#[export_name = "RtlWow64PopCrossProcessWorkFromFreeList"]
pub unsafe extern "system" fn rtl_wow64_pop_cross_process_work_from_free_list(
    list: *mut CrossProcessWorkHeader,
) -> *mut CrossProcessWorkEntry {
    let Some(header) = (unsafe { list.as_ref() }) else {
        return ptr::null_mut();
    };
    loop {
        let old = header.value.load(Ordering::Acquire);
        let offset = first(old);
        if offset == 0 {
            return ptr::null_mut();
        }
        // SAFETY: caller maintains the relative-offset list and keeps entries mapped.
        let entry = unsafe {
            list.cast::<u8>()
                .add(offset as usize)
                .cast::<CrossProcessWorkEntry>()
        };
        let next = unsafe { (*entry).next.load(Ordering::Acquire) };
        if header
            .value
            .compare_exchange(old, advance(old, next), Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            unsafe { (*entry).next.store(0, Ordering::Release) };
            return entry;
        }
    }
}

/// `RtlWow64PushCrossProcessWorkOntoFreeList(CROSS_PROCESS_WORK_HDR*, ENTRY*)`.
///
/// # Safety
/// Caller owns an unlinked entry in the list's shared allocation.
#[export_name = "RtlWow64PushCrossProcessWorkOntoFreeList"]
pub unsafe extern "system" fn rtl_wow64_push_cross_process_work_onto_free_list(
    list: *mut CrossProcessWorkHeader,
    entry: *mut CrossProcessWorkEntry,
) -> u8 {
    let Some(offset) = entry_offset(list, entry) else {
        return 0;
    };
    let header = unsafe { &*list };
    loop {
        let old = header.value.load(Ordering::Acquire);
        unsafe { (*entry).next.store(first(old), Ordering::Release) };
        if header
            .value
            .compare_exchange(
                old,
                advance(old, offset),
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_ok()
        {
            return 1;
        }
    }
}

/// `RtlWow64PushCrossProcessWorkOntoWorkList(CROSS_PROCESS_WORK_HDR*, ENTRY*, void**)`.
///
/// # Safety
/// Caller owns an unlinked entry; `unknown` must be writable.
#[export_name = "RtlWow64PushCrossProcessWorkOntoWorkList"]
pub unsafe extern "system" fn rtl_wow64_push_cross_process_work_onto_work_list(
    list: *mut CrossProcessWorkHeader,
    entry: *mut CrossProcessWorkEntry,
    unknown: *mut *mut c_void,
) -> u8 {
    let Some(offset) = entry_offset(list, entry) else {
        return 0;
    };
    if unknown.is_null() {
        return 0;
    }
    unsafe { ptr::write(unknown, ptr::null_mut()) };
    let header = unsafe { &*list };
    loop {
        let old = header.value.load(Ordering::Acquire);
        unsafe { (*entry).next.store(first(old) & !FLUSH, Ordering::Release) };
        let new_first = offset | (first(old) & FLUSH);
        if header
            .value
            .compare_exchange(
                old,
                advance(old, new_first),
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_ok()
        {
            return 1;
        }
    }
}

/// `RtlWow64RequestCrossProcessHeavyFlush(CROSS_PROCESS_WORK_HDR*)`.
///
/// # Safety
/// `list` must remain mapped and aligned.
#[export_name = "RtlWow64RequestCrossProcessHeavyFlush"]
pub unsafe extern "system" fn rtl_wow64_request_cross_process_heavy_flush(
    list: *mut CrossProcessWorkHeader,
) -> u8 {
    let Some(header) = (unsafe { list.as_ref() }) else {
        return 0;
    };
    loop {
        let old = header.value.load(Ordering::Acquire);
        if header
            .value
            .compare_exchange(
                old,
                advance(old, first(old) | FLUSH),
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_ok()
        {
            return 1;
        }
    }
}

/// `RtlWow64PopAllCrossProcessWorkFromWorkList(CROSS_PROCESS_WORK_HDR*, BOOLEAN*)`.
///
/// # Safety
/// `list` and linked entries must stay mapped; `flush` must be writable.
#[export_name = "RtlWow64PopAllCrossProcessWorkFromWorkList"]
pub unsafe extern "system" fn rtl_wow64_pop_all_cross_process_work_from_work_list(
    list: *mut CrossProcessWorkHeader,
    flush: *mut u8,
) -> *mut CrossProcessWorkEntry {
    let Some(header) = (unsafe { list.as_ref() }) else {
        return ptr::null_mut();
    };
    if flush.is_null() {
        return ptr::null_mut();
    }
    let old = loop {
        let old = header.value.load(Ordering::Acquire);
        if first(old) == 0 {
            break old;
        }
        if header
            .value
            .compare_exchange(old, advance(old, 0), Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            break old;
        }
    };
    unsafe { ptr::write(flush, u8::from(first(old) & FLUSH != 0)) };
    let mut offset = first(old) & !FLUSH;
    let mut previous = 0;
    while offset != 0 {
        let entry = unsafe {
            list.cast::<u8>()
                .add(offset as usize)
                .cast::<CrossProcessWorkEntry>()
        };
        let next = unsafe { (*entry).next.load(Ordering::Acquire) };
        unsafe { (*entry).next.store(previous, Ordering::Release) };
        if next == 0 {
            return entry;
        }
        previous = offset;
        offset = next;
    }
    ptr::null_mut()
}

#[used]
pub static WOW64_EXPORT_ANCHOR_FN: unsafe extern "C" fn() = wow64_export_anchor;

/// Linker retention anchor; never called.
///
/// # Safety
/// Only stored in a `#[used]` static.
pub unsafe extern "C" fn wow64_export_anchor() {
    core::hint::black_box(rtl_wow64_get_current_machine as *const () as usize);
    core::hint::black_box(rtl_wow64_get_process_machines as *const () as usize);
    core::hint::black_box(rtl_wow64_get_shared_info_process as *const () as usize);
    core::hint::black_box(rtl_wow64_is_wow_guest_machine_supported as *const () as usize);
    core::hint::black_box(rtl_wow64_get_cpu_area_info as *const () as usize);
    core::hint::black_box(rtl_wow64_get_current_cpu_area as *const () as usize);
    core::hint::black_box(rtl_wow64_get_thread_context as *const () as usize);
    core::hint::black_box(rtl_wow64_set_thread_context as *const () as usize);
    core::hint::black_box(rtl_wow64_get_thread_selector_entry as *const () as usize);
    core::hint::black_box(rtl_wow64_suspend_thread as *const () as usize);
    core::hint::black_box(rtl_wow64_pop_cross_process_work_from_free_list as *const () as usize);
    core::hint::black_box(rtl_wow64_push_cross_process_work_onto_free_list as *const () as usize);
    core::hint::black_box(rtl_wow64_push_cross_process_work_onto_work_list as *const () as usize);
    core::hint::black_box(rtl_wow64_request_cross_process_heavy_flush as *const () as usize);
    core::hint::black_box(
        rtl_wow64_pop_all_cross_process_work_from_work_list as *const () as usize,
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[repr(C)]
    struct List {
        header: CrossProcessWorkHeader,
        entries: [CrossProcessWorkEntry; 2],
    }

    #[test]
    fn cross_process_lists_preserve_generation_order_and_flush() {
        let blank = || CrossProcessWorkEntry {
            next: AtomicU32::new(0),
            id: 0,
            address: 0,
            size: 0,
            arguments: [0; 4],
        };
        let mut list = List {
            header: CrossProcessWorkHeader {
                value: AtomicU64::new(0),
            },
            entries: [blank(), blank()],
        };
        let head = &mut list.header;
        let one = list.entries.as_mut_ptr();
        // SAFETY: `entries` has exactly two elements.
        let two = unsafe { one.add(1) };
        let mut unused = 1usize as *mut c_void;
        let mut flush = 0u8;
        unsafe {
            assert_eq!(
                rtl_wow64_push_cross_process_work_onto_work_list(head, one, &mut unused),
                1
            );
            assert!(unused.is_null());
            assert_eq!(rtl_wow64_request_cross_process_heavy_flush(head), 1);
            assert_eq!(
                rtl_wow64_push_cross_process_work_onto_work_list(head, two, &mut unused),
                1
            );
            let first = rtl_wow64_pop_all_cross_process_work_from_work_list(head, &mut flush);
            assert_eq!(first, one);
            assert_eq!(
                (*first).next.load(Ordering::Acquire) as usize,
                (two as usize) - (head as *mut _ as usize)
            );
            assert_eq!(flush, 1);
            assert!(
                rtl_wow64_pop_all_cross_process_work_from_work_list(head, &mut flush).is_null()
            );
            assert_eq!(flush, 0);
            assert_eq!(
                rtl_wow64_push_cross_process_work_onto_free_list(head, one),
                1
            );
            assert_eq!(
                rtl_wow64_push_cross_process_work_onto_free_list(head, two),
                1
            );
            assert_eq!(rtl_wow64_pop_cross_process_work_from_free_list(head), two);
            assert_eq!(rtl_wow64_pop_cross_process_work_from_free_list(head), one);
            assert!(rtl_wow64_pop_cross_process_work_from_free_list(head).is_null());
        }
        assert_eq!(list.header.value.load(Ordering::Relaxed) >> 32, 8);
    }
}
