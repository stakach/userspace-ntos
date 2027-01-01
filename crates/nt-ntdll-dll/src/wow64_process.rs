//! The start of a WOW64 process. Its image is 32-bit, so this loader does not touch the image's
//! imports. It maps the 32-bit `ntdll.dll`, whose loader does that, and loads `wow64.dll`, which
//! switches the thread to it and serves its system calls.

use core::ffi::{c_char, c_void, CStr};
use core::ptr;
use core::sync::atomic::{AtomicPtr, Ordering};

use nt_ntdll_layout::UnicodeString;
use nt_pe_loader::{Headers, IMAGE_FILE_MACHINE_I386};
use nt_wow64::teb::CPU_AREA_SLOT;
use nt_wow64::CpuArea;

use crate::exports::{isolation_system_root, ldr_load_dll};
use crate::find_exported_routine::rtl_find_exported_routine_by_name;
use crate::loader_init_block::{self, GuestEntries};
use crate::on_target;

extern crate alloc;
use alloc::vec::Vec;

const STATUS_INVALID_IMAGE_FORMAT: u32 = 0xC000_007B;
const STATUS_ENTRYPOINT_NOT_FOUND: u32 = 0xC000_0139;
const NTDLL_NAME: &str = "\\SystemRoot\\SysWOW64\\ntdll.dll";
/// `TEB.WowTebOffset`.
const WOW_TEB_OFFSET: usize = 0x180C;
/// The 32-bit `ntdll` is below 2 GB, also in a program that can use more.
const ADDRESS_MASK: u64 = 0x7FFF_FFFF;

/// `wow64!Wow64LdrpInitialize`, once `wow64.dll` is loaded.
static ENTER_GUEST: AtomicPtr<c_void> = AtomicPtr::new(ptr::null_mut());

/// `wow64!Wow64PrepareForException`, which every exception of the process passes first.
pub static PREPARE_FOR_EXCEPTION: AtomicPtr<c_void> = AtomicPtr::new(ptr::null_mut());

/// Whether the current thread belongs to a WOW64 process.
pub fn is_wow64() -> bool {
    let offset: i32;
    // SAFETY: GS holds the current TEB.
    unsafe {
        core::arch::asm!(
            "mov {:e}, gs:[{}]",
            out(reg) offset,
            const WOW_TEB_OFFSET,
            options(nostack, preserves_flags, readonly)
        );
    }
    offset != 0
}

/// Load what runs the 32-bit program. The 64-bit part of the process is initialized.
///
/// # Safety
/// Called once, by the first thread of a WOW64 process, without the loader lock.
pub unsafe fn initialize() -> Result<(), u32> {
    // SAFETY: the loader's heap and lock exist; the image is checked before its exports are read.
    unsafe {
        let ntdll = map_guest_ntdll()?;
        let export = |name| guest_export(ntdll, name);
        let entries = GuestEntries {
            initialize_thunk: export(c"LdrInitializeThunk")?,
            exception_dispatcher: export(c"KiUserExceptionDispatcher")?,
            apc_dispatcher: export(c"KiUserApcDispatcher")?,
            callback_dispatcher: export(c"KiUserCallbackDispatcher")?,
            thread_start: export(c"RtlUserThreadStart")?,
            init_block: export(c"LdrSystemDllInitBlock")?,
            // Not in every version.
            query_debug_information: export(c"RtlpQueryProcessDebugInformationRemote").unwrap_or(0),
            freeze_time_bias: export(c"RtlpFreezeTimeBias").unwrap_or(0),
        };
        loader_init_block::install_guest(ntdll, entries);

        let wow64 = load_wow64_dll()?;
        let enter = exported(wow64, c"Wow64LdrpInitialize");
        let prepare = exported(wow64, c"Wow64PrepareForException");
        if enter.is_null() || prepare.is_null() {
            return Err(STATUS_ENTRYPOINT_NOT_FOUND);
        }
        // The breakpoint can come back to this process as an exception. `wow64.dll` can take part
        // in one only after `Wow64LdrpInitialize`.
        crate::debugger_stop::stop_for_debugger();
        PREPARE_FOR_EXCEPTION.store(prepare, Ordering::Release);
        ENTER_GUEST.store(enter, Ordering::Release);
    }
    Ok(())
}

/// Start the thread's 32-bit code. Returns only in a process that is not a WOW64 one.
///
/// # Safety
/// `context` is the start context of the current thread, which holds no lock.
pub unsafe fn enter(context: *mut c_void) {
    let enter = ENTER_GUEST.load(Ordering::Acquire);
    if !enter.is_null() {
        // SAFETY: the kernel put the address of the thread's CPU area, or 0, in its TEB.
        if let Some(area) = unsafe { cpu_area().as_mut() } {
            area.enter_at(loader_init_block::guest_thread_start());
        }
        // SAFETY: `wow64.dll` stays loaded; the export has this signature.
        let enter: unsafe extern "system" fn(*mut c_void) = unsafe { core::mem::transmute(enter) };
        unsafe { enter(context) };
    }
}

fn cpu_area() -> *mut CpuArea {
    let area: *mut CpuArea;
    // SAFETY: GS holds the current TEB.
    unsafe {
        core::arch::asm!(
            "mov {}, gs:[{}]",
            out(reg) area,
            const CPU_AREA_SLOT,
            options(nostack, preserves_flags, readonly)
        );
    }
    area
}

unsafe fn map_guest_ntdll() -> Result<u64, u32> {
    let name: Vec<u16> = NTDLL_NAME.encode_utf16().collect();
    // SAFETY: the current process maps the image into itself.
    let base = unsafe { on_target::map_image(&name, b"syswow64\\ntdll", ADDRESS_MASK) }?;
    // SAFETY: a mapped image has at least its header page.
    let page = unsafe { core::slice::from_raw_parts(base as *const u8, 0x1000) };
    let headers = Headers::parse(page).map_err(|_| STATUS_INVALID_IMAGE_FORMAT)?;
    if headers.machine != IMAGE_FILE_MACHINE_I386
        || base + u64::from(headers.size_of_image) > ADDRESS_MASK + 1
    {
        return Err(STATUS_INVALID_IMAGE_FORMAT);
    }
    Ok(base)
}

unsafe fn load_wow64_dll() -> Result<u64, u32> {
    // SAFETY: KUSER_SHARED_DATA is mapped in every process.
    let mut directory = unsafe { isolation_system_root() };
    directory.extend("\\system32".encode_utf16());
    let mut path = directory.clone();
    path.extend("\\wow64.dll".encode_utf16());
    // Its imports are native images too: do not look for them where the program is.
    directory.push(0);
    let mut name = UnicodeString::default();
    name.length = (path.len() * 2) as u16;
    name.maximum_length = name.length;
    name.buffer = path.as_ptr() as u64;
    let mut base = ptr::null_mut();
    // SAFETY: the strings live across the call.
    let status =
        unsafe { ldr_load_dll(directory.as_mut_ptr(), ptr::null_mut(), &name, &mut base) };
    if status == 0 {
        Ok(base as u64)
    } else {
        Err(status)
    }
}

unsafe fn guest_export(module: u64, name: &CStr) -> Result<u32, u32> {
    // SAFETY: the module is a mapped image.
    let address = unsafe { exported(module, name) } as usize;
    match u32::try_from(address) {
        Ok(address) if address != 0 => Ok(address),
        _ => Err(STATUS_ENTRYPOINT_NOT_FOUND),
    }
}

unsafe fn exported(module: u64, name: &CStr) -> *mut c_void {
    // SAFETY: the caller passes a mapped image.
    unsafe { rtl_find_exported_routine_by_name(module as *mut c_void, name.as_ptr() as *const c_char) }
}
