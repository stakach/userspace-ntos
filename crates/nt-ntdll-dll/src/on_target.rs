//! # Step 4.B — the on-target, IN-PROCESS loader drive.
//!
//! Our `LdrpInitialize` runs IN smss's own VSpace (Step 4.A proved it: a trap issued from here
//! reached the kernel). So — exactly like the real ntdll — this module does the loader's live work
//! **in-process**:
//!
//! 1. **A real process heap** ([`HeapBacking`] over a region obtained via our own
//!    `NtAllocateVirtualMemory` `Nt*` stub → traps → serviced by the executive), so the loader
//!    engine's `alloc` (module Vecs etc.) works, as real ntdll creates the process heap early.
//! 2. **Import snap in-process**: read OUR own export directory (we are mapped at `ntdll_base`) and
//!    smss's import directory (smss's image is mapped at its `ImageBaseAddress`), resolve each of
//!    smss's ntdll imports name→our-export-address, and **write the address directly into smss's IAT
//!    slot** (`*(slot) = addr`) — a raw in-process pointer write, no syscall. This fixes the 4.A
//!    IAT-RVA mismatch (smss's IAT was pre-snapped by the executive against REAL-ntdll RVAs).
//!
//! The reads/writes go through mapped-image **RVA** walks (`base + rva`), NOT `nt-pe-loader::PeFile`
//! (which parses a FLAT FILE, where section file-offsets differ from RVAs). In-process the image is
//! already mapped, so RVA == memory offset from the base — a small dedicated walker is the honest
//! tool here.
//!
//! Everything is `unsafe` raw-pointer work over a live address space; the discipline is: only touch
//! pages the executive has mapped (image headers/sections + the heap region we just allocated), and
//! never fabricate a result.

extern crate alloc;

#[cfg(target_arch = "x86_64")]
#[path = "dll_relocation.rs"]
mod dll_relocation;

#[cfg(target_arch = "x86_64")]
#[path = "csr_connect.rs"]
mod csr_connect;
#[cfg(target_arch = "x86_64")]
#[path = "on_target_runtime_loader_trace.rs"]
mod runtime_loader_trace;

#[cfg(target_arch = "x86_64")]
pub(crate) fn loader_phase_qpc_100ns() -> Option<u64> {
    runtime_loader_trace::counter()
}
#[cfg(target_arch = "x86_64")]
#[path = "on_target_name_redirection.rs"]
mod name_redirection;
#[cfg(target_arch = "x86_64")]
pub use csr_connect::csr_client_connect_to_server;

use core::{
    ffi::c_void,
    marker::PhantomData,
    sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering},
};

use crate::process_lock::{ProcessLock, ProcessLockGuard};
use nt_ntdll::heap::{Backing, Heap};
#[cfg(target_arch = "x86_64")]
use nt_ntdll::loader::snap_timing::{DependencyPhase, SnapPhase, SnapTiming};
use nt_ntdll_layout::{Teb, UnicodeString};

// ---------------------------------------------------------------------------------------------
// In-process Nt* syscall callers (the trap backend — `mov r10,rcx; mov eax,ssn; syscall`).
// We call our OWN exported trap stub semantics inline. The executive services these via the fault
// EP exactly as it does smss's own ntdll calls.
// ---------------------------------------------------------------------------------------------

/// `NtAllocateVirtualMemory` SSN (shared `nt-syscall-abi` table).
const SSN_NT_ALLOCATE_VIRTUAL_MEMORY: u32 = 18;
/// `NtFreeVirtualMemory` SSN.
const SSN_NT_FREE_VIRTUAL_MEMORY: u32 = 87;
/// `NtProtectVirtualMemory` SSN.
const SSN_NT_PROTECT_VIRTUAL_MEMORY: u32 = 143;
/// `NtUnmapViewOfSection` SSN.
#[cfg(target_arch = "x86_64")]
const SSN_NT_UNMAP_VIEW_OF_SECTION: u32 = 277;

/// `STATUS_NO_MEMORY`.
const STATUS_NO_MEMORY: u64 = 0xC000_0017;

/// `MEM_COMMIT`.
const MEM_COMMIT: u32 = 0x0000_1000;
/// `MEM_RESERVE`.
const MEM_RESERVE: u32 = 0x0000_2000;
/// `MEM_COMMIT | MEM_RESERVE`.
const MEM_COMMIT_RESERVE: u32 = 0x0000_3000;
/// `MEM_RELEASE`.
const MEM_RELEASE: u32 = 0x0000_8000;
/// `PAGE_READWRITE`.
const PAGE_READWRITE: u32 = 0x04;
/// `PAGE_GUARD`.
const PAGE_GUARD: u32 = 0x100;
/// `NtCurrentProcess()` pseudo-handle.
const NT_CURRENT_PROCESS: u64 = u64::MAX; // (HANDLE)-1

/// Connected CSR client state, populated by `CsrClientConnectToServer` and consumed by
/// `CsrClientCallServer`. ReactOS keeps these as ntdll globals (`CsrApiPort`,
/// `CsrPortMemoryDelta`, `CsrProcessId`).
#[cfg(target_arch = "x86_64")]
static mut CSR_API_PORT: u64 = 0;
#[cfg(target_arch = "x86_64")]
static mut CSR_PORT_HEAP: u64 = 0;
#[cfg(target_arch = "x86_64")]
static mut CSR_PORT_MEMORY_DELTA: isize = 0;
#[cfg(target_arch = "x86_64")]
static mut CSR_PROCESS_ID: u64 = 0;
#[cfg(target_arch = "x86_64")]
static CSR_INSIDE_PROCESS: AtomicBool = AtomicBool::new(false);
#[cfg(target_arch = "x86_64")]
static CSR_NATIVE_STATIC_DATA_PUBLISHED: AtomicBool = AtomicBool::new(false);
#[cfg(target_arch = "x86_64")]
static CSR_CONNECTED: AtomicBool = AtomicBool::new(false);
#[cfg(target_arch = "x86_64")]
static THREAD_ATTACH_TRACE_COUNT: AtomicU32 = AtomicU32::new(0);

/// Process-local cached IFEO roots. A loaded ntdll image has private writable data in each process,
/// matching ReactOS's `ImageExecOptionsKey` / `Wow64ExecOptionsKey` globals.
static IMAGE_EXEC_OPTIONS_KEY: AtomicU64 = AtomicU64::new(0);

/// Return the connected CSR process id (`CsrGetProcessId`).
#[cfg(target_arch = "x86_64")]
pub unsafe fn csr_process_id() -> u64 {
    // SAFETY: single-writer during CSR connect; later reads are plain scalar loads.
    unsafe { core::ptr::read_volatile(core::ptr::addr_of!(CSR_PROCESS_ID)) }
}

/// Return the connected CSR API port handle.
#[cfg(target_arch = "x86_64")]
pub unsafe fn csr_api_port() -> u64 {
    unsafe { core::ptr::read_volatile(core::ptr::addr_of!(CSR_API_PORT)) }
}

/// Return the private heap formatted inside the accepted shared CSR port view.
#[cfg(target_arch = "x86_64")]
pub unsafe fn csr_port_heap() -> u64 {
    unsafe { core::ptr::read_volatile(core::ptr::addr_of!(CSR_PORT_HEAP)) }
}

/// Return the client/server CSR port-memory delta.
#[cfg(target_arch = "x86_64")]
pub unsafe fn csr_port_memory_delta() -> isize {
    // SAFETY: single-writer during CSR connect; later reads are plain scalar loads.
    unsafe { core::ptr::read_volatile(core::ptr::addr_of!(CSR_PORT_MEMORY_DELTA)) }
}

#[cfg(target_arch = "x86_64")]
unsafe fn current_peb() -> u64 {
    let peb: u64;
    // SAFETY: x64 hosted processes carry the PEB pointer in TEB.Gs:[0x60].
    unsafe {
        core::arch::asm!("mov {}, gs:[0x60]", out(reg) peb, options(nostack, preserves_flags));
    }
    peb
}

#[cfg(target_arch = "x86_64")]
unsafe fn current_image_subsystem() -> Option<u16> {
    // SAFETY: the caller is the in-process loader/ntdll path; the PEB and image headers are mapped.
    unsafe {
        let peb = current_peb();
        if peb == 0 {
            return None;
        }
        let image = core::ptr::read_unaligned((peb + 0x10) as *const u64);
        if image < 0x1_0000 || core::ptr::read_unaligned(image as *const u16) != 0x5A4D {
            return None;
        }
        let e_lfanew = core::ptr::read_unaligned((image + 0x3C) as *const u32) as u64;
        let nt = image + e_lfanew;
        if core::ptr::read_unaligned(nt as *const u32) != 0x0000_4550 {
            return None;
        }
        let opt = nt + 24;
        let magic = core::ptr::read_unaligned(opt as *const u16);
        let subsystem_offset = match magic {
            0x20B | 0x10B => 0x44,
            _ => return None,
        };
        Some(core::ptr::read_unaligned(
            (opt + subsystem_offset) as *const u16,
        ))
    }
}

#[cfg(target_arch = "x86_64")]
unsafe fn write_utf16_z(mut dst: u64, value: &str) {
    // SAFETY: caller supplies a committed UTF-16 buffer large enough for these fixed literals.
    unsafe {
        for unit in value.encode_utf16() {
            core::ptr::write_unaligned(dst as *mut u16, unit);
            dst += 2;
        }
        core::ptr::write_unaligned(dst as *mut u16, 0);
    }
}

#[cfg(target_arch = "x86_64")]
unsafe fn write_unicode_string(slot: u64, length_bytes: u16, max_bytes: u16, buffer: u64) {
    // SAFETY: `slot` names a writable x64 UNICODE_STRING.
    unsafe {
        core::ptr::write_unaligned(slot as *mut u16, length_bytes);
        core::ptr::write_unaligned((slot + 0x02) as *mut u16, max_bytes);
        core::ptr::write_unaligned((slot + 0x08) as *mut u64, buffer);
    }
}

#[cfg(target_arch = "x86_64")]
unsafe fn write_basic_system_information(dst: u64) {
    // Byte layout matches nt_syscall::system_information::SystemBasicInformation::encode().
    // SAFETY: `dst` points at writable BASE_STATIC_SERVER_DATA.SysInfo storage.
    unsafe {
        core::ptr::write_bytes(dst as *mut u8, 0, 0x40);
        core::ptr::write_unaligned((dst + 0x04) as *mut u32, 10_000);
        core::ptr::write_unaligned((dst + 0x08) as *mut u32, 0x1000);
        core::ptr::write_unaligned((dst + 0x0c) as *mut u32, 0x40000);
        core::ptr::write_unaligned((dst + 0x10) as *mut u32, 0);
        core::ptr::write_unaligned((dst + 0x14) as *mut u32, 0x3ffff);
        core::ptr::write_unaligned((dst + 0x18) as *mut u32, 0x1_0000);
        core::ptr::write_unaligned((dst + 0x20) as *mut u64, 0x1_0000);
        core::ptr::write_unaligned((dst + 0x28) as *mut u64, 0x0000_07ff_fffe_ffff);
        core::ptr::write_unaligned((dst + 0x30) as *mut u64, 1);
        core::ptr::write_unaligned((dst + 0x38) as *mut u8, 1);
    }
}

#[cfg(target_arch = "x86_64")]
unsafe fn publish_native_csr_static_data() -> u64 {
    // ReactOS' native-subsystem fast path avoids NtSecureConnectPort, but kernel32 still reads
    // PEB->ReadOnlyStaticServerData during process attach. CSRSRV later creates and publishes the
    // real CSR shared section; this early block keeps the native server process on the ReactOS path
    // without inventing a kernel ApiPort client handle.
    if CSR_NATIVE_STATIC_DATA_PUBLISHED.load(Ordering::Relaxed) {
        return 0;
    }
    // SAFETY: current hosted process has a PEB and a process heap by the time kernel32 attaches.
    unsafe {
        let peb = current_peb();
        if peb == 0 {
            return 0xC000_0001;
        }
        let existing = core::ptr::read_unaligned((peb + 0x98) as *const u64);
        if existing != 0 {
            CSR_NATIVE_STATIC_DATA_PUBLISHED.store(true, Ordering::Relaxed);
            return 0;
        }
        let static_base = nt_allocate_virtual_memory(0x4000);
        if static_base == 0 {
            return STATUS_NO_MEMORY;
        }
        core::ptr::write_bytes(static_base as *mut u8, 0, 0x4000);

        let bssd = static_base + 0x0100;
        let windows_dir = static_base + 0x3000;
        let system_dir = static_base + 0x3020;
        let named_objects = static_base + 0x3060;

        core::ptr::write_unaligned((static_base + 0x08) as *mut u64, bssd);
        write_unicode_string(bssd + 0x00, 10 * 2, 11 * 2, windows_dir);
        write_unicode_string(bssd + 0x10, 19 * 2, 20 * 2, system_dir);
        write_unicode_string(bssd + 0x20, 17 * 2, 18 * 2, named_objects);
        write_basic_system_information(bssd + 0x140);
        write_utf16_z(windows_dir, "C:\\Windows");
        write_utf16_z(system_dir, "C:\\Windows\\System32");
        write_utf16_z(named_objects, "\\BaseNamedObjects");

        let process_heap = core::ptr::read_unaligned((peb + 0x30) as *const u64);
        core::ptr::write_volatile((peb + 0x88) as *mut u64, static_base);
        core::ptr::write_volatile((peb + 0x90) as *mut u64, process_heap);
        core::ptr::write_volatile((peb + 0x98) as *mut u64, static_base);
        CSR_NATIVE_STATIC_DATA_PUBLISHED.store(true, Ordering::Relaxed);
    }
    0
}

/// Send a CSR API request and receive its reply in the same message buffer.
///
/// # Safety
/// `message` must point to a writable CSR_API_MESSAGE whose PORT_MESSAGE header starts at byte 0.
#[cfg(target_arch = "x86_64")]
pub unsafe fn csr_alpc_sync_call(message: u64) -> u32 {
    // SAFETY: single-writer during CSR connect; later reads are plain scalar loads.
    let port = unsafe { core::ptr::read_volatile(core::ptr::addr_of!(CSR_API_PORT)) };
    if port == 0 || message == 0 {
        return 0xC000_000D; // STATUS_INVALID_PARAMETER
    }
    let total_length = unsafe { core::ptr::read_unaligned((message + 2) as *const u16) };
    let Some(call) = nt_ntdll::csr::CsrAlpcSyncCall::from_total_length(total_length) else {
        return 0xC000_000D;
    };
    let mut buffer_length = call.buffer_length;
    // The generated eight-argument stub preserves the complete native syscall
    // frame and retained reply across a pending ALPC round trip.
    unsafe {
        nt_ntdll::trap_stubs::nt_alpc_send_wait_receive_port(
            port, call.flags as u64, message, 0, message,
            &mut buffer_length as *mut usize as u64, 0, 0,
        ) as u32
    }
}

/// Issue `NtAllocateVirtualMemory(NtCurrentProcess(), &base, 0, &size, MEM_COMMIT|RESERVE, RW)`.
///
/// ★ The executive reads/writes `*BaseAddress` (RDX) and `*RegionSize` (R9) through its STACK
/// mirror, so `base`/`size` MUST be stack locals (they are — this fn's frame). On success it writes
/// the chosen base + rounded size back into them and returns STATUS_SUCCESS.
///
/// Returns the committed base VA, or 0 on failure.
///
/// This delegates to the generic 6-arg helper, so it flips between the TRAP and native seL4-Call
/// transports with the rest of the surface (ntdll_plan Step 6.A).
///
/// # Safety
/// Issues a real syscall serviced by the executive; only valid on-target in a hosted process.
#[cfg(target_arch = "x86_64")]
pub(crate) unsafe fn nt_allocate_virtual_memory(size_in: usize) -> u64 {
    // SAFETY: on-target hosted-process syscall.
    match unsafe {
        nt_allocate_virtual_memory_raw(0, size_in, 0, MEM_COMMIT_RESERVE, PAGE_READWRITE)
    } {
        Ok((base, _)) => base,
        Err(_) => 0,
    }
}

/// Issue `NtAllocateVirtualMemory` with explicit base/size/type.
///
/// # Safety
/// On-target hosted-process syscall; the requested address range must be valid for the process.
#[cfg(target_arch = "x86_64")]
pub(crate) unsafe fn nt_allocate_virtual_memory_raw(
    base_in: u64,
    size_in: usize,
    zero_bits: u32,
    allocation_type: u32,
    protect: u32,
) -> Result<(u64, usize), u32> {
    unsafe {
        nt_allocate_virtual_memory_in_process_raw(
            NT_CURRENT_PROCESS,
            base_in,
            size_in,
            zero_bits,
            allocation_type,
            protect,
        )
    }
}

/// Issue `NtAllocateVirtualMemory` against an explicit process handle.
///
/// # Safety
/// On-target hosted-process syscall; the process handle and requested range must be valid.
#[cfg(target_arch = "x86_64")]
unsafe fn nt_allocate_virtual_memory_in_process_raw(
    process_handle: u64,
    base_in: u64,
    size_in: usize,
    zero_bits: u32,
    allocation_type: u32,
    protect: u32,
) -> Result<(u64, usize), u32> {
    let mut base: u64 = base_in;
    let mut region: u64 = size_in as u64;
    // arg1=ProcessHandle, arg2=&BaseAddress, arg3=ZeroBits, arg4=&RegionSize, arg5=AllocationType,
    // arg6=Protect. The executive reads/writes *BaseAddress + *RegionSize through its stack mirror.
    // SAFETY: base/region are valid stack locals for the out-writes.
    let status = unsafe {
        syscall6(
            SSN_NT_ALLOCATE_VIRTUAL_MEMORY,
            process_handle,
            core::ptr::addr_of_mut!(base) as u64,
            zero_bits as u64,
            core::ptr::addr_of_mut!(region) as u64,
            allocation_type as u64,
            protect as u64,
        )
    } as u32;
    if (status as i32) < 0 {
        Err(status)
    } else {
        Ok((base, region as usize))
    }
}

#[cfg(target_arch = "x86_64")]
unsafe fn nt_protect_virtual_memory_in_process(
    process_handle: u64,
    base_in: u64,
    size_in: usize,
    protect: u32,
) -> u32 {
    let mut base = base_in;
    let mut size = size_in as u64;
    let mut old_protect = 0u32;
    // SAFETY: base/size/old_protect are stack locals for syscall out-params.
    unsafe {
        syscall6(
            SSN_NT_PROTECT_VIRTUAL_MEMORY,
            process_handle,
            core::ptr::addr_of_mut!(base) as u64,
            core::ptr::addr_of_mut!(size) as u64,
            protect as u64,
            core::ptr::addr_of_mut!(old_protect) as u64,
            0,
        ) as u32
    }
}

/// Issue `NtFreeVirtualMemory(MEM_RELEASE)` for a current-process stack reservation.
///
/// # Safety
/// On-target hosted-process syscall; `base_in` should be a stack allocation base.
#[cfg(target_arch = "x86_64")]
pub(crate) unsafe fn nt_release_virtual_memory(base_in: u64) -> u32 {
    unsafe { nt_release_virtual_memory_in_process(NT_CURRENT_PROCESS, base_in) }
}

#[cfg(target_arch = "x86_64")]
unsafe fn nt_release_virtual_memory_in_process(process_handle: u64, base_in: u64) -> u32 {
    let mut base = base_in;
    let mut size = 0u64;
    // SAFETY: base/size are stack locals for syscall out-params.
    unsafe {
        syscall6(
            SSN_NT_FREE_VIRTUAL_MEMORY,
            process_handle,
            core::ptr::addr_of_mut!(base) as u64,
            core::ptr::addr_of_mut!(size) as u64,
            MEM_RELEASE as u64,
            0,
            0,
        ) as u32
    }
}

/// Issue `NtUnmapViewOfSection(NtCurrentProcess(), base)` for a mapped image view.
///
/// # Safety
/// On-target hosted-process syscall; `base` must be the base address of a mapped section view.
#[cfg(target_arch = "x86_64")]
unsafe fn nt_unmap_view_of_section(base: u64) -> u32 {
    unsafe { syscall4(SSN_NT_UNMAP_VIEW_OF_SECTION, NT_CURRENT_PROCESS, base, 0, 0) as u32 }
}

// ---------------------------------------------------------------------------------------------
// The process heap: a real first-fit allocator (nt_ntdll::heap) over an NtAllocateVirtualMemory
// region, installed as the #[global_allocator] so the loader engine's `alloc` works in-process.
// ---------------------------------------------------------------------------------------------

/// The process-heap reservation size (1 MiB) — ample for the loader's transient Vecs. Committed up
/// front via one `NtAllocateVirtualMemory` (real ntdll grows on demand; a fixed reserve is enough
/// for the smss-only bring-up + keeps the seam simple).
const PROCESS_HEAP_SIZE: usize = 0x10_0000;

/// A [`Backing`] over a raw `NtAllocateVirtualMemory` region (base + len).
pub struct HeapBacking {
    pub(crate) base: *mut u8,
    pub(crate) len: usize,
    /// RTL owns VM it reserved itself, but must leave caller-supplied section/view memory mapped.
    pub(crate) owned: bool,
}

// SAFETY: `base..base+len` is a committed RW region from NtAllocateVirtualMemory, valid for the
// lifetime of the process, 16-byte-aligned (page-aligned in fact).
unsafe impl Backing for HeapBacking {
    fn base(&self) -> *mut u8 {
        self.base
    }
    fn len(&self) -> usize {
        self.len
    }
}

/// Initialize the process heap in-process. Returns `Some(heap)` once the region is committed.
///
/// # Safety
/// On-target only; issues the allocation syscall.
#[cfg(target_arch = "x86_64")]
unsafe fn create_process_heap() -> Option<(Heap<HeapBacking>, u64)> {
    // SAFETY: on-target hosted-process syscall.
    let base = unsafe { nt_allocate_virtual_memory(PROCESS_HEAP_SIZE) };
    if base == 0 {
        return None;
    }
    Heap::create(HeapBacking {
        base: base as *mut u8,
        len: PROCESS_HEAP_SIZE,
        owned: true,
    })
    .map(|h| (h, base))
}

// ---------------------------------------------------------------------------------------------
// A minimal MAPPED-IMAGE PE walker (by RVA). In-process every image is already mapped, so RVA is
// the offset from the module base — unlike nt-pe-loader::PeFile (flat-file, uses section
// file-offsets). We only need: the export directory (name→rva) and the import directory (which
// names + their IAT slot RVAs).
// ---------------------------------------------------------------------------------------------

/// Read a `u16` at `base + off`.
///
/// # Safety
/// `base + off` must be a mapped, readable address.
unsafe fn rd16(base: u64, off: u64) -> u16 {
    // SAFETY: caller guarantees the address is mapped.
    unsafe { core::ptr::read_unaligned((base + off) as *const u16) }
}
/// Read a `u32` at `base + off`.
///
/// # Safety
/// `base + off` must be a mapped, readable address.
unsafe fn rd32(base: u64, off: u64) -> u32 {
    // SAFETY: caller guarantees the address is mapped.
    unsafe { core::ptr::read_unaligned((base + off) as *const u32) }
}

/// Force-fault every 4 KiB page in `[start, start+len)` into the current process's VSpace by reading
/// one byte per page (volatile so the compiler can't elide it). Used before walking a dependency's
/// export/import tables: the executive demand-fills hosted DLL pages PER PROCESS, and an untouched
/// array/name page can be observed before the real SEC_IMAGE backing is resident in this VSpace.
/// Touching first fills the page through the normal pager path.
///
/// # Safety
/// `[start, start+len)` must be a reserved/mappable range in this VSpace (a mapped PE image extent).
unsafe fn touch_range(start: u64, len: u64) {
    // SAFETY: reads are within the dependency image's mapped extent (the export data directory lies
    // inside the image); each read faults-and-fills the page if absent.
    unsafe {
        let mut p = start & !0xFFFu64;
        let end = start + len;
        while p < end {
            let _ = core::ptr::read_volatile(p as *const u8);
            p += 0x1000;
        }
    }
}

/// Force-fault an image RVA range before an in-process PE table walk.
///
/// # Safety
/// `base + rva..base + rva + len` must describe a mapped PE range.
#[cfg(target_arch = "x86_64")]
unsafe fn touch_rva_range(base: u64, rva: u32, len: u64) {
    if rva == 0 || len == 0 {
        return;
    }
    unsafe { touch_range(base + rva as u64, len) };
}

/// The `(virtual_address, size)` of data directory `idx` in a mapped PE at `base`.
///
/// # Safety
/// `base` must be a mapped PE image (DOS + NT headers readable).
unsafe fn data_directory(base: u64, idx: u64) -> (u32, u32) {
    // SAFETY: reading the mapped PE headers per the contract.
    unsafe {
        let e_lfanew = rd32(base, 0x3c) as u64;
        // NT headers: Signature(4) + FileHeader(20) = 24; OptionalHeader starts at e_lfanew+24.
        // The program of a WOW64 process and its 32-bit DLLs are PE32; all other images are PE32+.
        let opt = base + e_lfanew + 24;
        let directories = if rd16(opt, 0) == 0x10b { 96 } else { 112 };
        let dd = opt + directories + idx * 8;
        let va = core::ptr::read_unaligned(dd as *const u32);
        let sz = core::ptr::read_unaligned((dd + 4) as *const u32);
        (va, sz)
    }
}

/// The entry point RVA the loader calls as `DllMain`: `AddressOfEntryPoint` for a DLL, 0 for any
/// other image and for a DLL without one.
///
/// # Safety
/// `base` must be a mapped PE image (DOS + NT headers readable).
#[cfg(target_arch = "x86_64")]
unsafe fn entry_point_rva(base: u64) -> u32 {
    // SAFETY: reading the mapped PE headers per the contract.
    unsafe {
        let e_lfanew = rd32(base, 0x3c) as u64;
        let characteristics = (rd32(base, e_lfanew + 20) >> 16) as u16; // FileHeader.Characteristics
        nt_ntdll::loader::image_entry::dll_entry_point_rva(
            characteristics,
            image_entry_point_rva(base),
        )
    }
}

/// The image's own `AddressOfEntryPoint`, whatever kind of image it is.
///
/// # Safety
/// `base` must be a mapped PE image.
#[cfg(target_arch = "x86_64")]
unsafe fn image_entry_point_rva(base: u64) -> u32 {
    // SAFETY: reading the mapped PE headers per the contract.
    unsafe {
        let e_lfanew = rd32(base, 0x3c) as u64;
        let opt = base + e_lfanew + 24; // OptionalHeader
        rd32_at(opt + 16) // AddressOfEntryPoint
    }
}

/// Read a `u32` at an absolute address.
///
/// # Safety
/// `addr` must be a mapped, readable address.
#[cfg(target_arch = "x86_64")]
unsafe fn rd32_at(addr: u64) -> u32 {
    // SAFETY: caller guarantees the address is mapped.
    unsafe { core::ptr::read_unaligned(addr as *const u32) }
}

/// Invoke a module's `DllMain(HINSTANCE hinstDLL, DWORD fdwReason, LPVOID lpvReserved)` with the
/// Windows x64 ABI (rcx=base, rdx=reason, r8=reserved). Returns the `BOOL` in EAX. A tiny naked-free
/// asm shim; the caller selects the native reserved value for attach, rollback, or shutdown.
///
/// # Safety
/// `entry_va` must be the mapped, executable entry point of a real DLL in this VSpace.
#[cfg(target_arch = "x86_64")]
unsafe fn call_dll_main(base: u64, reason: u32, reserved: u64) -> u64 {
    let entry = unsafe { base + entry_point_rva(base) as u64 };
    unsafe { call_init_routine(entry, base, reason, reserved) }
}

#[cfg(target_arch = "x86_64")]
unsafe fn call_init_routine(entry: u64, base: u64, reason: u32, reserved: u64) -> u64 {
    type InitRoutine = unsafe extern "system" fn(*mut c_void, u32, *mut c_void) -> i32;
    let routine: InitRoutine = unsafe { core::mem::transmute(entry as usize) };
    unsafe { routine(base as *mut c_void, reason, reserved as *mut c_void) as i64 as u64 }
}

/// Invoke every PE TLS callback for `reason`. IMAGE_TLS_DIRECTORY64.AddressOfCallBacks is an
/// absolute VA at offset 0x18 and points to a NULL-terminated callback array.
#[cfg(target_arch = "x86_64")]
unsafe fn call_tls_initializers(base: u64, reason: u32) {
    let (tls_rva, tls_size) = unsafe { data_directory(base, 9) };
    if tls_rva == 0 || tls_size < 0x28 {
        return;
    }
    let callbacks =
        unsafe { core::ptr::read_unaligned((base + tls_rva as u64 + 0x18) as *const u64) };
    if callbacks == 0 {
        return;
    }
    let mut index = 0u64;
    loop {
        let callback = unsafe { core::ptr::read_unaligned((callbacks + index * 8) as *const u64) };
        if callback == 0 {
            break;
        }
        let _ = unsafe { call_init_routine(callback, base, reason, 0) };
        index += 1;
        if index >= 256 {
            break;
        }
    }
}

/// Run `DLL_PROCESS_ATTACH` for every loaded DEPENDENT DLL (not the EXE, not our own ntdll), in
/// reverse discovery order (leaf dependencies first — the DFS `snap_module` inserts a parent before
/// its children, so the LAST-inserted entries are the deepest leaves). This is the live
/// `LdrpRunInitializeRoutines` seam: kernel32's `DllMain` runs `InitCommandLines()` (→
/// `GetCommandLineA`), msvcrt's runs its CRT `_acmdln` setup, etc. Without it winlogon's CRT startup
/// dereferences a NULL command line (`strdup(GetCommandLineA())` → `strlen(NULL)`).
///
/// # Safety
/// On-target; every table entry is a mapped DLL image whose imports have been snapped. `table` is a
/// valid `*mut ModuleTable` uniquely owned by the single-threaded loader.
#[cfg(target_arch = "x86_64")]
unsafe fn run_process_attach(table: *mut ModuleTable, startup_reserved: u64) -> u32 {
    let _callout = unsafe { crate::exports::enter_loader_callout() };
    // Post-order DFS: a module's DEPENDENCIES init before it (kernel32 before advapi32 before mpr,
    // etc.). A per-base visited set dedupes diamonds + breaks cycles. The order matters: mpr's
    // DllMain calls kernel32 functions, so kernel32 must have run InitCommandLines first. Reverse
    // insertion order was WRONG (mpr-first → kernel32 uninitialized → crash).
    // SAFETY: single-threaded loader uniquely owns `table`; each base is a mapped, snapped image.
    unsafe {
        let count = (*table).count.min(MODULE_TABLE_CAP);
        let mut visited = [0u64; MODULE_TABLE_CAP];
        let mut vn = 0usize;
        let mut newly_attached = [0u64; MODULE_TABLE_CAP];
        let mut attached_count = 0usize;
        // A Win32 process initializes kernel32's dependency closure first, as NT loads it first.
        let preloaded = nt_ntdll::loader::order::win32_preloaded_module(current_image_subsystem())
            .map_or(0, |name| (*table).find(name.as_bytes()));
        let table_bases = (0..count).map(|index| unsafe { (*table).mods[index].base });
        for b in core::iter::once(preloaded).chain(table_bases) {
            if b >= 0x1_0000 {
                let status = attach_dfs(
                    table,
                    b,
                    &mut visited,
                    &mut vn,
                    &mut newly_attached,
                    &mut attached_count,
                    startup_reserved,
                    0,
                );
                if status != 0 {
                    rollback_process_attach(table, &newly_attached[..attached_count]);
                    return status;
                }
            }
        }
        0
    }
}

#[cfg(target_arch = "x86_64")]
unsafe fn run_process_attach_root(table: *mut ModuleTable, base: u64) -> u32 {
    let _callout = unsafe { crate::exports::enter_loader_callout() };
    let mut visited = [0u64; MODULE_TABLE_CAP];
    let mut visited_count = 0usize;
    let mut newly_attached = [0u64; MODULE_TABLE_CAP];
    let mut attached_count = 0usize;
    let status = unsafe {
        attach_dfs(
            table,
            base,
            &mut visited,
            &mut visited_count,
            &mut newly_attached,
            &mut attached_count,
            0,
            0,
        )
    };
    if status != 0 {
        unsafe { rollback_process_attach(table, &newly_attached[..attached_count]) };
    }
    status
}

/// Recursively `DLL_PROCESS_ATTACH` `base`'s dependencies (post-order) then `base` itself. `visited`
/// records already-attached bases (dedupe + cycle break). Skips our own ntdll (no C DllMain).
///
/// # Safety
/// On-target; `base` is a mapped, snapped PE image in this VSpace; `table` (a `*mut ModuleTable`
/// uniquely owned by the single-threaded loader) holds mapped images.
#[cfg(target_arch = "x86_64")]
unsafe fn attach_dfs(
    table: *mut ModuleTable,
    base: u64,
    visited: &mut [u64; MODULE_TABLE_CAP],
    vn: &mut usize,
    newly_attached: &mut [u64; MODULE_TABLE_CAP],
    attached_count: &mut usize,
    attach_reserved: u64,
    depth: u32,
) -> u32 {
    const DLL_PROCESS_ATTACH: u32 = 1;
    const DLL_PROCESS_DETACH: u32 = 0;
    if base < 0x1_0000 || depth as usize >= MODULE_GRAPH_DEPTH_LIMIT {
        return 0xC000_0001; // STATUS_UNSUCCESSFUL
    }
    let Some(module_index) = (unsafe { (*table).index_by_base(base) }) else {
        return 0xC000_0135; // STATUS_DLL_NOT_FOUND
    };
    if unsafe { !(*table).mods[module_index].imports_ready } {
        return 0xC000_0135; // never run module callouts over a partial or failed IAT
    }
    if unsafe { (*table).mods[module_index].attached || (*table).mods[module_index].attaching } {
        return 0;
    }
    // Already attached?
    for &v in visited.iter().take(*vn) {
        if v == base {
            return 0;
        }
    }
    // Mark visited BEFORE recursing (cycle break).
    if *vn < MODULE_TABLE_CAP {
        visited[*vn] = base;
        *vn += 1;
    }
    // SAFETY: base is a mapped PE image; the import walk reads mapped headers; `table` uniquely owned.
    unsafe {
        (*table).mods[module_index].attaching = true;
        // Walk this module's imports; for each imported DLL found in the table, recurse first.
        let (idir_rva, _sz) = data_directory(base, 1);
        if idir_rva != 0 {
            let mut desc = base + idir_rva as u64;
            let mut descriptor = 0usize;
            loop {
                let name_rva = rd32(desc, 12);
                let ft = rd32(desc, 16);
                if name_rva == 0 && ft == 0 {
                    break;
                }
                let dep = import_dependency_base(&*table, base, descriptor, name_rva);
                descriptor += 1;
                if dep >= 0x1_0000 && dep != base {
                    let status = attach_dfs(
                        table,
                        dep,
                        visited,
                        vn,
                        newly_attached,
                        attached_count,
                        attach_reserved,
                        depth + 1,
                    );
                    if status != 0 {
                        (*table).mods[module_index].attaching = false;
                        return status;
                    }
                }
                desc += 20; // sizeof(IMAGE_IMPORT_DESCRIPTOR)
            }
        }
        // Skip our own ntdll (no C DllMain).
        if is_ntdll_base(&*table, base) {
            (*table).mods[module_index].attaching = false;
            if !record_attached(table, base, newly_attached, attached_count) {
                return 0xC000_0017; // STATUS_NO_MEMORY
            }
            (*table).mods[module_index].attached = true;
            set_ldr_process_attached(base, true);
            return 0;
        }
        let epr = entry_point_rva(base);
        if epr == 0 {
            (*table).mods[module_index].attaching = false;
            if !record_attached(table, base, newly_attached, attached_count) {
                return 0xC000_0017; // STATUS_NO_MEMORY
            }
            (*table).mods[module_index].attached = true;
            set_ldr_process_attached(base, true);
            return 0; // resource-only DLL — nothing to run
        }
        let mut activation_frame = [0u64; 7];
        let _activation_context =
            match ModuleActivationContextGuard::enter(base, &mut activation_frame) {
                Ok(guard) => guard,
                Err(status) => {
                    (*table).mods[module_index].attaching = false;
                    return status;
                }
            };
        let tls_status = ensure_current_module_static_tls(base);
        if tls_status != 0 {
            (*table).mods[module_index].attaching = false;
            return tls_status;
        }
        call_tls_initializers(base, DLL_PROCESS_ATTACH);
        if call_dll_main(base, DLL_PROCESS_ATTACH, attach_reserved) == 0 {
            (*table).mods[module_index].attaching = false;
            return 0xC000_0142; // STATUS_DLL_INIT_FAILED
        }
        if !record_attached(table, base, newly_attached, attached_count) {
            call_tls_initializers(base, DLL_PROCESS_DETACH);
            let _ = call_dll_main(base, DLL_PROCESS_DETACH, 0);
            (*table).mods[module_index].attaching = false;
            return 0xC000_0017; // STATUS_NO_MEMORY
        }
        (*table).mods[module_index].attaching = false;
        (*table).mods[module_index].attached = true;
        set_ldr_process_attached(base, true);
        0
    }
}

#[cfg(target_arch = "x86_64")]
unsafe fn record_attached(
    table: *mut ModuleTable,
    base: u64,
    newly_attached: &mut [u64; MODULE_TABLE_CAP],
    attached_count: &mut usize,
) -> bool {
    if !unsafe { (*table).attach_order.record(base) } {
        return false;
    }
    if *attached_count < MODULE_TABLE_CAP {
        newly_attached[*attached_count] = base;
        *attached_count += 1;
        true
    } else {
        unsafe { (*table).attach_order.remove(base) };
        false
    }
}

#[cfg(target_arch = "x86_64")]
unsafe fn rollback_process_attach(table: *mut ModuleTable, attached: &[u64]) {
    const DLL_PROCESS_DETACH: u32 = 0;
    for &base in attached.iter().rev() {
        let Some(index) = (unsafe { (*table).index_by_base(base) }) else {
            continue;
        };
        if unsafe { !(*table).mods[index].attached } {
            continue;
        }
        if unsafe { !is_ntdll_base(&*table, base) && entry_point_rva(base) != 0 } {
            unsafe {
                let mut activation_frame = [0u64; 7];
                if let Ok(_activation_context) =
                    ModuleActivationContextGuard::enter(base, &mut activation_frame)
                {
                    call_tls_initializers(base, DLL_PROCESS_DETACH);
                    let _ = call_dll_main(base, DLL_PROCESS_DETACH, 0);
                };
            }
        }
        unsafe {
            (*table).mods[index].attached = false;
            (*table).mods[index].attaching = false;
            (*table).attach_order.remove(base);
            set_ldr_process_attached(base, false);
        }
    }
}

/// Run successful module process-detach callbacks in reverse process-attach order.
///
/// # Safety
/// The process loader lock is held and all ledger bases remain mapped.
#[cfg(target_arch = "x86_64")]
pub unsafe fn ldr_shutdown_process() -> u32 {
    const DLL_PROCESS_DETACH: u32 = 0;
    // LdrShutdownProcess: tell the shim engine first.
    unsafe { crate::exports::shim_engine_process_dying() };
    let table = core::ptr::addr_of_mut!(MODULE_TABLE);
    let mut index = unsafe { (*table).attach_order.as_slice().len() };
    while index != 0 {
        index -= 1;
        let base = unsafe { (*table).attach_order.as_slice()[index] };
        let Some(module_index) = (unsafe { (*table).index_by_base(base) }) else {
            continue;
        };
        if unsafe { !(*table).mods[module_index].attached || is_ntdll_base(&*table, base) } {
            continue;
        }
        if unsafe { entry_point_rva(base) } == 0 {
            continue;
        }
        unsafe {
            let mut activation_frame = [0u64; 7];
            let Ok(_activation_context) =
                ModuleActivationContextGuard::enter(base, &mut activation_frame)
            else {
                return STATUS_NO_MEMORY as u32;
            };
            call_tls_initializers(base, DLL_PROCESS_DETACH);
            let _ = call_dll_main(base, DLL_PROCESS_DETACH, 1);
        }
    }
    0
}

/// Allocate static TLS and deliver balanced DLL_THREAD_ATTACH notifications for the current thread.
///
/// # Safety
/// The process loader data is initialized and this is the current thread's one loader entry pass.
#[cfg(target_arch = "x86_64")]
unsafe fn report_invalid_thread_attach_base(index: usize, base: u64) {
    let mut message = [0u8; 64];
    let mut length = 0usize;
    for &byte in b"[ldr-thread] invalid ledger index=" {
        if length < message.len() {
            message[length] = byte;
            length += 1;
        }
    }
    length = crate::write_u32_dec(&mut message, length, index as u32);
    for &byte in b" base=0x" {
        if length < message.len() {
            message[length] = byte;
            length += 1;
        }
    }
    length = crate::write_u64_hex(&mut message, length, base);
    unsafe { crate::dbg_print_bytes(message.as_ptr(), length) };
}

#[cfg(target_arch = "x86_64")]
unsafe fn report_recovered_thread_attach_base(index: usize, base: u64) {
    let mut message = [0u8; 64];
    let mut length = 0usize;
    for &byte in b"[ldr-thread] repaired ledger index=" {
        if length < message.len() {
            message[length] = byte;
            length += 1;
        }
    }
    length = crate::write_u32_dec(&mut message, length, index as u32);
    for &byte in b" base=0x" {
        if length < message.len() {
            message[length] = byte;
            length += 1;
        }
    }
    length = crate::write_u64_hex(&mut message, length, base);
    unsafe { crate::dbg_print_bytes(message.as_ptr(), length) };
}

#[cfg(target_arch = "x86_64")]
unsafe fn report_thread_attach_committed(
    teb: u64,
    completed: usize,
    executable_tls_attached: bool,
) {
    let n = THREAD_ATTACH_TRACE_COUNT.fetch_add(1, Ordering::Relaxed);
    if n >= 32 {
        return;
    }
    let mut message = [0u8; 64];
    let mut length = 0usize;
    for &byte in b"[ldr-thread] committed teb=0x" {
        if length < message.len() {
            message[length] = byte;
            length += 1;
        }
    }
    length = crate::write_u64_hex(&mut message, length, teb);
    for &byte in b" dlls=" {
        if length < message.len() {
            message[length] = byte;
            length += 1;
        }
    }
    length = crate::write_u32_dec(&mut message, length, completed as u32);
    for &byte in b" exe_tls=" {
        if length < message.len() {
            message[length] = byte;
            length += 1;
        }
    }
    length = crate::write_u32_dec(&mut message, length, executable_tls_attached as u32);
    unsafe { crate::dbg_print_bytes(message.as_ptr(), length) };
}

#[cfg(target_arch = "x86_64")]
fn recover_missing_attached_base(table: &ModuleTable) -> Option<u64> {
    let mut candidate = None;
    for module in &table.mods[..table.count.min(MODULE_TABLE_CAP)] {
        if !module.attached
            || module.base == 0
            || table.attach_order.as_slice().contains(&module.base)
        {
            continue;
        }
        if candidate.is_some() {
            return None;
        }
        candidate = Some(module.base);
    }
    candidate
}

#[cfg(target_arch = "x86_64")]
pub unsafe fn ldr_initialize_thread() -> u32 {
    const DLL_THREAD_ATTACH: u32 = 2;
    const DLL_THREAD_DETACH: u32 = 3;
    let _loader_lock = match unsafe { crate::exports::acquire_loader_lock() } {
        Ok(guard) => guard,
        Err(status) => return status,
    };
    let teb = unsafe { current_teb() } as u64;
    let reserve = unsafe { (*core::ptr::addr_of_mut!(THREAD_INIT_LEDGER)).reserve(teb) };
    match reserve {
        Ok(nt_ntdll::loader::lifecycle::ThreadReserveOutcome::Created) => {}
        Ok(nt_ntdll::loader::lifecycle::ThreadReserveOutcome::AlreadyReserved)
        | Ok(nt_ntdll::loader::lifecycle::ThreadReserveOutcome::AlreadyCommitted) => return 0,
        Err(_) => return STATUS_NO_MEMORY as u32,
    }
    if crate::exports::ldr_shutdown_in_progress() {
        unsafe { (*core::ptr::addr_of_mut!(THREAD_INIT_LEDGER)).cancel(teb) };
        return 0;
    }
    let tls_status = unsafe { allocate_current_thread_static_tls() };
    if tls_status != 0 {
        unsafe { (*core::ptr::addr_of_mut!(THREAD_INIT_LEDGER)).cancel(teb) };
        return tls_status;
    }

    let table = unsafe { &mut *core::ptr::addr_of_mut!(MODULE_TABLE) };
    let mut modules = [nt_ntdll::loader::thread::ThreadModuleState::default(); MODULE_TABLE_CAP];
    let mut count = 0usize;
    let ledger_len = table.attach_order.as_slice().len();
    for ledger_index in 0..ledger_len {
        if count == modules.len() {
            unsafe { free_current_thread_static_tls() };
            unsafe { (*core::ptr::addr_of_mut!(THREAD_INIT_LEDGER)).cancel(teb) };
            return STATUS_NO_MEMORY as u32;
        }
        let observed = table.attach_order.as_slice()[ledger_index];
        let mut base = observed;
        let valid_module = base >= 0x1_0000
            && table
                .index_by_base(base)
                .is_some_and(|index| table.mods[index].attached);
        if !valid_module {
            unsafe { report_invalid_thread_attach_base(ledger_index, base) };
            let Some(recovered) = recover_missing_attached_base(table) else {
                continue;
            };
            if !table
                .attach_order
                .replace_if(ledger_index, observed, recovered)
            {
                continue;
            }
            base = recovered;
            unsafe { report_recovered_thread_attach_base(ledger_index, base) };
        }
        let entry = unsafe { ldr_entry_for_base(base) };
        let flags = if entry != 0 {
            unsafe { core::ptr::read_unaligned((entry + 0x68) as *const u32) }
        } else {
            0
        };
        modules[count] = nt_ntdll::loader::thread::ThreadModuleState {
            base,
            entry_point_rva: unsafe { entry_point_rva(base) },
            flags,
            has_tls: unsafe { has_static_tls(base) },
            is_ntdll: is_ntdll_base(table, base),
        };
        count += 1;
    }
    let executable_tls_base = {
        let base = unsafe { EXE_BASE };
        if base != 0 && unsafe { has_static_tls(base) } {
            base
        } else {
            0
        }
    };
    let plan = match nt_ntdll::loader::thread::plan_thread_attach::<MODULE_TABLE_CAP>(
        false,
        &modules[..count],
        executable_tls_base,
    ) {
        Ok(plan) => plan,
        Err(_) => {
            unsafe { free_current_thread_static_tls() };
            unsafe { (*core::ptr::addr_of_mut!(THREAD_INIT_LEDGER)).cancel(teb) };
            return STATUS_NO_MEMORY as u32;
        }
    };

    let _callout = unsafe { crate::exports::enter_loader_callout() };
    let mut completed = 0usize;
    let mut executable_tls_attached = false;
    let mut failure = 0u32;
    for action in plan.actions() {
        if crate::exports::ldr_shutdown_in_progress() {
            failure = 0xC000_010A; // STATUS_PROCESS_IS_TERMINATING
            break;
        }
        let mut activation_frame = [0u64; 7];
        let Ok(_activation_context) =
            (unsafe { ModuleActivationContextGuard::enter(action.base, &mut activation_frame) })
        else {
            failure = STATUS_NO_MEMORY as u32;
            break;
        };
        if action.call_tls {
            unsafe { call_tls_initializers(action.base, DLL_THREAD_ATTACH) };
        }
        let _ = unsafe { call_dll_main(action.base, DLL_THREAD_ATTACH, 0) };
        completed += 1;
    }
    if failure == 0 && plan.executable_tls_base() != 0 {
        if crate::exports::ldr_shutdown_in_progress() {
            failure = 0xC000_010A;
        } else {
            let mut activation_frame = [0u64; 7];
            if let Ok(_activation_context) = unsafe {
                ModuleActivationContextGuard::enter(
                    plan.executable_tls_base(),
                    &mut activation_frame,
                )
            } {
                unsafe { call_tls_initializers(plan.executable_tls_base(), DLL_THREAD_ATTACH) };
                executable_tls_attached = true;
            } else {
                failure = STATUS_NO_MEMORY as u32;
            };
        }
    }
    if failure == 0 && unsafe { (*core::ptr::addr_of_mut!(THREAD_INIT_LEDGER)).commit(teb) }.is_ok()
    {
        unsafe { report_thread_attach_committed(teb, completed, executable_tls_attached) };
        return 0;
    }
    if failure == 0 {
        failure = STATUS_NO_MEMORY as u32;
    }

    if executable_tls_attached {
        let mut activation_frame = [0u64; 7];
        if let Ok(_activation_context) = unsafe {
            ModuleActivationContextGuard::enter(plan.executable_tls_base(), &mut activation_frame)
        } {
            unsafe { call_tls_initializers(plan.executable_tls_base(), DLL_THREAD_DETACH) };
        };
    }
    for action in plan.actions()[..completed].iter().rev() {
        let mut activation_frame = [0u64; 7];
        let Ok(_activation_context) =
            (unsafe { ModuleActivationContextGuard::enter(action.base, &mut activation_frame) })
        else {
            continue;
        };
        if action.call_tls {
            unsafe { call_tls_initializers(action.base, DLL_THREAD_DETACH) };
        }
        let _ = unsafe { call_dll_main(action.base, DLL_THREAD_DETACH, 0) };
    }
    unsafe { free_current_thread_static_tls() };
    unsafe { (*core::ptr::addr_of_mut!(THREAD_INIT_LEDGER)).cancel(teb) };
    failure
}

/// Run balanced thread-detach callbacks for a thread whose loader initialization committed.
///
/// # Safety
/// The process loader lock is held and `teb` identifies the current live TEB.
#[cfg(target_arch = "x86_64")]
pub unsafe fn ldr_shutdown_thread(teb: u64, process_shutdown: bool) -> u32 {
    const DLL_THREAD_DETACH: u32 = 3;
    let committed =
        unsafe { (*core::ptr::addr_of_mut!(THREAD_INIT_LEDGER)).take_committed_for_shutdown(teb) };
    let table = unsafe { &*core::ptr::addr_of!(MODULE_TABLE) };
    let mut modules = [nt_ntdll::loader::thread::ThreadModuleState::default(); MODULE_TABLE_CAP];
    let mut count = 0usize;
    if committed {
        for (ledger_index, &base) in table.attach_order.as_slice().iter().enumerate() {
            if count == modules.len() {
                return STATUS_NO_MEMORY as u32;
            }
            let valid_module = base >= 0x1_0000
                && table
                    .index_by_base(base)
                    .is_some_and(|index| table.mods[index].attached);
            if !valid_module {
                unsafe { report_invalid_thread_attach_base(ledger_index, base) };
                continue;
            }
            let entry = unsafe { ldr_entry_for_base(base) };
            let flags = if entry != 0 {
                unsafe { core::ptr::read_unaligned((entry + 0x68) as *const u32) }
            } else {
                0
            };
            modules[count] = nt_ntdll::loader::thread::ThreadModuleState {
                base,
                entry_point_rva: unsafe { entry_point_rva(base) },
                flags,
                has_tls: unsafe { has_static_tls(base) },
                is_ntdll: is_ntdll_base(table, base),
            };
            count += 1;
        }
    }
    let executable_tls_base = if committed {
        let base = unsafe { EXE_BASE };
        if base != 0 && unsafe { has_static_tls(base) } {
            base
        } else {
            0
        }
    } else {
        0
    };
    let Ok(plan) = nt_ntdll::loader::thread::plan_thread_detach::<MODULE_TABLE_CAP>(
        committed,
        process_shutdown,
        &modules[..count],
        executable_tls_base,
    ) else {
        return STATUS_NO_MEMORY as u32;
    };

    let _callout = unsafe { crate::exports::enter_loader_callout() };
    for action in plan.actions() {
        let mut activation_frame = [0u64; 7];
        let Ok(_activation_context) =
            (unsafe { ModuleActivationContextGuard::enter(action.base, &mut activation_frame) })
        else {
            continue;
        };
        if action.call_tls {
            unsafe { call_tls_initializers(action.base, DLL_THREAD_DETACH) };
        }
        let _ = unsafe { call_dll_main(action.base, DLL_THREAD_DETACH, 0) };
    }
    if plan.executable_tls_base() != 0 {
        let mut activation_frame = [0u64; 7];
        if let Ok(_activation_context) = unsafe {
            ModuleActivationContextGuard::enter(plan.executable_tls_base(), &mut activation_frame)
        } {
            unsafe { call_tls_initializers(plan.executable_tls_base(), DLL_THREAD_DETACH) };
        };
    }
    0
}

/// True if `base` is our own ntdll (matched by the table's `b"ntdll"` entry) — it has no C DllMain.
#[cfg(target_arch = "x86_64")]
fn is_ntdll_base(table: &ModuleTable, base: u64) -> bool {
    table.find(b"ntdll") == base
}

/// Compare `want` with a NUL-terminated ASCII export name at `base + name_rva`.
///
/// # Safety
/// `base + name_rva` must point at a mapped, NUL-terminated ASCII string.
unsafe fn compare_export_name(base: u64, name_rva: u32, want: &[u8]) -> core::cmp::Ordering {
    // SAFETY: caller guarantees a mapped NUL-terminated string.
    unsafe {
        let p = (base + name_rva as u64) as *const u8;
        for (i, &wanted) in want.iter().enumerate() {
            let actual = core::ptr::read_volatile(p.add(i));
            if wanted != actual {
                return wanted.cmp(&actual);
            }
        }
        0u8.cmp(&core::ptr::read_volatile(p.add(want.len())))
    }
}

/// Resolve an export **by name** in the mapped PE at `base` → its target RVA (0 if not found).
/// Forwarders (RVA inside the export dir) are NOT expected for smss's ntdll imports (our ntdll's
/// exports are all concrete), so a forwarder RVA is returned as-is (still resolves to our own image,
/// which for the smss set never happens) — the honest path.
///
/// # Safety
/// `base` must be a mapped PE image.
unsafe fn export_rva_by_name(base: u64, want: &[u8]) -> u32 {
    // SAFETY: reading the mapped export directory per the contract.
    unsafe {
        let (edir_rva, edir_sz) = data_directory(base, 0); // IMAGE_DIRECTORY_ENTRY_EXPORT = 0
        if edir_rva == 0 {
            return 0;
        }
        // ★ Force-fault the WHOLE export directory region into THIS process's VSpace before the walk.
        // The executive demand-faults each hosted DLL page-by-page PER PROCESS; a dependency's export
        // tables (Export Directory + AddressOfNames/Functions/NameOrdinals + the name strings — all
        // inside the export data-directory range in PE images we host) may not yet be present in the
        // CURRENT process's VSpace when we snap against it. An unfaulted array/name page reads back as
        // a zero page (no synchronous fault-and-fill on read here) → `name_eq` mismatches → the walk
        // silently returns 0 → the IAT slot is left at its raw ILT value → a later `jmp *IAT[..]` faults
        // to a bare RVA. (Observed: comdlg32's kernel32 `GetSystemTimeAsFileTime` [name idx 458, deep in
        // kernel32's 982-name table] resolved fine in csrss's VSpace but returned 0 in winlogon's — a
        // pure per-VSpace demand-paging gap, NOT an export-table math bug: the direct AoNO[458]/AoF[ord]
        // read gave the correct 0x214f0 once the page was touched.) Touching every page here forces the
        // executive's fault router to fill them from the dependency's parsed PE, so the walk sees the
        // real tables. This is the general fix — it makes EVERY export resolution robust against the
        // lazy per-process fill, not just this one symbol.
        touch_range(base + edir_rva as u64, edir_sz as u64);
        let ed = base + edir_rva as u64;
        let number_of_functions = rd32(ed, 0x14);
        let number_of_names = rd32(ed, 0x18);
        let addr_of_functions = rd32(ed, 0x1c) as u64; // AddressOfFunctions RVA
        let addr_of_names = rd32(ed, 0x20) as u64; // AddressOfNames RVA
        let addr_of_ordinals = rd32(ed, 0x24) as u64; // AddressOfNameOrdinals RVA
        if let Some(i) = nt_ntdll::loader::export_name_search::find_sorted_export_name(
            number_of_names,
            |index| {
                let name_rva = rd32(base, addr_of_names + u64::from(index) * 4);
                compare_export_name(base, name_rva, want)
            },
        ) {
            let i = u64::from(i);
            let ordinal = rd16(base, addr_of_ordinals + i * 2) as u64;
            if ordinal >= number_of_functions as u64 {
                return 0;
            }
            let func_rva = rd32(base, addr_of_functions + ordinal * 4);
            return func_rva;
        }
        0
    }
}

/// The result of the in-process import snap.
#[derive(Copy, Clone, Debug, Default)]
pub struct SnapResult {
    /// Number of smss ntdll imports resolved + written.
    pub resolved: u32,
    /// Number of imports that could NOT be resolved (missing export) — should be 0.
    pub missing: u32,
    /// A spot-check IAT slot's written value (for the boot-log proof it points into our ntdll).
    pub spot_iat_value: u64,
    /// The IAT slot RVA the spot value came from.
    pub spot_iat_rva: u32,
    /// First loader-entry preparation failure observed while recursively snapping.
    pub status: u32,
}

/// **Snap smss's ntdll imports in-process** against OUR export table.
///
/// Walks smss's import directory (mapped at `smss_base`); for each descriptor naming `ntdll` (any
/// case, with/without the `.dll` suffix — smss imports ONLY ntdll), resolves each imported name in
/// OUR export directory (mapped at `ntdll_base`) and writes `ntdll_base + export_rva` into the
/// corresponding IAT slot in smss's image (a direct in-process pointer write — the slot page is RW
/// + demand-faulted). Returns a [`SnapResult`] for the boot-log proof.
///
/// # Safety
/// `smss_base` + `ntdll_base` must be mapped PE images in this VSpace; the IAT pages must be
/// writable (they are — `.rdata`, RW_NX). On-target only.
pub unsafe fn snap_smss_imports(smss_base: u64, ntdll_base: u64) -> SnapResult {
    let mut out = SnapResult::default();
    // SAFETY: reading smss's mapped import directory + writing its mapped RW IAT per the contract.
    unsafe {
        let (idir_rva, idir_sz) = data_directory(smss_base, 1); // IMAGE_DIRECTORY_ENTRY_IMPORT = 1
        if idir_rva == 0 {
            return out;
        }
        touch_rva_range(smss_base, idir_rva, idir_sz as u64);
        // Walk the IMAGE_IMPORT_DESCRIPTOR array (20 bytes each), terminated by an all-zero entry.
        let mut desc = smss_base + idir_rva as u64;
        loop {
            touch_range(desc, 20);
            let original_first_thunk = rd32(desc, 0); // OriginalFirstThunk (ILT) RVA
            let name_rva = rd32(desc, 12); // Name RVA
            let first_thunk = rd32(desc, 16); // FirstThunk (IAT) RVA
            if name_rva == 0 && first_thunk == 0 {
                break; // terminator
            }
            // Only snap the ntdll descriptor (smss imports ONLY ntdll, but be defensive).
            if import_desc_is_ntdll(smss_base, name_rva) {
                // Use the ILT (OriginalFirstThunk) for the names if present, else the IAT itself.
                let ilt_rva = if original_first_thunk != 0 {
                    original_first_thunk
                } else {
                    first_thunk
                };
                let mut ilt = smss_base + ilt_rva as u64;
                let mut iat = smss_base + first_thunk as u64;
                loop {
                    touch_range(ilt, 8);
                    touch_range(iat, 8);
                    let thunk = core::ptr::read_unaligned(ilt as *const u64);
                    if thunk == 0 {
                        break; // end of this descriptor's imports
                    }
                    // Bit 63 set = import by ordinal; smss imports ALL by name (measured), but guard.
                    if thunk & (1u64 << 63) == 0 {
                        // IMAGE_IMPORT_BY_NAME at RVA (thunk & 0x7fffffff): Hint(2) + NUL-term name.
                        let ibn_rva = (thunk & 0x7fff_ffff) as u32;
                        let name_ptr_rva = ibn_rva + 2; // skip the 2-byte Hint
                        let mut namebuf = [0u8; 96];
                        let nlen = read_cstr(smss_base, name_ptr_rva, &mut namebuf);
                        let export_rva = export_rva_by_name(ntdll_base, &namebuf[..nlen]);
                        let iat_slot_rva = (iat - smss_base) as u32;
                        if export_rva != 0 {
                            let addr = ntdll_base + export_rva as u64;
                            core::ptr::write_unaligned(iat as *mut u64, addr);
                            out.resolved += 1;
                            if out.spot_iat_value == 0 {
                                out.spot_iat_value = addr;
                                out.spot_iat_rva = iat_slot_rva;
                            }
                        } else {
                            out.missing += 1;
                        }
                    }
                    ilt += 8;
                    iat += 8;
                }
            }
            desc += 20;
        }
    }
    out
}

/// Is the import descriptor's DLL name `ntdll` (case-insensitive, `.dll` optional)?
///
/// # Safety
/// `smss_base + name_rva` must point at a mapped, NUL-terminated ASCII string.
unsafe fn import_desc_is_ntdll(smss_base: u64, name_rva: u32) -> bool {
    let mut buf = [0u8; 64];
    // SAFETY: caller contract.
    let n = unsafe { read_cstr(smss_base, name_rva, &mut buf) };
    let name = &buf[..n];
    // Lowercase-compare against "ntdll" or "ntdll.dll".
    let mut lower = [0u8; 64];
    for (i, &b) in name.iter().enumerate() {
        lower[i] = b.to_ascii_lowercase();
    }
    let l = &lower[..n];
    l == b"ntdll.dll" || l == b"ntdll"
}

/// Read a NUL-terminated ASCII string at `base + rva` into `buf`; returns the byte length (excl NUL).
///
/// # Safety
/// `base + rva` must point at a mapped, NUL-terminated ASCII string.
unsafe fn read_cstr(base: u64, rva: u32, buf: &mut [u8]) -> usize {
    // SAFETY: caller contract.
    unsafe {
        let p = (base + rva as u64) as *const u8;
        let mut i = 0usize;
        while i < buf.len() {
            let c = core::ptr::read_volatile(p.add(i));
            if c == 0 {
                break;
            }
            buf[i] = c;
            i += 1;
        }
        i
    }
}

// ---------------------------------------------------------------------------------------------
// BATCH 2 — the recursive dependent-DLL loader (Ldr live-op).
//
// smss imports ONLY ntdll, so its `LdrpInitialize` never needed to load a dependent DLL. csrss
// (the current frontier) statically imports **csrsrv.dll** (`CsrServerInitialization`) in addition
// to ntdll. Its IAT slot for the csrsrv import stays at the raw ILT value (a low RVA, e.g. 0x2440)
// until the loader resolves it — and csrss's first act is to CALL `CsrServerInitialization`, so an
// unresolved slot faults as an instruction-fetch at that low address (the observed 0x2440 wall).
//
// Real ntdll's `LdrpInitialize` → `LdrpWalkImportDescriptor` walks EVERY import descriptor: for each
// dependency not already loaded, it maps the DLL (the executive services NtOpenFile →
// NtCreateSection(SEC_IMAGE) → NtMapViewOfSection, assigning csrsrv its pinned base 0x8000_0000),
// snaps THAT DLL's own imports (recursively), then snaps the current module's thunks against the
// dependency's exports. We do the same IN-PROCESS over our mapped-image RVA walker + our own Nt*
// stubs. The `MODULE_TABLE` de-dupes loads (name → base) so a diamond / repeat dependency maps once
// and recursion terminates.
// ---------------------------------------------------------------------------------------------

/// `NtMapViewOfSection` SSN (shared `nt-syscall-abi` table).
#[cfg(target_arch = "x86_64")]
const SSN_NT_MAP_VIEW_OF_SECTION: u32 = 113;

/// The largest dependency graph we resolve in one process. Winlogon's runtime graph can become large
/// after real `LoadLibrary` calls pull in the crypto/UI stack (comdlg32, shell32, comctl32, wintrust,
/// crypt32, dbghelp, ...), so the table must hold every actually loaded module. It is the de-dup key
/// (`find` -> skip re-map) and the DFS `run_process_attach` module set. At cap 32 the table
/// overflowed: `insert` silently dropped the 33rd+ module, so `find` later returned 0 for it and the
/// executive re-mapped that DLL fresh over its VA with a raw, unsnapped IAT. Sized well above the
/// observed runtime graph for headroom.
#[cfg(target_arch = "x86_64")]
const MODULE_TABLE_CAP: usize = 256;
/// Bound recursive import/attach walks without rejecting the dependency depth in the staged
/// System32 corpus. Module-table in-progress state breaks cycles; this limit only protects the
/// loader stack from corrupt graphs.
#[cfg(target_arch = "x86_64")]
const MODULE_GRAPH_DEPTH_LIMIT: usize = 64;
const _: () = assert!(MODULE_GRAPH_DEPTH_LIMIT <= MODULE_TABLE_CAP);
#[cfg(target_arch = "x86_64")]
use nt_ntdll::loader::file_name_redirection::LoadName;
#[cfg(target_arch = "x86_64")]
const MODULE_KEY_CAP: usize = nt_ntdll::loader::file_name_redirection::KEY_CAPACITY;
#[cfg(target_arch = "x86_64")]
const MODULE_PATH_CAP: usize = nt_ntdll::loader::file_name_redirection::OPEN_CAPACITY;
const _: () = assert!(MODULE_KEY_CAP <= u8::MAX as usize && MODULE_PATH_CAP <= u8::MAX as usize);

/// An import descriptor that file-name redirection bound to a module other than the first one
/// with the imported base name. Recorded when the import is snapped, because the activation
/// context that redirected it is not the one active when the edge is walked again.
#[cfg(target_arch = "x86_64")]
#[derive(Copy, Clone)]
struct RedirectedImport {
    importer: u64,
    descriptor: u16,
    dependency: u64,
}
#[cfg(target_arch = "x86_64")]
const REDIRECTED_IMPORT_CAP: usize = 256;

/// A loaded dependent module: its lowercased base name (`.dll` stripped), the path it was loaded
/// from when that is not System32, and its mapped base.
#[cfg(target_arch = "x86_64")]
#[derive(Copy, Clone)]
struct LoadedMod {
    /// Lowercased base name bytes (no path, no NUL) — e.g. `b"csrsrv"` / `b"ntdll"`.
    name: [u8; MODULE_KEY_CAP],
    /// Byte length of `name`.
    nlen: u8,
    /// Lowercased DOS path of an image an activation context redirected outside System32 (a
    /// WinSxS assembly's DLL). Empty for every System32 image. Two modules may share `name` when
    /// their paths differ.
    path: [u8; MODULE_PATH_CAP],
    /// Byte length of `path`.
    plen: u8,
    /// The module's mapped base VA (0 = empty slot).
    base: u64,
    /// Process-attach lifecycle persisted across static initialization and runtime LdrLoadDll calls.
    attached: bool,
    attaching: bool,
    /// The mapped image's ordinary import table has been snapped at least once. Delay imports stay
    /// lazy and are loaded through the normal runtime `LoadLibrary`/`LdrLoadDll` path when called.
    imports_ready: bool,
    /// A snap transaction currently owns this mapping; dependency back-edges may resolve it but
    /// no TLS callback or DllMain may run until the transaction commits.
    imports_in_progress: bool,
    /// The last import transaction failed; the mapped image and Ldr entry remain retryable.
    imports_failed: bool,
    /// A runtime load reached DllMain but failed before publishing a handle/notification.
    attach_failed: bool,
}

#[cfg(target_arch = "x86_64")]
impl LoadedMod {
    const fn empty() -> Self {
        Self {
            name: [0u8; MODULE_KEY_CAP],
            nlen: 0,
            path: [0u8; MODULE_PATH_CAP],
            plen: 0,
            base: 0,
            attached: false,
            attaching: false,
            imports_ready: false,
            imports_in_progress: false,
            imports_failed: false,
            attach_failed: false,
        }
    }
}

/// The per-drive module table (single-threaded loader; a process's LdrpInitialize runs once, on one
/// thread, before any other thread exists). Not shared across processes — each spawn re-runs the
/// drive fresh in its own VSpace.
#[cfg(target_arch = "x86_64")]
struct ModuleTable {
    mods: [LoadedMod; MODULE_TABLE_CAP],
    count: usize,
    redirected_imports: [RedirectedImport; REDIRECTED_IMPORT_CAP],
    redirected_import_count: usize,
    attach_order: nt_ntdll::loader::lifecycle::AttachLedger<MODULE_TABLE_CAP>,
}

#[cfg(target_arch = "x86_64")]
impl ModuleTable {
    const fn new() -> Self {
        Self {
            mods: [const { LoadedMod::empty() }; MODULE_TABLE_CAP],
            count: 0,
            redirected_imports: [RedirectedImport {
                importer: 0,
                descriptor: 0,
                dependency: 0,
            }; REDIRECTED_IMPORT_CAP],
            redirected_import_count: 0,
            attach_order: nt_ntdll::loader::lifecycle::AttachLedger::new(),
        }
    }
}

/// The PROCESS-WIDE loaded-module table. Single-threaded loader context (the process's LdrpInitialize
/// + all subsequent `LdrLoadDll`/`LdrGetDllHandle` calls run before any competing thread touches it —
/// csrsrv's CsrLoadServerDll runs on the main thread during CsrServerInitialization). Seeded by
/// [`snap_all_imports`] (ntdll + the EXE's static deps), then extended by runtime `LdrLoadDll`.
#[cfg(target_arch = "x86_64")]
static mut MODULE_TABLE: ModuleTable = ModuleTable::new();

#[cfg(target_arch = "x86_64")]
static mut PENDING_IMPORT_REFERENCE_INCREMENTS:
    nt_ntdll::loader::lifecycle::ReferenceReleaseLedger<MODULE_TABLE_CAP> =
    nt_ntdll::loader::lifecycle::ReferenceReleaseLedger::new();

#[cfg(target_arch = "x86_64")]
static mut IMPORT_REFERENCE_COUNT_PTRS: [u64; MODULE_TABLE_CAP] = [0; MODULE_TABLE_CAP];
#[cfg(target_arch = "x86_64")]
static mut IMPORT_REFERENCE_NEXT_COUNTS: [u16; MODULE_TABLE_CAP] = [0; MODULE_TABLE_CAP];

/// Balances future per-thread attach and detach callouts. No current thread is committed until the
/// secondary-thread initialization path begins issuing DLL_THREAD_ATTACH.
#[cfg(target_arch = "x86_64")]
static mut THREAD_INIT_LEDGER: nt_ntdll::loader::lifecycle::ThreadInitLedger<MODULE_TABLE_CAP> =
    nt_ntdll::loader::lifecycle::ThreadInitLedger::new();

#[cfg(target_arch = "x86_64")]
static mut STATIC_TLS_CATALOG: nt_ntdll::loader::tls::StaticTlsCatalog<MODULE_TABLE_CAP> =
    nt_ntdll::loader::tls::StaticTlsCatalog::new();

#[cfg(target_arch = "x86_64")]
unsafe fn current_teb() -> *mut Teb {
    let teb: u64;
    unsafe {
        core::arch::asm!(
            "mov {}, gs:[0x30]",
            out(reg) teb,
            options(nostack, preserves_flags, readonly)
        )
    };
    teb as *mut Teb
}

#[cfg(target_arch = "x86_64")]
unsafe fn image_tls_directory(base: u64) -> Option<nt_ntdll::loader::tls::ImageTlsDirectory> {
    if !unsafe { has_static_tls(base) } {
        return None;
    }
    let (rva, _) = unsafe { data_directory(base, 9) };
    let directory = base + rva as u64;
    Some(nt_ntdll::loader::tls::ImageTlsDirectory {
        start_address_of_raw_data: unsafe { core::ptr::read_unaligned(directory as *const u64) },
        end_address_of_raw_data: unsafe {
            core::ptr::read_unaligned((directory + 0x08) as *const u64)
        },
        address_of_index: unsafe { core::ptr::read_unaligned((directory + 0x10) as *const u64) },
        address_of_callbacks: unsafe {
            core::ptr::read_unaligned((directory + 0x18) as *const u64)
        },
        size_of_zero_fill: unsafe { core::ptr::read_unaligned((directory + 0x20) as *const u32) },
    })
}

/// Whether this loader makes TLS blocks for the image. The 32-bit `ntdll` does it for a PE32 one.
///
/// # Safety
/// `base` must be a mapped PE image.
#[cfg(target_arch = "x86_64")]
unsafe fn has_static_tls(base: u64) -> bool {
    // SAFETY: reading the mapped PE headers per the contract.
    unsafe {
        let (rva, size) = data_directory(base, 9);
        rva != 0 && size >= 0x28 && rd16(base, u64::from(rd32(base, 0x3c)) + 24) == 0x20b
    }
}

#[cfg(target_arch = "x86_64")]
unsafe fn add_image_static_tls(
    catalog: &mut nt_ntdll::loader::tls::StaticTlsCatalog<MODULE_TABLE_CAP>,
    base: u64,
) -> Result<(), u32> {
    let Some(directory) = (unsafe { image_tls_directory(base) }) else {
        return Ok(());
    };
    catalog
        .add(base, directory)
        .map(|_| ())
        .map_err(|_| 0xC000_007B) // STATUS_INVALID_IMAGE_FORMAT
}

#[cfg(target_arch = "x86_64")]
unsafe fn allocate_current_thread_static_tls() -> u32 {
    let catalog = unsafe { &*core::ptr::addr_of!(STATIC_TLS_CATALOG) };
    let teb = unsafe { current_teb() };
    if teb.is_null() {
        return 0xC000_000D; // STATUS_INVALID_PARAMETER
    }
    unsafe { (*teb).thread_local_storage_pointer = 0 };
    if catalog.is_empty() {
        return 0;
    }

    let vector_size = match catalog.len().checked_mul(core::mem::size_of::<u64>()) {
        Some(size) => size,
        None => return STATUS_NO_MEMORY as u32,
    };
    let vector = unsafe { crate::process_heap_alloc(vector_size) } as *mut u64;
    if vector.is_null() {
        return STATUS_NO_MEMORY as u32;
    }
    unsafe { core::ptr::write_bytes(vector.cast::<u8>(), 0, vector_size) };

    for entry in catalog.entries() {
        if entry.module_base == 0 {
            continue;
        }
        let block = match unsafe { allocate_static_tls_block(*entry) } {
            Ok(block) => block,
            Err(status) => {
                unsafe { free_static_tls_vector(vector) };
                return status;
            }
        };
        unsafe { core::ptr::write(vector.add(entry.index as usize), block as u64) };
    }
    unsafe { (*teb).thread_local_storage_pointer = vector as u64 };
    0
}

#[cfg(target_arch = "x86_64")]
unsafe fn allocate_static_tls_block(
    entry: nt_ntdll::loader::tls::StaticTlsEntry,
) -> Result<*mut u8, u32> {
    let Some(size) = entry.allocation_size() else {
        return Err(STATUS_NO_MEMORY as u32);
    };
    let block = unsafe { crate::process_heap_alloc(size.max(1)) };
    if block.is_null() {
        return Err(STATUS_NO_MEMORY as u32);
    }
    if entry.raw_data_size != 0 {
        unsafe {
            core::ptr::copy_nonoverlapping(
                entry.raw_data_address as *const u8,
                block,
                entry.raw_data_size,
            )
        };
    }
    if entry.zero_fill_size != 0 {
        unsafe { core::ptr::write_bytes(block.add(entry.raw_data_size), 0, entry.zero_fill_size) };
    }
    Ok(block)
}

#[cfg(target_arch = "x86_64")]
unsafe fn extend_current_thread_static_tls(
    entry: nt_ntdll::loader::tls::StaticTlsEntry,
    old_len: usize,
    new_len: usize,
) -> u32 {
    let teb = unsafe { current_teb() };
    if teb.is_null() {
        return 0xC000_000D; // STATUS_INVALID_PARAMETER
    }
    let old_vector = unsafe { (*teb).thread_local_storage_pointer as *mut u64 };
    if old_vector.is_null() {
        return unsafe { allocate_current_thread_static_tls() };
    }
    let new_vector_size = match new_len.checked_mul(core::mem::size_of::<u64>()) {
        Some(size) => size,
        None => return STATUS_NO_MEMORY as u32,
    };
    let new_vector = unsafe { crate::process_heap_alloc(new_vector_size) } as *mut u64;
    if new_vector.is_null() {
        return STATUS_NO_MEMORY as u32;
    }
    unsafe { core::ptr::write_bytes(new_vector.cast::<u8>(), 0, new_vector_size) };
    if old_len != 0 {
        unsafe { core::ptr::copy_nonoverlapping(old_vector, new_vector, old_len) };
    }

    let block = match unsafe { allocate_static_tls_block(entry) } {
        Ok(block) => block,
        Err(status) => {
            let _ = unsafe { crate::process_heap_free(new_vector.cast()) };
            return status;
        }
    };
    unsafe { core::ptr::write(new_vector.add(entry.index as usize), block as u64) };
    unsafe { (*teb).thread_local_storage_pointer = new_vector as u64 };
    let _ = unsafe { crate::process_heap_free(old_vector.cast()) };
    0
}

#[cfg(target_arch = "x86_64")]
unsafe fn ensure_current_module_static_tls(base: u64) -> u32 {
    let Some(directory) = (unsafe { image_tls_directory(base) }) else {
        return 0;
    };
    let catalog = unsafe { &mut *core::ptr::addr_of_mut!(STATIC_TLS_CATALOG) };
    if let Some(entry) = catalog.entry_for_module(base).copied() {
        unsafe { core::ptr::write_unaligned(entry.address_of_index as *mut u32, entry.index) };
        return 0;
    }

    let old_len = catalog.len();
    let entry = match catalog.add(base, directory) {
        Ok(entry) => *entry,
        Err(_) => return 0xC000_007B, // STATUS_INVALID_IMAGE_FORMAT
    };
    let status = unsafe { extend_current_thread_static_tls(entry, old_len, catalog.len()) };
    if status != 0 {
        catalog.truncate(old_len);
        return status;
    }
    unsafe { core::ptr::write_unaligned(entry.address_of_index as *mut u32, entry.index) };
    let ldr_entry = unsafe { ldr_entry_for_base(entry.module_base) };
    if ldr_entry != 0 {
        unsafe { core::ptr::write_unaligned((ldr_entry + 0x6e) as *mut u16, u16::MAX) };
    }
    0
}

#[cfg(target_arch = "x86_64")]
unsafe fn free_static_tls_vector(vector: *mut u64) {
    if vector.is_null() {
        return;
    }
    let catalog = unsafe { &*core::ptr::addr_of!(STATIC_TLS_CATALOG) };
    for entry in catalog.entries() {
        if entry.module_base == 0 {
            continue;
        }
        let block = unsafe { core::ptr::read(vector.add(entry.index as usize)) } as *mut u8;
        if !block.is_null() {
            let _ = unsafe { crate::process_heap_free(block) };
        }
    }
    let _ = unsafe { crate::process_heap_free(vector.cast()) };
}

#[cfg(target_arch = "x86_64")]
pub unsafe fn free_current_thread_static_tls() {
    let teb = unsafe { current_teb() };
    if teb.is_null() {
        return;
    }
    let vector = unsafe { (*teb).thread_local_storage_pointer as *mut u64 };
    unsafe { (*teb).thread_local_storage_pointer = 0 };
    unsafe { free_static_tls_vector(vector) };
}

#[cfg(target_arch = "x86_64")]
unsafe fn forget_unloaded_module_static_tls(base: u64) {
    let removed = unsafe {
        (&mut *core::ptr::addr_of_mut!(STATIC_TLS_CATALOG)).forget_module_preserving_index(base)
    };
    let Some(entry) = removed else {
        return;
    };
    let teb = unsafe { current_teb() };
    if teb.is_null() {
        return;
    }
    let vector = unsafe { (*teb).thread_local_storage_pointer as *mut u64 };
    if vector.is_null() {
        return;
    }
    let block = unsafe { core::ptr::read(vector.add(entry.index as usize)) } as *mut u8;
    if !block.is_null() {
        unsafe { core::ptr::write(vector.add(entry.index as usize), 0) };
        let _ = unsafe { crate::process_heap_free(block) };
    }
}

#[cfg(target_arch = "x86_64")]
unsafe fn initialize_process_static_tls(exe_base: u64, table: *const ModuleTable) -> u32 {
    // Build directly in the process-local static. A stack-local catalog is about 14 KiB at the
    // loader's 256-module capacity, and assigning it here lowers to one large memcpy during the
    // earliest process initialization phase.
    let catalog = unsafe { &mut *core::ptr::addr_of_mut!(STATIC_TLS_CATALOG) };
    catalog.clear();
    if let Err(status) = unsafe { add_image_static_tls(catalog, exe_base) } {
        return status;
    }
    let table = unsafe { &*table };
    for module in &table.mods[..table.count.min(MODULE_TABLE_CAP)] {
        if module.base != 0 && module.base != exe_base {
            if let Err(status) = unsafe { add_image_static_tls(catalog, module.base) } {
                return status;
            }
        }
    }

    for entry in catalog.entries() {
        unsafe { core::ptr::write_unaligned(entry.address_of_index as *mut u32, entry.index) };
        let ldr_entry = unsafe { ldr_entry_for_base(entry.module_base) };
        if ldr_entry != 0 {
            unsafe { core::ptr::write_unaligned((ldr_entry + 0x6e) as *mut u16, u16::MAX) };
        }
    }
    unsafe { allocate_current_thread_static_tls() }
}

#[cfg(target_arch = "x86_64")]
impl ModuleTable {
    /// Insert a System32 module `(name, base)` (name already lowercased, no `.dll` suffix).
    /// Ignores overflow + dups.
    fn insert(&mut self, name: &[u8], base: u64) {
        if self.find_any(name) != 0 {
            return; // already present
        }
        self.push(name, &[], base);
    }

    /// Insert the image `name` was resolved to. Ignores overflow + dups.
    fn push(&mut self, name: &[u8], path: &[u8], base: u64) {
        if self.count >= MODULE_TABLE_CAP
            || name.len() > MODULE_KEY_CAP
            || path.len() > MODULE_PATH_CAP
        {
            return;
        }
        let mut m = LoadedMod::empty();
        m.base = base;
        m.name[..name.len()].copy_from_slice(name);
        m.nlen = name.len() as u8;
        m.path[..path.len()].copy_from_slice(path);
        m.plen = path.len() as u8;
        self.mods[self.count] = m;
        self.count += 1;
    }

    /// Find the loaded module `name` refers to after file-name redirection (0 if absent):
    /// `LdrpCheckForLoadedDll` matches a redirected name by path and any other by base name.
    fn find_load(&self, name: &LoadName) -> u64 {
        for m in &self.mods[..self.count] {
            if (!m.imports_failed || m.imports_in_progress)
                && name.is_loaded_module(&m.name[..m.nlen as usize], &m.path[..m.plen as usize])
            {
                return m.base;
            }
        }
        0
    }

    fn find_any_load(&self, name: &LoadName) -> u64 {
        for m in &self.mods[..self.count] {
            if name.is_loaded_module(&m.name[..m.nlen as usize], &m.path[..m.plen as usize]) {
                return m.base;
            }
        }
        0
    }

    /// The redirected path `base` was loaded from; empty for a System32 image.
    fn path_for_base(&self, base: u64) -> &[u8] {
        match self.index_by_base(base) {
            Some(index) => &self.mods[index].path[..self.mods[index].plen as usize],
            None => &[],
        }
    }

    /// Remember that `importer`'s import descriptor `descriptor` is bound to `dependency`.
    fn record_redirected_import(&mut self, importer: u64, descriptor: usize, dependency: u64) -> bool {
        let Ok(descriptor) = u16::try_from(descriptor) else {
            return false;
        };
        let recorded = &mut self.redirected_imports[..self.redirected_import_count];
        if let Some(entry) = recorded
            .iter_mut()
            .find(|entry| entry.importer == importer && entry.descriptor == descriptor)
        {
            entry.dependency = dependency;
            return true;
        }
        if self.redirected_import_count == REDIRECTED_IMPORT_CAP {
            return false;
        }
        self.redirected_imports[self.redirected_import_count] = RedirectedImport {
            importer,
            descriptor,
            dependency,
        };
        self.redirected_import_count += 1;
        true
    }

    fn redirected_import(&self, importer: u64, descriptor: usize) -> Option<u64> {
        if self.redirected_import_count == 0 {
            return None;
        }
        self.redirected_imports[..self.redirected_import_count]
            .iter()
            .find(|entry| entry.importer == importer && entry.descriptor as usize == descriptor)
            .map(|entry| entry.dependency)
    }

    /// Find a loaded module by lowercased base name; returns its base (0 if absent).
    fn find(&self, name: &[u8]) -> u64 {
        for m in &self.mods[..self.count] {
            if (!m.imports_failed || m.imports_in_progress)
                && m.nlen as usize == name.len()
                && &m.name[..name.len()] == name
            {
                return m.base;
            }
        }
        0
    }

    fn find_any(&self, name: &[u8]) -> u64 {
        for m in &self.mods[..self.count] {
            if m.nlen as usize == name.len() && &m.name[..name.len()] == name {
                return m.base;
            }
        }
        0
    }

    fn index_by_base(&self, base: u64) -> Option<usize> {
        self.mods[..self.count]
            .iter()
            .position(|module| module.base == base)
    }

    fn imports_ready(&self, base: u64) -> bool {
        self.index_by_base(base)
            .is_some_and(|index| self.mods[index].imports_ready)
    }

    fn begin_imports(&mut self, base: u64) {
        if let Some(index) = self.index_by_base(base) {
            self.mods[index].imports_ready = false;
            self.mods[index].imports_in_progress = true;
            self.mods[index].imports_failed = false;
        }
    }

    fn set_imports_ready(&mut self, base: u64) {
        if let Some(index) = self.index_by_base(base) {
            self.mods[index].imports_ready = true;
            self.mods[index].imports_in_progress = false;
            self.mods[index].imports_failed = false;
        }
    }

    fn set_imports_failed(&mut self, base: u64) {
        if let Some(index) = self.index_by_base(base) {
            self.mods[index].imports_ready = false;
            self.mods[index].imports_in_progress = false;
            self.mods[index].imports_failed = true;
        }
    }

    fn attach_failed(&self, base: u64) -> bool {
        self.index_by_base(base)
            .is_some_and(|index| self.mods[index].attach_failed)
    }

    fn set_attach_failed(&mut self, base: u64, failed: bool) {
        if let Some(index) = self.index_by_base(base) {
            self.mods[index].attach_failed = failed;
        }
    }

    fn remove_base(&mut self, base: u64) -> bool {
        let Some(index) = self.index_by_base(base) else {
            return false;
        };
        let mut cursor = index + 1;
        while cursor < self.count {
            self.mods[cursor - 1] = self.mods[cursor];
            cursor += 1;
        }
        self.count -= 1;
        self.mods[self.count] = LoadedMod::empty();
        let mut kept = 0;
        for index in 0..self.redirected_import_count {
            let entry = self.redirected_imports[index];
            if entry.importer != base && entry.dependency != base {
                self.redirected_imports[kept] = entry;
                kept += 1;
            }
        }
        self.redirected_import_count = kept;
        true
    }
}

// ---------------------------------------------------------------------------------------------
// SEH support: RtlLookupFunctionEntry over the loaded module set.
//
// The x64 SEH unwinder (`nt_ntdll::rtl::exception`) needs, for an absolute control PC: the
// containing image base + the covering `RUNTIME_FUNCTION` from that image's `.pdata`
// (IMAGE_DIRECTORY_ENTRY_EXCEPTION). We scan every loaded module (the EXE + MODULE_TABLE) whose
// mapped `[base, base+SizeOfImage)` contains the PC, then binary-search its `.pdata`.
// ---------------------------------------------------------------------------------------------

/// The EXE (root) image base — set by [`ldrp_drive`]. Not in `MODULE_TABLE` (which holds only
/// dependencies), so tracked separately for the SEH module scan.
#[cfg(target_arch = "x86_64")]
static mut EXE_BASE: u64 = 0;

/// Run-once guard for the BATCH 42 live SEH self-test (first hosted process only).
#[cfg(target_arch = "x86_64")]
static mut SEH_SELFTEST_DONE: bool = false;

/// `IMAGE_DIRECTORY_ENTRY_EXCEPTION`.
#[cfg(target_arch = "x86_64")]
const DIRECTORY_ENTRY_EXCEPTION: u64 = 3;

/// Find the image base whose mapped extent contains `pc` (scans the EXE + every `MODULE_TABLE`
/// module). Returns 0 if `pc` is in no known module.
///
/// # Safety
/// Reads mapped PE headers of each loaded module.
#[cfg(target_arch = "x86_64")]
/// The loader's base name for the image at `base` (`exe` for the process image), for diagnostics.
///
/// # Safety
/// Single-threaded loader context, as [`seh_containing_image`].
#[cfg(target_arch = "x86_64")]
pub unsafe fn seh_image_name(base: u64, out: &mut [u8]) -> usize {
    // SAFETY: module records stay valid for the process lifetime.
    unsafe {
        if base != 0 && base == EXE_BASE {
            let name = b"exe";
            let len = name.len().min(out.len());
            out[..len].copy_from_slice(&name[..len]);
            return len;
        }
        let table = &*core::ptr::addr_of!(MODULE_TABLE);
        for m in &table.mods[..table.count.min(MODULE_TABLE_CAP)] {
            if m.base == base {
                let len = usize::from(m.nlen).min(out.len());
                out[..len].copy_from_slice(&m.name[..len]);
                return len;
            }
        }
    }
    0
}

pub unsafe fn seh_containing_image(pc: u64) -> u64 {
    // SAFETY: single-threaded loader context; module images stay mapped for the process lifetime.
    unsafe {
        let exe = EXE_BASE;
        if exe != 0 && pc >= exe {
            let sz = size_of_image(exe) as u64;
            if sz != 0 && pc < exe + sz {
                return exe;
            }
        }
        let table = &*core::ptr::addr_of!(MODULE_TABLE);
        for m in &table.mods[..table.count.min(MODULE_TABLE_CAP)] {
            if m.base == 0 || pc < m.base {
                continue;
            }
            let sz = size_of_image(m.base) as u64;
            if sz != 0 && pc < m.base + sz {
                return m.base;
            }
        }
    }
    0
}

/// Static image lookup state used to preserve the native dynamic-table fallback rule.
#[cfg(target_arch = "x86_64")]
pub enum SehStaticLookup {
    /// No loaded image with an exception directory owns the PC; dynamic tables may be consulted.
    NoTable { image_base: Option<u64> },
    /// A loaded image exception table owns the PC range but has no covering row.
    TableMiss { image_base: u64 },
    /// The static table contains the covering runtime-function row.
    Found {
        base: u64,
        begin: u32,
        end: u32,
        unwind_info: u32,
    },
}

/// `RtlLookupFunctionEntry`'s static core: find a containing loaded image and binary-search its
/// `.pdata`, distinguishing a table miss from absence of any static table.
///
/// # Safety
/// Reads mapped PE headers + `.pdata` of the containing module.
#[cfg(target_arch = "x86_64")]
pub unsafe fn seh_lookup_static_function(pc: u64) -> SehStaticLookup {
    // SAFETY: mapped-image reads per the contract.
    unsafe {
        let base = seh_containing_image(pc);
        if base == 0 {
            return SehStaticLookup::NoTable { image_base: None };
        }
        let (pdata_rva, pdata_sz) = data_directory(base, DIRECTORY_ENTRY_EXCEPTION);
        if pdata_rva == 0 {
            return SehStaticLookup::NoTable {
                image_base: Some(base),
            };
        }
        if pdata_sz < 12 {
            return SehStaticLookup::TableMiss { image_base: base };
        }
        // Fault the .pdata pages in (they may not have been demand-filled yet).
        touch_range(base + pdata_rva as u64, pdata_sz as u64);
        let count = (pdata_sz / 12) as usize;
        let rva = (pc - base) as u32;
        // Binary search over the sorted RUNTIME_FUNCTION rows (12 bytes each: begin,end,unwind).
        let read_row = |i: usize| -> (u32, u32, u32) {
            let row = base + pdata_rva as u64 + (i as u64) * 12;
            (rd32_at(row), rd32_at(row + 4), rd32_at(row + 8))
        };
        let (mut lo, mut hi) = (0usize, count);
        let mut found: Option<(u32, u32, u32)> = None;
        while lo < hi {
            let mid = (lo + hi) / 2;
            let (b, e, u) = read_row(mid);
            if rva < b {
                hi = mid;
            } else if rva >= e {
                lo = mid + 1;
            } else {
                found = Some((b, e, u));
                break;
            }
        }
        match found {
            Some((begin, end, unwind_info)) => SehStaticLookup::Found {
                base,
                begin,
                end,
                unwind_info,
            },
            None => SehStaticLookup::TableMiss { image_base: base },
        }
    }
}

/// Compatibility projection for existing static-only callers.
#[cfg(target_arch = "x86_64")]
pub unsafe fn seh_lookup_function(pc: u64) -> Option<(u64, u32, u32, u32)> {
    match unsafe { seh_lookup_static_function(pc) } {
        SehStaticLookup::Found {
            base,
            begin,
            end,
            unwind_info,
        } => Some((base, begin, end, unwind_info)),
        SehStaticLookup::NoTable { .. } | SehStaticLookup::TableMiss { .. } => None,
    }
}

/// The DLL an import descriptor names, as written in the image (before file-name redirection).
///
/// # Safety
/// `base` is a mapped PE image and `name_rva` one of its import descriptors' `Name` fields.
#[cfg(target_arch = "x86_64")]
unsafe fn import_load_name(base: u64, name_rva: u32) -> Result<LoadName, u32> {
    let mut raw = [0u8; MODULE_PATH_CAP + 1];
    // SAFETY: caller contract.
    let n = unsafe { read_cstr(base, name_rva, &mut raw) };
    LoadName::from_requested(raw[..n].iter().map(|&byte| u16::from(byte)))
}

/// The loaded module `importer`'s import descriptor number `descriptor` is bound to (0 if none):
/// the binding file-name redirection made when the import was snapped, or else the first module
/// with the imported base name.
///
/// # Safety
/// As [`import_load_name`].
#[cfg(target_arch = "x86_64")]
unsafe fn import_dependency_base(
    table: &ModuleTable,
    importer: u64,
    descriptor: usize,
    name_rva: u32,
) -> u64 {
    if let Some(dependency) = table.redirected_import(importer, descriptor) {
        return dependency;
    }
    match unsafe { import_load_name(importer, name_rva) } {
        Ok(name) => table.find(name.key()),
        Err(_) => 0,
    }
}

/// Snap ONE import descriptor's thunks against `dep_base`'s export directory (direct in-process IAT
/// writes). The first unresolved thunk is poisoned and aborts the transaction with the exact
/// name/ordinal status. `image_base` is the module whose IAT we patch;
/// `ilt_rva`/`iat_rva` are its descriptor's OriginalFirstThunk/FirstThunk.
///
/// # Safety
/// All three bases must be mapped PE images; `image_base`'s IAT pages must be writable.
#[cfg(target_arch = "x86_64")]
unsafe fn snap_descriptor_against(
    image_base: u64,
    ilt_rva: u32,
    iat_rva: u32,
    dep_base: u64,
    table: *mut ModuleTable,
    out: &mut SnapResult,
    expansion: &mut nt_ntdll::loader::reference_graph::ReferenceExpansion<MODULE_TABLE_CAP>,
    mut timing: Option<&mut SnapTiming>,
) {
    // SAFETY: caller contract — mapped images, writable IAT.
    unsafe {
        let mut ilt = image_base + ilt_rva as u64;
        let mut iat = image_base + iat_rva as u64;
        loop {
            touch_range(ilt, 8);
            touch_range(iat, 8);
            let thunk = core::ptr::read_unaligned(ilt as *const u64);
            if thunk == 0 {
                break;
            }
            // Resolve each thunk to its FINAL absolute address, following forwarders (e.g.
            // kernel32!GetLastError → "ntdll.RtlGetLastWin32Error"). A forwarder RVA left un-followed
            // would write the forwarder-STRING address into the IAT → an instruction-fetch fault into
            // the target's .rdata on the first call (the kernel32+0xa9954 map=8 wall).
            let by_ordinal = thunk & (1u64 << 63) != 0;
            let addr = if !by_ordinal {
                // by name: IMAGE_IMPORT_BY_NAME RVA = thunk & 0x7fffffff; +2 skips the Hint.
                let ibn_rva = (thunk & 0x7fff_ffff) as u32;
                touch_rva_range(image_base, ibn_rva, 2);
                let mut namebuf = [0u8; 96];
                let nlen = read_cstr(image_base, ibn_rva + 2, &mut namebuf);
                resolve_export_addr(
                    dep_base,
                    false,
                    &namebuf[..nlen],
                    0,
                    table,
                    &mut out.status,
                    0,
                    expansion,
                    timing.as_deref_mut(),
                )
            } else {
                // by ordinal.
                let ord = (thunk & 0xffff) as u32;
                resolve_export_addr(
                    dep_base,
                    true,
                    &[],
                    ord,
                    table,
                    &mut out.status,
                    0,
                    expansion,
                    timing.as_deref_mut(),
                )
            };
            if out.status != 0 {
                core::ptr::write_unaligned(
                    iat as *mut u64,
                    nt_ntdll::loader::resolve::BAD_IAT_VALUE,
                );
                out.missing += 1;
                return;
            }
            if addr == 0 {
                core::ptr::write_unaligned(
                    iat as *mut u64,
                    nt_ntdll::loader::resolve::BAD_IAT_VALUE,
                );
                out.missing += 1;
                out.status = if by_ordinal {
                    nt_ntdll::loader::resolve::STATUS_ORDINAL_NOT_FOUND
                } else {
                    nt_ntdll::loader::resolve::STATUS_ENTRYPOINT_NOT_FOUND
                };
                return;
            }
            core::ptr::write_unaligned(iat as *mut u64, addr);
            out.resolved += 1;
            if out.spot_iat_value == 0 {
                out.spot_iat_value = addr;
                out.spot_iat_rva = (iat - image_base) as u32;
            }
            ilt += 8;
            iat += 8;
        }
    }
}

/// Resolve an export **by ordinal** in the mapped PE at `base` → its target RVA (0 if absent).
///
/// # Safety
/// `base` must be a mapped PE image.
#[cfg(target_arch = "x86_64")]
unsafe fn export_rva_by_ordinal(base: u64, ordinal: u32) -> u32 {
    // SAFETY: reading the mapped export directory.
    unsafe {
        let (edir_rva, edir_sz) = data_directory(base, 0);
        if edir_rva == 0 {
            return 0;
        }
        // Force-fault the export dir region first (same per-VSpace lazy-fill fix as export_rva_by_name).
        touch_range(base + edir_rva as u64, edir_sz as u64);
        let ed = base + edir_rva as u64;
        let ordinal_base = rd32(ed, 0x10);
        let number_of_functions = rd32(ed, 0x14);
        let addr_of_functions = rd32(ed, 0x1c) as u64;
        if ordinal < ordinal_base {
            return 0;
        }
        let idx = ordinal - ordinal_base;
        if idx >= number_of_functions {
            return 0;
        }
        rd32(base, addr_of_functions + idx as u64 * 4)
    }
}

/// The export directory `(rva, size)` for the mapped PE at `base` — used to classify a resolved
/// export RVA as a FORWARDER (an RVA that falls INSIDE the export directory is not code/data in the
/// image; it is a `"TARGETDLL.func"` / `"TARGETDLL.#ordinal"` ASCII string to redirect to).
///
/// # Safety
/// `base` must be a mapped PE image.
#[cfg(target_arch = "x86_64")]
unsafe fn export_dir_range(base: u64) -> (u32, u32) {
    // SAFETY: reading the mapped PE headers per the contract.
    unsafe { data_directory(base, 0) } // IMAGE_DIRECTORY_ENTRY_EXPORT = 0
}

/// Is `rva` a FORWARDER for the module at `base`? (RVA inside the export directory range.)
///
/// # Safety
/// `base` must be a mapped PE image.
#[cfg(target_arch = "x86_64")]
unsafe fn is_forwarder(base: u64, rva: u32) -> bool {
    // SAFETY: reading the mapped PE headers per the contract.
    let (edir_rva, edir_sz) = unsafe { export_dir_range(base) };
    edir_sz != 0 && rva >= edir_rva && rva < edir_rva + edir_sz
}

/// Resolve an imported symbol (by name or by ordinal) in the module at `dep_base` to its FINAL
/// ABSOLUTE virtual address, **following forwarders** (`kernel32!GetLastError` → the forwarder string
/// `"ntdll.RtlGetLastWin32Error"` → the concrete `ntdll` export). This is the on-target equivalent of
/// `nt-ntdll::loader::resolve`'s forwarder chain, but over live mapped images + the `MODULE_TABLE`
/// (loading a forwarder-target DLL if not already present, exactly as `LdrpSnapThunk` does).
///
/// Returns the absolute address, or 0 if unresolvable. Structural/target-DLL failures are also
/// reported through `load_status`; the caller classifies a direct missing export by selector kind.
/// `depth` guards a pathological forwarder cycle (real chains are 1-2 hops).
///
/// # Safety
/// `dep_base` must be a mapped PE image; on-target (may load a forwarder-target DLL via syscalls).
#[cfg(target_arch = "x86_64")]
unsafe fn resolve_export_addr(
    dep_base: u64,
    by_ordinal: bool,
    name: &[u8],
    ordinal: u32,
    table: *mut ModuleTable,
    load_status: &mut u32,
    depth: u32,
    expansion: &mut nt_ntdll::loader::reference_graph::ReferenceExpansion<MODULE_TABLE_CAP>,
    mut timing: Option<&mut SnapTiming>,
) -> u64 {
    if depth > 8 {
        if *load_status == 0 {
            *load_status = nt_ntdll::loader::resolve::STATUS_INVALID_IMAGE_FORMAT;
        }
        return 0; // forwarder-cycle / over-deep guard
    }
    // SAFETY: mapped-image export walk per the contract.
    unsafe {
        let rva = if by_ordinal {
            export_rva_by_ordinal(dep_base, ordinal)
        } else {
            export_rva_by_name(dep_base, name)
        };
        if rva == 0 {
            return 0;
        }
        if !is_forwarder(dep_base, rva) {
            // Concrete export — the common case.
            return dep_base + rva as u64;
        }
        // FORWARDER: the RVA points at an ASCII `"TARGETDLL.func"` / `"TARGETDLL.#ordinal"` string.
        // Split on the LAST '.' (api-set names can contain dots; ReactOS ones don't, but be exact).
        let mut fbuf = [0u8; 128];
        let flen = read_cstr(dep_base, rva, &mut fbuf);
        let fwd = &fbuf[..flen];
        let dot = match fwd.iter().rposition(|&c| c == b'.') {
            Some(d) => d,
            None => {
                *load_status = nt_ntdll::loader::resolve::STATUS_INVALID_IMAGE_FORMAT;
                return 0;
            }
        };
        let (mod_part, sym_part) = (&fwd[..dot], &fwd[dot + 1..]);
        if mod_part.is_empty() || sym_part.is_empty() {
            *load_status = nt_ntdll::loader::resolve::STATUS_INVALID_IMAGE_FORMAT;
            return 0;
        }

        // The forwarder's target module goes through the same file-name redirection as any other
        // load (LdrpSnapThunk -> LdrpApplyFileNameRedirection), so it may name an api-set contract.
        let mut target = match LoadName::from_requested(mod_part.iter().map(|&b| u16::from(b))) {
            Ok(target) => target,
            Err(status) => {
                *load_status = status;
                return 0;
            }
        };
        let status = name_redirection::apply(&mut target);
        if status != 0 {
            *load_status = status;
            return 0;
        }

        // Find the forwarder-target module (load it if not already mapped — as LdrpSnapThunk does).
        let mut tbase = (&*table).find_load(&target);
        if tbase == 0 {
            let mut sink = SnapResult::default();
            let outer_forwarder = if let Some(timing) = timing
                .as_deref_mut()
                .filter(|timing| timing.in_root_descriptor())
            {
                timing.begin(
                    SnapPhase::ForwarderDependency,
                    runtime_loader_trace::counter,
                );
                true
            } else {
                false
            };
            let loaded = load_and_snap_dependency(
                &target,
                (&*table).find(b"ntdll"),
                table,
                &mut sink,
                depth + 1,
                expansion,
                timing.as_deref_mut(),
            );
            if let Some(timing) = timing.as_deref_mut().filter(|_| outer_forwarder) {
                timing.end(
                    SnapPhase::ForwarderDependency,
                    runtime_loader_trace::counter,
                );
            }
            tbase = loaded.base;
            if sink.status != 0 {
                if *load_status == 0 {
                    *load_status = sink.status;
                }
                return 0;
            }
        }
        if tbase == 0 {
            return 0;
        }

        // Resolve the target symbol IN the target module — by ordinal (`#123`) or by name — RECURSING
        // (the target may itself be a forwarder).
        if sym_part[0] == b'#' {
            if sym_part.len() == 1 {
                *load_status = nt_ntdll::loader::resolve::STATUS_INVALID_IMAGE_FORMAT;
                return 0;
            }
            let mut ord = 0u32;
            for &c in &sym_part[1..] {
                if !c.is_ascii_digit() {
                    *load_status = nt_ntdll::loader::resolve::STATUS_INVALID_IMAGE_FORMAT;
                    return 0;
                }
                ord = ord * 10 + (c - b'0') as u32;
            }
            resolve_export_addr(
                tbase,
                true,
                &[],
                ord,
                table,
                load_status,
                depth + 1,
                expansion,
                timing,
            )
        } else {
            resolve_export_addr(
                tbase,
                false,
                sym_part,
                0,
                table,
                load_status,
                depth + 1,
                expansion,
                timing,
            )
        }
    }
}

/// Load a DLL by name or path and record it in `table` (the executive maps the image and assigns
/// its base). Issues `NtOpenFile → NtCreateSection(SEC_IMAGE) → NtMapViewOfSection`; returns the
/// mapped base (0 on failure). A relative name is searched through the current load's
/// [`crate::ldr_dll_search`] plan; a name redirected to System32 opens only there. An image found
/// outside the system directories is recorded with its DOS path, its `FullDllName`. The default
/// extension is added only when the final component has none, preserving names such as
/// `winspool.drv`.
///
/// # Safety
/// On-target hosted process under the loader lock; issues real syscalls the executive services.
#[cfg(target_arch = "x86_64")]
unsafe fn load_dependent_dll(name: &LoadName, table: *mut ModuleTable) -> u64 {
    use nt_ntdll::loader::dll_open_name::{self, OpenOutcome};
    use nt_ntdll::loader::dll_search::SearchPlan;
    use nt_ntdll::loader::file_name_redirection::ModuleIdentity;

    let open_name_lc = name.open_name();
    let plan = match name.identity() {
        ModuleIdentity::System32 => SearchPlan::system32(),
        ModuleIdentity::BaseName | ModuleIdentity::Path => {
            match unsafe { crate::ldr_dll_search::current_plan() } {
                Some(plan) => plan,
                None => return 0,
            }
        }
    };
    // NtOpenFile(image) -> NtCreateSection(SEC_IMAGE): rtlp_map_file opens by name, closes the
    // file, and returns the SEC_IMAGE handle until the map attempt consumes it. Each further
    // candidate is tried only after the previous open proved its file absent.
    let found = dll_open_name::search(open_name_lc, &plan, |nt_path| {
        let Ok(length) = u16::try_from(nt_path.len() * 2) else {
            return OpenOutcome::Failed;
        };
        let mut us = UnicodeString::default();
        us.length = length;
        us.maximum_length = length;
        us.buffer = nt_path.as_ptr() as u64;
        // SAFETY: on-target; us points at the candidate name, alive for the call.
        match unsafe { rtlp_map_file(core::ptr::addr_of!(us) as *const u8, 0x40) } {
            Ok(section) => OpenOutcome::Opened(section),
            Err(error) if dll_open_name::is_definitive_miss(error.stage, error.status) => {
                OpenOutcome::Absent
            }
            Err(_) => OpenOutcome::Failed,
        }
    });
    let Some(found) = found else {
        return 0;
    };
    let section = found.opened;
    // The module table keeps identities as lowercase ASCII; a found path it cannot hold fails
    // the load rather than recording the image under another name.
    let mut module_path = [0u8; MODULE_PATH_CAP];
    let module_path_len = match &found.dos_path {
        Some(dos_path) if name.identity() == ModuleIdentity::BaseName => {
            if dos_path.len() > MODULE_PATH_CAP || dos_path.iter().any(|&unit| unit > 0x7f) {
                unsafe { syscall4(SSN_NT_CLOSE, section, 0, 0, 0) };
                return 0;
            }
            for (slot, &unit) in module_path.iter_mut().zip(dos_path) {
                *slot = (unit as u8).to_ascii_lowercase();
            }
            dos_path.len()
        }
        _ => {
            let path = name.module_path();
            module_path[..path.len()].copy_from_slice(path);
            path.len()
        }
    };

    let load = match unsafe { dll_relocation::DllLoad::reserve(open_name_lc) } {
        Ok(load) => load,
        Err(_) => {
            unsafe { syscall4(SSN_NT_CLOSE, section, 0, 0, 0) };
            return 0;
        }
    };

    let Ok(base_address) = (unsafe { map_section(section, load, 0) }) else {
        return 0;
    };
    unsafe { (&mut *table).push(name.key(), &module_path[..module_path_len], base_address) };
    base_address
}

/// Map the image `nt_path` for data and code access, relocated to where it is. `zero_bits` limits
/// that address. The image does not become a loaded module; `key` names its view.
///
/// # Safety
/// On-target hosted process under the loader lock or before a second thread exists.
#[cfg(target_arch = "x86_64")]
pub(crate) unsafe fn map_image(nt_path: &[u16], key: &[u8], zero_bits: u64) -> Result<u64, u32> {
    let mut name = UnicodeString::default();
    name.length = (nt_path.len() * 2) as u16;
    name.maximum_length = name.length;
    name.buffer = nt_path.as_ptr() as u64;
    let section = unsafe { rtlp_map_file(core::ptr::addr_of!(name) as *const u8, 0x40) }
        .map_err(|error| error.status)?;
    match unsafe { dll_relocation::DllLoad::reserve(key) } {
        Ok(load) => unsafe { map_section(section, load, zero_bits) },
        Err(status) => {
            unsafe { syscall4(SSN_NT_CLOSE, section, 0, 0, 0) };
            Err(status)
        }
    }
}

/// Map an image section, close it and relocate the view.
///
/// # Safety
/// `section` is an image section handle this call consumes.
#[cfg(target_arch = "x86_64")]
unsafe fn map_section(
    section: u64,
    load: dll_relocation::DllLoad,
    zero_bits: u64,
) -> Result<u64, u32> {
    // NtMapViewOfSection(Section, NtCurrentProcess(), &BaseAddress, ZeroBits, CommitSize=0,
    //                    &SectionOffset=NULL, &ViewSize, InheritDisposition=1, AllocationType=0,
    //                    Protect=PAGE_EXECUTE_READ). The canonical image mapper supplies the base
    // and extent; the in-process loader, not the kernel, applies any required relocation.
    let mut base_address: u64 = 0;
    let mut view_size: u64 = 0;
    // SAFETY: on-target syscall; stack-local out-params.
    let st = unsafe {
        syscall_map_view(
            section,
            NT_CURRENT_PROCESS,
            core::ptr::addr_of_mut!(base_address) as u64,
            zero_bits,
            0,
            0,
            core::ptr::addr_of_mut!(view_size) as u64,
            1,    // ViewShare
            0,    // AllocationType
            0x20, // PAGE_EXECUTE_READ
        )
    };
    unsafe { syscall4(SSN_NT_CLOSE, section, 0, 0, 0) };
    if (st as i32) < 0 {
        report_file_map_failure(
            nt_ntdll::loader::file_map_failure::FileMapFailureStage::MapView,
            st as u32,
        );
    }
    unsafe { load.finish(base_address, view_size, st as u32) }?;
    Ok(base_address)
}

/// Return an existing dependency or complete one retained failed import transaction in place.
/// A failed mapping remains registered because the executive cannot safely unmap it yet; retrying
/// that exact base avoids duplicate mappings and preserves the loader entry's owned state.
#[cfg(target_arch = "x86_64")]
#[derive(Copy, Clone)]
struct DependencySnap {
    base: u64,
    increment_existing_reference: bool,
}

#[cfg(target_arch = "x86_64")]
struct ImportReferenceLedgerBox {
    ptr: *mut nt_ntdll::loader::lifecycle::ImportReferenceLedger<MODULE_TABLE_CAP>,
}

#[cfg(target_arch = "x86_64")]
impl ImportReferenceLedgerBox {
    unsafe fn new() -> Result<Self, u32> {
        let size = core::mem::size_of::<
            nt_ntdll::loader::lifecycle::ImportReferenceLedger<MODULE_TABLE_CAP>,
        >();
        let ptr = unsafe { crate::process_heap_alloc(size) }
            as *mut nt_ntdll::loader::lifecycle::ImportReferenceLedger<MODULE_TABLE_CAP>;
        if ptr.is_null() {
            return Err(STATUS_NO_MEMORY as u32);
        }
        unsafe {
            core::ptr::write(
                ptr,
                nt_ntdll::loader::lifecycle::ImportReferenceLedger::new(),
            );
        }
        Ok(Self { ptr })
    }

    fn as_ref(&self) -> &nt_ntdll::loader::lifecycle::ImportReferenceLedger<MODULE_TABLE_CAP> {
        unsafe { &*self.ptr }
    }

    fn as_mut(
        &mut self,
    ) -> &mut nt_ntdll::loader::lifecycle::ImportReferenceLedger<MODULE_TABLE_CAP> {
        unsafe { &mut *self.ptr }
    }
}

#[cfg(target_arch = "x86_64")]
impl Drop for ImportReferenceLedgerBox {
    fn drop(&mut self) {
        if !self.ptr.is_null() {
            let _ = unsafe { crate::process_heap_free(self.ptr.cast::<u8>()) };
        }
    }
}

#[cfg(target_arch = "x86_64")]
unsafe fn load_and_snap_dependency(
    name: &LoadName,
    ntdll_base: u64,
    table: *mut ModuleTable,
    out: &mut SnapResult,
    depth: u32,
    expansion: &mut nt_ntdll::loader::reference_graph::ReferenceExpansion<MODULE_TABLE_CAP>,
    mut timing: Option<&mut SnapTiming>,
) -> DependencySnap {
    let existing = unsafe { (&*table).find_load(name) };
    if existing != 0 {
        return DependencySnap {
            base: existing,
            increment_existing_reference: true,
        };
    }
    let retained = unsafe { (&*table).find_any_load(name) };
    let base = if retained != 0 {
        retained
    } else {
        if let Some(timing) = timing.as_deref_mut() {
            timing.begin_dependency_work(DependencyPhase::Map, runtime_loader_trace::counter);
        }
        let loaded = unsafe { load_dependent_dll(name, table) };
        if let Some(timing) = timing.as_deref_mut() {
            timing.end_dependency_work(DependencyPhase::Map, runtime_loader_trace::counter);
        }
        if loaded == 0 {
            name_redirection::report_load_failure(
                name.open_name(),
                name.open_name(),
                nt_ntdll::loader::resolve::STATUS_DLL_NOT_FOUND,
            );
            if out.status == 0 {
                out.status = nt_ntdll::loader::resolve::STATUS_DLL_NOT_FOUND;
            }
            return DependencySnap {
                base: 0,
                increment_existing_reference: false,
            };
        }
        loaded
    };
    if let Some(timing) = timing.as_deref_mut() {
        timing.begin_dependency_work(DependencyPhase::Prepare, runtime_loader_trace::counter);
    }
    let status = unsafe { add_runtime_ldr_module(base, name.key()) };
    if let Some(timing) = timing.as_deref_mut() {
        timing.end_dependency_work(DependencyPhase::Prepare, runtime_loader_trace::counter);
    }
    if status != 0 {
        if out.status == 0 {
            out.status = status;
        }
        return DependencySnap {
            base: 0,
            increment_existing_reference: false,
        };
    }
    // The outer dependency span owns this subtree; descendants only report map and preparation.
    unsafe { snap_module(base, ntdll_base, table, out, depth, expansion, timing) };
    if out.status == 0 {
        DependencySnap {
            base,
            increment_existing_reference: false,
        }
    } else {
        DependencySnap {
            base: 0,
            increment_existing_reference: false,
        }
    }
}

#[cfg(target_arch = "x86_64")]
unsafe fn publish_import_reference_edges(
    import_edges: &nt_ntdll::loader::lifecycle::ImportReferenceLedger<MODULE_TABLE_CAP>,
    expansion: &mut nt_ntdll::loader::reference_graph::ReferenceExpansion<MODULE_TABLE_CAP>,
) -> u32 {
    let count_ptrs = core::ptr::addr_of_mut!(IMPORT_REFERENCE_COUNT_PTRS).cast::<u64>();
    let next_counts = core::ptr::addr_of_mut!(IMPORT_REFERENCE_NEXT_COUNTS).cast::<u16>();
    let mut acquisitions = nt_ntdll::loader::lifecycle::ReferenceReleaseLedger::new();
    if let Err(status) = expansion.collect_imports(
        &mut NativeReferenceGraph {
            table: core::ptr::addr_of!(MODULE_TABLE),
        },
        import_edges,
        &mut acquisitions,
    ) {
        return status;
    }

    // Preflight deferred weights as well as live counts before publishing either.
    let mut pending_after =
        unsafe { (&*core::ptr::addr_of!(PENDING_IMPORT_REFERENCE_INCREMENTS)).clone() };
    let mut planned = 0usize;
    for reference in acquisitions.as_slice() {
        if unsafe { ldr_entry_for_base(reference.base) } == 0 {
            if !pending_after.record_many(reference.base, reference.releases) {
                return STATUS_NO_MEMORY as u32;
            }
            continue;
        }
        let (count_ptr, next) = match unsafe {
            crate::exports::ldr_plan_module_references(reference.base, false, reference.releases)
        } {
            Ok(plan) => plan,
            Err(status) => return status,
        };
        unsafe {
            core::ptr::write(count_ptrs.add(planned), count_ptr as u64);
            core::ptr::write(next_counts.add(planned), next);
        }
        planned += 1;
    }
    for index in 0..planned {
        unsafe {
            let count_ptr = core::ptr::read(count_ptrs.add(index)) as *mut u16;
            let next = core::ptr::read(next_counts.add(index));
            core::ptr::write_unaligned(count_ptr, next);
        }
    }
    unsafe { *core::ptr::addr_of_mut!(PENDING_IMPORT_REFERENCE_INCREMENTS) = pending_after };
    0
}
#[cfg(target_arch = "x86_64")]
unsafe fn publish_pending_import_reference_edges() -> u32 {
    let count_ptrs = core::ptr::addr_of_mut!(IMPORT_REFERENCE_COUNT_PTRS).cast::<u64>();
    let next_counts = core::ptr::addr_of_mut!(IMPORT_REFERENCE_NEXT_COUNTS).cast::<u16>();
    let pending_len = {
        let pending = unsafe { &*core::ptr::addr_of!(PENDING_IMPORT_REFERENCE_INCREMENTS) };
        let pending_len = pending.as_slice().len();
        if pending_len == 0 {
            return 0;
        }
        for (index, reference) in pending.as_slice().iter().enumerate() {
            let entry = unsafe { ldr_entry_for_base(reference.base) };
            if entry == 0 {
                return 0xC000_000D; // STATUS_INVALID_PARAMETER
            }
            let count_ptr = (entry + 0x6C) as *mut u16;
            let load_count = unsafe { core::ptr::read_unaligned(count_ptr) };
            unsafe {
                core::ptr::write(count_ptrs.add(index), count_ptr as u64);
                core::ptr::write(
                    next_counts.add(index),
                    nt_ntdll::loader::lifecycle::plan_reference_add_many(
                        load_count,
                        false,
                        reference.releases,
                    ),
                );
            }
        }
        pending_len
    };
    let mut index = 0usize;
    while index < pending_len {
        unsafe {
            let count_ptr = core::ptr::read(count_ptrs.add(index)) as *mut u16;
            let next = core::ptr::read(next_counts.add(index));
            core::ptr::write_unaligned(count_ptr, next);
        }
        index += 1;
    }
    unsafe {
        PENDING_IMPORT_REFERENCE_INCREMENTS =
            nt_ntdll::loader::lifecycle::ReferenceReleaseLedger::new();
    }
    0
}

/// `NtMapViewOfSection` — a dedicated 10-arg caller (its arity exceeds syscall8's 8). Uses the same
/// register/stack ABI: a1..a4 → R10/RDX/R8/R9, a5..a10 → `[rsp+0x28..0x50]`.
///
/// # Safety
/// On-target hosted-process syscall; out-param pointers must be valid.
#[cfg(all(target_arch = "x86_64", not(feature = "native_transport")))]
#[inline]
#[allow(clippy::too_many_arguments)]
unsafe fn syscall_map_view(
    section: u64,
    process: u64,
    base_address: u64,
    zero_bits: u64,
    commit_size: u64,
    section_offset: u64,
    view_size: u64,
    inherit: u64,
    alloc_type: u64,
    protect: u64,
) -> u64 {
    let status: u64;
    // SAFETY: a hosted-process syscall trap serviced by the executive.
    unsafe {
        core::arch::asm!(
            "sub rsp, 0x58",
            "mov qword ptr [rsp+0x28], {a5}",
            "mov qword ptr [rsp+0x30], {a6}",
            "mov qword ptr [rsp+0x38], {a7}",
            "mov qword ptr [rsp+0x40], {a8}",
            "mov qword ptr [rsp+0x48], {a9}",
            "mov qword ptr [rsp+0x50], {a10}",
            "mov r10, {a1}",
            "mov rdx, {a2}",
            "mov r8,  {a3}",
            "mov r9,  {a4}",
            "mov eax, {ssn:e}",
            "syscall",
            "add rsp, 0x58",
            ssn = in(reg) SSN_NT_MAP_VIEW_OF_SECTION,
            a1 = in(reg) section, a2 = in(reg) process, a3 = in(reg) base_address, a4 = in(reg) zero_bits,
            a5 = in(reg) commit_size, a6 = in(reg) section_offset, a7 = in(reg) view_size,
            a8 = in(reg) inherit, a9 = in(reg) alloc_type, a10 = in(reg) protect,
            out("rax") status,
            out("rcx") _, out("r11") _, out("r10") _, out("r8") _, out("r9") _,
            clobber_abi("system"),
        );
    }
    status
}

/// `NtMapViewOfSection` over the NATIVE seL4-Call transport (10 args). MR0=SSN, MR1=rsp, MR2=a1,
/// MR3=a2, MR4=a3, MR5=a4 (IPC buffer), a5..a10 on the stack `[rsp+0x28..0x50]` (read by the
/// executive via its mirror) — identical stack layout to the trap path, so the executive's handler
/// (which reads a5+ from the stack) is unchanged.
///
/// # Safety
/// On-target hosted-process syscall.
#[cfg(all(target_arch = "x86_64", feature = "native_transport"))]
#[inline]
#[allow(clippy::too_many_arguments)]
unsafe fn syscall_map_view(
    section: u64,
    process: u64,
    base_address: u64,
    zero_bits: u64,
    commit_size: u64,
    section_offset: u64,
    view_size: u64,
    inherit: u64,
    alloc_type: u64,
    protect: u64,
) -> u64 {
    // SAFETY: forward all ten arguments to the generated native Windows-ABI entry.
    unsafe {
        native_map_view(
            section,
            process,
            base_address,
            zero_bits,
            [
                commit_size,
                section_offset,
                view_size,
                inherit,
                alloc_type,
                protect,
            ],
        )
    }
}

/// Initialize the current process heap, import graph, loader lists, TLS and DLL attachments.
/// Returns the actual import-snap result after successful initialization.
///
/// # Safety
/// On-target only; `image_base` and `ntdll_base` are mapped PE images in the current process.
#[cfg(target_arch = "x86_64")]
pub unsafe fn ldrp_drive(image_base: u64, ntdll_base: u64, startup_reserved: u64) -> SnapResult {
    // Record the EXE base for RtlLookupFunctionEntry (the EXE is NOT in MODULE_TABLE, which holds
    // only dependencies). The SEH unwinder must cover a fault PC in the EXE's own code too.
    // SAFETY: single-threaded loader; written once before any thread that reads it.
    unsafe {
        EXE_BASE = image_base;
    }
    // RtlCreateUserProcess copies a de-normalized (self-relative) parameters block into the child.
    // Real ntdll normalizes it before loader initialization exposes ImagePathName, CommandLine, and
    // the other embedded strings to import resolution or DLL_PROCESS_ATTACH. Our trampoline enters
    // this loader directly, so perform that startup step here. Boot-created processes already carry
    // normalized parameters; RtlNormalizeProcessParams is idempotent for them.
    // SAFETY: gs:[0x60] is the live PEB and the executive maps Peb->ProcessParameters before entry.
    unsafe {
        let peb: u64;
        core::arch::asm!("mov {}, gs:[0x60]", out(reg) peb, options(nostack, preserves_flags));
        if peb != 0 {
            let parameters = core::ptr::read_unaligned((peb + 0x20) as *const u64);
            if parameters != 0 {
                crate::exports::rtl_normalize_process_params(parameters as *mut core::ffi::c_void);
                // A process created outside its parent's console group starts its own.
                let parameters =
                    &mut *(parameters as *mut nt_ntdll_layout::RtlUserProcessParameters);
                if parameters.process_group_id == 0 {
                    parameters.process_group_id = (*current_teb()).client_id.unique_process as u32;
                }
            }
        }
    }
    // (1) Process heap — install it so `alloc` works for any engine code that needs it, AND publish
    // its base into `Peb->ProcessHeap` (x64 PEB+0x30). Real ntdll's LdrpInitializeProcess sets
    // `Peb->ProcessHeap = RtlCreateHeap(...)`; kernel32's `GetProcessHeap()` returns exactly that
    // field. msvcrt's DllMain `_heap_init` calls `GetProcessHeap()` and, if NULL, returns FALSE →
    // its whole CRT process-attach bails BEFORE setting `_acmdln = strdup(GetCommandLineA())`, so
    // winlogon's later `__getmainargs → _setargv → strlen(_acmdln=NULL)` NULL-derefs. Publishing the
    // heap base here makes GetProcessHeap non-NULL → msvcrt's attach completes → `_acmdln` set.
    // SAFETY: on-target syscall + gs:[0x60] = PEB (byte-exact x64 layout).
    let Some((heap, heap_base)) = (unsafe { create_process_heap() }) else {
        unsafe {
            crate::exports::rtl_raise_status(STATUS_NO_MEMORY as u32);
            core::hint::unreachable_unchecked();
        }
    };
    if !crate::install_process_heap(heap) {
        unsafe {
            crate::exports::rtl_raise_status(STATUS_NO_MEMORY as u32);
            core::hint::unreachable_unchecked();
        }
    }
    unsafe {
        let peb: u64;
        core::arch::asm!("mov {}, gs:[0x60]", out(reg) peb, options(nostack, preserves_flags));
        if peb != 0 {
            core::ptr::write_volatile((peb + 0x30) as *mut u64, heap_base); // Peb->ProcessHeap
        }
    }
    unsafe {
        let peb: u64;
        core::arch::asm!("mov {}, gs:[0x60]", out(reg) peb, options(nostack, preserves_flags));
        let status = crate::exports::ldr_publish_process_locks(peb);
        if status != 0 {
            crate::exports::rtl_raise_status(status);
            core::hint::unreachable_unchecked();
        }
    }
    let _loader_lock = match unsafe { crate::exports::acquire_loader_lock() } {
        Ok(guard) => guard,
        Err(status) => unsafe {
            crate::exports::rtl_raise_status(status);
            core::hint::unreachable_unchecked()
        },
    };
    // (2) BUILD `PEB->Ldr` (PEB+0x18) — the three circularly-linked LDR_DATA_TABLE_ENTRY lists —
    // with the EXE (list entry 0) and ntdll, and create the process activation context from the
    // EXE's manifest. Real ntdll's LdrpInitializeProcess does both before it walks the EXE's
    // imports: the walk consults that context, so an import of a side-by-side assembly's DLL
    // (`comctl32.dll` under a Common-Controls 6.0 dependency) loads the WinSxS copy. Every
    // dependency the walk maps is linked into the lists as it loads. Hosted code (kernel32's
    // GetModuleFileNameW / LdrGetDllHandle, WinDbg) walks them.
    // SAFETY: single-threaded loader; MODULE_TABLE holds mapped images; the process heap is installed.
    let ldr_status = unsafe {
        let table = core::ptr::addr_of_mut!(MODULE_TABLE);
        (&mut *table).insert(b"ntdll", ntdll_base);
        (&mut *table).set_imports_ready(ntdll_base);
        build_peb_ldr(table, image_base)
    };
    if ldr_status != 0 {
        drop(_loader_lock);
        unsafe {
            crate::exports::rtl_raise_status(ldr_status);
            core::hint::unreachable_unchecked()
        }
    }
    // Snap the executable's imports and recursively load its dependencies. Those of a 32-bit
    // executable are the 32-bit loader's work.
    // SAFETY: on-target mapped-image walk + IAT write + dependent-DLL load syscalls.
    let out = if crate::wow64_process::is_wow64() {
        SnapResult::default()
    } else {
        unsafe { snap_all_imports(image_base, ntdll_base) }
    };
    if out.status != 0 {
        drop(_loader_lock);
        unsafe {
            crate::exports::rtl_raise_status(out.status);
            core::hint::unreachable_unchecked()
        }
    }
    let import_reference_status = unsafe { publish_pending_import_reference_edges() };
    if import_reference_status != 0 {
        drop(_loader_lock);
        unsafe {
            crate::exports::rtl_raise_status(import_reference_status);
            core::hint::unreachable_unchecked()
        }
    }
    let tls_status =
        unsafe { initialize_process_static_tls(image_base, core::ptr::addr_of!(MODULE_TABLE)) };
    if tls_status != 0 {
        drop(_loader_lock);
        unsafe {
            crate::exports::rtl_raise_status(tls_status);
            core::hint::unreachable_unchecked()
        }
    }
    // (2.6) BATCH 42 — LIVE SEH self-test: validate the REAL RtlLookupFunctionEntry +
    // RtlVirtualUnwind against our own compiled `.pdata`/`.xdata` (proves the live table walk +
    // unwind-code interpretation on real hardware). Run ONCE (first hosted process). Prints one
    // `[seh-selftest]` line to serial; non-fatal (only reads + unwinds a synthetic frame).
    // SAFETY: MODULE_TABLE holds our mapped ntdll; the self-test only captures + unwinds.
    unsafe {
        if !SEH_SELFTEST_DONE {
            SEH_SELFTEST_DONE = true;
            crate::seh::run_selftest();
        }
    }
    if !crate::wow64_process::is_wow64() {
        // SAFETY: the process is loaded and has its static TLS.
        unsafe { crate::debugger_stop::stop_for_debugger() };
    }
    // (3) Run DLL_PROCESS_ATTACH for every dependent DLL (the live LdrpRunInitializeRoutines seam).
    // kernel32's DllMain runs InitCommandLines() so GetCommandLineA is non-NULL — winlogon's msvcrt
    // CRT startup does strdup(GetCommandLineA()), which strlen(NULL)-faults without this.
    // SAFETY: single-threaded loader; MODULE_TABLE holds mapped, snapped DLL images.
    unsafe {
        let status = run_process_attach(core::ptr::addr_of_mut!(MODULE_TABLE), startup_reserved);
        if status != 0 {
            drop(_loader_lock);
            crate::exports::rtl_raise_status(status);
            core::hint::unreachable_unchecked();
        }
    }
    out
}

/// Snap `image_base`'s FULL import table (all descriptors) against OUR ntdll + any dependent DLLs,
/// recursively — the real `LdrpWalkImportDescriptor`. For each descriptor:
///   * `ntdll` → resolve against `ntdll_base` (OUR export table, already mapped).
///   * any OTHER DLL → LOAD it (NtOpenFile → NtCreateSection(SEC_IMAGE) → NtMapViewOfSection; the
///     executive assigns its fixed base), recursively snap ITS imports, then snap this descriptor
///     against the loaded DLL's exports.
/// A `ModuleTable` de-dupes loads (name → base) so a diamond / repeat dependency maps once + recursion
/// terminates. Returns the aggregate [`SnapResult`] (for the boot-log proof).
///
/// # Safety
/// On-target; `image_base`/`ntdll_base` are mapped PE images in this VSpace.
#[cfg(target_arch = "x86_64")]
pub unsafe fn snap_all_imports(image_base: u64, ntdll_base: u64) -> SnapResult {
    let mut out = SnapResult::default();
    let mut expansion = nt_ntdll::loader::reference_graph::ReferenceExpansion::new();
    // SAFETY: single-threaded loader context — MODULE_TABLE is touched only on the main thread while
    // LdrpInitialize runs (no other thread exists yet). The recursive helper honours the contract.
    unsafe {
        let table = core::ptr::addr_of_mut!(MODULE_TABLE);
        (&mut *table).insert(b"ntdll", ntdll_base);
        (&mut *table).set_imports_ready(ntdll_base);
        // The static imports search the process's default DLL path, computed once.
        match crate::ldr_dll_search::current_plan() {
            Some(plan) => crate::ldr_dll_search::with_plan(plan, || {
                snap_module(image_base, ntdll_base, table, &mut out, 0, &mut expansion, None)
            }),
            None => snap_module(image_base, ntdll_base, table, &mut out, 0, &mut expansion, None),
        }
    }
    out
}

/// The recursive per-module snap (see [`snap_all_imports`]). `depth` guards against a pathological
/// import cycle (real import graphs are acyclic module-wise; the guard is belt-and-braces).
///
/// # Safety
/// On-target; `image_base`/`ntdll_base` mapped PE images.
#[cfg(target_arch = "x86_64")]
unsafe fn snap_module(
    image_base: u64,
    ntdll_base: u64,
    table: *mut ModuleTable,
    out: &mut SnapResult,
    depth: u32,
    expansion: &mut nt_ntdll::loader::reference_graph::ReferenceExpansion<MODULE_TABLE_CAP>,
    mut timing: Option<&mut SnapTiming>,
) {
    if out.status != 0 {
        unsafe { (&mut *table).set_imports_failed(image_base) };
        return;
    }
    if depth as usize >= MODULE_GRAPH_DEPTH_LIMIT {
        if out.status == 0 {
            out.status = 0xC000_0001; // STATUS_UNSUCCESSFUL
        }
        unsafe { (&mut *table).set_imports_failed(image_base) };
        return; // corrupt graph: a simple path cannot exceed the table's unique-module capacity
    }
    if unsafe { (&*table).imports_ready(image_base) } {
        return;
    }
    // This fresh snap accounts for its own imports. Later incoming edges still increment
    // its count, but must not expand those imports again within the same load operation.
    if let Err(status) = expansion.mark_snapped(image_base) {
        out.status = status;
        unsafe { (&mut *table).set_imports_failed(image_base) };
        return;
    }
    unsafe { (&mut *table).begin_imports(image_base) };
    let mut imports_ready = ModuleImportsReadyGuard {
        table,
        base: image_base,
        committed: false,
    };
    let mut activation_frame = [0u64; 7];
    let _activation_context =
        match unsafe { ModuleActivationContextGuard::enter(image_base, &mut activation_frame) } {
            Ok(guard) => guard,
            Err(status) => {
                if out.status == 0 {
                    out.status = status;
                }
                return;
            }
        };
    let mut import_edges = match unsafe { ImportReferenceLedgerBox::new() } {
        Ok(import_edges) => import_edges,
        Err(status) => {
            out.status = status;
            return;
        }
    };
    // SAFETY: reading the mapped import directory + writing the mapped RW IAT per the contract.
    unsafe {
        let (idir_rva, idir_sz) = data_directory(image_base, 1); // IMAGE_DIRECTORY_ENTRY_IMPORT = 1
        if idir_rva != 0 {
            touch_rva_range(image_base, idir_rva, idir_sz as u64);
            let mut desc = image_base + idir_rva as u64;
            let mut descriptor = 0usize;
            loop {
                touch_range(desc, 20);
                let oft = rd32(desc, 0); // OriginalFirstThunk (ILT) RVA
                let name_rva = rd32(desc, 12); // Name RVA
                let ft = rd32(desc, 16); // FirstThunk (IAT) RVA
                if name_rva == 0 && ft == 0 {
                    break; // terminator
                }
                let ilt_rva = if oft != 0 { oft } else { ft };

                // Resolve this dependency's base: ntdll / an already-loaded module / load it now.
                // The name first goes through file-name redirection under this module's
                // activation context (LdrpLoadImportModule), so an api-set contract names its
                // host and a side-by-side assembly's DLL names its WinSxS copy.
                let imported = import_load_name(image_base, name_rva);
                let dep_name = imported.and_then(|mut name| match name_redirection::apply(&mut name) {
                    0 => Ok(name),
                    status => Err(status),
                });
                let dep_name = match dep_name {
                    Ok(name) => name,
                    Err(status) => {
                        if let Ok(imported) = imported {
                            name_redirection::report_load_failure(
                                imported.open_name(),
                                imported.open_name(),
                                status,
                            );
                        }
                        core::ptr::write_unaligned(
                            (image_base + ft as u64) as *mut u64,
                            nt_ntdll::loader::resolve::BAD_IAT_VALUE,
                        );
                        out.missing += 1;
                        out.status = status;
                        return;
                    }
                };
                let mut dep_base = (&*table).find_load(&dep_name);
                let newly_redirected = dep_base == 0;
                let mut edge = DependencySnap {
                    base: dep_base,
                    increment_existing_reference: dep_base != 0,
                };
                if dep_base == 0 {
                    if let Some(timing) = timing.as_deref_mut().filter(|_| depth == 0) {
                        timing.begin(SnapPhase::Dependency, runtime_loader_trace::counter);
                    }
                    edge = load_and_snap_dependency(
                        &dep_name,
                        ntdll_base,
                        table,
                        out,
                        depth + 1,
                        expansion,
                        timing.as_deref_mut(),
                    );
                    if let Some(timing) = timing.as_deref_mut().filter(|_| depth == 0) {
                        timing.end(SnapPhase::Dependency, runtime_loader_trace::counter);
                    }
                    dep_base = edge.base;
                    if out.status != 0 {
                        if let Ok(imported) = imported {
                            if imported.open_name() != dep_name.open_name() {
                                name_redirection::report_load_failure(
                                    imported.open_name(),
                                    dep_name.open_name(),
                                    out.status,
                                );
                            }
                        }
                        core::ptr::write_unaligned(
                            (image_base + ft as u64) as *mut u64,
                            nt_ntdll::loader::resolve::BAD_IAT_VALUE,
                        );
                        out.missing += 1;
                        return;
                    }
                }
                if newly_redirected {
                    if let Ok(imported) = imported {
                        name_redirection::report_redirected_load(
                            imported.open_name(),
                            dep_name.open_name(),
                            out.status,
                            dep_base,
                        );
                    }
                }
                // Remember a binding the base name alone would not reproduce (a second module
                // with the same base name was loaded first).
                if dep_base != 0
                    && (&*table).find(dep_name.key()) != dep_base
                    && !(&mut *table).record_redirected_import(image_base, descriptor, dep_base)
                {
                    core::ptr::write_unaligned(
                        (image_base + ft as u64) as *mut u64,
                        nt_ntdll::loader::resolve::BAD_IAT_VALUE,
                    );
                    out.missing += 1;
                    out.status = STATUS_NO_MEMORY as u32;
                    return;
                }
                descriptor += 1;
                if dep_base != 0 {
                    if let Some(timing) = timing.as_deref_mut().filter(|_| depth == 0) {
                        timing.begin(SnapPhase::Descriptor, runtime_loader_trace::counter);
                    }
                    snap_descriptor_against(
                        image_base,
                        ilt_rva,
                        ft,
                        dep_base,
                        table,
                        out,
                        expansion,
                        timing.as_deref_mut(),
                    );
                    if let Some(timing) = timing.as_deref_mut().filter(|_| depth == 0) {
                        timing.end(SnapPhase::Descriptor, runtime_loader_trace::counter);
                    }
                    if out.status != 0 {
                        return;
                    }
                    if !import_edges
                        .as_mut()
                        .record(dep_base, edge.increment_existing_reference)
                    {
                        out.status = STATUS_NO_MEMORY as u32;
                        return;
                    }
                } else {
                    // A required dependency could not be mapped. Poison the first callable slot and
                    // fail the transaction; publishing a raw ILT value here turns a loader error into
                    // a later low-address instruction-fetch fault.
                    core::ptr::write_unaligned(
                        (image_base + ft as u64) as *mut u64,
                        nt_ntdll::loader::resolve::BAD_IAT_VALUE,
                    );
                    out.missing += 1;
                    out.status = nt_ntdll::loader::resolve::STATUS_DLL_NOT_FOUND;
                    return;
                }
                desc += 20;
            }
        }
        if out.status != 0 {
            return;
        }
        if out.status == 0 {
            let reference_status = publish_import_reference_edges(import_edges.as_ref(), expansion);
            if reference_status != 0 {
                out.status = reference_status;
                return;
            }
            imports_ready.commit();
        }
    }
}

// ---------------------------------------------------------------------------------------------
// BATCH 15 — build + maintain `PEB->Ldr` (the three LDR_DATA_TABLE_ENTRY module lists).
//
// Real ntdll's LdrpInitializeProcess allocates a PEB_LDR_DATA + one LDR_DATA_TABLE_ENTRY per loaded
// module and threads them into three circular doubly-linked lists (InLoadOrder / InMemoryOrder /
// InInitializationOrder), then sets `Peb->Ldr` (PEB+0x18). Hosted code walks these: kernel32's
// GetModuleFileNameW(NULL) follows `Peb->Ldr->InLoadOrderModuleList` to find the entry whose DllBase
// matches; WinDbg's `!peb` reads them; LdrGetDllHandle walks them. Without them `Peb->Ldr` is NULL
// and the walk derefs NULL+0x10 (the kernel32+0xff13 wall).
//
// We build them IN-PROCESS from MODULE_TABLE (+ the EXE base), over a process-lifetime page region
// (bump-allocated so the entry VAs are persistent — a runtime LdrLoadDll appends another entry and
// re-threads). The circular link math is `nt_ntdll::loader::peb::circular_links` (the SAME
// host-tested primitive the model `build_ldr` uses) — link math authored + tested once.
//
// x64 LDR_DATA_TABLE_ENTRY field offsets (nt-ntdll-layout static-asserts):
//   InLoadOrderLinks@0x00, InMemoryOrderLinks@0x10, InInitializationOrderLinks@0x20,
//   DllBase@0x30, EntryPoint@0x38, SizeOfImage@0x40, FullDllName@0x48 (UNICODE_STRING),
//   BaseDllName@0x58, Flags@0x68, LoadCount@0x6C, TlsIndex@0x6E.
// PEB_LDR_DATA: Length@0x00, Initialized@0x04, SsHandle@0x08, InLoadOrderModuleList@0x10,
//   InMemoryOrderModuleList@0x20, InInitializationOrderModuleList@0x30.
// UNICODE_STRING: Length@0x00(u16), MaximumLength@0x02(u16), Buffer@0x08(ptr).
// ---------------------------------------------------------------------------------------------

/// Size of one `LDR_DATA_TABLE_ENTRY`, rounded up to 16 bytes. The native tail includes
/// `EntryPointActivationContext@0x88` and `PatchInformation@0x90`.
#[cfg(target_arch = "x86_64")]
const LDR_ENTRY_SIZE: u64 =
    (core::mem::size_of::<nt_ntdll_layout::LdrDataTableEntry>() as u64 + 15) & !15;

#[cfg(target_arch = "x86_64")]
struct ModuleActivationContextGuard<'a> {
    frame: *mut c_void,
    _storage: PhantomData<&'a mut [u64; 7]>,
}

#[cfg(target_arch = "x86_64")]
impl<'a> ModuleActivationContextGuard<'a> {
    unsafe fn enter(base: u64, storage: &'a mut [u64; 7]) -> Result<Self, u32> {
        let context = unsafe { crate::exports::ldr_entry_activation_context_for_base(base) };
        if context.is_null() {
            return Ok(Self {
                frame: core::ptr::null_mut(),
                _storage: PhantomData,
            });
        }
        storage.fill(0);
        storage[0] = core::mem::size_of_val(storage) as u64;
        storage[1] = nt_ntdll::rtl::activation::CALLER_FRAME_FORMAT_WHISTLER as u64;
        let frame = unsafe {
            crate::exports::rtl_activate_activation_context_unsafe_fast(
                storage.as_mut_ptr().cast(),
                context,
            )
        };
        if frame.is_null() {
            Err(STATUS_NO_MEMORY as u32)
        } else {
            Ok(Self {
                frame: storage.as_mut_ptr().cast(),
                _storage: PhantomData,
            })
        }
    }
}

#[cfg(target_arch = "x86_64")]
impl Drop for ModuleActivationContextGuard<'_> {
    fn drop(&mut self) {
        if !self.frame.is_null() {
            let _ = unsafe {
                crate::exports::rtl_deactivate_activation_context_unsafe_fast(self.frame)
            };
        }
    }
}

#[cfg(target_arch = "x86_64")]
struct ModuleImportsReadyGuard {
    table: *mut ModuleTable,
    base: u64,
    committed: bool,
}

#[cfg(target_arch = "x86_64")]
impl ModuleImportsReadyGuard {
    fn commit(&mut self) {
        self.committed = true;
    }
}

#[cfg(target_arch = "x86_64")]
impl Drop for ModuleImportsReadyGuard {
    fn drop(&mut self) {
        unsafe {
            if self.committed {
                (&mut *self.table).set_imports_ready(self.base);
            } else {
                (&mut *self.table).set_imports_failed(self.base);
            }
        };
    }
}

/// Size of the `PEB_LDR_DATA` head (round to 0x60).
#[cfg(target_arch = "x86_64")]
const PEB_LDR_DATA_SIZE: u64 = 0x60;
/// The process-lifetime region reserved for the Ldr head + entries + name buffers. Ample for the
/// full winlogon module set (~300 loader entries observed) at ~0x80 struct + name bytes each.
#[cfg(target_arch = "x86_64")]
const LDR_REGION_SIZE: usize = 0x8_0000; // 512 KiB

/// The maximum modules we thread into PEB->Ldr in one process.
#[cfg(target_arch = "x86_64")]
const LDR_MAX_ENTRIES: usize = 512;

/// Process-lifetime state for the built PEB->Ldr: the bump region, the head VA, and the persistent
/// per-module entry VAs (so a runtime LdrLoadDll can append + re-thread). Single-threaded loader
/// context (LdrpInitialize + subsequent LdrLoadDll all run before/serialized on the main thread).
#[cfg(target_arch = "x86_64")]
struct LdrState {
    /// The bump-allocation cursor VA within the reserved region (0 = not yet initialized).
    cursor: u64,
    /// One-past-the-end of the reserved region.
    region_end: u64,
    /// The `PEB_LDR_DATA` head VA (0 = not yet built).
    ldr_va: u64,
    /// Per-module `LDR_DATA_TABLE_ENTRY` VAs, in load order.
    entry_vas: [u64; LDR_MAX_ENTRIES],
    /// Number of entries threaded.
    count: usize,
}

#[cfg(target_arch = "x86_64")]
static mut LDR_STATE: LdrState = LdrState::new();

#[cfg(target_arch = "x86_64")]
impl LdrState {
    const fn new() -> Self {
        Self {
            cursor: 0,
            region_end: 0,
            ldr_va: 0,
            entry_vas: [0u64; LDR_MAX_ENTRIES],
            count: 0,
        }
    }
}

/// Bump `n` bytes (16-aligned) from the Ldr region; returns the VA (0 on exhaustion).
///
/// # Safety
/// On-target; `LDR_STATE` region must be reserved (cursor != 0). Single-threaded loader.
#[cfg(target_arch = "x86_64")]
unsafe fn ldr_bump(n: u64) -> u64 {
    // SAFETY: single-threaded loader touches LDR_STATE only here + build_peb_ldr.
    unsafe {
        let st = &mut *core::ptr::addr_of_mut!(LDR_STATE);
        let aligned = (st.cursor + 15) & !15u64;
        if aligned + n > st.region_end {
            return 0; // exhausted — honest failure, never overrun the region
        }
        st.cursor = aligned + n;
        aligned
    }
}

/// The `SizeOfImage` (OptionalHeader+56) of a mapped PE at `base` (0 if unreadable).
///
/// # Safety
/// `base` must be a mapped PE image (DOS + NT headers readable).
#[cfg(target_arch = "x86_64")]
unsafe fn size_of_image(base: u64) -> u32 {
    // SAFETY: reading the mapped PE headers per the contract.
    unsafe {
        let e_lfanew = rd32(base, 0x3c) as u64;
        let opt = base + e_lfanew + 24; // OptionalHeader
        rd32_at(opt + 56) // SizeOfImage
    }
}

/// Materialize ONE `LDR_DATA_TABLE_ENTRY` at a freshly-bumped VA for the module `base` with base name
/// `name_lc` (lowercased, no `.dll`). Fills DllBase / EntryPoint / SizeOfImage / LoadCount / a
/// `FullDllName` resolved from the process image path or current System32 loader root, plus a
/// `BaseDllName` pointing at a persistent UTF-16 `<name>.dll`.
/// The `LIST_ENTRY` links are left zero here (threaded by [`thread_ldr_lists`]). Returns the entry VA
/// (0 on region exhaustion).
///
/// # Safety
/// On-target; `base` a mapped PE image; the Ldr region is reserved.
#[cfg(target_arch = "x86_64")]
unsafe fn build_ldr_entry(base: u64, name_lc: &[u8]) -> u64 {
    // SAFETY: bump-alloc + raw writes into the reserved process-lifetime region.
    unsafe {
        let entry = ldr_bump(LDR_ENTRY_SIZE);
        if entry == 0 {
            return 0;
        }
        // Zero the entry struct.
        for i in 0..(LDR_ENTRY_SIZE / 8) {
            core::ptr::write_unaligned((entry + i * 8) as *mut u64, 0);
        }
        // Build a UTF-16 "<name>.dll" base-name buffer in the region (persistent).
        let nchars = name_lc.len() + 4; // + ".dll"
        let name_bytes = (nchars * 2) as u64;
        let namebuf = ldr_bump(name_bytes + 2); // + NUL
        if namebuf == 0 {
            return 0;
        }
        let mut w = 0u64;
        for &c in name_lc {
            core::ptr::write_unaligned((namebuf + w) as *mut u16, c as u16);
            w += 2;
        }
        for &c in b".dll" {
            core::ptr::write_unaligned((namebuf + w) as *mut u16, c as u16);
            w += 2;
        }
        core::ptr::write_unaligned((namebuf + w) as *mut u16, 0); // NUL

        // The root image already has its exact path in ProcessParameters.ImagePathName. Every DLL
        // this loader currently maps is resolved by the executive from System32, so materialize that
        // resolved loader path rather than publishing the base-name leaf as FullDllName.
        let mut image_path_buffer = 0u64;
        let mut image_path_units = 0usize;
        if base == EXE_BASE {
            let peb: u64;
            core::arch::asm!("mov {}, gs:[0x60]", out(reg) peb, options(nostack, preserves_flags));
            if peb != 0 {
                let parameters = core::ptr::read_unaligned((peb + 0x20) as *const u64);
                if parameters != 0 {
                    const RTL_USER_PROCESS_PARAMETERS_NORMALIZED: u32 = 0x0000_0001;
                    let flags = core::ptr::read_unaligned((parameters + 0x08) as *const u32);
                    let length = core::ptr::read_unaligned((parameters + 0x60) as *const u16);
                    let maximum = core::ptr::read_unaligned((parameters + 0x62) as *const u16);
                    let raw_buffer = core::ptr::read_unaligned((parameters + 0x68) as *const u64);
                    let buffer = if flags & RTL_USER_PROCESS_PARAMETERS_NORMALIZED != 0 {
                        raw_buffer
                    } else {
                        parameters.checked_add(raw_buffer).unwrap_or(0)
                    };
                    if length & 1 == 0
                        && length != 0
                        && length <= maximum
                        && length <= u16::MAX - 2
                        && buffer != 0
                    {
                        image_path_buffer = buffer;
                        image_path_units = length as usize / 2;
                    }
                }
            }
            if image_path_units == 0 {
                return 0;
            }
        }
        const SYSTEM32_PREFIX: &[u8] = b"\\SystemRoot\\System32\\";
        // An image that file-name redirection loaded from outside System32 (a WinSxS assembly's
        // DLL) is published under that path: it is the module's identity for a later redirected
        // lookup, and a second module may carry the same base name.
        let mut redirected_path = [0u8; MODULE_PATH_CAP];
        let redirected_len = {
            let path = (&*core::ptr::addr_of!(MODULE_TABLE)).path_for_base(base);
            redirected_path[..path.len()].copy_from_slice(path);
            path.len()
        };
        let redirected_path = &redirected_path[..redirected_len];
        let full_units = if image_path_units != 0 {
            image_path_units
        } else if !redirected_path.is_empty() {
            redirected_path.len()
        } else {
            SYSTEM32_PREFIX.len() + nchars
        };
        let full_bytes = (full_units * 2) as u64;
        let fullbuf = ldr_bump(full_bytes + 2);
        if fullbuf == 0 {
            return 0;
        }
        if image_path_units != 0 {
            core::ptr::copy_nonoverlapping(
                image_path_buffer as *const u16,
                fullbuf as *mut u16,
                image_path_units,
            );
        } else if !redirected_path.is_empty() {
            for (offset, &unit) in redirected_path.iter().enumerate() {
                core::ptr::write_unaligned((fullbuf as *mut u16).add(offset), unit as u16);
            }
        } else {
            let mut offset = 0usize;
            for &unit in SYSTEM32_PREFIX.iter().chain(name_lc).chain(b".dll") {
                core::ptr::write_unaligned((fullbuf as *mut u16).add(offset), unit as u16);
                offset += 1;
            }
        }
        core::ptr::write_unaligned((fullbuf as *mut u16).add(full_units), 0);

        core::ptr::write_unaligned((entry + 0x30) as *mut u64, base); // DllBase
        // LdrpInitializeProcess publishes the executable's own entry; any other image keeps
        // one only if it is a DLL (LdrpMapDll).
        let epr = if base == EXE_BASE { image_entry_point_rva(base) } else { entry_point_rva(base) };
        let ep = if epr != 0 { base + epr as u64 } else { 0 };
        core::ptr::write_unaligned((entry + 0x38) as *mut u64, ep); // EntryPoint
        core::ptr::write_unaligned((entry + 0x40) as *mut u32, size_of_image(base)); // SizeOfImage

        // FullDllName @0x48, BaseDllName @0x58 — both UNICODE_STRING{Length,MaxLength,_,Buffer}.
        core::ptr::write_unaligned((entry + 0x48) as *mut u16, full_bytes as u16);
        core::ptr::write_unaligned((entry + 0x4A) as *mut u16, (full_bytes + 2) as u16);
        core::ptr::write_unaligned((entry + 0x50) as *mut u64, fullbuf);
        core::ptr::write_unaligned((entry + 0x58) as *mut u16, name_bytes as u16);
        core::ptr::write_unaligned((entry + 0x5A) as *mut u16, (name_bytes + 2) as u16);
        core::ptr::write_unaligned((entry + 0x60) as *mut u64, namebuf);
        let load_count = if base == EXE_BASE || name_lc.eq_ignore_ascii_case(b"ntdll") {
            nt_ntdll::loader::lifecycle::LOAD_COUNT_PINNED
        } else {
            1
        };
        core::ptr::write_unaligned((entry + 0x6C) as *mut u16, load_count);
        if !redirected_path.is_empty() {
            const LDRP_REDIRECTED: u32 = 0x1000_0000;
            core::ptr::write_unaligned((entry + 0x68) as *mut u32, LDRP_REDIRECTED);
        }
        entry
    }
}

// Each list uses a different LIST_ENTRY within the module entry and the shared head.
#[cfg(target_arch = "x86_64")]
const LDR_LIST_OFFSETS: [(u64, u64); 3] = {
    use nt_ntdll::loader::peb::link_offsets::*;
    [
        (ENTRY_IN_LOAD_ORDER, HEAD_IN_LOAD_ORDER),
        (ENTRY_IN_MEMORY_ORDER, HEAD_IN_MEMORY_ORDER),
        (ENTRY_IN_INIT_ORDER, HEAD_IN_INIT_ORDER),
    ]
};

/// (Re)thread the three PEB->Ldr circular lists over the current `LDR_STATE.entry_vas[..count]`,
/// matching the ordering of [`nt_ntdll::loader::peb::circular_links`], and (re)publish the head's
/// three list-head `LIST_ENTRY`s. Load / memory / init order all use insertion order here (a faithful
/// model — the real memory order is by base VA but the threading is identical + walkers key by
/// DllBase, not position).
///
/// # Safety
/// On-target; `LDR_STATE.ldr_va` + all `entry_vas[..count]` are in the reserved region.
#[cfg(target_arch = "x86_64")]
unsafe fn thread_ldr_lists() {
    // SAFETY: single-threaded loader; the region VAs are mapped + reserved.
    unsafe {
        let st = &*core::ptr::addr_of!(LDR_STATE);
        let ldr_va = st.ldr_va;
        let count = st.count.min(LDR_MAX_ENTRIES);
        for (node_off, head_off) in LDR_LIST_OFFSETS {
            let head_node_va = ldr_va + head_off;
            if count == 0 {
                core::ptr::write_unaligned(head_node_va as *mut u64, head_node_va);
                core::ptr::write_unaligned((head_node_va + 8) as *mut u64, head_node_va);
                continue;
            }
            let first = st.entry_vas[0] + node_off;
            let last = st.entry_vas[count - 1] + node_off;
            core::ptr::write_unaligned(head_node_va as *mut u64, first);
            core::ptr::write_unaligned((head_node_va + 8) as *mut u64, last);
            for i in 0..count {
                let node = st.entry_vas[i] + node_off;
                let prev = if i == 0 {
                    head_node_va
                } else {
                    st.entry_vas[i - 1] + node_off
                };
                let next = if i + 1 == count {
                    head_node_va
                } else {
                    st.entry_vas[i + 1] + node_off
                };
                core::ptr::write_unaligned(node as *mut u64, next);
                core::ptr::write_unaligned((node + 8) as *mut u64, prev);
            }
        }
    }
}

/// Link the newest runtime entry, retaining the full rebuild for an unthreaded boundary.
/// # Safety
/// The loader lock is held and one new entry was appended to the initialized Ldr region.
#[cfg(target_arch = "x86_64")]
unsafe fn append_runtime_ldr_lists() {
    // SAFETY: all inspected and written addresses derive from entries in the reserved Ldr region.
    unsafe {
        let st = &*core::ptr::addr_of!(LDR_STATE);
        let entries = &st.entry_vas[..st.count.min(LDR_MAX_ENTRIES)];
        let Some((&new_entry, prior_entries)) = entries.split_last() else {
            thread_ldr_lists();
            return;
        };
        let first_entry = prior_entries.first();
        let last_entry = prior_entries.last();
        let boundaries = LDR_LIST_OFFSETS.map(|(node_off, head_off)| {
            let head = st.ldr_va + head_off;
            let first = first_entry.map_or(head, |entry| entry + node_off);
            let tail = last_entry.map_or(head, |entry| entry + node_off);
            (head, first, tail, new_entry + node_off)
        });
        // Preflight every list before publishing the append to any list. Never use a link read
        // from the PEB as an address: the entry table supplies the expected boundary instead.
        if boundaries.iter().any(|&(head, first, tail, _)| {
            core::ptr::read_unaligned(head as *const u64) != first
                || core::ptr::read_unaligned((head + 8) as *const u64) != tail
                || core::ptr::read_unaligned(tail as *const u64) != head
        }) {
            thread_ldr_lists();
            return;
        }
        for (head, _, tail, node) in boundaries {
            for (address, value) in nt_ntdll::loader::peb::circular_append_writes(head, tail, node) {
                core::ptr::write_unaligned(address as *mut u64, value);
            }
        }
    }
}

/// Build `PEB->Ldr` from the current module set (`table` = MODULE_TABLE) plus the EXE at
/// `exe_base` (which is NOT in MODULE_TABLE — MODULE_TABLE holds only dependencies). Reserves a
/// process-lifetime region, materializes the head + one entry per module (EXE first, so a
/// GetModuleFileNameW(NULL) InLoadOrder walk returns the EXE), threads the three lists, and sets
/// `Peb->Ldr` (PEB+0x18).
///
/// Order: the EXE is list entry 0 (real ntdll puts the image first in load order). Then ntdll, then
/// the remaining dependencies in MODULE_TABLE insertion order (a faithful model of load order).
///
/// # Safety
/// On-target; `exe_base` + every `table` base are mapped PE images; the process heap is installed;
/// `gs:[0x60]` = PEB (byte-exact x64 layout).
#[cfg(target_arch = "x86_64")]
unsafe fn build_peb_ldr(table: *const ModuleTable, exe_base: u64) -> u32 {
    // SAFETY: on-target; reserve the region + raw writes into it + the gs-relative PEB write.
    unsafe {
        // Reserve the process-lifetime region for the head + entries + name buffers.
        let region = nt_allocate_virtual_memory(LDR_REGION_SIZE);
        if region == 0 {
            return STATUS_NO_MEMORY as u32;
        }
        {
            let st = &mut *core::ptr::addr_of_mut!(LDR_STATE);
            st.cursor = region;
            st.region_end = region + LDR_REGION_SIZE as u64;
            st.count = 0;
        }
        // Head first.
        let ldr_va = ldr_bump(PEB_LDR_DATA_SIZE);
        if ldr_va == 0 {
            return STATUS_NO_MEMORY as u32;
        }
        // Zero + fill the fixed head fields.
        for i in 0..(PEB_LDR_DATA_SIZE / 8) {
            core::ptr::write_unaligned((ldr_va + i * 8) as *mut u64, 0);
        }
        core::ptr::write_unaligned((ldr_va) as *mut u32, PEB_LDR_DATA_SIZE as u32); // Length
        core::ptr::write_unaligned((ldr_va + 4) as *mut u32, 1u32); // Initialized = TRUE
        {
            let st = &mut *core::ptr::addr_of_mut!(LDR_STATE);
            st.ldr_va = ldr_va;
        }

        // Entry 0 = the EXE (its base name from its own PE export dir isn't reliable; derive a leaf
        // from a fixed "image" tag — GetModuleFileNameW(NULL) matches by DllBase, not by name).
        if add_ldr_module(exe_base, b"image") == 0 {
            return STATUS_NO_MEMORY as u32;
        }

        // Then every module in MODULE_TABLE (ntdll + all deps), skipping any whose base == exe_base.
        let table_count = (&*table).count.min(MODULE_TABLE_CAP);
        for m in &(&*table).mods[..table_count] {
            if m.base >= 0x1_0000 && m.base != exe_base {
                if add_ldr_module(m.base, &m.name[..m.nlen as usize]) == 0 {
                    return STATUS_NO_MEMORY as u32;
                }
            }
        }

        // Thread the three lists over all recorded entries.
        thread_ldr_lists();

        // Publish `Peb->Ldr` (PEB+0x18).
        let peb: u64;
        core::arch::asm!("mov {}, gs:[0x60]", out(reg) peb, options(nostack, preserves_flags));
        if peb != 0 {
            core::ptr::write_volatile((peb + 0x18) as *mut u64, ldr_va);
        }

        // Give the entries that exist now (the EXE and ntdll) their activation-context slots,
        // then create the process context from the EXE's manifest. Modules loaded later inherit
        // or probe their own in `add_runtime_ldr_module`.
        {
            let mut entries = [0u64; LDR_MAX_ENTRIES];
            let count = {
                let state = &*core::ptr::addr_of!(LDR_STATE);
                let count = state.count.min(LDR_MAX_ENTRIES);
                entries[..count].copy_from_slice(&state.entry_vas[..count]);
                count
            };
            for &entry in &entries[..count] {
                let status = crate::exports::ldr_prepare_entry_activation_context(entry);
                if status != 0 {
                    return status;
                }
            }
            if count != 0 {
                let status = crate::exports::ldr_initialize_process_activation_context(entries[0]);
                if status != 0 {
                    return status;
                }
            }
        }
        0
    }
}

/// Record one module in `LDR_STATE` (materialize its entry; do NOT thread yet). De-dupes by base.
///
/// # Safety
/// On-target; `base` a mapped PE image; the Ldr region is reserved.
#[cfg(target_arch = "x86_64")]
unsafe fn ldr_entry_for_base(base: u64) -> u64 {
    let state = unsafe { &*core::ptr::addr_of!(LDR_STATE) };
    for &entry in &state.entry_vas[..state.count.min(LDR_MAX_ENTRIES)] {
        if unsafe { core::ptr::read_unaligned((entry + 0x30) as *const u64) } == base {
            return entry;
        }
    }
    0
}

#[cfg(target_arch = "x86_64")]
unsafe fn add_ldr_module(base: u64, name_lc: &[u8]) -> u64 {
    // SAFETY: single-threaded loader; region reserved.
    unsafe {
        let existing = ldr_entry_for_base(base);
        if existing != 0 {
            return existing;
        }
        let count = (&*core::ptr::addr_of!(LDR_STATE)).count;
        if count >= LDR_MAX_ENTRIES {
            return 0;
        }
        let entry = build_ldr_entry(base, name_lc);
        if entry == 0 {
            return 0;
        }
        let state = &mut *core::ptr::addr_of_mut!(LDR_STATE);
        state.entry_vas[count] = entry;
        state.count = count + 1;
        entry
    }
}

#[cfg(target_arch = "x86_64")]
unsafe fn remove_ldr_module(base: u64) -> bool {
    let removed = unsafe {
        let state = &mut *core::ptr::addr_of_mut!(LDR_STATE);
        let count = state.count.min(LDR_MAX_ENTRIES);
        let Some(index) = state.entry_vas[..count].iter().position(|entry| {
            *entry != 0 && core::ptr::read_unaligned((*entry + 0x30) as *const u64) == base
        }) else {
            return false;
        };
        let mut cursor = index + 1;
        while cursor < count {
            state.entry_vas[cursor - 1] = state.entry_vas[cursor];
            cursor += 1;
        }
        state.count = count - 1;
        state.entry_vas[state.count] = 0;
        true
    };
    if removed && unsafe { (&*core::ptr::addr_of!(LDR_STATE)).ldr_va } != 0 {
        unsafe { thread_ldr_lists() };
    }
    removed
}

#[cfg(target_arch = "x86_64")]
unsafe fn add_runtime_ldr_module(base: u64, name_lc: &[u8]) -> u32 {
    if unsafe { (&*core::ptr::addr_of!(LDR_STATE)).ldr_va } == 0 {
        return 0;
    }
    unsafe { (&mut *core::ptr::addr_of_mut!(MODULE_TABLE)).begin_imports(base) };
    let existing = unsafe { ldr_entry_for_base(base) };
    let entry = if existing != 0 {
        existing
    } else {
        unsafe { add_ldr_module(base, name_lc) }
    };
    if entry == 0 {
        unsafe { (&mut *core::ptr::addr_of_mut!(MODULE_TABLE)).set_imports_failed(base) };
        return STATUS_NO_MEMORY as u32;
    }
    let status = unsafe {
        if existing == 0 {
            append_runtime_ldr_lists();
        }
        crate::exports::ldr_prepare_entry_activation_context(entry)
    };
    if status != 0 {
        unsafe { (&mut *core::ptr::addr_of_mut!(MODULE_TABLE)).set_imports_failed(base) };
    }
    status
}

#[cfg(target_arch = "x86_64")]
unsafe fn set_ldr_process_attached(base: u64, attached: bool) {
    const LDRP_IMAGE_DLL: u32 = 0x0000_0004;
    const LDRP_ENTRY_PROCESSED: u32 = 0x0000_4000;
    const LDRP_PROCESS_ATTACH_CALLED: u32 = 0x0008_0000;
    unsafe {
        let state = &*core::ptr::addr_of!(LDR_STATE);
        for &entry in &state.entry_vas[..state.count.min(LDR_MAX_ENTRIES)] {
            if core::ptr::read_unaligned((entry + 0x30) as *const u64) != base {
                continue;
            }
            let flags = (entry + 0x68) as *mut u32;
            let mut value = core::ptr::read_unaligned(flags);
            // LdrpMapDll marks only an IMAGE_FILE_DLL image as LDRP_IMAGE_DLL.
            let e_lfanew = rd32(base, 0x3c) as u64;
            let characteristics = (rd32(base, e_lfanew + 20) >> 16) as u16;
            if characteristics & nt_ntdll::loader::image_entry::IMAGE_FILE_DLL != 0 {
                value |= LDRP_IMAGE_DLL;
            }
            value |= LDRP_ENTRY_PROCESSED;
            if attached {
                value |= LDRP_PROCESS_ATTACH_CALLED;
            } else {
                value &= !LDRP_PROCESS_ATTACH_CALLED;
            }
            core::ptr::write_unaligned(flags, value);
            break;
        }
    }
}

// ---------------------------------------------------------------------------------------------
// BATCH 2 — the runtime loader Ldr* drivers (LdrLoadDll / LdrGetDllHandle / LdrGetProcedureAddress).
//
// csrsrv's `CsrLoadServerDll` calls `LdrLoadDll` to bring up its ServerDlls (basesrv/winsrv), then
// `LdrGetProcedureAddress` to find each ServerDll's entry (`ServerDllInitialization`). These reuse
// the same in-process machinery as the static-import snap: load-by-name + snap-imports + the export
// walker, over the process-wide MODULE_TABLE.
// ---------------------------------------------------------------------------------------------

/// Read a `UNICODE_STRING`'s wide `Buffer` as the loader's name for a DLL: lowercased, with the
/// caller's path kept for the file open and the base name (trailing `.dll` stripped) as the
/// MODULE_TABLE/PEB->Ldr key.
///
/// # Safety
/// `us` a valid `UNICODE_STRING*` (Length @0 u16, Buffer @8 ptr).
#[cfg(target_arch = "x86_64")]
unsafe fn unicode_load_name(us: *const c_void) -> Result<LoadName, u32> {
    if us.is_null() {
        return Err(0xC000_000D); // STATUS_INVALID_PARAMETER
    }
    // SAFETY: us is a valid UNICODE_STRING per the contract.
    unsafe {
        let length = core::ptr::read_unaligned(us as *const u16) as usize; // Length (bytes)
        let buffer = core::ptr::read_unaligned((us as *const u8).add(8) as *const u64); // Buffer
        if buffer == 0 || length == 0 {
            return Err(0xC000_000D);
        }
        LoadName::from_requested(
            (0..length / 2).map(|i| core::ptr::read_unaligned((buffer as *const u16).add(i))),
        )
    }
}

/// `LdrLoadDll` in-process driver — load `dll_name` (map + recursively snap its imports), record it in
/// MODULE_TABLE, write its base to `*base_addr`. Returns STATUS_SUCCESS / STATUS_DLL_NOT_FOUND.
///
/// # Safety
/// On-target; `dll_name` a valid `UNICODE_STRING*`; `base_addr` writable.
#[cfg(target_arch = "x86_64")]
pub unsafe fn ldr_load_dll(dll_name: *const c_void, base_addr: *mut *mut c_void) -> u32 {
    // SAFETY: dll_name a valid UNICODE_STRING per the contract.
    let requested = match unsafe { unicode_load_name(dll_name) } {
        Ok(requested) => requested,
        Err(status) => return status,
    };
    let mut trace = runtime_loader_trace::RuntimeLoadTrace::begin(requested.open_name());
    // LdrLoadDll -> LdrpApplyFileNameRedirection: an api-set contract or a side-by-side
    // redirection decides which image the name loads before any loaded module is matched.
    let mut name = requested;
    let mut status = unsafe { name_redirection::apply(&mut name) };
    if status == 0 {
        status = unsafe { ldr_load_dll_inner(&name, base_addr, &mut trace) };
        let base = if base_addr.is_null() || status != 0 {
            0
        } else {
            unsafe { core::ptr::read_unaligned(base_addr) as u64 }
        };
        name_redirection::report_redirected_load(
            requested.open_name(),
            name.open_name(),
            status,
            base,
        );
    }
    if (status as i32) < 0 {
        name_redirection::report_load_failure(requested.open_name(), name.open_name(), status);
    }
    trace.finish(status);
    status
}

/// Run one loader transaction while its caller owns the loader lock.
///
/// # Safety
/// `base_addr` is writable when non-null and `name` came from a valid UNICODE_STRING.
#[cfg(target_arch = "x86_64")]
unsafe fn ldr_load_dll_inner(
    name: &LoadName,
    base_addr: *mut *mut c_void,
    trace: &mut runtime_loader_trace::RuntimeLoadTrace,
) -> u32 {
    let dep = name.key();
    // SAFETY: single-threaded loader; MODULE_TABLE touched only here + snap.
    unsafe {
        let table_ptr = core::ptr::addr_of_mut!(MODULE_TABLE);
        // Already loaded? Return its base.
        let existing = (&*table_ptr).find_load(name);
        let retained = (&*table_ptr).find_any_load(name);
        let mut newly_loaded = existing == 0;
        let mut reference_added = false;
        let base = if existing != 0 {
            if !(&*table_ptr).imports_ready(existing) {
                return 0xC000_0135; // STATUS_DLL_NOT_FOUND while this mapping is still in progress
            }
            if (&*table_ptr).attach_failed(existing) {
                // The first caller never received a handle, so its initial count still owns this
                // retry and must not be incremented again before DllMain succeeds.
                newly_loaded = true;
            } else {
                let status = ldr_add_ref_dll(existing, false);
                if status != 0 {
                    return status;
                }
                reference_added = true;
            }
            existing
        } else {
            let loaded = if retained != 0 {
                retained
            } else {
                let loaded = load_dependent_dll(name, table_ptr);
                trace.map_done();
                if loaded == 0 {
                    return 0xC000_0135; // STATUS_DLL_NOT_FOUND
                }
                loaded
            };
            {
                let status = add_runtime_ldr_module(loaded, dep);
                if status != 0 {
                    return status;
                }
                // Snap the freshly-loaded DLL's own imports (ntdll + any deps) so it can run.
                let ntdll_base = (&*table_ptr).find(b"ntdll");
                let mut out = SnapResult::default();
                let mut expansion = nt_ntdll::loader::reference_graph::ReferenceExpansion::new();
                let mut timing = trace.begin_snap();
                snap_module(
                    loaded,
                    ntdll_base,
                    table_ptr,
                    &mut out,
                    0,
                    &mut expansion,
                    timing.as_mut().map(|sample| &mut sample.timing),
                );
                trace.snap_done(timing, out.status);
                if out.status != 0 {
                    return out.status;
                }
            }
            // BATCH 15 — link the runtime-loaded module (+ any deps it pulled in) into PEB->Ldr so a
            // later GetModuleFileNameW / LdrGetDllHandle walk finds it + still terminates circularly.
            // Re-thread from the FULL MODULE_TABLE (add_ldr_module de-dupes) to catch transitive deps
            // snap_module just mapped, not only `loaded` itself.
            {
                let table = &*table_ptr;
                let mut i = 0usize;
                while i < table.count.min(MODULE_TABLE_CAP) {
                    let m = table.mods[i];
                    if m.base >= 0x1_0000 {
                        add_ldr_module(m.base, &m.name[..m.nlen as usize]);
                    }
                    i += 1;
                }
                thread_ldr_lists();
            }
            let status = publish_pending_import_reference_edges();
            if status != 0 {
                return status;
            }
            loaded
        };
        trace.bookkeeping_done();
        if newly_loaded {
            let entry = ldr_entry_for_base(base);
            if entry != 0 {
                crate::exports::shim_engine_dll_loaded(entry);
            }
        }
        let attach_status = run_process_attach_root(table_ptr, base);
        trace.attach_done();
        if attach_status != 0 {
            if reference_added {
                let rollback_status = ldr_release_dll_reference(base);
                if rollback_status != 0 {
                    return rollback_status;
                }
            }
            if newly_loaded {
                (&mut *table_ptr).set_attach_failed(base, true);
            }
            return attach_status;
        }
        (&mut *table_ptr).set_attach_failed(base, false);
        if newly_loaded {
            crate::exports::ldr_send_dll_notifications_for_base(base, 1);
        }
        if !base_addr.is_null() {
            core::ptr::write_unaligned(base_addr, base as *mut c_void);
        }
    }
    0 // STATUS_SUCCESS
}

/// Apply an ordinary or pin reference to `base` and propagate it across loaded import edges.
///
/// # Safety
/// `base` is a mapped module recorded in `PEB->Ldr`; the loader lock is held by the caller.
#[cfg(target_arch = "x86_64")]
pub unsafe fn ldr_add_ref_dll(base: u64, pin: bool) -> u32 {
    let mut visited = [0u64; MODULE_TABLE_CAP];
    let mut visited_count = 0usize;
    let mut acquisitions = nt_ntdll::loader::lifecycle::ReferenceReleaseLedger::new();
    if let Err(status) = nt_ntdll::loader::reference_graph::collect_reference_acquisitions(
        &mut NativeReferenceGraph {
            table: core::ptr::addr_of!(MODULE_TABLE),
        },
        base,
        &mut acquisitions,
        &mut visited,
        &mut visited_count,
    ) {
        return status;
    }

    // Plan the full graph before publishing any count. A missing late loader entry therefore
    // leaves every earlier module unchanged, and an already-pinned root still propagates a pin to
    // non-pinned dependencies.
    let mut count_ptrs = [0u64; MODULE_TABLE_CAP];
    let mut next_counts = [0u16; MODULE_TABLE_CAP];
    for (index, reference) in acquisitions.as_slice().iter().enumerate() {
        match unsafe {
            crate::exports::ldr_plan_module_references(reference.base, pin, reference.releases)
        } {
            Ok((count_ptr, next)) => {
                count_ptrs[index] = count_ptr as u64;
                next_counts[index] = next;
            }
            Err(status) => return status,
        }
    }
    for index in 0..acquisitions.as_slice().len() {
        unsafe {
            core::ptr::write_unaligned(count_ptrs[index] as *mut u16, next_counts[index]);
        }
    }
    0
}

/// Release one loader reference from `base` and each loaded import edge it owns. If the release
/// drops any module to zero, detach it in reverse attach order, send unload notifications, and
/// unmap its image view through the real current-process `NtUnmapViewOfSection` service.
#[cfg(target_arch = "x86_64")]
pub unsafe fn ldr_release_dll_reference(base: u64) -> u32 {
    use nt_ntdll::loader::lifecycle::{ReferenceReleaseLedger, ReferenceReleasePlan};

    match unsafe { crate::exports::ldr_plan_module_release(base, 1) } {
        Ok((_, _, ReferenceReleasePlan::Pinned)) => return 0,
        Ok((_, _, ReferenceReleasePlan::Invalid)) => return 0xC000_000D,
        Ok((_, _, ReferenceReleasePlan::DecrementTo(_)))
        | Ok((_, _, ReferenceReleasePlan::TeardownRequired)) => {}
        Err(status) => return status,
    }
    let table = core::ptr::addr_of!(MODULE_TABLE);
    if unsafe { (&*table).index_by_base(base) }.is_none() {
        return 0xC000_0135; // STATUS_DLL_NOT_FOUND
    }

    let mut ledger = ReferenceReleaseLedger::<MODULE_TABLE_CAP>::new();
    if !ledger.record(base) {
        return 0xC000_0017; // STATUS_NO_MEMORY
    }
    let mut visited = [0u64; MODULE_TABLE_CAP];
    let mut visited_count = 0usize;
    let collect_status = unsafe {
        collect_reference_releases(table, base, &mut ledger, &mut visited, &mut visited_count)
    };
    if collect_status != 0 {
        return collect_status;
    }

    let mut count_ptrs = [0u64; MODULE_TABLE_CAP];
    let mut next = [0u16; MODULE_TABLE_CAP];
    let mut teardown = [0u64; MODULE_TABLE_CAP];
    let mut teardown_count = 0usize;
    for (index, release) in ledger.as_slice().iter().enumerate() {
        let (count_ptr, current, plan) = match unsafe {
            crate::exports::ldr_plan_module_release(release.base, release.releases)
        } {
            Ok(plan) => plan,
            Err(status) => return status,
        };
        count_ptrs[index] = count_ptr as u64;
        match plan {
            ReferenceReleasePlan::Pinned => next[index] = current,
            ReferenceReleasePlan::DecrementTo(value) => next[index] = value,
            ReferenceReleasePlan::TeardownRequired => {
                next[index] = 0;
                if teardown_count == MODULE_TABLE_CAP {
                    return 0xC000_0017;
                }
                teardown[teardown_count] = release.base;
                teardown_count += 1;
            }
            ReferenceReleasePlan::Invalid => return 0xC000_000D,
        }
    }

    for (index, _) in ledger.as_slice().iter().enumerate() {
        let count_ptr = count_ptrs[index] as *mut u16;
        let current = unsafe { core::ptr::read_unaligned(count_ptr) };
        if next[index] == current {
            continue;
        }
        unsafe { core::ptr::write_unaligned(count_ptr, next[index]) };
    }
    if teardown_count != 0 {
        return unsafe { teardown_unreferenced_modules(&teardown[..teardown_count]) };
    }
    0
}

#[cfg(target_arch = "x86_64")]
fn module_list_contains(modules: &[u64], base: u64) -> bool {
    modules.contains(&base)
}

#[cfg(target_arch = "x86_64")]
unsafe fn teardown_unreferenced_modules(teardown: &[u64]) -> u32 {
    let table = core::ptr::addr_of_mut!(MODULE_TABLE);
    let mut unload_order = [0u64; MODULE_TABLE_CAP];
    let mut unload_count = 0usize;

    unsafe {
        let attached = (&*table).attach_order.as_slice();
        let mut index = attached.len();
        while index != 0 {
            index -= 1;
            let base = attached[index];
            if module_list_contains(teardown, base) {
                unload_order[unload_count] = base;
                unload_count += 1;
            }
        }
    }
    for &base in teardown {
        if !module_list_contains(&unload_order[..unload_count], base) {
            if unload_count == MODULE_TABLE_CAP {
                return 0xC000_0017;
            }
            unload_order[unload_count] = base;
            unload_count += 1;
        }
    }

    for &base in &unload_order[..unload_count] {
        let status = unsafe { detach_module_for_unload(table, base) };
        if status != 0 {
            return status;
        }
    }
    for &base in &unload_order[..unload_count] {
        let entry = unsafe { ldr_entry_for_base(base) };
        if entry != 0 {
            unsafe {
                crate::exports::shim_engine_dll_unloaded(entry);
                crate::exports::ldr_record_unload_event_for_entry(entry);
                crate::exports::ldr_send_dll_notifications_for_base(base, 2);
            }
        }
        unsafe { forget_unloaded_module_static_tls(base) };
        let status = unsafe { nt_unmap_view_of_section(base) };
        {
            let mut path = [0u8; MODULE_PATH_CAP];
            let length = {
                let recorded = unsafe { (&*table).path_for_base(base) };
                path[..recorded.len()].copy_from_slice(recorded);
                recorded.len()
            };
            name_redirection::report_redirected_unload(&path[..length], base, status);
        }
        if (status as i32) < 0 {
            return status;
        }
        unsafe {
            remove_ldr_module(base);
            (&mut *table).remove_base(base);
        }
    }
    0
}

#[cfg(target_arch = "x86_64")]
unsafe fn detach_module_for_unload(table: *mut ModuleTable, base: u64) -> u32 {
    const DLL_PROCESS_DETACH: u32 = 0;
    let Some(index) = (unsafe { (*table).index_by_base(base) }) else {
        return 0xC000_0135;
    };
    if unsafe { (*table).mods[index].attached } {
        if unsafe { !is_ntdll_base(&*table, base) && entry_point_rva(base) != 0 } {
            let mut activation_frame = [0u64; 7];
            let Ok(_activation_context) =
                (unsafe { ModuleActivationContextGuard::enter(base, &mut activation_frame) })
            else {
                return STATUS_NO_MEMORY as u32;
            };
            let _callout = unsafe { crate::exports::enter_loader_callout() };
            unsafe {
                call_tls_initializers(base, DLL_PROCESS_DETACH);
                let _ = call_dll_main(base, DLL_PROCESS_DETACH, 0);
            }
        }
        unsafe { (*table).attach_order.remove(base) };
    }
    unsafe {
        (*table).mods[index].attached = false;
        (*table).mods[index].attaching = false;
        (*table).mods[index].imports_ready = false;
        (*table).mods[index].imports_in_progress = false;
        (*table).mods[index].imports_failed = true;
        (*table).mods[index].attach_failed = false;
        set_ldr_process_attached(base, false);
    }
    0
}

#[cfg(target_arch = "x86_64")]
struct NativeReferenceGraph {
    table: *const ModuleTable,
}

#[cfg(target_arch = "x86_64")]
impl nt_ntdll::loader::reference_graph::ReferenceGraph for NativeReferenceGraph {
    fn dependency_at(&mut self, base: u64, ordinal: usize) -> Result<Option<u64>, u32> {
        let (imports_rva, _) = unsafe { data_directory(base, 1) };
        if imports_rva == 0 {
            return Ok(None);
        }
        if ordinal >= MODULE_TABLE_CAP {
            return Err(0xc000_007b);
        }
        let descriptor = base + imports_rva as u64 + ordinal as u64 * 20;
        let name_rva = unsafe { rd32(descriptor, 12) };
        let first_thunk = unsafe { rd32(descriptor, 16) };
        if name_rva == 0 || first_thunk == 0 {
            return Ok(None);
        }
        Ok(Some(unsafe {
            import_dependency_base(&*self.table, base, ordinal, name_rva)
        }))
    }
}

#[cfg(target_arch = "x86_64")]
unsafe fn collect_reference_releases(
    table: *const ModuleTable,
    base: u64,
    ledger: &mut nt_ntdll::loader::lifecycle::ReferenceReleaseLedger<MODULE_TABLE_CAP>,
    visited: &mut [u64; MODULE_TABLE_CAP],
    visited_count: &mut usize,
) -> u32 {
    nt_ntdll::loader::reference_graph::collect_reference_releases(
        &mut NativeReferenceGraph { table },
        base,
        ledger,
        visited,
        visited_count,
    )
    .err()
    .unwrap_or(0)
}

/// `LdrGetDllHandle` in-process driver — return the base of an already-loaded module (does NOT load).
///
/// # Safety
/// On-target; `dll_name` a valid `UNICODE_STRING*`; `dll_handle` writable.
#[cfg(target_arch = "x86_64")]
pub unsafe fn ldr_get_dll_handle(dll_name: *const c_void, dll_handle: *mut *mut c_void) -> u32 {
    // SAFETY: dll_name a valid UNICODE_STRING per the contract.
    let mut name = match unsafe { unicode_load_name(dll_name) } {
        Ok(name) => name,
        Err(status) => return status,
    };
    // LdrGetDllHandleEx -> LdrpApplyFileNameRedirection.
    let status = unsafe { name_redirection::apply(&mut name) };
    if status != 0 {
        return status;
    }
    // SAFETY: single-threaded loader table read.
    let base = unsafe {
        let table = &*core::ptr::addr_of!(MODULE_TABLE);
        table.find_load(&name)
    };
    if base == 0 {
        return 0xC000_0135; // STATUS_DLL_NOT_FOUND
    }
    if !dll_handle.is_null() {
        // SAFETY: dll_handle writable per the contract.
        unsafe { core::ptr::write_unaligned(dll_handle, base as *mut c_void) };
    }
    0
}

/// Copy the recorded full path for a mapped module. The loader lock is held by the caller.
///
/// # Safety
/// `name` is a writable x64 UNICODE_STRING; a nonzero `MaximumLength` requires a writable
/// `Buffer`. The Ldr entries and their name buffers have process lifetime.
#[cfg(target_arch = "x86_64")]
pub unsafe fn ldr_get_dll_full_name(module: *mut c_void, name: *mut c_void) -> u32 {
    if name.is_null() {
        return 0xC000_000D; // STATUS_INVALID_PARAMETER
    }
    let base = if module.is_null() {
        unsafe { EXE_BASE }
    } else {
        module as u64
    };
    let state = unsafe { &*core::ptr::addr_of!(LDR_STATE) };
    let entry = state.entry_vas[..state.count.min(LDR_MAX_ENTRIES)]
        .iter()
        .copied()
        .find(|&entry| unsafe { core::ptr::read_unaligned((entry + 0x30) as *const u64) } == base);
    let Some(entry) = entry else {
        return 0xC000_0135; // STATUS_DLL_NOT_FOUND
    };
    let src_len = unsafe { core::ptr::read_unaligned((entry + 0x48) as *const u16) } as usize;
    let src = unsafe { core::ptr::read_unaligned((entry + 0x50) as *const u64) } as *const u8;
    let max_len = unsafe { core::ptr::read_unaligned((name as *const u8).add(2) as *const u16) }
        as usize;
    let dst = unsafe { core::ptr::read_unaligned((name as *const u8).add(8) as *const u64) }
        as *mut u8;
    if max_len != 0 && dst.is_null() {
        return 0xC000_000D;
    }
    let copied = src_len.min(max_len);
    if copied != 0 {
        unsafe { core::ptr::copy_nonoverlapping(src, dst, copied) };
    }
    unsafe { core::ptr::write_unaligned(name as *mut u16, copied as u16) };
    if max_len >= src_len + 2 {
        unsafe { core::ptr::write_unaligned(dst.add(src_len) as *mut u16, 0) };
        0
    } else {
        0xC000_0023 // STATUS_BUFFER_TOO_SMALL, including a full but unterminated copy.
    }
}

/// `LdrGetProcedureAddress` in-process driver — resolve an export (by name via the `ANSI_STRING`, or
/// by ordinal if `name` is NULL) in the mapped module at `base_address`.
///
/// # Safety
/// On-target; `base_address` a mapped module; `name` a valid `ANSI_STRING*` or NULL; `address`
/// writable.
#[cfg(target_arch = "x86_64")]
pub unsafe fn ldr_get_procedure_address(
    base_address: *mut c_void,
    name: *const c_void,
    ordinal: u32,
    address: *mut *mut c_void,
) -> u32 {
    let base = base_address as u64;
    if base == 0 {
        return 0xC000_000D; // STATUS_INVALID_PARAMETER
    }
    // SAFETY: reading the module's export directory + the optional ANSI_STRING name, and (for a
    // forwarded export) resolving the forwarder target over the process-wide MODULE_TABLE — the same
    // forwarder handling the static import snap does (else a forwarded proc address would be the
    // forwarder STRING, faulting on the first call).
    let addr = unsafe {
        let table = core::ptr::addr_of_mut!(MODULE_TABLE);
        let mut expansion = nt_ntdll::loader::reference_graph::ReferenceExpansion::new();
        if name.is_null() {
            let mut load_status = 0;
            let address = resolve_export_addr(
                base,
                true,
                &[],
                ordinal,
                table,
                &mut load_status,
                0,
                &mut expansion,
                None,
            );
            if load_status != 0 {
                return load_status;
            }
            address
        } else {
            // ANSI_STRING { Length(u16)@0, MaximumLength(u16)@2, Buffer(ptr)@8 }.
            let length = core::ptr::read_unaligned(name as *const u16) as usize;
            let buffer = core::ptr::read_unaligned((name as *const u8).add(8) as *const u64);
            if buffer == 0 || length == 0 {
                0
            } else {
                let mut nb = [0u8; 96];
                let l = length.min(96);
                for i in 0..l {
                    nb[i] = core::ptr::read_unaligned((buffer as *const u8).add(i));
                }
                let mut load_status = 0;
                let address = resolve_export_addr(
                    base,
                    false,
                    &nb[..l],
                    0,
                    table,
                    &mut load_status,
                    0,
                    &mut expansion,
                    None,
                );
                if load_status != 0 {
                    return load_status;
                }
                address
            }
        }
    };
    if addr == 0 {
        let status = if name.is_null() {
            nt_ntdll::loader::resolve::STATUS_ORDINAL_NOT_FOUND
        } else {
            nt_ntdll::loader::resolve::STATUS_ENTRYPOINT_NOT_FOUND
        };
        unsafe { report_procedure_miss(base, name, ordinal, status) };
        return status;
    }
    if !address.is_null() {
        // SAFETY: address writable per the contract.
        unsafe { core::ptr::write_unaligned(address, addr as *mut c_void) };
    }
    0
}

/// Name the module and export of a failed `LdrGetProcedureAddress` in the debug log.
///
/// # Safety
/// As [`ldr_get_procedure_address`].
#[cfg(target_arch = "x86_64")]
unsafe fn report_procedure_miss(base: u64, name: *const c_void, ordinal: u32, status: u32) {
    let table = unsafe { &*core::ptr::addr_of!(MODULE_TABLE) };
    let module = match table.index_by_base(base) {
        Some(index) => &table.mods[index].name[..table.mods[index].nlen as usize],
        None if base == unsafe { EXE_BASE } => &b"<image>"[..],
        None => &b"<unlisted>"[..],
    };
    let mut export = [0u8; 96];
    let mut export_len = 0;
    if !name.is_null() {
        let length = unsafe { core::ptr::read_unaligned(name as *const u16) } as usize;
        let buffer = unsafe { core::ptr::read_unaligned((name as *const u8).add(8) as *const u64) };
        if buffer != 0 {
            export_len = length.min(export.len());
            unsafe {
                core::ptr::copy_nonoverlapping(buffer as *const u8, export.as_mut_ptr(), export_len)
            };
        }
    }
    name_redirection::report_procedure_miss(
        module,
        (!name.is_null()).then_some(&export[..export_len]),
        ordinal,
        status,
    );
}

// ---------------------------------------------------------------------------------------------
// Step 4.C — RtlAdjustPrivilege over the live token plane.
//
// The real ntdll `RtlAdjustPrivilege` opens the selected process/thread token, adjusts one
// privilege, and returns its prior enabled state. The executive owns the persistent token state.
// ---------------------------------------------------------------------------------------------

const SSN_NT_OPEN_PROCESS_TOKEN: u32 = 129;
const SSN_NT_OPEN_THREAD_TOKEN: u32 = 135;
const SSN_NT_QUERY_INFORMATION_TOKEN: u32 = 163;
const SSN_NT_DUPLICATE_TOKEN: u32 = 72;
const SSN_NT_SET_INFORMATION_THREAD: u32 = 238;
const SSN_NT_ADJUST_PRIVILEGES_TOKEN: u32 = 12;
const SSN_NT_CLOSE: u32 = 27;

/// `TOKEN_QUERY`.
const TOKEN_QUERY: u32 = 0x08;
/// `TOKEN_ADJUST_PRIVILEGES (0x20) | TOKEN_QUERY (0x08)`.
const TOKEN_ADJUST_PRIVILEGES_QUERY: u32 = 0x28;
/// `SE_PRIVILEGE_ENABLED`.
const SE_PRIVILEGE_ENABLED: u32 = 0x2;

/// A general 4-register-arg syscall (`arg1..arg4`). TRAP transport (fallback): `mov r10,rcx; syscall`.
///
/// # Safety
/// On-target hosted-process syscall; the args must satisfy the target syscall's contract.
#[cfg(all(target_arch = "x86_64", not(feature = "native_transport")))]
#[inline]
unsafe fn syscall4(ssn: u32, a1: u64, a2: u64, a3: u64, a4: u64) -> u64 {
    let status: u64;
    // SAFETY: a hosted-process syscall trap serviced by the executive.
    unsafe {
        core::arch::asm!(
            "sub rsp, 0x28",
            "mov r10, {a1}",
            "mov rdx, {a2}",
            "mov r8,  {a3}",
            "mov r9,  {a4}",
            "mov eax, {ssn:e}",
            "syscall",
            "add rsp, 0x28",
            ssn = in(reg) ssn,
            a1 = in(reg) a1,
            a2 = in(reg) a2,
            a3 = in(reg) a3,
            a4 = in(reg) a4,
            out("rax") status,
            out("rcx") _, out("r11") _, out("r10") _, out("r8") _, out("r9") _,
            clobber_abi("system"),
        );
    }
    status
}

/// A general 4-register-arg syscall (`arg1..arg4`). NATIVE seL4-Call transport (ntdll_plan Step 6.A):
/// a real native `Call(CT_FAULT)` carrying the NT_NATIVE_SYSCALL request; NTSTATUS from reply MR0.
/// Delegates to the 6-arg helper with zero stack args (a3/a4 ride in MR4/MR5).
///
/// # Safety
/// On-target hosted-process syscall; the args must satisfy the target syscall's contract.
#[cfg(all(target_arch = "x86_64", feature = "native_transport"))]
#[inline]
unsafe fn syscall4(ssn: u32, a1: u64, a2: u64, a3: u64, a4: u64) -> u64 {
    // SAFETY: forwarding to the native 6-arg helper (a5/a6 = 0, unused by a 4-arg service).
    unsafe { native_syscall(ssn, a1, a2, a3, a4, 0, 0) }
}

/// SEH seam: a 2-arg syscall (`NtContinue(CONTEXT*, alertable)`). Transport-agnostic — delegates to
/// [`syscall4`] which flips between the trap + native transports with the rest of the surface.
///
/// # Safety
/// On-target hosted-process syscall; `a1` must satisfy the target syscall's contract.
#[cfg(target_arch = "x86_64")]
pub unsafe fn seh_syscall2(ssn: u32, a1: u64, a2: u64) -> u64 {
    // SAFETY: forwarding to the general 4-arg helper (a3/a4 unused).
    unsafe { syscall4(ssn, a1, a2, 0, 0) }
}

/// SEH seam: a 3-arg syscall (`NtRaiseException(record, context, first_chance)`).
///
/// # Safety
/// On-target hosted-process syscall; the args must satisfy the target syscall's contract.
#[cfg(target_arch = "x86_64")]
pub unsafe fn seh_syscall3(ssn: u32, a1: u64, a2: u64, a3: u64) -> u64 {
    // SAFETY: forwarding to the general 4-arg helper (a4 unused).
    unsafe { syscall4(ssn, a1, a2, a3, 0) }
}

/// SEH seam: the `(virtual_address, size)` of data directory `idx` in a mapped PE at `base`
/// (public wrapper over [`data_directory`] for the SEH module).
///
/// # Safety
/// `base` must be a mapped PE image (DOS + NT headers readable).
#[cfg(target_arch = "x86_64")]
pub unsafe fn data_directory_pub(base: u64, idx: u64) -> (u32, u32) {
    // SAFETY: mapped-image header read.
    unsafe { data_directory(base, idx) }
}

/// The NATIVE seL4-Call transport primitive (ntdll_plan Step 6.A). Builds the NT_NATIVE_SYSCALL
/// REQUEST message and issues a real native seL4 `Call(CT_FAULT)`:
///   MR0=SSN, MR1=caller-rsp, MR2 onward=the complete argument vector.
/// The native transport gathers stack arguments into the IPC buffer before calling the executive;
/// it never relies on a cross-address-space stack alias for syscall values.
///
/// # Safety
/// On-target hosted-process; args satisfy the service contract; register out-param pointers are
/// valid stack locals in the caller's frame.
#[cfg(all(target_arch = "x86_64", feature = "native_transport"))]
#[inline]
#[allow(clippy::too_many_arguments)]
unsafe fn native_syscall(ssn: u32, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64, a6: u64) -> u64 {
    // SAFETY: forwarding to the general native primitive (a7/a8 = 0, unused by a ≤6-arg service).
    unsafe { native_syscall8(ssn, a1, a2, a3, a4, a5, a6, 0, 0) }
}

/// Invoke a generated native Windows-ABI stub with its complete exact-arity vector.
#[cfg(all(target_arch = "x86_64", feature = "native_transport"))]
#[inline]
unsafe fn native_invoke(ssn: u32, arguments: &[u64]) -> u64 {
    match unsafe { nt_ntdll::trap_stubs::invoke_native_stub(ssn, arguments) } {
        Ok(status) => status,
        Err(nt_ntdll::trap_stubs::NativeStubError::UnknownService) => 0xC000_001C,
        Err(nt_ntdll::trap_stubs::NativeStubError::ArgumentCount) => 0xC000_000D,
    }
}

/// Internal callers have up to eight argument slots; only the service's exact prefix is passed.
///
/// # Safety
/// The selected NT service's pointer, handle and lifetime contracts must hold.
#[cfg(all(target_arch = "x86_64", feature = "native_transport"))]
#[inline]
#[allow(clippy::too_many_arguments)]
unsafe fn native_syscall8(
    ssn: u32,
    a1: u64,
    a2: u64,
    a3: u64,
    a4: u64,
    a5: u64,
    a6: u64,
    a7: u64,
    a8: u64,
) -> u64 {
    let Some(argc) = nt_ntdll::trap_stubs::native_stub_argc(ssn) else {
        return 0xC000_001C;
    };
    let arguments = [a1, a2, a3, a4, a5, a6, a7, a8];
    let Some(arguments) = arguments.get(..usize::from(argc)) else {
        return 0xC000_000D;
    };
    unsafe { native_invoke(ssn, arguments) }
}

/// `NtMapViewOfSection` through its generated ten-argument Windows-ABI entry.
///
/// # Safety
/// The out-parameter pointers must be valid for the selected service.
#[cfg(all(target_arch = "x86_64", feature = "native_transport"))]
#[inline]
#[allow(clippy::too_many_arguments)]
unsafe fn native_map_view(a1: u64, a2: u64, a3: u64, a4: u64, tail: [u64; 6]) -> u64 {
    unsafe {
        native_invoke(
            SSN_NT_MAP_VIEW_OF_SECTION,
            &[
                a1, a2, a3, a4, tail[0], tail[1], tail[2], tail[3], tail[4], tail[5],
            ],
        )
    }
}

/// A general 6-arg syscall. TRAP transport (fallback): arg1..4 registers, arg5/arg6 on the stack.
///
/// # Safety
/// On-target hosted-process syscall; args must satisfy the target syscall's contract.
#[cfg(all(target_arch = "x86_64", not(feature = "native_transport")))]
#[inline]
unsafe fn syscall6(ssn: u32, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64, a6: u64) -> u64 {
    let status: u64;
    // SAFETY: a hosted-process syscall trap serviced by the executive.
    unsafe {
        core::arch::asm!(
            "sub rsp, 0x38",
            "mov qword ptr [rsp+0x28], {a5}",
            "mov qword ptr [rsp+0x30], {a6}",
            "mov r10, {a1}",
            "mov rdx, {a2}",
            "mov r8,  {a3}",
            "mov r9,  {a4}",
            "mov eax, {ssn:e}",
            "syscall",
            "add rsp, 0x38",
            ssn = in(reg) ssn,
            a1 = in(reg) a1,
            a2 = in(reg) a2,
            a3 = in(reg) a3,
            a4 = in(reg) a4,
            a5 = in(reg) a5,
            a6 = in(reg) a6,
            out("rax") status,
            out("rcx") _, out("r11") _, out("r10") _, out("r8") _, out("r9") _,
            clobber_abi("system"),
        );
    }
    status
}

/// A general 6-arg syscall. NATIVE seL4-Call transport (ntdll_plan Step 6.A) — delegates to
/// [`native_syscall`] (a5/a6 at `[rsp+0x28/0x30]`, MR1=rsp).
///
/// # Safety
/// On-target hosted-process syscall; args must satisfy the target syscall's contract.
#[cfg(all(target_arch = "x86_64", feature = "native_transport"))]
#[inline]
unsafe fn syscall6(ssn: u32, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64, a6: u64) -> u64 {
    // SAFETY: forwarding to the native primitive.
    unsafe { native_syscall(ssn, a1, a2, a3, a4, a5, a6) }
}

#[cfg(target_arch = "x86_64")]
#[repr(C)]
struct SecurityQualityOfService {
    length: u32,
    impersonation_level: u32,
    context_tracking_mode: u8,
    effective_only: u8,
    _padding: u16,
}

#[cfg(target_arch = "x86_64")]
#[repr(C)]
struct RtlAcquireState {
    token: u64,
    old_impersonation_token: u64,
    old_privileges: *mut u8,
    new_privileges: *mut u8,
    flags: u32,
    old_priv_buffer: [u8; 1024],
}

#[cfg(target_arch = "x86_64")]
const _: () = {
    assert!(core::mem::size_of::<SecurityQualityOfService>() == 12);
    assert!(core::mem::align_of::<SecurityQualityOfService>() == 4);
    assert!(core::mem::offset_of!(RtlAcquireState, token) == 0);
    assert!(core::mem::offset_of!(RtlAcquireState, old_impersonation_token) == 8);
    assert!(core::mem::offset_of!(RtlAcquireState, old_privileges) == 0x10);
    assert!(core::mem::offset_of!(RtlAcquireState, new_privileges) == 0x18);
    assert!(core::mem::offset_of!(RtlAcquireState, flags) == 0x20);
    assert!(core::mem::offset_of!(RtlAcquireState, old_priv_buffer) == 0x24);
    assert!(core::mem::size_of::<RtlAcquireState>() == 0x428);
    assert!(core::mem::size_of::<ObjectAttributes>() == 0x30);
    assert!(core::mem::offset_of!(ObjectAttributes, security_qos) == 0x28);
};

#[cfg(target_arch = "x86_64")]
#[inline]
unsafe fn close_if_nonzero(handle: u64) {
    if handle != 0 {
        let _ = unsafe { syscall4(SSN_NT_CLOSE, handle, 0, 0, 0) };
    }
}

#[cfg(target_arch = "x86_64")]
unsafe fn open_current_thread_token(desired_access: u32, token: *mut u64) -> u64 {
    let mut status = unsafe {
        syscall4(
            SSN_NT_OPEN_THREAD_TOKEN,
            NT_CURRENT_THREAD,
            desired_access as u64,
            1,
            token as u64,
        )
    };
    if !nt_ntdll::rtl::privilege::nt_success(status as u32) {
        status = unsafe {
            syscall4(
                SSN_NT_OPEN_THREAD_TOKEN,
                NT_CURRENT_THREAD,
                desired_access as u64,
                0,
                token as u64,
            )
        };
    }
    status
}

#[cfg(target_arch = "x86_64")]
unsafe fn set_current_thread_token(token: u64) -> u64 {
    let captured = token;
    unsafe {
        syscall4(
            SSN_NT_SET_INFORMATION_THREAD,
            NT_CURRENT_THREAD,
            5,
            core::ptr::addr_of!(captured) as u64,
            core::mem::size_of::<u64>() as u64,
        )
    }
}

#[cfg(target_arch = "x86_64")]
unsafe fn duplicate_process_token(
    desired_access: u32,
    level: u32,
    context_tracking_mode: u8,
) -> Result<u64, u64> {
    const TOKEN_DUPLICATE: u64 = 0x2;
    let mut process_token = 0u64;
    let status = unsafe {
        syscall4(
            SSN_NT_OPEN_PROCESS_TOKEN,
            NT_CURRENT_PROCESS,
            TOKEN_DUPLICATE,
            core::ptr::addr_of_mut!(process_token) as u64,
            0,
        )
    };
    if !nt_ntdll::rtl::privilege::nt_success(status as u32) {
        return Err(status);
    }

    let qos = SecurityQualityOfService {
        length: core::mem::size_of::<SecurityQualityOfService>() as u32,
        impersonation_level: level,
        context_tracking_mode,
        effective_only: 0,
        _padding: 0,
    };
    let attributes = ObjectAttributes {
        length: core::mem::size_of::<ObjectAttributes>() as u32,
        _p0: 0,
        root_directory: 0,
        object_name: 0,
        attributes: 0,
        _p1: 0,
        security_descriptor: 0,
        security_qos: core::ptr::addr_of!(qos) as u64,
    };
    let mut duplicate = 0u64;
    let status = unsafe {
        syscall6(
            SSN_NT_DUPLICATE_TOKEN,
            process_token,
            desired_access as u64,
            core::ptr::addr_of!(attributes) as u64,
            0,
            2,
            core::ptr::addr_of_mut!(duplicate) as u64,
        )
    };
    unsafe { close_if_nonzero(process_token) };
    if nt_ntdll::rtl::privilege::nt_success(status as u32) {
        Ok(duplicate)
    } else {
        Err(status)
    }
}

/// Live `RtlImpersonateSelf` token open, duplicate, and thread assignment sequence.
#[cfg(target_arch = "x86_64")]
pub unsafe fn rtl_impersonate_self(level: u32) -> u64 {
    const TOKEN_IMPERSONATE: u32 = 0x4;
    let duplicate = match unsafe { duplicate_process_token(TOKEN_IMPERSONATE, level, 0) } {
        Ok(token) => token,
        Err(status) => return status,
    };
    let status = unsafe { set_current_thread_token(duplicate) };
    unsafe { close_if_nonzero(duplicate) };
    status
}

#[cfg(target_arch = "x86_64")]
unsafe fn free_acquire_state(state: *mut RtlAcquireState) {
    if state.is_null() {
        return;
    }
    let inline = unsafe { core::ptr::addr_of_mut!((*state).old_priv_buffer).cast::<u8>() };
    let old = unsafe { (*state).old_privileges };
    if !old.is_null() && old != inline {
        let _ = unsafe { crate::process_heap_free(old) };
    }
    let _ = unsafe { crate::process_heap_free(state.cast::<u8>()) };
}

#[cfg(target_arch = "x86_64")]
unsafe fn cleanup_failed_acquire(state: *mut RtlAcquireState) {
    use nt_ntdll::rtl::privilege::RTL_ACQUIRE_PRIVILEGE_IMPERSONATE;

    if unsafe { (*state).flags } & RTL_ACQUIRE_PRIVILEGE_IMPERSONATE != 0 {
        let old = unsafe { (*state).old_impersonation_token };
        let restore = unsafe { set_current_thread_token(old) };
        if !nt_ntdll::rtl::privilege::nt_success(restore as u32) {
            unsafe { crate::exports::rtl_raise_status(restore as u32) };
        }
        unsafe { close_if_nonzero(old) };
    }
    unsafe { close_if_nonzero((*state).token) };
    unsafe { free_acquire_state(state) };
}

/// Live `RtlAcquirePrivilege` implementation over the executive token syscalls.
#[cfg(target_arch = "x86_64")]
pub unsafe fn rtl_acquire_privilege(
    privileges: *const u32,
    count: u32,
    flags: u32,
    returned_state: *mut *mut c_void,
) -> u64 {
    use nt_ntdll::rtl::privilege::{
        acquire_allocation_size, acquire_strategy, normalize_acquire_flags,
        normalize_adjust_status, nt_success, AcquireStrategy, RTL_ACQUIRE_PRIVILEGE_IMPERSONATE,
    };

    const TOKEN_IMPERSONATE: u32 = 0x4;
    const TOKEN_ADJUST_QUERY: u32 = 0x28;
    const TOKEN_ADJUST_QUERY_IMPERSONATE: u32 = 0x2C;
    const STATUS_BUFFER_TOO_SMALL: u32 = 0xC000_0023;

    let flags = match normalize_acquire_flags(flags) {
        Ok(flags) => flags,
        Err(status) => return status as u64,
    };
    let size = match acquire_allocation_size(count) {
        Some(size) => size,
        None => return STATUS_NO_MEMORY,
    };
    let state = unsafe { crate::process_heap_alloc(size) }.cast::<RtlAcquireState>();
    if state.is_null() {
        return STATUS_NO_MEMORY;
    }
    unsafe { core::ptr::write_bytes(state.cast::<u8>(), 0, size) };

    let is_impersonating = unsafe { (*current_teb()).is_impersonating != 0 };
    let strategy = acquire_strategy(is_impersonating, flags);
    let mut status = 0u64;
    match strategy {
        AcquireStrategy::OpenExistingThreadToken => {
            status = unsafe {
                open_current_thread_token(
                    TOKEN_ADJUST_QUERY,
                    core::ptr::addr_of_mut!((*state).token),
                )
            };
        }
        AcquireStrategy::RevertThenDuplicateProcessToken => {
            status = unsafe {
                open_current_thread_token(
                    TOKEN_IMPERSONATE,
                    core::ptr::addr_of_mut!((*state).old_impersonation_token),
                )
            };
            if nt_success(status as u32) {
                unsafe { (*state).flags |= RTL_ACQUIRE_PRIVILEGE_IMPERSONATE };
                status = unsafe { set_current_thread_token(0) };
            }
        }
        AcquireStrategy::OpenProcessToken => {
            status = unsafe {
                syscall4(
                    SSN_NT_OPEN_PROCESS_TOKEN,
                    NT_CURRENT_PROCESS,
                    TOKEN_ADJUST_QUERY as u64,
                    core::ptr::addr_of_mut!((*state).token) as u64,
                    0,
                )
            };
        }
        AcquireStrategy::DuplicateProcessToken => {}
    }
    if !nt_success(status as u32) {
        unsafe { cleanup_failed_acquire(state) };
        return status;
    }

    if matches!(
        strategy,
        AcquireStrategy::DuplicateProcessToken | AcquireStrategy::RevertThenDuplicateProcessToken
    ) {
        let duplicate =
            match unsafe { duplicate_process_token(TOKEN_ADJUST_QUERY_IMPERSONATE, 3, 1) } {
                Ok(token) => token,
                Err(failure) => {
                    unsafe { cleanup_failed_acquire(state) };
                    return failure;
                }
            };
        unsafe { (*state).token = duplicate };
        status = unsafe { set_current_thread_token(duplicate) };
        if !nt_success(status as u32) {
            unsafe { cleanup_failed_acquire(state) };
            return status;
        }
        unsafe { (*state).flags |= RTL_ACQUIRE_PRIVILEGE_IMPERSONATE };
    }

    let old_inline = unsafe { core::ptr::addr_of_mut!((*state).old_priv_buffer).cast::<u8>() };
    let new_privileges = unsafe { state.cast::<u8>().add(0x424) };
    unsafe {
        (*state).old_privileges = old_inline;
        (*state).new_privileges = new_privileges;
        core::ptr::write_unaligned(new_privileges.cast::<u32>(), count);
        for index in 0..count as usize {
            let entry = new_privileges.add(4 + index * 12);
            core::ptr::write_unaligned(
                entry.cast::<u32>(),
                core::ptr::read_unaligned(privileges.add(index)),
            );
            core::ptr::write_unaligned(entry.add(4).cast::<i32>(), 0);
            core::ptr::write_unaligned(entry.add(8).cast::<u32>(), SE_PRIVILEGE_ENABLED);
        }
    }

    let mut old_size = 1024u32;
    loop {
        let mut return_length = 1024u32;
        status = unsafe {
            syscall6(
                SSN_NT_ADJUST_PRIVILEGES_TOKEN,
                (*state).token,
                0,
                (*state).new_privileges as u64,
                old_size as u64,
                (*state).old_privileges as u64,
                core::ptr::addr_of_mut!(return_length) as u64,
            )
        };
        if status as u32 == STATUS_BUFFER_TOO_SMALL {
            let replacement = unsafe { crate::process_heap_alloc(return_length as usize) };
            if replacement.is_null() {
                status = STATUS_NO_MEMORY;
                break;
            }
            let prior = unsafe { (*state).old_privileges };
            if prior != old_inline {
                let _ = unsafe { crate::process_heap_free(prior) };
            }
            unsafe { (*state).old_privileges = replacement };
            old_size = return_length;
            continue;
        }
        status = normalize_adjust_status(count, status as u32) as u64;
        break;
    }

    if !nt_success(status as u32) {
        unsafe { cleanup_failed_acquire(state) };
        return status;
    }
    unsafe { core::ptr::write(returned_state, state.cast::<c_void>()) };
    status
}

/// Restore the state returned by `RtlAcquirePrivilege` and release its token references.
#[cfg(target_arch = "x86_64")]
pub unsafe fn rtl_release_privilege(state: *mut c_void) {
    use nt_ntdll::rtl::privilege::{nt_success, RTL_ACQUIRE_PRIVILEGE_IMPERSONATE};

    let state = state.cast::<RtlAcquireState>();
    if state.is_null() {
        return;
    }
    if unsafe { (*state).flags } & RTL_ACQUIRE_PRIVILEGE_IMPERSONATE != 0 {
        let old = unsafe { (*state).old_impersonation_token };
        let status = unsafe { set_current_thread_token(old) };
        if !nt_success(status as u32) {
            unsafe { crate::exports::rtl_raise_status(status as u32) };
        }
        unsafe { close_if_nonzero(old) };
    } else {
        let status = unsafe {
            syscall6(
                SSN_NT_ADJUST_PRIVILEGES_TOKEN,
                (*state).token,
                0,
                (*state).old_privileges as u64,
                0,
                0,
                0,
            )
        };
        if !nt_success(status as u32) {
            unsafe { crate::exports::rtl_raise_status(status as u32) };
        }
    }
    unsafe { close_if_nonzero((*state).token) };
    unsafe { free_acquire_state(state) };
}

/// `RtlAdjustPrivilege(Privilege, Enable, CurrentThread, WasEnabled)` — the live-token implementation.
///
/// Opens the selected token, builds a one-entry `TOKEN_PRIVILEGES { count=1, luid={priv,0},
/// attrs=Enable?ENABLED:0 }`, calls `NtAdjustPrivilegesToken`, closes the token, and reports the prior
/// enabled state in `*was_enabled`. Returns the `NtAdjustPrivilegesToken` status.
///
/// # Safety
/// On-target hosted-process; `was_enabled` is null or a valid writable byte.
#[cfg(target_arch = "x86_64")]
pub unsafe fn rtl_adjust_privilege(
    privilege: u32,
    enable: u8,
    current_thread: u8,
    was_enabled: *mut u8,
) -> u64 {
    let mut token: u64 = 0;
    let st_open = if current_thread != 0 {
        // SAFETY: tries OpenAsSelf first, then the caller's impersonation identity like ReactOS.
        unsafe { open_current_thread_token(TOKEN_ADJUST_PRIVILEGES_QUERY, &mut token as *mut u64) }
    } else {
        // SAFETY: on-target NtOpenProcessToken call with a writable stack out-parameter.
        unsafe {
            syscall4(
                SSN_NT_OPEN_PROCESS_TOKEN,
                NT_CURRENT_PROCESS,
                TOKEN_ADJUST_PRIVILEGES_QUERY as u64,
                &mut token as *mut u64 as u64,
                0,
            )
        }
    };
    if st_open != 0 {
        return st_open;
    }
    // TOKEN_PRIVILEGES on the stack: PrivilegeCount(u32) + LUID_AND_ATTRIBUTES{ LUID(low u32,high
    // i32), Attributes(u32) }. Laid out as [count, luid_low, luid_high, attrs] u32s (16 bytes).
    let new_state: [u32; 4] = [
        1,                                                  // PrivilegeCount
        privilege,                                          // Luid.LowPart (SE_*_PRIVILEGE index)
        0,                                                  // Luid.HighPart
        if enable != 0 { SE_PRIVILEGE_ENABLED } else { 0 }, // Attributes
    ];
    let mut old_state: [u32; 4] = [1, 0, 0, 0];
    let mut ret_len: u32 = 0;
    // NtAdjustPrivilegesToken(Token, DisableAll=FALSE, &NewState, sizeof(OldState), &OldState,
    //                         &ReturnLength).
    // SAFETY: on-target token syscall; the buffers are valid stack locals.
    let st_adj = unsafe {
        syscall6(
            SSN_NT_ADJUST_PRIVILEGES_TOKEN,
            token,
            0, // DisableAllPrivileges = FALSE
            new_state.as_ptr() as u64,
            core::mem::size_of::<[u32; 4]>() as u64,
            old_state.as_mut_ptr() as u64,
            &mut ret_len as *mut u32 as u64,
        )
    };
    // NtClose(Token).
    // SAFETY: on-target; closing the token handle we opened.
    let _ = unsafe { syscall4(SSN_NT_CLOSE, token, 0, 0, 0) };
    if st_adj == 0x0000_0106 {
        return 0xC000_0061; // STATUS_PRIVILEGE_NOT_HELD
    }
    if (st_adj as u32 as i32) < 0 {
        return st_adj;
    }
    if !was_enabled.is_null() {
        let prev = if old_state[0] == 0 {
            enable != 0
        } else {
            (old_state[3] & SE_PRIVILEGE_ENABLED) != 0
        };
        // SAFETY: was_enabled is a valid writable byte per the contract.
        unsafe { core::ptr::write(was_enabled, prev as u8) };
    }
    st_adj
}

// ---------------------------------------------------------------------------------------------
// Step 4.C — RtlSetProcessIsCritical / RtlSetThreadIsCritical over the live info-class plane.
//
// Real ntdll optionally gates on PEB.NtGlobalFlag, queries the prior flag, then sets the persistent
// EPROCESS/ETHREAD BreakOnTermination field through the native information classes.
// ---------------------------------------------------------------------------------------------

const SSN_NT_SET_INFORMATION_PROCESS: u32 = 237;
const SSN_NT_QUERY_INFORMATION_PROCESS_CRITICAL: u32 = 161;
const SSN_NT_QUERY_INFORMATION_THREAD_CRITICAL: u32 = 162;
/// `ProcessBreakOnTermination` info class.
const PROCESS_BREAK_ON_TERMINATION: u64 = 0x1D;
/// `ThreadBreakOnTermination` info class.
const THREAD_BREAK_ON_TERMINATION: u64 = 0x12;
/// `NtCurrentThread()` pseudo-handle `(HANDLE)-2`.
const NT_CURRENT_THREAD: u64 = u64::MAX - 1;
const FLG_ENABLE_SYSTEM_CRIT_BREAKS: u32 = 0x0010_0000;

unsafe fn critical_breaks_enabled() -> bool {
    let peb: u64;
    unsafe {
        core::arch::asm!(
            "mov {}, gs:[0x60]",
            out(reg) peb,
            options(nostack, preserves_flags, readonly)
        )
    };
    peb != 0
        && unsafe { core::ptr::read_unaligned((peb + 0xBC) as *const u32) }
            & FLG_ENABLE_SYSTEM_CRIT_BREAKS
            != 0
}

/// `RtlSetProcessIsCritical(New, Old, CheckFlag)` — set/clear ProcessBreakOnTermination via a live
/// `NtSetInformationProcess`. `*old` reports the queried prior state when requested.
///
/// # Safety
/// On-target hosted-process; `old` null or a valid writable byte.
#[cfg(target_arch = "x86_64")]
pub unsafe fn rtl_set_process_is_critical(new: u8, old: *mut u8, check_flag: u8) -> u64 {
    if !old.is_null() {
        // SAFETY: caller-provided writable byte.
        unsafe { core::ptr::write(old, 0) };
    }
    if check_flag != 0 && !unsafe { critical_breaks_enabled() } {
        return 0xC000_0001; // STATUS_UNSUCCESSFUL
    }
    if !old.is_null() {
        let mut previous = 0u32;
        let _ = unsafe {
            syscall6(
                SSN_NT_QUERY_INFORMATION_PROCESS_CRITICAL,
                NT_CURRENT_PROCESS,
                PROCESS_BREAK_ON_TERMINATION,
                &mut previous as *mut u32 as u64,
                core::mem::size_of::<u32>() as u64,
                0,
                0,
            )
        };
        unsafe { core::ptr::write(old, previous as u8) };
    }
    let value: u32 = (new != 0) as u32;
    // NtSetInformationProcess(NtCurrentProcess(), ProcessBreakOnTermination, &value, sizeof(ULONG)).
    // SAFETY: on-target syscall; &value is a valid stack in-param.
    unsafe {
        syscall4(
            SSN_NT_SET_INFORMATION_PROCESS,
            NT_CURRENT_PROCESS,
            PROCESS_BREAK_ON_TERMINATION,
            &value as *const u32 as u64,
            core::mem::size_of::<u32>() as u64,
        )
    }
}

/// `RtlSetThreadIsCritical(New, Old, CheckFlag)` — set/clear ThreadBreakOnTermination via a live
/// `NtSetInformationThread`.
///
/// # Safety
/// On-target hosted-process; `old` null or a valid writable byte.
#[cfg(target_arch = "x86_64")]
pub unsafe fn rtl_set_thread_is_critical(new: u8, old: *mut u8, check_flag: u8) -> u64 {
    if !old.is_null() {
        // SAFETY: caller-provided writable byte.
        unsafe { core::ptr::write(old, 0) };
    }
    if check_flag != 0 && !unsafe { critical_breaks_enabled() } {
        return 0xC000_0001;
    }
    if !old.is_null() {
        let mut previous = 0u32;
        let _ = unsafe {
            syscall6(
                SSN_NT_QUERY_INFORMATION_THREAD_CRITICAL,
                NT_CURRENT_THREAD,
                THREAD_BREAK_ON_TERMINATION,
                &mut previous as *mut u32 as u64,
                core::mem::size_of::<u32>() as u64,
                0,
                0,
            )
        };
        unsafe { core::ptr::write(old, previous as u8) };
    }
    let value: u32 = (new != 0) as u32;
    // NtSetInformationThread(NtCurrentThread(), ThreadBreakOnTermination, &value, sizeof(ULONG)).
    // SAFETY: on-target syscall; &value is a valid stack in-param.
    unsafe {
        syscall4(
            SSN_NT_SET_INFORMATION_THREAD,
            NT_CURRENT_THREAD,
            THREAD_BREAK_ON_TERMINATION,
            &value as *const u32 as u64,
            core::mem::size_of::<u32>() as u64,
        )
    }
}

// ---------------------------------------------------------------------------------------------
// Step 4.C — RtlCreateUserThread over the live NtCreateThread plane.
//
// Real ntdll `RtlCreateUserThread` allocates a stack, builds an INITIAL_TEB + a CONTEXT (Rip =
// StartAddress, Rcx = Parameter, Rsp = stack top), and calls `NtCreateThread`. Our executive's smss
// (pi 0) NtCreateThread handler reads Context* at [rsp+0x30] (arg6), then Context.Rip@0xF8 =
// StartAddress and Context.Rcx@0x80 = Parameter, and spawns the REAL SmpApiLoop thread in smss's
// VSpace (`spawn_sm_loop_thread`). So building that exact CONTEXT + issuing NtCreateThread here is the
// honest live implementation — smss's SM API worker thread actually gets created.
// ---------------------------------------------------------------------------------------------

const SSN_NT_CREATE_THREAD: u32 = 55;
/// `THREAD_ALL_ACCESS`.
const THREAD_ALL_ACCESS: u64 = 0x001F_FFFF;
/// Best-effort current-image stack defaults from `PEB->ImageBaseAddress` optional header.
///
/// # Safety
/// On-target; reads the current PEB and mapped image headers.
#[cfg(target_arch = "x86_64")]
unsafe fn current_image_stack_defaults() -> (usize, usize) {
    let mut commit = nt_ntdll::rtl::user_stack::DEFAULT_STACK_COMMIT;
    let mut reserve = nt_ntdll::rtl::user_stack::DEFAULT_STACK_RESERVE;
    // SAFETY: current hosted thread has a PEB at GS:[0x60].
    unsafe {
        let peb: *const u8;
        core::arch::asm!("mov {}, gs:[0x60]", out(reg) peb, options(nostack, preserves_flags, readonly));
        if peb.is_null() {
            return (commit, reserve);
        }
        let image = core::ptr::read_unaligned(peb.add(0x10) as *const u64);
        if image < 0x1_0000 || core::ptr::read_unaligned(image as *const u16) != 0x5A4D {
            return (commit, reserve);
        }
        let e_lfanew = core::ptr::read_unaligned((image + 0x3C) as *const u32) as u64;
        let nt = image + e_lfanew;
        if core::ptr::read_unaligned(nt as *const u32) != 0x0000_4550 {
            return (commit, reserve);
        }
        let opt = nt + 24;
        let magic = core::ptr::read_unaligned(opt as *const u16);
        if magic == 0x20B {
            reserve = core::ptr::read_unaligned((opt + 0x48) as *const u64) as usize;
            commit = core::ptr::read_unaligned((opt + 0x50) as *const u64) as usize;
        } else if magic == 0x10B {
            reserve = core::ptr::read_unaligned((opt + 0x48) as *const u32) as usize;
            commit = core::ptr::read_unaligned((opt + 0x4C) as *const u32) as usize;
        }
    }
    (commit, reserve)
}

/// `RtlCreateUserStack(CommittedStackSize, MaximumStackSize, ZeroBits, PageSize,
/// ReserveAlignment, InitialTeb) -> NTSTATUS`.
///
/// # Safety
/// On-target hosted process; `initial_teb` must be writable for an `INITIAL_TEB`.
#[cfg(target_arch = "x86_64")]
pub unsafe fn rtl_create_user_stack(
    committed_stack_size: usize,
    maximum_stack_size: usize,
    zero_bits: u32,
    commit_alignment: usize,
    reserve_alignment: usize,
    initial_teb: *mut u64,
) -> u32 {
    let (default_commit, default_reserve) = unsafe { current_image_stack_defaults() };
    let layout = match nt_ntdll::rtl::user_stack::create_user_stack_layout(
        committed_stack_size,
        maximum_stack_size,
        zero_bits,
        commit_alignment,
        reserve_alignment,
        default_commit,
        default_reserve,
    ) {
        Ok(layout) => layout,
        Err(status) => return status,
    };
    unsafe {
        rtl_allocate_user_stack_in_process(NT_CURRENT_PROCESS, layout, zero_bits, initial_teb)
    }
}

/// Build a user stack in the process that will own it.
///
/// # Safety
/// `process_handle` must grant VM operation access and `initial_teb` must be writable.
#[cfg(target_arch = "x86_64")]
unsafe fn rtl_allocate_user_stack_in_process(
    process_handle: u64,
    layout: nt_ntdll::rtl::user_stack::UserStackLayout,
    zero_bits: u32,
    initial_teb: *mut u64,
) -> u32 {
    if initial_teb.is_null() {
        return 0xC000_000D; // STATUS_INVALID_PARAMETER
    }
    let (allocation_base, actual_reserve) = match unsafe {
        nt_allocate_virtual_memory_in_process_raw(
            process_handle,
            0,
            layout.reserve,
            zero_bits,
            MEM_RESERVE,
            PAGE_READWRITE,
        )
    } {
        Ok(pair) => pair,
        Err(status) => return status,
    };
    let layout = nt_ntdll::rtl::user_stack::UserStackLayout {
        reserve: actual_reserve,
        ..layout
    };
    let stack_limit = allocation_base + layout.reserve as u64 - layout.commit as u64;
    let commit_base = if layout.guard != 0 {
        stack_limit - layout.guard as u64
    } else {
        stack_limit
    };
    let commit_size = layout.commit + layout.guard;
    if let Err(status) = unsafe {
        nt_allocate_virtual_memory_in_process_raw(
            process_handle,
            commit_base,
            commit_size,
            0,
            MEM_COMMIT,
            PAGE_READWRITE,
        )
    } {
        let _ = unsafe { nt_release_virtual_memory_in_process(process_handle, allocation_base) };
        return status;
    }
    if layout.guard != 0 {
        let status = unsafe {
            nt_protect_virtual_memory_in_process(
                process_handle,
                commit_base,
                layout.guard,
                PAGE_READWRITE | PAGE_GUARD,
            )
        };
        if (status as i32) < 0 {
            let _ =
                unsafe { nt_release_virtual_memory_in_process(process_handle, allocation_base) };
            return status;
        }
    }

    let fields = nt_ntdll::rtl::user_stack::initial_teb_fields(allocation_base, layout);
    // SAFETY: initial_teb points at five pointer-width fields.
    unsafe {
        core::ptr::write_unaligned(initial_teb.add(0), fields.previous_stack_base);
        core::ptr::write_unaligned(initial_teb.add(1), fields.previous_stack_limit);
        core::ptr::write_unaligned(initial_teb.add(2), fields.stack_base);
        core::ptr::write_unaligned(initial_teb.add(3), fields.stack_limit);
        core::ptr::write_unaligned(initial_teb.add(4), fields.allocated_stack_base);
    }
    0
}

/// `RtlFreeUserStack(DeallocationStack)`.
///
/// # Safety
/// On-target hosted process; `deallocation_stack` should come from `RtlCreateUserStack`.
#[cfg(target_arch = "x86_64")]
pub unsafe fn rtl_free_user_stack(deallocation_stack: u64) {
    if deallocation_stack != 0 {
        let _ = unsafe { nt_release_virtual_memory(deallocation_stack) };
    }
}

/// An 8-arg syscall. TRAP transport (fallback): arg1..4 registers; arg5..8 on the stack.
///
/// # Safety
/// On-target hosted-process syscall; args must satisfy the target syscall's contract.
#[cfg(all(target_arch = "x86_64", not(feature = "native_transport")))]
#[inline]
#[allow(clippy::too_many_arguments)]
unsafe fn syscall8(
    ssn: u32,
    a1: u64,
    a2: u64,
    a3: u64,
    a4: u64,
    a5: u64,
    a6: u64,
    a7: u64,
    a8: u64,
) -> u64 {
    let status: u64;
    // SAFETY: a hosted-process syscall trap serviced by the executive.
    unsafe {
        core::arch::asm!(
            "sub rsp, 0x48",
            "mov qword ptr [rsp+0x28], {a5}",
            "mov qword ptr [rsp+0x30], {a6}",
            "mov qword ptr [rsp+0x38], {a7}",
            "mov qword ptr [rsp+0x40], {a8}",
            "mov r10, {a1}",
            "mov rdx, {a2}",
            "mov r8,  {a3}",
            "mov r9,  {a4}",
            "mov eax, {ssn:e}",
            "syscall",
            "add rsp, 0x48",
            ssn = in(reg) ssn,
            a1 = in(reg) a1, a2 = in(reg) a2, a3 = in(reg) a3, a4 = in(reg) a4,
            a5 = in(reg) a5, a6 = in(reg) a6, a7 = in(reg) a7, a8 = in(reg) a8,
            out("rax") status,
            out("rcx") _, out("r11") _, out("r10") _, out("r8") _, out("r9") _,
            clobber_abi("system"),
        );
    }
    status
}

/// An 8-arg syscall. NATIVE seL4-Call transport (ntdll_plan Step 6.A): MR0=SSN, MR1=rsp, MR2=a1,
/// MR3=a2, MR4=a3, MR5=a4 (IPC buffer), and a5..a8 on the stack at `[rsp+0x28/0x30/0x38/0x40]` (read
/// by the executive via its mirror). Same request as [`native_syscall`] but with two more stack args.
///
/// # Safety
/// On-target hosted-process syscall; args must satisfy the target syscall's contract.
#[cfg(all(target_arch = "x86_64", feature = "native_transport"))]
#[inline]
#[allow(clippy::too_many_arguments)]
unsafe fn syscall8(
    ssn: u32,
    a1: u64,
    a2: u64,
    a3: u64,
    a4: u64,
    a5: u64,
    a6: u64,
    a7: u64,
    a8: u64,
) -> u64 {
    // SAFETY: forwarding to the general native primitive.
    unsafe { native_syscall8(ssn, a1, a2, a3, a4, a5, a6, a7, a8) }
}

/// `RtlCreateUserThread(Process, ThreadSD, CreateSuspended, StackZeroBits, StackReserve, StackCommit,
/// StartAddress, Parameter, ThreadHandle, ClientId) -> NTSTATUS`. The live implementation.
///
/// Allocates a thread stack from the process heap-adjacent VM (`NtAllocateVirtualMemory`), builds the
/// amd64 CONTEXT (`Rip=StartAddress, Rcx=Parameter, Rsp=stack top`) + an INITIAL_TEB, then calls
/// `NtCreateThread`. The executive reads Context.Rip/Rcx and spawns the real thread; it writes
/// `*ThreadHandle` (arg1) and `*ClientId` (arg5). Returns the `NtCreateThread` status.
///
/// # Safety
/// On-target hosted-process; `thread_handle`/`client_id` valid writable out-pointers (or null for cid).
#[cfg(target_arch = "x86_64")]
#[allow(clippy::too_many_arguments)]
pub unsafe fn rtl_create_user_thread(
    process: u64,
    thread_sd: u64,
    create_suspended: u8,
    stack_zero_bits: u32,
    stack_reserve: usize,
    stack_commit: usize,
    start_address: u64,
    parameter: u64,
    thread_handle: *mut u64,
    client_id: *mut u64,
) -> u64 {
    let context = |bytes: &mut [u8], stack_base| {
        nt_thread_start::initialize_amd64_user_context(bytes, start_address, parameter, stack_base)
    };
    // SAFETY: the caller's contract.
    unsafe {
        create_thread_with_context(
            process, thread_sd, create_suspended, stack_zero_bits, stack_reserve, stack_commit,
            context, thread_handle, client_id,
        )
    }
}

/// Create a thread on a new stack in `process`. `initialize_context` fills in its CONTEXT for
/// that stack.
///
/// # Safety
/// As [`rtl_create_user_thread`].
#[cfg(target_arch = "x86_64")]
#[allow(clippy::too_many_arguments)]
unsafe fn create_thread_with_context(
    process: u64,
    thread_sd: u64,
    create_suspended: u8,
    stack_zero_bits: u32,
    stack_reserve: usize,
    stack_commit: usize,
    initialize_context: impl FnOnce(&mut [u8], u64) -> bool,
    thread_handle: *mut u64,
    client_id: *mut u64,
) -> u64 {
    let mut initial_teb = [0u64; 5];
    let (default_commit, default_reserve) = if process == NT_CURRENT_PROCESS {
        unsafe { current_image_stack_defaults() }
    } else {
        (
            nt_ntdll::rtl::user_stack::DEFAULT_PAGE_SIZE,
            nt_ntdll::rtl::user_stack::DEFAULT_RESERVE_ALIGNMENT,
        )
    };
    let layout = match nt_ntdll::rtl::user_stack::create_process_user_stack_layout(
        stack_commit,
        stack_reserve,
        stack_zero_bits,
        default_commit,
        default_reserve,
    ) {
        Ok(layout) => layout,
        Err(status) => return status as u64,
    };
    let stack_status = unsafe {
        rtl_allocate_user_stack_in_process(
            process,
            layout,
            stack_zero_bits,
            initial_teb.as_mut_ptr(),
        )
    };
    if (stack_status as i32) < 0 {
        return stack_status as u64;
    }
    // Build the CONTEXT record on the current stack (zeroed, then Rip/Rcx/Rsp set). It must live long
    // enough for the executive's stack-mirror read during the syscall — a stack local of this fn.
    let mut context = nt_thread_start::AlignedAmd64Context::zeroed();
    let initialized = initialize_context(context.as_bytes_mut(), initial_teb[2]);
    debug_assert!(initialized);
    // NtCreateThread(&ThreadHandle, THREAD_ALL_ACCESS, ObjectAttributes=NULL, ProcessHandle,
    //                &ClientId, &Context, &InitialTeb, CreateSuspended).
    // SAFETY: on-target; all pointers are valid stack locals / the caller's out-params.
    let mut created_handle = 0u64;
    let mut created_client_id = [0u64; 2];
    let object_attributes = ObjectAttributes {
        length: core::mem::size_of::<ObjectAttributes>() as u32,
        _p0: 0,
        root_directory: 0,
        object_name: 0,
        attributes: 0,
        _p1: 0,
        security_descriptor: thread_sd,
        security_qos: 0,
    };
    let status = unsafe {
        syscall8(
            SSN_NT_CREATE_THREAD,
            core::ptr::addr_of_mut!(created_handle) as u64,
            THREAD_ALL_ACCESS,
            core::ptr::addr_of!(object_attributes) as u64,
            process,
            created_client_id.as_mut_ptr() as u64,
            context.as_ptr() as u64,
            initial_teb.as_ptr() as u64,
            (create_suspended != 0) as u64,
        )
    };
    if (status as u32 as i32) < 0 {
        let _ = unsafe { nt_release_virtual_memory_in_process(process, initial_teb[4]) };
        return status;
    }
    if thread_handle.is_null() {
        let _ = unsafe { syscall4(SSN_NT_CLOSE, created_handle, 0, 0, 0) };
    } else {
        unsafe { core::ptr::write(thread_handle, created_handle) };
    }
    if !client_id.is_null() {
        unsafe {
            core::ptr::copy_nonoverlapping(created_client_id.as_ptr(), client_id, 2);
        }
    }
    status
}

// ---------------------------------------------------------------------------------------------
// ReactOS-compatible normal thread-pool lane.
// ---------------------------------------------------------------------------------------------

const RTL_TIMER_QUEUE_CAPACITY: usize = 4;
const RTL_TIMERS_PER_QUEUE: usize = 16;
const RTL_TIMER_HANDLE_CAPACITY: usize = RTL_TIMER_QUEUE_CAPACITY * RTL_TIMERS_PER_QUEUE;
const RTL_REGISTERED_WAIT_CAPACITY: usize = 32;
const RTL_ASYNC_HANDLE_MARKER: u64 = 0x0000_5250_0000_0000;
const RTL_ASYNC_HANDLE_MASK: u64 = 0xFFFF_FFF0_0000_0000;
const RTL_ASYNC_QUEUE_KIND: u64 = 1;
const RTL_ASYNC_TIMER_KIND: u64 = 2;
const RTL_ASYNC_WAIT_KIND: u64 = 3;
const RTL_ASYNC_FREE: u8 = 0;
const RTL_ASYNC_LIVE: u8 = 1;
const RTL_ASYNC_RETIRED: u8 = 2;
const RTL_ASYNC_RESERVED: u8 = 3;

/// Guards the timer queues, their handles and the registered waits.
static RTL_ASYNC_LOCK: ProcessLock<()> = ProcessLock::new(());

fn rtl_async_lock() -> ProcessLockGuard<'static, ()> {
    RTL_ASYNC_LOCK.lock()
}

struct RtlTimerQueueSlot {
    state: u8,
    generation: u32,
    model: nt_rtl_timer_wait::timer::TimerQueue<RTL_TIMERS_PER_QUEUE>,
}

impl RtlTimerQueueSlot {
    const fn new() -> Self {
        Self {
            state: RTL_ASYNC_FREE,
            generation: 0,
            model: nt_rtl_timer_wait::timer::TimerQueue::new(),
        }
    }
}

struct RtlTimerHandleSlot {
    state: u8,
    generation: u32,
    queue_token: u64,
    timer_index: u16,
    timer_generation: u32,
}

struct RtlRegisteredWaitSlot {
    state: u8,
    generation: u32,
    model: Option<nt_rtl_timer_wait::registered_wait::RegisteredWait>,
    deadline: Option<nt_rtl_timer_wait::registered_wait::WaitDeadline>,
    cancel_requested: bool,
    dispatch_pending: bool,
    dispatch_timed_out: bool,
    dispatch_failures: u8,
    callback: u64,
    context: u64,
    queue_flags: u32,
    captured_token: u64,
}

impl RtlRegisteredWaitSlot {
    const fn new() -> Self {
        Self {
            state: RTL_ASYNC_FREE,
            generation: 0,
            model: None,
            deadline: None,
            cancel_requested: false,
            dispatch_pending: false,
            dispatch_timed_out: false,
            dispatch_failures: 0,
            callback: 0,
            context: 0,
            queue_flags: 0,
            captured_token: 0,
        }
    }
}

impl RtlTimerHandleSlot {
    const fn new() -> Self {
        Self {
            state: RTL_ASYNC_FREE,
            generation: 0,
            queue_token: 0,
            timer_index: 0,
            timer_generation: 0,
        }
    }
}

static mut RTL_TIMER_QUEUES: [RtlTimerQueueSlot; RTL_TIMER_QUEUE_CAPACITY] =
    [const { RtlTimerQueueSlot::new() }; RTL_TIMER_QUEUE_CAPACITY];
static mut RTL_TIMER_HANDLES: [RtlTimerHandleSlot; RTL_TIMER_HANDLE_CAPACITY] =
    [const { RtlTimerHandleSlot::new() }; RTL_TIMER_HANDLE_CAPACITY];
static mut RTL_REGISTERED_WAITS: [RtlRegisteredWaitSlot; RTL_REGISTERED_WAIT_CAPACITY] =
    [const { RtlRegisteredWaitSlot::new() }; RTL_REGISTERED_WAIT_CAPACITY];
static RTL_DEFAULT_TIMER_QUEUE: AtomicU64 = AtomicU64::new(0);

const fn rtl_async_handle(kind: u64, index: usize, generation: u32) -> u64 {
    RTL_ASYNC_HANDLE_MARKER
        | (kind << 32)
        | ((generation as u64 & 0x00FF_FFFF) << 8)
        | (index as u64 + 1)
}

fn rtl_async_handle_parts(handle: u64, kind: u64, capacity: usize) -> Option<(usize, u32)> {
    if handle & RTL_ASYNC_HANDLE_MASK != RTL_ASYNC_HANDLE_MARKER || (handle >> 32) & 0xF != kind {
        return None;
    }
    let encoded_index = (handle & 0xFF) as usize;
    let generation = ((handle >> 8) & 0x00FF_FFFF) as u32;
    if encoded_index == 0 || encoded_index > capacity || generation == 0 {
        return None;
    }
    Some((encoded_index - 1, generation))
}

fn next_rtl_generation(generation: u32) -> u32 {
    (generation.wrapping_add(1) & 0x00FF_FFFF).max(1)
}

unsafe fn rtl_timer_queue_slot_mut(
    token: u64,
    allow_retired: bool,
) -> Option<&'static mut RtlTimerQueueSlot> {
    let (index, generation) =
        rtl_async_handle_parts(token, RTL_ASYNC_QUEUE_KIND, RTL_TIMER_QUEUE_CAPACITY)?;
    let slot = unsafe { &mut (*core::ptr::addr_of_mut!(RTL_TIMER_QUEUES))[index] };
    let accepted =
        slot.state == RTL_ASYNC_LIVE || (allow_retired && slot.state == RTL_ASYNC_RETIRED);
    (accepted && slot.generation == generation).then_some(slot)
}

unsafe fn rtl_timer_handle_slot_mut(
    token: u64,
    allow_retired: bool,
) -> Option<&'static mut RtlTimerHandleSlot> {
    let (index, generation) =
        rtl_async_handle_parts(token, RTL_ASYNC_TIMER_KIND, RTL_TIMER_HANDLE_CAPACITY)?;
    let slot = unsafe { &mut (*core::ptr::addr_of_mut!(RTL_TIMER_HANDLES))[index] };
    let accepted =
        slot.state == RTL_ASYNC_LIVE || (allow_retired && slot.state == RTL_ASYNC_RETIRED);
    (accepted && slot.generation == generation).then_some(slot)
}

unsafe fn rtl_registered_wait_slot_mut(
    token: u64,
    allow_retired: bool,
) -> Option<&'static mut RtlRegisteredWaitSlot> {
    let (index, generation) =
        rtl_async_handle_parts(token, RTL_ASYNC_WAIT_KIND, RTL_REGISTERED_WAIT_CAPACITY)?;
    let slot = unsafe { &mut (*core::ptr::addr_of_mut!(RTL_REGISTERED_WAITS))[index] };
    let accepted =
        slot.state == RTL_ASYNC_LIVE || (allow_retired && slot.state == RTL_ASYNC_RETIRED);
    (accepted && slot.generation == generation && slot.model.is_some()).then_some(slot)
}

fn rtl_timer_key(slot: &RtlTimerHandleSlot) -> Option<nt_rtl_timer_wait::timer::TimerKey> {
    nt_rtl_timer_wait::timer::TimerKey::from_parts(slot.timer_index, slot.timer_generation)
}

const SSN_NT_CREATE_IO_COMPLETION: u32 = 40;
const SSN_NT_CREATE_EVENT: u32 = 37;
const SSN_NT_DELAY_EXECUTION: u32 = 61;
const SSN_NT_QUERY_SYSTEM_TIME: u32 = 182;
const SSN_NT_REMOVE_IO_COMPLETION: u32 = 198;
const SSN_NT_RESUME_THREAD: u32 = 214;
const SSN_NT_SET_INFORMATION_FILE: u32 = 233;
const SSN_NT_SET_IO_COMPLETION: u32 = 241;
const SSN_NT_TERMINATE_THREAD: u32 = 267;
const SSN_NT_WAIT_FOR_MULTIPLE_OBJECTS: u32 = 280;
const SSN_NT_WAIT_FOR_SINGLE_OBJECT: u32 = 281;

const IO_COMPLETION_ALL_ACCESS: u64 = 0x001F_0003;
const EVENT_ALL_ACCESS: u64 = 0x001F_0003;
const SYNCHRONIZATION_EVENT: u64 = 1;
const WAIT_ANY: u64 = 1;
const TOKEN_IMPERSONATE: u64 = 0x0004;
const THREAD_IMPERSONATION_TOKEN: u64 = 5;
const STATUS_SUCCESS_U32: u32 = 0;
const STATUS_UNSUCCESSFUL_U32: u32 = 0xC000_0001;
const STATUS_QUOTA_EXCEEDED_U32: u32 = 0xC000_0044;
const STATUS_INSUFFICIENT_RESOURCES_U32: u32 = 0xC000_009A;
const STATUS_CANT_WAIT_U32: u32 = 0xC000_00D8;
const STATUS_TIMEOUT_U32: u32 = 0x0000_0102;

const POOL_UNINITIALIZED: u32 = 0;
const POOL_INITIALIZING: u32 = 1;
const POOL_READY: u32 = 2;
const WORKER_STOPPED: u32 = 0;
const WORKER_STARTING: u32 = 1;
const WORKER_ALIVE: u32 = 2;
const WORKER_FAILED: u32 = 3;
const COMPLETION_WORKER_IDLE_TIMEOUT_100NS: i64 = -10_000_000;

static WORK_POOL_INIT_STATE: AtomicU32 = AtomicU32::new(POOL_UNINITIALIZED);
static WORK_POOL_PORT: AtomicU64 = AtomicU64::new(0);
static RTL_ASYNC_WAKE_EVENT: AtomicU64 = AtomicU64::new(0);
static RTL_SCHEDULER_WORKER_TID: AtomicU64 = AtomicU64::new(0);
static RTL_COMPLETION_WORKER_TIDS: [AtomicU64; nt_rtl_work_item::MAX_COMPLETION_WORKERS] =
    [const { AtomicU64::new(0) }; nt_rtl_work_item::MAX_COMPLETION_WORKERS];
static RTL_SCHEDULER_WORKER_STATE: AtomicU32 = AtomicU32::new(WORKER_STOPPED);
/// The work pool's bookkeeping.
struct WorkPool {
    counters: nt_rtl_work_item::PoolCounters,
    fleet: nt_rtl_work_item::WorkerFleet,
}

impl WorkPool {
    const fn new() -> Self {
        Self {
            counters: nt_rtl_work_item::PoolCounters::new(),
            fleet: nt_rtl_work_item::WorkerFleet::new(),
        }
    }
}

static WORK_POOL: ProcessLock<WorkPool> = ProcessLock::new(WorkPool::new());

#[cfg(target_arch = "x86_64")]
pub(crate) unsafe fn reset_process_runtime_state_for_new_process() {
    runtime_loader_trace::reset();
    name_redirection::reset();
    crate::exports::reset_activation_section_lookup_failures();
    unsafe {
        CSR_API_PORT = 0;
        CSR_PORT_HEAP = 0;
        CSR_PORT_MEMORY_DELTA = 0;
        CSR_PROCESS_ID = 0;
    }
    CSR_INSIDE_PROCESS.store(false, Ordering::Release);
    CSR_NATIVE_STATIC_DATA_PUBLISHED.store(false, Ordering::Release);
    CSR_CONNECTED.store(false, Ordering::Release);
    IMAGE_EXEC_OPTIONS_KEY.store(0, Ordering::Release);

    unsafe {
        MODULE_TABLE = ModuleTable::new();
        THREAD_INIT_LEDGER = nt_ntdll::loader::lifecycle::ThreadInitLedger::new();
        STATIC_TLS_CATALOG = nt_ntdll::loader::tls::StaticTlsCatalog::new();
        EXE_BASE = 0;
        SEH_SELFTEST_DONE = false;
        LDR_STATE = LdrState::new();

        RTL_ASYNC_LOCK.reset(());
        RTL_TIMER_QUEUES = [const { RtlTimerQueueSlot::new() }; RTL_TIMER_QUEUE_CAPACITY];
        RTL_TIMER_HANDLES = [const { RtlTimerHandleSlot::new() }; RTL_TIMER_HANDLE_CAPACITY];
        RTL_REGISTERED_WAITS =
            [const { RtlRegisteredWaitSlot::new() }; RTL_REGISTERED_WAIT_CAPACITY];
        WORK_POOL.reset(WorkPool::new());
    }
    RTL_DEFAULT_TIMER_QUEUE.store(0, Ordering::Release);
    WORK_POOL_INIT_STATE.store(POOL_UNINITIALIZED, Ordering::Release);
    WORK_POOL_PORT.store(0, Ordering::Release);
    RTL_ASYNC_WAKE_EVENT.store(0, Ordering::Release);
    RTL_SCHEDULER_WORKER_TID.store(0, Ordering::Release);
    for tid in RTL_COMPLETION_WORKER_TIDS.iter() {
        tid.store(0, Ordering::Release);
    }
    RTL_SCHEDULER_WORKER_STATE.store(WORKER_STOPPED, Ordering::Release);
}

#[cfg(feature = "rtl_work_item_probe")]
const WORK_ITEM_PROBE_IDLE: u32 = 0;
#[cfg(feature = "rtl_work_item_probe")]
const WORK_ITEM_PROBE_QUEUING: u32 = 1;
#[cfg(feature = "rtl_work_item_probe")]
const WORK_ITEM_PROBE_CALLBACK: u32 = 2;
#[cfg(feature = "rtl_work_item_probe")]
static WORK_ITEM_PROBE_STATE: AtomicU32 = AtomicU32::new(WORK_ITEM_PROBE_IDLE);

#[cfg(any(
    feature = "rtl_work_item_probe",
    feature = "rtl_timer_probe",
    feature = "rtl_wait_probe"
))]
unsafe fn current_process_is_smss() -> bool {
    let peb: u64;
    unsafe {
        core::arch::asm!(
            "mov {}, gs:[0x60]",
            out(reg) peb,
            options(nostack, preserves_flags, readonly)
        )
    };
    if peb == 0 {
        return false;
    }
    let params = unsafe { core::ptr::read_unaligned((peb + 0x20) as *const u64) };
    if params == 0 {
        return false;
    }
    let image_name = params + 0x60;
    let length = unsafe { core::ptr::read_unaligned(image_name as *const u16) } as usize;
    let buffer = unsafe { core::ptr::read_unaligned((image_name + 8) as *const u64) };
    const SUFFIX: &[u8; 8] = b"smss.exe";
    if buffer == 0 || length / 2 < SUFFIX.len() {
        return false;
    }
    let suffix_start = length / 2 - SUFFIX.len();
    SUFFIX.iter().enumerate().all(|(index, expected)| {
        let unit = unsafe {
            core::ptr::read_volatile((buffer + ((suffix_start + index) * 2) as u64) as *const u16)
        };
        let folded = if unit <= 0x7f {
            (unit as u8).to_ascii_lowercase()
        } else {
            0
        };
        folded == *expected
    })
}

#[cfg(feature = "rtl_work_item_probe")]
unsafe extern "system" fn rtl_queue_work_item_probe_callback(context: *mut c_void) {
    if context == core::ptr::addr_of!(WORK_ITEM_PROBE_STATE).cast_mut().cast() {
        WORK_ITEM_PROBE_STATE.store(WORK_ITEM_PROBE_CALLBACK, Ordering::Release);
        let marker = *b"[rtl-work-item-probe] callback executed with expected context";
        unsafe { crate::dbg_print_bytes(marker.as_ptr(), marker.len()) };
    }
}

/// A bounded live probe for the first hosted process. It uses the exported queue entry, then waits
/// for the completion-port worker to run the callback. The executive's existing worker and IOCP
/// park logs provide the transport-side proof around these two user-side markers.
#[cfg(feature = "rtl_work_item_probe")]
pub unsafe fn run_rtl_queue_work_item_probe_if_smss() {
    if !unsafe { current_process_is_smss() }
        || WORK_ITEM_PROBE_STATE
            .compare_exchange(
                WORK_ITEM_PROBE_IDLE,
                WORK_ITEM_PROBE_QUEUING,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_err()
    {
        return;
    }

    let status = unsafe {
        crate::exports::rtl_queue_work_item(
            rtl_queue_work_item_probe_callback as *mut c_void,
            core::ptr::addr_of!(WORK_ITEM_PROBE_STATE).cast_mut().cast(),
            0,
        ) as u32
    };
    if nt_rtl_work_item::nt_success(status) {
        for _ in 0..256 {
            if WORK_ITEM_PROBE_STATE.load(Ordering::Acquire) == WORK_ITEM_PROBE_CALLBACK {
                let marker =
                    *b"[rtl-work-item-probe] PASS queue -> worker -> IOCP wake -> callback";
                unsafe { crate::dbg_print_bytes(marker.as_ptr(), marker.len()) };
                return;
            }
            let _ = unsafe { work_pool_delay(nt_rtl_work_item::WORKER_START_POLL_INTERVAL_100NS) };
        }
    }
    let marker = *b"[rtl-work-item-probe] FAIL queue or callback timeout";
    unsafe { crate::dbg_print_bytes(marker.as_ptr(), marker.len()) };
}

#[cfg(feature = "rtl_timer_probe")]
const TIMER_PROBE_IDLE: u32 = 0;
#[cfg(feature = "rtl_timer_probe")]
const TIMER_PROBE_CALLBACK: u32 = 1;
#[cfg(feature = "rtl_timer_probe")]
static TIMER_PROBE_STATE: AtomicU32 = AtomicU32::new(TIMER_PROBE_IDLE);

#[cfg(feature = "rtl_timer_probe")]
unsafe extern "system" fn rtl_timer_probe_callback(context: *mut c_void, fired: u8) {
    if context == core::ptr::addr_of!(TIMER_PROBE_STATE).cast_mut().cast() && fired != 0 {
        TIMER_PROBE_STATE.store(TIMER_PROBE_CALLBACK, Ordering::Release);
        let marker = *b"[rtl-timer-probe] callback executed with fired=TRUE";
        unsafe { crate::dbg_print_bytes(marker.as_ptr(), marker.len()) };
    }
}

#[cfg(feature = "rtl_timer_probe")]
pub unsafe fn run_rtl_timer_probe_if_smss() {
    if !unsafe { current_process_is_smss() }
        || TIMER_PROBE_STATE.load(Ordering::Acquire) != TIMER_PROBE_IDLE
    {
        return;
    }
    let mut queue = 0u64;
    let mut timer = 0u64;
    let create_queue = unsafe { rtl_create_timer_queue(&mut queue) };
    let create_timer = if nt_rtl_work_item::nt_success(create_queue) {
        unsafe {
            rtl_create_timer(
                queue,
                &mut timer,
                rtl_timer_probe_callback as usize as u64,
                core::ptr::addr_of!(TIMER_PROBE_STATE) as u64,
                20,
                0,
                0,
            )
        }
    } else {
        create_queue
    };
    if nt_rtl_work_item::nt_success(create_timer) {
        for _ in 0..512 {
            if TIMER_PROBE_STATE.load(Ordering::Acquire) == TIMER_PROBE_CALLBACK {
                let timer_delete = unsafe { rtl_delete_timer(timer, u64::MAX) };
                let queue_delete = unsafe { rtl_delete_timer_queue(queue, u64::MAX) };
                if nt_rtl_work_item::nt_success(timer_delete)
                    && nt_rtl_work_item::nt_success(queue_delete)
                {
                    let marker =
                        *b"[rtl-timer-probe] PASS deadline -> callback -> synchronous delete";
                    unsafe { crate::dbg_print_bytes(marker.as_ptr(), marker.len()) };
                    return;
                }
                break;
            }
            let _ = unsafe { work_pool_delay(-10_000) };
        }
    }
    if timer != 0 {
        let _ = unsafe { rtl_delete_timer(timer, 0) };
    }
    if queue != 0 {
        let _ = unsafe { rtl_delete_timer_queue(queue, 0) };
    }
    let marker = *b"[rtl-timer-probe] FAIL create, callback, or delete";
    unsafe { crate::dbg_print_bytes(marker.as_ptr(), marker.len()) };
}

#[cfg(feature = "rtl_wait_probe")]
const WAIT_PROBE_IDLE: u32 = 0;
#[cfg(feature = "rtl_wait_probe")]
const WAIT_PROBE_REGISTERING: u32 = 1;
#[cfg(feature = "rtl_wait_probe")]
const WAIT_PROBE_CALLBACK: u32 = 2;
#[cfg(feature = "rtl_wait_probe")]
const WAIT_PROBE_BAD_TIMEOUT: u32 = 3;
#[cfg(feature = "rtl_wait_probe")]
static WAIT_PROBE_STATE: AtomicU32 = AtomicU32::new(WAIT_PROBE_IDLE);

#[cfg(feature = "rtl_wait_probe")]
unsafe extern "system" fn rtl_wait_probe_callback(context: *mut c_void, timed_out: u8) {
    if context == core::ptr::addr_of!(WAIT_PROBE_STATE).cast_mut().cast() {
        WAIT_PROBE_STATE.store(
            if timed_out == 0 {
                WAIT_PROBE_CALLBACK
            } else {
                WAIT_PROBE_BAD_TIMEOUT
            },
            Ordering::Release,
        );
        let marker = *b"[rtl-wait-probe] callback executed with timed_out=FALSE";
        if timed_out == 0 {
            unsafe { crate::dbg_print_bytes(marker.as_ptr(), marker.len()) };
        }
    }
}

#[cfg(feature = "rtl_wait_probe")]
pub unsafe fn run_rtl_wait_probe_if_smss() {
    if !unsafe { current_process_is_smss() }
        || WAIT_PROBE_STATE
            .compare_exchange(
                WAIT_PROBE_IDLE,
                WAIT_PROBE_REGISTERING,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_err()
    {
        return;
    }
    let event = match unsafe { rtl_async_create_event(SYNCHRONIZATION_EVENT) } {
        Ok(event) => event,
        Err(_) => {
            let marker = *b"[rtl-wait-probe] FAIL event creation";
            unsafe { crate::dbg_print_bytes(marker.as_ptr(), marker.len()) };
            return;
        }
    };
    let mut wait = 0u64;
    let status = unsafe {
        rtl_register_wait(
            &mut wait,
            event,
            rtl_wait_probe_callback as usize as u64,
            core::ptr::addr_of!(WAIT_PROBE_STATE) as u64,
            u32::MAX,
            nt_rtl_work_item::WorkItemFlags::EXECUTE_ONLY_ONCE.bits(),
        )
    };
    if nt_rtl_work_item::nt_success(status) {
        unsafe { rtl_async_set_event(event) };
        for _ in 0..512 {
            match WAIT_PROBE_STATE.load(Ordering::Acquire) {
                WAIT_PROBE_CALLBACK => {
                    let deregister = unsafe { rtl_deregister_wait(wait, u64::MAX) };
                    unsafe { rtl_async_close(event) };
                    if nt_rtl_work_item::nt_success(deregister) {
                        let marker = *b"[rtl-wait-probe] PASS object -> scheduler multiwait -> completion callback -> only-once deregister";
                        unsafe { crate::dbg_print_bytes(marker.as_ptr(), marker.len()) };
                        return;
                    }
                    break;
                }
                WAIT_PROBE_BAD_TIMEOUT => break,
                _ => {}
            }
            let _ = unsafe { work_pool_delay(-10_000) };
        }
    }
    if wait != 0 {
        let _ = unsafe { rtl_deregister_wait(wait, 0) };
    }
    unsafe { rtl_async_close(event) };
    let marker = *b"[rtl-wait-probe] FAIL register, object wake, callback, or deregister";
    unsafe { crate::dbg_print_bytes(marker.as_ptr(), marker.len()) };
}

unsafe fn work_pool_delay(interval_100ns: i64) -> u32 {
    let interval = interval_100ns;
    unsafe {
        syscall4(
            SSN_NT_DELAY_EXECUTION,
            0,
            core::ptr::addr_of!(interval) as u64,
            0,
            0,
        ) as u32
    }
}

unsafe fn rtl_async_backoff() {
    if !nt_rtl_work_item::nt_success(unsafe { work_pool_delay(-10_000) }) {
        for _ in 0..4096 {
            core::hint::spin_loop();
        }
    }
}

unsafe fn rtl_async_create_event(event_type: u64) -> Result<u64, u32> {
    let mut handle = 0u64;
    let status = unsafe {
        syscall6(
            SSN_NT_CREATE_EVENT,
            core::ptr::addr_of_mut!(handle) as u64,
            EVENT_ALL_ACCESS,
            0,
            event_type,
            0,
            0,
        ) as u32
    };
    if nt_rtl_work_item::nt_success(status) && handle != 0 {
        Ok(handle)
    } else if nt_rtl_work_item::nt_success(status) {
        Err(STATUS_UNSUCCESSFUL_U32)
    } else {
        Err(status)
    }
}

unsafe fn rtl_async_set_event(handle: u64) {
    if handle != 0 {
        let _ = unsafe { nt_ntdll::trap_stubs::nt_set_event(handle, 0) };
    }
}

unsafe fn rtl_async_close(handle: u64) {
    if handle != 0 {
        let _ = unsafe { syscall4(SSN_NT_CLOSE, handle, 0, 0, 0) };
    }
}

unsafe fn rtl_async_wait(handle: u64, timeout_ms: Option<u32>) -> u32 {
    let relative = timeout_ms.map(|milliseconds| {
        if milliseconds == 0 {
            0
        } else {
            -i64::from(milliseconds) * 10_000
        }
    });
    unsafe {
        syscall4(
            SSN_NT_WAIT_FOR_SINGLE_OBJECT,
            handle,
            0,
            relative
                .as_ref()
                .map_or(0, |timeout| timeout as *const i64 as u64),
            0,
        ) as u32
    }
}

unsafe fn rtl_async_wait_many(handles: &[u64], alertable: bool, timeout_ms: Option<u32>) -> u32 {
    let relative = timeout_ms.map(|milliseconds| {
        if milliseconds == 0 {
            0
        } else {
            -i64::from(milliseconds) * 10_000
        }
    });
    unsafe {
        syscall6(
            SSN_NT_WAIT_FOR_MULTIPLE_OBJECTS,
            handles.len() as u64,
            handles.as_ptr() as u64,
            WAIT_ANY,
            alertable as u64,
            relative
                .as_ref()
                .map_or(0, |timeout| timeout as *const i64 as u64),
            0,
        ) as u32
    }
}

unsafe fn rtl_async_now_ms() -> u64 {
    let mut time_100ns = 0i64;
    let status = unsafe {
        syscall4(
            SSN_NT_QUERY_SYSTEM_TIME,
            core::ptr::addr_of_mut!(time_100ns) as u64,
            0,
            0,
            0,
        ) as u32
    };
    if nt_rtl_work_item::nt_success(status) {
        time_100ns.max(0) as u64 / 10_000
    } else {
        0
    }
}

unsafe fn rtl_async_wake() {
    let event = RTL_ASYNC_WAKE_EVENT.load(Ordering::Acquire);
    unsafe { rtl_async_set_event(event) };
}

unsafe fn rtl_async_current_tid() -> u64 {
    let tid: u64;
    unsafe {
        core::arch::asm!(
            "mov {}, gs:[0x48]",
            out(reg) tid,
            options(nostack, preserves_flags, readonly)
        )
    };
    tid
}

unsafe fn rtl_async_on_worker() -> bool {
    let current = unsafe { rtl_async_current_tid() };
    if current == 0 {
        return false;
    }
    if current == RTL_SCHEDULER_WORKER_TID.load(Ordering::Acquire) {
        return true;
    }
    for tid in RTL_COMPLETION_WORKER_TIDS.iter() {
        if current == tid.load(Ordering::Acquire) {
            return true;
        }
    }
    false
}

pub(crate) unsafe fn initialize_work_pool() -> u32 {
    loop {
        match WORK_POOL_INIT_STATE.load(Ordering::Acquire) {
            POOL_READY => return STATUS_SUCCESS_U32,
            POOL_INITIALIZING => {
                let _ = unsafe { work_pool_delay(-10_000_000) };
            }
            POOL_UNINITIALIZED => {
                if WORK_POOL_INIT_STATE
                    .compare_exchange(
                        POOL_UNINITIALIZED,
                        POOL_INITIALIZING,
                        Ordering::AcqRel,
                        Ordering::Acquire,
                    )
                    .is_err()
                {
                    continue;
                }
                let mut port = 0u64;
                let status = unsafe {
                    syscall4(
                        SSN_NT_CREATE_IO_COMPLETION,
                        core::ptr::addr_of_mut!(port) as u64,
                        IO_COMPLETION_ALL_ACCESS,
                        0,
                        0,
                    ) as u32
                };
                if nt_rtl_work_item::nt_success(status) && port != 0 {
                    match unsafe { rtl_async_create_event(SYNCHRONIZATION_EVENT) } {
                        Ok(wake_event) => {
                            WORK_POOL_PORT.store(port, Ordering::Release);
                            RTL_ASYNC_WAKE_EVENT.store(wake_event, Ordering::Release);
                            WORK_POOL_INIT_STATE.store(POOL_READY, Ordering::Release);
                            return STATUS_SUCCESS_U32;
                        }
                        Err(event_status) => {
                            unsafe { rtl_async_close(port) };
                            WORK_POOL_INIT_STATE.store(POOL_UNINITIALIZED, Ordering::Release);
                            return event_status;
                        }
                    }
                }
                WORK_POOL_INIT_STATE.store(POOL_UNINITIALIZED, Ordering::Release);
                return if nt_rtl_work_item::nt_success(status) {
                    STATUS_UNSUCCESSFUL_U32
                } else {
                    status
                };
            }
            _ => WORK_POOL_INIT_STATE.store(POOL_UNINITIALIZED, Ordering::Release),
        }
    }
}

type PoolThreadStart = unsafe extern "system" fn(*mut c_void) -> u32;
type StartPoolThread = unsafe extern "system" fn(PoolThreadStart, *mut c_void, *mut u64) -> u32;
type ExitPoolThread = unsafe extern "system" fn(u32) -> u32;
type CompletionRoutine = unsafe extern "system" fn(u32, u32, *mut c_void);

unsafe fn default_start_pool_thread(
    routine: PoolThreadStart,
    parameter: *mut c_void,
    thread_handle: *mut u64,
) -> u32 {
    unsafe {
        rtl_create_user_thread(
            NT_CURRENT_PROCESS,
            0,
            1,
            0,
            0,
            0,
            routine as usize as u64,
            parameter as u64,
            thread_handle,
            core::ptr::null_mut(),
        ) as u32
    }
}

unsafe fn call_start_pool_thread(
    routine: PoolThreadStart,
    parameter: *mut c_void,
    thread_handle: *mut u64,
) -> u32 {
    let hook = crate::exports::rtl_start_pool_thread_hook();
    if hook == 0 {
        unsafe { default_start_pool_thread(routine, parameter, thread_handle) }
    } else {
        let hook: StartPoolThread = unsafe { core::mem::transmute(hook as usize) };
        unsafe { hook(routine, parameter, thread_handle) }
    }
}

unsafe fn drive_pool_worker_start(
    worker_routine: PoolThreadStart,
    parameter: *mut c_void,
    latch: &nt_rtl_work_item::WorkerStartLatch,
) -> u32 {
    let mut start = nt_rtl_work_item::WorkerStart::new(worker_routine as usize as u64, parameter);
    loop {
        let Some(action) = start.next_action() else {
            return STATUS_UNSUCCESSFUL_U32;
        };
        let transition = match action {
            nt_rtl_work_item::WorkerStartAction::CallStartHook {
                worker_routine,
                parameter,
            } => {
                let routine: PoolThreadStart =
                    unsafe { core::mem::transmute(worker_routine as usize) };
                let mut thread_handle = 0u64;
                let status =
                    unsafe { call_start_pool_thread(routine, parameter, &mut thread_handle) };
                start.advance(nt_rtl_work_item::WorkerStartEvent::StartReturned {
                    status,
                    thread_handle,
                })
            }
            nt_rtl_work_item::WorkerStartAction::ResumeThread(thread_handle) => {
                let mut previous = 0u32;
                let status = unsafe {
                    syscall4(
                        SSN_NT_RESUME_THREAD,
                        thread_handle,
                        core::ptr::addr_of_mut!(previous) as u64,
                        0,
                        0,
                    ) as u32
                };
                if !nt_rtl_work_item::nt_success(status) {
                    let _ = unsafe { syscall4(SSN_NT_CLOSE, thread_handle, 0, 0, 0) };
                    return status;
                }
                start.advance(nt_rtl_work_item::WorkerStartEvent::ResumeIssued)
            }
            nt_rtl_work_item::WorkerStartAction::PollLatch => start.advance(
                nt_rtl_work_item::WorkerStartEvent::PollObserved(latch.is_acknowledged()),
            ),
            nt_rtl_work_item::WorkerStartAction::Delay(interval) => {
                let _ = unsafe { work_pool_delay(interval) };
                start.advance(nt_rtl_work_item::WorkerStartEvent::DelayCompleted)
            }
            nt_rtl_work_item::WorkerStartAction::CloseThread(thread_handle) => {
                let _ = unsafe { syscall4(SSN_NT_CLOSE, thread_handle, 0, 0, 0) };
                start.advance(nt_rtl_work_item::WorkerStartEvent::ThreadClosed)
            }
            nt_rtl_work_item::WorkerStartAction::Return(status) => {
                let _ = start.advance(nt_rtl_work_item::WorkerStartEvent::ReturnDelivered);
                return status;
            }
        };
        if transition.is_err() {
            return STATUS_UNSUCCESSFUL_U32;
        }
    }
}

unsafe fn start_pool_worker(worker_state: &AtomicU32, worker_routine: PoolThreadStart) -> u32 {
    loop {
        match worker_state.load(Ordering::Acquire) {
            WORKER_ALIVE => return STATUS_SUCCESS_U32,
            WORKER_STARTING => {
                let _ = unsafe { work_pool_delay(-10_000) };
            }
            WORKER_FAILED => return STATUS_UNSUCCESSFUL_U32,
            WORKER_STOPPED => {
                if worker_state
                    .compare_exchange(
                        WORKER_STOPPED,
                        WORKER_STARTING,
                        Ordering::AcqRel,
                        Ordering::Acquire,
                    )
                    .is_err()
                {
                    continue;
                }
                break;
            }
            _ => {
                worker_state.store(WORKER_FAILED, Ordering::Release);
                return STATUS_UNSUCCESSFUL_U32;
            }
        }
    }

    let latch = nt_rtl_work_item::WorkerStartLatch::new();
    let status = unsafe { drive_pool_worker_start(worker_routine, latch.as_parameter(), &latch) };
    if !nt_rtl_work_item::nt_success(status) {
        worker_state.store(WORKER_STOPPED, Ordering::Release);
    }
    status
}

unsafe fn start_scheduler_worker() -> u32 {
    unsafe { start_pool_worker(&RTL_SCHEDULER_WORKER_STATE, rtlp_worker_thread) }
}

#[repr(C)]
struct CompletionWorkerStartParameter {
    latch: nt_rtl_work_item::WorkerStartLatch,
    id: nt_rtl_work_item::WorkerId,
}

impl CompletionWorkerStartParameter {
    const fn new(id: nt_rtl_work_item::WorkerId) -> Self {
        Self {
            latch: nt_rtl_work_item::WorkerStartLatch::new(),
            id,
        }
    }

    fn as_parameter(&self) -> *mut c_void {
        (self as *const Self).cast_mut().cast()
    }
}

fn completion_worker_tid_slot(id: nt_rtl_work_item::WorkerId) -> Option<&'static AtomicU64> {
    if id.role() != nt_rtl_work_item::WorkerRole::Completion {
        return None;
    }
    RTL_COMPLETION_WORKER_TIDS.get(usize::from(id.slot()))
}

unsafe fn start_reserved_completion_worker(reservation: nt_rtl_work_item::StartReservation) -> u32 {
    let parameter = CompletionWorkerStartParameter::new(reservation.id);
    unsafe {
        drive_pool_worker_start(
            rtlp_completion_worker_thread,
            parameter.as_parameter(),
            &parameter.latch,
        )
    }
}

pub(crate) unsafe fn start_completion_worker_for(
    work_flags: nt_rtl_work_item::WorkItemFlags,
) -> u32 {
    loop {
        let decision = {
            let mut guard = WORK_POOL.lock();
            let pool = &mut *guard;
            pool.fleet.ensure_completion(work_flags, &pool.counters)
        };
        match decision {
            nt_rtl_work_item::EnsureWorker::Ready
            | nt_rtl_work_item::EnsureWorker::CapacityReached => return STATUS_SUCCESS_U32,
            nt_rtl_work_item::EnsureWorker::WaitForStart => {
                let _ = unsafe { work_pool_delay(-10_000) };
            }
            nt_rtl_work_item::EnsureWorker::Start(reservation) => {
                let status = unsafe { start_reserved_completion_worker(reservation) };
                let result = WORK_POOL.lock().fleet.finish_start(reservation, status);
                match result {
                    Ok(nt_rtl_work_item::StartResult::Running(_)) => return STATUS_SUCCESS_U32,
                    Ok(nt_rtl_work_item::StartResult::Failed {
                        status: _,
                        usable_workers,
                    }) if usable_workers != 0 => return STATUS_SUCCESS_U32,
                    Ok(nt_rtl_work_item::StartResult::Failed { status, .. }) => return status,
                    Err(_) => return STATUS_UNSUCCESSFUL_U32,
                }
            }
        }
    }
}

pub(crate) unsafe fn start_completion_worker() -> u32 {
    unsafe { start_completion_worker_for(nt_rtl_work_item::WorkItemFlags::EXECUTE_DEFAULT) }
}

unsafe fn commit_completion_worker_persistent_floor_if_needed(
    work_flags: nt_rtl_work_item::WorkItemFlags,
) {
    if !work_flags.intersects(
        nt_rtl_work_item::WorkItemFlags::EXECUTE_IN_PERSISTENT_THREAD
            .with(nt_rtl_work_item::WorkItemFlags::EXECUTE_IN_PERSISTENT_IO_THREAD),
    ) {
        return;
    }
    WORK_POOL.lock().fleet.commit_persistent_floor();
}

pub(crate) unsafe fn rtl_set_io_completion_callback(
    file_handle: u64,
    callback: u64,
    _flags: u32,
) -> u32 {
    if callback == 0 {
        return STATUS_INVALID_PARAMETER_U32;
    }
    let status = unsafe { initialize_work_pool() };
    if !nt_rtl_work_item::nt_success(status) {
        return status;
    }
    let status = unsafe { start_completion_worker() };
    if !nt_rtl_work_item::nt_success(status) {
        return status;
    }
    let port = WORK_POOL_PORT.load(Ordering::Acquire);
    if port == 0 {
        return STATUS_UNSUCCESSFUL_U32;
    }
    let mut io_status = [0u64; 2];
    let information = [port, callback];
    unsafe {
        syscall6(
            SSN_NT_SET_INFORMATION_FILE,
            file_handle,
            io_status.as_mut_ptr() as u64,
            information.as_ptr() as u64,
            core::mem::size_of_val(&information) as u64,
            30,
            0,
        ) as u32
    }
}

unsafe fn cleanup_failed_submission(submission: nt_rtl_work_item::Submission) -> u32 {
    let plan = submission.queue_failed(&mut WORK_POOL.lock().counters);
    let Ok(plan) = plan else {
        return STATUS_UNSUCCESSFUL_U32;
    };
    for action in plan.actions() {
        match *action {
            nt_rtl_work_item::CleanupAction::CloseToken(handle) => {
                let _ = unsafe { syscall4(SSN_NT_CLOSE, handle, 0, 0, 0) };
            }
            nt_rtl_work_item::CleanupAction::FreePacket(address) => {
                let _ = unsafe { crate::process_heap_free(address as *mut u8) };
            }
        }
    }
    STATUS_SUCCESS_U32
}

unsafe extern "system" fn rtlp_execute_work_item(
    _normal_context: *mut c_void,
    _system_argument1: *mut c_void,
    system_argument2: *mut c_void,
) {
    if system_argument2.is_null() {
        return;
    }
    let packet = unsafe {
        core::ptr::read_volatile(system_argument2.cast::<nt_rtl_work_item::WorkItemPacket>())
    };
    let worker = nt_rtl_work_item::WorkerPacket::from_dequeue(system_argument2 as u64, packet);
    let mut execution = worker.begin_execution();
    loop {
        let Some(action) = execution.next_action() else {
            break;
        };
        let transition = match action {
            nt_rtl_work_item::ExecutionAction::FreePacket(address) => {
                let _ = unsafe { crate::process_heap_free(address as *mut u8) };
                execution.advance(nt_rtl_work_item::ActionResult::Done)
            }
            nt_rtl_work_item::ExecutionAction::SetThreadImpersonation(handle) => {
                let token = handle;
                let status = unsafe {
                    syscall4(
                        SSN_NT_SET_INFORMATION_THREAD,
                        NT_CURRENT_THREAD,
                        THREAD_IMPERSONATION_TOKEN,
                        core::ptr::addr_of!(token) as u64,
                        core::mem::size_of::<u64>() as u64,
                    ) as u32
                };
                execution.advance(nt_rtl_work_item::ActionResult::Status(status))
            }
            nt_rtl_work_item::ExecutionAction::CloseToken(handle) => {
                let _ = unsafe { syscall4(SSN_NT_CLOSE, handle, 0, 0, 0) };
                execution.advance(nt_rtl_work_item::ActionResult::Done)
            }
            nt_rtl_work_item::ExecutionAction::Invoke { callback, context } => {
                let callback: unsafe extern "system" fn(*mut c_void) =
                    unsafe { core::mem::transmute(callback as usize) };
                unsafe { callback(context as *mut c_void) };
                execution.advance(nt_rtl_work_item::ActionResult::Callback(
                    nt_rtl_work_item::CallbackOutcome::Returned,
                ))
            }
            nt_rtl_work_item::ExecutionAction::RevertToSelf => {
                let token = 0u64;
                let status = unsafe {
                    syscall4(
                        SSN_NT_SET_INFORMATION_THREAD,
                        NT_CURRENT_THREAD,
                        THREAD_IMPERSONATION_TOKEN,
                        core::ptr::addr_of!(token) as u64,
                        core::mem::size_of::<u64>() as u64,
                    ) as u32
                };
                execution.advance(nt_rtl_work_item::ActionResult::Status(status))
            }
            nt_rtl_work_item::ExecutionAction::ClearIoWorkerLong => {
                execution.advance(nt_rtl_work_item::ActionResult::Done)
            }
            nt_rtl_work_item::ExecutionAction::CompleteAccounting { .. } => {
                let result = execution.complete_accounting(&mut WORK_POOL.lock().counters);
                if result.is_err() {
                    return;
                }
                continue;
            }
        };
        if transition.is_err() {
            return;
        }
    }
}

unsafe fn ensure_rtl_async_worker() -> u32 {
    let status = unsafe { initialize_work_pool() };
    if !nt_rtl_work_item::nt_success(status) {
        return status;
    }
    unsafe { start_scheduler_worker() }
}

unsafe fn allocate_timer_queue_locked() -> Option<u64> {
    let queues = core::ptr::addr_of_mut!(RTL_TIMER_QUEUES).cast::<RtlTimerQueueSlot>();
    for index in 0..RTL_TIMER_QUEUE_CAPACITY {
        let slot = unsafe { &mut *queues.add(index) };
        if slot.state != RTL_ASYNC_FREE {
            continue;
        }
        slot.generation = next_rtl_generation(slot.generation);
        slot.model = nt_rtl_timer_wait::timer::TimerQueue::new();
        slot.state = RTL_ASYNC_LIVE;
        return Some(rtl_async_handle(
            RTL_ASYNC_QUEUE_KIND,
            index,
            slot.generation,
        ));
    }
    None
}

unsafe fn resolve_timer_queue(token: u64) -> Result<u64, u32> {
    if token != 0 {
        let _guard = rtl_async_lock();
        return unsafe { rtl_timer_queue_slot_mut(token, false) }
            .map(|_| token)
            .ok_or(nt_rtl_timer_wait::STATUS_INVALID_HANDLE);
    }

    let _guard = rtl_async_lock();
    let existing = RTL_DEFAULT_TIMER_QUEUE.load(Ordering::Acquire);
    if existing != 0 && unsafe { rtl_timer_queue_slot_mut(existing, false) }.is_some() {
        return Ok(existing);
    }
    let queue =
        unsafe { allocate_timer_queue_locked() }.ok_or(nt_rtl_timer_wait::STATUS_NO_MEMORY)?;
    RTL_DEFAULT_TIMER_QUEUE.store(queue, Ordering::Release);
    Ok(queue)
}

unsafe fn allocate_timer_handle_locked(
    queue_token: u64,
    key: nt_rtl_timer_wait::timer::TimerKey,
) -> Option<u64> {
    let handles = core::ptr::addr_of_mut!(RTL_TIMER_HANDLES).cast::<RtlTimerHandleSlot>();
    for index in 0..RTL_TIMER_HANDLE_CAPACITY {
        let slot = unsafe { &mut *handles.add(index) };
        if slot.state != RTL_ASYNC_FREE {
            continue;
        }
        slot.generation = next_rtl_generation(slot.generation);
        slot.queue_token = queue_token;
        slot.timer_index = key.index() as u16;
        slot.timer_generation = key.generation();
        slot.state = RTL_ASYNC_LIVE;
        return Some(rtl_async_handle(
            RTL_ASYNC_TIMER_KIND,
            index,
            slot.generation,
        ));
    }
    None
}

unsafe fn release_timer_handle_for_key_locked(
    queue_token: u64,
    key: nt_rtl_timer_wait::timer::TimerKey,
) {
    let handles = core::ptr::addr_of_mut!(RTL_TIMER_HANDLES).cast::<RtlTimerHandleSlot>();
    for index in 0..RTL_TIMER_HANDLE_CAPACITY {
        let slot = unsafe { &mut *handles.add(index) };
        if slot.state != RTL_ASYNC_FREE
            && slot.queue_token == queue_token
            && slot.timer_index as usize == key.index()
            && slot.timer_generation == key.generation()
        {
            slot.state = RTL_ASYNC_FREE;
            slot.queue_token = 0;
            return;
        }
    }
}

unsafe fn apply_timer_completion(plan: nt_rtl_timer_wait::CompletionPlan) {
    if let Some(event) = plan.signal_event {
        unsafe { rtl_async_set_event(event) };
    }
    if let Some(handle) = plan.close_handle {
        unsafe { rtl_async_close(handle) };
    }
    if plan.wake_scheduler {
        unsafe { rtl_async_wake() };
    }
}

pub unsafe fn rtl_create_timer_queue(timer_queue: *mut u64) -> u32 {
    if timer_queue.is_null() {
        return nt_rtl_timer_wait::STATUS_INVALID_PARAMETER;
    }
    let status = unsafe { ensure_rtl_async_worker() };
    if !nt_rtl_work_item::nt_success(status) {
        return status;
    }
    let token = {
        let _guard = rtl_async_lock();
        unsafe { allocate_timer_queue_locked() }
    };
    let Some(token) = token else {
        return nt_rtl_timer_wait::STATUS_NO_MEMORY;
    };
    unsafe { core::ptr::write(timer_queue, token) };
    unsafe { rtl_async_wake() };
    STATUS_SUCCESS_U32
}

#[allow(clippy::too_many_arguments)]
pub unsafe fn rtl_create_timer(
    timer_queue: u64,
    timer: *mut u64,
    callback: u64,
    context: u64,
    due_ms: u32,
    period_ms: u32,
    flags: u32,
) -> u32 {
    if timer.is_null() {
        return nt_rtl_timer_wait::STATUS_INVALID_PARAMETER;
    }
    let status = unsafe { ensure_rtl_async_worker() };
    if !nt_rtl_work_item::nt_success(status) {
        return status;
    }
    let queue_token = match unsafe { resolve_timer_queue(timer_queue) } {
        Ok(token) => token,
        Err(status) => return status,
    };
    let now_ms = unsafe { rtl_async_now_ms() };
    let result = {
        let _guard = rtl_async_lock();
        let Some(queue) = (unsafe { rtl_timer_queue_slot_mut(queue_token, false) }) else {
            return nt_rtl_timer_wait::STATUS_INVALID_HANDLE;
        };
        let spec = nt_rtl_timer_wait::timer::TimerSpec {
            callback,
            context,
            due_ms,
            period_ms,
            flags: nt_rtl_work_item::WorkItemFlags::from_bits_retain(flags),
        };
        match queue.model.create_timer(now_ms, spec) {
            Ok((key, wake)) => match unsafe { allocate_timer_handle_locked(queue_token, key) } {
                Some(handle) => Ok((handle, wake.0)),
                None => {
                    let _ = queue
                        .model
                        .delete_timer(key, nt_rtl_timer_wait::CompletionMode::Async);
                    Err(nt_rtl_timer_wait::STATUS_NO_MEMORY)
                }
            },
            Err(status) => Err(status),
        }
    };
    let (handle, wake) = match result {
        Ok(created) => created,
        Err(status) => return status,
    };
    unsafe { core::ptr::write(timer, handle) };
    if wake {
        unsafe { rtl_async_wake() };
    }
    STATUS_SUCCESS_U32
}

pub unsafe fn rtl_update_timer(timer: u64, due_ms: u32, period_ms: u32) -> u32 {
    let now_ms = unsafe { rtl_async_now_ms() };
    let result = {
        let _guard = rtl_async_lock();
        let Some(handle) = (unsafe { rtl_timer_handle_slot_mut(timer, false) }) else {
            return nt_rtl_timer_wait::STATUS_INVALID_HANDLE;
        };
        let queue_token = handle.queue_token;
        let Some(key) = rtl_timer_key(handle) else {
            return nt_rtl_timer_wait::STATUS_INVALID_HANDLE;
        };
        let Some(queue) = (unsafe { rtl_timer_queue_slot_mut(queue_token, false) }) else {
            return nt_rtl_timer_wait::STATUS_INVALID_HANDLE;
        };
        queue.model.update_timer(key, now_ms, due_ms, period_ms)
    };
    match result {
        Ok(wake) => {
            if wake.0 {
                unsafe { rtl_async_wake() };
            }
            STATUS_SUCCESS_U32
        }
        Err(status) => status,
    }
}

unsafe fn timer_completion_mode(
    completion_event: u64,
) -> Result<(nt_rtl_timer_wait::CompletionMode, Option<u64>), u32> {
    if completion_event == 0 {
        return Ok((nt_rtl_timer_wait::CompletionMode::Async, None));
    }
    if completion_event != u64::MAX {
        return Ok((
            nt_rtl_timer_wait::CompletionMode::Event(completion_event),
            None,
        ));
    }
    let event = unsafe { rtl_async_create_event(SYNCHRONIZATION_EVENT) }?;
    Ok((
        nt_rtl_timer_wait::CompletionMode::Synchronous(event),
        Some(event),
    ))
}

pub unsafe fn rtl_delete_timer(timer: u64, completion_event: u64) -> u32 {
    // Waiting on an in-flight callback from either recognized RTL worker role would self-deadlock;
    // reject the wait without starting deletion so the caller can retry asynchronously. Idle
    // synchronous deletion is completed by the control pump below.
    if completion_event == u64::MAX && unsafe { rtl_async_on_worker() } {
        let callbacks_in_flight = {
            let _guard = rtl_async_lock();
            unsafe { rtl_timer_handle_slot_mut(timer, false) }
                .and_then(|handle| {
                    let key = rtl_timer_key(handle)?;
                    let queue = unsafe { rtl_timer_queue_slot_mut(handle.queue_token, true) }?;
                    queue.model.callbacks_in_flight(key)
                })
                .unwrap_or(0)
        };
        if callbacks_in_flight != 0 {
            return STATUS_CANT_WAIT_U32;
        }
    }
    let mut event_error = None;
    let (mode, internal_event) = match unsafe { timer_completion_mode(completion_event) } {
        Ok(completion) => completion,
        Err(status) => {
            event_error = Some(status);
            (nt_rtl_timer_wait::CompletionMode::Async, None)
        }
    };
    let result = {
        let _guard = rtl_async_lock();
        (|| {
            let handle = unsafe { rtl_timer_handle_slot_mut(timer, false) }
                .ok_or(nt_rtl_timer_wait::STATUS_INVALID_HANDLE)?;
            let queue_token = handle.queue_token;
            let key = rtl_timer_key(handle).ok_or(nt_rtl_timer_wait::STATUS_INVALID_HANDLE)?;
            let queue = unsafe { rtl_timer_queue_slot_mut(queue_token, true) }
                .ok_or(nt_rtl_timer_wait::STATUS_INVALID_HANDLE)?;
            handle.state = RTL_ASYNC_RETIRED;
            let result = queue.model.delete_timer(key, mode);
            if let Ok(plan) = &result {
                if plan.reclaim {
                    handle.state = RTL_ASYNC_FREE;
                    handle.queue_token = 0;
                }
            } else {
                handle.state = RTL_ASYNC_LIVE;
            }
            result
        })()
    };
    let plan = match result {
        Ok(plan) => plan,
        Err(status) => {
            if let Some(event) = internal_event {
                unsafe { rtl_async_close(event) };
            }
            return status;
        }
    };
    if let Some(event) = plan.signal_event {
        unsafe { rtl_async_set_event(event) };
    }
    if plan.wake_scheduler {
        unsafe { rtl_async_wake() };
    }
    if let Some(event) = internal_event {
        let mut wait_status = STATUS_SUCCESS_U32;
        if plan.wait_event.is_some() {
            wait_status = unsafe { rtl_async_wait_for_completion(event) };
        }
        unsafe { rtl_async_close(event) };
        if !nt_rtl_work_item::nt_success(wait_status) {
            return wait_status;
        }
    }
    event_error.unwrap_or(plan.status)
}

pub unsafe fn rtl_delete_timer_queue(timer_queue: u64, completion_event: u64) -> u32 {
    // Do not recursively execute arbitrary IOCP callbacks to emulate a second scheduler thread.
    // An active callback makes synchronous worker-context queue deletion non-waitable; a drained queue
    // can still perform its logical worker-exit transition re-entrantly.
    let on_worker = unsafe { rtl_async_on_worker() };
    if completion_event == u64::MAX && on_worker {
        let callbacks_in_flight = {
            let _guard = rtl_async_lock();
            unsafe { rtl_timer_queue_slot_mut(timer_queue, false) }
                .map(|queue| queue.model.total_callbacks_in_flight())
                .unwrap_or(0)
        };
        if callbacks_in_flight != 0 {
            return STATUS_CANT_WAIT_U32;
        }
    }
    let (mode, internal_event) = match unsafe { timer_completion_mode(completion_event) } {
        Ok(completion) => completion,
        Err(status) => return status,
    };
    let result = {
        let _guard = rtl_async_lock();
        (|| {
            let queue = unsafe { rtl_timer_queue_slot_mut(timer_queue, false) }
                .ok_or(nt_rtl_timer_wait::STATUS_INVALID_HANDLE)?;
            queue.state = RTL_ASYNC_RETIRED;
            let result = queue.model.delete_queue(mode);
            if result.is_ok() {
                let handles =
                    core::ptr::addr_of_mut!(RTL_TIMER_HANDLES).cast::<RtlTimerHandleSlot>();
                for index in 0..RTL_TIMER_HANDLE_CAPACITY {
                    let handle = unsafe { &mut *handles.add(index) };
                    if handle.state != RTL_ASYNC_FREE && handle.queue_token == timer_queue {
                        handle.state = RTL_ASYNC_RETIRED;
                        let key = rtl_timer_key(handle);
                        if key.is_none_or(|key| queue.model.callbacks_in_flight(key).is_none()) {
                            handle.state = RTL_ASYNC_FREE;
                            handle.queue_token = 0;
                        }
                    }
                }
            } else {
                queue.state = RTL_ASYNC_LIVE;
            }
            let completion = if on_worker
                && result.is_ok()
                && queue.model.phase() == nt_rtl_timer_wait::timer::QueuePhase::AwaitingWorkerExit
            {
                queue.model.worker_exited().ok()
            } else {
                None
            };
            if completion.is_some() {
                queue.state = RTL_ASYNC_FREE;
                if RTL_DEFAULT_TIMER_QUEUE.load(Ordering::Acquire) == timer_queue {
                    RTL_DEFAULT_TIMER_QUEUE.store(0, Ordering::Release);
                }
            }
            result.map(|plan| (plan, completion))
        })()
    };
    let (plan, completion) = match result {
        Ok(result) => result,
        Err(status) => {
            if let Some(event) = internal_event {
                unsafe { rtl_async_close(event) };
            }
            return status;
        }
    };
    if plan.wake_scheduler {
        unsafe { rtl_async_wake() };
    }
    if let Some(completion) = completion {
        if let Some(event) = completion.signal_event {
            unsafe { rtl_async_set_event(event) };
        }
    }
    if let Some(event) = internal_event {
        let mut wait_status = STATUS_SUCCESS_U32;
        if plan.wait_event.is_some() {
            wait_status = unsafe { rtl_async_wait_for_completion(event) };
        }
        unsafe { rtl_async_close(event) };
        if !nt_rtl_work_item::nt_success(wait_status) {
            return wait_status;
        }
    }
    plan.status
}

#[derive(Default)]
struct RtlRegisteredWaitCleanup {
    cancel_handle: u64,
    captured_token: u64,
    signal_event: u64,
}

struct RtlRegisteredWaitDispatch {
    wait_token: u64,
    callback: u64,
    context: u64,
    timed_out: bool,
    queue_flags: u32,
    captured_token: u64,
}

enum RtlRegisteredWaitControl {
    Dispatch(RtlRegisteredWaitDispatch),
    Cleanup(RtlRegisteredWaitCleanup),
}

struct RtlRegisteredWaitCallbackPacket {
    wait_token: u64,
    callback: u64,
    context: u64,
    timed_out: bool,
    captured_token: u64,
}

unsafe fn release_registered_wait_locked(
    slot: &mut RtlRegisteredWaitSlot,
    cancel_handle: u64,
    signal_event: u64,
) -> RtlRegisteredWaitCleanup {
    let captured_token = slot.captured_token;
    slot.state = RTL_ASYNC_FREE;
    slot.model = None;
    slot.deadline = None;
    slot.cancel_requested = false;
    slot.dispatch_pending = false;
    slot.dispatch_timed_out = false;
    slot.dispatch_failures = 0;
    slot.callback = 0;
    slot.context = 0;
    slot.queue_flags = 0;
    slot.captured_token = 0;
    RtlRegisteredWaitCleanup {
        cancel_handle,
        captured_token,
        signal_event,
    }
}

unsafe fn apply_registered_wait_cleanup(cleanup: RtlRegisteredWaitCleanup) {
    let shared_wake = RTL_ASYNC_WAKE_EVENT.load(Ordering::Acquire);
    if cleanup.cancel_handle != shared_wake {
        unsafe { rtl_async_close(cleanup.cancel_handle) };
    }
    unsafe { rtl_async_close(cleanup.captured_token) };
    unsafe { rtl_async_set_event(cleanup.signal_event) };
}

unsafe fn capture_registered_wait_token(
    flags: nt_rtl_work_item::WorkItemFlags,
) -> Result<u64, u32> {
    if !flags.transfers_impersonation() {
        return Ok(0);
    }
    let mut token = 0u64;
    let status = unsafe {
        syscall4(
            SSN_NT_OPEN_THREAD_TOKEN,
            NT_CURRENT_THREAD,
            TOKEN_IMPERSONATE,
            1,
            core::ptr::addr_of_mut!(token) as u64,
        ) as u32
    };
    let capture = nt_rtl_work_item::normalize_token_capture(flags, status, token);
    if nt_rtl_work_item::nt_success(capture.status()) {
        Ok(capture.token_handle())
    } else {
        Err(capture.status())
    }
}

#[allow(clippy::too_many_arguments)]
pub unsafe fn rtl_register_wait(
    new_wait: *mut u64,
    object: u64,
    callback: u64,
    context: u64,
    milliseconds: u32,
    flags: u32,
) -> u32 {
    if new_wait.is_null() || object == 0 || callback == 0 {
        return nt_rtl_timer_wait::STATUS_INVALID_PARAMETER;
    }

    let work_flags = nt_rtl_work_item::WorkItemFlags::from_bits_retain(flags);
    let status = unsafe { ensure_rtl_async_worker() };
    if !nt_rtl_work_item::nt_success(status) {
        return status;
    }
    let status = unsafe { start_completion_worker_for(work_flags) };
    if !nt_rtl_work_item::nt_success(status) {
        return status;
    }

    let cancel_event = RTL_ASYNC_WAKE_EVENT.load(Ordering::Acquire);
    if cancel_event == 0 {
        return STATUS_UNSUCCESSFUL_U32;
    }
    let captured_token = match unsafe { capture_registered_wait_token(work_flags) } {
        Ok(token) => token,
        Err(status) => return status,
    };
    let mut model = match nt_rtl_timer_wait::registered_wait::RegisteredWait::new(
        object,
        cancel_event,
        callback,
        context,
        milliseconds,
        work_flags,
    ) {
        Ok(model) => model,
        Err(status) => {
            unsafe { rtl_async_close(captured_token) };
            return status;
        }
    };
    if let Err(status) = model.worker_started() {
        let _ = model.start_failed();
        unsafe { rtl_async_close(captured_token) };
        return status;
    }
    let queue_flags = model
        .queue_flags()
        .without(nt_rtl_work_item::WorkItemFlags::TRANSFER_IMPERSONATION)
        .bits();
    let token = {
        let _guard = rtl_async_lock();
        let slots = core::ptr::addr_of_mut!(RTL_REGISTERED_WAITS).cast::<RtlRegisteredWaitSlot>();
        let mut allocated = None;
        for index in 0..RTL_REGISTERED_WAIT_CAPACITY {
            let slot = unsafe { &mut *slots.add(index) };
            if slot.state != RTL_ASYNC_FREE {
                continue;
            }
            slot.generation = next_rtl_generation(slot.generation);
            slot.state = RTL_ASYNC_RESERVED;
            slot.deadline = None;
            slot.cancel_requested = false;
            slot.dispatch_pending = false;
            slot.dispatch_timed_out = false;
            slot.dispatch_failures = 0;
            slot.callback = callback;
            slot.context = context;
            slot.queue_flags = queue_flags;
            slot.captured_token = captured_token;
            slot.model = Some(model);
            allocated = Some(rtl_async_handle(
                RTL_ASYNC_WAIT_KIND,
                index,
                slot.generation,
            ));
            break;
        }
        allocated
    };
    let Some(token) = token else {
        unsafe { rtl_async_close(captured_token) };
        return nt_rtl_timer_wait::STATUS_NO_MEMORY;
    };

    // Validate only after every other fallible resource is reserved. A successful poll consumes a
    // synchronization event/semaphore, and is therefore committed as this registration's first fire.
    let preflight = unsafe { rtl_async_wait(object, Some(0)) };
    let immediate_object = if preflight == STATUS_SUCCESS_U32 {
        true
    } else if preflight == STATUS_TIMEOUT_U32 {
        false
    } else {
        let cleanup = {
            let _guard = rtl_async_lock();
            let Some((index, generation)) =
                rtl_async_handle_parts(token, RTL_ASYNC_WAIT_KIND, RTL_REGISTERED_WAIT_CAPACITY)
            else {
                return STATUS_UNSUCCESSFUL_U32;
            };
            let slot = unsafe {
                &mut *core::ptr::addr_of_mut!(RTL_REGISTERED_WAITS)
                    .cast::<RtlRegisteredWaitSlot>()
                    .add(index)
            };
            if slot.state != RTL_ASYNC_RESERVED || slot.generation != generation {
                return STATUS_UNSUCCESSFUL_U32;
            }
            unsafe { release_registered_wait_locked(slot, 0, 0) }
        };
        unsafe { apply_registered_wait_cleanup(cleanup) };
        return preflight;
    };
    let deadline_now_ms = unsafe { rtl_async_now_ms() };
    let published = {
        let _guard = rtl_async_lock();
        let Some((index, generation)) =
            rtl_async_handle_parts(token, RTL_ASYNC_WAIT_KIND, RTL_REGISTERED_WAIT_CAPACITY)
        else {
            return STATUS_UNSUCCESSFUL_U32;
        };
        let slot = unsafe {
            &mut *core::ptr::addr_of_mut!(RTL_REGISTERED_WAITS)
                .cast::<RtlRegisteredWaitSlot>()
                .add(index)
        };
        if slot.state != RTL_ASYNC_RESERVED || slot.generation != generation {
            false
        } else {
            slot.deadline = Some(nt_rtl_timer_wait::registered_wait::WaitDeadline::new(
                deadline_now_ms,
                milliseconds,
            ));
            if immediate_object {
                if matches!(
                    slot.model.as_mut().and_then(|model| {
                        model
                            .observe_wait(nt_rtl_timer_wait::registered_wait::WaitOutcome::Object)
                            .ok()
                    }),
                    Some(nt_rtl_timer_wait::registered_wait::WaitAction::Invoke { .. })
                ) {
                    slot.dispatch_pending = true;
                }
            }
            slot.state = RTL_ASYNC_LIVE;
            true
        }
    };
    if !published {
        return STATUS_UNSUCCESSFUL_U32;
    }
    unsafe { commit_completion_worker_persistent_floor_if_needed(work_flags) };
    unsafe { core::ptr::write(new_wait, token) };
    unsafe { rtl_async_wake() };
    STATUS_SUCCESS_U32
}

unsafe fn registered_wait_completion_mode(
    completion_event: u64,
) -> Result<(nt_rtl_timer_wait::CompletionMode, Option<u64>), u32> {
    if completion_event == 0 {
        Ok((nt_rtl_timer_wait::CompletionMode::Async, None))
    } else if completion_event == u64::MAX {
        let event = RTL_ASYNC_WAKE_EVENT.load(Ordering::Acquire);
        if event == 0 {
            return Err(STATUS_UNSUCCESSFUL_U32);
        }
        Ok((
            nt_rtl_timer_wait::CompletionMode::Synchronous(event),
            Some(event),
        ))
    } else {
        Ok((
            nt_rtl_timer_wait::CompletionMode::Event(completion_event),
            None,
        ))
    }
}

pub unsafe fn rtl_deregister_wait(wait_token: u64, completion_event: u64) -> u32 {
    if completion_event == u64::MAX && unsafe { rtl_async_on_worker() } {
        let state = {
            let _guard = rtl_async_lock();
            unsafe { rtl_registered_wait_slot_mut(wait_token, false) }
                .and_then(|slot| slot.model.as_ref())
                .map(|model| model.state())
        };
        let Some(state) = state else {
            return nt_rtl_timer_wait::STATUS_INVALID_HANDLE;
        };
        if state != nt_rtl_timer_wait::registered_wait::WaitState::WorkerExited {
            return STATUS_CANT_WAIT_U32;
        }
    }
    let (mode, internal_event) = match unsafe { registered_wait_completion_mode(completion_event) }
    {
        Ok(mode) => mode,
        Err(status) => return status,
    };
    let result = {
        let _guard = rtl_async_lock();
        (|| {
            let slot = unsafe { rtl_registered_wait_slot_mut(wait_token, false) }
                .ok_or(nt_rtl_timer_wait::STATUS_INVALID_HANDLE)?;
            let plan = slot
                .model
                .as_mut()
                .ok_or(nt_rtl_timer_wait::STATUS_INVALID_HANDLE)?
                .deregister(mode)?;
            slot.state = RTL_ASYNC_RETIRED;
            slot.cancel_requested = plan.set_cancel_event.is_some();
            let cleanup = if plan.reclaim {
                Some(unsafe {
                    release_registered_wait_locked(
                        slot,
                        plan.close_handle.unwrap_or(0),
                        plan.signal_event.unwrap_or(0),
                    )
                })
            } else {
                None
            };
            Ok::<_, u32>((plan, cleanup))
        })()
    };
    let (plan, cleanup) = match result {
        Ok(result) => result,
        Err(status) => {
            return status;
        }
    };
    if let Some(event) = plan.set_cancel_event {
        unsafe { rtl_async_set_event(event) };
    }
    if let Some(cleanup) = cleanup {
        unsafe { apply_registered_wait_cleanup(cleanup) };
    } else {
        unsafe { rtl_async_wake() };
    }
    if internal_event.is_some() && plan.wait_event.is_some() {
        loop {
            let reclaimed = {
                let _guard = rtl_async_lock();
                unsafe { rtl_registered_wait_slot_mut(wait_token, true) }.is_none()
            };
            if reclaimed {
                break;
            }
            let delay_status = unsafe { work_pool_delay(-10_000) };
            if !nt_rtl_work_item::nt_success(delay_status) {
                return delay_status;
            }
        }
    }
    plan.status
}

unsafe fn finish_registered_wait_callback(wait_token: u64) {
    let now_ms = unsafe { rtl_async_now_ms() };
    let cleanup = {
        let _guard = rtl_async_lock();
        let Some(slot) = (unsafe { rtl_registered_wait_slot_mut(wait_token, true) }) else {
            return;
        };
        let Some(model) = slot.model.as_mut() else {
            return;
        };
        match model.callback_finished() {
            Ok(nt_rtl_timer_wait::registered_wait::WaitAction::Retry) => {
                slot.dispatch_failures = 0;
                if let Some(deadline) = slot.deadline.as_mut() {
                    deadline.rearm(now_ms);
                }
                None
            }
            Ok(nt_rtl_timer_wait::registered_wait::WaitAction::ExitWorker) => {
                let completion = model.worker_exited().ok();
                completion.and_then(|completion| {
                    completion.reclaim.then(|| unsafe {
                        release_registered_wait_locked(
                            slot,
                            completion.close_handle.unwrap_or(0),
                            completion.signal_event.unwrap_or(0),
                        )
                    })
                })
            }
            Ok(nt_rtl_timer_wait::registered_wait::WaitAction::Invoke { .. }) | Err(_) => None,
        }
    };
    if let Some(cleanup) = cleanup {
        unsafe { apply_registered_wait_cleanup(cleanup) };
    }
    unsafe { rtl_async_wake() };
}

unsafe extern "system" fn rtl_registered_wait_callback_worker(context: *mut c_void) {
    if context.is_null() {
        return;
    }
    let packet = unsafe { core::ptr::read(context.cast::<RtlRegisteredWaitCallbackPacket>()) };
    let _ = unsafe { crate::process_heap_free(context.cast()) };
    let impersonating = if packet.captured_token != 0 {
        let token = packet.captured_token;
        let status = unsafe {
            syscall4(
                SSN_NT_SET_INFORMATION_THREAD,
                NT_CURRENT_THREAD,
                THREAD_IMPERSONATION_TOKEN,
                core::ptr::addr_of!(token) as u64,
                core::mem::size_of::<u64>() as u64,
            ) as u32
        };
        nt_rtl_work_item::nt_success(status)
    } else {
        false
    };
    let callback: unsafe extern "system" fn(*mut c_void, u8) =
        unsafe { core::mem::transmute(packet.callback as usize) };
    unsafe { callback(packet.context as *mut c_void, packet.timed_out as u8) };
    if impersonating {
        let token = 0u64;
        let _ = unsafe {
            syscall4(
                SSN_NT_SET_INFORMATION_THREAD,
                NT_CURRENT_THREAD,
                THREAD_IMPERSONATION_TOKEN,
                core::ptr::addr_of!(token) as u64,
                core::mem::size_of::<u64>() as u64,
            )
        };
    }
    unsafe { finish_registered_wait_callback(packet.wait_token) };
}

unsafe fn next_registered_wait_control() -> Option<RtlRegisteredWaitControl> {
    let _guard = rtl_async_lock();
    let slots = core::ptr::addr_of_mut!(RTL_REGISTERED_WAITS).cast::<RtlRegisteredWaitSlot>();
    for index in 0..RTL_REGISTERED_WAIT_CAPACITY {
        let slot = unsafe { &mut *slots.add(index) };
        if !matches!(slot.state, RTL_ASYNC_LIVE | RTL_ASYNC_RETIRED) {
            continue;
        }
        let wait_token = rtl_async_handle(RTL_ASYNC_WAIT_KIND, index, slot.generation);
        if slot.cancel_requested
            && slot.model.as_ref().is_some_and(|model| {
                model.state() == nt_rtl_timer_wait::registered_wait::WaitState::Waiting
            })
        {
            if let Some(model) = slot.model.as_mut() {
                let _ = model.observe_wait(nt_rtl_timer_wait::registered_wait::WaitOutcome::Cancel);
            }
        }
        if slot.model.as_ref().is_some_and(|model| {
            model.state() == nt_rtl_timer_wait::registered_wait::WaitState::Exiting
        }) {
            let completion = slot
                .model
                .as_mut()
                .and_then(|model| model.worker_exited().ok());
            if let Some(completion) = completion {
                if completion.reclaim {
                    let cleanup = unsafe {
                        release_registered_wait_locked(
                            slot,
                            completion.close_handle.unwrap_or(0),
                            completion.signal_event.unwrap_or(0),
                        )
                    };
                    return Some(RtlRegisteredWaitControl::Cleanup(cleanup));
                }
            }
        }
        if slot.dispatch_pending
            && slot.model.as_ref().is_some_and(|model| {
                model.state() == nt_rtl_timer_wait::registered_wait::WaitState::Callback
            })
        {
            slot.dispatch_pending = false;
            return Some(RtlRegisteredWaitControl::Dispatch(
                RtlRegisteredWaitDispatch {
                    wait_token,
                    callback: slot.callback,
                    context: slot.context,
                    timed_out: slot.dispatch_timed_out,
                    queue_flags: slot.queue_flags,
                    captured_token: slot.captured_token,
                },
            ));
        }
    }
    None
}

unsafe fn observe_registered_wait(
    wait_token: u64,
    outcome: nt_rtl_timer_wait::registered_wait::WaitOutcome,
    now_ms: u64,
) -> bool {
    let _guard = rtl_async_lock();
    let Some(slot) = (unsafe { rtl_registered_wait_slot_mut(wait_token, true) }) else {
        return false;
    };
    let Some(model) = slot.model.as_mut() else {
        return false;
    };
    if model.state() != nt_rtl_timer_wait::registered_wait::WaitState::Waiting {
        return false;
    }
    let effective_outcome = if slot.cancel_requested {
        nt_rtl_timer_wait::registered_wait::WaitOutcome::Cancel
    } else {
        outcome
    };
    match model.observe_wait(effective_outcome) {
        Ok(nt_rtl_timer_wait::registered_wait::WaitAction::Invoke { timed_out, .. }) => {
            slot.dispatch_pending = true;
            slot.dispatch_timed_out = timed_out;
            slot.dispatch_failures = 0;
            true
        }
        Ok(nt_rtl_timer_wait::registered_wait::WaitAction::Retry) => {
            if let Some(deadline) = slot.deadline.as_mut() {
                deadline.rearm(now_ms);
            }
            true
        }
        Ok(nt_rtl_timer_wait::registered_wait::WaitAction::ExitWorker) => true,
        Err(_) => false,
    }
}

unsafe fn observe_one_registered_timeout(now_ms: u64) -> bool {
    let _guard = rtl_async_lock();
    let slots = core::ptr::addr_of_mut!(RTL_REGISTERED_WAITS).cast::<RtlRegisteredWaitSlot>();
    for index in 0..RTL_REGISTERED_WAIT_CAPACITY {
        let slot = unsafe { &mut *slots.add(index) };
        let waiting = slot.model.as_ref().is_some_and(|model| {
            model.state() == nt_rtl_timer_wait::registered_wait::WaitState::Waiting
        });
        let expired = slot
            .deadline
            .and_then(|deadline| deadline.remaining(now_ms))
            == Some(0);
        if !matches!(slot.state, RTL_ASYNC_LIVE | RTL_ASYNC_RETIRED) || !waiting || !expired {
            continue;
        }
        let outcome = if slot.cancel_requested {
            nt_rtl_timer_wait::registered_wait::WaitOutcome::Cancel
        } else {
            nt_rtl_timer_wait::registered_wait::WaitOutcome::Timeout
        };
        if let Some(model) = slot.model.as_mut() {
            match model.observe_wait(outcome) {
                Ok(nt_rtl_timer_wait::registered_wait::WaitAction::Invoke {
                    timed_out, ..
                }) => {
                    slot.dispatch_pending = true;
                    slot.dispatch_timed_out = timed_out;
                    slot.dispatch_failures = 0;
                }
                Ok(nt_rtl_timer_wait::registered_wait::WaitAction::Retry)
                | Ok(nt_rtl_timer_wait::registered_wait::WaitAction::ExitWorker)
                | Err(_) => {}
            }
        }
        return true;
    }
    false
}

unsafe fn registered_wait_snapshot(
    now_ms: u64,
) -> (
    nt_rtl_timer_wait::registered_wait::WaitSet<RTL_REGISTERED_WAIT_CAPACITY>,
    Option<u32>,
    bool,
) {
    let _guard = rtl_async_lock();
    let mut set = nt_rtl_timer_wait::registered_wait::WaitSet::new();
    let mut timeout = None;
    let mut alertable = false;
    let slots = core::ptr::addr_of_mut!(RTL_REGISTERED_WAITS).cast::<RtlRegisteredWaitSlot>();
    for index in 0..RTL_REGISTERED_WAIT_CAPACITY {
        let slot = unsafe { &mut *slots.add(index) };
        if !matches!(slot.state, RTL_ASYNC_LIVE | RTL_ASYNC_RETIRED) || slot.cancel_requested {
            continue;
        }
        let Some(request) = slot.model.as_ref().and_then(|model| model.wait_request()) else {
            continue;
        };
        let token = rtl_async_handle(RTL_ASYNC_WAIT_KIND, index, slot.generation);
        if set
            .push(nt_rtl_timer_wait::registered_wait::WaitSetEntry {
                token,
                object: request.object,
            })
            .is_err()
        {
            break;
        }
        alertable |= request.alertable;
        if let Some(remaining) = slot
            .deadline
            .and_then(|deadline| deadline.remaining(now_ms))
        {
            timeout = Some(timeout.map_or(remaining, |current: u32| current.min(remaining)));
        }
    }
    (set, timeout, alertable)
}

unsafe fn execute_registered_wait_dispatch(dispatch: RtlRegisteredWaitDispatch) {
    let packet_address = unsafe {
        crate::process_heap_alloc(core::mem::size_of::<RtlRegisteredWaitCallbackPacket>())
    };
    if packet_address.is_null() {
        if unsafe { registered_wait_dispatch_failed(dispatch.wait_token) } {
            unsafe { rtl_async_backoff() };
        }
        return;
    }
    unsafe {
        core::ptr::write(
            packet_address.cast::<RtlRegisteredWaitCallbackPacket>(),
            RtlRegisteredWaitCallbackPacket {
                wait_token: dispatch.wait_token,
                callback: dispatch.callback,
                context: dispatch.context,
                timed_out: dispatch.timed_out,
                captured_token: dispatch.captured_token,
            },
        )
    };
    let status = unsafe {
        rtl_queue_work_item(
            rtl_registered_wait_callback_worker as *const () as usize as u64,
            packet_address as u64,
            dispatch.queue_flags,
        )
    };
    if !nt_rtl_work_item::nt_success(status) {
        let _ = unsafe { crate::process_heap_free(packet_address) };
        if unsafe { registered_wait_dispatch_failed(dispatch.wait_token) } {
            unsafe { rtl_async_backoff() };
        }
    }
}

unsafe fn registered_wait_dispatch_failed(wait_token: u64) -> bool {
    let _guard = rtl_async_lock();
    let Some(slot) = (unsafe { rtl_registered_wait_slot_mut(wait_token, true) }) else {
        return false;
    };
    let callback_active = slot.model.as_ref().is_some_and(|model| {
        model.state() == nt_rtl_timer_wait::registered_wait::WaitState::Callback
    });
    if !callback_active {
        return false;
    }
    slot.dispatch_failures = slot.dispatch_failures.saturating_add(1);
    if slot.dispatch_failures < 3 {
        slot.dispatch_pending = true;
        true
    } else {
        slot.dispatch_pending = false;
        if let Some(model) = slot.model.as_mut() {
            let _ = model.callback_dispatch_failed();
        }
        false
    }
}

unsafe fn isolate_failed_registered_waits(now_ms: u64) -> bool {
    let mut entries = [(0u64, 0u64); RTL_REGISTERED_WAIT_CAPACITY];
    let len = {
        let _guard = rtl_async_lock();
        let slots = core::ptr::addr_of_mut!(RTL_REGISTERED_WAITS).cast::<RtlRegisteredWaitSlot>();
        let mut len = 0usize;
        for index in 0..RTL_REGISTERED_WAIT_CAPACITY {
            let slot = unsafe { &mut *slots.add(index) };
            if !matches!(slot.state, RTL_ASYNC_LIVE | RTL_ASYNC_RETIRED) {
                continue;
            }
            let Some(request) = slot.model.as_ref().and_then(|model| model.wait_request()) else {
                continue;
            };
            entries[len] = (
                rtl_async_handle(RTL_ASYNC_WAIT_KIND, index, slot.generation),
                request.object,
            );
            len += 1;
        }
        len
    };
    let mut handled = false;
    for &(token, object) in &entries[..len] {
        let status = unsafe { rtl_async_wait(object, Some(0)) };
        let outcome = if status == STATUS_SUCCESS_U32 {
            Some(nt_rtl_timer_wait::registered_wait::WaitOutcome::Object)
        } else if status == STATUS_TIMEOUT_U32 {
            None
        } else {
            Some(nt_rtl_timer_wait::registered_wait::WaitOutcome::Failed(
                status,
            ))
        };
        if let Some(outcome) = outcome {
            handled |= unsafe { observe_registered_wait(token, outcome, now_ms) };
        }
    }
    handled
}

struct RtlTimerCallbackPacket {
    queue_token: u64,
    callback: u64,
    context: u64,
    ticket: nt_rtl_timer_wait::timer::CallbackTicket,
}

unsafe fn finish_timer_callback(
    queue_token: u64,
    ticket: nt_rtl_timer_wait::timer::CallbackTicket,
    failed: bool,
) {
    let key = ticket.key();
    let plan = {
        let _guard = rtl_async_lock();
        let Some(queue) = (unsafe { rtl_timer_queue_slot_mut(queue_token, true) }) else {
            return;
        };
        let plan = if failed {
            queue.model.dispatch_failed(ticket)
        } else {
            queue.model.callback_finished(ticket)
        };
        if plan.as_ref().is_ok_and(|plan| plan.reclaim) {
            unsafe { release_timer_handle_for_key_locked(queue_token, key) };
        }
        plan.ok()
    };
    if let Some(plan) = plan {
        unsafe { apply_timer_completion(plan) };
    }
}

unsafe extern "system" fn rtl_timer_callback_worker(context: *mut c_void) {
    if context.is_null() {
        return;
    }
    let packet = unsafe { core::ptr::read(context.cast::<RtlTimerCallbackPacket>()) };
    let _ = unsafe { crate::process_heap_free(context.cast()) };
    let callback: unsafe extern "system" fn(*mut c_void, u8) =
        unsafe { core::mem::transmute(packet.callback as usize) };
    unsafe { callback(packet.context as *mut c_void, 1) };
    unsafe { finish_timer_callback(packet.queue_token, packet.ticket, false) };
}

enum RtlTimerWorkerAction {
    Dispatch {
        queue_token: u64,
        dispatch: nt_rtl_timer_wait::timer::Dispatch,
    },
    QueueExited {
        queue_token: u64,
        completion: nt_rtl_timer_wait::CompletionPlan,
    },
}

unsafe fn next_timer_worker_action(now_ms: u64) -> (Option<RtlTimerWorkerAction>, Option<u32>) {
    let _guard = rtl_async_lock();
    let queues = core::ptr::addr_of_mut!(RTL_TIMER_QUEUES).cast::<RtlTimerQueueSlot>();
    let mut timeout = None;
    for index in 0..RTL_TIMER_QUEUE_CAPACITY {
        let queue = unsafe { &mut *queues.add(index) };
        if queue.state == RTL_ASYNC_FREE {
            continue;
        }
        let queue_token = rtl_async_handle(RTL_ASYNC_QUEUE_KIND, index, queue.generation);
        if queue.state == RTL_ASYNC_RETIRED
            && queue.model.phase() == nt_rtl_timer_wait::timer::QueuePhase::AwaitingWorkerExit
        {
            if let Ok(completion) = queue.model.worker_exited() {
                return (
                    Some(RtlTimerWorkerAction::QueueExited {
                        queue_token,
                        completion,
                    }),
                    Some(0),
                );
            }
        }
        if queue.state != RTL_ASYNC_LIVE {
            continue;
        }
        match queue.model.expire_one(now_ms) {
            nt_rtl_timer_wait::timer::ExpireResult::Dispatch(dispatch) => {
                return (
                    Some(RtlTimerWorkerAction::Dispatch {
                        queue_token,
                        dispatch,
                    }),
                    Some(0),
                );
            }
            nt_rtl_timer_wait::timer::ExpireResult::Idle
            | nt_rtl_timer_wait::timer::ExpireResult::InlineBusy
            | nt_rtl_timer_wait::timer::ExpireResult::NotDue
            | nt_rtl_timer_wait::timer::ExpireResult::CallbackCapacity => {}
        }
        if let Some(next) = queue.model.next_dispatch_timeout(now_ms) {
            timeout = Some(timeout.map_or(next, |current: u32| current.min(next)));
        }
    }
    (None, timeout)
}

unsafe fn complete_timer_queue_exit(
    queue_token: u64,
    completion: nt_rtl_timer_wait::CompletionPlan,
) {
    {
        let _guard = rtl_async_lock();
        if let Some(queue) = unsafe { rtl_timer_queue_slot_mut(queue_token, true) } {
            if queue.model.phase() == nt_rtl_timer_wait::timer::QueuePhase::Exited {
                queue.state = RTL_ASYNC_FREE;
                if RTL_DEFAULT_TIMER_QUEUE.load(Ordering::Acquire) == queue_token {
                    RTL_DEFAULT_TIMER_QUEUE.store(0, Ordering::Release);
                }
            }
        }
    }
    if let Some(event) = completion.signal_event {
        unsafe { rtl_async_set_event(event) };
    }
}

unsafe fn execute_timer_dispatch(queue_token: u64, dispatch: nt_rtl_timer_wait::timer::Dispatch) {
    match dispatch.kind {
        nt_rtl_timer_wait::timer::DispatchKind::Inline => {
            let callback: unsafe extern "system" fn(*mut c_void, u8) =
                unsafe { core::mem::transmute(dispatch.callback as usize) };
            unsafe { callback(dispatch.context as *mut c_void, dispatch.timer_fired as u8) };
            unsafe { finish_timer_callback(queue_token, dispatch.ticket, false) };
        }
        nt_rtl_timer_wait::timer::DispatchKind::QueueWork(flags) => {
            let packet_address = unsafe {
                crate::process_heap_alloc(core::mem::size_of::<RtlTimerCallbackPacket>())
            };
            if packet_address.is_null() {
                unsafe { finish_timer_callback(queue_token, dispatch.ticket, true) };
                return;
            }
            unsafe {
                core::ptr::write(
                    packet_address.cast::<RtlTimerCallbackPacket>(),
                    RtlTimerCallbackPacket {
                        queue_token,
                        callback: dispatch.callback,
                        context: dispatch.context,
                        ticket: dispatch.ticket,
                    },
                )
            };
            let status = unsafe {
                rtl_queue_work_item(
                    rtl_timer_callback_worker as *const () as usize as u64,
                    packet_address as u64,
                    flags.bits(),
                )
            };
            if !nt_rtl_work_item::nt_success(status) {
                let packet =
                    unsafe { core::ptr::read(packet_address.cast::<RtlTimerCallbackPacket>()) };
                let _ = unsafe { crate::process_heap_free(packet_address) };
                unsafe { finish_timer_callback(queue_token, packet.ticket, true) };
            }
        }
    }
}

unsafe fn rtl_async_execute_one_completion(timeout: Option<i64>) -> Result<bool, u32> {
    let port = WORK_POOL_PORT.load(Ordering::Acquire);
    if port == 0 {
        return Err(STATUS_UNSUCCESSFUL_U32);
    }
    let mut key = 0u64;
    let mut apc_context = 0u64;
    let mut io_status = [0u64; 2];
    let timeout_value = timeout.unwrap_or(0);
    let timeout_pointer = if timeout.is_some() {
        core::ptr::addr_of!(timeout_value) as u64
    } else {
        0
    };
    let status = unsafe {
        syscall6(
            SSN_NT_REMOVE_IO_COMPLETION,
            port,
            core::ptr::addr_of_mut!(key) as u64,
            core::ptr::addr_of_mut!(apc_context) as u64,
            io_status.as_mut_ptr() as u64,
            timeout_pointer,
            0,
        ) as u32
    };
    if status == STATUS_TIMEOUT_U32 {
        return Ok(false);
    }
    if !nt_rtl_work_item::nt_success(status) || key == 0 {
        return Err(status);
    }
    if key == rtlp_execute_work_item as *const () as usize as u64 {
        unsafe {
            rtlp_execute_work_item(
                core::ptr::null_mut(),
                core::ptr::null_mut(),
                apc_context as *mut c_void,
            )
        };
        return Ok(true);
    }
    let routine: CompletionRoutine = unsafe { core::mem::transmute(key as usize) };
    let (error, transferred) =
        nt_ntdll::rtl::status::io_completion_callback_arguments(io_status[0] as u32, io_status[1]);
    unsafe { routine(error, transferred, apc_context as *mut c_void) };
    Ok(true)
}

unsafe fn rtl_async_wait_for_completion(event: u64) -> u32 {
    if unsafe { rtl_async_on_worker() } {
        let poll = unsafe { rtl_async_wait(event, Some(0)) };
        if poll == STATUS_TIMEOUT_U32 {
            STATUS_CANT_WAIT_U32
        } else {
            poll
        }
    } else {
        unsafe { rtl_async_wait(event, None) }
    }
}

unsafe fn terminate_current_pool_thread(status: u32) -> ! {
    let hook = crate::exports::rtl_exit_pool_thread_hook();
    if hook != 0 {
        let hook: ExitPoolThread = unsafe { core::mem::transmute(hook as usize) };
        let _ = unsafe { hook(status) };
    }
    let _ = unsafe {
        syscall4(
            SSN_NT_TERMINATE_THREAD,
            NT_CURRENT_THREAD,
            status as u64,
            0,
            0,
        )
    };
    loop {
        core::hint::spin_loop();
    }
}

unsafe fn exit_work_pool_thread(
    status: u32,
    worker_state: &AtomicU32,
    worker_tid: &AtomicU64,
) -> ! {
    worker_tid.store(0, Ordering::Release);
    worker_state.store(WORKER_FAILED, Ordering::Release);
    unsafe { terminate_current_pool_thread(status) }
}

pub unsafe extern "system" fn rtlp_worker_thread(parameter: *mut c_void) -> u32 {
    if parameter.is_null()
        || !unsafe { nt_rtl_work_item::WorkerStartLatch::acknowledge_parameter(parameter) }
    {
        unsafe {
            exit_work_pool_thread(
                STATUS_INVALID_PARAMETER_U32,
                &RTL_SCHEDULER_WORKER_STATE,
                &RTL_SCHEDULER_WORKER_TID,
            )
        };
    }
    RTL_SCHEDULER_WORKER_TID.store(unsafe { rtl_async_current_tid() }, Ordering::Release);
    RTL_SCHEDULER_WORKER_STATE.store(WORKER_ALIVE, Ordering::Release);

    loop {
        if let Some(control) = unsafe { next_registered_wait_control() } {
            match control {
                RtlRegisteredWaitControl::Dispatch(dispatch) => unsafe {
                    execute_registered_wait_dispatch(dispatch)
                },
                RtlRegisteredWaitControl::Cleanup(cleanup) => unsafe {
                    apply_registered_wait_cleanup(cleanup)
                },
            }
            continue;
        }
        let now_ms = unsafe { rtl_async_now_ms() };
        let (timer_action, timeout_ms) = unsafe { next_timer_worker_action(now_ms) };
        match timer_action {
            Some(RtlTimerWorkerAction::Dispatch {
                queue_token,
                dispatch,
            }) => unsafe { execute_timer_dispatch(queue_token, dispatch) },
            Some(RtlTimerWorkerAction::QueueExited {
                queue_token,
                completion,
            }) => unsafe { complete_timer_queue_exit(queue_token, completion) },
            None => {
                let wake_event = RTL_ASYNC_WAKE_EVENT.load(Ordering::Acquire);
                if wake_event == 0 {
                    unsafe {
                        exit_work_pool_thread(
                            STATUS_UNSUCCESSFUL_U32,
                            &RTL_SCHEDULER_WORKER_STATE,
                            &RTL_SCHEDULER_WORKER_TID,
                        )
                    };
                }
                let snapshot_now = unsafe { rtl_async_now_ms() };
                let (wait_set, wait_timeout, alertable) =
                    unsafe { registered_wait_snapshot(snapshot_now) };
                let combined_timeout = match (timeout_ms, wait_timeout) {
                    (Some(left), Some(right)) => Some(left.min(right)),
                    (Some(timeout), None) | (None, Some(timeout)) => Some(timeout),
                    (None, None) => None,
                };
                let mut handles = [0u64; RTL_REGISTERED_WAIT_CAPACITY + 1];
                let handle_count = match wait_set.write_handles(wake_event, &mut handles) {
                    Ok(count) => count,
                    Err(_) => unsafe {
                        exit_work_pool_thread(
                            STATUS_UNSUCCESSFUL_U32,
                            &RTL_SCHEDULER_WORKER_STATE,
                            &RTL_SCHEDULER_WORKER_TID,
                        )
                    },
                };
                let wait_status = unsafe {
                    rtl_async_wait_many(&handles[..handle_count], alertable, combined_timeout)
                };
                let observed_at = unsafe { rtl_async_now_ms() };
                match wait_set.decode_status(wait_status) {
                    nt_rtl_timer_wait::registered_wait::WaitSetOutcome::Wake => {}
                    nt_rtl_timer_wait::registered_wait::WaitSetOutcome::Cancel(token) => {
                        let _ = unsafe {
                            observe_registered_wait(
                                token,
                                nt_rtl_timer_wait::registered_wait::WaitOutcome::Cancel,
                                observed_at,
                            )
                        };
                    }
                    nt_rtl_timer_wait::registered_wait::WaitSetOutcome::Object(token) => {
                        let _ = unsafe {
                            observe_registered_wait(
                                token,
                                nt_rtl_timer_wait::registered_wait::WaitOutcome::Object,
                                observed_at,
                            )
                        };
                    }
                    nt_rtl_timer_wait::registered_wait::WaitSetOutcome::Timeout => {
                        let _ = unsafe { observe_one_registered_timeout(observed_at) };
                    }
                    nt_rtl_timer_wait::registered_wait::WaitSetOutcome::UserApc => {
                        // The executive has no user-APC queue yet. Preserve absolute per-wait
                        // deadlines so one future alertable registration cannot postpone others.
                    }
                    nt_rtl_timer_wait::registered_wait::WaitSetOutcome::Failed(status)
                        if status == STATUS_INSUFFICIENT_RESOURCES_U32 =>
                    {
                        unsafe { rtl_async_backoff() };
                    }
                    nt_rtl_timer_wait::registered_wait::WaitSetOutcome::Failed(_) => {
                        if !unsafe { isolate_failed_registered_waits(observed_at) } {
                            unsafe { rtl_async_backoff() };
                        }
                    }
                }
            }
        }
    }
}

unsafe fn completion_worker_request_stop(
    id: nt_rtl_work_item::WorkerId,
) -> Result<nt_rtl_work_item::StopDecision, nt_rtl_work_item::FleetError> {
    let mut guard = WORK_POOL.lock();
    let pool = &mut *guard;
    pool.fleet.request_stop(id, &pool.counters)
}

unsafe fn finish_completion_worker_stop(id: nt_rtl_work_item::WorkerId) {
    if let Some(tid) = completion_worker_tid_slot(id) {
        tid.store(0, Ordering::Release);
    }
    let _ = WORK_POOL.lock().fleet.finish_stop(id);
}

unsafe fn finish_completion_worker_unexpected_exit(id: nt_rtl_work_item::WorkerId) {
    if let Some(tid) = completion_worker_tid_slot(id) {
        tid.store(0, Ordering::Release);
    }
    for _ in 0..64 {
        let result = WORK_POOL.lock().fleet.finish_unexpected_exit(id);
        match result {
            Ok(()) | Err(nt_rtl_work_item::FleetError::StaleWorker) => return,
            Err(nt_rtl_work_item::FleetError::InvalidTransition) => {
                let _ = unsafe { work_pool_delay(-10_000) };
            }
        }
    }
}

pub unsafe extern "system" fn rtlp_completion_worker_thread(parameter: *mut c_void) -> u32 {
    if parameter.is_null() {
        unsafe { terminate_current_pool_thread(STATUS_INVALID_PARAMETER_U32) };
    }
    let start = unsafe { &*parameter.cast::<CompletionWorkerStartParameter>() };
    let id = start.id;
    let Some(tid_slot) = completion_worker_tid_slot(id) else {
        let _ = start.latch.acknowledge();
        unsafe { terminate_current_pool_thread(STATUS_INVALID_PARAMETER_U32) };
    };
    tid_slot.store(unsafe { rtl_async_current_tid() }, Ordering::Release);
    if !start.latch.acknowledge() {
        tid_slot.store(0, Ordering::Release);
        unsafe { terminate_current_pool_thread(STATUS_INVALID_PARAMETER_U32) };
    }

    loop {
        match unsafe {
            rtl_async_execute_one_completion(Some(COMPLETION_WORKER_IDLE_TIMEOUT_100NS))
        } {
            Ok(true) => {}
            Ok(false) => match unsafe { completion_worker_request_stop(id) } {
                Ok(nt_rtl_work_item::StopDecision::Stop) => unsafe {
                    finish_completion_worker_stop(id);
                    terminate_current_pool_thread(STATUS_SUCCESS_U32);
                },
                Ok(nt_rtl_work_item::StopDecision::KeepMinimum)
                | Ok(nt_rtl_work_item::StopDecision::Busy)
                | Ok(nt_rtl_work_item::StopDecision::Persistent)
                | Ok(nt_rtl_work_item::StopDecision::AlreadyStopping) => {}
                Err(_) => unsafe {
                    finish_completion_worker_unexpected_exit(id);
                    terminate_current_pool_thread(STATUS_UNSUCCESSFUL_U32);
                },
            },
            Err(status) => unsafe {
                finish_completion_worker_unexpected_exit(id);
                terminate_current_pool_thread(status);
            },
        }
    }
}

#[used]
pub static ON_TARGET_EXPORT_ANCHOR_FN: unsafe extern "C" fn() = on_target_export_anchor;

/// Retain the thread-pool worker entry points, which only started threads reach.
///
/// # Safety
/// Never called; it only takes export addresses so linker DCE keeps the symbols.
pub unsafe extern "C" fn on_target_export_anchor() {
    let anchors: &[usize] = &[
        rtlp_worker_thread as *const () as usize,
        rtlp_completion_worker_thread as *const () as usize,
    ];
    core::hint::black_box(anchors);
}

/// The observable ownership result of one work-item post. A returned native Nt* status comes
/// from an exact seL4 reply; malformed post-entry replies stop in the stub and cannot grant
/// cleanup authority. The indeterminate case is retained for transports that can return without
/// such a reply, and must never be mapped to `NoEffect` by a caller.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum QueueWorkItemOutcome {
    NoEffect(u32),
    Queued,
    Indeterminate(u32),
}

#[cfg(target_arch = "x86_64")]
unsafe fn trace_work_post_failure(stage: &[u8], status: u32) {
    fn append_hex(message: &mut [u8; 112], length: &mut usize, value: u64) {
        for shift in (0..16).rev() {
            message[*length] = b"0123456789abcdef"[((value >> (shift * 4)) & 15) as usize];
            *length += 1;
        }
    }
    let (pid, tid): (u64, u64);
    core::arch::asm!("mov {}, gs:[0x40]", out(reg) pid, options(nostack, preserves_flags, readonly));
    core::arch::asm!("mov {}, gs:[0x48]", out(reg) tid, options(nostack, preserves_flags, readonly));
    let mut message = [0u8; 112];
    let mut length = 0usize;
    for &byte in b"[rtl-work-post-diag] " {
        message[length] = byte;
        length += 1;
    }
    for &byte in stage {
        message[length] = byte;
        length += 1;
    }
    for &byte in b" pid=" {
        message[length] = byte;
        length += 1;
    }
    append_hex(&mut message, &mut length, pid);
    for &byte in b" tid=" {
        message[length] = byte;
        length += 1;
    }
    append_hex(&mut message, &mut length, tid);
    for &byte in b" status=" {
        message[length] = byte;
        length += 1;
    }
    append_hex(&mut message, &mut length, status as u64);
    message[length] = b'\n';
    length += 1;
    crate::dbg_print_bytes(message.as_ptr(), length);
}

pub unsafe fn rtl_queue_work_item(function: u64, context: u64, flags: u32) -> u32 {
    match unsafe { rtl_queue_work_item_checked(function, context, flags) } {
        QueueWorkItemOutcome::NoEffect(status) => status,
        QueueWorkItemOutcome::Queued => STATUS_SUCCESS_U32,
        // A scalar NTSTATUS would invite replay of a possibly posted callback. Current native
        // stubs stop before this branch on a malformed post-entry reply; preserve that rule.
        QueueWorkItemOutcome::Indeterminate(_) => unsafe {
            core::arch::asm!("ud2", options(noreturn))
        },
    }
}

pub unsafe fn rtl_queue_work_item_checked(
    function: u64,
    context: u64,
    flags: u32,
) -> QueueWorkItemOutcome {
    if function == 0 {
        return QueueWorkItemOutcome::NoEffect(STATUS_INVALID_PARAMETER_U32);
    }
    let work_flags = nt_rtl_work_item::WorkItemFlags::from_bits_retain(flags);
    let status = unsafe { initialize_work_pool() };
    if !nt_rtl_work_item::nt_success(status) {
        unsafe { trace_work_post_failure(b"init", status) };
        return QueueWorkItemOutcome::NoEffect(status);
    }

    let packet_address = unsafe {
        crate::process_heap_alloc(core::mem::size_of::<nt_rtl_work_item::WorkItemPacket>())
    };
    if packet_address.is_null() {
        unsafe { trace_work_post_failure(b"packet", STATUS_NO_MEMORY as u32) };
        return QueueWorkItemOutcome::NoEffect(STATUS_NO_MEMORY as u32);
    }
    let mut token_handle = 0u64;
    if work_flags.transfers_impersonation() {
        let token_status = unsafe {
            syscall4(
                SSN_NT_OPEN_THREAD_TOKEN,
                NT_CURRENT_THREAD,
                TOKEN_IMPERSONATE,
                1,
                core::ptr::addr_of_mut!(token_handle) as u64,
            ) as u32
        };
        let capture =
            nt_rtl_work_item::normalize_token_capture(work_flags, token_status, token_handle);
        if !nt_rtl_work_item::nt_success(capture.status()) {
            let _ = unsafe { crate::process_heap_free(packet_address) };
            return QueueWorkItemOutcome::NoEffect(capture.status());
        }
        token_handle = capture.token_handle();
    }

    let packet = nt_rtl_work_item::WorkItemPacket::new(function, context, work_flags, token_handle);
    unsafe {
        core::ptr::write_volatile(
            packet_address.cast::<nt_rtl_work_item::WorkItemPacket>(),
            packet,
        )
    };
    let submission = WORK_POOL.lock().counters.reserve(packet_address as u64, packet);
    let Ok(submission) = submission else {
        unsafe { trace_work_post_failure(b"reserve", STATUS_QUOTA_EXCEEDED_U32) };
        if token_handle != 0 {
            let _ = unsafe { syscall4(SSN_NT_CLOSE, token_handle, 0, 0, 0) };
        }
        let _ = unsafe { crate::process_heap_free(packet_address) };
        return QueueWorkItemOutcome::NoEffect(STATUS_QUOTA_EXCEEDED_U32);
    };

    let status = unsafe { start_completion_worker_for(work_flags) };
    if !nt_rtl_work_item::nt_success(status) {
        unsafe { trace_work_post_failure(b"worker", status) };
        let _ = unsafe { cleanup_failed_submission(submission) };
        return QueueWorkItemOutcome::NoEffect(status);
    }
    let port = WORK_POOL_PORT.load(Ordering::Acquire);
    let status = unsafe {
        syscall6(
            SSN_NT_SET_IO_COMPLETION,
            port,
            rtlp_execute_work_item as *const () as usize as u64,
            packet_address as u64,
            STATUS_SUCCESS_U32 as u64,
            0,
            0,
        ) as u32
    };
    if nt_rtl_work_item::nt_success(status) {
        let _queued = submission.commit_queue_success();
        unsafe { commit_completion_worker_persistent_floor_if_needed(work_flags) };
        unsafe { rtl_async_wake() };
        QueueWorkItemOutcome::Queued
    } else {
        unsafe { trace_work_post_failure(b"completion", status) };
        let _ = unsafe { cleanup_failed_submission(submission) };
        QueueWorkItemOutcome::NoEffect(status)
    }
}

// ---------------------------------------------------------------------------------------------
// BATCH 27 — the RtlpNt* registry shims the lsass tree (lsasrv) imports. Thin wrappers over the
// Nt*Key syscalls (references/reactos/sdk/lib/rtl/registry.c:913-1006), issued through OUR trap/
// native transport (serviced by the executive against ::ROSSYS.HIV). WITHOUT these exports the
// on-target loader leaves lsasrv's `ntdll!RtlpNtOpenKey` IAT slot at the raw by-name thunk (a bare
// `.rdata` RVA 0x3a288) → lsasrv `call *[IAT]` jumps into garbage → the instruction-fetch fault
// that blocked LSA init before `SetEvent(LSA_RPC_SERVER_ACTIVE)`.
// ---------------------------------------------------------------------------------------------

/// `KEY_VALUE_PARTIAL_INFORMATION` (x64): TitleIndex(4), Type(4), DataLength(4), Data[...]. The
/// `Data` field starts at offset 0x0C (= `FIELD_OFFSET(KEY_VALUE_PARTIAL_INFORMATION, Data)`).
const KVPI_DATA_OFFSET: u64 = 0x0C;
/// `KeyValuePartialInformation` class.
const KEY_VALUE_PARTIAL_INFORMATION: u64 = 2;
const SSN_NT_SET_VALUE_KEY: u32 = 256;
/// `NtDeleteKey` / `NtEnumerateKey` / `NtFlushKey` — the RXACT + `RtlpNt*` registry tail
/// (`crates/nt-syscall-abi`, the shared SSN table).
const SSN_NT_DELETE_KEY: u32 = 66;
const SSN_NT_ENUMERATE_KEY: u32 = 75;
const SSN_NT_FLUSH_KEY: u32 = 83;
/// `REG_BINARY` — the type `RtlApplyRXact` persists its log under.
const REG_BINARY: u32 = 3;
const STATUS_BUFFER_TOO_SMALL_U32: u32 = 0xC000_0023;
const STATUS_NO_MEMORY_U: u64 = 0xC000_0017;
const STATUS_BUFFER_OVERFLOW_U: u64 = 0x8000_0005;

/// An empty inline `UNICODE_STRING { Length:0, MaximumLength:0, _pad:0, Buffer:NULL }` (the
/// nameless-default-value name used by the `RtlpNt*Value*` shims). Returns its address for a syscall
/// `PUNICODE_STRING` argument. `slot` is caller-owned storage (must outlive the call).
#[cfg(target_arch = "x86_64")]
#[inline]
unsafe fn empty_unicode_string(slot: &mut [u64; 2]) -> u64 {
    slot[0] = 0; // Length(u16) | MaximumLength(u16) | pad(u32)
    slot[1] = 0; // Buffer(u64) = NULL
    slot.as_ptr() as u64
}

/// `RtlpNtOpenKey(PHANDLE KeyHandle, ACCESS_MASK DesiredAccess, POBJECT_ATTRIBUTES ObjectAttributes,
/// ULONG Unused)` — mask off OBJ_PERMANENT|OBJ_EXCLUSIVE, then `NtOpenKey` (registry.c:913).
///
/// # Safety
/// `key_handle` writable; `object_attributes` a valid OBJECT_ATTRIBUTES or NULL.
#[cfg(target_arch = "x86_64")]
#[export_name = "RtlpNtOpenKey"]
pub unsafe extern "system" fn rtlp_nt_open_key(
    key_handle: u64,
    desired_access: u64,
    object_attributes: u64,
    _unused: u64,
) -> u32 {
    // x64 OBJECT_ATTRIBUTES.Attributes is a ULONG at **+0x18** (`Length`+pad, `RootDirectory`
    // @0x08, `ObjectName` @0x10, `Attributes` @0x18). Clear OBJ_PERMANENT|OBJ_EXCLUSIVE. The
    // 32-bit offset (+0x10) used here before wrote the masked flags over the LOW DWORD OF THE
    // `ObjectName` POINTER, so the callee read a garbage `UNICODE_STRING` -- that is exactly how
    // lsasrv's `LsapOpenServiceKey(\Registry\Machine\SECURITY)` came back
    // STATUS_OBJECT_NAME_NOT_FOUND and the whole LSA policy database failed to initialise. The
    // offsets + the mask are host-tested in `nt_ntdll::rtl::registry`.
    if object_attributes != 0 {
        // SAFETY: OA valid per the contract; Attributes is a ULONG at +0x18 (x64).
        unsafe {
            let attr_ptr =
                (object_attributes + nt_ntdll::rtl::registry::OA_OFFSET_ATTRIBUTES) as *mut u32;
            let a = core::ptr::read_unaligned(attr_ptr);
            core::ptr::write_unaligned(
                attr_ptr,
                nt_ntdll::rtl::registry::sanitize_key_object_attributes(a),
            );
        }
    }
    // SAFETY: NtOpenKey(KeyHandle, DesiredAccess, ObjectAttributes) — SSN 125, 3 args.
    unsafe {
        syscall4(
            SSN_NT_OPEN_KEY,
            key_handle,
            desired_access,
            object_attributes,
            0,
        ) as u32
    }
}

/// `RtlpNtQueryValueKey(HANDLE KeyHandle, PULONG Type, PVOID Data, PULONG DataLength, ULONG Unused)`
/// — query the key's DEFAULT (nameless) value via `NtQueryValueKey(KeyValuePartialInformation)`,
/// returning Type + copying Data (registry.c:934). Allocates a partial-info buffer on the process
/// heap, exactly as real ntdll.
///
/// # Safety
/// `type_out`/`data`/`data_length` writable or NULL per the ABI.
#[cfg(target_arch = "x86_64")]
#[export_name = "RtlpNtQueryValueKey"]
pub unsafe extern "system" fn rtlp_nt_query_value_key(
    key_handle: u64,
    type_out: u64,
    data: u64,
    data_length: u64,
    _unused: u64,
) -> u32 {
    // BufferLength = (*DataLength if given) + FIELD_OFFSET(KEY_VALUE_PARTIAL_INFORMATION, Data).
    let mut buffer_length: u64 = 0;
    if data_length != 0 {
        // SAFETY: writable ULONG per the ABI.
        buffer_length = unsafe { core::ptr::read_unaligned(data_length as *const u32) } as u64;
    }
    buffer_length += KVPI_DATA_OFFSET;
    // SAFETY: heap allocation for the partial-info buffer (freed below).
    let value_info = unsafe { crate::process_heap_alloc(buffer_length as usize) };
    if value_info.is_null() {
        return STATUS_NO_MEMORY_U as u32;
    }
    let vi = value_info as u64;
    let mut result_length: u32 = 0;
    // SAFETY: NtQueryValueKey(KeyHandle, &ValueName(empty), KeyValuePartialInformation, ValueInfo,
    // BufferLength, &ResultLength) — SSN 185, 6 args.
    let status = unsafe {
        let mut name_slot = [0u64; 2];
        let name = empty_unicode_string(&mut name_slot);
        syscall6(
            SSN_NT_QUERY_VALUE_KEY,
            key_handle,
            name,
            KEY_VALUE_PARTIAL_INFORMATION,
            vi,
            buffer_length,
            &mut result_length as *mut u32 as u64,
        )
    };
    let ok = (status as i32) >= 0; // NT_SUCCESS
    if ok || status == STATUS_BUFFER_OVERFLOW_U {
        // SAFETY: reading the partial-info Type@+4 / DataLength@+8; writing the caller's out-params.
        unsafe {
            let vtype = core::ptr::read_unaligned((vi + 4) as *const u32);
            let vlen = core::ptr::read_unaligned((vi + 8) as *const u32);
            if data_length != 0 {
                core::ptr::write_unaligned(data_length as *mut u32, vlen);
            }
            if type_out != 0 {
                core::ptr::write_unaligned(type_out as *mut u32, vtype);
            }
            if ok && data != 0 {
                core::ptr::copy_nonoverlapping(
                    (vi + KVPI_DATA_OFFSET) as *const u8,
                    data as *mut u8,
                    vlen as usize,
                );
            }
        }
    }
    // SAFETY: free the buffer allocated above.
    unsafe { crate::process_heap_free(value_info) };
    status as u32
}

/// `RtlpNtSetValueKey(HANDLE KeyHandle, ULONG Type, PVOID Data, ULONG DataLength)` — set the key's
/// DEFAULT (nameless) value via `NtSetValueKey` (registry.c:989).
///
/// # Safety
/// `data` a valid buffer of `data_length` bytes or NULL.
#[cfg(target_arch = "x86_64")]
#[export_name = "RtlpNtSetValueKey"]
pub unsafe extern "system" fn rtlp_nt_set_value_key(
    key_handle: u64,
    type_val: u64,
    data: u64,
    data_length: u64,
) -> u32 {
    // SAFETY: NtSetValueKey(KeyHandle, &ValueName(empty), TitleIndex=0, Type, Data, DataLength) —
    // SSN 256, 6 args.
    unsafe {
        let mut name_slot = [0u64; 2];
        let name = empty_unicode_string(&mut name_slot);
        syscall6(
            SSN_NT_SET_VALUE_KEY,
            key_handle,
            name,
            0,
            type_val,
            data,
            data_length,
        ) as u32
    }
}

/// `RtlpNtCreateKey(PHANDLE KeyHandle, ACCESS_MASK DesiredAccess, POBJECT_ATTRIBUTES, ULONG
/// TitleIndex, PUNICODE_STRING Class, PULONG Disposition)` — mask off `OBJ_PERMANENT|OBJ_EXCLUSIVE`,
/// then `NtCreateKey` with a zero TitleIndex / NULL Class, exactly as
/// `references/reactos/sdk/lib/rtl/registry.c:818`. (ReactOS ignores the caller's `TitleIndex` and
/// `Class` arguments and passes `0`/`NULL` — that is deliberate, not an omission here.)
///
/// # Safety
/// `key_handle`/`disposition` writable; `object_attributes` a valid `OBJECT_ATTRIBUTES` or NULL.
#[cfg(target_arch = "x86_64")]
#[export_name = "RtlpNtCreateKey"]
pub unsafe extern "system" fn rtlp_nt_create_key(
    key_handle: u64,
    desired_access: u64,
    object_attributes: u64,
    _title_index: u64,
    _class: u64,
    disposition: u64,
) -> u32 {
    // x64 OBJECT_ATTRIBUTES.Attributes is a ULONG at **+0x18** (`Length`+pad, `RootDirectory`
    // @0x08, `ObjectName` @0x10, `Attributes` @0x18). Clear OBJ_PERMANENT|OBJ_EXCLUSIVE. The
    // 32-bit offset (+0x10) used here before wrote the masked flags over the LOW DWORD OF THE
    // `ObjectName` POINTER, so the callee read a garbage `UNICODE_STRING` -- that is exactly how
    // lsasrv's `LsapOpenServiceKey(\Registry\Machine\SECURITY)` came back
    // STATUS_OBJECT_NAME_NOT_FOUND and the whole LSA policy database failed to initialise. The
    // offsets + the mask are host-tested in `nt_ntdll::rtl::registry`.
    if object_attributes != 0 {
        // SAFETY: OA valid per the contract; Attributes is a ULONG at +0x18 (x64).
        unsafe {
            let attr_ptr =
                (object_attributes + nt_ntdll::rtl::registry::OA_OFFSET_ATTRIBUTES) as *mut u32;
            let a = core::ptr::read_unaligned(attr_ptr);
            core::ptr::write_unaligned(
                attr_ptr,
                nt_ntdll::rtl::registry::sanitize_key_object_attributes(a),
            );
        }
    }
    // SAFETY: NtCreateKey(KeyHandle, DesiredAccess, ObjectAttributes, TitleIndex=0, Class=NULL,
    // CreateOptions=0, Disposition) — SSN 43, 7 args.
    unsafe {
        syscall8(
            SSN_NT_CREATE_KEY,
            key_handle,
            desired_access,
            object_attributes,
            0,
            0,
            0,
            disposition,
            0,
        ) as u32
    }
}

/// `RtlpNtMakeTemporaryKey(HANDLE KeyHandle)` — "this just deletes the key"
/// (`references/reactos/sdk/lib/rtl/registry.c:904`).
///
/// # Safety
/// `key_handle` is an open registry key handle.
#[cfg(target_arch = "x86_64")]
#[export_name = "RtlpNtMakeTemporaryKey"]
pub unsafe extern "system" fn rtlp_nt_make_temporary_key(key_handle: u64) -> u32 {
    // SAFETY: NtDeleteKey(KeyHandle) — SSN 66, 1 arg.
    unsafe { syscall4(SSN_NT_DELETE_KEY, key_handle, 0, 0, 0) as u32 }
}

/// `KEY_BASIC_INFORMATION` (x64): LastWriteTime(8), TitleIndex(4), NameLength(4), Name[...] — so
/// `Name` starts at +0x10 and the header is 0x10 bytes.
const KEY_BASIC_INFORMATION_HEADER: u64 = 0x10;
/// `KeyBasicInformation` class.
const KEY_BASIC_INFORMATION: u64 = 0;

/// `RtlpNtEnumerateSubKey(HANDLE KeyHandle, PUNICODE_STRING SubKeyName, ULONG Index, ULONG Unused)`
/// — `NtEnumerateKey(KeyBasicInformation)` into a process-heap scratch buffer, then copy the name
/// into the caller's `UNICODE_STRING` (`references/reactos/sdk/lib/rtl/registry.c:847`). A name
/// longer than `MaximumLength` yields `STATUS_BUFFER_OVERFLOW`; a zero `MaximumLength` skips the
/// allocation entirely and just returns the enumerate status (ReactOS passes NULL/0 through).
///
/// # Safety
/// `sub_key_name` is a writable `UNICODE_STRING` whose `Buffer` holds `MaximumLength` bytes.
#[cfg(target_arch = "x86_64")]
#[export_name = "RtlpNtEnumerateSubKey"]
pub unsafe extern "system" fn rtlp_nt_enumerate_sub_key(
    key_handle: u64,
    sub_key_name: u64,
    index: u64,
    _unused: u64,
) -> u32 {
    if sub_key_name == 0 {
        return STATUS_INVALID_PARAMETER_U32;
    }
    // SAFETY: UNICODE_STRING { Length@0, MaximumLength@2, Buffer@8 } per the ABI.
    let (maximum_length, buffer) = unsafe {
        (
            core::ptr::read_unaligned((sub_key_name + 2) as *const u16),
            core::ptr::read_unaligned((sub_key_name + 8) as *const u64),
        )
    };

    let mut scratch: *mut u8 = core::ptr::null_mut();
    let mut buffer_length: u64 = 0;
    if maximum_length != 0 {
        buffer_length = u64::from(maximum_length) + KEY_BASIC_INFORMATION_HEADER;
        // SAFETY: process-heap scratch for the KEY_BASIC_INFORMATION record (freed below).
        scratch = unsafe { crate::process_heap_alloc(buffer_length as usize) };
        if scratch.is_null() {
            return STATUS_NO_MEMORY_U as u32;
        }
    }

    let mut returned_length: u32 = 0;
    // SAFETY: NtEnumerateKey(KeyHandle, Index, KeyInformationClass, KeyInformation, Length,
    // ResultLength) — SSN 75, 6 args.
    let status = unsafe {
        syscall6(
            SSN_NT_ENUMERATE_KEY,
            key_handle,
            index,
            KEY_BASIC_INFORMATION,
            scratch as u64,
            buffer_length,
            &mut returned_length as *mut u32 as u64,
        ) as u32
    };

    let mut result = status;
    if (status as i32) >= 0 && !scratch.is_null() {
        // SAFETY: the executive filled the record; NameLength@+0x0C, Name@+0x10.
        unsafe {
            let name_length = core::ptr::read_unaligned(scratch.add(0x0C) as *const u32);
            if name_length <= u32::from(maximum_length) {
                core::ptr::write_unaligned(sub_key_name as *mut u16, name_length as u16);
                if buffer != 0 && name_length != 0 {
                    core::ptr::copy(
                        scratch.add(KEY_BASIC_INFORMATION_HEADER as usize),
                        buffer as *mut u8,
                        name_length as usize,
                    );
                }
            } else {
                result = STATUS_BUFFER_OVERFLOW_U as u32;
            }
        }
    }
    if !scratch.is_null() {
        // SAFETY: scratch came from process_heap_alloc above.
        unsafe { crate::process_heap_free(scratch) };
    }
    result
}

// ---------------------------------------------------------------------------------------------
// RXACT — the registry-transaction family (references/reactos/sdk/lib/rtl/rxact.c). The LOG FORMAT
// (RXACT_DATA/RXACT_ACTION layout, offset relocation, sizing + growth) is the host-tested pure core
// `nt_ntdll::rtl::rxact`; everything below is the target tail: process-heap allocation and the
// Nt*Key syscalls, issued through OUR transport and serviced by the executive's Config Manager.
//
// The context is `RXACT_CONTEXT { HANDLE RootDirectory; HANDLE KeyHandle; BOOLEAN CanUseHandles;
// PRXACT_DATA Data; }` — x64 offsets 0x00 / 0x08 / 0x10 / 0x18 (Data is pointer-aligned).
// ---------------------------------------------------------------------------------------------

const RXACT_CTX_ROOT_DIRECTORY: u64 = 0x00;
const RXACT_CTX_KEY_HANDLE: u64 = 0x08;
const RXACT_CTX_CAN_USE_HANDLES: u64 = 0x10;
const RXACT_CTX_DATA: u64 = 0x18;
const RXACT_CONTEXT_SIZE: usize = 0x20;

const STATUS_RXACT_INVALID_STATE: u32 = 0xC000_011C;
const STATUS_RXACT_STATE_CREATED: u32 = 0x4000_0004;
const STATUS_RXACT_COMMIT_NECESSARY: u32 = 0x8000_0018;
const STATUS_OBJECT_NAME_NOT_FOUND_U32: u32 = 0xC000_0034;
const REG_CREATED_NEW_KEY: u32 = 1;
const KEY_VALUE_BASIC_INFORMATION: u64 = 0;
/// `DELETE` / `KEY_WRITE` / `KEY_READ|KEY_WRITE|DELETE` access masks used by rxact.c.
const ACCESS_DELETE: u64 = 0x0001_0000;
const KEY_WRITE_ACCESS: u64 = 0x0002_0006;
const KEY_READ_ACCESS: u64 = 0x0002_0019;
const OBJ_OPENIF: u32 = 0x80;

/// Read `Context->Data` (the live log buffer) as a byte slice of `BufferSize` bytes, or `None` when
/// no transaction is active.
///
/// # Safety
/// `context` is a valid `RXACT_CONTEXT`.
#[cfg(target_arch = "x86_64")]
unsafe fn rxact_log(context: u64) -> Option<(*mut u8, u32)> {
    // SAFETY: Data@+0x18 per the layout above.
    let data = unsafe { core::ptr::read_unaligned((context + RXACT_CTX_DATA) as *const u64) };
    if data == 0 {
        return None;
    }
    let slice = unsafe { core::slice::from_raw_parts(data as *const u8, 12) };
    let size = nt_ntdll::rtl::rxact::buffer_size(slice)?;
    Some((data as *mut u8, size))
}

/// Build an inline `UNICODE_STRING` over a caller-owned UTF-16 literal. `slot` must outlive the
/// syscall it is passed to.
#[cfg(target_arch = "x86_64")]
unsafe fn inline_unicode_string(slot: &mut [u64; 2], units: &[u16]) -> u64 {
    let bytes = (units.len() * 2) as u64;
    slot[0] = bytes | (bytes << 16);
    slot[1] = units.as_ptr() as u64;
    slot.as_ptr() as u64
}

/// Build an inline `OBJECT_ATTRIBUTES { ULONG Length; HANDLE RootDirectory; PUNICODE_STRING
/// ObjectName; ULONG Attributes; PVOID SecurityDescriptor; PVOID SecurityQualityOfService; }` (x64:
/// 0x30 bytes, ObjectName@0x10, Attributes@0x18).
#[cfg(target_arch = "x86_64")]
unsafe fn inline_object_attributes(
    slot: &mut [u64; 6],
    root_directory: u64,
    object_name: u64,
    attributes: u32,
) -> u64 {
    slot[0] = 0x30; // Length | padding
    slot[1] = root_directory;
    slot[2] = object_name;
    slot[3] = u64::from(attributes);
    slot[4] = 0;
    slot[5] = 0;
    slot.as_ptr() as u64
}

/// `RXactpOpenTargetKey` (rxact.c:74): open-for-DELETE on a delete action, open-or-create for write
/// on a set action.
///
/// # Safety
/// `key_name` is a valid `PUNICODE_STRING`; `key_handle_out` is writable.
#[cfg(target_arch = "x86_64")]
unsafe fn rxact_open_target_key(
    root_directory: u64,
    action_type: u32,
    key_name: u64,
    key_handle_out: *mut u64,
) -> u32 {
    let mut oa_slot = [0u64; 6];
    if action_type == nt_ntdll::rtl::rxact::RXACT_DELETE_KEY {
        // SAFETY: stack-owned OA; NtOpenKey(KeyHandle, DELETE, OA) — SSN 125, 3 args.
        unsafe {
            let oa = inline_object_attributes(
                &mut oa_slot,
                root_directory,
                key_name,
                OBJ_CASE_INSENSITIVE,
            );
            syscall4(SSN_NT_OPEN_KEY, key_handle_out as u64, ACCESS_DELETE, oa, 0) as u32
        }
    } else if action_type == nt_ntdll::rtl::rxact::RXACT_SET_VALUE_KEY {
        let mut disposition: u32 = 0;
        // SAFETY: stack-owned OA; NtCreateKey(..., KEY_WRITE, ...) — SSN 43, 7 args.
        unsafe {
            let oa = inline_object_attributes(
                &mut oa_slot,
                root_directory,
                key_name,
                OBJ_CASE_INSENSITIVE | OBJ_OPENIF,
            );
            syscall8(
                SSN_NT_CREATE_KEY,
                key_handle_out as u64,
                KEY_WRITE_ACCESS,
                oa,
                0,
                0,
                0,
                &mut disposition as *mut u32 as u64,
                0,
            ) as u32
        }
    } else {
        STATUS_INVALID_PARAMETER_U32
    }
}

/// `RXactpCommit` (rxact.c:124): replay every recorded action against the registry. Offsets stored
/// in the log are relocated against the log base here (rxact.c:141-144).
///
/// # Safety
/// `context` is a valid `RXACT_CONTEXT` with an active log.
#[cfg(target_arch = "x86_64")]
unsafe fn rxact_commit(context: u64) -> u32 {
    let Some((data, size)) = (unsafe { rxact_log(context) }) else {
        return STATUS_RXACT_INVALID_STATE;
    };
    // SAFETY: the log occupies `size` bytes from `data` (its own BufferSize).
    let log = unsafe { core::slice::from_raw_parts(data as *const u8, size as usize) };
    let Some(count) = nt_ntdll::rtl::rxact::action_count(log) else {
        return STATUS_RXACT_INVALID_STATE;
    };
    // SAFETY: RootDirectory@0 / CanUseHandles@0x10 per the layout.
    let (root_directory, can_use_handles) = unsafe {
        (
            core::ptr::read_unaligned((context + RXACT_CTX_ROOT_DIRECTORY) as *const u64),
            core::ptr::read_unaligned((context + RXACT_CTX_CAN_USE_HANDLES) as *const u8) != 0,
        )
    };

    for index in 0..count {
        let Ok(action) = nt_ntdll::rtl::rxact::action_at(log, index) else {
            return STATUS_INVALID_PARAMETER_U32;
        };
        // Relocate the stored offsets against the log base.
        let key_name_ptr = data as u64 + u64::from(action.key_name_offset);
        let value_name_ptr = data as u64 + u64::from(action.value_name_offset);
        let value_data_ptr = data as u64 + u64::from(action.value_data_offset);

        let mut key_name_slot = [0u64; 2];
        key_name_slot[0] =
            u64::from(action.key_name_length) | (u64::from(action.key_name_maximum_length) << 16);
        key_name_slot[1] = key_name_ptr;
        let key_name = key_name_slot.as_ptr() as u64;

        let mut value_name_slot = [0u64; 2];
        value_name_slot[0] = u64::from(action.value_name_length)
            | (u64::from(action.value_name_maximum_length) << 16);
        value_name_slot[1] = if action.value_name_length == 0 {
            0
        } else {
            value_name_ptr
        };
        let value_name = value_name_slot.as_ptr() as u64;

        let by_handle =
            action.key_handle != nt_ntdll::rtl::rxact::RXACT_INVALID_HANDLE && can_use_handles;

        if action.action_type == nt_ntdll::rtl::rxact::RXACT_DELETE_KEY {
            if by_handle {
                // SAFETY: NtDeleteKey(KeyHandle) — SSN 66, 1 arg.
                let status =
                    unsafe { syscall4(SSN_NT_DELETE_KEY, action.key_handle, 0, 0, 0) as u32 };
                if (status as i32) < 0 {
                    return status;
                }
            } else {
                let mut handle: u64 = 0;
                // SAFETY: opens the key named by the record.
                let status = unsafe {
                    rxact_open_target_key(root_directory, action.action_type, key_name, &mut handle)
                };
                if (status as i32) >= 0 {
                    // SAFETY: NtDeleteKey then NtClose on the handle we just opened.
                    let delete = unsafe { syscall4(SSN_NT_DELETE_KEY, handle, 0, 0, 0) as u32 };
                    let _ = unsafe { syscall4(SSN_NT_CLOSE, handle, 0, 0, 0) };
                    if (delete as i32) < 0 {
                        return delete;
                    }
                } else if status != STATUS_OBJECT_NAME_NOT_FOUND_U32 {
                    // "Failed to open the key, it's ok, if it was not found" (rxact.c:176).
                    return status;
                }
            }
        } else if by_handle {
            // SAFETY: NtSetValueKey(KeyHandle, ValueName, 0, Type, Data, DataSize) — SSN 256.
            let status = unsafe {
                syscall6(
                    SSN_NT_SET_VALUE_KEY,
                    action.key_handle,
                    value_name,
                    0,
                    u64::from(action.value_type),
                    value_data_ptr,
                    u64::from(action.value_data_size),
                ) as u32
            };
            if (status as i32) < 0 {
                return status;
            }
        } else {
            let mut handle: u64 = 0;
            // SAFETY: open-or-create the key named by the record.
            let status = unsafe {
                rxact_open_target_key(root_directory, action.action_type, key_name, &mut handle)
            };
            if (status as i32) < 0 {
                return status;
            }
            // SAFETY: NtSetValueKey on the freshly opened handle, then NtClose.
            let set = unsafe {
                syscall6(
                    SSN_NT_SET_VALUE_KEY,
                    handle,
                    value_name,
                    0,
                    u64::from(action.value_type),
                    value_data_ptr,
                    u64::from(action.value_data_size),
                ) as u32
            };
            let _ = unsafe { syscall4(SSN_NT_CLOSE, handle, 0, 0, 0) };
            if (set as i32) < 0 {
                return set;
            }
        }
    }
    STATUS_SUCCESS_U32
}

/// `RtlStartRXact(PRXACT_CONTEXT Context)` (rxact.c:243) — allocate + initialise the transaction
/// log. Fails with `STATUS_RXACT_INVALID_STATE` if one is already active.
///
/// # Safety
/// `context` is a valid `RXACT_CONTEXT`.
#[cfg(target_arch = "x86_64")]
#[export_name = "RtlStartRXact"]
pub unsafe extern "system" fn rtl_start_rxact(context: u64) -> u32 {
    if context == 0 {
        return STATUS_INVALID_PARAMETER_U32;
    }
    // SAFETY: Data@+0x18 per the layout.
    if unsafe { core::ptr::read_unaligned((context + RXACT_CTX_DATA) as *const u64) } != 0 {
        return STATUS_RXACT_INVALID_STATE;
    }
    let size = nt_ntdll::rtl::rxact::RXACT_DEFAULT_BUFFER_SIZE as usize;
    // SAFETY: process-heap allocation owned by the context until Abort/Apply.
    let buffer = unsafe { crate::process_heap_alloc(size) };
    if buffer.is_null() {
        return STATUS_NO_MEMORY_U as u32;
    }
    // SAFETY: `buffer` covers `size` bytes; the core writes only the 12-byte header.
    let slice = unsafe { core::slice::from_raw_parts_mut(buffer, size) };
    if nt_ntdll::rtl::rxact::init_data(slice, nt_ntdll::rtl::rxact::RXACT_DEFAULT_BUFFER_SIZE)
        .is_err()
    {
        // SAFETY: buffer came from process_heap_alloc above.
        unsafe { crate::process_heap_free(buffer) };
        return STATUS_NO_MEMORY_U as u32;
    }
    // SAFETY: publishes the log into the context.
    unsafe { core::ptr::write_unaligned((context + RXACT_CTX_DATA) as *mut u64, buffer as u64) };
    STATUS_SUCCESS_U32
}

/// `RtlAbortRXact(PRXACT_CONTEXT Context)` (rxact.c:275) — free the log and reset the context
/// (`RXactInitializeContext`: `CanUseHandles = TRUE`, `Data = NULL`, handles preserved).
///
/// # Safety
/// `context` is a valid `RXACT_CONTEXT`.
#[cfg(target_arch = "x86_64")]
#[export_name = "RtlAbortRXact"]
pub unsafe extern "system" fn rtl_abort_rxact(context: u64) -> u32 {
    if context == 0 {
        return STATUS_INVALID_PARAMETER_U32;
    }
    // SAFETY: Data@+0x18 per the layout.
    let data = unsafe { core::ptr::read_unaligned((context + RXACT_CTX_DATA) as *const u64) };
    if data == 0 {
        return STATUS_RXACT_INVALID_STATE;
    }
    // SAFETY: the log came from process_heap_alloc; the context is reset to the initialised state.
    unsafe {
        crate::process_heap_free(data as *mut u8);
        core::ptr::write_unaligned((context + RXACT_CTX_DATA) as *mut u64, 0);
        core::ptr::write_unaligned((context + RXACT_CTX_CAN_USE_HANDLES) as *mut u8, 1);
    }
    STATUS_SUCCESS_U32
}

/// `RtlAddAttributeActionToRXact(PRXACT_CONTEXT, ULONG ActionType, PUNICODE_STRING KeyName, HANDLE
/// KeyHandle, PUNICODE_STRING ValueName, ULONG ValueType, PVOID ValueData, ULONG ValueDataSize)`
/// (rxact.c:487) — append one action record, growing the log by doubling when needed.
///
/// # Safety
/// `context` valid with an active log; the two `UNICODE_STRING`s and `value_data` valid.
#[cfg(target_arch = "x86_64")]
#[export_name = "RtlAddAttributeActionToRXact"]
pub unsafe extern "system" fn rtl_add_attribute_action_to_rxact(
    context: u64,
    action_type: u64,
    key_name: u64,
    key_handle: u64,
    value_name: u64,
    value_type: u64,
    value_data: u64,
    value_data_size: u64,
) -> u32 {
    let action_type = action_type as u32;
    if action_type != nt_ntdll::rtl::rxact::RXACT_DELETE_KEY
        && action_type != nt_ntdll::rtl::rxact::RXACT_SET_VALUE_KEY
    {
        return STATUS_INVALID_PARAMETER_U32;
    }
    if context == 0 || key_name == 0 || value_name == 0 {
        return STATUS_INVALID_PARAMETER_U32;
    }
    let Some((mut data, mut size)) = (unsafe { rxact_log(context) }) else {
        return STATUS_RXACT_INVALID_STATE;
    };

    // SAFETY: UNICODE_STRING { Length@0, MaximumLength@2, Buffer@8 }.
    let (key_len, key_max, key_buf, value_len, value_max, value_buf) = unsafe {
        (
            core::ptr::read_unaligned(key_name as *const u16),
            core::ptr::read_unaligned((key_name + 2) as *const u16),
            core::ptr::read_unaligned((key_name + 8) as *const u64),
            core::ptr::read_unaligned(value_name as *const u16),
            core::ptr::read_unaligned((value_name + 2) as *const u16),
            core::ptr::read_unaligned((value_name + 8) as *const u64),
        )
    };
    let value_data_size = value_data_size as u32;

    // Grow the log first (rxact.c:508-546) so the pure writer only ever sees a big-enough buffer.
    let Some(action_size) =
        nt_ntdll::rtl::rxact::action_record_size(key_len, value_len, value_data_size)
    else {
        return STATUS_NO_MEMORY_U as u32;
    };
    // SAFETY: the header is the first 12 bytes of the live log.
    let current = {
        let header = unsafe { core::slice::from_raw_parts(data as *const u8, 12) };
        match nt_ntdll::rtl::rxact::current_size(header) {
            Some(current) => current,
            None => return STATUS_RXACT_INVALID_STATE,
        }
    };
    let required = match nt_ntdll::rtl::rxact::required_size(current, action_size) {
        Ok(required) => required,
        Err(_) => return STATUS_NO_MEMORY_U as u32,
    };
    if required > size {
        let Some(grown) = nt_ntdll::rtl::rxact::grown_buffer_size(size, required) else {
            return STATUS_NO_MEMORY_U as u32;
        };
        // SAFETY: fresh block; the old log's live bytes are copied over, then it is freed.
        let fresh = unsafe { crate::process_heap_alloc(grown as usize) };
        if fresh.is_null() {
            return STATUS_NO_MEMORY_U as u32;
        }
        unsafe {
            core::ptr::copy_nonoverlapping(data as *const u8, fresh, current as usize);
            crate::process_heap_free(data);
            core::ptr::write_unaligned((context + RXACT_CTX_DATA) as *mut u64, fresh as u64);
        }
        data = fresh;
        size = grown;
        // SAFETY: `fresh` covers `grown` bytes.
        let header = unsafe { core::slice::from_raw_parts_mut(data, 12) };
        let _ = nt_ntdll::rtl::rxact::set_buffer_size(header, grown);
    }

    // SAFETY: names/data are caller-owned buffers of the recorded lengths.
    let (key_units, value_units, data_bytes) = unsafe {
        (
            if key_buf == 0 || key_len == 0 {
                &[][..]
            } else {
                core::slice::from_raw_parts(key_buf as *const u16, usize::from(key_len) / 2)
            },
            if value_buf == 0 || value_len == 0 {
                &[][..]
            } else {
                core::slice::from_raw_parts(value_buf as *const u16, usize::from(value_len) / 2)
            },
            if value_data == 0 || value_data_size == 0 {
                &[][..]
            } else {
                core::slice::from_raw_parts(value_data as *const u8, value_data_size as usize)
            },
        )
    };
    // SAFETY: the log owns `size` bytes.
    let log = unsafe { core::slice::from_raw_parts_mut(data, size as usize) };
    match nt_ntdll::rtl::rxact::append_action(
        log,
        action_type,
        key_units,
        key_max,
        key_handle,
        value_units,
        value_max,
        value_type as u32,
        data_bytes,
    ) {
        Ok(()) => STATUS_SUCCESS_U32,
        Err(nt_ntdll::rtl::rxact::RxactError::InvalidParameter) => STATUS_INVALID_PARAMETER_U32,
        Err(nt_ntdll::rtl::rxact::RxactError::NoMemory) => STATUS_NO_MEMORY_U as u32,
        Err(nt_ntdll::rtl::rxact::RxactError::InvalidState) => STATUS_RXACT_INVALID_STATE,
    }
}

/// `RtlAddActionToRXact(PRXACT_CONTEXT, ULONG ActionType, PUNICODE_STRING KeyName, ULONG ValueType,
/// PVOID ValueData, ULONG ValueDataSize)` (rxact.c:592) — the default-value form: an empty value
/// name and `INVALID_HANDLE_VALUE` for the key handle (so the commit opens the key by name).
///
/// # Safety
/// `context` valid with an active log; `key_name`/`value_data` valid.
#[cfg(target_arch = "x86_64")]
#[export_name = "RtlAddActionToRXact"]
pub unsafe extern "system" fn rtl_add_action_to_rxact(
    context: u64,
    action_type: u64,
    key_name: u64,
    value_type: u64,
    value_data: u64,
    value_data_size: u64,
) -> u32 {
    let mut value_name_slot = [0u64; 2];
    // SAFETY: stack-owned empty UNICODE_STRING, alive across the call below.
    let value_name = unsafe { empty_unicode_string(&mut value_name_slot) };
    // SAFETY: forwards to the attribute form with INVALID_HANDLE_VALUE, exactly as rxact.c:600.
    unsafe {
        rtl_add_attribute_action_to_rxact(
            context,
            action_type,
            key_name,
            nt_ntdll::rtl::rxact::RXACT_INVALID_HANDLE,
            value_name,
            value_type,
            value_data,
            value_data_size,
        )
    }
}

/// `RtlApplyRXactNoFlush(PRXACT_CONTEXT Context)` (rxact.c:625) — commit the recorded actions
/// WITHOUT first persisting the log, then reset the transaction.
///
/// # Safety
/// `context` valid with an active log.
#[cfg(target_arch = "x86_64")]
#[export_name = "RtlApplyRXactNoFlush"]
pub unsafe extern "system" fn rtl_apply_rxact_no_flush(context: u64) -> u32 {
    if context == 0 {
        return STATUS_INVALID_PARAMETER_U32;
    }
    // SAFETY: replays the log against the registry.
    let status = unsafe { rxact_commit(context) };
    if (status as i32) < 0 {
        return status;
    }
    // SAFETY: frees + resets the transaction.
    unsafe { rtl_abort_rxact(context) }
}

/// `RtlApplyRXact(PRXACT_CONTEXT Context)` (rxact.c:646) — the crash-consistent commit: persist the
/// log to `RXACT\Log` (`REG_BINARY`) and `NtFlushKey` it, replay it, then delete the log value and
/// reset. Any failure after the log was written deletes it again before returning.
///
/// # Safety
/// `context` valid with an active log.
#[cfg(target_arch = "x86_64")]
#[export_name = "RtlApplyRXact"]
pub unsafe extern "system" fn rtl_apply_rxact(context: u64) -> u32 {
    if context == 0 {
        return STATUS_INVALID_PARAMETER_U32;
    }
    let Some((data, _size)) = (unsafe { rxact_log(context) }) else {
        return STATUS_RXACT_INVALID_STATE;
    };
    // SAFETY: the 12-byte header carries CurrentSize — the number of bytes to persist.
    let current = {
        let header = unsafe { core::slice::from_raw_parts(data as *const u8, 12) };
        match nt_ntdll::rtl::rxact::current_size(header) {
            Some(current) => current,
            None => return STATUS_RXACT_INVALID_STATE,
        }
    };
    // SAFETY: KeyHandle@+0x08 per the layout.
    let key_handle =
        unsafe { core::ptr::read_unaligned((context + RXACT_CTX_KEY_HANDLE) as *const u64) };

    // Stack-owned (not a `const`, whose `&` would be a promoted temporary) so the UNICODE_STRING we
    // hand the syscalls points at storage that outlives every call below.
    let log = [b'L' as u16, b'o' as u16, b'g' as u16];
    let mut name_slot = [0u64; 2];
    // SAFETY: stack-owned UNICODE_STRING over `log`, alive for the rest of this function.
    let value_name = unsafe { inline_unicode_string(&mut name_slot, &log) };

    // SAFETY: NtSetValueKey(KeyHandle, "Log", 0, REG_BINARY, Data, CurrentSize) — SSN 256.
    let status = unsafe {
        syscall6(
            SSN_NT_SET_VALUE_KEY,
            key_handle,
            value_name,
            0,
            u64::from(REG_BINARY),
            data as u64,
            u64::from(current),
        ) as u32
    };
    if (status as i32) < 0 {
        return status;
    }
    // SAFETY: NtFlushKey(KeyHandle) — SSN 83, 1 arg.
    let status = unsafe { syscall4(SSN_NT_FLUSH_KEY, key_handle, 0, 0, 0) as u32 };
    if (status as i32) < 0 {
        // SAFETY: NtDeleteValueKey(KeyHandle, "Log") — SSN 68, 2 args.
        let _ = unsafe { syscall4(SSN_NT_DELETE_VALUE_KEY, key_handle, value_name, 0, 0) };
        return status;
    }
    // SAFETY: replays the log.
    let status = unsafe { rxact_commit(context) };
    if (status as i32) < 0 {
        // SAFETY: NtDeleteValueKey(KeyHandle, "Log").
        let _ = unsafe { syscall4(SSN_NT_DELETE_VALUE_KEY, key_handle, value_name, 0, 0) };
        return status;
    }
    // SAFETY: NtDeleteValueKey(KeyHandle, "Log") then reset the transaction.
    let _ = unsafe { syscall4(SSN_NT_DELETE_VALUE_KEY, key_handle, value_name, 0, 0) };
    let _ = unsafe { rtl_abort_rxact(context) };
    STATUS_SUCCESS_U32
}

/// `RtlInitializeRXact(HANDLE RootDirectory, BOOLEAN Commit, PRXACT_CONTEXT *OutContext)`
/// (rxact.c:293) — open-or-create the `RXACT` key under `RootDirectory`, allocate the context, and
/// (on an existing key) validate the revision + replay any surviving `Log` value.
///
/// Returns `STATUS_RXACT_STATE_CREATED` when the `RXACT` key was newly created,
/// `STATUS_RXACT_COMMIT_NECESSARY` when a log survives but `Commit` was FALSE, and
/// `STATUS_UNKNOWN_REVISION` when the stored revision is not 1.
///
/// # Safety
/// `out_context` is a writable `PRXACT_CONTEXT` slot.
#[cfg(target_arch = "x86_64")]
#[export_name = "RtlInitializeRXact"]
pub unsafe extern "system" fn rtl_initialize_rxact(
    root_directory: u64,
    commit: u64,
    out_context: u64,
) -> u32 {
    const STATUS_UNKNOWN_REVISION: u32 = 0xC000_0058;
    // Stack-owned (see the note in RtlApplyRXact) so the UNICODE_STRING buffers stay valid.
    let rxact = [
        b'R' as u16,
        b'X' as u16,
        b'A' as u16,
        b'C' as u16,
        b'T' as u16,
    ];
    if out_context == 0 {
        return STATUS_INVALID_PARAMETER_U32;
    }
    let mut key_name_slot = [0u64; 2];
    let mut oa_slot = [0u64; 6];
    let mut key_handle: u64 = 0;
    let mut disposition: u32 = 0;
    // SAFETY: stack-owned OA/name; NtCreateKey(KEY_READ|KEY_WRITE|DELETE, OBJ_OPENIF) — SSN 43.
    let status = unsafe {
        let name = inline_unicode_string(&mut key_name_slot, &rxact);
        let oa = inline_object_attributes(
            &mut oa_slot,
            root_directory,
            name,
            OBJ_CASE_INSENSITIVE | OBJ_OPENIF,
        );
        syscall8(
            SSN_NT_CREATE_KEY,
            &mut key_handle as *mut u64 as u64,
            KEY_READ_ACCESS | KEY_WRITE_ACCESS | ACCESS_DELETE,
            oa,
            0,
            0,
            0,
            &mut disposition as *mut u32 as u64,
            0,
        ) as u32
    };
    if (status as i32) < 0 {
        return status;
    }

    // SAFETY: the context is process-heap owned and handed to the caller.
    let context = unsafe { crate::process_heap_alloc(RXACT_CONTEXT_SIZE) };
    // ReactOS publishes *OutContext BEFORE the NULL test (rxact.c:317) — match it.
    // SAFETY: out_context is writable per the contract.
    unsafe { core::ptr::write_unaligned(out_context as *mut u64, context as u64) };
    if context.is_null() {
        // SAFETY: NtDeleteKey + NtClose on the key we just created.
        unsafe {
            let _ = syscall4(SSN_NT_DELETE_KEY, key_handle, 0, 0, 0);
            let _ = syscall4(SSN_NT_CLOSE, key_handle, 0, 0, 0);
        }
        return STATUS_NO_MEMORY_U as u32;
    }
    let context = context as u64;
    // SAFETY: RXactInitializeContext — Data = NULL, CanUseHandles = TRUE (rxact.c:62).
    unsafe {
        core::ptr::write_unaligned(
            (context + RXACT_CTX_ROOT_DIRECTORY) as *mut u64,
            root_directory,
        );
        core::ptr::write_unaligned((context + RXACT_CTX_KEY_HANDLE) as *mut u64, key_handle);
        core::ptr::write_unaligned((context + RXACT_CTX_CAN_USE_HANDLES) as *mut u8, 1);
        core::ptr::write_unaligned((context + RXACT_CTX_DATA) as *mut u64, 0);
    }

    if disposition == REG_CREATED_NEW_KEY {
        // New key: stamp RXACT_INFO { Revision = 1, 0, 0 } into the default value (rxact.c:331).
        let info = [nt_ntdll::rtl::rxact::RXACT_REVISION, 0u32, 0u32];
        let mut name_slot = [0u64; 2];
        // SAFETY: NtSetValueKey(KeyHandle, "", 0, REG_NONE, &info, 12) — SSN 256.
        let status = unsafe {
            let name = empty_unicode_string(&mut name_slot);
            syscall6(
                SSN_NT_SET_VALUE_KEY,
                key_handle,
                name,
                0,
                u64::from(REG_NONE),
                info.as_ptr() as u64,
                12,
            ) as u32
        };
        if (status as i32) < 0 {
            // SAFETY: unwind exactly as rxact.c:363-371.
            unsafe {
                let _ = syscall4(SSN_NT_DELETE_KEY, key_handle, 0, 0, 0);
                let _ = syscall4(SSN_NT_CLOSE, key_handle, 0, 0, 0);
                crate::process_heap_free(context as *mut u8);
            }
            return status;
        }
        return STATUS_RXACT_STATE_CREATED;
    }

    // Existing key: validate the stored revision.
    let mut info = [0u32; 3];
    let mut value_type: u32 = 0;
    let mut value_length: u32 = 12;
    // SAFETY: RtlpNtQueryValueKey on the default value.
    let status = unsafe {
        rtlp_nt_query_value_key(
            key_handle,
            &mut value_type as *mut u32 as u64,
            info.as_mut_ptr() as u64,
            &mut value_length as *mut u32 as u64,
            0,
        )
    };
    if (status as i32) < 0 {
        // SAFETY: unwind (rxact.c:388-392).
        unsafe {
            let _ = syscall4(SSN_NT_CLOSE, key_handle, 0, 0, 0);
            crate::process_heap_free(context as *mut u8);
        }
        return status;
    }
    if value_length != 12 || info[0] != nt_ntdll::rtl::rxact::RXACT_REVISION {
        // SAFETY: unwind (rxact.c:396-403).
        unsafe {
            let _ = syscall4(SSN_NT_CLOSE, key_handle, 0, 0, 0);
            crate::process_heap_free(context as *mut u8);
        }
        return STATUS_UNKNOWN_REVISION;
    }

    // Is there a surviving 'Log' value to replay?
    let log = [b'L' as u16, b'o' as u16, b'g' as u16];
    let mut log_name_slot = [0u64; 2];
    // SAFETY: stack-owned UNICODE_STRING; alive for every syscall below.
    let log_name = unsafe { inline_unicode_string(&mut log_name_slot, &log) };
    let mut basic = [0u8; 0x20];
    let mut length: u32 = 0;
    // SAFETY: NtQueryValueKey(KeyValueBasicInformation) — SSN 185, 6 args.
    let status = unsafe {
        syscall6(
            SSN_NT_QUERY_VALUE_KEY,
            key_handle,
            log_name,
            KEY_VALUE_BASIC_INFORMATION,
            basic.as_mut_ptr() as u64,
            basic.len() as u64,
            &mut length as *mut u32 as u64,
        ) as u32
    };
    if (status as i32) < 0 {
        // No 'Log' — nothing to replay (rxact.c:412).
        return STATUS_SUCCESS_U32;
    }
    if commit == 0 {
        return STATUS_RXACT_COMMIT_NECESSARY;
    }

    // Size the full-information record.
    let mut needed: u32 = 0;
    // SAFETY: probing call with a NULL buffer.
    let status = unsafe {
        syscall6(
            SSN_NT_QUERY_VALUE_KEY,
            key_handle,
            log_name,
            KEY_VALUE_FULL_INFORMATION,
            0,
            0,
            &mut needed as *mut u32 as u64,
        ) as u32
    };
    if status != STATUS_BUFFER_TOO_SMALL_U32 {
        return status;
    }
    // SAFETY: process-heap buffer for the full-information record.
    let record = unsafe { crate::process_heap_alloc(needed as usize) };
    if record.is_null() {
        return STATUS_NO_MEMORY_U as u32;
    }
    // SAFETY: NtQueryValueKey(KeyValueFullInformation) into the sized buffer.
    let status = unsafe {
        syscall6(
            SSN_NT_QUERY_VALUE_KEY,
            key_handle,
            log_name,
            KEY_VALUE_FULL_INFORMATION,
            record as u64,
            u64::from(needed),
            &mut needed as *mut u32 as u64,
        ) as u32
    };
    if (status as i32) < 0 {
        // SAFETY: unwind (rxact.c:452-456).
        unsafe {
            crate::process_heap_free(record);
            crate::process_heap_free(context as *mut u8);
        }
        return status;
    }

    // KEY_VALUE_FULL_INFORMATION.DataOffset @ +0x08 → the persisted RXACT_DATA.
    // SAFETY: the executive filled the record.
    let data_offset = unsafe { core::ptr::read_unaligned(record.add(0x08) as *const u32) };
    // SAFETY: publishes the replayed log + "old log: do NOT trust the recorded handles".
    unsafe {
        core::ptr::write_unaligned(
            (context + RXACT_CTX_DATA) as *mut u64,
            record as u64 + u64::from(data_offset),
        );
        core::ptr::write_unaligned((context + RXACT_CTX_CAN_USE_HANDLES) as *mut u8, 0);
    }
    // SAFETY: replays the surviving log.
    let status = unsafe { rxact_commit(context) };
    if (status as i32) < 0 {
        // SAFETY: unwind (rxact.c:461-467).
        unsafe {
            crate::process_heap_free(record);
            crate::process_heap_free(context as *mut u8);
        }
        return status;
    }
    // SAFETY: NtDeleteValueKey(KeyHandle, "Log").
    let _ = unsafe { syscall4(SSN_NT_DELETE_VALUE_KEY, key_handle, log_name, 0, 0) };
    // Point Data at the ALLOCATED block so RtlAbortRXact frees the right pointer (rxact.c:473).
    // SAFETY: the record is the process-heap block that backs the replayed log.
    unsafe { core::ptr::write_unaligned((context + RXACT_CTX_DATA) as *mut u64, record as u64) };
    // SAFETY: frees the record and resets the context.
    unsafe { rtl_abort_rxact(context) }
}

// ---------------------------------------------------------------------------------------------
// Step 4.C — RtlQueryRegistryValues over the LIVE registry plane.
//
// Real ntdll's RtlQueryRegistryValues (references/reactos/sdk/lib/rtl/registry.c:1013) opens a
// registry key (RelativeTo + Path), walks the caller's RTL_QUERY_REGISTRY_TABLE, and for each entry
// either enumerates a subkey's values or queries a named value — invoking the caller's QueryRoutine
// (or copying into a DIRECT EntryContext) with the real registry data, expanding REG_EXPAND_SZ.
//
// smss's SmpLoadDataFromRegistry (sminit.c:2328) calls it with RTL_REGISTRY_CONTROL ("\Registry\
// Machine\System\CurrentControlSet\Control") + "Session Manager" + SmpRegistryConfigurationTable.
// The load-bearing entry is `KnownDlls` (SUBKEY + QueryRoutine SmpConfigureKnownDlls): our previous
// defaults-only stub never ran the callback (the entry's DefaultType is REG_NONE), so SmpKnownDllPath
// stayed NULL → RtlDosPathNameToNtPathName_U(NULL) failed → the fatal NtRaiseHardError. Reading the
// real hive (which holds KnownDlls\DllDirectory = %SystemRoot%\system32) populates SmpKnownDllPath.
//
// This is the real-ntdll behavior over OUR trap stubs (NtOpenKey/NtEnumerateValueKey/NtQueryValueKey,
// serviced by the executive against ::ROSSYS.HIV). Absent keys/values fall to the caller's defaults,
// exactly as real ntdll — never a fabricated value.
// ---------------------------------------------------------------------------------------------

const SSN_NT_OPEN_KEY: u32 = 125;
const SSN_NT_CREATE_KEY: u32 = 43;
const SSN_NT_DELETE_VALUE_KEY: u32 = 68;
const SSN_NT_ENUMERATE_VALUE_KEY: u32 = 77;
const SSN_NT_QUERY_VALUE_KEY: u32 = 185;

/// KeyValueFullInformation class (the format `build_key_value_info` emits): TitleIndex(4), Type(4),
/// DataOffset(4), DataLength(4), NameLength(4), Name[...], pad-to-8, Data[...].
const KEY_VALUE_FULL_INFORMATION: u64 = 1;

const STATUS_SUCCESS_U: u64 = 0;
const STATUS_NO_MORE_ENTRIES: u64 = 0x8000_001A;

/// RTL_QUERY_REGISTRY_* flags.
const RTL_QUERY_REGISTRY_SUBKEY: u32 = 0x01;
const RTL_QUERY_REGISTRY_TOPKEY: u32 = 0x02;
const RTL_QUERY_REGISTRY_REQUIRED: u32 = 0x04;
const RTL_QUERY_REGISTRY_NOVALUE: u32 = 0x08;
const RTL_QUERY_REGISTRY_NOEXPAND: u32 = 0x10;
const RTL_QUERY_REGISTRY_DIRECT: u32 = 0x20;
const RTL_QUERY_REGISTRY_DELETE: u32 = 0x40;

/// RTL_REGISTRY_* RelativeTo bases (the subset smss uses).
const RTL_REGISTRY_HANDLE: u32 = 0x4000_0000;

const REG_NONE: u32 = 0;
const REG_SZ: u32 = 1;
const REG_EXPAND_SZ: u32 = 2;
const REG_MULTI_SZ: u32 = 7;

const ENTRY_SIZE: usize = 0x38;
const OBJ_CASE_INSENSITIVE: u32 = 0x40;

/// The RTL_QUERY_REGISTRY_TABLE entry, read field-by-field from the caller's array.
#[derive(Clone, Copy)]
struct QueryEntry {
    table_entry: u64,
    query_routine: u64,
    flags: u32,
    name: u64,
    entry_context: u64,
    default_type: u32,
    default_data: u64,
    default_length: u32,
}

/// Read the RTL_QUERY_REGISTRY_TABLE entry at `e`.
///
/// # Safety
/// `e` points at a valid 0x38-byte entry.
#[cfg(target_arch = "x86_64")]
unsafe fn read_query_entry(e: *const u8) -> QueryEntry {
    // SAFETY: e is a valid entry per the caller.
    unsafe {
        QueryEntry {
            table_entry: e as u64,
            query_routine: core::ptr::read_unaligned(e as *const u64),
            flags: core::ptr::read_unaligned(e.add(0x08) as *const u32),
            name: core::ptr::read_unaligned(e.add(0x10) as *const u64),
            entry_context: core::ptr::read_unaligned(e.add(0x18) as *const u64),
            default_type: core::ptr::read_unaligned(e.add(0x20) as *const u32),
            default_data: core::ptr::read_unaligned(e.add(0x28) as *const u64),
            default_length: core::ptr::read_unaligned(e.add(0x30) as *const u32),
        }
    }
}

/// The RTL_QUERY_REGISTRY_ROUTINE ABI: `(ValueName, ValueType, ValueData, ValueLength, Context,
/// EntryContext) -> NTSTATUS`.
type OnTargetQueryRoutine = unsafe extern "system" fn(u64, u32, u64, u32, u64, u64) -> u32;

const REGISTRY_INFO_STACK_SIZE: usize = 2048;

struct RegistryInfoBuffer {
    stack: [u8; REGISTRY_INFO_STACK_SIZE],
    heap: alloc::vec::Vec<u8>,
    used: usize,
}

impl RegistryInfoBuffer {
    fn as_slice(&self) -> &[u8] {
        if self.heap.is_empty() {
            &self.stack[..self.used]
        } else {
            &self.heap[..self.used]
        }
    }
}

#[cfg(target_arch = "x86_64")]
unsafe fn registry_full_information(
    service: u32,
    key: u64,
    selector: u64,
) -> Result<RegistryInfoBuffer, u32> {
    let mut result = RegistryInfoBuffer {
        stack: [0u8; REGISTRY_INFO_STACK_SIZE],
        heap: alloc::vec::Vec::new(),
        used: 0,
    };
    let mut required = 0u32;
    let mut status = unsafe {
        syscall6(
            service,
            key,
            selector,
            KEY_VALUE_FULL_INFORMATION,
            result.stack.as_mut_ptr() as u64,
            result.stack.len() as u64,
            &mut required as *mut u32 as u64,
        ) as u32
    };
    if status == STATUS_BUFFER_OVERFLOW_U as u32 || status == 0xC000_0023 {
        let size = required as usize;
        if size <= result.stack.len() {
            return Err(0xC000_0004); // STATUS_INFO_LENGTH_MISMATCH
        }
        result
            .heap
            .try_reserve_exact(size)
            .map_err(|_| STATUS_NO_MEMORY as u32)?;
        result.heap.resize(size, 0);
        required = 0;
        status = unsafe {
            syscall6(
                service,
                key,
                selector,
                KEY_VALUE_FULL_INFORMATION,
                result.heap.as_mut_ptr() as u64,
                result.heap.len() as u64,
                &mut required as *mut u32 as u64,
            ) as u32
        };
    }
    if (status as i32) < 0 {
        return Err(status);
    }
    let used = required as usize;
    let capacity = if result.heap.is_empty() {
        result.stack.len()
    } else {
        result.heap.len()
    };
    if used < 0x14 || used > capacity {
        return Err(0xC000_0004);
    }
    result.used = used;
    Ok(result)
}

#[cfg(target_arch = "x86_64")]
unsafe fn dispatch_direct_value(entry_context: u64, ty: u32, data: u64, len: u32) -> u32 {
    use nt_ntdll::rtl::registry::{
        direct_copy_plan, DirectCopyPlan, DirectDestination, STATUS_BUFFER_TOO_SMALL,
    };

    if entry_context == 0 || (len != 0 && data == 0) {
        return 0xC000_0005; // STATUS_ACCESS_VIOLATION
    }
    let destination = if matches!(ty, REG_SZ | REG_EXPAND_SZ | REG_MULTI_SZ) {
        DirectDestination::UnicodeString {
            buffer_present: unsafe {
                core::ptr::read_unaligned((entry_context + 8) as *const u64) != 0
            },
            maximum_length: unsafe { core::ptr::read_unaligned((entry_context + 2) as *const u16) },
        }
    } else if len <= 4 {
        DirectDestination::Raw { first_long: 0 }
    } else {
        DirectDestination::Raw {
            first_long: unsafe { core::ptr::read_unaligned(entry_context as *const i32) },
        }
    };
    let plan = match direct_copy_plan(ty, len, destination) {
        Ok(plan) => plan,
        Err(STATUS_BUFFER_TOO_SMALL) => return STATUS_SUCCESS_U as u32,
        Err(status) => return status,
    };
    match plan {
        DirectCopyPlan::UnicodeString {
            copy_length,
            string_length,
            allocate,
        } => {
            let buffer = if allocate {
                let allocation = unsafe { crate::process_heap_alloc(copy_length as usize) };
                if allocation.is_null() {
                    return STATUS_NO_MEMORY as u32;
                }
                unsafe {
                    core::ptr::write_unaligned((entry_context + 2) as *mut u16, copy_length);
                    core::ptr::write_unaligned((entry_context + 8) as *mut u64, allocation as u64);
                }
                allocation
            } else {
                unsafe { core::ptr::read_unaligned((entry_context + 8) as *const u64) as *mut u8 }
            };
            if copy_length != 0 {
                unsafe {
                    core::ptr::copy_nonoverlapping(data as *const u8, buffer, copy_length as usize)
                };
            }
            unsafe { core::ptr::write_unaligned(entry_context as *mut u16, string_length) };
        }
        DirectCopyPlan::Raw { copy_length } => {
            if copy_length != 0 && entry_context != data {
                unsafe {
                    core::ptr::copy_nonoverlapping(
                        data as *const u8,
                        entry_context as *mut u8,
                        copy_length as usize,
                    )
                };
            }
        }
        DirectCopyPlan::Typed {
            copy_length,
            value_type,
        } => unsafe {
            core::ptr::write_unaligned(entry_context as *mut u32, copy_length);
            core::ptr::write_unaligned((entry_context + 4) as *mut u32, value_type);
            if copy_length != 0 {
                core::ptr::copy_nonoverlapping(
                    data as *const u8,
                    (entry_context + 8) as *mut u8,
                    copy_length as usize,
                );
            }
        },
    }
    STATUS_SUCCESS_U as u32
}

/// `wcslen` over a live UTF-16 pointer.
///
/// # Safety
/// `p` NUL-terminated.
#[cfg(target_arch = "x86_64")]
unsafe fn wlen(p: *const u16) -> usize {
    if p.is_null() {
        return 0;
    }
    let mut n = 0;
    // SAFETY: NUL-terminated per the contract.
    while unsafe { *p.add(n) } != 0 {
        n += 1;
    }
    n
}

/// Build an OBJECT_ATTRIBUTES on `oa` (a 0x30-byte stack buffer) for `name` (a UNICODE_STRING built
/// on `us` — a 16-byte stack buffer) relative to `root`. `name_ptr`/`name_len_units` describe the
/// name buffer.
///
/// x64 OBJECT_ATTRIBUTES: Length@0(4), RootDirectory@8(8), ObjectName@0x10(8), Attributes@0x18(4).
/// x64 UNICODE_STRING: Length@0(2), MaximumLength@2(2), Buffer@8(8).
///
/// # Safety
/// `oa` a 0x30-byte writable buffer, `us` a 16-byte writable buffer.
#[cfg(target_arch = "x86_64")]
unsafe fn build_oa(
    oa: *mut u8,
    us: *mut u8,
    root: u64,
    name_ptr: *const u16,
    name_len_units: usize,
) {
    // SAFETY: buffers sized per the contract.
    unsafe {
        core::ptr::write_bytes(oa, 0, 0x30);
        core::ptr::write(oa as *mut u32, 0x30); // Length
        core::ptr::write(oa.add(8) as *mut u64, root); // RootDirectory
        core::ptr::write(oa.add(0x10) as *mut u64, us as u64); // ObjectName
        core::ptr::write(oa.add(0x18) as *mut u32, OBJ_CASE_INSENSITIVE); // Attributes
        let bytes = (name_len_units * 2) as u16;
        core::ptr::write(us as *mut u16, bytes); // Length
        core::ptr::write(us.add(2) as *mut u16, bytes); // MaximumLength
        core::ptr::write(us.add(8) as *mut u64, name_ptr as u64); // Buffer
    }
}

/// `NtQueryAttributesFile` for an NT path: the status alone, as `LdrAddDllDirectory` needs.
///
/// # Safety
/// On-target hosted-process syscall.
pub(crate) unsafe fn query_attributes_status(nt_path: &[u16]) -> u32 {
    let mut oa = [0u8; 0x30];
    let mut us = [0u8; 0x10];
    let mut basic = [0u8; 0x28];
    unsafe {
        build_oa(oa.as_mut_ptr(), us.as_mut_ptr(), 0, nt_path.as_ptr(), nt_path.len());
        syscall4(
            SSN_NT_QUERY_ATTRIBUTES_FILE,
            oa.as_ptr() as u64,
            basic.as_mut_ptr() as u64,
            0,
            0,
        ) as u32
    }
}

/// Open a registry key (NtOpenKey) named `name` (a `'\0'`-terminated Rust byte slice, ASCII → UTF-16)
/// relative to `root`. Returns the opened handle, or 0 on failure.
///
/// # Safety
/// On-target hosted-process syscall.
/// Open a UTF-16 registry path and preserve the native status for compatibility helpers.
#[cfg(target_arch = "x86_64")]
unsafe fn open_key_utf16_status(root: u64, name: &[u16]) -> (u32, u64) {
    unsafe { open_key_utf16_access_status(root, name, 0x2_0019) }
}

/// Open a UTF-16 registry path with the requested native access mask.
#[cfg(target_arch = "x86_64")]
unsafe fn open_key_utf16_access_status(root: u64, name: &[u16], access: u64) -> (u32, u64) {
    let mut oa = [0u8; 0x30];
    let mut us = [0u8; 0x10];
    let mut handle: u64 = 0;
    // SAFETY: valid stack buffers; name is a valid UTF-16 slice.
    unsafe {
        build_oa(
            oa.as_mut_ptr(),
            us.as_mut_ptr(),
            root,
            name.as_ptr(),
            name.len(),
        );
        let st = syscall4(
            SSN_NT_OPEN_KEY,
            &mut handle as *mut u64 as u64,
            access,
            oa.as_ptr() as u64,
            0,
        );
        return (st as u32, handle);
    }
}

const IMAGE_FILE_OPTIONS_PATH_BYTES: &[u8; 91] =
    b"\\Registry\\Machine\\Software\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options";
const STATUS_INVALID_PARAMETER_U32: u32 = 0xC000_000D;
const STATUS_NAME_TOO_LONG_U32: u32 = 0xC000_0106;
const STATUS_OBJECT_PATH_SYNTAX_BAD_U32: u32 = 0xC000_003B;

/// Live implementation of `LdrOpenImageFileOptionsKey`.
///
/// # Safety
/// `sub_key` is a valid `UNICODE_STRING`; `new_key_handle` is writable.
#[cfg(target_arch = "x86_64")]
pub unsafe fn ldr_open_image_file_options_key(
    sub_key: *const u8,
    wow64: u8,
    new_key_handle: *mut u64,
) -> u32 {
    // ReactOS's x64 Wow64 IFEO root is the empty absolute string. A native object-manager open of
    // that path fails; avoid our executive's legacy empty-name HKLM fallback.
    if wow64 != 0 {
        return STATUS_OBJECT_PATH_SYNTAX_BAD_U32;
    }
    if sub_key.is_null() || new_key_handle.is_null() {
        return STATUS_INVALID_PARAMETER_U32;
    }
    let length = unsafe { core::ptr::read_unaligned(sub_key as *const u16) } as usize;
    let maximum = unsafe { core::ptr::read_unaligned(sub_key.add(2) as *const u16) } as usize;
    let buffer = unsafe { core::ptr::read_unaligned(sub_key.add(8) as *const u64) } as *const u16;
    if length & 1 != 0 || length > maximum || (length != 0 && buffer.is_null()) {
        return STATUS_INVALID_PARAMETER_U32;
    }
    let path = if length == 0 {
        &[][..]
    } else {
        unsafe { core::slice::from_raw_parts(buffer, length / 2) }
    };
    let basename = nt_ntdll::loader::ifeo::image_file_options_subkey(path);

    let cache = &IMAGE_EXEC_OPTIONS_KEY;
    let mut root = cache.load(Ordering::Acquire);
    if root == 0 {
        // Materialize the path on the caller's stack. The executive can always read hosted stacks;
        // an untouched ntdll `.rdata` pointer may not have a demand-filled cross-AS alias yet.
        let mut root_path = [0u16; IMAGE_FILE_OPTIONS_PATH_BYTES.len()];
        for (index, byte) in IMAGE_FILE_OPTIONS_PATH_BYTES.iter().enumerate() {
            unsafe { core::ptr::write_volatile(&mut root_path[index], *byte as u16) };
        }
        let (status, opened) = unsafe {
            open_key_utf16_access_status(0, &root_path, 0x8) // KEY_ENUMERATE_SUB_KEYS
        };
        if (status as i32) < 0 {
            return status;
        }
        root = match cache.compare_exchange(0, opened, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => opened,
            Err(existing) => {
                let _ = unsafe { syscall4(SSN_NT_CLOSE, opened, 0, 0, 0) };
                existing
            }
        };
    }

    let (status, image_key) = unsafe {
        open_key_utf16_access_status(root, basename, 0x8000_0000) // GENERIC_READ
    };
    if (status as i32) >= 0 {
        unsafe { core::ptr::write_unaligned(new_key_handle, image_key) };
    }
    status
}

#[cfg(target_arch = "x86_64")]
unsafe fn bounded_value_name(value: *const u16, descriptor: &mut [u64; 2]) -> Result<u64, u32> {
    if value.is_null() {
        descriptor[0] = 0;
        descriptor[1] = 0;
        return Ok(descriptor.as_ptr() as u64);
    }
    let mut units = 0usize;
    while units <= 0x7ffe && unsafe { core::ptr::read_unaligned(value.add(units)) } != 0 {
        units += 1;
    }
    if units > 0x7ffe {
        return Err(STATUS_NAME_TOO_LONG_U32);
    }
    let bytes = (units * 2) as u16;
    descriptor[0] = bytes as u64 | ((bytes.saturating_add(2) as u64) << 16);
    descriptor[1] = value as u64;
    Ok(descriptor.as_ptr() as u64)
}

#[cfg(target_arch = "x86_64")]
unsafe fn apply_image_file_option_query(
    partial: &[u8],
    requested_type: u32,
    buffer: *mut c_void,
    buffer_size: u32,
    returned_length: *mut u32,
) -> u32 {
    use nt_ntdll::loader::ifeo::ImageFileOptionOutput;

    let plan = nt_ntdll::loader::ifeo::plan_key_option(
        partial,
        requested_type,
        !buffer.is_null(),
        buffer_size,
    );
    if let Some(length) = plan.returned_length {
        if !returned_length.is_null() {
            unsafe { core::ptr::write_unaligned(returned_length, length) };
        }
    }
    match plan.output {
        Some(ImageFileOptionOutput::Bytes(bytes)) if !bytes.is_empty() => unsafe {
            core::ptr::copy_nonoverlapping(bytes.as_ptr(), buffer.cast::<u8>(), bytes.len());
        },
        Some(ImageFileOptionOutput::Dword(value)) => unsafe {
            core::ptr::write_unaligned(buffer.cast::<u32>(), value);
        },
        _ => {}
    }
    plan.status
}

/// Live implementation of `LdrQueryImageFileKeyOption`.
///
/// # Safety
/// Pointer arguments follow the native loader contract.
#[cfg(target_arch = "x86_64")]
pub unsafe fn ldr_query_image_file_key_option(
    key_handle: u64,
    value_name: *const u16,
    requested_type: u32,
    buffer: *mut c_void,
    buffer_size: u32,
    returned_length: *mut u32,
) -> u32 {
    let mut value_name_descriptor = [0u64; 2];
    let value_name_pointer =
        match unsafe { bounded_value_name(value_name, &mut value_name_descriptor) } {
            Ok(pointer) => pointer,
            Err(status) => return status,
        };
    let mut stack_info = [0u8; 1024];
    let mut result_length = 0u32;
    let mut status = unsafe {
        syscall6(
            SSN_NT_QUERY_VALUE_KEY,
            key_handle,
            value_name_pointer,
            2, // KeyValuePartialInformation
            stack_info.as_mut_ptr() as u64,
            stack_info.len() as u64,
            &mut result_length as *mut u32 as u64,
        ) as u32
    };
    if status != nt_ntdll::loader::ifeo::STATUS_BUFFER_OVERFLOW {
        if (status as i32) < 0 {
            return status;
        }
        let returned = result_length as usize;
        if returned < 12 || returned > stack_info.len() {
            return nt_ntdll::loader::ifeo::STATUS_INFO_LENGTH_MISMATCH;
        }
        return unsafe {
            apply_image_file_option_query(
                &stack_info[..returned],
                requested_type,
                buffer,
                buffer_size,
                returned_length,
            )
        };
    }

    if result_length < 12 {
        return nt_ntdll::loader::ifeo::STATUS_INFO_LENGTH_MISMATCH;
    }
    let data_length = u32::from_le_bytes(stack_info[8..12].try_into().unwrap()) as usize;
    let required = match 12usize.checked_add(data_length) {
        Some(size) if size <= result_length as usize => size,
        _ => return nt_ntdll::loader::ifeo::STATUS_INFO_LENGTH_MISMATCH,
    };
    let allocation_size = match 16usize
        .checked_add(data_length)
        .map(|size| size.max(result_length as usize))
    {
        Some(size) if size >= required => size,
        None => return STATUS_NO_MEMORY as u32,
        _ => return nt_ntdll::loader::ifeo::STATUS_INFO_LENGTH_MISMATCH,
    };
    let heap_info = unsafe { crate::process_heap_alloc(allocation_size) };
    if heap_info.is_null() {
        return STATUS_NO_MEMORY as u32;
    }
    unsafe { core::ptr::write_bytes(heap_info, 0, allocation_size) };
    result_length = 0;
    status = unsafe {
        syscall6(
            SSN_NT_QUERY_VALUE_KEY,
            key_handle,
            value_name_pointer,
            2,
            heap_info as u64,
            allocation_size as u64,
            &mut result_length as *mut u32 as u64,
        ) as u32
    };
    let result = if (status as i32) >= 0 {
        let returned = result_length as usize;
        if returned < 12 || returned > allocation_size {
            unsafe { crate::process_heap_free(heap_info) };
            return nt_ntdll::loader::ifeo::STATUS_INFO_LENGTH_MISMATCH;
        }
        let partial = unsafe { core::slice::from_raw_parts(heap_info, returned) };
        unsafe {
            apply_image_file_option_query(
                partial,
                requested_type,
                buffer,
                buffer_size,
                returned_length,
            )
        }
    } else {
        status
    };
    unsafe { crate::process_heap_free(heap_info) };
    result
}

#[cfg(target_arch = "x86_64")]
unsafe fn registry_unicode_string(slot: &mut [u64; 2], value: *const u16) -> u64 {
    if value.is_null() {
        slot[0] = 0;
        slot[1] = 0;
        return slot.as_ptr() as u64;
    }
    let units = unsafe { wlen(value) };
    let bytes = units.saturating_mul(2).min(u16::MAX as usize) as u16;
    let maximum = bytes.saturating_add(2);
    slot[0] = bytes as u64 | ((maximum as u64) << 16);
    slot[1] = value as u64;
    slot.as_ptr() as u64
}

/// ReactOS `RtlpGetRegistryHandle`: return `(status, handle, opened_here)`.
#[cfg(target_arch = "x86_64")]
unsafe fn rtl_get_registry_handle(
    relative_to: u32,
    path: *const u16,
    create: bool,
) -> (u32, u64, bool) {
    if relative_to & RTL_REGISTRY_HANDLE != 0 {
        return (0, path as u64, false);
    }
    let path_slice = if path.is_null() {
        None
    } else {
        Some(unsafe { core::slice::from_raw_parts(path, wlen(path)) })
    };
    let full = match nt_ntdll::rtl::registry::resolve_path(relative_to, path_slice, None) {
        Ok(path) => path,
        Err(status) => return (status, 0, false),
    };
    let mut oa = [0u8; 0x30];
    let mut us = [0u8; 0x10];
    let mut handle = 0u64;
    unsafe {
        build_oa(
            oa.as_mut_ptr(),
            us.as_mut_ptr(),
            0,
            full.as_ptr(),
            full.len(),
        );
        core::ptr::write(oa.as_mut_ptr().add(0x18) as *mut u32, OBJ_CASE_INSENSITIVE);
    }
    let status = if create {
        unsafe {
            syscall8(
                SSN_NT_CREATE_KEY,
                &mut handle as *mut u64 as u64,
                0x4000_0000, // GENERIC_WRITE
                oa.as_ptr() as u64,
                0,
                0,
                0,
                0,
                0,
            ) as u32
        }
    } else {
        unsafe {
            syscall4(
                SSN_NT_OPEN_KEY,
                &mut handle as *mut u64 as u64,
                0x8200_0000, // MAXIMUM_ALLOWED | GENERIC_READ
                oa.as_ptr() as u64,
                0,
            ) as u32
        }
    };
    (status, handle, (status as i32) >= 0)
}

#[cfg(target_arch = "x86_64")]
unsafe fn rtl_close_registry_handle(opened_here: bool, handle: u64) {
    if opened_here {
        let _ = unsafe { syscall4(SSN_NT_CLOSE, handle, 0, 0, 0) };
    }
}

/// `RtlCheckRegistryKey` live driver: resolve the `RTL_REGISTRY_*` base, open read-only through
/// NtOpenKey, close the resulting handle, and return the original open status.
///
/// # Safety
/// `path` is a NUL-terminated UTF-16 path, NULL, or a handle in RTL_REGISTRY_HANDLE mode.
#[cfg(target_arch = "x86_64")]
pub unsafe fn rtl_check_registry_key(relative_to: u32, path: *const u16) -> u32 {
    let (status, handle, opened_here) =
        unsafe { rtl_get_registry_handle(relative_to, path, false) };
    if (status as i32) < 0 {
        return status;
    }
    if relative_to & RTL_REGISTRY_HANDLE != 0 {
        let _ = unsafe { syscall4(SSN_NT_CLOSE, handle, 0, 0, 0) };
    } else {
        unsafe { rtl_close_registry_handle(opened_here, handle) };
    }
    0
}

#[cfg(target_arch = "x86_64")]
pub unsafe fn rtl_create_registry_key(relative_to: u32, path: *const u16) -> u32 {
    let (status, handle, opened_here) = unsafe { rtl_get_registry_handle(relative_to, path, true) };
    if (status as i32) >= 0 {
        unsafe { rtl_close_registry_handle(opened_here, handle) };
    }
    status
}

#[cfg(target_arch = "x86_64")]
pub unsafe fn rtl_delete_registry_value(
    relative_to: u32,
    path: *const u16,
    value_name: *const u16,
) -> u32 {
    let (status, handle, opened_here) = unsafe { rtl_get_registry_handle(relative_to, path, true) };
    if (status as i32) < 0 {
        return status;
    }
    let mut name = [0u64; 2];
    let name_ptr = unsafe { registry_unicode_string(&mut name, value_name) };
    let result = unsafe { syscall4(SSN_NT_DELETE_VALUE_KEY, handle, name_ptr, 0, 0) as u32 };
    unsafe { rtl_close_registry_handle(opened_here, handle) };
    result
}

#[cfg(target_arch = "x86_64")]
pub unsafe fn rtl_write_registry_value(
    relative_to: u32,
    path: *const u16,
    value_name: *const u16,
    value_type: u32,
    value_data: *const c_void,
    value_length: u32,
) -> u32 {
    let (status, handle, opened_here) = unsafe { rtl_get_registry_handle(relative_to, path, true) };
    if (status as i32) < 0 {
        return status;
    }
    let mut name = [0u64; 2];
    let name_ptr = unsafe { registry_unicode_string(&mut name, value_name) };
    let result = unsafe {
        syscall6(
            SSN_NT_SET_VALUE_KEY,
            handle,
            name_ptr,
            0,
            value_type as u64,
            value_data as u64,
            value_length as u64,
        ) as u32
    };
    unsafe { rtl_close_registry_handle(opened_here, handle) };
    result
}

/// Does the NUL-terminated UTF-16 `name_ptr` equal the ASCII `want` (case-sensitive)?
#[cfg(target_arch = "x86_64")]
unsafe fn name_is(name_ptr: *const u16, want: &[u8]) -> bool {
    if name_ptr.is_null() {
        return false;
    }
    let mut i = 0usize;
    while i < want.len() {
        let c = unsafe { *name_ptr.add(i) };
        if c != want[i] as u16 {
            return false;
        }
        i += 1;
    }
    unsafe { *name_ptr.add(i) == 0 }
}

/// Dispatch one registry value to the caller's QueryRoutine (or the DIRECT copy), applying
/// REG_EXPAND_SZ expansion (unless NOEXPAND) exactly like RtlpCallQueryRegistryRoutine.
/// `name_ptr` is the value name (UTF-16, NUL-terminated); `ty`/`data`/`len` the value.
///
/// # Safety
/// On-target; the pointers/slices are valid; the QueryRoutine ABI is honored.
#[cfg(target_arch = "x86_64")]
unsafe fn dispatch_value(
    entry: &QueryEntry,
    name_ptr: *const u16,
    ty: u32,
    data: *const u8,
    len: u32,
    context: u64,
    append_query_multi_sz_nul: bool,
) -> u32 {
    use alloc::vec::Vec;
    // REG_MULTI_SZ split (skip if NOEXPAND) — faithful port of ReactOS `RtlpCallQueryRegistryRoutine`
    // (sdk/lib/rtl/registry.c:254): a multi-string value is dispatched ONE SUB-STRING AT A TIME, each
    // with Type=REG_SZ and Length = that sub-string's byte length INCLUDING its terminating NUL. This
    // is exactly what auth-package enumeration relies on: lsass' `LsapAddAuthPackage` reads the
    // `Lsa\Authentication Packages` MULTI_SZ and does `PackageName.Length = ValueLength - sizeof(WCHAR)`
    // per string → without the split it would receive the WHOLE blob (`msv1_0\0\0`) as one call and
    // build a garbage DLL name (`msv1_0<NUL>.dll`) that misses the FS. With the split it gets `msv1_0\0`
    // (14 bytes) → name `msv1_0` → the msv1_0.dll load resolves. General: applies to every MULTI_SZ
    // callback query, not just auth packages.
    // `ObjectDirectories` (smss' Session-Manager config) is the ONE carve-out (see the block below);
    // its callback iterates the blob internally + issues object-namespace syscalls, so it works with
    // the whole blob AND must NOT be split here (an executive stack-mirror fragility during the
    // concurrent SmpApiLoop-thread spawn corrupts smss' stack on the extra syscall — flagged as an
    // executive follow-up, not an ntdll bug). Every OTHER MULTI_SZ callback query IS split, faithfully.
    if (entry.flags & RTL_QUERY_REGISTRY_NOEXPAND) == 0
        && ty == REG_MULTI_SZ
        && len >= 4
        && !unsafe { name_is(name_ptr, b"ObjectDirectories") }
    {
        let raw_blob = unsafe { core::slice::from_raw_parts(data, len as usize) };
        let dispatch_blob = if append_query_multi_sz_nul {
            match nt_ntdll::rtl::registry::query_multi_sz_dispatch_buffer(raw_blob) {
                Ok(blob) => Some(blob),
                Err(status) => return status,
            }
        } else {
            None
        };
        let blob = dispatch_blob.as_deref().unwrap_or(raw_blob);
        let ranges = match nt_ntdll::rtl::registry::multi_sz_ranges(blob) {
            Ok(ranges) => ranges,
            Err(status) => return status,
        };
        let mut direct_context = entry.entry_context;
        let mut status = STATUS_SUCCESS_U as u32;
        for range in ranges {
            let mut current_entry = *entry;
            if (entry.flags & RTL_QUERY_REGISTRY_DIRECT) != 0 {
                current_entry.entry_context = direct_context;
                direct_context = direct_context.wrapping_add(16);
                unsafe {
                    core::ptr::write_unaligned(
                        (entry.table_entry + 0x18) as *mut u64,
                        direct_context,
                    )
                };
            }
            let st = unsafe {
                dispatch_value(
                    &current_entry,
                    name_ptr,
                    REG_SZ,
                    blob.as_ptr().add(range.start),
                    range.len() as u32,
                    context,
                    false,
                )
            };
            if (st as i32) < 0 {
                status = st;
                break;
            }
        }
        return status;
    }
    // REG_EXPAND_SZ expansion (skip if NOEXPAND).
    let mut expanded: Option<Vec<u16>> = None;
    if (entry.flags & RTL_QUERY_REGISTRY_NOEXPAND) == 0 && ty == REG_EXPAND_SZ && len >= 2 {
        // Read the source string (drop the trailing NUL if present).
        let units = (len as usize) / 2;
        // SAFETY: [data, data+len) is the value; interpret as UTF-16.
        let src: &[u16] = unsafe { core::slice::from_raw_parts(data as *const u16, units) };
        let src_trim = if src.last() == Some(&0) {
            &src[..units - 1]
        } else {
            src
        };
        if src_trim.contains(&(b'%' as u16)) {
            // Expand via the live PEB environment block.
            if let Some(out) = expand_env_units(src_trim) {
                expanded = Some(out);
            }
        }
    }
    let (ty_out, data_out, len_out): (u32, u64, u32) = if let Some(ref e) = expanded {
        (REG_SZ, e.as_ptr() as u64, (e.len() * 2) as u32)
    } else {
        (ty, data as u64, len)
    };
    if (entry.flags & RTL_QUERY_REGISTRY_DIRECT) != 0 {
        return unsafe { dispatch_direct_value(entry.entry_context, ty_out, data_out, len_out) };
    }
    if entry.query_routine == 0 {
        return STATUS_SUCCESS_U as u32;
    }
    // SAFETY: query_routine is the caller's routine matching the RTL_QUERY_REGISTRY_ROUTINE ABI.
    let routine: OnTargetQueryRoutine =
        unsafe { core::mem::transmute::<u64, OnTargetQueryRoutine>(entry.query_routine) };
    // SAFETY: calling into the caller's routine with its declared ABI + valid pointers.
    // Forward the caller's `Context` (the argument passed to RtlQueryRegistryValues) as the
    // routine's 5th parameter, exactly like RtlpCallQueryRegistryRoutine (registry.c:289): the
    // routine receives (Name, Type, Data, Length, Context, EntryContext). Previously hardcoded to
    // 0, which NULLed lsass' `LsapAddAuthPackage` Context (=&PackageId) → `*Id` NULL-deref at
    // authpackage.c:297 (Package->LsaApInitializePackage(*Id, ...)).
    let st = unsafe {
        routine(
            name_ptr as u64,
            ty_out,
            data_out,
            len_out,
            context,
            entry.entry_context,
        )
    };
    // STATUS_BUFFER_TOO_SMALL is normalized to SUCCESS by real ntdll.
    if st == 0xC000_0023 {
        STATUS_SUCCESS_U as u32
    } else {
        st
    }
}

/// Expand a `%VAR%` UTF-16 string against the live PEB environment block. Returns the expanded units
/// (NUL-terminated), or `None` if the env can't be read.
#[cfg(target_arch = "x86_64")]
pub(crate) fn expand_env_units(src: &[u16]) -> Option<alloc::vec::Vec<u16>> {
    use alloc::string::String;
    // Read NtCurrentPeb() = gs:[0x60] → ProcessParameters(+0x20) → Environment(+0x80).
    let env_ptr: *const u16;
    // SAFETY: gs:[0x60] is the PEB; the offsets are the byte-exact x64 layout (nt-ntdll-layout).
    unsafe {
        let peb: u64;
        core::arch::asm!("mov {}, gs:[0x60]", out(reg) peb, options(nostack, preserves_flags));
        if peb == 0 {
            return None;
        }
        let params = core::ptr::read((peb + 0x20) as *const u64);
        if params == 0 {
            return None;
        }
        env_ptr = core::ptr::read((params + 0x80) as *const u64) as *const u16;
    }
    if env_ptr.is_null() {
        return None;
    }
    // Read the double-NUL-terminated block into a slice.
    let mut n = 0usize;
    // SAFETY: the env block is a valid double-NUL-terminated UTF-16 region (executive-staged).
    unsafe {
        loop {
            let c = *env_ptr.add(n);
            let nx = *env_ptr.add(n + 1);
            n += 1;
            if c == 0 && nx == 0 {
                break;
            }
            if n > 0x8000 {
                break; // sanity bound
            }
        }
    }
    // SAFETY: [env_ptr, env_ptr+n] is the block body.
    let block: &[u16] = unsafe { core::slice::from_raw_parts(env_ptr, n) };
    let env = nt_ntdll::rtl::environment::Environment::from_block(block);
    let src_str = String::from_utf16_lossy(src);
    let out_str = env.expand(&src_str);
    let mut out: alloc::vec::Vec<u16> = out_str.encode_utf16().collect();
    out.push(0); // NUL-terminate
    Some(out)
}

/// Read the double-NUL-terminated env block at `env_ptr` into an owned [`Environment`], plus its
/// original length in units.
///
/// # Safety
/// `env_ptr` a valid double-NUL-terminated UTF-16 block, or null.
#[cfg(target_arch = "x86_64")]
unsafe fn read_env_block(env_ptr: *const u16) -> nt_ntdll::rtl::environment::Environment {
    if env_ptr.is_null() {
        return nt_ntdll::rtl::environment::Environment::new();
    }
    let mut n = 0usize;
    // SAFETY: measure to the double-NUL, INCLUDING the first terminating NUL so `from_block` sees the
    // closing NUL of the last variable (it only emits a var on a NUL; without the trailing NUL the
    // last variable would be silently dropped).
    unsafe {
        loop {
            let c = *env_ptr.add(n);
            let nx = *env_ptr.add(n + 1);
            if c == 0 && nx == 0 {
                n += 1; // include the first NUL of the double-NUL so the last var terminates
                break;
            }
            n += 1;
            if n > 0x8000 {
                break;
            }
        }
    }
    // SAFETY: [env_ptr, env_ptr+n] is the block body (incl. the last var's terminating NUL).
    let block: &[u16] = unsafe { core::slice::from_raw_parts(env_ptr, n) };
    nt_ntdll::rtl::environment::Environment::from_block(block)
}

/// `RtlSetEnvironmentVariable` — set (or, `value==NULL`, delete) a variable in the target env block.
/// `environment` is `PVOID*` (NULL → the process env at `PEB->ProcessParameters->Environment`). On a
/// change, serializes a fresh block on the process heap and writes the new pointer back (to
/// `*environment` and, for the process-env case, into the PEB).
///
/// # Safety
/// On-target; `name`/`value` are `UNICODE_STRING*` (value NULL → delete); `environment` NULL or a
/// valid `PVOID*`.
#[cfg(target_arch = "x86_64")]
pub unsafe fn rtl_set_environment_variable(
    environment: *mut u64,
    name: *const u8,
    value: *const u8,
) -> u32 {
    use alloc::string::String;
    // Read a required UNICODE_STRING (Length@0 u16 bytes, Buffer@8).
    // SAFETY: p is a valid UNICODE_STRING per the contract.
    unsafe fn read_required_ustr(p: *const u8) -> Option<String> {
        if p.is_null() {
            return None;
        }
        // SAFETY: valid UNICODE_STRING.
        let (len_bytes, buf) = unsafe {
            (
                core::ptr::read_unaligned(p as *const u16) as usize,
                core::ptr::read_unaligned(p.add(8) as *const u64) as *const u16,
            )
        };
        if buf.is_null() {
            return Some(String::new());
        }
        // SAFETY: [buf, buf+len_bytes/2) is the string body.
        let units = unsafe { core::slice::from_raw_parts(buf, len_bytes / 2) };
        Some(String::from_utf16_lossy(units))
    }

    // Read an optional value UNICODE_STRING. ReactOS treats `Value == NULL` and
    // `Value->Buffer == NULL` as delete; an empty non-null buffer is a set-to-empty.
    // SAFETY: p is NULL or a valid UNICODE_STRING.
    unsafe fn read_optional_value_ustr(p: *const u8) -> Option<String> {
        if p.is_null() {
            return None;
        }
        // SAFETY: valid UNICODE_STRING.
        let (len_bytes, buf) = unsafe {
            (
                core::ptr::read_unaligned(p as *const u16) as usize,
                core::ptr::read_unaligned(p.add(8) as *const u64) as *const u16,
            )
        };
        if buf.is_null() {
            return None;
        }
        // SAFETY: [buf, buf+len_bytes/2) is the string body.
        let units = unsafe { core::slice::from_raw_parts(buf, len_bytes / 2) };
        Some(String::from_utf16_lossy(units))
    }

    // SAFETY: reading the caller's UNICODE_STRINGs.
    let name_s = match unsafe { read_required_ustr(name) } {
        Some(s) if !s.is_empty() => s,
        _ => return 0xC000_000D, // STATUS_INVALID_PARAMETER
    };
    // SAFETY: reading the value (NULL → delete).
    let val_s = unsafe { read_optional_value_ustr(value) };

    // Locate the target block pointer: *environment if given, else the PEB process-env slot.
    let mut peb_params: u64 = 0;
    let cur_ptr: *const u16 = if !environment.is_null() {
        // SAFETY: environment is a valid PVOID*.
        unsafe { core::ptr::read(environment) as *const u16 }
    } else {
        // SAFETY: gs:[0x60] = PEB → ProcessParameters(+0x20) → Environment(+0x80).
        unsafe {
            let peb: u64;
            core::arch::asm!("mov {}, gs:[0x60]", out(reg) peb, options(nostack, preserves_flags));
            if peb == 0 {
                return 0xC000_00A5; // STATUS_INVALID_ENVIRONMENT (no PEB)
            }
            peb_params = core::ptr::read((peb + 0x20) as *const u64);
            if peb_params == 0 {
                return 0xC000_00A5;
            }
            core::ptr::read((peb_params + 0x80) as *const u64) as *const u16
        }
    };

    // Edit the block.
    // SAFETY: cur_ptr is a valid double-NUL-terminated block (or null → empty).
    let mut env = unsafe { read_env_block(cur_ptr) };
    if env.set_checked(&name_s, val_s.as_deref()).is_err() {
        return 0xC000_000D; // STATUS_INVALID_PARAMETER
    }
    let block = env.to_block(); // Vec<u16>, double-NUL-terminated
    let bytes = core::cmp::max(block.len(), 2) * 2;

    // Allocate + copy the new block.
    // SAFETY: process heap alloc.
    let dst = unsafe { crate::process_heap_alloc(bytes) } as *mut u16;
    if dst.is_null() {
        return 0xC000_0017; // STATUS_NO_MEMORY
    }
    // SAFETY: dst is a fresh bytes-byte region.
    unsafe {
        core::ptr::write_bytes(dst, 0, bytes / 2);
        core::ptr::copy_nonoverlapping(block.as_ptr(), dst, block.len());
    }

    // Write the new pointer back.
    // SAFETY: writing the caller's PVOID* / the PEB env slot.
    unsafe {
        if !environment.is_null() {
            core::ptr::write(environment, dst as u64);
        } else if peb_params != 0 {
            let parameters = peb_params as *mut nt_ntdll_layout::RtlUserProcessParameters;
            (*parameters).environment = dst as u64;
            (*parameters).environment_size = bytes as u64;
        }
    }
    STATUS_SUCCESS_U as u32
}

const SSN_NT_QUERY_ATTRIBUTES_FILE: u32 = 145;

/// `RtlQueryEnvironmentVariable_U(Environment, Name, Value)` — look up `Name` in the env block and
/// copy the value into `Value->Buffer`. Returns SUCCESS / STATUS_BUFFER_TOO_SMALL / STATUS_VARIABLE_
/// NOT_FOUND. `environment` NULL → the PEB process-env.
///
/// # Safety
/// On-target; `name` a UNICODE_STRING*, `value` a UNICODE_STRING* with a MaximumLength Buffer.
#[cfg(target_arch = "x86_64")]
pub unsafe fn rtl_query_environment_variable_u(
    environment: *const u16,
    name: *const u8,
    value: *mut u8,
) -> u32 {
    use alloc::string::String;
    const STATUS_BUFFER_TOO_SMALL: u32 = 0xC000_0023;
    const STATUS_VARIABLE_NOT_FOUND: u32 = 0xC000_0100;
    // Read the Name UNICODE_STRING.
    // SAFETY: name is a valid UNICODE_STRING.
    let (name_bytes, name_buf) = unsafe {
        (
            core::ptr::read_unaligned(name as *const u16) as usize,
            core::ptr::read_unaligned(name.add(8) as *const u64) as *const u16,
        )
    };
    if name_buf.is_null() {
        return STATUS_VARIABLE_NOT_FOUND;
    }
    // SAFETY: [name_buf, name_buf+name_bytes/2) is the name.
    let name_units = unsafe { core::slice::from_raw_parts(name_buf, name_bytes / 2) };
    let name_s = String::from_utf16_lossy(name_units);

    // Resolve the env block pointer.
    let env_ptr: *const u16 = if !environment.is_null() {
        environment
    } else {
        // SAFETY: PEB env.
        unsafe {
            let peb: u64;
            core::arch::asm!("mov {}, gs:[0x60]", out(reg) peb, options(nostack, preserves_flags));
            if peb == 0 {
                return STATUS_VARIABLE_NOT_FOUND;
            }
            let params = core::ptr::read((peb + 0x20) as *const u64);
            if params == 0 {
                return STATUS_VARIABLE_NOT_FOUND;
            }
            core::ptr::read((params + 0x80) as *const u64) as *const u16
        }
    };
    // SAFETY: env_ptr is a valid double-NUL block (or null → empty).
    let env = unsafe { read_env_block(env_ptr) };
    let val = match env.query(&name_s) {
        Some(v) => v,
        None => return STATUS_VARIABLE_NOT_FOUND,
    };
    let val_units: alloc::vec::Vec<u16> = val.encode_utf16().collect();

    // Read Value->MaximumLength + Buffer.
    // SAFETY: value is a valid UNICODE_STRING with a MaximumLength Buffer.
    unsafe {
        let max_bytes = core::ptr::read_unaligned(value.add(2) as *const u16) as usize;
        let out_buf = core::ptr::read_unaligned(value.add(8) as *const u64) as *mut u16;
        let needed_bytes = val_units.len() * 2;
        if needed_bytes + 2 > max_bytes {
            // Doesn't fit (incl. the NUL). Report the required BYTE count in Length (UNICODE_STRING
            // Length is in bytes, NOT chars — env.c:685 `Value->Length = ReturnLength * sizeof(WCHAR)`
            // on the STATUS_BUFFER_TOO_SMALL path, EXCLUDING the terminating NUL). kernel32's
            // BasepComputeProcessPath re-allocates `EnvPath.Length + sizeof(WCHAR)` and re-queries;
            // returning the CHAR count here (half the bytes) under-allocated → the re-query failed
            // BUFFER_TOO_SMALL again → BaseComputeProcessDllPath returned NULL → CreateProcessW bailed.
            if !out_buf.is_null() && max_bytes >= 2 {
                core::ptr::write(out_buf, 0);
            }
            core::ptr::write_unaligned(value as *mut u16, needed_bytes as u16);
            return STATUS_BUFFER_TOO_SMALL;
        }
        core::ptr::copy_nonoverlapping(val_units.as_ptr(), out_buf, val_units.len());
        core::ptr::write(out_buf.add(val_units.len()), 0); // NUL
        core::ptr::write_unaligned(value as *mut u16, needed_bytes as u16); // Length
    }
    STATUS_SUCCESS_U as u32
}

/// `RtlExpandEnvironmentStrings_U(Environment, Source, Destination, ReturnLength)` — replace each
/// `%VAR%` in `Source` with its value from the env block (`Environment` or the live PEB process-env),
/// writing into `Destination->Buffer` (up to `Destination->MaximumLength`, NUL-terminated). Sets
/// `Destination->Length` + `*ReturnLength` (the required byte count incl. NUL). STATUS_BUFFER_TOO_SMALL
/// if it doesn't fit. Ported from `references/reactos/sdk/lib/rtl/env.c:264` (over the host-tested
/// `Environment::expand`).
///
/// # Safety
/// On-target; `source`/`destination` valid `UNICODE_STRING*`; `return_length` writable (or NULL).
#[cfg(target_arch = "x86_64")]
pub unsafe fn rtl_expand_environment_strings_u(
    environment: *const u16,
    source: *const u8,
    destination: *mut u8,
    return_length: *mut u32,
) -> u32 {
    const STATUS_BUFFER_TOO_SMALL: u32 = 0xC000_0023;
    const STATUS_INVALID_PARAMETER: u32 = 0xC000_000D;
    if source.is_null() || destination.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // Read Source UNICODE_STRING.
    // SAFETY: source is a valid UNICODE_STRING.
    let src_units: alloc::vec::Vec<u16> = unsafe {
        let len = core::ptr::read_unaligned(source as *const u16) as usize / 2;
        let buf = core::ptr::read_unaligned(source.add(8) as *const u64) as *const u16;
        if buf.is_null() {
            alloc::vec::Vec::new()
        } else {
            core::slice::from_raw_parts(buf, len).to_vec()
        }
    };
    // Expand against the env (custom `environment` block if given, else the live PEB env).
    let expanded = if !environment.is_null() {
        use alloc::string::String;
        // SAFETY: caller-supplied double-NUL block.
        let env = unsafe { read_env_block(environment) };
        let s = String::from_utf16_lossy(&src_units);
        let mut v: alloc::vec::Vec<u16> = env.expand(&s).encode_utf16().collect();
        v.push(0);
        v
    } else {
        expand_env_units(&src_units).unwrap_or_else(|| {
            let mut v = src_units.clone();
            v.push(0);
            v
        })
    };
    // expanded includes the trailing NUL; body length = expanded.len()-1.
    let body_units = expanded.len().saturating_sub(1);
    let needed_bytes = (body_units + 1) * 2; // incl. NUL
    if !return_length.is_null() {
        // SAFETY: writable per the contract.
        unsafe { *return_length = needed_bytes as u32 };
    }
    // SAFETY: destination is a valid UNICODE_STRING with a MaximumLength Buffer.
    unsafe {
        let max_bytes = core::ptr::read_unaligned(destination.add(2) as *const u16) as usize;
        let out = core::ptr::read_unaligned(destination.add(8) as *const u64) as *mut u16;
        if needed_bytes > max_bytes || out.is_null() {
            return STATUS_BUFFER_TOO_SMALL;
        }
        core::ptr::copy_nonoverlapping(expanded.as_ptr(), out, expanded.len());
        core::ptr::write_unaligned(destination as *mut u16, (body_units * 2) as u16);
        // Length
    }
    0 // STATUS_SUCCESS
}

/// `RtlOpenCurrentUser(ACCESS_MASK, PHANDLE) -> NTSTATUS`. Ported from
/// `references/reactos/sdk/lib/rtl/registry.c:702` — open `\Registry\User\<effective-token-SID>`,
/// then fall back to `\Registry\User\.Default` if the dynamic hive is not available.
///
/// # Safety
/// On-target; `key_handle` writable.
#[cfg(target_arch = "x86_64")]
pub unsafe fn rtl_open_current_user(desired_access: u32, key_handle: *mut u64) -> u32 {
    if key_handle.is_null() {
        return 0xC000_000D; // STATUS_INVALID_PARAMETER
    }

    if let Ok(path) = unsafe { current_user_key_path_units() } {
        let mut handle = 0u64;
        let status = unsafe { open_registry_path_units(&path, desired_access, &mut handle) };
        if nt_success_u32(status) {
            unsafe { core::ptr::write_unaligned(key_handle, handle) };
            return 0;
        }
        unsafe { close_if_nonzero(handle) };
    }

    let mut fallback = [0u16; 32];
    let fallback_len = copy_ascii_path_units(b"\\Registry\\User\\.Default", &mut fallback);
    unsafe { open_registry_path_units(&fallback[..fallback_len], desired_access, key_handle) }
}

/// The units of a `REG_MULTI_SZ` value of a key under the current user's. Empty when the key or
/// the value is missing, unreadable or of another type.
///
/// # Safety
/// On-target hosted-process syscalls.
#[cfg(target_arch = "x86_64")]
pub(crate) unsafe fn current_user_multi_string(key: &str, value: &str) -> alloc::vec::Vec<u16> {
    const KEY_QUERY_VALUE: u32 = 1;
    const KEY_VALUE_PARTIAL_INFORMATION: u64 = 2;
    const DATA: usize = 12;
    const STATUS_BUFFER_OVERFLOW: u32 = 0x8000_0005;
    const STATUS_BUFFER_TOO_SMALL: u32 = 0xC000_0023;

    let key: alloc::vec::Vec<u16> = key.encode_utf16().collect();
    let value: alloc::vec::Vec<u16> = value.encode_utf16().collect();
    let mut information = alloc::vec::Vec::<u8>::new();
    // SAFETY: every pointer names a live local for the length of its call.
    let status = unsafe {
        let mut user = 0u64;
        if !nt_success_u32(rtl_open_current_user(KEY_QUERY_VALUE, &mut user)) {
            return alloc::vec::Vec::new();
        }
        let (mut oa, mut us) = ([0u8; 0x30], [0u8; 0x10]);
        build_oa(oa.as_mut_ptr(), us.as_mut_ptr(), user, key.as_ptr(), key.len());
        let mut handle = 0u64;
        let opened = syscall4(
            SSN_NT_OPEN_KEY,
            (&mut handle as *mut u64) as u64,
            u64::from(KEY_QUERY_VALUE),
            oa.as_ptr() as u64,
            0,
        ) as u32;
        close_if_nonzero(user);
        if !nt_success_u32(opened) {
            return alloc::vec::Vec::new();
        }
        let mut name_slot = [0u64; 2];
        let name = inline_unicode_string(&mut name_slot, &value);
        // The value may grow between sizing and reading.
        let status = loop {
            let mut needed = 0u32;
            let status = syscall6(
                SSN_NT_QUERY_VALUE_KEY,
                handle,
                name,
                KEY_VALUE_PARTIAL_INFORMATION,
                information.as_mut_ptr() as u64,
                information.len() as u64,
                (&mut needed as *mut u32) as u64,
            ) as u32;
            let short = matches!(status, STATUS_BUFFER_OVERFLOW | STATUS_BUFFER_TOO_SMALL);
            if !short || needed as usize <= information.len() {
                break status;
            }
            information.resize(needed as usize, 0);
        };
        close_if_nonzero(handle);
        status
    };
    let field = |at: usize| {
        let bytes = information.get(at..at + 4)?;
        Some(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    };
    if status != 0 || field(4) != Some(REG_MULTI_SZ) {
        return alloc::vec::Vec::new();
    }
    let length = field(8).unwrap_or(0) as usize;
    let data = information.get(DATA..).unwrap_or(&[]);
    data[..length.min(data.len())]
        .chunks_exact(2)
        .map(|unit| u16::from_le_bytes([unit[0], unit[1]]))
        .collect()
}

/// `RtlFormatCurrentUserKeyPath(PUNICODE_STRING)` live body. Formats the effective token SID path
/// and allocates the returned buffer from the process heap.
///
/// # Safety
/// On-target; `key_path` writable.
#[cfg(target_arch = "x86_64")]
pub unsafe fn rtl_format_current_user_key_path(key_path: *mut UnicodeString) -> u32 {
    if key_path.is_null() {
        return 0xC000_000D; // STATUS_INVALID_PARAMETER
    }
    let path = match unsafe { current_user_key_path_units() } {
        Ok(path) => path,
        Err(status) => return status,
    };
    unsafe { allocate_unicode_string(key_path, &path) }
}

#[cfg(target_arch = "x86_64")]
#[inline]
fn nt_success_u32(status: u32) -> bool {
    (status as i32) >= 0
}

#[cfg(target_arch = "x86_64")]
fn copy_ascii_path_units(path: &[u8], out: &mut [u16]) -> usize {
    let len = path.len().min(out.len());
    for (dst, src) in out.iter_mut().zip(path.iter()).take(len) {
        *dst = *src as u16;
    }
    len
}

#[cfg(target_arch = "x86_64")]
unsafe fn open_registry_path_units(path: &[u16], desired_access: u32, key_handle: *mut u64) -> u32 {
    if key_handle.is_null() {
        return 0xC000_000D; // STATUS_INVALID_PARAMETER
    }
    if path.len() > u16::MAX as usize / 2 {
        return 0xC000_0106; // STATUS_NAME_TOO_LONG
    }
    let mut oa = [0u8; 0x30];
    let mut us = [0u8; 0x10];
    unsafe {
        build_oa(
            oa.as_mut_ptr(),
            us.as_mut_ptr(),
            0,
            path.as_ptr(),
            path.len(),
        )
    };
    unsafe {
        syscall4(
            SSN_NT_OPEN_KEY,
            key_handle as u64,
            desired_access as u64,
            oa.as_ptr() as u64,
            0,
        ) as u32
    }
}

#[cfg(target_arch = "x86_64")]
unsafe fn allocate_unicode_string(key_path: *mut UnicodeString, path: &[u16]) -> u32 {
    let Some(bytes) = path.len().checked_mul(2) else {
        return 0xC000_0106; // STATUS_NAME_TOO_LONG
    };
    let Some(total) = bytes.checked_add(2) else {
        return 0xC000_0106; // STATUS_NAME_TOO_LONG
    };
    if total > u16::MAX as usize {
        return 0xC000_0106; // STATUS_NAME_TOO_LONG
    }
    let buffer = unsafe { crate::process_heap_alloc(total) } as *mut u16;
    if buffer.is_null() {
        return STATUS_NO_MEMORY as u32;
    }
    unsafe {
        core::ptr::copy_nonoverlapping(path.as_ptr(), buffer, path.len());
        core::ptr::write_unaligned(buffer.add(path.len()), 0);
        (*key_path).length = bytes as u16;
        (*key_path).maximum_length = total as u16;
        (*key_path).buffer = buffer as u64;
    }
    0
}

#[cfg(target_arch = "x86_64")]
unsafe fn current_user_key_path_units() -> Result<alloc::vec::Vec<u16>, u32> {
    const STATUS_NO_TOKEN: u32 = 0xC000_007C;
    const STATUS_BUFFER_TOO_SMALL: u32 = 0xC000_0023;
    const STATUS_INVALID_SID: u32 = 0xC000_0078;
    const TOKEN_USER: u64 = 1;
    const TOKEN_USER_BUFFER_SIZE: usize = 256;

    let mut token = 0u64;
    let mut status = unsafe { open_current_thread_token(TOKEN_QUERY, &mut token as *mut u64) };
    if !nt_success_u32(status as u32) {
        if status as u32 != STATUS_NO_TOKEN {
            return Err(status as u32);
        }
        status = unsafe {
            syscall4(
                SSN_NT_OPEN_PROCESS_TOKEN,
                NT_CURRENT_PROCESS,
                TOKEN_QUERY as u64,
                &mut token as *mut u64 as u64,
                0,
            )
        };
        if !nt_success_u32(status as u32) {
            return Err(status as u32);
        }
    }

    let mut buffer = [0u8; TOKEN_USER_BUFFER_SIZE];
    let mut return_length = 0u32;
    status = unsafe {
        syscall6(
            SSN_NT_QUERY_INFORMATION_TOKEN,
            token,
            TOKEN_USER,
            buffer.as_mut_ptr() as u64,
            buffer.len() as u64,
            &mut return_length as *mut u32 as u64,
            0,
        )
    };
    unsafe { close_if_nonzero(token) };
    if !nt_success_u32(status as u32) {
        return Err(status as u32);
    }

    let valid_len = (return_length as usize).min(buffer.len());
    if valid_len < 24 {
        return Err(STATUS_INVALID_SID);
    }
    let sid_ptr = unsafe { core::ptr::read_unaligned(buffer.as_ptr() as *const u64) } as *const u8;
    if sid_ptr.is_null() {
        return Err(STATUS_INVALID_SID);
    }

    let base = buffer.as_ptr() as usize;
    let end = base.checked_add(valid_len).ok_or(STATUS_BUFFER_TOO_SMALL)?;
    let sid_addr = sid_ptr as usize;
    if sid_addr < base || sid_addr.checked_add(8).is_none_or(|addr| addr > end) {
        return Err(STATUS_INVALID_SID);
    }
    let count = unsafe { *sid_ptr.add(1) } as usize;
    let sid_len = 8usize
        .checked_add(count.checked_mul(4).ok_or(STATUS_INVALID_SID)?)
        .ok_or(STATUS_INVALID_SID)?;
    if sid_addr.checked_add(sid_len).is_none_or(|addr| addr > end) {
        return Err(STATUS_INVALID_SID);
    }

    let sid = unsafe { core::slice::from_raw_parts(sid_ptr, sid_len) };
    nt_ntdll::rtl::registry::current_user_key_path_from_native_sid(sid)
}

/// `RtlDosSearchPath_U(Path, FileName, Extension, BufferLength, Buffer, PartName)` — search each
/// `;`-separated dir in `Path` for `FileName` (+`Extension` if no dot), probing existence via
/// NtQueryAttributesFile. On the first hit writes the DOS path into `Buffer`, sets `*PartName`, and
/// returns the byte length written; 0 = not found.
///
/// # Safety
/// On-target; pointers per the contract.
#[cfg(target_arch = "x86_64")]
pub unsafe fn rtl_dos_search_path_u(
    path: *const u16,
    file_name: *const u16,
    extension: *const u16,
    buffer_length: u32,
    buffer: *mut u16,
    part_name: *mut *mut u16,
) -> u32 {
    use alloc::vec::Vec;
    if file_name.is_null() {
        return 0;
    }

    // SAFETY: non-null inputs are NUL-terminated by the caller.
    let path_units = if path.is_null() {
        &[][..]
    } else {
        unsafe { core::slice::from_raw_parts(path, wlen(path)) }
    };
    let file_units = unsafe { core::slice::from_raw_parts(file_name, wlen(file_name)) };
    if file_units.is_empty() {
        return 0;
    }
    let extension_units = if extension.is_null() {
        None
    } else {
        Some(unsafe { core::slice::from_raw_parts(extension, wlen(extension)) })
    };
    let Ok(candidates) =
        nt_ntdll::rtl::path::dos_search_path_candidates(0, path_units, file_units, extension_units)
    else {
        return 0;
    };

    for cand_units in candidates {
        // Convert to an NT path (\??\...) for NtQueryAttributesFile.
        let Some(nt) = nt_ntdll::rtl::path::dos_path_name_to_nt_path_name(&cand_units) else {
            continue;
        };
        // Build OBJECT_ATTRIBUTES + UNICODE_STRING + FILE_BASIC_INFORMATION on the stack.
        let mut nt_nul: Vec<u16> = nt.clone();
        nt_nul.push(0);
        let mut oa = [0u8; 0x30];
        let mut us = [0u8; 0x10];
        let mut basic = [0u8; 0x28]; // FILE_BASIC_INFORMATION: 4×i64 times + FileAttributes@0x20
                                     // SAFETY: build the OA/US for the candidate NT path.
        let exists = unsafe {
            build_oa(oa.as_mut_ptr(), us.as_mut_ptr(), 0, nt.as_ptr(), nt.len());
            let st = syscall4(
                SSN_NT_QUERY_ATTRIBUTES_FILE,
                oa.as_ptr() as u64,
                basic.as_mut_ptr() as u64,
                0,
                0,
            );
            st == STATUS_SUCCESS_U
        };
        if exists {
            // Write the DOS candidate into Buffer (NUL-terminated) if it fits.
            let need = (cand_units.len() + 1) * 2;
            if need > buffer_length as usize {
                return 0;
            }
            // SAFETY: buffer is a buffer_length-byte writable region.
            unsafe {
                core::ptr::copy_nonoverlapping(cand_units.as_ptr(), buffer, cand_units.len());
                core::ptr::write(buffer.add(cand_units.len()), 0);
                if !part_name.is_null() {
                    // *PartName points at the leaf (after the last '\').
                    let last = cand_units
                        .iter()
                        .rposition(|&c| c == b'\\' as u16 || c == b'/' as u16)
                        .map(|i| i + 1)
                        .unwrap_or(0);
                    core::ptr::write(part_name, buffer.add(last));
                }
            }
            return (cand_units.len() * 2) as u32;
        }
    }
    0
}

/// Read a NUL-terminated UTF-16 pointer into an owned String.
///
/// # Safety
/// `p` NUL-terminated (or null → empty).
#[cfg(target_arch = "x86_64")]
unsafe fn utf16_to_string(p: *const u16) -> alloc::string::String {
    if p.is_null() {
        return alloc::string::String::new();
    }
    // SAFETY: NUL-terminated.
    let n = unsafe { wlen(p) };
    // SAFETY: [p, p+n) is the body.
    let units = unsafe { core::slice::from_raw_parts(p, n) };
    alloc::string::String::from_utf16_lossy(units)
}

/// `RtlQueryRegistryValues` — the live registry reader. Opens the base key, walks the query table,
/// enumerates subkey values / queries named values, dispatches the caller's routine with expansion.
/// Absent keys/values fall to the caller's defaults (or SUCCESS/OBJECT_NAME_NOT_FOUND for REQUIRED).
///
/// # Safety
/// On-target hosted-process; `query_table` a valid RTL_QUERY_REGISTRY_TABLE array; `path` a valid
/// NUL-terminated UTF-16 string or NULL.
#[cfg(target_arch = "x86_64")]
pub unsafe fn rtl_query_registry_values(
    relative_to: u32,
    path: *const u16,
    query_table: *const u8,
    context: u64,
) -> u32 {
    use alloc::vec::Vec;
    if query_table.is_null() {
        return 0xC000_000D; // STATUS_INVALID_PARAMETER
    }
    let (open_status, base_key, base_opened_here) =
        unsafe { rtl_get_registry_handle(relative_to, path, false) };
    if (open_status as i32) < 0 {
        return open_status;
    }

    let mut status: u32 = STATUS_SUCCESS_U as u32;
    let mut e = query_table;
    let mut current_key = base_key;
    loop {
        // SAFETY: e points at a valid entry (terminator checked below).
        let entry = unsafe { read_query_entry(e) };
        // Terminator: QueryRoutine == NULL && no SUBKEY/DIRECT flag.
        if entry.query_routine == 0
            && (entry.flags & (RTL_QUERY_REGISTRY_SUBKEY | RTL_QUERY_REGISTRY_DIRECT)) == 0
        {
            break;
        }
        if (entry.flags & RTL_QUERY_REGISTRY_DIRECT) != 0
            && (entry.name == 0
                || (entry.flags & RTL_QUERY_REGISTRY_SUBKEY) != 0
                || entry.query_routine != 0)
        {
            status = 0xC000_000D; // STATUS_INVALID_PARAMETER
            break;
        }

        // TOPKEY / SUBKEY: reset to the base key if we descended.
        if (entry.flags & (RTL_QUERY_REGISTRY_TOPKEY | RTL_QUERY_REGISTRY_SUBKEY)) != 0
            && current_key != base_key
        {
            // SAFETY: close the descended subkey handle.
            unsafe { syscall4(SSN_NT_CLOSE, current_key, 0, 0, 0) };
            current_key = base_key;
        }

        if (entry.flags & RTL_QUERY_REGISTRY_SUBKEY) != 0 {
            if entry.name == 0 {
                status = STATUS_INVALID_PARAMETER_U32;
                break;
            }
            // Open the named subkey relative to the base, then enumerate its values.
            // SAFETY: entry.name is a NUL-terminated UTF-16 string.
            let nlen = unsafe { wlen(entry.name as *const u16) };
            // SAFETY: [name, name+nlen) is the string.
            let nslice = unsafe { core::slice::from_raw_parts(entry.name as *const u16, nlen) };
            // SAFETY: on-target subkey open.
            let (open_status, sub) = unsafe { open_key_utf16_status(base_key, nslice) };
            if (open_status as i32) >= 0 {
                current_key = sub;
                if entry.query_routine != 0 {
                    // ProcessValues: enumerate every value, dispatch the routine.
                    let mut index: u32 = 0;
                    loop {
                        let value_info = match unsafe {
                            registry_full_information(
                                SSN_NT_ENUMERATE_VALUE_KEY,
                                current_key,
                                index as u64,
                            )
                        } {
                            Ok(info) => info,
                            Err(error) if error == STATUS_NO_MORE_ENTRIES as u32 => {
                                status = if index == 0
                                    && (entry.flags & RTL_QUERY_REGISTRY_REQUIRED) != 0
                                {
                                    STATUS_OBJECT_NAME_NOT_FOUND_U32
                                } else {
                                    STATUS_SUCCESS_U as u32
                                };
                                break;
                            }
                            Err(error) => {
                                status = error;
                                break;
                            }
                        };
                        let info = value_info.as_slice();
                        let parsed =
                            match nt_ntdll::rtl::registry::parse_key_value_full_information(info) {
                                Ok(parsed) => parsed,
                                Err(error) => {
                                    status = error;
                                    break;
                                }
                            };
                        let mut name_buf: Vec<u16> = Vec::new();
                        if name_buf
                            .try_reserve_exact(parsed.name.len() / 2 + 1)
                            .is_err()
                        {
                            status = STATUS_NO_MEMORY as u32;
                            break;
                        }
                        for pair in parsed.name.chunks_exact(2) {
                            name_buf.push(u16::from_le_bytes([pair[0], pair[1]]));
                        }
                        name_buf.push(0);
                        let st2 = unsafe {
                            dispatch_value(
                                &entry,
                                name_buf.as_ptr(),
                                parsed.value_type,
                                parsed.data.as_ptr(),
                                parsed.data.len() as u32,
                                context,
                                false,
                            )
                        };
                        if (st2 as i32) < 0 {
                            status = st2;
                            break;
                        }
                        if (entry.flags & RTL_QUERY_REGISTRY_DELETE) != 0 {
                            let name_len = parsed.name.len();
                            let mut name_us = [0u64; 2];
                            name_us[0] = name_len as u64 | ((name_len as u64) << 16);
                            name_us[1] = name_buf.as_ptr() as u64;
                            let delete_status = unsafe {
                                syscall4(
                                    SSN_NT_DELETE_VALUE_KEY,
                                    current_key,
                                    name_us.as_ptr() as u64,
                                    0,
                                    0,
                                ) as u32
                            };
                            if (delete_status as i32) < 0 {
                                status = delete_status;
                                break;
                            }
                            continue;
                        }
                        index += 1;
                    }
                }
            } else {
                status = open_status;
            }
        } else if entry.name != 0 {
            // A named value under the current key: NtQueryValueKey.
            let mut oa_us = [0u8; 0x10];
            // SAFETY: entry.name is NUL-terminated.
            let nlen = unsafe { wlen(entry.name as *const u16) };
            let bytes = (nlen * 2) as u16;
            // Build the UNICODE_STRING value name.
            // SAFETY: valid stack buffer.
            unsafe {
                core::ptr::write(oa_us.as_mut_ptr() as *mut u16, bytes);
                core::ptr::write(oa_us.as_mut_ptr().add(2) as *mut u16, bytes);
                core::ptr::write(oa_us.as_mut_ptr().add(8) as *mut u64, entry.name);
            }
            match unsafe {
                registry_full_information(
                    SSN_NT_QUERY_VALUE_KEY,
                    current_key,
                    oa_us.as_ptr() as u64,
                )
            } {
                Ok(value_info) => {
                    match nt_ntdll::rtl::registry::parse_key_value_full_information(
                        value_info.as_slice(),
                    ) {
                        Ok(parsed) => {
                            let st2 = unsafe {
                                dispatch_value(
                                    &entry,
                                    entry.name as *const u16,
                                    parsed.value_type,
                                    parsed.data.as_ptr(),
                                    parsed.data.len() as u32,
                                    context,
                                    true,
                                )
                            };
                            if (st2 as i32) < 0 {
                                status = st2;
                            } else if (entry.flags & RTL_QUERY_REGISTRY_DELETE) != 0 {
                                let _ = unsafe {
                                    syscall4(
                                        SSN_NT_DELETE_VALUE_KEY,
                                        current_key,
                                        oa_us.as_ptr() as u64,
                                        0,
                                        0,
                                    )
                                };
                            }
                        }
                        Err(error) => status = error,
                    }
                }
                Err(0xC000_0034) => {
                    // Value absent → fall to the caller's default (if any).
                    let st2 = unsafe { dispatch_default(&entry, context) };
                    if (st2 as i32) < 0 {
                        status = st2;
                    }
                }
                Err(error) => status = error,
            }
        } else if (entry.flags & RTL_QUERY_REGISTRY_NOVALUE) != 0 {
            if entry.query_routine != 0 {
                let routine: OnTargetQueryRoutine = unsafe {
                    core::mem::transmute::<u64, OnTargetQueryRoutine>(entry.query_routine)
                };
                let st2 = unsafe {
                    routine(
                        core::ptr::null::<u16>() as u64,
                        REG_NONE,
                        core::ptr::null::<u8>() as u64,
                        0,
                        context,
                        entry.entry_context,
                    )
                };
                if (st2 as i32) < 0 {
                    status = st2;
                }
            }
        }

        if (status as i32) < 0 {
            break;
        }
        e = e.wrapping_add(ENTRY_SIZE);
    }

    // Close a descended subkey + the base key.
    if current_key != base_key {
        // SAFETY: close the subkey handle.
        unsafe { syscall4(SSN_NT_CLOSE, current_key, 0, 0, 0) };
    }
    unsafe { rtl_close_registry_handle(base_opened_here, base_key) };
    status
}

/// Dispatch the caller's DEFAULT for an absent named value (RtlpCallQueryRegistryRoutine's
/// KeyValueInfo->Type == REG_NONE branch): if DefaultType == REG_NONE → SUCCESS (or NOT_FOUND if
/// REQUIRED); else call the routine / DIRECT-copy with the default data.
///
/// # Safety
/// On-target; `entry` valid.
#[cfg(target_arch = "x86_64")]
unsafe fn dispatch_default(entry: &QueryEntry, context: u64) -> u32 {
    if entry.default_type == REG_NONE {
        return if (entry.flags & RTL_QUERY_REGISTRY_REQUIRED) != 0 {
            0xC000_0034 // STATUS_OBJECT_NAME_NOT_FOUND
        } else {
            STATUS_SUCCESS_U as u32
        };
    }
    // Compute the default length if not given (for string types, count units).
    let mut len = entry.default_length;
    if len == 0 && entry.default_data != 0 {
        match entry.default_type {
            REG_SZ | REG_EXPAND_SZ => {
                // SAFETY: default_data is a NUL-terminated UTF-16 string.
                let u = unsafe { wlen(entry.default_data as *const u16) };
                len = ((u + 1) * 2) as u32;
            }
            REG_MULTI_SZ => {
                // Count to the double NUL.
                // SAFETY: default_data is a double-NUL-terminated block.
                let p = entry.default_data as *const u16;
                let mut n = 0usize;
                unsafe {
                    loop {
                        if *p.add(n) == 0 && *p.add(n + 1) == 0 {
                            break;
                        }
                        n += 1;
                        if n > 0x4000 {
                            break;
                        }
                    }
                }
                len = ((n + 2) * 2) as u32;
            }
            _ => {}
        }
    }
    // SAFETY: dispatch the default value.
    unsafe {
        dispatch_value(
            entry,
            entry.name as *const u16,
            entry.default_type,
            entry.default_data as *const u8,
            len,
            context,
            false,
        )
    }
}

// =================================================================================================
// RtlCreateProcessParameters — build the RTL_USER_PROCESS_PARAMETERS block on the process heap.
// Ported from references/reactos/sdk/lib/rtl/ppb.c (pure builder in nt_ntdll::rtl::process_params).
// =================================================================================================

/// Read a caller `UNICODE_STRING*` into an owned UTF-16 body (None if `p` is NULL). Reads
/// `Length`@0 (bytes) + `Buffer`@8.
///
/// # Safety
/// `p` is NULL or a valid `UNICODE_STRING`.
#[cfg(target_arch = "x86_64")]
unsafe fn read_ustr_units(p: *const u8) -> Option<alloc::vec::Vec<u16>> {
    if p.is_null() {
        return None;
    }
    // SAFETY: valid UNICODE_STRING per the contract.
    let (len_bytes, buf) = unsafe {
        (
            core::ptr::read_unaligned(p as *const u16) as usize,
            core::ptr::read_unaligned(p.add(8) as *const u64) as *const u16,
        )
    };
    if buf.is_null() || len_bytes == 0 {
        return Some(alloc::vec::Vec::new());
    }
    // SAFETY: [buf, buf+len_bytes/2) is the string body.
    let units = unsafe { core::slice::from_raw_parts(buf, len_bytes / 2) };
    Some(units.to_vec())
}

/// `RtlCreateProcessParameters` — build the `RTL_USER_PROCESS_PARAMETERS` block for a child process on
/// the process heap (de-normalized, per ppb.c), writing the block base to `*process_parameters`.
///
/// Ports `references/reactos/sdk/lib/rtl/ppb.c:RtlCreateProcessParameters`: the NULL substitutions
/// (UserMode: DllPath / CurrentDirectory / Environment default to the live
/// `PEB->ProcessParameters->{DllPath, CurrentDirectory.DosPath, Environment}`; CommandLine defaults to
/// ImagePathName; WindowTitle/DesktopInfo/ShellInfo default to the EmptyString; RuntimeData to the
/// NullString) then the pure block layout ([`nt_ntdll::rtl::process_params::create_process_parameters`]).
///
/// # Safety
/// On-target; `image_path` a valid `UNICODE_STRING*`; the other string args NULL or valid
/// `UNICODE_STRING*`; `environment` NULL or a UTF-16 double-NUL block; `process_parameters` a writable
/// `PVOID*`.
#[cfg(target_arch = "x86_64")]
#[allow(clippy::too_many_arguments)]
pub unsafe fn rtl_create_process_parameters(
    process_parameters: *mut u64,
    image_path: *const u8,
    dll_path: *const u8,
    current_directory: *const u8,
    command_line: *const u8,
    environment: *const u16,
    window_title: *const u8,
    desktop_info: *const u8,
    shell_info: *const u8,
    runtime_data: *const u8,
) -> u32 {
    use nt_ntdll::rtl::process_params::{
        create_process_parameters, denormalize, environment_units, set_environment, ParamString,
        ParamsInput,
    };
    if process_parameters.is_null() || image_path.is_null() {
        return 0xC000_000D; // STATUS_INVALID_PARAMETER
    }

    // Read the live PEB → ProcessParameters (for the UserMode NULL substitutions).
    // SAFETY: gs:[0x60] is the PEB; ProcessParameters @ +0x20.
    let peb_params: u64 = unsafe {
        let peb: u64;
        core::arch::asm!("mov {}, gs:[0x60]", out(reg) peb, options(nostack, preserves_flags));
        if peb == 0 {
            0
        } else {
            core::ptr::read((peb + 0x20) as *const u64)
        }
    };

    // --- ImagePathName (required). ---
    // SAFETY: image_path is a valid UNICODE_STRING.
    let image = unsafe { read_ustr_units(image_path) }.unwrap_or_default();

    // --- CommandLine: NULL → ImagePathName (ppb.c). ---
    // SAFETY: command_line NULL or valid.
    let cmd = unsafe { read_ustr_units(command_line) }.unwrap_or_else(|| image.clone());

    // --- DllPath: NULL → PEB->ProcessParameters->DllPath (+0x50). ---
    // SAFETY: dll_path NULL or valid; the PEB DllPath is a valid UNICODE_STRING when peb_params != 0.
    let dll = unsafe { read_ustr_units(dll_path) }.unwrap_or_else(|| {
        if peb_params != 0 {
            // SAFETY: PEB->ProcessParameters + 0x50 = DllPath UNICODE_STRING.
            unsafe { read_ustr_units((peb_params + 0x50) as *const u8) }.unwrap_or_default()
        } else {
            alloc::vec::Vec::new()
        }
    });

    // --- CurrentDirectory: NULL → PEB->ProcessParameters->CurrentDirectory.DosPath (+0x38). ---
    // SAFETY: current_directory NULL or valid; PEB CurrentDirectory is valid when peb_params != 0.
    let cwd = unsafe { read_ustr_units(current_directory) }.unwrap_or_else(|| {
        if peb_params != 0 {
            // SAFETY: PEB->ProcessParameters + 0x38 = CurrentDirectory.DosPath UNICODE_STRING.
            unsafe { read_ustr_units((peb_params + 0x38) as *const u8) }.unwrap_or_default()
        } else {
            alloc::vec::Vec::new()
        }
    });

    // --- Environment: NULL → PEB->ProcessParameters->Environment (+0x80). ---
    let env_ptr: *const u16 = if !environment.is_null() {
        environment
    } else if peb_params != 0 {
        // SAFETY: PEB->ProcessParameters + 0x80 = Environment PVOID.
        unsafe { core::ptr::read((peb_params + 0x80) as *const u64) as *const u16 }
    } else {
        core::ptr::null()
    };
    // SAFETY: env_ptr NULL or a valid double-NUL UTF-16 block.
    let env_units = unsafe { environment_units(env_ptr) }.to_vec();

    // --- The optional strings: NULL → EmptyString (or NullString for RuntimeData). ---
    // SAFETY: each NULL or a valid UNICODE_STRING.
    let title = unsafe { read_ustr_units(window_title) };
    let desktop = unsafe { read_ustr_units(desktop_info) };
    let shell = unsafe { read_ustr_units(shell_info) };
    let runtime = unsafe { read_ustr_units(runtime_data) };

    let to_param = |o: Option<alloc::vec::Vec<u16>>| match o {
        Some(v) => ParamString::new(&v),
        None => ParamString::empty(),
    };

    let input = ParamsInput {
        image_path_name: ParamString::new(&image),
        dll_path: if dll.is_empty() {
            ParamString::empty()
        } else {
            ParamString::new(&dll)
        },
        current_directory: if cwd.is_empty() {
            ParamString::empty()
        } else {
            ParamString::new(&cwd)
        },
        command_line: ParamString::new(&cmd),
        window_title: to_param(title),
        desktop_info: to_param(desktop),
        shell_info: to_param(shell),
        // RuntimeData NULL → NullString ({0,0,NULL}), never EmptyString.
        runtime_data: match runtime {
            Some(v) if !v.is_empty() => ParamString::new(&v),
            _ => ParamString::null_string(),
        },
        environment: env_units,
    };

    let mut built = create_process_parameters(&input);
    // The pure builder produces a de-normalized block already (string Buffers = offsets); ensure it
    // (idempotent). The builder stores an environment copy offset because it is VA-agnostic; the
    // on-target export publishes the resolved source environment VA below.
    denormalize(&mut built.block, 0);

    // Copy onto the process heap.
    let total = built.block.len();
    // SAFETY: process heap installed by LdrpInitialize.
    let dst = unsafe { crate::process_heap_alloc(total) };
    if dst.is_null() {
        return 0xC000_0017; // STATUS_INSUFFICIENT_RESOURCES
    }
    // SAFETY: dst is a fresh `total`-byte region.
    unsafe {
        core::ptr::copy_nonoverlapping(built.block.as_ptr(), dst, total);
        // `kernel32!BasePushProcessParameters` asserts that a caller-supplied environment remains the
        // same pointer after RtlCreateProcessParameters. It then allocates and writes the child copy
        // itself. `RtlCreateUserProcess` has the same requirement: it reads this live source pointer
        // before copying the block into the new process. Normalize/denormalize leave Environment
        // untouched, so record the source VA here instead of the private tail-copy VA.
        set_environment(
            core::slice::from_raw_parts_mut(dst, total),
            env_ptr as u64,
            built.environment_size,
        );
        core::ptr::write(process_parameters, dst as u64);
    }
    0 // STATUS_SUCCESS
}

// =================================================================================================
// RtlCreateUserProcess — the classic user-mode process create (ported from process.c:194).
// Drives NtOpenFile→NtCreateSection(SEC_IMAGE)→NtCreateProcessEx→NtQuerySection→
// NtQueryInformationProcess→RtlpInitEnvironment(NtAllocate/WriteVirtualMemory)→RtlCreateUserThread.
// This is smss's SmpExecuteImage (smss.c:92) csrss-spawn path. Transport-heavy (all syscalls); the
// per-call out-params ride the executive's stack mirror exactly as our other on_target drivers.
// =================================================================================================

/// `NtCreateSection` SSN.
#[cfg(target_arch = "x86_64")]
const SSN_NT_CREATE_SECTION: u32 = 52;
/// `NtOpenFile` SSN.
#[cfg(target_arch = "x86_64")]
const SSN_NT_OPEN_FILE: u32 = 122;
/// `NtQuerySection` SSN.
#[cfg(target_arch = "x86_64")]
const SSN_NT_QUERY_SECTION: u32 = 175;
/// `NtQueryInformationProcess` SSN.
#[cfg(target_arch = "x86_64")]
const SSN_NT_QUERY_INFORMATION_PROCESS: u32 = 161;
/// `SECTION_ALL_ACCESS`.
#[cfg(target_arch = "x86_64")]
const SECTION_ALL_ACCESS: u64 = 0x000F_0000 | 0x1F;
/// `PAGE_EXECUTE`.
#[cfg(target_arch = "x86_64")]
const PAGE_EXECUTE: u64 = 0x10;
/// `SEC_IMAGE`.
#[cfg(target_arch = "x86_64")]
const SEC_IMAGE: u64 = 0x0100_0000;
/// `PROCESS_ALL_ACCESS`.
#[cfg(target_arch = "x86_64")]
const PROCESS_ALL_ACCESS: u64 = 0x001F_0FFF;
/// `SYNCHRONIZE | FILE_EXECUTE | FILE_READ_DATA`.
#[cfg(target_arch = "x86_64")]
const FILE_EXECUTE_READ: u64 = 0x0010_0000 | 0x0020 | 0x0001;
/// `FILE_SHARE_READ | FILE_SHARE_DELETE`.
#[cfg(target_arch = "x86_64")]
const FILE_SHARE_READ_DELETE: u64 = 0x0001 | 0x0004;
/// `FILE_SYNCHRONOUS_IO_NONALERT | FILE_NON_DIRECTORY_FILE`.
#[cfg(target_arch = "x86_64")]
const FILE_OPEN_FLAGS: u64 = 0x0020 | 0x0040;
/// `SectionImageInformation` class (NtQuerySection).
#[cfg(target_arch = "x86_64")]
const SECTION_IMAGE_INFORMATION: u64 = 1;
/// `ProcessBasicInformation` class.
#[cfg(target_arch = "x86_64")]
const PROCESS_BASIC_INFORMATION: u64 = 0;

/// A minimal `OBJECT_ATTRIBUTES` (x64, 0x30 bytes): Length@0, RootDirectory@8, ObjectName@0x10,
/// Attributes@0x18, SecurityDescriptor@0x20, SecurityQoS@0x28.
#[cfg(target_arch = "x86_64")]
#[repr(C)]
struct ObjectAttributes {
    length: u32,
    _p0: u32,
    root_directory: u64,
    object_name: u64,
    attributes: u32,
    _p1: u32,
    security_descriptor: u64,
    security_qos: u64,
}

#[cfg(target_arch = "x86_64")]
fn report_file_map_failure(
    stage: nt_ntdll::loader::file_map_failure::FileMapFailureStage,
    status: u32,
) {
    if let Some(record) = nt_ntdll::loader::file_map_failure::record_failure(stage, status) {
        // SAFETY: the owned stack record remains mapped throughout synchronous debug capture.
        unsafe { crate::dbg_print_bytes(record.bytes().as_ptr(), record.bytes().len()) };
    }
}

#[cfg(target_arch = "x86_64")]
struct FileMapError {
    stage: nt_ntdll::loader::file_map_failure::FileMapFailureStage,
    status: u32,
}

/// `RtlpMapFile` (process.c:20): NtOpenFile(image) → NtCreateSection(SEC_IMAGE) → NtClose(file).
/// On success returns the SEC_IMAGE handle; a failure retains its stage for safe retry decisions.
///
/// # Safety
/// On-target; `image_file_name` a valid `UNICODE_STRING*`.
#[cfg(target_arch = "x86_64")]
unsafe fn rtlp_map_file(image_file_name: *const u8, attributes: u32) -> Result<u64, FileMapError> {
    let mut h_file: u64 = 0;
    let mut iosb: [u64; 2] = [0; 2];
    let oa = ObjectAttributes {
        length: core::mem::size_of::<ObjectAttributes>() as u32,
        _p0: 0,
        root_directory: 0,
        object_name: image_file_name as u64,
        // OBJ_CASE_INSENSITIVE (0x40) | OBJ_INHERIT (0x02) masked from attributes.
        attributes: attributes & (0x40 | 0x02),
        _p1: 0,
        security_descriptor: 0,
        security_qos: 0,
    };
    // NtOpenFile(&hFile, DesiredAccess, &OA, &IoStatusBlock, ShareAccess, OpenOptions).
    // SAFETY: on-target syscall; all pointers are valid stack locals / the caller's UNICODE_STRING.
    let st = unsafe {
        syscall6(
            SSN_NT_OPEN_FILE,
            core::ptr::addr_of_mut!(h_file) as u64,
            FILE_EXECUTE_READ,
            core::ptr::addr_of!(oa) as u64,
            core::ptr::addr_of_mut!(iosb) as u64,
            FILE_SHARE_READ_DELETE,
            FILE_OPEN_FLAGS,
        )
    } as u32;
    if (st as i32) < 0 {
        report_file_map_failure(
            nt_ntdll::loader::file_map_failure::FileMapFailureStage::Open,
            st,
        );
        return Err(FileMapError {
            stage: nt_ntdll::loader::file_map_failure::FileMapFailureStage::Open,
            status: st,
        });
    }
    // NtCreateSection(&Section, SECTION_ALL_ACCESS, OA=NULL, MaxSize=NULL, PAGE_EXECUTE, SEC_IMAGE,
    //                 hFile).
    // SAFETY: on-target syscall.
    let mut section = 0;
    let st = unsafe {
        syscall8(
            SSN_NT_CREATE_SECTION,
            core::ptr::addr_of_mut!(section) as u64,
            SECTION_ALL_ACCESS,
            0,
            0,
            PAGE_EXECUTE,
            SEC_IMAGE,
            h_file,
            0,
        )
    } as u32;
    // ZwClose(hFile).
    // SAFETY: on-target; 27 = NtClose.
    unsafe {
        syscall4(27, h_file, 0, 0, 0);
    }
    if (st as i32) < 0 {
        report_file_map_failure(
            nt_ntdll::loader::file_map_failure::FileMapFailureStage::CreateSection,
            st,
        );
        return Err(FileMapError {
            stage: nt_ntdll::loader::file_map_failure::FileMapFailureStage::CreateSection,
            status: st,
        });
    }
    Ok(section)
}

/// `RtlCreateUserProcess` (process.c:194) — create a process + its (suspended) initial thread from an
/// image path + a (normalized) `RTL_USER_PROCESS_PARAMETERS`. Fills the caller's
/// `RTL_USER_PROCESS_INFORMATION` (Length/ProcessHandle/ThreadHandle/ClientId/ImageInformation).
///
/// # Safety
/// On-target; `image_file_name` a valid `UNICODE_STRING*`; `process_parameters` a normalized params
/// block; `process_information` a writable `RTL_USER_PROCESS_INFORMATION` (≥ 0x60 bytes on x64).
#[cfg(target_arch = "x86_64")]
#[allow(clippy::too_many_arguments)]
pub unsafe fn rtl_create_user_process(
    image_file_name: *const u8,
    attributes: u32,
    process_parameters: *mut u8,
    _process_sd: u64,
    thread_sd: u64,
    parent_process: u64,
    inherit_handles: u8,
    debug_port: u64,
    exception_port: u64,
    process_information: *mut u8,
) -> u32 {
    if image_file_name.is_null() || process_information.is_null() {
        return 0xC000_000D; // STATUS_INVALID_PARAMETER
    }

    // --- RtlpMapFile: open the image + create its SEC_IMAGE section. ---
    // SAFETY: on-target.
    let h_section = match unsafe { rtlp_map_file(image_file_name, attributes) } {
        Ok(section) => section,
        Err(error) => return error.status,
    };

    // RTL_USER_PROCESS_INFORMATION x64 layout:
    //   Size@0x00 (already set by caller), ProcessHandle@0x08, ThreadHandle@0x10,
    //   ClientId@0x18 (16 bytes), ImageInformation@0x28 (SECTION_IMAGE_INFORMATION, 0x40 bytes).
    let pinfo = process_information;
    // SAFETY: pinfo is a valid RTL_USER_PROCESS_INFORMATION.
    let (ph_ptr, th_ptr, cid_ptr, imginfo_ptr) = unsafe {
        (
            pinfo.add(0x08) as *mut u64,
            pinfo.add(0x10) as *mut u64,
            pinfo.add(0x18) as *mut u64,
            pinfo.add(0x28),
        )
    };

    let parent = if parent_process != 0 {
        parent_process
    } else {
        NT_CURRENT_PROCESS
    };

    // --- NtCreateProcessEx(&ProcessHandle, PROCESS_ALL_ACCESS, OA=NULL, ParentProcess, Flags=0,
    //     SectionHandle, DebugPort, ExceptionPort, JobMemberLevel=0). ---
    // (ZwCreateProcess in process.c maps to NtCreateProcessEx=50, the imported stub — the executive's
    // SSN-50 arm reads these; 49's args are a prefix.)
    // SAFETY: forward the exact Windows x64 ABI to our canonical generated NtCreateProcessEx stub.
    // The naked stub preserves the compiler-built caller frame, including JobMemberLevel at the
    // fifth stack-argument slot, across both native seL4-Call and UnknownSyscall transports.
    let st = unsafe {
        nt_ntdll::trap_stubs::nt_create_process_ex(
            ph_ptr as u64,
            PROCESS_ALL_ACCESS,
            0,
            parent,
            if inherit_handles != 0 { 0x4 } else { 0 },
            h_section,
            debug_port,
            exception_port,
            0,
        )
    } as u32;
    if (st as i32) < 0 {
        // SAFETY: close the section on failure.
        unsafe { syscall4(27, h_section, 0, 0, 0) };
        return st;
    }

    // --- NtQuerySection(hSection, SectionImageInformation, &ImageInformation, size, NULL). ---
    // SAFETY: on-target; imginfo_ptr is a 0x40-byte slot in the caller's struct.
    let st = unsafe {
        syscall6(
            SSN_NT_QUERY_SECTION,
            h_section,
            SECTION_IMAGE_INFORMATION,
            imginfo_ptr as u64,
            0x40,
            0,
            0,
        )
    } as u32;
    if (st as i32) < 0 {
        // SAFETY: close both handles.
        unsafe {
            syscall4(27, core::ptr::read(ph_ptr), 0, 0, 0);
            syscall4(27, h_section, 0, 0, 0);
        }
        return st;
    }
    // SECTION_IMAGE_INFORMATION x64: TransferAddress@0x00, ZeroBits@0x08,
    // MaximumStackSize@0x10, CommittedStackSize@0x18, SubSystemType@0x20.
    // SAFETY: imginfo_ptr is the 0x40-byte structure written by NtQuerySection above.
    let (transfer, stack_zero_bits, max_stack, commit_stack, subsystem_type) = unsafe {
        (
            core::ptr::read_unaligned(imginfo_ptr as *const u64),
            core::ptr::read_unaligned(imginfo_ptr.add(0x08) as *const u32),
            core::ptr::read_unaligned(imginfo_ptr.add(0x10) as *const u64),
            core::ptr::read_unaligned(imginfo_ptr.add(0x18) as *const u64),
            core::ptr::read_unaligned(imginfo_ptr.add(0x20) as *const u32),
        )
    };

    // --- NtQueryInformationProcess(ProcessHandle, ProcessBasicInformation, &PBI, size, NULL). ---
    // PROCESS_BASIC_INFORMATION x64: ExitStatus@0, PebBaseAddress@0x08, ... (0x30 bytes).
    let mut pbi = [0u64; 6];
    // SAFETY: on-target; read the process handle the create wrote.
    let process_handle = unsafe { core::ptr::read(ph_ptr) };
    // SAFETY: on-target syscall.
    let st = unsafe {
        syscall6(
            SSN_NT_QUERY_INFORMATION_PROCESS,
            process_handle,
            PROCESS_BASIC_INFORMATION,
            pbi.as_mut_ptr() as u64,
            (pbi.len() * 8) as u64,
            0,
            0,
        )
    } as u32;
    if (st as i32) < 0 {
        // SAFETY: close both handles.
        unsafe {
            syscall4(27, process_handle, 0, 0, 0);
            syscall4(27, h_section, 0, 0, 0);
        }
        return st;
    }
    let peb_base = pbi[1]; // PebBaseAddress @ +0x08

    // --- RtlpInitEnvironment: write the environment + parameter block into the child + point
    //     Peb->ProcessParameters at it (process.c:68). ---
    // SAFETY: on-target; drives NtAllocate/NtWriteVirtualMemory in the child.
    let st = unsafe {
        rtlp_init_environment(process_handle, peb_base, subsystem_type, process_parameters)
    };
    if (st as i32) < 0 {
        // SAFETY: close both handles.
        unsafe {
            syscall4(27, process_handle, 0, 0, 0);
            syscall4(27, h_section, 0, 0, 0);
        }
        return st;
    }

    // --- RtlCreateUserThread(ProcessHandle, ThreadSD, CreateSuspended=TRUE, ..., TransferAddress,
    //     PebBaseAddress, &ThreadHandle, &ClientId). ---
    // SAFETY: on-target; th_ptr/cid_ptr are the caller's out-slots.
    let st = unsafe {
        create_thread_with_context(
            process_handle,
            thread_sd,
            1, // CreateSuspended = TRUE (process.c: the first thread is created suspended)
            stack_zero_bits,
            max_stack as usize,
            commit_stack as usize,
            |bytes, stack_base| {
                nt_thread_start::initialize_amd64_process_context(
                    bytes,
                    crate::user_thread_start::rtl_user_thread_start as *const () as u64,
                    transfer,
                    peb_base,
                    stack_base,
                )
            },
            th_ptr,
            cid_ptr,
        )
    } as u32;
    // ZwClose(hSection) (process.c:386) — regardless of thread-create success/failure it closes it.
    // SAFETY: on-target.
    unsafe { syscall4(27, h_section, 0, 0, 0) };
    if (st as i32) < 0 {
        // SAFETY: close the process handle on thread-create failure.
        unsafe { syscall4(27, process_handle, 0, 0, 0) };
        return st;
    }
    0 // STATUS_SUCCESS
}

/// `RtlpInitEnvironment` (process.c:68): allocate + write the environment block and the parameter
/// block into the child process, then point `Peb->ProcessParameters` at the written block.
///
/// # Safety
/// On-target; `process_handle` a valid child; `peb_base` the child PEB VA; `params` the caller's
/// (normalized) parameter block.
#[cfg(target_arch = "x86_64")]
unsafe fn rtlp_init_environment(
    process_handle: u64,
    peb_base: u64,
    subsystem_type: u32,
    params: *mut u8,
) -> u32 {
    if params.is_null() {
        return 0xC000_000D;
    }
    // Read Length @ +0x04, MaximumLength @ +0x00, Flags @ +0x08, and Environment @ +0x80.
    // SAFETY: params is a valid RTL_USER_PROCESS_PARAMETERS.
    let (max_len, length, flags, env_ptr) = unsafe {
        (
            core::ptr::read_unaligned(params as *const u32) as usize,
            core::ptr::read_unaligned(params.add(0x04) as *const u32) as usize,
            core::ptr::read_unaligned(
                params.add(nt_ntdll::rtl::process_params::OFF_FLAGS) as *const u32
            ),
            core::ptr::read_unaligned(params.add(0x80) as *const u64) as *const u16,
        )
    };

    if let Some(request) =
        nt_ntdll::rtl::process_launch::low_memory_reservation(subsystem_type, flags)
    {
        if let Err(status) = unsafe {
            nt_allocate_virtual_memory_in_process_raw(
                process_handle,
                request.base,
                request.size,
                0,
                request.allocation_type,
                request.protection,
            )
        } {
            return status;
        }
    }

    // Environment: measure + allocate in the child + write + rebase the params' Environment pointer.
    if !env_ptr.is_null() {
        // SAFETY: env_ptr is a double-NUL block.
        let env_units = unsafe { nt_ntdll::rtl::process_params::environment_units(env_ptr) };
        let env_bytes = env_units.len() * 2;
        if env_bytes != 0 {
            // SAFETY: allocate in the child.
            let base = match unsafe {
                nt_allocate_virtual_memory_in_process_raw(
                    process_handle,
                    0,
                    env_bytes,
                    0,
                    MEM_COMMIT,
                    PAGE_READWRITE,
                )
            } {
                Ok((base, _)) => base,
                Err(status) => return status,
            };
            // SAFETY: write the env block into the child.
            let st = unsafe {
                nt_write_virtual_memory(process_handle, base, env_units.as_ptr() as u64, env_bytes)
            };
            if (st as i32) < 0 {
                return st;
            }
            // ProcessParameters->Environment = base (in OUR copy, which we write below).
            // SAFETY: params + 0x80 is the Environment pointer.
            unsafe {
                let parameters = params as *mut nt_ntdll_layout::RtlUserProcessParameters;
                core::ptr::addr_of_mut!((*parameters).environment).write_unaligned(base);
                core::ptr::addr_of_mut!((*parameters).environment_size)
                    .write_unaligned(env_bytes as u64);
            };
        }
    }

    // Allocate the parameter block in the child + write `Length` bytes.
    // SAFETY: allocate MaximumLength bytes in the child.
    let param_base = match unsafe {
        nt_allocate_virtual_memory_in_process_raw(
            process_handle,
            0,
            max_len,
            0,
            MEM_COMMIT,
            PAGE_READWRITE,
        )
    } {
        Ok((base, _)) => base,
        Err(status) => return status,
    };
    // SAFETY: write the parameter block.
    let st = unsafe { nt_write_virtual_memory(process_handle, param_base, params as u64, length) };
    if (st as i32) < 0 {
        return st;
    }
    // Peb->ProcessParameters = param_base (PEB + 0x20 on x64).
    let mut base_local = param_base;
    // SAFETY: write the child PEB's ProcessParameters slot.
    let st = unsafe {
        nt_write_virtual_memory(
            process_handle,
            peb_base + 0x20,
            core::ptr::addr_of_mut!(base_local) as u64,
            8,
        )
    };
    if (st as i32) < 0 {
        return st;
    }
    0
}

/// `NtWriteVirtualMemory(ProcessHandle, BaseAddress, Buffer, NumberOfBytes, NULL)`.
///
/// # Safety
/// On-target syscall; `buffer` points at `bytes` valid source bytes.
#[cfg(target_arch = "x86_64")]
unsafe fn nt_write_virtual_memory(
    process_handle: u64,
    base: u64,
    buffer: u64,
    bytes: usize,
) -> u32 {
    // SAFETY: on-target syscall (277 = NtWriteVirtualMemory in the shared table).
    unsafe {
        syscall6(
            SSN_NT_WRITE_VIRTUAL_MEMORY_REAL,
            process_handle,
            base,
            buffer,
            bytes as u64,
            0,
            0,
        ) as u32
    }
}

/// `NtWriteVirtualMemory` SSN (shared table).
#[cfg(target_arch = "x86_64")]
const SSN_NT_WRITE_VIRTUAL_MEMORY_REAL: u32 = 287;

/// Suppress "unused" for the c_void alias on non-target hosts (the module is target-gated in use).
#[allow(dead_code)]
type _Unused = *mut c_void;
