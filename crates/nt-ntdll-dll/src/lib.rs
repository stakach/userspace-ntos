//! # `nt-ntdll-dll` — the PE32+ DLL wrapper (Step 4.0)
//!
//! This crate exists ONLY to EMIT our Rust ntdll as a loadable `ntdll.dll`. It is a thin `cdylib`
//! around the host-tested [`nt_ntdll`] rlib — all the real logic (the generated `Nt*` trap stubs, the
//! `Rtl*`/`Csr*`/`Dbg*`/`Ki*` surface, the loader engine) lives there and stays under `cargo test`.
//!
//! Its job here is three things the rlib can't do on its own:
//! 1. **Force-retain the exports.** The generated naked `Nt*` trap stubs (defined in
//!    [`nt_ntdll::trap_stubs`], exported under their real Windows names via `#[export_name]`) are
//!    unreferenced by anything else, so linker dead-code elimination would drop them. We anchor them
//!    with [`nt_ntdll::trap_stubs::TRAP_STUB_ADDRS`] (a `#[used]` fn-ptr array in the rlib) —
//!    referencing it here keeps the whole set in the DLL export directory.
//! 2. **Export `LdrpInitialize`** at a findable RVA — the entry the executive's spawn trampoline
//!    hands control to (Step 4.B). The body is the real orchestration seam; Step 4.B fleshes out the
//!    live `LoaderHost` on-target. For Step 4.0 it just has to EXIST in the export table.
//! 3. **Provide the no_std runtime bits** a `cdylib` needs with no CRT: a `#[panic_handler]` and
//!    `DllMain` (so there is no CRT `_DllMainCRTStartup` dependency).
//!
//! Built for `x86_64-pc-windows-gnullvm` (LLVM/lld, no mingw). Verified with `llvm-objdump`. NOT
//! wired into the boot — that is Step 4.A+.

#![no_std]
#![allow(internal_features)]
// Strong intrinsic-free CRT exports are provided by this DLL; the build omits
// `compiler-builtins-mem` so no competing symbol can be chosen at link time.

use core::alloc::{GlobalAlloc, Layout};
use core::ffi::c_void;

/// Step 4.0b — the `Rtl*` / `Ldr*` / `Dbg*` / CRT PE exports smss.exe imports (completes the export
/// table so smss's FULL ntdll import set resolves against our DLL). See [`exports`].
pub mod exports;

/// BATCH 4 — the raw SID/ACL/SECURITY_DESCRIPTOR ntdll security exports (advapi32's surface).
/// See [`security_exports`].
pub mod security_exports;

/// Private-namespace boundary descriptor construction and SID ownership.
pub mod boundary;

/// Process-local USER client procedure tables registered by the released user32.dll.
pub mod user_pfn;

/// Native performance counter wrappers used by the released kernel32.dll.
pub mod performance;

/// The released kernel32's precise NT system-time query.
pub mod system_time_precise;

/// Shared-data interrupt clock and native dynamic time-zone query.
pub mod time_exports;

/// Named PE export lookup used by the released WOW64 support libraries.
pub mod find_exported_routine;

/// Released loader ABI entries backed by the process module table or explicit failure.
pub mod loader_extra;

/// Writable ntdll loader entry table for released WOW64 bootstrap consumers.
pub mod loader_init_block;

/// Explicit unsupported entries declared as stubs by the reference source spec.
pub mod source_declared_stubs;

/// Bounds-checked CRT string helpers exported by the released DLL.
pub mod safe_strings;

/// Bounded CRT path composition and case conversions.
pub mod crt_path_case;

/// Bounded CRT integer conversions and UTF-16 64-bit integer parsers.
pub mod crt_integer;

/// No-CRT floating-point, formatting, scanning, and nonlocal state exports.
pub mod crt_math;
pub mod crt_printf_safe;
pub mod crt_scan;
pub mod crt_state;

/// Raw-array CRT sorting and binary search, plain and secure.
pub mod crt_sort;

/// Full DOS path names, the SearchPath/exe search strings and the search-path mode.
#[cfg(target_arch = "x86_64")]
pub mod rtl_search_path;

/// Environment blocks and the process's variables.
#[cfg(target_arch = "x86_64")]
pub mod environment_exports;

/// The loader's DLL search plan and the `Ldr*DllDirector*`/`LdrGetDllPath` exports.
#[cfg(target_arch = "x86_64")]
pub mod ldr_dll_search;

/// Intrusive dynamic hash-table ABI with process-heap-owned buckets.
pub mod hash_table;

/// UTF-8, system-time, and security-error compatibility entries.
pub mod misc_rtl_exports;

/// Growable unwind tables and extended x64 context operations.
pub mod context_function_exports;

/// Additional token, SID, and security helpers.
pub mod secure_memory;
#[cfg(target_arch = "x86_64")]
mod private_object_security;
mod security_sid_extra;

/// Remaining registry, heap, locale, and platform export ABI entries.
pub mod remaining_misc_exports;

/// Source-checked ALPC, WNF, CFG, heap flush, and fault-label ABI entries.
pub mod release_tail_exports;

/// Classic ETW: trace providers, sessions and notifications.
pub mod etw_classic_exports;

/// Query whether a process or thread handle names the caller.
pub mod current_process;

/// The intrusive red-black tree exports.
pub mod rtl_rb_tree;

/// Native architecture queries and WOW64 cross-process work-list ABI.
pub mod wow64;
#[cfg(target_arch = "x86_64")]
pub mod wow64_process;

/// The x64 ntdll thread entry used by the released kernel32.dll.
pub mod user_thread_start;

/// Extended processor-state feature query from the mapped NT shared-data page.
pub mod extended_features;

/// Process MUI overrides and the native NLS locale-file mapping used by kernelbase.
pub mod locale_exports;

/// Locale names and LCIDs.
pub mod locale_name_exports;

/// Preferred UI languages.
pub mod ui_language_exports;

/// UTF-16 normalization and IDN ABI entries used by the released kernelbase.
pub mod unicode_normalization;

/// The lock for ntdll's own process-wide state.
mod process_lock;

/// Process-local address waits backed by native thread-alert syscalls.
pub mod barrier;
pub mod srw_lock;
pub mod wait_address;

/// Wine-design thread pool: pools, work and simple callbacks, cleanup groups, instances.
pub mod threadpool;

/// Fail-closed Tp ABI entries awaiting native timer, wait, IO and ALPC ownership.
pub mod threadpool_queues;
pub mod threadpool_unavailable;

/// Windows x64 extended-context ABI over the currently supported legacy context.
pub mod extended_context;

/// Step 4.B — the on-target IN-PROCESS loader drive (real heap + import snap). See [`on_target`].
#[cfg(target_arch = "x86_64")]
pub mod on_target;

/// BATCH 42 — real x64 table-based SEH dispatch (the live raise → dispatch → language-handler →
/// unwind machinery over the pure `nt_ntdll::rtl::exception` core). See [`seh`].
#[cfg(target_arch = "x86_64")]
pub mod seh;
#[cfg(target_arch = "x86_64")]
mod debugger_stop;

/// The process heap and the heaps a program creates.
#[cfg(target_arch = "x86_64")]
mod process_heaps;
#[cfg(target_arch = "x86_64")]
pub(crate) use process_heaps::*;

/// The process-heap global allocator. Once [`LdrpInitialize`] installs the real heap, `alloc`/
/// `dealloc` route through it; before that (or if it OOMs) `alloc` returns null (honest failure, the
/// caller's alloc-error path handles it) rather than a fabricated pointer.
struct ProcessHeapAllocator;

// SAFETY: on-target, `alloc` returns either a valid pointer from the installed first-fit heap or
// null; `dealloc` frees a pointer the same heap handed out. Off-target it is a pure null-returning
// stub (no live allocation exists there). No fabricated pointers.
unsafe impl GlobalAlloc for ProcessHeapAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        #[cfg(target_arch = "x86_64")]
        {
            if layout.align() > nt_ntdll::heap::HEAP_ALIGN {
                return core::ptr::null_mut();
            }
            unsafe { process_heap_alloc(layout.size().max(1)) }
        }
        #[cfg(not(target_arch = "x86_64"))]
        {
            let _ = layout;
            core::ptr::null_mut()
        }
    }
    unsafe fn dealloc(&self, ptr: *mut u8, _layout: Layout) {
        #[cfg(target_arch = "x86_64")]
        {
            let _ = unsafe { process_heap_free(ptr) };
        }
        #[cfg(not(target_arch = "x86_64"))]
        {
            let _ = ptr;
        }
    }
}

#[global_allocator]
static ALLOCATOR: ProcessHeapAllocator = ProcessHeapAllocator;

/// Anchor the generated `Nt*` trap stubs so the linker retains them into the DLL export directory.
///
/// `TRAP_STUB_ADDRS` is `#[used]` in the rlib, but a `#[used]` static in a *dependency* rlib is only
/// kept if the dependency itself is pulled in. Taking its address here from the cdylib's root object
/// guarantees the linker walks it (and therefore every stub it points at). Marked `#[used]` again so
/// this reference itself is never optimized away.
#[used]
static KEEP_TRAP_STUBS: &[nt_ntdll::trap_stubs::TrapStubAddress] = nt_ntdll::trap_stubs::TRAP_STUB_ADDRS;

/// Anchor the Step-4.0b `Rtl*`/`Ldr*`/`Dbg*`/CRT exports (defined in [`exports`]) so the linker
/// retains them into the DLL export directory. Analogous to [`KEEP_TRAP_STUBS`]: it references
/// [`exports::EXPORT_ANCHOR_FN`] (a `#[used]` anchor fn that in turn address-of's all 61 exports),
/// so the whole graph survives DCE. Without this the non-`Nt*` exports (which nothing else in the
/// cdylib references) would be dropped.
#[used]
static KEEP_EXPORTS: unsafe extern "C" fn() = exports::EXPORT_ANCHOR_FN;

/// Anchor the BATCH-4 security exports (defined in [`security_exports`]) — same DCE-retention
/// pattern as [`KEEP_EXPORTS`].
#[used]
static KEEP_SECURITY_EXPORTS: unsafe extern "C" fn() = security_exports::SECURITY_EXPORT_ANCHOR_FN;

#[used]
static KEEP_BOUNDARY_EXPORTS: unsafe extern "C" fn() = boundary::BOUNDARY_EXPORT_ANCHOR_FN;

#[used]
static KEEP_USER_PFN_EXPORTS: unsafe extern "C" fn() = user_pfn::USER_PFN_EXPORT_ANCHOR_FN;

#[used]
static KEEP_PERFORMANCE_EXPORTS: unsafe extern "C" fn() = performance::PERFORMANCE_EXPORT_ANCHOR_FN;

#[used]
static KEEP_SRW_LOCK_EXPORTS: unsafe extern "C" fn() = srw_lock::srw_lock_export_anchor;
#[used]
static KEEP_UI_LANGUAGE_EXPORTS: unsafe extern "C" fn() =
    ui_language_exports::ui_language_export_anchor;
#[used]
static KEEP_LOCALE_NAME_EXPORTS: unsafe extern "C" fn() = locale_name_exports::locale_name_export_anchor;
#[used]
static KEEP_SECURE_MEMORY_EXPORTS: unsafe extern "C" fn() = secure_memory::secure_memory_export_anchor;
#[used]
static KEEP_BARRIER_EXPORTS: unsafe extern "C" fn() = barrier::barrier_export_anchor;

#[used]
static KEEP_WAIT_ADDRESS_EXPORTS: unsafe extern "C" fn() = wait_address::WAIT_ADDRESS_EXPORT_ANCHOR_FN;

#[used]
static KEEP_UNICODE_NORMALIZATION_EXPORTS: unsafe extern "C" fn() =
    unicode_normalization::UNICODE_NORMALIZATION_EXPORT_ANCHOR_FN;

#[used]
static KEEP_SYSTEM_TIME_PRECISE_EXPORTS: unsafe extern "C" fn() =
    system_time_precise::SYSTEM_TIME_PRECISE_EXPORT_ANCHOR_FN;

#[used]
static KEEP_TIME_EXPORTS: unsafe extern "C" fn() = time_exports::TIME_EXPORT_ANCHOR_FN;

#[used]
static KEEP_CONTEXT_FUNCTION_EXPORTS: unsafe extern "C" fn() =
    context_function_exports::CONTEXT_FUNCTION_EXPORT_ANCHOR_FN;

#[used]
static KEEP_REMAINING_MISC_EXPORTS: unsafe extern "C" fn() =
    remaining_misc_exports::REMAINING_MISC_EXPORT_ANCHOR_FN;

#[used]
static KEEP_RELEASE_TAIL_EXPORTS: unsafe extern "C" fn() =
    release_tail_exports::RELEASE_TAIL_EXPORT_ANCHOR_FN;

#[used]
static KEEP_FIND_EXPORTED_ROUTINE: unsafe extern "C" fn() =
    find_exported_routine::FIND_EXPORTED_ROUTINE_ANCHOR_FN;

#[used]
static KEEP_LOADER_EXTRA_EXPORTS: unsafe extern "C" fn() =
    loader_extra::LOADER_EXTRA_EXPORT_ANCHOR_FN;

#[used]
static KEEP_SOURCE_DECLARED_STUBS: unsafe extern "C" fn() =
    source_declared_stubs::SOURCE_STUB_EXPORT_ANCHOR_FN;

#[used]
static KEEP_SAFE_STRINGS: unsafe extern "C" fn() = safe_strings::SAFE_STRINGS_EXPORT_ANCHOR_FN;

#[used]
static KEEP_CURRENT_PROCESS: unsafe extern "C" fn() =
    current_process::CURRENT_PROCESS_EXPORT_ANCHOR_FN;

#[used]
static KEEP_RB_TREE_EXPORTS: unsafe extern "C" fn() = rtl_rb_tree::RB_TREE_EXPORT_ANCHOR_FN;

#[used]
static KEEP_USER_THREAD_START_EXPORTS: unsafe extern "C" fn() =
    user_thread_start::USER_THREAD_START_EXPORT_ANCHOR_FN;

#[used]
static KEEP_EXTENDED_FEATURES_EXPORTS: unsafe extern "C" fn() =
    extended_features::EXTENDED_FEATURES_EXPORT_ANCHOR_FN;

#[used]
static KEEP_EXTENDED_CONTEXT_EXPORTS: unsafe extern "C" fn() =
    extended_context::EXTENDED_CONTEXT_EXPORT_ANCHOR_FN;

/// Anchor private on-target entrypoints that are still discovered dynamically from ntdll exports.
#[used]
static KEEP_ON_TARGET_EXPORTS: unsafe extern "C" fn() = on_target::ON_TARGET_EXPORT_ANCHOR_FN;

/// The Step-4.A observable marker bytes, emitted via the `int 0x2d` DebugService (`PRINT`) the
/// kernel forwards to serial as `[dbg] ...` (see `project_smss_sec_image` +
/// `rust-micro/src/arch/x86_64/exceptions.rs`). Seeing this line in the boot log PROVES our Rust
/// ntdll executed IN smss's isolated VSpace and a trap reached the kernel.
///
/// Emit a NUL-free byte marker to the serial log via the `int 0x2d` DebugService (`PRINT`) the
/// kernel forwards (see `project_smss_sec_image`). The buffer MUST live on the STACK (an
/// already-mapped page): the kernel's PRINT handler reads `rcx` DIRECTLY from kernel mode, so a
/// not-yet-faulted `.rdata` page would #PF in the kernel. Pairs `int 0x2d; int3` (the kernel advances
/// RIP by 3 on resume).
///
/// # Safety
/// `msg`/`len` must describe a mapped, readable buffer (a stack local at the call site).
#[cfg(target_arch = "x86_64")]
#[inline(always)]
pub(crate) unsafe fn dbg_print_bytes(msg: *const u8, len: usize) {
    // SAFETY: msg/len describe a mapped stack buffer per the contract.
    unsafe {
        core::arch::asm!(
            "int 0x2d",
            "int3",
            in("eax") 1u32, // BREAKPOINT_PRINT
            in("rcx") msg,
            in("rdx") len,
            options(nostack, preserves_flags),
        );
    }
}

/// Initialize the current process from its PEB, or attach a thread to its existing loader state.
/// SystemArgument2 is reserved; it cannot select or replace the executable image.
///
/// # Safety
/// The current TEB/PEB and startup context must be readable. Fresh process initialization also
/// requires a mapped system-DLL image supplied in SystemArgument1. Issues in-process syscalls.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn LdrpInitialize(
    context: *mut c_void,
    ntdll_base: *mut c_void,
    system_argument2: *mut c_void,
) {
    #[cfg(target_arch = "x86_64")]
    {
        let peb: u64;
        unsafe {
            core::arch::asm!(
                "mov {}, gs:[0x60]",
                out(reg) peb,
                options(nostack, preserves_flags, readonly)
            )
        };
        let (image_base, loader_data) = if peb == 0 {
            (0, 0)
        } else {
            unsafe {
                (
                    core::ptr::read_unaligned((peb + 0x10) as *const u64),
                    core::ptr::read_unaligned((peb + 0x18) as *const u64),
                )
            }
        };
        let entry = nt_ntdll::loader::entry::select_loader_entry(
            peb,
            image_base,
            loader_data,
            ntdll_base as u64,
            system_argument2 as u64,
        );
        let entry = match entry {
            Ok(entry) => entry,
            Err(error) => {
                let status = match error {
                    nt_ntdll::loader::entry::LoaderEntryError::MissingImage => 0xC000_007B,
                    _ => nt_ntdll::STATUS_INVALID_PARAMETER,
                };
                unsafe { exports::rtl_raise_status(status) };
                return;
            }
        };
        let image_base = match entry {
            nt_ntdll::loader::entry::LoaderEntry::InitializeThread => {
                let status = unsafe { on_target::ldr_initialize_thread() };
                if status != 0 {
                    unsafe { exports::rtl_raise_status(status) };
                }
                unsafe { wow64_process::enter(context) };
                return;
            }
            nt_ntdll::loader::entry::LoaderEntry::InitializeProcess { image_base } => image_base,
        };
        loader_init_block::install(ntdll_base as usize);
        unsafe {
            reset_process_heap_state_for_new_process();
            on_target::reset_process_runtime_state_for_new_process();
        }
        // Retain the startup marker while identifying the actual process. Several service
        // children can initialize concurrently, so adjacency to a spawn line is not ownership.
        let process_id: u64;
        unsafe {
            core::arch::asm!(
                "mov {}, gs:[0x40]",
                out(reg) process_id,
                options(nostack, preserves_flags, readonly)
            );
        }
        let loader_start_tick = unsafe { core::arch::x86_64::_rdtsc() };
        let mut marker = [0u8; 128];
        let prefix = b"nt-ntdll: Step 4.B in-process loader drive (LdrpInit) pid=0x";
        marker[..prefix.len()].copy_from_slice(prefix);
        let mut marker_len = write_u64_hex(&mut marker, prefix.len(), process_id);
        marker[marker_len..marker_len + 7].copy_from_slice(b" tsc=0x");
        marker_len = write_u64_hex(&mut marker, marker_len + 7, loader_start_tick);
        // SAFETY: on-target, marker is a mapped stack buffer.
        unsafe { dbg_print_bytes(marker.as_ptr(), marker_len) };

        // Sample after the start marker so serial output is not charged to the loader drive.
        let loader_start_qpc = on_target::loader_phase_qpc_100ns();
        let ntdll = ntdll_base as u64;
        {
            // Initialize the process heap, imports, loader lists and attach notifications.
            // SAFETY: on-target; both are mapped PE images in this VSpace.
            let res = unsafe { on_target::ldrp_drive(image_base, ntdll, context as u64) };
            let loader_end_qpc = on_target::loader_phase_qpc_100ns();

            #[cfg(feature = "rtl_work_item_probe")]
            {
                // The opt-in live probe runs only in smss and only after releasing its loader lock.
                unsafe { on_target::run_rtl_queue_work_item_probe_if_smss() };
            }
            #[cfg(feature = "rtl_timer_probe")]
            {
                // The timer probe uses the same hosted async worker but exercises deadline wakeup.
                unsafe { on_target::run_rtl_timer_probe_if_smss() };
            }
            #[cfg(feature = "rtl_wait_probe")]
            {
                // The wait probe verifies object wake, callback dispatch, and only-once teardown.
                unsafe { on_target::run_rtl_wait_probe_if_smss() };
            }

            // (4) Report the snap result: "snap N/M spot=0x..." (built on the STACK). N=resolved,
            // M=resolved+missing, spot = the first written IAT value (proves it points into our ntdll).
            let mut buf = [0u8; 224];
            let mut n = 0usize;
            let put = |buf: &mut [u8; 224], n: &mut usize, b: &[u8]| {
                for &c in b {
                    if *n < buf.len() {
                        buf[*n] = c;
                        *n += 1;
                    }
                }
            };
            put(&mut buf, &mut n, b"nt-ntdll: snap resolved=");
            n = write_u32_dec(&mut buf, n, res.resolved);
            put(&mut buf, &mut n, b" missing=");
            n = write_u32_dec(&mut buf, n, res.missing);
            put(&mut buf, &mut n, b" spot=0x");
            n = write_u64_hex(&mut buf, n, res.spot_iat_value);
            put(&mut buf, &mut n, b" pid=0x");
            n = write_u64_hex(&mut buf, n, process_id);
            put(&mut buf, &mut n, b" tsc=0x");
            n = write_u64_hex(&mut buf, n, unsafe { core::arch::x86_64::_rdtsc() });
            if let (Some(start), Some(end)) = (loader_start_qpc, loader_end_qpc) {
                put(&mut buf, &mut n, b" qpc-start=0x");
                n = write_u64_hex(&mut buf, n, start);
                put(&mut buf, &mut n, b" qpc-end=0x");
                n = write_u64_hex(&mut buf, n, end);
            } else {
                put(&mut buf, &mut n, b" qpc=unavailable");
            }
            // SAFETY: on-target, buf is a mapped stack buffer.
            unsafe { dbg_print_bytes(buf.as_ptr(), n) };
        }
        if wow64_process::is_wow64() {
            // SAFETY: the first thread, after its 64-bit initialization and without a lock.
            unsafe {
                if let Err(status) = wow64_process::initialize() {
                    exports::rtl_raise_status(status);
                }
                wow64_process::enter(context);
            }
        }
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        let _ = (ntdll_base, system_argument2);
    }
    core::hint::black_box(context);
}

/// Append `v` as decimal into `buf[n..]`; return the new length. Stack-only (no alloc).
#[cfg(target_arch = "x86_64")]
pub(crate) fn write_u32_dec<const N: usize>(buf: &mut [u8; N], mut n: usize, v: u32) -> usize {
    if v == 0 {
        if n < buf.len() {
            buf[n] = b'0';
            n += 1;
        }
        return n;
    }
    let mut digits = [0u8; 10];
    let mut d = 0;
    let mut x = v;
    while x > 0 {
        digits[d] = b'0' + (x % 10) as u8;
        d += 1;
        x /= 10;
    }
    while d > 0 {
        d -= 1;
        if n < buf.len() {
            buf[n] = digits[d];
            n += 1;
        }
    }
    n
}

/// Append `v` as 16-hex-digit into `buf[n..]`; return the new length. Stack-only (no alloc).
#[cfg(target_arch = "x86_64")]
pub(crate) fn write_u64_hex<const N: usize>(buf: &mut [u8; N], mut n: usize, v: u64) -> usize {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for i in (0..16).rev() {
        let nib = ((v >> (i * 4)) & 0xf) as usize;
        if n < buf.len() {
            buf[n] = HEX[nib];
            n += 1;
        }
    }
    n
}

/// `DllMainCRTStartup` — the DLL entry point the PE loader calls. Normally the CRT supplies this
/// (it runs static initializers then calls `DllMain`); with no CRT we provide it ourselves. It just
/// forwards to [`DllMain`]. This is the PE's `AddressOfEntryPoint`.
///
/// # Safety
/// Called by the PE loader with the standard DLL-entry arguments.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn DllMainCRTStartup(
    module: *mut c_void,
    reason: u32,
    reserved: *mut c_void,
) -> i32 {
    // SAFETY: forwarding the loader-supplied arguments to our own no-op DllMain.
    unsafe { DllMain(module, reason, reserved) }
}

/// `DllMain` — publishes the loaded ntdll base and bootstrap entries on process attach.
///
/// # Safety
/// The standard `DllMain` contract; reports success after local data publication.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn DllMain(
    module: *mut c_void,
    reason: u32,
    _reserved: *mut c_void,
) -> i32 {
    if reason == 1 {
        loader_init_block::install(module as usize);
    }
    1 // TRUE
}

// ---------------------------------------------------------------------------------------------
// C-runtime intrinsics normally supplied by mingw's msvcrt. We drop the mingw import libs
// (no CRT), provide strong memory exports above, and supply the `fma`/`fmaf` symbols referenced
// by `libm`'s float traits. The math fallbacks compute the unfused result.
/// `fma` — fused multiply-add fallback (unfused). Linker-required; not on a live path at Step 4.0.
///
/// # Safety
/// A pure math fallback with no memory effects.
#[unsafe(no_mangle)]
pub extern "C" fn fma(x: f64, y: f64, z: f64) -> f64 {
    x * y + z
}

/// `fmaf` — 32-bit fused multiply-add fallback (unfused). Linker-required; not on a live path.
///
/// # Safety
/// A pure math fallback with no memory effects.
#[unsafe(no_mangle)]
pub extern "C" fn fmaf(x: f32, y: f32, z: f32) -> f32 {
    x * y + z
}

/// no_std panic handler (abort). ntdll must never unwind through a `panic!`.
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {
        core::hint::spin_loop();
    }
}
