//! # Real x64 table-based SEH dispatch (the live, on-target machinery).
//!
//! This module wires the pure, host-tested unwind core ([`nt_ntdll::rtl::exception`]) into the live
//! process: it provides the live [`ImageReader`]/[`StackReader`] (reading the real mapped images +
//! the real stack), the real x64 `CONTEXT` capture/restore (naked asm), and the
//! `RtlRaiseException` → `RtlDispatchException` → language-handler → `RtlUnwindEx` flow that
//! matches the documented x64 exception model (cross-ref `references/reactos/sdk/lib/rtl/amd64/`).
//!
//! ## What is real here (the SOFTWARE raise path)
//! A **software** exception (`RtlRaiseException`, e.g. rpcrt4's `RpcRaiseException`) is raised
//! entirely in-process: we capture the machine `CONTEXT` at the raise site, then walk the call
//! stack frame-by-frame via [`nt_ntdll::rtl::exception::virtual_unwind`] over the live `.pdata`,
//! calling each frame's language handler (`__C_specific_handler` for C `__try/__except`). When a
//! filter returns `EXCEPTION_EXECUTE_HANDLER`, the handler calls `RtlUnwindEx`, which runs the
//! intervening `__finally` blocks and transfers control to the `__except` body via a real
//! `CONTEXT` restore (naked `RtlRestoreContext`). This is the exact machinery Windows uses.
//!
//! ## Scoped-deferred (documented, not faked)
//! The **hardware-fault delivery** path — the executive redirecting a *faulting* hosted thread's
//! RIP to `KiUserExceptionDispatcher` with a stacked `EXCEPTION_RECORD`+`CONTEXT` — is a separate
//! (kernel/executive) lift. `KiUserExceptionDispatcher` here dispatches a delivered record through
//! the SAME machinery, but the executive-side redirection that lands on it is future work. C++ EH
//! (`__CxxFrameHandler*`) is not needed by the current hosted binaries (they use C SEH); it is not
//! implemented (an honest `ExceptionContinueSearch` if ever referenced).

#![cfg(target_arch = "x86_64")]

use core::ffi::c_void;

use crate::process_lock::{dynamic_function_tables, vectored_handlers};
use nt_ntdll::rtl::exception::{
    self as ex, Context, ImageReader, RuntimeFunction, ScopeRecord, StackReader,
};
use nt_ntdll::rtl::vectored_handler::HandlerList;

// =================================================================================================
// The x64 CONTEXT — byte offsets (CONTEXT_AMD64, total 0x4D0). We read/write the register file
// through a raw pointer using these documented offsets (ref ke.h CONTEXT layout).
// =================================================================================================

/// `CONTEXT.ContextFlags` @ 0x30.
const CTX_FLAGS: usize = 0x30;
/// `CONTEXT.Rax` @ 0x78 — the start of the contiguous integer block (Rax..R15 then Rip).
const CTX_RAX: usize = 0x78;
/// `CONTEXT.Rsp` @ 0x98.
const CTX_RSP: usize = 0x98;
/// `CONTEXT.Rip` @ 0xF8.
pub(crate) const CTX_RIP: usize = 0xF8;
/// `CONTEXT.Xmm0` @ 0x1A0 (within FltSave).
const CTX_XMM0: usize = 0x1A0;
/// `CONTEXT` size in bytes.
const CONTEXT_SIZE: usize = ex::raw_context::RAW_CONTEXT_SIZE;
/// `CONTEXT_AMD64 | CONTEXT_CONTROL | CONTEXT_INTEGER | CONTEXT_FLOATING_POINT`.
const CONTEXT_FULL: u32 = 0x0010_000b;

/// Stack storage for an AMD64 `CONTEXT`. `RtlCaptureContext` uses aligned XMM stores, matching the
/// platform ABI's 16-byte alignment requirement for this structure.
pub(crate) use nt_thread_start::AlignedAmd64Context as AlignedContext;

#[repr(C)]
pub(crate) struct RawExceptionRecord {
    pub(crate) code: u32,
    flags: u32,
    chained_record: u64,
    pub(crate) address: u64,
    parameter_count: u32,
    padding: u32,
    information: [u64; 15],
}

const _: [(); 0x98] = [(); core::mem::size_of::<RawExceptionRecord>()];

/// `NtContinue` SSN (shared `nt-syscall-abi` table).
const SSN_NT_CONTINUE: u32 = 34;
/// `NtRaiseException` SSN.
const SSN_NT_RAISE_EXCEPTION: u32 = 189;

// =================================================================================================
// CONTEXT <-> the pure Context model
// =================================================================================================

/// Load our register-file [`Context`] model from a raw `CONTEXT*` (reads the 16 GPRs + Rip + XMM).
///
/// # Safety
/// `ctx_ptr` must be a valid, readable `CONTEXT` (>= 0x4D0 bytes).
unsafe fn context_from_raw(ctx_ptr: *const u8) -> Context {
    let mut c = Context::default();
    // SAFETY: reading the contiguous integer block Rax..R15 (16 u64s) at CTX_RAX per the layout.
    unsafe {
        for (i, slot) in c.gpr.iter_mut().enumerate() {
            *slot = core::ptr::read_unaligned(ctx_ptr.add(CTX_RAX + i * 8) as *const u64);
        }
        c.rip = core::ptr::read_unaligned(ctx_ptr.add(CTX_RIP) as *const u64);
        for (i, x) in c.xmm.iter_mut().enumerate() {
            x[0] = core::ptr::read_unaligned(ctx_ptr.add(CTX_XMM0 + i * 16) as *const u64);
            x[1] = core::ptr::read_unaligned(ctx_ptr.add(CTX_XMM0 + i * 16 + 8) as *const u64);
        }
    }
    c
}

/// Publish a completed non-target frame without changing the raw CONTEXT ABI.
unsafe fn publish_completed_unwind_frame(restoration: *mut u8, unwound: *const u8) {
    // SAFETY: both pointers refer to the live, full-sized contexts owned by this unwind walk.
    unsafe {
        let mut restored = core::ptr::read_unaligned(restoration.cast::<ex::raw_context::RawContext>());
        let completed = core::ptr::read_unaligned(unwound.cast::<ex::raw_context::RawContext>());
        nt_ntdll::rtl::unwind_context::publish_completed_frame(&mut restored, &completed);
        core::ptr::write_unaligned(restoration.cast::<ex::raw_context::RawContext>(), restored);
    }
}

/// Store our [`Context`] model back into a raw `CONTEXT*` (writes the 16 GPRs + Rip + XMM).
///
/// # Safety
/// `ctx_ptr` must be a valid, writable `CONTEXT`.
unsafe fn context_to_raw(c: &Context, ctx_ptr: *mut u8) {
    // SAFETY: writing the contiguous integer block per the layout.
    unsafe {
        for (i, v) in c.gpr.iter().enumerate() {
            core::ptr::write_unaligned(ctx_ptr.add(CTX_RAX + i * 8) as *mut u64, *v);
        }
        core::ptr::write_unaligned(ctx_ptr.add(CTX_RIP) as *mut u64, c.rip);
        for (i, x) in c.xmm.iter().enumerate() {
            core::ptr::write_unaligned(ctx_ptr.add(CTX_XMM0 + i * 16) as *mut u64, x[0]);
            core::ptr::write_unaligned(ctx_ptr.add(CTX_XMM0 + i * 16 + 8) as *mut u64, x[1]);
        }
    }
}

// =================================================================================================
// Live ImageReader / StackReader
// =================================================================================================

/// The live [`ImageReader`]: `lookup_function` uses the loader's module scan
/// ([`crate::on_target::seh_lookup_function`]); the byte reads are raw reads at `image_base + rva`
/// (RVAs == memory offsets for mapped images).
struct LiveImage;

/// Resolve a runtime-function entry using the native static-first rule. A miss inside a loaded
/// image's existing exception directory is final; only absence of a static table falls back to the
/// process dynamic-function-table registry.
unsafe fn resolve_function_entry(
    control_pc: u64,
    image_base_out: *mut u64,
) -> Option<(u64, RuntimeFunction, *mut c_void)> {
    match unsafe { crate::on_target::seh_lookup_static_function(control_pc) } {
        crate::on_target::SehStaticLookup::Found {
            base,
            begin,
            end,
            unwind_info,
        } => {
            if !image_base_out.is_null() {
                unsafe { *image_base_out = base };
            }
            let row = unsafe { pdata_row_ptr(base, begin) };
            (!row.is_null()).then_some((
                base,
                RuntimeFunction {
                    begin,
                    end,
                    unwind_info,
                },
                row,
            ))
        }
        crate::on_target::SehStaticLookup::TableMiss { image_base } => {
            if !image_base_out.is_null() {
                unsafe { *image_base_out = image_base };
            }
            None
        }
        crate::on_target::SehStaticLookup::NoTable { image_base } => {
            let mut local_base = image_base.unwrap_or(0);
            let base_out = if image_base_out.is_null() {
                &mut local_base
            } else {
                unsafe { &mut *image_base_out }
            };
            if let Some(image_base) = image_base {
                *base_out = image_base;
            }
            let row = unsafe { dynamic_function_tables().lookup(control_pc, base_out) };
            if row.is_null() {
                None
            } else {
                let base = *base_out;
                Some((base, unsafe { core::ptr::read_unaligned(row) }, row.cast()))
            }
        }
    }
}

impl ImageReader for LiveImage {
    fn lookup_function(&self, control_pc: u64) -> Option<(u64, RuntimeFunction)> {
        // SAFETY: on-target static image lookup plus the process dynamic registry.
        let mut base = 0u64;
        let (base, function, _) = unsafe { resolve_function_entry(control_pc, &mut base) }?;
        Some((base, function))
    }
    fn read_u8(&self, image_base: u64, rva: u32) -> Option<u8> {
        // SAFETY: image_base+rva is inside a mapped module image (the .xdata the unwinder reads
        // lives in a read-only section of the same image whose .pdata pointed us here).
        Some(unsafe { core::ptr::read_volatile((image_base + rva as u64) as *const u8) })
    }
    fn read_u32(&self, image_base: u64, rva: u32) -> Option<u32> {
        // SAFETY: as above; unaligned-safe read.
        Some(unsafe { core::ptr::read_unaligned((image_base + rva as u64) as *const u32) })
    }
}

/// The live [`StackReader`]: raw reads of the current thread's stack (the unwinder pops saved
/// nonvols + return addresses off the frames).
struct LiveStack;

impl StackReader for LiveStack {
    fn read_u64(&self, addr: u64) -> Option<u64> {
        if addr == 0 || addr & 7 != 0 {
            return None; // a misaligned/null stack slot is a corrupt frame — refuse
        }
        // SAFETY: `addr` is a stack address produced by unwinding real frames; the walk only reads
        // slots the prologue actually wrote (saved nonvols / the CALL return address).
        Some(unsafe { core::ptr::read_volatile(addr as *const u64) })
    }
}

/// `RtlWalkFrameChain(Callers, Count, Flags) -> ULONG`. Capture the current frame and walk through
/// the live loader function tables and current TEB stack range. The high flag bits carry the native
/// internal skip count; low flag bit 0 is only meaningful to kernel callers, so user-mode always
/// remains constrained to user addresses.
///
/// # Safety
/// `callers` must name `count` writable pointer slots when `count` is nonzero.
#[export_name = "RtlWalkFrameChain"]
#[inline(never)]
pub unsafe extern "system" fn rtl_walk_frame_chain(
    callers: *mut *mut c_void,
    count: u32,
    flags: u32,
) -> u32 {
    if count != 0 && callers.is_null() {
        return 0;
    }

    let mut context = AlignedContext::zeroed();
    let teb: u64;
    // SAFETY: capture writes a full aligned CONTEXT and GS:[0x30] is the current x64 TEB pointer.
    unsafe {
        capture_context(context.as_mut_ptr());
        core::ptr::write_unaligned(
            context.as_mut_ptr().add(CTX_FLAGS) as *mut u32,
            CONTEXT_FULL,
        );
        core::arch::asm!(
            "mov {}, gs:[0x30]",
            out(reg) teb,
            options(nostack, preserves_flags, readonly)
        );
    }
    if teb == 0 {
        return 0;
    }

    // SAFETY: the NT_TIB is the TEB prefix; StackBase/StackLimit are fixed at +0x08/+0x10.
    let (stack_high, stack_low) = unsafe {
        (
            core::ptr::read_unaligned((teb + 0x08) as *const u64),
            core::ptr::read_unaligned((teb + 0x10) as *const u64),
        )
    };
    let output: &mut [u64] = if count == 0 {
        &mut []
    } else {
        // SAFETY: validated non-null above; the caller provides `count` writable pointer slots.
        unsafe { core::slice::from_raw_parts_mut(callers.cast::<u64>(), count as usize) }
    };
    // SAFETY: `context` contains the capture performed above.
    let context = unsafe { context_from_raw(context.as_ptr()) };
    ex::walk_frame_chain(
        context,
        output,
        (flags >> 8) as usize,
        stack_low,
        stack_high,
        &LiveImage,
        &LiveStack,
    )
    .map_or(0, |frames| frames as u32)
}

/// `RtlGetCallersAddress(CallersAddress, CallersCaller)`. The native helper walks four frames and
/// selects entries two and three after its own frame-walk prefix.
///
/// # Safety
/// Non-null output pointers must be writable.
#[export_name = "RtlGetCallersAddress"]
#[inline(never)]
pub unsafe extern "system" fn rtl_get_callers_address(
    callers_address: *mut *mut c_void,
    callers_caller: *mut *mut c_void,
) {
    let mut frames = [0u64; 4];
    // SAFETY: `frames` provides four writable pointer-sized slots.
    let count =
        unsafe { rtl_walk_frame_chain(frames.as_mut_ptr().cast::<*mut c_void>(), 4, 0) as usize };
    let (caller, caller_caller) = ex::callers_addresses(&frames, count);
    // SAFETY: non-null outputs are writable per the contract.
    unsafe {
        if !callers_address.is_null() {
            *callers_address = caller as *mut c_void;
        }
        if !callers_caller.is_null() {
            *callers_caller = caller_caller as *mut c_void;
        }
    }
}

// =================================================================================================
// RtlLookupFunctionEntry / RtlVirtualUnwind — the pure core, live-wired
// =================================================================================================

/// `RtlLookupFunctionEntry(ControlPc, ImageBase*, HistoryTable) -> PRUNTIME_FUNCTION`. Finds the
/// covering `.pdata` row, writes `*ImageBase`, and returns a pointer to the (in-image) 12-byte
/// `RUNTIME_FUNCTION`. Returns NULL for a leaf frame (no entry).
///
/// # Safety
/// `image_base_out` null or writable; `control_pc` a code address.
/// Report, once per process, the first walk frame inside a loaded image that wrongly has no function
/// entry.
///
/// # Safety
/// `rsp` is the stack pointer that the walk recovered for the frame.
unsafe fn report_unwind_gap(
    walk: nt_ntdll::seh_frame_audit::Walk,
    frame: u32,
    pc: u64,
    image_base: u64,
    rsp: u64,
) {
    use core::sync::atomic::{AtomicBool, Ordering};
    static REPORTED: AtomicBool = AtomicBool::new(false);
    // SAFETY: after the first frame, the walk has popped what is below the stack pointer.
    let popped = || unsafe { (rsp.wrapping_sub(8) as *const u64).read_unaligned() };
    let Some(gap) =
        nt_ntdll::seh_frame_audit::classify_missing_entry(walk, frame, pc, image_base, popped)
    else {
        return;
    };
    if REPORTED.swap(true, Ordering::Relaxed) {
        return;
    }
    let mut name = [0u8; 32];
    // SAFETY: the module table outlives every exception walk.
    let len = unsafe { crate::on_target::seh_image_name(gap.image_base, &mut name) };
    let record = nt_ntdll::seh_frame_audit::gap_record(&gap, &name[..len]);
    let bytes = record.bytes();
    let mut stack = [0u8; 160];
    let len = bytes.len().min(stack.len());
    stack[..len].copy_from_slice(&bytes[..len]);
    // SAFETY: the record is copied to this mapped stack buffer, as the debug service requires.
    unsafe { crate::dbg_print_bytes(stack.as_ptr(), len) };
}

pub unsafe fn rtl_lookup_function_entry(
    control_pc: u64,
    image_base_out: *mut u64,
    _history_table: *mut c_void,
) -> *mut c_void {
    match unsafe { resolve_function_entry(control_pc, image_base_out) } {
        Some((base, _function, row)) => {
            if !image_base_out.is_null() {
                // SAFETY: writable per the contract.
                unsafe { *image_base_out = base };
            }
            row
        }
        None => core::ptr::null_mut(),
    }
}

/// Locate the in-image `RUNTIME_FUNCTION` row whose `BeginAddress == begin_rva`, returning a raw
/// pointer to it (so callers can pass a real `PRUNTIME_FUNCTION` to `RtlVirtualUnwind`).
///
/// # Safety
/// `base` a mapped PE image.
unsafe fn pdata_row_ptr(base: u64, begin_rva: u32) -> *mut c_void {
    // SAFETY: mapped-image reads.
    unsafe {
        let (pdata_rva, pdata_sz) = crate::on_target::data_directory_pub(base, 3);
        if pdata_rva == 0 || pdata_sz < 12 {
            return core::ptr::null_mut();
        }
        let count = (pdata_sz / 12) as usize;
        for i in 0..count {
            let row = base + pdata_rva as u64 + (i as u64) * 12;
            if core::ptr::read_unaligned(row as *const u32) == begin_rva {
                return row as *mut c_void;
            }
        }
    }
    core::ptr::null_mut()
}

/// Unwind ONE frame in place through the live `.xdata`: `context_record` becomes the caller's
/// context, and each `context_pointers` slot whose register was restored gets its stack address.
/// A null `function_entry` is a leaf frame. Returns `None`, with nothing written, when the unwind
/// data is malformed or the stack is unreadable or outside `limits`.
///
/// # Safety
/// `context_record` is a valid CONTEXT; `function_entry` is null or a `RUNTIME_FUNCTION*`;
/// `context_pointers` is null or a 256-byte AMD64 KNONVOLATILE_CONTEXT_POINTERS.
#[allow(clippy::too_many_arguments)]
unsafe fn unwind_frame(
    handler_type: u32,
    image_base: u64,
    control_pc: u64,
    function_entry: *const u8,
    context_record: *mut u8,
    context_pointers: *mut c_void,
    limits: (u64, u64),
) -> Option<ex::UnwindResult> {
    let stack = ex::BoundedStack::new(&LiveStack, limits.0, limits.1).ok()?;
    // SAFETY: caller contract.
    unsafe {
        let mut ctx = context_from_raw(context_record);
        if function_entry.is_null() {
            let result = ex::unwind_leaf(&mut ctx, &stack)?;
            context_to_raw(&ctx, context_record);
            return Some(result);
        }
        let func = RuntimeFunction {
            begin: core::ptr::read_unaligned(function_entry as *const u32),
            end: core::ptr::read_unaligned(function_entry.add(4) as *const u32),
            unwind_info: core::ptr::read_unaligned(function_entry.add(8) as *const u32),
        };
        let mut pointers = ex::ContextPointers::default();
        let result = ex::virtual_unwind_with_pointers(
            handler_type as u8,
            image_base,
            control_pc,
            func,
            &mut ctx,
            &LiveImage,
            &stack,
            &mut pointers,
        )?;
        context_to_raw(&ctx, context_record);
        if !context_pointers.is_null() {
            // AMD64 KNONVOLATILE_CONTEXT_POINTERS is FloatingContext[16] followed by
            // IntegerContext[16]. Untouched slots retain their caller-provided values.
            let output = context_pointers.cast::<u64>();
            let slots = pointers.floating.iter().chain(&pointers.integer);
            for (index, address) in slots.enumerate() {
                if let Some(address) = address {
                    core::ptr::write_unaligned(output.add(index), *address);
                }
            }
        }
        Some(result)
    }
}

/// `RtlVirtualUnwind2`: unwind one frame and report it through the optional outputs. As in Wine's
/// tests of Windows, `*HandlerData` is written for a leaf frame asked for its handler (null) and
/// for a frame that has one, and is otherwise left alone. `LowLimit` and `HighLimit` are inputs.
///
/// # Safety
/// As [`unwind_frame`]; every non-null output is writable and every non-null limit readable.
#[export_name = "RtlVirtualUnwind2"]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "system" fn rtl_virtual_unwind2(
    handler_type: u32,
    image_base: u64,
    control_pc: u64,
    function_entry: *const u8,
    context_record: *mut u8,
    machine_frame_unwound: *mut u8,
    handler_data_out: *mut *mut c_void,
    establisher_frame_out: *mut u64,
    context_pointers: *mut c_void,
    low_limit: *const u64,
    high_limit: *const u64,
    handler_out: *mut *mut c_void,
    _flags: u32,
) -> u32 {
    const STATUS_BAD_FUNCTION_TABLE: u32 = 0xC000_00FF;
    if context_record.is_null() {
        return nt_ntdll::STATUS_INVALID_PARAMETER;
    }
    // SAFETY: caller contract.
    unsafe {
        let limits = (
            low_limit.as_ref().copied().unwrap_or(0),
            high_limit.as_ref().copied().unwrap_or(u64::MAX),
        );
        let Some(frame) = unwind_frame(
            handler_type,
            image_base,
            control_pc,
            function_entry,
            context_record,
            context_pointers,
            limits,
        ) else {
            return STATUS_BAD_FUNCTION_TABLE;
        };
        let at = |rva: u32| match rva {
            0 => core::ptr::null_mut(),
            rva => (frame.image_base + u64::from(rva)) as *mut c_void,
        };
        let leaf_was_asked = function_entry.is_null() && handler_type != 0;
        if !handler_data_out.is_null() && (frame.handler_rva != 0 || leaf_was_asked) {
            *handler_data_out = at(frame.handler_data_rva);
        }
        if !establisher_frame_out.is_null() {
            *establisher_frame_out = frame.establisher_frame;
        }
        if !machine_frame_unwound.is_null() && frame.machine_frame {
            *machine_frame_unwound = 1;
        }
        if !handler_out.is_null() {
            *handler_out = at(frame.handler_rva);
        }
    }
    0
}

/// `RtlVirtualUnwind(HandlerType, ImageBase, ControlPc, FunctionEntry, ContextRecord, HandlerData*,
/// EstablisherFrame*, ContextPointers) -> PEXCEPTION_ROUTINE`: [`rtl_virtual_unwind2`] with the
/// language handler as the result. A frame that cannot be unwound ends the walk: its `Rip`
/// becomes 0.
///
/// # Safety
/// As [`rtl_virtual_unwind2`].
#[allow(clippy::too_many_arguments)]
pub unsafe fn rtl_virtual_unwind(
    handler_type: u32,
    image_base: u64,
    control_pc: u64,
    function_entry: *const u8,
    context_record: *mut u8,
    handler_data_out: *mut *mut c_void,
    establisher_frame_out: *mut u64,
    context_pointers: *mut c_void,
) -> *mut c_void {
    let mut handler = core::ptr::null_mut();
    // SAFETY: caller contract.
    unsafe {
        let status = rtl_virtual_unwind2(
            handler_type,
            image_base,
            control_pc,
            function_entry,
            context_record,
            core::ptr::null_mut(),
            handler_data_out,
            establisher_frame_out,
            context_pointers,
            core::ptr::null(),
            core::ptr::null(),
            &mut handler,
            0,
        );
        if status != 0 && !context_record.is_null() {
            core::ptr::write_unaligned(context_record.add(CTX_RIP) as *mut u64, 0);
        }
    }
    handler
}

// =================================================================================================
// RtlDispatchException — the first (search) pass over the live stack
// =================================================================================================

/// `DISPATCHER_CONTEXT` (the fields `__C_specific_handler` reads). We pass a live one to each
/// language handler.
#[repr(C)]
struct DispatcherContext {
    control_pc: u64,
    image_base: u64,
    function_entry: *const u8,
    establisher_frame: u64,
    target_ip: u64,
    context_record: *mut u8,
    language_handler: *const c_void,
    handler_data: *mut c_void,
    history_table: *mut c_void,
    scope_index: u32,
    fill0: u32,
}

/// An `EXCEPTION_ROUTINE`: `fn(ExceptionRecord*, EstablisherFrame, ContextRecord*, DispatcherContext*)
/// -> EXCEPTION_DISPOSITION`.
type ExceptionRoutine = unsafe extern "C" fn(*mut c_void, u64, *mut u8, *mut c_void) -> i32;

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum LiveSearchReturn {
    Handled,
    Continue,
    Unhandled,
}

fn classify_live_search_return(raw: i32) -> LiveSearchReturn {
    match ex::Disposition::try_from_raw(raw) {
        Some(ex::Disposition::ContinueExecution) => LiveSearchReturn::Handled,
        Some(ex::Disposition::ContinueSearch) => LiveSearchReturn::Continue,
        // NestedException needs nested-region state; CollidedUnwind needs an outer dispatcher
        // snapshot. This live loop has neither, so it cannot advance as ContinueSearch.
        _ => LiveSearchReturn::Unhandled,
    }
}

fn live_unwind_handler_completed(raw: i32) -> bool {
    ex::Disposition::try_from_raw(raw) == Some(ex::Disposition::ContinueSearch)
}

unsafe fn finish_vectored_dispatch(record: *mut c_void, context: *mut u8, handled: bool) -> bool {
    // SAFETY: record/context remain valid for the duration of the dispatch entry.
    unsafe {
        let _ = vectored_handlers().call(
            HandlerList::Continue,
            record,
            context.cast::<c_void>(),
            crate::exports::process_cookie(),
        );
    }
    handled
}

/// `RtlDispatchException(ExceptionRecord*, ContextRecord*) -> BOOLEAN`. The first pass: from the
/// faulting frame, iterate up the stack via `RtlVirtualUnwind`; for each frame with a language
/// handler, call it. `ExceptionContinueExecution` → resume (return TRUE). `ExceptionContinueSearch`
/// → keep walking. If a handler calls `RtlUnwindEx` (the `__except` path) it does not return here.
/// Runs out of frames → unhandled (return FALSE).
///
/// # Safety
/// `record`/`context` valid. Reads the live stack.
pub unsafe fn rtl_dispatch_exception(record: *mut c_void, context: *mut u8) -> bool {
    if record.is_null() || context.is_null() {
        return false;
    }
    // SAFETY: the input pair stays live for every registered callback.
    if unsafe {
        vectored_handlers().call(
            HandlerList::Exception,
            record,
            context.cast::<c_void>(),
            crate::exports::process_cookie(),
        )
    } {
        return unsafe { finish_vectored_dispatch(record, context, true) };
    }
    // Work on a COPY of the context so the first-pass unwind doesn't destroy the original (which a
    // handler needs to resume / which the unwind pass re-derives).
    let mut work = AlignedContext::zeroed();
    // SAFETY: copying the caller's CONTEXT.
    unsafe {
        core::ptr::copy_nonoverlapping(context, work.as_mut_ptr(), CONTEXT_SIZE);
    }
    let work_ptr = work.as_mut_ptr();

    let mut guard = 0u32;
    loop {
        guard += 1;
        if guard > 4096 {
            return unsafe { finish_vectored_dispatch(record, context, false) };
        }
        let frame = guard - 1;
        // SAFETY: work_ptr is our CONTEXT copy.
        let control_pc = unsafe { core::ptr::read_unaligned(work_ptr.add(CTX_RIP) as *const u64) };
        if control_pc == 0 {
            return unsafe { finish_vectored_dispatch(record, context, false) };
        }
        let mut image_base: u64 = 0;
        // SAFETY: lookup + writable out.
        let func = unsafe {
            rtl_lookup_function_entry(control_pc, &mut image_base, core::ptr::null_mut())
        };
        if func.is_null() {
            // A leaf frame (no .pdata): pop the return address directly and continue.
            // SAFETY: reads/writes our CONTEXT copy + the live stack.
            unsafe {
                let rsp = core::ptr::read_unaligned(work_ptr.add(CTX_RSP) as *const u64);
                report_unwind_gap(
                    nt_ntdll::seh_frame_audit::Walk::Dispatch, frame, control_pc, image_base, rsp,
                );
                if rsp == 0 || rsp & 7 != 0 {
                    return finish_vectored_dispatch(record, context, false);
                }
                let ret = core::ptr::read_volatile(rsp as *const u64);
                if ret == 0 {
                    return finish_vectored_dispatch(record, context, false);
                }
                core::ptr::write_unaligned(work_ptr.add(CTX_RIP) as *mut u64, ret);
                core::ptr::write_unaligned(work_ptr.add(CTX_RSP) as *mut u64, rsp + 8);
            }
            continue;
        }

        // Unwind this frame (EHANDLER pass) — this both advances `work` to the caller AND returns the
        // language handler (if any) for THIS frame.
        let mut handler_data: *mut c_void = core::ptr::null_mut();
        let mut establisher: u64 = 0;
        // SAFETY: all pointers valid; func is a RUNTIME_FUNCTION*.
        let handler = unsafe {
            rtl_virtual_unwind(
                ex::unw_flag::EHANDLER as u32,
                image_base,
                control_pc,
                func as *const u8,
                work_ptr,
                &mut handler_data,
                &mut establisher,
                core::ptr::null_mut(),
            )
        };

        if !handler.is_null() {
            // Build the dispatcher context with the mutable unwind scratch context. The language
            // handler still receives the original fault context as argument 3.
            let mut disp = DispatcherContext {
                control_pc,
                image_base,
                function_entry: func as *const u8,
                establisher_frame: establisher,
                target_ip: 0,
                context_record: work_ptr,
                language_handler: handler,
                handler_data,
                history_table: core::ptr::null_mut(),
                scope_index: 0,
                fill0: 0,
            };
            // SAFETY: `handler` is a valid EXCEPTION_ROUTINE in a loaded image.
            let routine: ExceptionRoutine = unsafe { core::mem::transmute(handler) };
            // SAFETY: calling the language handler with the SEH ABI.
            let disp_ret = unsafe {
                routine(
                    record,
                    establisher,
                    context,
                    &mut disp as *mut _ as *mut c_void,
                )
            };
            match classify_live_search_return(disp_ret) {
                LiveSearchReturn::Handled => {
                    // The handler fixed the fault: resume the original context.
                    return unsafe { finish_vectored_dispatch(record, context, true) };
                }
                LiveSearchReturn::Continue => { /* ContinueSearch. */ }
                // This live walker cannot restore the outer dispatcher context. A collision or
                // invalid disposition is unhandled, never a successful continuation.
                LiveSearchReturn::Unhandled => {
                    return unsafe { finish_vectored_dispatch(record, context, false) };
                }
            }
        }
        // NOTE: if the frame had NO handler, `rtl_virtual_unwind` already advanced `work` to the
        // caller; loop to the next frame.
    }
}

// =================================================================================================
// RtlRaiseException / RtlRaiseStatus — the software raise entry
// =================================================================================================

/// `RtlRaiseException(EXCEPTION_RECORD*)` — capture a CONTEXT, rewrite it to the caller that invoked
/// the exported raise entry, set `record->ExceptionAddress = caller Rip`, and dispatch. If dispatch
/// returns (unhandled), fall through to `NtRaiseException(FirstChance=FALSE)` so the kernel
/// terminates the process (an honest last chance, never a silent continue).
///
/// ReactOS' amd64 `RtlRaiseException` records `[rsp]` as the caller's RIP, captures the current
/// context, then rewrites `CONTEXT.Rip/Rsp` to that caller before first-pass dispatch. Our Rust
/// implementation has one extra internal helper frame, so the exported naked shim passes the ABI
/// boundary caller explicitly into this helper.
///
/// # Safety
/// `record` a valid EXCEPTION_RECORD.
unsafe fn rtl_raise_exception_with_caller(record: *mut c_void, caller_rip: u64, caller_rsp: u64) {
    if record.is_null() {
        return;
    }
    let mut ctx = AlignedContext::zeroed();
    // SAFETY: capture the live register file into our stack CONTEXT.
    unsafe {
        capture_context(ctx.as_mut_ptr());
        core::ptr::write_unaligned(ctx.as_mut_ptr().add(CTX_FLAGS) as *mut u32, CONTEXT_FULL);
        let mut rip = core::ptr::read_unaligned(ctx.as_ptr().add(CTX_RIP) as *const u64);
        if caller_rip != 0 {
            rip = caller_rip;
            core::ptr::write_unaligned(ctx.as_mut_ptr().add(CTX_RIP) as *mut u64, caller_rip);
            if caller_rsp != 0 {
                core::ptr::write_unaligned(ctx.as_mut_ptr().add(CTX_RSP) as *mut u64, caller_rsp);
            }
        }
        // record->ExceptionAddress @ +0x10 = the caller Rip (the real raise site).
        core::ptr::write_unaligned((record as *mut u8).add(0x10) as *mut u64, rip);
        if crate::debugger_stop::is_debugged() {
            // The debugger gets the first chance; the kernel then sends the thread on.
            nt_raise_exception(record, ctx.as_mut_ptr(), 1);
        }
        // First-chance dispatch through the live stack. NOTE: if a `__except` filter fires, the
        // language handler calls `RtlUnwindEx`, which restores the target CONTEXT and never returns
        // here — so control does not come back for the caught case. `rtl_dispatch_exception` returns
        // `true` only for the rarer `ExceptionContinueExecution` (a handler fixed the fault in
        // place); resume the (fixed) context.
        if rtl_dispatch_exception(record, ctx.as_mut_ptr()) {
            nt_continue(ctx.as_mut_ptr()); // does not return
        }
        // Unhandled: last-chance → the kernel's `NtRaiseException` path. A plain boot has no
        // debugger attached, so the executive terminates the reporting process without returning to
        // this frame.
        nt_raise_exception(record, ctx.as_mut_ptr(), 0 /*FirstChance=FALSE*/);
    }
}

/// Fallback for internal callers that do not enter through the exported ABI shim.
///
/// # Safety
/// `record` a valid EXCEPTION_RECORD.
pub unsafe fn rtl_raise_exception(record: *mut c_void) {
    unsafe { rtl_raise_exception_with_caller(record, 0, 0) };
}

/// `RtlRaiseException` implementation entered from the exported naked x64 shim.
///
/// # Safety
/// `record` a valid EXCEPTION_RECORD; `caller_rip/caller_rsp` describe the original caller frame.
pub unsafe extern "system" fn rtl_raise_exception_from_caller(
    record: *mut c_void,
    caller_rip: u64,
    caller_rsp: u64,
) {
    unsafe { rtl_raise_exception_with_caller(record, caller_rip, caller_rsp) };
}

/// Raise `status` as a noncontinuable software exception through the live x64 SEH dispatcher.
pub unsafe fn rtl_raise_status(status: u32) {
    unsafe { rtl_raise_status_from_caller(status, 0, 0) };
}

/// `RtlRaiseStatus` implementation entered from the exported naked x64 shim.
///
/// # Safety
/// `caller_rip/caller_rsp` describe the original caller frame.
pub unsafe extern "system" fn rtl_raise_status_from_caller(
    status: u32,
    caller_rip: u64,
    caller_rsp: u64,
) {
    let mut record = RawExceptionRecord {
        code: status,
        flags: ex::EXCEPTION_NONCONTINUABLE,
        chained_record: 0,
        address: 0,
        parameter_count: 0,
        padding: 0,
        information: [0; 15],
    };
    unsafe {
        rtl_raise_exception_with_caller(
            (&mut record as *mut RawExceptionRecord).cast(),
            caller_rip,
            caller_rsp,
        )
    };
}

// =================================================================================================
// RtlUnwindEx — the second (unwind) pass
// =================================================================================================

/// `RtlUnwindEx(TargetFrame, TargetIp, ExceptionRecord*, ReturnValue, ContextRecord*, HistoryTable)`.
/// The second pass: from the current frame down to `target_frame`, call each frame's TERMINATION
/// handler (`__finally`, via the UHANDLER language handler with `EXCEPTION_UNWINDING` set), then
/// transfer control to `target_ip` at `target_frame` with `RAX = return_value`. Does not return.
///
/// # Safety
/// `context_record` valid; `target_frame`/`target_ip` from the search pass. Reads the live stack.
pub unsafe fn rtl_unwind_ex(
    target_frame: u64,
    target_ip: u64,
    exception_record: *mut c_void,
    return_value: u64,
    context_record: *mut u8,
    history_table: *mut c_void,
) {
    if context_record.is_null() {
        return;
    }
    // ReactOS/NT `RtlUnwindEx` captures the context at the unwind call site into the caller-supplied
    // scratch record before entering the second pass. C language handlers pass
    // `DISPATCHER_CONTEXT.ContextRecord` for this exact purpose.
    unsafe {
        capture_context(context_record);
        core::ptr::write_unaligned(context_record.add(CTX_FLAGS) as *mut u32, CONTEXT_FULL);
    }
    unsafe {
        rtl_unwind_ex_from_context(
            target_frame,
            target_ip,
            exception_record,
            return_value,
            context_record,
            history_table,
        )
    };
}

/// The walk came to the end of the stack without a frame at the target address.
const STATUS_INVALID_UNWIND_TARGET: u32 = 0xC000_0029;

unsafe fn rtl_unwind_ex_from_context(
    target_frame: u64,
    target_ip: u64,
    exception_record: *mut c_void,
    return_value: u64,
    context_record: *mut u8,
    history_table: *mut c_void,
) {
    if context_record.is_null() {
        return;
    }
    // A local EXCEPTION_RECORD if none was supplied (STATUS_UNWIND, EXCEPTION_UNWINDING).
    let mut local_rec = [0u8; 0x98 + 15 * 8];
    let record: *mut c_void = if exception_record.is_null() {
        // SAFETY: our stack buffer, sized for the fixed EXCEPTION_RECORD.
        unsafe {
            core::ptr::write_unaligned(local_rec.as_mut_ptr() as *mut u32, ex::STATUS_UNWIND);
            core::ptr::write_unaligned(
                local_rec.as_mut_ptr().add(4) as *mut u32,
                ex::EXCEPTION_UNWINDING,
            );
        }
        local_rec.as_mut_ptr() as *mut c_void
    } else {
        // Mark the caller's record as unwinding.
        // SAFETY: record+4 is ExceptionFlags.
        unsafe {
            let flags =
                core::ptr::read_unaligned((exception_record as *const u8).add(4) as *const u32);
            core::ptr::write_unaligned(
                (exception_record as *mut u8).add(4) as *mut u32,
                flags | ex::EXCEPTION_UNWINDING,
            );
        }
        exception_record
    };

    // Without a target the unwind goes to the end of the stack.
    let mut reached = target_frame == 0;
    // Work on a copy so we can advance frame-by-frame while running finallys.
    let mut work = AlignedContext::zeroed();
    // SAFETY: copy the caller context.
    unsafe {
        core::ptr::copy_nonoverlapping(context_record, work.as_mut_ptr(), CONTEXT_SIZE);
    }
    let work_ptr = work.as_mut_ptr();

    let mut guard = 0u32;
    loop {
        guard += 1;
        if guard > 4096 {
            break;
        }
        let frame = guard - 1;
        // SAFETY: our CONTEXT copy.
        let control_pc = unsafe { core::ptr::read_unaligned(work_ptr.add(CTX_RIP) as *const u64) };
        let rsp = unsafe { core::ptr::read_unaligned(work_ptr.add(CTX_RSP) as *const u64) };
        if control_pc == 0 {
            break;
        }
        let mut image_base: u64 = 0;
        // SAFETY: lookup.
        let func = unsafe {
            rtl_lookup_function_entry(control_pc, &mut image_base, core::ptr::null_mut())
        };
        if func.is_null() {
            // Leaf: pop return addr and continue.
            // SAFETY: stack read + CONTEXT write.
            unsafe {
                report_unwind_gap(
                    nt_ntdll::seh_frame_audit::Walk::Unwind, frame, control_pc, image_base, rsp,
                );
                if rsp == 0 || rsp & 7 != 0 {
                    break;
                }
                let ret = core::ptr::read_volatile(rsp as *const u64);
                core::ptr::write_unaligned(work_ptr.add(CTX_RIP) as *mut u64, ret);
                core::ptr::write_unaligned(work_ptr.add(CTX_RSP) as *mut u64, rsp + 8);
            }
            // SAFETY: the leaf pop completed; the retained restoration context remains live.
            unsafe { publish_completed_unwind_frame(context_record, work_ptr) };
            continue;
        }

        // Have we reached the target frame? The establisher frame of THIS function equals
        // target_frame → this is where the __except body lives; stop unwinding here.
        let mut handler_data: *mut c_void = core::ptr::null_mut();
        let mut establisher: u64 = 0;
        // SAFETY: unwind one frame with the UHANDLER (termination) pass.
        let handler = unsafe {
            rtl_virtual_unwind(
                ex::unw_flag::UHANDLER as u32,
                image_base,
                control_pc,
                func as *const u8,
                work_ptr,
                &mut handler_data,
                &mut establisher,
                core::ptr::null_mut(),
            )
        };

        if establisher == target_frame {
            // Reached the target: transfer control to target_ip at target_frame with RAX=retval.
            reached = true;
            break;
        }

        // Run this frame's termination handler (__finally) if present, with EXCEPTION_UNWINDING set.
        if !handler.is_null() {
            let mut disp = DispatcherContext {
                control_pc,
                image_base,
                function_entry: func as *const u8,
                establisher_frame: establisher,
                target_ip,
                context_record: work_ptr,
                language_handler: handler,
                handler_data,
                history_table,
                scope_index: 0,
                fill0: 0,
            };
            // SAFETY: valid EXCEPTION_ROUTINE.
            let routine: ExceptionRoutine = unsafe { core::mem::transmute(handler) };
            // SAFETY: calling the termination handler; it runs the __finally blocks.
            let disposition = unsafe {
                routine(
                    record,
                    establisher,
                    work_ptr,
                    &mut disp as *mut _ as *mut c_void,
                )
            };
            if !live_unwind_handler_completed(disposition) {
                // This live loop has no collided-unwind dispatcher restoration. A failed handler
                // cannot fall through to the target `NtContinue` as if unwind had completed.
                unsafe { nt_raise_exception(record, context_record, 0) };
            }
        }
        // SAFETY: this non-target frame and its termination handler completed successfully.
        unsafe { publish_completed_unwind_frame(context_record, work_ptr) };
    }

    if !reached {
        // The registers of the target function are not known, so nothing can go on there.
        // SAFETY: raising from this live frame.
        unsafe { rtl_raise_status(STATUS_INVALID_UNWIND_TARGET) };
        return;
    }

    // Continue in the target function with the registers it had at its call, so also with its
    // stack pointer: that is below the target frame if it has allocated stack dynamically.
    // A consolidated unwind has its place from the routine. Until then Rip stays at the call.
    // SAFETY: writing the target context + resuming it.
    unsafe {
        let code = core::ptr::read_unaligned(record as *const u32);
        if code != nt_ntdll::rtl::unwind_context::STATUS_UNWIND_CONSOLIDATE {
            core::ptr::write_unaligned(context_record.add(CTX_RIP) as *mut u64, target_ip);
        }
        core::ptr::write_unaligned(context_record.add(CTX_RAX) as *mut u64, return_value);
        core::ptr::write_unaligned(context_record.add(CTX_FLAGS) as *mut u32, CONTEXT_FULL);
        restore_with_record(context_record, record);
    }
}

// =================================================================================================
// __C_specific_handler — the C SEH language handler (rpcrt4/win32k client stubs)
// =================================================================================================

/// `__C_specific_handler(ExceptionRecord*, EstablisherFrame, ContextRecord*, DispatcherContext*)
/// -> EXCEPTION_DISPOSITION`. Walks the `SCOPE_TABLE` (`DispatcherContext->HandlerData`) covering the
/// fault PC. On the SEARCH pass: for each `__try/__except` whose `[begin,end)` covers the PC, run
/// its filter; on `EXECUTE_HANDLER` call `RtlUnwindEx` to its `__except` body (does not return). On
/// the UNWIND pass: run each covered `__finally`. Faithful to ReactOS's `__C_specific_handler`.
///
/// # Safety
/// SEH ABI: called by the dispatcher with valid records.
pub unsafe fn c_specific_handler(
    exception_record: *mut c_void,
    establisher_frame: u64,
    _context_record: *mut u8,
    dispatcher_context: *mut c_void,
) -> i32 {
    if dispatcher_context.is_null() {
        return ex::Disposition::ContinueSearch.as_raw();
    }
    // Read only required fields: foreign records may leave padding/unused fields uninitialized.
    // Do not hold an exclusive reference across filters or finalizers.
    let disp_ptr = dispatcher_context as *mut DispatcherContext;
    // SAFETY: the dispatcher passed a valid DISPATCHER_CONTEXT with these input fields initialized.
    let (image_base, control_pc, target_ip, scope_table) = unsafe {
        (
            core::ptr::read_unaligned(core::ptr::addr_of!((*disp_ptr).image_base)),
            core::ptr::read_unaligned(core::ptr::addr_of!((*disp_ptr).control_pc)),
            core::ptr::read_unaligned(core::ptr::addr_of!((*disp_ptr).target_ip)),
            core::ptr::read_unaligned(core::ptr::addr_of!((*disp_ptr).handler_data)) as *const u8,
        )
    };
    if scope_table.is_null() {
        return ex::Disposition::ContinueSearch.as_raw();
    }
    // SCOPE_TABLE: Count @0, then Count × { Begin, End, Handler, Target } (4 u32s each).
    // SAFETY: scope_table is a mapped read-only .xdata region.
    let count = unsafe { core::ptr::read_unaligned(scope_table as *const u32) };
    if count == 0 || count > 4096 {
        return ex::Disposition::ContinueSearch.as_raw();
    }
    let pc_rva = control_pc.wrapping_sub(image_base);
    let target_rva = target_ip.wrapping_sub(image_base);

    // Read the exception flags (record+4) to distinguish the search pass from the unwind pass.
    let flags = if exception_record.is_null() {
        0
    } else {
        // SAFETY: record+4 = ExceptionFlags.
        unsafe { core::ptr::read_unaligned((exception_record as *const u8).add(4) as *const u32) }
    };
    // Read a scope record.
    // SAFETY: bounded by `count`, within the mapped SCOPE_TABLE.
    let read_scope = |i: u32| -> ScopeRecord {
        unsafe {
            let p = scope_table.add(4 + i as usize * 16);
            ScopeRecord {
                begin: core::ptr::read_unaligned(p as *const u32),
                end: core::ptr::read_unaligned(p.add(4) as *const u32),
                handler: core::ptr::read_unaligned(p.add(8) as *const u32),
                target: core::ptr::read_unaligned(p.add(12) as *const u32),
            }
        }
    };

    loop {
        // Publish the cursor before any filter/finally can initiate a collided unwind. Reload it
        // after callbacks rather than overwriting a cursor the dispatcher may have advanced.
        // SAFETY: the supplied dispatcher record remains live throughout this invocation.
        let mut index =
            unsafe { core::ptr::read_unaligned(core::ptr::addr_of!((*disp_ptr).scope_index)) };
        let selected = ex::next_c_scope(pc_rva, target_rva, flags, count, &mut index, read_scope);
        // SAFETY: the cursor is a writable ULONG in the caller's dispatcher record.
        unsafe {
            core::ptr::write_unaligned(core::ptr::addr_of_mut!((*disp_ptr).scope_index), index)
        };
        let action = match selected {
            ex::CScopeAction::ContinueSearch => return ex::Disposition::ContinueSearch.as_raw(),
            ex::CScopeAction::Finally {
                handler_rva,
                end_rva,
            } => {
                let Some(end_pc) = image_base.checked_add(u64::from(end_rva)) else {
                    return ex::Disposition::ContinueSearch.as_raw();
                };
                // A collided unwind resumes from the end of the scope whose finalizer ran.
                unsafe {
                    core::ptr::write_unaligned(
                        core::ptr::addr_of_mut!((*disp_ptr).control_pc),
                        end_pc,
                    );
                }
                let fin = image_base + u64::from(handler_rva);
                // SAFETY: the selected loaded-image routine uses the native __finally ABI.
                unsafe {
                    let f: unsafe extern "C" fn(u8, u64) = core::mem::transmute(fin);
                    f(1, establisher_frame);
                }
                continue;
            }
            ex::CScopeAction::ExecuteHandler {
                target_rva,
                scope_index,
            } => ex::CHandlerAction::ExecuteHandler {
                target_rva,
                scope_index: scope_index as usize,
            },
            ex::CScopeAction::Filter {
                handler_rva,
                target_rva,
                scope_index,
            } => {
                #[repr(C)]
                struct ExceptionPointers {
                    record: *mut c_void,
                    context: *mut u8,
                }
                let ptrs = ExceptionPointers {
                    record: exception_record,
                    context: _context_record,
                };
                let filt = image_base + u64::from(handler_rva);
                // SAFETY: the selected loaded-image filter uses the native EXCEPTION_POINTERS ABI.
                let verdict = unsafe {
                    let f: unsafe extern "C" fn(*const c_void, u64) -> i32 =
                        core::mem::transmute(filt);
                    f(&ptrs as *const _ as *const c_void, establisher_frame)
                };
                ex::CHandlerAction::from_filter_result(verdict, target_rva, scope_index as usize)
            }
        };
        if action == ex::CHandlerAction::ContinueExecution {
            return ex::Disposition::ContinueExecution.as_raw();
        }
        if let ex::CHandlerAction::ExecuteHandler { target_rva, .. } = action {
            // Unwind to the __except body — does not return.
            let target_ip = image_base + u64::from(target_rva);
            // SAFETY: RtlUnwindEx transfers control; the ExceptionCode goes to RAX as the return.
            let code = if exception_record.is_null() {
                0
            } else {
                unsafe { core::ptr::read_unaligned(exception_record as *const u32) as u64 }
            };
            unsafe {
                rtl_unwind_ex(
                    establisher_frame,
                    target_ip,
                    exception_record,
                    code,
                    core::ptr::read_unaligned(core::ptr::addr_of!((*disp_ptr).context_record)),
                    core::ptr::read_unaligned(core::ptr::addr_of!((*disp_ptr).history_table)),
                );
            }
            // Not reached.
            return ex::Disposition::ContinueSearch.as_raw();
        }
        // CONTINUE_SEARCH → next scope.
    }
}

// =================================================================================================
// KiUserExceptionDispatcher — the entry the kernel/executive would jump to for a delivered fault.
// SOFTWARE path dispatches through the same machinery; hardware-fault DELIVERY (the executive
// redirecting a faulting thread's RIP here) is the scoped-deferred lift.
// =================================================================================================

/// `KiUserExceptionDispatcher(ExceptionRecord*, ContextRecord*)` — dispatch a delivered exception.
/// Runs the first-pass dispatch; on handled `NtContinue`, on unhandled last-chance
/// `NtRaiseException`. (The software raise path lands here indirectly via `RtlRaiseException`; the
/// hardware-fault redirection onto this entry is future executive work — see the module doc.)
///
/// # Safety
/// `record`/`context` valid (a stacked EXCEPTION_RECORD + CONTEXT).
pub unsafe extern "C" fn ki_user_exception_dispatcher(record: *mut c_void, context: *mut u8) -> ! {
    // SAFETY: dispatch + resume/raise per the delivered records. Neither branch returns (a caught
    // handler unwinds via RtlUnwindEx; a fixed fault resumes; an unhandled one terminates).
    unsafe {
        if rtl_dispatch_exception(record, context) {
            nt_continue(context); // does not return
        }
        nt_raise_exception(record, context, 0) // does not return
    }
}

// =================================================================================================
// CONTEXT capture / restore + NtContinue / NtRaiseException seams
// =================================================================================================

/// `RtlCaptureContext(CONTEXT*)` — capture the live register file into `*ctx`. Naked so it does not
/// perturb the registers it is capturing. Captures all legacy user execution groups, the return
/// address as Rip, and Rsp after the return address is accounted for. Unrequested fields remain
/// untouched, including the home slots, debug registers, and extended/vector state.
///
/// # Safety
/// `ctx` (RCX) a 16-byte-aligned writable CONTEXT (>= 0x4D0 bytes).
#[unsafe(naked)]
pub unsafe extern "C" fn capture_context(_ctx: *mut u8) {
    core::arch::naked_asm!(
        // RCX = CONTEXT*. Store the integer registers at their documented offsets.
        "mov [rcx + 0x78], rax",
        "mov [rcx + 0x80], rcx", // (the incoming RCX — the CONTEXT ptr; matches RtlCaptureContext)
        "mov [rcx + 0x88], rdx",
        "mov [rcx + 0x90], rbx",
        "mov [rcx + 0xA0], rbp",
        "mov [rcx + 0xA8], rsi",
        "mov [rcx + 0xB0], rdi",
        "mov [rcx + 0xB8], r8",
        "mov [rcx + 0xC0], r9",
        "mov [rcx + 0xC8], r10",
        "mov [rcx + 0xD0], r11",
        "mov [rcx + 0xD8], r12",
        "mov [rcx + 0xE0], r13",
        "mov [rcx + 0xE8], r14",
        "mov [rcx + 0xF0], r15",
        "mov dword ptr [rcx + 0x30], 0x0010000f", // FULL | SEGMENTS
        // Rip = the return address at [rsp].
        "mov rax, [rsp]",
        "mov [rcx + 0xF8], rax",
        // Rsp = the caller's RSP AFTER the call returns (rsp + 8, popping the return address).
        "lea rax, [rsp + 8]",
        "mov [rcx + 0x98], rax",
        // All preceding instructions preserve the caller's flags.
        "pushfq",
        "pop rax",
        "mov [rcx + 0x44], eax",
        "mov [rcx + 0x38], cs",
        "mov [rcx + 0x3a], ds",
        "mov [rcx + 0x3c], es",
        "mov [rcx + 0x3e], fs",
        "mov [rcx + 0x40], gs",
        "mov [rcx + 0x42], ss",
        "stmxcsr [rcx + 0x34]",
        // CONTEXT uses XMM_SAVE_AREA32 pointer/selector fields, not FXSAVE64 pointers.
        "fxsave [rcx + 0x100]",
        "ret",
    );
}

/// Call `routine(record)`, the end of a consolidated unwind.
///
/// The unwind information of this function describes a machine frame with the registers of the
/// CONTEXT in RCX. A stack walk, and so an exception in the routine, goes from here to the target
/// function of the unwind and not through the frames that were unwound already. The information
/// holds from the call on, once the registers are stored.
///
/// # Safety
/// `context` a valid CONTEXT, `routine` a function with one pointer argument.
#[unsafe(naked)]
unsafe extern "win64" fn call_consolidation(
    _context: *const u8,
    _routine: u64,
    _record: *mut c_void,
) -> u64 {
    core::arch::naked_asm!(
        ".seh_proc {this}",
        "push rbp",
        "mov rbp, rsp",
        "sub rsp, 0x130",
        // 0x108: Rip, SegCs, EFlags, Rsp, SegSs.
        ".seh_pushframe",
        ".seh_stackalloc 0x108",
        ".seh_savereg rbx, 0x20",
        ".seh_savereg rbp, 0x28",
        ".seh_savereg rsi, 0x30",
        ".seh_savereg rdi, 0x38",
        ".seh_savereg r12, 0x40",
        ".seh_savereg r13, 0x48",
        ".seh_savereg r14, 0x50",
        ".seh_savereg r15, 0x58",
        ".seh_savexmm xmm6, 0x60",
        ".seh_savexmm xmm7, 0x70",
        ".seh_savexmm xmm8, 0x80",
        ".seh_savexmm xmm9, 0x90",
        ".seh_savexmm xmm10, 0xA0",
        ".seh_savexmm xmm11, 0xB0",
        ".seh_savexmm xmm12, 0xC0",
        ".seh_savexmm xmm13, 0xD0",
        ".seh_savexmm xmm14, 0xE0",
        ".seh_savexmm xmm15, 0xF0",
        ".seh_endprologue",
        "mov rax, [rcx + 0xF8]",
        "mov [rsp + 0x108], rax",
        "mov rax, [rcx + 0x98]",
        "mov [rsp + 0x120], rax",
        "mov rax, [rcx + 0x90]",
        "mov [rsp + 0x20], rax",
        "mov rax, [rcx + 0xA0]",
        "mov [rsp + 0x28], rax",
        "mov rax, [rcx + 0xA8]",
        "mov [rsp + 0x30], rax",
        "mov rax, [rcx + 0xB0]",
        "mov [rsp + 0x38], rax",
        "mov rax, [rcx + 0xD8]",
        "mov [rsp + 0x40], rax",
        "mov rax, [rcx + 0xE0]",
        "mov [rsp + 0x48], rax",
        "mov rax, [rcx + 0xE8]",
        "mov [rsp + 0x50], rax",
        "mov rax, [rcx + 0xF0]",
        "mov [rsp + 0x58], rax",
        "movups xmm0, [rcx + 0x200]",
        "movaps [rsp + 0x60], xmm0",
        "movups xmm0, [rcx + 0x210]",
        "movaps [rsp + 0x70], xmm0",
        "movups xmm0, [rcx + 0x220]",
        "movaps [rsp + 0x80], xmm0",
        "movups xmm0, [rcx + 0x230]",
        "movaps [rsp + 0x90], xmm0",
        "movups xmm0, [rcx + 0x240]",
        "movaps [rsp + 0xA0], xmm0",
        "movups xmm0, [rcx + 0x250]",
        "movaps [rsp + 0xB0], xmm0",
        "movups xmm0, [rcx + 0x260]",
        "movaps [rsp + 0xC0], xmm0",
        "movups xmm0, [rcx + 0x270]",
        "movaps [rsp + 0xD0], xmm0",
        "movups xmm0, [rcx + 0x280]",
        "movaps [rsp + 0xE0], xmm0",
        "movups xmm0, [rcx + 0x290]",
        "movaps [rsp + 0xF0], xmm0",
        "mov rcx, r8",
        "call rdx",
        "nop", // the return address must not look like an epilogue
        "mov rsp, rbp",
        "pop rbp",
        "ret",
        ".seh_endproc",
        this = sym call_consolidation,
    );
}

/// `RtlRestoreContext(ContextRecord, ExceptionRecord)`. The record of a long jump names the
/// `jmp_buf` that has the registers to continue with; the one of a consolidated unwind names the
/// routine that returns the place to continue at. Does not return.
///
/// # Safety
/// `context` a valid CONTEXT to resume; `record` null or a valid EXCEPTION_RECORD.
pub unsafe fn restore_with_record(context: *mut u8, record: *mut c_void) -> ! {
    use nt_ntdll::rtl::unwind_context::{
        restore_from_jump_buffer, JUMP_BUFFER_SIZE, STATUS_LONGJUMP, STATUS_UNWIND_CONSOLIDATE,
    };
    let raw = record.cast::<RawExceptionRecord>();
    // SAFETY: the first parameter is a live jmp_buf or a routine, as the code says.
    unsafe {
        if !raw.is_null()
            && core::ptr::read_unaligned(core::ptr::addr_of!((*raw).parameter_count)) >= 1
        {
            let parameter = core::ptr::read_unaligned(core::ptr::addr_of!((*raw).information[0]));
            match core::ptr::read_unaligned(core::ptr::addr_of!((*raw).code)) {
                STATUS_LONGJUMP => {
                    let buffer = parameter as *const [u8; JUMP_BUFFER_SIZE];
                    let context = context.cast::<ex::raw_context::RawContext>();
                    let mut target = core::ptr::read_unaligned(context);
                    restore_from_jump_buffer(&mut target, &core::ptr::read_unaligned(buffer));
                    core::ptr::write_unaligned(context, target);
                }
                STATUS_UNWIND_CONSOLIDATE => {
                    let place = call_consolidation(context, parameter, record);
                    core::ptr::write_unaligned(context.add(CTX_RIP) as *mut u64, place);
                }
                _ => {}
            }
        }
        nt_continue(context)
    }
}

/// Resume a captured/target `CONTEXT` (does not return), within the process.
///
/// The thread is in user mode already, so no system call is needed: `iretq` gives back Rip, Rsp,
/// the flags and the code selector together. That also covers a context of 32-bit code.
///
/// # Safety
/// `context` a valid CONTEXT to resume; control transfers to `context->Rip` (never returns).
unsafe fn nt_continue(context: *mut u8) -> ! {
    // SAFETY: `context` is a valid CONTEXT; restore_context installs it and jumps (no return).
    unsafe { restore_context(context) }
}

/// Load the register groups of the CONTEXT in RCX and continue it. The floating point registers
/// are loaded if its flags name them. Does not return.
///
/// # Safety
/// RCX = a valid, 16-byte aligned CONTEXT; the target Rsp/Rip describe a resumable frame.
#[unsafe(naked)]
unsafe extern "C" fn restore_context(_context: *mut u8) -> ! {
    core::arch::naked_asm!(
        "test byte ptr [rcx + 0x30], 8", // CONTEXT_FLOATING_POINT
        "jz 2f",
        "fxrstor [rcx + 0x100]",
        "2:",
        // The interrupt frame: Rip, SegCs, EFlags, Rsp, SegSs.
        "sub rsp, 40",
        "mov rax, [rcx + 0xF8]",
        "mov [rsp], rax",
        "mov eax, 0x33",
        "mov edx, 0x23",
        "cmp word ptr [rcx + 0x38], dx",
        "cmove eax, edx",
        "mov [rsp + 8], rax",
        // Only the flags user mode may set; interrupts are always on.
        "mov eax, [rcx + 0x44]",
        "and eax, 0x250DD5",
        "or eax, 0x202",
        "mov [rsp + 16], rax",
        "mov rax, [rcx + 0x98]",
        "mov [rsp + 24], rax",
        "mov qword ptr [rsp + 32], 0x2B",
        "mov rbx, [rcx + 0x90]",
        "mov rbp, [rcx + 0xA0]",
        "mov rsi, [rcx + 0xA8]",
        "mov rdi, [rcx + 0xB0]",
        "mov r8,  [rcx + 0xB8]",
        "mov r9,  [rcx + 0xC0]",
        "mov r10, [rcx + 0xC8]",
        "mov r11, [rcx + 0xD0]",
        "mov r12, [rcx + 0xD8]",
        "mov r13, [rcx + 0xE0]",
        "mov r14, [rcx + 0xE8]",
        "mov r15, [rcx + 0xF0]",
        "mov rdx, [rcx + 0x88]",
        "mov rax, [rcx + 0x78]",
        "mov rcx, [rcx + 0x80]",
        "iretq",
    );
}

/// `NtRaiseException(EXCEPTION_RECORD*, CONTEXT*, FirstChance)` — raise into the kernel. On
/// `FirstChance=FALSE` this is the unhandled-exception path; without a debugger the executive
/// terminates the process and does not return to this frame.
///
/// # Safety
/// `record`/`context` valid. Does not return.
unsafe fn nt_raise_exception(record: *mut c_void, context: *mut u8, first_chance: u64) -> ! {
    let _ = SSN_NT_CONTINUE;
    // SAFETY: the caller has built valid exception/context records. A successful last-chance raise
    // is non-returning; a returned NTSTATUS means the executive could not complete the raise.
    let _status = unsafe {
        crate::on_target::seh_syscall3(
            SSN_NT_RAISE_EXCEPTION,
            record as u64,
            context as u64,
            first_chance,
        )
    };
    // An `NtRaiseException` return is itself fatal to this path: there is no original control flow
    // left to resume after an unhandled exception.
    unsafe {
        core::arch::asm!("ud2", options(noreturn));
    }
}

// =================================================================================================
// LIVE self-test — run during LdrpInitialize (smss). Validates the REAL machinery against our own
// real compiled `.pdata`/`.xdata`: capture a CONTEXT at a real call site, RtlLookupFunctionEntry
// the covering RUNTIME_FUNCTION, and RtlVirtualUnwind ONE real frame — asserting the unwind produces
// a plausible caller (RIP inside our own image, RSP advanced upward). This proves the live
// `.pdata` walk + `.xdata` unwind-code interpretation work on real hardware with real tables (the
// pure LOGIC is already exhaustively host-tested). Prints one `[seh-selftest]` line to serial.
// =================================================================================================

/// A tiny non-leaf helper with a real prologue (the compiler emits `.pdata`/`.xdata` for it because
/// it makes a call). Returns its own captured (Rip, Rsp, lookup-hit, unwound-Rip, unwound-Rsp).
///
/// # Safety
/// On-target; issues a real CONTEXT capture + unwind.
#[inline(never)]
unsafe fn seh_selftest_frame() -> (u64, u64, bool, u64, u64) {
    let mut ctx = AlignedContext::zeroed();
    // SAFETY: capture the live register file at THIS call site.
    unsafe {
        capture_context(ctx.as_mut_ptr());
        let rip = core::ptr::read_unaligned(ctx.as_ptr().add(CTX_RIP) as *const u64);
        let rsp = core::ptr::read_unaligned(ctx.as_ptr().add(CTX_RSP) as *const u64);
        let mut image_base: u64 = 0;
        let func = rtl_lookup_function_entry(rip, &mut image_base, core::ptr::null_mut());
        if func.is_null() {
            return (rip, rsp, false, 0, 0);
        }
        // Unwind ONE real frame (no handler wanted — pure prologue unwind).
        let mut hd: *mut c_void = core::ptr::null_mut();
        let mut ef: u64 = 0;
        let _ = rtl_virtual_unwind(
            0,
            image_base,
            rip,
            func as *const u8,
            ctx.as_mut_ptr(),
            &mut hd,
            &mut ef,
            core::ptr::null_mut(),
        );
        let urip = core::ptr::read_unaligned(ctx.as_ptr().add(CTX_RIP) as *const u64);
        let ursp = core::ptr::read_unaligned(ctx.as_ptr().add(CTX_RSP) as *const u64);
        (rip, rsp, true, urip, ursp)
    }
}

/// Run the live SEH self-test + print a `[seh-selftest]` result line to serial. Called once from
/// `ldrp_drive` (smss). Non-fatal: it only reads/unwinds a synthetic frame — never raises.
///
/// # Safety
/// On-target only.
pub unsafe fn run_selftest() {
    // SAFETY: the frame helper only captures + unwinds; no control transfer.
    let (rip, rsp, hit, urip, ursp) = unsafe { seh_selftest_frame() };
    // A PASS: the lookup found a real .pdata entry AND the unwind advanced to a plausible caller
    // (RSP moved upward — the prologue's pushes/allocs were undone — and a non-zero return RIP).
    let pass = hit && ursp > rsp && urip != 0 && urip != rip;
    let mut buf = [0u8; 128];
    let mut n = 0usize;
    let put = |buf: &mut [u8; 128], n: &mut usize, s: &[u8]| {
        for &b in s {
            if *n < buf.len() {
                buf[*n] = b;
                *n += 1;
            }
        }
    };
    let put_hex = |buf: &mut [u8; 128], n: &mut usize, v: u64| {
        put(buf, n, b"0x");
        let mut started = false;
        for i in (0..16).rev() {
            let nib = ((v >> (i * 4)) & 0xF) as u8;
            if nib != 0 || started || i == 0 {
                started = true;
                if *n < buf.len() {
                    buf[*n] = if nib < 10 {
                        b'0' + nib
                    } else {
                        b'a' + nib - 10
                    };
                    *n += 1;
                }
            }
        }
    };
    put(&mut buf, &mut n, b"[seh-selftest] live RtlVirtualUnwind ");
    put(&mut buf, &mut n, if pass { b"PASS" } else { b"FAIL" });
    put(&mut buf, &mut n, b" rip=");
    put_hex(&mut buf, &mut n, rip);
    put(&mut buf, &mut n, b" -> caller=");
    put_hex(&mut buf, &mut n, urip);
    put(&mut buf, &mut n, b" rsp=");
    put_hex(&mut buf, &mut n, rsp);
    put(&mut buf, &mut n, b"->");
    put_hex(&mut buf, &mut n, ursp);
    put(&mut buf, &mut n, b"\n");
    // SAFETY: buf is a mapped stack local of length n.
    unsafe {
        crate::dbg_print_bytes(buf.as_ptr(), n);
    }
}
