//! The stop of the loader for a debugger, once the process is ready and before its program runs.

use core::ffi::c_void;

use crate::seh::{RawExceptionRecord, CTX_RIP};

/// `EXCEPTION_DISPOSITION`.
const CONTINUE_EXECUTION: i32 = 0;
const CONTINUE_SEARCH: i32 = 1;
const STATUS_BREAKPOINT: u32 = 0x8000_0003;

/// `PEB.BeingDebugged`.
pub fn is_debugged() -> bool {
    let being_debugged: u8;
    // SAFETY: GS holds the TEB, which names the PEB.
    unsafe {
        core::arch::asm!(
            "mov {peb}, gs:[0x60]",
            "mov {mark}, byte ptr [{peb} + {offset}]",
            peb = out(reg) _,
            mark = out(reg_byte) being_debugged,
            offset = const nt_ntdll::dbg::PEB_BEING_DEBUGGED_OFFSET,
            options(nostack, preserves_flags, readonly)
        );
    }
    being_debugged != 0
}

/// Stop if the kernel marked the process as debugged.
///
/// # Safety
/// The PEB is mapped and the exception dispatcher works.
pub unsafe fn stop_for_debugger() {
    if is_debugged() {
        // SAFETY: the breakpoint has its own handler.
        unsafe { guarded_breakpoint() };
    }
}

/// A breakpoint that does nothing if the debugger leaves it to the process.
#[unsafe(naked)]
unsafe extern "win64" fn guarded_breakpoint() {
    core::arch::naked_asm!(
        ".seh_proc {this}",
        ".seh_handler {handler}, @except",
        "sub rsp, 0x28",
        ".seh_stackalloc 0x28",
        ".seh_endprologue",
        "int3",
        "nop",
        "add rsp, 0x28",
        "ret",
        ".seh_endproc",
        this = sym guarded_breakpoint,
        handler = sym pass_breakpoint,
    );
}

/// Go on after the breakpoint of [`guarded_breakpoint`].
unsafe extern "win64" fn pass_breakpoint(
    record: *const RawExceptionRecord,
    _frame: u64,
    context: *mut u8,
    _dispatcher: *mut c_void,
) -> i32 {
    // SAFETY: the exception dispatcher passes a valid record and CONTEXT.
    unsafe {
        if (*record).code != STATUS_BREAKPOINT {
            return CONTINUE_SEARCH;
        }
        context.add(CTX_RIP).cast::<u64>().write_unaligned((*record).address + 1);
    }
    CONTINUE_EXECUTION
}
