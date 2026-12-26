//! Whether a thread's failed I/O may raise a hard-error popup: the `HardErrorsAreDisabled` bit of
//! its ETHREAD, which every driver domain shares with the executive.

use super::*;
use nt_kernel_abi::ps_hosted_x64::{
    exchange_hard_errors_disabled, ETHREAD_CROSS_THREAD_FLAGS, ETHREAD_HARD_ERRORS_ARE_DISABLED,
};

unsafe fn cross_thread_flags(thread: u64) -> &'static AtomicU32 {
    &*((thread + ETHREAD_CROSS_THREAD_FLAGS as u64) as *const AtomicU32)
}

/// `BOOLEAN IoSetThreadHardErrorMode(BOOLEAN EnableHardErrors)`: returns the old mode.
extern "win64" fn io_set_thread_hard_error_mode(enable: u8) -> u8 {
    let flags = unsafe { cross_thread_flags(s_current_thread()) };
    u8::from(!exchange_hard_errors_disabled(flags, enable == 0))
}

/// `BOOLEAN PsGetThreadHardErrorsAreDisabled(PETHREAD Thread)`.
extern "win64" fn ps_get_thread_hard_errors_are_disabled(thread: u64) -> u8 {
    let flags = unsafe { cross_thread_flags(thread) }.load(Ordering::Acquire);
    u8::from(flags & ETHREAD_HARD_ERRORS_ARE_DISABLED != 0)
}

/// `VOID PsSetThreadHardErrorsAreDisabled(PETHREAD Thread, BOOLEAN HardErrorsAreDisabled)`.
extern "win64" fn ps_set_thread_hard_errors_are_disabled(thread: u64, disabled: u8) {
    exchange_hard_errors_disabled(unsafe { cross_thread_flags(thread) }, disabled != 0);
}

pub(super) fn bind(reg: &mut DriverExportRegistry) {
    reg.bind(
        "IoSetThreadHardErrorMode",
        io_set_thread_hard_error_mode as *const () as usize as u64,
    );
    reg.bind(
        "PsGetThreadHardErrorsAreDisabled",
        ps_get_thread_hard_errors_are_disabled as *const () as usize as u64,
    );
    reg.bind(
        "PsSetThreadHardErrorsAreDisabled",
        ps_set_thread_hard_errors_are_disabled as *const () as usize as u64,
    );
}
