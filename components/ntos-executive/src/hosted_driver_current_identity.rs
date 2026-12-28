//! The current process and the ids of the current thread, for a hosted driver.
//!
//! NT keeps them in the thread's own body, and the driver's address space maps the body of the
//! thread it runs for. They are what the driver sees, never authority: root checks the retained
//! route and dispatch of every call by itself.

use nt_kernel_abi::ps_hosted_x64::{
    ETHREAD_CLIENT_ID_PROCESS, ETHREAD_CLIENT_ID_THREAD, KTHREAD_APC_STATE_PROCESS,
};

/// A word of the current thread's body. A lane whose processor block does not name its thread,
/// such as an interrupt lane, asks root.
fn current(field: usize, selector: u64) -> u64 {
    match super::projected_current_thread_from_kpcr() {
        Some(thread) => unsafe { core::ptr::read_volatile((thread + field as u64) as *const u64) },
        None => super::current_ps_value(selector),
    }
}

/// `HANDLE PsGetCurrentThreadId()`. Never one of the scheduler's private handles.
pub(super) fn current_thread_id() -> u64 {
    current(ETHREAD_CLIENT_ID_THREAD, 1)
}

/// `HANDLE PsGetCurrentProcessId()`.
pub(super) fn current_process_id() -> u64 {
    current(ETHREAD_CLIENT_ID_PROCESS, 2)
}

/// `PEPROCESS PsGetCurrentProcess()` and `IoGetCurrentProcess()`: the process the thread is
/// attached to.
pub(super) fn current_process() -> u64 {
    current(KTHREAD_APC_STATE_PROCESS, 4)
}
