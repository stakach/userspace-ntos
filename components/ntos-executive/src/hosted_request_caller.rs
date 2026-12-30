//! For whom a driver works on a request that root builds itself, such as a page read or the size
//! of a file that is about to be mapped.

use nt_process::native_handle::NativeHandleCaller;
use nt_process::{ProcessManager, ThreadId, STATUS_INVALID_HANDLE};

/// The thread the request names, in kernel mode: its call is what the request serves, and it has
/// not returned. The System thread stands for a request without one.
pub(super) fn of(pm: &ProcessManager, requestor_tid: u64) -> Result<NativeHandleCaller, u32> {
    let tid = match requestor_tid {
        0 => pm.initial_system_identity().ok_or(STATUS_INVALID_HANDLE)?.thread_id(),
        tid => ThreadId::try_from(tid).map_err(|_| STATUS_INVALID_HANDLE)?,
    };
    pm.capture_admitted_call_caller(pm.thread_lifetime(tid).ok_or(STATUS_INVALID_HANDLE)?)
}
