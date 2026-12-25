//! File handles of kernel providers, whose owners outlive the change from bootstrap to runtime.
//!
//! A driver may open and close files from DriverEntry, before the runtime handler exists. The
//! File completion table is static storage that the handler adopts, so both phases reach the
//! same rows; only the borrow differs.

use crate::*;

/// Memory-only operation; the borrow may not span provider IPC.
pub(crate) unsafe fn with_file_completion<R>(
    operation: impl FnOnce(&mut ExecFileCompletion) -> R,
) -> R {
    match crate::service_sec_image::registered_handler() {
        Some(handler) => operation(&mut handler.file_completion),
        None => operation(&mut ExecFileCompletion::adopt()),
    }
}

/// Release one handle's File reference. The last one starts CLEANUP, as it does for any handle.
pub(crate) unsafe fn release_handle_reference(file_id: u64) {
    if let Some(handler) = crate::service_sec_image::registered_handler() {
        return handler.release_file_handle_reference(file_id);
    }
    let mut completion = ExecFileCompletion::adopt();
    let Ok(release) = completion.release_handle(file_id) else { return };
    // Completion ports are created through the runtime handler only.
    assert!(release.port_id.is_none(), "bootstrap File cannot hold a completion port");
    if release.cleanup_required && completion.acquire_last_handle_cleanup(file_id) {
        crate::service_sec_image::begin_file_cleanup_lifecycle(&mut completion, file_id);
    }
}

/// A File signal may satisfy a dispatcher wait in whichever store owns the waits now.
pub(crate) unsafe fn select_ready_waits() {
    use crate::service_sec_image::provider_wait_select_ready;
    match crate::service_sec_image::registered_handler() {
        Some(handler) => { provider_wait_select_ready(&mut handler.dispatcher_objects(None)); }
        None => {
            crate::dispatcher_bootstrap::with_provider_objects(|mut objects| {
                provider_wait_select_ready(&mut objects)
            }).expect("bootstrap owns the dispatcher stores before the handler does");
        }
    }
}
