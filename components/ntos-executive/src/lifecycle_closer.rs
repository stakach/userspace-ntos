//! Who a retained File lifecycle still needs once CLEANUP is over.
//!
//! CLEANUP belongs to the thread that closed the last handle. CLOSE follows when the last reference
//! to the File goes, and NT sends it from whatever thread drops that one (`IopDeleteFile`). A
//! mapped image can keep the File long after the closer's process has exited, so until then the
//! row holds the system thread that will send CLOSE, not the closer.

use super::{io_manager_mut, rows, rows_mut, FileState, NativeHandleCaller};

/// Give `executor` every row whose next operation is CLOSE. A prepared or running IRP names the
/// thread it was built for, so that row waits; a refused reference is tried again on the next pump.
pub(super) fn release_closers(executor: NativeHandleCaller) {
    for index in 0..rows().len() {
        let row = &rows()[index];
        if row.executing
            || row.payload.is_some()
            || row.caller.original_thread() == executor.original_thread()
            || !io_manager_mut().file(row.file_id).is_some_and(|file| {
                matches!(file.state, FileState::CleanupComplete | FileState::ClosePending)
            })
        {
            continue;
        }
        let requestor = unsafe {
            crate::with_provider_process_manager(|pm| pm.reference_native_requestor(executor))
        };
        let Ok(requestor) = requestor else { return };
        let row = &mut rows_mut()[index];
        let mut closer = core::mem::replace(&mut row.requestor, requestor);
        row.caller = executor;
        unsafe { crate::with_provider_process_manager(|pm| closer.release(pm)) }
            .expect("retained lifecycle requestor must release its exact Ps pair");
    }
}
