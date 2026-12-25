//! Hands an answered Object Manager request to its owner at the next root receive.
//!
//! The object service signals only a client that waits on the completion ring. The owners of
//! retained requests never wait there, so without this they find an answer only by polling.

use core::sync::atomic::{AtomicBool, Ordering};

/// An owned answer was copied out of the shared frame and its owner has not been woken yet.
static ANSWERED: AtomicBool = AtomicBool::new(false);

pub(crate) fn note_answered() {
    ANSWERED.store(true, Ordering::Release);
}

/// The root has nothing else to do before it blocks. Take the answer now, as every borrowed
/// call would, and make the owners due. Each answer wakes them once: one that no owner takes
/// must not keep the root from blocking.
pub(crate) unsafe fn collect_before_receive() {
    crate::settle_owned_object_request();
    if !ANSWERED.swap(false, Ordering::AcqRel) {
        return;
    }
    let now = crate::monotonic_time_100ns();
    crate::native_directory_open_work::object_answered(now);
    crate::native_directory_effect_work::object_answered(now);
    crate::native_file_target_open_work::object_answered(now);
    crate::provider_directory_broker::object_answered(now);
}
