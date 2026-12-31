//! Whether the caller of the current service can be kept waiting.

use core::sync::atomic::Ordering;

use crate::{wait_reply_pool_has_free, ExecNtHandler, REPLY_MAIN_SLOT};

impl ExecNtHandler {
    /// A caller waits on its Reply, for which root then needs a replacement. The Reply of a call
    /// that was kept before is with the work that goes on with it.
    pub(crate) unsafe fn caller_can_wait(&self) -> bool {
        self.retained_reply_badge == Some(self.current_badge)
            || (REPLY_MAIN_SLOT.load(Ordering::Relaxed) != 0 && wait_reply_pool_has_free())
    }

    /// Go on with the call of the thread `badge`, whose Reply the current work holds.
    pub(crate) fn with_retained_reply<R>(
        &mut self,
        badge: u64,
        run: impl FnOnce(&mut Self) -> R,
    ) -> R {
        let outer = self.retained_reply_badge.replace(badge);
        let result = run(self);
        self.retained_reply_badge = outer;
        result
    }
}
