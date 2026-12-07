//! The root's one receive arming (#656).
//!
//! Before the root blocks in Receive it programs a timer shot from the registry of root-polled
//! owners (`timer_deadline::owners`): owners whose work completes with no root event, so a
//! deadline is their only wake. The idle receive and every parked turn's receive arm here.
//!
//! This file is declared from `service_sec_image.rs`, like the other hoisted loop files.

use super::*;

/// Which receive is about to block.
pub(super) enum ReceiveArm {
    /// The root's ordinary receive, with no turn parked.
    Idle,
    /// A parked turn's receive. Its arrivals are ACKed, not delivered to the timer owners.
    Parked,
}

/// Program the receive's wake. False when a timer program failed.
pub(super) unsafe fn arm_root_receive(handler: &ExecNtHandler, arm: ReceiveArm) -> bool {
    match arm {
        // Keep an independent physical wake armed while the root may block in Receive. A
        // work-item producer can publish just after the last queue scan without sending an
        // endpoint message. The poll deadline is stable across unrelated timer rearms and is
        // consumed only when due.
        ReceiveArm::Idle => {
            crate::timer_deadline::arm_queued_work_receive_poll(monotonic_time_100ns());
            delay_timer_rearm(handler).deadline_programmed()
        }
        // A parked turn's child step drives the nested runners, and a time-gated runner polls
        // work whose completion raises no root event. Arm one shot at that runner's own next
        // deadline; a due deadline is the current pass's work and arms nothing.
        ReceiveArm::Parked => {
            let _ = handler;
            match nested_hosted_file_work_next_deadline(monotonic_time_100ns()) {
                Some(deadline) =>
                    delay_timer_program(deadline, DELAY_TIMER_SOURCE_ROOT_NESTED_RETRY),
                None => true,
            }
        }
    }
}
