//! The root's one receive arming (#656).
//!
//! Before the root blocks in Receive it programs a timer shot from the registry of root-polled
//! owners (`timer_deadline::owners`): owners whose work completes with no root event, so a
//! deadline is their only wake. The idle receive and every parked turn's receive arm here.
//!
//! This file is declared from `service_sec_image.rs`, like the other hoisted loop files.

use super::*;

/// Which receive is about to block.
pub(super) enum ReceiveArm<'a> {
    /// The root's ordinary receive, with no turn parked.
    Idle,
    /// A parked turn's receive, with the due owners its last parked receive saw. Its timer
    /// arrivals are ACKed into the turn, not delivered to the owners.
    Parked(&'a mut nt_driver_start::DueOwnerGuard),
}

/// Program the receive's wake from the registry. False when a timer program failed.
pub(super) unsafe fn arm_root_receive(handler: &ExecNtHandler, arm: ReceiveArm<'_>) -> bool {
    match arm {
        // Keep an independent physical wake armed while the root may block in Receive. A
        // work-item producer can publish just after the last queue scan without sending an
        // endpoint message. The poll deadline is stable across unrelated timer rearms and is
        // consumed only when due.
        ReceiveArm::Idle => {
            crate::timer_deadline::arm_queued_work_receive_poll(monotonic_time_100ns());
            delay_timer_rearm(handler).deadline_programmed()
        }
        // The same registry, so a parked turn strands no owner the idle receive would wake
        // for. A due owner the turn's pass could not run arms once per identity, not a spin.
        ReceiveArm::Parked(due_owners) => {
            let now = nt_time_snapshot();
            let owners = root_polled_owners(handler, now);
            match due_owners.select(now.monotonic_100ns, &owners) {
                Some((deadline, source)) => delay_timer_program(deadline, source),
                None => true,
            }
        }
    }
}
