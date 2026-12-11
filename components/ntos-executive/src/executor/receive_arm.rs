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
            let selected = due_owners.select(now.monotonic_100ns, &owners);
            let previous_wake = LAST_REARM_AUTHORITY.physical_wake_100ns();
            let previously_armed = LAST_REARM_AUTHORITY.is_armed();
            let shots_before = TIMER_SHOTS_PROGRAMMED.load(Ordering::Relaxed);
            let programmed = match selected {
                Some((deadline, source)) => delay_timer_program(deadline, source),
                None => true,
            };
            if crate::driver_launch::unsettled_queued_callback() {
                trace_queued_root_receive_arm(
                    selected, programmed, now.monotonic_100ns, previous_wake,
                    previously_armed, shots_before,
                );
            }
            programmed
        }
    }
}

/// The queued callback's parked receive may have no new due owner to arm. Record that
/// decision without selecting or programming the deadline a second time.
fn trace_queued_root_receive_arm(
    selected: Option<(u64, u64)>, programmed: bool, now: u64,
    previous_wake: u64, previously_armed: bool, shots_before: u64,
) {
    let n = QUEUED_ROOT_RECEIVE_ARM_TRACED.fetch_add(1, Ordering::Relaxed) + 1;
    if n > 8 && !n.is_power_of_two() { return; }
    print_str(b"[queued-root-receive-arm] n/selected/deadline/source/programmed/now/old-wake/old-armed/new-wake/new-armed/shot-delta/irq/ticks=");
    for value in [n, u64::from(selected.is_some()), selected.map_or(0, |row| row.0),
        selected.map_or(0, |row| row.1), u64::from(programmed), now,
        previous_wake, u64::from(previously_armed),
        LAST_REARM_AUTHORITY.physical_wake_100ns(),
        u64::from(LAST_REARM_AUTHORITY.is_armed()),
        TIMER_SHOTS_PROGRAMMED.load(Ordering::Relaxed).saturating_sub(shots_before),
        DELAY_TIMER_IRQ_STATE.load(Ordering::Acquire) as u64,
        DELAY_TIMER_TICKS_PENDING.load(Ordering::Acquire)] {
        print_str(b"/"); print_u64(value);
    }
    print_str(b"\n");
}
