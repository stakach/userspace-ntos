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
    /// An exact nonqueued File entry parent holds root even after its child ACK.
    FileEntry(&'a mut nt_driver_start::DueOwnerGuard),
}

/// Program the receive's wake from the registry. False when a timer program failed.
pub(super) unsafe fn arm_root_receive(handler: &ExecNtHandler, arm: ReceiveArm<'_>) -> bool {
    let (due_owners, exact_file_entry) = match arm {
        // Keep an independent physical wake armed while the root may block in Receive. A
        // work-item producer can publish just after the last queue scan without sending an
        // endpoint message. The poll deadline is stable across unrelated timer rearms and is
        // consumed only when due.
        ReceiveArm::Idle => {
            crate::timer_deadline::arm_queued_work_receive_poll(monotonic_time_100ns());
            return delay_timer_rearm(handler).deadline_programmed();
        }
        ReceiveArm::Parked(due_owners) => (due_owners, false),
        ReceiveArm::FileEntry(due_owners) => (due_owners, true),
    };
    // The same registry, so a parked turn strands no owner the idle receive would wake
    // for. A due owner the turn's pass could not run arms once per identity, not a spin.
    let now = nt_time_snapshot();
    let zw_wait = crate::driver_launch::queued_callback_zw_wait_timer(now);
    let file_wait = crate::driver_launch::generic_file_entry_wait_timer(now);
    let scoped_zw = zw_wait.map(|wait| wait.map(|(deadline, _)| deadline))
        .or_else(|| (exact_file_entry || file_wait.is_some()).then_some(None));
    let file_deadline = file_wait.flatten().map(|(deadline, _)| deadline);
    let owners = root_polled_owners(handler, now, scoped_zw, file_deadline);
    let publication = crate::driver_launch::system_wal_batch_timer_publication(now.monotonic_100ns)
        .map(|publication| (DELAY_TIMER_SOURCE_SYSTEM_WAL_BATCH, publication));
    let zw_publication = zw_wait.flatten()
        .map(|(_, token)| (DELAY_TIMER_SOURCE_HOSTED_ZW_WAIT, token));
    let file_publication = file_wait.flatten()
        .map(|(_, token)| (DELAY_TIMER_SOURCE_HOSTED_FILE_ENTRY_ZW_WAIT, token));
    let selected = due_owners.select_with_publications(
        now.monotonic_100ns, &owners, &[publication, zw_publication, file_publication]);
    let shot_before = [
        u64::from(LAST_REARM_AUTHORITY.is_armed()),
        LAST_REARM_AUTHORITY.physical_wake_100ns(),
        LAST_REARM_SOURCE.load(Ordering::Relaxed),
        TIMER_SHOTS_PROGRAMMED.load(Ordering::Relaxed),
    ];
    let programmed = match selected {
        Some((deadline, source)) => delay_timer_program(deadline, source),
        None => true,
    };
    if crate::driver_launch::unsettled_queued_callback() {
        trace_queued_root_receive_arm(now, selected, programmed, shot_before);
    }
    programmed
}

/// The queued callback's parked receive may have no new due owner to arm. Record that
/// decision without selecting or programming the deadline a second time.
fn trace_queued_root_receive_arm(
    now: nt_delay_execution::TimeSnapshot, selected: Option<(u64, u64)>, programmed: bool,
    shot_before: [u64; 4],
) {
    let n = QUEUED_ROOT_RECEIVE_ARM_TRACED.fetch_add(1, Ordering::Relaxed) + 1;
    if n > 8 && !n.is_power_of_two() { return; }
    print_str(b"[queued-root-receive-arm] n/selected/deadline/source/programmed/now/shot-before-armed/shot-before-wake/shot-before-source/shot-before-programmed/shot-after-armed/shot-after-wake/shot-after-source/shot-after-programmed/shots-retained/irq/ticks=");
    for value in [n, u64::from(selected.is_some()), selected.map_or(0, |row| row.0),
        selected.map_or(0, |row| row.1), u64::from(programmed), now.monotonic_100ns,
        shot_before[0], shot_before[1], shot_before[2], shot_before[3],
        u64::from(LAST_REARM_AUTHORITY.is_armed()),
        LAST_REARM_AUTHORITY.physical_wake_100ns(),
        LAST_REARM_SOURCE.load(Ordering::Relaxed),
        TIMER_SHOTS_PROGRAMMED.load(Ordering::Relaxed),
        TIMER_SHOTS_RETAINED.load(Ordering::Relaxed),
        DELAY_TIMER_IRQ_STATE.load(Ordering::Acquire),
        TIMER_TICKS_SEEN.load(Ordering::Relaxed)] {
        print_str(b"/"); print_u64(value);
    }
    print_str(b"\n");
}
