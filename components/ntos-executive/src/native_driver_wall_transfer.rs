//! Native driver calls whose component stopped before returning a result.
//!
//! Reserve both the row and the replacement root Reply before entering DriverEntry or
//! DriverUnload. Publication after a wall is allocation-free; the parked caller, semantic
//! driver tail, and exact Reply remain together until an owner-specific resolution exists.

use crate::*;

pub(crate) struct PreparedNativeDriverWall {
    row: NativeDriverWallReservation,
    reply: root_reply_park::RootReplyReservation,
    pi: usize,
    tid: u64,
    badge: u64,
    thread: nt_process::ThreadLifetime,
    tcb: u64,
}

pub(crate) struct PendingNativeDriverWallTransfer {
    row: NativeDriverWallReservation,
    reply: root_reply_park::RootReplyReservation,
    kind: NativeDriverCallKind,
    owner: driver_launch::PendingDriverOperation,
    pi: usize,
    tid: u64,
    badge: u64,
    thread: nt_process::ThreadLifetime,
    tcb: u64,
}

struct NativeDriverWallReservation;

#[derive(Clone, Copy)]
pub(crate) enum NativeDriverCallKind {
    Load,
    Unload,
}

pub(crate) enum NativeDriverWallPublication {
    Committed,
    Refused {
        slot: usize,
        reply: nt_component_suspension::RootReplyIdentity,
    },
    Uncertain,
}

struct NativeDriverWallRow {
    pi: usize,
    tid: u64,
    badge: u64,
    tcb: u64,
    reply_cap: u64,
    reply_identity: nt_component_suspension::RootReplyIdentity,
    thread: Option<nt_process::ThreadLifetime>,
    kind: NativeDriverCallKind,
    owner: Option<driver_launch::PendingDriverOperation>,
    terminal: Option<u32>,
    /// A completion of the wrong operation kind cannot authorize this call's Reply. Keep
    /// its exact result with the parked caller for owner-specific investigation.
    mismatched_terminal: Option<NativeDriverTerminalMismatch>,
    send_attempted: bool,
    delivered: bool,
    /// A failed selector transition retains the pre-effect lease with the owner.
    reply: Option<root_reply_park::RootReplyReservation>,
    selector_committed: bool,
}

enum NativeDriverTerminalMismatch {
    Load(Result<driver_launch::DriverComponent, nt_status::NtStatus>),
    Unload(Result<(), nt_status::NtStatus>),
}

struct NativeDriverWallRows {
    rows: Vec<Option<NativeDriverWallRow>>,
    reserved: usize,
}

static mut NATIVE_DRIVER_WALLS: NativeDriverWallRows = NativeDriverWallRows {
    rows: Vec::new(),
    reserved: 0,
};

impl PreparedNativeDriverWall {
    pub(crate) unsafe fn before_native(handler: &ExecNtHandler) -> Option<Self> {
        let pi = handler.pi;
        let tid = handler.current_tid;
        let badge = handler.current_badge;
        let thread = handler.pm.thread_lifetime(tid as nt_process::ThreadId)?;
        let tcb = handler.hosted_thread_tcb(tid)?;
        if !handler.pm.validate_thread_lifetime(thread)
            || handler.pm_pid_for_pi(pi) != Some(thread.process_id())
            || handler.hosted_thread_pi_for_tid(tid) != Some(pi)
            || handler.hosted_thread_badge_for_tid(tid) != Some(badge)
            || spawn_hosts::query_component_reply_binding(
                tcb,
                REPLY_MAIN_SLOT.load(Ordering::Relaxed),
            ) != Ok(nt_component_suspension::ReplyBindingObservation::BoundToTarget)
        {
            return None;
        }
        let _durable = allocator::enter_durable();
        let rows = &mut *core::ptr::addr_of_mut!(NATIVE_DRIVER_WALLS);
        rows.rows.try_reserve(rows.reserved.checked_add(1)?).ok()?;
        rows.reserved += 1;
        let Some(reply) = root_reply_park::RootReplyReservation::before_native() else {
            rows.reserved -= 1;
            return None;
        };
        Some(Self {
            row: NativeDriverWallReservation,
            reply,
            pi,
            tid,
            badge,
            thread,
            tcb,
        })
    }

    /// No driver wall occurred, so neither the reserved row nor Reply replacement is needed.
    pub(crate) unsafe fn cancel_no_wall(self) -> bool {
        let rows = &mut *core::ptr::addr_of_mut!(NATIVE_DRIVER_WALLS);
        rows.reserved -= 1;
        self.reply.cancel_no_effects()
    }

    pub(crate) fn into_transfer(
        self,
        kind: NativeDriverCallKind,
        owner: driver_launch::PendingDriverOperation,
    ) -> PendingNativeDriverWallTransfer {
        PendingNativeDriverWallTransfer {
            row: self.row,
            reply: self.reply,
            kind,
            owner,
            pi: self.pi,
            tid: self.tid,
            badge: self.badge,
            thread: self.thread,
            tcb: self.tcb,
        }
    }
}

/// Move the stopped semantic owner into its pre-reserved row before rotating the root Reply.
/// A commit refusal retains the exact Reply reservation and row; the ordinary syscall reply
/// path is never entered for this transfer.
pub(crate) unsafe fn publish(
    transfer: PendingNativeDriverWallTransfer,
    handler: &mut ExecNtHandler,
    pi: usize,
    tid: u64,
    badge: u64,
) -> NativeDriverWallPublication {
    let PendingNativeDriverWallTransfer {
        row: _,
        reply,
        kind,
        owner,
        pi: reserved_pi,
        tid: reserved_tid,
        badge: reserved_badge,
        thread,
        tcb,
    } = transfer;
    let reply_cap = reply.active();
    let reply_identity = reply.active_identity();
    let exact_caller = (pi, tid, badge) == (reserved_pi, reserved_tid, reserved_badge)
        && handler.pm.thread_lifetime(thread.thread_id()) == Some(thread)
        && handler.pm.validate_thread_lifetime(thread);
    let rows = &mut *core::ptr::addr_of_mut!(NATIVE_DRIVER_WALLS);
    rows.reserved -= 1;
    debug_assert!(rows.rows.capacity() > rows.rows.len() + rows.reserved);
    let slot = rows.rows.len();
    rows.rows.push(Some(NativeDriverWallRow {
        pi: reserved_pi,
        tid: reserved_tid,
        badge: reserved_badge,
        tcb,
        reply_cap,
        reply_identity,
        thread: exact_caller.then_some(thread),
        kind,
        owner: Some(owner),
        terminal: None,
        mismatched_terminal: None,
        send_attempted: false,
        delivered: false,
        reply: Some(reply),
        selector_committed: false,
    }));
    let Some(row) = rows.rows.last_mut().and_then(Option::as_mut) else {
        // The owner was already moved into the published slot. Never authorize a
        // receive or an ordinary syscall Reply if its slot cannot be found.
        return NativeDriverWallPublication::Uncertain;
    };
    if let Some(reply) = row.reply.take() {
        match reply.try_commit() {
            root_reply_park::RootReplyReservationCommit::Committed => {
                row.selector_committed = true;
                return NativeDriverWallPublication::Committed;
            }
            root_reply_park::RootReplyReservationCommit::Refused(reply) => {
                row.reply = Some(reply);
                print_str(b"[native-driver-wall] retained Reply lease after pre-effect refusal\n");
                return NativeDriverWallPublication::Refused {
                    slot,
                    reply: reply_identity,
                };
            }
            root_reply_park::RootReplyReservationCommit::Uncertain => {
                print_str(
                    b"[native-driver-wall] replacement pool committed uncertain; no receive\n",
                );
            }
        }
    }
    NativeDriverWallPublication::Uncertain
}

/// Complete a refused selector transfer only when a different, physically free private Reply
/// (or zero) independently authorizes the next receive. The old Reply stays with this row.
pub(crate) unsafe fn admit_refused_receive(
    slot: usize,
    reply: nt_component_suspension::RootReplyIdentity,
) -> bool {
    if root_reply_park::current_receive_authority(reply).is_none() {
        return false;
    }
    let rows = &mut *core::ptr::addr_of_mut!(NATIVE_DRIVER_WALLS);
    let Some(row) = rows.rows.get_mut(slot).and_then(Option::as_mut) else {
        return false;
    };
    if row.reply_identity != reply {
        return false;
    }
    if row.selector_committed {
        return true;
    }
    if row.reply.is_none() {
        return false;
    }
    row.selector_committed = true;
    if let Some(reservation) = row.reply.take() {
        if let Err(reservation) = reservation.try_cancel_unused() {
            row.reply = Some(reservation);
        }
    }
    true
}

/// Advance retained semantic work only at a root boundary. The row is removed before calling
/// native code so a nested receive cannot alias its owner. Walled operations remain pending.
pub(crate) unsafe fn redrive(handler: &mut ExecNtHandler) -> u64 {
    let count = (&*core::ptr::addr_of!(NATIVE_DRIVER_WALLS)).rows.len();
    let mut progress = 0u64;
    for index in 0..count {
        let mut row = {
            let rows = &mut *core::ptr::addr_of_mut!(NATIVE_DRIVER_WALLS);
            let Some(row) = rows.rows.get_mut(index).and_then(Option::take) else {
                continue;
            };
            row
        };
        if !row.selector_committed {
            if let Some(reply) = row.reply.take() {
                match reply.try_commit() {
                    root_reply_park::RootReplyReservationCommit::Committed => {
                        row.selector_committed = true;
                        progress += 1;
                    }
                    root_reply_park::RootReplyReservationCommit::Refused(reply) => {
                        row.reply = Some(reply);
                    }
                    root_reply_park::RootReplyReservationCommit::Uncertain => {
                        print_str(b"[native-driver-wall] retry committed uncertain; no Reply\n");
                    }
                }
            }
        }
        if row.selector_committed {
            if let Some(reservation) = row.reply.take() {
                if let Err(reservation) = reservation.try_cancel_unused() {
                    row.reply = Some(reservation);
                }
            }
        }
        if !row.selector_committed {
            let rows = &mut *core::ptr::addr_of_mut!(NATIVE_DRIVER_WALLS);
            rows.rows[index] = Some(row);
            continue;
        }
        if let Some(owner) = row.owner.take() {
            match owner.poll() {
                driver_launch::DriverOperationProgress::Pending(owner) => {
                    row.owner = Some(owner);
                }
                driver_launch::DriverOperationProgress::LoadDone(result)
                    if matches!(row.kind, NativeDriverCallKind::Load) => {
                    let status = result.map(|_| nt_status::NtStatus::SUCCESS)
                        .unwrap_or_else(|status| status).raw() as u32;
                    row.terminal = Some(status);
                    handler.native_driver_load_report.record_terminal(status);
                    progress += 1;
                }
                driver_launch::DriverOperationProgress::UnloadDone(result)
                    if matches!(row.kind, NativeDriverCallKind::Unload) => {
                    row.terminal = Some(result.map(|_| nt_status::NtStatus::SUCCESS)
                        .unwrap_or_else(|status| status).raw() as u32);
                    progress += 1;
                }
                driver_launch::DriverOperationProgress::LoadDone(result) => {
                    // The pre-entry call kind and its move-only owner disagree. Withhold the
                    // physical Reply; a status from a different operation is not authority.
                    row.mismatched_terminal = Some(NativeDriverTerminalMismatch::Load(result));
                    row.send_attempted = true;
                    print_str(b"[native-driver-wall] mismatched terminal kind retained\n");
                }
                driver_launch::DriverOperationProgress::UnloadDone(result) => {
                    row.mismatched_terminal = Some(NativeDriverTerminalMismatch::Unload(result));
                    row.send_attempted = true;
                    print_str(b"[native-driver-wall] mismatched terminal kind retained\n");
                }
            }
        }
        if let Some(status) = row.terminal.filter(|_| !row.send_attempted) {
            let identity_valid = row.thread.is_some_and(|thread| {
                thread.thread_id() as u64 == row.tid
                    && handler.pm_pid_for_pi(row.pi) == Some(thread.process_id())
                    && handler.pm.thread_lifetime(thread.thread_id()) == Some(thread)
                    && handler.pm.validate_thread_lifetime(thread)
                    && handler.hosted_thread_pi_for_tid(row.tid) == Some(row.pi)
                    && handler.hosted_thread_tcb(row.tid) == Some(row.tcb)
                    && handler.hosted_thread_badge_for_tid(row.tid) == Some(row.badge)
            });
            let reply_valid = row.reply_identity.cap() == row.reply_cap
                && wait_reply_pool_ref().find_cap(row.reply_cap) == Some(row.reply_identity)
                && wait_reply_pool_ref().state(row.reply_identity).ok()
                    == Some(nt_component_suspension::RootReplySlotState::Used)
                && spawn_hosts::query_component_reply_binding(row.tcb, row.reply_cap)
                    == Ok(nt_component_suspension::ReplyBindingObservation::BoundToTarget);
            if !identity_valid || !reply_valid {
                // The semantic terminal is real, but an old Reply must never address a
                // recycled thread or a new pool generation. Retain the row without sending.
                row.send_attempted = true;
                print_str(b"[native-driver-wall] terminal retained after identity change\n");
            } else {
                row.send_attempted = true;
                let delivered = reply_parked_syscall(row.reply_cap, status as u64);
                if matches!(row.kind, NativeDriverCallKind::Load) {
                    handler
                        .native_driver_load_report
                        .record_reply(status, delivered);
                }
                if delivered {
                    release_reply_pool_cap(row.reply_cap);
                    thread_wait_state_clear_badge_ready(handler, row.badge);
                    row.delivered = true;
                    progress += 1;
                } else {
                    print_str(b"[native-driver-wall] uncertain one-shot Reply retained\n");
                }
            }
        }
        let rows = &mut *core::ptr::addr_of_mut!(NATIVE_DRIVER_WALLS);
        rows.rows[index] = (!row.delivered || row.reply.is_some()).then_some(row);
    }
    progress
}
