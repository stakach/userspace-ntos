//! The service loop's blocking receive (issue #382, loop hoist).
//!
//! These were the loop-local macros `component_receive_outcome!`, `component_recv!` and
//! `component_client_reply_recv!`. Where a macro left the service loop, the function returns
//! `Break`; the caller turns that back into `continue` or `break`. Every function is
//! `#[track_caller]`, so a recorded exit site is still the line of the outermost call.
//!
//! The reply arguments arrive as closures because the macros evaluated them after the
//! prepare step, and that step may run retained work.

use super::*;
use super::loop_flow::queued_child_yield_owns_dispatch;
use crate::executive_ingress::ReceiveScope;

/// The badge and message registers of one received event.
pub(super) type Received = (u64, u64, u64, u64, u64, u64);

/// Was `component_receive_outcome!`.
#[track_caller]
fn settle(
    ingress: &mut Ingress,
    handler: &mut ExecNtHandler,
    exit: &mut LoopExit,
    outcome: crate::executive_ingress::ReceiveOutcome,
) -> ControlFlow<Turn, Received> {
    crate::component_resume::trace_hook_root_receive_outcome(&outcome);
    match outcome {
        crate::executive_ingress::ReceiveOutcome::Message(message) => {
            ingress.receive_page_progress.clear();
            ingress.receive_page_holder_ingress.clear();
            ingress.pending_page_busy = None;
            ControlFlow::Continue(message)
        }
        crate::executive_ingress::ReceiveOutcome::OuterBoundary(boundary) => {
            ingress.receive_page_progress.clear();
            ingress.receive_page_holder_ingress.clear();
            ingress.pending_page_busy = None;
            ingress.receive_boundary = Some(boundary);
            ControlFlow::Break(Turn::Next)
        }
        crate::executive_ingress::ReceiveOutcome::PageBusy(blocker) =>
            ControlFlow::Break(unsafe { page_busy_turn(ingress, handler, exit, blocker) }),
        crate::executive_ingress::ReceiveOutcome::RetainedFailure(_) => {
            exit.stop = nt_status::NtStatus::DEVICE_BUSY.raw() as u32 as u64;
            exit.stop_ssn = 0;
            exit.record(b"ingress-retained");
            ControlFlow::Break(Turn::Exit)
        }
        crate::executive_ingress::ReceiveOutcome::AutonomousRootRetained(ticket) => {
            if ingress.autonomous_root_continuation.is_some() {
                exit.stop = nt_status::NtStatus::DEVICE_BUSY.raw() as u32 as u64;
                exit.record(b"autonomous-root-duplicate");
                return ControlFlow::Break(Turn::Exit);
            }
            ingress.autonomous_root_continuation = Some(RootAutonomousContinuation {
                ticket, selector: unsafe { crate::root_reply_park::observe_root_selector() },
            });
            ControlFlow::Break(Turn::Next)
        }
        // The exact contained autonomous owner returns to a no-message maintenance turn.
        crate::executive_ingress::ReceiveOutcome::AutonomousContained =>
            ControlFlow::Break(Turn::Rescan),
        crate::executive_ingress::ReceiveOutcome::RetainedZwWaitReady(scope) => {
            if unsafe { ingress.parked_turns.retained_zw_wait_receipt_exact(scope) } {
                ControlFlow::Break(Turn::Rescan)
            } else {
                exit.stop = nt_status::NtStatus::DEVICE_BUSY.raw() as u32 as u64;
                exit.stop_ssn = 0;
                exit.record(b"retained-zw-wait-receipt");
                ControlFlow::Break(Turn::Exit)
            }
        }
        // A parked turn's poll found nothing: its next turn is a selection pass alone.
        crate::executive_ingress::ReceiveOutcome::Empty => ControlFlow::Break(Turn::Rescan),
        // The filed Call may be what the held owner waits for: its next turn selects again.
        crate::executive_ingress::ReceiveOutcome::HeldRootCall => ControlFlow::Break(Turn::Rescan),
    }
}

/// The root takes only its own exact parentless autonomous chain on this dedicated turn.
#[derive(Clone, Copy)]
pub(super) struct RootAutonomousContinuation {
    ticket: crate::spawn_hosts::AutonomousContinuationTicket,
    selector: crate::root_reply_park::RootSelectorObservation,
}

/// No Call or unrelated provider work is admitted while a chain holds the root. A timer
/// notification may wake its next exact leaf; source uncertainty stays fenced in its owner.
pub(super) unsafe fn drive_root_autonomous_continuation(lp: &mut LoopState<'_>) -> Turn {
    use crate::spawn_hosts::{self, AutonomousRootContinuationProgress as Progress};
    use crate::spawn_hosts::shared_ingress::owner::runtime;
    let Some(owner) = lp.ingress.autonomous_root_continuation else { return Turn::Exit; };
    let stop = |exit: &mut LoopExit, reason: &'static [u8]| {
        exit.stop = nt_status::NtStatus::DEVICE_BUSY.raw() as u32 as u64;
        exit.stop_ssn = 0;
        exit.record(reason);
        Turn::Exit
    };
    let exact_root = || {
        let parked = parked_turn_snapshot();
        crate::executor::root_scheduling_witness().is_some()
            && crate::root_reply_park::observe_root_selector() == owner.selector
            && !runtime::receive_child_pending()
            && !crate::writable_fs::volume_owner::owns_volume()
            && !parked.add_device_exclusive && !parked.queued_callback_exclusive
            && held_settlement_owner().is_none()
    };
    if !exact_root() || !spawn_hosts::autonomous_root_continuation_current(owner.ticket) {
        return stop(&mut lp.exit, b"autonomous-root-owner");
    }
    let before = monotonic_time_100ns();
    let progress = {
        let _message = crate::ipc_message::SavedMessageBuffer::capture();
        spawn_hosts::redrive_autonomous_root(owner.ticket)
    };
    if !exact_root() {
        return stop(&mut lp.exit, b"autonomous-root-selector-changed");
    }
    match progress {
        Progress::Settled => {
            if !crate::executive_ingress::ordinary_autonomous_retirement_scope() {
                return stop(&mut lp.exit, b"autonomous-root-settlement-retained");
            }
            lp.ingress.autonomous_root_continuation = None;
            // There was no received event during this turn. Do not re-admit lp.msg or
            // resend its previous Reply: take the next real message through the normal gate.
            let fault_ep = lp.ingress.fault_ep;
            match receive(&mut lp.ingress, &mut *lp.handler, &mut lp.exit, fault_ep,
                || crate::executor::local().reply_main_slot.load(Ordering::Relaxed))
            {
                ControlFlow::Continue(received) => {
                    (lp.msg.badge, lp.msg.mi, lp.msg.m0, lp.msg.m1, lp.msg.m2, lp.msg.m3) = received;
                    Turn::Next
                }
                ControlFlow::Break(turn) => turn,
            }
        }
        Progress::Progressed => Turn::Next,
        Progress::Fenced => stop(&mut lp.exit, b"autonomous-root-retirement-fenced"),
        Progress::Pending => {
            if !spawn_hosts::autonomous_root_continuation_wait_permitted(owner.ticket) {
                return stop(&mut lp.exit, b"autonomous-root-execution-not-excluded");
            }
            let Some(deadline) = spawn_hosts::autonomous_continuation_next_deadline_for_root(owner.ticket)
            else { return stop(&mut lp.exit, b"autonomous-root-retry-unavailable"); };
            // A due, unchanged attempt may not spin. A finite deadline that elapsed
            // while taking the observations can be reconsidered on the next exact turn.
            if deadline <= before {
                return stop(&mut lp.exit, b"autonomous-root-retry-stationary");
            }
            if deadline <= monotonic_time_100ns() { return Turn::Next; }
            if !delay_timer_program(deadline, DELAY_TIMER_SOURCE_AUTONOMOUS_CONTINUATION) {
                return stop(&mut lp.exit, b"autonomous-root-retry-timer");
            }
            let Ok(badge) = receive_parked_receive_restore_notification() else {
                return stop(&mut lp.exit, b"autonomous-root-notification");
            };
            if badge == COMPOSITE_SEND_ERROR_BADGE
                || (!badge_has_delay_timer(badge) && hosted_irq_lines_from_badge(badge) == 0)
            {
                return stop(&mut lp.exit, b"autonomous-root-notification-invalid");
            }
            let _ = driver_launch::latch_hosted_irq_badge(badge);
            if badge_has_delay_timer(badge) {
                if ack_parked_autonomous_continuation_timer().is_err() {
                    return stop(&mut lp.exit, b"autonomous-root-timer-ack");
                }
                DELAY_TIMER_TICKS_PENDING.fetch_add(1, Ordering::AcqRel);
            }
            Turn::Next
        }
    }
}

/// One exact holder pass, then retry the selected Receive only on a changed page/lane receipt.
/// A finite per-child budget prevents repeated immediate rearms from starving the retained
/// parent forever. When the holder cannot finish here, the parent waits outside the loop so
/// that ordinary work can run (#727 7e). Refusal keeps every child and parent owner in place.
pub(super) unsafe fn page_busy_turn(
    ingress: &mut Ingress,
    handler: &mut ExecNtHandler,
    exit: &mut LoopExit,
    blocker: crate::spawn_hosts::shared_ingress::owner::runtime::ReceivePageBlocker,
) -> Turn {
    use nt_user_host::receive_page_progress::ReceivePageProgressDecision as Decision;
    // No event is being answered here. An ordinary child's own Reply is still in the slot, and
    // both the holder receive and the retry need it empty (#727 7f).
    let _ = crate::spawn_hosts::shared_ingress::owner::runtime::retire_finished_root_reply();
    let pass = crate::component_resume::progress_receive_page_holder(handler);
    let decision = match pass.as_ref() {
        Some(pass) => ingress.receive_page_progress.observe(blocker, pass.before, pass.after),
        None => Decision::NoProgress,
    };
    if matches!(decision, Decision::Retry | Decision::PageClear) {
        ingress.pending_page_busy = Some(blocker);
        return Turn::Next;
    }
    // Terminal-only stage: no holder pass, no exact wait evidence, the holder's time window
    // closed or no exact permit, or native Call capture refused (a captured or handled Call
    // is not terminal).
    use nt_user_host::receive_stop_receipt::{
        PageHolderDecision, PageHolderStage as Stage, PageHolderState, PageHolderStop,
        ReceiveStopReceipt,
    };
    let mut acquire_stage = Stage::NoHolderPass;
    if let Some(pass) = pass.as_ref() {
        acquire_stage = Stage::NoWaitEvidence;
        if let Some((yielded, evidence)) = crate::component_resume::page_holder_wait_evidence(pass) {
            acquire_stage = Stage::NoPermit;
            if let Some(permit) = ingress.receive_page_holder_ingress.permit(
                blocker, pass.after, yielded, evidence, monotonic_time_100ns(),
            ) {
                match crate::executive_ingress::receive_page_holder_call(permit) {
                    crate::executive_ingress::HolderCallCapture::Captured
                    | crate::executive_ingress::HolderCallCapture::NotificationHandled => {
                        ingress.pending_page_busy = Some(blocker);
                        return Turn::Next;
                    }
                    crate::executive_ingress::HolderCallCapture::RetainedFailure => {
                        acquire_stage = Stage::CaptureRefused;
                    }
                }
            }
        }
    }
    print_str(b"[receive-page-holder-acquire] terminal-stage=");
    print_u64(match acquire_stage {
        Stage::NoHolderPass => 0, Stage::NoWaitEvidence => 1, Stage::NoPermit => 2,
        Stage::CaptureRefused => 3,
    });
    print_str(b"\n");
    use nt_user_callback::SharedPageCurrentHolder as Holder;
    let holder = crate::win32k_shared_page_authority::current_holder();
    let (held, state, dispatch, lane, generation): (_, &[u8], u64, u64, u64) = match holder {
        Holder::None => (PageHolderState::None, b"none", 0, 0, 0),
        Holder::Reserved(owner) => (PageHolderState::Reserved, b"reserved", owner.dispatch_id, 0, 0),
        Holder::UncertainReservation(owner) => (PageHolderState::UncertainReservation,
            b"uncertain-reservation", owner.dispatch_id, 0, 0),
        Holder::Active(owner) => (PageHolderState::Active, b"active", owner.dispatch.dispatch_id,
            u64::from(owner.dispatch.lane.index), owner.dispatch.lane.generation),
        Holder::Restoring(owner) => (PageHolderState::Restoring, b"restoring",
            owner.dispatch.dispatch_id,
            u64::from(owner.dispatch.lane.index), owner.dispatch.lane.generation),
        Holder::Uncertain(owner) => (PageHolderState::Uncertain, b"uncertain",
            owner.dispatch.dispatch_id,
            u64::from(owner.dispatch.lane.index), owner.dispatch.lane.generation),
    };
    print_str(b"[receive-page-busy] retained decision/child/parent/holder/dispatch/lane/gen=");
    print_u64(match decision { Decision::NoProgress => 0, Decision::BudgetExhausted => 1,
        Decision::Retry => 2, Decision::PageClear => 3 });
    print_str(b"/"); print_u64(blocker.child.admission_sequence());
    print_str(b"/"); print_u64(blocker.parent.sequence());
    print_str(b"/");
    print_str(state); print_str(b"/"); print_u64(dispatch);
    print_str(b"/"); print_u64(lane); print_str(b"/"); print_u64(generation);
    print_str(b"\n");
    if let Some(pass) = pass.as_ref() {
        crate::component_resume::trace_receive_page_holder_final(pass);
    }
    if crate::spawn_hosts::shared_ingress::owner::runtime::let_receive_parent_wait(blocker).is_ok() {
        print_str(b"[receive-page-busy] parent waits for the page outside the loop\n");
        ingress.receive_page_progress.clear();
        ingress.receive_page_holder_ingress.clear();
        ingress.pending_page_busy = None;
        return Turn::Rescan;
    }
    // Retry and PageClear returned above, so the decision is one of the two terminal ones.
    let decision = if matches!(decision, Decision::BudgetExhausted) {
        PageHolderDecision::BudgetExhausted
    } else {
        PageHolderDecision::NoProgress
    };
    exit.stop = nt_status::NtStatus::DEVICE_BUSY.raw() as u32 as u64;
    exit.stop_ssn = 0;
    exit.record_receive_stop(ReceiveStopReceipt::PageHolder {
        child: blocker.child.admission_sequence(),
        parent: blocker.parent.sequence(),
        stop: PageHolderStop { decision, stage: acquire_stage, holder: held, dispatch },
    });
    Turn::Exit
}

/// The root's idle receive is never reached while a lane runs. Every receive passes through
/// this gate first, so no resume path that left a lane running can make the root wait on it.
#[track_caller]
pub(super) unsafe fn drive_running_lane(
    ingress: &mut Ingress,
    nt_handler: &mut ExecNtHandler,
    exit: &mut LoopExit,
) -> ControlFlow<Turn, ()> {
    let reason: &'static [u8] = match running_lane_gate(
        nt_handler, &mut ingress.parked_turns, &mut ingress.root_start_prerequisite,
    ) {
        ControlFlow::Continue(nt_user_host::component_pump::RunningLaneGate::Idle) => {
            return ControlFlow::Continue(());
        }
        ControlFlow::Continue(nt_user_host::component_pump::RunningLaneGate::Undriven) => {
            b"idle-receive-running-lane"
        }
        ControlFlow::Break(reason) => reason,
    };
    exit.stop = nt_status::NtStatus::DEVICE_BUSY.raw() as u32 as u64;
    exit.stop_ssn = 0;
    exit.record(reason);
    ControlFlow::Break(Turn::Exit)
}

/// Was `component_recv!`.
#[track_caller]
pub(super) unsafe fn receive(
    ingress: &mut Ingress,
    nt_handler: &mut ExecNtHandler,
    exit: &mut LoopExit,
    ep: u64,
    reply: impl FnOnce() -> u64,
) -> ControlFlow<Turn, Received> {
    assert!(crate::executive_ingress::handles(ep));
    let (blocking, scope) = prepare_receive(ingress, nt_handler, exit, false)?;
    settle(ingress, nt_handler, exit, crate::executive_ingress::receive_waiting(reply(), blocking, scope))
}

/// Was `component_client_reply_recv!`. `reply_message` yields the Reply slot, the message
/// length and the four reply registers.
#[track_caller]
pub(super) unsafe fn reply_receive(
    ingress: &mut Ingress,
    nt_handler: &mut ExecNtHandler,
    exit: &mut LoopExit,
    ep: u64,
    reply_message: impl FnOnce() -> (u64, u64, u64, u64, u64, u64),
) -> ControlFlow<Turn, Received> {
    assert!(crate::executive_ingress::handles(ep));
    crate::hot_service_latency_census::reply_preparing();
    let (blocking, scope) = prepare_receive(ingress, nt_handler, exit, true)?;
    let (reply, len, r0, r1, r2, r3) = reply_message();
    settle(ingress, nt_handler, exit,
        crate::executive_ingress::reply_receive_waiting(reply, len, r0, r1, r2, r3, blocking, scope))
}

/// The value-only send result is observed before the next receive. The normal
/// wrapper above preserves all other callers' existing path.
#[track_caller]
pub(super) unsafe fn reply_receive_observed(
    ingress: &mut Ingress,
    nt_handler: &mut ExecNtHandler,
    exit: &mut LoopExit,
    ep: u64,
    reply_message: impl FnOnce() -> (u64, u64, u64, u64, u64, u64),
    on_send: impl FnOnce(crate::ClientReplyTimingObservation),
) -> ControlFlow<Turn, Received> {
    assert!(crate::executive_ingress::handles(ep));
    crate::hot_service_latency_census::reply_preparing();
    let (blocking, scope) = prepare_receive(ingress, nt_handler, exit, true)?;
    let (reply, len, r0, r1, r2, r3) = reply_message();
    settle(ingress, nt_handler, exit, crate::executive_ingress::reply_receive_observed(
        reply, len, r0, r1, r2, r3, on_send, blocking, scope))
}

/// What the root's next receive does under a raised queued-callback fence.
#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) enum QueuedFenceReceive {
    /// No fence remains: the ordinary receive preparation applies.
    Ordinary,
    /// The newest turn is parked on its own parkable action.
    Parked,
    /// A retained owner waits on its own native completion, as in a retained settlement wait.
    /// Only a real completion qualifies: a refused terminal ACK quarantines its row (#652).
    Retained,
}

/// What settling the queued callbacks leaves the root's next receive. `Blocked` is none of
/// these: it is the root's exit.
#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) enum QueuedSettlement {
    /// Every retained callback settled.
    Settled,
    /// The newest callback needs a local child or may retry its restore: its turn can park.
    Parkable,
    /// An owner waits on its own native completion.
    Retained,
}

/// Settle the queued callbacks before a receive. The running-lane gate and the queued fence's
/// receive preparation both settle through this one helper, so they classify every result the
/// same way: a `Blocked` settlement is the exit `queued-callback-blocked` on either path and is
/// never discarded. A retried restore whose child yielded with its lane running gets that
/// child's next turn here, as maintenance's settlement loop gives it: the receive never runs
/// beside a running lane.
pub(super) unsafe fn settle_queued_callbacks_before_receive()
    -> Result<QueuedSettlement, &'static [u8]>
{
    loop {
        let settlement = {
            let _message = crate::ipc_message::SavedMessageBuffer::capture();
            settle_queued_callbacks()
        };
        return match settlement {
            ConnectPumpSettlement::Settled => Ok(QueuedSettlement::Settled),
            ConnectPumpSettlement::Retained => Ok(QueuedSettlement::Retained),
            ConnectPumpSettlement::AwaitingLocalChild => Ok(QueuedSettlement::Parkable),
            ConnectPumpSettlement::RetryableRestore => {
                if ParkedRootQueuedCallbackPermit::retained()
                    .is_some_and(|permit| queued_child_yield_owns_dispatch(&permit))
                {
                    continue;
                }
                Ok(QueuedSettlement::Parkable)
            }
            ConnectPumpSettlement::Blocked => Err(b"queued-callback-blocked"),
            ConnectPumpSettlement::Fault(fault) => Err(fault.reason()),
        };
    }
}

/// A queued-callback turn parks the root only on a parkable action: a child it needs or a
/// restore it may retry. The running-lane gate, or a Call the turn admitted, may already have
/// advanced its callback: a recorded child step, a retired or quarantined claim, a newer claim.
/// That is root work, not a receive failure: settle it once here, as maintenance does, before
/// the receive (#382). Only a proven `Blocked` settlement or a changed owner exits.
///
/// A turn parked on a restore retry is settled here too, once per root event. What refused
/// the retry (another lane's execution, a projection hold, a newer nested ticket, a service
/// wait not yet ready) is root state, released only while the root handles an event, so the
/// event that may have released it is the turn's wake. No timer, and no spin: an unchanged
/// refusal parks the turn again until the next event.
pub(super) unsafe fn settle_queued_fence_before_receive(
    ingress: &mut Ingress,
) -> Result<QueuedFenceReceive, &'static [u8]> {
    if queued_callback_turn_wait(&ingress.parked_turns)
        != Some(nt_driver_start::ParkedWait::ChildCall)
    {
        match settle_queued_callbacks_before_receive()? {
            QueuedSettlement::Parkable => {
                let Some(permit) = ParkedRootQueuedCallbackPermit::retained() else {
                    return Err(b"queued-callback-owner");
                };
                if !ensure_queued_callback_root_turn(&mut ingress.parked_turns, &permit) {
                    return Err(b"queued-callback-owner-changed");
                }
            }
            QueuedSettlement::Settled | QueuedSettlement::Retained => {
                if !settle_parked_queued_callback_turn(&mut ingress.parked_turns) {
                    return Err(b"queued-callback-settle");
                }
            }
        }
        // The turn parks after its owner's own progress: only later progress wakes it.
        ingress.parked_turns.observe_park();
    }
    Ok(if !parked_turn_snapshot().queued_callback_exclusive {
        QueuedFenceReceive::Ordinary
    } else if queued_callback_turn_can_park(&ingress.parked_turns) {
        QueuedFenceReceive::Parked
    } else {
        QueuedFenceReceive::Retained
    })
}

/// Ready the root's next receive and say whether it may block. A parked turn's receive polls
/// when its wake record says progress it has not seen was made (#382). `reply` selects the
/// exit receipts of the reply paths.
unsafe fn prepare_receive(
    ingress: &mut Ingress,
    nt_handler: &mut ExecNtHandler,
    exit: &mut LoopExit,
    reply: bool,
) -> ControlFlow<Turn, (bool, ReceiveScope)> {
    let fail = |exit: &mut LoopExit, receipt: &'static [u8]| {
        exit.stop = nt_status::NtStatus::DEVICE_BUSY.raw() as u32 as u64;
        exit.stop_ssn = 0;
        exit.record(receipt);
        ControlFlow::Break(Turn::Exit)
    };
    let receipt = |receive: &'static [u8], reply_receive: &'static [u8]|
        if reply { reply_receive } else { receive };
    if ingress.parked_turns.file_entry_receive_pending() {
        return fail(exit, receipt(b"file-entry-receive-unconsumed", b"file-entry-reply-receive-unconsumed"));
    }
    drive_running_lane(ingress, nt_handler, exit)?;
    if crate::native_image_pagein_work::owns_receive_child() {
        if let Err(refusal) = crate::receive_child_pagein::prepare_receive() {
            exit.stop = nt_status::NtStatus::DEVICE_BUSY.raw() as u32 as u64;
            exit.stop_ssn = 0;
            exit.record_receive_stop(
                nt_user_host::receive_stop_receipt::ReceiveStopReceipt::PageInShot(refusal));
            return ControlFlow::Break(Turn::Exit);
        }
        // Direct root work cannot make progress while the child owns this receive. The armed
        // storage/page-in shot or an IRQ wakes the exact continuation.
        return ControlFlow::Continue((true, ReceiveScope::Isolated));
    }
    let mut scope = ReceiveScope::HeldExecutor;
    let add_device = parked_turn_snapshot().add_device_exclusive;
    let queued_fence = if add_device || !parked_turn_snapshot().queued_callback_exclusive {
        QueuedFenceReceive::Ordinary
    } else {
        match settle_queued_fence_before_receive(ingress) {
            Ok(queued_fence) => queued_fence,
            Err(reason) => return fail(exit, reason),
        }
    };
    if add_device {
        if !prepare_parked_add_device_receive(&mut ingress.parked_turns, nt_handler) {
            return fail(exit, receipt(b"add-device-receive", b"add-device-reply-receive"));
        }
    } else if queued_fence == QueuedFenceReceive::Parked {
        if !prepare_parked_queued_callback_receive(&mut ingress.parked_turns, nt_handler) {
            return fail(exit, receipt(b"queued-callback-receive", b"queued-callback-reply-receive"));
        }
    } else if queued_fence == QueuedFenceReceive::Retained {
        // Its native completion is the event; no queued-work poll may enter a provider.
        if !prepare_parked_retained_receive(&mut ingress.parked_turns, nt_handler) {
            return fail(exit, receipt(b"retained-receive", b"retained-reply-receive"));
        }
    } else if !crate::spawn_hosts::shared_ingress::owner::runtime::receive_child_pending() {
        if let Some(prepared) = prepare_parked_file_entry_receive(&mut ingress.parked_turns, nt_handler) {
            if !prepared {
                return fail(exit, receipt(b"file-entry-receive", b"file-entry-reply-receive"));
            }
            let Some(token) = ingress.parked_turns.file_entry_receive_token() else {
                return fail(exit, b"file-entry-receive-token");
            };
            scope = ReceiveScope::FileEntryZwWait(token);
        } else {
            if !prepare_service_receive(nt_handler) {
                return fail(exit, receipt(b"queued-work-receive-poll", b"queued-work-reply-poll"));
            }
            scope = ReceiveScope::OrdinaryExecutor;
        }
    }
    if scope == ReceiveScope::HeldExecutor && !add_device {
        match ingress.parked_turns.queued_zw_wait_receive_scope() {
            Ok(Some(selected)) => scope = selected,
            Ok(None) => {}
            Err(()) => return fail(exit, b"queued-zw-wait-receive-scope"),
        }
    }
    // With nothing held, a due component pass runs in the no-message turn after an empty poll.
    let blocks = parked_receive_blocks(ingress, nt_handler)
        && !(scope == ReceiveScope::OrdinaryExecutor
            && crate::component_resume::pass_due_now(core::ptr::from_mut(nt_handler)));
    ControlFlow::Continue((blocks, scope))
}

/// The root's one decision whether its receive may block. A parked turn's receive never
/// blocks while work is ready now (#656); an empty poll runs another selection pass.
pub(super) unsafe fn parked_receive_blocks(ingress: &mut Ingress, handler: &ExecNtHandler) -> bool {
    let ready = root_work_ready_now(handler, &ingress.parked_turns);
    let blocks = ingress.parked_turns.receive_blocks(ready);
    crate::component_resume::trace_kept_start_root_receive(blocks, ready.kept_start_receive);
    crate::component_resume::trace_hook_root_receive(blocks, ready);
    blocks
}
