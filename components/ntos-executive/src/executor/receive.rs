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
        crate::executive_ingress::ReceiveOutcome::RetainedFailure(reason) => {
            print_str(b"[ingress-retained] reason=");
            print_str(reason.name());
            print_str(b"\n");
            exit.stop = nt_status::NtStatus::DEVICE_BUSY.raw() as u32 as u64;
            exit.stop_ssn = 0;
            exit.record(b"ingress-retained");
            ControlFlow::Break(Turn::Exit)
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
        crate::executive_ingress::ReceiveOutcome::SelectionDue => ControlFlow::Break(Turn::Rescan),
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
    let gate = running_lane_gate(
        nt_handler, &mut ingress.parked_turns, &mut ingress.root_start_prerequisite,
    );
    if gate == nt_user_host::component_pump::RunningLaneGate::Idle {
        return ControlFlow::Continue(());
    }
    exit.stop = nt_status::NtStatus::DEVICE_BUSY.raw() as u32 as u64;
    exit.stop_ssn = 0;
    exit.record(b"idle-receive-running-lane");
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
    let call = ingress.served_call.take();
    let outcome = crate::executive_ingress::reply_receive_waiting(
        reply, len, r0, r1, r2, r3,
        || if let Some(call) = call { super::service_quantum::charge(nt_handler, call) },
        blocking, scope);
    settle(ingress, nt_handler, exit, outcome)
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
    let call = ingress.served_call.take();
    let outcome = crate::executive_ingress::reply_receive_observed(
        reply, len, r0, r1, r2, r3,
        |observation| {
            if let Some(call) = call.filter(|_| observation.delivered()) {
                super::service_quantum::charge(nt_handler, call)
            }
            on_send(observation)
        },
        blocking, scope);
    settle(ingress, nt_handler, exit, outcome)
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
    if parked_turn_snapshot().add_device_exclusive {
        if !prepare_parked_add_device_receive(&mut ingress.parked_turns, nt_handler) {
            return fail(exit, receipt(b"add-device-receive", b"add-device-reply-receive"));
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
    // With nothing held, a due component pass or row pass runs in the no-message turn after an
    // empty poll.
    let blocks = parked_receive_blocks(ingress, nt_handler)
        && !(scope == ReceiveScope::OrdinaryExecutor
            && (crate::component_resume::pass_due_now(core::ptr::from_mut(nt_handler))
                || crate::completion_retry::take_receive_poll()));
    ControlFlow::Continue((blocks, scope))
}

/// The root's one decision whether its receive may block. A parked turn's receive never
/// blocks while work is ready now (#656); an empty poll runs another selection pass.
pub(super) unsafe fn parked_receive_blocks(ingress: &mut Ingress, handler: &ExecNtHandler) -> bool {
    #[cfg_attr(feature = "mup-provider-kernel-only", allow(unused_mut))]
    let mut ready = root_work_ready_now(handler, &ingress.parked_turns);
    #[cfg(not(feature = "mup-provider-kernel-only"))]
    {
        ready.first_process = primary_process_may_start(
            handler, &ingress.primary_alias_activation).then_some(0);
    }
    let blocks = ingress.parked_turns.receive_blocks(ready);
    crate::component_resume::trace_kept_start_root_receive(blocks, ready.kept_receive);
    crate::component_resume::trace_hook_root_receive(blocks, ready);
    blocks
}
