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
        crate::executive_ingress::ReceiveOutcome::RetainedFailure => {
            exit.stop = nt_status::NtStatus::DEVICE_BUSY.raw() as u32 as u64;
            exit.stop_ssn = 0;
            exit.record(b"ingress-retained");
            ControlFlow::Break(Turn::Exit)
        }
    }
}

/// One exact holder pass, then retry the selected Receive only on a changed page/lane receipt.
/// A finite per-child budget prevents repeated immediate rearms from starving the retained
/// parent forever. Refusal keeps every child and parent owner in place.
pub(super) unsafe fn page_busy_turn(
    ingress: &mut Ingress,
    handler: &mut ExecNtHandler,
    exit: &mut LoopExit,
    blocker: crate::spawn_hosts::shared_ingress::owner::runtime::ReceivePageBlocker,
) -> Turn {
    use nt_user_host::receive_page_progress::ReceivePageProgressDecision as Decision;
    let pass = crate::component_resume::progress_receive_page_holder(handler);
    let decision = match pass.as_ref() {
        Some(pass) => ingress.receive_page_progress.observe(blocker, pass.before, pass.after),
        None => Decision::NoProgress,
    };
    if matches!(decision, Decision::Retry | Decision::PageClear) {
        ingress.pending_page_busy = Some(blocker);
        return Turn::Next;
    }
    // Terminal-only receipt: 0 no holder pass, 1 no exact wait evidence,
    // 2 no finite ingress permit, 3 permit issued, 4 native Call capture refused.
    let mut acquire_stage = 0;
    if let Some(pass) = pass.as_ref() {
        acquire_stage = 1;
        if let Some((yielded, evidence)) = crate::component_resume::page_holder_wait_evidence(pass) {
            acquire_stage = 2;
            if let Some(permit) = ingress.receive_page_holder_ingress.permit(
                blocker, pass.after, yielded, evidence,
            ) {
                acquire_stage = 3;
                match crate::executive_ingress::receive_page_holder_call(permit) {
                    crate::executive_ingress::HolderCallCapture::Captured
                    | crate::executive_ingress::HolderCallCapture::NotificationHandled => {
                        ingress.pending_page_busy = Some(blocker);
                        return Turn::Next;
                    }
                    crate::executive_ingress::HolderCallCapture::RetainedFailure => {
                        acquire_stage = 4;
                    }
                }
            }
        }
    }
    print_str(b"[receive-page-holder-acquire] terminal-stage=");
    print_u64(acquire_stage);
    print_str(b"\n");
    use nt_user_callback::SharedPageCurrentHolder as Holder;
    let holder = crate::win32k_shared_page_authority::current_holder();
    let (state, dispatch, lane, generation): (&[u8], u64, u64, u64) = match holder {
        Holder::None => (b"none", 0, 0, 0),
        Holder::Reserved(owner) => (b"reserved", owner.dispatch_id, 0, 0),
        Holder::UncertainReservation(owner) =>
            (b"uncertain-reservation", owner.dispatch_id, 0, 0),
        Holder::Active(owner) => (b"active", owner.dispatch.dispatch_id,
            u64::from(owner.dispatch.lane.index), owner.dispatch.lane.generation),
        Holder::Restoring(owner) => (b"restoring", owner.dispatch.dispatch_id,
            u64::from(owner.dispatch.lane.index), owner.dispatch.lane.generation),
        Holder::Uncertain(owner) => (b"uncertain", owner.dispatch.dispatch_id,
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
    exit.stop = nt_status::NtStatus::DEVICE_BUSY.raw() as u32 as u64;
    exit.stop_ssn = 0;
    exit.record(b"receive-page-holder-retained");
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
    match running_lane_gate(nt_handler, ingress.root_add_device_turn.as_ref()) {
        nt_user_host::component_pump::RunningLaneGate::Idle => ControlFlow::Continue(()),
        nt_user_host::component_pump::RunningLaneGate::Undriven => {
            exit.stop = nt_status::NtStatus::DEVICE_BUSY.raw() as u32 as u64;
            exit.stop_ssn = 0;
            exit.record(b"idle-receive-running-lane");
            ControlFlow::Break(Turn::Exit)
        }
    }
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
    drive_running_lane(ingress, nt_handler, exit)?;
    if root_add_device_exclusive_pending() {
        if !prepare_parked_add_device_receive(&mut ingress.root_add_device_turn) {
            exit.stop = nt_status::NtStatus::DEVICE_BUSY.raw() as u32 as u64;
            exit.stop_ssn = 0;
            exit.record(b"add-device-receive");
            return ControlFlow::Break(Turn::Exit);
        }
    } else if root_queued_callback_exclusive_pending() {
        if !prepare_parked_queued_callback_receive(&mut ingress.root_queued_callback_turn) {
            exit.stop = nt_status::NtStatus::DEVICE_BUSY.raw() as u32 as u64;
            exit.stop_ssn = 0;
            exit.record(b"queued-callback-receive");
            return ControlFlow::Break(Turn::Exit);
        }
        if crate::spawn_hosts::shared_ingress::owner::runtime::receive_child_pending()
            && !transfer_selected_queued_callback_ingress(&mut ingress.root_queued_callback_turn)
        {
            exit.stop = nt_status::NtStatus::DEVICE_BUSY.raw() as u32 as u64;
            exit.stop_ssn = 0;
            exit.record(b"queued-callback-child-transfer");
            return ControlFlow::Break(Turn::Exit);
        }
    } else if crate::native_image_pagein_work::owns_receive_child() {
        if !crate::receive_child_pagein::prepare_receive() {
            exit.stop = nt_status::NtStatus::DEVICE_BUSY.raw() as u32 as u64;
            exit.stop_ssn = 0;
            exit.record(b"receive-child-pagein-shot");
            return ControlFlow::Break(Turn::Exit);
        }
    } else if !crate::spawn_hosts::shared_ingress::owner::runtime::receive_child_pending() {
        if !prepare_service_receive(&mut *ingress.delay_queue, nt_handler) {
            exit.stop = nt_status::NtStatus::DEVICE_BUSY.raw() as u32 as u64;
            exit.stop_ssn = 0;
            exit.record(b"queued-work-receive-poll");
            return ControlFlow::Break(Turn::Exit);
        }
    }
    settle(ingress, nt_handler, exit, crate::executive_ingress::receive(reply()))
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
    prepare_reply_receive(ingress, nt_handler, exit, ep)?;
    let (reply, len, r0, r1, r2, r3) = reply_message();
    settle(ingress, nt_handler, exit,
        crate::executive_ingress::reply_receive(reply, len, r0, r1, r2, r3))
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
    prepare_reply_receive(ingress, nt_handler, exit, ep)?;
    let (reply, len, r0, r1, r2, r3) = reply_message();
    settle(ingress, nt_handler, exit,
        crate::executive_ingress::reply_receive_observed(reply, len, r0, r1, r2, r3, on_send))
}

unsafe fn prepare_reply_receive(
    ingress: &mut Ingress,
    nt_handler: &mut ExecNtHandler,
    exit: &mut LoopExit,
    ep: u64,
) -> ControlFlow<Turn, ()> {
    assert!(crate::executive_ingress::handles(ep));
    crate::hot_service_latency_census::reply_preparing();
    drive_running_lane(ingress, nt_handler, exit)?;
    if root_add_device_exclusive_pending() {
        if !prepare_parked_add_device_receive(&mut ingress.root_add_device_turn) {
            exit.stop = nt_status::NtStatus::DEVICE_BUSY.raw() as u32 as u64;
            exit.stop_ssn = 0;
            exit.record(b"add-device-reply-receive");
            return ControlFlow::Break(Turn::Exit);
        }
    } else if root_queued_callback_exclusive_pending() {
        if !prepare_parked_queued_callback_receive(&mut ingress.root_queued_callback_turn) {
            exit.stop = nt_status::NtStatus::DEVICE_BUSY.raw() as u32 as u64;
            exit.stop_ssn = 0;
            exit.record(b"queued-callback-reply-receive");
            return ControlFlow::Break(Turn::Exit);
        }
        if crate::spawn_hosts::shared_ingress::owner::runtime::receive_child_pending()
            && !transfer_selected_queued_callback_ingress(&mut ingress.root_queued_callback_turn)
        {
            exit.stop = nt_status::NtStatus::DEVICE_BUSY.raw() as u32 as u64;
            exit.stop_ssn = 0;
            exit.record(b"queued-callback-child-transfer");
            return ControlFlow::Break(Turn::Exit);
        }
    } else if crate::native_image_pagein_work::owns_receive_child() {
        if !crate::receive_child_pagein::prepare_receive() {
            exit.stop = nt_status::NtStatus::DEVICE_BUSY.raw() as u32 as u64;
            exit.stop_ssn = 0;
            exit.record(b"receive-child-pagein-shot");
            return ControlFlow::Break(Turn::Exit);
        }
    } else if !crate::spawn_hosts::shared_ingress::owner::runtime::receive_child_pending() {
        if !prepare_service_receive(&mut *ingress.delay_queue, nt_handler) {
            exit.stop = nt_status::NtStatus::DEVICE_BUSY.raw() as u32 as u64;
            exit.stop_ssn = 0;
            exit.record(b"queued-work-reply-poll");
            return ControlFlow::Break(Turn::Exit);
        }
    }
    ControlFlow::Continue(())
}
