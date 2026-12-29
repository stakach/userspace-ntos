//! One exact hosted resume; no executive-state reference survives its provider pump.

use super::*;

static REPARK_FAILURE_TRACE: AtomicU64 = AtomicU64::new(0);
static REPARK_CONFLICT_TRACE: AtomicU64 = AtomicU64::new(0);
static NESTED_PROVIDER_OUTER_TRACES: AtomicU64 = AtomicU64::new(0);

fn trace_nested_provider_outer(
    stage: &'static [u8], old_key: nt_component_suspension::SuspensionKey,
    dispatch_id: u64, next_wait: u64, detail: u64,
) {
    print_str(b"[nested-provider-outer] stage="); print_str(stage);
    print_str(b" old-wait/dispatch/next-wait/detail=");
    print_u64(old_key.id); print_str(b"/"); print_u64(dispatch_id);
    print_str(b"/"); print_u64(next_wait); print_str(b"/");
    print_u64(detail); print_str(b"\n");
}

fn trace_repark_failure(
    branch: &'static [u8], lane: nt_component_suspension::LaneHandle,
    key: nt_component_suspension::SuspensionKey, status: u32,
    next: Option<&PendingComponentDispatch>,
    error: Option<nt_component_suspension::LaneError>,
) {
    if REPARK_FAILURE_TRACE.fetch_add(1, Ordering::Relaxed) >= 8 { return; }
    print_str(b"[component-repark-failure] branch="); print_str(branch);
    print_str(b" lane/generation/key-kind/key-id=");
    print_u64(u64::from(lane.index)); print_str(b"/"); print_u64(lane.generation);
    print_str(b"/"); print_u64(key.kind as u64); print_str(b"/"); print_u64(key.id);
    print_str(b" status=0x"); print_hex(status);
    print_str(b" next=");
    print_str(match next {
        None => b"none",
        Some(PendingComponentDispatch::Provider(_)) => b"provider",
        Some(PendingComponentDispatch::Lpc(_)) => b"lpc",
        Some(PendingComponentDispatch::Receive(_)) => b"receive",
        Some(PendingComponentDispatch::ServiceWait(_)) => b"service-wait",
        Some(PendingComponentDispatch::RootMaintenance(_)) => b"root-maintenance",
        Some(PendingComponentDispatch::NestedRestore(_)) => b"nested-restore",
        Some(PendingComponentDispatch::GuiCopyout(_)) => b"gui-copyout",
    });
    print_str(b" error=");
    print_str(match error {
        None => b"none",
        Some(nt_component_suspension::LaneError::InvalidIdentity) => b"invalid-identity",
        Some(nt_component_suspension::LaneError::DuplicateBinding) => b"duplicate-binding",
        Some(nt_component_suspension::LaneError::NoCapacity) => b"no-capacity",
        Some(nt_component_suspension::LaneError::NotFound) => b"not-found",
        Some(nt_component_suspension::LaneError::StaleGeneration) => b"stale-generation",
        Some(nt_component_suspension::LaneError::WrongBinding) => b"wrong-binding",
        Some(nt_component_suspension::LaneError::Busy) => b"busy",
        Some(nt_component_suspension::LaneError::InvalidPhase) => b"invalid-phase",
        Some(nt_component_suspension::LaneError::Suspension(inner)) => match inner {
            nt_component_suspension::SuspensionError::InvalidPhase => b"suspension-invalid-phase",
            nt_component_suspension::SuspensionError::NotTop => b"suspension-not-top",
            nt_component_suspension::SuspensionError::DuplicateIdentity => b"suspension-duplicate-identity",
            _ => b"suspension-other",
        },
    });
    print_str(b"\n");
}

pub(crate) unsafe fn run_hosted(
    nt_handler: *mut ExecNtHandler,
    candidate: Candidate,
) -> Option<ComponentSuspensionRuntimeOutcome> {
    let mut clock = crate::hosted_resume_census::ResumeClock::start();
    let trace_lane = candidate.resume.lane;
    let trace_key = candidate.resume.suspension.key;
    let trace_owner = candidate.owner;
    let source_blocked = crate::spawn_hosts::shared_ingress::owner::runtime::nested::source_ioctl_parent_blocks_provider_resume(
            candidate.owner.dispatch_id,
        );
    if source_blocked {
        trace_preclaim_refusal(b"physical-parent-blocked", trace_lane, trace_key, trace_owner,
            u64::from(source_blocked) << 1);
        return None;
    }
    let lane_resume = candidate.resume;
    let lane = lane_resume.lane;
    let reply_object = lane_resume.binding.reply_object;
    let resume = lane_resume.suspension;
    let Some(frame) = (&*core::ptr::addr_of!(COMPONENT_SUSPENSIONS))
        .frame(lane, resume.key)
        .ok().flatten().cloned() else {
        trace_preclaim_refusal(b"frame-absent", trace_lane, trace_key, trace_owner, 0);
        return None;
    };
    if frame.owner != candidate.owner || frame.admission_sequence != candidate.sequence {
        trace_preclaim_refusal(b"frame-identity-changed", trace_lane, trace_key, trace_owner,
            frame.admission_sequence);
        return None;
    }
    let continuation = match &frame.continuation {
        ComponentNativeContinuation::Hosted(hosted) => hosted,
        ComponentNativeContinuation::Kernel(_) => {
            trace_preclaim_refusal(b"became-kernel", trace_lane, trace_key, trace_owner, 0);
            return None;
        }
    };
    if matches!(continuation.pending, PendingComponentDispatch::Receive(_)
        | PendingComponentDispatch::RootMaintenance(_)
        | PendingComponentDispatch::NestedRestore(_)
        | PendingComponentDispatch::GuiCopyout(_)) {
        trace_preclaim_refusal(b"unsupported-pending-kind", trace_lane, trace_key, trace_owner, 0);
        return None;
    }
    let reply_ready = continuation.return_target.can_resume();
    let client_ready = win32k_glue::win32k_client_context_is_admitted(continuation.pending.client());
    if !reply_ready || !client_ready {
        trace_preclaim_refusal(b"claim-readiness-refused", trace_lane, trace_key, trace_owner,
            u64::from(reply_ready) | (u64::from(client_ready) << 1));
        return None;
    }
    if page_resume_admission(&continuation.pending) == PageResumeAdmission::Busy {
        trace_preclaim_refusal(b"page-busy", trace_lane, trace_key, trace_owner, 0);
        return None;
    }
    // Reserve all handoff storage before entering a provider that may yield a callback.
    // Refusal leaves the selected source wait and its reply authority unchanged.
    let Ok(callback_transfer) = component_callback_transfer::CallbackTransfer::reserve() else {
        trace_preclaim_refusal(b"callback-transfer-capacity", trace_lane, trace_key, trace_owner, 0);
        return None;
    };
    let Some(evidence) = component_terminal::EvidenceReservation::reserve() else {
        trace_preclaim_refusal(b"terminal-evidence-capacity", trace_lane, trace_key, trace_owner, 0);
        return None;
    };
    // #1243: a pump that pauses on its parent's restore needs a nested restore row.
    let Some(nested) = nested_restore_owner::CapacityHold::new() else {
        trace_preclaim_refusal(b"nested-owner-capacity", trace_lane, trace_key, trace_owner, 0);
        return None;
    };
    let reserved = HostedResumeReservations { callback_transfer, evidence, nested };
    // #671: reserve the GUI copyout owner before the provider can pause on a GUI copyout.
    // Dropping the unused reservation releases it; a retained row keeps its owner.
    let Some(gui_reservation) = win32k_glue::ordinary_gui_copyout_owner::Reservation::new() else {
        trace_preclaim_refusal(b"gui-owner-capacity", trace_lane, trace_key, trace_owner, 0);
        return None;
    };
    let admitted = {
        let _durable = allocator::enter_durable();
        (&mut *core::ptr::addr_of_mut!(COMPONENT_SUSPENSIONS)).begin_resume(
            lane,
            reply_object,
            resume.key,
        )
    };
    // Claim-time cancellation/completion is authoritative, not the earlier candidate snapshot.
    let Ok(resume) = admitted else {
        trace_preclaim_refusal(b"begin-resume-refused", trace_lane, trace_key, trace_owner, 0);
        return None;
    };
    let admitted_dispatch = (&*core::ptr::addr_of!(COMPONENT_SUSPENSIONS))
        .active_dispatch_identity(lane)
        .expect("resumed provider retains its dispatch identity")
        .expect("resumed provider retains an active dispatch");
    let provider_resume = matches!(continuation.pending, PendingComponentDispatch::Provider(_));
    if provider_resume {
        PROVIDER_WAIT_RESUMES.fetch_add(1, Ordering::Relaxed);
        if !resume.cancelled {
            PROVIDER_WAIT_SUCCESSFUL_RESUMES.fetch_add(1, Ordering::Relaxed);
        }
    }
    if let Some(boost) = resume.completion.boost.filter(|_| !resume.cancelled) {
        crate::wake_boost::apply(&mut *nt_handler, continuation.pending.client().tid, boost);
    }
    clock.pump_started(match continuation.pending {
        PendingComponentDispatch::Provider(_) => crate::hosted_resume_census::Kind::Provider,
        PendingComponentDispatch::Lpc(_) => crate::hosted_resume_census::Kind::Lpc,
        PendingComponentDispatch::ServiceWait(_) => crate::hosted_resume_census::Kind::ServiceWait,
        _ => crate::hosted_resume_census::Kind::Other,
    });
    let claimed = ClaimedHosted {
        nt_handler, lane, binding: lane_resume.binding, dispatch: admitted_dispatch,
        resume: &resume, frame: &frame, continuation, gui_ticket: gui_reservation.ticket(),
    };
    // Each kind pumps and finishes in its own frame: its completion is never live in this
    // one, nor in a sibling's (#703).
    match &continuation.pending {
        PendingComponentDispatch::Provider(pending) =>
            pump_hosted_provider(&claimed, pending, reserved, &mut clock),
        PendingComponentDispatch::Lpc(pending) =>
            pump_hosted_lpc(&claimed, pending, reserved, &mut clock),
        PendingComponentDispatch::ServiceWait(pending) =>
            pump_hosted_service_wait(&claimed, pending, reserved, &mut clock),
        PendingComponentDispatch::Receive(_) => {
            unreachable!("Receive requires its sealed child boundary")
        }
        PendingComponentDispatch::RootMaintenance(_)
        | PendingComponentDispatch::NestedRestore(_)
        | PendingComponentDispatch::GuiCopyout(_) => None,
    }
}

/// One claimed hosted resume: the exact frame, its continuation and the admitted dispatch
/// that each per-kind pump finishes through.
struct ClaimedHosted<'a> {
    nt_handler: *mut ExecNtHandler,
    lane: nt_component_suspension::LaneHandle,
    binding: nt_component_suspension::LaneBinding,
    dispatch: nt_component_suspension::LaneDispatchIdentity,
    resume: &'a nt_component_suspension::SuspensionResume<ComponentSuspensionCompletion>,
    frame: &'a nt_component_suspension::SuspensionFrame<
        ComponentNativeContinuation,
        ComponentSuspensionCompletion,
    >,
    continuation: &'a HostedNativeContinuation,
    gui_ticket: win32k_glue::ordinary_gui_copyout_owner::Ticket,
}

/// Storage reserved before a provider pump enters, so no handoff it yields can fail on
/// allocation after its effects: a callback transfer, the terminal's retained evidence and a
/// nested restore row.
struct HostedResumeReservations {
    callback_transfer: component_callback_transfer::CallbackTransfer,
    evidence: component_terminal::EvidenceReservation,
    nested: nested_restore_owner::CapacityHold,
}

impl ClaimedHosted<'_> {
    unsafe fn finish(
        &self,
        reserved: HostedResumeReservations,
        pump_completion: &ComponentPumpCompletion,
        trace_nested_provider: bool,
    ) -> Option<ComponentSuspensionRuntimeOutcome> {
        finish_hosted_resume(
            self.nt_handler, self.lane, self.binding, self.dispatch, self.resume, self.frame,
            self.continuation, reserved, pump_completion, trace_nested_provider,
        )
    }
}

#[inline(never)]
unsafe fn pump_hosted_provider(
    claimed: &ClaimedHosted<'_>,
    pending: &win32k_glue::PendingProviderWaitDispatch,
    reserved: HostedResumeReservations,
    clock: &mut crate::hosted_resume_census::ResumeClock,
) -> Option<ComponentSuspensionRuntimeOutcome> {
    let (resume, previous) = (claimed.resume, &claimed.continuation.pending);
    let resumed = win32k_glue::resume_suspended_provider_wait_component(
        claimed.nt_handler,
        *pending,
        resume.key.id,
        resume.completion.status,
    );
    let resumed = match resumed {
        win32k_glue::ProviderWaitResume::Pump(completion) => completion,
        win32k_glue::ProviderWaitResume::GuiCopyoutPending(pump, channel) => {
            clock.pump_finished();
            let gui = ComponentPumpCompletion::GuiCopyoutPending(
                claimed.gui_ticket, *previous, pump, channel,
            );
            return claimed.finish(reserved, &gui, false);
        }
        // Its nested restore row or the terminal quarantine takes the raw pump and Reply.
        win32k_glue::ProviderWaitResume::PauseRetained(pause, pump, channel) => {
            clock.pump_finished();
            let paused = ComponentPumpCompletion::PauseRetained(*previous, pump, channel, pause);
            return claimed.finish(reserved, &paused, false);
        }
    };
    trace_provider_wait_resume_outcome(
        pending.dispatch.dispatch_id, pending.client.pi, pending.client.tid,
        resume.key.id, resume.completion.status, &resumed,
    );
    let pump_completion = component_completion(
        &resumed, previous, claimed.lane, resume.key, claimed.frame.owner,
    );
    let Some(pump_completion) = &pump_completion else { return None; };
    clock.pump_finished();
    let trace_nested_provider = pending.nested_user_callback
        && NESTED_PROVIDER_OUTER_TRACES.fetch_add(1, Ordering::Relaxed) < 4096;
    if trace_nested_provider {
        let (next_wait, detail) = match pump_completion {
            ComponentPumpCompletion::Reparked(PendingComponentDispatch::Provider(next)) =>
                (next.request.header.wait_id, 1),
            ComponentPumpCompletion::Reparked(PendingComponentDispatch::Receive(_)) => (0, 2),
            ComponentPumpCompletion::Reparked(PendingComponentDispatch::ServiceWait(_)) => (0, 3),
            ComponentPumpCompletion::Reparked(PendingComponentDispatch::Lpc(_)) => (0, 4),
            ComponentPumpCompletion::Reparked(_) => (0, 5),
            ComponentPumpCompletion::Completed(_) => (0, 6),
            ComponentPumpCompletion::FailedRetained(_, _) => (0, 7),
            ComponentPumpCompletion::Failed(_) => (0, 8),
            ComponentPumpCompletion::UserCallbackSuspended => (0, 9),
            ComponentPumpCompletion::CaptureRefused(_, _, _) => (0, 10),
            ComponentPumpCompletion::ResumeRefused(_) => (0, 11),
            ComponentPumpCompletion::PauseRetained(_, _, _, _) => (0, 12),
            ComponentPumpCompletion::GuiCopyoutPending(_, _, _, _) => (0, 13),
        };
        trace_nested_provider_outer(b"pump-return", resume.key,
            claimed.frame.owner.dispatch_id, next_wait, detail);
    }
    claimed.finish(reserved, pump_completion, trace_nested_provider)
}

#[inline(never)]
unsafe fn pump_hosted_lpc(
    claimed: &ClaimedHosted<'_>,
    pending: &win32k_glue::PendingLpcWaitDispatch,
    reserved: HostedResumeReservations,
    clock: &mut crate::hosted_resume_census::ResumeClock,
) -> Option<ComponentSuspensionRuntimeOutcome> {
    let (completion, previous) = (&claimed.resume.completion, claimed.continuation.pending);
    let pump_completion = match win32k_glue::resume_suspended_lpc_wait_component(
        *pending,
        completion.lpc_message_id,
        completion.status,
        completion.lpc_reply(),
    ) {
        win32k_glue::LpcWaitPumpCompletion::Completed(dispatch) => {
            ComponentPumpCompletion::Completed(dispatch)
        }
        win32k_glue::LpcWaitPumpCompletion::ProviderReparked(pending) => {
            ComponentPumpCompletion::Reparked(PendingComponentDispatch::Provider(pending))
        }
        win32k_glue::LpcWaitPumpCompletion::Reparked(pending) => {
            ComponentPumpCompletion::Reparked(PendingComponentDispatch::Lpc(pending))
        }
        win32k_glue::LpcWaitPumpCompletion::ReceiveReparked(pending) => {
            ComponentPumpCompletion::Reparked(PendingComponentDispatch::Receive(pending))
        }
        win32k_glue::LpcWaitPumpCompletion::ServiceReparked(pending) => {
            ComponentPumpCompletion::Reparked(PendingComponentDispatch::ServiceWait(pending))
        }
        win32k_glue::LpcWaitPumpCompletion::UserCallbackSuspended => {
            ComponentPumpCompletion::UserCallbackSuspended
        }
        win32k_glue::LpcWaitPumpCompletion::Failed(status) => {
            ComponentPumpCompletion::Failed(status)
        }
        win32k_glue::LpcWaitPumpCompletion::CaptureRefused(_, pump, channel) => {
            ComponentPumpCompletion::CaptureRefused(previous, pump, channel)
        }
        win32k_glue::LpcWaitPumpCompletion::GuiCopyoutPending(pump, channel) => {
            ComponentPumpCompletion::GuiCopyoutPending(claimed.gui_ticket, previous, pump, channel)
        }
        win32k_glue::LpcWaitPumpCompletion::PauseRetained(pause, pump, channel) => {
            ComponentPumpCompletion::PauseRetained(previous, pump, channel, pause)
        }
        win32k_glue::LpcWaitPumpCompletion::RetainedFailure(pending, status) => {
            ComponentPumpCompletion::FailedRetained(
                PendingComponentDispatch::Lpc(pending), status,
            )
        }
    };
    clock.pump_finished();
    claimed.finish(reserved, &pump_completion, false)
}

#[inline(never)]
unsafe fn pump_hosted_service_wait(
    claimed: &ClaimedHosted<'_>,
    pending: &win32k_glue::PendingServiceWaitDispatch,
    reserved: HostedResumeReservations,
    clock: &mut crate::hosted_resume_census::ResumeClock,
) -> Option<ComponentSuspensionRuntimeOutcome> {
    let traced = pending.snapshot.callback_token.map(|token| {
        (pending.snapshot.dispatch, pending.snapshot.client, pending.yielded.token, token)
    });
    let resumed = win32k_glue::resume_suspended_service_wait_component(*pending);
    if let Some((dispatch, client, service_token, callback_token)) = traced {
        win32k_glue::trace_callback_service_wait_resumed(
            dispatch, client, service_token, callback_token, &resumed,
        );
    }
    // Matched in place: the completion is built once, in its own frame (#703).
    let pump_completion = service_wait_completion(claimed, &resumed);
    let Some(pump_completion) = &pump_completion else { return None; };
    clock.pump_finished();
    claimed.finish(reserved, pump_completion, false)
}

/// Map one returned ServiceWait pump to its component completion. `None` leaves the frame
/// with its owner: a fenced page or a nested source deferral.
#[inline(never)]
unsafe fn service_wait_completion(
    claimed: &ClaimedHosted<'_>,
    resumed: &win32k_glue::ServiceWaitPumpCompletion,
) -> Option<ComponentPumpCompletion> {
    let previous = &claimed.continuation.pending;
    Some(match resumed {
        win32k_glue::ServiceWaitPumpCompletion::Restored(completion) => return component_completion(
            completion, previous, claimed.lane, claimed.resume.key, claimed.frame.owner,
        ),
        win32k_glue::ServiceWaitPumpCompletion::ResumeRefused(status) =>
            ComponentPumpCompletion::ResumeRefused(*status),
        win32k_glue::ServiceWaitPumpCompletion::Fenced => return None,
        win32k_glue::ServiceWaitPumpCompletion::ServiceReparked(pending) =>
            ComponentPumpCompletion::Reparked(PendingComponentDispatch::ServiceWait(*pending)),
        win32k_glue::ServiceWaitPumpCompletion::ReceiveReparked(pending) =>
            ComponentPumpCompletion::Reparked(PendingComponentDispatch::Receive(*pending)),
        win32k_glue::ServiceWaitPumpCompletion::CaptureRefused(_, pump, channel) =>
            ComponentPumpCompletion::CaptureRefused(*previous, *pump, *channel),
        win32k_glue::ServiceWaitPumpCompletion::GuiCopyoutPending(pump, channel) =>
            ComponentPumpCompletion::GuiCopyoutPending(claimed.gui_ticket, *previous, *pump, *channel),
        win32k_glue::ServiceWaitPumpCompletion::PauseRetained(pause, pump, channel) =>
            ComponentPumpCompletion::PauseRetained(*previous, *pump, *channel, *pause),
    })
}

/// #671: drive a resumed frame's ordinary GUI copyout. The frame has stayed Resuming under
/// the same owner since its pump paused; once the owner captured the page and completed the
/// Reply, its one classified result finishes that frame through its own key.
#[inline(never)]
pub(crate) unsafe fn resume_gui_copyout(
    nt_handler: *mut ExecNtHandler,
    ticket: win32k_glue::ordinary_gui_copyout_owner::Ticket,
) -> Option<ComponentSuspensionRuntimeOutcome> {
    use win32k_glue::ordinary_gui_copyout_owner as gui;
    let origin = gui::resumed_origin(ticket)?;
    let frame = (&*core::ptr::addr_of!(COMPONENT_SUSPENSIONS))
        .frame(origin.lane, origin.key).ok().flatten().cloned()?;
    let nt_component_suspension::SuspensionPhase::Resuming { completion, cancelled } =
        frame.phase.clone() else {
        gui::quarantine(ticket);
        return None;
    };
    let ComponentNativeContinuation::Hosted(continuation) = &frame.continuation else {
        gui::quarantine(ticket);
        return None;
    };
    if frame.owner != origin.owner || frame.admission_sequence != origin.admission_sequence {
        gui::quarantine(ticket);
        return None;
    }
    // Reserve callback and evidence storage before the receive half can yield either; Busy
    // retries drop them.
    let Ok(callback_transfer) = component_callback_transfer::CallbackTransfer::reserve() else {
        return None;
    };
    let Some(evidence) = component_terminal::EvidenceReservation::reserve() else {
        return None;
    };
    let Some(nested) = nested_restore_owner::CapacityHold::new() else { return None; };
    let reserved = HostedResumeReservations { callback_transfer, evidence, nested };
    match gui::resume_capture_and_reply(ticket) {
        Ok(Some(_)) => {}
        Ok(None) => return None,
        Err(_) => {
            gui::quarantine(ticket);
            return None;
        }
    }
    let resume = nt_component_suspension::SuspensionResume { key: frame.key, completion, cancelled };
    let outcome = finish_gui_copyout(
        nt_handler, ticket, &origin, &resume, &frame, continuation, reserved,
    );
    if outcome.is_some() && !gui::retire_resumed(ticket) {
        gui::quarantine(ticket);
    }
    outcome
}

/// Classify the captured copyout and finish its frame. The classified pump and its
/// completion live only in this frame, after the Reply was captured (#703).
#[inline(never)]
unsafe fn finish_gui_copyout(
    nt_handler: *mut ExecNtHandler,
    ticket: win32k_glue::ordinary_gui_copyout_owner::Ticket,
    origin: &win32k_glue::ResumedOrigin,
    resume: &nt_component_suspension::SuspensionResume<ComponentSuspensionCompletion>,
    frame: &nt_component_suspension::SuspensionFrame<
        ComponentNativeContinuation,
        ComponentSuspensionCompletion,
    >,
    continuation: &HostedNativeContinuation,
    reserved: HostedResumeReservations,
) -> Option<ComponentSuspensionRuntimeOutcome> {
    let classified = win32k_glue::ordinary_gui_copyout_owner::classify_once(ticket);
    let Some(classified) = &classified else { return None; };
    let completion = match *classified {
        win32k_glue::GuiCopyoutResult::Pump(restored) => component_completion(
            &restored, &continuation.pending, origin.lane, origin.key, origin.owner,
        ),
        // #671: the frame stays on its lane's stack while Resuming, so its pause narrows as
        // every resumed pump's does. The raw pump stays retained with the frame's prior owner.
        win32k_glue::GuiCopyoutResult::PauseRetained(pause) => {
            let pump = win32k_glue::ordinary_gui_copyout_owner::pending(ticket)?;
            Some(ComponentPumpCompletion::PauseRetained(continuation.pending, pump.pump, pump.channel,
                pause.resumed()))
        }
    };
    let Some(completion) = &completion else { return None; };
    finish_hosted_resume(
        nt_handler, origin.lane, origin.binding, origin.dispatch, resume, frame, continuation,
        reserved, completion, false,
    )
}

/// #1243: finish a resumed frame whose pump paused until its parent's lane could be restored.
/// The nested restore owner has restored that lane and run the receive half once; the result
/// is settled once and finishes the frame, still Resuming, through its own key.
#[inline(never)]
pub(crate) unsafe fn resume_nested_restore(
    nt_handler: *mut ExecNtHandler,
    ticket: nested_restore_owner::NestedRestoreOwnerTicket,
) -> Option<ComponentSuspensionRuntimeOutcome> {
    use nested_restore_owner as nested;
    let origin = nested::resumed_origin(ticket)?;
    let Some(frame) = (&*core::ptr::addr_of!(COMPONENT_SUSPENSIONS))
        .frame(origin.lane, origin.key).ok().flatten().cloned() else {
        nested::quarantine_resumed(ticket);
        return None;
    };
    let nt_component_suspension::SuspensionPhase::Resuming { completion, cancelled } =
        frame.phase.clone() else {
        nested::quarantine_resumed(ticket);
        return None;
    };
    let ComponentNativeContinuation::Hosted(continuation) = &frame.continuation else {
        nested::quarantine_resumed(ticket);
        return None;
    };
    if frame.owner != origin.owner || frame.admission_sequence != origin.admission_sequence {
        nested::quarantine_resumed(ticket);
        return None;
    }
    // The result stays in its row until this storage exists; a refusal is retried.
    let evidence = component_terminal::EvidenceReservation::reserve()?;
    let hold = nested::CapacityHold::new()?;
    let (Some(result), Some(callback_transfer)) =
        (nested::settle_result(ticket), nested::take_callback_reservation(ticket)) else {
        nested::quarantine_resumed(ticket);
        return None;
    };
    let reserved = HostedResumeReservations { callback_transfer, evidence, nested: hold };
    let completion_kind = nested_completion(ticket, &result, &continuation.pending, &origin);
    let Some(pump_completion) = &completion_kind else {
        nested::quarantine_resumed(ticket);
        return None;
    };
    let resume = nt_component_suspension::SuspensionResume { key: frame.key, completion, cancelled };
    let outcome = finish_hosted_resume(
        nt_handler, origin.lane, origin.binding, origin.dispatch, &resume, &frame, continuation,
        reserved, pump_completion, false,
    );
    if outcome.is_none() || !nested::retire_resumed(ticket) {
        nested::quarantine_resumed(ticket);
    }
    outcome
}

/// Map a restored parent's settled result to its resumed frame's completion. A stop with no
/// wait owner keeps its raw pump, as every resumed pump's does.
#[inline(never)]
unsafe fn nested_completion(
    ticket: nested_restore_owner::NestedRestoreOwnerTicket,
    result: &win32k_glue::NestedRestorePumpCompletion,
    previous: &PendingComponentDispatch,
    origin: &win32k_glue::ResumedOrigin,
) -> Option<ComponentPumpCompletion> {
    use nt_user_host::pump_pause::ResumePumpPause;
    use win32k_glue::NestedRestorePumpCompletion as Nested;
    match *result {
        Nested::Restored(completion) => component_completion(
            &completion, previous, origin.lane, origin.key, origin.owner,
        ),
        Nested::ReceiveReparked(next) =>
            Some(ComponentPumpCompletion::Reparked(PendingComponentDispatch::Receive(next))),
        Nested::ServiceReparked(next) =>
            Some(ComponentPumpCompletion::Reparked(PendingComponentDispatch::ServiceWait(next))),
        Nested::NestedReparked(_) | Nested::MaintenanceReparked(_)
        | Nested::RetainedFailure(_) => {
            let snapshot = nested_restore_owner::pending(ticket)?.snapshot;
            Some(match snapshot.pump.pause().resumed() {
                ResumePumpPause::CaptureRefused => ComponentPumpCompletion::CaptureRefused(
                    *previous, snapshot.pump, snapshot.channel),
                pause => ComponentPumpCompletion::PauseRetained(
                    *previous, snapshot.pump, snapshot.channel, pause),
            })
        }
    }
}

/// Resume only the exact Receive child boundary retained by the physical parent owner.
/// Keep its large retained frame and pending-dispatch copies off the outer service loop stack.
#[inline(never)]
pub(crate) unsafe fn run_receive(
    nt_handler: *mut ExecNtHandler,
    boundary: crate::spawn_hosts::shared_ingress::owner::runtime::ReceiveSettlementBoundary,
) -> Result<Option<crate::spawn_hosts::shared_ingress::owner::runtime::ReceiveSettlementBoundary>, ()> {
    use crate::spawn_hosts::shared_ingress::owner::runtime;
    // Reserve the terminal's evidence storage before anything is claimed: refusal leaves the
    // boundary with its owners and no effect.
    let Some(evidence) = component_terminal::EvidenceReservation::reserve() else {
        return Ok(Some(boundary));
    };
    // #671: reserve the GUI copyout owner before the restore begins. Refusal has no effect;
    // the same settled boundary is retried later.
    let Some(gui_reservation) = win32k_glue::ordinary_gui_copyout_owner::Reservation::new() else {
        return Ok(Some(boundary));
    };
    let Some(nested) = nested_restore_owner::CapacityHold::new() else {
        return Ok(Some(boundary));
    };
    let mut frame_begun = false;
    // Matched in place: moving the prepared frame out would copy it into a second slot that
    // stays live across the Receive pump (#703).
    let prepared = prepare_receive(&boundary, &mut frame_begun);
    let Some(prepared) = &prepared else {
        if frame_begun {
            if let Some(parent) = boundary.parent.as_ref() {
                let _ = runtime::nested::quarantine_claimed_receive_parent(parent.ticket());
            }
            return Err(());
        }
        return Ok(Some(boundary));
    };
    let pumped = win32k_glue::resume_suspended_receive_component(prepared.pending(), boundary);
    finish_receive(nt_handler, prepared, pumped, gui_reservation.ticket(), evidence, nested)
}

/// Retire or rearm the exact Receive frame from its returned pump. It runs after the pump
/// returned, so its completion copies are never live across the Receive (#703).
#[inline(never)]
unsafe fn finish_receive(
    nt_handler: *mut ExecNtHandler,
    prepared: &PreparedReceive,
    pumped: win32k_glue::ReceivePumpCompletion,
    gui_ticket: win32k_glue::ordinary_gui_copyout_owner::Ticket,
    evidence: component_terminal::EvidenceReservation,
    nested: nested_restore_owner::CapacityHold,
) -> Result<Option<crate::spawn_hosts::shared_ingress::owner::runtime::ReceiveSettlementBoundary>, ()> {
    let (lane, frame, continuation) = (prepared.lane, &prepared.frame, prepared.continuation());
    let (pump_completion, callback_transfer) = match pumped {
        win32k_glue::ReceivePumpCompletion::Restored(completion, transfer) =>
            match component_completion(
                &completion, &continuation.pending, lane, frame.key, frame.owner,
            ) {
                Some(completion) => (completion, transfer),
                None => return Ok(None),
            },
        win32k_glue::ReceivePumpCompletion::CaptureRefused(_, pump, channel, transfer) =>
            (ComponentPumpCompletion::CaptureRefused(continuation.pending, pump, channel),
                transfer),
        win32k_glue::ReceivePumpCompletion::PauseRetained(pause, pump, channel, transfer) =>
            (ComponentPumpCompletion::PauseRetained(continuation.pending, pump, channel,
                pause), transfer),
        win32k_glue::ReceivePumpCompletion::GuiCopyoutPending(pump, channel, transfer) =>
            (ComponentPumpCompletion::GuiCopyoutPending(gui_ticket, continuation.pending, pump,
                channel), transfer),
        win32k_glue::ReceivePumpCompletion::Reparked(next) => {
            rearm_receive_reparked(prepared, &next);
            return Ok(None);
        }
        win32k_glue::ReceivePumpCompletion::ServiceReparked(next) => {
            rearm_receive_service_wait(prepared, &next);
            return Ok(None);
        }
        win32k_glue::ReceivePumpCompletion::Deferred(boundary) => {
            // No callback input or capability has been captured into this reserved storage.
            // The exact Parent, child permit and Resuming frame remain retained by their owners.
            return Ok(Some(boundary));
        }
        win32k_glue::ReceivePumpCompletion::Fenced => return Err(()),
    };
    let outcome = finish_hosted_resume(
        nt_handler,
        lane,
        prepared.binding,
        prepared.dispatch,
        &prepared.resume,
        frame,
        continuation,
        HostedResumeReservations { callback_transfer, evidence, nested },
        &pump_completion,
        false,
    );
    assert!(
        outcome.is_some(),
        "restored Receive retains its terminal or re-wait owner"
    );
    Ok(None)
}

/// The exact Receive frame and its resume authority, captured before the pump. The frame is
/// held once; its hosted continuation and Receive dispatch are borrowed from it, not copied.
struct PreparedReceive {
    lane: nt_component_suspension::LaneHandle,
    binding: nt_component_suspension::LaneBinding,
    dispatch: nt_component_suspension::LaneDispatchIdentity,
    frame: nt_component_suspension::SuspensionFrame<
        ComponentNativeContinuation,
        ComponentSuspensionCompletion,
    >,
    resume: nt_component_suspension::SuspensionResume<ComponentSuspensionCompletion>,
}

impl PreparedReceive {
    /// `prepare_receive` admits only a hosted Receive frame.
    fn continuation(&self) -> &HostedNativeContinuation {
        match &self.frame.continuation {
            ComponentNativeContinuation::Hosted(continuation) => continuation,
            _ => unreachable!("prepared Receive frame is hosted"),
        }
    }

    fn pending(&self) -> &win32k_glue::PendingReceiveDispatch {
        match &self.continuation().pending {
            PendingComponentDispatch::Receive(pending) => pending,
            _ => unreachable!("prepared Receive frame holds a Receive dispatch"),
        }
    }
}

/// Authenticate the settled child boundary and begin its frame's restore. `frame_begun` records
/// that the lane entered Resuming, so a later refusal fences rather than retries the parent.
#[inline(never)]
unsafe fn prepare_receive(
    boundary: &crate::spawn_hosts::shared_ingress::owner::runtime::ReceiveSettlementBoundary,
    frame_begun: &mut bool,
) -> Option<PreparedReceive> {
    use crate::spawn_hosts::shared_ingress::owner::runtime;
    let handle = boundary.parent.as_ref()?;
    let capture = |dispatch: nt_component_suspension::LaneDispatchIdentity| {
        // Settlement certifies the captured child lifetime. Its current row may have retired
        // or been reused after ACK; re-admission cannot revoke that exact settled receipt.
        let lane = dispatch.lane();
        let key = nt_component_suspension::SuspensionKey::receive(
            boundary.key.child.admission_sequence(),
        );
        let lanes = &*core::ptr::addr_of!(COMPONENT_SUSPENSIONS);
        let frame = lanes
            .frame(lane, key)
            .map_err(|_| runtime::Error::Admission)?
            .ok_or(runtime::Error::Admission)?
            .clone();
        let ComponentNativeContinuation::Hosted(continuation) = frame.continuation else {
            return Err(runtime::Error::Admission);
            };
            let PendingComponentDispatch::Receive(pending) = continuation.pending else {
                return Err(runtime::Error::Admission);
            };
            if pending.yielded.parent != boundary.key.parent
                || pending.yielded.child != boundary.key.child
                || pending.yielded.owner != frame.owner
                || !continuation.return_target.can_resume()
                || !win32k_glue::win32k_client_context_is_admitted(pending.snapshot.client)
            {
                return Err(runtime::Error::Admission);
            }
            let binding = lanes.binding(lane).map_err(|_| runtime::Error::Admission)?;
            Ok((lane, binding, dispatch, frame))
    };
    let (lane, binding, dispatch, frame) = if boundary.restore_pending {
        // The Parent row authenticates the exact pending phase before its physical retry.
        // The lane has already consumed Waiting; never enter begin_receive_restore again.
        capture(boundary.key.parent.dispatch()).ok()?
    } else {
        runtime::nested::with_receive_restore(handle, |scope, permit| {
            if scope.identity() != boundary.key.parent
                || permit.admission_key() != boundary.key.child
            {
                return Err(runtime::Error::Admission);
            }
            capture(scope.dispatch())
        }).ok()?
    };
    let resume = if boundary.restore_pending {
        let nt_component_suspension::SuspensionPhase::Resuming { completion, cancelled } =
            &frame.phase else { return None };
        nt_component_suspension::SuspensionResume {
            key: frame.key,
            completion: completion.clone(),
            cancelled: *cancelled,
        }
    } else {
        let resume = runtime::nested::with_receive_restore(handle, |scope, permit| {
            // Internal readiness only: no completion value reaches a provider or user.
            (&mut *core::ptr::addr_of_mut!(COMPONENT_SUSPENSIONS))
                .begin_receive_restore(
                    scope, frame.key, frame.owner, permit.settlement(),
                    ComponentSuspensionCompletion::receive_ready(),
                )
                .map_err(|_| runtime::Error::Admission)
        }).ok()?;
        *frame_begun = true;
        if runtime::nested::record_receive_frame_resuming(handle, boundary.key).is_err() {
            return None;
        }
        resume
    };
    Some(PreparedReceive { lane, binding, dispatch, frame, resume })
}

/// A Receive reparked under its original exact continuation owner.
#[inline(never)]
unsafe fn rearm_receive_reparked(
    prepared: &PreparedReceive,
    next: &win32k_glue::PendingReceiveDispatch,
) {
    use crate::spawn_hosts::shared_ingress::owner::runtime;
    let next = *next;
    assert!(
        next.yielded.replaces == Some(prepared.frame.key) && next.yielded.owner == prepared.frame.owner,
        "Receive repark retains the original exact continuation owner"
    );
    let next_key = component_suspension_key(PendingComponentDispatch::Receive(next));
    let sequence = next_dispatcher_wait_sequence();
    let next_continuation = ComponentNativeContinuation::Hosted(HostedNativeContinuation {
        pending: PendingComponentDispatch::Receive(next),
        return_target: prepared.continuation().return_target,
        destination: prepared.continuation().destination,
    });
    runtime::with_bound_receive_scope(next.yielded.parent, |scope| {
        (&mut *core::ptr::addr_of_mut!(COMPONENT_SUSPENSIONS))
            .rearm_receive_owned(
                scope,
                prepared.frame.key,
                next_key,
                sequence,
                prepared.frame.owner,
                next.yielded.child,
                next_continuation,
            )
            .map(|_| ())
            .map_err(|_| runtime::Error::Admission)
    })
    .expect(
        "Receive repark retains both sealed child and original continuation on refusal",
    );
}

/// A Receive whose provider now waits on a service, transferred to its service-wait owner.
#[inline(never)]
unsafe fn rearm_receive_service_wait(
    prepared: &PreparedReceive,
    next: &win32k_glue::PendingServiceWaitDispatch,
) {
    let next = *next;
    let yielded = next.yielded;
    let next_owner = service_wait_expected_owner(next)
        .expect("restored Receive retains its service wait provider identity");
    let next_key = component_suspension_key(PendingComponentDispatch::ServiceWait(next));
    let next_continuation = ComponentNativeContinuation::Hosted(HostedNativeContinuation {
        pending: PendingComponentDispatch::ServiceWait(next),
        return_target: prepared.continuation().return_target,
        destination: prepared.continuation().destination,
    });
    (&mut *core::ptr::addr_of_mut!(COMPONENT_SUSPENSIONS))
        .rearm_service_wait_external_owned(
            prepared.lane, yielded.reply, yielded.dispatch, yielded.token,
            prepared.frame.key, next_key, next_dispatcher_wait_sequence(), next_owner,
            next_continuation,
        )
        .unwrap_or_else(|(error, _)| {
            panic!("Receive to service wait transfer lost exact owner: {:?}", error)
        });
}

/// The one mapping from a restored provider pump result to a component completion. `None`
/// is a nested source deferral: its exact owner keeps the frame, so this resume stops here.
#[inline(never)]
unsafe fn component_completion(
    completion: &win32k_glue::ProviderWaitPumpCompletion,
    previous: &PendingComponentDispatch,
    lane: nt_component_suspension::LaneHandle,
    key: nt_component_suspension::SuspensionKey,
    owner: nt_component_suspension::SuspensionOwner,
) -> Option<ComponentPumpCompletion> {
    use win32k_glue::ProviderWaitPumpCompletion as Restored;
    Some(match *completion {
        Restored::NestedSourceDeferred => {
            crate::spawn_hosts::shared_ingress::owner::runtime::nested::trace_deferred_resume_owner(
                lane, key, owner,
            );
            return None;
        }
        Restored::Completed(dispatch) => ComponentPumpCompletion::Completed(dispatch),
        Restored::Reparked(pending) =>
            ComponentPumpCompletion::Reparked(PendingComponentDispatch::Provider(pending)),
        Restored::LpcReparked(pending) =>
            ComponentPumpCompletion::Reparked(PendingComponentDispatch::Lpc(pending)),
        Restored::ReceiveReparked(pending) =>
            ComponentPumpCompletion::Reparked(PendingComponentDispatch::Receive(pending)),
        Restored::ServiceReparked(pending) =>
            ComponentPumpCompletion::Reparked(PendingComponentDispatch::ServiceWait(pending)),
        Restored::UserCallbackSuspended => ComponentPumpCompletion::UserCallbackSuspended,
        Restored::Failed(status) => ComponentPumpCompletion::Failed(status),
        Restored::CaptureRefused(_, pump, channel) =>
            ComponentPumpCompletion::CaptureRefused(*previous, pump, channel),
        Restored::RetainedFailure(pending, status) => ComponentPumpCompletion::FailedRetained(
            PendingComponentDispatch::Provider(pending), status,
        ),
    })
}

unsafe fn finish_hosted_resume(
    nt_handler: *mut ExecNtHandler,
    lane: nt_component_suspension::LaneHandle,
    original_binding: nt_component_suspension::LaneBinding,
    admitted_dispatch: nt_component_suspension::LaneDispatchIdentity,
    resume: &nt_component_suspension::SuspensionResume<ComponentSuspensionCompletion>,
    frame: &nt_component_suspension::SuspensionFrame<
        ComponentNativeContinuation,
        ComponentSuspensionCompletion,
    >,
    continuation: &HostedNativeContinuation,
    reserved: HostedResumeReservations,
    pump_completion: &ComponentPumpCompletion,
    trace_nested_provider: bool,
) -> Option<ComponentSuspensionRuntimeOutcome> {
    let HostedResumeReservations { mut callback_transfer, evidence, nested } = reserved;
    // An authenticated interim Call may replace the lane's Reply while the provider runs.
    // Its dispatch epoch and physical executor remain the same, but the pre-pump Reply is stale.
    let current_binding = (&*core::ptr::addr_of!(COMPONENT_SUSPENSIONS))
        .binding(lane)
        .expect("provider return retains its exact lane");
    assert_eq!(current_binding.executor_id, original_binding.executor_id);
    assert_eq!(
        current_binding.receive_endpoint,
        original_binding.receive_endpoint
    );
    let dispatch = (&*core::ptr::addr_of!(COMPONENT_SUSPENSIONS))
        .active_dispatch_identity(lane)
        .expect("provider return retains its dispatch identity")
        .expect("provider return retains an active dispatch");
    assert_eq!(dispatch, admitted_dispatch);
    let reply_object = current_binding.reply_object;
    let row = ResumedRow { lane, reply_object, key: resume.key, owner: frame.owner };
    // Each payload-carrying arm runs in its own frame and borrows its payload, so a moved pump,
    // terminal or continuation copy is paid only by the arm that owns it (#703).
    match pump_completion {
        ComponentPumpCompletion::Completed(dispatch) => {
            retain_completed_terminal(row, dispatch);
            Some(ComponentSuspensionRuntimeOutcome::Terminal)
        }
        ComponentPumpCompletion::UserCallbackSuspended => {
            let captured = callback_transfer.capture(
                continuation.pending.client(),
                lane,
                frame.owner.dispatch_id,
            );
            component_terminal::retain_callback_transfer(
                lane,
                reply_object,
                resume.key,
                frame.owner,
                callback_transfer,
                captured,
            );
            Some(ComponentSuspensionRuntimeOutcome::Terminal)
        }
        ComponentPumpCompletion::ResumeRefused(status) => {
            // Proven pre-effect: nothing reached the provider. Quarantine only this lane and
            // fail only this frame's client; every other lane and client keeps running.
            (&mut *core::ptr::addr_of_mut!(COMPONENT_SUSPENSIONS))
                .refuse_resume_no_effects(lane, reply_object, resume.key, frame.owner, *status as u32)
                .unwrap_or_else(|error| panic!("refused resume lost its running owner: {:?}", error));
            component_terminal::fail_refused_client(lane, resume.key, *continuation);
            Some(ComponentSuspensionRuntimeOutcome::Terminal)
        }
        ComponentPumpCompletion::Failed(status) => {
            // Failed includes pre-entry rejection, a still-parked provider, and uncertain
            // post-entry cleanup. Only Completed carries proof of an actual provider return.
            retain_incomplete(row, b"pump-failed", None, *status as u32, evidence);
            Some(ComponentSuspensionRuntimeOutcome::Terminal)
        }
        ComponentPumpCompletion::FailedRetained(next, status) => {
            // Page restoration was refused before publishing a result or entering the
            // provider. Keep the exact suspended owner in the terminal quarantine.
            retain_incomplete(row, b"pump-restore-refused", Some(next), *status as u32, evidence);
            Some(ComponentSuspensionRuntimeOutcome::Terminal)
        }
        ComponentPumpCompletion::GuiCopyoutPending(ticket, previous, pump, channel) => {
            let origin = resumed_origin(lane, original_binding, admitted_dispatch, frame, previous);
            Some(retain_gui_copyout(row, origin, ticket, previous, pump, channel, evidence))
        }
        ComponentPumpCompletion::PauseRetained(previous, pump, channel, pause) => {
            use nt_user_host::pump_pause::ResumePumpPause;
            // #1243: the parent's lane is parked until a newer one inside it unwinds. The
            // frame stays Resuming and the nested restore owner finishes it.
            if matches!(pause,
                ResumePumpPause::NestedRestore | ResumePumpPause::NestedRestoreQuarantined)
            {
                let origin =
                    resumed_origin(lane, original_binding, admitted_dispatch, frame, previous);
                return Some(retain_nested_restore(
                    row, origin, previous, pump, channel, *pause, nested, evidence,
                ));
            }
            // #671: a Wall, or a pause that no win32k channel makes. Its raw pump and Reply
            // stay in the terminal quarantine; it is never a status.
            retain_paused(row, previous, pump, channel, *pause, evidence);
            Some(ComponentSuspensionRuntimeOutcome::Terminal)
        }
        ComponentPumpCompletion::CaptureRefused(previous, pump, channel) => {
            retain_refused_capture(row, previous, pump, channel, evidence);
            Some(ComponentSuspensionRuntimeOutcome::Terminal)
        }
        ComponentPumpCompletion::Reparked(next) =>
            rearm_reparked(nt_handler, row, continuation, next, trace_nested_provider, evidence),
    }
}

/// The running lane row one resumed frame retires or rearms through.
#[derive(Clone, Copy)]
struct ResumedRow {
    lane: nt_component_suspension::LaneHandle,
    reply_object: u64,
    key: nt_component_suspension::SuspensionKey,
    owner: nt_component_suspension::SuspensionOwner,
}

#[inline(never)]
unsafe fn retain_completed_terminal(row: ResumedRow, dispatch: &win32k_glue::CompletedWin32kDispatch) {
    (&mut *core::ptr::addr_of_mut!(COMPONENT_SUSPENSIONS))
        .retain_terminal_running(
            row.lane,
            row.reply_object,
            row.key,
            row.owner,
            component_terminal::NativeTerminal::completed(*dispatch),
        )
        .unwrap_or_else(|(error, _)| {
            panic!("completed component lost its terminal owner: {:?}", error)
        });
}

/// Retain an incomplete provider in terminal quarantine, with its rejected repark if any.
#[inline(never)]
unsafe fn retain_incomplete(
    row: ResumedRow,
    branch: &'static [u8],
    next: Option<&PendingComponentDispatch>,
    status: u32,
    evidence: component_terminal::EvidenceReservation,
) {
    trace_repark_failure(branch, row.lane, row.key, status, next, None);
    component_terminal::retain_incomplete_provider(
        row.lane, row.reply_object, row.key, row.owner, next.copied(), status, evidence,
    );
}

/// The exact frame a resumed pump's pause owner finishes later.
fn resumed_origin(
    lane: nt_component_suspension::LaneHandle,
    binding: nt_component_suspension::LaneBinding,
    dispatch: nt_component_suspension::LaneDispatchIdentity,
    frame: &nt_component_suspension::SuspensionFrame<
        ComponentNativeContinuation,
        ComponentSuspensionCompletion,
    >,
    previous: &PendingComponentDispatch,
) -> win32k_glue::ResumedOrigin {
    // A nested frame completes against its callback continuation, as its own resume
    // would; a Receive frame's parent row is already gone.
    let nested_user_callback = match previous {
        PendingComponentDispatch::Provider(pending) => pending.nested_user_callback,
        PendingComponentDispatch::Lpc(pending) => pending.nested_user_callback,
        PendingComponentDispatch::ServiceWait(pending) =>
            pending.snapshot.callback_token.is_some(),
        PendingComponentDispatch::Receive(_) => false,
        // No resume of these returns such a pause; resumed_dispatch refuses them.
        PendingComponentDispatch::RootMaintenance(_)
        | PendingComponentDispatch::NestedRestore(_)
        | PendingComponentDispatch::GuiCopyout(_) => false,
    };
    win32k_glue::ResumedOrigin {
        lane, binding, dispatch, key: frame.key,
        owner: frame.owner, admission_sequence: frame.admission_sequence,
        service_wait: matches!(previous, PendingComponentDispatch::ServiceWait(_)),
        nested_user_callback,
    }
}

/// A resumed frame's dispatch, client, callback token and saved arguments. Only a service wait
/// reparks with its parent callback token; provider, LPC and Receive reparks carry none, as
/// their own resumes build them.
#[inline(never)]
fn resumed_dispatch(previous: &PendingComponentDispatch) -> (
    nt_user_callback::DispatchContext, win32k_glue::Win32kClientContext, Option<u64>, u32,
    [u8; win32k_glue::COMPLETED_ARG_SNAPSHOT_BYTES],
) {
    match previous {
        PendingComponentDispatch::Provider(pending) => (pending.dispatch, pending.client,
            None, pending.arg_snapshot_len, pending.arg_snapshot),
        PendingComponentDispatch::Lpc(pending) => (pending.dispatch, pending.client,
            None, pending.arg_snapshot_len, pending.arg_snapshot),
        PendingComponentDispatch::ServiceWait(pending) => (pending.snapshot.dispatch,
            pending.snapshot.client, pending.snapshot.callback_token,
            pending.snapshot.arg_snapshot_len, pending.snapshot.arg_snapshot),
        PendingComponentDispatch::Receive(pending) => (pending.snapshot.dispatch,
            pending.snapshot.client, None, pending.snapshot.arg_snapshot_len,
            pending.snapshot.arg_snapshot),
        PendingComponentDispatch::RootMaintenance(_)
        | PendingComponentDispatch::NestedRestore(_)
        | PendingComponentDispatch::GuiCopyout(_) =>
            panic!("only provider, LPC, service-wait and receive resumes own a paused pump"),
    }
}

/// #1243: the frame stays Resuming while the nested restore owner retries the parent's restore
/// and runs its receive half; `resume_nested_restore` then finishes it through this same key.
/// The pump's page is already parked, so its snapshot is what the receive half takes back.
#[inline(never)]
unsafe fn retain_nested_restore(
    row: ResumedRow,
    origin: win32k_glue::ResumedOrigin,
    previous: &PendingComponentDispatch,
    pump: &spawn_hosts::PumpResult,
    channel: &spawn_hosts::PumpChannel,
    pause: nt_user_host::pump_pause::ResumePumpPause,
    nested: nested_restore_owner::CapacityHold,
    evidence: component_terminal::EvidenceReservation,
) -> ComponentSuspensionRuntimeOutcome {
    let (dispatch, client, callback_token, arg_snapshot_len, arg_snapshot) =
        resumed_dispatch(previous);
    let shared_resume = win32k_glue::try_capture_exact_shared_resume_snapshot(dispatch, client);
    let retained = shared_resume.is_some_and(|shared_resume| {
        let pending = win32k_glue::PendingNestedRestoreDispatch {
            snapshot: win32k_glue::SuspendedPumpSnapshot {
                pump: *pump, channel: *channel, dispatch, client, shared_resume, callback_token,
                arg_snapshot_len, arg_snapshot,
            },
            origin: win32k_glue::NestedRestoreOrigin {
                nested_user_callback: origin.nested_user_callback,
                service_wait: origin.service_wait,
                outer_callback: None,
                registered_client: false,
                owner: Some(row.owner),
            },
        };
        nested_restore_owner::retain_resumed(nested, &pending, origin)
    });
    if retained { return ComponentSuspensionRuntimeOutcome::Parked; }
    component_terminal::retain_paused_pump(
        row.lane, row.reply_object, row.key, row.owner, *previous, *pump, *channel, pause, evidence,
    );
    ComponentSuspensionRuntimeOutcome::Terminal
}

/// #671: the frame stays Resuming while the GUI copyout owner captures its page and drives the
/// Reply; `resume_gui_copyout` then finishes it through this same key.
#[inline(never)]
unsafe fn retain_gui_copyout(
    row: ResumedRow,
    origin: win32k_glue::ResumedOrigin,
    ticket: &win32k_glue::ordinary_gui_copyout_owner::Ticket,
    previous: &PendingComponentDispatch,
    pump: &spawn_hosts::PumpResult,
    channel: &spawn_hosts::PumpChannel,
    evidence: component_terminal::EvidenceReservation,
) -> ComponentSuspensionRuntimeOutcome {
        let (dispatch, client, callback_token, arg_snapshot_len, arg_snapshot) =
            resumed_dispatch(previous);
        if win32k_glue::retain_resumed_gui_copyout(
            *ticket, *pump, *channel, dispatch, client, callback_token, arg_snapshot_len,
            arg_snapshot, origin,
        ) {
            return ComponentSuspensionRuntimeOutcome::Parked;
        }
        // The row refused the exact page; the page is parked and the pump stays retained.
        component_terminal::retain_paused_pump(
            row.lane, row.reply_object, row.key, row.owner, *previous, *pump, *channel,
            nt_user_host::pump_pause::ResumePumpPause::GuiCopyoutPending, evidence,
        );
        ComponentSuspensionRuntimeOutcome::Terminal
}

#[inline(never)]
unsafe fn retain_paused(
    row: ResumedRow,
    previous: &PendingComponentDispatch,
    pump: &spawn_hosts::PumpResult,
    channel: &spawn_hosts::PumpChannel,
    pause: nt_user_host::pump_pause::ResumePumpPause,
    evidence: component_terminal::EvidenceReservation,
) {
    component_terminal::retain_paused_pump(
        row.lane, row.reply_object, row.key, row.owner, *previous, *pump, *channel, pause,
        evidence,
    );
}

#[inline(never)]
unsafe fn retain_refused_capture(
    row: ResumedRow,
    previous: &PendingComponentDispatch,
    pump: &spawn_hosts::PumpResult,
    channel: &spawn_hosts::PumpChannel,
    evidence: component_terminal::EvidenceReservation,
) {
    let refusal = pump.provider_wait_capture_refusal
        .expect("capture refusal must retain its labelled Call observation");
    let status = match refusal.reason {
        spawn_hosts::ProviderWaitCaptureRefusalReason::BadBadge =>
            nt_process::STATUS_INVALID_PARAMETER,
        spawn_hosts::ProviderWaitCaptureRefusalReason::MissingLanePage =>
            nt_process::STATUS_INVALID_HANDLE,
    };
    component_terminal::retain_capture_refused(
        row.lane, row.reply_object, row.key, row.owner,
        *previous, *pump, *channel, status, evidence,
    );
}

/// A resumed ServiceWait that reached a Receive rearms under its sealed child scope.
#[inline(never)]
unsafe fn rearm_reparked_receive(
    row: ResumedRow,
    continuation: &HostedNativeContinuation,
    next: &PendingComponentDispatch,
    pending: &win32k_glue::PendingReceiveDispatch,
) {
    assert!(pending.yielded.replaces == Some(row.key)
        && pending.yielded.owner == row.owner,
        "service wait to Receive retains exact prior owner");
    let next_key = component_suspension_key(*next);
    let sequence = next_dispatcher_wait_sequence();
    let mut next_continuation = *continuation;
    next_continuation.pending = *next;
    crate::spawn_hosts::shared_ingress::owner::runtime::with_bound_receive_scope(
        pending.yielded.parent,
        |scope| {
            (&mut *core::ptr::addr_of_mut!(COMPONENT_SUSPENSIONS))
                .rearm_receive_owned(
                    scope, row.key, next_key, sequence, row.owner,
                    pending.yielded.child,
                    ComponentNativeContinuation::Hosted(next_continuation),
                )
                .map(|_| ())
                .map_err(|_| crate::spawn_hosts::shared_ingress::owner::runtime::Error::Admission)
        },
    )
    .expect("service wait to Receive retains sealed child and continuation");
}

/// A resumed pump that reached another ServiceWait rearms under the same external token.
#[inline(never)]
unsafe fn rearm_reparked_service_wait(
    row: ResumedRow,
    continuation: &HostedNativeContinuation,
    next: &PendingComponentDispatch,
    pending: &win32k_glue::PendingServiceWaitDispatch,
) {
    let yielded = pending.yielded;
    let next_owner = service_wait_expected_owner(*pending)
        .expect("reparked service wait retains admitted provider identity");
    let next_key = component_suspension_key(*next);
    let sequence = next_dispatcher_wait_sequence();
    let mut next_continuation = *continuation;
    next_continuation.pending = *next;
    (&mut *core::ptr::addr_of_mut!(COMPONENT_SUSPENSIONS))
        .rearm_service_wait_external_owned(
            row.lane, yielded.reply, yielded.dispatch, yielded.token,
            row.key, next_key, sequence, next_owner,
            ComponentNativeContinuation::Hosted(next_continuation),
        )
        .unwrap_or_else(|(error, _)| {
            panic!("service wait repark lost exact owner: {:?}", error)
        });
}

/// Rearm a reparked continuation under its next exact owner, or retain it terminally.
#[inline(never)]
unsafe fn rearm_reparked(
    nt_handler: *mut ExecNtHandler,
    row: ResumedRow,
    continuation: &HostedNativeContinuation,
    next: &PendingComponentDispatch,
    trace_nested_provider: bool,
    evidence: component_terminal::EvidenceReservation,
) -> Option<ComponentSuspensionRuntimeOutcome> {
    match next {
        PendingComponentDispatch::Receive(pending) => {
            rearm_reparked_receive(row, continuation, next, pending);
            return Some(ComponentSuspensionRuntimeOutcome::Parked);
        }
        PendingComponentDispatch::ServiceWait(pending) => {
            rearm_reparked_service_wait(row, continuation, next, pending);
            return Some(ComponentSuspensionRuntimeOutcome::Parked);
        }
        _ => {}
    }
    let next = *next;
    if matches!(next, PendingComponentDispatch::Provider(_)) {
        PROVIDER_WAIT_REARMS.fetch_add(1, Ordering::Relaxed);
    }
    let Some(next_owner) = component_expected_owner(next) else {
        retain_incomplete(row, b"invalid-owner", Some(&next), 0xC000_000D, evidence);
        return Some(ComponentSuspensionRuntimeOutcome::Terminal);
    };
    let lpc_reservation = if matches!(next, PendingComponentDispatch::Lpc(_)) {
        match (&mut *core::ptr::addr_of_mut!(LPC_COMPONENT_WAITS)).reserve() {
            Ok(reservation) => Some(reservation),
            Err(_) => {
                retain_incomplete(row, b"lpc-capacity", Some(&next), 0xC000_009A, evidence);
                return Some(ComponentSuspensionRuntimeOutcome::Terminal);
            }
        }
    } else {
        None
    };
    let next_key = component_suspension_key(next);
    let sequence = next_dispatcher_wait_sequence();
    let mut next_continuation = *continuation;
    next_continuation.pending = next;
    if trace_nested_provider {
        trace_nested_provider_outer(b"rearm-begin", row.key,
            row.owner.dispatch_id, next_key.id,
            (row.owner == next_owner) as u64);
    }
    let rearm_result = (&mut *core::ptr::addr_of_mut!(COMPONENT_SUSPENSIONS))
        .rearm_running(
            row.lane,
            row.reply_object,
            row.key,
            next_key,
            sequence,
            next_owner,
            ComponentNativeContinuation::Hosted(next_continuation),
        );
    if trace_nested_provider {
        trace_nested_provider_outer(b"rearm-end", row.key,
            row.owner.dispatch_id, next_key.id, rearm_result.is_ok() as u64);
    }
    if let Err(error) = rearm_result {
        trace_repark_failure(b"rearm", row.lane, row.key, 0xC000_000D, Some(&next), Some(error));
        trace_rearm_conflict(row, next, next_key, next_owner, error);
        if let Some(reservation) = lpc_reservation {
            // The terminal below retains the incomplete provider whether or not the
            // release proves no effect; an indeterminate release is named, not reused.
            let _ = release_lpc_reservation(reservation, b"resume-rearm-conflict");
        }
        component_terminal::retain_incomplete_provider(
            row.lane,
            row.reply_object,
            row.key,
            row.owner,
            Some(next),
            0xC000_000D,
            evidence,
        );
        return Some(ComponentSuspensionRuntimeOutcome::Terminal);
    }
    match next {
        PendingComponentDispatch::Provider(next) => {
            crate::service_sec_image::clear_winlogon_gui_wait_state(&next);
            crate::service_sec_image::trace_winlogon_gui_wait("repark-request", &next);
            if trace_nested_provider {
                trace_nested_provider_outer(b"arbiter-begin", row.key,
                    row.owner.dispatch_id, next.request.header.wait_id, sequence);
            }
            let admission = (&mut *core::ptr::addr_of_mut!(PROVIDER_WAIT_ARBITER)).admit(
                &mut *nt_handler,
                &next.request,
                next_owner,
                sequence,
                nt_time_snapshot(),
            );
            if trace_nested_provider {
                trace_nested_provider_outer(b"arbiter-end", row.key,
                    row.owner.dispatch_id, next.request.header.wait_id,
                    admission.is_ok() as u64);
            }
            match admission {
                Ok(nt_provider_wait::ProviderDispatcherWaitAdmission::Parked {
                    ..
                }) => {
                    crate::service_sec_image::trace_winlogon_gui_wait("repark-parked", &next);
                    crate::service_sec_image::record_winlogon_gui_wait_parked(&*nt_handler, &next);
                    PROVIDER_WAIT_PARKED_ADMISSIONS.fetch_add(1, Ordering::Relaxed);
                    trace_provider_wait_admission(
                        b"repark",
                        next.request.header.wait_id,
                        0x0000_0103,
                        next.request.header.object_count as u64,
                    );
                    return Some(ComponentSuspensionRuntimeOutcome::Parked);
                }
                Ok(nt_provider_wait::ProviderDispatcherWaitAdmission::Satisfied {
                    wait_id,
                    status,
                }) => {
                    crate::service_sec_image::trace_winlogon_gui_wait("repark-satisfied", &next);
                    trace_provider_wait_admission(
                        b"ready-rearm",
                        wait_id,
                        status,
                        next.request.header.object_count as u64,
                    );
                    let _ = (&mut *core::ptr::addr_of_mut!(COMPONENT_SUSPENSIONS)).select(
                        provider_wait_key(wait_id),
                        ComponentSuspensionCompletion::provider(status),
                    );
                }
                Ok(nt_provider_wait::ProviderDispatcherWaitAdmission::TimedOut {
                    wait_id,
                }) => {
                    crate::service_sec_image::trace_winlogon_gui_wait("repark-timed-out", &next);
                    trace_provider_wait_admission(
                        b"timeout-rearm",
                        wait_id,
                        nt_provider_wait::STATUS_TIMEOUT,
                        next.request.header.object_count as u64,
                    );
                    let _ = (&mut *core::ptr::addr_of_mut!(COMPONENT_SUSPENSIONS)).select(
                        provider_wait_key(wait_id),
                        ComponentSuspensionCompletion::provider(
                            nt_provider_wait::STATUS_TIMEOUT,
                        ),
                    );
                }
                Err(error) => {
                    crate::service_sec_image::trace_winlogon_gui_wait("repark-rejected", &next);
                    let status = provider_wait_status_for_error(error);
                    trace_provider_wait_admission(
                        b"reject-rearm",
                        next.request.header.wait_id,
                        status,
                        provider_wait_error_detail(error),
                    );
                    let _ = (&mut *core::ptr::addr_of_mut!(COMPONENT_SUSPENSIONS))
                        .cancel(next_key, ComponentSuspensionCompletion::provider(status));
                }
            }
        }
        PendingComponentDispatch::Lpc(next) => {
            if lpc_wait_begin_after_stack_admission(
                &mut *nt_handler,
                next,
                next_key,
                lpc_reservation.expect("LPC re-wait has readiness reservation"),
            ) {
                return Some(ComponentSuspensionRuntimeOutcome::Parked);
            }
        }
        PendingComponentDispatch::Receive(_) | PendingComponentDispatch::ServiceWait(_)
        | PendingComponentDispatch::RootMaintenance(_)
        | PendingComponentDispatch::NestedRestore(_)
        | PendingComponentDispatch::GuiCopyout(_) => {
            unreachable!("nested and service waits transfer before readiness admission")
        }
    }
    Some(ComponentSuspensionRuntimeOutcome::Rearmed)
}

/// Diagnostics for a refused rearm; cold, so its iteration state is never on a resume path.
#[cold]
#[inline(never)]
unsafe fn trace_rearm_conflict(
    row: ResumedRow,
    next: PendingComponentDispatch,
    next_key: nt_component_suspension::SuspensionKey,
    next_owner: nt_component_suspension::SuspensionOwner,
    error: nt_component_suspension::LaneError,
) {
    if let Ok(Some(current)) = (&*core::ptr::addr_of!(COMPONENT_SUSPENSIONS))
        .frame(row.lane, row.key)
    {
        print_str(b"[component-rearm-owner] old-key/new-key/same-owner/phase/old-dispatch/new-dispatch/old-pi/new-pi/old-tid/new-tid=");
        print_u64(row.key.id); print_str(b"/");
        print_u64(next_key.id); print_str(b"/");
        print_u64((current.owner == next_owner) as u64); print_str(b"/");
        print_u64(match current.phase {
            nt_component_suspension::SuspensionPhase::Resuming { .. } => 1,
            nt_component_suspension::SuspensionPhase::ResumingChildParked { .. } => 2,
            nt_component_suspension::SuspensionPhase::ResumingChildQuarantined { .. } => 3,
            _ => 0,
        }); print_str(b"/");
        print_u64(current.owner.dispatch_id); print_str(b"/");
        print_u64(next_owner.dispatch_id); print_str(b"/");
        let old_client = current.owner.hosted_client();
        let new_client = next_owner.hosted_client();
        print_u64(old_client.map_or(0, |client| client.client_pi as u64)); print_str(b"/");
        print_u64(new_client.map_or(0, |client| client.client_pi as u64)); print_str(b"/");
        print_u64(old_client.map_or(0, |client| client.client_tid)); print_str(b"/");
        print_u64(new_client.map_or(0, |client| client.client_tid)); print_str(b"\n");
    }
    if matches!(error, nt_component_suspension::LaneError::Suspension(
        nt_component_suspension::SuspensionError::DuplicateIdentity,
    )) && REPARK_CONFLICT_TRACE.fetch_add(1, Ordering::Relaxed) < 8 {
        if let PendingComponentDispatch::Provider(pending) = next {
            let request_owner = pending.request.header.owner();
            print_str(b"[component-rearm-request] wait/owner-valid/owner-matches-next/dispatch/pi/tid=");
            print_u64(pending.request.header.wait_id); print_str(b"/");
            print_u64(request_owner.is_some() as u64); print_str(b"/");
            print_u64((request_owner == Some(next_owner)) as u64); print_str(b"/");
            print_u64(request_owner.map_or(0, |owner| owner.dispatch_id)); print_str(b"/");
            let client = request_owner.and_then(|owner| owner.hosted_client());
            print_u64(client.map_or(0, |client| client.client_pi as u64)); print_str(b"/");
            print_u64(client.map_or(0, |client| client.client_tid)); print_str(b"\n");
        }
        for (conflict_lane, conflict) in (&*core::ptr::addr_of!(COMPONENT_SUSPENSIONS))
            .frames().filter(|(_, frame)| frame.key == next_key)
        {
            print_str(b"[component-rearm-conflict] lane/generation/owner-matches-next/dispatch/pi/tid/phase=");
            print_u64(u64::from(conflict_lane.index)); print_str(b"/");
            print_u64(conflict_lane.generation); print_str(b"/");
            print_u64((conflict.owner == next_owner) as u64); print_str(b"/");
            print_u64(conflict.owner.dispatch_id); print_str(b"/");
            let client = conflict.owner.hosted_client();
            print_u64(client.map_or(0, |client| client.client_pi as u64)); print_str(b"/");
            print_u64(client.map_or(0, |client| client.client_tid)); print_str(b"/");
            print_u64(match conflict.phase {
                nt_component_suspension::SuspensionPhase::Waiting => 1,
                nt_component_suspension::SuspensionPhase::Selected { .. } => 2,
                nt_component_suspension::SuspensionPhase::Resuming { .. } => 3,
                _ => 0,
            }); print_str(b"\n");
        }
    }
}


static PROVIDER_WAIT_RESUME_OUTCOMES: AtomicU64 = AtomicU64::new(0);

/// #425 input stall: how each resumed provider wait left its resume. The win32k raw-input thread
/// parks in provider waits on the mouse and keyboard File events; a resume that does not lead to
/// its next read names the step here. Bounded: the first 64, then powers of two. Outcome codes:
/// 1 completed, 2 waits again, 3 LPC wait, 4 Receive, 5 service wait, 6 user callback,
/// 7 nested source deferred, 8 capture refused, 9 retained failure, 10 failed.
unsafe fn trace_provider_wait_resume_outcome(
    dispatch_id: u64, pi: u32, tid: u64, wait_id: u64, status: i32,
    completion: &win32k_glue::ProviderWaitPumpCompletion,
) {
    use win32k_glue::ProviderWaitPumpCompletion as C;
    let sample = PROVIDER_WAIT_RESUME_OUTCOMES.fetch_add(1, Ordering::Relaxed) + 1;
    if sample > 64 && !sample.is_power_of_two() { return; }
    let (outcome, detail) = match completion {
        C::Completed(_) => (1, 0),
        C::Reparked(next) => (2, next.request.header.wait_id),
        C::LpcReparked(_) => (3, 0),
        C::ReceiveReparked(_) => (4, 0),
        C::ServiceReparked(_) => (5, 0),
        C::UserCallbackSuspended => (6, 0),
        C::NestedSourceDeferred => (7, 0),
        C::CaptureRefused(..) => (8, 0),
        C::RetainedFailure(_, status) => (9, *status as u32 as u64),
        C::Failed(status) => (10, *status as u32 as u64),
    };
    print_str(b"[provider-wait-resume] sample/dispatch/pi/tid/wait/status/outcome/detail=");
    for value in [sample, dispatch_id, u64::from(pi), tid, wait_id, status as u32 as u64, outcome, detail] {
        print_str(b"/");
        print_hex_u64(value);
    }
    print_str(b"\n");
}
