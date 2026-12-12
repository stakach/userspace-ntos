//! Exact selected-Receive page ownership and one-holder progress receipts.

use super::*;

pub(crate) fn pending_is_page_holder(
    pending: PendingComponentDispatch,
    identity: nt_user_callback::SharedPageLeaseIdentity,
) -> bool {
    let (dispatch, client) = match pending {
        PendingComponentDispatch::Provider(pending) => (pending.dispatch, pending.client),
        PendingComponentDispatch::Lpc(pending) => (pending.dispatch, pending.client),
        PendingComponentDispatch::Receive(pending) =>
            (pending.snapshot.dispatch, pending.snapshot.client),
        PendingComponentDispatch::ServiceWait(pending) =>
            (pending.snapshot.dispatch, pending.snapshot.client),
        PendingComponentDispatch::RootMaintenance(pending) =>
            (pending.snapshot.dispatch, pending.snapshot.client),
        PendingComponentDispatch::NestedRestore(_) | PendingComponentDispatch::GuiCopyout(_) =>
            return false,
    };
    dispatch == identity.dispatch
        && win32k_glue::shared_page_client_identity(client) == identity.client
}

/// The exact Busy refusal, copied before any child permit or page authority moves. Sampling
/// bounds serial output if a retained child reaches the same refusal on repeated root turns.
unsafe fn trace_receive_restore_fence(
    parent: &crate::spawn_hosts::shared_ingress::owner::runtime::nested::ParkedParentHandle,
    child: nt_component_suspension::ExternalAdmissionKey,
    frame: &nt_component_suspension::SuspensionFrame<ComponentNativeContinuation, ComponentSuspensionCompletion>,
    top: Option<&nt_component_suspension::SuspensionFrame<ComponentNativeContinuation, ComponentSuspensionCompletion>>,
    holder: nt_user_callback::SharedPageCurrentHolder,
    snapshot: nt_component_suspension::ReceiveRestoreFenceSnapshot,
    deferred: bool,
    binding: Result<nt_component_suspension::LaneBinding, nt_component_suspension::LaneError>,
) {
    use core::fmt::Write as _;
    use core::sync::atomic::{AtomicU64, Ordering};
    static SAMPLES: AtomicU64 = AtomicU64::new(0);
    let sample = SAMPLES.fetch_add(1, Ordering::Relaxed) + 1;
    if sample > 16 && !sample.is_power_of_two() { return; }
    let (index, generation) = parent.ticket().trace_selector();
    let parent = parent.identity();
    let mut record = nt_printf::record::RecordBuffer::<384>::new();
    let _ = writeln!(record,
        "[receive-restore-fence] sample={sample} child={child:?} parent-sequence={} parent-dispatch={:?} parked={index}/{generation} physical={binding:?}",
        parent.sequence(), parent.dispatch());
    sel4_rt::print_record(record.bytes());
    let mut record = nt_printf::record::RecordBuffer::<384>::new();
    let _ = writeln!(record, "[receive-restore-fence] holder={holder:?} newest={:?}",
        snapshot.newest_nested_execution);
    sel4_rt::print_record(record.bytes());
    if let Some((lane, sequence, _)) = snapshot.newest_nested_execution {
        crate::spawn_hosts::shared_ingress::owner::runtime::nested::
            trace_nested_restore_owner(lane, sequence);
    }
    let mut record = nt_printf::record::RecordBuffer::<384>::new();
    let _ = writeln!(record,
        "[receive-restore-fence] candidate-key={:?} candidate-owner={:?} candidate-phase={:?}",
        frame.key, frame.owner, receive_page_frame_phase(&frame.phase));
    sel4_rt::print_record(record.bytes());
    let mut record = nt_printf::record::RecordBuffer::<384>::new();
    let _ = writeln!(record,
        "[receive-restore-fence] actual-top={:?}",
        top.map(|frame| (frame.key, frame.owner, receive_page_frame_phase(&frame.phase))));
    sel4_rt::print_record(record.bytes());
    let mut record = nt_printf::record::RecordBuffer::<384>::new();
    let _ = writeln!(record,
        "[receive-restore-fence] scope={:?} waiting={:?} running={:?} terminals={:?}/{:?} foreign={} newer={} busy={} sole={} deferred={}",
        snapshot.scope, snapshot.waiting_frame, snapshot.running,
        snapshot.terminal_lanes, snapshot.terminal_count, snapshot.terminal_foreign,
        snapshot.newest_nested_execution.is_some(), snapshot.execution_busy,
        snapshot.sole_holder_fence, deferred);
    sel4_rt::print_record(record.bytes());
}

fn receive_page_frame_phase<R>(
    phase: &nt_component_suspension::SuspensionPhase<R>,
) -> nt_user_host::receive_page_progress::ReceivePageFramePhase {
    use nt_component_suspension::SuspensionPhase;
    use nt_user_host::receive_page_progress::ReceivePageFramePhase as Phase;
    match phase {
        SuspensionPhase::Waiting => Phase::Waiting,
        SuspensionPhase::Selected { .. } => Phase::Selected,
        SuspensionPhase::Resuming { .. } => Phase::Resuming,
        SuspensionPhase::ResumingChildParked { .. } => Phase::ChildParked,
        SuspensionPhase::ResumingChildQuarantined { .. }
            | SuspensionPhase::ResumeRefused { .. } => Phase::Quarantined,
        SuspensionPhase::Cancelled { .. } => Phase::Cancelled,
        _ => Phase::Other,
    }
}

/// Read-only evidence for one exact blocking page dispatch. Neither the current holder nor a
/// matching lane number alone grants a retry; the host gate compares the whole receipt.
unsafe fn receive_page_holder_receipt(
    identity: nt_user_callback::SharedPageLeaseIdentity,
) -> nt_user_host::receive_page_progress::ReceivePageProgressReceipt {
    use nt_user_host::receive_page_progress::{
        ReceivePageFrameReceipt as Frame,
        ReceivePageProgressReceipt as Receipt, ReceivePageTerminalReceipt as Terminal,
    };
    let holder = crate::win32k_shared_page_authority::current_holder();
    let lanes = &*core::ptr::addr_of!(COMPONENT_SUSPENSIONS);
    let frame = lanes.top(identity.dispatch.lane).ok().flatten().and_then(|frame| {
        let ComponentNativeContinuation::Hosted(hosted) = frame.continuation else { return None };
        if frame.owner.dispatch_id != identity.dispatch.dispatch_id
            || !pending_is_page_holder(hosted.pending, identity) { return None; }
        let phase = receive_page_frame_phase(&frame.phase);
        Some(Frame { lane: identity.dispatch.lane, owner: frame.owner,
            key: frame.key, admission_sequence: frame.admission_sequence, phase })
    });
    let terminal = lanes.terminal_identities().find_map(|terminal| {
        if terminal.lane() != identity.dispatch.lane
            || terminal.owner().dispatch_id != identity.dispatch.dispatch_id { return None; }
        let binding = lanes.binding(terminal.lane()).ok()?;
        let view = lanes.terminal(terminal, binding.reply_object).ok()?;
        if !view.frame.continuation.hosted().is_some_and(|hosted|
            pending_is_page_holder(hosted.pending, identity)) { return None; }
        Some(Terminal { identity: terminal, phase: view.phase })
    });
    Receipt { holder, frame, terminal }
}

#[derive(Clone, Copy)]
struct RawReceivePageTop {
    owner: SuspensionOwner,
    key: nt_component_suspension::SuspensionKey,
    admission_sequence: u64,
    phase: nt_user_host::receive_page_progress::ReceivePageFramePhase,
    continuation_kind: u64,
    pending_kind: u64,
    reply_ready: bool,
    client_ready: bool,
    exact_pending: bool,
}

fn receive_page_pending_kind(pending: PendingComponentDispatch) -> u64 {
    match pending {
        PendingComponentDispatch::Provider(_) => 1,
        PendingComponentDispatch::Lpc(_) => 2,
        PendingComponentDispatch::Receive(_) => 3,
        PendingComponentDispatch::ServiceWait(_) => 4,
        PendingComponentDispatch::RootMaintenance(_) => 5,
        PendingComponentDispatch::NestedRestore(_) => 6,
        PendingComponentDispatch::GuiCopyout(_) => 7,
    }
}

fn print_receive_page_words(label: &[u8], values: &[u64]) {
    print_str(label);
    for value in values {
        print_str(b"/");
        print_u64(*value);
    }
    print_str(b"\n");
}

fn print_receive_page_owner(owner: SuspensionOwner) {
    let hosted = owner.hosted_client();
    print_receive_page_words(b"[receive-page-holder-probe] owner domain/gen/dispatch/pi/pgen/tid/badge=",
        &[owner.provider_domain, owner.provider_generation, owner.dispatch_id,
          hosted.map_or(0, |client| u64::from(client.client_pi)),
          hosted.map_or(0, |client| client.client_generation),
          hosted.map_or(0, |client| client.client_tid),
          hosted.map_or(0, |client| client.client_badge)]);
}

fn print_receive_page_frame(
    label: &[u8],
    frame: Option<nt_user_host::receive_page_progress::ReceivePageFrameReceipt>,
) {
    let Some(frame) = frame else { print_str(label); print_str(b"/absent\n"); return };
    print_str(label);
    print_receive_page_words(b" lane/gen/key-kind/key-id/admission/phase/owner-dispatch=",
        &[u64::from(frame.lane.index), frame.lane.generation,
          frame.key.kind as u64, frame.key.id, frame.admission_sequence,
          frame.phase as u64, frame.owner.dispatch_id]);
    print_receive_page_owner(frame.owner);
}

fn print_receive_page_terminal(
    label: &[u8],
    terminal: Option<nt_user_host::receive_page_progress::ReceivePageTerminalReceipt>,
) {
    use nt_component_suspension::TerminalPhase;
    let Some(terminal) = terminal else { print_str(label); print_str(b"/absent\n"); return };
    let (phase, stage, detail) = match terminal.phase {
        TerminalPhase::Ready { stage, last_error } => (1, stage as u64, last_error.unwrap_or(0) as u64),
        TerminalPhase::Invoking { stage, attempt } => (2, stage as u64, attempt),
        TerminalPhase::Indeterminate { stage, status } => (3, stage as u64, u64::from(status)),
        TerminalPhase::Acknowledged { local_error } =>
            (4, 0, local_error.unwrap_or(0) as u64),
    };
    let identity = terminal.identity;
    print_str(label);
    print_receive_page_words(b" lane/gen/key-kind/key-id/token/phase/stage/detail/owner-dispatch=",
        &[u64::from(identity.lane().index), identity.lane().generation,
          identity.key().kind as u64, identity.key().id,
          identity.external_token().unwrap_or(0), phase, stage, detail,
          identity.owner().dispatch_id]);
    print_receive_page_owner(identity.owner());
}

/// The receipt used for the progress decision and, on refusal, its final witness.
/// Keep the same pass through both paths so a later read cannot invent a new owner.
pub(crate) struct ReceivePageHolderPass {
    pub(crate) before: nt_user_host::receive_page_progress::ReceivePageProgressReceipt,
    pub(crate) after: nt_user_host::receive_page_progress::ReceivePageProgressReceipt,
    identity: nt_user_callback::SharedPageLeaseIdentity,
    raw_top: Option<RawReceivePageTop>,
    resume_found: bool,
    candidate_found: bool,
    run_hosted_result: bool,
    terminal_drained: u64,
}

/// Select only the active page holder's exact acknowledged ServiceWait. The common selector
/// rechecks its physical route, dispatch, Reply, token and retained next Call before moving
/// the external token; no other ready lane can run under the selected Receive child.
unsafe fn select_exact_page_holder_service_wait() -> bool {
    let nt_user_callback::SharedPageCurrentHolder::Active(identity) =
        crate::win32k_shared_page_authority::current_holder() else { return false };
    let lanes = &*core::ptr::addr_of!(COMPONENT_SUSPENSIONS);
    let Some(frame) = lanes.top(identity.dispatch.lane).ok().flatten() else { return false };
    if !matches!(frame.phase, nt_component_suspension::SuspensionPhase::Waiting)
        || frame.owner.dispatch_id != identity.dispatch.dispatch_id
    { return false; }
    let ComponentNativeContinuation::Hosted(hosted) = frame.continuation else { return false };
    if !pending_is_page_holder(hosted.pending, identity) { return false; }
    let PendingComponentDispatch::ServiceWait(pending) = hosted.pending else { return false };
    let yielded = pending.yielded;
    if frame.key != nt_component_suspension::SuspensionKey::service_wait(yielded.token)
        || yielded.route.identity().lane != identity.dispatch.lane
        || lanes.active_dispatch_identity(identity.dispatch.lane) != Ok(Some(yielded.dispatch))
    { return false; }
    super::select_ready_service_wait(frame.key, frame.owner, yielded)
}

/// One selected, authenticated progress pass for the dispatch blocking a parked Receive's
/// page. A different ready continuation can never run while the Receive parent is held.
pub(crate) unsafe fn progress_receive_page_holder(
    handler: *mut ExecNtHandler,
) -> Option<ReceivePageHolderPass> {
    let nt_user_callback::SharedPageCurrentHolder::Active(identity) =
        crate::win32k_shared_page_authority::current_holder() else { return None };
    let before = receive_page_holder_receipt(identity);
    let _ = select_exact_page_holder_service_wait();
    let raw_top = (&*core::ptr::addr_of!(COMPONENT_SUSPENSIONS))
        .top(identity.dispatch.lane).ok().flatten().map(|frame| {
            let (continuation_kind, pending_kind, reply_ready, client_ready, exact_pending) =
                match frame.continuation {
                    ComponentNativeContinuation::Hosted(hosted) =>
                        (1, receive_page_pending_kind(hosted.pending),
                         hosted.return_target.can_resume(),
                         win32k_glue::win32k_client_context_is_admitted(hosted.pending.client()),
                         pending_is_page_holder(hosted.pending, identity)),
                    ComponentNativeContinuation::Kernel(_) => (2, 0, false, false, false),
                };
            RawReceivePageTop {
                owner: frame.owner, key: frame.key,
                admission_sequence: frame.admission_sequence,
                phase: receive_page_frame_phase(&frame.phase),
                continuation_kind, pending_kind, reply_ready, client_ready, exact_pending,
            }
        });
    let resume = {
        let lanes = &*core::ptr::addr_of!(COMPONENT_SUSPENSIONS);
        lanes.next_resumable_if(|frame| {
            frame.owner.dispatch_id == identity.dispatch.dispatch_id
                && matches!(frame.continuation,
                    ComponentNativeContinuation::Hosted(hosted)
                        if pending_is_page_holder(hosted.pending, identity)
                            && eligible(&(*handler).pm, frame.continuation))
        })
    };
    let resume_found = resume.is_some();
    let mut candidate_found = false;
    let mut run_hosted_result = false;
    if let Some(resume) = resume.filter(|resume| resume.lane == identity.dispatch.lane) {
        if let Some(selected) = candidate(resume).filter(|candidate| {
            candidate.owner.dispatch_id == identity.dispatch.dispatch_id
                && matches!(candidate.continuation,
                    ComponentNativeContinuation::Hosted(hosted)
                        if pending_is_page_holder(hosted.pending, identity))
        }) {
            candidate_found = true;
            // A returned pump can rearm without parking the page. Only an exact changed
            // authority/frame/terminal receipt below may authorize the next root turn.
            run_hosted_result = run_hosted(handler, selected).is_some();
        }
    }
    // A pump may already have returned into a terminal row. Drain only this exact lane epoch
    // and win32k dispatch; the held Receive child excludes unrelated terminal delivery.
    let mut terminal_drained = 0;
    if let (Ok(Some(dispatch)), Some(ctx)) = (
        (&*core::ptr::addr_of!(COMPONENT_SUSPENSIONS))
            .active_dispatch_identity(identity.dispatch.lane), (*handler).loop_ctx,
    ) {
        terminal_drained = component_terminal::drain_exact_page_holder(
            &mut *handler, &mut *ctx.procs, &mut *ctx.pfilled, identity, dispatch,
        );
    }
    let after = receive_page_holder_receipt(identity);
    let pass = ReceivePageHolderPass {
        before, after, identity, raw_top, resume_found, candidate_found,
        run_hosted_result, terminal_drained,
    };
    if before == after || !candidate_found {
        static RECEIVE_PAGE_HOLDER_PROBES: AtomicU64 = AtomicU64::new(0);
        let ordinal = RECEIVE_PAGE_HOLDER_PROBES.fetch_add(1, Ordering::Relaxed) + 1;
        if trace_ordinal_sample(ordinal, 8) {
            print_receive_page_holder_probe(&pass);
        }
    }
    Some(pass)
}

/// Print the exact decision pass even when the sampled probe skipped this ordinal.
pub(crate) unsafe fn trace_receive_page_holder_final(pass: &ReceivePageHolderPass) {
    print_receive_page_holder_probe(pass);
}

/// Authenticate the same page holder observed by the completed progress pass, then copy the
/// exact pending-yield and ledger evidence for the bounded ingress permit. No wait is selected,
/// no Call is received and no page or Reply authority moves here.
pub(crate) unsafe fn page_holder_wait_evidence(
    pass: &ReceivePageHolderPass,
) -> Option<(
    nt_user_host::receive_page_progress::ServiceWaitReadinessIdentity<
        nt_component_suspension::peer_registry::PeerRoute,
        nt_component_suspension::LaneDispatchIdentity,
    >,
    nt_user_host::receive_page_progress::ServiceWaitReadinessEvidence<
        nt_component_suspension::peer_registry::PeerRoute,
        nt_component_suspension::LaneDispatchIdentity,
    >,
)> {
    use nt_user_host::receive_page_progress::ServiceWaitReadinessIdentity as Identity;
    if receive_page_holder_receipt(pass.identity) != pass.after {
        return None;
    }
    let frame = (&*core::ptr::addr_of!(COMPONENT_SUSPENSIONS))
        .top(pass.identity.dispatch.lane).ok().flatten()?;
    if frame.owner.dispatch_id != pass.identity.dispatch.dispatch_id
        || !matches!(frame.phase, nt_component_suspension::SuspensionPhase::Waiting)
    { return None; }
    let ComponentNativeContinuation::Hosted(hosted) = frame.continuation else { return None };
    if !pending_is_page_holder(hosted.pending, pass.identity) { return None; }
    let PendingComponentDispatch::ServiceWait(pending) = hosted.pending else { return None };
    let yielded = pending.yielded;
    if frame.key != nt_component_suspension::SuspensionKey::service_wait(yielded.token)
        || yielded.route.identity().lane != pass.identity.dispatch.lane
        || (&*core::ptr::addr_of!(COMPONENT_SUSPENSIONS))
            .active_dispatch_identity(pass.identity.dispatch.lane) != Ok(Some(yielded.dispatch))
    { return None; }
    let expected = Identity {
        route: yielded.route, dispatch: yielded.dispatch,
        reply: yielded.reply, token: yielded.token,
    };
    let witness = crate::spawn_hosts::shared_ingress::owner::runtime::service_wait_page_holder_witness(
        yielded.route, yielded.dispatch, yielded.reply, yielded.token,
    );
    Some((expected, witness.evidence))
}

/// Observation only: never select or resume a continuation from this printer.
unsafe fn print_receive_page_holder_probe(pass: &ReceivePageHolderPass) {
    print_str(b"[receive-page-holder-probe] holder dispatch/lane/gen/pi/pid/pgen/tid/badge/tcb=");
    print_receive_page_words(b"",
        &[pass.identity.dispatch.dispatch_id, u64::from(pass.identity.dispatch.lane.index),
          pass.identity.dispatch.lane.generation, u64::from(pass.identity.client.pi),
          pass.identity.client.pid, pass.identity.client.generation, pass.identity.client.tid,
          pass.identity.client.badge, pass.identity.client.tcb]);
    if let Some(raw_top) = pass.raw_top {
        print_receive_page_words(
            b"[receive-page-holder-probe] raw_top key-kind/key-id/admission/phase/continuation/pending/reply/client/exact-pending=",
            &[raw_top.key.kind as u64, raw_top.key.id,
              raw_top.admission_sequence, raw_top.phase as u64,
              raw_top.continuation_kind, raw_top.pending_kind,
              u64::from(raw_top.reply_ready), u64::from(raw_top.client_ready),
              u64::from(raw_top.exact_pending)]);
        print_receive_page_owner(raw_top.owner);
    } else {
        print_str(b"[receive-page-holder-probe] raw_top absent\n");
    }
    print_receive_page_frame(b"[receive-page-holder-probe] before.frame", pass.before.frame);
    print_receive_page_frame(b"[receive-page-holder-probe] after.frame", pass.after.frame);
    print_receive_page_terminal(b"[receive-page-holder-probe] before.terminal", pass.before.terminal);
    print_receive_page_terminal(b"[receive-page-holder-probe] after.terminal", pass.after.terminal);
    print_receive_page_words(
        b"[receive-page-holder-probe] resume_found/candidate_found/run_hosted/terminal_drained=",
        &[u64::from(pass.resume_found), u64::from(pass.candidate_found),
          u64::from(pass.run_hosted_result), pass.terminal_drained]);
    // Only the exact typed frame still retaining this physical page may name its
    // ServiceWait. This is an observation, never a selection or resume effect.
    if crate::win32k_shared_page_authority::current_holder()
        == nt_user_callback::SharedPageCurrentHolder::Active(pass.identity)
    {
        let frame = (&*core::ptr::addr_of!(COMPONENT_SUSPENSIONS))
            .top(pass.identity.dispatch.lane).ok().flatten();
        if let Some(frame) = frame {
            if frame.owner.dispatch_id == pass.identity.dispatch.dispatch_id {
                if let ComponentNativeContinuation::Hosted(hosted) = frame.continuation {
                    if pending_is_page_holder(hosted.pending, pass.identity) {
                        if let PendingComponentDispatch::ServiceWait(pending) = hosted.pending {
                            let yielded = pending.yielded;
                            if frame.key == nt_component_suspension::SuspensionKey::service_wait(yielded.token)
                                && yielded.route.identity().lane == pass.identity.dispatch.lane
                            {
                                let witness = crate::spawn_hosts::shared_ingress::owner::runtime::service_wait_page_holder_witness(
                                        yielded.route, yielded.dispatch,
                                        yielded.reply, yielded.token,
                                    );
                                print_receive_page_words(
                                    b"[receive-page-service-wait] endpoint/badge/domain/dgen/executor/lane/gen/epoch/reply/token/phase/exact-rows-capped/can-resume/next-call/readiness=",
                                    &[yielded.route.endpoint(), yielded.route.badge(),
                                      yielded.route.identity().domain,
                                      yielded.route.identity().domain_generation,
                                      yielded.route.identity().executor,
                                      u64::from(yielded.dispatch.lane().index),
                                      yielded.dispatch.lane().generation,
                                      yielded.dispatch.epoch(), yielded.reply, yielded.token,
                                      witness.phase, witness.exact_rows,
                                      witness.can_resume.map(u64::from).unwrap_or(2),
                                      witness.next_call.map(u64::from).unwrap_or(2),
                                      witness.readiness as u64]);
                            } else {
                                print_receive_page_words(
                                    b"[receive-page-service-wait] refused key-kind/key-id/route-lane/gen/holder-lane/gen/token=",
                                    &[frame.key.kind as u64, frame.key.id,
                                      u64::from(yielded.route.identity().lane.index),
                                      yielded.route.identity().lane.generation,
                                      u64::from(pass.identity.dispatch.lane.index),
                                      pass.identity.dispatch.lane.generation, yielded.token]);
                            }
                        }
                    }
                }
            }
        }
    }
}

/// Authenticate the selected Receive frame before its child permit or parent Reply moves.
/// The returned token is the exclusive physical page claim, not a readiness observation.
/// Every refusal names its check and underlying error (#696); none has moved any authority.
pub(crate) unsafe fn claim_receive_page(
    parent: &crate::spawn_hosts::shared_ingress::owner::runtime::nested::ParkedParentHandle,
    child: nt_component_suspension::ExternalAdmissionKey,
) -> Result<crate::win32k_shared_page_authority::ParkedPageClaim,
            crate::spawn_hosts::shared_ingress::owner::runtime::OuterBoundaryError> {
    use crate::spawn_hosts::shared_ingress::owner::runtime::{self, OuterBoundaryError};
    use nt_user_host::receive_boundary_refusal::{
        ReceiveBoundaryCause as Cause, ReceiveBoundaryCheck as Check,
    };
    let scoped = runtime::nested::with_receive_scope(parent, |scope| {
        let dispatch = scope.dispatch();
        let lane = dispatch.lane();
        let key = nt_component_suspension::SuspensionKey::receive(child.admission_sequence());
        let lanes = &*core::ptr::addr_of!(COMPONENT_SUSPENSIONS);
        let frame = match lanes.frame(lane, key) {
            Ok(Some(frame)) => frame,
            Ok(None) => return Ok(Err(OuterBoundaryError::refused(Check::ReceiveFrame, Cause::None))),
            Err(error) =>
                return Ok(Err(OuterBoundaryError::refused(Check::ReceiveFrame, Cause::Lane(error)))),
        };
        let identity_refused = OuterBoundaryError::refused(Check::FrameIdentity, Cause::None);
        let ComponentNativeContinuation::Hosted(continuation) = frame.continuation else {
            return Ok(Err(identity_refused));
        };
        let PendingComponentDispatch::Receive(pending) = continuation.pending else {
            return Ok(Err(identity_refused));
        };
        if pending.yielded.parent != scope.identity()
            || pending.yielded.child != child
            || pending.yielded.owner != frame.owner
            || pending.snapshot.dispatch.lane != lane
            || pending.snapshot.dispatch.dispatch_id != frame.owner.dispatch_id
            || !continuation.return_target.can_resume()
            || !win32k_glue::win32k_client_context_is_admitted(pending.snapshot.client)
        {
            return Ok(Err(identity_refused));
        }
        // The same validator runs again at the actual Waiting-to-Resuming transition. This
        // observation only rejects a buried/stale frame before taking the exclusive page.
        if let Err(error) = lanes.receive_restore_readiness(scope, key, frame.owner, child) {
            let refusal = nt_user_host::receive_boundary_refusal::ReceiveBoundaryRefusal::new(
                Check::Readiness, Cause::Lane(error));
            // Only a fence held solely by the Active page holder's lane waits (#696).
            let holder = crate::win32k_shared_page_authority::current_holder();
            let holder_lane = match holder {
                nt_user_callback::SharedPageCurrentHolder::Active(identity) =>
                    Some(identity.dispatch.lane),
                _ => None,
            };
            let snapshot = lanes.receive_restore_fence_snapshot(
                scope, key, frame.owner, child, holder_lane);
            let deferred = refusal.waits_on_page_holder(snapshot.sole_holder_fence);
            if matches!(error, nt_component_suspension::LaneError::Busy) {
                trace_receive_restore_fence(parent, child, frame, lanes.top(lane).ok().flatten(),
                    holder, snapshot, deferred,
                    lanes.binding(lane));
            }
            return Ok(Err(if deferred {
                OuterBoundaryError::Deferred(runtime::ReceivePageBlocker {
                    parent: parent.identity(), child,
                })
            } else {
                OuterBoundaryError::Refused(refusal)
            }));
        }
        let identity = nt_user_callback::SharedPageLeaseIdentity {
            dispatch: pending.snapshot.dispatch,
            client: win32k_glue::shared_page_client_identity(pending.snapshot.client),
        };
        let Some(saved) = pending.snapshot.shared_resume.lease_snapshot(pending.snapshot.client)
        else {
            return Ok(Err(OuterBoundaryError::refused(Check::LeaseSnapshot, Cause::None)));
        };
        if pending.yielded.shared_resume.lease_snapshot(pending.snapshot.client) != Some(saved) {
            return Ok(Err(OuterBoundaryError::refused(Check::LeaseSnapshot, Cause::None)));
        }
        Ok(Ok((identity, saved)))
    });
    let (identity, saved) = match scoped {
        Ok(Ok(claimable)) => claimable,
        Ok(Err(refusal)) => return Err(refusal),
        Err(error) => return Err(OuterBoundaryError::from_ingress(Check::ParentScope, error)),
    };
    match crate::win32k_shared_page_authority::claim_parked_page(identity, saved) {
        Ok(claim) => Ok(claim),
        Err(crate::win32k_shared_page_authority::ParkedPageClaimRefusal::Busy) =>
            Err(OuterBoundaryError::PageBusy(runtime::ReceivePageBlocker {
                parent: parent.identity(), child,
            })),
        Err(crate::win32k_shared_page_authority::ParkedPageClaimRefusal::Rejected(error)) =>
            Err(OuterBoundaryError::refused(Check::PageRejected, Cause::Page(error))),
        Err(crate::win32k_shared_page_authority::ParkedPageClaimRefusal::Fenced(error)) =>
            Err(OuterBoundaryError::refused(Check::PageFenced, Cause::Page(error))),
    }
}
