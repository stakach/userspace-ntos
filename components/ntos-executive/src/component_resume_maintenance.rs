//! One exact root-maintenance resume. The ticket owns both Replies and physical exclusion.

use super::*;
use nt_user_host::physical_execution_restore::RestoreStep;
use crate::spawn_hosts::shared_ingress::owner::runtime;
use crate::service_sec_image::root_maintenance_owner::{
    RootMaintenanceAcceptedTransfer as AcceptedTransfer,
    RootMaintenanceTransferKind as TransferKind,
    RootMaintenanceTransferPhase as TransferPhase,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum RootMaintenanceResumeOutcome {
    DeferredRetry,
    RetainedFailure,
    Parked,
    Terminal,
}

/// One step of a resume. A step that stored the component's next result has more to do now,
/// under the Reply its ticket names; every other step ends the turn.
enum RootMaintenanceStep {
    Advanced(root_maintenance_owner::RootMaintenanceTicket),
    Finished(RootMaintenanceResumeOutcome),
}

impl From<RootMaintenanceResumeOutcome> for RootMaintenanceStep {
    fn from(outcome: RootMaintenanceResumeOutcome) -> Self { Self::Finished(outcome) }
}

static ROOT_REFUSAL_TRACES: AtomicU64 = AtomicU64::new(0);
static ROOT_REPARK_TRACES: AtomicU64 = AtomicU64::new(0);

/// One bounded, read-only record at the first refusal. The ticket is printed even when its
/// durable row can no longer be found; zero means an absent optional observation.
unsafe fn trace_root_refusal(
    ticket: root_maintenance_owner::RootMaintenanceTicket,
    stage: &[u8],
    detail: u64,
) {
    if ROOT_REFUSAL_TRACES.fetch_add(1, Ordering::Relaxed) >= 16 { return; }
    let lane = ticket.dispatch.lane();
    let lanes = &*core::ptr::addr_of!(COMPONENT_SUSPENSIONS);
    let phase = match root_maintenance_owner::transfer_phase(ticket) {
        Some(TransferPhase::Returned) => 1,
        Some(TransferPhase::Entering { .. }) => 2,
        Some(TransferPhase::Transferred { .. }) => 3,
        Some(TransferPhase::Indeterminate) => 4,
        None => 0,
    };
    let key = root_maintenance_owner::key(ticket);
    let frame_exact = key.is_some_and(|key| lanes.frame(lane, key).ok().flatten()
        .is_some_and(|frame| frame.key == key && frame.owner == ticket.owner
            && matches!(&frame.phase,
                nt_component_suspension::SuspensionPhase::MaintenanceResuming { .. })));
    print_str(b"[root-resume-refusal] stage="); print_str(stage);
    print_str(b" detail="); print_u64(detail);
    print_str(b" ticket="); print_u64(ticket.index as u64);
    print_str(b"/"); print_u64(ticket.generation);
    print_str(b" lane="); print_u64(lane.index as u64);
    print_str(b"/"); print_u64(lane.generation);
    print_str(b" epoch="); print_u64(ticket.dispatch.epoch());
    print_str(b" owner="); print_u64(ticket.owner.provider_domain);
    print_str(b"/"); print_u64(ticket.owner.provider_generation);
    print_str(b"/"); print_u64(ticket.owner.dispatch_id);
    print_str(b" reply="); print_u64(ticket.reply);
    print_str(b" origin-reply="); print_u64(ticket.origin_reply);
    print_str(b" root-reply="); print_u64(ticket.root_reply);
    print_str(b" phase="); print_u64(phase);
    print_str(b" token="); print_u64(root_maintenance_owner::callback_token(ticket).unwrap_or(0));
    print_str(b" key="); print_u64(key.map_or(0, |key| key.id));
    print_str(b" lane-running=");
    print_u64((lanes.phase(lane) == Ok(nt_component_suspension::LanePhase::Running)) as u64);
    print_str(b" frame-exact="); print_u64(frame_exact as u64);
    print_str(b" dispatch-exact=");
    print_u64((lanes.active_dispatch_identity(lane) == Ok(Some(ticket.dispatch))) as u64);
    print_str(b" binding-reply=");
    print_u64(lanes.binding(lane).ok().map_or(0, |binding| binding.reply_object));
    print_str(b"\n");
}

/// A bounded breadcrumb before a returned pump enters a repark path. A later refusal record
/// identifies the exact guard; this record distinguishes it from a pre-pump refusal.
fn trace_root_repark(ticket: root_maintenance_owner::RootMaintenanceTicket, kind: &[u8]) {
    if ROOT_REPARK_TRACES.fetch_add(1, Ordering::Relaxed) >= 16 { return; }
    print_str(b"[root-resume-repark] kind="); print_str(kind);
    print_str(b" ticket="); print_u64(ticket.index as u64);
    print_str(b"/"); print_u64(ticket.generation);
    print_str(b" reply="); print_u64(ticket.reply);
    print_str(b" root-reply="); print_u64(ticket.root_reply);
    print_str(b"\n");
}

fn restore_step_code(step: Option<Result<RestoreStep, runtime::Error>>) -> u64 {
    match step {
        Some(Ok(RestoreStep::Canonical)) => 1,
        Some(Ok(RestoreStep::Projection)) => 2,
        Some(Ok(RestoreStep::ProjectionEntered)) => 7,
        Some(Ok(RestoreStep::Release)) => 3,
        Some(Ok(RestoreStep::UncertainRelease)) => 4,
        Some(Ok(RestoreStep::Finalize)) => 5,
        Some(Ok(RestoreStep::Done)) => 6,
        Some(Err(_)) => 7,
        None => 0,
    }
}

fn physical_error_code(error: runtime::Error) -> u64 {
    error.diagnostic_code() + 1
}

fn lane_error_code(error: nt_component_suspension::LaneError) -> u64 {
    use nt_component_suspension::{LaneError, SuspensionError};
    match error {
        LaneError::InvalidIdentity => 1,
        LaneError::DuplicateBinding => 2,
        LaneError::NoCapacity => 3,
        LaneError::NotFound => 4,
        LaneError::StaleGeneration => 5,
        LaneError::WrongBinding => 6,
        LaneError::Busy => 7,
        LaneError::InvalidPhase => 8,
        LaneError::Suspension(inner) => 16 + match inner {
            SuspensionError::InvalidIdentity => 1,
            SuspensionError::DuplicateIdentity => 2,
            SuspensionError::Overflow => 3,
            SuspensionError::NoCapacity => 4,
            SuspensionError::NotFound => 5,
            SuspensionError::NotTop => 6,
            SuspensionError::InvalidPhase => 7,
        },
    }
}

fn retryable_pure_refusal(error: nt_component_suspension::LaneError) -> bool {
    matches!(error,
        nt_component_suspension::LaneError::Busy
        | nt_component_suspension::LaneError::NoCapacity
        | nt_component_suspension::LaneError::InvalidPhase
        | nt_component_suspension::LaneError::Suspension(
            nt_component_suspension::SuspensionError::NoCapacity
            | nt_component_suspension::SuspensionError::Overflow
            | nt_component_suspension::SuspensionError::InvalidPhase))
}

/// A pure refusal returns its offered value and leaves the old frame untouched. Exact old-frame
/// proof permits capacity or phase retry; identity disagreement is quarantined.
unsafe fn pure_transfer_refused(
    ticket: root_maintenance_owner::RootMaintenanceTicket,
    error: nt_component_suspension::LaneError,
) -> RootMaintenanceResumeOutcome {
    let retryable = retryable_pure_refusal(error);
    let no_effects = retryable
        && root_maintenance_owner::refuse_result_transfer_no_effects(ticket);
    if no_effects {
        RootMaintenanceResumeOutcome::DeferredRetry
    } else {
        trace_root_refusal(ticket, b"pure-transfer", lane_error_code(error));
        let _ = root_maintenance_owner::mark_result_transfer_indeterminate(ticket);
        RootMaintenanceResumeOutcome::RetainedFailure
    }
}

/// Return true only when the exact pure transfer has yet to enter. A Transferred row may run
/// only its remaining retirement/backend steps and never repeats the pure transition.
unsafe fn need_pure_frame_transfer(
    ticket: root_maintenance_owner::RootMaintenanceTicket,
    kind: TransferKind,
    next_key: nt_component_suspension::SuspensionKey,
) -> Result<bool, RootMaintenanceResumeOutcome> {
    match root_maintenance_owner::transfer_phase(ticket) {
        Some(TransferPhase::Returned) => {
            if root_maintenance_owner::begin_result_transfer(ticket, kind, next_key) {
                Ok(true)
            } else {
                trace_root_refusal(ticket, b"frame-transfer-begin", kind as u64);
                Err(RootMaintenanceResumeOutcome::RetainedFailure)
            }
        }
        Some(TransferPhase::Transferred {
            kind: accepted_kind,
            accepted: AcceptedTransfer::Frame(accepted_key),
        }) if accepted_kind == kind && accepted_key == next_key => Ok(false),
        _ => {
            trace_root_refusal(ticket, b"frame-transfer-phase", kind as u64);
            Err(RootMaintenanceResumeOutcome::RetainedFailure)
        }
    }
}

unsafe fn exact_hosted(
    ticket: root_maintenance_owner::RootMaintenanceTicket,
    pending: win32k_glue::PendingRootMaintenanceDispatch,
    key: nt_component_suspension::SuspensionKey,
) -> Option<HostedNativeContinuation> {
    use nt_user_host::hosted_return_target::HostedReply;
    let lane = ticket.dispatch.lane();
    let lanes = &*core::ptr::addr_of!(COMPONENT_SUSPENSIONS);
    let Some(frame) = lanes.frame(lane, key).ok().flatten() else {
        trace_root_refusal(ticket, b"hosted-identity", 1 << 0);
        return None;
    };
    let Some(hosted) = frame.continuation.hosted() else {
        trace_root_refusal(ticket, b"hosted-identity", 1 << 1);
        return None;
    };
    let PendingComponentDispatch::RootMaintenance(held) = hosted.pending else {
        trace_root_refusal(ticket, b"hosted-identity", 1 << 2);
        return None;
    };
    let Some(reply) = hosted.return_target.delivery() else {
        trace_root_refusal(ticket, b"hosted-identity", 1 << 3);
        return None;
    };
    // The first set bit identifies the failed contract. Keep the original guard order so a
    // later predicate is not evaluated after an earlier identity disagreement.
    let mut mismatch = 0u64;
    if !matches!(reply, HostedReply::Syscall { reply_cap } if reply_cap == ticket.root_reply) {
        mismatch |= 1 << 4;
    }
    if mismatch == 0 && hosted.destination != HostedContinuationDestination::Win32k {
        mismatch |= 1 << 5;
    }
    if mismatch == 0 && (frame.owner != ticket.owner || frame.key != key) {
        mismatch |= 1 << 6;
    }
    if mismatch == 0 && (held.yielded.route != ticket.route || held.yielded.dispatch != ticket.dispatch
        || held.yielded.reply != ticket.origin_reply || held.yielded.owner != ticket.owner
    ) { mismatch |= 1 << 7; }
    if mismatch == 0 && (pending.yielded.route != held.yielded.route
        || pending.yielded.dispatch != held.yielded.dispatch
        || pending.yielded.reply != held.yielded.reply
        || pending.yielded.owner != held.yielded.owner
    ) { mismatch |= 1 << 8; }
    if mismatch == 0 && (pending.snapshot.dispatch.dispatch_id != held.snapshot.dispatch.dispatch_id
        || pending.snapshot.dispatch.lane != held.snapshot.dispatch.lane
    ) { mismatch |= 1 << 9; }
    if mismatch == 0 && (pending.snapshot.client.pi != held.snapshot.client.pi
        || pending.snapshot.client.generation != held.snapshot.client.generation
        || pending.snapshot.client.tid != held.snapshot.client.tid
        || pending.snapshot.client.badge != held.snapshot.client.badge
        || pending.snapshot.client.tcb != held.snapshot.client.tcb
    ) { mismatch |= 1 << 10; }
    if mismatch == 0 && (pending.snapshot.channel.tcb != held.snapshot.channel.tcb
        || pending.snapshot.channel.fault_ep != held.snapshot.channel.fault_ep
    ) { mismatch |= 1 << 11; }
    if mismatch == 0 && pending.snapshot.pump.reply_cap != ticket.origin_reply {
        mismatch |= 1 << 12;
    }
    if mismatch == 0 && lanes.active_dispatch_identity(lane).ok().flatten() != Some(ticket.dispatch) {
        mismatch |= 1 << 13;
    }
    if mismatch == 0 && !lanes.binding(lane).is_ok_and(|binding| {
            binding.reply_object == ticket.reply
                && binding.executor_id == pending.snapshot.channel.tcb
                && binding.receive_endpoint == pending.snapshot.channel.fault_ep
        }) { mismatch |= 1 << 14; }
    if mismatch == 0 && !win32k_glue::win32k_client_context_is_admitted(pending.snapshot.client) {
        mismatch |= 1 << 15;
    }
    if mismatch != 0 {
        trace_root_refusal(ticket, b"hosted-identity", mismatch);
        return None;
    }
    Some(*hosted)
}

unsafe fn transferred_hosted(
    ticket: root_maintenance_owner::RootMaintenanceTicket,
    next_key: nt_component_suspension::SuspensionKey,
) -> Option<HostedNativeContinuation> {
    let lanes = &*core::ptr::addr_of!(COMPONENT_SUSPENSIONS);
    let Some(frame) = lanes.frame(ticket.dispatch.lane(), next_key).ok().flatten() else {
        trace_root_refusal(ticket, b"transferred-hosted", 1);
        return None;
    };
    if frame.owner != ticket.owner || frame.key != next_key
        || lanes.active_dispatch_identity(ticket.dispatch.lane()).ok().flatten()
            != Some(ticket.dispatch)
    {
        trace_root_refusal(ticket, b"transferred-hosted", 2);
        return None;
    }
    let hosted = frame.continuation.hosted().copied();
    if hosted.is_none() { trace_root_refusal(ticket, b"transferred-hosted", 4); }
    hosted
}

unsafe fn restore_physical(
    ticket: root_maintenance_owner::RootMaintenanceTicket,
) -> Option<Result<(), runtime::Error>> {
    root_maintenance_owner::with_physical(ticket, |physical| {
        if physical.restore_step()? == RestoreStep::Canonical { physical.canonical_restored()?; }
        if physical.restore_step()? == RestoreStep::Projection { physical.restore_projection()?; }
        if physical.restore_step()? == RestoreStep::Release { physical.release()?; }
        if physical.restore_step()? == RestoreStep::Finalize { physical.projection_restored()?; }
        if physical.restore_step()? == RestoreStep::Done { Ok(()) }
        else { Err(runtime::Error::Admission) }
    })
}

/// Resume the original receive half after a strictly newer independent outer service pass.
/// A native refusal retains the durable row and both Replies; it is never a provider result.
pub(crate) unsafe fn run_root_maintenance(
    nt_handler: *mut ExecNtHandler,
    mut ticket: root_maintenance_owner::RootMaintenanceTicket,
) -> RootMaintenanceResumeOutcome {
    root_maintenance_owner::clear_retry_defer(ticket);
    let outcome = loop {
        match run_root_maintenance_inner(nt_handler, ticket) {
            RootMaintenanceStep::Advanced(next) => ticket = next,
            RootMaintenanceStep::Finished(outcome) => break outcome,
        }
    };
    if outcome == RootMaintenanceResumeOutcome::DeferredRetry {
        root_maintenance_owner::defer_retry(ticket);
    }
    outcome
}

/// The exact identity one resume acts on, validated before any native effect. It is built
/// once in its own frame and then lent to each stage, so the receive half's nested resume does
/// not hold duplicate by-value copies of the pending dispatch or continuation (#703).
struct AdmittedResume {
    pending: win32k_glue::PendingRootMaintenanceDispatch,
    key: nt_component_suspension::SuspensionKey,
    continuation: HostedNativeContinuation,
}

#[inline(never)]
unsafe fn admit_resume(
    ticket: root_maintenance_owner::RootMaintenanceTicket,
) -> Result<AdmittedResume, RootMaintenanceResumeOutcome> {
    if root_maintenance_owner::is_quarantined(ticket) {
        trace_root_refusal(ticket, b"quarantined-return", 0);
        return Err(RootMaintenanceResumeOutcome::RetainedFailure);
    }
    if runtime::nested::source_ioctl_parent_blocks_provider_resume(ticket.owner.dispatch_id) {
        return Err(RootMaintenanceResumeOutcome::DeferredRetry);
    }
    let Some(pending) = root_maintenance_owner::pending(ticket) else {
        trace_root_refusal(ticket, b"pending-owner", 0);
        return Err(RootMaintenanceResumeOutcome::RetainedFailure);
    };
    let Some(key) = root_maintenance_owner::key(ticket) else {
        trace_root_refusal(ticket, b"pending-key", 0);
        return Err(RootMaintenanceResumeOutcome::RetainedFailure);
    };
    let continuation = match root_maintenance_owner::transfer_phase(ticket) {
        Some(TransferPhase::Transferred { accepted: AcceptedTransfer::Frame(next_key), .. }) =>
            transferred_hosted(ticket, next_key),
        _ => exact_hosted(ticket, pending, key),
    };
    // exact_hosted/transferred_hosted emitted a reason mask at the failed predicate.
    let continuation = continuation.ok_or(RootMaintenanceResumeOutcome::RetainedFailure)?;
    Ok(AdmittedResume { pending, key, continuation })
}

unsafe fn run_root_maintenance_inner(
    nt_handler: *mut ExecNtHandler,
    mut ticket: root_maintenance_owner::RootMaintenanceTicket,
) -> RootMaintenanceStep {
    // Both stage results are matched in place: moving them out would copy their large payloads
    // into a second slot of this frame, which stays live across the nested resume (#703).
    let admitted = admit_resume(ticket);
    let admitted = match &admitted {
        Ok(admitted) => admitted,
        Err(outcome) => return (*outcome).into(),
    };
    let (pending, key) = (&admitted.pending, admitted.key);
    if root_maintenance_owner::nested_pending(ticket) {
        return redrive_nested_service(ticket, pending);
    }
    let returned = returned_pump(ticket, pending, key);
    let pump = match &returned {
        Ok((rebased, pump)) => {
            ticket = *rebased;
            pump
        }
        Err(outcome) => return (*outcome).into(),
    };
    if matches!(pump, win32k_glue::RootMaintenancePumpCompletion::Restored(
        win32k_glue::ProviderWaitPumpCompletion::UserCallbackSuspended,
    )) {
        return transfer_callback_terminal(ticket, pending, key).into();
    }
    // No callback was yielded. The reserved payload has no native effect to retain.
    let _ = root_maintenance_owner::take_callback(ticket);
    match *pump {
        win32k_glue::RootMaintenancePumpCompletion::GuiCopyoutPending(_) =>
            resume_gui_capture(ticket, pending),
        win32k_glue::RootMaintenancePumpCompletion::GuiCopyoutReply(_) =>
            resume_gui_reply(ticket, pending),
        _ => finish_returned_pump(nt_handler, ticket, admitted, pump).into(),
    }
}

/// The receive half's pump: the stored result when it already returned, otherwise its first
/// resume. Its restore temporaries live in this frame only while it runs (#703).
#[inline(never)]
unsafe fn returned_pump(
    ticket: root_maintenance_owner::RootMaintenanceTicket,
    pending: &win32k_glue::PendingRootMaintenanceDispatch,
    key: nt_component_suspension::SuspensionKey,
) -> Result<
    (root_maintenance_owner::RootMaintenanceTicket, win32k_glue::RootMaintenancePumpCompletion),
    RootMaintenanceResumeOutcome,
> {
    if let Some(returned) = root_maintenance_owner::result(ticket) {
        // The physical receive half already returned. Its result is the sole authority for a
        // terminal or repark retry; repeating that native receive would duplicate effects.
        return Ok((ticket, returned));
    }
    resume_returned_pump(ticket, pending, key)
}

/// Own the resume, restore the physical execution and pump once. A stored result never
/// reaches here, so its copy and the pump's never share a frame (#703).
#[inline(never)]
unsafe fn resume_returned_pump(
    ticket: root_maintenance_owner::RootMaintenanceTicket,
    pending: &win32k_glue::PendingRootMaintenanceDispatch,
    key: nt_component_suspension::SuspensionKey,
) -> Result<
    (root_maintenance_owner::RootMaintenanceTicket, win32k_glue::RootMaintenancePumpCompletion),
    RootMaintenanceResumeOutcome,
> {
    let was_resuming = root_maintenance_owner::is_resuming(ticket);
    // Capacity is a no-effect preflight. Own it while the pure frame is still Ready.
    if root_maintenance_owner::with_callback(ticket, |_| ()).is_none() {
        let Ok(callback_transfer) = component_callback_transfer::CallbackTransfer::reserve() else {
            if was_resuming { trace_root_refusal(ticket, b"callback-reserve", 0); }
            return Err(if was_resuming { RootMaintenanceResumeOutcome::RetainedFailure }
                else { RootMaintenanceResumeOutcome::DeferredRetry });
        };
        if root_maintenance_owner::store_callback(ticket, callback_transfer).is_err() {
            trace_root_refusal(ticket, b"callback-reserve-store", 0);
            return Err(RootMaintenanceResumeOutcome::RetainedFailure);
        }
    }
    if !was_resuming {
        if !root_maintenance_owner::is_admitted(ticket) {
            trace_root_refusal(ticket, b"owner-not-admitted", 0);
            return Err(RootMaintenanceResumeOutcome::RetainedFailure);
        }
        match (&mut *core::ptr::addr_of_mut!(COMPONENT_SUSPENSIONS))
            .begin_root_maintenance_resume(
                ticket.dispatch.lane(), ticket.reply, ticket.dispatch, key, ticket.owner,
            ) {
            Ok(_) => {}
            Err(nt_component_suspension::LaneError::Busy) =>
                return Err(RootMaintenanceResumeOutcome::DeferredRetry),
            Err(error) => {
                trace_root_refusal(ticket, b"begin-resume", lane_error_code(error));
                return Err(RootMaintenanceResumeOutcome::RetainedFailure);
            }
        }
        if !root_maintenance_owner::mark_resuming(ticket) {
            trace_root_refusal(ticket, b"mark-resuming", 0);
            return Err(RootMaintenanceResumeOutcome::RetainedFailure);
        }
    }
    match restore_physical(ticket) {
        Some(Ok(())) => {}
        result => {
            let error = match result {
                Some(Err(error)) => physical_error_code(error),
                _ => 0,
            };
            let step = root_maintenance_owner::with_physical(ticket, |physical| {
                physical.restore_step()
            });
            trace_root_refusal(ticket, b"physical-restore",
                (error << 8) | restore_step_code(step));
            return Err(RootMaintenanceResumeOutcome::RetainedFailure);
        }
    }
    pump_and_store_result(ticket, pending)
}

/// The returned pump is stored before anything else reads it; a refused store keeps it
/// in the owner's retained result.
#[inline(never)]
unsafe fn pump_and_store_result(
    ticket: root_maintenance_owner::RootMaintenanceTicket,
    pending: &win32k_glue::PendingRootMaintenanceDispatch,
) -> Result<
    (root_maintenance_owner::RootMaintenanceTicket, win32k_glue::RootMaintenancePumpCompletion),
    RootMaintenanceResumeOutcome,
> {
    let returned = win32k_glue::resume_suspended_root_maintenance_component(*pending);
    let ticket = store_returned(ticket, &returned, b"store-pump-result",
        b"store-result-owner-lost")?;
    Ok((ticket, returned.completion))
}

/// Store a returned pump in its maintenance owner, or retain it beside the stored one. A
/// refusal is a retained failure; the native receive is never repeated.
#[inline(never)]
unsafe fn store_returned(
    ticket: root_maintenance_owner::RootMaintenanceTicket,
    returned: &win32k_glue::RootMaintenancePumpReturn,
    refused: &[u8],
    owner_lost: &[u8],
) -> Result<root_maintenance_owner::RootMaintenanceTicket, RootMaintenanceResumeOutcome> {
    match root_maintenance_owner::store_result(ticket, *returned) {
        Ok(rebased) => Ok(rebased),
        Err(returned) => {
            let retained = root_maintenance_owner::retain_refused_result(ticket, returned);
            trace_root_refusal(ticket, if retained { refused } else { owner_lost },
                returned.reply_cap);
            Err(RootMaintenanceResumeOutcome::RetainedFailure)
        }
    }
}

/// A yielded callback transfers the pure frame to a callback terminal (#703: own frame).
#[inline(never)]
unsafe fn transfer_callback_terminal(
    ticket: root_maintenance_owner::RootMaintenanceTicket,
    pending: &win32k_glue::PendingRootMaintenanceDispatch,
    key: nt_component_suspension::SuspensionKey,
) -> RootMaintenanceResumeOutcome {
    if matches!(root_maintenance_owner::transfer_phase(ticket),
        Some(TransferPhase::Transferred {
            kind: TransferKind::CallbackTerminal,
            accepted: AcceptedTransfer::Terminal(_),
        }))
    {
        return RootMaintenanceResumeOutcome::Terminal;
    }
    if root_maintenance_owner::transfer_phase(ticket) != Some(TransferPhase::Returned) {
        trace_root_refusal(ticket, b"callback-phase", 0);
        return RootMaintenanceResumeOutcome::RetainedFailure;
    }
    let token = if let Some(token) = root_maintenance_owner::callback_token(ticket) {
        token
    } else {
        let captured = root_maintenance_owner::with_callback(ticket, |callback_transfer| {
            callback_transfer.capture(
                pending.snapshot.client, ticket.dispatch.lane(), ticket.owner.dispatch_id,
            )
        });
        let token = match captured {
            Some(Ok(token)) => token,
            Some(Err(status)) => {
                trace_root_refusal(ticket, b"callback-capture", status as u64);
                return RootMaintenanceResumeOutcome::RetainedFailure;
            }
            None => {
                trace_root_refusal(ticket, b"callback-owner", 0);
                return RootMaintenanceResumeOutcome::RetainedFailure;
            }
        };
        if !root_maintenance_owner::store_callback_token(ticket, token) {
            trace_root_refusal(ticket, b"callback-token-store", token);
            return RootMaintenanceResumeOutcome::RetainedFailure;
        }
        token
    };
    if !root_maintenance_owner::begin_result_transfer(
        ticket, TransferKind::CallbackTerminal, key,
    ) {
        trace_root_refusal(ticket, b"callback-transfer-begin", 0);
        return RootMaintenanceResumeOutcome::RetainedFailure;
    }
    return match component_terminal::retain_maintenance_callback_transfer(ticket, key, token) {
        Ok(identity) => {
            if root_maintenance_owner::accept_result_transfer(
                ticket, AcceptedTransfer::Terminal(identity),
            ) { RootMaintenanceResumeOutcome::Terminal }
            else {
                trace_root_refusal(ticket, b"callback-transfer-accept", 0);
                let _ = root_maintenance_owner::mark_result_transfer_indeterminate(ticket);
                RootMaintenanceResumeOutcome::RetainedFailure
            }
        }
        Err(error) => pure_transfer_refused(ticket, error),
    };
}

/// Route one returned pump to its terminal or repark owner. Each arm's moved values occupy
/// this frame only after the receive half returned, never across its nested resume (#703).
#[inline(never)]
unsafe fn finish_returned_pump(
    nt_handler: *mut ExecNtHandler,
    ticket: root_maintenance_owner::RootMaintenanceTicket,
    admitted: &AdmittedResume,
    pump: &win32k_glue::RootMaintenancePumpCompletion,
) -> RootMaintenanceResumeOutcome {
    let (pending, key, continuation) = (&admitted.pending, admitted.key, admitted.continuation);
    match *pump {
        // The caller continues a GUI copyout; it never reaches a terminal or repark owner.
        win32k_glue::RootMaintenancePumpCompletion::GuiCopyoutPending(_)
        | win32k_glue::RootMaintenancePumpCompletion::GuiCopyoutReply(_) => {
            trace_root_refusal(ticket, b"gui-copyout-unexpected", 0);
            RootMaintenanceResumeOutcome::RetainedFailure
        }
        win32k_glue::RootMaintenancePumpCompletion::Restored(
            win32k_glue::ProviderWaitPumpCompletion::Completed(dispatch),
        ) => transfer_completed_terminal(ticket, key, dispatch),
        win32k_glue::RootMaintenancePumpCompletion::Restored(
            win32k_glue::ProviderWaitPumpCompletion::Reparked(next),
        ) => {
            trace_root_repark(ticket, b"provider");
            repark_provider(nt_handler, ticket, key, continuation, next)
        }
        win32k_glue::RootMaintenancePumpCompletion::Restored(
            win32k_glue::ProviderWaitPumpCompletion::LpcReparked(next),
        ) => {
            trace_root_repark(ticket, b"lpc");
            repark_lpc(nt_handler, ticket, key, continuation, next)
        }
        win32k_glue::RootMaintenancePumpCompletion::ServiceReparked(next) => {
            trace_root_repark(ticket, b"service");
            repark_service(ticket, key, continuation, next)
        }
        win32k_glue::RootMaintenancePumpCompletion::ReceiveReparked(next) => {
            trace_root_repark(ticket, b"receive");
            repark_receive(ticket, key, continuation, next)
        }
        win32k_glue::RootMaintenancePumpCompletion::MaintenanceReparked(next) => {
            trace_root_repark(ticket, b"maintenance");
            repark_maintenance(ticket, key, continuation, next)
        }
        win32k_glue::RootMaintenancePumpCompletion::RetainedFailure(status) => {
            trace_root_refusal(ticket, b"pump-retained", status as u64);
            RootMaintenanceResumeOutcome::RetainedFailure
        }
        win32k_glue::RootMaintenancePumpCompletion::Unclassified(_) => {
            trace_root_refusal(ticket, b"pump-unclassified", 0);
            RootMaintenanceResumeOutcome::RetainedFailure
        }
        win32k_glue::RootMaintenancePumpCompletion::NestedServiceTail(_)
            if root_maintenance_owner::nested_pending(ticket) => {
            RootMaintenanceResumeOutcome::DeferredRetry
        }
        win32k_glue::RootMaintenancePumpCompletion::NestedServiceTail(_) => {
            trace_root_refusal(ticket, b"nested-owner-missing", 0);
            RootMaintenanceResumeOutcome::RetainedFailure
        }
        win32k_glue::RootMaintenancePumpCompletion::CaptureRefused(_, _, _) => {
            // The root maintenance owner already holds the full returned pump and Reply.
            trace_root_refusal(ticket, b"provider-capture-refused", key.id);
            RootMaintenanceResumeOutcome::RetainedFailure
        }
        win32k_glue::RootMaintenancePumpCompletion::Restored(
            win32k_glue::ProviderWaitPumpCompletion::Failed(status),
        ) => {
            trace_root_refusal(ticket, b"pump-failed", status as u32 as u64);
            RootMaintenanceResumeOutcome::RetainedFailure
        }
        win32k_glue::RootMaintenancePumpCompletion::Restored(
            win32k_glue::ProviderWaitPumpCompletion::RetainedFailure(_, status),
        ) => {
            // The root maintenance row has already stored the returned pump result,
            // including its exact pending wait and physical Reply owner.
            trace_root_refusal(ticket, b"pump-restore-refused", status as u32 as u64);
            RootMaintenanceResumeOutcome::RetainedFailure
        }
        win32k_glue::RootMaintenancePumpCompletion::Restored(
            win32k_glue::ProviderWaitPumpCompletion::CaptureRefused(_, _, _),
        ) => RootMaintenanceResumeOutcome::RetainedFailure,
        win32k_glue::RootMaintenancePumpCompletion::Restored(
            win32k_glue::ProviderWaitPumpCompletion::ReceiveReparked(_)
            | win32k_glue::ProviderWaitPumpCompletion::ServiceReparked(_),
        ) => {
            trace_root_refusal(ticket, b"pump-unexpected-repark", 0);
            RootMaintenanceResumeOutcome::RetainedFailure
        }
        win32k_glue::RootMaintenancePumpCompletion::Restored(
            win32k_glue::ProviderWaitPumpCompletion::NestedSourceDeferred,
        ) => RootMaintenanceResumeOutcome::RetainedFailure,
        win32k_glue::RootMaintenancePumpCompletion::Restored(
            win32k_glue::ProviderWaitPumpCompletion::UserCallbackSuspended,
        ) => {
            trace_root_refusal(ticket, b"callback-unexpected", 0);
            RootMaintenanceResumeOutcome::RetainedFailure
        }
    }
}

/// Capture a pending GUI copyout. Its pump temporaries are paid only on this arm (#703).
#[inline(never)]
unsafe fn resume_gui_capture(
    ticket: root_maintenance_owner::RootMaintenanceTicket,
    pending: &win32k_glue::PendingRootMaintenanceDispatch,
) -> RootMaintenanceStep {
    let snapshot = root_maintenance_owner::begin_gui_capture(ticket);
    let Some(snapshot) = &snapshot else {
        let _ = root_maintenance_owner::quarantine_gui_result(ticket);
        trace_root_refusal(ticket, b"gui-capture-owner", 0);
        return RootMaintenanceResumeOutcome::RetainedFailure.into();
    };
    let captured = win32k_glue::resume_root_maintenance_gui_copyout_capture(*snapshot);
    let pump = match &captured {
        Ok(None) => {
            let _ = root_maintenance_owner::return_gui_capture_no_effect(ticket);
            return RootMaintenanceResumeOutcome::DeferredRetry.into();
        }
        Ok(Some(pump)) => pump,
        Err(win32k_glue::RootGuiCaptureError::ForeignPage) => {
            let _ = root_maintenance_owner::fence_gui_capture(ticket);
            trace_root_refusal(ticket, b"gui-capture-foreign-page", 0);
            return RootMaintenanceResumeOutcome::RetainedFailure.into();
        }
        Err(win32k_glue::RootGuiCaptureError::Uncertain) => {
            let _ = root_maintenance_owner::fence_gui_capture(ticket);
            trace_root_refusal(ticket, b"gui-capture-uncertain", 0);
            return RootMaintenanceResumeOutcome::RetainedFailure.into();
        }
    };
    finish_gui_pump(GuiReturnKind::Capture, ticket, pending, pump, &snapshot.channel)
}

/// Claim and continue a GUI copyout Reply. Its pump temporaries are paid only here (#703).
#[inline(never)]
unsafe fn resume_gui_reply(
    ticket: root_maintenance_owner::RootMaintenanceTicket,
    pending: &win32k_glue::PendingRootMaintenanceDispatch,
) -> RootMaintenanceStep {
    let snapshot = root_maintenance_owner::begin_gui_reply(ticket);
    let Some(snapshot) = &snapshot else {
        let _ = root_maintenance_owner::quarantine_gui_result(ticket);
        trace_root_refusal(ticket, b"gui-reply-owner", 0);
        return RootMaintenanceResumeOutcome::RetainedFailure.into();
    };
    let claim = match crate::spawn_hosts::claim_gui_copyout_reply(
        &snapshot.channel, &snapshot.pump, ticket.dispatch,
    ) {
        Ok(claim) => claim,
        Err(crate::spawn_hosts::GuiCopyoutClaimError::BusyNoEffect) => {
            let _ = root_maintenance_owner::return_gui_reply_no_effect(ticket);
            return RootMaintenanceResumeOutcome::DeferredRetry.into();
        }
        Err(crate::spawn_hosts::GuiCopyoutClaimError::InvalidIdentity) => {
            let _ = root_maintenance_owner::fence_gui_reply(ticket);
            trace_root_refusal(ticket, b"gui-reply-identity", 0);
            return RootMaintenanceResumeOutcome::RetainedFailure.into();
        }
    };
    let resumed = win32k_glue::resume_root_maintenance_gui_copyout_reply(*snapshot, claim);
    let next = match &resumed {
        Ok(next) => next,
        Err(win32k_glue::RootGuiReplyError::ForeignPage) => {
            let _ = root_maintenance_owner::fence_gui_reply(ticket);
            trace_root_refusal(ticket, b"gui-reply-foreign-page", 0);
            return RootMaintenanceResumeOutcome::RetainedFailure.into();
        }
        Err(win32k_glue::RootGuiReplyError::Uncertain) => {
            let _ = root_maintenance_owner::fence_gui_reply(ticket);
            trace_root_refusal(ticket, b"gui-reply-uncertain", 0);
            return RootMaintenanceResumeOutcome::RetainedFailure.into();
        }
    };
    let mut channel = snapshot.channel;
    channel.reply_cap = next.reply_cap;
    finish_gui_pump(GuiReturnKind::Reply, ticket, pending, next, &channel)
}

enum GuiReturnKind {
    Capture,
    Reply,
}

/// Classify the entered GUI return once, then give its complete result to the exact in-flight
/// owner. Keep classification and owner-transfer scratch outside the native resume frames.
#[inline(never)]
unsafe fn finish_gui_pump(
    kind: GuiReturnKind,
    ticket: root_maintenance_owner::RootMaintenanceTicket,
    pending: &win32k_glue::PendingRootMaintenanceDispatch,
    pump: &crate::spawn_hosts::PumpResult,
    channel: &crate::spawn_hosts::PumpChannel,
) -> RootMaintenanceStep {
    let returned = win32k_glue::classify_root_maintenance_returned_pump(
        *pending, *pump, *channel, win32k_glue::RootMaintenancePagePhase::Active,
    );
    let stored = match kind {
        GuiReturnKind::Capture => root_maintenance_owner::finish_gui_capture(ticket, returned),
        GuiReturnKind::Reply => root_maintenance_owner::finish_gui_reply(ticket, returned),
    };
    match stored {
        // The lane still runs. A deferral here would leave it to the root's next receive (#732).
        Ok(ticket) => RootMaintenanceStep::Advanced(ticket),
        Err(returned) => {
            let _ = root_maintenance_owner::retain_refused_result(ticket, returned);
            RootMaintenanceResumeOutcome::RetainedFailure.into()
        }
    }
}

/// Transfer a completed provider dispatch to its terminal. The terminal value is built in this
/// frame only (#703).
#[inline(never)]
unsafe fn transfer_completed_terminal(
    ticket: root_maintenance_owner::RootMaintenanceTicket,
    key: nt_component_suspension::SuspensionKey,
    dispatch: win32k_glue::CompletedWin32kDispatch,
) -> RootMaintenanceResumeOutcome {
    if matches!(root_maintenance_owner::transfer_phase(ticket),
        Some(TransferPhase::Transferred {
            kind: TransferKind::Terminal,
            accepted: AcceptedTransfer::Terminal(_),
        }))
    {
        return RootMaintenanceResumeOutcome::Terminal;
    }
    if !root_maintenance_owner::begin_result_transfer(
        ticket, TransferKind::Terminal, key,
    ) {
        trace_root_refusal(ticket, b"terminal-transfer-begin", key.id);
        return RootMaintenanceResumeOutcome::RetainedFailure;
    }
    let retained = (&mut *core::ptr::addr_of_mut!(COMPONENT_SUSPENSIONS))
        .retain_shared_root_maintenance_terminal_running(
            ticket.route, ticket.dispatch, ticket.dispatch.lane(), ticket.reply,
            key, ticket.owner, component_terminal::NativeTerminal::completed(dispatch),
        );
    match retained {
        Ok(identity) => {
            if root_maintenance_owner::accept_result_transfer(
                ticket, AcceptedTransfer::Terminal(identity),
            ) { RootMaintenanceResumeOutcome::Terminal }
            else {
                trace_root_refusal(ticket, b"terminal-transfer-accept", key.id);
                let _ = root_maintenance_owner::mark_result_transfer_indeterminate(ticket);
                RootMaintenanceResumeOutcome::RetainedFailure
            }
        }
        Err((error, _payload)) => pure_transfer_refused(ticket, error),
    }
}

/// Continue the already returned receive only after its intercepted service settled. The
/// scheduler's retained nested-restore path owns the parent release and the subsequent receive;
/// the original maintenance receive entry is never repeated.
#[inline(never)]
unsafe fn redrive_nested_service(
    ticket: root_maintenance_owner::RootMaintenanceTicket,
    pending: &win32k_glue::PendingRootMaintenanceDispatch,
) -> RootMaintenanceStep {
    // The nested service settles in its own frame; only the rebased ticket leaves it (#703).
    match settle_nested_service(ticket, pending) {
        Ok(ticket) => RootMaintenanceStep::Advanced(ticket),
        Err(outcome) => outcome.into(),
    }
}

/// Redrive the held nested service once and store its classified result. `Err` is the
/// outcome when no result was stored for maintenance to finish.
#[inline(never)]
unsafe fn settle_nested_service(
    ticket: root_maintenance_owner::RootMaintenanceTicket,
    pending: &win32k_glue::PendingRootMaintenanceDispatch,
) -> Result<root_maintenance_owner::RootMaintenanceTicket, RootMaintenanceResumeOutcome> {
    let Some(held) = root_maintenance_owner::take_nested(ticket) else {
        return Err(RootMaintenanceResumeOutcome::DeferredRetry);
    };
    let mut page = win32k_glue::RootMaintenanceReceivePage::new(pending);
    match crate::driver_launch::retry_root_nested_service(held, &mut page) {
        crate::driver_launch::HostedPumpRestore::Restored(pump) =>
            store_restored_nested(ticket, pending, &page, pump),
        continued => Err(return_continued_nested(ticket, &mut page, continued)),
    }
}

/// The nested service restored its parent: record its page, then classify and store the
/// returned pump for maintenance to finish (#703: own frame).
#[inline(never)]
unsafe fn store_restored_nested(
    ticket: root_maintenance_owner::RootMaintenanceTicket,
    pending: &win32k_glue::PendingRootMaintenanceDispatch,
    page: &win32k_glue::RootMaintenanceReceivePage,
    pump: crate::spawn_hosts::PumpResult,
) -> Result<root_maintenance_owner::RootMaintenanceTicket, RootMaintenanceResumeOutcome> {
    let mut pending = *pending;
    if page.phase() == win32k_glue::RootMaintenancePagePhase::Parked {
        pending.snapshot.shared_resume = page.snapshot();
        if !root_maintenance_owner::update_nested_page(ticket, page.snapshot()) {
            let returned = win32k_glue::unclassified_root_maintenance_return(
                pending, pump, pending.snapshot.channel,
            );
            let _ = root_maintenance_owner::retain_refused_result(ticket, returned);
            trace_root_refusal(ticket, b"nested-page-owner", 0);
            return Err(RootMaintenanceResumeOutcome::RetainedFailure);
        }
    }
    let Some(mut channel) = root_maintenance_owner::finish_nested(ticket) else {
        let returned = win32k_glue::unclassified_root_maintenance_return(
            pending, pump, pending.snapshot.channel,
        );
        let _ = root_maintenance_owner::retain_refused_result(ticket, returned);
        trace_root_refusal(ticket, b"nested-finish-owner", 0);
        return Err(RootMaintenanceResumeOutcome::RetainedFailure);
    };
    channel.reply_cap = pump.reply_cap;
    let returned = win32k_glue::classify_root_maintenance_returned_pump(
        pending, pump, channel, page.phase(),
    );
    store_returned(ticket, &returned, b"nested-result-refused", b"nested-result-owner-lost")
}

/// The nested service continued instead: park its page and return the continuation to its
/// owner, or retain both when either refuses.
#[inline(never)]
unsafe fn return_continued_nested(
    ticket: root_maintenance_owner::RootMaintenanceTicket,
    page: &mut win32k_glue::RootMaintenanceReceivePage,
    continued: crate::driver_launch::HostedPumpRestore,
) -> RootMaintenanceResumeOutcome {
    if page.phase() == win32k_glue::RootMaintenancePagePhase::Active {
        let _ = page.park_active();
    }
    if page.phase() != win32k_glue::RootMaintenancePagePhase::Parked
        || !root_maintenance_owner::update_nested_page(ticket, page.snapshot())
    {
        let _ = root_maintenance_owner::retain_refused_nested(ticket, continued);
        trace_root_refusal(ticket, b"nested-page-fenced", 0);
        return RootMaintenanceResumeOutcome::RetainedFailure;
    }
    let ready = continued.retryable_continuation() || continued.awaiting_own_wake();
    let ticket = match root_maintenance_owner::return_nested(ticket, continued) {
        Ok(rebased) => rebased,
        Err(continued) => {
            if let Err(continued) = root_maintenance_owner::retain_refused_nested(ticket, continued) {
                // No row may reuse the physical owner even if its exact slot disappeared.
                core::mem::forget(continued);
            }
            trace_root_refusal(ticket, b"nested-return-owner", 0);
            return RootMaintenanceResumeOutcome::RetainedFailure;
        }
    };
    if ready { RootMaintenanceResumeOutcome::DeferredRetry }
    else {
        let _ = root_maintenance_owner::quarantine_nested(ticket);
        trace_root_refusal(ticket, b"nested-continuation-fenced", 0);
        RootMaintenanceResumeOutcome::RetainedFailure
    }
}

unsafe fn repark_service(
    ticket: root_maintenance_owner::RootMaintenanceTicket,
    key: nt_component_suspension::SuspensionKey,
    mut continuation: HostedNativeContinuation,
    next: win32k_glue::PendingServiceWaitDispatch,
) -> RootMaintenanceResumeOutcome {
    let Some(owner) = service_wait_expected_owner(next) else {
        trace_root_refusal(ticket, b"service-owner-missing", 0);
        return RootMaintenanceResumeOutcome::RetainedFailure;
    };
    if owner != ticket.owner {
        trace_root_refusal(ticket, b"service-owner-mismatch", 0);
        return RootMaintenanceResumeOutcome::RetainedFailure;
    }
    let pending = PendingComponentDispatch::ServiceWait(next);
    let next_key = component_suspension_key(pending);
    continuation.pending = pending;
    let needs_transfer = match need_pure_frame_transfer(ticket, TransferKind::ServiceWait, next_key) {
        Ok(needs_transfer) => needs_transfer,
        Err(outcome) => return outcome,
    };
    if needs_transfer {
        let sequence = next_dispatcher_wait_sequence();
        let yielded = next.yielded;
        match (&mut *core::ptr::addr_of_mut!(COMPONENT_SUSPENSIONS))
            .rearm_service_wait_external_owned(
                ticket.dispatch.lane(), yielded.reply, yielded.dispatch, yielded.token,
                key, next_key, sequence, owner,
                ComponentNativeContinuation::Hosted(continuation),
            ) {
            Ok(_) => {
                if !root_maintenance_owner::accept_result_transfer(
                    ticket, AcceptedTransfer::Frame(next_key),
                ) {
                    trace_root_refusal(ticket, b"service-transfer-accept", next_key.id);
                    let _ = root_maintenance_owner::mark_result_transfer_indeterminate(ticket);
                    return RootMaintenanceResumeOutcome::RetainedFailure;
                }
            }
            Err((error, _)) => return pure_transfer_refused(ticket, error),
        }
    }
    if root_maintenance_owner::retire_after_repark(ticket, next_key).is_none() {
        trace_root_refusal(ticket, b"service-retire", next_key.id);
        return RootMaintenanceResumeOutcome::RetainedFailure;
    }
    RootMaintenanceResumeOutcome::Parked
}

unsafe fn repark_receive(
    ticket: root_maintenance_owner::RootMaintenanceTicket,
    key: nt_component_suspension::SuspensionKey,
    mut continuation: HostedNativeContinuation,
    next: win32k_glue::PendingReceiveDispatch,
) -> RootMaintenanceResumeOutcome {
    let pending = PendingComponentDispatch::Receive(next);
    let next_key = component_suspension_key(pending);
    if next.yielded.replaces != Some(key) || next.yielded.owner != ticket.owner {
        trace_root_refusal(ticket, b"receive-parent", next_key.id);
        return RootMaintenanceResumeOutcome::RetainedFailure;
    }
    continuation.pending = pending;
    let needs_transfer = match need_pure_frame_transfer(ticket, TransferKind::Receive, next_key) {
        Ok(needs_transfer) => needs_transfer,
        Err(outcome) => return outcome,
    };
    if needs_transfer {
        let sequence = next_dispatcher_wait_sequence();
        let parked = runtime::with_bound_receive_scope(next.yielded.parent, |scope| {
            Ok::<_, runtime::Error>(
                (&mut *core::ptr::addr_of_mut!(COMPONENT_SUSPENSIONS))
                    .rearm_receive_owned(
                        scope, key, next_key, sequence, ticket.owner, next.yielded.child,
                        ComponentNativeContinuation::Hosted(continuation),
                    )
            )
        });
        match parked {
            Ok(Ok(_)) => {
                if !root_maintenance_owner::accept_result_transfer(
                    ticket, AcceptedTransfer::Frame(next_key),
                ) {
                    trace_root_refusal(ticket, b"receive-transfer-accept", next_key.id);
                    let _ = root_maintenance_owner::mark_result_transfer_indeterminate(ticket);
                    return RootMaintenanceResumeOutcome::RetainedFailure;
                }
            }
            Ok(Err((error, _))) => return pure_transfer_refused(ticket, error),
            Err(_) => {
                trace_root_refusal(ticket, b"receive-scope", next_key.id);
                let _ = root_maintenance_owner::mark_result_transfer_indeterminate(ticket);
                return RootMaintenanceResumeOutcome::RetainedFailure;
            }
        }
    }
    if root_maintenance_owner::retire_after_repark(ticket, next_key).is_some() {
        RootMaintenanceResumeOutcome::Parked
    } else {
        trace_root_refusal(ticket, b"receive-retire", next_key.id);
        RootMaintenanceResumeOutcome::RetainedFailure
    }
}

unsafe fn repark_provider(
    handler: *mut ExecNtHandler,
    ticket: root_maintenance_owner::RootMaintenanceTicket,
    key: nt_component_suspension::SuspensionKey,
    mut continuation: HostedNativeContinuation,
    next: win32k_glue::PendingProviderWaitDispatch,
) -> RootMaintenanceResumeOutcome {
    let pending = PendingComponentDispatch::Provider(next);
    let Some(owner) = component_expected_owner(pending) else {
        trace_root_refusal(ticket, b"provider-owner-missing", 0);
        return RootMaintenanceResumeOutcome::RetainedFailure;
    };
    if owner != ticket.owner {
        trace_root_refusal(ticket, b"provider-owner-mismatch", 0);
        return RootMaintenanceResumeOutcome::RetainedFailure;
    }
    let next_key = component_suspension_key(pending);
    continuation.pending = pending;
    let needs_transfer = match need_pure_frame_transfer(ticket, TransferKind::Provider, next_key) {
        Ok(needs_transfer) => needs_transfer,
        Err(outcome) => return outcome,
    };
    if needs_transfer {
        let sequence = next_dispatcher_wait_sequence();
        match (&mut *core::ptr::addr_of_mut!(COMPONENT_SUSPENSIONS))
            .rearm_running_owned(
                ticket.dispatch.lane(), ticket.reply, key, next_key, sequence, owner,
                ComponentNativeContinuation::Hosted(continuation),
            ) {
            Ok(_) => {
                if !root_maintenance_owner::accept_result_transfer(
                    ticket, AcceptedTransfer::Frame(next_key),
                ) {
                    trace_root_refusal(ticket, b"provider-transfer-accept", next_key.id);
                    let _ = root_maintenance_owner::mark_result_transfer_indeterminate(ticket);
                    return RootMaintenanceResumeOutcome::RetainedFailure;
                }
            }
            Err((error, _)) => return pure_transfer_refused(ticket, error),
        }
    }
    let Some(sequence) = (&*core::ptr::addr_of!(COMPONENT_SUSPENSIONS))
        .frame(ticket.dispatch.lane(), next_key).ok().flatten()
        .map(|frame| frame.admission_sequence) else {
        trace_root_refusal(ticket, b"provider-next-frame", next_key.id);
        return RootMaintenanceResumeOutcome::RetainedFailure;
    };
    if root_maintenance_owner::retire_after_repark(ticket, next_key).is_none() {
        trace_root_refusal(ticket, b"provider-retire", next_key.id);
        return RootMaintenanceResumeOutcome::RetainedFailure;
    }
    admit_provider_after_transfer(handler, next, owner, next_key, sequence);
    RootMaintenanceResumeOutcome::Parked
}

unsafe fn admit_provider_after_transfer(
    handler: *mut ExecNtHandler,
    next: win32k_glue::PendingProviderWaitDispatch,
    owner: nt_component_suspension::SuspensionOwner,
    next_key: nt_component_suspension::SuspensionKey,
    sequence: u64,
) {
    // The typed wait now owns the Reply. Its real backend outcome selects readiness or keeps
    // the wait parked; neither path supplies a fabricated maintenance completion.
    match (&mut *core::ptr::addr_of_mut!(PROVIDER_WAIT_ARBITER)).admit(
        &mut *handler, &next.request, owner, sequence, nt_time_snapshot(),
    ) {
        Ok(nt_provider_wait::ProviderDispatcherWaitAdmission::Parked { .. }) => {}
        Ok(nt_provider_wait::ProviderDispatcherWaitAdmission::Satisfied { wait_id, status }) => {
            let _ = (&mut *core::ptr::addr_of_mut!(COMPONENT_SUSPENSIONS))
                .select(provider_wait_key(wait_id), ComponentSuspensionCompletion::provider(status));
        }
        Ok(nt_provider_wait::ProviderDispatcherWaitAdmission::TimedOut { wait_id }) => {
            let _ = (&mut *core::ptr::addr_of_mut!(COMPONENT_SUSPENSIONS))
                .select(provider_wait_key(wait_id), ComponentSuspensionCompletion::provider(
                    nt_provider_wait::STATUS_TIMEOUT,
                ));
        }
        Err(error) => {
            let status = provider_wait_status_for_error(error);
            let _ = (&mut *core::ptr::addr_of_mut!(COMPONENT_SUSPENSIONS))
                .cancel(next_key, ComponentSuspensionCompletion::provider(status));
        }
    }
}

unsafe fn repark_lpc(
    handler: *mut ExecNtHandler,
    ticket: root_maintenance_owner::RootMaintenanceTicket,
    key: nt_component_suspension::SuspensionKey,
    mut continuation: HostedNativeContinuation,
    next: win32k_glue::PendingLpcWaitDispatch,
) -> RootMaintenanceResumeOutcome {
    let pending = PendingComponentDispatch::Lpc(next);
    let Some(owner) = component_expected_owner(pending) else {
        trace_root_refusal(ticket, b"lpc-owner-missing", 0);
        return RootMaintenanceResumeOutcome::RetainedFailure;
    };
    if owner != ticket.owner {
        trace_root_refusal(ticket, b"lpc-owner-mismatch", 0);
        return RootMaintenanceResumeOutcome::RetainedFailure;
    }
    let next_key = component_suspension_key(pending);
    continuation.pending = pending;
    let needs_transfer = match need_pure_frame_transfer(ticket, TransferKind::Lpc, next_key) {
        Ok(needs_transfer) => needs_transfer,
        Err(outcome) => return outcome,
    };
    if needs_transfer {
        let sequence = next_dispatcher_wait_sequence();
        match (&mut *core::ptr::addr_of_mut!(COMPONENT_SUSPENSIONS))
            .rearm_running_owned(
                ticket.dispatch.lane(), ticket.reply, key, next_key, sequence, owner,
                ComponentNativeContinuation::Hosted(continuation),
            ) {
            Ok(_) => {
                if !root_maintenance_owner::accept_result_transfer(
                    ticket, AcceptedTransfer::Frame(next_key),
                ) {
                    trace_root_refusal(ticket, b"lpc-transfer-accept", next_key.id);
                    let _ = root_maintenance_owner::mark_result_transfer_indeterminate(ticket);
                    return RootMaintenanceResumeOutcome::RetainedFailure;
                }
            }
            Err((error, _)) => return pure_transfer_refused(ticket, error),
        }
    }
    let Some(sequence) = (&*core::ptr::addr_of!(COMPONENT_SUSPENSIONS))
        .frame(ticket.dispatch.lane(), next_key).ok().flatten()
        .map(|frame| frame.admission_sequence) else {
        trace_root_refusal(ticket, b"lpc-next-frame", next_key.id);
        return RootMaintenanceResumeOutcome::RetainedFailure;
    };
    // Capacity can refuse after the pure transfer. The accepted frame remains durable, and
    // a later outer pass reserves a fresh backend row without re-entering the pure rearm.
    let Ok(reservation) = (&mut *core::ptr::addr_of_mut!(LPC_COMPONENT_WAITS)).reserve() else {
        return RootMaintenanceResumeOutcome::DeferredRetry;
    };
    if root_maintenance_owner::retire_after_repark(ticket, next_key).is_none() {
        // The frame was not retired, so this reservation was never published. A stale release
        // is named by the contract and the failure stays retained either way.
        let _ = release_lpc_reservation(reservation, b"maintenance-retire");
        trace_root_refusal(ticket, b"lpc-retire", next_key.id);
        return RootMaintenanceResumeOutcome::RetainedFailure;
    }
    if lpc_wait_begin_after_stack_admission(&mut *handler, next, next_key, reservation) {
        RootMaintenanceResumeOutcome::Parked
    } else {
        // The exact typed next wait remains in the stack even if the backend selected it.
        RootMaintenanceResumeOutcome::Parked
    }
}

unsafe fn repark_maintenance(
    ticket: root_maintenance_owner::RootMaintenanceTicket,
    key: nt_component_suspension::SuspensionKey,
    mut continuation: HostedNativeContinuation,
    next: win32k_glue::PendingRootMaintenanceDispatch,
) -> RootMaintenanceResumeOutcome {
    if next.yielded.route != ticket.route
        || next.yielded.dispatch != ticket.dispatch
        || next.yielded.reply != ticket.reply
        || next.yielded.owner != ticket.owner
        || next.snapshot.pump.reply_cap != ticket.reply
    {
        trace_root_refusal(ticket, b"maintenance-next-identity", 0);
        return RootMaintenanceResumeOutcome::RetainedFailure;
    }
    let Some(new_ticket) = root_maintenance_owner::prepare_next_repark(ticket, next) else {
        return RootMaintenanceResumeOutcome::DeferredRetry;
    };
    let needs_transfer = match need_pure_frame_transfer(ticket, TransferKind::RootMaintenance, key) {
        Ok(needs_transfer) => needs_transfer,
        Err(outcome) => return outcome,
    };
    if needs_transfer {
        let acquisition = root_maintenance_owner::with_physical(new_ticket, |hold| {
            if hold.held() { Ok(()) } else { hold.acquire() }
        });
        if !acquisition.is_some_and(|result| result.is_ok()) {
            use nt_user_host::physical_execution_restore::AcquireStep;
            let step = root_maintenance_owner::with_physical(new_ticket, |hold| hold.acquire_step())
                .and_then(Result::ok);
            if matches!(step, Some(AcquireStep::Ready | AcquireStep::Held))
                && root_maintenance_owner::refuse_result_transfer_no_effects(ticket)
            {
                return RootMaintenanceResumeOutcome::DeferredRetry;
            }
            trace_root_refusal(ticket, b"maintenance-acquire", step.map_or(0, |step| match step {
                AcquireStep::Ready => 1,
                AcquireStep::EnteredUnknown => 2,
                AcquireStep::Held => 3,
                AcquireStep::ProjectionEntered => 4,
                AcquireStep::ProjectionHeld => 5,
            }));
            let _ = root_maintenance_owner::mark_result_transfer_indeterminate(ticket);
            return RootMaintenanceResumeOutcome::RetainedFailure;
        }
    }
    continuation.pending = PendingComponentDispatch::RootMaintenance(next);
    if needs_transfer {
        let sequence = next_dispatcher_wait_sequence();
        match (&mut *core::ptr::addr_of_mut!(COMPONENT_SUSPENSIONS))
            .repark_root_maintenance_owned(
                ticket.dispatch.lane(), ticket.reply, ticket.dispatch, key, ticket.owner,
                next.yielded.captured_pass, sequence,
                ComponentNativeContinuation::Hosted(continuation),
            ) {
            Ok(_) => {
                if !root_maintenance_owner::accept_result_transfer(
                    ticket, AcceptedTransfer::Frame(key),
                ) {
                    trace_root_refusal(ticket, b"maintenance-transfer-accept", key.id);
                    let _ = root_maintenance_owner::mark_result_transfer_indeterminate(ticket);
                    return RootMaintenanceResumeOutcome::RetainedFailure;
                }
            }
            Err((error, _)) => return pure_transfer_refused(ticket, error),
        }
    }
    if !root_maintenance_owner::is_admitted(new_ticket)
        && !root_maintenance_owner::mark_admitted(new_ticket, key)
    {
        trace_root_refusal(ticket, b"maintenance-next-admit", new_ticket.generation);
        return RootMaintenanceResumeOutcome::RetainedFailure;
    }
    if root_maintenance_owner::retire_after_maintenance_repark(ticket, new_ticket).is_some() {
        RootMaintenanceResumeOutcome::Parked
    } else {
        trace_root_refusal(ticket, b"maintenance-retire", new_ticket.generation);
        RootMaintenanceResumeOutcome::RetainedFailure
    }
}
