//! Outer-only execution and coalesced wake demand for selected component continuations.

use super::*;
use nt_component_suspension::{LaneResume, ResumeDemand, ResumePass, ResumeWake, SuspensionOwner};

#[path = "component_resume_execute.rs"]
mod execute;
pub(super) use execute::{run_hosted, run_receive};

#[path = "component_resume_receive_page.rs"]
mod receive_page;
pub(crate) use receive_page::{claim_receive_page, pending_is_page_holder,
    page_holder_wait_evidence, progress_receive_page_holder,
    trace_receive_page_holder_final};

#[path = "component_resume_maintenance.rs"]
mod maintenance;
pub(crate) use maintenance::{run_root_maintenance, RootMaintenanceResumeOutcome};

#[path = "component_resume_bootstrap.rs"]
mod bootstrap;
pub(crate) use bootstrap::{run_bootstrap_outer, BootstrapPassOutcome};

/// Root frames now waiting above the service loop, which alone runs hosted threads.
static SERVICE_LOOP_HOLDS: nt_component_suspension::ServiceLoopHolds =
    nt_component_suspension::ServiceLoopHolds::new();

/// For a root frame that waits in place while it resumes components.
pub(crate) fn hold_service_loop() -> nt_component_suspension::ServiceLoopHold<'static> {
    SERVICE_LOOP_HOLDS.enter()
}

/// Whether a component may park for a hosted thread: the service loop can take it now.
pub(crate) fn hosted_thread_admissible() -> bool { SERVICE_LOOP_HOLDS.hosted_thread_admissible() }

pub(crate) unsafe fn await_bootstrap_completion(
    target: nt_user_host::provider_kernel_activation::KernelProviderCaller,
) -> Result<bool, u32> {
    crate::bootstrap_receive::drive(target, || {
        match run_bootstrap_outer(target)? {
            BootstrapPassOutcome::TargetAcknowledged { initialized } => Ok(Some(initialized)),
            BootstrapPassOutcome::Deferred { .. }
            | BootstrapPassOutcome::NoReadyWork
            | BootstrapPassOutcome::PassFinished { .. } => Ok(None),
            _ => Err(nt_status::NtStatus::DEVICE_BUSY.raw() as u32),
        }
    })
}

// Scheduling latency/backoff, independent of the original NT wait's retained deadline.
static mut WAKE: ResumeWake = match ResumeWake::new(10_000, 160_000) {
    Ok(wake) => wake,
    Err(_) => panic!("invalid component resume pacing"),
};
static FAILURES: AtomicU64 = AtomicU64::new(0);
static RESUME_GATE_TRACES: AtomicU64 = AtomicU64::new(0);
static RESUME_ELIGIBILITY_TRACES: AtomicU64 = AtomicU64::new(0);
static RESUME_SELECTION_TRACES: AtomicU64 = AtomicU64::new(0);
static RESUME_PRECLAIM_TRACES: AtomicU64 = AtomicU64::new(0);
/// Sampled separately for refused (0) and progressed (1) retries.
static GUI_COPYOUT_RETRY_TRACES: [AtomicU64; 2] = [AtomicU64::new(0), AtomicU64::new(0)];

fn resume_trace_sample(counter: &AtomicU64) -> bool {
    let count = counter.fetch_add(1, Ordering::Relaxed) + 1;
    count <= 16 || count.is_power_of_two()
}

/// #671: KVM evidence that a retained GUI copyout retry reached its frame or root Reply.
fn trace_gui_copyout_retry(origin: &'static [u8], generation: u64, progressed: bool) {
    if !resume_trace_sample(&GUI_COPYOUT_RETRY_TRACES[progressed as usize]) { return; }
    print_str(b"[gui-copyout-retry] origin=");
    print_str(origin);
    print_str(b" generation="); print_hex_u64(generation);
    print_str(b" progressed="); print_hex_u64(progressed as u64);
    print_str(b"\n");
}

fn trace_resume_frame(
    stage: &'static [u8], lane: nt_component_suspension::LaneHandle,
    key: nt_component_suspension::SuspensionKey, owner: SuspensionOwner,
    detail: u64,
) {
    print_str(b"[component-resume-preclaim] stage="); print_str(stage);
    print_str(b" lane/gen/kind/key/owner/detail=");
    for value in [lane.index as u64, lane.generation, key.kind as u64,
        key.id, owner.dispatch_id, detail] {
        print_str(b"/"); print_hex_u64(value);
    }
    print_str(b"\n");
}

pub(super) fn trace_preclaim_refusal(
    stage: &'static [u8], lane: nt_component_suspension::LaneHandle,
    key: nt_component_suspension::SuspensionKey, owner: SuspensionOwner, detail: u64,
) {
    if resume_trace_sample(&RESUME_PRECLAIM_TRACES) {
        trace_resume_frame(stage, lane, key, owner, detail);
    }
}

/// Sample the exact selected source owner from its ready Work's bounded retry trace.
/// Global resume counters can be exhausted long before this later boot frontier appears.
pub(crate) unsafe fn trace_source_selected_resume_snapshot(
    lane: nt_component_suspension::LaneHandle,
    key: nt_component_suspension::SuspensionKey,
    owner: SuspensionOwner,
) {
    let lanes = &*core::ptr::addr_of!(COMPONENT_SUSPENSIONS);
    let Some(frame) = lanes.frame(lane, key).ok().flatten().filter(|frame| frame.owner == owner)
    else { return };
    let (pending_kind, reply_ready, client_ready, eligible) = match frame.continuation {
        ComponentNativeContinuation::Hosted(hosted) => {
            let kind = match hosted.pending {
                PendingComponentDispatch::Provider(_) => 1,
                PendingComponentDispatch::Lpc(_) => 2,
                PendingComponentDispatch::Receive(_) => 3,
                PendingComponentDispatch::ServiceWait(_) => 4,
                PendingComponentDispatch::RootMaintenance(_) => 5,
                PendingComponentDispatch::NestedRestore(_) => 6,
                PendingComponentDispatch::GuiCopyout(_) => 9,
            };
            let reply = hosted.return_target.can_resume();
            let client = win32k_glue::win32k_client_context_is_admitted(hosted.pending.client());
            (kind, reply, client, reply && client && kind != 5 && kind != 6 && kind != 9)
        }
        ComponentNativeContinuation::Kernel(_) => (7, false, false, false),
    };
    let oldest = lanes.next_resumable_if(|_| true);
    let target = lanes.next_resumable_if(|candidate|
        candidate.key == key && candidate.owner == owner && eligible);
    let handler = SERVICE_DELAY_DRAIN_HANDLER.load(Ordering::Acquire) as *const ExecNtHandler;
    let now = monotonic_time_100ns();
    let deadline = (&*core::ptr::addr_of!(WAKE)).next_deadline();
    let gates = u64::from(handler.is_null() || !runtime_ready(handler))
        | (u64::from(is_running()) << 1)
        | (u64::from(super::parked_turn_snapshot().add_device_exclusive) << 2)
        | (u64::from(crate::spawn_hosts::shared_ingress::owner::runtime::receive_child_pending()) << 3);
    print_str(b"[source-selected-resume] lane/gen/key/owner/kind/reply/client/eligible/busy/oldest-lane/oldest-key/exact-candidate/gates/now/deadline=");
    for value in [lane.index as u64, lane.generation, key.id, owner.dispatch_id,
        pending_kind, u64::from(reply_ready), u64::from(client_ready), u64::from(eligible),
        u64::from(lanes.execution_busy()),
        oldest.as_ref().map_or(u64::MAX, |resume| resume.lane.index as u64),
        oldest.as_ref().map_or(0, |resume| resume.suspension.key.id),
        u64::from(target.as_ref().is_some_and(|resume| resume.lane == lane)),
        gates, now, deadline.unwrap_or(0)] {
        print_str(b"/"); print_hex_u64(value);
    }
    print_str(b"\n");
    for identity in lanes.terminal_identities() {
        let Ok(binding) = lanes.binding(identity.lane()) else { continue };
        let Ok(view) = lanes.terminal(identity, binding.reply_object) else { continue };
        if let nt_component_suspension::TerminalPhase::Invoking { attempt, .. } = view.phase {
            trace_resume_frame(b"source-terminal-invoking", identity.lane(), identity.key(),
                identity.owner(), attempt);
        }
    }
}

unsafe fn trace_selected_resume_gate(stage: &'static [u8], detail: u64) {
    if !resume_trace_sample(&RESUME_GATE_TRACES) { return; }
    let lanes = &*core::ptr::addr_of!(COMPONENT_SUSPENSIONS);
    print_str(b"[component-resume-fence] execution-busy/running-lane=");
    print_hex_u64(u64::from(lanes.execution_busy()));
    print_str(b"/");
    print_hex_u64(lanes.running().map_or(u64::MAX, |lane| lane.index as u64));
    print_str(b"\n");
    for identity in lanes.terminal_identities() {
        let Ok(binding) = lanes.binding(identity.lane()) else { continue };
        let Ok(view) = lanes.terminal(identity, binding.reply_object) else { continue };
        if let nt_component_suspension::TerminalPhase::Invoking { attempt, .. } = view.phase {
            trace_resume_frame(b"terminal-invoking", identity.lane(), identity.key(),
                identity.owner(), attempt);
        }
    }
    for (lane, frame) in lanes.frames() {
        if !matches!(frame.phase,
            nt_component_suspension::SuspensionPhase::Selected { .. }
                | nt_component_suspension::SuspensionPhase::Cancelled { .. }) {
            continue;
        }
        if lanes.phase(lane) != Ok(nt_component_suspension::LanePhase::Suspended)
            || !lanes.top(lane).ok().flatten().is_some_and(|top| top.key == frame.key)
        { continue; }
        trace_resume_frame(stage, lane, frame.key, frame.owner, detail);
        if let ComponentNativeContinuation::Hosted(hosted) = frame.continuation {
            let readiness = u64::from(hosted.return_target.can_resume())
                | (u64::from(win32k_glue::win32k_client_context_is_admitted(
                    hosted.pending.client())) << 1);
            trace_resume_frame(b"selected-hosted-readiness", lane, frame.key,
                frame.owner, readiness);
        }
    }
}

pub(super) struct Candidate {
    pub(super) resume: LaneResume<ComponentSuspensionCompletion>,
    pub(super) owner: SuspensionOwner,
    pub(super) sequence: u64,
    pub(super) continuation: ComponentNativeContinuation,
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum PageResumeAdmission {
    Ready,
    /// Another exact dispatch owns the singleton publication, or the client window can't be
    /// switched yet. The selected frame and Reply remain untouched, so a later pass can retry.
    Busy,
    /// A missing/stale/uncertain page is handled by the existing physical refusal path.
    Refused,
}

/// Scheduling observes the exact parked owner without consuming a page claim. The check is
/// repeated just before begin_resume; the subsequent physical reacquire remains authoritative.
unsafe fn page_resume_admission(pending: &PendingComponentDispatch) -> PageResumeAdmission {
    use nt_user_callback::{SharedPageReacquireReadiness as Readiness, SharedPageLeaseIdentity};
    use PageResumeAdmission::{Busy, Ready, Refused};
    let (dispatch, client, snapshot) = match pending {
        PendingComponentDispatch::Provider(pending) =>
            (pending.dispatch, pending.client, pending.shared_resume),
        PendingComponentDispatch::Lpc(pending) =>
            (pending.dispatch, pending.client, pending.shared_resume),
        PendingComponentDispatch::ServiceWait(pending) => {
            if !matches!(pending.direct_page_restore, win32k_glue::DirectSourcePageRestore::None) {
                return if !crate::service_sec_image::direct_source_page::restored_page_is_current(*pending) {
                    Refused
                } else if win32k_glue::client_window_is_busy() {
                    Busy
                } else {
                    Ready
                };
            }
            (pending.snapshot.dispatch, pending.snapshot.client,
                Some(pending.snapshot.shared_resume))
        }
        _ => return Ready,
    };
    let identity = SharedPageLeaseIdentity {
        dispatch, client: win32k_glue::shared_page_client_identity(client),
    };
    // An older retained copy may predate a nested publication. It must still name the same
    // owner; the physical reacquire chooses the authority's latest full parked snapshot.
    if !snapshot.and_then(|page| page.lease_snapshot(client))
        .is_some_and(|page| page.matches(identity)) {
        return Refused;
    }
    match crate::win32k_shared_page_authority::reacquire_readiness(identity) {
        Ok(Readiness::Ready) if win32k_glue::client_window_is_busy() => Busy,
        Ok(Readiness::Ready) => Ready,
        Ok(Readiness::Busy(_)) => Busy,
        Err(_) => Refused,
    }
}

unsafe fn eligible(
    pm: &nt_process::ProcessManager,
    continuation: ComponentNativeContinuation,
) -> bool {
    match continuation {
        ComponentNativeContinuation::Hosted(hosted) => {
            if matches!(hosted.pending, PendingComponentDispatch::RootMaintenance(_)
                | PendingComponentDispatch::NestedRestore(_)
                | PendingComponentDispatch::GuiCopyout(_)) {
                return false;
            }
            let reply_ready = hosted.return_target.can_resume();
            let client_ready = win32k_glue::win32k_client_context_is_admitted(hosted.pending.client());
            if let HostedContinuationDestination::InitialThread(origin) = hosted.destination {
                let binding = origin.target();
                static INITIAL_RESUME_TRACE: AtomicU64 = AtomicU64::new(0);
                let count = INITIAL_RESUME_TRACE.fetch_add(1, Ordering::Relaxed);
                if count < 12 || count.is_power_of_two() {
                    print_str(b"[initial-provider-wait] stage=eligible pi/tid/reply/client=");
                    print_u64(binding.pi as u64);
                    print_str(b"/"); print_u64(binding.tid);
                    print_str(b"/"); print_u64(reply_ready as u64);
                    print_str(b"/"); print_u64(client_ready as u64);
                    print_str(b"\n");
                }
            }
            reply_ready && client_ready
                && page_resume_admission(&hosted.pending) != PageResumeAdmission::Busy
        }
        ComponentNativeContinuation::Kernel(capture) => {
            kernel_provider_activation::wait_resume_is_eligible(pm, capture)
        }
    }
}

unsafe fn candidate(resume: LaneResume<ComponentSuspensionCompletion>) -> Option<Candidate> {
    let frame = (&*core::ptr::addr_of!(COMPONENT_SUSPENSIONS))
        .frame(resume.lane, resume.suspension.key)
        .ok()??;
    Some(Candidate {
        owner: frame.owner,
        sequence: frame.admission_sequence,
        continuation: frame.continuation,
        resume,
    })
}

pub(super) unsafe fn next_ready(pm: &nt_process::ProcessManager) -> Option<Candidate> {
    let resume = (&*core::ptr::addr_of!(COMPONENT_SUSPENSIONS))
        .next_resumable_if(|frame| eligible(pm, frame.continuation))?;
    candidate(resume)
}

unsafe fn next_in_pass(pm: &nt_process::ProcessManager, pass: &mut ResumePass) -> Option<Candidate> {
    let resume = (&*core::ptr::addr_of!(COMPONENT_SUSPENSIONS))
        .next_resumable_in_pass(pass, |frame| {
            let accepted = eligible(pm, frame.continuation);
            if !accepted && resume_trace_sample(&RESUME_ELIGIBILITY_TRACES) {
                let lane = (&*core::ptr::addr_of!(COMPONENT_SUSPENSIONS)).frames()
                    .find_map(|(lane, current)| (current.key == frame.key
                        && current.owner == frame.owner).then_some(lane));
                if let Some(lane) = lane {
                    let detail = match frame.continuation {
                        ComponentNativeContinuation::Hosted(hosted) => {
                            u64::from(hosted.return_target.can_resume())
                                | (u64::from(win32k_glue::win32k_client_context_is_admitted(
                                    hosted.pending.client())) << 1)
                        }
                        _ => 0,
                    };
                    trace_resume_frame(b"ineligible", lane, frame.key, frame.owner, detail);
                }
            }
            accepted
        })?;
    let selected = candidate(resume)?;
    if resume_trace_sample(&RESUME_SELECTION_TRACES) {
        trace_resume_frame(b"selected", selected.resume.lane,
            selected.resume.suspension.key, selected.owner, selected.sequence);
    }
    Some(selected)
}

/// ACK plus a retained next Call transfers the external service token to its
/// waiting syscall continuation. Neither observation alone authorizes resume.
unsafe fn select_ready_service_wait(
    key: nt_component_suspension::SuspensionKey,
    owner: SuspensionOwner,
    yielded: win32k_glue::ServiceWaitYield,
) -> bool {
    let ready = crate::spawn_hosts::shared_ingress::owner::runtime::resume_service_component_wait(
        yielded.route, yielded.dispatch, yielded.reply, yielded.token, key, owner,
    );
    if matches!(ready, Ok(true)) {
        (&mut *core::ptr::addr_of_mut!(COMPONENT_SUSPENSIONS))
            .select(key, ComponentSuspensionCompletion::receive_ready())
            .expect("ACKed service wait retains its typed continuation");
        true
    } else {
        false
    }
}

/// Whether a parked request's service wait can be selected: its answer was taken and its
/// caller's next Call is held (#620).
unsafe fn service_wait_ready() -> bool {
    (&*core::ptr::addr_of!(COMPONENT_SUSPENSIONS)).frames().any(|(lane, frame)| {
        let ComponentNativeContinuation::Hosted(hosted) = frame.continuation else {
            return false;
        };
        let PendingComponentDispatch::ServiceWait(pending) = hosted.pending else { return false };
        let wait = pending.yielded;
        wait.route.identity().lane == lane && matches!(
            crate::spawn_hosts::shared_ingress::owner::runtime::service_wait_resume_ready_exact(
                wait.route, wait.dispatch, wait.reply, wait.token),
            Ok(true))
    })
}

/// Select all ordinary ready waits at a root boundary. A held Receive child instead drives
/// only its authenticated page holder through the exact-holder progress path.
unsafe fn select_ready_service_waits() {
    let waits: Vec<_> = (&*core::ptr::addr_of!(COMPONENT_SUSPENSIONS))
        .frames()
        .filter_map(|(lane, frame)| {
            let ComponentNativeContinuation::Hosted(hosted) = frame.continuation else {
                return None;
            };
            let PendingComponentDispatch::ServiceWait(pending) = hosted.pending else {
                return None;
            };
            (pending.yielded.route.identity().lane == lane)
                .then_some((frame.key, frame.owner, pending.yielded))
        })
        .collect();
    for (key, owner, yielded) in waits {
        let _ = select_ready_service_wait(key, owner, yielded);
    }
}

/// Finish currently selected hosted admissions before a caller reply, never fresh reparks.
/// Kernel continuations remain a barrier for the ordinary runtime/kernel owner.
pub(super) unsafe fn drain_hosted_ready(handler: *mut ExecNtHandler) -> u64 {
    if is_running()
        || crate::spawn_hosts::shared_ingress::owner::runtime::receive_child_pending()
    {
        trace_selected_resume_gate(b"hosted-drain-gated", 0);
        return 0;
    }
    let Some(ctx) = (*handler).loop_ctx else {
        return 0;
    };
    use crate::reply_tail_step_census::{begin, end, Step};
    let _message = crate::ipc_message::SavedMessageBuffer::capture();
    let _durable = allocator::enter_durable();
    let t = begin();
    select_ready_service_waits();
    end(Step::HostedReadySelect, t, ());
    let mut pass = (&*core::ptr::addr_of!(COMPONENT_SUSPENSIONS)).resume_pass();
    let mut drained = 0;
    loop {
        if crate::spawn_hosts::shared_ingress::owner::runtime::receive_child_pending() {
            break;
        }
        let t = begin();
        drained += end(Step::HostedReadyTerminals, t,
            component_terminal::drain(&mut *handler, &mut *ctx.procs));
        if crate::spawn_hosts::shared_ingress::owner::runtime::receive_child_pending() {
            break;
        }
        if let Some(ticket) = root_maintenance_owner::next_returned_ticket()
            .or_else(|| root_maintenance_owner::next_ready_ticket()) {
            let t = begin();
            let outcome = run_root_maintenance(handler, ticket);
            end(Step::HostedReadyMaintenance, t, ());
            match outcome {
                RootMaintenanceResumeOutcome::Parked | RootMaintenanceResumeOutcome::Terminal => {
                    continue;
                }
                RootMaintenanceResumeOutcome::DeferredRetry => continue,
                RootMaintenanceResumeOutcome::RetainedFailure => break,
            }
        }
        let t = begin();
        let candidate = next_in_pass(&(*handler).pm, &mut pass);
        end(Step::HostedReadySearch, t, candidate.is_some());
        let Some(candidate) = candidate else {
            trace_selected_resume_gate(b"hosted-no-candidate", 0);
            break;
        };
        if matches!(candidate.continuation, ComponentNativeContinuation::Kernel(_)) {
            break;
        }
        let t = begin();
        let ran = run_hosted(handler, candidate);
        end(Step::HostedReadyRun, t, ran.is_some());
        if ran.is_none() {
            break;
        }
    }
    if !crate::spawn_hosts::shared_ingress::owner::runtime::receive_child_pending()
        && (*handler).lpc_endpoint_progress
    {
        let _ = lpc_endpoint_redrive_all(&mut *handler);
    }
    drained
}

pub(crate) unsafe fn is_running() -> bool {
    (&*core::ptr::addr_of!(WAKE)).is_running()
}

fn runtime_ready(handler: *const ExecNtHandler) -> bool {
    SERVICE_DELAY_DRAIN_HANDLER.load(Ordering::Acquire) == handler as u64
        && DELAY_TIMER_HANDLER.load(Ordering::Relaxed) != 0
        && DELAY_TIMER_IRQ_STATE.load(Ordering::Acquire) == DELAY_TIMER_IRQ_ACTIVE
}

/// Timer callbacks only query this demand; they never claim or execute a selected continuation.
pub(crate) unsafe fn next_deadline(pm: &nt_process::ProcessManager) -> Option<u64> {
    let nested = nested_restore_owner::next_deadline();
    let gui = win32k_glue::ordinary_gui_copyout_owner::next_deadline();
    let root = root_maintenance_owner::next_deadline();
    let retained = match (nested, gui) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (Some(deadline), None) | (None, Some(deadline)) => Some(deadline),
        (None, None) => None,
    };
    let retained = match (retained, root) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (Some(deadline), None) | (None, Some(deadline)) => Some(deadline),
        (None, None) => None,
    };
    if component_execution_is_busy()
        && !kernel_provider_activation::has_stopped_wait_work(pm)
    {
        return retained;
    }
    match (retained, retained_deadline()) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (Some(deadline), None) | (None, Some(deadline)) => Some(deadline),
        (None, None) => None,
    }
}

/// Copy retained demand without runtime eligibility checks or claiming a continuation.
pub(crate) unsafe fn retained_deadline() -> Option<u64> {
    match ((&*core::ptr::addr_of!(WAKE)).next_deadline(),
        kernel_provider_activation::resumed_next_deadline()) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (Some(deadline), None) | (None, Some(deadline)) => Some(deadline),
        (None, None) => None,
    }
}

/// Count a scheduler wake as timer work without acknowledging demand or entering a provider.
pub(crate) unsafe fn wake_due(pm: &nt_process::ProcessManager, now: u64) -> u64 {
    u64::from(next_deadline(pm).is_some_and(|deadline| deadline <= now))
}

/// Memory-only observation. Do not run readiness validation while physical exclusion makes
/// its absence inconclusive; a stopped publication is distinct from an executing provider.
unsafe fn observe_demand(pm: &nt_process::ProcessManager) -> ResumeDemand {
    ResumeDemand::observe(
        component_execution_is_busy(),
        kernel_provider_activation::has_stopped_wait_work(pm),
        || {
            next_ready(pm).is_some()
                || service_wait_ready()
                || win32k_glue::ordinary_gui_copyout_owner::next_retry().is_some()
                || root_maintenance_owner::next_returned_ticket().is_some()
                || (&*core::ptr::addr_of!(COMPONENT_SUSPENSIONS)).frames().any(|(_, frame)| {
                    frame.key.kind == nt_component_suspension::SuspensionKind::RootMaintenance
                        && matches!(frame.phase,
                            nt_component_suspension::SuspensionPhase::MaintenanceReady { .. })
                        && frame.continuation.hosted().is_some_and(|hosted| {
                            hosted.return_target.can_resume()
                        })
                })
                || kernel_provider_activation::has_ready_completions()
                || (&*core::ptr::addr_of!(COMPONENT_SUSPENSIONS))
                    .next_terminal_if(|_, terminal| {
                        terminal.frame.continuation.hosted().is_some_and(|hosted| {
                            hosted.return_target.can_resume()
                        })
                    })
                    .is_some()
        },
    )
}

unsafe fn reconcile_demand(pm: &nt_process::ProcessManager, now: u64) {
    let demand = observe_demand(pm);
    (&mut *core::ptr::addr_of_mut!(WAKE)).reconcile_demand(demand, now);
}

/// Every finalization barrier rechecks work before receiving. Physical exclusion suppresses
/// programming, not retained demand. Timer programming failure cannot acknowledge that demand.
pub(super) unsafe fn reconcile(handler: &mut ExecNtHandler) {
    // Nested finalization may defer; the outer receive boundary checks the live owner again.
    let _ = reconcile_runtime(handler);
}

/// A failed source may not silently strand deadlines in a blocking receive. Do not initialize
/// or replace hardware here: the existing fault path owns disabling and retiring that source.
pub(super) unsafe fn prepare_receive(handler: &mut ExecNtHandler) -> ReceivePreparation {
    let state = nt_kernel_exec::TimerReceiveState {
        registered: SERVICE_DELAY_DRAIN_HANDLER.load(Ordering::Acquire)
            == core::ptr::from_ref(handler) as u64,
        active: DELAY_TIMER_HANDLER.load(Ordering::Relaxed) != 0
            && DELAY_TIMER_IRQ_STATE.load(Ordering::Acquire) == DELAY_TIMER_IRQ_ACTIVE,
        delivery_running: TIMER_DELIVERY_GATE.is_active(),
        continuation_running: is_running(),
        pending_delivery: DELAY_TIMER_TICKS_PENDING.load(Ordering::Acquire) != 0,
    };
    // Keep the callback result distinct from a callback that never ran.
    let mut preflight = None;
    match state.prepare(|| {
        let outcome = reconcile_runtime(handler);
        preflight = Some(outcome);
        outcome
    }) {
        Err(nt_kernel_exec::TimerReceiveError::PendingDelivery) =>
            return ReceivePreparation::PendingDelivery,
        other => other.expect("runtime timer ownership must permit blocking receive"),
    }
    crate::hot_service_latency_census::reconciled();
    let preflight_shot = (
        LAST_REARM_AUTHORITY.is_armed(),
        LAST_REARM_AUTHORITY.physical_wake_100ns(),
    );
    // Reconciliation can itself enter a nested pump that ACKs a one-shot. The
    // owner must drain its newly deferred tick before the blocking syscall.
    if DELAY_TIMER_TICKS_PENDING.load(Ordering::Acquire) != 0 {
        return ReceivePreparation::PendingDelivery;
    }
    trace_iocp_receive_deadline();
    trace_registry_reply_receive();
    super::mounted_create_owner_trace::receive_boundary_snapshot();
    super::mounted_read_owner_trace::receive_boundary_snapshot();
    trace_retained_receive_owners();
    driver_launch::trace_held_waits();
    trace_root_receive_idle_state(preflight, preflight_shot);
    ReceivePreparation::Ready
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum ReceivePreparation {
    Ready,
    PendingDelivery,
}

/// Sample the root receive decision for an acknowledged kept START successor.
pub(super) fn trace_kept_start_root_receive(blocks: bool, identity: Option<u64>) {
    let Some(identity) = identity else { return; };
    static SAMPLES: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
    let sample = SAMPLES.fetch_add(1, Ordering::Relaxed) + 1;
    if sample <= 8 || sample.is_power_of_two() {
        crate::serial_records::print_exact_line(format_args!(
            "[kept-receive-boundary] sample={} identity=0x{:x} blocks={}",
            sample, identity, u64::from(blocks)));
    }
}

/// #785: show the root's real blocking decision while a Hook File owner is held. This only
/// copies readiness identities; an ACK neither grants a poll nor completes the owner.
pub(super) fn trace_hook_root_receive(blocks: bool, ready: nt_driver_start::ReadyNow) {
    if !crate::driver_launch::hosted_hook_port_waiting() { return; }
    static HOOK_RECEIVES: core::sync::atomic::AtomicU64 =
        core::sync::atomic::AtomicU64::new(0);
    let n = HOOK_RECEIVES.fetch_add(1, Ordering::Relaxed) + 1;
    if n > 16 && !n.is_power_of_two() { return; }
    crate::driver_launch::trace_hook_file_root_receive();
    unsafe { crate::driver_launch::trace_hook_class_root_receive(); }
    print_str(b"[hook-root-receive] n/block/kept/nested/add/start/settlement=");
    for value in [n, u64::from(blocks), ready.kept_pumps.unwrap_or(0),
        ready.nested_runner.unwrap_or(0), ready.add_device_child.unwrap_or(0),
        ready.deferred_start.unwrap_or(0), ready.settlement_work.unwrap_or(0)] {
        print_str(b"/"); print_u64(value);
    }
    print_str(b"\n");
}

/// Copy a returned Receive's shape and timer counters while an ACKed Hook child
/// remains held. These samples cannot authorize a Reply or wake a child.
pub(crate) fn trace_hook_root_receive_outcome(outcome: &crate::executive_ingress::ReceiveOutcome) {
    if !crate::driver_launch::hosted_hook_port_waiting() { return; }
    static SAMPLES: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
    let sample = SAMPLES.fetch_add(1, Ordering::Relaxed) + 1;
    if sample > 16 && !sample.is_power_of_two() { return; }
    let (kind, badge, info) = match outcome {
        crate::executive_ingress::ReceiveOutcome::Message(message) =>
            (1, message.0, message.1),
        crate::executive_ingress::ReceiveOutcome::OuterBoundary(_) => (2, 0, 0),
        crate::executive_ingress::ReceiveOutcome::PageBusy(_) => (3, 0, 0),
        crate::executive_ingress::ReceiveOutcome::RetainedFailure(_) => (4, 0, 0),
        crate::executive_ingress::ReceiveOutcome::Empty => (5, 0, 0),
        crate::executive_ingress::ReceiveOutcome::AutonomousContained => (6, 0, 0),
        crate::executive_ingress::ReceiveOutcome::RetainedZwWaitReady(_) => (8, 0, 0),
        crate::executive_ingress::ReceiveOutcome::SelectionDue => (9, 0, 0),
    };
    print_str(b"[hook-root-return] sample/now/kind/badge/info/irq/pending/ticks/shot-armed/shot-wake/source=");
    for value in [sample, monotonic_time_100ns(), kind, badge, info,
        DELAY_TIMER_IRQ_STATE.load(Ordering::Acquire),
        DELAY_TIMER_TICKS_PENDING.load(Ordering::Acquire),
        TIMER_TICKS_SEEN.load(Ordering::Relaxed),
        u64::from(LAST_REARM_AUTHORITY.is_armed()),
        LAST_REARM_AUTHORITY.physical_wake_100ns(),
        LAST_REARM_SOURCE.load(Ordering::Relaxed)] {
        print_str(b"/"); print_u64(value);
    }
    print_str(b"\n");
}

/// Observe the last outer receive boundary before a guest can go all-HLT. A
/// periodic census cannot run after this receive blocks. Sampling changes no
/// timer, Reply, IRQ, or retained owner; transition and periodic print budgets
/// are independent of the older section/cleanup/lifecycle trace below.
fn trace_root_receive_idle_state(
    preflight: Option<Option<nt_kernel_exec::TimerRearmOutcome>>,
    preflight_shot: (bool, u64),
) {
    use core::fmt::Write;
    static PROBE: nt_hosted_runtime::RootReceiveIdleProbe =
        nt_hosted_runtime::RootReceiveIdleProbe::new(128, 360, 10 * 10_000_000);
    let now = monotonic_time_100ns();
    let armed = LAST_REARM_AUTHORITY.is_armed();
    let physical_wake = LAST_REARM_AUTHORITY.physical_wake_100ns();
    let (callback_depth, continuation_depth) = win32k_glue::user_callback_stack_depths();
    let state = nt_hosted_runtime::RootReceiveIdleObservation {
        physical_shot_armed: armed,
        physical_shot_due: armed && now >= physical_wake,
        callback_depth: callback_depth as u64,
        continuation_depth: continuation_depth as u64,
        dispatch_depth: spawn_hosts::dispatch_depth(),
        suspended_components: spawn_hosts::SUSPENDED_COMPONENT_OUTSTANDING.load(Ordering::Relaxed),
    };
    let ordinary_sample = PROBE.observe(state, now);
    let hook_sample = if crate::driver_launch::hosted_hook_port_waiting() {
        static HOOK_RECEIVES: core::sync::atomic::AtomicU64 =
            core::sync::atomic::AtomicU64::new(0);
        let n = HOOK_RECEIVES.fetch_add(1, Ordering::Relaxed) + 1;
        n <= 16 || n.is_power_of_two()
    } else {
        false
    };
    if !ordinary_sample && !hook_sample { return; }
    let hold = unsafe { spawn_hosts::shared_ingress::owner::runtime::hold_snapshot() };
    let gate = unsafe {
        spawn_hosts::shared_ingress::owner::runtime::delivery_gate_snapshot(0)
    };
    let mut record = nt_printf::record::RecordBuffer::<2048>::new();
    let _ = writeln!(record,
        "[root-receive-idle] now={} shot={}/{}/{} selected={}/{} irq={}/{} ticks={} callbacks={}/{} dispatch={} suspended={} ingress={:?} gate={:?}",
        now, u8::from(armed), physical_wake, u8::from(state.physical_shot_due),
        LAST_REARM_SOURCE.load(Ordering::Relaxed),
        LAST_REARM_DEADLINE.load(Ordering::Relaxed),
        DELAY_TIMER_IRQ_STATE.load(Ordering::Acquire),
        DELAY_TIMER_TICKS_PENDING.load(Ordering::Relaxed),
        TIMER_TICKS_SEEN.load(Ordering::Relaxed),
        callback_depth, continuation_depth, state.dispatch_depth,
        state.suspended_components, hold, gate);
    let _ = writeln!(record,
        "[root-receive-idle] deadlines registry={:?} section={:?} process-image={:?} section-pagein={:?} native-image-pagein={:?}",
        crate::registry_mutation_work::next_deadline(),
        crate::section_metadata_work::next_deadline(),
        crate::process_image_snapshot_work::next_deadline(),
        crate::section_pagein_work::next_deadline(),
        crate::native_image_pagein_work::next_deadline());
    if !armed {
        let wal_fold = crate::service_sec_image::system_wal_fold_observation();
        let _ = writeln!(record,
            "[root-receive-idle] preflight={:?} preflight-shot={}/{} final-shot={}/{} idle-disarms={} wal-fold=deadline:{:?}/due:{}/ready:{}/running:{}/retry:{}/first-dirty:{}",
            preflight, u8::from(preflight_shot.0), preflight_shot.1,
            u8::from(armed), physical_wake,
            TIMER_IDLE_DISARMS.load(Ordering::Relaxed), wal_fold.next_deadline,
            u8::from(wal_fold.due), u8::from(wal_fold.ready), u8::from(wal_fold.running),
            wal_fold.retry_100ns, wal_fold.first_dirty_100ns);
        let _ = writeln!(record,
            "[root-receive-idle] retries section-map={:?} vm-lock={:?} vm-copy={:?} directory-open={:?} target-open={:?} directory-effect={:?}",
            crate::provider_section_map_work::next_deadline(),
            crate::vm_lock_pagein_work::next_deadline(),
            crate::vm_copy_work::next_deadline(),
            crate::native_directory_open_work::next_deadline(),
            crate::native_file_target_open_work::next_deadline(),
            crate::native_directory_effect_work::next_deadline());
    }
    sel4_rt::print_record(if record.overflowed() {
        b"[root-receive-idle] record-truncated\n"
    } else {
        record.bytes()
    });
    if !armed {
        let mut calls = nt_printf::record::RecordBuffer::<4096>::new();
        let _ = writeln!(calls,
            "[root-no-shot-calls] start={} total={} overflow={}",
            gate.retained_start, gate.retained_total, gate.retained_overflow);
        for call in gate.retained.into_iter().flatten() {
            let (generation_kind, generation) = match call.binding.process.generation {
                nt_user_host::process_identity::ProcessGeneration::Hosted(value) =>
                    ("hosted", value),
                nt_user_host::process_identity::ProcessGeneration::Temporary(value) =>
                    ("temporary", value),
            };
            let _ = writeln!(calls,
                "[root-no-shot-call] pi/pid/pgen/tid/badge/tcb/seq/reply/label/ssn/delivered/settlement={}/{}/{}:{}/{}/{}/{}/{}/{}/{}/{}/{}/{}",
                call.binding.pi, call.binding.process.pid, generation_kind, generation,
                call.binding.tid, call.binding.badge, call.binding.tcb,
                call.admission_sequence, call.reply, call.label, call.ssn,
                u8::from(call.delivered), u8::from(call.settlement_prepared));
        }
        sel4_rt::print_record(if calls.overflowed() {
            b"[root-no-shot-calls] record-truncated\n"
        } else {
            calls.bytes()
        });
        crate::provider_section_map_work::print_no_shot_owner();
    }
    if callback_depth != 0 || continuation_depth != 0 {
        win32k_glue::print_callback_owner_census();
    }
}

/// A finite IOCP wait must retain a wake before the root blocks. Capture the
/// selected physical shot when that wait's exact deadline changes or after a
/// guest second of the same wait; the regular timer trace can expire early.
fn trace_iocp_receive_deadline() {
    static LAST_DEADLINE: AtomicU64 = AtomicU64::new(u64::MAX);
    static LAST_SAMPLE: AtomicU64 = AtomicU64::new(0);
    static PRINTS: AtomicU64 = AtomicU64::new(0);
    let now = crate::nt_time_snapshot();
    let waiters = unsafe { &*core::ptr::addr_of!(crate::IO_COMPLETION_WAITERS) };
    let deadline = waiters.next_deadline(now);
    let key = deadline.unwrap_or(u64::MAX);
    let changed = LAST_DEADLINE.swap(key, Ordering::Relaxed) != key;
    if deadline.is_none() { return; }
    let previous = LAST_SAMPLE.load(Ordering::Relaxed);
    if !changed && now.monotonic_100ns < previous.saturating_add(10_000_000) { return; }
    LAST_SAMPLE.store(now.monotonic_100ns, Ordering::Relaxed);
    let count = PRINTS.fetch_add(1, Ordering::Relaxed) + 1;
    if count > 128 { return; }
    print_str(b"[iocp-receive] n/now/deadline/waiters=");
    print_u64(count); print_str(b"/"); print_u64(now.monotonic_100ns);
    print_str(b"/"); print_u64(key);
    print_str(b"/"); print_u64(waiters.len() as u64);
    print_str(b" timer-source/deadline/physical-wake/armed/irq/ticks=");
    print_u64(LAST_REARM_SOURCE.load(Ordering::Relaxed)); print_str(b"/");
    print_u64(LAST_REARM_DEADLINE.load(Ordering::Relaxed)); print_str(b"/");
    print_u64(LAST_REARM_AUTHORITY.physical_wake_100ns()); print_str(b"/");
    print_u64(u64::from(LAST_REARM_AUTHORITY.is_armed())); print_str(b"/");
    print_u64(DELAY_TIMER_IRQ_STATE.load(Ordering::Acquire)); print_str(b"/");
    print_u64(DELAY_TIMER_TICKS_PENDING.load(Ordering::Relaxed));
    print_str(b" section/mounted-deadline=");
    match crate::section_metadata_work::next_deadline() {
        Some(deadline) => print_u64(deadline),
        None => print_str(b"-"),
    }
    print_str(b"/");
    match driver_launch::mounted_native_block_next_deadline(now.monotonic_100ns) {
        Some(deadline) => print_u64(deadline),
        None => print_str(b"-"),
    }
    print_str(b"\n");
}

/// Capture the first blocking receive after a hosted registry Reply transition.
fn trace_registry_reply_receive() {
    static PRINTS: AtomicU64 = AtomicU64::new(0);
    let work = crate::registry_mutation_work::take_hosted_reply_receive_work();
    if work == 0 { return; }
    let count = PRINTS.fetch_add(1, Ordering::Relaxed) + 1;
    if count > 1024 { return; }
    let now = monotonic_time_100ns();
    print_str(b"[registry-reply-receive] n/id/now-ms=");
    print_u64(count); print_str(b"/"); print_u64(work);
    print_str(b"/"); print_u64(now / 10_000);
    print_str(b" pending/next-ms=");
    print_u64(crate::registry_mutation_work::pending_count());
    print_str(b"/");
    match crate::registry_mutation_work::next_deadline() {
        Some(deadline) => print_u64(deadline / 10_000),
        None => print_str(b"-"),
    }
    print_str(b" timer-source/deadline-ms/rearm-ms/armed/irq/ticks=");
    print_u64(LAST_REARM_SOURCE.load(Ordering::Relaxed)); print_str(b"/");
    print_u64(LAST_REARM_DEADLINE.load(Ordering::Relaxed) / 10_000); print_str(b"/");
    print_u64(LAST_REARM_NOW.load(Ordering::Relaxed) / 10_000); print_str(b"/");
    print_u64(u64::from(LAST_REARM_AUTHORITY.is_armed())); print_str(b"/");
    print_u64(DELAY_TIMER_IRQ_STATE.load(Ordering::Acquire)); print_str(b"/");
    print_u64(DELAY_TIMER_TICKS_PENDING.load(Ordering::Relaxed));
    print_str(b"\n");
}

/// The final root receive boundary is the last point that can explain an all-HLT
/// guest. Keep separate budgets for changed and repeated states so early healthy
/// progress cannot consume every later sample. No Reply or timer owner changes.
fn trace_retained_receive_owners() {
    static LAST_KEY: AtomicU64 = AtomicU64::new(0);
    static REPEATS: AtomicU64 = AtomicU64::new(0);
    static CHANGES: AtomicU64 = AtomicU64::new(0);
    static CHANGE_PRINTS: AtomicU64 = AtomicU64::new(0);
    static REPEAT_PRINTS: AtomicU64 = AtomicU64::new(0);
    static URGENT_PRINTS: AtomicU64 = AtomicU64::new(0);
    static EMPTY_PRINTS: AtomicU64 = AtomicU64::new(0);
    static PRINTS: AtomicU64 = AtomicU64::new(0);
    let section = crate::section_metadata_work::receive_owner_snapshot();
    let cleanup = crate::service_sec_image::file_cleanup_receive_owner_snapshot();
    let lifecycle = driver_launch::hosted_file_lifecycle_receive_owner_snapshot();
    let empty = section.is_none() && cleanup.is_none() && lifecycle.is_none();
    let mut key = if empty { 0 } else { 0xcbf2_9ce4_8422_2325u64 };
    for value in section.into_iter().flatten()
        .chain(cleanup.into_iter().flatten())
        .chain(lifecycle.into_iter().flatten())
    {
        key = (key ^ value).wrapping_mul(0x100_0000_01b3);
    }
    let previous = LAST_KEY.swap(key, Ordering::Relaxed);
    // A transition to no retained owner is still evidence at the receive
    // boundary, but repeated empty receives need no serial output.
    if empty && previous == 0 {
        return;
    }
    let repeat = if previous == key {
        REPEATS.fetch_add(1, Ordering::Relaxed) + 1
    } else {
        REPEATS.store(0, Ordering::Relaxed);
        0
    };
    let now = monotonic_time_100ns();
    let armed = LAST_REARM_AUTHORITY.is_armed();
    let urgent = !armed || LAST_REARM_DEADLINE.load(Ordering::Relaxed) <= now;
    let urgent_selected = !empty && urgent && (repeat == 0 || repeat.is_power_of_two())
        && URGENT_PRINTS.fetch_add(1, Ordering::Relaxed) < 12;
    let selected = if empty {
        EMPTY_PRINTS.fetch_add(1, Ordering::Relaxed) < 16
    } else if urgent_selected {
        true
    } else if repeat == 0 {
        let change = CHANGES.fetch_add(1, Ordering::Relaxed) + 1;
        (change <= 8 || change.is_power_of_two() || change % 16 == 0)
            && CHANGE_PRINTS.fetch_add(1, Ordering::Relaxed) < 24
    } else {
        repeat.is_power_of_two() && REPEAT_PRINTS.fetch_add(1, Ordering::Relaxed) < 12
    };
    if !selected {
        return;
    }
    let sample = PRINTS.fetch_add(1, Ordering::Relaxed);
    if sample >= 64 {
        return;
    }
    print_str(b"[retained-receive] sample/repeat/now-ms=");
    print_u64(sample + 1);
    print_str(b"/"); print_u64(repeat);
    print_str(b"/"); print_u64(now / 10_000);
    print_str(b" section pi/tid/handle/file/phase/irp/reply/count=");
    print_receive_owner_fields(section);
    print_str(b" section-wake-ms=");
    match crate::section_metadata_work::next_deadline() {
        Some(deadline) => print_u64(deadline / 10_000),
        None => print_str(b"-"),
    }
    print_str(b" cleanup file/pi/tid/badge/reply/count=");
    print_receive_owner_fields(cleanup);
    print_str(b" lifecycle file/payload/blocked/retry-after/executing/count=");
    print_receive_owner_fields(lifecycle);
    print_str(b" timer source/deadline-ms/rearm-now-ms/armed/irq-state/tick-pending=");
    print_receive_owner_fields(Some([
        LAST_REARM_SOURCE.load(Ordering::Relaxed),
        LAST_REARM_DEADLINE.load(Ordering::Relaxed) / 10_000,
        LAST_REARM_NOW.load(Ordering::Relaxed) / 10_000,
        u64::from(LAST_REARM_AUTHORITY.is_armed()),
        DELAY_TIMER_IRQ_STATE.load(Ordering::Acquire),
        DELAY_TIMER_TICKS_PENDING.load(Ordering::Relaxed),
    ]));
    print_str(b"\n");
    if section.is_some_and(|owner| owner[7] > 1) {
        crate::section_metadata_work::trace_receive_owner_rows();
    }
    if cleanup.is_some_and(|owner| owner[5] > 1) {
        crate::service_sec_image::trace_file_cleanup_receive_owner_rows();
    }
    if lifecycle.is_some_and(|owner| owner[5] > 1) {
        driver_launch::trace_hosted_file_lifecycle_receive_owner_rows();
    }
}

fn print_receive_owner_fields<const N: usize>(fields: Option<[u64; N]>) {
    let Some(fields) = fields else {
        print_str(b"-");
        return;
    };
    for (index, value) in fields.into_iter().enumerate() {
        if index != 0 { print_str(b"/"); }
        print_u64(value);
    }
}

unsafe fn reconcile_runtime(handler: &mut ExecNtHandler) -> Option<nt_kernel_exec::TimerRearmOutcome> {
    if !runtime_ready(core::ptr::from_ref(handler)) || is_running() {
        return None;
    }
    let now = monotonic_time_100ns();
    reconcile_demand(&handler.pm, now);
    let _message = crate::ipc_message::SavedMessageBuffer::capture();
    Some(delay_timer_rearm_at(handler, nt_time_snapshot_at(now)))
}

unsafe fn drain_terminals(handler: *mut ExecNtHandler) -> bool {
    let ctx = (*handler).loop_ctx;
    let retired = if let Some(ctx) = ctx {
        component_terminal::drain(&mut *handler, &mut *ctx.procs)
    } else {
        0
    };
    let kernel_progress = kernel_provider_activation::redrive_ready_completions();
    retired != 0 || kernel_progress
}

fn report_retained(status: u32) {
    if FAILURES.fetch_add(1, Ordering::Relaxed) < 16 {
        print_str(b"[component-resume] retained status=0x");
        print_hex(status);
        print_str(b"\n");
    }
}

/// The idle-receive gate must give an exact retained maintenance receive its own
/// running lane even if its ordinary retry is deferred. The gate measures physical
/// progress; returning true here only means the selected owner was attempted.
pub(super) unsafe fn redrive_exact_running_root_maintenance(
    handler: *mut ExecNtHandler,
    running: &crate::spawn_hosts::shared_ingress::owner::runtime::RunningSnapshot,
) -> bool {
    if outer_entry_gated(handler) { return false; }
    let Some(ticket) = root_maintenance_owner::next_running_ticket(running) else {
        return false;
    };
    let _message = crate::ipc_message::SavedMessageBuffer::capture();
    let _durable = allocator::enter_durable();
    match run_root_maintenance(handler, ticket) {
        RootMaintenanceResumeOutcome::Terminal => { let _ = drain_terminals(handler); }
        RootMaintenanceResumeOutcome::Parked | RootMaintenanceResumeOutcome::DeferredRetry => {}
        RootMaintenanceResumeOutcome::RetainedFailure =>
            report_retained(nt_process::STATUS_UNSUCCESSFUL),
    }
    true
}

/// Another owner holds the root's next receive, so no retained continuation may run.
unsafe fn outer_entry_gated(handler: *mut ExecNtHandler) -> bool {
    !runtime_ready(handler)
        || is_running()
        || super::parked_turn_snapshot().add_device_exclusive
        || crate::spawn_hosts::shared_ingress::owner::runtime::receive_child_pending()
}

/// #732: a GUI copyout retained on pool Busy leaves its lane running, and only its row can
/// continue that lane. The idle-receive gate gives the exact row its turn; true only means it
/// was attempted, and the gate measures the progress.
pub(super) unsafe fn redrive_exact_running_gui_copyout(
    handler: *mut ExecNtHandler,
    running: &crate::spawn_hosts::shared_ingress::owner::runtime::RunningSnapshot,
) -> bool {
    if outer_entry_gated(handler) || running.quarantined != Some(false) { return false; }
    let Some(dispatch) = running.dispatch else { return false; };
    let Some(ticket) = win32k_glue::ordinary_gui_copyout_owner::next_running(dispatch) else {
        return false;
    };
    drive_gui_copyout(handler, ticket);
    true
}

/// One attempt at a retained nested parent, and the delivery of what its receive half produced.
#[inline(never)]
unsafe fn drive_nested_restore(
    handler: *mut ExecNtHandler,
    ticket: nested_restore_owner::NestedRestoreOwnerTicket,
) {
    let _message = crate::ipc_message::SavedMessageBuffer::capture();
    let _durable = allocator::enter_durable();
    if nested_restore_owner::run_one(ticket)
        == nested_restore_owner::NestedRestorePassOutcome::ResultRetained
    {
        // A resumed frame's row finishes that frame; an initial dispatch's row its root.
        if nested_restore_owner::resumed_origin(ticket).is_some() {
            let _ = execute::resume_nested_restore(handler, ticket);
        } else {
            let _ = nested_restore_owner::settle_result(ticket);
            if !nested_restore_owner::transfer_nested_repark(ticket)
                && !nested_restore_owner::transfer_genuine_wait(ticket, handler)
                && nested_restore_owner::transfer_callback_terminal(ticket).is_none()
            {
                let _ = nested_restore_owner::transfer_completed_terminal(ticket);
            }
        }
    }
    nested_restore_owner::defer_retry(ticket);
    let _ = drain_terminals(handler);
}

/// One attempt at a retained GUI copyout, and the delivery of what it produced.
#[inline(never)]
unsafe fn drive_gui_copyout(
    handler: *mut ExecNtHandler,
    ticket: win32k_glue::ordinary_gui_copyout_owner::Ticket,
) {
    let _message = crate::ipc_message::SavedMessageBuffer::capture();
    let _durable = allocator::enter_durable();
    win32k_glue::ordinary_gui_copyout_owner::defer_retry(ticket);
    // A resumed frame's row finishes that frame; an initial dispatch's row its root.
    let resumed = win32k_glue::ordinary_gui_copyout_owner::resumed_origin(ticket).is_some();
    // Read before the run: a settled row no longer names its destination.
    let origin: &'static [u8] = match win32k_glue::ordinary_gui_copyout_owner::return_target(ticket) {
        _ if resumed => b"resumed",
        Some((_, crate::service_sec_image::HostedContinuationDestination::InitialThread(_))) =>
            b"root-initial",
        _ => b"root-win32k",
    };
    let progressed = if resumed {
        execute::resume_gui_copyout(handler, ticket).is_some()
    } else {
        super::run_ordinary_gui_copyout(ticket, handler)
    };
    trace_gui_copyout_retry(origin, ticket.generation(), progressed);
    if progressed {
        let _ = drain_terminals(handler);
    }
}

/// Whether a resume pass can begin now. Its deadline has passed, so a timer shot would only
/// add the hardware's shortest wait (#1091).
pub(super) unsafe fn pass_due_now(handler: *mut ExecNtHandler) -> bool {
    (&*core::ptr::addr_of!(WAKE)).is_due(monotonic_time_100ns())
        && !outer_entry_gated(handler)
        && (!component_execution_is_busy()
            || kernel_provider_activation::has_stopped_wait_work(&(*handler).pm))
}

/// Run the pass that made the root's receive poll, in the no-message turn after it. True when
/// one was offered. A pass that nothing claims backs off, so the next receive may block.
pub(super) unsafe fn run_due_pass(handler: *mut ExecNtHandler) -> bool {
    if !pass_due_now(handler) { return false; }
    let before = (&*core::ptr::addr_of!(WAKE)).passes();
    run_outer(handler);
    let wake = &mut *core::ptr::addr_of_mut!(WAKE);
    if wake.passes() == before {
        wake.back_off_unclaimed(monotonic_time_100ns());
    }
    true
}

/// The service-loop owner passes an address, never a borrowed helper parameter. All handler,
/// process, lane and activation borrows below are local to memory operations or terminal delivery;
/// none survives the selected driver pump. Received message registers survive the entire pass.
pub(super) unsafe fn run_outer(handler: *mut ExecNtHandler) {
    if outer_entry_gated(handler) {
        trace_selected_resume_gate(b"outer-entry-gated",
            u64::from(!runtime_ready(handler))
                | (u64::from(is_running()) << 1)
                | (u64::from(super::parked_turn_snapshot().add_device_exclusive) << 2)
                | (u64::from(crate::spawn_hosts::shared_ingress::owner::runtime::receive_child_pending()) << 3));
        return;
    }
    // A hosted terminal may own the shared execution fence while awaiting the separately
    // retained final Call. Settle that exact return before the ordinary busy-lane gate.
    let _ = component_terminal::drain_shared_returns();
    // A selected wait whose scheduler service kept the lane held continues its receive (#333).
    if kernel_provider_activation::yield_retry::redrive_waits() {
        kernel_provider_activation::publish_runtime_waits(&mut *handler);
    }
    if kernel_provider_activation::redrive_resumed_waits() {
        kernel_provider_activation::publish_runtime_waits(&mut *handler);
    }
    if let Some(ticket) = nested_restore_owner::next_retry() {
        drive_nested_restore(handler, ticket);
    }
    if let Some(ticket) = win32k_glue::ordinary_gui_copyout_owner::next_retry() {
        drive_gui_copyout(handler, ticket);
    }
    if let Some(ticket) = root_maintenance_owner::next_returned_ticket() {
        let _message = crate::ipc_message::SavedMessageBuffer::capture();
        let _durable = allocator::enter_durable();
        match run_root_maintenance(handler, ticket) {
            RootMaintenanceResumeOutcome::Terminal => { let _ = drain_terminals(handler); }
            RootMaintenanceResumeOutcome::Parked => {}
            RootMaintenanceResumeOutcome::DeferredRetry => {}
            RootMaintenanceResumeOutcome::RetainedFailure =>
                report_retained(nt_process::STATUS_UNSUCCESSFUL),
        }
    }
    if component_execution_is_busy()
        && !kernel_provider_activation::has_stopped_wait_work(&(*handler).pm)
    {
        trace_selected_resume_gate(b"physical-execution-busy", 0);
        return;
    }
    let _message = crate::ipc_message::SavedMessageBuffer::capture();
    let _durable = allocator::enter_durable();
    select_ready_service_waits();
    reconcile(&mut *handler);
    let mut ticket = match (&mut *core::ptr::addr_of_mut!(WAKE)).begin_pass(monotonic_time_100ns())
    {
        Ok(Some(ticket)) => ticket,
        Ok(None) => {
            trace_selected_resume_gate(b"wake-not-due", 0);
            return;
        }
        Err(_) => {
            report_retained(nt_process::STATUS_INSUFFICIENT_RESOURCES);
            return;
        }
    };
    kernel_provider_activation::publish_runtime_waits(&mut *handler);
    let mut pass = (&*core::ptr::addr_of!(COMPONENT_SUSPENSIONS)).resume_pass();
    let mut progressed = drain_terminals(handler);
    loop {
        if crate::spawn_hosts::shared_ingress::owner::runtime::receive_child_pending() {
            break;
        }
        if let Some(ticket) = root_maintenance_owner::next_ready_ticket() {
            match run_root_maintenance(handler, ticket) {
                RootMaintenanceResumeOutcome::Parked | RootMaintenanceResumeOutcome::Terminal => {
                    progressed = true;
                    progressed |= drain_terminals(handler);
                    continue;
                }
                RootMaintenanceResumeOutcome::DeferredRetry => continue,
                RootMaintenanceResumeOutcome::RetainedFailure => {
                    report_retained(nt_process::STATUS_UNSUCCESSFUL);
                    break;
                }
            }
        }
        let Some(candidate) = next_in_pass(&(*handler).pm, &mut pass) else {
            trace_selected_resume_gate(b"outer-no-candidate", 0);
            break;
        };
        match candidate.continuation {
            ComponentNativeContinuation::Hosted(_) => {
                progressed |= run_hosted(handler, candidate).is_some();
            }
            ComponentNativeContinuation::Kernel(capture) => {
                use kernel_provider_activation::resume::DriverEntryWaitOutcome;
                match kernel_provider_activation::resume::run_driver_entry_wait_resume(
                    capture.caller(),
                    capture,
                ) {
                    Ok(DriverEntryWaitOutcome::WaitCaptured(next)) => {
                        debug_assert_eq!(next.caller(), capture.caller());
                        progressed = true;
                    }
                    Ok(DriverEntryWaitOutcome::Returned(_terminal)) => progressed = true,
                    Ok(DriverEntryWaitOutcome::SourceWorkYielded(previous, result)) => {
                        match kernel_provider_activation::park_resumed(
                            capture.caller(), previous, result,
                        ) {
                            Ok(()) => progressed = true,
                            Err(status) => report_retained(status),
                        }
                    }
                    Ok(DriverEntryWaitOutcome::Stopped(_)
                        | DriverEntryWaitOutcome::YieldRetained) => {}
                    Err(status) => report_retained(status),
                }
                // A fresh wait owns its observed timeout origin and replaces the old frame
                // only after real lease acquisition. Refusal retains both original captures.
                kernel_provider_activation::publish_runtime_waits(&mut *handler);
            }
        }
        if crate::spawn_hosts::shared_ingress::owner::runtime::receive_child_pending() {
            break;
        }
        progressed |= drain_terminals(handler);
    }
    if !crate::spawn_hosts::shared_ingress::owner::runtime::receive_child_pending()
        && (*handler).lpc_endpoint_progress
    {
        // Component-originated LPC work bypasses the ordinary syscall post-action.
        let _ = lpc_endpoint_redrive_all(&mut *handler);
    }
    // A still-running physical owner is not evidence that its retained work disappeared.
    let has_work = component_execution_is_busy() || observe_demand(&(*handler).pm).retains_work();
    (&mut *core::ptr::addr_of_mut!(WAKE))
        .finish_pass(&mut ticket, monotonic_time_100ns(), has_work, progressed)
        .expect("runtime continuation pass must finish with its owned wake ticket");
    reconcile(&mut *handler);
}
