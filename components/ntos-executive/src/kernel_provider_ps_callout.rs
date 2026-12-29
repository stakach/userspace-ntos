//! Ps exit callouts parked in a provider wait, retained for the retirement that issued them.
//!
//! A hosted syscall that blocks in a provider wait leaves root: its Reply owner is resumed
//! when the wait is granted. A Ps exit callout has no hosted Reply, so its runner used to stay
//! on root's stack until the callout returned, and the wait's owner could never run. The
//! callout now leaves root the same way. Runtime readiness resumes its captured wait from the
//! service loop, and the retirement that issued it comes back here for the real return.

use super::*;
use nt_user_host::provider_kernel_wait::KernelProviderStoppedOutcome as Stop;
use nt_user_host::provider_logical_caller::ProviderLogicalCaller;
use nt_user_host::provider_ps_callout::{KernelJobWaitHeartbeat, PendingPsCallouts};
use nt_user_host::provider_ps_exit_retry::{
    PsExitError, PsExitPhase, PsExitRetries, PsThreadExitOutcome,
};
pub(crate) use nt_user_host::provider_ps_callout::PsCalloutState;
use spawn_hosts::shared_ingress::owner::runtime as ingress;

/// One retirement's callout: the provider command and the exact exiting thread it is for.
#[derive(Clone, Copy)]
struct PsCalloutKey {
    command: u64,
    logical: ProviderLogicalCaller,
}

impl PartialEq for PsCalloutKey {
    fn eq(&self, other: &Self) -> bool {
        self.command == other.command && self.logical == other.logical
    }
}

struct ParkedPsCallout {
    caller: KernelProviderCaller,
    result: KernelJobResult,
}

fn returned(job: &ParkedPsCallout) -> Option<u32> {
    job.result.returned()
}

static mut PENDING: PendingPsCallouts<PsCalloutKey, ParkedPsCallout> = PendingPsCallouts::new();
static mut PRE_ENTRY_EXITS: PsExitRetries = PsExitRetries::new();
static REDRIVE_ACTIVE: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
static TRACES: AtomicU64 = AtomicU64::new(0);
static HEARTBEATS: AtomicU64 = AtomicU64::new(0);

/// Reserve a durable phase before the Win32 job removal or PROCESS_EXIT dispatch.
pub(crate) unsafe fn prepare_process_exit(
    caller: ProviderLogicalCaller, expected: u64,
) -> Result<PsExitPhase, PsExitError> {
    let _durable = allocator::enter_durable();
    (&mut *core::ptr::addr_of_mut!(PRE_ENTRY_EXITS)).prepare(caller, expected)
}

pub(crate) unsafe fn process_exit_membership_result(
    caller: ProviderLogicalCaller, expected: u64, completed: bool,
) -> Result<(), PsExitError> {
    (&mut *core::ptr::addr_of_mut!(PRE_ENTRY_EXITS))
        .membership_result(caller, expected, completed)
}

pub(crate) unsafe fn observe_process_exit_membership(
    caller: ProviderLogicalCaller, expected: u64, dispatch: crate::win32k_glue::Win32kDispatchEvidence,
) -> Result<PsExitPhase, PsExitError> {
    (&mut *core::ptr::addr_of_mut!(PRE_ENTRY_EXITS)).observe_membership_dispatch(
        caller, expected, dispatch.provisional, dispatch.observed,
        dispatch.provider_entered, dispatch.dispatch_context_present,
    )
}

pub(crate) unsafe fn observe_process_exit_dispatch(
    caller: ProviderLogicalCaller, expected: u64, dispatch: crate::win32k_glue::Win32kDispatchEvidence,
) -> Result<PsExitPhase, PsExitError> {
    (&mut *core::ptr::addr_of_mut!(PRE_ENTRY_EXITS)).observe_dispatch(
        caller, expected, dispatch.provisional, dispatch.observed,
        dispatch.provider_entered, dispatch.dispatch_context_present,
    )
}

pub(crate) unsafe fn process_exit_returned(
    caller: ProviderLogicalCaller, expected: u64, status: u32,
) -> Result<PsExitPhase, PsExitError> {
    (&mut *core::ptr::addr_of_mut!(PRE_ENTRY_EXITS))
        .returned_from_entered(caller, expected, status)
}

pub(crate) unsafe fn retire_process_exit(caller: ProviderLogicalCaller, expected: u64) -> bool {
    (&mut *core::ptr::addr_of_mut!(PRE_ENTRY_EXITS))
        .retire(caller, expected).is_ok()
}

/// Send one THREAD_EXIT. A refusal that never entered win32k stays here for `redrive`.
pub(crate) unsafe fn exit_win32_thread(
    client: crate::win32k_glue::Win32kClientContext, expected: u64, flags: u64,
) -> Result<PsThreadExitOutcome, PsExitError> {
    let caller = client.logical_caller.ok_or(PsExitError::ForeignCaller)?;
    {
        let _durable = allocator::enter_durable();
        (&mut *core::ptr::addr_of_mut!(PRE_ENTRY_EXITS)).prepare_thread(caller, expected)?;
    }
    let dispatch = crate::win32k_glue::win32k_dispatch_ps_provider_command_observed(
        crate::win32k_subsystem::PS_WIN32_PROVIDER_THREAD_EXIT, expected, flags, client,
    );
    (&mut *core::ptr::addr_of_mut!(PRE_ENTRY_EXITS)).observe_thread_dispatch(
        caller, expected, dispatch.provisional, dispatch.observed,
        dispatch.provider_entered, dispatch.dispatch_context_present,
    )
}

/// A stable identity for one typed no-effect retry whose physical shared page is free.
pub(crate) unsafe fn process_exit_retry_ready_identity() -> Option<u64> {
    (&*core::ptr::addr_of!(PRE_ENTRY_EXITS)).ready_identity(
        !crate::service_sec_image::component_shared_publication_is_busy(),
    )
}

unsafe fn exact_caller_live(handler: &ExecNtHandler, caller: ProviderLogicalCaller) -> bool {
    handler.capture_process_identity(caller.pi()) == Some(caller.process())
        && caller.validate(
            handler.thread_runtime.get_by_tid(u64::from(caller.thread().thread_id()))
                .map(|runtime| runtime.binding()),
            handler.pm.thread_lifetime(caller.thread().thread_id()),
        ).is_ok()
}

unsafe fn exact_process_exit_caller(
    handler: &ExecNtHandler, caller: ProviderLogicalCaller, expected: u64,
) -> bool {
    handler.pm.process_win32(caller.process().pid) == Some(expected)
        && exact_caller_live(handler, caller)
}

unsafe fn exact_thread_exit_caller(
    handler: &ExecNtHandler, caller: ProviderLogicalCaller, expected: u64,
) -> bool {
    handler.pm.thread_win32(caller.thread().thread_id()) == Some(expected)
        && exact_caller_live(handler, caller)
}

unsafe fn reconcile_ps_exit_retirement(
    handler: &mut ExecNtHandler, caller: ProviderLogicalCaller,
) -> bool {
    let retired = crate::hosted_termination::reconcile(handler, caller);
    if retired {
        // The initiating syscall has already left without a Reply; finish the process
        // tail it would have run once its last mechanism was reclaimed.
        let _ = handler.try_delete_hosted_process_object(caller.process().pid);
        handler.refresh_process_manager_gates();
    }
    retired
}

unsafe fn redrive_pre_entry_process_exit(handler: &mut ExecNtHandler) {
    // Copy the selected identity before entering termination: that path may mutate this table.
    let count = (&*core::ptr::addr_of!(PRE_ENTRY_EXITS)).len();
    for index in (0..count).rev() {
        let Some(row) = (&*core::ptr::addr_of!(PRE_ENTRY_EXITS)).nth(index) else { continue };
        if !exact_process_exit_caller(handler, row.caller, row.expected_w32process) {
            // The exact mechanism or W32PROCESS is gone. Never transfer its old retry to
            // a replacement thread or process generation.
            let _ = retire_process_exit(row.caller, row.expected_w32process);
            continue;
        }
        if matches!(row.phase,
            PsExitPhase::MembershipNoEffectBusy | PsExitPhase::ProviderNoEffectBusy)
            && !crate::service_sec_image::component_shared_publication_is_busy()
        {
            let _ = reconcile_ps_exit_retirement(handler, row.caller);
            break; // One fresh provider attempt per flat maintenance pass.
        }
    }
}

unsafe fn redrive_refused_thread_exit(handler: &mut ExecNtHandler) {
    let mut index = 0;
    while let Some((caller, expected)) =
        (&*core::ptr::addr_of!(PRE_ENTRY_EXITS)).nth_refused_thread(index)
    {
        if !exact_thread_exit_caller(handler, caller, expected) {
            // The exact thread or its W32THREAD is gone; a replacement never inherits the row.
            (&mut *core::ptr::addr_of_mut!(PRE_ENTRY_EXITS)).retire_thread(caller, expected);
            continue;
        }
        if crate::service_sec_image::component_shared_publication_is_busy() { return; }
        let _ = reconcile_ps_exit_retirement(handler, caller);
        // A retirement still held by another owner keeps its row; let the next thread try.
        index += 1;
    }
}

/// Lifecycle lines are capped. Heartbeats have their own budget: the first eight, then
/// power-of-two samples, so one stuck job cannot hide a later callout's lifecycle.
pub(super) fn trace_admitted(heartbeat: bool) -> bool {
    if heartbeat {
        let sample = HEARTBEATS.fetch_add(1, Ordering::Relaxed) + 1;
        sample <= 8 || sample.is_power_of_two()
    } else {
        TRACES.fetch_add(1, Ordering::Relaxed) < 256
    }
}

fn stop_name(stop: Result<Stop, u32>) -> &'static [u8] {
    match stop {
        Ok(Stop::Returned(_)) => b"returned",
        Ok(Stop::WaitCaptured(_)) => b"wait-captured",
        Ok(Stop::Walled) => b"walled",
        Ok(Stop::CallbackSuspended) => b"callback-suspended",
        Ok(Stop::LpcWaitSuspended) => b"lpc-wait-suspended",
        Ok(Stop::SourceWorkYielded) => b"source-work-yielded",
        Err(_) => b"executing-or-unobserved",
    }
}

pub(super) unsafe fn lane_phase(caller: KernelProviderCaller) -> u64 {
    match (&*core::ptr::addr_of!(COMPONENT_SUSPENSIONS)).phase(caller.dispatch().lane()) {
        Ok(nt_component_suspension::LanePhase::Running) => 1,
        Ok(nt_component_suspension::LanePhase::Suspended) => 2,
        Ok(nt_component_suspension::LanePhase::NestedExecution(_)) => 3,
        Ok(nt_component_suspension::LanePhase::Idle) => 4,
        Ok(_) => 5,
        Err(_) => 0,
    }
}

/// The provider-wait key the job is parked in, when it has one.
unsafe fn wait_id(caller: KernelProviderCaller) -> u64 {
    (&*core::ptr::addr_of!(ACTIVATIONS))
        .recipient(caller)
        .ok()
        .and_then(|recipient| match recipient.stopped_outcome() {
            Ok(Stop::WaitCaptured(capture)) => Some(capture.key().id),
            _ => None,
        })
        .unwrap_or(0)
}

/// Bounded lifecycle evidence for one parked callout. Read-only.
unsafe fn trace(stage: &[u8], key: PsCalloutKey, caller: KernelProviderCaller, detail: u64) {
    if !trace_admitted(stage == b"waiting") {
        return;
    }
    let stop = (&*core::ptr::addr_of!(ACTIVATIONS))
        .recipient(caller)
        .and_then(KernelJobRecipient::stopped_outcome);
    print_str(b"[kernel-job-wait] stage=");
    print_str(stage);
    print_str(b" stop=");
    print_str(stop_name(stop));
    print_str(b" command/dispatch/lane/lane-phase/wait-id/ps-pi/ps-tid/detail=");
    for value in [
        key.command, caller.owner().dispatch_id, u64::from(caller.dispatch().lane().index),
        lane_phase(caller), wait_id(caller), key.logical.pi() as u64,
        u64::from(key.logical.thread().thread_id()), detail,
    ] {
        print_str(b"/");
        print_hex_u64(value);
    }
    print_str(b"\n");
}

/// Keep a parked callout for the retirement that issued it. A refusal leaves the job retained
/// by its activation and reported; that retirement must not issue the callout again.
pub(crate) unsafe fn retain(
    caller: KernelProviderCaller,
    command: u64,
    logical: ProviderLogicalCaller,
    result: KernelJobResult,
) -> bool {
    let _durable = allocator::enter_durable();
    let key = PsCalloutKey { command, logical };
    let retained = (&mut *core::ptr::addr_of_mut!(PENDING))
        .retain(key, ParkedPsCallout { caller, result }, monotonic_time_100ns())
        .is_ok();
    trace(if retained { b"parked" } else { b"retain-refused" }, key, caller, 0);
    retained
}

/// The retirement asks for the callout it issued. A real return is handed over exactly once.
pub(crate) unsafe fn settle(command: u64, logical: ProviderLogicalCaller) -> PsCalloutState {
    let key = PsCalloutKey { command, logical };
    let pending = &mut *core::ptr::addr_of_mut!(PENDING);
    let caller = pending.job(&key).map(|job| job.caller);
    let state = pending.settle(&key, returned);
    if let (PsCalloutState::Returned(status), Some(caller)) = (state, caller) {
        trace(b"returned", key, caller, u64::from(status));
    }
    state
}

/// Service-loop pass. Bring each returned callout back to its retirement, which takes the
/// result through `settle`, and report callouts that are still waiting.
pub(crate) unsafe fn redrive(handler: &mut ExecNtHandler) {
    if ((&*core::ptr::addr_of!(PENDING)).is_empty()
        && (&*core::ptr::addr_of!(PRE_ENTRY_EXITS)).is_empty())
        || REDRIVE_ACTIVE.swap(true, Ordering::AcqRel)
    {
        return;
    }
    struct Active;
    impl Drop for Active {
        fn drop(&mut self) {
            REDRIVE_ACTIVE.store(false, Ordering::Release);
        }
    }
    let _active = Active;
    // One retirement attempt per returned callout per pass. A retirement still blocked by
    // another dependency leaves its result retained here for the next pass.
    let mut attempted = 0;
    while attempted < (&*core::ptr::addr_of!(PENDING)).len() {
        let Some(key) = (&*core::ptr::addr_of!(PENDING))
            .nth_returned(attempted, returned)
            .copied()
        else {
            break;
        };
        let before = (&*core::ptr::addr_of!(PENDING)).len();
        let retired = reconcile_ps_exit_retirement(handler, key.logical);
        if (&*core::ptr::addr_of!(PENDING)).len() != before {
            continue;
        }
        if retired {
            // The retirement completed, or its thread is gone, without asking again. The
            // provider's return has no remaining consumer; release only this result slot.
            let caller = (&*core::ptr::addr_of!(PENDING)).job(&key).map(|job| job.caller);
            let _ = (&mut *core::ptr::addr_of_mut!(PENDING)).settle(&key, returned);
            if let Some(caller) = caller {
                trace(b"unclaimed", key, caller, 0);
            }
        } else {
            attempted += 1;
        }
    }
    let now = monotonic_time_100ns();
    loop {
        let pending = &mut *core::ptr::addr_of_mut!(PENDING);
        let Some((key, age)) = pending.next_heartbeat(now, returned).map(|(key, age)| (*key, age))
        else {
            break;
        };
        let Some(caller) = pending.job(&key).map(|job| job.caller) else { break };
        trace(b"waiting", key, caller, age / 10_000);
    }
    redrive_pre_entry_process_exit(handler);
    redrive_refused_thread_exit(handler);
}

/// Root is receiving again on a job whose provider keeps yielding the processor without
/// sending anything. The lane still holds the running token, so root cannot leave it; this
/// names the job, how long it has been silent, where its lane last blocked and where it is
/// executing. Read-only.
pub(super) unsafe fn trace_silent_yields(
    caller: KernelProviderCaller,
    resumed: Option<nt_user_host::provider_kernel_activation::KernelProviderWaitCapture>,
    report: nt_user_host::provider_kernel_yield::SilentYieldReport,
) {
    // Its own budget, so neither this line nor a parked callout's heartbeat can hide the other.
    static SAMPLES: AtomicU64 = AtomicU64::new(0);
    let sample = SAMPLES.fetch_add(1, Ordering::Relaxed) + 1;
    if sample > 8 && !sample.is_power_of_two() {
        return;
    }
    let recipient = (&*core::ptr::addr_of!(ACTIVATIONS)).recipient(caller).ok();
    let target = recipient.and_then(KernelJobRecipient::ps_retirement);
    let purpose: &[u8] = if target.is_some() {
        b"ps-retirement"
    } else if recipient.is_some_and(KernelJobRecipient::is_driver_entry) {
        b"driver-entry"
    } else {
        b"executive"
    };
    let lane = caller.dispatch().lane();
    // Only an exact bound executor is sampled; an unbound lane reports no evidence.
    let evidence = match (&*core::ptr::addr_of!(COMPONENT_SUSPENSIONS)).binding(lane) {
        Ok(binding) if binding.executor_id != 0 => {
            crate::ingress_observation::lane_execution_evidence(lane, binding.executor_id)
        }
        _ => crate::ingress_observation::LaneExecutionEvidence {
            stamp: nt_provider_wait::ProviderLaneStamp::EMPTY,
            regs_valid: false,
            rip: 0,
            rsp: 0,
        },
    };
    print_str(b"[kernel-job-wait] stage=yield-runner purpose=");
    print_str(purpose);
    print_str(if resumed.is_some() { b" entry=wait-resume" } else { b" entry=initial" });
    print_str(b" last-wait=");
    print_str(evidence.stamp.phase_name().as_bytes());
    print_str(b" primitive=");
    print_str(evidence.stamp.primitive_name().as_bytes());
    print_str(b" dispatch/lane/lane-phase/resumed-wait-id/yields/silent-yields/silent-ms/ps-pi/ps-tid/last-wait-id/stamp-sequence/regs-valid/lane-rip/lane-rsp=");
    for value in [
        caller.owner().dispatch_id, u64::from(lane.index), lane_phase(caller),
        resumed.map_or(0, |capture| capture.key().id), report.yields, report.silent_yields,
        report.silent_100ns / 10_000,
        target.map_or(0, |(pi, _)| u64::from(pi)),
        target.map_or(0, |(_, target)| u64::from(target.thread().thread_id())),
        evidence.stamp.wait_id, evidence.stamp.sequence,
        u64::from(evidence.regs_valid), evidence.rip, evidence.rsp,
    ] {
        print_str(b"/");
        print_hex_u64(value);
    }
    print_str(b"\n");
}

/// Heartbeat of the runner's remaining nested wait loop: what stopped the job, which arrivals
/// the loop has seen and whether timer delivery is still alive.
pub(super) struct RunnerHeartbeat {
    pacing: KernelJobWaitHeartbeat,
    notifications: u64,
    calls: u64,
    hosted: u64,
}

impl RunnerHeartbeat {
    pub(super) fn new() -> Self {
        Self {
            pacing: KernelJobWaitHeartbeat::new(monotonic_time_100ns()),
            notifications: 0,
            calls: 0,
            hosted: 0,
        }
    }

    pub(super) fn arrived(&mut self, arrival: &ingress::Arrival) {
        match arrival {
            ingress::Arrival::Notification(_) => self.notifications += 1,
            ingress::Arrival::Call { .. } => self.calls += 1,
            ingress::Arrival::Hosted => self.hosted += 1,
        }
    }

    pub(super) unsafe fn report(&mut self, caller: KernelProviderCaller, stop: Stop) {
        let Some(age) = self.pacing.due(monotonic_time_100ns()) else { return };
        if !trace_admitted(true) {
            return;
        }
        print_str(b"[kernel-job-wait] stage=runner stop=");
        print_str(stop_name(Ok(stop)));
        print_str(b" dispatch/lane/lane-phase/wait-id/age-ms/notifications/calls/hosted/ticks-pending/timer-work=");
        for value in [
            caller.owner().dispatch_id, u64::from(caller.dispatch().lane().index),
            lane_phase(caller), wait_id(caller), age / 10_000,
            self.notifications, self.calls, self.hosted,
            DELAY_TIMER_TICKS_PENDING.load(Ordering::Acquire),
            u64::from(crate::dispatcher_bootstrap::timer_work_pending()),
        ] {
            print_str(b"/");
            print_hex_u64(value);
        }
        print_str(b"\n");
    }
}
