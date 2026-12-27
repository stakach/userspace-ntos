//! Canonical caller references for kernel-originated physical provider jobs.

use super::*;
use nt_component_suspension::{LaneBinding, LaneHandle};
use nt_user_host::provider_kernel_activation::{
    KernelProviderActivations, KernelProviderCaller, KernelProviderCompletionReceipt,
};
use nt_user_host::provider_kernel_pump::{KernelProviderPumpAttempt, KernelProviderPumpFacts};

#[path = "kernel_bootstrap.rs"]
mod bootstrap;
#[path = "kernel_provider_event.rs"]
mod event;
#[path = "kernel_provider_resume.rs"]
pub(super) mod resume;
#[path = "kernel_provider_ps_callout.rs"]
mod ps_callout;
pub(crate) use ps_callout::{redrive as redrive_ps_callouts, retain as retain_ps_callout,
    settle as settle_ps_callout, PsCalloutState};
pub(crate) use ps_callout::{prepare_process_exit, process_exit_membership_result,
    observe_process_exit_membership, observe_process_exit_dispatch,
    process_exit_returned, retire_process_exit, exit_win32_thread,
    process_exit_retry_ready_identity};
#[path = "kernel_provider_source_work.rs"]
mod source_work;
pub(crate) use source_work::{park_resumed, pending_resumed_wait, selected_inline_source_wait, redrive_resumed_waits,
    resumed_next_deadline, resumed_wake_due, source_work_yield};
pub(crate) use source_work::ps_source_frame_snapshot;
#[path = "kernel_provider_terminal.rs"]
mod terminal;
#[path = "kernel_provider_wait_work.rs"]
mod wait_work;
#[path = "kernel_provider_yield_retry.rs"]
pub(crate) mod yield_retry;
pub(super) use wait_work::{publish_bootstrap_waits, publish_runtime_waits};
use bootstrap::{KernelJobCompletion, KernelJobInitialization, KernelJobRecipient, KernelResumeAuthority};

struct PendingWin32kBootstrap {
    receipt: KernelProviderCompletionReceipt,
    completion: KernelJobCompletion,
    parent: win32k_glue::Win32kBootstrapPending,
}

// The activation has already acknowledged when the worker's parent restore is pending.
// Keep the exact recipient and result here until the original bootstrap consumer observes it.
static mut PENDING_WIN32K_BOOTSTRAP: Option<PendingWin32kBootstrap> = None;
static mut SETTLED_WIN32K_BOOTSTRAP:
    Option<(KernelProviderCaller, KernelProviderCompletionReceipt, bool)> = None;
static mut FAILED_WIN32K_BOOTSTRAPS: alloc::vec::Vec<KernelJobCompletion> = alloc::vec::Vec::new();

static mut ACTIVATIONS: KernelProviderActivations<KernelJobRecipient> =
    KernelProviderActivations::new();

/// The initiating root consumer retains this slot independently of the activation recipient.
/// It is not a component pointer or a shared-page result: only acknowledged completion writes it.
pub(crate) struct KernelJobResult(alloc::sync::Arc<AtomicU64>);

impl KernelJobResult {
    pub(crate) fn new() -> Self {
        Self(alloc::sync::Arc::new(AtomicU64::new(0)))
    }

    fn returned(&self) -> Option<u32> {
        let value = self.0.load(Ordering::Acquire);
        (value >> 32 == 1).then_some(value as u32)
    }

    /// A second handle on the same slot, for the owner that outlives the initiating stack.
    pub(crate) fn share(&self) -> Self {
        Self(self.0.clone())
    }
}

/// How the runner left one entered kernel job.
#[must_use = "a parked job must be retained for its retirement"]
pub(crate) enum KernelJobRun {
    Returned(u32),
    /// Retained by its activation and never resumed by this caller.
    Incomplete(u32),
    /// Parked in a published provider wait. Runtime readiness resumes it from the service
    /// loop; the initiating retirement comes back for the result.
    Parked,
}

impl KernelJobRun {
    /// The dispatcher's `(value, completed)` shape. A parked job is pending, not complete.
    pub(crate) fn outcome(&self) -> (u64, bool) {
        match *self {
            Self::Returned(status) => (u64::from(status), true),
            Self::Incomplete(status) => (u64::from(status), false),
            Self::Parked => (u64::from(nt_process::STATUS_PENDING), false),
        }
    }
}

/// Capture a fresh Running job from a real canonical caller, never from a previous bootstrap
/// descriptor. The owned recipient and requestor pair publish before the component is entered.
pub(crate) unsafe fn capture_kernel_job(
    channel: &spawn_hosts::PumpChannel,
    lane: LaneHandle,
    native: nt_process::native_handle::NativeHandleCaller,
    result: &KernelJobResult,
) -> Result<KernelProviderCaller, u32> {
    if !kernel_channel(channel) || channel.kernel_caller.is_some()
        || channel.initial != spawn_hosts::InitialAction::ReplyRequest
        || (&*core::ptr::addr_of!(COMPONENT_SUSPENSIONS)).binding(lane)
            != Ok(channel_binding(channel))
    {
        return Err(nt_process::STATUS_INVALID_PARAMETER);
    }
    let provider = current_win32k_provider_domain().ok_or(nt_process::STATUS_INVALID_HANDLE)?;
    let recipient = KernelJobRecipient::executive(*channel, result.0.clone())?;
    let _durable = allocator::enter_durable();
    with_provider_process_manager(|pm| {
        pm.validate_native_handle_caller(native)?;
        (&mut *core::ptr::addr_of_mut!(ACTIVATIONS)).capture_with_recipient(
            pm, &*core::ptr::addr_of!(PROVIDER_WAIT_DOMAINS),
            &*core::ptr::addr_of!(COMPONENT_SUSPENSIONS), provider, lane, native, recipient,
        ).map_err(|(status, _recipient)| status)
    })
}

/// Run the issued request once. Runtime readiness owns every selected resume thereafter, and
/// this runner owns a stop on the job's own inline source terminal: it lends the publication,
/// drives that terminal, and continues the same receive half once. A Ps retirement job parked
/// in a provider wait is returned to the service loop as `Parked`: the wait's owner may need a
/// hosted call, which this runner never dispatches. A stop that cannot be resumed is returned
/// as incomplete, leaving both the activation and caller roots held.
pub(crate) unsafe fn run_kernel_job(
    caller: KernelProviderCaller,
    result: &KernelJobResult,
    publication: win32k_glue::KernelJobPublication,
) -> Result<KernelJobRun, u32> {
    let run = drive_kernel_job(caller, result, publication);
    // #419: the job's hold on the win32k shared page ends with this run when it returned, or
    // when it parked for the service loop, which continues it without a publication. An
    // incomplete or failed run keeps the page with its uncertain owner.
    if matches!(run, Ok(KernelJobRun::Returned(_) | KernelJobRun::Parked)) {
        crate::win32k_shared_page_authority::audit_settle(
            nt_user_callback::SharedPageLeaseIdentity {
                dispatch: publication.dispatch,
                client: win32k_glue::shared_page_client_identity(publication.client),
            },
            nt_user_callback::SharedPagePumpSettlement::Completed,
            if matches!(run, Ok(KernelJobRun::Parked)) { b"kernel-job-parked" } else { b"kernel-job-return" },
        );
    }
    run
}

unsafe fn drive_kernel_job(
    caller: KernelProviderCaller,
    result: &KernelJobResult,
    publication: win32k_glue::KernelJobPublication,
) -> Result<KernelJobRun, u32> {
    use nt_user_host::provider_kernel_pump::KernelSourceTerminal;
    use nt_user_host::provider_kernel_wait::{
        KernelJobOrigin, KernelJobRunnerStep, KernelProviderStoppedOutcome as Stop,
    };
    let origin = if (&*core::ptr::addr_of!(ACTIVATIONS)).recipient(caller)?.ps_retirement().is_some() {
        KernelJobOrigin::PsRetirement
    } else {
        KernelJobOrigin::Executive
    };
    let entered = run_issued_kernel_job(caller).map_err(|status| {
        source_work::trace_stop(caller, b"entry", status);
        status
    })?;
    // A scheduler yield whose lane stayed held is this runner's to continue (#333).
    let mut retained_yield = entered.is_none();
    let mut parked = None;
    let handler;
    let _message;
    match entered {
        Some(outcome) => {
            if let Some(receipt) = outcome.receipt {
                deliver_driver_entry_completion(receipt)?;
            }
            if let Some(status) = result.returned() { return Ok(KernelJobRun::Returned(status)); }
            if !matches!(outcome.stop, Stop::WaitCaptured(_) | Stop::SourceWorkYielded) {
                source_work::trace_stop(caller, b"initial-stop", nt_process::STATUS_UNSUCCESSFUL);
                return Ok(KernelJobRun::Incomplete(nt_process::STATUS_UNSUCCESSFUL));
            }
            handler = runner_handler(caller)?;
            _message = crate::ipc_message::SavedMessageBuffer::capture();
            if let Some(run) = admit_runner_stop(caller, origin, handler, publication, outcome.stop,
                &mut parked)
            { return Ok(run); }
        }
        None => {
            handler = runner_handler(caller)?;
            _message = crate::ipc_message::SavedMessageBuffer::capture();
        }
    }
    use spawn_hosts::shared_ingress::owner::runtime as ingress;
    let mut parked_passes = 0u64;
    let mut heartbeat = ps_callout::RunnerHeartbeat::new();
    let _held = component_resume::hold_service_loop();
    loop {
        // A returned job leaves the runner before any other dispatch resumes: it still holds the
        // win32k shared page until the funnel finishes it (#419).
        if let Some(status) = result.returned() { return Ok(KernelJobRun::Returned(status)); }
        // Every call below ends its handler/activation borrow before entering a native provider.
        component_resume::run_outer(handler);
        redrive_ready_completions();
        if let Some(status) = result.returned() { return Ok(KernelJobRun::Returned(status)); }
        if retained_yield {
            match yield_retry::resume(caller)? {
                Some(yield_retry::Resumed::Initial(outcome)) => {
                    retained_yield = false;
                    if let Some(receipt) = outcome.receipt {
                        deliver_driver_entry_completion(receipt)?;
                    }
                    if let Some(status) = result.returned() {
                        return Ok(KernelJobRun::Returned(status));
                    }
                    if !matches!(outcome.stop, Stop::WaitCaptured(_) | Stop::SourceWorkYielded) {
                        source_work::trace_stop(caller, b"resumed-stop", nt_process::STATUS_UNSUCCESSFUL);
                        return Ok(KernelJobRun::Incomplete(nt_process::STATUS_UNSUCCESSFUL));
                    }
                    if let Some(run) = admit_runner_stop(caller, origin, handler, publication,
                        outcome.stop, &mut parked)
                    { return Ok(run); }
                    continue;
                }
                Some(yield_retry::Resumed::Wait(_)) => return Err(nt_process::STATUS_INVALID_PARAMETER),
                None => {}
            }
        }
        // A retained yield has no observed stop yet; its retry above is the only progress.
        if !retained_yield {
        let stop = (&*core::ptr::addr_of!(ACTIVATIONS)).recipient(caller)?.stopped_outcome()
            .map_err(|status| {
                source_work::trace_stop(caller, b"unobserved-stop", status);
                status
            })?;
        match stop.runner_step(origin) {
            KernelJobRunnerStep::Unresumable => {
                source_work::trace_stop(caller, b"stop", nt_process::STATUS_UNSUCCESSFUL);
                return Ok(KernelJobRun::Incomplete(nt_process::STATUS_UNSUCCESSFUL));
            }
            // A wait captured after this runner continued the job's source work.
            KernelJobRunnerStep::ParkForServiceLoop => {
                publish_runtime_waits(&mut *handler);
                return Ok(KernelJobRun::Parked);
            }
            KernelJobRunnerStep::Returned(_)
            | KernelJobRunnerStep::DriveSourceWork
            | KernelJobRunnerStep::WaitInRunner => {}
        }
        heartbeat.report(caller, stop);
        if matches!(stop, Stop::SourceWorkYielded) {
            // Only this runner parks the stop it observed; any other source-work stop has no
            // lent publication and keeps the existing incomplete outcome.
            let Some(owner) = parked.take() else {
                source_work::trace_stop(caller, b"unparked-source-work", nt_process::STATUS_UNSUCCESSFUL);
                return Ok(KernelJobRun::Incomplete(nt_process::STATUS_UNSUCCESSFUL));
            };
            match owner.terminal() {
                KernelSourceTerminal::Acknowledged => {
                    parked_passes = 0;
                    let Some(resumed) = source_work::resume(caller, owner, publication)
                        .map_err(|status| {
                            source_work::trace_stop(caller, b"resume", status);
                            status
                        })?
                    else {
                        retained_yield = true;
                        continue;
                    };
                    if resumed.stop.runner_step(origin) == KernelJobRunnerStep::ParkForServiceLoop {
                        // Leave before any other owner can resume this wait under the
                        // runner: only the service loop runs the job without a publication.
                        publish_runtime_waits(&mut *handler);
                        return Ok(KernelJobRun::Parked);
                    }
                    if matches!(resumed.stop, Stop::SourceWorkYielded) {
                        match source_work::park(caller, publication) {
                            Ok(owner) => parked = Some(owner),
                            Err(status) => {
                                source_work::trace_stop(caller, b"park-refused", status);
                                return Ok(KernelJobRun::Incomplete(nt_process::STATUS_UNSUCCESSFUL));
                            }
                        }
                    }
                    if let Some(receipt) = resumed.receipt {
                        deliver_driver_entry_completion(receipt)?;
                    }
                    continue;
                }
                KernelSourceTerminal::Indeterminate => {
                    source_work::trace_stop(caller, b"terminal-indeterminate", nt_process::STATUS_UNSUCCESSFUL);
                    return Ok(KernelJobRun::Incomplete(nt_process::STATUS_UNSUCCESSFUL));
                }
                KernelSourceTerminal::Unacknowledged => {
                    parked_passes += 1;
                    owner.trace_waiting(caller, parked_passes);
                    parked = Some(owner);
                }
            }
        }
        }
        if redrive_nested_hosted_file_work().1 { continue; }
        if settle_parked_callbacks(caller)? { continue; }
        {
            // Root level: no continuation keeps a parent this service could not restore, so
            // the dropped handle makes the root its owner. Drain it before receiving (#333).
            let scope = driver_launch::ComponentSchedulerScope::enter();
            drop(scope.service_irq_yield(0));
        }
        let restored_or_settled = crate::service_sec_image::drain_root_restores();
        crate::registry_mutation_work::redrive_provider();
        crate::mutable_hive_mutation_work::redrive_nested();
        if ingress::resume_acknowledged_retained_services()
            .map_err(|_| nt_process::STATUS_UNSUCCESSFUL)? { continue; }
        if !crate::writable_fs::volume_owner::owns_volume() {
            use crate::executive_ingress::AutonomousServiceProgress as Progress;
            match ingress::service_autonomous().map_err(|_| nt_process::STATUS_UNSUCCESSFUL)? {
                Progress::Progressed | Progress::RootRetained => continue,
                Progress::Idle => {}
                _ => return Err(nt_process::STATUS_UNSUCCESSFUL),
            }
        }
        // Re-evaluate actual ready work after IRQ/autonomous effects, then sleep on the root
        // receiver with a fresh Free Reply. Never receive on or retransmit the parked job.
        component_resume::run_outer(handler);
        redrive_ready_completions();
        if let Some(status) = result.returned() { return Ok(KernelJobRun::Returned(status)); }
        // This pass may have released the runner's exact retained yield or source work.
        // Reconsider that owner before entering a blocking receive.
        if restored_or_settled { continue; }
        match component_resume::prepare_receive(&mut *handler) {
            component_resume::ReceivePreparation::Ready => {}
            component_resume::ReceivePreparation::PendingDelivery => {
                // The nested pump may have ACKed the only physical wake. This
                // boundary holds no handler or queue loan, so its registered
                // delivery owner can settle the tick before we retry.
                if drain_nested_pump_timer_delivery()
                    || DELAY_TIMER_TICKS_PENDING.load(Ordering::Acquire) == 0
                {
                    continue;
                }
                // Another delivery owns the gate. Keep the activation and
                // original caller held; a receive here could sleep forever.
                source_work::trace_stop(caller, b"pending-delivery", nt_process::STATUS_PENDING);
                return Ok(KernelJobRun::Incomplete(nt_process::STATUS_PENDING));
            }
        }
        let arrival = ingress::receive(nt_component_suspension::IngressExecutionOwner::Idle, 1, true, false)
            .map_err(|_| nt_process::STATUS_UNSUCCESSFUL)?;
        heartbeat.arrived(&arrival);
        if let ingress::Arrival::Notification(message) = arrival {
            spawn_hosts::pump_handle_executive_event_badge(message.badge());
        }
    }
}

/// A callback that was already parked when this job began holds its driver, and the job may be
/// waiting for that driver. Only the root settles it, and the runner owns the root until the job
/// ends (#1165). True once no callback is left unsettled. The service loop still owns the
/// callback's turn and lowers its fence.
#[inline(never)]
unsafe fn settle_parked_callbacks(caller: KernelProviderCaller) -> Result<bool, u32> {
    if !driver_launch::unsettled_queued_callback() { return Ok(false); }
    if matches!(super::settle_queued_callbacks(),
        super::ConnectPumpSettlement::Fault(_))
    {
        source_work::trace_stop(caller, b"callback-fault", nt_process::STATUS_UNSUCCESSFUL);
        return Err(nt_process::STATUS_UNSUCCESSFUL);
    }
    Ok(!driver_launch::unsettled_queued_callback())
}

unsafe fn runner_handler(caller: KernelProviderCaller) -> Result<*mut ExecNtHandler, u32> {
    let handler = SERVICE_DELAY_DRAIN_HANDLER.load(Ordering::Acquire) as *mut ExecNtHandler;
    if handler.is_null() {
        source_work::trace_stop(caller, b"no-handler", nt_status::NtStatus::DEVICE_NOT_READY.raw() as u32);
        return Err(nt_status::NtStatus::DEVICE_NOT_READY.raw() as u32);
    }
    Ok(handler)
}

/// Admit a job's first observed stop into the runner: a captured wait goes to the service
/// loop, and a source-work stop lends this job's publication to its own terminal. The page
/// is copied before any other owner can publish over it.
unsafe fn admit_runner_stop(
    caller: KernelProviderCaller,
    origin: nt_user_host::provider_kernel_wait::KernelJobOrigin,
    handler: *mut ExecNtHandler,
    publication: win32k_glue::KernelJobPublication,
    stop: nt_user_host::provider_kernel_wait::KernelProviderStoppedOutcome,
    parked: &mut Option<source_work::ParkedSourceWork>,
) -> Option<KernelJobRun> {
    use nt_user_host::provider_kernel_wait::{KernelJobRunnerStep, KernelProviderStoppedOutcome as Stop};
    if stop.runner_step(origin) == KernelJobRunnerStep::ParkForServiceLoop {
        // Publish the captured wait now, as the runner's first pass used to: the lane leaves
        // Running, so the wait's owner and every other provider dispatch can execute.
        publish_runtime_waits(&mut *handler);
        return Some(KernelJobRun::Parked);
    }
    if matches!(stop, Stop::SourceWorkYielded) {
        match source_work::park(caller, publication) {
            Ok(owner) => *parked = Some(owner),
            Err(status) => {
                source_work::trace_stop(caller, b"park-refused", status);
                return Some(KernelJobRun::Incomplete(nt_process::STATUS_UNSUCCESSFUL));
            }
        }
    }
    None
}

pub(super) unsafe fn wait_resume_is_eligible(
    pm: &nt_process::ProcessManager,
    capture: nt_user_host::provider_kernel_activation::KernelProviderWaitCapture,
) -> bool {
    (&mut *core::ptr::addr_of_mut!(ACTIVATIONS))
        .validate_wait_resume(
            capture.caller(), pm,
            &*core::ptr::addr_of!(PROVIDER_WAIT_DOMAINS),
            &*core::ptr::addr_of!(COMPONENT_SUSPENSIONS), capture,
        )
        .is_ok()
}

pub(super) unsafe fn has_stopped_wait_work(pm: &nt_process::ProcessManager) -> bool {
    let activations = &mut *core::ptr::addr_of_mut!(ACTIVATIONS);
    let mut cursor = activations.wait_work_cursor();
    while let Some((_, work)) = activations.next_wait_work(
        &mut cursor, pm,
        &*core::ptr::addr_of!(PROVIDER_WAIT_DOMAINS),
        &*core::ptr::addr_of!(COMPONENT_SUSPENSIONS),
    ) {
        if work.is_ok() {
            return true;
        }
    }
    false
}

fn channel_binding(channel: &spawn_hosts::PumpChannel) -> LaneBinding {
    LaneBinding {
        executor_id: channel.tcb,
        receive_endpoint: channel.fault_ep,
        reply_object: channel.reply_cap,
    }
}

fn kernel_channel(channel: &spawn_hosts::PumpChannel) -> bool {
    channel.logical_caller.is_none()
        && channel.client_pi == 0
        && channel.client_generation == 0
        && channel.caps.kind == spawn_hosts::ReqKind::Syscall
}

fn ps_retirement_channel(channel: &spawn_hosts::PumpChannel, pi: u32, generation: u64) -> bool {
    channel.logical_caller.is_none()
        && channel.client_pi == u64::from(pi)
        && pi != 0
        && channel.client_generation == generation
        && generation != 0
        && channel.caps.kind == spawn_hosts::ReqKind::Syscall
        && channel.caps.client_attach
        && channel.caps.provider_wait
        && !channel.caps.usermode_callback
}

unsafe fn ps_retirement_is_current(recipient: &KernelJobRecipient) -> bool {
    let Some((pi, target)) = recipient.ps_retirement() else { return false; };
    let Ok(handler) = crate::service_sec_image::registry_live_handler() else { return false; };
    let process = target.process();
    let current = nt_types::ProcessIdentity {
        pid: process.pid,
        generation: nt_types::ProcessGeneration::Hosted(
            handler.hosted_process_generation(pi as usize).unwrap_or(0),
        ),
    };
    handler.pm_pid_for_pi(pi as usize) == Some(process.pid)
        && target.validate(&handler.pm, current).is_ok()
}

/// Root owns execution and completion; the terminated hosted thread is only a pinned Ps target.
pub(crate) unsafe fn capture_ps_retirement_job(
    channel: &spawn_hosts::PumpChannel,
    lane: LaneHandle,
    native: nt_process::native_handle::NativeHandleCaller,
    result: &KernelJobResult,
    client: crate::win32k_glue::Win32kClientContext,
) -> Result<KernelProviderCaller, u32> {
    let logical = client.logical_caller.ok_or(nt_process::STATUS_INVALID_HANDLE)?;
    let process = logical.process();
    let thread = logical.thread();
    if !ps_retirement_channel(channel, client.pi, client.generation)
        || channel.kernel_caller.is_some()
        || channel.initial != spawn_hosts::InitialAction::ReplyRequest
        || process.pid as u64 != client.pid
        || process.generation != nt_types::ProcessGeneration::Hosted(client.generation)
        || thread.process_id() != process.pid
        || u64::from(thread.thread_id()) != client.tid
        || (&*core::ptr::addr_of!(COMPONENT_SUSPENSIONS)).binding(lane)
            != Ok(channel_binding(channel))
    {
        return Err(nt_process::STATUS_INVALID_PARAMETER);
    }
    let provider = current_win32k_provider_domain().ok_or(nt_process::STATUS_INVALID_HANDLE)?;
    with_provider_process_manager(|pm| {
        pm.validate_native_handle_caller(native)?;
        let target = nt_user_host::provider_ps_retirement::PsRetirementTarget::capture(
            pm, process, thread, client.eprocess, client.ethread,
        )?;
        let mut recipient = match KernelJobRecipient::executive(*channel, result.0.clone()) {
            Ok(recipient) => recipient,
            Err(status) => {
                let mut target = target;
                target.release(pm).expect("new Ps target reference disappeared");
                return Err(status);
            }
        };
        recipient.retain_ps_retirement(client.pi, target);
        let _durable = allocator::enter_durable();
        match (&mut *core::ptr::addr_of_mut!(ACTIVATIONS)).capture_with_recipient(
            pm, &*core::ptr::addr_of!(PROVIDER_WAIT_DOMAINS),
            &*core::ptr::addr_of!(COMPONENT_SUSPENSIONS), provider, lane, native, recipient,
        ) {
            Ok(caller) => Ok(caller),
            Err((status, mut recipient)) => {
                recipient.release_ps_retirement(pm)
                    .expect("unpublished Ps target reference disappeared");
                Err(status)
            }
        }
    })
}

pub(crate) fn authenticated_channel_caller(
    channel: &spawn_hosts::PumpChannel,
) -> Result<KernelProviderCaller, u32> {
    let caller = channel
        .kernel_caller
        .ok_or(nt_process::STATUS_INVALID_HANDLE)?;
    let recipient = unsafe { (&*core::ptr::addr_of!(ACTIVATIONS)).recipient(caller) }
        .map_err(|_| nt_process::STATUS_INVALID_HANDLE)?;
    let allowed_shape = kernel_channel(channel)
        || recipient.ps_retirement().is_some_and(|(pi, target)| {
            ps_retirement_channel(channel, pi, match target.process().generation {
                nt_types::ProcessGeneration::Hosted(generation) => generation,
                _ => 0,
            }) && unsafe { ps_retirement_is_current(recipient) }
        });
    if !allowed_shape
        || channel.shared_va != win32k_subsystem::WIN32K_SHARED_VADDR
        || channel.dispatch_label != win32k_subsystem::W32_DISPATCH_LABEL
        || unsafe { kernel_provider_current_binding(caller) } != Ok(channel_binding(channel))
        || !recipient.matches(channel)
        || current_win32k_provider_domain().is_none_or(|provider| {
            caller.owner().provider_domain != provider.domain
                || caller.owner().provider_generation != provider.generation
        })
    {
        return Err(nt_process::STATUS_INVALID_HANDLE);
    }
    Ok(caller)
}

/// A parked kernel Ps callout retains its target, but the shared client alias window may have
/// served another process while it waited. Restore the target's effective APC attachment before
/// the physical lane can execute again; DriverEntry jobs have no client window to restore.
unsafe fn restore_ps_retirement_window(
    caller: KernelProviderCaller,
    channel: &spawn_hosts::PumpChannel,
) -> Result<(), u32> {
    if authenticated_channel_caller(channel)? != caller {
        return Err(nt_process::STATUS_INVALID_HANDLE);
    }
    let recipient = (&*core::ptr::addr_of!(ACTIVATIONS)).recipient(caller)?;
    let Some((pi, target)) = recipient.ps_retirement() else {
        return Ok(());
    };
    if !ps_retirement_is_current(recipient) {
        return Err(nt_process::STATUS_INVALID_HANDLE);
    }
    let owner = nt_user_host::client_alias_window::WindowOwner {
        pi: pi as usize,
        process: target.process(),
        vspace: channel.pml4,
    };
    if !owner.is_valid() || channel.client_pi != u64::from(pi) {
        return Err(nt_process::STATUS_INVALID_HANDLE);
    }
    crate::win32k_glue::select_effective_kernel(caller, owner, target.eprocess())
}

/// Root-owned dispatch epoch for an exact stopped kernel-originated provider fault.
pub(crate) unsafe fn fault_dispatch_id(
    channel: &spawn_hosts::PumpChannel,
    dispatch: nt_component_suspension::LaneDispatchIdentity,
) -> Option<u64> {
    let caller = authenticated_channel_caller(channel).ok()?;
    let owner = caller.owner();
    (owner.dispatch_id == dispatch.epoch() && owner.dispatch_id != 0)
        .then_some(owner.dispatch_id)
}

/// Recover native registry authority only from the exact retained, currently executing job.
pub(crate) unsafe fn registry_caller(
    channel: &spawn_hosts::PumpChannel,
) -> Result<nt_process::native_handle::NativeHandleCaller, u32> {
    let caller = authenticated_channel_caller(channel)?;
    with_provider_process_manager(|pm| {
        (&*core::ptr::addr_of!(ACTIVATIONS)).validate(
            caller, pm, &*core::ptr::addr_of!(PROVIDER_WAIT_DOMAINS),
            &*core::ptr::addr_of!(COMPONENT_SUSPENSIONS),
        )?;
        let native =
            pm.capture_native_handle_caller(caller.thread(), nt_types::AccessMode::KernelMode)?;
        // A Ps exit callout executes attached to its retained target: the exiting process is
        // NT's current process, so its untagged handles resolve in that process's table.
        match (&*core::ptr::addr_of!(ACTIVATIONS)).recipient(caller)?.ps_retirement() {
            Some((_, target)) => pm.attach_native_handle_caller(native, target.process().pid),
            None => Ok(native),
        }
    })
}

/// The component blocks in this request before DriverEntry. Capture may occur after its TCB was
/// started, but the reply cannot publish an owner until the root has retained the real activation.
pub(crate) unsafe fn publish(channel: &spawn_hosts::PumpChannel) -> u32 {
    let descriptor = (|| {
        let caller = authenticated_channel_caller(channel)?;
        with_provider_process_manager(|pm| {
            (&*core::ptr::addr_of!(ACTIVATIONS)).validate(
                caller,
                pm,
                &*core::ptr::addr_of!(PROVIDER_WAIT_DOMAINS),
                &*core::ptr::addr_of!(COMPONENT_SUSPENSIONS),
            )?;
            nt_provider_wait::KernelProviderActivationDescriptor::new(caller.owner())
                .map_err(|_| nt_process::STATUS_INVALID_PARAMETER)
        })
    })();
    match descriptor {
        Ok(descriptor) => {
            if let Some(page) = win32k_glue::provider_wait_page_for_channel(channel) {
                core::ptr::write_volatile(
                    core::ptr::addr_of_mut!((*page).kernel_activation),
                    descriptor,
                );
                nt_process::STATUS_SUCCESS
            } else {
                nt_process::STATUS_INVALID_HANDLE
            }
        }
        Err(status) => status,
    }
}

/// DriverEntry is the first native consumer. Its bootstrap designation is authenticated before
/// capturing a general kernel activation; subsequent uses require the retained row, not System.
pub(crate) unsafe fn capture_win32k_initial_system(
    channel: &spawn_hosts::PumpChannel,
    lane: LaneHandle,
    system: nt_process::InitialSystemIdentity,
) -> Result<KernelProviderCaller, u32> {
    if !kernel_channel(channel) || channel.kernel_caller.is_some() {
        return Err(nt_process::STATUS_INVALID_PARAMETER);
    }
    let provider = current_win32k_provider_domain().ok_or(nt_process::STATUS_INVALID_HANDLE)?;
    let lanes = &*core::ptr::addr_of!(COMPONENT_SUSPENSIONS);
    if lanes.binding(lane) != Ok(channel_binding(channel)) {
        return Err(nt_process::STATUS_INVALID_HANDLE);
    }
    let recipient = KernelJobRecipient::new(*channel)?;
    with_provider_process_manager(|pm| {
        if !pm.validate_initial_system_caller(system) {
            return Err(nt_process::STATUS_INVALID_HANDLE);
        }
        let native =
            pm.capture_native_handle_caller(system.thread(), nt_types::AccessMode::KernelMode)?;
        let _durable = allocator::enter_durable();
        (&mut *core::ptr::addr_of_mut!(ACTIVATIONS))
            .capture_with_recipient(
                pm,
                &*core::ptr::addr_of!(PROVIDER_WAIT_DOMAINS),
                lanes,
                provider,
                lane,
                native,
                recipient,
            )
            .map_err(|(status, _recipient)| status)
    })
}

#[must_use = "a stopped activation retains its readiness or completion owner"]
pub(crate) struct KernelJobOutcome {
    pub observation: spawn_hosts::PumpResult,
    pub stop: nt_user_host::provider_kernel_wait::KernelProviderStoppedOutcome,
    pub receipt: Option<KernelProviderCompletionReceipt>,
}

/// Claim the first pump once, then only genuine IRQ-yield receive continuations. The provider
/// retains its Running lane throughout; walls and typed waits do not enter this scheduler path.
/// A yield whose lane stayed held is continued here, behind the bootstrap receive owner.
pub(crate) unsafe fn run_initial_driver_entry(
    caller: KernelProviderCaller,
) -> Result<KernelJobOutcome, u32> {
    if !(&*core::ptr::addr_of!(ACTIVATIONS)).recipient(caller)?.is_driver_entry() {
        return Err(nt_process::STATUS_INVALID_PARAMETER);
    }
    match run_issued_kernel_job(caller)? {
        Some(outcome) => Ok(outcome),
        None => yield_retry::await_initial(caller),
    }
}

unsafe fn run_issued_kernel_job(
    caller: KernelProviderCaller,
) -> Result<Option<KernelJobOutcome>, u32> {
    let scope = driver_launch::ComponentSchedulerScope::enter();
    let (channel, mut attempt) = with_provider_process_manager(|pm| {
        let activations = &mut *core::ptr::addr_of_mut!(ACTIVATIONS);
        activations.validate(
            caller,
            pm,
            &*core::ptr::addr_of!(PROVIDER_WAIT_DOMAINS),
            &*core::ptr::addr_of!(COMPONENT_SUSPENSIONS),
        )?;
        activations.recipient_mut(caller)?.begin_initial(caller)
    })?;
    let result = spawn_hosts::component_pump(&channel);
    if result.provider_wait_capture_refusal.is_some() {
        return Err(retain_driver_entry_capture_refusal(
            caller, attempt, channel, result, None,
        ));
    }
    if let Err(status) = observe_driver_entry_pump(&channel, &mut attempt, &result) {
        return Err(retain_driver_entry_uncertain(
            caller, attempt, channel, Some(result), None, status,
        ));
    }
    finish_entered_kernel_job(&scope, caller, result)
}

/// Shared tail of every initial-origin entry: service scheduler yields, then classify the
/// observed stop and, for a real return, record its completion from retained evidence.
/// `None` when a scheduler service kept the lane held: the job's retry owner continues it.
unsafe fn finish_entered_kernel_job(
    scope: &driver_launch::ComponentSchedulerScope,
    caller: KernelProviderCaller,
    result: spawn_hosts::PumpResult,
) -> Result<Option<KernelJobOutcome>, u32> {
    match receive_driver_entry_yields(scope, caller, None, result, None)? {
        yield_retry::YieldsEnd::Received(result) => classify_entered_kernel_job(caller, result).map(Some),
        yield_retry::YieldsEnd::Retained => Ok(None),
    }
}

/// Classify an initial-origin job's observed stop and, for a real return, record its completion.
unsafe fn classify_entered_kernel_job(
    caller: KernelProviderCaller,
    result: spawn_hosts::PumpResult,
) -> Result<KernelJobOutcome, u32> {
    use nt_user_host::provider_kernel_wait::KernelProviderStoppedOutcome;
    let stop = (&*core::ptr::addr_of!(ACTIVATIONS))
        .recipient(caller)?
        .stopped_outcome()?;
    let receipt = if matches!(stop, KernelProviderStoppedOutcome::Returned(_)) {
        Some(
            finish_observed_driver_entry_return(caller)?
                .ok_or(nt_process::STATUS_INVALID_PARAMETER)?,
        )
    } else {
        None
    };
    Ok(KernelJobOutcome {
        observation: result,
        stop,
        receipt,
    })
}

unsafe fn validate_driver_entry_execution(
    caller: KernelProviderCaller,
    capture: Option<nt_user_host::provider_kernel_activation::KernelProviderWaitCapture>,
    attempt: &KernelProviderPumpAttempt,
) -> Result<(), u32> {
    with_provider_process_manager(|pm| {
        let activations = &mut *core::ptr::addr_of_mut!(ACTIVATIONS);
        let catalog = &*core::ptr::addr_of!(PROVIDER_WAIT_DOMAINS);
        let lanes = &*core::ptr::addr_of!(COMPONENT_SUSPENSIONS);
        if let Some(capture) = capture {
            activations.validate_wait_execution(caller, pm, catalog, lanes, capture, attempt)
        } else {
            activations.validate(caller, pm, catalog, lanes)
        }
    })
}

/// As [`validate_driver_entry_execution`], for a receive half continued after a scheduler
/// yield: the job's own parked service Call may still suspend its lane.
unsafe fn validate_yielded_execution(
    caller: KernelProviderCaller,
    capture: Option<nt_user_host::provider_kernel_activation::KernelProviderWaitCapture>,
    attempt: &KernelProviderPumpAttempt,
) -> Result<(), u32> {
    let own_service = source_work::own_service_wait(caller).map(|wait| (wait.reply, wait.token));
    with_provider_process_manager(|pm| {
        let activations = &mut *core::ptr::addr_of_mut!(ACTIVATIONS);
        let catalog = &*core::ptr::addr_of!(PROVIDER_WAIT_DOMAINS);
        let lanes = &*core::ptr::addr_of!(COMPONENT_SUSPENSIONS);
        if let Some(capture) = capture {
            activations.validate_wait_yielded(
                caller, pm, catalog, lanes, capture, attempt, own_service)
        } else {
            activations.validate_yielded(caller, pm, catalog, lanes, own_service)
        }
    })
}

/// Both initial entry and selected waits retain the same channel and bank through IRQ work.
/// Receiving after a yield must never retransmit the initial request or a wait-result reply.
///
/// The lane usually keeps executing across a scheduler yield and still holds the running token,
/// so root has no owner to hand it to and receives on it again. The exception is a job whose own
/// service Call is parked: root work must finish that Call, so the job goes to its retry owner
/// with the scheduler service still owed (#1063). A provider that needs another
/// lane or a hosted call must therefore leave through a captured wait; one that yields here
/// without sending anything is reported, because nothing else can see it.
unsafe fn receive_driver_entry_yields(
    scope: &driver_launch::ComponentSchedulerScope,
    caller: KernelProviderCaller,
    capture: Option<nt_user_host::provider_kernel_activation::KernelProviderWaitCapture>,
    mut result: spawn_hosts::PumpResult,
    mut retained: Option<yield_retry::RetainedYield>,
) -> Result<yield_retry::YieldsEnd, u32> {
    let mut watch =
        nt_user_host::provider_kernel_yield::KernelJobYieldWatch::new(monotonic_time_100ns());
    loop {
        let (receiving, mut receive_attempt, previous, step) = match retained.take() {
            // A retried yield already owns its receive attempt and reservation.
            Some(retained) => (retained.channel, retained.attempt, retained.previous, retained.step),
            None => {
                if !result.scheduler_yielded { break; }
                if let Some(report) = watch.observe(monotonic_time_100ns(), result.provider_messages) {
                    ps_callout::trace_silent_yields(caller, capture, report);
                }
                let own_service = source_work::own_service_wait(caller)
                    .map(|wait| (wait.reply, wait.token));
                let awaits_service = own_service.is_some();
                let (receiving, receive_attempt, previous) = with_provider_process_manager(|pm| {
                    let activations = &mut *core::ptr::addr_of_mut!(ACTIVATIONS);
                    activations.validate_yielded(
                        caller,
                        pm,
                        &*core::ptr::addr_of!(PROVIDER_WAIT_DOMAINS),
                        &*core::ptr::addr_of!(COMPONENT_SUSPENSIONS),
                        own_service,
                    )?;
                    activations
                        .recipient_mut(caller)?
                        .begin_receive_after_yield(caller)
                })?;
                let step = driver_launch::SchedulerYieldStep::Service;
                if awaits_service {
                    return yield_retry::retain(
                        caller, receive_attempt, receiving, previous, step, capture);
                }
                (receiving, receive_attempt, previous, step)
            }
        };
        if let Err(status) = validate_yielded_execution(caller, capture, &receive_attempt) {
            return Err(retain_driver_entry_uncertain(
                caller, receive_attempt, receiving, None,
                capture.map(|capture| KernelResumeAuthority { capture, selection: None }),
                status,
            ));
        }
        if !step.may_receive() {
            let step = driver_launch::scheduler_yield_step(scope.service_irq_yield(receiving.shared_va));
            if !step.may_receive() {
                // The lane is held, or was never serviced: receiving on it would block the
                // root. Keep the attempt, pump and owed step for this job's retry owner (#333).
                return yield_retry::retain(
                    caller, receive_attempt, receiving, previous, step, capture);
            }
        }
        // Dedicated IRQ workers can perform nested IPC. Recheck authority after those effects,
        // without minting another attempt or permitting a failed entered continuation to replay.
        if let Err(status) = validate_yielded_execution(caller, capture, &receive_attempt) {
            return Err(retain_driver_entry_uncertain(
                caller, receive_attempt, receiving, None,
                capture.map(|capture| KernelResumeAuthority { capture, selection: None }),
                status,
            ));
        }
        let current = (&*core::ptr::addr_of!(ACTIVATIONS))
            .recipient(caller).and_then(|recipient| recipient.execution_channel(caller));
        let receiving = match current {
            Ok(current) => current,
            Err(status) => return Err(retain_driver_entry_uncertain(
                caller, receive_attempt, receiving, None,
                capture.map(|capture| KernelResumeAuthority { capture, selection: None }),
                status,
            )),
        };
        if let Err(status) = (&mut *core::ptr::addr_of_mut!(ACTIVATIONS))
            .recipient_mut(caller)
            .and_then(|recipient| recipient.rebind_reserved_reply(caller, &receiving))
        {
            return Err(retain_driver_entry_uncertain(
                caller, receive_attempt, receiving, None,
                capture.map(|capture| KernelResumeAuthority { capture, selection: None }),
                status,
            ));
        }
        if let Err(status) = restore_ps_retirement_window(caller, &receiving) {
            return Err(retain_driver_entry_uncertain(
                caller, receive_attempt, receiving, None,
                capture.map(|capture| KernelResumeAuthority { capture, selection: None }),
                status,
            ));
        }
        result = match spawn_hosts::component_pump_continue_receive_after_scheduler_service(
            &receiving, &previous)
        {
            Ok(result) => result,
            Err(status) => return Err(retain_driver_entry_uncertain(
                caller, receive_attempt, receiving, None,
                capture.map(|capture| KernelResumeAuthority { capture, selection: None }),
                status,
            )),
        };
        if result.provider_wait_capture_refusal.is_some() {
            return Err(retain_driver_entry_capture_refusal(
                caller, receive_attempt, receiving, result,
                capture.map(|capture| KernelResumeAuthority { capture, selection: None }),
            ));
        }
        if let Err(status) = observe_driver_entry_pump(&receiving, &mut receive_attempt, &result) {
            return Err(retain_driver_entry_uncertain(
                caller, receive_attempt, receiving, Some(result),
                capture.map(|capture| KernelResumeAuthority { capture, selection: None }),
                status,
            ));
        }
    }
    Ok(yield_retry::YieldsEnd::Received(result))
}

/// The recipient's inline row was reserved before this exact native pump. Store the refused
/// Call and its non-copyable attempt before any route authentication or result classification;
/// an invalid badge cannot turn the live Reply into an ordinary provider-wait observation.
unsafe fn retain_driver_entry_capture_refusal(
    caller: KernelProviderCaller,
    attempt: KernelProviderPumpAttempt,
    channel: spawn_hosts::PumpChannel,
    result: spawn_hosts::PumpResult,
    resume: Option<KernelResumeAuthority>,
) -> u32 {
    (&mut *core::ptr::addr_of_mut!(ACTIVATIONS))
        .recipient_mut(caller)
        .expect("entered kernel activation must retain its pre-entry refusal row")
        .retain_capture_refusal(caller, attempt, channel, result, resume)
}

unsafe fn retain_driver_entry_uncertain(
    caller: KernelProviderCaller,
    attempt: KernelProviderPumpAttempt,
    channel: spawn_hosts::PumpChannel,
    result: Option<spawn_hosts::PumpResult>,
    resume: Option<KernelResumeAuthority>,
    status: u32,
) -> u32 {
    (&mut *core::ptr::addr_of_mut!(ACTIVATIONS))
        .recipient_mut(caller)
        .expect("entered kernel activation must retain its uncertain pump row")
        .retain_uncertain_pump(caller, attempt, channel, result, resume, status)
}

pub(super) unsafe fn service_ps(
    channel: &spawn_hosts::PumpChannel,
    caller: KernelProviderCaller,
    op: u64,
    object: u64,
    value: u64,
) -> (i32, u64, u64, u64) {
    if authenticated_channel_caller(channel) != Ok(caller) {
        return (nt_process::STATUS_INVALID_HANDLE as i32, 0, 0, 0);
    }
    let target = match provider_ps_projection::authenticated_target(channel) {
        Ok(target) => target,
        Err(status) => return (status as i32, 0, 0, 0),
    };
    if native_thread_priority::is_priority_effect_op(op) {
        let admitted = with_provider_process_manager(|pm| {
            (&*core::ptr::addr_of!(ACTIVATIONS)).validate(
                caller, pm,
                &*core::ptr::addr_of!(PROVIDER_WAIT_DOMAINS),
                &*core::ptr::addr_of!(COMPONENT_SUSPENSIONS),
            )
        });
        if let Err(status) = admitted {
            return (status as i32, 0, 0, 0);
        }
        let handler = SERVICE_DELAY_DRAIN_HANDLER.load(Ordering::Acquire) as *mut ExecNtHandler;
        if handler.is_null() {
            return (0xc000_00a3u32 as i32, 0, 0, 0);
        }
        return native_thread_priority::dispatch(&mut *handler, op, object, value);
    }
    match with_provider_process_manager(|pm| {
        (&*core::ptr::addr_of!(ACTIVATIONS)).validate(
            caller,
            pm,
            &*core::ptr::addr_of!(PROVIDER_WAIT_DOMAINS),
            &*core::ptr::addr_of!(COMPONENT_SUSPENSIONS),
        )?;
        Ok(provider_ps::dispatch(
            pm,
            op,
            object,
            value,
            |pm, job| unsafe { crate::exec_handler::native_job_bodies::ensure(pm, job) },
            |pm, body| provider_ps_projection::grant(target, pm, body),
        ))
    }) {
        Ok(result) => result,
        Err(status) => (status as i32, 0, 0, 0),
    }
}

pub(super) unsafe fn service_event(
    channel: &spawn_hosts::PumpChannel,
    envelope: nt_user_host::provider_kernel_activation::KernelProviderServiceEnvelope,
    op: u64,
    arg1: u64,
    arg2: u64,
    arg3: u64,
) -> (i32, u64, u64, u64) {
    let result = (|| {
        let caller = authenticated_channel_caller(channel)?;
        with_provider_process_manager(|pm| {
            (&*core::ptr::addr_of!(ACTIVATIONS)).validate_service_call(
                caller,
                pm,
                &*core::ptr::addr_of!(PROVIDER_WAIT_DOMAINS),
                &*core::ptr::addr_of!(COMPONENT_SUSPENSIONS),
                envelope,
                (win32k_subsystem::W32_EVENT_LABEL << 12) | 4,
            )
        })?;
        let owner = caller.owner();
        let provider = nt_provider_wait::ProviderDomainIdentity {
            domain: owner.provider_domain,
            generation: owner.provider_generation,
        };
        if op == win32k_subsystem::W32_EVENT_OP_CLOSE {
            if !(arg2 == 0 && arg3 == 0) {
                return Err(nt_process::STATUS_INVALID_PARAMETER);
            }
            // Win32k's thread-exit callout closes a handle in the exiting process.
            // The kernel job owns the provider wait, but its System handle table is
            // never authority for that target's Event handle.
            let recipient = (&*core::ptr::addr_of!(ACTIVATIONS)).recipient(caller)?;
            let (pi, target) = recipient.ps_retirement()
                .ok_or(nt_process::STATUS_INVALID_HANDLE)?;
            if !ps_retirement_is_current(recipient) {
                return Err(nt_process::STATUS_INVALID_HANDLE);
            }
            let handler = crate::service_sec_image::registry_live_handler()?;
            if handler.capture_process_identity(pi as usize) != Some(target.process()) {
                return Err(nt_process::STATUS_INVALID_HANDLE);
            }
            return Ok(handler.provider_close_event(pi as usize, arg1)
                .map(|()| (0, 0, 0, 0))
                .unwrap_or_else(|status| (status as i32, 0, 0, 0)));
        }
        if op == win32k_subsystem::W32_EVENT_OP_SET {
            let handler = crate::service_sec_image::registry_live_handler()?;
            return Ok(crate::service_sec_image::service_win32k_projected_event_set(
                handler, arg1,
            ));
        }
        if op == win32k_subsystem::W32_EVENT_OP_DEREFERENCE {
            let handler = crate::service_sec_image::registry_live_handler()?;
            return Ok(crate::service_sec_image::service_win32k_projected_event_dereference(
                handler, arg1,
            ));
        }
        if matches!(op,
            win32k_subsystem::W32_EVENT_OP_DRAIN_RECLAIM
                | win32k_subsystem::W32_EVENT_OP_ACK_RECLAIM
        ) {
            let handler = crate::service_sec_image::registry_live_handler()?;
            return Ok(crate::service_sec_image::service_win32k_projected_event_reclaim(
                handler, op, arg1, arg2,
            ));
        }
        if matches!(
            op,
            win32k_subsystem::W32_SYNC_OP_PUBLISH
                | win32k_subsystem::W32_SYNC_OP_RELEASE_SEMAPHORE
                | win32k_subsystem::W32_SYNC_OP_RELEASE_MUTANT
                | win32k_subsystem::W32_SYNC_OP_RETIRE
                | win32k_subsystem::W32_SYNC_OP_ACK_RETIREMENT
                | win32k_subsystem::W32_SYNC_OP_QUERY
        ) {
            return Ok(crate::service_sec_image::service_win32k_provider_sync_request(
                provider, Some(owner), op, arg1, arg2, arg3,
            ));
        }
        if matches!(
            op,
            win32k_subsystem::W32_TIMER_OP_PUBLISH_LOCAL
                | win32k_subsystem::W32_TIMER_OP_RETIRE_LOCAL
                | win32k_subsystem::W32_TIMER_OP_ACK_LOCAL_RETIREMENT
                | win32k_subsystem::W32_TIMER_OP_SET_LOCAL
                | win32k_subsystem::W32_TIMER_OP_CANCEL_LOCAL
                | win32k_subsystem::W32_TIMER_OP_READ_LOCAL
        ) {
            return Ok(crate::service_sec_image::service_win32k_provider_timer_request(
                provider, op, arg1, arg2, arg3,
            ));
        }
        let request = nt_user_host::provider_local_event_request::LocalEventRequest::decode(
            op, arg1, arg2, arg3,
        )?;
        event::dispatch(provider, request)
    })();
    result.unwrap_or_else(|status| (status as i32, 0, 0, 0))
}

pub(crate) unsafe fn validate_win32k_service_call(
    channel: &spawn_hosts::PumpChannel,
    envelope: nt_user_host::provider_kernel_activation::KernelProviderServiceEnvelope,
    expected_message_info: u64,
) -> Result<(), u32> {
    let caller = authenticated_channel_caller(channel)?;
    with_provider_process_manager(|pm| {
        (&*core::ptr::addr_of!(ACTIVATIONS)).validate_service_call(
            caller,
            pm,
            &*core::ptr::addr_of!(PROVIDER_WAIT_DOMAINS),
            &*core::ptr::addr_of!(COMPONENT_SUSPENSIONS),
            envelope,
            expected_message_info,
        )
    })
}

/// Authenticate the current bound call while borrowing dispatcher state. Polling retains the
/// Running activation and cannot publish a suspension or deliver another lane's continuation.
pub(super) unsafe fn service_event_poll(
    channel: &spawn_hosts::PumpChannel,
    envelope: nt_user_host::provider_kernel_activation::KernelProviderServiceEnvelope,
    request: &nt_provider_wait::ProviderWaitRequest,
) -> i32 {
    let result = (|| {
        let caller = authenticated_channel_caller(channel)?;
        event::with_dispatcher(|pm, state| {
            (&*core::ptr::addr_of!(ACTIVATIONS)).validate_event_poll(
                caller,
                pm,
                &*core::ptr::addr_of!(PROVIDER_WAIT_DOMAINS),
                &*core::ptr::addr_of!(COMPONENT_SUSPENSIONS),
                envelope,
                win32k_subsystem::W32_PROVIDER_WAIT_LABEL << 12,
                request,
            )?;
            state.poll(&*core::ptr::addr_of!(PROVIDER_WAIT_ARBITER), request, caller.owner())
        })
    })();
    result.unwrap_or_else(|status| status as i32)
}

/// Capture the real initialization return before the shared page or physical lane is reused.
/// A wall, scheduler yield or parked wait is not completion and retains the activation unchanged.
unsafe fn observe_driver_entry_pump(
    channel: &spawn_hosts::PumpChannel,
    attempt: &mut KernelProviderPumpAttempt,
    result: &spawn_hosts::PumpResult,
) -> Result<(), u32> {
    let caller = channel.kernel_caller.ok_or(nt_process::STATUS_INVALID_HANDLE)?;
    // An interim Call can change the canonical Reply during this attempt. Reconstruct the
    // transport snapshot before validating the stop; the original attempt remains unchanged.
    let current = (&*core::ptr::addr_of!(ACTIVATIONS))
        .recipient(caller)?
        .execution_channel(caller)?;
    if authenticated_channel_caller(&current)? != caller
        || !(&*core::ptr::addr_of!(ACTIVATIONS)).recipient(caller)?.matches(channel)
    {
        return Err(nt_process::STATUS_INVALID_HANDLE);
    }
    let facts = KernelProviderPumpFacts {
        observed_at: nt_time_snapshot(),
        reply_cap: result.reply_cap,
        completed: result.completed,
        callback_suspended: result.callback_suspended,
        provider_wait_suspended: result.provider_wait_suspended(),
        lpc_wait_suspended: result.lpc_wait_suspended,
        scheduler_yielded: result.scheduler_yielded,
        source_work_yielded: result.service_wait_yield.is_some(),
    };
    let status = facts.is_return(current.reply_cap).then(|| {
        let offset = (&*core::ptr::addr_of!(ACTIVATIONS))
            .recipient(caller).expect("authenticated kernel job recipient").return_status_offset();
        core::ptr::read_volatile((channel.shared_va + offset) as *const u32)
    });
    (&mut *core::ptr::addr_of_mut!(ACTIVATIONS))
        .recipient_mut(caller)?
        .observe(attempt, *result, facts, status, current.reply_cap)?;
    if let Some(request) = result.provider_wait_request() {
        // No mechanism call or bank release separates observation, capture and retention.
        // Keep the lane Running and exclusive until owned runtime readiness admission.
        with_provider_process_manager(|pm| {
            let activations = &mut *core::ptr::addr_of_mut!(ACTIVATIONS);
            let capture = activations.capture_provider_wait(
                caller,
                pm,
                &*core::ptr::addr_of!(PROVIDER_WAIT_DOMAINS),
                &*core::ptr::addr_of!(COMPONENT_SUSPENSIONS),
                result.reply_cap,
                activations.recipient(caller)?.progress(),
                request,
            );
            activations
                .recipient_mut(caller)?
                .retain_provider_wait(request, capture)
        })?;
    }
    (&mut *core::ptr::addr_of_mut!(ACTIVATIONS))
        .recipient_mut(caller)?
        .finish_observation(caller)
}

/// Retry local completion recording from retained evidence only. This never repumps a stopped
/// component, rereads its shared bank, or repeats return-side cleanup after publication.
pub(crate) unsafe fn finish_observed_driver_entry_return(
    caller: KernelProviderCaller,
) -> Result<Option<KernelProviderCompletionReceipt>, u32> {
    if let Ok(receipt) = (&*core::ptr::addr_of!(ACTIVATIONS)).completion(caller) {
        return Ok(Some(receipt));
    }
    let Some(status) = (&*core::ptr::addr_of!(ACTIVATIONS))
        .recipient(caller)?
        .observed_return()
    else {
        return Ok(None);
    };
    if !crate::win32k_glue::retire_kernel_attach(caller) {
        return Err(nt_process::STATUS_INVALID_PARAMETER);
    }
    let shared = (&*core::ptr::addr_of!(COMPONENT_SUSPENSIONS))
        .peer_route(caller.dispatch().lane())
        .map_err(|_| nt_process::STATUS_INVALID_HANDLE)?
        .is_some();
    if shared {
        let (attempt, label) = with_provider_process_manager(|pm| {
            let activations = &mut *core::ptr::addr_of_mut!(ACTIVATIONS);
            let label = activations.recipient(caller)?.completion_label();
            let attempt = activations.begin_shared_completion(
                caller, pm,
                &*core::ptr::addr_of!(PROVIDER_WAIT_DOMAINS),
                &*core::ptr::addr_of!(COMPONENT_SUSPENSIONS), status,
            )?;
            Ok((attempt, label))
        })?;
        let receipt = finish_shared_return(attempt, label)?;
        crate::driver_launch::win32k_device_properties::retire_completed_transfers();
        return Ok(Some(receipt));
    }
    let receipt = with_provider_process_manager(|pm| {
        (&mut *core::ptr::addr_of_mut!(ACTIVATIONS)).record_completion(
            caller,
            pm,
            &*core::ptr::addr_of!(PROVIDER_WAIT_DOMAINS),
            &mut *core::ptr::addr_of_mut!(COMPONENT_SUSPENSIONS),
            status,
        )
    })?;
    crate::driver_launch::win32k_device_properties::retire_completed_transfers();
    Ok(Some(receipt))
}

/// The retained activation owns an entered attempt before any native query. No ProcessManager,
/// activation or lane reference crosses shared ingress's physical completion authentication.
unsafe fn finish_shared_return(
    attempt: nt_user_host::provider_kernel_activation::KernelProviderSharedCompletion,
    label: u64,
) -> Result<KernelProviderCompletionReceipt, u32> {
    let outcome = spawn_hosts::shared_ingress::owner::runtime::complete(
        attempt.route(), attempt.dispatch(), attempt.reply(), label,
    ).map_err(|_| nt_process::STATUS_INVALID_HANDLE);
    with_provider_process_manager(|pm| {
        (&mut *core::ptr::addr_of_mut!(ACTIVATIONS)).record_shared_completion(
            attempt, pm, &*core::ptr::addr_of!(COMPONENT_SUSPENSIONS), outcome,
        )
    })
}

/// Only the initiating kernel recipient acknowledges its retained result. The exact receipt and
/// both Ps references survive a failed acknowledgment; shared bytes are never read again here.
/// Its acknowledgment temporaries stay in this frame, not the readiness caller's (#703).
#[inline(never)]
unsafe fn accept_driver_entry_completion(
    receipt: KernelProviderCompletionReceipt,
) -> Result<KernelJobCompletion, u32> {
    with_provider_process_manager(|pm| {
        (&mut *core::ptr::addr_of_mut!(ACTIVATIONS))
            .acknowledge_completion_with_recipient(receipt, pm)
            .map(|(status, recipient)| KernelJobCompletion::new(status, recipient))
    })
}

static DELIVERY_ACTIVE: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
static DELIVERY_FAILURES: AtomicU64 = AtomicU64::new(0);

struct CompletionDeliveryPass {
    _message: crate::ipc_message::SavedMessageBuffer,
}

impl CompletionDeliveryPass {
    unsafe fn enter() -> Result<Self, u32> {
        if component_execution_is_busy() {
            return Err(nt_status::NtStatus::DEVICE_BUSY.raw() as u32);
        }
        Self::enter_observation()
    }

    /// Settling an already acknowledged result never enters a provider or resumes its lane.
    unsafe fn enter_observation() -> Result<Self, u32> {
        if DELIVERY_ACTIVE
                .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                .is_err()
        {
            return Err(nt_status::NtStatus::DEVICE_BUSY.raw() as u32);
        }
        Ok(Self {
            _message: crate::ipc_message::SavedMessageBuffer::capture(),
        })
    }

    unsafe fn deliver(&self, receipt: KernelProviderCompletionReceipt) -> Result<bool, u32> {
        if component_execution_is_busy() {
            return Err(nt_status::NtStatus::DEVICE_BUSY.raw() as u32);
        }
        let driver_entry = (&*core::ptr::addr_of!(ACTIVATIONS))
            .recipient(receipt.caller())?.is_driver_entry();
        if driver_entry && ((&*core::ptr::addr_of!(PENDING_WIN32K_BOOTSTRAP)).is_some()
            || (&*core::ptr::addr_of!(SETTLED_WIN32K_BOOTSTRAP)).is_some()) {
            return Err(nt_status::NtStatus::DEVICE_BUSY.raw() as u32);
        }
        // A failed acknowledged startup must still have a durable recipient slot.
        if driver_entry {
            (&mut *core::ptr::addr_of_mut!(FAILED_WIN32K_BOOTSTRAPS))
                .try_reserve(1).map_err(|_| nt_process::STATUS_INSUFFICIENT_RESOURCES)?;
        }
        // Cleanup of a failed DriverEntry needs no new execution. Successful delayed readiness
        // still requires the original live provider and idle physical lane before releasing refs.
        if (receipt.status() as i32) >= 0
            && driver_entry
            && !(&*core::ptr::addr_of!(ACTIVATIONS))
                .recipient(receipt.caller())?
                .can_initialize(receipt.caller())
        {
            return Err(nt_process::STATUS_INVALID_HANDLE);
        }
        initialize_accepted_completion(receipt)
    }
}

/// Acknowledge the exact completion and run its readiness. The ~21 KiB recipient and its
/// initialization result live only in this frame, after every admission check (#703).
#[inline(never)]
unsafe fn initialize_accepted_completion(
    receipt: KernelProviderCompletionReceipt,
) -> Result<bool, u32> {
    // Matched in place: the acknowledged completion is moved once, into its owner.
    let mut accepted = accept_driver_entry_completion(receipt);
    let completion = match &mut accepted {
        Ok(completion) => completion,
        Err(status) => return Err(*status),
    };
    // Neither an activation nor a Ps-manager borrow crosses readiness's nested IPC.
    match completion.initialize() {
        KernelJobInitialization::Complete(initialized) => Ok(initialized),
        KernelJobInitialization::Pending(parent) => {
            let Ok(completion) = accepted else { unreachable!() };
            *core::ptr::addr_of_mut!(PENDING_WIN32K_BOOTSTRAP) = Some(
                PendingWin32kBootstrap { receipt, completion, parent },
            );
            Err(nt_status::NtStatus::DEVICE_BUSY.raw() as u32)
        }
        KernelJobInitialization::Failed => {
            let Ok(completion) = accepted else { unreachable!() };
            (&mut *core::ptr::addr_of_mut!(FAILED_WIN32K_BOOTSTRAPS)).push(completion);
            Ok(false)
        }
    }
}

impl Drop for CompletionDeliveryPass {
    fn drop(&mut self) {
        DELIVERY_ACTIVE.store(false, Ordering::Release);
    }
}

fn report_deferred(receipt: KernelProviderCompletionReceipt, status: u32) {
    if DELIVERY_FAILURES.fetch_add(1, Ordering::Relaxed) < 16 {
        print_str(b"[kernel-bootstrap] completion retained provider=");
        print_u64(receipt.caller().owner().provider_domain);
        print_str(b" status=0x");
        print_hex(status);
        print_str(b"\n");
    }
}

/// Eager bootstrap uses exactly the same guarded delivery as the outer-loop retry boundary.
pub(crate) unsafe fn deliver_driver_entry_completion(
    receipt: KernelProviderCompletionReceipt,
) -> Result<bool, u32> {
    let _durable = allocator::enter_durable();
    match CompletionDeliveryPass::enter() {
        Ok(pass) => {
            let result = pass.deliver(receipt);
            if let Err(status) = result {
                if (&*core::ptr::addr_of!(PENDING_WIN32K_BOOTSTRAP)).as_ref()
                    .is_some_and(|pending| pending.receipt == receipt)
                {
                    return result;
                }
                report_deferred(receipt, status);
            }
            result
        }
        Err(status) => Err(status),
    }
}

/// Observe canonical retry demand without acquiring a delivery attempt or releasing references.
pub(super) unsafe fn has_ready_completions() -> bool {
    (&*core::ptr::addr_of!(ACTIVATIONS)).has_ready_completion() || terminal::has_ready()
        || pending_win32k_bootstrap_is_settled()
        || (&*core::ptr::addr_of!(SETTLED_WIN32K_BOOTSTRAP)).is_some()
}

unsafe fn pending_win32k_bootstrap_is_settled() -> bool {
    (&*core::ptr::addr_of!(PENDING_WIN32K_BOOTSTRAP)).as_ref().is_some_and(|pending| {
        !matches!(win32k_glue::resume_win32k_bootstrap_lane(pending.parent),
            win32k_glue::Win32kBootstrapStartup::Pending(_))
    })
}

/// The pending bootstrap resumes in its retained slot: a still-pending lane only replaces its
/// parent ticket, so the retained completion is moved once, when it leaves the slot (#703).
#[inline(never)]
unsafe fn redrive_pending_win32k_bootstrap(
    acknowledged: &mut impl FnMut(KernelProviderCompletionReceipt, bool),
) -> bool {
    if !pending_win32k_bootstrap_is_settled() { return false; }
    let slot = &mut *core::ptr::addr_of_mut!(PENDING_WIN32K_BOOTSTRAP);
    let Some(pending) = slot.as_mut() else { return false; };
    let receipt = pending.receipt;
    match KernelJobCompletion::resume_startup(pending.parent) {
        win32k_glue::Win32kBootstrapStartup::Ready => {
            *slot = None;
            acknowledged(receipt, true);
            true
        }
        win32k_glue::Win32kBootstrapStartup::Pending(parent) => {
            pending.parent = parent;
            false
        }
        win32k_glue::Win32kBootstrapStartup::Failed => {
            retire_failed_pending_bootstrap();
            acknowledged(receipt, false);
            true
        }
    }
}

/// Move a failed pending bootstrap's completion into the failed list, its durable owner.
#[inline(never)]
unsafe fn retire_failed_pending_bootstrap() {
    if let Some(pending) = (&mut *core::ptr::addr_of_mut!(PENDING_WIN32K_BOOTSTRAP)).take() {
        (&mut *core::ptr::addr_of_mut!(FAILED_WIN32K_BOOTSTRAPS)).push(pending.completion);
    }
}

/// An acknowledged DriverEntry result can become ready while its canonical parent is Running.
/// That busy lane blocks new provider execution, but cannot block delivery to its exact waiting
/// bootstrap consumer. Only already retained completion ownership is touched here.
pub(super) unsafe fn take_retained_bootstrap_result(
    target: KernelProviderCaller,
) -> Option<bool> {
    let _pass = CompletionDeliveryPass::enter_observation().ok()?;
    let _durable = allocator::enter_durable();
    if let Some((_, initialized)) =
        nt_user_host::bootstrap_receive::take_matching_bootstrap_completion(
            &mut *core::ptr::addr_of_mut!(SETTLED_WIN32K_BOOTSTRAP), &target)
    {
        return Some(initialized);
    }
    if (&*core::ptr::addr_of!(SETTLED_WIN32K_BOOTSTRAP)).is_some() {
        return None;
    }
    let mut result = None;
    redrive_pending_win32k_bootstrap(&mut |receipt, initialized| {
        if receipt.caller() == target {
            result = Some(initialized);
        } else {
            unsafe {
                *core::ptr::addr_of_mut!(SETTLED_WIN32K_BOOTSTRAP) =
                    Some((receipt.caller(), receipt, initialized));
            }
        }
    });
    result
}

/// Deliver retained kernel terminals and genuine Ready receipts, once per bounded pass.
/// Return acknowledged ownership progress, not DriverEntry success. Never invoke from a nested
/// pump timer hook or with handler/PM borrows alive: initialization belongs to the outer scheduler.
pub(super) unsafe fn redrive_ready_completions() -> bool {
    redrive_ready_completions_inner(None, |_, _| {})
}

/// Report only acknowledged deliveries, after initialization effects have returned. The observer
/// receives copied identity/result data, never a borrowed recipient or permission to replay it.
pub(super) unsafe fn redrive_ready_completions_observed(
    target: KernelProviderCaller,
    acknowledged: impl FnMut(KernelProviderCompletionReceipt, bool),
) -> bool {
    redrive_ready_completions_inner(Some(target), acknowledged)
}

unsafe fn redrive_ready_completions_inner(
    observed_target: Option<KernelProviderCaller>,
    mut acknowledged: impl FnMut(KernelProviderCompletionReceipt, bool),
) -> bool {
    if !has_ready_completions() {
        return false;
    }
    let Ok(pass) = CompletionDeliveryPass::enter() else {
        return false;
    };
    let _durable = allocator::enter_durable();
    let mut progressed = terminal::drain();
    if let Some(target) = observed_target {
        if let Some((receipt, initialized)) =
            nt_user_host::bootstrap_receive::take_matching_bootstrap_completion(
                &mut *core::ptr::addr_of_mut!(SETTLED_WIN32K_BOOTSTRAP), &target)
        {
            acknowledged(receipt, initialized);
            progressed = true;
        }
        progressed |= redrive_pending_win32k_bootstrap(&mut |receipt, initialized| {
            if receipt.caller() == target {
                acknowledged(receipt, initialized);
            } else {
                *core::ptr::addr_of_mut!(SETTLED_WIN32K_BOOTSTRAP) =
                    Some((receipt.caller(), receipt, initialized));
            }
        });
    } else if (&*core::ptr::addr_of!(SETTLED_WIN32K_BOOTSTRAP)).is_none() {
        progressed |= redrive_pending_win32k_bootstrap(&mut |receipt, initialized| {
            unsafe {
                *core::ptr::addr_of_mut!(SETTLED_WIN32K_BOOTSTRAP) =
                    Some((receipt.caller(), receipt, initialized));
            }
        });
    }
    // Terminal retirement can publish an older activation than the initial readiness probe.
    let mut cursor = (&*core::ptr::addr_of!(ACTIVATIONS)).completion_cursor();
    let Some(mut receipt) = (&*core::ptr::addr_of!(ACTIVATIONS)).next_ready_completion(&mut cursor)
    else {
        return progressed;
    };
    loop {
        let driver_entry = (&*core::ptr::addr_of!(ACTIVATIONS))
            .recipient(receipt.caller()).is_ok_and(KernelJobRecipient::is_driver_entry);
        match pass.deliver(receipt) {
            Err(status) => {
                if (&*core::ptr::addr_of!(PENDING_WIN32K_BOOTSTRAP)).as_ref()
                    .is_none_or(|pending| pending.receipt != receipt)
                    && !(driver_entry
                        && (&*core::ptr::addr_of!(SETTLED_WIN32K_BOOTSTRAP)).is_some())
                {
                    report_deferred(receipt, status);
                }
            }
            Ok(initialized) => {
                // Ok(false) still acknowledged the result and released the canonical Ps pair.
                progressed = true;
                if observed_target == Some(receipt.caller()) || !driver_entry {
                    acknowledged(receipt, initialized);
                } else if driver_entry {
                    // A runtime pass may acknowledge DriverEntry before its bootstrap
                    // consumer observes it. Keep that exact receipt and result for the
                    // observed pass; Executive results already own their Arc publication.
                    *core::ptr::addr_of_mut!(SETTLED_WIN32K_BOOTSTRAP) =
                        Some((receipt.caller(), receipt, initialized));
                }
            }
        }
        let Some(next) = (&*core::ptr::addr_of!(ACTIVATIONS)).next_ready_completion(&mut cursor)
        else {
            break;
        };
        receipt = next;
    }
    progressed
}
