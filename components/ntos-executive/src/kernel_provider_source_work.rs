//! A kernel job stopped on its own inline source terminal.
//!
//! A hosted syscall leaves such a stop at the root as a service-wait yield and its hosted
//! Reply owner resumes it. A kernel job has no hosted Reply, so its retained activation owns
//! the same yielded receive half: the runner lends the singleton publication, the ordinary
//! source Work delivers the terminal into the provider, and the job continues exactly once.

use super::*;
use nt_user_host::provider_kernel_pump::KernelSourceTerminal;
use nt_user_host::provider_kernel_activation::KernelProviderWaitCapture;
use nt_time::CoalescedRetryWake;
use spawn_hosts::shared_ingress::owner::runtime as ingress;

/// The lent publication and the exact parked service wait it was lent for.
#[must_use = "a parked kernel job retains its lent publication until it is resumed"]
pub(super) struct ParkedSourceWork {
    wait: win32k_glue::ServiceWaitYield,
    source: driver_launch::NestedIoctlKey,
    caller: KernelProviderCaller,
    page: win32k_glue::SharedResumeSnapshot,
}

/// A selected provider wait already settled its initial Win32k publication before the
/// service loop resumed it. Its exact capture and source Work, rather than a nonexistent
/// parent-page snapshot, own the next receive half.
#[derive(Clone, Copy)]
pub(super) struct ResumedSourceWork {
    caller: KernelProviderCaller,
    capture: KernelProviderWaitCapture,
    wait: win32k_glue::ServiceWaitYield,
    source: driver_launch::NestedIoctlKey,
}

impl ResumedSourceWork {
    pub(super) fn matches_candidate(
        self,
        capture: KernelProviderWaitCapture,
        wait: win32k_glue::ServiceWaitYield,
    ) -> bool {
        self.capture == capture && same_wait(self.wait, wait)
    }

    pub(super) fn matches(self, other: Self) -> bool {
        self.caller == other.caller
            && self.capture == other.capture
            && self.source == other.source
            && self.wait.route == other.wait.route
            && self.wait.dispatch == other.wait.dispatch
            && self.wait.reply == other.wait.reply
            && self.wait.token == other.wait.token
    }

    unsafe fn terminal(self) -> KernelSourceTerminal {
        exact_source_terminal(self.wait, self.source, self.caller)
    }
}

const RESUMED_RETRY_100NS: u64 = 1_600_000;
static RESUMED_WAKE: CoalescedRetryWake = CoalescedRetryWake::new();
static RESUMED_CURSOR: AtomicU64 = AtomicU64::new(0);

unsafe fn exact_source_terminal(
    wait: win32k_glue::ServiceWaitYield,
    source: driver_launch::NestedIoctlKey,
    caller: KernelProviderCaller,
) -> KernelSourceTerminal {
    match driver_launch::hosted_kernel_win32k_source_ioctl::kernel_job_source_work_page_ready(
        source, caller,
    ) {
        KernelSourceTerminal::Indeterminate => KernelSourceTerminal::Indeterminate,
        KernelSourceTerminal::Unacknowledged => KernelSourceTerminal::Unacknowledged,
        KernelSourceTerminal::Acknowledged => {
            match ingress::service_wait_resume_ready_exact(
                wait.route, wait.dispatch, wait.reply, wait.token,
            ) {
                Ok(true) => KernelSourceTerminal::Acknowledged,
                Ok(false) => KernelSourceTerminal::Unacknowledged,
                Err(_) => KernelSourceTerminal::Indeterminate,
            }
        }
    }
}

impl ParkedSourceWork {
    /// The source Work is the only authority for its terminal. As for a hosted service wait,
    /// the job may continue only once that Work's service Reply is acknowledged and the
    /// provider's next Call is retained; the continued receive half then ends the wait itself.
    pub(super) unsafe fn terminal(&self) -> KernelSourceTerminal {
        exact_source_terminal(self.wait, self.source, self.caller)
    }

    /// A long-parked job is visible at power-of-two passes; this never changes its state.
    pub(super) unsafe fn trace_waiting(&self, caller: KernelProviderCaller, passes: u64) {
        if passes >= 16 && passes.is_power_of_two() {
            trace_source_work(b"waiting", caller, self.wait, passes);
        }
    }
}

static SOURCE_WORK_TRACES: AtomicU64 = AtomicU64::new(0);

/// Bounded lifecycle evidence for one parked source-work stop. Read-only.
unsafe fn trace_source_work(
    stage: &[u8],
    caller: KernelProviderCaller,
    wait: win32k_glue::ServiceWaitYield,
    detail: u64,
) {
    trace_source_work_for(stage, caller, ps_target_tid(caller), wait, detail)
}

/// The Ps target's thread id, while the unfinished activation still retains its recipient.
unsafe fn ps_target_tid(caller: KernelProviderCaller) -> u64 {
    (&*core::ptr::addr_of!(ACTIVATIONS)).recipient(caller).ok()
        .and_then(KernelJobRecipient::ps_retirement)
        .map_or(0, |(_, target)| u64::from(target.thread().thread_id()))
}

unsafe fn trace_source_work_for(
    stage: &[u8],
    caller: KernelProviderCaller,
    tid: u64,
    wait: win32k_glue::ServiceWaitYield,
    detail: u64,
) {
    if SOURCE_WORK_TRACES.fetch_add(1, Ordering::Relaxed) >= 96 {
        return;
    }
    let terminal = match driver_launch::win32k_source_ioctl_inline_terminal(
        wait.route, wait.dispatch, wait.reply, wait.token,
    ) {
        None => 0,
        Some(KernelSourceTerminal::Unacknowledged) => 1,
        Some(KernelSourceTerminal::Acknowledged) => 2,
        Some(KernelSourceTerminal::Indeterminate) => 3,
    };
    print_str(b"[kernel-job-source-work] stage=");
    print_str(stage);
    print_str(b" dispatch/lane/lane-gen/epoch/reply/token/terminal/ps-tid/detail=");
    for value in [
        caller.owner().dispatch_id, u64::from(wait.dispatch.lane().index),
        wait.dispatch.lane().generation, wait.dispatch.epoch(), wait.reply, wait.token,
        terminal, tid, detail,
    ] {
        print_str(b"/");
        print_hex_u64(value);
    }
    print_str(b"\n");
}

/// The job's own service Call, while that Call is what suspends the job's lane.
pub(super) unsafe fn own_service_wait(
    caller: KernelProviderCaller,
) -> Option<win32k_glue::ServiceWaitYield> {
    let recipient = (&*core::ptr::addr_of!(ACTIVATIONS)).recipient(caller).ok()?;
    let channel = recipient.execution_channel(caller).ok()?;
    if authenticated_channel_caller(&channel) != Ok(caller) {
        return None;
    }
    let route = ingress::channel_route(&channel).ok().flatten()?;
    let dispatch = caller.dispatch();
    let (reply, token) = ingress::suspending_service_wait_identity(route, dispatch)?;
    Some(win32k_glue::ServiceWaitYield { route, dispatch, reply, token })
}

/// Whether a Ps retirement job awaits a source IOCTL that has no result yet, or the answer to
/// its announcement of a pending one. Only root work can finish either; a receive on the job's
/// lane would keep that work out.
pub(super) unsafe fn own_source_unfinished(caller: KernelProviderCaller) -> bool {
    (&*core::ptr::addr_of!(ACTIVATIONS)).recipient(caller)
        .is_ok_and(|recipient| recipient.ps_retirement().is_some())
        && own_service_wait(caller).is_some_and(|wait|
            driver_launch::hosted_kernel_win32k_source_ioctl::inline_source_unfinished(
                wait.route, wait.dispatch, wait.reply, wait.token)
            || crate::hosted_kernel_win32k_source_armed::unanswered(
                wait.route, wait.dispatch, wait.reply, wait.token))
}

/// Pump preflight without effects. A Ps retirement job whose own service Call is parked on a
/// ready, unacknowledged inline source terminal yields. A selected wait keeps its original
/// capture; the later admission binds the exact Work before another source step can run.
pub(crate) unsafe fn source_work_yield(
    channel: &spawn_hosts::PumpChannel,
) -> Option<win32k_glue::ServiceWaitYield> {
    let caller = channel.kernel_caller?;
    let recipient = (&*core::ptr::addr_of!(ACTIVATIONS)).recipient(caller).ok()?;
    if recipient.ps_retirement().is_none()
        || !recipient.matches(channel)
    {
        return None;
    }
    // An adopted service Call can change the canonical Reply inside this pump.
    let current = recipient.execution_channel(caller).ok()?;
    if authenticated_channel_caller(&current) != Ok(caller) {
        return None;
    }
    let route = ingress::channel_route(&current).ok().flatten()?;
    let dispatch = ingress::dispatch(route).ok()?;
    if dispatch != caller.dispatch() {
        return None;
    }
    let (reply, token) = ingress::parked_service_wait_identity(route, dispatch).ok().flatten()?;
    (driver_launch::win32k_source_ioctl_inline_terminal(route, dispatch, reply, token)
        == Some(KernelSourceTerminal::Unacknowledged))
        .then_some(win32k_glue::ServiceWaitYield { route, dispatch, reply, token })
}

/// Before a direct source step, authenticate the selected Ps frame against the unique Work
/// and its physical service wait. A captured Waiting frame has no owner for this receive.
pub(crate) unsafe fn selected_inline_source_wait(wait: win32k_glue::ServiceWaitYield) -> bool {
    if !driver_launch::hosted_kernel_win32k_source_ioctl::unowned_inline_source_work(
        wait.route, wait.dispatch, wait.reply, wait.token,
    ) { return false; }
    let activations = &*core::ptr::addr_of!(ACTIVATIONS);
    let lanes = &*core::ptr::addr_of!(COMPONENT_SUSPENSIONS);
    let mut cursor = 0;
    while let Some(caller) = activations.next_matching_recipient_after(cursor, |recipient|
        recipient.ps_retirement().is_some() && recipient.resumed_from_wait())
    {
        if caller.activation_id() <= cursor { break; }
        cursor = caller.activation_id();
        if caller.dispatch() != wait.dispatch { continue; }
        let Ok(recipient) = activations.recipient(caller) else { continue; };
        let Some(capture) = recipient.selected_wait_capture() else { continue; };
        let Ok(Some(frame)) = lanes.top(caller.dispatch().lane()) else { continue; };
        if frame.key != capture.key() || frame.owner != caller.owner()
            || !matches!(&frame.continuation, ComponentNativeContinuation::Kernel(selected)
                if *selected == capture)
            || !matches!(&frame.phase, nt_component_suspension::SuspensionPhase::Resuming { .. })
        { continue; }
        let Ok(channel) = recipient.execution_channel(caller) else { continue; };
        if !recipient.matches(&channel) || authenticated_channel_caller(&channel) != Ok(caller)
            || ingress::channel_route(&channel).ok().flatten() != Some(wait.route)
            || ingress::dispatch(wait.route).ok() != Some(wait.dispatch)
            || ingress::parked_service_wait_identity(wait.route, wait.dispatch).ok().flatten()
                != Some((wait.reply, wait.token))
        { continue; }
        return true;
    }
    false
}

/// Lend the publication of an observed source-work stop. A refusal has no effect: the stop
/// stays owned by its activation and is reported through the existing incomplete path.
pub(super) unsafe fn park(
    caller: KernelProviderCaller,
    publication: win32k_glue::KernelJobPublication,
) -> Result<ParkedSourceWork, u32> {
    // The Win32k page dispatch and the provider service wait have independent IDs. The
    // retained activation authenticates the wait; the checked page lend authenticates the
    // publication against the current physical page without equating those namespaces.
    let wait = (&*core::ptr::addr_of!(ACTIVATIONS))
        .recipient(caller)?
        .observation()
        .and_then(|pump| pump.service_wait_yield)
        .ok_or(nt_process::STATUS_INVALID_PARAMETER)?;
    let source = driver_launch::hosted_kernel_win32k_source_ioctl::bind_kernel_job_source_work(
        wait, caller,
    ).ok_or(nt_process::STATUS_INVALID_PARAMETER)?;
    let Some(page) = win32k_glue::park_kernel_job_publication(publication) else {
        if !driver_launch::hosted_kernel_win32k_source_ioctl::unbind_kernel_job_source_work(
            source, caller,
        ) {
            return Err(nt_process::STATUS_INVALID_PARAMETER);
        }
        return Err(nt_status::NtStatus::DEVICE_BUSY.raw() as u32);
    };
    trace_source_work(b"parked", caller, wait, 0);
    Ok(ParkedSourceWork { wait, source, caller, page })
}

pub(super) fn same_wait(a: win32k_glue::ServiceWaitYield, b: win32k_glue::ServiceWaitYield) -> bool {
    a.route == b.route && a.dispatch == b.dispatch
        && a.reply == b.reply && a.token == b.token
}

/// A selected wait owns this stop after the initial kernel-job publication was settled. Bind
/// its exact source Work before any root maintenance can advance the terminal. A refused bind
/// leaves the canonical selected stop and observation for the next bounded admission pass.
pub(crate) unsafe fn park_resumed(
    caller: KernelProviderCaller,
    capture: KernelProviderWaitCapture,
    result: spawn_hosts::PumpResult,
) -> Result<(), u32> {
    let wait = result.service_wait_yield.ok_or(nt_process::STATUS_INVALID_PARAMETER)?;
    let recipient = (&*core::ptr::addr_of!(ACTIVATIONS)).recipient(caller)?;
    if !recipient.resumed_source_candidate()
        .is_some_and(|(selected, observed)| selected == capture && same_wait(observed, wait))
    { return Err(nt_process::STATUS_INVALID_HANDLE); }
    // The selected stop is already retained. Publish retry demand before any admission that
    // can fail, so a temporarily invalid lane cannot strand this exact source owner.
    RESUMED_WAKE.publish(crate::monotonic_time_100ns().saturating_add(RESUMED_RETRY_100NS));
    with_provider_process_manager(|pm| {
        (&mut *core::ptr::addr_of_mut!(ACTIVATIONS)).validate_resumed_source_work(
            caller, pm,
            &*core::ptr::addr_of!(PROVIDER_WAIT_DOMAINS),
            &*core::ptr::addr_of!(COMPONENT_SUSPENSIONS), capture,
            wait.reply, wait.token,
        )
    })?;
    // The selected SourceWorkYielded state and exact observation already live in this row.
    // Keep them unchanged on a refused bind; the retry scan derives this same pair from it.
    let source = driver_launch::hosted_kernel_win32k_source_ioctl::bind_kernel_job_source_work(
        wait, caller,
    ).ok_or(nt_process::STATUS_INVALID_HANDLE)?;
    let owner = ResumedSourceWork { caller, capture, wait, source };
    if let Err(status) = (&mut *core::ptr::addr_of_mut!(ACTIVATIONS))
        .recipient_mut(caller)
        .and_then(|recipient| recipient.retain_resumed_source(owner))
    {
        if !driver_launch::hosted_kernel_win32k_source_ioctl::unbind_kernel_job_source_work(
            source, caller,
        ) { return Err(nt_process::STATUS_INVALID_HANDLE); }
        return Err(status);
    }
    trace_source_work(b"resumed-parked", caller, wait, capture.key().id);
    Ok(())
}

pub(crate) unsafe fn pending_resumed_wait(wait: win32k_glue::ServiceWaitYield) -> bool {
    (&*core::ptr::addr_of!(ACTIVATIONS))
        .next_matching_recipient_after(0, |recipient| recipient.resumed_source_candidate()
            .is_some_and(|(_, observed)| same_wait(observed, wait)))
        .is_some()
}

/// Bounded trace payload for a Ps activation on the source's exact dispatch. The physical
/// route and external Reply/token distinguish the selected owner from a coincident lane.
pub(crate) unsafe fn ps_source_frame_snapshot(
    wait: win32k_glue::ServiceWaitYield,
) -> [u64; 9] {
    let activations = &*core::ptr::addr_of!(ACTIVATIONS);
    let lanes = &*core::ptr::addr_of!(COMPONENT_SUSPENSIONS);
    let mut cursor = 0;
    while let Some(caller) = activations.next_matching_recipient_after(cursor, |recipient|
        recipient.ps_retirement().is_some())
    {
        if caller.activation_id() <= cursor { break; }
        cursor = caller.activation_id();
        if caller.dispatch() != wait.dispatch { continue; }
        let Ok(recipient) = activations.recipient(caller) else { continue; };
        let capture = recipient.selected_wait_capture();
        let frame_resuming = capture.is_some_and(|capture| {
            lanes.top(caller.dispatch().lane()).ok().flatten().is_some_and(|frame|
                frame.key == capture.key() && frame.owner == caller.owner()
                    && matches!(&frame.continuation, ComponentNativeContinuation::Kernel(selected)
                        if *selected == capture)
                    && matches!(&frame.phase,
                        nt_component_suspension::SuspensionPhase::Resuming { .. }))
        });
        let channel = recipient.execution_channel(caller).ok();
        let authenticated = channel.as_ref().is_some_and(|channel|
            recipient.matches(channel) && authenticated_channel_caller(channel) == Ok(caller));
        let route = channel.as_ref().and_then(|channel|
            ingress::channel_route(channel).ok().flatten());
        let identity = route.map(|route| route.identity());
        let physical = route.and_then(|route|
            ingress::parked_service_wait_identity(route, caller.dispatch()).ok().flatten());
        return [caller.activation_id(), u64::from(capture.is_some()),
            u64::from(frame_resuming), u64::from(authenticated),
            identity.map_or(0, |id| id.domain),
            identity.map_or(0, |id| id.domain_generation),
            identity.map_or(0, |id| id.executor),
            physical.map_or(0, |(reply, _)| reply),
            physical.map_or(0, |(_, token)| token)];
    }
    [0; 9]
}

unsafe fn has_resumed_work() -> bool {
    (&*core::ptr::addr_of!(ACTIVATIONS))
        .next_matching_recipient_after(0, |recipient| recipient.resumed_source().is_some()
            || recipient.resumed_source_candidate().is_some())
        .is_some()
}

pub(crate) unsafe fn resumed_next_deadline() -> Option<u64> {
    RESUMED_WAKE.next_deadline(has_resumed_work())
}

pub(crate) unsafe fn resumed_wake_due(now_100ns: u64) -> u64 {
    u64::from(RESUMED_WAKE.wake_due(now_100ns, has_resumed_work()))
}

/// Drive only a terminal whose exact source and physical Reply both acknowledged. The selected
/// wait remains Resuming; a continued return belongs to that frame, never the initial job.
unsafe fn resume_resumed(
    caller: KernelProviderCaller,
    owner: ResumedSourceWork,
) -> Result<Option<resume::DriverEntryWaitOutcome>, u32> {
    if owner.caller != caller || owner.terminal() != KernelSourceTerminal::Acknowledged {
        return Ok(None);
    }
    let scope = driver_launch::ComponentSchedulerScope::enter();
    let (channel, mut attempt, previous) = with_provider_process_manager(|pm| {
        let activations = &mut *core::ptr::addr_of_mut!(ACTIVATIONS);
        activations.validate_resumed_source_work(
            caller, pm,
            &*core::ptr::addr_of!(PROVIDER_WAIT_DOMAINS),
            &*core::ptr::addr_of!(COMPONENT_SUSPENSIONS), owner.capture,
            owner.wait.reply, owner.wait.token,
        )?;
        let recipient = activations.recipient_mut(caller)?;
        if !recipient.resumed_source().is_some_and(|retained| retained.matches(owner)) {
            return Err(nt_process::STATUS_INVALID_HANDLE);
        }
        recipient.begin_receive_after_source_work(caller, KernelSourceTerminal::Acknowledged)
    })?;
    let resume = Some(KernelResumeAuthority { capture: owner.capture, selection: None });
    if let Err(status) = with_provider_process_manager(|pm| {
        (&mut *core::ptr::addr_of_mut!(ACTIVATIONS)).validate_resumed_source_attempt(
            caller, pm,
            &*core::ptr::addr_of!(PROVIDER_WAIT_DOMAINS),
            &*core::ptr::addr_of!(COMPONENT_SUSPENSIONS), owner.capture,
            owner.wait.reply, owner.wait.token, &attempt,
        )
    }) {
        return Err(retain_driver_entry_uncertain(caller, attempt, channel, None, resume, status));
    }
    if let Err(status) = restore_ps_retirement_window(caller, &channel) {
        return Err(retain_driver_entry_uncertain(caller, attempt, channel, None, resume, status));
    }
    if let Err(status) = driver_launch::hosted_kernel_win32k_source_ioctl::retire_kernel_job_source_work(
        owner.source, caller,
    ) {
        return Err(retain_driver_entry_uncertain(caller, attempt, channel, None, resume, status));
    }
    if let Err(status) = (&mut *core::ptr::addr_of_mut!(ACTIVATIONS))
        .recipient_mut(caller)
        .and_then(|recipient| recipient.clear_resumed_source(owner))
    {
        return Err(retain_driver_entry_uncertain(caller, attempt, channel, None, resume, status));
    }
    trace_source_work(b"resumed-receive", caller, owner.wait, owner.capture.key().id);
    let result = match spawn_hosts::component_pump_continue_kernel_source_work(&channel, &previous) {
        Ok(result) => result,
        Err(status) => return Err(retain_driver_entry_uncertain(
            caller, attempt, channel, None, resume, status,
        )),
    };
    if result.provider_wait_capture_refusal.is_some() {
        return Err(retain_driver_entry_capture_refusal(caller, attempt, channel, result, resume));
    }
    if let Err(status) = observe_driver_entry_pump(&channel, &mut attempt, &result) {
        return Err(retain_driver_entry_uncertain(
            caller, attempt, channel, Some(result), resume, status,
        ));
    }
    match receive_driver_entry_yields(&scope, caller, Some(owner.capture), result, None)? {
        yield_retry::YieldsEnd::Received(result) =>
            resume::finish_stopped_wait(caller, owner.capture, result).map(Some),
        yield_retry::YieldsEnd::Retained => Ok(None),
    }
}

/// The retry index is never authority: each pass rereads the canonical recipient and exact
/// terminal, and a failed or uncertain owner remains retained rather than replaying the Call.
pub(crate) unsafe fn redrive_resumed_waits() -> bool {
    if ingress::running_lane().is_some() { return false; }
    let Some((attempt, now)) = RESUMED_WAKE.begin_redrive_with_clock(
        has_resumed_work(), crate::monotonic_time_100ns,
    ) else { return false; };
    let _ = attempt.retry_at(now.saturating_add(RESUMED_RETRY_100NS));
    let Some(caller) = (&*core::ptr::addr_of!(ACTIVATIONS)).next_matching_recipient_after(
        RESUMED_CURSOR.load(Ordering::Relaxed),
        |recipient| recipient.resumed_source().is_some()
            || recipient.resumed_source_candidate().is_some(),
    ) else { return false; };
    RESUMED_CURSOR.store(caller.activation_id(), Ordering::Relaxed);
    // The cursor is a scheduling hint, never authority. Read the canonical row again after
    // selection and before each effect; one owner per pass bounds root work and allocation.
    let recipient = match (&*core::ptr::addr_of!(ACTIVATIONS)).recipient(caller) {
        Ok(recipient) => recipient,
        Err(_) => return false,
    };
    if let Some((capture, wait)) = recipient.resumed_source_candidate() {
        let result = recipient.observation();
        return match result {
            Some(result) if result.service_wait_yield
                .is_some_and(|observed| same_wait(observed, wait)) => {
                match park_resumed(caller, capture, result) {
                    Ok(()) => true,
                    Err(status) => {
                        trace_source_work(b"resumed-bind-refused", caller, wait, status as u64);
                        false
                    }
                }
            }
            _ => false,
        };
    }
    let Some(owner) = recipient.resumed_source() else { return false; };
    match owner.terminal() {
        KernelSourceTerminal::Unacknowledged => false,
        KernelSourceTerminal::Indeterminate => {
            trace_source_work(b"resumed-indeterminate", caller, owner.wait, 0);
            false
        }
        KernelSourceTerminal::Acknowledged => match resume_resumed(caller, owner) {
            Ok(Some(resume::DriverEntryWaitOutcome::SourceWorkYielded(capture, result))) => {
                // The new yield retains its observed stop even if its exact Work cannot yet
                // bind. Its pending admission is selected again by this same cursor.
                match park_resumed(caller, capture, result) {
                    Ok(()) => true,
                    Err(status) => {
                        trace_source_work(b"resumed-repark-refused", caller, owner.wait, status as u64);
                        false
                    }
                }
            }
            Ok(Some(resume::DriverEntryWaitOutcome::WaitCaptured(_)
                | resume::DriverEntryWaitOutcome::Returned(_))) => true,
            Ok(Some(resume::DriverEntryWaitOutcome::Stopped(_)
                | resume::DriverEntryWaitOutcome::YieldRetained)) | Ok(None) => false,
            Err(status) => {
                trace_source_work(b"resumed-refused", caller, owner.wait, status as u64);
                false
            }
        },
    }
}

/// Continue the receive half once. The entry is claimed from the retained activation before
/// any restoration, so every later failure retains an uncertain pump and is never replayed.
/// `None` when a later scheduler service kept the lane held: the runner continues it.
pub(super) unsafe fn resume(
    caller: KernelProviderCaller,
    parked: ParkedSourceWork,
    publication: win32k_glue::KernelJobPublication,
) -> Result<Option<KernelJobOutcome>, u32> {
    if parked.caller != caller { return Err(nt_process::STATUS_INVALID_PARAMETER); }
    let scope = driver_launch::ComponentSchedulerScope::enter();
    let terminal = parked.terminal();
    // A recorded return retires the recipient; keep its target for the final trace line.
    let tid = ps_target_tid(caller);
    let (channel, attempt, previous) = with_provider_process_manager(|pm| {
        let activations = &mut *core::ptr::addr_of_mut!(ACTIVATIONS);
        // The continued receive half retires the acknowledged service token itself, so the
        // lane is still suspended here and only retained authority can be checked.
        activations.validate_retained(
            caller,
            pm,
            &*core::ptr::addr_of!(PROVIDER_WAIT_DOMAINS),
            &*core::ptr::addr_of!(COMPONENT_SUSPENSIONS),
        )?;
        activations
            .recipient_mut(caller)?
            .begin_receive_after_source_work(caller, terminal)
    })?;
    // The target's effective attachment first, then the job's own page over whatever the
    // terminal and any other owner published while it was lent.
    if let Err(status) = restore_ps_retirement_window(caller, &channel) {
        return Err(retain_driver_entry_uncertain(caller, attempt, channel, None, None, status));
    }
    if !win32k_glue::restore_kernel_job_publication(publication, parked.page) {
        return Err(retain_driver_entry_uncertain(
            caller, attempt, channel, None, None, nt_process::STATUS_INVALID_PARAMETER,
        ));
    }
    if let Err(status) = driver_launch::hosted_kernel_win32k_source_ioctl::retire_kernel_job_source_work(
        parked.source, caller,
    ) {
        return Err(retain_driver_entry_uncertain(caller, attempt, channel, None, None, status));
    }
    trace_source_work(b"resuming", caller, parked.wait, 0);
    let mut attempt = attempt;
    // No coordinator, recipient or process-manager borrow crosses this real Recv.
    let result = match spawn_hosts::component_pump_continue_kernel_source_work(&channel, &previous) {
        Ok(result) => result,
        Err(status) => {
            return Err(retain_driver_entry_uncertain(caller, attempt, channel, None, None, status));
        }
    };
    if result.provider_wait_capture_refusal.is_some() {
        return Err(retain_driver_entry_capture_refusal(caller, attempt, channel, result, None));
    }
    if let Err(status) = observe_driver_entry_pump(&channel, &mut attempt, &result) {
        return Err(retain_driver_entry_uncertain(
            caller, attempt, channel, Some(result), None, status,
        ));
    }
    let Some(outcome) = finish_entered_kernel_job(&scope, caller, result)? else {
        trace_source_work_for(b"yield-retained", caller, tid, parked.wait, 0);
        return Ok(None);
    };
    use nt_user_host::provider_kernel_wait::KernelProviderStoppedOutcome as Stop;
    let (stage, detail): (&[u8], u64) = match outcome.stop {
        Stop::Returned(status) => (b"returned", u64::from(status)),
        Stop::SourceWorkYielded => (b"yielded-again", 0),
        Stop::WaitCaptured(_) => (b"wait-captured", 0),
        _ => (b"stopped", 0),
    };
    trace_source_work_for(stage, caller, tid, parked.wait, detail);
    Ok(Some(outcome))
}

static STOP_TRACES: AtomicU64 = AtomicU64::new(0);

/// Bounded evidence for a kernel job that leaves its runner without a return. Read-only.
pub(super) unsafe fn trace_stop(caller: KernelProviderCaller, stage: &[u8], status: u32) {
    use nt_user_host::provider_kernel_wait::KernelProviderStoppedOutcome as Stop;
    if STOP_TRACES.fetch_add(1, Ordering::Relaxed) >= 32 {
        return;
    }
    let recipient = (&*core::ptr::addr_of!(ACTIVATIONS)).recipient(caller).ok();
    let stop: &[u8] = match recipient.map(KernelJobRecipient::stopped_outcome) {
        Some(Ok(Stop::Returned(_))) => b"returned",
        Some(Ok(Stop::WaitCaptured(_))) => b"wait-captured",
        Some(Ok(Stop::Walled)) => b"walled",
        Some(Ok(Stop::CallbackSuspended)) => b"callback-suspended",
        Some(Ok(Stop::LpcWaitSuspended)) => b"lpc-wait-suspended",
        Some(Ok(Stop::SourceWorkYielded)) => b"source-work-yielded",
        Some(Err(_)) => b"unobserved",
        None => b"no-recipient",
    };
    let pump = recipient.and_then(KernelJobRecipient::observation);
    // completed/callback/provider-wait/lpc/scheduler/service-wait/nested-restore/refusal
    let flags = pump.map_or(u64::MAX, |pump| {
        u64::from(pump.completed)
            | u64::from(pump.callback_suspended) << 1
            | u64::from(pump.provider_wait_suspended()) << 2
            | u64::from(pump.lpc_wait_suspended) << 3
            | u64::from(pump.scheduler_yielded) << 4
            | u64::from(pump.service_wait_yield.is_some()) << 5
            | u64::from(pump.nested_restore_yield.is_some()
                || pump.nested_restore_quarantined.is_some()) << 6
            | u64::from(pump.provider_wait_capture_refusal.is_some()) << 7
    });
    let lane = caller.dispatch().lane();
    let phase = match (&*core::ptr::addr_of!(COMPONENT_SUSPENSIONS)).phase(lane) {
        Ok(nt_component_suspension::LanePhase::Running) => 1,
        Ok(nt_component_suspension::LanePhase::Suspended) => 2,
        Ok(nt_component_suspension::LanePhase::NestedExecution(_)) => 3,
        Ok(nt_component_suspension::LanePhase::Idle) => 4,
        Ok(_) => 5,
        Err(_) => 0,
    };
    let (pi, tid) = recipient
        .and_then(KernelJobRecipient::ps_retirement)
        .map_or((0, 0), |(pi, target)| (u64::from(pi), u64::from(target.thread().thread_id())));
    print_str(b"[kernel-job-stop] stage=");
    print_str(stage);
    print_str(b" stop=");
    print_str(stop);
    print_str(b" status/pump-flags/wall-label/wall-ip/lane/lane-gen/lane-phase/dispatch/ps-pi/ps-tid=");
    for value in [
        u64::from(status), flags,
        pump.map_or(0, |pump| pump.wall_label), pump.map_or(0, |pump| pump.wall_ip),
        u64::from(lane.index), lane.generation, phase, caller.owner().dispatch_id, pi, tid,
    ] {
        print_str(b"/");
        print_hex_u64(value);
    }
    print_str(b"\n");
}
