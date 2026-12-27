//! Bounded IRQ/DPC scheduling between receive slices of a retained component invocation.

use super::*;

#[path = "hosted_pump_refusal.rs"]
mod refusal;
#[path = "hosted_service_continuation.rs"]
pub(super) mod service_continuation;
pub(crate) use service_continuation::{
    intercept as intercept_service_reply, take_reply as take_service_reply,
};

pub(crate) use service_continuation::drive as drive_kept_pumps;

static YIELDS: AtomicU64 = AtomicU64::new(0);

/// Root's scheduler service epoch. A member keeps its exact receive until root has serviced
/// the scheduler since the member yielded.
static ROOT_SCHEDULER_SERVICES: AtomicU64 = AtomicU64::new(0);

pub(crate) fn scheduler_service_epoch() -> u64 {
    ROOT_SCHEDULER_SERVICES.load(Ordering::Acquire)
}

/// Root completed a scheduler service for its parked provider turn.
pub(crate) fn note_root_scheduler_service() {
    ROOT_SCHEDULER_SERVICES.fetch_add(1, Ordering::Release);
}

#[derive(Clone, Copy)]
enum StartupKind { Source, Class }

fn trace_worker_startup_pump(
    kind: StartupKind,
    ordinal: Option<u64>,
    stage: u64,
    result: Option<&crate::spawn_hosts::PumpResult>,
) {
    let Some(ordinal) = ordinal else { return };
    static SOURCE_COUNT: AtomicU64 = AtomicU64::new(0);
    static CLASS_COUNT: AtomicU64 = AtomicU64::new(0);
    let count = match kind { StartupKind::Source => &SOURCE_COUNT, StartupKind::Class => &CLASS_COUNT };
    if count.fetch_add(1, Ordering::Relaxed) >= 48 { return; }
    let prefix: &[u8] = match kind {
        StartupKind::Source => b"[source-startup-pump] ordinal/stage/completed/status/flags/wall-label/receipt=",
        StartupKind::Class => b"[class-startup-pump] ordinal/stage/completed/status/flags/wall-label/receipt=",
    };
    print_str(prefix);
    print_u64(ordinal); print_str(b"/");
    print_u64(stage); print_str(b"/");
    if let Some(result) = result {
        let flags = u32::from(result.scheduler_yielded)
            | (u32::from(result.receive_yield().is_some()) << 1)
            | (u32::from(result.service_wait_yield.is_some()) << 2)
            | (u32::from(result.callback_suspended) << 3)
            | (u32::from(result.provider_wait_suspended()) << 4)
            | (u32::from(result.lpc_wait_suspended) << 5);
        print_u64(u64::from(result.completed)); print_str(b"/");
        print_hex(result.status as u32); print_str(b"/");
        print_hex(flags); print_str(b"/");
        print_u64(result.wall_label); print_str(b"/");
        print_u64(u64::from(result.startup_stack_receipt.is_some()));
    } else {
        print_str(b"pending");
    }
    print_str(b"\n");
}

pub(super) fn is_active() -> bool {
    crate::executor::local().scheduler_depth.load(Ordering::Acquire) != 0
}

/// The retained physical route owns this TCB cap. A failed request means the worker is no
/// longer runnable; the subsequent exact receive remains responsible for any completion.
#[track_caller]
pub(crate) fn handoff_exact_component_once(tcb: u64) -> bool {
    crate::serial_records::observe_root_yield(core::panic::Location::caller());
    sel4_rt::tcb_yield_to(tcb) == 0
}

/// Keeps PASSIVE work and projection retirement outside the entire component invocation.
/// IRQ isolation comes from the dedicated broker arenas, not a copy of an active request bank.
pub(crate) struct ComponentSchedulerScope {
    depth: u64,
}

impl ComponentSchedulerScope {
    pub(crate) fn enter() -> Self {
        Self {
            depth: crate::executor::local().scheduler_depth.fetch_add(1, Ordering::AcqRel) + 1,
        }
    }

    /// Caller has retained the exact yielded invocation before any scheduler effect. A kernel
    /// caller must also have claimed its canonical receive attempt and released coordinator borrows.
    /// A refusal names what is owed (#333): a refused park ran nothing, and a retained parent
    /// is still held, so the caller must unwind to its owner instead of receiving on that lane.
    pub(crate) unsafe fn service_irq_yield(
        &self, shared_va: u64,
    ) -> Result<scsi_srb_scheduler_service::SchedulerServiceSample, SchedulerServiceRefusal> {
        use scsi_srb_scheduler_service::{SchedulerServiceClock, SchedulerServicePhase};
        let mut clock = SchedulerServiceClock::new(crate::disk_census_ticks());
        let _message = crate::ipc_message::SavedMessageBuffer::capture();
        let _durable = crate::allocator::enter_durable();
        let Ok(mut parent) = crate::spawn_hosts::shared_ingress::owner::runtime::nested::park_current()
        else {
            return Err(SchedulerServiceRefusal::Park);
        };
        let yield_number = YIELDS.fetch_add(1, Ordering::Relaxed) + 1;
        clock.transition(SchedulerServicePhase::TimerWork, crate::disk_census_ticks());
        crate::dispatcher_bootstrap::request_receive_checkpoint();
        let timer_work = crate::dispatcher_bootstrap::service_hosted_timer_work();
        clock.transition(SchedulerServicePhase::IrqDrain, crate::disk_census_ticks());
        let irq_lines = drain_pending_hosted_irqs_snapshot();
        crate::arm_hosted_irq_retry_before_nested_receive();
        clock.transition(SchedulerServicePhase::DpcDrain, crate::disk_census_ticks());
        let dpcs = drain_hosted_driver_dpcs();
        // A background snapshot owner holding the reserve can otherwise progress only from the
        // outer loop, which this frame is keeping out. Drive it here, with the parent parked,
        // so a foreground registry write in this frame is never waiting on an owner that cannot
        // move (#412).
        let holder_scope = crate::outer_native_io::BackgroundHolderScope::YieldToOuter;
        if crate::driver_launch::mounted_native_background_holder_ready(holder_scope) {
            let _ = crate::driver_launch::service_mounted_native_background_holder(holder_scope);
        }
        clock.transition(SchedulerServicePhase::ReceivePrepare, crate::disk_census_ticks());
        // Nested exchanges may reconcile earlier requests before these effects publish new demand.
        crate::dispatcher_bootstrap::request_receive_checkpoint();
        crate::dispatcher_bootstrap::prepare_receive()
            .expect("bootstrap timer admission failed before retained receive");
        if yield_number <= 16 {
            // Report canonical demand after the actual receive checkpoint.
            let deadline = crate::dispatcher_bootstrap::next_deadline(crate::nt_time_snapshot());
            print_str(b"[component-scheduler] receive continuation bank=0x");
            print_hex64(shared_va);
            print_str(b" yield=");
            print_u64(yield_number);
            print_str(b" timer-work=");
            print_u64(timer_work);
            print_str(b" irq-lines=");
            print_u64(irq_lines);
            print_str(b" dpcs=");
            print_u64(dpcs);
            match deadline {
                Ok(Some((target, source))) => {
                    print_str(b" bootstrap-deadline=");
                    print_u64(target);
                    print_str(b" source=");
                    print_u64(source);
                }
                Ok(None) => print_str(b" bootstrap-deadline=none"),
                Err(status) => {
                    print_str(b" bootstrap-deadline-status=0x");
                    print_hex64(status as u64);
                }
            }
            print_str(b"\n");
        }
        clock.transition(SchedulerServicePhase::ParentRestore, crate::disk_census_ticks());
        if crate::spawn_hosts::shared_ingress::owner::runtime::nested::restore(&mut parent).is_err() {
            if let Some(parent) = parent {
                return Err(SchedulerServiceRefusal::ParentRetained(parent));
            }
        }
        Ok(clock.finish(crate::disk_census_ticks(), timer_work, irq_lines, dpcs))
    }
}

/// Why a scheduler service did not hand its lane back for receive.
#[must_use = "a retained parent is owed its restore before the lane may be received from"]
pub(crate) enum SchedulerServiceRefusal {
    /// The parent could not be parked; no timer, IRQ or DPC work ran.
    Park,
    /// The work ran but the parent's restore was refused. The move-only handle is the parent's
    /// only owner: a continuation keeps it as a ticket, and dropping it makes the root its owner.
    ParentRetained(crate::spawn_hosts::shared_ingress::owner::runtime::nested::ParkedParentHandle),
}

pub(crate) type SchedulerYieldStep = nt_component_suspension::SchedulerYieldStep<
    crate::spawn_hosts::shared_ingress::owner::runtime::nested::NestedRestoreTicket>;

/// The step a continuation owes after one scheduler service, taking ownership of any parent.
pub(crate) fn scheduler_yield_step(
    serviced: Result<scsi_srb_scheduler_service::SchedulerServiceSample, SchedulerServiceRefusal>,
) -> SchedulerYieldStep {
    use nt_component_suspension::SchedulerServiceEnd as End;
    SchedulerYieldStep::after_service(match serviced {
        Ok(_) => End::Restored,
        Err(SchedulerServiceRefusal::Park) => End::ParkRefused,
        Err(SchedulerServiceRefusal::ParentRetained(parent)) => End::ParentRetained(parent.into_ticket()),
    })
}

/// An autonomous child's exact ServiceAwait parent is a live owner wait until its leaf
/// deadline. Other retained service tails preserve their existing scheduling.
fn autonomous_parent_waiting(
    ticket: Option<crate::spawn_hosts::shared_ingress::owner::runtime::nested::NestedRestoreTicket>,
) -> bool {
    ticket.is_some_and(|ticket| unsafe {
        crate::spawn_hosts::autonomous_continuation_parent_current(ticket)
            && !crate::spawn_hosts::autonomous_continuation_parent_due(ticket)
    })
}

/// Drive only the dependency of this already-authenticated retained parent. The parent's
/// restore remains independently owned and is eligible only after the child shared retired.
unsafe fn redrive_autonomous_restore_dependency(
    ticket: crate::spawn_hosts::shared_ingress::owner::runtime::nested::NestedRestoreTicket,
) -> bool {
    use crate::spawn_hosts::shared_ingress::owner::runtime::nested;
    if crate::spawn_hosts::autonomous_continuation_parent_fenced(ticket) {
        return false;
    }
    if !crate::spawn_hosts::autonomous_continuation_parent_current(ticket) {
        return true;
    }
    if crate::spawn_hosts::autonomous_continuation_parent_due(ticket) {
        let _ = crate::spawn_hosts::redrive_autonomous_continuation(Some(ticket));
    }
    !crate::spawn_hosts::autonomous_continuation_parent_fenced(ticket)
        && nested::restore_ready_ticket(ticket)
}

/// Advance the autonomous calls below a kept pump's stopped parent, on root. The pump's own step
/// runs on a pool member, which may not resume them. Returns whether that step can run now: with
/// no such call left, or with a fenced one, which the step reports.
pub(crate) unsafe fn settle_chain_on_root(
    parent: Option<crate::spawn_hosts::shared_ingress::owner::runtime::nested::NestedRestoreTicket>,
) -> bool {
    let Some(ticket) = parent else { return true; };
    redrive_autonomous_restore_dependency(ticket)
        || crate::spawn_hosts::autonomous_continuation_parent_fenced(ticket)
}

/// The restore a stopped receive still owes, if its lane is held for a nested turn (#333).
pub(crate) fn owed_nested_restore(
    result: &crate::spawn_hosts::PumpResult,
) -> Option<SchedulerYieldStep> {
    SchedulerYieldStep::owed_restore(result.nested_restore_yield, result.nested_restore_quarantined)
}

/// Whether an owner may offer this step to a scheduling pass. An owed restore has its turn only
/// when it could be admitted: a pass that a refusal leaves unchanged counts as uncertain. A
/// parent that is fenced or gone gets its turn too, so that its owner learns of it.
pub(crate) unsafe fn scheduler_yield_turn(step: SchedulerYieldStep) -> bool {
    use crate::spawn_hosts::{self, shared_ingress::owner::runtime::nested};
    let SchedulerYieldStep::Restore(ticket) = step else { return step.retryable(); };
    if spawn_hosts::autonomous_continuation_parent_fenced(ticket) { return true; }
    if spawn_hosts::autonomous_continuation_parent_current(ticket) {
        return spawn_hosts::autonomous_continuation_parent_turn(ticket);
    }
    nested::restore_turn(ticket) || !nested::pending_ticket(ticket)
}

/// Retry the owed restore of a scheduler-yield continuation once. Only a proven no-effect
/// refusal stays retryable; an uncertain one is fenced and never replayed.
pub(crate) unsafe fn retry_scheduler_yield_restore(step: SchedulerYieldStep) -> SchedulerYieldStep {
    use crate::spawn_hosts::shared_ingress::owner::runtime::nested;
    use nt_component_suspension::RestoreRetry;
    step.retry_restore(|ticket| {
        if redrive_autonomous_restore_dependency(ticket) && nested::restore_pending_ticket(ticket).is_ok() {
            RestoreRetry::Restored
        } else if !crate::spawn_hosts::autonomous_continuation_parent_fenced(ticket)
            && nested::pending_ticket(ticket)
        {
            RestoreRetry::RefusedNoEffect
        } else {
            RestoreRetry::Uncertain
        }
    })
}

impl Drop for ComponentSchedulerScope {
    fn drop(&mut self) {
        let previous = crate::executor::local().scheduler_depth.fetch_sub(1, Ordering::AcqRel);
        assert_eq!(
            previous, self.depth,
            "component scheduler scope order violated"
        );
    }
}

/// A child step is already consumed when this row exists. It preserves every stage that may
/// refuse before the original receive, including the one-use inner restore receipt.
#[must_use = "retain this exact File pump continuation until receive or quarantine"]
pub(super) struct PendingChildWorkRestore {
    mode: PendingReceiveMode,
    result: crate::spawn_hosts::PumpResult,
    channel: crate::spawn_hosts::PumpChannel,
    dispatch: nt_component_suspension::LaneDispatchIdentity,
    caller: Option<nt_process::native_handle::NativeHandleCaller>,
    inner_ticket: Option<crate::spawn_hosts::shared_ingress::owner::runtime::nested::NestedRestoreTicket>,
    inner_restored: bool,
    inner_receipt: Option<crate::spawn_hosts::shared_ingress::owner::runtime::nested::ChildWorkParentRestored>,
    parent: Option<crate::spawn_hosts::shared_ingress::owner::runtime::nested::ParkedParentHandle>,
    outer_restored: bool,
    retryable: bool,
    /// The receive is ready only after root services the member's checkpoint.
    service_epoch: Option<u64>,
    /// This exact attempt stopped before its next receive because another lane
    /// owned execution. Parent restores already performed remain in this row.
    deferred_running: Option<DeferredRunningLane>,
}

/// A read-only causal witness for one child receive deferred by another running
/// dispatch. It never grants Reply or receive authority; the root must still
/// match the current physical START owner before driving that lane.
#[derive(Clone, Copy, Eq, PartialEq)]
pub(crate) struct DeferredRunningLane {
    route: nt_component_suspension::peer_registry::PeerRoute,
    dispatch: nt_component_suspension::LaneDispatchIdentity,
}

impl DeferredRunningLane {
    pub(crate) fn matches_current(
        self,
        running: &crate::spawn_hosts::shared_ingress::owner::runtime::RunningSnapshot,
    ) -> bool {
        running.route == Some(self.route)
            && running.dispatch == Some(self.dispatch)
            && running.lane == self.dispatch.lane()
            && running.quarantined == Some(false)
    }
}

unsafe fn other_running_lane(
    pending_route: nt_component_suspension::peer_registry::PeerRoute,
) -> Option<DeferredRunningLane> {
    let running = crate::spawn_hosts::shared_ingress::owner::runtime::hold_snapshot().running?;
    let route = running.route?;
    let dispatch = running.dispatch?;
    if route == pending_route || running.lane != dispatch.lane()
        || running.quarantined != Some(false)
    { return None; }
    Some(DeferredRunningLane { route, dispatch })
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum PendingReceiveMode {
    ChildWork,
    NestedRestore,
    /// The child receive has already run; only its retained scheduler receive may resume.
    SchedulerYield,
    /// That scheduler service ran but left the lane held: `inner_ticket` is owed its restore,
    /// then only the lane's receive continues. The service is never run twice (#333).
    SchedulerServiced,
}

impl PendingChildWorkRestore {
    fn awaits_root_service(&self) -> bool {
        self.service_epoch == Some(scheduler_service_epoch())
    }

    fn waiting_on_execution(&self) -> bool {
        if !self.retryable || !self.inner_restored || !self.outer_restored {
            return false;
        }
        self.channel.ingress_route.is_some_and(|route| unsafe {
            matches!(
                crate::spawn_hosts::shared_ingress::owner::runtime::receive_owner_for_retry(route),
                Ok(None)
            )
        })
    }

    /// The outer parent stays parked while this pump's own lane runs.
    fn own_lane_runs(&self) -> bool {
        unsafe {
            crate::spawn_hosts::shared_ingress::owner::runtime::running_lane()
                == Some(self.dispatch.lane())
        }
    }

    fn waiting_on_projection(&self) -> bool {
        if !self.retryable || !self.inner_restored
            || !self.outer_restored && !self.own_lane_runs()
        {
            return false;
        }
        // Parent tickets must restore first. Once restored, the physical projection's
        // owner alone may make this exact route/dispatch runnable again. Keep this
        // child out of the ready queue meanwhile, without consuming its Reply.
        self.channel.ingress_route.is_some_and(|route| unsafe {
            crate::driver_launch::driver_thread_projection::exact_projection_blocked(
                route, self.dispatch,
            )
        })
    }

    pub(super) fn retryable(&self) -> bool {
        self.retryable
    }

    /// The child's receive yielded for scheduler work while its lane keeps running. Only this
    /// continuation's own receive may collect that lane's next message: the root must drive it
    /// again and must never take an idle receive in its place.
    pub(super) fn scheduler_yield_pending(&self) -> bool {
        self.retryable && !self.awaits_root_service()
            && !self.waiting_on_projection() && !self.waiting_on_execution()
            && self.mode == PendingReceiveMode::SchedulerYield
    }
}

/// A component result remains owned by its physical parent on restore refusal. The retained
/// ticket is a selector only; `runtime::nested` continues to own the stopped TCB and Reply.
pub(crate) enum HostedPumpRestore {
    Restored(crate::spawn_hosts::PumpResult),
    Unattributed(crate::spawn_hosts::PumpResult),
    /// Physical Stop isolated the exact source, but its semantic dispatch and any parked
    /// parent are still owned here. No retry, restore, completion, or Reply is authorized.
    WallRetained {
        result: crate::spawn_hosts::PumpResult,
        parent: Option<crate::spawn_hosts::shared_ingress::owner::runtime::nested::ParkedParentHandle>,
        channel: crate::spawn_hosts::PumpChannel,
        route: Option<nt_component_suspension::peer_registry::PeerRoute>,
        caller: Option<nt_process::native_handle::NativeHandleCaller>,
    },
    /// The outer caller owns the stopped pump result and move-only outer physical parent while
    /// root executes one retained child. Neither parent is restored on this stack.
    ChildWorkReady {
        result: crate::spawn_hosts::PumpResult,
        parent: Option<crate::spawn_hosts::shared_ingress::owner::runtime::nested::ParkedParentHandle>,
        /// Admission refreshed the canonical Reply on this local channel. The caller's input
        /// channel is stale and cannot authorize a receive continuation.
        channel: crate::spawn_hosts::PumpChannel,
        dispatch: nt_component_suspension::LaneDispatchIdentity,
        caller: Option<nt_process::native_handle::NativeHandleCaller>,
    },
    /// A failed SEH settlement fences child entry and keeps both physical parents retained.
    ChildWorkQuarantined {
        result: crate::spawn_hosts::PumpResult,
        parent: Option<crate::spawn_hosts::shared_ingress::owner::runtime::nested::ParkedParentHandle>,
        channel: crate::spawn_hosts::PumpChannel,
        caller: Option<nt_process::native_handle::NativeHandleCaller>,
    },
    ChildWorkPending(PendingChildWorkRestore),
    Retained {
        result: crate::spawn_hosts::PumpResult,
        key: nt_component_suspension::NestedRestoreResultKey,
        ticket: crate::spawn_hosts::shared_ingress::owner::runtime::nested::NestedRestoreTicket,
        retryable: bool,
    },
    /// The parent was retained mid scheduler-yield. Unlike `Retained`, the pump is unfinished:
    /// its owner resumes it with [`resume_scheduler_yield`], which continues the lane's receive.
    SchedulerYieldRetained(PendingSchedulerYield),
    /// An ordinary File dispatch whose provider parked a service wait inside it (#420, #427 A).
    /// Its owner resumes it with [`resume_dispatch_wait`] once that wait's wake is acknowledged.
    ParkedDispatchWait(PendingDispatchWait),
    /// A File owner keeps the ACKed wait and any parked entry parent until the other running
    /// lane parks; only the exact wait may then resume before the held next Call is adopted.
    /// An invalid identity is retained with `retryable = false` for File-row quarantine.
    NestedAcknowledgedWait(PendingNestedAcknowledgedWait),
}

/// Read-only witness of the physical source held by a typed child-work continuation.
/// The scheduler authenticates the live route, dispatch and Reply again before native receive.
#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) struct ChildWorkPhysicalIdentity {
    pub(super) route: nt_component_suspension::peer_registry::PeerRoute,
    pub(super) dispatch: nt_component_suspension::LaneDispatchIdentity,
    pub(super) reply_cap: u64,
    pub(super) tcb: u64,
    pub(super) pml4: u64,
    pub(super) shared_va: u64,
}

/// What holds a retained continuation whose retry was refused with no effect (#658). A
/// read-only receipt: it names the blocker, and grants nothing.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum RetryRefusalOwner {
    /// A parent's nested restore ticket has not been restored yet.
    NestedTicket,
    /// Another dispatch owns execution: a lane is running, or the route has no receive owner.
    Execution,
    /// The exact physical projection holds the route.
    Projection,
    /// Another running lane deferred this receive.
    Lane,
    /// A parked service wait is not yet acknowledged.
    ServiceWait,
    /// The win32k page is busy.
    Page,
    /// The continuation is fenced; no retry can succeed.
    Unretryable,
    /// None of the above.
    Unclassified,
}

impl RetryRefusalOwner {
    pub(crate) const fn label(self) -> &'static [u8] {
        match self {
            Self::NestedTicket => b"nested-ticket",
            Self::Execution => b"execution",
            Self::Projection => b"projection",
            Self::Lane => b"lane",
            Self::ServiceWait => b"service-wait",
            Self::Page => b"page",
            Self::Unretryable => b"unretryable",
            Self::Unclassified => b"unclassified",
        }
    }
}

impl HostedPumpRestore {
    /// Copied diagnostic identity of the nested wait held by this continuation.
    pub(super) fn nested_wait_identity(&self) -> Option<crate::win32k_glue::ServiceWaitYield> {
        match self {
            Self::NestedAcknowledgedWait(pending) => Some(pending.wait),
            _ => None,
        }
    }

    /// A root-owned START may poll for its already held receive only while the saved
    /// channel and complete wait identity remain exact. The actual resume still
    /// owns all projection and service-wait effects.
    pub(super) unsafe fn ready_nested_acknowledged_wait(&self)
        -> Option<crate::win32k_glue::ServiceWaitYield> {
        use crate::spawn_hosts::shared_ingress::owner::runtime;
        let Self::NestedAcknowledgedWait(pending) = self else { return None; };
        let wait = pending.wait;
        let entered = &pending.entered;
        let saved = entered.result.service_wait_yield?;
        if !pending.retryable
            || entered.channel.reply_cap != wait.reply
            || saved.route != wait.route || saved.dispatch != wait.dispatch
            || saved.reply != wait.reply || saved.token != wait.token
            || entered.route != Some(wait.route)
            || entered.result.reply_cap != wait.reply
            || !entered.result.is_nested_acknowledged_wait_yield()
            || !entered.channel.caps.nested_acknowledged_wait_yield
            || runtime::channel_route(&entered.channel).ok() != Some(Some(wait.route))
            || runtime::acknowledged_service_wait_identity(wait.route, wait.dispatch)
                .ok().flatten() != Some((wait.reply, wait.token))
            || !entry_file_wait_current(&entered.channel, entered.parent.as_ref(), wait)
            || !pending.ready()
        {
            return None;
        }
        Some(wait)
    }

    /// What this continuation could run now, for the root's one-shot readiness observation: a
    /// ready restore's generation, or the wait whose provider already sent its next Call.
    pub(super) unsafe fn ready_identity(&self) -> Option<u64> {
        if let Some((ticket, _)) = self.ready_scheduler_restore() {
            return Some(ticket.trace_selector().1);
        }
        self.ready_service_wait().map(service_wait_identity)
    }

    /// Read-only receipt of a held service wait, for the root's report before it blocks:
    /// route, epoch, token, retryable, exact rows, phase, resumable, next Call held, its label.
    pub(super) unsafe fn held_wait_receipt(&self) -> Option<[u64; 9]> {
        use crate::spawn_hosts::shared_ingress::owner::runtime;
        let (wait, retryable) = match self {
            Self::NestedAcknowledgedWait(pending) => (pending.wait, pending.retryable),
            Self::ParkedDispatchWait(pending) => (pending.wait, true),
            _ => return None,
        };
        let witness = runtime::service_wait_page_holder_witness(
            wait.route, wait.dispatch, wait.reply, wait.token);
        let label = runtime::pending_route_snapshot(wait.route).ok().flatten()
            .map_or(0, |(_, info)| info >> 12);
        Some([wait.route.badge(), wait.dispatch.epoch(), wait.token, u64::from(retryable),
            witness.exact_rows, witness.phase, witness.can_resume.map_or(2, u64::from),
            witness.next_call.map_or(2, u64::from), label])
    }

    /// The saved service wait whose provider has already sent its next Call. The Call is held
    /// for this continuation's own receive, so no later event announces it.
    pub(super) unsafe fn ready_service_wait(&self) -> Option<crate::win32k_glue::ServiceWaitYield> {
        match self {
            Self::ParkedDispatchWait(pending) if pending.ready() => Some(pending.wait),
            _ => self.ready_nested_acknowledged_wait(),
        }
    }

    /// Bounded read-only receipt when a resumed queued callback returns an undrivable pump.
    /// The returned wait can differ from the wait whose ACK authorized this resume.
    pub(crate) fn trace_queued_callback_returned(&self, sequence: u64) {
        static COUNT: AtomicU64 = AtomicU64::new(0);
        let n = COUNT.fetch_add(1, Ordering::Relaxed) + 1;
        if n > 16 && !n.is_power_of_two() { return; }
        let (variant, held) = match self {
            Self::Restored(_) => (1, None),
            Self::Unattributed(_) => (2, None),
            Self::WallRetained { .. } => (3, None),
            Self::ChildWorkReady { .. } => (4, None),
            Self::ChildWorkQuarantined { .. } => (5, None),
            Self::ChildWorkPending(_) => (6, None),
            Self::Retained { .. } => (7, None),
            Self::SchedulerYieldRetained(_) => (8, None),
            Self::ParkedDispatchWait(pending) => (9, Some((&pending.entered, pending.wait))),
            Self::NestedAcknowledgedWait(pending) =>
                (10, Some((&pending.entered, pending.wait))),
        };
        print_str(b"[queued-callback-returned] sample/sequence/variant/saved-child-id/retry/awaits/owned-wait/held-route/epoch/lane/gen/reply/token/entry-route/channel-route/result-reply/channel-reply/saved-route/epoch/lane/gen/reply/token/result-flags/service-yield/nested-yield=");
        for value in [n, sequence, variant, u64::from(self.child_work_identity().is_some()),
            u64::from(self.retryable_continuation()), u64::from(self.awaiting_own_wake()),
            u64::from(self.retained_service_wait())] {
            print_u64(value); print_str(b"/");
        }
        if let Some((entered, wait)) = held {
            let result = &entered.result;
            let saved = result.service_wait_yield;
            let flags = u64::from(result.reply_cap != 0)
                | (u64::from(saved.is_some()) << 1)
                | (u64::from(result.nested_acknowledged_wait_yield) << 2)
                | (u64::from(result.receive_yield().is_some()) << 3)
                | (u64::from(result.maintenance_yield.is_some()) << 4)
                | (u64::from(result.nested_restore_yield.is_some()) << 5)
                | (u64::from(result.nested_child_work.is_some()) << 6)
                | (u64::from(result.nested_restore_quarantined.is_some()) << 7)
                | (u64::from(result.scheduler_yielded) << 8)
                | (u64::from(result.completed) << 9)
                | (u64::from(result.callback_suspended) << 10)
                | (u64::from(result.provider_wait_suspended()) << 11)
                | (u64::from(result.lpc_wait_suspended) << 12);
            for value in [wait.route.badge(), wait.dispatch.epoch(),
                u64::from(wait.dispatch.lane().index), wait.dispatch.lane().generation,
                wait.reply, wait.token,
                entered.route.map_or(0, |route| route.badge()),
                entered.channel.ingress_route.map_or(0, |route| route.badge()),
                result.reply_cap, entered.channel.reply_cap,
                saved.map_or(0, |saved| saved.route.badge()),
                saved.map_or(0, |saved| saved.dispatch.epoch()),
                saved.map_or(0, |saved| u64::from(saved.dispatch.lane().index)),
                saved.map_or(0, |saved| saved.dispatch.lane().generation),
                saved.map_or(0, |saved| saved.reply),
                saved.map_or(0, |saved| saved.token),
                flags, u64::from(result.is_service_wait_yield()),
                u64::from(result.is_nested_acknowledged_wait_yield())] {
                print_u64(value); print_str(b"/");
            }
        }
        print_str(b"\n");
        if let Self::ChildWorkPending(pending) = self {
            trace_child_pending_receipt(n, 3, 0, pending);
        }
    }

    /// Classify why a retry of this retained continuation was refused. Read-only.
    pub(crate) unsafe fn retry_refusal_owner(&self) -> RetryRefusalOwner {
        use crate::spawn_hosts::shared_ingress::owner::runtime;
        use RetryRefusalOwner as Owner;
        let lane_running = || runtime::running_lane().is_some();
        match self {
            Self::ChildWorkPending(pending) if !pending.retryable => Owner::Unretryable,
            Self::ChildWorkPending(pending)
                if !pending.inner_restored || !pending.outer_restored => Owner::NestedTicket,
            Self::ChildWorkPending(pending) if pending.waiting_on_execution() => Owner::Execution,
            Self::ChildWorkPending(pending) if pending.waiting_on_projection() => Owner::Projection,
            Self::ChildWorkPending(pending) if pending.deferred_running.is_some() => Owner::Lane,
            Self::SchedulerYieldRetained(pending) if !pending.retryable() => Owner::Unretryable,
            Self::SchedulerYieldRetained(pending) if pending.waiting_for_projection =>
                Owner::Projection,
            Self::SchedulerYieldRetained(pending) if pending.waiting_for_page => Owner::Page,
            Self::SchedulerYieldRetained(pending) if pending.lane_running() => Owner::Execution,
            Self::SchedulerYieldRetained(pending)
                if matches!(pending.entered.step, SchedulerYieldStep::Restore(_)) =>
                Owner::NestedTicket,
            Self::ParkedDispatchWait(pending) if !pending.ready() =>
                if lane_running() { Owner::Execution } else { Owner::ServiceWait },
            Self::NestedAcknowledgedWait(pending) if !pending.retryable => Owner::Unretryable,
            Self::NestedAcknowledgedWait(pending) if !pending.ready() =>
                if lane_running() { Owner::Execution } else { Owner::ServiceWait },
            Self::Retained { retryable: true, .. } => Owner::NestedTicket,
            Self::Retained { retryable: false, .. } | Self::ChildWorkQuarantined { .. }
            | Self::WallRetained { .. } =>
                Owner::Unretryable,
            _ => Owner::Unclassified,
        }
    }

    /// Read-only phase receipt for a retained START on the running lane. The caller
    /// bounds samples and checks the PnP START and lane generation; this receipt
    /// also records route, dispatch, and Reply for comparison with the running owner.
    /// Phase 1 owes root service; 2 owes inner restore; 3 owes outer restore; 4 has
    /// passed both restores but may still wait on projection or execution. It grants
    /// no restore authority.
    pub(crate) fn trace_running_start_nested_ticket(&self, sample: u64, irp: u64) {
        let Self::ChildWorkPending(pending) = self else { return; };
        let phase = if pending.awaits_root_service() { 1 }
            else if !pending.inner_restored { 2 }
            else if !pending.outer_restored { 3 }
            else { 4 };
        let inner = pending.inner_ticket.map(|ticket| ticket.trace_selector());
        let outer = pending.parent.as_ref().map(|parent| parent.ticket().trace_selector());
        print_str(b"[running-start-nested-ticket] sample/irp/phase/inner/outer/retry/route/dispatch/lane/gen/result-reply/channel-reply/inner-ticket-index/gen/outer-ticket-index/gen=");
        for value in [sample, irp, phase, u64::from(pending.inner_restored),
            u64::from(pending.outer_restored), u64::from(pending.retryable),
            pending.channel.ingress_route.map_or(0, |route| route.badge()),
            pending.dispatch.epoch(), u64::from(pending.dispatch.lane().index),
            pending.dispatch.lane().generation, pending.result.reply_cap,
            pending.channel.reply_cap,
            inner.map_or(0, |(index, _)| index as u64),
            inner.map_or(0, |(_, generation)| generation),
            outer.map_or(0, |(index, _)| index as u64),
            outer.map_or(0, |(_, generation)| generation)] {
            print_u64(value);
            print_str(b"/");
        }
        print_str(b"\n");
    }

    pub(crate) fn deferred_running_lane(&self) -> Option<DeferredRunningLane> {
        match self {
            Self::ChildWorkPending(pending) if pending.retryable => pending.deferred_running,
            _ => None,
        }
    }

    /// Diagnostic receipt only: the AddDevice owner supplies the before/after stage.
    /// It neither authenticates nor advances the retained child.
    pub(crate) fn trace_add_device_child_pending(&self, stage: u64) {
        let Self::ChildWorkPending(pending) = self else { return; };
        static BEFORE: AtomicU64 = AtomicU64::new(0);
        static AFTER: AtomicU64 = AtomicU64::new(0);
        let count = if stage == 1 { &BEFORE } else { &AFTER };
        let sample = count.fetch_add(1, Ordering::Relaxed) + 1;
        if sample > 16 && !sample.is_power_of_two() { return; }
        trace_child_pending_receipt(sample, stage, 0, pending);
    }

    pub(super) fn child_work_identity(&self) -> Option<ChildWorkPhysicalIdentity> {
        let (channel, dispatch, reply_cap, retained_wait) = match self {
            Self::ChildWorkReady { result, channel, dispatch, .. } =>
                (channel, *dispatch, result.reply_cap, None),
            Self::ChildWorkPending(pending) =>
                (&pending.channel, pending.dispatch, pending.result.reply_cap, None),
            Self::SchedulerYieldRetained(pending) =>
                (&pending.entered.channel, pending.dispatch?, pending.entered.result.reply_cap,
                    None),
            Self::ParkedDispatchWait(pending) =>
                (&pending.entered.channel, pending.wait.dispatch, pending.wait.reply,
                    Some((&pending.entered, pending.wait, false))),
            Self::NestedAcknowledgedWait(pending) if pending.retryable =>
                (&pending.entered.channel, pending.wait.dispatch, pending.wait.reply,
                    Some((&pending.entered, pending.wait, true))),
            _ => return None,
        };
        if reply_cap == 0 || channel.reply_cap != reply_cap { return None; }
        if let Some((entered, wait, nested)) = retained_wait {
            let result = &entered.result;
            let saved = result.service_wait_yield?;
            if entered.route != Some(wait.route)
                || channel.ingress_route != Some(wait.route)
                || result.reply_cap != wait.reply
                || saved.route != wait.route || saved.dispatch != wait.dispatch
                || saved.reply != wait.reply || saved.token != wait.token
                || if nested { !result.is_nested_acknowledged_wait_yield() }
                    else { !result.is_service_wait_yield() }
            { return None; }
        }
        Some(ChildWorkPhysicalIdentity {
            route: channel.ingress_route?, dispatch, reply_cap,
            tcb: channel.tcb, pml4: channel.pml4, shared_va: channel.shared_va,
        })
    }

    /// Observe a root-owned retained scheduler receive after any interim Call adoption.
    /// The maintenance row authenticates its own frame before accepting the returned channel.
    pub(crate) unsafe fn root_nested_receive_channel(
        &self,
        route: nt_component_suspension::peer_registry::PeerRoute,
        dispatch: nt_component_suspension::LaneDispatchIdentity,
    ) -> Option<(crate::spawn_hosts::PumpChannel,
        Option<crate::spawn_hosts::shared_ingress::owner::runtime::nested::NestedRestoreTicket>)> {
        use crate::spawn_hosts::shared_ingress::owner::runtime;
        let Self::SchedulerYieldRetained(pending) = self else { return None; };
        let channel = pending.entered.channel;
        let physical = self.child_work_identity()?;
        if !pending.retryable() || pending.entered.route != Some(route)
            || (physical.route, physical.dispatch) != (route, dispatch)
            || channel.caps.kind != crate::spawn_hosts::ReqKind::Syscall
            || channel.child_work_capable || channel.kernel_caller.is_some()
            || !channel.caps.hosted_receive_yield
            || pending.entered.parent.is_some() || pending.entered.caller.is_some()
            || runtime::channel_route(&channel).ok() != Some(Some(route))
            || runtime::dispatch(route).ok() != Some(dispatch)
            || runtime::current_reply(route).ok() != Some(physical.reply_cap)
        { return None; }
        let nested = match pending.entered.step {
            SchedulerYieldStep::Restore(ticket) => {
                if ticket.identity().route() != route || ticket.identity().dispatch() != dispatch
                    || !runtime::nested::ticket_matches_channel(ticket, route, physical.reply_cap)
                { return None; }
                Some(ticket)
            }
            SchedulerYieldStep::Service | SchedulerYieldStep::Receive => None,
            SchedulerYieldStep::Quarantined(_) => return None,
        };
        Some((channel, nested))
    }

    /// A root-page receive that has already returned may be the running lane's only driver.
    /// This proves the same typed retry admitted by resume_scheduler_yield_with_page.
    pub(crate) unsafe fn root_nested_running_receive_channel(
        &self,
        route: nt_component_suspension::peer_registry::PeerRoute,
        dispatch: nt_component_suspension::LaneDispatchIdentity,
    ) -> Option<crate::spawn_hosts::PumpChannel> {
        let Self::SchedulerYieldRetained(pending) = self else { return None; };
        if (pending.origin != SchedulerYieldOrigin::PostReceive && !pending.waiting_for_page)
            || pending.service_epoch.is_some()
        { return None; }
        let (channel, restore) = self.root_nested_receive_channel(route, dispatch)?;
        restore.is_none().then_some(channel)
    }

    /// The exact still-Parked service wait whose saved receive this continuation owns.
    /// This is a selector only: its owning row and the retained service owner must each
    /// authenticate the same wait again before any Reply.
    pub(super) unsafe fn parked_service_wait_for_owner(&self)
        -> Option<crate::win32k_glue::ServiceWaitYield>
    {
        use crate::spawn_hosts::shared_ingress::owner::runtime;
        let (entered, wait) = match self {
            Self::ParkedDispatchWait(pending) => (&pending.entered, pending.wait),
            Self::NestedAcknowledgedWait(pending) if pending.retryable =>
                (&pending.entered, pending.wait),
            _ => return None,
        };
        let physical = self.child_work_identity()?;
        if (physical.route, physical.dispatch, physical.reply_cap)
            != (wait.route, wait.dispatch, wait.reply)
            || runtime::channel_route(&entered.channel).ok() != Some(Some(wait.route))
            || runtime::parked_service_wait_identity(wait.route, wait.dispatch).ok().flatten()
                != Some((wait.reply, wait.token))
        {
            return None;
        }
        Some(wait)
    }

    /// The exact service receive half remains owned after Reply entry or ACK.
    /// This witness only permits selection of the retained semantic owner.
    pub(super) unsafe fn retained_service_wait_for_owner(&self)
        -> Option<crate::win32k_glue::ServiceWaitYield>
    {
        use crate::spawn_hosts::shared_ingress::owner::runtime;
        let (entered, wait) = match self {
            Self::ParkedDispatchWait(pending) => (&pending.entered, pending.wait),
            Self::NestedAcknowledgedWait(pending) if pending.retryable =>
                (&pending.entered, pending.wait),
            _ => return None,
        };
        let physical = self.child_work_identity()?;
        if (physical.route, physical.dispatch, physical.reply_cap)
            != (wait.route, wait.dispatch, wait.reply)
            || runtime::channel_route(&entered.channel).ok() != Some(Some(wait.route))
            || runtime::retained_service_wait_current_exact(
                wait.route, wait.dispatch, wait.reply, wait.token).ok() != Some(true)
        {
            return None;
        }
        Some(wait)
    }

    /// A candidate for matching a local Zw WaitWork row. This does not prove
    /// the copied wait still owns the child or its entry parent.
    pub(super) fn entry_file_wait_candidate(&self) -> Option<crate::win32k_glue::ServiceWaitYield> {
        let Self::NestedAcknowledgedWait(pending) = self else { return None; };
        pending.entered.channel.caps.entry_file_wait?;
        pending.entered.parent.as_ref()?;
        Some(pending.wait)
    }

    /// Exact retained entry-parent custody, including after Reply entry or ACK.
    /// Unlike the parked-only selector, this can only retain a root receive.
    pub(super) unsafe fn retained_entry_file_service_wait(&self)
        -> Option<(super::hosted_file_owners::EntryFileWaitOwner,
            crate::spawn_hosts::shared_ingress::owner::runtime::nested::NestedRestoreTicket,
            u64, crate::win32k_glue::ServiceWaitYield)>
    {
        use crate::spawn_hosts::shared_ingress::owner::runtime;
        let Self::NestedAcknowledgedWait(pending) = self else { return None; };
        if !pending.retryable { return None; }
        let entered = &pending.entered;
        let wait = pending.wait;
        let physical = self.child_work_identity()?;
        if !entered.channel.caps.nested_acknowledged_wait_yield
            || (physical.route, physical.dispatch, physical.reply_cap)
                != (wait.route, wait.dispatch, wait.reply)
            || runtime::channel_route(&entered.channel).ok() != Some(Some(wait.route))
        {
            return None;
        }
        let parent = entered.parent.as_ref()?;
        let owner = entered.channel.caps.entry_file_wait?.retained_child_owner(parent, wait)?;
        let ticket = parent.ticket();
        let parent_reply = runtime::nested::entry_file_parent_reply(ticket)?;
        Some((owner, ticket, parent_reply, wait))
    }

    /// The retained logical File entry parent and exact parked child wait.
    /// A generic physical wait does not carry this sealed File owner.
    pub(super) unsafe fn parked_entry_file_service_wait(&self)
        -> Option<(super::hosted_file_owners::EntryFileWaitOwner, crate::win32k_glue::ServiceWaitYield)>
    {
        let Self::NestedAcknowledgedWait(pending) = self else { return None; };
        let wait = self.parked_service_wait_for_owner()?;
        let entered = &pending.entered;
        if !entered.channel.caps.nested_acknowledged_wait_yield { return None; }
        let owner = entered.channel.caps.entry_file_wait?
            .parked_child_owner(entered.parent.as_ref()?, wait)?;
        Some((owner, wait))
    }

    /// Observe the exact already-entered scheduler restore retained by this physical owner.
    /// An autonomous ServiceAwait names its independent chain; other service tails keep their
    /// existing settlement path. This witness performs no retry.
    #[inline(never)]
    pub(super) unsafe fn retained_scheduler_restore(&self) -> Option<(
        crate::spawn_hosts::shared_ingress::owner::runtime::nested::NestedRestoreTicket,
        ChildWorkPhysicalIdentity,
    )> {
        use crate::spawn_hosts::shared_ingress::owner::runtime;
        let HostedPumpRestore::SchedulerYieldRetained(pending) = self else { return None; };
        let PendingSchedulerProgress::Restore(ticket) = pending.retry_progress()? else { return None; };
        let physical = self.child_work_identity()?;
        // The retained channel, not its copied numeric route, must authenticate the provider.
        if pending.entered.route != Some(physical.route)
            || runtime::channel_route(&pending.entered.channel).ok() != Some(Some(physical.route))
            || runtime::dispatch(physical.route).ok() != Some(physical.dispatch)
            || runtime::current_reply(physical.route).ok() != Some(physical.reply_cap)
            || ticket.identity().dispatch() != physical.dispatch
            || crate::spawn_hosts::autonomous_continuation_parent_fenced(ticket)
            || !(runtime::nested::restore_ready_ticket(ticket)
                || crate::spawn_hosts::autonomous_continuation_parent_current(ticket))
            || !runtime::nested::ticket_matches_channel(ticket, physical.route, physical.reply_cap)
        {
            return None;
        }
        Some((ticket, physical))
    }

    /// A due autonomous dependency may be selected by its exact File owner, but the
    /// actual restore is still refused until that child has shared retired.
    #[inline(never)]
    pub(super) unsafe fn ready_scheduler_restore(&self) -> Option<(
        crate::spawn_hosts::shared_ingress::owner::runtime::nested::NestedRestoreTicket,
        ChildWorkPhysicalIdentity,
    )> {
        use crate::spawn_hosts::shared_ingress::owner::runtime;
        let (ticket, physical) = self.retained_scheduler_restore()?;
        (runtime::nested::restore_ready_ticket(ticket)
            || crate::spawn_hosts::autonomous_continuation_parent_due(ticket))
            .then_some((ticket, physical))
    }

    /// A retained scheduler yield still owed root's scheduler service (#382 C'): its retry
    /// turn would only retain it again, so its owner waits for root's next service.
    pub(crate) fn awaits_root_service(&self) -> bool {
        match self {
            Self::SchedulerYieldRetained(pending) => pending.awaits_root_service(),
            Self::ChildWorkPending(pending) => pending.awaits_root_service(),
            _ => false,
        }
    }

    /// A retained continuation its owner may drive again with [`retry_child_work`], without
    /// selecting a new child.
    pub(crate) fn retryable_continuation(&self) -> bool {
        match self {
            Self::ChildWorkPending(pending) => pending.retryable(),
            Self::SchedulerYieldRetained(pending) => pending.retryable(),
            Self::ParkedDispatchWait(pending) => pending.ready(),
            Self::NestedAcknowledgedWait(pending) => pending.ready(),
            _ => false,
        }
    }

    /// A parked service or an exact physical projection hold is a live owner wait. Neither
    /// can become a File-row fence merely because this continuation cannot run yet.
    pub(crate) fn awaiting_own_wake(&self) -> bool {
        matches!(self, Self::ParkedDispatchWait(pending) if !pending.ready())
            || matches!(self, Self::NestedAcknowledgedWait(pending) if pending.retryable && !pending.ready())
            || matches!(self, Self::ChildWorkPending(pending)
                if pending.waiting_on_projection() || pending.waiting_on_execution())
            || autonomous_parent_waiting(self.chain_parent())
    }

    /// The stopped parent this continuation restores next. Autonomous calls served below it have
    /// to settle first.
    pub(crate) fn chain_parent(
        &self,
    ) -> Option<crate::spawn_hosts::shared_ingress::owner::runtime::nested::NestedRestoreTicket> {
        match self {
            Self::ChildWorkPending(pending) if !pending.inner_restored => pending.inner_ticket,
            Self::SchedulerYieldRetained(pending) => pending.entered.step.parent(),
            _ => None,
        }
    }

    /// A typed service wait still owns its receive half. Projection and execution waits use
    /// different fences even when they too await a physical wake.
    pub(crate) fn retained_service_wait(&self) -> bool {
        matches!(self, Self::ParkedDispatchWait(_))
            || matches!(self, Self::NestedAcknowledgedWait(pending) if pending.retryable)
    }

    /// The retained pump stopped at a scheduler yield while its lane still runs: only its own
    /// receive may collect that lane's next message.
    pub(super) fn scheduler_yield_pending(&self) -> bool {
        match self {
            Self::ChildWorkPending(pending) => pending.scheduler_yield_pending(),
            Self::SchedulerYieldRetained(pending) => pending.lane_running(),
            _ => false,
        }
    }

    /// Settle a pump for a caller that cannot keep a continuation (#333, #420). A finished
    /// result is returned; a refused outer restore defers the running lane's reply until that
    /// parent is restored. An unfinished pump is waited for at root level; under a lane it is
    /// fenced, driven to the end of its dispatch, and its caller gets an uncertain result.
    pub(super) unsafe fn legacy(self) -> crate::spawn_hosts::PumpResult {
        service_continuation::settle_without_step(self)
    }

    /// Whether an unfinished pump still holds a parked outer parent.
    fn has_outer_parent(&self) -> bool {
        match self {
            Self::ChildWorkReady { parent, .. } | Self::ChildWorkQuarantined { parent, .. }
            | Self::WallRetained { parent, .. } =>
                parent.is_some(),
            Self::ChildWorkPending(pending) => pending.parent.is_some(),
            Self::SchedulerYieldRetained(pending) => pending.entered.parent.is_some(),
            Self::ParkedDispatchWait(pending) => pending.entered.parent.is_some(),
            Self::NestedAcknowledgedWait(pending) => pending.entered.parent.is_some(),
            Self::Restored(_) | Self::Unattributed(_) | Self::Retained { .. } => false,
        }
    }

    /// The outer parent an unfinished pump still holds parked.
    fn take_outer_parent(
        &mut self,
    ) -> Option<crate::spawn_hosts::shared_ingress::owner::runtime::nested::ParkedParentHandle> {
        match self {
            Self::ChildWorkReady { parent, .. } | Self::ChildWorkQuarantined { parent, .. }
            | Self::WallRetained { parent, .. } =>
                parent.take(),
            Self::ChildWorkPending(pending) => {
                pending.outer_restored = true;
                pending.parent.take()
            }
            Self::SchedulerYieldRetained(pending) => pending.entered.parent.take(),
            Self::ParkedDispatchWait(pending) => pending.entered.parent.take(),
            Self::NestedAcknowledgedWait(pending) => pending.entered.parent.take(),
            Self::Restored(_) | Self::Unattributed(_) | Self::Retained { .. } => None,
        }
    }

    fn result(&self) -> crate::spawn_hosts::PumpResult {
        match self {
            Self::Restored(result) | Self::Unattributed(result)
            | Self::ChildWorkReady { result, .. } | Self::ChildWorkQuarantined { result, .. }
            | Self::WallRetained { result, .. }
            | Self::Retained { result, .. } => *result,
            Self::ChildWorkPending(pending) => pending.result,
            Self::SchedulerYieldRetained(pending) => pending.entered.result,
            Self::ParkedDispatchWait(pending) => pending.entered.result,
            Self::NestedAcknowledgedWait(pending) => pending.entered.result,
        }
    }
}

pub(super) unsafe fn hosted_component_pump_with_caller_retained(
    channel: &crate::spawn_hosts::PumpChannel,
    caller: nt_process::native_handle::NativeHandleCaller,
) -> HostedPumpRestore {
    hosted_component_pump_inner(channel, Some(caller), None)
}

/// Preserve the observed SCSI timeline while returning a typed suspended child-work result.
/// The File owner must retain the move-only parent and post-admission channel before any child
/// effect; the legacy observer remains for callers that cannot transfer this continuation.
pub(super) unsafe fn hosted_component_pump_observed_retained(
    channel: &crate::spawn_hosts::PumpChannel,
    caller: Option<nt_process::native_handle::NativeHandleCaller>,
    owner: &scsi_srb_pump_owner::ScsiSrbPumpOwnerClaim<'_, SCSI_SRB_PUMP_OWNER_SLOTS>,
) -> HostedPumpRestore {
    hosted_component_pump_inner(channel, caller, Some(owner))
}

/// Only a caller that retains its native invocation and exact physical parent may request an
/// intentional child handoff. The copied channel carries that authority through shared receive.
unsafe fn owned_child_work_channel(
    original: &crate::spawn_hosts::PumpChannel,
) -> Option<crate::spawn_hosts::PumpChannel> {
    use crate::spawn_hosts::shared_ingress::owner::runtime;
    let route = runtime::channel_route(original).ok()??;
    let source = runtime::physical_source(route).ok()?;
    if !matches!(source.domain, runtime::PhysicalDomain::Hosted(_))
        || !matches!(source.kind,
            runtime::PhysicalSourceKind::Primary
            | runtime::PhysicalSourceKind::DispatchWorker { .. })
        || source.tcb != original.tcb || source.pml4 != original.pml4
    {
        return None;
    }
    let reply = runtime::current_reply(route).ok()?;
    if reply == 0 { return None; }
    let mut channel = *original;
    channel.reply_cap = reply;
    channel.child_work_capable = true;
    Some(channel)
}

pub(super) unsafe fn hosted_component_pump_with_caller_child_work(
    channel: &crate::spawn_hosts::PumpChannel,
    caller: nt_process::native_handle::NativeHandleCaller,
) -> HostedPumpRestore {
    crate::driver_launch::trace_port_connect_handoff_probe(10, channel, 0);
    let Some(channel) = owned_child_work_channel(channel) else {
        crate::driver_launch::trace_port_connect_handoff_probe(11, channel, 0);
        return HostedPumpRestore::Unattributed(crate::spawn_hosts::PumpResult::refused(
            nt_process::STATUS_INVALID_HANDLE as i32, channel.reply_cap));
    };
    crate::driver_launch::trace_port_connect_handoff_probe(12, &channel, 1);
    hosted_component_pump_inner(&channel, Some(caller), None)
}

pub(super) unsafe fn hosted_component_pump_observed_child_work(
    channel: &crate::spawn_hosts::PumpChannel,
    caller: Option<nt_process::native_handle::NativeHandleCaller>,
    owner: &scsi_srb_pump_owner::ScsiSrbPumpOwnerClaim<'_, SCSI_SRB_PUMP_OWNER_SLOTS>,
) -> HostedPumpRestore {
    if caller.is_none() {
        return HostedPumpRestore::Unattributed(crate::spawn_hosts::PumpResult::refused(
            nt_process::STATUS_INVALID_HANDLE as i32, channel.reply_cap));
    }
    let Some(channel) = owned_child_work_channel(channel) else {
        return HostedPumpRestore::Unattributed(crate::spawn_hosts::PumpResult::refused(
            nt_process::STATUS_INVALID_HANDLE as i32, channel.reply_cap));
    };
    hosted_component_pump_inner(&channel, caller, Some(owner))
}

/// AddDevice has a move-only rollback/registry transaction and a retained PnP batch cursor.
/// Its caller must store every typed outcome before the root runs the selected child.
pub(super) unsafe fn hosted_component_pump_with_caller_add_device_child_work(
    channel: &crate::spawn_hosts::PumpChannel,
    caller: nt_process::native_handle::NativeHandleCaller,
) -> HostedPumpRestore {
    let Some(channel) = owned_child_work_channel(channel) else {
        return HostedPumpRestore::Unattributed(crate::spawn_hosts::PumpResult::refused(
            nt_process::STATUS_INVALID_HANDLE as i32, channel.reply_cap));
    };
    hosted_component_pump_inner(&channel, Some(caller), None)
}

/// Observe an external continuing-service owner before the child's scheduler scope
/// hides it. The File candidate was captured at dispatch entry; this receipt
/// does not establish that the child eventually parks or may transfer its wait.
#[cold]
#[inline(never)]
unsafe fn trace_external_wait_retainer(
    channel: &crate::spawn_hosts::PumpChannel,
    route: nt_component_suspension::peer_registry::PeerRoute,
    ticket: crate::spawn_hosts::shared_ingress::owner::runtime::nested::NestedRestoreTicket,
) {
    use crate::spawn_hosts::shared_ingress::owner::runtime;
    static PER_LANE: [AtomicU64; 64] = [const { AtomicU64::new(0) }; 64];
    let lane = route.identity().lane;
    let counter = &PER_LANE[usize::try_from(lane.index).unwrap_or(63).min(63)];
    let n = counter.fetch_add(1, Ordering::Relaxed) + 1;
    if n > 8 && !n.is_power_of_two() { return; }
    let Ok(dispatch) = runtime::dispatch(route) else { return; };
    let Ok(reply) = runtime::current_reply(route) else { return; };
    if reply == 0 { return; }
    let lane = dispatch.lane();
    print_str(b"[external-wait-retainer] n/child-route/endpoint/executor/lane/gen/epoch/entry-reply/current-reply=");
    for value in [n, route.badge(), route.endpoint(), route.identity().executor,
        u64::from(lane.index), lane.generation, dispatch.epoch(), channel.reply_cap, reply] {
        print_str(b"/"); print_u64(value);
    }
    print_str(b" file-candidate-at-entry=");
    if let Some(candidate) = channel.caps.entry_file_wait.as_ref() {
        let (row, irp) = candidate.trace_candidate();
        print_u64(row); print_str(b"/"); print_u64(irp);
    } else {
        print_str(b"unknown");
    }
    print_str(b" continuing-ticket=index/gen/route/endpoint/executor/lane/gen/epoch/scope/exact/reply/phase/restore/held/claimed/child/root-queued/service-await/intercept/drive/tail/settled");
    runtime::nested::print_file_wait_retainer_ticket(ticket);
    print_str(b"\n");
}

unsafe fn hosted_component_pump_inner(
    channel: &crate::spawn_hosts::PumpChannel,
    caller: Option<nt_process::native_handle::NativeHandleCaller>,
    observed_owner: Option<&scsi_srb_pump_owner::ScsiSrbPumpOwnerClaim<'_, SCSI_SRB_PUMP_OWNER_SLOTS>>,
) -> HostedPumpRestore {
    use crate::spawn_hosts::shared_ingress::owner::runtime;
    let mut channel = *channel;
    let mut timeline = observed_owner.map(|owner|
        scsi_srb_pump_owner::ScsiSrbPumpTimeline::new(owner, crate::disk_census_ticks()));
    let Ok(route) = runtime::channel_route(&channel) else {
        return refusal::refuse(refusal::Invariant::PhysicalIngressIdentity, &channel, None);
    };
    let parent = if channel.initial == crate::spawn_hosts::InitialAction::ReplyRequest {
        crate::driver_launch::trace_port_connect_handoff_probe(20, &channel, 0);
        // Every check up to admission is free of effects on the target: a refusal leaves its
        // retained Call, canonical Reply and request page exactly as they were.
        let Some(route) = route else {
            return refusal::refuse(refusal::Invariant::EnrolledSource, &channel, None);
        };
        let Ok(parent) = runtime::nested::park_current() else {
            return refusal::refuse(refusal::Invariant::NestedParentPark, &channel, None);
        };
        crate::driver_launch::trace_port_connect_handoff_probe(21, &channel, u64::from(parent.is_some()));
        crate::driver_launch::trace_port_connect_handoff_probe(22, &channel, route.endpoint());
        if let Err(refused) = runtime::admit_named(route) {
            return refusal::refuse(
                refusal::Invariant::DispatchAdmission(refused), &channel, parent);
        }
        crate::driver_launch::trace_port_connect_handoff_probe(23, &channel, route.endpoint());
        let Ok(reply) = runtime::current_reply(route) else {
            return refusal::refuse(
                refusal::Invariant::AdmittedCanonicalReply, &channel, parent);
        };
        channel.reply_cap = reply;
        crate::driver_launch::trace_port_connect_handoff_probe(24, &channel, channel.reply_cap);
        crate::driver_launch::trace_port_connect_pump_boundary(
            0, &channel, channel.reply_cap, 0,
        );
        parent
    } else {
        None
    };
    if let Some(timeline) = timeline.as_mut() {
        timeline.transition(scsi_srb_pump_owner::ScsiSrbPumpStage::Setup,
            crate::disk_census_ticks());
    }
    // Only a File dispatch entered at root level may leave a parked wait at the root: a
    // parked outer parent or a continuing service step is held by this very pump (#420).
    // The File row owns this invocation even when it entered at root: later inline work may
    // enclose its receive under another running lane. Keep that proof before narrowing the
    // root-only parked-wait capability.
    channel.caps.nested_acknowledged_wait_yield = channel.caps.parked_dispatch_yield;
    channel.caps.parked_dispatch_yield = nt_component_suspension::may_yield_at_root(
        channel.caps.nested_acknowledged_wait_yield,
        parent.is_some(),
        service_continuation::continuing_service(),
    );
    if channel.caps.nested_acknowledged_wait_yield && parent.is_none() {
        if let (Some(route), Some(ticket)) = (route, service_continuation::continuing_service_ticket()) {
            trace_external_wait_retainer(&channel, route, ticket);
        }
    }
    channel.caps.entry_file_wait = channel.caps.entry_file_wait.and_then(|owner| {
        if !channel.caps.nested_acknowledged_wait_yield { return None; }
        owner.bind(parent.as_ref()?, route?, channel.reply_cap)
    });
    let channel = &mut channel;
    // From here the dispatch is admitted but the component has not been entered. A refusal
    // leaves that dispatch fenced on its lane; its request is never published or replayed.
    let _registry_caller = match caller {
        Some(caller) => match crate::provider_registry_caller::Scope::enter(channel, caller) {
            Ok(scope) => Some(scope),
            Err(_) => {
                return refusal::refuse(refusal::Invariant::RegistryCaller, channel, parent);
            }
        },
        None => None,
    };
    if crate::driver_launch::driver_thread_projection::enter(channel, caller).is_err() {
        return refusal::refuse(refusal::Invariant::ThreadProjection, channel, parent);
    }
    let scope = ComponentSchedulerScope::enter();
    let startup_ordinal =
        crate::driver_launch::hosted_source_completion_lane::startup_expected(channel)
            .map(|words| words[0]);
    let class_startup_ordinal =
        crate::driver_launch::hosted_class_irp_lane::startup_expected(channel)
            .map(|words| words[0]);
    trace_worker_startup_pump(StartupKind::Source, startup_ordinal, 0, None);
    trace_worker_startup_pump(StartupKind::Class, class_startup_ordinal, 0, None);
    if let Some(timeline) = timeline.as_mut() {
        timeline.transition(scsi_srb_pump_owner::ScsiSrbPumpStage::ProviderPump,
            crate::disk_census_ticks());
    }
    crate::driver_launch::trace_port_connect_handoff_probe(25, channel, channel.reply_cap);
    let result = crate::spawn_hosts::component_pump(channel);
    crate::driver_launch::trace_port_connect_handoff_probe(26, channel, result.reply_cap);
    let result_flags = u64::from(result.completed)
        | (u64::from(result.scheduler_yielded) << 1)
        | (u64::from(matches!(result.nested_child_work,
            Some(crate::spawn_hosts::NestedChildWorkState::Ready(_)))) << 2)
        | (u64::from(matches!(result.nested_child_work,
            Some(crate::spawn_hosts::NestedChildWorkState::Quarantined(_)))) << 3)
        | (u64::from(result.nested_restore_yield.is_some()) << 4)
        | (u64::from(result.nested_restore_quarantined.is_some()) << 5)
        | (u64::from(result.wall_label != 0) << 6)
        | (u64::from(result.provider_wait_suspended()) << 7)
        | (u64::from(result.lpc_wait_suspended) << 8);
    crate::driver_launch::trace_port_connect_handoff_probe(27, channel, result_flags);
    trace_worker_startup_pump(StartupKind::Source, startup_ordinal, 1, Some(&result));
    trace_worker_startup_pump(StartupKind::Class, class_startup_ordinal, 1, Some(&result));
    drive_entered_pump(&scope, EnteredPump {
        channel: *channel, route, caller, parent, result,
        step: SchedulerYieldStep::Service, resume: ReceiveResume::SchedulerService,
        ordinals: (startup_ordinal, class_startup_ordinal),
    }, timeline, observed_owner, None)
}

/// A hosted pump whose component has been entered. It is the whole state the remainder of
/// the pump needs, so a pump retained mid scheduler-yield can continue exactly where it
/// stopped once its owner has restored the held lane (#333).
struct EnteredPump {
    channel: crate::spawn_hosts::PumpChannel,
    route: Option<nt_component_suspension::peer_registry::PeerRoute>,
    caller: Option<nt_process::native_handle::NativeHandleCaller>,
    /// The outer parent, still parked for the whole pump.
    parent: Option<crate::spawn_hosts::shared_ingress::owner::runtime::nested::ParkedParentHandle>,
    result: crate::spawn_hosts::PumpResult,
    /// `Receive` only when this yield's service already ran and restored its lane.
    step: SchedulerYieldStep,
    /// Which receive continues once `step` permits it.
    resume: ReceiveResume,
    ordinals: (Option<u64>, Option<u64>),
}

/// A retained pump stopped at one of two receive boundaries. Both owe the exact restore of
/// the parent in `step` before the lane's own receive continues.
#[derive(Clone, Copy, Eq, PartialEq)]
enum ReceiveResume {
    /// A scheduler yield: its service ran, or runs again if its park was refused.
    SchedulerService,
    /// A nested restore the shared receive could not complete; any reply deferred behind it
    /// is sent by the continuation before the receive.
    NestedRestore,
}

/// A pump retained mid scheduler-yield: the service could not hand its lane back, so neither
/// the lane's receive nor the outer parent's restore has run. Only its owner may drive it, with
/// [`resume_scheduler_yield`]; a retry of a mere restore would treat the yield as finished.
#[must_use = "keep the retained pump until its scheduler yield resumes or is fenced"]
pub(super) struct PendingSchedulerYield {
    entered: EnteredPump,
    dispatch: Option<nt_component_suspension::LaneDispatchIdentity>,
    origin: SchedulerYieldOrigin,
    waiting_for_projection: bool,
    /// The exact win32k page was busy before a root-owned receive. The scheduler service and
    /// nested parent restore are already consumed; retry only that same receive.
    waiting_for_page: bool,
    /// Root's scheduler-service epoch when a driver-turn member retained this yield owing
    /// root's service (#382 C'); its retry waits for the epoch to move. `None` when root
    /// retained it: nothing is owed, and its lane (possibly still running) needs the next
    /// turn to drive it (KVM 48287752356).
    service_epoch: Option<u64>,
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum SchedulerYieldOrigin {
    ServiceRefused,
    PostReceive,
    NestedRestore,
    /// The member's park entered an uncertain physical effect. Its exact pump and Reply stay
    /// in the owner, but no ticket exists that could authorize another service or receive.
    PhysicalParkRetained,
}

/// Observational continuation stage. The retained ticket is still owned by PendingSchedulerYield;
/// a different value means the owner made progress and may receive one more bounded drive.
#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) enum PendingSchedulerProgress {
    Service,
    Restore(crate::spawn_hosts::shared_ingress::owner::runtime::nested::NestedRestoreTicket),
}

impl PendingSchedulerYield {
    /// A driver-turn member's retained yield whose owed scheduler service root has not run
    /// since it was retained (#382 C'): retrying it could only retain it again.
    pub(crate) fn awaits_root_service(&self) -> bool {
        self.service_epoch == Some(scheduler_service_epoch())
    }
    pub(super) const fn retryable(&self) -> bool {
        !matches!(self.origin, SchedulerYieldOrigin::PhysicalParkRetained)
            && (self.entered.step.retryable() || self.waiting_for_projection || self.waiting_for_page)
    }
    /// Whether a retry could move this yield now; see [`scheduler_yield_turn`].
    pub(super) unsafe fn turn(&self) -> bool {
        self.retryable() && (!self.entered.step.retryable()
            || scheduler_yield_turn(self.entered.step))
    }
    pub(super) fn retry_progress(&self) -> Option<PendingSchedulerProgress> {
        if self.origin == SchedulerYieldOrigin::PhysicalParkRetained { return None; }
        if self.waiting_for_projection || self.waiting_for_page { return None; }
        match self.entered.step {
            SchedulerYieldStep::Service => Some(PendingSchedulerProgress::Service),
            SchedulerYieldStep::Restore(ticket) => Some(PendingSchedulerProgress::Restore(ticket)),
            SchedulerYieldStep::Receive | SchedulerYieldStep::Quarantined(_) => None,
        }
    }
    /// The park was refused, so the lane was never held and still executes.
    const fn lane_running(&self) -> bool {
        !matches!(self.origin, SchedulerYieldOrigin::PhysicalParkRetained)
            && matches!(self.entered.step, SchedulerYieldStep::Service)
            && !self.waiting_for_projection
    }
}

enum SchedulerReceiveIteration {
    Continue,
    Stop,
    Retained(PendingSchedulerYield),
}

/// Service one yielded scheduler checkpoint and continue only its receive half. The caller
/// keeps driving renewed yields exactly as before; this boundary owns no retry policy.
unsafe fn drive_scheduler_receive_once(
    scope: &ComponentSchedulerScope,
    entered: &mut EnteredPump,
    mut timeline: Option<&mut scsi_srb_pump_owner::ScsiSrbPumpTimeline<'_, SCSI_SRB_PUMP_OWNER_SLOTS>>,
    observed_owner: Option<&scsi_srb_pump_owner::ScsiSrbPumpOwnerClaim<'_, SCSI_SRB_PUMP_OWNER_SLOTS>>,
    mut root_page: Option<&mut crate::win32k_glue::RootMaintenanceReceivePage>,
) -> SchedulerReceiveIteration {
    use crate::spawn_hosts::shared_ingress::owner::runtime;
    let (startup_ordinal, class_startup_ordinal) = entered.ordinals;
    let root_dispatch = if root_page.is_some() {
        entered.route.and_then(|route| runtime::dispatch(route).ok())
    } else { None };
    let channel = &mut entered.channel;
    let result = &mut entered.result;
    let step = &mut entered.step;
    if !step.may_receive() {
        if let Some(timeline) = timeline.as_mut() {
            timeline.transition(scsi_srb_pump_owner::ScsiSrbPumpStage::SchedulerService,
                crate::disk_census_ticks());
        }
        trace_worker_startup_pump(StartupKind::Source, startup_ordinal, 2, Some(result));
        trace_worker_startup_pump(StartupKind::Class, class_startup_ordinal, 2, Some(result));
        // A driver-turn member never runs root's timer, IRQ or DPC work (#382 C').
        if crate::executor::on_turn_member() {
            return member_service_owed(EnteredPump {
                channel: *channel, route: entered.route, caller: entered.caller,
                parent: entered.parent.take(), result: *result, step: *step,
                resume: ReceiveResume::SchedulerService, ordinals: entered.ordinals,
            });
        }
        let serviced = scope.service_irq_yield(channel.shared_va);
        if let (Some(owner), Ok(sample)) = (observed_owner, serviced.as_ref()) {
            owner.record_scheduler_service(*sample);
        }
        *step = scheduler_yield_step(serviced);
        if !step.may_receive() {
            // The lane is held or was never serviced: receiving on it would block the root.
            let dispatch = entered.route.and_then(|route| runtime::dispatch(route).ok());
            // A root-page pump entered this service behind its own authenticated receive.
            // A refused park did not consume that receive's running-lane authority.
            let origin = if root_dispatch.is_some() && dispatch == root_dispatch
                && *step == SchedulerYieldStep::Service && result.reply_cap != 0
                && channel.reply_cap == result.reply_cap
                && entered.route.is_some_and(|route|
                    runtime::channel_route(channel).ok() == Some(Some(route))
                        && runtime::current_reply(route).ok() == Some(result.reply_cap))
            { SchedulerYieldOrigin::PostReceive }
            else { SchedulerYieldOrigin::ServiceRefused };
            return SchedulerReceiveIteration::Retained(PendingSchedulerYield {
                entered: EnteredPump {
                    channel: *channel, route: entered.route, caller: entered.caller,
                    parent: entered.parent.take(), result: *result, step: *step,
                    resume: ReceiveResume::SchedulerService, ordinals: entered.ordinals,
                },
                dispatch,
                origin,
                waiting_for_projection: false,
                waiting_for_page: false,
                service_epoch: None,
            });
        }
        trace_worker_startup_pump(StartupKind::Source, startup_ordinal, 3, Some(result));
        trace_worker_startup_pump(StartupKind::Class, class_startup_ordinal, 3, Some(result));
    }
    *step = SchedulerYieldStep::Service;
    // Root maintenance's win32k page remains parked while scheduler work runs. Reacquire it
    // only for the physical handoff/receive; that handoff may execute the provider.
    let page_scope = if let Some(page) = root_page.as_deref_mut() {
        match page.prepare_receive() {
            Ok(scope) => Some(scope),
            Err(crate::win32k_glue::RootMaintenancePageError::RefusedNoEffect) => {
                let dispatch = entered.route.and_then(|route| runtime::dispatch(route).ok());
                return SchedulerReceiveIteration::Retained(PendingSchedulerYield {
                    entered: EnteredPump {
                        channel: *channel, route: entered.route, caller: entered.caller,
                        parent: entered.parent.take(), result: *result, step: SchedulerYieldStep::Receive,
                        resume: ReceiveResume::SchedulerService, ordinals: entered.ordinals,
                    },
                    dispatch, origin: SchedulerYieldOrigin::PostReceive,
                    waiting_for_projection: false,
                    waiting_for_page: true,
                    service_epoch: None,
                });
            }
            Err(crate::win32k_glue::RootMaintenancePageError::Uncertain) => {
                refusal::retain_uncertain(refusal::Invariant::YieldedReceiveContinuation,
                    channel, result, entered.parent.is_some());
                return SchedulerReceiveIteration::Stop;
            }
        }
    } else { None };
    if entered.route.is_some() {
        let _ = handoff_exact_component_once(channel.tcb);
    }
    // The component has been entered. A lost Reply or receive continuation cannot be
    // repaired here: stop pumping and keep the result uncertain, never completed.
    if let Some(route) = entered.route {
        let Ok(reply) = runtime::current_reply(route) else {
            drop(page_scope);
            if let Some(page) = root_page.as_deref_mut() { let _ = page.park_active(); }
            refusal::retain_uncertain(
                refusal::Invariant::YieldedCanonicalReply, channel, result,
                entered.parent.is_some());
            return SchedulerReceiveIteration::Stop;
        };
        channel.reply_cap = reply;
    }
    if let Some(timeline) = timeline.as_mut() {
        timeline.transition(scsi_srb_pump_owner::ScsiSrbPumpStage::ReceiveContinuation,
            crate::disk_census_ticks());
    }
    let received = crate::spawn_hosts::component_pump_continue_receive_after_scheduler_service(
        channel, result)
    ;
    drop(page_scope);
    *result = match received {
        Ok(continued) => continued,
        Err(_) => {
            if let Some(page) = root_page.as_deref_mut() { let _ = page.park_active(); }
            refusal::retain_uncertain(
                refusal::Invariant::YieldedReceiveContinuation, channel, result,
                entered.parent.is_some());
            return SchedulerReceiveIteration::Stop;
        }
    };
    if root_page.as_deref_mut().is_some_and(|page| page.after_receive(result).is_err()) {
        refusal::retain_uncertain(refusal::Invariant::YieldedReceiveContinuation,
            channel, result, entered.parent.is_some());
        return SchedulerReceiveIteration::Stop;
    }
    if root_page.is_some() && !rebase_root_receive_reply(entered, root_dispatch) {
        refusal::retain_uncertain(refusal::Invariant::YieldedCanonicalReply,
            &entered.channel, &mut entered.result, entered.parent.is_some());
        return SchedulerReceiveIteration::Retained(PendingSchedulerYield {
            entered: EnteredPump {
                channel: entered.channel, route: entered.route, caller: entered.caller,
                parent: entered.parent.take(), result: entered.result, step: entered.step,
                resume: entered.resume, ordinals: entered.ordinals,
            },
            dispatch: root_dispatch, origin: SchedulerYieldOrigin::PhysicalParkRetained,
            waiting_for_projection: false, waiting_for_page: false, service_epoch: None,
        });
    }
    trace_worker_startup_pump(StartupKind::Source, startup_ordinal, 4, Some(&entered.result));
    trace_worker_startup_pump(StartupKind::Class, class_startup_ordinal, 4, Some(&entered.result));
    SchedulerReceiveIteration::Continue
}

/// Both root-page receive boundaries can adopt another Call. A renewed yield must carry
/// its authenticated Reply into the next service, page claim or retained owner.
unsafe fn rebase_root_receive_reply(
    entered: &mut EnteredPump,
    dispatch: Option<nt_component_suspension::LaneDispatchIdentity>,
) -> bool {
    use crate::spawn_hosts::shared_ingress::owner::runtime;
    if !entered.result.scheduler_yielded && entered.result.nested_restore_yield.is_none() {
        return true;
    }
    let (Some(route), Some(dispatch)) = (entered.route, dispatch) else { return false; };
    let reply = entered.result.reply_cap;
    if reply == 0 || runtime::channel_route(&entered.channel).ok() != Some(Some(route))
        || runtime::dispatch(route).ok() != Some(dispatch)
        || runtime::current_reply(route).ok() != Some(reply)
    { return false; }
    entered.channel.reply_cap = reply;
    true
}

/// A member's scheduler yield owes root's service. Park the running lane, if any, exactly as
/// the service would, so root can receive while the turn is retained; leave the timer, IRQ and
/// DPC work to root. The member keeps the exact restore ticket.
unsafe fn park_member_scheduler_service() -> (SchedulerYieldStep, SchedulerYieldOrigin) {
    use crate::spawn_hosts::shared_ingress::owner::runtime;
    use runtime::nested::ServiceParkOutcome;
    match runtime::nested::park_current_service() {
        // No lane runs: nothing is held, the service alone is owed.
        ServiceParkOutcome::NoRunningLane =>
            (SchedulerYieldStep::Service, SchedulerYieldOrigin::ServiceRefused),
        ServiceParkOutcome::Parked(parent) => match parent.into_scheduler_service_ticket() {
            Ok(ticket) =>
                (SchedulerYieldStep::Restore(ticket), SchedulerYieldOrigin::ServiceRefused),
            Err(ticket) =>
                (SchedulerYieldStep::Quarantined(ticket), SchedulerYieldOrigin::ServiceRefused),
        },
        // The park was refused before any effect: the lane still runs, the service is owed.
        ServiceParkOutcome::RefusedNoEffect(_) =>
            (SchedulerYieldStep::Service, SchedulerYieldOrigin::ServiceRefused),
        // No restore ticket exists for a physical effect that may already have happened.
        // Keep the complete entered pump in the owner, with no retry or receive authority.
        ServiceParkOutcome::Retained(_) =>
            (SchedulerYieldStep::Service, SchedulerYieldOrigin::PhysicalParkRetained),
    }
}

unsafe fn member_service_owed(mut entered: EnteredPump) -> SchedulerReceiveIteration {
    use crate::spawn_hosts::shared_ingress::owner::runtime;
    // A renewed receive may have adopted the provider's next Call after the previous wait
    // ACK. Refresh the member's channel only from that exact route's current Reply, before
    // parking its scheduler service; the returned continuation must retain the new binding.
    let dispatch = entered.route.and_then(|route| runtime::dispatch(route).ok());
    if let (Some(route), Some(_)) = (entered.route, dispatch) {
        if entered.channel.ingress_route == Some(route)
            && entered.result.reply_cap != 0
            && runtime::current_reply(route).ok() == Some(entered.result.reply_cap)
        {
            entered.channel.reply_cap = entered.result.reply_cap;
        }
    }
    let (step, origin) = park_member_scheduler_service();
    entered.step = step;
    SchedulerReceiveIteration::Retained(PendingSchedulerYield {
        entered,
        dispatch,
        origin,
        waiting_for_projection: false,
        waiting_for_page: false,
        service_epoch: if origin == SchedulerYieldOrigin::PhysicalParkRetained {
            None
        } else { Some(scheduler_service_epoch()) },
    })
}

unsafe fn drive_entered_pump(
    scope: &ComponentSchedulerScope,
    entered: EnteredPump,
    mut timeline: Option<scsi_srb_pump_owner::ScsiSrbPumpTimeline<'_, SCSI_SRB_PUMP_OWNER_SLOTS>>,
    observed_owner: Option<&scsi_srb_pump_owner::ScsiSrbPumpOwnerClaim<'_, SCSI_SRB_PUMP_OWNER_SLOTS>>,
    mut root_page: Option<&mut crate::win32k_glue::RootMaintenanceReceivePage>,
) -> HostedPumpRestore {
    use crate::spawn_hosts::shared_ingress::owner::runtime;
    let mut entered = entered;
    while entered.result.scheduler_yielded {
        match drive_scheduler_receive_once(scope, &mut entered, timeline.as_mut(), observed_owner,
            root_page.as_deref_mut()) {
            SchedulerReceiveIteration::Continue if entered.result.scheduler_yielded
                && entered.channel.child_work_capable =>
            {
                use crate::spawn_hosts::shared_ingress::owner::runtime;
                // The typed caller owns this entered pump and its parked parent. Give root
                // one turn before servicing a renewed yield, so other work can wake it.
                // Shared receive may have adopted a new Call: authenticate its Reply now.
                let dispatch = entered.route.and_then(|route| runtime::dispatch(route).ok());
                let reply = entered.route.and_then(|route| runtime::current_reply(route).ok());
                if dispatch.is_none() || reply != Some(entered.result.reply_cap)
                    || entered.result.reply_cap == 0
                {
                    refusal::retain_uncertain(refusal::Invariant::YieldedCanonicalReply,
                        &mut entered.channel, &mut entered.result, entered.parent.is_some());
                    break;
                }
                entered.channel.reply_cap = entered.result.reply_cap;
                return HostedPumpRestore::SchedulerYieldRetained(PendingSchedulerYield {
                    entered, dispatch, origin: SchedulerYieldOrigin::PostReceive,
                    waiting_for_projection: false,
                    waiting_for_page: false,
                    service_epoch: None,
                });
            }
            SchedulerReceiveIteration::Continue => {}
            SchedulerReceiveIteration::Stop => break,
            SchedulerReceiveIteration::Retained(pending) =>
                return HostedPumpRestore::SchedulerYieldRetained(pending),
        }
    }
    let EnteredPump { mut channel, route, caller, mut parent, mut result, mut step, resume: _, ordinals } =
        entered;
    let (startup_ordinal, class_startup_ordinal) = ordinals;
    let channel = &mut channel;
    if result.nested_acknowledged_wait_yield {
        let Some(wait) = result.service_wait_yield else {
            refusal::retain_uncertain(refusal::Invariant::YieldedReceiveContinuation,
                channel, &mut result, parent.is_some());
            return HostedPumpRestore::ChildWorkQuarantined {
                result, parent, channel: *channel, caller,
            };
        };
        let exact = nested_acknowledged_wait_exact(&result, channel, route, wait)
            && entry_file_wait_current(channel, parent.as_ref(), wait);
        if exact { channel.reply_cap = wait.reply; }
        let pending = PendingNestedAcknowledgedWait {
            entered: EnteredPump {
                channel: *channel, route, caller, parent, result, step,
                resume: ReceiveResume::SchedulerService, ordinals,
            },
            wait,
            retryable: exact,
        };
        trace_nested_ack_wait(b"enclosed", &pending, u64::from(exact), None);
        return if exact {
            HostedPumpRestore::NestedAcknowledgedWait(pending)
        } else {
            fence_nested_acknowledged_wait(pending)
        };
    }
    // A semantic service can park the worker's exact Call before shared receive sees the wait.
    // The File owner already retains this invocation; attach the authenticated wait to its
    // receive-only continuation instead of treating the unfinished result as a fault wall.
    if result.service_wait_deferred() && channel.caps.parked_dispatch_yield && parent.is_none()
        && !promote_parked_service_wait(channel, &mut result, route)
    {
        refusal::retain_uncertain(
            refusal::Invariant::YieldedReceiveContinuation, channel, &mut result, false);
    }
    // The provider parked a wait inside this File dispatch: leave the root loop running and
    // keep the receive half for the File owner (#420, #427 A).
    if let Some(wait) = result.service_wait_yield.filter(|wait|
        channel.caps.parked_dispatch_yield && parent.is_none() && route == Some(wait.route))
    {
        // Shared receive may have adopted a later Call than the entry channel remembers.
        // Only its still-parked typed wait can refresh the retained Reply; an uncertain
        // receive keeps the stale channel and fails the queue's exact selector.
        if result.is_service_wait_yield() && result.reply_cap == wait.reply
            && channel.ingress_route == Some(wait.route)
            && runtime::dispatch(wait.route).ok() == Some(wait.dispatch)
            && runtime::current_reply(wait.route).ok() == Some(wait.reply)
            && runtime::parked_service_wait_identity(wait.route, wait.dispatch).ok().flatten()
                == Some((wait.reply, wait.token))
        {
            channel.reply_cap = wait.reply;
        }
        return HostedPumpRestore::ParkedDispatchWait(PendingDispatchWait {
            entered: EnteredPump {
                channel: *channel, route, caller, parent, result, step,
                resume: ReceiveResume::SchedulerService, ordinals,
            },
            wait,
        });
    }
    match result.nested_child_work {
        Some(crate::spawn_hosts::NestedChildWorkState::Ready(yielded)) => {
            let dispatch = match route.and_then(|route| runtime::dispatch(route).ok()) {
                Some(dispatch) => dispatch,
                None => {
                    result.nested_child_work = Some(
                        crate::spawn_hosts::NestedChildWorkState::Quarantined(yielded));
                    fence_nested_child_parent(yielded.parent);
                    return HostedPumpRestore::ChildWorkQuarantined {
                        result, parent, channel: *channel, caller,
                    };
                }
            };
            let canonical_reply = match route.and_then(|route| runtime::current_reply(route).ok()) {
                Some(reply) if reply != 0 && reply == result.reply_cap => reply,
                _ => {
                    // The component may adopt a new shared Call while receiving. An unmatched
                    // snapshot cannot authorize the resumed receive or another child entry.
                    result.nested_child_work = Some(
                        crate::spawn_hosts::NestedChildWorkState::Quarantined(yielded));
                    fence_nested_child_parent(yielded.parent);
                    return HostedPumpRestore::ChildWorkQuarantined {
                        result, parent, channel: *channel, caller,
                    };
                }
            };
            channel.reply_cap = canonical_reply;
            crate::driver_launch::trace_port_connect_handoff_probe(50, channel, canonical_reply);
            return HostedPumpRestore::ChildWorkReady {
                result, parent, channel: *channel, dispatch, caller,
            };
        }
        Some(crate::spawn_hosts::NestedChildWorkState::Quarantined(yielded)) => {
            fence_nested_child_parent(yielded.parent);
            crate::driver_launch::trace_port_connect_handoff_probe(51, channel, result.reply_cap);
            return HostedPumpRestore::ChildWorkQuarantined { result, parent, channel: *channel, caller };
        }
        None => {}
    }
    if channel.child_work_capable
        && (result.nested_restore_yield.is_some() || result.nested_restore_quarantined.is_some())
    {
        let Some(route) = route else {
            return HostedPumpRestore::ChildWorkQuarantined {
                result, parent, channel: *channel, caller,
            };
        };
        let Ok(dispatch) = runtime::dispatch(route) else {
            return HostedPumpRestore::ChildWorkQuarantined {
                result, parent, channel: *channel, caller,
            };
        };
        let exact_reply = runtime::current_reply(route).ok() == Some(result.reply_cap);
        if exact_reply { channel.reply_cap = result.reply_cap; }
        let inner_ticket = result.nested_restore_yield.or(result.nested_restore_quarantined);
        crate::driver_launch::trace_port_connect_handoff_probe(52, channel, u64::from(exact_reply));
        let pending = PendingChildWorkRestore {
            mode: PendingReceiveMode::NestedRestore,
            result, channel: *channel, dispatch, caller, inner_ticket,
            inner_restored: false, inner_receipt: None,
            outer_restored: parent.is_none(), parent,
            retryable: exact_reply && result.nested_restore_yield.is_some(),
            service_epoch: None,
            deferred_running: None,
        };
        if !pending.retryable { trace_connect_child_restore(17, &pending); }
        return HostedPumpRestore::ChildWorkPending(pending);
    }
    if let Some(step) = owed_nested_restore(&result) {
        // The shared receive left its parent's restore owed (#333). The pump is unfinished:
        // its owner restores that exact parent, then continues the receive.
        // The receive may have adopted a later Call than the entry channel names. Only the
        // lane's current Reply may refresh it; the resume check fences a pump that disagrees.
        if result.reply_cap != 0
            && route.and_then(|route| runtime::current_reply(route).ok()) == Some(result.reply_cap)
        {
            channel.reply_cap = result.reply_cap;
        }
        let dispatch = route.and_then(|route| runtime::dispatch(route).ok());
        return HostedPumpRestore::SchedulerYieldRetained(PendingSchedulerYield {
            entered: EnteredPump {
                channel: *channel, route, caller, parent, result, step,
                resume: ReceiveResume::NestedRestore, ordinals,
            },
            dispatch,
            origin: SchedulerYieldOrigin::NestedRestore,
            waiting_for_projection: false,
            waiting_for_page: false,
            service_epoch: None,
        });
    }
    if result.completed {
        if let Some(timeline) = timeline.as_mut() {
            timeline.transition(scsi_srb_pump_owner::ScsiSrbPumpStage::Completion,
                crate::disk_census_ticks());
        }
        trace_worker_startup_pump(StartupKind::Source, startup_ordinal, 5, Some(&result));
        trace_worker_startup_pump(StartupKind::Class, class_startup_ordinal, 5, Some(&result));
        if authenticate_component_completion(channel, &result).is_err() {
            refusal::retain_uncertain(
                refusal::Invariant::CompletionAuthentication, channel, &mut result,
                parent.is_some());
        }
        trace_worker_startup_pump(StartupKind::Source, startup_ordinal, 6, Some(&result));
        trace_worker_startup_pump(StartupKind::Class, class_startup_ordinal, 6, Some(&result));
    }
    if result.wall_label != 0 && !result.completed {
        // The source was stopped by the shared ingress owner. A stopped TCB is not a
        // semantic cancellation receipt, so even an already parked parent stays here.
        return HostedPumpRestore::WallRetained {
            result, parent, channel: *channel, route, caller,
        };
    }
    trace_worker_startup_pump(StartupKind::Source, startup_ordinal, 7, Some(&result));
    trace_worker_startup_pump(StartupKind::Class, class_startup_ordinal, 7, Some(&result));
    if let Some(timeline) = timeline.as_mut() {
        timeline.transition(scsi_srb_pump_owner::ScsiSrbPumpStage::Restore,
            crate::disk_census_ticks());
    }
    let restore_key = parent.as_ref().and_then(|handle| runtime::nested::result_key(handle));
    if runtime::nested::restore(&mut parent).is_err() {
        crate::driver_launch::trace_port_connect_handoff_probe(54, channel, 0);
        // An impossible missing key is still a retained refusal. The physical row remains
        // discoverable in `runtime::nested`; never return an entered result as completed.
        // Without a key no continuation can own the row; the dropped handle hands it to root.
        let Some(key) = restore_key else {
            return HostedPumpRestore::Unattributed(result)
        };
        let Some(ticket) = runtime::nested::claim_refused(&mut parent) else {
            return HostedPumpRestore::Unattributed(result)
        };
        return HostedPumpRestore::Retained {
            result,
            key,
            ticket,
            retryable: runtime::nested::pending_ticket(ticket),
        };
    }
    trace_worker_startup_pump(StartupKind::Source, startup_ordinal, 8, Some(&result));
    trace_worker_startup_pump(StartupKind::Class, class_startup_ordinal, 8, Some(&result));
    crate::driver_launch::trace_port_connect_handoff_probe(53, channel, result.reply_cap);
    if let Some(timeline) = timeline {
        timeline.finish(crate::disk_census_ticks());
    }
    HostedPumpRestore::Restored(result)
}

/// Drive a pump retained mid scheduler-yield once. It reruns the service only when the service
/// never ran; after the owed restore it continues only this lane's own receive, then finishes
/// the pump as if it had never stopped. A refusal returns the same retained pump.
pub(super) unsafe fn resume_scheduler_yield(pending: PendingSchedulerYield) -> HostedPumpRestore {
    resume_scheduler_yield_with_page(pending, None)
}

unsafe fn resume_scheduler_yield_with_page(
    mut pending: PendingSchedulerYield,
    mut root_page: Option<&mut crate::win32k_glue::RootMaintenanceReceivePage>,
) -> HostedPumpRestore {
    use crate::spawn_hosts::shared_ingress::owner::runtime;
    if pending.origin == SchedulerYieldOrigin::PhysicalParkRetained {
        return HostedPumpRestore::SchedulerYieldRetained(pending);
    }
    if let SchedulerYieldStep::Restore(ticket) = pending.entered.step {
        if crate::spawn_hosts::autonomous_continuation_parent_fenced(ticket) {
            pending.entered.step = SchedulerYieldStep::Quarantined(ticket);
            return HostedPumpRestore::SchedulerYieldRetained(pending);
        }
        if crate::spawn_hosts::autonomous_continuation_parent_current(ticket) {
            let route = ticket.identity().route();
            if pending.entered.route != Some(route)
                || runtime::channel_route(&pending.entered.channel).ok() != Some(Some(route))
                || pending.dispatch != Some(ticket.identity().dispatch())
                || pending.entered.channel.reply_cap != pending.entered.result.reply_cap
                || !runtime::nested::ticket_matches_channel(ticket, route, pending.entered.result.reply_cap)
            {
                pending.entered.step = SchedulerYieldStep::Quarantined(ticket);
                return HostedPumpRestore::SchedulerYieldRetained(pending);
            }
            if !redrive_autonomous_restore_dependency(ticket) {
                if crate::spawn_hosts::autonomous_continuation_parent_fenced(ticket)
                    || !runtime::nested::pending_ticket(ticket)
                {
                    pending.entered.step = SchedulerYieldStep::Quarantined(ticket);
                }
                return HostedPumpRestore::SchedulerYieldRetained(pending);
            }
        }
    }
    // A post-receive turn may still own its own running lane: its next scheduler service
    // parks that lane before the receive. The old refused-service and nested-restore paths
    // have no such witness, and a foreign running lane always keeps this owner retained.
    if runtime::running_lane().is_some() {
        let same_running = if pending.origin == SchedulerYieldOrigin::PostReceive
            || pending.waiting_for_page {
            match (pending.dispatch, pending.entered.route, runtime::hold_snapshot().running) {
                (Some(dispatch), Some(route), Some(running)) => {
                    let reply = pending.entered.result.reply_cap;
                    running.lane == dispatch.lane()
                        && running.dispatch == Some(dispatch)
                        && running.route == Some(route)
                        && running.binding.is_some_and(|binding| binding.reply_object == reply)
                        && running.physical.is_some_and(|source| {
                            source.tcb == pending.entered.channel.tcb
                                && source.pml4 == pending.entered.channel.pml4
                                && runtime::physical_source(route).ok() == Some(source)
                        })
                        && running.quarantined == Some(false)
                        && reply != 0
                        && pending.entered.channel.reply_cap == reply
                        && runtime::current_reply(route).ok() == Some(reply)
                }
                _ => false,
            }
        } else {
            false
        };
        if !same_running {
            return HostedPumpRestore::SchedulerYieldRetained(pending);
        }
    }
    // Root's queued-callback park ran the service a member owes, or nothing has moved. A
    // root-retained yield owes nothing: its Service step is owed afresh by this turn.
    if crate::executor::on_turn_member() && pending.service_epoch.is_some() {
        if pending.awaits_root_service() {
            return HostedPumpRestore::SchedulerYieldRetained(pending);
        }
        if pending.entered.step == SchedulerYieldStep::Service {
            pending.entered.step = SchedulerYieldStep::Receive;
        }
    }
    pending.entered.step = retry_scheduler_yield_restore(pending.entered.step);
    if !matches!(pending.entered.step, SchedulerYieldStep::Service | SchedulerYieldStep::Receive) {
        return HostedPumpRestore::SchedulerYieldRetained(pending);
    }
    // A separate nested owner may still hold this exact provider's physical projection.
    // Its restore, not a second bind attempt, grants this receive continuation authority.
    if let (Some(route), Some(dispatch)) = (pending.entered.route, pending.dispatch) {
        if crate::driver_launch::driver_thread_projection::exact_projection_blocked(route, dispatch) {
            pending.waiting_for_projection = true;
            return HostedPumpRestore::SchedulerYieldRetained(pending);
        }
    }
    let PendingSchedulerYield { mut entered, dispatch, origin, waiting_for_projection,
        waiting_for_page: _, service_epoch: _ } = pending;
    // The lane runs again. It must still be the exact dispatch, caller and projection that
    // stopped; otherwise the receive is never taken and the result stays uncertain.
    let authentic = match entered.route {
        Some(route) => runtime::dispatch(route).ok() == dispatch && dispatch.is_some_and(|dispatch|
            entered.caller.is_none_or(|caller| crate::provider_registry_caller::resolve_retained(
                route, dispatch, entered.channel.pml4).ok() == Some(caller))),
        None => true,
    } && crate::driver_launch::driver_thread_projection::enter(&entered.channel, entered.caller).is_ok();
    if !authentic {
        refusal::retain_uncertain(refusal::Invariant::YieldedReceiveContinuation,
            &entered.channel, &mut entered.result, entered.parent.is_some());
    }
    let scope = ComponentSchedulerScope::enter();
    if authentic && entered.resume == ReceiveResume::NestedRestore {
        // The parent is restored: send any deferred reply and continue the same receive.
        let page_scope = if let Some(page) = root_page.as_deref_mut() {
            match page.prepare_receive() {
                Ok(scope) => Some(scope),
                Err(crate::win32k_glue::RootMaintenancePageError::RefusedNoEffect) => {
                    return HostedPumpRestore::SchedulerYieldRetained(PendingSchedulerYield {
                        entered, dispatch, origin, waiting_for_projection,
                        waiting_for_page: true,
                        service_epoch: None,
                    });
                }
                Err(crate::win32k_glue::RootMaintenancePageError::Uncertain) => {
                    return HostedPumpRestore::Unattributed(entered.result);
                }
            }
        } else { None };
        let received = crate::spawn_hosts::component_pump_continue_nested_restore_receive(
            &entered.channel, &entered.result)
        ;
        drop(page_scope);
        entered.result = match received {
            Ok(continued) => continued,
            Err(_) => {
                if let Some(page) = root_page.as_deref_mut() { let _ = page.park_active(); }
                let mut result = entered.result;
                refusal::retain_uncertain(refusal::Invariant::YieldedReceiveContinuation,
                    &entered.channel, &mut result, entered.parent.is_some());
                result.nested_restore_yield = None;
                return HostedPumpRestore::Unattributed(result);
            }
        };
        if root_page.as_deref_mut().is_some_and(|page|
            page.after_receive(&entered.result).is_err()) {
            refusal::retain_uncertain(refusal::Invariant::YieldedReceiveContinuation,
                &entered.channel, &mut entered.result, entered.parent.is_some());
            return HostedPumpRestore::Unattributed(entered.result);
        }
        if root_page.is_some() && !rebase_root_receive_reply(&mut entered, dispatch) {
            refusal::retain_uncertain(refusal::Invariant::YieldedCanonicalReply,
                &entered.channel, &mut entered.result, entered.parent.is_some());
            return HostedPumpRestore::Unattributed(entered.result);
        }
        entered.step = SchedulerYieldStep::Service;
        entered.resume = ReceiveResume::SchedulerService;
    }
    drive_entered_pump(&scope, entered, None, None, root_page)
}

/// An ordinary File dispatch stopped in its own parked service wait (#420, #427 A). The parked
/// Call, its Reply and the lane's suspension stay with the shared ingress owner; this keeps
/// the pump's receive half, which nothing but the acknowledged wake may continue.
#[must_use = "keep the parked dispatch until its wait's wake resumes it"]
pub(super) struct PendingDispatchWait {
    entered: EnteredPump,
    wait: crate::win32k_glue::ServiceWaitYield,
}

/// One number for an exact service wait. It changes with every new wait, never with a retry.
pub(super) fn service_wait_identity(wait: crate::win32k_glue::ServiceWaitYield) -> u64 {
    let route = wait.route.identity();
    [wait.route.badge(), wait.route.endpoint(), route.domain, route.domain_generation,
        route.executor, u64::from(route.lane.index), route.lane.generation,
        wait.dispatch.epoch(), wait.reply, wait.token]
        .into_iter().fold(0xcbf2_9ce4_8422_2325u64, |hash, value|
            (hash ^ value).wrapping_mul(0x100_0000_01b3))
}

/// A service wait reached within nested File receive work, retained before or after its ACK.
/// Unlike a root parked dispatch, this keeps the File owner's exact receive half and any
/// parked entry parent.
#[must_use = "keep the exact wait and enclosing parent until the receive can resume"]
pub(super) struct PendingNestedAcknowledgedWait {
    entered: EnteredPump,
    wait: crate::win32k_glue::ServiceWaitYield,
    retryable: bool,
}

/// The post-child and ordinary pump classifiers use the same physical service-wait witness.
/// A parked wait may transfer before its ACK; an ACK alone is also insufficient. The exact
/// lane, dispatch, Reply and token must still own the receive, with no replay of the Call.
unsafe fn nested_acknowledged_wait_exact(
    result: &crate::spawn_hosts::PumpResult,
    channel: &crate::spawn_hosts::PumpChannel,
    route: Option<nt_component_suspension::peer_registry::PeerRoute>,
    wait: crate::win32k_glue::ServiceWaitYield,
) -> bool {
    use crate::spawn_hosts::shared_ingress::owner::runtime;
    result.is_nested_acknowledged_wait_yield()
        && channel.caps.nested_acknowledged_wait_yield
        && route == Some(wait.route)
        && wait.reply == result.reply_cap
        && runtime::dispatch(wait.route).ok() == Some(wait.dispatch)
        && runtime::current_reply(wait.route).ok() == Some(wait.reply)
        && (runtime::parked_service_wait_identity(wait.route, wait.dispatch)
                .ok().flatten() == Some((wait.reply, wait.token))
            || runtime::acknowledged_service_wait_identity(wait.route, wait.dispatch)
                .ok().flatten() == Some((wait.reply, wait.token)))
}

/// A File entry-parent transfer keeps the real parent with the copied selector.
/// Legacy physical enclosed waits do not carry this additional selector.
unsafe fn entry_file_wait_current(
    channel: &crate::spawn_hosts::PumpChannel,
    parent: Option<&crate::spawn_hosts::shared_ingress::owner::runtime::nested::ParkedParentHandle>,
    wait: crate::win32k_glue::ServiceWaitYield,
) -> bool {
    channel.caps.entry_file_wait.is_none_or(|owner| {
        parent.is_some_and(|parent| owner.parent_is(parent.ticket()))
            && owner.current_child(wait.route, wait.dispatch)
    })
}

impl PendingNestedAcknowledgedWait {
    fn has_entry_file_wait(&self) -> bool {
        self.entered.channel.caps.entry_file_wait.is_some()
    }

    fn ready(&self) -> bool {
        use crate::spawn_hosts::shared_ingress::owner::runtime;
        let wait = self.wait;
        let running = unsafe { runtime::running_lane() };
        let decision = if !self.retryable || running.is_some() { None } else {
            Some(unsafe { runtime::service_wait_resume_ready_exact(
                wait.route, wait.dispatch, wait.reply, wait.token) })
        };
        let status = match decision { Some(Ok(true)) => 1, Some(Ok(false)) => 0,
            Some(Err(_)) => 2, None => 3 };
        let ready = status == 1;
        static PROBES: AtomicU64 = AtomicU64::new(0);
        let n = PROBES.fetch_add(1, Ordering::Relaxed) + 1;
        if n <= 32 || n.is_power_of_two() {
            trace_nested_ack_wait(b"ready", self, status, Some(running));
        }
        ready
    }
}

/// Copied, bounded receipts only. Neither this witness nor a Reply ACK selects a receive.
fn trace_nested_ack_wait(
    stage: &[u8], pending: &PendingNestedAcknowledgedWait, decision: u64,
    running: Option<Option<nt_component_suspension::LaneHandle>>,
) {
    use crate::spawn_hosts::shared_ingress::owner::runtime;
    static TRANSITIONS: AtomicU64 = AtomicU64::new(0);
    if running.is_none() {
        let n = TRANSITIONS.fetch_add(1, Ordering::Relaxed) + 1;
        if n > 64 && !n.is_power_of_two() { return; }
    }
    let wait = pending.wait;
    let witness = unsafe { runtime::service_wait_page_holder_witness(
        wait.route, wait.dispatch, wait.reply, wait.token,
    ) };
    print_str(b"[nested-ack-wait] stage="); print_str(stage);
    print_str(b" route/executor/lane/gen/epoch/reply/token/parent/retry/decision/running/rows/phase/resumable/next/readiness=");
    for value in [wait.route.badge(), wait.route.identity().executor,
        u64::from(wait.dispatch.lane().index), wait.dispatch.lane().generation,
        wait.dispatch.epoch(), wait.reply, wait.token,
        u64::from(pending.entered.parent.is_some()), u64::from(pending.retryable),
        decision, running.flatten().map_or(0, |lane| u64::from(lane.index) + 1),
        witness.exact_rows, witness.phase,
        witness.can_resume.map_or(2, u64::from),
        witness.next_call.map_or(2, u64::from),
        u64::from(witness.readiness as u8)] {
        print_str(b"/"); print_u64(value);
    }
    print_str(b"\n");
}

/// An identity refusal cannot become ready on a later wake. Keep the entered pump and its
/// physical parent in the retained owner; its File row fences on redrive, while a backend
/// ticket remains parked and is never selected for another effect.
unsafe fn fence_nested_acknowledged_wait(
    mut pending: PendingNestedAcknowledgedWait,
) -> HostedPumpRestore {
    pending.retryable = false;
    pending.entered.result.service_wait_yield = None;
    pending.entered.result.nested_acknowledged_wait_yield = false;
    refusal::retain_uncertain(refusal::Invariant::YieldedReceiveContinuation,
        &pending.entered.channel, &mut pending.entered.result,
        pending.entered.parent.is_some());
    HostedPumpRestore::NestedAcknowledgedWait(pending)
}

impl PendingDispatchWait {
    /// Read-only: the wake acknowledged the exact parked Call and the provider's next Call is
    /// retained, at a boundary where no lane runs.
    fn ready(&self) -> bool {
        use crate::spawn_hosts::shared_ingress::owner::runtime;
        let wait = self.wait;
        unsafe {
            runtime::running_lane().is_none()
                && matches!(runtime::service_wait_resume_ready_exact(
                    wait.route, wait.dispatch, wait.reply, wait.token), Ok(true))
        }
    }
}

/// Continue a parked File dispatch's receive half once, exactly where it yielded. Nothing is
/// sent again: the wake already replied the parked Call, and this receive collects the
/// provider's next Call. A stale identity is an uncertain result, never a replay.
pub(super) unsafe fn resume_dispatch_wait(pending: PendingDispatchWait) -> HostedPumpRestore {
    use crate::spawn_hosts::shared_ingress::owner::runtime;
    if !pending.ready() {
        return HostedPumpRestore::ParkedDispatchWait(pending);
    }
    let PendingDispatchWait { mut entered, wait } = pending;
    let authentic = runtime::dispatch(wait.route).ok() == Some(wait.dispatch)
        && entered.caller.is_none_or(|caller| crate::provider_registry_caller::resolve_retained(
            wait.route, wait.dispatch, entered.channel.pml4).ok() == Some(caller))
        && crate::driver_launch::driver_thread_projection::enter(
            &entered.channel, entered.caller).is_ok();
    let scope = ComponentSchedulerScope::enter();
    entered.channel.reply_cap = wait.reply;
    let previous = entered.result;
    entered.result = if authentic {
        crate::spawn_hosts::component_pump_continue_dispatch_wait(&entered.channel, &previous)
            .unwrap_or_else(|_| {
                let mut result = previous;
                result.service_wait_yield = None;
                refusal::retain_uncertain(refusal::Invariant::YieldedReceiveContinuation,
                    &entered.channel, &mut result, entered.parent.is_some());
                result
            })
    } else {
        let mut result = previous;
        result.service_wait_yield = None;
        refusal::retain_uncertain(refusal::Invariant::YieldedReceiveContinuation,
            &entered.channel, &mut result, entered.parent.is_some());
        result
    };
    trace_dispatch_wait_resume(wait, authentic);
    entered.step = SchedulerYieldStep::Service;
    drive_entered_pump(&scope, entered, None, None, None)
}

/// Any entry parent remains parked here. Wait for the exact service ACK and next Call, then
/// resume that token before entering the saved receive half. No Call is replayed.
pub(super) unsafe fn resume_nested_acknowledged_wait(
    pending: PendingNestedAcknowledgedWait,
) -> HostedPumpRestore {
    use crate::spawn_hosts::shared_ingress::owner::runtime;
    if !pending.ready() {
        return HostedPumpRestore::NestedAcknowledgedWait(pending);
    }
    trace_nested_ack_wait(b"resume-enter", &pending, 1, None);
    let PendingNestedAcknowledgedWait { mut entered, wait, retryable: _ } = pending;
    let authentic = entry_file_wait_current(&entered.channel, entered.parent.as_ref(), wait)
        && runtime::dispatch(wait.route).ok() == Some(wait.dispatch)
        && entered.caller.is_none_or(|caller| crate::provider_registry_caller::resolve_retained(
            wait.route, wait.dispatch, entered.channel.pml4).ok() == Some(caller))
        && crate::driver_launch::driver_thread_projection::enter(
            &entered.channel, entered.caller).is_ok();
    if !authentic {
        let fenced = PendingNestedAcknowledgedWait {
            entered, wait, retryable: false,
        };
        trace_nested_ack_wait(b"auth-refused", &fenced, 0, None);
        return fence_nested_acknowledged_wait(fenced);
    }
    entered.channel.reply_cap = wait.reply;
    if !matches!(runtime::resume_service_exact(
        wait.route, wait.dispatch, wait.reply, wait.token), Ok(true))
        || !matches!(runtime::service_wait_resumed_for_receive_exact(
            wait.route, wait.dispatch, wait.reply, wait.token), Ok(true))
    {
        let fenced = PendingNestedAcknowledgedWait {
            entered, wait, retryable: false,
        };
        trace_nested_ack_wait(b"service-refused", &fenced, 0, None);
        return fence_nested_acknowledged_wait(fenced);
    }
    let previous = entered.result;
    entered.result = match crate::spawn_hosts::component_pump_continue_nested_acknowledged_wait(
        &entered.channel, &previous,
    ) {
        Ok(continued) => continued,
        Err(_) => return fence_nested_acknowledged_wait(PendingNestedAcknowledgedWait {
            entered, wait, retryable: false,
        }),
    };
    let scope = ComponentSchedulerScope::enter();
    entered.step = SchedulerYieldStep::Service;
    drive_entered_pump(&scope, entered, None, None, None)
}

fn trace_dispatch_wait_resume(wait: crate::win32k_glue::ServiceWaitYield, authentic: bool) {
    static TRACED: AtomicU64 = AtomicU64::new(0);
    let n = TRACED.fetch_add(1, Ordering::Relaxed) + 1;
    if n > 16 && !n.is_power_of_two() { return; }
    print_str(b"[parked-dispatch] stage=resume n/route/lane/token/authentic=");
    for value in [n, wait.route.badge(), u64::from(wait.dispatch.lane().index), wait.token,
        u64::from(authentic)] {
        print_str(b"/");
        print_u64(value);
    }
    print_str(b"\n");
}

/// Shared completion contract for uninterrupted and resumed receive slices. A failed exact
/// authentication leaves the caller responsible for retaining the entered result.
unsafe fn authenticate_component_completion(
    channel: &crate::spawn_hosts::PumpChannel,
    result: &crate::spawn_hosts::PumpResult,
) -> Result<(), crate::spawn_hosts::shared_ingress::owner::runtime::Error> {
    use crate::spawn_hosts::shared_ingress::owner::runtime;
    let route = runtime::channel_route(channel)?.ok_or(runtime::Error::PhysicalIdentity)?;
    let dispatch = runtime::dispatch(route)?;
    if let Some(words) = result.startup_stack_receipt {
        if !(crate::driver_launch::hosted_source_completion_lane::validate_startup_ready(
            channel, words
        ) || crate::driver_launch::hosted_class_irp_lane::validate_startup_ready(
            channel, words
        ) || crate::driver_launch::hosted_provider_export_lane::validate_startup_ready(
            channel, words
        )) {
            return Err(runtime::Error::PhysicalIdentity);
        }
        let reply = runtime::current_reply(route)?;
        runtime::complete_protocol(route, dispatch, reply, channel.dispatch_label, &words)
    } else {
        runtime::complete(route, dispatch, result.reply_cap, channel.dispatch_label)
    }
}

unsafe fn fence_nested_child_parent(
    ticket: Option<crate::spawn_hosts::shared_ingress::owner::runtime::nested::NestedRestoreTicket>,
) {
    if let Some(ticket) = ticket {
        let _ = crate::spawn_hosts::shared_ingress::owner::runtime::nested::quarantine_child_work_parent(ticket);
    }
}

/// Consume the one child-step certificate exactly once. The File owner retains any returned
/// pending state; a wrong pump state returns both original owners without entering an effect.
fn trace_connect_child_quarantine(reason: u64) {
    static COUNT: AtomicU64 = AtomicU64::new(0);
    if !crate::driver_launch::hosted_connect_pending_reply_published()
        || COUNT.fetch_add(1, Ordering::Relaxed) >= 8 { return; }
    if reason == 1 {
        unsafe { crate::driver_launch::trace_nested_source_work_at_child_quarantine(); }
    }
    print_str(b"[connect-child-quarantine] reason=");
    print_u64(reason); print_str(b"\n");
}

/// A provider pump with its recorded child step, if one was selected.
/// Without a child step, the provider retries its existing continuation.
pub(crate) struct ProviderPumpStep {
    pub(crate) pump: HostedPumpRestore,
    pub(crate) step: Option<crate::service_sec_image::NestedChildStep>,
}

/// What the provider step returned: the next pump, or both owners back when the pump could not
/// take the recorded step.
pub(crate) type ProviderPumpStepResult =
    Result<HostedPumpRestore, (HostedPumpRestore, crate::service_sec_image::NestedChildStep)>;

/// Run one provider step on a driver-turn member. Root retains the owning transaction.
pub(crate) unsafe fn run_provider_pump_step(
    provider_step: ProviderPumpStep,
) -> ProviderPumpStepResult {
    let ProviderPumpStep { pump, step } = provider_step;
    match step {
        None => Ok(retry_child_work(pump)),
        Some(step) => resume_child_work(pump, step),
    }
}

pub(super) unsafe fn resume_child_work(
    pump: HostedPumpRestore,
    step: crate::service_sec_image::NestedChildStep,
) -> Result<HostedPumpRestore, (HostedPumpRestore, crate::service_sec_image::NestedChildStep)> {
    let HostedPumpRestore::ChildWorkReady { result, parent, channel, dispatch, caller } = pump else {
        return Err((pump, step));
    };
    if matches!(step.into_decision(), crate::service_sec_image::NestedChildStepDecision::Quarantine) {
        trace_connect_child_quarantine(1);
        if let Some(crate::spawn_hosts::NestedChildWorkState::Ready(yielded)) = result.nested_child_work {
            if let Some(ticket) = yielded.parent {
                let _ = crate::spawn_hosts::shared_ingress::owner::runtime::nested::quarantine_child_work_parent(ticket);
            }
        }
        return Ok(HostedPumpRestore::ChildWorkQuarantined { result, parent, channel, caller });
    }
    let inner_ticket = match result.nested_child_work {
        Some(crate::spawn_hosts::NestedChildWorkState::Ready(yielded)) => yielded.parent,
        _ => {
            trace_connect_child_quarantine(2);
            return Ok(HostedPumpRestore::ChildWorkQuarantined { result, parent, channel, caller });
        }
    };
    Ok(resume_pending_child_work(PendingChildWorkRestore {
        mode: PendingReceiveMode::ChildWork,
        result, channel, dispatch, caller, inner_ticket,
        inner_restored: inner_ticket.is_none(), inner_receipt: None,
        outer_restored: parent.is_none(), parent, retryable: true,
        service_epoch: None,
        deferred_running: None,
    }))
}

/// Retry only a certified no-effects refusal. The consumed child step is never run again.
/// A pump retained mid scheduler-yield is retried the same way, by continuing its own yield.
pub(crate) unsafe fn retry_child_work(pump: HostedPumpRestore) -> HostedPumpRestore {
    match pump {
        HostedPumpRestore::ChildWorkPending(pending) if pending.retryable =>
            resume_pending_child_work(pending),
        HostedPumpRestore::SchedulerYieldRetained(pending) if pending.retryable() =>
            resume_scheduler_yield(pending),
        HostedPumpRestore::ParkedDispatchWait(pending) if pending.ready() =>
            resume_dispatch_wait(pending),
        HostedPumpRestore::NestedAcknowledgedWait(pending) if pending.ready() =>
            resume_nested_acknowledged_wait(pending),
        other => other,
    }
}

/// Root maintenance owns the only win32k page publication for this continuation. Its syscall
/// channel deliberately cannot enter the child-work path; keep the page context outside the
/// generic File scheduler and apply it only at each physical receive boundary.
pub(crate) unsafe fn retry_root_nested_service(
    pump: HostedPumpRestore,
    page: &mut crate::win32k_glue::RootMaintenanceReceivePage,
) -> HostedPumpRestore {
    match pump {
        HostedPumpRestore::SchedulerYieldRetained(pending) if pending.retryable() =>
            resume_scheduler_yield_with_page(pending, Some(page)),
        other => other,
    }
}

/// Retain a root-maintenance receive that already returned after a service intercepted its
/// Reply. This is the same nested-parent continuation used by an ordinary hosted pump: only
/// the exact parent restore may lead to the next receive half. Construction has no effects.
pub(crate) unsafe fn retain_root_nested_service(
    result: crate::spawn_hosts::PumpResult,
    mut channel: crate::spawn_hosts::PumpChannel,
    route: nt_component_suspension::peer_registry::PeerRoute,
    dispatch: nt_component_suspension::LaneDispatchIdentity,
) -> Option<HostedPumpRestore> {
    use crate::spawn_hosts::shared_ingress::owner::runtime;
    let ticket = result.nested_restore_yield?;
    if result.reply_cap == 0 || ticket.identity().route() != route
        || ticket.identity().dispatch() != dispatch
        || runtime::channel_route(&channel).ok().flatten() != Some(route)
        || runtime::dispatch(route).ok() != Some(dispatch)
        || runtime::current_reply(route).ok() != Some(result.reply_cap)
        || !runtime::nested::ticket_matches_channel(ticket, route, result.reply_cap)
        || channel.caps.kind != crate::spawn_hosts::ReqKind::Syscall
        || channel.kernel_caller.is_some() || !channel.caps.hosted_receive_yield
    { return None; }
    channel.reply_cap = result.reply_cap;
    // A root win32k continuation needs the exact page/dispatch scope at every receive. The
    // child-work path has no such scope and is not authorized for a syscall channel.
    if channel.child_work_capable { return None; }
    Some(HostedPumpRestore::SchedulerYieldRetained(PendingSchedulerYield {
        entered: EnteredPump {
            channel, route: Some(route), caller: None, parent: None, result,
            step: SchedulerYieldStep::Restore(ticket), resume: ReceiveResume::NestedRestore,
            ordinals: (None, None),
        },
        dispatch: Some(dispatch), origin: SchedulerYieldOrigin::NestedRestore,
        waiting_for_projection: false,
        waiting_for_page: false,
        service_epoch: None,
    }))
}

/// Retry only the exact no-effects outer restore ticket. The original pump result remains
/// owned here; no ReplyRequest or receive is replayed on a failed physical restoration.
pub(super) unsafe fn retry_retained_add_device_restore(
    pump: HostedPumpRestore,
) -> HostedPumpRestore {
    use crate::spawn_hosts::shared_ingress::owner::runtime;
    match pump {
        HostedPumpRestore::Retained { result, key, ticket, retryable }
            if retryable && key.scope() == ticket.identity() =>
        {
            trace_connect_retained_restore(0);
            // The retained result belongs to the completed child. Only its separately
            // captured outer parent key names the held parent Reply.
            let same_parent = !crate::spawn_hosts::autonomous_continuation_parent_current(ticket)
                || runtime::nested::ticket_matches_channel(ticket, key.scope().route(), key.parent_reply());
            if same_parent && redrive_autonomous_restore_dependency(ticket)
                && runtime::nested::restore_pending_ticket(ticket).is_ok()
            {
                trace_connect_retained_restore(1);
                HostedPumpRestore::Restored(result)
            } else {
                trace_connect_retained_restore(2);
                HostedPumpRestore::Retained {
                    result, key, ticket,
                    retryable: same_parent
                        && !crate::spawn_hosts::autonomous_continuation_parent_fenced(ticket)
                        && runtime::nested::pending_ticket(ticket),
                }
            }
        }
        other => other,
    }
}

fn trace_connect_retained_restore(stage: u64) {
    static COUNT: AtomicU64 = AtomicU64::new(0);
    if !crate::driver_launch::hosted_connect_pending_reply_published()
        || COUNT.fetch_add(1, Ordering::Relaxed) >= 16 { return; }
    print_str(b"[connect-retained-restore] stage=");
    print_u64(stage);
    print_str(b"\n");
}

// Nonretryable child restore exits. Reasons 1..8 are pre/at receive;
// 9..16 are uncertain after receive; 17..19 classify direct retained yields.
fn trace_connect_child_restore(reason: u64, pending: &PendingChildWorkRestore) {
    static CONNECT_COUNT: AtomicU64 = AtomicU64::new(0);
    static REFUSAL_COUNT: AtomicU64 = AtomicU64::new(0);
    let refusal = reason <= 19 && !pending.retryable;
    if refusal {
        if REFUSAL_COUNT.fetch_add(1, Ordering::Relaxed) >= 128 { return; }
    } else if !crate::driver_launch::hosted_connect_pending_reply_published()
        || CONNECT_COUNT.fetch_add(1, Ordering::Relaxed) >= 32 { return; }
    print_str(b"[child-restore] reason/mode/inner/outer/retry/result-reply/channel-reply/route-badge/tcb/dispatch/lane/gen/inner-ticket-index/gen/outer-ticket-index/gen=");
    print_u64(reason); print_str(b"/");
    print_u64(match pending.mode {
        PendingReceiveMode::ChildWork => 0,
        PendingReceiveMode::NestedRestore => 1,
        PendingReceiveMode::SchedulerYield => 2,
        PendingReceiveMode::SchedulerServiced => 3,
    });
    print_str(b"/"); print_u64(u64::from(pending.inner_restored));
    print_str(b"/"); print_u64(u64::from(pending.outer_restored));
    print_str(b"/"); print_u64(u64::from(pending.retryable));
    print_str(b"/"); print_hex64(pending.result.reply_cap);
    print_str(b"/"); print_hex64(pending.channel.reply_cap);
    print_str(b"/"); print_u64(pending.channel.ingress_route.map_or(0, |route| route.badge()));
    print_str(b"/"); print_u64(pending.channel.tcb);
    print_str(b"/"); print_u64(pending.dispatch.epoch());
    print_str(b"/"); print_u64(u64::from(pending.dispatch.lane().index));
    print_str(b"/"); print_u64(pending.dispatch.lane().generation);
    let inner = pending.inner_ticket.map(|ticket| ticket.trace_selector());
    let outer = pending.parent.as_ref().map(|parent| parent.ticket().trace_selector());
    for selector in [inner, outer] {
        print_str(b"/"); print_u64(selector.map_or(0, |(index, _)| index as u64));
        print_str(b"/"); print_u64(selector.map_or(0, |(_, generation)| generation));
    }
    print_str(b"\n");
}

/// Stage 1/2 brackets an AddDevice member turn; stage 3 names the retained
/// scheduler branch. Reasons 1-6 are before receive, 7-8 are no-effect
/// receive refusals, and 9-15 follow an entered receive.
fn trace_child_pending_reason(reason: u64, pending: &PendingChildWorkRestore) {
    if !pending.retryable { return; }
    static COUNT: AtomicU64 = AtomicU64::new(0);
    let sample = COUNT.fetch_add(1, Ordering::Relaxed) + 1;
    if sample > 16 && !sample.is_power_of_two() { return; }
    trace_child_pending_receipt(sample, 3, reason, pending);
}

fn trace_child_pending_receipt(
    sample: u64, stage: u64, reason: u64, pending: &PendingChildWorkRestore,
) {
    let phase = if pending.awaits_root_service() { 1 }
        else if !pending.inner_restored { 2 }
        else if !pending.outer_restored { 3 }
        else { 4 };
    let mode = match pending.mode {
        PendingReceiveMode::ChildWork => 0,
        PendingReceiveMode::NestedRestore => 1,
        PendingReceiveMode::SchedulerYield => 2,
        PendingReceiveMode::SchedulerServiced => 3,
    };
    let inner = pending.inner_ticket.map(|ticket| ticket.trace_selector());
    let outer = pending.parent.as_ref().map(|parent| parent.ticket().trace_selector());
    let deferred = pending.deferred_running;
    print_str(b"[child-pending-receipt] sample/stage/reason/phase/mode/inner/outer/retry/service-epoch/route/dispatch/lane/gen/result-reply/channel-reply/inner-ticket-index/gen/outer-ticket-index/gen/deferred-route/dispatch/lane/gen/completed/scheduler-yield/nested-child/nested-restore/service-wait=");
    for value in [sample, stage, reason, phase, mode,
        u64::from(pending.inner_restored), u64::from(pending.outer_restored),
        u64::from(pending.retryable), pending.service_epoch.unwrap_or(0),
        pending.channel.ingress_route.map_or(0, |route| route.badge()),
        pending.dispatch.epoch(), u64::from(pending.dispatch.lane().index),
        pending.dispatch.lane().generation, pending.result.reply_cap,
        pending.channel.reply_cap,
        inner.map_or(0, |(index, _)| index as u64),
        inner.map_or(0, |(_, generation)| generation),
        outer.map_or(0, |(index, _)| index as u64),
        outer.map_or(0, |(_, generation)| generation),
        deferred.map_or(0, |lane| lane.route.badge()),
        deferred.map_or(0, |lane| lane.dispatch.epoch()),
        deferred.map_or(0, |lane| u64::from(lane.dispatch.lane().index)),
        deferred.map_or(0, |lane| lane.dispatch.lane().generation),
        u64::from(pending.result.completed),
        u64::from(pending.result.scheduler_yielded),
        u64::from(pending.result.nested_child_work.is_some()),
        u64::from(pending.result.nested_restore_yield.is_some()),
        u64::from(pending.result.service_wait_yield.is_some())] {
        print_u64(value); print_str(b"/");
    }
    print_str(b"\n");
}

fn trace_connect_child_result(stage: u64, result: &crate::spawn_hosts::PumpResult) {
    if stage == 0 && result.scheduler_yielded {
        CONNECT_CHILD_YIELD_PROBE_REPLY.store(result.reply_cap, Ordering::Release);
    }
    static COUNT: AtomicU64 = AtomicU64::new(0);
    if !crate::driver_launch::hosted_connect_pending_reply_published()
        || COUNT.fetch_add(1, Ordering::Relaxed) >= 48 { return; }
    print_str(b"[connect-child-result] stage/reply/flags/label=");
    print_u64(stage); print_str(b"/");
    print_u64(result.reply_cap); print_str(b"/");
    let flags = u64::from(result.scheduler_yielded)
        | (u64::from(result.provider_wait_suspended()) << 1)
        | (u64::from(result.completed) << 2)
        | (u64::from(result.nested_child_work.is_some()) << 3)
        | (u64::from(result.nested_restore_yield.is_some()) << 4)
        | (u64::from(result.nested_restore_quarantined.is_some()) << 5);
    print_u64(flags); print_str(b"/");
    print_u64(result.wall_label); print_str(b"\n");
}

static CONNECT_CHILD_YIELD_PROBE_REPLY: AtomicU64 = AtomicU64::new(0);

fn trace_nested_child_receive_defer(
    pending: &PendingChildWorkRestore,
    route: nt_component_suspension::peer_registry::PeerRoute,
) {
    static COUNT: AtomicU64 = AtomicU64::new(0);
    if COUNT.fetch_add(1, Ordering::Relaxed) >= 16 { return; }
    let running = unsafe { crate::spawn_hosts::shared_ingress::owner::runtime::hold_snapshot().running };
    let inner = pending.inner_ticket.map(|ticket| ticket.identity());
    print_str(b"[nested-child-receive-defer] outer-route/outer-epoch/inner-route/inner-epoch/running-lane/running-gen/reply=");
    for value in [route.badge(), pending.dispatch.epoch(),
        inner.map_or(0, |identity| identity.route().badge()),
        inner.map_or(0, |identity| identity.dispatch().epoch()),
        running.map_or(0, |owner| u64::from(owner.lane.index)),
        running.map_or(0, |owner| owner.lane.generation),
        pending.result.reply_cap] {
        print_u64(value); print_str(b"/");
    }
    print_str(b"\n");
}

/// Only copied scalar state is read inside the isolated receive. The retained Reply selects
/// the exact child whose repeated scheduler yields were observed after Hook completion.
pub(crate) fn trace_connect_child_receive_yield(
    reply: u64, reason: u64, timer_checkpoint: bool, serviced: bool,
    badge: u64, info: u64, demand: u64,
) {
    static COUNT: AtomicU64 = AtomicU64::new(0);
    if reply == 0 || CONNECT_CHILD_YIELD_PROBE_REPLY.load(Ordering::Acquire) != reply
        || COUNT.fetch_add(1, Ordering::Relaxed) >= 32
    { return; }
    print_str(b"[connect-child-receive-yield] reply/reason/timer/serviced/badge/info/demand=");
    print_u64(reply); print_str(b"/"); print_u64(reason); print_str(b"/");
    print_u64(u64::from(timer_checkpoint)); print_str(b"/");
    print_u64(u64::from(serviced)); print_str(b"/");
    print_hex64(badge); print_str(b"/"); print_hex64(info); print_str(b"/");
    print_hex64(demand); print_str(b"\n");
    unsafe { crate::driver_launch::hosted_work_queue_owner::trace_connect_callback_rows(); }
}

/// Keep the already-entered child receive while root runs scheduler work for its yield.
unsafe fn defer_member_child_scheduler_service(
    mut pending: PendingChildWorkRestore,
    result: crate::spawn_hosts::PumpResult,
    mut channel: crate::spawn_hosts::PumpChannel,
    route: nt_component_suspension::peer_registry::PeerRoute,
) -> HostedPumpRestore {
    use crate::spawn_hosts::shared_ingress::owner::runtime;
    if result.reply_cap == 0 || runtime::current_reply(route).ok() != Some(result.reply_cap)
        || runtime::dispatch(route).ok() != Some(pending.dispatch)
    {
        return retain_uncertain_receive(pending, result, channel, 17);
    }
    channel.reply_cap = result.reply_cap;
    let (step, origin) = park_member_scheduler_service();
    pending.result = result;
    pending.channel = channel;
    if let Some(ticket) = step.parent() {
        pending.inner_ticket = Some(ticket);
        pending.inner_restored = false;
        pending.inner_receipt = None;
    }
    pending.mode = PendingReceiveMode::SchedulerYield;
    pending.retryable = step.retryable() && origin != SchedulerYieldOrigin::PhysicalParkRetained;
    if pending.retryable {
        pending.service_epoch = Some(scheduler_service_epoch());
    }
    trace_child_pending_reason(13, &pending);
    HostedPumpRestore::ChildWorkPending(pending)
}

/// Restore the outer parent, which lets its lane run again. A refusal keeps it in `pending`.
unsafe fn restore_outer_parent(pending: &mut PendingChildWorkRestore) -> bool {
    use crate::spawn_hosts::shared_ingress::owner::runtime;
    let ticket = pending.parent.as_ref().map(|parent| parent.ticket());
    if runtime::nested::restore_or_retain(&mut pending.parent).is_err() {
        pending.retryable = ticket.is_some_and(|ticket| unsafe {
            runtime::nested::pending_ticket(ticket)
        });
        if !pending.retryable { trace_connect_child_restore(4, pending); }
        trace_child_pending_reason(3, pending);
        return false;
    }
    if pending.channel.caps.entry_file_wait.is_some_and(|owner|
        ticket.is_some_and(|ticket| owner.parent_is(ticket)))
    {
        // The exact outer parent's restoration acknowledged; it cannot authorize a
        // later depth-one wait on this resumed child receive.
        pending.channel.caps.entry_file_wait = None;
    }
    pending.outer_restored = true;
    // Only the parent withheld the root yield. Without it, this pump's next parked wait
    // would block root in the physical Receive, and only root can run its wake.
    pending.channel.caps.parked_dispatch_yield = nt_component_suspension::may_yield_at_root(
        pending.channel.caps.nested_acknowledged_wait_yield,
        false,
        service_continuation::continuing_service(),
    );
    true
}

/// A receive that ran under the outer parent ends like any entered pump: the parent stays
/// parked until this dispatch completes, or goes on with whatever continuation is retained.
unsafe fn finish_under_outer_parent(
    scope: &ComponentSchedulerScope,
    mut pending: PendingChildWorkRestore,
    result: crate::spawn_hosts::PumpResult,
    route: nt_component_suspension::peer_registry::PeerRoute,
) -> HostedPumpRestore {
    use crate::spawn_hosts::shared_ingress::owner::runtime;
    let channel = pending.channel;
    if runtime::dispatch(route).ok() != Some(pending.dispatch) {
        return retain_uncertain_receive(pending, result, channel, 14);
    }
    let step = if pending.mode == PendingReceiveMode::SchedulerServiced {
        SchedulerYieldStep::Receive
    } else {
        SchedulerYieldStep::Service
    };
    drive_entered_pump(scope, EnteredPump {
        channel, route: Some(route), caller: pending.caller, parent: pending.parent.take(),
        result, step, resume: ReceiveResume::SchedulerService, ordinals: (None, None),
    }, None, None, None)
}

unsafe fn resume_pending_child_work(mut pending: PendingChildWorkRestore) -> HostedPumpRestore {
    use crate::spawn_hosts::shared_ingress::owner::runtime;
    if pending.awaits_root_service() {
        trace_child_pending_reason(1, &pending);
        return HostedPumpRestore::ChildWorkPending(pending);
    }
    if pending.service_epoch.take().is_some() {
        pending.mode = PendingReceiveMode::SchedulerServiced;
    }
    pending.deferred_running = None;
    trace_connect_child_restore(20, &pending);
    let route = match runtime::channel_route(&pending.channel) {
        Ok(Some(route)) if runtime::dispatch(route).ok() == Some(pending.dispatch) => route,
        _ => {
            pending.retryable = false;
            trace_connect_child_restore(1, &pending);
            return HostedPumpRestore::ChildWorkPending(pending);
        }
    };
    if !pending.inner_restored {
        let Some(ticket) = pending.inner_ticket else {
            pending.retryable = false;
            trace_connect_child_restore(2, &pending);
            return HostedPumpRestore::ChildWorkPending(pending);
        };
        if crate::spawn_hosts::autonomous_continuation_parent_fenced(ticket) {
            pending.retryable = false;
            return HostedPumpRestore::ChildWorkPending(pending);
        }
        if crate::spawn_hosts::autonomous_continuation_parent_current(ticket) {
            if !runtime::nested::ticket_matches_channel(ticket, route, pending.result.reply_cap) {
                pending.retryable = false;
                return HostedPumpRestore::ChildWorkPending(pending);
            }
            if !redrive_autonomous_restore_dependency(ticket) {
                pending.retryable = !crate::spawn_hosts::autonomous_continuation_parent_fenced(ticket)
                    && runtime::nested::pending_ticket(ticket);
                return HostedPumpRestore::ChildWorkPending(pending);
            }
        }
        let restored = match pending.mode {
            PendingReceiveMode::ChildWork =>
                runtime::nested::restore_child_work_parent(ticket).map(Some),
            PendingReceiveMode::NestedRestore | PendingReceiveMode::SchedulerServiced =>
                runtime::nested::restore_pending_ticket(ticket).map(|_| None),
            PendingReceiveMode::SchedulerYield => {
                pending.retryable = false;
                trace_connect_child_restore(2, &pending);
                return HostedPumpRestore::ChildWorkPending(pending);
            }
        };
        match restored {
            Ok(receipt) => { pending.inner_receipt = receipt; pending.inner_restored = true; }
            Err(_) => {
                pending.retryable = runtime::nested::pending_ticket(ticket);
                if !pending.retryable { trace_connect_child_restore(3, &pending); }
                runtime::nested::trace_pending_ticket_refusal(ticket);
                trace_child_pending_reason(2, &pending);
                return HostedPumpRestore::ChildWorkPending(pending);
            }
        }
    }
    // While this pump's own lane runs, its outer parent cannot. Receive under it instead:
    // waiting for the parent here would stop the only lane that can move (#592).
    if !pending.outer_restored && !pending.own_lane_runs() && !restore_outer_parent(&mut pending) {
        return HostedPumpRestore::ChildWorkPending(pending);
    }
    if runtime::current_reply(route).ok() != Some(pending.result.reply_cap) {
        pending.retryable = false;
        trace_connect_child_restore(5, &pending);
        return HostedPumpRestore::ChildWorkPending(pending);
    }
    pending.channel.reply_cap = pending.result.reply_cap;
    if let Some(caller) = pending.caller {
        if crate::provider_registry_caller::resolve_retained(
            route, pending.dispatch, pending.channel.pml4,
        ).ok() != Some(caller) {
            pending.retryable = false;
            trace_connect_child_restore(6, &pending);
            return HostedPumpRestore::ChildWorkPending(pending);
        }
    }
    // A retained child can yield more than once. Every return to its receive half, including
    // SchedulerYield and SchedulerServiced, must wait for another running lane to park first.
    let another_execution_owner = match runtime::receive_owner_for_retry(route) {
        Ok(Some(_)) => false,
        Ok(None) => true,
        Err(_) => {
            pending.retryable = false;
            trace_connect_child_restore(8, &pending);
            return HostedPumpRestore::ChildWorkPending(pending);
        }
    };
    if pending.mode == PendingReceiveMode::ChildWork {
        let bits = match crate::spawn_hosts::nested_child_receive_preflight_bits(
            route, pending.dispatch, &pending.channel, &pending.result,
            pending.inner_receipt.as_ref(),
        ) {
            Some(bits) => bits,
            None => {
                pending.retryable = false;
                trace_connect_child_restore(8, &pending);
                return HostedPumpRestore::ChildWorkPending(pending);
            }
        };
        match nt_component_suspension::nested_child_receive_disposition(
            bits, another_execution_owner,
        ) {
            nt_component_suspension::NestedChildReceiveDisposition::Receive => {}
            nt_component_suspension::NestedChildReceiveDisposition::Defer => {
                if another_execution_owner {
                    pending.deferred_running = other_running_lane(route);
                }
                trace_nested_child_receive_defer(&pending, route);
                trace_child_pending_reason(4, &pending);
                return HostedPumpRestore::ChildWorkPending(pending);
            }
            nt_component_suspension::NestedChildReceiveDisposition::Refuse(_) => {
                pending.retryable = false;
                trace_connect_child_restore(8, &pending);
                return HostedPumpRestore::ChildWorkPending(pending);
            }
        }
    } else {
        use nt_component_suspension::{nested_child_scheduler_turn, NestedChildSchedulerPhase as Phase,
            NestedChildSchedulerTurn as Turn};
        let phase = if pending.mode == PendingReceiveMode::SchedulerServiced {
            Phase::ReceiveOwed
        } else {
            Phase::ServiceOwed
        };
        match nested_child_scheduler_turn(phase, another_execution_owner, false) {
            Turn::Defer(_) => {
                if another_execution_owner {
                    pending.deferred_running = other_running_lane(route);
                }
                trace_nested_child_receive_defer(&pending, route);
                trace_child_pending_reason(5, &pending);
                return HostedPumpRestore::ChildWorkPending(pending);
            }
            Turn::Refuse => {
                pending.retryable = false;
                return HostedPumpRestore::ChildWorkPending(pending);
            }
            Turn::ServiceScheduler | Turn::Receive => {}
        }
    }
    // Nested tickets may be restored while a different owner still holds the
    // same provider's physical projection. This is a known wait, not a stale
    // identity: retain the exact Reply and continuation until that owner restores.
    if crate::driver_launch::driver_thread_projection::exact_projection_blocked(
        route, pending.dispatch,
    ) {
        trace_child_pending_reason(6, &pending);
        return HostedPumpRestore::ChildWorkPending(pending);
    }
    if crate::driver_launch::driver_thread_projection::enter(&pending.channel, pending.caller).is_err() {
        pending.retryable = false;
        trace_connect_child_restore(7, &pending);
        return HostedPumpRestore::ChildWorkPending(pending);
    }
    let scope = ComponentSchedulerScope::enter();
    trace_connect_child_restore(21, &pending);
    let receive = match pending.mode {
        PendingReceiveMode::ChildWork =>
            crate::spawn_hosts::component_pump_continue_nested_child_work_receive(
                route, pending.dispatch, &pending.channel, &pending.result,
                pending.inner_receipt.take(),
            ),
        PendingReceiveMode::NestedRestore =>
            crate::spawn_hosts::component_pump_continue_nested_restore_receive(
                &pending.channel, &pending.result,
            ).map_err(|status| (crate::spawn_hosts::ReceiveContinueError::Refused(status), None)),
        PendingReceiveMode::SchedulerYield | PendingReceiveMode::SchedulerServiced =>
            Ok(pending.result),
    };
    let serviced = pending.mode == PendingReceiveMode::SchedulerServiced;
    trace_connect_child_restore(22, &pending);
    let mut result = match receive {
        Ok(result) => result,
        Err((error, receipt)) => {
            pending.inner_receipt = receipt;
            pending.retryable = matches!(error,
                crate::spawn_hosts::ReceiveContinueError::BusyNoEffect
                | crate::spawn_hosts::ReceiveContinueError::Refused(nt_process::STATUS_INSUFFICIENT_RESOURCES));
            if !pending.retryable { trace_connect_child_restore(8, &pending); }
            trace_child_pending_reason(if matches!(error,
                crate::spawn_hosts::ReceiveContinueError::BusyNoEffect) { 7 } else { 8 }, &pending);
            return HostedPumpRestore::ChildWorkPending(pending);
        }
    };
    trace_connect_child_result(0, &result);
    // A wait parked this lane, so the outer parent can run now, and may be what ends the wait.
    if !pending.outer_restored
        && !((result.nested_acknowledged_wait_yield || result.service_wait_deferred())
            && restore_outer_parent(&mut pending))
    {
        return finish_under_outer_parent(&scope, pending, result, route);
    }
    let mut channel = pending.channel;
    if result.scheduler_yielded {
        if !serviced {
            trace_connect_child_result(1, &result);
            if crate::executor::on_turn_member() {
                return defer_member_child_scheduler_service(pending, result, channel, route);
            }
            let step = scheduler_yield_step(scope.service_irq_yield(channel.shared_va));
            if !step.may_receive() {
                // Never receive on a lane the service did not hand back. A refused park ran
                // nothing and the lane still executes; a held lane is owed its restore first.
                pending.mode = match step.parent() {
                    Some(ticket) => {
                        pending.inner_ticket = Some(ticket);
                        pending.inner_restored = false;
                        pending.inner_receipt = None;
                        PendingReceiveMode::SchedulerServiced
                    }
                    None => PendingReceiveMode::SchedulerYield,
                };
                pending.retryable = step.retryable();
                pending.result = result;
                pending.channel = channel;
                if !pending.retryable { trace_connect_child_restore(19, &pending); }
                trace_child_pending_reason(9, &pending);
                return HostedPumpRestore::ChildWorkPending(pending);
            }
            trace_connect_child_result(2, &result);
        }
        // IRQ work can make a different lane runnable after the earlier preflight. A Busy
        // refusal is pre-effect for this receive: keep its Reply and remember that the
        // scheduler service already ran, so a later attempt cannot replay that service.
        match runtime::receive_owner_for_retry(route) {
            Ok(Some(_)) => {}
            Ok(None) => {
                pending.mode = PendingReceiveMode::SchedulerServiced;
                pending.result = result;
                pending.channel = channel;
                trace_child_pending_reason(10, &pending);
                return HostedPumpRestore::ChildWorkPending(pending);
            }
            Err(_) => return retain_uncertain_receive(pending, result, channel, 17),
        }
        if runtime::dispatch(route).ok() != Some(pending.dispatch)
            || runtime::current_reply(route).ok() != Some(result.reply_cap)
        {
            return retain_uncertain_receive(pending, result, channel, 17);
        }
        let _ = handoff_exact_component_once(channel.tcb);
        let reply = match runtime::current_reply(route) {
            Ok(reply) if reply != 0 => reply,
            _ => return retain_uncertain_receive(pending, result, channel, 9),
        };
        channel.reply_cap = reply;
        trace_connect_child_result(3, &result);
        result = match crate::spawn_hosts::component_pump_continue_retained_scheduler_receive(
            &channel, &result,
        ) {
            Ok(result) => result,
            Err(crate::spawn_hosts::ReceiveContinueError::BusyNoEffect) => {
                pending.mode = PendingReceiveMode::SchedulerServiced;
                pending.result = result;
                pending.channel = channel;
                pending.retryable = true;
                trace_child_pending_reason(11, &pending);
                return HostedPumpRestore::ChildWorkPending(pending);
            }
            Err(crate::spawn_hosts::ReceiveContinueError::Refused(
                nt_process::STATUS_INSUFFICIENT_RESOURCES,
            )) => {
                pending.mode = PendingReceiveMode::SchedulerServiced;
                pending.result = result;
                pending.channel = channel;
                pending.retryable = true;
                trace_child_pending_reason(12, &pending);
                return HostedPumpRestore::ChildWorkPending(pending);
            }
            Err(crate::spawn_hosts::ReceiveContinueError::Refused(_)) =>
                return retain_uncertain_receive(pending, result, channel, 10),
        };
        trace_connect_child_result(4, &result);
    }
    if result.scheduler_yielded {
        // The receive already happened. Give the retained root owner another turn rather
        // than servicing renewed timer demand forever inside the parked AddDevice parent.
        if result.reply_cap == 0
            || runtime::current_reply(route).ok() != Some(result.reply_cap)
            || runtime::dispatch(route).ok() != Some(pending.dispatch)
        {
            return retain_uncertain_receive(pending, result, channel, 15);
        }
        channel.reply_cap = result.reply_cap;
        pending.mode = PendingReceiveMode::SchedulerYield;
        pending.result = result;
        pending.channel = channel;
        pending.retryable = true;
        trace_child_pending_reason(14, &pending);
        return HostedPumpRestore::ChildWorkPending(pending);
    }
    if let Some(crate::spawn_hosts::NestedChildWorkState::Ready(_)) = result.nested_child_work {
        if runtime::dispatch(route).ok() != Some(pending.dispatch) {
            return retain_uncertain_receive(pending, result, channel, 11);
        }
        let reply = match runtime::current_reply(route) {
            Ok(reply) if reply != 0 && reply == result.reply_cap => reply,
            _ => return retain_uncertain_receive(pending, result, channel, 12),
        };
        channel.reply_cap = reply;
        return HostedPumpRestore::ChildWorkReady {
            result, parent: None, channel, dispatch: pending.dispatch, caller: pending.caller,
        };
    }
    if result.nested_child_work.is_some() {
        return retain_uncertain_receive(pending, result, channel, 13);
    }
    if result.nested_restore_yield.is_some() || result.nested_restore_quarantined.is_some() {
        let exact_reply = runtime::current_reply(route).ok() == Some(result.reply_cap)
            && runtime::dispatch(route).ok() == Some(pending.dispatch);
        if exact_reply { channel.reply_cap = result.reply_cap; }
        pending.mode = PendingReceiveMode::NestedRestore;
        pending.inner_ticket = result.nested_restore_yield.or(result.nested_restore_quarantined);
        pending.inner_restored = false;
        pending.inner_receipt = None;
        pending.outer_restored = true;
        pending.parent = None;
        pending.retryable = exact_reply && result.nested_restore_yield.is_some();
        pending.result = result;
        pending.channel = channel;
        if !pending.retryable { trace_connect_child_restore(18, &pending); }
        trace_child_pending_reason(15, &pending);
        return HostedPumpRestore::ChildWorkPending(pending);
    }
    if result.service_wait_deferred()
        && !promote_parked_service_wait(&mut channel, &mut result, Some(route))
    {
        return retain_uncertain_receive(pending, result, channel, 16);
    }
    if let Some(wait) = result.service_wait_yield {
        if result.nested_acknowledged_wait_yield {
            // The lower service may have ACKed its old Call before this child receive
            // returned. Preserve the File owner's receive half and use the existing
            // nested ACK continuation; the ordinary parked-wait path cannot own it.
            let exact = pending.inner_restored && pending.outer_restored
                && pending.parent.is_none() && wait.dispatch == pending.dispatch
                && nested_acknowledged_wait_exact(&result, &channel, Some(route), wait)
                && entry_file_wait_current(&channel, pending.parent.as_ref(), wait);
            if exact { channel.reply_cap = wait.reply; }
            let nested = PendingNestedAcknowledgedWait {
                entered: EnteredPump {
                    channel, route: Some(wait.route), caller: pending.caller, parent: None,
                    result, step: SchedulerYieldStep::Service,
                    resume: ReceiveResume::SchedulerService, ordinals: (None, None),
                },
                wait,
                retryable: exact,
            };
            trace_nested_ack_wait(b"post-child", &nested, u64::from(exact), None);
            return if exact {
                HostedPumpRestore::NestedAcknowledgedWait(nested)
            } else {
                fence_nested_acknowledged_wait(nested)
            };
        }
        // The nested receive has consumed its child step and restored both parents. Its
        // newly parked Call is now the File row's receive-only continuation, provided the
        // shared ingress still owns that exact dispatch, Reply and service wait token.
        if !result.is_service_wait_yield()
            || !channel.caps.parked_dispatch_yield
            || !pending.inner_restored || !pending.outer_restored || pending.parent.is_some()
            || wait.route != route || wait.dispatch != pending.dispatch
            || wait.reply != result.reply_cap
            || runtime::dispatch(wait.route).ok() != Some(wait.dispatch)
            || runtime::current_reply(wait.route).ok() != Some(wait.reply)
            || runtime::parked_service_wait_identity(wait.route, wait.dispatch).ok().flatten()
                != Some((wait.reply, wait.token))
        {
            return retain_uncertain_receive(pending, result, channel, 16);
        }
        channel.reply_cap = wait.reply;
        return HostedPumpRestore::ParkedDispatchWait(PendingDispatchWait {
            entered: EnteredPump {
                channel, route: Some(wait.route), caller: pending.caller, parent: None,
                result, step: SchedulerYieldStep::Service,
                resume: ReceiveResume::SchedulerService, ordinals: (None, None),
            },
            wait,
        });
    }
    if result.completed {
        // The generic authenticator reads the current dispatch. A resumed slice must also
        // prove that it is still completing the dispatch it originally retained.
        if runtime::dispatch(route).ok() != Some(pending.dispatch)
            || runtime::current_reply(route).ok() != Some(result.reply_cap)
            || authenticate_component_completion(&channel, &result).is_err()
        {
            return retain_uncertain_receive(pending, result, channel, 14);
        }
    }
    HostedPumpRestore::Restored(result)
}

/// Preserve the exact dispatch generation and latest Reply after an entered receive refused.
/// This state is never retryable because effects may already have occurred.
unsafe fn retain_uncertain_receive(
    mut pending: PendingChildWorkRestore,
    result: crate::spawn_hosts::PumpResult,
    channel: crate::spawn_hosts::PumpChannel,
    reason: u64,
) -> HostedPumpRestore {
    if let Some(crate::spawn_hosts::NestedChildWorkState::Quarantined(yielded)) = result.nested_child_work {
        if let Some(ticket) = yielded.parent {
            let _ = crate::spawn_hosts::shared_ingress::owner::runtime::nested::quarantine_child_work_parent(ticket);
        }
    }
    pending.result = result;
    pending.channel = channel;
    pending.retryable = false;
    trace_connect_child_restore(reason, &pending);
    HostedPumpRestore::ChildWorkPending(pending)
}

/// Attach the wait a semantic service parked on this pump's own exact Call to its receive-only
/// continuation. Every path that classifies an unfinished receive must use this: such a result
/// carries no wall and no yield of its own, so passing it on would retire a healthy driver.
unsafe fn promote_parked_service_wait(
    channel: &mut crate::spawn_hosts::PumpChannel,
    result: &mut crate::spawn_hosts::PumpResult,
    route: Option<nt_component_suspension::peer_registry::PeerRoute>,
) -> bool {
    use crate::spawn_hosts::shared_ingress::owner::runtime;
    let Some(route) = route else { return false };
    let Ok(dispatch) = runtime::dispatch(route) else { return false };
    let Some((reply, token)) =
        runtime::parked_service_wait_identity(route, dispatch).ok().flatten()
    else { return false };
    if !result.promote_deferred_service_wait(
        crate::win32k_glue::ServiceWaitYield { route, dispatch, reply, token },
    ) {
        return false;
    }
    // Shared receive may have adopted a later Call after the entry snapshot.
    // Retain the Reply authenticated by the live parked-service owner.
    channel.reply_cap = reply;
    true
}
