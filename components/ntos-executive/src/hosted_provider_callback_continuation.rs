//! Provider callbacks whose dependent's pump stopped unfinished (#420).
//!
//! A provider lane X (NDIS, dxgkrnl) calls back into a dependent driver through
//! `FSD_SERVICE_PROVIDER_CALLBACK_LABEL`. Each callback signature has an adapter that marshals
//! the call, dispatches it, and then has a tail (copy-back, shadow refresh, alias rows). When
//! the dependent's pump stops unfinished, none of those tails may run yet. In keep mode, which
//! only the lane service enables, every tail is boxed before its dispatch and the capacity to
//! keep it is reserved too, so nothing can be refused after the dependent was entered:
//!
//! - the dispatcher keeps the pump in this module's chain and reports `Kept`;
//! - each adapter level pushes its boxed tail instead of running it;
//! - the service moves its own outer tail (IRQL, dispatch context, dependency lease) into a
//!   [`ProviderCallbackStep`] and registers it.
//!
//! When the kept pump finishes, the step runs the target's finish, the core resource refresh,
//! every tail innermost first, and the outer tail, on the true result. A tail that dispatches
//! again and is kept again becomes the step's remaining continuation for the same parent.

use super::*;
use component_scheduler::service_continuation::KeptPump;

/// The error value a kept dispatch propagates through every adapter's `Result<u64, i32>`.
/// Only meaningful while this module's chain holds a kept target; never replied.
pub(super) const CALLBACK_KEPT: i32 = 0x7F42_0420;

type CallbackTail = alloc::boxed::Box<
    dyn FnOnce(&mut HostedProviderCallbackDispatcher<'_>, Result<u64, i32>) -> Result<u64, i32>,
>;

/// Tail depth reserved before a keep-mode dispatch: adapter, signature helper and caller.
const TAIL_DEPTH: usize = 4;

/// The kept pump and how its receipt becomes the dispatch's result.
pub(super) struct KeptTarget {
    kept: KeptPump,
    finish: TargetFinish,
    /// Additional stopped targets discovered while unwinding a nested callback.
    extras: Vec<KeptTarget>,
}

/// What a kept pump was dispatching.
enum TargetFinish {
    /// A dependent's callback target, with `dispatch_dependent_provider_callback`'s finish.
    Component { instance_index: usize, shared: u64, core: Option<CoreTail> },
    /// A PDO projection created for a DXG AddDevice alias.
    PdoProjection { index: usize, shared: u64 },
}

impl TargetFinish {
    unsafe fn finish(self, pr: crate::spawn_hosts::PumpResult) -> Result<u64, i32> {
        match self {
            Self::Component { instance_index, shared, core } => {
                let target = finish_hosted_component_target(instance_index, shared, pr);
                match core {
                    Some(core) => core.finish(target),
                    None => match target {
                        Ok(value) => Ok(value),
                        Err(HostedComponentDispatchError::Status(status)) => Err(status),
                        Err(HostedComponentDispatchError::Wall(_)) => Err(STATUS_UNSUCCESSFUL),
                        Err(HostedComponentDispatchError::Kept(_)) => Err(CALLBACK_KEPT),
                    },
                }
            }
            Self::PdoProjection { index, shared } =>
                finish_pdo_projection(finish_device_projection_control(index, shared, pr))
                    .map_err(|status| status.raw()),
        }
    }
}

/// `dispatch_dependent_provider_callback`'s own post-dispatch work.
#[derive(Clone, Copy)]
struct CoreTail {
    record: HostedProviderCallbackRecord,
    dependent_inst: DriverInstance,
    dependent_binding: Option<HostedDeviceBinding>,
    dependent_shared: u64,
}

impl CoreTail {
    unsafe fn finish(
        self, result: Result<u64, HostedComponentDispatchError>,
    ) -> Result<u64, i32> {
        let refresh = || if let Some(binding) = self.dependent_binding {
            refresh_hosted_device_resource_state(binding, self.dependent_shared);
        };
        match result {
            Ok(result) => { refresh(); Ok(result) }
            Err(HostedComponentDispatchError::Status(status)) => { refresh(); Err(status) }
            Err(HostedComponentDispatchError::Wall(pr)) => {
                trace_hosted_provider_callback_wall(self.record, self.dependent_inst, pr);
                Err(STATUS_UNSUCCESSFUL)
            }
            Err(HostedComponentDispatchError::Kept(_)) => Err(CALLBACK_KEPT),
        }
    }
}

struct Chain {
    target: Option<KeptTarget>,
    /// A stopped target that could not take the ordinary single target slot. These are
    /// owned before the callback unwinds; no failure Reply may replace one of them.
    walled: Vec<KeptTarget>,
    tails: Vec<CallbackTail>,
    /// The scheduler depth of the service that owns this chain. A service nested inside a
    /// dependent's pump runs deeper and has its own owner, never this chain.
    depth: u64,
    /// Pump entries that reserved a wall slot but have not returned yet.
    pending_permits: usize,
    /// Adapter tails reserved before their bodies have returned.
    pending_tails: usize,
}

static mut CHAIN: Option<alloc::boxed::Box<Chain>> = None;

fn scheduler_depth() -> u64 {
    crate::executor::local().scheduler_depth.load(Ordering::Acquire)
}

fn chain() -> Option<&'static mut Chain> {
    unsafe { (&mut *core::ptr::addr_of_mut!(CHAIN)).as_deref_mut() }
        .filter(|chain| chain.depth == scheduler_depth())
}

/// Keep mode for one provider-callback service: a dispatch that stops unfinished is kept,
/// never waited for or fenced. The previous mode is restored when the scope ends.
pub(super) struct KeepScope {
    previous: Option<Option<alloc::boxed::Box<Chain>>>,
    exact: Option<*mut Chain>,
}

impl KeepScope {
    pub(super) unsafe fn enter(keeps: bool) -> Result<Self, i32> { Self::enter_reserving(keeps, 0) }

    /// Keep mode with room for `owed` more tails, so a step whose tail is kept again can keep
    /// every tail still owed without allocating after that dispatch was entered.
    unsafe fn enter_reserving(keeps: bool, owed: usize) -> Result<Self, i32> {
        let next = if keeps {
            let mut tails = Vec::new();
            let mut walled = Vec::new();
            let _durable = crate::allocator::enter_durable();
            let tail_capacity = TAIL_DEPTH.checked_add(owed)
                .ok_or(STATUS_INSUFFICIENT_RESOURCES)?;
            let wall_capacity = tail_capacity.checked_add(1)
                .ok_or(STATUS_INSUFFICIENT_RESOURCES)?;
            tails.try_reserve(tail_capacity).map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
            walled.try_reserve(wall_capacity)
                .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
            let layout = core::alloc::Layout::new::<Chain>();
            let raw = alloc::alloc::alloc(layout) as *mut Chain;
            if raw.is_null() { return Err(STATUS_INSUFFICIENT_RESOURCES); }
            raw.write(Chain {
                target: None, walled, tails, depth: scheduler_depth(),
                pending_permits: 0, pending_tails: 0,
            });
            Some(alloc::boxed::Box::from_raw(raw))
        } else {
            None
        };
        let exact = next.as_deref().map(|chain| chain as *const Chain as *mut Chain);
        let previous = core::mem::replace(&mut *core::ptr::addr_of_mut!(CHAIN), next);
        Ok(Self { previous: Some(previous), exact })
    }

    /// The kept target and the tails pushed above it, if this service's dispatch was kept.
    unsafe fn take_kept(&mut self) -> Option<(KeptTarget, Vec<CallbackTail>)> {
        let chain = &mut *self.exact?;
        if let Some(mut target) = chain.walled.pop() {
            target.extras = core::mem::take(&mut chain.walled);
            if let Some(original) = chain.target.take() {
                // The popped wall left a slot in the pre-reserved vector.
                target.extras.push(original);
            }
            return Some((target, core::mem::take(&mut chain.tails)));
        }
        let target = chain.target.take()?;
        Some((target, core::mem::take(&mut chain.tails)))
    }

    unsafe fn has_walled(&self) -> bool {
        self.exact.is_some_and(|exact| {
            let chain = &*exact;
            !chain.walled.is_empty()
                || chain.target.as_ref().is_some_and(|target| target.kept.is_walled())
        })
    }

    /// Preserve every callback owner if a stopped dependent could not occupy the ordinary
    /// target slot. The outer service must register this wall or retain it without replying.
    unsafe fn take_walled(
        &mut self, outer: OuterTail,
    ) -> Result<PendingWallCallback, OuterTail> {
        if let Some(exact) = self.exact {
            let chain = &mut *exact;
            if !chain.walled.is_empty()
                || chain.target.as_ref().is_some_and(|target| target.kept.is_walled())
            {
                let Some(primary) = chain.walled.pop().or_else(|| chain.target.take()) else {
                    return Err(outer);
                };
                return Ok(PendingWallCallback {
                    primary,
                    other: chain.target.take(),
                    extra: core::mem::take(&mut chain.walled),
                    tails: core::mem::take(&mut chain.tails),
                    outer,
                });
            }
        }
        Err(outer)
    }
}

impl Drop for KeepScope {
    fn drop(&mut self) {
        if let Some(previous) = self.previous.take() {
            unsafe { *core::ptr::addr_of_mut!(CHAIN) = previous; }
        }
    }
}

/// Whether this dispatch may be kept.
pub(super) fn keeps() -> bool { chain().is_some() }

/// A reservation in this exact callback chain, acquired before entering a dependent.
/// The chain is boxed, so a nested `KeepScope` may swap the active chain without moving it.
#[must_use = "a keep reservation must settle its entered target"]
pub(super) struct KeepPermit {
    exact: *mut Chain,
    depth: u64,
}

/// The exact chain that retained a component target, carried through its core tail.
#[derive(Clone, Copy)]
pub(super) struct KeptChain {
    exact: *mut Chain,
    target: KeptLocation,
}

#[derive(Clone, Copy)]
enum KeptLocation { Main, Wall(usize) }

/// Reserve one stopped target slot before any native effect. Nested permits account for
/// each other, so every later wall can be pushed without allocation or refusal.
pub(super) unsafe fn reserve_target() -> Result<Option<KeepPermit>, i32> {
    let Some(chain) = chain() else { return Ok(None) };
    let Some(owed) = chain.pending_permits.checked_add(1) else {
        return Err(STATUS_INSUFFICIENT_RESOURCES);
    };
    let _durable = crate::allocator::enter_durable();
    chain.walled.try_reserve(owed).map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
    chain.pending_permits = owed;
    Ok(Some(KeepPermit { exact: chain, depth: chain.depth }))
}

impl KeepPermit {
    /// The dispatcher kept the component target's pump. The exact chain owns it even when
    /// scheduler depth or the active nested callback scope changed during the pump.
    pub(super) unsafe fn keep_target(
        self, kept: KeptPump, instance_index: usize, shared: u64,
    ) -> Option<KeptChain> {
        let exact = self.exact;
        self.keep(kept, TargetFinish::Component { instance_index, shared, core: None })
            .map(|target| KeptChain { exact, target })
    }

    pub(super) unsafe fn keep_pdo_projection(
        self, kept: KeptPump, index: usize, shared: u64,
    ) -> bool {
        self.keep(kept, TargetFinish::PdoProjection { index, shared }).is_some()
    }

    unsafe fn keep(self, kept: KeptPump, finish: TargetFinish) -> Option<KeptLocation> {
        use component_scheduler::service_continuation::KeptFence;
        let exact = &mut *self.exact;
        // The pointer and depth were captured before entry; another active CHAIN is never
        // authority to receive this pump. Its reserved slot belongs only to `exact`.
        let _entry_depth = self.depth;
        if exact.target.is_none() {
            exact.target = Some(KeptTarget { kept, finish, extras: Vec::new() });
            return Some(KeptLocation::Main);
        }
        match kept.fence() {
            KeptFence::Result(_) => None,
            KeptFence::Walled(kept) => {
                exact.walled.push(KeptTarget { kept, finish, extras: Vec::new() });
                Some(KeptLocation::Wall(exact.walled.len() - 1))
            }
        }
    }
}

impl Drop for KeepPermit {
    fn drop(&mut self) {
        unsafe {
            let exact = &mut *self.exact;
            exact.pending_permits -= 1;
        }
    }
}

/// Attach `dispatch_dependent_provider_callback`'s own finish to the kept target.
pub(super) unsafe fn attach_core(
    exact: KeptChain,
    record: HostedProviderCallbackRecord, dependent_inst: DriverInstance,
    dependent_binding: Option<HostedDeviceBinding>, dependent_shared: u64,
) {
    let chain = &mut *exact.exact;
    let target = match exact.target {
        KeptLocation::Main => chain.target.as_mut(),
        KeptLocation::Wall(index) => chain.walled.get_mut(index),
    };
    if let Some(KeptTarget { finish: TargetFinish::Component { core, .. }, .. }) = target
    {
        if core.is_none() {
            *core = Some(CoreTail { record, dependent_inst, dependent_binding, dependent_shared });
        }
    }
}

/// Box `tail` without aborting on exhaustion.
unsafe fn try_box_tail<F>(tail: F) -> Result<CallbackTail, i32>
where
    F: FnOnce(&mut HostedProviderCallbackDispatcher<'_>, Result<u64, i32>) -> Result<u64, i32>
        + 'static,
{
    let layout = core::alloc::Layout::new::<F>();
    if layout.size() == 0 {
        return Ok(alloc::boxed::Box::new(tail));
    }
    let _durable = crate::allocator::enter_durable();
    let raw = alloc::alloc::alloc(layout) as *mut F;
    if raw.is_null() { return Err(STATUS_INSUFFICIENT_RESOURCES); }
    raw.write(tail);
    Ok(alloc::boxed::Box::from_raw(raw))
}

enum HeldTail<F> {
    Inline(F),
    Boxed(CallbackTail, TailPermit),
}

struct TailPermit(*mut Chain);

impl Drop for TailPermit {
    fn drop(&mut self) {
        unsafe { (&mut *self.0).pending_tails -= 1; }
    }
}

/// Run `body`, then `tail` on its result. In keep mode the tail is boxed and its slot reserved
/// before `body` can enter anything; a kept body pushes the tail instead of running it.
pub(super) unsafe fn with_tail<F>(
    dispatch: &mut HostedProviderCallbackDispatcher<'_>,
    body: impl FnOnce(&mut HostedProviderCallbackDispatcher<'_>) -> Result<u64, i32>,
    tail: F,
) -> Result<u64, i32>
where
    F: FnOnce(&mut HostedProviderCallbackDispatcher<'_>, Result<u64, i32>) -> Result<u64, i32>
        + 'static,
{
    let held = match chain() {
        Some(chain) => {
            let Some(owed) = chain.pending_tails.checked_add(1) else {
                return Err(STATUS_INSUFFICIENT_RESOURCES);
            };
            let _durable = crate::allocator::enter_durable();
            chain.tails.try_reserve(owed).map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
            let boxed = try_box_tail(tail)?;
            chain.pending_tails = owed;
            HeldTail::Boxed(boxed, TailPermit(chain))
        }
        None => HeldTail::Inline(tail),
    };
    let result = body(dispatch);
    match held {
        HeldTail::Boxed(tail, permit) => {
            let chain = &mut *permit.0;
            if chain.target.is_some() || !chain.walled.is_empty() {
                // The tail reservation preceded body entry, including nested dispatches.
                chain.tails.push(tail);
                Err(CALLBACK_KEPT)
            } else {
                tail(dispatch, result)
            }
        }
        HeldTail::Inline(tail) => tail(dispatch, result),
    }
}

/// `_with_dispatch`'s own work after its adapter returns.
pub(super) struct OuterTail {
    pub(super) record: HostedProviderCallbackRecord,
    pub(super) callback_args: [u64; 4],
    pub(super) provider_stack: [u64; 8],
    pub(super) dependent_shared: u64,
    pub(super) saved_dependent_irql: Option<u8>,
    pub(super) _device_dispatch_context: Option<HostedDeviceDispatchContextGuard>,
    pub(super) _dependency_lease: HostedProviderDependencyDispatchLease,
}

impl OuterTail {
    /// Restore the dependent's IRQL, count the completion and encode the reply word.
    pub(super) unsafe fn finish(self, result: Result<u64, i32>) -> u64 {
        if let Some(saved) = self.saved_dependent_irql {
            write_volatile((self.dependent_shared + SH_HOSTED_CURRENT_IRQL) as *mut u8, saved);
        }
        if result.is_ok() {
            record_provider_protocol_receive_completion(self.record);
        }
        HOSTED_PROVIDER_CALLBACK_COMPLETIONS.fetch_add(1, Ordering::Relaxed);
        trace_hosted_provider_callback(
            b"done", self.record, self.callback_args, &self.provider_stack, result);
        match result {
            Ok(value) => value,
            Err(status) => {
                trace_hosted_provider_callback_failure_stage(self.record, b"service", status);
                hosted_provider_callback_failure(status)
            }
        }
    }
}

/// How a provider-callback service ended.
pub(super) enum CallbackService {
    Replied(u64),
    /// The dependent is still running; the service's step owes the reply.
    Kept(PendingCallback),
    /// A stopped dependent still owns the provider's Call and every callback tail.
    /// Its caller must park the exact Reply; it cannot turn this into a result word.
    Walled(PendingWallCallback),
}

#[must_use = "a kept provider callback is owed its service step"]
pub(super) struct PendingCallback {
    target: KeptTarget,
    tails: Vec<CallbackTail>,
    outer: OuterTail,
}

#[must_use = "a stopped callback must retain its provider Reply and every target"]
pub(super) struct PendingWallCallback {
    primary: KeptTarget,
    other: Option<KeptTarget>,
    extra: Vec<KeptTarget>,
    tails: Vec<CallbackTail>,
    outer: OuterTail,
}

impl PendingWallCallback {
    /// Register the first stopped target under the provider's reserved service row. Every
    /// other target and tail remains in that row's step, so a wall fence retains them all.
    pub(super) fn into_step(
        self, caller: nt_process::native_handle::NativeHandleCaller,
    ) -> (KeptPump, ProviderCallbackStep) {
        let Self { primary, other, extra, tails, outer } = self;
        let KeptTarget { kept, finish, extras: nested } = primary;
        (kept, ProviderCallbackStep {
            finish, tails, outer, caller, held_target: other.map(HeldTarget::Other),
            extra_targets: nested, more_targets: extra,
        })
    }
}

impl PendingCallback {
    /// After the adapter returned: the kept target and its tails, if it was kept.
    pub(super) unsafe fn from_scope(
        scope: &mut KeepScope, result: Result<u64, i32>, outer: OuterTail,
    ) -> CallbackService {
        let outer = match scope.take_walled(outer) {
            Ok(wall) => return CallbackService::Walled(wall),
            Err(outer) => outer,
        };
        if result == Err(CALLBACK_KEPT) {
            if let Some((target, tails)) = scope.take_kept() {
                return CallbackService::Kept(Self { target, tails, outer });
            }
        }
        CallbackService::Replied(outer.finish(result))
    }

    pub(super) fn into_step(
        self, caller: nt_process::native_handle::NativeHandleCaller,
    ) -> (KeptPump, ProviderCallbackStep) {
        let Self { target, tails, outer } = self;
        let KeptTarget { kept, finish, extras } = target;
        (kept, ProviderCallbackStep {
            finish, tails, outer, caller, held_target: None,
            extra_targets: extras, more_targets: Vec::new(),
        })
    }
}

/// Only one extra stopped target can occupy the inline callback fence. Its two forms
/// share storage; further targets remain in the pre-reserved vectors.
enum HeldTarget {
    Other(KeptTarget),
    Retained(KeptPump),
}

/// The service step of a provider callback whose dependent had not returned (#420).
pub(crate) struct ProviderCallbackStep {
    finish: TargetFinish,
    tails: Vec<CallbackTail>,
    outer: OuterTail,
    caller: nt_process::native_handle::NativeHandleCaller,
    held_target: Option<HeldTarget>,
    extra_targets: Vec<KeptTarget>,
    more_targets: Vec<KeptTarget>,
}


pub(crate) enum ProviderCallbackProgress {
    Reply(u64),
    /// A later callback target stopped; the same service row keeps this step and pump.
    Again(ProviderCallbackStep, component_scheduler::HostedPumpRestore),
    /// A stopped target cannot join the current row. Fence this entire step, including the
    /// target, all adapter tails and the provider's Reply envelope.
    Fence(ProviderCallbackStep),
}

impl ProviderCallbackStep {
    /// A true returned callback may reply. A stopped target remains in the service row.
    pub(crate) unsafe fn complete(
        self, pr: crate::spawn_hosts::PumpResult,
    ) -> ProviderCallbackProgress {
        if self.held_target.is_some() || !self.extra_targets.is_empty()
            || !self.more_targets.is_empty()
        {
            return ProviderCallbackProgress::Fence(self);
        }
        let Self { finish, tails, outer, caller, .. } = self;
        let mut result = finish.finish(pr);
        let mut dispatch = callback_dispatcher(caller);
        let owed = tails.len();
        let end = nt_component_suspension::run_tails(
            tails, result, || Err(STATUS_INSUFFICIENT_RESOURCES),
            |tail, result| {
                // A tail that dispatches again may be kept again.
                let Ok(mut scope) = KeepScope::enter_reserving(true, owed) else {
                    // No keep capacity: the tail runs on the refusal before entering anything.
                    return nt_component_suspension::TailRun::Done(
                        tail(&mut dispatch, Err(STATUS_INSUFFICIENT_RESOURCES)));
                };
                let next = tail(&mut dispatch, result);
                match (next == Err(CALLBACK_KEPT) || scope.has_walled())
                    .then(|| scope.take_kept()).flatten() {
                    Some((target, inner)) => nt_component_suspension::TailRun::Kept(target, inner),
                    None => nt_component_suspension::TailRun::Done(next),
                }
            },
        );
        result = match end {
            nt_component_suspension::ChainEnd::Finished(result) => result,
            nt_component_suspension::ChainEnd::Refused(target, result) => {
                let KeptTarget { kept, finish, extras } = target;
                match kept.into_walled_pump() {
                    Ok(pump) => return ProviderCallbackProgress::Again(Self {
                        finish, tails: Vec::new(), outer, caller,
                        held_target: None, extra_targets: extras,
                        more_targets: Vec::new(),
                    }, pump),
                    Err(kept) => match kept.fence() {
                        component_scheduler::service_continuation::KeptFence::Result(_) => result,
                        component_scheduler::service_continuation::KeptFence::Walled(kept) =>
                            return ProviderCallbackProgress::Fence(Self {
                                finish, tails: Vec::new(), outer, caller,
                                held_target: Some(HeldTarget::Retained(kept)),
                                extra_targets: extras, more_targets: Vec::new(),
                            }),
                    },
                }
            }
            nt_component_suspension::ChainEnd::Kept(target, tails) => {
                // The step's remaining continuation for the same parked provider lane.
                let (kept, step) = PendingCallback { target, tails, outer }.into_step(caller);
                let (kept, mut step) = match kept.into_walled_pump() {
                    Ok(pump) => return ProviderCallbackProgress::Again(step, pump),
                    Err(kept) => (kept, step),
                };
                return match kept.into_continuing_pump() {
                    Ok(pump) => ProviderCallbackProgress::Again(step, pump),
                    Err(kept) => {
                        // No exact continuing row owns this target. Hold the target and the
                        // provider Reply in this row's physical fence.
                        step.held_target = Some(HeldTarget::Retained(kept));
                        ProviderCallbackProgress::Fence(step)
                    }
                };
            }
        };
        ProviderCallbackProgress::Reply(outer.finish(result))
    }
}

/// The lane service's dispatcher, rebuilt for a step that runs at a root boundary.
pub(super) fn callback_dispatcher(
    caller: nt_process::native_handle::NativeHandleCaller,
) -> impl FnMut(
    HostedProviderCallbackRecord, DriverInstance, u64, [u64; 4],
    [u64; PROVIDER_CALLBACK_STACK_QWORDS],
) -> Result<u64, HostedComponentDispatchError> {
    move |record, dependent_inst, exec_code_va, args, stack_args| unsafe {
        dispatch_hosted_component_target(
            record.dependent_instance, dependent_inst, exec_code_va, record.target, args,
            stack_args, caller,
        )
    }
}
