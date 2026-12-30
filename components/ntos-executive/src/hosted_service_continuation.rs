//! Services whose inner pump stopped unfinished (#420).
//!
//! A service the running lane X called pumps another component. When that pump stops before
//! its dispatch finishes, the service has no result yet. The contract is
//! `nt_component_suspension::ServiceContinuations`:
//!
//! - With a lane X, the service registers its typed post-pump step and the kept pump, and X's
//!   parent stays parked (`ServiceAwait`). X's pump intercepts the reply it was about to send
//!   and yields that parent's restore to X's owner, whose retries are no-effect refusals
//!   until the service settles. The kept pump is driven at root boundaries; when it finishes,
//!   the step builds X's true reply, the parent is handed to X's owner, and the restore's
//!   receive continuation sends that reply first.
//! - At root level there is no X: the caller waits in a root progress loop and returns the
//!   true result itself.
//!
//! A fenced inner pump never runs its step and never replies; every resource stays held.

use super::*;
use crate::spawn_hosts::shared_ingress::owner::runtime::nested;
use nt_component_suspension::{
    Completion, PumpProgress, ServiceContinuations, ServiceReservation, SettledParent,
    TailCompletion,
};

/// X's true reply. The intercepted envelope supplies its Reply object and, unless the step
/// names one, its message shape.
#[derive(Clone, Copy)]
pub(crate) struct ServiceReply {
    pub(crate) info: Option<u64>,
    pub(crate) words: [u64; 4],
}

impl ServiceReply {
    /// A one-word status reply, the shape of most service labels.
    pub(crate) fn status(status: i32) -> Self {
        Self { info: None, words: [status as u32 as u64, 0, 0, 0] }
    }
}

/// The post-pump half of one service, typed per family. It runs once on the true result.
pub(crate) enum ServiceStep {
    /// `ZwUnloadDriver` from a hosted driver: finish the unload and reply its status.
    ZwUnloadDriver(crate::driver_launch::hosted_zw_load_driver::PendingZwUnload),
    /// `ZwLoadDriver` from a hosted driver: the rest of DriverEntry's load (publication,
    /// reinitialization callbacks, rollback) and its status.
    ZwLoadDriver(crate::driver_launch::hosted_zw_load_driver::PendingZwLoad),
    /// DriverEntry returned with its source still parked. This no-pump row owns the true
    /// result and waits for the exact source Reply envelope before restoring the parent.
    ZwLoadTerminal(crate::driver_launch::hosted_zw_load_driver::PendingZwLoadTerminal),
    /// A hosted dependent's provider export: the dispatch's finish and the export's tail.
    ProviderExport(crate::driver_launch::ProviderExportStep),
    /// A routed WDDM bridge call from win32k: the worker finish and the caller write-back.
    WddmBridge(crate::driver_launch::WddmBridgeStep),
    /// A provider's callback into a dependent: the target's finish, every adapter tail and
    /// the service's outer tail.
    ProviderCallback(crate::driver_launch::ProviderCallbackStep),
    /// A class driver's CONNECT forward: the kept alias or configure stage, the remaining
    /// stages and the tail that parks the class driver's Call.
    ConnectSubmit(crate::driver_launch::PendingConnectSubmit),
}



/// What a step owes X once its pump has returned: a reply, or (for a CONNECT submit whose
/// stages all returned) parking X's Call on its retained service, which only X's restored
/// receive may do.
pub(crate) enum ServiceAnswer {
    Reply(ServiceReply),
    ParkConnect(crate::driver_launch::ParkedConnect),
}

/// What X's restored receive does first.
pub(crate) enum ServiceDelivery {
    Reply(crate::spawn_hosts::DeferredReply),
    /// Park the Call, then reply the returned status if parking was refused.
    ParkConnect(crate::spawn_hosts::DeferredReply, crate::driver_launch::ParkedConnect),
}

impl ServiceStep {
    /// Diagnostic family only. The retained row still owns the step and its Reply.
    fn trace_kind(&self) -> u64 {
        match self {
            Self::ZwUnloadDriver(_) => 1,
            Self::ZwLoadDriver(_) => 2,
            Self::ZwLoadTerminal(_) => 3,
            Self::ProviderExport(_) => 4,
            Self::WddmBridge(_) => 5,
            Self::ProviderCallback(_) => 6,
            Self::ConnectSubmit(_) => 7,
        }
    }

    /// A second continuation cannot be retried recursively on its own uncertain result.
    /// Both supported steps carry a slot reserved before their first native effect.
    unsafe fn quarantine_refused(
        self, uncertain: crate::spawn_hosts::PumpResult,
    ) -> Result<(), (crate::spawn_hosts::PumpResult, Self)> {
        match self {
            Self::ZwLoadDriver(pending) => pending.quarantine_refused(uncertain),
            Self::ConnectSubmit(mut pending) => {
                let Some(slot) = pending.take_quarantine_slot() else {
                    return Err((uncertain, Self::ConnectSubmit(pending)));
                };
                slot.publish_captured(SourceQuarantineOwner::RefusedStep(
                    Self::ConnectSubmit(pending), uncertain,
                ));
                Ok(())
            }
            step => Err((uncertain, step)),
        }
    }

    /// Keep CONNECT's exact source Reply with a wall even when a registered continuation
    /// cannot accept its next step. The slot was allocated before the first port effect.
    pub(crate) unsafe fn quarantine_wall(
        mut self, kept: KeptPump, channel: Option<&crate::spawn_hosts::PumpChannel>,
    ) -> Result<(), (KeptPump, Self)> {
        let slot = match &mut self {
            Self::ConnectSubmit(pending) => pending.take_quarantine_slot(),
            _ => None,
        };
        let Some(slot) = slot else { return Err((kept, self)) };
        let owner = SourceQuarantineOwner::Kept(kept, self);
        if let Some(channel) = channel { slot.publish(channel, owner); }
        else { slot.publish_captured(owner); }
        Ok(())
    }

    /// Run the step once at a root boundary, where X is parked: a CONNECT park is handed to
    /// X's restored receive instead of being made here.
    #[inline(never)]
    pub(crate) unsafe fn answer(self, result: crate::spawn_hosts::PumpResult) -> Option<ServiceAnswer> {
        match self {
            Self::ZwLoadDriver(pending) => Self::answer_zw_load(pending, result),
            Self::ConnectSubmit(pending) => Self::answer_connect(pending, result),
            step => step.complete(result).map(ServiceAnswer::Reply),
        }
    }

    /// Keep the Zw load continuation in a separate native frame. A pending load owns a
    /// large driver-entry state, which must not share a stack frame with CONNECT's state.
    #[inline(never)]
    unsafe fn answer_zw_load(
        pending: crate::driver_launch::hosted_zw_load_driver::PendingZwLoad,
        result: crate::spawn_hosts::PumpResult,
    ) -> Option<ServiceAnswer> {
        use crate::driver_launch::hosted_zw_load_driver::ZwLoadRun;
        match pending.complete(result) {
                ZwLoadRun::Reply(status) => Some(ServiceAnswer::Reply(ServiceReply::status(status))),
                ZwLoadRun::Quarantined => None,
                ZwLoadRun::Terminal(terminal, source) => {
                    if let Err(owner) = source.quarantine_terminal(terminal) {
                        print_str(b"[service] Zw terminal quarantine slot missing; owner fenced\n");
                        core::mem::forget(owner);
                    }
                    None
                }
                // A reinitialization callback stopped unfinished: it continues this same row.
                ZwLoadRun::Kept(kept, pending) => match kept.register(
                    continuing_slot(), Self::ZwLoadDriver(pending),
                ) {
                    ServiceRegistration::Registered => Some(ServiceAnswer::Reply(
                        ServiceReply::status(nt_status::NtStatus::PENDING.raw()))),
                    ServiceRegistration::Refused(uncertain, step) =>
                        fence_refused_continuation(uncertain, step),
                    ServiceRegistration::WallUnregistered(kept, step) => {
                        let owner = match step {
                            Self::ZwLoadDriver(pending) => pending.quarantine_wall(kept),
                            step => Err((kept, step)),
                        };
                        if let Err((kept, step)) = owner {
                            retain_continuing_wall(kept, step);
                        }
                        None
                    }
                },
        }
    }

    /// CONNECT may carry a second staged pump and a parked Call. Keep its local frame
    /// separate from Zw load and the outer service row.
    #[inline(never)]
    unsafe fn answer_connect(
        pending: crate::driver_launch::PendingConnectSubmit,
        result: crate::spawn_hosts::PumpResult,
    ) -> Option<ServiceAnswer> {
        use crate::driver_launch::SubmitRun;
        match pending.complete(result) {
            SubmitRun::Reply((status, accepted)) => Some(ServiceAnswer::Reply(ServiceReply {
                info: None, words: [status as u32 as u64, u64::from(accepted), 0, 0],
            })),
            SubmitRun::Park(parked) => Some(ServiceAnswer::ParkConnect(parked)),
            // A later stage stopped unfinished: it continues this same row.
            SubmitRun::Kept(kept, pending) => match kept.register(
                continuing_slot(), Self::ConnectSubmit(pending),
            ) {
                ServiceRegistration::Registered => Some(ServiceAnswer::Reply(
                    ServiceReply::status(nt_status::NtStatus::PENDING.raw()))),
                ServiceRegistration::Refused(uncertain, step) =>
                    fence_refused_continuation(uncertain, step),
                ServiceRegistration::WallUnregistered(kept, step) => {
                    if let Err((kept, step)) = step.quarantine_wall(kept, None) {
                        retain_continuing_wall(kept, step);
                    }
                    None
                }
            },
        }
    }

    /// Run the step once on its pump's result. A refused registration runs it at once on the
    /// uncertain result, so the service's own tail still releases what it holds.
    #[inline(never)]
    pub(crate) unsafe fn complete(self, result: crate::spawn_hosts::PumpResult) -> Option<ServiceReply> {
        match self {
            // Runs where the service runs, with X executing: a park is made at once.
            Self::ConnectSubmit(pending) => match Self::answer_connect(pending, result)? {
                ServiceAnswer::Reply(reply) => Some(reply),
                ServiceAnswer::ParkConnect(parked) => Some(match parked.park() {
                    Some((status, accepted)) => ServiceReply {
                        info: None, words: [status as u32 as u64, u64::from(accepted), 0, 0],
                    },
                    None => ServiceReply::status(nt_status::NtStatus::PENDING.raw()),
                }),
            },
            // Runs where the service runs, on an uncertain result: no row can wait for workers.
            Self::ZwUnloadDriver(pending) => Some(ServiceReply::status(
                pending.finish(result).unwrap_or(nt_status::NtStatus::DEVICE_BUSY.raw()))),
            Self::ZwLoadTerminal(_) => None,
            // Runs where the service runs: a further kept pump has no row of its own here, so
            // it is answered on the uncertain result through `answer`.
            Self::ZwLoadDriver(pending) => match Self::answer_zw_load(pending, result)? {
                ServiceAnswer::Reply(reply) => Some(reply),
                ServiceAnswer::ParkConnect(_) => unreachable!("a load never parks a CONNECT"),
            },
            Self::ProviderExport(step) => Some(ServiceReply {
                info: None, words: [step.complete(result), 0, 0, 0],
            }),
            Self::ProviderCallback(step) => {
                use crate::driver_launch::ProviderCallbackProgress;
                match step.complete(result) {
                    ProviderCallbackProgress::Reply(value) =>
                        Some(ServiceReply { info: None, words: [value, 0, 0, 0] }),
                    ProviderCallbackProgress::Again(step, pump) => {
                        retain_refused_callback(Some(pump), step);
                        None
                    }
                    ProviderCallbackProgress::Fence(step) => {
                        retain_refused_callback(None, step);
                        None
                    }
                }
            }
            // WDDM is driven by the retained row, which may retry or fence its post-provider
            // tail. Calling the synchronous completion path would lose that owner.
            Self::WddmBridge(_) => unreachable!("WDDM requires retained service completion"),
        }
    }
}

type Services = ServiceContinuations<
    nested::NestedRestoreTicket, nested::ParkedParentHandle, ServiceStep, HostedPumpRestore,
    crate::spawn_hosts::DeferredReply, ServiceAnswer,
>;

static mut SERVICES: Services = ServiceContinuations::new();
/// Unfinished pumps whose caller already saw an uncertain result. The root still drives each
/// retryable one to the end of its dispatch, so its lanes and rows are released; nothing is
/// replayed, and a non-retryable one stays fenced with every resource.
static mut FENCED: Vec<HostedPumpRestore> = Vec::new();
/// A wall whose reserved service slot was unavailable still owns the exact source Reply.
/// Its caller stops the physical pump without ReplyRecv after moving this row here.
struct UnregisteredWall {
    kept: KeptPump,
    step: ServiceStep,
    channel: crate::spawn_hosts::PumpChannel,
    reply_cap: u64,
    route: Option<nt_component_suspension::peer_registry::PeerRoute>,
}
static mut UNREGISTERED_WALLS: Vec<UnregisteredWall> = Vec::new();
/// A continuing service already has an intercepted Reply in SERVICES. If its next step
/// cannot register, keep that stopped child and step while the original row is fenced.
static mut CONTINUING_WALLS: Vec<(KeptPump, ServiceStep)> = Vec::new();
/// An impossible missing pre-entry slot still keeps the refused semantic step. The exact
/// service row is quarantined first, so this fallback cannot release its source Reply.
static mut CONTINUING_REFUSED_STEPS: Vec<(crate::spawn_hosts::PumpResult, ServiceStep)> = Vec::new();
/// A parked service whose reserved tail could not be registered remains an exact physical
/// fence. No reply or provider retry is possible from this sidecar.
static mut FENCED_TAILS: Vec<(nested::ParkedParentHandle, ServiceStep)> = Vec::new();
/// A refused callback continuation keeps its stopped pump and every tail. Its caller must
/// withhold the Reply when completion returns None.
static mut REFUSED_CALLBACKS: Vec<(Option<HostedPumpRestore>, crate::driver_launch::ProviderCallbackStep)> = Vec::new();

unsafe fn retain_refused_callback(
    pump: Option<HostedPumpRestore>, step: crate::driver_launch::ProviderCallbackStep,
) {
    let _durable = crate::allocator::enter_durable();
    let owner = (pump, step);
    let retained = &mut *core::ptr::addr_of_mut!(REFUSED_CALLBACKS);
    if retained.try_reserve(1).is_err() { core::mem::forget(owner); }
    else { retained.push(owner); }
}

fn services() -> &'static mut Services {
    unsafe { &mut *core::ptr::addr_of_mut!(SERVICES) }
}

/// Inspect the exact intercepted row at a root owner boundary without moving its envelope or
/// parent. The caller must separately authenticate the ticket's physical route and dispatch.
pub(crate) fn with_services<T>(observe: impl FnOnce(&Services) -> T) -> T {
    observe(unsafe { &*core::ptr::addr_of!(SERVICES) })
}

/// One continuation row's capacity, held by a lane's service from before it enters any
/// dispatch, so keeping its step can never be refused for capacity after an entered effect.
#[must_use = "hold the slot until the service has replied or registered its step"]
pub(crate) struct ServiceSlot(Option<ServiceReservation>);

/// A callback's no-reply owner, allocated before dependent entry.
pub(crate) struct CallbackQuarantineSlot {
    raw: *mut CallbackQuarantine,
    route: nt_component_suspension::peer_registry::PeerRoute,
    tcb: u64,
    pml4: u64,
    reply_cap: u64,
}

/// A pre-entry no-reply slot for any service whose source Reply must remain paired with
/// a stopped semantic owner. Callback and CONNECT use the same allocation-free fence.
pub(crate) type SourceQuarantineSlot = CallbackQuarantineSlot;

struct CallbackQuarantine {
    next: *mut CallbackQuarantine,
    route: nt_component_suspension::peer_registry::PeerRoute,
    tcb: u64,
    pml4: u64,
    reply_cap: u64,
    route_still_matches: bool,
    owner: CallbackQuarantineOwner,
}

pub(crate) enum CallbackQuarantineOwner {
    Kept(KeptPump, ServiceStep),
    Pump(HostedPumpRestore, ServiceStep),
    Step(ServiceStep),
    ParkedTail(nested::ParkedParentHandle, ServiceStep),
    ZwLoad(crate::driver_launch::hosted_zw_load_driver::RetainedZwLoad),
    ZwUnload(crate::driver_launch::hosted_zw_load_driver::RetainedZwUnload),
    /// A refused intercept never reruns the semantic tail against an uncertain pump result.
    /// Keep both with the physical source Reply until its exact row can be reconciled.
    RefusedStep(ServiceStep, crate::spawn_hosts::PumpResult),
}
pub(crate) type SourceQuarantineOwner = CallbackQuarantineOwner;

static mut CALLBACK_QUARANTINES: *mut CallbackQuarantine = core::ptr::null_mut();

impl CallbackQuarantineSlot {
    pub(crate) unsafe fn reserve(
        channel: &crate::spawn_hosts::PumpChannel, reply_cap: u64,
    ) -> Result<Self, i32> {
        if reply_cap == 0
            || crate::spawn_hosts::query_component_reply_binding(channel.tcb, reply_cap)
                != Ok(nt_component_suspension::ReplyBindingObservation::BoundToTarget)
        { return Err(STATUS_INVALID_DEVICE_REQUEST); }
        let route = crate::spawn_hosts::shared_ingress::owner::runtime::channel_route(channel)
            .ok().flatten().ok_or(STATUS_INVALID_DEVICE_REQUEST)?;
        let _durable = crate::allocator::enter_durable();
        let raw = alloc::alloc::alloc(core::alloc::Layout::new::<CallbackQuarantine>())
            as *mut CallbackQuarantine;
        if raw.is_null() { return Err(STATUS_INSUFFICIENT_RESOURCES); }
        Ok(Self { raw, route, tcb: channel.tcb, pml4: channel.pml4, reply_cap })
    }

    pub(crate) unsafe fn publish(
        self, channel: &crate::spawn_hosts::PumpChannel, owner: CallbackQuarantineOwner,
    ) {
        let route_still_matches = channel.ingress_route == Some(self.route)
            && channel.tcb == self.tcb && channel.pml4 == self.pml4
            && channel.reply_cap == self.reply_cap
            && crate::spawn_hosts::shared_ingress::owner::runtime::channel_route(channel)
                .ok().flatten() == Some(self.route);
        self.publish_with_observation(owner, route_still_matches);
    }

    /// A continuing step no longer has the channel borrow. The slot retains its captured
    /// pre-entry route and Reply, without claiming a fresh physical observation.
    pub(crate) unsafe fn publish_captured(self, owner: SourceQuarantineOwner) {
        self.publish_with_observation(owner, false);
    }

    unsafe fn publish_with_observation(mut self, owner: CallbackQuarantineOwner,
        route_still_matches: bool,
    ) {
        self.raw.write(CallbackQuarantine {
            next: *core::ptr::addr_of!(CALLBACK_QUARANTINES),
            route: self.route, tcb: self.tcb, pml4: self.pml4,
            reply_cap: self.reply_cap, route_still_matches, owner,
        });
        *core::ptr::addr_of_mut!(CALLBACK_QUARANTINES) = self.raw;
        self.raw = core::ptr::null_mut();
    }
}

impl Drop for CallbackQuarantineSlot {
    fn drop(&mut self) {
        if !self.raw.is_null() {
            unsafe { alloc::alloc::dealloc(self.raw as *mut u8,
                core::alloc::Layout::new::<CallbackQuarantine>()); }
        }
    }
}

impl ServiceSlot {
    fn take(&mut self) -> Option<ServiceReservation> { self.0.take() }
}

impl Drop for ServiceSlot {
    fn drop(&mut self) {
        if let Some(reservation) = self.0.take() { services().release(reservation); }
    }
}

/// A step's own tail keeping another pump continues the step's existing row; it needs no
/// capacity of its own.
pub(crate) fn continuing_slot() -> ServiceSlot { ServiceSlot(None) }

/// Reserve before the service enters anything; a refusal is a pre-entry resource failure.
pub(crate) unsafe fn reserve_slot() -> Result<ServiceSlot, i32> {
    let _durable = crate::allocator::enter_durable();
    services().reserve().map(|reservation| ServiceSlot(Some(reservation)))
        .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)
}

/// Register a service already parked before its first provider effect. The reserved row owns
/// the exact parent and tail before the outer Reply can be intercepted. A refused transition
/// returns both move-only owners; it never authorizes a synthetic terminal reply.
pub(crate) unsafe fn register_parked_tail(
    mut slot: ServiceSlot, parent: nested::ParkedParentHandle, step: ServiceStep,
) -> Result<(), (nested::ParkedParentHandle, ServiceStep)> {
    if nested::await_kept_service(&parent).is_err() { return Err((parent, step)); }
    let Some(reservation) = slot.take() else { return Err((parent, step)); };
    let ticket = parent.ticket();
    match services().register_tail_reserved(reservation, ticket, parent, step) {
        Ok(()) => {
            trace(b"tail-registered", ticket);
            Ok(())
        }
        Err(refused) => Err((refused.parent, refused.step)),
    }
}

/// Preserve a parked caller and its move-only service state after an impossible duplicate
/// registration or uncertain service-await transition. Even allocation refusal cannot allow
/// the caller or target to be reused: the final fallback intentionally leaks both owners.
pub(crate) unsafe fn fence_unregistered_tail(
    parent: nested::ParkedParentHandle, step: ServiceStep,
) {
    let _durable = crate::allocator::enter_durable();
    let fenced = &mut *core::ptr::addr_of_mut!(FENCED_TAILS);
    if fenced.try_reserve(1).is_err() {
        core::mem::forget((parent, step));
        return;
    }
    fenced.push((parent, step));
}

/// The service step currently running at a root boundary. A pump its tail enters that stops
/// unfinished is kept for the same parked parent ([`Completion::Again`]), never waited for.
static mut CONTINUING: Option<nested::NestedRestoreTicket> = None;
/// The remaining step and pump such a tail kept, collected when its step returns.
static mut CONTINUED: Option<(nested::NestedRestoreTicket, ServiceStep, HostedPumpRestore)> = None;

struct ContinuingScope(Option<nested::NestedRestoreTicket>);
impl ContinuingScope {
    unsafe fn enter(key: nested::NestedRestoreTicket) -> Self {
        Self(core::mem::replace(&mut *core::ptr::addr_of_mut!(CONTINUING), Some(key)))
    }
}
impl Drop for ContinuingScope {
    fn drop(&mut self) { unsafe { *core::ptr::addr_of_mut!(CONTINUING) = self.0; } }
}

/// Whether a service step is running at this root boundary (its pumps are its own).
pub(in crate::driver_launch) unsafe fn continuing_service() -> bool { continuing().is_some() }

/// Read the exact external service ticket before entering a child scheduler scope.
pub(super) unsafe fn continuing_service_ticket() -> Option<nested::NestedRestoreTicket> {
    continuing()
}

unsafe fn continuing() -> Option<nested::NestedRestoreTicket> {
    // Only at the root boundary that runs the step; a nested scope has its own owner.
    if component_scheduler::is_active() { return None; }
    *core::ptr::addr_of!(CONTINUING)
}

/// Whose wait an unfinished pump's service is: lane X's parked parent, or the step of a
/// service already continuing for X.
enum KeptParent {
    Parked(nested::ParkedParentHandle),
    Continuing(nested::NestedRestoreTicket),
    /// A stopped target's parked parent may move into the registered service row only so
    /// its Reply envelope is intercepted; the row fences parent, step and pump together.
    Wall(nested::ParkedParentHandle),
}

/// An unfinished pump and the parked parent of the lane X whose service ran it. Only the
/// service that owns the whole post-pump state may register its step; every frame between
/// returns this upward without any effect.
#[must_use = "register the service's step, or fence the pump"]
pub(crate) struct KeptPump {
    pump: HostedPumpRestore,
    parent: KeptParent,
}

/// A caller without a service step may receive a result only after a genuine returned or
/// non-wall uncertain pump. A stopped source must keep the whole semantic owner instead.
pub(crate) enum KeptFence {
    Result(crate::spawn_hosts::PumpResult),
    Walled(KeptPump),
}

/// A registered service has an exact row that intercepts X's outgoing Reply. A stopped
/// target with no such row must travel to the caller's no-reply boundary as a move-only
/// owner; it cannot be represented by PENDING or an uncertain PumpResult.
pub(crate) enum ServiceRegistration {
    Registered,
    Refused(crate::spawn_hosts::PumpResult, ServiceStep),
    WallUnregistered(KeptPump, ServiceStep),
}

pub(crate) enum RootFence {
    Result(crate::spawn_hosts::PumpResult),
    Walled(RootTurnPump),
}

/// How a service's pump ended for its caller.
#[must_use = "a kept pump is owed a registered step or a fence"]
pub(crate) enum ServicePump {
    /// The dispatch finished; this is its true result.
    Finished(crate::spawn_hosts::PumpResult),
    /// Unfinished while lane X is parked for it.
    Kept(KeptPump),
    /// Unfinished at root level inside a turn that may not block. The caller's own owner
    /// keeps it and the next root turn continues it ([`RootTurnPump`]).
    RootTurn(RootTurnPump),
    /// The pump entered an uncertain effect. It is fenced with every resource it holds; the
    /// caller sees an uncertain, never completed, result.
    Fenced(crate::spawn_hosts::PumpResult),
}

/// A root-level pump whose caller runs inside a turn that may not block (#420). Its owner
/// keeps it in a typed retained row and calls [`RootTurnPump::resume`] from a later root turn,
/// where the caller's result is finished with the true outcome.
#[must_use = "a root-turn pump is owed a retained owner"]
pub(crate) struct RootTurnPump {
    pump: HostedPumpRestore,
}

/// One root turn's attempt at a retained root pump.
pub(crate) enum RootTurnProgress {
    Finished(crate::spawn_hosts::PumpResult),
    Pending(RootTurnPump),
    /// The pump entered an uncertain effect.
    Fenced(crate::spawn_hosts::PumpResult),
}

impl RootTurnPump {
    pub(crate) fn is_wall(&self) -> bool {
        matches!(self.pump, HostedPumpRestore::WallRetained { .. })
    }
    /// Transfer an unfinished root pump into an already registered service row. The caller
    /// must retain its exact parent and Reply envelope before taking this move-only value.
    pub(crate) fn into_retained_pump(self) -> HostedPumpRestore { self.pump }

    /// Bind a root turn to the exact caller that remained parked across it. Its service
    /// row intercepts that caller's Reply until the pump genuinely finishes.
    pub(crate) fn attach_parent(self, parent: nested::ParkedParentHandle) -> KeptPump {
        let wall = matches!(self.pump, HostedPumpRestore::WallRetained { .. });
        KeptPump {
            pump: self.pump,
            parent: if wall { KeptParent::Wall(parent) } else { KeptParent::Parked(parent) },
        }
    }

    /// Continue the pump once from a root turn; a frame that may block waits for it here.
    pub(crate) unsafe fn resume(self) -> RootTurnProgress {
        if crate::service_sec_image::root_wait_may_block() {
            return await_root(self.pump);
        }
        self.retry_once()
    }

    /// Continue the pump once without waiting, from a root boundary that polls its rows. A
    /// pump parked in its own wait whose wake has not come is handed back unchanged.
    pub(crate) unsafe fn poll(self) -> RootTurnProgress {
        if self.pump.awaiting_own_wake() { return RootTurnProgress::Pending(self); }
        self.retry_once()
    }

    /// What this pump could continue now, as one number that changes with its progress.
    pub(crate) unsafe fn ready_identity(&self) -> Option<u64> { self.pump.ready_identity() }

    unsafe fn retry_once(self) -> RootTurnProgress {
        if matches!(self.pump, HostedPumpRestore::WallRetained { .. }) {
            return RootTurnProgress::Pending(self);
        }
        match retry(self.pump) {
            PumpProgress::Finished(result) => RootTurnProgress::Finished(result),
            PumpProgress::Unfinished(pump) => RootTurnProgress::Pending(Self { pump }),
            PumpProgress::Fenced(pump) => RootTurnProgress::Fenced(fence_pump(pump, b"root-turn")),
        }
    }

    /// Whether a root turn can continue it.
    pub(crate) fn retryable(&self) -> bool { self.pump.retryable_continuation() }

    /// A caller with no retained owner for a root turn: the pump is fenced and driven to the
    /// end of its dispatch, and the caller sees an uncertain result. Each such caller is still
    /// owed a typed retained row (#420); the marker names them.
    pub(crate) unsafe fn fence_unowned(self) -> RootFence {
        if matches!(self.pump, HostedPumpRestore::WallRetained { .. }) {
            return RootFence::Walled(self);
        }
        RootFence::Result(fence_pump(self.pump, b"root-turn-unowned"))
    }
}

/// Settle a pump whose channel parked the running lane itself (`ReplyRequest`). At root
/// level, where there is no lane X, the caller waits here and receives the true result.
pub(in crate::driver_launch) unsafe fn settle(pump: HostedPumpRestore) -> ServicePump {
    match pump {
        mut wall @ HostedPumpRestore::WallRetained { .. } => {
            match wall.take_outer_parent() {
                Some(parent) => ServicePump::Kept(KeptPump {
                    pump: wall, parent: KeptParent::Wall(parent),
                }),
                None => match continuing() {
                    Some(key) => ServicePump::Kept(KeptPump {
                        pump: wall, parent: KeptParent::Continuing(key),
                    }),
                    None => ServicePump::RootTurn(RootTurnPump { pump: wall }),
                },
            }
        }
        HostedPumpRestore::Restored(result) | HostedPumpRestore::Unattributed(result) =>
            ServicePump::Finished(result),
        HostedPumpRestore::Retained { result, ticket, .. } => {
            // The dispatch finished; only the outer parent's restore is owed, and the running
            // lane's reply waits for it.
            crate::spawn_hosts::defer_reply_until_ticket_restored(ticket);
            ServicePump::Finished(result)
        }
        mut unfinished => match unfinished.take_outer_parent() {
            Some(parent) =>
                ServicePump::Kept(KeptPump { pump: unfinished, parent: KeptParent::Parked(parent) }),
            None => match continuing() {
                Some(key) => ServicePump::Kept(KeptPump {
                    pump: unfinished, parent: KeptParent::Continuing(key),
                }),
                None => settle_parentless(unfinished),
            },
        },
    }
}

/// Witness of a root row (#420): no lane holds the execution token, no component scheduler
/// scope is active and no service step is continuing. A pump entered under it parks no outer
/// parent, so it finishes, or is waited for, or comes back for the row to keep: it can never be
/// a lane's kept pump, and never meets a scheduler scope with no owner.
pub(crate) struct RootRow(());

impl RootRow {
    /// Only where this holds may a root row enter a component; elsewhere it enters nothing.
    pub(crate) unsafe fn current() -> Option<Self> {
        (crate::spawn_hosts::shared_ingress::owner::runtime::running_lane().is_none()
            && !component_scheduler::is_active()
            && (*core::ptr::addr_of!(CONTINUING)).is_none())
        .then_some(Self(()))
    }
}

/// Settle a pump a root row entered under `row`. A root turn that may block waits for the true
/// result; one that may not hands the pump back for the row to keep and continue later.
pub(in crate::driver_launch) unsafe fn settle_at_root(
    _row: &RootRow, pump: HostedPumpRestore,
) -> RootTurnProgress {
    match pump {
        wall @ HostedPumpRestore::WallRetained { .. } =>
            RootTurnProgress::Pending(RootTurnPump { pump: wall }),
        HostedPumpRestore::Restored(result) | HostedPumpRestore::Unattributed(result) =>
            RootTurnProgress::Finished(result),
        HostedPumpRestore::Retained { result, ticket, .. } => {
            crate::spawn_hosts::defer_reply_until_ticket_restored(ticket);
            RootTurnProgress::Finished(result)
        }
        unfinished => {
            // No lane was running, so the pump's park found no parent to hold.
            assert!(!unfinished.has_outer_parent(), "a root row's pump parked no lane");
            await_root(unfinished)
        }
    }
}

/// The same for a row that keeps its pump and continues it from later root passes. It never
/// waits in this frame, so the pump may wait for work that only the root's outer loop runs.
pub(in crate::driver_launch) unsafe fn keep_at_root(
    _row: &RootRow, pump: HostedPumpRestore,
) -> RootTurnProgress {
    match pump {
        HostedPumpRestore::Restored(result) | HostedPumpRestore::Unattributed(result) =>
            RootTurnProgress::Finished(result),
        HostedPumpRestore::Retained { result, ticket, .. } => {
            crate::spawn_hosts::defer_reply_until_ticket_restored(ticket);
            RootTurnProgress::Finished(result)
        }
        unfinished => {
            assert!(!unfinished.has_outer_parent(), "a root row's pump parked no lane");
            RootTurnProgress::Pending(RootTurnPump { pump: unfinished })
        }
    }
}

/// Witness of a lane's service (#420): a lane holds the execution token, or a service step is
/// continuing for one. A pump entered under it parks that lane or belongs to that step, so an
/// unfinished one is always kept for the service and never waited for at root.
pub(crate) struct LaneService(());

impl LaneService {
    /// Only where this holds may a lane's service enter a component it keeps.
    pub(crate) unsafe fn current() -> Option<Self> {
        (crate::spawn_hosts::shared_ingress::owner::runtime::running_lane().is_some()
            || continuing().is_some())
        .then_some(Self(()))
    }
}

/// How a lane service's pump ended.
#[must_use = "a kept pump is owed a registered step or a fence"]
pub(crate) enum InService {
    /// The dispatch finished; this is its true result.
    Finished(crate::spawn_hosts::PumpResult),
    /// Unfinished while the lane (or the step continuing for it) is parked for it.
    Kept(KeptPump),
}

/// Settle a pump a lane's service entered under `service`.
pub(in crate::driver_launch) unsafe fn settle_in_service(
    _service: &LaneService, pump: HostedPumpRestore,
) -> InService {
    match pump {
        mut wall @ HostedPumpRestore::WallRetained { .. } => {
            let parent = match wall.take_outer_parent() {
                Some(parent) => KeptParent::Wall(parent),
                None => KeptParent::Continuing(
                    continuing().expect("a wall without a parked parent continues a service")),
            };
            InService::Kept(KeptPump { pump: wall, parent })
        }
        HostedPumpRestore::Restored(result) | HostedPumpRestore::Unattributed(result) =>
            InService::Finished(result),
        HostedPumpRestore::Retained { result, ticket, .. } => {
            crate::spawn_hosts::defer_reply_until_ticket_restored(ticket);
            InService::Finished(result)
        }
        mut unfinished => {
            let parent = match unfinished.take_outer_parent() {
                Some(parent) => KeptParent::Parked(parent),
                // No lane was parked, so the witness is the continuing step.
                None => KeptParent::Continuing(
                    continuing().expect("a lane service's pump parks its lane or continues its step")),
            };
            InService::Kept(KeptPump { pump: unfinished, parent })
        }
    }
}

/// Settle a `RecvFirst` pump whose caller parked lane X itself (DriverEntry). An unfinished
/// pump keeps the caller's parent, which is therefore not restored early; a finished one
/// leaves the parent with the caller, which restores it as before.
pub(in crate::driver_launch) unsafe fn settle_parked(
    pump: HostedPumpRestore, parent: &mut Option<nested::ParkedParentHandle>,
) -> ServicePump {
    let unfinished = !matches!(pump, HostedPumpRestore::Restored(_)
        | HostedPumpRestore::Unattributed(_) | HostedPumpRestore::Retained { .. });
    match parent.take() {
        Some(handle) if matches!(pump, HostedPumpRestore::WallRetained { .. }) =>
            ServicePump::Kept(KeptPump { pump, parent: KeptParent::Wall(handle) }),
        Some(handle) if unfinished =>
            ServicePump::Kept(KeptPump { pump, parent: KeptParent::Parked(handle) }),
        handle => {
            *parent = handle;
            settle(pump)
        }
    }
}

/// Settle an owned File dispatch's pump (#420). The File row is a real owner: a pump with no
/// lane X that cannot be waited for here (a root turn that may not block, a nested child step,
/// a scheduler service) is returned unfinished for the row to keep and a later root boundary
/// to resume. A root caller that may block still waits here for the true result.
pub(in crate::driver_launch) unsafe fn settle_for_file_owner(
    pump: HostedPumpRestore,
) -> HostedPumpRestore {
    // A physical Stop does not settle the File dispatch. Its row must keep the exact
    // semantic owner and parked parent; generic root settling would fence it into a
    // returned result and could release a Reply without provider completion.
    if matches!(pump, HostedPumpRestore::WallRetained { .. }) { return pump; }
    // This File row also owns the enclosing parent of an exact nested receive. Generic
    // settlement treats that parent as a reason to fence a Kept pump, but the ACKed wait
    // and parent must stay together until the scheduler sees its next physical Call.
    if matches!(pump, HostedPumpRestore::NestedAcknowledgedWait(ref pending)
        if pending.retryable || pending.has_entry_file_wait())
    {
        trace_file_owner(b"nested-wait-retained");
        return pump;
    }
    let unfinished = !matches!(pump, HostedPumpRestore::Restored(_)
        | HostedPumpRestore::Unattributed(_) | HostedPumpRestore::Retained { .. });
    // A pump parked in its own wait is kept even where root could block: the root progress
    // loop delivers no hosted syscall, and its wake may need one (#420, #427 A).
    if unfinished && nt_component_suspension::settle_unfinished(
        matches!(pump, HostedPumpRestore::ParkedDispatchWait(_)),
        pump.has_outer_parent(),
        continuing().is_some(),
        component_scheduler::is_active(),
        crate::service_sec_image::root_wait_may_block(),
    ) == nt_component_suspension::UnfinishedSettle::Keep
    {
        trace_file_owner(b"retained");
        return pump;
    }
    match settle(pump) {
        ServicePump::Finished(result) | ServicePump::Fenced(result) =>
            HostedPumpRestore::Restored(result),
        ServicePump::RootTurn(turn) => turn.pump,
        // No File chain runs under a lane's service (call-context map); one that did has no
        // step for that lane's reply.
        ServicePump::Kept(kept) => match kept.fence() {
            KeptFence::Result(result) => HostedPumpRestore::Restored(result),
            KeptFence::Walled(_) => unreachable!("File walls return before generic settlement"),
        },
    }
}

fn trace_file_owner(stage: &[u8]) {
    static TRACED: AtomicU64 = AtomicU64::new(0);
    let n = TRACED.fetch_add(1, Ordering::Relaxed) + 1;
    if n > 16 && !n.is_power_of_two() { return; }
    print_str(b"[service-continuation] file-owner n=");
    print_u64(n);
    print_str(b" stage=");
    print_str(stage);
    print_str(b"\n");
}

/// An explicit detached File invocation can keep this exact already-entered scheduler restore.
/// Check the row again after the pump returned; a copied capability is only a lookup witness.
/// This decision does not restore a ticket, enter a component or send a Reply.
#[inline(never)]
unsafe fn retained_root_restore_exact(
    pump: &HostedPumpRestore,
    owner: &crate::driver_launch::EntryFileWait,
) -> Option<(nested::NestedRestoreTicket, ChildWorkPhysicalIdentity)> {
    use crate::spawn_hosts::shared_ingress::owner::runtime;
    if !(owner.parent.is_none() && owner.owner.current()
        && crate::serial_records::is_root_executor()
        && !crate::dispatcher_bootstrap::is_owned()
        && runtime::running_lane().is_none())
    {
        return None;
    }
    pump.retained_scheduler_restore()
}

/// Where the runtime root could block, let this real File owner deposit its already-entered
/// receive-half restore instead. A request that waits for its own service gives its entry
/// parent back here. All other File and legacy settlement paths stay as before.
pub(in crate::driver_launch) unsafe fn settle_for_retained_file_owner(
    mut pump: HostedPumpRestore,
    owner: Option<crate::driver_launch::EntryFileWait>,
) -> HostedPumpRestore {
    if let Some(owner) = owner.filter(|_| matches!(&pump, HostedPumpRestore::SchedulerYieldRetained(_))) {
        let root_may_block = crate::service_sec_image::root_wait_may_block();
        let scheduler_active = component_scheduler::is_active();
        if root_may_block && !scheduler_active {
            if let Some((ticket, physical)) = retained_root_restore_exact(&pump, &owner) {
                if nt_component_suspension::settle_unfinished_with_root_retry(
                    false, pump.has_outer_parent(), continuing().is_some(),
                    scheduler_active, root_may_block, true,
                ) == nt_component_suspension::UnfinishedSettle::Keep
                {
                    trace_retained_root_restore(&owner, ticket, &physical);
                    return pump;
                }
            }
        }
    }
    pump.release_entry_parent();
    settle_for_file_owner(pump)
}

#[cold]
#[inline(never)]
fn trace_retained_root_restore(
    owner: &crate::driver_launch::EntryFileWait,
    ticket: nested::NestedRestoreTicket,
    physical: &ChildWorkPhysicalIdentity,
) {
    static TRACED: AtomicU64 = AtomicU64::new(0);
    let n = TRACED.fetch_add(1, Ordering::Relaxed) + 1;
    if n > 16 && !n.is_power_of_two() { return; }
    let (row, irp) = owner.trace_candidate();
    let (index, generation) = ticket.trace_selector();
    let lane = physical.dispatch.lane();
    crate::serial_records::print_exact_line(format_args!(
        "[file-root-restore-retained] n={} owner={}/{} ticket={}/{} scope={} route={} dispatch={}/{}/{} reply={}",
        n, row, irp, index, generation, ticket.identity().sequence(), physical.route.badge(),
        lane.index, lane.generation, physical.dispatch.epoch(), physical.reply_cap));
}

/// No lane X and no continuing step: root level waits; a nested scope has no owner yet.
unsafe fn settle_parentless(unfinished: HostedPumpRestore) -> ServicePump {
    if component_scheduler::is_active() {
        ServicePump::Fenced(fence_pump(unfinished, b"scheduler-scope"))
    } else {
        await_at_root(unfinished)
    }
}

impl KeptPump {
    pub(crate) fn is_wall(&self) -> bool {
        matches!(self.pump, HostedPumpRestore::WallRetained { .. })
    }
    pub(crate) fn is_walled(&self) -> bool {
        matches!(self.parent, KeptParent::Wall(_))
    }
    /// Rejoin a stopped target's parked parent to its exact pump when an enclosing service
    /// row will retain both with its own step and Reply envelope. No restore is attempted.
    pub(crate) fn into_walled_pump(self) -> Result<HostedPumpRestore, Self> {
        let Self { mut pump, parent } = self;
        match parent {
            KeptParent::Wall(parent) => match &mut pump {
                HostedPumpRestore::WallRetained { parent: own, .. } if own.is_none() => {
                    *own = Some(parent);
                    Ok(pump)
                }
                _ => Err(Self { pump, parent: KeptParent::Wall(parent) }),
            },
            parent => Err(Self { pump, parent }),
        }
    }
    /// Transfer an unfinished pump into the tail row already driving this exact service.
    /// A parent from another lane or row is never authority for this transition.
    pub(crate) unsafe fn into_continuing_pump(self) -> Result<HostedPumpRestore, Self> {
        let Self { pump, parent } = self;
        match parent {
            KeptParent::Continuing(key) if continuing() == Some(key) => Ok(pump),
            parent => Err(Self { pump, parent }),
        }
    }

    /// Keep `step` instead of replying. X's pump intercepts its next reply and yields the
    /// parent; the step replies once the pump finishes. A refusal fences the pump and hands
    /// back the step with the uncertain result, so the service still runs its own tail.
    pub(crate) unsafe fn register(
        self, mut slot: ServiceSlot, step: ServiceStep,
    ) -> ServiceRegistration {
        let Self { pump, parent } = self;
        let (parent, wall) = match parent {
            KeptParent::Parked(parent) => (parent, false),
            KeptParent::Wall(parent) => (parent, true),
            KeptParent::Continuing(key) => {
                // The running step collects this as its remaining continuation.
                let continued = &mut *core::ptr::addr_of_mut!(CONTINUED);
                if continued.is_some() {
                    if matches!(pump, HostedPumpRestore::WallRetained { .. }) {
                        // X's envelope is already owned by this exact service row. Fence it
                        // before handing the second wall to its pre-entry source slot.
                        services().quarantine_key(key);
                        return ServiceRegistration::WallUnregistered(
                            Self { pump, parent: KeptParent::Continuing(key) }, step);
                    }
                    return ServiceRegistration::Refused(fence_pump(pump, b"continued-twice"), step);
                }
                *continued = Some((key, step, pump));
                trace(b"continued", key);
                return ServiceRegistration::Registered;
            }
        };
        let awaited = nested::await_kept_service(&parent).is_ok();
        if !awaited && !wall {
            return ServiceRegistration::Refused(fence_with_parent(pump, parent, b"parent"), step);
        }
        let ticket = parent.ticket();
        let step_kind = step.trace_kind();
        let Some(reservation) = slot.take() else {
            if wall {
                services().quarantine_key(ticket);
                return ServiceRegistration::WallUnregistered(
                    Self { pump, parent: KeptParent::Wall(parent) }, step);
            }
            return ServiceRegistration::Refused(fence_with_parent(pump, parent, b"slot"), step);
        };
        match services().register_reserved(reservation, ticket, parent, step, pump) {
            Ok(()) => {
                trace_kept_service(b"registered", ticket, step_kind, 0, 0);
                trace(b"registered", ticket);
                ServiceRegistration::Registered
            }
            Err(refused) => {
                if wall {
                    services().quarantine_key(ticket);
                    return ServiceRegistration::WallUnregistered(
                        Self { pump: refused.pump, parent: KeptParent::Wall(refused.parent) },
                        refused.step,
                    );
                }
                // No row can reply to X: hand its parent back, and let X's reply wait for it.
                if let Ok(ticket) = nested::finish_service_await(refused.parent) {
                    crate::spawn_hosts::defer_reply_until_ticket_restored(ticket);
                }
                ServiceRegistration::Refused(fence_pump(refused.pump, b"duplicate"), refused.step)
            }
        }
    }

    /// A service with no step for this pump: fence it and release X with an uncertain result.
    pub(crate) unsafe fn fence(self) -> KeptFence {
        if matches!(self.pump, HostedPumpRestore::WallRetained { .. }) {
            return KeptFence::Walled(self);
        }
        match self.parent {
            KeptParent::Parked(parent) =>
                KeptFence::Result(fence_with_parent(self.pump, parent, b"no-step")),
            KeptParent::Continuing(_) =>
                KeptFence::Result(fence_pump(self.pump, b"no-step")),
            KeptParent::Wall(_) => unreachable!("a wall returns its typed owner"),
        }
    }
}

/// Called before a source's no-reply suspension. The physical Reply and exact route are
/// retained with the semantic wall and service step even if the sidecar cannot allocate.
pub(crate) unsafe fn retain_unregistered_wall(
    kept: KeptPump, step: ServiceStep, channel: &crate::spawn_hosts::PumpChannel, reply_cap: u64,
) {
    let owner = UnregisteredWall {
        kept, step, channel: *channel, reply_cap,
        route: crate::spawn_hosts::shared_ingress::owner::runtime::channel_route(channel)
            .ok().flatten(),
    };
    let rows = &mut *core::ptr::addr_of_mut!(UNREGISTERED_WALLS);
    if rows.try_reserve(1).is_ok() { rows.push(owner); }
    else { core::mem::forget(owner); }
}

unsafe fn retain_continuing_wall(kept: KeptPump, step: ServiceStep) {
    let rows = &mut *core::ptr::addr_of_mut!(CONTINUING_WALLS);
    if rows.try_reserve(1).is_ok() { rows.push((kept, step)); }
    else { core::mem::forget((kept, step)); }
}

/// A second continuation was refused after the service had already entered native code.
/// Recursing into `answer` would retry the same step until stack exhaustion; instead keep
/// its exact result and step with the pre-entry source slot and fence the intercepted row.
unsafe fn fence_refused_continuation(
    uncertain: crate::spawn_hosts::PumpResult, step: ServiceStep,
) -> Option<ServiceAnswer> {
    if let Some(key) = continuing() { services().quarantine_key(key); }
    if let Err(owner) = step.quarantine_refused(uncertain) {
        let _durable = crate::allocator::enter_durable();
        let retained = &mut *core::ptr::addr_of_mut!(CONTINUING_REFUSED_STEPS);
        if retained.try_reserve(1).is_err() { core::mem::forget(owner); }
        else { retained.push(owner); }
    }
    None
}

/// X's parent is released for an uncertain reply: restored now, or its reply waits for it.
unsafe fn fence_with_parent(
    pump: HostedPumpRestore, parent: nested::ParkedParentHandle, reason: &[u8],
) -> crate::spawn_hosts::PumpResult {
    let mut parent = Some(parent);
    if nested::restore(&mut parent).is_err() {
        if let Some(parent) = parent {
            crate::spawn_hosts::defer_reply_until_restored(parent);
        }
    }
    fence_pump(pump, reason)
}

unsafe fn fence_pump(pump: HostedPumpRestore, reason: &[u8]) -> crate::spawn_hosts::PumpResult {
    let mut result = pump.result();
    result.completed = false;
    result.scheduler_yielded = false;
    result.nested_restore_yield = None;
    result.nested_restore_quarantined = None;
    result.nested_child_work = None;
    result.status = nt_status::NtStatus::DEVICE_BUSY.raw();
    print_str(b"[service-continuation] fenced reason=");
    print_str(reason);
    print_str(b"\n");
    // The pump keeps every row it holds. Without capacity its dropped handles hand those rows
    // to the root restore queue, which never replays an uncertain one.
    let fenced = &mut *core::ptr::addr_of_mut!(FENCED);
    if fenced.try_reserve(1).is_ok() { fenced.push(pump); }
    result
}

/// Root-level waiters currently driving a kept pump. Their held lane is their own execution,
/// not a busy component that would keep the bootstrap owner from receiving.
static ROOT_WAITS: AtomicU64 = AtomicU64::new(0);

/// Whether a root-level waiter owns the execution the bootstrap receive owner sees as busy.
pub(crate) fn root_wait_owns_execution() -> bool { ROOT_WAITS.load(Ordering::Acquire) != 0 }

struct RootWaitScope;
impl RootWaitScope {
    fn enter() -> Self { ROOT_WAITS.fetch_add(1, Ordering::AcqRel); Self }
}
impl Drop for RootWaitScope {
    fn drop(&mut self) { ROOT_WAITS.fetch_sub(1, Ordering::AcqRel); }
}

/// Root level only (no lane X, no scheduler scope): the caller owns the kept pump and waits
/// for its true result, driving it between passes of the root's own work. There is no pass
/// budget; only a pump that entered an uncertain effect ends the wait without a result.
/// During boot the bootstrap receive owner runs the passes; at runtime the root progress loop
/// does, wherever this frame may block. A frame that may not block (a timer delivery or a
/// component-resume pass is running above it) gets the pump back as a root-turn continuation.
unsafe fn await_at_root(pump: HostedPumpRestore) -> ServicePump {
    match await_root(pump) {
        RootTurnProgress::Finished(result) => ServicePump::Finished(result),
        RootTurnProgress::Pending(pump) => ServicePump::RootTurn(pump),
        RootTurnProgress::Fenced(result) => ServicePump::Fenced(result),
    }
}

unsafe fn await_root(pump: HostedPumpRestore) -> RootTurnProgress {
    // The wait receives on the root thread inside a handler that may still read its own
    // delivered request from the buffer afterwards.
    crate::ipc_message::preserving_received(|| await_root_unguarded(pump))
}

unsafe fn await_root_unguarded(pump: HostedPumpRestore) -> RootTurnProgress {
    if matches!(pump, HostedPumpRestore::WallRetained { .. }) {
        return RootTurnProgress::Pending(RootTurnPump { pump });
    }
    let _waiting = RootWaitScope::enter();
    if crate::dispatcher_bootstrap::is_owned() {
        let mut pump = Some(pump);
        let mut finished = None;
        let mut fenced = false;
        let waited = crate::bootstrap_receive::drive((), || {
            match retry(pump.take().expect("kept root pump")) {
                PumpProgress::Finished(result) => { finished = Some(result); Ok(Some(true)) }
                PumpProgress::Unfinished(next) => { pump = Some(next); Ok(None) }
                PumpProgress::Fenced(next) => {
                    pump = Some(next);
                    fenced = true;
                    Err(STATUS_UNSUCCESSFUL as u32)
                }
            }
        });
        let pump = pump.take();
        return match (waited, finished, pump) {
            (Ok(_), Some(result), _) => { trace_root(b"boot-finished"); RootTurnProgress::Finished(result) }
            (_, _, Some(pump)) if fenced => RootTurnProgress::Fenced(fence_pump(pump, b"boot-uncertain")),
            // The bootstrap owner refused a receive transition: a refusal, not an effect. The
            // pump stays owned and unchanged for the caller's retained owner.
            (_, _, Some(pump)) => { trace_root(b"boot-refused"); RootTurnProgress::Pending(RootTurnPump { pump }) }
            (_, Some(result), None) => RootTurnProgress::Finished(result),
            (_, None, None) => unreachable!("a root wait always keeps its pump or its result"),
        };
    }
    if !crate::service_sec_image::root_wait_may_block() {
        trace_root(b"root-turn");
        return RootTurnProgress::Pending(RootTurnPump { pump });
    }
    let _held = crate::component_resume::hold_service_loop();
    let waited = nt_component_suspension::await_root_pump_refusable(
        pump,
        || match crate::service_sec_image::root_progress_pass() {
            Ok(()) => nt_component_suspension::RootPass::Ran,
            Err(crate::service_sec_image::RootPassError::Transport) =>
                nt_component_suspension::RootPass::Refused,
        },
        |pump| retry(pump),
    );
    match waited {
        nt_component_suspension::RootPumpWait::Finished(result) => {
            trace_root(b"finished");
            RootTurnProgress::Finished(result)
        }
        nt_component_suspension::RootPumpWait::Fenced(pump) =>
            RootTurnProgress::Fenced(fence_pump(pump, b"root-uncertain")),
        // A root pass stopped before its receive; its owner keeps that step's entered state.
        nt_component_suspension::RootPumpWait::Retained(pump) => {
            trace_root(b"root-pass-refused");
            RootTurnProgress::Pending(RootTurnPump { pump })
        }
    }
}

fn trace_root(stage: &[u8]) {
    static TRACED: AtomicU64 = AtomicU64::new(0);
    let n = TRACED.fetch_add(1, Ordering::Relaxed) + 1;
    if n > 16 && !n.is_power_of_two() { return; }
    print_str(b"[service-continuation] root-wait n=");
    print_u64(n);
    print_str(b" stage=");
    print_str(stage);
    print_str(b"\n");
}

/// A caller with no continuation of its own: a root-level caller waits for the true result;
/// a lane caller's pump is fenced and the lane released with an uncertain result (#420 still
/// owes each such site a step).
pub(super) unsafe fn settle_without_step(pump: HostedPumpRestore) -> crate::spawn_hosts::PumpResult {
    match settle(pump) {
        ServicePump::Finished(result) | ServicePump::Fenced(result) => result,
        ServicePump::Kept(kept) => match kept.fence() {
            KeptFence::Result(result) => result,
            KeptFence::Walled(_) => unreachable!("legacy caller checked wall before settlement"),
        },
        // This caller has no retained owner for a root turn yet.
        ServicePump::RootTurn(turn) => match turn.fence_unowned() {
            RootFence::Result(result) => result,
            RootFence::Walled(_) => unreachable!("legacy caller checked wall before settlement"),
        },
    }
}

/// Drive one kept pump once. Only a proven no-effect retry stays unfinished.
unsafe fn retry(pump: HostedPumpRestore) -> PumpProgress<HostedPumpRestore, crate::spawn_hosts::PumpResult> {
    retry_with_reason(pump).0
}

/// The reason is observation only: 1 waited for its own wake without a child retry;
/// 2 retried a child and remained unfinished; 0 finished or fenced.
unsafe fn retry_with_reason(
    pump: HostedPumpRestore,
) -> (PumpProgress<HostedPumpRestore, crate::spawn_hosts::PumpResult>, u64) {
    // A parked child waiting for its own wake is not a refused retry. Preserve the pump
    // unchanged until that physical wake arrives; entering it early could fence the row.
    if pump.awaiting_own_wake() { return (PumpProgress::Unfinished(pump), 1); }
    if !pump.retryable_continuation() { return (PumpProgress::Fenced(pump), 0); }
    match component_scheduler::retry_child_work(pump) {
        HostedPumpRestore::Restored(result) | HostedPumpRestore::Unattributed(result) =>
            (PumpProgress::Finished(result), 0),
        // It moved on, and stopped again: at a retry, or parked in its next wait.
        unfinished if unfinished.retryable_continuation() || unfinished.awaiting_own_wake() =>
            (PumpProgress::Unfinished(unfinished), 2),
        fenced => (PumpProgress::Fenced(fenced), 0),
    }
}

/// X's pump is about to reply on `ch`. A lane with a registered service sends nothing: its
/// envelope is kept and the parent whose restore X's owner now awaits is returned.
pub(crate) unsafe fn intercept(
    ch: &crate::spawn_hosts::PumpChannel, envelope: crate::spawn_hosts::DeferredReply,
) -> Option<nested::NestedRestoreTicket> {
    if services().is_empty() { return None; }
    let Ok(Some(route)) = crate::spawn_hosts::shared_ingress::owner::runtime::channel_route(ch)
    else { return None };
    let ticket = services()
        .intercept(|ticket| ticket.identity().route() == route, envelope).ok()?;
    trace(b"intercepted", ticket);
    Some(ticket)
}

/// After X's parent is restored: its service's reply, exactly once.
pub(crate) unsafe fn take_reply(ticket: nested::NestedRestoreTicket) -> Option<ServiceDelivery> {
    let (envelope, answer) = services().take_reply(ticket)?;
    trace(b"replied", ticket);
    Some(match answer {
        ServiceAnswer::Reply(reply) =>
            ServiceDelivery::Reply(envelope.with_words(reply.info, reply.words)),
        ServiceAnswer::ParkConnect(parked) => ServiceDelivery::ParkConnect(envelope, parked),
    })
}

/// Root boundary only: drive each intercepted service's kept pump once, then each fenced one.
pub(crate) unsafe fn drive() -> usize {
    // Resuming a kept pump receives on the root thread. Whatever caller runs this may hold a
    // delivered, not yet captured request in the buffer; guard it here for every caller.
    crate::ipc_message::preserving_received(|| drive_unguarded())
}

/// Each pass drives in its own frame, so no pass's pump or step copies stay live under
/// another's reentry (#703).
#[inline(never)]
unsafe fn drive_unguarded() -> usize {
    // Ordinary File rows own their kept pumps; their callers collect each return (#420).
    let mut finished = crate::driver_launch::redrive_plain_file_pumps();
    if services().has_drivable() {
        let Some(settled) = drive_kept_pumps() else { return finished; };
        finished += settled;
    }
    if services().drivable_tails().next().is_some() {
        let Some(settled) = drive_tails() else { return finished; };
        finished += settled;
    }
    finished + retry_fenced()
}

/// Drive each intercepted service's kept pump once. `None` is a refused snapshot allocation.
#[inline(never)]
unsafe fn drive_kept_pumps() -> Option<usize> {
    let mut finished = 0;
    {
        // The pump and the step may reenter the registry (a nested service registers, a
        // nested lane replies), so drive from a snapshot and hold no borrow across either.
        let mut keys = Vec::new();
        if keys.try_reserve(services().drivable().count()).is_err() { return None; }
        keys.extend(services().drivable());
        for key in keys {
            let mut progress_kind = 0;
            let mut retry_reason = 0;
            let settled = nt_component_suspension::drive_one(
                &mut (), |_| services(), key,
                |pump| {
                    let (progress, reason) = retry_with_reason(pump);
                    retry_reason = reason;
                    progress_kind = match &progress {
                        PumpProgress::Unfinished(_) => 1,
                        PumpProgress::Finished(_) => 2,
                        PumpProgress::Fenced(_) => 3,
                    };
                    progress
                },
                |step, result| finish_kept_service_step(key, step, result),
            );
            trace_kept_service(b"drive", key, progress_kind,
                u64::from(settled.is_some()), retry_reason);
            let Some(SettledParent { key, parent }) = settled else { continue };
            finished += 1;
            if nested::finish_service_await(parent).is_err() {
                trace(b"release-refused", key);
            } else {
                trace(b"settled", key);
            }
            clear_kept_service_sample(key);
        }
    }
    Some(finished)
}

type ServiceCompletion = Completion<ServiceStep, HostedPumpRestore, ServiceAnswer>;

/// The service's semantic tail can enter another provider. Keep it out of the registry
/// traversal frame, whose snapshot and pump owner must remain live across this call.
#[inline(never)]
unsafe fn finish_kept_service_step(
    key: nested::NestedRestoreTicket,
    step: ServiceStep,
    result: crate::spawn_hosts::PumpResult,
) -> ServiceCompletion {
    match step {
        ServiceStep::ProviderCallback(step) => finish_provider_callback_step(key, step, result),
        ServiceStep::WddmBridge(step) => finish_wddm_bridge_step(key, step, result),
        ServiceStep::ZwUnloadDriver(step) => match step.finish(result) {
            Ok(status) => Completion::Reply(ServiceAnswer::Reply(ServiceReply::status(status))),
            Err(step) => Completion::RetryTail(ServiceStep::ZwUnloadDriver(step)),
        },
        step => finish_other_kept_step(key, step, result),
    }
}

#[inline(never)]
unsafe fn finish_provider_callback_step(
    key: nested::NestedRestoreTicket,
    step: crate::driver_launch::ProviderCallbackStep,
    result: crate::spawn_hosts::PumpResult,
) -> ServiceCompletion {
    use crate::driver_launch::ProviderCallbackProgress;
    let scope = ContinuingScope::enter(key);
    let progress = step.complete(result);
    drop(scope);
    match progress {
        ProviderCallbackProgress::Reply(value) =>
            Completion::Reply(ServiceAnswer::Reply(ServiceReply {
                info: None, words: [value, 0, 0, 0],
            })),
        ProviderCallbackProgress::Again(step, pump) =>
            Completion::Again(ServiceStep::ProviderCallback(step), pump),
        ProviderCallbackProgress::Fence(step) =>
            Completion::FenceTail(ServiceStep::ProviderCallback(step)),
    }
}

#[inline(never)]
unsafe fn finish_wddm_bridge_step(
    key: nested::NestedRestoreTicket,
    step: crate::driver_launch::WddmBridgeStep,
    result: crate::spawn_hosts::PumpResult,
) -> ServiceCompletion {
    let scope = ContinuingScope::enter(key);
    let progress = step.finish_pump(result);
    drop(scope);
    match progress {
        crate::driver_launch::WddmBridgeProgress::Reply((status, value)) =>
            Completion::Reply(ServiceAnswer::Reply(ServiceReply {
                info: None, words: [status as u32 as u64, value, 0, 0],
            })),
        crate::driver_launch::WddmBridgeProgress::Retry(step) =>
            Completion::RetryTail(ServiceStep::WddmBridge(step)),
        crate::driver_launch::WddmBridgeProgress::Fence(step) =>
            Completion::FenceTail(ServiceStep::WddmBridge(step)),
        crate::driver_launch::WddmBridgeProgress::Again(step, pump) =>
            Completion::Again(ServiceStep::WddmBridge(step), pump),
    }
}

#[inline(never)]
unsafe fn finish_other_kept_step(
    key: nested::NestedRestoreTicket,
    step: ServiceStep,
    result: crate::spawn_hosts::PumpResult,
) -> ServiceCompletion {
    let scope = ContinuingScope::enter(key);
    let reply = step.answer(result);
    drop(scope);
    match (&mut *core::ptr::addr_of_mut!(CONTINUED)).take() {
        Some((owner, step, pump)) if owner == key => Completion::Again(step, pump),
        Some((_, _, pump)) => {
            // Not this row's tail: it can never be continued.
            let _ = fence_pump(pump, b"continued-foreign");
            match reply {
                Some(reply) => Completion::Reply(reply),
                None => Completion::FenceNoTail,
            }
        }
        None => match reply {
            Some(reply) => Completion::Reply(reply),
            None => Completion::FenceNoTail,
        },
    }
}

/// Drive each fenced service tail once. `None` is a refused snapshot allocation.
#[inline(never)]
unsafe fn drive_tails() -> Option<usize> {
    let mut finished = 0;
    {
        let mut keys = Vec::new();
        if keys.try_reserve(services().drivable_tails().count()).is_err() { return None; }
        keys.extend(services().drivable_tails());
        for key in keys {
            let settled = nt_component_suspension::drive_tail_one(
                &mut (), |_| services(), key,
                |step| drive_tail_step(key, step),
            );
            let Some(SettledParent { key, parent }) = settled else { continue };
            finished += 1;
            if nested::finish_service_await(parent).is_err() {
                trace(b"tail-release-refused", key);
            } else {
                trace(b"tail-settled", key);
            }
        }
    }
    Some(finished)
}

type ServiceTailCompletion = TailCompletion<ServiceStep, HostedPumpRestore, ServiceAnswer>;

/// One fenced tail step, driven in its own frame outside the tail pass (#703).
#[inline(never)]
unsafe fn drive_tail_step(
    key: nested::NestedRestoreTicket,
    step: ServiceStep,
) -> ServiceTailCompletion {
    match step {
        ServiceStep::ZwLoadTerminal(step) => match step.finish() {
            Ok(status) => TailCompletion::Reply(ServiceAnswer::Reply(
                ServiceReply::status(status))),
            Err(step) => TailCompletion::Fence(ServiceStep::ZwLoadTerminal(step)),
        },
        ServiceStep::ZwUnloadDriver(step) => match step.stop() {
            Ok(status) => TailCompletion::Reply(ServiceAnswer::Reply(
                ServiceReply::status(status))),
            Err(step) => TailCompletion::Retry(ServiceStep::ZwUnloadDriver(step)),
        },
        ServiceStep::ProviderExport(step) => drive_provider_export_tail(key, step),
        ServiceStep::WddmBridge(step) => drive_wddm_bridge_tail(key, step),
        step => TailCompletion::Fence(step),
    }
}

#[inline(never)]
unsafe fn drive_provider_export_tail(
    key: nested::NestedRestoreTicket,
    step: crate::driver_launch::ProviderExportStep,
) -> ServiceTailCompletion {
    let scope = ContinuingScope::enter(key);
    let progress = step.drive_without_pump();
    drop(scope);
    match progress {
        crate::driver_launch::ProviderExportProgress::Reply(value) =>
            TailCompletion::Reply(ServiceAnswer::Reply(ServiceReply {
                info: None, words: [value, 0, 0, 0],
            })),
        crate::driver_launch::ProviderExportProgress::Retry(step) =>
            TailCompletion::Retry(ServiceStep::ProviderExport(step)),
        crate::driver_launch::ProviderExportProgress::Fence(step) =>
            TailCompletion::Fence(ServiceStep::ProviderExport(step)),
        crate::driver_launch::ProviderExportProgress::Again(step, pump) =>
            TailCompletion::Again(ServiceStep::ProviderExport(step), pump),
    }
}

#[inline(never)]
unsafe fn drive_wddm_bridge_tail(
    key: nested::NestedRestoreTicket,
    step: crate::driver_launch::WddmBridgeStep,
) -> ServiceTailCompletion {
    let scope = ContinuingScope::enter(key);
    let progress = step.drive_without_pump();
    drop(scope);
    match progress {
        crate::driver_launch::WddmBridgeProgress::Reply((status, value)) =>
            TailCompletion::Reply(ServiceAnswer::Reply(ServiceReply {
                info: None, words: [status as u32 as u64, value, 0, 0],
            })),
        crate::driver_launch::WddmBridgeProgress::Retry(step) =>
            TailCompletion::Retry(ServiceStep::WddmBridge(step)),
        crate::driver_launch::WddmBridgeProgress::Fence(step) =>
            TailCompletion::Fence(ServiceStep::WddmBridge(step)),
        crate::driver_launch::WddmBridgeProgress::Again(step, pump) =>
            TailCompletion::Again(ServiceStep::WddmBridge(step), pump),
    }
}

/// Retry each fenced pump whose continuation became retryable.
#[inline(never)]
unsafe fn retry_fenced() -> usize {
    let mut finished = 0;
    let fenced = &mut *core::ptr::addr_of_mut!(FENCED);
    if fenced.iter().any(HostedPumpRestore::retryable_continuation) {
        for pump in core::mem::take(fenced) {
            match retry(pump) {
                PumpProgress::Finished(_) => finished += 1,
                PumpProgress::Unfinished(pump) | PumpProgress::Fenced(pump) =>
                    (&mut *core::ptr::addr_of_mut!(FENCED)).push(pump),
            }
        }
    }
    finished
}

fn trace(stage: &[u8], ticket: nested::NestedRestoreTicket) {
    static TRACED: AtomicU64 = AtomicU64::new(0);
    let n = TRACED.fetch_add(1, Ordering::Relaxed) + 1;
    if n > 32 && !n.is_power_of_two() { return; }
    print_str(b"[service-continuation] n=");
    print_u64(n);
    print_str(b" stage=");
    print_str(stage);
    print_str(b" lane=");
    print_u64(ticket.identity().dispatch().lane().index as u64);
    print_str(b"\n");
}

/// Sample the exact service key, family at registration, and kept-pump result at root.
/// A sampled drive is observation only: it cannot authorize a restore or Reply.
static mut DRIVE_SAMPLES: [Option<(nested::NestedRestoreTicket, u64)>; 32] = [None; 32];
fn trace_kept_service(
    stage: &[u8], ticket: nested::NestedRestoreTicket, value: u64, settled: u64,
    retry_reason: u64,
) {
    // Keep a bounded count per exact live ticket. A global power-of-two counter could omit
    // the stalled row whenever another drivable service alternates with it.
    static OVERFLOW: AtomicU64 = AtomicU64::new(0);
    let n = if stage == b"drive" {
        let rows = unsafe { &mut *core::ptr::addr_of_mut!(DRIVE_SAMPLES) };
        let slot = rows.iter().position(|row| row.as_ref().is_some_and(|(key, _)| *key == ticket))
            .or_else(|| rows.iter().position(Option::is_none));
        let n = if let Some(slot) = slot {
            let row = &mut rows[slot];
            let n = (*row).map_or(0, |(_, count)| count) + 1;
            *row = Some((ticket, n));
            n
        } else { OVERFLOW.fetch_add(1, Ordering::Relaxed) + 1 };
        if n > 32 && !n.is_power_of_two() { return; }
        n
    } else { 0 };
    let identity = ticket.identity();
    let (index, generation) = ticket.trace_selector();
    print_str(b"[kept-service] stage/n/index/gen/route/epoch/lane/lane-gen/value/settled=");
    print_str(stage);
    for word in [n, index as u64, generation, identity.route().badge(),
        identity.dispatch().epoch(), identity.dispatch().lane().index as u64,
        identity.dispatch().lane().generation, value, settled] {
        print_str(b"/"); print_u64(word);
    }
    if stage == b"drive" {
        print_str(b" retry-reason="); print_u64(retry_reason);
    }
    print_str(b"\n");
}

fn clear_kept_service_sample(ticket: nested::NestedRestoreTicket) {
    let rows = unsafe { &mut *core::ptr::addr_of_mut!(DRIVE_SAMPLES) };
    if let Some(row) = rows.iter_mut().find(|row| row.as_ref().is_some_and(|(key, _)| *key == ticket)) {
        *row = None;
    }
}
