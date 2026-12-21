//! Ordered native retirement; stopped transport is cancelled before aliases are destroyed.

use super::*;
use nt_component_suspension::{CancelledStoppedCall, PeerRetirementPhase, ReplyBindingObservation, StoppedAutonomousTransport};
use core::sync::atomic::{AtomicBool, Ordering};

/// The captured child belongs either to an ordinary root receive or the exact
/// continuation holding its nested physical parent. Only the former may wake root.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AutonomousRetirementOrigin {
    OrdinaryRoot,
    HeldParent(nested::NestedRestoreTicket),
}

/// Original authenticated autonomous failure owner, captured before Stop changes
/// the route's live resolution or its dispatch/Reply state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct AutonomousRetirementKey {
    pub(crate) route: PeerRoute,
    pub(crate) source: PhysicalSource,
    pub(crate) construction: usize,
    pub(crate) origin: AutonomousRetirementOrigin,
    dispatch: LaneDispatchIdentity,
    reply: u64,
}

struct AutonomousDrain {
    key: AutonomousRetirementKey,
    service_cancelled: bool,
    transport: Option<StoppedAutonomousTransport>,
    contained: bool,
    retry_after: Option<u64>,
}

const AUTONOMOUS_RETRY_100NS: u64 = 1_600_000;
static AUTONOMOUS_WAKE: nt_time::CoalescedRetryWake = nt_time::CoalescedRetryWake::new();
static AUTONOMOUS_PENDING: AtomicBool = AtomicBool::new(false);
// Root-owned publication selector; timer readers observe only the atomic wake.
static mut AUTONOMOUS_PUBLISHED: Option<(u64, AutonomousRetirementKey)> = None;

struct RetirementDrain {
    route: PeerRoute,
    calls: Vec<CancelledStoppedCall<ReceivedMessage>>,
    cancelled: bool,
    lane_released: bool,
    final_reply: Option<nt_component_suspension::ComponentIngress<ReceivedMessage>>,
    finished: bool,
    autonomous: Option<AutonomousDrain>,
}

// Payloads and spare Replies remain durable even if recycling or later alias removal fails.
static mut DRAINS: Vec<RetirementDrain> = Vec::new();

pub(super) fn failure(stage: &str, error: impl core::fmt::Debug) -> Error {
    struct Serial;
    impl core::fmt::Write for Serial {
        fn write_str(&mut self, text: &str) -> core::fmt::Result {
            crate::print_str(text.as_bytes());
            Ok(())
        }
    }
    let _ = core::fmt::write(
        &mut Serial,
        format_args!("[shared-ingress-retire] {stage}: {error:?}\n"),
    );
    Error::Retirement
}

unsafe fn native_drained(route: PeerRoute) -> bool {
    if resolve(route, true) != Some(route.identity().executor) {
        return false;
    }
    let canonical = &*core::ptr::addr_of!(COMPONENT_SUSPENSIONS);
    let Ok(binding) = canonical.binding(route.identity().lane) else {
        return false;
    };
    crate::spawn_hosts::query_component_reply_binding(binding.executor_id, binding.reply_object)
        == Ok(ReplyBindingObservation::Free)
}

/// Reserve the durable drain even when the caller has not yet invoked Stop.
unsafe fn ensure_drain(route: PeerRoute) -> Result<usize, Error> {
    let drains = &mut *core::ptr::addr_of_mut!(DRAINS);
    if let Some(index) = drains.iter().position(|drain| drain.route == route) {
        return Ok(index);
    }
    let _durable = crate::allocator::enter_durable();
    drains.try_reserve(1).map_err(|_| Error::Capacity)?;
    drains.push(RetirementDrain {
        route,
        calls: Vec::new(),
        cancelled: false,
        lane_released: false,
        final_reply: None,
        finished: false,
        autonomous: None,
    });
    Ok(drains.len() - 1)
}

/// No transport effect is allowed before retaining the exact live autonomous
/// dispatch and current Reply, and reserving the row that can own its Stop proof.
pub(crate) unsafe fn prepare_root_autonomous_retirement(
    route: PeerRoute, source: PhysicalSource, construction: usize,
) -> Result<AutonomousRetirementKey, Error> {
    prepare_autonomous_retirement(route, source, construction, AutonomousRetirementOrigin::OrdinaryRoot)
}

pub(crate) unsafe fn prepare_held_autonomous_retirement(
    route: PeerRoute, source: PhysicalSource, construction: usize, parent: nested::NestedRestoreTicket,
) -> Result<AutonomousRetirementKey, Error> {
    prepare_autonomous_retirement(route, source, construction, AutonomousRetirementOrigin::HeldParent(parent))
}

unsafe fn prepare_autonomous_retirement(
    route: PeerRoute, source: PhysicalSource, construction: usize, origin: AutonomousRetirementOrigin,
) -> Result<AutonomousRetirementKey, Error> {
    let origin_valid = match origin {
        AutonomousRetirementOrigin::OrdinaryRoot => !nested::any_retained_parent(),
        AutonomousRetirementOrigin::HeldParent(parent) => parent.identity().route() != route
            && nested::held_autonomous_parent(parent),
    };
    if !origin_valid || physical_source(route)? != source
        || !matches!(source.kind, PhysicalSourceKind::SystemThread { .. })
        || running_lane() != Some(route.identity().lane)
        || receive_child_pending() || crate::executor::root_scheduling_witness().is_none()
    {
        return Err(Error::PhysicalIdentity);
    }
    let dispatch = dispatch(route)?;
    let reply = current_reply(route)?;
    let root = owner();
    root.receiver.as_ref().ok_or(Error::Initialization)?
        .stored_reply_acknowledged(route, dispatch, reply).map_err(|_| Error::PhysicalIdentity)?;
    let _ = root;
    let key = AutonomousRetirementKey { route, source, construction, origin, dispatch, reply };
    let index = ensure_drain(route)?;
    let drain = &mut (&mut *core::ptr::addr_of_mut!(DRAINS))[index];
    if drain.finished || drain.cancelled || drain.autonomous.is_some() {
        return Err(Error::Retirement);
    }
    drain.autonomous = Some(AutonomousDrain {
        key, service_cancelled: false, transport: None, contained: false, retry_after: None,
    });
    Ok(key)
}

/// Called after the exact hosted worker owner has settled its semantic wait cancellation.
pub(crate) unsafe fn note_autonomous_service_cancelled(route: PeerRoute, construction: usize) {
    if let Some(autonomous) = (&mut *core::ptr::addr_of_mut!(DRAINS)).iter_mut()
        .find(|drain| drain.route == route).and_then(|drain| drain.autonomous.as_mut())
        .filter(|autonomous| autonomous.key.construction == construction)
    {
        autonomous.service_cancelled = true;
    }
}

/// An existing exact root containment owns the stopped transport. A later canonical
/// cleanup attempt needs no new Stop invocation or live-route lookup.
pub(crate) unsafe fn root_autonomous_transport_stopped(
    route: PeerRoute, construction: usize, source: PhysicalSource,
) -> bool {
    (&*core::ptr::addr_of!(DRAINS)).iter().any(|drain| {
        drain.route == route && drain.autonomous.as_ref().is_some_and(|autonomous|
            autonomous.key.construction == construction && autonomous.key.source == source
                && autonomous.key.origin == AutonomousRetirementOrigin::OrdinaryRoot && autonomous.contained
                && (autonomous.transport.is_some() || drain.cancelled))
    })
}

/// Exact held owner, distinct from root's scheduler standing. The continuation
/// still owns its parent ticket; no arbitrary matching route can adopt the Stop.
pub(crate) unsafe fn held_autonomous_transport_stopped(key: AutonomousRetirementKey) -> bool {
    let AutonomousRetirementOrigin::HeldParent(parent) = key.origin else { return false; };
    nested::held_autonomous_parent(parent) && (&*core::ptr::addr_of!(DRAINS)).iter().any(|drain| {
        drain.route == key.route && drain.autonomous.as_ref().is_some_and(|autonomous|
            autonomous.key == key && autonomous.contained && (autonomous.transport.is_some() || drain.cancelled))
    })
}

unsafe fn retryable_autonomous_phase(key: AutonomousRetirementKey) -> bool {
    // In particular, Retired alone is insufficient if source retirement already
    // completed but a subsequent component-heap/alias tail was refused. That
    // contradiction stays fenced; the canonical retire path cannot replay it.
    if resolve(key.route, true) != Some(key.source.tcb)
        || !(&*core::ptr::addr_of!(NATIVE_PEERS)).iter().any(|peer|
            peer.route == Some(key.route) && peer.physical == key.source && peer.quarantined)
    { return false; }
    owner().installations.iter().find(|installation| installation.route() == key.route)
        .is_some_and(|installation| matches!(installation.phase(),
            PeerInstallationPhase::Retiring(PeerRetirementPhase::Stopped | PeerRetirementPhase::Drained
                | PeerRetirementPhase::FaultCleared | PeerRetirementPhase::ChildDeleted
                | PeerRetirementPhase::RootDeleted) | PeerInstallationPhase::Retired))
}

/// Publish the exact earliest retained row after a newly contained owner, actual
/// outer attempt, or retirement advances beyond a retryable phase. Timer readers
/// never borrow the mutable drain rows and unchanged receives do not republish.
unsafe fn publish_autonomous_retry() {
    let earliest = (&*core::ptr::addr_of!(DRAINS)).iter().filter_map(|drain| {
        let autonomous = drain.autonomous.as_ref()?;
        if autonomous.key.origin != AutonomousRetirementOrigin::OrdinaryRoot { return None; }
        Some((autonomous.retry_after?, autonomous.key))
    }).min_by_key(|(deadline, _)| *deadline);
    let publication = &mut *core::ptr::addr_of_mut!(AUTONOMOUS_PUBLISHED);
    if *publication == earliest { return; }
    *publication = earliest;
    if let Some((deadline, _)) = earliest {
        AUTONOMOUS_WAKE.publish(deadline);
        AUTONOMOUS_PENDING.store(true, Ordering::Release);
    } else {
        AUTONOMOUS_PENDING.store(false, Ordering::Release);
    }
}

/// Scoped execution exclusion, separate from successful cancellation or shared
/// retirement. Keep the move-only proof in the previously reserved drain row.
pub(crate) unsafe fn contain_root_autonomous_retirement(key: AutonomousRetirementKey) -> bool {
    if key.origin != AutonomousRetirementOrigin::OrdinaryRoot
        || nested::any_retained_parent() || receive_child_pending()
    { return false; }
    let Some(index) = exclude_autonomous_transport(key) else { return false; };
    if !autonomous_root_execution_clear() { return false; }
    record_autonomous_containment(key, index);
    true
}

/// Child execution is excluded only while the exact enclosing parent is still
/// physically held. Unlike the root result, this grants no unrelated admission.
pub(crate) unsafe fn contain_held_autonomous_retirement(
    key: AutonomousRetirementKey, parent: nested::NestedRestoreTicket,
) -> bool {
    if key.origin != AutonomousRetirementOrigin::HeldParent(parent)
        || !nested::held_autonomous_parent(parent) || receive_child_pending()
    { return false; }
    let Some(index) = exclude_autonomous_transport(key) else { return false; };
    if lanes().execution_busy() || !nested::held_autonomous_parent(parent) { return false; }
    record_autonomous_containment(key, index);
    held_autonomous_retirement_next_deadline(key, parent).is_some()
}

unsafe fn exclude_autonomous_transport(key: AutonomousRetirementKey) -> Option<usize> {
    let index = (&*core::ptr::addr_of!(DRAINS)).iter().position(|drain|
        drain.route == key.route && drain.autonomous.as_ref().is_some_and(|autonomous|
            autonomous.key == key && autonomous.service_cancelled))?;
    crate::executor::root_scheduling_witness()?;
    let drain = &mut (&mut *core::ptr::addr_of_mut!(DRAINS))[index];
    let autonomous = drain.autonomous.as_mut()?;
    if !drain.cancelled && autonomous.transport.is_none() {
        if resolve(key.route, true) != Some(key.source.tcb)
            || !(&*core::ptr::addr_of!(NATIVE_PEERS)).iter().any(|peer|
                peer.route == Some(key.route) && peer.physical == key.source && peer.quarantined)
        { return None; }
        let root = owner();
        let installation = root.installations.iter_mut().find(|installation| installation.route() == key.route)?;
        let peers = root.peers.as_ref()?;
        let transport = installation.quarantine_stopped_autonomous_dispatch(
            peers, lanes(), key.dispatch, key.reply,
        ).ok()?;
        autonomous.transport = Some(transport);
    }
    Some(index)
}

unsafe fn record_autonomous_containment(key: AutonomousRetirementKey, index: usize) {
    let retryable = retryable_autonomous_phase(key);
    let autonomous = (&mut *core::ptr::addr_of_mut!(DRAINS))[index]
        .autonomous.as_mut().expect("exact autonomous drain");
    if autonomous.contained { return; }
    autonomous.contained = true;
    if retryable {
        autonomous.retry_after = Some(crate::monotonic_time_100ns().saturating_add(AUTONOMOUS_RETRY_100NS));
        if key.origin == AutonomousRetirementOrigin::OrdinaryRoot { publish_autonomous_retry(); }
    }
}

/// A held retry has its own deadline. A newer parent scope may temporarily keep
/// it from being the selectable leaf, but never hands it to the ordinary root.
pub(crate) unsafe fn held_autonomous_retirement_next_deadline(
    key: AutonomousRetirementKey, parent: nested::NestedRestoreTicket,
) -> Option<u64> {
    if key.origin != AutonomousRetirementOrigin::HeldParent(parent)
        || !nested::retained_autonomous_parent(parent) || !retryable_autonomous_phase(key)
    { return None; }
    let drain = (&*core::ptr::addr_of!(DRAINS)).iter().find(|drain| drain.route == key.route)?;
    let autonomous = drain.autonomous.as_ref().filter(|row| row.key == key && row.contained)?;
    autonomous.retry_after
}

pub(crate) unsafe fn held_autonomous_retirement_due(
    key: AutonomousRetirementKey, parent: nested::NestedRestoreTicket,
) -> bool {
    let Some(deadline) = held_autonomous_retirement_next_deadline(key, parent) else { return false; };
    crate::executor::root_scheduling_witness().is_some() && !lanes().execution_busy()
        && !receive_child_pending() && nested::held_autonomous_parent(parent)
        && crate::monotonic_time_100ns() >= deadline
}

/// Called only by the exact held continuation after a bounded child retry.
pub(crate) unsafe fn finish_held_autonomous_retry(
    key: AutonomousRetirementKey, parent: nested::NestedRestoreTicket, result: Option<bool>,
) -> bool {
    if key.origin != AutonomousRetirementOrigin::HeldParent(parent) { return false; }
    let retry = result == Some(false) && retryable_autonomous_phase(key)
        && nested::held_autonomous_parent(parent);
    let Some(autonomous) = (&mut *core::ptr::addr_of_mut!(DRAINS)).iter_mut()
        .find(|drain| drain.route == key.route).and_then(|drain| drain.autonomous.as_mut())
        .filter(|row| row.key == key && row.contained) else { return false; };
    autonomous.retry_after = retry.then(|| crate::monotonic_time_100ns().saturating_add(AUTONOMOUS_RETRY_100NS));
    retry
}

pub(crate) fn autonomous_retirement_next_deadline() -> Option<u64> {
    AUTONOMOUS_WAKE.next_deadline(AUTONOMOUS_PENDING.load(Ordering::Acquire))
}

pub(crate) fn autonomous_retirement_due() -> bool {
    AUTONOMOUS_WAKE.due_for_outer_with_clock(
        AUTONOMOUS_PENDING.load(Ordering::Acquire), crate::monotonic_time_100ns,
    )
}

pub(crate) fn autonomous_retirement_wake_due(now: u64) -> u64 {
    u64::from(AUTONOMOUS_WAKE.wake_due(now, AUTONOMOUS_PENDING.load(Ordering::Acquire)))
}

/// After any canonical attempt (including an existing legacy cleanup caller), remove
/// stale timer standing for a completed drain or an uncertain entered native effect.
unsafe fn clear_ineligible_autonomous_retry(route: PeerRoute) {
    let Some(index) = (&*core::ptr::addr_of!(DRAINS)).iter().position(|drain|
        drain.route == route && drain.autonomous.as_ref().is_some_and(|row|
            row.key.origin == AutonomousRetirementOrigin::OrdinaryRoot && row.retry_after.is_some()))
    else { return; };
    let key = (&*core::ptr::addr_of!(DRAINS))[index].autonomous.as_ref()
        .expect("exact queued autonomous retry").key;
    if !retryable_autonomous_phase(key) {
        (&mut *core::ptr::addr_of_mut!(DRAINS))[index].autonomous.as_mut()
            .expect("exact queued autonomous retry").retry_after = None;
        publish_autonomous_retry();
    }
}

/// Root-only one exact due retry. A disallowed outer scope leaves the publication
/// available for its later safe boundary. Entered uncertain effects cannot replay.
pub(crate) unsafe fn redrive_autonomous_retirements() -> usize {
    if !autonomous_retirement_due() || crate::executor::root_scheduling_witness().is_none()
        || !autonomous_root_execution_clear()
        || crate::writable_fs::volume_owner::owns_volume()
        || crate::service_sec_image::held_settlement_owner().is_some()
        || crate::service_sec_image::parked_turn_snapshot().add_device_exclusive
        || crate::service_sec_image::parked_turn_snapshot().queued_callback_exclusive
    { return 0; }
    let now = crate::monotonic_time_100ns();
    let selected = (&*core::ptr::addr_of!(DRAINS)).iter().filter_map(|drain| {
        let autonomous = drain.autonomous.as_ref()?;
        let deadline = autonomous.retry_after?;
        (deadline <= now && autonomous.key.origin == AutonomousRetirementOrigin::OrdinaryRoot)
            .then_some((deadline, autonomous.key))
    }).min_by_key(|(deadline, _)| *deadline);
    let Some((_, key)) = selected else { return 0; };
    let result = if retryable_autonomous_phase(key) {
        crate::driver_launch::retry_stopped_autonomous_retirement(key)
    } else { None };
    let retry = result == Some(false) && retryable_autonomous_phase(key);
    if let Some(autonomous) = (&mut *core::ptr::addr_of_mut!(DRAINS)).iter_mut()
        .find(|drain| drain.route == key.route).and_then(|drain| drain.autonomous.as_mut())
        .filter(|autonomous| autonomous.key == key)
    {
        autonomous.retry_after = retry.then(|| crate::monotonic_time_100ns().saturating_add(AUTONOMOUS_RETRY_100NS));
    }
    publish_autonomous_retry();
    usize::from(result == Some(true))
}

/// Retire only this exact physical source. Frames, callbacks, waits and terminal ownership must
/// already have been discharged by their owners; a stopped executor cannot erase NT obligations.
pub(crate) unsafe fn retire(route: PeerRoute) -> Result<(), Error> {
    if (&*core::ptr::addr_of!(DRAINS)).iter().any(|drain| drain.route == route && !drain.finished
        && drain.autonomous.as_ref().is_some_and(|autonomous|
            matches!(autonomous.key.origin, AutonomousRetirementOrigin::HeldParent(_))))
    { return Err(Error::Retirement); }
    let result = retire_exact(route);
    if AUTONOMOUS_PENDING.load(Ordering::Acquire) {
        clear_ineligible_autonomous_retry(route);
    }
    result
}

/// Exact held transport drain, used by the captured child's initial operation
/// and its later leaf-only scoped retry. Generic retirement may not adopt it.
pub(crate) unsafe fn retire_held_autonomous_transport(key: AutonomousRetirementKey) -> Result<(), Error> {
    let AutonomousRetirementOrigin::HeldParent(parent) = key.origin else { return Err(Error::Retirement); };
    if !nested::held_autonomous_parent(parent) { return Err(Error::Retirement); }
    let Some(autonomous) = (&*core::ptr::addr_of!(DRAINS)).iter().find(|drain| drain.route == key.route)
        .and_then(|drain| drain.autonomous.as_ref()).filter(|row| row.key == key && row.service_cancelled)
    else { return Err(Error::Retirement); };
    if autonomous.contained && !held_autonomous_retirement_due(key, parent) { return Err(Error::Retirement); }
    retire_exact(key.route)
}

unsafe fn retire_exact(route: PeerRoute) -> Result<(), Error> {
    // A finished receipt outlives both its physical owner and its reusable installation slot.
    if (&*core::ptr::addr_of!(DRAINS))
        .iter()
        .any(|drain| drain.route == route && drain.finished)
    {
        return Ok(());
    }
    let index = (&*core::ptr::addr_of!(NATIVE_PEERS))
        .iter()
        .position(|row| row.route == Some(route))
        .ok_or(Error::UnknownPeer)?;
    let installation_index = owner()
        .installations
        .iter()
        .position(|installation| installation.route() == route)
        .ok_or(Error::UnknownPeer)?;
    if resolve(route, true).is_none() {
        return Err(Error::PhysicalIdentity);
    }
    let drain_index = ensure_drain(route)?;
    if !(&*core::ptr::addr_of!(NATIVE_PEERS))[index].quarantined {
        quarantine(route)?;
    }
    let _saved = crate::ipc_message::SavedMessageBuffer::capture();
    loop {
        let owner = owner();
        let phase = owner.installations[installation_index].phase();
        match phase {
            PeerInstallationPhase::Retiring(PeerRetirementPhase::Stopped) => {
                if owner.pending_reply.is_some() {
                    owner
                        .recycle_pending_reply(lanes(), route.identity().executor)
                        .map_err(|_| failure("pending-reply", "pool admission refused"))?;
                }
                let drain = &mut (&mut *core::ptr::addr_of_mut!(DRAINS))[drain_index];
                if !drain.cancelled {
                    let _durable = crate::allocator::enter_durable();
                    let receiver = owner.receiver.as_mut().ok_or(Error::Initialization)?;
                    let peers = owner.peers.as_mut().ok_or(Error::Initialization)?;
                    let installation = &mut owner.installations[installation_index];
                    let query = |tcb, reply| crate::spawn_hosts::query_component_reply_binding(tcb, reply);
                    if let Some(autonomous) = drain.autonomous.as_mut()
                        .filter(|autonomous| autonomous.transport.is_some())
                    {
                        receiver.cancel_stopped_autonomous_route(
                            installation, &mut autonomous.transport, lanes(), peers, &mut drain.calls, query,
                        )
                    } else {
                        receiver.cancel_stopped_route(installation, lanes(), peers, &mut drain.calls, query)
                    }.map_err(|error| failure("cancel-calls", error))?;
                    drain.cancelled = true;
                }
                for call in &mut drain.calls {
                    if call.reply.is_none() {
                        continue;
                    }
                    owner
                        .replacements
                        .as_mut()
                        .ok_or(Error::Initialization)?
                        .insert_pending(
                            &mut call.reply,
                            owner.receiver.as_ref().ok_or(Error::Initialization)?,
                            lanes(),
                            |reply| {
                                crate::spawn_hosts::query_component_reply_binding(
                                    route.identity().executor,
                                    reply,
                                )
                            },
                        )
                        .map_err(|_| Error::Reply)?;
                }
                owner.installations[installation_index]
                    .prove_retirement_drain(
                        owner.peers.as_ref().ok_or(Error::Initialization)?,
                        lanes(),
                        |candidate| Ok::<_, ()>(native_drained(candidate)),
                    )
                    .map_err(|error| failure("prove-drain", error))?;
            }
            PeerInstallationPhase::Retiring(
                PeerRetirementPhase::Drained
                | PeerRetirementPhase::FaultCleared
                | PeerRetirementPhase::ChildDeleted,
            ) => {
                owner.installations[installation_index]
                    .retire_effect(
                        owner.peers.as_ref().ok_or(Error::Initialization)?,
                        lanes(),
                        |effect| {
                            let status = match effect {
                                PeerRetirementEffect::ClearFaultHandler(binding) => {
                                    crate::tcb_set_space_r(
                                        binding.executor,
                                        0,
                                        binding.cnode,
                                        binding.vspace,
                                    )
                                }
                                PeerRetirementEffect::DeleteChildAlias(destination) => {
                                    crate::cnode_delete_in_cnode_r(
                                        destination.cnode,
                                        destination.slot,
                                    )
                                }
                                PeerRetirementEffect::DeleteRootAlias(slot) => {
                                    crate::cnode_delete_recycle_r(slot)
                                }
                                PeerRetirementEffect::StopExecutor(_) => return Err(u64::MAX),
                            };
                            if status == 0 {
                                Ok(())
                            } else {
                                Err(status)
                            }
                        },
                    )
                    .map_err(|error| failure("retire-alias", error))?;
            }
            PeerInstallationPhase::Retiring(PeerRetirementPhase::RootDeleted) => {
                owner.installations[installation_index]
                    .finish_retirement(
                        owner.peers.as_mut().ok_or(Error::Initialization)?,
                        lanes(),
                        |candidate| Ok::<_, ()>(native_drained(candidate)),
                    )
                    .map_err(|error| failure("finish-peer", error))?;
            }
            PeerInstallationPhase::Retired => {
                let drain = &mut (&mut *core::ptr::addr_of_mut!(DRAINS))[drain_index];
                if !drain.lane_released {
                    let binding = lanes()
                        .binding(route.identity().lane)
                        .map_err(|_| Error::Retirement)?;
                    let pending = nt_component_suspension::ComponentIngress::new(
                        route.endpoint(),
                        binding.reply_object,
                    )
                    .map_err(|_| Error::Reply)?;
                    lanes()
                        .release(route.identity().lane, binding.reply_object)
                        .map_err(|error| failure("release-lane", error))?;
                    drain.final_reply = Some(pending);
                    drain.lane_released = true;
                }
                if drain.final_reply.is_some() {
                    owner
                        .replacements
                        .as_mut()
                        .ok_or(Error::Initialization)?
                        .insert_pending(
                            &mut drain.final_reply,
                            owner.receiver.as_ref().ok_or(Error::Initialization)?,
                            lanes(),
                            |reply| {
                                crate::spawn_hosts::query_component_reply_binding(
                                    route.identity().executor,
                                    reply,
                                )
                            },
                        )
                        .map_err(|_| Error::Reply)?;
                }
                let row = &(&*core::ptr::addr_of!(NATIVE_PEERS))[index];
                (&mut *core::ptr::addr_of_mut!(SOURCES))
                    .finish_retirement(row.source, |physical| {
                        physical == row.physical && (row.verify)(physical)
                    })
                    .map_err(|error| failure("finish-source", error))?;
                let physical = row.physical;
                crate::component_heap::retire_source(physical).map_err(|_| Error::Source)?;
                (&mut *core::ptr::addr_of_mut!(DRAINS))[drain_index].finished = true;
                // Only the final receipt releases bounded installation capacity. Retired alone
                // is insufficient: lane release, Reply return or source retirement may still fail.
                // Fresh routes and source tombstones remain in their independent durable owners.
                let _retired = owner.installations.swap_remove(installation_index);
                // Only confirmed physical retirement permits reclaiming invisible publications.
                // Published handles have already left this dispatch journal, even if ACK was lost.
                let _ = owner;
                crate::driver_launch::retire_confirmed_system_thread_publications(route, physical);
                crate::driver_launch::driver_registry_handles::retire_confirmed_dispatches(route);
                return Ok(());
            }
            // Entered uncertain effects are deliberately not replayed.
            _ => return Err(Error::Retirement),
        }
    }
}
