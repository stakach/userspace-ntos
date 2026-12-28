//! Exercise the actual native DRAIN owner with real suspension, stopped-autonomous
//! token and retry-wake source. Physical capability invocation, binding query and
//! the enclosing Construction retry adapter are controlled fixture boundaries.
#![allow(dead_code, static_mut_refs, clippy::undocumented_unsafe_blocks)]

use nt_component_suspension::*;
use nt_component_suspension::peer_registry::{PeerRegistry, PeerRoute};
use nt_component_suspension::source_registry::{IngressSource, IngressSourceIdentity, IngressSourceRegistry, SourceError};
use nt_memory_manager::component_heap::{HeapOwnerLedger, HeapWorkerRetirement};
use core::sync::atomic::{AtomicU64, Ordering};

#[path = "../../nt-time/src/deferred_work.rs"]
mod nt_time;
#[path = "../../../components/ntos-executive/src/component_ingress_retirement.rs"]
mod retirement;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Error { Retirement, Initialization, PhysicalIdentity, Capacity, UnknownPeer, Reply, Source }
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PhysicalSourceKind { SystemThread { handle: u64 } }
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct PhysicalSource { kind: PhysicalSourceKind, tcb: u64 }
impl IngressSource for PhysicalSource {
    type Domain = u64;
    type Kind = PhysicalSourceKind;
    fn domain(self) -> u64 { self.tcb }
    fn kind(self) -> PhysicalSourceKind { self.kind }
    fn tcb(self) -> u64 { self.tcb }
    fn vspace(self) -> u64 { self.tcb + 100 }
    fn is_valid(self) -> bool { self.tcb != 0 }
}
type ReceivedMessage = u64;
type Lanes = ComponentSuspensionLanes<(), (), ()>;
struct Owner {
    receiver: Option<IngressReceiver<ReceivedMessage>>,
    peers: Option<PeerRegistry>,
    installations: Vec<PeerInstallation>,
    replacements: Option<IngressReplyPool<ReceivedMessage>>,
    pending_reply: Option<()>,
}
impl Owner {
    fn recycle_pending_reply(&mut self, _: &mut Lanes, _: u64) -> Result<(), Error> {
        panic!("fixture has no pending receive replacement")
    }
}
struct NativePeer {
    route: Option<PeerRoute>, physical: PhysicalSource, quarantined: bool,
    source: IngressSourceIdentity, verify: fn(PhysicalSource) -> bool,
}
struct Sources {
    registry: IngressSourceRegistry<PhysicalSource>,
}
impl Sources {
    const fn new() -> Self { Self { registry: IngressSourceRegistry::new() } }
    fn finish_retirement(&mut self, source: IngressSourceIdentity, verify: impl FnOnce(PhysicalSource) -> bool)
        -> Result<(), SourceError>
    {
        unsafe { SOURCE_FINISH_ATTEMPTS += 1; }
        self.registry.finish_retirement(source, verify)?;
        unsafe { SOURCE_FINISHED = true; }
        Ok(())
    }
}
static mut COMPONENT_SUSPENSIONS: Lanes = Lanes::new(4, 4);
static mut OWNER: Option<Owner> = None;
static mut NATIVE_PEERS: Vec<NativePeer> = Vec::new();
unsafe fn peer_index(route: PeerRoute) -> Option<usize> {
    (&*core::ptr::addr_of!(NATIVE_PEERS)).iter().position(|peer| peer.route == Some(route))
}
static mut SOURCES: Sources = Sources::new();
static mut SOURCE_FINISHED: bool = false;
static mut SOURCE_FINISH_ATTEMPTS: usize = 0;
struct Heap {
    pml4: u64,
    retiring: bool,
    ledger: Option<HeapOwnerLedger<u64, PhysicalSource>>,
    workers: Vec<PhysicalSource>,
}
static mut HEAPS: Vec<Heap> = Vec::new();
static mut HEAP_ATTEMPTS: usize = 0;
static mut HEAP_SUCCESSES: usize = 0;
static mut ALIAS_EFFECTS: usize = 0;
static mut FAIL_QUERY: bool = false;
static mut STOP_EFFECTS: usize = 0;
static mut RETRY_CALLS: usize = 0;
static mut RETIRED_PUBLICATION_SOURCES: Vec<(PeerRoute, PhysicalSource)> = Vec::new();
static NOW: AtomicU64 = AtomicU64::new(0);

unsafe fn owner() -> &'static mut Owner { OWNER.as_mut().unwrap() }
unsafe fn lanes() -> &'static mut Lanes { &mut *core::ptr::addr_of_mut!(COMPONENT_SUSPENSIONS) }
unsafe fn running_lane() -> Option<LaneHandle> { lanes().running() }
unsafe fn receive_child_pending() -> bool { false }
unsafe fn autonomous_root_execution_clear() -> bool { !lanes().execution_busy() && !nested::any_retained_parent() }
unsafe fn resolve(route: PeerRoute, retiring: bool) -> Option<u64> {
    let peer = NATIVE_PEERS.iter().find(|peer| peer.route == Some(route)
        && (!peer.quarantined || retiring))?;
    if peer.source.domain() != route.identity().domain || peer.source.generation() != route.identity().domain_generation
        || peer.physical.tcb != route.identity().executor { return None; }
    let verify = |physical| physical == peer.physical && (peer.verify)(physical);
    let source = if peer.quarantined { SOURCES.registry.resolve_retiring(peer.source, verify) }
        else { SOURCES.registry.resolve(peer.source, verify) }.ok()?;
    Some(source.tcb)
}
unsafe fn physical_source(route: PeerRoute) -> Result<PhysicalSource, Error> {
    resolve(route, false).ok_or(Error::PhysicalIdentity)?;
    Ok(NATIVE_PEERS.iter().find(|peer| peer.route == Some(route)).unwrap().physical)
}
unsafe fn dispatch(route: PeerRoute) -> Result<LaneDispatchIdentity, Error> {
    resolve(route, false).ok_or(Error::PhysicalIdentity)?;
    lanes().active_dispatch_identity(route.identity().lane).ok().flatten().ok_or(Error::PhysicalIdentity)
}
unsafe fn current_reply(route: PeerRoute) -> Result<u64, Error> {
    resolve(route, false).ok_or(Error::PhysicalIdentity)?;
    Ok(lanes().binding(route.identity().lane).map_err(|_| Error::PhysicalIdentity)?.reply_object)
}
unsafe fn quarantine(route: PeerRoute) -> Result<(), Error> {
    let peer = NATIVE_PEERS.iter_mut().find(|peer| peer.route == Some(route)).unwrap();
    assert!(!peer.quarantined, "Stop must not replay");
    let root = owner();
    let installation = root.installations.iter_mut().find(|row| row.route() == route).unwrap();
    let peers = root.peers.as_mut().unwrap();
    installation.begin_retirement(peers, route.identity().domain, route.identity().domain_generation, lanes()).unwrap();
    SOURCES.registry.begin_retirement(peer.source, |physical| physical == peer.physical).unwrap();
    peer.quarantined = true;
    installation.retire_effect(peers, lanes(), |effect| {
        assert_eq!(effect, PeerRetirementEffect::StopExecutor(route.identity().executor));
        STOP_EFFECTS += 1;
        Ok::<_, u8>(())
    }).unwrap();
    Ok(())
}
fn monotonic_time_100ns() -> u64 { NOW.load(Ordering::Relaxed) }
fn print_str(_: &[u8]) {}
fn tcb_set_space_r(_: u64, _: u64, _: u64, _: u64) -> u64 { unsafe { ALIAS_EFFECTS += 1; } 0 }
fn cnode_delete_in_cnode_r(_: u64, _: u64) -> u64 { unsafe { ALIAS_EFFECTS += 1; } 0 }
fn cnode_delete_recycle_r(_: u64) -> u64 { unsafe { ALIAS_EFFECTS += 1; } 0 }
mod allocator { pub fn enter_durable() {} }
mod ipc_message { pub struct SavedMessageBuffer; impl SavedMessageBuffer { pub fn capture() -> Self { Self } } }
mod executor { pub fn root_scheduling_witness() -> Option<()> { Some(()) } }
mod nested {
    use super::*;
    // The real canonical nested scope is retained; a physical parent hold is
    // modeled at this fixture boundary. The runtime's identity and leaf checks
    // still exercise the actual component-suspension scope state.
    static mut HELD: Option<NestedExecutionScope> = None;
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct NestedRestoreTicket { identity: NestedExecutionIdentity, generation: u64 }
    impl NestedRestoreTicket {
        pub fn identity(self) -> NestedExecutionIdentity { self.identity }
        pub fn foreign(self) -> Self { Self { generation: self.generation + 1, ..self } }
    }
    pub unsafe fn reset() { HELD = None; }
    pub unsafe fn park(route: PeerRoute) -> NestedRestoreTicket {
        let dispatch = dispatch(route).unwrap();
        let root = owner();
        let scope = root.receiver.as_mut().unwrap().suspend_for_nested_execution(
            route, dispatch, lanes(), root.peers.as_ref().unwrap(),
            |_, _| Ok::<_, u8>(ReplyBindingObservation::BoundToTarget)).unwrap();
        let ticket = NestedRestoreTicket { identity: scope.identity(), generation: 1 };
        HELD = Some(scope); ticket
    }
    pub unsafe fn restore(ticket: NestedRestoreTicket) {
        assert!(held_autonomous_parent(ticket));
        let mut scope = HELD.take().unwrap();
        let root = owner();
        root.receiver.as_mut().unwrap().resume_nested_execution(&mut scope, lanes(), root.peers.as_ref().unwrap(),
            |_, _| Ok::<_, u8>(ReplyBindingObservation::BoundToTarget)).unwrap();
    }
    pub unsafe fn any_retained_parent() -> bool { HELD.is_some() }
    pub unsafe fn retained_autonomous_parent(ticket: NestedRestoreTicket) -> bool {
        HELD.as_ref().is_some_and(|scope| ticket.generation == 1 && scope.identity() == ticket.identity
            && lanes().nested_restore_census(scope).scope_current)
    }
    pub unsafe fn held_autonomous_parent(ticket: NestedRestoreTicket) -> bool {
        retained_autonomous_parent(ticket) && HELD.as_ref().is_some_and(|scope|
            lanes().nested_restore_census(scope).newest_nested_execution.is_none())
    }
}
mod writable_fs { pub mod volume_owner { pub fn owns_volume() -> bool { false } } }
mod service_sec_image {
    pub struct Parked { pub add_device_exclusive: bool }
    pub fn parked_turn_snapshot() -> Parked { Parked { add_device_exclusive: false } }
    pub fn held_settlement_owner() -> Option<()> { None }
}
mod spawn_hosts {
    use super::*;
    pub fn query_component_reply_binding(_: u64, _: u64) -> Result<ReplyBindingObservation, u8> {
        if unsafe { FAIL_QUERY } { Err(9) } else { Ok(ReplyBindingObservation::Free) }
    }
}
mod component_heap {
    use super::*;
    // Same native heap decision, with fixture PhysicalSource accessors and
    // adapter-row shape; the separate source-extracted test executes its
    // production implementation against the actual HeapOwnerLedger.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum SourceHeapRetirement { Untracked, Live, Retired, Contradictory }

    /// Select the exact source's heap and reconcile the adapter row with its ledger.
    /// Only an exact live worker or its exact ledger tombstone grants retirement.
    unsafe fn source_retirement_state(source: PhysicalSource) -> SourceHeapRetirement {
        let mut selected = None;
        for heap in (&*core::ptr::addr_of!(HEAPS)).iter() {
            let workers = heap.workers.iter().filter(|worker| **worker == source).count();
            let state = heap.ledger.as_ref().map(|ledger|
                ledger.worker_retirement_state(source.domain(), source, source.vspace()))
                .unwrap_or(HeapWorkerRetirement::Missing);
            if heap.pml4 != source.vspace() {
                if workers != 0 || state != HeapWorkerRetirement::Missing {
                    return SourceHeapRetirement::Contradictory;
                }
                continue;
            }
            if selected.is_some() || workers > 1 {
                return SourceHeapRetirement::Contradictory;
            }
            selected = Some(match state {
                HeapWorkerRetirement::Live if workers == 1 && !heap.retiring => SourceHeapRetirement::Live,
                HeapWorkerRetirement::Retired => SourceHeapRetirement::Retired,
                _ => SourceHeapRetirement::Contradictory,
            });
        }
        selected.unwrap_or(SourceHeapRetirement::Untracked)
    }

    /// Capture this source's heap participation before its source retirement ACK.
    /// Contradictory evidence is retained as a required heap, never as Untracked.
    pub(crate) unsafe fn source_retirement_expects_heap(source: PhysicalSource) -> bool {
        source_retirement_state(source) != SourceHeapRetirement::Untracked
    }

    /// A missing formerly expected heap cannot turn into an untracked success.
    pub(crate) unsafe fn source_retirement_ready(source: PhysicalSource, expected_heap: bool) -> bool {
        match source_retirement_state(source) {
            SourceHeapRetirement::Untracked => !expected_heap,
            SourceHeapRetirement::Live | SourceHeapRetirement::Retired => expected_heap,
            SourceHeapRetirement::Contradictory => false,
        }
    }

    unsafe fn retire_source_inner(source: PhysicalSource) -> Result<(), ()> {
        let state = source_retirement_state(source);
        match state {
            SourceHeapRetirement::Untracked => return Ok(()),
            SourceHeapRetirement::Contradictory => return Err(()),
            SourceHeapRetirement::Live | SourceHeapRetirement::Retired => {}
        }
        let heap = (&mut *core::ptr::addr_of_mut!(HEAPS)).iter_mut()
            .find(|heap| heap.pml4 == source.vspace()).ok_or(())?;
        if state == SourceHeapRetirement::Live
            && !heap.ledger.as_mut().is_some_and(|ledger| ledger.retire_worker(source.domain(), source))
        { return Err(()); }
        // A retired exact ledger already owns the retirement receipt. Reconcile
        // its remaining adapter row without repeating ledger retirement.
        heap.workers.retain(|worker| *worker != source);
        Ok(())
    }
    pub unsafe fn retire_source(source: PhysicalSource) -> Result<(), ()> {
        HEAP_ATTEMPTS += 1;
        retire_source_inner(source)?;
        HEAP_SUCCESSES += 1;
        Ok(())
    }
}
fn heap_live(source: PhysicalSource) -> bool {
    unsafe { HEAPS.iter().any(|heap| heap.ledger.as_ref().is_some_and(|ledger|
        ledger.authorize(source.domain(), source, source.vspace()))) }
}
fn heap_worker_present(source: PhysicalSource) -> bool {
    unsafe { HEAPS.iter().any(|heap| heap.workers.contains(&source)) }
}
unsafe fn heap_for(source: PhysicalSource) -> &'static mut Heap {
    HEAPS.iter_mut().find(|heap| heap.pml4 == source.vspace()).unwrap()
}
unsafe fn take_heap_ledger(source: PhysicalSource) -> HeapOwnerLedger<u64, PhysicalSource> {
    heap_for(source).ledger.take().unwrap()
}
unsafe fn restore_heap_ledger(source: PhysicalSource, ledger: HeapOwnerLedger<u64, PhysicalSource>) {
    assert!(heap_for(source).ledger.is_none());
    heap_for(source).ledger = Some(ledger);
}
unsafe fn retire_ledger_only(source: PhysicalSource) {
    assert!(heap_for(source).ledger.as_mut().unwrap().retire_worker(source.domain(), source));
    assert!(heap_worker_present(source));
}
unsafe fn intern_source(source: PhysicalSource) -> IngressSourceIdentity {
    let identity = SOURCES.registry.intern(source, |_| true).unwrap();
    let index = if let Some(index) = HEAPS.iter().position(|heap| heap.pml4 == source.vspace()) {
        index
    } else {
        HEAPS.push(Heap { pml4: source.vspace(), retiring: false,
            ledger: Some(HeapOwnerLedger::new(source.domain(), source.vspace())), workers: Vec::new() });
        HEAPS.len() - 1
    };
    HEAPS[index].ledger.as_mut().unwrap().bind_worker(source.domain(), source, source.vspace()).unwrap();
    HEAPS[index].workers.push(source);
    identity
}
mod driver_launch {
    use super::*;
    pub static mut CANCEL_ATTEMPTS: usize = 0;
    pub unsafe fn retry_unstarted_system_threads() -> (usize, bool) {
        CANCEL_ATTEMPTS += 1;
        (usize::from(CANCEL_ATTEMPTS == 2), CANCEL_ATTEMPTS == 1)
    }
    pub unsafe fn retry_stopped_autonomous_retirement(key: retirement::AutonomousRetirementKey) -> Option<bool> {
        assert!(retirement::root_autonomous_transport_stopped(key.route, key.construction, key.source));
        assert!(physical_source(key.route).is_err());
        RETRY_CALLS += 1;
        Some(retirement::retire(key.route).is_ok())
    }
    pub mod driver_registry_handles { pub fn retire_confirmed_dispatches(_: super::PeerRoute) {} }
    pub unsafe fn retire_confirmed_system_thread_publications(route: PeerRoute, physical: PhysicalSource) {
        assert!(SOURCE_FINISHED);
        let peer = NATIVE_PEERS.iter().find(|peer| peer.route == Some(route) && peer.physical == physical)
            .expect("exact retired creator");
        assert_eq!(SOURCES.registry.resolve_retiring(peer.source, |_| true), Err(SourceError::InvalidPhase));
        assert!(!heap_live(physical) && !heap_worker_present(physical));
        assert!(!owner().installations.iter().any(|installation| installation.route() == route));
        RETIRED_PUBLICATION_SOURCES.push((route, physical));
    }
}

unsafe fn scenario(endpoint: u64, executor: u64) -> (PeerRoute, PhysicalSource) {
    SOURCES = Sources::new(); HEAPS.clear();
    let source = PhysicalSource { tcb: executor, kind: PhysicalSourceKind::SystemThread { handle: executor } };
    let identity = intern_source(source);
    let (domain, generation) = (identity.domain(), identity.generation());
    COMPONENT_SUSPENSIONS = Lanes::new(4, 4);
    let binding = LaneBinding { executor_id: executor, receive_endpoint: endpoint, reply_object: 33 };
    let mut peers = PeerRegistry::new(endpoint, 2);
    let (_, registration) = lanes().allocate_shared_staged(&mut peers, domain, generation, binding).unwrap();
    let mut installation = PeerInstallation::new(registration, 44).ok().unwrap();
    installation.install(|_, _| Ok::<_, u8>(())).unwrap();
    let route = installation.publish(&mut peers, domain, generation, lanes()).unwrap();
    installation.export(&peers, domain, generation, lanes(), PeerCapabilityDestination { cnode: 55, slot: 6 },
        |_, _| Ok::<_, u8>(())).unwrap();
    installation.bind_space(66, |_| Ok::<_, u8>(())).unwrap();
    let space = installation.space_binding().unwrap();
    installation.start_autonomous(&peers, domain, generation, lanes(), binding, space,
        |_, _| Ok::<_, u8>(ReplyBindingObservation::Free), |_| Ok::<_, u8>(())).unwrap();
    let mut receiver = IngressReceiver::new(endpoint, 40, 3).unwrap();
    receiver.begin_receive(lanes()).unwrap();
    receiver.capture(100).ok().unwrap();
    receiver.resolve(IngressReceiveDisposition::Call).ok().unwrap();
    receiver.retain(lanes(), ComponentIngress::new(endpoint, 41).unwrap(), &mut peers,
        route.badge(), |_, _| Ok::<_, u8>(ReplyBindingObservation::BoundToTarget)).ok().unwrap();
    let mut pool = IngressReplyPool::new(endpoint, 8).unwrap();
    pool.admit(&mut receiver, route, lanes(), &peers, domain, generation, |_, reply|
        Ok::<_, u8>(if reply == 33 { ReplyBindingObservation::Free } else { ReplyBindingObservation::BoundToTarget }))
        .unwrap();
    OWNER = Some(Owner { receiver: Some(receiver), peers: Some(peers), installations: vec![installation],
        replacements: Some(pool), pending_reply: None });
    NATIVE_PEERS = vec![NativePeer { route: Some(route), physical: source, quarantined: false,
        source: identity, verify: |_| true }];
    SOURCE_FINISHED = false; SOURCE_FINISH_ATTEMPTS = 0; FAIL_QUERY = false; nested::reset();
    HEAP_ATTEMPTS = 0; HEAP_SUCCESSES = 0; ALIAS_EFFECTS = 0;
    STOP_EFFECTS = 0; RETRY_CALLS = 0; RETIRED_PUBLICATION_SOURCES.clear(); NOW.store(0, Ordering::Relaxed);
    (route, source)
}

unsafe fn held_child(endpoint: u64, executor: u64) -> (PeerRoute, PhysicalSource) {
    let source = PhysicalSource { tcb: executor, kind: PhysicalSourceKind::SystemThread { handle: executor } };
    let identity = intern_source(source);
    let (domain, generation) = (identity.domain(), identity.generation());
    let root = owner();
    let peers = root.peers.as_mut().unwrap();
    let binding = LaneBinding { executor_id: executor, receive_endpoint: endpoint, reply_object: 35 };
    let (_, registration) = lanes().allocate_shared_staged(peers, domain, generation, binding).unwrap();
    let mut installation = PeerInstallation::new(registration, 45).ok().unwrap();
    installation.install(|_, _| Ok::<_, u8>(())).unwrap();
    let route = installation.publish(peers, domain, generation, lanes()).unwrap();
    installation.export(peers, domain, generation, lanes(), PeerCapabilityDestination { cnode: 56, slot: 6 },
        |_, _| Ok::<_, u8>(())).unwrap();
    installation.bind_space(67, |_| Ok::<_, u8>(())).unwrap();
    let space = installation.space_binding().unwrap();
    installation.start_autonomous(peers, domain, generation, lanes(), binding, space,
        |_, _| Ok::<_, u8>(ReplyBindingObservation::Free), |_| Ok::<_, u8>(())).unwrap();
    let receiver = root.receiver.as_mut().unwrap();
    receiver.begin_receive(lanes()).unwrap();
    receiver.capture(200).ok().unwrap();
    receiver.resolve(IngressReceiveDisposition::Call).ok().unwrap();
    receiver.retain(lanes(), ComponentIngress::new(endpoint, 42).unwrap(), peers,
        route.badge(), |_, _| Ok::<_, u8>(ReplyBindingObservation::BoundToTarget)).ok().unwrap();
    root.replacements.as_mut().unwrap().admit(receiver, route, lanes(), peers, domain, generation, |_, reply|
        Ok::<_, u8>(if reply == 35 { ReplyBindingObservation::Free } else { ReplyBindingObservation::BoundToTarget }))
        .unwrap();
    root.installations.push(installation);
    NATIVE_PEERS.push(NativePeer { route: Some(route), physical: source, quarantined: false,
        source: identity, verify: |_| true });
    (route, source)
}

/// Runs after the root cases in the same serialized global-owner fixture.
unsafe fn held_retry_never_becomes_ordinary_root_work() {
    let (parent_route, _) = scenario(24, 13);
    let ticket = nested::park(parent_route);
    let (child, source) = held_child(24, 14);
    let dispatch = dispatch(child).unwrap();
    let reply = current_reply(child).unwrap();
    assert!(retirement::prepare_root_autonomous_retirement(child, source, 10).is_err());
    assert!(retirement::prepare_held_autonomous_retirement(child, source, 10, ticket.foreign()).is_err());
    let key = retirement::prepare_held_autonomous_retirement(child, source, 10, ticket).unwrap();
    quarantine(child).unwrap();
    retirement::note_autonomous_service_cancelled(child, 10);
    FAIL_QUERY = true;
    assert_eq!(retirement::retire_held_autonomous_transport(key), Err(Error::Retirement));
    assert!(RETIRED_PUBLICATION_SOURCES.is_empty());
    assert!(retirement::contain_held_autonomous_retirement(key, ticket));
    assert!(nested::held_autonomous_parent(ticket));
    assert_eq!(lanes().phase(dispatch.lane()), Ok(LanePhase::Quarantined));
    assert_eq!(owner().receiver.as_ref().unwrap().stored_reply_acknowledged(child, dispatch, reply), Ok(false));
    assert_eq!(retirement::autonomous_retirement_next_deadline(), None);
    assert!(!retirement::root_autonomous_transport_stopped(child, 10, source));
    assert_eq!(retirement::retire(child), Err(Error::Retirement));
    assert_eq!(retirement::held_autonomous_retirement_next_deadline(key, ticket.foreign()), None);
    let due = retirement::held_autonomous_retirement_next_deadline(key, ticket).unwrap();
    assert!(!retirement::held_autonomous_retirement_due(key, ticket));
    assert_eq!(retirement::retire_held_autonomous_transport(key), Err(Error::Retirement));
    NOW.store(due, Ordering::Relaxed);
    assert!(retirement::held_autonomous_retirement_due(key, ticket));
    assert!(!retirement::autonomous_retirement_due());
    assert_eq!(retirement::redrive_autonomous_retirements(), 0);
    assert_eq!(retirement::retire(child), Err(Error::Retirement));
    FAIL_QUERY = false;
    assert_eq!(retirement::retire_held_autonomous_transport(key), Ok(()));
    assert_eq!(RETIRED_PUBLICATION_SOURCES.as_slice(), &[(child, source)]);
    assert!(!retirement::finish_held_autonomous_retry(key, ticket, Some(true)));
    assert_eq!((STOP_EFFECTS, RETRY_CALLS), (1, 0));
    assert!(nested::held_autonomous_parent(ticket), "transport retirement does not restore the parent");
    nested::restore(ticket);
    assert_eq!(lanes().running(), Some(parent_route.identity().lane));
}

#[test]
fn native_root_retains_scoped_transport_and_retries_only_exact_finite_owner() {
    unsafe {
        let (route, source) = scenario(22, 11);
        // A creator retirement can enqueue work inside a dispatch. Only a
        // safe outer turn may enter a separate worker's native retirement.
        retirement::request_unstarted_cleanup();
        assert!(retirement::autonomous_retirement_due());
        assert_eq!(retirement::redrive_autonomous_retirements(), 0);
        assert_eq!(driver_launch::CANCEL_ATTEMPTS, 0);
        let construction = 8;
        let dispatch = dispatch(route).unwrap();
        let reply = current_reply(route).unwrap();
        let key = retirement::prepare_root_autonomous_retirement(route, source, construction).unwrap();
        quarantine(route).unwrap();
        // A service cancellation refusal before ordinary retire still has its pre-reserved row.
        assert!(!retirement::contain_root_autonomous_retirement(key));
        assert_eq!(lanes().running(), Some(dispatch.lane()));
        retirement::note_autonomous_service_cancelled(route, construction);
        FAIL_QUERY = true;
        assert_eq!(retirement::retire(route), Err(Error::Retirement));
        assert!(RETIRED_PUBLICATION_SOURCES.is_empty());
        assert!(retirement::contain_root_autonomous_retirement(key));
        assert_eq!(lanes().phase(dispatch.lane()), Ok(LanePhase::Quarantined));
        assert_eq!(owner().receiver.as_ref().unwrap().stored_reply_acknowledged(route, dispatch, reply), Ok(false));
        assert!(!retirement::root_autonomous_transport_stopped(route, construction + 1, source));
        let foreign = PhysicalSource { tcb: source.tcb + 1, ..source };
        assert!(!retirement::root_autonomous_transport_stopped(route, construction, foreign));
        assert!(retirement::root_autonomous_transport_stopped(route, construction, source));
        assert_eq!(retirement::redrive_autonomous_retirements(), 0);
        assert_eq!(driver_launch::CANCEL_ATTEMPTS, 1);
        assert_eq!(RETRY_CALLS, 0);
        let first = retirement::autonomous_retirement_next_deadline().unwrap();
        assert!(!retirement::autonomous_retirement_due());
        NOW.store(first, Ordering::Relaxed);
        assert_eq!(retirement::autonomous_retirement_wake_due(first), 1);
        assert_eq!(retirement::autonomous_retirement_next_deadline(), None);
        assert!(retirement::autonomous_retirement_due());
        assert_eq!(retirement::redrive_autonomous_retirements(), 1);
        assert_eq!(driver_launch::CANCEL_ATTEMPTS, 2);
        assert_eq!((STOP_EFFECTS, RETRY_CALLS), (1, 1));
        let second = retirement::autonomous_retirement_next_deadline().unwrap();
        assert!(second > first);
        assert!(!retirement::autonomous_retirement_due());
        assert_eq!(retirement::redrive_autonomous_retirements(), 0);
        assert_eq!(RETRY_CALLS, 1);
        NOW.store(second, Ordering::Relaxed);
        FAIL_QUERY = false;
        assert_eq!(retirement::redrive_autonomous_retirements(), 1);
        assert_eq!((STOP_EFFECTS, RETRY_CALLS), (1, 2));
        assert!(SOURCE_FINISHED);
        assert_eq!((SOURCE_FINISH_ATTEMPTS, HEAP_ATTEMPTS, HEAP_SUCCESSES), (1, 1, 1));
        assert!(!heap_live(source));
        assert!(owner().installations.is_empty());
        assert_eq!(RETIRED_PUBLICATION_SOURCES.as_slice(), &[(route, source)]);
        assert_eq!(retirement::retire(route), Ok(()));
        assert_eq!(RETIRED_PUBLICATION_SOURCES.as_slice(), &[(route, source)]);
        assert_eq!(retirement::autonomous_retirement_next_deadline(), None);
        assert!(!retirement::autonomous_retirement_due());

        held_retry_never_becomes_ordinary_root_work();

        // Source completion has its own acknowledgment. An actual missing heap
        // ledger is contradictory, so it never publishes a periodic retry.
        let (route, source) = scenario(23, 12);
        let key = retirement::prepare_root_autonomous_retirement(route, source, 9).unwrap();
        assert_eq!(retirement::source_retirement_acknowledged(route, source), Ok(false));
        quarantine(route).unwrap();
        retirement::note_autonomous_service_cancelled(route, 9);
        let ledger = take_heap_ledger(source);
        assert_eq!(retirement::retire(route), Err(Error::Source));
        assert!(RETIRED_PUBLICATION_SOURCES.is_empty());
        assert!(retirement::contain_root_autonomous_retirement(key));
        assert!(SOURCE_FINISHED);
        assert_eq!(retirement::source_retirement_acknowledged(route, source), Err(Error::Source));
        assert_eq!(retirement::source_retirement_acknowledged(route,
            PhysicalSource { kind: PhysicalSourceKind::SystemThread { handle: 99 }, ..source }),
            Err(Error::PhysicalIdentity));
        let identity = NATIVE_PEERS[0].source;
        assert_eq!(SOURCES.registry.resolve_retiring(identity, |_| true), Err(SourceError::InvalidPhase));
        assert_eq!(SOURCES.registry.resolve(identity, |_| true), Err(SourceError::InvalidPhase));
        assert!(heap_worker_present(source));
        assert!(ledger.authorize(source.domain(), source, source.vspace()));
        assert_eq!((SOURCE_FINISH_ATTEMPTS, HEAP_SUCCESSES), (1, 0));
        assert_eq!(owner().installations.len(), 1);
        let aliases = ALIAS_EFFECTS;
        let attempts = HEAP_ATTEMPTS;
        assert!(!retirement::root_autonomous_transport_stopped(route, 10, source));
        assert!(!retirement::root_autonomous_transport_stopped(route, 9,
            PhysicalSource { kind: PhysicalSourceKind::SystemThread { handle: 99 }, ..source }));
        assert_eq!(retirement::autonomous_retirement_next_deadline(), None);
        NOW.store(10_000_000, Ordering::Relaxed);
        assert!(!retirement::autonomous_retirement_due());
        assert_eq!(retirement::redrive_autonomous_retirements(), 0);
        assert_eq!((HEAP_ATTEMPTS, RETRY_CALLS), (attempts, 0));
        // A direct attempt while the ledger remains contradictory cannot mutate anything.
        assert!(retirement::retire(route).is_err());
        assert_eq!((SOURCE_FINISH_ATTEMPTS, HEAP_SUCCESSES, STOP_EFFECTS, ALIAS_EFFECTS), (1,0,1,aliases));
        assert!(RETIRED_PUBLICATION_SOURCES.is_empty());
        assert!(heap_worker_present(source));
        let attempts = HEAP_ATTEMPTS;
        // Independent controlled proof change: restore the same exact real ledger,
        // not a fabricated transient result. The explicit existing owner may retry.
        restore_heap_ledger(source, ledger);
        assert!(heap_live(source));
        assert_eq!(retirement::source_retirement_acknowledged(route, source), Ok(true));
        assert_eq!(retirement::retire(route), Ok(()), "source tombstone owns only the now-eligible heap tail");
        assert_eq!((SOURCE_FINISH_ATTEMPTS, HEAP_ATTEMPTS, HEAP_SUCCESSES), (1,attempts+1,1));
        assert_eq!((STOP_EFFECTS, ALIAS_EFFECTS, RETRY_CALLS), (1,aliases,0));
        assert!(!heap_live(source) && !heap_worker_present(source));
        assert!(owner().installations.is_empty());
        assert!(resolve(route, false).is_none());
        assert!(resolve(route, true).is_none());
        assert_eq!(RETIRED_PUBLICATION_SOURCES.as_slice(), &[(route, source)]);
        assert_eq!(retirement::retire(route), Ok(()), "durable completed drain is idempotent");
        assert_eq!(retirement::source_retirement_acknowledged(route, source), Ok(true));
        assert_eq!(RETIRED_PUBLICATION_SOURCES.as_slice(), &[(route, source)]);
        assert_eq!((SOURCE_FINISH_ATTEMPTS, HEAP_ATTEMPTS, HEAP_SUCCESSES), (1,attempts+1,1));
        assert_eq!(retirement::autonomous_retirement_next_deadline(), None);

        // A still-held child with an already-retired exact heap ledger needs only
        // its adapter row reconciled. No new root admission or parent restore.
        let (parent_route, parent_source) = scenario(26, 16);
        let parent = nested::park(parent_route);
        let (child, child_source) = held_child(26, 17);
        let key = retirement::prepare_held_autonomous_retirement(child, child_source, 12, parent).unwrap();
        quarantine(child).unwrap();
        retirement::note_autonomous_service_cancelled(child, 12);
        retire_ledger_only(child_source);
        assert!(!heap_live(child_source) && heap_worker_present(child_source));
        assert_eq!(retirement::retire_held_autonomous_transport(key), Ok(()));
        assert_eq!(RETIRED_PUBLICATION_SOURCES.as_slice(), &[(child, child_source)]);
        assert_eq!((SOURCE_FINISH_ATTEMPTS, HEAP_ATTEMPTS, HEAP_SUCCESSES, STOP_EFFECTS), (1,1,1,1));
        assert!(!heap_worker_present(child_source));
        assert!(heap_live(parent_source));
        assert!(nested::held_autonomous_parent(parent));
        assert_eq!(retirement::autonomous_retirement_next_deadline(), None);
        nested::restore(parent);

        // Held contradictions do not receive retry authority, even when the
        // physical child is excluded. The exact parent remains held.
        let (parent_route, parent_source) = scenario(27, 18);
        let parent = nested::park(parent_route);
        let (child, child_source) = held_child(27, 19);
        let key = retirement::prepare_held_autonomous_retirement(child, child_source, 13, parent).unwrap();
        quarantine(child).unwrap();
        retirement::note_autonomous_service_cancelled(child, 13);
        let _missing = take_heap_ledger(child_source);
        assert_eq!(retirement::retire_held_autonomous_transport(key), Err(Error::Source));
        assert!(!retirement::contain_held_autonomous_retirement(key, parent));
        assert!(nested::held_autonomous_parent(parent));
        assert_eq!(retirement::held_autonomous_retirement_next_deadline(key, parent), None);
        assert_eq!(retirement::autonomous_retirement_next_deadline(), None);
        assert_eq!(retirement::retire(child), Err(Error::Retirement));
        assert!(heap_worker_present(child_source) && heap_live(parent_source));
        assert!(RETIRED_PUBLICATION_SOURCES.is_empty());

        // Legitimate untracked sources never had a matching heap. Their
        // ordinary source completion remains successful.
        let (route, untracked) = scenario(28, 20);
        HEAPS.clear();
        let key = retirement::prepare_root_autonomous_retirement(route, untracked, 14).unwrap();
        quarantine(route).unwrap();
        retirement::note_autonomous_service_cancelled(route, 14);
        assert_eq!(retirement::retire(route), Ok(()));
        assert_eq!(RETIRED_PUBLICATION_SOURCES.as_slice(), &[(route, untracked)]);
        assert_eq!(retirement::source_retirement_acknowledged(route, untracked), Ok(true));

        // A receipt that observed a required heap at source ACK cannot
        // reinterpret later loss of that heap as the legitimate untracked case.
        let (route, source) = scenario(29, 21);
        let key = retirement::prepare_root_autonomous_retirement(route, source, 15).unwrap();
        quarantine(route).unwrap();
        retirement::note_autonomous_service_cancelled(route, 15);
        let _missing = take_heap_ledger(source);
        assert_eq!(retirement::retire(route), Err(Error::Source));
        assert!(retirement::contain_root_autonomous_retirement(key));
        assert_eq!(retirement::autonomous_retirement_next_deadline(), None);
        HEAPS.clear(); // controlled lost owner; normal bank release must refuse
        assert_eq!(retirement::source_retirement_acknowledged(route, source), Err(Error::Source));
        let attempts = HEAP_ATTEMPTS;
        assert!(retirement::retire(route).is_err());
        assert_eq!((SOURCE_FINISH_ATTEMPTS, HEAP_ATTEMPTS, HEAP_SUCCESSES), (1,attempts,0));
        assert!(RETIRED_PUBLICATION_SOURCES.is_empty());
        assert_eq!(retirement::autonomous_retirement_next_deadline(), None);

        // A newly interned same-domain source identity cannot adopt an older
        // receipt even when the original heap evidence becomes eligible.
        let (route, source) = scenario(25, 15);
        let key = retirement::prepare_root_autonomous_retirement(route, source, 11).unwrap();
        quarantine(route).unwrap();
        retirement::note_autonomous_service_cancelled(route, 11);
        let missing = take_heap_ledger(source);
        assert_eq!(retirement::retire(route), Err(Error::Source));
        assert!(retirement::contain_root_autonomous_retirement(key));
        assert_eq!(retirement::autonomous_retirement_next_deadline(), None);
        restore_heap_ledger(source, missing);
        let original_identity = NATIVE_PEERS[0].source;
        let foreign = PhysicalSource { kind: PhysicalSourceKind::SystemThread { handle: 99 }, ..source };
        let foreign_identity = intern_source(foreign);
        assert_eq!(foreign_identity.domain(), original_identity.domain());
        assert_eq!(foreign_identity.generation(), original_identity.generation());
        assert_ne!(foreign_identity, original_identity);
        NATIVE_PEERS[0].source = foreign_identity;
        assert_eq!(retirement::source_retirement_acknowledged(route, source), Err(Error::PhysicalIdentity));
        let attempts = HEAP_ATTEMPTS;
        assert!(retirement::retire(route).is_err());
        assert_eq!((SOURCE_FINISH_ATTEMPTS, HEAP_ATTEMPTS, HEAP_SUCCESSES, STOP_EFFECTS), (1,attempts,0,1));
        assert!(heap_live(source) && heap_live(foreign));
        assert!(RETIRED_PUBLICATION_SOURCES.is_empty());
        assert_eq!(owner().installations.len(), 1);
        assert_eq!(retirement::autonomous_retirement_next_deadline(), None);
    }
}
