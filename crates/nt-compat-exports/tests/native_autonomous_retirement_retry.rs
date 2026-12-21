//! Exercise the actual native DRAIN owner with real suspension, stopped-autonomous
//! token and retry-wake source. Physical capability invocation, binding query and
//! the enclosing Construction retry adapter are controlled fixture boundaries.
#![allow(dead_code, static_mut_refs, clippy::undocumented_unsafe_blocks)]

use nt_component_suspension::*;
use nt_component_suspension::peer_registry::{PeerRegistry, PeerRoute};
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
    source: u64, verify: fn(PhysicalSource) -> bool,
}
struct Sources;
impl Sources {
    fn finish_retirement(&mut self, source: u64, verify: impl FnOnce(PhysicalSource) -> bool)
        -> Result<(), Error>
    {
        unsafe {
            let peer = NATIVE_PEERS.iter().find(|peer| peer.source == source).ok_or(Error::Source)?;
            assert!(verify(peer.physical));
            SOURCE_FINISHED = true;
            FINISHED_SOURCE = Some(source);
        }
        Ok(())
    }
}
static mut COMPONENT_SUSPENSIONS: Lanes = Lanes::new(4, 4);
static mut OWNER: Option<Owner> = None;
static mut NATIVE_PEERS: Vec<NativePeer> = Vec::new();
static mut SOURCES: Sources = Sources;
static mut SOURCE_FINISHED: bool = false;
static mut FINISHED_SOURCE: Option<u64> = None;
static mut FAIL_QUERY: bool = false;
static mut FAIL_HEAP: bool = false;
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
    NATIVE_PEERS.iter().find(|peer| peer.route == Some(route)
        && (!peer.quarantined || retiring) && FINISHED_SOURCE != Some(peer.source)).map(|peer| peer.physical.tcb)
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
fn tcb_set_space_r(_: u64, _: u64, _: u64, _: u64) -> u64 { 0 }
fn cnode_delete_in_cnode_r(_: u64, _: u64) -> u64 { 0 }
fn cnode_delete_recycle_r(_: u64) -> u64 { 0 }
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
    pub struct Parked { pub add_device_exclusive: bool, pub queued_callback_exclusive: bool }
    pub fn parked_turn_snapshot() -> Parked { Parked { add_device_exclusive: false, queued_callback_exclusive: false } }
    pub fn held_settlement_owner() -> Option<()> { None }
}
mod spawn_hosts {
    use super::*;
    pub fn query_component_reply_binding(_: u64, _: u64) -> Result<ReplyBindingObservation, u8> {
        if unsafe { FAIL_QUERY } { Err(9) } else { Ok(ReplyBindingObservation::Free) }
    }
}
mod component_heap {
    pub fn retire_source(_: super::PhysicalSource) -> Result<(), ()> {
        if unsafe { super::FAIL_HEAP } { Err(()) } else { Ok(()) }
    }
}
mod driver_launch {
    use super::*;
    pub unsafe fn retry_stopped_autonomous_retirement(key: retirement::AutonomousRetirementKey) -> Option<bool> {
        assert!(retirement::root_autonomous_transport_stopped(key.route, key.construction, key.source));
        assert!(physical_source(key.route).is_err());
        RETRY_CALLS += 1;
        Some(retirement::retire(key.route).is_ok())
    }
    pub mod driver_registry_handles { pub fn retire_confirmed_dispatches(_: super::PeerRoute) {} }
    pub unsafe fn retire_confirmed_system_thread_publications(route: PeerRoute, physical: PhysicalSource) {
        assert!(SOURCE_FINISHED && !FAIL_HEAP);
        assert!(NATIVE_PEERS.iter().any(|peer| peer.route == Some(route) && peer.physical == physical));
        RETIRED_PUBLICATION_SOURCES.push((route, physical));
    }
}

unsafe fn scenario(endpoint: u64, executor: u64) -> (PeerRoute, PhysicalSource) {
    COMPONENT_SUSPENSIONS = Lanes::new(4, 4);
    let binding = LaneBinding { executor_id: executor, receive_endpoint: endpoint, reply_object: 33 };
    let mut peers = PeerRegistry::new(endpoint, 2);
    let (_, registration) = lanes().allocate_shared_staged(&mut peers, 7, 8, binding).unwrap();
    let mut installation = PeerInstallation::new(registration, 44).ok().unwrap();
    installation.install(|_, _| Ok::<_, u8>(())).unwrap();
    let route = installation.publish(&mut peers, 7, 8, lanes()).unwrap();
    installation.export(&peers, 7, 8, lanes(), PeerCapabilityDestination { cnode: 55, slot: 6 },
        |_, _| Ok::<_, u8>(())).unwrap();
    installation.bind_space(66, |_| Ok::<_, u8>(())).unwrap();
    let space = installation.space_binding().unwrap();
    installation.start_autonomous(&peers, 7, 8, lanes(), binding, space,
        |_, _| Ok::<_, u8>(ReplyBindingObservation::Free), |_| Ok::<_, u8>(())).unwrap();
    let mut receiver = IngressReceiver::new(endpoint, 40, 3).unwrap();
    receiver.begin_receive(lanes()).unwrap();
    receiver.capture(100).ok().unwrap();
    receiver.resolve(IngressReceiveDisposition::Call).ok().unwrap();
    receiver.retain(lanes(), ComponentIngress::new(endpoint, 41).unwrap(), &mut peers,
        route.badge(), |_, _| Ok::<_, u8>(ReplyBindingObservation::BoundToTarget)).ok().unwrap();
    let mut pool = IngressReplyPool::new(endpoint, 8).unwrap();
    pool.admit(&mut receiver, route, lanes(), &peers, 7, 8, |_, reply|
        Ok::<_, u8>(if reply == 33 { ReplyBindingObservation::Free } else { ReplyBindingObservation::BoundToTarget }))
        .unwrap();
    OWNER = Some(Owner { receiver: Some(receiver), peers: Some(peers), installations: vec![installation],
        replacements: Some(pool), pending_reply: None });
    let source = PhysicalSource { tcb: executor, kind: PhysicalSourceKind::SystemThread { handle: executor } };
    NATIVE_PEERS = vec![NativePeer { route: Some(route), physical: source, quarantined: false,
        source: executor, verify: |_| true }];
    SOURCE_FINISHED = false; FINISHED_SOURCE = None; FAIL_QUERY = false; FAIL_HEAP = false; nested::reset();
    STOP_EFFECTS = 0; RETRY_CALLS = 0; RETIRED_PUBLICATION_SOURCES.clear(); NOW.store(0, Ordering::Relaxed);
    (route, source)
}

unsafe fn held_child(endpoint: u64, executor: u64) -> (PeerRoute, PhysicalSource) {
    let root = owner();
    let peers = root.peers.as_mut().unwrap();
    let binding = LaneBinding { executor_id: executor, receive_endpoint: endpoint, reply_object: 35 };
    let (_, registration) = lanes().allocate_shared_staged(peers, 9, 10, binding).unwrap();
    let mut installation = PeerInstallation::new(registration, 45).ok().unwrap();
    installation.install(|_, _| Ok::<_, u8>(())).unwrap();
    let route = installation.publish(peers, 9, 10, lanes()).unwrap();
    installation.export(peers, 9, 10, lanes(), PeerCapabilityDestination { cnode: 56, slot: 6 },
        |_, _| Ok::<_, u8>(())).unwrap();
    installation.bind_space(67, |_| Ok::<_, u8>(())).unwrap();
    let space = installation.space_binding().unwrap();
    installation.start_autonomous(peers, 9, 10, lanes(), binding, space,
        |_, _| Ok::<_, u8>(ReplyBindingObservation::Free), |_| Ok::<_, u8>(())).unwrap();
    let receiver = root.receiver.as_mut().unwrap();
    receiver.begin_receive(lanes()).unwrap();
    receiver.capture(200).ok().unwrap();
    receiver.resolve(IngressReceiveDisposition::Call).ok().unwrap();
    receiver.retain(lanes(), ComponentIngress::new(endpoint, 42).unwrap(), peers,
        route.badge(), |_, _| Ok::<_, u8>(ReplyBindingObservation::BoundToTarget)).ok().unwrap();
    root.replacements.as_mut().unwrap().admit(receiver, route, lanes(), peers, 9, 10, |_, reply|
        Ok::<_, u8>(if reply == 35 { ReplyBindingObservation::Free } else { ReplyBindingObservation::BoundToTarget }))
        .unwrap();
    root.installations.push(installation);
    let source = PhysicalSource { tcb: executor, kind: PhysicalSourceKind::SystemThread { handle: executor } };
    NATIVE_PEERS.push(NativePeer { route: Some(route), physical: source, quarantined: false,
        source: executor, verify: |_| true });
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
        let first = retirement::autonomous_retirement_next_deadline().unwrap();
        assert!(!retirement::autonomous_retirement_due());
        NOW.store(first, Ordering::Relaxed);
        assert_eq!(retirement::autonomous_retirement_wake_due(first), 1);
        assert_eq!(retirement::autonomous_retirement_next_deadline(), None);
        assert!(retirement::autonomous_retirement_due());
        assert_eq!(retirement::redrive_autonomous_retirements(), 0);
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
        assert!(owner().installations.is_empty());
        assert_eq!(RETIRED_PUBLICATION_SOURCES.as_slice(), &[(route, source)]);
        assert_eq!(retirement::retire(route), Ok(()));
        assert_eq!(RETIRED_PUBLICATION_SOURCES.as_slice(), &[(route, source)]);
        assert_eq!(retirement::autonomous_retirement_next_deadline(), None);
        assert!(!retirement::autonomous_retirement_due());

        // A source-finished but heap-refused tail cannot be retried by live route;
        // successful transport cancellation is enough for execution exclusion only.
        let (route, source) = scenario(23, 12);
        let key = retirement::prepare_root_autonomous_retirement(route, source, 9).unwrap();
        quarantine(route).unwrap();
        retirement::note_autonomous_service_cancelled(route, 9);
        FAIL_HEAP = true;
        assert_eq!(retirement::retire(route), Err(Error::Source));
        assert!(RETIRED_PUBLICATION_SOURCES.is_empty());
        assert!(retirement::contain_root_autonomous_retirement(key));
        assert!(SOURCE_FINISHED);
        assert_eq!(retirement::autonomous_retirement_next_deadline(), None);
        assert!(!retirement::autonomous_retirement_due());
        assert_eq!(retirement::redrive_autonomous_retirements(), 0);
        assert_eq!((STOP_EFFECTS, RETRY_CALLS), (1, 0));
        held_retry_never_becomes_ordinary_root_work();
    }
}
