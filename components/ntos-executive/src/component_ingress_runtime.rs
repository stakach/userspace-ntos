//! Serialized native ownership transactions for the shared component endpoint.

use super::*;
use crate::print_str;
use crate::service_sec_image::{ComponentLanes, COMPONENT_SUSPENSIONS};
use nt_io_manager::HostedDomainIdentity;
use nt_component_suspension::{
    IngressReplyObservation, InterimCallSelection, LaneDispatchIdentity, PeerAdmissionFence, PeerInstallationPhase,
    PeerRetirementEffect,
};

#[path = "component_ingress_sources.rs"]
mod sources;
use sources::{IngressSourceIdentity, IngressSourceRegistry};
pub(crate) use sources::{PhysicalDomain, PhysicalSource, PhysicalSourceKind};

#[path = "component_ingress_nested.rs"]
pub(crate) mod nested;

#[path = "component_ingress_physical_hold.rs"]
pub(crate) mod physical_hold;

#[path = "component_ingress_services.rs"]
mod services;
pub(crate) use services::{
    trace_enclosed_service_wait_transfer,
    hosted_forward_wait_probe,
    service_wait_page_holder_witness,
    acknowledge_hosted_forward_source_continuation, acknowledge_retained_service_cancellation,
    cancel_parked_service, finish_autonomous,
    next_service_wait_token, park_retained_service, park_service, reconcile_retained_service_reply,
    resume_acknowledged_retained_services, resume_service, resume_service_exact,
    retained_service_resume_ready, retained_service_cancelled,
    parked_service_wait_identity, suspending_service_wait_identity, prepare_direct_service_reply, primary_dispatch_acknowledged_wait,
    acknowledged_service_wait_identity, autonomous_acknowledged_wait_identity,
    primary_dispatch_parked, service_wait_census,
    service_wait_resume_ready_exact,
    service_wait_resumed_for_receive_exact,
    service_wait_resume_completed_exact,
    resume_service_component_wait,
    retained_service_owner_stopped, retained_service_owner_stopped_at_broker,
    retained_service_reply_acknowledged,
    retained_service_reply_not_entered, retained_service_resume_next_deadline,
    retained_service_reply_owned_phase,
    retained_service_wait_current_exact,
    retire_stopped_acknowledged_retained_service, wake_file_create_service,
    wake_query_path_rejected_service, wake_query_path_service, wake_hosted_forward_service, wake_registry_service,
    wake_directory_service, wake_section_create_service, wake_section_map_service,
    wake_win32k_section_map_service,
    wake_gdi_image_service, wake_prepared_service, wake_service,
    wake_win32k_subject_assign_service,
    wake_file_object_device_name_service,
    wake_file_object_reference_handle_service,
    wake_file_object_related_device_service,
};

#[path = "component_ingress_retirement.rs"]
mod retirement;
pub(crate) use retirement::{
    request_unstarted_cleanup, unstarted_retirement_ready,
    retire, source_retirement_acknowledged, prepare_root_autonomous_retirement, contain_root_autonomous_retirement,
    note_autonomous_service_cancelled, root_autonomous_transport_stopped,
    AutonomousRetirementKey, AutonomousRetirementOrigin,
    autonomous_retirement_next_deadline, autonomous_retirement_due,
    autonomous_retirement_wake_due, redrive_autonomous_retirements,
    prepare_held_autonomous_retirement, contain_held_autonomous_retirement,
    held_autonomous_transport_stopped, held_autonomous_retirement_due,
    held_autonomous_retirement_next_deadline, finish_held_autonomous_retry, retire_held_autonomous_transport,
};

#[path = "component_ingress_hosted.rs"]
mod hosted;
pub(crate) use hosted::{
    can_park_hosted_reply, cancel_hosted, cancel_hosted_caller, defer_hosted_delivery,
    defer_hosted_win32k_delivery,
    current_unexecuted_hosted_delivery, CurrentUnexecutedHostedDelivery,
    with_delivered_call_message,
    defer_hosted_delivery_for_queued_callback, defer_hosted_delivery_for_held_owner,
    mint_hosted_win32k_preentry_ticket, revalidate_hosted_win32k_preentry_ticket,
    trace_win32k_preentry_refusal,
    is_win32k_native_call,
    finish_acknowledged_hosted_reply, hosted_can_resume, hosted_cancellation_census,
    hosted_reply_cancelled, retained_page_fault, owns_hosted_reply, release_hosted_reply, reply_hosted, reply_hosted_observed,
    diagnostic_reply_for_binding,
    current_hosted_call_key, hosted_file_reply_owner_snapshot, HostedFileReplyCompletion,
    HostedFileReplyOwnerSnapshot, HostedReplyTimingReceipt, restart_hosted, can_restart_hosted,
    stop_and_cancel_hosted, stop_hosted_caller, take_hosted_with,
    HostedHandoffRefused, quarantine_refused_handoff, fail_quarantined_native_call,
    bind_receive_settlement, prepare_receive_settlement, take_outer_boundary, outer_boundary_ready,
    let_receive_parent_wait, retire_finished_root_reply, take_waiting_boundary,
    OuterBoundaryError,
    ReceiveSettlementBoundary, ReceiveChildObservation, RootReplyImportOutcome,
    receive_child_pending, receive_child_pending_exact, receive_child_is_current, receive_child_observation,
    child_ack_row, pending_receive_child, PendingReceiveChild,
    quarantine_unacknowledged_receive_child,
    receive_child_delivery_allowed, with_bound_receive_scope,
};
pub(crate) use hosted::delivery_gate_snapshot;
pub(crate) use hosted::{trace_query_value_admission_rows, trace_query_value_call};
pub(crate) use hosted::{
    timer_call_next_deadline, park_timer_call, TimerParkFailure, reconcile_committed_timer_park,
    next_parked_timer_due_after, bind_timer_due, reoffer_timer_due_no_effect,
    reply_deferred_timer, finish_acknowledged_deferred_timer_reply, finish_deferred_timer,
    alert_parked_timer, TimerReturn,
    cancel_parked_timer_for_thread, has_deferred_timer_thread, has_deferred_timer_process,
    deferred_timer_ticket,
};
pub(crate) use hosted::{
    ProcessorDeferredTicket, park_processor_query, next_deferred_processor_query,
    DeliveredCallWitness, witness_delivered_call, delivered_call_left_untouched,
    witness_delivered_badge,
    next_deferred_processor_query_after,
    reconcile_prepared_processor_query,
    take_deferred_processor_query, restore_deferred_processor_query,
    mark_deferred_processor_call_entered, reply_deferred_processor,
    mark_deferred_processor_call_entry_intent,
    demote_deferred_processor_before_call,
    finish_acknowledged_deferred_processor_reply, finish_deferred_processor_query,
    has_deferred_processor_thread, has_deferred_processor_process,
    cancel_parked_processor_for_thread,
};
pub(crate) use hosted::observed_win32k_call_for_client;
pub(crate) use hosted::{trace_ifeo_open_miss, trace_ifeo_miss_census, trace_ifeo_root_receive};

/// Replies at the start; the pool grows from here (`component_ingress_reply_growth.rs`).
const RETAINED_CALL_CAPACITY: usize = 256;
const PEER_CAPACITY: usize = 256;

/// Equality witness for the selected child whose page claim was refused. The host contract
/// owns its retry identity; the retained native row still owns admission and Reply authority.
pub(crate) type ReceivePageBlocker = nt_user_host::receive_page_progress::ReceivePageProgressKey;

#[derive(Debug)]
pub(crate) enum Error {
    Initialization,
    Source,
    Capacity,
    Publication,
    UnknownPeer,
    PhysicalIdentity,
    Startup,
    Receive,
    Retain,
    Protocol,
    Fault,
    Admission,
    /// The selected Receive owns its child, but another exact dispatch holds the page.
    PageBusy(ReceivePageBlocker),
    Reply,
    Retirement,
    Adoption,
}

impl Error {
    /// Stable diagnostic ordering from the original fieldless error, with page contention
    /// appended. Keeping the mapping explicit lets PageBusy carry its exact child identity.
    pub(crate) fn diagnostic_code(&self) -> u64 {
        match self {
            Self::Initialization => 0,
            Self::Source => 1,
            Self::Capacity => 2,
            Self::Publication => 3,
            Self::UnknownPeer => 4,
            Self::PhysicalIdentity => 5,
            Self::Startup => 6,
            Self::Receive => 7,
            Self::Retain => 8,
            Self::Protocol => 9,
            Self::Fault => 10,
            Self::Admission => 11,
            Self::Reply => 12,
            Self::Retirement => 13,
            Self::Adoption => 14,
            Self::PageBusy(_) => 15,
        }
    }
}

/// The adoption result is diagnostic evidence. In particular, recycling a
/// displaced Reply occurs after the new Call became canonical, so that refusal
/// must not be mistaken for a pre-effect admission failure.
#[derive(Clone, Copy, Debug)]
pub(crate) enum AdoptionRefusal {
    PendingReplyRecovery,
    UnknownCaller,
    ProbeQuery,
    ProbeReplyNotFree,
    ProbeBindingMismatch,
    PendingReply,
    WrongOwner,
    TerminalActive,
    NotAcknowledged,
    NotHeld,
    ReplyInUse,
    OldReplyNotFree,
    IncomingNotBound,
    Query,
    Store,
    Finish,
    RecycleReply,
    UnexpectedReply,
    Other,
}

impl AdoptionRefusal {
    fn from_receive(error: super::super::ReceiveError) -> Self {
        use nt_component_suspension::{InterimAdoptionError, ReceiveProbeError};
        use super::super::ReceiveError;
        match error {
            ReceiveError::PendingReplyRecovery => Self::PendingReplyRecovery,
            ReceiveError::Probe(ReceiveProbeError::UnknownCaller) => Self::UnknownCaller,
            ReceiveError::Probe(ReceiveProbeError::Query(_)) => Self::ProbeQuery,
            ReceiveError::Probe(ReceiveProbeError::ReplyNotFree) => Self::ProbeReplyNotFree,
            ReceiveError::Probe(ReceiveProbeError::BindingMismatch) => Self::ProbeBindingMismatch,
            ReceiveError::Interim(InterimAdoptionError::PendingReply) => Self::PendingReply,
            ReceiveError::Interim(InterimAdoptionError::WrongOwner) => Self::WrongOwner,
            ReceiveError::Interim(InterimAdoptionError::TerminalActive) => Self::TerminalActive,
            ReceiveError::Interim(InterimAdoptionError::NotAcknowledged) => Self::NotAcknowledged,
            ReceiveError::Interim(InterimAdoptionError::NotHeld) => Self::NotHeld,
            ReceiveError::Interim(InterimAdoptionError::ReplyInUse) => Self::ReplyInUse,
            ReceiveError::Interim(InterimAdoptionError::OldReplyNotFree) => Self::OldReplyNotFree,
            ReceiveError::Interim(InterimAdoptionError::IncomingNotBound) => Self::IncomingNotBound,
            ReceiveError::Interim(InterimAdoptionError::Query(_)) => Self::Query,
            ReceiveError::Interim(InterimAdoptionError::Store(_)) => Self::Store,
            ReceiveError::Interim(InterimAdoptionError::Finish(_)) => Self::Finish,
            ReceiveError::Retain(_) => Self::RecycleReply,
            ReceiveError::Reply(_) => Self::UnexpectedReply,
            _ => Self::Other,
        }
    }

    fn label(self) -> &'static [u8] {
        match self {
            Self::PendingReplyRecovery => b"pending-reply-recovery",
            Self::UnknownCaller => b"unknown-caller",
            Self::ProbeQuery => b"probe-query",
            Self::ProbeReplyNotFree => b"probe-reply-not-free",
            Self::ProbeBindingMismatch => b"probe-binding-mismatch",
            Self::PendingReply => b"pending-reply",
            Self::WrongOwner => b"wrong-owner",
            Self::TerminalActive => b"terminal-active",
            Self::NotAcknowledged => b"not-acknowledged",
            Self::NotHeld => b"not-held",
            Self::ReplyInUse => b"reply-in-use",
            Self::OldReplyNotFree => b"old-reply-not-free",
            Self::IncomingNotBound => b"incoming-not-bound",
            Self::Query => b"reply-query",
            Self::Store => b"store",
            Self::Finish => b"finish",
            Self::RecycleReply => b"recycle-reply",
            Self::UnexpectedReply => b"unexpected-reply",
            Self::Other => b"other",
        }
    }
}

struct NativePeer {
    source: IngressSourceIdentity,
    physical: PhysicalSource,
    verify: unsafe fn(PhysicalSource) -> bool,
    route: Option<PeerRoute>,
    admission_fence: PeerAdmissionFence,
    quarantined: bool,
    bootstrap: bool,
}

static mut SOURCES: IngressSourceRegistry = IngressSourceRegistry::new();
/// Native receives issued for a lane's own execution (a dispatch or a staged startup), never
/// the root's idle receive. The root's running-lane gate reads it as owner progress.
static LANE_RECEIVES: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

pub(crate) fn lane_receives() -> u64 {
    LANE_RECEIVES.load(core::sync::atomic::Ordering::Relaxed)
}
static mut NATIVE_PEERS: Vec<NativePeer> = Vec::new();
// Root-serialized scheduling cursor only; the exact route includes its generation.
static mut LAST_AUTONOMOUS_ATTEMPT: Option<PeerRoute> = None;
static mut INITIAL_REPLIES: Vec<Option<ComponentIngress<ReceivedMessage>>> = Vec::new();

#[derive(Clone, Copy, Debug)]
pub(crate) struct RunningSnapshot {
    pub lane: nt_component_suspension::LaneHandle,
    pub binding: Option<nt_component_suspension::LaneBinding>,
    pub dispatch: Option<LaneDispatchIdentity>,
    pub route: Option<PeerRoute>,
    pub physical: Option<PhysicalSource>,
    pub quarantined: Option<bool>,
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct HoldSnapshot {
    pub running: Option<RunningSnapshot>,
    pub oldest: Option<hosted::PendingSnapshot>,
}

/// Evidence only: called at serialized event boundaries after mutable ingress borrows end.
pub(crate) unsafe fn hold_snapshot() -> HoldSnapshot {
    let lanes = &*core::ptr::addr_of!(COMPONENT_SUSPENSIONS);
    let peers = &*core::ptr::addr_of!(NATIVE_PEERS);
    let running = lanes.running().map(|lane| {
        let route = lanes.peer_route(lane).ok().flatten();
        let peer = route.and_then(|route| peers.iter().find(|peer| peer.route == Some(route)));
        RunningSnapshot {
            lane,
            binding: lanes.binding(lane).ok(),
            dispatch: lanes.active_dispatch_identity(lane).ok().flatten(),
            route,
            physical: peer.map(|peer| peer.physical),
            quarantined: peer.map(|peer| peer.quarantined || !peer.admission_fence.allows_admission()),
        }
    });
    HoldSnapshot { running, oldest: hosted::oldest_pending_snapshot() }
}

/// A queued child's scheduler yield retains the exact running dispatch and Reply.
/// The root may give that child another turn without entering an Idle receive.
pub(crate) unsafe fn root_idle_receive_after_child_yield(
    dispatch: LaneDispatchIdentity,
    reply: u64,
) -> bool {
    nt_user_host::component_pump::root_receive_disposition_after_yield(
        &*core::ptr::addr_of!(COMPONENT_SUSPENSIONS), dispatch, reply,
        nt_user_host::component_pump::RootReceiveRefusal::IdleExecutionBusyBeforeNativeReceive,
    ) == nt_user_host::component_pump::RootReceiveDisposition::ResumeRetainedDispatch
}

/// Advanced each time a hosted lane becomes admissible again (#427).
pub(crate) unsafe fn lane_idle_epoch() -> u64 {
    lanes().idle_epoch()
}

/// Scheduling hint for one physical hosted-domain lifetime. Admission still validates the
/// published route and its canonical Reply binding.
pub(crate) unsafe fn lane_idle_epoch_for_domain(domain: HostedDomainIdentity) -> Option<u64> {
    lanes().idle_epoch_for_domain(domain.domain_id.raw(), domain.cookie)
}

unsafe fn lanes() -> &'static mut ComponentLanes {
    &mut *core::ptr::addr_of_mut!(COMPONENT_SUSPENSIONS)
}

unsafe fn owner() -> &'static mut NativeSharedIngress {
    &mut *core::ptr::addr_of_mut!(SHARED_INGRESS)
}

/// These callbacks inspect retained physical owners only, with no scheduling or IPC effects.
unsafe fn resolve(route: PeerRoute, allow_retiring: bool) -> Option<u64> {
    let record = (&*core::ptr::addr_of!(NATIVE_PEERS))
        .iter()
        .find(|peer| peer.route == Some(route))?;
    if record.source.domain() != route.identity().domain
        || record.source.generation() != route.identity().domain_generation
        || record.physical.tcb != route.identity().executor
        || (!allow_retiring && (record.quarantined || !record.admission_fence.allows_admission()))
    {
        return None;
    }
    let sources = &*core::ptr::addr_of!(SOURCES);
    let physical = if record.quarantined {
        sources.resolve_retiring(record.source, |source| (record.verify)(source))
    } else {
        sources.resolve(record.source, |source| (record.verify)(source))
    }
    .ok()?;
    Some(physical.tcb)
}

pub(crate) unsafe fn prepare(probe_tcb: u64) -> Result<u64, Error> {
    let owner = owner();
    if !owner.attempted {
        let _durable = crate::allocator::enter_durable();
        owner
            .initialize(RETAINED_CALL_CAPACITY, PEER_CAPACITY, lanes(), probe_tcb)
            .map_err(|_| Error::Initialization)?;
    }
    if !owner.ready {
        return Err(Error::Initialization);
    }
    Ok(owner.receiver.as_ref().expect("ready receiver").endpoint())
}

pub(crate) unsafe fn allocate_reply(probe_tcb: u64) -> Result<u64, Error> {
    prepare(probe_tcb)?;
    let pending = &mut *core::ptr::addr_of_mut!(INITIAL_REPLIES);
    let index = if let Some(index) = pending.iter().position(Option::is_none) {
        index
    } else {
        let _durable = crate::allocator::enter_durable();
        pending.try_reserve(1).map_err(|_| Error::Capacity)?;
        pending.push(None);
        pending.len() - 1
    };
    let owner = owner();
    if !owner.ensure_spare_reply(lanes(), probe_tcb) {
        return Err(Error::Capacity);
    }
    let _saved = crate::ipc_message::SavedMessageBuffer::capture();
    let reply = owner
        .replacements
        .as_mut()
        .expect("ready pool")
        .take_initial_reply(
            owner.receiver.as_ref().expect("ready receiver"),
            lanes(),
            |reply| crate::spawn_hosts::query_component_reply_binding(probe_tcb, reply),
        )
        .map_err(|_| Error::Reply)?;
    let cap = reply.reply();
    pending[index] = Some(reply);
    Ok(cap)
}

/// Return a constructor's unpublished initial Reply by moving its retained owner, not deleting
/// or reconstructing a capability. A canonical lane, held Call or another pool alias refuses.
/// The caller supplies a live retained probe TCB and clears its numeric snapshot only on success.
pub(crate) unsafe fn return_initial_reply(reply: u64, probe_tcb: u64) -> Result<(), Error> {
    if reply == 0 || probe_tcb == 0 {
        return Err(Error::PhysicalIdentity);
    }
    let pending = &mut *core::ptr::addr_of_mut!(INITIAL_REPLIES);
    let mut matching = pending
        .iter()
        .enumerate()
        .filter(|(_, owner)| owner.as_ref().is_some_and(|owner| owner.reply() == reply));
    let index = matching
        .next()
        .map(|(index, _)| index)
        .ok_or(Error::Reply)?;
    if matching.next().is_some() {
        return Err(Error::Reply);
    }
    let owner = owner();
    if !owner.ready {
        return Err(Error::Initialization);
    }
    let _saved = crate::ipc_message::SavedMessageBuffer::capture();
    owner
        .replacements
        .as_mut()
        .ok_or(Error::Initialization)?
        .insert_pending(
            &mut pending[index],
            owner.receiver.as_ref().ok_or(Error::Initialization)?,
            lanes(),
            |reply| crate::spawn_hosts::query_component_reply_binding(probe_tcb, reply),
        )
        .map_err(|_| Error::Reply)
}

/// Keep the stopped worker's complete physical receipt before calling. No worker can execute
/// until its exact badged child alias and TCB fault handler have both been acknowledged.
pub(crate) unsafe fn register(
    physical: PhysicalSource,
    reply: u64,
    cnode: u64,
    verify: unsafe fn(PhysicalSource) -> bool,
) -> Result<PeerRoute, Error> {
    if cnode == 0 || cnode == crate::CAP_INIT_THREAD_CNODE || reply == 0 {
        return Err(Error::PhysicalIdentity);
    }
    let initial_index = (&*core::ptr::addr_of!(INITIAL_REPLIES))
        .iter()
        .position(|owner| owner.as_ref().is_some_and(|owner| owner.reply() == reply))
        .ok_or(Error::Reply)?;
    let endpoint = prepare(physical.tcb)?;
    let _durable = crate::allocator::enter_durable();
    let peers = &mut *core::ptr::addr_of_mut!(NATIVE_PEERS);
    peers.try_reserve(1).map_err(|_| Error::Capacity)?;
    let source = (&mut *core::ptr::addr_of_mut!(SOURCES))
        .intern(physical, |source| verify(source))
        .map_err(|_| Error::Source)?;
    if peers.iter().any(|peer| peer.source == source) {
        return Err(Error::Publication);
    }
    crate::component_heap::bind_source(physical, verify).map_err(|_| Error::PhysicalIdentity)?;
    let index = peers.len();
    peers.push(NativePeer {
        source,
        physical,
        verify,
        route: None,
        admission_fence: PeerAdmissionFence::new(),
        quarantined: false,
        bootstrap: false,
    });
    let owner = owner();
    let lanes = lanes();
    let route = owner
        .allocate_publish_peer(
            lanes,
            source.domain(),
            source.generation(),
            LaneBinding {
                executor_id: physical.tcb,
                receive_endpoint: endpoint,
                reply_object: reply,
            },
        )
        .map_err(|error| {
            // A refused lane can end its provider, so say which step refused it (#1295).
            let _ = retirement::failure("register-publish", error);
            Error::Publication
        })?;
    peers[index].route = Some(route);
    // The staged lane is now the sole canonical owner; the constructor retains only a snapshot.
    (&mut *core::ptr::addr_of_mut!(INITIAL_REPLIES))[initial_index] = None;
    owner
        .export_peer(route, source.domain(), source.generation(), lanes, |_| {
            Some(PeerCapabilityDestination {
                cnode,
                slot: crate::CT_FAULT,
            })
        })
        .map_err(|_| Error::Publication)?;
    let _saved = crate::ipc_message::SavedMessageBuffer::capture();
    owner
        .installations
        .iter_mut()
        .find(|row| row.route() == route)
        .ok_or(Error::UnknownPeer)?
        .bind_space(physical.pml4, |space| {
            let status =
                crate::tcb_set_space_r(space.executor, space.fault_slot, space.cnode, space.vspace);
            if status == 0 {
                Ok(())
            } else {
                Err(status)
            }
        })
        .map_err(|_| Error::Publication)?;
    Ok(route)
}

pub(crate) unsafe fn start_worker(
    route: PeerRoute,
    worker: &crate::spawn_hosts::SpawnedComponentWorker,
) -> Result<(), Error> {
    if resolve(route, false) != Some(worker.tcb) {
        return Err(Error::PhysicalIdentity);
    }
    super::start_worker_peer(
        route,
        route.identity().domain,
        route.identity().domain_generation,
        lanes(),
        worker,
    )
    .map_err(|_| Error::Startup)
}

pub(crate) enum BootstrapStartFailure { Busy, Other(Error) }

pub(crate) unsafe fn start_bootstrap(
    route: PeerRoute, cnode: u64, sched_context: u64,
) -> Result<LaneDispatchIdentity, Error> {
    start_bootstrap_inner(route, cnode, sched_context, false)
        .map_err(|failure| match failure {
            BootstrapStartFailure::Busy => Error::Startup,
            BootstrapStartFailure::Other(error) => error,
        })
}

pub(crate) unsafe fn start_bootstrap_classified(
    route: PeerRoute, cnode: u64, sched_context: u64,
) -> Result<LaneDispatchIdentity, BootstrapStartFailure> {
    start_bootstrap_inner(route, cnode, sched_context, true)
}

unsafe fn start_bootstrap_inner(
    route: PeerRoute,
    cnode: u64,
    sched_context: u64,
    retry_busy: bool,
) -> Result<LaneDispatchIdentity, BootstrapStartFailure> {
    if resolve(route, false).is_none() || sched_context == 0 {
        return Err(BootstrapStartFailure::Other(Error::PhysicalIdentity));
    }
    let reply_before = current_reply(route).unwrap_or(0);
    let row = (&mut *core::ptr::addr_of_mut!(NATIVE_PEERS))
        .iter_mut()
        .find(|row| row.route == Some(route))
        .ok_or(BootstrapStartFailure::Other(Error::UnknownPeer))?;
    if row.bootstrap {
        return Err(BootstrapStartFailure::Other(Error::Startup));
    }
    let owner = owner();
    let lanes = lanes();
    let binding = lanes
        .binding(route.identity().lane)
        .map_err(|_| BootstrapStartFailure::Other(Error::Startup))?;
    let installation = owner
        .installations
        .iter_mut()
        .find(|row| row.route() == route)
        .ok_or(BootstrapStartFailure::Other(Error::UnknownPeer))?;
    row.bootstrap = true;
    let _saved = crate::ipc_message::SavedMessageBuffer::capture();
    installation
        .start_bootstrap(
            owner.peers.as_ref().expect("ready peers"),
            route.identity().domain,
            route.identity().domain_generation,
            lanes,
            binding,
            nt_component_suspension::PeerSpaceBinding {
                executor: row.physical.tcb,
                cnode,
                vspace: row.physical.pml4,
                fault_slot: crate::CT_FAULT,
            },
            |tcb, reply| crate::spawn_hosts::query_component_reply_binding(tcb, reply),
            |tcb| {
                let status =
                    crate::spawn_hosts::resume_spawned_component_worker(tcb, sched_context);
                if status == 0 {
                    Ok(())
                } else {
                    Err(status)
                }
            },
        )
        .map_err(|error| {
            // Diagnostic only: a typed pre-resume lane refusal and an uncertain native
            // resume have different owners. The existing startup result and fence stay intact.
            static REFUSALS: core::sync::atomic::AtomicU64 =
                core::sync::atomic::AtomicU64::new(0);
            let n = REFUSALS.fetch_add(1, core::sync::atomic::Ordering::Relaxed) + 1;
            if n <= 8 || n.is_power_of_two() {
                use nt_component_suspension::{LaneError, PeerStartupError, StartupError};
                let kind = match &error {
                    PeerStartupError::Startup(StartupError::Lane(LaneError::Busy)) => 1,
                    PeerStartupError::Startup(StartupError::Lane(_)) => 2,
                    PeerStartupError::Startup(StartupError::BindingMismatch) => 3,
                    PeerStartupError::Startup(StartupError::Query(_)) => 4,
                    PeerStartupError::Resume(_) => 5,
                    PeerStartupError::Route(_) => 6,
                    PeerStartupError::InvalidPhase => 7,
                    PeerStartupError::BindingMismatch => 8,
                };
                let resume = match &error { PeerStartupError::Resume(status) => *status, _ => 0 };
                let lane = route.identity().lane;
                let running = lanes.running();
                crate::print_str(b"[component-startup-inner] n/kind/lane/gen/running/gen/reply/resume=");
                for value in [n, kind, u64::from(lane.index), lane.generation,
                    running.map_or(0, |lane| u64::from(lane.index)),
                    running.map_or(0, |lane| lane.generation), reply_before, resume] {
                    crate::print_u64(value); crate::print_str(b"/");
                }
                crate::print_str(b"\n");
            }
            if retry_busy && matches!(error,
                nt_component_suspension::PeerStartupError::Startup(
                    nt_component_suspension::StartupError::Lane(
                        nt_component_suspension::LaneError::Busy))) {
                row.bootstrap = false;
                BootstrapStartFailure::Busy
            } else {
                BootstrapStartFailure::Other(Error::Startup)
            }
        })
}

/// Startup admission can fail before worker execution, whereas a failed native resume leaves
/// execution uncertain. Neither result is a Ready protocol acknowledgement.
#[derive(Debug)]
pub(crate) enum ProtocolStartFailure {
    NoEffect(Error),
    CommitRefused(u32),
    ResumeUncertain(u64),
}

impl ProtocolStartFailure {
    /// Preserve the existing caller status until it consumes the stage distinction.
    pub(crate) fn into_legacy_error(self) -> Error {
        match self {
            Self::NoEffect(error) => error,
            Self::CommitRefused(_) | Self::ResumeUncertain(_) => Error::Startup,
        }
    }
}

fn classify_protocol_start_failure<Q>(
    error: nt_component_suspension::PeerStartupError<Q, u64>,
) -> ProtocolStartFailure {
    match error {
        nt_component_suspension::PeerStartupError::Resume(status) =>
            ProtocolStartFailure::ResumeUncertain(status),
        _ => ProtocolStartFailure::NoEffect(Error::Startup),
    }
}

pub(crate) unsafe fn start_protocol(
    route: PeerRoute,
    cnode: u64,
    sched_context: u64,
) -> Result<(), ProtocolStartFailure> {
    if resolve(route, false).is_none() || sched_context == 0 {
        return Err(ProtocolStartFailure::NoEffect(Error::PhysicalIdentity));
    }
    let source = physical_source(route).map_err(ProtocolStartFailure::NoEffect)?;
    let owner = owner();
    let lanes = lanes();
    let binding = lanes
        .binding(route.identity().lane)
        .map_err(|_| ProtocolStartFailure::NoEffect(Error::Startup))?;
    let installation = owner
        .installations
        .iter_mut()
        .find(|row| row.route() == route)
        .ok_or(ProtocolStartFailure::NoEffect(Error::UnknownPeer))?;
    let _saved = crate::ipc_message::SavedMessageBuffer::capture();
    installation
        .start(
            owner.peers.as_ref().expect("ready peers"),
            route.identity().domain,
            route.identity().domain_generation,
            lanes,
            binding,
            nt_component_suspension::PeerSpaceBinding {
                executor: source.tcb,
                cnode,
                vspace: source.pml4,
                fault_slot: crate::CT_FAULT,
            },
            |tcb, reply| crate::spawn_hosts::query_component_reply_binding(tcb, reply),
            |tcb| {
                let status =
                    crate::spawn_hosts::resume_spawned_component_worker(tcb, sched_context);
                if status == 0 {
                    Ok(())
                } else {
                    Err(status)
                }
            },
        )
        .map_err(classify_protocol_start_failure)
}

/// The commit runs inside the stopped peer's exclusive installation scope.
/// It may update the canonical handle owner but must not reenter ingress.
pub(crate) unsafe fn start_autonomous(
    route: PeerRoute,
    cnode: u64,
    sched_context: u64,
    commit: impl FnOnce() -> Result<(), u32>,
) -> Result<(), ProtocolStartFailure> {
    let source = physical_source(route).map_err(ProtocolStartFailure::NoEffect)?;
    if !matches!(source.kind, PhysicalSourceKind::SystemThread { .. }) || sched_context == 0 {
        return Err(ProtocolStartFailure::NoEffect(Error::PhysicalIdentity));
    }
    let owner = owner();
    let lanes = lanes();
    let binding = lanes
        .binding(route.identity().lane)
        .map_err(|_| ProtocolStartFailure::NoEffect(Error::Startup))?;
    let installation = owner
        .installations
        .iter_mut()
        .find(|row| row.route() == route)
        .ok_or(ProtocolStartFailure::NoEffect(Error::UnknownPeer))?;
    let _saved = crate::ipc_message::SavedMessageBuffer::capture();
    installation
        .start_autonomous_after_commit(
            owner.peers.as_ref().expect("ready peers"),
            route.identity().domain,
            route.identity().domain_generation,
            lanes,
            binding,
            nt_component_suspension::PeerSpaceBinding {
                executor: source.tcb,
                cnode,
                vspace: source.pml4,
                fault_slot: crate::CT_FAULT,
            },
            |tcb, reply| crate::spawn_hosts::query_component_reply_binding(tcb, reply),
            commit,
            |tcb| {
                let status = crate::tcb_resume_r(tcb);
                if status == 0 {
                    Ok(())
                } else {
                    Err(status)
                }
            },
        )
        .map_err(|failure| match failure {
            nt_component_suspension::AutonomousStartError::Peer(error) =>
                classify_protocol_start_failure(error),
            nt_component_suspension::AutonomousStartError::CommitRefused(status) =>
                ProtocolStartFailure::CommitRefused(status),
        })
}

pub(crate) unsafe fn physical_source(route: PeerRoute) -> Result<PhysicalSource, Error> {
    if resolve(route, false).is_none() {
        return Err(Error::PhysicalIdentity);
    }
    (&*core::ptr::addr_of!(NATIVE_PEERS))
        .iter()
        .find(|row| row.route == Some(route))
        .map(|row| row.physical)
        .ok_or(Error::UnknownPeer)
}

pub(crate) unsafe fn retained_route(physical: PhysicalSource) -> Option<PeerRoute> {
    (&*core::ptr::addr_of!(NATIVE_PEERS))
        .iter()
        .find(|row| row.physical == physical)?
        .route
}

pub(crate) unsafe fn ready_protocol(
    route: PeerRoute,
    channel: &crate::spawn_hosts::PumpChannel,
    label: u64,
    expected: [u64; 4],
) -> Result<(), Error> {
    if channel_route(channel)? != Some(route) {
        return Err(Error::PhysicalIdentity);
    }
    let mut faults = 0;
    loop {
        match receive(IngressExecutionOwner::Startup(route), channel.tcb, true, false)? {
            Arrival::Hosted => {}
            Arrival::Notification(message) => {
                if !crate::spawn_hosts::pump_handle_executive_event_badge(message.badge()).0 {
                    return Err(Error::Protocol);
                }
            }
            Arrival::Call {
                route: sender,
                reply,
            } => {
                if sender != route {
                    continue;
                }
                let owner = owner();
                let info = owner
                    .receiver
                    .as_ref()
                    .expect("ready receiver")
                    .stored_message(route, reply)
                    .map_err(|_| Error::Receive)?
                    .info();
                if info == (6 << 12) | 4 {
                    let observation = owner
                        .service_startup_fault(
                            lanes(),
                            route,
                            reply,
                            channel,
                            faults,
                            faults,
                            |route| resolve(route, false),
                        )
                        .map_err(|_| Error::Fault)?;
                    if observation != IngressReplyObservation::Acknowledged {
                        return Err(Error::Fault);
                    }
                    owner
                        .finish_startup_fault(lanes(), route, reply, channel.tcb, |route| {
                            resolve(route, false)
                        })
                        .map_err(|_| Error::Fault)?;
                    faults += 1;
                    continue;
                }
                let _saved = crate::ipc_message::SavedMessageBuffer::capture();
                let mut publication = None;
                owner
                    .receiver
                    .as_mut()
                    .expect("ready receiver")
                    .ready_protocol_from_message(
                        route,
                        reply,
                        label,
                        lanes(),
                        owner.peers.as_ref().expect("ready peers"),
                        &mut publication,
                        |words: [u64; 4]| (words == expected).then_some(()),
                        |tcb, reply| crate::spawn_hosts::query_component_reply_binding(tcb, reply),
                    )
                    .map_err(|_| Error::Protocol)?;
                return Ok(());
            }
        }
    }
}

pub(crate) enum Arrival {
    Notification(ReceivedMessage),
    Hosted,
    Call { route: PeerRoute, reply: u64 },
}

fn log_receive_error_kind(error: &super::super::ReceiveError) {
    use nt_component_suspension::ReceiveProbeError;
    use super::super::ReceiveError;
    let kind: &[u8] = match error {
        ReceiveError::Probe(ReceiveProbeError::ReplyNotFree) => b"reply-not-free\n",
        ReceiveError::Probe(ReceiveProbeError::UnknownCaller) => b"unknown-caller\n",
        ReceiveError::Probe(ReceiveProbeError::BindingMismatch) => b"binding-mismatch\n",
        ReceiveError::Probe(ReceiveProbeError::Query(_)) => b"probe-query\n",
        ReceiveError::Ownership(nt_component_suspension::ReservedReceiveError::InvalidPhase) => b"ownership-invalid-phase\n",
        ReceiveError::Ownership(nt_component_suspension::ReservedReceiveError::WrongIngress) => b"ownership-wrong-ingress\n",
        ReceiveError::Ownership(nt_component_suspension::ReservedReceiveError::Store(error)) => {
            print_str(b"ownership-store-");
            let detail: &[u8] = match error {
                nt_component_suspension::RetainedWorkError::NoCapacity => b"no-capacity\n",
                nt_component_suspension::RetainedWorkError::ReplyInUse => b"reply-in-use\n",
                _ => b"other\n",
            };
            return print_str(detail);
        }
        ReceiveError::Ownership(nt_component_suspension::ReservedReceiveError::Ingress(error)) => {
            print_str(b"ownership-ingress-");
            let detail: &[u8] = match error {
                nt_component_suspension::IngressError::ReplyInUse => b"reply-in-use\n",
                nt_component_suspension::IngressError::ExecutionBusy => b"execution-busy\n",
                nt_component_suspension::IngressError::ExecutionOwnerMismatch => b"owner-mismatch\n",
                nt_component_suspension::IngressError::NotReady => b"not-ready\n",
                _ => b"other\n",
            };
            return print_str(detail);
        }
        ReceiveError::Ownership(_) => b"ownership-other\n",
        ReceiveError::Capture(_, _, _) => b"capture\n",
        ReceiveError::Retain(_) => b"retain\n",
        _ => b"other\n",
    };
    print_str(kind);
}

/// A classified Call that could not be kept. Its receive row stays, so the root stops (#1222):
/// this line is the only record of the reason.
pub(super) fn log_retain_refusal(badge: u64, reply: u64, error: core::fmt::Arguments<'_>) {
    use core::fmt::Write;
    let mut record = nt_printf::record::RecordBuffer::<256>::new();
    let _ = writeln!(record,
        "[ingress-receive-error] stage=retain badge={badge:#x} reply={reply} error={error}");
    sel4_rt::print_record(record.bytes());
}

/// Capture, classify and retain before returning to a handler. No borrowed owner crosses a
/// semantic handler, and an unrelated arrival remains owned for its own physical worker.
pub(crate) unsafe fn receive(
    execution: IngressExecutionOwner,
    probe_tcb: u64,
    blocking: bool,
    trace_enclosed: bool,
) -> Result<Arrival, Error> {
    // Direct root/bootstrap receives must not bypass an uncertain autonomous chain that
    // has no enclosing parent.
    if execution == IngressExecutionOwner::Idle
        && probe_tcb == crate::executive_ingress::ROOT_THREAD_CAP
        && crate::spawn_hosts::autonomous_root_chain_fenced()
    {
        return Err(Error::Retirement);
    }
    // `recycle_completed` borrows this same ingress owner and lane table. Inspect the journal
    // without retaining a reference, then finish recycling before taking either mutable borrow.
    // Recheck the journal below: a nested effect during recycling may have published an arrival.
    let fresh_before_recycle = (&*core::ptr::addr_of!(SHARED_INGRESS)).pending_receive.is_none();
    if fresh_before_recycle {
        hosted::recycle_completed()?;
    }
    let owner = owner();
    let lanes = lanes();
    if let Some(pending) = owner.pending_receive.as_ref() {
        let receiver = owner.receiver.as_ref().ok_or(Error::Initialization)?;
        if pending.execution != execution
            || pending.probe_tcb != probe_tcb
            || pending.reply != receiver.reply()
            || receiver.recovery_for_owner(lanes, execution).is_err()
            || !pending.classify_retry_allowed
        {
            print_str(b"[ingress-receive-error] stage=recovery kind=owner-or-phase\n");
            return Err(Error::Receive);
        }
        if let Some(message) = owner.pending_receive.as_mut().and_then(|row| row.returned_message.take()) {
            match owner.receiver.as_mut().ok_or(Error::Initialization)?.capture(message) {
                Ok(()) => {}
                Err((error, message)) => {
                    let pending = owner.pending_receive.as_mut().expect("retained capture owner");
                    pending.returned_message = Some(message);
                    pending.classify_retry_allowed = false;
                    print_str(b"[ingress-receive-error] stage=recapture kind=");
                    log_receive_error_kind(&super::super::ReceiveError::Ownership(error));
                    return Err(Error::Receive);
                }
            }
        }
    } else {
        if !owner.ensure_spare_reply(lanes, probe_tcb) {
            print_str(b"[ingress-receive-error] stage=receive kind=no-spare-reply\n");
            return Err(Error::Capacity);
        }
        let reply = owner.receiver.as_ref().ok_or(Error::Initialization)?.reply();
        match owner.receive(lanes, execution, probe_tcb, blocking, trace_enclosed) {
            Ok(sequence) => {
                if execution != IngressExecutionOwner::Idle {
                    LANE_RECEIVES.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
                }
                owner.pending_receive = Some(PendingNativeReceive {
                    execution, probe_tcb, reply, sequence,
                    returned_message: None, classify_retry_allowed: true,
                });
            }
            Err(super::super::ReceiveError::Capture(error, message, sequence)) => {
                owner.pending_receive = Some(PendingNativeReceive {
                    execution, probe_tcb, reply, sequence,
                    returned_message: Some(message), classify_retry_allowed: true,
                });
                print_str(b"[ingress-receive-error] stage=capture kind=");
                log_receive_error_kind(&super::super::ReceiveError::Ownership(error));
                return Err(Error::Receive);
            }
            Err(error) => {
                print_str(b"[ingress-receive-error] stage=receive kind=");
                log_receive_error_kind(&error);
                return Err(Error::Receive);
            }
        }
    }
    // One read-only retry may resolve a transient kernel Reply query. Both classifications use
    // the same captured receiver and original physical Reply; no second native receive occurs.
    let notification = loop {
        let routes = owner.peers.as_ref().expect("ready peers");
        let result = super::super::classify(
            owner.receiver.as_mut().expect("ready receiver"),
            probe_tcb,
            |badge| {
                if nt_component_suspension::badge::valid_hosted_badge(badge) {
                    crate::service_sec_image::hosted_ingress_binding(badge).map(|binding| binding.tcb)
                } else {
                    let route = routes.resolve(badge)
                        .or_else(|| routes.resolve_retiring(badge))?;
                    resolve(route, true)
                }
            },
        );
        match result {
            Ok(notification) => break notification,
            Err(super::super::ReceiveError::Probe(
                nt_component_suspension::ReceiveProbeError::Query(_)
            )) if owner.pending_receive.as_ref().is_some_and(|row| row.classify_retry_allowed) => {
                let receiver = owner.receiver.as_ref().expect("ready receiver");
                let pending = owner.pending_receive.as_mut().expect("captured receive owner");
                pending.classify_retry_allowed = false;
                if receiver.recovery_for_owner(lanes, execution).is_err()
                    || receiver.reply() != pending.reply
                {
                    print_str(b"[ingress-receive-error] stage=classify kind=owner-mismatch\n");
                    return Err(Error::Receive);
                }
                print_str(b"[ingress-receive-error] stage=classify kind=query-retry\n");
            }
            Err(error) => {
                owner.pending_receive.as_mut().expect("captured receive owner")
                    .classify_retry_allowed = false;
                print_str(b"[ingress-receive-error] stage=classify kind=");
                log_receive_error_kind(&error);
                return Err(Error::Receive);
            }
        }
    };
    let reason = match notification.as_ref() {
        Some(message) if crate::badge_has_delay_timer(message.badge()) =>
            nt_hosted_runtime::SharedReceiveReturn::Timer,
        Some(_) => nt_hosted_runtime::SharedReceiveReturn::OtherNotification,
        None => nt_hosted_runtime::SharedReceiveReturn::Call,
    };
    super::super::classify_receive_census(
        owner.pending_receive.as_ref().expect("captured receive owner").sequence, reason);
    if let Some(message) = notification {
        owner.pending_receive = None;
        return Ok(Arrival::Notification(message));
    }
    owner.pending_receive.as_mut().expect("held receive owner").classify_retry_allowed = false;
    let receiver = owner.receiver.as_ref().expect("ready receiver");
    let badge = receiver.message().expect("classified Call").badge();
    let reply = receiver.reply();
    if nt_component_suspension::badge::valid_hosted_badge(badge) {
        hosted::retain(owner, lanes, badge, probe_tcb)?;
        owner.pending_receive = None;
        return Ok(Arrival::Hosted);
    }
    let route = owner
        .peers
        .as_ref()
        .expect("ready peers")
        .resolve(badge)
        .or_else(|| {
            owner
                .peers
                .as_ref()
                .expect("ready peers")
                .resolve_retiring(badge)
        })
        .ok_or_else(|| {
            log_retain_refusal(badge, reply, format_args!("unknown-peer"));
            Error::UnknownPeer
        })?;
    owner
        .retain(lanes, probe_tcb, |route| resolve(route, true))
        .map_err(|error| {
            match error {
                super::super::ReceiveError::Retain(error) =>
                    log_retain_refusal(badge, reply, format_args!("{error:?}")),
                _ => log_retain_refusal(badge, reply, format_args!("caller-or-phase")),
            }
            Error::Retain
        })?;
    owner.pending_receive = None;
    Ok(Arrival::Call { route, reply })
}

pub(crate) unsafe fn ready_worker(
    route: PeerRoute,
    channel: &crate::spawn_hosts::PumpChannel,
    expected: WorkerReadyExpectation,
    publication: &mut Option<nt_provider_wait::ProviderStackReadyReceipt>,
) -> Result<(), Error> {
    if channel_route(channel)? != Some(route) {
        return Err(Error::PhysicalIdentity);
    }
    let mut faults = 0;
    loop {
        match receive(IngressExecutionOwner::Startup(route), channel.tcb, true, false)? {
            Arrival::Hosted => {}
            Arrival::Notification(message) => {
                if !crate::spawn_hosts::pump_handle_executive_event_badge(message.badge()).0 {
                    return Err(Error::Protocol);
                }
            }
            Arrival::Call {
                route: sender,
                reply,
            } => {
                if sender != route {
                    continue;
                }
                let info = owner()
                    .receiver
                    .as_ref()
                    .expect("ready receiver")
                    .stored_message(route, reply)
                    .map_err(|_| Error::Receive)?
                    .info();
                if info == (6 << 12) | 4 {
                    let observation = owner()
                        .service_startup_fault(
                            lanes(),
                            route,
                            reply,
                            channel,
                            faults,
                            faults,
                            |route| resolve(route, false),
                        )
                        .map_err(|_| Error::Fault)?;
                    if observation != IngressReplyObservation::Acknowledged {
                        return Err(Error::Fault);
                    }
                    owner()
                        .finish_startup_fault(lanes(), route, reply, channel.tcb, |route| {
                            resolve(route, false)
                        })
                        .map_err(|_| Error::Fault)?;
                    faults += 1;
                    continue;
                }
                return owner()
                    .ready(lanes(), route, reply, expected, publication, |route| {
                        resolve(route, false)
                    })
                    .map_err(|_| Error::Startup);
            }
        }
    }
}

pub(crate) unsafe fn admit(route: PeerRoute) -> Result<LaneDispatchIdentity, Error> {
    admit_named(route).map_err(|_| Error::Admission)
}

/// `admit`, keeping which invariant refused. `None` means the route's caller did not resolve to
/// its retained physical executor, so the ledger was never consulted. A refusal has no effects.
pub(crate) unsafe fn admit_named(
    route: PeerRoute,
) -> Result<LaneDispatchIdentity, Option<nt_component_suspension::AdmissionRefusal>> {
    owner()
        .admit(lanes(), route, |route| resolve(route, false))
        .map_err(|error| match error {
            super::super::ReceiveError::Admit(error) => Some(error.refusal()),
            _ => None,
        })
}

/// Read-only: the lane holding the execution token, for a refusal receipt.
pub(crate) unsafe fn running_lane() -> Option<nt_component_suspension::LaneHandle> {
    lanes().running()
}

/// Whether a lock that the running lane's component holds only for a moment is held now. The
/// holder is that lane or a thread it preempted, and releases it without root's help.
pub(crate) unsafe fn running_lane_holds_short_lock() -> bool {
    let Some(route) = lanes().running()
        .and_then(|lane| lanes().peer_route(lane).ok().flatten())
    else {
        return false;
    };
    match physical_source(route).map(|source| source.domain) {
        Ok(PhysicalDomain::Provider { .. }) => crate::win32k_subsystem::short_lock_held(),
        Ok(PhysicalDomain::Hosted(domain)) =>
            crate::driver_launch::hosted_pool_lock::domain_pool_locked(domain),
        Err(_) => false,
    }
}

static mut UNPAUSED_LANE: Option<nt_component_suspension::LaneHandle> = None;

/// Names the lane of a pump that nothing could resume after a pause (#1306). The pump is short
/// and waits for no other driver, so the calls of other threads can wait for its end.
#[must_use = "the lane is named while this lives"]
pub(crate) struct UnpausedLane(Option<nt_component_suspension::LaneHandle>);

impl UnpausedLane {
    pub(crate) unsafe fn enter(lane: nt_component_suspension::LaneHandle) -> Self {
        Self(core::ptr::replace(core::ptr::addr_of_mut!(UNPAUSED_LANE), Some(lane)))
    }
}

impl Drop for UnpausedLane {
    fn drop(&mut self) { unsafe { UNPAUSED_LANE = self.0; } }
}

pub(crate) unsafe fn running_lane_may_not_pause() -> bool {
    lanes().running().is_some_and(|lane| UNPAUSED_LANE == Some(lane))
}

/// Read-only wake hint for a stopped bootstrap worker. A cleared running lane alone is not
/// enough: an entered terminal owner can still hold execution. Admission remains authoritative.
pub(crate) unsafe fn bootstrap_retry_ready_edge() -> Option<u64> {
    let table = lanes();
    if table.execution_busy() { return None; }
    Some(table.running_transitions().last_clear.map_or(0, |transition| transition.sequence))
}

/// Scheduling hint only; `admit` still owns the final physical Reply check.
pub(crate) unsafe fn ready_for_admission(route: PeerRoute) -> Result<bool, Error> {
    Ok(local_admission_readiness(route)?.is_ok())
}

/// The pool's read-only local refusal for an already authenticated physical route. A successful
/// hint is not an admission receipt; the mutating admission still checks native Reply bindings.
pub(crate) unsafe fn local_admission_readiness(
    route: PeerRoute,
) -> Result<Result<(), nt_component_suspension::AdmissionRefusal>, Error> {
    if resolve(route, false).is_none() {
        return Err(Error::PhysicalIdentity);
    }
    let ingress = owner();
    let receiver = ingress.receiver.as_ref().ok_or(Error::Initialization)?;
    let replacements = ingress.replacements.as_ref().ok_or(Error::Initialization)?;
    Ok(replacements.admission_readiness(receiver, route, lanes()))
}

/// A primary's own parked or acknowledged service wait permits an independent
/// worker. The source wait and the worker still keep separate physical owners.
pub(crate) unsafe fn primary_dispatch_service_wait_divertible(route: PeerRoute) -> bool {
    primary_dispatch_parked(route) || primary_dispatch_acknowledged_wait(route)
}

/// A retained child-work parent is another reason to consider a worker. This
/// remains a scheduling hint; the worker performs its own admission checks.
pub(crate) unsafe fn primary_dispatch_divertible(route: PeerRoute) -> bool {
    primary_dispatch_service_wait_divertible(route)
        || nested::retained_child_work_divertible(route)
}

/// Read-only admission state for diagnostics. The route must still resolve through its retained
/// physical source; no badge or numeric lane handle alone authorizes a snapshot.
pub(crate) struct AdmissionReadiness {
    pub receive_busy: bool,
    pub held_call: bool,
    pub lane_idle: bool,
    pub lane_phase: Option<nt_component_suspension::LanePhase>,
    pub pool_len: usize,
    pub pool_capacity: usize,
    pub receiver_excludes_reply: bool,
    pub receiver_current_reply: bool,
    pub held_call_reply: bool,
    pub retained_reply_owner: Option<nt_component_suspension::RetainedReplyOwner>,
    pub pool_excludes_reply: bool,
}

pub(crate) unsafe fn admission_readiness(route: PeerRoute) -> Result<AdmissionReadiness, Error> {
    if resolve(route, false).is_none() {
        return Err(Error::PhysicalIdentity);
    }
    let ingress = owner();
    let receiver = ingress.receiver.as_ref().ok_or(Error::Initialization)?;
    let replacements = ingress.replacements.as_ref().ok_or(Error::Initialization)?;
    let reply = lanes()
        .binding(route.identity().lane)
        .map_err(|_| Error::Admission)?
        .reply_object;
    let lane_phase = lanes().phase(route.identity().lane).ok();
    Ok(AdmissionReadiness {
        receive_busy: receiver.phase().is_some(),
        held_call: receiver.next_unadmitted(route).is_some(),
        lane_idle: lane_phase == Some(nt_component_suspension::LanePhase::Idle),
        lane_phase,
        pool_len: replacements.len(),
        pool_capacity: replacements.capacity(),
        receiver_excludes_reply: receiver.excludes_reply(reply),
        receiver_current_reply: receiver.reply() == reply,
        held_call_reply: receiver.next_unadmitted(route).is_some_and(|(held, _)| held == reply),
        retained_reply_owner: receiver.retained_reply_owner(reply),
        pool_excludes_reply: replacements.excludes_reply(reply),
    })
}

/// A diagnostic observation, never authority to reuse or complete a Reply. The caller samples
/// this only at a serialized ingress boundary; each failure remains distinct from a binding.
#[repr(u64)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ActiveReplyObservation {
    RouteMismatch = 1,
    LocalStateUnavailable = 2,
    ReplyMismatch = 3,
    QueryFailed = 4,
    Free = 5,
    Offered = 6,
    BoundToTarget = 7,
    BoundElsewhere = 8,
    MissingReply = 9,
}

pub(crate) unsafe fn observe_active_reply(
    route: PeerRoute,
    route_domain: u64,
    route_generation: u64,
    lane_index: u64,
    lane_generation: u64,
    tcb: u64,
    reply: u64,
) -> ActiveReplyObservation {
    let identity = route.identity();
    if identity.domain != route_domain
        || identity.domain_generation != route_generation
        || identity.lane.index as u64 != lane_index
        || identity.lane.generation != lane_generation
        || identity.executor != tcb
        || tcb == 0
    {
        return ActiveReplyObservation::RouteMismatch;
    }
    if reply == 0 {
        return ActiveReplyObservation::MissingReply;
    }
    // Finish every ingress/lanes borrow before the kernel query. Readiness resolves the
    // retained physical source and exact generation; neither a badge nor a copied Reply does.
    match admission_readiness(route) {
        Ok(_) => {}
        Err(Error::PhysicalIdentity) => return ActiveReplyObservation::RouteMismatch,
        Err(_) => return ActiveReplyObservation::LocalStateUnavailable,
    }
    match current_reply(route) {
        Ok(current) if current == reply => {}
        Ok(_) => return ActiveReplyObservation::ReplyMismatch,
        Err(Error::PhysicalIdentity) => return ActiveReplyObservation::RouteMismatch,
        Err(_) => return ActiveReplyObservation::LocalStateUnavailable,
    }
    let _saved = crate::ipc_message::SavedMessageBuffer::capture();
    match crate::spawn_hosts::query_component_reply_binding(tcb, reply) {
        Ok(nt_component_suspension::ReplyBindingObservation::Free) => ActiveReplyObservation::Free,
        Ok(nt_component_suspension::ReplyBindingObservation::Offered) => ActiveReplyObservation::Offered,
        Ok(nt_component_suspension::ReplyBindingObservation::BoundToTarget) => ActiveReplyObservation::BoundToTarget,
        Ok(nt_component_suspension::ReplyBindingObservation::BoundElsewhere) => ActiveReplyObservation::BoundElsewhere,
        Err(_) => ActiveReplyObservation::QueryFailed,
    }
}

/// Resolve a transport snapshot through its retained physical source, not its numeric badge.
pub(crate) unsafe fn channel_route(
    channel: &crate::spawn_hosts::PumpChannel,
) -> Result<Option<PeerRoute>, Error> {
    let owner = owner();
    if !owner.ready
        || owner.receiver.as_ref().expect("ready receiver").endpoint() != channel.fault_ep
    {
        return Err(Error::PhysicalIdentity);
    }
    let route = channel.ingress_route.ok_or(Error::PhysicalIdentity)?;
    let row = (&*core::ptr::addr_of!(NATIVE_PEERS))
        .iter()
        .find(|row| row.route == Some(route))
        .ok_or(Error::PhysicalIdentity)?;
    if route.endpoint() != channel.fault_ep
        || row.physical.tcb != channel.tcb
        || row.physical.pml4 != channel.pml4
        || match row.physical.domain {
            PhysicalDomain::Hosted(domain) => channel.physical_domain != Some(domain),
            PhysicalDomain::Provider { .. } => channel.physical_domain.is_some(),
        }
        || resolve(route, false) != Some(channel.tcb)
    {
        return Err(Error::PhysicalIdentity);
    }
    Ok(Some(route))
}

pub(crate) unsafe fn endpoint() -> Option<u64> {
    let owner = owner();
    if !owner.ready {
        return None;
    }
    Some(owner.receiver.as_ref()?.endpoint())
}

pub(crate) unsafe fn owns_ingress_reply(reply: u64) -> bool {
    let owner = owner();
    owns_hosted_reply(reply)
        || (&*core::ptr::addr_of!(INITIAL_REPLIES))
            .iter()
            .filter_map(Option::as_ref)
            .any(|owner| owner.reply() == reply)
        || owner
            .receiver
            .as_ref()
            .is_some_and(|receiver| receiver.excludes_reply(reply))
        || owner
            .replacements
            .as_ref()
            .is_some_and(|pool| pool.excludes_reply(reply))
        || owner
            .pending_reply
            .as_ref()
            .is_some_and(|pending| pending.reply() == reply)
        || (&*core::ptr::addr_of!(NATIVE_PEERS))
            .iter()
            .filter_map(|peer| peer.route)
            .any(|route| {
                lanes()
                    .binding(route.identity().lane)
                    .is_ok_and(|binding| binding.reply_object == reply)
            })
}

/// No other physical execution or nested parent is eligible for root-only containment.
pub(crate) unsafe fn autonomous_root_execution_clear() -> bool {
    !lanes().execution_busy() && !receive_child_pending() && !nested::any_retained_parent()
}

pub(crate) unsafe fn service_autonomous_at_root() -> Result<crate::executive_ingress::AutonomousServiceProgress, Error> {
    // An uncertain chain with no enclosing parent stops the root: select no sibling.
    if crate::spawn_hosts::autonomous_root_chain_fenced() {
        return Err(Error::Retirement);
    }
    let Some(route) = next_autonomous()? else {
        return Ok(crate::executive_ingress::AutonomousServiceProgress::Idle);
    };
    crate::spawn_hosts::shared_pump::service_autonomous_at_root(route)
}

pub(crate) unsafe fn service_autonomous() -> Result<crate::executive_ingress::AutonomousServiceProgress, Error> {
    // An uncertain chain with no enclosing parent stops the root: select no sibling.
    if crate::spawn_hosts::autonomous_root_chain_fenced() {
        return Err(Error::Retirement);
    }
    let Some(route) = next_autonomous()? else {
        return Ok(crate::executive_ingress::AutonomousServiceProgress::Idle);
    };
    crate::spawn_hosts::shared_pump::service_autonomous(route)
}

pub(crate) unsafe fn dispatch(route: PeerRoute) -> Result<LaneDispatchIdentity, Error> {
    if resolve(route, false).is_none() {
        return Err(Error::PhysicalIdentity);
    }
    lanes()
        .active_dispatch_identity(route.identity().lane)
        .map_err(|_| Error::Admission)?
        .ok_or(Error::Admission)
}

pub(crate) unsafe fn current_reply(route: PeerRoute) -> Result<u64, Error> {
    if resolve(route, false).is_none() {
        return Err(Error::PhysicalIdentity);
    }
    Ok(lanes()
        .binding(route.identity().lane)
        .map_err(|_| Error::Admission)?
        .reply_object)
}

/// Exact current admitted Reply observation. Uncertainty is neither a fresh held
/// Call nor an acknowledged one and cannot authorize a publication transition.
pub(crate) unsafe fn stored_reply_acknowledged(
    route: PeerRoute, dispatch: LaneDispatchIdentity, reply: u64,
) -> Result<bool, Error> {
    if self::dispatch(route)? != dispatch || current_reply(route)? != reply
        || running_lane() != Some(dispatch.lane())
        || lanes().peer_route(dispatch.lane()).ok() != Some(Some(route))
        || lanes().phase(dispatch.lane()).ok() != Some(nt_component_suspension::LanePhase::Running)
        || !lanes().binding(dispatch.lane()).is_ok_and(|binding|
            binding.executor_id == route.identity().executor
                && binding.receive_endpoint == route.endpoint()
                && binding.reply_object == reply)
    {
        return Err(Error::PhysicalIdentity);
    }
    let receiver = owner().receiver.as_ref().ok_or(Error::Initialization)?;
    let acknowledged = receiver.stored_reply_acknowledged(route, dispatch, reply)
        .map_err(|_| Error::Reply)?;
    if acknowledged || receiver.stored_reply_admitted_held(route, dispatch, reply) == Ok(true) {
        Ok(acknowledged)
    } else {
        Err(Error::Reply)
    }
}

pub(crate) unsafe fn next_message(
    route: PeerRoute,
) -> Result<Option<(u64, ReceivedMessage)>, Error> {
    if resolve(route, false).is_none() {
        return Err(Error::PhysicalIdentity);
    }
    Ok(owner()
        .receiver
        .as_ref()
        .ok_or(Error::Initialization)?
        .next_unadmitted(route)
        .map(|(reply, message)| (reply, message.clone())))
}

/// Copy only the pending Reply and label for a read-only boot census.
pub(crate) unsafe fn pending_route_snapshot(route: PeerRoute) -> Result<Option<(u64, u64)>, Error> {
    if resolve(route, false).is_none() {
        return Err(Error::PhysicalIdentity);
    }
    Ok(owner()
        .receiver
        .as_ref()
        .ok_or(Error::Initialization)?
        .next_unadmitted(route)
        .map(|(reply, message)| (reply, message.info())))
}

pub(crate) unsafe fn stored_current_message(route: PeerRoute) -> Result<ReceivedMessage, Error> {
    let reply = current_reply(route)?;
    owner()
        .receiver
        .as_ref()
        .expect("ready receiver")
        .stored_message(route, reply)
        .cloned()
        .map_err(|_| Error::Receive)
}

/// Record the candidate once its service attempt begins. Certified refusals must also
/// advance the selection cursor so another locally eligible peer can be tried.
pub(crate) unsafe fn note_autonomous_attempt(route: PeerRoute) {
    LAST_AUTONOMOUS_ATTEMPT = Some(route);
}

pub(crate) unsafe fn next_autonomous() -> Result<Option<PeerRoute>, Error> {
    let peers = &*core::ptr::addr_of!(NATIVE_PEERS);
    let start = LAST_AUTONOMOUS_ATTEMPT
        .and_then(|route| peers.iter().position(|row| row.route == Some(route)))
        .map_or(0, |index| index + 1);
    // Keep this observation read-only. A retired route falls back to the start, and a
    // surviving sole peer is still eligible on its next service turn.
    for row in peers[start..].iter().chain(&peers[..start]) {
        if row.quarantined || !row.admission_fence.allows_admission()
            || !matches!(row.physical.kind, PhysicalSourceKind::SystemThread { .. })
        {
            continue;
        }
        let Some(route) = row.route else {
            continue;
        };
        if next_message(route)?.is_none() {
            continue;
        }
        match local_admission_readiness(route)? {
            Ok(()) => return Ok(Some(route)),
            Err(nt_component_suspension::AdmissionRefusal::LaneNotIdle)
                if matches!(autonomous_acknowledged_wait_identity(route), Ok(Some(_))) =>
            {
                // This Call can enter after its exact acknowledged predecessor retires.
                return Ok(Some(route));
            }
            Err(_) => {}
        }
    }
    Ok(None)
}

/// Read-only route census at the autonomous selection boundary. It never admits or consumes a
/// Call; the subsequent `next_autonomous` still makes the scheduling decision.
pub(crate) unsafe fn trace_autonomous_candidates() {
    for row in &*core::ptr::addr_of!(NATIVE_PEERS) {
        if !matches!(row.physical.kind, PhysicalSourceKind::SystemThread { .. }) {
            continue;
        }
        crate::print_str(b"[autonomous-candidate] route=");
        crate::print_u64(row.route.map_or(0, |route| route.badge()));
        crate::print_str(b" quarantined=");
        crate::print_u64(u64::from(row.quarantined));
        crate::print_str(b" pending=");
        let pending = row.route.and_then(|route| next_message(route).ok().flatten());
        crate::print_u64(u64::from(pending.is_some()));
        if let Some((_, message)) = pending {
            crate::print_str(b" label=");
            crate::print_u64(message.info() >> 12);
        }
        crate::print_str(b"\n");
    }
}

/// Read-only receive preflight for a retained continuation. `None` means another execution
/// owner still fences the route; the caller keeps its exact Reply and retries after that owner
/// parks. A bad physical route or same-lane dispatch identity is a refusal, not a busy wait.
pub(crate) unsafe fn receive_owner_for_retry(
    route: PeerRoute,
) -> Result<Option<IngressExecutionOwner>, Error> {
    if resolve(route, false).is_none() {
        return Err(Error::PhysicalIdentity);
    }
    if lanes().running() == Some(route.identity().lane) {
        dispatch(route).map(|dispatch| Some(IngressExecutionOwner::Dispatch(dispatch)))
    } else if !lanes().execution_busy() {
        Ok(Some(IngressExecutionOwner::Idle))
    } else {
        Ok(None)
    }
}

pub(crate) unsafe fn receive_owner(route: PeerRoute) -> Result<IngressExecutionOwner, Error> {
    match receive_owner_for_retry(route) {
        Ok(Some(owner)) => Ok(owner),
        Ok(None) => {
            trace_receive_owner_refusal(route, b"other-execution");
            Err(Error::Admission)
        }
        Err(error) => {
            if lanes().running() == Some(route.identity().lane) {
                trace_receive_owner_refusal(route, b"same-lane-dispatch");
            }
            Err(error)
        }
    }
}

/// #609: an acknowledged service Reply is not permission to receive on its old lane.
/// Observe the exact live execution fence after the failed admission, without adopting
/// another Call, releasing a Reply or changing the scheduler's decision.
unsafe fn trace_receive_owner_refusal(route: PeerRoute, reason: &[u8]) {
    static REFUSALS: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
    let n = REFUSALS.fetch_add(1, core::sync::atomic::Ordering::Relaxed) + 1;
    if n > 8 && !n.is_power_of_two() { return; }
    let table = &*core::ptr::addr_of!(COMPONENT_SUSPENSIONS);
    let lane = route.identity().lane;
    let running = table.running();
    let phase = match table.phase(lane).ok() {
        Some(nt_component_suspension::LanePhase::Running) => 1,
        Some(nt_component_suspension::LanePhase::Suspended) => 2,
        Some(nt_component_suspension::LanePhase::NestedExecution(_)) => 3,
        Some(nt_component_suspension::LanePhase::Terminal) => 4,
        Some(nt_component_suspension::LanePhase::Idle) => 5,
        Some(_) => 6,
        None => 0,
    };
    let (dispatch_state, epoch) = match table.active_dispatch_identity(lane) {
        Ok(Some(identity)) => (1, identity.epoch()),
        Ok(None) => (2, 0),
        Err(_) => (3, 0),
    };
    crate::print_str(b"[receive-owner-refused] reason="); crate::print_str(reason);
    crate::print_str(b" n/route/tcb/lane/gen/running-lane/running-gen/phase/dispatch/epoch/busy/terminal-busy/reply=");
    for value in [n, route.badge(), route.identity().executor,
        u64::from(lane.index), lane.generation,
        running.map_or(0, |owner| u64::from(owner.index)),
        running.map_or(0, |owner| owner.generation), phase, dispatch_state, epoch,
        u64::from(table.execution_busy()),
        u64::from(running.is_none() && table.execution_busy()),
        table.binding(lane).map_or(0, |binding| binding.reply_object)] {
        crate::print_str(b"/"); crate::print_u64(value);
    }
    crate::print_str(b"\n");
}

/// Advisory, read-only classification. Final adoption repeats the full logical and physical
/// preflight, so this decision cannot transfer either Call or Reply by itself.
pub(crate) unsafe fn select_interim_call(
    route: PeerRoute, incoming: u64,
) -> Result<InterimCallSelection, Error> {
    let dispatch = dispatch(route)?;
    let owner = owner();
    owner.receiver.as_ref().ok_or(Error::Initialization)?
        .select_interim_call(
            route, dispatch, incoming, lanes(),
            owner.peers.as_ref().ok_or(Error::Initialization)?,
        )
        .map_err(|_| Error::Admission)
}

pub(crate) unsafe fn adopt(route: PeerRoute, incoming: u64) -> Result<(), Error> {
    let dispatch = dispatch(route)?;
    let index = (&*core::ptr::addr_of!(NATIVE_PEERS))
        .iter()
        .position(|row| row.route == Some(route))
        .ok_or(Error::UnknownPeer)?;
    let bootstrap = (&*core::ptr::addr_of!(NATIVE_PEERS))[index].bootstrap;
    if bootstrap {
        let owner = owner();
        let _saved = crate::ipc_message::SavedMessageBuffer::capture();
        owner
            .receiver
            .as_mut()
            .ok_or(Error::Initialization)?
            .adopt_bootstrap_call(
                route,
                dispatch,
                incoming,
                lanes(),
                owner.peers.as_ref().expect("ready peers"),
                &mut owner.pending_reply,
                |tcb, reply| crate::spawn_hosts::query_component_reply_binding(tcb, reply),
            )
            .map_err(|_| Error::Admission)?;
        (&mut *core::ptr::addr_of_mut!(NATIVE_PEERS))[index].bootstrap = false;
        owner
            .recycle_pending_reply(lanes(), route.identity().executor)
            .map_err(|_| Error::Reply)
    } else {
        let old_reply = current_reply(route).ok();
        let result = owner()
            .adopt_interim_call(lanes(), route, dispatch, incoming, |route| {
                resolve(route, false)
            });
        match result {
            Ok(()) => Ok(()),
            Err(error) => {
                let refusal = AdoptionRefusal::from_receive(error);
                trace_interim_adoption_refusal(route, incoming, old_reply, refusal);
                Err(Error::Adoption)
            }
        }
    }
}

/// Failure-only observation after the adoption borrow has ended. The old and
/// incoming Calls remain owned by their existing rows; these capability queries
/// cannot authorize replay or Reply disposal.
unsafe fn trace_interim_adoption_refusal(
    route: PeerRoute,
    incoming: u64,
    old_reply: Option<u64>,
    refusal: AdoptionRefusal,
) {
    use nt_component_suspension::ReplyBindingObservation as Binding;
    static REFUSALS: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
    let sample = REFUSALS.fetch_add(1, core::sync::atomic::Ordering::Relaxed) + 1;
    if sample > 16 && !sample.is_power_of_two() { return; }
    let _saved = crate::ipc_message::SavedMessageBuffer::capture();
    let current = current_reply(route).ok();
    let dispatch_identity = dispatch(route).ok();
    let dispatch_epoch = dispatch_identity.map_or(0, |dispatch| dispatch.epoch());
    let binding_code = |reply: u64| match crate::spawn_hosts::query_component_reply_binding(
        route.identity().executor, reply,
    ) {
        Ok(Binding::Free) => 1,
        Ok(Binding::Offered) => 2,
        Ok(Binding::BoundToTarget) => 3,
        Ok(Binding::BoundElsewhere) => 4,
        Err(_) => 0,
    };
    let old_binding = old_reply.map_or(0, |reply| binding_code(reply));
    let incoming_binding = binding_code(incoming);
    let receive_phase = owner().receiver.as_ref().and_then(|receiver| receiver.phase());
    let receive_phase_code = match receive_phase {
        None => 0,
        Some(nt_component_suspension::ReservedReceivePhase::Receiving) => 1,
        Some(nt_component_suspension::ReservedReceivePhase::Captured) => 2,
        Some(nt_component_suspension::ReservedReceivePhase::Held) => 3,
        Some(nt_component_suspension::ReservedReceivePhase::Finished) => 4,
    };
    let lane_phase = match lanes().phase(route.identity().lane) {
        Ok(nt_component_suspension::LanePhase::Running) => 1,
        Ok(nt_component_suspension::LanePhase::Suspended) => 2,
        Ok(nt_component_suspension::LanePhase::NestedExecution(_)) => 3,
        Ok(_) => 4,
        Err(_) => 0,
    };
    let wait = service_wait_census(route, dispatch_identity, old_reply);
    let old_acknowledged = match (dispatch_identity, old_reply, owner().receiver.as_ref()) {
        (Some(dispatch), Some(reply), Some(receiver)) =>
            receiver.stored_reply_acknowledged(route, dispatch, reply)
                .map(u64::from).unwrap_or(2),
        _ => 2,
    };
    print_str(b"[interim-adoption-refused] sample/reason=");
    crate::print_u64(sample);
    print_str(b"/");
    print_str(refusal.label());
    print_str(b" route/domain/gen/lane/lane-gen/tcb/epoch/old/incoming/current/old-binding/incoming-binding/receive-phase/pending-reply/lane-phase/running-lane/old-ack/wait-rows/exact-waits/wait-phase/wait-token/external-top/can-resume=");
    for value in [
        route.badge(), route.identity().domain, route.identity().domain_generation,
        u64::from(route.identity().lane.index), route.identity().lane.generation,
        route.identity().executor, dispatch_epoch, old_reply.unwrap_or(0), incoming,
        current.unwrap_or(0), old_binding, incoming_binding, receive_phase_code,
        u64::from(owner().pending_reply.is_some()), lane_phase, wait.running_lane,
        old_acknowledged, wait.route_rows as u64, wait.exact_rows as u64,
        wait.phase, wait.token, wait.external_top, wait.can_resume,
    ] {
        crate::print_u64(value);
        print_str(b"/");
    }
    print_str(b"\n");
}

pub(crate) unsafe fn reply(route: PeerRoute, reply: u64, words: &[u64]) -> Result<(), Error> {
    reply_with_info(route, reply, words.len() as u64, words)
}

pub(crate) unsafe fn reply_with_info(
    route: PeerRoute,
    reply: u64,
    info: u64,
    words: &[u64],
) -> Result<(), Error> {
    let result = (|| {
        let dispatch = dispatch(route)?;
        if current_reply(route)? != reply {
            return Err(Error::Reply);
        }
        match owner().reply(lanes(), route, dispatch, info, words, |route| {
            resolve(route, false)
        }) {
            Ok(IngressReplyObservation::Acknowledged) => Ok(()),
            _ => Err(Error::Reply),
        }
    })();
    if result.is_err() {
        crate::spawn_hosts::PUMP_REPLY_ERRORS.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
    }
    result
}

unsafe fn completion_reply(route: PeerRoute, label: u64) -> Result<u64, Error> {
    let (reply, message) = next_message(route)?.ok_or(Error::Protocol)?;
    if label == 0
        || label > (u64::MAX >> 12)
        || message.info() != label << 12
        || message.badge() != route.badge()
    {
        return Err(Error::Protocol);
    }
    Ok(reply)
}

pub(crate) unsafe fn complete(
    route: PeerRoute,
    dispatch: LaneDispatchIdentity,
    reply: u64,
    label: u64,
) -> Result<(), Error> {
    if self::dispatch(route)? != dispatch || current_reply(route)? != reply {
        return Err(Error::Admission);
    }
    let incoming = completion_reply(route, label)?;
    let index = (&*core::ptr::addr_of!(NATIVE_PEERS))
        .iter()
        .position(|row| row.route == Some(route))
        .ok_or(Error::UnknownPeer)?;
    if (&*core::ptr::addr_of!(NATIVE_PEERS))[index].bootstrap {
        let owner = owner();
        let _saved = crate::ipc_message::SavedMessageBuffer::capture();
        owner
            .receiver
            .as_mut()
            .expect("ready receiver")
            .complete_bootstrap_from_message(
                route,
                dispatch,
                incoming,
                label,
                lanes(),
                owner.peers.as_ref().expect("ready peers"),
                |tcb, reply| crate::spawn_hosts::query_component_reply_binding(tcb, reply),
            )
            .map_err(|_| Error::Protocol)?;
        (&mut *core::ptr::addr_of_mut!(NATIVE_PEERS))[index].bootstrap = false;
        crate::service_sec_image::retire_win32k_directory_route(route, dispatch);
        crate::service_sec_image::retire_win32k_section_create_route(route, dispatch);
        crate::service_sec_image::retire_win32k_section_map_route(route, dispatch);
        crate::service_sec_image::retire_win32k_section_unmap_route(route, dispatch);
        crate::provider_win32k_subject::retire_completed(route, dispatch);
        crate::provider_registry_caller::retire_completed(route, dispatch);
        return Ok(());
    }
    owner()
        .complete(lanes(), route, dispatch, incoming, label, |route| {
            resolve(route, false)
        })
        .map_err(|_| Error::Protocol)?;
    crate::service_sec_image::retire_win32k_directory_route(route, dispatch);
    crate::service_sec_image::retire_win32k_section_create_route(route, dispatch);
    crate::service_sec_image::retire_win32k_section_map_route(route, dispatch);
    crate::service_sec_image::retire_win32k_section_unmap_route(route, dispatch);
    crate::provider_win32k_subject::retire_completed(route, dispatch);
    crate::provider_registry_caller::retire_completed(route, dispatch);
    Ok(())
}

/// A nested callback invocation returns to the outer parked continuation, not to idle.
pub(crate) unsafe fn continue_after_subcall(
    route: PeerRoute,
    dispatch: LaneDispatchIdentity,
    reply: u64,
    label: u64,
) -> Result<u64, Error> {
    if self::dispatch(route)? != dispatch || current_reply(route)? != reply {
        return Err(Error::Admission);
    }
    let incoming = completion_reply(route, label)?;
    adopt(route, incoming)?;
    Ok(incoming)
}

pub(crate) unsafe fn complete_protocol(
    route: PeerRoute,
    dispatch: LaneDispatchIdentity,
    reply: u64,
    label: u64,
    words: &[u64],
) -> Result<(), Error> {
    if self::dispatch(route)? != dispatch || current_reply(route)? != reply {
        return Err(Error::Admission);
    }
    let (incoming, _) = next_message(route)?.ok_or(Error::Protocol)?;
    let index = (&*core::ptr::addr_of!(NATIVE_PEERS))
        .iter()
        .position(|row| row.route == Some(route))
        .ok_or(Error::UnknownPeer)?;
    let owner = owner();
    let _saved = crate::ipc_message::SavedMessageBuffer::capture();
    if (&*core::ptr::addr_of!(NATIVE_PEERS))[index].bootstrap {
        owner
            .receiver
            .as_mut()
            .expect("ready receiver")
            .complete_bootstrap_protocol_from_message(
                route,
                dispatch,
                incoming,
                label,
                words,
                lanes(),
                owner.peers.as_ref().expect("ready peers"),
                |tcb, reply| crate::spawn_hosts::query_component_reply_binding(tcb, reply),
            )
            .map_err(|_| Error::Protocol)?;
        (&mut *core::ptr::addr_of_mut!(NATIVE_PEERS))[index].bootstrap = false;
    } else {
        owner
            .receiver
            .as_mut()
            .expect("ready receiver")
            .complete_protocol_from_message(
                route,
                dispatch,
                incoming,
                label,
                words,
                lanes(),
                owner.peers.as_mut().expect("ready peers"),
                |tcb, reply| crate::spawn_hosts::query_component_reply_binding(tcb, reply),
            )
            .map_err(|_| Error::Protocol)?;
    }
    crate::service_sec_image::retire_win32k_directory_route(route, dispatch);
    crate::service_sec_image::retire_win32k_section_create_route(route, dispatch);
    crate::service_sec_image::retire_win32k_section_map_route(route, dispatch);
    crate::service_sec_image::retire_win32k_section_unmap_route(route, dispatch);
    crate::provider_win32k_subject::retire_completed(route, dispatch);
    crate::provider_registry_caller::retire_completed(route, dispatch);
    Ok(())
}

/// Fence one entered exchange. Only a Stop ACK and an unchanged dispatch/Reply let
/// this path release the scheduler's execution witness. The protocol owner keeps its job.
pub(crate) unsafe fn quarantine_wall_dispatch(
    route: PeerRoute,
    expected_dispatch: LaneDispatchIdentity,
    expected_reply: u64,
) -> Result<(), Error> {
    if dispatch(route)? != expected_dispatch || current_reply(route)? != expected_reply {
        return Err(Error::PhysicalIdentity);
    }
    quarantine(route)?;
    let owner = owner();
    let installation = owner.installations.iter().find(|row| row.route() == route)
        .ok_or(Error::UnknownPeer)?;
    installation
        .quarantine_stopped_dispatch(
            owner.peers.as_ref().expect("ready peers"),
            lanes(),
            expected_dispatch,
            expected_reply,
        )
        .map_err(|error| retirement::failure("quarantine-stopped-dispatch", error))
}

/// Stop once and retain all remaining cancellation, Reply and alias obligations. This is not
/// deletion or a successful drain proof; uncertain stop remains entered in PeerInstallation.
pub(crate) unsafe fn quarantine(route: PeerRoute) -> Result<(), Error> {
    let index = (&*core::ptr::addr_of!(NATIVE_PEERS))
        .iter()
        .position(|row| row.route == Some(route))
        .ok_or(Error::UnknownPeer)?;
    if (&*core::ptr::addr_of!(NATIVE_PEERS))[index].quarantined {
        return Err(Error::Retirement);
    }
    let row = &mut (&mut *core::ptr::addr_of_mut!(NATIVE_PEERS))[index];
    let source = row.source;
    let verify = row.verify;
    row.admission_fence.attempt_retirement(|| {
        let owner = owner();
        let installation = owner
            .installations
            .iter_mut()
            .find(|row| row.route() == route)
            .ok_or(Error::UnknownPeer)?;
        if !matches!(installation.phase(), PeerInstallationPhase::Retiring(_)) {
            installation
                .begin_retirement(
                    owner.peers.as_mut().expect("ready peers"),
                    route.identity().domain,
                    route.identity().domain_generation,
                    lanes(),
                )
                .map_err(|error| retirement::failure("begin-peer", error))?;
        }
        (&mut *core::ptr::addr_of_mut!(SOURCES))
            .begin_retirement(source, |physical| verify(physical))
            .map_err(|error| retirement::failure("begin-source", error))?;
        Ok(())
    })?;
    row.quarantined = true;
    let owner = owner();
    let installation = owner
        .installations
        .iter_mut()
        .find(|row| row.route() == route)
        .ok_or(Error::UnknownPeer)?;
    let lanes = lanes();
    let _saved = crate::ipc_message::SavedMessageBuffer::capture();
    installation
        .retire_effect(
            owner.peers.as_ref().expect("ready peers"),
            lanes,
            |effect| {
                let PeerRetirementEffect::StopExecutor(tcb) = effect else {
                    return Err(u64::MAX);
                };
                let status = crate::tcb_suspend_r(tcb);
                if status == 0 {
                    Ok(())
                } else {
                    Err(status)
                }
            },
        )
        .map_err(|error| retirement::failure("stop-executor", error))
}
