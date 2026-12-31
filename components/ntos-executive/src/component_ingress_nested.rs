//! Wait-preserving physical exclusion while another component owns root dispatch.

use super::*;
#[path = "component_ingress_nested_source_ioctl.rs"]
mod source_ioctl;
pub(crate) use source_ioctl::{
    drain_source_ioctl_parent, park_resuming_source_ioctl,
    redrive_selected_source_ioctl_terminal, requeue_no_effect_source_ioctl,
    restore_settled_source_ioctl_parent, source_ioctl_child_blocks_fresh_dispatch,
    source_ioctl_parent_retained, source_ioctl_parent_blocks_provider_resume,
    source_ioctl_parent_ready,
    register_selected_source_ioctl_dispatch, finish_selected_source_ioctl_dispatch,
    quarantine_refused_source_ioctl, trace_source_ioctl_parent_for_work,
};
use crate::{win32k_glue, win32k_subsystem};
use alloc::boxed::Box;
use super::physical_hold::PhysicalExecutionHold;
use nt_component_suspension::{NestedExecutionError, NestedExecutionIdentity,
    NestedExecutionScope, NestedRestoreCensus};
use nt_user_host::physical_execution_restore::RestoreStep;
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use nt_time::CoalescedRetryWake;
use nt_component_suspension::{next_ready_pending_lane, PendingLaneReadiness};
use nt_component_suspension::NestedPreEntryCheckpoint;
use nt_component_suspension::NestedPreEntryParentParkReceipt;
use nt_component_suspension::NestedPreEntryParentRestoreReceipt;
use nt_component_suspension::NestedPreEntryPhase;
use nt_user_host::receive_page_claim_owner::{ClaimedReceiveOwner, ClaimedReceivePhase};
use nt_user_host::receive_page_progress::ReceivePageProgressKey;

const ABORT_RETRY_100NS: u64 = 1_600_000;
static ABORT_WAKE: CoalescedRetryWake = CoalescedRetryWake::new();
static LAST_ABORT: AtomicUsize = AtomicUsize::new(usize::MAX);

/// The slot is storage, not authority. A recycled slot cannot restore a different parent scope.
#[must_use = "retain the exact parked parent until restoration acknowledges"]
pub(crate) struct ParkedParentHandle {
    index: usize,
    generation: u64,
    identity: NestedExecutionIdentity,
}

/// Issued only after the exact retained parent has completed every physical restore stage.
/// Consuming this receipt admits one receive continuation; a selector alone cannot do so.
#[must_use = "consume when resuming the exact nested child-work receive"]
pub(crate) struct ChildWorkParentRestored {
    ticket: NestedRestoreTicket,
}

impl ChildWorkParentRestored {
    pub(crate) fn ticket(&self) -> NestedRestoreTicket { self.ticket }
}

/// A service caller's park result. Only a no-effect refusal permits a terminal reply;
/// an uncertain attempt still owns the physical parent and must not be replayed.
pub(crate) enum ServiceParkOutcome {
    NoRunningLane,
    Parked(ParkedParentHandle),
    RefusedNoEffect(Error),
    Retained(Error),
}

enum ParkAttemptOutcome {
    NoRunningLane(Option<Box<SourceIoctlParent>>),
    Parked(ParkedParentHandle),
    RefusedNoEffect(Error, Option<Box<SourceIoctlParent>>),
    /// A previous physical parent fences this TCB before the selected source can enter a row.
    /// Keep the exact selection for quarantine; dropping it would lose the Reply authority.
    RetainedPreflight(Box<SourceIoctlParent>),
    Retained(Error),
}

// Both results cross an already deep root ingress call chain. Keep complete source pages in
// their durable owner, never in either return ABI (or the compiler's stack spill slots).
const _: () = assert!(core::mem::size_of::<ParkAttemptOutcome>() <= 128);

pub(crate) enum SourceIoctlPark {
    NoChild,
    Parked(ParkedParentHandle),
    /// Certified no physical effect; the exact selection and page remain owned here.
    RefusedNoEffect(Box<SourceIoctlParent>),
    RequeuedNoEffect,
    Retained,
}
const _: () = assert!(core::mem::size_of::<SourceIoctlPark>() <= 128);

/// A copyable lookup key for a retained restore. The row still owns every physical effect.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct NestedRestoreTicket {
    index: usize,
    generation: u64,
    identity: NestedExecutionIdentity,
}

impl NestedRestoreTicket {
    /// A selector value for an outer continuation; only the retained row can authenticate it.
    pub(crate) const fn identity(self) -> NestedExecutionIdentity { self.identity }

    /// Diagnostic selector only. The retained row, rather than this pair, owns restoration.
    pub(crate) const fn trace_selector(self) -> (usize, u64) {
        (self.index, self.generation)
    }
}

/// Ownership rule (#333): a continuation that keeps a refused restore takes it explicitly with
/// [`ParkedParentHandle::into_ticket`]. A handle dropped while its ordinary row is still refused
/// hands that row to the root, which retries it before admitting new work. A lost handle
/// therefore always has an owner, and an owned ticket is never retried by two parties.
impl Drop for ParkedParentHandle {
    fn drop(&mut self) {
        unsafe { queue_dropped_refusal(self.ticket()) }
    }
}

impl ParkedParentHandle {
    /// Transfer the exact row to the continuation that keeps this ticket.
    pub(crate) fn into_ticket(self) -> NestedRestoreTicket {
        let ticket = self.ticket();
        core::mem::forget(self);
        ticket
    }

    /// Transfer a newly parked scheduler-service parent into the exact restore owner. The
    /// ticket is retained even if the pure row transition refuses; that refusal cannot make
    /// the physical hold safe to drop or authorize a second park.
    pub(crate) unsafe fn into_scheduler_service_ticket(self) -> Result<NestedRestoreTicket, NestedRestoreTicket> {
        let admitted = retain_parked_parent_for_restore(&self, false);
        let ticket = self.into_ticket();
        admitted.map(|()| ticket).map_err(|_| ticket)
    }

    pub(crate) fn identity(&self) -> NestedExecutionIdentity {
        self.identity
    }

    pub(crate) fn ticket(&self) -> NestedRestoreTicket {
        NestedRestoreTicket {
            index: self.index,
            generation: self.generation,
            identity: self.identity,
        }
    }
}

/// Capture the exact semantic result key while the physical parent row still owns the Reply.
/// This is observational; the caller must retain the result until restore acknowledges.
pub(crate) unsafe fn result_key(
    handle: &ParkedParentHandle,
) -> Option<nt_component_suspension::NestedRestoreResultKey> {
    let parent = (&*core::ptr::addr_of!(PARENTS))
        .get(handle.index)?.as_ref()?;
    if !row_matches(handle, parent) || parent.reply == 0 {
        return None;
    }
    nt_component_suspension::NestedRestoreResultKey::new(handle.identity, parent.reply)
}

/// Memory-only access: callers must not enter IPC or retain a reference from this closure.
pub(crate) unsafe fn with_receive_scope<T>(
    handle: &ParkedParentHandle,
    use_scope: impl FnOnce(&NestedExecutionScope) -> Result<T, Error>,
) -> Result<T, Error> {
    let parent = (&*core::ptr::addr_of!(PARENTS))
        .get(handle.index)
        .and_then(Option::as_ref)
        .ok_or(Error::Admission)?;
    let scope = parent.scope.as_ref().ok_or(Error::Admission)?;
    if !row_matches(handle, parent) || parent.phase != ParentPhase::Parked
        || !parent.physical.canonical_pending() {
        return Err(Error::Admission);
    }
    use_scope(scope)
}

/// The ordinary entry parent must still own the same unconsumed, physically held
/// nested scope. This lookup does not restore, transfer, or acquire that parent.
pub(crate) unsafe fn entry_file_parent_reply(ticket: NestedRestoreTicket) -> Option<u64> {
    let parent = (&*core::ptr::addr_of!(PARENTS)).get(ticket.index)?.as_ref()?;
    let scope = parent.scope.as_ref()?;
    (ticket_matches(ticket, parent) && parent.phase == ParentPhase::Parked
        && ordinary_row(parent) && !parent.receive_child && !parent.root_queued
        && !parent.child_work_retained && parent.physical.held()
        && parent.physical.canonical_pending() && !scope.is_consumed()
        && lanes().nested_restore_census(scope).scope_current && parent.reply != 0)
        .then_some(parent.reply)
}

struct Parent {
    generation: u64,
    route: PeerRoute,
    dispatch: nt_component_suspension::LaneDispatchIdentity,
    /// The physical lane Reply observed before acquisition and sealed into the nested scope.
    reply: u64,
    phase: ParentPhase,
    /// Set only by the exact child-work retention transition, never an ordinary restore.
    child_work_retained: bool,
    physical: PhysicalExecutionHold,
    scope: Option<NestedExecutionScope>,
    /// A Receive child is bound to this parent.
    receive_child: bool,
    receive_restore:
        Option<nt_user_host::receive_child_barrier::ReceiveRestorePermit<crate::HostedThreadRole>>,
    claimed_receive: Option<ClaimedReceiveOwner<ReceiveResources>>,
    source_ioctl: Option<Box<SourceIoctlParent>>,
    /// No continuation kept this refused restore; the root owns it (#333).
    root_queued: bool,
    parked_by: &'static core::panic::Location<'static>,
}

/// Retained with the physical Reply before a source terminal may borrow the singleton page.
/// The selection is move-only; a packet address or recycled Work index cannot stand for it.
pub(crate) struct SourceIoctlParent {
    key: crate::driver_launch::NestedIoctlKey,
    checkpoint: NestedPreEntryCheckpoint<crate::driver_launch::NestedIoctlKey>,
    selection: Option<crate::driver_launch::NestedIoctlSelection>,
    shared_resume: win32k_glue::SharedResumeSnapshot,
    dispatch: nt_user_callback::DispatchContext,
    client: win32k_glue::Win32kClientContext,
    shared_leases: nt_user_callback::SharedPageLeaseStack<2>,
    child_dispatch: Option<u64>,
}

struct ParkedSourceIoctlPage(NestedExecutionIdentity);

// SAFETY: issued only after the retained Parent row owns the complete page snapshot, the
// exact Reply, a validated canonical nested scope, and an acknowledged physical hold.
unsafe impl NestedPreEntryParentParkReceipt for ParkedSourceIoctlPage {
    fn scope_identity(&self) -> NestedExecutionIdentity { self.0 }
}

struct RestoredSourceIoctlPage(NestedExecutionIdentity);

// SAFETY: issued only after the exact full page has been physically restored and its
// displaced lease acknowledged. A transport ACK alone never creates this receipt.
unsafe impl NestedPreEntryParentRestoreReceipt for RestoredSourceIoctlPage {
    fn scope_identity(&self) -> NestedExecutionIdentity { self.0 }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ParentPhase {
    /// The row exists before any physical effect. No scope has been created yet.
    Acquiring,
    Parked,
    /// The local handle may disappear after a refusal; this row remains discoverable.
    RestorePending,
    /// Still parked: a service this lane called is kept as a continuation, and its reply does
    /// not exist yet (#420). A restore is a no-effect refusal until the service settles.
    ServiceAwait,
    /// A serialized owner is inside the staged restore. A scanner must not enter it twice.
    RestoreAttempt,
    /// Scope admission refused after the physical hold acknowledged. The canonical lane is
    /// still Running; only the retained physical projection and hold need release.
    AbortPending,
    AbortAttempt,
    /// Native entry or identity is uncertain. Retain all resources, never replay an effect.
    Quarantined,
    /// Physical parent release acknowledged; the exact page claim still awaits its own ACK.
    ReceiveParentRestored,
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum RestoreOwner {
    Ordinary,
    ClaimedReceive,
}

enum RestoreReceipt {
    Ordinary,
    ClaimedReceive(NestedRestoreTicket),
}

// Records are never removed before both canonical restoration and physical release acknowledge.
static mut PARENTS: Vec<Option<Parent>> = Vec::new();
static NEXT_PARENT_GENERATION: AtomicU64 = AtomicU64::new(1);

/// Advanced each time a pump parks a nested parent: a parked CONNECT child's wake input (#652).
pub(crate) fn parked_parent_generation() -> u64 {
    NEXT_PARENT_GENERATION.load(Ordering::Acquire)
}

/// Whether any exact nested physical parent remains held or unsettled.
pub(crate) unsafe fn any_retained_parent() -> bool {
    (&*core::ptr::addr_of!(PARENTS)).iter().any(Option::is_some)
}

/// Observe whether an exact physical executor is still fenced by any retained parent row.
/// A failed child startup may retire its own route only after this parent hold is gone.
pub(crate) unsafe fn has_retained_parent_for_executor(executor: u64) -> bool {
    (&*core::ptr::addr_of!(PARENTS)).iter().flatten()
        .any(|parent| parent.route.identity().executor == executor)
}

/// Every lane whose thread is held for a nested turn, and who parked it. A row that stays here
/// between samples is a thread that cannot run, with whatever locks it holds.
pub(crate) unsafe fn trace_retained_parents() {
    for (index, parent) in (&*core::ptr::addr_of!(PARENTS)).iter().enumerate() {
        let Some(parent) = parent.as_ref() else { continue };
        let route = parent.route.identity();
        crate::print_str(b"[nested-parent] row/gen/phase/held/scope/restore-pending/child-work/receive-child/root-queued/domain/executor/lane/lane-gen/epoch/reply=");
        for value in [
            index as u64, parent.generation, parent.phase as u64,
            u64::from(parent.physical.held()), u64::from(parent.scope.is_some()),
            u64::from(parent.physical.canonical_pending()),
            u64::from(parent.child_work_retained), u64::from(parent.receive_child),
            u64::from(parent.root_queued), route.domain, route.executor,
            u64::from(parent.dispatch.lane().index), parent.dispatch.lane().generation,
            parent.dispatch.epoch(), parent.reply,
        ] {
            crate::print_str(b"/");
            crate::print_u64(value);
        }
        crate::print_str(b" by=");
        crate::print_str(parent.parked_by.file().as_bytes());
        crate::print_str(b":");
        crate::print_u64(u64::from(parent.parked_by.line()));
        crate::print_str(b"\n");
    }
}

fn row_matches(handle: &ParkedParentHandle, parent: &Parent) -> bool {
    ticket_matches(handle.ticket(), parent)
}

fn ticket_matches(ticket: NestedRestoreTicket, parent: &Parent) -> bool {
    parent.generation == ticket.generation
        && parent.scope.as_ref().map(NestedExecutionScope::identity) == Some(ticket.identity)
        && parent.route == ticket.identity.route()
        && parent.dispatch == ticket.identity.dispatch()
}

#[track_caller]
pub(crate) unsafe fn park_current() -> Result<Option<ParkedParentHandle>, Error> {
    match park_current_attempt(None) {
        ParkAttemptOutcome::NoRunningLane(_) => Ok(None),
        ParkAttemptOutcome::Parked(handle) => Ok(Some(handle)),
        ParkAttemptOutcome::RefusedNoEffect(error, _) | ParkAttemptOutcome::Retained(error) => {
            Err(error)
        }
        ParkAttemptOutcome::RetainedPreflight(_) => unreachable!("service park has no source"),
    }
}

/// Park a service's current lane before its first provider effect. Keep no-effect refusal
/// separate from a physically retained or uncertain attempt so the caller cannot fabricate a
/// reply after the latter.
#[track_caller]
pub(crate) unsafe fn park_current_service() -> ServiceParkOutcome {
    match park_current_attempt(None) {
        ParkAttemptOutcome::NoRunningLane(_) => ServiceParkOutcome::NoRunningLane,
        ParkAttemptOutcome::Parked(handle) => ServiceParkOutcome::Parked(handle),
        ParkAttemptOutcome::RefusedNoEffect(error, _) => ServiceParkOutcome::RefusedNoEffect(error),
        ParkAttemptOutcome::Retained(error) => ServiceParkOutcome::Retained(error),
        ParkAttemptOutcome::RetainedPreflight(_) => unreachable!("service park has no source"),
    }
}

/// Bounded, read-only diagnosis for a source terminal that meets the shared-page fence.
pub(crate) unsafe fn trace_source_terminal_lane(
    work_route: PeerRoute, work_dispatch: LaneDispatchIdentity, work_reply: u64,
    packet: u64, terminal_ready: bool, nested_ready: bool,
) {
    static TRACES: AtomicU64 = AtomicU64::new(0);
    // Sample a sustained refusal as well as the first few. A short-lived earlier packet
    // must not exhaust the diagnosis before a later terminal reaches the actual wall.
    let sample = TRACES.fetch_add(1, Ordering::Relaxed).wrapping_add(1);
    if !sample.is_power_of_two() { return; }
    let (running, route, phase, top_kind, top_id, top_phase, top_owner) = {
        let catalog = lanes();
        let running = catalog.running();
        let route = running.and_then(|lane| catalog.peer_route(lane).ok().flatten());
        let phase = running.and_then(|lane| catalog.phase(lane).ok());
        let top = running.and_then(|lane| catalog.top(lane).ok().flatten());
        let top_phase = top.map(|frame| match &frame.phase {
            nt_component_suspension::SuspensionPhase::Waiting => 1,
            nt_component_suspension::SuspensionPhase::Resuming { .. } => 2,
            nt_component_suspension::SuspensionPhase::ResumingChildParked { .. } => 3,
            nt_component_suspension::SuspensionPhase::ResumingChildQuarantined { .. } => 4,
            _ => 5,
        }).unwrap_or(0);
        (running, route, phase, top.map_or(0, |frame| frame.key.kind as u64),
            top.map_or(0, |frame| frame.key.id), top_phase,
            top.map_or(0, |frame| frame.owner.dispatch_id))
    };
    let current_dispatch = route.and_then(|route| dispatch(route).ok());
    let current_reply = route.and_then(|route| current_reply(route).ok());
    let work_id = work_route.identity();
    let current_id = route.map(PeerRoute::identity);
    crate::print_str(b"[source-terminal-lane] packet/terminal-ready/nested-ready/run-lane/run-gen/run-phase/top-kind/top-id/top-phase/top-owner/work-domain/work-gen/work-exec/work-lane/work-lgen/work-epoch/work-reply/current-domain/current-gen/current-exec/current-lane/current-lgen/current-epoch/current-reply/match=");
    for value in [
        packet,
        u64::from(terminal_ready), u64::from(nested_ready),
        running.map_or(0, |lane| lane.index as u64),
        running.map_or(0, |lane| lane.generation),
        match phase {
            Some(nt_component_suspension::LanePhase::Running) => 1,
            Some(nt_component_suspension::LanePhase::NestedExecution(_)) => 2,
            Some(nt_component_suspension::LanePhase::Suspended) => 3,
            Some(_) => 4,
            None => 0,
        },
        top_kind, top_id, top_phase, top_owner,
        work_id.domain, work_id.domain_generation, work_id.executor,
        work_dispatch.lane().index as u64, work_dispatch.lane().generation,
        work_dispatch.epoch(), work_reply,
        current_id.map_or(0, |id| id.domain),
        current_id.map_or(0, |id| id.domain_generation),
        current_id.map_or(0, |id| id.executor),
        current_dispatch.map_or(0, |id| id.lane().index as u64),
        current_dispatch.map_or(0, |id| id.lane().generation),
        current_dispatch.map_or(0, |id| id.epoch()),
        current_reply.unwrap_or(0),
        u64::from(route == Some(work_route)
            && current_dispatch == Some(work_dispatch)
            && current_reply == Some(work_reply)),
    ] {
        crate::print_str(b"/"); crate::print_hex_u64(value);
    }
    crate::print_str(b"\n");
    for (frame_lane, frame) in lanes().frames() {
        let frame_route = lanes().peer_route(frame_lane).ok().flatten();
        let frame_dispatch = lanes().active_dispatch_identity(frame_lane).ok().flatten();
        let frame_reply = lanes().binding(frame_lane).ok().map(|binding| binding.reply_object);
        let phase = match &frame.phase {
            nt_component_suspension::SuspensionPhase::Waiting => 1,
            nt_component_suspension::SuspensionPhase::Resuming { .. } => 2,
            nt_component_suspension::SuspensionPhase::ResumingChildParked { .. } => 3,
            nt_component_suspension::SuspensionPhase::ResumingChildQuarantined { .. } => 4,
            nt_component_suspension::SuspensionPhase::MaintenanceResuming { .. } => 5,
            _ => 6,
        };
        let exact_work = frame_route == Some(work_route)
            && frame_dispatch == Some(work_dispatch)
            && frame_reply == Some(work_reply);
        crate::print_str(b"[source-terminal-frame] sample/lane/gen/phase/kind/key/owner/route-domain/route-gen/route-exec/epoch/reply/exact-work/parent-blocks-resume=");
        for value in [sample, u64::from(frame_lane.index), frame_lane.generation,
            phase, frame.key.kind as u64, frame.key.id, frame.owner.dispatch_id,
            frame_route.map_or(0, |route| route.identity().domain),
            frame_route.map_or(0, |route| route.identity().domain_generation),
            frame_route.map_or(0, |route| route.identity().executor),
            frame_dispatch.map_or(0, |dispatch| dispatch.epoch()),
            frame_reply.unwrap_or(0),
            u64::from(exact_work),
            u64::from(source_ioctl_parent_blocks_provider_resume(frame.owner.dispatch_id))] {
            crate::print_str(b"/"); crate::print_hex_u64(value);
        }
        crate::print_str(b"\n");
        if exact_work
            && lanes().phase(frame_lane) == Ok(nt_component_suspension::LanePhase::Suspended)
            && matches!(frame.phase, nt_component_suspension::SuspensionPhase::Selected { .. })
        {
            crate::component_resume::trace_source_selected_resume_snapshot(
                frame_lane, frame.key, frame.owner,
            );
        }
    }
    for (index, parent) in (&*core::ptr::addr_of!(PARENTS)).iter().enumerate() {
        let Some(parent) = parent.as_ref() else { continue };
        crate::print_str(b"[source-terminal-any-parent] sample/row/gen/phase/held/canonical/scope/child/source/route-exec/lane/lane-gen/epoch/reply/exact-work=");
        for value in [sample, index as u64, parent.generation, parent.phase as u64,
            u64::from(parent.physical.held()),
            u64::from(parent.physical.canonical_pending()),
            u64::from(parent.scope.is_some()), u64::from(parent.receive_child),
            u64::from(parent.source_ioctl.is_some()), parent.route.identity().executor,
            u64::from(parent.dispatch.lane().index), parent.dispatch.lane().generation,
            parent.dispatch.epoch(), parent.reply,
            u64::from(parent.route == work_route && parent.dispatch == work_dispatch
                && parent.reply == work_reply)] {
            crate::print_str(b"/"); crate::print_hex_u64(value);
        }
        crate::print_str(b"\n");
    }
    trace_source_ioctl_parent_for_work(sample, work_route, work_dispatch, work_reply, packet);
}

fn trace_source_park(stage: &[u8]) {
    crate::print_str(b"[source-parent-park] stage=");
    crate::print_str(stage);
    crate::print_str(b"\n");
}

/// Observe the exact owner at a native deferred-resume return without changing admission.
pub(crate) unsafe fn trace_deferred_resume_owner(
    lane: nt_component_suspension::LaneHandle,
    key: nt_component_suspension::SuspensionKey,
    owner: nt_component_suspension::SuspensionOwner,
) {
    let lanes = lanes();
    let phase = lanes.frame(lane, key).ok().flatten()
        .filter(|frame| frame.owner == owner)
        .map(|frame| match &frame.phase {
            nt_component_suspension::SuspensionPhase::Waiting => 1,
            nt_component_suspension::SuspensionPhase::Selected { .. } => 2,
            nt_component_suspension::SuspensionPhase::Resuming { .. } => 3,
            nt_component_suspension::SuspensionPhase::ResumingChildParked { .. } => 4,
            nt_component_suspension::SuspensionPhase::ResumingChildQuarantined { .. } => 5,
            nt_component_suspension::SuspensionPhase::Cancelled { .. } => 6,
            _ => 7,
        }).unwrap_or(0);
    let parents = &*core::ptr::addr_of!(PARENTS);
    let total_parents = parents.iter().flatten().count();
    let matching_parents = parents.iter().flatten().filter(|parent| {
        parent.source_ioctl.as_ref().is_some_and(|source|
            source.checkpoint.parent_key() == key
                && source.checkpoint.parent_owner() == owner
                && source.checkpoint.parent_dispatch().lane() == lane)
    }).count();
    let lane_phase = lanes.phase(lane).map_or(0, |phase| match phase {
        nt_component_suspension::LanePhase::Running => 1,
        nt_component_suspension::LanePhase::Suspended => 2,
        nt_component_suspension::LanePhase::NestedExecution(_) => 3,
        nt_component_suspension::LanePhase::Terminal => 4,
        _ => 5,
    });
    crate::print_str(b"[deferred-resume-owner] lane/key/owner/run-lane/lane-phase/frame-phase/parent-count/exact-source-parents/source-retained=");
    for value in [lane.index as u64, key.id, owner.dispatch_id,
        lanes.running().map_or(u64::MAX, |running| running.index as u64),
        lane_phase, phase,
        total_parents as u64, matching_parents as u64,
        u64::from(source_ioctl_parent_retained())] {
        crate::print_str(b"/");
        crate::print_hex_u64(value);
    }
    crate::print_str(b"\n");
}

#[track_caller]
unsafe fn park_current_attempt(
    source_ioctl: Option<Box<SourceIoctlParent>>,
) -> ParkAttemptOutcome {
    let source_selected = source_ioctl.is_some();
    let Some(lane) = lanes().running() else {
        if source_selected { trace_source_park(b"no-running-lane"); }
        return ParkAttemptOutcome::NoRunningLane(source_ioctl);
    };
    let preflight = (|| -> Result<_, Error> {
        let route = lanes()
            .peer_route(lane)
            .map_err(|_| Error::Admission)?
            .ok_or(Error::Admission)?;
        Ok((route, dispatch(route)?, current_reply(route)?))
    })();
    let (route, dispatch, reply) = match preflight {
        Ok(values) => values,
        Err(error) => {
            if source_selected { trace_source_park(b"route-preflight"); }
            return ParkAttemptOutcome::RefusedNoEffect(error, source_ioctl);
        }
    };
    if source_ioctl.as_ref().is_some_and(|source|
        source.checkpoint.parent_route() != route
            || source.checkpoint.parent_dispatch() != dispatch
            || source.checkpoint.parent_reply_object() != reply
            || source.selection.as_ref().is_none_or(|selection|
                selection.key().route != route
                    || selection.key().dispatch != dispatch
                    || selection.key().reply != reply))
    {
        if source_selected { trace_source_park(b"source-identity"); }
        return ParkAttemptOutcome::RefusedNoEffect(Error::Admission, source_ioctl);
    }
    let rows = &mut *core::ptr::addr_of_mut!(PARENTS);
    // A retained uncertain hold fences its physical TCB even if its old route was retired.
    // A new route generation may not acquire that TCB through a second row.
    if rows.iter().flatten().any(|parent| {
        parent.route.identity().executor == route.identity().executor
    }) {
        if source_selected { trace_source_park(b"existing-physical-parent"); }
        if let Some(source) = source_ioctl {
            return ParkAttemptOutcome::RetainedPreflight(source);
        }
        return ParkAttemptOutcome::Retained(Error::Admission);
    }
    let index = match rows.iter().position(Option::is_none) {
        Some(index) => index,
        None => {
            let _durable = crate::allocator::enter_durable();
            if rows.try_reserve(1).is_err() {
                if source_selected { trace_source_park(b"parent-capacity"); }
                return ParkAttemptOutcome::RefusedNoEffect(Error::Capacity, source_ioctl);
            }
            rows.push(None);
            rows.len() - 1
        }
    };
    let generation = match NEXT_PARENT_GENERATION.try_update(
        Ordering::AcqRel, Ordering::Acquire, |next| next.checked_add(1),
    ) {
        Ok(generation) => generation,
        Err(_) => {
            if source_selected { trace_source_park(b"parent-generation"); }
            return ParkAttemptOutcome::RefusedNoEffect(Error::Capacity, source_ioctl);
        }
    };
    rows[index] = Some(Parent {
        generation,
        route,
        dispatch,
        reply,
        phase: ParentPhase::Acquiring,
        child_work_retained: false,
        physical: PhysicalExecutionHold::new(route, dispatch),
        scope: None,
        receive_child: false,
        receive_restore: None,
        claimed_receive: None,
        source_ioctl,
        root_queued: false,
        parked_by: core::panic::Location::caller(),
    });
    let _saved = crate::ipc_message::SavedMessageBuffer::capture();
    // Suspend cancels IPC in the microkernel. Execution holds preserve the held Call, donated
    // scheduling context and queued message, including the receive continuation after Reply ACK.
    if let Err(error) = rows[index].as_mut().expect("retained parent").physical.acquire() {
        if source_selected { trace_source_park(b"physical-acquire"); }
        let certified_no_effect = rows[index].as_ref().expect("retained parent")
            .physical.acquire_has_no_effects();
        if certified_no_effect {
            // The kernel certified no effects. No scope exists and this row can be reused.
            let source = rows[index].as_mut().expect("retained parent").source_ioctl.take();
            rows[index] = None;
            return ParkAttemptOutcome::RefusedNoEffect(error, source);
        } else {
            // A held or possibly entered acquire has no scope/handle yet. Keep it fenced and
            // visible as quarantine; never reissue acquire through another generation.
            rows[index].as_mut().expect("retained parent").phase = ParentPhase::Quarantined;
        }
        return ParkAttemptOutcome::Retained(error);
    }
    let owner = owner();
    let scope = owner
        .receiver
        .as_mut()
        .expect("ready receiver")
        .suspend_for_nested_execution(
            route,
            dispatch,
            lanes(),
            owner.peers.as_ref().expect("ready peers"),
            |tcb, reply| crate::spawn_hosts::query_component_reply_binding(tcb, reply),
        );
    let scope = match scope {
        Ok(scope) => scope,
        Err(_) => {
            if source_selected { trace_source_park(b"scope-suspend"); }
            let parent = rows[index].as_mut().expect("retained parent");
            if parent.physical.begin_abort_after_failed_scope().is_ok() {
                parent.phase = ParentPhase::AbortPending;
                if attempt_abort(parent) {
                    let source = rows[index].as_mut().expect("retained parent").source_ioctl.take();
                    rows[index] = None;
                    return ParkAttemptOutcome::RefusedNoEffect(Error::Admission, source);
                }
            } else {
                parent.phase = ParentPhase::Quarantined;
            }
            return ParkAttemptOutcome::Retained(Error::Admission);
        }
    };
    let identity = scope.identity();
    let parent = rows[index].as_mut().expect("retained parent");
    parent.scope = Some(scope);
    if let Some(source) = parent.source_ioctl.as_mut() {
        let scope = parent.scope.as_ref().expect("retained source scope");
        if let Err((error, _park_receipt)) = source.checkpoint.park(
            lanes(), scope, ParkedSourceIoctlPage(scope.identity()),
        ) {
            trace_source_park(b"checkpoint-park");
            crate::print_str(b"[source-parent-park] checkpoint-error=");
            crate::print_hex_u64(error as u64);
            crate::print_str(b"\n");
            parent.phase = ParentPhase::Quarantined;
            return ParkAttemptOutcome::Retained(Error::Admission);
        }
        trace_source_park(b"parked");
    }
    parent.phase = ParentPhase::Parked;
    ParkAttemptOutcome::Parked(ParkedParentHandle { index, generation, identity })
}

/// The exact parent row fences its executor until the physical release acknowledges. A failed
/// pure stage is retried from this same row; an uncertain release is never entered twice.
unsafe fn attempt_abort(parent: &mut Parent) -> bool {
    if parent.phase != ParentPhase::AbortPending { return false; }
    parent.phase = ParentPhase::AbortAttempt;
    let result = parent.physical.abort_after_failed_scope();
    if result.is_ok() {
        return true;
    }
    parent.phase = if matches!(parent.physical.restore_step(),
        Ok(RestoreStep::Projection | RestoreStep::Release | RestoreStep::Finalize)) {
        ParentPhase::AbortPending
    } else {
        ParentPhase::Quarantined
    };
    if parent.phase == ParentPhase::AbortPending {
        ABORT_WAKE.publish(
            crate::monotonic_time_100ns().saturating_add(ABORT_RETRY_100NS),
        );
    }
    false
}

unsafe fn drive_abort(index: usize, generation: u64) -> bool {
    let rows = &mut *core::ptr::addr_of_mut!(PARENTS);
    let Some(parent) = rows.get_mut(index).and_then(Option::as_mut) else { return false; };
    if parent.generation != generation { return false; }
    if attempt_abort(parent) {
        rows[index] = None;
        true
    } else {
        false
    }
}

fn has_pending_abort() -> bool {
    unsafe { (&*core::ptr::addr_of!(PARENTS)).iter()
        .any(|row| row.as_ref().is_some_and(|parent| parent.phase == ParentPhase::AbortPending)) }
}

pub(crate) fn next_abort_deadline() -> Option<u64> {
    ABORT_WAKE.next_deadline(has_pending_abort())
}

pub(crate) fn wake_abort_due(now_100ns: u64) -> u64 {
    u64::from(ABORT_WAKE.wake_due(now_100ns, has_pending_abort()))
}

/// Outer service redrive only; never call this inside a nested pump or an ACK path.
pub(crate) unsafe fn drain_abort() -> usize {
    let has_work = has_pending_abort();
    if !has_work { return 0; }
    let now = crate::monotonic_time_100ns();
    let Some(attempt) = ABORT_WAKE.begin_redrive(now, has_work) else { return 0; };
    let _ = attempt.retry_at(now.saturating_add(ABORT_RETRY_100NS));
    let selected = {
        let rows = &*core::ptr::addr_of!(PARENTS);
        let last = LAST_ABORT.load(Ordering::Relaxed);
        let after = (last != usize::MAX).then_some(last);
        next_ready_pending_lane(rows.len(), after, |index| {
            if rows[index].as_ref().is_some_and(|row| row.phase == ParentPhase::AbortPending) {
                PendingLaneReadiness::Ready
            } else {
                PendingLaneReadiness::Absent
            }
        }).map(|index| (index, rows[index].as_ref().expect("selected abort parent").generation))
    };
    let Some((index, generation)) = selected else { return 0; };
    LAST_ABORT.store(index, Ordering::Relaxed);
    usize::from(drive_abort(index, generation))
}

pub(crate) unsafe fn bind_receive_child(
    handle: &ParkedParentHandle,
    barrier: &mut nt_user_host::receive_child_barrier::ReceiveChildBarrier<crate::HostedThreadRole>,
    dispatch: nt_component_suspension::LaneDispatchIdentity,
) -> Result<(), Error> {
    let parent = (&mut *core::ptr::addr_of_mut!(PARENTS))
        .get_mut(handle.index)
        .and_then(Option::as_mut)
        .ok_or(Error::Admission)?;
    let scope = parent.scope.as_ref().ok_or(Error::Admission)?;
    if !row_matches(handle, parent) || parent.phase != ParentPhase::Parked
        || !parent.physical.canonical_pending() || parent.receive_child {
        return Err(Error::Admission);
    }
    barrier
        .bind_parent(scope, dispatch)
        .map_err(|_| Error::Admission)?;
    parent.receive_child = true;
    Ok(())
}

/// The exact page claim and the storage reserved before consuming the child's one-shot
/// settlement. Neither resource can be recreated after the Receive frame starts resuming.
#[must_use = "retain with the physical Receive parent until page restoration acknowledges"]
pub(crate) struct ReceiveResources {
    pub(crate) page_claim: crate::win32k_shared_page_authority::ParkedPageClaim,
    pub(crate) callback_transfer: crate::service_sec_image::GuiCallbackTransfer,
}

// The shared page admits only one Receive claim at a time. A claim that cannot be installed
// in its parent is fenced here rather than dropped when exact no-effect rollback refuses.
static mut FENCED_UNINSTALLED_RECEIVE: Option<(ReceivePageProgressKey, ReceiveResources)> = None;

pub(crate) unsafe fn quarantine_uninstalled_receive_resources(
    handle: &ParkedParentHandle,
    key: ReceivePageProgressKey,
    resources: ReceiveResources,
) -> Result<(), Error> {
    if (&*core::ptr::addr_of!(FENCED_UNINSTALLED_RECEIVE)).is_some() {
        // A second outstanding claim violates singleton page authority. Preserve the new
        // resource in a separate allocation even in this impossible corruption case.
        let _ = Box::leak(Box::new((key, resources)));
        return Err(Error::Retain);
    }
    *core::ptr::addr_of_mut!(FENCED_UNINSTALLED_RECEIVE) = Some((key, resources));
    if let Some(parent) = (&mut *core::ptr::addr_of_mut!(PARENTS))
        .get_mut(handle.index).and_then(Option::as_mut)
    {
        if row_matches(handle, parent) {
            parent.phase = ParentPhase::Quarantined;
        }
    }
    Ok(())
}

/// Move ownership into the retained physical Parent before the child settlement changes state.
/// A refusal returns both resources, so the caller can certify a no-effect page rollback.
pub(crate) unsafe fn install_receive_resources(
    handle: &ParkedParentHandle,
    key: ReceivePageProgressKey,
    resources: ReceiveResources,
) -> Result<(), (Error, ReceiveResources)> {
    let Some(parent) = (&mut *core::ptr::addr_of_mut!(PARENTS))
        .get_mut(handle.index).and_then(Option::as_mut) else {
        return Err((Error::Admission, resources));
    };
    if !row_matches(handle, parent) || key.parent != handle.identity
        || parent.phase != ParentPhase::Parked
        || !parent.receive_child
        || parent.receive_restore.is_some() || parent.claimed_receive.is_some()
        || !parent.physical.canonical_pending() || !parent.physical.held()
    {
        return Err((Error::Admission, resources));
    }
    parent.claimed_receive = Some(ClaimedReceiveOwner::new(key, resources));
    Ok(())
}

/// Only a pre-settlement owner can return its page claim. Failed rollback keeps the exact
/// resources in the Parent row, quarantined; no caller may reuse the page or replay the child.
pub(crate) unsafe fn rollback_unsettled_receive_resources(
    handle: &ParkedParentHandle, key: ReceivePageProgressKey,
) -> Result<(), Error> {
    let parent = (&mut *core::ptr::addr_of_mut!(PARENTS))
        .get_mut(handle.index).and_then(Option::as_mut).ok_or(Error::Admission)?;
    if !row_matches(handle, parent) || parent.phase != ParentPhase::Parked
        || parent.receive_restore.is_some()
        || parent.claimed_receive.as_ref().is_none_or(|owner| {
            owner.key() != key || owner.phase() != ClaimedReceivePhase::Claimed
        })
    {
        return Err(Error::Admission);
    }
    let owner = parent.claimed_receive.take().ok_or(Error::Admission)?;
    match owner.rollback_unsettled(key, |resources| {
        let ReceiveResources { page_claim, callback_transfer } = resources;
        match page_claim.return_no_effect() {
            Ok(()) => Ok(()),
            Err((error, page_claim)) => Err((error, ReceiveResources {
                page_claim, callback_transfer,
            })),
        }
    }) {
        Ok(()) => Ok(()),
        Err((_reason, owner)) => {
            parent.claimed_receive = Some(owner);
            parent.phase = ParentPhase::Quarantined;
            Err(Error::Retain)
        }
    }
}

/// Transfer the one-shot child receipt into the existing physical parent owner before returning
/// any outer-boundary ticket. Failure never drops an entered permit or releases the parent hold.
pub(crate) unsafe fn consume_receive_settlement(
    handle: &ParkedParentHandle,
    barrier: &mut nt_user_host::receive_child_barrier::ReceiveChildBarrier<crate::HostedThreadRole>,
) -> Result<(), Error> {
    let parent = (&mut *core::ptr::addr_of_mut!(PARENTS))
        .get_mut(handle.index)
        .and_then(Option::as_mut)
        .ok_or(Error::Admission)?;
    let scope = parent.scope.as_ref().ok_or(Error::Admission)?;
    if !row_matches(handle, parent) || parent.phase != ParentPhase::Parked
        || !parent.physical.canonical_pending()
        || parent.receive_restore.is_some()
        || !parent.receive_child
        || parent.claimed_receive.as_ref().is_none_or(|owner| {
            owner.key().parent != handle.identity
                || owner.key().child != barrier.admission_key()
                || owner.phase() != ClaimedReceivePhase::Claimed
        })
    {
        return Err(Error::Admission);
    }
    let permit = barrier.begin_restore(scope).map_err(|_| Error::Admission)?;
    parent.receive_restore = Some(permit);
    let claimed_receive = parent.claimed_receive.as_mut().ok_or(Error::Admission)?;
    if claimed_receive.child_settled(claimed_receive.key()).is_err() {
        parent.phase = ParentPhase::Quarantined;
        return Err(Error::Retain);
    }
    Ok(())
}

/// Record the acknowledged lane Waiting-to-Resuming transition once. A later parent refusal
/// may redrive only physical restoration, never this one-shot lane transition.
pub(crate) unsafe fn record_receive_frame_resuming(
    handle: &ParkedParentHandle, key: ReceivePageProgressKey,
) -> Result<(), Error> {
    let parent = (&mut *core::ptr::addr_of_mut!(PARENTS))
        .get_mut(handle.index).and_then(Option::as_mut).ok_or(Error::Admission)?;
    if !row_matches(handle, parent) || parent.phase != ParentPhase::Parked
        || !parent.receive_child
        || parent.receive_restore.as_ref().is_none_or(|permit| {
            permit.parent() != key.parent || permit.admission_key() != key.child
        })
    {
        return Err(Error::Admission);
    }
    if parent.claimed_receive.as_mut().ok_or(Error::Admission)?
        .frame_resuming(key).is_err()
    {
        parent.phase = ParentPhase::Quarantined;
        return Err(Error::Retain);
    }
    Ok(())
}

/// Memory-only use of the sealed permit; it remains in the physical parent throughout restore.
pub(crate) unsafe fn with_receive_restore<T>(
    handle: &ParkedParentHandle,
    use_permit: impl FnOnce(
        &NestedExecutionScope,
        &nt_user_host::receive_child_barrier::ReceiveRestorePermit<crate::HostedThreadRole>,
    ) -> Result<T, Error>,
) -> Result<T, Error> {
    let parent = (&*core::ptr::addr_of!(PARENTS))
        .get(handle.index)
        .and_then(Option::as_ref)
        .ok_or(Error::Admission)?;
    let scope = parent.scope.as_ref().ok_or(Error::Admission)?;
    let permit = parent.receive_restore.as_ref().ok_or(Error::Admission)?;
    if !row_matches(handle, parent) || parent.phase != ParentPhase::Parked
        || !permit.matches_scope(scope) || !parent.physical.canonical_pending()
        || parent.claimed_receive.as_ref().is_none_or(|owner| {
            owner.key().parent != handle.identity
                || owner.key().child != permit.admission_key()
                || owner.phase() != ClaimedReceivePhase::ChildSettled
        })
    {
        return Err(Error::Admission);
    }
    use_permit(scope, permit)
}

unsafe fn restore_stages(
    handle: &mut Option<ParkedParentHandle>, restore_owner: RestoreOwner,
) -> Result<RestoreReceipt, Error> {
    let Some(ticket) = handle.as_ref() else {
        return if restore_owner == RestoreOwner::Ordinary {
            Ok(RestoreReceipt::Ordinary)
        } else { Err(Error::Admission) };
    };
    let index = ticket.index;
    let rows = &mut *core::ptr::addr_of_mut!(PARENTS);
    if index >= rows.len() { return Err(Error::Admission); }
    // Keep the other rows disjoint from the parent under restore. A sampled Busy receipt may
    // inspect them without aliasing the mutable physical owner being restored.
    let (before, at_and_after) = rows.split_at_mut(index);
    let (slot, after) = at_and_after.split_first_mut().ok_or(Error::Admission)?;
    let parent = slot.as_mut().ok_or(Error::Admission)?;
    if !row_matches(ticket, parent) || parent.phase != ParentPhase::RestoreAttempt {
        return Err(Error::Admission);
    }
    if restore_owner == RestoreOwner::Ordinary
        && parent.claimed_receive.is_some()
    {
        return Err(Error::Admission);
    }
    if restore_owner == RestoreOwner::ClaimedReceive
        && (!parent.receive_child
            || parent.claimed_receive.as_ref().is_none_or(|owner| {
                !matches!(owner.phase(), ClaimedReceivePhase::FrameResuming
                    | ClaimedReceivePhase::ParentRestorePending)
            }))
    {
        return Err(Error::Admission);
    }
    if parent.receive_child
        && parent.receive_restore.as_ref().is_none_or(|permit| {
            !permit.matches_scope(parent.scope.as_ref().expect("validated scope"))
        })
    {
        return Err(Error::Admission);
    }
    if !parent.physical.held() || resolve(parent.physical.route(), false).is_none() {
        return Err(Error::Admission);
    }
    let _saved = crate::ipc_message::SavedMessageBuffer::capture();
    if parent.physical.restore_step()? == RestoreStep::Canonical {
        let scope = parent.scope.as_mut().ok_or(Error::Admission)?;
        let owner = owner();
        let scope_identity = scope.identity();
        let reply = parent.reply;
        let restored = owner
            .receiver
            .as_mut()
            .expect("ready receiver")
            .resume_nested_execution(
                scope,
                lanes(),
                owner.peers.as_ref().expect("ready peers"),
                |tcb, reply| crate::spawn_hosts::query_component_reply_binding(tcb, reply),
            );
        if let Err(ref error) = restored {
            let census = lanes().nested_restore_census(scope);
            trace_canonical_restore_refusal(scope_identity, reply, census, error,
                before.iter().enumerate().chain(after.iter().enumerate()
                    .map(|(offset, row)| (index + offset + 1, row))));
        }
        restored.map_err(|_| Error::Admission)?;
        parent.physical.canonical_restored()?;
    }
    if parent.physical.restore_step()? == RestoreStep::Projection {
        parent.physical.restore_projection()?;
    }
    if parent.physical.restore_step()? == RestoreStep::Release {
        parent.physical.release()?;
    }
    if parent.physical.restore_step()? == RestoreStep::Finalize {
        parent.physical.projection_restored()?;
    }
    if parent.physical.restore_step()? != RestoreStep::Done {
        return Err(Error::Admission);
    }
    let restored = match restore_owner {
        RestoreOwner::Ordinary => RestoreReceipt::Ordinary,
        RestoreOwner::ClaimedReceive => {
            let key = parent.claimed_receive.as_ref().ok_or(Error::Admission)?.key();
            if parent.claimed_receive.as_mut().ok_or(Error::Admission)?
                .parent_restored(key).is_err()
            {
                parent.phase = ParentPhase::Quarantined;
                return Err(Error::Retain);
            }
            parent.phase = ParentPhase::ReceiveParentRestored;
            RestoreReceipt::ClaimedReceive(ticket.ticket())
        }
    };
    if restore_owner != RestoreOwner::ClaimedReceive {
        rows[index] = None;
    }
    *handle = None;
    Ok(restored)
}

/// Bounded observation of canonical restore refusals for an exact parent.
/// The error and nested lane census are evidence only; neither may grant a retry.
fn trace_canonical_restore_refusal<'a, E>(
    scope: NestedExecutionIdentity, reply: u64, census: NestedRestoreCensus,
    error: &NestedExecutionError<E>,
    other_rows: impl Iterator<Item = (usize, &'a Option<Parent>)>,
) {
    static COUNT: AtomicU64 = AtomicU64::new(0);
    let n = COUNT.fetch_add(1, Ordering::Relaxed) + 1;
    if n > 16 && !n.is_power_of_two() { return; }
    let error_code = match error {
        NestedExecutionError::WrongOwner => 1,
        NestedExecutionError::Busy => 2,
        NestedExecutionError::InvalidReplyState => 3,
        NestedExecutionError::BindingMismatch => 4,
        NestedExecutionError::NoCapacity => 5,
        NestedExecutionError::Consumed => 6,
        NestedExecutionError::Query(_) => 7,
    };
    let newer = census.newest_nested_execution;
    print_str(b"[canonical-restore-refusal] sample/error/route-badge/route-endpoint/domain/domain-gen/executor/route-lane/gen/epoch/dispatch-lane/gen/reply/scope-seq/scope-lane-current/execution-busy/newer-lane/gen/seq/reply=");
    let route = scope.route();
    let identity = route.identity();
    for value in [n, error_code, route.badge(), route.endpoint(), identity.domain,
        identity.domain_generation, identity.executor, u64::from(identity.lane.index),
        identity.lane.generation, scope.dispatch().epoch(),
        u64::from(scope.dispatch().lane().index), scope.dispatch().lane().generation,
        reply, scope.sequence(), u64::from(census.scope_current),
        u64::from(census.execution_busy),
        newer.map_or(0, |(lane, _, _)| u64::from(lane.index)),
        newer.map_or(0, |(lane, _, _)| lane.generation),
        newer.map_or(0, |(_, sequence, _)| sequence),
        newer.map_or(0, |(_, _, binding)| binding.reply_object)] {
        crate::print_u64(value); print_str(b"/");
    }
    print_str(b"\n");
    if matches!(error, NestedExecutionError::Busy) {
        if let Some((lane, sequence, binding)) = newer {
            trace_nested_restore_owner_in_rows(other_rows, lane, sequence,
                Some(binding.reply_object));
        }
    }
}

/// Persist recovery authority before a fallible restore. A stack handle can then disappear
/// without losing the exact scope, physical hold, or child settlement permit in `PARENTS`.
pub(crate) unsafe fn mark_restore_pending(
    handle: &Option<ParkedParentHandle>,
) -> Result<(), Error> {
    let Some(ticket) = handle.as_ref() else { return Ok(()); };
    let parent = (&mut *core::ptr::addr_of_mut!(PARENTS))
        .get_mut(ticket.index)
        .and_then(Option::as_mut)
        .ok_or(Error::Admission)?;
    if !row_matches(ticket, parent)
        || parent.claimed_receive.is_some()
        || !matches!(parent.phase, ParentPhase::Parked | ParentPhase::RestorePending)
    {
        return Err(Error::Admission);
    }
    if !parent.physical.held() {
        // An exact row without its acknowledged hold cannot be retried. Keep it fenced even if
        // the stack handle disappears after this refusal.
        parent.phase = ParentPhase::Quarantined;
        return Err(Error::Admission);
    }
    parent.phase = ParentPhase::RestoreAttempt;
    Ok(())
}

/// A pure canonical preflight refusal and a projection-owner preflight refusal have no native
/// effects, so their exact row can be retried. Release marks possible seL4 entry *before* the
/// invocation; `UncertainRelease` is quarantined and is never replayed. The finalize stage
/// follows an acknowledged release and retries only its pure owner-state acknowledgement.
fn restore_refusal_is_retryable(parent: &Parent) -> bool {
    parent.physical.held() && matches!(parent.physical.restore_step(),
        Ok(RestoreStep::Canonical | RestoreStep::Projection | RestoreStep::Finalize))
}

/// A claimed Receive has its own physical restore path. Both refusal variants keep the page
/// claim and callback storage in the Parent row; only `Restored` permits a page write.
pub(crate) enum ClaimedReceiveParentRestore {
    Restored(NestedRestoreTicket),
    NoEffectPending(NestedRestoreTicket),
    Fenced(NestedRestoreTicket),
}

pub(crate) unsafe fn restore_claimed_receive_parent(
    handle: &mut Option<ParkedParentHandle>, key: ReceivePageProgressKey,
) -> Result<ClaimedReceiveParentRestore, Error> {
    let ticket = handle.as_ref().ok_or(Error::Admission)?.ticket();
    let parent = (&mut *core::ptr::addr_of_mut!(PARENTS))
        .get_mut(ticket.index).and_then(Option::as_mut).ok_or(Error::Admission)?;
    if !ticket_matches(ticket, parent) || key.parent != ticket.identity
        || !parent.receive_child
        || !matches!(parent.phase, ParentPhase::Parked | ParentPhase::RestorePending)
        || parent.receive_restore.as_ref().is_none_or(|permit| {
            permit.parent() != key.parent || permit.admission_key() != key.child
        })
        || parent.claimed_receive.as_ref().is_none_or(|owner| {
            owner.key() != key || !matches!(owner.phase(),
                ClaimedReceivePhase::FrameResuming | ClaimedReceivePhase::ParentRestorePending)
        })
    {
        return Err(Error::Admission);
    }
    if !parent.physical.held() {
        parent.phase = ParentPhase::Quarantined;
        let _ = parent.claimed_receive.as_mut().ok_or(Error::Admission)?
            .parent_restore_uncertain(key);
        return Ok(ClaimedReceiveParentRestore::Fenced(ticket));
    }
    parent.phase = ParentPhase::RestoreAttempt;
    match restore_stages(handle, RestoreOwner::ClaimedReceive) {
        Ok(RestoreReceipt::ClaimedReceive(ticket)) => {
            Ok(ClaimedReceiveParentRestore::Restored(ticket))
        }
        Ok(_) => Err(Error::Admission),
        Err(_error) => {
            retain_restore_refusal(handle);
            let parent = (&mut *core::ptr::addr_of_mut!(PARENTS))
                .get_mut(ticket.index).and_then(Option::as_mut).ok_or(Error::Admission)?;
            if !ticket_matches(ticket, parent) { return Err(Error::Admission); }
            let owner = parent.claimed_receive.as_mut().ok_or(Error::Admission)?;
            if parent.phase == ParentPhase::RestorePending {
                if owner.parent_restore_no_effect(key).is_err() {
                    parent.phase = ParentPhase::Quarantined;
                    return Ok(ClaimedReceiveParentRestore::Fenced(ticket));
                }
                Ok(ClaimedReceiveParentRestore::NoEffectPending(ticket))
            } else {
                parent.phase = ParentPhase::Quarantined;
                let _ = owner.parent_restore_uncertain(key);
                Ok(ClaimedReceiveParentRestore::Fenced(ticket))
            }
        }
    }
}

/// A returned root stack may drop its handle after a certified no-effect refusal. Only the
/// exact retained row can reconstruct an attempt; the Receive frame is never begun again.
pub(crate) unsafe fn restore_pending_claimed_receive_parent(
    ticket: NestedRestoreTicket, key: ReceivePageProgressKey,
) -> Result<ClaimedReceiveParentRestore, Error> {
    let parent = (&*core::ptr::addr_of!(PARENTS))
        .get(ticket.index).and_then(Option::as_ref).ok_or(Error::Admission)?;
    if !ticket_matches(ticket, parent) || key.parent != ticket.identity
        || parent.phase != ParentPhase::RestorePending
        || !restore_refusal_is_retryable(parent)
        || parent.claimed_receive.as_ref().is_none_or(|owner| {
            owner.key() != key || owner.phase() != ClaimedReceivePhase::ParentRestorePending
        })
    {
        return Err(Error::Admission);
    }
    let mut handle = Some(ParkedParentHandle {
        index: ticket.index, generation: ticket.generation, identity: ticket.identity,
    });
    let restored = restore_claimed_receive_parent(&mut handle, key);
    let _ = claim_refused(&mut handle);
    restored
}

/// Observe the current physical restore stage only for the exact retained no-effect Receive.
/// A caller can distinguish stage progress from a repeated refusal without entering seL4 or
/// recreating the one-shot lane transition. This selector confers no restore authority.
pub(crate) unsafe fn claimed_receive_restore_step(
    ticket: NestedRestoreTicket, key: ReceivePageProgressKey,
) -> Result<RestoreStep, Error> {
    let parent = (&*core::ptr::addr_of!(PARENTS))
        .get(ticket.index).and_then(Option::as_ref).ok_or(Error::Admission)?;
    if !ticket_matches(ticket, parent) || key.parent != ticket.identity
        || !parent.receive_child
        || parent.phase != ParentPhase::RestorePending
        || !restore_refusal_is_retryable(parent)
        || parent.claimed_receive.as_ref().is_none_or(|owner| {
            owner.key() != key || owner.phase() != ClaimedReceivePhase::ParentRestorePending
        })
    {
        return Err(Error::Admission);
    }
    parent.physical.restore_step()
}

/// Terminal mismatch or an uncertain native effect keeps the exact physical Parent, Reply,
/// page claim and callback storage fenced. The ticket authenticates the parent and derives its
/// own selected child key; a possibly malformed caller key cannot decide which row to fence.
pub(crate) unsafe fn quarantine_claimed_receive_parent(
    ticket: NestedRestoreTicket,
) -> Result<(), Error> {
    let parent = (&mut *core::ptr::addr_of_mut!(PARENTS))
        .get_mut(ticket.index).and_then(Option::as_mut).ok_or(Error::Admission)?;
    if !ticket_matches(ticket, parent) || !parent.receive_child
        || !matches!(parent.phase,
            ParentPhase::Parked | ParentPhase::RestorePending | ParentPhase::RestoreAttempt
                | ParentPhase::ReceiveParentRestored | ParentPhase::Quarantined)
        || parent.claimed_receive.as_ref().is_none_or(|owner| {
            owner.key().parent != ticket.identity
        })
    {
        return Err(Error::Admission);
    }
    let owner = parent.claimed_receive.as_mut().ok_or(Error::Admission)?;
    let key = owner.key();
    if matches!(owner.phase(),
        ClaimedReceivePhase::FrameResuming | ClaimedReceivePhase::ParentRestorePending)
    {
        let _ = owner.parent_restore_uncertain(key);
    } else if owner.phase() == ClaimedReceivePhase::ParentRestored {
        let _ = owner.page_restore_uncertain(key);
    }
    parent.phase = ParentPhase::Quarantined;
    Ok(())
}

/// The parked parent of a Receive child that can never settle (#727 7d). No page was claimed
/// and no restore was permitted, so only the phase changes: the row keeps its physical hold,
/// caller Reply, scope and parked page publication, and its lane stays NestedExecution. The
/// handle stays with the child's quarantined settlement; nothing resumes or restores it.
pub(crate) unsafe fn quarantine_unclaimed_receive_parent(
    handle: &ParkedParentHandle,
) -> Result<(), Error> {
    let parent = (&mut *core::ptr::addr_of_mut!(PARENTS))
        .get_mut(handle.index).and_then(Option::as_mut).ok_or(Error::Admission)?;
    if !row_matches(handle, parent) || !parent.receive_child
        || parent.phase != ParentPhase::Parked
        || parent.claimed_receive.is_some() || parent.receive_restore.is_some()
        || !parent.physical.held()
    {
        return Err(Error::Admission);
    }
    parent.phase = ParentPhase::Quarantined;
    Ok(())
}

/// Quarantine a Receive parent whose shared page is lost (#727 7f). A failed claim rollback may
/// already have quarantined it with the fenced claim; otherwise it must still be unclaimed.
pub(crate) unsafe fn quarantine_refused_receive_parent(
    handle: &ParkedParentHandle,
) -> Result<(), Error> {
    let fenced = (&*core::ptr::addr_of!(PARENTS)).get(handle.index).and_then(Option::as_ref)
        .is_some_and(|parent| row_matches(handle, parent) && parent.receive_child
            && parent.phase == ParentPhase::Quarantined);
    if fenced { Ok(()) } else { quarantine_unclaimed_receive_parent(handle) }
}

/// Borrow the exact claim while the Parent still owns it. A page refusal or uncertain write
/// leaves the move-only claim in that row for quarantine rather than dropping it on the stack.
pub(crate) unsafe fn with_restored_receive_page_claim<T>(
    ticket: NestedRestoreTicket,
    key: ReceivePageProgressKey,
    use_claim: impl FnOnce(&crate::win32k_shared_page_authority::ParkedPageClaim) -> T,
) -> Result<T, Error> {
    let parent = (&*core::ptr::addr_of!(PARENTS))
        .get(ticket.index).and_then(Option::as_ref).ok_or(Error::Admission)?;
    if !ticket_matches(ticket, parent) || key.parent != ticket.identity
        || parent.phase != ParentPhase::ReceiveParentRestored
        || !matches!(parent.physical.restore_step(), Ok(RestoreStep::Done))
    {
        return Err(Error::Admission);
    }
    let resources = parent.claimed_receive.as_ref().ok_or(Error::Admission)?
        .claimed_resource(key).map_err(|_| Error::Admission)?;
    Ok(use_claim(&resources.page_claim))
}

/// After a positive page effect, validate every pure prerequisite, acknowledge and transfer
/// resources in one parent-row operation. There is no failing step after the claim moves out.
pub(crate) unsafe fn take_and_ack_restored_receive_resources(
    ticket: NestedRestoreTicket, key: ReceivePageProgressKey,
) -> Result<ReceiveResources, Error> {
    let rows = &mut *core::ptr::addr_of_mut!(PARENTS);
    let parent = rows.get_mut(ticket.index).and_then(Option::as_mut)
        .ok_or(Error::Admission)?;
    if !ticket_matches(ticket, parent) || key.parent != ticket.identity
        || parent.phase != ParentPhase::ReceiveParentRestored
        || !matches!(parent.physical.restore_step(), Ok(RestoreStep::Done))
    {
        return Err(Error::Admission);
    }
    let resources = parent.claimed_receive.as_mut().ok_or(Error::Admission)?
        .acknowledge_restored_page(key).map_err(|_| Error::Admission)?;
    rows[ticket.index] = None;
    Ok(resources)
}

pub(crate) unsafe fn quarantine_receive_page_restore(
    ticket: NestedRestoreTicket, key: ReceivePageProgressKey,
) -> Result<(), Error> {
    let parent = (&mut *core::ptr::addr_of_mut!(PARENTS))
        .get_mut(ticket.index).and_then(Option::as_mut).ok_or(Error::Admission)?;
    if !ticket_matches(ticket, parent) || key.parent != ticket.identity
        || parent.phase != ParentPhase::ReceiveParentRestored
    {
        return Err(Error::Admission);
    }
    parent.claimed_receive.as_mut().ok_or(Error::Admission)?
        .page_restore_uncertain(key).map_err(|_| Error::Admission)?;
    parent.phase = ParentPhase::Quarantined;
    Ok(())
}

/// Keep a refused parent discoverable after the caller's stack frame ends. The wrapper never
/// retries inside the same pump or turns a physical uncertainty into a transport wall.
pub(crate) unsafe fn restore_or_retain(
    handle: &mut Option<ParkedParentHandle>,
) -> Result<(), Error> {
    mark_restore_pending(handle)?;
    let result = restore_stages(handle, RestoreOwner::Ordinary).map(|_| ());
    if result.is_err() {
        retain_restore_refusal(handle);
    }
    result
}

/// Persist an intentionally parked parent before the pump stack unwinds. This transition has
/// no physical effect; the exact row keeps the Reply, scope and hold until an outer owner runs
/// one child and requests its restore. On refusal the move-only handle stays with the caller.
pub(crate) unsafe fn retain_child_work_parent(
    handle: &mut Option<ParkedParentHandle>,
) -> Result<Option<NestedRestoreTicket>, Error> {
    let Some(parent_handle) = handle.as_ref() else { return Ok(None) };
    retain_parked_parent_for_restore(parent_handle, true)?;
    let parent = (&*core::ptr::addr_of!(PARENTS))
        .get(parent_handle.index)
        .and_then(Option::as_ref)
        .ok_or(Error::Admission)?;
    // The caller unwinds its frames now, and the child may need an older parent (#1196).
    lanes()
        .leave_nested_order(parent.scope.as_ref().ok_or(Error::Admission)?)
        .map_err(|_| Error::Admission)?;
    Ok(claim_refused(handle))
}

/// Whether a retry of this kept restore could be admitted now.
pub(crate) unsafe fn restore_turn(ticket: NestedRestoreTicket) -> bool {
    restore_ready_ticket(ticket) && restore_in_order(ticket)
}

/// Whether the order admits this kept parent. It does not while a lane runs or a newer parent
/// is on the root stack, so in a nested turn it never does.
pub(crate) unsafe fn restore_in_order(ticket: NestedRestoreTicket) -> bool {
    (&*core::ptr::addr_of!(PARENTS))
        .get(ticket.index).and_then(Option::as_ref).and_then(|parent| parent.scope.as_ref())
        .is_some_and(|scope| scope.identity() == ticket.identity
            && lanes().nested_restore_turn(scope))
}

/// Take a kept parent whose frames have left the root stack out of the newest-first restore
/// order, so that older parents need not wait for it (#1196).
pub(crate) unsafe fn leave_restore_order(ticket: NestedRestoreTicket) -> Result<(), Error> {
    let parent = (&*core::ptr::addr_of!(PARENTS)).get(ticket.index).and_then(Option::as_ref)
        .filter(|parent| ticket_matches(ticket, parent) && parent.physical.held())
        .ok_or(Error::Admission)?;
    lanes().leave_nested_order(parent.scope.as_ref().ok_or(Error::Admission)?)
        .map_err(|_| Error::Admission)
}

/// Both child work and scheduler service first name the same retained physical row. The
/// transfer is pure; only its caller decides which continuation owns the resulting ticket.
unsafe fn retain_parked_parent_for_restore(
    handle: &ParkedParentHandle, child_work: bool,
) -> Result<(), Error> {
    let parent = (&mut *core::ptr::addr_of_mut!(PARENTS))
        .get_mut(handle.index)
        .and_then(Option::as_mut)
        .ok_or(Error::Admission)?;
    if !row_matches(handle, parent)
        || parent.phase != ParentPhase::Parked || !parent.physical.held()
        || (!child_work && parent.child_work_retained)
    {
        return Err(Error::Admission);
    }
    parent.phase = ParentPhase::RestorePending;
    parent.child_work_retained |= child_work;
    Ok(())
}

/// Read-only route census for a bounded child-work diagnostic. A set bit reports an observed
/// fact, not authority to admit work. `parent_*` describes the first exact row only;
/// `exact_parent_count == 1` is required before interpreting it as a unique parent.
pub(crate) struct RetainedChildWorkCensus {
    pub(crate) current_dispatch: Option<LaneDispatchIdentity>,
    pub(crate) current_reply: Option<u64>,
    pub(crate) route_parent_count: usize,
    pub(crate) exact_parent_count: usize,
    pub(crate) parent_reply: u64,
    /// 0 means no exact row; otherwise 1..=9 follow `ParentPhase` declaration order.
    pub(crate) parent_phase: u64,
    pub(crate) flags: u64,
}

impl RetainedChildWorkCensus {
    // These bits are independent observations. In particular, a Stored Reply or Suspended
    // lane alone never certifies the exact physical parent.
    pub(crate) const HOSTED_PRIMARY: u64 = 1 << 0;
    pub(crate) const LANE_NESTED: u64 = 1 << 1;
    pub(crate) const REPLY_STORED_ADMITTED: u64 = 1 << 2;
    pub(crate) const SCOPE_PRESENT: u64 = 1 << 3;
    pub(crate) const SCOPE_ROUTE_DISPATCH_MATCH: u64 = 1 << 4;
    pub(crate) const SCOPE_UNCONSUMED: u64 = 1 << 5;
    pub(crate) const PHYSICAL_HELD: u64 = 1 << 6;
    pub(crate) const CANONICAL_PENDING: u64 = 1 << 7;
    pub(crate) const CHILD_WORK_RETAINED: u64 = 1 << 8;
    pub(crate) const RESTORE_PENDING: u64 = 1 << 9;
    pub(crate) const PARENT_REPLY_MATCH: u64 = 1 << 10;
}

/// Read-only witness for a hosted primary temporarily parked by an entered nested child.
/// The exact native row and scope, rather than the diagnostic receive stack, supply identity.
/// A caller must recheck this witness after any worker preparation before admitting its Call.
pub(crate) unsafe fn transient_nested_parent(
    route: PeerRoute,
) -> Option<nt_component_suspension::TransientNestedParent<PeerRoute, LaneDispatchIdentity>> {
    let source = physical_source(route).ok()?;
    if source.kind != PhysicalSourceKind::Primary
        || !matches!(source.domain, PhysicalDomain::Hosted(_))
        || source.tcb != route.identity().executor
    {
        return None;
    }
    let dispatch = dispatch(route).ok()?;
    let reply = current_reply(route).ok()?;
    if reply == 0 { return None; }

    // A second row for this route fences its physical executor even when its old dispatch
    // differs. Do not infer one unique parent from the first matching slot alone.
    let mut parents = (&*core::ptr::addr_of!(PARENTS))
        .iter().flatten().filter(|parent| parent.route == route);
    let parent = parents.next()?;
    if parents.next().is_some()
        || parent.dispatch != dispatch
        || parent.reply != reply
        || parent.phase != ParentPhase::Parked
        || parent.child_work_retained
        || parent.physical.route() != route
        || !parent.physical.held()
        || !parent.physical.canonical_pending()
    {
        return None;
    }
    let scope = parent.scope.as_ref()?;
    let identity = scope.identity();
    let sequence = identity.sequence();
    if scope.is_consumed()
        || identity.route() != route
        || identity.dispatch() != dispatch
        || sequence == 0
        || lanes().phase(route.identity().lane).ok()?
            != nt_component_suspension::LanePhase::NestedExecution(sequence)
    {
        return None;
    }
    Some(nt_component_suspension::TransientNestedParent {
        route, dispatch, reply, scope_sequence: sequence, unique: true, parked: true,
        physical_held: true, canonical_pending: true,
    })
}

/// Snapshot the current route and its exact retained parent without changing eligibility or
/// taking ownership. Call only from the serialized ingress owner, as for the gate below.
pub(crate) unsafe fn retained_child_work_census(route: PeerRoute) -> RetainedChildWorkCensus {
    use nt_component_suspension::RetainedReplyKind;

    let current_dispatch = dispatch(route).ok();
    let current_reply = current_reply(route).ok();
    let mut flags = 0;
    if physical_source(route).ok().is_some_and(|source| {
        source.kind == PhysicalSourceKind::Primary
            && matches!(source.domain, PhysicalDomain::Hosted(_))
    }) {
        flags |= RetainedChildWorkCensus::HOSTED_PRIMARY;
    }
    if matches!(lanes().phase(route.identity().lane),
        Ok(nt_component_suspension::LanePhase::NestedExecution(_)))
    {
        flags |= RetainedChildWorkCensus::LANE_NESTED;
    }
    if current_reply.is_some_and(|reply| {
        owner().receiver.as_ref().is_some_and(|receiver| {
            receiver.retained_reply_owner(reply).is_some_and(|held| {
                held.kind == RetainedReplyKind::Stored
                    && held.route == Some(route) && held.admitted
            })
        })
    }) {
        flags |= RetainedChildWorkCensus::REPLY_STORED_ADMITTED;
    }

    let mut route_parent_count = 0;
    let mut exact_parent_count = 0;
    let mut first_exact_parent = None;
    for parent in (&*core::ptr::addr_of!(PARENTS)).iter().flatten() {
        if parent.route != route { continue; }
        route_parent_count += 1;
        if Some(parent.dispatch) != current_dispatch { continue; }
        exact_parent_count += 1;
        if first_exact_parent.is_none() { first_exact_parent = Some(parent); }
    }

    let mut parent_reply = 0;
    let mut parent_phase = 0;
    if let Some(parent) = first_exact_parent {
        parent_reply = parent.reply;
        parent_phase = parent.phase as u64 + 1;
        if let Some(scope) = parent.scope.as_ref() {
            flags |= RetainedChildWorkCensus::SCOPE_PRESENT;
            if scope.route() == route && Some(scope.dispatch()) == current_dispatch {
                flags |= RetainedChildWorkCensus::SCOPE_ROUTE_DISPATCH_MATCH;
            }
            if !scope.is_consumed() {
                flags |= RetainedChildWorkCensus::SCOPE_UNCONSUMED;
            }
        }
        if parent.physical.held() {
            flags |= RetainedChildWorkCensus::PHYSICAL_HELD;
        }
        if parent.physical.canonical_pending() {
            flags |= RetainedChildWorkCensus::CANONICAL_PENDING;
        }
        if parent.child_work_retained {
            flags |= RetainedChildWorkCensus::CHILD_WORK_RETAINED;
        }
        if parent.phase == ParentPhase::RestorePending {
            flags |= RetainedChildWorkCensus::RESTORE_PENDING;
        }
        if Some(parent.reply) == current_reply {
            flags |= RetainedChildWorkCensus::PARENT_REPLY_MATCH;
        }
    }
    RetainedChildWorkCensus {
        current_dispatch, current_reply, route_parent_count, exact_parent_count,
        parent_reply, parent_phase, flags,
    }
}

/// Scheduling hint from the durable physical parent, including while its backend pump is
/// temporarily taken for a child step. Final worker admission still validates its own route,
/// Reply, TCB and independent bank; this never authorizes reuse of the parent's Reply.
pub(crate) unsafe fn retained_child_work_divertible(route: PeerRoute) -> bool {
    use nt_component_suspension::{
        PrimaryChildWorkObservation, RetainedChildWorkParent, RetainedReplyKind,
    };
    let Ok(source) = physical_source(route) else { return false };
    if source.kind != PhysicalSourceKind::Primary
        || !matches!(source.domain, PhysicalDomain::Hosted(_))
    { return false; }
    let Ok(dispatch) = dispatch(route) else { return false };
    let Ok(reply) = current_reply(route) else { return false };
    let Ok(lane_phase) = lanes().phase(route.identity().lane) else { return false };
    let Some(receiver) = owner().receiver.as_ref() else { return false };
    let stored_admitted_reply = receiver.retained_reply_owner(reply).is_some_and(|held| {
        held.kind == RetainedReplyKind::Stored
            && held.route == Some(route) && held.admitted
    });
    let mut parents = (&*core::ptr::addr_of!(PARENTS)).iter().flatten().filter(|parent| {
        parent.route == route && parent.dispatch == dispatch
    });
    let Some(parent) = parents.next() else { return false };
    if parents.next().is_some() { return false; }
    let scope_matches = parent.scope.as_ref().is_some_and(|scope| {
        scope.route() == route && scope.dispatch() == dispatch && !scope.is_consumed()
    });
    nt_component_suspension::primary_child_work_divertible(
        PrimaryChildWorkObservation {
            route, dispatch: Some(dispatch), reply,
            scope_sequence: parent.scope.as_ref()
                .map_or(0, |scope| scope.identity().sequence()),
            lane_phase,
            physical_primary: scope_matches,
            stored_admitted_reply,
        },
        Some(RetainedChildWorkParent {
            route: parent.route, dispatch: parent.dispatch, reply: parent.reply,
            retained_child_work: parent.child_work_retained
                && parent.phase == ParentPhase::RestorePending,
            physical_held: parent.physical.held(),
            canonical_pending: parent.physical.canonical_pending(),
        }),
    )
}

/// A successful physical restore creates a one-use receive receipt. A no-effect refusal stays
/// retryable in the retained row; uncertain release stays quarantined there.
pub(crate) unsafe fn restore_child_work_parent(
    ticket: NestedRestoreTicket,
) -> Result<ChildWorkParentRestored, Error> {
    restore_pending_ticket(ticket)?;
    Ok(ChildWorkParentRestored { ticket })
}

/// A selected child may have made an uncertain effect. Revoke the exact parked parent's
/// restore eligibility before dropping the child-step certificate; the physical hold and Reply
/// remain in this row for diagnosis and later explicit reconciliation.
pub(crate) unsafe fn quarantine_child_work_parent(
    ticket: NestedRestoreTicket,
) -> Result<(), Error> {
    let parent = (&mut *core::ptr::addr_of_mut!(PARENTS))
        .get_mut(ticket.index).and_then(Option::as_mut).ok_or(Error::Admission)?;
    if !ticket_matches(ticket, parent) || parent.phase != ParentPhase::RestorePending
        || !parent.physical.held()
    {
        return Err(Error::Admission);
    }
    parent.phase = ParentPhase::Quarantined;
    Ok(())
}

unsafe fn retain_restore_refusal(handle: &Option<ParkedParentHandle>) {
    if let Some(ticket) = handle.as_ref() {
        if let Some(parent) = (&mut *core::ptr::addr_of_mut!(PARENTS))
            .get_mut(ticket.index).and_then(Option::as_mut)
        {
            if row_matches(ticket, parent) && parent.phase == ParentPhase::RestoreAttempt {
                parent.phase = if restore_refusal_is_retryable(parent) {
                    ParentPhase::RestorePending
                } else {
                    ParentPhase::Quarantined
                };
            }
        }
    }
}

/// Every existing nested restore caller enters through the durable owner, even when it cannot
/// itself schedule a later retry. The row outlives a dropped stack handle on refusal.
pub(crate) unsafe fn restore(handle: &mut Option<ParkedParentHandle>) -> Result<(), Error> {
    restore_or_retain(handle)
}

/// The exact unclaimed parent owner's retryable phase, without any state change.
unsafe fn pending_ticket_phase(ticket: NestedRestoreTicket) -> Option<ParentPhase> {
    let parent = (&*core::ptr::addr_of!(PARENTS)).get(ticket.index).and_then(Option::as_ref)?;
    if parent.claimed_receive.is_some() || !ticket_matches(ticket, parent) { return None; }
    match parent.phase {
        ParentPhase::RestorePending if restore_refusal_is_retryable(parent) => Some(parent.phase),
        // The service still owns the held parent. Retry changes nothing until that service
        // settles and hands the row back as RestorePending.
        ParentPhase::ServiceAwait if parent.physical.held() => Some(parent.phase),
        _ => None,
    }
}

/// Look up an exact retained refusal without transferring ownership or changing state.
/// Recycled slots, active restores, and quarantined effects are never pending tickets.
pub(crate) unsafe fn pending_ticket(ticket: NestedRestoreTicket) -> bool {
    pending_ticket_phase(ticket).is_some()
}

/// For an owner that may hand a restore to a later root turn, require an actual retryable
/// RestorePending row. A held ServiceAwait row is still pending but has no restore yet.
/// This observation grants no permission to enter a physical effect.
pub(crate) unsafe fn restore_ready_ticket(ticket: NestedRestoreTicket) -> bool {
    pending_ticket_phase(ticket) == Some(ParentPhase::RestorePending)
}

/// Diagnostic facts for one authenticated refused restore. Zero is reserved for an absent or
/// changed ticket; these values never grant permission to retry a physical effect.
fn pending_ticket_refusal_snapshot(
    ticket: NestedRestoreTicket, parent: Option<&Parent>,
) -> Option<[u64; 6]> {
    let parent = parent.filter(|parent| ticket_matches(ticket, parent))?;
    let phase = match parent.phase {
        ParentPhase::Acquiring => 1,
        ParentPhase::Parked => 2,
        ParentPhase::RestorePending => 3,
        ParentPhase::ServiceAwait => 4,
        ParentPhase::RestoreAttempt => 5,
        ParentPhase::AbortPending => 6,
        ParentPhase::AbortAttempt => 7,
        ParentPhase::Quarantined => 8,
        ParentPhase::ReceiveParentRestored => 9,
    };
    let restore_step = match parent.physical.restore_step() {
        Ok(RestoreStep::Canonical) => 1,
        Ok(RestoreStep::Projection) => 2,
        Ok(RestoreStep::ProjectionEntered) => 3,
        Ok(RestoreStep::Release) => 4,
        Ok(RestoreStep::UncertainRelease) => 5,
        Ok(RestoreStep::Finalize) => 6,
        Ok(RestoreStep::Done) => 7,
        Err(_) => 8,
    };
    Some([phase, restore_step, u64::from(parent.physical.held()),
        u64::from(parent.claimed_receive.is_some()),
        u64::from(parent.child_work_retained), u64::from(parent.root_queued)])
}

/// Sample the exact continuing service row and retained service census.
#[cold]
#[inline(never)]
pub(crate) unsafe fn print_file_wait_retainer_ticket(ticket: NestedRestoreTicket) {
    let row = (&*core::ptr::addr_of!(PARENTS))
        .get(ticket.index).and_then(Option::as_ref);
    let facts = pending_ticket_refusal_snapshot(ticket, row);
    let exact = row.filter(|_| facts.is_some());
    let identity = ticket.identity();
    let route = identity.route();
    let lane = identity.dispatch().lane();
    let service = crate::driver_launch::with_service_continuations(|services| [
        u64::from(services.awaiting(ticket)),
        u64::from(services.intercepted(ticket)),
        u64::from(services.drivable().any(|key| key == ticket)),
        u64::from(services.drivable_tails().any(|key| key == ticket)),
        u64::from(services.settled(ticket)),
    ]);
    // Match the refusal receipt's phase/restore/held/claimed/child/root-queued fields.
    for word in [ticket.index as u64, ticket.generation, route.badge(), route.endpoint(),
        route.identity().executor, u64::from(lane.index), lane.generation,
        identity.dispatch().epoch(), identity.sequence(), u64::from(exact.is_some()),
        exact.map_or(0, |row| row.reply),
        facts.map_or(0, |facts| facts[0]), facts.map_or(0, |facts| facts[1]),
        facts.map_or(0, |facts| facts[2]), facts.map_or(0, |facts| facts[3]),
        facts.map_or(0, |facts| facts[4]), facts.map_or(0, |facts| facts[5]),
        service[0], service[1], service[2], service[3], service[4]] {
        print_str(b"/"); crate::print_u64(word);
    }
}

/// A refused inner child restore can be ServiceAwait (no restore yet) or a retryable physical
/// stage. Name the exact row and stage before assigning the next root wake cause.
pub(crate) unsafe fn trace_pending_ticket_refusal(ticket: NestedRestoreTicket) {
    static COUNT: AtomicU64 = AtomicU64::new(0);
    let n = COUNT.fetch_add(1, Ordering::Relaxed) + 1;
    if n > 16 && !n.is_power_of_two() { return; }
    let row = (&*core::ptr::addr_of!(PARENTS))
        .get(ticket.index).and_then(Option::as_ref);
    let facts = pending_ticket_refusal_snapshot(ticket, row);
    let exact = row.filter(|_| facts.is_some());
    let service = crate::driver_launch::with_service_continuations(|services| [
        u64::from(services.awaiting(ticket)),
        u64::from(services.intercepted(ticket)),
        u64::from(services.drivable().any(|key| key == ticket)),
        u64::from(services.drivable_tails().any(|key| key == ticket)),
        u64::from(services.settled(ticket)),
    ]);
    print_str(b"[nested-ticket-refusal] n/index/gen/exact/route/dispatch/lane/gen/reply/phase/restore-step/held/claimed/child-work/root-queued/service-await/intercept/drive/tail/settled=");
    for word in [n, ticket.index as u64, ticket.generation,
        u64::from(exact.is_some()), exact.map_or(0, |row| row.route.badge()),
        exact.map_or(0, |row| row.dispatch.epoch()),
        exact.map_or(0, |row| u64::from(row.dispatch.lane().index)),
        exact.map_or(0, |row| row.dispatch.lane().generation),
        exact.map_or(0, |row| row.reply),
        facts.map_or(0, |facts| facts[0]), facts.map_or(0, |facts| facts[1]),
        facts.map_or(0, |facts| facts[2]), facts.map_or(0, |facts| facts[3]),
        facts.map_or(0, |facts| facts[4]), facts.map_or(0, |facts| facts[5]),
        service[0], service[1], service[2], service[3], service[4]] {
        crate::print_u64(word); print_str(b"/");
    }
    print_str(b"\n");
}

/// Exact retained autonomous parent. Ancestors may remain held while a newer scope
/// owns the leaf child; only the leaf predicate below grants a child retry.
pub(crate) unsafe fn retained_autonomous_parent(ticket: NestedRestoreTicket) -> bool {
    let Some(parent) = (&*core::ptr::addr_of!(PARENTS)).get(ticket.index).and_then(Option::as_ref)
    else { return false; };
    if !ticket_matches(ticket, parent) || !ordinary_row(parent) || parent.receive_child
        || parent.receive_restore.is_some() || parent.child_work_retained || parent.root_queued
        || !matches!(parent.phase, ParentPhase::Parked | ParentPhase::ServiceAwait)
        || !parent.physical.held() || !parent.physical.canonical_pending()
        || parent.physical.route() != parent.route || parent.reply == 0
    { return false; }
    parent.scope.as_ref().is_some_and(|scope| lanes().nested_restore_census(scope).scope_current)
}

pub(crate) unsafe fn held_autonomous_parent(ticket: NestedRestoreTicket) -> bool {
    if !retained_autonomous_parent(ticket) { return false; }
    (&*core::ptr::addr_of!(PARENTS))[ticket.index].as_ref().and_then(|parent| parent.scope.as_ref())
        .is_some_and(|scope| lanes().nested_restore_census(scope).newest_nested_execution.is_none())
}

/// Preserve the continuation owner's actual handle while fencing an unresolved child.
/// This transition never transfers the parent to ordinary root restore or releases it.
pub(crate) unsafe fn quarantine_held_autonomous_parent(handle: &ParkedParentHandle) -> Result<(), Error> {
    let ticket = handle.ticket();
    if !retained_autonomous_parent(ticket) { return Err(Error::Admission); }
    let parent = (&mut *core::ptr::addr_of_mut!(PARENTS))[ticket.index].as_mut().ok_or(Error::Admission)?;
    parent.phase = ParentPhase::Quarantined;
    Ok(())
}

/// Observational retained park failure selector. A physical acquire may be uncertain
/// before any canonical scope exists; such a row has no restore ticket to manufacture.
pub(crate) unsafe fn retained_autonomous_park_failure(
    route: PeerRoute, dispatch: LaneDispatchIdentity, reply: u64,
) -> Option<NestedRestoreTicket> {
    let mut matching = (&*core::ptr::addr_of!(PARENTS)).iter().enumerate().filter_map(|(index, row)| {
        let parent = row.as_ref()?;
        if parent.route != route || parent.dispatch != dispatch || parent.reply != reply
            || parent.phase != ParentPhase::Quarantined || !ordinary_row(parent) || parent.root_queued
        { return None; }
        let scope = parent.scope.as_ref()?;
        let ticket = NestedRestoreTicket { index, generation: parent.generation, identity: scope.identity() };
        (ticket_matches(ticket, parent) && !scope.is_consumed()).then_some(ticket)
    });
    let ticket = matching.next()?;
    matching.next().is_none().then_some(ticket)
}

/// Transfer the held autonomous parent only after its exact leaf child settled.
/// A pure refusal leaves the original move-only handle with its continuation.
pub(crate) unsafe fn finish_autonomous_service_await(
    handle: ParkedParentHandle,
) -> Result<NestedRestoreTicket, ParkedParentHandle> {
    let ticket = handle.ticket();
    if lanes().execution_busy() || !held_autonomous_parent(ticket) { return Err(handle); }
    let Some(parent) = (&mut *core::ptr::addr_of_mut!(PARENTS))[ticket.index].as_mut() else { return Err(handle); };
    if parent.phase != ParentPhase::ServiceAwait { return Err(handle); }
    parent.phase = ParentPhase::RestorePending;
    Ok(handle.into_ticket())
}

/// Keep a parked parent for a service continuation (#420). No physical effect: the row keeps
/// the Reply, scope and hold, and every restore is refused until [`finish_service_await`].
pub(crate) unsafe fn await_service(handle: &ParkedParentHandle) -> Result<(), Error> {
    let parent = (&mut *core::ptr::addr_of_mut!(PARENTS))
        .get_mut(handle.index).and_then(Option::as_mut).ok_or(Error::Admission)?;
    if !row_matches(handle, parent) || !ordinary_row(parent) || parent.receive_child
        || parent.phase != ParentPhase::Parked || !parent.physical.held()
    {
        return Err(Error::Admission);
    }
    parent.phase = ParentPhase::ServiceAwait;
    Ok(())
}

/// [`await_service`] for a service whose state is all in its kept row. The frames of this call
/// unwind, and the service may need a lane that an older parent holds (#1269), so no older parent
/// waits for this one.
pub(crate) unsafe fn await_kept_service(handle: &ParkedParentHandle) -> Result<(), Error> {
    await_service(handle)?;
    leave_restore_order(handle.ticket())
}

/// The service settled and its reply is stored: hand the row to the lane's owner, whose next
/// retry restores it. A row that no longer matches its held parent is fenced, never restored.
pub(crate) unsafe fn finish_service_await(
    handle: ParkedParentHandle,
) -> Result<NestedRestoreTicket, Error> {
    let ticket = handle.into_ticket();
    let parent = (&mut *core::ptr::addr_of_mut!(PARENTS))
        .get_mut(ticket.index).and_then(Option::as_mut).ok_or(Error::Admission)?;
    if !ticket_matches(ticket, parent) || parent.phase != ParentPhase::ServiceAwait {
        return Err(Error::Admission);
    }
    if !parent.physical.held() {
        parent.phase = ParentPhase::Quarantined;
        return Err(Error::Admission);
    }
    parent.phase = ParentPhase::RestorePending;
    Ok(ticket)
}

/// Match an already authenticated pump route and its Reply against this retained parent.
/// Callers must first resolve `PumpChannel` through `channel_route`; a bare Reply number is not
/// physical authority. This check neither transfers ownership nor enters a native operation.
pub(crate) unsafe fn ticket_matches_channel(
    ticket: NestedRestoreTicket,
    route: PeerRoute,
    reply: u64,
) -> bool {
    pending_ticket(ticket) && retained_ticket_matches_channel(ticket, route, reply)
}

/// A quarantined result still owns the exact parent and caller Reply, although it grants no
/// retry. Capture that ownership at the outer boundary without treating it as native authority.
pub(crate) unsafe fn retained_ticket_matches_channel(
    ticket: NestedRestoreTicket,
    route: PeerRoute,
    reply: u64,
) -> bool {
    if reply == 0 || ticket.identity.route() != route {
        return false;
    }
    let row = (&*core::ptr::addr_of!(PARENTS))
        .get(ticket.index).and_then(Option::as_ref);
    if row.is_none_or(|parent| {
        !matches!(parent.phase,
            ParentPhase::RestorePending | ParentPhase::ServiceAwait | ParentPhase::Quarantined)
            || !ticket_matches(ticket, parent) || parent.reply != reply
    }) {
        return false;
    }
    let lane = ticket.identity.dispatch().lane();
    let active = lanes();
    active.peer_route(lane).ok() == Some(Some(route))
        && active.active_dispatch_identity(lane).ok() == Some(Some(ticket.identity.dispatch()))
        && active.binding(lane).is_ok_and(|binding| {
            binding.executor_id == route.identity().executor
                && binding.receive_endpoint == route.endpoint()
                && binding.reply_object == reply
        })
}

/// Select one exact row for a bounded retry; the selector itself authorizes no native effect.
/// The ticket's holder keeps ownership of a refusal.
pub(crate) unsafe fn restore_pending_ticket(ticket: NestedRestoreTicket) -> Result<(), Error> {
    if !pending_ticket(ticket) { return Err(Error::Admission); }
    let mut handle = Some(ParkedParentHandle {
        index: ticket.index,
        generation: ticket.generation,
        identity: ticket.identity,
    });
    let restored = restore_or_retain(&mut handle);
    let _ = claim_refused(&mut handle);
    restored
}

/// Take explicit ownership of a refused restore (see the ownership rule on the handle).
pub(crate) fn claim_refused(handle: &mut Option<ParkedParentHandle>) -> Option<NestedRestoreTicket> {
    handle.take().map(ParkedParentHandle::into_ticket)
}

/// A copied newer-scope witness is diagnostic, never a restore ticket. Count all exact rows so
/// a duplicate cannot be mistaken for a unique owner. The census Reply is optional only for
/// the older receive-page caller, whose snapshot does not carry it.
fn newer_scope_owner_snapshot<'a>(
    rows: impl Iterator<Item = (usize, &'a Option<Parent>)>,
    lane: nt_component_suspension::LaneHandle, sequence: u64, reply: Option<u64>,
) -> (u64, Option<(usize, &'a Parent)>) {
    let mut count = 0u64;
    let mut selected = None;
    for (index, row) in rows {
        let Some(row) = row.as_ref() else { continue };
        let Some(scope) = row.scope.as_ref().map(NestedExecutionScope::identity) else { continue };
        if scope.sequence() != sequence || scope.dispatch().lane() != lane
            || reply.is_some_and(|reply| row.reply != reply)
            || row.route != scope.route() || row.dispatch != scope.dispatch()
            || !row.physical.held() || row.physical.route() != row.route
        { continue; }
        count = count.saturating_add(1);
        selected = (count == 1).then_some((index, row));
    }
    (count, selected)
}

fn trace_nested_restore_owner_in_rows<'a>(
    rows: impl Iterator<Item = (usize, &'a Option<Parent>)>,
    lane: nt_component_suspension::LaneHandle, sequence: u64, reply: Option<u64>,
) {
    use core::fmt::Write as _;
    let (count, selected) = newer_scope_owner_snapshot(rows, lane, sequence, reply);
    let mut record = nt_printf::record::RecordBuffer::<512>::new();
    if let Some((index, owner)) = selected {
        let _ = writeln!(record,
            "[receive-restore-owner] scope={sequence} lane={lane:?} expected-reply={reply:?} matches=1 row={index}/{} route={} dispatch-epoch={} reply={} phase={:?} root-queued={} child-work={} receive={} claimed={} source-ioctl={}",
            owner.generation, owner.route.badge(), owner.dispatch.epoch(), owner.reply,
            owner.phase, owner.root_queued, owner.child_work_retained, owner.receive_child,
            owner.claimed_receive.is_some(), owner.source_ioctl.is_some());
        sel4_rt::print_record(if record.overflowed() {
            b"[receive-restore-owner] record-overflow\n"
        } else { record.bytes() });
        if reply.is_some() {
            let ticket = NestedRestoreTicket { index, generation: owner.generation,
                identity: owner.scope.as_ref().expect("matched scope").identity() };
            let facts = pending_ticket_refusal_snapshot(ticket, Some(owner));
            let service = crate::driver_launch::with_service_continuations(|services| [
                u64::from(services.awaiting(ticket)),
                u64::from(services.intercepted(ticket)),
                u64::from(services.drivable().any(|key| key == ticket)),
                u64::from(services.drivable_tails().any(|key| key == ticket)),
                u64::from(services.settled(ticket)),
            ]);
            print_str(b"[receive-restore-owner-select] index/gen/phase/step/held/claimed/child/root-queued/service-await/intercept/drive/tail/settled=");
            for value in [index as u64, owner.generation,
                facts.map_or(0, |facts| facts[0]), facts.map_or(0, |facts| facts[1]),
                facts.map_or(0, |facts| facts[2]), facts.map_or(0, |facts| facts[3]),
                facts.map_or(0, |facts| facts[4]), facts.map_or(0, |facts| facts[5]),
                service[0], service[1], service[2], service[3], service[4]] {
                print_str(b"/"); crate::print_u64(value);
            }
            print_str(b"\n");
        }
    } else {
        let _ = writeln!(record,
            "[receive-restore-owner] scope={sequence} lane={lane:?} expected-reply={reply:?} matches={count} row={}",
            if count == 0 { "absent" } else { "ambiguous" });
        sel4_rt::print_record(if record.overflowed() {
            b"[receive-restore-owner] record-overflow\n"
        } else { record.bytes() });
    }
}

/// Name the live row behind a blocked older restore without driving either owner.
pub(crate) unsafe fn trace_nested_restore_owner(
    lane: nt_component_suspension::LaneHandle,
    sequence: u64,
) {
    trace_nested_restore_owner_in_rows((&*core::ptr::addr_of!(PARENTS)).iter().enumerate(),
        lane, sequence, None);
}

/// An ordinary row has no source-IOCTL or claimed Receive owner of its own.
fn ordinary_row(parent: &Parent) -> bool {
    parent.source_ioctl.is_none()
        && parent.claimed_receive.is_none()
}

/// The `Drop` half of the ownership rule. A row still parked, restored, or owned elsewhere is
/// left alone; only an ordinary refused or quarantined row becomes root-owned.
unsafe fn queue_dropped_refusal(ticket: NestedRestoreTicket) {
    let Some(parent) = (&mut *core::ptr::addr_of_mut!(PARENTS))
        .get_mut(ticket.index).and_then(Option::as_mut) else { return };
    if ticket_matches(ticket, parent) && ordinary_row(parent)
        && matches!(parent.phase, ParentPhase::RestorePending | ParentPhase::Quarantined)
    {
        parent.root_queued = true;
    }
}

/// Run at the root before any new admission: retry each root-owned no-effect refusal once.
/// A quarantined row stays fenced with every resource held and is never replayed.
pub(crate) unsafe fn drain_root_restore_queue() -> nt_component_suspension::RootRestoreDrain {
    use nt_component_suspension::QueuedRestoreState as State;
    if !(&*core::ptr::addr_of!(PARENTS)).iter().flatten().any(|parent| parent.root_queued) {
        return Default::default();
    }
    let queued: Vec<NestedRestoreTicket> = (&*core::ptr::addr_of!(PARENTS)).iter().enumerate()
        .filter_map(|(index, row)| {
            let parent = row.as_ref().filter(|parent| parent.root_queued)?;
            Some(NestedRestoreTicket {
                index,
                generation: parent.generation,
                identity: parent.scope.as_ref()?.identity(),
            })
        })
        .collect();
    nt_component_suspension::drain_root_restores(
        queued,
        |ticket| {
            let parent = (&*core::ptr::addr_of!(PARENTS)).get(ticket.index)
                .and_then(Option::as_ref);
            if parent.is_some_and(|parent| parent.phase == ParentPhase::Quarantined) {
                State::Quarantined
            } else if pending_ticket(ticket) {
                State::NoEffectRefusal
            } else {
                State::Busy
            }
        },
        |ticket| restore_pending_ticket(ticket).is_ok(),
    )
}
