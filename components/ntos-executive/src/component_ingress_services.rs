//! Retained autonomous services and asynchronous driver wait Replies.

use super::*;
use crate::{print_hex_u64, print_str};
use core::sync::atomic::{AtomicU64, Ordering};
use nt_component_suspension::ReplyBindingObservation;


#[derive(Clone, Copy, PartialEq)]
enum WaitPhase {
    Entering,
    Parked,
    ReplyEntered,
    Acknowledged,
    Resumed,
    CompletedAcknowledged,
    StoppedAcknowledged,
    Cancelled,
    Finished,
}

impl WaitPhase {
    fn blocks_new_call(self) -> bool {
        use nt_component_suspension::ServiceWaitOccupancy;
        let occupancy = match self {
            Self::Finished => ServiceWaitOccupancy::Retired,
            Self::CompletedAcknowledged => ServiceWaitOccupancy::ReplyAcknowledged,
            _ => ServiceWaitOccupancy::InFlight,
        };
        occupancy.blocks_new_call()
    }

    fn has_cancellable_call(self) -> bool {
        !matches!(self, Self::Finished | Self::CompletedAcknowledged)
    }
}
static SERVICE_WAIT_TOKENS: nt_component_suspension::ServiceWaitTokenIssuer =
    nt_component_suspension::ServiceWaitTokenIssuer::new();

/// The one issuer of component lane external tokens: service waits, retained services and
/// user-callback frames all push onto the same lane token stack, whose admission compares them.
pub(crate) fn next_service_wait_token() -> Result<u64, ()> {
    SERVICE_WAIT_TOKENS.issue().ok_or(())
}
#[derive(Clone, Copy, PartialEq)]
enum WaitKind {
    Ordinary,
    RetainedSemantic,
}
struct Wait {
    route: PeerRoute,
    dispatch: LaneDispatchIdentity,
    reply: u64,
    token: u64,
    phase: WaitPhase,
    completion: Option<ServiceCompletion>,
    kind: WaitKind,
    autonomous: bool,
    resume_retry_at: u64,
    semantic_retired: bool,
    /// A bounded root-owned receipt follows a wait admitted under a PnP START receive.
    nested_pnp_trace: bool,
    /// Follow early waits through the owner's transitions even when PnP START begins later.
    owner_trace: bool,
    park_caller: &'static core::panic::Location<'static>,
    enclosed_trace: bool,
    enclosed_wake_attempts: u64,
}

impl Wait {
    fn resume_eligible(&self) -> bool {
        self.kind == WaitKind::RetainedSemantic
            && self.autonomous
            && matches!(self.phase, WaitPhase::Acknowledged | WaitPhase::Resumed)
    }
}

#[derive(Clone, Copy)]
enum ServiceCompletion {
    Status(i32),
    SubjectAssign(i32),
    FileObjectDeviceName { status: i32, required: u64, file_id: u64 },
    FileObjectReferenceHandle { status: i32, pointer: u64, granted: u64, attributes: u64 },
    FileObjectRelatedDevice { status: i32, device: u64 },
    HostedForward {
        disposition: nt_io_manager::hosted_forward_progress::HostedForwardDispatchReply,
        token: u64,
    },
    QueryPath {
        status: i32,
        accepted: bool,
    },
    FileCreate(nt_io_manager::io_create_file_reply::IoCreateFileReply),
    Registry {
        status: i32,
        handle: u64,
        disposition: u64,
    },
    Directory { status: i32 },
    SectionCreate {
        status: i32,
        token: u64,
        handle: u64,
    },
    SectionMap { status: i32, base: u64, size: u64 },
    Win32kSectionMap { status: i32, map_token: u64, base: u64, size: u64 },
    GdiImage { status: i32, module: u64 },
}

impl ServiceCompletion {
    fn words(self) -> (u64, [u64; 4]) {
        match self {
            Self::Status(status) => (1, [status as u32 as u64, 0, 0, 0]),
            Self::SubjectAssign(status) => (4, [status as u32 as u64, 0, 0, 0]),
            Self::FileObjectDeviceName { status, required, file_id } =>
                (4, [status as u32 as u64, required, file_id, 0]),
            Self::FileObjectReferenceHandle { status, pointer, granted, attributes } =>
                (4, [status as u32 as u64, pointer, granted, attributes]),
            Self::FileObjectRelatedDevice { status, device } =>
                (4, [status as u32 as u64, device, 0, 0]),
            Self::HostedForward { disposition, token } => {
                let (status, kind) = disposition.words().expect("exact hosted forward disposition");
                (3, [status as u32 as u64, kind, token, 0])
            }
            Self::QueryPath { status, accepted } => {
                (2, [status as u32 as u64, u64::from(accepted), 0, 0])
            }
            Self::FileCreate(reply) => (4, reply.words().expect("terminal File create reply")),
            Self::Registry {
                status,
                handle,
                disposition,
            } => (4, [status as u32 as u64, handle, disposition, 0]),
            Self::Directory { status } => (4, [status as u32 as u64, 0, 0, 0]),
            Self::SectionCreate {
                status,
                token,
                handle,
            } => (4, [status as u32 as u64, token, handle, 0]),
            Self::SectionMap { status, base, size } =>
                (4, [status as u32 as u64, base, size, 0]),
            Self::Win32kSectionMap { status, map_token, base, size } =>
                (4, [status as u32 as u64, map_token, base, size]),
            Self::GdiImage { status, module } => {
                (2, [status as u32 as u64, if status == 0 { module } else { 0 }, 0, 0])
            }
        }
    }
}
static mut WAITS: Vec<Wait> = Vec::new();

/// Read-only evidence for a primary whose stored Reply is blocking ordinary File work.
/// The first exact row is descriptive only; this snapshot never admits a worker.
pub(crate) struct ServiceWaitCensus {
    pub(crate) route_rows: usize,
    pub(crate) exact_rows: usize,
    pub(crate) phase: u64,
    pub(crate) token: u64,
    pub(crate) external_top: u64,
    /// 0 absent, 1 retained, 2 observation unavailable.
    pub(crate) next_call: u64,
    /// 0 no, 1 yes, 2 observation unavailable.
    pub(crate) can_resume: u64,
    /// Zero means no lane is running; otherwise this is lane index plus one.
    pub(crate) running_lane: u64,
    pub(crate) flags: u64,
}

pub(crate) unsafe fn service_wait_census(
    route: PeerRoute, dispatch: Option<LaneDispatchIdentity>, reply: Option<u64>,
) -> ServiceWaitCensus {
    let mut route_rows = 0;
    let mut exact_rows = 0;
    let mut first = None;
    for wait in (&*core::ptr::addr_of!(WAITS)).iter() {
        if wait.route != route { continue; }
        route_rows += 1;
        if Some(wait.dispatch) != dispatch || Some(wait.reply) != reply { continue; }
        exact_rows += 1;
        if first.is_none() { first = Some(wait); }
    }
    let external_top = lanes().external_top(route.identity().lane).ok().flatten().unwrap_or(0);
    let next_call = next_message(route)
        .map(|message| u64::from(message.is_some())).unwrap_or(2);
    let running_lane = lanes().running()
        .map_or(0, |lane| u64::from(lane.index) + 1);
    let mut phase = 0;
    let mut token = 0;
    let mut flags = 0;
    if let Some(wait) = first {
        phase = match wait.phase {
            WaitPhase::Entering => 1, WaitPhase::Parked => 2,
            WaitPhase::ReplyEntered => 3, WaitPhase::Acknowledged => 4,
            WaitPhase::Resumed => 5, WaitPhase::CompletedAcknowledged => 6,
            WaitPhase::StoppedAcknowledged => 7, WaitPhase::Cancelled => 8,
            WaitPhase::Finished => 9,
        };
        token = wait.token;
        if wait.kind == WaitKind::RetainedSemantic { flags |= 1; }
        if wait.completion.is_some() { flags |= 2; }
        if wait.autonomous { flags |= 4; }
        if external_top == token { flags |= 8; }
    }
    let can_resume = if let Some(wait) = first {
        lanes().can_resume_external(route.identity().lane, wait.reply, wait.token)
            .map(u64::from).unwrap_or(2)
    } else { 2 };
    ServiceWaitCensus {
        route_rows, exact_rows, phase, token, external_top, next_call,
        can_resume, running_lane, flags,
    }
}

static NESTED_PNP_SERVICE_WAIT_ROWS: AtomicU64 = AtomicU64::new(0);
const NESTED_PNP_SERVICE_WAIT_LIMIT: u64 = 64;
static SERVICE_WAIT_PARKS: AtomicU64 = AtomicU64::new(0);

fn wait_phase_receipt(phase: WaitPhase) -> u64 {
    match phase {
        WaitPhase::Entering => 0, WaitPhase::Parked => 1,
        WaitPhase::ReplyEntered => 2, WaitPhase::Acknowledged => 3,
        WaitPhase::Resumed => 4, WaitPhase::CompletedAcknowledged => 5,
        WaitPhase::StoppedAcknowledged => 6, WaitPhase::Cancelled => 7,
        WaitPhase::Finished => 8,
    }
}

fn wait_completion_receipt(completion: Option<ServiceCompletion>) -> u64 {
    match completion {
        None => 0, Some(ServiceCompletion::Status(_)) => 1,
        Some(ServiceCompletion::SubjectAssign(_)) => 11,
        Some(ServiceCompletion::FileObjectDeviceName { .. }) => 12,
        Some(ServiceCompletion::FileObjectReferenceHandle { .. }) => 13,
        Some(ServiceCompletion::FileObjectRelatedDevice { .. }) => 14,
        Some(ServiceCompletion::HostedForward { .. }) => 2,
        Some(ServiceCompletion::QueryPath { .. }) => 3,
        Some(ServiceCompletion::FileCreate(_)) => 4,
        Some(ServiceCompletion::Registry { .. }) => 5,
        Some(ServiceCompletion::Directory { .. }) => 6,
        Some(ServiceCompletion::SectionCreate { .. }) => 7,
        Some(ServiceCompletion::SectionMap { .. }) => 8,
        Some(ServiceCompletion::Win32kSectionMap { .. }) => 10,
        Some(ServiceCompletion::GdiImage { .. }) => 9,
    }
}

/// Log only from the ledger's own transitions. This copied receipt cannot resume a wait.
fn trace_service_wait_owner(
    stage: &[u8], wait: &Wait, caller: Option<&core::panic::Location<'_>>,
) {
    if !wait.owner_trace { return; }
    print_str(b"[service-wait-owner] stage="); print_str(stage);
    print_str(b" route/executor/lane/generation/epoch/reply/token/phase/kind/completion=");
    for value in [wait.route.badge(), wait.route.identity().executor,
        u64::from(wait.dispatch.lane().index), wait.dispatch.lane().generation,
        wait.dispatch.epoch(), wait.reply, wait.token,
        wait_phase_receipt(wait.phase),
        u64::from(wait.kind == WaitKind::RetainedSemantic),
        wait_completion_receipt(wait.completion)] {
        print_str(b"/"); crate::print_u64(value);
    }
    if let Some(caller) = caller {
        print_str(b" caller="); print_str(caller.file().as_bytes());
        print_str(b":"); crate::print_u64(u64::from(caller.line()));
    }
    if wait.enclosed_trace {
        print_str(b" autonomous="); crate::print_u64(u64::from(wait.autonomous));
    }
    print_str(b"\n");
}

static ENCLOSED_TRANSFERS: AtomicU64 = AtomicU64::new(0);

/// Follow the exact parked wait after a nested File receive transfers its saved Reply.
/// This diagnostic never grants a resume or changes the wait's physical phase.
pub(crate) unsafe fn trace_enclosed_service_wait_transfer(
    route: PeerRoute, dispatch: LaneDispatchIdentity, reply: u64, token: u64,
) {
    let Some(wait) = wait_exact(route, dispatch, reply, token) else { return };
    if wait.enclosed_trace || wait.phase != WaitPhase::Parked { return; }
    let sample = ENCLOSED_TRANSFERS.fetch_add(1, Ordering::Relaxed) + 1;
    if sample > 64 && !sample.is_power_of_two() { return; }
    wait.enclosed_trace = true;
    wait.owner_trace = true;
    trace_service_wait_owner(b"enclosed-transfer", wait, Some(wait.park_caller));
}

/// An exact transferred row may receive a foreign or premature wake. Observe the proposed
/// identity before admission, then the result, without treating either receipt as authority.
unsafe fn trace_enclosed_wake_attempt(
    route: PeerRoute, dispatch: LaneDispatchIdentity, reply: u64, token: u64,
    completion: ServiceCompletion,
) -> bool {
    // Avoid a diagnostic scan on the normal wake path until a nested transfer occurs.
    if ENCLOSED_TRANSFERS.load(Ordering::Relaxed) == 0 { return false; }
    let waits = &mut *core::ptr::addr_of_mut!(WAITS);
    let mut exact = None;
    let mut foreign_route = None;
    let mut route_owner = None;
    let mut ambiguous_route = false;
    for (index, wait) in waits.iter().enumerate().filter(|(_, wait)| wait.enclosed_trace) {
        if wait.dispatch == dispatch && wait.reply == reply && wait.token == token {
            if wait.route == route {
                exact = Some(index);
                break;
            }
            foreign_route = Some(index);
        }
        if wait.route == route && wait.phase != WaitPhase::Finished {
            ambiguous_route |= route_owner.replace(index).is_some();
        }
    }
    // A route-only mismatch is useful only with an unambiguous live owner.
    let owner = exact.or(foreign_route).or(if ambiguous_route { None } else { route_owner });
    let Some(wait) = owner.and_then(|index| waits.get_mut(index)) else { return false };
    wait.enclosed_wake_attempts = wait.enclosed_wake_attempts.saturating_add(1);
    let sample = wait.enclosed_wake_attempts;
    if sample > 8 && !sample.is_power_of_two() { return false; }
    print_str(b"[enclosed-wake] stage=attempt sample/route/lane/gen/epoch/reply/token/phase/completion/asked-route/lane/gen/epoch/reply/token/asked-completion=");
    for value in [sample, wait.route.badge(), u64::from(wait.dispatch.lane().index),
        wait.dispatch.lane().generation, wait.dispatch.epoch(), wait.reply, wait.token,
        wait_phase_receipt(wait.phase), wait_completion_receipt(wait.completion),
        route.badge(), u64::from(dispatch.lane().index), dispatch.lane().generation, dispatch.epoch(),
        reply, token, wait_completion_receipt(Some(completion))] {
        print_str(b"/"); crate::print_u64(value);
    }
    print_str(b"\n");
    true
}

fn trace_enclosed_wake_result(
    route: PeerRoute, dispatch: LaneDispatchIdentity, reply: u64, token: u64,
    result: &Result<(), Error>,
) {
    print_str(b"[enclosed-wake] stage=result route/lane/gen/epoch/reply/token/ok/error=");
    for value in [route.badge(), u64::from(dispatch.lane().index),
        dispatch.lane().generation, dispatch.epoch(), reply, token,
        u64::from(result.is_ok()), result.as_ref().err().map_or(0, Error::diagnostic_code)] {
        print_str(b"/"); crate::print_u64(value);
    }
    print_str(b"\n");
}

/// Emit only at this wait owner's own transitions. The enclosed pump never reads WAITS
/// for diagnostic phase information or treats this copied receipt as Reply authority.
fn trace_nested_pnp_service_wait(stage: &[u8], wait: &Wait) {
    if !wait.nested_pnp_trace { return; }
    print_str(b"[nested-pnp-service-wait] stage="); print_str(stage);
    print_str(b" route/executor/lane/generation/epoch/reply/token=");
    for value in [wait.route.badge(), wait.route.identity().executor,
        u64::from(wait.dispatch.lane().index), wait.dispatch.lane().generation,
        wait.dispatch.epoch(), wait.reply, wait.token] {
        print_str(b"/"); crate::print_u64(value);
    }
    print_str(b" phase/kind/completion/autonomous/retry/retired=");
    for value in [wait_phase_receipt(wait.phase),
        u64::from(wait.kind == WaitKind::RetainedSemantic),
        wait_completion_receipt(wait.completion),
        u64::from(wait.autonomous), wait.resume_retry_at,
        u64::from(wait.semantic_retired)] {
        print_str(b"/"); crate::print_u64(value);
    }
    print_str(b"\n");
}

/// Read-only diagnostic for an exact retained forward Reply; no wait is claimed or resumed.
pub(crate) unsafe fn hosted_forward_wait_probe(
    route: PeerRoute, dispatch: LaneDispatchIdentity, reply: u64, token: u64,
) -> Option<(u64, u64, u64)> {
    let phase = (&*core::ptr::addr_of!(WAITS)).iter().find(|wait| {
        wait.route == route && wait.dispatch == dispatch
            && wait.reply == reply && wait.token == token
            && matches!(wait.completion, Some(ServiceCompletion::HostedForward { .. }))
    })?.phase;
    let phase = wait_phase_receipt(phase);
    let resumable = lanes().can_resume_external(route.identity().lane, reply, token)
        .map(u64::from).unwrap_or(2);
    let next_call = next_message(route).map(|message| u64::from(message.is_some()))
        .unwrap_or(2);
    Some((phase, resumable, next_call))
}

/// A value-only snapshot of the exact wait retained by a shared-page holder. The route must
/// still resolve to the same dispatch and Reply; a duplicate or stale row is not readiness.
pub(crate) struct ServiceWaitPageHolderWitness {
    pub(crate) phase: u64,
    pub(crate) exact_rows: u64,
    pub(crate) can_resume: Option<bool>,
    pub(crate) next_call: Option<bool>,
    pub(crate) readiness: nt_user_host::receive_page_progress::ServiceWaitReadiness,
    pub(crate) evidence: nt_user_host::receive_page_progress::ServiceWaitReadinessEvidence<
        PeerRoute, LaneDispatchIdentity,
    >,
}

pub(crate) unsafe fn service_wait_page_holder_witness(
    route: PeerRoute, expected_dispatch: LaneDispatchIdentity, reply: u64, token: u64,
) -> ServiceWaitPageHolderWitness {
    use nt_user_host::receive_page_progress::{
        ServiceWaitReadinessEvidence as Evidence, ServiceWaitReadinessIdentity as Identity,
    };
    let expected = Identity { route, dispatch: expected_dispatch, reply, token };
    let mut exact = (&*core::ptr::addr_of!(WAITS)).iter().filter(|wait| {
        wait.route == route && wait.dispatch == expected_dispatch
            && wait.reply == reply && wait.token == token
    });
    let first = exact.next();
    let duplicate = exact.next().is_some();
    let exact_rows = u64::from(first.is_some()) + u64::from(duplicate);
    let phase = first.map_or(9, |wait| wait_phase_receipt(wait.phase));
    let observed = match (dispatch(route), current_reply(route)) {
        (Ok(current_dispatch), Ok(current_reply))
            if current_dispatch != expected_dispatch || current_reply != reply =>
                Ok(Some(Identity { route, dispatch: current_dispatch, reply: current_reply, token })),
        (Ok(_), Ok(_)) if !duplicate && first.is_some() => Ok(Some(expected)),
        _ => Err(()),
    };
    let exact_owner = observed == Ok(Some(expected));
    let acknowledged = exact_owner.then(|| first.map(|wait| wait.phase == WaitPhase::Acknowledged))
        .flatten();
    let can_resume = exact_owner.then(|| {
        lanes().can_resume_external(route.identity().lane, reply, token).ok()
    }).flatten();
    let next_call = exact_owner.then(|| next_message(route).ok().map(|message| message.is_some()))
        .flatten();
    let evidence = Evidence { expected, observed, acknowledged, can_resume, next_call };
    let readiness = evidence.classify();
    ServiceWaitPageHolderWitness { phase, exact_rows, can_resume, next_call, readiness, evidence }
}

unsafe fn wait_exact(
    route: PeerRoute,
    dispatch: LaneDispatchIdentity,
    reply: u64,
    token: u64,
) -> Option<&'static mut Wait> {
    (&mut *core::ptr::addr_of_mut!(WAITS))
        .iter_mut()
        .find(|wait| {
            wait.route == route
                && wait.dispatch == dispatch
                && wait.reply == reply
                && wait.token == token
        })
}

#[track_caller]
pub(crate) unsafe fn park_service(route: PeerRoute, token: u64) -> Result<(), Error> {
    park(route, token, WaitKind::Ordinary)
}

#[track_caller]
pub(crate) unsafe fn park_retained_service(route: PeerRoute, token: u64) -> Result<(), Error> {
    park(route, token, WaitKind::RetainedSemantic)
}

fn service_source_supported(kind: PhysicalSourceKind) -> bool {
    matches!(
        kind,
        PhysicalSourceKind::Primary
            | PhysicalSourceKind::DispatchWorker { ordinal: 1.. }
            | PhysicalSourceKind::SystemThread { .. }
    )
}

#[track_caller]
unsafe fn park(route: PeerRoute, token: u64, kind: WaitKind) -> Result<(), Error> {
    let source = physical_source(route).map_err(|error| {
        print_str(b"[retained-park] physical source lookup failed\n");
        error
    })?;
    if !service_source_supported(source.kind) {
        print_str(b"[retained-park] unsupported physical source kind\n");
        return Err(Error::Protocol);
    }
    let dispatch = dispatch(route).map_err(|error| {
        print_str(b"[retained-park] dispatch lookup failed\n");
        error
    })?;
    let reply = current_reply(route).map_err(|error| {
        print_str(b"[retained-park] current reply lookup failed\n");
        error
    })?;
    let autonomous = matches!(source.kind, PhysicalSourceKind::SystemThread { .. });
    let selected_pnp = crate::spawn_hosts::active_pnp_start_receive();
    let nested_pnp_trace = selected_pnp
        && NESTED_PNP_SERVICE_WAIT_ROWS.fetch_update(Ordering::AcqRel, Ordering::Acquire,
            |used| (used < NESTED_PNP_SERVICE_WAIT_LIMIT).then_some(used + 1)).is_ok();
    let waits = &mut *core::ptr::addr_of_mut!(WAITS);
    if token == 0 {
        print_str(b"[retained-park] zero token\n");
        return Err(Error::Admission);
    }
    if let Some(row) = waits.iter().find(|row| {
        row.route == route && row.phase.blocks_new_call()
    }) {
        print_str(b"[retained-park] existing route wait token=0x");
        print_hex_u64(token);
        print_str(b" prior=0x");
        print_hex_u64(row.token);
        print_str(b" phase=");
        print_str(match row.phase {
            WaitPhase::Entering => b"entering",
            WaitPhase::Parked => b"parked",
            WaitPhase::ReplyEntered => b"reply-entered",
            WaitPhase::Acknowledged => b"acknowledged",
            WaitPhase::Resumed => b"resumed",
            WaitPhase::CompletedAcknowledged => b"completed-acknowledged",
            WaitPhase::StoppedAcknowledged => b"stopped-acknowledged",
            WaitPhase::Cancelled => b"cancelled",
            WaitPhase::Finished => b"finished",
        });
        print_str(b" same-dispatch=");
        crate::print_u64(u64::from(row.dispatch == dispatch));
        print_str(b"\n");
        return Err(Error::Admission);
    }
    let index = if let Some(index) = waits
        .iter()
        .position(|row| row.phase == WaitPhase::Finished)
    {
        index
    } else {
        let _durable = crate::allocator::enter_durable();
        waits.try_reserve(1).map_err(|_| {
            print_str(b"[retained-park] wait capacity failed\n");
            Error::Capacity
        })?;
        waits.push(Wait {
            route,
            dispatch,
            reply,
            token,
            phase: WaitPhase::Entering,
            completion: None,
            kind,
            autonomous,
            resume_retry_at: 0,
            semantic_retired: false,
            nested_pnp_trace,
            owner_trace: false,
            park_caller: core::panic::Location::caller(),
            enclosed_trace: false,
            enclosed_wake_attempts: 0,
        });
        waits.len() - 1
    };
    waits[index] = Wait {
        route,
        dispatch,
        reply,
        token,
        phase: WaitPhase::Entering,
        completion: None,
        kind,
        autonomous,
        resume_retry_at: 0,
        semantic_retired: false,
        nested_pnp_trace,
        owner_trace: false,
        park_caller: core::panic::Location::caller(),
        enclosed_trace: false,
        enclosed_wake_attempts: 0,
    };
    if lanes()
        .suspend_running(route.identity().lane, reply, token)
        .is_err()
    {
        print_str(b"[retained-park] lane suspend failed token=0x");
        print_hex_u64(token);
        print_str(b"\n");
        // Lane admission has no native effect and preserves its prior phase on failure.
        waits[index].phase = WaitPhase::Finished;
        return Err(Error::Admission);
    }
    waits[index].phase = WaitPhase::Parked;
    let ordinal = SERVICE_WAIT_PARKS.fetch_add(1, Ordering::Relaxed).saturating_add(1);
    waits[index].owner_trace = nt_user_host::service_wait_trace::trace_service_wait_lifecycle(
        ordinal, selected_pnp, false, crate::DEBUG_TRACE,
    );
    trace_service_wait_owner(
        b"parked", &waits[index], Some(core::panic::Location::caller()),
    );
    trace_nested_pnp_service_wait(b"parked", &waits[index]);
    Ok(())
}

pub(crate) unsafe fn wake_service(
    route: PeerRoute,
    dispatch: LaneDispatchIdentity,
    reply: u64,
    token: u64,
    status: i32,
) -> Result<(), Error> {
    wake_with_completion(
        route,
        dispatch,
        reply,
        token,
        ServiceCompletion::Status(status),
    )
}

/// One checked physical Reply on the root turn that will restore this wait's page.
pub(crate) struct PreparedServiceReply {
    route: PeerRoute,
    dispatch: LaneDispatchIdentity,
    reply: u64,
    token: u64,
}

/// Query before taking the singleton page. The caller must consume this in the same root
/// turn, without entering another provider, changing the Reply or admitting another wait.
pub(crate) unsafe fn prepare_direct_service_reply(
    route: PeerRoute,
    dispatch: LaneDispatchIdentity,
    reply: u64,
    token: u64,
) -> Option<PreparedServiceReply> {
    if parked_service_wait_identity(route, dispatch).ok()? != Some((reply, token)) {
        return None;
    }
    let _saved = crate::ipc_message::SavedMessageBuffer::capture();
    if crate::spawn_hosts::query_component_reply_binding(route.identity().executor, reply).ok()?
        != ReplyBindingObservation::BoundToTarget
    {
        return None;
    }
    Some(PreparedServiceReply { route, dispatch, reply, token })
}

pub(crate) unsafe fn wake_prepared_service(
    prepared: PreparedServiceReply,
    status: i32,
) -> Result<(), Error> {
    let result = wake_service_inner(
        prepared.route, prepared.dispatch, prepared.reply, prepared.token,
        ServiceCompletion::Status(status), Some(prepared),
    );
    if result.is_err() {
        crate::spawn_hosts::PUMP_REPLY_ERRORS.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
    }
    result
}

pub(crate) unsafe fn wake_win32k_subject_assign_service(
    route: PeerRoute,
    dispatch: LaneDispatchIdentity,
    reply: u64,
    token: u64,
    status: i32,
) -> Result<(), Error> {
    wake_with_completion(
        route,
        dispatch,
        reply,
        token,
        ServiceCompletion::SubjectAssign(status),
    )
}

pub(crate) unsafe fn wake_file_object_device_name_service(
    route: PeerRoute,
    dispatch: LaneDispatchIdentity,
    reply: u64,
    token: u64,
    status: i32,
    required: u64,
    file_id: u64,
) -> Result<(), Error> {
    wake_with_completion(route, dispatch, reply, token,
        ServiceCompletion::FileObjectDeviceName { status, required, file_id })
}

pub(crate) unsafe fn wake_file_object_reference_handle_service(
    route: PeerRoute,
    dispatch: LaneDispatchIdentity,
    reply: u64,
    token: u64,
    status: i32,
    pointer: u64,
    granted: u64,
    attributes: u64,
) -> Result<(), Error> {
    wake_with_completion(route, dispatch, reply, token,
        ServiceCompletion::FileObjectReferenceHandle { status, pointer, granted, attributes })
}

pub(crate) unsafe fn wake_file_object_related_device_service(
    route: PeerRoute,
    dispatch: LaneDispatchIdentity,
    reply: u64,
    token: u64,
    status: i32,
    device: u64,
) -> Result<(), Error> {
    wake_with_completion(route, dispatch, reply, token,
        ServiceCompletion::FileObjectRelatedDevice { status, device })
}

pub(crate) unsafe fn wake_registry_service(
    route: PeerRoute,
    dispatch: LaneDispatchIdentity,
    reply: u64,
    token: u64,
    status: i32,
    handle: u64,
    disposition: u64,
) -> Result<(), Error> {
    wake_with_completion(
        route,
        dispatch,
        reply,
        token,
        ServiceCompletion::Registry {
            status,
            handle,
            disposition,
        },
    )
}

pub(crate) unsafe fn wake_section_create_service(
    route: PeerRoute,
    dispatch: LaneDispatchIdentity,
    reply: u64,
    token: u64,
    status: i32,
    handle: u64,
) -> Result<(), Error> {
    wake_with_completion(
        route,
        dispatch,
        reply,
        token,
        ServiceCompletion::SectionCreate {
            status,
            token: if status == 0 { token } else { 0 },
            handle: if status == 0 { handle } else { 0 },
        },
    )
}

pub(crate) unsafe fn wake_section_map_service(
    route: PeerRoute, dispatch: LaneDispatchIdentity, reply: u64, token: u64,
    status: i32, base: u64, size: u64,
) -> Result<(), Error> {
    wake_with_completion(route, dispatch, reply, token,
        ServiceCompletion::SectionMap {
            status, base: if status == 0 { base } else { 0 },
            size: if status == 0 { size } else { 0 },
        })
}

pub(crate) unsafe fn wake_win32k_section_map_service(
    route: PeerRoute, dispatch: LaneDispatchIdentity, reply: u64, token: u64,
    status: i32, map_token: u64, base: u64, size: u64,
) -> Result<(), Error> {
    wake_with_completion(route, dispatch, reply, token,
        ServiceCompletion::Win32kSectionMap {
            status,
            map_token: if status == 0 { map_token } else { 0 },
            base: if status == 0 { base } else { 0 },
            size: if status == 0 { size } else { 0 },
        })
}

pub(crate) unsafe fn wake_gdi_image_service(
    route: PeerRoute,
    dispatch: LaneDispatchIdentity,
    reply: u64,
    token: u64,
    status: i32,
    module: u64,
) -> Result<(), Error> {
    print_str(b"[gdi-image-service] wake-attempt route/lane/epoch/reply/token/status/module=");
    for value in [route.badge(), u64::from(dispatch.lane().index), dispatch.epoch(),
        reply, token, status as u32 as u64, module] {
        print_str(b"/"); print_hex_u64(value);
    }
    print_str(b"\n");
    wake_with_completion(
        route, dispatch, reply, token,
        ServiceCompletion::GdiImage { status, module },
    )
}

pub(crate) unsafe fn wake_directory_service(
    route: PeerRoute,
    dispatch: LaneDispatchIdentity,
    reply: u64,
    token: u64,
    status: i32,
) -> Result<(), Error> {
    wake_with_completion(
        route,
        dispatch,
        reply,
        token,
        ServiceCompletion::Directory { status },
    )
}

/// Only Parked proves that a retained Reply has not entered its native send.
pub(crate) unsafe fn retained_service_reply_not_entered(
    route: PeerRoute,
    dispatch: LaneDispatchIdentity,
    reply: u64,
    token: u64,
) -> Result<bool, Error> {
    let wait = (&*core::ptr::addr_of!(WAITS))
        .iter()
        .find(|wait| {
            wait.kind == WaitKind::RetainedSemantic
                && wait.route == route
                && wait.dispatch == dispatch
                && wait.reply == reply
                && wait.token == token
        })
        .ok_or(Error::Admission)?;
    Ok(wait.phase == WaitPhase::Parked)
}

/// Read the exact retained Reply's physical ownership for a nested effect snapshot. A
/// ReplyEntered wait was marked before native send, so it is acknowledged only when the
/// stored Reply itself reports ACK. Entering and cancellation are not owned waits.
pub(crate) unsafe fn retained_service_reply_owned_phase(
    route: PeerRoute,
    dispatch: LaneDispatchIdentity,
    reply: u64,
    token: u64,
) -> Result<nt_component_suspension::NestedRetainedReplyPhase, Error> {
    use nt_component_suspension::NestedRetainedReplyPhase as Owned;
    let wait = (&*core::ptr::addr_of!(WAITS)).iter().find(|row|
        row.kind == WaitKind::RetainedSemantic && row.route == route
            && row.dispatch == dispatch && row.reply == reply && row.token == token
    ).ok_or(Error::Admission)?;
    match wait.phase {
        WaitPhase::Parked => Ok(Owned::Parked),
        WaitPhase::ReplyEntered => {
            let acknowledged = owner().receiver.as_ref().expect("ready receiver")
                .stored_reply_acknowledged(route, dispatch, reply)
                .map_err(|_| Error::Retirement)?;
            Ok(if acknowledged { Owned::Acknowledged } else { Owned::ReplyEntered })
        }
        WaitPhase::Acknowledged | WaitPhase::Resumed | WaitPhase::CompletedAcknowledged
        | WaitPhase::StoppedAcknowledged | WaitPhase::Finished => Ok(Owned::Acknowledged),
        WaitPhase::Entering | WaitPhase::Cancelled => Err(Error::Admission),
    }
}

pub(crate) unsafe fn wake_hosted_forward_service(
    route: PeerRoute,
    dispatch: LaneDispatchIdentity,
    reply: u64,
    token: u64,
    disposition: nt_io_manager::hosted_forward_progress::HostedForwardDispatchReply,
) -> Result<(), Error> {
    wake_with_completion(route, dispatch, reply, token,
        ServiceCompletion::HostedForward { disposition, token })
}

pub(crate) unsafe fn wake_query_path_service(
    route: PeerRoute,
    dispatch: LaneDispatchIdentity,
    reply: u64,
    token: u64,
    status: i32,
) -> Result<(), Error> {
    wake_with_completion(
        route,
        dispatch,
        reply,
        token,
        ServiceCompletion::QueryPath {
            status,
            accepted: true,
        },
    )
}

pub(crate) unsafe fn wake_query_path_rejected_service(
    route: PeerRoute,
    dispatch: LaneDispatchIdentity,
    reply: u64,
    token: u64,
    status: i32,
) -> Result<(), Error> {
    wake_with_completion(
        route,
        dispatch,
        reply,
        token,
        ServiceCompletion::QueryPath {
            status,
            accepted: false,
        },
    )
}

pub(crate) unsafe fn wake_file_create_service(
    route: PeerRoute,
    dispatch: LaneDispatchIdentity,
    reply: u64,
    token: u64,
    completion: nt_io_manager::io_create_file_reply::IoCreateFileReply,
) -> Result<(), Error> {
    if completion.words().is_err() {
        return Err(Error::Protocol);
    }
    wake_with_completion(
        route,
        dispatch,
        reply,
        token,
        ServiceCompletion::FileCreate(completion),
    )
}

/// Observe exact Reply acknowledgement without changing wait phases or performing a send.
pub(crate) unsafe fn retained_service_reply_acknowledged(
    route: PeerRoute,
    dispatch: LaneDispatchIdentity,
    reply: u64,
    token: u64,
) -> Result<bool, Error> {
    let wait = (&*core::ptr::addr_of!(WAITS)).iter().find(|row| {
        row.kind == WaitKind::RetainedSemantic && row.route == route
            && row.dispatch == dispatch && row.reply == reply && row.token == token
    }).ok_or(Error::Admission)?;
    match wait.phase {
        WaitPhase::Acknowledged | WaitPhase::Resumed | WaitPhase::CompletedAcknowledged
        | WaitPhase::StoppedAcknowledged | WaitPhase::Finished => Ok(true),
        WaitPhase::ReplyEntered => owner()
            .receiver.as_ref().expect("ready receiver")
            .stored_reply_acknowledged(route, dispatch, reply)
            .map_err(|_| Error::Retirement),
        _ => Ok(false),
    }
}

/// A send may have consumed the physical Reply even if its wrapper returned an error.
/// Reconcile from the retained Call's acknowledgement bit; never invoke the Reply again.
pub(crate) unsafe fn reconcile_retained_service_reply(
    route: PeerRoute,
    dispatch: LaneDispatchIdentity,
    reply: u64,
    token: u64,
) -> Result<bool, Error> {
    let wait = (&*core::ptr::addr_of!(WAITS))
        .iter()
        .find(|row| {
            row.kind == WaitKind::RetainedSemantic
                && row.route == route
                && row.dispatch == dispatch
                && row.reply == reply
                && row.token == token
        })
        .ok_or(Error::Admission)?;
    let phase = wait.phase;
    match phase {
        WaitPhase::Acknowledged
        | WaitPhase::Resumed
        | WaitPhase::CompletedAcknowledged
        | WaitPhase::StoppedAcknowledged
        | WaitPhase::Finished => {
            return Ok(true);
        }
        WaitPhase::ReplyEntered => {}
        _ => return Ok(false),
    }
    let acknowledged = owner()
        .receiver
        .as_ref()
        .expect("ready receiver")
        .stored_reply_acknowledged(route, dispatch, reply)
        .map_err(|_| Error::Retirement)?;
    if acknowledged {
        let wait = wait_exact(route, dispatch, reply, token).ok_or(Error::Retirement)?;
        if wait.phase != WaitPhase::ReplyEntered {
            return Err(Error::Retirement);
        }
        wait.phase = WaitPhase::Acknowledged;
        wait.resume_retry_at = crate::monotonic_time_100ns();
        trace_service_wait_owner(b"reconciled-acknowledged", wait, None);
    }
    Ok(acknowledged)
}

/// The exact source continuation arrived after a Pending Reply. This causal observation can
/// resolve an uncertain native send without invoking the Reply again. The caller must first
/// authenticate the source TCB and retained source IRP for this dispatch.
pub(crate) unsafe fn acknowledge_hosted_forward_source_continuation(
    route: PeerRoute,
    dispatch: LaneDispatchIdentity,
    reply: u64,
    token: u64,
) -> Result<(), Error> {
    let wait = wait_exact(route, dispatch, reply, token).ok_or(Error::Admission)?;
    if wait.kind != WaitKind::RetainedSemantic {
        return Err(Error::Admission);
    }
    match (wait.phase, wait.completion) {
        (WaitPhase::Acknowledged | WaitPhase::Resumed | WaitPhase::CompletedAcknowledged
            | WaitPhase::StoppedAcknowledged | WaitPhase::Finished,
            Some(ServiceCompletion::HostedForward {
            disposition: nt_io_manager::hosted_forward_progress::HostedForwardDispatchReply::Pending,
            token: completion_token,
        })) if completion_token == token => return Ok(()),
        (WaitPhase::ReplyEntered, Some(ServiceCompletion::HostedForward {
            disposition: nt_io_manager::hosted_forward_progress::HostedForwardDispatchReply::Pending,
            token: completion_token,
        })) if completion_token == token => {},
        _ => return Err(Error::Admission),
    }
    let owner = owner();
    owner.receiver.as_mut().expect("ready receiver")
        .acknowledge_parked_stored_from_source_continuation(
            route, dispatch, reply, token, lanes(),
            owner.peers.as_ref().expect("ready peers"),
        )
        .map_err(|_| Error::Retirement)?;
    let wait = wait_exact(route, dispatch, reply, token).ok_or(Error::Retirement)?;
    if wait.phase != WaitPhase::ReplyEntered {
        return Err(Error::Retirement);
    }
    wait.phase = WaitPhase::Acknowledged;
    wait.resume_retry_at = crate::monotonic_time_100ns();
    trace_service_wait_owner(b"source-acknowledged", wait, None);
    Ok(())
}

unsafe fn wake_with_completion(
    route: PeerRoute,
    dispatch: LaneDispatchIdentity,
    reply: u64,
    token: u64,
    completion: ServiceCompletion,
) -> Result<(), Error> {
    let result = wake_service_inner(route, dispatch, reply, token, completion, None);
    if result.is_err() {
        crate::spawn_hosts::PUMP_REPLY_ERRORS.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
    }
    result
}

unsafe fn wake_service_inner(
    route: PeerRoute,
    dispatch: LaneDispatchIdentity,
    reply: u64,
    token: u64,
    completion: ServiceCompletion,
    prepared: Option<PreparedServiceReply>,
) -> Result<(), Error> {
    let traced = trace_enclosed_wake_attempt(route, dispatch, reply, token, completion);
    let result = wake_service_inner_impl(route, dispatch, reply, token, completion, prepared);
    if traced { trace_enclosed_wake_result(route, dispatch, reply, token, &result); }
    result
}

unsafe fn wake_service_inner_impl(
    route: PeerRoute,
    dispatch: LaneDispatchIdentity,
    reply: u64,
    token: u64,
    completion: ServiceCompletion,
    prepared: Option<PreparedServiceReply>,
) -> Result<(), Error> {
    if self::dispatch(route)? != dispatch || current_reply(route)? != reply {
        return Err(Error::Admission);
    }
    {
        let wait = wait_exact(route, dispatch, reply, token).ok_or(Error::Admission)?;
        if wait.phase != WaitPhase::Parked {
            return Err(Error::Admission);
        }
        wait.completion = Some(completion);
        wait.phase = WaitPhase::ReplyEntered;
        trace_service_wait_owner(b"reply-entered", wait, None);
        trace_nested_pnp_service_wait(b"reply-entered", wait);
    }
    let (info, [m0, m1, m2, m3]) = completion.words();
    if let ServiceCompletion::GdiImage { status, module } = completion {
        print_str(b"[gdi-image-service] reply-enter route/lane/epoch/reply/token/status/module/info/word1=");
        for value in [route.badge(), u64::from(dispatch.lane().index), dispatch.epoch(),
            reply, token, status as u32 as u64, module, info, m1] {
            print_str(b"/"); print_hex_u64(value);
        }
        print_str(b"\n");
    }
    let owner = owner();
    let _saved = crate::ipc_message::SavedMessageBuffer::capture();
    let result = owner
        .receiver
        .as_mut()
        .expect("ready receiver")
        .reply_parked_stored(
            route,
            dispatch,
            token,
            lanes(),
            owner.peers.as_ref().expect("ready peers"),
            |tcb, cap| match prepared {
                Some(proof) if proof.route == route && proof.dispatch == dispatch
                    && proof.reply == cap && proof.token == token
                    && tcb == proof.route.identity().executor =>
                    Ok(ReplyBindingObservation::BoundToTarget),
                Some(_) => Err(Error::Admission),
                None => crate::spawn_hosts::query_component_reply_binding(tcb, cap)
                    .map_err(|_| Error::Reply),
            },
            |reply| {
                if crate::reply_on(reply, info, m0, m1, m2, m3) == 0 {
                    IngressReplyObservation::Acknowledged
                } else {
                    IngressReplyObservation::Indeterminate
                }
            },
        );
    if matches!(completion, ServiceCompletion::GdiImage { .. }) {
        print_str(b"[gdi-image-service] reply-result reply/token/acknowledged=");
        for value in [reply, token,
            u64::from(matches!(result, Ok(IngressReplyObservation::Acknowledged)))] {
            print_str(b"/"); print_hex_u64(value);
        }
        print_str(b"\n");
    }
    if !matches!(result, Ok(IngressReplyObservation::Acknowledged)) {
        if let Some(wait) = wait_exact(route, dispatch, reply, token) {
            // Preserve the remaining owner transitions after this exceptional Reply result.
            wait.owner_trace = true;
            trace_service_wait_owner(b"reply-unacknowledged", wait, None);
        }
        return Err(Error::Reply);
    }
    let wait = wait_exact(route, dispatch, reply, token).ok_or(Error::Retirement)?;
    if wait.phase != WaitPhase::ReplyEntered {
        return Err(Error::Retirement);
    }
    wait.phase = WaitPhase::Acknowledged;
    wait.resume_retry_at = crate::monotonic_time_100ns();
    trace_service_wait_owner(b"acknowledged", wait, None);
    trace_nested_pnp_service_wait(b"acknowledged", wait);
    Ok(())
}

/// Complete one acknowledged autonomous semantic service by its retained route and token.
/// A busy lane remains owned and is retried by the normal timer source.
pub(crate) unsafe fn resume_acknowledged_retained_services() -> Result<bool, Error> {
    let Some((route, now)) = nt_time::first_due(
        (&*core::ptr::addr_of!(WAITS)).iter().map(|wait| {
            (wait.resume_eligible().then_some(wait.resume_retry_at), wait.route)
        }),
        crate::monotonic_time_100ns,
    ) else {
        return Ok(false);
    };
    match resume_service(route) {
        Ok(true) => return Ok(true),
        Ok(false) => {}
        Err(error) => {
            // The external token is already retired. Retain the acknowledged Call and retry
            // only its physical completion after the query becomes available.
            if !(&*core::ptr::addr_of!(WAITS)).iter().any(|wait| {
                wait.resume_eligible()
                    && wait.route == route
                    && wait.phase == WaitPhase::Resumed
            }) {
                return Err(error);
            }
        }
    }
    let wait = (&mut *core::ptr::addr_of_mut!(WAITS))
        .iter_mut()
        .find(|wait| wait.resume_eligible() && wait.route == route)
        .ok_or(Error::Retirement)?;
    wait.resume_retry_at = now.saturating_add(1_000_000);
    Ok(false)
}

pub(crate) unsafe fn retained_service_resume_next_deadline() -> Option<u64> {
    (&*core::ptr::addr_of!(WAITS))
        .iter()
        .filter(|wait| wait.resume_eligible())
        .map(|wait| wait.resume_retry_at)
        .min()
}

/// Finalize ACK bookkeeping when this continuation can reacquire root execution. A primary
/// remains in its dispatch; an autonomous service finishes only its one Call invocation.
/// Observe a suspended persistent worker's acknowledged service without advancing it.
pub(crate) unsafe fn retained_service_resume_ready(
    route: PeerRoute,
    expected_dispatch: LaneDispatchIdentity,
) -> Result<bool, Error> {
    let source = physical_source(route)?;
    if !matches!(source.domain, PhysicalDomain::Hosted(_))
        || !matches!(source.kind, PhysicalSourceKind::DispatchWorker { .. })
        || dispatch(route)? != expected_dispatch
    {
        return Err(Error::Admission);
    }
    let Some((reply, token, phase)) = (&*core::ptr::addr_of!(WAITS)).iter()
        .find(|wait| wait.route == route && wait.dispatch == expected_dispatch
            && matches!(wait.phase, WaitPhase::Acknowledged | WaitPhase::Resumed))
        .map(|wait| (wait.reply, wait.token, wait.phase))
    else { return Ok(false); };
    if current_reply(route)? != reply {
        return Err(Error::Admission);
    }
    if phase == WaitPhase::Acknowledged
        && !lanes().can_resume_external(route.identity().lane, reply, token)
            .map_err(|_| Error::Admission)?
    {
        return Ok(false);
    }
    // Reply ACK alone is not execution readiness. The next Call must already be retained.
    Ok(next_message(route)?.is_some())
}

/// The (Reply, token) of the service Call that suspends this exact dispatch, whether or not its
/// Reply was acknowledged since. `None` when the lane runs or something else suspends it.
pub(crate) unsafe fn suspending_service_wait_identity(
    route: PeerRoute,
    expected_dispatch: LaneDispatchIdentity,
) -> Option<(u64, u64)> {
    let lane = route.identity().lane;
    if dispatch(route).ok()? != expected_dispatch
        || lanes().phase(lane) != Ok(nt_component_suspension::LanePhase::Suspended)
    {
        return None;
    }
    let token = lanes().external_top(lane).ok()??;
    let reply = current_reply(route).ok()?;
    (&*core::ptr::addr_of!(WAITS)).iter().any(|wait| wait.route == route
        && wait.dispatch == expected_dispatch && wait.reply == reply && wait.token == token)
        .then_some((reply, token))
}

/// Read-only witness for the one service wait that currently suspends this dispatch lane.
/// The caller must still authenticate the provider's physical source and live dispatch.
pub(crate) unsafe fn parked_service_wait_identity(
    route: PeerRoute,
    expected_dispatch: LaneDispatchIdentity,
) -> Result<Option<(u64, u64)>, Error> {
    if dispatch(route)? != expected_dispatch
        || lanes().phase(route.identity().lane) != Ok(nt_component_suspension::LanePhase::Suspended)
    {
        return Ok(None);
    }
    let Some(wait) = (&*core::ptr::addr_of!(WAITS)).iter().find(|wait| {
        wait.route == route
            && wait.dispatch == expected_dispatch
            && wait.phase == WaitPhase::Parked
    }) else {
        return Ok(None);
    };
    if current_reply(route)? != wait.reply
        || lanes().external_top(route.identity().lane).map_err(|_| Error::Admission)?
            != Some(wait.token)
    {
        return Err(Error::Admission);
    }
    Ok(Some((wait.reply, wait.token)))
}

/// The exact ACKed wait still owns the old Call while a later Call is held. This observation
/// does not resume the lane: a nested outer dispatch may still hold the execution token.
pub(crate) unsafe fn acknowledged_service_wait_identity(
    route: PeerRoute,
    expected_dispatch: LaneDispatchIdentity,
) -> Result<Option<(u64, u64)>, Error> {
    if dispatch(route)? != expected_dispatch
        || lanes().phase(route.identity().lane) != Ok(nt_component_suspension::LanePhase::Suspended)
    {
        return Ok(None);
    }
    let mut waits = (&*core::ptr::addr_of!(WAITS)).iter().filter(|wait| {
        wait.route == route && wait.dispatch == expected_dispatch
            && wait.phase == WaitPhase::Acknowledged
    });
    let Some(wait) = waits.next() else { return Ok(None) };
    if waits.next().is_some()
        || current_reply(route)? != wait.reply
        || lanes().external_top(route.identity().lane).map_err(|_| Error::Admission)?
            != Some(wait.token)
    {
        return Err(Error::Admission);
    }
    Ok(Some((wait.reply, wait.token)))
}

/// A retained semantic wait may still own its suspended receive after a Reply
/// entered or was acknowledged. This is custody only, never authority to send
/// or resume the Reply. Require the same live lane's exact external token.
pub(crate) unsafe fn retained_service_wait_current_exact(
    route: PeerRoute,
    expected_dispatch: LaneDispatchIdentity,
    reply: u64,
    token: u64,
) -> Result<bool, Error> {
    if dispatch(route)? != expected_dispatch
        || lanes().phase(route.identity().lane) != Ok(nt_component_suspension::LanePhase::Suspended)
        || current_reply(route)? != reply
        || lanes().external_top(route.identity().lane).map_err(|_| Error::Admission)?
            != Some(token)
    {
        return Ok(false);
    }
    let mut waits = (&*core::ptr::addr_of!(WAITS)).iter().filter(|wait|
        wait.route == route && wait.dispatch == expected_dispatch
            && matches!(wait.phase, WaitPhase::Parked | WaitPhase::ReplyEntered
                | WaitPhase::Acknowledged));
    let Some(wait) = waits.next() else { return Ok(false); };
    Ok(waits.next().is_none() && wait.kind == WaitKind::RetainedSemantic
        && (wait.reply, wait.token) == (reply, token))
}

/// Select only the acknowledged wait of the route's current autonomous dispatch.
/// The enclosing lane may still be running here; the caller checks physical resume
/// readiness after parking it. Resumed waits have their own retained retry owner.
pub(crate) unsafe fn autonomous_acknowledged_wait_identity(
    route: PeerRoute,
) -> Result<Option<(LaneDispatchIdentity, u64, u64)>, Error> {
    if !matches!(physical_source(route)?.kind, PhysicalSourceKind::SystemThread { .. }) {
        return Err(Error::Protocol);
    }
    let Some(dispatch) = lanes().active_dispatch_identity(route.identity().lane)
        .map_err(|_| Error::Admission)?
    else { return Ok(None); };
    Ok(acknowledged_service_wait_identity(route, dispatch)?
        .map(|(reply, token)| (dispatch, reply, token)))
}

/// The route's lane is parked in its own current dispatch's service wait (#427). A waiter of a
/// system thread or DPC on the same route is not.
pub(crate) unsafe fn primary_dispatch_parked(route: PeerRoute) -> bool {
    let Ok(current) = dispatch(route) else { return false };
    let parked = matches!(parked_service_wait_identity(route, current), Ok(Some(_)))
        .then_some(current);
    nt_component_suspension::primary_dispatch_parked(lanes(), route.identity().lane, parked)
}

/// An acknowledged retained service still suspends its exact primary dispatch
/// until its next Call is consumed. A different worker may run an independent
/// IRP while this Reply, external token and request bank remain with the primary.
/// This is only a scheduling hint; the worker must pass its own admission checks.
pub(crate) unsafe fn primary_dispatch_acknowledged_wait(route: PeerRoute) -> bool {
    use nt_component_suspension::RetainedReplyKind;

    let Ok(source) = physical_source(route) else { return false; };
    if source.kind != PhysicalSourceKind::Primary
        || !matches!(source.domain, PhysicalDomain::Hosted(_))
    { return false; }
    let Ok(current) = dispatch(route) else { return false; };
    let Ok(reply) = current_reply(route) else { return false; };
    let lane = route.identity().lane;
    if !nt_component_suspension::primary_dispatch_suspended_with_wait(
        lanes(), lane, Some(current),
    ) { return false; }
    let Some(receiver) = owner().receiver.as_ref() else { return false; };
    if !receiver.retained_reply_owner(reply).is_some_and(|held| {
        held.kind == RetainedReplyKind::Stored
            && held.route == Some(route) && held.admitted
    }) { return false; }
    let mut exact = (&*core::ptr::addr_of!(WAITS)).iter().filter(|wait| {
        wait.route == route && wait.dispatch == current && wait.reply == reply
            && wait.kind == WaitKind::RetainedSemantic
            && wait.phase == WaitPhase::Acknowledged
            && wait.completion.is_some()
    });
    let Some(wait) = exact.next() else { return false; };
    if exact.next().is_some()
        || lanes().external_top(lane) != Ok(Some(wait.token))
        || lanes().can_resume_external(lane, reply, wait.token) != Ok(true)
    { return false; }
    matches!(next_message(route), Ok(Some(_)))
}

/// Readiness for the exact saved wait, before entering any resume effect.
pub(crate) unsafe fn service_wait_resume_ready_exact(
    route: PeerRoute,
    expected_dispatch: LaneDispatchIdentity,
    reply: u64,
    token: u64,
) -> Result<bool, Error> {
    if dispatch(route)? != expected_dispatch || current_reply(route)? != reply {
        return Err(Error::Admission);
    }
    if !(&*core::ptr::addr_of!(WAITS)).iter().any(|wait| {
        wait.route == route
            && wait.dispatch == expected_dispatch
            && wait.reply == reply
            && wait.token == token
            && wait.phase == WaitPhase::Acknowledged
    }) {
        return Ok(false);
    }
    if !lanes().can_resume_external(route.identity().lane, reply, token)
        .map_err(|_| Error::Admission)?
    {
        return Ok(false);
    }
    Ok(next_message(route)?.is_some())
}

/// Whether a parked request still has to finish a service wait of this route, so that the
/// route's next Call continues that request. The autonomous service finishes its own waits.
pub(crate) unsafe fn service_wait_unfinished(route: PeerRoute) -> bool {
    (&*core::ptr::addr_of!(WAITS)).iter()
        .any(|wait| wait.route == route && !wait.autonomous && wait.phase.blocks_new_call())
}

/// Post-resume proof for a receive-only nested File continuation. `resume_service` has retired
/// this token, but the same dispatch and canonical Reply must still own the next held Call.
pub(crate) unsafe fn service_wait_resumed_for_receive_exact(
    route: PeerRoute,
    expected_dispatch: LaneDispatchIdentity,
    reply: u64,
    token: u64,
) -> Result<bool, Error> {
    if dispatch(route)? != expected_dispatch || current_reply(route)? != reply {
        return Err(Error::Admission);
    }
    Ok(lanes().running() == Some(route.identity().lane)
        && lanes().external_top(route.identity().lane).map_err(|_| Error::Admission)? != Some(token)
        && wait_exact(route, expected_dispatch, reply, token).is_some_and(|wait| {
            matches!(wait.phase, WaitPhase::Finished | WaitPhase::CompletedAcknowledged)
        })
        && next_message(route)?.is_some())
}

/// The acknowledged external token was transferred to the typed continuation. The wait row may
/// already be reused, so the exact resuming frame is the durable authority for the receive half.
pub(crate) unsafe fn service_wait_resume_completed_exact(
    route: PeerRoute,
    expected_dispatch: LaneDispatchIdentity,
    reply: u64,
    token: u64,
) -> Result<bool, Error> {
    if dispatch(route)? != expected_dispatch || current_reply(route)? != reply {
        return Err(Error::Admission);
    }
    let key = nt_component_suspension::SuspensionKey::service_wait(token);
    let resumed = lanes().frame(route.identity().lane, key)
        .map_err(|_| Error::Admission)?
        .is_some_and(|frame| matches!(frame.phase, nt_component_suspension::SuspensionPhase::Resuming { .. }));
    Ok(resumed
        && lanes().running() == Some(route.identity().lane)
        && lanes().external_top(route.identity().lane).map_err(|_| Error::Admission)? != Some(token))
}

/// Transfer an acknowledged provider service wait to its already retained syscall
/// continuation. The external token and typed frame must identify the same live dispatch.
pub(crate) unsafe fn resume_service_component_wait(
    route: PeerRoute,
    expected_dispatch: LaneDispatchIdentity,
    reply: u64,
    token: u64,
    key: nt_component_suspension::SuspensionKey,
    frame_owner: nt_component_suspension::SuspensionOwner,
) -> Result<bool, Error> {
    if !matches!(physical_source(route)?.domain, PhysicalDomain::Provider { .. })
        || !service_wait_resume_ready_exact(route, expected_dispatch, reply, token)?
    {
        return Ok(false);
    }
    let lane = route.identity().lane;
    lanes().resume_external(lane, reply, token).map_err(|_| Error::Admission)?;
    lanes()
        .retire_service_wait_external_running(
            lane, reply, expected_dispatch, token, key, frame_owner,
        )
        .map_err(|_| Error::Retirement)?;
    let wait = wait_exact(route, expected_dispatch, reply, token).ok_or(Error::Retirement)?;
    if wait.phase != WaitPhase::Acknowledged {
        return Err(Error::Retirement);
    }
    wait.phase = if wait.kind == WaitKind::RetainedSemantic && !wait.semantic_retired {
        WaitPhase::CompletedAcknowledged
    } else {
        WaitPhase::Finished
    };
    trace_service_wait_owner(b"component-resumed", wait, None);
    Ok(true)
}

pub(crate) unsafe fn resume_service(route: PeerRoute) -> Result<bool, Error> {
    let Some((dispatch, reply, token, phase)) = (&*core::ptr::addr_of!(WAITS))
        .iter()
        .find(|row| {
            row.route == route && matches!(row.phase, WaitPhase::Acknowledged | WaitPhase::Resumed)
        })
        .map(|wait| (wait.dispatch, wait.reply, wait.token, wait.phase))
    else {
        return Ok(false);
    };
    resume_service_identified(route, dispatch, reply, token, phase)
}

/// Resume only the wait owned by an exact retained receive continuation. Route-only lookup
/// may find an older Resumed row first; that row cannot authorize this receive.
pub(crate) unsafe fn resume_service_exact(
    route: PeerRoute,
    dispatch: LaneDispatchIdentity,
    reply: u64,
    token: u64,
) -> Result<bool, Error> {
    if current_reply(route)? != reply || self::dispatch(route)? != dispatch {
        return Err(Error::Admission);
    }
    let Some(phase) = wait_exact(route, dispatch, reply, token).map(|wait| wait.phase) else {
        return Ok(false);
    };
    if phase != WaitPhase::Acknowledged {
        return Ok(false);
    }
    resume_service_identified(route, dispatch, reply, token, phase)
}

unsafe fn resume_service_identified(
    route: PeerRoute,
    dispatch: LaneDispatchIdentity,
    reply: u64,
    token: u64,
    phase: WaitPhase,
) -> Result<bool, Error> {
    let source = physical_source(route)?;
    if phase == WaitPhase::Acknowledged {
        if !lanes()
            .can_resume_external(route.identity().lane, reply, token)
            .map_err(|_| Error::Admission)?
        {
            return Ok(false);
        }
        lanes()
            .resume_external(route.identity().lane, reply, token)
            .map_err(|_| Error::Admission)?;
        lanes()
            .retire_external_running(route.identity().lane, reply, token)
            .map_err(|_| Error::Admission)?;
        let wait = wait_exact(route, dispatch, reply, token).ok_or(Error::Retirement)?;
        if wait.phase != WaitPhase::Acknowledged {
            return Err(Error::Retirement);
        }
        wait.phase = WaitPhase::Resumed;
        trace_service_wait_owner(b"resumed", wait, None);
    }
    if matches!(source.kind, PhysicalSourceKind::SystemThread { .. }) {
        finish_autonomous(route)?;
    }
    let wait = wait_exact(route, dispatch, reply, token).ok_or(Error::Retirement)?;
    if wait.phase != WaitPhase::Resumed {
        return Err(Error::Retirement);
    }
    wait.phase = if wait.kind == WaitKind::RetainedSemantic && !wait.semantic_retired {
        WaitPhase::CompletedAcknowledged
    } else {
        WaitPhase::Finished
    };
    trace_service_wait_owner(b"completed", wait, None);
    Ok(true)
}

pub(crate) unsafe fn finish_autonomous(route: PeerRoute) -> Result<(), Error> {
    if !matches!(
        physical_source(route)?.kind,
        PhysicalSourceKind::SystemThread { .. }
    ) {
        return Err(Error::Protocol);
    }
    let dispatch = dispatch(route)?;
    let owner = owner();
    let _saved = crate::ipc_message::SavedMessageBuffer::capture();
    owner
        .receiver
        .as_mut()
        .expect("ready receiver")
        .complete_stored(
            route,
            dispatch,
            lanes(),
            owner.peers.as_mut().expect("ready peers"),
            |tcb, reply| crate::spawn_hosts::query_component_reply_binding(tcb, reply),
        )
        .map_err(|_| Error::Protocol)?;
    Ok(())
}

/// The native semantic owner has requested cancellation, not successful wait completion.
/// Only the sealed installation's stop acknowledgement can authorize removing its wait token.
pub(crate) unsafe fn cancel_parked_service(route: PeerRoute) -> Result<(), Error> {
    if resolve(route, true).is_none() {
        return Err(Error::PhysicalIdentity);
    }
    let Some((dispatch, reply, token, phase, kind)) = (&*core::ptr::addr_of!(WAITS))
        .iter()
        .find(|row| row.route == route && row.phase.has_cancellable_call())
        .map(|wait| (wait.dispatch, wait.reply, wait.token, wait.phase, wait.kind))
    else {
        return Ok(());
    };
    if matches!(phase, WaitPhase::Cancelled | WaitPhase::StoppedAcknowledged) {
        return Ok(());
    }
    let owner = owner();
    let installation = owner
        .installations
        .iter()
        .find(|row| row.route() == route)
        .ok_or(Error::UnknownPeer)?;
    if phase == WaitPhase::Resumed {
        if !matches!(
            installation.phase(),
            PeerInstallationPhase::Retiring(
                nt_component_suspension::PeerRetirementPhase::Stopped
                    | nt_component_suspension::PeerRetirementPhase::Drained
                    | nt_component_suspension::PeerRetirementPhase::ClearingFault
                    | nt_component_suspension::PeerRetirementPhase::FaultCleared
                    | nt_component_suspension::PeerRetirementPhase::DeletingChild
                    | nt_component_suspension::PeerRetirementPhase::ChildDeleted
                    | nt_component_suspension::PeerRetirementPhase::DeletingRoot
                    | nt_component_suspension::PeerRetirementPhase::RootDeleted
            )
        ) {
            return Err(Error::Retirement);
        }
        // The external token was already retired. The stopped-route drain owns the retained
        // Call; keep the semantic tombstone until its original provider owner also retires.
        let wait = wait_exact(route, dispatch, reply, token).ok_or(Error::Retirement)?;
        wait.phase = if wait.semantic_retired {
            WaitPhase::Finished
        } else {
            WaitPhase::StoppedAcknowledged
        };
        trace_service_wait_owner(b"stopped-after-resume", wait, None);
        return Ok(());
    }
    let acknowledged = if kind == WaitKind::RetainedSemantic {
        match phase {
            WaitPhase::Acknowledged => true,
            WaitPhase::ReplyEntered => owner
                .receiver
                .as_ref()
                .expect("ready receiver")
                .stored_reply_acknowledged(route, dispatch, reply)
                .map_err(|_| Error::Retirement)?,
            _ => false,
        }
    } else {
        false
    };
    lanes()
        .cancel_external_stopped(
            installation,
            owner.peers.as_ref().expect("ready peers"),
            dispatch,
            token,
        )
        .map_err(|_| Error::Retirement)?;
    let wait = wait_exact(route, dispatch, reply, token).ok_or(Error::Retirement)?;
    if wait.phase != phase {
        return Err(Error::Retirement);
    }
    wait.phase = if kind == WaitKind::RetainedSemantic {
        if acknowledged {
            if wait.semantic_retired {
                WaitPhase::Finished
            } else {
                WaitPhase::StoppedAcknowledged
            }
        } else {
            WaitPhase::Cancelled
        }
    } else {
        WaitPhase::Finished
    };
    trace_service_wait_owner(b"cancelled-or-stopped", wait, None);
    Ok(())
}

/// A sealed stop/drain cancellation receipt, not inference from a missing route or Reply.
pub(crate) unsafe fn retained_service_cancelled(
    route: PeerRoute,
    dispatch: LaneDispatchIdentity,
    reply: u64,
    token: u64,
) -> bool {
    (&*core::ptr::addr_of!(WAITS)).iter().any(|wait| {
        wait.kind == WaitKind::RetainedSemantic
            && wait.route == route
            && wait.dispatch == dispatch
            && wait.reply == reply
            && wait.token == token
            && wait.phase == WaitPhase::Cancelled
    })
}

/// Exact semantic ownership plus a sealed installation stop, including Calls whose
/// pending Reply was acknowledged before the owner stopped. Missing routes are not proof.
pub(crate) unsafe fn retained_service_owner_stopped(
    route: PeerRoute,
    dispatch: LaneDispatchIdentity,
    reply: u64,
    token: u64,
) -> bool {
    use nt_component_suspension::PeerRetirementPhase;
    let exact = (&*core::ptr::addr_of!(WAITS)).iter().any(|wait| {
        wait.kind == WaitKind::RetainedSemantic
            && wait.route == route
            && wait.dispatch == dispatch
            && wait.reply == reply
            && wait.token == token
            && matches!(
                wait.phase,
                WaitPhase::Cancelled
                    | WaitPhase::StoppedAcknowledged
                    | WaitPhase::CompletedAcknowledged
            )
    });
    exact
        && owner().installations.iter().any(|installation| {
            installation.route() == route
                && matches!(
                    installation.phase(),
                    PeerInstallationPhase::Retiring(
                        PeerRetirementPhase::Stopped
                            | PeerRetirementPhase::Drained
                            | PeerRetirementPhase::ClearingFault
                            | PeerRetirementPhase::FaultCleared
                            | PeerRetirementPhase::DeletingChild
                            | PeerRetirementPhase::ChildDeleted
                            | PeerRetirementPhase::DeletingRoot
                            | PeerRetirementPhase::RootDeleted
                    )
                )
        })
}

/// No acknowledged Reply could have returned the component to provider code. Its original
/// broker Call is still the safe point at which the origin released its metadata guards.
pub(crate) unsafe fn retained_service_owner_stopped_at_broker(
    route: PeerRoute,
    dispatch: LaneDispatchIdentity,
    reply: u64,
    token: u64,
) -> bool {
    retained_service_cancelled(route, dispatch, reply, token)
        && retained_service_owner_stopped(route, dispatch, reply, token)
}

pub(crate) unsafe fn acknowledge_retained_service_cancellation(
    route: PeerRoute,
    dispatch: LaneDispatchIdentity,
    reply: u64,
    token: u64,
) -> Result<(), Error> {
    let wait = (&mut *core::ptr::addr_of_mut!(WAITS))
        .iter_mut()
        .find(|wait| {
            wait.kind == WaitKind::RetainedSemantic
                && wait.route == route
                && wait.dispatch == dispatch
                && wait.reply == reply
                && wait.token == token
                && wait.phase == WaitPhase::Cancelled
        })
        .ok_or(Error::Retirement)?;
    wait.phase = WaitPhase::Finished;
    trace_service_wait_owner(b"cancellation-retired", wait, None);
    Ok(())
}

/// The Reply was already acknowledged when a stopped route consumed its external token.
/// Release this tombstone only after the semantic owner finishes its own cleanup.
pub(crate) unsafe fn retire_stopped_acknowledged_retained_service(
    route: PeerRoute,
    dispatch: LaneDispatchIdentity,
    reply: u64,
    token: u64,
) -> Result<(), Error> {
    let wait = (&mut *core::ptr::addr_of_mut!(WAITS))
        .iter_mut()
        .find(|wait| {
            wait.kind == WaitKind::RetainedSemantic
                && wait.route == route
                && wait.dispatch == dispatch
                && wait.reply == reply
                && wait.token == token
        })
        .ok_or(Error::Retirement)?;
    match wait.phase {
        WaitPhase::StoppedAcknowledged | WaitPhase::CompletedAcknowledged => {
            wait.phase = WaitPhase::Finished
        }
        WaitPhase::Acknowledged | WaitPhase::Resumed => wait.semantic_retired = true,
        WaitPhase::Finished => {}
        _ => return Err(Error::Retirement),
    }
    trace_service_wait_owner(b"semantic-retired", wait, None);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{service_source_supported, PhysicalSourceKind, WaitPhase};

    #[test]
    fn retained_services_accept_registered_dispatch_workers_but_not_interrupts() {
        assert!(service_source_supported(PhysicalSourceKind::Primary));
        assert!(service_source_supported(
            PhysicalSourceKind::DispatchWorker { ordinal: 1 }
        ));
        assert!(!service_source_supported(
            PhysicalSourceKind::DispatchWorker { ordinal: 0 }
        ));
        assert!(service_source_supported(PhysicalSourceKind::SystemThread {
            handle: 1
        }));
        assert!(!service_source_supported(PhysicalSourceKind::Interrupt(
            nt_hosted_runtime::HostedIrqLaneIdentity::new(1, 1, 1).unwrap(),
        )));
    }

    #[test]
    fn completed_semantic_tombstone_does_not_block_next_dispatch() {
        assert!(!WaitPhase::CompletedAcknowledged.blocks_new_call());
        assert!(!WaitPhase::CompletedAcknowledged.has_cancellable_call());
        assert!(WaitPhase::Parked.blocks_new_call());
        assert!(WaitPhase::Parked.has_cancellable_call());
    }
}
