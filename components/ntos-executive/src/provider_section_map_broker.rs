//! Dispatch-bound ownership of win32k native Section view maps.

use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};
use nt_component_suspension::{peer_registry::PeerRoute, LaneDispatchIdentity};
use nt_io_manager::win32k_section_map_wire::{self as wire, SectionMapRequest};
use nt_memory_manager::GenericSectionView;
use nt_process::native_handle::NativeHandleCaller;

use crate::ExecNtHandler;
use crate::spawn_hosts::shared_ingress::owner::runtime;

pub(crate) const OP_MAP: u64 = 1;
pub(crate) const OP_PUBLISH: u64 = 2;
pub(crate) const OP_ABORT: u64 = 3;
pub(crate) const OP_ACK: u64 = 4;

const STATUS_INVALID_HANDLE: u32 = nt_process::STATUS_INVALID_HANDLE;
const STATUS_INVALID_PARAMETER: u32 = nt_process::STATUS_INVALID_PARAMETER;
const STATUS_INSUFFICIENT_RESOURCES: u32 = nt_process::STATUS_INSUFFICIENT_RESOURCES;
const STATUS_NOT_SUPPORTED: u32 = 0xC000_00BB;
const CAPTURE_RETRY_100NS: u64 = 1_000_000;

#[derive(Clone, Copy, PartialEq, Eq)]
struct Owner {
    route: PeerRoute,
    dispatch: LaneDispatchIdentity,
    caller: NativeHandleCaller,
    token: u64,
}

#[derive(Clone, Copy)]
enum Phase {
    Mapping,
    CancelledMapping,
    Mapped(GenericSectionView),
    PublishedUnacknowledged(GenericSectionView),
    EffectUncertain(GenericSectionView),
}

struct Pending {
    owner: Owner,
    base: u64,
    phase: Phase,
}

static mut PENDING: Vec<Pending> = Vec::new();
static NEXT_TOKEN: AtomicU64 = AtomicU64::new(1);

struct CaptureWork {
    route: PeerRoute,
    dispatch: LaneDispatchIdentity,
    caller: NativeHandleCaller,
    reply: u64,
    token: u64,
    source: runtime::PhysicalSource,
    packet: u64,
    length: u64,
    generation: u64,
    phase: CapturePhase,
    retry_100ns: u64,
    uncertain: bool,
}

#[derive(Clone, Copy)]
enum CapturePhase {
    Capture,
    ReadyReply { status: i32, map_token: u64, base: u64, size: u64 },
    ReplyEntered,
}

static mut CAPTURES: Vec<Option<CaptureWork>> = Vec::new();
static mut CAPTURE_EXECUTING: Vec<usize> = Vec::new();
static CAPTURE_CURSOR: AtomicU64 = AtomicU64::new(0);

unsafe fn position(owner: Owner, base: u64) -> Option<usize> {
    (&*core::ptr::addr_of!(PENDING))
        .iter()
        .position(|entry| entry.owner == owner && entry.base == base)
}

fn decode_request(bytes: &[u8]) -> Result<SectionMapRequest, u32> {
    let request = wire::decode(bytes).map_err(|_| STATUS_INVALID_PARAMETER)?;
    if !request.is_supported_provider_shape() {
        return Err(STATUS_NOT_SUPPORTED);
    }
    Ok(request)
}

/// Only MAP owns a pinned packet. The control messages remain dispatch-bound four-word Calls.
pub(crate) unsafe fn submit_map(
    route: PeerRoute,
    dispatch: LaneDispatchIdentity,
    caller: NativeHandleCaller,
    reply: u64,
    source: runtime::PhysicalSource,
    packet: u64,
    length: u64,
    reserved: u64,
    generation: u64,
) -> Option<(i32, u64, u64, u64)> {
    let _durable = crate::allocator::enter_durable();
    if reserved != 0 || packet == 0 || length != wire::PACKET_BYTES as u64 || generation == 0 {
        return Some((STATUS_INVALID_PARAMETER as i32, 0, 0, 0));
    }
    let token = match runtime::next_service_wait_token() {
        Ok(token) if token != 0 => token,
        _ => return Some((STATUS_INSUFFICIENT_RESOURCES as i32, 0, 0, 0)),
    };
    let slot = (&*core::ptr::addr_of!(CAPTURES)).iter().enumerate().find_map(|(index, row)|
        (row.is_none() && !(&*core::ptr::addr_of!(CAPTURE_EXECUTING)).contains(&index))
            .then_some(index));
    if slot.is_none() && (&mut *core::ptr::addr_of_mut!(CAPTURES)).try_reserve(1).is_err() {
        return Some((STATUS_INSUFFICIENT_RESOURCES as i32, 0, 0, 0));
    }
    let work = CaptureWork {
        route, dispatch, caller, reply, token, source, packet, length, generation,
        phase: CapturePhase::Capture, retry_100ns: crate::monotonic_time_100ns(), uncertain: false,
    };
    let index = if let Some(index) = slot {
        (&mut *core::ptr::addr_of_mut!(CAPTURES))[index] = Some(work);
        index
    } else {
        let rows = &mut *core::ptr::addr_of_mut!(CAPTURES);
        rows.push(Some(work));
        rows.len() - 1
    };
    if runtime::park_retained_service(route, token).is_err() {
        (&mut *core::ptr::addr_of_mut!(CAPTURES))[index].take();
        return Some((STATUS_INSUFFICIENT_RESOURCES as i32, 0, 0, 0));
    }
    None
}

unsafe fn map(
    handler: &mut ExecNtHandler,
    route: PeerRoute,
    dispatch: LaneDispatchIdentity,
    caller: NativeHandleCaller,
    request: SectionMapRequest,
) -> Result<(u64, u64, u64), u32> {
    let token = NEXT_TOKEN
        .try_update(Ordering::Relaxed, Ordering::Relaxed, |next| next.checked_add(1))
        .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
    let owner = Owner {
        route,
        dispatch,
        caller,
        token,
    };
    {
        let pending = &mut *core::ptr::addr_of_mut!(PENDING);
        pending
            .try_reserve(1)
            .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
        pending.push(Pending {
            owner,
            base: 0,
            phase: Phase::Mapping,
        });
    }

    match handler.map_provider_section_view(caller, request) {
        Ok(view) => {
            let Some(index) = position(owner, 0) else {
                handler.rollback_or_defer_generic_section_view(view);
                return Err(STATUS_INVALID_HANDLE);
            };
            let cancelled = {
                let pending = &mut *core::ptr::addr_of_mut!(PENDING);
                if matches!(&pending[index].phase, Phase::CancelledMapping) {
                    pending.swap_remove(index);
                    true
                } else {
                    false
                }
            };
            if cancelled {
                handler.rollback_or_defer_generic_section_view(view);
                return Err(STATUS_INVALID_HANDLE);
            }
            if !matches!(
                (&*core::ptr::addr_of!(PENDING))[index].phase,
                Phase::Mapping
            ) {
                handler.rollback_or_defer_generic_section_view(view);
                return Err(STATUS_INVALID_HANDLE);
            }
            let pending = &mut *core::ptr::addr_of_mut!(PENDING);
            pending[index].base = view.base;
            pending[index].phase = Phase::Mapped(view);
            Ok((token, view.base, view.size))
        }
        Err(status) => {
            if let Some(index) = position(owner, 0) {
                (&mut *core::ptr::addr_of_mut!(PENDING)).swap_remove(index);
            }
            Err(status)
        }
    }
}

fn result_words(result: Result<(u64, u64, u64), u32>) -> (i32, u64, u64, u64) {
    match result {
        Ok((first, second, third)) => (0, first, second, third),
        Err(status) => (status as i32, 0, 0, 0),
    }
}

unsafe fn rollback_unpublished_map(
    handler: &mut ExecNtHandler,
    route: PeerRoute,
    dispatch: LaneDispatchIdentity,
    caller: NativeHandleCaller,
    token: u64,
    base: u64,
) {
    let owner = Owner { route, dispatch, caller, token };
    let Some(index) = position(owner, base) else { return };
    if !matches!((&*core::ptr::addr_of!(PENDING))[index].phase, Phase::Mapped(_)) { return }
    let entry = (&mut *core::ptr::addr_of_mut!(PENDING)).swap_remove(index);
    if let Phase::Mapped(view) = entry.phase {
        handler.rollback_or_defer_generic_section_view(view);
    }
}

enum CaptureStep { Progress, Wait, Finished }

impl CaptureWork {
    /// When this row can go on. An answer the caller has taken needs no retry clock; nested
    /// pumps run these rows too, so the test is exact and never the shared row wake.
    unsafe fn deadline(&self) -> u64 {
        if matches!(self.phase, CapturePhase::ReplyEntered)
            && matches!(runtime::retained_service_reply_acknowledged(
                self.route, self.dispatch, self.reply, self.token), Ok(true))
        {
            0
        } else {
            self.retry_100ns
        }
    }

    unsafe fn source_current(&self) -> bool {
        let provider_current = match self.source.domain {
            runtime::PhysicalDomain::Provider { catalog, domain } =>
                (&*core::ptr::addr_of!(crate::PROVIDER_WAIT_DOMAINS)).identity() == Some(catalog)
                    && crate::win32k_provider_domain_is_current(domain),
            _ => false,
        };
        provider_current
            && runtime::physical_source(self.route).ok() == Some(self.source)
            && runtime::dispatch(self.route).ok() == Some(self.dispatch)
            && runtime::parked_service_wait_identity(self.route, self.dispatch)
                .ok().flatten() == Some((self.reply, self.token))
    }

    unsafe fn advance(&mut self, handler: &mut ExecNtHandler, now: u64) -> CaptureStep {
        if self.uncertain || now < self.deadline() { return CaptureStep::Wait; }
        if matches!(self.phase, CapturePhase::ReplyEntered) {
            let acknowledged = match runtime::reconcile_retained_service_reply(
                self.route, self.dispatch, self.reply, self.token,
            ) {
                Ok(acknowledged) => acknowledged,
                Err(_) => { self.uncertain = true; return CaptureStep::Wait; }
            };
            if !acknowledged {
                self.retry_100ns = now.saturating_add(CAPTURE_RETRY_100NS);
                return CaptureStep::Wait;
            }
            if runtime::retire_stopped_acknowledged_retained_service(
                self.route, self.dispatch, self.reply, self.token,
            ).is_err() {
                self.uncertain = true;
                return CaptureStep::Wait;
            }
            return CaptureStep::Finished;
        }
        if runtime::retained_service_cancelled(
            self.route, self.dispatch, self.reply, self.token,
        ) {
            if let CapturePhase::ReadyReply { status: 0, map_token, base, .. } = self.phase {
                rollback_unpublished_map(handler, self.route, self.dispatch, self.caller,
                    map_token, base);
            }
            if runtime::acknowledge_retained_service_cancellation(
                self.route, self.dispatch, self.reply, self.token,
            ).is_err() {
                self.uncertain = true;
                return CaptureStep::Wait;
            }
            return CaptureStep::Finished;
        }
        if !self.source_current() {
            self.uncertain = true;
            return CaptureStep::Wait;
        }
        match self.phase {
            CapturePhase::Capture => {
                self.phase = match crate::win32k_subsystem::try_capture_root_provider_pool_packet_by_generation(
                    self.packet, self.length as usize, self.generation,
                ) {
                    Ok((_, bytes)) => {
                        if !self.source_current() {
                            self.uncertain = true;
                            return CaptureStep::Wait;
                        }
                        let result = decode_request(&bytes).and_then(|request|
                            map(handler, self.route, self.dispatch, self.caller, request));
                        let (status, map_token, base, size) = result_words(result);
                        CapturePhase::ReadyReply { status, map_token, base, size }
                    }
                    Err(crate::win32k_subsystem::RootPoolError::BusyNoEffect) => {
                        self.retry_100ns = now.saturating_add(CAPTURE_RETRY_100NS);
                        return CaptureStep::Wait;
                    }
                    Err(crate::win32k_subsystem::RootPoolError::InvalidIdentity) =>
                        CapturePhase::ReadyReply {
                            status: STATUS_INVALID_HANDLE as i32, map_token: 0, base: 0, size: 0,
                        },
                    Err(crate::win32k_subsystem::RootPoolError::InsufficientResources) =>
                        CapturePhase::ReadyReply {
                            status: STATUS_INSUFFICIENT_RESOURCES as i32,
                            map_token: 0, base: 0, size: 0,
                        },
                    Err(crate::win32k_subsystem::RootPoolError::Indeterminate) => {
                        self.uncertain = true;
                        return CaptureStep::Wait;
                    }
                };
                CaptureStep::Progress
            }
            CapturePhase::ReadyReply { status, map_token, base, size } => {
                self.phase = CapturePhase::ReplyEntered;
                self.retry_100ns = now.saturating_add(CAPTURE_RETRY_100NS);
                if runtime::wake_win32k_section_map_service(
                    self.route, self.dispatch, self.reply, self.token,
                    status, map_token, base, size,
                ).is_err() && matches!(runtime::retained_service_reply_not_entered(
                    self.route, self.dispatch, self.reply, self.token,
                ), Ok(true)) {
                    self.phase = CapturePhase::ReadyReply { status, map_token, base, size };
                    return CaptureStep::Wait;
                }
                CaptureStep::Progress
            }
            CapturePhase::ReplyEntered => unreachable!(),
        }
    }
}

pub(crate) unsafe fn next_deadline() -> Option<u64> {
    (&*core::ptr::addr_of!(CAPTURES)).iter().flatten()
        .filter(|work| !work.uncertain).map(|work| work.deadline()).min()
}

pub(crate) unsafe fn wake_due(now: u64) -> u64 {
    u64::from(next_deadline().is_some_and(|deadline| now >= deadline))
}

pub(crate) unsafe fn outstanding() -> bool {
    (&*core::ptr::addr_of!(CAPTURES)).iter().any(Option::is_some)
        || !(&*core::ptr::addr_of!(CAPTURE_EXECUTING)).is_empty()
}

pub(crate) unsafe fn redrive(handler: &mut ExecNtHandler) -> bool {
    let _durable = crate::allocator::enter_durable();
    let count = (&*core::ptr::addr_of!(CAPTURES)).len();
    if count == 0 { return false; }
    let start = CAPTURE_CURSOR.load(Ordering::Relaxed) as usize % count;
    let now = crate::monotonic_time_100ns();
    let Some((index, mut work)) = (0..count).find_map(|step| {
        let index = (start + step) % count;
        if (&*core::ptr::addr_of!(CAPTURE_EXECUTING)).contains(&index) { return None }
        if !(&*core::ptr::addr_of!(CAPTURES))[index].as_ref()
            .is_some_and(|work| !work.uncertain && work.deadline() <= now) { return None }
        (&mut *core::ptr::addr_of_mut!(CAPTURES))[index].take().map(|work| (index, work))
    }) else { return false };
    if (&mut *core::ptr::addr_of_mut!(CAPTURE_EXECUTING)).try_reserve(1).is_err() {
        (&mut *core::ptr::addr_of_mut!(CAPTURES))[index] = Some(work);
        return false;
    }
    (&mut *core::ptr::addr_of_mut!(CAPTURE_EXECUTING)).push(index);
    CAPTURE_CURSOR.store(index as u64 + 1, Ordering::Relaxed);
    let mut progressed = false;
    let mut finished = false;
    for _ in 0..3 {
        match work.advance(handler, now) {
            CaptureStep::Progress => progressed = true,
            CaptureStep::Wait => break,
            CaptureStep::Finished => { progressed = true; finished = true; break; }
        }
    }
    if !finished { (&mut *core::ptr::addr_of_mut!(CAPTURES))[index] = Some(work); }
    assert_eq!((&mut *core::ptr::addr_of_mut!(CAPTURE_EXECUTING)).pop(), Some(index));
    progressed
}

pub(crate) unsafe fn nested_work_ready() -> bool {
    next_deadline().is_some_and(|deadline| crate::monotonic_time_100ns() >= deadline)
}

pub(crate) unsafe fn dispatch(
    handler: &mut ExecNtHandler,
    route: PeerRoute,
    dispatch: LaneDispatchIdentity,
    caller: NativeHandleCaller,
    op: u64,
    first: u64,
    second: u64,
    third: u64,
) -> (i32, u64, u64, u64) {
    let result = match op {
        OP_PUBLISH | OP_ABORT | OP_ACK if third == 0 && first != 0 && second != 0 => {
            let owner = Owner {
                route,
                dispatch,
                caller,
                token: first,
            };
            let Some(index) = position(owner, second) else {
                return (STATUS_INVALID_HANDLE as i32, 0, 0, 0);
            };
            match op {
                OP_PUBLISH
                    if matches!(
                        (&*core::ptr::addr_of!(PENDING))[index].phase,
                        Phase::Mapped(_)
                    ) =>
                {
                    let pending = &mut *core::ptr::addr_of_mut!(PENDING);
                    let Phase::Mapped(view) = pending[index].phase else {
                        unreachable!()
                    };
                    pending[index].phase = Phase::PublishedUnacknowledged(view);
                    Ok((0, 0, 0))
                }
                OP_ABORT
                    if matches!(
                        (&*core::ptr::addr_of!(PENDING))[index].phase,
                        Phase::Mapped(_)
                    ) =>
                {
                    let entry = (&mut *core::ptr::addr_of_mut!(PENDING)).swap_remove(index);
                    if let Phase::Mapped(view) = entry.phase {
                        handler.rollback_or_defer_generic_section_view(view);
                    }
                    Ok((0, 0, 0))
                }
                OP_ACK
                    if matches!(
                        (&*core::ptr::addr_of!(PENDING))[index].phase,
                        Phase::PublishedUnacknowledged(_)
                    ) =>
                {
                    (&mut *core::ptr::addr_of_mut!(PENDING)).swap_remove(index);
                    Ok((0, 0, 0))
                }
                _ => Err(STATUS_INVALID_HANDLE),
            }
        }
        _ => Err(STATUS_INVALID_PARAMETER),
    };
    result_words(result)
}

/// Only exact physical dispatch retirement can settle an unpublished map.
pub(crate) unsafe fn retire_completed(
    handler: &mut ExecNtHandler,
    route: PeerRoute,
    dispatch: LaneDispatchIdentity,
) {
    let mut index = 0;
    while index < (&*core::ptr::addr_of!(PENDING)).len() {
        let owner = (&*core::ptr::addr_of!(PENDING))[index].owner;
        if owner.route != route || owner.dispatch != dispatch {
            index += 1;
            continue;
        }
        let phase = (&*core::ptr::addr_of!(PENDING))[index].phase;
        match phase {
            Phase::Mapping => {
                (&mut *core::ptr::addr_of_mut!(PENDING))[index].phase = Phase::CancelledMapping;
                index += 1;
            }
            Phase::Mapped(_) => {
                let entry = (&mut *core::ptr::addr_of_mut!(PENDING)).swap_remove(index);
                if let Phase::Mapped(view) = entry.phase {
                    handler.rollback_or_defer_generic_section_view(view);
                }
            }
            Phase::PublishedUnacknowledged(view) => {
                (&mut *core::ptr::addr_of_mut!(PENDING))[index].phase = Phase::EffectUncertain(view);
                index += 1;
            }
            Phase::CancelledMapping | Phase::EffectUncertain(_) => index += 1,
        }
    }
}
