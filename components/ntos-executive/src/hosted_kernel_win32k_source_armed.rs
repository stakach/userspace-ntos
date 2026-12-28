//! Retained source-IRP Pending receipt. The original Call owns its Reply while the
//! component pool is busy; only an exact, generation-bound packet can arm the source.

use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use nt_component_suspension::{peer_registry::PeerRoute, LaneDispatchIdentity, NestedChildRedrive};
use nt_io_manager::source_pending_armed::{self as wire, PendingArmedIdentity};

use crate::{allocator, spawn_hosts, win32k_subsystem};
use spawn_hosts::shared_ingress::owner::runtime::{self, PhysicalDomain, PhysicalSource};

const INVALID: i32 = nt_process::STATUS_INVALID_PARAMETER as i32;
const RESOURCES: i32 = nt_process::STATUS_INSUFFICIENT_RESOURCES as i32;
const RETRY_100NS: u64 = 1_000_000;

#[derive(Clone, Copy)]
enum Phase { Capture, Validate, Arm, ReadyReply, ReplyEntered }

struct Work {
    route: PeerRoute,
    dispatch: LaneDispatchIdentity,
    reply: u64,
    token: u64,
    source: PhysicalSource,
    packet: u64,
    length: u64,
    generation: u64,
    lease: Option<win32k_subsystem::ProviderPoolPacketLease>,
    identity: Option<PendingArmedIdentity>,
    phase: Phase,
    status: i32,
    entered_effect: bool,
    indeterminate: bool,
}

static mut WORK: Vec<Work> = Vec::new();
static ACTIVE: AtomicBool = AtomicBool::new(false);
static NEXT_RETRY: AtomicU64 = AtomicU64::new(0);

pub(crate) unsafe fn submit(
    route: PeerRoute, dispatch: LaneDispatchIdentity, reply: u64,
    source: PhysicalSource, packet: u64, length: u64, generation: u64,
) -> Option<i32> {
    let _durable = allocator::enter_durable();
    if length != wire::PACKET_BYTES as u64 || generation == 0 { return Some(INVALID); }
    let token = match runtime::next_service_wait_token() {
        Ok(token) => token,
        Err(_) => return Some(RESOURCES),
    };
    let rows = &mut *core::ptr::addr_of_mut!(WORK);
    if rows.try_reserve(1).is_err() { return Some(RESOURCES); }
    rows.push(Work {
        route, dispatch, reply, token, source, packet, length, generation,
        lease: None, identity: None, phase: Phase::Capture, status: 0,
        entered_effect: false, indeterminate: false,
    });
    if runtime::park_retained_service(route, token).is_err() {
        rows.pop().expect("unparked source-armed owner");
        return Some(RESOURCES);
    }
    NEXT_RETRY.store(crate::monotonic_time_100ns(), Ordering::Release);
    None
}

pub(crate) fn next_deadline() -> Option<u64> {
    unsafe { (&*core::ptr::addr_of!(WORK)).iter().any(|work| !work.indeterminate) }
        .then(|| NEXT_RETRY.load(Ordering::Acquire))
}

pub(crate) fn has_outstanding() -> bool {
    ACTIVE.load(Ordering::Acquire) || unsafe { !(&*core::ptr::addr_of!(WORK)).is_empty() }
}

pub(crate) fn wake_due(now: u64) -> u64 {
    u64::from(next_deadline().is_some_and(|deadline| now >= deadline))
}

/// Whether the root still owes this exact Call its answer. A receive on the caller's lane would
/// wait for a component that waits for the root.
pub(crate) unsafe fn unanswered(
    route: PeerRoute, dispatch: LaneDispatchIdentity, reply: u64, token: u64,
) -> bool {
    (&*core::ptr::addr_of!(WORK)).iter().any(|work| {
        work.route == route && work.dispatch == dispatch && work.reply == reply
            && work.token == token && !matches!(work.phase, Phase::ReplyEntered)
    })
}

/// Whether a nested wait should drive an announcement now.
pub(crate) unsafe fn nested_work_ready() -> bool {
    !ACTIVE.load(Ordering::Acquire)
        && next_deadline().is_some_and(|deadline| deadline <= crate::monotonic_time_100ns())
}

enum Step { Progress, Wait, Finished }

impl Work {
    unsafe fn advance(&mut self) -> Step {
        if self.indeterminate { return Step::Wait; }
        if runtime::retained_service_cancelled(
            self.route, self.dispatch, self.reply, self.token,
        ) {
            if self.entered_effect {
                // The source was armed. A stopped Reply is not authority to undo or replay it.
                self.indeterminate = true;
                return Step::Wait;
            }
            return if runtime::acknowledge_retained_service_cancellation(
                self.route, self.dispatch, self.reply, self.token,
            ).is_ok() { Step::Finished } else { Step::Wait };
        }
        if matches!(self.phase, Phase::Capture | Phase::Validate | Phase::Arm) {
            let provider_current = match self.source.domain {
                PhysicalDomain::Provider { catalog, domain } =>
                    (&*core::ptr::addr_of!(crate::PROVIDER_WAIT_DOMAINS)).identity() == Some(catalog)
                        && crate::win32k_provider_domain_is_current(domain),
                _ => false,
            };
            if runtime::physical_source(self.route).ok() != Some(self.source)
                || !provider_current
            {
                self.indeterminate = true;
                return Step::Wait;
            }
        }
        match self.phase {
            Phase::Capture => match win32k_subsystem::try_capture_root_provider_pool_packet_by_generation(
                self.packet, self.length as usize, self.generation,
            ) {
                Ok((lease, bytes)) => {
                    let identity = match wire::decode(&bytes) {
                        Ok(identity) => identity,
                        Err(_) => {
                            self.status = INVALID;
                            self.phase = Phase::ReadyReply;
                            return Step::Progress;
                        }
                    };
                    self.lease = Some(lease);
                    self.identity = Some(identity);
                    self.phase = Phase::Validate;
                    Step::Progress
                }
                Err(win32k_subsystem::RootPoolError::BusyNoEffect) => Step::Wait,
                Err(win32k_subsystem::RootPoolError::InvalidIdentity) => {
                    self.status = INVALID;
                    self.phase = Phase::ReadyReply;
                    Step::Progress
                }
                Err(win32k_subsystem::RootPoolError::InsufficientResources) => {
                    self.status = RESOURCES;
                    self.phase = Phase::ReadyReply;
                    Step::Progress
                }
                Err(win32k_subsystem::RootPoolError::Indeterminate) => {
                    self.indeterminate = true;
                    Step::Wait
                }
            },
            Phase::Validate => match win32k_subsystem::try_provider_pool_packet_lease_live(
                self.lease.expect("captured source-armed packet lease"),
            ) {
                Ok(true) => { self.phase = Phase::Arm; Step::Progress }
                Ok(false) | Err(win32k_subsystem::RootPoolError::InvalidIdentity) => {
                    self.status = INVALID;
                    self.phase = Phase::ReadyReply;
                    Step::Progress
                }
                Err(win32k_subsystem::RootPoolError::BusyNoEffect) => Step::Wait,
                Err(win32k_subsystem::RootPoolError::InsufficientResources) => {
                    self.status = RESOURCES;
                    self.phase = Phase::ReadyReply;
                    Step::Progress
                }
                Err(win32k_subsystem::RootPoolError::Indeterminate) => {
                    self.indeterminate = true;
                    Step::Wait
                }
            },
            Phase::Arm => {
                let identity = self.identity.expect("validated source-armed identity");
                let result = crate::driver_launch::arm_win32k_source_pending(self.route, identity);
                self.status = match result {
                    Ok(()) => { self.entered_effect = true; 0 }
                    Err(status) => status,
                };
                self.phase = Phase::ReadyReply;
                Step::Progress
            }
            Phase::ReadyReply => {
                // The retained wait records Reply entry before its IPC send. Once entered,
                // an error is uncertain and may only be reconciled, never sent again.
                self.phase = Phase::ReplyEntered;
                if runtime::wake_service(
                    self.route, self.dispatch, self.reply, self.token, self.status,
                ).is_err() && matches!(runtime::retained_service_reply_not_entered(
                    self.route, self.dispatch, self.reply, self.token,
                ), Ok(true)) {
                    self.phase = Phase::ReadyReply;
                    return Step::Wait;
                }
                Step::Progress
            }
            Phase::ReplyEntered => {
                if !matches!(runtime::reconcile_retained_service_reply(
                    self.route, self.dispatch, self.reply, self.token,
                ), Ok(true)) { return Step::Wait; }
                runtime::retire_stopped_acknowledged_retained_service(
                    self.route, self.dispatch, self.reply, self.token,
                ).expect("acknowledged source-armed receipt retirement");
                Step::Finished
            }
        }
    }
}

pub(crate) unsafe fn redrive() -> bool {
    matches!(redrive_one(), Some(NestedChildRedrive::Progressed))
}

pub(crate) unsafe fn redrive_nested() -> NestedChildRedrive {
    redrive_one().unwrap_or(NestedChildRedrive::Uncertain)
}

/// Drive the oldest announcement that is not uncertain. None when there is none to drive.
unsafe fn redrive_one() -> Option<NestedChildRedrive> {
    if ACTIVE.swap(true, Ordering::AcqRel) { return None; }
    let _durable = allocator::enter_durable();
    let mut work = {
        let rows = &mut *core::ptr::addr_of_mut!(WORK);
        let Some(index) = rows.iter().position(|work| !work.indeterminate) else {
            ACTIVE.store(false, Ordering::Release);
            return None;
        };
        rows.remove(index)
    };
    let mut progressed = false;
    let mut finished = false;
    for _ in 0..5 {
        match work.advance() {
            Step::Progress => progressed = true,
            Step::Wait => break,
            Step::Finished => { progressed = true; finished = true; break; }
        }
    }
    // Every other wait in here is a refusal without effect, or an answer on its way.
    let outcome = if progressed { NestedChildRedrive::Progressed }
        else if work.indeterminate { NestedChildRedrive::Uncertain }
        else { NestedChildRedrive::Waiting };
    if !finished { (&mut *core::ptr::addr_of_mut!(WORK)).push(work); }
    NEXT_RETRY.store(crate::monotonic_time_100ns().saturating_add(RETRY_100NS), Ordering::Release);
    ACTIVE.store(false, Ordering::Release);
    Some(outcome)
}
