//! Canonical caller-subject leases retained through nested win32k Object Manager calls.

use nt_component_suspension::{peer_registry::PeerRoute, LaneDispatchIdentity};
use nt_process::native_handle::NativeHandleCaller;
use nt_user_host::win32k_subject_lease::{
    Win32kSubjectLeases, Win32kSubjectOwner, Win32kSubjectProjection,
};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use crate::{allocator, spawn_hosts, win32k_subsystem};
use spawn_hosts::shared_ingress::owner::runtime::{self, PhysicalDomain, PhysicalSource};

const STATUS_INVALID_PARAMETER: i32 = 0xc000_000du32 as i32;
const STATUS_INSUFFICIENT_RESOURCES: i32 = nt_process::STATUS_INSUFFICIENT_RESOURCES as i32;
const RETRY_100NS: u64 = 1_000_000;
const BEGIN: u64 = 1;
const RELEASE: u64 = 2;
const BEGIN_ASSIGN: u64 = 3;
const RELEASE_ASSIGN: u64 = 5;

static mut LEASES: Win32kSubjectLeases<PeerRoute, LaneDispatchIdentity> =
    Win32kSubjectLeases::new();

#[derive(Clone, Copy)]
enum AssignPhase { Capture, Validate, Assign, ReadyReply, ReplyEntered }

/// The Call, physical provider, allocation generation and Reply remain one owner until the
/// assignment has a definitive outcome and that exact Reply is acknowledged.
struct AssignWork {
    route: PeerRoute,
    dispatch: LaneDispatchIdentity,
    reply: u64,
    token: u64,
    source: PhysicalSource,
    owner: Win32kSubjectOwner<PeerRoute, LaneDispatchIdentity>,
    subject_id: u64,
    packet: u64,
    length: u64,
    generation: u64,
    lease: Option<win32k_subsystem::ProviderPoolPacketLease>,
    bytes: Option<Vec<u8>>,
    phase: AssignPhase,
    status: i32,
    entered_effect: bool,
    indeterminate: bool,
}

static mut ASSIGNS: Vec<AssignWork> = Vec::new();
static ASSIGN_ACTIVE: AtomicBool = AtomicBool::new(false);
static ASSIGN_NEXT_RETRY: AtomicU64 = AtomicU64::new(0);

/// Admission only records ownership. Capture and assignment happen after the original Call has
/// been parked, so a busy component pool cannot spin root inside the ingress pump.
pub(crate) unsafe fn submit_assign(
    route: PeerRoute,
    dispatch: LaneDispatchIdentity,
    caller: NativeHandleCaller,
    reply: u64,
    source: PhysicalSource,
    subject_id: u64,
    packet: u64,
    length: u64,
    generation: u64,
) -> Option<i32> {
    let _durable = allocator::enter_durable();
    let max = nt_user_host::win32k_object_security::MAX_PACKET_LEN;
    if subject_id == 0 || packet == 0 || generation == 0
        || length < nt_user_host::win32k_object_security::HEADER_LEN as u64
        || length > max as u64
    {
        return Some(STATUS_INVALID_PARAMETER);
    }
    let token = match runtime::next_service_wait_token() {
        Ok(token) => token,
        Err(_) => return Some(STATUS_INSUFFICIENT_RESOURCES),
    };
    let rows = &mut *core::ptr::addr_of_mut!(ASSIGNS);
    if rows.try_reserve(1).is_err() { return Some(STATUS_INSUFFICIENT_RESOURCES); }
    rows.push(AssignWork {
        route, dispatch, reply, token, source,
        owner: owner(route, dispatch, caller), subject_id, packet, length, generation,
        lease: None, bytes: None, phase: AssignPhase::Capture, status: 0,
        entered_effect: false, indeterminate: false,
    });
    if runtime::park_retained_service(route, token).is_err() {
        rows.pop().expect("unparked subject ASSIGN owner");
        return Some(STATUS_INSUFFICIENT_RESOURCES);
    }
    ASSIGN_NEXT_RETRY.store(crate::monotonic_time_100ns(), Ordering::Release);
    None
}

pub(crate) fn next_assign_deadline() -> Option<u64> {
    unsafe { (&*core::ptr::addr_of!(ASSIGNS)).iter().any(|work| !work.indeterminate) }
        .then(|| ASSIGN_NEXT_RETRY.load(Ordering::Acquire))
}

pub(crate) fn has_outstanding_assigns() -> bool {
    ASSIGN_ACTIVE.load(Ordering::Acquire)
        || unsafe { !(&*core::ptr::addr_of!(ASSIGNS)).is_empty() }
}

pub(crate) fn assign_wake_due(now: u64) -> u64 {
    u64::from(next_assign_deadline().is_some_and(|deadline| now >= deadline))
}

enum AssignStep { Progress, Wait, Finished }

impl AssignWork {
    unsafe fn advance(&mut self) -> AssignStep {
        if self.indeterminate { return AssignStep::Wait; }
        // Once Reply was entered, only its exact acknowledgement can settle this owner.
        if matches!(self.phase, AssignPhase::ReplyEntered) {
            if !matches!(runtime::reconcile_retained_service_reply(
                self.route, self.dispatch, self.reply, self.token,
            ), Ok(true)) { return AssignStep::Wait; }
            runtime::retire_stopped_acknowledged_retained_service(
                self.route, self.dispatch, self.reply, self.token,
            ).expect("acknowledged subject ASSIGN Reply retirement");
            return AssignStep::Finished;
        }
        if runtime::retained_service_cancelled(
            self.route, self.dispatch, self.reply, self.token,
        ) {
            if self.entered_effect {
                self.indeterminate = true;
                return AssignStep::Wait;
            }
            return if runtime::acknowledge_retained_service_cancellation(
                self.route, self.dispatch, self.reply, self.token,
            ).is_ok() { AssignStep::Finished } else { AssignStep::Wait };
        }
        if matches!(self.phase, AssignPhase::Capture | AssignPhase::Validate | AssignPhase::Assign) {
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
                return AssignStep::Wait;
            }
        }
        match self.phase {
            AssignPhase::Capture => match win32k_subsystem::try_capture_root_provider_pool_packet_by_generation(
                self.packet, self.length as usize, self.generation,
            ) {
                Ok((lease, bytes)) => {
                    self.lease = Some(lease);
                    self.bytes = Some(bytes);
                    self.phase = AssignPhase::Validate;
                    AssignStep::Progress
                }
                Err(win32k_subsystem::RootPoolError::BusyNoEffect) => AssignStep::Wait,
                Err(win32k_subsystem::RootPoolError::InvalidIdentity) => {
                    self.status = STATUS_INVALID_PARAMETER;
                    self.phase = AssignPhase::ReadyReply;
                    AssignStep::Progress
                }
                Err(win32k_subsystem::RootPoolError::InsufficientResources) => {
                    self.status = STATUS_INSUFFICIENT_RESOURCES;
                    self.phase = AssignPhase::ReadyReply;
                    AssignStep::Progress
                }
                Err(win32k_subsystem::RootPoolError::Indeterminate) => {
                    self.indeterminate = true;
                    AssignStep::Wait
                }
            },
            AssignPhase::Validate => match win32k_subsystem::try_provider_pool_packet_lease_live(
                self.lease.expect("captured subject ASSIGN lease"),
            ) {
                Ok(true) => { self.phase = AssignPhase::Assign; AssignStep::Progress }
                Ok(false) | Err(win32k_subsystem::RootPoolError::InvalidIdentity) => {
                    self.status = STATUS_INVALID_PARAMETER;
                    self.phase = AssignPhase::ReadyReply;
                    AssignStep::Progress
                }
                Err(win32k_subsystem::RootPoolError::BusyNoEffect) => AssignStep::Wait,
                Err(win32k_subsystem::RootPoolError::InsufficientResources) => {
                    self.status = STATUS_INSUFFICIENT_RESOURCES;
                    self.phase = AssignPhase::ReadyReply;
                    AssignStep::Progress
                }
                Err(win32k_subsystem::RootPoolError::Indeterminate) => {
                    self.indeterminate = true;
                    AssignStep::Wait
                }
            },
            AssignPhase::Assign => {
                let bytes = self.bytes.take().expect("validated subject ASSIGN bytes");
                let packet = match nt_user_host::win32k_object_security::decode_assignment_packet(&bytes) {
                    Ok(packet) => packet,
                    Err(status) => {
                        self.status = status as i32;
                        self.phase = AssignPhase::ReadyReply;
                        return AssignStep::Progress;
                    }
                };
                // ObInsertObject's parent is the Directory its captured name resolves into,
                // looked up in the creating caller's namespace before assignment.
                let parent = match packet.directory {
                    Some(directory) => {
                        match resolve_parent_descriptor(self.owner.caller, directory) {
                            Ok(parent) => Some(parent),
                            Err(status) => {
                                self.status = status as i32;
                                self.phase = AssignPhase::ReadyReply;
                                return AssignStep::Progress;
                            }
                        }
                    }
                    None => None,
                };
                let packet = match parent.as_deref() {
                    Some(parent) => nt_user_host::win32k_object_security::AssignmentPacket {
                        parent: Some(parent),
                        directory: None,
                        ..packet
                    },
                    None => packet,
                };
                let projection = Some(Win32kSubjectProjection {
                    access_state: packet.access_state,
                    primary_token: 0,
                    client_token: 0,
                });
                let result = crate::service_sec_image::with_provider_security_managers(|_, tokens| {
                    let subject = (&*core::ptr::addr_of!(LEASES))
                        .resolve(tokens, self.subject_id, self.owner, projection)?;
                    self.entered_effect = true;
                    win32k_subsystem::object_security::assign(packet, &subject, self.owner.caller.mode())
                });
                self.status = result.err().unwrap_or(0) as i32;
                self.phase = AssignPhase::ReadyReply;
                AssignStep::Progress
            }
            AssignPhase::ReadyReply => {
                self.phase = AssignPhase::ReplyEntered;
                if runtime::wake_win32k_subject_assign_service(
                    self.route, self.dispatch, self.reply, self.token, self.status,
                ).is_err() && matches!(runtime::retained_service_reply_not_entered(
                    self.route, self.dispatch, self.reply, self.token,
                ), Ok(true)) {
                    self.phase = AssignPhase::ReadyReply;
                    return AssignStep::Wait;
                }
                AssignStep::Progress
            }
            AssignPhase::ReplyEntered => unreachable!(),
        }
    }
}

unsafe fn resolve_parent_descriptor(
    caller: NativeHandleCaller,
    directory: nt_user_host::win32k_object_security::AssignmentDirectory<'_>,
) -> Result<Vec<u8>, u32> {
    let path = directory.ascii_parent_path()?;
    crate::service_sec_image::registry_live_handler()?.created_object_parent_descriptor(
        caller,
        directory.root,
        &path,
    )
}

pub(crate) unsafe fn redrive_assigns() -> bool {
    if ASSIGN_ACTIVE.swap(true, Ordering::AcqRel) { return false; }
    let _durable = allocator::enter_durable();
    let mut work = {
        let rows = &mut *core::ptr::addr_of_mut!(ASSIGNS);
        if rows.is_empty() {
            ASSIGN_ACTIVE.store(false, Ordering::Release);
            return false;
        }
        rows.remove(0)
    };
    let mut progressed = false;
    let mut finished = false;
    for _ in 0..5 {
        match work.advance() {
            AssignStep::Progress => progressed = true,
            AssignStep::Wait => break,
            AssignStep::Finished => { progressed = true; finished = true; break; }
        }
    }
    if !finished { (&mut *core::ptr::addr_of_mut!(ASSIGNS)).push(work); }
    ASSIGN_NEXT_RETRY.store(crate::monotonic_time_100ns().saturating_add(RETRY_100NS), Ordering::Release);
    ASSIGN_ACTIVE.store(false, Ordering::Release);
    progressed
}

fn owner(
    route: PeerRoute,
    dispatch: LaneDispatchIdentity,
    caller: NativeHandleCaller,
) -> Win32kSubjectOwner<PeerRoute, LaneDispatchIdentity> {
    Win32kSubjectOwner {
        route,
        dispatch,
        caller,
    }
}

pub(crate) unsafe fn dispatch(
    route: PeerRoute,
    dispatch: LaneDispatchIdentity,
    caller: NativeHandleCaller,
    op: u64,
    first: u64,
    second: u64,
    third: u64,
) -> (i32, u64, u64, u64) {
    let owner = owner(route, dispatch, caller);
    match op {
        BEGIN if first == 0 && second == 0 && third == 0 => {
            match crate::service_sec_image::with_provider_security_managers(|pm, tokens| {
                (&mut *core::ptr::addr_of_mut!(LEASES)).admit(pm, tokens, owner, None)
            }) {
                Ok(id) => (0, id, 0, 0),
                Err(status) => (status as i32, 0, 0, 0),
            }
        }
        RELEASE if first != 0 && second == 0 && third == 0 => {
            match crate::service_sec_image::with_provider_security_managers(|_, tokens| {
                (&mut *core::ptr::addr_of_mut!(LEASES)).release(tokens, first, owner, None)
            }) {
                Ok(()) => (0, 0, 0, 0),
                Err(status) => (status as i32, 0, 0, 0),
            }
        }
        BEGIN_ASSIGN if second == 0 && third == 0 => {
            let projection = Some(Win32kSubjectProjection {
                access_state: first,
                primary_token: 0,
                client_token: 0,
            });
            match crate::service_sec_image::with_provider_security_managers(|pm, tokens| {
                (&mut *core::ptr::addr_of_mut!(LEASES)).admit(pm, tokens, owner, projection)
            }) {
                Ok(id) => (0, id, 0, 0),
                Err(status) => (status as i32, 0, 0, 0),
            }
        }
        RELEASE_ASSIGN if first != 0 && third == 0 => {
            let projection = Some(Win32kSubjectProjection {
                access_state: second,
                primary_token: 0,
                client_token: 0,
            });
            match crate::service_sec_image::with_provider_security_managers(|_, tokens| {
                (&mut *core::ptr::addr_of_mut!(LEASES)).release(tokens, first, owner, projection)
            }) {
                Ok(()) => (0, 0, 0, 0),
                Err(status) => (status as i32, 0, 0, 0),
            }
        }
        _ => (STATUS_INVALID_PARAMETER, 0, 0, 0),
    }
}

/// Called only by canonical shared-ingress terminal completion. Failed token release retains the
/// exact row and is fatal; it must not silently drop an owned reference.
pub(crate) unsafe fn retire_completed(route: PeerRoute, dispatch: LaneDispatchIdentity) {
    if (&*core::ptr::addr_of!(LEASES)).is_empty() {
        return;
    }
    crate::service_sec_image::with_provider_security_managers(|_, tokens| {
        (&mut *core::ptr::addr_of_mut!(LEASES))
            .drain_dispatch(tokens, route, dispatch)
            .map(|_| ())
    })
    .expect("terminal win32k subject lease must release its canonical token references");
}
