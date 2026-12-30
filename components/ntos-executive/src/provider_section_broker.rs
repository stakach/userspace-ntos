//! Dispatch-bound publication of win32k-created native data sections.

use nt_hosted_runtime::CompletionStep;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use nt_component_suspension::{peer_registry::PeerRoute, LaneDispatchIdentity};
use nt_io_manager::{
    win32k_section_create_wire::{self as wire, SectionCreateRequest},
    DeviceId, ExternalDispatchResult, FileId, InformationParameters, IoParameters, IrpId,
};
use nt_memory_manager::{
    CompletedFileQuery, PendingSectionMetadataId, PendingSectionMetadataQueries,
};
use nt_process::native_handle::{NativeHandleCaller, NativeThreadProcessReference};

use crate::exec_handler::section_create::{ReservedGenericDataSection, RoutedSectionAdmission};
use crate::{driver_launch, mounted_volume, spawn_hosts, ExecNtHandler};
use spawn_hosts::shared_ingress::owner::runtime::{self, PhysicalSource};

pub(crate) const OP_CREATE: u64 = 1;
pub(crate) const OP_PUBLISH: u64 = 2;
pub(crate) const OP_ABORT: u64 = 3;
pub(crate) const OP_ACK: u64 = 4;
pub(crate) const OP_CREATE_OBJECT: u64 = nt_io_manager::win32k_mm_section_wire::OP_CREATE_OBJECT;

const STATUS_INVALID_HANDLE: u32 = nt_process::STATUS_INVALID_HANDLE;
const STATUS_INVALID_PARAMETER: u32 = nt_process::STATUS_INVALID_PARAMETER;
const STATUS_INSUFFICIENT_RESOURCES: u32 = nt_process::STATUS_INSUFFICIENT_RESOURCES;
const STATUS_NOT_SUPPORTED: u32 = 0xC000_00BB;
const SEC_IMAGE: u32 = 0x0100_0000;
const STATUS_CANCELLED: u32 = 0xc000_0120;
const RETRY_DELAY: u64 = 1_000_000;

pub(crate) enum SubmitResult {
    Ready((i32, u64, u64, u64)),
    Deferred,
    EffectUncertain,
}

enum CreateFailure { Definite(u32), EffectUncertain }

impl From<u32> for CreateFailure {
    fn from(status: u32) -> Self { Self::Definite(status) }
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Owner {
    route: PeerRoute,
    dispatch: LaneDispatchIdentity,
    caller: NativeHandleCaller,
    token: u64,
}

enum Publication {
    Handle(ReservedGenericDataSection),
    Object { address: u64, physical: PhysicalSource },
}

impl Publication {
    unsafe fn prepare(handler: &mut ExecNtHandler, reserved: ReservedGenericDataSection,
        physical: Option<PhysicalSource>) -> Result<Self, crate::provider_mm_section_objects::PrepareFailure> {
        match physical {
            None => Ok(Self::Handle(reserved)),
            Some(physical) => crate::provider_mm_section_objects::prepare(handler, reserved, physical)
                .map(|address| Self::Object { address, physical }),
        }
    }

    fn value(&self) -> u64 {
        match self {
            Self::Handle(reserved) => reserved.value(),
            Self::Object { address, .. } => *address,
        }
    }

    unsafe fn publish(&mut self, handler: &mut ExecNtHandler) -> Result<u64, u32> {
        match self {
            Self::Handle(reserved) => reserved.publish(handler),
            Self::Object { address, physical } => {
                crate::provider_mm_section_objects::publish(*address, *physical)?;
                Ok(*address)
            }
        }
    }

    unsafe fn abort(mut self, handler: &mut ExecNtHandler) {
        match &mut self {
            Self::Handle(reserved) => reserved.abort(handler),
            Self::Object { address, physical } => {
                if crate::provider_mm_section_objects::abort(handler as *mut _, *address, *physical).is_err() {
                    crate::provider_bugcheck::report(0xc4, [*address, 0, 0, 92]);
                }
            }
        }
    }
}

enum Phase {
    Creating,
    CancelledCreating,
    Reserved(Publication),
    Publishing,
    Aborted,
    PublishedUnacknowledged(Publication),
    EffectUncertain,
}

struct Pending {
    owner: Owner,
    handle: u64,
    phase: Phase,
    metadata: Option<MetadataWork>,
}

enum MetadataPhase {
    Query,
    Pending {
        irp: IrpId,
        length: usize,
    },
    Copying {
        irp: IrpId,
        length: usize,
        offset: usize,
    },
    AckPending {
        irp: IrpId,
    },
    Reserve,
    ReadyReply,
    ReplyEntered,
    Indeterminate,
}

struct MetadataWork {
    reply: u64,
    reference: NativeThreadProcessReference,
    owner_pi: usize,
    request: SectionCreateRequest,
    capture: Option<driver_launch::hosted_file_capture::Capture>,
    origin_driver: u64,
    metadata: PendingSectionMetadataQueries<(), u64>,
    metadata_id: PendingSectionMetadataId,
    reserved: Option<Publication>,
    physical: Option<PhysicalSource>,
    phase: MetadataPhase,
    status: u32,
    cancel_requested: bool,
}

static mut PENDING: Vec<Pending> = Vec::new();
static NEXT_RETRY: AtomicU64 = AtomicU64::new(0);
static CURSOR: AtomicU64 = AtomicU64::new(0);
static EXECUTING: AtomicBool = AtomicBool::new(false);

struct CaptureWork {
    route: PeerRoute,
    dispatch: LaneDispatchIdentity,
    caller: NativeHandleCaller,
    reply: u64,
    token: u64,
    source: PhysicalSource,
    packet: u64,
    length: u64,
    generation: u64,
    op: u64,
    bootstrap: bool,
    phase: CapturePhase,
    retry_100ns: u64,
    uncertain: bool,
}

#[derive(Clone, Copy)]
enum CapturePhase {
    Capture,
    ReadyReply { status: i32, handle: u64 },
    ReplyEntered,
}

static mut CAPTURES: Vec<Option<CaptureWork>> = Vec::new();
static mut CAPTURE_EXECUTING: Vec<usize> = Vec::new();
static CAPTURE_CURSOR: AtomicU64 = AtomicU64::new(0);

/// Admission owns the original physical Call before the root reads a component pool byte.
pub(crate) unsafe fn submit_capture(
    route: PeerRoute, dispatch: LaneDispatchIdentity, caller: NativeHandleCaller,
    reply: u64, source: PhysicalSource, op: u64, packet: u64, length: u64,
    reserved: u64, generation: u64, bootstrap: bool,
) -> SubmitResult {
    use nt_io_manager::win32k_mm_section_wire as mm_wire;
    let expected = if op == OP_CREATE { wire::PACKET_BYTES } else { mm_wire::PACKET_BYTES };
    if reserved != 0 || packet == 0 || length != expected as u64 || generation == 0 {
        return SubmitResult::Ready((STATUS_INVALID_PARAMETER as i32, 0, 0, 0));
    }
    if bootstrap && op != OP_CREATE_OBJECT {
        return SubmitResult::Ready((STATUS_NOT_SUPPORTED as i32, 0, 0, 0));
    }
    let _durable = crate::allocator::enter_durable();
    let token = match runtime::next_service_wait_token() {
        Ok(token) if token != 0 => token,
        _ => return SubmitResult::Ready((STATUS_INSUFFICIENT_RESOURCES as i32, 0, 0, 0)),
    };
    let slot = (&*core::ptr::addr_of!(CAPTURES)).iter().enumerate().find_map(|(index, row)|
        (row.is_none() && !(&*core::ptr::addr_of!(CAPTURE_EXECUTING)).contains(&index))
            .then_some(index));
    if slot.is_none() && (&mut *core::ptr::addr_of_mut!(CAPTURES)).try_reserve(1).is_err() {
        return SubmitResult::Ready((STATUS_INSUFFICIENT_RESOURCES as i32, 0, 0, 0));
    }
    let work = CaptureWork {
        route, dispatch, caller, reply, token, source, packet, length, generation, op,
        bootstrap, phase: CapturePhase::Capture,
        retry_100ns: crate::monotonic_time_100ns(), uncertain: false,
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
        return SubmitResult::Ready((STATUS_INSUFFICIENT_RESOURCES as i32, 0, 0, 0));
    }
    SubmitResult::Deferred
}

unsafe fn position(owner: Owner, handle: u64) -> Option<usize> {
    (&*core::ptr::addr_of!(PENDING))
        .iter()
        .position(|entry| entry.owner == owner && entry.handle == handle)
}

unsafe fn position_owner(owner: Owner) -> Option<usize> {
    (&*core::ptr::addr_of!(PENDING))
        .iter()
        .position(|entry| entry.owner == owner)
}

fn decode_request(bytes: &[u8]) -> Result<SectionCreateRequest, u32> {
    if bytes.len() != wire::PACKET_BYTES {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let request = wire::decode(bytes).map_err(|_| STATUS_INVALID_PARAMETER)?;
    if request.allocation_attributes & SEC_IMAGE != 0 {
        return Err(STATUS_NOT_SUPPORTED);
    }
    Ok(request)
}

unsafe fn create(
    handler: &mut ExecNtHandler,
    route: PeerRoute,
    dispatch: LaneDispatchIdentity,
    caller: NativeHandleCaller,
    request: SectionCreateRequest,
    physical: Option<PhysicalSource>,
    token: u64,
) -> Result<(u64, u64), CreateFailure> {
    let owner_pi = handler.native_section_owner_pi(caller)?;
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
            .map_err(|_| CreateFailure::Definite(STATUS_INSUFFICIENT_RESOURCES))?;
        pending.push(Pending {
            owner,
            handle: 0,
            phase: Phase::Creating,
            metadata: None,
        });
    }
    let result = handler.reserve_generic_data_section(
        caller,
        owner_pi,
        request.desired_access,
        request.object_attributes.unwrap_or(0),
        request.maximum_size.unwrap_or(0),
        request.page_protection,
        request.allocation_attributes,
        request.file_handle,
        None,
    );
    match result {
        Ok(reserved) => {
            let reserved = match Publication::prepare(handler, reserved, physical) {
                Ok(reserved) => reserved,
                Err(crate::provider_mm_section_objects::PrepareFailure::EffectUncertain { address }) => {
                    let index = position(owner, 0).expect("uncertain Section prepare owner");
                    let entry = &mut (&mut *core::ptr::addr_of_mut!(PENDING))[index];
                    entry.handle = address;
                    entry.phase = Phase::EffectUncertain;
                    return Err(CreateFailure::EffectUncertain);
                }
                Err(crate::provider_mm_section_objects::PrepareFailure::Definite(status)) => {
                    if let Some(index) = position(owner, 0) {
                        (&mut *core::ptr::addr_of_mut!(PENDING)).swap_remove(index);
                    }
                    return Err(CreateFailure::Definite(status));
                }
            };
            let handle = reserved.value();
            let Some(index) = position(owner, 0) else {
                reserved.abort(handler);
                return Err(STATUS_INVALID_HANDLE.into());
            };
            let mut reserved = Some(reserved);
            let active = {
                let pending = &mut *core::ptr::addr_of_mut!(PENDING);
                if matches!(pending[index].phase, Phase::Creating) {
                    pending[index].handle = handle;
                    pending[index].phase = Phase::Reserved(reserved.take().unwrap());
                    true
                } else {
                    pending.swap_remove(index);
                    false
                }
            };
            if !active {
                let reserved = reserved.unwrap();
                reserved.abort(handler);
                return Err(STATUS_INVALID_HANDLE.into());
            }
            Ok((token, handle))
        }
        Err(status) => {
            if let Some(index) = position(owner, 0) {
                (&mut *core::ptr::addr_of_mut!(PENDING)).swap_remove(index);
            }
            Err(status.into())
        }
    }
}

pub(crate) unsafe fn submit(
    handler: &mut ExecNtHandler,
    route: PeerRoute,
    dispatch: LaneDispatchIdentity,
    caller: NativeHandleCaller,
    op: u64,
    first: u64,
    second: u64,
    third: u64,
    bytes: Option<&[u8]>,
    token: u64,
    reply: u64,
) -> SubmitResult {
    if !matches!(op, OP_CREATE | OP_CREATE_OBJECT) || third != 0 {
        return SubmitResult::Ready(dispatch_op(
            handler, route, dispatch, caller, op, first, second, third,
        ));
    }
    let Some(bytes) = bytes else {
        return SubmitResult::Ready((STATUS_INVALID_HANDLE as i32, 0, 0, 0));
    };
    let decoded = if op == OP_CREATE_OBJECT {
        (|| {
            use nt_io_manager::win32k_mm_section_wire as mm_wire;
            if bytes.len() != mm_wire::PACKET_BYTES { return Err(STATUS_INVALID_PARAMETER); }
            let physical = runtime::physical_source(route).map_err(|_| STATUS_INVALID_HANDLE)?;
            let request = mm_wire::decode(bytes).map_err(|_| STATUS_INVALID_PARAMETER)?;
            if request.base.allocation_attributes & SEC_IMAGE != 0 { return Err(STATUS_NOT_SUPPORTED); }
            let capture = match request.file_source() {
                mm_wire::SectionFileSource::Object(address) =>
                    Some(driver_launch::win32k_file_owners::capture_section_pointer(address)?),
                _ => None,
            };
            Ok((request.base, Some(physical), capture))
        })()
    } else {
        decode_request(bytes).map(|request| (request, None, None))
    };
    let (request, physical, object_capture) = match decoded {
        Ok(decoded) => decoded,
        Err(status) => return SubmitResult::Ready((status as i32, 0, 0, 0)),
    };
    // DriverEntry has the registered canonical table but no process paging context. Admit
    // only its anonymous committed kernel Sections here; file metadata work needs the full
    // service-loop context and must never be started during bootstrap.
    if handler.loop_ctx.is_none()
        && (op != OP_CREATE_OBJECT || request.file_handle != 0
            || object_capture.is_some()
            || request.allocation_attributes & nt_memory_manager::SECTION_ATTR_SEC_COMMIT == 0)
    {
        return SubmitResult::Ready((0xc000_00a3u32 as i32, 0, 0, 0));
    }
    let source = if object_capture.is_some() || request.file_handle == 0 {
        None
    } else {
        match handler
            .pm
            .lookup_native_section_file_source(caller, request.file_handle)
        {
            Ok(source) => Some(source),
            Err(status) => return SubmitResult::Ready((status as i32, 0, 0, 0)),
        }
    };
    let capture = if let Some(capture) = object_capture {
        capture
    } else {
        let Some(source) = source else {
            return match create(handler, route, dispatch, caller, request, physical, token) {
                Ok(created) => SubmitResult::Ready(result_words(Ok(created))),
                Err(CreateFailure::Definite(status)) => SubmitResult::Ready(result_words(Err(status))),
                Err(CreateFailure::EffectUncertain) => SubmitResult::EffectUncertain,
            };
        };
        let nt_process::HandleObject::RoutedFile { file_id, device_id } = source.object() else {
            return match create(handler, route, dispatch, caller, request, physical, token) {
                Ok(created) => SubmitResult::Ready(result_words(Ok(created))),
                Err(CreateFailure::Definite(status)) => SubmitResult::Ready(result_words(Err(status))),
                Err(CreateFailure::EffectUncertain) => SubmitResult::EffectUncertain,
            };
        };
        match driver_launch::hosted_file_capture::capture(file_id, device_id, source.granted_access()) {
            Ok(capture) => capture,
            Err(status) => return SubmitResult::Ready((status as i32, 0, 0, 0)),
        }
    };
    let _durable = crate::allocator::enter_durable();
    let result = (|| -> Result<(), u32> {
        nt_memory_manager::data_section::check_data_section_file_access(
            request.page_protection,
            capture.granted_access(),
        )?;
        let owner_pi = handler.native_section_owner_pi(caller)?;
        let device_id = capture.device_id();
        let mount = mounted_volume::mount_id_for_live_device(device_id).ok_or(0xc000_0020u32)?;
        let origin_driver = driver_launch::io_manager_mut()
            .device(DeviceId(device_id))
            .ok_or(STATUS_INVALID_HANDLE)?
            .driver_id
            .raw();
        let mut reference = handler.pm.reference_native_requestor(caller)?;
        let mut metadata = PendingSectionMetadataQueries::<(), u64>::new();
        let metadata_id = match metadata.reserve(mount, ()) {
            Ok(id) => id,
            Err(()) => {
                reference
                    .release(&mut handler.pm)
                    .expect("unsubmitted provider Section requestor");
                return Err(STATUS_INSUFFICIENT_RESOURCES);
            }
        };
        if runtime::parked_service_wait_identity(route, dispatch).ok().flatten()
            != Some((reply, token)) {
                reference
                    .release(&mut handler.pm)
                    .expect("unsubmitted provider Section requestor");
                return Err(STATUS_INVALID_HANDLE);
        }
        if (&mut *core::ptr::addr_of_mut!(PENDING))
            .try_reserve(1)
            .is_err()
        {
            reference
                .release(&mut handler.pm)
                .expect("unsubmitted provider Section requestor");
            return Err(STATUS_INSUFFICIENT_RESOURCES);
        }
        let owner = Owner {
            route,
            dispatch,
            caller,
            token,
        };
        (&mut *core::ptr::addr_of_mut!(PENDING)).push(Pending {
            owner,
            handle: 0,
            phase: Phase::Creating,
            metadata: Some(MetadataWork {
                reply,
                reference,
                owner_pi,
                request,
                capture: Some(capture),
                origin_driver,
                metadata,
                metadata_id,
                reserved: None,
                physical,
                phase: MetadataPhase::Query,
                status: 0,
                cancel_requested: false,
            }),
        });
        NEXT_RETRY.store(crate::monotonic_time_100ns(), Ordering::Release);
        Ok(())
    })();
    match result {
        Ok(()) => SubmitResult::Deferred,
        Err(status) => SubmitResult::Ready((status as i32, 0, 0, 0)),
    }
}

fn result_words(result: Result<(u64, u64), u32>) -> (i32, u64, u64, u64) {
    match result {
        Ok((token, handle)) => (0, token, handle, 0),
        Err(status) => (status as i32, 0, 0, 0),
    }
}

/// DriverEntry precedes the hosted process handler. Only the captured initial System caller
/// can create anonymous committed kernel Sections in this phase; publication still uses the
/// ordinary exact owner/token ledger and the same canonical table adopted by the service loop.
pub(crate) fn bootstrap_caller_admitted(caller: NativeHandleCaller) -> bool {
    crate::ps_bootstrap::initial_system_projection().is_some_and(|projection| {
        caller.effective_process() == projection.identity.process_id()
            && caller.original_thread() == projection.identity.thread()
            && caller.mode() == nt_types::AccessMode::KernelMode
    })
}

pub(crate) unsafe fn submit_bootstrap(
    route: PeerRoute,
    dispatch: LaneDispatchIdentity,
    caller: NativeHandleCaller,
    physical: PhysicalSource,
    op: u64,
    first: u64,
    second: u64,
    third: u64,
    bytes: Option<&[u8]>,
    token: u64,
) -> SubmitResult {
    let _durable = crate::allocator::enter_durable();
    if !bootstrap_caller_admitted(caller)
        || crate::service_sec_image::bootstrap_section_table().is_err() {
        return SubmitResult::Ready((STATUS_INVALID_HANDLE as i32, 0, 0, 0));
    }
    if op == OP_CREATE_OBJECT && third == 0 {
            use nt_io_manager::win32k_mm_section_wire as mm_wire;
            let result = (|| -> Result<(u64, u64), CreateFailure> {
                let Some(bytes) = bytes else { return Err(STATUS_INVALID_HANDLE.into()) };
                if bytes.len() != mm_wire::PACKET_BYTES {
                    return Err(STATUS_INVALID_PARAMETER.into());
                }
                let packet = mm_wire::decode(bytes).map_err(|_| STATUS_INVALID_PARAMETER)?;
                let request = packet.base;
                if packet.file_source() != mm_wire::SectionFileSource::Anonymous
                    || request.object_attributes.is_some()
                    || request.allocation_attributes != nt_memory_manager::SECTION_ATTR_SEC_COMMIT
                { return Err(STATUS_NOT_SUPPORTED.into()); }
                nt_memory_manager::data_section::data_section_file_access(request.page_protection)?;
                let size = request.maximum_size.filter(|size| *size != 0)
                    .ok_or(STATUS_INVALID_PARAMETER)?;
                if size > i64::MAX as u64 {
                    return Err(nt_memory_manager::STATUS_SECTION_TOO_BIG.into());
                }
                let owner = Owner { route, dispatch, caller, token };
                {
                    let pending = &mut *core::ptr::addr_of_mut!(PENDING);
                    pending.try_reserve(1).map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
                    pending.push(Pending {
                        owner, handle: 0, phase: Phase::Creating, metadata: None,
                    });
                }
                let identity = {
                    let sections = &mut *crate::service_sec_image::bootstrap_section_table()?;
                    let Some(index) = sections.create_kernel(size, request.page_protection,
                        request.allocation_attributes, nt_memory_manager::GenericSectionBacking::anonymous())
                    else {
                        let slot = position(owner, 0).expect("bootstrap create owner");
                        (&mut *core::ptr::addr_of_mut!(PENDING)).swap_remove(slot);
                        return Err(STATUS_INSUFFICIENT_RESOURCES.into());
                    };
                    sections.section_identity(index).expect("new kernel Section identity")
                };
                let address = match crate::provider_mm_section_objects::prepare_bootstrap(identity, physical) {
                    Ok(address) => address,
                    Err(crate::provider_mm_section_objects::PrepareFailure::EffectUncertain { address }) => {
                        let slot = position(owner, 0).expect("uncertain bootstrap Section owner");
                        let entry = &mut (&mut *core::ptr::addr_of_mut!(PENDING))[slot];
                        entry.handle = address;
                        entry.phase = Phase::EffectUncertain;
                        return Err(CreateFailure::EffectUncertain);
                    }
                    Err(crate::provider_mm_section_objects::PrepareFailure::Definite(status)) => {
                        let slot = position(owner, 0).expect("bootstrap create owner");
                        (&mut *core::ptr::addr_of_mut!(PENDING)).swap_remove(slot);
                        return Err(status.into());
                    }
                };
                let slot = position(owner, 0).expect("bootstrap create owner retained");
                let entry = &mut (&mut *core::ptr::addr_of_mut!(PENDING))[slot];
                entry.handle = address;
                entry.phase = Phase::Reserved(Publication::Object { address, physical });
                Ok((token, address))
            })();
            return match result {
                Ok(created) => SubmitResult::Ready(result_words(Ok(created))),
                Err(CreateFailure::Definite(status)) => SubmitResult::Ready(result_words(Err(status))),
                Err(CreateFailure::EffectUncertain) => SubmitResult::EffectUncertain,
            };
    }
    let result = match op {
        OP_PUBLISH | OP_ABORT | OP_ACK if third == 0 && first != 0 && second != 0 => {
            let owner = Owner { route, dispatch, caller, token: first };
            (|| -> Result<(u64, u64), u32> {
                let index = position(owner, second).ok_or(STATUS_INVALID_HANDLE)?;
                let pending = &mut *core::ptr::addr_of_mut!(PENDING);
                match op {
                    OP_PUBLISH => {
                        let (address, source) = match &pending[index].phase {
                            Phase::Reserved(Publication::Object { address, physical }) =>
                                (*address, *physical),
                            _ => return Err(STATUS_INVALID_HANDLE),
                        };
                        if source != physical || address != second { return Err(STATUS_INVALID_HANDLE); }
                        pending[index].phase = Phase::Publishing;
                        match crate::provider_mm_section_objects::publish(address, physical) {
                            Ok(()) => {
                                pending[index].phase = Phase::PublishedUnacknowledged(
                                    Publication::Object { address, physical });
                                Ok((0, 0))
                            }
                            Err(status) => {
                                pending[index].phase = Phase::EffectUncertain;
                                Err(status)
                            }
                        }
                    }
                    OP_ABORT => {
                        if !matches!(pending[index].phase, Phase::Reserved(Publication::Object { .. })) {
                            return Err(STATUS_INVALID_HANDLE);
                        }
                        crate::provider_mm_section_objects::abort(core::ptr::null_mut(), second, physical)?;
                        pending.swap_remove(index);
                        Ok((0, 0))
                    }
                    OP_ACK => {
                        if !matches!(pending[index].phase, Phase::PublishedUnacknowledged(_)) {
                            return Err(STATUS_INVALID_HANDLE);
                        }
                        pending.swap_remove(index);
                        Ok((0, 0))
                    }
                    _ => unreachable!(),
                }
            })()
        }
        _ => Err(STATUS_INVALID_PARAMETER),
    };
    SubmitResult::Ready(result_words(result))
}

enum MetadataStep {
    Progress,
    Wait,
    Replied,
    Cancelled,
}

impl MetadataWork {
    unsafe fn ready_for_nested_step(&self, owner: Owner, owner_cancelled: bool) -> bool {
        use nt_memory_manager::section_metadata_progress::SectionMetadataProgress as Progress;
        let cancelled = runtime::retained_service_cancelled(
            owner.route, owner.dispatch, self.reply, owner.token,
        );
        let provider_ready = || self.capture.as_ref().is_some_and(|capture|
            driver_launch::provider_section_target_dispatch_ready(DeviceId(capture.device_id())));
        let progress = match self.phase {
            MetadataPhase::Indeterminate => Progress::Indeterminate,
            MetadataPhase::ReplyEntered => Progress::AwaitingReply {
                acknowledged: runtime::retained_service_reply_acknowledged(
                    owner.route, owner.dispatch, self.reply, owner.token,
                ).unwrap_or(false),
                cancelled,
            },
            MetadataPhase::Pending { irp, .. } => Progress::AwaitingCompletion {
                completion_ready: driver_launch::nested_file_irp_completion_ready_exact(irp.raw()),
                cancel_pending: (cancelled || owner_cancelled) && !self.cancel_requested,
                provider_ready: provider_ready(),
            },
            MetadataPhase::Copying { .. } | MetadataPhase::AckPending { .. } =>
                Progress::CopyOrAcknowledge { provider_ready: provider_ready() },
            _ if cancelled => Progress::Local,
            _ if owner_cancelled => Progress::Indeterminate,
            MetadataPhase::Query if self.metadata.next_query(self.metadata_id).is_some() =>
                Progress::Query { provider_ready: provider_ready() },
            MetadataPhase::ReadyReply => if runtime::retained_service_reply_not_entered(
                owner.route, owner.dispatch, self.reply, owner.token,
            ).unwrap_or(false) { Progress::Local } else { Progress::Indeterminate },
            MetadataPhase::Query | MetadataPhase::Reserve => Progress::Local,
        };
        progress.ready()
    }

    unsafe fn advance(
        &mut self,
        handler: *mut ExecNtHandler,
        owner: Owner,
        cancelled: bool,
    ) -> MetadataStep {
        use spawn_hosts::shared_ingress::owner::runtime;
        let cancelled = cancelled
            || runtime::retained_service_cancelled(
                owner.route,
                owner.dispatch,
                self.reply,
                owner.token,
            );
        match self.phase {
            MetadataPhase::Query => {
                if cancelled {
                    return MetadataStep::Cancelled;
                }
                let Some(class) = self.metadata.next_query(self.metadata_id) else {
                    self.phase = MetadataPhase::Reserve;
                    return MetadataStep::Progress;
                };
                let length = if class == nt_fs::FILE_STANDARD_INFORMATION {
                    24
                } else {
                    8
                };
                let capture = self
                    .capture
                    .as_ref()
                    .expect("provider Section File capture");
                let mut output = [0u8; 24];
                let result = driver_launch::io_manager_mut().build_and_dispatch_external_to_device(
                    nt_types::ClientId(driver_launch::IO_MANAGER_COMPONENT_ID),
                    DeviceId(capture.device_id()),
                    Some(FileId(capture.file_id())),
                    0,
                    0,
                    nt_io_abi::major::IRP_MJ_QUERY_INFORMATION,
                    IoParameters::QueryInformation(InformationParameters {
                        info_class: class,
                        length: length as u32,
                    }),
                    0,
                    length as u32,
                    &mut output[..length],
                );
                match result {
                    Ok(ExternalDispatchResult::Completed {
                        status,
                        information,
                        ..
                    }) => {
                        assert!(self.metadata.complete_inline(
                            self.metadata_id,
                            CompletedFileQuery {
                                status: status.raw() as u32,
                                information,
                                output: &output[..length],
                            }
                        ));
                    }
                    Ok(ExternalDispatchResult::Pending { irp_id }) => {
                        assert!(self.metadata.bind_pending(self.metadata_id, irp_id.raw()));
                        self.phase = MetadataPhase::Pending {
                            irp: irp_id,
                            length,
                        };
                    }
                    Err(status) => {
                        assert!(self.metadata.complete_inline(
                            self.metadata_id,
                            CompletedFileQuery {
                                status: status.raw() as u32,
                                information: 0,
                                output: &[],
                            }
                        ));
                    }
                }
                MetadataStep::Progress
            }
            MetadataPhase::Pending { irp, length } => {
                let mut cancel_sent = false;
                if cancelled && !self.cancel_requested
                    && self.capture.as_ref().is_some_and(|capture|
                        driver_launch::provider_section_target_dispatch_ready(DeviceId(capture.device_id())))
                {
                    self.cancel_requested = true;
                    cancel_sent = true;
                    let _ = driver_launch::cancel_irp_if_pending(irp.raw());
                }
                let Some(completion) = driver_launch::completed_irp_exact(irp.raw()) else {
                    return if cancel_sent { MetadataStep::Progress } else { MetadataStep::Wait };
                };
                let capture = self
                    .capture
                    .as_ref()
                    .expect("pending provider Section File capture");
                if completion.client_id != driver_launch::IO_MANAGER_COMPONENT_ID
                    || completion.driver_id != self.origin_driver
                    || completion.file_id != capture.file_id()
                    || completion.device_id != capture.device_id()
                    || completion.requestor_tid != 0
                    || completion.major != nt_io_abi::major::IRP_MJ_QUERY_INFORMATION
                    || !self.metadata.terminal(
                        self.metadata_id,
                        irp.raw(),
                        completion.status,
                        completion.information,
                    )
                {
                    self.phase = MetadataPhase::Indeterminate;
                    return MetadataStep::Wait;
                }
                self.phase = if completion.status == 0 && completion.information == length as u64 {
                    MetadataPhase::Copying {
                        irp,
                        length,
                        offset: 0,
                    }
                } else {
                    MetadataPhase::AckPending { irp }
                };
                MetadataStep::Progress
            }
            MetadataPhase::Copying {
                irp,
                length,
                offset,
            } => {
                let mut bytes = [0u8; 24];
                let remaining = length - offset;
                let copied = match crate::completion_retry::step(
                    driver_launch::copy_completed_irp_output_exact(
                        irp.raw(),
                        offset as u64,
                        &mut bytes[..remaining],
                    ),
                ) {
                    CompletionStep::Done(copied) if copied != 0 && copied <= remaining => copied,
                    _ => return MetadataStep::Wait,
                };
                assert!(self.metadata.append(
                    self.metadata_id,
                    irp.raw(),
                    offset,
                    &bytes[..copied]
                ));
                let next = offset + copied;
                self.phase = if next == length {
                    MetadataPhase::AckPending { irp }
                } else {
                    MetadataPhase::Copying {
                        irp,
                        length,
                        offset: next,
                    }
                };
                MetadataStep::Progress
            }
            MetadataPhase::AckPending { irp } => {
                self.phase = MetadataPhase::Indeterminate;
                match crate::completion_retry::step_status(
                    driver_launch::io_manager_mut().acknowledge_completed_irp_strict(irp),
                ) {
                    CompletionStep::Done(_) => {}
                    CompletionStep::Retry => {
                        self.phase = MetadataPhase::AckPending { irp };
                        return MetadataStep::Wait;
                    }
                    CompletionStep::Failed(_) => return MetadataStep::Wait,
                }
                assert!(self
                    .metadata
                    .acknowledge_backend(self.metadata_id, irp.raw()));
                self.phase = MetadataPhase::Query;
                MetadataStep::Progress
            }
            MetadataPhase::Reserve => {
                let (_, result) = self
                    .metadata
                    .take_terminal(self.metadata_id)
                    .expect("provider Section metadata terminal");
                let metadata = match result {
                    Ok(metadata) => metadata,
                    Err(status) => {
                        self.capture.take();
                        self.status = status;
                        self.phase = MetadataPhase::ReadyReply;
                        return MetadataStep::Progress;
                    }
                };
                if cancelled {
                    self.capture.take();
                    return MetadataStep::Cancelled;
                }
                if let Err(status) = self.reference.validate(&(*handler).pm) {
                    self.capture.take();
                    self.status = status;
                    self.phase = MetadataPhase::ReadyReply;
                    return MetadataStep::Progress;
                }
                let admission = RoutedSectionAdmission {
                    capture: self
                        .capture
                        .take()
                        .expect("provider Section admission capture"),
                    metadata,
                };
                match (&mut *handler).reserve_generic_data_section(
                    owner.caller,
                    self.owner_pi,
                    self.request.desired_access,
                    self.request.object_attributes.unwrap_or(0),
                    self.request.maximum_size.unwrap_or(0),
                    self.request.page_protection,
                    self.request.allocation_attributes,
                    self.request.file_handle,
                    Some(admission),
                ) {
                    Ok(reserved) => match Publication::prepare(&mut *handler, reserved, self.physical) {
                        Ok(publication) => self.reserved = Some(publication),
                        Err(crate::provider_mm_section_objects::PrepareFailure::EffectUncertain { address }) => {
                            let index = position(owner, 0).expect("uncertain metadata Section owner");
                            let entry = &mut (&mut *core::ptr::addr_of_mut!(PENDING))[index];
                            entry.handle = address;
                            entry.phase = Phase::EffectUncertain;
                            self.phase = MetadataPhase::Indeterminate;
                            return MetadataStep::Wait;
                        }
                        Err(crate::provider_mm_section_objects::PrepareFailure::Definite(status)) =>
                            self.status = status,
                    },
                    Err(status) => self.status = status,
                }
                self.phase = MetadataPhase::ReadyReply;
                MetadataStep::Progress
            }
            MetadataPhase::ReadyReply => {
                if cancelled {
                    return MetadataStep::Cancelled;
                }
                if self.reference.validate(&(*handler).pm).is_err() {
                    self.status = STATUS_CANCELLED;
                    if let Some(reserved) = self.reserved.take() {
                        reserved.abort(&mut *handler);
                    }
                }
                self.phase = MetadataPhase::ReplyEntered;
                let handle = self
                    .reserved
                    .as_ref()
                    .map_or(0, Publication::value);
                if runtime::wake_section_create_service(
                    owner.route,
                    owner.dispatch,
                    self.reply,
                    owner.token,
                    self.status as i32,
                    handle,
                )
                .is_err()
                    && matches!(
                        runtime::retained_service_reply_not_entered(
                            owner.route,
                            owner.dispatch,
                            self.reply,
                            owner.token,
                        ),
                        Ok(true)
                    )
                {
                    self.phase = MetadataPhase::ReadyReply;
                }
                if matches!(self.phase, MetadataPhase::ReplyEntered) {
                    MetadataStep::Progress
                } else {
                    MetadataStep::Wait
                }
            }
            MetadataPhase::ReplyEntered => {
                if matches!(
                    runtime::reconcile_retained_service_reply(
                        owner.route,
                        owner.dispatch,
                        self.reply,
                        owner.token,
                    ),
                    Ok(true)
                ) {
                    runtime::retire_stopped_acknowledged_retained_service(
                        owner.route,
                        owner.dispatch,
                        self.reply,
                        owner.token,
                    )
                    .expect("acknowledged provider Section Reply retirement");
                    return MetadataStep::Replied;
                }
                if cancelled {
                    return MetadataStep::Cancelled;
                }
                MetadataStep::Wait
            }
            MetadataPhase::Indeterminate => MetadataStep::Wait,
        }
    }
}

enum CaptureStep { Progress, Wait, Finished, Transferred }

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

    fn eligible_with_handler(&self, handler_available: bool) -> bool {
        !self.uncertain && (handler_available || self.bootstrap)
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

    unsafe fn rollback_unpublished(&self, handler: *mut ExecNtHandler, handle: u64) {
        let owner = Owner { route: self.route, dispatch: self.dispatch,
            caller: self.caller, token: self.token };
        let Some(index) = position(owner, handle) else { return };
        if !matches!((&*core::ptr::addr_of!(PENDING))[index].phase, Phase::Reserved(_)) { return }
        let entry = (&mut *core::ptr::addr_of_mut!(PENDING)).swap_remove(index);
        if let Phase::Reserved(publication) = entry.phase {
            if handler.is_null() {
                if let Publication::Object { address, physical } = publication {
                    if crate::provider_mm_section_objects::abort(core::ptr::null_mut(), address, physical).is_err() {
                        crate::provider_bugcheck::report(0xc4, [address, 0, 0, 93]);
                    }
                }
            } else { publication.abort(&mut *handler); }
        }
    }

    unsafe fn advance(&mut self, handler: *mut ExecNtHandler, now: u64) -> CaptureStep {
        if self.uncertain || now < self.deadline() { return CaptureStep::Wait; }
        if matches!(self.phase, CapturePhase::ReplyEntered) {
            let acknowledged = match runtime::reconcile_retained_service_reply(
                self.route, self.dispatch, self.reply, self.token,
            ) {
                Ok(acknowledged) => acknowledged,
                Err(_) => { self.uncertain = true; return CaptureStep::Wait; }
            };
            if !acknowledged {
                self.retry_100ns = now.saturating_add(RETRY_DELAY);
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
            if let CapturePhase::ReadyReply { status: 0, handle } = self.phase {
                self.rollback_unpublished(handler, handle);
            }
            if runtime::acknowledge_retained_service_cancellation(
                self.route, self.dispatch, self.reply, self.token,
            ).is_err() { self.uncertain = true; return CaptureStep::Wait; }
            return CaptureStep::Finished;
        }
        if !self.source_current() { self.uncertain = true; return CaptureStep::Wait; }
        match self.phase {
            CapturePhase::Capture => {
                self.phase = match crate::win32k_subsystem::try_capture_root_provider_pool_packet_by_generation(
                    self.packet, self.length as usize, self.generation,
                ) {
                    Ok((_, bytes)) => {
                        if !self.source_current() { self.uncertain = true; return CaptureStep::Wait; }
                        let result = if self.bootstrap {
                            submit_bootstrap(self.route, self.dispatch, self.caller, self.source,
                                self.op, self.packet, self.length, 0, Some(&bytes), self.token)
                        } else {
                            if handler.is_null() { self.uncertain = true; return CaptureStep::Wait; }
                            submit(&mut *handler, self.route, self.dispatch, self.caller,
                                self.op, self.packet, self.length, 0, Some(&bytes), self.token, self.reply)
                        };
                        match result {
                            SubmitResult::Deferred => return CaptureStep::Transferred,
                            SubmitResult::EffectUncertain => {
                                self.uncertain = true;
                                return CaptureStep::Wait;
                            }
                            SubmitResult::Ready((status, _, handle, _)) =>
                                CapturePhase::ReadyReply { status, handle },
                        }
                    }
                    Err(crate::win32k_subsystem::RootPoolError::BusyNoEffect) => {
                        self.retry_100ns = now.saturating_add(RETRY_DELAY);
                        return CaptureStep::Wait;
                    }
                    Err(crate::win32k_subsystem::RootPoolError::InvalidIdentity) =>
                        CapturePhase::ReadyReply { status: STATUS_INVALID_HANDLE as i32, handle: 0 },
                    Err(crate::win32k_subsystem::RootPoolError::InsufficientResources) =>
                        CapturePhase::ReadyReply { status: STATUS_INSUFFICIENT_RESOURCES as i32, handle: 0 },
                    Err(crate::win32k_subsystem::RootPoolError::Indeterminate) => {
                        self.uncertain = true; return CaptureStep::Wait;
                    }
                };
                CaptureStep::Progress
            }
            CapturePhase::ReadyReply { status, handle } => {
                self.phase = CapturePhase::ReplyEntered;
                self.retry_100ns = now.saturating_add(RETRY_DELAY);
                if runtime::wake_section_create_service(
                    self.route, self.dispatch, self.reply, self.token, status, handle,
                ).is_err() && matches!(runtime::retained_service_reply_not_entered(
                    self.route, self.dispatch, self.reply, self.token,
                ), Ok(true)) {
                    self.phase = CapturePhase::ReadyReply { status, handle };
                    return CaptureStep::Wait;
                }
                CaptureStep::Progress
            }
            CapturePhase::ReplyEntered => unreachable!(),
        }
    }
}

unsafe fn capture_next_deadline(handler_available: bool) -> Option<u64> {
    (&*core::ptr::addr_of!(CAPTURES)).iter().flatten()
        .filter(|work| work.eligible_with_handler(handler_available))
        .map(|work| work.deadline()).min()
}

/// The capture retry deadline that gates `nested_work_ready` (#656).
pub(crate) unsafe fn nested_next_deadline() -> Option<u64> {
    capture_next_deadline(crate::service_sec_image::section_create_handler_available())
}

pub(crate) unsafe fn bootstrap_capture_ready() -> bool {
    let now = crate::monotonic_time_100ns();
    (&*core::ptr::addr_of!(CAPTURES)).iter().flatten().any(|work|
        work.bootstrap && work.eligible_with_handler(false) && work.deadline() <= now)
}

unsafe fn redrive_capture(handler: *mut ExecNtHandler) -> bool {
    let _durable = crate::allocator::enter_durable();
    let count = (&*core::ptr::addr_of!(CAPTURES)).len();
    if count == 0 { return false; }
    let start = CAPTURE_CURSOR.load(Ordering::Relaxed) as usize % count;
    let now = crate::monotonic_time_100ns();
    let handler_available = !handler.is_null();
    let Some((index, mut work)) = (0..count).find_map(|step| {
        let index = (start + step) % count;
        if (&*core::ptr::addr_of!(CAPTURE_EXECUTING)).contains(&index) { return None }
        if !(&*core::ptr::addr_of!(CAPTURES))[index].as_ref()
            .is_some_and(|work| work.eligible_with_handler(handler_available)
                && work.deadline() <= now) { return None }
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
            CaptureStep::Finished | CaptureStep::Transferred => {
                progressed = true; finished = true; break;
            }
        }
    }
    if !finished { (&mut *core::ptr::addr_of_mut!(CAPTURES))[index] = Some(work); }
    assert_eq!((&mut *core::ptr::addr_of_mut!(CAPTURE_EXECUTING)).pop(), Some(index));
    progressed
}

/// The metadata retry deadline. With `nested_next_deadline` it is this broker's registry entry.
pub(crate) fn metadata_next_deadline() -> Option<u64> {
    let handler_available = crate::service_sec_image::section_create_handler_available();
    (handler_available && (EXECUTING.load(Ordering::Acquire)
        || unsafe {
            (&*core::ptr::addr_of!(PENDING))
                .iter()
                .any(|entry| entry.metadata.as_ref().is_some_and(|work|
                    !matches!(work.phase, MetadataPhase::Indeterminate)))
        }))
    .then(|| crate::completion_retry::row_deadline(NEXT_RETRY.load(Ordering::Acquire)))
}

pub(crate) fn next_deadline() -> Option<u64> {
    match (metadata_next_deadline(), unsafe { nested_next_deadline() }) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (Some(a), None) | (None, Some(a)) => Some(a),
        (None, None) => None,
    }
}

pub(crate) fn wake_due(now: u64) -> u64 {
    u64::from(next_deadline().is_some_and(|deadline| now >= deadline))
}

pub(crate) unsafe fn nested_work_ready() -> bool {
    let handler_available = crate::service_sec_image::section_create_handler_available();
    capture_next_deadline(handler_available)
        .is_some_and(|deadline| crate::monotonic_time_100ns() >= deadline)
        || (handler_available && !EXECUTING.load(Ordering::Acquire)
        && (&*core::ptr::addr_of!(PENDING)).iter().any(|entry| {
            entry.metadata.as_ref().is_some_and(|work| work.ready_for_nested_step(
                entry.owner, matches!(entry.phase, Phase::CancelledCreating),
            ))
        }))
}

pub(crate) unsafe fn redrive_nested_ready(handler: *mut ExecNtHandler) -> bool {
    redrive_one(handler, true)
}

pub(crate) unsafe fn redrive(handler: *mut ExecNtHandler) -> bool {
    redrive_one(handler, false)
}

unsafe fn redrive_one(handler: *mut ExecNtHandler, nested: bool) -> bool {
    if !nested && next_deadline().is_none_or(|deadline| crate::monotonic_time_100ns() < deadline) {
        return false;
    }
    if redrive_capture(handler) { return true; }
    if handler.is_null() { return false; }
    if EXECUTING.swap(true, Ordering::AcqRel) {
        return false;
    }
    let _durable = crate::allocator::enter_durable();
    let count = (&*core::ptr::addr_of!(PENDING)).len();
    if count == 0 {
        EXECUTING.store(false, Ordering::Release);
        return false;
    }
    let start = CURSOR.load(Ordering::Relaxed) as usize % count;
    let selected = (0..count).find_map(|step| {
        let index = (start + step) % count;
        let entry = &mut (&mut *core::ptr::addr_of_mut!(PENDING))[index];
        if !entry.metadata.as_ref().is_some_and(|work| work.ready_for_nested_step(
            entry.owner, matches!(entry.phase, Phase::CancelledCreating),
        )) { return None; }
        entry.metadata.take().map(|work| (entry.owner, work, index))
    });
    let mut progressed = false;
    if let Some((owner, mut work, selected_index)) = selected {
        CURSOR.store(selected_index as u64 + 1, Ordering::Relaxed);
        let mut step = MetadataStep::Progress;
        for _ in 0..8 {
            let cancelled = position_owner(owner).is_some_and(|index| {
                matches!(
                    (&*core::ptr::addr_of!(PENDING))[index].phase,
                    Phase::CancelledCreating,
                )
            });
            if !work.ready_for_nested_step(owner, cancelled) { break; }
            step = work.advance(handler, owner, cancelled);
            progressed |= matches!(step, MetadataStep::Progress | MetadataStep::Replied);
            if !matches!(step, MetadataStep::Progress) {
                break;
            }
        }
        let Some(index) = position_owner(owner) else {
            panic!("provider Section metadata lost its broker owner");
        };
        match step {
            MetadataStep::Replied => {
                work.reference
                    .release(&mut (*handler).pm)
                    .expect("acknowledged provider Section requestor");
                if matches!(
                    (&*core::ptr::addr_of!(PENDING))[index].phase,
                    Phase::CancelledCreating,
                ) {
                    if let Some(reserved) = work.reserved.take() {
                        reserved.abort(&mut *handler);
                    }
                    (&mut *core::ptr::addr_of_mut!(PENDING)).swap_remove(index);
                } else if let Some(reserved) = work.reserved.take() {
                    let handle = reserved.value();
                    let entry = &mut (&mut *core::ptr::addr_of_mut!(PENDING))[index];
                    entry.handle = handle;
                    entry.phase = Phase::Reserved(reserved);
                } else {
                    (&mut *core::ptr::addr_of_mut!(PENDING)).swap_remove(index);
                }
            }
            MetadataStep::Cancelled => {
                if !spawn_hosts::shared_ingress::owner::runtime::retained_service_cancelled(
                    owner.route,
                    owner.dispatch,
                    work.reply,
                    owner.token,
                ) {
                    (&mut *core::ptr::addr_of_mut!(PENDING))[index].metadata = Some(work);
                    NEXT_RETRY.store(
                        crate::monotonic_time_100ns().saturating_add(RETRY_DELAY),
                        Ordering::Release,
                    );
                    EXECUTING.store(false, Ordering::Release);
                    return progressed;
                }
                if let Some(reserved) = work.reserved.take() {
                    reserved.abort(&mut *handler);
                }
                work.capture.take();
                spawn_hosts::shared_ingress::owner::runtime::acknowledge_retained_service_cancellation(
                    owner.route, owner.dispatch, work.reply, owner.token,
                ).expect("cancelled provider Section Reply retirement");
                work.reference
                    .release(&mut (*handler).pm)
                    .expect("cancelled provider Section requestor");
                (&mut *core::ptr::addr_of_mut!(PENDING)).swap_remove(index);
                progressed = true;
            }
            _ => (&mut *core::ptr::addr_of_mut!(PENDING))[index].metadata = Some(work),
        }
    }
    NEXT_RETRY.store(
        crate::monotonic_time_100ns().saturating_add(RETRY_DELAY),
        Ordering::Release,
    );
    EXECUTING.store(false, Ordering::Release);
    progressed
}

unsafe fn publish(handler: &mut ExecNtHandler, owner: Owner, handle: u64) -> Result<(), u32> {
    let index = position(owner, handle).ok_or(STATUS_INVALID_HANDLE)?;
    let mut reserved = {
        let pending = &mut *core::ptr::addr_of_mut!(PENDING);
        if !matches!(pending[index].phase, Phase::Reserved(_)) {
            return Err(STATUS_INVALID_HANDLE);
        }
        let Phase::Reserved(reserved) =
            core::mem::replace(&mut pending[index].phase, Phase::Publishing)
        else {
            unreachable!()
        };
        reserved
    };
    match reserved.publish(handler) {
        Ok(value) => {
            assert_eq!(
                value, handle,
                "Section publication changed its reserved handle"
            );
            let index = position(owner, handle).ok_or(STATUS_INVALID_HANDLE)?;
            (&mut *core::ptr::addr_of_mut!(PENDING))[index].phase = Phase::PublishedUnacknowledged(reserved);
            Ok(())
        }
        Err(status) => {
            reserved.abort(handler);
            let index = position(owner, handle).ok_or(STATUS_INVALID_HANDLE)?;
            (&mut *core::ptr::addr_of_mut!(PENDING))[index].phase = Phase::Aborted;
            Err(status)
        }
    }
}

unsafe fn abort(handler: &mut ExecNtHandler, owner: Owner, handle: u64) -> Result<(), u32> {
    let index = position(owner, handle).ok_or(STATUS_INVALID_HANDLE)?;
    if !matches!(
        (&*core::ptr::addr_of!(PENDING))[index].phase,
        Phase::Reserved(_) | Phase::Aborted
    ) {
        return Err(STATUS_INVALID_HANDLE);
    }
    let pending = (&mut *core::ptr::addr_of_mut!(PENDING)).swap_remove(index);
    if let Phase::Reserved(reserved) = pending.phase {
        reserved.abort(handler);
    }
    Ok(())
}

unsafe fn dispatch_op(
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
            match op {
                OP_PUBLISH => publish(handler, owner, second).map(|()| (0, 0)),
                OP_ABORT => abort(handler, owner, second).map(|()| (0, 0)),
                OP_ACK => {
                    let index = match position(owner, second) {
                        Some(index) => index,
                        None => return (STATUS_INVALID_HANDLE as i32, 0, 0, 0),
                    };
                    if !matches!(
                        (&*core::ptr::addr_of!(PENDING))[index].phase,
                        Phase::PublishedUnacknowledged(_)
                    ) {
                        Err(STATUS_INVALID_HANDLE)
                    } else {
                        (&mut *core::ptr::addr_of_mut!(PENDING)).swap_remove(index);
                        Ok((0, 0))
                    }
                }
                _ => unreachable!(),
            }
        }
        _ => Err(STATUS_INVALID_PARAMETER),
    };
    result_words(result)
}

/// Called after exact physical dispatch retirement, not merely after a Reply is sent.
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
        let phase = match (&*core::ptr::addr_of!(PENDING))[index].phase {
            Phase::Creating => 0,
            Phase::Reserved(_) => 1,
            Phase::Aborted => 2,
            Phase::Publishing => 3,
            Phase::PublishedUnacknowledged(_) => 4,
            Phase::CancelledCreating => 5,
            Phase::EffectUncertain => 6,
        };
        match phase {
            0 => {
                (&mut *core::ptr::addr_of_mut!(PENDING))[index].phase = Phase::CancelledCreating;
                index += 1;
            }
            1 | 2 => {
                let entry = (&mut *core::ptr::addr_of_mut!(PENDING)).swap_remove(index);
                if let Phase::Reserved(reserved) = entry.phase {
                    reserved.abort(handler);
                }
            }
            3 | 4 => {
                (&mut *core::ptr::addr_of_mut!(PENDING))[index].phase = Phase::EffectUncertain;
                index += 1;
            }
            _ => index += 1,
        }
    }
}
