//! Provider File-object service operations.

use super::*;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use nt_component_suspension::{peer_registry::PeerRoute, LaneDispatchIdentity};
use nt_process::native_handle::NativeHandleCaller;
use nt_io_manager::consumer_file_projection::PreparedConsumerFileReference;
use spawn_hosts::shared_ingress::owner::runtime::{self, PhysicalDomain, PhysicalSource};

const STATUS_INVALID_HANDLE: i32 = nt_process::STATUS_INVALID_HANDLE as i32;
const STATUS_INSUFFICIENT_RESOURCES: i32 = nt_process::STATUS_INSUFFICIENT_RESOURCES as i32;
const STATUS_INVALID_PARAMETER: i32 = nt_process::STATUS_INVALID_PARAMETER as i32;
const STATUS_BUFFER_OVERFLOW: i32 = 0x8000_0005u32 as i32;
const RETRY_100NS: u64 = 1_000_000;

enum DeviceNamePhase { Capture, Lookup, Publish, ReadyReply, ReplyEntered }

/// The original physical Call, exact Reply, and component packet generation remain one owner.
struct DeviceNameWork {
    route: PeerRoute,
    dispatch: LaneDispatchIdentity,
    reply: u64,
    token: u64,
    source: PhysicalSource,
    caller: NativeHandleCaller,
    packet: u64,
    length: usize,
    handle: u64,
    generation: u64,
    lease: Option<crate::win32k_subsystem::ProviderPoolPacketLease>,
    encoded: Option<Vec<u8>>,
    phase: DeviceNamePhase,
    status: i32,
    required: u64,
    file_id: u64,
    uncertain: bool,
}

static mut DEVICE_NAME_WORK: Vec<DeviceNameWork> = Vec::new();
static DEVICE_NAME_ACTIVE: AtomicBool = AtomicBool::new(false);
static DEVICE_NAME_NEXT_RETRY: AtomicU64 = AtomicU64::new(0);

enum FileReferencePhase { Build, ReleaseOwner, ReadyReply, ReplyEntered, CancelCleanup }

/// One physical Call and one preheld canonical File reference per handle-reference request.
struct FileReferenceWork {
    route: PeerRoute,
    dispatch: LaneDispatchIdentity,
    reply: u64,
    token: u64,
    source: PhysicalSource,
    caller: NativeHandleCaller,
    handle: u64,
    row_id: u64,
    prepared: Option<PreparedConsumerFileReference>,
    granted: u32,
    attributes: u32,
    status: i32,
    pointer: u64,
    phase: FileReferencePhase,
    uncertain: bool,
}

static mut FILE_REFERENCE_WORK: Vec<FileReferenceWork> = Vec::new();

#[derive(Clone, Copy)]
enum RelatedDeviceKind { Ordinary, Video }

enum RelatedDevicePhase { Resolve, ReadyReply, ReplyEntered, ReleaseAfterAck, CancelCleanup }

/// A preheld exact FileObject pointer reference pins the ordinary or video projection while
/// this physical Call waits for a newly attached top Device's consumer-local pool body.
struct RelatedDeviceWork {
    route: PeerRoute,
    dispatch: LaneDispatchIdentity,
    reply: u64,
    token: u64,
    source: PhysicalSource,
    domain: nt_io_manager::HostedDomainIdentity,
    object: u64,
    kind: RelatedDeviceKind,
    status: i32,
    device: u64,
    phase: RelatedDevicePhase,
    uncertain: bool,
}

static mut RELATED_DEVICE_WORK: Vec<RelatedDeviceWork> = Vec::new();

unsafe fn submit_related_device(
    route: PeerRoute, dispatch: LaneDispatchIdentity, reply: u64,
    source: PhysicalSource, object: u64,
) -> Option<(i32, u64, u64, u64)> {
    let PhysicalDomain::Provider { catalog, domain: provider } = source.domain else {
        return Some((STATUS_INVALID_HANDLE, 0, 0, 0));
    };
    let domain = match crate::driver_launch::win32k_device_consumer::retained_consumer_domain(
        catalog, provider, source.pml4,
    ) {
        Ok(domain) => domain,
        Err(status) => return Some((status, 0, 0, 0)),
    };
    let _durable = crate::allocator::enter_durable();
    let token = match runtime::next_service_wait_token() {
        Ok(token) if token != 0 => token,
        _ => return Some((STATUS_INSUFFICIENT_RESOURCES, 0, 0, 0)),
    };
    let rows = &mut *core::ptr::addr_of_mut!(RELATED_DEVICE_WORK);
    if rows.try_reserve(1).is_err() {
        return Some((STATUS_INSUFFICIENT_RESOURCES, 0, 0, 0));
    }
    let kind = if crate::video_device::video_file_projection_contains(object) {
        RelatedDeviceKind::Video
    } else {
        RelatedDeviceKind::Ordinary
    };
    let reference = match kind {
        RelatedDeviceKind::Video =>
            crate::video_device::reference_video_file_pointer(domain, object),
        RelatedDeviceKind::Ordinary =>
            crate::driver_launch::win32k_file_owners::reference_pointer(domain, object),
    };
    if let Err(status) = reference {
        return Some((status, 0, 0, 0));
    }
    rows.push(RelatedDeviceWork {
        route, dispatch, reply, token, source, domain, object, kind,
        status: 0, device: 0, phase: RelatedDevicePhase::Resolve, uncertain: false,
    });
    if runtime::park_retained_service(route, token).is_err() {
        let mut work = rows.pop().expect("unparked related Device owner");
        if work.release_pointer().is_err() {
            work.uncertain = true;
            rows.push(work);
        }
        return Some((STATUS_INSUFFICIENT_RESOURCES, 0, 0, 0));
    }
    DEVICE_NAME_NEXT_RETRY.store(crate::monotonic_time_100ns(), Ordering::Release);
    None
}

impl RelatedDeviceWork {
    unsafe fn source_current(&self) -> bool {
        let provider_current = match self.source.domain {
            PhysicalDomain::Provider { catalog, domain } =>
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

    unsafe fn release_pointer(&mut self) -> Result<(), i32> {
        if self.object == 0 { return Ok(()); }
        match self.kind {
            RelatedDeviceKind::Video => {
                crate::video_device::release_video_file_projection(self.domain, self.object)?;
            }
            RelatedDeviceKind::Ordinary => {
                crate::driver_launch::win32k_file_owners::dereference_pointer(self.domain, self.object)?;
            }
        }
        self.object = 0;
        Ok(())
    }

    unsafe fn advance(&mut self) -> DeviceNameStep {
        use crate::driver_launch::win32k_device_consumer::ProjectionError;
        if self.uncertain { return DeviceNameStep::Wait; }
        if !matches!(self.phase, RelatedDevicePhase::CancelCleanup)
            && runtime::retained_service_cancelled(
                self.route, self.dispatch, self.reply, self.token,
            ) {
            if runtime::acknowledge_retained_service_cancellation(
                self.route, self.dispatch, self.reply, self.token,
            ).is_err() { self.uncertain = true; return DeviceNameStep::Wait; }
            self.phase = RelatedDevicePhase::CancelCleanup;
        }
        if matches!(self.phase, RelatedDevicePhase::CancelCleanup) {
            if self.release_pointer().is_err() { return DeviceNameStep::Wait; }
            return DeviceNameStep::Finished;
        }
        if matches!(self.phase, RelatedDevicePhase::ReleaseAfterAck) {
            if self.release_pointer().is_err() { return DeviceNameStep::Wait; }
            return DeviceNameStep::Finished;
        }
        if matches!(self.phase, RelatedDevicePhase::ReplyEntered) {
            let acknowledged = match runtime::reconcile_retained_service_reply(
                self.route, self.dispatch, self.reply, self.token,
            ) {
                Ok(acknowledged) => acknowledged,
                Err(_) => { self.uncertain = true; return DeviceNameStep::Wait; }
            };
            if !acknowledged { return DeviceNameStep::Wait; }
            if runtime::retire_stopped_acknowledged_retained_service(
                self.route, self.dispatch, self.reply, self.token,
            ).is_err() { self.uncertain = true; return DeviceNameStep::Wait; }
            self.phase = RelatedDevicePhase::ReleaseAfterAck;
            if self.release_pointer().is_err() { return DeviceNameStep::Wait; }
            return DeviceNameStep::Finished;
        }
        if !self.source_current() { self.uncertain = true; return DeviceNameStep::Wait; }
        match self.phase {
            RelatedDevicePhase::Resolve => {
                let result = match self.kind {
                    RelatedDeviceKind::Video => crate::video_device::try_video_related_device_object(
                        self.domain, self.object,
                    ),
                    RelatedDeviceKind::Ordinary =>
                        crate::driver_launch::win32k_file_owners::try_related_device_address(
                            self.domain, self.object,
                        ),
                };
                match result {
                    Ok(device) => {
                        self.status = 0;
                        self.device = device;
                        self.phase = RelatedDevicePhase::ReadyReply;
                        DeviceNameStep::Progress
                    }
                    Err(ProjectionError::BusyNoEffect) => DeviceNameStep::Wait,
                    Err(ProjectionError::Indeterminate) => {
                        self.uncertain = true;
                        DeviceNameStep::Wait
                    }
                    Err(ProjectionError::Status(status)) => {
                        self.status = status;
                        self.device = 0;
                        self.phase = RelatedDevicePhase::ReadyReply;
                        DeviceNameStep::Progress
                    }
                }
            }
            RelatedDevicePhase::ReadyReply => {
                self.phase = RelatedDevicePhase::ReplyEntered;
                if runtime::wake_file_object_related_device_service(
                    self.route, self.dispatch, self.reply, self.token,
                    self.status, self.device,
                ).is_err() && matches!(runtime::retained_service_reply_not_entered(
                    self.route, self.dispatch, self.reply, self.token,
                ), Ok(true)) {
                    self.phase = RelatedDevicePhase::ReadyReply;
                    return DeviceNameStep::Wait;
                }
                DeviceNameStep::Progress
            }
            RelatedDevicePhase::ReplyEntered | RelatedDevicePhase::ReleaseAfterAck
                | RelatedDevicePhase::CancelCleanup => unreachable!(),
        }
    }
}

/// Complete typed handle admission before parking; the original Reply remains the only
/// delivery authority. Pool work starts later in `FileReferenceWork::advance`.
unsafe fn submit_file_reference(
    route: PeerRoute, dispatch: LaneDispatchIdentity, reply: u64, source: PhysicalSource,
    caller: NativeHandleCaller, handle: u64, access: u32, mode: u8,
) -> Option<(i32, u64, u64, u64)> {
    let PhysicalDomain::Provider { catalog, domain: provider } = source.domain else {
        return Some((STATUS_INVALID_HANDLE, 0, 0, 0));
    };
    let domain = match crate::driver_launch::win32k_device_consumer::retained_consumer_domain(
        catalog, provider, source.pml4,
    ) {
        Ok(domain) => domain,
        Err(status) => return Some((status, 0, 0, 0)),
    };
    let _durable = crate::allocator::enter_durable();
    let token = match runtime::next_service_wait_token() {
        Ok(token) if token != 0 => token,
        _ => return Some((STATUS_INSUFFICIENT_RESOURCES, 0, 0, 0)),
    };
    let rows = &mut *core::ptr::addr_of_mut!(FILE_REFERENCE_WORK);
    if rows.try_reserve(1).is_err() {
        return Some((STATUS_INSUFFICIENT_RESOURCES, 0, 0, 0));
    }
    let (row_id, prepared, granted, attributes) =
        match crate::driver_launch::win32k_file_owners::prepare_reference_handle(
            caller, handle, access, mode, domain,
        ) {
            Ok(prepared) => prepared,
            Err(status) => return Some((status, 0, 0, 0)),
        };
    rows.push(FileReferenceWork {
        route, dispatch, reply, token, source, caller, handle, row_id,
        prepared: Some(prepared), granted, attributes,
        status: 0, pointer: 0, phase: FileReferencePhase::Build, uncertain: false,
    });
    if runtime::park_retained_service(route, token).is_err() {
        let mut work = rows.pop().expect("unparked File reference owner");
        if work.release_prepared().is_err() {
            work.uncertain = true;
            rows.push(work);
        } else {
            let _ = crate::driver_launch::win32k_file_owners::finish_pending(row_id);
        }
        return Some((STATUS_INSUFFICIENT_RESOURCES, 0, 0, 0));
    }
    DEVICE_NAME_NEXT_RETRY.store(crate::monotonic_time_100ns(), Ordering::Release);
    None
}

impl FileReferenceWork {
    unsafe fn source_current(&self) -> bool {
        let provider_current = match self.source.domain {
            PhysicalDomain::Provider { catalog, domain } =>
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

    unsafe fn release_prepared(&mut self) -> Result<(), i32> {
        let Some(receipt) = self.prepared.take() else { return Ok(()); };
        match receipt.release(crate::driver_launch::io_manager_mut()) {
            Ok(()) => Ok(()),
            Err((status, receipt)) => {
                self.prepared = Some(receipt);
                Err(status.raw())
            }
        }
    }

    unsafe fn advance(&mut self) -> DeviceNameStep {
        if self.uncertain { return DeviceNameStep::Wait; }
        if !matches!(self.phase, FileReferencePhase::CancelCleanup)
            && runtime::retained_service_cancelled(
                self.route, self.dispatch, self.reply, self.token,
            ) {
            if runtime::acknowledge_retained_service_cancellation(
                self.route, self.dispatch, self.reply, self.token,
            ).is_err() { self.uncertain = true; return DeviceNameStep::Wait; }
            self.phase = FileReferencePhase::CancelCleanup;
        }
        if matches!(self.phase, FileReferencePhase::CancelCleanup) {
            if self.release_prepared().is_err() { return DeviceNameStep::Wait; }
            if self.pointer != 0 {
                if crate::driver_launch::win32k_file_owners::rollback_adopted_reference(
                    self.row_id,
                ).is_err() { return DeviceNameStep::Wait; }
                self.pointer = 0;
            }
            if crate::driver_launch::win32k_file_owners::finish_pending(self.row_id).is_err() {
                self.uncertain = true;
                return DeviceNameStep::Wait;
            }
            return DeviceNameStep::Finished;
        }
        if matches!(self.phase, FileReferencePhase::ReplyEntered) {
            let acknowledged = match runtime::reconcile_retained_service_reply(
                self.route, self.dispatch, self.reply, self.token,
            ) {
                Ok(acknowledged) => acknowledged,
                Err(_) => { self.uncertain = true; return DeviceNameStep::Wait; }
            };
            if !acknowledged { return DeviceNameStep::Wait; }
            if runtime::retire_stopped_acknowledged_retained_service(
                self.route, self.dispatch, self.reply, self.token,
            ).is_err() { self.uncertain = true; return DeviceNameStep::Wait; }
            if crate::driver_launch::win32k_file_owners::finish_pending(self.row_id).is_err() {
                self.uncertain = true;
                return DeviceNameStep::Wait;
            }
            return DeviceNameStep::Finished;
        }
        if !self.source_current() { self.uncertain = true; return DeviceNameStep::Wait; }
        match self.phase {
            FileReferencePhase::Build => match crate::driver_launch::win32k_file_owners::try_build(
                self.row_id, &mut self.prepared,
            ) {
                Ok(pointer) => {
                    self.status = 0;
                    self.pointer = pointer;
                    self.phase = FileReferencePhase::ReadyReply;
                    DeviceNameStep::Progress
                }
                Err(crate::driver_launch::win32k_file_owners::BuildError::BusyNoEffect) =>
                    DeviceNameStep::Wait,
                Err(crate::driver_launch::win32k_file_owners::BuildError::Indeterminate) => {
                    crate::driver_launch::win32k_file_owners::quarantine_build(self.row_id);
                    self.uncertain = true;
                    DeviceNameStep::Wait
                }
                Err(crate::driver_launch::win32k_file_owners::BuildError::Status(status)) => {
                    crate::driver_launch::win32k_file_owners::fail_build(self.row_id, status);
                    self.status = status;
                    self.granted = 0;
                    self.attributes = 0;
                    self.phase = FileReferencePhase::ReleaseOwner;
                    DeviceNameStep::Progress
                }
            },
            FileReferencePhase::ReleaseOwner => {
                if self.release_prepared().is_err() { return DeviceNameStep::Wait; }
                self.phase = FileReferencePhase::ReadyReply;
                DeviceNameStep::Progress
            }
            FileReferencePhase::ReadyReply => {
                self.phase = FileReferencePhase::ReplyEntered;
                if runtime::wake_file_object_reference_handle_service(
                    self.route, self.dispatch, self.reply, self.token,
                    self.status, self.pointer, self.granted as u64, self.attributes as u64,
                ).is_err() && matches!(runtime::retained_service_reply_not_entered(
                    self.route, self.dispatch, self.reply, self.token,
                ), Ok(true)) {
                    self.phase = FileReferencePhase::ReadyReply;
                    return DeviceNameStep::Wait;
                }
                DeviceNameStep::Progress
            }
            FileReferencePhase::ReplyEntered | FileReferencePhase::CancelCleanup => unreachable!(),
        }
    }
}

/// Admission only records the packet and parks its original Reply. No pool read occurs here.
unsafe fn submit_device_name(
    route: PeerRoute, dispatch: LaneDispatchIdentity, reply: u64, source: PhysicalSource,
    caller: NativeHandleCaller, packet: u64, length: u64, handle: u64, generation: u64,
) -> Option<(i32, u64, u64, u64)> {
    use nt_io_manager::file_object_name::FILE_OBJECT_NAME_SCRATCH_BYTES;
    if packet == 0 || length != FILE_OBJECT_NAME_SCRATCH_BYTES as u64 || generation == 0 {
        return Some((STATUS_INVALID_PARAMETER, 0, 0, 0));
    }
    let _durable = crate::allocator::enter_durable();
    let token = match runtime::next_service_wait_token() {
        Ok(token) if token != 0 => token,
        _ => return Some((STATUS_INSUFFICIENT_RESOURCES, 0, 0, 0)),
    };
    let rows = &mut *core::ptr::addr_of_mut!(DEVICE_NAME_WORK);
    if rows.try_reserve(1).is_err() {
        return Some((STATUS_INSUFFICIENT_RESOURCES, 0, 0, 0));
    }
    rows.push(DeviceNameWork {
        route, dispatch, reply, token, source, caller, packet,
        length: length as usize, handle, generation, lease: None, encoded: None,
        phase: DeviceNamePhase::Capture, status: 0, required: 0, file_id: 0,
        uncertain: false,
    });
    if runtime::park_retained_service(route, token).is_err() {
        rows.pop().expect("unparked File device name owner");
        return Some((STATUS_INSUFFICIENT_RESOURCES, 0, 0, 0));
    }
    DEVICE_NAME_NEXT_RETRY.store(crate::monotonic_time_100ns(), Ordering::Release);
    None
}

enum DeviceNameStep { Progress, Wait, Finished }

impl DeviceNameWork {
    unsafe fn source_current(&self) -> bool {
        let provider_current = match self.source.domain {
            PhysicalDomain::Provider { catalog, domain } =>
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

    unsafe fn lookup_once(&mut self) {
        let target = with_provider_process_manager(|pm| {
            pm.validate_native_handle_caller(self.caller)?;
            let (file_id, device_id) = pm.lookup_native_routed_file_handle(self.caller, self.handle, 0)?;
            let close = pm.inspect_native_close_target(self.caller, self.handle)?;
            if close.object() != (nt_process::HandleObject::RoutedFile { file_id, device_id }) {
                return Err(nt_process::STATUS_INVALID_HANDLE);
            }
            Ok((file_id, device_id))
        });
        let (file_id, device_id) = match target {
            Ok(target) => target,
            Err(status) => { self.status = status as i32; self.phase = DeviceNamePhase::ReadyReply; return; }
        };
        let io = crate::driver_launch::io_manager_mut();
        let name = match io.file(nt_io_manager::FileId(file_id)) {
            Some(file) if file.device_id.raw() == device_id => io.device(file.device_id)
                .map(|_| io.file_device_name(file.device_id).map(|path| path.to_unicode_string())),
            _ => None,
        };
        let Some(name) = name else {
            self.status = STATUS_INVALID_HANDLE;
            self.phase = DeviceNamePhase::ReadyReply;
            return;
        };
        let name = name.as_ref().map_or(&[][..], |name| name.as_units());
        let required = name.len().saturating_mul(2);
        if required > self.length - 4 || required > u16::MAX as usize - 1 {
            self.status = STATUS_BUFFER_OVERFLOW;
            self.required = required as u64;
            self.phase = DeviceNamePhase::ReadyReply;
            return;
        }
        let packet = self.encoded.as_mut().expect("captured device name packet");
        packet[..4].copy_from_slice(&(required as u32).to_le_bytes());
        for (index, unit) in name.iter().enumerate() {
            packet[4 + index * 2..6 + index * 2].copy_from_slice(&unit.to_le_bytes());
        }
        self.required = required as u64;
        self.file_id = file_id;
        self.phase = DeviceNamePhase::Publish;
    }

    unsafe fn advance(&mut self) -> DeviceNameStep {
        if self.uncertain { return DeviceNameStep::Wait; }
        if matches!(self.phase, DeviceNamePhase::ReplyEntered) {
            let acknowledged = match runtime::reconcile_retained_service_reply(
                self.route, self.dispatch, self.reply, self.token,
            ) {
                Ok(acknowledged) => acknowledged,
                Err(_) => { self.uncertain = true; return DeviceNameStep::Wait; }
            };
            if !acknowledged { return DeviceNameStep::Wait; }
            if runtime::retire_stopped_acknowledged_retained_service(
                self.route, self.dispatch, self.reply, self.token,
            ).is_err() { self.uncertain = true; return DeviceNameStep::Wait; }
            return DeviceNameStep::Finished;
        }
        if runtime::retained_service_cancelled(
            self.route, self.dispatch, self.reply, self.token,
        ) {
            if runtime::acknowledge_retained_service_cancellation(
                self.route, self.dispatch, self.reply, self.token,
            ).is_err() { self.uncertain = true; return DeviceNameStep::Wait; }
            return DeviceNameStep::Finished;
        }
        if !self.source_current() { self.uncertain = true; return DeviceNameStep::Wait; }
        match self.phase {
            DeviceNamePhase::Capture => match crate::win32k_subsystem::try_capture_root_provider_pool_packet_by_generation(
                self.packet, self.length, self.generation,
            ) {
                Ok((lease, bytes)) => {
                    self.lease = Some(lease);
                    self.encoded = Some(bytes);
                    self.phase = DeviceNamePhase::Lookup;
                    DeviceNameStep::Progress
                }
                Err(crate::win32k_subsystem::RootPoolError::BusyNoEffect) => DeviceNameStep::Wait,
                Err(crate::win32k_subsystem::RootPoolError::InvalidIdentity) => {
                    self.status = STATUS_INVALID_HANDLE;
                    self.phase = DeviceNamePhase::ReadyReply;
                    DeviceNameStep::Progress
                }
                Err(crate::win32k_subsystem::RootPoolError::InsufficientResources) => {
                    self.status = STATUS_INSUFFICIENT_RESOURCES;
                    self.phase = DeviceNamePhase::ReadyReply;
                    DeviceNameStep::Progress
                }
                Err(crate::win32k_subsystem::RootPoolError::Indeterminate) => {
                    self.uncertain = true;
                    DeviceNameStep::Wait
                }
            },
            DeviceNamePhase::Lookup => { self.lookup_once(); DeviceNameStep::Progress }
            DeviceNamePhase::Publish => match crate::win32k_subsystem::try_publish_root_provider_pool_packet(
                self.lease.expect("captured device name lease"),
                self.encoded.as_ref().expect("encoded device name packet"),
            ) {
                Ok(()) => {
                    self.status = 0;
                    self.phase = DeviceNamePhase::ReadyReply;
                    DeviceNameStep::Progress
                }
                Err(crate::win32k_subsystem::RootPoolError::BusyNoEffect) => DeviceNameStep::Wait,
                Err(crate::win32k_subsystem::RootPoolError::InvalidIdentity) => {
                    self.status = STATUS_INVALID_HANDLE;
                    self.required = 0;
                    self.file_id = 0;
                    self.phase = DeviceNamePhase::ReadyReply;
                    DeviceNameStep::Progress
                }
                Err(crate::win32k_subsystem::RootPoolError::InsufficientResources) => {
                    self.status = STATUS_INSUFFICIENT_RESOURCES;
                    self.required = 0;
                    self.file_id = 0;
                    self.phase = DeviceNamePhase::ReadyReply;
                    DeviceNameStep::Progress
                }
                Err(crate::win32k_subsystem::RootPoolError::Indeterminate) => {
                    self.uncertain = true;
                    DeviceNameStep::Wait
                }
            },
            DeviceNamePhase::ReadyReply => {
                self.phase = DeviceNamePhase::ReplyEntered;
                if runtime::wake_file_object_device_name_service(
                    self.route, self.dispatch, self.reply, self.token,
                    self.status, self.required, self.file_id,
                ).is_err() && matches!(runtime::retained_service_reply_not_entered(
                    self.route, self.dispatch, self.reply, self.token,
                ), Ok(true)) {
                    self.phase = DeviceNamePhase::ReadyReply;
                    return DeviceNameStep::Wait;
                }
                DeviceNameStep::Progress
            }
            DeviceNamePhase::ReplyEntered => unreachable!(),
        }
    }
}

pub(crate) fn device_name_next_deadline() -> Option<u64> {
    (crate::service_sec_image::section_create_handler_available()
        && (DEVICE_NAME_ACTIVE.load(Ordering::Acquire)
        || unsafe { (&*core::ptr::addr_of!(DEVICE_NAME_WORK)).iter().any(|work| !work.uncertain)
            || (&*core::ptr::addr_of!(FILE_REFERENCE_WORK)).iter().any(|work| !work.uncertain)
            || (&*core::ptr::addr_of!(RELATED_DEVICE_WORK)).iter().any(|work| !work.uncertain) })
    )
        .then(|| DEVICE_NAME_NEXT_RETRY.load(Ordering::Acquire))
}

pub(crate) fn device_name_has_outstanding() -> bool {
    DEVICE_NAME_ACTIVE.load(Ordering::Acquire)
        || unsafe { !(&*core::ptr::addr_of!(DEVICE_NAME_WORK)).is_empty()
            || !(&*core::ptr::addr_of!(FILE_REFERENCE_WORK)).is_empty()
            || !(&*core::ptr::addr_of!(RELATED_DEVICE_WORK)).is_empty() }
}

pub(crate) fn device_name_wake_due(now: u64) -> u64 {
    u64::from(device_name_next_deadline().is_some_and(|deadline| deadline <= now))
}

pub(crate) unsafe fn device_name_nested_ready() -> bool {
    !DEVICE_NAME_ACTIVE.load(Ordering::Acquire)
        && device_name_next_deadline().is_some_and(|deadline| deadline <= crate::monotonic_time_100ns())
}

pub(crate) unsafe fn redrive_device_name() -> bool {
    if !crate::service_sec_image::section_create_handler_available()
        || !device_name_nested_ready()
        || DEVICE_NAME_ACTIVE.swap(true, Ordering::AcqRel) { return false; }
    let _durable = crate::allocator::enter_durable();
    let device_work = {
        let rows = &mut *core::ptr::addr_of_mut!(DEVICE_NAME_WORK);
        rows.iter().position(|work| !work.uncertain).map(|index| rows.remove(index))
    };
    let mut progressed = false;
    if let Some(mut work) = device_work {
        let mut finished = false;
        for _ in 0..5 {
            match work.advance() {
                DeviceNameStep::Progress => progressed = true,
                DeviceNameStep::Wait => break,
                DeviceNameStep::Finished => { progressed = true; finished = true; break; }
            }
        }
        if !finished { (&mut *core::ptr::addr_of_mut!(DEVICE_NAME_WORK)).push(work); }
    }
    let reference_work = {
        let rows = &mut *core::ptr::addr_of_mut!(FILE_REFERENCE_WORK);
        rows.iter().position(|work| !work.uncertain).map(|index| rows.remove(index))
    };
    if let Some(mut work) = reference_work {
        let mut finished = false;
        for _ in 0..5 {
            match work.advance() {
                DeviceNameStep::Progress => progressed = true,
                DeviceNameStep::Wait => break,
                DeviceNameStep::Finished => { progressed = true; finished = true; break; }
            }
        }
        if !finished { (&mut *core::ptr::addr_of_mut!(FILE_REFERENCE_WORK)).push(work); }
    }
    let related_work = {
        let rows = &mut *core::ptr::addr_of_mut!(RELATED_DEVICE_WORK);
        rows.iter().position(|work| !work.uncertain).map(|index| rows.remove(index))
    };
    if let Some(mut work) = related_work {
        let mut finished = false;
        for _ in 0..5 {
            match work.advance() {
                DeviceNameStep::Progress => progressed = true,
                DeviceNameStep::Wait => break,
                DeviceNameStep::Finished => { progressed = true; finished = true; break; }
            }
        }
        if !finished { (&mut *core::ptr::addr_of_mut!(RELATED_DEVICE_WORK)).push(work); }
    }
    DEVICE_NAME_NEXT_RETRY.store(crate::monotonic_time_100ns().saturating_add(RETRY_100NS), Ordering::Release);
    DEVICE_NAME_ACTIVE.store(false, Ordering::Release);
    progressed
}

unsafe fn service_win32k_retained_file_object_request(
    channel: &spawn_hosts::PumpChannel,
    reply_cap: u64,
    badge: u64,
    mi: u64,
    op: u64,
    object: u64,
    access: u64,
    mode: u64,
) -> (i32, u64, u64, u64) {
    use crate::win32k_subsystem::{
        W32_FILE_OBJECT_DEREFERENCE_POINTER, W32_FILE_OBJECT_LABEL,
        W32_FILE_OBJECT_REFERENCE_POINTER,
        W32_FILE_OBJECT_RELEASE_WAIT, W32_FILE_OBJECT_WAIT_IDENTITY,
    };
    let (route, dispatch) = match crate::provider_service_ingress::authenticate(
        channel,
        reply_cap,
        badge,
        mi,
        (W32_FILE_OBJECT_LABEL << 12) | 4,
    ) {
        Ok(owner) => owner,
        Err(status) => return (status as i32, 0, 0, 0),
    };
    let source =
        match crate::provider_service_ingress::physical_win32k_provider(channel, route, dispatch) {
            Ok(source) => source,
            Err(status) => return (status as i32, 0, 0, 0),
        };
    let spawn_hosts::shared_ingress::owner::runtime::PhysicalDomain::Provider {
        catalog,
        domain: provider,
    } = source.domain
    else {
        return (nt_process::STATUS_INVALID_HANDLE as i32, 0, 0, 0);
    };
    let domain = match crate::driver_launch::win32k_device_consumer::retained_consumer_domain(
        catalog,
        provider,
        source.pml4,
    ) {
        Ok(domain) => domain,
        Err(status) => return (status, 0, 0, 0),
    };
    if SERVICE_DELAY_DRAIN_HANDLER.load(Ordering::Acquire) == 0 {
        return (0xC000_00A3u32 as i32, 0, 0, 0);
    }
    match op {
        W32_FILE_OBJECT_REFERENCE_POINTER if access == 0 && mode == 0 => {
            if crate::video_device::video_file_projection_contains(object) {
                return match crate::video_device::reference_video_file_pointer(domain, object) {
                    Ok(count) => (0, count, 0, 0),
                    Err(status) => (status, 0, 0, 0),
                };
            }
            match crate::driver_launch::win32k_file_owners::reference_pointer(domain, object) {
                Ok(count) => (0, count, 0, 0),
                Err(status) => (status, 0, 0, 0),
            }
        }
        W32_FILE_OBJECT_DEREFERENCE_POINTER if access == 0 && mode == 0 => {
            if crate::video_device::video_file_projection_contains(object) {
                return match crate::video_device::release_video_file_projection(domain, object) {
                    Ok(count) => (0, count, 0, 0),
                    Err(status) => (status, 0, 0, 0),
                };
            }
            match crate::driver_launch::win32k_file_owners::dereference_pointer(domain, object) {
                Ok(count) => (0, count, 0, 0),
                Err(status) => (status, 0, 0, 0),
            }
        }
        W32_FILE_OBJECT_WAIT_IDENTITY if access == 0 && mode == 0 => {
            match crate::driver_launch::win32k_file_owners::acquire_wait_identity_for_event(
                domain, object,
            ) {
                Ok((identity, token)) => (
                    0,
                    identity.file_id().raw(),
                    identity.binding_generation(),
                    token,
                ),
                Err(status) => (status, 0, 0, 0),
            }
        }
        W32_FILE_OBJECT_RELEASE_WAIT if access == 0 && mode == 0 => {
            match crate::driver_launch::win32k_file_owners::release_wait_identity(domain, object) {
                Ok(()) => (0, 0, 0, 0),
                Err(status) => (status, 0, 0, 0),
            }
        }
        _ => (nt_process::STATUS_INVALID_PARAMETER as i32, 0, 0, 0),
    }
}

pub(crate) unsafe fn service_win32k_file_object_request(
    channel: &spawn_hosts::PumpChannel,
    reply_cap: u64,
    badge: u64,
    mi: u64,
    op: u64,
    object: u64,
    access: u64,
    mode: u64,
    generation: u64,
) -> Option<(i32, u64, u64, u64)> {
    use crate::win32k_subsystem::{
        W32_FILE_OBJECT_DEREFERENCE_POINTER, W32_FILE_OBJECT_DEVICE_NAME, W32_FILE_OBJECT_LABEL,
        W32_FILE_OBJECT_REFERENCE_HANDLE,
        W32_FILE_OBJECT_REFERENCE_POINTER, W32_FILE_OBJECT_RELATED_DEVICE,
        W32_FILE_OBJECT_RELEASE_WAIT, W32_FILE_OBJECT_WAIT_IDENTITY,
    };
    if matches!(
        op,
        W32_FILE_OBJECT_REFERENCE_POINTER
            | W32_FILE_OBJECT_DEREFERENCE_POINTER
            | W32_FILE_OBJECT_WAIT_IDENTITY
            | W32_FILE_OBJECT_RELEASE_WAIT
    ) {
        return Some(service_win32k_retained_file_object_request(
            channel, reply_cap, badge, mi, op, object, access, mode,
        ));
    }
    if op == W32_FILE_OBJECT_RELATED_DEVICE {
        let (route, dispatch) = match crate::provider_service_ingress::authenticate(
            channel, reply_cap, badge, mi, (W32_FILE_OBJECT_LABEL << 12) | 4,
        ) {
            Ok(owner) => owner,
            Err(status) => return Some((status as i32, 0, 0, 0)),
        };
        if access != 0 || mode != 0 {
            return Some((STATUS_INVALID_PARAMETER, 0, 0, 0));
        }
        let source = match crate::provider_service_ingress::physical_win32k_provider(
            channel, route, dispatch,
        ) {
            Ok(source) => source,
            Err(status) => return Some((status as i32, 0, 0, 0)),
        };
        if SERVICE_DELAY_DRAIN_HANDLER.load(Ordering::Acquire) == 0 {
            return Some((0xC000_00A3u32 as i32, 0, 0, 0));
        }
        return submit_related_device(route, dispatch, reply_cap, source, object);
    }
    let expected_words = if op == W32_FILE_OBJECT_DEVICE_NAME { 5 } else { 4 };
    let (route, dispatch, caller) = match authenticate_win32k_service_request(
        channel,
        reply_cap,
        badge,
        mi,
        (W32_FILE_OBJECT_LABEL << 12) | expected_words,
    ) {
        Ok(owner) => owner,
        Err(status) => return Some((status as i32, 0, 0, 0)),
    };
    if SERVICE_DELAY_DRAIN_HANDLER.load(Ordering::Acquire) == 0 {
        return Some((0xC000_00A3u32 as i32, 0, 0, 0));
    }
    if op == W32_FILE_OBJECT_DEVICE_NAME {
        let source = match crate::provider_service_ingress::physical_win32k_provider(
            channel, route, dispatch,
        ) {
            Ok(source) => source,
            Err(status) => return Some((status as i32, 0, 0, 0)),
        };
        return submit_device_name(route, dispatch, reply_cap, source, caller,
            object, access, mode, generation);
    }
    match op {
        W32_FILE_OBJECT_REFERENCE_HANDLE => {
            let (Ok(access), Ok(mode)) = (u32::try_from(access), u8::try_from(mode)) else {
                return Some((nt_process::STATUS_INVALID_PARAMETER as i32, 0, 0, 0));
            };
            let source = match crate::provider_service_ingress::physical_win32k_provider(
                channel, route, dispatch,
            ) {
                Ok(source) => source,
                Err(status) => return Some((status as i32, 0, 0, 0)),
            };
            submit_file_reference(route, dispatch, reply_cap, source, caller,
                object, access, mode)
        }
        _ => Some((nt_process::STATUS_INVALID_PARAMETER as i32, 0, 0, 0)),
    }
}
