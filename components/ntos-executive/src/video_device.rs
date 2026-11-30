//! Executive-owned video device publication for the current video-port route.
//!
//! ReactOS' normal path has videoprt create `\Device\Video<N>`, publish
//! `HARDWARE\DEVICEMAP\VIDEO`, and service the display driver's video IOCTLs through the I/O
//! manager. This module owns the executive-side view of that hosted route: projected NT
//! driver/device/file object bodies that win32k can dereference, the live I/O Manager file handle,
//! and DeviceMap values mirrored through Configuration Manager for hosted win32k import shims.

use alloc::vec::Vec;
use core::ptr::{addr_of, addr_of_mut, read_unaligned, write_unaligned};
use core::sync::atomic::{AtomicU64, Ordering};

use nt_io_manager::{
    write_wdm_device_object, write_wdm_driver_object, WdmDeviceObjectInit, WdmDriverObjectInit,
    WDM_X64_DRIVER_EXTENSION_SIZE, WDM_X64_DRIVER_OBJECT_SIZE,
};
use nt_status::NtStatus;
use crate::win32k_subsystem::{RootPoolError, RootProviderPoolAllocation};
use nt_video_miniport::{VIDEO_DEVICE_MAP_KEY, VIDEO_DEVICE_MAP_MAX_OBJECT_VALUE};

const STATUS_OBJECT_NAME_NOT_FOUND: i32 = 0xC000_0034u32 as i32;
const STATUS_NO_MEMORY: i32 = 0xC000_0017u32 as i32;
const REG_SZ: u32 = 1;
const REG_DWORD: u32 = 4;

#[path = "video_projection_owners.rs"]
mod video_projection_owners;
#[path = "video_projection_retirements.rs"]
mod video_projection_retirements;
pub(crate) use video_projection_retirements::{
    deadline as video_file_retirement_deadline, drain as drain_video_file_retirements,
    wake_due as video_file_retirement_wake_due,
};

pub(crate) struct HostedVideoDeviceRegistration<'a> {
    pub(crate) device_id: u64,
    pub(crate) service_registry_path: &'a [u8],
    /// Allocates the projected IO object bodies in the importing component's VSpace. Ownership stays
    /// in this module; the pointer values must still be dereferenceable by win32k.
    pub(crate) allocate_projection: VideoPoolAllocate,
}

type VideoPoolAllocate = unsafe fn(u64) -> Result<RootProviderPoolAllocation, RootPoolError>;
type VideoOpenDetails = (nt_types::HandleValue, nt_io_manager::FileId, nt_io_manager::DeviceId, nt_types::ObjectId);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum VideoPoolError {
    BusyNoEffect,
    Indeterminate,
    Status(NtStatus),
}

impl From<RootPoolError> for VideoPoolError {
    fn from(error: RootPoolError) -> Self {
        match error {
            RootPoolError::BusyNoEffect => Self::BusyNoEffect,
            RootPoolError::Indeterminate => Self::Indeterminate,
            RootPoolError::InvalidIdentity => Self::Status(NtStatus::INVALID_HANDLE),
            RootPoolError::InsufficientResources => Self::Status(NtStatus::INSUFFICIENT_RESOURCES),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum VideoPublicationProgress {
    Published,
    Pending,
    Uncertain,
    RollingBack,
    Failed,
}

impl VideoPublicationProgress {
    pub(crate) const fn is_waiting(self) -> bool {
        matches!(self, Self::Pending | Self::Uncertain | Self::RollingBack)
    }
}

enum PendingVideoStage {
    Opening(nt_io_manager::RetainedInternalOpen),
    Projecting(VideoOpenDetails),
    RollingBack,
    Cleaning,
    Polling,
}

/// A private CREATE and the exact route that requested it. The File handle stays inside the
/// I/O Manager until that same IRP has a real terminal completion and strict ACK (#474).
struct PendingVideoPublication {
    identity: crate::driver_launch::HostedVideoPublicationIdentity,
    route_info: crate::driver_launch::HostedVideoRouteInfo,
    metadata: VideoRegistrationMetadata,
    owner_id: u64,
    stage: PendingVideoStage,
    allocate_projection: VideoPoolAllocate,
}

static mut PENDING_VIDEO_PUBLICATION: Option<PendingVideoPublication> = None;
// A native pool effect without a conclusive receipt is never repeated, even if no File owner
// existed yet. Keep the exact publication identity for diagnosis and later reconciliation.
static mut VIDEO_PUBLICATION_UNCERTAIN: Option<crate::driver_launch::HostedVideoPublicationIdentity> = None;

#[derive(Clone, Copy)]
struct VideoRegistrationMetadata {
    object_number: u32,
    driver_object_path_ptr: u64,
    driver_object_path_len: usize,
    device_path_ptr: u64,
    device_path_len: usize,
    service_registry_path_ptr: u64,
    service_registry_path_len: usize,
}

struct VideoMetadataOwner {
    identity: crate::driver_launch::HostedVideoPublicationIdentity,
    metadata: VideoRegistrationMetadata,
    allocation: RootProviderPoolAllocation,
    published: bool,
    uncertain: bool,
}

// Published metadata may outlive route replacement. Unpublished metadata has an exact receipt
// that can be retired after every failed admission, including a deferred Busy cleanup.
static mut VIDEO_METADATA_ALLOCATIONS: Vec<VideoMetadataOwner> = Vec::new();

impl VideoRegistrationMetadata {
    fn ready(&self) -> bool {
        self.driver_object_path_ptr != 0
            && self.driver_object_path_len != 0
            && self.device_path_ptr != 0
            && self.device_path_len != 0
            && self.service_registry_path_ptr != 0
            && self.service_registry_path_len != 0
    }

    unsafe fn device_path(&self) -> &[u8] {
        core::slice::from_raw_parts(self.device_path_ptr as *const u8, self.device_path_len)
    }

    unsafe fn service_registry_path(&self) -> &[u8] {
        core::slice::from_raw_parts(
            self.service_registry_path_ptr as *const u8,
            self.service_registry_path_len,
        )
    }
}

#[derive(Clone, Copy)]
struct VideoProjectionObjects {
    driver_allocation: Option<RootProviderPoolAllocation>,
    device_allocation: Option<RootProviderPoolAllocation>,
    driver: u64,
    device: u64,
    initialized: bool,
}

impl VideoProjectionObjects {
    const fn empty() -> Self {
        Self {
            driver_allocation: None,
            device_allocation: None,
            driver: 0,
            device: 0,
            initialized: false,
        }
    }

    fn ready(&self) -> bool {
        self.initialized && self.driver != 0 && self.device != 0
    }
}

#[derive(Clone, Copy)]
struct VideoIoRoute {
    owner_id: u64,
    file_projection: u64,
    driver_id: u64,
    device_id: u64,
    device_object_id: u64,
    file_handle: u64,
    file_id: u64,
    file_object_id: u64,
    backend: VideoRouteBackend,
}

impl VideoIoRoute {
    const fn empty() -> Self {
        Self {
            owner_id: 0,
            file_projection: 0,
            driver_id: 0,
            device_id: 0,
            device_object_id: 0,
            file_handle: 0,
            file_id: 0,
            file_object_id: 0,
            backend: VideoRouteBackend::Empty,
        }
    }

    fn ready(&self) -> bool {
        self.owner_id != 0
            && self.file_projection != 0
            && self.driver_id != 0
            && self.device_id != 0
            && self.device_object_id != 0
            && self.file_handle != 0
            && self.file_id != 0
            && self.file_object_id != 0
            && !matches!(self.backend, VideoRouteBackend::Empty)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum VideoRouteBackend {
    Empty,
    HostedIoManager,
}

#[derive(Clone, Copy)]
struct VideoBridgeState {
    objects: VideoProjectionObjects,
    metadata: Option<VideoRegistrationMetadata>,
    route: VideoIoRoute,
    identity: Option<crate::driver_launch::HostedVideoPublicationIdentity>,
    ready: bool,
}

impl VideoBridgeState {
    const fn empty() -> Self {
        Self {
            objects: VideoProjectionObjects::empty(),
            metadata: None,
            route: VideoIoRoute::empty(),
            identity: None,
            ready: false,
        }
    }

    fn metadata_ready(&self) -> bool {
        match self.metadata {
            Some(metadata) => metadata.ready(),
            None => false,
        }
    }

    fn map_ready(&self) -> bool {
        self.ready
            && self.metadata_ready()
            && self.objects.ready()
            && self.route.ready()
            && self.route_backend_ready()
    }

    fn projected_ready(&self) -> bool {
        self.ready
            && self.metadata_ready()
            && self.objects.ready()
            && self.route.ready()
            && self.route_backend_ready()
    }

    fn route_backend_ready(&self) -> bool {
        match self.route.backend {
            VideoRouteBackend::Empty => false,
            VideoRouteBackend::HostedIoManager => true,
        }
    }
}

static mut VIDEO_STATE: VideoBridgeState = VideoBridgeState::empty();
static VIDEO_PUBLICATION_ACTIVE: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);

// The periodic census may run while a nested native CREATE or provider allocation is active.
// Publish only atomic observation, with an even sequence denoting a coherent snapshot.
static VIDEO_PUBLICATION_SEQUENCE: AtomicU64 = AtomicU64::new(0);
static VIDEO_PUBLICATION_ENTRIES: AtomicU64 = AtomicU64::new(0);
static VIDEO_PUBLICATION_EXITS: AtomicU64 = AtomicU64::new(0);
static VIDEO_PUBLICATION_DEVICE: AtomicU64 = AtomicU64::new(0);
static VIDEO_PUBLICATION_OWNER: AtomicU64 = AtomicU64::new(0);
static VIDEO_PUBLICATION_STAGE: AtomicU64 = AtomicU64::new(0);

fn observe_video_publication(device_id: u64, owner_id: u64, stage: u64, entered: bool, exited: bool) {
    VIDEO_PUBLICATION_SEQUENCE.fetch_add(1, Ordering::AcqRel);
    VIDEO_PUBLICATION_DEVICE.store(device_id, Ordering::Relaxed);
    VIDEO_PUBLICATION_OWNER.store(owner_id, Ordering::Relaxed);
    VIDEO_PUBLICATION_STAGE.store(stage, Ordering::Relaxed);
    if entered {
        VIDEO_PUBLICATION_ENTRIES.fetch_add(1, Ordering::Relaxed);
    }
    if exited {
        VIDEO_PUBLICATION_EXITS.fetch_add(1, Ordering::Relaxed);
    }
    VIDEO_PUBLICATION_SEQUENCE.fetch_add(1, Ordering::Release);
}

struct PublicationObservation {
    device_id: u64,
    owner_id: u64,
}

impl PublicationObservation {
    fn enter(device_id: u64) -> Self {
        observe_video_publication(device_id, 0, 1, true, false);
        Self { device_id, owner_id: 0 }
    }

    fn stage(&self, stage: u64) {
        observe_video_publication(self.device_id, self.owner_id, stage, false, false);
    }

    fn owner_reserved(&mut self, owner_id: u64) {
        self.owner_id = owner_id;
        self.stage(9);
    }
}

impl Drop for PublicationObservation {
    fn drop(&mut self) {
        observe_video_publication(self.device_id, self.owner_id, 19, false, true);
    }
}

pub(crate) fn print_hosted_video_publication_census() {
    let sequence = VIDEO_PUBLICATION_SEQUENCE.load(Ordering::Acquire);
    let entries = VIDEO_PUBLICATION_ENTRIES.load(Ordering::Relaxed);
    if entries == 0 {
        return;
    }
    let exits = VIDEO_PUBLICATION_EXITS.load(Ordering::Relaxed);
    let device = VIDEO_PUBLICATION_DEVICE.load(Ordering::Relaxed);
    let owner = VIDEO_PUBLICATION_OWNER.load(Ordering::Relaxed);
    let stage = VIDEO_PUBLICATION_STAGE.load(Ordering::Relaxed);
    let stable = sequence & 1 == 0
        && VIDEO_PUBLICATION_SEQUENCE.load(Ordering::Acquire) == sequence;
    crate::print_str(b"[video-publication-census] entries/exits/device/owner/stage=");
    if stable {
        crate::print_u64(entries);
        crate::print_str(b"/");
        crate::print_u64(exits);
        crate::print_str(b"/");
        crate::print_u64(device);
        crate::print_str(b"/");
        crate::print_u64(owner);
        crate::print_str(b"/");
        crate::print_u64(stage);
    } else {
        crate::print_str(b"unstable");
    }
    crate::print_str(b"\n");
}

struct PublicationGuard;

impl PublicationGuard {
    fn enter() -> Option<Self> {
        VIDEO_PUBLICATION_ACTIVE
            .compare_exchange(
                false,
                true,
                core::sync::atomic::Ordering::AcqRel,
                core::sync::atomic::Ordering::Acquire,
            )
            .ok()
            .map(|_| Self)
    }
}

impl Drop for PublicationGuard {
    fn drop(&mut self) {
        VIDEO_PUBLICATION_ACTIVE.store(false, core::sync::atomic::Ordering::Release);
    }
}

pub(crate) unsafe fn video_create_in_flight() -> bool {
    VIDEO_PUBLICATION_ACTIVE.load(core::sync::atomic::Ordering::Acquire)
        || (*addr_of!(PENDING_VIDEO_PUBLICATION)).is_some()
        || (*addr_of!(VIDEO_PUBLICATION_UNCERTAIN)).is_some()
}

pub(crate) unsafe fn video_publication_pending_for(device_id: u64) -> bool {
    (*addr_of!(PENDING_VIDEO_PUBLICATION))
        .as_ref()
        .is_some_and(|pending| pending.identity.device_id == device_id)
        || (*addr_of!(VIDEO_PUBLICATION_UNCERTAIN))
            .is_some_and(|identity| identity.device_id == device_id)
}

pub(crate) unsafe fn video_file_owners_quiesced() -> bool {
    !VIDEO_PUBLICATION_ACTIVE.load(core::sync::atomic::Ordering::Acquire)
        && (*addr_of!(VIDEO_PUBLICATION_UNCERTAIN)).is_none()
        && !video_projection_owners::has_owners()
}

pub(crate) unsafe fn video_file_retirement_pending() -> u64 {
    video_projection_owners::pending_count()
}

#[inline(never)]
pub(crate) unsafe fn publish_hosted_video_device_route(
    reg: &HostedVideoDeviceRegistration<'_>,
) -> VideoPublicationProgress {
    if (*addr_of!(VIDEO_PUBLICATION_UNCERTAIN)).is_some() {
        return VideoPublicationProgress::Uncertain;
    }
    if let Some(pending) = (*addr_of!(PENDING_VIDEO_PUBLICATION)).as_ref() {
        return if pending.identity.device_id == reg.device_id {
            resume_hosted_video_device_route(reg.device_id)
        } else {
            VideoPublicationProgress::Pending
        };
    }
    let Some(_publication) = PublicationGuard::enter() else {
        return VideoPublicationProgress::Pending;
    };
    let mut observation = PublicationObservation::enter(reg.device_id);
    let Some(identity) = crate::driver_launch::hosted_video_publication_identity(reg.device_id)
        .filter(|identity| crate::driver_launch::hosted_video_publication_identity_is_live(*identity))
    else {
        print_hosted_video_publish_failure(b"device-identity", None);
        return VideoPublicationProgress::Failed;
    };
    let state = video_state_snapshot();
    if state.ready && state.identity == Some(identity) && state.route.ready() {
        return VideoPublicationProgress::Published;
    }
    let old_route = video_state_snapshot().route;
    if old_route.owner_id != 0
        && !video_projection_owners::retirement_quiesced(old_route.owner_id)
    {
        return VideoPublicationProgress::Pending;
    }
    let Some(route_info) = crate::driver_launch::hosted_video_route_info(reg.device_id) else {
        print_hosted_video_publish_failure(b"route-info", None);
        return VideoPublicationProgress::Failed;
    };
    observation.stage(2); // before projected driver/device objects
    if let Err(error) = ensure_video_objects(reg.allocate_projection) {
        return video_pool_publication_error(identity, b"objects", error);
    }
    observation.stage(3); // after projected driver/device objects
    observation.stage(4); // before device identity binding
    if let Err(status) = crate::driver_launch::win32k_device_consumer::bind_projection(
        (*addr_of!(VIDEO_STATE)).objects.device,
        nt_io_manager::DeviceId(route_info.device_id),
    ) {
        print_hosted_video_publish_failure(b"device-identity", Some(NtStatus(status)));
        return VideoPublicationProgress::Failed;
    }
    observation.stage(5); // after device identity binding
    observation.stage(6); // before metadata allocation
    let metadata = match video_registration_metadata_from_paths(
        identity,
        route_info.object_number,
        route_info.driver_object_path.as_slice(),
        route_info.device_path.as_slice(),
        reg.service_registry_path,
        reg.allocate_projection,
    ) {
        Ok(metadata) => metadata,
        Err(error) => return video_pool_publication_error(identity, b"metadata", error),
    };
    observation.stage(7); // after metadata allocation
    observation.stage(8); // before File owner reservation
    let owner_id = match video_projection_owners::reserve() {
        Ok(owner) => owner,
        Err(status) => {
            print_hosted_video_publish_failure(b"file-owner", Some(status));
            return progress_video_cleanup(PendingVideoPublication {
                identity, route_info, metadata, owner_id: 0,
                stage: PendingVideoStage::Cleaning,
                allocate_projection: reg.allocate_projection,
            });
        }
    };
    observation.owner_reserved(owner_id); // after File owner reservation
    observation.stage(10); // before native IRP_MJ_CREATE
    match open_video_device_route(metadata) {
        Ok(nt_io_manager::InternalOpenProgress::Ready(Ok(details))) => {
            observation.stage(11); // after native IRP_MJ_CREATE
            progress_video_projection(&mut observation, PendingVideoPublication {
                identity, route_info, metadata, owner_id,
                stage: PendingVideoStage::Projecting(details),
                allocate_projection: reg.allocate_projection,
            })
        }
        Ok(nt_io_manager::InternalOpenProgress::Pending(open))
        | Ok(nt_io_manager::InternalOpenProgress::Fenced(open, _)) => {
            *addr_of_mut!(PENDING_VIDEO_PUBLICATION) = Some(PendingVideoPublication {
                identity, route_info, metadata, owner_id,
                stage: PendingVideoStage::Opening(open),
                allocate_projection: reg.allocate_projection,
            });
            observation.stage(20); // exact CREATE retained, no handle published
            VideoPublicationProgress::Pending
        }
        Ok(nt_io_manager::InternalOpenProgress::Ready(Err(status))) | Err(status) => {
            video_projection_owners::retire(owner_id);
            print_hosted_video_publish_failure(b"open", Some(status));
            progress_video_cleanup(PendingVideoPublication {
                identity, route_info, metadata, owner_id,
                stage: PendingVideoStage::Cleaning,
                allocate_projection: reg.allocate_projection,
            })
        }
    }
}

pub(crate) unsafe fn resume_hosted_video_device_route(device_id: u64) -> VideoPublicationProgress {
    if (*addr_of!(VIDEO_PUBLICATION_UNCERTAIN)).is_some() {
        return VideoPublicationProgress::Uncertain;
    }
    let Some(_publication) = PublicationGuard::enter() else {
        return VideoPublicationProgress::Pending;
    };
    let mut observation = PublicationObservation::enter(device_id);
    let Some(mut pending) = (*addr_of_mut!(PENDING_VIDEO_PUBLICATION)).take() else {
        let state = video_state_snapshot();
        return if state.ready && state.identity.is_some_and(|identity| {
            identity.device_id == device_id
                && crate::driver_launch::hosted_video_publication_identity(device_id) == Some(identity)
                && crate::driver_launch::hosted_video_publication_identity_is_live(identity)
        }) {
            VideoPublicationProgress::Published
        } else {
            VideoPublicationProgress::Failed
        };
    };
    if pending.identity.device_id != device_id {
        *addr_of_mut!(PENDING_VIDEO_PUBLICATION) = Some(pending);
        print_hosted_video_publish_failure(b"pending-identity", None);
        return VideoPublicationProgress::Failed;
    }
    match core::mem::replace(&mut pending.stage, PendingVideoStage::Polling) {
        PendingVideoStage::Opening(open) => match crate::driver_launch::poll_retained_io_device_open(open) {
            nt_io_manager::InternalOpenProgress::Pending(open)
            | nt_io_manager::InternalOpenProgress::Fenced(open, _) => {
                pending.stage = PendingVideoStage::Opening(open);
                *addr_of_mut!(PENDING_VIDEO_PUBLICATION) = Some(pending);
                observation.stage(20);
                VideoPublicationProgress::Pending
            }
            nt_io_manager::InternalOpenProgress::Ready(Err(status)) => {
                video_projection_owners::retire(pending.owner_id);
                print_hosted_video_publish_failure(b"open-completion", Some(status));
                pending.stage = PendingVideoStage::Cleaning;
                progress_video_cleanup(pending)
            }
            nt_io_manager::InternalOpenProgress::Ready(Ok(details)) => {
                observation.stage(11);
                pending.stage = PendingVideoStage::Projecting(details);
                progress_video_projection(&mut observation, pending)
            }
        },
        PendingVideoStage::Projecting(details) => {
            pending.stage = PendingVideoStage::Projecting(details);
            progress_video_projection(&mut observation, pending)
        }
        PendingVideoStage::RollingBack => {
            pending.stage = PendingVideoStage::RollingBack;
            progress_video_rollback(pending)
        }
        PendingVideoStage::Cleaning => {
            pending.stage = PendingVideoStage::Cleaning;
            progress_video_cleanup(pending)
        }
        PendingVideoStage::Polling => unreachable!("video publication stage cannot be polled twice"),
    }
}

unsafe fn progress_video_projection(
    observation: &mut PublicationObservation,
    mut pending: PendingVideoPublication,
) -> VideoPublicationProgress {
    let PendingVideoStage::Projecting(details) = &pending.stage else {
        unreachable!("completed video CREATE required before projection")
    };
    let progress = finish_hosted_video_device_route(
        observation, pending.identity, &pending.route_info, pending.metadata,
        pending.owner_id, pending.allocate_projection, *details,
    );
    match progress {
        VideoPublicationProgress::Pending | VideoPublicationProgress::Uncertain => {
            *addr_of_mut!(PENDING_VIDEO_PUBLICATION) = Some(pending);
            progress
        }
        VideoPublicationProgress::RollingBack => {
            pending.stage = PendingVideoStage::RollingBack;
            progress_video_rollback(pending)
        }
        VideoPublicationProgress::Failed => {
            pending.stage = PendingVideoStage::Cleaning;
            progress_video_cleanup(pending)
        }
        VideoPublicationProgress::Published => VideoPublicationProgress::Published,
    }
}

unsafe fn progress_video_cleanup(mut pending: PendingVideoPublication) -> VideoPublicationProgress {
    pending.stage = PendingVideoStage::Cleaning;
    if pending.owner_id != 0 && video_projection_owners::retirement_uncertain(pending.owner_id) {
        *addr_of_mut!(VIDEO_PUBLICATION_UNCERTAIN) = Some(pending.identity);
        *addr_of_mut!(PENDING_VIDEO_PUBLICATION) = Some(pending);
        return VideoPublicationProgress::Uncertain;
    }
    match retire_unpublished_video_metadata(pending.identity, pending.metadata) {
        Ok(()) => VideoPublicationProgress::Failed,
        Err(VideoPoolError::BusyNoEffect) => {
            *addr_of_mut!(PENDING_VIDEO_PUBLICATION) = Some(pending);
            VideoPublicationProgress::Pending
        }
        Err(_) => {
            *addr_of_mut!(VIDEO_PUBLICATION_UNCERTAIN) = Some(pending.identity);
            *addr_of_mut!(PENDING_VIDEO_PUBLICATION) = Some(pending);
            VideoPublicationProgress::Uncertain
        }
    }
}

unsafe fn progress_video_rollback(mut pending: PendingVideoPublication) -> VideoPublicationProgress {
    pending.stage = PendingVideoStage::RollingBack;
    match teardown_video_io_route() {
        Ok(()) => {
            (*addr_of_mut!(VIDEO_STATE)).metadata = None;
            progress_video_cleanup(pending)
        }
        Err(VideoPoolError::BusyNoEffect) => {
            *addr_of_mut!(PENDING_VIDEO_PUBLICATION) = Some(pending);
            VideoPublicationProgress::Pending
        }
        Err(_) => {
            *addr_of_mut!(VIDEO_PUBLICATION_UNCERTAIN) = Some(pending.identity);
            *addr_of_mut!(PENDING_VIDEO_PUBLICATION) = Some(pending);
            VideoPublicationProgress::Uncertain
        }
    }
}

unsafe fn video_pool_publication_error(
    identity: crate::driver_launch::HostedVideoPublicationIdentity,
    stage: &[u8],
    error: VideoPoolError,
) -> VideoPublicationProgress {
    match error {
        VideoPoolError::BusyNoEffect => VideoPublicationProgress::Pending,
        VideoPoolError::Indeterminate => {
            *addr_of_mut!(VIDEO_PUBLICATION_UNCERTAIN) = Some(identity);
            print_hosted_video_publish_failure(stage, None);
            VideoPublicationProgress::Uncertain
        }
        VideoPoolError::Status(status) => {
            print_hosted_video_publish_failure(stage, Some(status));
            VideoPublicationProgress::Failed
        }
    }
}

unsafe fn finish_hosted_video_device_route(
    observation: &mut PublicationObservation,
    identity: crate::driver_launch::HostedVideoPublicationIdentity,
    route_info: &crate::driver_launch::HostedVideoRouteInfo,
    metadata: VideoRegistrationMetadata,
    owner_id: u64,
    allocate_projection: VideoPoolAllocate,
    details: VideoOpenDetails,
) -> VideoPublicationProgress {
    let (file_handle, file_id, opened_device, file_object_id) =
        (details.0.0, details.1.raw(), details.2.raw(), details.3.0);
    video_projection_owners::attach_open(owner_id, file_handle, file_id)
        .expect("reserved video File owner disappeared during open");
    let current_route = crate::driver_launch::hosted_video_route_info(route_info.device_id);
    if opened_device != route_info.device_id
        || !crate::driver_launch::hosted_video_publication_identity_is_live(identity)
        || crate::driver_launch::hosted_video_publication_identity(route_info.device_id) != Some(identity)
        || current_route.is_none_or(|current| {
            current.driver_id != route_info.driver_id
                || current.device_object_id != route_info.device_object_id
                || current.object_number != route_info.object_number
                || current.device_path != route_info.device_path
                || current.driver_object_path != route_info.driver_object_path
        })
    {
        video_projection_owners::retire(owner_id);
        print_hosted_video_publish_failure(
            b"opened-device",
            Some(NtStatus::INVALID_DEVICE_REQUEST),
        );
        return VideoPublicationProgress::Failed;
    }
    observation.stage(12); // before File projection preparation
    let file_projection = match video_projection_owners::prepare(
        owner_id,
        route_info.device_id,
        video_state_snapshot().objects.device,
        allocate_projection,
    ) {
        Ok(address) => address,
        Err(error) => {
            if matches!(error, VideoPoolError::Status(_)) {
                if !video_projection_owners::retire(owner_id)
                    && video_projection_owners::retirement_uncertain(owner_id)
                {
                    return video_pool_publication_error(
                        identity, b"file-retirement", VideoPoolError::Indeterminate,
                    );
                }
            }
            return video_pool_publication_error(identity, b"file-projection", error);
        }
    };
    observation.stage(13); // after File projection preparation
    observation.stage(14); // before old route teardown
    if let Err(error) = teardown_video_io_route() {
        if matches!(error, VideoPoolError::Status(_)) {
            video_projection_owners::retire(owner_id);
        }
        return video_pool_publication_error(identity, b"teardown", error);
    }
    observation.stage(15); // after old route teardown
    (*addr_of_mut!(VIDEO_STATE)).metadata = Some(metadata);
    (*addr_of_mut!(VIDEO_STATE)).identity = Some(identity);
    commit_video_io_route(
        owner_id,
        file_projection,
        route_info.driver_id,
        route_info.device_id,
        route_info.device_object_id,
        file_handle,
        file_id,
        file_object_id,
        VideoRouteBackend::HostedIoManager,
    );
    observation.stage(16); // before Configuration Manager DeviceMap writes
    if !publish_video_device_map(metadata) {
        (*addr_of_mut!(VIDEO_STATE)).ready = false;
        print_hosted_video_publish_failure(b"devicemap", None);
        return VideoPublicationProgress::RollingBack;
    }
    if !mark_video_metadata_published(identity, metadata) {
        (*addr_of_mut!(VIDEO_STATE)).ready = false;
        print_hosted_video_publish_failure(b"metadata-owner", None);
        return VideoPublicationProgress::RollingBack;
    }
    observation.stage(17); // after Configuration Manager DeviceMap writes
    (*addr_of_mut!(VIDEO_STATE)).ready = true;
    observation.stage(18); // completed publication
    VideoPublicationProgress::Published
}

fn print_hosted_video_publish_failure(stage: &[u8], status: Option<NtStatus>) {
    crate::print_str(b"[video-device] hosted publish failed stage=");
    crate::print_str(stage);
    if let Some(status) = status {
        crate::print_str(b" status=0x");
        crate::print_hex(status.raw() as u32);
    }
    crate::print_str(b"\n");
}

fn ascii_metadata_component_valid(bytes: &[u8]) -> bool {
    !bytes.is_empty() && bytes.iter().copied().all(|byte| byte.is_ascii())
}

unsafe fn copy_ascii_metadata(src: &[u8], dst: u64) {
    for (idx, &byte) in src.iter().enumerate() {
        write_unaligned((dst + idx as u64) as *mut u8, byte);
    }
}

unsafe fn video_registration_metadata_from_paths(
    identity: crate::driver_launch::HostedVideoPublicationIdentity,
    object_number: u32,
    driver_object_path: &[u8],
    device_path: &[u8],
    service_registry_path: &[u8],
    allocate_projection: VideoPoolAllocate,
) -> Result<VideoRegistrationMetadata, VideoPoolError> {
    if !ascii_metadata_component_valid(driver_object_path)
        || !ascii_metadata_component_valid(device_path)
        || !ascii_metadata_component_valid(service_registry_path)
    {
        return Err(VideoPoolError::Status(NtStatus::INVALID_PARAMETER));
    }
    let total_len = driver_object_path
        .len()
        .checked_add(device_path.len())
        .and_then(|length| length.checked_add(service_registry_path.len()))
        .ok_or(VideoPoolError::Status(NtStatus::INVALID_PARAMETER))?;
    let total_len_u64 = total_len as u64;
    if total_len_u64 as usize != total_len {
        return Err(VideoPoolError::Status(NtStatus::INVALID_PARAMETER));
    }
    let _durable = crate::allocator::enter_durable();
    let owners = &mut *addr_of_mut!(VIDEO_METADATA_ALLOCATIONS);
    owners.try_reserve(1).map_err(|_| VideoPoolError::Status(NtStatus::INSUFFICIENT_RESOURCES))?;
    let allocation = allocate_projection(total_len_u64).map_err(VideoPoolError::from)?;
    let base = allocation.address();
    let driver_object_path_ptr = base;
    copy_ascii_metadata(driver_object_path, driver_object_path_ptr);
    let device_path_ptr = driver_object_path_ptr + driver_object_path.len() as u64;
    copy_ascii_metadata(device_path, device_path_ptr);
    let service_registry_path_ptr = device_path_ptr + device_path.len() as u64;
    copy_ascii_metadata(service_registry_path, service_registry_path_ptr);
    let metadata = VideoRegistrationMetadata {
        object_number,
        driver_object_path_ptr,
        driver_object_path_len: driver_object_path.len(),
        device_path_ptr,
        device_path_len: device_path.len(),
        service_registry_path_ptr,
        service_registry_path_len: service_registry_path.len(),
    };
    owners.push(VideoMetadataOwner {
        identity, metadata, allocation, published: false, uncertain: false,
    });
    Ok(metadata)
}

unsafe fn metadata_owner_index(
    identity: crate::driver_launch::HostedVideoPublicationIdentity,
    metadata: VideoRegistrationMetadata,
) -> Option<usize> {
    (*addr_of!(VIDEO_METADATA_ALLOCATIONS)).iter().position(|owner| {
        owner.identity == identity
            && owner.metadata.driver_object_path_ptr == metadata.driver_object_path_ptr
            && owner.metadata.driver_object_path_len == metadata.driver_object_path_len
            && owner.allocation.address() == metadata.driver_object_path_ptr
    })
}

unsafe fn mark_video_metadata_published(
    identity: crate::driver_launch::HostedVideoPublicationIdentity,
    metadata: VideoRegistrationMetadata,
) -> bool {
    let Some(index) = metadata_owner_index(identity, metadata) else { return false; };
    let owners = &mut *addr_of_mut!(VIDEO_METADATA_ALLOCATIONS);
    let owner = &mut owners[index];
    if owner.uncertain || owner.published { return false; }
    owner.published = true;
    true
}

unsafe fn retire_unpublished_video_metadata(
    identity: crate::driver_launch::HostedVideoPublicationIdentity,
    metadata: VideoRegistrationMetadata,
) -> Result<(), VideoPoolError> {
    let index = metadata_owner_index(identity, metadata)
        .ok_or(VideoPoolError::Indeterminate)?;
    let owners = &mut *addr_of_mut!(VIDEO_METADATA_ALLOCATIONS);
    if owners[index].published || owners[index].uncertain {
        return Err(VideoPoolError::Indeterminate);
    }
    match crate::win32k_subsystem::try_retire_root_provider_pool_allocation(owners[index].allocation) {
        Ok(()) => {
            owners.swap_remove(index);
            Ok(())
        }
        Err(RootPoolError::BusyNoEffect) => Err(VideoPoolError::BusyNoEffect),
        Err(_) => {
            owners[index].uncertain = true;
            Err(VideoPoolError::Indeterminate)
        }
    }
}

unsafe fn video_state_snapshot() -> VideoBridgeState {
    core::ptr::read_volatile(addr_of!(VIDEO_STATE))
}

pub(crate) fn video_device_map_ready() -> bool {
    unsafe {
        let state = video_state_snapshot();
        state.map_ready() && video_io_route_ready()
    }
}

pub(crate) fn hosted_video_device_route_ready() -> bool {
    unsafe {
        let state = video_state_snapshot();
        state.projected_ready() && matches!(state.route.backend, VideoRouteBackend::HostedIoManager)
    }
}

pub(crate) unsafe fn query_video_device_map_value_owned(
    name: &[u8],
) -> Result<(u32, Vec<u8>), i32> {
    let state = video_state_snapshot();
    let Some(metadata) = state.metadata else {
        return Err(STATUS_OBJECT_NAME_NOT_FOUND);
    };
    if !state.ready {
        return Err(STATUS_OBJECT_NAME_NOT_FOUND);
    }
    if ascii_eq_ignore_case(name, VIDEO_DEVICE_MAP_MAX_OBJECT_VALUE.as_bytes()) {
        let mut data = Vec::new();
        data.try_reserve_exact(4).map_err(|_| STATUS_NO_MEMORY)?;
        data.extend_from_slice(&metadata.object_number.to_le_bytes());
        return Ok((REG_DWORD, data));
    }
    if ascii_eq_ignore_case(name, metadata.device_path()) {
        let Some(data) = utf16le_nul_from_ascii(metadata.service_registry_path()) else {
            return Err(STATUS_NO_MEMORY);
        };
        return Ok((REG_SZ, data));
    }
    Err(STATUS_OBJECT_NAME_NOT_FOUND)
}

pub(crate) fn video_device_projection_proofs() -> (u64, u64, u64, u64) {
    unsafe {
        let state = video_state_snapshot();
        (
            video_device_map_ready() as u64,
            state.objects.driver,
            state.objects.device,
            state.route.file_projection,
        )
    }
}

#[inline(never)]
unsafe fn ensure_video_objects(allocate_projection: VideoPoolAllocate) -> Result<(), VideoPoolError> {
    if video_state_snapshot().objects.ready() {
        return Ok(());
    }
    let driver_len = WDM_X64_DRIVER_OBJECT_SIZE + WDM_X64_DRIVER_EXTENSION_SIZE;
    if video_state_snapshot().objects.driver == 0 {
        let allocation = allocate_projection(driver_len as u64).map_err(VideoPoolError::from)?;
        (*addr_of_mut!(VIDEO_STATE)).objects.driver_allocation = Some(allocation);
        (*addr_of_mut!(VIDEO_STATE)).objects.driver = allocation.address();
    }
    if video_state_snapshot().objects.device == 0 {
        let layout = nt_io_manager::WdmDeviceObjectAllocationLayout::plan(0)
            .expect("zero driver extension has a representable layout");
        let allocation = allocate_projection(layout.allocation_size() as u64).map_err(VideoPoolError::from)?;
        (*addr_of_mut!(VIDEO_STATE)).objects.device_allocation = Some(allocation);
        (*addr_of_mut!(VIDEO_STATE)).objects.device = allocation.address();
    }
    let objects = video_state_snapshot().objects;
    let driver = objects.driver;
    let device = objects.device;
    if driver == 0 || device == 0 {
        return Err(VideoPoolError::Status(NtStatus::INVALID_PARAMETER));
    }
    let device_layout = nt_io_manager::WdmDeviceObjectAllocationLayout::plan(0)
        .expect("zero driver extension has a representable layout");

    // win32k needs projected, dereferenceable WDM bodies for the I/O Manager route identities.
    if write_wdm_driver_object(
        core::slice::from_raw_parts_mut(driver as *mut u8, driver_len),
        WdmDriverObjectInit {
            size_field: WDM_X64_DRIVER_OBJECT_SIZE as u16,
            device_object: device,
            driver_extension: driver + WDM_X64_DRIVER_OBJECT_SIZE as u64,
            driver_unload: 0,
        },
    )
    .is_err()
    {
        return Err(VideoPoolError::Status(NtStatus::INVALID_PARAMETER));
    }
    let initialized = write_wdm_device_object(
        core::slice::from_raw_parts_mut(device as *mut u8, device_layout.allocation_size()),
        WdmDeviceObjectInit {
            device_object_address: device,
            driver_object: driver,
            device_type: nt_video_miniport::FILE_DEVICE_VIDEO,
            stack_size: 1,
            ..WdmDeviceObjectInit::default()
        },
    )
    .is_ok();
    (*addr_of_mut!(VIDEO_STATE)).objects.initialized = initialized;
    if initialized { Ok(()) } else { Err(VideoPoolError::Status(NtStatus::INVALID_PARAMETER)) }
}

#[inline(never)]
unsafe fn video_io_route_ids_present(metadata: VideoRegistrationMetadata) -> bool {
    let route = video_state_snapshot().route;
    if !route.ready() {
        return false;
    }
    let Some(device_path) = core::str::from_utf8(metadata.device_path()).ok() else {
        return false;
    };
    crate::driver_launch::device_id_by_name(device_path) == Some(route.device_id)
        && crate::driver_launch::device_object_id(route.device_id) == route.device_object_id
}

#[inline(never)]
unsafe fn open_video_device_route(
    metadata: VideoRegistrationMetadata,
) -> Result<nt_io_manager::InternalOpenProgress, NtStatus> {
    let device_path =
        core::str::from_utf8(metadata.device_path()).map_err(|_| NtStatus::INVALID_PARAMETER)?;
    crate::driver_launch::begin_retained_io_device_open(
        device_path,
        nt_types::AccessMask::GENERIC_READ | nt_types::AccessMask::GENERIC_WRITE,
    )
}

#[inline(never)]
unsafe fn commit_video_io_route(
    owner_id: u64,
    file_projection: u64,
    driver_id: u64,
    device_id: u64,
    device_object_id: u64,
    file_handle: u64,
    file_id: u64,
    file_object_id: u64,
    backend: VideoRouteBackend,
) {
    (*addr_of_mut!(VIDEO_STATE)).route = VideoIoRoute {
        owner_id,
        file_projection,
        driver_id,
        device_id,
        device_object_id,
        file_handle,
        file_id,
        file_object_id,
        backend,
    };
}

unsafe fn video_io_route_ready() -> bool {
    let state = video_state_snapshot();
    let Some(metadata) = state.metadata else {
        return false;
    };
    video_io_route_ids_present(metadata)
}

unsafe fn projected_video_route_ready() -> bool {
    video_state_snapshot().projected_ready()
}

unsafe fn teardown_video_io_route() -> Result<(), VideoPoolError> {
    let route = video_state_snapshot().route;
    if route.owner_id != 0
        && !video_projection_owners::retirement_quiesced(route.owner_id)
    {
        return Err(VideoPoolError::BusyNoEffect);
    }
    (*addr_of_mut!(VIDEO_STATE)).ready = false;
    if route.owner_id != 0 {
        if !video_projection_owners::retire(route.owner_id) {
            return Err(if video_projection_owners::retirement_uncertain(route.owner_id) {
                VideoPoolError::Indeterminate
            } else {
                VideoPoolError::BusyNoEffect
            });
        }
    }
    (*addr_of_mut!(VIDEO_STATE)).route = VideoIoRoute::empty();
    (*addr_of_mut!(VIDEO_STATE)).identity = None;
    Ok(())
}

fn utf16le_nul_from_ascii(bytes: &[u8]) -> Option<Vec<u8>> {
    let need = bytes.len().checked_mul(2)?.checked_add(2)?;
    let mut data = Vec::new();
    data.try_reserve_exact(need).ok()?;
    for &b in bytes {
        if !b.is_ascii() {
            return None;
        }
        data.extend_from_slice(&(b as u16).to_le_bytes());
    }
    data.extend_from_slice(&[0, 0]);
    Some(data)
}

fn ascii_eq_ignore_case(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    for i in 0..a.len() {
        if a[i].to_ascii_lowercase() != b[i].to_ascii_lowercase() {
            return false;
        }
    }
    true
}

#[inline(never)]
unsafe fn publish_video_device_map(metadata: VideoRegistrationMetadata) -> bool {
    let Some(service_path_data) = utf16le_nul_from_ascii(metadata.service_registry_path()) else {
        return false;
    };
    let Some(device_path) = core::str::from_utf8(metadata.device_path()).ok() else {
        return false;
    };
    crate::config_manager_create_key(VIDEO_DEVICE_MAP_KEY).is_ok()
        && crate::config_manager_set_dword(
            VIDEO_DEVICE_MAP_KEY,
            VIDEO_DEVICE_MAP_MAX_OBJECT_VALUE,
            metadata.object_number,
        )
        .is_ok()
        && crate::config_manager_set_value(
            VIDEO_DEVICE_MAP_KEY,
            device_path,
            REG_SZ,
            &service_path_data,
        )
        .is_ok()
}

/// Resolve the current attachment top through the File's exact consumer projection.
pub(crate) unsafe fn try_video_related_device_object(
    domain: nt_io_manager::HostedDomainIdentity,
    file_object: u64,
) -> Result<u64, crate::driver_launch::win32k_device_consumer::ProjectionError> {
    use crate::driver_launch::win32k_device_consumer::ProjectionError;
    if !projected_video_route_ready() {
        return Err(ProjectionError::Status(NtStatus::DEVICE_NOT_READY.raw()));
    }
    let state = video_state_snapshot();
    if file_object == 0 || file_object != state.route.file_projection {
        return Err(ProjectionError::Status(NtStatus::INVALID_HANDLE.raw()));
    }
    video_projection_owners::try_related_device_address(domain, state.route.owner_id, file_object)
}

pub(crate) unsafe fn video_file_projection_contains(object: u64) -> bool {
    let state = video_state_snapshot();
    state.ready && object != 0 && object == state.route.file_projection
}

pub(crate) unsafe fn reference_video_file_pointer(
    domain: nt_io_manager::HostedDomainIdentity,
    object: u64,
) -> Result<u64, i32> {
    let _operation = PublicationGuard::enter().ok_or(NtStatus::DEVICE_BUSY.raw())?;
    if !projected_video_route_ready() || !video_file_projection_contains(object) {
        return Err(STATUS_OBJECT_NAME_NOT_FOUND);
    }
    let owner = video_state_snapshot().route.owner_id;
    video_projection_owners::reference_by_pointer(domain, owner, object).map_err(|status| status.raw())
}

pub(crate) unsafe fn release_video_file_projection(
    domain: nt_io_manager::HostedDomainIdentity,
    object: u64,
) -> Result<u64, i32> {
    let _operation = PublicationGuard::enter().ok_or(NtStatus::DEVICE_BUSY.raw())?;
    if !video_file_projection_contains(object) {
        return Err(STATUS_OBJECT_NAME_NOT_FOUND);
    }
    video_projection_owners::dereference(domain, video_state_snapshot().route.owner_id, object)
        .map_err(|status| status.raw())
}

pub(crate) unsafe fn video_file_projection_reference_count() -> u64 {
    let route = video_state_snapshot().route;
    video_projection_owners::pointer_reference_count(route.owner_id).unwrap_or(0) as u64
}
