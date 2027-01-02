//! Retained native Section publication and routed File metadata I/O.

use nt_hosted_runtime::CompletionStep;
use crate::*;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use nt_io_manager::{
    DeviceId, ExternalDispatchResult, FileId, InformationParameters, IoParameters, IrpId,
};
use nt_memory_manager::data_section::STATUS_INVALID_FILE_FOR_SECTION;
use nt_memory_manager::{
    CompletedFileQuery, PendingSectionMetadataId, PendingSectionMetadataQueries,
};
use nt_process::native_handle::{NativeHandleCaller, NativeThreadProcessReference};
use nt_user_host::provider_logical_caller::ProviderLogicalCaller;

const STATUS_CANCELLED: u32 = 0xc000_0120;
const STATUS_INSUFFICIENT_RESOURCES: u32 = 0xc000_009a;
const STATUS_INVALID_IMAGE_FORMAT: u32 = 0xc000_007b;
const RETRY_DELAY: u64 = 1_000_000;
const IMAGE_HEADER_READ_SIZE: usize = 0x1000;
const IMAGE_HEADER_WINDOW_SIZE: usize = 2 * IMAGE_HEADER_READ_SIZE;
const IMAGE_TIMING_SAMPLE_LIMIT: u64 = 64;

/// The admitted place of a new image Section, and the descriptor it will have.
pub(crate) struct ImageObjectName {
    pub(crate) parent: usize,
    pub(crate) parent_identity: u64,
    pub(crate) leaf: Vec<u8>,
    pub(crate) ignores_case: bool,
    pub(crate) descriptor: Vec<u8>,
}

enum Phase {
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
    /// MmCreateSection: a writable section larger than its file has the filesystem set the new
    /// end of file first (FsRtlSetFileSize, NT5 creasect.c), then re-queries the file.
    ExtendDispatch {
        end_of_file: u64,
    },
    ExtendPending {
        irp: IrpId,
    },
    ExtendAck {
        irp: IrpId,
        status: u32,
    },
    HeaderDispatch,
    HeaderPending {
        irp: IrpId,
        length: usize,
    },
    HeaderCopying {
        irp: IrpId,
        length: usize,
        offset: usize,
    },
    HeaderAckPending {
        irp: IrpId,
    },
    Publish,
    CopyOut,
    ReadyReply,
    ReplyEntered,
    ReplySent,
    RevokeReply,
    RetypeReply,
    ReconcileRuntime,
    Indeterminate,
}

enum ReservedSection {
    Data(crate::exec_handler::section_create::ReservedGenericDataSection),
    Image(crate::exec_handler::image_section_create::ReservedNativeImageSection),
}

impl ReservedSection {
    fn value(&self) -> u64 {
        match self {
            Self::Data(section) => section.value(),
            Self::Image(section) => section.value(),
        }
    }

    fn publish(&mut self, handler: &mut ExecNtHandler) -> Result<u64, u32> {
        match self {
            Self::Data(section) => section.publish(handler),
            Self::Image(section) => section.publish(handler),
        }
    }

    fn abort(&mut self, handler: &mut ExecNtHandler) {
        match self {
            Self::Data(section) => section.abort(handler),
            Self::Image(section) => section.abort(handler),
        }
    }
}

struct Work {
    // Observation only: elapsed time for the first bounded set of routed image requests.
    timing_started_100ns: u64,
    timing_header_ready_100ns: Option<u64>,
    timing_trace_pending: bool,
    caller: NativeHandleCaller,
    logical: ProviderLogicalCaller,
    reference: NativeThreadProcessReference,
    pi: usize,
    tid: u64,
    badge: u64,
    reply: u64,
    resume_ip: u64,
    sp: u64,
    flags: u64,
    native_call_transport: bool,
    service_number: u32,
    output: u64,
    desired_access: u32,
    attributes: u32,
    maxsize: u64,
    page_protection: u32,
    allocation_attrs: u32,
    file_handle: u64,
    image_name: Option<ImageObjectName>,
    data_admission: Option<crate::exec_handler::named_data_sections::DataSectionAdmission>,
    capture: Option<driver_launch::hosted_file_capture::Capture>,
    origin_driver: Option<u64>,
    metadata: PendingSectionMetadataQueries<(), u64>,
    metadata_id: Option<PendingSectionMetadataId>,
    mount: Option<nt_memory_manager::SectionMountId>,
    /// The file's end of file was set for this section; the next query must cover it.
    extended: bool,
    file_metadata: Option<nt_memory_manager::RoutedSectionMetadata>,
    image_header: Vec<u8>,
    sparse_image: Option<nt_pe_loader::IncrementalImageLayoutCapture>,
    image_layout: Option<nt_pe_loader::PeLayout>,
    image_path: Option<Vec<u8>>,
    observation_target: Option<nt_exe_image::CapturedImageObservation>,
    registered_file: Option<nt_memory_manager::SectionFileIdentity>,
    reserved: Option<ReservedSection>,
    published_handle: Option<u64>,
    phase: Phase,
    // An exact published HeaderPending IRP gets at most one early context attempt.
    header_ready_probe: Option<IrpId>,
    status: u32,
    cancelled: bool,
    cancel_requested: bool,
}

static mut WORK: Vec<Option<Work>> = Vec::new();
static ACTIVE: AtomicBool = AtomicBool::new(false);
static TRANSFERRED: AtomicBool = AtomicBool::new(false);
static EXECUTING_TID: AtomicU64 = AtomicU64::new(0);
static EXECUTING_PI: AtomicU64 = AtomicU64::new(u64::MAX);
static EXECUTING_INDEX: AtomicU64 = AtomicU64::new(u64::MAX);
static EXECUTING_ADMISSION_RELEASED: AtomicBool = AtomicBool::new(false);
static CURSOR: AtomicU64 = AtomicU64::new(0);
static WAKE: nt_time::CoalescedRetryWake = nt_time::CoalescedRetryWake::new();
// An observational wake only. Actual selection revalidates a canonical HeaderPending
// owner at the ordinary root boundary. Notification does not claim or retire a row.
static PUBLISHED_HEADER_WAKE: AtomicU64 = AtomicU64::new(0);
static ROUTED_OBSERVATION_TRACE_N: AtomicU64 = AtomicU64::new(0);
static IMAGE_FAILURE_TRACE_N: AtomicU64 = AtomicU64::new(0);
static IMAGE_TIMING_TRACE_N: AtomicU64 = AtomicU64::new(0);

fn trace_image_timing(work: &mut Work) {
    if !work.timing_trace_pending { return; }
    work.timing_trace_pending = false;
    let ready = monotonic_time_100ns();
    print_str(b"[section-image-timing] tid/file/status/header-ms/after-header-ms/total-ms=");
    print_u64(work.tid);
    print_str(b"/");
    print_hex_u64(work.file_handle);
    print_str(b"/");
    print_hex_u64(u64::from(work.status));
    print_str(b"/");
    if let Some(header) = work.timing_header_ready_100ns {
        print_u64(header.saturating_sub(work.timing_started_100ns) / 10_000);
        print_str(b"/");
        print_u64(ready.saturating_sub(header) / 10_000);
    } else {
        print_str(b"-/-");
    }
    print_str(b"/");
    print_u64(ready.saturating_sub(work.timing_started_100ns) / 10_000);
    print_str(b"\n");
}

/// An image Section that a routed file did not become: where that was decided, and why.
fn trace_image_failure(work: &Work, phase: &[u8], status: u32) {
    if work.allocation_attrs & 0x0100_0000 != 0 {
        trace_image_file_failure(work.tid, work.file_handle, phase, status);
    }
}

fn trace_image_file_failure(tid: u64, file_handle: u64, phase: &[u8], status: u32) {
    if (status as i32) >= 0 || IMAGE_FAILURE_TRACE_N.fetch_add(1, Ordering::Relaxed) >= 32 {
        return;
    }
    print_str(b"[section-image-failed] phase=");
    print_str(phase);
    print_str(b" status=0x");
    print_hex(status);
    print_str(b" tid=");
    print_u64(tid);
    print_str(b" file=0x");
    print_hex(file_handle as u32);
    print_str(b"\n");
}

fn finish_sparse_header_window(work: &mut Work) {
    let capture = work.sparse_image.as_mut().expect("sparse image header owner");
    match capture.complete_window(&work.image_header) {
        Ok(Some(layout)) => {
            work.image_header.clear();
            work.image_layout = Some(layout);
            work.timing_header_ready_100ns = Some(monotonic_time_100ns());
            work.phase = Phase::Publish;
        }
        Ok(None) => {
            work.image_header.clear();
            work.phase = Phase::HeaderDispatch;
        }
        Err(error) => {
            work.status = error.section_status();
            work.phase = Phase::ReadyReply;
        }
    }
}

struct Submission {
    output: u64,
    desired_access: u32,
    attributes: u32,
    maxsize: u64,
    page_protection: u32,
    allocation_attrs: u32,
    file_handle: u64,
    image_name: Option<ImageObjectName>,
    capture: Option<driver_launch::hosted_file_capture::Capture>,
    origin_driver: Option<u64>,
    mount: Option<nt_memory_manager::SectionMountId>,
    image_path: Option<Vec<u8>>,
    observation_target: Option<nt_exe_image::CapturedImageObservation>,
    phase: Phase,
}

pub(crate) unsafe fn submit_hosted(
    handler: &mut ExecNtHandler,
    caller: NativeHandleCaller,
    source: nt_process::NativeSectionFileSource,
    output: u64,
    desired_access: u32,
    attributes: u32,
    maxsize: u64,
    page_protection: u32,
    allocation_attrs: u32,
    file_handle: u64,
    image_name: Option<ImageObjectName>,
) -> Result<(), u32> {
    submit_hosted_inner(
        handler,
        caller,
        source,
        output,
        desired_access,
        attributes,
        maxsize,
        page_protection,
        allocation_attrs,
        file_handle,
        image_name,
        None,
    )
    .inspect_err(|&status| {
        trace_image_file_failure(handler.current_tid, file_handle, b"submit", status);
    })
}

pub(crate) unsafe fn submit_hosted_data(
    handler: &mut ExecNtHandler,
    caller: NativeHandleCaller,
    source: nt_process::NativeSectionFileSource,
    output: u64,
    desired_access: u32,
    attributes: u32,
    maxsize: u64,
    page_protection: u32,
    allocation_attrs: u32,
    file_handle: u64,
    admission: &mut Option<crate::exec_handler::named_data_sections::DataSectionAdmission>,
) -> Result<(), u32> {
    submit_hosted_inner(
        handler,
        caller,
        source,
        output,
        desired_access,
        attributes,
        maxsize,
        page_protection,
        allocation_attrs,
        file_handle,
        None,
        Some(admission),
    )
}

unsafe fn submit_hosted_inner(
    handler: &mut ExecNtHandler,
    caller: NativeHandleCaller,
    source: nt_process::NativeSectionFileSource,
    output: u64,
    desired_access: u32,
    attributes: u32,
    maxsize: u64,
    page_protection: u32,
    allocation_attrs: u32,
    file_handle: u64,
    image_name: Option<ImageObjectName>,
    data_admission: Option<
        &mut Option<crate::exec_handler::named_data_sections::DataSectionAdmission>,
    >,
) -> Result<(), u32> {
    let _durable = allocator::enter_durable();
    let nt_process::HandleObject::RoutedFile { device_id, .. } = source.object() else {
        return Err(nt_fs::STATUS_INVALID_HANDLE);
    };
    if allocation_attrs & 0x0100_0000 != 0 && !matches!(page_protection, 0x02 | 0x10 | 0x20) {
        return Err(nt_fs::STATUS_ACCESS_DENIED);
    }
    nt_memory_manager::data_section::check_data_section_file_access(
        page_protection,
        source.granted_access(),
    )?;
    let mount = mounted_volume::mount_id_for_live_device(device_id).ok_or(0xc000_0020u32)?;
    let capture = driver_launch::hosted_file_capture::capture_native_section_source(source)?;
    let observation_target = handler.capture_native_image_observation(file_handle);
    let image_path = if allocation_attrs & 0x0100_0000 != 0 {
        Some(capture.owned_image_path()?)
    } else {
        None
    };
    let origin_driver = driver_launch::io_manager_mut()
        .device(DeviceId(device_id))
        .ok_or(nt_fs::STATUS_INVALID_HANDLE)?
        .driver_id
        .raw();
    retain_work(
        handler,
        caller,
        Submission {
            output,
            desired_access,
            attributes,
            maxsize,
            page_protection,
            allocation_attrs,
            file_handle,
            image_name,
            capture: Some(capture),
            origin_driver: Some(origin_driver),
            mount: Some(mount),
            image_path,
            observation_target,
            phase: Phase::Query,
        },
        data_admission,
        None,
    )
}

pub(crate) unsafe fn submit_local_data(
    handler: &mut ExecNtHandler,
    caller: NativeHandleCaller,
    output: u64,
    file_handle: u64,
    reserved: &mut Option<crate::exec_handler::section_create::ReservedGenericDataSection>,
    admission: &mut Option<crate::exec_handler::named_data_sections::DataSectionAdmission>,
) -> Result<(), u32> {
    let _durable = allocator::enter_durable();
    let admitted = admission.as_ref().ok_or(nt_fs::STATUS_INVALID_HANDLE)?;
    let identity = reserved
        .as_ref()
        .map(|section| section.identity())
        .or_else(|| admitted.existing().map(|reference| reference.identity()))
        .ok_or(nt_fs::STATUS_INVALID_HANDLE)?;
    let table = &*handler.loop_ctx.ok_or(0xc000_00a3u32)?.generic_sections;
    if table.section_identity(identity.index()) != Some(identity) {
        return Err(nt_fs::STATUS_INVALID_HANDLE);
    }
    let section = table
        .section(identity.index())
        .ok_or(nt_fs::STATUS_INVALID_HANDLE)?;
    retain_work(
        handler,
        caller,
        Submission {
            output,
            file_handle,
            desired_access: admitted.granted_access,
            attributes: admitted.handle_attributes,
            maxsize: section.size,
            page_protection: section.protection,
            allocation_attrs: section.allocation_attributes,
            image_name: None,
            capture: None,
            origin_driver: None,
            mount: None,
            image_path: None,
            observation_target: None,
            phase: Phase::Publish,
        },
        Some(admission),
        Some(reserved),
    )
}

unsafe fn retain_work(
    handler: &mut ExecNtHandler,
    caller: NativeHandleCaller,
    submission: Submission,
    data_admission: Option<
        &mut Option<crate::exec_handler::named_data_sections::DataSectionAdmission>,
    >,
    reserved: Option<&mut Option<crate::exec_handler::section_create::ReservedGenericDataSection>>,
) -> Result<(), u32> {
    let _durable = allocator::enter_durable();
    if data_admission.as_ref().is_some_and(|slot| {
        slot.as_ref()
            .is_none_or(|admission| admission.caller() != caller)
    }) {
        return Err(nt_fs::STATUS_INVALID_HANDLE);
    }
    let tid = handler.current_tid;
    if has_thread(tid) {
        return Err(nt_fs::STATUS_INVALID_HANDLE);
    }
    let tcb = handler
        .hosted_thread_tcb(tid)
        .ok_or(nt_fs::STATUS_INVALID_HANDLE)?;
    let logical = handler
        .capture_provider_logical_caller(handler.pi, tid, handler.current_badge, tcb)
        .ok_or(nt_fs::STATUS_INVALID_HANDLE)?;
    let requestor = handler
        .pm
        .capture_native_handle_caller(logical.thread(), nt_types::AccessMode::KernelMode)?;
    let mut reference = handler.pm.reference_native_requestor(requestor)?;
    let mut metadata = PendingSectionMetadataQueries::<(), u64>::new();
    let metadata_id = match submission.mount.map(|mount| metadata.reserve(mount, ())) {
        Some(Ok(id)) => Some(id),
        None => None,
        Some(Err(())) => {
            reference
                .release(&mut handler.pm)
                .expect("unsubmitted Section requestor");
            return Err(STATUS_INSUFFICIENT_RESOURCES);
        }
    };
    let Some(park) = root_reply_park::RootReplyPark::prepare() else {
        reference
            .release(&mut handler.pm)
            .expect("unsubmitted Section requestor");
        return Err(STATUS_INSUFFICIENT_RESOURCES);
    };
    let rows = &mut *core::ptr::addr_of_mut!(WORK);
    let index = rows.iter().enumerate().find_map(|(index, row)| {
        (row.is_none() && EXECUTING_INDEX.load(Ordering::Acquire) != index as u64).then_some(index)
    });
    if index.is_none() && rows.try_reserve(1).is_err() {
        reference
            .release(&mut handler.pm)
            .expect("unsubmitted Section requestor");
        return Err(STATUS_INSUFFICIENT_RESOURCES);
    }
    let reply = REPLY_MAIN_SLOT.load(Ordering::Relaxed);
    assert_ne!(reply, 0);
    let timing_trace_pending = submission.allocation_attrs & 0x0100_0000 != 0
        && submission.mount.is_some()
        && IMAGE_TIMING_TRACE_N.fetch_add(1, Ordering::Relaxed) < IMAGE_TIMING_SAMPLE_LIMIT;
    let work = Work {
        timing_started_100ns: monotonic_time_100ns(),
        timing_header_ready_100ns: None,
        timing_trace_pending,
        caller,
        logical,
        reference,
        pi: handler.pi,
        tid,
        badge: handler.current_badge,
        reply,
        resume_ip: handler.current_resume_ip,
        sp: handler.current_sp,
        flags: handler.current_flags,
        native_call_transport: handler.current_native_call_transport,
        service_number: handler.current_service_number,
        output: submission.output,
        desired_access: submission.desired_access,
        attributes: submission.attributes,
        maxsize: submission.maxsize,
        page_protection: submission.page_protection,
        allocation_attrs: submission.allocation_attrs,
        file_handle: submission.file_handle,
        image_name: submission.image_name,
        data_admission: data_admission.and_then(|slot| slot.take()),
        capture: submission.capture,
        origin_driver: submission.origin_driver,
        metadata,
        metadata_id,
        mount: submission.mount,
        extended: false,
        file_metadata: None,
        image_header: Vec::new(),
        sparse_image: None,
        image_layout: None,
        image_path: submission.image_path,
        observation_target: submission.observation_target,
        registered_file: None,
        reserved: reserved
            .and_then(|slot| slot.take())
            .map(ReservedSection::Data),
        published_handle: None,
        phase: submission.phase,
        header_ready_probe: None,
        status: 0,
        cancelled: false,
        cancel_requested: false,
    };
    match index {
        Some(index) => rows[index] = Some(work),
        None => rows.push(Some(work)),
    }
    park.commit();
    WAKE.publish(monotonic_time_100ns());
    assert!(!TRANSFERRED.swap(true, Ordering::AcqRel));
    Ok(())
}

pub(crate) fn take_transferred() -> bool {
    TRANSFERRED.swap(false, Ordering::AcqRel)
}

pub(crate) fn has_thread(tid: u64) -> bool {
    (EXECUTING_TID.load(Ordering::Acquire) == tid
        && !EXECUTING_ADMISSION_RELEASED.load(Ordering::Acquire))
        || unsafe {
            (&*core::ptr::addr_of!(WORK)).iter().flatten().any(|work| {
                work.tid == tid
                    && !matches!(&work.phase, Phase::ReplySent | Phase::ReconcileRuntime)
            })
        }
}

pub(crate) fn has_process(pi: usize, preserve_tid: Option<u64>) -> bool {
    (EXECUTING_PI.load(Ordering::Acquire) == pi as u64
        && !EXECUTING_ADMISSION_RELEASED.load(Ordering::Acquire)
        && preserve_tid != Some(EXECUTING_TID.load(Ordering::Acquire)))
        || unsafe {
            (&*core::ptr::addr_of!(WORK)).iter().flatten().any(|work| {
                work.pi == pi
                    && preserve_tid != Some(work.tid)
                    && !matches!(&work.phase, Phase::ReplySent | Phase::ReconcileRuntime)
            })
        }
}

fn has_work() -> bool {
    EXECUTING_TID.load(Ordering::Acquire) != 0
        || unsafe { (&*core::ptr::addr_of!(WORK)).iter().any(Option::is_some) }
}

pub(crate) fn next_deadline() -> Option<u64> {
    let has_work = has_work();
    if has_work && PUBLISHED_HEADER_WAKE.load(Ordering::Acquire) == HEADER_WAKE_PENDING {
        Some(0)
    } else {
        WAKE.next_deadline(has_work)
    }
}

/// Periodic read-only census at the serialized service-loop boundary.
pub(crate) fn census_snapshot() -> (Option<u64>, bool, u64, usize) {
    let pending = unsafe { (&*core::ptr::addr_of!(WORK)).iter().filter(|work| work.is_some()).count() };
    (next_deadline(), ACTIVE.load(Ordering::Acquire),
        EXECUTING_TID.load(Ordering::Acquire), pending)
}

/// One exact retained owner for bounded receive-boundary diagnostics. Zero means
/// the corresponding File capture or IRP is not owned in this phase.
pub(crate) fn receive_owner_snapshot() -> Option<[u64; 8]> {
    let work = unsafe { (&*core::ptr::addr_of!(WORK)).iter().flatten().next()? };
    Some(receive_owner_fields(work))
}

fn receive_owner_fields(work: &Work) -> [u64; 8] {
    let (phase, irp) = match &work.phase {
        Phase::Query => (1, 0),
        Phase::Pending { irp, .. } => (2, irp.raw()),
        Phase::Copying { irp, .. } => (3, irp.raw()),
        Phase::AckPending { irp } => (4, irp.raw()),
        Phase::ExtendDispatch { .. } => (18, 0),
        Phase::ExtendPending { irp } => (19, irp.raw()),
        Phase::ExtendAck { irp, .. } => (20, irp.raw()),
        Phase::HeaderDispatch => (5, 0),
        Phase::HeaderPending { irp, .. } => (6, irp.raw()),
        Phase::HeaderCopying { irp, .. } => (7, irp.raw()),
        Phase::HeaderAckPending { irp } => (8, irp.raw()),
        Phase::Publish => (9, 0),
        Phase::CopyOut => (10, 0),
        Phase::ReadyReply => (11, 0),
        Phase::ReplyEntered => (12, 0),
        Phase::ReplySent => (13, 0),
        Phase::RevokeReply => (14, 0),
        Phase::RetypeReply => (15, 0),
        Phase::ReconcileRuntime => (16, 0),
        Phase::Indeterminate => (17, 0),
    };
    [
        work.pi as u64, work.tid, work.file_handle,
        work.capture.as_ref().map_or(0, |capture| capture.file_id()),
        phase, irp, work.reply,
        unsafe { (&*core::ptr::addr_of!(WORK)).iter().flatten().count() } as u64,
    ]
}

pub(crate) fn trace_receive_owner_rows() {
    let rows = unsafe { &*core::ptr::addr_of!(WORK) };
    for work in rows.iter().flatten().take(4) {
        print_str(b"[retained-receive-section] pi/tid/handle/file/phase/irp/reply/count=");
        for (index, value) in receive_owner_fields(work).into_iter().enumerate() {
            if index != 0 { print_str(b"/"); }
            print_u64(value);
        }
        print_str(b"\n");
    }
}

pub(crate) fn wake_due(now: u64) -> u64 {
    let has_work = has_work();
    let ordinary = WAKE.wake_due(now, has_work);
    let header = has_work && PUBLISHED_HEADER_WAKE.compare_exchange(
        HEADER_WAKE_PENDING, HEADER_WAKE_NOTIFIED, Ordering::AcqRel, Ordering::Acquire,
    ).is_ok();
    // Both demands belong to the same timer source, but neither spends the other.
    u64::from(ordinary || header)
}

const HEADER_WAKE_NONE: u64 = 0;
const HEADER_WAKE_PENDING: u64 = 1;
const HEADER_WAKE_NOTIFIED: u64 = 2;

fn header_completion_matches(
    work: &Work,
    capture: &driver_launch::hosted_file_capture::Capture,
    completion: &driver_launch::HostedCompletedIrp,
) -> bool {
    completion.client_id == driver_launch::IO_MANAGER_COMPONENT_ID
        && Some(completion.driver_id) == work.origin_driver
        && completion.file_id == capture.file_id()
        && completion.device_id == capture.device_id()
        && completion.requestor_tid == work.tid
        && completion.major == nt_io_abi::major::IRP_MJ_READ
}

/// This observation can run only where the same canonical manager snapshot as
/// the Section fault/MAP probes is safe. It never materializes a detached File owner.
unsafe fn published_header_read(work: &Work) -> Option<IrpId> {
    let Phase::HeaderPending { irp, .. } = work.phase else { return None; };
    if work.header_ready_probe == Some(irp) {
        return None;
    }
    let capture = work.capture.as_ref()?;
    if service_sec_image::parked_turn_snapshot().add_device_exclusive
        || service_sec_image::held_settlement_owner().is_some()
        || spawn_hosts::shared_ingress::owner::runtime::receive_child_pending()
    {
        return None;
    }
    let completion = driver_launch::published_canonical_completed_irp_exact(irp.raw())?;
    header_completion_matches(work, capture, &completion).then_some(irp)
}

/// Ordinary Receive may follow a manager publication after the metadata pass.
/// Latch one notification, without replacing the independent fallback publication.
pub(crate) unsafe fn refresh_published_header_wake() {
    if ACTIVE.load(Ordering::Acquire) {
        return;
    }
    let ready = (&*core::ptr::addr_of!(WORK)).iter().flatten()
        .any(|work| published_header_read(work).is_some());
    if ready {
        let _ = PUBLISHED_HEADER_WAKE.compare_exchange(
            HEADER_WAKE_NONE, HEADER_WAKE_PENDING, Ordering::AcqRel, Ordering::Acquire,
        );
    } else {
        PUBLISHED_HEADER_WAKE.store(HEADER_WAKE_NONE, Ordering::Release);
    }
}

enum Step {
    Progress,
    Wait,
    Done,
}

pub(crate) unsafe fn redrive(handler: &mut ExecNtHandler) {
    // No retained row means no due decision to make, so the clock is not read.
    if !has_work() {
        return;
    }
    if completion_retry::due() {
        // A kept pump returned while a row's copy or ACK waited for it (#420).
        WAKE.publish(monotonic_time_100ns());
    }
    let wake_attempt = WAKE.begin_redrive_with_clock(true, monotonic_time_100ns)
        .map(|(attempt, _)| attempt);
    if ACTIVE.swap(true, Ordering::AcqRel) {
        return;
    }
    let selected = {
        let rows = &mut *core::ptr::addr_of_mut!(WORK);
        if wake_attempt.is_some() {
            // Ordinary retry selection and its publication are unchanged.
            let start = CURSOR.load(Ordering::Relaxed) as usize % rows.len();
            (0..rows.len()).find_map(|step| {
                let index = (start + step) % rows.len();
                rows[index].take().map(|work| (index, work))
            })
        } else {
            let exact = rows.iter().enumerate().find_map(|(index, row)| {
                let irp = published_header_read(row.as_ref()?)?;
                Some((index, irp))
            });
            exact.map(|(index, irp)| {
                let mut work = rows[index].take().expect("selected HeaderPending owner");
                work.header_ready_probe = Some(irp);
                (index, work)
            })
        }
    };
    // An owner attempt or a fresh refusal has consumed the hint. Receive can
    // latch another exact publication, including one left by an ordinary turn.
    PUBLISHED_HEADER_WAKE.store(HEADER_WAKE_NONE, Ordering::Release);
    if let Some((index, mut work)) = selected {
        let _durable = allocator::enter_durable();
        if wake_attempt.is_some() {
            CURSOR.store(index as u64 + 1, Ordering::Relaxed);
        }
        EXECUTING_INDEX.store(index as u64, Ordering::Release);
        EXECUTING_TID.store(work.tid, Ordering::Release);
        EXECUTING_PI.store(work.pi as u64, Ordering::Release);
        let mut done = false;
        for _ in 0..8 {
            let step = service_sec_image::with_section_metadata_context(
                handler,
                work.pi,
                work.tid,
                work.badge,
                work.resume_ip,
                work.sp,
                work.flags,
                work.native_call_transport,
                work.service_number,
                |handler| advance(handler, &mut work),
            );
            let step = match step {
                Some(step) => step,
                None if spawn_hosts::shared_ingress::owner::runtime::hosted_reply_cancelled(
                    work.reply,
                ) || handler
                    .pm
                    .thread(work.logical.thread().thread_id())
                    .is_some_and(|thread| thread.state == nt_process::ThreadState::Terminated)
                    || handler
                        .pm
                        .process(work.logical.process().pid)
                        .is_some_and(|process| {
                            process.state == nt_process::ProcessState::Terminated
                        }) =>
                {
                    work.cancelled = true;
                    advance(handler, &mut work)
                }
                None => break,
            };
            match step {
                Step::Progress => {}
                Step::Wait => break,
                Step::Done => {
                    done = true;
                    break;
                }
            }
        }
        if !done {
            let slot = &mut (&mut *core::ptr::addr_of_mut!(WORK))[index];
            assert!(slot.is_none(), "executing Section metadata slot was reused");
            *slot = Some(work);
        }
        EXECUTING_TID.store(0, Ordering::Release);
        EXECUTING_PI.store(u64::MAX, Ordering::Release);
        EXECUTING_ADMISSION_RELEASED.store(false, Ordering::Release);
        EXECUTING_INDEX.store(u64::MAX, Ordering::Release);
    }
    if let Some(wake_attempt) = wake_attempt {
        wake_attempt.retry_at(monotonic_time_100ns().saturating_add(RETRY_DELAY));
    }
    ACTIVE.store(false, Ordering::Release);
}

unsafe fn publish_data_section_work(handler: &mut ExecNtHandler, work: &mut Work) -> Step {
    if work.cancelled
        || work.reference.validate(&handler.pm).is_err()
        || !handler.validate_provider_logical_caller(work.logical)
    {
        if let Some(mut reserved) = work.reserved.take() {
            reserved.abort(handler);
        }
        work.capture.take();
        work.cancelled = true;
        work.phase = Phase::RevokeReply;
        return Step::Progress;
    }
    let admission = work
        .data_admission
        .as_mut()
        .expect("DATA publication admission");
    if let Err(status) = handler.reconcile_data_section_name(admission) {
        if let Some(mut reserved) = work.reserved.take() {
            reserved.abort(handler);
        }
        work.capture.take();
        work.status = status;
        work.phase = Phase::ReadyReply;
        return Step::Progress;
    }
    let created = admission.existing().is_none();
    let result = if !created {
        if let Some(mut candidate) = work.reserved.take() {
            candidate.abort(handler);
        }
        work.capture.take();
        match handler
            .pm
            .reserve_native_section_handle(work.caller, admission.handle_attributes)
        {
            Ok(mut publication) => {
                let result = handler.publish_existing_data_section(admission, &mut publication);
                if result.is_err() {
                    publication
                        .abort(&mut handler.pm)
                        .expect("failed existing DATA handle reservation");
                }
                result
            }
            Err(status) => Err(status),
        }
    } else {
        if work.reserved.is_none() {
            let capture = work.capture.take().expect("routed DATA File capture");
            let metadata = work.file_metadata.take().expect("routed DATA metadata");
            match handler.reserve_generic_data_section(
                work.caller,
                work.pi,
                admission.granted_access,
                admission.handle_attributes,
                work.maxsize,
                work.page_protection,
                work.allocation_attrs,
                work.file_handle,
                Some(
                    crate::exec_handler::section_create::RoutedSectionAdmission {
                        capture,
                        metadata,
                    },
                ),
            ) {
                Ok(reserved) => work.reserved = Some(ReservedSection::Data(reserved)),
                Err(status) => {
                    work.status = status;
                    work.phase = Phase::ReadyReply;
                    return Step::Progress;
                }
            }
        }
        let Some(ReservedSection::Data(section)) = work.reserved.as_ref() else {
            unreachable!("DATA reservation kind");
        };
        match handler.attach_data_section_name(admission, section.identity()) {
            Ok(()) => work.reserved.as_mut().unwrap().publish(handler),
            Err(status) => Err(status),
        }
    };
    match result {
        Ok(handle) => {
            work.reserved.take();
            work.published_handle = Some(handle);
            work.status = admission.status;
            if created {
                loader_trace_record(
                    work.pi,
                    LoaderOp::CreateSection,
                    work.status,
                    None,
                    work.file_handle,
                    handle,
                    b"",
                );
            }
            work.phase = Phase::CopyOut;
        }
        Err(status) => {
            if let Some(mut reserved) = work.reserved.take() {
                reserved.abort(handler);
            }
            work.status = status;
            work.phase = Phase::ReadyReply;
        }
    }
    Step::Progress
}

unsafe fn copy_data_section_output(handler: &mut ExecNtHandler, work: &mut Work) -> Step {
    if work.cancelled {
        work.phase = Phase::RevokeReply;
        return Step::Progress;
    }
    let handle = work
        .published_handle
        .expect("DATA handle committed before output");
    match handler.process_memory_write_checked(work.pi, work.output, &handle.to_le_bytes()) {
        Ok(()) | Err(nt_address_space::copy::MemoryCopyFailure::UserFault(_)) => {
            // Section SEH keeps the committed handle and prior successful/informational status.
            work.phase = Phase::ReadyReply;
            Step::Progress
        }
        Err(nt_address_space::copy::MemoryCopyFailure::Retry(_)) => {
            // A typed Retry does not prove that no bytes were stored. Retain, never replay.
            work.phase = Phase::Indeterminate;
            Step::Wait
        }
    }
}

/// MmCreateSection sizing against the queried file (NT5 creasect.c): `Some(end_of_file)` when
/// the file must first grow. Growth is admitted only where the file data's resident pages can
/// stay coherent with the new end of file.
unsafe fn admit_data_section_size(
    handler: &ExecNtHandler,
    work: &Work,
    metadata: nt_memory_manager::RoutedSectionMetadata,
    granted: u32,
) -> Result<Option<u64>, u32> {
    use nt_memory_manager::routed_section_metadata::RoutedSectionAdmission;
    match metadata.admit(work.maxsize, work.page_protection, granted, work.extended)? {
        RoutedSectionAdmission::Ready(_) => Ok(None),
        RoutedSectionAdmission::ExtendFile(end_of_file) => {
            let table = &*handler.loop_ctx.ok_or(0xc000_00a3u32)?.generic_sections;
            table.validate_file_creation(
                nt_memory_manager::GenericSectionBacking {
                    kind: nt_memory_manager::GENERIC_SECTION_BACKING_ROUTED,
                    file: Some(metadata.file),
                    file_extent: metadata.end_of_file,
                    ..nt_memory_manager::GenericSectionBacking::none()
                },
                end_of_file,
            )?;
            Ok(Some(end_of_file))
        }
    }
}

/// The end-of-file update reached its terminal: re-query the file, which must now cover the
/// section, or fail the creation with the filesystem's status.
fn finish_file_extension(work: &mut Work, status: u32) {
    if (status as i32) < 0 {
        work.capture.take();
        work.status = status;
        work.phase = Phase::ReadyReply;
        return;
    }
    let mount = work.mount.expect("routed Section mount");
    match work.metadata.reserve(mount, ()) {
        Ok(id) => {
            work.metadata_id = Some(id);
            work.extended = true;
            work.file_metadata = None;
            work.phase = Phase::Query;
        }
        Err(()) => {
            work.capture.take();
            work.status = STATUS_INSUFFICIENT_RESOURCES;
            work.phase = Phase::ReadyReply;
        }
    }
}

unsafe fn advance(
    handler: &mut ExecNtHandler,
    work: &mut Work,
) -> Step {
    work.cancelled |=
        spawn_hosts::shared_ingress::owner::runtime::hosted_reply_cancelled(work.reply)
            || handler
                .pm
                .thread(work.logical.thread().thread_id())
                .is_some_and(|thread| thread.state == nt_process::ThreadState::Terminated)
            || handler
                .pm
                .process(work.logical.process().pid)
                .is_some_and(|process| process.state == nt_process::ProcessState::Terminated);
    match work.phase {
        Phase::Query => {
            if work.cancelled {
                work.status = STATUS_CANCELLED;
                work.capture.take();
                work.phase = Phase::RevokeReply;
                return Step::Progress;
            }
            let Some(class) = work
                .metadata
                .next_query(work.metadata_id.expect("routed metadata owner"))
            else {
                let (_, result) = work
                    .metadata
                    .take_terminal(work.metadata_id.expect("routed metadata owner"))
                    .expect("Section metadata did not reach a terminal phase");
                match result {
                    Ok(metadata) => {
                        if work.allocation_attrs & 0x0100_0000 != 0 && !metadata.is_directory {
                            let physical_file = work.capture.as_ref()
                                .and_then(|capture| mounted_volume::physical_exec_file_alias(
                                    capture.device_id(), metadata.file,
                                ));
                            let observation = physical_file
                                .and_then(|file| handler.loop_ctx.and_then(|ctx| {
                                    // The catalog is loop-owned and this metadata completion is
                                    // serialized before image Section publication.
                                    unsafe { (&*ctx.exe_image_catalog).observation_for_backing(file) }
                                }));
                            if let Some(observation) = observation {
                                if work.observation_target.is_some_and(|existing| existing != observation) {
                                    work.capture.take();
                                    work.status = STATUS_INVALID_IMAGE_FORMAT;
                                    work.phase = Phase::ReadyReply;
                                    return Step::Progress;
                                }
                                work.observation_target = Some(observation);
                                work.registered_file = physical_file;
                                let n = ROUTED_OBSERVATION_TRACE_N.fetch_add(1, Ordering::Relaxed);
                                if n < 8 {
                                    print_str(b"[routed-image-observation] pi/role/target-pi/generation=");
                                    print_u64(work.pi as u64);
                                    print_str(b"/");
                                    print_u64(observation.target().role as u64);
                                    print_str(b"/");
                                    print_u64(observation.target().pi as u64);
                                    print_str(b"/");
                                    print_u64(observation.target().generation);
                                    print_str(b"\n");
                                }
                            }
                        }
                        if work.allocation_attrs & 0x0100_0000 == 0 {
                            let granted = work.capture.as_ref()
                                .expect("routed DATA File capture").granted_access();
                            match admit_data_section_size(handler, work, metadata, granted) {
                                Ok(Some(end_of_file)) => {
                                    work.file_metadata = Some(metadata);
                                    work.phase = Phase::ExtendDispatch { end_of_file };
                                    return Step::Progress;
                                }
                                Ok(None) => {}
                                Err(status) => {
                                    work.capture.take();
                                    work.status = status;
                                    work.phase = Phase::ReadyReply;
                                    return Step::Progress;
                                }
                            }
                        }
                        work.file_metadata = Some(metadata);
                        work.phase = if work.allocation_attrs & 0x0100_0000 != 0 {
                            Phase::HeaderDispatch
                        } else {
                            Phase::Publish
                        };
                    }
                    Err(status) => {
                        trace_image_failure(work, b"metadata", status);
                        work.capture.take();
                        work.status = status;
                        work.phase = Phase::ReadyReply;
                    }
                }
                return Step::Progress;
            };
            let length = if class == nt_fs::FILE_STANDARD_INFORMATION {
                24
            } else {
                8
            };
            let capture = work
                .capture
                .as_ref()
                .expect("Section metadata File capture");
            let mut output = [0u8; 24];
            let result = driver_launch::io_manager_mut().build_and_dispatch_external_to_device(
                nt_types::ClientId(driver_launch::IO_MANAGER_COMPONENT_ID),
                DeviceId(capture.device_id()),
                Some(FileId(capture.file_id())),
                0,
                work.tid,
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
                    assert!(work.metadata.complete_inline(
                        work.metadata_id.expect("routed metadata owner"),
                        CompletedFileQuery {
                            status: status.raw() as u32,
                            information,
                            output: &output[..length],
                        }
                    ));
                }
                Ok(ExternalDispatchResult::Pending { irp_id }) => {
                    assert!(work.metadata.bind_pending(
                        work.metadata_id.expect("routed metadata owner"),
                        irp_id.raw()
                    ));
                    work.phase = Phase::Pending {
                        irp: irp_id,
                        length,
                    };
                }
                Err(status) => {
                    assert!(work.metadata.complete_inline(
                        work.metadata_id.expect("routed metadata owner"),
                        CompletedFileQuery {
                            status: status.raw() as u32,
                            information: 0,
                            output: &[],
                        }
                    ));
                }
            }
            Step::Progress
        }
        Phase::Pending { irp, length } => {
            if work.cancelled && !work.cancel_requested {
                work.cancel_requested = true;
                let _ = driver_launch::cancel_irp_if_pending(irp.raw());
            }
            let Some(completion) = driver_launch::completed_irp_exact(irp.raw()) else {
                return Step::Wait;
            };
            let capture = work
                .capture
                .as_ref()
                .expect("pending Section metadata File capture");
            if completion.client_id != driver_launch::IO_MANAGER_COMPONENT_ID
                || Some(completion.driver_id) != work.origin_driver
                || completion.file_id != capture.file_id()
                || completion.device_id != capture.device_id()
                || completion.requestor_tid != work.tid
                || completion.major != nt_io_abi::major::IRP_MJ_QUERY_INFORMATION
            {
                work.phase = Phase::Indeterminate;
                return Step::Wait;
            }
            if !work.metadata.terminal(
                work.metadata_id.expect("routed metadata owner"),
                irp.raw(),
                completion.status,
                completion.information,
            ) {
                work.phase = Phase::Indeterminate;
                return Step::Wait;
            }
            work.phase = if completion.status == 0 && completion.information == length as u64 {
                Phase::Copying {
                    irp,
                    length,
                    offset: 0,
                }
            } else {
                Phase::AckPending { irp }
            };
            Step::Progress
        }
        Phase::Copying {
            irp,
            length,
            offset,
        } => {
            let mut bytes = [0u8; 24];
            let remaining = length - offset;
            let copied = match completion_retry::step(driver_launch::copy_completed_irp_output_exact(
                irp.raw(),
                offset as u64,
                &mut bytes[..remaining],
            )) {
                CompletionStep::Done(copied) if copied != 0 && copied <= remaining => copied,
                _ => return Step::Wait,
            };
            assert!(work.metadata.append(
                work.metadata_id.expect("routed metadata owner"),
                irp.raw(),
                offset,
                &bytes[..copied],
            ));
            let next = offset + copied;
            work.phase = if next == length {
                Phase::AckPending { irp }
            } else {
                Phase::Copying {
                    irp,
                    length,
                    offset: next,
                }
            };
            Step::Progress
        }
        Phase::AckPending { irp } => {
            // The backend ACK is entered once. An uncertain result retains all owners.
            work.phase = Phase::Indeterminate;
            match completion_retry::step_status(
                driver_launch::io_manager_mut().acknowledge_completed_irp_strict(irp),
            ) {
                CompletionStep::Done(_) => {}
                CompletionStep::Retry => {
                    work.phase = Phase::AckPending { irp };
                    return Step::Wait;
                }
                CompletionStep::Failed(_) => return Step::Wait,
            }
            assert!(work
                .metadata
                .acknowledge_backend(work.metadata_id.expect("routed metadata owner"), irp.raw()));
            work.phase = Phase::Query;
            Step::Progress
        }
        Phase::ExtendDispatch { end_of_file } => {
            if work.cancelled {
                work.status = STATUS_CANCELLED;
                work.capture.take();
                work.phase = Phase::RevokeReply;
                return Step::Progress;
            }
            let capture = work.capture.as_ref().expect("extended Section File capture");
            // FsRtlSetFileSize: IRP_MJ_SET_INFORMATION FileEndOfFileInformation, paging bits.
            let result = driver_launch::io_manager_mut().build_and_dispatch_file_size_update(
                nt_types::ClientId(driver_launch::IO_MANAGER_COMPONENT_ID),
                DeviceId(capture.device_id()),
                FileId(capture.file_id()),
                work.tid,
                end_of_file,
            );
            match result {
                Ok(ExternalDispatchResult::Completed { status, .. }) => {
                    finish_file_extension(work, status.raw() as u32);
                }
                Ok(ExternalDispatchResult::Pending { irp_id }) => {
                    work.phase = Phase::ExtendPending { irp: irp_id };
                }
                Err(status) => finish_file_extension(work, status.raw() as u32),
            }
            Step::Progress
        }
        Phase::ExtendPending { irp } => {
            if work.cancelled && !work.cancel_requested {
                work.cancel_requested = true;
                let _ = driver_launch::cancel_irp_if_pending(irp.raw());
            }
            let Some(completion) = driver_launch::completed_irp_exact(irp.raw()) else {
                return Step::Wait;
            };
            let capture = work.capture.as_ref().expect("pending Section extension File capture");
            if completion.client_id != driver_launch::IO_MANAGER_COMPONENT_ID
                || Some(completion.driver_id) != work.origin_driver
                || completion.file_id != capture.file_id()
                || completion.device_id != capture.device_id()
                || completion.requestor_tid != work.tid
                || completion.major != nt_io_abi::major::IRP_MJ_SET_INFORMATION
            {
                work.phase = Phase::Indeterminate;
                return Step::Wait;
            }
            work.phase = Phase::ExtendAck { irp, status: completion.status };
            Step::Progress
        }
        Phase::ExtendAck { irp, status } => {
            // The backend ACK is entered once. An uncertain result retains all owners.
            work.phase = Phase::Indeterminate;
            match completion_retry::step_status(
                driver_launch::io_manager_mut().acknowledge_completed_irp_strict(irp),
            ) {
                CompletionStep::Done(_) => {}
                CompletionStep::Retry => {
                    work.phase = Phase::ExtendAck { irp, status };
                    return Step::Wait;
                }
                CompletionStep::Failed(_) => return Step::Wait,
            }
            finish_file_extension(work, status);
            Step::Progress
        }
        Phase::HeaderDispatch => {
            if work.cancelled {
                work.capture.take();
                work.status = STATUS_CANCELLED;
                work.phase = Phase::RevokeReply;
                return Step::Progress;
            }
            let metadata = work.file_metadata.expect("image file metadata");
            if metadata.is_directory || metadata.end_of_file == 0 {
                work.status = STATUS_INVALID_FILE_FOR_SECTION;
                work.phase = Phase::ReadyReply;
                return Step::Progress;
            }
            // The installed File's exact immutable extent authorizes bounded PE header reads.
            // Keep this Section and its File capture across a provider Pending completion even
            // when the physical FAT route can still answer unrelated boot probes inline.
            if work.image_header.is_empty() && work.image_layout.is_none()
                && work.sparse_image.is_none()
            {
                let capture = work.capture.as_ref().expect("image header File capture");
                let immutable = driver_launch::io_manager_mut().immutable_file_extent(
                    nt_types::ClientId(driver_launch::IO_MANAGER_COMPONENT_ID),
                    FileId(capture.file_id()),
                    DeviceId(capture.device_id()),
                    capture.fs_context(),
                );
                match immutable {
                    Ok(Some(extent)) if extent == metadata.end_of_file => {
                        print_str(b"[section-image] retained sparse header extent=");
                        print_u64(extent);
                        print_str(b"\n");
                        work.sparse_image = Some(nt_pe_loader::IncrementalImageLayoutCapture::new(extent));
                    }
                    Ok(Some(_)) => {
                        work.status = STATUS_INVALID_IMAGE_FORMAT;
                        work.phase = Phase::ReadyReply;
                        return Step::Progress;
                    }
                    Ok(None) => {}
                    Err(status) => {
                        work.status = status.raw() as u32;
                        trace_image_failure(work, b"immutable-extent", work.status);
                        work.phase = Phase::ReadyReply;
                        return Step::Progress;
                    }
                }
            }
            let (offset, length) = if let Some(sparse) = work.sparse_image.as_ref() {
                let Some(window) = sparse.next_window() else {
                    work.status = STATUS_INVALID_IMAGE_FORMAT;
                    work.phase = Phase::ReadyReply;
                    return Step::Progress;
                };
                (window.offset, window.length)
            } else {
                let offset = work.image_header.len();
                let Ok(file_size) = usize::try_from(metadata.end_of_file) else {
                    work.status = STATUS_INSUFFICIENT_RESOURCES;
                    work.phase = Phase::ReadyReply;
                    return Step::Progress;
                };
                if offset > file_size {
                    work.status = STATUS_INVALID_IMAGE_FORMAT;
                    work.phase = Phase::ReadyReply;
                    return Step::Progress;
                }
                if offset == file_size {
                    if let Err(error) = nt_pe_loader::PeLayout::parse(&work.image_header) {
                        work.status = error.section_status();
                        work.phase = Phase::ReadyReply;
                    } else {
                        work.phase = Phase::Publish;
                    }
                    return Step::Progress;
                }
                if nt_pe_loader::reserve_file_snapshot_capacity(&mut work.image_header, file_size)
                    .is_err()
                {
                    work.status = STATUS_INSUFFICIENT_RESOURCES;
                    work.phase = Phase::ReadyReply;
                    return Step::Progress;
                }
                (offset as u64, IMAGE_HEADER_READ_SIZE.min(file_size - offset))
            };
            if length == 0 || length > IMAGE_HEADER_WINDOW_SIZE {
                work.status = STATUS_INVALID_IMAGE_FORMAT;
                work.phase = Phase::ReadyReply;
                return Step::Progress;
            }
            if work.image_header.try_reserve_exact(length).is_err() {
                work.status = STATUS_INSUFFICIENT_RESOURCES;
                work.phase = Phase::ReadyReply;
                return Step::Progress;
            }
            let capture = work.capture.as_ref().expect("image header File capture");
            let mut output = Vec::new();
            if output.try_reserve_exact(length).is_err() {
                work.status = STATUS_INSUFFICIENT_RESOURCES;
                work.phase = Phase::ReadyReply;
                return Step::Progress;
            }
            output.resize(length, 0);
            // MiCreateImageFileMap reads the image header with IoPageRead (NT5 creasect.c).
            let result = driver_launch::io_manager_mut().build_and_dispatch_paging_to_device(
                nt_types::ClientId(driver_launch::IO_MANAGER_COMPONENT_ID),
                DeviceId(capture.device_id()),
                FileId(capture.file_id()),
                work.tid,
                nt_io_manager::irp_request_flags::PagingTransfer::Read,
                offset,
                &mut output[..length],
            );
            match result {
                Ok(ExternalDispatchResult::Completed {
                    status,
                    information,
                    ..
                }) if status.raw() == 0 && information == length as u64 => {
                    work.image_header.extend_from_slice(&output[..length]);
                    if !work.cancelled {
                        crate::note_boot_progress(crate::BootProgress::ImageSnapshotCaptured);
                    }
                    if work.sparse_image.is_some() {
                        finish_sparse_header_window(work);
                    }
                }
                Ok(ExternalDispatchResult::Completed { status, .. }) => {
                    work.status = if status.raw() == 0 {
                        STATUS_INVALID_IMAGE_FORMAT
                    } else {
                        status.raw() as u32
                    };
                    trace_image_failure(work, b"header-inline", work.status);
                    work.phase = Phase::ReadyReply;
                }
                Ok(ExternalDispatchResult::Pending { irp_id }) => {
                    work.phase = Phase::HeaderPending {
                        irp: irp_id,
                        length,
                    };
                }
                Err(status) => {
                    work.status = status.raw() as u32;
                    trace_image_failure(work, b"header-dispatch", work.status);
                    work.phase = Phase::ReadyReply;
                }
            }
            Step::Progress
        }
        Phase::HeaderPending { irp, length } => {
            if work.cancelled && !work.cancel_requested {
                work.cancel_requested = true;
                let _ = driver_launch::cancel_irp_if_pending(irp.raw());
            }
            let Some(completion) = driver_launch::completed_irp_exact(irp.raw()) else {
                return Step::Wait;
            };
            let capture = work
                .capture
                .as_ref()
                .expect("pending image header File capture");
            if !header_completion_matches(work, capture, &completion) {
                work.phase = Phase::Indeterminate;
                return Step::Wait;
            }
            if completion.status == 0 && completion.information == length as u64 {
                work.phase = Phase::HeaderCopying {
                    irp,
                    length,
                    offset: 0,
                };
            } else {
                work.status = if completion.status == 0 {
                    STATUS_INVALID_IMAGE_FORMAT
                } else {
                    completion.status
                };
                trace_image_failure(work, b"header-terminal", work.status);
                work.phase = Phase::HeaderAckPending { irp };
            }
            Step::Progress
        }
        Phase::HeaderCopying {
            irp,
            length,
            offset,
        } => {
            let mut bytes = [0u8; IMAGE_HEADER_READ_SIZE];
            let remaining = length - offset;
            let copied = match completion_retry::step(driver_launch::copy_completed_irp_output_exact(
                irp.raw(),
                offset as u64,
                &mut bytes[..remaining.min(IMAGE_HEADER_READ_SIZE)],
            )) {
                CompletionStep::Done(copied) if copied != 0 && copied <= remaining => copied,
                _ => return Step::Wait,
            };
            work.image_header.extend_from_slice(&bytes[..copied]);
            let next = offset + copied;
            work.phase = if next == length {
                Phase::HeaderAckPending { irp }
            } else {
                Phase::HeaderCopying {
                    irp,
                    length,
                    offset: next,
                }
            };
            Step::Progress
        }
        Phase::HeaderAckPending { irp } => {
            work.phase = Phase::Indeterminate;
            match completion_retry::step_status(
                driver_launch::io_manager_mut().acknowledge_completed_irp_strict(irp),
            ) {
                CompletionStep::Done(_) => {}
                CompletionStep::Retry => {
                    work.phase = Phase::HeaderAckPending { irp };
                    return Step::Wait;
                }
                CompletionStep::Failed(_) => return Step::Wait,
            }
            if work.status == 0 && !work.cancelled {
                crate::note_boot_progress(crate::BootProgress::ImageSnapshotCaptured);
            }
            if work.status == 0 && work.sparse_image.is_some() {
                finish_sparse_header_window(work);
            } else {
                work.phase = if work.status == 0 {
                    Phase::HeaderDispatch
                } else {
                    Phase::ReadyReply
                };
            }
            Step::Progress
        }
        Phase::Publish => {
            if work.data_admission.is_some() {
                return publish_data_section_work(handler, work);
            }
            let metadata = work
                .file_metadata
                .take()
                .expect("Section publication metadata");
            if work.cancelled
                || work.reference.validate(&handler.pm).is_err()
                || !handler.validate_provider_logical_caller(work.logical)
            {
                work.capture.take();
                work.status = STATUS_CANCELLED;
                work.phase = Phase::RevokeReply;
                return Step::Progress;
            }
            let capture = work
                .capture
                .take()
                .expect("Section publication File capture");
            let result = if work.allocation_attrs & 0x0100_0000 != 0 {
                handler
                    .reserve_native_image_section(
                        work.caller,
                        work.desired_access,
                        work.attributes,
                        work.maxsize,
                        work.page_protection,
                        work.allocation_attrs,
                        crate::exec_handler::image_section_create::RoutedImageAdmission {
                            capture,
                            metadata,
                            header: core::mem::take(&mut work.image_header),
                            layout: work.image_layout.take(),
                            image_path: work.image_path.take().expect("captured image File name"),
                            observation_target: work.observation_target,
                            registered_file: work.registered_file,
                            name: work.image_name.take(),
                        },
                    )
                    .map(ReservedSection::Image)
            } else {
                handler
                    .reserve_generic_data_section(
                        work.caller,
                        work.pi,
                        work.desired_access,
                        work.attributes,
                        work.maxsize,
                        work.page_protection,
                        work.allocation_attrs,
                        work.file_handle,
                        Some(
                            crate::exec_handler::section_create::RoutedSectionAdmission {
                                capture,
                                metadata,
                            },
                        ),
                    )
                    .map(ReservedSection::Data)
            };
            match result {
                Ok(reserved) => {
                    work.reserved = Some(reserved);
                    work.phase = Phase::CopyOut;
                    return Step::Progress;
                }
                Err(status) => {
                    trace_image_failure(work, b"publish", status);
                    work.status = status;
                }
            }
            work.phase = Phase::ReadyReply;
            Step::Progress
        }
        Phase::CopyOut => {
            if work.data_admission.is_some() {
                return copy_data_section_output(handler, work);
            }
            if work.cancelled {
                work.reserved
                    .take()
                    .expect("cancelled Section reservation")
                    .abort(handler);
                work.phase = Phase::RevokeReply;
                return Step::Progress;
            }
            let handle = work
                .reserved
                .as_ref()
                .expect("Section output reservation")
                .value();
            match handler.process_memory_write_checked(work.pi, work.output, &handle.to_le_bytes())
            {
                Ok(()) => {
                    if spawn_hosts::shared_ingress::owner::runtime::hosted_reply_cancelled(
                        work.reply,
                    ) || work.reference.validate(&handler.pm).is_err()
                        || !handler.validate_provider_logical_caller(work.logical)
                    {
                        work.reserved.take().unwrap().abort(handler);
                        work.cancelled = true;
                        work.phase = Phase::RevokeReply;
                        return Step::Progress;
                    }
                    if let Err(status) = work.reserved.as_mut().unwrap().publish(handler) {
                        work.reserved.take().unwrap().abort(handler);
                        work.status = status;
                        work.phase = Phase::ReadyReply;
                        return Step::Progress;
                    }
                    work.reserved.take();
                    work.published_handle = Some(handle);
                    loader_trace_record(
                        work.pi,
                        LoaderOp::CreateSection,
                        0,
                        None,
                        work.file_handle,
                        handle,
                        b"",
                    );
                    work.status = 0;
                    work.phase = Phase::ReadyReply;
                    Step::Progress
                }
                Err(nt_address_space::copy::MemoryCopyFailure::UserFault(status)) => {
                    work.reserved.take().unwrap().abort(handler);
                    work.status = status;
                    work.phase = Phase::ReadyReply;
                    Step::Progress
                }
                Err(nt_address_space::copy::MemoryCopyFailure::Retry(_)) => Step::Wait,
            }
        }
        Phase::ReadyReply => {
            trace_image_timing(work);
            trace_image_failure(work, b"reply", work.status);
            if work.cancelled {
                if let Some(handle) = work
                    .published_handle
                    .filter(|_| work.data_admission.is_none())
                {
                    match handler.close_native_table_handle(work.caller, handle) {
                        Ok(_) => work.published_handle = None,
                        Err(_)
                            if handler
                                .pm
                                .process(work.caller.effective_process())
                                .is_none_or(|process| {
                                    matches!(
                                        process.state,
                                        nt_process::ProcessState::Exiting
                                            | nt_process::ProcessState::Terminated
                                    )
                                }) =>
                        {
                            work.published_handle = None
                        }
                        Err(_) => return Step::Wait,
                    }
                }
                work.phase = Phase::RevokeReply;
                return Step::Progress;
            }
            if parked_reply::validate_saved(work.reply).is_err() {
                return Step::Wait;
            }
            work.phase = Phase::ReplyEntered;
            if !reply_parked_syscall(work.reply, work.status as u64) {
                return Step::Wait;
            }
            work.phase = Phase::ReplySent;
            EXECUTING_ADMISSION_RELEASED.store(true, Ordering::Release);
            Step::Progress
        }
        Phase::ReplyEntered => {
            match spawn_hosts::shared_ingress::owner::runtime::finish_acknowledged_hosted_reply(
                work.reply,
            ) {
                Ok(true) => {
                    work.phase = Phase::ReplySent;
                    EXECUTING_ADMISSION_RELEASED.store(true, Ordering::Release);
                    Step::Progress
                }
                _ if work.cancelled => {
                    work.phase = Phase::RevokeReply;
                    Step::Progress
                }
                _ => Step::Wait,
            }
        }
        Phase::ReplySent => {
            if parked_reply::retire_sent(work.reply).is_err() {
                return Step::Wait;
            }
            thread_wait_state_clear_badge_ready(handler, work.badge);
            work.reference
                .release(&mut handler.pm)
                .expect("Section requestor reference");
            if let Some(mut admission) = work.data_admission.take() {
                handler.release_data_section_admission(&mut admission);
            }
            Step::Done
        }
        Phase::RevokeReply => {
            if !spawn_hosts::shared_ingress::owner::runtime::hosted_reply_cancelled(work.reply)
                && parked_reply::revoke(work.reply).is_err()
            {
                return Step::Wait;
            }
            work.phase = Phase::RetypeReply;
            Step::Progress
        }
        Phase::RetypeReply => {
            if parked_reply::retype(work.reply).is_err() {
                return Step::Wait;
            }
            work.phase = Phase::ReconcileRuntime;
            Step::Progress
        }
        Phase::ReconcileRuntime => {
            EXECUTING_ADMISSION_RELEASED.store(true, Ordering::Release);
            if !hosted_termination::reconcile(handler, work.logical) {
                return Step::Wait;
            }
            work.reference
                .release(&mut handler.pm)
                .expect("retired Section requestor reference");
            if let Some(mut admission) = work.data_admission.take() {
                handler.release_data_section_admission(&mut admission);
            }
            Step::Done
        }
        Phase::Indeterminate => Step::Wait,
    }
}
