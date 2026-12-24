//! Retained routed data-section VM faults. Provider reads may outlive the fault ingress.

use crate::parked_page_fault::{self, ParkedFaultEnd};
use crate::*;
use alloc::vec::Vec;
use core::fmt::Write;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use nt_io_manager::{
    DeviceId, ExternalDispatchResult, FileId, InformationParameters, IoParameters, IrpId,
    PagingReadCompletionTiming,
};
use nt_memory_manager::data_section::{
    plan_data_section_read_window, DataSectionReadWindow, DATA_PAGE_SIZE,
};
use nt_memory_manager::pending_section_pagein::{
    PendingSectionPageReadId, PendingSectionPageReads,
};
use nt_memory_manager::local_pagein_drive::{
    classify_drive_step, DriveBoundary, DriveDecision, LocalDriveBudget,
};
use nt_memory_manager::CompletedFileQuery;
use nt_user_host::provider_logical_caller::ProviderLogicalCaller;
use nt_hosted_runtime::CompletionStep;

const RETRY_DELAY: u64 = 1_000_000;
const LOCAL_FAULT_STEPS: usize = 16;
const STATUS_INSUFFICIENT_RESOURCES: u32 = 0xc000_009a;

#[derive(Clone, Copy)]
enum Purpose {
    Fault,
    VmLock { token: u64, caller_pi: usize },
    VmCopy { token: u64, caller_pi: usize },
    RoutedFileModeInput {
        identity: nt_io_manager::PendingFileIoIdentity,
        irp_id: u64,
        token: u64,
    },
    /// A returned NT dispatch whose input capture needed this mapped page. This row owns the
    /// caller's Reply: a mapped page reissues the call; a failed page-in returns `status`, the
    /// handler's own result. No effect of the original dispatch is replayed.
    SyscallRetry {
        caller_pi: usize,
        retry: nt_syscall_abi::SyscallRetryReply,
        status: u32,
    },
}

enum Phase {
    QueryDispatch,
    QueryPending(IrpId),
    QueryCopying(IrpId, usize),
    QueryAckPending(IrpId),
    PlanRead,
    Dispatch,
    Pending(IrpId),
    Copying(IrpId, usize),
    AckPending(IrpId),
    Publish(Vec<u8>),
    ReadyReply,
    ReplyEntered,
    ReplySent,
    Cancel,
    Cancelled,
    Indeterminate,
}

fn local_progress_offset(phase: &Phase) -> usize {
    match phase {
        Phase::QueryCopying(_, offset) | Phase::Copying(_, offset) => *offset,
        _ => 0,
    }
}

fn drive_boundary(phase: &Phase) -> DriveBoundary {
    match phase {
        Phase::QueryPending(_) | Phase::Pending(_) => DriveBoundary::External,
        Phase::ReplyEntered | Phase::ReplySent => DriveBoundary::ReplyEntered,
        Phase::Indeterminate => DriveBoundary::Uncertain,
        _ => DriveBoundary::Local,
    }
}

struct ReadTiming {
    irp: IrpId,
    close_return_at: u64,
    bound_at: Option<u64>,
    observed_at: Option<u64>,
    completion: Option<PagingReadCompletionTiming>,
}

struct Work {
    purpose: Purpose,
    pi: usize,
    tid: u64,
    badge: u64,
    reply: u64,
    installer_fault_ticket: Option<nt_hosted_runtime::InstallerFaultTicket>,
    logical: ProviderLogicalCaller,
    process: nt_user_host::process_identity::ProcessIdentity,
    view: GenericSectionView,
    info: nt_address_space::VmBasicInformation,
    section: nt_memory_manager::SectionIdentity,
    lease: nt_memory_manager::RoutedSectionLease,
    page: u64,
    page_index: u64,
    plan: Option<DataSectionReadWindow>,
    access: nt_address_space::FaultAccess,
    capture: driver_launch::hosted_file_capture::Capture,
    origin_driver: u64,
    read_id: Option<PendingSectionPageReadId>,
    ready_probe: Option<PendingSectionPageReadId>,
    read_timing: Option<ReadTiming>,
    query_output: [u8; 24],
    query_status: u32,
    query_information: u64,
    failure: Option<u32>,
    failure_logged: bool,
    /// The one answer was entered, or could not be given. An entered Reply may have been sent,
    /// so no other answer follows it: the Call can only be cancelled.
    answer_spent: bool,
    phase: Phase,
    // Cumulative age in this phase; Copying offset progress does not reset it.
    phase_entered_at_100ns: u64,
    cancel_requested: bool,
}

static mut WORK: Vec<Option<Work>> = Vec::new();
static mut READS: PendingSectionPageReads<(), u64> = PendingSectionPageReads::new();
static ACTIVE: AtomicBool = AtomicBool::new(false);
static EXECUTING_TID: AtomicU64 = AtomicU64::new(0);
static EXECUTING_PI: AtomicU64 = AtomicU64::new(u64::MAX);
static EXECUTING_CALLER_PI: AtomicU64 = AtomicU64::new(u64::MAX);
static EXECUTING_INDEX: AtomicU64 = AtomicU64::new(u64::MAX);
static mut EXECUTING_PROBE: Option<(nt_hosted_runtime::SpanOwner, u64,
    crate::installer_child_span_census::PageInProbe)> = None;
static NEXT: AtomicU64 = AtomicU64::new(0);
static PUBLISHED_READ_WAKE: AtomicBool = AtomicBool::new(false);
static TIMED_FAULT_READS: AtomicU64 = AtomicU64::new(0);

pub(crate) unsafe fn submit(
    handler: &mut ExecNtHandler,
    pi: usize,
    page: u64,
    access: nt_address_space::FaultAccess,
) -> Result<(), u32> {
    submit_owned(handler, pi, page, access, Purpose::Fault,
        REPLY_MAIN_SLOT.load(Ordering::Relaxed)).map(|_| ())
}

/// The VM-lock coordinator already owns and parked the original syscall Reply.
/// This worker owns only the exact target page and its routed IRPs.
pub(crate) unsafe fn submit_for_vm_lock(
    handler: &mut ExecNtHandler, caller_pi: usize, target_pi: usize,
    page: u64, access: nt_address_space::FaultAccess, reply: u64, token: u64,
) -> Result<crate::routed_pagein_source::RoutedPageInSource, u32> {
    submit_owned(handler, target_pi, page, access,
        Purpose::VmLock { token, caller_pi }, reply)
}

/// The VM-copy coordinator already parked the original syscall Reply. This row owns only the
/// target Section page and its routed provider effects until terminal copy and strict ACK.
pub(crate) unsafe fn submit_for_vm_copy(
    handler: &mut ExecNtHandler, caller_pi: usize, target_pi: usize,
    page: u64, access: nt_address_space::FaultAccess, reply: u64, token: u64,
) -> Result<crate::routed_pagein_source::RoutedPageInSource, u32> {
    submit_owned(handler, target_pi, page, access,
        Purpose::VmCopy { token, caller_pi }, reply)
}

/// The pending File row already owns the original Reply. This worker owns only the exact
/// routed input page until its provider read is acknowledged or definitively cancelled.
pub(crate) unsafe fn submit_for_file_mode_input(
    handler: &mut ExecNtHandler, pi: usize, page: u64, reply: u64,
    identity: nt_io_manager::PendingFileIoIdentity, irp_id: u64, token: u64,
) -> Result<crate::routed_pagein_source::RoutedPageInSource, u32> {
    submit_owned(handler, pi, page, nt_address_space::FaultAccess::Read,
        Purpose::RoutedFileModeInput { identity, irp_id, token }, reply)
}

unsafe fn submit_owned(
    handler: &mut ExecNtHandler, pi: usize, page: u64,
    access: nt_address_space::FaultAccess, purpose: Purpose, reply: u64,
) -> Result<crate::routed_pagein_source::RoutedPageInSource, u32> {
    let _durable = allocator::enter_durable();
    let ctx = handler.loop_ctx.ok_or(nt_fs::STATUS_INVALID_HANDLE)?;
    let table = &*ctx.generic_sections;
    let (section_index, view) = table
        .view_for_page(pi, page)
        .ok_or(nt_fs::STATUS_INVALID_HANDLE)?;
    let section = table
        .section_identity(section_index)
        .ok_or(nt_fs::STATUS_INVALID_HANDLE)?;
    let backing = table
        .section(section_index)
        .ok_or(nt_fs::STATUS_INVALID_HANDLE)?;
    if backing.backing.kind != nt_memory_manager::GENERIC_SECTION_BACKING_ROUTED {
        return Err(nt_fs::STATUS_INVALID_HANDLE);
    }
    let lease = backing
        .backing
        .routed_lease
        .ok_or(nt_fs::STATUS_INVALID_HANDLE)?;
    let route =
        hosted_routed_section_capture::route(lease, section).ok_or(nt_fs::STATUS_INVALID_HANDLE)?;
    let process = handler
        .capture_process_identity(pi)
        .ok_or(nt_fs::STATUS_INVALID_HANDLE)?;
    let nt_user_host::process_identity::ProcessGeneration::Hosted(generation) =
        process.generation else { return Err(nt_fs::STATUS_INVALID_HANDLE); };
    if hosted_process_runtime_for_exact(pi, generation).is_none() {
        return Err(nt_fs::STATUS_INVALID_HANDLE);
    }
    if view.lifetime != nt_memory_manager::MemoryLifetime::Process(process) {
        return Err(nt_fs::STATUS_INVALID_HANDLE);
    }
    let info = process_committed_mapping_basic_information(pi as u64, page)
        .ok_or(nt_address_space::STATUS_NOT_COMMITTED)?;
    if info.type_ != nt_address_space::MEM_MAPPED {
        return Err(nt_address_space::STATUS_CONFLICTING_ADDRESSES);
    }
    nt_address_space::mapped_view_fault_access_status(info.protect, access)?;
    let page_index = view
        .section_offset
        .checked_add(page - view.base)
        .ok_or(nt_address_space::STATUS_INVALID_PARAMETER)?
        / DATA_PAGE_SIZE as u64;
    let tid = handler.current_tid;
    let tcb = handler
        .hosted_thread_tcb(tid)
        .ok_or(nt_fs::STATUS_INVALID_HANDLE)?;
    let caller_pi = match purpose {
        Purpose::Fault => pi,
        Purpose::VmLock { caller_pi, .. } | Purpose::VmCopy { caller_pi, .. }
        | Purpose::SyscallRetry { caller_pi, .. } => caller_pi,
        Purpose::RoutedFileModeInput { .. } => pi,
    };
    let logical = handler
        .capture_provider_logical_caller(caller_pi, tid, handler.current_badge, tcb)
        .ok_or(nt_fs::STATUS_INVALID_HANDLE)?;
    let capture = driver_launch::hosted_file_capture::capture_owned(
        route.file_id,
        route.device_id,
        route.granted_access,
    )?;
    let origin_driver = driver_launch::io_manager_mut()
        .device(DeviceId(route.device_id))
        .ok_or(nt_fs::STATUS_INVALID_HANDLE)?
        .driver_id
        .raw();
    let rows = &mut *core::ptr::addr_of_mut!(WORK);
    let index = rows.iter().enumerate().find_map(|(index, row)| {
        (row.is_none() && EXECUTING_INDEX.load(Ordering::Acquire) != index as u64).then_some(index)
    });
    if index.is_none() && rows.try_reserve(1).is_err() {
        return Err(STATUS_INSUFFICIENT_RESOURCES);
    }
    let park = if matches!(purpose, Purpose::Fault | Purpose::SyscallRetry { .. }) {
        Some(root_reply_park::RootReplyPark::prepare()
            .ok_or(STATUS_INSUFFICIENT_RESOURCES)?)
    } else { None };
    let work = Work {
        purpose, pi,
        tid,
        badge: handler.current_badge,
        reply,
        installer_fault_ticket: None,
        logical,
        process,
        view,
        info,
        section,
        lease,
        page,
        page_index,
        plan: None,
        access,
        capture,
        origin_driver,
        read_id: None,
        ready_probe: None,
        read_timing: None,
        query_output: [0; 24],
        query_status: 0,
        query_information: 0,
        phase: Phase::QueryDispatch,
        phase_entered_at_100ns: monotonic_time_100ns(),
        cancel_requested: false,
        failure: None,
        failure_logged: false,
        answer_spent: false,
    };
    let index = match index {
        Some(index) => { rows[index] = Some(work); index }
        None => { rows.push(Some(work)); rows.len() - 1 }
    };
    if let Some(park) = park { park.commit(); }
    if matches!(purpose, Purpose::Fault) {
        let installed = rows[index].as_mut().expect("just-installed routed Section fault");
        installed.installer_fault_ticket =
            crate::installer_child_span_census::claim_routed_fault(
                handler, installed.logical, installed.pi, installed.tid, installed.badge,
                installed.reply, installed.page,
            );
    }
    NEXT.store(monotonic_time_100ns(), Ordering::Release);
    Ok(crate::routed_pagein_source::RoutedPageInSource::Mapped { section, view, lease })
}

/// Park a returned NT dispatch on the routed mapped page its input capture needed. Returns false,
/// with the Reply untouched, when no owned page-in can make that capture succeed; the caller
/// then replies the handler's status as before.
pub(crate) unsafe fn submit_syscall_retry(
    handler: &mut ExecNtHandler,
    input: nt_syscall::input_pagein::DeferredInputPage,
    retry: nt_syscall_abi::SyscallRetryReply,
    status: u32,
) -> bool {
    if input.source != nt_syscall::input_pagein::InputPageSource::Mapped
        || input.caller_thread != handler.current_tid
    {
        return false;
    }
    let reply = REPLY_MAIN_SLOT.load(Ordering::Relaxed);
    let access = if input.write {
        nt_address_space::FaultAccess::Write
    } else {
        nt_address_space::FaultAccess::Read
    };
    let purpose = Purpose::SyscallRetry { caller_pi: handler.pi, retry, status };
    let parked = submit_owned(handler, input.process_index, input.page, access, purpose, reply).is_ok();
    print_str(b"[syscall-input-pagein] mapped parked=");
    print_u64(parked as u64);
    print_str(b" caller_pi=");
    print_u64(handler.pi as u64);
    print_str(b" target_pi=");
    print_u64(input.process_index as u64);
    print_str(b" page=0x");
    print_hex((input.page >> 32) as u32);
    print_hex(input.page as u32);
    print_str(b" status=0x");
    print_hex(status);
    print_str(b"\n");
    parked
}

pub(crate) fn has_thread(tid: u64) -> bool {
    EXECUTING_TID.load(Ordering::Acquire) == tid
        || unsafe {
            (&*core::ptr::addr_of!(WORK))
                .iter()
                .flatten()
                .any(|work| work.tid == tid)
        }
}

pub(crate) fn has_process(pi: usize, preserve_tid: Option<u64>) -> bool {
    ((EXECUTING_PI.load(Ordering::Acquire) == pi as u64
        || EXECUTING_CALLER_PI.load(Ordering::Acquire) == pi as u64)
        && preserve_tid != Some(EXECUTING_TID.load(Ordering::Acquire)))
        || unsafe {
            (&*core::ptr::addr_of!(WORK))
                .iter()
                .flatten()
                .any(|work| (work.pi == pi || work.logical.pi() == pi)
                    && preserve_tid != Some(work.tid))
        }
}

pub(crate) fn next_deadline() -> Option<u64> {
    (EXECUTING_TID.load(Ordering::Acquire) != 0
        || unsafe { (&*core::ptr::addr_of!(WORK)).iter().any(Option::is_some) })
    .then(|| {
        if PUBLISHED_READ_WAKE.load(Ordering::Acquire) {
            0
        } else {
            completion_retry::row_deadline(NEXT.load(Ordering::Acquire))
        }
    })
}

pub(crate) fn wake_due(now: u64) -> u64 {
    u64::from(next_deadline().is_some_and(|deadline| now >= deadline))
}

fn diagnostic_probe(work: &Work, executing: bool) -> Option<(
    nt_hosted_runtime::SpanOwner, u64, crate::installer_child_span_census::PageInProbe,
)> {
    if !matches!(work.purpose, Purpose::Fault) { return None; }
    let nt_user_host::process_identity::ProcessGeneration::Hosted(process_generation) =
        work.process.generation else { return None; };
    let phase = match &work.phase {
        Phase::QueryDispatch => 1, Phase::QueryPending(_) => 2,
        Phase::QueryCopying(_, _) => 3, Phase::QueryAckPending(_) => 4,
        Phase::PlanRead => 5, Phase::Dispatch => 6, Phase::Pending(_) => 7,
        Phase::Copying(_, _) => 8, Phase::AckPending(_) => 9,
        Phase::Publish(_) => 10, Phase::ReadyReply => 11,
        Phase::ReplyEntered => 12, Phase::ReplySent => 13,
        Phase::Cancel => 14, Phase::Cancelled => 15, Phase::Indeterminate => 16,
    };
    let irp_id = match &work.phase {
        Phase::QueryPending(id) | Phase::QueryCopying(id, _)
        | Phase::QueryAckPending(id) | Phase::Pending(id)
        | Phase::Copying(id, _) | Phase::AckPending(id) => Some(id.raw()),
        _ => None,
    };
    Some((nt_hosted_runtime::SpanOwner {
        process_index: work.pi, process_generation,
        thread_id: work.tid, thread_generation: work.logical.thread().generation(),
    }, work.badge, crate::installer_child_span_census::PageInProbe {
        source: crate::installer_child_span_census::PageInSource::Data(work.section),
        phase, phase_entered_at_100ns: work.phase_entered_at_100ns,
        irp_id, irp_entered_at_100ns: irp_id.map(|_| work.phase_entered_at_100ns),
        read_subphase: 0, page: work.page, reply: work.reply, executing,
    }))
}

/// Value-only observation; no provider pump, Reply operation or page-table access.
pub(crate) fn diagnostic_snapshot(owner: nt_hosted_runtime::SpanOwner, badge: u64,
    page: u64, reply: u64) -> Option<crate::installer_child_span_census::PageInProbe> {
    let mut found = None;
    unsafe {
        if let Some((row_owner, row_badge, probe)) =
            *core::ptr::addr_of!(EXECUTING_PROBE) {
            if row_owner == owner && row_badge == badge && probe.page == page
                && probe.reply == reply { found = Some(probe); }
        }
        for work in (&*core::ptr::addr_of!(WORK)).iter().flatten() {
            let Some((row_owner, row_badge, probe)) = diagnostic_probe(work, false) else {
                continue;
            };
            if row_owner == owner && row_badge == badge && probe.page == page
                && probe.reply == reply {
                if found.is_some() { return None; }
                found = Some(probe);
            }
        }
    }
    found
}

fn exact_hosted_scratch(work: &Work) -> Option<u64> {
    let nt_user_host::process_identity::ProcessGeneration::Hosted(generation) =
        work.process.generation else { return None; };
    hosted_process_runtime_for_exact(work.pi, generation).map(|runtime| runtime.scratch_base)
}

fn valid(handler: &ExecNtHandler, work: &Work) -> bool {
    if handler.capture_process_identity(work.pi) != Some(work.process)
        || !handler.validate_provider_logical_caller(work.logical)
        || exact_hosted_scratch(work).is_none()
    {
        return false;
    }
    let Some(ctx) = handler.loop_ctx else {
        return false;
    };
    let table = unsafe { &*ctx.generic_sections };
    let Some((index, view)) = table.view_for_page(work.pi, work.page) else {
        return false;
    };
    index == work.view.section_index
        && view == work.view
        && table.section_identity(index) == Some(work.section)
        && unsafe { hosted_routed_section_capture::route(work.lease, work.section) }.is_some_and(
            |route| {
                route.file_id == work.capture.file_id()
                    && route.device_id == work.capture.device_id()
                    && route.fs_context == work.capture.fs_context()
                    && route.granted_access == work.capture.granted_access()
            },
        )
        && unsafe { process_committed_mapping_basic_information(work.pi as u64, work.page) }
            == Some(work.info)
        && nt_address_space::mapped_view_fault_access_status(work.info.protect, work.access).is_ok()
}

/// Whether the thread that waits for this page can never run again.
unsafe fn caller_gone(handler: &ExecNtHandler, work: &Work) -> bool {
    parked_page_fault::thread_gone(handler, work.pi, work.process, work.logical, work.reply)
}

/// The view changed under the page-in: restart the faulting instruction, which faults again
/// against the new mapping. The old page, installed or not, is not this fault's any more.
unsafe fn restart_fault(work: &mut Work) {
    work.phase = Phase::ReplyEntered;
    if client_reply_on(work.reply, 0, 0, 0, 0, 0) {
        work.phase = Phase::ReplySent;
    }
}

unsafe fn advance(handler: &mut ExecNtHandler, work: &mut Work) -> bool {
    if exact_hosted_scratch(work).is_none() && work.failure.is_none() {
        work.failure = Some(nt_fs::STATUS_INVALID_HANDLE);
    }
    let cancelled = caller_gone(handler, work) || !valid(handler, work);
    match &mut work.phase {
        Phase::QueryDispatch => {
            if cancelled {
                work.phase = Phase::Cancel;
                return false;
            }
            let result = driver_launch::io_manager_mut().build_and_dispatch_external_to_device(
                nt_types::ClientId(driver_launch::IO_MANAGER_COMPONENT_ID),
                DeviceId(work.capture.device_id()),
                Some(FileId(work.capture.file_id())),
                0,
                work.tid,
                nt_io_abi::major::IRP_MJ_QUERY_INFORMATION,
                IoParameters::QueryInformation(InformationParameters {
                    info_class: nt_fs::FILE_STANDARD_INFORMATION,
                    length: 24,
                }),
                0,
                24,
                &mut work.query_output,
            );
            match result {
                Ok(ExternalDispatchResult::Completed {
                    status,
                    information,
                    ..
                }) => {
                    work.query_status = status.raw() as u32;
                    work.query_information = information;
                    work.phase = Phase::PlanRead;
                }
                Ok(ExternalDispatchResult::Pending { irp_id }) => {
                    work.phase = Phase::QueryPending(irp_id);
                }
                Err(status) => {
                    work.failure = Some(status.raw() as u32);
                    work.phase = Phase::Cancel;
                }
            }
            false
        }
        Phase::QueryPending(irp) => {
            let irp = *irp;
            if cancelled && !work.cancel_requested {
                work.cancel_requested = true;
                let _ = driver_launch::cancel_irp_if_pending(irp.raw());
            }
            let Some(completion) = driver_launch::completed_irp_exact(irp.raw()) else {
                return false;
            };
            if completion.client_id != driver_launch::IO_MANAGER_COMPONENT_ID
                || completion.driver_id != work.origin_driver
                || completion.file_id != work.capture.file_id()
                || completion.device_id != work.capture.device_id()
                || completion.requestor_tid != work.tid
                || completion.major != nt_io_abi::major::IRP_MJ_QUERY_INFORMATION
                || completion.status == 0x103
            {
                work.phase = Phase::Indeterminate;
                return false;
            }
            work.query_status = completion.status;
            work.query_information = completion.information;
            work.phase = if completion.status == 0 && completion.information == 24 {
                Phase::QueryCopying(irp, 0)
            } else {
                Phase::QueryAckPending(irp)
            };
            false
        }
        Phase::QueryCopying(irp, offset) => {
            let (irp, offset) = (*irp, *offset);
            let copied = match completion_retry::step(driver_launch::copy_completed_irp_output_exact(
                irp.raw(),
                offset as u64,
                &mut work.query_output[offset..],
            )) {
                CompletionStep::Done(copied) if copied != 0 && copied <= 24 - offset => copied,
                CompletionStep::Done(_) => {
                    work.query_status = nt_memory_manager::data_section::STATUS_IO_DEVICE_ERROR;
                    work.phase = Phase::QueryAckPending(irp);
                    return false;
                }
                CompletionStep::Retry => return false,
                CompletionStep::Failed(status) => {
                    work.query_status = status;
                    work.phase = Phase::QueryAckPending(irp);
                    return false;
                }
            };
            let next = offset + copied;
            work.phase = if next == 24 {
                Phase::QueryAckPending(irp)
            } else {
                Phase::QueryCopying(irp, next)
            };
            false
        }
        Phase::QueryAckPending(irp) => {
            let irp = *irp;
            work.phase = Phase::Indeterminate;
            match completion_retry::step_status(
                driver_launch::io_manager_mut().acknowledge_completed_irp_strict(irp),
            ) {
                CompletionStep::Done(_) => {}
                CompletionStep::Retry => {
                    work.phase = Phase::QueryAckPending(irp);
                    return false;
                }
                CompletionStep::Failed(_) => return false,
            }
            work.phase = if cancelled {
                Phase::Cancel
            } else {
                Phase::PlanRead
            };
            false
        }
        Phase::PlanRead => {
            if cancelled {
                work.phase = Phase::Cancel;
                return false;
            }
            let end_of_file =
                match nt_memory_manager::routed_section_metadata::decode_standard_query(
                    CompletedFileQuery {
                        status: work.query_status,
                        information: work.query_information,
                        output: &work.query_output,
                    },
                ) {
                    Ok((end_of_file, false)) => end_of_file,
                    Ok((_, true)) => {
                        work.failure =
                            Some(nt_memory_manager::data_section::STATUS_INVALID_FILE_FOR_SECTION);
                        work.phase = Phase::Cancel;
                        return false;
                    }
                    Err(status) => {
                        work.failure = Some(status);
                        work.phase = Phase::Cancel;
                        return false;
                    }
                };
            let ctx = handler.loop_ctx.unwrap();
            let table = &mut *ctx.generic_sections;
            if let Err(status) = table.refresh_file_extent(work.view.section_index, end_of_file) {
                work.failure = Some(status);
                work.phase = Phase::Cancel;
                return false;
            }
            if table
                .page_frame(work.view.section_index, work.page_index)
                .is_some()
            {
                work.phase = Phase::ReadyReply;
                return false;
            }
            let Some(section) = table.section(work.view.section_index) else {
                work.phase = Phase::Cancel;
                return false;
            };
            let plan = match plan_data_section_read_window(
                work.page_index, section.size, end_of_file, 8,
            )
            {
                Ok(plan) => plan,
                Err(status) => {
                    work.failure = Some(status);
                    work.phase = Phase::Cancel;
                    return false;
                }
            };
            let read_id = match (&mut *core::ptr::addr_of_mut!(READS)).reserve_window(
                work.section,
                work.lease,
                work.page_index,
                plan,
                (),
            ) {
                Ok(id) => id,
                Err(()) => {
                    work.failure = Some(STATUS_INSUFFICIENT_RESOURCES);
                    work.phase = Phase::Cancel;
                    return false;
                }
            };
            work.plan = Some(plan);
            work.read_id = Some(read_id);
            work.phase = Phase::Dispatch;
            false
        }
        Phase::Dispatch => {
            if cancelled {
                (&mut *core::ptr::addr_of_mut!(READS)).cancel_reserved(work.read_id.unwrap());
                work.phase = Phase::Cancel;
                return false;
            }
            let (_, _, page_index) = (&*core::ptr::addr_of!(READS))
                .identity(work.read_id.unwrap())
                .unwrap();
            assert_eq!(page_index, work.page_index);
            let plan = work.plan.unwrap();
            let mut output = Vec::new();
            if output.try_reserve_exact(plan.length()).is_err() {
                (&mut *core::ptr::addr_of_mut!(READS)).cancel_reserved(work.read_id.unwrap());
                work.failure = Some(STATUS_INSUFFICIENT_RESOURCES);
                work.phase = Phase::Cancel;
                return false;
            }
            output.resize(plan.length(), 0);
            // IoPageRead: paging I/O never moves the File's CurrentByteOffset.
            let close_return_at = work.installer_fault_ticket.and_then(|ticket| {
                crate::installer_child_span_census::long_close_return_for_fault(
                    ticket, work.phase_entered_at_100ns,
                )
            }).filter(|_| {
                let count = TIMED_FAULT_READS.fetch_add(1, Ordering::Relaxed).wrapping_add(1);
                count != 0 && (count <= 32 || count.is_power_of_two())
            });
            let client = nt_types::ClientId(driver_launch::IO_MANAGER_COMPONENT_ID);
            let device = DeviceId(work.capture.device_id());
            let file = FileId(work.capture.file_id());
            let io = driver_launch::io_manager_mut();
            let result = if close_return_at.is_some() {
                io.build_and_dispatch_timed_paging_read(
                    client, device, file, work.tid, plan.offset(), &mut output,
                    diagnostic_time_100ns,
                )
            } else {
                io.build_and_dispatch_paging_to_device(
                    client, device, file, work.tid,
                    nt_io_manager::irp_request_flags::PagingTransfer::Read,
                    plan.offset(), &mut output,
                )
            };
            match result {
                Ok(ExternalDispatchResult::Completed {
                    status,
                    information,
                    ..
                }) => {
                    let (_, result) = (&mut *core::ptr::addr_of_mut!(READS))
                        .complete_inline(
                            work.read_id.unwrap(),
                            status.raw() as u32,
                            information,
                            &output,
                        )
                        .expect("reserved Section page read");
                    work.phase = match result {
                        Ok(bytes) => Phase::Publish(bytes),
                        Err(status) => {
                            work.failure = Some(status);
                            Phase::Cancel
                        }
                    };
                }
                Ok(ExternalDispatchResult::Pending { irp_id }) => {
                    assert!((&mut *core::ptr::addr_of_mut!(READS))
                        .bind(work.read_id.unwrap(), irp_id.raw()));
                    if let Some(close_return_at) = close_return_at {
                        work.read_timing = Some(ReadTiming {
                            irp: irp_id,
                            close_return_at,
                            bound_at: diagnostic_time_100ns(),
                            observed_at: None,
                            completion: None,
                        });
                    }
                    work.phase = Phase::Pending(irp_id);
                }
                Err(status) => {
                    (&mut *core::ptr::addr_of_mut!(READS)).cancel_reserved(work.read_id.unwrap());
                    work.failure = Some(status.raw() as u32);
                    work.phase = Phase::Cancel;
                }
            }
            false
        }
        Phase::Pending(irp) => {
            let irp = *irp;
            if cancelled && !work.cancel_requested {
                work.cancel_requested = true;
                let _ = driver_launch::cancel_irp_if_pending(irp.raw());
            }
            let Some(completion) = driver_launch::completed_irp_exact(irp.raw()) else {
                return false;
            };
            if completion.client_id != driver_launch::IO_MANAGER_COMPONENT_ID
                || completion.driver_id != work.origin_driver
                || completion.file_id != work.capture.file_id()
                || completion.device_id != work.capture.device_id()
                || completion.requestor_tid != work.tid
                || completion.major != nt_io_abi::major::IRP_MJ_READ
                || !(&mut *core::ptr::addr_of_mut!(READS)).terminal(
                    work.read_id.unwrap(),
                    irp.raw(),
                    completion.status,
                    completion.information,
                )
            {
                work.phase = Phase::Indeterminate;
                return false;
            }
            if let Some(timing) = &mut work.read_timing {
                timing.observed_at = diagnostic_time_100ns();
            }
            work.phase = if (&*core::ptr::addr_of!(READS))
                .failure(work.read_id.unwrap(), irp.raw())
                .is_some()
            {
                Phase::AckPending(irp)
            } else {
                Phase::Copying(irp, 0)
            };
            false
        }
        Phase::Copying(irp, offset) => {
            let (irp, offset) = (*irp, *offset);
            let mut bytes = [0u8; DATA_PAGE_SIZE];
            let Some(copy_len) = work.plan.unwrap().next_copy_len(offset, bytes.len()) else {
                work.phase = Phase::Indeterminate;
                return false;
            };
            let copied = match completion_retry::step(driver_launch::copy_completed_irp_output_exact(
                irp.raw(),
                offset as u64,
                &mut bytes[..copy_len],
            )) {
                CompletionStep::Done(copied) if copied != 0 && copied <= copy_len => copied,
                CompletionStep::Retry => return false,
                CompletionStep::Done(_) => {
                    assert!((&mut *core::ptr::addr_of_mut!(READS)).fail_copy(
                        work.read_id.unwrap(),
                        irp.raw(),
                        nt_memory_manager::data_section::STATUS_IO_DEVICE_ERROR
                    ));
                    work.phase = Phase::AckPending(irp);
                    return false;
                }
                CompletionStep::Failed(status) => {
                    assert!((&mut *core::ptr::addr_of_mut!(READS)).fail_copy(
                        work.read_id.unwrap(),
                        irp.raw(),
                        status
                    ));
                    work.phase = Phase::AckPending(irp);
                    return false;
                }
            };
            if !(&mut *core::ptr::addr_of_mut!(READS)).append(
                work.read_id.unwrap(),
                irp.raw(),
                offset,
                &bytes[..copied],
            ) {
                work.phase = Phase::Indeterminate;
                return false;
            }
            work.phase = if (&*core::ptr::addr_of!(READS))
                .ready_page(work.read_id.unwrap(), irp.raw())
                .is_some()
            {
                Phase::AckPending(irp)
            } else {
                Phase::Copying(irp, offset + copied)
            };
            false
        }
        Phase::AckPending(irp) => {
            let irp = *irp;
            work.phase = Phase::Indeterminate;
            let io = driver_launch::io_manager_mut();
            let acknowledged = if work.read_timing.is_some() {
                io.acknowledge_timed_paging_read_strict(irp)
                    .map(|(_, timing)| timing)
            } else {
                io.acknowledge_completed_irp_strict(irp).map(|_| None)
            };
            match completion_retry::step_status(acknowledged) {
                CompletionStep::Done(completion) => {
                    if let Some(timing) = &mut work.read_timing {
                        timing.completion = completion;
                    }
                }
                CompletionStep::Retry => {
                    work.phase = Phase::AckPending(irp);
                    return false;
                }
                CompletionStep::Failed(_) => return false,
            }
            assert!((&mut *core::ptr::addr_of_mut!(READS))
                .acknowledge_backend(work.read_id.unwrap(), irp.raw()));
            let (_, result) = (&mut *core::ptr::addr_of_mut!(READS))
                .take_acknowledged(work.read_id.unwrap(), irp.raw())
                .unwrap();
            work.phase = match result {
                Ok(bytes) if !cancelled => Phase::Publish(bytes),
                Err(status) => {
                    work.failure = Some(status);
                    Phase::Cancel
                }
                _ => Phase::Cancel,
            };
            false
        }
        Phase::Publish(_) => {
            if cancelled {
                work.phase = Phase::Cancel;
                return false;
            }
            let Some(scratch) = exact_hosted_scratch(work) else {
                work.failure = Some(nt_fs::STATUS_INVALID_HANDLE);
                work.phase = Phase::Cancel;
                return false;
            };
            let Phase::Publish(bytes) = &work.phase else {
                unreachable!()
            };
            let ctx = handler.loop_ctx.unwrap();
            let plan = work.plan.unwrap();
            for (index, page) in bytes.chunks_exact(DATA_PAGE_SIZE).enumerate().take(plan.pages()) {
                if let Err(status) = service_sec_image::section_pagein::service_publish_section_frame_from_bytes(
                    ctx.generic_sections,
                    work.section,
                    work.page_index + index as u64,
                    page,
                    scratch,
                ) {
                    if index == 0 {
                        work.failure = Some(status);
                        work.phase = Phase::Cancel;
                        return false;
                    }
                    break;
                }
            }
            work.phase = Phase::ReadyReply;
            false
        }
        Phase::ReadyReply => {
            if cancelled {
                work.phase = Phase::Cancel;
                return false;
            }
            let Some(scratch) = exact_hosted_scratch(work) else {
                work.failure = Some(nt_fs::STATUS_INVALID_HANDLE);
                work.phase = Phase::Cancel;
                return false;
            };
            let ctx = handler.loop_ctx.unwrap();
            match service_generic_section_fault(
                handler,
                ctx.generic_sections,
                work.pi,
                work.page,
                ctx.pml4,
                scratch,
                work.access,
                false,
                true,
            ) {
                Ok(service_sec_image::GenericSectionFaultResult::Mapped)
                    if valid(handler, work) => {}
                Err(status) => {
                    work.failure = Some(status);
                    work.phase = Phase::Cancel;
                    return false;
                }
                Ok(_) => {
                    work.phase = Phase::Cancel;
                    return false;
                }
            }
            if matches!(work.purpose, Purpose::VmLock { .. } | Purpose::VmCopy { .. }
                | Purpose::RoutedFileModeInput { .. }) {
                let source = crate::routed_pagein_source::RoutedPageInSource::Mapped {
                    section: work.section, view: work.view, lease: work.lease,
                };
                let completed = match work.purpose {
                    Purpose::VmLock { token, .. } => crate::vm_lock_pagein_work::page_completed(
                        token, work.pi, work.page, source, 0),
                    Purpose::VmCopy { token, .. } => crate::vm_copy_work::page_completed(
                        token, work.pi, work.page, source, 0),
                    Purpose::RoutedFileModeInput { identity, irp_id, token } =>
                        crate::service_sec_image::file_mode_input_page_completed(
                            identity, irp_id, token, work.pi, work.page, 0),
                    Purpose::Fault | Purpose::SyscallRetry { .. } => unreachable!(),
                };
                if completed {
                    return true;
                }
                work.phase = Phase::Indeterminate;
                return false;
            }
            if parked_reply::validate_saved(work.reply).is_err() {
                return false;
            }
            work.phase = Phase::ReplyEntered;
            let sent = match work.purpose {
                Purpose::SyscallRetry { retry, .. } => reply_parked_syscall_retry(work.reply, &retry),
                _ => client_reply_on(work.reply, 0, 0, 0, 0, 0),
            };
            if !sent {
                return false;
            }
            crate::note_boot_progress(crate::BootProgress::PageMappingPublished);
            work.phase = Phase::ReplySent;
            false
        }
        Phase::ReplyEntered => {
            match spawn_hosts::shared_ingress::owner::runtime::finish_acknowledged_hosted_reply(
                work.reply,
            ) {
                Ok(true) => work.phase = Phase::ReplySent,
                _ if cancelled => {
                    work.answer_spent = true;
                    work.phase = Phase::Cancel;
                }
                _ => {}
            }
            false
        }
        Phase::ReplySent => {
            if parked_reply::retire_sent(work.reply).is_err() {
                return false;
            }
            thread_wait_state_clear_badge_ready(handler, work.badge);
            if matches!(work.purpose, Purpose::Fault) {
                if let Some(ticket) = work.installer_fault_ticket.take() {
                    let settled_at = crate::installer_child_span_census::complete_routed_fault(
                        handler, work.logical, work.badge, work.reply, ticket,
                    );
                    if let (Some(timing), Some(settled_at)) = (work.read_timing.take(), settled_at) {
                        trace_installer_read_timing(ticket.owner(), work.reply, timing, settled_at);
                    }
                }
            }
            true
        }
        Phase::Cancel => {
            if matches!(work.purpose, Purpose::VmLock { .. } | Purpose::VmCopy { .. }
                | Purpose::RoutedFileModeInput { .. }) {
                let source = crate::routed_pagein_source::RoutedPageInSource::Mapped {
                    section: work.section, view: work.view, lease: work.lease,
                };
                let status = work.failure.unwrap_or(nt_address_space::STATUS_ACCESS_VIOLATION);
                let completed = match work.purpose {
                    Purpose::VmLock { token, .. } => crate::vm_lock_pagein_work::page_completed(
                        token, work.pi, work.page, source, status),
                    Purpose::VmCopy { token, .. } => crate::vm_copy_work::page_completed(
                        token, work.pi, work.page, source, status),
                    Purpose::RoutedFileModeInput { identity, irp_id, token } =>
                        crate::service_sec_image::file_mode_input_page_completed(
                            identity, irp_id, token, work.pi, work.page, status),
                    Purpose::Fault | Purpose::SyscallRetry { .. } => unreachable!(),
                };
                if completed {
                    return true;
                }
                work.phase = Phase::Indeterminate;
                return false;
            }
            if let Purpose::SyscallRetry { status, .. } = work.purpose {
                // A page-in that could not complete answers with the handler's own status;
                // a caller that is gone has its Reply cancelled below like a fault's.
                if !work.answer_spent && !caller_gone(handler, work) {
                    if parked_reply::validate_saved(work.reply).is_err() {
                        return false;
                    }
                    work.phase = Phase::ReplyEntered;
                    if !reply_parked_syscall(work.reply, u64::from(status)) {
                        return false;
                    }
                    work.phase = Phase::ReplySent;
                    return false;
                }
            }
            if let Some(status) = work.failure.filter(|_| !work.failure_logged) {
                print_str(b"[section] routed page-in failed pi=");
                print_u64(work.pi as u64);
                print_str(b" page=0x");
                print_hex((work.page >> 32) as u32);
                print_hex(work.page as u32);
                print_str(b" status=0x");
                print_hex(status);
                print_str(b"\n");
                work.failure_logged = true;
            }
            if matches!(work.purpose, Purpose::Fault) && !work.answer_spent
                && !caller_gone(handler, work)
            {
                let status = match work.failure {
                    Some(status) if valid(handler, work) => status,
                    _ => {
                        restart_fault(work);
                        return false;
                    }
                };
                match parked_page_fault::raise_parked_page_fault(
                    handler, work.pi, work.badge, work.reply, status,
                ) {
                    ParkedFaultEnd::Raised => work.phase = Phase::ReplySent,
                    // The thread is gone now, or stays stopped: cancel its Call.
                    ParkedFaultEnd::Terminated => {}
                    ParkedFaultEnd::Refused => work.answer_spent = true,
                }
                return false;
            }
            if spawn_hosts::shared_ingress::owner::runtime::owns_hosted_reply(work.reply) {
                if !spawn_hosts::shared_ingress::owner::runtime::hosted_reply_cancelled(work.reply)
                    && spawn_hosts::shared_ingress::owner::runtime::stop_and_cancel_hosted(
                        work.reply,
                    )
                    .is_err()
                {
                    return false;
                }
            } else if parked_reply::revoke(work.reply).is_err() {
                return false;
            }
            work.phase = Phase::Cancelled;
            false
        }
        Phase::Cancelled => {
            if parked_reply::retype(work.reply).is_err() {
                return false;
            }
            true
        }
        Phase::Indeterminate => false,
    }
}

#[cold]
#[inline(never)]
fn trace_installer_read_timing(owner: nt_hosted_runtime::SpanOwner, reply: u64,
    timing: ReadTiming, settled_at: u64,
) {
    let published_at = timing.completion.as_ref().and_then(|row| row.published_at);
    let backend_acknowledged_at = timing.completion
        .and_then(|row| row.backend_acknowledged_at);
    let mut record = nt_printf::record::RecordBuffer::<512>::new();
    let _ = writeln!(record,
        "[installer-child-data-page-read] pi/pgen/tid/tgen/close-return-at/reply/irp={}/{}/{}/{}/{}/{}/{} pending-bind-100ns={:?} published-100ns={published_at:?} observed-100ns={:?} backend-ack-100ns={backend_acknowledged_at:?} fault-reply-settled-100ns={settled_at}",
        owner.process_index, owner.process_generation, owner.thread_id, owner.thread_generation,
        timing.close_return_at, reply, timing.irp.raw(), timing.bound_at, timing.observed_at,
    );
    sel4_rt::print_record(if record.overflowed() {
        b"[installer-child-data-page-read] record-overflow\n"
    } else {
        record.bytes()
    });
}

/// A published terminal grants one early pass to its own retained data fault read.
/// The normal drive still owns completion validation, copying and acknowledgement.
unsafe fn published_fault_read(work: &Work) -> Option<PendingSectionPageReadId> {
    if !matches!(work.purpose, Purpose::Fault) {
        return None;
    }
    let Phase::Pending(irp) = &work.phase else { return None; };
    let read = work.read_id?;
    if work.ready_probe == Some(read)
        || (&*core::ptr::addr_of!(READS)).bound_key_if(
            read, work.section, work.lease, work.page_index,
        ) != Some(irp.raw())
    {
        return None;
    }
    // A retained File or CONNECT owner can reach ordinary Receive preparation while its
    // foreign frame still owns the manager. Do not inspect the manager in that case.
    let parked = service_sec_image::parked_turn_snapshot();
    if parked.add_device_exclusive || parked.queued_callback_exclusive
        || service_sec_image::held_settlement_owner().is_some()
        || spawn_hosts::shared_ingress::owner::runtime::receive_child_pending()
    {
        return None;
    }
    driver_launch::io_manager_mut().completed_irp(*irp).map(|_| read)
}

unsafe fn has_published_fault_read() -> bool {
    (&*core::ptr::addr_of!(WORK)).iter().flatten()
        .any(|work| published_fault_read(work).is_some())
}

/// The ordinary root Receive boundary can observe completions published after maintenance.
/// Latch their wake for the common timer arm without borrowing the manager in timer code.
pub(crate) unsafe fn refresh_published_read_wake() {
    if !ACTIVE.load(Ordering::Acquire) {
        PUBLISHED_READ_WAKE.store(has_published_fault_read(), Ordering::Release);
    }
}

pub(crate) unsafe fn redrive(handler: &mut ExecNtHandler) {
    if next_deadline().is_none() || ACTIVE.swap(true, Ordering::AcqRel) {
        return;
    }
    PUBLISHED_READ_WAKE.store(false, Ordering::Release);
    let retry_due = completion_retry::row_deadline(NEXT.load(Ordering::Acquire))
        <= monotonic_time_100ns();
    if !retry_due && !has_published_fault_read() {
        ACTIVE.store(false, Ordering::Release);
        return;
    }
    let _durable = allocator::enter_durable();
    let count = (&*core::ptr::addr_of!(WORK)).len();
    let mut immediate_followup = false;
    for index in 0..count {
        let Some(mut work) = (&mut *core::ptr::addr_of_mut!(WORK))[index].take() else {
            continue;
        };
        if !retry_due {
            let Some(read) = published_fault_read(&work) else {
                (&mut *core::ptr::addr_of_mut!(WORK))[index] = Some(work);
                continue;
            };
            work.ready_probe = Some(read);
        }
        EXECUTING_INDEX.store(index as u64, Ordering::Release);
        EXECUTING_TID.store(work.tid, Ordering::Release);
        EXECUTING_PI.store(work.pi as u64, Ordering::Release);
        *core::ptr::addr_of_mut!(EXECUTING_PROBE) = diagnostic_probe(&work, true);
        let phase_before = core::mem::discriminant(&work.phase);
        let is_fault = matches!(work.purpose, Purpose::Fault);
        let caller_pi = match work.purpose {
            Purpose::Fault => work.pi,
            Purpose::VmLock { caller_pi, .. } | Purpose::VmCopy { caller_pi, .. }
            | Purpose::SyscallRetry { caller_pi, .. } => caller_pi,
            Purpose::RoutedFileModeInput { .. } => work.pi,
        };
        EXECUTING_CALLER_PI.store(caller_pi as u64, Ordering::Release);
        let decision = service_sec_image::with_pagein_caller_target_context(
            handler,
            caller_pi,
            work.pi,
            work.tid,
            work.badge,
            0,
            0,
            0,
            false,
            0,
            |handler| {
                if !is_fault {
                    return if advance(handler, &mut work) {
                        DriveDecision::Complete
                    } else { DriveDecision::RetryLater };
                }
                LocalDriveBudget::new(LOCAL_FAULT_STEPS).drive_while_local(|| {
                    // A nested provider pump can inspect this row while it is out of WORK.
                    *core::ptr::addr_of_mut!(EXECUTING_PROBE) = diagnostic_probe(&work, true);
                    let before = core::mem::discriminant(&work.phase);
                    let offset_before = local_progress_offset(&work.phase);
                    let done = advance(handler, &mut work);
                    let after = core::mem::discriminant(&work.phase);
                    if after != before {
                        work.phase_entered_at_100ns = monotonic_time_100ns();
                    }
                    classify_drive_step(done, drive_boundary(&work.phase),
                        after != before || local_progress_offset(&work.phase) != offset_before)
                })
            },
        )
        .unwrap_or_else(|| {
            if !caller_gone(handler, &work) {
                return DriveDecision::RetryLater;
            }
            let done = match &work.phase {
                Phase::QueryDispatch | Phase::PlanRead => {
                    work.phase = Phase::Cancel;
                    false
                }
                Phase::Dispatch => {
                    (&mut *core::ptr::addr_of_mut!(READS)).cancel_reserved(work.read_id.unwrap());
                    work.phase = Phase::Cancel;
                    false
                }
                Phase::Publish(_) | Phase::ReadyReply => {
                    work.phase = Phase::Cancel;
                    false
                }
                Phase::QueryPending(_)
                | Phase::QueryCopying(_, _)
                | Phase::QueryAckPending(_)
                | Phase::Pending(_)
                | Phase::Copying(_, _)
                | Phase::AckPending(_)
                | Phase::Cancel
                | Phase::Cancelled
                | Phase::ReplyEntered
                | Phase::ReplySent
                | Phase::Indeterminate => advance(handler, &mut work),
            };
            if done { DriveDecision::Complete } else { DriveDecision::RetryLater }
        });
        if core::mem::discriminant(&work.phase) != phase_before {
            work.phase_entered_at_100ns = monotonic_time_100ns();
        }
        if decision == DriveDecision::RetryNow { immediate_followup = true; }
        let done = decision == DriveDecision::Complete;
        if !done {
            (&mut *core::ptr::addr_of_mut!(WORK))[index] = Some(work);
        }
        *core::ptr::addr_of_mut!(EXECUTING_PROBE) = None;
        EXECUTING_TID.store(0, Ordering::Release);
        EXECUTING_PI.store(u64::MAX, Ordering::Release);
        EXECUTING_CALLER_PI.store(u64::MAX, Ordering::Release);
        EXECUTING_INDEX.store(u64::MAX, Ordering::Release);
    }
    let now = monotonic_time_100ns();
    if retry_due {
        NEXT.store(if immediate_followup { now } else {
            now.saturating_add(RETRY_DELAY)
        }, Ordering::Release);
    } else if immediate_followup {
        NEXT.fetch_min(now, Ordering::AcqRel);
    }
    // An early-only pass leaves other retry deadlines and any nested submission intact.
    ACTIVE.store(false, Ordering::Release);
}
