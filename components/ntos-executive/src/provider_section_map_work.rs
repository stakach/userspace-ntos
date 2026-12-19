//! Retained provider kernel Section maps. A routed page read owns its Reply,
//! canonical File, exact Section view, and IRP through terminal copy and ACK.

use crate::spawn_hosts::shared_ingress::owner::runtime::{self, PhysicalSource};
use crate::*;
use nt_hosted_runtime::{
    CompletionStep, SectionMapIdentity, SectionMapPhase, SectionMapPhaseSampler, SectionMapSample,
};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use nt_component_suspension::{peer_registry::PeerRoute, LaneDispatchIdentity};
use nt_io_manager::{
    DeviceId, ExternalDispatchResult, FileId, InformationParameters, IoParameters, IrpId,
    PagingReadCompletionTiming,
};
use nt_memory_manager::data_section::{
    plan_data_section_read_window, DataSectionReadWindow, DATA_PAGE_SIZE, STATUS_IO_DEVICE_ERROR,
};
use nt_memory_manager::pending_section_pagein::{
    PendingSectionPageReadId, PendingSectionPageReads,
};
use nt_memory_manager::CompletedFileQuery;
use nt_process::native_handle::{NativeHandleCaller, NativeThreadProcessReference};

const RETRY_DELAY: u64 = 1_000_000;
const INVALID: u32 = nt_process::STATUS_INVALID_HANDLE;
const NO_MEMORY: u32 = nt_process::STATUS_INSUFFICIENT_RESOURCES;
const CANCELLED: u32 = 0xc000_0120;
const MAP_SAMPLE_LIMIT: u64 = 64;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    Prepare,
    Tables,
    Query,
    QueryPending(IrpId),
    QueryCopying(IrpId, usize),
    QueryAck(IrpId),
    Frame,
    ReadPending(IrpId),
    ReadCopying(IrpId, usize),
    ReadAck(IrpId),
    PublishFrame,
    Abort,
    ReadyReply,
    ReplyEntered,
    Release,
    ReleaseOnly,
    Done,
    Indeterminate,
}

struct Work {
    route: PeerRoute,
    dispatch: LaneDispatchIdentity,
    caller: NativeHandleCaller,
    physical: PhysicalSource,
    reply: u64,
    token: u64,
    reference: NativeThreadProcessReference,
    address: u64,
    requested_size: u64,
    prepared: Option<crate::provider_mm_section_objects::PreparedMap>,
    capture: Option<driver_launch::hosted_file_capture::Capture>,
    lease: Option<nt_memory_manager::RoutedSectionLease>,
    origin_driver: u64,
    page: usize,
    file_size: u64,
    query_output: [u8; 24],
    query_status: u32,
    query_information: u64,
    read: Option<PendingSectionPageReadId>,
    ready_probe: Option<PendingSectionPageReadId>,
    published_probe: Option<PendingSectionPageReadId>,
    read_trace: Option<ReadTrace>,
    plan: Option<DataSectionReadWindow>,
    bytes: Option<Vec<u8>>,
    result: (u32, u64, u64),
    published: bool,
    retry_at: u64,
    phase: Phase,
    cancel_requested: bool,
    phase_sample: Option<SectionMapPhaseSampler>,
    phase_sample_ordinal: u64,
}

#[derive(Clone, Copy)]
struct ReadTrace {
    ordinal: u64,
    started_tsc: u64,
    last_selected_tsc: Option<u64>,
    first_post_publication_selection_tsc: Option<u64>,
    consumed_tsc: Option<u64>,
    completion: Option<PagingReadCompletionTiming>,
}

static mut WORK: Vec<Option<Work>> = Vec::new();
static mut READS: PendingSectionPageReads<(), u64> = PendingSectionPageReads::new();
static EXECUTING: AtomicBool = AtomicBool::new(false);
static NEXT: AtomicU64 = AtomicU64::new(0);
static PUBLISHED_READ_WAKE: AtomicBool = AtomicBool::new(false);
static READ_TRACE_COUNT: AtomicU64 = AtomicU64::new(0);
static PHASE_SAMPLE_COUNT: AtomicU64 = AtomicU64::new(0);

fn begin_map_sample(
    route: PeerRoute, dispatch: LaneDispatchIdentity, reply: u64, token: u64, address: u64,
) -> (u64, Option<SectionMapPhaseSampler>) {
    if address == 0 { return (0, None); }
    let Some(now) = crate::diagnostic_time_100ns() else { return (0, None) };
    let ordinal = PHASE_SAMPLE_COUNT.fetch_add(1, Ordering::Relaxed) + 1;
    if ordinal > MAP_SAMPLE_LIMIT { return (ordinal, None); }
    let sample = SectionMapPhaseSampler::begin(SectionMapIdentity {
        token, route: route.badge(), dispatch: dispatch.epoch(), reply, section: address,
    }, now);
    (ordinal, sample)
}

fn print_phase_sample(ordinal: u64, pages: usize, status: u32, sample: SectionMapSample) {
    use core::fmt::Write;
    let mut record = nt_printf::record::RecordBuffer::<1024>::new();
    let _ = writeln!(record,
        "[section-map-phase] ordinal={} token={} route={} dispatch={} reply={} section={} pages={} status={:08x} total-100ns={} capture={} page={} read-wait={} query-wait={} prepare={} tables={} query={} frame-publish={} view-publish={} frame-map={} reply-time={} reply-ack={} unattributed={}",
        ordinal, sample.identity.token, sample.identity.route, sample.identity.dispatch,
        sample.identity.reply, sample.identity.section, pages, status, sample.total_100ns,
        sample.capture_100ns, sample.page_visit_100ns, sample.pending_read_wait_100ns,
        sample.pending_query_wait_100ns,
        sample.prepare_100ns, sample.tables_100ns, sample.query_100ns,
        sample.frame_publication_100ns, sample.view_publication_100ns,
        sample.prepared_frame_map_100ns,
        sample.reply_100ns, sample.reply_ack_wait_100ns, sample.unattributed_100ns);
    sel4_rt::print_record(if record.overflowed() {
        b"[section-map-phase] record-truncated\n"
    } else { record.bytes() });
}

impl Work {
    fn phase_identity(&self) -> SectionMapIdentity {
        SectionMapIdentity {
            token: self.token, route: self.route.badge(), dispatch: self.dispatch.epoch(),
            reply: self.reply, section: self.address,
        }
    }

    fn sample_enter(&mut self, phase: SectionMapPhase) {
        let identity = self.phase_identity();
        if let (Some(sample), Some(now)) = (self.phase_sample.as_mut(), crate::diagnostic_time_100ns()) {
            let _ = sample.enter(identity, phase, now);
        }
    }

    fn sample_acknowledged_reply(&mut self) {
        let identity = self.phase_identity();
        let Some(mut sampler) = self.phase_sample.take() else { return; };
        let Some(now) = crate::diagnostic_time_100ns() else { return; };
        if sampler.acknowledge(identity, now) {
            if let Some(sample) = sampler.sample() {
                print_phase_sample(self.phase_sample_ordinal, self.page, self.result.0, sample);
            }
        }
    }
}

/// Observation only. Keep the first windows and sparse later samples so a long
/// font map can be timed without turning every page into serial output.
fn next_read_trace() -> Option<ReadTrace> {
    let ordinal = READ_TRACE_COUNT.fetch_add(1, Ordering::Relaxed) + 1;
    (ordinal <= 64 || ordinal.is_power_of_two()).then(|| ReadTrace {
        ordinal,
        started_tsc: driver_launch::read_ordered_tsc(),
        last_selected_tsc: None,
        first_post_publication_selection_tsc: None,
        consumed_tsc: None,
        completion: None,
    })
}

fn section_map_read_clock() -> Option<u64> {
    Some(driver_launch::read_ordered_tsc())
}

fn trace_read(work: &Work, stage: &[u8], irp: u64, status: u32) {
    let Some(trace) = work.read_trace else { return; };
    let Some(prepared) = work.prepared else { return; };
    let Some(plan) = work.plan else { return; };
    let Some(capture) = work.capture.as_ref() else { return; };
    use core::fmt::Write;
    let mut record = nt_printf::record::RecordBuffer::<2048>::new();
    let _ = write!(record,
        "[section-map-read] stage={} ordinal={} token={} section-index={} lease={} device={} file={} page={} offset={} length={} irp={} status=0x{:08x} start-tsc={} now-tsc={}",
        core::str::from_utf8(stage).unwrap_or("invalid-stage"), trace.ordinal, work.token,
        prepared.section.index(), work.lease.map_or(0, |lease| lease.value()),
        capture.device_id(), capture.file_id(), work.page, plan.offset(), plan.length(),
        irp, status, trace.started_tsc, driver_launch::read_ordered_tsc());
    if stage == b"acknowledged" {
        let _ = write!(record,
            " route={:?} dispatch={:?} reply={} read={:?} section={:?} last-selected-tsc={:?} first-post-publication-selection-tsc={:?} consumed-tsc={:?}",
            work.route, work.dispatch, work.reply, work.read, prepared.section,
            trace.last_selected_tsc, trace.first_post_publication_selection_tsc,
            trace.consumed_tsc);
        if let Some(completion) = trace.completion {
            let _ = write!(record, " timing=watch published-tsc={:?} backend-acknowledged-tsc={:?}",
                completion.published_at, completion.backend_acknowledged_at);
        } else {
            let _ = write!(record, " timing=missing");
        }
    } else if matches!(stage, b"inline-terminal" | b"inline-retired") {
        let _ = write!(record, " timing=inline");
    }
    let _ = writeln!(record);
    sel4_rt::print_record(if record.overflowed() {
        b"[section-map-read] record-truncated\n"
    } else { record.bytes() });
}

pub(crate) unsafe fn submit(
    handler: &mut ExecNtHandler,
    channel: &spawn_hosts::PumpChannel,
    route: PeerRoute,
    dispatch: LaneDispatchIdentity,
    caller: NativeHandleCaller,
    physical: PhysicalSource,
    address: u64,
    requested_size: u64,
) -> crate::provider_section_broker::SubmitResult {
    use crate::provider_section_broker::SubmitResult;
    let _durable = allocator::enter_durable();
    let reply = match runtime::current_reply(route) {
        Ok(reply) if reply == channel.reply_cap => reply,
        _ => return SubmitResult::Ready((INVALID as i32, 0, 0, 0)),
    };
    let token = match runtime::next_service_wait_token() {
        Ok(token) => token,
        Err(_) => return SubmitResult::Ready((NO_MEMORY as i32, 0, 0, 0)),
    };
    let rows = &mut *core::ptr::addr_of_mut!(WORK);
    let index = rows.iter().position(Option::is_none);
    if index.is_none() && rows.try_reserve(1).is_err() {
        return SubmitResult::Ready((NO_MEMORY as i32, 0, 0, 0));
    }
    let reference = match handler.pm.reference_native_requestor(caller) {
        Ok(reference) => reference,
        Err(status) => return SubmitResult::Ready((status as i32, 0, 0, 0)),
    };
    let work = Work {
        route,
        dispatch,
        caller,
        physical,
        reply,
        token,
        reference,
        address,
        requested_size,
        prepared: None,
        capture: None,
        lease: None,
        origin_driver: 0,
        page: 0,
        file_size: 0,
        query_output: [0; 24],
        query_status: 0,
        query_information: 0,
        read: None,
        ready_probe: None,
        published_probe: None,
        read_trace: None,
        plan: None,
        bytes: None,
        result: (0, 0, 0),
        published: false,
        retry_at: 0,
        phase: Phase::Prepare,
        cancel_requested: false,
        phase_sample: None,
        phase_sample_ordinal: 0,
    };
    let slot = if let Some(index) = index {
        rows[index] = Some(work);
        index
    } else {
        rows.push(Some(work));
        rows.len() - 1
    };
    if runtime::park_retained_service(route, token).is_err() {
        rows[slot].as_mut().unwrap().phase = Phase::ReleaseOnly;
        NEXT.store(monotonic_time_100ns(), Ordering::Release);
        return SubmitResult::Ready((NO_MEMORY as i32, 0, 0, 0));
    }
    let (ordinal, sample) = begin_map_sample(route, dispatch, reply, token, address);
    let retained = rows[slot].as_mut().expect("parked Section MAP work");
    retained.phase_sample_ordinal = ordinal;
    retained.phase_sample = sample;
    retained.sample_enter(SectionMapPhase::Unattributed);
    NEXT.store(monotonic_time_100ns(), Ordering::Release);
    SubmitResult::Deferred
}

unsafe fn valid(handler: &ExecNtHandler, work: &Work) -> bool {
    if work.reference.validate(&handler.pm).is_err()
        || !matches!(runtime::physical_source(work.route), Ok(source) if source == work.physical)
        || !matches!(runtime::dispatch(work.route), Ok(dispatch) if dispatch == work.dispatch)
    {
        return false;
    }
    let Some(prepared) = work.prepared else {
        return true;
    };
    let Ok(table) = (unsafe {
        crate::provider_mm_section_objects::table_for_map_validation(handler as *const _ as *mut _)
    }) else {
        return false;
    };
    let table = unsafe { &*table };
    if table.section_identity(prepared.section.index()) != Some(prepared.section)
        || table.provider_view_for_page(prepared.view.owner, prepared.base) != Some(prepared.view)
    {
        return false;
    }
    if let (Some(lease), Some(capture)) = (work.lease, work.capture.as_ref()) {
        unsafe { hosted_routed_section_capture::route(lease, prepared.section) }.is_some_and(
            |route| {
                route.file_id == capture.file_id()
                    && route.device_id == capture.device_id()
                    && route.fs_context == capture.fs_context()
                    && route.granted_access == capture.granted_access()
            },
        )
    } else {
        true
    }
}

fn map_sample_phase(phase: Phase) -> SectionMapPhase {
    match phase {
        Phase::Prepare => SectionMapPhase::Prepare,
        Phase::Tables => SectionMapPhase::Tables,
        Phase::Query | Phase::QueryCopying(_, _) | Phase::QueryAck(_) =>
            SectionMapPhase::Query,
        Phase::QueryPending(_) => SectionMapPhase::PendingQueryWait,
        Phase::Frame | Phase::ReadCopying(_, _) | Phase::ReadAck(_) =>
            SectionMapPhase::PageVisit,
        Phase::ReadPending(_) => SectionMapPhase::PendingReadWait,
        Phase::PublishFrame => SectionMapPhase::FramePublication,
        Phase::ReadyReply => SectionMapPhase::ViewPublication,
        Phase::ReplyEntered => SectionMapPhase::ReplyAckWait,
        Phase::Abort | Phase::Release | Phase::ReleaseOnly | Phase::Done | Phase::Indeterminate =>
            SectionMapPhase::Unattributed,
    }
}

unsafe fn advance(handler: &mut ExecNtHandler, work: &mut Work) {
    work.sample_enter(map_sample_phase(work.phase));
    let cancelled =
        runtime::retained_service_cancelled(work.route, work.dispatch, work.reply, work.token)
            || !valid(handler, work);
    match work.phase {
        Phase::Prepare => {
            if cancelled {
                work.result.0 = CANCELLED;
                work.phase = Phase::ReadyReply;
                return;
            }
            let prepared = match crate::provider_mm_section_objects::prepare_map(
                handler as *mut _,
                work.address,
                work.physical,
                work.requested_size,
                work.caller,
            ) {
                Ok(prepared) => prepared,
                Err(status) => {
                    work.result.0 = status;
                    work.phase = Phase::ReadyReply;
                    return;
                }
            };
            work.prepared = Some(prepared);
            if let Some(lease) = prepared.backing.backing.routed_lease {
                let Some(route) = hosted_routed_section_capture::route(lease, prepared.section)
                else {
                    work.result.0 = INVALID;
                    work.phase = Phase::Abort;
                    return;
                };
                let capture = match driver_launch::hosted_file_capture::capture_owned(
                    route.file_id,
                    route.device_id,
                    route.granted_access,
                ) {
                    Ok(capture) if capture.fs_context() == route.fs_context => capture,
                    _ => {
                        work.result.0 = INVALID;
                        work.phase = Phase::Abort;
                        return;
                    }
                };
                work.origin_driver =
                    match driver_launch::io_manager_mut().device(DeviceId(route.device_id)) {
                        Some(device) => device.driver_id.raw(),
                        None => {
                            work.result.0 = INVALID;
                            work.phase = Phase::Abort;
                            return;
                        }
                    };
                work.lease = Some(lease);
                work.capture = Some(capture);
            }
            work.phase = Phase::Tables;
        }
        Phase::Tables => {
            let prepared = work.prepared.unwrap();
            if cancelled {
                work.result.0 = CANCELLED;
                work.phase = Phase::Abort;
                return;
            }
            match crate::provider_mm_section_objects::map_prepared_tables(prepared) {
                Ok(()) => {
                    work.phase = if work.lease.is_some() {
                        Phase::Query
                    } else {
                        Phase::Frame
                    }
                }
                Err(status) => {
                    work.result.0 = status;
                    work.phase = Phase::Abort;
                }
            }
        }
        Phase::Query => {
            if cancelled {
                work.result.0 = CANCELLED;
                work.phase = Phase::Abort;
                return;
            }
            let capture = work.capture.as_ref().unwrap();
            let result = driver_launch::io_manager_mut().build_and_dispatch_external_to_device(
                nt_types::ClientId(driver_launch::IO_MANAGER_COMPONENT_ID),
                DeviceId(capture.device_id()),
                Some(FileId(capture.file_id())),
                0,
                0,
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
                    work.phase = Phase::Frame;
                }
                Ok(ExternalDispatchResult::Pending { irp_id }) => {
                    work.phase = Phase::QueryPending(irp_id)
                }
                Err(status) => {
                    work.result.0 = status.raw() as u32;
                    work.phase = Phase::Abort;
                }
            }
        }
        Phase::QueryPending(irp) => {
            if cancelled && !work.cancel_requested {
                work.cancel_requested = true;
                let _ = driver_launch::cancel_irp_if_pending(irp.raw());
            }
            let Some(done) = driver_launch::completed_irp_exact(irp.raw()) else {
                return;
            };
            let capture = work.capture.as_ref().unwrap();
            if done.client_id != driver_launch::IO_MANAGER_COMPONENT_ID
                || done.driver_id != work.origin_driver
                || done.file_id != capture.file_id()
                || done.device_id != capture.device_id()
                || done.requestor_tid != 0
                || done.major != nt_io_abi::major::IRP_MJ_QUERY_INFORMATION
                || done.status == 0x103
            {
                work.phase = Phase::Indeterminate;
                return;
            }
            work.query_status = done.status;
            work.query_information = done.information;
            work.phase = if done.status == 0 && done.information == 24 {
                Phase::QueryCopying(irp, 0)
            } else {
                Phase::QueryAck(irp)
            };
        }
        Phase::QueryCopying(irp, offset) => {
            match completion_retry::step(driver_launch::copy_completed_irp_output_exact(
                irp.raw(),
                offset as u64,
                &mut work.query_output[offset..],
            )) {
                CompletionStep::Done(n) if n != 0 && n <= 24 - offset => {
                    work.phase = if offset + n == 24 {
                        Phase::QueryAck(irp)
                    } else {
                        Phase::QueryCopying(irp, offset + n)
                    };
                }
                CompletionStep::Retry => {}
                CompletionStep::Done(_) | CompletionStep::Failed(_) => {
                    work.query_status = STATUS_IO_DEVICE_ERROR;
                    work.phase = Phase::QueryAck(irp);
                }
            }
        }
        Phase::QueryAck(irp) => {
            work.phase = Phase::Indeterminate;
            let acknowledged = completion_retry::step_status(
                driver_launch::io_manager_mut().acknowledge_completed_irp_strict(irp),
            );
            if matches!(acknowledged, CompletionStep::Retry) {
                work.phase = Phase::QueryAck(irp);
            } else if matches!(acknowledged, CompletionStep::Done(_)) {
                work.phase = if cancelled {
                    work.result.0 = CANCELLED;
                    Phase::Abort
                } else {
                    Phase::Frame
                };
            }
        }
        Phase::Frame => {
            if cancelled {
                work.result.0 = CANCELLED;
                work.phase = Phase::Abort;
                return;
            }
            let prepared = work.prepared.unwrap();
            let sections = match crate::provider_mm_section_objects::table_for_map_validation(
                handler as *mut _,
            ) {
                Ok(table) => table,
                Err(status) => {
                    work.result.0 = status;
                    work.phase = Phase::Abort;
                    return;
                }
            };
            if work.page == 0 && work.lease.is_some() {
                let eof = nt_memory_manager::routed_section_metadata::decode_standard_query(
                    CompletedFileQuery {
                        status: work.query_status,
                        information: work.query_information,
                        output: &work.query_output,
                    },
                );
                match eof {
                    Ok((size, false)) => work.file_size = size,
                    Ok((_, true)) => {
                        work.result.0 = STATUS_IO_DEVICE_ERROR;
                        work.phase = Phase::Abort;
                        return;
                    }
                    Err(status) => {
                        work.result.0 = status;
                        work.phase = Phase::Abort;
                        return;
                    }
                }
                if let Err(status) =
                    (&mut *sections).refresh_file_extent(prepared.section.index(), work.file_size)
                {
                    work.result.0 = status;
                    work.phase = Phase::Abort;
                    return;
                }
            }
            if work.page == prepared.pages {
                work.phase = Phase::ReadyReply;
                return;
            }
            if let Some(frame) = (&*sections).page_frame(prepared.section.index(), work.page as u64)
            {
                work.sample_enter(SectionMapPhase::PreparedFrameMap);
                if let Err(status) = crate::provider_mm_section_objects::map_prepared_frame(
                    handler as *mut _,
                    prepared,
                    work.page,
                    frame,
                ) {
                    work.result.0 = status;
                    work.phase = Phase::Abort;
                } else {
                    work.page += 1;
                }
                return;
            }
            if let Some(lease) = work.lease {
                let plan = match plan_data_section_read_window(
                    work.page as u64,
                    prepared.backing.size,
                    work.file_size,
                    (prepared.pages - work.page).min(8),
                ) {
                    Ok(plan) => plan,
                    Err(status) => {
                        work.result.0 = status;
                        work.phase = Phase::Abort;
                        return;
                    }
                };
                let read = match (&mut *core::ptr::addr_of_mut!(READS)).reserve_window(
                    prepared.section,
                    lease,
                    work.page as u64,
                    plan,
                    (),
                ) {
                    Ok(read) => read,
                    Err(()) => {
                        work.result.0 = NO_MEMORY;
                        work.phase = Phase::Abort;
                        return;
                    }
                };
                work.plan = Some(plan);
                work.read = Some(read);
                let mut output = Vec::new();
                if output.try_reserve_exact(plan.length()).is_err() {
                    let _ = (&mut *core::ptr::addr_of_mut!(READS)).cancel_reserved(read);
                    work.result.0 = NO_MEMORY;
                    work.phase = Phase::Abort;
                    return;
                }
                output.resize(plan.length(), 0);
                let capture = work.capture.as_ref().unwrap();
                work.read_trace = next_read_trace();
                // IoPageRead: paging I/O never moves the File's CurrentByteOffset.
                let io = driver_launch::io_manager_mut();
                let result = if work.read_trace.is_some() {
                    io.build_and_dispatch_timed_paging_read(
                        nt_types::ClientId(driver_launch::IO_MANAGER_COMPONENT_ID),
                        DeviceId(capture.device_id()),
                        FileId(capture.file_id()),
                        0,
                        plan.offset(),
                        &mut output,
                        section_map_read_clock,
                    )
                } else {
                    io.build_and_dispatch_paging_to_device(
                        nt_types::ClientId(driver_launch::IO_MANAGER_COMPONENT_ID),
                        DeviceId(capture.device_id()),
                        FileId(capture.file_id()),
                        0,
                        nt_io_manager::irp_request_flags::PagingTransfer::Read,
                        plan.offset(),
                        &mut output,
                    )
                };
                match result {
                    Ok(ExternalDispatchResult::Completed {
                        status,
                        information,
                        ..
                    }) => {
                        trace_read(work, b"inline-terminal", 0, status.raw() as u32);
                        let (_, result) = (&mut *core::ptr::addr_of_mut!(READS))
                            .complete_inline(read, status.raw() as u32, information, &output)
                            .expect("reserved provider MAP read");
                        match result {
                            Ok(bytes) => {
                                work.bytes = Some(bytes);
                                work.phase = Phase::PublishFrame;
                            }
                            Err(status) => {
                                work.result.0 = status;
                                work.phase = Phase::Abort;
                            }
                        }
                        trace_read(work, b"inline-retired", 0, work.result.0);
                        work.read_trace = None;
                    }
                    Ok(ExternalDispatchResult::Pending { irp_id }) => {
                        assert!((&mut *core::ptr::addr_of_mut!(READS)).bind(read, irp_id.raw()));
                        work.phase = Phase::ReadPending(irp_id);
                        trace_read(work, b"pending", irp_id.raw(), 0x103);
                    }
                    Err(status) => {
                        let _ = (&mut *core::ptr::addr_of_mut!(READS)).cancel_reserved(read);
                        work.result.0 = status.raw() as u32;
                        work.phase = Phase::Abort;
                        trace_read(work, b"dispatch-failed", 0, work.result.0);
                        work.read_trace = None;
                    }
                }
            } else {
                work.sample_enter(SectionMapPhase::FramePublication);
                match crate::service_sec_image::service_generic_section_frame(
                    sections,
                    prepared.section.index(),
                    prepared.section,
                    prepared.backing,
                    work.page as u64,
                    EXECUTIVE_WIN32K_SCRATCH_BASE,
                    false,
                ) {
                    Ok(frame) => {
                        work.sample_enter(SectionMapPhase::PreparedFrameMap);
                        if let Err(status) = crate::provider_mm_section_objects::map_prepared_frame(
                            handler as *mut _,
                            prepared,
                            work.page,
                            frame,
                        ) {
                            work.result.0 = status;
                            work.phase = Phase::Abort;
                        } else {
                            work.page += 1;
                        }
                    }
                    Err(status) => {
                        work.result.0 = status;
                        work.phase = Phase::Abort;
                    }
                }
            }
        }
        Phase::ReadPending(irp) => {
            if cancelled && !work.cancel_requested {
                work.cancel_requested = true;
                let _ = driver_launch::cancel_irp_if_pending(irp.raw());
            }
            let Some(done) = driver_launch::completed_irp_exact(irp.raw()) else {
                return;
            };
            let capture = work.capture.as_ref().unwrap();
            if done.client_id != driver_launch::IO_MANAGER_COMPONENT_ID
                || done.driver_id != work.origin_driver
                || done.file_id != capture.file_id()
                || done.device_id != capture.device_id()
                || done.requestor_tid != 0
                || done.major != nt_io_abi::major::IRP_MJ_READ
                || !(&mut *core::ptr::addr_of_mut!(READS)).terminal(
                    work.read.unwrap(),
                    irp.raw(),
                    done.status,
                    done.information,
                )
            {
                work.phase = Phase::Indeterminate;
                trace_read(work, b"terminal-mismatch", irp.raw(), done.status);
                return;
            }
            if let Some(trace) = &mut work.read_trace {
                trace.consumed_tsc = section_map_read_clock();
            }
            trace_read(work, b"terminal", irp.raw(), done.status);
            work.phase = if (&*core::ptr::addr_of!(READS))
                .failure(work.read.unwrap(), irp.raw())
                .is_some()
            {
                Phase::ReadAck(irp)
            } else {
                Phase::ReadCopying(irp, 0)
            };
        }
        Phase::ReadCopying(irp, offset) => {
            let mut bytes = [0u8; DATA_PAGE_SIZE];
            let Some(length) = work.plan.unwrap().next_copy_len(offset, bytes.len()) else {
                work.phase = Phase::Indeterminate;
                return;
            };
            match completion_retry::step(driver_launch::copy_completed_irp_output_exact(
                irp.raw(),
                offset as u64,
                &mut bytes[..length],
            )) {
                CompletionStep::Done(n) if n != 0 && n <= length => {
                    if !(&mut *core::ptr::addr_of_mut!(READS)).append(
                        work.read.unwrap(),
                        irp.raw(),
                        offset,
                        &bytes[..n],
                    ) {
                        work.phase = Phase::Indeterminate;
                        return;
                    }
                    work.phase = if (&*core::ptr::addr_of!(READS))
                        .ready_page(work.read.unwrap(), irp.raw())
                        .is_some()
                    {
                        Phase::ReadAck(irp)
                    } else {
                        Phase::ReadCopying(irp, offset + n)
                    };
                }
                CompletionStep::Retry => {}
                CompletionStep::Done(_) | CompletionStep::Failed(_) => {
                    let _ = (&mut *core::ptr::addr_of_mut!(READS)).fail_copy(
                        work.read.unwrap(),
                        irp.raw(),
                        STATUS_IO_DEVICE_ERROR,
                    );
                    work.phase = Phase::ReadAck(irp);
                }
            }
        }
        Phase::ReadAck(irp) => {
            work.phase = Phase::Indeterminate;
            let io = driver_launch::io_manager_mut();
            let acknowledged = if work.read_trace.is_some() {
                io.acknowledge_timed_paging_read_strict(irp)
                    .map(|(_, timing)| timing)
            } else {
                io.acknowledge_completed_irp_strict(irp).map(|_| None)
            };
            let timing = match completion_retry::step_status(acknowledged) {
                CompletionStep::Done(timing) => timing,
                CompletionStep::Retry => {
                    work.phase = Phase::ReadAck(irp);
                    return;
                }
                CompletionStep::Failed(_) => {
                    trace_read(work, b"ack-uncertain", irp.raw(), work.result.0);
                    return;
                }
            };
            assert!((&mut *core::ptr::addr_of_mut!(READS))
                .acknowledge_backend(work.read.unwrap(), irp.raw()));
            let prepared = work.prepared.unwrap();
            let expected = work.lease.unwrap();
            let page = work.page as u64;
            let exact = valid(handler, work);
            let result = (&mut *core::ptr::addr_of_mut!(READS)).take_acknowledged_if(
                work.read.unwrap(),
                irp.raw(),
                |_, section, lease, index| {
                    exact && section == prepared.section && lease == expected && index == page
                },
            );
            let Some((_, result)) = result else {
                trace_read(work, b"ack-owner-mismatch", irp.raw(), work.result.0);
                return;
            };
            match result {
                Ok(bytes) if !cancelled => {
                    work.bytes = Some(bytes);
                    work.phase = Phase::PublishFrame;
                }
                Err(status) => {
                    work.result.0 = status;
                    work.phase = Phase::Abort;
                }
                _ => {
                    work.result.0 = CANCELLED;
                    work.phase = Phase::Abort;
                }
            }
            // Seal the timing only after the exact local read is retired.
            if let Some(trace) = &mut work.read_trace {
                trace.completion = timing;
            }
            trace_read(work, b"acknowledged", irp.raw(), work.result.0);
            work.read_trace = None;
        }
        Phase::PublishFrame => {
            if cancelled {
                work.result.0 = CANCELLED;
                work.phase = Phase::Abort;
                return;
            }
            let prepared = work.prepared.unwrap();
            let sections = match crate::provider_mm_section_objects::table_for_map_validation(
                handler as *mut _,
            ) {
                Ok(table) => table,
                Err(status) => {
                    work.result.0 = status;
                    work.phase = Phase::Abort;
                    return;
                }
            };
            let plan = work.plan.unwrap();
            let bytes = work.bytes.as_ref().unwrap();
            let Some(page_bytes) = plan.page_bytes(work.page as u64, bytes) else {
                work.result.0 = STATUS_IO_DEVICE_ERROR;
                work.phase = Phase::Abort;
                return;
            };
            let frame =
                crate::service_sec_image::section_pagein::service_publish_section_frame_from_bytes(
                    sections,
                    prepared.section,
                    work.page as u64,
                    page_bytes,
                    EXECUTIVE_WIN32K_SCRATCH_BASE,
                );
            let mapped = match frame {
                Ok(frame) => {
                    work.sample_enter(SectionMapPhase::PreparedFrameMap);
                    crate::provider_mm_section_objects::map_prepared_frame(
                        handler as *mut _,
                        prepared,
                        work.page,
                        frame,
                    )
                }
                Err(status) => Err(status),
            };
            match mapped {
                Ok(()) => {
                    work.page += 1;
                    if plan.page_bytes(work.page as u64, work.bytes.as_ref().unwrap()).is_some() {
                        work.phase = Phase::PublishFrame;
                    } else {
                        work.bytes = None;
                        work.read = None;
                        work.plan = None;
                        work.phase = Phase::Frame;
                    }
                }
                Err(status) => {
                    work.result.0 = status;
                    work.phase = Phase::Abort;
                }
            }
        }
        Phase::Abort => {
            if let Some(prepared) = work.prepared {
                let cleanup = if work.published {
                    crate::provider_mm_section_objects::retire_cancelled_map(
                        handler as *mut _,
                        prepared,
                    )
                } else {
                    crate::provider_mm_section_objects::abort_map(handler as *mut _, prepared)
                };
                if cleanup.is_err() {
                    // The exact map receipt remains owned. A later drain may
                    // settle a no-effect refusal; uncertain caps never replay.
                    return;
                }
                work.prepared = None;
                work.published = false;
            }
            if runtime::retained_service_cancelled(
                work.route,
                work.dispatch,
                work.reply,
                work.token,
            ) {
                if runtime::acknowledge_retained_service_cancellation(
                    work.route,
                    work.dispatch,
                    work.reply,
                    work.token,
                )
                .is_err()
                {
                    work.phase = Phase::Indeterminate;
                    return;
                }
                work.phase = Phase::Release;
                return;
            }
            work.phase = Phase::ReadyReply;
        }
        Phase::ReadyReply => {
            if cancelled {
                work.result.0 = CANCELLED;
                work.phase = Phase::Abort;
                return;
            }
            if work.result.0 == 0 && !work.published {
                let prepared = work.prepared.unwrap();
                match crate::provider_mm_section_objects::publish_map(handler as *mut _, prepared) {
                    Ok((base, size)) => {
                        work.result.1 = base;
                        work.result.2 = size;
                        work.published = true;
                    }
                    Err(status) => {
                        work.result.0 = status;
                        work.phase = Phase::Abort;
                        return;
                    }
                }
            }
            work.sample_enter(SectionMapPhase::Reply);
            work.phase = Phase::ReplyEntered;
            if runtime::wake_section_map_service(
                work.route,
                work.dispatch,
                work.reply,
                work.token,
                work.result.0 as i32,
                work.result.1,
                work.result.2,
            )
            .is_err()
                && matches!(
                    runtime::retained_service_reply_not_entered(
                        work.route,
                        work.dispatch,
                        work.reply,
                        work.token
                    ),
                    Ok(true)
                )
            {
                work.phase = Phase::ReadyReply;
            }
        }
        Phase::ReplyEntered => {
            if matches!(
                runtime::reconcile_retained_service_reply(
                    work.route,
                    work.dispatch,
                    work.reply,
                    work.token
                ),
                Ok(true)
            ) {
                work.sample_acknowledged_reply();
                runtime::retire_stopped_acknowledged_retained_service(
                    work.route,
                    work.dispatch,
                    work.reply,
                    work.token,
                )
                .expect("acknowledged provider MAP Reply retirement");
                work.phase = Phase::Release;
            } else if runtime::retained_service_cancelled(
                work.route,
                work.dispatch,
                work.reply,
                work.token,
            ) {
                work.result.0 = CANCELLED;
                work.phase = Phase::Abort;
            }
        }
        Phase::Release | Phase::ReleaseOnly => {
            if work.reference.release(&mut handler.pm).is_ok() {
                work.phase = Phase::Done;
            }
        }
        Phase::Done => {}
        Phase::Indeterminate => {}
    }
}

pub(crate) fn next_deadline() -> Option<u64> {
    (EXECUTING.load(Ordering::Acquire)
        || unsafe { (&*core::ptr::addr_of!(WORK)).iter().any(Option::is_some) })
    .then(|| {
        if PUBLISHED_READ_WAKE.load(Ordering::Acquire) {
            0
        } else {
            completion_retry::row_deadline(NEXT.load(Ordering::Acquire))
        }
    })
}

/// Read-only receipt for a root Receive with no armed timer. A redriver may
/// temporarily hold one row outside WORK, so include EXECUTING as well.
pub(crate) fn print_no_shot_owner() {
    use core::fmt::Write;
    let rows = unsafe { &*core::ptr::addr_of!(WORK) };
    let mut record = nt_printf::record::RecordBuffer::<2048>::new();
    let _ = writeln!(record,
        "[root-no-shot-section-map] occupied={} executing={} next={} deadline={:?}",
        rows.iter().filter(|row| row.is_some()).count(),
        u8::from(EXECUTING.load(Ordering::Acquire)),
        NEXT.load(Ordering::Acquire), next_deadline());
    for (slot, work) in rows.iter().enumerate().filter_map(|(slot, row)|
        row.as_ref().map(|work| (slot, work))).take(4) {
        let _ = writeln!(record,
            "[root-no-shot-section-map-row] slot={} route={:?} dispatch={:?} reply={} token={} phase={:?} retry={}",
            slot, work.route, work.dispatch, work.reply, work.token, work.phase, work.retry_at);
    }
    sel4_rt::print_record(if record.overflowed() {
        b"[root-no-shot-section-map] record-truncated\n"
    } else {
        record.bytes()
    });
}

pub(crate) fn wake_due(now: u64) -> u64 {
    u64::from(next_deadline().is_some_and(|deadline| now >= deadline))
}

enum ReadWake {
    NativeReady(PendingSectionPageReadId),
    Published(PendingSectionPageReadId),
}

/// Each exact canonical publication grants one early pass independently of a
/// speculative native READY hint. `advance` still validates and consumes it.
unsafe fn exact_pending_read_ready(work: &Work, allow_native_hint: bool) -> Option<ReadWake> {
    let Phase::ReadPending(irp) = work.phase else { return None; };
    let (Some(read), Some(prepared), Some(lease)) =
        (work.read, work.prepared, work.lease) else { return None; };
    if work.published_probe == Some(read)
        || (&*core::ptr::addr_of!(READS)).bound_key_if(
            read, prepared.section, lease, work.page as u64,
        ) != Some(irp.raw())
    {
        return None;
    }
    // As for the retained data fault owner, a foreign File or CONNECT frame may
    // still own the manager when ordinary Receive preparation is reached.
    let parked = service_sec_image::parked_turn_snapshot();
    if parked.add_device_exclusive || parked.queued_callback_exclusive
        || service_sec_image::held_settlement_owner().is_some()
        || spawn_hosts::shared_ingress::owner::runtime::receive_child_pending()
    {
        return None;
    }
    if driver_launch::io_manager_mut().completed_irp(irp).is_some() {
        return Some(ReadWake::Published(read));
    }
    if !allow_native_hint || work.ready_probe == Some(read) {
        return None;
    }
    driver_launch::nested_file_irp_completion_ready_exact(irp.raw())
        .then_some(ReadWake::NativeReady(read))
}

/// Observe late publications before ordinary root Receive arms the timer.
/// The timer registry reads only this latch; no native READY scan or pump here.
pub(crate) unsafe fn refresh_published_read_wake() {
    if !EXECUTING.load(Ordering::Acquire) {
        let published = (&*core::ptr::addr_of!(WORK)).iter().flatten()
            .any(|work| exact_pending_read_ready(work, false).is_some());
        PUBLISHED_READ_WAKE.store(published, Ordering::Release);
    }
}

/// Observe only this admitted sampled read turn, before advance can pump or
/// consume its canonical completion. Keep the first selection after publication.
unsafe fn observe_read_selection(work: &mut Work, irp: IrpId) {
    let Some(trace) = &mut work.read_trace else { return; };
    let (Some(read), Some(prepared), Some(lease)) =
        (work.read, work.prepared, work.lease) else { return; };
    if (&*core::ptr::addr_of!(READS)).bound_key_if(
        read, prepared.section, lease, work.page as u64,
    ) != Some(irp.raw()) {
        return;
    }
    let published_at = driver_launch::io_manager_mut().paging_read_published_at(irp);
    let selected = section_map_read_clock();
    trace.last_selected_tsc = selected;
    if published_at.is_some() && trace.first_post_publication_selection_tsc.is_none() {
        trace.first_post_publication_selection_tsc = selected;
    }
}

pub(crate) unsafe fn redrive(handler: &mut ExecNtHandler) {
    if next_deadline().is_none() || EXECUTING.swap(true, Ordering::AcqRel) {
        return;
    }
    PUBLISHED_READ_WAKE.store(false, Ordering::Release);
    let now = monotonic_time_100ns();
    if completion_retry::row_deadline(NEXT.load(Ordering::Acquire)) > now
        && !(&*core::ptr::addr_of!(WORK))
            .iter()
            .flatten()
            .any(|work| exact_pending_read_ready(work, true).is_some())
    {
        EXECUTING.store(false, Ordering::Release);
        return;
    }
    let _durable = allocator::enter_durable();
    let count = (&*core::ptr::addr_of!(WORK)).len();
    for index in 0..count {
        let Some(mut work) = (&mut *core::ptr::addr_of_mut!(WORK))[index].take() else {
            continue;
        };
        let exact_ready = exact_pending_read_ready(&work, true);
        if completion_retry::row_deadline(work.retry_at) > now && exact_ready.is_none() {
            (&mut *core::ptr::addr_of_mut!(WORK))[index] = Some(work);
            continue;
        }
        match exact_ready {
            Some(ReadWake::NativeReady(read)) => work.ready_probe = Some(read),
            Some(ReadWake::Published(read)) => work.published_probe = Some(read),
            None => {}
        }
        // Bound inline page progress per owner so a large font never monopolizes
        // the service loop. Pending IRPs and uncertain effects wait for evidence.
        for _ in 0..8 {
            let (phase, page) = (work.phase, work.page);
            if let Phase::ReadPending(irp) = phase {
                observe_read_selection(&mut work, irp);
            }
            advance(handler, &mut work);
            if work.phase == phase && work.page == page {
                work.retry_at = now.saturating_add(RETRY_DELAY);
                break;
            }
            work.retry_at = 0;
            if matches!(
                work.phase,
                Phase::ReplyEntered | Phase::Indeterminate | Phase::Done
            ) {
                break;
            }
        }
        match work.phase {
            Phase::ReadPending(_) => work.sample_enter(SectionMapPhase::PendingReadWait),
            Phase::QueryPending(_) => work.sample_enter(SectionMapPhase::PendingQueryWait),
            Phase::ReplyEntered => work.sample_enter(SectionMapPhase::ReplyAckWait),
            Phase::Done => {}
            _ => work.sample_enter(SectionMapPhase::Unattributed),
        }
        if !matches!(work.phase, Phase::Done) {
            (&mut *core::ptr::addr_of_mut!(WORK))[index] = Some(work);
        }
    }
    let next = (&*core::ptr::addr_of!(WORK))
        .iter()
        .flatten()
        .map(|work| {
            if work.retry_at == 0 {
                now
            } else {
                work.retry_at
            }
        })
        .min()
        .unwrap_or(now.saturating_add(RETRY_DELAY));
    NEXT.store(next, Ordering::Release);
    EXECUTING.store(false, Ordering::Release);
}
