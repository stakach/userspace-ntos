//! Retained provider-originated CREATE, independent of the syscall-tail File owner.

use super::*;
use crate::provider_file_handles::{release_handle_reference, with_file_completion};
use crate::service_sec_image::with_provider_process_manager;
use crate::spawn_hosts::shared_ingress::owner::runtime;
use nt_io_manager::create_remount::asks_for_remount;
use nt_io_manager::io_create_file_reply::IoCreateFileReply;
use nt_io_manager::provider_create_delivery::{
    CreateIdentity, CreateTerminal, DispatchNotEnteredProof, Phase,
    ProviderCreateDelivery, PublicationRollbackReceipt,
    StopUnacknowledgedProof,
};
use nt_process::native_handle::NativeThreadProcessReference;
use nt_process::RoutedFileHandlePublication;
use nt_security::{CapturedSubjectContext, SubjectClientIdentity};

const STATUS_CANCELLED_LOCAL: u32 = 0xc000_0120;
const STATUS_INSUFFICIENT_RESOURCES_LOCAL: u32 = 0xc000_009a;
const STATUS_NOT_SUPPORTED_LOCAL: u32 = 0xc000_00bb;
const STATUS_UNSUCCESSFUL_LOCAL: u32 = nt_status::NtStatus::UNSUCCESSFUL.raw() as u32;
const STATUS_REPARSE_LOCAL: u32 = nt_status::NtStatus::REPARSE.raw() as u32;
const MAX_REPARSE_TRAVERSAL: u8 = 32;

pub(super) enum SubmitResult {
    Ready(IoCreateFileReply),
    Deferred,
}

struct ReparseTarget {
    open: hosted_io_create_file_ingress::OpenTarget,
    absolute_name: Vec<u16>,
}

struct Work {
    captured: hosted_io_create_file_ingress::CapturedCreate,
    route: nt_component_suspension::peer_registry::PeerRoute,
    dispatch: nt_component_suspension::LaneDispatchIdentity,
    reply: u64,
    token: u64,
    actor: NativeThreadProcessReference,
    subject: Option<CapturedSubjectContext>,
    publication: Option<RoutedFileHandlePublication>,
    delivery: Option<ProviderCreateDelivery>,
    target: Option<RegisteredFileTarget>,
    file_id: Option<u64>,
    completion_reserved: bool,
    lifecycle_reserved: bool,
    terminal: Option<(u32, u64)>,
    reply_completion: Option<IoCreateFileReply>,
    reply_entered: bool,
    backend_ack_entered: bool,
    completion_committed: bool,
    published_handle: Option<u64>,
    cancel_requested: bool,
    stop_acknowledged: bool,
    preentry_failure: Option<u32>,
    publication_failure: Option<u32>,
    reparse_hops: u8,
    reparse_target: Option<ReparseTarget>,
    nested_pnp_trace: bool,
    nested_pnp_trace_count: core::cell::Cell<u8>,
}

/// The original win32k Call owns its packet pin until the component receives one Reply.
/// This row is published before root touches the provider pool; Busy changes only its retry
/// deadline. On capture it transfers the same token to `Work` without a second service park.
struct PendingWin32kCapture {
    route: nt_component_suspension::peer_registry::PeerRoute,
    dispatch: nt_component_suspension::LaneDispatchIdentity,
    reply: u64,
    token: u64,
    source: runtime::PhysicalSource,
    caller: nt_process::native_handle::NativeHandleCaller,
    packet: u64,
    length: usize,
    generation: u64,
    phase: PendingCapturePhase,
    retry_100ns: u64,
    uncertain: bool,
}

#[derive(Clone, Copy)]
enum PendingCapturePhase { Capture, ReadyReply(IoCreateFileReply), ReplyEntered }

static mut PENDING_WIN32K: Vec<Option<PendingWin32kCapture>> = Vec::new();
static mut PENDING_EXECUTING: Vec<usize> = Vec::new();
const CAPTURE_RETRY_100NS: u64 = 1_000_000;

static mut WORK: Vec<Option<Work>> = Vec::new();
static mut EXECUTING: Vec<usize> = Vec::new();
static CURSOR: AtomicU64 = AtomicU64::new(0);
static NESTED_PNP_CREATE_STAGE_ROWS: AtomicU64 = AtomicU64::new(0);

pub(super) unsafe fn submit_win32k(
    channel: &crate::spawn_hosts::PumpChannel,
    route: nt_component_suspension::peer_registry::PeerRoute,
    dispatch: nt_component_suspension::LaneDispatchIdentity,
    reply: u64,
    source: runtime::PhysicalSource,
    packet: u64,
    packet_length: u64,
    generation: u64,
) -> SubmitResult {
    let _durable = crate::allocator::enter_durable();
    let length = match usize::try_from(packet_length) {
        Ok(length) if length >= nt_io_manager::io_create_file_wire::IO_CREATE_FILE_WIRE_HEADER_BYTES => length,
        _ => return rejected(STATUS_INVALID_PARAMETER as u32),
    };
    if generation == 0 || reply == 0
        || runtime::channel_route(channel).ok().flatten() != Some(route)
        || runtime::dispatch(route).ok() != Some(dispatch)
        || runtime::current_reply(route).ok() != Some(reply)
        || runtime::physical_source(route).ok() != Some(source)
    {
        return rejected(STATUS_INVALID_HANDLE as u32);
    }
    let caller = match crate::provider_registry_caller::resolve(channel) {
        Ok(caller) => caller,
        Err(status) => return rejected(status),
    };
    let slot = (&*core::ptr::addr_of!(PENDING_WIN32K)).iter().enumerate().find_map(|(index, row)| {
        (row.is_none() && !(&*core::ptr::addr_of!(PENDING_EXECUTING)).contains(&index))
            .then_some(index)
    });
    if slot.is_none() && (&mut *core::ptr::addr_of_mut!(PENDING_WIN32K)).try_reserve(1).is_err() {
        return rejected(STATUS_INSUFFICIENT_RESOURCES_LOCAL);
    }
    let token = match runtime::next_service_wait_token() {
        Ok(token) => token,
        Err(_) => return rejected(STATUS_INSUFFICIENT_RESOURCES_LOCAL),
    };
    let pending = PendingWin32kCapture {
        route, dispatch, reply, token, source, caller, packet, length, generation,
        phase: PendingCapturePhase::Capture, retry_100ns: crate::monotonic_time_100ns(),
        uncertain: false,
    };
    let index = if let Some(index) = slot {
        (&mut *core::ptr::addr_of_mut!(PENDING_WIN32K))[index] = Some(pending);
        index
    } else {
        let rows = &mut *core::ptr::addr_of_mut!(PENDING_WIN32K);
        rows.push(Some(pending));
        rows.len() - 1
    };
    if runtime::park_retained_service(route, token).is_err() {
        (&mut *core::ptr::addr_of_mut!(PENDING_WIN32K))[index].take()
            .expect("unparked win32k CREATE capture");
        return rejected(STATUS_INSUFFICIENT_RESOURCES_LOCAL);
    }
    SubmitResult::Deferred
}

enum CaptureStep { Pending, Finished }

impl PendingWin32kCapture {
    fn cancelled(&self) -> bool {
        unsafe { runtime::retained_service_cancelled(
            self.route, self.dispatch, self.reply, self.token,
        ) }
    }

    fn due(&self, now: u64) -> bool {
        !self.uncertain && now >= self.retry_100ns
    }

    unsafe fn advance(&mut self, now: u64) -> CaptureStep {
        if self.uncertain { return CaptureStep::Pending; }
        if matches!(self.phase, PendingCapturePhase::ReplyEntered) {
            let acknowledged = match runtime::reconcile_retained_service_reply(
                self.route, self.dispatch, self.reply, self.token,
            ) {
                Ok(acknowledged) => acknowledged,
                Err(_) => { self.uncertain = true; return CaptureStep::Pending; }
            };
            if acknowledged {
                return if runtime::retire_stopped_acknowledged_retained_service(
                    self.route, self.dispatch, self.reply, self.token,
                ).is_ok() { CaptureStep::Finished } else {
                    self.uncertain = true;
                    CaptureStep::Pending
                };
            }
            if self.cancelled() {
                return if runtime::acknowledge_retained_service_cancellation(
                    self.route, self.dispatch, self.reply, self.token,
                ).is_ok() { CaptureStep::Finished } else {
                    self.uncertain = true;
                    CaptureStep::Pending
                };
            }
            self.retry_100ns = now.saturating_add(CAPTURE_RETRY_100NS);
            return CaptureStep::Pending;
        }
        if self.cancelled() {
            return if runtime::acknowledge_retained_service_cancellation(
                self.route, self.dispatch, self.reply, self.token,
            ).is_ok() { CaptureStep::Finished } else {
                self.uncertain = true;
                CaptureStep::Pending
            };
        }
        if !self.due(now) { return CaptureStep::Pending; }
        let provider_current = match self.source.domain {
            runtime::PhysicalDomain::Provider { catalog, domain } =>
                (&*core::ptr::addr_of!(crate::PROVIDER_WAIT_DOMAINS)).identity() == Some(catalog)
                    && crate::win32k_provider_domain_is_current(domain),
            _ => false,
        };
        if runtime::physical_source(self.route).ok() != Some(self.source)
            || !provider_current
            || runtime::dispatch(self.route).ok() != Some(self.dispatch)
            || runtime::parked_service_wait_identity(self.route, self.dispatch).ok().flatten()
                != Some((self.reply, self.token))
        {
            self.uncertain = true;
            return CaptureStep::Pending;
        }
        if matches!(self.phase, PendingCapturePhase::Capture) {
            self.phase = match crate::win32k_subsystem::try_capture_root_provider_pool_packet_by_generation(
                self.packet, self.length, self.generation,
            ) {
                Ok((_, bytes)) => {
                    let captured = hosted_io_create_file_ingress::capture_win32k_bytes(
                        self.caller, &bytes,
                    );
                    // Name resolution can reenter a provider and observe a sealed stop.
                    // No CREATE or Reply has entered yet, so retire this exact wait first.
                    if self.cancelled() {
                        return if runtime::acknowledge_retained_service_cancellation(
                            self.route, self.dispatch, self.reply, self.token,
                        ).is_ok() { CaptureStep::Finished } else {
                            self.uncertain = true;
                            CaptureStep::Pending
                        };
                    }
                    let reply = match captured {
                        Ok(captured) => {
                            // Name resolution may reenter provider work. Recheck the exact
                            // parked Call before transferring its token to the CREATE row.
                            if runtime::physical_source(self.route).ok() != Some(self.source)
                                || runtime::dispatch(self.route).ok() != Some(self.dispatch)
                                || runtime::parked_service_wait_identity(self.route, self.dispatch)
                                    .ok().flatten() != Some((self.reply, self.token))
                            {
                                self.uncertain = true;
                                return CaptureStep::Pending;
                            }
                            match submit_exact(
                                captured, self.route, self.dispatch, self.reply, Some(self.token),
                            ) {
                                SubmitResult::Deferred => return CaptureStep::Finished,
                                SubmitResult::Ready(reply) => reply,
                            }
                        }
                        Err(status) => IoCreateFileReply::Rejected { status },
                    };
                    PendingCapturePhase::ReadyReply(reply)
                }
                Err(crate::win32k_subsystem::RootPoolError::BusyNoEffect) => {
                    self.retry_100ns = now.saturating_add(CAPTURE_RETRY_100NS);
                    return CaptureStep::Pending;
                }
                Err(crate::win32k_subsystem::RootPoolError::InvalidIdentity) =>
                    PendingCapturePhase::ReadyReply(IoCreateFileReply::Rejected {
                        status: STATUS_INVALID_HANDLE as u32,
                    }),
                Err(crate::win32k_subsystem::RootPoolError::InsufficientResources) =>
                    PendingCapturePhase::ReadyReply(IoCreateFileReply::Rejected {
                        status: STATUS_INSUFFICIENT_RESOURCES_LOCAL,
                    }),
                Err(crate::win32k_subsystem::RootPoolError::Indeterminate) => {
                    self.uncertain = true;
                    return CaptureStep::Pending;
                }
            };
        }
        if let PendingCapturePhase::ReadyReply(reply) = self.phase {
            self.phase = PendingCapturePhase::ReplyEntered;
            self.retry_100ns = now.saturating_add(CAPTURE_RETRY_100NS);
            // The effect is marked before entering the Reply. Reconcile its exact ACK later.
            let _ = runtime::wake_file_create_service(
                self.route, self.dispatch, self.reply, self.token, reply,
            );
        }
        CaptureStep::Pending
    }
}

/// A retained CREATE is moved into `advance` before its provider can reenter the pump.
/// This owner emits copied values at entry and settlement; the enclosed pump reads no Work.
fn trace_nested_pnp_create_stage(work: &Work, stage: &[u8]) {
    if !work.nested_pnp_trace { return; }
    let count = work.nested_pnp_trace_count.get();
    if count >= 8 { return; }
    work.nested_pnp_trace_count.set(count + 1);
    let phase = match work.delivery.as_ref().map(ProviderCreateDelivery::phase) {
        None => 0, Some(Phase::Prepared) => 1, Some(Phase::DispatchEntered) => 2,
        Some(Phase::AwaitTerminal) => 3, Some(Phase::Terminal) => 4,
        Some(Phase::HandleBound) => 5, Some(Phase::HandlePublished) => 6,
        Some(Phase::ReplyEntered) => 7, Some(Phase::ReplyAcknowledged) => 8,
        Some(Phase::BackendAckEntered) => 9,
        Some(Phase::BackendAcknowledged) => 10, Some(Phase::Aborted) => 11,
        Some(Phase::Finished) => 12,
    };
    print_str(b"[nested-pnp-create-stage] stage="); print_str(stage);
    print_str(b" route/executor/lane/generation/epoch/reply/token/device/file/irp=");
    for value in [work.route.badge(), work.route.identity().executor,
        u64::from(work.dispatch.lane().index), work.dispatch.lane().generation,
        work.dispatch.epoch(), work.reply, work.token, work.captured.device_id,
        work.file_id.unwrap_or(0), work.delivery.as_ref()
            .and_then(ProviderCreateDelivery::irp).map_or(0, |irp| irp.raw())] {
        print_str(b"/"); print_u64(value);
    }
    print_str(b" phase/terminal/reply-entered/backend-ack/completion-committed=");
    for value in [phase, u64::from(work.terminal.is_some()),
        u64::from(work.reply_entered), u64::from(work.backend_ack_entered),
        u64::from(work.completion_committed)] {
        print_str(b"/"); print_u64(value);
    }
    print_str(b"\n");
}

fn rejected(status: u32) -> SubmitResult {
    SubmitResult::Ready(IoCreateFileReply::Rejected { status })
}

/// Ownership is published before the exact physical lane is parked. The driver packet is
/// already fully captured, so no raw component pointer enters this work queue.
pub(super) unsafe fn submit(
    channel: &crate::spawn_hosts::PumpChannel,
    captured: hosted_io_create_file_ingress::CapturedCreate,
) -> SubmitResult {
    let _durable = crate::allocator::enter_durable();
    let route = match runtime::channel_route(channel) {
        Ok(Some(route)) => route,
        _ => return rejected(STATUS_INVALID_HANDLE as u32),
    };
    let dispatch = match runtime::dispatch(route) {
        Ok(dispatch) => dispatch,
        Err(_) => return rejected(STATUS_INVALID_HANDLE as u32),
    };
    let reply = match runtime::current_reply(route) {
        Ok(reply) => reply,
        Err(_) => return rejected(STATUS_INVALID_HANDLE as u32),
    };
    submit_exact(captured, route, dispatch, reply, None)
}

/// A pending win32k capture transfers its original retained service token into this CREATE.
/// No second park or Reply occurs between the packet capture and the active row publication.
unsafe fn submit_exact(
    captured: hosted_io_create_file_ingress::CapturedCreate,
    route: nt_component_suspension::peer_registry::PeerRoute,
    dispatch: nt_component_suspension::LaneDispatchIdentity,
    reply: u64,
    retained_token: Option<u64>,
) -> SubmitResult {
    let _durable = crate::allocator::enter_durable();
    // The non-ordinary extras need their own typed object/security transactions. Reject them
    // before CREATE, rather than silently discarding requested NT semantics.
    if captured.request.policy.major != major::IRP_MJ_CREATE
        || captured.request.security_descriptor.is_some()
        || captured.request.security_qos.is_some()
        || captured.request.extra_create_parameters.is_some()
    {
        return rejected(STATUS_NOT_SUPPORTED_LOCAL);
    }
    let actor = match with_provider_process_manager(|pm| {
        pm.validate_native_handle_caller(captured.caller)?;
        pm.reference_native_requestor(captured.caller)
    }) {
        Ok(actor) => actor,
        Err(status) => return rejected(status),
    };
    let mut subject = match crate::with_provider_security_managers(|pm, tokens| {
        pm.validate_native_handle_caller(captured.caller)?;
        let original = captured.caller.original_thread();
        let primary = pm.process_primary_token(original.process_id())
            .ok_or(STATUS_INVALID_HANDLE as u32)?;
        let client = pm.thread_impersonation(original.thread_id())
            .map(|context| SubjectClientIdentity {
                token: context.token,
                level: context.level,
            });
        CapturedSubjectContext::capture(
            tokens, primary, client, u64::from(original.process_id()),
        )
    }) {
        Ok(subject) => subject,
        Err(status) => {
            let mut actor = actor;
            with_provider_process_manager(|pm| actor.release(pm))
                .expect("unadmitted provider CREATE actor");
            return rejected(status);
        }
    };
    let slot = (&*core::ptr::addr_of!(WORK)).iter().enumerate().find_map(|(index, row)| {
        (row.is_none() && !(&*core::ptr::addr_of!(EXECUTING)).contains(&index))
            .then_some(index)
    });
    if slot.is_none() && (&mut *core::ptr::addr_of_mut!(WORK)).try_reserve(1).is_err() {
        let mut actor = actor;
        crate::with_provider_security_managers(|pm, tokens| {
            subject.release(tokens)?;
            actor.release(pm)
        }).expect("unadmitted provider CREATE owners");
        return rejected(STATUS_INSUFFICIENT_RESOURCES_LOCAL);
    }
    let token = match retained_token {
        Some(token) => token,
        None => match runtime::next_service_wait_token() {
            Ok(token) => token,
            Err(_) => {
            let mut actor = actor;
            crate::with_provider_security_managers(|pm, tokens| {
                subject.release(tokens)?;
                actor.release(pm)
            }).expect("unadmitted provider CREATE owners");
            return rejected(STATUS_INSUFFICIENT_RESOURCES_LOCAL);
            }
        },
    };
    let work = Work {
        captured, route, dispatch, reply, token, actor, subject: Some(subject), publication: None,
        delivery: None, target: None, file_id: None, completion_reserved: false,
        lifecycle_reserved: false, terminal: None, reply_completion: None,
        reply_entered: false, backend_ack_entered: false, completion_committed: false,
        published_handle: None, cancel_requested: false,
        stop_acknowledged: false,
        preentry_failure: None, publication_failure: None,
        reparse_hops: 0, reparse_target: None,
        nested_pnp_trace: crate::spawn_hosts::active_pnp_start_receive()
            && NESTED_PNP_CREATE_STAGE_ROWS.fetch_update(Ordering::AcqRel, Ordering::Acquire,
                |used| (used < 64).then_some(used + 1)).is_ok(),
        nested_pnp_trace_count: core::cell::Cell::new(0),
    };
    let index = if let Some(index) = slot {
        (&mut *core::ptr::addr_of_mut!(WORK))[index] = Some(work);
        index
    } else {
        let rows = &mut *core::ptr::addr_of_mut!(WORK);
        rows.push(Some(work));
        rows.len() - 1
    };
    if retained_token.is_none() && runtime::park_retained_service(route, token).is_err() {
        let mut work = (&mut *core::ptr::addr_of_mut!(WORK))[index]
            .take().expect("unparked provider CREATE work");
        crate::with_provider_security_managers(|pm, tokens| {
            work.subject.as_mut().expect("unparked CREATE subject").release(tokens)?;
            work.actor.release(pm)
        }).expect("unparked provider CREATE owners");
        return rejected(STATUS_INSUFFICIENT_RESOURCES_LOCAL);
    }
    SubmitResult::Deferred
}

impl Work {
    /// Once the stop is acknowledged the external token is finished, but the row stays
    /// cancelled until its cleanup (a still-running backend ACK included) completes.
    fn cancelled(&self) -> bool {
        self.stop_acknowledged || unsafe {
            runtime::retained_service_cancelled(
                self.route, self.dispatch, self.reply, self.token,
            )
        }
    }

    unsafe fn ready_for_nested_step(&self) -> bool {
        if self.cancelled() { return true; }
        // The outer win32k invocation may still be pumping nested providers after the
        // CREATE Reply was consumed. Its exact acknowledgement is enough to finish the
        // backend IRP here; an uncertain Reply remains retained without another send.
        if self.reply_entered {
            return runtime::retained_service_reply_acknowledged(
                self.route, self.dispatch, self.reply, self.token,
            ).unwrap_or(false);
        }
        if let Some(mounting) = self.captured.mounting.as_ref() { return mounting.answered(); }
        if self.reply_completion.is_some() || self.delivery.is_none() { return true; }
        match self.delivery.as_ref().unwrap().phase() {
            Phase::Prepared | Phase::Terminal | Phase::Aborted => true,
            Phase::Finished if self.reparse_target.is_some() => true,
            Phase::AwaitTerminal => self.delivery.as_ref().unwrap().irp()
                .is_some_and(|irp| completed_irp_exact(irp.raw()).is_some()),
            _ => false,
        }
    }

    /// The volume this file is on was offered to the file systems: go on with their answer.
    unsafe fn name_target(&mut self) -> Result<(), u32> {
        let Some(mounting) = self.captured.mounting.take() else { return Ok(()) };
        let (device_id, relative_name) = mounting.resolve().expect("the search has ended")?;
        self.captured.device_id = device_id;
        self.captured.relative_name = relative_name;
        Ok(())
    }

    unsafe fn prepare(&mut self) -> Result<(), u32> {
        if self.cancelled() { return Err(STATUS_CANCELLED_LOCAL); }
        let request = &self.captured.request;
        let target = registered_file_target(self.captured.device_id, request.policy.major)?;
        let mode = nt_io_completion::FileIoMode::from_create_flags(
            request.policy.create_options & nt_fs::FILE_SYNCHRONOUS_IO_ALERT != 0,
            request.policy.create_options & nt_fs::FILE_SYNCHRONOUS_IO_NONALERT != 0,
            request.desired_access
                & (nt_fs::SYNCHRONIZE | 0xf000_0000 | 0x0200_0000) != 0,
        )?;
        if self.publication.is_none() {
            let publication = with_provider_process_manager(|pm| {
                pm.reserve_native_routed_file_handle(
                    self.captured.caller,
                    request.object_attributes & (nt_process::native_handle::OBJ_KERNEL_HANDLE | 2),
                )
            })?;
            self.publication = Some(publication);
        }
        let file_id = match self.captured.related_file.as_ref() {
            Some(parent) => allocate_owned_hosted_relative_file(
                parent, request.desired_access, request.share_access,
                request.policy.create_options, &self.captured.relative_name,
            )?,
            None => allocate_hosted_file(
                self.captured.device_id, request.desired_access, request.share_access,
                request.policy.create_options, &self.captured.relative_name,
            )?,
        };
        self.file_id = Some(file_id);
        if target == RegisteredFileTarget::DriverPeer {
            let lifecycle_actor = with_provider_process_manager(|pm| {
                pm.reference_native_requestor(self.captured.caller)
            })?;
            match reserve_hosted_file_lifecycle(file_id, self.captured.caller, lifecycle_actor) {
                Ok(()) => self.lifecycle_reserved = true,
                Err((status, mut actor)) => {
                    with_provider_process_manager(|pm| actor.release(pm))?;
                    return Err(status.raw() as u32);
                }
            }
        }
        with_file_completion(|completion| completion.reserve_file_handle_publication(
            file_id, self.captured.device_id, mode,
        ))?;
        self.completion_reserved = true;
        self.target = Some(target);
        self.delivery = Some(ProviderCreateDelivery::new(CreateIdentity {
            file: FileId(file_id),
            requestor_tid: u64::from(self.captured.caller.original_thread().thread_id()),
            major: request.policy.major,
        }));
        Ok(())
    }

    unsafe fn dispatch_create(&mut self) -> Result<(), u32> {
        if self.cancelled() { return Err(STATUS_CANCELLED_LOCAL); }
        with_provider_process_manager(|pm| {
            self.actor.validate(pm)?;
            pm.validate_native_handle_caller(self.captured.caller)
        })?;
        let request = &self.captured.request;
        if Some(registered_file_target(self.captured.device_id, request.policy.major)?) != self.target {
            return Err(STATUS_INVALID_HANDLE as u32);
        }
        let name = &self.captured.relative_name;
        let length = name.len().checked_mul(2)
            .and_then(|bytes| bytes.checked_add(request.ea.len()))
            .ok_or(STATUS_INSUFFICIENT_RESOURCES_LOCAL)?;
        let mut input = Vec::new();
        input.try_reserve_exact(length).map_err(|_| STATUS_INSUFFICIENT_RESOURCES_LOCAL)?;
        for unit in name { input.extend_from_slice(&unit.to_le_bytes()); }
        input.extend_from_slice(&request.ea);
        let file_id = self.file_id.expect("prepared provider CREATE File");
        self.delivery.as_mut().expect("prepared provider CREATE delivery")
            .enter_dispatch().expect("one provider CREATE dispatch");
        trace_nested_pnp_create_stage(self, b"provider-pre-entry");
        let result = dispatch_hosted_file_create_irp_result_exact(
            file_id, self.captured.caller,
            CreateParameters {
                opened_case_sensitive: request.object_attributes & 0x40 == 0,
                desired_access: AccessMask::from_bits_retain(request.desired_access),
                share_access: ShareAccess::from_bits_retain(request.share_access),
                create_options: CreateOptions::from_bits_retain(request.policy.create_options),
                create_disposition: request.disposition,
                file_attributes: request.file_attributes,
                ea_length: request.ea.len() as u32,
                security_length: 0,
                client_qos: 0,
                related_file: self.captured.related_file_id.map(FileId),
                endpoint: Default::default(),
            },
            &input,
        );
        match result {
            Ok((_, _, Some(irp), _)) => {
                self.delivery.as_mut().unwrap().retain_irp(irp)
                    .expect("retained provider CREATE IRP");
            }
            Ok((status, information, None, _)) => {
                self.delivery.as_mut().unwrap().observe_inline_terminal(status as u32, information)
                    .expect("inline provider CREATE terminal");
                self.terminal = Some((status as u32, information));
            }
            Err(status) => {
                self.delivery.as_mut().unwrap()
                    .abort_not_entered(DispatchNotEnteredProof::ProviderNotEntered)
                    .expect("pre-entry provider CREATE rejection");
                self.terminal = Some((status, 0));
            }
        }
        trace_nested_pnp_create_stage(self, b"provider-returned");
        Ok(())
    }

    unsafe fn observe_terminal(&mut self) -> Result<bool, u32> {
        let delivery = self.delivery.as_mut().expect("provider CREATE delivery");
        let Some(irp) = delivery.irp() else { return Ok(true); };
        let Some(terminal) = completed_irp_exact(irp.raw()) else { return Ok(false); };
        if terminal.file_id != self.file_id.expect("provider CREATE File")
            || terminal.requestor_tid != delivery.identity().requestor_tid
            || terminal.major != delivery.identity().major
        {
            panic!("provider CREATE terminal identity mismatch");
        }
        delivery.observe_terminal(CreateTerminal {
            irp: Some(irp), identity: delivery.identity(),
            status: terminal.status, information: terminal.information,
        }).expect("exact provider CREATE terminal");
        self.terminal = Some((terminal.status, terminal.information));
        Ok(true)
    }

    unsafe fn rollback_unpublished(&mut self) -> Result<(), u32> {
        if let Some(publication) = self.publication.as_mut() {
            with_provider_process_manager(|pm| publication.abort(pm))?;
            self.publication = None;
        }
        if let Some(file_id) = self.file_id {
            let committed = self.completion_committed;
            if self.completion_reserved {
                with_file_completion(|completion| {
                    completion.cancel_reserved_file_handle(file_id)
                })?;
                self.completion_reserved = false;
            } else if self.completion_committed {
                release_handle_reference(file_id);
                self.completion_committed = false;
            }
            if !committed {
                abandon_unpublished_hosted_file(file_id)?;
            }
            self.file_id = None;
        }
        Ok(())
    }

    unsafe fn fail_reparse(&mut self, status: u32) -> Result<(), u32> {
        let file = self.file_id.expect("reparsed source File");
        self.rollback_unpublished()?;
        self.delivery.as_mut().expect("reparsed CREATE delivery")
            .rollback_publication(
                PublicationRollbackReceipt::after_exact_retirement(FileId(file), None),
                status,
            ).expect("reparse failure revokes unpublished File");
        self.reply_completion = Some(IoCreateFileReply::Completed {
            status, iosb_status: status, information: 0, handle: 0,
        });
        Ok(())
    }

    unsafe fn advance_reparse(&mut self) -> Result<(), u32> {
        let (status, information) = self.terminal.expect("reparse terminal");
        debug_assert_eq!(status, STATUS_REPARSE_LOCAL);
        if self.reparse_target.is_none() {
            let request = &self.captured.request;
            let remount = asks_for_remount(status, information) && request.root_directory == 0;
            if information != 0 && !remount {
                return self.fail_reparse(STATUS_NOT_SUPPORTED_LOCAL);
            }
            if self.reparse_hops >= MAX_REPARSE_TRAVERSAL {
                return self.fail_reparse(STATUS_UNSUCCESSFUL_LOCAL);
            }
            // After a remount the same name leads to the volume that is on the device now.
            let name = if remount {
                hosted_io_create_file_ingress::copy_name(&request.name)
            } else {
                let file = self.file_id.expect("reparsed source File");
                crate::driver_launch::hosted_reparse_name::capture(file, self.captured.device_id)
            };
            let case_insensitive = !remount || request.object_attributes & 0x40 != 0;
            let target = name.and_then(|absolute_name| {
                let open = hosted_io_create_file_ingress::open_target(
                    &absolute_name, case_insensitive, request.desired_access)?;
                if open.mounting.is_none() {
                    require_file_device_ready_for_dispatch(open.device_id)?;
                }
                Ok(ReparseTarget { open, absolute_name })
            });
            match target {
                Ok(target) => self.reparse_target = Some(target),
                Err(status) => return self.fail_reparse(status),
            }
        }
        let delivery = self.delivery.as_mut().expect("reparsed CREATE delivery");
        if delivery.phase() != Phase::Finished {
            if let Some(irp) = delivery.irp() {
                if !self.backend_ack_entered {
                    delivery.enter_reparse_backend_ack()
                        .expect("IO_REPARSE enters internal backend ACK");
                    self.backend_ack_entered = true;
                }
                // A still-running ACK is retried by the next sweep; its entry is not repeated.
                crate::completion_retry::retried(acknowledge_completed_irp(irp.raw()))?;
                delivery.acknowledge_backend().expect("reparse backend ACK receipt");
                delivery.finish().expect("reparsed hop retired without client Reply");
            } else {
                delivery.finish_inline_reparse()
                    .expect("inline reparse retired without client Reply");
            }
        }
        let file = self.file_id.expect("reparsed source File");
        if self.completion_reserved {
            with_file_completion(|completion| completion.cancel_reserved_file_handle(file))?;
            self.completion_reserved = false;
        }
        abandon_unpublished_hosted_file(file)?;
        self.file_id = None;
        self.lifecycle_reserved = false;
        let target = self.reparse_target.take().expect("retained reparse target");
        self.captured.device_id = target.open.device_id;
        self.captured.mounting = target.open.mounting;
        self.captured.request.name = target.absolute_name;
        self.captured.request.root_directory = 0;
        self.captured.related_file = None;
        self.captured.related_file_id = None;
        self.captured.relative_name = target.open.relative_name;
        self.reparse_hops += 1;
        self.delivery = None;
        self.target = None;
        self.terminal = None;
        self.backend_ack_entered = false;
        Ok(())
    }

    unsafe fn rollback_published(&mut self) -> Result<(), u32> {
        let Some(handle) = self.published_handle else { return Ok(()); };
        let (expected_file, expected_device) = with_provider_process_manager(|pm| {
            pm.lookup_native_routed_file_handle(self.captured.caller, handle, 0)
        })?;
        if Some(expected_file) != self.file_id || expected_device != self.captured.device_id {
            return Err(STATUS_INVALID_HANDLE as u32);
        }
        let (file, device) = with_provider_process_manager(|pm| {
            pm.close_native_routed_file_handle(self.captured.caller, handle)
                .map_err(|error| match error {
                    nt_process::native_handle::NativePsCloseError::Status(status) => status,
                    _ => STATUS_INVALID_HANDLE as u32,
                })
        })?;
        assert_eq!((file, device), (expected_file, expected_device));
        self.published_handle = None;
        release_handle_reference(file);
        self.completion_committed = false;
        self.publication = None;
        self.delivery.as_mut().expect("published provider CREATE delivery")
            .rollback_cancelled_handle(handle)
            .expect("cancelled CREATE handle rollback");
        Ok(())
    }

    unsafe fn cancel_pending(&mut self) {
        if self.cancel_requested { return; }
        let Some(irp) = self.delivery.as_ref().and_then(ProviderCreateDelivery::irp) else {
            return;
        };
        self.cancel_requested = true;
        // The canonical IRP owner retains and retries uncertain cancellation; the CREATE work
        // continues to wait for its exact terminal record before backend acknowledgement.
        let _ = cancel_irp_if_pending(irp.raw());
    }

    unsafe fn finish_cancelled(&mut self) -> Result<bool, u32> {
        if let Some(delivery) = self.delivery.as_mut() {
            if !delivery.cancelled()
                && !matches!(delivery.phase(), Phase::Aborted | Phase::Finished) {
                delivery.cancel().expect("cancelled provider CREATE before Reply");
            }
        }
        if self.published_handle.is_some() {
            self.rollback_published()?;
        } else if self.file_id.is_some() || self.publication.is_some() {
            self.rollback_unpublished()?;
        }
        if !self.stop_acknowledged {
            runtime::acknowledge_retained_service_cancellation(
                self.route, self.dispatch, self.reply, self.token,
            ).map_err(|_| STATUS_INVALID_HANDLE as u32)?;
            self.stop_acknowledged = true;
            if let Some(delivery) = self.delivery.as_mut() {
                if !matches!(delivery.phase(), Phase::Aborted | Phase::Finished) {
                    delivery.acknowledge_stop().expect("sealed provider CREATE stop");
                }
            }
        }
        self.ack_backend()?;
        self.release_actor()?;
        Ok(true)
    }

    unsafe fn release_actor(&mut self) -> Result<(), u32> {
        crate::with_provider_security_managers(|pm, tokens| {
            if let Some(subject) = self.subject.as_mut() {
                subject.release(tokens)?;
                self.subject = None;
            }
            self.actor.release(pm)
        })
    }

    unsafe fn ack_backend(&mut self) -> Result<(), u32> {
        if self.delivery.as_ref().and_then(ProviderCreateDelivery::irp).is_some() {
            trace_nested_pnp_create_stage(self, b"backend-ack-pre-entry");
        }
        let Some(delivery) = self.delivery.as_mut() else { return Ok(()); };
        if delivery.phase() == Phase::Finished { return Ok(()); }
        let Some(irp) = delivery.irp() else {
            if matches!(delivery.phase(), Phase::ReplyAcknowledged | Phase::Terminal)
                && delivery.terminal().is_some()
            {
                delivery.finish().expect("inline provider CREATE retired");
            }
            return Ok(());
        };
        if !self.backend_ack_entered {
            delivery.enter_backend_ack().expect("terminal CREATE backend ACK permission");
            self.backend_ack_entered = true;
        }
        // A still-running ACK is retried by the next sweep; its entry is not repeated.
        crate::completion_retry::retried(acknowledge_completed_irp(irp.raw()))?;
        delivery.acknowledge_backend().expect("CREATE backend ACK receipt");
        delivery.finish().expect("CREATE terminal delivery finished");
        trace_nested_pnp_create_stage(self, b"backend-ack-finished");
        Ok(())
    }

    unsafe fn publish_success(&mut self) -> Result<u64, u32> {
        let file = self.file_id.expect("provider CREATE File");
        let publication = self.publication.as_mut().expect("provider CREATE reservation");
        with_provider_process_manager(|pm| {
            publication.bind(pm, file, self.captured.device_id,
                self.captured.request.desired_access)
        })?;
        with_file_completion(|completion| completion.commit_reserved_file_handle(file))?;
        self.completion_reserved = false;
        self.completion_committed = true;
        let handle = with_provider_process_manager(|pm| publication.publish(pm))?;
        self.published_handle = Some(handle);
        if self.lifecycle_reserved {
            assert!(cancel_hosted_file_lifecycle_reservation(file));
            self.lifecycle_reserved = false;
        }
        let delivery = self.delivery.as_mut().expect("provider CREATE delivery");
        delivery.bind_handle(handle).expect("bound provider CREATE handle");
        delivery.publish_handle(handle).expect("published provider CREATE handle");
        crate::mounted_provider_open_trace::opened(
            self.captured.origin, self.captured.device_id, file, handle,
            delivery.irp().is_some(), &self.captured.relative_name,
        );
        Ok(handle)
    }

    unsafe fn advance(&mut self) -> Result<bool, u32> {
        if self.reply_entered {
            if !runtime::reconcile_retained_service_reply(
                self.route, self.dispatch, self.reply, self.token,
            ).map_err(|_| STATUS_INVALID_HANDLE as u32)? {
                if self.cancelled() {
                    if !self.stop_acknowledged {
                        if let Some(delivery) = self.delivery.as_mut() {
                            if delivery.phase() == Phase::ReplyEntered {
                                delivery.cancel_unacknowledged_reply_after_stop(
                                    StopUnacknowledgedProof::SealedStop,
                                ).expect("sealed unacknowledged CREATE Reply");
                            }
                        }
                        // The state machine owns the exact stop receipt now. Complete the
                        // external wait token once, then retire any handle and backend IRP;
                        // a still-running backend ACK retries without repeating this.
                        runtime::acknowledge_retained_service_cancellation(
                            self.route, self.dispatch, self.reply, self.token,
                        ).map_err(|_| STATUS_INVALID_HANDLE as u32)?;
                        self.stop_acknowledged = true;
                    }
                    return self.finish_cancelled();
                }
                // The entered Reply is uncertain. Never send it again or release its handle.
                return Ok(false);
            }
            if let Some(delivery) = self.delivery.as_mut() {
                if delivery.phase() == Phase::ReplyEntered {
                    delivery.acknowledge_reply().expect("provider CREATE Reply ACK");
                }
            }
            self.ack_backend()?;
            runtime::retire_stopped_acknowledged_retained_service(
                self.route, self.dispatch, self.reply, self.token,
            ).map_err(|_| STATUS_INVALID_HANDLE as u32)?;
            self.release_actor()?;
            return Ok(true);
        }
        if self.delivery.is_none() && self.reply_completion.is_none() {
            if self.cancelled() { return self.finish_cancelled(); }
            if let Some(status) = self.preentry_failure {
                self.rollback_unpublished()?;
                self.reply_completion = Some(IoCreateFileReply::Rejected { status });
                return Ok(false);
            }
            if self.captured.mounting.as_ref().is_some_and(|mounting| !mounting.answered()) {
                return Ok(false);
            }
            if let Err(status) = self.name_target().and_then(|()| self.prepare()) {
                self.preentry_failure = Some(status);
                self.rollback_unpublished()?;
                self.reply_completion = Some(IoCreateFileReply::Rejected { status });
            }
            return Ok(false);
        }
        if self.reply_completion.is_none() {
            let phase = self.delivery.as_ref().expect("provider CREATE delivery").phase();
            if phase == Phase::Prepared {
                if self.cancelled() { return self.finish_cancelled(); }
                if let Some(status) = self.preentry_failure {
                    self.rollback_unpublished()?;
                    self.reply_completion = Some(IoCreateFileReply::Rejected { status });
                    return Ok(false);
                }
                if let Err(status) = self.dispatch_create() {
                    if self.delivery.as_ref().unwrap().phase() == Phase::Prepared {
                        self.preentry_failure = Some(status);
                        self.rollback_unpublished()?;
                        self.reply_completion = Some(IoCreateFileReply::Rejected { status });
                    }
                    // An entered dispatch must retain its exact IRP; a transport error is not a
                    // new negative CREATE result and cannot be retried as a fresh request.
                }
                return Ok(false);
            }
            if phase == Phase::AwaitTerminal {
                if self.cancelled() { self.cancel_pending(); }
                if !self.observe_terminal()? { return Ok(false); }
                trace_nested_pnp_create_stage(self, b"terminal-observed");
            }
            if self.cancelled() { return self.finish_cancelled(); }
            let phase = self.delivery.as_ref().unwrap().phase();
            if matches!(phase, Phase::Finished | Phase::BackendAckEntered)
                && self.reparse_target.is_some() {
                self.advance_reparse()?;
                return Ok(false);
            }
            if phase == Phase::Aborted {
                let status = self.terminal.expect("pre-entry CREATE status").0;
                self.rollback_unpublished()?;
                self.reply_completion = Some(IoCreateFileReply::Rejected { status });
            } else if phase == Phase::Terminal {
                let (status, information) = self.terminal.expect("CREATE terminal");
                if status == STATUS_REPARSE_LOCAL {
                    self.advance_reparse()?;
                } else if (status as i32) < 0 {
                    self.rollback_unpublished()?;
                    self.reply_completion = Some(IoCreateFileReply::Completed {
                        status, iosb_status: status, information, handle: 0,
                    });
                } else {
                    if let Some(publication_status) = self.publication_failure {
                        let file = self.file_id.expect("failed CREATE publication File");
                        self.rollback_unpublished()?;
                        self.delivery.as_mut().expect("failed CREATE delivery")
                            .rollback_publication(
                                PublicationRollbackReceipt::after_exact_retirement(
                                    FileId(file), None,
                                ),
                                publication_status,
                            ).expect("exact failed CREATE publication rollback");
                        self.reply_completion = Some(IoCreateFileReply::Completed {
                            status: publication_status,
                            iosb_status: publication_status,
                            information: 0,
                            handle: 0,
                        });
                        return Ok(false);
                    }
                    match self.publish_success() {
                        Ok(handle) => {
                            self.reply_completion = Some(IoCreateFileReply::Completed {
                                status, iosb_status: status, information, handle,
                            });
                        }
                        Err(publication_status) => {
                            self.publication_failure = Some(publication_status);
                        }
                    }
                }
            }
            return Ok(false);
        }
        if self.cancelled() { return self.finish_cancelled(); }
        let completion = self.reply_completion.expect("prepared CREATE reply");
        if let Some(delivery) = self.delivery.as_mut() {
            if delivery.phase() != Phase::Aborted {
                delivery.enter_reply().expect("terminal provider CREATE Reply");
            }
        }
        self.reply_entered = true;
        trace_nested_pnp_create_stage(self, b"reply-entered");
        // Even on a wrapper error, the physical Reply may have been consumed. The next sweep
        // reconciles its exact acknowledgement bit; it never sends a second Reply.
        let _ = runtime::wake_file_create_service(
            self.route, self.dispatch, self.reply, self.token, completion,
        );
        Ok(false)
    }
}

/// Drive one retained transaction per sweep; nested hosted dispatch may re-enter this function.
unsafe fn redrive_one(nested_ready_only: bool) -> bool {
    let _durable = crate::allocator::enter_durable();
    let count = (&*core::ptr::addr_of!(WORK)).len();
    if count != 0 {
        let start = CURSOR.load(Ordering::Relaxed) as usize % count;
        if let Some((index, mut work)) = (0..count).find_map(|step| {
            let index = (start + step) % count;
            if (&*core::ptr::addr_of!(EXECUTING)).contains(&index) { return None; }
            if nested_ready_only && !(&*core::ptr::addr_of!(WORK))[index]
                .as_ref().is_some_and(|work| work.ready_for_nested_step()) {
                return None;
            }
            (&mut *core::ptr::addr_of_mut!(WORK))[index]
                .take().map(|work| (index, work))
        }) {
            {
                let executing = &mut *core::ptr::addr_of_mut!(EXECUTING);
                if executing.try_reserve(1).is_err() {
                    (&mut *core::ptr::addr_of_mut!(WORK))[index] = Some(work);
                    return false;
                }
                executing.push(index);
            }
            CURSOR.store(index as u64 + 1, Ordering::Relaxed);
            // A selected root-owned CREATE may enter another provider pump before this
            // function returns. Pair a bounded entry and return receipt to distinguish
            // that case from work that was never selected under a held PnP START.
            static NESTED_PNP_CREATE_STEPS: AtomicU64 = AtomicU64::new(0);
            static NESTED_PNP_CREATE_STEPS_LIMIT_REPORTED: AtomicBool = AtomicBool::new(false);
            let active_pnp_start = crate::spawn_hosts::active_pnp_start_receive();
            let trace = active_pnp_start
                && NESTED_PNP_CREATE_STEPS.fetch_update(Ordering::AcqRel, Ordering::Acquire,
                    |used| (used < 32).then_some(used + 1)).is_ok();
            if trace {
                crate::print_str(b"[nested-pnp-create-step] enter index/device/badge/reply/token/lane/generation/epoch/nested=");
                for value in [index as u64, work.captured.device_id, work.route.badge(),
                    work.reply, work.token, work.dispatch.lane().index as u64,
                    work.dispatch.lane().generation, work.dispatch.epoch(),
                    nested_ready_only as u64] {
                    crate::print_str(b"/"); crate::print_u64(value);
                }
                crate::print_str(b"\n");
            } else if active_pnp_start
                && !NESTED_PNP_CREATE_STEPS_LIMIT_REPORTED.swap(true, Ordering::AcqRel)
            {
                crate::print_str(b"[nested-pnp-create-step] trace-limit-exhausted=32\n");
            }
            let outcome = work.advance();
            if trace {
                crate::print_str(b"[nested-pnp-create-step] return index/done/error=");
                for value in [index as u64, matches!(outcome, Ok(true)) as u64,
                    outcome.err().unwrap_or(0) as u64] {
                    crate::print_str(b"/"); crate::print_u64(value);
                }
                crate::print_str(b"\n");
            }
            let done = match outcome {
                Ok(done) => done,
                Err(_) => false,
            };
            if !done { (&mut *core::ptr::addr_of_mut!(WORK))[index] = Some(work); }
            assert_eq!((&mut *core::ptr::addr_of_mut!(EXECUTING)).pop(), Some(index));
            return true;
        }
    }
    false
}

pub(super) unsafe fn redrive() {
    redrive_win32k_capture();
    // The outer service loop must reconcile entered Replies as well as ready
    // provider completions. Nested dispatch cannot retry an uncertain Reply.
    let count = (&*core::ptr::addr_of!(WORK)).len();
    for _ in 0..count.saturating_mul(2) {
        if !redrive_one(false) { break; }
    }
    // Inline provider completions need no new ingress event to advance their retained Reply.
    // A bounded drain also covers a full chain of STATUS_REPARSE name traversals.
    for _ in 0..(MAX_REPARSE_TRAVERSAL as usize * 8) {
        if !nested_work_ready() || !redrive_nested_ready() { break; }
    }
}

pub(super) unsafe fn nested_work_ready() -> bool {
    pending_win32k_ready(crate::monotonic_time_100ns()) ||
        (&*core::ptr::addr_of!(WORK)).iter().enumerate().any(|(index, row)| {
        !(&*core::ptr::addr_of!(EXECUTING)).contains(&index)
            && row.as_ref().is_some_and(|work| work.ready_for_nested_step())
    })
}

pub(super) unsafe fn redrive_nested_ready() -> bool {
    redrive_win32k_capture() || redrive_one(true)
}

pub(super) unsafe fn next_capture_deadline() -> Option<u64> {
    (&*core::ptr::addr_of!(PENDING_WIN32K)).iter().filter_map(|row| row.as_ref())
        .filter(|row| !row.uncertain)
        .map(|row| row.retry_100ns).min()
}

pub(super) unsafe fn capture_wake_due(now: u64) -> u64 {
    u64::from(next_capture_deadline().is_some_and(|deadline| deadline <= now))
}

unsafe fn pending_win32k_ready(now: u64) -> bool {
    (&*core::ptr::addr_of!(PENDING_WIN32K)).iter().enumerate().any(|(index, row)| {
        !(&*core::ptr::addr_of!(PENDING_EXECUTING)).contains(&index)
            && row.as_ref().is_some_and(|row| row.due(now))
    })
}

/// A selected row lives on this stack across decode and CREATE publication; an executing slot
/// cannot be reused by a reentrant provider pump. Only one service token owns both stages.
unsafe fn redrive_win32k_capture() -> bool {
    let _durable = crate::allocator::enter_durable();
    let now = crate::monotonic_time_100ns();
    let selected = (&*core::ptr::addr_of!(PENDING_WIN32K)).iter().enumerate()
        .find_map(|(index, row)| {
            (!(&*core::ptr::addr_of!(PENDING_EXECUTING)).contains(&index)
                && row.as_ref().is_some_and(|row| row.due(now)))
                .then_some(index)
        });
    let Some(index) = selected else { return false };
    if (&mut *core::ptr::addr_of_mut!(PENDING_EXECUTING)).try_reserve(1).is_err() {
        return false;
    }
    (&mut *core::ptr::addr_of_mut!(PENDING_EXECUTING)).push(index);
    let mut row = (&mut *core::ptr::addr_of_mut!(PENDING_WIN32K))[index]
        .take().expect("selected win32k CREATE capture");
    let finished = matches!(row.advance(now), CaptureStep::Finished);
    if !finished { (&mut *core::ptr::addr_of_mut!(PENDING_WIN32K))[index] = Some(row); }
    assert_eq!((&mut *core::ptr::addr_of_mut!(PENDING_EXECUTING)).pop(), Some(index));
    true
}
