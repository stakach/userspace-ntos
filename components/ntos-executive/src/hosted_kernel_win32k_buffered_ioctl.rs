//! Retained win32k METHOD_BUFFERED device controls with exact target ownership.

use super::*;
use crate::spawn_hosts::shared_ingress::owner::runtime;
use crate::spawn_hosts::shared_ingress::owner::runtime::{PhysicalDomain, PhysicalSource};
use nt_io_manager::retained_read_forward::ReadCompletion;
use nt_io_manager::win32k_buffered_ioctl_wire as wire;
use nt_process::native_handle::{NativeHandleCaller, NativeThreadProcessReference};

const FILE_READ_DATA: u32 = 1;
const FILE_WRITE_DATA: u32 = 2;
const FILE_APPEND_DATA: u32 = 4;
const GENERIC_READ: u32 = 0x8000_0000;
const GENERIC_WRITE: u32 = 0x4000_0000;
const GENERIC_ALL: u32 = 0x1000_0000;

type Route = nt_component_suspension::peer_registry::PeerRoute;
type OperationIdentity = (Route, u64, u64);
const CAPTURE_RETRY_100NS: u64 = 1_000_000;

/// Pre-effect owner of the exact component packet and original Call. Admission precedes any
/// provider-pool acquisition; a busy lock changes only the retry deadline.
struct Work {
    route: Route,
    dispatch: nt_component_suspension::LaneDispatchIdentity,
    reply: u64,
    token: u64,
    source: PhysicalSource,
    caller: NativeHandleCaller,
    handle: u64,
    packet: u64,
    length: usize,
    generation: u64,
    phase: CapturePhase,
    retry_100ns: u64,
    uncertain: bool,
}

#[derive(Clone, Copy)]
enum CapturePhase { Capture, ReadyReply(i32), ReplyEntered }

static mut CAPTURES: Vec<Option<Work>> = Vec::new();
static mut CAPTURE_EXECUTING: Vec<usize> = Vec::new();
static CAPTURE_CURSOR: AtomicU64 = AtomicU64::new(0);

enum OutputTarget {
    None,
    Stack(u64),
    Stable(crate::win32k_subsystem::file_ioctl_target::RootIoctlOutputTarget),
}

impl OutputTarget {
    unsafe fn try_address_if_live(&self)
        -> Result<Option<u64>, crate::win32k_subsystem::RootPoolError>
    {
        match self {
            Self::None => Ok(Some(0)),
            Self::Stack(alias) => Ok(Some(*alias)),
            Self::Stable(target) => target.try_is_live()
                .map(|live| live.then(|| target.address())),
        }
    }
}

struct CapturedWork {
    route: Route,
    dispatch: nt_component_suspension::LaneDispatchIdentity,
    reply: u64,
    token: u64,
    source: PhysicalSource,
    handle: u64,
    caller: NativeHandleCaller,
    actor: NativeThreadProcessReference,
    file: super::hosted_file_capture::Capture,
    lease: crate::win32k_subsystem::ProviderPoolPacketLease,
    packet: Vec<u8>,
    code: u32,
    input: Vec<u8>,
    output: Vec<u8>,
    target: OutputTarget,
    output_va: u64,
    iosb_va: u64,
    iosb_alias: u64,
    delivery: nt_io_manager::hosted_kernel_read_delivery::HostedKernelReadDelivery<u64>,
    irp: Option<IrpId>,
    entered: bool,
    reply_entered: bool,
    reply_acked: bool,
    packet_prepared: bool,
    cancel_requested: bool,
    inline_error: bool,
    terminal: Option<(u32, u64)>,
    terminal_captured: bool,
    ack_claimed: bool,
    cancel_ack_claimed: bool,
    /// The claimed IRP ACK answered still running: only the identical ACK is retried.
    ack_retry: bool,
    prior_file_signal: Option<bool>,
    uncertain: bool,
}

static mut WORK: Vec<Option<CapturedWork>> = Vec::new();
static mut EXECUTING: Vec<usize> = Vec::new();
static mut ACTIVE: Vec<OperationIdentity> = Vec::new();
static mut COMPLETED: Vec<OperationIdentity> = Vec::new();
static CURSOR: AtomicU64 = AtomicU64::new(0);

fn wire_status(error: wire::BufferedIoctlWireError) -> i32 {
    match error {
        wire::BufferedIoctlWireError::BufferTooSmall
        | wire::BufferedIoctlWireError::LengthMismatch => STATUS_INVALID_BUFFER_SIZE as i32,
        wire::BufferedIoctlWireError::Malformed => STATUS_INVALID_PARAMETER,
    }
}

fn control_access(granted: u32, code: u32) -> bool {
    let required = nt_io_abi::ioctl::access(code);
    (required & nt_io_abi::ioctl::FILE_READ_ACCESS == 0
        || granted & (FILE_READ_DATA | GENERIC_READ | GENERIC_ALL) != 0)
        && (required & nt_io_abi::ioctl::FILE_WRITE_ACCESS == 0
            || granted & (FILE_WRITE_DATA | FILE_APPEND_DATA | GENERIC_WRITE | GENERIC_ALL) != 0)
}

pub(crate) unsafe fn completion_for_token(
    channel: &crate::spawn_hosts::PumpChannel,
    token: u64,
    handle: u64,
) -> i32 {
    let _durable = crate::allocator::enter_durable();
    if token == 0 {
        return STATUS_INVALID_PARAMETER;
    }
    let Ok(Some(route)) = runtime::channel_route(channel) else {
        return STATUS_INVALID_HANDLE;
    };
    let identity = (route, handle, token);
    if (&*core::ptr::addr_of!(COMPLETED)).contains(&identity) {
        STATUS_SUCCESS
    } else if (&*core::ptr::addr_of!(ACTIVE)).contains(&identity) {
        STATUS_PENDING as i32
    } else {
        STATUS_INVALID_PARAMETER
    }
}

pub(crate) unsafe fn release_token(
    channel: &crate::spawn_hosts::PumpChannel,
    token: u64,
    handle: u64,
) -> i32 {
    let _durable = crate::allocator::enter_durable();
    if token == 0 {
        return STATUS_INVALID_PARAMETER;
    }
    let Ok(Some(route)) = runtime::channel_route(channel) else {
        return STATUS_INVALID_HANDLE;
    };
    let identity = (route, handle, token);
    let Some(index) = (&*core::ptr::addr_of!(COMPLETED))
        .iter()
        .position(|row| *row == identity)
    else {
        return STATUS_INVALID_PARAMETER;
    };
    (&mut *core::ptr::addr_of_mut!(COMPLETED)).swap_remove(index);
    STATUS_SUCCESS
}

pub(crate) unsafe fn submit(
    route: Route,
    dispatch: nt_component_suspension::LaneDispatchIdentity,
    caller: NativeHandleCaller,
    reply: u64,
    source: PhysicalSource,
    packet: u64,
    packet_length: u64,
    handle: u64,
    generation: u64,
) -> Option<i32> {
    let _durable = crate::allocator::enter_durable();
    let Ok(length) = usize::try_from(packet_length) else {
        return Some(STATUS_INVALID_BUFFER_SIZE as i32);
    };
    if length < wire::HEADER_BYTES || length > wire::MAX_PACKET_BYTES
        || packet == 0 || generation == 0
    { return Some(STATUS_INVALID_PARAMETER); }
    let token = match runtime::next_service_wait_token() {
        Ok(token) if token != 0 => token,
        _ => return Some(STATUS_INSUFFICIENT_RESOURCES),
    };
    let slot = (&*core::ptr::addr_of!(CAPTURES)).iter().enumerate()
        .find_map(|(index, row)| (row.is_none()
            && !(&*core::ptr::addr_of!(CAPTURE_EXECUTING)).contains(&index)).then_some(index));
    if slot.is_none() && (&mut *core::ptr::addr_of_mut!(CAPTURES)).try_reserve(1).is_err() {
        return Some(STATUS_INSUFFICIENT_RESOURCES);
    }
    let work = Work {
        route, dispatch, reply, token, source, caller, handle, packet, length, generation,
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
        return Some(STATUS_INSUFFICIENT_RESOURCES);
    }
    None
}

unsafe fn submit_captured(
    route: Route,
    dispatch: nt_component_suspension::LaneDispatchIdentity,
    caller: NativeHandleCaller,
    reply: u64,
    token: u64,
    source: PhysicalSource,
    handle: u64,
    lease: crate::win32k_subsystem::ProviderPoolPacketLease,
    bytes: Vec<u8>,
) -> Result<Option<i32>, crate::win32k_subsystem::RootPoolError> {
    let _durable = crate::allocator::enter_durable();
    let request = match wire::decode_request(&bytes) {
        Ok(request) => request,
        Err(error) => return Ok(Some(wire_status(error))),
    };
    let Some(iosb_alias) =
        crate::win32k_glue::win32k_stack_alias_for_route(route, request.iosb_va, 16)
    else {
        return Ok(Some(STATUS_INVALID_PARAMETER));
    };
    let target = if request.output_capacity == 0 {
        OutputTarget::None
    } else if let Some(alias) = crate::win32k_glue::win32k_stack_alias_for_route(
        route,
        request.output_va,
        u64::from(request.output_capacity),
    ) {
        OutputTarget::Stack(alias)
    } else {
        match crate::win32k_subsystem::file_ioctl_target::try_capture_root_output(
            request.output_va, u64::from(request.output_capacity),
        )? {
            Some(target) => OutputTarget::Stable(target),
            None => return Ok(Some(STATUS_INVALID_PARAMETER)),
        }
    };
    let (file_id, device_id, granted, mut actor) =
        match crate::service_sec_image::with_provider_process_manager(|pm| {
            pm.validate_native_handle_caller(caller)?;
            let (file_id, device_id) = pm.lookup_native_routed_file_handle(caller, handle, 0)?;
            let target = pm.inspect_native_close_target(caller, handle)?;
            if target.object() != (nt_process::HandleObject::RoutedFile { file_id, device_id }) {
                return Err(STATUS_INVALID_HANDLE as u32);
            }
            let granted = target
                .information()
                .granted_access
                .ok_or(STATUS_INVALID_HANDLE as u32)?;
            if !control_access(granted, request.code) {
                return Err(STATUS_ACCESS_DENIED as u32);
            }
            let actor = pm.reference_native_requestor(caller)?;
            Ok((file_id, device_id, granted, actor))
        }) {
            Ok(value) => value,
            Err(status) => return Ok(Some(status as i32)),
        };
    let file = match super::hosted_file_capture::capture(file_id, device_id, granted) {
        Ok(file) => file,
        Err(status) => {
            crate::service_sec_image::with_provider_process_manager(|pm| actor.release(pm))
                .expect("unentered win32k IOCTL actor");
            return Ok(Some(status as i32));
        }
    };
    let mut input = Vec::new();
    if input.try_reserve_exact(request.input.len()).is_err() {
        crate::service_sec_image::with_provider_process_manager(|pm| actor.release(pm))
            .expect("unentered win32k IOCTL actor");
        return Ok(Some(STATUS_INSUFFICIENT_RESOURCES));
    }
    input.extend_from_slice(request.input);
    let mut output = Vec::new();
    if output
        .try_reserve_exact(request.output_capacity as usize)
        .is_err()
    {
        crate::service_sec_image::with_provider_process_manager(|pm| actor.release(pm))
            .expect("unentered win32k IOCTL actor");
        return Ok(Some(STATUS_INSUFFICIENT_RESOURCES));
    }
    output.resize(request.output_capacity as usize, 0);
    let code = request.code;
    let output_capacity = request.output_capacity;
    let output_va = request.output_va;
    let iosb_va = request.iosb_va;
    let slot = (&*core::ptr::addr_of!(WORK))
        .iter()
        .enumerate()
        .find_map(|(index, row)| {
            (row.is_none() && !(&*core::ptr::addr_of!(EXECUTING)).contains(&index)).then_some(index)
        });
    if (slot.is_none()
        && (&mut *core::ptr::addr_of_mut!(WORK))
            .try_reserve(1)
            .is_err())
        || (&mut *core::ptr::addr_of_mut!(ACTIVE))
            .try_reserve(1)
            .is_err()
        || (&mut *core::ptr::addr_of_mut!(COMPLETED))
            .try_reserve(1)
            .is_err()
    {
        crate::service_sec_image::with_provider_process_manager(|pm| actor.release(pm))
            .expect("unentered win32k IOCTL actor");
        return Ok(Some(STATUS_INSUFFICIENT_RESOURCES));
    }
    let work = CapturedWork {
        route,
        dispatch,
        reply,
        token,
        source,
        handle,
        caller,
        actor,
        file,
        lease,
        packet: bytes,
        code,
        input,
        output,
        target,
        output_va,
        iosb_va,
        iosb_alias,
        delivery: nt_io_manager::hosted_kernel_read_delivery::HostedKernelReadDelivery::admit(
            token,
            output_capacity,
        ),
        irp: None,
        entered: false,
        reply_entered: false,
        reply_acked: false,
        packet_prepared: false,
        cancel_requested: false,
        inline_error: false,
        terminal: None,
        terminal_captured: false,
        ack_claimed: false,
        cancel_ack_claimed: false,
        ack_retry: false,
        prior_file_signal: None,
        uncertain: false,
    };
    if let Some(index) = slot {
        (&mut *core::ptr::addr_of_mut!(WORK))[index] = Some(work);
    } else {
        let rows = &mut *core::ptr::addr_of_mut!(WORK);
        rows.push(Some(work));
    }
    (&mut *core::ptr::addr_of_mut!(ACTIVE)).push((route, handle, token));
    Ok(None)
}

enum CaptureStep { Progress, Wait, Finished }

impl Work {
    fn cancelled(&self) -> bool {
        unsafe { runtime::retained_service_cancelled(self.route, self.dispatch, self.reply, self.token) }
    }

    unsafe fn advance(&mut self, now: u64) -> CaptureStep {
        if self.uncertain { return CaptureStep::Wait; }
        if matches!(self.phase, CapturePhase::ReplyEntered) {
            if !matches!(runtime::reconcile_retained_service_reply(
                self.route, self.dispatch, self.reply, self.token,
            ), Ok(true)) { return CaptureStep::Wait; }
            runtime::retire_stopped_acknowledged_retained_service(
                self.route, self.dispatch, self.reply, self.token,
            ).expect("rejected buffered IOCTL Reply retirement");
            return CaptureStep::Finished;
        }
        if self.cancelled() {
            return if runtime::acknowledge_retained_service_cancellation(
                self.route, self.dispatch, self.reply, self.token,
            ).is_ok() { CaptureStep::Finished } else { CaptureStep::Wait };
        }
        match self.phase {
            CapturePhase::Capture => {
                if now < self.retry_100ns { return CaptureStep::Wait; }
                let provider_current = match self.source.domain {
                    PhysicalDomain::Provider { catalog, domain } =>
                        (&*core::ptr::addr_of!(crate::PROVIDER_WAIT_DOMAINS)).identity() == Some(catalog)
                            && crate::win32k_provider_domain_is_current(domain),
                    _ => false,
                };
                if !provider_current
                    || runtime::physical_source(self.route).ok() != Some(self.source)
                    || runtime::dispatch(self.route).ok() != Some(self.dispatch)
                    || runtime::parked_service_wait_identity(self.route, self.dispatch)
                        .ok().flatten() != Some((self.reply, self.token))
                {
                    self.uncertain = true;
                    return CaptureStep::Wait;
                }
                self.phase = match crate::win32k_subsystem::try_capture_root_provider_pool_packet_by_generation(
                    self.packet, self.length, self.generation,
                ) {
                    Ok((lease, bytes)) => match submit_captured(
                        self.route, self.dispatch, self.caller, self.reply, self.token,
                        self.source, self.handle, lease, bytes,
                    ) {
                        Ok(None) => return CaptureStep::Finished,
                        Ok(Some(status)) => CapturePhase::ReadyReply(status),
                        Err(crate::win32k_subsystem::RootPoolError::BusyNoEffect) => {
                            self.retry_100ns = now.saturating_add(CAPTURE_RETRY_100NS);
                            return CaptureStep::Wait;
                        }
                        Err(crate::win32k_subsystem::RootPoolError::InvalidIdentity) =>
                            CapturePhase::ReadyReply(STATUS_INVALID_HANDLE),
                        Err(crate::win32k_subsystem::RootPoolError::InsufficientResources) =>
                            CapturePhase::ReadyReply(STATUS_INSUFFICIENT_RESOURCES),
                        Err(crate::win32k_subsystem::RootPoolError::Indeterminate) => {
                            self.uncertain = true;
                            return CaptureStep::Wait;
                        }
                    },
                    Err(crate::win32k_subsystem::RootPoolError::BusyNoEffect) => {
                        self.retry_100ns = now.saturating_add(CAPTURE_RETRY_100NS);
                        return CaptureStep::Wait;
                    }
                    Err(crate::win32k_subsystem::RootPoolError::InvalidIdentity) =>
                        CapturePhase::ReadyReply(STATUS_INVALID_HANDLE),
                    Err(crate::win32k_subsystem::RootPoolError::InsufficientResources) =>
                        CapturePhase::ReadyReply(STATUS_INSUFFICIENT_RESOURCES),
                    Err(crate::win32k_subsystem::RootPoolError::Indeterminate) => {
                        self.uncertain = true;
                        return CaptureStep::Wait;
                    }
                };
                CaptureStep::Progress
            }
            CapturePhase::ReadyReply(status) => {
                self.phase = CapturePhase::ReplyEntered;
                if runtime::wake_service(self.route, self.dispatch, self.reply, self.token, status)
                    .is_err() && matches!(runtime::retained_service_reply_not_entered(
                        self.route, self.dispatch, self.reply, self.token,
                    ), Ok(true))
                {
                    self.phase = CapturePhase::ReadyReply(status);
                    return CaptureStep::Wait;
                }
                CaptureStep::Progress
            }
            CapturePhase::ReplyEntered => unreachable!(),
        }
    }
}

pub(crate) unsafe fn next_capture_deadline() -> Option<u64> {
    (&*core::ptr::addr_of!(CAPTURES)).iter().filter_map(|row| row.as_ref())
        .filter(|work| !work.uncertain)
        .map(|work| work.retry_100ns)
        .min()
}

pub(crate) unsafe fn capture_wake_due(now: u64) -> u64 {
    u64::from(next_capture_deadline().is_some_and(|deadline| now >= deadline))
}

pub(crate) unsafe fn capture_outstanding() -> bool {
    (&*core::ptr::addr_of!(CAPTURES)).iter().any(Option::is_some)
        || !(&*core::ptr::addr_of!(CAPTURE_EXECUTING)).is_empty()
}

unsafe fn redrive_capture() {
    let _durable = crate::allocator::enter_durable();
    let count = (&*core::ptr::addr_of!(CAPTURES)).len();
    if count == 0 { return; }
    let start = CAPTURE_CURSOR.load(Ordering::Relaxed) as usize % count;
    let Some((index, mut work)) = (0..count).find_map(|step| {
        let index = (start + step) % count;
        if (&*core::ptr::addr_of!(CAPTURE_EXECUTING)).contains(&index) { return None; }
        (&mut *core::ptr::addr_of_mut!(CAPTURES))[index].take().map(|work| (index, work))
    }) else { return; };
    if (&mut *core::ptr::addr_of_mut!(CAPTURE_EXECUTING)).try_reserve(1).is_err() {
        (&mut *core::ptr::addr_of_mut!(CAPTURES))[index] = Some(work);
        return;
    }
    (&mut *core::ptr::addr_of_mut!(CAPTURE_EXECUTING)).push(index);
    CAPTURE_CURSOR.store(index as u64 + 1, Ordering::Relaxed);
    let now = crate::monotonic_time_100ns();
    let mut finished = false;
    for _ in 0..3 {
        match work.advance(now) {
            CaptureStep::Progress => {},
            CaptureStep::Wait => break,
            CaptureStep::Finished => { finished = true; break; }
        }
    }
    if !finished {
        work.retry_100ns = now.saturating_add(CAPTURE_RETRY_100NS);
        (&mut *core::ptr::addr_of_mut!(CAPTURES))[index] = Some(work);
    }
    assert_eq!((&mut *core::ptr::addr_of_mut!(CAPTURE_EXECUTING)).pop(), Some(index));
}

impl CapturedWork {
    unsafe fn source_current(&self, require_parked: bool) -> bool {
        let provider_current = match self.source.domain {
            PhysicalDomain::Provider { catalog, domain } =>
                (&*core::ptr::addr_of!(crate::PROVIDER_WAIT_DOMAINS)).identity() == Some(catalog)
                    && crate::win32k_provider_domain_is_current(domain),
            _ => false,
        };
        provider_current
            && runtime::physical_source(self.route).ok() == Some(self.source)
            && runtime::dispatch(self.route).ok() == Some(self.dispatch)
            && (!require_parked || runtime::parked_service_wait_identity(self.route, self.dispatch)
                .ok().flatten() == Some((self.reply, self.token)))
    }

    fn cancelled(&self) -> bool {
        unsafe {
            runtime::retained_service_cancelled(self.route, self.dispatch, self.reply, self.token)
        }
    }

    unsafe fn release(&mut self, handler: *mut ExecNtHandler) {
        let identity = (self.route, self.handle, self.token);
        let index = (&*core::ptr::addr_of!(ACTIVE))
            .iter()
            .position(|row| *row == identity)
            .expect("active win32k IOCTL identity");
        (&mut *core::ptr::addr_of_mut!(ACTIVE)).swap_remove(index);
        self.actor
            .release(&mut (*handler).pm)
            .expect("win32k IOCTL actor identity");
    }

    unsafe fn finish_cancelled(&mut self, handler: *mut ExecNtHandler) -> bool {
        if self.reply_entered {
            return false;
        }
        if let Some(irp) = self.irp {
            if !self.cancel_requested {
                self.cancel_requested = true;
                let _ = cancel_irp_if_pending(irp.raw());
            }
            if self.cancel_ack_claimed || completed_irp_exact(irp.raw()).is_none() {
                return false;
            }
            self.cancel_ack_claimed = true;
            match crate::completion_retry::step(acknowledge_completed_irp_strict(irp.raw())) {
                nt_hosted_runtime::CompletionStep::Done(()) => {}
                // Still running: no effect is uncertain, and the identical ACK collects it.
                nt_hosted_runtime::CompletionStep::Retry => { self.cancel_ack_claimed = false; return false; }
                nt_hosted_runtime::CompletionStep::Failed(_) => return false,
            }
            self.irp = None;
        }
        if let Some(previous) = self.prior_file_signal {
            (*handler)
                .file_completion
                .set_signaled(self.file.file_id(), previous)
                .expect("restore File event after cancelled IOCTL");
            if previous {
                let mut objects = (*handler).dispatcher_objects(None);
                crate::service_sec_image::provider_wait_select_ready(&mut objects);
            }
        }
        runtime::acknowledge_retained_service_cancellation(
            self.route,
            self.dispatch,
            self.reply,
            self.token,
        )
        .expect("win32k IOCTL cancellation");
        self.release(handler);
        true
    }

    unsafe fn capture_terminal(&mut self, status: u32, information: u64) -> bool {
        let transfer = if nt_io_completion::file_io_status_copies_output(status) {
            nt_io_manager::completion_output_transfer_len(information, self.output.len() as u64)
                as usize
        } else {
            0
        };
        if let Some(irp) = self.irp {
            if transfer != 0 {
                match crate::completion_retry::retried(copy_completed_irp_output_exact(irp.raw(), 0, &mut self.output[..transfer])) {
                    Ok(bytes) if bytes == transfer => {}
                    _ => return false,
                }
            }
        }
        let mut bytes = Vec::new();
        if bytes.try_reserve_exact(transfer).is_err() {
            return false;
        }
        bytes.extend_from_slice(&self.output[..transfer]);
        // The ordering owner measures copied bytes. Device-control Information is distinct:
        // the driver can report a required length larger than the supplied output buffer.
        let completion = ReadCompletion::from_owned(status, transfer as u64, bytes);
        self.delivery
            .capture_terminal(&self.token, completion)
            .expect("submitted win32k IOCTL terminal");
        self.terminal = Some((status, information));
        self.terminal_captured = true;
        true
    }

    unsafe fn publish_pending(&mut self) -> bool {
        if !self.source_current(true) { self.uncertain = true; return false; }
        if !self.packet_prepared {
            if wire::publish_pending(&mut self.packet, self.token).is_err() {
                crate::provider_bugcheck::report(0xc4, [self.token, self.file.file_id(), 0, 0]);
            }
            self.packet_prepared = true;
        }
        match crate::win32k_subsystem::try_publish_root_provider_pool_packet(self.lease, &self.packet) {
            Ok(()) => {},
            Err(crate::win32k_subsystem::RootPoolError::BusyNoEffect) => return false,
            Err(_) => { self.uncertain = true; return false; }
        }
        self.delivery
            .begin_pending_reply(&self.token)
            .expect("pending IOCTL Reply claim");
        self.reply_entered = true;
        let _ = runtime::wake_service(
            self.route,
            self.dispatch,
            self.reply,
            self.token,
            STATUS_PENDING as i32,
        );
        false
    }

    unsafe fn publish_inline_error(&mut self, handler: *mut ExecNtHandler) -> bool {
        if !self.source_current(true) { self.uncertain = true; return false; }
        let (status, information) = self.terminal.expect("inline IOCTL error");
        if !self.packet_prepared {
            if wire::publish_inline_terminal(&mut self.packet, self.token, status, information, &[])
                .is_err()
            {
                crate::provider_bugcheck::report(
                    0xc4,
                    [self.token, self.file.file_id(), status as u64, 0],
                );
            }
            self.packet_prepared = true;
        }
        match crate::win32k_subsystem::try_publish_root_provider_pool_packet(self.lease, &self.packet) {
            Ok(()) => {},
            Err(crate::win32k_subsystem::RootPoolError::BusyNoEffect) => return false,
            Err(_) => { self.uncertain = true; return false; }
        }
        if let Some(previous) = self.prior_file_signal {
            (*handler)
                .file_completion
                .set_signaled(self.file.file_id(), previous)
                .expect("restore File event after inline IOCTL error");
            if previous {
                let mut objects = (*handler).dispatcher_objects(None);
                crate::service_sec_image::provider_wait_select_ready(&mut objects);
            }
        }
        self.reply_entered = true;
        let _ = runtime::wake_service(
            self.route,
            self.dispatch,
            self.reply,
            self.token,
            status as i32,
        );
        false
    }

    unsafe fn advance(&mut self, handler: *mut ExecNtHandler) -> bool {
        if self.uncertain { return false; }
        if !self.entered {
            if self.cancelled() {
                return self.finish_cancelled(handler);
            }
            if !self.source_current(true) { self.uncertain = true; return false; }
            self.entered = true;
            self.delivery
                .submitted(&self.token)
                .expect("admitted win32k IOCTL");
            if let Err(status) = self.actor.validate(&(*handler).pm) {
                self.inline_error = true;
                self.terminal = Some((status, 0));
            } else {
                self.prior_file_signal = Some(
                    (*handler)
                        .file_completion
                        .is_signaled(self.file.file_id())
                        .expect("live win32k IOCTL File event"),
                );
                (*handler)
                    .file_completion
                    .set_signaled(self.file.file_id(), false)
                    .expect("live win32k IOCTL File event");
                match dispatch_hosted_file_irp_result_exact(
                    self.file.file_id(),
                    major::IRP_MJ_DEVICE_CONTROL as u64,
                    u64::from(self.code),
                    self.caller,
                    &self.input,
                    &mut self.output,
                    0,
                ) {
                    Ok((_, _, Some(irp), _)) => self.irp = Some(irp),
                    Ok((status, information, None, _)) => {
                        if !nt_io_completion::file_io_status_publishes_completion(
                            status as u32,
                            true,
                        ) {
                            self.inline_error = true;
                        }
                        self.terminal = Some((status as u32, information));
                    }
                    Err(status) => {
                        self.inline_error = true;
                        self.terminal = Some((status, 0));
                    }
                }
            }
            if self.inline_error {
                let (status, _) = self.terminal.expect("inline IOCTL error");
                self.delivery
                    .returned_inline(
                        &self.token,
                        ReadCompletion::from_owned(status, 0, Vec::new()),
                    )
                    .expect("inline IOCTL error state");
                return self.publish_inline_error(handler);
            }
            self.delivery
                .returned_pending(&self.token)
                .expect("pending win32k IOCTL state");
            return self.publish_pending();
        }
        if !self.reply_entered {
            if self.cancelled() {
                return self.finish_cancelled(handler);
            }
            return if self.inline_error {
                self.publish_inline_error(handler)
            } else {
                self.publish_pending()
            };
        }
        if !self.reply_acked {
            self.reply_acked = runtime::reconcile_retained_service_reply(
                self.route,
                self.dispatch,
                self.reply,
                self.token,
            )
            .expect("win32k IOCTL Reply identity");
            if !self.reply_acked {
                return false;
            }
            if !self.inline_error {
                self.delivery
                    .confirm_pending_reply(&self.token)
                    .expect("acknowledged pending win32k IOCTL Reply");
            }
        }
        if self.inline_error {
            runtime::retire_stopped_acknowledged_retained_service(
                self.route,
                self.dispatch,
                self.reply,
                self.token,
            )
            .expect("inline win32k IOCTL Reply retirement");
            self.release(handler);
            return true;
        }
        if !self.terminal_captured {
            if self.cancelled() && !self.cancel_requested {
                if let Some(irp) = self.irp {
                    self.cancel_requested = true;
                    let _ = cancel_irp_if_pending(irp.raw());
                }
            }
            if let Some(irp) = self.irp {
                let Some(completion) = completed_irp_exact(irp.raw()) else {
                    return false;
                };
                if completion.file_id != self.file.file_id()
                    || completion.requestor_tid
                        != u64::from(self.caller.original_thread().thread_id())
                    || completion.major != major::IRP_MJ_DEVICE_CONTROL
                {
                    panic!("win32k IOCTL terminal identity mismatch");
                }
                if !self.capture_terminal(completion.status, completion.information) {
                    return false;
                }
            } else {
                let (status, information) = self.terminal.expect("inline IOCTL terminal");
                if !self.capture_terminal(status, information) {
                    return false;
                }
            }
        }
        if self.ack_claimed {
            return self.ack_retry && self.acknowledge_and_retire(handler);
        }
        if !self.source_current(false) { self.uncertain = true; return false; }
        // The provider cannot release its pins while this exact token remains active. Recheck
        // non-stack provenance immediately before publication; generation loss never authorizes
        // writing a reused pool allocation or a remapped image.
        if crate::win32k_glue::win32k_stack_alias_for_route(self.route, self.iosb_va, 16)
            != Some(self.iosb_alias)
        {
            self.uncertain = true;
            return false;
        }
        let output_address = match &self.target {
            OutputTarget::Stack(alias) => {
                let Some(live_alias) = crate::win32k_glue::win32k_stack_alias_for_route(
                    self.route,
                    self.output_va,
                    self.output.len() as u64,
                ) else {
                    self.uncertain = true;
                    return false;
                };
                if live_alias != *alias {
                    self.uncertain = true;
                    return false;
                }
                live_alias
            }
            other => {
                match other.try_address_if_live() {
                    Ok(Some(address)) => address,
                    Err(crate::win32k_subsystem::RootPoolError::BusyNoEffect) => return false,
                    Ok(None) | Err(_) => {
                        self.uncertain = true;
                        return false;
                    }
                }
            }
        };
        let bytes = self
            .delivery
            .begin_output(&self.token)
            .expect("win32k IOCTL output claim");
        if !bytes.is_empty() {
            core::ptr::copy_nonoverlapping(bytes.as_ptr(), output_address as *mut u8, bytes.len());
        }
        self.delivery
            .confirm_output(&self.token)
            .expect("win32k IOCTL output publication");
        let (status, _) = self
            .delivery
            .begin_iosb(&self.token)
            .expect("win32k IOCTL IOSB claim");
        let (_, information) = self.terminal.expect("captured win32k IOCTL terminal");
        core::ptr::write_unaligned(self.iosb_alias as *mut u32, status);
        core::ptr::write_unaligned((self.iosb_alias + 8) as *mut u64, information);
        self.delivery
            .confirm_iosb(&self.token)
            .expect("win32k IOCTL IOSB publication");
        self.delivery
            .begin_file_event(&self.token)
            .expect("win32k IOCTL File event claim");
        (*handler)
            .file_completion
            .set_signaled(self.file.file_id(), true)
            .expect("terminal win32k IOCTL File event");
        let mut objects = (*handler).dispatcher_objects(None);
        crate::service_sec_image::provider_wait_select_ready(&mut objects);
        self.delivery
            .confirm_file_event(&self.token)
            .expect("win32k IOCTL File event publication");
        self.delivery
            .begin_irp_ack(&self.token)
            .expect("win32k IOCTL IRP ACK claim");
        self.ack_claimed = true;
        self.acknowledge_and_retire(handler)
    }

    /// ACK the claimed IRP, then retire. A still-running ACK keeps the claim and is retried
    /// alone on a later turn; nothing published before the claim is repeated.
    unsafe fn acknowledge_and_retire(&mut self, handler: *mut ExecNtHandler) -> bool {
        if let Some(irp) = self.irp {
            match crate::completion_retry::step(acknowledge_completed_irp_strict(irp.raw())) {
                nt_hosted_runtime::CompletionStep::Done(()) => self.ack_retry = false,
                nt_hosted_runtime::CompletionStep::Retry => {
                    self.ack_retry = true;
                    return false;
                }
                nt_hosted_runtime::CompletionStep::Failed(_) => {
                    self.ack_retry = false;
                    return false;
                }
            }
            self.irp = None;
        }
        self.delivery
            .confirm_irp_ack(&self.token)
            .expect("win32k IOCTL IRP ACK");
        runtime::retire_stopped_acknowledged_retained_service(
            self.route,
            self.dispatch,
            self.reply,
            self.token,
        )
        .expect("win32k IOCTL Reply retirement");
        (&mut *core::ptr::addr_of_mut!(COMPLETED)).push((self.route, self.handle, self.token));
        self.release(handler);
        true
    }
}

pub(crate) unsafe fn redrive(handler: *mut ExecNtHandler) {
    redrive_capture();
    let _durable = crate::allocator::enter_durable();
    let count = (&*core::ptr::addr_of!(WORK)).len();
    if count == 0 {
        return;
    }
    let start = CURSOR.load(Ordering::Relaxed) as usize % count;
    let Some((index, mut work)) = (0..count).find_map(|step| {
        let index = (start + step) % count;
        if (&*core::ptr::addr_of!(EXECUTING)).contains(&index) {
            return None;
        }
        (&mut *core::ptr::addr_of_mut!(WORK))[index]
            .take()
            .map(|work| (index, work))
    }) else {
        return;
    };
    if (&mut *core::ptr::addr_of_mut!(EXECUTING))
        .try_reserve(1)
        .is_err()
    {
        (&mut *core::ptr::addr_of_mut!(WORK))[index] = Some(work);
        return;
    }
    (&mut *core::ptr::addr_of_mut!(EXECUTING)).push(index);
    CURSOR.store(index as u64 + 1, Ordering::Relaxed);
    let done = work.advance(handler);
    if !done {
        (&mut *core::ptr::addr_of_mut!(WORK))[index] = Some(work);
    }
    assert_eq!(
        (&mut *core::ptr::addr_of_mut!(EXECUTING)).pop(),
        Some(index)
    );
}
