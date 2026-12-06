//! Asynchronous win32k kernel File reads with retained provider-stack delivery.

use super::*;
use crate::spawn_hosts::shared_ingress::owner::runtime;
use crate::spawn_hosts::shared_ingress::owner::runtime::{PhysicalDomain, PhysicalSource};
use nt_io_manager::retained_read_forward::ReadCompletion;
use nt_io_manager::win32k_async_read_wire as wire;
use nt_process::native_handle::{NativeHandleCaller, NativeThreadProcessReference};

const FILE_READ_DATA: u32 = 1;
const GENERIC_READ: u32 = 0x8000_0000;
const GENERIC_ALL: u32 = 0x1000_0000;
const CAPTURE_RETRY_100NS: u64 = 1_000_000;

struct Work {
    route: nt_component_suspension::peer_registry::PeerRoute,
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

struct CapturedWork {
    route: nt_component_suspension::peer_registry::PeerRoute,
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
    parameters: ReadWriteParameters,
    output_alias: u64,
    iosb_alias: u64,
    output: Vec<u8>,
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

static mut CAPTURES: Vec<Option<Work>> = Vec::new();
static mut CAPTURE_EXECUTING: Vec<usize> = Vec::new();
static CAPTURE_CURSOR: AtomicU64 = AtomicU64::new(0);
static mut WORK: Vec<Option<CapturedWork>> = Vec::new();
static mut EXECUTING: Vec<usize> = Vec::new();
// A completed token remains queryable until its provider consumes the exact completion.
type OperationIdentity = (nt_component_suspension::peer_registry::PeerRoute, u64, u64);
static mut ACTIVE: Vec<OperationIdentity> = Vec::new();
static mut COMPLETED: Vec<OperationIdentity> = Vec::new();
static CURSOR: AtomicU64 = AtomicU64::new(0);
static NESTED_READ_TRACE: AtomicU64 = AtomicU64::new(0);
static NESTED_READY_TRACE: AtomicU64 = AtomicU64::new(0);
// RIT asks kbdclass for one KEYBOARD_INPUT_DATA at a time. Keep this diagnostic
// bounded, but do not sample away the records needed to localize a late key.
static INPUT_READ_TRACE: AtomicU64 = AtomicU64::new(0);
// Relative motion can be frequent; retain the first bounded button-transition
// reads so a missing RIT click can be localized after class consumption.
static MOUSE_INPUT_READ_TRACE: AtomicU64 = AtomicU64::new(0);
static MOUSE_READ_BATCH_TRACE: AtomicU64 = AtomicU64::new(0);

fn wire_status(error: wire::AsyncReadWireError) -> i32 {
    match error {
        wire::AsyncReadWireError::BufferTooSmall | wire::AsyncReadWireError::LengthMismatch => {
            STATUS_INVALID_BUFFER_SIZE as i32
        }
        wire::AsyncReadWireError::Malformed => STATUS_INVALID_PARAMETER,
    }
}

/// The service Reply only says that the IRP was accepted. The provider must not release either
/// pinned stack target until this exact operation reports terminal publication and IRP ACK.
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
        return STATUS_SUCCESS;
    }
    if (&*core::ptr::addr_of!(ACTIVE)).contains(&identity) {
        return STATUS_PENDING as i32;
    }
    STATUS_INVALID_PARAMETER
}

/// Drop the root completion receipt after the provider has released both local stack pins.
/// An uncertain reply may be retried: INVALID_PARAMETER is only a valid duplicate to a provider
/// that already observed terminal completion for this exact token and released its pins.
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

/// Admit the original Call before touching the provider pool. A malformed packet is answered
/// through the same retained Reply; Busy leaves the Call and its component pin in place.
pub(crate) unsafe fn submit(
    route: nt_component_suspension::peer_registry::PeerRoute,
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
    if length < wire::HEADER_BYTES || length > wire::HEADER_BYTES + wire::MAX_READ_BYTES as usize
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
    route: nt_component_suspension::peer_registry::PeerRoute,
    dispatch: nt_component_suspension::LaneDispatchIdentity,
    caller: NativeHandleCaller,
    reply: u64,
    token: u64,
    source: PhysicalSource,
    handle: u64,
    lease: crate::win32k_subsystem::ProviderPoolPacketLease,
    bytes: Vec<u8>,
) -> Option<i32> {
    let _durable = crate::allocator::enter_durable();
    let request = match wire::decode_request(&bytes) {
        Ok(request) => request,
        Err(error) => return Some(wire_status(error)),
    };
    let iosb_alias =
        match crate::win32k_glue::win32k_stack_alias_for_route(route, request.iosb_va, 16) {
            Some(alias) => alias,
            None => return Some(STATUS_INVALID_PARAMETER),
        };
    let output_alias = if request.parameters.length == 0 {
        0
    } else {
        match crate::win32k_glue::win32k_stack_alias_for_route(
            route,
            request.output_va,
            u64::from(request.parameters.length),
        ) {
            Some(alias) => alias,
            None => return Some(STATUS_INVALID_PARAMETER),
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
            if granted & (FILE_READ_DATA | GENERIC_READ | GENERIC_ALL) == 0 {
                return Err(STATUS_ACCESS_DENIED as u32);
            }
            let actor = pm.reference_native_requestor(caller)?;
            Ok((file_id, device_id, granted, actor))
        }) {
            Ok(value) => value,
            Err(status) => return Some(status as i32),
        };
    let file = match super::hosted_file_capture::capture(file_id, device_id, granted) {
        Ok(file) => file,
        Err(status) => {
            crate::service_sec_image::with_provider_process_manager(|pm| actor.release(pm))
                .expect("unentered win32k read actor");
            return Some(status as i32);
        }
    };
    let mut output = Vec::new();
    if output
        .try_reserve_exact(request.parameters.length as usize)
        .is_err()
    {
        crate::service_sec_image::with_provider_process_manager(|pm| actor.release(pm))
            .expect("unentered win32k read actor");
        return Some(STATUS_INSUFFICIENT_RESOURCES);
    }
    output.resize(request.parameters.length as usize, 0);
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
        || (&mut *core::ptr::addr_of_mut!(COMPLETED))
            .try_reserve(1)
            .is_err()
        || (&mut *core::ptr::addr_of_mut!(ACTIVE))
            .try_reserve(1)
            .is_err()
    {
        crate::service_sec_image::with_provider_process_manager(|pm| actor.release(pm))
            .expect("unentered win32k read actor");
        return Some(STATUS_INSUFFICIENT_RESOURCES);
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
        parameters: request.parameters,
        output_alias,
        iosb_alias,
        output,
        delivery: nt_io_manager::hosted_kernel_read_delivery::HostedKernelReadDelivery::admit(
            token,
            request.parameters.length,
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
    let trace = SUBMIT_TRACE.fetch_add(1, Ordering::Relaxed) + 1;
    if trace <= 64 || trace.is_power_of_two() {
        // #425: the raw-input thread issued its next read (a new token on the same handle).
        print_str(b"[win32k-async-read] submit sample/handle/token/length=");
        for value in [trace, handle, token, u64::from(request.parameters.length)] {
            print_str(b"/");
            print_hex_u64(value);
        }
        print_str(b"\n");
    }
    None
}

static SUBMIT_TRACE: AtomicU64 = AtomicU64::new(0);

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
            ).expect("rejected async read Reply retirement");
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
                        None => return CaptureStep::Finished,
                        Some(status) => CapturePhase::ReadyReply(status),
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
        .filter(|work| !work.uncertain).map(|work| work.retry_100ns).min()
}

pub(crate) unsafe fn capture_wake_due(now: u64) -> u64 {
    u64::from(next_capture_deadline().is_some_and(|deadline| now >= deadline))
}

pub(crate) unsafe fn capture_outstanding() -> bool {
    (&*core::ptr::addr_of!(CAPTURES)).iter().any(Option::is_some)
        || !(&*core::ptr::addr_of!(CAPTURE_EXECUTING)).is_empty()
}

unsafe fn redrive_capture() -> bool {
    let _durable = crate::allocator::enter_durable();
    let count = (&*core::ptr::addr_of!(CAPTURES)).len();
    if count == 0 { return false; }
    let start = CAPTURE_CURSOR.load(Ordering::Relaxed) as usize % count;
    let Some((index, mut work)) = (0..count).find_map(|step| {
        let index = (start + step) % count;
        if (&*core::ptr::addr_of!(CAPTURE_EXECUTING)).contains(&index) { return None; }
        (&mut *core::ptr::addr_of_mut!(CAPTURES))[index].take().map(|work| (index, work))
    }) else { return false; };
    if (&mut *core::ptr::addr_of_mut!(CAPTURE_EXECUTING)).try_reserve(1).is_err() {
        (&mut *core::ptr::addr_of_mut!(CAPTURES))[index] = Some(work);
        return false;
    }
    (&mut *core::ptr::addr_of_mut!(CAPTURE_EXECUTING)).push(index);
    CAPTURE_CURSOR.store(index as u64 + 1, Ordering::Relaxed);
    let now = crate::monotonic_time_100ns();
    let mut finished = false;
    let mut progressed = false;
    for _ in 0..3 {
        match work.advance(now) {
            CaptureStep::Progress => progressed = true,
            CaptureStep::Wait => break,
            CaptureStep::Finished => { progressed = true; finished = true; break; }
        }
    }
    if !finished {
        work.retry_100ns = now.saturating_add(CAPTURE_RETRY_100NS);
        (&mut *core::ptr::addr_of_mut!(CAPTURES))[index] = Some(work);
    }
    assert_eq!((&mut *core::ptr::addr_of_mut!(CAPTURE_EXECUTING)).pop(), Some(index));
    progressed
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

    unsafe fn ready_for_nested_step(&self) -> bool {
        if self.uncertain { return false; }
        if !self.entered {
            return false;
        }
        if !self.reply_entered {
            return true;
        }
        if !self.reply_acked {
            return runtime::retained_service_reply_acknowledged(
                self.route, self.dispatch, self.reply, self.token,
            ).unwrap_or(false);
        }
        if self.inline_error {
            return true;
        }
        if self.ack_retry {
            return true;
        }
        if self.ack_claimed || self.cancel_ack_claimed {
            return false;
        }
        if self.terminal_captured {
            return true;
        }
        self.irp
            .is_some_and(|irp| nested_file_irp_completion_ready_exact(irp.raw()))
            || self.terminal.is_some()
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
            .expect("active win32k read identity");
        (&mut *core::ptr::addr_of_mut!(ACTIVE)).swap_remove(index);
        self.actor
            .release(&mut (*handler).pm)
            .expect("win32k read actor identity");
    }

    unsafe fn finish_cancelled(&mut self, handler: *mut ExecNtHandler) -> bool {
        // Once an early Reply was attempted, cancellation alone cannot prove that the provider
        // did not observe STATUS_PENDING. Keep the stack-target owner until exact delivery.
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
            match crate::completion_retry::step(acknowledge_completed_irp(irp.raw())) {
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
                .expect("restore File event after cancelled read");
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
        .expect("win32k read cancellation");
        self.release(handler);
        true
    }

    unsafe fn capture_terminal(&mut self, status: u32, information: u64) -> bool {
        let (status, information) = if information > self.output.len() as u64 {
            (nt_fs::STATUS_DATA_ERROR, 0)
        } else {
            (status, information)
        };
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
        // Information may be nonzero for a warning, but this owner only exposes bytes actually
        // copied from the exact IRP. An impossible status/information pair is a data error.
        let (status, information) = if transfer as u64 != information {
            (nt_fs::STATUS_DATA_ERROR, 0)
        } else {
            (status, information)
        };
        let mut bytes = Vec::new();
        if bytes.try_reserve_exact(transfer).is_err() {
            return false;
        }
        bytes.extend_from_slice(&self.output[..transfer]);
        let completion = ReadCompletion::from_owned(status, information, bytes);
        self.delivery
            .capture_terminal(&self.token, completion)
            .expect("submitted win32k read terminal");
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
            .expect("pending read Reply claim");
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
        let (status, _) = self.terminal.expect("inline read error");
        if !self.packet_prepared {
            if wire::publish_inline_terminal(&mut self.packet, self.token, status, &[]).is_err() {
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
                .expect("restore File event after inline read error");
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
                .expect("admitted win32k read");
            if let Err(status) = self.actor.validate(&(*handler).pm) {
                self.inline_error = true;
                self.terminal = Some((status, 0));
            } else {
                self.prior_file_signal = Some(
                    (*handler)
                        .file_completion
                        .is_signaled(self.file.file_id())
                        .expect("live win32k read File event"),
                );
                (*handler)
                    .file_completion
                    .set_signaled(self.file.file_id(), false)
                    .expect("live win32k read File event");
                match dispatch_hosted_file_read_write_irp_result_exact(
                    self.file.file_id(),
                    major::IRP_MJ_READ,
                    self.caller,
                    self.parameters,
                    &[],
                    &mut self.output,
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
                let (status, _) = self.terminal.expect("inline read error");
                self.delivery
                    .returned_inline(
                        &self.token,
                        ReadCompletion::from_owned(status, 0, Vec::new()),
                    )
                    .expect("inline read error state");
                return self.publish_inline_error(handler);
            }
            self.delivery
                .returned_pending(&self.token)
                .expect("pending win32k read state");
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
        if self.reply_entered && !self.reply_acked {
            self.reply_acked = runtime::reconcile_retained_service_reply(
                self.route,
                self.dispatch,
                self.reply,
                self.token,
            )
            .expect("win32k read Reply identity");
            if !self.reply_acked {
                // A cancelled route does not prove whether the early Reply was delivered.
                return false;
            }
            if !self.inline_error {
                self.delivery
                    .confirm_pending_reply(&self.token)
                    .expect("acknowledged pending win32k read Reply");
            }
        }
        if self.inline_error {
            runtime::retire_stopped_acknowledged_retained_service(
                self.route,
                self.dispatch,
                self.reply,
                self.token,
            )
            .expect("inline win32k read Reply retirement");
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
                    || completion.major != major::IRP_MJ_READ
                {
                    panic!("win32k read terminal identity mismatch");
                }
                if !self.capture_terminal(completion.status, completion.information) {
                    return false;
                }
            } else {
                let (status, information) = self.terminal.expect("inline read terminal");
                if !self.capture_terminal(status, information) {
                    return false;
                }
            }
        }
        // `acknowledge_completed_irp` may have had an uncertain native effect. A claimed ACK is
        // never replayed, nor are the already published stack bytes or File event.
        if self.ack_claimed {
            return self.ack_retry && self.acknowledge_and_retire(handler);
        }
        if !self.source_current(false) { self.uncertain = true; return false; }
        let bytes = self
            .delivery
            .begin_output(&self.token)
            .expect("win32k read output claim");
        let delivered_len = bytes.len();
        let input_record = if bytes.len() == 12 {
            Some((u16::from_le_bytes([bytes[2], bytes[3]]),
                  u16::from_le_bytes([bytes[4], bytes[5]])))
        } else {
            None
        };
        if !bytes.is_empty() {
            core::ptr::copy_nonoverlapping(
                bytes.as_ptr(),
                self.output_alias as *mut u8,
                bytes.len(),
            );
        }
        self.delivery
            .confirm_output(&self.token)
            .expect("win32k read output publication");
        // A class callback's consumed count does not prove that RIT read the same records or
        // identify the USER queue. This is a shape-only receipt after the exact retained File,
        // IRP requestor, source and output publication checks; it changes no read effect.
        if crate::boot_progress_sealed() {
            if let Some(summary) = nt_io_abi::mouse_input::mouse_input_summary(
                &self.output[..delivered_len],
            ) {
                let sequence = MOUSE_READ_BATCH_TRACE.fetch_add(1, Ordering::Relaxed) + 1;
                if sequence <= 512 || sequence.is_power_of_two() {
                    let source = {
                        let io = io_manager_mut();
                        io.file(FileId(self.file.file_id()))
                            .filter(|file| {
                                file.device_id.raw() == self.file.device_id()
                                    && file.driver_context.unwrap_or(0) == self.file.fs_context()
                            })
                            .and_then(|file| io.device(file.device_id))
                            .filter(|device| !device.delete_pending)
                            .map(|device| (device.driver_id.raw(), device.name.is_some()))
                    };
                    let owner = self.caller.original_thread();
                    print_str(b"[win32k-mouse-batch-shape] sequence/token/file/device/driver/source-known/named/pid/tid/tgen/effective-pid/records/moving/left/first-x/first-y/last-x/last-y=");
                    for value in [
                        sequence,
                        self.token,
                        self.file.file_id(),
                        self.file.device_id(),
                        source.map_or(0, |(driver, _)| driver),
                        u64::from(source.is_some()),
                        u64::from(source.is_some_and(|(_, named)| named)),
                        u64::from(owner.process_id()),
                        u64::from(owner.thread_id()),
                        owner.generation(),
                        u64::from(self.caller.effective_process()),
                        summary.records as u64,
                        summary.moving as u64,
                        summary.left_button_transitions as u64,
                        summary.first_motion.map_or(0, |(x, _)| x as u32 as u64),
                        summary.first_motion.map_or(0, |(_, y)| y as u32 as u64),
                        summary.last_motion.map_or(0, |(x, _)| x as u32 as u64),
                        summary.last_motion.map_or(0, |(_, y)| y as u32 as u64),
                    ] {
                        print_str(b"/");
                        print_hex_u64(value);
                    }
                    print_str(b"\n");
                }
            }
        }
        // capture_terminal copied these exact source bytes into the retained completion.
        // The source remains owned until retirement, so inspect every 24-byte input
        // record only after the output copy is confirmed. Retain the exact File and
        // Device identities: the layout alone does not identify the source driver.
        let mut mouse_trace = false;
        if let Some(records) = nt_io_abi::mouse_input::mouse_button_transitions(
            &self.output[..delivered_len],
        ) {
            for record in records {
                let sequence = MOUSE_INPUT_READ_TRACE.fetch_add(1, Ordering::Relaxed);
                if sequence >= 512 {
                    break;
                }
                mouse_trace = true;
                print_str(b"[win32k-mouse-read] sequence=");
                print_u64(sequence + 1);
                print_str(b" token=");
                print_u64(self.token);
                print_str(b" file=");
                print_u64(self.file.file_id());
                print_str(b" device=");
                print_u64(self.file.device_id());
                print_str(b" index=");
                print_u64(record.record_index as u64);
                print_str(b" count=");
                print_u64(record.record_count as u64);
                print_str(b" flags=");
                print_hex(record.flags as u32);
                print_str(b" buttons=");
                print_hex(record.buttons as u32);
                print_str(b"\n");
            }
        }
        let input_trace = input_record.and_then(|(code, flags)| {
            let sequence = INPUT_READ_TRACE.fetch_add(1, Ordering::Relaxed);
            (sequence < 512).then_some((sequence + 1, code, flags))
        });
        if let Some((sequence, code, flags)) = input_trace {
            print_str(b"[win32k-input-read] sequence=");
            print_u64(sequence);
            print_str(b" token=");
            print_u64(self.token);
            print_str(b" file=");
            print_u64(self.file.file_id());
            print_str(b" code=");
            print_hex(code as u32);
            print_str(b" flags=");
            print_hex(flags as u32);
            print_str(b"\n");
        }
        let (status, information) = self
            .delivery
            .begin_iosb(&self.token)
            .expect("win32k read IOSB claim");
        core::ptr::write_unaligned(self.iosb_alias as *mut u32, status);
        core::ptr::write_unaligned((self.iosb_alias + 8) as *mut u64, information);
        self.delivery
            .confirm_iosb(&self.token)
            .expect("win32k read IOSB publication");
        self.delivery
            .begin_file_event(&self.token)
            .expect("win32k read File event claim");
        (*handler)
            .file_completion
            .set_signaled(self.file.file_id(), true)
            .expect("terminal win32k read File event");
        let trace = NESTED_READ_TRACE.fetch_add(1, Ordering::Relaxed);
        if trace < 64 {
            print_str(b"[win32k-async-read] file-event token=");
            print_u64(self.token);
            print_str(b" irp=");
            print_u64(self.irp.map_or(0, |irp| irp.raw()));
            print_str(b" status=");
            print_u64(status as u64);
            print_str(b" information=");
            print_u64(information);
            print_str(b"\n");
        }
        let mut objects = (*handler).dispatcher_objects(None);
        let selected = crate::service_sec_image::provider_wait_select_ready(&mut objects);
        if input_trace.is_some() {
            print_str(b"[win32k-input-read] file-event token=");
            print_u64(self.token);
            print_str(b" waits=");
            print_u64(selected);
            print_str(b"\n");
        }
        if mouse_trace {
            print_str(b"[win32k-mouse-read] file-event token=");
            print_u64(self.token);
            print_str(b" waits=");
            print_u64(selected);
            print_str(b"\n");
        }
        if trace < 64 {
            // #425: whether the File event's completion released a parked reader.
            print_str(b"[win32k-async-read] file-event-selected token=");
            print_u64(self.token);
            print_str(b" waits=");
            print_u64(selected);
            print_str(b"\n");
        }
        self.delivery
            .confirm_file_event(&self.token)
            .expect("win32k read File event publication");
        self.delivery
            .begin_irp_ack(&self.token)
            .expect("win32k read IRP ACK claim");
        self.ack_claimed = true;
        self.acknowledge_and_retire(handler)
    }

    /// ACK the claimed IRP, then retire. A still-running ACK keeps the claim and is retried
    /// alone on a later turn; nothing published before the claim is repeated.
    unsafe fn acknowledge_and_retire(&mut self, handler: *mut ExecNtHandler) -> bool {
        if let Some(irp) = self.irp {
            match crate::completion_retry::step(acknowledge_completed_irp(irp.raw())) {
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
            .expect("win32k read IRP ACK");
        runtime::retire_stopped_acknowledged_retained_service(
            self.route,
            self.dispatch,
            self.reply,
            self.token,
        )
        .expect("win32k read Reply retirement");
        (&mut *core::ptr::addr_of_mut!(COMPLETED)).push((self.route, self.handle, self.token));
        self.release(handler);
        true
    }
}

unsafe fn redrive_one(handler: *mut ExecNtHandler, nested_ready_only: bool) -> bool {
    let _durable = crate::allocator::enter_durable();
    let count = (&*core::ptr::addr_of!(WORK)).len();
    if count == 0 {
        return false;
    }
    let start = CURSOR.load(Ordering::Relaxed) as usize % count;
    let Some((index, mut work)) = (0..count).find_map(|step| {
        let index = (start + step) % count;
        if (&*core::ptr::addr_of!(EXECUTING)).contains(&index) {
            return None;
        }
        if nested_ready_only && !(&*core::ptr::addr_of!(WORK))[index]
            .as_ref().is_some_and(|work| work.ready_for_nested_step())
        {
            return None;
        }
        (&mut *core::ptr::addr_of_mut!(WORK))[index]
            .take()
            .map(|work| (index, work))
    }) else {
        return false;
    };
    if (&mut *core::ptr::addr_of_mut!(EXECUTING))
        .try_reserve(1)
        .is_err()
    {
        (&mut *core::ptr::addr_of_mut!(WORK))[index] = Some(work);
        return false;
    }
    (&mut *core::ptr::addr_of_mut!(EXECUTING)).push(index);
    CURSOR.store(index as u64 + 1, Ordering::Relaxed);
    let before = (
        work.entered, work.reply_entered, work.reply_acked, work.irp,
        work.terminal, work.terminal_captured, work.ack_claimed,
        work.cancel_ack_claimed,
    );
    let done = work.advance(handler);
    let progressed = done || before != (
        work.entered, work.reply_entered, work.reply_acked, work.irp,
        work.terminal, work.terminal_captured, work.ack_claimed,
        work.cancel_ack_claimed,
    );
    if !done {
        (&mut *core::ptr::addr_of_mut!(WORK))[index] = Some(work);
    }
    assert_eq!(
        (&mut *core::ptr::addr_of_mut!(EXECUTING)).pop(),
        Some(index)
    );
    progressed
}

pub(crate) unsafe fn redrive(handler: *mut ExecNtHandler) {
    let _ = redrive_capture();
    let _ = redrive_one(handler, false);
}

pub(super) unsafe fn nested_work_ready() -> bool {
    if next_capture_deadline().is_some_and(|deadline| crate::monotonic_time_100ns() >= deadline) {
        return true;
    }
    (&*core::ptr::addr_of!(WORK)).iter().enumerate().any(|(index, row)| {
        !(&*core::ptr::addr_of!(EXECUTING)).contains(&index)
            && row.as_ref().is_some_and(|work| work.ready_for_nested_step())
    })
}

pub(super) unsafe fn redrive_nested_ready(handler: *mut ExecNtHandler) -> bool {
    if redrive_capture() { return true; }
    let trace = NESTED_READY_TRACE.fetch_add(1, Ordering::Relaxed);
    if trace < 8 {
        print_str(b"[win32k-async-read] nested-ready\n");
    }
    redrive_one(handler, true)
}
