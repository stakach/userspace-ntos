//! Driver File reads and information/directory queries on an authenticated routed File.

use nt_hosted_runtime::CompletionStep;
use super::*;
use crate::spawn_hosts::shared_ingress::owner::runtime;
use nt_io_manager::file_directory_query_wire as directory_wire;
use nt_io_manager::file_read_query_wire::{
    self as wire, FileReadQueryRequest, FileReadQueryWireError,
};
use nt_process::native_handle::{NativeHandleCaller, NativeThreadProcessReference};

const STATUS_NOT_SUPPORTED_LOCAL: i32 = 0xc000_00bbu32 as i32;
const STATUS_INVALID_INFO_CLASS_LOCAL: i32 = 0xc000_0003u32 as i32;
const STATUS_INFO_LENGTH_MISMATCH_LOCAL: i32 = 0xc000_0004u32 as i32;
const FILE_READ_DATA: u32 = 0x0000_0001;
const GENERIC_READ: u32 = 0x8000_0000;
const GENERIC_ALL: u32 = 0x1000_0000;

const COMPLETED_OFF: u64 = 24;
const CAPTURE_RETRY_100NS: u64 = 1_000_000;

fn wire_status(error: FileReadQueryWireError) -> u32 {
    match error {
        FileReadQueryWireError::InvalidClass => STATUS_INVALID_INFO_CLASS_LOCAL as u32,
        FileReadQueryWireError::LengthMismatch => STATUS_INFO_LENGTH_MISMATCH_LOCAL as u32,
        FileReadQueryWireError::BufferTooSmall => STATUS_INVALID_BUFFER_SIZE as u32,
        FileReadQueryWireError::Malformed => STATUS_INVALID_PARAMETER as u32,
    }
}

enum Operation {
    Read(ReadWriteParameters),
    Query(u32),
    Directory {
        parameters: nt_io_manager::DirectoryQueryParameters,
        flags: StackFlags,
    },
}

impl Operation {
    fn major(&self) -> u8 {
        match self {
            Self::Read(_) => major::IRP_MJ_READ,
            Self::Query(_) => major::IRP_MJ_QUERY_INFORMATION,
            Self::Directory { .. } => major::IRP_MJ_DIRECTORY_CONTROL,
        }
    }
}

struct Work {
    route: nt_component_suspension::peer_registry::PeerRoute,
    dispatch: nt_component_suspension::LaneDispatchIdentity,
    reply: u64,
    token: u64,
    caller: NativeHandleCaller,
    handle: u64,
    actor: NativeThreadProcessReference,
    file: super::hosted_file_capture::Capture,
    source: PacketSource,
    physical_source: Option<runtime::PhysicalSource>,
    packet: u64,
    packet_length: u64,
    generation: u64,
    operation: Operation,
    output: Vec<u8>,
    entered: bool,
    pending_irp: Option<IrpId>,
    terminal: Option<(u32, u64)>,
    terminal_inline: bool,
    terminal_prepared: bool,
    retry_100ns: u64,
    uncertain: bool,
    prior_file_signal: Option<bool>,
    cancel_requested: bool,
    reply_entered: bool,
    delivery_required: bool,
    delivery_effect_entered: bool,
    delivery_acked: bool,
}

#[derive(Clone, Copy)]
struct RetainedOrigin {
    route: nt_component_suspension::peer_registry::PeerRoute,
    dispatch: nt_component_suspension::LaneDispatchIdentity,
    reply: u64,
    token: u64,
    source: runtime::PhysicalSource,
}

struct CaptureWork {
    owner: RetainedOrigin,
    caller: NativeHandleCaller,
    packet: u64,
    length: usize,
    generation: u64,
    handle: u64,
    expected_file: u64,
    phase: CapturePhase,
    retry_100ns: u64,
    uncertain: bool,
}

#[derive(Clone, Copy)]
enum CapturePhase { Capture, ReadyReply(i32), ReplyEntered }

enum PacketSource {
    Fsd {
        instance: DriverInstance,
        domain: nt_io_manager::HostedTransportIdentity,
        channel: crate::spawn_hosts::PumpChannel,
    },
    Win32k {
        lease: crate::win32k_subsystem::ProviderPoolPacketLease,
        packet: Vec<u8>,
    },
}

static mut WORK: Vec<Option<Work>> = Vec::new();
static mut EXECUTING: Vec<usize> = Vec::new();
static CURSOR: AtomicU64 = AtomicU64::new(0);
static mut CAPTURES: Vec<Option<CaptureWork>> = Vec::new();
static mut CAPTURE_EXECUTING: Vec<usize> = Vec::new();
static CAPTURE_CURSOR: AtomicU64 = AtomicU64::new(0);

fn capture_packet(
    instance: DriverInstance,
    packet: u64,
    packet_length: u64,
) -> Result<(Operation, Vec<u8>), u32> {
    let total = usize::try_from(packet_length).map_err(|_| STATUS_INVALID_BUFFER_SIZE as u32)?;
    if total < wire::HEADER_BYTES || packet_length >= FSD_POOL_FRAMES * 0x1000 {
        return Err(STATUS_INVALID_BUFFER_SIZE as u32);
    }
    let exec =
        unsafe { hosted_instance_pool_allocation_exec_if_live(instance, packet, packet_length) }
            .ok_or(STATUS_INVALID_PARAMETER as u32)?;
    parse_packet(unsafe { core::slice::from_raw_parts(exec as *const u8, total) })
}

fn parse_packet(packet: &[u8]) -> Result<(Operation, Vec<u8>), u32> {
    let request = wire::decode_request(packet).map_err(wire_status)?;
    let operation = match request {
        FileReadQueryRequest::Read(parameters) => Operation::Read(parameters),
        FileReadQueryRequest::Query { class, .. } => Operation::Query(class),
    };
    let length = request.output_len() as usize;
    let mut output = Vec::new();
    output
        .try_reserve_exact(length)
        .map_err(|_| STATUS_INSUFFICIENT_RESOURCES as u32)?;
    output.resize(length, 0);
    Ok((operation, output))
}

fn parse_win32k_packet(packet: &[u8]) -> Result<(Operation, Vec<u8>), u32> {
    if packet.len() < 4 {
        return Err(STATUS_INVALID_BUFFER_SIZE);
    }
    if u32::from_le_bytes(packet[..4].try_into().unwrap()) != directory_wire::KIND_DIRECTORY {
        return parse_packet(packet);
    }
    let request = directory_wire::decode_request(packet).map_err(|error| match error {
        directory_wire::DirectoryQueryWireError::InvalidClass => {
            STATUS_INVALID_INFO_CLASS_LOCAL as u32
        }
        directory_wire::DirectoryQueryWireError::LengthMismatch => {
            STATUS_INFO_LENGTH_MISMATCH_LOCAL as u32
        }
        directory_wire::DirectoryQueryWireError::BufferTooSmall => STATUS_INVALID_BUFFER_SIZE,
        directory_wire::DirectoryQueryWireError::Malformed => STATUS_INVALID_PARAMETER as u32,
    })?;
    let pattern = if let Some(encoded) = request.pattern {
        let mut units = Vec::new();
        units
            .try_reserve_exact(encoded.len())
            .map_err(|_| STATUS_INSUFFICIENT_RESOURCES as u32)?;
        for index in 0..encoded.len() {
            units.push(encoded.unit(index).ok_or(STATUS_INVALID_PARAMETER as u32)?);
        }
        Some(nt_types::UnicodeString::from_owned_units(units))
    } else {
        None
    };
    let mut flags = StackFlags::empty();
    if request.restart_scan {
        flags |= StackFlags::RESTART_SCAN;
    }
    if request.return_single_entry {
        flags |= StackFlags::RETURN_SINGLE_ENTRY;
    }
    let mut output = Vec::new();
    output
        .try_reserve_exact(request.output_len as usize)
        .map_err(|_| STATUS_INSUFFICIENT_RESOURCES as u32)?;
    output.resize(request.output_len as usize, 0);
    Ok((
        Operation::Directory {
            parameters: nt_io_manager::DirectoryQueryParameters {
                length: request.output_len,
                information_class: nt_fs::FILE_DIRECTORY_INFORMATION,
                file_index: 0,
                pattern,
            },
            flags,
        },
        output,
    ))
}

pub(crate) unsafe fn submit(
    channel: &crate::spawn_hosts::PumpChannel,
    packet: u64,
    packet_length: u64,
    handle: u64,
    active_reply_cap: u64,
) -> Option<i32> {
    let _durable = crate::allocator::enter_durable();
    let (_, instance) = match instance_for_pump_channel(channel, active_reply_cap) {
        Some(instance) => instance,
        None => return Some(STATUS_ACCESS_DENIED),
    };
    let caller = match crate::provider_registry_caller::resolve(channel) {
        Ok(caller) => caller,
        Err(status) => return Some(status as i32),
    };
    let (operation, output) = match capture_packet(instance, packet, packet_length) {
        Ok(packet) => packet,
        Err(status) => return Some(status as i32),
    };
    let source = PacketSource::Fsd {
        instance,
        domain: nt_io_manager::HostedTransportIdentity {
            domain: channel
                .physical_domain
                .expect("authenticated hosted File I/O domain"),
            endpoint: channel.fault_ep,
            vspace: channel.pml4,
            shared: channel.shared_va,
        },
        channel: *channel,
    };
    submit_captured(
        Some(channel),
        packet,
        packet_length,
        handle,
        0,
        caller,
        operation,
        output,
        source,
        None,
        0,
    )
}

pub(crate) unsafe fn submit_win32k(
    route: nt_component_suspension::peer_registry::PeerRoute,
    dispatch: nt_component_suspension::LaneDispatchIdentity,
    caller: NativeHandleCaller,
    reply: u64,
    source: runtime::PhysicalSource,
    packet: u64,
    packet_length: u64,
    handle: u64,
    expected_file: u64,
    generation: u64,
) -> Option<i32> {
    let _durable = crate::allocator::enter_durable();
    let Ok(length) = usize::try_from(packet_length) else {
        return Some(STATUS_INVALID_BUFFER_SIZE as i32);
    };
    if packet == 0 || generation == 0 || length < wire::HEADER_BYTES
        || packet_length >= crate::win32k_subsystem::WIN32K_POOL_FRAMES * 0x1000
    { return Some(STATUS_INVALID_PARAMETER) }
    let token = match runtime::next_service_wait_token() {
        Ok(token) if token != 0 => token,
        _ => return Some(STATUS_INSUFFICIENT_RESOURCES),
    };
    let slot = (&*core::ptr::addr_of!(CAPTURES)).iter().enumerate().find_map(|(index, row)|
        (row.is_none() && !(&*core::ptr::addr_of!(CAPTURE_EXECUTING)).contains(&index))
            .then_some(index));
    if slot.is_none() && (&mut *core::ptr::addr_of_mut!(CAPTURES)).try_reserve(1).is_err() {
        return Some(STATUS_INSUFFICIENT_RESOURCES);
    }
    let work = CaptureWork {
        owner: RetainedOrigin { route, dispatch, reply, token, source }, caller,
        packet, length, generation, handle, expected_file,
        phase: CapturePhase::Capture, retry_100ns: crate::monotonic_time_100ns(),
        uncertain: false,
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
    channel: Option<&crate::spawn_hosts::PumpChannel>,
    packet: u64,
    packet_length: u64,
    handle: u64,
    expected_file: u64,
    caller: NativeHandleCaller,
    operation: Operation,
    output: Vec<u8>,
    source: PacketSource,
    retained: Option<RetainedOrigin>,
    generation: u64,
) -> Option<i32> {
    let route = match retained.map(|owner| owner.route).or_else(||
        channel.and_then(|channel| runtime::channel_route(channel).ok().flatten())) {
        Some(route) => route,
        None => return Some(STATUS_INVALID_HANDLE),
    };
    let dispatch = match retained.map(|owner| owner.dispatch).or_else(||
        runtime::dispatch(route).ok()) {
        Some(dispatch) => dispatch,
        None => return Some(STATUS_INVALID_HANDLE),
    };
    let reply = match retained.map(|owner| owner.reply).or_else(||
        runtime::current_reply(route).ok()) {
        Some(reply) => reply,
        None => return Some(STATUS_INVALID_HANDLE),
    };
    let (file_id, device_id, granted, mut actor) =
        match crate::service_sec_image::with_provider_process_manager(|pm| {
            pm.validate_native_handle_caller(caller)?;
            let (file_id, device_id) = pm.lookup_native_routed_file_handle(caller, handle, 0)?;
            if expected_file != 0 && file_id != expected_file {
                return Err(STATUS_INVALID_HANDLE as u32);
            }
            let target = pm.inspect_native_close_target(caller, handle)?;
            if target.object() != (nt_process::HandleObject::RoutedFile { file_id, device_id }) {
                return Err(STATUS_INVALID_HANDLE as u32);
            }
            let granted = target
                .information()
                .granted_access
                .ok_or(STATUS_INVALID_HANDLE as u32)?;
            if matches!(operation, Operation::Read(_) | Operation::Directory { .. })
                && granted & (FILE_READ_DATA | GENERIC_READ | GENERIC_ALL) == 0
            {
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
                .expect("unentered hosted File read/query actor");
            return Some(status as i32);
        }
    };
    let slot = (&*core::ptr::addr_of!(WORK))
        .iter()
        .enumerate()
        .find_map(|(index, row)| {
            (row.is_none() && !(&*core::ptr::addr_of!(EXECUTING)).contains(&index)).then_some(index)
        });
    if slot.is_none()
        && (&mut *core::ptr::addr_of_mut!(WORK))
            .try_reserve(1)
            .is_err()
    {
        crate::service_sec_image::with_provider_process_manager(|pm| actor.release(pm))
            .expect("unentered hosted File read/query actor");
        return Some(STATUS_INSUFFICIENT_RESOURCES);
    }
    let token = if let Some(owner) = retained {
        owner.token
    } else {
        match runtime::next_service_wait_token() {
            Ok(token) => token,
            Err(_) => {
                crate::service_sec_image::with_provider_process_manager(|pm| actor.release(pm))
                    .expect("unentered hosted File read/query actor");
                return Some(STATUS_INSUFFICIENT_RESOURCES);
            }
        }
    };
    let work = Work {
        route,
        dispatch,
        reply,
        token,
        caller,
        handle,
        actor,
        file,
        source,
        physical_source: retained.map(|owner| owner.source),
        packet,
        packet_length,
        generation,
        operation,
        output,
        entered: false,
        pending_irp: None,
       
        terminal: None,
        terminal_inline: false,
        terminal_prepared: false,
        retry_100ns: 0,
        uncertain: false,
        prior_file_signal: None,
        cancel_requested: false,
        reply_entered: false,
        delivery_required: false,
        delivery_effect_entered: false,
        delivery_acked: false,
    };
    let index = if let Some(index) = slot {
        (&mut *core::ptr::addr_of_mut!(WORK))[index] = Some(work);
        index
    } else {
        let rows = &mut *core::ptr::addr_of_mut!(WORK);
        rows.push(Some(work));
        rows.len() - 1
    };
    if retained.is_none() && runtime::park_retained_service(route, token).is_err() {
        let mut work = (&mut *core::ptr::addr_of_mut!(WORK))[index]
            .take()
            .expect("unparked hosted File read/query");
        crate::service_sec_image::with_provider_process_manager(|pm| work.actor.release(pm))
            .expect("unparked hosted File read/query actor");
        return Some(STATUS_INSUFFICIENT_RESOURCES);
    }
    None
}

enum CaptureStep { Progress, Wait, Finished }

impl CaptureWork {
    unsafe fn source_current(&self) -> bool {
        let owner = self.owner;
        let provider_current = match owner.source.domain {
            runtime::PhysicalDomain::Provider { catalog, domain } =>
                (&*core::ptr::addr_of!(crate::PROVIDER_WAIT_DOMAINS)).identity() == Some(catalog)
                    && crate::win32k_provider_domain_is_current(domain),
            _ => false,
        };
        provider_current
            && runtime::physical_source(owner.route).ok() == Some(owner.source)
            && runtime::dispatch(owner.route).ok() == Some(owner.dispatch)
            && runtime::parked_service_wait_identity(owner.route, owner.dispatch)
                .ok().flatten() == Some((owner.reply, owner.token))
    }

    unsafe fn advance(&mut self, now: u64) -> CaptureStep {
        if self.uncertain { return CaptureStep::Wait; }
        let owner = self.owner;
        if matches!(self.phase, CapturePhase::ReplyEntered) {
            if now < self.retry_100ns { return CaptureStep::Wait; }
            let acked = match runtime::reconcile_retained_service_reply(
                owner.route, owner.dispatch, owner.reply, owner.token,
            ) {
                Ok(acked) => acked,
                Err(_) => { self.uncertain = true; return CaptureStep::Wait; }
            };
            if !acked {
                self.retry_100ns = now.saturating_add(CAPTURE_RETRY_100NS);
                return CaptureStep::Wait;
            }
            if runtime::retire_stopped_acknowledged_retained_service(
                owner.route, owner.dispatch, owner.reply, owner.token,
            ).is_err() {
                self.uncertain = true;
                return CaptureStep::Wait;
            }
            return CaptureStep::Finished;
        }
        if runtime::retained_service_cancelled(
            owner.route, owner.dispatch, owner.reply, owner.token,
        ) {
            if runtime::acknowledge_retained_service_cancellation(
                owner.route, owner.dispatch, owner.reply, owner.token,
            ).is_err() {
                self.uncertain = true;
                return CaptureStep::Wait;
            }
            return CaptureStep::Finished;
        }
        if now < self.retry_100ns { return CaptureStep::Wait; }
        if !self.source_current() {
            self.uncertain = true;
            return CaptureStep::Wait;
        }
        match self.phase {
            CapturePhase::Capture => {
                self.phase = match crate::win32k_subsystem::try_capture_root_provider_pool_packet_by_generation(
                    self.packet, self.length, self.generation,
                ) {
                    Ok((lease, bytes)) => {
                        let parsed = parse_win32k_packet(&bytes).and_then(|(operation, output)| {
                            if matches!(operation, Operation::Query(_) | Operation::Directory { .. }) {
                                Ok((operation, output))
                            } else { Err(STATUS_INVALID_PARAMETER as u32) }
                        });
                        let result = match parsed {
                            Ok((operation, output)) if self.source_current() => submit_captured(
                                None, self.packet, self.length as u64, self.handle,
                                self.expected_file, self.caller, operation, output,
                                PacketSource::Win32k { lease, packet: bytes },
                                Some(owner), self.generation,
                            ),
                            Ok(_) => {
                                self.uncertain = true;
                                return CaptureStep::Wait;
                            }
                            Err(status) => Some(status as i32),
                        };
                        match result {
                            None => return CaptureStep::Finished,
                            Some(status) => CapturePhase::ReadyReply(status),
                        }
                    }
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
                self.retry_100ns = now.saturating_add(CAPTURE_RETRY_100NS);
                if runtime::wake_service(owner.route, owner.dispatch, owner.reply, owner.token, status)
                    .is_err() && matches!(runtime::retained_service_reply_not_entered(
                        owner.route, owner.dispatch, owner.reply, owner.token,
                    ), Ok(true))
                {
                    self.phase = CapturePhase::ReadyReply(status);
                    self.retry_100ns = now.saturating_add(CAPTURE_RETRY_100NS);
                    return CaptureStep::Wait;
                }
                CaptureStep::Progress
            }
            CapturePhase::ReplyEntered => unreachable!(),
        }
    }
}

pub(crate) unsafe fn next_capture_deadline() -> Option<u64> {
    let capture = (&*core::ptr::addr_of!(CAPTURES)).iter().filter_map(|row| row.as_ref())
        .filter(|work| !work.uncertain)
        .map(|work| work.retry_100ns).min();
    let publication = (&*core::ptr::addr_of!(WORK)).iter().filter_map(|row| row.as_ref())
        .filter(|work| work.physical_source.is_some() && work.terminal_prepared
            && !work.reply_entered && !work.uncertain)
        .map(|work| work.retry_100ns).min();
    capture.into_iter().chain(publication).min()
}

pub(crate) unsafe fn capture_wake_due(now: u64) -> u64 {
    u64::from(next_capture_deadline().is_some_and(|deadline| now >= deadline))
}

pub(crate) unsafe fn capture_outstanding() -> bool {
    (&*core::ptr::addr_of!(CAPTURES)).iter().any(Option::is_some)
        || !(&*core::ptr::addr_of!(CAPTURE_EXECUTING)).is_empty()
        || (&*core::ptr::addr_of!(WORK)).iter().flatten()
            .any(|work| work.physical_source.is_some())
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
            CaptureStep::Finished => { finished = true; progressed = true; break; }
        }
    }
    if !finished { (&mut *core::ptr::addr_of_mut!(CAPTURES))[index] = Some(work); }
    assert_eq!((&mut *core::ptr::addr_of_mut!(CAPTURE_EXECUTING)).pop(), Some(index));
    progressed
}

impl Work {
    unsafe fn physical_source_current(&self) -> bool {
        let Some(source) = self.physical_source else { return true };
        let provider_current = match source.domain {
            runtime::PhysicalDomain::Provider { catalog, domain } =>
                (&*core::ptr::addr_of!(crate::PROVIDER_WAIT_DOMAINS)).identity() == Some(catalog)
                    && crate::win32k_provider_domain_is_current(domain),
            _ => false,
        };
        provider_current
            && runtime::physical_source(self.route).ok() == Some(source)
            && runtime::dispatch(self.route).ok() == Some(self.dispatch)
            && runtime::parked_service_wait_identity(self.route, self.dispatch)
                .ok().flatten() == Some((self.reply, self.token))
    }

    unsafe fn provider_dispatch_ready(&self) -> bool {
        let Some((target_index, _, _)) =
            hosted_driver_device_route_by_device_id(self.file.device_id())
        else {
            return true;
        };
        let provider_index = hosted_provider_dispatch_route_for_instance(target_index)
            .map_or(target_index, |route| route.provider_instance);
        let Some(route) = hosted_ingress_sources::primary_route(provider_index) else {
            return true;
        };
        !matches!(runtime::ready_for_admission(route), Ok(false))
    }

    unsafe fn ready_for_nested_step(&self) -> bool {
        if self.uncertain { return false; }
        use nt_io_manager::retained_file_query_progress::RetainedFileQueryProgress as Progress;
        let progress = if self.cancelled() {
            Progress::Cancellation {
                request_pending: self.pending_irp.is_some() && !self.cancel_requested,
                completion_ready: self.pending_irp
                    .is_none_or(|irp| nested_file_irp_completion_ready_exact(irp.raw())),
            }
        } else if self.reply_entered {
            Progress::AwaitingReply {
                acknowledged: runtime::retained_service_reply_acknowledged(
                    self.route, self.dispatch, self.reply, self.token,
                ).unwrap_or(false),
                delivery_pending: self.delivery_required && !self.delivery_acked,
            }
        } else if !self.entered {
            Progress::AwaitingDispatch { provider_ready: self.provider_dispatch_ready() }
        } else if self.terminal.is_some() {
            Progress::Terminal {
                publication_ready: crate::monotonic_time_100ns() >= self.retry_100ns,
            }
        } else {
            Progress::AwaitingCompletion {
                completion_ready: self.pending_irp
                    .is_some_and(|irp| nested_file_irp_completion_ready_exact(irp.raw())),
            }
        };
        progress.ready_for_nested_step()
    }

    fn checked_terminal(&self, status: u32, information: u64) -> (u32, u64) {
        if matches!(
            self.operation,
            Operation::Read(_) | Operation::Directory { .. }
        ) && information > self.output.len() as u64
        {
            (nt_fs::STATUS_DATA_ERROR, 0)
        } else {
            (status, information)
        }
    }

    fn cancelled(&self) -> bool {
        unsafe {
            runtime::retained_service_cancelled(self.route, self.dispatch, self.reply, self.token)
        }
    }

    unsafe fn release(&mut self, handler: *mut ExecNtHandler) {
        self.actor
            .release(&mut (*handler).pm)
            .expect("hosted File read/query actor identity");
    }

    unsafe fn finish_cancelled(&mut self, handler: *mut ExecNtHandler) -> bool {
        if let Some(irp) = self.pending_irp {
            if !self.cancel_requested {
                self.cancel_requested = true;
                let _ = cancel_irp_if_pending(irp.raw());
            }
            if completed_irp_exact(irp.raw()).is_none()
                || crate::completion_retry::retried(acknowledge_completed_irp(irp.raw())).is_err()
            {
                return false;
            }
            self.pending_irp = None;
        }
        runtime::acknowledge_retained_service_cancellation(
            self.route,
            self.dispatch,
            self.reply,
            self.token,
        )
        .expect("hosted File read/query cancellation");
        self.release(handler);
        true
    }

    unsafe fn advance(&mut self, handler: *mut ExecNtHandler) -> bool {
        if self.uncertain { return false; }
        if self.terminal_prepared && !self.reply_entered
            && crate::monotonic_time_100ns() < self.retry_100ns
        { return false; }
        if !self.reply_entered && !self.physical_source_current() {
            self.uncertain = true;
            return false;
        }
        if self.reply_entered {
            let acked = runtime::reconcile_retained_service_reply(
                self.route,
                self.dispatch,
                self.reply,
                self.token,
            )
            .expect("hosted File read/query Reply identity");
            if !acked {
                if self.cancelled() {
                    return self.finish_cancelled(handler);
                }
                return false;
            }
            if self.delivery_required && !self.delivery_acked {
                return false;
            }
            if let Some(irp) = self.pending_irp {
                if crate::completion_retry::retried(acknowledge_completed_irp(irp.raw())).is_err() {
                    return false;
                }
                self.pending_irp = None;
            }
            runtime::retire_stopped_acknowledged_retained_service(
                self.route,
                self.dispatch,
                self.reply,
                self.token,
            )
            .expect("hosted File read/query Reply retirement");
            self.release(handler);
            return true;
        }
        if !self.entered {
            if self.cancelled() {
                return self.finish_cancelled(handler);
            }
            if !self.provider_dispatch_ready() {
                return false;
            }
            if let Err(status) = self.actor.validate(&(*handler).pm) {
                self.entered = true;
                self.terminal = Some((status, 0));
                self.terminal_inline = true;
            } else {
                self.prior_file_signal = Some(
                    (*handler)
                        .file_completion
                        .is_signaled(self.file.file_id())
                        .expect("live hosted File read/query signal"),
                );
                (*handler)
                    .file_completion
                    .set_signaled(self.file.file_id(), false)
                    .expect("live hosted File read/query signal");
                self.entered = true;
                let result = match &self.operation {
                    Operation::Read(parameters) => {
                        dispatch_hosted_file_read_write_irp_result_exact(
                            self.file.file_id(),
                            major::IRP_MJ_READ,
                            self.caller,
                            *parameters,
                            &[],
                            &mut self.output,
                        )
                    }
                    Operation::Query(class) => dispatch_hosted_file_irp_result_exact(
                        self.file.file_id(),
                        major::IRP_MJ_QUERY_INFORMATION as u64,
                        *class as u64,
                        self.caller,
                        &[],
                        &mut self.output,
                        0,
                    ),
                    Operation::Directory { parameters, flags } => {
                        dispatch_hosted_file_directory_query_result_exact(
                            self.file.file_id(),
                            self.caller,
                            parameters.clone(),
                            *flags,
                            &mut self.output,
                        )
                        .map(|(status, information, irp)| (status, information, irp, None))
                    }
                };
                match result {
                    Ok((_, _, Some(irp), _)) => self.pending_irp = Some(irp),
                    Ok((status, information, None, _)) => {
                        self.terminal = Some(self.checked_terminal(status as u32, information));
                        self.terminal_inline = true;
                    }
                    Err(status) => {
                        self.terminal = Some((status, 0));
                        self.terminal_inline = true;
                    }
                }
            }
        }
        if self.terminal.is_none() {
            if self.cancelled() && !self.cancel_requested {
                self.cancel_requested = true;
                if let Some(irp) = self.pending_irp {
                    let _ = cancel_irp_if_pending(irp.raw());
                }
            }
            let Some(irp) = self.pending_irp else {
                return false;
            };
            let Some(completion) = completed_irp_exact(irp.raw()) else {
                return false;
            };
            if completion.client_id != IO_MANAGER_COMPONENT_ID
                || completion.file_id != self.file.file_id()
                || completion.device_id != self.file.device_id()
                || completion.requestor_tid != u64::from(self.caller.original_thread().thread_id())
                || completion.major != self.operation.major()
            {
                panic!("hosted File read/query terminal identity mismatch");
            }
            let (status, information) =
                self.checked_terminal(completion.status, completion.information);
            let transfer = if nt_io_completion::file_io_status_copies_output(completion.status)
                && status == completion.status
                && !self.cancelled()
            {
                nt_io_manager::completion_output_transfer_len(information, self.output.len() as u64)
                    as usize
            } else {
                0
            };
            if transfer != 0 {
                match crate::completion_retry::step(
                    copy_completed_irp_output_exact(irp.raw(), 0, &mut self.output[..transfer]),
                ) {
                    CompletionStep::Done(bytes) if bytes == transfer => {}
                    CompletionStep::Retry => return false,
                    _ if self.cancelled() => return self.finish_cancelled(handler),
                    _ => return false,
                }
            }
            self.terminal = Some((status, information));
        }
        if self.cancelled() {
            return self.finish_cancelled(handler);
        }
        let (status, information) = self.terminal.expect("hosted File read/query terminal");
        if !nt_io_completion::file_io_status_publishes_completion(status, self.terminal_inline) {
            if let Some(previous) = self.prior_file_signal {
                (*handler)
                    .file_completion
                    .set_signaled(self.file.file_id(), previous)
                    .expect("restore File signal after inline error");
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
            return false;
        }
        match &mut self.source {
            PacketSource::Fsd { instance, domain, channel } => {
                let Some(live) = hosted_kernel_file_transport::live_instance(
                    channel, *domain, *instance, self.route, self.dispatch, self.reply,
                ) else { return false; };
                let Some(exec) = hosted_instance_pool_allocation_exec_if_live(
                    live,
                    self.packet,
                    self.packet_length,
                ) else {
                    return false;
                };
                let packet =
                    core::slice::from_raw_parts_mut(exec as *mut u8, self.packet_length as usize);
                if wire::publish_completion(packet, &self.output, status, information).is_err() {
                    crate::provider_bugcheck::report(
                        0xc4,
                        [
                            self.packet,
                            self.packet_length,
                            self.file.file_id(),
                            status as u64,
                        ],
                    );
                }
            }
            PacketSource::Win32k { lease, packet } => {
                self.delivery_required = true;
                if !self.terminal_prepared {
                    let encoded = if matches!(self.operation, Operation::Directory { .. }) {
                        directory_wire::publish_completion(packet, &self.output, status, information)
                            .is_ok()
                    } else {
                        wire::publish_completion(packet, &self.output, status, information).is_ok()
                    };
                    if !encoded {
                        crate::provider_bugcheck::report(
                            0xc4,
                            [self.packet, self.packet_length, self.file.file_id(), status as u64],
                        );
                    }
                    self.terminal_prepared = true;
                }
                match crate::win32k_subsystem::try_publish_root_provider_pool_packet(*lease, packet) {
                    Ok(()) => {}
                    Err(crate::win32k_subsystem::RootPoolError::BusyNoEffect) => {
                        self.retry_100ns = crate::monotonic_time_100ns()
                            .saturating_add(CAPTURE_RETRY_100NS);
                        return false;
                    }
                    Err(_) => {
                        self.uncertain = true;
                        return false;
                    }
                }
            }
        }
        if matches!(self.source, PacketSource::Fsd { .. }) {
            (*handler)
                .file_completion
                .set_signaled(self.file.file_id(), true)
                .expect("terminal hosted File read/query signal");
            let mut objects = (*handler).dispatcher_objects(None);
            crate::service_sec_image::provider_wait_select_ready(&mut objects);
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
        work.entered,
        work.pending_irp.map(|irp| irp.raw()),
        work.terminal,
        work.cancel_requested,
        work.reply_entered,
        work.delivery_required,
        work.delivery_acked,
        work.terminal_prepared,
        work.uncertain,
    );
    let done = work.advance(handler);
    let progressed = done || before != (
        work.entered,
        work.pending_irp.map(|irp| irp.raw()),
        work.terminal,
        work.cancel_requested,
        work.reply_entered,
        work.delivery_required,
        work.delivery_acked,
        work.terminal_prepared,
        work.uncertain,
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
    next_capture_deadline().is_some_and(|deadline| crate::monotonic_time_100ns() >= deadline)
        || (&*core::ptr::addr_of!(WORK)).iter().enumerate().any(|(index, row)| {
        !(&*core::ptr::addr_of!(EXECUTING)).contains(&index)
            && row.as_ref().is_some_and(|work| work.ready_for_nested_step())
    })
}

pub(super) unsafe fn redrive_nested_ready(handler: *mut ExecNtHandler) -> bool {
    if next_capture_deadline().is_some_and(|deadline| crate::monotonic_time_100ns() >= deadline)
        && redrive_capture()
    { return true; }
    redrive_one(handler, true)
}

/// The File packet is unpinned between the first service Reply and this second physical ACK.
/// A held pool gate is a known no-effect refusal; it cannot be reported to win32k as a stale
/// packet. An unreadable identity or entered File signal fences this ACK against replay.
pub(crate) enum FileDeliveryAck {
    Ready(i32),
    BusyNoEffect { generation: u64 },
    Stale { generation: u64 },
    Indeterminate { generation: u64 },
}

impl FileDeliveryAck {
    fn stale_or_initial_error(
        expected_generation: Option<u64>, effect_entered: &mut bool, status: i32,
    ) -> Self {
        if let Some(generation) = expected_generation {
            *effect_entered = true;
            Self::Stale { generation }
        } else {
            Self::Ready(status)
        }
    }
}

/// Win32k calls this only after copying the completed packet into the caller's buffer and IOSB.
/// The File event must not become ready while those writes are still outstanding.
pub(crate) unsafe fn acknowledge_win32k_delivery(
    channel: &crate::spawn_hosts::PumpChannel,
    packet: u64,
    handle: u64,
    expected_generation: Option<u64>,
    handler: *mut ExecNtHandler,
    effect_entered: &mut bool,
) -> FileDeliveryAck {
    let _durable = crate::allocator::enter_durable();
    let route = match runtime::channel_route(channel) {
        Ok(Some(route)) => route,
        _ => return FileDeliveryAck::stale_or_initial_error(
            expected_generation, effect_entered, STATUS_INVALID_HANDLE),
    };
    let dispatch = match runtime::dispatch(route) {
        Ok(dispatch) => dispatch,
        _ => return FileDeliveryAck::stale_or_initial_error(
            expected_generation, effect_entered, STATUS_INVALID_HANDLE),
    };
    let source = match runtime::physical_source(route) {
        Ok(source) => source,
        _ => return FileDeliveryAck::stale_or_initial_error(
            expected_generation, effect_entered, STATUS_INVALID_HANDLE),
    };
    let rows = &mut *core::ptr::addr_of_mut!(WORK);
    let Some((index, work)) = rows.iter_mut().enumerate().find_map(|(index, row)| {
        row.as_mut()
            .filter(|work| {
                work.route == route
                    && work.dispatch == dispatch
                    && work.physical_source == Some(source)
                    && work.handle == handle
                    && work.packet == packet
                    && expected_generation.is_none_or(|generation| work.generation == generation)
                    && matches!(work.source, PacketSource::Win32k { .. })
            })
            .map(|work| (index, work))
    }) else {
        return FileDeliveryAck::stale_or_initial_error(
            expected_generation, effect_entered, STATUS_INVALID_PARAMETER);
    };
    let generation = work.generation;
    if work.uncertain || (work.delivery_effect_entered && !work.delivery_acked) {
        work.uncertain = true;
        *effect_entered = true;
        return FileDeliveryAck::Indeterminate { generation };
    }
    if (&*core::ptr::addr_of!(EXECUTING)).contains(&index)
        || !work.reply_entered
        || !work.delivery_required
        || work.delivery_acked
        || work.cancelled()
    {
        return FileDeliveryAck::stale_or_initial_error(
            expected_generation, effect_entered, STATUS_INVALID_PARAMETER);
    }
    let PacketSource::Win32k { lease, .. } = &work.source else {
        unreachable!()
    };
    match crate::win32k_subsystem::try_provider_pool_packet_lease_live(*lease) {
        Ok(true) => {}
        Ok(false) | Err(crate::win32k_subsystem::RootPoolError::InvalidIdentity) =>
            return FileDeliveryAck::stale_or_initial_error(
                expected_generation, effect_entered, STATUS_INVALID_PARAMETER),
        Err(crate::win32k_subsystem::RootPoolError::BusyNoEffect) =>
            return FileDeliveryAck::BusyNoEffect { generation },
        Err(_) => {
            work.uncertain = true;
            *effect_entered = true;
            return FileDeliveryAck::Indeterminate { generation };
        }
    }
    // Record the effect boundary before changing the File event. An uncertain Set cannot
    // cause a second signal or another ACK Reply on a later root turn.
    work.delivery_effect_entered = true;
    *effect_entered = true;
    if (*handler)
        .file_completion
        .set_signaled(work.file.file_id(), true)
        .is_err()
    {
        work.uncertain = true;
        return FileDeliveryAck::Indeterminate { generation };
    }
    work.delivery_acked = true;
    let mut objects = (*handler).dispatcher_objects(None);
    crate::service_sec_image::provider_wait_select_ready(&mut objects);
    FileDeliveryAck::Ready(STATUS_SUCCESS)
}

fn invoke(handle: u64, iosb: u64, output: u64, length: u32, operation: Operation) -> i32 {
    if iosb == 0 || (length != 0 && output == 0) {
        return STATUS_INVALID_PARAMETER;
    }
    if iosb.checked_add(15).is_none() {
        return nt_address_space::STATUS_ACCESS_VIOLATION as i32;
    }
    let total = match wire::packet_len(length) {
        Ok(total) if (total as u64) < FSD_POOL_FRAMES * 0x1000 => total,
        _ => return STATUS_INVALID_BUFFER_SIZE as i32,
    };
    let packet = unsafe { pool_alloc(total as u64) };
    if packet == 0 {
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    let request = match operation {
        Operation::Read(parameters) => FileReadQueryRequest::Read(parameters),
        Operation::Query(class) => FileReadQueryRequest::Query { class, length },
        Operation::Directory { .. } => return STATUS_NOT_SUPPORTED_LOCAL,
    };
    if let Err(error) = wire::encode_request(request, unsafe {
        core::slice::from_raw_parts_mut(packet as *mut u8, total)
    }) {
        unsafe { pool_free(packet) };
        return wire_status(error) as i32;
    }
    let (label, status, _, _, _) = unsafe {
        call_on4(
            (FSD_SERVICE_ZW_READ_QUERY_FILE_LABEL << 12) | 4,
            packet,
            total as u64,
            handle,
            0,
        )
    };
    if label != 0 {
        unsafe {
            crate::provider_bugcheck::report(
                0xc4,
                [FSD_SERVICE_ZW_READ_QUERY_FILE_LABEL, packet, label, status],
            );
        }
    }
    let result = if unsafe { read_unaligned((packet + COMPLETED_OFF) as *const u32) } == 1 {
        let (terminal, information, bytes) = match wire::decode_completion(unsafe {
            core::slice::from_raw_parts(packet as *const u8, total)
        }) {
            Ok(completion) => completion,
            Err(_) => unsafe {
                crate::provider_bugcheck::report(
                    0xc4,
                    [
                        FSD_SERVICE_ZW_READ_QUERY_FILE_LABEL,
                        packet,
                        total as u64,
                        status,
                    ],
                )
            },
        };
        let copied = if nt_io_completion::file_io_status_copies_output(terminal) {
            nt_io_manager::completion_output_transfer_len(information, length as u64) as usize
        } else {
            0
        };
        unsafe {
            if copied != 0 {
                core::ptr::copy_nonoverlapping(bytes.as_ptr(), output as *mut u8, copied);
            }
        }
        match nt_address_space::native_output::publish_file_io_status_checked(
            iosb, terminal, information, |address, bytes| {
                unsafe {
                    core::ptr::copy_nonoverlapping(bytes.as_ptr(), address as *mut u8, bytes.len());
                }
                Ok(())
            },
        ) {
            Ok(()) => terminal as i32,
            Err(failure) => failure.status() as i32,
        }
    } else {
        status as u32 as i32
    };
    unsafe { pool_free(packet) };
    result
}

pub(super) extern "win64" fn s_zw_query_information_file(
    handle: u64,
    iosb: u64,
    output: u64,
    length: u32,
    class: u32,
) -> i32 {
    let Some(contract) = nt_io_manager::query_information_contract(class) else {
        return STATUS_INVALID_INFO_CLASS_LOCAL;
    };
    if (length as usize) < contract.minimum_length() {
        return STATUS_INFO_LENGTH_MISMATCH_LOCAL;
    }
    invoke(handle, iosb, output, length, Operation::Query(class))
}

pub(super) extern "win64" fn s_zw_read_file(
    handle: u64,
    event: u64,
    apc_routine: u64,
    apc_context: u64,
    iosb: u64,
    output: u64,
    length: u32,
    byte_offset: u64,
    key: u64,
) -> i32 {
    if event != 0 || apc_routine != 0 || apc_context != 0 || byte_offset == 0 {
        return STATUS_NOT_SUPPORTED_LOCAL;
    }
    let offset = unsafe { read_unaligned(byte_offset as *const u64) };
    if (offset as i64) < 0 {
        return STATUS_NOT_SUPPORTED_LOCAL;
    }
    let key = if key == 0 {
        0
    } else {
        unsafe { read_unaligned(key as *const u32) }
    };
    invoke(
        handle,
        iosb,
        output,
        length,
        Operation::Read(ReadWriteParameters {
            length,
            key,
            offset,
        }),
    )
}
