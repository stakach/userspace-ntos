//! Retained file-less win32k source IRPs dispatched to an exact canonical Device.

use super::*;
use core::sync::atomic::{AtomicU64, AtomicUsize};
use crate::spawn_hosts::shared_ingress::owner::runtime;
use super::hosted_source_terminal_packet::RetainedTerminalPacket;
use nt_io_manager::hosted_forward_target::HostedForwardTarget;
use nt_io_manager::win32k_source_irp_ioctl_wire as wire;
use nt_io_manager::source_terminal::{
    NestedSourceDispatchEffect, NestedSourceSelection, NestedSourceWorkKey,
};
use nt_io_manager::kernel_irp_builder::{
    validate_kernel_irp_dispatch_cursor, KernelIrpDispatchHeader,
};
use nt_io_manager::{WDM_X64_IO_STACK_LOCATION_SIZE, WDM_X64_IRP_SIZE};
use nt_kernel_exec::{EventLeaseId, EventLeaseKind, EventObjectId, EventSignalMode};

type Route = nt_component_suspension::peer_registry::PeerRoute;
/// How a retained terminal packet decides that its next step can run.
type PacketReady = unsafe fn(&RetainedTerminalPacket, bool) -> bool;
pub(crate) type NestedIoctlKey = NestedSourceWorkKey<Route, nt_component_suspension::LaneDispatchIdentity>;
pub(crate) type NestedIoctlSelection =
    NestedSourceSelection<Route, nt_component_suspension::LaneDispatchIdentity>;

// The physical Parent retains the exact selection. These scalars prove that only its selected
// Work's terminal transport is making the current dispatch, without borrowing the Work during
// its mutable advance or aliasing the retained Parent row across nested native entry.
static ACTIVE_NESTED_WORK: AtomicUsize = AtomicUsize::new(0);
static mut ACTIVE_NESTED_KEY: Option<NestedIoctlKey> = None;
static ACTIVE_NESTED_PACKET: AtomicU64 = AtomicU64::new(0);
static ACTIVE_NESTED_LENGTH: AtomicU64 = AtomicU64::new(0);

struct ActiveNestedWork;

impl ActiveNestedWork {
    unsafe fn enter(key: NestedIoctlKey) -> Option<Self> {
        if ACTIVE_NESTED_WORK.compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire).is_err() {
            return None;
        }
        core::ptr::write(core::ptr::addr_of_mut!(ACTIVE_NESTED_KEY), Some(key));
        Some(Self)
    }
}

impl Drop for ActiveNestedWork {
    fn drop(&mut self) {
        ACTIVE_NESTED_PACKET.store(0, Ordering::Release);
        ACTIVE_NESTED_LENGTH.store(0, Ordering::Release);
        unsafe { core::ptr::write(core::ptr::addr_of_mut!(ACTIVE_NESTED_KEY), None); }
        ACTIVE_NESTED_WORK.store(0, Ordering::Release);
    }
}

pub(crate) unsafe fn selected_nested_terminal_dispatch_matches(
    key: NestedIoctlKey, packet: u64, length: u64,
) -> bool {
    ACTIVE_NESTED_WORK.load(Ordering::Acquire) != 0
        && core::ptr::read(core::ptr::addr_of!(ACTIVE_NESTED_KEY)) == Some(key)
        && ACTIVE_NESTED_PACKET.load(Ordering::Acquire) == packet
        && ACTIVE_NESTED_LENGTH.load(Ordering::Acquire) == length
        && packet != 0 && length != 0
}

pub(crate) unsafe fn selected_nested_terminal_ready(key: NestedIoctlKey) -> bool {
    (&*core::ptr::addr_of!(WORK)).iter().flatten()
        .any(|work| work.nested_terminal_key() == Some(key)
            && work.ready_for_selected_step())
}

unsafe fn dispatch_selected_source_ioctl_terminal(
    packet: u64, length: u64,
) -> crate::win32k_glue::SourceIoctlTerminalDispatch {
    struct PacketPermit;
    impl Drop for PacketPermit {
        fn drop(&mut self) {
            ACTIVE_NESTED_PACKET.store(0, Ordering::Release);
            ACTIVE_NESTED_LENGTH.store(0, Ordering::Release);
        }
    }
    let permit = if ACTIVE_NESTED_WORK.load(Ordering::Acquire) != 0 {
        ACTIVE_NESTED_PACKET.store(packet, Ordering::Release);
        ACTIVE_NESTED_LENGTH.store(length, Ordering::Release);
        Some(PacketPermit)
    } else { None };
    let result = crate::win32k_glue::dispatch_source_ioctl_terminal(packet, length);
    drop(permit);
    result
}

pub(crate) enum NestedIoctlTerminalStep {
    PreEntryRetained,
    ReturnedNotReady,
    ReturnedAwaitingAck,
    PacketAckRetained,
    Settled(SettledIoctlTerminal),
    Indeterminate,
}

/// A direct Work has committed its terminal and resources. The waiting provider may still
/// be blocked on the physical Reply, so this witness cannot settle a nested child.
pub(crate) struct DirectIoctlTerminal {
    key: NestedIoctlKey,
    ack: super::hosted_source_terminal_packet::ValidatedTerminalAck,
}

impl DirectIoctlTerminal {
    pub(crate) fn key(&self) -> NestedIoctlKey { self.key }
    fn into_ack(self) -> super::hosted_source_terminal_packet::ValidatedTerminalAck { self.ack }
}

/// The selected nested Work has also acknowledged its Reply and retired its service owner.
pub(crate) struct SettledIoctlTerminal {
    key: NestedIoctlKey,
    ack: super::hosted_source_terminal_packet::ValidatedTerminalAck,
}

impl SettledIoctlTerminal {
    pub(crate) fn key(&self) -> NestedIoctlKey { self.key }
    pub(crate) fn packet(&self) -> nt_io_manager::source_terminal::TerminalPacketIdentity {
        self.ack.packet()
    }
}

// SAFETY: only the selected nested path constructs this after Work retirement. It requires
// a matching terminal ACK, origin commit, Reply ACK and exact service retirement.
unsafe impl nt_component_suspension::NestedPreEntryChildReceipt<NestedIoctlKey>
    for SettledIoctlTerminal
{
    fn child_key(&self) -> NestedIoctlKey { self.key }
}
const STATUS_CANCELLED: u32 = 0xc000_0120;

struct RootSource {
    internal: bool,
    irp: crate::win32k_subsystem::ProviderPoolPacketLease,
    system_buffer: Option<crate::win32k_subsystem::ProviderPoolPacketLease>,
    mdl: Option<crate::win32k_subsystem::ProviderPoolPacketLease>,
}

impl RootSource {
    unsafe fn live(&self) -> Result<bool, crate::win32k_subsystem::RootPoolError> {
        for lease in [Some(self.irp), self.system_buffer, self.mdl].into_iter().flatten() {
            if !crate::win32k_subsystem::try_provider_pool_packet_lease_live(lease)? {
                return Ok(false);
            }
        }
        Ok(true)
    }
}

enum CaptureFault { BusyNoEffect, Definite(i32), Indeterminate }

impl From<crate::win32k_subsystem::RootPoolError> for CaptureFault {
    fn from(error: crate::win32k_subsystem::RootPoolError) -> Self {
        match error {
            crate::win32k_subsystem::RootPoolError::BusyNoEffect => Self::BusyNoEffect,
            crate::win32k_subsystem::RootPoolError::InvalidIdentity => Self::Definite(STATUS_INVALID_PARAMETER),
            crate::win32k_subsystem::RootPoolError::InsufficientResources => Self::Definite(STATUS_INSUFFICIENT_RESOURCES),
            crate::win32k_subsystem::RootPoolError::Indeterminate => Self::Indeterminate,
        }
    }
}

unsafe fn capture_source_header(request: &wire::SourceIrpIoctlRequest<'_>)
    -> Result<(crate::win32k_subsystem::ProviderPoolPacketLease, usize, u8), CaptureFault>
{
    let (header_lease, header) = crate::win32k_subsystem::try_capture_root_provider_pool_packet_by_generation(
        request.source_irp_va, WDM_X64_IRP_SIZE, request.native_allocation_generation,
    ).map_err(CaptureFault::from)?;
    let stack_count = header[0x42];
    let packet_size = u16::from_le_bytes([header[2], header[3]]) as usize;
    let expected_size = WDM_X64_IRP_SIZE
        .checked_add(stack_count as usize * WDM_X64_IO_STACK_LOCATION_SIZE)
        .ok_or(CaptureFault::Definite(STATUS_INVALID_PARAMETER))?;
    if stack_count == 0 || stack_count == u8::MAX || packet_size != expected_size {
        return Err(CaptureFault::Definite(STATUS_INVALID_PARAMETER));
    }
    Ok((header_lease, packet_size, stack_count))
}

unsafe fn capture_source_full(
    request: &wire::SourceIrpIoctlRequest<'_>,
    header_lease: crate::win32k_subsystem::ProviderPoolPacketLease,
    packet_size: usize,
    stack_count: u8,
) -> Result<(crate::win32k_subsystem::ProviderPoolPacketLease, bool, u32), CaptureFault> {
    use nt_io_abi::{ioctl, major};
    let (irp, bytes) = crate::win32k_subsystem::try_capture_root_provider_pool_packet_by_generation(
        request.source_irp_va, packet_size, request.native_allocation_generation,
    ).map_err(CaptureFault::from)?;
    if irp.native_identity() != header_lease.native_identity() || irp.capacity() < packet_size as u64 {
        return Err(CaptureFault::Definite(STATUS_INVALID_PARAMETER));
    }
    let validated = (|| -> Result<(bool, u32), i32> {
    let cursor = validate_kernel_irp_dispatch_cursor(
        request.source_irp_va, packet_size as u64, stack_count,
        KernelIrpDispatchHeader {
            irp_type: u16::from_le_bytes(bytes[0..2].try_into().unwrap()),
            packet_size: packet_size as u16,
            stack_count,
            current_location: bytes[0x43],
            current_stack_location: u64::from_le_bytes(bytes[0xb8..0xc0].try_into().unwrap()),
        },
    ).map_err(|_| STATUS_INVALID_PARAMETER)?;
    let stack = nt_io_manager::decode_wdm_kernel_built_io_stack(
        &bytes[cursor.next_stack_offset
            ..cursor.next_stack_offset + WDM_X64_IO_STACK_LOCATION_SIZE],
    ).map_err(|_| STATUS_INVALID_PARAMETER)?;
    let nt_io_manager::WdmIoStackParameters::DeviceControl {
        output_buffer_length, input_buffer_length, io_control_code, type3_input_buffer,
    } = stack.parameters else { return Err(STATUS_INVALID_PARAMETER) };
    let method = ioctl::method(request.code);
    let input_len = u32::try_from(request.input.len()).map_err(|_| STATUS_INVALID_PARAMETER)?;
    let system_len = if method == ioctl::METHOD_BUFFERED {
        input_len.max(request.output_capacity)
    } else if method == ioctl::METHOD_NEITHER { 0 } else { input_len };
    let flags = u32::from_le_bytes(bytes[0x10..0x14].try_into().unwrap());
    let expected_flags = if system_len == 0 { 0 } else {
        nt_io_manager::kernel_irp_builder::IRP_BUFFERED_IO
            | nt_io_manager::kernel_irp_builder::IRP_DEALLOCATE_BUFFER
            | if method == ioctl::METHOD_BUFFERED && request.output_va != 0 {
                nt_io_manager::kernel_irp_builder::IRP_INPUT_OPERATION
            } else { 0 }
    };
    let mdl_va = u64::from_le_bytes(bytes[0x08..0x10].try_into().unwrap());
    let system_va = u64::from_le_bytes(bytes[0x18..0x20].try_into().unwrap());
    let user_buffer = u64::from_le_bytes(bytes[0x70..0x78].try_into().unwrap());
    let iosb_va = u64::from_le_bytes(bytes[0x48..0x50].try_into().unwrap());
    let event_va = u64::from_le_bytes(bytes[0x50..0x58].try_into().unwrap());
    if !matches!(stack.major, major::IRP_MJ_DEVICE_CONTROL | major::IRP_MJ_INTERNAL_DEVICE_CONTROL)
        || stack.minor != 0 || stack.device_object != request.device_object_va
        || stack.file_object != 0 || io_control_code != request.code
        || input_buffer_length != input_len || output_buffer_length != request.output_capacity
        || flags != expected_flags || system_va != request.system_buffer_va
        || mdl_va != request.mdl_va || iosb_va != request.iosb_va
        || event_va != request.event_body_va
        || match method {
            ioctl::METHOD_BUFFERED => type3_input_buffer != 0 || user_buffer != request.output_va,
            ioctl::METHOD_IN_DIRECT | ioctl::METHOD_OUT_DIRECT => {
                type3_input_buffer != 0 || user_buffer != 0
            }
            ioctl::METHOD_NEITHER => {
                type3_input_buffer != request.input_va || user_buffer != request.output_va
            }
            _ => true,
        }
    { return Err(STATUS_INVALID_PARAMETER); }
    Ok((stack.major == major::IRP_MJ_INTERNAL_DEVICE_CONTROL, system_len))
    })().map_err(CaptureFault::Definite)?;
    Ok((irp, validated.0, validated.1))
}

unsafe fn capture_system_buffer(request: &wire::SourceIrpIoctlRequest<'_>, system_len: u32)
    -> Result<Option<crate::win32k_subsystem::ProviderPoolPacketLease>, CaptureFault>
{
    if system_len == 0 { return Ok(None); }
    let (lease, data) = crate::win32k_subsystem::try_capture_root_provider_pool_packet_by_generation(
        request.system_buffer_va, system_len as usize, request.system_buffer_generation,
    ).map_err(CaptureFault::from)?;
    if &data[..request.input.len()] != request.input {
        return Err(CaptureFault::Definite(STATUS_INVALID_PARAMETER));
    }
    Ok(Some(lease))
}

unsafe fn capture_mdl(request: &wire::SourceIrpIoctlRequest<'_>)
    -> Result<Option<crate::win32k_subsystem::ProviderPoolPacketLease>, CaptureFault>
{
    if request.mdl_va == 0 { return Ok(None); }
    let (lease, data) = crate::win32k_subsystem::try_capture_root_provider_pool_packet_by_generation(
        request.mdl_va, nt_mdl::MDL_SIZE, request.mdl_generation,
    ).map_err(CaptureFault::from)?;
        let i16_at = |offset: usize| i16::from_le_bytes(data[offset..offset + 2].try_into().unwrap());
        let u32_at = |offset: usize| u32::from_le_bytes(data[offset..offset + 4].try_into().unwrap());
        let u64_at = |offset: usize| u64::from_le_bytes(data[offset..offset + 8].try_into().unwrap());
        if i16_at(nt_mdl::MDL_OFF_SIZE as usize) != nt_mdl::MDL_SIZE as i16
            || i16_at(nt_mdl::MDL_OFF_FLAGS as usize)
                != (nt_mdl::MDL_MAPPED_TO_SYSTEM_VA | nt_mdl::MDL_PAGES_LOCKED)
            || u64_at(nt_mdl::MDL_OFF_MAPPED_SYSTEM_VA as usize) != request.output_va
            || u64_at(nt_mdl::MDL_OFF_START_VA as usize) != request.output_va & !0xfff
            || u32_at(nt_mdl::MDL_OFF_BYTE_COUNT as usize) != request.output_capacity
            || u32_at(nt_mdl::MDL_OFF_BYTE_OFFSET as usize) != (request.output_va & 0xfff) as u32
        { return Err(CaptureFault::Definite(STATUS_INVALID_PARAMETER)); }
    Ok(Some(lease))
}

pub(super) enum Target {
    None,
    Stack { va: u64, alias: u64, len: u64 },
    Stable(crate::win32k_subsystem::file_ioctl_target::RootIoctlOutputTarget),
}

impl Target {
    pub(super) unsafe fn try_capture(
        route: Route,
        va: u64,
        len: u64,
    ) -> Result<Option<Self>, crate::win32k_subsystem::RootPoolError> {
        if len == 0 {
            return Ok(Some(Self::None));
        }
        if let Some(alias) = crate::win32k_glue::win32k_stack_alias_for_route(route, va, len) {
            return Ok(Some(Self::Stack { va, alias, len }));
        }
        crate::win32k_subsystem::file_ioctl_target::try_capture_root_output(va, len)
            .map(|target| target.map(Self::Stable))
    }

    pub(super) unsafe fn try_address_if_live(
        &self, route: Route,
    ) -> Result<Option<u64>, crate::win32k_subsystem::RootPoolError> {
        match self {
            Self::None => Ok(Some(0)),
            Self::Stack { va, alias, len } => {
                Ok((crate::win32k_glue::win32k_stack_alias_for_route(route, *va, *len)
                    == Some(*alias)).then_some(*alias))
            }
            Self::Stable(target) => target.try_is_live()
                .map(|live| live.then(|| target.address())),
        }
    }

}

pub(super) struct CanonicalEvent {
    pub(super) id: EventObjectId,
    lease: EventLeaseId,
    pub(super) local: u64,
    pub(super) provider: nt_provider_wait::ProviderDomainIdentity,
}

struct Work {
    route: Route,
    dispatch: nt_component_suspension::LaneDispatchIdentity,
    reply: u64,
    token: u64,
    source_address: u64,
    source_ticket: u64,
    source_generation: u64,
    nonce: u64,
    code: u32,
    internal: bool,
    output_capacity: u32,
    output_va: u64,
    iosb_va: u64,
    source: RootSource,
    target: HostedForwardTarget,
    event: Option<CanonicalEvent>,
    packet_lease: Option<crate::win32k_subsystem::ProviderPoolPacketLease>,
    packet: Vec<u8>,
    input: Vec<u8>,
    output: Vec<u8>,
    output_target: Target,
    iosb_target: Target,
    irp: Option<IrpId>,
    entered: bool,
    packet_prepared: bool,
    reply_entered: bool,
    reply_acked: bool,
    pending: bool,
    origin_armed: bool,
    terminal: Option<(u32, u64)>,
    output_captured: bool,
    pool_map_handled: bool,
    monitor_source: Option<crate::driver_launch::HostedVideoMonitorArray>,
    monitor_projected: Option<crate::win32k_subsystem::RootProviderPoolAllocation>,
    monitor_transfer: Option<MonitorPdoTransfer>,
    monitor_source_retired: bool,
    monitor_source_acknowledged: bool,
    terminal_claimed: bool,
    terminal_published: bool,
    terminal_packet: Option<RetainedTerminalPacket>,
    terminal_traced: bool,
    terminal_acknowledged: bool,
    terminal_ack_receipt: Option<super::hosted_source_terminal_packet::ValidatedTerminalAck>,
    origin_committed: bool,
    discarding: bool,
    event_claimed: bool,
    event_signaled: bool,
    event_barrier: Option<crate::source_event_completion::Barrier>,
    ack_claimed: bool,
    cancel_requested: bool,
    cancellation_terminal: bool,
    resources_claimed: bool,
    resources_committed: bool,
    awaiting_page_handoff: bool,
    /// A kernel job keeps the full parent page on its runner stack, outside Hosted ServiceWait.
    kernel_job_owner: Option<nt_user_host::provider_kernel_activation::KernelProviderCaller>,
    indeterminate: bool,
}

static mut WORK: Vec<Option<Work>> = Vec::new();
static mut EXECUTING: Vec<usize> = Vec::new();
static CURSOR: AtomicU64 = AtomicU64::new(0);
static TERMINAL_OWNER_TRACES: AtomicU64 = AtomicU64::new(0);
static DIRECT_TERMINAL_DONE_TRACES: AtomicU64 = AtomicU64::new(0);

#[derive(Clone, Copy)]
enum CapturePhase { Request, IrpHeader, IrpFull, SystemBuffer, Mdl, Admit, ReadyReply, ReplyEntered }
enum CaptureStep { Progress, Wait, Transferred, Finished }

struct CaptureWork {
    route: Route,
    dispatch: nt_component_suspension::LaneDispatchIdentity,
    reply: u64,
    token: u64,
    source: runtime::PhysicalSource,
    channel: crate::spawn_hosts::PumpChannel,
    packet_address: u64,
    packet_length: usize,
    packet_generation: u64,
    provider_stack_pointer: u64,
    packet: Option<(crate::win32k_subsystem::ProviderPoolPacketLease, Vec<u8>)>,
    header: Option<(crate::win32k_subsystem::ProviderPoolPacketLease, usize, u8)>,
    irp: Option<crate::win32k_subsystem::ProviderPoolPacketLease>,
    internal: bool,
    system_len: u32,
    system_buffer: Option<crate::win32k_subsystem::ProviderPoolPacketLease>,
    mdl: Option<crate::win32k_subsystem::ProviderPoolPacketLease>,
    phase: CapturePhase,
    status: i32,
    uncertain: bool,
}

static mut CAPTURES: Vec<CaptureWork> = Vec::new();
static CAPTURE_ACTIVE: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
static CAPTURE_RETRY: AtomicU64 = AtomicU64::new(0);
const CAPTURE_RETRY_100NS: u64 = 1_000_000;

struct MonitorArrayRow {
    token: u64,
    source: crate::driver_launch::HostedVideoMonitorArray,
    projected: Option<crate::win32k_subsystem::RootProviderPoolAllocation>,
    ownership: nt_io_manager::video_monitor_array_projection::MonitorArrayProjection,
    dependent_free_claimed: bool,
    source_retired: bool,
    ownership_published: bool,
    provider_quiesced: bool,
    provider_acknowledged: bool,
    ack_indeterminate: bool,
    monitor_count: usize,
    transfer: MonitorPdoTransfer,
    stop_abort_started: bool,
}

struct MonitorPdoTransfer {
    entries: Vec<MonitorPdoProjection>,
    ledger: nt_io_manager::video_monitor_array_projection::MonitorPdoReferenceLedger,
}

struct MonitorPdoProjection {
    source: nt_io_manager::video_monitor_array_projection::MonitorPdoIdentity,
    projected: u64,
    registration: nt_io_manager::HostedDevicePointerRegistration,
}

impl MonitorPdoTransfer {
    /// Only a sealed stop before terminal publication proves the caller never received the
    /// projected PDO pointers. After publication, win32k owns these canonical references.
    unsafe fn release_unpublished(&mut self) -> bool {
        loop {
            let ticket = match self.ledger.begin_release() {
                Ok(Some(ticket)) => ticket,
                Ok(None) => return self.ledger.all_released(),
                Err(_) => return false,
            };
            let Some(entry) = self.entries.iter().find(|entry| entry.source == ticket.pdo())
            else { let _ = self.ledger.mark_uncertain(ticket); return false; };
            if io_manager_mut().dereference_hosted_device_pointer(entry.registration).is_err() {
                let _ = self.ledger.mark_uncertain(ticket);
                return false;
            }
            if self.ledger.complete_release(ticket).is_err() { return false; }
        }
    }
}

static mut MONITOR_ARRAYS: Vec<MonitorArrayRow> = Vec::new();

pub(super) fn next_source_reply_token() -> Option<u64> {
    runtime::next_service_wait_token()
        .ok()
        .filter(|token| *token != 0)
}

fn wire_status(error: wire::WireError) -> i32 {
    match error {
        wire::WireError::BufferTooSmall | wire::WireError::LengthMismatch =>
            STATUS_INVALID_BUFFER_SIZE as i32,
        wire::WireError::Malformed => STATUS_INVALID_PARAMETER,
    }
}

pub(super) unsafe fn release_event(handler: *mut ExecNtHandler, event: CanonicalEvent) {
    if let Some(retired) = (*handler)
        .event_objects
        .release_wait(event.lease, EventLeaseKind::Operation)
        .expect("source IOCTL Event operation lease")
    {
        (*handler).finalize_retired_event_object(retired);
    }
}

pub(super) unsafe fn capture_event(
    handler: *mut ExecNtHandler,
    expected: Option<wire::EventIdentity>,
) -> Result<Option<CanonicalEvent>, i32> {
    let Some(expected) = expected else { return Ok(None) };
    let provider = crate::current_win32k_provider_domain().ok_or(STATUS_DEVICE_NOT_READY)?;
    let id = EventObjectId::from_wire_parts(
        expected.object_slot_plus_one,
        expected.object_generation,
    )
    .ok_or(STATUS_INVALID_PARAMETER)?;
    let (actual, _, _, _) = crate::provider_local_event::LocalEventState::new(
        &mut (*handler).obj_ns,
        &mut (*handler).anon_event_seq,
        &mut (*handler).events,
        &mut (*handler).event_objects,
    )
    .identity(provider, expected.local_id)
    .map_err(|status| status as i32)?;
    if actual != id {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let lease = (*handler)
        .event_objects
        .acquire_wait(id, EventLeaseKind::Operation)
        .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
    Ok(Some(CanonicalEvent {
        id,
        lease,
        local: expected.local_id,
        provider,
    }))
}

pub(crate) unsafe fn submit(
    channel: &crate::spawn_hosts::PumpChannel,
    reply_cap: u64,
    packet_address: u64,
    packet_length: u64,
    provider_stack_pointer: u64,
    packet_generation: u64,
    source: runtime::PhysicalSource,
    _handler: *mut ExecNtHandler,
) -> Option<i32> {
    let _durable = crate::allocator::enter_durable();
    let route = match runtime::channel_route(channel) {
        Ok(Some(route)) => route,
        _ => return Some(STATUS_INVALID_HANDLE),
    };
    let dispatch = match runtime::dispatch(route) {
        Ok(dispatch) => dispatch,
        _ => return Some(STATUS_INVALID_HANDLE),
    };
    if crate::win32k_glue::win32k_stack_alias_for_route(route, provider_stack_pointer, 1).is_none() {
        return Some(STATUS_ACCESS_DENIED);
    }
    let reply = match runtime::current_reply(route) {
        Ok(reply) if reply == reply_cap => reply,
        _ => return Some(STATUS_INVALID_HANDLE),
    };
    let Ok(length) = usize::try_from(packet_length) else {
        return Some(STATUS_INVALID_BUFFER_SIZE as i32);
    };
    if packet_address == 0 || packet_generation == 0
        || !(wire::HEADER_BYTES..=wire::MAX_PACKET_BYTES).contains(&length)
    { return Some(STATUS_INVALID_BUFFER_SIZE as i32); }
    let token = match next_source_reply_token() {
        Some(token) => token,
        None => return Some(STATUS_INSUFFICIENT_RESOURCES),
    };
    let rows = &mut *core::ptr::addr_of_mut!(CAPTURES);
    if rows.try_reserve(1).is_err() { return Some(STATUS_INSUFFICIENT_RESOURCES); }
    rows.push(CaptureWork {
        route, dispatch, reply, token, source, channel: *channel,
        packet_address, packet_length: length, packet_generation,
        provider_stack_pointer, packet: None, header: None, irp: None,
        internal: false, system_len: 0, system_buffer: None, mdl: None,
        phase: CapturePhase::Request, status: 0, uncertain: false,
    });
    if runtime::park_retained_service(route, token).is_err() {
        rows.pop().expect("unparked source IOCTL capture owner");
        return Some(STATUS_INSUFFICIENT_RESOURCES);
    }
    CAPTURE_RETRY.store(crate::monotonic_time_100ns(), Ordering::Release);
    None
}

unsafe fn finish_capture(
    channel: &crate::spawn_hosts::PumpChannel,
    reply_cap: u64,
    route: Route,
    dispatch: nt_component_suspension::LaneDispatchIdentity,
    reply: u64,
    token: u64,
    provider_stack_pointer: u64,
    handler: *mut ExecNtHandler,
    packet_lease: crate::win32k_subsystem::ProviderPoolPacketLease,
    packet: Vec<u8>,
    source: RootSource,
    output_target: Target,
    iosb_target: Target,
) -> Option<i32> {
    let _durable = crate::allocator::enter_durable();
    if crate::win32k_glue::win32k_stack_alias_for_route(route, provider_stack_pointer, 1)
        .is_none()
    {
        return Some(STATUS_ACCESS_DENIED);
    }
    let request = match wire::decode_request(&packet) {
        Ok(request) => request,
        Err(error) => return Some(wire_status(error)),
    };
    if super::hosted_kernel_win32k_source_admission::contains(request.source_irp_va) {
        return Some(STATUS_INVALID_PARAMETER);
    }
    let access = match crate::win32k_device_consumer::authenticate(
        channel,
        reply_cap,
        request.device_object_va,
    ) {
        Ok(access) if access.dispatch() == dispatch => access,
        Ok(_) => return Some(STATUS_ACCESS_DENIED),
        Err(status) => return Some(status),
    };
    let mut target = match HostedForwardTarget::capture(
        io_manager_mut(),
        access.domain(),
        access.address(),
    ) {
        Ok(target) if target.device_id() == access.device() => target,
        Ok(mut target) => {
            target.release(io_manager_mut()).expect("source IOCTL mismatched target");
            return Some(STATUS_INVALID_DEVICE_REQUEST as i32);
        }
        Err(status) => return Some(status.raw() as i32),
    };
    let mut event = match capture_event(handler, request.event) {
        Ok(event) => event,
        Err(status) => {
            target.release(io_manager_mut()).expect("unentered source IOCTL target");
            return Some(status);
        }
    };
    let mut input = Vec::new();
    let mut output = Vec::new();
    let slot = (&*core::ptr::addr_of!(WORK))
        .iter()
        .enumerate()
        .find_map(|(index, row)| {
            (row.is_none() && !(&*core::ptr::addr_of!(EXECUTING)).contains(&index)).then_some(index)
        });
    if input.try_reserve_exact(request.input.len()).is_err()
        || output.try_reserve_exact(request.output_capacity as usize).is_err()
        || (slot.is_none() && (&mut *core::ptr::addr_of_mut!(WORK)).try_reserve(1).is_err())
    {
        if let Some(event) = event.take() { release_event(handler, event); }
        target.release(io_manager_mut()).expect("unentered source IOCTL target");
        return Some(STATUS_INSUFFICIENT_RESOURCES);
    }
    input.extend_from_slice(request.input);
    output.resize(request.output_capacity as usize, 0);
    if !request.output_initial.is_empty() {
        output.copy_from_slice(request.output_initial);
    }
    let source_address = request.source_irp_va;
    let source_ticket = request.source_ticket_serial;
    let source_generation = request.native_allocation_generation;
    if !super::hosted_kernel_win32k_source_admission::register(
        route, source_address, source_ticket, source_generation,
    ) {
        if let Some(event) = event.take() { release_event(handler, event); }
        target.release(io_manager_mut()).expect("unentered source IOCTL target");
        return Some(STATUS_INSUFFICIENT_RESOURCES);
    }
    let internal = source.internal;
    let work = Work {
        route, dispatch, reply, token, source_address, source_ticket, source_generation,
        nonce: request.nonce, code: request.code,
        internal,
        output_capacity: request.output_capacity, output_va: request.output_va,
        iosb_va: request.iosb_va,
        source, target, event,
        packet_lease: Some(packet_lease), packet, input, output, output_target, iosb_target,
        irp: None, entered: false, packet_prepared: false,
        reply_entered: false, reply_acked: false,
        pending: false, origin_armed: false, terminal: None, output_captured: false,
        pool_map_handled: false,
        monitor_source: None, monitor_projected: None, monitor_transfer: None,
        monitor_source_retired: false, monitor_source_acknowledged: false,
        terminal_claimed: false, terminal_published: false,
        terminal_packet: None, terminal_traced: false,
        terminal_acknowledged: false, terminal_ack_receipt: None,
        origin_committed: false, discarding: false,
        event_claimed: false, event_signaled: false, event_barrier: None, ack_claimed: false,
        cancel_requested: false, cancellation_terminal: false,
        resources_claimed: false, resources_committed: false,
        awaiting_page_handoff: false, kernel_job_owner: None, indeterminate: false,
    };
    if let Some(index) = slot {
        (&mut *core::ptr::addr_of_mut!(WORK))[index] = Some(work);
    } else {
        let rows = &mut *core::ptr::addr_of_mut!(WORK);
        rows.push(Some(work));
    }
    None
}

impl CaptureWork {
    unsafe fn eligible_with_handler(&self, handler_available: bool) -> bool {
        !self.uncertain && (!matches!(self.phase, CapturePhase::Admit)
            || handler_available
            || runtime::retained_service_cancelled(
                self.route, self.dispatch, self.reply, self.token,
            ))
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

    fn fail(&mut self, status: i32) -> CaptureStep {
        self.status = status;
        self.phase = CapturePhase::ReadyReply;
        CaptureStep::Progress
    }

    fn capture_fault(&mut self, fault: CaptureFault) -> CaptureStep {
        match fault {
            CaptureFault::BusyNoEffect => CaptureStep::Wait,
            CaptureFault::Definite(status) => self.fail(status),
            CaptureFault::Indeterminate => { self.uncertain = true; CaptureStep::Wait }
        }
    }

    unsafe fn advance(&mut self, handler: *mut ExecNtHandler) -> CaptureStep {
        if self.uncertain { return CaptureStep::Wait; }
        if matches!(self.phase, CapturePhase::ReplyEntered) {
            let acknowledged = match runtime::reconcile_retained_service_reply(
                self.route, self.dispatch, self.reply, self.token,
            ) {
                Ok(acknowledged) => acknowledged,
                Err(_) => { self.uncertain = true; return CaptureStep::Wait; }
            };
            if !acknowledged { return CaptureStep::Wait; }
            if runtime::retire_stopped_acknowledged_retained_service(
                self.route, self.dispatch, self.reply, self.token,
            ).is_err() { self.uncertain = true; return CaptureStep::Wait; }
            return CaptureStep::Finished;
        }
        if runtime::retained_service_cancelled(self.route, self.dispatch, self.reply, self.token) {
            if !runtime::retained_service_owner_stopped(
                self.route, self.dispatch, self.reply, self.token,
            ) { return CaptureStep::Wait; }
            if runtime::acknowledge_retained_service_cancellation(
                self.route, self.dispatch, self.reply, self.token,
            ).is_err() { self.uncertain = true; return CaptureStep::Wait; }
            return CaptureStep::Finished;
        }
        if !self.source_current() { self.uncertain = true; return CaptureStep::Wait; }
        match self.phase {
            CapturePhase::Request => match crate::win32k_subsystem::try_capture_root_provider_pool_packet_by_generation(
                self.packet_address, self.packet_length, self.packet_generation,
            ) {
                Ok((lease, packet)) => {
                    let request = match wire::decode_request(&packet) {
                        Ok(request) => request,
                        Err(error) => return self.fail(wire_status(error)),
                    };
                    if request.code == nt_video_miniport::dirty_rect::IOCTL_PRESENT_DIRTY_RECT {
                        crate::present_park_watch::watch().present_decoded();
                    }
                    self.packet = Some((lease, packet));
                    self.phase = CapturePhase::IrpHeader;
                    CaptureStep::Progress
                }
                Err(crate::win32k_subsystem::RootPoolError::BusyNoEffect) => CaptureStep::Wait,
                Err(crate::win32k_subsystem::RootPoolError::InvalidIdentity) =>
                    self.fail(STATUS_INVALID_PARAMETER),
                Err(crate::win32k_subsystem::RootPoolError::InsufficientResources) =>
                    self.fail(STATUS_INSUFFICIENT_RESOURCES),
                Err(crate::win32k_subsystem::RootPoolError::Indeterminate) => {
                    self.uncertain = true; CaptureStep::Wait
                }
            },
            CapturePhase::IrpHeader => {
                let request = wire::decode_request(&self.packet.as_ref().expect("captured IOCTL packet").1)
                    .expect("validated source IOCTL request");
                match capture_source_header(&request) {
                    Ok(header) => { self.header = Some(header); self.phase = CapturePhase::IrpFull; CaptureStep::Progress }
                    Err(error) => self.capture_fault(error),
                }
            }
            CapturePhase::IrpFull => {
                let request = wire::decode_request(&self.packet.as_ref().expect("captured IOCTL packet").1)
                    .expect("validated source IOCTL request");
                let (header, packet_size, stack_count) = self.header.expect("captured IOCTL header");
                match capture_source_full(&request, header, packet_size, stack_count) {
                    Ok((irp, internal, system_len)) => {
                        self.irp = Some(irp);
                        self.internal = internal;
                        self.system_len = system_len;
                        self.phase = CapturePhase::SystemBuffer;
                        CaptureStep::Progress
                    }
                    Err(error) => self.capture_fault(error),
                }
            }
            CapturePhase::SystemBuffer => {
                let request = wire::decode_request(&self.packet.as_ref().expect("captured IOCTL packet").1)
                    .expect("validated source IOCTL request");
                match capture_system_buffer(&request, self.system_len) {
                    Ok(system_buffer) => {
                        self.system_buffer = system_buffer;
                        self.phase = CapturePhase::Mdl;
                        CaptureStep::Progress
                    }
                    Err(error) => self.capture_fault(error),
                }
            }
            CapturePhase::Mdl => {
                let request = wire::decode_request(&self.packet.as_ref().expect("captured IOCTL packet").1)
                    .expect("validated source IOCTL request");
                match capture_mdl(&request) {
                    Ok(mdl) => { self.mdl = mdl; self.phase = CapturePhase::Admit; CaptureStep::Progress }
                    Err(error) => self.capture_fault(error),
                }
            }
            CapturePhase::Admit => {
                if handler.is_null() { return CaptureStep::Wait; }
                let request = wire::decode_request(&self.packet.as_ref()
                    .expect("captured IOCTL packet").1).expect("validated source IOCTL request");
                let output_target = if nt_io_abi::ioctl::method(request.code)
                    == nt_io_abi::ioctl::METHOD_IN_DIRECT {
                    Target::None
                } else {
                    match Target::try_capture(self.route, request.output_va,
                        u64::from(request.output_capacity)) {
                        Ok(Some(target)) => target,
                        Ok(None) => return self.fail(STATUS_INVALID_PARAMETER),
                        Err(error) => return self.capture_fault(error.into()),
                    }
                };
                let iosb_target = match Target::try_capture(self.route, request.iosb_va, 16) {
                    Ok(Some(target)) => target,
                    Ok(None) => return self.fail(STATUS_INVALID_PARAMETER),
                    Err(error) => return self.capture_fault(error.into()),
                };
                let (packet_lease, packet) = self.packet.take().expect("captured IOCTL packet");
                let source = RootSource {
                    internal: self.internal, irp: self.irp.expect("captured IOCTL IRP"),
                    system_buffer: self.system_buffer, mdl: self.mdl,
                };
                match finish_capture(
                    &self.channel, self.reply, self.route, self.dispatch, self.reply, self.token,
                    self.provider_stack_pointer, handler, packet_lease, packet, source,
                    output_target, iosb_target,
                ) {
                    None => CaptureStep::Transferred,
                    Some(status) => self.fail(status),
                }
            }
            CapturePhase::ReadyReply => {
                self.phase = CapturePhase::ReplyEntered;
                if runtime::wake_service(
                    self.route, self.dispatch, self.reply, self.token, self.status,
                ).is_err() && matches!(runtime::retained_service_reply_not_entered(
                    self.route, self.dispatch, self.reply, self.token,
                ), Ok(true)) {
                    self.phase = CapturePhase::ReadyReply;
                    return CaptureStep::Wait;
                }
                CaptureStep::Progress
            }
            CapturePhase::ReplyEntered => unreachable!(),
        }
    }
}

pub(super) unsafe fn target_dispatch_ready(device_id: nt_io_manager::DeviceId) -> bool {
    let Some((target_index, _, _)) = hosted_driver_device_route_by_device_id(device_id.raw()) else {
        return true;
    };
    let provider_index = hosted_provider_dispatch_route_for_instance(target_index)
        .map_or(target_index, |route| route.provider_instance);
    let Some(route) = hosted_ingress_sources::primary_route(provider_index) else { return true; };
    !matches!(runtime::ready_for_admission(route), Ok(false))
}

/// Authenticated broker receipt, not inference from native Reply acknowledgement.
pub(super) unsafe fn arm_pending(
    route: Route,
    identity: nt_io_manager::source_pending_armed::PendingArmedIdentity,
) -> Result<(), i32> {
    use nt_io_manager::source_pending_armed::{PendingArmedIdentity, PendingSourceKind};
    let rows = &mut *core::ptr::addr_of_mut!(WORK);
    let Some(work) = rows.iter_mut().filter_map(Option::as_mut).find(|work| {
        work.route == route && work.nonce == identity.nonce
    }) else { return Err(STATUS_INVALID_PARAMETER); };
    let expected = PendingArmedIdentity {
        kind: PendingSourceKind::Ioctl, nonce: work.nonce, token: work.token,
        source_irp_va: work.source_address, source_ticket_serial: work.source_ticket,
        native_allocation_generation: work.source_generation,
    };
    if identity != expected || !work.pending || !work.reply_entered || work.indeterminate
        || !runtime::retained_service_reply_acknowledged(
            work.route, work.dispatch, work.reply, work.token,
        ).unwrap_or(false)
    { return Err(STATUS_INVALID_PARAMETER); }
    work.origin_armed = true;
    Ok(())
}

impl Work {
    fn unowned_inline_candidate(&self) -> bool {
        !self.pending && !self.discarding && !self.indeterminate
            && !self.reply_entered && !self.terminal_acknowledged
            && self.kernel_job_owner.is_none()
            && (!self.entered || self.terminal.is_some())
    }

    /// A kernel job yielded while this Work was unfinished; its retry binds the terminal. A
    /// stopped owner has no retry, so its cleanup stays visible.
    unsafe fn held_for_kernel_job(&self) -> bool {
        self.unowned_inline_candidate()
            && !runtime::retained_service_owner_stopped(
                self.route, self.dispatch, self.reply, self.token)
            && crate::service_sec_image::kernel_provider_activation::yield_retry::awaits_service(
                crate::win32k_glue::ServiceWaitYield {
                    route: self.route, dispatch: self.dispatch,
                    reply: self.reply, token: self.token,
                })
    }

    fn nested_terminal_key(&self) -> Option<NestedIoctlKey> {
        NestedSourceWorkKey::new(
            self.route, self.dispatch, self.reply, self.nonce, self.token,
            self.source_address, self.source_ticket, self.source_generation,
        )
    }
    /// dxgkrnl's bridge interface names its own code; win32k receives routed entries instead.
    unsafe fn project_wddm_bridge(&mut self, length: usize) -> bool {
        use super::hosted_dxg_registration::wddm_bridge::{project_query_interface, ProjectionResult};
        if self.code != nt_io_manager::wddm_bridge_interface::IOCTL_WDDM_BRIDGE_QUERY_INTERFACE
            || self.terminal.is_none_or(|(status, _)| status != 0)
        {
            return true;
        }
        match project_query_interface(self.route, self.target.device_id().raw(),
            &mut self.output[..length])
        {
            ProjectionResult::Projected => true,
            ProjectionResult::Retry => false,
            ProjectionResult::Refused(status) => {
                self.terminal = Some((status as u32, 0));
                self.output.fill(0);
                true
            }
        }
    }

    unsafe fn project_monitor_array(&mut self, length: usize) -> bool {
        use nt_io_manager::source_irp_auxiliary::SourcePoolAllocationIdentity;
        use nt_io_manager::video_monitor_array_projection::{
            classify_monitor_source_release, decode_monitor_array, monitor_projection_layout,
            MonitorArrayAllocation, MonitorArrayProjection, MonitorPdoIdentity,
        };
        if self.code != nt_video_miniport::IOCTL_VIDEO_ENUM_MONITOR_PDO
            || self.terminal.is_none_or(|(status, _)| status != 0)
        {
            return true;
        }
        if length != 8 {
            self.terminal = Some((STATUS_INVALID_PARAMETER as u32, 0));
            self.output.fill(0);
            return true;
        }
        let provider_pointer = u64::from_le_bytes(self.output[..8].try_into().unwrap());
        if self.monitor_source.is_none() {
            let device_id = self.target.device_id();
            let Some(driver) = io_manager_mut().device(device_id).map(|device| device.driver_id.raw())
            else { return false; };
            let source = match crate::driver_launch::capture_hosted_video_monitor_array(
                device_id.raw(), driver, provider_pointer,
            ) {
                Ok(source) => source,
                Err(status) => {
                    self.terminal = Some((status, 0));
                    self.output.fill(0);
                    return true;
                }
            };
            self.monitor_source = Some(source);
        }
        let monitors = match decode_monitor_array(self.monitor_source.as_ref().unwrap().bytes()) {
            Ok(monitors) => monitors,
            Err(_) => {
                self.monitor_source.take().unwrap().quarantine();
                self.terminal = Some((STATUS_INVALID_PARAMETER as u32, 0));
                self.output.fill(0);
                return true;
            }
        };
        let source = self.monitor_source.as_ref().unwrap();
        if classify_monitor_source_release(source.video_port(), monitors.len()).is_err() {
            source.quarantine();
            self.indeterminate = true;
            return false;
        }
        let layout = match monitor_projection_layout(monitors.len()) {
            Ok(layout) if layout.allocation_bytes <= 0x10_0000 => layout,
            _ => { source.quarantine(); self.indeterminate = true; return false; }
        };
        if (&mut *core::ptr::addr_of_mut!(MONITOR_ARRAYS)).try_reserve(1).is_err() {
            return false;
        }
        if self.monitor_transfer.is_none() {
            let mut entries = Vec::new();
            let mut identities = Vec::new();
            if entries.try_reserve_exact(monitors.len()).is_err()
                || identities.try_reserve_exact(monitors.len()).is_err()
            { source.quarantine(); self.indeterminate = true; return false; }
            let source_domain = source.identity().domain;
            let caller_domain = self.target.registration().domain();
            for monitor in &monitors {
                let Some(device) = io_manager_mut().hosted_device_by_identity(source_domain, monitor.pdo)
                else { source.quarantine(); self.indeterminate = true; return false; };
                let Some(source_registration) = io_manager_mut()
                    .hosted_device_pointer_registration(source_domain, monitor.pdo)
                else { source.quarantine(); self.indeterminate = true; return false; };
                if source_registration.device_id() != device
                    || io_manager_mut().hosted_device_pointer_count(source_registration).is_err()
                { source.quarantine(); self.indeterminate = true; return false; }
                let Ok(source_identity) = MonitorPdoIdentity::new(
                    source_domain, monitor.pdo, source_registration.generation(),
                ) else { source.quarantine(); self.indeterminate = true; return false; };
                let projected = match crate::win32k_device_consumer::try_ensure_projection(device) {
                    Ok(projected) => projected,
                    Err(crate::win32k_device_consumer::ProjectionError::BusyNoEffect) => return false,
                    Err(crate::win32k_device_consumer::ProjectionError::Indeterminate) => {
                        source.quarantine();
                        self.indeterminate = true;
                        return false;
                    }
                    Err(crate::win32k_device_consumer::ProjectionError::Status(_)) => return false,
                };
                let Some(registration) = io_manager_mut()
                    .hosted_device_pointer_registration(caller_domain, projected)
                else { source.quarantine(); self.indeterminate = true; return false; };
                if registration.device_id() != device
                    || io_manager_mut().hosted_device_by_identity(caller_domain, projected) != Some(device)
                { source.quarantine(); self.indeterminate = true; return false; }
                identities.push(source_identity);
                entries.push(MonitorPdoProjection { source: source_identity, projected, registration });
            }
            let Ok(ledger) = nt_io_manager::video_monitor_array_projection::MonitorPdoReferenceLedger::new(&identities)
            else { source.quarantine(); self.indeterminate = true; return false; };
            self.monitor_transfer = Some(MonitorPdoTransfer { entries, ledger });
        }
        let transfer = self.monitor_transfer.as_mut().unwrap();
        loop {
            let ticket = match transfer.ledger.begin_acquire() {
                Ok(Some(ticket)) => ticket,
                Ok(None) => break,
                Err(_) => { source.quarantine(); self.indeterminate = true; return false; }
            };
            let Some(entry) = transfer.entries.iter().find(|entry| entry.source == ticket.pdo())
            else { source.quarantine(); self.indeterminate = true; return false; };
            if io_manager_mut().reference_hosted_device_pointer(entry.registration).is_err() {
                let _ = transfer.ledger.mark_uncertain(ticket);
                source.quarantine(); self.indeterminate = true; return false;
            }
            if transfer.ledger.complete_acquire(ticket).is_err() {
                source.quarantine(); self.indeterminate = true; return false;
            }
        }
        if self.monitor_projected.is_none() {
            self.monitor_projected = match crate::win32k_subsystem::try_allocate_root_provider_pool_allocation(
                layout.allocation_bytes as u64,
            ) {
                Ok(projected) => Some(projected),
                Err(crate::win32k_subsystem::RootPoolError::BusyNoEffect) => return false,
                Err(crate::win32k_subsystem::RootPoolError::Indeterminate) => {
                    self.monitor_source.as_ref().unwrap().quarantine();
                    self.indeterminate = true;
                    return false;
                }
                Err(_) => {
                    // Caller PDO references already have exact retained ownership. Keep this
                    // Work for retry or a sealed-stop rollback rather than dropping them.
                    return false;
                }
            };
        }
        let Some(projected) = self.monitor_projected else {
            return false;
        };
        let projected_identity = MonitorArrayAllocation::new(
            self.target.registration().domain(),
            SourcePoolAllocationIdentity {
                component_address: projected.address(),
                capacity: projected.packet_lease().capacity(),
                pool_generation: projected.packet_lease().native_identity().allocation_generation,
            },
        ).expect("root allocation has exact domain and generation");
        let mut bytes = Vec::new();
        if bytes.try_reserve_exact(layout.allocation_bytes).is_err() {
            source.quarantine(); self.indeterminate = true; return false;
        }
        bytes.resize(layout.allocation_bytes, 0);
        for (index, (monitor, entry)) in monitors.iter().zip(&transfer.entries).enumerate() {
            let offset = index * nt_io_manager::video_monitor_array_projection::VIDEO_MONITOR_DEVICE_X64_BYTES;
            bytes[offset..offset + 4].copy_from_slice(&monitor.flag.to_le_bytes());
            bytes[offset + 8..offset + 16].copy_from_slice(&entry.projected.to_le_bytes());
            bytes[offset + 16..offset + 20].copy_from_slice(&monitor.hw_id.to_le_bytes());
            bytes[offset + 20] = u8::from(monitor.internal);
        }
        bytes[layout.visible_bytes..layout.visible_bytes + 8].copy_from_slice(
            &crate::win32k_subsystem::VIDEO_MONITOR_ARRAY_PROJECTION_MAGIC.to_le_bytes(),
        );
        bytes[layout.visible_bytes + 8..layout.visible_bytes + 16]
            .copy_from_slice(&self.token.to_le_bytes());
        match crate::win32k_subsystem::try_publish_root_provider_pool_packet(
            projected.packet_lease(), &bytes,
        ) {
            Ok(()) => {}
            Err(crate::win32k_subsystem::RootPoolError::BusyNoEffect) => return false,
            Err(_) => {
                self.monitor_source.as_ref().unwrap().quarantine();
                self.indeterminate = true;
                return false;
            }
        }
        let source = self.monitor_source.take().unwrap();
        self.monitor_projected = None;
        let ownership = MonitorArrayProjection::new(source.identity(), projected_identity)
            .expect("provider and dependent allocations have distinct domains");
        (&mut *core::ptr::addr_of_mut!(MONITOR_ARRAYS)).push(MonitorArrayRow {
            token: self.token, source, projected: Some(projected), ownership,
            dependent_free_claimed: false, source_retired: false,
            ownership_published: false, provider_quiesced: false,
            provider_acknowledged: false, ack_indeterminate: false,
            monitor_count: monitors.len(), transfer: self.monitor_transfer.take().unwrap(),
            stop_abort_started: false,
        });
        self.output[..8].copy_from_slice(&projected.address().to_le_bytes());
        true
    }

    unsafe fn terminal_step_ready(&self, packet_ready: PacketReady) -> bool {
        self.terminal_packet.as_ref().is_none_or(|packet|
            packet_ready(packet, self.discarding || self.terminal_acknowledged))
    }

    /// Ready as generic nested work: win32k must admit the terminal as things stand.
    unsafe fn ready_for_nested_step(&self) -> bool {
        self.ready_for_step(RetainedTerminalPacket::nested_step_ready)
    }

    /// Ready as the exact terminal its own parent selected. That parent sets its returning
    /// frame aside before the terminal enters, so the frame is no refusal here.
    unsafe fn ready_for_selected_step(&self) -> bool {
        self.ready_for_step(RetainedTerminalPacket::step_ready)
    }

    unsafe fn ready_for_step(&self, packet_ready: PacketReady) -> bool {
        use nt_io_manager::retained_source_progress::RetainedSourceProgress as Progress;
        let progress = if self.indeterminate {
            Progress::Indeterminate
        } else if runtime::retained_service_owner_stopped(self.route, self.dispatch, self.reply, self.token) {
            Progress::Stopped {
                cancellation_pending: self.irp.is_some() && !self.cancel_requested,
                completion_ready: self.irp.is_none_or(|irp| nested_device_control_completion_ready_exact(irp.raw())),
                broker_stopped: runtime::retained_service_owner_stopped_at_broker(
                    self.route, self.dispatch, self.reply, self.token,
                ) && self.event_barrier.is_none(),
                source_lane_ready: self.terminal_step_ready(packet_ready),
            }
        } else if !self.entered {
            Progress::AwaitingDispatch { provider_ready: target_dispatch_ready(self.target.device_id()) }
        } else if self.pending && !self.reply_entered {
            Progress::PublishReply
        } else if self.reply_entered && !self.reply_acked {
            Progress::AwaitingReply { acknowledged: runtime::retained_service_reply_acknowledged(
                self.route, self.dispatch, self.reply, self.token,
            ).unwrap_or(false) }
        } else if self.pending && !self.origin_armed {
            Progress::AwaitingOriginArmed
        } else if self.pending && self.terminal.is_none() {
            Progress::AwaitingCompletion {
                completion_ready: self.irp.is_some_and(|irp| nested_device_control_completion_ready_exact(irp.raw())),
                cancellation_pending: false,
            }
        } else if !self.origin_committed {
            Progress::Terminal { source_lane_ready: self.terminal_step_ready(packet_ready) }
        } else {
            Progress::Retirement
        };
        progress.ready_for_nested_step()
    }

    fn progress_state(&self) -> [u64; 16] {
        [self.entered as u64, self.pending as u64, self.reply_entered as u64,
            self.reply_acked as u64, self.terminal.is_some() as u64, self.output_captured as u64,
            self.terminal_acknowledged as u64, self.terminal_packet.as_ref().map_or(0, |packet| packet.progress()),
            self.origin_committed as u64, self.event_claimed as u64, self.event_signaled as u64,
            self.ack_claimed as u64, self.cancel_requested as u64, self.resources_committed as u64,
            self.indeterminate as u64, self.terminal_packet.is_some() as u64]
    }

    fn completion_matches(&self, completion: &crate::driver_launch::HostedCompletedDeviceControlIrp) -> bool {
        let expected_major = if self.internal {
            major::IRP_MJ_INTERNAL_DEVICE_CONTROL
        } else {
            major::IRP_MJ_DEVICE_CONTROL
        };
        completion.client_id == IO_MANAGER_COMPONENT_ID
            && completion.device_id == self.target.device_id().raw()
            && completion.major == expected_major
    }

    unsafe fn publish_reply(&mut self, status: u32, direct: bool) -> bool {
        if self.reply_entered {
            return true;
        }
        if !self.packet_prepared {
            let result = if status == STATUS_PENDING as u32 {
                wire::publish_pending(&mut self.packet, self.token)
            } else {
                let (_, information) = self.terminal.expect("inline source IOCTL terminal");
                let output_len = wire::completion_output_len(
                    self.code, status, information, self.output_capacity,
                );
                wire::publish_inline_terminal(
                    &mut self.packet,
                    self.token,
                    status,
                    information,
                    &self.output[..output_len],
                )
            };
            if result.is_err() { return false; }
            self.packet_prepared = true;
        }
        let Some(packet_lease) = self.packet_lease else { return false };
        if let Err(error) = crate::win32k_subsystem::try_publish_root_provider_pool_packet(
            packet_lease, &self.packet,
        ) {
            self.indeterminate |= matches!(error, crate::win32k_subsystem::RootPoolError::InvalidIdentity
                | crate::win32k_subsystem::RootPoolError::Indeterminate);
            return false;
        }
        self.packet_lease = None;
        drop(core::mem::take(&mut self.packet));
        // An inline Reply can run the provider immediately on another core. Keep it blocked
        // until its own ServiceWait page is current. A Busy claim retries only the handoff.
        if direct && !self.pending && self.kernel_job_owner.is_none() {
            self.awaiting_page_handoff = true;
        } else {
            self.wake_published_reply(status);
        }
        false
    }

    unsafe fn wake_published_reply(&mut self, status: u32) {
        self.reply_entered = true;
        let _ = runtime::wake_service(
            self.route,
            self.dispatch,
            self.reply,
            self.token,
            status as i32,
        );
    }

    unsafe fn capture_output(&mut self) -> bool {
        if self.indeterminate { return false; }
        if self.output_captured {
            return true;
        }
        let (status, information) = self.terminal.expect("source IOCTL terminal");
        let length = wire::completion_output_len(
            self.code, status, information, self.output_capacity,
        );
        if let Some(irp) = self.irp {
            if length != 0 {
                match crate::completion_retry::retried(copy_completed_irp_output_exact(irp.raw(), 0, &mut self.output[..length])) {
                    Ok(copied) if copied == length => {}
                    _ => return false,
                }
            }
        }
        if !self.project_monitor_array(length) { return false; }
        if !self.project_wddm_bridge(length) { return false; }
        if self.pool_map_handled && status == 0
            && self.code == nt_video_miniport::IOCTL_VIDEO_MAP_VIDEO_MEMORY
            && !super::hosted_video_pool_map::publish_map(
                self.route, &self.target, information, &mut self.output[..length],
            )
        {
            self.indeterminate = true;
            return false;
        }
        if self.pool_map_handled
            && self.code == nt_video_miniport::IOCTL_VIDEO_UNMAP_VIDEO_MEMORY
            && !super::hosted_video_pool_map::complete_unmap(self.token, status)
        {
            self.indeterminate = true;
            return false;
        }
        let (status, information) = self.terminal.expect("projected source IOCTL terminal");
        let length = wire::completion_output_len(
            self.code, status, information, self.output_capacity,
        );
        super::hosted_video_caller_aperture::observe_terminal(
            &self.target, self.code, status, &self.input, information, &self.output[..length],
        );
        self.output_captured = true;
        true
    }

    unsafe fn output_slice(&self) -> &[u8] {
        let (status, information) = self.terminal.expect("source IOCTL terminal");
        let length = wire::completion_output_len(
            self.code, status, information, self.output_capacity,
        );
        &self.output[..length]
    }

    fn retain_source_liveness(
        &mut self,
        live: Result<bool, crate::win32k_subsystem::RootPoolError>,
    ) -> bool {
        match live {
            Ok(true) => true,
            Err(crate::win32k_subsystem::RootPoolError::BusyNoEffect) => false,
            Ok(false) | Err(_) => {
                self.indeterminate = true;
                false
            }
        }
    }

    unsafe fn deliver_terminal(&mut self) -> bool {
        if self.terminal_acknowledged { return true; }
        if self.indeterminate { return false; }
        let (status, information) = self.terminal.expect("source IOCTL terminal");
        if self.terminal_packet.is_none() {
            let source_live = self.source.live();
            if !self.retain_source_liveness(source_live) { return false; }
            if !self.discarding {
                for target in [&self.output_target, &self.iosb_target] {
                    match target.try_address_if_live(self.route) {
                        Ok(Some(_)) => {}
                        Err(crate::win32k_subsystem::RootPoolError::BusyNoEffect) => return false,
                        Ok(None) | Err(_) => {
                            self.indeterminate = true;
                            return false;
                        }
                    }
                }
            }
            let output = self.output_slice();
            let Ok(length) = wire::terminal_packet_len(output.len()) else { return false };
            let mut packet = Vec::new();
            if packet.try_reserve_exact(length).is_err() { return false; }
            packet.resize(length, 0);
            let handoff = wire::SourceIoctlTerminalHandoff {
                delivery: if self.pending { wire::TerminalDelivery::Pending } else { wire::TerminalDelivery::Inline },
                nonce: self.nonce, token: self.token, source_irp_va: self.source_address,
                source_ticket_serial: self.source_ticket, native_allocation_generation: self.source_generation,
                code: self.code, iosb_va: self.iosb_va, output_va: self.output_va,
                output_capacity: self.output_capacity, status, information, output,
            };
            if wire::encode_terminal_handoff(handoff, &mut packet).is_err() { return false; }
            self.terminal_packet = Some(RetainedTerminalPacket::new(packet));
        }
        let terminal_ready = self.terminal_step_ready(RetainedTerminalPacket::step_ready);
        let nested_ready = self.ready_for_nested_step();
        let transport = self.terminal_packet.as_mut().expect("retained IOCTL terminal transport");
        let ready = if self.discarding { transport.publish() }
            else { transport.prepare(dispatch_selected_source_ioctl_terminal) };
        if !ready && crate::service_sec_image::component_shared_publication_is_busy() {
            runtime::nested::trace_source_terminal_lane(
                self.route, self.dispatch, self.reply,
                transport.packet_address().unwrap_or(0), terminal_ready, nested_ready,
            );
        }
        if !self.terminal_traced {
            if let Some(address) = transport.packet_address() {
                self.terminal_traced = true;
                // The first 128 terminals, then power-of-two samples: a late stall must
                // still be able to name its IOCTL after an early burst.
                let sample = TERMINAL_OWNER_TRACES.fetch_add(1, Ordering::Relaxed) + 1;
                if sample <= 128 || sample.is_power_of_two() {
                    let owner = self.route.identity();
                    print_str(b"[source-ioctl-terminal-owner] packet/nonce/token/source/ticket/gen/code/route-domain/route-gen/executor/lane/lane-gen/epoch/reply/pending/reply-entered/status/info=");
                    for value in [address, self.nonce, self.token, self.source_address,
                        self.source_ticket, self.source_generation, u64::from(self.code),
                        owner.domain, owner.domain_generation, owner.executor,
                        self.dispatch.lane().index as u64,
                        self.dispatch.lane().generation, self.dispatch.epoch(), self.reply,
                        u64::from(self.pending), u64::from(self.reply_entered),
                        u64::from(status), information] {
                        print_str(b"/");
                        print_hex_u64(value);
                    }
                    print_str(b"\n");
                    let snapshot = crate::service_sec_image::kernel_provider_activation::ps_source_frame_snapshot(
                        crate::win32k_glue::ServiceWaitYield {
                            route: self.route, dispatch: self.dispatch,
                            reply: self.reply, token: self.token,
                        },
                    );
                    print_str(b"[source-ioctl-ps-frame] activation/selected/resuming/auth/route-domain/route-gen/executor/physical-reply/physical-token=");
                    for value in snapshot {
                        print_str(b"/"); print_hex_u64(value);
                    }
                    print_str(b"\n");
                }
            }
        }
        if !ready { self.indeterminate |= transport.indeterminate(); return false; }
        if self.discarding { return true; }
        let expected = wire::SourceIoctlTerminalHandoff {
            delivery: if self.pending { wire::TerminalDelivery::Pending } else { wire::TerminalDelivery::Inline },
            nonce: self.nonce, token: self.token, source_irp_va: self.source_address,
            source_ticket_serial: self.source_ticket, native_allocation_generation: self.source_generation,
            code: self.code, iosb_va: self.iosb_va, output_va: self.output_va,
            output_capacity: self.output_capacity, status, information, output: self.output_slice(),
        };
        let valid = matches!(wire::decode_terminal_ack(self.terminal_packet.as_ref().unwrap().ack()),
            Ok(ack) if ack.handoff == expected && ack.publication == wire::TerminalPublication::Published);
        let Some(receipt) = self.terminal_packet.as_mut().unwrap()
            .acknowledge_prepare_receipt(valid) else {
                self.indeterminate = true; return false;
            };
        self.terminal_ack_receipt = Some(receipt);
        self.terminal_acknowledged = true;
        true
    }

    unsafe fn accept_terminal_ack(&mut self) -> bool {
        if !self.terminal_acknowledged { return false; }
        if !self.terminal_published {
            if self.terminal_claimed { return false; }
            self.terminal_claimed = true;
            self.terminal_published = true;
        }
        true
    }

    unsafe fn signal_event(&mut self, handler: *mut ExecNtHandler) -> bool {
        if !self.terminal_published || !self.terminal_acknowledged { return false; }
        if !self.event_signaled {
            if self.event_claimed { return false; }
            if let Some(event) = &self.event {
                let actual = crate::provider_local_event::LocalEventState::new(
                    &mut (*handler).obj_ns,
                    &mut (*handler).anon_event_seq,
                    &mut (*handler).events,
                    &mut (*handler).event_objects,
                ).identity(event.provider, event.local);
                if !matches!(actual, Ok((id, _, _, _)) if id == event.id) {
                    return false;
                }
                let barrier = match crate::source_event_completion::capture(handler, event.id) {
                    Ok(barrier) => barrier,
                    Err(_) => return false,
                };
                self.event_barrier = Some(barrier);
                self.event_claimed = true;
            } else {
                self.event_claimed = true;
            }
            self.event_signaled = true;
        }
        true
    }

    unsafe fn commit_origin(&mut self, handler: *mut ExecNtHandler) -> bool {
        if self.indeterminate { return false; }
        if self.origin_committed { return self.event_barrier.is_none(); }
        if !self.terminal_acknowledged || !self.event_signaled { return false; }
        if !self.terminal_packet.as_mut().expect("retained terminal transport").finish(
            88, false, self.event_barrier.map_or(0, |barrier| barrier.sequence()), dispatch_selected_source_ioctl_terminal,
        ) {
            self.indeterminate |= self.terminal_packet.as_ref().is_some_and(|packet| packet.indeterminate());
            return false;
        }
        self.origin_committed = true;
        super::source_observability::origin(super::source_observability::Kind::Ioctl);
        if let Some(barrier) = self.event_barrier {
            if crate::source_event_completion::release(handler, barrier).is_err() {
                self.indeterminate = true;
                return false;
            }
            self.event_barrier = None;
        }
        true
    }

    unsafe fn commit_terminal(&mut self, handler: *mut ExecNtHandler) -> bool {
        if self.resources_committed { return true; }
        if !self.terminal_acknowledged
            || !self.terminal_published
            || self.target.validate(io_manager_mut()).is_err() { return false; }
        if let Some(irp) = self.irp {
            if self.ack_claimed { return false; }
            self.ack_claimed = true;
            match crate::completion_retry::step(acknowledge_completed_irp_strict(irp.raw())) {
                nt_hosted_runtime::CompletionStep::Done(()) => {}
                // Still running: no effect is uncertain, and the identical ACK collects it.
                nt_hosted_runtime::CompletionStep::Retry => { self.ack_claimed = false; return false; }
                nt_hosted_runtime::CompletionStep::Failed(_) => return false,
            }
            super::source_observability::canonical(super::source_observability::Kind::Ioctl);
            self.irp = None;
        }
        if !self.signal_event(handler) || !self.commit_origin(handler) { return false; }
        if let Some(row) = (&mut *core::ptr::addr_of_mut!(MONITOR_ARRAYS))
            .iter_mut().find(|row| row.token == self.token)
        {
            if !row.ownership_published {
                if row.ownership.publish().is_err() { row.source.quarantine(); return false; }
                row.ownership_published = true;
            }
            if !row.provider_quiesced {
                if row.ownership.confirm_provider_effect_quiesced().is_err() {
                    row.source.quarantine(); return false;
                }
                row.provider_quiesced = true;
            }
            if !row.transfer.ledger.caller_handoff()
                && row.transfer.ledger.handoff_to_caller().is_err()
            { row.source.quarantine(); return false; }
        }
        if let Some(event) = self.event.take() { release_event(handler, event); }
        self.target.release(io_manager_mut()).expect("terminal source IOCTL target");
        self.resources_committed = true;
        true
    }

    unsafe fn retire(&mut self) -> bool {
        if !self.resources_committed || !self.reply_acked { return false; }
        if runtime::retire_stopped_acknowledged_retained_service(
            self.route, self.dispatch, self.reply, self.token,
        ).is_err() {
            // An unexpected service phase has no retirement effect. Retain the Work and
            // validated ACK as uncertain rather than dropping ownership through a panic.
            self.indeterminate = true;
            return false;
        }
        super::hosted_kernel_win32k_source_admission::retire(
            self.route, self.source_address, self.source_ticket, self.source_generation,
        );
        super::source_observability::retired(super::source_observability::Kind::Ioctl);
        true
    }

    unsafe fn settle_monitor_array_on_stop(&mut self) -> bool {
        if let Some(source) = self.monitor_source.as_mut() {
            if self.terminal_packet.is_some() || self.terminal_acknowledged || self.origin_committed {
                source.quarantine();
                return false;
            }
            if let Some(transfer) = self.monitor_transfer.as_mut() {
                if !transfer.release_unpublished() { return false; }
            }
            if !self.monitor_source_retired {
                if !source.retire_unpublished_after_sealed_stop() { return false; }
                self.monitor_source_retired = true;
            }
            if !self.monitor_source_acknowledged {
                match source.acknowledge_hosted_video_monitor_array(
                    self.monitor_transfer.as_ref().map_or(0, |transfer| transfer.entries.len()),
                ) {
                    Some(true) => self.monitor_source_acknowledged = true,
                    None => return false,
                    Some(false) => { source.quarantine(); self.indeterminate = true; return false; }
                }
            }
            self.monitor_source = None;
            self.monitor_transfer = None;
        }
        if let Some(projected) = self.monitor_projected {
            match crate::win32k_subsystem::try_retire_root_provider_pool_allocation(projected) {
                Ok(()) => self.monitor_projected = None,
                Err(crate::win32k_subsystem::RootPoolError::BusyNoEffect) => return false,
                Err(_) => return false,
            }
        }
        let rows = &mut *core::ptr::addr_of_mut!(MONITOR_ARRAYS);
        let Some(index) = rows.iter().position(|row| row.token == self.token) else { return true };
        let row = &mut rows[index];
        if self.terminal_packet.is_some() || self.terminal_acknowledged || self.origin_committed {
            // Publication may have reached the dependent without an ACK. Retain both exact
            // allocations rather than treating a sealed stop as proof of absent pointer use.
            row.source.quarantine();
            row.ownership.mark_effect_uncertain();
            return true;
        }
        if !row.stop_abort_started {
            if !row.transfer.release_unpublished() { return false; }
            if row.ownership.abort_unpublished().is_err()
                || row.ownership.confirm_provider_effect_quiesced().is_err()
            {
                row.source.quarantine();
                return false;
            }
            row.stop_abort_started = true;
        }
        if !row.source_retired {
            if !row.source.retire_transferred(&row.ownership) { return false; }
            if row.ownership.confirm_provider_retired(row.ownership.source()).is_err() {
                row.source.quarantine();
                return false;
            }
            row.source_retired = true;
        }
        if !row.provider_acknowledged {
            if row.ack_indeterminate { return false; }
            match row.source.acknowledge_hosted_video_monitor_array(row.monitor_count) {
                Some(true) => row.provider_acknowledged = true,
                None => return false,
                Some(false) => {
                    row.ack_indeterminate = true;
                    row.source.quarantine();
                    return false;
                }
            }
        }
        let projected = row.projected.expect("retained unpublished monitor allocation");
        match crate::win32k_subsystem::try_retire_root_provider_pool_allocation(projected) {
            Ok(()) => { rows.swap_remove(index); true }
            Err(crate::win32k_subsystem::RootPoolError::BusyNoEffect) => false,
            Err(_) => false,
        }
    }

    unsafe fn finish_stopped(&mut self, handler: *mut ExecNtHandler) -> bool {
        if self.indeterminate { return false; }
        if let Some(irp) = self.irp {
            if !self.cancel_requested {
                self.cancel_requested = true;
                let _ = cancel_irp_if_pending(irp.raw());
            }
            let Some(completion) = completed_device_control_irp_exact(irp.raw()) else { return false };
            if !self.completion_matches(&completion) {
                crate::provider_bugcheck::report(0xc4, [self.source_address, irp.raw(), 0, 94]);
            }
        }
        // Only a sealed stop while physically parked in this broker Call proves local guards
        // cannot be held. A stopped-running or whole-domain owner remains quarantined.
        if !runtime::retained_service_owner_stopped_at_broker(
            self.route, self.dispatch, self.reply, self.token,
        ) { return false; }
        if self.event_barrier.is_some() || self.resources_committed {
            // Canonical transfer/signal preparation already began; do not turn an uncertain
            // committed terminal into a new cancellation transaction.
            return false;
        }
        {
            if let Some(irp) = self.irp {
                if self.ack_claimed { return false; }
                self.ack_claimed = true;
                match crate::completion_retry::step(acknowledge_completed_irp_strict(irp.raw())) {
                    nt_hosted_runtime::CompletionStep::Done(()) => {}
                    // Still running: no effect is uncertain, and the identical ACK collects it.
                    nt_hosted_runtime::CompletionStep::Retry => { self.ack_claimed = false; return false; }
                    nt_hosted_runtime::CompletionStep::Failed(_) => {
                        self.indeterminate = true;
                        return false;
                    }
                }
                self.irp = None;
            }
            if !self.settle_monitor_array_on_stop() { return false; }
            if self.terminal_packet.is_none() { self.terminal = Some((0xc000_0120, 0)); }
            self.discarding = true;
            if !self.deliver_terminal() { return false; }
            if !self.terminal_packet.as_mut().expect("retained terminal transport").finish(
                88, true, 0, dispatch_selected_source_ioctl_terminal,
            ) {
                self.indeterminate |= self.terminal_packet.as_ref().is_some_and(|packet| packet.indeterminate());
                return false;
            }
            self.origin_committed = true;
        }
        if !self.resources_committed {
            if let Some(event) = self.event.take() { release_event(handler, event); }
            self.target.release(io_manager_mut()).expect("stopped source target");
            self.resources_committed = true;
        }
        runtime::acknowledge_retained_service_cancellation(
            self.route, self.dispatch, self.reply, self.token,
        ).expect("sealed broker-stopped source Reply");
        super::hosted_kernel_win32k_source_admission::retire(
            self.route, self.source_address, self.source_ticket, self.source_generation,
        );
        true
    }

    unsafe fn advance(&mut self, handler: *mut ExecNtHandler, direct: bool,
        hold_inline_terminal: bool) -> bool {
        // A direct child with a validated terminal cannot retire its service owner until the
        // exact parked parent's page has been physically restored. The selected nested path
        // carries its own move-only parent checkpoint and is unaffected.
        if self.awaiting_page_handoff { return false; }
        if runtime::retained_service_owner_stopped(self.route, self.dispatch, self.reply, self.token) {
            return self.finish_stopped(handler);
        }
        if self.indeterminate { return false; }
        if !self.entered {
            if !target_dispatch_ready(self.target.device_id()) { return false; }
            let source_live = self.source.live();
            if !self.retain_source_liveness(source_live)
                || self.target.validate(io_manager_mut()).is_err() {
                return false;
            }
            let aperture = if self.internal { Ok(()) } else {
                match super::hosted_video_pool_map::prepare(
                    self.route, self.dispatch, self.reply, self.token, &self.target,
                    self.code, &mut self.input, self.output_capacity,
                ) {
                    Ok(true) => { self.pool_map_handled = true; Ok(()) }
                    Ok(false) => super::hosted_video_caller_aperture::prepare(
                        self.route, self.dispatch, self.reply, self.token, &self.target,
                        self.code, &self.input, self.output_capacity,
                    ),
                    Err(status) => Err(status),
                }
            };
            self.entered = true;
            let result = if let Err(status) = aperture {
                if self.code == nt_video_miniport::IOCTL_VIDEO_MAP_VIDEO_MEMORY {
                    print_str(b"[win32k-video-map] aperture rejected status=");
                    print_hex_u64(status.raw() as u32 as u64);
                    print_str(b" device-id=");
                    print_u64(self.target.device_id().raw());
                    print_str(b"\n");
                }
                Err(status)
            } else if self.internal {
                io_manager_mut().internal_device_control_exact_device(
                    ClientId(IO_MANAGER_COMPONENT_ID), self.target.device_id(), self.code,
                    &self.input, &mut self.output,
                )
            } else {
                io_manager_mut().device_control_exact_device(
                    ClientId(IO_MANAGER_COMPONENT_ID), self.target.device_id(), self.code,
                    &self.input, &mut self.output,
                )
            };
            match result {
                Ok(nt_io_manager::ExternalDispatchResult::Pending { irp_id }) => {
                    self.irp = Some(irp_id);
                    self.pending = true;
                }
                Ok(nt_io_manager::ExternalDispatchResult::Completed { status, information, .. }) => {
                    if status.is_success() {
                        super::source_observability::terminal(super::source_observability::Kind::Ioctl, self.code);
                    }
                    super::source_observability::canonical(super::source_observability::Kind::Ioctl);
                    self.terminal = Some((status.raw() as u32, information));
                }
                Err(status) => self.terminal = Some((status.raw() as u32, 0)),
            }
        }
        // The selected Ps frame has no hosted ServiceWait parent to restore. Leave an inline
        // result untouched until that frame's pump observes and binds this source Work.
        // A Pending dispatch keeps its existing independent Reply path.
        if hold_inline_terminal && !self.pending && self.terminal.is_some() {
            return false;
        }
        if self.pending && !self.reply_entered {
            return self.publish_reply(STATUS_PENDING as u32, direct);
        }
        if !self.pending && !self.reply_entered {
            if !self.capture_output() || !self.deliver_terminal()
                || !self.accept_terminal_ack() || !self.commit_terminal(handler) {
                return false;
            }
            let (status, _) = self.terminal.expect("inline source IOCTL terminal");
            return self.publish_reply(status, direct);
        }
        if !self.reply_acked {
            self.reply_acked = runtime::reconcile_retained_service_reply(
                self.route, self.dispatch, self.reply, self.token,
            ).expect("source IOCTL Reply identity");
            if !self.reply_acked { return false; }
        }
        if self.pending && !self.origin_armed { return false; }
        if self.pending && self.terminal.is_none() {
            let Some(irp) = self.irp else { return false };
            let Some(completion) = completed_device_control_irp_exact(irp.raw()) else {
                return false;
            };
            if !self.completion_matches(&completion) {
                crate::provider_bugcheck::report(0xc4, [self.source_address, irp.raw(), 0, 5]);
            }
            self.terminal = Some((completion.status, completion.information));
            super::source_observability::terminal(super::source_observability::Kind::Ioctl, self.code);
        }
        if self.pending && (!self.capture_output() || !self.deliver_terminal()
            || !self.accept_terminal_ack() || !self.commit_terminal(handler)) {
            return false;
        }
        // The Reply of a pending request already let its caller go on and take its own page
        // back. Only a parent that is still parked is owed one.
        if direct && !self.pending && self.terminal_ack_receipt.is_some() {
            self.awaiting_page_handoff = true;
            return false;
        }
        self.retire()
    }
}

/// Read-only progress of the exact retained inline terminal. `None` means this identity has
/// no inline terminal to wait for: the Work is unentered, Pending, discarding, or retired.
pub(crate) unsafe fn inline_terminal_state(
    route: Route,
    dispatch: nt_component_suspension::LaneDispatchIdentity,
    reply: u64,
    token: u64,
) -> Option<nt_user_host::provider_kernel_pump::KernelSourceTerminal> {
    use nt_user_host::provider_kernel_pump::KernelSourceTerminal as Terminal;
    let work = (&*core::ptr::addr_of!(WORK)).iter().flatten().find(|work| {
        work.route == route && work.dispatch == dispatch
            && work.reply == reply && work.token == token
    })?;
    if work.pending || work.discarding { return None; }
    if work.indeterminate { return Some(Terminal::Indeterminate); }
    if work.terminal_acknowledged { return Some(Terminal::Acknowledged); }
    work.terminal.is_some().then_some(Terminal::Unacknowledged)
}

/// Whether the exact request still has no result for the job that awaits it.
pub(crate) unsafe fn inline_source_unfinished(
    route: Route,
    dispatch: nt_component_suspension::LaneDispatchIdentity,
    reply: u64,
    token: u64,
) -> bool {
    // The request is copied by its capture before it has a Work.
    (&*core::ptr::addr_of!(CAPTURES)).iter().any(|capture| {
        capture.route == route && capture.dispatch == dispatch
            && capture.reply == reply && capture.token == token && !capture.uncertain
    }) || (&*core::ptr::addr_of!(WORK)).iter().flatten().any(|work| {
        work.route == route && work.dispatch == dispatch
            && work.reply == reply && work.token == token
            && !work.pending && !work.discarding && !work.indeterminate && work.terminal.is_none()
    })
}

/// An exact, unique direct source request that a selected Ps continuation can own.
/// Pending work and entered Replies keep their independent completion path.
pub(crate) unsafe fn unowned_inline_source_work(
    route: Route,
    dispatch: nt_component_suspension::LaneDispatchIdentity,
    reply: u64,
    token: u64,
) -> bool {
    let mut matches = (&*core::ptr::addr_of!(WORK)).iter().enumerate().filter(|(_, row)|
        row.as_ref().is_some_and(|work| work.route == route && work.dispatch == dispatch
            && work.reply == reply && work.token == token));
    let Some((index, Some(work))) = matches.next() else { return false; };
    matches.next().is_none() && !(&*core::ptr::addr_of!(EXECUTING)).contains(&index)
        && work.unowned_inline_candidate()
}

/// Bind only the direct Work for the kernel job's observed service wait. The returned full
/// source identity is retained by the runner; a recycled Vec slot or Reply cannot grant it.
pub(crate) unsafe fn bind_kernel_job_source_work(
    wait: crate::win32k_glue::ServiceWaitYield,
    caller: nt_user_host::provider_kernel_activation::KernelProviderCaller,
) -> Option<NestedIoctlKey> {
    if caller.dispatch() != wait.dispatch { return None; }
    let rows = &mut *core::ptr::addr_of_mut!(WORK);
    let mut selected = None;
    for (index, row) in rows.iter().enumerate() {
        if row.as_ref().is_some_and(|work| {
            work.route == wait.route && work.dispatch == wait.dispatch
                && work.reply == wait.reply && work.token == wait.token
        }) {
            if selected.replace(index).is_some() { return None; }
        }
    }
    let index = selected?;
    if (&*core::ptr::addr_of!(EXECUTING)).contains(&index) { return None; }
    let work = rows[index].as_mut()?;
    if work.pending || work.discarding || work.indeterminate || work.terminal.is_none()
        || work.terminal_acknowledged || work.awaiting_page_handoff
        || work.kernel_job_owner.is_some()
    { return None; }
    let key = work.nested_terminal_key()?;
    work.kernel_job_owner = Some(caller);
    Some(key)
}

/// A refused page lend had no effect; remove only the marker installed by the same job.
pub(crate) unsafe fn unbind_kernel_job_source_work(
    key: NestedIoctlKey,
    caller: nt_user_host::provider_kernel_activation::KernelProviderCaller,
) -> bool {
    let rows = &mut *core::ptr::addr_of_mut!(WORK);
    let mut matches = rows.iter_mut().flatten().filter(|work|
        work.nested_terminal_key() == Some(key) && work.kernel_job_owner == Some(caller));
    let Some(work) = matches.next() else { return false; };
    if work.terminal_acknowledged || work.awaiting_page_handoff || work.indeterminate
        || matches.next().is_some()
    { return false; }
    work.kernel_job_owner = None;
    true
}

impl Work {
    fn kernel_job_page_handoff_ready(
        &self,
        key: NestedIoctlKey,
        caller: nt_user_host::provider_kernel_activation::KernelProviderCaller,
    ) -> bool {
        self.nested_terminal_key() == Some(key) && self.kernel_job_owner == Some(caller)
            && self.awaiting_page_handoff && self.terminal_acknowledged
            && self.terminal_ack_receipt.is_some() && self.reply_acked
            && self.resources_committed && !self.pending && !self.discarding
            && !self.cancellation_terminal && !self.indeterminate
    }
}

/// Terminal ACK alone does not grant the runner its page: every source effect and the exact
/// validated receipt must be retained before it can restore and retire the Work.
pub(crate) unsafe fn kernel_job_source_work_page_ready(
    key: NestedIoctlKey,
    caller: nt_user_host::provider_kernel_activation::KernelProviderCaller,
) -> nt_user_host::provider_kernel_pump::KernelSourceTerminal {
    use nt_user_host::provider_kernel_pump::KernelSourceTerminal as Terminal;
    let mut matching = (&*core::ptr::addr_of!(WORK)).iter().enumerate().filter(|(_, row)|
        row.as_ref().is_some_and(|work| work.nested_terminal_key() == Some(key)));
    let Some((index, Some(work))) = matching.next() else { return Terminal::Indeterminate; };
    if matching.next().is_some() || work.kernel_job_owner != Some(caller) {
        return Terminal::Indeterminate;
    }
    if work.indeterminate { return Terminal::Indeterminate; }
    if (&*core::ptr::addr_of!(EXECUTING)).contains(&index) {
        return Terminal::Unacknowledged;
    }
    if work.kernel_job_page_handoff_ready(key, caller) {
        Terminal::Acknowledged
    } else {
        Terminal::Unacknowledged
    }
}

/// The kernel runner has already restored its exact parked page. Retire only the Work it
/// bound before lending that page; a missing or mismatched receipt fences the continuation.
pub(crate) unsafe fn retire_kernel_job_source_work(
    key: NestedIoctlKey,
    caller: nt_user_host::provider_kernel_activation::KernelProviderCaller,
) -> Result<(), u32> {
    let rows = &mut *core::ptr::addr_of_mut!(WORK);
    let mut selected = None;
    for (index, row) in rows.iter().enumerate() {
        if row.as_ref().is_some_and(|work| work.nested_terminal_key() == Some(key)) {
            if selected.replace(index).is_some() { return Err(nt_process::STATUS_INVALID_PARAMETER); }
        }
    }
    let index = selected.ok_or(nt_process::STATUS_INVALID_PARAMETER)?;
    if (&*core::ptr::addr_of!(EXECUTING)).contains(&index)
        || !rows[index].as_ref().is_some_and(|work|
            work.kernel_job_page_handoff_ready(key, caller))
        || runtime::dispatch(key.route).ok() != Some(key.dispatch)
        || runtime::current_reply(key.route).ok() != Some(key.reply)
    { return Err(nt_process::STATUS_INVALID_PARAMETER); }
    let mut work = rows[index].take().ok_or(nt_process::STATUS_INVALID_PARAMETER)?;
    if !work.retire() {
        rows[index] = Some(work);
        return Err(nt_process::STATUS_UNSUCCESSFUL);
    }
    note_present(&work);
    trace_direct_terminal_done(&work, false);
    Ok(())
}

/// Select the exact retained inline terminal before lending the parent's shared page. The
/// selection owns Work identity, not a Vec index that can be recycled while the parent parks.
pub(crate) unsafe fn next_nested_terminal_selection(
    route: Route,
    dispatch: nt_component_suspension::LaneDispatchIdentity,
    reply: u64,
) -> Option<NestedIoctlSelection> {
    (&*core::ptr::addr_of!(WORK)).iter().enumerate().find_map(|(index, row)| {
        if (&*core::ptr::addr_of!(EXECUTING)).contains(&index) { return None; }
        let work = row.as_ref()?;
        if work.route != route || work.dispatch != dispatch || work.reply != reply
            || work.pending || work.discarding || work.indeterminate
            || work.kernel_job_owner.is_some()
            || work.terminal.is_none() || work.terminal_acknowledged
            || !work.ready_for_selected_step()
        { return None; }
        work.nested_terminal_key().map(NestedSourceSelection::new)
    })
}

/// Drive only the selected Work. The caller retains `selection` on every outcome and may settle
/// the child only with the move-only receipt issued after Work retirement.
pub(crate) unsafe fn redrive_selected_nested_terminal(
    handler: *mut ExecNtHandler,
    selection: NestedIoctlSelection,
) -> (NestedIoctlSelection, NestedIoctlTerminalStep) {
    let _durable = crate::allocator::enter_durable();
    let index = (&*core::ptr::addr_of!(WORK)).iter().position(|row|
        row.as_ref().is_some_and(|work| work.nested_terminal_key()
            .is_some_and(|key| selection.matches(key))));
    let Some(index) = index else {
        return (selection, NestedIoctlTerminalStep::Indeterminate);
    };
    if (&*core::ptr::addr_of!(EXECUTING)).contains(&index) {
        return (selection, NestedIoctlTerminalStep::Indeterminate);
    }
    if !(&*core::ptr::addr_of!(WORK))[index].as_ref()
        .is_some_and(|work| work.kernel_job_owner.is_none() && work.ready_for_selected_step()) {
        return (selection, NestedIoctlTerminalStep::PreEntryRetained);
    }
    if (&mut *core::ptr::addr_of_mut!(EXECUTING)).try_reserve(1).is_err() {
        return (selection, NestedIoctlTerminalStep::PreEntryRetained);
    }
    if ACTIVE_NESTED_WORK.load(Ordering::Acquire) != 0 {
        return (selection, NestedIoctlTerminalStep::PreEntryRetained);
    }
    let Some(mut work) = (&mut *core::ptr::addr_of_mut!(WORK))[index].take() else {
        return (selection, NestedIoctlTerminalStep::Indeterminate);
    };
    (&mut *core::ptr::addr_of_mut!(EXECUTING)).push(index);
    let _active = ActiveNestedWork::enter(selection.key())
        .expect("preflight nested Work exclusion");
    let before_attempt = work.terminal_packet.as_ref()
        .map_or(0, |packet| packet.dispatch_observation().0);
    let done = work.advance(handler, false, false);
    let observation = work.terminal_packet.as_ref().map(|packet| packet.dispatch_observation());
    let step = if work.indeterminate
        || work.terminal_packet.as_ref().is_some_and(|packet| packet.indeterminate()) {
        NestedIoctlTerminalStep::Indeterminate
    } else if done {
        match (work.nested_terminal_key(), work.terminal_ack_receipt.take()) {
            (Some(key), Some(ack)) => NestedIoctlTerminalStep::Settled(
                SettledIoctlTerminal { key, ack }),
            _ => NestedIoctlTerminalStep::Indeterminate,
        }
    } else if work.terminal_ack_receipt.is_some() {
        NestedIoctlTerminalStep::PacketAckRetained
    } else if let Some((_, effect)) = observation.filter(|(attempt, _)| *attempt > before_attempt) {
        match effect {
            NestedSourceDispatchEffect::NotEntered => NestedIoctlTerminalStep::PreEntryRetained,
            NestedSourceDispatchEffect::ReturnedNotReady => NestedIoctlTerminalStep::ReturnedNotReady,
            NestedSourceDispatchEffect::ReturnedSuccessNeedsAck =>
                NestedIoctlTerminalStep::ReturnedAwaitingAck,
            NestedSourceDispatchEffect::Indeterminate => NestedIoctlTerminalStep::Indeterminate,
        }
    } else if work.terminal_packet.as_ref().is_some_and(|packet| packet.awaiting_prepare_ack()) {
        NestedIoctlTerminalStep::ReturnedAwaitingAck
    } else {
        NestedIoctlTerminalStep::PreEntryRetained
    };
    if !done { (&mut *core::ptr::addr_of_mut!(WORK))[index] = Some(work); }
    assert_eq!((&mut *core::ptr::addr_of_mut!(EXECUTING)).pop(), Some(index));
    (selection, step)
}

/// Report the live display-provider work during a quiet interval. A decoded request can
/// still be in capture or have been refused before it became an admitted Work row.
pub(crate) unsafe fn trace_present_work() {
    use core::fmt::Write;
    let mut rows = (&*core::ptr::addr_of!(WORK)).iter().enumerate()
        .filter_map(|(index, row)| row.as_ref().map(|work| (index, work)))
        .filter(|(_, work)| work.code == nt_video_miniport::dirty_rect::IOCTL_PRESENT_DIRTY_RECT);
    let first = rows.next();
    let count = usize::from(first.is_some()) + rows.count();
    let mut record = nt_printf::record::RecordBuffer::<1024>::new();
    let _ = write!(record, "[present-work] admitted-live={}", count);
    if let Some((index, work)) = first {
        let lane = work.dispatch.lane();
        let _ = write!(record,
            " lane={}/{} epoch={} reply={} token={} entered={} pending={} terminal={:?} reply-acked={} terminal-acked={} handoff-pending={} indeterminate={}",
            lane.index, lane.generation, work.dispatch.epoch(), work.reply, work.token,
            work.entered, work.pending, work.terminal, work.reply_acked, work.terminal_acknowledged,
            work.awaiting_page_handoff, work.indeterminate);
        let target_device = work.target.device_id().raw();
        let target_instance = hosted_driver_device_route_by_device_id(target_device)
            .map(|(instance, _, _)| instance);
        let provider_instance = target_instance.map(|instance|
            hosted_provider_dispatch_route_for_instance(instance)
                .map_or(instance, |route| route.provider_instance));
        let primary = provider_instance.and_then(hosted_ingress_sources::primary_route);
        let readiness = primary.map(|route| runtime::local_admission_readiness(route));
        let wait = crate::win32k_glue::ServiceWaitYield {
            route: work.route, dispatch: work.dispatch,
            reply: work.reply, token: work.token,
        };
        let _ = write!(record,
            " device={} target-instance={:?} provider-instance={:?} primary={:?} readiness={:?} target-ready={} parent-retained={} pending-resumed={} executing={}",
            target_device, target_instance, provider_instance, primary, readiness,
            target_dispatch_ready(work.target.device_id()),
            runtime::nested::source_ioctl_parent_retained(),
            crate::service_sec_image::kernel_provider_activation::pending_resumed_wait(wait),
            (&*core::ptr::addr_of!(EXECUTING)).contains(&index));
        if let Some(route) = primary {
            let lane = route.identity().lane;
            let lanes = &*core::ptr::addr_of!(crate::service_sec_image::COMPONENT_SUSPENSIONS);
            let dispatch = runtime::dispatch(route).ok();
            let reply = runtime::current_reply(route).ok();
            let admission = runtime::admission_readiness(route).ok();
            let wait = runtime::service_wait_census(route, dispatch, reply);
            let top = lanes.top(lane).ok().flatten();
            let worker = provider_instance.map(|instance| (
                crate::hosted_class_irp_lane::ordinary_admission_snapshot(instance),
                crate::hosted_class_irp_lane::ordinary_pool_census(instance),
            ));
            let mut detail = nt_printf::record::RecordBuffer::<1536>::new();
            let _ = write!(detail,
                "[present-target-lane] phase={:?} dispatch={:?} reply={:?} running={:?} busy={} suspensions={:?} external-depth={:?} external-top={:?} top={:?}",
                lanes.phase(lane), dispatch, reply, lanes.running(), lanes.execution_busy(),
                lanes.suspension_count(lane), lanes.external_depth(lane),
                lanes.external_top(lane), top.map(|frame| (&frame.key, &frame.owner)));
            let _ = write!(detail,
                " held={:?} held-reply={:?} retained-owner={:?} receive-busy={:?} pool={:?} wait={}/{}/{}/{}/{}/{}/{}/{}/{} divertible={} provider-route={} worker={:?}",
                admission.as_ref().map(|state| state.held_call),
                admission.as_ref().map(|state| state.held_call_reply),
                admission.as_ref().and_then(|state| state.retained_reply_owner),
                admission.as_ref().map(|state| state.receive_busy),
                admission.as_ref().map(|state| (state.pool_len, state.pool_capacity)),
                wait.route_rows, wait.exact_rows, wait.phase, wait.token, wait.external_top,
                wait.next_call, wait.can_resume, wait.running_lane, wait.flags,
                runtime::primary_dispatch_divertible(route),
                target_instance.is_some_and(|instance|
                    hosted_provider_dispatch_route_for_instance(instance).is_some()),
                worker);
            let _ = writeln!(detail);
            sel4_rt::print_record(detail.bytes());
        }
    }
    let _ = writeln!(record);
    sel4_rt::print_record(record.bytes());
}

/// A completed present names its lane to the root's present/input park watch.
unsafe fn note_present(work: &Work) {
    if work.code != nt_video_miniport::dirty_rect::IOCTL_PRESENT_DIRTY_RECT { return; }
    let lane = work.dispatch.lane();
    crate::present_park_watch::watch().present(crate::present_park_watch::LastPresent {
        lane_index: lane.index, lane_generation: lane.generation, epoch: work.dispatch.epoch(),
        at: crate::monotonic_time_100ns(),
    });
}

/// Record a direct Work only after its exact child settlement restored the retained parent
/// page and permitted source-owner retirement. The ACK has moved to that handoff by then.
unsafe fn trace_direct_terminal_done(
    work: &Work, nested_ready_only: bool,
) {
    let sample = DIRECT_TERMINAL_DONE_TRACES.fetch_add(1, Ordering::Relaxed) + 1;
    if sample > 2048 && !sample.is_power_of_two() { return; }
    let route = work.route.identity();
    let after = crate::win32k_glue::source_ioctl_page_observation();
    // Sample the existing page only within the original budget. A successful nested
    // present with no exceptional terminal ownership has a repeatable diagnostic shape.
    if crate::serial_records::is_root_executor()
        && nested_ready_only && work.code == nt_video_miniport::dirty_rect::IOCTL_PRESENT_DIRTY_RECT
        && work.terminal == Some((0, 0)) && work.origin_committed
        && work.terminal_packet.as_ref().is_some_and(|packet| packet.committed_and_retired())
        && work.terminal_acknowledged && work.terminal_ack_receipt.is_none()
        && work.reply_acked && work.resources_committed
        && !work.indeterminate && !work.pending && !work.discarding && !work.cancel_requested
        && !work.cancellation_terminal && !work.awaiting_page_handoff && work.kernel_job_owner.is_none()
        && after.is_active_user_page()
        && route.domain != 0 && route.domain_generation != 0 && route.executor != 0
        && work.dispatch.lane().generation != 0 && work.dispatch.epoch() != 0
        && work.reply != 0 && work.nonce != 0 && work.token != 0 && work.source_address != 0
        && work.source_ticket != 0 && work.source_generation != 0
        && !crate::steady_trace::admit(crate::steady_trace::Stream::SourceIoctlDirectDone, &[
            &route.domain.to_le_bytes(), &route.domain_generation.to_le_bytes(),
            &route.executor.to_le_bytes(), &(work.dispatch.lane().index as u64).to_le_bytes(),
            &work.dispatch.lane().generation.to_le_bytes(), &after.steady_shape(),
        ])
        && !sample.is_power_of_two()
    {
        return;
    }
    print_str(b"[source-ioctl-direct-done] sample/route-domain/route-gen/executor/lane/lane-gen/epoch/reply/nonce/token/source/ticket/source-gen/code/packet/terminal-ack/ack-receipt/reply-acked/resources-committed/indeterminate/nested-ready=");
    for value in [sample, route.domain, route.domain_generation, route.executor,
        work.dispatch.lane().index as u64, work.dispatch.lane().generation,
        work.dispatch.epoch(), work.reply, work.nonce, work.token,
        work.source_address, work.source_ticket, work.source_generation,
        u64::from(work.code),
        work.terminal_packet.as_ref().and_then(|packet| packet.packet_address()).unwrap_or(0),
        u64::from(work.terminal_acknowledged),
        u64::from(work.terminal_ack_receipt.is_some()),
        u64::from(work.reply_acked), u64::from(work.resources_committed),
        u64::from(work.indeterminate), u64::from(nested_ready_only)] {
        print_str(b"/"); print_hex_u64(value);
    }
    print_str(b" page-id/kind/ssn/pi/tid/badge/holder-kind/id/lane-gen/client-gen=");
    for value in after.words() { print_str(b"/"); print_hex_u64(value); }
    print_str(b"\n");
}

unsafe fn redrive_one(handler: *mut ExecNtHandler, nested_ready_only: bool) -> bool {
    if runtime::nested::source_ioctl_parent_retained() { return false; }
    let _durable = crate::allocator::enter_durable();
    let count = (&*core::ptr::addr_of!(WORK)).len();
    if count == 0 { return false; }
    let start = CURSOR.load(Ordering::Relaxed) as usize % count;
    let Some((index, mut work, hold_inline_terminal)) = (0..count).find_map(|step| {
        let index = (start + step) % count;
        if (&*core::ptr::addr_of!(EXECUTING)).contains(&index) { return None; }
        // Snapshot selected ownership before taking Work. If a prior pass produced an
        // inline terminal, leave that terminal untouched until the Ps pump binds it.
        let hold_inline_terminal = (&*core::ptr::addr_of!(WORK))[index].as_ref().is_some_and(|work|
            work.unowned_inline_candidate()
                && crate::service_sec_image::kernel_provider_activation::selected_inline_source_wait(
                    crate::win32k_glue::ServiceWaitYield {
                        route: work.route, dispatch: work.dispatch,
                        reply: work.reply, token: work.token,
                    },
                ) || work.held_for_kernel_job());
        if hold_inline_terminal && (&*core::ptr::addr_of!(WORK))[index]
            .as_ref().is_some_and(|work| work.terminal.is_some()) { return None; }
        // An observed source yield also retains its exact Work across refused binding.
        if (&*core::ptr::addr_of!(WORK))[index].as_ref().is_some_and(|work|
            crate::service_sec_image::kernel_provider_activation::pending_resumed_wait(
                crate::win32k_glue::ServiceWaitYield {
                    route: work.route, dispatch: work.dispatch,
                    reply: work.reply, token: work.token,
                },
            )) { return None; }
        if nested_ready_only && !(&*core::ptr::addr_of!(WORK))[index]
            .as_ref().is_some_and(|work| generic_nested_work_ready(index, work)) { return None; }
        (&mut *core::ptr::addr_of_mut!(WORK))[index].take()
            .map(|work| (index, work, hold_inline_terminal))
    }) else { return false };
    if (&mut *core::ptr::addr_of_mut!(EXECUTING)).try_reserve(1).is_err() {
        (&mut *core::ptr::addr_of_mut!(WORK))[index] = Some(work);
        return false;
    }
    (&mut *core::ptr::addr_of_mut!(EXECUTING)).push(index);
    CURSOR.store(index as u64 + 1, Ordering::Relaxed);
    let before = work.progress_state();
    let mut done = if work.awaiting_page_handoff { false }
        else { work.advance(handler, true, hold_inline_terminal) };
    if work.awaiting_page_handoff && !work.indeterminate {
        // Only a direct inline terminal restores before waking. A kernel job has already sent
        // its Reply and must first prove its acknowledgement.
        let before_wake = !work.reply_entered && work.kernel_job_owner.is_none();
        // The binding query can fail before the Reply is entered. Leave the page parked and
        // retain the published packet and terminal receipt for the next exact attempt.
        let stopped = before_wake && runtime::retained_service_owner_stopped(
            work.route, work.dispatch, work.reply, work.token,
        );
        let wake = if before_wake && !stopped {
            runtime::prepare_direct_service_reply(work.route, work.dispatch, work.reply, work.token)
        } else {
            None
        };
        if !work.terminal_acknowledged || !work.resources_committed
            || work.pending || work.discarding || work.cancellation_terminal || stopped
            || (!before_wake && !work.reply_acked)
            || (before_wake && (work.reply_acked || !work.packet_prepared
                || work.packet_lease.is_some() || work.terminal.is_none()))
        {
            work.indeterminate = true;
        } else if before_wake && wake.is_none() {
            // The original Reply, packet and terminal all remain owned. No page was taken.
        } else if work.kernel_job_owner.is_some() {
            // The kernel-job runner owns the page on its stack. Keep this Work and its
            // validated ACK until that exact runner restores the page and retires it.
        } else if let Some((key, ack)) = work.nested_terminal_key()
            .and_then(|key| work.terminal_ack_receipt.take().map(|ack| (key, ack)))
        {
            let settled = DirectIoctlTerminal { key, ack };
            match crate::service_sec_image::direct_source_page::settle_direct_source_ioctl_terminal(
                settled,
            ) {
                crate::service_sec_image::direct_source_page::DirectSourcePageHandoff::Applied => {
                    work.awaiting_page_handoff = false;
                    if let Some(wake) = wake {
                        let (status, _) = work.terminal.expect("checked inline terminal");
                        // The page is active and the preflight names this exact physical Reply.
                        // An uncertain send cannot return the page or authorize a retry.
                        work.reply_entered = true;
                        let _ = runtime::wake_prepared_service(wake, status as i32);
                    } else {
                        done = work.retire();
                    }
                }
                crate::service_sec_image::direct_source_page::DirectSourcePageHandoff::Retry(
                    settled,
                ) => work.terminal_ack_receipt = Some(settled.into_ack()),
                crate::service_sec_image::direct_source_page::DirectSourcePageHandoff::Fenced(
                    settled,
                ) => {
                    work.terminal_ack_receipt = Some(settled.into_ack());
                    work.indeterminate = true;
                }
            }
        } else {
            work.indeterminate = true;
        }
    }
    let progressed = done || before != work.progress_state();
    if done {
        note_present(&work);
        trace_direct_terminal_done(&work, nested_ready_only);
    }
    if !done { (&mut *core::ptr::addr_of_mut!(WORK))[index] = Some(work); }
    assert_eq!((&mut *core::ptr::addr_of_mut!(EXECUTING)).pop(), Some(index));
    progressed
}

unsafe fn retire_released_monitor_arrays() -> bool {
    use nt_io_manager::video_monitor_array_projection::monitor_projection_layout;
    let rows = &mut *core::ptr::addr_of_mut!(MONITOR_ARRAYS);
    for index in 0..rows.len() {
        let row = &mut rows[index];
        let Some(projected) = row.projected else { continue };
        let bytes = match crate::win32k_subsystem::try_capture_root_provider_pool_packet(
            projected.packet_lease(),
        ) {
            Ok(bytes) => bytes,
            Err(crate::win32k_subsystem::RootPoolError::BusyNoEffect) => continue,
            Err(_) => {
                row.source.quarantine();
                continue;
            }
        };
        let Ok(layout) = monitor_projection_layout(row.monitor_count) else {
            row.source.quarantine();
            continue;
        };
        let metadata = layout.visible_bytes;
        if bytes.len() != layout.allocation_bytes
            || u64::from_le_bytes(bytes[metadata..metadata + 8].try_into().unwrap())
                != crate::win32k_subsystem::VIDEO_MONITOR_ARRAY_PROJECTION_MAGIC
            || u64::from_le_bytes(bytes[metadata + 8..metadata + 16].try_into().unwrap()) != row.token
        {
            row.source.quarantine();
            continue;
        }
        if u64::from_le_bytes(bytes[metadata + 16..metadata + 24].try_into().unwrap()) != 1 { continue; }
        if !row.dependent_free_claimed {
            if row.ownership.claim_dependent_free(row.ownership.projected()).is_err() { continue; }
            row.dependent_free_claimed = true;
        }
        if !row.source_retired {
            if !row.ownership.provider_retirement_ready() { continue; }
            if !row.source.retire_transferred(&row.ownership) { continue; }
            if row.ownership.confirm_provider_retired(row.ownership.source()).is_err() {
                row.source.quarantine();
                continue;
            }
            row.source_retired = true;
        }
        if !row.provider_acknowledged {
            if row.ack_indeterminate { continue; }
            match row.source.acknowledge_hosted_video_monitor_array(row.monitor_count) {
                Some(true) => row.provider_acknowledged = true,
                None => continue,
                Some(false) => {
                    row.ack_indeterminate = true;
                    row.source.quarantine();
                    continue;
                }
            }
        }
        if crate::win32k_subsystem::try_retire_root_provider_pool_allocation(projected).is_ok() {
            rows.swap_remove(index);
            return true;
        }
    }
    false
}

fn capture_next_deadline_for(handler_available: bool) -> Option<u64> {
    (CAPTURE_ACTIVE.load(Ordering::Acquire) || unsafe {
        (&*core::ptr::addr_of!(CAPTURES)).iter()
            .any(|work| work.eligible_with_handler(handler_available))
    }).then(|| CAPTURE_RETRY.load(Ordering::Acquire))
}

pub(super) fn capture_next_deadline() -> Option<u64> {
    capture_next_deadline_for(crate::service_sec_image::section_create_handler_available())
}

pub(super) fn capture_wake_due(now: u64) -> u64 {
    u64::from(capture_next_deadline().is_some_and(|deadline| deadline <= now))
}

pub(super) fn capture_outstanding() -> bool {
    CAPTURE_ACTIVE.load(Ordering::Acquire)
        || unsafe { !(&*core::ptr::addr_of!(CAPTURES)).is_empty() }
}

unsafe fn capture_ready(handler_available: bool) -> bool {
    capture_next_deadline_for(handler_available)
        .is_some_and(|deadline| deadline <= crate::monotonic_time_100ns())
}

unsafe fn redrive_capture(handler: *mut ExecNtHandler) -> bool {
    let handler_available = !handler.is_null();
    if !capture_ready(handler_available) || CAPTURE_ACTIVE.swap(true, Ordering::AcqRel) {
        return false;
    }
    let _durable = crate::allocator::enter_durable();
    let mut work = {
        let rows = &mut *core::ptr::addr_of_mut!(CAPTURES);
        let Some(index) = rows.iter().position(|work|
            work.eligible_with_handler(handler_available)) else {
            CAPTURE_ACTIVE.store(false, Ordering::Release);
            return false;
        };
        rows.remove(index)
    };
    let mut progressed = false;
    let mut finished = false;
    for _ in 0..8 {
        match work.advance(handler) {
            CaptureStep::Progress => progressed = true,
            CaptureStep::Wait => break,
            CaptureStep::Transferred | CaptureStep::Finished => {
                progressed = true; finished = true; break;
            }
        }
    }
    if !finished { (&mut *core::ptr::addr_of_mut!(CAPTURES)).push(work); }
    CAPTURE_RETRY.store(crate::monotonic_time_100ns().saturating_add(CAPTURE_RETRY_100NS), Ordering::Release);
    CAPTURE_ACTIVE.store(false, Ordering::Release);
    progressed
}

pub(crate) unsafe fn redrive(handler: *mut ExecNtHandler) -> bool {
    redrive_capture(handler) | retire_released_monitor_arrays() | redrive_one(handler, false)
}

/// A settled kernel job owns its page handoff and retires this exact Work itself. The generic
/// nested runner has no step to perform for that row. Leave every incomplete, stale or ambiguous
/// row visible so it cannot be silently treated as an owned completion.
unsafe fn generic_nested_work_ready(index: usize, work: &Work) -> bool {
    if !work.ready_for_nested_step() { return false; }
    if work.terminal.is_some() && work.held_for_kernel_job() { return false; }
    let Some(caller) = work.kernel_job_owner else { return true; };
    let Some(key) = work.nested_terminal_key() else { return true; };
    if caller.dispatch() != key.dispatch
        || !work.kernel_job_page_handoff_ready(key, caller)
        || runtime::retained_service_owner_stopped(
            work.route, work.dispatch, work.reply, work.token,
        )
        || runtime::dispatch(key.route).ok() != Some(key.dispatch)
        || runtime::current_reply(key.route).ok() != Some(key.reply)
    { return true; }
    (&*core::ptr::addr_of!(WORK)).iter().enumerate().any(|(other_index, row)|
        other_index != index && row.as_ref().is_some_and(|other|
            other.route == work.route && other.dispatch == work.dispatch
                && other.reply == work.reply && other.token == work.token))
}

pub(super) unsafe fn nested_work_ready() -> bool {
    capture_ready(false) || (&*core::ptr::addr_of!(WORK)).iter().enumerate().any(|(index, row)| {
        !(&*core::ptr::addr_of!(EXECUTING)).contains(&index)
            && row.as_ref().is_some_and(|work| generic_nested_work_ready(index, work))
    })
}

/// Read-only source snapshot for a bounded failed nested pass. Bits 0..4 are active,
/// due, eligible without/with handler, and ready Work; bytes 1..3 hold row counts.
pub(super) unsafe fn nested_probe_bits() -> u64 {
    let captures = &*core::ptr::addr_of!(CAPTURES);
    let work = &*core::ptr::addr_of!(WORK);
    let executing = &*core::ptr::addr_of!(EXECUTING);
    let work_ready = work.iter().enumerate().any(|(index, row)| {
        !executing.contains(&index) && row.as_ref().is_some_and(|row|
            generic_nested_work_ready(index, row))
    });
    u64::from(CAPTURE_ACTIVE.load(Ordering::Acquire))
        | (u64::from(capture_ready(false)) << 1)
        | (u64::from(captures.iter().any(|work| work.eligible_with_handler(false))) << 2)
        | (u64::from(captures.iter().any(|work| work.eligible_with_handler(true))) << 3)
        | (u64::from(work_ready) << 4)
        | ((captures.len().min(255) as u64) << 8)
        | ((work.len().min(255) as u64) << 16)
        | ((executing.len().min(255) as u64) << 24)
}

/// Read only the exact source rows when an unrelated queued callback is about to be
/// quarantined for a nested child with no progress. A ready row may be held by its own
/// Ps page or kernel job; the aggregate ready bit alone cannot certify uncertainty.
pub(super) unsafe fn trace_nested_work_at_child_quarantine() {
    let rows = &*core::ptr::addr_of!(WORK);
    let executing = &*core::ptr::addr_of!(EXECUTING);
    print_str(b"[nested-source-child-quarantine] rows/executing=");
    print_u64(rows.len() as u64); print_str(b"/");
    print_u64(executing.len() as u64); print_str(b"\n");
    for (index, work) in rows.iter().enumerate().filter_map(|(index, row)|
        row.as_ref().map(|work| (index, work)))
        .filter(|(_, work)| work.ready_for_nested_step() || work.kernel_job_owner.is_some())
        .take(8)
    {
        let wait = crate::win32k_glue::ServiceWaitYield {
            route: work.route, dispatch: work.dispatch, reply: work.reply, token: work.token,
        };
        let selected_inline = work.unowned_inline_candidate()
            && crate::service_sec_image::kernel_provider_activation::selected_inline_source_wait(wait)
            && work.terminal.is_some();
        let resumed_wait = crate::service_sec_image::kernel_provider_activation::pending_resumed_wait(wait);
        let route = work.route.identity();
        print_str(b"[nested-source-child-row] index/route-domain/route-gen/executor/lane/gen/epoch/reply/token/ready/executing/selected-inline/resumed-wait/job/page-handoff/entered/pending/terminal/terminal-ack/ack-receipt/reply-acked/resources-committed/indeterminate=");
        for value in [index as u64, route.domain, route.domain_generation, route.executor,
            work.dispatch.lane().index as u64, work.dispatch.lane().generation,
            work.dispatch.epoch(), work.reply, work.token,
            u64::from(work.ready_for_nested_step()),
            u64::from(executing.contains(&index)), u64::from(selected_inline),
            u64::from(resumed_wait), u64::from(work.kernel_job_owner.is_some()),
            u64::from(work.awaiting_page_handoff), u64::from(work.entered),
            u64::from(work.pending), u64::from(work.terminal.is_some()),
            u64::from(work.terminal_acknowledged),
            u64::from(work.terminal_ack_receipt.is_some()), u64::from(work.reply_acked),
            u64::from(work.resources_committed), u64::from(work.indeterminate)] {
            print_u64(value); print_str(b"/");
        }
        print_str(b"\n");
    }
}

pub(super) unsafe fn redrive_nested_ready(handler: *mut ExecNtHandler) -> bool {
    redrive_capture(handler) || redrive_one(handler, true)
}
