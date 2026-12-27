//! Root-owned driver for the private hosted-interrupt arena.
//!
//! The sibling component TCB never owns cross-lane authority. Root retains the physical interrupt,
//! connection rundown, and `KINTERRUPT::ActualLock` leases while this module drives the lane's
//! typed Dispatch/Service stack to an exact outer completion.

use super::*;
use super::hosted_forward_projection::ForwardProjection;

#[path = "hosted_irq_forward_owners.rs"]
mod forwarded_irps;

pub(super) enum HostedIrqRootDispatchOutcome {
    Completed(nt_hosted_runtime::HostedIrqArenaResult),
    DeferredBusy,
    Parked(HostedIrqParkedSession),
    Quarantined,
}

#[derive(Clone, Copy)]
struct HostedIrqLaneView {
    projection_instance: usize,
    identity: nt_hosted_runtime::HostedIrqLaneIdentity,
    channel: crate::spawn_hosts::PumpChannel,
    badge: u64,
    arena_va: u64,
    shared_va: u64,
    cnode: u64,
}

impl HostedIrqLaneView {
    unsafe fn arena(self) -> &'static nt_hosted_runtime::HostedIrqArena {
        &*(self.arena_va as *const nt_hosted_runtime::HostedIrqArena)
    }
}

struct HostedIrqActiveLane {
    lane: HostedIrqLaneView,
    transaction: nt_hosted_runtime::HostedIrqTransaction,
    owns_transaction: bool,
    /// The device the root projected into this lane's resource bank for the transaction.
    bank: Option<HostedDeviceBinding>,
    parked_services: Vec<nt_hosted_runtime::HostedIrqArenaToken>,
}

#[derive(Clone, Copy)]
struct HostedIrqPreparedTarget {
    lane_index: usize,
    depth: u8,
    owns_transaction: bool,
}

/// An import's device contexts are retained independently of its Rust call stack.
/// Field order and suspend order are target then source; rebind is the reverse.
struct IrqImportContexts {
    target: Option<DeviceDispatchContextOwner>,
    source: Option<DeviceDispatchContextOwner>,
    binding: Option<HostedDeviceBinding>,
    fenced: bool,
}

impl IrqImportContexts {
    fn capture(prepared: &mut PreparedProviderExport) -> Self {
        let contexts = &mut prepared.tail._device_dispatch_context;
        Self {
            target: contexts._target.take().map(DeviceDispatchContextOwner::active),
            source: contexts._source.take().map(DeviceDispatchContextOwner::active),
            binding: prepared.tail.dependent_binding,
            fenced: false,
        }
    }

    fn suspend(&mut self) -> Result<(), nt_status::NtStatus> {
        let mut refusal = None;
        for context in [&mut self.target, &mut self.source] {
            if let Some(owner) = context.take() {
                *context = Some(match owner.suspend() {
                    Ok(owner) => owner,
                    Err((status, owner)) => {
                        // LIFO is normally exact. A refused transition must still hide its
                        // ambient selector before root returns to unrelated work.
                        self.fenced = true;
                        refusal.get_or_insert(status);
                        match owner {
                            DeviceDispatchContextOwner::Active(guard) =>
                                DeviceDispatchContextOwner::Suspended(unsafe { guard.fence() }),
                            owner => owner,
                        }
                    }
                });
            }
        }
        refusal.map_or(Ok(()), Err)
    }

    unsafe fn rebind(&mut self, resources: HostedIrqProviderExportResources)
        -> Result<(), nt_status::NtStatus>
    {
        if self.fenced { return Err(nt_status::NtStatus::DEVICE_NOT_CONNECTED); }
        for (context, bank) in [(&mut self.source, resources.source_shared),
            (&mut self.target, resources.target_shared)]
        {
            if let Some(owner) = context.take() {
                *context = Some(match owner.resume() {
                    Ok(owner) => owner,
                    Err((status, owner)) => {
                        *context = Some(owner);
                        return Err(status);
                    }
                });
            }
            let binding = match context {
                Some(owner) => Some(owner.active_ref().ok_or(nt_status::NtStatus::DEVICE_BUSY)?
                    .projection_binding(bank)?),
                None => None,
            };
            if binding != self.binding { return Err(nt_status::NtStatus::DEVICE_NOT_CONNECTED); }
            if binding.is_some_and(|binding| hosted_resource_binding_by_device_id(binding.device_id) != Some(binding)) {
                return Err(nt_status::NtStatus::DEVICE_NOT_CONNECTED);
            }
        }
        // The private arena transaction still owns the bank. Rebinding its context selector
        // must never replay projection or zero a live DMA request/result.
        Ok(())
    }

    unsafe fn matches_slice(&self, resources: HostedIrqProviderExportResources, parked: bool) -> bool {
        if self.fenced { return false; }
        for (context, bank) in [(&self.source, resources.source_shared), (&self.target, resources.target_shared)] {
            match (context, self.binding) {
                (None, None) => {},
                (Some(owner), Some(_)) if parked && owner.active_ref().is_none() => {},
                (Some(owner), Some(binding)) if !parked && owner.active_ref().is_some_and(|guard|
                    guard.projection_binding(bank) == Ok(binding)) => {},
                _ => return false,
            }
        }
        true
    }
}

/// Installed before publishing the target dispatch. The source service remains in
/// its arena's Running state until the acknowledged target and owned tail settle.
/// An uncertain publication or Reply never releases either dependency lease early.
struct PendingIrqProviderImport {
    source: HostedIrqServiceStep,
    current_source_reply: u64,
    target: HostedIrqPreparedTarget,
    target_lane: HostedIrqLaneView,
    target_transaction: nt_hosted_runtime::HostedIrqTransaction,
    target_grant: nt_hosted_runtime::HostedIrqGrantIdentity,
    resources: HostedIrqProviderExportResources,
    prepared: Option<PreparedProviderExport>,
    contexts: Option<IrqImportContexts>,
    _authority_lease: HostedProviderDependencyDispatchLease,
    dispatch: Option<nt_hosted_runtime::HostedIrqArenaToken>,
    frame: Option<nt_hosted_runtime::HostedIrqCallFrame>,
    terminal: Option<nt_hosted_runtime::HostedIrqArenaResult>,
    target_finished: bool,
}

enum IrqProviderImportProgress {
    Completed(nt_hosted_runtime::HostedIrqArenaResult),
    Entered(nt_hosted_runtime::HostedIrqArenaResult),
    Parked,
}

struct HostedIrqRootSession {
    lanes: Vec<HostedIrqActiveLane>,
    call_frames: Vec<nt_hosted_runtime::HostedIrqCallFrame>,
    pending_imports: Vec<PendingIrqProviderImport>,
    outer_lock: Option<InterruptActualLockLease>,
    dpc_grant: Option<(
        nt_hosted_runtime::HostedIrqLaneIdentity,
        nt_hosted_runtime::HostedIrqGrantIdentity,
    )>,
    dpc_resource: Option<HostedDpcResourceIdentity>,
    service_locks: Vec<InterruptActualLockLease>,
    class_acks: Vec<ClassCallbackAck>,
    dma_gate_wait: Option<HostedIrqServiceStep>,
    deferred_class_step: Option<HostedIrqServiceStep>,
    wall: Option<RetainedIrqWall>,
}

/// Move-only root owner for an entered ISR whose worker is parked before a local PutSG gate
/// transition. The exact service, route, Reply, transaction and ActualLock stay in `session`.
pub(super) struct HostedIrqParkedSession {
    session: HostedIrqRootSession,
    dispatch: nt_hosted_runtime::HostedIrqArenaToken,
    connection: HostedIrqConnection,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct HostedIrqGateWaitKey {
    cursor: nt_hosted_runtime::HostedIrqServiceCursor,
    route: nt_component_suspension::peer_registry::PeerRoute,
    reply: u64,
}

struct RetainedIrqWall {
    token: nt_hosted_runtime::HostedIrqArenaToken,
    reply: u64,
    physical: crate::spawn_hosts::IrqExchangeWall,
}

struct QuarantinedIrqSession {
    session: HostedIrqRootSession,
    activation: Option<HostedDpcActivation>,
}

#[derive(Clone, Copy, Eq, PartialEq)]
struct ClassServicePhysicalOwner {
    route: nt_component_suspension::peer_registry::PeerRoute,
    reply: u64,
    activation: HostedDpcActivation,
    port_instance: usize,
    class_instance: usize,
    class_lane: nt_hosted_runtime::HostedIrqLaneIdentity,
}

struct RetainedClassDpcSession {
    session: HostedIrqRootSession,
    activation: HostedDpcActivation,
    dispatch: nt_hosted_runtime::HostedIrqArenaToken,
    continuation: nt_hosted_runtime::HostedIrqServiceContinuation<ClassServicePhysicalOwner>,
}

// A root IRQ or DPC dispatch reserves one slot before any arena, lock or activation effect.
// A synchronous exchange can nest arena calls, but never starts another root session.
static mut QUARANTINED_SESSIONS: Vec<QuarantinedIrqSession> = Vec::new();
static mut RETAINED_CLASS_DPCS: Vec<RetainedClassDpcSession> = Vec::new();
static RETAINED_CLASS_DPC_TRACE_COUNT: AtomicU64 = AtomicU64::new(0);

fn trace_retained_class_dpc(stage: u64, activation: HostedDpcActivation, step: &HostedIrqServiceStep) {
    let count = RETAINED_CLASS_DPC_TRACE_COUNT.fetch_add(1, Ordering::Relaxed) + 1;
    if count > 32 && !count.is_power_of_two() {
        return;
    }
    print_str(b"[hosted-class-dpc-retained] stage/activation/service/class-cookie/sample=");
    for value in [stage, activation.sequence, step.cursor.service().sequence,
        step.command.target_domain_cookie, count]
    {
        print_u64(value);
        print_str(b"/");
    }
    print_str(b"\n");
}

struct ActiveDmaGateDpc {
    session: HostedIrqRootSession,
    dispatch: nt_hosted_runtime::HostedIrqArenaToken,
    activation: HostedDpcActivation,
    due_100ns: u64,
    retry_notified: bool,
}

static mut ACTIVE_DMA_GATE_DPCS: Vec<ActiveDmaGateDpc> = Vec::new();

pub(super) unsafe fn active_dma_gate_dpc_pending() -> bool {
    !(&*core::ptr::addr_of!(ACTIVE_DMA_GATE_DPCS)).is_empty()
}

pub(super) unsafe fn active_dma_gate_dpc_due(now_100ns: u64) -> bool {
    (&*core::ptr::addr_of!(ACTIVE_DMA_GATE_DPCS)).iter()
        .any(|row| row.due_100ns <= now_100ns)
}

pub(super) unsafe fn active_dma_gate_dpc_next_deadline() -> Option<u64> {
    (&*core::ptr::addr_of!(ACTIVE_DMA_GATE_DPCS)).iter()
        .filter(|row| !row.retry_notified).map(|row| row.due_100ns).min()
}

pub(super) unsafe fn active_dma_gate_dpc_wake_due(now_100ns: u64) -> u64 {
    let mut notified = 0;
    for row in &mut *core::ptr::addr_of_mut!(ACTIVE_DMA_GATE_DPCS) {
        if row.due_100ns <= now_100ns && !row.retry_notified {
            row.retry_notified = true;
            notified += 1;
        }
    }
    notified
}

pub(super) unsafe fn reserve_quarantined_session() -> bool {
    (&mut *core::ptr::addr_of_mut!(QUARANTINED_SESSIONS)).try_reserve(1).is_ok()
}

unsafe fn reserve_retained_class_dpc() -> bool {
    (&mut *core::ptr::addr_of_mut!(RETAINED_CLASS_DPCS)).try_reserve(1).is_ok()
}

unsafe fn reserve_active_dma_gate_dpc() -> bool {
    (&mut *core::ptr::addr_of_mut!(ACTIVE_DMA_GATE_DPCS)).try_reserve(1).is_ok()
}

pub(super) unsafe fn retained_class_dpc_pending() -> bool {
    !(&*core::ptr::addr_of!(RETAINED_CLASS_DPCS)).is_empty()
}

unsafe fn retain_quarantined_session(
    session: HostedIrqRootSession,
    activation: Option<HostedDpcActivation>,
) {
    if let Some(wall) = session.wall.as_ref() {
        print_str(b"[hosted-irq-wall] route/epoch/reply/transaction/sequence/stopped/activation=");
        for value in [
            wall.physical.route.badge(),
            wall.physical.dispatch.epoch(),
            wall.reply,
            wall.token.transaction,
            wall.token.sequence,
            u64::from(wall.physical.execution_stopped),
            activation.as_ref().map_or(0, |activation| activation.sequence),
        ] {
            print_u64(value);
            print_str(b"/");
        }
        print_str(b"\n");
    }
    (&mut *core::ptr::addr_of_mut!(QUARANTINED_SESSIONS))
        .push(QuarantinedIrqSession { session, activation });
}

pub(super) unsafe fn quarantine_blocks_lane_retirement(
    identity: nt_hosted_runtime::HostedIrqLaneIdentity,
) -> bool {
    (&*core::ptr::addr_of!(ACTIVE_DMA_GATE_DPCS)).iter().any(|row| {
        row.session.lanes.iter().any(|held| held.lane.identity == identity)
            || row.activation.identity.owner.domain_id == identity.domain_id
                && row.activation.identity.owner.domain_cookie == identity.domain_cookie
                && row.activation.identity.owner.lane_generation == identity.lane_generation
    }) || (&*core::ptr::addr_of!(QUARANTINED_SESSIONS)).iter().any(|row| {
        row.session.lanes.iter().any(|held| held.lane.identity == identity)
            || row.activation.is_some_and(|activation| {
                let owner = activation.identity.owner;
                owner.domain_id == identity.domain_id
                    && owner.domain_cookie == identity.domain_cookie
                    && owner.lane_generation == identity.lane_generation
            })
    }) || (&*core::ptr::addr_of!(RETAINED_CLASS_DPCS)).iter().any(|row| {
        row.session.lanes.iter().any(|held| held.lane.identity == identity)
            || row.activation.identity.owner.domain_id == identity.domain_id
                && row.activation.identity.owner.domain_cookie == identity.domain_cookie
                && row.activation.identity.owner.lane_generation == identity.lane_generation
    })
}

/// One begun arena service and its exact parent dispatch. A certified no-effect class-pool
/// refusal or entered DMA gate wait retains the service token, physical route and Reply.
#[derive(Clone)]
struct HostedIrqServiceStep {
    lane_index: usize,
    cursor: nt_hosted_runtime::HostedIrqServiceCursor,
    route: nt_component_suspension::peer_registry::PeerRoute,
    reply: u64,
    command: nt_hosted_runtime::HostedIrqServiceCommand,
}

enum HostedIrqServiceDrive {
    Message(crate::spawn_hosts::HostedIrqExchangeMessage),
    Parked,
}

enum HostedIrqDispatchDrive {
    Complete(nt_hosted_runtime::HostedIrqArenaResult),
    Parked,
}

/// Only `admit_irq_request` may produce this outcome, before any target callback or output
/// publication. A post-entry Busy is still a fatal/uncertain result.
enum ClassServiceOutcome {
    Completed(nt_hosted_runtime::HostedIrqArenaResult),
    NoEffectBusy,
}

struct ClassCallbackAck {
    cookie: u64,
    lane: nt_hosted_runtime::HostedIrqLaneIdentity,
    token: nt_hosted_runtime::HostedIrqArenaToken,
    grant: nt_hosted_runtime::HostedIrqGrantIdentity,
    input: hosted_device_allocations::TemporaryPoolPin,
    output: hosted_irq_stack_lease::IrqStackLeaseId,
}

/// Bound a live keyboard delivery trace to the first 1024 class records. QMP acknowledgement
/// proves only host injection; this receipt proves the authenticated port record reached the
/// class callback and reports how many records kbdclass consumed in the same batch.
static KEYBOARD_CLASS_RECORD_TRACE_COUNT: AtomicU64 = AtomicU64::new(0);
// Trace consumed motion and button records for the bounded KVM input gate.
// The cap covers the full seven-step desktop interaction without unbounded
// serial output if a guest floods mouse input.
static MOUSE_CLASS_RECORD_TRACE_COUNT: AtomicU64 = AtomicU64::new(0);

unsafe fn trace_keyboard_class_records(
    pin: &hosted_device_allocations::TemporaryPoolPin,
    start: u64,
    bytes: usize,
    consumed: u32,
) {
    const RECORD_BYTES: usize = 12; // KEYBOARD_INPUT_DATA
    let Some(source_offset) = start.checked_sub(pin.allocation().component_address) else {
        return;
    };
    for index in 0..bytes / RECORD_BYTES {
        if KEYBOARD_CLASS_RECORD_TRACE_COUNT.load(Ordering::Relaxed) >= 1024 {
            break;
        }
        let Some(offset) = source_offset.checked_add((index * RECORD_BYTES) as u64) else {
            break;
        };
        let mut record = [0u8; RECORD_BYTES];
        if hosted_device_allocations::copy_temporary_pool_pin(
            pin, offset, &mut record,
        ).is_err() {
            break;
        }
        let sequence = KEYBOARD_CLASS_RECORD_TRACE_COUNT.fetch_add(1, Ordering::Relaxed);
        if sequence >= 1024 {
            break;
        }
        let code = u16::from_le_bytes([record[2], record[3]]);
        let flags = u16::from_le_bytes([record[4], record[5]]);
        print_str(b"[kbd-class-record] sequence=");
        print_u64(sequence + 1);
        print_str(b" code=0x");
        print_hex(code as u32);
        print_str(b" flags=0x");
        print_hex(flags as u32);
        print_str(b" index=");
        print_u64(index as u64);
        print_str(b" batch=");
        print_u64((bytes / RECORD_BYTES) as u64);
        print_str(b" consumed=");
        print_u64(consumed as u64);
        print_str(b"\n");
    }
}

unsafe fn trace_mouse_class_records(
    pin: &hosted_device_allocations::TemporaryPoolPin,
    start: u64,
    bytes: usize,
    consumed: u32,
) {
    const RECORD_BYTES: usize = 24; // MOUSE_INPUT_DATA
    const LEFT_BUTTON_TRANSITIONS: u16 = 0x0003;
    const TRACE_LIMIT: u64 = 16_384;
    let Some(source_offset) = start.checked_sub(pin.allocation().component_address) else {
        return;
    };
    for index in 0..bytes / RECORD_BYTES {
        if MOUSE_CLASS_RECORD_TRACE_COUNT.load(Ordering::Relaxed) >= TRACE_LIMIT {
            break;
        }
        let Some(offset) = source_offset.checked_add((index * RECORD_BYTES) as u64) else {
            break;
        };
        let mut record = [0u8; RECORD_BYTES];
        if hosted_device_allocations::copy_temporary_pool_pin(pin, offset, &mut record).is_err() {
            break;
        }
        // ntddmou.h: ButtonFlags occupies bytes 4..6 of MOUSE_INPUT_DATA.
        let buttons = u16::from_le_bytes([record[4], record[5]]);
        // MOUSE_INPUT_DATA.LastX and LastY are signed 32-bit values at 12/16.
        let last_x = u32::from_le_bytes([record[12], record[13], record[14], record[15]]);
        let last_y = u32::from_le_bytes([record[16], record[17], record[18], record[19]]);
        if buttons & LEFT_BUTTON_TRANSITIONS == 0 && last_x == 0 && last_y == 0 {
            continue;
        }
        let sequence = MOUSE_CLASS_RECORD_TRACE_COUNT.fetch_add(1, Ordering::Relaxed);
        if sequence >= TRACE_LIMIT {
            break;
        }
        crate::serial_records::print_exact_line(format_args!(
            "[mouse-class-record] sequence={} buttons=0x{:08x} last-x=0x{last_x:08x} last-y=0x{last_y:08x} index={index} batch={} consumed={consumed}",
            sequence + 1, buttons as u32, bytes / RECORD_BYTES,
        ));
    }
}

fn arena_status(error: nt_hosted_runtime::HostedIrqArenaError) -> nt_status::NtStatus {
    match error {
        nt_hosted_runtime::HostedIrqArenaError::Busy => nt_status::NtStatus::DEVICE_BUSY,
        nt_hosted_runtime::HostedIrqArenaError::Poisoned
        | nt_hosted_runtime::HostedIrqArenaError::Shutdown => nt_status::NtStatus::UNSUCCESSFUL,
        _ => nt_status::NtStatus::INVALID_DEVICE_REQUEST,
    }
}

fn service_result(status: i32, value: Option<u64>) -> nt_hosted_runtime::HostedIrqArenaResult {
    let mut result = nt_hosted_runtime::HostedIrqArenaResult {
        status,
        faulted: false,
        value_count: 0,
        values: [0; nt_hosted_runtime::HOSTED_IRQ_ARENA_RESULT_CAP],
    };
    if let Some(value) = value {
        result.value_count = 1;
        result.values[0] = value;
    }
    result
}

/// A completed service returning exactly `values`; its status is the driver-visible result.
fn values_result(status: i32, values: &[u64]) -> nt_hosted_runtime::HostedIrqArenaResult {
    let mut result = service_result(status, None);
    result.value_count = values.len() as u8;
    result.values[..values.len()].copy_from_slice(values);
    result
}

/// Where the last service was refused, for the failure trace: many checks share one status.
/// The second line is the last DMA lease check that refused, on any path.
static LAST_REFUSAL_LINES: [AtomicU64; 2] = [const { AtomicU64::new(0) }; 2];

fn note_refusal(slot: usize, caller: &core::panic::Location<'_>) {
    LAST_REFUSAL_LINES[slot].store(u64::from(caller.line()), Ordering::Relaxed);
}

/// Record the caller's line as the DMA lease check that refused.
#[track_caller]
pub(super) fn lease_refused(status: nt_status::NtStatus) -> nt_status::NtStatus {
    note_refusal(1, core::panic::Location::caller());
    status
}

/// Print the device state a DMA lease check refused.
pub(super) fn trace_lease_device(state: &HostedDeviceResourceState) {
    print_str(b"[dma-lease-device] device/interface/bus/address/frames/pages=");
    for (index, value) in [
        state.device_id,
        u64::from(state.interface_type),
        u64::from(state.bus_number),
        u64::from(state.address),
        state.dma_frame_base,
        state.dma_pages,
    ].into_iter().enumerate() {
        if index != 0 { print_str(b"/"); }
        print_hex_u64(value);
    }
    print_str(b"\n");
}

#[track_caller]
fn fatal_service_result(status: i32) -> nt_hosted_runtime::HostedIrqArenaResult {
    note_refusal(0, core::panic::Location::caller());
    nt_hosted_runtime::HostedIrqArenaResult {
        status,
        faulted: true,
        value_count: 0,
        values: [0; nt_hosted_runtime::HOSTED_IRQ_ARENA_RESULT_CAP],
    }
}

fn rejected_forward_result(status: i32) -> nt_hosted_runtime::HostedIrqArenaResult {
    use nt_io_manager::hosted_forward_progress::HostedForwardDispatchReply;
    match HostedForwardDispatchReply::Rejected(status).words() {
        Some((status, disposition)) => values_result(status, &[disposition, 0]),
        None => fatal_service_result(STATUS_INVALID_DEVICE_REQUEST),
    }
}

fn reject_unmaterialized_source_pin(
    pin: nt_io_manager::forward_projection::HostedForwardSourcePin,
    status: i32,
) -> nt_hosted_runtime::HostedIrqArenaResult {
    if hosted_source_irp_ledger::rollback_unentered_forward_pin(pin) {
        rejected_forward_result(status)
    } else {
        fatal_service_result(STATUS_INVALID_DEVICE_REQUEST)
    }
}

/// Resolve the canonical target device and its driver's MajorFunction from registered, live
/// target-domain state. The source lane's DEVICE_OBJECT and any command routine are only claims.
/// A provider-child route whose projected object belongs to another domain is refused here until
/// its exact provider route can be represented by the same canonical IRP projection.
unsafe fn irq_target_irp_route(
    projection: &IrpProjection,
) -> Option<(usize, DriverInstance, u64, u64)> {
    let (instance_index, inst, device_object) =
        hosted_driver_device_route_by_device_id_for_irp(
            projection.device_id.raw(), Some(projection.irp_id),
        )?;
    let domain = instance_domain_identity(inst)?;
    if !inst.used || !inst.ready || inst.faulted
        || inst.driver_id != projection.driver_id.raw()
        || inst.driver_object == 0 || inst.image_frames == 0
        || io_manager_mut().hosted_device_pointer_registration(domain, device_object)
            .is_none_or(|registration| registration.device_id() != projection.device_id)
        || core::ptr::read_volatile((inst.exec_shared_va + SH_DRVOBJ) as *const u64)
            != inst.driver_object
    {
        return None;
    }
    let driver_object = hosted_pool_allocation_exec_va(
        inst.exec_pool_va, inst.driver_object, WDM_X64_DRIVER_OBJECT_SIZE as u64,
    )?;
    if !major::is_valid_major(projection.major) {
        return None;
    }
    let major = u64::from(projection.major);
    let routine = core::ptr::read_unaligned(
        driver_object.checked_add(WDM_X64_DRIVER_MAJOR_FUNCTION_OFFSET as u64)?
            .checked_add(major.checked_mul(core::mem::size_of::<u64>() as u64)?)?
            as *const u64,
    );
    let code_end = FSD_CODE_VA.checked_add(inst.image_frames.checked_mul(0x1000)?)?;
    if routine < FSD_CODE_VA || routine >= code_end {
        return None;
    }
    Some((instance_index, inst, device_object, routine))
}

// A refused DPC CallDriver has not entered the target. Keep this diagnostic bounded and tie it
// to the admitted source allocation and canonical target registration, not pointer equality.
static HOSTED_IRQ_CALL_DRIVER_REFUSAL_TRACES: AtomicU64 = AtomicU64::new(0);

fn trace_irq_call_driver_not_connected(
    stage: &[u8],
    source: hosted_forward_projection::ForwardSource,
    source_lane_generation: u64,
    admission: nt_io_manager::forward_projection::CallDriverAdmission,
    target_instance: Option<usize>,
    target_lane_generation: Option<u64>,
) {
    if HOSTED_IRQ_CALL_DRIVER_REFUSAL_TRACES.fetch_add(1, Ordering::Relaxed) >= 32 {
        return;
    }
    print_str(b"[hosted-irq-call-driver-not-connected] stage=");
    print_str(stage);
    print_str(b" source=");
    print_u64(source.domain().domain_id.raw());
    print_str(b"/");
    print_u64(source.domain().cookie);
    print_str(b" instance=");
    print_u64(source.index() as u64);
    print_str(b" lane-generation=");
    print_u64(source_lane_generation);
    print_str(b" irp=");
    print_hex64(admission.allocation.component_address);
    print_str(b" pool-generation=");
    print_u64(admission.allocation.pool_generation);
    print_str(b" target-device=");
    print_u64(admission.target.device_id().raw());
    print_str(b" target-domain=");
    print_u64(admission.target_domain.domain_id.raw());
    print_str(b"/");
    print_u64(admission.target_domain.cookie);
    print_str(b" target-instance=");
    if let Some(index) = target_instance {
        print_u64(index as u64);
    } else {
        print_str(b"none");
    }
    print_str(b" target-lane-generation=");
    if let Some(generation) = target_lane_generation {
        print_u64(generation);
    } else {
        print_str(b"none");
    }
    print_str(b"\n");
}

fn irq_forward_source_identity(
    source: nt_io_manager::source_irp_ledger::SourceIrpForwardIdentity,
) -> Option<nt_hosted_runtime::HostedIrqIrpSourceIdentity> {
    let ticket = source.ticket();
    let allocation = source.allocation();
    nt_hosted_runtime::HostedIrqIrpSourceIdentity::new(
        ticket.domain.domain_id.raw(), ticket.domain.cookie,
        ticket.id.get(), ticket.generation.get(), allocation.component_address,
    )
}

unsafe fn lane_view(
    connection: HostedIrqConnection,
) -> Result<HostedIrqLaneView, nt_status::NtStatus> {
    lane_view_for_domain(
        connection.binding.projection_instance,
        connection.binding.projection_domain,
        connection.lane_generation,
    )
}

unsafe fn lane_view_for_domain(
    projection_instance: usize,
    domain: HostedDomainIdentity,
    lane_generation: u64,
) -> Result<HostedIrqLaneView, nt_status::NtStatus> {
    let lane = hosted_irq_lanes()
        .and_then(|lanes| {
            lanes.iter().find(|lane| {
                lane.projection_instance == projection_instance
                    && lane.domain == domain
                    && lane.identity.lane_generation == lane_generation
                    && lane.state == HostedIrqLaneState::Ready
            })
        })
        .ok_or(nt_status::NtStatus::DEVICE_NOT_CONNECTED)?;
    if lane.cnode == 0
        || lane.exec_arena_va == 0
        || lane.exec_shared_va == 0
        || !lane.arena.iter().all(|leaf| leaf.exec_mapped)
        || !lane.shared.iter().all(|leaf| leaf.mapped && leaf.exec_mapped)
        || !lane.arg.iter().all(|leaf| leaf.mapped && leaf.exec_mapped)
        || !lane
            .stack
            .iter()
            .all(|leaf| leaf.mapped && leaf.exec_mapped)
    {
        return Err(nt_status::NtStatus::INVALID_DEVICE_REQUEST);
    }
    let inst = instance(lane.projection_instance)
        .filter(|inst| instance_domain_identity(*inst) == Some(lane.domain))
        .ok_or(nt_status::NtStatus::DEVICE_NOT_CONNECTED)?;
    let channel = hosted_irq_lane_channel(lane, inst)
        .ok_or(nt_status::NtStatus::INSUFFICIENT_RESOURCES)?;
    Ok(HostedIrqLaneView {
        projection_instance: lane.projection_instance,
        identity: lane.identity,
        channel,
        badge: lane.badge,
        arena_va: lane.exec_arena_va,
        shared_va: lane.exec_shared_va,
        cnode: lane.cnode,
    })
}

unsafe fn connection_for_service(
    lane: HostedIrqLaneView,
    command: nt_hosted_runtime::HostedIrqServiceCommand,
) -> Result<HostedIrqConnection, nt_status::NtStatus> {
    let connection = hosted_irq_connections()
        .and_then(|connections| {
            connections.iter().copied().find(|connection| {
                hosted_irq_connection_active(*connection)
                    && connection.grant == command.grant
                    && connection.binding.projection_domain.domain_id.raw()
                        == lane.identity.domain_id
                    && connection.binding.projection_domain.cookie == lane.identity.domain_cookie
                    && connection.lane_generation == lane.identity.lane_generation
            })
        })
        .ok_or(nt_status::NtStatus::INVALID_DEVICE_REQUEST)?;
    validate_hosted_irq_actual_lock(connection)?;
    Ok(connection)
}

unsafe fn lane_has_connection_grant(
    lane: HostedIrqLaneView,
    grant: nt_hosted_runtime::HostedIrqGrantIdentity,
) -> bool {
    hosted_irq_connections().is_some_and(|connections| {
        connections.iter().copied().any(|connection| {
            hosted_irq_connection_active(connection)
                && connection.grant == grant
                && connection.binding.projection_domain.domain_id.raw()
                    == lane.identity.domain_id
                && connection.binding.projection_domain.cookie == lane.identity.domain_cookie
                && connection.lane_generation == lane.identity.lane_generation
        })
    })
}

unsafe fn lane_has_service_grant(
    lane: HostedIrqLaneView,
    grant: nt_hosted_runtime::HostedIrqGrantIdentity,
) -> bool {
    if lane_has_connection_grant(lane, grant) {
        return true;
    }
    hosted_provider_domain_dependencies().is_some_and(|dependencies| {
        dependencies.iter().copied().any(|dependency| {
            hosted_provider_domain_dependency_is_live(dependency)
                && ((dependency.dependent_instance == lane.projection_instance
                    && dependency.dependent_domain.domain_id.raw() == lane.identity.domain_id
                    && dependency.dependent_domain.cookie == lane.identity.domain_cookie
                    && dependency.dependent_lane_generation == lane.identity.lane_generation
                    && dependency.dependent_grant == grant)
                    || (dependency.provider_instance == lane.projection_instance
                        && dependency.provider_domain.domain_id.raw() == lane.identity.domain_id
                        && dependency.provider_domain.cookie == lane.identity.domain_cookie
                        && dependency.provider_lane_generation == lane.identity.lane_generation
                        && dependency.provider_grant == grant))
        })
    })
}

unsafe fn provider_import_authority(
    source_lane: HostedIrqLaneView,
    command: nt_hosted_runtime::HostedIrqServiceCommand,
    dpc_dispatch_grant: bool,
) -> Result<
    (
        HostedProviderDomainDependency,
        HostedIrqLaneView,
        HostedProviderDependencyDispatchLease,
    ),
    nt_status::NtStatus,
> {
    let dependency = hosted_provider_domain_dependencies()
        .and_then(|dependencies| {
            dependencies.iter().copied().find(|dependency| {
                hosted_provider_domain_dependency_is_live(*dependency)
                    && dependency.dependent_domain.domain_id.raw()
                        == source_lane.identity.domain_id
                    && dependency.dependent_domain.cookie == source_lane.identity.domain_cookie
                    && dependency.dependent_lane_generation
                        == source_lane.identity.lane_generation
                    && dependency.provider_domain.domain_id.raw() == command.target_domain_id
                    && dependency.provider_domain.cookie == command.target_domain_cookie
                    && dependency.provider_publication_cookie == command.authority_cookie
            })
        })
        .ok_or(nt_status::NtStatus::INVALID_DEVICE_REQUEST)?;
    if command.grant != dependency.dependent_grant
        && !lane_has_connection_grant(source_lane, command.grant)
        && !dpc_dispatch_grant
    {
        return Err(nt_status::NtStatus::INVALID_DEVICE_REQUEST);
    }
    let (_, singleton) = find_hosted_provider_singleton_by_cookie(command.authority_cookie)
        .ok_or(nt_status::NtStatus::DEVICE_NOT_READY)?;
    if singleton.instance != dependency.provider_instance
        || singleton.owner_domain != dependency.provider_domain
    {
        return Err(nt_status::NtStatus::INVALID_DEVICE_REQUEST);
    }
    let policy = loaded_pe_export_rva_marshal_policy(
        singleton.provider.as_str(),
        singleton.exec_va,
        singleton.image_len,
        command.service_id,
    )
    .or_else(|| hosted_provider_internal_rva_marshal_policy(singleton, command.service_id))
    .ok_or(nt_status::NtStatus::NOT_SUPPORTED)?;
    let _ = policy;
    match plan_hosted_provider_import_binding(
        Some(hosted_provider_domain_descriptor(singleton)),
        command.service_id,
    ) {
        Ok(HostedProviderImportBinding::ProviderDomainCall(_)) => {}
        Ok(HostedProviderImportBinding::PrivateDependencyRequired) => {
            return Err(nt_status::NtStatus::DEVICE_NOT_READY)
        }
        Err(_) => return Err(nt_status::NtStatus::INVALID_DEVICE_REQUEST),
    }
    let target_lane = lane_view_for_domain(
        dependency.provider_instance,
        dependency.provider_domain,
        dependency.provider_lane_generation,
    )?;
    let lease = acquire_hosted_provider_dependency_dispatch_lease(
        dependency.provider_instance,
        dependency.dependent_instance,
        dependency.provider_publication_cookie,
    )
    .ok_or(nt_status::NtStatus::DEVICE_NOT_READY)?;
    Ok((dependency, target_lane, lease))
}

/// Revalidate the two authenticated lane banks by exact live lane identity. The returned
/// import projection cannot fall back to an ordinary instance bank.
pub(super) unsafe fn provider_export_resources_live(
    resources: HostedIrqProviderExportResources,
    source_channel: &crate::spawn_hosts::PumpChannel,
) -> bool {
    let source = resources.source_identity;
    let target = resources.target_identity;
    let domain = |identity: nt_hosted_runtime::HostedIrqLaneIdentity| HostedDomainIdentity {
        domain_id: nt_io_manager::HostedDomainId(identity.domain_id), cookie: identity.domain_cookie,
    };
    lane_view_for_domain(resources.source_instance, domain(source), source.lane_generation)
        .is_ok_and(|lane| lane.identity == source && lane.shared_va == resources.source_shared
            && lane.channel.ingress_route == source_channel.ingress_route
            && lane.channel.tcb == source_channel.tcb
            && lane.channel.pml4 == source_channel.pml4
            && lane.channel.reply_cap == source_channel.reply_cap
            && lane.channel.shared_va == source_channel.shared_va
            && lane.channel.physical_domain == source_channel.physical_domain)
        && lane_view_for_domain(resources.target_instance, domain(target), target.lane_generation)
            .is_ok_and(|lane| lane.identity == target && lane.shared_va == resources.target_shared
                && lane.cnode == resources.target_cnode)
}

unsafe fn provider_callback_authority(
    source_lane: HostedIrqLaneView,
    command: nt_hosted_runtime::HostedIrqServiceCommand,
    dpc_dispatch_grant: bool,
) -> Result<
    (
        HostedProviderCallbackRecord,
        HostedProviderDomainDependency,
        HostedIrqLaneView,
        HostedProviderDependencyDispatchLease,
    ),
    nt_status::NtStatus,
> {
    let record = hosted_provider_callback_record(command.service_id)
        .ok_or(nt_status::NtStatus::INVALID_DEVICE_REQUEST)?;
    let dependency = hosted_provider_domain_dependency_for_pair(
        record.provider_instance,
        record.dependent_instance,
    )
    .ok_or(nt_status::NtStatus::DEVICE_NOT_READY)?;
    if record.provider_domain.domain_id.raw() != source_lane.identity.domain_id
        || record.provider_domain.cookie != source_lane.identity.domain_cookie
        || dependency.provider_lane_generation != source_lane.identity.lane_generation
        || (command.grant != dependency.provider_grant
            && !lane_has_connection_grant(source_lane, command.grant)
            && !dpc_dispatch_grant)
        || command.target_domain_id != record.dependent_domain.domain_id.raw()
        || command.target_domain_cookie != record.dependent_domain.cookie
        || command.authority_cookie != record.provider_publication_cookie
        || dependency.provider_publication_cookie != record.provider_publication_cookie
    {
        return Err(nt_status::NtStatus::INVALID_DEVICE_REQUEST);
    }
    let target_lane = lane_view_for_domain(
        dependency.dependent_instance,
        dependency.dependent_domain,
        dependency.dependent_lane_generation,
    )?;
    let lease = acquire_hosted_provider_dependency_dispatch_lease(
        dependency.provider_instance,
        dependency.dependent_instance,
        dependency.provider_publication_cookie,
    )
    .ok_or(nt_status::NtStatus::DEVICE_NOT_READY)?;
    Ok((record, dependency, target_lane, lease))
}

impl HostedIrqRootSession {
    unsafe fn resume_parked_service(
        &mut self,
        dispatch: nt_hosted_runtime::HostedIrqArenaToken,
    ) -> Result<HostedIrqDispatchDrive, nt_status::NtStatus> {
        let step = self.dma_gate_wait.as_ref()
            .ok_or(nt_status::NtStatus::INVALID_DEVICE_REQUEST)?;
        if step.lane_index != 0 {
            return self.resume_parked_import_chain(dispatch);
        }
        if step.cursor.parent() != dispatch
            || step.command.kind != nt_hosted_runtime::HostedIrqServiceKind::DmaGateWait
            || self.deferred_class_step.is_some()
        {
            return Err(nt_status::NtStatus::INVALID_DEVICE_REQUEST);
        }
        let lane_index = step.lane_index;
        let lane = self.lane(lane_index)?;
        let step = self.dma_gate_wait.take()
            .ok_or(nt_status::NtStatus::INVALID_DEVICE_REQUEST)?;
        let retained = step.clone();
        let outcome = match self.continue_service_step(step) {
            Ok(outcome) => outcome,
            Err(status) => {
                // Even an uncertain post-service failure keeps the physical route and Reply
                // in the quarantined owner; a stale attempt must never consume that witness.
                self.dma_gate_wait = Some(retained);
                return Err(status);
            }
        };
        match outcome {
            HostedIrqServiceDrive::Parked => Ok(HostedIrqDispatchDrive::Parked),
            HostedIrqServiceDrive::Message(message) =>
                self.continue_dispatch(lane_index, dispatch, lane, message),
        }
    }

    fn lane(&self, lane_index: usize) -> Result<HostedIrqLaneView, nt_status::NtStatus> {
        self.lanes
            .get(lane_index)
            .map(|state| state.lane)
            .ok_or(nt_status::NtStatus::INVALID_DEVICE_REQUEST)
    }

    fn parked_root_step_matches(
        &self,
        dispatch: nt_hosted_runtime::HostedIrqArenaToken,
        step: &HostedIrqServiceStep,
    ) -> bool {
        self.lanes.len() == 1 && self.call_frames.is_empty() && self.pending_imports.is_empty()
            && step.lane_index == 0 && step.cursor.parent() == dispatch
            && self.lanes.first().is_some_and(|lane| {
                lane.lane.identity == step.cursor.lane()
                    && lane.transaction == step.cursor.transaction()
                    && lane.parked_services.as_slice() == [step.cursor.service()]
            })
    }

    fn has_dpc_dispatch_grant(
        &self,
        lane: HostedIrqLaneView,
        grant: nt_hosted_runtime::HostedIrqGrantIdentity,
    ) -> bool {
        self.dpc_grant.is_some_and(|(identity, active_grant)| {
            identity == lane.identity && active_grant == grant
        })
    }

    fn push_call_frame(
        &mut self,
        source_lane_index: usize,
        service: nt_hosted_runtime::HostedIrqArenaToken,
        target_lane_index: usize,
        dispatch: nt_hosted_runtime::HostedIrqArenaToken,
    ) -> Result<nt_hosted_runtime::HostedIrqCallFrame, nt_status::NtStatus> {
        let source = self.lane(source_lane_index)?;
        let target = self.lane(target_lane_index)?;
        if self.lanes[source_lane_index].parked_services.last() != Some(&service) {
            return Err(nt_status::NtStatus::INVALID_DEVICE_REQUEST);
        }
        let frame = nt_hosted_runtime::HostedIrqCallFrame {
            source: source.identity,
            service,
            target: target.identity,
            dispatch,
        };
        nt_hosted_runtime::validate_hosted_irq_call_push(&self.call_frames, frame)
            .map_err(|_| nt_status::NtStatus(STATUS_POSSIBLE_DEADLOCK))?;
        if let Some(parent) = self
            .call_frames
            .iter()
            .rev()
            .find(|candidate| candidate.source == target.identity)
        {
            if self.lanes[target_lane_index].parked_services.last() != Some(&parent.service) {
                return Err(nt_status::NtStatus(STATUS_POSSIBLE_DEADLOCK));
            }
        } else if dispatch.depth != 0 {
            return Err(nt_status::NtStatus(STATUS_POSSIBLE_DEADLOCK));
        }
        self.call_frames
            .try_reserve(1)
            .map_err(|_| nt_status::NtStatus::INSUFFICIENT_RESOURCES)?;
        self.call_frames.push(frame);
        Ok(frame)
    }

    fn pop_call_frame(
        &mut self,
        frame: nt_hosted_runtime::HostedIrqCallFrame,
    ) -> Result<(), nt_status::NtStatus> {
        nt_hosted_runtime::validate_hosted_irq_call_pop(&self.call_frames, frame)
            .map_err(|_| nt_status::NtStatus(STATUS_POSSIBLE_DEADLOCK))?;
        self.call_frames.pop();
        Ok(())
    }

    fn active_lane_index(
        &self,
        identity: nt_hosted_runtime::HostedIrqLaneIdentity,
    ) -> Option<usize> {
        self.lanes
            .iter()
            .position(|candidate| candidate.lane.identity == identity)
    }

    unsafe fn prepare_target_lane(
        &mut self,
        target: HostedIrqLaneView,
        class: nt_hosted_runtime::HostedIrqTransactionClass,
    ) -> Result<HostedIrqPreparedTarget, nt_status::NtStatus> {
        if let Some(lane_index) = self.active_lane_index(target.identity) {
            if self.lanes[lane_index].transaction.class != class {
                return Err(nt_status::NtStatus(STATUS_POSSIBLE_DEADLOCK));
            }
            let parent = self
                .call_frames
                .iter()
                .rev()
                .find(|candidate| candidate.source == target.identity)
                .ok_or(nt_status::NtStatus(STATUS_POSSIBLE_DEADLOCK))?;
            if self.lanes[lane_index].parked_services.last() != Some(&parent.service) {
                return Err(nt_status::NtStatus(STATUS_POSSIBLE_DEADLOCK));
            }
            let depth = parent
                .service
                .depth
                .checked_add(1)
                .ok_or(nt_status::NtStatus::INVALID_DEVICE_REQUEST)?;
            if depth as usize >= nt_hosted_runtime::HOSTED_IRQ_ARENA_DEPTH {
                return Err(nt_status::NtStatus::INSUFFICIENT_RESOURCES);
            }
            return Ok(HostedIrqPreparedTarget {
                lane_index,
                depth,
                owns_transaction: false,
            });
        }

        self.lanes
            .try_reserve(1)
            .map_err(|_| nt_status::NtStatus::INSUFFICIENT_RESOURCES)?;
        let transaction = target
            .arena()
            .control
            .root_begin_transaction(target.identity, class)
            .map_err(arena_status)?;
        let lane_index = self.lanes.len();
        self.lanes.push(HostedIrqActiveLane {
            lane: target,
            transaction,
            owns_transaction: true,
            bank: None,
            parked_services: Vec::new(),
        });
        Ok(HostedIrqPreparedTarget {
            lane_index,
            depth: 0,
            owns_transaction: true,
        })
    }

    unsafe fn target_marshal_window(
        &self,
        source: HostedIrqLaneView,
        target: HostedIrqPreparedTarget,
        source_depth: u8,
    ) -> Result<HostedProviderMarshalWindowSource, nt_status::NtStatus> {
        let lane = self.lane(target.lane_index)?;
        let transaction = self.lanes[target.lane_index].transaction;
        let offset =
            nt_hosted_runtime::HostedIrqArenaLayout::dispatch_marshal_offset(target.depth as usize)
        .ok_or(nt_status::NtStatus::INVALID_DEVICE_REQUEST)?;
        let exec_base = lane.arena().dispatch[target.depth as usize]
            .root_idle_marshal_ptr(&lane.arena().control, lane.identity, transaction)
            .map_err(arena_status)? as u64;
        if lane.arena_va.checked_add(offset) != Some(exec_base) {
            return Err(nt_status::NtStatus::INVALID_DEVICE_REQUEST);
        }
        let component_base = FSD_WORKER_VADDR
            .checked_add(FSD_IRQ_LANE_ARENA_OFFSET)
            .and_then(|base| base.checked_add(offset))
            .ok_or(nt_status::NtStatus::INVALID_DEVICE_REQUEST)?;
        let target_window = HostedProviderMarshalWindow::new(
            component_base,
            exec_base,
            nt_hosted_runtime::HOSTED_IRQ_ARENA_MARSHAL_BYTES as u64,
        )
        .ok_or(nt_status::NtStatus::INVALID_DEVICE_REQUEST)?;
        let source_stack_exec_base = source
            .arena_va
            .checked_sub(FSD_IRQ_LANE_ARENA_OFFSET)
            .ok_or(nt_status::NtStatus::INVALID_DEVICE_REQUEST)?;
        let source_stack_window = HostedProviderMarshalWindow::new(
            FSD_WORKER_VADDR,
            source_stack_exec_base,
            FSD_WORKER_STACK_FRAMES * 0x1000,
        )
        .ok_or(nt_status::NtStatus::INVALID_DEVICE_REQUEST)?;
        let source_marshal_offset =
            nt_hosted_runtime::HostedIrqArenaLayout::dispatch_marshal_offset(source_depth as usize)
                .ok_or(nt_status::NtStatus::INVALID_DEVICE_REQUEST)?;
        let source_marshal_window = HostedProviderMarshalWindow::new(
            FSD_WORKER_VADDR
                .checked_add(FSD_IRQ_LANE_ARENA_OFFSET)
                .and_then(|base| base.checked_add(source_marshal_offset))
                .ok_or(nt_status::NtStatus::INVALID_DEVICE_REQUEST)?,
            source
                .arena_va
                .checked_add(source_marshal_offset)
                .ok_or(nt_status::NtStatus::INVALID_DEVICE_REQUEST)?,
            nt_hosted_runtime::HOSTED_IRQ_ARENA_MARSHAL_BYTES as u64,
        )
        .ok_or(nt_status::NtStatus::INVALID_DEVICE_REQUEST)?;
        Ok(HostedProviderMarshalWindowSource::exact(
            target_window,
            source_marshal_window,
            source_stack_window,
        ))
    }

    unsafe fn finish_target_lane(
        &mut self,
        target: HostedIrqPreparedTarget,
    ) -> Result<(), nt_status::NtStatus> {
        if !target.owns_transaction {
            return Ok(());
        }
        if target.lane_index + 1 != self.lanes.len()
            || !self.lanes[target.lane_index].parked_services.is_empty()
            || self.call_frames.iter().any(|frame| {
                frame.source == self.lanes[target.lane_index].lane.identity
                    || frame.target == self.lanes[target.lane_index].lane.identity
            })
        {
            return Err(nt_status::NtStatus(STATUS_POSSIBLE_DEADLOCK));
        }
        let lane = &self.lanes[target.lane_index];
        lane.lane
            .arena()
            .control
            .root_finish_transaction(lane.lane.identity, lane.transaction)
            .map_err(arena_status)?;
        self.lanes.pop();
        Ok(())
    }

    /// The target page has never been published. Only after every exact preparation and pin has
    /// been reconciled may the source observe a retryable, no-effect CallDriver refusal.
    unsafe fn refuse_unpublished_read(
        &mut self,
        mut owners: forwarded_irps::UnpublishedRead,
        target: Option<HostedIrqPreparedTarget>,
        status: nt_status::NtStatus,
    ) -> nt_hosted_runtime::HostedIrqArenaResult {
        let rollback = owners.rollback();
        if rollback.is_err() {
            owners.retain_uncertain();
            core::mem::forget(owners);
        }
        let finish = match target {
            Some(target) => self.finish_target_lane(target),
            None => Ok(()),
        };
        if rollback.is_err() || finish.is_err() {
            return fatal_service_result(rollback.err().or_else(|| finish.err())
                .unwrap_or(nt_status::NtStatus::INVALID_DEVICE_REQUEST).raw());
        }
        let Some((status, disposition)) =
            nt_io_manager::hosted_forward_progress::HostedForwardDispatchReply::Rejected(
                status.raw(),
            ).words()
        else {
            return fatal_service_result(STATUS_INVALID_DEVICE_REQUEST);
        };
        values_result(status, &[disposition, 0])
    }

    unsafe fn refuse_unpublished_begun_read(
        &mut self,
        mut owners: forwarded_irps::ForwardedIrpOwners,
        target: HostedIrqPreparedTarget,
        status: nt_status::NtStatus,
    ) -> nt_hosted_runtime::HostedIrqArenaResult {
        let rollback = owners.rollback_unpublished_read(status);
        if rollback.is_err() {
            owners.retain_uncertain();
            core::mem::forget(owners);
        }
        let finish = self.finish_target_lane(target);
        if rollback.is_err() || finish.is_err() {
            return fatal_service_result(rollback.err().or_else(|| finish.err())
                .unwrap_or(nt_status::NtStatus::INVALID_DEVICE_REQUEST).raw());
        }
        let Some((status, disposition)) =
            nt_io_manager::hosted_forward_progress::HostedForwardDispatchReply::Rejected(
                status.raw(),
            ).words()
        else {
            return fatal_service_result(STATUS_INVALID_DEVICE_REQUEST);
        };
        values_result(status, &[disposition, 0])
    }

    fn quarantine_forwarded_irp(&self, slot: usize) {
        if let Some(mut row) = forwarded_irps::take(slot) {
            row.retain_uncertain();
            row.owners_mut().retain_uncertain();
            if let Err(row) = forwarded_irps::restore(slot, row) {
                core::mem::forget(row);
            }
        }
    }

    unsafe fn provider_dispatch_command(
        &self,
        kind: nt_hosted_runtime::HostedIrqDispatchKind,
        source_lane_index: usize,
        work_id: u64,
        routine: u64,
        grant: nt_hosted_runtime::HostedIrqGrantIdentity,
        arguments: [u64; nt_hosted_runtime::HOSTED_IRQ_ARENA_ARGUMENT_CAP],
    ) -> Result<nt_hosted_runtime::HostedIrqDispatchCommand, nt_status::NtStatus> {
        let source_lane = self.lane(source_lane_index)?;
        let entry_irql = source_lane
            .arena()
            .control
            .current_irql(source_lane.identity)
            .map_err(arena_status)?;
        Ok(nt_hosted_runtime::HostedIrqDispatchCommand {
            kind,
            work_id,
            routine,
            object: 0,
            context: 0,
            entry_irql,
            synchronize_irql: entry_irql,
            grant,
            argument_count: nt_hosted_runtime::HOSTED_IRQ_ARENA_ARGUMENT_CAP as u8,
            arguments,
        })
    }

    unsafe fn drive_provider_dispatch(
        &mut self,
        source_lane_index: usize,
        service: nt_hosted_runtime::HostedIrqArenaToken,
        target: HostedIrqPreparedTarget,
        work_id: u64,
        routine: u64,
        grant: nt_hosted_runtime::HostedIrqGrantIdentity,
        arguments: [u64; nt_hosted_runtime::HOSTED_IRQ_ARENA_ARGUMENT_CAP],
    ) -> Result<u64, nt_status::NtStatus> {
        let target_lane = self.lane(target.lane_index)?;
        let transaction = self.lanes[target.lane_index].transaction;
        let command = self.provider_dispatch_command(
            nt_hosted_runtime::HostedIrqDispatchKind::ProviderCallback,
            source_lane_index, work_id, routine, grant, arguments,
        )?;
        self.call_frames
            .try_reserve(1)
            .map_err(|_| nt_status::NtStatus::INSUFFICIENT_RESOURCES)?;
        let dispatch = target_lane.arena().dispatch[target.depth as usize]
            .root_publish(
                &target_lane.arena().control,
                target_lane.identity,
                transaction,
                target.depth,
                command,
            )
            .map_err(arena_status)?;
        let frame =
            match self.push_call_frame(source_lane_index, service, target.lane_index, dispatch) {
            Ok(frame) => frame,
            Err(status) => {
                self.record_fault(
                    target.lane_index,
                    dispatch,
                    nt_hosted_runtime::HostedIrqFaultKind::Protocol,
                    0x4341_4c4c,
                    0,
                    routine,
                    service.transport_words(),
                );
                return Err(status);
            }
        };
        let result = self.drive_dispatch(target.lane_index, dispatch);
        if matches!(&result, Ok(HostedIrqDispatchDrive::Parked)) {
            // The outer service will retain the whole session without popping this frame.
            return Err(nt_status::NtStatus::DEVICE_BUSY);
        }
        let pop = self.pop_call_frame(frame);
        let result = match result? {
            HostedIrqDispatchDrive::Complete(result) => result,
            HostedIrqDispatchDrive::Parked => return Err(nt_status::NtStatus::DEVICE_BUSY),
        };
        pop?;
        if result.faulted {
            return Err(if result.status == STATUS_SUCCESS {
                nt_status::NtStatus::UNSUCCESSFUL
            } else {
                nt_status::NtStatus(result.status)
            });
        }
        if result.status != STATUS_SUCCESS || result.value_count != 1 {
            return Err(if result.status == STATUS_SUCCESS {
                nt_status::NtStatus::INVALID_DEVICE_REQUEST
            } else {
                nt_status::NtStatus(result.status)
            });
        }
        Ok(result.values[0])
    }

    /// Only the running ISR/DPC grant or an already authenticated projected device context
    /// in this exact private source bank can supply resource authority. A dependency grant
    /// by itself identifies a provider pair, never a particular device.
    unsafe fn provider_import_resource_binding(
        &self, source: HostedIrqLaneView, command: nt_hosted_runtime::HostedIrqServiceCommand,
    ) -> Result<Option<HostedDeviceBinding>, nt_status::NtStatus> {
        if self.has_dpc_dispatch_grant(source, command.grant) {
            return match self.dpc_resource {
                Some(resource) => hosted_dpc_binding_for_resource(resource, source.projection_instance)
                    .map(Some).ok_or(nt_status::NtStatus::DEVICE_NOT_CONNECTED),
                None => Ok(None),
            };
        }
        if lane_has_connection_grant(source, command.grant) {
            return connection_for_service(source, command).map(|connection| Some(connection.binding));
        }
        // The interrupted provider calls the device's driver, and the driver calls it back.
        if let Some(binding) = self.dpc_resource
            .and_then(|resource| hosted_dpc_binding_for_driver(resource, source.projection_instance))
        {
            return Ok(Some(binding));
        }
        match current_hosted_device_dispatch_binding_for_projection(
            source.projection_instance, source.shared_va) {
            Ok(binding) => Ok(Some(binding)),
            Err(HostedProjectionBindingRejection::ContextTable | HostedProjectionBindingRejection::Context) => Ok(None),
            Err(_) => Err(nt_status::NtStatus::DEVICE_NOT_CONNECTED),
        }
    }

    unsafe fn provider_import_service(
        &mut self,
        step: HostedIrqServiceStep,
    ) -> Result<IrqProviderImportProgress, nt_status::NtStatus> {
        let lane_index = step.lane_index;
        let service = step.cursor.service();
        let command = step.command;
        let completed = IrqProviderImportProgress::Completed;
        let source_lane = match self.lane(lane_index) {
            Ok(lane) => lane,
            Err(status) => return Ok(completed(fatal_service_result(status.raw()))),
        };
        let dpc_dispatch_grant = self.has_dpc_dispatch_grant(source_lane, command.grant);
        let (dependency, target_lane, authority_lease) =
            match provider_import_authority(source_lane, command, dpc_dispatch_grant) {
                Ok(authority) => authority,
                Err(status) => return Ok(completed(fatal_service_result(status.raw()))),
            };
        let resource_binding = match self.provider_import_resource_binding(source_lane, command) {
            Ok(binding) => binding,
            Err(status) => return Ok(completed(fatal_service_result(status.raw()))),
        };
        if self.pending_imports.try_reserve(1).is_err() || self.call_frames.try_reserve(1).is_err() {
            return Ok(completed(fatal_service_result(nt_status::NtStatus::INSUFFICIENT_RESOURCES.raw())));
        }
        let target = match self.prepare_target_lane(target_lane, self.lanes[lane_index].transaction.class) {
            Ok(target) => target,
            Err(status) => return Ok(completed(fatal_service_result(status.raw()))),
        };
        let selected_target = self.lanes[target.lane_index].lane;
        let target_bank = if target.owns_transaction {
            self.lanes[target.lane_index].bank = resource_binding
                .and_then(|binding| hosted_resource_binding_by_device_id(binding.device_id));
            nt_hosted_runtime::HostedIrqTargetBank::Owned
        } else {
            nt_hosted_runtime::HostedIrqTargetBank::Borrowed { projected: self.lanes[target.lane_index].bank }
        };
        let resources = HostedIrqProviderExportResources {
            source_instance: source_lane.projection_instance, source_identity: source_lane.identity,
            source_shared: source_lane.shared_va,
            target_instance: selected_target.projection_instance, target_identity: selected_target.identity,
            target_shared: selected_target.shared_va, target_cnode: selected_target.cnode,
            target_bank,
            binding: resource_binding,
        };
        let transaction = self.lanes[target.lane_index].transaction;
        self.pending_imports.push(PendingIrqProviderImport {
            current_source_reply: step.reply, source: step, target,
            target_lane: selected_target, target_transaction: transaction,
            target_grant: dependency.provider_grant,
            resources, prepared: None, contexts: None, _authority_lease: authority_lease,
            dispatch: None, frame: None, terminal: None, target_finished: false,
        });
        let mut marshal_window_source = match self.target_marshal_window(source_lane, target, service.depth) {
            Ok(window) => window,
            Err(status) => {
                self.finish_unpublished_import(status.raw())?;
                return Ok(completed(fatal_service_result(status.raw())));
            }
        };
        marshal_window_source.irq_export_resources = Some(resources);
        let mut prepared = match prepare_hosted_provider_export(
            &source_lane.channel, command.service_id, command.authority_cookie, 0,
            command.arguments, marshal_window_source, false, false,
        ) {
            Ok(prepared) => prepared,
            Err(ProviderExportService::Replied(value)) => {
                self.finish_unpublished_import(STATUS_INVALID_DEVICE_REQUEST)?;
                return Ok(completed(service_result(STATUS_SUCCESS, Some(value))));
            }
            // Dependency preparation may retain uncertain work. The target transaction and
            // authority lease remain owned by this row even though no child was published.
            Err(_) => return Err(nt_status::NtStatus::DEVICE_BUSY),
        };
        let singleton = prepared.tail.singleton;
        let routine = singleton.run_va.checked_add(command.service_id).filter(|_| {
            prepared.reentrant.is_none() && singleton.instance == dependency.provider_instance
                && singleton.owner_domain == dependency.provider_domain
                && command.service_id < singleton.image_len as u64
        });
        let Some(routine) = routine else {
            prepared.refuse_before_dispatch(STATUS_INVALID_DEVICE_REQUEST);
            self.finish_unpublished_import(STATUS_INVALID_DEVICE_REQUEST)?;
            return Ok(completed(fatal_service_result(STATUS_INVALID_DEVICE_REQUEST)));
        };
        let dispatch_command = match self.provider_dispatch_command(
            nt_hosted_runtime::HostedIrqDispatchKind::ProviderImport,
            lane_index, command.service_id, routine, dependency.provider_grant, prepared.tail.args,
        ) {
            Ok(command) => command,
            Err(status) => {
                prepared.refuse_before_dispatch(status.raw());
                self.finish_unpublished_import(status.raw())?;
                return Ok(completed(fatal_service_result(status.raw())));
            }
        };
        // The active contexts, both dependency leases, and marshal tail now belong to the
        // session regardless of how the child exchange stops. No borrow spans the exchange.
        prepared.before_entry();
        let contexts = IrqImportContexts::capture(&mut prepared);
        let row = self.pending_imports.last_mut().expect("prepared import owner");
        row.prepared = Some(prepared);
        row.contexts = Some(contexts);
        let arena = selected_target.arena();
        let dispatch = match arena.dispatch[target.depth as usize].root_publish(
            &arena.control, selected_target.identity, transaction, target.depth, dispatch_command,
        ) {
            Ok(dispatch) => dispatch,
            Err(error) => {
                // root_publish errors precede SLOT_PENDING and do not publish this child.
                let status = arena_status(error);
                self.finish_unpublished_import(status.raw())?;
                return Ok(completed(fatal_service_result(status.raw())));
            }
        };
        // Bind the exact published token before any fallible frame or transport operation.
        self.pending_imports.last_mut().expect("published import owner").dispatch = Some(dispatch);
        let frame = match self.push_call_frame(lane_index, service, target.lane_index, dispatch) {
            Ok(frame) => frame,
            Err(status) => {
                self.pending_imports.last_mut().expect("published import owner")
                    .contexts.as_mut().expect("entered contexts").suspend()?;
                return Err(status);
            }
        };
        self.pending_imports.last_mut().expect("published import owner").frame = Some(frame);
        match self.drive_dispatch(target.lane_index, dispatch) {
            Ok(HostedIrqDispatchDrive::Complete(result)) =>
                self.finish_provider_import(frame, result).map(IrqProviderImportProgress::Entered),
            result => {
                // The exact child may still be running or the transport effect uncertain.
                // Keep all owners; neither finish nor no-entry rollback is legal here.
                self.suspend_provider_import(frame)?;
                match result {
                    Ok(HostedIrqDispatchDrive::Parked) => Ok(IrqProviderImportProgress::Parked),
                    Err(status) => Err(status),
                    Ok(HostedIrqDispatchDrive::Complete(_)) => unreachable!(),
                }
            }
        }
    }

    unsafe fn finish_unpublished_import(&mut self, status: i32) -> Result<(), nt_status::NtStatus> {
        let row = self.pending_imports.last_mut().filter(|row| row.dispatch.is_none())
            .ok_or(nt_status::NtStatus::INVALID_DEVICE_REQUEST)?;
        let target = row.target;
        if let Some(prepared) = row.prepared.take() { prepared.refuse_before_dispatch(status); }
        drop(row.contexts.take());
        // Refused target finish retains the exact transaction and authority lease.
        self.finish_target_lane(target)?;
        self.pending_imports.pop();
        Ok(())
    }

    fn suspend_provider_import(
        &mut self, frame: nt_hosted_runtime::HostedIrqCallFrame,
    ) -> Result<(), nt_status::NtStatus> {
        let row = self.pending_imports.iter_mut().rev()
            .find(|row| row.frame == Some(frame) && row.prepared.is_some())
            .ok_or(nt_status::NtStatus::INVALID_DEVICE_REQUEST)?;
        row.contexts.as_mut().ok_or(nt_status::NtStatus::INVALID_DEVICE_REQUEST)?.suspend()
    }

    /// Resolve only the still-authenticated physical lane of this exact session transaction.
    unsafe fn import_live_lane(&self, lane_index: usize) -> Option<HostedIrqLaneView> {
        use crate::spawn_hosts::shared_ingress::owner::runtime::{self, PhysicalDomain, PhysicalSourceKind};
        let state = self.lanes.get(lane_index)?;
        let lane = state.lane;
        let identity = lane.identity;
        let domain = HostedDomainIdentity {
            domain_id: nt_io_manager::HostedDomainId(identity.domain_id), cookie: identity.domain_cookie,
        };
        let live = lane_view_for_domain(lane.projection_instance, domain, identity.lane_generation).ok()?;
        let route = lane.channel.ingress_route?;
        if live.identity != identity || live.projection_instance != lane.projection_instance
            || live.arena_va != lane.arena_va || live.shared_va != lane.shared_va || live.cnode != lane.cnode
            || live.badge != lane.badge || live.channel.ingress_route != Some(route)
            || live.channel.tcb != lane.channel.tcb || live.channel.pml4 != lane.channel.pml4
            || live.channel.reply_cap != lane.channel.reply_cap || lane.channel.reply_cap == 0
            || runtime::current_reply(route).ok() != Some(lane.channel.reply_cap)
            || !runtime::physical_source(route).is_ok_and(|source| {
                source.kind == PhysicalSourceKind::Interrupt(identity)
                    && source.domain == PhysicalDomain::Hosted(domain)
                    && source.tcb == lane.channel.tcb && source.pml4 == lane.channel.pml4
            })
            || lane.arena().control.active_transaction(identity, state.transaction.transaction) != Ok(state.transaction)
        {
            return None;
        }
        Some(lane)
    }

    unsafe fn provider_import_terminal_owned(&self, frame: nt_hosted_runtime::HostedIrqCallFrame) -> bool {
        let Some(row) = self.pending_imports.last().filter(|row| row.frame == Some(frame))
            else { return false; };
        self.call_frames.last() == Some(&frame) && self.provider_import_frame_owned(row, frame)
    }

    unsafe fn provider_import_frame_owned(&self, row: &PendingIrqProviderImport,
        frame: nt_hosted_runtime::HostedIrqCallFrame) -> bool
    {
        let Some(source) = self.import_live_lane(row.source.lane_index) else { return false; };
        let Some(target) = self.import_live_lane(row.target.lane_index) else { return false; };
        let source_arena = source.arena();
        let service = row.source.cursor.service();
        row.frame == Some(frame) && frame.service == service
            && row.dispatch == Some(frame.dispatch) && row.terminal.is_none() && !row.target_finished
            && source.identity == row.source.cursor.lane() && frame.source == source.identity
            && self.lanes[row.source.lane_index].transaction == row.source.cursor.transaction()
            && self.lanes[row.source.lane_index].parked_services.last() == Some(&service)
            && source.channel.ingress_route == Some(row.source.route)
            && source.channel.reply_cap == row.current_source_reply
            && source_arena.dispatch[row.source.cursor.parent().depth as usize]
                .running_kind(&source_arena.control, source.identity, row.source.cursor.parent()).is_ok()
            && source_arena.service[service.depth as usize]
                .root_running_command(&source_arena.control, source.identity, service) == Ok(row.source.command)
            && target.identity == frame.target && target.identity == row.target_lane.identity
            && target.arena_va == row.target_lane.arena_va && target.shared_va == row.target_lane.shared_va
            && target.cnode == row.target_lane.cnode && target.channel.ingress_route == row.target_lane.channel.ingress_route
            && target.channel.tcb == row.target_lane.channel.tcb && target.channel.pml4 == row.target_lane.channel.pml4
            && self.lanes[row.target.lane_index].transaction == row.target_transaction
            && provider_export_resources_live(row.resources, &source.channel)
    }

    /// The entered provider dependency remains held even if shutdown is waiting for its
    /// rundown. Check the original publication and both exact lane generations.
    unsafe fn import_dependency_held(row: &PendingIrqProviderImport) -> bool {
        let lease = &row._authority_lease;
        hosted_provider_domain_dependencies().is_some_and(|dependencies| {
            dependencies.iter().any(|dependency| dependency.present && dependency.in_flight != 0
                && dependency.provider_domain == lease.provider_domain
                && dependency.dependent_domain == lease.dependent_domain
                && dependency.provider_publication_cookie == lease.provider_publication_cookie
                && dependency.provider_instance == row.resources.target_instance
                && dependency.dependent_instance == row.resources.source_instance
                && dependency.provider_lane_generation == row.resources.target_identity.lane_generation
                && dependency.dependent_lane_generation == row.resources.source_identity.lane_generation
                && dependency.provider_grant == row.target_grant)
        })
    }

    // Validate the target consumer's already published adapter lease and PCI window.
    // The import source's canonical resource binding can belong to another projection;
    // the DMA lease is authenticated independently, as for the ordinary free service.
    unsafe fn import_dma_gate_adapter_live(lane: HostedIrqLaneView,
        command: nt_hosted_runtime::HostedIrqServiceCommand) -> bool
    {
        let domain = HostedDomainIdentity {
            domain_id: nt_io_manager::HostedDomainId(lane.identity.domain_id), cookie: lane.identity.domain_cookie,
        };
        let Some(leases) = (&*core::ptr::addr_of!(HOSTED_DMA_ADAPTER_LEASES)).as_ref() else { return false; };
        let mut matching = leases.iter().copied().filter(|lease| {
            lease.adapter_address == Some(command.arguments[1]) && lease.consumer_domain == domain
        });
        let Some(lease) = matching.next() else { return false; };
        if matching.next().is_some() || hosted_dma_owner_is_quarantined(lease.owner)
            || io_manager_mut().hosted_device_pointer_registration(lease.pdo_registration.domain(), lease.pdo_registration.address()) != Some(lease.pdo_registration)
            || !hosted_dma_pdo_generation_is_live(lease.pdo_registration.device_id().raw(), lease.pdo_generation)
        { return false; }
        let Some(binding) = hosted_device_bindings().and_then(|bindings| bindings.iter().copied().find(|binding| {
            binding.used && binding.projection_instance == lane.projection_instance
                && binding.projection_domain == domain && hosted_dma_owner(*binding) == lease.owner
                && binding.pdo_device_id == lease.pdo_registration.device_id().raw()
        })) else { return false; };
        let Some(state) = hosted_device_resource_state_by_device_id(binding.device_id) else { return false; };
        let Some(context) = state.pnp_context_lease else { return false; };
        if state.interface_type != HOSTED_INTERFACE_TYPE_PCIBUS || state.bus_number > u8::MAX as u32
            || state.address & !0x001F_0007 != 0
        { return false; }
        let Ok((_, window)) = crate::hosted_pnp_context::hosted_pnp_pci_window_by_lease(
            context, state.bus_number as u8, (state.address >> 16) as u8, state.address as u8,
        ) else { return false; };
        window.dma_grant_valid() && lease.grant == Some((window.dma_va, window.dma_len, window.dma_logical))
            && state.dma_frame_base == window.dma_frame_base && state.dma_pages == window.dma_pages
            && state.dma_broker_va == window.dma_seed_va
            // Phase one was preceded by the authenticated SG query. Phase two follows
            // list retirement. The gate relay never dereferences either opaque list token.
            && matches!(command.arguments[0], 1 | 2) && command.arguments[2] != 0
    }

    /// Only distinct private target transactions whose entire call stack belongs to the
    /// retained import rows can transfer a nested DMA leaf to the root's retry owner.
    unsafe fn parked_dma_step_matches(
        &self, root: nt_hosted_runtime::HostedIrqArenaToken, leaf: &HostedIrqServiceStep,
    ) -> bool {
        self.owned_dma_step_matches(root, leaf, true)
    }

    unsafe fn owned_dma_step_matches(
        &self, root: nt_hosted_runtime::HostedIrqArenaToken, leaf: &HostedIrqServiceStep,
        parked: bool,
    ) -> bool {
        use nt_hosted_runtime::{HostedIrqDispatchKind as Kind, HostedIrqServiceKind as Service,
            HostedIrqTransactionClass as Class};
        if self.parked_root_step_matches(root, leaf) { return true; }
        let count = self.pending_imports.len();
        if count == 0 || count != self.call_frames.len() || self.lanes.len() != count + 1
            || self.wall.is_some() || self.deferred_class_step.is_some()
            || leaf.command.kind != Service::DmaGateWait || leaf.lane_index != count
        {
            return false;
        }
        let Some(root_lane) = self.import_live_lane(0) else { return false; };
        let kind = match self.lanes[0].transaction.class {
            Class::Interrupt => Kind::InterruptService,
            Class::Dpc => Kind::DeferredProcedure,
            Class::Callback => return false,
        };
        let arena = root_lane.arena();
        if root.depth != 0 || arena.dispatch[0].running_kind(&arena.control, root_lane.identity, root) != Ok(kind) {
            return false;
        }
        let mut parent = root;
        for (index, (row, frame)) in self.pending_imports.iter().zip(&self.call_frames).enumerate() {
            let source = &self.lanes[index];
            let target = &self.lanes[index + 1];
            if row.source.lane_index != index || row.source.cursor.parent() != parent
                || row.source.command.kind != Service::ProviderImport
                || row.source.reply != row.current_source_reply
                || source.parked_services.as_slice() != [row.source.cursor.service()]
                || row.target.lane_index != index + 1 || row.target.depth != 0
                || !row.target.owns_transaction || !target.owns_transaction
                || frame.dispatch.depth != 0
                || self.lanes[..index + 1].iter().any(|lane| lane.lane.identity == target.lane.identity)
                || row.prepared.is_none() || !row.contexts.as_ref().is_some_and(|contexts|
                    contexts.matches_slice(row.resources, parked))
                || !Self::import_dependency_held(row) || !self.provider_import_frame_owned(row, *frame)
            {
                return false;
            }
            if index != 0 {
                let lane = source.lane;
                let arena = lane.arena();
                if arena.dispatch[parent.depth as usize].running_kind(&arena.control, lane.identity, parent)
                    != Ok(Kind::ProviderImport)
                { return false; }
            }
            parent = frame.dispatch;
        }
        let Some(row) = self.pending_imports.last() else { return false; };
        if row.contexts.as_ref().is_none_or(|contexts| contexts.binding.is_none()) {
            return false;
        }
        let Some(lane) = self.import_live_lane(count) else { return false; };
        let service = leaf.cursor.service();
        let arena = lane.arena();
        leaf.cursor.parent() == parent && leaf.cursor.lane() == lane.identity
            && leaf.cursor.transaction() == self.lanes[count].transaction
            && self.lanes[count].parked_services.as_slice() == [service]
            && lane.channel.ingress_route == Some(leaf.route) && lane.channel.reply_cap == leaf.reply
            && leaf.command.grant == row.target_grant
            && leaf.command.service_id == FSD_SERVICE_DMA_ADAPTER_LABEL
            && leaf.command.target_domain_id == lane.identity.domain_id
            && leaf.command.target_domain_cookie == lane.identity.domain_cookie
            && leaf.command.authority_cookie == 0 && leaf.command.argument_count == 4
            && leaf.command.arguments[4..].iter().all(|argument| *argument == 0)
            && Self::import_dma_gate_adapter_live(lane, leaf.command)
            && arena.dispatch[parent.depth as usize].running_kind(&arena.control, lane.identity, parent) == Ok(Kind::ProviderImport)
            && arena.service[service.depth as usize].root_running_command(&arena.control, lane.identity, service) == Ok(leaf.command)
    }

    fn suspend_import_chain_contexts(&mut self) -> Result<(), nt_status::NtStatus> {
        let mut refusal = None;
        for row in self.pending_imports.iter_mut().rev() {
            if let Some(contexts) = row.contexts.as_mut() {
                if let Err(status) = contexts.suspend() { refusal.get_or_insert(status); }
            }
        }
        refusal.map_or(Ok(()), Err)
    }

    unsafe fn rebind_import_chain_contexts(&mut self) -> Result<(), nt_status::NtStatus> {
        for row in &mut self.pending_imports {
            row.contexts.as_mut().ok_or(nt_status::NtStatus::INVALID_DEVICE_REQUEST)?
                .rebind(row.resources)?;
        }
        Ok(())
    }

    /// Consume the retained leaf, then unwind acknowledged child dispatches through their
    /// exact owners. A renewed wait retains the same rows, rather than replaying a provider
    /// import or its initial marshal preparation.
    unsafe fn resume_parked_import_chain(
        &mut self, root: nt_hosted_runtime::HostedIrqArenaToken,
    ) -> Result<HostedIrqDispatchDrive, nt_status::NtStatus> {
        let leaf = self.dma_gate_wait.as_ref().ok_or(nt_status::NtStatus::INVALID_DEVICE_REQUEST)?;
        if !self.parked_dma_step_matches(root, leaf) {
            return Err(nt_status::NtStatus::INVALID_DEVICE_REQUEST);
        }
        let result = self.resume_import_chain_inner();
        if !matches!(&result, Ok(HostedIrqDispatchDrive::Complete(_))) {
            self.suspend_import_chain_contexts()?;
        }
        result
    }

    unsafe fn resume_import_chain_inner(&mut self)
        -> Result<HostedIrqDispatchDrive, nt_status::NtStatus>
    {
        self.rebind_import_chain_contexts()?;
        let leaf = self.dma_gate_wait.as_ref().ok_or(nt_status::NtStatus::INVALID_DEVICE_REQUEST)?;
        let mut lane_index = leaf.lane_index;
        let mut dispatch = leaf.cursor.parent();
        let mut lane = self.lane(lane_index)?;
        let leaf = self.dma_gate_wait.take().ok_or(nt_status::NtStatus::INVALID_DEVICE_REQUEST)?;
        let retained = leaf.clone();
        let mut message = match self.continue_service_step(leaf) {
            Ok(HostedIrqServiceDrive::Message(message)) => message,
            Ok(HostedIrqServiceDrive::Parked) => return Ok(HostedIrqDispatchDrive::Parked),
            Err(status) => {
                self.dma_gate_wait = Some(retained);
                return Err(status);
            }
        };
        loop {
            let result = match self.continue_dispatch(lane_index, dispatch, lane, message)? {
                HostedIrqDispatchDrive::Complete(result) => result,
                HostedIrqDispatchDrive::Parked => return Ok(HostedIrqDispatchDrive::Parked),
            };
            let Some(row) = self.pending_imports.last() else {
                return if lane_index == 0 { Ok(HostedIrqDispatchDrive::Complete(result)) }
                    else { Err(nt_status::NtStatus::INVALID_DEVICE_REQUEST) };
            };
            let frame = row.frame.ok_or(nt_status::NtStatus::INVALID_DEVICE_REQUEST)?;
            if row.target.lane_index != lane_index || frame.dispatch != dispatch {
                return Err(nt_status::NtStatus::INVALID_DEVICE_REQUEST);
            }
            let source = row.source.clone();
            let source_result = self.finish_provider_import(frame, result)?;
            lane_index = source.lane_index;
            dispatch = source.cursor.parent();
            lane = self.lane(lane_index)?;
            message = match self.complete_service_step(source, source_result, true)? {
                HostedIrqServiceDrive::Message(message) => message,
                HostedIrqServiceDrive::Parked => return Ok(HostedIrqDispatchDrive::Parked),
            };
        }
    }

    /// A component request to await the local DMA gate is a claim, not authority to retain
    /// an arbitrary nested dispatch. Validate the import chain before any leaf service effect.
    unsafe fn dma_service_owner_admitted(&self, step: &HostedIrqServiceStep) -> bool {
        if self.call_frames.is_empty() && self.pending_imports.is_empty() { return step.lane_index == 0; }
        self.pending_imports.first().is_some_and(|row| {
            self.owned_dma_step_matches(row.source.cursor.parent(), step, false)
        })
    }

    /// The child dispatch was acknowledged by continue_dispatch. Its bank remains reserved by
    /// the target transaction while the prepared marshal tail consumes the result exactly once.
    /// Keep the authority lease until the source acknowledges its service terminal.
    unsafe fn finish_provider_import(
        &mut self, frame: nt_hosted_runtime::HostedIrqCallFrame,
        result: nt_hosted_runtime::HostedIrqArenaResult,
    ) -> Result<nt_hosted_runtime::HostedIrqArenaResult, nt_status::NtStatus> {
        if !self.provider_import_terminal_owned(frame) {
            self.suspend_provider_import(frame)?;
            return Err(nt_status::NtStatus::INVALID_DEVICE_REQUEST);
        }
        let row = self.pending_imports.last_mut().filter(|row| {
            row.frame == Some(frame) && row.dispatch == Some(frame.dispatch)
                && row.terminal.is_none() && !row.target_finished
        }).ok_or(nt_status::NtStatus::INVALID_DEVICE_REQUEST)?;
        let target = row.target;
        let prepared = row.prepared.take().ok_or(nt_status::NtStatus::INVALID_DEVICE_REQUEST)?;
        let dispatched = if result.faulted {
            Err(if result.status == STATUS_SUCCESS { nt_status::NtStatus::UNSUCCESSFUL.raw() } else { result.status })
        } else if result.status != STATUS_SUCCESS || result.value_count != 1 {
            Err(if result.status == STATUS_SUCCESS { STATUS_INVALID_DEVICE_REQUEST } else { result.status })
        } else { Ok(result.values[0]) };
        let value = prepared.tail.finish(dispatched);
        let result = match dispatched {
            Ok(_) => service_result(STATUS_SUCCESS, Some(value)),
            Err(status) => fatal_service_result(status),
        };
        row.terminal = Some(result);
        drop(row.contexts.take());
        self.pop_call_frame(frame)?;
        self.finish_target_lane(target)?;
        self.pending_imports.last_mut().expect("terminal import owner").target_finished = true;
        Ok(result)
    }

    unsafe fn acknowledge_provider_import(
        &mut self, step: &HostedIrqServiceStep, lane: HostedIrqLaneView,
        result: nt_hosted_runtime::HostedIrqArenaResult,
    ) -> Result<(), nt_status::NtStatus> {
        let row = self.pending_imports.last().filter(|row| row.source.cursor == step.cursor)
            .ok_or(nt_status::NtStatus::INVALID_DEVICE_REQUEST)?;
        if row.source.lane_index != step.lane_index || row.source.command != step.command
            || row.source.route != step.route || row.source.reply != step.reply
            || lane.identity != step.cursor.lane() || lane.channel.ingress_route != Some(step.route)
            || self.lane(step.lane_index)?.channel.reply_cap != row.current_source_reply
            || row.terminal != Some(result) || !row.target_finished || row.prepared.is_some()
            || lane.arena().service[step.cursor.service().depth as usize]
                .root_acknowledged(lane.identity, step.cursor.service()) != Ok(true)
        {
            return Err(nt_status::NtStatus::INVALID_DEVICE_REQUEST);
        }
        self.pending_imports.pop();
        Ok(())
    }

    unsafe fn provider_callback_service(
        &mut self,
        lane_index: usize,
        service: nt_hosted_runtime::HostedIrqArenaToken,
        command: nt_hosted_runtime::HostedIrqServiceCommand,
    ) -> nt_hosted_runtime::HostedIrqArenaResult {
        let source_lane = match self.lane(lane_index) {
            Ok(lane) => lane,
            Err(status) => return fatal_service_result(status.raw()),
        };
        let dpc_dispatch_grant = self.has_dpc_dispatch_grant(source_lane, command.grant);
        let (authority_record, dependency, target_lane, _authority_lease) =
            match provider_callback_authority(source_lane, command, dpc_dispatch_grant) {
                Ok(authority) => authority,
                Err(status) => return fatal_service_result(status.raw()),
            };
        let target = match self.prepare_target_lane(target_lane, self.lanes[lane_index].transaction.class) {
            Ok(target) => target,
            Err(status) => return fatal_service_result(status.raw()),
        };
        let marshal_window_source =
            match self.target_marshal_window(source_lane, target, service.depth) {
            Ok(window) => window,
            Err(status) => {
                let _ = self.finish_target_lane(target);
                return fatal_service_result(status.raw());
            }
        };
        let mut dispatch_error = None;
        let mut dispatch = |record: HostedProviderCallbackRecord,
                            _dependent_inst: DriverInstance,
                            _exec_code_va: u64,
                            args: [u64; 4],
                            stack_args: [u64; PROVIDER_CALLBACK_STACK_QWORDS]| {
            if record.callback_cookie != authority_record.callback_cookie
                || record.provider_instance != dependency.provider_instance
                || record.dependent_instance != dependency.dependent_instance
                || record.target != authority_record.target
            {
                dispatch_error = Some(nt_status::NtStatus::INVALID_DEVICE_REQUEST);
                return Err(HostedComponentDispatchError::Status(
                    STATUS_INVALID_DEVICE_REQUEST,
                ));
            }
            let mut arguments = [0; nt_hosted_runtime::HOSTED_IRQ_ARENA_ARGUMENT_CAP];
            arguments[..4].copy_from_slice(&args);
            arguments[4..].copy_from_slice(&stack_args);
            match self.drive_provider_dispatch(
                lane_index,
                service,
                target,
                record.callback_cookie,
                record.target,
                dependency.dependent_grant,
                arguments,
            ) {
                Ok(value) => Ok(value),
                Err(status) => {
                    dispatch_error = Some(status);
                    Err(HostedComponentDispatchError::Status(status.raw()))
                }
            }
        };
        let value = service_hosted_provider_callback_with_dispatch(
            &source_lane.channel,
            command.service_id,
            command.arguments,
            marshal_window_source,
            &mut dispatch,
        );
        let finish = self.finish_target_lane(target);
        if let Some(status) = dispatch_error {
            return fatal_service_result(status.raw());
        }
        if let Err(status) = finish {
            return fatal_service_result(status.raw());
        }
        service_result(STATUS_SUCCESS, Some(value))
    }

    unsafe fn class_callback_service(
        &mut self,
        lane_index: usize,
        service: nt_hosted_runtime::HostedIrqArenaToken,
        command: nt_hosted_runtime::HostedIrqServiceCommand,
    ) -> ClassServiceOutcome {
        use nt_io_manager::class_service_callback::{ClassServiceBinding, ClassServiceThunk};

        let source = match self.lane(lane_index) {
            Ok(lane) => lane,
            Err(status) => return ClassServiceOutcome::Completed(fatal_service_result(status.raw())),
        };
        if self.lanes[lane_index].transaction.class
            != nt_hosted_runtime::HostedIrqTransactionClass::Dpc
            || !self.has_dpc_dispatch_grant(source, command.grant)
            || command.argument_count != 4
            || command.authority_cookie != command.target_domain_cookie
            || command.arguments[1] >= command.arguments[2]
        {
            return ClassServiceOutcome::Completed(fatal_service_result(STATUS_INVALID_DEVICE_REQUEST));
        }
        let class_domain = HostedDomainIdentity {
            domain_id: nt_io_manager::HostedDomainId(command.target_domain_id),
            cookie: command.target_domain_cookie,
        };
        let (port_index, class_index, port_alias, class_main, routine, control) =
            match hosted_class_callback_thunk::admit_irq_request(
                command.service_id,
                class_domain,
                command.arguments[0],
            ) {
                Ok(binding) => binding,
                Err(nt_status::NtStatus::DEVICE_BUSY) => return ClassServiceOutcome::NoEffectBusy,
                Err(status) => return ClassServiceOutcome::Completed(fatal_service_result(status.raw())),
            };
        let port_domain = HostedDomainIdentity {
            domain_id: nt_io_manager::HostedDomainId(source.identity.domain_id),
            cookie: source.identity.domain_cookie,
        };
        if port_index != source.projection_instance
            || port_alias.domain() != port_domain
            || class_main.domain() != class_domain
            || instance(class_index).and_then(instance_domain_identity) != Some(class_domain)
        {
            return ClassServiceOutcome::Completed(fatal_service_result(STATUS_INVALID_DEVICE_REQUEST));
        }
        let Some(target_lane) = hosted_irq_lanes().and_then(|lanes| {
            lanes.iter().find(|row| {
                row.projection_instance == class_index
                    && row.domain == class_domain
                    && row.state == HostedIrqLaneState::Ready
            })
        }) else {
            return ClassServiceOutcome::Completed(fatal_service_result(nt_status::NtStatus::DEVICE_NOT_CONNECTED.raw()));
        };
        let target_lane = match lane_view_for_domain(
            class_index,
            class_domain,
            target_lane.identity.lane_generation,
        ) {
            Ok(lane) => lane,
            Err(status) => return ClassServiceOutcome::Completed(fatal_service_result(status.raw())),
        };
        let target = match self.prepare_target_lane(
            target_lane,
            nt_hosted_runtime::HostedIrqTransactionClass::Callback,
        ) {
            Ok(target) => target,
            Err(status) => return ClassServiceOutcome::Completed(fatal_service_result(status.raw())),
        };
        if self.class_acks.try_reserve(1).is_err() {
            let _ = self.finish_target_lane(target);
            return ClassServiceOutcome::Completed(fatal_service_result(STATUS_INSUFFICIENT_RESOURCES));
        }
        let Some(port_instance) = instance(port_index) else {
            let _ = self.finish_target_lane(target);
            return ClassServiceOutcome::Completed(fatal_service_result(nt_status::NtStatus::DEVICE_NOT_CONNECTED.raw()));
        };
        let length = command.arguments[2] - command.arguments[1];
        let mut input = match hosted_device_allocations::pin_temporary_pool_range(
            port_instance,
            command.arguments[1],
            length,
        ) {
            Ok(pin) => pin,
            Err(status) => {
                let _ = self.finish_target_lane(target);
                return ClassServiceOutcome::Completed(fatal_service_result(status.raw()));
            }
        };
        let (output, output_range) = match hosted_irq_stack_lease::capture(
            port_index,
            source.identity,
            service,
            command,
            command.arguments[3],
        ) {
            Ok(lease) => lease,
            Err(status) => {
                let _ = hosted_device_allocations::release_temporary_pool_pin(&mut input);
                let _ = self.finish_target_lane(target);
                return ClassServiceOutcome::Completed(fatal_service_result(status.raw()));
            }
        };
        let binding = ClassServiceBinding {
            class: class_main,
            port: port_alias,
            control,
            thunk: ClassServiceThunk {
                domain: class_domain,
                address: routine,
                generation: class_domain.cookie,
            },
        };
        let callback = hosted_class_callback_lane::ClassCallbackRecord {
            port_domain,
            class_domain,
            port_device: port_alias,
            class_device: class_main,
            thunk: binding.thunk,
            input_pin: hosted_class_callback_lane::PortInputPin {
                domain: port_domain,
                allocation: input.allocation(),
            },
            input_start: command.arguments[1],
            input_end: command.arguments[2],
            output_pin: hosted_class_callback_lane::ConsumedOutputPin::IrqStack(output_range),
            output_address: command.arguments[3],
            control,
        };
        let bytes = match callback.validate(binding) {
            Ok(bytes) => bytes,
            Err(_) => {
                let _ = hosted_irq_stack_lease::abort_unentered(
                    output, source.identity, service, command.grant,
                );
                let _ = hosted_device_allocations::release_temporary_pool_pin(&mut input);
                let _ = self.finish_target_lane(target);
                return ClassServiceOutcome::Completed(fatal_service_result(STATUS_INVALID_DEVICE_REQUEST));
            }
        };
        let Some(buffer) = hosted_class_callback_thunk::buffer(command.service_id) else {
            let _ = hosted_irq_stack_lease::abort_unentered(
                output, source.identity, service, command.grant,
            );
            let _ = hosted_device_allocations::release_temporary_pool_pin(&mut input);
            let _ = self.finish_target_lane(target);
            return ClassServiceOutcome::Completed(fatal_service_result(STATUS_INVALID_DEVICE_REQUEST));
        };
        let (start, end) = match buffer.stage_pinned_port_range(
            &input, command.arguments[1], bytes,
        ) {
            Ok(range) => range,
            Err(status) => {
                buffer.retain_uncertain();
                let _ = hosted_device_allocations::retain_temporary_pool_pin_uncertain(&input);
                let _ = hosted_irq_stack_lease::retain_indeterminate(output);
                let _ = self.finish_target_lane(target);
                return ClassServiceOutcome::Completed(fatal_service_result(status.raw()));
            }
        };
        let consumed_pointer = match buffer.zero_consumed() {
            Ok(pointer) => pointer,
            Err(status) => {
                buffer.retain_uncertain();
                let _ = hosted_device_allocations::retain_temporary_pool_pin_uncertain(&input);
                let _ = hosted_irq_stack_lease::retain_indeterminate(output);
                let _ = self.finish_target_lane(target);
                return ClassServiceOutcome::Completed(fatal_service_result(status.raw()));
            }
        };
        let Some(target_grant) = nt_hosted_runtime::HostedIrqGrantIdentity::for_lane(
            target_lane.identity, class_main.generation(),
        ) else {
            buffer.retain_uncertain();
            let _ = hosted_device_allocations::retain_temporary_pool_pin_uncertain(&input);
            let _ = hosted_irq_stack_lease::retain_indeterminate(output);
            let _ = self.finish_target_lane(target);
            return ClassServiceOutcome::Completed(fatal_service_result(STATUS_INVALID_DEVICE_REQUEST));
        };
        let mut arguments = [0; nt_hosted_runtime::HOSTED_IRQ_ARENA_ARGUMENT_CAP];
        arguments[..4].copy_from_slice(&[class_main.address(), start, end, consumed_pointer]);
        let dispatch = self.dispatch_class_callback(
            lane_index, service, target, command.service_id, routine, target_grant, arguments,
        );
        let finish = self.finish_target_lane(target);
        let consumed = match (dispatch, finish) {
            (Ok(()), Ok(())) => match hosted_class_callback_thunk::buffer(command.service_id)
                .ok_or(nt_status::NtStatus::INVALID_HANDLE)
                .and_then(|buffer| buffer.read_consumed())
            {
                Ok(count) if count <= (bytes / match control {
                    nt_io_manager::retained_connect_forward::ConnectControl::Keyboard => 12,
                    nt_io_manager::retained_connect_forward::ConnectControl::Mouse => 24,
                }) as u32 => count,
                Ok(_) => {
                    if let Some(buffer) = hosted_class_callback_thunk::buffer(command.service_id) {
                        buffer.retain_uncertain();
                    }
                    let _ = hosted_device_allocations::retain_temporary_pool_pin_uncertain(&input);
                    let _ = hosted_irq_stack_lease::retain_indeterminate(output);
                    hosted_class_callback_thunk::block(command.service_id);
                    return ClassServiceOutcome::Completed(fatal_service_result(STATUS_INVALID_DEVICE_REQUEST));
                }
                Err(status) => {
                    if let Some(buffer) = hosted_class_callback_thunk::buffer(command.service_id) {
                        buffer.retain_uncertain();
                    }
                    let _ = hosted_device_allocations::retain_temporary_pool_pin_uncertain(&input);
                    let _ = hosted_irq_stack_lease::retain_indeterminate(output);
                    hosted_class_callback_thunk::block(command.service_id);
                    return ClassServiceOutcome::Completed(fatal_service_result(status.raw()));
                }
            },
            (Err(status), _) | (_, Err(status)) => {
                if let Some(buffer) = hosted_class_callback_thunk::buffer(command.service_id) {
                    buffer.retain_uncertain();
                }
                let _ = hosted_device_allocations::retain_temporary_pool_pin_uncertain(&input);
                let _ = hosted_irq_stack_lease::retain_indeterminate(output);
                hosted_class_callback_thunk::block(command.service_id);
                return ClassServiceOutcome::Completed(fatal_service_result(status.raw()));
            }
        };
        if let Err(status) = hosted_irq_stack_lease::write_consumed(
            output, source.identity, service, command.grant, consumed,
        ) {
            if let Some(buffer) = hosted_class_callback_thunk::buffer(command.service_id) {
                buffer.retain_uncertain();
            }
            let _ = hosted_device_allocations::retain_temporary_pool_pin_uncertain(&input);
            let _ = hosted_irq_stack_lease::retain_indeterminate(output);
            hosted_class_callback_thunk::block(command.service_id);
            return ClassServiceOutcome::Completed(fatal_service_result(status.raw()));
        }
        crate::present_park_watch::watch().input(u64::from(consumed));
        match control {
            nt_io_manager::retained_connect_forward::ConnectControl::Keyboard => {
                trace_keyboard_class_records(&input, command.arguments[1], bytes, consumed);
            }
            nt_io_manager::retained_connect_forward::ConnectControl::Mouse => {
                trace_mouse_class_records(&input, command.arguments[1], bytes, consumed);
            }
        }
        self.class_acks.push(ClassCallbackAck {
            cookie: command.service_id,
            lane: source.identity,
            token: service,
            grant: command.grant,
            input,
            output,
        });
        ClassServiceOutcome::Completed(service_result(STATUS_SUCCESS, None))
    }

    unsafe fn dispatch_class_callback(
        &mut self,
        source_index: usize,
        service: nt_hosted_runtime::HostedIrqArenaToken,
        target: HostedIrqPreparedTarget,
        cookie: u64,
        routine: u64,
        grant: nt_hosted_runtime::HostedIrqGrantIdentity,
        arguments: [u64; nt_hosted_runtime::HOSTED_IRQ_ARENA_ARGUMENT_CAP],
    ) -> Result<(), nt_status::NtStatus> {
        let lane = self.lane(target.lane_index)?;
        self.call_frames
            .try_reserve(1)
            .map_err(|_| nt_status::NtStatus::INSUFFICIENT_RESOURCES)?;
        let transaction = self.lanes[target.lane_index].transaction;
        let dispatch = lane.arena().dispatch[target.depth as usize]
            .root_publish(
                &lane.arena().control,
                lane.identity,
                transaction,
                target.depth,
                nt_hosted_runtime::HostedIrqDispatchCommand {
                    kind: nt_hosted_runtime::HostedIrqDispatchKind::ClassServiceCallback,
                    work_id: cookie,
                    routine,
                    object: 0,
                    context: 0,
                    entry_irql: DISPATCH_LEVEL,
                    synchronize_irql: DISPATCH_LEVEL,
                    grant,
                    argument_count: 4,
                    arguments,
                },
            )
            .map_err(arena_status)?;
        let frame = self.push_call_frame(source_index, service, target.lane_index, dispatch)?;
        let result = self.drive_dispatch(target.lane_index, dispatch);
        if matches!(&result, Ok(HostedIrqDispatchDrive::Parked)) {
            return Err(nt_status::NtStatus::DEVICE_BUSY);
        }
        let pop = self.pop_call_frame(frame);
        let result = match result? {
            HostedIrqDispatchDrive::Complete(result) => result,
            HostedIrqDispatchDrive::Parked => return Err(nt_status::NtStatus::DEVICE_BUSY),
        };
        pop?;
        if result.faulted || result.status != STATUS_SUCCESS || result.value_count != 0 {
            return Err(if result.status == STATUS_SUCCESS {
                nt_status::NtStatus::INVALID_DEVICE_REQUEST
            } else {
                nt_status::NtStatus(result.status)
            });
        }
        Ok(())
    }

    fn quarantine_class_ack(&mut self, index: usize) {
        let receipt = self.class_acks.swap_remove(index);
        if let Some(buffer) = hosted_class_callback_thunk::buffer(receipt.cookie) {
            buffer.retain_uncertain();
        }
        let _ = hosted_device_allocations::retain_temporary_pool_pin_uncertain(&receipt.input);
        let _ = hosted_irq_stack_lease::retain_indeterminate(receipt.output);
        hosted_class_callback_thunk::block(receipt.cookie);
    }

    fn quarantine_unacknowledged_class_callbacks(&mut self) -> bool {
        let leaked = !self.class_acks.is_empty();
        while !self.class_acks.is_empty() {
            self.quarantine_class_ack(self.class_acks.len() - 1);
        }
        leaked
    }

    unsafe fn retire_class_ack(
        &mut self,
        index: usize,
        source: HostedIrqLaneView,
    ) -> Result<(), nt_status::NtStatus> {
        use nt_io_manager::CompletionAcknowledgement;

        let receipt = &self.class_acks[index];
        let acknowledged = source.arena().service[receipt.token.depth as usize]
            .root_acknowledged(source.identity, receipt.token)
            .map_err(arena_status)?;
        if !acknowledged || receipt.lane != source.identity {
            self.quarantine_class_ack(index);
            return Err(nt_status::NtStatus::INVALID_DEVICE_REQUEST);
        }
        let receipt = &self.class_acks[index];
        if !hosted_irq_stack_lease::release_after_ack(
            receipt.output,
            receipt.lane,
            receipt.token,
            receipt.grant,
            CompletionAcknowledgement::Acknowledged,
        ) {
            self.quarantine_class_ack(index);
            return Err(nt_status::NtStatus::INVALID_HANDLE);
        }
        let cookie = self.class_acks[index].cookie;
        if hosted_class_callback_thunk::buffer(cookie)
            .is_none_or(|buffer| buffer.acknowledge_callback().is_err()) {
            self.quarantine_class_ack(index);
            return Err(nt_status::NtStatus::INVALID_HANDLE);
        }
        if let Err(status) = hosted_device_allocations::release_temporary_pool_pin(
            &mut self.class_acks[index].input,
        ) {
            self.quarantine_class_ack(index);
            return Err(status);
        }
        self.class_acks.swap_remove(index);
        Ok(())
    }

    unsafe fn record_fault(
        &self,
        lane_index: usize,
        token: nt_hosted_runtime::HostedIrqArenaToken,
        kind: nt_hosted_runtime::HostedIrqFaultKind,
        code: u64,
        instruction_pointer: u64,
        address: u64,
        parameters: [u64; 4],
    ) {
        let Ok(lane) = self.lane(lane_index) else {
            return;
        };
        let _ = lane.arena().control.record_first_fault(
            lane.identity,
            nt_hosted_runtime::HostedIrqFaultRecord {
                kind,
                transaction: token.transaction,
                sequence: token.sequence,
                depth: token.depth,
                direction: token.direction,
                code,
                instruction_pointer,
                address,
                parameters,
            },
        );
        if let Some(lane) = hosted_irq_lanes_mut()
            .iter_mut()
            .find(|candidate| candidate.identity == lane.identity)
        {
            lane.state = HostedIrqLaneState::Quarantined;
        }
    }

    unsafe fn exchange(
        &mut self,
        lane_index: usize,
        reply: nt_hosted_runtime::HostedIrqArenaToken,
    ) -> Result<crate::spawn_hosts::HostedIrqExchangeMessage, nt_status::NtStatus> {
        let retained = self.lane(lane_index)?;
        let lane = lane_view_for_domain(
            retained.projection_instance,
            HostedDomainIdentity {
                domain_id: nt_io_manager::HostedDomainId(retained.identity.domain_id),
                cookie: retained.identity.domain_cookie,
            },
            retained.identity.lane_generation,
        )?;
        if lane.identity != retained.identity
            || lane.channel.ingress_route != retained.channel.ingress_route
            || lane.channel.tcb != retained.channel.tcb
            || lane.channel.pml4 != retained.channel.pml4
            || lane.channel.reply_cap != retained.channel.reply_cap
            || lane.arena_va != retained.arena_va
            || lane.badge != retained.badge
        {
            return Err(nt_status::NtStatus::DEVICE_NOT_CONNECTED);
        }
        // A refused park sent nothing to the lane; the caller keeps the line for a redrive.
        let Ok(result) = crate::spawn_hosts::component_hosted_irq_exchange(
            &lane.channel,
            crate::spawn_hosts::HostedIrqExchangeAction::ReplyToken {
                identity: lane.identity,
                token: reply,
            },
            lane.badge,
            FSD_IRQ_LANE_COMPLETION_LABEL,
            self.call_frames.is_empty(),
        ) else {
            print_str(b"[hosted-irq-exchange] parent-park-refused\n");
            return Err(nt_status::NtStatus::DEVICE_BUSY);
        };
        if result.parent == crate::spawn_hosts::IrqExchangeParent::RootQueued {
            print_str(b"[hosted-irq-exchange] parent-restore-refused root-queued\n");
        }
        if let Some(physical) = result.wall {
            self.wall = Some(RetainedIrqWall { token: reply, reply: result.reply_cap, physical });
        }
        let advanced_reply = if self.wall.is_some() {
            None
        } else {
            let current_lane = lane_view_for_domain(
                lane.projection_instance,
                HostedDomainIdentity {
                    domain_id: nt_io_manager::HostedDomainId(lane.identity.domain_id),
                    cookie: lane.identity.domain_cookie,
                },
                lane.identity.lane_generation,
            );
            match current_lane.as_ref() {
                Ok(current)
                    if current.channel.ingress_route == lane.channel.ingress_route
                        && current.channel.tcb == lane.channel.tcb
                        && current.channel.pml4 == lane.channel.pml4
                        && current.arena_va == lane.arena_va
                        && current.badge == lane.badge =>
                {
                    nt_hosted_runtime::advance_authenticated_irq_session_reply(
                        retained.identity,
                        current.identity,
                        retained.channel.reply_cap,
                        result.reply_cap,
                        Some(current.channel.reply_cap),
                    )
                }
                _ => None,
            }
        };
        if advanced_reply.is_none() {
            print_str(b"[hosted-irq-arena-fault] domain=");
            print_u64(lane.identity.domain_id);
            print_str(b" cookie=");
            print_u64(lane.identity.domain_cookie);
            print_str(b" lane-generation=");
            print_u64(lane.identity.lane_generation);
            print_str(b" wall-label=");
            print_u64(result.wall_label);
            match lane.arena().control.first_fault(lane.identity) {
                Ok(Some(fault)) => {
                    print_str(b" kind=");
                    print_u64(fault.kind as u32 as u64);
                    print_str(b" code=");
                    print_u64(fault.code);
                    print_str(b" transaction=");
                    print_u64(fault.transaction);
                    print_str(b" sequence=");
                    print_u64(fault.sequence);
                    print_str(b" depth=");
                    print_u64(fault.depth as u64);
                    print_str(b" direction=");
                    print_u64(fault.direction as u32 as u64);
                    print_str(b" ip=0x");
                    print_hex64(fault.instruction_pointer);
                    print_str(b" address=0x");
                    print_hex64(fault.address);
                    print_str(b" parameters=0x");
                    for (index, parameter) in fault.parameters.into_iter().enumerate() {
                        if index != 0 {
                            print_str(b",");
                        }
                        print_hex64(parameter);
                    }
                }
                Ok(None) => print_str(b" first-fault=none"),
                Err(error) => {
                    print_str(b" first-fault-read-error=");
                    print_u64(error as u32 as u64);
                }
            }
            print_str(b"\n");
            self.record_fault(
                lane_index,
                reply,
                nt_hosted_runtime::HostedIrqFaultKind::Transport,
                result.wall_label,
                result.wall_ip,
                result.wall_addr,
                [
                    result.wall_flags,
                    result.wall_exception,
                    result.wall_code,
                    result.faults.saturating_add(result.demand),
                ],
            );
            return Err(nt_status::NtStatus::UNSUCCESSFUL);
        }
        let Some(advanced_reply) = advanced_reply else {
            return Err(nt_status::NtStatus::UNSUCCESSFUL);
        };
        self.lanes[lane_index].lane.channel.reply_cap = advanced_reply;
        // Only this authenticated physical succession may refresh a retained import's
        // current source Reply. The original source cursor/Reply remain its identity.
        for row in &mut self.pending_imports {
            if row.source.lane_index == lane_index
                && row.source.cursor.lane() == retained.identity
                && Some(row.source.route) == retained.channel.ingress_route
                && row.current_source_reply == retained.channel.reply_cap
            {
                row.current_source_reply = advanced_reply;
            }
        }
        Ok(result.message)
    }

    unsafe fn actual_lock_service(
        &mut self,
        lane_index: usize,
        command: nt_hosted_runtime::HostedIrqServiceCommand,
    ) -> nt_hosted_runtime::HostedIrqArenaResult {
        let Ok(lane) = self.lane(lane_index) else {
            return fatal_service_result(STATUS_INVALID_DEVICE_REQUEST);
        };
        if command.target_domain_id != lane.identity.domain_id
            || command.target_domain_cookie != lane.identity.domain_cookie
        {
            return fatal_service_result(STATUS_INVALID_DEVICE_REQUEST);
        }
        let connection = match connection_for_service(lane, command) {
            Ok(connection) => connection,
            Err(status) => return fatal_service_result(status.raw()),
        };
        if command.service_id != connection.actual_lock.lock_token {
            return fatal_service_result(STATUS_INVALID_DEVICE_REQUEST);
        }
        match command.kind {
            nt_hosted_runtime::HostedIrqServiceKind::AcquireActualLock => {
                if self
                    .outer_lock
                    .is_some_and(|lease| lease.identity == connection.actual_lock)
                    || self
                        .service_locks
                        .iter()
                        .any(|lease| lease.identity == connection.actual_lock)
                {
                    return fatal_service_result(STATUS_POSSIBLE_DEADLOCK);
                }
                match hosted_irq_actual_locks_mut()
                    .acquire(connection.actual_lock, connection.rundown.identity())
                {
                    Ok(lease) => {
                        if self.service_locks.try_reserve(1).is_err() {
                            let _ = release_hosted_irq_actual_lock_lease(lease);
                            return fatal_service_result(STATUS_INSUFFICIENT_RESOURCES);
                        }
                        self.service_locks.push(lease);
                        service_result(STATUS_SUCCESS, Some(lease.sequence))
                    }
                    Err(InterruptActualLockError::Busy) => {
                        fatal_service_result(STATUS_POSSIBLE_DEADLOCK)
                    }
                    Err(error) => fatal_service_result(hosted_irq_actual_lock_status(error).raw()),
                }
            }
            nt_hosted_runtime::HostedIrqServiceKind::ReleaseActualLock => {
                let sequence = command.arguments[0];
                let Some(lease) = self.service_locks.last().copied().filter(|lease| {
                    lease.identity == connection.actual_lock
                        && lease.owner == connection.rundown.identity()
                        && lease.sequence == sequence
                }) else {
                    return fatal_service_result(STATUS_INVALID_DEVICE_REQUEST);
                };
                match release_hosted_irq_actual_lock_lease(lease) {
                    Ok(()) => {
                        self.service_locks.pop();
                        service_result(STATUS_SUCCESS, None)
                    }
                    Err(status) => fatal_service_result(status.raw()),
                }
            }
            _ => fatal_service_result(STATUS_INVALID_DEVICE_REQUEST),
        }
    }

    unsafe fn queue_dpc_service(
        &mut self,
        lane_index: usize,
        command: nt_hosted_runtime::HostedIrqServiceCommand,
    ) -> nt_hosted_runtime::HostedIrqArenaResult {
        let Ok(lane) = self.lane(lane_index) else {
            return fatal_service_result(STATUS_INVALID_DEVICE_REQUEST);
        };
        if command.target_domain_id != lane.identity.domain_id
            || command.target_domain_cookie != lane.identity.domain_cookie
            || command.argument_count != 4
            || command.arguments[0] == 0
        {
            return fatal_service_result(STATUS_INVALID_DEVICE_REQUEST);
        }
        let root_dpc_grant = self
            .dpc_grant
            .is_some_and(|(identity, grant)| identity == lane.identity && grant == command.grant);
        if !root_dpc_grant && !lane_has_service_grant(lane, command.grant) {
            return fatal_service_result(STATUS_INVALID_DEVICE_REQUEST);
        }
        let resource = if root_dpc_grant {
            self.dpc_resource
        } else if lane_has_connection_grant(lane, command.grant) {
            let connection = match connection_for_service(lane, command) {
                Ok(connection) => connection,
                Err(status) => return fatal_service_result(status.raw()),
            };
            match hosted_dpc_resource_for_binding(connection.binding) {
                Some(resource) => Some(resource),
                None => return fatal_service_result(nt_status::NtStatus::DEVICE_NOT_CONNECTED.raw()),
            }
        } else {
            // A provider dependency grant carries no local device registration.
            None
        };
        let instance_index = lane.projection_instance;
        let queue = match queue_hosted_driver_dpc(
            instance_index,
            command.service_id,
            Some(command.arguments[0]),
            Some(command.arguments[1]),
            command.arguments[2],
            command.arguments[3],
            resource,
        ) {
            Ok(queue) => queue,
            Err(status) => return fatal_service_result(status.raw()),
        };
        let (inserted, identity) = match queue {
            HostedDpcQueueResult::Queued(identity) => (true, identity),
            HostedDpcQueueResult::AlreadyQueued(identity) => (false, identity),
        };
        super::hosted_dpc_transition_trace::record(
            0, Some(identity.owner), command.service_id, identity.generation,
            u64::from(inserted), STATUS_SUCCESS, 0, 0,
        );
        let mut result = service_result(STATUS_SUCCESS, Some(inserted as u64));
        result.value_count = 2;
        result.values[1] = identity.generation;
        result
    }

    unsafe fn remove_dpc_service(
        &mut self,
        lane_index: usize,
        command: nt_hosted_runtime::HostedIrqServiceCommand,
    ) -> nt_hosted_runtime::HostedIrqArenaResult {
        let Ok(lane) = self.lane(lane_index) else {
            return fatal_service_result(STATUS_INVALID_DEVICE_REQUEST);
        };
        if command.target_domain_id != lane.identity.domain_id
            || command.target_domain_cookie != lane.identity.domain_cookie
            || command.argument_count != 0
        {
            return fatal_service_result(STATUS_INVALID_DEVICE_REQUEST);
        }
        let root_dpc_grant = self
            .dpc_grant
            .is_some_and(|(identity, grant)| identity == lane.identity && grant == command.grant);
        if !root_dpc_grant && !lane_has_service_grant(lane, command.grant) {
            return fatal_service_result(STATUS_INVALID_DEVICE_REQUEST);
        }
        let Some(owner) = HostedDpcOwner::new(
            lane.identity.domain_id,
            lane.identity.domain_cookie,
            lane.identity.lane_generation,
        ) else {
            return fatal_service_result(STATUS_INVALID_DEVICE_REQUEST);
        };
        match remove_hosted_driver_dpc(lane.projection_instance, Some(owner), command.service_id) {
            Ok(removed) => service_result(STATUS_SUCCESS, Some(removed as u64)),
            Err(status) => fatal_service_result(status.raw()),
        }
    }

    unsafe fn mdl_service(
        &mut self,
        lane_index: usize,
        command: nt_hosted_runtime::HostedIrqServiceCommand,
    ) -> nt_hosted_runtime::HostedIrqArenaResult {
        let Ok(lane) = self.lane(lane_index) else {
            return fatal_service_result(STATUS_INVALID_DEVICE_REQUEST);
        };
        if command.service_id != FSD_SERVICE_MDL_LABEL
            || command.target_domain_id != lane.identity.domain_id
            || command.target_domain_cookie != lane.identity.domain_cookie
            || command.argument_count != 4
            || command.arguments[0] == 0
            || command.arguments[1] == 0
        {
            return fatal_service_result(STATUS_INVALID_DEVICE_REQUEST);
        }
        let root_dpc_grant = self
            .dpc_grant
            .is_some_and(|(identity, grant)| identity == lane.identity && grant == command.grant);
        if !root_dpc_grant && !lane_has_service_grant(lane, command.grant) {
            return fatal_service_result(STATUS_INVALID_DEVICE_REQUEST);
        }
        let status = service_hosted_irq_lane_mdl(
            lane.projection_instance,
            lane.identity.domain_id,
            lane.identity.domain_cookie,
            command.arguments[0],
            command.arguments[1],
            command.arguments[2],
            command.arguments[3],
        );
        service_result(status, None)
    }

    unsafe fn dma_free_mapping_service(
        &mut self,
        lane_index: usize,
        command: nt_hosted_runtime::HostedIrqServiceCommand,
    ) -> nt_hosted_runtime::HostedIrqArenaResult {
        let Ok(lane) = self.lane(lane_index) else {
            return fatal_service_result(STATUS_INVALID_DEVICE_REQUEST);
        };
        if command.service_id != FSD_SERVICE_DMA_ADAPTER_LABEL
            || command.target_domain_id != lane.identity.domain_id
            || command.target_domain_cookie != lane.identity.domain_cookie
            || command.authority_cookie != 0
            || command.argument_count != 4
            || command.arguments[..4].iter().any(|argument| *argument == 0)
            || command.arguments[4..].iter().any(|argument| *argument != 0)
            || (!self.has_dpc_dispatch_grant(lane, command.grant)
                && !lane_has_service_grant(lane, command.grant))
        {
            return fatal_service_result(STATUS_INVALID_DEVICE_REQUEST);
        }
        match service_hosted_irq_lane_dma_free_mapping(
            lane.projection_instance,
            lane.identity.domain_id,
            lane.identity.domain_cookie,
            command.arguments[0],
            command.arguments[1],
            command.arguments[2],
            command.arguments[3],
        ) {
            Ok(()) => service_result(STATUS_SUCCESS, None),
            Err(status) => fatal_service_result(status.raw()),
        }
    }

    unsafe fn dma_query_sg_service(
        &mut self,
        lane_index: usize,
        command: nt_hosted_runtime::HostedIrqServiceCommand,
    ) -> nt_hosted_runtime::HostedIrqArenaResult {
        let Ok(lane) = self.lane(lane_index) else {
            return fatal_service_result(STATUS_INVALID_DEVICE_REQUEST);
        };
        if command.service_id != FSD_SERVICE_DMA_ADAPTER_LABEL
            || command.target_domain_id != lane.identity.domain_id
            || command.target_domain_cookie != lane.identity.domain_cookie
            || command.authority_cookie != 0
            || command.argument_count != 4
            || command.arguments[..4].iter().any(|argument| *argument == 0)
            || command.arguments[4..].iter().any(|argument| *argument != 0)
            || (!self.has_dpc_dispatch_grant(lane, command.grant)
                && !lane_has_service_grant(lane, command.grant))
        {
            return fatal_service_result(STATUS_INVALID_DEVICE_REQUEST);
        }
        match service_hosted_irq_lane_dma_query_sg(
            lane.projection_instance,
            lane.identity.domain_id,
            lane.identity.domain_cookie,
            command.arguments[0],
            command.arguments[1],
            command.arguments[2],
            command.arguments[3],
        ) {
            Ok((map, context)) => {
                let mut result = service_result(STATUS_SUCCESS, Some(map));
                result.value_count = 2;
                result.values[1] = context;
                result
            }
            Err(status) => fatal_service_result(status.raw()),
        }
    }

    unsafe fn dma_mapping_service(
        &mut self,
        lane_index: usize,
        command: nt_hosted_runtime::HostedIrqServiceCommand,
    ) -> nt_hosted_runtime::HostedIrqArenaResult {
        let Ok(lane) = self.lane(lane_index) else {
            return fatal_service_result(STATUS_INVALID_DEVICE_REQUEST);
        };
        if command.service_id != FSD_SERVICE_DMA_ADAPTER_LABEL
            || command.target_domain_id != lane.identity.domain_id
            || command.target_domain_cookie != lane.identity.domain_cookie
            || (!self.has_dpc_dispatch_grant(lane, command.grant)
                && !lane_has_service_grant(lane, command.grant))
        {
            return fatal_service_result(STATUS_INVALID_DEVICE_REQUEST);
        }
        let [adapter, operation, token, first, second, third] =
            command.arguments[..6].try_into().expect("six mapping words");
        match service_hosted_irq_lane_dma_mapping(
            lane.projection_instance,
            lane.identity.domain_id,
            lane.identity.domain_cookie,
            adapter,
            operation,
            [token, first, second, third],
        ) {
            Ok((status, values)) => values_result(status, &values),
            Err(status) => fatal_service_result(status.raw()),
        }
    }

    unsafe fn dma_put_sg_service(
        &mut self,
        lane_index: usize,
        command: nt_hosted_runtime::HostedIrqServiceCommand,
    ) -> nt_hosted_runtime::HostedIrqArenaResult {
        let Ok(lane) = self.lane(lane_index) else {
            return fatal_service_result(STATUS_INVALID_DEVICE_REQUEST);
        };
        if command.service_id != FSD_SERVICE_DMA_ADAPTER_LABEL
            || command.target_domain_id != lane.identity.domain_id
            || command.target_domain_cookie != lane.identity.domain_cookie
            || command.authority_cookie != 0
            || command.argument_count != 4
            || command.arguments[..4].iter().any(|argument| *argument == 0)
            || command.arguments[4..].iter().any(|argument| *argument != 0)
            || (!self.has_dpc_dispatch_grant(lane, command.grant)
                && !lane_has_service_grant(lane, command.grant))
        {
            return fatal_service_result(STATUS_INVALID_DEVICE_REQUEST);
        }
        match service_hosted_irq_lane_dma_put_sg(
            lane.projection_instance,
            lane.identity.domain_id,
            lane.identity.domain_cookie,
            command.arguments[0],
            command.arguments[1],
            command.arguments[2],
            command.arguments[3],
        ) {
            Ok(()) => service_result(STATUS_SUCCESS, None),
            Err(status) => fatal_service_result(status.raw()),
        }
    }

    unsafe fn set_event_service(
        &mut self,
        lane_index: usize,
        command: nt_hosted_runtime::HostedIrqServiceCommand,
    ) -> nt_hosted_runtime::HostedIrqArenaResult {
        let Ok(lane) = self.lane(lane_index) else {
            return fatal_service_result(STATUS_INVALID_DEVICE_REQUEST);
        };
        if command.service_id != FSD_SERVICE_KE_SET_EVENT_LABEL
            || command.target_domain_id != lane.identity.domain_id
            || command.target_domain_cookie != lane.identity.domain_cookie
            || command.authority_cookie != 0
            || command.argument_count != 1
            || command.arguments[0] == 0
            || command.arguments[1..].iter().any(|argument| *argument != 0)
            || (!self.has_dpc_dispatch_grant(lane, command.grant)
                && !lane_has_service_grant(lane, command.grant))
        {
            return fatal_service_result(STATUS_INVALID_DEVICE_REQUEST);
        }
        match service_hosted_irq_lane_set_event(
            lane.projection_instance,
            lane.identity.domain_id,
            lane.identity.domain_cookie,
            command.arguments[0],
        ) {
            Ok(previous) => service_result(STATUS_SUCCESS, Some(previous as u32 as u64)),
            Err(status) => fatal_service_result(status.raw()),
        }
    }

    /// The driver instance whose own IRQ lane requested a root service: the lane's domain and
    /// grant are the authority, never a component-supplied identity.
    unsafe fn lane_driver(
        &self,
        lane_index: usize,
        command: nt_hosted_runtime::HostedIrqServiceCommand,
        service_id: u64,
    ) -> Result<(usize, DriverInstance), nt_hosted_runtime::HostedIrqArenaResult> {
        let refused = fatal_service_result(STATUS_INVALID_DEVICE_REQUEST);
        let lane = self.lane(lane_index).map_err(|_| refused)?;
        if command.service_id != service_id
            || command.target_domain_id != lane.identity.domain_id
            || command.target_domain_cookie != lane.identity.domain_cookie
            || command.authority_cookie != 0
            || (!self.has_dpc_dispatch_grant(lane, command.grant)
                && !lane_has_service_grant(lane, command.grant)
                && !self.active_forwarded_irp_service(lane_index, command.grant))
        {
            return Err(refused);
        }
        let inst = instance(lane.projection_instance).ok_or(refused)?;
        let domain = instance_domain_identity(inst).ok_or(refused)?;
        if domain.domain_id.raw() != lane.identity.domain_id
            || domain.cookie != lane.identity.domain_cookie
        {
            return Err(refused);
        }
        Ok((lane.projection_instance, inst))
    }

    /// Nested services from a target MajorFunction carry the grant minted by its exact active
    /// root dispatch. The parked service token plus the last call frame form a service cursor;
    /// only the durable source-backed row can authenticate that cursor and grant together.
    fn active_forwarded_irp_service(
        &self,
        lane_index: usize,
        grant: nt_hosted_runtime::HostedIrqGrantIdentity,
    ) -> bool {
        let Some(state) = self.lanes.get(lane_index) else { return false; };
        let Some(service) = state.parked_services.last().copied() else { return false; };
        let Some(frame) = self.call_frames.iter().rev().find(|frame| {
            frame.target == state.lane.identity && frame.dispatch.depth == service.depth
        }) else { return false; };
        let Some(cursor) = nt_hosted_runtime::HostedIrqServiceCursor::new(
            state.lane.identity, state.transaction, frame.dispatch, service,
        ) else { return false; };
        forwarded_irps::permits_target_service(cursor, grant)
    }

    /// `HalMakeBeep` from the lane's DPC.
    unsafe fn hal_beep_service(
        &mut self,
        lane_index: usize,
        command: nt_hosted_runtime::HostedIrqServiceCommand,
    ) -> nt_hosted_runtime::HostedIrqArenaResult {
        if let Err(refused) = self.lane_driver(lane_index, command, FSD_SERVICE_HAL_BEEP_LABEL) {
            return refused;
        }
        let Ok(frequency) = u32::try_from(command.arguments[0]) else {
            return fatal_service_result(STATUS_INVALID_DEVICE_REQUEST);
        };
        let (status, beeping) = hosted_driver_hal_beep::program(frequency);
        service_result(status, Some(beeping))
    }

    /// `IoStartNextPacket` from the lane's DPC: the root dequeues, StartIo runs on the lane.
    unsafe fn start_next_packet_service(
        &mut self,
        lane_index: usize,
        command: nt_hosted_runtime::HostedIrqServiceCommand,
    ) -> nt_hosted_runtime::HostedIrqArenaResult {
        let (index, inst) = match self.lane_driver(lane_index, command, FSD_SERVICE_DEVICE_LABEL) {
            Ok(driver) => driver,
            Err(refused) => return refused,
        };
        let [device, cancelable, ..] = command.arguments;
        let (status, start_io, serial, irp) =
            hosted_start_io::start_next_packet_for(index, inst, device, cancelable != 0);
        values_result(status, &[start_io, serial, irp])
    }

    /// PsGetCurrentThreadId and the other current-identity queries from the lane's DPC or ISR.
    /// The lane runs on HOSTED_IRQ_LANE_PROCESSOR, so its current thread is that processor's
    /// idle thread in PsIdleProcess, as for an NT DPC that interrupted no other thread.
    unsafe fn current_identity_service(
        &mut self,
        lane_index: usize,
        command: nt_hosted_runtime::HostedIrqServiceCommand,
    ) -> nt_hosted_runtime::HostedIrqArenaResult {
        let (_, inst) = match self.lane_driver(
            lane_index, command, FSD_SERVICE_PS_GET_CURRENT_THREAD_ID_LABEL,
        ) {
            Ok(driver) => driver,
            Err(refused) => return refused,
        };
        match driver_ps_context::project_idle(inst, u32::from(HOSTED_IRQ_LANE_PROCESSOR)) {
            Ok((pid, tid, process, thread, teb)) => {
                let value = match command.arguments[0] {
                    1 => tid,
                    2 => pid,
                    3 => thread,
                    4 => process,
                    5 => teb,
                    // PsIdleProcess is the native kernel process, never a Wow64 process.
                    6 => 0,
                    _ => return fatal_service_result(STATUS_INVALID_DEVICE_REQUEST),
                };
                service_result(STATUS_SUCCESS, Some(value))
            }
            Err(status) => service_result(status as i32, Some(0)),
        }
    }

    /// HalGet/SetBusDataByOffset from the lane's DPC, on instance-owned storage.
    unsafe fn pci_config_service(
        &mut self,
        lane_index: usize,
        command: nt_hosted_runtime::HostedIrqServiceCommand,
    ) -> nt_hosted_runtime::HostedIrqArenaResult {
        let (index, inst) = match self.lane_driver(lane_index, command, FSD_SERVICE_PCI_CONFIG_LABEL) {
            Ok(driver) => driver,
            Err(refused) => return refused,
        };
        let [bus_slot, buffer, range, op, ..] = command.arguments;
        let (status, transferred) = pci_config_for(index, inst, None, bus_slot, buffer, range, op);
        service_result(status, Some(transferred))
    }

    /// IofCallDriver from the lane's DPC to a cross-domain DEVICE_OBJECT. The reply is the
    /// primary forward's op 1 `(status, disposition, token)`. Admission is exact; the target
    /// dispatch on its own lane is not yet served, so an admitted call is refused, untouched,
    /// with STATUS_INVALID_DEVICE_REQUEST, as for a target with no handler for its major.
    unsafe fn call_driver_service(
        &mut self,
        lane_index: usize,
        command: nt_hosted_runtime::HostedIrqServiceCommand,
    ) -> nt_hosted_runtime::HostedIrqArenaResult {
        use nt_io_manager::forward_projection::{
            HostedForwardPublicationEffect, HostedForwardPublicationOutcome,
        };
        use nt_io_manager::hosted_forward_progress::HostedForwardDispatchReply;
        let (index, inst) = match self.lane_driver(lane_index, command, FSD_SERVICE_SOURCE_IRP_LABEL) {
            Ok(driver) => driver,
            Err(refused) => return refused,
        };
        let Some(source) = hosted_forward_projection::ForwardSource::new(index, inst) else {
            return fatal_service_result(STATUS_INVALID_DEVICE_REQUEST);
        };
        let source_lane_generation = self.lanes[lane_index].lane.identity.lane_generation;
        let [device, irp, ..] = command.arguments;
        let admission = match hosted_source_irp_ledger::admit_call_driver(source, irp, device) {
            Ok(admission) => admission,
            Err(refusal) => return rejected_forward_result(refusal.status().raw()),
        };
        if admission.major != major::IRP_MJ_READ {
            return rejected_forward_result(STATUS_INVALID_DEVICE_REQUEST);
        }
        let pin = match hosted_source_irp_ledger::pin_admitted_forward(source, admission) {
            Ok(pin) => pin,
            Err(refusal) => return rejected_forward_result(refusal.status().raw()),
        };
        let captured = match hosted_read_capture::capture_admitted(source, pin, device) {
            Ok(captured) => captured,
            Err((error, pin)) => return reject_unmaterialized_source_pin(
                pin, hosted_read_capture::CapturedSourceRead::refusal_status(error)),
        };
        let mut unpublished = forwarded_irps::UnpublishedRead::new(
            captured, None, nt_types::AccessMode::KernelMode,
        );
        let reference = match unpublished.source.as_ref().unwrap().admitted_pin() {
            Ok(pin) => hosted_source_irp_ledger::duplicate_forward_requestor(pin),
            Err(error) => Err(hosted_read_capture::CapturedSourceRead::refusal_status(error)),
        };
        let (requestor, requestor_mode) = match reference {
            Ok(reference) => reference,
            Err(status) => return self.refuse_unpublished_read(
                unpublished, None, nt_status::NtStatus(status)),
        };
        unpublished.requestor = requestor;
        unpublished.requestor_mode = requestor_mode;
        let requestor_tid = unpublished.requestor.as_ref()
            .map_or(0, |reference| reference.thread_lifetime().thread_id());
        let prepared = match unpublished.source.as_ref().unwrap()
            .target_request(&(), u64::from(requestor_tid)).prepare_irq()
        {
            Ok(prepared) => prepared,
            Err(status) => {
                if status == nt_status::NtStatus::DEVICE_NOT_CONNECTED {
                    trace_irq_call_driver_not_connected(
                        b"prepare-irq", source, source_lane_generation, admission, None, None,
                    );
                }
                return self.refuse_unpublished_read(unpublished, None, status);
            }
        };
        unpublished.prepared = Some(prepared);
        unpublished.completion_store = hosted_file_dispatch::capture_exact_completion_store(
            unpublished.prepared.as_ref().unwrap().route(),
        );
        if unpublished.completion_store.is_none() {
            trace_irq_call_driver_not_connected(
                b"completion-store", source, source_lane_generation, admission, None, None,
            );
            return self.refuse_unpublished_read(
                unpublished, None, nt_status::NtStatus::DEVICE_NOT_CONNECTED);
        }
        let Some((target_index, target_inst, device_object, routine)) =
            irq_target_irp_route(unpublished.prepared.as_ref().unwrap().projection())
        else {
            return self.refuse_unpublished_read(
                unpublished, None, nt_status::NtStatus::INVALID_DEVICE_REQUEST);
        };
        let Some(target_domain) = instance_domain_identity(target_inst) else {
            return self.refuse_unpublished_read(
                unpublished, None, nt_status::NtStatus::INVALID_HANDLE);
        };
        if target_domain != admission.target_domain {
            return self.refuse_unpublished_read(
                unpublished, None, nt_status::NtStatus::INVALID_HANDLE);
        }
        let Some(target_generation) = hosted_irq_lane_generation(target_index, target_domain) else {
            trace_irq_call_driver_not_connected(
                b"target-lane", source, source_lane_generation, admission,
                Some(target_index), None,
            );
            return self.refuse_unpublished_read(
                unpublished, None, nt_status::NtStatus::DEVICE_NOT_CONNECTED);
        };
        let target_lane = match lane_view_for_domain(target_index, target_domain, target_generation) {
            Ok(lane) => lane,
            Err(status) => {
                if status == nt_status::NtStatus::DEVICE_NOT_CONNECTED {
                    trace_irq_call_driver_not_connected(
                        b"target-lane-view", source, source_lane_generation, admission,
                        Some(target_index), Some(target_generation),
                    );
                }
                return self.refuse_unpublished_read(unpublished, None, status);
            }
        };
        let target = match self.prepare_target_lane(
            target_lane, nt_hosted_runtime::HostedIrqTransactionClass::Callback,
        ) {
            Ok(target) => target,
            Err(status) => return self.refuse_unpublished_read(unpublished, None, status),
        };
        if let Some(reference) = unpublished.requestor.as_ref() {
            if let Err(status) = driver_ps_context::project_irp_referenced_caller(target_inst, reference) {
                return self.refuse_unpublished_read(
                    unpublished, Some(target), nt_status::NtStatus(status as i32));
            }
        }
        let input_len = unpublished.prepared.as_ref().unwrap().buffers().input().len();
        let output_len = unpublished.prepared.as_ref().unwrap().buffers().output().len();
        let request = match hosted_irp_dispatch_request(
            target_index, unpublished.prepared.as_ref().unwrap().projection(),
            input_len, output_len,
        ) {
            Ok(request) => request,
            Err(status) => return self.refuse_unpublished_read(unpublished, Some(target), status),
        };
        let target_transaction = self.lanes[target.lane_index].transaction;
        let input = match hosted_irq_irp_pool::TargetIrpPoolPin::allocate_zeroed(
            target_index, target_inst, target_lane.identity, input_len,
        ) {
            Ok(pin) => pin,
            Err(status) => return self.refuse_unpublished_read(unpublished, Some(target), status),
        };
        unpublished.input = Some(input);
        let output = match hosted_irq_irp_pool::TargetIrpPoolPin::allocate_zeroed(
            target_index, target_inst, target_lane.identity, output_len,
        ) {
            Ok(pin) => pin,
            Err(status) => return self.refuse_unpublished_read(unpublished, Some(target), status),
        };
        unpublished.output = Some(output);
        if let Err(status) = unpublished.input.as_ref().unwrap()
            .write(unpublished.prepared.as_ref().unwrap().buffers().input())
        {
            return self.refuse_unpublished_read(unpublished, Some(target), status);
        }
        let boundary = core::ptr::read_volatile(
            (target_inst.exec_shared_va + SH_SEH_FOREIGN_CALL2_VA) as *const u64,
        );
        let mut mapper = nt_hosted_runtime::HostedIrqRootBankMapper::new(
            &target_lane.arena().control,
            &target_lane.arena().dispatch[target.depth as usize], target.depth,
        );
        let input = unpublished.input.take().unwrap();
        let output = unpublished.output.take().unwrap();
        match nt_hosted_runtime::HostedIrqIrpBank::stage(
            &mut mapper, target_lane.identity, target_transaction, target.depth,
            request, device_object, request.file_id, requestor_tid, boundary, input, output,
        ) {
            Ok(bank) => unpublished.bank = Some(bank),
            Err((_, input, output)) => {
                unpublished.input = Some(input);
                unpublished.output = Some(output);
                return self.refuse_unpublished_read(
                    unpublished, Some(target), nt_status::NtStatus::INVALID_DEVICE_REQUEST);
            }
        }
        let prepared = unpublished.prepared.take().unwrap();
        let invocation = match io_manager_mut().begin_prepared_external_file_irp(prepared) {
            Ok(invocation) => invocation,
            Err(rejection) => {
                let (status, prepared) = rejection.into_parts();
                unpublished.prepared = Some(prepared);
                return self.refuse_unpublished_read(unpublished, Some(target), status);
            }
        };
        let owners = match unpublished.into_forwarded(
            invocation, target_index, target_inst, target_lane.identity, target_transaction,
        ) {
            Ok(owners) => owners,
            Err((unpublished, invocation)) => {
                core::mem::forget((unpublished, invocation));
                return fatal_service_result(STATUS_INVALID_DEVICE_REQUEST);
            }
        };
        let Some(source_identity) = irq_forward_source_identity(owners.source.source_identity()) else {
            owners.retain_uncertain();
            core::mem::forget(owners);
            return fatal_service_result(STATUS_INVALID_HANDLE);
        };
        let canonical_id = owners.canonical.as_ref().unwrap().irp_id().raw();
        let slot = match forwarded_irps::reserve(source_identity, canonical_id) {
            Ok(slot) => slot,
            Err(status) => return self.refuse_unpublished_begun_read(owners, target, status),
        };
        let source_lane = match self.lane(lane_index) {
            Ok(lane) => lane,
            Err(status) => return self.refuse_unpublished_begun_read(owners, target, status),
        };
        let source_irql = match source_lane.arena().control.current_irql(source_lane.identity) {
            Ok(irql) => irql,
            Err(error) => return self.refuse_unpublished_begun_read(
                owners, target, arena_status(error)),
        };
        let Some(grant) = nt_hosted_runtime::HostedIrqGrantIdentity::for_lane(
            target_lane.identity, source_identity.source_ticket_id,
        ) else {
            return self.refuse_unpublished_begun_read(
                owners, target, nt_status::NtStatus::INVALID_HANDLE);
        };
        let Some(source_service) = self.lanes[lane_index].parked_services.last().copied() else {
            return self.refuse_unpublished_begun_read(
                owners, target, nt_status::NtStatus::INVALID_DEVICE_REQUEST);
        };
        if let Err(_) = self.call_frames.try_reserve(1) {
            return self.refuse_unpublished_begun_read(
                owners, target, nt_status::NtStatus::INSUFFICIENT_RESOURCES);
        }
        let dispatch_command = nt_hosted_runtime::HostedIrqDispatchCommand {
            kind: nt_hosted_runtime::HostedIrqDispatchKind::IrpDispatch,
            work_id: canonical_id, routine, object: device_object, context: 0,
            entry_irql: source_irql, synchronize_irql: source_irql,
            grant, argument_count: 0,
            arguments: [0; nt_hosted_runtime::HOSTED_IRQ_ARENA_ARGUMENT_CAP],
        };
        let mut owners = match forwarded_irps::DurableForwardedOwners::try_new(owners) {
            Ok(owners) => owners,
            Err(owners) => return self.refuse_unpublished_begun_read(
                owners, target, nt_status::NtStatus::INSUFFICIENT_RESOURCES),
        };
        let pin = match owners.source.take_admitted_publication_pin() {
            Ok(pin) => pin,
            Err(error) => return self.refuse_unpublished_begun_read(owners.into_inner(), target,
                nt_status::NtStatus(hosted_read_capture::CapturedSourceRead::refusal_status(error))),
        };
        let publication = pin.publish(|identity| {
            if irq_forward_source_identity(identity) != Some(source_identity) {
                return HostedForwardPublicationEffect::NoEffect(nt_status::NtStatus::INVALID_HANDLE);
            }
            match target_lane.arena().dispatch[target.depth as usize].root_publish_irp(
                &target_lane.arena().control, target_lane.identity, target_transaction,
                target.depth, dispatch_command, source_identity, canonical_id, source_irql,
            ) {
                Ok(dispatch) => HostedForwardPublicationEffect::Accepted(dispatch),
                Err(error) => HostedForwardPublicationEffect::NoEffect(arena_status(error)),
            }
        });
        let dispatch_owner = match hosted_source_irp_ledger::reconcile_forward_publication(publication) {
            HostedForwardPublicationOutcome::Accepted(dispatch_owner, pin) => {
                if let Err((_, pin)) = owners.source.accept_published_pin(pin) {
                    owners.retain_uncertain();
                    core::mem::forget((owners, pin));
                    return fatal_service_result(STATUS_INVALID_HANDLE);
                }
                dispatch_owner
            }
            HostedForwardPublicationOutcome::Refused(status) => {
                if owners.source.accept_no_effect_publication().is_err() {
                    owners.retain_uncertain();
                    core::mem::forget(owners);
                    return fatal_service_result(STATUS_INVALID_HANDLE);
                }
                owners.source_released = true;
                return self.refuse_unpublished_begun_read(owners.into_inner(), target, status);
            }
            HostedForwardPublicationOutcome::Uncertain(status, pin)
            | HostedForwardPublicationOutcome::RollbackFailed(status, pin, _) => {
                owners.retain_uncertain();
                core::mem::forget((owners, pin));
                return fatal_service_result(status.raw());
            }
        };
        let dispatch = dispatch_owner.dispatch();
        if !owners.bank.bind_dispatch(dispatch) {
            owners.retain_uncertain();
            core::mem::forget(owners);
            return fatal_service_result(STATUS_INVALID_DEVICE_REQUEST);
        }
        let token = core::num::NonZeroU64::new(source_identity.source_ticket_id)
            .expect("source ticket is nonzero");
        let row = nt_hosted_runtime::HostedIrqRetainedIrp::new(dispatch_owner, token, owners);
        if let Err(row) = forwarded_irps::retain_forwarded_irp(slot, row) {
            row.owners().retain_uncertain();
            core::mem::forget(row);
            return fatal_service_result(STATUS_INVALID_DEVICE_REQUEST);
        }
        let frame = match self.push_call_frame(lane_index, source_service, target.lane_index, dispatch) {
            Ok(frame) => frame,
            Err(status) => {
                self.quarantine_forwarded_irp(slot);
                return fatal_service_result(status.raw());
            }
        };
        let result = self.drive_dispatch(target.lane_index, dispatch);
        if matches!(&result, Ok(HostedIrqDispatchDrive::Parked)) {
            // The already-published forwarded owner and call frame remain in the session.
            return fatal_service_result(STATUS_POSSIBLE_DEADLOCK);
        }
        let popped = self.pop_call_frame(frame);
        if result.is_err() || popped.is_err() {
            self.quarantine_forwarded_irp(slot);
            return fatal_service_result(result.err().or_else(|| popped.err())
                .unwrap_or(nt_status::NtStatus::INVALID_DEVICE_REQUEST).raw());
        }
        if let Err(status) = self.finish_target_lane(target) {
            self.quarantine_forwarded_irp(slot);
            return fatal_service_result(status.raw());
        }
        let reply = nt_hosted_runtime::HostedIrqIrpTargetReply::decode(match result.unwrap() {
            HostedIrqDispatchDrive::Complete(result) => result,
            HostedIrqDispatchDrive::Parked => return fatal_service_result(STATUS_POSSIBLE_DEADLOCK),
        });
        let Some(mut row) = forwarded_irps::take(slot) else {
            return fatal_service_result(STATUS_INVALID_HANDLE);
        };
        let source = row.dispatch().source();
        match reply {
            nt_hosted_runtime::HostedIrqIrpTargetReply::NoEntry { status } => {
                if !row.observe_target_no_entry(dispatch)
                    || row.owners_mut().rollback_published_no_entry(
                        dispatch, nt_status::NtStatus(status)).is_err()
                {
                    row.retain_uncertain();
                    row.owners().retain_uncertain();
                    if let Err(row) = forwarded_irps::restore(slot, row) { core::mem::forget(row); }
                    return fatal_service_result(STATUS_INVALID_DEVICE_REQUEST);
                }
                match forwarded_irps::retire_no_entry(slot, row) {
                    Ok(_owners) => rejected_forward_result(status),
                    Err(row) => {
                        if let Err(row) = forwarded_irps::restore(slot, row) { core::mem::forget(row); }
                        fatal_service_result(STATUS_INVALID_DEVICE_REQUEST)
                    }
                }
            }
            nt_hosted_runtime::HostedIrqIrpTargetReply::EnteredTerminal { status, information } => {
                if !row.observe_target_terminal(dispatch)
                    || row.owners_mut().settle_inline_read(status as u32, information).is_err()
                    || !row.publish_source_terminal(source)
                {
                    row.retain_uncertain();
                    row.owners().retain_uncertain();
                    if let Err(row) = forwarded_irps::restore(slot, row) { core::mem::forget(row); }
                    return fatal_service_result(STATUS_INVALID_DEVICE_REQUEST);
                }
                if let Err(row) = forwarded_irps::restore(slot, row) {
                    core::mem::forget(row);
                    return fatal_service_result(STATUS_INVALID_DEVICE_REQUEST);
                }
                let (status, disposition) = HostedForwardDispatchReply::InlineTerminal(status)
                    .words().expect("typed terminal is not STATUS_PENDING");
                values_result(status, &[disposition, token.get()])
            }
            nt_hosted_runtime::HostedIrqIrpTargetReply::EnteredPending => {
                if !row.observe_target_pending(dispatch)
                    || row.owners_mut().settle_pending_read().is_err()
                {
                    row.retain_uncertain();
                    row.owners().retain_uncertain();
                    if let Err(row) = forwarded_irps::restore(slot, row) { core::mem::forget(row); }
                    return fatal_service_result(STATUS_INVALID_DEVICE_REQUEST);
                }
                if let Err(row) = forwarded_irps::restore(slot, row) {
                    core::mem::forget(row);
                    return fatal_service_result(STATUS_INVALID_DEVICE_REQUEST);
                }
                let (status, disposition) = HostedForwardDispatchReply::Pending
                    .words().expect("typed pending has a reply");
                values_result(status, &[disposition, token.get()])
            }
            nt_hosted_runtime::HostedIrqIrpTargetReply::Uncertain => {
                row.retain_uncertain();
                row.owners().retain_uncertain();
                if let Err(row) = forwarded_irps::restore(slot, row) { core::mem::forget(row); }
                fatal_service_result(STATUS_INVALID_DEVICE_REQUEST)
            }
        }
    }

    /// The source lane's exact accepted token is a notification of its local completion phase.
    /// A raw IRP address alone cannot release the target: the physical source identity, target
    /// terminal, source publication and retained token must all agree with one root row.
    unsafe fn acknowledge_forwarded_irp_service(
        &mut self,
        lane_index: usize,
        command: nt_hosted_runtime::HostedIrqServiceCommand,
    ) -> nt_hosted_runtime::HostedIrqArenaResult {
        let (index, _) = match self.lane_driver(
            lane_index, command, FSD_SERVICE_SOURCE_IRP_LABEL,
        ) {
            Ok(driver) => driver,
            Err(refused) => return refused,
        };
        let lane = match self.lane(lane_index) {
            Ok(lane) => lane,
            Err(status) => return fatal_service_result(status.raw()),
        };
        let [irp, token, phase, ..] = command.arguments;
        let Some(slot) = forwarded_irps::source_row_index(lane.identity, irp, token) else {
            return fatal_service_result(STATUS_INVALID_HANDLE);
        };
        let Some(mut row) = forwarded_irps::take(slot) else {
            return if forwarded_irps::in_flight(slot) {
                service_result(nt_status::NtStatus::DEVICE_BUSY.raw(), None)
            } else { fatal_service_result(STATUS_INVALID_HANDLE) };
        };
        let source = row.dispatch().source();
        let owners = row.owners_mut();
        let exact = irq_forward_source_identity(owners.source.source_identity()) == Some(source)
            && owners.source.validate_source().is_ok()
            && owners.source.source_identity().allocation().owner
                == nt_io_manager::source_irp_ledger::SourceIrpOwner::HostedDriver(index)
            && (phase != 2 || owners.source.completion_finished());
        let acknowledged = exact && u8::try_from(phase).is_ok_and(|phase| {
            row.acknowledge_source(source, token, phase)
        });
        if !acknowledged {
            if let Err(row) = forwarded_irps::restore(slot, row) { core::mem::forget(row); }
            return fatal_service_result(STATUS_INVALID_HANDLE);
        }
        if phase != 2 {
            if let Err(row) = forwarded_irps::restore(slot, row) { core::mem::forget(row);
                return fatal_service_result(STATUS_INVALID_HANDLE); }
            return service_result(STATUS_SUCCESS, None);
        }
        if let Err(status) = row.owners_mut().retire_after_ack() {
            row.retain_uncertain();
            row.owners_mut().retain_uncertain();
            if let Err(row) = forwarded_irps::restore(slot, row) { core::mem::forget(row); }
            return fatal_service_result(status.raw());
        }
        match forwarded_irps::retire(slot, row) {
            Ok(_owners) => service_result(STATUS_SUCCESS, None),
            Err(row) => {
                if let Err(row) = forwarded_irps::restore(slot, row) { core::mem::forget(row); }
                fatal_service_result(STATUS_INVALID_HANDLE)
            }
        }
    }

    /// Bind the worker's newly built IRP only against the active root-published target dispatch.
    /// The command's three words are claims; the row's lane, parent token, canonical IRP and
    /// retained requestor are authority. No primary pump transfer is consulted on this path.
    unsafe fn bind_projected_irp_service(
        &mut self,
        cursor: nt_hosted_runtime::HostedIrqServiceCursor,
        lane_index: usize,
        command: nt_hosted_runtime::HostedIrqServiceCommand,
    ) -> nt_hosted_runtime::HostedIrqArenaResult {
        let lane = match self.lane(lane_index) {
            Ok(lane) => lane,
            Err(status) => return fatal_service_result(status.raw()),
        };
        // A projected IRP's grant belongs to this root-published dispatch, rather than the
        // connection/DPC grants admitted by lane_driver. The exact cursor and durable row are
        // checked before the worker's three physical packet claims can have any effect.
        if cursor.lane() != lane.identity
            || cursor.transaction() != self.lanes[lane_index].transaction
            || command.kind != nt_hosted_runtime::HostedIrqServiceKind::BindProjectedIrp
            || command.service_id != FSD_SERVICE_SOURCE_IRP_LABEL
            || command.target_domain_id != lane.identity.domain_id
            || command.target_domain_cookie != lane.identity.domain_cookie
            || command.authority_cookie != 0
        {
            return fatal_service_result(STATUS_INVALID_HANDLE);
        }
        let Some(slot) = forwarded_irps::target_row_index(cursor) else {
            return fatal_service_result(STATUS_INVALID_HANDLE);
        };
        let index = lane.projection_instance;
        let Some(inst) = instance(index) else {
            return fatal_service_result(STATUS_INVALID_HANDLE);
        };
        let Some(mut row) = forwarded_irps::take(slot) else {
            return if forwarded_irps::in_flight(slot) {
                service_result(nt_status::NtStatus::DEVICE_BUSY.raw(), None)
            } else { fatal_service_result(STATUS_INVALID_HANDLE) };
        };
        let [node, canonical_irp_id, raw_irp, ..] = command.arguments;
        let owners = row.owners();
        let exact_target = row.dispatch().grant() == command.grant
            && owners.target_instance_index == index
            && owners.target_instance.pml4 == inst.pml4
            && owners.target_instance.exec_pool_va == inst.exec_pool_va
            && instance_domain_identity(inst) == instance_domain_identity(owners.target_instance)
            && row.dispatch().canonical_irp_id() == canonical_irp_id;
        let physical = exact_target && hosted_source_irp_ledger::precheck_projected_irq(
            index, inst, node, canonical_irp_id, raw_irp,
        );
        let grant = if physical {
            row.dispatch_mut().bind_validated_packet(cursor,
                [node, canonical_irp_id, raw_irp])
        } else { None };
        let authorized = grant.is_some_and(|grant| grant.matches(cursor, command));
        let result = if authorized {
            hosted_source_irp_ledger::register_projected_irq(
                index, inst, node, canonical_irp_id, raw_irp,
                row.owners().requestor.as_ref(), row.owners().requestor_mode,
            )
        } else {
            (STATUS_INVALID_HANDLE, 0, 0)
        };
        if result.0 == STATUS_SUCCESS && !row.dispatch_mut().record_projected_packet(
            cursor, [node, canonical_irp_id, raw_irp], result.1, result.2,
        ) {
            row.retain_uncertain();
            row.owners().retain_uncertain();
            if let Err(row) = forwarded_irps::restore(slot, row) { core::mem::forget(row); }
            return fatal_service_result(STATUS_INVALID_HANDLE);
        }
        if let Err(row) = forwarded_irps::restore(slot, row) {
            core::mem::forget(row);
            return fatal_service_result(STATUS_INVALID_HANDLE);
        }
        if result.0 == STATUS_SUCCESS {
            values_result(result.0, &[result.1, result.2])
        } else {
            service_result(result.0, None)
        }
    }

    /// Graph control for the exact root-retained target dispatch. Worker words are
    /// claims; the active parent cursor and retained row supply authority.
    unsafe fn projected_irp_graph_control_service(
        &mut self,
        cursor: nt_hosted_runtime::HostedIrqServiceCursor,
        lane_index: usize,
        command: nt_hosted_runtime::HostedIrqServiceCommand,
    ) -> nt_hosted_runtime::HostedIrqArenaResult {
        let lane = match self.lane(lane_index) {
            Ok(lane) => lane,
            Err(status) => return fatal_service_result(status.raw()),
        };
        if cursor.lane() != lane.identity
            || cursor.transaction() != self.lanes[lane_index].transaction
            || command.kind != nt_hosted_runtime::HostedIrqServiceKind::ProjectedIrpGraphControl
            || command.service_id != FSD_SERVICE_SOURCE_IRP_LABEL
            || command.target_domain_id != lane.identity.domain_id
            || command.target_domain_cookie != lane.identity.domain_cookie
            || command.authority_cookie != 0
            || command.argument_count != 4
            || command.arguments[4..].iter().any(|word| *word != 0)
        {
            return fatal_service_result(STATUS_INVALID_HANDLE);
        }
        let Some(slot) = forwarded_irps::target_row_index(cursor) else {
            return fatal_service_result(STATUS_INVALID_HANDLE);
        };
        let index = lane.projection_instance;
        let Some(inst) = instance(index) else {
            return fatal_service_result(STATUS_INVALID_HANDLE);
        };
        let Some(row) = forwarded_irps::take(slot) else {
            return if forwarded_irps::in_flight(slot) {
                service_result(nt_status::NtStatus::DEVICE_BUSY.raw(), None)
            } else { fatal_service_result(STATUS_INVALID_HANDLE) };
        };
        let [op, first, second, third, ..] = command.arguments;
        let owners = row.owners();
        let exact_target = row.permits_service(cursor, command.grant)
            && owners.target_instance_index == index
            && owners.target_instance.pml4 == inst.pml4
            && owners.target_instance.exec_pool_va == inst.exec_pool_va
            && instance_domain_identity(inst) == instance_domain_identity(owners.target_instance);
        let authorized = exact_target && if op == 11 {
            row.dispatch().permits_projected_pin_query(cursor, command.grant,
                [first, second, third])
        } else {
            row.dispatch().permits_projected_graph_release(cursor, command.grant,
                first, second)
        };
        let result = if authorized {
            hosted_source_irp_ledger::projected_graph_control_irq(
                index, inst, op, first, second, third)
        } else {
            (STATUS_INVALID_HANDLE, 0, 0)
        };
        if let Err(row) = forwarded_irps::restore(slot, row) {
            core::mem::forget(row);
            return fatal_service_result(STATUS_INVALID_HANDLE);
        }
        if authorized {
            values_result(result.0, &[result.1, result.2])
        } else {
            fatal_service_result(STATUS_INVALID_HANDLE)
        }
    }

    /// IoAllocateIrp from the lane's DPC: register its pool packet in the source IRP ledger.
    unsafe fn allocate_irp_service(
        &mut self,
        lane_index: usize,
        command: nt_hosted_runtime::HostedIrqServiceCommand,
    ) -> nt_hosted_runtime::HostedIrqArenaResult {
        let (index, inst) = match self.lane_driver(lane_index, command, FSD_SERVICE_SOURCE_IRP_LABEL) {
            Ok(driver) => driver,
            Err(refused) => return refused,
        };
        let [irp, bytes, stack_count, ..] = command.arguments;
        let (status, ticket, generation) =
            hosted_source_irp_ledger::register_for(index, inst, irp, bytes, stack_count);
        values_result(status, &[ticket, generation])
    }

    /// Query a DPC's registered source IRP through the same retained requestor owner as the
    /// primary service. No lane-local IRP or ETHREAD address supplies authority.
    unsafe fn requestor_process_service(
        &mut self,
        lane_index: usize,
        command: nt_hosted_runtime::HostedIrqServiceCommand,
    ) -> nt_hosted_runtime::HostedIrqArenaResult {
        let (index, inst) = match self.lane_driver(lane_index, command, FSD_SERVICE_SOURCE_IRP_LABEL) {
            Ok(driver) => driver,
            Err(refused) => return refused,
        };
        let (status, process) = hosted_source_irp_ledger::query_checked_requestor_process(
            index, inst, command.arguments[0], command.arguments[1],
        );
        if status != STATUS_SUCCESS { return fatal_service_result(status); }
        values_result(status, &[process])
    }

    /// ObfDereferenceObject from the lane's DPC: drop one reference; final deletion is deferred
    /// to a PASSIVE_LEVEL root worker (see `hosted_lane_dereference`).
    unsafe fn deferred_dereference_service(
        &mut self,
        lane_index: usize,
        service: nt_hosted_runtime::HostedIrqArenaToken,
        command: nt_hosted_runtime::HostedIrqServiceCommand,
    ) -> nt_hosted_runtime::HostedIrqArenaResult {
        let [object, kind, ..] = command.arguments;
        let Some(kind) = nt_hosted_runtime::HostedDereferenceObjectKind::from_raw(kind) else {
            return fatal_service_result(STATUS_INVALID_DEVICE_REQUEST);
        };
        let (index, inst) =
            match self.lane_driver(lane_index, command, hosted_lane_dereference::service_id(kind)) {
                Ok(driver) => driver,
                Err(refused) => return refused,
            };
        let Ok(lane) = self.lane(lane_index) else {
            return fatal_service_result(STATUS_INVALID_DEVICE_REQUEST);
        };
        let (status, count) =
            hosted_lane_dereference::dereference_for(index, inst, lane.identity, service, object, kind);
        values_result(status, &[count])
    }

    /// IoWMIWriteEvent from the lane's DPC.
    unsafe fn wmi_write_event_service(
        &mut self,
        lane_index: usize,
        command: nt_hosted_runtime::HostedIrqServiceCommand,
    ) -> nt_hosted_runtime::HostedIrqArenaResult {
        let (_, inst) = match self.lane_driver(lane_index, command, hosted_driver_wmi::LABEL) {
            Ok(driver) => driver,
            Err(refused) => return refused,
        };
        service_result(hosted_wmi_event::write_event_for(inst, command.arguments[0]), None)
    }

    /// KePulseEvent or KeReleaseSemaphore (Wait == FALSE) from the lane's DPC.
    unsafe fn dispatcher_signal_service(
        &mut self,
        lane_index: usize,
        command: nt_hosted_runtime::HostedIrqServiceCommand,
        service_id: u64,
    ) -> nt_hosted_runtime::HostedIrqArenaResult {
        let (index, inst) = match self.lane_driver(lane_index, command, service_id) {
            Ok(driver) => driver,
            Err(refused) => return refused,
        };
        let arguments = [command.arguments[0], command.arguments[1]];
        match service_hosted_irq_lane_dispatcher_signal(index, inst, command.kind, arguments) {
            Ok(previous) => service_result(STATUS_SUCCESS, Some(previous as u32 as u64)),
            Err(status) => service_result(status, Some(0)),
        }
    }

    unsafe fn start_next_packet_returned_service(
        &mut self,
        lane_index: usize,
        command: nt_hosted_runtime::HostedIrqServiceCommand,
    ) -> nt_hosted_runtime::HostedIrqArenaResult {
        let (index, inst) = match self.lane_driver(lane_index, command, FSD_SERVICE_DEVICE_LABEL) {
            Ok(driver) => driver,
            Err(refused) => return refused,
        };
        let [serial, irp, device, ..] = command.arguments;
        let (status, ..) =
            hosted_start_io::start_next_packet_returned_for(index, inst, serial, irp, device);
        values_result(status, &[])
    }

    unsafe fn begin_local_irp_completion_service(
        &mut self,
        lane_index: usize,
        command: nt_hosted_runtime::HostedIrqServiceCommand,
    ) -> nt_hosted_runtime::HostedIrqArenaResult {
        let Ok(lane) = self.lane(lane_index) else {
            return fatal_service_result(STATUS_INVALID_DEVICE_REQUEST);
        };
        if command.service_id != FSD_SERVICE_SOURCE_IRP_LABEL
            || command.target_domain_id != lane.identity.domain_id
            || command.target_domain_cookie != lane.identity.domain_cookie
            || command.authority_cookie != 0
            || command.argument_count != 1
            || command.arguments[0] == 0
            || command.arguments[1..].iter().any(|argument| *argument != 0)
            || (!self.has_dpc_dispatch_grant(lane, command.grant)
                && !lane_has_service_grant(lane, command.grant))
        {
            return fatal_service_result(STATUS_INVALID_DEVICE_REQUEST);
        }
        let (status, limit, _generation) = hosted_source_irp_ledger::begin_irq_local_completion(
            lane.projection_instance,
            lane.identity.domain_id,
            lane.identity.domain_cookie,
            command.arguments[0],
        );
        if status == STATUS_SUCCESS || status == nt_status::NtStatus::OBJECT_NAME_NOT_FOUND.raw() {
            service_result(status, Some(limit))
        } else {
            fatal_service_result(status)
        }
    }

    unsafe fn finish_local_irp_completion_service(
        &mut self,
        lane_index: usize,
        command: nt_hosted_runtime::HostedIrqServiceCommand,
    ) -> nt_hosted_runtime::HostedIrqArenaResult {
        let Ok(lane) = self.lane(lane_index) else {
            return fatal_service_result(STATUS_INVALID_DEVICE_REQUEST);
        };
        if command.service_id != FSD_SERVICE_SOURCE_IRP_LABEL
            || command.target_domain_id != lane.identity.domain_id
            || command.target_domain_cookie != lane.identity.domain_cookie
            || command.authority_cookie != 0
            || command.argument_count != 1
            || command.arguments[0] == 0
            || command.arguments[1..].iter().any(|argument| *argument != 0)
            || (!self.has_dpc_dispatch_grant(lane, command.grant)
                && !lane_has_service_grant(lane, command.grant))
        {
            return fatal_service_result(STATUS_INVALID_DEVICE_REQUEST);
        }
        let (status, _, _) = hosted_source_irp_ledger::finish_irq_local_completion(
            lane.projection_instance,
            lane.identity.domain_id,
            lane.identity.domain_cookie,
            command.arguments[0],
        );
        if status == STATUS_SUCCESS || status == nt_status::NtStatus::OBJECT_NAME_NOT_FOUND.raw() {
            service_result(status, None)
        } else {
            fatal_service_result(status)
        }
    }

    unsafe fn free_completed_system_buffer_service(
        &mut self,
        lane_index: usize,
        command: nt_hosted_runtime::HostedIrqServiceCommand,
    ) -> nt_hosted_runtime::HostedIrqArenaResult {
        let Ok(lane) = self.lane(lane_index) else {
            return fatal_service_result(STATUS_INVALID_DEVICE_REQUEST);
        };
        if command.service_id != FSD_SERVICE_SOURCE_IRP_LABEL
            || command.target_domain_id != lane.identity.domain_id
            || command.target_domain_cookie != lane.identity.domain_cookie
            || command.authority_cookie != 0
            || command.argument_count != 3
            || command.arguments[..3].iter().any(|argument| *argument == 0)
            || command.arguments[3..].iter().any(|argument| *argument != 0)
            || (!self.has_dpc_dispatch_grant(lane, command.grant)
                && !lane_has_service_grant(lane, command.grant))
        {
            return fatal_service_result(STATUS_INVALID_DEVICE_REQUEST);
        }
        let (status, _, _) = hosted_source_irp_ledger::free_irq_completed_system_buffer(
            lane.projection_instance,
            lane.identity.domain_id,
            lane.identity.domain_cookie,
            command.arguments[0],
            command.arguments[1],
            command.arguments[2],
        );
        if status == STATUS_SUCCESS {
            service_result(status, None)
        } else {
            fatal_service_result(status)
        }
    }

    unsafe fn timer_service(
        &mut self,
        lane_index: usize,
        command: nt_hosted_runtime::HostedIrqServiceCommand,
    ) -> nt_hosted_runtime::HostedIrqArenaResult {
        let Ok(lane) = self.lane(lane_index) else {
            return fatal_service_result(STATUS_INVALID_DEVICE_REQUEST);
        };
        let (service_id, argument_count) = match command.kind {
            nt_hosted_runtime::HostedIrqServiceKind::TimerCancel =>
                (FSD_SERVICE_KE_CANCEL_TIMER_LABEL, 1),
            nt_hosted_runtime::HostedIrqServiceKind::TimerSet =>
                (FSD_SERVICE_KE_SET_TIMER_LABEL, 4),
            _ => return fatal_service_result(STATUS_INVALID_DEVICE_REQUEST),
        };
        if command.service_id != service_id
            || command.target_domain_id != lane.identity.domain_id
            || command.target_domain_cookie != lane.identity.domain_cookie
            || command.authority_cookie != 0
            || command.argument_count != argument_count
            || command.arguments[0] == 0
            || (argument_count == 1 && command.arguments[1..].iter().any(|arg| *arg != 0))
            || (argument_count == 4 && (command.arguments[2] > u32::MAX as u64
                || command.arguments[4..].iter().any(|arg| *arg != 0)))
        {
            return fatal_service_result(STATUS_INVALID_DEVICE_REQUEST);
        }
        let root_dpc_grant = self.has_dpc_dispatch_grant(lane, command.grant);
        if !root_dpc_grant && !lane_has_service_grant(lane, command.grant) {
            return fatal_service_result(STATUS_INVALID_DEVICE_REQUEST);
        }
        let previous = service_hosted_irq_lane_timer(
            lane.projection_instance,
            lane.identity.domain_id,
            lane.identity.domain_cookie,
            command.kind,
            command.arguments[0],
            command.arguments[1] as i64,
            command.arguments[2] as u32,
            command.arguments[3],
        );
        match previous {
            Ok(previous) => service_result(STATUS_SUCCESS, Some(previous as u64)),
            Err(status) => fatal_service_result(status.raw()),
        }
    }

    unsafe fn pool_retirement_service(
        &mut self,
        lane_index: usize,
        command: nt_hosted_runtime::HostedIrqServiceCommand,
    ) -> nt_hosted_runtime::HostedIrqArenaResult {
        let Ok(lane) = self.lane(lane_index) else {
            return fatal_service_result(STATUS_INVALID_DEVICE_REQUEST);
        };
        let root_dpc_grant = self
            .dpc_grant
            .is_some_and(|(identity, grant)| identity == lane.identity && grant == command.grant);
        if !root_dpc_grant && !lane_has_service_grant(lane, command.grant) {
            return fatal_service_result(STATUS_INVALID_DEVICE_REQUEST);
        }
        let Ok(current_irql) = lane.arena().control.current_irql(lane.identity) else {
            return fatal_service_result(STATUS_INVALID_DEVICE_REQUEST);
        };
        let Some((operation, address)) = command.pool_retirement_arguments(
            lane.identity,
            command.grant,
            FSD_SERVICE_SOURCE_IRP_LABEL,
            current_irql,
        ) else {
            return fatal_service_result(STATUS_INVALID_DEVICE_REQUEST);
        };
        let status = service_hosted_irq_lane_pool_retirement(
            lane.projection_instance,
            lane.identity.domain_id,
            lane.identity.domain_cookie,
            operation,
            address,
        );
        service_result(status, None)
    }

    unsafe fn mmio_request_service(
        &mut self,
        lane_index: usize,
        command: nt_hosted_runtime::HostedIrqServiceCommand,
    ) -> nt_hosted_runtime::HostedIrqArenaResult {
        let Ok(lane) = self.lane(lane_index) else {
            return fatal_service_result(STATUS_INVALID_DEVICE_REQUEST);
        };
        if command.service_id != FSD_SERVICE_MMIO_REQUEST_LABEL
            || command.target_domain_id != lane.identity.domain_id
            || command.target_domain_cookie != lane.identity.domain_cookie
            || command.argument_count != 4
        {
            return fatal_service_result(STATUS_INVALID_DEVICE_REQUEST);
        }
        let root_dpc_grant = self.dpc_grant.is_some_and(|(identity, grant)| {
            identity == lane.identity && grant == command.grant
        });
        let binding = if root_dpc_grant {
            self.dpc_resource.and_then(|resource| {
                hosted_dpc_binding_for_resource(resource, lane.projection_instance)
            })
        } else if lane_has_connection_grant(lane, command.grant) {
            connection_for_service(lane, command)
                .ok()
                .map(|connection| connection.binding)
        } else {
            // A provider dependency grant has no authority over a particular MMIO device.
            None
        };
        let Some(binding) = binding else {
            return fatal_service_result(STATUS_INVALID_DEVICE_REQUEST);
        };
        let (status, value) = hosted_mmio_broker::request_for_binding(
            binding,
            command.arguments[0],
            command.arguments[1],
            command.arguments[2],
            command.arguments[3],
        );
        service_result(status, (status == STATUS_SUCCESS && command.arguments[0] == 1)
            .then_some(value))
    }

    unsafe fn execute_service(
        &mut self,
        lane_index: usize,
        service: nt_hosted_runtime::HostedIrqArenaToken,
        command: nt_hosted_runtime::HostedIrqServiceCommand,
    ) -> nt_hosted_runtime::HostedIrqArenaResult {
        match command.kind {
            nt_hosted_runtime::HostedIrqServiceKind::AcquireActualLock
            | nt_hosted_runtime::HostedIrqServiceKind::ReleaseActualLock => {
                self.actual_lock_service(lane_index, command)
            }
            nt_hosted_runtime::HostedIrqServiceKind::QueueDpc => {
                self.queue_dpc_service(lane_index, command)
            }
            nt_hosted_runtime::HostedIrqServiceKind::RemoveDpc => {
                self.remove_dpc_service(lane_index, command)
            }
            nt_hosted_runtime::HostedIrqServiceKind::Mdl => self.mdl_service(lane_index, command),
            nt_hosted_runtime::HostedIrqServiceKind::TimerCancel
            | nt_hosted_runtime::HostedIrqServiceKind::TimerSet => {
                self.timer_service(lane_index, command)
            }
            nt_hosted_runtime::HostedIrqServiceKind::PoolRetirement => {
                self.pool_retirement_service(lane_index, command)
            }
            // The full source cursor and physical Reply are required for an import.
            nt_hosted_runtime::HostedIrqServiceKind::ProviderImport =>
                fatal_service_result(STATUS_INVALID_DEVICE_REQUEST),
            nt_hosted_runtime::HostedIrqServiceKind::ProviderCallbackRequest => {
                self.provider_callback_service(lane_index, service, command)
            }
            nt_hosted_runtime::HostedIrqServiceKind::DmaFreeMapping => {
                self.dma_free_mapping_service(lane_index, command)
            }
            nt_hosted_runtime::HostedIrqServiceKind::DmaQuerySg => {
                self.dma_query_sg_service(lane_index, command)
            }
            nt_hosted_runtime::HostedIrqServiceKind::DmaPutSg => {
                self.dma_put_sg_service(lane_index, command)
            }
            nt_hosted_runtime::HostedIrqServiceKind::DmaMapping => {
                self.dma_mapping_service(lane_index, command)
            }
            // A gate wait is handled before the common terminal service path.
            nt_hosted_runtime::HostedIrqServiceKind::DmaGateWait => {
                fatal_service_result(STATUS_INVALID_DEVICE_REQUEST)
            }
            nt_hosted_runtime::HostedIrqServiceKind::SetEvent => {
                self.set_event_service(lane_index, command)
            }
            nt_hosted_runtime::HostedIrqServiceKind::HalMakeBeep => {
                self.hal_beep_service(lane_index, command)
            }
            nt_hosted_runtime::HostedIrqServiceKind::StartNextPacket => {
                self.start_next_packet_service(lane_index, command)
            }
            nt_hosted_runtime::HostedIrqServiceKind::StartNextPacketReturned => {
                self.start_next_packet_returned_service(lane_index, command)
            }
            nt_hosted_runtime::HostedIrqServiceKind::AllocateIrp => {
                self.allocate_irp_service(lane_index, command)
            }
            nt_hosted_runtime::HostedIrqServiceKind::QueryIrpRequestorProcess => {
                self.requestor_process_service(lane_index, command)
            }
            nt_hosted_runtime::HostedIrqServiceKind::DeferredDereference => {
                self.deferred_dereference_service(lane_index, service, command)
            }
            nt_hosted_runtime::HostedIrqServiceKind::PciConfig => {
                self.pci_config_service(lane_index, command)
            }
            nt_hosted_runtime::HostedIrqServiceKind::MmioRequest => {
                self.mmio_request_service(lane_index, command)
            }
            nt_hosted_runtime::HostedIrqServiceKind::CurrentIdentity => {
                self.current_identity_service(lane_index, command)
            }
            nt_hosted_runtime::HostedIrqServiceKind::WmiWriteEvent => {
                self.wmi_write_event_service(lane_index, command)
            }
            nt_hosted_runtime::HostedIrqServiceKind::PulseEvent => {
                self.dispatcher_signal_service(lane_index, command, FSD_SERVICE_KE_PULSE_EVENT_LABEL)
            }
            nt_hosted_runtime::HostedIrqServiceKind::ReleaseSemaphore => self.dispatcher_signal_service(
                lane_index, command, FSD_SERVICE_KE_RELEASE_SEMAPHORE_LABEL,
            ),
            nt_hosted_runtime::HostedIrqServiceKind::BeginLocalIrpCompletion => {
                self.begin_local_irp_completion_service(lane_index, command)
            }
            nt_hosted_runtime::HostedIrqServiceKind::FinishLocalIrpCompletion => {
                self.finish_local_irp_completion_service(lane_index, command)
            }
            nt_hosted_runtime::HostedIrqServiceKind::FreeCompletedSystemBuffer => {
                self.free_completed_system_buffer_service(lane_index, command)
            }
            nt_hosted_runtime::HostedIrqServiceKind::ClassServiceRequest => {
                fatal_service_result(STATUS_INVALID_DEVICE_REQUEST)
            }
            nt_hosted_runtime::HostedIrqServiceKind::CallDriver => {
                self.call_driver_service(lane_index, command)
            }
            nt_hosted_runtime::HostedIrqServiceKind::CallDriverAcknowledge => {
                self.acknowledge_forwarded_irp_service(lane_index, command)
            }
            // The caller must pass the exact service cursor from `continue_service_step`.
            nt_hosted_runtime::HostedIrqServiceKind::BindProjectedIrp
            | nt_hosted_runtime::HostedIrqServiceKind::ProjectedIrpGraphControl => {
                fatal_service_result(STATUS_INVALID_DEVICE_REQUEST)
            }
        }
    }

    unsafe fn service_and_resume(
        &mut self,
        lane_index: usize,
        parent: nt_hosted_runtime::HostedIrqArenaToken,
        service: nt_hosted_runtime::HostedIrqArenaToken,
    ) -> Result<HostedIrqServiceDrive, nt_status::NtStatus> {
        use crate::spawn_hosts::shared_ingress::owner::runtime::{self, PhysicalSourceKind};
        let lane = self.lane(lane_index)?;
        let transaction = self
            .lanes
            .get(lane_index)
            .map(|state| state.transaction)
            .ok_or(nt_status::NtStatus::INVALID_DEVICE_REQUEST)?;
        let Some(cursor) = nt_hosted_runtime::HostedIrqServiceCursor::new(
            lane.identity, transaction, parent, service,
        ) else {
            self.record_fault(
                lane_index,
                service,
                nt_hosted_runtime::HostedIrqFaultKind::Protocol,
                0x5352_5644,
                0,
                0,
                parent.transport_words(),
            );
            return Err(nt_status::NtStatus::INVALID_DEVICE_REQUEST);
        };
        let route = lane.channel.ingress_route.ok_or(nt_status::NtStatus::INVALID_DEVICE_REQUEST)?;
        let reply = lane.channel.reply_cap;
        let source = runtime::physical_source(route)
            .map_err(|_| nt_status::NtStatus::INVALID_DEVICE_REQUEST)?;
        if route.badge() != lane.badge || route.endpoint() != lane.channel.fault_ep
            || reply == 0 || runtime::current_reply(route).ok() != Some(reply)
            || source.kind != PhysicalSourceKind::Interrupt(cursor.lane())
            || source.tcb != lane.channel.tcb || source.pml4 != lane.channel.pml4
        {
            return Err(nt_status::NtStatus::INVALID_DEVICE_REQUEST);
        }
        self.lanes
            .get_mut(lane_index)
            .ok_or(nt_status::NtStatus::INVALID_DEVICE_REQUEST)?
            .parked_services
            .try_reserve(1)
            .map_err(|_| nt_status::NtStatus::INSUFFICIENT_RESOURCES)?;
        let arena = lane.arena();
        let command = arena.service[service.depth as usize]
            .root_begin(&arena.control, lane.identity, service)
            .map_err(arena_status)?;
        self.lanes[lane_index].parked_services.push(service);
        let step = HostedIrqServiceStep { lane_index, cursor, route, reply, command };
        let retained = matches!(command.kind,
            nt_hosted_runtime::HostedIrqServiceKind::DmaGateWait
                | nt_hosted_runtime::HostedIrqServiceKind::ClassServiceRequest)
            .then(|| step.clone());
        match self.continue_service_step(step) {
            Err(status) => {
                if let Some(retained) = retained {
                    // An error quarantines the session. Keep the exact witness even when
                    // completion or Reply may already have had an effect; never retry it.
                    if retained.command.kind == nt_hosted_runtime::HostedIrqServiceKind::DmaGateWait {
                        self.dma_gate_wait = Some(retained);
                    } else {
                        self.deferred_class_step = Some(retained);
                    }
                }
                Err(status)
            }
            result => result,
        }
    }

    /// Revalidate the saved service's physical route and running command without
    /// consuming its token or moving any ownership. The caller supplies the current lane.
    unsafe fn service_step_owned(
        &self,
        step: &HostedIrqServiceStep,
        lane: HostedIrqLaneView,
        current: Option<HostedIrqLaneView>,
    ) -> bool {
        use crate::spawn_hosts::shared_ingress::owner::runtime::{self, PhysicalDomain, PhysicalSourceKind};
        let service = step.cursor.service();
        let command = step.command;
        let identity = step.cursor.lane();
        let domain = HostedDomainIdentity {
            domain_id: nt_io_manager::HostedDomainId(identity.domain_id),
            cookie: identity.domain_cookie,
        };
        self.lanes.get(step.lane_index).is_some_and(|state| {
                state.transaction == step.cursor.transaction()
                    && state.parked_services.last() == Some(&service)
            })
            && current.is_some_and(|live| {
                live.identity == identity && live.arena_va == lane.arena_va
                    && live.channel.tcb == lane.channel.tcb
                    && live.channel.pml4 == lane.channel.pml4
                    && live.channel.ingress_route == Some(step.route)
                    && live.channel.reply_cap == step.reply
                    && live.badge == lane.badge
            })
            && lane.identity == identity
            && lane.channel.ingress_route == Some(step.route)
            && lane.channel.reply_cap == step.reply
            && step.route.badge() == lane.badge
            && step.route.endpoint() == lane.channel.fault_ep
            && runtime::current_reply(step.route).ok() == Some(step.reply)
            && runtime::physical_source(step.route).is_ok_and(|source| {
                source.kind == PhysicalSourceKind::Interrupt(identity)
                    && source.domain == PhysicalDomain::Hosted(domain)
                    && source.tcb == lane.channel.tcb
                    && source.pml4 == lane.channel.pml4
            })
            && (!matches!(command.kind,
                nt_hosted_runtime::HostedIrqServiceKind::ClassServiceRequest
                    | nt_hosted_runtime::HostedIrqServiceKind::DmaGateWait
                    | nt_hosted_runtime::HostedIrqServiceKind::ProviderImport)
                || lane.arena().service[service.depth as usize]
                    .root_running_command(&lane.arena().control, identity, service)
                    == Ok(command))
    }

    unsafe fn continue_service_step(
        &mut self,
        step: HostedIrqServiceStep,
    ) -> Result<HostedIrqServiceDrive, nt_status::NtStatus> {
        let lane = self.lane(step.lane_index)?;
        let service = step.cursor.service();
        let command = step.command;
        let identity = step.cursor.lane();
        let domain = HostedDomainIdentity {
            domain_id: nt_io_manager::HostedDomainId(identity.domain_id),
            cookie: identity.domain_cookie,
        };
        let current = lane_view_for_domain(lane.projection_instance, domain,
            identity.lane_generation).ok();
        let owned = self.service_step_owned(&step, lane, current);
        if !owned {
            if current.is_some_and(|live| live.arena_va == lane.arena_va) {
                self.record_fault(step.lane_index, service,
                    nt_hosted_runtime::HostedIrqFaultKind::Protocol,
                    0x5352_4f57, 0, 0, step.cursor.parent().transport_words());
            } else if let Some(row) = hosted_irq_lanes_mut().iter_mut()
                .find(|row| row.identity == identity)
            {
                row.state = HostedIrqLaneState::Quarantined;
            }
            return Err(nt_status::NtStatus::INVALID_DEVICE_REQUEST);
        }
        if command.kind == nt_hosted_runtime::HostedIrqServiceKind::DmaGateWait {
            if command.service_id != FSD_SERVICE_DMA_ADAPTER_LABEL
                || command.target_domain_id != identity.domain_id
                || command.target_domain_cookie != identity.domain_cookie
                || !self.dma_service_owner_admitted(&step)
            {
                return Err(nt_status::NtStatus::INVALID_DEVICE_REQUEST);
            }
            // A release can precede the root's receipt of this service. Its epoch is a hint,
            // never effect authority: the resumed worker still retries the gate CAS. Keep the
            // exact begun service and physical Reply if the holder has not released yet.
            if !HOSTED_DMA_ALLOCATION_GATE.release_observed_since(command.arguments[3]) {
                HOSTED_DMA_GATE_WAIT_NO_RELEASE_CHECKS.fetch_add(1, Ordering::Relaxed);
                self.dma_gate_wait = Some(step);
                return Ok(HostedIrqServiceDrive::Parked);
            }
        }
        let result = match command.kind {
            nt_hosted_runtime::HostedIrqServiceKind::ProviderImport =>
                match self.provider_import_service(step.clone())? {
                    IrqProviderImportProgress::Completed(result) => result,
                    IrqProviderImportProgress::Entered(result) =>
                        return self.complete_service_step(step, result, true),
                    IrqProviderImportProgress::Parked => return Ok(HostedIrqServiceDrive::Parked),
                },
            nt_hosted_runtime::HostedIrqServiceKind::DmaGateWait =>
                service_result(STATUS_SUCCESS, None),
            nt_hosted_runtime::HostedIrqServiceKind::BindProjectedIrp =>
                self.bind_projected_irp_service(step.cursor, step.lane_index, command),
            nt_hosted_runtime::HostedIrqServiceKind::ProjectedIrpGraphControl =>
                self.projected_irp_graph_control_service(step.cursor, step.lane_index, command),
            nt_hosted_runtime::HostedIrqServiceKind::ClassServiceRequest =>
                match self.class_callback_service(step.lane_index, service, command) {
                    ClassServiceOutcome::Completed(result) => result,
                    ClassServiceOutcome::NoEffectBusy => {
                        self.deferred_class_step = Some(step);
                        return Ok(HostedIrqServiceDrive::Parked);
                    }
                },
            _ => self.execute_service(step.lane_index, service, command),
        };
        self.complete_service_step(step, result, false)
    }

    unsafe fn complete_service_step(
        &mut self, step: HostedIrqServiceStep,
        result: nt_hosted_runtime::HostedIrqArenaResult,
        entered_import: bool,
    ) -> Result<HostedIrqServiceDrive, nt_status::NtStatus> {
        let command = step.command;
        let service = step.cursor.service();
        let lane = self.lane(step.lane_index)?;
        let arena = lane.arena();
        if self.dma_gate_wait.is_some() || self.deferred_class_step.is_some() {
            // A nested dispatch parked while this outer service was executing. Neither arena
            // service may complete. Retain the whole session until its caller can quarantine it.
            return Ok(HostedIrqServiceDrive::Parked);
        }
        if self.lanes[step.lane_index].parked_services.last() != Some(&service) {
            self.record_fault(
                step.lane_index,
                service,
                nt_hosted_runtime::HostedIrqFaultKind::Protocol,
                0x5352_4c46,
                0,
                0,
                step.cursor.parent().transport_words(),
            );
            return Err(nt_status::NtStatus::INVALID_DEVICE_REQUEST);
        }
        if result.faulted {
            trace_hosted_irq_service_failure(lane, command, result.status);
            self.record_fault(
                step.lane_index,
                service,
                nt_hosted_runtime::HostedIrqFaultKind::ServiceFault,
                result.status as u32 as u64,
                0,
                command.service_id,
                command.arguments[..4].try_into().unwrap_or([0; 4]),
            );
        }
        if result.status == STATUS_SUCCESS
            && command.kind == nt_hosted_runtime::HostedIrqServiceKind::ClassServiceRequest
            && !self.class_acks.iter().any(|receipt| {
                receipt.lane == lane.identity && receipt.token == service
            })
        {
            return Err(nt_status::NtStatus::INVALID_DEVICE_REQUEST);
        }
        if let Err(error) = arena.service[service.depth as usize]
            .root_complete(&arena.control, lane.identity, service, result)
        {
            if let Some(index) = self.class_acks.iter().position(|receipt| {
                receipt.lane == lane.identity && receipt.token == service
            }) {
                self.quarantine_class_ack(index);
            }
            return Err(arena_status(error));
        }
        if self.lanes[step.lane_index].parked_services.pop() != Some(service) {
            return Err(nt_status::NtStatus::INVALID_DEVICE_REQUEST);
        }
        let exchange = self.exchange(step.lane_index, service);
        if self.wall.is_some() {
            return exchange.map(HostedIrqServiceDrive::Message);
        }
        if command.kind == nt_hosted_runtime::HostedIrqServiceKind::DeferredDereference {
            // Only the worker's acknowledgement of this exact service releases a deferred final
            // dereference to its PASSIVE_LEVEL drain; an uncertain exchange parks it for good.
            let acknowledged = exchange.is_ok()
                && arena.service[service.depth as usize]
                    .root_acknowledged(lane.identity, service)
                    == Ok(true);
            hosted_driver_event_reference::observe_lane_acknowledgement(
                lane.identity,
                service,
                acknowledged,
            );
        }
        if let Some(index) = self.class_acks.iter().position(|receipt| {
            receipt.lane == lane.identity && receipt.token == service
        }) {
            if exchange.is_err() || self.retire_class_ack(index, lane).is_err() {
                if let Some(index) = self.class_acks.iter().position(|receipt| {
                    receipt.lane == lane.identity && receipt.token == service
                }) {
                    self.quarantine_class_ack(index);
                }
                return Err(nt_status::NtStatus::INVALID_DEVICE_REQUEST);
            }
        }
        let message = exchange?;
        if entered_import {
            self.acknowledge_provider_import(&step, lane, result)?;
        }
        if command.kind == nt_hosted_runtime::HostedIrqServiceKind::DmaGateWait {
            if arena.service[service.depth as usize].root_acknowledged(lane.identity, service)
                != Ok(true)
            {
                return Err(nt_status::NtStatus::INVALID_DEVICE_REQUEST);
            }
            HOSTED_DMA_GATE_WAIT_SERVICE_COMPLETED.fetch_add(1, Ordering::Relaxed);
        }
        Ok(HostedIrqServiceDrive::Message(message))
    }

    unsafe fn drive_dispatch(
        &mut self,
        lane_index: usize,
        dispatch: nt_hosted_runtime::HostedIrqArenaToken,
    ) -> Result<HostedIrqDispatchDrive, nt_status::NtStatus> {
        let lane = self.lane(lane_index)?;
        let message = self.exchange(lane_index, dispatch)?;
        self.continue_dispatch(lane_index, dispatch, lane, message)
    }

    unsafe fn continue_dispatch(
        &mut self,
        lane_index: usize,
        dispatch: nt_hosted_runtime::HostedIrqArenaToken,
        lane: HostedIrqLaneView,
        mut message: crate::spawn_hosts::HostedIrqExchangeMessage,
    ) -> Result<HostedIrqDispatchDrive, nt_status::NtStatus> {
        loop {
            let token = match message {
                crate::spawn_hosts::HostedIrqExchangeMessage::Token(token) => token,
                crate::spawn_hosts::HostedIrqExchangeMessage::Ready
                | crate::spawn_hosts::HostedIrqExchangeMessage::Wall => {
                    self.record_fault(
                        lane_index,
                        dispatch,
                        nt_hosted_runtime::HostedIrqFaultKind::Protocol,
                        0x4452_5645,
                        0,
                        0,
                        [0; 4],
                    );
                    return Err(nt_status::NtStatus::INVALID_DEVICE_REQUEST);
                }
            };
            if token == dispatch {
                let arena = lane.arena();
                let result = arena.dispatch[dispatch.depth as usize]
                    .root_completion(lane.identity, dispatch)
                    .map_err(arena_status)?;
                arena.dispatch[dispatch.depth as usize]
                    .root_acknowledge(&arena.control, lane.identity, dispatch)
                    .map_err(arena_status)?;
                return Ok(HostedIrqDispatchDrive::Complete(result));
            }
            if token.direction != nt_hosted_runtime::HostedIrqLaneDirection::Service {
                self.record_fault(
                    lane_index,
                    token,
                    nt_hosted_runtime::HostedIrqFaultKind::Protocol,
                    0x4453_544b,
                    0,
                    0,
                    dispatch.transport_words(),
                );
                return Err(nt_status::NtStatus::INVALID_DEVICE_REQUEST);
            }
            match self.service_and_resume(lane_index, dispatch, token)? {
                HostedIrqServiceDrive::Message(next) => message = next,
                HostedIrqServiceDrive::Parked => return Ok(HostedIrqDispatchDrive::Parked),
            }
        }
    }

    unsafe fn release_service_locks(&mut self) -> Result<(), nt_status::NtStatus> {
        while let Some(lease) = self.service_locks.last().copied() {
            release_hosted_irq_actual_lock_lease(lease)?;
            self.service_locks.pop();
        }
        Ok(())
    }
}

fn trace_irq_contention(
    reason: &[u8],
    connection: HostedIrqConnection,
    lane: HostedIrqLaneView,
    holder: Option<InterruptActualLockLease>,
    arena: Option<nt_hosted_runtime::HostedIrqContentionSnapshot>,
) {
    static TRACE_COUNT: AtomicU64 = AtomicU64::new(0);
    if TRACE_COUNT.fetch_add(1, Ordering::Relaxed) >= 16 { return; }
    print_str(b"[hosted-irq-contention] reason=");
    print_str(reason);
    print_str(b" interrupt/connection/vector=");
    print_u64(connection.route.tokens.interrupt_id);
    print_str(b"/");
    print_u64(connection.rundown.identity().connection_id);
    print_str(b"/");
    print_u64(connection.route.tokens.vector as u64);
    print_str(b" lane=");
    print_u64(lane.identity.domain_id);
    print_str(b"/");
    print_u64(lane.identity.domain_cookie);
    print_str(b"/");
    print_u64(lane.identity.lane_generation);
    print_str(b" lock=");
    print_hex64(connection.actual_lock.lock_token);
    print_str(b"/");
    print_u64(connection.actual_lock.generation);
    print_str(if reason == b"arena-transaction" {
        b" attempt-lock="
    } else {
        b" held-lock="
    });
    if let Some(holder) = holder {
        print_u64(holder.owner.owner_domain);
        print_str(b"/");
        print_u64(holder.owner.owner_cookie);
        print_str(b"/");
        print_u64(holder.owner.connection_id);
        print_str(b"/");
        print_u64(holder.owner.grant_generation);
        print_str(b"/");
        print_u64(holder.sequence);
    } else {
        print_str(b"none");
    }
    print_str(b" active-arena=");
    if let Some(arena) = arena {
        print_u64(arena.active_raw);
        print_str(b"/");
        print_u64(arena.class_raw as u64);
        print_str(b"/");
        print_u64(arena.current_irql as u64);
        print_str(b" masks=");
        print_hex(arena.dispatch_mask);
        print_str(b"/");
        print_hex(arena.service_mask);
        print_str(b"/");
        print_hex(arena.dispatch_running_mask);
        print_str(b"/");
        print_hex(arena.service_running_mask);
    } else {
        print_str(b"unavailable");
    }
    print_str(b"\n");
}

pub(super) unsafe fn dispatch_interrupt(
    connection: HostedIrqConnection,
) -> Result<HostedIrqRootDispatchOutcome, nt_status::NtStatus> {
    validate_hosted_irq_actual_lock(connection)?;
    let lane = lane_view(connection)?;
    let _durable = crate::allocator::enter_durable();
    if !reserve_quarantined_session() {
        return Ok(HostedIrqRootDispatchOutcome::DeferredBusy);
    }
    let mut lanes = Vec::new();
    lanes
        .try_reserve_exact(1)
        .map_err(|_| nt_status::NtStatus::INSUFFICIENT_RESOURCES)?;
    let outer_lock = match hosted_irq_actual_locks_mut()
        .acquire(connection.actual_lock, connection.rundown.identity())
    {
        Ok(lease) => lease,
        Err(InterruptActualLockError::Busy) => {
            let holder = hosted_irq_actual_locks_mut()
                .held_lease(connection.actual_lock).ok().flatten();
            let arena = lane.arena().control
                .root_contention_snapshot(lane.identity).ok();
            trace_irq_contention(b"actual-lock", connection, lane, holder, arena);
            return Ok(HostedIrqRootDispatchOutcome::DeferredBusy)
        }
        Err(error) => return Err(hosted_irq_actual_lock_status(error)),
    };
    let arena = lane.arena();
    let transaction = match arena.control.root_begin_transaction(
        lane.identity,
        nt_hosted_runtime::HostedIrqTransactionClass::Interrupt,
    ) {
        Ok(transaction) => transaction,
        Err(nt_hosted_runtime::HostedIrqArenaError::Busy) => {
            // The lease is this attempt's lock, not the competing arena owner.
            let holder = Some(outer_lock);
            let snapshot = arena.control.root_contention_snapshot(lane.identity).ok();
            release_hosted_irq_actual_lock_lease(outer_lock)?;
            trace_irq_contention(b"arena-transaction", connection, lane, holder, snapshot);
            return Ok(HostedIrqRootDispatchOutcome::DeferredBusy);
        }
        Err(error) => {
            release_hosted_irq_actual_lock_lease(outer_lock)?;
            return Err(arena_status(error));
        }
    };
    let command = nt_hosted_runtime::HostedIrqDispatchCommand {
        kind: nt_hosted_runtime::HostedIrqDispatchKind::InterruptService,
        work_id: connection.route.tokens.interrupt_id,
        routine: connection.route.tokens.service_routine_token,
        object: connection.interrupt_object,
        context: connection.route.tokens.service_context_token,
        entry_irql: connection.route.tokens.irql,
        synchronize_irql: connection.route.tokens.synchronize_irql,
        grant: connection.grant,
        argument_count: 0,
        arguments: [0; nt_hosted_runtime::HOSTED_IRQ_ARENA_ARGUMENT_CAP],
    };
    let dispatch = match arena.dispatch[0].root_publish(
        &arena.control,
        lane.identity,
        transaction,
        0,
        command,
    ) {
        Ok(token) => token,
        Err(error) => {
            let _ = arena.control.root_finish_transaction(lane.identity, transaction);
            release_hosted_irq_actual_lock_lease(outer_lock)?;
            return Err(arena_status(error));
        }
    };
    lanes.push(HostedIrqActiveLane {
        lane,
        transaction,
        owns_transaction: false,
        bank: None,
        parked_services: Vec::new(),
    });
    let mut session = HostedIrqRootSession {
        lanes,
        call_frames: Vec::new(),
        pending_imports: Vec::new(),
        outer_lock: Some(outer_lock),
        dpc_grant: None,
        dpc_resource: None,
        service_locks: Vec::new(),
        class_acks: Vec::new(),
        dma_gate_wait: None,
        deferred_class_step: None,
        wall: None,
    };
    let result = session.drive_dispatch(0, dispatch);
    if session.wall.is_some() {
        retain_quarantined_session(session, None);
        return Ok(HostedIrqRootDispatchOutcome::Quarantined);
    }
    if matches!(&result, Ok(HostedIrqDispatchDrive::Parked)) {
        if session.deferred_class_step.is_some()
            || !session.dma_gate_wait.as_ref().is_some_and(|step| {
                step.command.kind == nt_hosted_runtime::HostedIrqServiceKind::DmaGateWait
                    && session.parked_dma_step_matches(dispatch, step)
            })
        {
            session.record_fault(0, dispatch,
                nt_hosted_runtime::HostedIrqFaultKind::Protocol,
                0x444d_4157, 0, 0, [0; 4]);
            retain_quarantined_session(session, None);
            return Ok(HostedIrqRootDispatchOutcome::Quarantined);
        }
        return Ok(HostedIrqRootDispatchOutcome::Parked(HostedIrqParkedSession {
            session, dispatch, connection,
        }));
    }
    if session.dma_gate_wait.is_some() || session.deferred_class_step.is_some() {
        retain_quarantined_session(session, None);
        return Ok(HostedIrqRootDispatchOutcome::Quarantined);
    }
    let result = match result {
        Ok(HostedIrqDispatchDrive::Complete(result)) => Ok(result),
        Ok(HostedIrqDispatchDrive::Parked) => Err(nt_status::NtStatus::INVALID_DEVICE_REQUEST),
        Err(status) => Err(status),
    };
    finish_interrupt_dispatch(session, connection, dispatch, result)
}

unsafe fn finish_interrupt_dispatch(
    mut session: HostedIrqRootSession,
    connection: HostedIrqConnection,
    dispatch: nt_hosted_runtime::HostedIrqArenaToken,
    result: Result<nt_hosted_runtime::HostedIrqArenaResult, nt_status::NtStatus>,
) -> Result<HostedIrqRootDispatchOutcome, nt_status::NtStatus> {
    let Some(state) = session.lanes.first() else {
        retain_quarantined_session(session, None);
        return Ok(HostedIrqRootDispatchOutcome::Quarantined);
    };
    let lane = state.lane;
    let transaction = state.transaction;
    let arena = lane.arena();
    let dispatch_faulted = result
        .as_ref()
        .is_ok_and(|result| result.faulted || result.status != STATUS_SUCCESS);
    if dispatch_faulted {
        let status = result.as_ref().map(|result| result.status).unwrap_or(0);
        session.record_fault(
            0,
            dispatch,
            nt_hosted_runtime::HostedIrqFaultKind::WorkerFault,
            status as u32 as u64,
            0,
            connection.route.tokens.service_routine_token,
            [connection.interrupt_object, connection.grant.grant_id, 0, 0],
        );
    }
    let leaked_service_lock = !session.service_locks.is_empty();
    let leaked_recursive_state = !session.call_frames.is_empty() || session.lanes.len() != 1
        || !session.pending_imports.is_empty()
        || session.deferred_class_step.is_some() || session.dma_gate_wait.is_some()
        || session.lanes.iter().any(|lane| !lane.parked_services.is_empty());
    let leaked_class_callback = session.quarantine_unacknowledged_class_callbacks();
    if leaked_service_lock {
        session.record_fault(
            0,
            dispatch,
            nt_hosted_runtime::HostedIrqFaultKind::ServiceFault,
            0x4c4b_4c4b,
            0,
            0,
            [0; 4],
        );
    }
    if leaked_recursive_state {
        session.record_fault(
            0,
            dispatch,
            nt_hosted_runtime::HostedIrqFaultKind::ServiceFault,
            0x4341_4c4c,
            0,
            0,
            [
                session.call_frames.len() as u64,
                session.lanes.len() as u64,
                0,
                0,
            ],
        );
    }
    let result = match result {
        Ok(result) => result,
        Err(status) => {
            retain_quarantined_session(session, None);
            return Err(status);
        }
    };
    if leaked_service_lock || leaked_recursive_state || leaked_class_callback || dispatch_faulted {
        retain_quarantined_session(session, None);
        return Err(nt_status::NtStatus::UNSUCCESSFUL);
    }
    if let Err(status) = session.release_service_locks() {
        retain_quarantined_session(session, None);
        return Err(status);
    }
    if let Err(error) = arena.control.root_finish_transaction(lane.identity, transaction) {
        let status = arena_status(error);
        retain_quarantined_session(session, None);
        return Err(status);
    }
    if let Some(lease) = session.outer_lock {
        if let Err(status) = release_hosted_irq_actual_lock_lease(lease) {
            retain_quarantined_session(session, None);
            return Err(status);
        }
        session.outer_lock = None;
    }
    Ok(HostedIrqRootDispatchOutcome::Completed(result))
}

impl HostedIrqParkedSession {
    /// Every physical lane in this retained native transaction remains owned by the session.
    pub(super) fn references_lane(&self, identity: nt_hosted_runtime::HostedIrqLaneIdentity) -> bool {
        self.session.lanes.iter().any(|lane| lane.lane.identity == identity)
    }

    pub(super) fn connection(&self) -> HostedIrqConnection { self.connection }

    pub(super) unsafe fn quarantine(mut self) {
        self.session.record_fault(0, self.dispatch,
            nt_hosted_runtime::HostedIrqFaultKind::Protocol,
            0x444d_4151, 0, 0, [0; 4]);
        retain_quarantined_session(self.session, None);
    }

    pub(super) fn key(&self) -> Option<HostedIrqGateWaitKey> {
        let step = self.session.dma_gate_wait.as_ref()?;
        Some(HostedIrqGateWaitKey {
            cursor: step.cursor,
            route: step.route,
            reply: step.reply,
        })
    }

    pub(super) fn release_observed(&self) -> Option<bool> {
        let step = self.session.dma_gate_wait.as_ref()?;
        Some(HOSTED_DMA_ALLOCATION_GATE.release_observed_since(step.command.arguments[3]))
    }

    /// Consume one exact wake attempt. A still-held gate returns this same move-only owner;
    /// neither the arena service nor its physical Reply is completed in that case.
    pub(super) unsafe fn resume(mut self) -> Result<HostedIrqRootDispatchOutcome, nt_status::NtStatus> {
        let owned = self.session.deferred_class_step.is_none()
            && self.session.dma_gate_wait.as_ref().is_some_and(|step| {
                step.command.kind == nt_hosted_runtime::HostedIrqServiceKind::DmaGateWait
                    && self.session.parked_dma_step_matches(self.dispatch, step)
            });
        if !owned {
            retain_quarantined_session(self.session, None);
            return Ok(HostedIrqRootDispatchOutcome::Quarantined);
        }
        let result = self.session.resume_parked_service(self.dispatch);
        if self.session.wall.is_some() || result.is_err() {
            retain_quarantined_session(self.session, None);
            return Ok(HostedIrqRootDispatchOutcome::Quarantined);
        }
        match result.unwrap() {
            HostedIrqDispatchDrive::Parked
                if self.session.deferred_class_step.is_none()
                    && self.session.dma_gate_wait.as_ref().is_some_and(|step| {
                        step.command.kind == nt_hosted_runtime::HostedIrqServiceKind::DmaGateWait
                            && self.session.parked_dma_step_matches(self.dispatch, step)
                    }) =>
            {
                Ok(HostedIrqRootDispatchOutcome::Parked(self))
            }
            HostedIrqDispatchDrive::Complete(result)
                if self.session.dma_gate_wait.is_none() && self.session.deferred_class_step.is_none() =>
            {
                finish_interrupt_dispatch(self.session, self.connection, self.dispatch, Ok(result))
            }
            _ => {
                retain_quarantined_session(self.session, None);
                Ok(HostedIrqRootDispatchOutcome::Quarantined)
            }
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum HostedDpcRootDispatchOutcome {
    Completed,
    DeferredBusy,
    Parked,
}

static HOSTED_DPC_FAILURE_TRACE_COUNT: AtomicU64 = AtomicU64::new(0);
static HOSTED_IRQ_SERVICE_FAILURE_TRACE_COUNT: AtomicU64 = AtomicU64::new(0);
fn trace_hosted_irq_service_failure(
    lane: HostedIrqLaneView,
    command: nt_hosted_runtime::HostedIrqServiceCommand,
    status: i32,
) {
    if HOSTED_IRQ_SERVICE_FAILURE_TRACE_COUNT.fetch_add(1, Ordering::Relaxed) >= 32 {
        return;
    }
    print_str(b"[hosted-irq-service-failure] source=");
    print_u64(lane.identity.domain_id);
    print_str(b"/");
    print_u64(lane.identity.domain_cookie);
    print_str(b"/");
    print_u64(lane.identity.lane_generation);
    print_str(b" kind=");
    print_u64(command.kind as u32 as u64);
    print_str(b" service=0x");
    print_hex64(command.service_id);
    print_str(b" target=");
    print_u64(command.target_domain_id);
    print_str(b"/");
    print_u64(command.target_domain_cookie);
    print_str(b" authority=");
    print_u64(command.authority_cookie);
    print_str(b" grant=");
    print_u64(command.grant.owner_domain_id);
    print_str(b"/");
    print_u64(command.grant.owner_domain_cookie);
    print_str(b"/");
    print_u64(command.grant.grant_id);
    print_str(b"/");
    print_u64(command.grant.grant_generation);
    print_str(b" status=0x");
    print_hex(status as u32);
    print_str(b" refused-at/lease-check=");
    print_u64(LAST_REFUSAL_LINES[0].load(Ordering::Relaxed));
    print_str(b"/");
    print_u64(LAST_REFUSAL_LINES[1].load(Ordering::Relaxed));
    print_str(b"\n");
}

fn trace_hosted_dpc_owner_failure_stage(
    owner: HostedDpcOwner,
    stage: &[u8],
    status: nt_status::NtStatus,
) {
    if HOSTED_DPC_FAILURE_TRACE_COUNT.fetch_add(1, Ordering::Relaxed) >= 32 {
        return;
    }
    print_str(b"[hosted-dpc-failure] domain=");
    print_u64(owner.domain_id);
    print_str(b" cookie=");
    print_u64(owner.domain_cookie);
    print_str(b" lane-generation=");
    print_u64(owner.lane_generation);
    print_str(b" stage=");
    print_str(stage);
    print_str(b" status=0x");
    print_hex(status.raw() as u32);
    print_str(b"\n");
}

fn trace_hosted_dpc_failure_stage(
    lane: HostedIrqLaneView,
    activation: HostedDpcActivation,
    stage: &[u8],
    status: nt_status::NtStatus,
) {
    if HOSTED_DPC_FAILURE_TRACE_COUNT.fetch_add(1, Ordering::Relaxed) >= 32 {
        return;
    }
    print_str(b"[hosted-dpc-failure] domain=");
    print_u64(lane.identity.domain_id);
    print_str(b" cookie=");
    print_u64(lane.identity.domain_cookie);
    print_str(b" lane-generation=");
    print_u64(lane.identity.lane_generation);
    print_str(b" dpc=0x");
    print_hex64(activation.identity.dpc_token);
    print_str(b" generation=");
    print_u64(activation.identity.generation);
    print_str(b" sequence=");
    print_u64(activation.sequence);
    print_str(b" routine=0x");
    print_hex64(activation.routine);
    print_str(b" stage=");
    print_str(stage);
    print_str(b" status=0x");
    print_hex(status.raw() as u32);
    print_str(b"\n");
}

unsafe fn lane_view_for_dpc_owner(
    owner: HostedDpcOwner,
) -> Result<HostedIrqLaneView, nt_status::NtStatus> {
    let (projection_instance, domain) = hosted_irq_lanes()
        .and_then(|lanes| {
            lanes.iter().find(|lane| {
                lane.identity.domain_id == owner.domain_id
                    && lane.identity.domain_cookie == owner.domain_cookie
                    && lane.identity.lane_generation == owner.lane_generation
                    && lane.state == HostedIrqLaneState::Ready
            })
        })
        .map(|lane| (lane.projection_instance, lane.domain))
        .ok_or(nt_status::NtStatus::DEVICE_NOT_CONNECTED)?;
    lane_view_for_domain(projection_instance, domain, owner.lane_generation)
}

unsafe fn abort_dpc_before_dispatch(
    lane: HostedIrqLaneView,
    transaction: nt_hosted_runtime::HostedIrqTransaction,
    activation: HostedDpcActivation,
    exec_dpc: u64,
) -> Result<(), nt_status::NtStatus> {
    write_unaligned((exec_dpc + KDPC_QUEUED_OFFSET) as *mut u8, 1);
    abort_dpc_transaction(lane, transaction, activation)
}

unsafe fn abort_dpc_transaction(
    lane: HostedIrqLaneView,
    transaction: nt_hosted_runtime::HostedIrqTransaction,
    activation: HostedDpcActivation,
) -> Result<(), nt_status::NtStatus> {
    let abort = hosted_dpcs_mut()
        .abort(activation)
        .map_err(hosted_dpc_status);
    let finish = lane
        .arena()
        .control
        .root_finish_transaction(lane.identity, transaction)
        .map_err(arena_status);
    abort.and(finish)
}

unsafe fn class_service_physical_owner(
    step: &HostedIrqServiceStep,
    activation: HostedDpcActivation,
) -> Option<ClassServicePhysicalOwner> {
    let source = step.cursor.lane();
    let source_domain = HostedDomainIdentity {
        domain_id: nt_io_manager::HostedDomainId(source.domain_id),
        cookie: source.domain_cookie,
    };
    let original = step.route;
    let source_index = hosted_irq_lanes()?.iter()
        .find(|row| row.identity == source)?.projection_instance;
    let live = lane_view_for_domain(source_index, source_domain, source.lane_generation).ok()?;
    if live.identity != source || live.channel.ingress_route != Some(original)
        || live.channel.reply_cap != step.reply
        || activation.identity.owner.domain_id != source.domain_id
        || activation.identity.owner.domain_cookie != source.domain_cookie
        || activation.identity.owner.lane_generation != source.lane_generation
    {
        return None;
    }
    let class_domain = HostedDomainIdentity {
        domain_id: nt_io_manager::HostedDomainId(step.command.target_domain_id),
        cookie: step.command.target_domain_cookie,
    };
    let (port_instance, class_instance, class_lane) =
        hosted_class_callback_thunk::published_irq_class_lane(
        step.command.service_id, source_domain, class_domain,
    )?;
    if port_instance != live.projection_instance {
        return None;
    }
    Some(ClassServicePhysicalOwner {
        route: live.channel.ingress_route?,
        reply: live.channel.reply_cap,
        activation,
        port_instance,
        class_instance,
        class_lane,
    })
}

unsafe fn dispatch_next_dpc(
    owner: HostedDpcOwner,
) -> Result<HostedDpcRootDispatchOutcome, nt_status::NtStatus> {
    let lane = match lane_view_for_dpc_owner(owner) {
        Ok(lane) => lane,
        Err(status) => {
            trace_hosted_dpc_owner_failure_stage(owner, b"lane", status);
            return Err(status);
        }
    };
    let _durable = crate::allocator::enter_durable();
    if !reserve_quarantined_session() || !reserve_retained_class_dpc()
        || !reserve_active_dma_gate_dpc()
    {
        return Ok(HostedDpcRootDispatchOutcome::DeferredBusy);
    }
    let mut lanes = Vec::new();
    lanes
        .try_reserve_exact(1)
        .map_err(|_| nt_status::NtStatus::INSUFFICIENT_RESOURCES)?;
    // The DPC stays queued while a stopped holder owns its instance's pool: at DISPATCH_LEVEL
    // the lane's allocator could otherwise only wait on a thread that cannot run.
    if instance(lane.projection_instance)
        .is_some_and(|inst| !super::hosted_instance_pool_quiescent(inst.exec_pool_va))
    {
        return Ok(HostedDpcRootDispatchOutcome::DeferredBusy);
    }
    // Nor over a lane holding the device-reply lock across a root Call: the DPC's own device
    // services would wait on it. The holder's release wakes root for the next pass (#420).
    if instance(lane.projection_instance)
        .is_some_and(|inst| !super::hosted_device_reply_dpc_may_start(inst.exec_pool_va))
    {
        return Ok(HostedDpcRootDispatchOutcome::DeferredBusy);
    }
    // The domain is one processor: no DPC starts while one of its lanes is stopped at
    // DISPATCH_LEVEL holding a spin lock across a root call (#423).
    if !super::hosted_domain_dpc_may_start(owner.domain_id, owner.domain_cookie) {
        return Ok(HostedDpcRootDispatchOutcome::DeferredBusy);
    }
    let arena = lane.arena();
    let transaction = match arena.control.root_begin_transaction(
        lane.identity,
        nt_hosted_runtime::HostedIrqTransactionClass::Dpc,
    ) {
        Ok(transaction) => transaction,
        Err(nt_hosted_runtime::HostedIrqArenaError::Busy) => {
            super::trace_connect_dpc_probe(13, owner.domain_id,
                owner.domain_cookie, owner.lane_generation);
            if let Ok(snapshot) = arena.control.root_contention_snapshot(lane.identity) {
                super::trace_connect_dpc_probe(14, snapshot.active_raw,
                    u64::from(snapshot.class_raw), u64::from(snapshot.current_irql));
                super::trace_connect_dpc_probe(15, u64::from(snapshot.dispatch_mask),
                    u64::from(snapshot.service_mask),
                    u64::from(snapshot.dispatch_running_mask));
            }
            return Ok(HostedDpcRootDispatchOutcome::DeferredBusy)
        }
        Err(error) => {
            let status = arena_status(error);
            trace_hosted_dpc_owner_failure_stage(owner, b"transaction", status);
            return Err(status);
        }
    };
    let activation = match hosted_dpcs_mut().begin_next(owner) {
        Ok(Some(activation)) => activation,
        Ok(None) => {
            if let Err(error) = arena
                .control
                .root_finish_transaction(lane.identity, transaction)
            {
                let status = arena_status(error);
                trace_hosted_dpc_owner_failure_stage(owner, b"empty-finish", status);
                return Err(status);
            }
            return Ok(HostedDpcRootDispatchOutcome::Completed);
        }
        Err(error) => {
            let status = hosted_dpc_status(error);
            trace_hosted_dpc_owner_failure_stage(owner, b"activation", status);
            arena
                .control
                .root_finish_transaction(lane.identity, transaction)
                .map_err(arena_status)?;
            return Err(status);
        }
    };
    super::hosted_dpc_transition_trace::record(
        7, Some(owner), activation.identity.dpc_token, activation.identity.generation,
        activation.sequence, STATUS_SUCCESS, 0, 0,
    );
    let inst = match instance(lane.projection_instance) {
        Some(inst) => inst,
        None => {
            trace_hosted_dpc_failure_stage(
                lane,
                activation,
                b"instance",
                nt_status::NtStatus::DEVICE_NOT_CONNECTED,
            );
            abort_dpc_transaction(lane, transaction, activation)?;
            return Err(nt_status::NtStatus::DEVICE_NOT_CONNECTED);
        }
    };
    if let Err(status) = prepare_hosted_dpc_resource_projection(
        activation.resource, lane.projection_instance, lane.shared_va, lane.cnode,
    ) {
        trace_hosted_dpc_failure_stage(lane, activation, b"resource", status);
        abort_dpc_transaction(lane, transaction, activation)?;
        return Err(status);
    }
    let exec_dpc = match hosted_driver_component_object_exec_va(
        lane.projection_instance,
        inst,
        activation.identity.dpc_token,
        KDPC_SIZE,
    ) {
        Some(exec_dpc) => exec_dpc,
        None => {
            trace_hosted_dpc_failure_stage(
                lane,
                activation,
                b"object-map",
                nt_status::NtStatus::INVALID_DEVICE_REQUEST,
            );
            abort_dpc_transaction(lane, transaction, activation)?;
            return Err(nt_status::NtStatus::INVALID_DEVICE_REQUEST);
        }
    };
    if read_unaligned((exec_dpc + KDPC_DEFERRED_ROUTINE_OFFSET) as *const u64)
        != activation.routine
        || read_unaligned((exec_dpc + KDPC_DEFERRED_CONTEXT_OFFSET) as *const u64)
            != activation.deferred_context
        || read_unaligned((exec_dpc + KDPC_QUEUED_OFFSET) as *const u8) == 0
    {
        trace_hosted_dpc_failure_stage(
            lane,
            activation,
            b"object-state",
            nt_status::NtStatus::INVALID_DEVICE_REQUEST,
        );
        abort_dpc_before_dispatch(lane, transaction, activation, exec_dpc)?;
        return Err(nt_status::NtStatus::INVALID_DEVICE_REQUEST);
    }
    let Some(grant) = nt_hosted_runtime::HostedIrqGrantIdentity::for_lane(
        lane.identity,
        activation.identity.generation,
    ) else {
        trace_hosted_dpc_failure_stage(
            lane,
            activation,
            b"grant",
            nt_status::NtStatus::INVALID_DEVICE_REQUEST,
        );
        abort_dpc_before_dispatch(lane, transaction, activation, exec_dpc)?;
        return Err(nt_status::NtStatus::INVALID_DEVICE_REQUEST);
    };
    let mut arguments = [0; nt_hosted_runtime::HOSTED_IRQ_ARENA_ARGUMENT_CAP];
    arguments[0] = activation.system_argument1;
    arguments[1] = activation.system_argument2;
    let command = nt_hosted_runtime::HostedIrqDispatchCommand {
        kind: nt_hosted_runtime::HostedIrqDispatchKind::DeferredProcedure,
        work_id: activation.sequence,
        routine: activation.routine,
        object: activation.identity.dpc_token,
        context: activation.deferred_context,
        entry_irql: DISPATCH_LEVEL,
        synchronize_irql: DISPATCH_LEVEL,
        grant,
        argument_count: 2,
        arguments,
    };
    let dispatch = match arena.dispatch[0].root_publish(
        &arena.control,
        lane.identity,
        transaction,
        0,
        command,
    ) {
        Ok(dispatch) => dispatch,
        Err(error) => {
            trace_hosted_dpc_failure_stage(lane, activation, b"publish", arena_status(error));
            abort_dpc_before_dispatch(lane, transaction, activation, exec_dpc)?;
            return Err(arena_status(error));
        }
    };
    write_unaligned((exec_dpc + KDPC_QUEUED_OFFSET) as *mut u8, 0);

    lanes.push(HostedIrqActiveLane {
        lane,
        transaction,
        owns_transaction: false,
        bank: activation.resource.and_then(|resource|
            hosted_dpc_binding_for_resource(resource, lane.projection_instance)),
        parked_services: Vec::new(),
    });
    let mut session = HostedIrqRootSession {
        lanes,
        call_frames: Vec::new(),
        pending_imports: Vec::new(),
        outer_lock: None,
        dpc_grant: Some((lane.identity, grant)),
        dpc_resource: activation.resource,
        service_locks: Vec::new(),
        class_acks: Vec::new(),
        dma_gate_wait: None,
        deferred_class_step: None,
        wall: None,
    };
    let result = session.drive_dispatch(0, dispatch);
    if session.wall.is_some() {
        retain_quarantined_session(session, Some(activation));
        return Err(nt_status::NtStatus::UNSUCCESSFUL);
    }
    settle_dpc_dispatch(session, activation, dispatch, result, None)
}

/// An exact activation remains the DPC owner while its root service moves between the two
/// retry tables. The lane view must still identify the same active arena on every attempt.
unsafe fn dpc_session_owned(
    session: &HostedIrqRootSession,
    activation: HostedDpcActivation,
) -> bool {
    lane_view_for_dpc_owner(activation.identity.owner).ok().is_some_and(|lane| {
        session.lanes.first().is_some_and(|held| {
            held.lane.identity == lane.identity && held.lane.arena_va == lane.arena_va
        })
    }) && hosted_dpc_activation_owned(activation)
}

/// A fresh ISR must not enter a private lane held by a certified no-effect class
/// service refusal. Validate the exact live owner before the line starts any ISR;
/// foreign or uncertain rows are left to their existing failure handling.
pub(super) unsafe fn retained_class_dpc_blocks_interrupt(connection: HostedIrqConnection) -> bool {
    if !hosted_irq_connection_active(connection) { return false; }
    let binding = connection.binding;
    (&*core::ptr::addr_of!(RETAINED_CLASS_DPCS)).iter().any(|row| {
        let owner = row.activation.identity.owner;
        if owner.domain_id != binding.projection_domain.domain_id.raw()
            || owner.domain_cookie != binding.projection_domain.cookie
            || owner.lane_generation != connection.lane_generation
            || row.session.wall.is_some() || row.session.dma_gate_wait.is_some()
        {
            return false;
        }
        let Some(step) = row.session.deferred_class_step.as_ref() else { return false; };
        let Ok(held) = row.session.lane(0) else { return false; };
        if held.projection_instance != binding.projection_instance
            || step.command.kind != nt_hosted_runtime::HostedIrqServiceKind::ClassServiceRequest
            || !row.session.parked_root_step_matches(row.dispatch, step)
            || !row.session.has_dpc_dispatch_grant(held, step.command.grant)
            || !dpc_session_owned(&row.session, row.activation)
        {
            return false;
        }
        let Ok(live) = lane_view(connection) else { return false; };
        if live.projection_instance != held.projection_instance || live.identity != held.identity
            || live.arena_va != held.arena_va || live.shared_va != held.shared_va
            || live.cnode != held.cnode
            || live.arena().control.root_validate_active_transaction(live.identity,
                step.cursor.transaction()).is_err()
            || !row.session.service_step_owned(step, held, Some(live))
        {
            return false;
        }
        class_service_physical_owner(step, row.activation).is_some_and(|physical| {
            row.continuation.matches(step.cursor, step.command, &physical)
        })
    })
}

/// Route only a declared parked result to the matching retry table. The same entered DPC
/// can encounter either service after resuming the previous one; it must never begin a new
/// activation or enter the finalizer while a running service still has its Reply.
unsafe fn settle_dpc_dispatch(
    session: HostedIrqRootSession,
    activation: HostedDpcActivation,
    dispatch: nt_hosted_runtime::HostedIrqArenaToken,
    result: Result<HostedIrqDispatchDrive, nt_status::NtStatus>,
    same_class: Option<nt_hosted_runtime::HostedIrqServiceContinuation<ClassServicePhysicalOwner>>,
) -> Result<HostedDpcRootDispatchOutcome, nt_status::NtStatus> {
    let owner = activation.identity.owner;
    if session.wall.is_some() || !dpc_session_owned(&session, activation) {
        retain_quarantined_session(session, Some(activation));
        return Err(nt_status::NtStatus::UNSUCCESSFUL);
    }
    match result {
        Ok(HostedIrqDispatchDrive::Complete(result)) if same_class.is_none() => {
            return finish_dpc_dispatch(session, activation, Ok(result));
        }
        Ok(HostedIrqDispatchDrive::Parked) => {
            match (&session.deferred_class_step, &session.dma_gate_wait) {
                (Some(step), None) if step.command.kind == nt_hosted_runtime::HostedIrqServiceKind::ClassServiceRequest
                    && session.parked_root_step_matches(dispatch, step) => {
                    trace_retained_class_dpc(if same_class.is_some() { 3 } else { 1 }, activation, step);
                    let continuation = class_service_physical_owner(step, activation).and_then(|physical| {
                        match same_class {
                            Some(continuation) => continuation.try_resume(step.cursor, step.command, physical)
                                .ok().map(|ready| ready.defer_no_effect()),
                            None => nt_hosted_runtime::HostedIrqServiceContinuation::retain_no_effect(
                                step.cursor, step.command, physical,
                            ),
                        }
                    });
                    if let Some(continuation) = continuation {
                        if reserve_retained_class_dpc() {
                            (&mut *core::ptr::addr_of_mut!(RETAINED_CLASS_DPCS)).push(
                                RetainedClassDpcSession { session, activation, dispatch, continuation },
                            );
                            return Ok(HostedDpcRootDispatchOutcome::DeferredBusy);
                        }
                        trace_hosted_dpc_owner_failure_stage(owner, b"retain-capacity-quarantined",
                            nt_status::NtStatus::INSUFFICIENT_RESOURCES);
                        retain_quarantined_session(session, Some(activation));
                        return Err(nt_status::NtStatus::INSUFFICIENT_RESOURCES);
                    }
                }
                (None, Some(step)) if same_class.is_none()
                    && step.command.kind == nt_hosted_runtime::HostedIrqServiceKind::DmaGateWait
                    && session.parked_dma_step_matches(dispatch, step) => {
                    if reserve_active_dma_gate_dpc() {
                        let due_100ns = crate::monotonic_time_100ns()
                            .saturating_add(super::HOSTED_IRQ_RETRY_INTERVAL_100NS);
                        (&mut *core::ptr::addr_of_mut!(ACTIVE_DMA_GATE_DPCS)).push(ActiveDmaGateDpc {
                            session, dispatch, activation, due_100ns, retry_notified: false,
                        });
                        return Ok(HostedDpcRootDispatchOutcome::Parked);
                    }
                    trace_hosted_dpc_owner_failure_stage(owner, b"retain-capacity-quarantined",
                        nt_status::NtStatus::INSUFFICIENT_RESOURCES);
                    retain_quarantined_session(session, Some(activation));
                    return Err(nt_status::NtStatus::INSUFFICIENT_RESOURCES);
                }
                _ => {}
            }
        }
        Err(status) => {
            trace_hosted_dpc_owner_failure_stage(owner, b"dispatch-quarantined", status);
            retain_quarantined_session(session, Some(activation));
            return Err(status);
        }
        _ => {}
    }
    trace_hosted_dpc_owner_failure_stage(owner, b"retain-owner-quarantined",
        nt_status::NtStatus::INVALID_DEVICE_REQUEST);
    retain_quarantined_session(session, Some(activation));
    Err(nt_status::NtStatus::INVALID_DEVICE_REQUEST)
}

unsafe fn finish_dpc_dispatch(
    mut session: HostedIrqRootSession,
    activation: HostedDpcActivation,
    result: Result<nt_hosted_runtime::HostedIrqArenaResult, nt_status::NtStatus>,
) -> Result<HostedDpcRootDispatchOutcome, nt_status::NtStatus> {
    let Some(state) = session.lanes.first() else {
        retain_quarantined_session(session, Some(activation));
        return Err(nt_status::NtStatus::INVALID_DEVICE_REQUEST);
    };
    let lane = state.lane;
    let transaction = state.transaction;
    if session.wall.is_some() || session.deferred_class_step.is_some()
        || session.dma_gate_wait.is_some()
        || session.lanes.iter().any(|lane| !lane.parked_services.is_empty())
        || !hosted_dpcs_mut().owns_activation(activation)
    {
        trace_hosted_dpc_failure_stage(lane, activation, b"running-service-quarantined",
            nt_status::NtStatus::INVALID_DEVICE_REQUEST);
        retain_quarantined_session(session, Some(activation));
        return Err(nt_status::NtStatus::INVALID_DEVICE_REQUEST);
    }
    let arena = lane.arena();
    super::hosted_dpc_transition_trace::record(
        8, Some(activation.identity.owner), activation.identity.dpc_token, activation.identity.generation,
        activation.sequence,
        match &result { Ok(result) => result.status, Err(status) => status.raw() },
        0, 0,
    );
    let leaked_service_lock = !session.service_locks.is_empty();
    let leaked_recursive_state = !session.call_frames.is_empty() || session.lanes.len() != 1
        || !session.pending_imports.is_empty();
    let leaked_class_callback = session.quarantine_unacknowledged_class_callbacks();
    let result = match result {
        Ok(result) => result,
        Err(status) => {
            trace_hosted_dpc_failure_stage(lane, activation, b"dispatch", status);
            retain_quarantined_session(session, Some(activation));
            return Err(status);
        }
    };
    if leaked_service_lock
        || leaked_recursive_state
        || leaked_class_callback
        || result.faulted
        || result.status != STATUS_SUCCESS
        || result.value_count != 0
    {
        let status = if result.status == STATUS_SUCCESS {
            nt_status::NtStatus::UNSUCCESSFUL
        } else {
            nt_status::NtStatus(result.status)
        };
        trace_hosted_dpc_failure_stage(lane, activation, b"result", status);
        retain_quarantined_session(session, Some(activation));
        return Err(status);
    }
    if let Err(status) = session.release_service_locks() {
        trace_hosted_dpc_failure_stage(lane, activation, b"service-release", status);
        retain_quarantined_session(session, Some(activation));
        return Err(status);
    }
    if let Err(error) = arena.control.root_finish_transaction(lane.identity, transaction) {
        let status = arena_status(error);
        trace_hosted_dpc_failure_stage(lane, activation, b"finish", status);
        retain_quarantined_session(session, Some(activation));
        return Err(status);
    }
    if let Err(error) = hosted_dpcs_mut().complete(activation) {
        let status = hosted_dpc_status(error);
        trace_hosted_dpc_failure_stage(lane, activation, b"complete", status);
        retain_quarantined_session(session, Some(activation));
        return Err(status);
    }
    let deliveries = read_volatile((lane.shared_va + SH_DPC_DELIVERIES) as *const u64);
    write_volatile(
        (lane.shared_va + SH_DPC_DELIVERIES) as *mut u64,
        deliveries.saturating_add(1),
    );
    Ok(HostedDpcRootDispatchOutcome::Completed)
}

/// Retry one already-entered DPC's exact class service. A second no-effect admission refusal
/// retains the same token and physical owner for the next paced wake. Only a proven terminal
/// dispatch result reaches the DPC finalizer; uncertain execution retains the session.
unsafe fn resume_retained_class_dpc(
    owner: HostedDpcOwner,
) -> Result<Option<HostedDpcRootDispatchOutcome>, nt_status::NtStatus> {
    let _durable = crate::allocator::enter_durable();
    // Release the table borrow before entering a component or rearming scheduler demand.
    let mut row = {
        let rows = &mut *core::ptr::addr_of_mut!(RETAINED_CLASS_DPCS);
        let Some(index) = rows.iter().position(|row| row.activation.identity.owner == owner) else {
            return Ok(None);
        };
        // A class service may advance directly to a new DMA gate wait. Reserve both the other
        // destination and quarantine before consuming this row's ownership.
        if !reserve_quarantined_session() || !reserve_active_dma_gate_dpc() {
            return Ok(Some(HostedDpcRootDispatchOutcome::DeferredBusy));
        }
        rows.swap_remove(index)
    };
    let owned = dpc_session_owned(&row.session, row.activation)
        && row.session.wall.is_none() && row.session.dma_gate_wait.is_none()
        && row.session.deferred_class_step.as_ref().is_some_and(|step| {
            step.command.kind == nt_hosted_runtime::HostedIrqServiceKind::ClassServiceRequest
                && row.session.parked_root_step_matches(row.dispatch, step)
        });
    if !owned {
        trace_hosted_dpc_owner_failure_stage(owner, b"resume-owner-quarantined",
            nt_status::NtStatus::INVALID_DEVICE_REQUEST);
        retain_quarantined_session(row.session, Some(row.activation));
        return Err(nt_status::NtStatus::INVALID_DEVICE_REQUEST);
    }
    let Some(step) = row.session.deferred_class_step.take() else {
        retain_quarantined_session(row.session, Some(row.activation));
        return Err(nt_status::NtStatus::INVALID_DEVICE_REQUEST);
    };
    let Some(physical) = class_service_physical_owner(&step, row.activation) else {
        row.session.deferred_class_step = Some(step);
        trace_hosted_dpc_owner_failure_stage(owner, b"resume-owner-quarantined",
            nt_status::NtStatus::INVALID_DEVICE_REQUEST);
        retain_quarantined_session(row.session, Some(row.activation));
        return Err(nt_status::NtStatus::INVALID_DEVICE_REQUEST);
    };
    let ready = match row.continuation.try_resume(step.cursor, step.command, physical) {
        Ok(ready) => ready,
        Err(_) => {
            row.session.deferred_class_step = Some(step);
            trace_hosted_dpc_owner_failure_stage(owner, b"resume-mismatch-quarantined",
                nt_status::NtStatus::INVALID_DEVICE_REQUEST);
            retain_quarantined_session(row.session, Some(row.activation));
            return Err(nt_status::NtStatus::INVALID_DEVICE_REQUEST);
        }
    };
    trace_retained_class_dpc(2, row.activation, &step);
    let retained = step.clone();
    let service_result = row.session.continue_service_step(step);
    let (result, same_class) = match service_result {
        Ok(HostedIrqServiceDrive::Message(message)) => {
            let _ = ready.into_parts();
            let result = row.session.lane(0).and_then(|lane|
                row.session.continue_dispatch(0, row.dispatch, lane, message));
            (result, None)
        }
        Ok(HostedIrqServiceDrive::Parked) => {
            // Only the exact same certified no-effect class service may reuse this permit.
            // Nested callback state cannot cross a root turn and will be quarantined below.
            let same_class = if row.session.deferred_class_step.is_some() {
                Some(ready.defer_no_effect())
            } else {
                let _ = ready.into_parts();
                None
            };
            (Ok(HostedIrqDispatchDrive::Parked), same_class)
        }
        Err(status) => {
            let _ = ready.into_parts();
            row.session.deferred_class_step = Some(retained);
            (Err(status), None)
        }
    };
    settle_dpc_dispatch(row.session, row.activation, row.dispatch, result, same_class).map(Some)
}

pub(super) unsafe fn drain_dpcs(owner: HostedDpcOwner) -> Result<u64, nt_status::NtStatus> {
    if (&*core::ptr::addr_of!(ACTIVE_DMA_GATE_DPCS)).iter()
        .any(|row| row.activation.identity.owner == owner)
    {
        return Ok(0);
    }
    let mut delivered = 0u64;
    match resume_retained_class_dpc(owner)? {
        Some(HostedDpcRootDispatchOutcome::DeferredBusy | HostedDpcRootDispatchOutcome::Parked) => return Ok(0),
        Some(HostedDpcRootDispatchOutcome::Completed) => delivered = 1,
        None => {}
    }
    let budget = hosted_dpcs_mut().queued_count(owner);
    for _ in 0..budget {
        match dispatch_next_dpc(owner)? {
            HostedDpcRootDispatchOutcome::Completed => {
                delivered = delivered.saturating_add(1);
            }
            HostedDpcRootDispatchOutcome::DeferredBusy => break,
            HostedDpcRootDispatchOutcome::Parked => break,
        }
    }
    Ok(delivered)
}

/// Retry entered DPCs before admitting fresh work. Each row retains its physical arena
/// transaction and exact service Reply until the worker's PutSG gate actually advances.
pub(super) unsafe fn poll_active_dma_gate_dpcs() -> u64 {
    let _durable = crate::allocator::enter_durable();
    let budget = (&*core::ptr::addr_of!(ACTIVE_DMA_GATE_DPCS)).len();
    let mut completed = 0u64;
    for _ in 0..budget {
        if !reserve_quarantined_session() || !reserve_retained_class_dpc() {
            let now = crate::monotonic_time_100ns();
            let retry = now.saturating_add(super::HOSTED_IRQ_RETRY_INTERVAL_100NS);
            for row in &mut *core::ptr::addr_of_mut!(ACTIVE_DMA_GATE_DPCS) {
                if row.due_100ns <= now {
                    row.due_100ns = retry;
                    row.retry_notified = false;
                }
            }
            break;
        }
        let Some(mut row) = nt_kernel_exec::take_next_retained_interrupt_row(
            &mut *core::ptr::addr_of_mut!(ACTIVE_DMA_GATE_DPCS)) else { break; };
        let owned = dpc_session_owned(&row.session, row.activation)
            && row.session.wall.is_none() && row.session.deferred_class_step.is_none()
            && row.session.dma_gate_wait.as_ref().is_some_and(|step| {
                step.command.kind == nt_hosted_runtime::HostedIrqServiceKind::DmaGateWait
                    && row.session.parked_dma_step_matches(row.dispatch, step)
            });
        if !owned {
            retain_quarantined_session(row.session, Some(row.activation));
            continue;
        }
        let now = crate::monotonic_time_100ns();
        if row.due_100ns > now {
            (&mut *core::ptr::addr_of_mut!(ACTIVE_DMA_GATE_DPCS)).push(row);
            continue;
        }
        let Some(step) = row.session.dma_gate_wait.as_ref() else {
            retain_quarantined_session(row.session, Some(row.activation));
            continue;
        };
        if !HOSTED_DMA_ALLOCATION_GATE.release_observed_since(step.command.arguments[3]) {
            row.due_100ns = now.saturating_add(super::HOSTED_IRQ_RETRY_INTERVAL_100NS);
            row.retry_notified = false;
            (&mut *core::ptr::addr_of_mut!(ACTIVE_DMA_GATE_DPCS)).push(row);
            continue;
        }
        let outcome = row.session.resume_parked_service(row.dispatch);
        if matches!(settle_dpc_dispatch(row.session, row.activation, row.dispatch, outcome, None),
            Ok(HostedDpcRootDispatchOutcome::Completed))
        {
            completed = completed.saturating_add(1);
        }
    }
    completed
}

/// Reconcile a bounded snapshot of durable Pending forwards after the ordinary
/// I/O Manager provider poll. No IRQ session or component channel is needed.
pub(super) unsafe fn reconcile_pending_forwarded_irps() -> usize {
    forwarded_irps::reconcile_pending_forwarded_irps()
}
