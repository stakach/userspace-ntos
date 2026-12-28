//! Independent ordinary dispatch for a class PortDO reached by i8042's HOOK work item.
//!
//! The class primary thread can be parked in AddDevice waiting for CONNECT. Its shared request
//! bank and Reply are still owned by that AddDevice. This lane retains a different physical TCB,
//! Reply, route and bank before admitting the nested class IRP.

use super::*;
use crate::spawn_hosts::shared_ingress::owner::runtime;
use nt_component_suspension::{peer_registry::PeerRoute, NestedRestoreChain,
    NestedRestoreResultKey};
use nt_object_manager::hosted_dynamic_type::{DynamicCallbackTicket, DynamicObjectLease};
use nt_component_suspension::{next_ready_pending_lane, PendingLaneReadiness};
use core::sync::atomic::AtomicUsize;

const LABEL: u64 = 0x7bd;
/// Calls a routine of a driver's own object type.
pub(super) const FSD_DISPATCH_DYNAMIC_OBJECT: u64 = u64::MAX - 0x7bd;
const OBJECT_ARGUMENT_SLOTS: [u64; 4] =
    [SH_REQ_FILEID, SH_REQ_CONTROL_ID, SH_REQ_FSCTL, SH_REQ_OUTLEN];
const BANK_OFFSET: u64 = FSD_WORKER_KPCR_OFFSET + 0x1000;
/// A full SH-layout bank, so a worker's dispatch can hold its device's resource projection.
const ARG_OFFSET: u64 = BANK_OFFSET + FSD_SHARED_FRAMES * 0x1000;
const REQUEST_OFFSET: u64 = 0x800;
const JUMP_OFFSET: u64 = align_up_u64(
    REQUEST_OFFSET + core::mem::size_of::<IrpDispatchRequest>() as u64, 16,
);
const SCRATCH_BANK_OFFSET: u64 = 0xff0;
const ORDINAL_BIT: u64 = 1 << 63;
const _: () = assert!(REQUEST_OFFSET + core::mem::size_of::<IrpDispatchRequest>() as u64 <= JUMP_OFFSET);
const _: () = assert!(JUMP_OFFSET + 3 * 8 <= SCRATCH_BANK_OFFSET);
const _: () = assert!(BANK_OFFSET + FSD_SHARED_FRAMES * 0x1000 <= FSD_WORKER_STRIDE);
/// The lane's private overlay inside its SH-layout bank (the request copy and jump buffer; the
/// bank marker lives in the scratch page) must never overlap a field the device resource
/// projection writes (#427).
const fn outside_lane_private(offset: u64, len: u64) -> bool {
    offset + len <= REQUEST_OFFSET || offset >= JUMP_OFFSET + 3 * 8
}
const _: () = assert!(outside_lane_private(SH_DMA_ADAPTER_BLOB, 8), "SH_DMA_ADAPTER_BLOB");
const _: () = assert!(outside_lane_private(SH_DMA_ADAPTER_ID, 8), "SH_DMA_ADAPTER_ID");
const _: () = assert!(outside_lane_private(SH_DMA_COMMON_LEN, 8), "SH_DMA_COMMON_LEN");
const _: () = assert!(outside_lane_private(SH_DMA_COMMON_LOGICAL, 8), "SH_DMA_COMMON_LOGICAL");
const _: () = assert!(outside_lane_private(SH_DMA_COMMON_VA, 8), "SH_DMA_COMMON_VA");
const _: () = assert!(outside_lane_private(SH_DPC_DELIVERIES, 8), "SH_DPC_DELIVERIES");
const _: () = assert!(outside_lane_private(SH_DPC_QUEUE_DROPS, 8), "SH_DPC_QUEUE_DROPS");
const _: () = assert!(outside_lane_private(SH_RESOURCE_ADDRESS, 8), "SH_RESOURCE_ADDRESS");
const _: () = assert!(outside_lane_private(SH_RESOURCE_BUS_NUMBER, 8), "SH_RESOURCE_BUS_NUMBER");
const _: () = assert!(outside_lane_private(SH_RESOURCE_INTERFACE_TYPE, 8), "SH_RESOURCE_INTERFACE_TYPE");
const _: () = assert!(outside_lane_private(SH_RESOURCE_INTERRUPT_AFFINITY, 8), "SH_RESOURCE_INTERRUPT_AFFINITY");
const _: () = assert!(outside_lane_private(SH_RESOURCE_INTERRUPT_CONTEXT, 8), "SH_RESOURCE_INTERRUPT_CONTEXT");
const _: () = assert!(outside_lane_private(SH_RESOURCE_INTERRUPT_DELIVERED_VECTOR, 8), "SH_RESOURCE_INTERRUPT_DELIVERED_VECTOR");
const _: () = assert!(outside_lane_private(SH_RESOURCE_INTERRUPT_DELIVERIES, 8), "SH_RESOURCE_INTERRUPT_DELIVERIES");
const _: () = assert!(outside_lane_private(SH_RESOURCE_INTERRUPT_ID, 8), "SH_RESOURCE_INTERRUPT_ID");
const _: () = assert!(outside_lane_private(SH_RESOURCE_INTERRUPT_ISR_CLAIMED, 8), "SH_RESOURCE_INTERRUPT_ISR_CLAIMED");
const _: () = assert!(outside_lane_private(SH_RESOURCE_INTERRUPT_LINE, 8), "SH_RESOURCE_INTERRUPT_LINE");
const _: () = assert!(outside_lane_private(SH_RESOURCE_INTERRUPT_OBJECT, 8), "SH_RESOURCE_INTERRUPT_OBJECT");
const _: () = assert!(outside_lane_private(SH_RESOURCE_INTERRUPT_POLICY, 8), "SH_RESOURCE_INTERRUPT_POLICY");
const _: () = assert!(outside_lane_private(SH_RESOURCE_INTERRUPT_ROUTINE, 8), "SH_RESOURCE_INTERRUPT_ROUTINE");
const _: () = assert!(outside_lane_private(SH_RESOURCE_INTERRUPT_VECTOR, 8), "SH_RESOURCE_INTERRUPT_VECTOR");
const _: () = assert!(outside_lane_private(SH_RESOURCE_IO_PORT_IN16_CALLS, 8), "SH_RESOURCE_IO_PORT_IN16_CALLS");
const _: () = assert!(outside_lane_private(SH_RESOURCE_IO_PORT_IN16_DENIED, 8), "SH_RESOURCE_IO_PORT_IN16_DENIED");
const _: () = assert!(outside_lane_private(SH_RESOURCE_IO_PORT_IN16_FAILURES, 8), "SH_RESOURCE_IO_PORT_IN16_FAILURES");
const _: () = assert!(outside_lane_private(SH_RESOURCE_IO_PORT_LAST_IN16_PORT, 8), "SH_RESOURCE_IO_PORT_LAST_IN16_PORT");
const _: () = assert!(outside_lane_private(SH_RESOURCE_IO_PORT_LAST_IN16_STATUS, 8), "SH_RESOURCE_IO_PORT_LAST_IN16_STATUS");
const _: () = assert!(outside_lane_private(SH_RESOURCE_IO_PORT_LAST_IN16_VALUE, 8), "SH_RESOURCE_IO_PORT_LAST_IN16_VALUE");
const _: () = assert!(outside_lane_private(SH_RESOURCE_IO_PORT_LAST_OUT16_PORT, 8), "SH_RESOURCE_IO_PORT_LAST_OUT16_PORT");
const _: () = assert!(outside_lane_private(SH_RESOURCE_IO_PORT_LAST_OUT16_STATUS, 8), "SH_RESOURCE_IO_PORT_LAST_OUT16_STATUS");
const _: () = assert!(outside_lane_private(SH_RESOURCE_IO_PORT_LAST_OUT16_VALUE, 8), "SH_RESOURCE_IO_PORT_LAST_OUT16_VALUE");
const _: () = assert!(outside_lane_private(SH_RESOURCE_IO_PORT_OUT16_CALLS, 8), "SH_RESOURCE_IO_PORT_OUT16_CALLS");
const _: () = assert!(outside_lane_private(SH_RESOURCE_IO_PORT_OUT16_DENIED, 8), "SH_RESOURCE_IO_PORT_OUT16_DENIED");
const _: () = assert!(outside_lane_private(SH_RESOURCE_IO_PORT_OUT16_FAILURES, 8), "SH_RESOURCE_IO_PORT_OUT16_FAILURES");
const _: () = assert!(outside_lane_private(SH_RESOURCE_IO_PORT_OUT32_FAULTS, 8), "SH_RESOURCE_IO_PORT_OUT32_FAULTS");
const _: () = assert!(outside_lane_private(SH_RESOURCE_MMIO_MAPPED_LEN, 8), "SH_RESOURCE_MMIO_MAPPED_LEN");
const _: () = assert!(outside_lane_private(SH_RESOURCE_MMIO_MAPPED_PHYS, 8), "SH_RESOURCE_MMIO_MAPPED_PHYS");
const _: () = assert!(outside_lane_private(SH_RESOURCE_PCI_CLASS_REV, 8), "SH_RESOURCE_PCI_CLASS_REV");
const _: () = assert!(outside_lane_private(SH_RESOURCE_PCI_IRQ, 8), "SH_RESOURCE_PCI_IRQ");
const _: () = assert!(outside_lane_private(SH_RESOURCE_PCI_VENDOR_DEVICE, 8), "SH_RESOURCE_PCI_VENDOR_DEVICE");
const _: () = assert!(outside_lane_private(SH_RESOURCE_PDO_OBJECT, 8), "SH_RESOURCE_PDO_OBJECT");
const _: () = assert!(outside_lane_private(SH_VIDEO_MEMORY_CALLER_VA, 8), "SH_VIDEO_MEMORY_CALLER_VA");
const _: () = assert!(outside_lane_private(SH_VIDEO_MEMORY_LEN, 8), "SH_VIDEO_MEMORY_LEN");
const _: () = assert!(outside_lane_private(SH_VIDEO_MEMORY_PHYS, 8), "SH_VIDEO_MEMORY_PHYS");
const _: () = assert!(outside_lane_private(SH_HOSTED_CURRENT_IRQL, 8), "SH_HOSTED_CURRENT_IRQL");
const _: () = assert!(outside_lane_private(SH_RESOURCE_ADDRESS_RECORDS,
    SH_RESOURCE_ADDRESS_RECORD_CAPACITY * SH_RESOURCE_ADDRESS_RECORD_SIZE));
const _: () = assert!(ARG_OFFSET + FSD_ARG_FRAMES * 0x1000 <= FSD_WORKER_STRIDE);

#[derive(Clone, Copy, Eq, PartialEq)]
enum Phase { Preparing, Ready, DeletePrepared, Entered, NestedRestore,
    /// The callback's pump is retained mid scheduler-yield in `delete_yield` (#333).
    SchedulerYield,
    DeleteCompleted, Uncertain, Retiring, Retired }

#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) enum DeleteCallbackProgress { Completed, Retained, Uncertain }

enum RestorePayload {
    Chain(NestedRestoreChain<crate::spawn_hosts::PumpResult>),
    // A rejected pure construction cannot erase the physical parent ticket or result.
    Quarantined(crate::spawn_hosts::PumpResult),
}

struct PendingDeleteRestore {
    ticket: runtime::nested::NestedRestoreTicket,
    key: NestedRestoreResultKey,
    payload: RestorePayload,
    retryable: bool,
}

struct Lane {
    instance: usize,
    domain: HostedDomainIdentity,
    pml4: u64,
    ordinal: u64,
    handle: u64,
    tcb: u64,
    reply_cap: u64,
    route: Option<PeerRoute>,
    component_shared: u64,
    executive_shared: u64,
    phase: Phase,
    current_irp: nt_hosted_runtime::WorkerIrpClaim,
    /// The IRP whose physical dispatch is entered now. This is also set for controls that do
    /// not claim the worker bank; `current_irp` separately owns bank-resident affinity.
    active_irp: Option<u64>,
    startup_dispatch: Option<nt_component_suspension::LaneDispatchIdentity>,
    delete_ticket: Option<DynamicCallbackTicket>,
    delete_restore: Option<PendingDeleteRestore>,
    delete_unattributed_result: Option<crate::spawn_hosts::PumpResult>,
    wall: Option<component_scheduler::HostedPumpRestore>,
    delete_yield: Option<component_scheduler::PendingSchedulerYield>,
    /// The startup pump, retained mid scheduler-yield while the lane is still `Preparing`.
    startup_yield: Option<component_scheduler::PendingSchedulerYield>,
    bootstrap_busy: bool,
    startup_failure_stage: StartupFailureStage,
}

static mut LANES: Vec<Lane> = Vec::new();
static LAST_PENDING_DELETE: AtomicUsize = AtomicUsize::new(usize::MAX);

pub(super) struct Selection {
    pub route: PeerRoute,
    pub shared: u64,
    pub tcb: u64,
    pub cnode: u64,
    pub request: u64,
    pub label: u64,
    ordinal: u64,
    domain: HostedDomainIdentity,
    pml4: u64,
    purpose: SelectionPurpose,
}

impl Selection {
    pub(super) fn newly_retains(&self, irp: u64) -> Option<u64> {
        matches!(self.purpose, SelectionPurpose::New).then_some(irp)
    }
}

#[derive(Clone, Copy)]
enum SelectionPurpose { New, Control(u64), Callback,
    /// A copy, ACK or cancel of an IRP this lane holds no claim on (#427): an idle worker runs
    /// it while the primary is parked; it claims nothing.
    ForeignControl }

unsafe fn index_for(instance_index: usize) -> Option<usize> {
    let inst = instance(instance_index)?;
    let domain = instance_domain_identity(inst)?;
    (&*core::ptr::addr_of!(LANES)).iter().position(|row| {
        row.instance == instance_index && row.domain == domain && row.pml4 == inst.pml4
            && row.phase != Phase::Retired
    })
}

/// Resolve a retained selection by physical worker identity. `LANES` may reallocate while a
/// dispatch is suspended, so a Vec index cannot identify the worker when its pump returns.
unsafe fn index_for_selection(instance_index: usize, selection: &Selection) -> Option<usize> {
    let inst = instance(instance_index)?;
    if instance_domain_identity(inst) != Some(selection.domain) || inst.pml4 != selection.pml4 {
        return None;
    }
    let index = (&*core::ptr::addr_of!(LANES)).iter().position(|row| {
        row.instance == instance_index && row.domain == selection.domain
            && row.pml4 == selection.pml4 && row.ordinal == selection.ordinal
            && row.route == Some(selection.route) && row.executive_shared == selection.shared
            && row.phase != Phase::Retired
    })?;
    let physical = worker(instance_index, selection.ordinal)?;
    (physical.tcb == selection.tcb && physical.cnode == selection.cnode
        && physical.ingress_route == Some(selection.route)).then_some(index)
}

unsafe fn index_for_irp(instance_index: usize, irp: u64) -> Option<usize> {
    let inst = instance(instance_index)?;
    let domain = instance_domain_identity(inst)?;
    let mut claims = (&*core::ptr::addr_of!(LANES)).iter().enumerate().filter(|(_, row)| {
        row.instance == instance_index && row.domain == domain && row.pml4 == inst.pml4
            && row.phase != Phase::Retired && row.current_irp.owns(irp)
    });
    let (index, _) = claims.next()?;
    claims.next().is_none().then_some(index)
}

unsafe fn any_irp_claim(instance_index: usize, irp: u64) -> bool {
    let Some(inst) = instance(instance_index) else { return false; };
    let Some(domain) = instance_domain_identity(inst) else { return false; };
    (&*core::ptr::addr_of!(LANES)).iter().any(|row| {
        row.instance == instance_index && row.domain == domain && row.pml4 == inst.pml4
            && row.phase != Phase::Retired && row.current_irp.owns(irp)
    })
}

fn worker_domain(row: &Lane) -> nt_hosted_runtime::WorkerDomain {
    nt_hosted_runtime::WorkerDomain {
        id: row.domain.domain_id.raw(), cookie: row.domain.cookie, pml4: row.pml4,
    }
}

fn worker_phase(phase: Phase) -> nt_hosted_runtime::WorkerLanePhase {
    use nt_hosted_runtime::WorkerLanePhase;
    match phase {
        Phase::Preparing => WorkerLanePhase::Preparing,
        Phase::Ready => WorkerLanePhase::Ready,
        Phase::Uncertain | Phase::NestedRestore | Phase::SchedulerYield =>
            WorkerLanePhase::Uncertain,
        Phase::Retiring | Phase::Retired => WorkerLanePhase::Retiring,
        // These rows hold a physical dispatch or a retained callback ticket. They are not
        // reusable, but an independent worker may safely be constructed for another IRP.
        Phase::DeletePrepared | Phase::Entered | Phase::DeleteCompleted =>
            WorkerLanePhase::Entered,
    }
}

unsafe fn worker_decision(instance_index: usize,
    request: nt_hosted_runtime::WorkerLaneRequest,
) -> nt_hosted_runtime::WorkerLaneDecision {
    use nt_hosted_runtime::{select_worker_lane, WorkerDomain, WorkerLanePhase,
        WorkerLaneSnapshot};
    let Some(inst) = instance(instance_index) else {
        return nt_hosted_runtime::WorkerLaneDecision::Busy;
    };
    let Some(domain) = instance_domain_identity(inst) else {
        return nt_hosted_runtime::WorkerLaneDecision::Busy;
    };
    // A quarantined CONNECT pump holds this exact port lane for good (#382 S3c): no worker
    // enters a driver whose CONNECT dispatch stopped at an uncertain effect, whether for a new
    // IRP, a claimed IRP's control or another lane's control.
    if crate::driver_launch::connect_port_lane_quarantined(instance_index, domain) {
        return nt_hosted_runtime::WorkerLaneDecision::Busy;
    }
    let target = WorkerDomain { id: domain.domain_id.raw(), cookie: domain.cookie, pml4: inst.pml4 };
    select_worker_lane(target, (&*core::ptr::addr_of!(LANES)).iter()
        .filter(|row| row.instance == instance_index && row.phase != Phase::Retired)
        .map(|row| {
            let mut phase = worker_phase(row.phase);
            let route_ready = if phase == WorkerLanePhase::Ready {
                match row.route {
                    Some(route) if unsafe { worker(instance_index, row.ordinal).is_some() } => {
                        match unsafe { runtime::ready_for_admission(route) } {
                            Ok(true) => true,
                            Ok(false) => {
                                // An idle claim without a held physical Call may still be
                                // completing its receive; it is not proof of extra demand.
                                if row.current_irp.admits_new() {
                                    phase = WorkerLanePhase::Preparing;
                                }
                                false
                            }
                            Err(_) => {
                                phase = WorkerLanePhase::Uncertain;
                                false
                            }
                        }
                    }
                    _ => {
                        phase = WorkerLanePhase::Uncertain;
                        false
                    }
                }
            } else { false };
            WorkerLaneSnapshot { domain: worker_domain(row), ordinal: row.ordinal,
                phase, route_ready, claim: row.current_irp }
        }), request)
}

pub(super) unsafe fn worker(instance_index: usize, ordinal: u64) -> Option<HostedDriverThreadRuntime> {
    let row = (&*core::ptr::addr_of!(LANES)).iter().find(|row| {
        row.instance == instance_index && row.ordinal == ordinal && row.phase != Phase::Retired
    })?;
    let inst = instance(instance_index)?;
    if instance_domain_identity(inst) != Some(row.domain) || inst.pml4 != row.pml4 { return None; }
    (&*core::ptr::addr_of!(HOSTED_DRIVER_THREAD_RUNTIMES)).as_ref()?.iter().copied().find(|runtime| {
        runtime.instance == instance_index && runtime.domain == row.domain
            && runtime.pml4 == row.pml4 && runtime.handle == row.handle
    })
}

pub(super) unsafe fn instance_for_shared(shared: u64) -> Option<(usize, DriverInstance)> {
    let row = (&*core::ptr::addr_of!(LANES)).iter().find(|row| {
        row.executive_shared == shared && row.phase != Phase::Retired
    })?;
    let inst = instance(row.instance)?;
    (instance_domain_identity(inst) == Some(row.domain) && inst.pml4 == row.pml4)
        .then_some((row.instance, inst))
}

pub(super) unsafe fn matches_channel(
    instance_index: usize, inst: DriverInstance, ch: &crate::spawn_hosts::PumpChannel,
) -> bool {
    let Some(domain) = instance_domain_identity(inst) else { return false; };
    let Some(row) = (&*core::ptr::addr_of!(LANES)).iter().find(|row| {
        row.instance == instance_index && row.domain == domain && row.pml4 == inst.pml4
            && row.executive_shared == ch.shared_va && row.route == ch.ingress_route
    }) else { return false; };
    let Some(worker) = worker(instance_index, row.ordinal) else { return false; };
    row.phase != Phase::Retired && ch.physical_domain == Some(domain)
        && ch.pml4 == row.pml4 && ch.tcb == worker.tcb
        && ch.shared_va == row.executive_shared && ch.ingress_route == row.route
        && row.route.is_some_and(|route| ch.fault_ep == route.endpoint())
}

pub(crate) unsafe fn is_channel(ch: &crate::spawn_hosts::PumpChannel) -> bool {
    instance_for_shared(ch.shared_va)
        .is_some_and(|(index, inst)| matches_channel(index, inst, ch))
}

/// The canonical IRP currently entered on this exact physical class worker. The worker's
/// route, TCB, domain and bank must all match before a nested owner may keep it receiving.
pub(super) unsafe fn entered_irp_for_channel(
    ch: &crate::spawn_hosts::PumpChannel,
) -> Option<(usize, u64)> {
    let (index, inst) = instance_for_shared(ch.shared_va)?;
    if !matches_channel(index, inst, ch) { return None; }
    let domain = ch.physical_domain?;
    let row = (&*core::ptr::addr_of!(LANES)).iter().find(|row| {
        row.instance == index && row.domain == domain
            && row.pml4 == ch.pml4 && row.executive_shared == ch.shared_va
            && row.route == ch.ingress_route && row.tcb == ch.tcb
            && row.phase == Phase::Entered
    })?;
    Some((index, row.active_irp?))
}

pub(super) unsafe fn prepare(instance_index: usize) -> Result<(), nt_status::NtStatus> {
    if let Some(index) = index_for(instance_index) {
        // A startup whose scheduler yield kept the worker held continues here; until it
        // finishes the lane is still starting, which is the busy result its callers retry.
        if let Some(pending) = (&mut *core::ptr::addr_of_mut!(LANES))[index].startup_yield.take() {
            let result = settle_startup(index,
                component_scheduler::resume_scheduler_yield(pending));
            return finish_startup(index, result);
        }
        if (&*core::ptr::addr_of!(LANES))[index].bootstrap_busy {
            return finish_startup(index, retry_bootstrap_busy(index));
        }
        let row = &(&*core::ptr::addr_of!(LANES))[index];
        return if row.phase == Phase::Ready && row.route.is_some_and(|route|
            matches!(runtime::ready_for_admission(route), Ok(true))) { Ok(()) }
            else { Err(nt_status::NtStatus::DEVICE_BUSY) };
    }
    construct_new(instance_index)
}

/// Admit a distinct physical dispatch without borrowing a parked worker's Reply or bank.
/// Class delete callbacks continue to use the canonical worker through `prepare`.
pub(super) unsafe fn prepare_available(instance_index: usize) -> Result<(), nt_status::NtStatus> {
    use nt_hosted_runtime::{WorkerLaneDecision, WorkerLaneRequest};
    match worker_decision(instance_index, WorkerLaneRequest::NewIrp) {
        WorkerLaneDecision::Existing(_) => Ok(()),
        WorkerLaneDecision::Construct => construct_new(instance_index),
        WorkerLaneDecision::Busy => {
            let Some(inst) = instance(instance_index) else {
                return Err(nt_status::NtStatus::DEVICE_NOT_CONNECTED);
            };
            let Some(domain) = instance_domain_identity(inst) else {
                return Err(nt_status::NtStatus::INVALID_HANDLE);
            };
            let preparing = (&*core::ptr::addr_of!(LANES)).iter().position(|row| {
                row.instance == instance_index && row.domain == domain && row.pml4 == inst.pml4
                    && row.phase == Phase::Preparing
            });
            let Some(index) = preparing else { return Err(nt_status::NtStatus::DEVICE_BUSY); };
            if (&*core::ptr::addr_of!(LANES))[index].bootstrap_busy {
                return finish_startup(index, retry_bootstrap_busy(index));
            }
            let Some(pending) = (&mut *core::ptr::addr_of_mut!(LANES))[index].startup_yield.take()
            else { return Err(nt_status::NtStatus::DEVICE_BUSY); };
            finish_startup(index, settle_startup(index,
                component_scheduler::resume_scheduler_yield(pending)))
        }
    }
}

unsafe fn construct_new(instance_index: usize) -> Result<(), nt_status::NtStatus> {
    let inst = instance(instance_index).ok_or(nt_status::NtStatus::DEVICE_NOT_CONNECTED)?;
    if !inst.ready || inst.faulted { return Err(nt_status::NtStatus::DEVICE_NOT_CONNECTED); }
    let domain = instance_domain_identity(inst).ok_or(nt_status::NtStatus::INVALID_HANDLE)?;
    let _durable = crate::allocator::enter_durable();
    // Reserve both native rows before publishing a Preparing lane. A proven allocation
    // refusal has no physical worker to quarantine and must not fence this domain forever.
    hosted_driver_thread_runtimes_mut().try_reserve(1)
        .map_err(|_| nt_status::NtStatus::INSUFFICIENT_RESOURCES)?;
    let index = {
        let rows = &mut *core::ptr::addr_of_mut!(LANES);
        rows.try_reserve(1).map_err(|_| nt_status::NtStatus::INSUFFICIENT_RESOURCES)?;
        let ordinal = ORDINAL_BIT | (rows.len() as u64).checked_add(1)
            .ok_or(nt_status::NtStatus::INSUFFICIENT_RESOURCES)?;
        rows.push(Lane { instance: instance_index, domain, pml4: inst.pml4, ordinal, handle: 0,
            tcb: 0, reply_cap: 0,
            route: None, component_shared: 0, executive_shared: 0, phase: Phase::Preparing,
            current_irp: nt_hosted_runtime::WorkerIrpClaim::idle(), startup_dispatch: None,
            active_irp: None,
            delete_ticket: None, delete_restore: None, delete_unattributed_result: None,
            delete_yield: None, startup_yield: None, bootstrap_busy: false,
            startup_failure_stage: StartupFailureStage::None, wall: None });
        rows.len() - 1
    };
    let result = construct(index, inst);
    finish_startup(index, result)
}

/// The startup's state after one slice: started, still owed its scheduler yield, or failed.
enum Startup { Ready, Pending, BootstrapBusy }

#[derive(Clone, Copy)]
#[repr(u8)]
enum StartupFailureStage {
    None, Slot, Shared, Table, Create, Spawn, Bank, BankShape, Attach, Enroll,
    Bootstrap, Caller, Channel, Pump, PumpWall, PumpVariant, PumpReceipt,
}

unsafe fn finish_startup(index: usize, result: Result<Startup, u32>) -> Result<(), nt_status::NtStatus> {
    let row = &mut (&mut *core::ptr::addr_of_mut!(LANES))[index];
    match result {
        Ok(Startup::BootstrapBusy) => {
            row.phase = Phase::Preparing;
            row.bootstrap_busy = true;
            row.startup_failure_stage = StartupFailureStage::Bootstrap;
            Err(nt_status::NtStatus::DEVICE_BUSY)
        }
        Ok(Startup::Pending) => {
            let retryable = row.startup_yield.as_ref()
                .is_some_and(component_scheduler::PendingSchedulerYield::retryable);
            if !retryable { row.phase = Phase::Uncertain; }
            Err(nt_status::NtStatus::DEVICE_BUSY)
        }
        Ok(Startup::Ready) => {
            row.phase = Phase::Ready;
            row.bootstrap_busy = false;
            trace_startup_return(row, 0);
            hosted_file_owners::lane_freed(row.instance, row.domain);
            Ok(())
        }
        Err(status) => {
            row.phase = Phase::Uncertain;
            row.bootstrap_busy = false;
            trace_startup_return(row, status);
            Err(nt_status::NtStatus(status as i32))
        }
    }
}

/// Own the startup pump's outcome: a finished pump must carry the exact startup receipt, and a
/// pump retained mid scheduler-yield stays with the `Preparing` row for the next `prepare`.
unsafe fn settle_startup(
    index: usize, pump: component_scheduler::HostedPumpRestore,
) -> Result<Startup, u32> {
    let pump = match pump {
        component_scheduler::HostedPumpRestore::Restored(pump) => pump,
        component_scheduler::HostedPumpRestore::SchedulerYieldRetained(pending) => {
            (&mut *core::ptr::addr_of_mut!(LANES))[index].startup_yield = Some(pending);
            return Ok(Startup::Pending);
        }
        wall @ component_scheduler::HostedPumpRestore::WallRetained { .. } => {
            let row = &mut (&mut *core::ptr::addr_of_mut!(LANES))[index];
            row.wall = Some(wall);
            row.startup_failure_stage = StartupFailureStage::PumpWall;
            row.phase = Phase::Uncertain;
            return Err(STATUS_INVALID_HANDLE as u32);
        }
        // A RecvFirst startup parks no outer parent and runs no child work: anything else is
        // an uncertain entered startup, fenced with the lane.
        _ => {
            (&mut *core::ptr::addr_of_mut!(LANES))[index].startup_failure_stage =
                StartupFailureStage::PumpVariant;
            return Err(STATUS_INVALID_HANDLE as u32);
        }
    };
    let row = &(&*core::ptr::addr_of!(LANES))[index];
    if !pump.completed || pump.status != STATUS_SUCCESS
        || pump.startup_stack_receipt != Some([row.ordinal, row.domain.domain_id.raw(),
            row.domain.cookie, row.component_shared, row.handle]) {
        (&mut *core::ptr::addr_of_mut!(LANES))[index].startup_failure_stage =
            StartupFailureStage::PumpReceipt;
        return Err(STATUS_INVALID_HANDLE as u32);
    }
    Ok(Startup::Ready)
}

fn trace_startup_return(row: &Lane, status: u32) {
    static COUNT: [AtomicU64; 256] = [const { AtomicU64::new(0) }; 256];
    let Some(counter) = COUNT.get(row.instance) else { return; };
    let n = counter.fetch_add(1, Ordering::Relaxed) + 1;
    if n > 8 && !n.is_power_of_two() { return; }
    print_str(b"[class-startup-return] instance/ordinal/phase/status=");
    print_u64(row.instance as u64); print_str(b"/");
    print_u64(row.ordinal); print_str(b"/");
    print_u64(match row.phase { Phase::Ready => 1, Phase::Uncertain => 2, _ => 0 });
    print_str(b"/"); print_hex(status); print_str(b"\n");
    if status == 0 && matches!(row.startup_failure_stage, StartupFailureStage::Bootstrap) {
        print_str(b"[class-startup-retry] instance/ordinal/tcb/route/badge/lane/gen=");
        print_u64(row.instance as u64); print_str(b"/");
        print_u64(row.ordinal); print_str(b"/");
        print_u64(row.tcb); print_str(b"/");
        print_u64(row.route.map_or(0, |route| route.endpoint())); print_str(b"/");
        print_u64(row.route.map_or(0, |route| route.badge())); print_str(b"/");
        print_u64(row.route.map_or(0, |route| u64::from(route.identity().lane.index)));
        print_str(b"/");
        print_u64(row.route.map_or(0, |route| route.identity().lane.generation));
        print_str(b"\n");
    }
    if status != 0 {
        print_str(b"[class-startup-failure] instance/domain/cookie/ordinal/stage/status/handle/tcb/reply/route/badge/lane/gen=");
        print_u64(row.instance as u64); print_str(b"/");
        print_u64(row.domain.domain_id.raw()); print_str(b"/");
        print_u64(row.domain.cookie); print_str(b"/");
        print_u64(row.ordinal); print_str(b"/");
        print_u64(row.startup_failure_stage as u64); print_str(b"/");
        print_hex(status); print_str(b"/");
        print_u64(row.handle); print_str(b"/");
        print_u64(row.tcb); print_str(b"/");
        print_u64(row.reply_cap); print_str(b"/");
        print_u64(row.route.map_or(0, |route| route.endpoint())); print_str(b"/");
        print_u64(row.route.map_or(0, |route| route.badge())); print_str(b"/");
        print_u64(row.route.map_or(0, |route| u64::from(route.identity().lane.index)));
        print_str(b"/");
        print_u64(row.route.map_or(0, |route| route.identity().lane.generation));
        print_str(b"\n");
    }
}

unsafe fn construct(index: usize, inst: DriverInstance) -> Result<Startup, u32> {
    let target = hosted_thread_resources::internal_system_target()?;
    let mut stage = StartupFailureStage::Slot;
    let result = (|| -> Result<Startup, u32> {
        let (instance_index, domain, ordinal) = {
            let row = &(&*core::ptr::addr_of!(LANES))[index];
            (row.instance, row.domain, row.ordinal)
        };
        let slot = allocate_hosted_driver_component_slot(instance_index)
            .ok_or(STATUS_INSUFFICIENT_RESOURCES as u32)?;
        stage = StartupFailureStage::Shared;
        let shared = hosted_worker_component_base_for_slot(slot)
            .and_then(|base| base.checked_add(BANK_OFFSET))
            .ok_or(STATUS_INSUFFICIENT_RESOURCES as u32)?;
        stage = StartupFailureStage::Table;
        let table = hosted_driver_thread_table_mut(instance_index)
            .ok_or(STATUS_INSUFFICIENT_RESOURCES as u32)?;
        stage = StartupFailureStage::Create;
        let handle = table.create(entry as *const () as u64, shared)
            .map_err(|error| hosted_driver_thread_error_status(error) as u32)?;
        (&mut *core::ptr::addr_of_mut!(LANES))[index].handle = handle;
        stage = StartupFailureStage::Spawn;
        let spawn = spawn_hosted_driver_worker_thread_with_shared_bank(
            instance_index, inst, handle, slot, entry as *const () as u64, shared,
            target, Some(HostedWorkerSharedBankSpec { offset: BANK_OFFSET, frames: FSD_SHARED_FRAMES,
                arg_offset: Some(ARG_OFFSET) }),
        ).ok_or(STATUS_INSUFFICIENT_RESOURCES as u32)?;
        stage = StartupFailureStage::Bank;
        let bank = spawn.shared_bank.ok_or(STATUS_INVALID_HANDLE as u32)?;
        stage = StartupFailureStage::BankShape;
        if bank.component != shared || bank.arg_component
            != hosted_worker_component_base_for_slot(slot).and_then(|base| base.checked_add(ARG_OFFSET))
            || bank.arg_executive.is_none() { return Err(STATUS_INVALID_HANDLE as u32); }
        stage = StartupFailureStage::Attach;
        hosted_driver_thread_table_mut(instance_index)
            .ok_or(STATUS_INVALID_HANDLE as u32)?
            .attach_tcb(handle, spawn.tcb)
            .map_err(|error| hosted_driver_thread_error_status(error) as u32)?;
        let worker = HostedDriverThreadRuntime {
            instance: instance_index, domain, handle, tcb: spawn.tcb, pml4: inst.pml4,
            reply_cap: spawn.reply_cap, ingress_route: None, construction: spawn.construction,
            component_slot: spawn.component_slot, exec_alias_slot: spawn.exec_alias_slot,
            component_scratch_va: spawn.component_scratch_va, exec_scratch_va: spawn.exec_scratch_va,
            shared_bank: spawn.shared_bank,
            raw_cnode: spawn.raw_cnode, cnode: spawn.cnode, sched_context: spawn.sched_context,
        };
        hosted_driver_thread_runtimes_mut().push(worker);
        {
            let row = &mut (&mut *core::ptr::addr_of_mut!(LANES))[index];
            row.tcb = spawn.tcb;
            row.reply_cap = spawn.reply_cap;
            row.component_shared = shared;
            row.executive_shared = bank.executive;
        }
        hosted_thread_resources::enter_shared(spawn.construction, spawn.reply_cap);
        stage = StartupFailureStage::Enroll;
        let route = hosted_ingress_sources::enroll_completion(instance_index, ordinal, spawn.reply_cap)
            .map_err(|_| STATUS_INVALID_HANDLE as u32)?;
        (&mut *core::ptr::addr_of_mut!(LANES))[index].route = Some(route);
        hosted_driver_thread_runtimes_mut().iter_mut()
            .find(|runtime| runtime.instance == instance_index && runtime.handle == handle)
            .unwrap().ingress_route = Some(route);
        write_volatile((spawn.exec_scratch_va + SCRATCH_BANK_OFFSET) as *mut u64, shared);
        for (offset, value) in [(0x80, ordinal), (0x88, domain.domain_id.raw()),
            (0x90, domain.cookie), (0x98, handle)] {
            write_volatile((bank.executive + offset) as *mut u64, value);
        }
        write_volatile((bank.executive + SH_SEH_FOREIGN_CALL2_VA) as *mut u64,
            read_volatile((inst.exec_shared_va + SH_SEH_FOREIGN_CALL2_VA) as *const u64));
        stage = StartupFailureStage::Bootstrap;
        let startup = match runtime::start_bootstrap_classified(
            route, spawn.cnode, spawn.sched_context,
        ) {
            Ok(startup) => startup,
            Err(runtime::BootstrapStartFailure::Busy) => return Ok(Startup::BootstrapBusy),
            Err(runtime::BootstrapStartFailure::Other(_)) => return Err(STATUS_INVALID_HANDLE as u32),
        };
        (&mut *core::ptr::addr_of_mut!(LANES))[index].startup_dispatch = Some(startup);
        stage = StartupFailureStage::Caller;
        let caller = hosted_thread_resources::registry_caller(worker)?;
        stage = StartupFailureStage::Channel;
        let ch = channel(index, worker, crate::spawn_hosts::InitialAction::RecvFirst)?;
        stage = StartupFailureStage::Pump;
        settle_startup(index, component_scheduler::hosted_component_pump_with_caller_retained(&ch, caller))
    })();
    if result.is_err() {
        let row = &mut (&mut *core::ptr::addr_of_mut!(LANES))[index];
        if matches!(row.startup_failure_stage, StartupFailureStage::None) {
            row.startup_failure_stage = stage;
        }
    }
    result
}

/// Retry only the bootstrap of the same stopped, enrolled worker after global execution clears.
unsafe fn retry_bootstrap_busy(index: usize) -> Result<Startup, u32> {
    let row = &(&*core::ptr::addr_of!(LANES))[index];
    if row.phase != Phase::Preparing || !row.bootstrap_busy || row.startup_dispatch.is_some()
        || row.startup_yield.is_some() { return Err(STATUS_INVALID_HANDLE as u32); }
    // Polls while the global token is held cannot start this stopped worker. The same edge
    // drives the File owner and generic AddDevice readiness epochs.
    if runtime::bootstrap_retry_ready_edge().is_none() {
        return Ok(Startup::BootstrapBusy);
    }
    let route = row.route.ok_or(STATUS_INVALID_HANDLE as u32)?;
    let worker = worker(row.instance, row.ordinal).ok_or(STATUS_INVALID_HANDLE as u32)?;
    let source = runtime::physical_source(route).map_err(|_| STATUS_INVALID_HANDLE as u32)?;
    if worker.handle != row.handle || worker.tcb != row.tcb
        || worker.reply_cap != row.reply_cap || worker.ingress_route != Some(route)
        || source.tcb != row.tcb || source.pml4 != row.pml4
        || source.domain != runtime::PhysicalDomain::Hosted(row.domain)
        || !matches!(source.kind, runtime::PhysicalSourceKind::DispatchWorker { ordinal }
            if ordinal == row.ordinal)
        || !hosted_ingress_sources::verify(source)
    { return Err(STATUS_INVALID_HANDLE as u32); }
    let startup = match runtime::start_bootstrap_classified(
        route, worker.cnode, worker.sched_context,
    ) {
        Ok(startup) => startup,
        Err(runtime::BootstrapStartFailure::Busy) => return Ok(Startup::BootstrapBusy),
        Err(runtime::BootstrapStartFailure::Other(_)) => return Err(STATUS_INVALID_HANDLE as u32),
    };
    (&mut *core::ptr::addr_of_mut!(LANES))[index].bootstrap_busy = false;
    (&mut *core::ptr::addr_of_mut!(LANES))[index].startup_dispatch = Some(startup);
    let caller = hosted_thread_resources::registry_caller(worker)?;
    let ch = channel(index, worker, crate::spawn_hosts::InitialAction::RecvFirst)?;
    settle_startup(index, component_scheduler::hosted_component_pump_with_caller_retained(&ch, caller))
}

pub(super) unsafe fn bootstrap_busy_for_instance(instance_index: usize) -> bool {
    let Some(inst) = instance(instance_index) else { return false; };
    let Some(domain) = instance_domain_identity(inst) else { return false; };
    (&*core::ptr::addr_of!(LANES)).iter().any(|row| row.instance == instance_index
        && row.domain == domain && row.pml4 == inst.pml4 && row.phase == Phase::Preparing
        && row.bootstrap_busy)
}

pub(super) unsafe fn any_bootstrap_busy() -> bool {
    (&*core::ptr::addr_of!(LANES)).iter().any(|row| row.phase == Phase::Preparing
        && row.bootstrap_busy && instance(row.instance).is_some_and(|inst|
            instance_domain_identity(inst) == Some(row.domain) && inst.pml4 == row.pml4))
}

unsafe fn channel(index: usize, worker: HostedDriverThreadRuntime,
    initial: crate::spawn_hosts::InitialAction) -> Result<crate::spawn_hosts::PumpChannel, u32> {
    let row = &(&*core::ptr::addr_of!(LANES))[index];
    let route = row.route.ok_or(STATUS_INVALID_HANDLE as u32)?;
    let inst = instance(row.instance).ok_or(STATUS_INVALID_HANDLE as u32)?;
    let window = ExecVaWindow::try_for_instance(row.instance).ok_or(STATUS_INVALID_HANDLE as u32)?;
    Ok(crate::spawn_hosts::PumpChannel {
        fault_ep: route.endpoint(), pml4: row.pml4, physical_domain: Some(row.domain),
        ingress_route: Some(route), code_va: 0, image_frames: 0, exec_code_va: window.code_va,
        root_image_rights: 3, root_image_map_owner: inst.map_cap_bank.owner,
        shared_va: row.executive_shared, dispatch_label: LABEL, demand_cap: 256,
        trace_faults: false, initial, tcb: worker.tcb,
        reply_cap: runtime::current_reply(route).map_err(|_| STATUS_INVALID_HANDLE as u32)?,
        child_work_capable: false,
        client_pi: 0, client_generation: 0, logical_caller: None, kernel_caller: None,
        caps: crate::spawn_hosts::HostCaps { dispatch_server: true,
            kind: crate::spawn_hosts::ReqKind::Irp, ..crate::spawn_hosts::HostCaps::default() },
    })
}

pub(crate) unsafe fn startup_expected(ch: &crate::spawn_hosts::PumpChannel) -> Option<[u64; 5]> {
    if ch.initial != crate::spawn_hosts::InitialAction::RecvFirst
        || ch.caps.kind != crate::spawn_hosts::ReqKind::Irp || ch.dispatch_label != LABEL { return None; }
    let route = runtime::channel_route(ch).ok()??;
    let source = runtime::physical_source(route).ok()?;
    let runtime::PhysicalSourceKind::DispatchWorker { ordinal } = source.kind else { return None; };
    let runtime::PhysicalDomain::Hosted(domain) = source.domain else { return None; };
    let row = (&*core::ptr::addr_of!(LANES)).iter().find(|row| {
        row.phase == Phase::Preparing && row.route == Some(route) && row.domain == domain
            && row.pml4 == source.pml4 && row.ordinal == ordinal
            && row.executive_shared == ch.shared_va
    })?;
    let worker = worker(row.instance, ordinal)?;
    let enrollment = hosted_ingress_sources::enrollment(source)?;
    if worker.tcb != ch.tcb || source.tcb != ch.tcb || ch.physical_domain != Some(domain)
        || worker.handle != row.handle || enrollment.cnode != worker.cnode
        || enrollment.route != Some(route)
        || !matches!(runtime::dispatch(route), Ok(current) if Some(current) == row.startup_dispatch)
    { return None; }
    Some([ordinal, domain.domain_id.raw(), domain.cookie, row.component_shared, row.handle])
}

pub(crate) unsafe fn validate_startup_ready(ch: &crate::spawn_hosts::PumpChannel,
    words: [u64; 5]) -> bool {
    if startup_expected(ch) != Some(words) { return false; }
    let Ok(Some(route)) = runtime::channel_route(ch) else { return false; };
    let Ok(current) = runtime::current_reply(route) else { return false; };
    let Ok(Some((incoming, message))) = runtime::next_message(route) else { return false; };
    current != 0 && incoming != 0 && current != incoming && message.badge() == route.badge()
        && message.info() == (LABEL << 12) | 5
        && words.iter().enumerate().all(|(index, word)| message.word(index) == Some(*word))
        && matches!(crate::spawn_hosts::query_component_reply_binding(ch.tcb, current),
            Ok(nt_component_suspension::ReplyBindingObservation::Free))
        && matches!(crate::spawn_hosts::query_component_reply_binding(ch.tcb, incoming),
            Ok(nt_component_suspension::ReplyBindingObservation::BoundToTarget))
}

unsafe fn select_index(instance_index: usize, index: usize,
    purpose: SelectionPurpose) -> Option<Selection> {
    let row = &(&*core::ptr::addr_of!(LANES))[index];
    let inst = instance(instance_index)?;
    if row.instance != instance_index || instance_domain_identity(inst) != Some(row.domain)
        || inst.pml4 != row.pml4 { return None; }
    if row.phase != Phase::Ready
        && !(row.phase == Phase::DeletePrepared
            && matches!(purpose, SelectionPurpose::Callback))
    { return None; }
    match purpose {
        SelectionPurpose::New if !row.current_irp.admits_new() => return None,
        SelectionPurpose::Control(irp) if !row.current_irp.owns(irp) => return None,
        SelectionPurpose::ForeignControl if !row.current_irp.admits_new() => return None,
        SelectionPurpose::Callback if !row.current_irp.admits_new()
            || (row.phase == Phase::Ready && row.delete_ticket.is_some())
            || (row.phase == Phase::DeletePrepared && row.delete_ticket.is_none())
            => return None,
        _ => {}
    }
    let route = row.route?;
    if !matches!(runtime::ready_for_admission(route), Ok(true)) { return None; }
    let worker = worker(instance_index, row.ordinal)?;
    Some(Selection { route, shared: row.executive_shared, tcb: worker.tcb, cnode: worker.cnode,
        request: row.executive_shared + REQUEST_OFFSET, label: LABEL,
        ordinal: row.ordinal, domain: row.domain, pml4: row.pml4, purpose })
}

unsafe fn select(instance_index: usize, purpose: SelectionPurpose) -> Option<Selection> {
    select_index(instance_index, index_for(instance_index)?, purpose)
}

pub(super) unsafe fn select_new(instance_index: usize) -> Option<Selection> {
    use nt_hosted_runtime::{WorkerLaneDecision, WorkerLaneRequest};
    let WorkerLaneDecision::Existing(ordinal) =
        worker_decision(instance_index, WorkerLaneRequest::NewIrp) else { return None; };
    let index = (&*core::ptr::addr_of!(LANES)).iter().position(|row| {
        row.instance == instance_index && row.ordinal == ordinal
    })?;
    select_index(instance_index, index, SelectionPurpose::New)
}

/// Read-only admission census for an ordinary dispatch. Zero phase means no lane exists;
/// otherwise phase is the `Phase` discriminant plus one. Route admission is 0 when absent,
/// 1 when ready, 2 when busy, and 3 when the route query failed.
pub(super) unsafe fn ordinary_admission_snapshot(instance_index: usize) -> (u64, u64, u64, u64) {
    let Some(index) = index_for(instance_index) else { return (0, 0, 0, 0); };
    let row = &(&*core::ptr::addr_of!(LANES))[index];
    let route = match row.route {
        None => 0,
        Some(route) => match runtime::ready_for_admission(route) {
            Ok(true) => 1,
            Ok(false) => 2,
            Err(_) => 3,
        },
    };
    (row.phase as u64 + 1, route, u64::from(row.current_irp.admits_new()),
        u64::from(worker(instance_index, row.ordinal).is_some()))
}

/// Bounded queue diagnostics for all workers of one exact live hosted domain.
pub(super) unsafe fn ordinary_pool_census(instance_index: usize) -> (u64, u64, u64, u64, u64) {
    let Some(inst) = instance(instance_index) else { return (0, 0, 0, 0, 0); };
    let Some(domain) = instance_domain_identity(inst) else { return (0, 0, 0, 0, 0); };
    let mut total = 0;
    let mut entered = 0;
    let mut ready = 0;
    let mut preparing = 0;
    let mut fenced = 0;
    for row in (&*core::ptr::addr_of!(LANES)).iter().filter(|row| {
        row.instance == instance_index && row.domain == domain && row.pml4 == inst.pml4
            && row.phase != Phase::Retired
    }) {
        total += 1;
        match row.phase {
            Phase::Entered => entered += 1,
            Phase::Ready if row.current_irp.admits_new() => ready += 1,
            Phase::Preparing => preparing += 1,
            Phase::Uncertain | Phase::Retiring | Phase::NestedRestore
            | Phase::SchedulerYield => fenced += 1,
            _ => {}
        }
    }
    (total, entered, ready, preparing, fenced)
}

/// A first-queue receipt of the actual occupied workers. Sparse entry sampling can miss the
/// dispatch that blocks admission; this captures it while the File owner is first queued.
pub(super) unsafe fn trace_ordinary_pool_owners(instance_index: usize) {
    static SAMPLES: [AtomicU64; 256] = [const { AtomicU64::new(0) }; 256];
    let Some(counter) = SAMPLES.get(instance_index) else { return; };
    let n = counter.fetch_add(1, Ordering::Relaxed) + 1;
    if n > 8 && !n.is_power_of_two() { return; }
    let Some(inst) = instance(instance_index) else { return; };
    let Some(domain) = instance_domain_identity(inst) else { return; };
    let mut shown = 0u64;
    for row in (&*core::ptr::addr_of!(LANES)).iter().filter(|row| {
        row.instance == instance_index && row.domain == domain && row.pml4 == inst.pml4
            && row.phase != Phase::Retired
            && (row.phase != Phase::Ready || !row.current_irp.admits_new())
    }) {
        if shown == 8 { break; }
        shown += 1;
        print_str(b"[file-worker-owner] sample/instance/domain/cookie/ordinal/route/phase/tcb/active-irp/claim-idle=");
        print_u64(n); print_str(b"/"); print_u64(instance_index as u64); print_str(b"/");
        print_u64(domain.domain_id.raw()); print_str(b"/"); print_u64(domain.cookie);
        print_str(b"/"); print_u64(row.ordinal); print_str(b"/");
        print_u64(row.route.map_or(0, |route| route.endpoint())); print_str(b"/");
        print_u64(row.phase as u64 + 1); print_str(b"/");
        print_u64(worker(instance_index, row.ordinal).map_or(0, |worker| worker.tcb));
        print_str(b"/"); print_hex_u64(row.active_irp.unwrap_or(0)); print_str(b"/");
        print_u64(u64::from(row.current_irp.admits_new())); print_str(b"\n");
    }
}

/// Read-only readiness of this exact instance's existing dispatch worker. `prepare` still owns
/// startup and the final provider admission.
pub(super) unsafe fn ordinary_ready(instance_index: usize) -> bool {
    matches!(worker_decision(instance_index, nt_hosted_runtime::WorkerLaneRequest::NewIrp),
        nt_hosted_runtime::WorkerLaneDecision::Existing(_))
}

/// Whether an IRP for this instance enters an idle worker because its primary is parked under a
/// nested child. Readiness checks and the dispatcher both ask this, so a row that looks ready is
/// not then refused for its lane (#850, #1196).
pub(super) unsafe fn nested_primary_uses_worker(instance_index: usize) -> bool {
    let Some(route) = hosted_ingress_sources::primary_route(instance_index) else { return false };
    if !matches!(runtime::ready_for_admission(route), Ok(false))
        || runtime::nested::transient_nested_parent(route).is_none()
    {
        return false;
    }
    let refusal = select_nested_primary_worker(instance_index).err();
    if let Some(refusal) = refusal {
        trace_nested_worker_refusal(instance_index, route, refusal);
    }
    nt_hosted_runtime::select_ordinary_irp_lane(
        nt_hosted_runtime::OrdinaryPrimaryDisposition::ParkedUnderChild,
        refusal.is_none(),
    ) == nt_hosted_runtime::OrdinaryIrpLane::Worker
}

/// The idle worker that takes an IRP while this instance's primary is parked under a nested child.
/// The parent keeps its Call and request bank, so the worker must own a full set of its own. This
/// changes nothing.
pub(super) unsafe fn select_nested_primary_worker(
    instance_index: usize,
) -> Result<Selection, nt_component_suspension::NestedWorkerRefusal> {
    use nt_component_suspension::{IndependentDispatchWorker, NestedWorkerRefusal as Refusal,
        RetainedReplyKind, TransientNestedPrimary};

    let inst = instance(instance_index).ok_or(Refusal::PrimaryEnrollment)?;
    let provider_domain = instance_domain_identity(inst).ok_or(Refusal::PrimaryEnrollment)?;
    let primary_route = hosted_ingress_sources::primary_route(instance_index)
        .ok_or(Refusal::PrimaryEnrollment)?;
    let parent = runtime::nested::transient_nested_parent(primary_route)
        .ok_or(Refusal::NoParent)?;
    let selection = select_new(instance_index).ok_or(Refusal::NoWorker)?;
    let enrolled = |route, tcb, cnode| {
        let source = runtime::physical_source(route).ok()?;
        let enrollment = hosted_ingress_sources::enrollment(source)?;
        let reply = runtime::current_reply(route).ok()?;
        (source.domain == runtime::PhysicalDomain::Hosted(provider_domain)
            && source.tcb == tcb
            && source.pml4 == inst.pml4
            && hosted_ingress_sources::verify(source)
            && enrollment.phase == hosted_ingress_sources::EnrollmentPhase::Published
            && enrollment.route == Some(route)
            && enrollment.cnode == cnode)
            .then_some((source.kind, reply))
    };
    let (primary_kind, primary_reply) = enrolled(primary_route, inst.tcb, inst.cnode)
        .filter(|(kind, _)| *kind == runtime::PhysicalSourceKind::Primary)
        .ok_or(Refusal::PrimaryEnrollment)?;
    enrolled(selection.route, selection.tcb, selection.cnode)
        .filter(|(kind, _)| matches!(kind, runtime::PhysicalSourceKind::DispatchWorker { .. }))
        .ok_or(Refusal::WorkerEnrollment)?;
    let admission = runtime::admission_readiness(primary_route)
        .map_err(|_| Refusal::PrimaryNotNested)?;
    let provider_domain = (provider_domain.domain_id.raw(), provider_domain.cookie);
    let primary = TransientNestedPrimary {
        route: primary_route,
        dispatch: parent.dispatch,
        reply: primary_reply,
        scope_sequence: parent.scope_sequence,
        lane_phase: admission.lane_phase.ok_or(Refusal::PrimaryNotNested)?,
        physical_primary: primary_kind == runtime::PhysicalSourceKind::Primary,
        stored_admitted_reply: admission.retained_reply_owner.is_some_and(|held| {
            held.kind == RetainedReplyKind::Stored
                && held.route == Some(primary_route) && held.admitted
        }),
        executor_tcb: inst.tcb,
        request_bank: inst.exec_shared_va,
        capability_space: inst.cnode,
        provider_domain,
    };
    let worker = IndependentDispatchWorker {
        route: selection.route,
        executor_tcb: selection.tcb,
        request_bank: selection.shared,
        capability_space: selection.cnode,
        provider_domain,
        authenticated: true,
        admissible: matches!(runtime::local_admission_readiness(selection.route), Ok(Ok(()))),
    };
    nt_component_suspension::transient_nested_primary_worker(primary, Some(parent), Some(worker))?;
    Ok(selection)
}

/// Name the proof that keeps an IRP waiting for its driver's parked primary.
fn trace_nested_worker_refusal(
    instance_index: usize,
    primary: nt_component_suspension::peer_registry::PeerRoute,
    refusal: nt_component_suspension::NestedWorkerRefusal,
) {
    static COUNT: AtomicU64 = AtomicU64::new(0);
    let n = COUNT.fetch_add(1, Ordering::Relaxed) + 1;
    if n > 32 && !n.is_power_of_two() { return; }
    print_str(b"[nested-worker-refusal] n="); print_u64(n);
    print_str(b" instance="); print_u64(instance_index as u64);
    print_str(b" primary-lane="); print_u64(u64::from(primary.identity().lane.index));
    print_str(b" proof="); print_u64(refusal as u64);
    print_str(b"\n");
}

/// Whether the dispatcher would admit a new IRP for this instance now: on its primary lane, or on
/// a worker while the primary only waits. An owner that waits by any narrower rule can wait for
/// good, because the primary may be waiting for that very owner (#1184).
pub(super) unsafe fn admits_new_irp(instance_index: usize) -> bool {
    let Some(route) = hosted_ingress_sources::primary_route(instance_index) else {
        return true;
    };
    !matches!(runtime::ready_for_admission(route), Ok(false))
        || nested_primary_uses_worker(instance_index)
        || runtime::primary_dispatch_divertible(route)
            && !matches!(
                worker_decision(instance_index, nt_hosted_runtime::WorkerLaneRequest::NewIrp),
                nt_hosted_runtime::WorkerLaneDecision::Busy
            )
}

/// A retained worker startup needs one owned retry even without a lane-idle event.
pub(super) unsafe fn startup_retry_progress(
    instance_index: usize,
) -> Option<component_scheduler::PendingSchedulerProgress> {
    let inst = instance(instance_index)?;
    let domain = instance_domain_identity(inst)?;
    (&*core::ptr::addr_of!(LANES)).iter().find_map(|row| {
        (row.instance == instance_index && row.domain == domain && row.pml4 == inst.pml4
            && row.phase == Phase::Preparing).then_some(row.startup_yield.as_ref()).flatten()
            .and_then(component_scheduler::PendingSchedulerYield::retry_progress)
    })
}

/// One root poll for a changed, retryable startup phase of this exact worker
/// domain. The digest is a scheduling hint, never authority to resume a Reply.
pub(super) unsafe fn startup_retry_identity(instance_index: usize) -> Option<u64> {
    let inst = instance(instance_index)?;
    let domain = instance_domain_identity(inst)?;
    let row = (&*core::ptr::addr_of!(LANES)).iter().find(|row| {
        row.instance == instance_index && row.domain == domain && row.pml4 == inst.pml4
            && row.phase == Phase::Preparing && row.startup_yield.is_some()
    })?;
    let (phase, ticket_index, ticket_generation) =
        match row.startup_yield.as_ref()?.retry_progress()? {
            component_scheduler::PendingSchedulerProgress::Service => (1, 0, 0),
            component_scheduler::PendingSchedulerProgress::Restore(ticket) => {
                let (index, generation) = ticket.trace_selector();
                (2, index as u64, generation)
            }
        };
    Some([instance_index as u64, domain.domain_id.raw(), domain.cookie,
        inst.pml4, row.ordinal, phase, ticket_index, ticket_generation]
        .into_iter().fold(0xcbf2_9ce4_8422_2325u64, |hash, word|
            (hash ^ word).wrapping_mul(0x100_0000_01b3)))
}

/// The exact READY Call for a retained worker startup, observed without consuming it. The
/// startup pump still owns both Replies and alone may resume the receive. A generic pending
/// message or another domain's READY cannot wake a lower-edge owner.
pub(super) unsafe fn startup_ready_receipt(
    instance_index: usize,
) -> Option<(PeerRoute, nt_component_suspension::LaneDispatchIdentity, u64)> {
    let inst = instance(instance_index)?;
    let domain = instance_domain_identity(inst)?;
    let (index, row) = (&*core::ptr::addr_of!(LANES)).iter().enumerate().find(|(_, row)| {
        row.instance == instance_index && row.domain == domain && row.pml4 == inst.pml4
            && row.phase == Phase::Preparing && row.startup_yield.is_some()
    })?;
    let route = row.route?;
    let dispatch = row.startup_dispatch?;
    if runtime::dispatch(route).ok()? != dispatch { return None; }
    let worker = worker(instance_index, row.ordinal)?;
    let ch = channel(index, worker, crate::spawn_hosts::InitialAction::RecvFirst).ok()?;
    let words = [row.ordinal, row.domain.domain_id.raw(), row.domain.cookie,
        row.component_shared, row.handle];
    if !validate_startup_ready(&ch, words) { return None; }
    let (incoming, _) = runtime::next_message(route).ok()??;
    Some((route, dispatch, incoming))
}

pub(super) unsafe fn select_callback(instance_index: usize) -> Option<Selection> {
    select(instance_index, SelectionPurpose::Callback)
}

/// The destination is already part of the durable class lane. The registry's claim and this
/// store are one memory-only transition; no provider callback can start with a stack-only ticket.
pub(super) unsafe fn claim_delete(
    instance_index: usize, selection: &Selection, lease: DynamicObjectLease,
) -> bool {
    let Some(index) = index_for_selection(instance_index, selection) else { return false; };
    if index_for(instance_index) != Some(index) { return false; }
    let row = &mut (&mut *core::ptr::addr_of_mut!(LANES))[index];
    if row.phase != Phase::Ready || !matches!(selection.purpose, SelectionPurpose::Callback)
        || row.route != Some(selection.route) || row.executive_shared != selection.shared
        || !row.current_irp.admits_new() || row.delete_ticket.is_some()
    { return false; }
    let Some(registry) = hosted_driver_dynamic_type::registry_mut() else { return false; };
    if registry.take_callback_into(lease, &mut row.delete_ticket).is_err() { return false; }
    row.phase = Phase::DeletePrepared;
    true
}

/// Execute one PASSIVE_LEVEL callback on the worker's independent TCB, Reply, and bank. The
/// claimed callback ticket is retained in this lane before entering the uncertain native effect.
pub(super) unsafe fn dispatch_callback(
    instance_index: usize, selection: &Selection,
) -> DeleteCallbackProgress {
    let Some(index) = index_for_selection(instance_index, selection) else {
        return DeleteCallbackProgress::Retained;
    };
    if index_for(instance_index) != Some(index) { return DeleteCallbackProgress::Retained; }
    let row = &(&*core::ptr::addr_of!(LANES))[index];
    let Some(ticket) = row.delete_ticket else { return DeleteCallbackProgress::Uncertain; };
    let callback = ticket.callback;
    let object = ticket.object;
    let Some(worker) = worker(instance_index, (&*core::ptr::addr_of!(LANES))[index].ordinal)
    else { return DeleteCallbackProgress::Retained; };
    let Some(inst) = instance(instance_index) else { return DeleteCallbackProgress::Retained; };
    if row.phase != Phase::DeletePrepared || !matches!(selection.purpose, SelectionPurpose::Callback)
        || row.route != Some(selection.route)
        || selection.shared != row.executive_shared || selection.tcb != worker.tcb
        || callback == 0 || object == 0
    { return DeleteCallbackProgress::Retained; }
    let Some(primary) = hosted_ingress_sources::primary_route(instance_index) else {
        return DeleteCallbackProgress::Retained;
    };
    if !matches!(runtime::ready_for_admission(primary), Ok(true)) {
        return DeleteCallbackProgress::Retained;
    }
    let Some(caller) = hosted_thread_resources::registry_caller(worker).ok() else {
        return DeleteCallbackProgress::Retained;
    };
    let Ok(ch) = channel(index, worker, crate::spawn_hosts::InitialAction::ReplyRequest)
    else { return DeleteCallbackProgress::Retained; };
    write_volatile((selection.shared + SH_DRVOBJ) as *mut u64, selection.shared);
    write_volatile((selection.shared + SH_REQ_MAJOR) as *mut u64, FSD_DISPATCH_DYNAMIC_OBJECT);
    write_volatile((selection.shared + SH_REQ_MINOR) as *mut u64, callback);
    for (slot, argument) in OBJECT_ARGUMENT_SLOTS.iter()
        .zip(hosted_driver_dynamic_delete::callback_arguments(ticket)) {
        write_volatile((selection.shared + slot) as *mut u64, argument);
    }
    write_volatile((selection.shared + SH_REQ_STATUS) as *mut i32, 0);
    write_volatile((selection.shared + SH_REQ_INFO) as *mut u64, 0);
    if instance_domain_identity(inst) != Some((&*core::ptr::addr_of!(LANES))[index].domain)
        || !mark_entered(instance_index, selection, None, None)
    { return DeleteCallbackProgress::Retained; }
    settle_delete_pump(index, component_scheduler::hosted_component_pump_with_caller_retained(&ch, caller))
}

/// Own every outcome of the entered DeleteProcedure pump, on first entry and on resume.
unsafe fn settle_delete_pump(
    index: usize, pump: component_scheduler::HostedPumpRestore,
) -> DeleteCallbackProgress {
    match pump {
        wall @ component_scheduler::HostedPumpRestore::WallRetained { .. } => {
            let row = &mut (&mut *core::ptr::addr_of_mut!(LANES))[index];
            row.wall = Some(wall);
            row.phase = Phase::Uncertain;
            DeleteCallbackProgress::Uncertain
        }
        component_scheduler::HostedPumpRestore::Restored(result) => {
            finish_delete_result(index, result)
        }
        component_scheduler::HostedPumpRestore::Retained {
            result, key, ticket, retryable,
        } => retain_delete_result(index, result, key, ticket, retryable),
        component_scheduler::HostedPumpRestore::Unattributed(result) => {
            let row = &mut (&mut *core::ptr::addr_of_mut!(LANES))[index];
            row.delete_unattributed_result = Some(result);
            row.phase = Phase::Uncertain;
            DeleteCallbackProgress::Uncertain
        }
        component_scheduler::HostedPumpRestore::ChildWorkReady { result, .. }
        | component_scheduler::HostedPumpRestore::ChildWorkQuarantined { result, .. } => {
            // This lane cannot transfer a child-work continuation; retain the result and let
            // the physical owner keep any parked parent rather than claiming completion.
            let row = &mut (&mut *core::ptr::addr_of_mut!(LANES))[index];
            row.delete_unattributed_result = Some(result);
            row.phase = Phase::Uncertain;
            DeleteCallbackProgress::Uncertain
        }
        component_scheduler::HostedPumpRestore::ChildWorkPending(_)
        // Only a File owner's channel may park a dispatch wait (#420); never this lane's.
        | component_scheduler::HostedPumpRestore::ParkedDispatchWait(_)
        | component_scheduler::HostedPumpRestore::NestedAcknowledgedWait(_) => {
            // This lane cannot own a File continuation. The physical row remains retained;
            // no completion or Reply ACK is inferred from this impossible result.
            (&mut *core::ptr::addr_of_mut!(LANES))[index].phase = Phase::Uncertain;
            DeleteCallbackProgress::Uncertain
        }
        component_scheduler::HostedPumpRestore::SchedulerYieldRetained(pending) => {
            let retryable = pending.retryable();
            let row = &mut (&mut *core::ptr::addr_of_mut!(LANES))[index];
            row.delete_yield = Some(pending);
            row.phase = Phase::SchedulerYield;
            if retryable { DeleteCallbackProgress::Retained } else { DeleteCallbackProgress::Uncertain }
        }
    }
}

/// Continue the callback's own scheduler yield; the callback is never entered again.
unsafe fn resume_delete_yield(index: usize) -> DeleteCallbackProgress {
    let row = &mut (&mut *core::ptr::addr_of_mut!(LANES))[index];
    let Some(pending) = row.delete_yield.take_if(|pending| pending.retryable()) else {
        return DeleteCallbackProgress::Uncertain;
    };
    row.phase = Phase::Entered;
    settle_delete_pump(index, component_scheduler::resume_scheduler_yield(pending))
}

unsafe fn finish_delete_result(
    index: usize, result: crate::spawn_hosts::PumpResult,
) -> DeleteCallbackProgress {
    let row = &mut (&mut *core::ptr::addr_of_mut!(LANES))[index];
    if row.phase != Phase::Entered || row.delete_ticket.is_none() {
        row.phase = Phase::Uncertain;
        return DeleteCallbackProgress::Uncertain;
    }
    if result.completed && result.status == STATUS_SUCCESS {
        row.phase = Phase::DeleteCompleted;
        DeleteCallbackProgress::Completed
    } else {
        // A returned failure is not proof that DeleteProcedure had no effect. Keep the
        // claimed ticket and body in flight; no second callback is authorized.
        row.phase = Phase::Uncertain;
        DeleteCallbackProgress::Uncertain
    }
}

unsafe fn retain_delete_result(
    index: usize,
    result: crate::spawn_hosts::PumpResult,
    key: NestedRestoreResultKey,
    ticket: runtime::nested::NestedRestoreTicket,
    retryable: bool,
) -> DeleteCallbackProgress {
    let payload = match NestedRestoreChain::retain(key, None, result) {
        Ok(mut chain) => {
            if chain.begin_inner(key).is_err() {
                RestorePayload::Quarantined(result)
            } else if retryable {
                if chain.refuse_inner_no_effects(key).is_ok() {
                    RestorePayload::Chain(chain)
                } else {
                    RestorePayload::Quarantined(result)
                }
            } else if chain.quarantine_inner(key).is_ok() {
                RestorePayload::Chain(chain)
            } else {
                RestorePayload::Quarantined(result)
            }
        }
        Err(_) => RestorePayload::Quarantined(result),
    };
    let retryable = retryable && matches!(&payload, RestorePayload::Chain(_));
    let row = &mut (&mut *core::ptr::addr_of_mut!(LANES))[index];
    row.delete_restore = Some(PendingDeleteRestore { ticket, key, payload, retryable });
    row.phase = Phase::NestedRestore;
    if retryable { DeleteCallbackProgress::Retained }
    else { DeleteCallbackProgress::Uncertain }
}

unsafe fn retry_delete_restore(index: usize) -> DeleteCallbackProgress {
    let row = &mut (&mut *core::ptr::addr_of_mut!(LANES))[index];
    let Some(pending) = row.delete_restore.as_mut() else {
        row.phase = Phase::Uncertain;
        return DeleteCallbackProgress::Uncertain;
    };
    if !pending.retryable {
        return DeleteCallbackProgress::Uncertain;
    }
    let RestorePayload::Chain(chain) = &mut pending.payload else {
        pending.retryable = false;
        return DeleteCallbackProgress::Uncertain;
    };
    let ticket = pending.ticket;
    let key = pending.key;
    if chain.begin_inner(key).is_err() {
        pending.retryable = false;
        return DeleteCallbackProgress::Uncertain;
    }
    if runtime::nested::restore_pending_ticket(ticket).is_err() {
        if runtime::nested::pending_ticket(ticket) {
            if chain.refuse_inner_no_effects(key).is_ok() {
                return DeleteCallbackProgress::Retained;
            }
        } else {
            let _ = chain.quarantine_inner(key);
        }
        pending.retryable = false;
        return DeleteCallbackProgress::Uncertain;
    }
    let Some(mut pending) = row.delete_restore.take() else {
        row.phase = Phase::Uncertain;
        return DeleteCallbackProgress::Uncertain;
    };
    let RestorePayload::Chain(ref mut chain) = pending.payload else {
        row.delete_restore = Some(pending);
        row.phase = Phase::Uncertain;
        return DeleteCallbackProgress::Uncertain;
    };
    if chain.acknowledge_inner(key).is_err() {
        row.delete_restore = Some(pending);
        row.phase = Phase::Uncertain;
        return DeleteCallbackProgress::Uncertain;
    }
    match chain.take(key, None) {
        Ok(result) => {
            row.phase = Phase::Entered;
            finish_delete_result(index, result)
        }
        Err(_) => {
            row.delete_restore = Some(pending);
            row.phase = Phase::Uncertain;
            DeleteCallbackProgress::Uncertain
        }
    }
}

/// The outer service boundary first drains the exact callback that already owns a ticket.
/// Quarantined rows are excluded because neither callback replay nor physical restore retry
/// has been authorized for them.
pub(super) unsafe fn next_pending_delete() -> Option<usize> {
    let rows = &*core::ptr::addr_of!(LANES);
    let last = LAST_PENDING_DELETE.load(core::sync::atomic::Ordering::Relaxed);
    let after = (last != usize::MAX).then_some(last);
    let index = next_ready_pending_lane(rows.len(), after, |index| {
        let row = &rows[index];
        if index_for(row.instance) != Some(index) || row.delete_ticket.is_none() {
            return PendingLaneReadiness::Absent;
        }
        match row.phase {
            Phase::DeleteCompleted => PendingLaneReadiness::Ready,
            Phase::NestedRestore if row.delete_restore.as_ref()
                .is_some_and(|pending| pending.retryable) => PendingLaneReadiness::Ready,
            Phase::SchedulerYield if row.delete_yield.as_ref()
                .is_some_and(component_scheduler::PendingSchedulerYield::retryable) =>
                PendingLaneReadiness::Ready,
            Phase::DeletePrepared => {
                let Some(primary) = hosted_ingress_sources::primary_route(row.instance) else {
                    return PendingLaneReadiness::Blocked;
                };
                if matches!(runtime::ready_for_admission(primary), Ok(true)) {
                    PendingLaneReadiness::Ready
                } else {
                    PendingLaneReadiness::Blocked
                }
            }
            _ => PendingLaneReadiness::Absent,
        }
    })?;
    LAST_PENDING_DELETE.store(index, core::sync::atomic::Ordering::Relaxed);
    Some(rows[index].instance)
}

pub(super) unsafe fn has_pending_delete() -> bool {
    (&*core::ptr::addr_of!(LANES)).iter().enumerate().any(|(index, row)| {
        index_for(row.instance) == Some(index) && row.delete_ticket.is_some()
            && match row.phase {
            Phase::DeletePrepared | Phase::DeleteCompleted => true,
            Phase::NestedRestore => row.delete_restore.as_ref()
                .is_some_and(|pending| pending.retryable),
            Phase::SchedulerYield => row.delete_yield.as_ref()
                .is_some_and(component_scheduler::PendingSchedulerYield::retryable),
            _ => false,
        }
    })
}

pub(super) unsafe fn poll_pending_delete(instance_index: usize) -> DeleteCallbackProgress {
    let Some(index) = index_for(instance_index) else { return DeleteCallbackProgress::Uncertain; };
    let row = &(&*core::ptr::addr_of!(LANES))[index];
    if row.delete_ticket.is_none() { return DeleteCallbackProgress::Uncertain; }
    match row.phase {
        Phase::DeleteCompleted => DeleteCallbackProgress::Completed,
        Phase::DeletePrepared => match select(instance_index, SelectionPurpose::Callback) {
            Some(selection) => dispatch_callback(instance_index, &selection),
            None => DeleteCallbackProgress::Retained,
        },
        Phase::NestedRestore => retry_delete_restore(index),
        Phase::SchedulerYield => resume_delete_yield(index),
        _ => DeleteCallbackProgress::Uncertain,
    }
}

pub(super) unsafe fn completed_delete_ticket(instance_index: usize) -> Option<DynamicCallbackTicket> {
    let row = &(&*core::ptr::addr_of!(LANES))[index_for(instance_index)?];
    (row.phase == Phase::DeleteCompleted && row.delete_restore.is_none()
        && row.delete_unattributed_result.is_none()).then_some(row.delete_ticket?)
}

/// Called only after exact Object Manager retirement. A refused final acknowledgement leaves
/// the completed ticket in the class lane; pool reuse must not be inferred from a copied cap.
pub(super) unsafe fn acknowledge_completed_delete(
    instance_index: usize, ticket: DynamicCallbackTicket,
) -> bool {
    let Some(index) = index_for(instance_index) else { return false; };
    let row = &mut (&mut *core::ptr::addr_of_mut!(LANES))[index];
    if row.phase != Phase::DeleteCompleted || row.delete_ticket != Some(ticket)
        || row.delete_restore.is_some() || row.delete_unattributed_result.is_some() {
        return false;
    }
    row.delete_ticket = None;
    row.phase = Phase::Ready;
    hosted_file_owners::lane_freed(instance_index, row.domain);
    true
}

pub(super) unsafe fn select_control(instance_index: usize, irp: u64) -> Option<Selection> {
    use nt_hosted_runtime::{WorkerLaneDecision, WorkerLaneRequest};
    let WorkerLaneDecision::Existing(ordinal) =
        worker_decision(instance_index, WorkerLaneRequest::Control(irp)) else { return None; };
    let index = (&*core::ptr::addr_of!(LANES)).iter().position(|row| {
        row.instance == instance_index && row.ordinal == ordinal && row.current_irp.owns(irp)
    })?;
    select_index(instance_index, index, SelectionPurpose::Control(irp))
}

/// An idle, unclaimed worker for another lane's IRP control (#427).
pub(super) unsafe fn select_foreign_control(instance_index: usize) -> Option<Selection> {
    use nt_hosted_runtime::{WorkerLaneDecision, WorkerLaneRequest};
    let WorkerLaneDecision::Existing(ordinal) =
        worker_decision(instance_index, WorkerLaneRequest::ForeignControl) else { return None; };
    let index = (&*core::ptr::addr_of!(LANES)).iter().position(|row| {
        row.instance == instance_index && row.ordinal == ordinal
    })?;
    select_index(instance_index, index, SelectionPurpose::ForeignControl)
}

/// A canonical completed CONNECT first enters this worker for its ACK. A refused ACK leaves
/// the same IRP reserved here, so only its exact retry can use the lane thereafter.
pub(super) unsafe fn select_completion_control(instance_index: usize, irp: u64) -> Option<Selection> {
    if owns_irp(instance_index, irp) {
        select_control(instance_index, irp)
    } else {
        select_new(instance_index)
    }
}

pub(super) unsafe fn owns_irp(instance_index: usize, irp: u64) -> bool {
    // A duplicate claim is inconsistent but still blocks fallback to an unrelated lane.
    any_irp_claim(instance_index, irp)
}

pub(super) unsafe fn mark_entered(instance_index: usize, selection: &Selection,
    active_irp: Option<u64>, claim_irp: Option<u64>) -> bool {
    let Some(index) = index_for_selection(instance_index, selection) else { return false; };
    let row = &mut (&mut *core::ptr::addr_of_mut!(LANES))[index];
    if !matches!(row.phase, Phase::Ready | Phase::DeletePrepared)
        || row.route != Some(selection.route)
        || row.executive_shared != selection.shared || row.active_irp.is_some() { return false; }
    match selection.purpose {
        SelectionPurpose::New if row.phase != Phase::Ready
            || active_irp.is_none() || claim_irp != active_irp
            || !row.current_irp.admits_new() => return false,
        SelectionPurpose::Control(expected) if row.phase != Phase::Ready || claim_irp.is_some()
            || active_irp != Some(expected)
            || !row.current_irp.owns(expected) => return false,
        SelectionPurpose::Callback if row.phase != Phase::DeletePrepared
            || active_irp.is_some() || claim_irp.is_some() || !row.current_irp.admits_new()
            || row.delete_ticket.is_none() => return false,
        SelectionPurpose::ForeignControl if row.phase != Phase::Ready
            || active_irp.is_none() || claim_irp.is_some()
            || !row.current_irp.admits_new() => return false,
        _ => {}
    }
    row.phase = Phase::Entered;
    row.active_irp = active_irp;
    if let Some(irp) = claim_irp { row.current_irp.enter(irp); }
    trace_worker_entry(row, selection, active_irp);
    true
}

fn trace_worker_entry(row: &Lane, selection: &Selection, irp: Option<u64>) {
    static ENTRIES: [AtomicU64; 256] = [const { AtomicU64::new(0) }; 256];
    let Some(counter) = ENTRIES.get(row.instance) else { return; };
    let n = counter.fetch_add(1, Ordering::Relaxed) + 1;
    if n > 8 && !n.is_power_of_two() { return; }
    print_str(b"[class-worker-entry] n/instance/domain/cookie/ordinal/route/tcb/irp=");
    print_u64(n); print_str(b"/"); print_u64(row.instance as u64); print_str(b"/");
    print_u64(row.domain.domain_id.raw()); print_str(b"/");
    print_u64(row.domain.cookie); print_str(b"/");
    print_u64(row.ordinal); print_str(b"/");
    print_u64(selection.route.endpoint()); print_str(b"/");
    print_u64(selection.tcb); print_str(b"/");
    print_hex_u64(irp.unwrap_or(0)); print_str(b"\n");
}

pub(super) unsafe fn finish(instance_index: usize, selection: &Selection, completed: bool) {
    let Some(index) = index_for_selection(instance_index, selection) else { return; };
    let row = &mut (&mut *core::ptr::addr_of_mut!(LANES))[index];
    if row.phase == Phase::Entered && row.route == Some(selection.route)
        && row.executive_shared == selection.shared {
        row.phase = if completed { Phase::Ready } else { Phase::Uncertain };
        if completed { row.active_irp = None; }
        if completed && row.current_irp.admits_new() {
            hosted_file_owners::lane_freed(instance_index, row.domain);
        }
    }
}

/// `irp` needs this lane no more: its ACK ran here, or its File owner retired after a
/// synchronous terminal that owes no lane control (#427).
pub(super) unsafe fn release_irp(instance_index: usize, irp: u64) {
    if let Some(index) = index_for_irp(instance_index, irp) {
        let row = &mut (&mut *core::ptr::addr_of_mut!(LANES))[index];
        if row.phase == Phase::Ready && row.current_irp.release(irp) {
            hosted_file_owners::lane_freed(instance_index, row.domain);
        }
    }
}

/// A numeric thread handle can be reused after a domain retires. Retire only the worker whose
/// physical runtime still belongs to this exact live domain and row.
unsafe fn retirement_index(instance_index: usize,
    runtime: HostedDriverThreadRuntime) -> Result<Option<usize>, ()> {
    let inst = instance(instance_index).ok_or(())?;
    if runtime.instance != instance_index || instance_domain_identity(inst) != Some(runtime.domain)
        || inst.pml4 != runtime.pml4 { return Err(()); }
    let mut rows = (&*core::ptr::addr_of!(LANES)).iter().enumerate().filter(|(_, row)| {
        row.instance == instance_index && row.domain == runtime.domain
            && row.pml4 == runtime.pml4 && row.handle == runtime.handle
            && row.phase != Phase::Retired
    });
    let Some((index, row)) = rows.next() else { return Ok(None); };
    if rows.next().is_some() { return Err(()); }
    if row.tcb != runtime.tcb || row.reply_cap != runtime.reply_cap
        || row.route != runtime.ingress_route { return Err(()); }
    Ok(Some(index))
}

pub(super) unsafe fn begin_worker_retirement(instance_index: usize,
    runtime: HostedDriverThreadRuntime) -> bool {
    let Some(index) = (match retirement_index(instance_index, runtime) {
        Ok(index) => index,
        Err(()) => return false,
    }) else { return true; };
    let row = &mut (&mut *core::ptr::addr_of_mut!(LANES))[index];
    if !matches!(row.phase, Phase::Ready | Phase::Retiring) || !row.current_irp.admits_new()
        || row.active_irp.is_some() || row.delete_ticket.is_some() {
        return false;
    }
    row.phase = Phase::Retiring;
    true
}

pub(super) unsafe fn finish_worker_retirement(instance_index: usize,
    runtime: HostedDriverThreadRuntime) {
    let Ok(Some(index)) = retirement_index(instance_index, runtime) else { return; };
    let row = &mut (&mut *core::ptr::addr_of_mut!(LANES))[index];
    if row.phase == Phase::Retiring { row.phase = Phase::Retired; }
}

/// Only the dedicated class worker has this bank. Every ordinary worker has the scratch page,
/// so a zero marker on unrelated workers is safe to read. The parent primary has no worker stack.
pub(super) fn current_component_bank() -> Option<u64> {
    current_worker_lane_bank(SCRATCH_BANK_OFFSET, BANK_OFFSET)
}

pub(super) fn current_jump_buffer() -> Option<*mut u64> {
    current_component_bank().map(|shared| (shared + JUMP_OFFSET) as *mut u64)
}

pub(super) fn current_component_arg() -> Option<u64> {
    current_component_bank().map(|shared| shared + (ARG_OFFSET - BANK_OFFSET))
}

pub(super) unsafe fn executive_arg_for_shared(shared: u64) -> Option<u64> {
    (&*core::ptr::addr_of!(LANES)).iter().find(|row| {
        row.executive_shared == shared && row.phase != Phase::Retired
    }).map(|row| row.executive_shared + (ARG_OFFSET - BANK_OFFSET))
}

unsafe extern "win64" fn entry(shared: u64) {
    let ready = [read_volatile((shared + 0x80) as *const u64),
        read_volatile((shared + 0x88) as *const u64),
        read_volatile((shared + 0x90) as *const u64), shared,
        read_volatile((shared + 0x98) as *const u64)];
    crate::spawn_hosts::component_dispatch_loop_with_ready(
        shared, shared, SH_REQ_STATUS, LABEL, execute, Some(ready))
}

unsafe fn execute(request: &crate::spawn_hosts::DispatchReq) -> (i32, u64) {
    let shared = request.drv;
    if current_component_bank() != Some(shared) { return (STATUS_INVALID_PARAMETER, 0); }
    if request.sel == FSD_DISPATCH_DYNAMIC_OBJECT {
        let callback = read_volatile((shared + SH_REQ_MINOR) as *const u64);
        if callback == 0 { return (STATUS_INVALID_PARAMETER, 0); }
        let Some(jb) = current_jump_buffer() else { return (STATUS_INVALID_HANDLE, 0); };
        let boundary = read_volatile((FSD_SHARED_VADDR + SH_SEH_FOREIGN_CALL16_VA) as *const u64);
        if boundary == 0 { return (STATUS_INVALID_DEVICE_REQUEST, 0); }
        write_volatile(jb, 0);
        write_volatile(jb.add(1), 0);
        write_volatile(jb.add(2), 0);
        let mut args = [0u64; 12];
        for (argument, slot) in args.iter_mut().zip(OBJECT_ARGUMENT_SLOTS) {
            *argument = read_volatile((shared + slot) as *const u64);
        }
        fsd_guarded_call_vector(callback, args.as_ptr(), 12, jb, boundary);
        if read_volatile(jb.add(2)) != 0 { return (STATUS_UNSUCCESSFUL, 0); }
        return (STATUS_SUCCESS, 0);
    }
    let irp = read_volatile((shared + SH_REQ_CONTROL_ID) as *const u64);
    if matches!(request.sel, FSD_DISPATCH_COPY_MUTABLE_INPUT | FSD_DISPATCH_COPY_COMPLETION
        | FSD_DISPATCH_ACK_COMPLETION | FSD_DISPATCH_CANCEL_IRP) {
        if irp == 0 { return (STATUS_INVALID_PARAMETER, 0); }
        let offset = read_volatile((shared + SH_REQ_FSCTL) as *const u64);
        let capacity = read_volatile((shared + SH_REQ_OUTLEN) as *const u64);
        return match request.sel {
            FSD_DISPATCH_COPY_MUTABLE_INPUT =>
                hosted_mutable_input_completion::copy(irp, offset, capacity),
            FSD_DISPATCH_COPY_COMPLETION => copy_pending_irp_completion(irp, offset, capacity),
            FSD_DISPATCH_CANCEL_IRP => {
                let cancelled = cancel_pending_irp(irp);
                (if cancelled { STATUS_SUCCESS } else { STATUS_INVALID_PARAMETER },
                    u64::from(cancelled))
            }
            FSD_DISPATCH_ACK_COMPLETION => {
                let acknowledged = if let Some(graph_released) =
                    hosted_mutable_input_completion::graph_released(irp) {
                    (graph_released || acknowledge_pending_irp_completion(irp))
                        && hosted_mutable_input_completion::acknowledge(irp)
                } else { acknowledge_pending_irp_completion(irp) };
                (if acknowledged { STATUS_SUCCESS } else { STATUS_INVALID_PARAMETER }, 0)
            }
            _ => unreachable!(),
        };
    }
    // Ordinary IRPs reach this lane while the primary is parked (#427 B), not only the HOOK
    // and class CREATE it was built for; it dispatches every major the primary does.
    if !nt_hosted_runtime::worker_lane_dispatches_major(request.sel) {
        return (STATUS_INVALID_PARAMETER, 0);
    }
    let driver = read_volatile((shared + SH_DRVOBJ) as *const u64);
    if driver == 0 || component_pool_allocation_capacity(driver)
        .is_none_or(|bytes| bytes < WDM_X64_DRIVER_OBJECT_SIZE as u64) {
        return (STATUS_INVALID_HANDLE, 0);
    }
    let handler = read_unaligned((driver + WDM_X64_DRIVER_MAJOR_FUNCTION_OFFSET as u64
        + request.sel * 8) as *const u64);
    if handler == 0 { return (STATUS_INVALID_DEVICE_REQUEST as i32, 0); }
    let mut disposition = nt_hosted_runtime::HostedIrqIrpTargetDisposition::NoEntry;
    run_irp_with_bank(&PrimaryPumpIrpTransport, request.sel, handler,
        shared, shared + REQUEST_OFFSET, &mut disposition)
}
