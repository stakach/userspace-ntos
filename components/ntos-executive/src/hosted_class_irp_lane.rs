//! Independent ordinary dispatch for a class PortDO reached by i8042's HOOK work item.
//!
//! The class primary thread can be parked in AddDevice waiting for CONNECT. Its shared request
//! bank and Reply are still owned by that AddDevice. This lane retains a different physical TCB,
//! Reply, route and bank before admitting the nested class IRP.

use super::*;
use crate::spawn_hosts::shared_ingress::owner::runtime;
use nt_component_suspension::{peer_registry::PeerRoute, NestedRestoreChain,
    NestedRestoreResultKey};
use nt_object_manager::hosted_dynamic_type::{DynamicDeleteTicket, DynamicObjectLease};
use nt_component_suspension::{next_ready_pending_lane, PendingLaneReadiness};
use core::sync::atomic::AtomicUsize;

const LABEL: u64 = 0x7bd;
pub(super) const FSD_DISPATCH_DYNAMIC_DELETE: u64 = u64::MAX - 0x7bd;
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
    route: Option<PeerRoute>,
    component_shared: u64,
    executive_shared: u64,
    phase: Phase,
    current_irp: nt_hosted_runtime::WorkerIrpClaim,
    startup_dispatch: Option<nt_component_suspension::LaneDispatchIdentity>,
    delete_ticket: Option<DynamicDeleteTicket>,
    delete_restore: Option<PendingDeleteRestore>,
    delete_unattributed_result: Option<crate::spawn_hosts::PumpResult>,
    delete_yield: Option<component_scheduler::PendingSchedulerYield>,
    /// The startup pump, retained mid scheduler-yield while the lane is still `Preparing`.
    startup_yield: Option<component_scheduler::PendingSchedulerYield>,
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

pub(super) unsafe fn prepare(instance_index: usize) -> Result<(), nt_status::NtStatus> {
    if let Some(index) = index_for(instance_index) {
        // A startup whose scheduler yield kept the worker held continues here; until it
        // finishes the lane is still starting, which is the busy result its callers retry.
        if let Some(pending) = (&mut *core::ptr::addr_of_mut!(LANES))[index].startup_yield.take() {
            let result = settle_startup(index,
                component_scheduler::resume_scheduler_yield(pending));
            return finish_startup(index, result);
        }
        let row = &(&*core::ptr::addr_of!(LANES))[index];
        return if row.phase == Phase::Ready && row.route.is_some_and(|route|
            matches!(runtime::ready_for_admission(route), Ok(true))) { Ok(()) }
            else { Err(nt_status::NtStatus::DEVICE_BUSY) };
    }
    let inst = instance(instance_index).ok_or(nt_status::NtStatus::DEVICE_NOT_CONNECTED)?;
    if !inst.ready || inst.faulted { return Err(nt_status::NtStatus::DEVICE_NOT_CONNECTED); }
    let domain = instance_domain_identity(inst).ok_or(nt_status::NtStatus::INVALID_HANDLE)?;
    let _durable = crate::allocator::enter_durable();
    let index = {
        let rows = &mut *core::ptr::addr_of_mut!(LANES);
        rows.try_reserve(1).map_err(|_| nt_status::NtStatus::INSUFFICIENT_RESOURCES)?;
        let ordinal = ORDINAL_BIT | (rows.len() as u64).checked_add(1)
            .ok_or(nt_status::NtStatus::INSUFFICIENT_RESOURCES)?;
        rows.push(Lane { instance: instance_index, domain, pml4: inst.pml4, ordinal, handle: 0,
            route: None, component_shared: 0, executive_shared: 0, phase: Phase::Preparing,
            current_irp: nt_hosted_runtime::WorkerIrpClaim::idle(), startup_dispatch: None,
            delete_ticket: None, delete_restore: None, delete_unattributed_result: None,
            delete_yield: None, startup_yield: None });
        rows.len() - 1
    };
    let result = construct(index, inst);
    finish_startup(index, result)
}

/// The startup's state after one slice: started, still owed its scheduler yield, or failed.
enum Startup { Ready, Pending }

unsafe fn finish_startup(index: usize, result: Result<Startup, u32>) -> Result<(), nt_status::NtStatus> {
    let row = &mut (&mut *core::ptr::addr_of_mut!(LANES))[index];
    match result {
        Ok(Startup::Pending) => {
            let retryable = row.startup_yield.as_ref()
                .is_some_and(component_scheduler::PendingSchedulerYield::retryable);
            if !retryable { row.phase = Phase::Uncertain; }
            Err(nt_status::NtStatus::DEVICE_BUSY)
        }
        Ok(Startup::Ready) => {
            row.phase = Phase::Ready;
            trace_startup_return(row, 0);
            Ok(())
        }
        Err(status) => {
            row.phase = Phase::Uncertain;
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
        // A RecvFirst startup parks no outer parent and runs no child work: anything else is
        // an uncertain entered startup, fenced with the lane.
        _ => return Err(STATUS_INVALID_HANDLE as u32),
    };
    let row = &(&*core::ptr::addr_of!(LANES))[index];
    if !pump.completed || pump.status != STATUS_SUCCESS
        || pump.startup_stack_receipt != Some([row.ordinal, row.domain.domain_id.raw(),
            row.domain.cookie, row.component_shared, row.handle]) {
        return Err(STATUS_INVALID_HANDLE as u32);
    }
    Ok(Startup::Ready)
}

fn trace_startup_return(row: &Lane, status: u32) {
    static COUNT: AtomicU64 = AtomicU64::new(0);
    if COUNT.fetch_add(1, Ordering::Relaxed) >= 16 { return; }
    print_str(b"[class-startup-return] instance/ordinal/phase/status=");
    print_u64(row.instance as u64); print_str(b"/");
    print_u64(row.ordinal); print_str(b"/");
    print_u64(match row.phase { Phase::Ready => 1, Phase::Uncertain => 2, _ => 0 });
    print_str(b"/"); print_hex(status); print_str(b"\n");
}

unsafe fn construct(index: usize, inst: DriverInstance) -> Result<Startup, u32> {
    let (instance_index, domain, ordinal) = {
        let row = &(&*core::ptr::addr_of!(LANES))[index];
        (row.instance, row.domain, row.ordinal)
    };
    hosted_driver_thread_runtimes_mut().try_reserve(1)
        .map_err(|_| STATUS_INSUFFICIENT_RESOURCES as u32)?;
    let slot = allocate_hosted_driver_component_slot(instance_index)
        .ok_or(STATUS_INSUFFICIENT_RESOURCES as u32)?;
    let shared = hosted_worker_component_base_for_slot(slot)
        .and_then(|base| base.checked_add(BANK_OFFSET))
        .ok_or(STATUS_INSUFFICIENT_RESOURCES as u32)?;
    let handle = hosted_driver_thread_table_mut(instance_index)
        .ok_or(STATUS_INSUFFICIENT_RESOURCES as u32)?
        .create(entry as *const () as u64, shared)
        .map_err(|error| hosted_driver_thread_error_status(error) as u32)?;
    (&mut *core::ptr::addr_of_mut!(LANES))[index].handle = handle;
    let spawn = spawn_hosted_driver_worker_thread_with_shared_bank(
        instance_index, inst, handle, slot, entry as *const () as u64, shared,
        Some(HostedWorkerSharedBankSpec { offset: BANK_OFFSET, frames: FSD_SHARED_FRAMES,
            arg_offset: Some(ARG_OFFSET) }),
    ).ok_or(STATUS_INSUFFICIENT_RESOURCES as u32)?;
    let bank = spawn.shared_bank.ok_or(STATUS_INVALID_HANDLE as u32)?;
    if bank.component != shared || bank.arg_component
        != hosted_worker_component_base_for_slot(slot).and_then(|base| base.checked_add(ARG_OFFSET))
        || bank.arg_executive.is_none() { return Err(STATUS_INVALID_HANDLE as u32); }
    hosted_driver_thread_table_mut(instance_index)
        .ok_or(STATUS_INVALID_HANDLE as u32)?
        .attach_tcb(handle, spawn.tcb)
        .map_err(|error| hosted_driver_thread_error_status(error) as u32)?;
    let worker = HostedDriverThreadRuntime {
        instance: instance_index, domain, handle, tcb: spawn.tcb, pml4: inst.pml4,
        reply_cap: spawn.reply_cap, ingress_route: None, construction: spawn.construction,
        component_slot: spawn.component_slot, exec_alias_slot: spawn.exec_alias_slot,
        component_scratch_va: spawn.component_scratch_va, exec_scratch_va: spawn.exec_scratch_va,
        raw_cnode: spawn.raw_cnode, cnode: spawn.cnode, sched_context: spawn.sched_context,
    };
    hosted_driver_thread_runtimes_mut().push(worker);
    {
        let row = &mut (&mut *core::ptr::addr_of_mut!(LANES))[index];
        row.component_shared = shared;
        row.executive_shared = bank.executive;
    }
    hosted_thread_resources::enter_shared(spawn.construction, spawn.reply_cap);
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
    let startup = runtime::start_bootstrap(route, spawn.cnode, spawn.sched_context)
        .map_err(|_| STATUS_INVALID_HANDLE as u32)?;
    (&mut *core::ptr::addr_of_mut!(LANES))[index].startup_dispatch = Some(startup);
    let caller = hosted_thread_resources::registry_caller(worker)?;
    let ch = channel(index, worker, crate::spawn_hosts::InitialAction::RecvFirst)?;
    settle_startup(index, component_scheduler::hosted_component_pump_with_caller_retained(&ch, caller))
}

unsafe fn channel(index: usize, worker: HostedDriverThreadRuntime,
    initial: crate::spawn_hosts::InitialAction) -> Result<crate::spawn_hosts::PumpChannel, u32> {
    let row = &(&*core::ptr::addr_of!(LANES))[index];
    let route = row.route.ok_or(STATUS_INVALID_HANDLE as u32)?;
    let inst = instance(row.instance).ok_or(STATUS_INVALID_HANDLE as u32)?;
    let window = ExecVaWindow::try_for_instance(row.instance).ok_or(STATUS_INVALID_HANDLE as u32)?;
    Ok(crate::spawn_hosts::PumpChannel {
        initial_root_dispatch: None,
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

unsafe fn select(instance_index: usize, purpose: SelectionPurpose) -> Option<Selection> {
    let index = index_for(instance_index)?;
    let row = &(&*core::ptr::addr_of!(LANES))[index];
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
        request: row.executive_shared + REQUEST_OFFSET, label: LABEL, purpose })
}

pub(super) unsafe fn select_new(instance_index: usize) -> Option<Selection> {
    select(instance_index, SelectionPurpose::New)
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

/// Read-only readiness of this exact instance's existing dispatch worker. `prepare` still owns
/// startup and the final provider admission.
pub(super) unsafe fn ordinary_ready(instance_index: usize) -> bool {
    let Some(index) = index_for(instance_index) else { return false; };
    let row = &(&*core::ptr::addr_of!(LANES))[index];
    row.phase == Phase::Ready && row.current_irp.admits_new()
        && worker(instance_index, row.ordinal).is_some()
        && row.route.is_some_and(|route|
            matches!(runtime::ready_for_admission(route), Ok(true)))
}

/// A retained worker startup needs one owned retry even without a lane-idle event.
pub(super) unsafe fn startup_retry_progress(
    instance_index: usize,
) -> Option<component_scheduler::PendingSchedulerProgress> {
    index_for(instance_index).and_then(|index| {
        (&*core::ptr::addr_of!(LANES))[index].startup_yield.as_ref()
            .and_then(component_scheduler::PendingSchedulerYield::retry_progress)
    })
}

pub(super) unsafe fn select_callback(instance_index: usize) -> Option<Selection> {
    select(instance_index, SelectionPurpose::Callback)
}

/// The destination is already part of the durable class lane. The registry's claim and this
/// store are one memory-only transition; no provider callback can start with a stack-only ticket.
pub(super) unsafe fn claim_delete(
    instance_index: usize, selection: &Selection, lease: DynamicObjectLease,
) -> bool {
    let Some(index) = index_for(instance_index) else { return false; };
    let row = &mut (&mut *core::ptr::addr_of_mut!(LANES))[index];
    if row.phase != Phase::Ready || !matches!(selection.purpose, SelectionPurpose::Callback)
        || row.route != Some(selection.route) || row.executive_shared != selection.shared
        || !row.current_irp.admits_new() || row.delete_ticket.is_some()
    { return false; }
    let Some(registry) = hosted_driver_dynamic_type::registry_mut() else { return false; };
    if registry.take_delete_into(lease, &mut row.delete_ticket).is_err() { return false; }
    row.phase = Phase::DeletePrepared;
    true
}

/// Execute one PASSIVE_LEVEL callback on the worker's independent TCB, Reply, and bank. The
/// claimed callback ticket is retained in this lane before entering the uncertain native effect.
pub(super) unsafe fn dispatch_callback(
    instance_index: usize, selection: &Selection,
) -> DeleteCallbackProgress {
    let Some(index) = index_for(instance_index) else { return DeleteCallbackProgress::Retained; };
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
    write_volatile((selection.shared + SH_REQ_MAJOR) as *mut u64, FSD_DISPATCH_DYNAMIC_DELETE);
    write_volatile((selection.shared + SH_REQ_MINOR) as *mut u64, callback);
    write_volatile((selection.shared + SH_REQ_FILEID) as *mut u64, object);
    write_volatile((selection.shared + SH_REQ_STATUS) as *mut i32, 0);
    write_volatile((selection.shared + SH_REQ_INFO) as *mut u64, 0);
    if instance_domain_identity(inst) != Some((&*core::ptr::addr_of!(LANES))[index].domain)
        || !mark_entered(instance_index, selection, None)
    { return DeleteCallbackProgress::Retained; }
    settle_delete_pump(index, component_scheduler::hosted_component_pump_with_caller_retained(&ch, caller))
}

/// Own every outcome of the entered DeleteProcedure pump, on first entry and on resume.
unsafe fn settle_delete_pump(
    index: usize, pump: component_scheduler::HostedPumpRestore,
) -> DeleteCallbackProgress {
    match pump {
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
        | component_scheduler::HostedPumpRestore::ParkedDispatchWait(_) => {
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

pub(super) unsafe fn completed_delete_ticket(instance_index: usize) -> Option<DynamicDeleteTicket> {
    let row = &(&*core::ptr::addr_of!(LANES))[index_for(instance_index)?];
    (row.phase == Phase::DeleteCompleted && row.delete_restore.is_none()
        && row.delete_unattributed_result.is_none()).then_some(row.delete_ticket?)
}

/// Called only after exact Object Manager retirement. A refused final acknowledgement leaves
/// the completed ticket in the class lane; pool reuse must not be inferred from a copied cap.
pub(super) unsafe fn acknowledge_completed_delete(
    instance_index: usize, ticket: DynamicDeleteTicket,
) -> bool {
    let Some(index) = index_for(instance_index) else { return false; };
    let row = &mut (&mut *core::ptr::addr_of_mut!(LANES))[index];
    if row.phase != Phase::DeleteCompleted || row.delete_ticket != Some(ticket)
        || row.delete_restore.is_some() || row.delete_unattributed_result.is_some() {
        return false;
    }
    row.delete_ticket = None;
    row.phase = Phase::Ready;
    true
}

pub(super) unsafe fn select_control(instance_index: usize, irp: u64) -> Option<Selection> {
    select(instance_index, SelectionPurpose::Control(irp))
}

/// An idle, unclaimed worker for another lane's IRP control (#427).
pub(super) unsafe fn select_foreign_control(instance_index: usize) -> Option<Selection> {
    select(instance_index, SelectionPurpose::ForeignControl)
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
    index_for(instance_index).is_some_and(|index| {
        let row = &(&*core::ptr::addr_of!(LANES))[index];
        row.current_irp.owns(irp) && row.phase != Phase::Retired
    })
}

pub(super) unsafe fn mark_entered(instance_index: usize, selection: &Selection,
    irp: Option<u64>) -> bool {
    let Some(index) = index_for(instance_index) else { return false; };
    let row = &mut (&mut *core::ptr::addr_of_mut!(LANES))[index];
    if !matches!(row.phase, Phase::Ready | Phase::DeletePrepared)
        || row.route != Some(selection.route)
        || row.executive_shared != selection.shared { return false; }
    match selection.purpose {
        SelectionPurpose::New if row.phase != Phase::Ready
            || irp.is_none() || !row.current_irp.admits_new() => return false,
        SelectionPurpose::Control(expected) if row.phase != Phase::Ready || irp.is_some()
            || !row.current_irp.owns(expected) => return false,
        SelectionPurpose::Callback if row.phase != Phase::DeletePrepared
            || irp.is_some() || !row.current_irp.admits_new()
            || row.delete_ticket.is_none() => return false,
        SelectionPurpose::ForeignControl if row.phase != Phase::Ready || irp.is_some()
            || !row.current_irp.admits_new() => return false,
        _ => {}
    }
    row.phase = Phase::Entered;
    if let Some(irp) = irp { row.current_irp.enter(irp); }
    true
}

pub(super) unsafe fn finish(instance_index: usize, selection: &Selection, completed: bool) {
    let Some(index) = index_for(instance_index) else { return; };
    let row = &mut (&mut *core::ptr::addr_of_mut!(LANES))[index];
    if row.phase == Phase::Entered && row.route == Some(selection.route)
        && row.executive_shared == selection.shared {
        row.phase = if completed { Phase::Ready } else { Phase::Uncertain };
    }
}

/// `irp` needs this lane no more: its ACK ran here, or its File owner retired after a
/// synchronous terminal that owes no lane control (#427).
pub(super) unsafe fn release_irp(instance_index: usize, irp: u64) {
    if let Some(index) = index_for(instance_index) {
        let row = &mut (&mut *core::ptr::addr_of_mut!(LANES))[index];
        if row.phase == Phase::Ready && row.current_irp.release(irp) {
            hosted_file_owners::lane_freed(instance_index, row.domain);
        }
    }
}

pub(super) unsafe fn begin_worker_retirement(instance_index: usize, handle: u64) -> bool {
    let Some(row) = (&mut *core::ptr::addr_of_mut!(LANES)).iter_mut()
        .find(|row| row.instance == instance_index && row.handle == handle)
    else { return true; };
    if !matches!(row.phase, Phase::Ready | Phase::Retiring) || !row.current_irp.admits_new()
        || row.delete_ticket.is_some() {
        return false;
    }
    row.phase = Phase::Retiring;
    true
}

pub(super) unsafe fn finish_worker_retirement(instance_index: usize, handle: u64) {
    if let Some(row) = (&mut *core::ptr::addr_of_mut!(LANES)).iter_mut()
        .find(|row| row.instance == instance_index && row.handle == handle) {
        if row.phase == Phase::Retiring { row.phase = Phase::Retired; }
    }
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
    if request.sel == FSD_DISPATCH_DYNAMIC_DELETE {
        let callback = read_volatile((shared + SH_REQ_MINOR) as *const u64);
        let object = read_volatile((shared + SH_REQ_FILEID) as *const u64);
        if callback == 0 || object == 0 { return (STATUS_INVALID_PARAMETER, 0); }
        let Some(jb) = current_jump_buffer() else { return (STATUS_INVALID_HANDLE, 0); };
        let boundary = read_volatile((FSD_SHARED_VADDR + SH_SEH_FOREIGN_CALL16_VA) as *const u64);
        if boundary == 0 { return (STATUS_INVALID_DEVICE_REQUEST, 0); }
        write_volatile(jb, 0);
        write_volatile(jb.add(1), 0);
        write_volatile(jb.add(2), 0);
        let args = [object, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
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
    run_irp_with_bank(&PrimaryPumpIrpTransport, request.sel, handler, shared, shared + REQUEST_OFFSET)
}
