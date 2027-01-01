//! `IoQueueWorkItem` and `ExQueueWorkItem` routines run on worker threads of the driver's own
//! domain, beside its dispatch routines (#1316).
//!
//! The exports publish an item in the driver's ring. Root owns the ring's other end: it starts or
//! wakes a worker, and hands it one item for each request the worker makes. The worker is an
//! ordinary driver system thread, so its routine may wait, send IRPs and call other drivers.

use super::*;
use crate::spawn_hosts::shared_ingress::owner::runtime;
use nt_hosted_runtime::work_item_workers::{
    WorkItemWorkerStep, WorkItemWorkerStop, WorkItemWorkers,
};

pub(super) const LABEL: u64 = 0x7FB;
/// An item was published.
const QUEUED: u64 = 1;
/// The worker's last routine returned. Give it the next item, if there is one.
const NEXT: u64 = 2;
/// The free workers of a domain wait on this event.
const EVENT_VA: u64 = FSD_DATA_VADDR + FSD_DATA_WORK_ITEM_EVENT_OFF;
const EVENT_BYTES: u64 = 24;
const WORKER_THREAD_RETURNED_AT_BAD_IRQL: u32 = 0xE1;
/// The answer that ends a worker of an unloaded driver.
const STATUS_THREAD_IS_TERMINATING: i32 = 0xC000_004Bu32 as i32;

unsafe fn request(operation: u64) -> (i32, u64, u64, u64) {
    let (_, status, routine, arg0, arg1) = call_on4_raw((LABEL << 12) | 4, operation, 0, 0, 0);
    (status as u32 as i32, routine, arg0, arg1)
}

/// Driver side: tell root about a published item. The interrupt lane cannot; root's own pass
/// finds what that lane queued.
pub(super) unsafe fn queued() {
    if hosted_irq_lane_context().is_none() {
        let _ = request(QUEUED);
    }
}

/// Driver side: the start routine of a worker.
extern "win64" fn work(_context: u64) {
    loop {
        let (status, routine, arg0, arg1) = unsafe { request(NEXT) };
        if status != STATUS_SUCCESS {
            return;
        }
        if routine == 0 {
            if s_ke_wait_for_single_object(EVENT_VA, 0, 0, 0, 0) != STATUS_SUCCESS {
                return;
            }
            continue;
        }
        unsafe {
            call_hosted_pe(routine, &[arg0, arg1]);
            let irql = hosted_current_irql();
            if irql != PASSIVE_LEVEL {
                crate::provider_bugcheck::report(
                    WORKER_THREAD_RETURNED_AT_BAD_IRQL, [routine, u64::from(irql), arg0, 0],
                );
            }
        }
    }
}

/// What root owes for a routine that is running.
type Owed = Option<HostedProviderNdisWorkItemDispatch>;

struct Pool {
    instance: usize,
    domain: HostedDomainIdentity,
    workers: WorkItemWorkers<Owed>,
}

static mut POOLS: Vec<Pool> = Vec::new();

fn pools() -> &'static mut Vec<Pool> {
    // Every caller runs on the serialized root owner.
    unsafe { &mut *core::ptr::addr_of_mut!(POOLS) }
}

fn pool(instance: usize, domain: HostedDomainIdentity) -> Option<&'static mut Pool> {
    pools().iter_mut().find(|pool| pool.instance == instance && pool.domain == domain)
}

/// An item that root cannot hand over or settle fails its driver, like a routine that crashed.
unsafe fn fail_driver(instance: usize, status: i32, stage: &'static [u8]) {
    register_instance_ready(instance, false);
    print_str(b"[work-item] driver failed instance=");
    print_u64(instance as u64);
    print_str(b" driver=");
    print_instance_driver_name(instance);
    print_str(b" stage=");
    print_str(stage);
    print_str(b" status=0x");
    print_hex(status as u32);
    print_str(b"\n");
}

unsafe fn worker_is_live(instance: usize, thread: u64) -> bool {
    (&*core::ptr::addr_of!(HOSTED_DRIVER_THREAD_TABLES)).as_ref()
        .and_then(|tables| tables.get(instance))
        .and_then(|table| table.get(thread))
        .is_some_and(|row| row.exit_status.is_none())
}

unsafe fn ensure_pool(
    instance: usize, inst: DriverInstance, domain: HostedDomainIdentity,
) -> Option<&'static mut Pool> {
    if pool(instance, domain).is_none() {
        let _durable = crate::allocator::enter_durable();
        // A row of this slot's previous driver has no thread any more.
        pools().retain(|pool| pool.instance != instance);
        pools().try_reserve(1).ok()?;
        let event = component_to_exec_va_for_instance(instance, inst, EVENT_VA, EVENT_BYTES)?;
        kevent::init_kevent(event as *mut u8, kevent::EventKind::Synchronization, false);
        pools().push(Pool { instance, domain, workers: WorkItemWorkers::new() });
    }
    let pool = pool(instance, domain)?;
    if pool.workers.retain_live(|thread| worker_is_live(instance, thread)) {
        fail_driver(instance, STATUS_UNSUCCESSFUL, b"routine");
        return None;
    }
    Some(pool)
}

/// Wake one free worker. The event stays set for a worker that does not wait yet.
unsafe fn wake_worker(instance: usize, inst: DriverInstance) {
    if let Some(event) = component_to_exec_va_for_instance(instance, inst, EVENT_VA, EVENT_BYTES) {
        kevent::kevent_set(event as *mut u8);
        let _ = wake_hosted_driver_waiters_for_instance(instance, b"work-item");
    }
}

/// `DriverUnload` returned and the driver has no device left: end its workers after the items it
/// queued. True when none is left. Each worker that ends brings root back to ask again.
pub(super) unsafe fn stop(instance_index: usize, domain: HostedDomainIdentity) -> bool {
    let Some(inst) = instance(instance_index).filter(|inst| inst.exec_shared_va != 0) else {
        return true;
    };
    let items = !inst.faulted
        && hosted_work_queue_admission(inst.exec_shared_va).peek_ready().is_some();
    let Some(pool) = pool(instance_index, domain) else {
        if items { provide_worker(instance_index); }
        return !items;
    };
    if pool.workers.retain_live(|thread| worker_is_live(instance_index, thread)) {
        fail_driver(instance_index, STATUS_UNSUCCESSFUL, b"routine");
    }
    let step = pool.workers.stop();
    if items {
        provide_worker(instance_index);
        return false;
    }
    match step {
        WorkItemWorkerStop::Ended => pools().retain(|pool| pool.instance != instance_index),
        WorkItemWorkerStop::Wake => wake_worker(instance_index, inst),
        WorkItemWorkerStop::Wait => {}
    }
    step == WorkItemWorkerStop::Ended
}

/// See that a worker comes for the oldest waiting item of one driver.
unsafe fn provide_worker(instance_index: usize) {
    let Some(inst) = instance_ref(instance_index) else { return; };
    if inst.faulted || inst.exec_shared_va == 0
        || hosted_work_queue_admission(inst.exec_shared_va).peek_ready().is_none()
        || hosted_ingress_sources::primary_route(instance_index).is_none()
    {
        return;
    }
    let inst = *inst;
    let Some(domain) = instance_domain_identity(inst) else { return; };
    let Some(pool) = ensure_pool(instance_index, inst, domain) else { return; };
    match pool.workers.step() {
        WorkItemWorkerStep::Wake => wake_worker(instance_index, inst),
        WorkItemWorkerStep::Start => {
            if let Err(status) = start_worker(instance_index, inst, domain) {
                static FAILURES: AtomicU64 = AtomicU64::new(0);
                if FAILURES.fetch_add(1, Ordering::Relaxed) < 16 {
                    print_str(b"[work-item] worker not started instance=");
                    print_u64(instance_index as u64);
                    print_str(b" status=0x");
                    print_hex(status as u32);
                    print_str(b"\n");
                }
            }
        }
        WorkItemWorkerStep::Wait => {}
    }
}

#[inline(never)]
unsafe fn start_worker(
    instance: usize, inst: DriverInstance, domain: HostedDomainIdentity,
) -> Result<(), i32> {
    let target = hosted_thread_resources::internal_system_target().map_err(|status| status as i32)?;
    let built = build_hosted_driver_thread(
        instance, inst, domain, work as *const () as usize as u64, 0, target,
    )?;
    let route = enroll_hosted_driver_thread(built)?;
    let _durable = crate::allocator::enter_durable();
    // The worker's first request must find its row.
    if !pool(instance, domain).is_some_and(|pool| pool.workers.add(built.handle)) {
        hosted_thread_resources::cancel_unstarted(built.construction);
        return Err(STATUS_INSUFFICIENT_RESOURCES);
    }
    match runtime::start_autonomous(route, built.cnode, built.sched_context, || Ok(())) {
        Ok(()) => {
            HOSTED_DRIVER_SYSTEM_THREAD_SPAWNS.fetch_add(1, Ordering::Relaxed);
            print_str(b"[work-item] worker started instance=");
            print_u64(instance as u64);
            print_str(b" driver=");
            print_instance_driver_name(instance);
            print_str(b" route=");
            print_u64(route.badge());
            print_str(b"\n");
            Ok(())
        }
        Err(failure) => {
            if let Some(pool) = pool(instance, domain) {
                pool.workers.retain_live(|thread| thread != built.handle);
            }
            if !matches!(failure, runtime::ProtocolStartFailure::ResumeUncertain(_)) {
                hosted_thread_resources::cancel_unstarted(built.construction);
            }
            Err(STATUS_UNSUCCESSFUL)
        }
    }
}

struct Item {
    routine: u64,
    arguments: [u64; 2],
    owed: Owed,
}

/// Take the oldest item out of the ring. Its slot is free afterwards.
unsafe fn take_item(instance: usize, shared: u64) -> Result<Option<Item>, &'static [u8]> {
    let admission = hosted_work_queue_admission(shared);
    let Some(ready) = admission.claim_ready() else { return Ok(None); };
    let slot = hosted_work_queue_slot(shared, ready.sequence());
    let field = |offset: u64| unsafe { read_volatile((slot + offset) as *const u64) };
    let (kind, work_item, routine) = (
        field(SH_WORK_QUEUE_ENTRY_KIND),
        field(SH_WORK_QUEUE_ENTRY_WORK_ITEM),
        field(SH_WORK_QUEUE_ENTRY_ROUTINE),
    );
    let arguments = [field(SH_WORK_QUEUE_ENTRY_ARG0), field(SH_WORK_QUEUE_ENTRY_ARG1)];
    if admission.acknowledge(ready).is_err() {
        return Err(b"slot");
    }
    let owed = if kind == HOSTED_WORK_QUEUE_KIND_EX {
        begin_hosted_provider_ndis_work_item_dispatch(instance, work_item, arguments[0])
            .map_err(|_| &b"ndis-begin"[..])?
    } else {
        None
    };
    Ok(Some(Item { routine, arguments, owed }))
}

unsafe fn next(
    ch: &crate::spawn_hosts::PumpChannel, reply: u64, badge: u64,
) -> Result<[u64; 3], i32> {
    let (index, inst) = instance_for_pump_channel(ch, reply).ok_or(STATUS_ACCESS_DENIED)?;
    let domain = instance_domain_identity(inst).ok_or(STATUS_ACCESS_DENIED)?;
    let thread = hosted_driver_caller(index, inst, badge)
        .and_then(|caller| caller.runtime)
        .map(|runtime| runtime.handle)
        .ok_or(STATUS_ACCESS_DENIED)?;
    let workers = &mut pool(index, domain)
        .filter(|pool| pool.workers.contains(thread))
        .ok_or(STATUS_ACCESS_DENIED)?
        .workers;
    if let Some(owed) = workers.finish(thread) {
        let drained = (inst.exec_shared_va + SH_WORK_QUEUE_DRAINED) as *mut u64;
        write_volatile(drained, read_volatile(drained).saturating_add(1));
        if owed.is_some_and(|dispatch| !complete_hosted_provider_ndis_work_item_dispatch(dispatch)) {
            fail_driver(index, STATUS_UNSUCCESSFUL, b"ndis-complete");
        }
    }
    if instance(index).is_none_or(|inst| inst.faulted) {
        return Err(STATUS_DEVICE_NOT_READY);
    }
    let item = match take_item(index, inst.exec_shared_va) {
        Ok(Some(item)) => item,
        Ok(None) if workers.stopping() => return Err(STATUS_THREAD_IS_TERMINATING),
        Ok(None) => return Ok([0; 3]),
        Err(stage) => {
            fail_driver(index, STATUS_UNSUCCESSFUL, stage);
            return Err(STATUS_DEVICE_NOT_READY);
        }
    };
    if let Err(Some(dispatch)) = workers.begin(thread, item.owed) {
        mark_hosted_provider_ndis_work_item_dispatch_indeterminate(dispatch);
    }
    static TRACED: AtomicU64 = AtomicU64::new(0);
    if TRACED.fetch_add(1, Ordering::Relaxed) < 64 {
        print_str(b"[work-item] item instance=");
        print_u64(index as u64);
        print_str(b" thread=");
        print_u64(thread);
        print_str(b" routine=0x");
        print_hex((item.routine >> 32) as u32);
        print_hex(item.routine as u32);
        print_str(b"\n");
    }
    // This worker is busy now. The next item needs another one.
    provide_worker(index);
    Ok([item.routine, item.arguments[0], item.arguments[1]])
}

/// Root side of both requests.
pub(super) unsafe fn service(
    ch: &crate::spawn_hosts::PumpChannel, reply: u64, badge: u64, operation: u64,
) -> (i32, [u64; 3]) {
    let result = match operation {
        QUEUED => instance_for_pump_channel(ch, reply).ok_or(STATUS_ACCESS_DENIED)
            .map(|(index, _)| {
                provide_worker(index);
                [0; 3]
            }),
        NEXT => next(ch, reply, badge),
        _ => Err(STATUS_INVALID_PARAMETER),
    };
    match result {
        Ok(words) => (STATUS_SUCCESS, words),
        Err(status) => (status, [0; 3]),
    }
}

/// Root's pass over every driver: it finds the items of interrupt lanes, and tries again where a
/// worker could not be started.
pub(crate) unsafe fn provide_workers() {
    for index in 0..driver_instances().map_or(0, Vec::len) {
        let Some(inst) = instance_ref(index).filter(|inst| inst.exec_shared_va != 0) else {
            continue;
        };
        let drops = (&*((inst.exec_shared_va + SH_WORK_QUEUE_DROPS) as *const AtomicU64))
            .load(Ordering::Relaxed);
        if drops != 0 && !inst.faulted {
            fail_driver(index, STATUS_INSUFFICIENT_RESOURCES, b"ring-full");
        }
        provide_worker(index);
    }
}
