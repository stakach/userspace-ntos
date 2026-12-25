//! The I/O manager's cancel-safe IRP queue (`IoCsq*`, ReactOS `sdk/lib/drivers/csq/csq.c`).
//!
//! The driver owns the list and its lock. This side decides who completes an IRP that is removed
//! and cancelled at the same time: whoever clears its cancel routine owns it.

/// The calls these routines make outside their own structures.
pub trait CsqHost {
    /// Call a driver routine.
    ///
    /// # Safety
    /// `routine` is a callback the driver registered and `arguments` match its prototype.
    unsafe fn call(&self, routine: u64, arguments: &[u64]) -> u64;

    /// `IoSetCancelRoutine`: exchange the IRP's cancel routine and return the previous one.
    ///
    /// # Safety
    /// `irp` is a live IRP.
    unsafe fn exchange_cancel_routine(&self, irp: u64, routine: u64) -> u64;

    /// `IoReleaseCancelSpinLock`.
    ///
    /// # Safety
    /// The caller holds the cancel spin lock.
    unsafe fn release_cancel_lock(&self, irql: u8);

    /// The driver-callable address that ends in [`cancel`].
    fn cancel_routine(&self) -> u64;
}

const STATUS_SUCCESS: i32 = 0;

const TYPE_IRP_CONTEXT: u32 = 1;
const TYPE_QUEUE: u32 = 2;
const TYPE_QUEUE_EX: u32 = 3;

/// `IO_CSQ`.
#[repr(C)]
struct Queue {
    kind: u32,
    insert: u64,
    remove: u64,
    peek_next: u64,
    acquire_lock: u64,
    release_lock: u64,
    complete_canceled: u64,
    reserved: u64,
}

/// `IO_CSQ_IRP_CONTEXT`.
#[repr(C)]
struct IrpContext {
    kind: u32,
    irp: u64,
    queue: u64,
}

/// The driver's callbacks, in the order `IoCsqInitialize` takes them.
#[derive(Clone, Copy, Debug)]
pub struct CsqCallbacks {
    pub insert: u64,
    pub remove: u64,
    pub peek_next: u64,
    pub acquire_lock: u64,
    pub release_lock: u64,
    pub complete_canceled: u64,
}

const IRP_CANCEL: u64 = 0x44;
const IRP_CANCEL_IRQL: u64 = 0x45;
const IRP_DRIVER_CONTEXT_3: u64 = 0x90;
const IRP_CURRENT_STACK_LOCATION: u64 = 0xb8;
const STACK_CONTROL: u64 = 0x03;
const SL_PENDING_RETURNED: u8 = 0x01;

/// `IoCsqInitialize`, or `IoCsqInitializeEx` when `extended`: its insert callback takes a context
/// and may refuse the IRP.
///
/// # Safety
/// `queue` is writable storage for an `IO_CSQ`.
pub unsafe fn initialize(queue: u64, callbacks: CsqCallbacks, extended: bool) -> i32 {
    (queue as *mut Queue).write_unaligned(Queue {
        kind: if extended { TYPE_QUEUE_EX } else { TYPE_QUEUE },
        insert: callbacks.insert,
        remove: callbacks.remove,
        peek_next: callbacks.peek_next,
        acquire_lock: callbacks.acquire_lock,
        release_lock: callbacks.release_lock,
        complete_canceled: callbacks.complete_canceled,
        reserved: 0,
    });
    STATUS_SUCCESS
}

/// `IoCsqInsertIrp` and `IoCsqInsertIrpEx`. Never leaves a cancelled IRP in the queue.
///
/// # Safety
/// `queue` is initialized, `irp` is owned by the caller and `context` is zero or an
/// `IO_CSQ_IRP_CONTEXT` that outlives the IRP's stay in the queue.
pub unsafe fn insert<H: CsqHost>(
    host: &H,
    queue: u64,
    irp: u64,
    context: u64,
    insert_context: u64,
) -> i32 {
    let callbacks = (queue as *const Queue).read_unaligned();
    let irql = acquire(host, queue, &callbacks);
    mark_pending(irp);
    if context != 0 {
        (context as *mut IrpContext).write_unaligned(IrpContext {
            kind: TYPE_IRP_CONTEXT,
            irp,
            queue,
        });
    }
    driver_context(irp).write_unaligned(if context != 0 { context } else { queue });
    if callbacks.kind == TYPE_QUEUE_EX {
        let status = host.call(callbacks.insert, &[queue, irp, insert_context]) as i32;
        if status != STATUS_SUCCESS {
            release(host, queue, &callbacks, irql);
            return status;
        }
    } else {
        host.call(callbacks.insert, &[queue, irp]);
    }
    // The routine goes in after the IRP, so it always finds the IRP queued.
    host.exchange_cancel_routine(irp, host.cancel_routine());
    // Cancelled before the routine was there: nobody else completes it.
    let cancelled = ((irp + IRP_CANCEL) as *const u8).read_volatile() != 0
        && host.exchange_cancel_routine(irp, 0) != 0;
    if cancelled {
        take(host, queue, &callbacks, irp);
    }
    release(host, queue, &callbacks, irql);
    if cancelled {
        host.call(callbacks.complete_canceled, &[queue, irp]);
    }
    STATUS_SUCCESS
}

/// `IoCsqRemoveIrp`: the IRP inserted with `context`, or zero when it is gone or being cancelled.
///
/// # Safety
/// `queue` is initialized and `context` was given to [`insert`].
pub unsafe fn remove<H: CsqHost>(host: &H, queue: u64, context: u64) -> u64 {
    let callbacks = (queue as *const Queue).read_unaligned();
    let irql = acquire(host, queue, &callbacks);
    let mut irp = (*(context as *const IrpContext)).irp;
    if irp != 0 {
        if host.exchange_cancel_routine(irp, 0) != 0 {
            take(host, queue, &callbacks, irp);
        } else {
            irp = 0;
        }
    }
    release(host, queue, &callbacks, irql);
    irp
}

/// `IoCsqRemoveNextIrp`: the next matching IRP that is not being cancelled, or zero.
///
/// # Safety
/// `queue` is initialized.
pub unsafe fn remove_next<H: CsqHost>(host: &H, queue: u64, peek_context: u64) -> u64 {
    let callbacks = (queue as *const Queue).read_unaligned();
    let irql = acquire(host, queue, &callbacks);
    let mut irp = 0;
    loop {
        irp = host.call(callbacks.peek_next, &[queue, irp, peek_context]);
        if irp == 0 {
            break;
        }
        if host.exchange_cancel_routine(irp, 0) != 0 {
            take(host, queue, &callbacks, irp);
            break;
        }
    }
    release(host, queue, &callbacks, irql);
    irp
}

/// The cancel routine of every queued IRP. `IoCancelIrp` has cleared it and holds the cancel lock.
///
/// # Safety
/// Called only as `irp`'s cancel routine.
pub unsafe fn cancel<H: CsqHost>(host: &H, irp: u64) {
    host.release_cancel_lock(((irp + IRP_CANCEL_IRQL) as *const u8).read());
    let mut queue = driver_context(irp).read_unaligned();
    if (queue as *const u32).read_unaligned() == TYPE_IRP_CONTEXT {
        queue = (*(queue as *const IrpContext)).queue;
    }
    let callbacks = (queue as *const Queue).read_unaligned();
    let irql = acquire(host, queue, &callbacks);
    take(host, queue, &callbacks, irp);
    release(host, queue, &callbacks, irql);
    host.call(callbacks.complete_canceled, &[queue, irp]);
}

/// Remove an IRP this caller now owns. The queue lock is held.
unsafe fn take<H: CsqHost>(host: &H, queue: u64, callbacks: &Queue, irp: u64) {
    host.call(callbacks.remove, &[queue, irp]);
    let context = driver_context(irp).read_unaligned();
    if context != 0 && (context as *const u32).read_unaligned() == TYPE_IRP_CONTEXT {
        (*(context as *mut IrpContext)).irp = 0;
    }
    driver_context(irp).write_unaligned(0);
}

unsafe fn acquire<H: CsqHost>(host: &H, queue: u64, callbacks: &Queue) -> u8 {
    let mut irql = 0u8;
    host.call(callbacks.acquire_lock, &[queue, &raw mut irql as u64]);
    (&raw const irql).read_volatile()
}

unsafe fn release<H: CsqHost>(host: &H, queue: u64, callbacks: &Queue, irql: u8) {
    host.call(callbacks.release_lock, &[queue, u64::from(irql)]);
}

/// `IoMarkIrpPending`.
unsafe fn mark_pending(irp: u64) {
    let stack = ((irp + IRP_CURRENT_STACK_LOCATION) as *const u64).read_unaligned();
    let control = (stack + STACK_CONTROL) as *mut u8;
    control.write(control.read() | SL_PENDING_RETURNED);
}

fn driver_context(irp: u64) -> *mut u64 {
    (irp + IRP_DRIVER_CONTEXT_3) as *mut u64
}

#[cfg(test)]
#[path = "cancel_safe_queue_tests.rs"]
mod tests;
