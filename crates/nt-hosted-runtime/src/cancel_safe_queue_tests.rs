use super::*;
use alloc::{boxed::Box, vec::Vec};
use core::cell::{Cell, RefCell};

const INSERT: u64 = 1;
const REMOVE: u64 = 2;
const PEEK: u64 = 3;
const LOCK: u64 = 4;
const UNLOCK: u64 = 5;
const COMPLETE: u64 = 6;
const CANCEL_ROUTINE: u64 = 7;
const REFUSED: i32 = 0xc000_009au32 as i32;

const CALLBACKS: CsqCallbacks = CsqCallbacks {
    insert: INSERT,
    remove: REMOVE,
    peek_next: PEEK,
    acquire_lock: LOCK,
    release_lock: UNLOCK,
    complete_canceled: COMPLETE,
};

#[repr(C, align(8))]
struct Irp([u8; 0xd0 + 0x48]);

/// A driver with a FIFO list, and the I/O manager around it.
#[derive(Default)]
struct Driver {
    list: RefCell<Vec<u64>>,
    completed: RefCell<Vec<u64>>,
    locked: Cell<bool>,
    refuse: Cell<bool>,
    /// Cancel this IRP as soon as the driver has queued it.
    cancel_on_insert: Cell<bool>,
    insert_context: Cell<Option<u64>>,
    cancel_lock_released_at: Cell<Option<u8>>,
}

impl CsqHost for Driver {
    unsafe fn call(&self, routine: u64, arguments: &[u64]) -> u64 {
        match routine {
            LOCK => {
                assert!(!self.locked.replace(true));
                *(arguments[1] as *mut u8) = 1;
                return 0;
            }
            UNLOCK => {
                assert!(self.locked.replace(false));
                assert_eq!(arguments[1], 1, "the IRQL the lock saved");
                return 0;
            }
            COMPLETE => {
                assert!(!self.locked.get(), "an IRP completes outside the queue lock");
                self.completed.borrow_mut().push(arguments[1]);
                return 0;
            }
            _ => {}
        }
        assert!(self.locked.get());
        let mut list = self.list.borrow_mut();
        match routine {
            INSERT => {
                self.insert_context.set(arguments.get(2).copied());
                if self.refuse.get() {
                    // Only the low half of a status register is defined.
                    return u64::from(REFUSED as u32) | 0x5555_0000_0000;
                }
                list.push(arguments[1]);
                if self.cancel_on_insert.get() {
                    assert!(!request_cancel(self, arguments[1]));
                }
                0
            }
            REMOVE => {
                let index = list.iter().position(|irp| *irp == arguments[1]).expect("queued");
                list.remove(index);
                0
            }
            PEEK => {
                let next = match arguments[1] {
                    0 => 0,
                    after => list.iter().position(|irp| *irp == after).unwrap() + 1,
                };
                list.get(next).copied().unwrap_or(0)
            }
            other => panic!("unknown routine {other}"),
        }
    }

    unsafe fn exchange_cancel_routine(&self, irp: u64, routine: u64) -> u64 {
        ((irp + 0x68) as *mut u64).replace(routine)
    }

    unsafe fn release_cancel_lock(&self, irql: u8) {
        self.cancel_lock_released_at.set(Some(irql));
    }

    fn cancel_routine(&self) -> u64 {
        CANCEL_ROUTINE
    }
}

/// `IoCancelIrp` up to its call of the cancel routine. Returns whether there is one to call.
unsafe fn request_cancel(driver: &Driver, irp: u64) -> bool {
    *((irp + IRP_CANCEL) as *mut u8) = 1;
    *((irp + IRP_CANCEL_IRQL) as *mut u8) = 2;
    driver.exchange_cancel_routine(irp, 0) == CANCEL_ROUTINE
}

fn irp() -> u64 {
    let irp = Box::leak(Box::new(Irp([0; 0xd0 + 0x48]))) as *mut Irp as u64;
    unsafe { *((irp + IRP_CURRENT_STACK_LOCATION) as *mut u64) = irp + 0xd0 };
    irp
}

fn queue(extended: bool) -> u64 {
    let queue = Box::leak(Box::new([0u64; 8])) as *mut [u64; 8] as u64;
    assert_eq!(unsafe { initialize(queue, CALLBACKS, extended) }, 0);
    queue
}

fn context() -> (u64, &'static Cell<[u64; 3]>) {
    let cell: &'static Cell<[u64; 3]> = Box::leak(Box::new(Cell::new([0; 3])));
    (cell.as_ptr() as u64, cell)
}

fn cancel_routine_of(irp: u64) -> u64 {
    unsafe { *((irp + 0x68) as *const u64) }
}

#[test]
fn the_structures_match_the_wdk() {
    assert_eq!(core::mem::size_of::<Queue>(), 64);
    assert_eq!(core::mem::offset_of!(Queue, complete_canceled), 0x30);
    assert_eq!(core::mem::size_of::<IrpContext>(), 24);
}

#[test]
fn queued_irps_are_pending_and_leave_in_order() {
    let (driver, queue, a, b) = (Driver::default(), queue(false), irp(), irp());
    unsafe {
        assert_eq!(insert(&driver, queue, a, 0, 0), 0);
        assert_eq!(insert(&driver, queue, b, 0, 0), 0);
        assert_eq!(*((a + 0xd0 + 3) as *const u8), SL_PENDING_RETURNED);
        assert_eq!(cancel_routine_of(a), CANCEL_ROUTINE);
        assert_eq!(remove_next(&driver, queue, 0), a);
        assert_eq!(cancel_routine_of(a), 0, "a removed IRP can be completed");
        assert_eq!(remove_next(&driver, queue, 0), b);
        assert_eq!(remove_next(&driver, queue, 0), 0);
    }
    assert!(!driver.locked.get() && driver.completed.borrow().is_empty());
    assert_eq!(driver.insert_context.get(), None, "the plain insert callback has two arguments");
}

#[test]
fn cancellation_removes_and_completes_a_queued_irp() {
    let (driver, queue, irp) = (Driver::default(), queue(false), irp());
    let (address, context) = context();
    unsafe {
        insert(&driver, queue, irp, address, 0);
        assert_eq!(context.get()[1..], [irp, queue]);
        assert!(request_cancel(&driver, irp));
        cancel(&driver, irp);
        assert_eq!(driver.cancel_lock_released_at.get(), Some(2));
        assert_eq!(*driver.completed.borrow(), [irp]);
        assert!(driver.list.borrow().is_empty());
        assert_eq!(remove(&driver, queue, address), 0, "the context no longer names an IRP");
    }
}

#[test]
fn an_irp_cancelled_during_its_insert_does_not_stay_queued() {
    let (driver, queue, irp) = (Driver::default(), queue(false), irp());
    let (address, context) = context();
    driver.cancel_on_insert.set(true);
    unsafe { assert_eq!(insert(&driver, queue, irp, address, 0), 0) };
    assert_eq!(*driver.completed.borrow(), [irp]);
    assert!(driver.list.borrow().is_empty());
    assert_eq!((cancel_routine_of(irp), context.get()[1]), (0, 0));
}

#[test]
fn a_removal_leaves_an_irp_that_is_being_cancelled() {
    let (driver, queue, a, b) = (Driver::default(), queue(false), irp(), irp());
    let (address, _) = context();
    unsafe {
        insert(&driver, queue, a, address, 0);
        insert(&driver, queue, b, 0, 0);
        assert!(request_cancel(&driver, a));
        assert_eq!(remove(&driver, queue, address), 0);
        assert_eq!(remove_next(&driver, queue, 0), b, "the next IRP is still free");
        cancel(&driver, a);
    }
    assert_eq!(*driver.completed.borrow(), [a]);
}

#[test]
fn a_context_removes_its_own_irp_once() {
    let (driver, queue, a, b) = (Driver::default(), queue(false), irp(), irp());
    let (address, _) = context();
    unsafe {
        insert(&driver, queue, a, 0, 0);
        insert(&driver, queue, b, address, 0);
        assert_eq!(remove(&driver, queue, address), b);
        assert_eq!(remove(&driver, queue, address), 0);
        assert_eq!(remove_next(&driver, queue, 0), a);
    }
}

#[test]
fn an_extended_queue_can_refuse_an_irp() {
    let (driver, queue, irp) = (Driver::default(), queue(true), irp());
    driver.refuse.set(true);
    unsafe {
        assert_eq!(insert(&driver, queue, irp, 0, 0x1234), REFUSED);
        assert_eq!(cancel_routine_of(irp), 0, "the caller still owns a refused IRP");
        assert_eq!(driver.insert_context.get(), Some(0x1234));
        driver.refuse.set(false);
        assert_eq!(insert(&driver, queue, irp, 0, 0), 0);
        assert_eq!(remove_next(&driver, queue, 0), irp);
    }
    assert!(!driver.locked.get());
}
