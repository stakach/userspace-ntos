use super::*;
use alloc::{boxed::Box, vec, vec::Vec};

struct Resource {
    memory: Box<[u64; layout::SIZE_OF / 8]>,
    tables: Vec<Box<[u64]>>,
}

impl Resource {
    fn new() -> Self {
        let mut memory = Box::new([!0u64; layout::SIZE_OF / 8]);
        unsafe { NativeResource::initialize(memory.as_mut_ptr() as *mut u8) };
        Self { memory, tables: Vec::new() }
    }

    fn native(&mut self) -> NativeResource {
        unsafe { NativeResource::locked(self.memory.as_mut_ptr() as *mut u8) }
    }

    /// Ask as a driver does: supply what is missing and try again.
    fn ask(&mut self, thread: u64, request: Request, wait: bool) -> Attempt {
        loop {
            match unsafe { self.native().request(thread, request, wait) } {
                Attempt::NeedOwnerTable(bytes) => {
                    let mut table = vec![!0u64; bytes / 8].into_boxed_slice();
                    let new = table.as_mut_ptr() as *mut u8;
                    self.tables.push(table);
                    assert_ne!(unsafe { self.native().install_owner_table(new, bytes) }, new);
                }
                Attempt::NeedWaitObjects => {
                    assert!(unsafe { self.native().install_wait_objects(0x1000, 0x2000) });
                    assert!(!unsafe { self.native().install_wait_objects(0x3000, 0x4000) });
                    assert_eq!(unsafe { self.native().wait_objects() }, (0x1000, 0x2000));
                }
                attempt => return attempt,
            }
        }
    }

    fn release(&mut self, thread: u64) -> Wake {
        unsafe { self.native().release(thread) }.expect("the thread owns the resource")
    }

    fn held(&mut self, thread: u64) -> u32 {
        unsafe { self.native().held_count(thread) }
    }
}

const NOBODY: Wake = Wake { shared: 0, exclusive: false };
const EXCLUSIVE: Wake = Wake { shared: 0, exclusive: true };
use Attempt::{Acquired, Refused, WaitExclusive, WaitShared};
use Request::{Exclusive, Shared, SharedStarveExclusive, SharedWaitForExclusive};

#[test]
fn an_exclusive_owner_excludes_everyone_else_and_may_nest() {
    let mut resource = Resource::new();
    assert_eq!(resource.ask(8, Exclusive, false), Acquired);
    assert_eq!(resource.ask(8, Exclusive, false), Acquired);
    assert_eq!(resource.ask(8, Shared, false), Acquired);
    assert!(unsafe { resource.native().is_exclusive(8) });
    assert!(!unsafe { resource.native().is_exclusive(16) });
    for request in [Exclusive, Shared, SharedStarveExclusive, SharedWaitForExclusive] {
        assert_eq!(resource.ask(16, request, false), Refused);
    }
    assert_eq!((resource.held(8), resource.held(16)), (3, 0));
    assert_eq!(unsafe { resource.native().release(16) }, Err(NotOwned));
    for _ in 0..3 {
        assert_eq!(resource.release(8), NOBODY);
    }
    assert_eq!(unsafe { resource.native().release(8) }, Err(NotOwned));
    assert_eq!(resource.ask(16, Exclusive, false), Acquired);
}

#[test]
fn many_threads_share_and_the_owner_table_grows() {
    let mut resource = Resource::new();
    for thread in 1..=20 {
        assert_eq!(resource.ask(thread * 8, Shared, false), Acquired);
    }
    assert_eq!(resource.ask(8, Exclusive, false), Refused);
    for thread in 1..=20 {
        assert_eq!(resource.held(thread * 8), 1);
        assert_eq!(resource.release(thread * 8), NOBODY);
    }
    assert_eq!(resource.ask(8, Exclusive, false), Acquired);
}

#[test]
fn a_waiting_exclusive_caller_holds_back_new_sharers_and_is_handed_the_resource() {
    let mut resource = Resource::new();
    assert_eq!(resource.ask(8, Shared, true), Acquired);
    assert_eq!(resource.ask(16, Shared, true), Acquired);
    assert_eq!(resource.ask(24, Exclusive, true), WaitExclusive);
    assert_eq!(unsafe { resource.native().exclusive_waiters() }, 1);
    // A current sharer may nest; a new one waits, unless it starves the exclusive caller.
    assert_eq!(resource.ask(16, Shared, false), Acquired);
    assert_eq!(resource.ask(16, SharedWaitForExclusive, false), Refused);
    assert_eq!(resource.release(16), NOBODY);
    assert_eq!(resource.ask(32, Shared, false), Refused);
    assert_eq!(resource.ask(40, SharedStarveExclusive, false), Acquired);
    // The first sharer leaves, so the embedded owner entry is free while 48 queues.
    assert_eq!(resource.release(8), NOBODY);
    assert_eq!(resource.ask(48, Shared, true), WaitShared);
    assert_eq!(resource.release(40), NOBODY);
    assert_eq!(resource.release(16), EXCLUSIVE);
    // Nobody can take it between the hand-over and the waiter's return.
    assert_eq!(resource.ask(8, Exclusive, false), Refused);
    unsafe { resource.native().finish_exclusive(24) };
    assert!(unsafe { resource.native().is_exclusive(24) });
    assert_eq!(resource.release(24), Wake { shared: 1, exclusive: false });
    assert_eq!(resource.held(48), 1);
    assert_eq!(resource.release(48), NOBODY);
}

#[test]
fn turns_alternate_between_sharers_and_exclusive_callers() {
    let mut resource = Resource::new();
    assert_eq!(resource.ask(8, Exclusive, true), Acquired);
    assert_eq!(resource.ask(16, Exclusive, true), WaitExclusive);
    assert_eq!(resource.ask(24, Shared, true), WaitShared);
    assert_eq!(resource.ask(32, Shared, true), WaitShared);
    assert_eq!(unsafe { resource.native().shared_waiters() }, 2);
    assert_eq!(resource.release(8), Wake { shared: 2, exclusive: false });
    assert_eq!(resource.release(24), NOBODY);
    assert_eq!(resource.release(32), EXCLUSIVE);
    unsafe { resource.native().finish_exclusive(16) };
    assert_eq!(resource.release(16), NOBODY);
}

#[test]
fn converting_keeps_the_hold_and_admits_waiting_sharers_only() {
    let mut resource = Resource::new();
    assert_eq!(resource.ask(8, Exclusive, true), Acquired);
    assert_eq!(resource.ask(8, Exclusive, true), Acquired);
    assert_eq!(resource.ask(16, Shared, true), WaitShared);
    assert_eq!(resource.ask(24, Exclusive, true), WaitExclusive);
    assert_eq!(unsafe { resource.native().convert_to_shared(16) }, Err(NotOwned));
    let wake = unsafe { resource.native().convert_to_shared(8) };
    assert_eq!(wake, Ok(Wake { shared: 1, exclusive: false }));
    assert_eq!((resource.held(8), resource.held(16)), (2, 1));
    assert_eq!(resource.release(8), NOBODY);
    assert_eq!(resource.release(16), NOBODY);
    assert_eq!(resource.release(8), EXCLUSIVE);
}

#[test]
fn deleting_returns_the_memory_and_keeps_the_held_lock() {
    let mut resource = Resource::new();
    for thread in [8, 16] {
        assert_eq!(resource.ask(thread, Shared, true), Acquired);
    }
    assert_eq!(resource.ask(24, Exclusive, true), WaitExclusive);
    let native = resource.native();
    unsafe { native.write(layout::SPIN_LOCK, 1u64) };
    let (table, semaphore) = unsafe { native.delete() };
    assert!(!table.is_null());
    assert_eq!(semaphore, 0x1000);
    assert_eq!(unsafe { native.read::<u64>(layout::SPIN_LOCK) }, 1);
    assert_eq!(unsafe { native.delete() }, (core::ptr::null_mut(), 0));
}

/// Random callers against a plain model: whoever owns it, an exclusive owner is alone, and
/// nobody is left waiting for a resource that is free.
#[test]
fn random_traffic_never_breaks_exclusion_or_loses_a_waiter() {
    #[derive(Clone, Copy, PartialEq, Debug)]
    enum Thread { Idle, Shares(u32), Owns(u32), WaitsShared, WaitsExclusive }
    let mut resource = Resource::new();
    let mut threads = [Thread::Idle; 7];
    let mut seed = 0x9E37_79B9_7F4A_7C15u64;
    let mut random = |limit: u64| {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed % limit
    };
    for _ in 0..200_000 {
        let index = random(7) as usize;
        let thread = (index as u64 + 1) * 8;
        let request = [Exclusive, Shared, SharedStarveExclusive, SharedWaitForExclusive]
            [random(4) as usize];
        match threads[index] {
            Thread::WaitsShared | Thread::WaitsExclusive => {}
            Thread::Idle => {
                threads[index] = match resource.ask(thread, request, random(2) == 0) {
                    Acquired if request == Exclusive => Thread::Owns(1),
                    Acquired => Thread::Shares(1),
                    WaitShared => Thread::WaitsShared,
                    WaitExclusive => Thread::WaitsExclusive,
                    _ => Thread::Idle,
                }
            }
            Thread::Shares(count) | Thread::Owns(count) if random(3) != 0 => {
                let wake = resource.release(thread);
                threads[index] = match threads[index] {
                    _ if count == 1 => Thread::Idle,
                    Thread::Owns(_) => Thread::Owns(count - 1),
                    _ => Thread::Shares(count - 1),
                };
                let mut admitted = 0;
                for row in &mut threads {
                    if wake.shared != 0 && *row == Thread::WaitsShared {
                        *row = Thread::Shares(1);
                        admitted += 1;
                    }
                }
                assert_eq!(admitted, wake.shared);
                if wake.exclusive {
                    let next = threads.iter().position(|row| *row == Thread::WaitsExclusive);
                    let next = next.expect("someone waits for the Event");
                    unsafe { resource.native().finish_exclusive((next as u64 + 1) * 8) };
                    threads[next] = Thread::Owns(1);
                }
            }
            Thread::Shares(count) => {
                if request != Exclusive && resource.ask(thread, request, false) == Acquired {
                    threads[index] = Thread::Shares(count + 1);
                }
            }
            Thread::Owns(count) => {
                assert_eq!(resource.ask(thread, request, false), Acquired);
                threads[index] = Thread::Owns(count + 1);
            }
        }
        let owners = threads.iter().filter(|row| matches!(row, Thread::Owns(_))).count();
        let sharers = threads.iter().filter(|row| matches!(row, Thread::Shares(_))).count();
        assert!(owners == 0 || (owners == 1 && sharers == 0));
        let waits = |row: &Thread| matches!(row, Thread::WaitsShared | Thread::WaitsExclusive);
        assert!(owners + sharers != 0 || !threads.iter().any(waits));
        for (index, row) in threads.iter().enumerate() {
            if let Thread::Shares(count) | Thread::Owns(count) = *row {
                assert_eq!(resource.held((index as u64 + 1) * 8), count);
            }
        }
    }
}

#[test]
fn an_owner_pointer_takes_over_what_a_thread_holds() {
    let mut resource = Resource::new();
    assert_eq!(resource.ask(8, Exclusive, false), Acquired);
    unsafe { resource.native().set_owner(8, 0x1003) }.unwrap();
    assert_eq!((resource.held(8), resource.held(0x1003)), (0, 1));
    assert_eq!(resource.ask(16, Exclusive, true), WaitExclusive);
    assert_eq!(resource.release(0x1003), EXCLUSIVE);
    unsafe { resource.native().finish_exclusive(16) };
    assert_eq!(resource.release(16), NOBODY);
    // Two threads share, and give their part to the same owner.
    for thread in [8, 16] {
        assert_eq!(resource.ask(thread, Shared, false), Acquired);
        unsafe { resource.native().set_owner(thread, 0x1003) }.unwrap();
    }
    assert_eq!(resource.held(0x1003), 2);
    assert_eq!(resource.release(0x1003), NOBODY);
    assert_eq!(resource.ask(24, Exclusive, false), Refused);
    assert_eq!(resource.release(0x1003), NOBODY);
    assert_eq!(resource.ask(24, Exclusive, false), Acquired);
    assert_eq!(unsafe { resource.native().set_owner(8, 0x1003) }, Err(NotOwned));
}
