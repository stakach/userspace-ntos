use super::*;
use std::boxed::Box;
use std::vec::Vec;

struct File(Box<Locks>);

fn owner(process_id: u64) -> LockOwner {
    LockOwner::new(process_id * 10, process_id, 0)
}

impl File {
    fn new() -> Self {
        let mut locks = Box::new(Locks {
            granted: ListEntry::UNLINKED,
            waiting: ListEntry::UNLINKED,
        });
        unsafe { Locks::initialize(&mut *locks) };
        Self(locks)
    }

    /// The request's number doubles as its entry's identity in the assertions.
    fn lock(
        &mut self,
        irp: u64,
        process: u64,
        start: u64,
        length: u64,
        exclusive: bool,
    ) -> Outcome {
        let range = ByteRange { start, length };
        let lock = RangeLock {
            range,
            owner: owner(process),
            exclusive,
        };
        let entry = Box::into_raw(Box::new(Entry::new(lock, irp, 0)));
        let outcome = unsafe { Locks::request(&mut *self.0, entry, true) };
        if outcome == Outcome::Refused {
            drop(unsafe { Box::from_raw(entry) });
        }
        outcome
    }

    fn unlock(&mut self, process: u64, start: u64) -> bool {
        let taken = unsafe {
            Locks::take_granted(&mut *self.0, |entry| {
                entry.info.start == start && entry.info.process == process
            })
        };
        taken
            .map(|entry| drop(unsafe { Box::from_raw(entry) }))
            .is_some()
    }

    fn granted_now(&mut self, cancelled: &[u64]) -> Vec<u64> {
        core::iter::from_fn(|| unsafe {
            Locks::grant_next(&mut *self.0, |entry| !cancelled.contains(&(*entry).irp))
                .map(|entry| (*entry).irp)
        })
        .collect()
    }

    fn cancel(&mut self, irp: u64) {
        let entry = unsafe { Locks::take_waiting(&mut *self.0, |entry| entry.irp == irp) };
        drop(unsafe { Box::from_raw(entry.expect("the request waits")) });
    }
}

impl Drop for File {
    fn drop(&mut self) {
        unsafe {
            while let Some(entry) = Locks::take_granted(&mut *self.0, |_| true)
                .or_else(|| Locks::take_waiting(&mut *self.0, |_| true))
            {
                drop(Box::from_raw(entry));
            }
        }
    }
}

#[test]
fn waiting_requests_are_granted_in_order_and_do_not_starve() {
    let mut file = File::new();
    assert_eq!(file.lock(1, 1, 0, 10, false), Outcome::Granted);
    assert_eq!(file.lock(2, 2, 5, 10, true), Outcome::Waiting);
    // Compatible with what is granted, but it would delay the older request.
    assert_eq!(file.lock(3, 3, 0, 10, false), Outcome::Waiting);
    assert_eq!(file.lock(4, 4, 100, 10, true), Outcome::Granted);
    assert_eq!(file.granted_now(&[]), []);
    assert!(file.unlock(1, 0));
    assert_eq!(file.granted_now(&[]), [2]);
    assert!(file.unlock(2, 5));
    assert_eq!(file.granted_now(&[]), [3]);
    assert!(unsafe { !Locks::has_waiting(&*file.0) && Locks::has_granted(&*file.0) });
}

#[test]
fn a_request_that_is_being_cancelled_is_not_granted_and_blocks_until_it_is_gone() {
    let mut file = File::new();
    assert_eq!(file.lock(1, 1, 0, 10, true), Outcome::Granted);
    assert_eq!(file.lock(2, 2, 0, 10, true), Outcome::Waiting);
    assert_eq!(file.lock(3, 3, 0, 10, true), Outcome::Waiting);
    assert!(file.unlock(1, 0));
    assert_eq!(file.granted_now(&[2]), []);
    file.cancel(2);
    assert_eq!(file.granted_now(&[]), [3]);
}

#[test]
fn a_caller_without_a_request_cannot_wait() {
    let mut file = File::new();
    assert_eq!(file.lock(0, 1, 0, 10, true), Outcome::Granted);
    assert_eq!(file.lock(0, 2, 0, 10, true), Outcome::Refused);
}

#[test]
fn locks_are_enumerated_by_position_also_after_the_last_one_is_gone() {
    let mut file = File::new();
    for start in [40, 0, 20, 20] {
        assert_eq!(file.lock(0, 1, start, 10, false), Outcome::Granted);
    }
    let mut seen = Vec::new();
    let mut last = None;
    while let Some(entry) = unsafe { Locks::next(&*file.0, last) } {
        let start = unsafe { (*entry).info.start };
        seen.push(start);
        last = Some((entry as u64, start));
    }
    assert_eq!(seen, [0, 20, 20, 40]);
    let next = unsafe { Locks::next(&*file.0, Some((8, 0))) }.unwrap();
    assert_eq!(unsafe { (*next).info.start }, 20);
}

#[test]
fn access_is_checked_against_granted_locks_only() {
    let mut file = File::new();
    let range = ByteRange {
        start: 5,
        length: 1,
    };
    assert_eq!(file.lock(1, 1, 0, 10, true), Outcome::Granted);
    assert_eq!(file.lock(2, 2, 20, 10, true), Outcome::Granted);
    assert_eq!(file.lock(3, 3, 20, 10, true), Outcome::Waiting);
    unsafe {
        assert!(Locks::may_write(&*file.0, owner(1), range));
        assert!(!Locks::may_read(&*file.0, owner(2), range));
        assert!(Locks::may_write(
            &*file.0,
            owner(2),
            ByteRange {
                start: 22,
                length: 20
            }
        ));
    }
}

#[test]
fn the_documented_record_describes_the_lock() {
    let range = ByteRange {
        start: 0x10,
        length: 0x20,
    };
    let lock = RangeLock {
        range,
        owner: owner(7),
        exclusive: true,
    };
    let info = FileLockInfo::new(lock);
    assert_eq!((info.end, info.exclusive, info.lock()), (0x2F, 1, lock));
}
