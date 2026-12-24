//! Follows Wine's `test_barrier`.

extern crate std;

use super::*;
use core::sync::atomic::{AtomicU32, Ordering};
use std::{thread, time::Duration, vec::Vec};

/// Blocks by yielding; every wake is spurious-safe by contract.
struct Yield;

impl AddressWait for Yield {
    fn wait(&self, address: &AtomicI32, expected: i32) {
        while address.load(Ordering::SeqCst) == expected {
            thread::yield_now();
        }
    }

    fn wake_all(&self, _address: *const AtomicI32) {}
}

fn barrier(threads: i32) -> Barrier {
    let mut storage = core::mem::MaybeUninit::<Barrier>::uninit();
    // SAFETY: the storage is writable and exclusively owned.
    unsafe {
        assert_eq!(init(storage.as_mut_ptr(), threads, -1), STATUS_SUCCESS);
        storage.assume_init()
    }
}

fn enter(barrier: &Barrier, flags: u32) -> bool {
    // SAFETY: the barrier outlives the call.
    unsafe { super::enter(barrier, flags, &Yield) }
}

fn delete(barrier: &Barrier) {
    // SAFETY: the barrier outlives the call.
    unsafe { super::delete(barrier, &Yield) }
}

#[test]
fn the_barrier_fits_the_public_structure() {
    assert!(core::mem::size_of::<Barrier>() <= 32);
    assert!(core::mem::align_of::<Barrier>() <= 8);
}

#[test]
fn null_and_single_thread_barriers() {
    let null = core::ptr::null_mut();
    // SAFETY: a null barrier is part of the contract.
    unsafe {
        assert_eq!(init(null, 1, -1), STATUS_INVALID_PARAMETER);
        assert!(!super::enter(null, 0, &Yield));
        super::delete(null, &Yield);
    }
    let one = barrier(1);
    for _ in 0..3 {
        assert!(enter(&one, 0));
        delete(&one);
    }
    // Unknown flags are ignored.
    assert!(enter(&one, !0));
    assert!(enter(&one, 1));
}

#[test]
fn each_cycle_has_exactly_one_last_entrant() {
    const THREADS: usize = 9;
    const CYCLES: u32 = 200;
    let shared = barrier(THREADS as i32);
    let (last, entered) = (AtomicU32::new(0), AtomicU32::new(0));
    thread::scope(|scope| {
        for _ in 0..THREADS {
            scope.spawn(|| {
                for cycle in 1..=CYCLES {
                    entered.fetch_add(1, Ordering::SeqCst);
                    if enter(&shared, 0) {
                        last.fetch_add(1, Ordering::SeqCst);
                    }
                    assert!(entered.load(Ordering::SeqCst) >= cycle * THREADS as u32);
                }
            });
        }
    });
    assert_eq!(last.load(Ordering::SeqCst), CYCLES);
}

#[test]
fn delete_waits_only_for_entrants_that_asked_for_it() {
    for (flags, waits) in [(0, false), (NO_DELETE, true), (!0, true), (1, false)] {
        let shared = barrier(2);
        let deleted = AtomicU32::new(0);
        thread::scope(|scope| {
            let mut threads = Vec::new();
            threads.push(scope.spawn(|| enter(&shared, flags)));
            while shared.reached.load(Ordering::SeqCst) == 0 {
                thread::yield_now();
            }
            let deleter = scope.spawn(|| {
                delete(&shared);
                deleted.store(1, Ordering::SeqCst);
            });
            if waits {
                thread::sleep(Duration::from_millis(30));
                assert_eq!(deleted.load(Ordering::SeqCst), 0, "{flags:#x}");
            } else {
                deleter.join().unwrap();
            }
            threads.push(scope.spawn(|| enter(&shared, 0)));
            let last = threads.into_iter().map(|t| t.join().unwrap());
            assert_eq!(last.filter(|last| *last).count(), 1);
        });
        assert_eq!(deleted.load(Ordering::SeqCst), 1);
    }
}
