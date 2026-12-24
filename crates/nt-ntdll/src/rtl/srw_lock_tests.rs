extern crate std;

use super::*;
use crate::rtl::wait_address::host::HostWaits;
use crate::{sync::STATUS_TIMEOUT, STATUS_SUCCESS};
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

/// Run `threads` copies of `body` and fail if they have not all finished in time.
fn finish(threads: usize, body: impl Fn(usize) + Send + Copy + 'static) {
    let (done, finished) = mpsc::channel();
    for index in 0..threads {
        let done = done.clone();
        thread::spawn(move || {
            body(index);
            done.send(()).unwrap();
        });
    }
    for count in 0..threads {
        finished
            .recv_timeout(Duration::from_secs(60))
            .unwrap_or_else(|_| panic!("only {count} of {threads} threads finished"));
    }
}

/// The interleaving that left releasers blocked on a free lock (#996).
#[test]
fn contended_exclusive_owners_all_finish() {
    static LOCK: SrwLock = SrwLock::new();
    static COUNT: AtomicU64 = AtomicU64::new(0);
    finish(4, |_| {
        for _ in 0..50_000 {
            LOCK.acquire_exclusive(&HostWaits);
            // Not atomic as a whole: only the lock keeps it exact.
            COUNT.store(COUNT.load(Relaxed) + 1, Relaxed);
            LOCK.release_exclusive(&HostWaits).unwrap();
        }
    });
    assert_eq!(COUNT.load(Relaxed), 200_000);
    assert_eq!(LOCK.0.load(SeqCst), 0);
}

#[test]
fn shared_and_exclusive_owners_exclude_each_other() {
    static LOCK: SrwLock = SrwLock::new();
    static LEFT: AtomicU64 = AtomicU64::new(0);
    static RIGHT: AtomicU64 = AtomicU64::new(0);
    finish(6, |index| {
        for _ in 0..20_000 {
            if index < 2 {
                LOCK.acquire_exclusive(&HostWaits);
                LEFT.store(LEFT.load(Relaxed) + 1, Relaxed);
                RIGHT.store(RIGHT.load(Relaxed) + 1, Relaxed);
                LOCK.release_exclusive(&HostWaits).unwrap();
            } else {
                LOCK.acquire_shared(&HostWaits);
                assert_eq!(LEFT.load(Relaxed), RIGHT.load(Relaxed));
                LOCK.release_shared(&HostWaits).unwrap();
            }
        }
    });
    assert_eq!(LEFT.load(Relaxed), 40_000);
    assert_eq!(LOCK.0.load(SeqCst), 0);
}

#[test]
fn try_acquire_and_release_follow_the_ownership() {
    let lock = SrwLock::new();
    assert_eq!(lock.release_exclusive(&HostWaits), Err(NotOwned));
    assert_eq!(lock.release_shared(&HostWaits), Err(NotOwned));
    assert!(lock.try_acquire_shared() && lock.try_acquire_shared());
    assert!(!lock.try_acquire_exclusive());
    assert_eq!(lock.release_exclusive(&HostWaits), Err(NotOwned));
    assert_eq!(lock.release_shared(&HostWaits), Ok(()));
    assert_eq!(lock.release_shared(&HostWaits), Ok(()));
    assert!(lock.try_acquire_exclusive());
    assert!(!lock.try_acquire_exclusive() && !lock.try_acquire_shared());
    assert_eq!(lock.release_shared(&HostWaits), Err(NotOwned));
    assert_eq!(lock.release_exclusive(&HostWaits), Ok(()));
    assert_eq!(lock.0.load(SeqCst), 0);
}

#[test]
fn a_waiting_exclusive_caller_holds_back_new_shared_owners() {
    static LOCK: SrwLock = SrwLock::new();
    LOCK.acquire_shared(&HostWaits);
    let writer = thread::spawn(|| {
        LOCK.acquire_exclusive(&HostWaits);
        LOCK.release_exclusive(&HostWaits).unwrap();
    });
    while LOCK.0.load(SeqCst) & WAITERS_AND_EXCLUSIVE == 0 {
        thread::yield_now();
    }
    assert!(!LOCK.try_acquire_shared());
    LOCK.release_shared(&HostWaits).unwrap();
    writer.join().unwrap();
    assert!(LOCK.try_acquire_shared());
}

#[test]
fn a_condition_variable_passes_every_item() {
    static LOCK: SrwLock = SrwLock::new();
    static FILLED: ConditionVariable = ConditionVariable::new();
    static EMPTIED: ConditionVariable = ConditionVariable::new();
    static FULL: AtomicBool = AtomicBool::new(false);
    static TAKEN: AtomicU64 = AtomicU64::new(0);
    fn wait_until(full: bool, condition: &ConditionVariable) {
        while FULL.load(Relaxed) != full {
            condition.sleep(
                core::ptr::null(),
                &HostWaits,
                || LOCK.release_exclusive(&HostWaits).unwrap(),
                || LOCK.acquire_exclusive(&HostWaits),
            );
        }
    }
    finish(4, |index| {
        for _ in 0..10_000 {
            LOCK.acquire_exclusive(&HostWaits);
            let produces = index < 2;
            wait_until(!produces, if produces { &EMPTIED } else { &FILLED });
            FULL.store(produces, Relaxed);
            if !produces {
                TAKEN.store(TAKEN.load(Relaxed) + 1, Relaxed);
            }
            LOCK.release_exclusive(&HostWaits).unwrap();
            if produces { &FILLED } else { &EMPTIED }.wake_one(&HostWaits);
        }
    });
    assert_eq!(TAKEN.load(Relaxed), 20_000);
}

#[test]
fn a_wake_between_release_and_sleep_is_not_lost() {
    let condition = ConditionVariable::new();
    let status = condition.sleep(
        core::ptr::null(),
        &HostWaits,
        || condition.wake_one(&HostWaits),
        || {},
    );
    assert_eq!(status, STATUS_SUCCESS);
}

#[test]
fn a_sleep_reports_its_timeout_after_taking_the_lock_back() {
    let condition = ConditionVariable::new();
    let held = AtomicBool::new(true);
    let timeout = -10_000i64;
    let status = condition.sleep(
        &timeout,
        &HostWaits,
        || held.store(false, Relaxed),
        || held.store(true, Relaxed),
    );
    assert_eq!(status, STATUS_TIMEOUT);
    assert!(held.load(Relaxed));
}
