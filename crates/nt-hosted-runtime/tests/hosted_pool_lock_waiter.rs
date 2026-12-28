//! A component thread that waits for its pool lock, on one processor with fixed priorities.

use nt_hosted_runtime::{
    acquire_as_component, release_hosted_pool_lock, try_acquire_hosted_pool_lock,
    HostedPoolLockHolder,
};
use std::cell::Cell;
use std::sync::atomic::{AtomicU64, Ordering};

const HOLDER: HostedPoolLockHolder =
    HostedPoolLockHolder::Component { stack_pointer: 0x1000_f01e_b70 };
const WAITER: HostedPoolLockHolder =
    HostedPoolLockHolder::Component { stack_pointer: 0x1001_101f_750 };

/// Run 52352714922: the waiter is an interrupt lane, so a yield never runs the holder.
#[test]
fn a_waiter_above_the_holder_gets_the_exact_holder_a_turn() {
    let lock = AtomicU64::new(0);
    try_acquire_hosted_pool_lock(&lock, HOLDER).unwrap();
    let (yields, turns) = (Cell::new(0), Cell::new(0));
    acquire_as_component(&lock, WAITER, || {
        yields.set(yields.get() + 1);
        assert!(yields.get() < 100, "yielding does not reach a holder of lower priority");
    }, |stack_pointer| {
        assert_eq!(HostedPoolLockHolder::Component { stack_pointer }, HOLDER);
        turns.set(turns.get() + 1);
        // One turn may end before the holder is through.
        if turns.get() == 3 { release_hosted_pool_lock(&lock, HOLDER).unwrap(); }
    });
    assert_eq!(turns.get(), 3);
    assert_eq!(lock.load(Ordering::Relaxed), WAITER.word());
}

#[test]
fn a_holder_that_a_yield_reaches_costs_no_request() {
    let lock = AtomicU64::new(0);
    try_acquire_hosted_pool_lock(&lock, HOLDER).unwrap();
    acquire_as_component(&lock, WAITER,
        || release_hosted_pool_lock(&lock, HOLDER).unwrap(),
        |_| panic!("the holder is through"));
    assert_eq!(lock.load(Ordering::Relaxed), WAITER.word());
}

#[test]
fn a_free_lock_is_taken_at_once() {
    let lock = AtomicU64::new(0);
    acquire_as_component(&lock, WAITER, || panic!("no wait"), |_| panic!("no holder"));
    assert_eq!(lock.load(Ordering::Relaxed), WAITER.word());
}
