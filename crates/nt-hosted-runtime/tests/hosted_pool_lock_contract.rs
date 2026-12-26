use core::sync::atomic::{AtomicU64, Ordering};
use nt_hosted_runtime::{
    admit_root_pool_lock, HolderHandoff, RootPoolRefusalReason, ROOT_POOL_HANDOFF_ROUNDS,
    release_hosted_pool_lock, try_acquire_hosted_pool_lock, HostedPoolLockHolder,
    HOSTED_POOL_LOCK_FREE,
};

const HOLDER_STACK: u64 = 0x1000_f01f_240;

/// One unit of root work that needs the component's pool metadata, retained across a refusal
/// together with the exact pool identity and the work's owner.
struct RetainedPoolWork {
    pool_generation: u64,
    owner: u64,
    completions: u64,
}

impl RetainedPoolWork {
    /// A busy pool returns without waiting. The work stays owned by this record.
    fn attempt(&mut self, lock: &AtomicU64, pool_generation: u64) -> bool {
        assert_eq!(pool_generation, self.pool_generation, "retained work names one exact pool");
        if try_acquire_hosted_pool_lock(lock, HostedPoolLockHolder::Root).is_err() {
            return false;
        }
        self.completions += 1;
        release_hosted_pool_lock(lock, HostedPoolLockHolder::Root).unwrap();
        true
    }
}

#[test]
fn root_refuses_a_suspended_component_holder_and_completes_once_after_it_runs() {
    let lock = AtomicU64::new(HOSTED_POOL_LOCK_FREE);
    let holder = HostedPoolLockHolder::Component { stack_pointer: HOLDER_STACK };
    try_acquire_hosted_pool_lock(&lock, holder).unwrap();
    let held = lock.load(Ordering::Relaxed);

    // The holder is suspended (or execution-held, or preempted below root's priority): it cannot
    // run until root returns. Every root attempt is one bounded refusal naming the holder.
    let mut work = RetainedPoolWork { pool_generation: 7, owner: 0x44, completions: 0 };
    for _ in 0..1024 {
        assert!(!work.attempt(&lock, 7));
        assert_eq!(try_acquire_hosted_pool_lock(&lock, HostedPoolLockHolder::Root), Err(holder));
    }
    assert_eq!(lock.load(Ordering::Relaxed), held, "a refusal has no effect on the lock word");
    assert_eq!((work.owner, work.completions), (0x44, 0), "ownership is retained, nothing ran");

    // Root returned to its loop; the holder ran and released its own hold.
    release_hosted_pool_lock(&lock, holder).unwrap();
    assert!(work.attempt(&lock, 7));
    assert_eq!(work.completions, 1);
    assert_eq!(lock.load(Ordering::Relaxed), HOSTED_POOL_LOCK_FREE);
}

#[test]
fn the_lock_word_names_its_holder_side_and_thread() {
    let lock = AtomicU64::new(HOSTED_POOL_LOCK_FREE);
    assert_eq!(HostedPoolLockHolder::decode(lock.load(Ordering::Relaxed)), None);

    try_acquire_hosted_pool_lock(&lock, HostedPoolLockHolder::Root).unwrap();
    assert_eq!(HostedPoolLockHolder::decode(lock.load(Ordering::Relaxed)),
        Some(HostedPoolLockHolder::Root));
    let component = HostedPoolLockHolder::Component { stack_pointer: HOLDER_STACK };
    assert_eq!(try_acquire_hosted_pool_lock(&lock, component), Err(HostedPoolLockHolder::Root));
    release_hosted_pool_lock(&lock, HostedPoolLockHolder::Root).unwrap();

    try_acquire_hosted_pool_lock(&lock, component).unwrap();
    assert_eq!(HostedPoolLockHolder::decode(lock.load(Ordering::Relaxed)), Some(component));

    // A zero stack is still a held word; an untagged legacy word is held by an unknown side.
    let zero_stack = HostedPoolLockHolder::Component { stack_pointer: 0 };
    assert_ne!(zero_stack.word(), HOSTED_POOL_LOCK_FREE);
    assert_eq!(HostedPoolLockHolder::decode(1), Some(HostedPoolLockHolder::Unknown(1)));
}

#[test]
fn a_release_only_clears_the_releasers_own_hold() {
    let lock = AtomicU64::new(HOSTED_POOL_LOCK_FREE);
    let component = HostedPoolLockHolder::Component { stack_pointer: HOLDER_STACK };
    try_acquire_hosted_pool_lock(&lock, component).unwrap();
    assert_eq!(release_hosted_pool_lock(&lock, HostedPoolLockHolder::Root), Err(Some(component)));
    let other = HostedPoolLockHolder::Component { stack_pointer: HOLDER_STACK + 0x1000 };
    assert_eq!(release_hosted_pool_lock(&lock, other), Err(Some(component)));
    assert_eq!(HostedPoolLockHolder::decode(lock.load(Ordering::Relaxed)), Some(component));
    release_hosted_pool_lock(&lock, component).unwrap();
    assert_eq!(release_hosted_pool_lock(&lock, component), Err(None));
}

const HOLDER: HostedPoolLockHolder = HostedPoolLockHolder::Component { stack_pointer: HOLDER_STACK };

fn held_by(holder: HostedPoolLockHolder) -> AtomicU64 {
    let lock = AtomicU64::new(HOSTED_POOL_LOCK_FREE);
    try_acquire_hosted_pool_lock(&lock, holder).unwrap();
    lock
}

/// KVM 51549154070 (#732): root outranks a holder preempted inside the lock, so only an exact
/// dispatch of that thread lets it release.
#[test]
fn root_admits_the_pool_after_its_runnable_holder_ran() {
    let lock = held_by(HOLDER);
    let mut dispatched = Vec::new();
    admit_root_pool_lock(&lock, |stack_pointer| {
        dispatched.push(stack_pointer);
        release_hosted_pool_lock(&lock, HOLDER).unwrap();
        HolderHandoff::Dispatched
    }).unwrap();
    assert_eq!(dispatched, [HOLDER_STACK], "one dispatch of the exact holder");
    assert_eq!(HostedPoolLockHolder::decode(lock.load(Ordering::Relaxed)),
        Some(HostedPoolLockHolder::Root));
}

#[test]
fn a_free_pool_is_admitted_without_a_dispatch() {
    let lock = AtomicU64::new(HOSTED_POOL_LOCK_FREE);
    admit_root_pool_lock(&lock, |_| panic!("no holder to run")).unwrap();
}

/// The thread root ran released its hold, and another thread took the lock.
#[test]
fn each_round_names_the_current_holder() {
    let other = HostedPoolLockHolder::Component { stack_pointer: HOLDER_STACK + 0x4_0000 };
    let lock = held_by(HOLDER);
    let mut dispatched = Vec::new();
    admit_root_pool_lock(&lock, |stack_pointer| {
        dispatched.push(stack_pointer);
        if stack_pointer == HOLDER_STACK {
            release_hosted_pool_lock(&lock, HOLDER).unwrap();
            try_acquire_hosted_pool_lock(&lock, other).unwrap();
        } else {
            release_hosted_pool_lock(&lock, other).unwrap();
        }
        HolderHandoff::Dispatched
    }).unwrap();
    assert_eq!(dispatched, [HOLDER_STACK, HOLDER_STACK + 0x4_0000]);
}

/// Every refusal leaves the word as it was and says why.
#[test]
fn a_holder_root_cannot_run_is_refused_without_effect() {
    for (outcome, reason, attempts) in [
        (HolderHandoff::NotRunnable, RootPoolRefusalReason::HolderNotRunnable, 1),
        (HolderHandoff::Unregistered, RootPoolRefusalReason::UnregisteredHolder, 1),
        (HolderHandoff::Dispatched, RootPoolRefusalReason::HandoffBudget, ROOT_POOL_HANDOFF_ROUNDS),
    ] {
        let lock = held_by(HOLDER);
        let mut calls = 0;
        let refusal = admit_root_pool_lock(&lock, |_| { calls += 1; outcome }).unwrap_err();
        assert_eq!((refusal.holder, refusal.reason, calls), (HOLDER, reason, attempts));
        assert_eq!(lock.load(Ordering::Relaxed), HOLDER.word());
    }
    for holder in [HostedPoolLockHolder::Root, HostedPoolLockHolder::Unknown(1)] {
        let lock = held_by(holder);
        let refusal = admit_root_pool_lock(&lock, |_| panic!("no exact thread")).unwrap_err();
        assert_eq!((refusal.holder, refusal.reason), (holder, RootPoolRefusalReason::NotComponent));
    }
}

/// #1182: one thread of a driver frees memory while another holds the pool and cannot run.
#[test]
fn a_free_waits_for_the_other_threads_hold() {
    use nt_hosted_runtime::{
        admit_root_pool_lock, request_past_pool_holder, HolderHandoff, HOSTED_POOL_BUSY,
    };
    let lock = AtomicU64::new(0);
    let holder = HostedPoolLockHolder::Component { stack_pointer: 0x100_0f01_f120 };
    try_acquire_hosted_pool_lock(&lock, holder).unwrap();
    let (freed, waits) = (std::cell::Cell::new(0), std::cell::Cell::new(0));
    let status = request_past_pool_holder(
        || {
            if admit_root_pool_lock(&lock, |_| HolderHandoff::NotRunnable).is_err() {
                return HOSTED_POOL_BUSY;
            }
            freed.set(freed.get() + 1);
            release_hosted_pool_lock(&lock, HostedPoolLockHolder::Root).unwrap();
            0
        },
        || {
            waits.set(waits.get() + 1);
            if waits.get() == 3 {
                release_hosted_pool_lock(&lock, holder).unwrap();
            }
        },
    );
    assert_eq!((status, freed.get(), waits.get()), (0, 1, 3));

    // Any other answer is final, a bad pointer's included.
    let mut asked = 0;
    let invalid = 0xC000_0008_u32 as i32;
    let status = request_past_pool_holder(|| { asked += 1; invalid }, || panic!("nothing to wait for"));
    assert_eq!((status, asked), (invalid, 1));
}
