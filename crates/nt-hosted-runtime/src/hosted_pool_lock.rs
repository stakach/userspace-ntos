//! Holder-tagged admission for the pool lock word that the root executor and a hosted
//! component's threads share in the component's pool page.
//!
//! Every hosted thread runs on root's processor below root's priority, and root can hold a
//! component thread's execution. A component holder observed by root therefore cannot release
//! until root returns or hands it the processor. Root never yields or spins for it: a runnable
//! holder gets a bounded number of exact dispatches, and any other holder is a no-effects refusal.
//! The word names its holder so root can resolve the thread and a refusal can say who owns the
//! pool.

use core::sync::atomic::{AtomicU64, Ordering};

pub const HOSTED_POOL_LOCK_FREE: u64 = 0;

const ROOT_WORD: u64 = 1 << 63;
const COMPONENT_TAG: u64 = 1 << 62;
const STACK_MASK: u64 = COMPONENT_TAG - 1;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HostedPoolLockHolder {
    Root,
    /// A component thread, named by its stack pointer at acquisition.
    Component { stack_pointer: u64 },
    /// A held word written by neither tagged side.
    Unknown(u64),
}

impl HostedPoolLockHolder {
    pub const fn word(self) -> u64 {
        match self {
            Self::Root => ROOT_WORD,
            Self::Component { stack_pointer } => COMPONENT_TAG | (stack_pointer & STACK_MASK),
            Self::Unknown(word) => word,
        }
    }

    pub const fn decode(word: u64) -> Option<Self> {
        if word == HOSTED_POOL_LOCK_FREE {
            None
        } else if word == ROOT_WORD {
            Some(Self::Root)
        } else if word & (ROOT_WORD | COMPONENT_TAG) == COMPONENT_TAG {
            Some(Self::Component { stack_pointer: word & STACK_MASK })
        } else {
            Some(Self::Unknown(word))
        }
    }
}

/// One strong attempt. `Err` names the current holder and leaves the word unchanged.
pub fn try_acquire_hosted_pool_lock(
    lock: &AtomicU64,
    holder: HostedPoolLockHolder,
) -> Result<(), HostedPoolLockHolder> {
    lock.compare_exchange(HOSTED_POOL_LOCK_FREE, holder.word(), Ordering::Acquire, Ordering::Relaxed)
        .map(|_| ())
        .map_err(|word| HostedPoolLockHolder::decode(word).unwrap_or(HostedPoolLockHolder::Unknown(word)))
}

/// The request of a waiting component thread that root give one turn to the thread on whose stack
/// the given address lies. It has no other effect. An operation of the source-IRP label, which
/// both ordinary and interrupt lanes can call.
pub const LET_HOLDER_RUN: u64 = 22;

/// A component thread's own acquisition. Yielding only reaches threads of the waiter's priority,
/// and a holder can have a lower one: an interrupt lane runs above the driver's other threads,
/// and a driver can raise a thread itself. `run_holder` therefore asks root to run the holder,
/// which the word names by its stack pointer.
pub fn acquire_as_component(
    lock: &AtomicU64,
    waiter: HostedPoolLockHolder,
    mut yield_now: impl FnMut(),
    mut run_holder: impl FnMut(u64),
) {
    while let Err(holder) = try_acquire_hosted_pool_lock(lock, waiter) {
        yield_now();
        if let HostedPoolLockHolder::Component { stack_pointer } = holder {
            if lock.load(Ordering::Relaxed) == holder.word() {
                run_holder(stack_pointer);
            }
        }
    }
}

/// Dispatches of a contended lock's holders before root gives up on one admission.
pub const ROOT_POOL_HANDOFF_ROUNDS: usize = 8;

/// What one attempt to run the exact holder did.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HolderHandoff {
    /// The holder got the processor.
    Dispatched,
    /// The kernel refused: the holder is suspended, execution-held, faulted or blocked.
    NotRunnable,
    /// The stack pointer names no single registered thread.
    Unregistered,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RootPoolRefusalReason {
    /// Root is the single executor: a root holder is an outer frame of the same operation.
    NotComponent,
    UnregisteredHolder,
    HolderNotRunnable,
    HandoffBudget,
}

impl RootPoolRefusalReason {
    pub const fn name(self) -> &'static [u8] {
        match self {
            Self::NotComponent => b"not-component",
            Self::UnregisteredHolder => b"unregistered-holder",
            Self::HolderNotRunnable => b"holder-not-runnable",
            Self::HandoffBudget => b"handoff-budget",
        }
    }
}

/// The lock word is unchanged and root still owns its work.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RootPoolRefusal {
    pub holder: HostedPoolLockHolder,
    pub reason: RootPoolRefusalReason,
}

/// Root's admission. Each round gives the current holder, named by its stack pointer, one
/// dispatch through `hand_off` and tries again.
pub fn admit_root_pool_lock(
    lock: &AtomicU64,
    mut hand_off: impl FnMut(u64) -> HolderHandoff,
) -> Result<(), RootPoolRefusal> {
    let attempt = || try_acquire_hosted_pool_lock(lock, HostedPoolLockHolder::Root);
    let Err(mut holder) = attempt() else { return Ok(()) };
    for _ in 0..ROOT_POOL_HANDOFF_ROUNDS {
        let HostedPoolLockHolder::Component { stack_pointer } = holder else {
            return Err(RootPoolRefusal { holder, reason: RootPoolRefusalReason::NotComponent });
        };
        let handoff = hand_off(stack_pointer);
        if handoff == HolderHandoff::Unregistered {
            return Err(RootPoolRefusal {
                holder,
                reason: RootPoolRefusalReason::UnregisteredHolder,
            });
        }
        let Err(current) = attempt() else { return Ok(()) };
        holder = current;
        if handoff == HolderHandoff::NotRunnable {
            return Err(RootPoolRefusal {
                holder,
                reason: RootPoolRefusalReason::HolderNotRunnable,
            });
        }
    }
    Err(RootPoolRefusal { holder, reason: RootPoolRefusalReason::HandoffBudget })
}

/// `STATUS_RETRY`: root refused a component's request because of the pool lock, before it changed
/// anything. The component is the one that can wait for the holder.
pub const HOSTED_POOL_BUSY: i32 = 0xC000_022D_u32 as i32;

/// A component's request that needs its pool in root. `wait` lets the holder run, as a component
/// does when it takes the same lock itself.
pub fn request_past_pool_holder(mut request: impl FnMut() -> i32, mut wait: impl FnMut()) -> i32 {
    loop {
        let status = request();
        if status != HOSTED_POOL_BUSY {
            return status;
        }
        wait();
    }
}

/// Clears only `holder`'s own hold. `Err` reports the actual holder (`None` when already free).
pub fn release_hosted_pool_lock(
    lock: &AtomicU64,
    holder: HostedPoolLockHolder,
) -> Result<(), Option<HostedPoolLockHolder>> {
    lock.compare_exchange(holder.word(), HOSTED_POOL_LOCK_FREE, Ordering::Release, Ordering::Relaxed)
        .map(|_| ())
        .map_err(HostedPoolLockHolder::decode)
}
