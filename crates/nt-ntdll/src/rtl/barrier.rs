//! `RTL_BARRIER`: a reusable rendezvous over process-local address waits (Wine
//! `dlls/ntdll/sync.c`).

use core::ptr::addr_of;
use core::sync::atomic::{AtomicI32, Ordering::SeqCst};

use crate::{NtStatus, STATUS_INVALID_PARAMETER, STATUS_SUCCESS};

/// The entrant is one that
/// `RtlDeleteBarrier` waits for. Other flags are ignored. (Win32 passes it unless the caller
/// gives `SYNCHRONIZATION_BARRIER_FLAGS_NO_DELETE`.)
pub const NO_DELETE: u32 = 0x1_0000;
/// Native waits do not use CPU for any requested spin count, so the count is only a hint.
const SPIN_LIMIT: u32 = 2000;

/// The private layout inside the 32-byte `RTL_BARRIER`.
#[repr(C)]
pub struct Barrier {
    spin_count: i32,
    total: i32,
    /// Entrants in the current cycle. It stays at the total until every waiter has left.
    reached: AtomicI32,
    /// Entrants that `delete` must wait for.
    structure_locks: AtomicI32,
    /// Entrants that have not yet left the current cycle.
    waiting: AtomicI32,
    complete: AtomicI32,
}

/// `RtlWaitOnAddress` and `RtlWakeAddressAll`. A wait may return early.
pub trait AddressWait {
    fn wait(&self, address: &AtomicI32, expected: i32);
    /// `address` is only a key: it may already have been freed.
    fn wake_all(&self, address: *const AtomicI32);
}

/// # Safety
/// `barrier` is null or writable `RTL_BARRIER` storage that no thread is using.
pub unsafe fn init(barrier: *mut Barrier, threads: i32, spin_count: i32) -> NtStatus {
    if barrier.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: caller contract.
    unsafe {
        barrier.write(Barrier {
            spin_count,
            total: threads,
            reached: AtomicI32::new(0),
            structure_locks: AtomicI32::new(0),
            waiting: AtomicI32::new(0),
            complete: AtomicI32::new(0),
        });
    }
    STATUS_SUCCESS
}

/// Wait until every entrant that asked for it has left the barrier.
///
/// # Safety
/// `barrier` is null or an initialized barrier.
pub unsafe fn delete(barrier: *const Barrier, waits: &impl AddressWait) {
    // SAFETY: caller contract.
    let Some(barrier) = (unsafe { barrier.as_ref() }) else {
        return;
    };
    wait_while(&barrier.structure_locks, 0, waits, |locks| locks != 0);
}

/// Enter the barrier and wait for the rest of its threads. True for the last to arrive.
///
/// # Safety
/// `barrier` is null or an initialized barrier. Without [`NO_DELETE`] it must also stay valid
/// until every entrant has returned.
pub unsafe fn enter(barrier: *const Barrier, flags: u32, waits: &impl AddressWait) -> bool {
    if barrier.is_null() {
        return false;
    }
    let guarded = flags & NO_DELETE != 0;
    // SAFETY: the barrier is live on entry. Taking the structure lock first keeps it live until
    // that lock is dropped.
    let (last, locks) = unsafe {
        let locks = addr_of!((*barrier).structure_locks);
        if guarded {
            (*locks).fetch_add(1, SeqCst);
        }
        ((*barrier).rendezvous(waits), locks)
    };
    // SAFETY: this entrant still holds the structure lock. After it is dropped the address is
    // used only as a key.
    if guarded && unsafe { (*locks).fetch_sub(1, SeqCst) } == 1 {
        waits.wake_all(locks);
    }
    last
}

impl Barrier {
    fn rendezvous(&self, waits: &impl AddressWait) -> bool {
        let spins = (self.spin_count as u32).min(SPIN_LIMIT);
        // Let the previous cycle finish leaving.
        wait_while(&self.reached, spins, waits, |reached| reached >= self.total);
        self.waiting.fetch_add(1, SeqCst);
        let last = self.reached.fetch_add(1, SeqCst) + 1 >= self.total;
        if last {
            self.complete.store(1, SeqCst);
            waits.wake_all(&self.complete);
        } else {
            wait_while(&self.complete, spins, waits, |complete| complete == 0);
        }
        if self.waiting.fetch_sub(1, SeqCst) == 1 {
            self.complete.store(0, SeqCst);
            self.reached.store(0, SeqCst);
            waits.wake_all(&self.reached);
        }
        last
    }
}

/// Spin, then block, while `blocked` holds for the value at `address`.
fn wait_while(
    address: &AtomicI32,
    mut spins: u32,
    waits: &impl AddressWait,
    blocked: impl Fn(i32) -> bool,
) {
    loop {
        let value = address.load(SeqCst);
        if !blocked(value) {
            return;
        }
        if spins > 0 {
            spins -= 1;
            core::hint::spin_loop();
        } else {
            waits.wait(address, value);
        }
    }
}

#[cfg(test)]
#[path = "barrier_tests.rs"]
mod tests;
