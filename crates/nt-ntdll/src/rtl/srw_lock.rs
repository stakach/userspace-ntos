//! `RTL_SRWLOCK` and `RTL_CONDITION_VARIABLE` over process-local address waits (Wine
//! `dlls/ntdll/sync.c`). Both compare the value before sleeping, so a wake cannot be missed and
//! a release never waits for anyone.

use core::sync::atomic::{AtomicU32, Ordering::SeqCst};

use super::wait_address::AddressWait;
use crate::NtStatus;

/// The caller does not hold the lock in the way it is releasing it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NotOwned;

/// The first four bytes of the pointer-sized `RTL_SRWLOCK`:
/// - bit 0: held exclusively
/// - bits 1 to 15: waiting exclusive callers, which hold back new shared ones
/// - bits 16 to 31: owners
///
/// Exclusive callers sleep on the owners alone and shared callers on the whole word, so a
/// release can wake either kind.
#[repr(transparent)]
#[derive(Default)]
pub struct SrwLock(AtomicU32);

const EXCLUSIVE: u32 = 1;
const EXCLUSIVE_WAITER: u32 = 2;
const WAITERS_AND_EXCLUSIVE: u32 = 0xFFFF;
const OWNER: u32 = 0x1_0000;
const OWNERS_OFFSET: usize = 2;

const fn owners(word: u32) -> u32 {
    word >> 16
}

impl SrwLock {
    pub const fn new() -> Self {
        Self(AtomicU32::new(0))
    }

    fn whole(&self) -> *const u8 {
        self.0.as_ptr().cast()
    }

    fn owners_address(&self) -> *const u8 {
        self.whole().wrapping_add(OWNERS_OFFSET)
    }

    /// Replace the word with `next(word)`, or return the word that `next` refuses.
    fn update(&self, next: impl FnMut(u32) -> Option<u32>) -> Result<u32, u32> {
        self.0.try_update(SeqCst, SeqCst, next)
    }

    pub fn try_acquire_exclusive(&self) -> bool {
        self.update(|word| (owners(word) == 0).then(|| word + OWNER | EXCLUSIVE)).is_ok()
    }

    pub fn try_acquire_shared(&self) -> bool {
        self.update(|word| (word & WAITERS_AND_EXCLUSIVE == 0).then(|| word + OWNER)).is_ok()
    }

    pub fn acquire_exclusive(&self, waits: &impl AddressWait) {
        if self.try_acquire_exclusive() {
            return;
        }
        self.0.fetch_add(EXCLUSIVE_WAITER, SeqCst);
        while let Err(word) = self.update(|word| {
            (owners(word) == 0).then(|| (word + OWNER - EXCLUSIVE_WAITER) | EXCLUSIVE)
        }) {
            waits.wait(
                self.owners_address(),
                &(owners(word) as u16).to_ne_bytes(),
                core::ptr::null(),
            );
        }
    }

    pub fn acquire_shared(&self, waits: &impl AddressWait) {
        while let Err(word) =
            self.update(|word| (word & WAITERS_AND_EXCLUSIVE == 0).then(|| word + OWNER))
        {
            waits.wait(self.whole(), &word.to_ne_bytes(), core::ptr::null());
        }
    }

    pub fn release_exclusive(&self, waits: &impl AddressWait) -> Result<(), NotOwned> {
        let word = self
            .update(|word| (word & EXCLUSIVE != 0).then(|| (word & !EXCLUSIVE) - OWNER))
            .map_err(|_| NotOwned)?;
        // Another thread may already have taken, released and freed the lock: from here its
        // address is only a key.
        if word & WAITERS_AND_EXCLUSIVE != EXCLUSIVE {
            waits.wake_one(self.owners_address());
        } else {
            waits.wake_all(self.whole());
        }
        Ok(())
    }

    pub fn release_shared(&self, waits: &impl AddressWait) -> Result<(), NotOwned> {
        let word = self
            .update(|word| (word & EXCLUSIVE == 0 && owners(word) != 0).then(|| word - OWNER))
            .map_err(|_| NotOwned)?;
        if owners(word) == 1 {
            waits.wake_one(self.owners_address());
        }
        Ok(())
    }
}

/// The first four bytes of the pointer-sized `RTL_CONDITION_VARIABLE`: how many wakes it has
/// had. A sleeper that read an older count does not sleep.
#[repr(transparent)]
#[derive(Default)]
pub struct ConditionVariable(AtomicU32);

impl ConditionVariable {
    pub const fn new() -> Self {
        Self(AtomicU32::new(0))
    }

    fn address(&self) -> *const u8 {
        self.0.as_ptr().cast()
    }

    pub fn wake_one(&self, waits: &impl AddressWait) {
        self.0.fetch_add(1, SeqCst);
        waits.wake_one(self.address());
    }

    pub fn wake_all(&self, waits: &impl AddressWait) {
        self.0.fetch_add(1, SeqCst);
        waits.wake_all(self.address());
    }

    /// Sleep with the caller's lock given up through `release` and taken back by `acquire`. It
    /// may wake early, like any condition variable.
    pub fn sleep(
        &self,
        timeout: *const i64,
        waits: &impl AddressWait,
        release: impl FnOnce(),
        acquire: impl FnOnce(),
    ) -> NtStatus {
        let wakes = self.0.load(SeqCst);
        release();
        let status = waits.wait(self.address(), &wakes.to_ne_bytes(), timeout);
        acquire();
        status
    }
}

#[cfg(test)]
#[path = "srw_lock_tests.rs"]
mod tests;
