//! Secure memory cache callbacks. A driver may lock pages for a device (secure memory); the
//! user-mode library that caches such mappings registers here to be asked to drop them before
//! `VirtualFree` or `VirtualProtect` tries again. After LiberNT `dll/ntdll/rtl/secmem.c`.

use alloc::vec::Vec;
use core::cell::UnsafeCell;
use core::ffi::c_void;

use super::section_lock::SectionLock;

pub const STATUS_NO_MEMORY: u32 = 0xC000_0017;
pub const STATUS_NOT_FOUND: u32 = 0xC000_0225;

/// `PRTL_SECURE_MEMORY_CACHE_CALLBACK`: whether it released the range.
pub type Callback = unsafe extern "system" fn(*mut c_void, usize) -> u8;

/// The process's callbacks, in registration order.
pub struct SecureMemoryCallbacks<L> {
    lock: L,
    callbacks: UnsafeCell<Vec<Callback>>,
}

// SAFETY: the list is only touched by the thread that holds the lock.
unsafe impl<L: SectionLock> Sync for SecureMemoryCallbacks<L> {}

impl<L: SectionLock> SecureMemoryCallbacks<L> {
    #[allow(clippy::new_without_default)]
    pub const fn new() -> Self {
        Self {
            lock: L::NEW,
            callbacks: UnsafeCell::new(Vec::new()),
        }
    }

    /// Reach the list under the lock. `act` never runs a callback, so a borrow cannot overlap
    /// another one, even though the lock lets its own thread in again.
    fn with_list<R>(&self, act: impl FnOnce(&mut Vec<Callback>) -> R) -> R {
        let _held = self.lock.guard();
        // SAFETY: this thread holds the lock, and no borrow outlives `act`.
        act(unsafe { &mut *self.callbacks.get() })
    }

    pub fn register(&self, callback: Callback) -> Result<(), u32> {
        self.with_list(|callbacks| {
            callbacks.try_reserve(1).map_err(|_| STATUS_NO_MEMORY)?;
            callbacks.push(callback);
            Ok(())
        })
    }

    /// Undo one registration.
    pub fn deregister(&self, callback: Callback) -> Result<(), u32> {
        self.with_list(|callbacks| {
            let index = callbacks
                .iter()
                .position(|registered| *registered as usize == callback as usize)
                .ok_or(STATUS_NOT_FOUND)?;
            callbacks.remove(index);
            Ok(())
        })
    }

    /// Ask every callback to let go of the range; whether any did. The lock is held throughout,
    /// so another thread cannot deregister and unload a callback that is running.
    ///
    /// # Safety
    /// The registered callbacks are callable.
    pub unsafe fn flush(&self, memory: *mut c_void, length: usize) -> bool {
        let _held = self.lock.guard();
        let mut flushed = false;
        let mut index = 0;
        while let Some(callback) = self.with_list(|callbacks| callbacks.get(index).copied()) {
            // SAFETY: caller contract.
            flushed |= unsafe { callback(memory, length) } != 0;
            index += 1;
        }
        flushed
    }
}

#[cfg(test)]
mod tests {
    use super::super::section_lock::host::HostLock;
    use super::*;
    use core::sync::atomic::{AtomicUsize, Ordering};

    static ASKED: AtomicUsize = AtomicUsize::new(0);
    static CALLBACKS: SecureMemoryCallbacks<HostLock> = SecureMemoryCallbacks::new();

    unsafe extern "system" fn keeps(memory: *mut c_void, length: usize) -> u8 {
        assert_eq!((memory as usize, length), (0x1000, 7));
        ASKED.fetch_add(1, Ordering::Relaxed);
        0
    }

    unsafe extern "system" fn releases_once(_: *mut c_void, _: usize) -> u8 {
        CALLBACKS.deregister(releases_once).unwrap();
        1
    }

    #[test]
    fn every_callback_is_asked_and_any_release_counts() {
        let flush = || unsafe { CALLBACKS.flush(0x1000 as *mut c_void, 7) };
        assert!(!flush());
        for callback in [keeps as Callback, keeps, releases_once] {
            CALLBACKS.register(callback).unwrap();
        }
        assert!(flush());
        assert_eq!(ASKED.load(Ordering::Relaxed), 2);
        assert!(!flush(), "the releasing callback deregistered itself");
        assert_eq!(ASKED.load(Ordering::Relaxed), 4);

        assert_eq!(CALLBACKS.deregister(keeps), Ok(()));
        assert_eq!(CALLBACKS.deregister(keeps), Ok(()));
        assert_eq!(CALLBACKS.deregister(keeps), Err(STATUS_NOT_FOUND));
    }
}
