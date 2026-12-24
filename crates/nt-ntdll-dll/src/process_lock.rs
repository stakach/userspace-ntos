//! A process-wide lock that owns the data it guards. A thread that finds it held waits in the
//! kernel, so the holder can always run and release it, whatever its priority.

use core::cell::UnsafeCell;
use core::ops::{Deref, DerefMut};

use crate::exports::{
    rtl_enter_critical_section, rtl_leave_critical_section, rtl_raise_status,
    LoaderCriticalSection,
};

pub(crate) struct ProcessLock<T> {
    section: UnsafeCell<LoaderCriticalSection>,
    value: UnsafeCell<T>,
}

// SAFETY: the value is reached only through a guard, and one thread at a time holds the section.
unsafe impl<T: Send> Sync for ProcessLock<T> {}

impl<T> ProcessLock<T> {
    pub(crate) const fn new(value: T) -> Self {
        Self {
            section: UnsafeCell::new(LoaderCriticalSection::new()),
            value: UnsafeCell::new(value),
        }
    }

    /// The caller must not already hold this lock: the section would let it in again.
    pub(crate) fn lock(&self) -> ProcessLockGuard<'_, T> {
        // SAFETY: a static, always initialized section.
        let status = unsafe { rtl_enter_critical_section(self.section.get().cast()) };
        if (status as i32) < 0 {
            // Without the lock there is nothing safe to return.
            unsafe { rtl_raise_status(status) };
            loop {
                core::hint::spin_loop();
            }
        }
        ProcessLockGuard { lock: self }
    }

    /// Start over with a free lock and `value`.
    ///
    /// # Safety
    /// No other thread may be using the lock.
    #[cfg(target_arch = "x86_64")]
    pub(crate) unsafe fn reset(&self, value: T) {
        unsafe {
            *self.section.get() = LoaderCriticalSection::new();
            *self.value.get() = value;
        }
    }
}

pub(crate) struct ProcessLockGuard<'a, T> {
    lock: &'a ProcessLock<T>,
}

impl<T> Deref for ProcessLockGuard<'_, T> {
    type Target = T;
    fn deref(&self) -> &T {
        // SAFETY: this guard's thread holds the section.
        unsafe { &*self.lock.value.get() }
    }
}

impl<T> DerefMut for ProcessLockGuard<'_, T> {
    fn deref_mut(&mut self) -> &mut T {
        // SAFETY: this guard's thread holds the section.
        unsafe { &mut *self.lock.value.get() }
    }
}

impl<T> Drop for ProcessLockGuard<'_, T> {
    fn drop(&mut self) {
        // SAFETY: entered in `lock` by this thread.
        let _ = unsafe { rtl_leave_critical_section(self.lock.section.get().cast()) };
    }
}
