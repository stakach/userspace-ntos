//! Process-wide locks and the tables they guard. A thread that finds a lock held waits in the
//! kernel, so the holder can always run and release it, whatever its priority.

use core::cell::UnsafeCell;
use core::ops::{Deref, DerefMut};
use core::pin::Pin;

use nt_ntdll::rtl::dynamic_function_table::DynamicFunctionTables;
use nt_ntdll::rtl::secure_memory::SecureMemoryCallbacks;
use nt_ntdll::rtl::section_lock::{SectionGuard, SectionLock};
use nt_ntdll::rtl::vectored_handler::VectoredHandlers;
use nt_ntdll::rtl::wait_address::AddressWaitTable;
use nt_slot_table::{Refusal, SlotTable};

use crate::exports::{
    rtl_enter_critical_section, rtl_leave_critical_section, rtl_raise_status,
    LoaderCriticalSection,
};

/// One of ntdll's critical sections.
pub(crate) struct ProcessSection(UnsafeCell<LoaderCriticalSection>);

// SAFETY: threads touch the section only through the critical section routines.
unsafe impl Sync for ProcessSection {}

impl SectionLock for ProcessSection {
    const NEW: Self = Self(UnsafeCell::new(LoaderCriticalSection::new()));

    fn acquire(&self) {
        // SAFETY: always an initialized section.
        let status = unsafe { rtl_enter_critical_section(self.0.get().cast()) };
        if (status as i32) < 0 {
            // Without the lock there is nothing safe to return to.
            unsafe { rtl_raise_status(status) };
            loop {
                core::hint::spin_loop();
            }
        }
    }

    unsafe fn release(&self) {
        // SAFETY: this thread entered the section.
        let _ = unsafe { rtl_leave_critical_section(self.0.get().cast()) };
    }
}

/// A lock that owns the data it guards.
pub(crate) struct ProcessLock<T> {
    section: ProcessSection,
    value: UnsafeCell<T>,
}

// SAFETY: the value is reached only through a guard, and one thread at a time holds the section.
unsafe impl<T: Send> Sync for ProcessLock<T> {}

impl<T> ProcessLock<T> {
    pub(crate) const fn new(value: T) -> Self {
        Self {
            section: ProcessSection::NEW,
            value: UnsafeCell::new(value),
        }
    }

    /// The caller must not already hold this lock: the section would let it in again.
    pub(crate) fn lock(&self) -> ProcessLockGuard<'_, T> {
        ProcessLockGuard {
            _held: self.section.guard(),
            value: self.value.get(),
        }
    }

    /// Start over with a free lock and `value`.
    ///
    /// # Safety
    /// No other thread may be using the lock.
    #[cfg(target_arch = "x86_64")]
    pub(crate) unsafe fn reset(&self, value: T) {
        unsafe {
            *self.section.0.get() = LoaderCriticalSection::new();
            // The old value belongs to another process: forget it, and do not free it.
            self.value.get().write(value);
        }
    }
}

pub(crate) struct ProcessLockGuard<'a, T> {
    _held: SectionGuard<'a, ProcessSection>,
    value: *mut T,
}

impl<T> Deref for ProcessLockGuard<'_, T> {
    type Target = T;
    fn deref(&self) -> &T {
        // SAFETY: this guard's thread holds the section.
        unsafe { &*self.value }
    }
}

impl<T> DerefMut for ProcessLockGuard<'_, T> {
    fn deref_mut(&mut self) -> &mut T {
        // SAFETY: this guard's thread holds the section.
        unsafe { &mut *self.value }
    }
}

/// Call `make` until its table has room, which is allocated without the lock. Fails with what
/// `make` refuses with, or with `no_memory`.
pub(crate) fn with_room<M, T, R>(
    lock: &ProcessLock<M>,
    table: fn(&mut M) -> &mut SlotTable<T>,
    no_memory: u32,
    mut make: impl FnMut(&mut M) -> Result<R, Refusal>,
) -> Result<R, u32> {
    loop {
        let full = match make(&mut lock.lock()) {
            Ok(made) => return Ok(made),
            Err(Refusal::Status(status)) => return Err(status),
            Err(Refusal::Full(full)) => full,
        };
        let room = full.allocate().ok_or(no_memory)?;
        let unused = table(&mut lock.lock()).add_room(room);
        drop(unused);
    }
}

static VECTORED_HANDLERS: VectoredHandlers<ProcessSection> = VectoredHandlers::new();
static DYNAMIC_FUNCTION_TABLES: DynamicFunctionTables<ProcessSection> =
    DynamicFunctionTables::new();
pub(crate) static SECURE_MEMORY_CALLBACKS: SecureMemoryCallbacks<ProcessSection> =
    SecureMemoryCallbacks::new();
pub(crate) static ADDRESS_WAITS: AddressWaitTable<ProcessSection> = AddressWaitTable::new();

/// The process's vectored exception and continue handlers.
pub(crate) fn vectored_handlers() -> Pin<&'static VectoredHandlers<ProcessSection>> {
    Pin::static_ref(&VECTORED_HANDLERS)
}

/// The function tables this process registered at run time.
pub(crate) fn dynamic_function_tables() -> Pin<&'static DynamicFunctionTables<ProcessSection>> {
    Pin::static_ref(&DYNAMIC_FUNCTION_TABLES)
}
