//! `FAST_MUTEX` for hosted drivers, in the NT 5 x64 layout.
//!
//! The count and Event live in the driver's own memory. The safe calls hold APC_LEVEL while
//! they own the mutex; the unsafe calls leave the IRQL to a caller that already blocks APCs.

use super::*;
use nt_kernel_exec::executive_sync::fast_mutex_layout as layout;

fn failure(mutex: u64, status: i32) -> ! {
    // A failed kernel wait means ownership cannot be established. Continuing would silently break
    // mutual exclusion, so fail closed through the driver's normal bugcheck boundary.
    s_ke_bug_check_ex(
        0xC4,
        0x4654_4D58,
        mutex,
        status as u32 as u64,
        hosted_thread_correlation(),
    );
    loop {
        crate::yield_now();
    }
}

fn count(mutex: u64) -> &'static AtomicI32 {
    unsafe { &*((mutex + layout::COUNT as u64) as *const AtomicI32) }
}

fn set_owner(mutex: u64, thread: u64) {
    unsafe { write_unaligned((mutex + layout::OWNER as u64) as *mut u64, thread) };
}

fn save_irql(mutex: u64, irql: u8) {
    unsafe { write_unaligned((mutex + layout::OLD_IRQL as u64) as *mut u32, u32::from(irql)) };
}

/// `VOID ExInitializeFastMutex(PFAST_MUTEX)`.
pub(super) extern "win64" fn initialize(mutex: u64) {
    if mutex == 0 {
        return;
    }
    unsafe {
        write_unaligned((mutex + layout::COUNT as u64) as *mut i32, 1);
        write_unaligned((mutex + layout::CONTENTION as u64) as *mut u32, 0);
    }
    set_owner(mutex, 0);
    s_ke_initialize_event(mutex + layout::EVENT as u64, 1, 0);
    save_irql(mutex, PASSIVE_LEVEL);
}

/// `VOID ExAcquireFastMutexUnsafe(PFAST_MUTEX)`.
pub(super) extern "win64" fn acquire_unsafe(mutex: u64) {
    if mutex == 0 {
        failure(mutex, STATUS_INVALID_PARAMETER);
    }
    let thread = hosted_thread_correlation();
    if thread == 0 {
        failure(mutex, STATUS_INVALID_HANDLE);
    }
    if count(mutex).fetch_sub(1, Ordering::SeqCst) != 1 {
        let contention = unsafe { &*((mutex + layout::CONTENTION as u64) as *const AtomicU32) };
        contention.fetch_add(1, Ordering::Relaxed);
        let status = s_ke_wait_for_single_object(mutex + layout::EVENT as u64, 0, 0, 0, 0);
        if status != STATUS_SUCCESS {
            failure(mutex, status);
        }
    }
    set_owner(mutex, thread);
}

/// `VOID ExReleaseFastMutexUnsafe(PFAST_MUTEX)`.
pub(super) extern "win64" fn release_unsafe(mutex: u64) {
    if mutex == 0 {
        failure(mutex, STATUS_INVALID_PARAMETER);
    }
    set_owner(mutex, 0);
    if count(mutex).fetch_add(1, Ordering::SeqCst) < 0 {
        let _ = s_ke_set_event(mutex + layout::EVENT as u64, 0, 0);
    }
}

/// `VOID ExAcquireFastMutex(PFAST_MUTEX)`.
pub(super) extern "win64" fn acquire(mutex: u64) {
    let old_irql = unsafe { hosted_raise_irql(APC_LEVEL) };
    acquire_unsafe(mutex);
    save_irql(mutex, old_irql);
}

/// `VOID ExReleaseFastMutex(PFAST_MUTEX)`.
pub(super) extern "win64" fn release(mutex: u64) {
    if mutex == 0 {
        failure(mutex, STATUS_INVALID_PARAMETER);
    }
    // The next owner may overwrite the saved IRQL as soon as the count is raised.
    let old_irql =
        unsafe { read_unaligned((mutex + layout::OLD_IRQL as u64) as *const u32) } as u8;
    release_unsafe(mutex);
    unsafe { hosted_lower_irql(old_irql) };
}

/// `BOOLEAN ExTryToAcquireFastMutex(PFAST_MUTEX)`.
pub(super) extern "win64" fn try_acquire(mutex: u64) -> u8 {
    let thread = hosted_thread_correlation();
    if mutex == 0 || thread == 0 {
        return 0;
    }
    let old_irql = unsafe { hosted_raise_irql(APC_LEVEL) };
    if count(mutex).compare_exchange(1, 0, Ordering::SeqCst, Ordering::SeqCst).is_err() {
        unsafe { hosted_lower_irql(old_irql) };
        return 0;
    }
    set_owner(mutex, thread);
    save_irql(mutex, old_irql);
    1
}
