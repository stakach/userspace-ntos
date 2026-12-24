//! `RTL_SRWLOCK` and `RTL_CONDITION_VARIABLE` exports over the process-local address waits.

use core::ffi::c_void;
use core::sync::atomic::{AtomicUsize, Ordering};

use nt_ntdll::rtl::srw_lock::{ConditionVariable, NotOwned, SrwLock};
use nt_ntdll::{NtStatus, STATUS_INVALID_PARAMETER};

use crate::exports::{rtl_enter_critical_section, rtl_leave_critical_section, rtl_raise_status};
use crate::wait_address::Waits;

const STATUS_RESOURCE_NOT_OWNED: NtStatus = 0xC000_0264;
const RTL_CONDITION_VARIABLE_LOCKMODE_SHARED: u32 = 0x1;

fn raise_unless_owned(released: Result<(), NotOwned>) {
    if released.is_err() {
        // SAFETY: raising is valid on any NT thread.
        unsafe { rtl_raise_status(STATUS_RESOURCE_NOT_OWNED) };
    }
}

/// Clear a pointer-sized lock or condition variable.
///
/// # Safety
/// `storage` is null or writable, aligned pointer-sized storage.
unsafe fn initialize(storage: *mut c_void) {
    // SAFETY: caller contract.
    if let Some(word) = unsafe { storage.cast::<AtomicUsize>().as_ref() } {
        word.store(0, Ordering::Release);
    }
}

/// `RtlInitializeSRWLock(PRTL_SRWLOCK)`.
///
/// # Safety
/// `lock` is null or writable `RTL_SRWLOCK` storage.
#[export_name = "RtlInitializeSRWLock"]
pub unsafe extern "system" fn rtl_initialize_srw_lock(lock: *mut c_void) {
    // SAFETY: caller contract.
    unsafe { initialize(lock) }
}

/// `RtlTryAcquireSRWLockExclusive(PRTL_SRWLOCK) -> BOOLEAN`.
///
/// # Safety
/// `lock` is null or a valid `RTL_SRWLOCK`.
#[export_name = "RtlTryAcquireSRWLockExclusive"]
pub unsafe extern "system" fn rtl_try_acquire_srw_lock_exclusive(lock: *mut SrwLock) -> u8 {
    // SAFETY: caller contract.
    u8::from(unsafe { lock.as_ref() }.is_some_and(SrwLock::try_acquire_exclusive))
}

/// `RtlAcquireSRWLockExclusive(PRTL_SRWLOCK)`.
///
/// # Safety
/// `lock` is null or a valid `RTL_SRWLOCK`.
#[export_name = "RtlAcquireSRWLockExclusive"]
pub unsafe extern "system" fn rtl_acquire_srw_lock_exclusive(lock: *mut SrwLock) {
    // SAFETY: caller contract.
    if let Some(lock) = unsafe { lock.as_ref() } {
        lock.acquire_exclusive(&Waits);
    }
}

/// `RtlReleaseSRWLockExclusive(PRTL_SRWLOCK)`.
///
/// # Safety
/// `lock` is null or a valid `RTL_SRWLOCK` that the caller holds exclusively.
#[export_name = "RtlReleaseSRWLockExclusive"]
pub unsafe extern "system" fn rtl_release_srw_lock_exclusive(lock: *mut SrwLock) {
    // SAFETY: caller contract.
    if let Some(lock) = unsafe { lock.as_ref() } {
        raise_unless_owned(lock.release_exclusive(&Waits));
    }
}

/// `RtlTryAcquireSRWLockShared(PRTL_SRWLOCK) -> BOOLEAN`.
///
/// # Safety
/// `lock` is null or a valid `RTL_SRWLOCK`.
#[export_name = "RtlTryAcquireSRWLockShared"]
pub unsafe extern "system" fn rtl_try_acquire_srw_lock_shared(lock: *mut SrwLock) -> u8 {
    // SAFETY: caller contract.
    u8::from(unsafe { lock.as_ref() }.is_some_and(SrwLock::try_acquire_shared))
}

/// `RtlAcquireSRWLockShared(PRTL_SRWLOCK)`.
///
/// # Safety
/// `lock` is null or a valid `RTL_SRWLOCK`.
#[export_name = "RtlAcquireSRWLockShared"]
pub unsafe extern "system" fn rtl_acquire_srw_lock_shared(lock: *mut SrwLock) {
    // SAFETY: caller contract.
    if let Some(lock) = unsafe { lock.as_ref() } {
        lock.acquire_shared(&Waits);
    }
}

/// `RtlReleaseSRWLockShared(PRTL_SRWLOCK)`.
///
/// # Safety
/// `lock` is null or a valid `RTL_SRWLOCK` that the caller holds shared.
#[export_name = "RtlReleaseSRWLockShared"]
pub unsafe extern "system" fn rtl_release_srw_lock_shared(lock: *mut SrwLock) {
    // SAFETY: caller contract.
    if let Some(lock) = unsafe { lock.as_ref() } {
        raise_unless_owned(lock.release_shared(&Waits));
    }
}

/// `RtlInitializeConditionVariable(PRTL_CONDITION_VARIABLE)`.
///
/// # Safety
/// `variable` is null or writable `RTL_CONDITION_VARIABLE` storage.
#[export_name = "RtlInitializeConditionVariable"]
pub unsafe extern "system" fn rtl_initialize_condition_variable(variable: *mut c_void) {
    // SAFETY: caller contract.
    unsafe { initialize(variable) }
}

/// `RtlWakeConditionVariable(PRTL_CONDITION_VARIABLE)`.
///
/// # Safety
/// `variable` is null or a valid `RTL_CONDITION_VARIABLE`.
#[export_name = "RtlWakeConditionVariable"]
pub unsafe extern "system" fn rtl_wake_condition_variable(variable: *mut ConditionVariable) {
    // SAFETY: caller contract.
    if let Some(variable) = unsafe { variable.as_ref() } {
        variable.wake_one(&Waits);
    }
}

/// `RtlWakeAllConditionVariable(PRTL_CONDITION_VARIABLE)`.
///
/// # Safety
/// `variable` is null or a valid `RTL_CONDITION_VARIABLE`.
#[export_name = "RtlWakeAllConditionVariable"]
pub unsafe extern "system" fn rtl_wake_all_condition_variable(variable: *mut ConditionVariable) {
    // SAFETY: caller contract.
    if let Some(variable) = unsafe { variable.as_ref() } {
        variable.wake_all(&Waits);
    }
}

/// `RtlSleepConditionVariableCS(PRTL_CONDITION_VARIABLE, PRTL_CRITICAL_SECTION, PLARGE_INTEGER)`.
///
/// # Safety
/// The caller owns `critical_section`; `timeout` is null or readable.
#[export_name = "RtlSleepConditionVariableCS"]
pub unsafe extern "system" fn rtl_sleep_condition_variable_cs(
    variable: *mut ConditionVariable,
    critical_section: *mut c_void,
    timeout: *const i64,
) -> NtStatus {
    // SAFETY: caller contract.
    let Some(variable) = (unsafe { variable.as_ref() }) else {
        return STATUS_INVALID_PARAMETER;
    };
    if critical_section.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    variable.sleep(
        timeout,
        &Waits,
        // SAFETY: the caller owns the critical section.
        || unsafe {
            rtl_leave_critical_section(critical_section);
        },
        // SAFETY: as above.
        || unsafe {
            rtl_enter_critical_section(critical_section);
        },
    )
}

/// `RtlSleepConditionVariableSRW(PRTL_CONDITION_VARIABLE, PRTL_SRWLOCK, PLARGE_INTEGER, ULONG)`.
///
/// # Safety
/// The caller holds `lock` in the mode `flags` names; `timeout` is null or readable.
#[export_name = "RtlSleepConditionVariableSRW"]
pub unsafe extern "system" fn rtl_sleep_condition_variable_srw(
    variable: *mut ConditionVariable,
    lock: *mut SrwLock,
    timeout: *const i64,
    flags: u32,
) -> NtStatus {
    // SAFETY: caller contract.
    let (Some(variable), Some(lock)) = (unsafe { (variable.as_ref(), lock.as_ref()) }) else {
        return STATUS_INVALID_PARAMETER;
    };
    match flags {
        0 => variable.sleep(
            timeout,
            &Waits,
            || raise_unless_owned(lock.release_exclusive(&Waits)),
            || lock.acquire_exclusive(&Waits),
        ),
        RTL_CONDITION_VARIABLE_LOCKMODE_SHARED => variable.sleep(
            timeout,
            &Waits,
            || raise_unless_owned(lock.release_shared(&Waits)),
            || lock.acquire_shared(&Waits),
        ),
        _ => STATUS_INVALID_PARAMETER,
    }
}

/// Linker retention anchor; never called.
///
/// # Safety
/// This routine is stored only in a `#[used]` static.
pub unsafe extern "C" fn srw_lock_export_anchor() {
    core::hint::black_box([
        rtl_initialize_srw_lock as *const () as usize,
        rtl_acquire_srw_lock_exclusive as *const () as usize,
        rtl_acquire_srw_lock_shared as *const () as usize,
        rtl_release_srw_lock_exclusive as *const () as usize,
        rtl_release_srw_lock_shared as *const () as usize,
        rtl_try_acquire_srw_lock_exclusive as *const () as usize,
        rtl_try_acquire_srw_lock_shared as *const () as usize,
        rtl_initialize_condition_variable as *const () as usize,
        rtl_wake_condition_variable as *const () as usize,
        rtl_wake_all_condition_variable as *const () as usize,
        rtl_sleep_condition_variable_cs as *const () as usize,
        rtl_sleep_condition_variable_srw as *const () as usize,
    ]);
}
