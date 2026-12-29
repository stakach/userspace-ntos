//! `ERESOURCE` for hosted drivers.
//!
//! The resource, its owner table and its wait objects live in the driver's own memory. The rules
//! are `nt_kernel_exec::executive_sync::native_resource`; this side holds the spin lock around
//! each step, supplies pool, and waits or wakes after the lock is dropped.

use super::*;
use nt_kernel_exec::executive_sync::{
    eresource_layout as layout,
    native_resource::{Attempt, NativeResource, NotOwned, Request, Wake},
};

const RESOURCE_NOT_OWNED: u64 = 0xE3;
const SEMAPHORE_BYTES: u64 = 0x20;
const EVENT_BYTES: u64 = 0x18;

/// Ownership cannot be established, and going on would break mutual exclusion.
fn fail(resource: u64, thread: u64, detail: u64) -> ! {
    s_ke_bug_check_ex(RESOURCE_NOT_OWNED, resource, thread, detail, 0);
    loop {
        crate::yield_now();
    }
}

fn with_lock<R>(resource: u64, operation: impl FnOnce(&NativeResource) -> R) -> R {
    if resource == 0 {
        fail(resource, 0, 0);
    }
    let lock = resource + layout::SPIN_LOCK as u64;
    let old_irql = hosted_driver_spin_lock::acquire_raise_to_dpc(lock);
    let result = operation(&unsafe { NativeResource::locked(resource as *mut u8) });
    hosted_driver_spin_lock::release_restore_irql(lock, old_irql);
    result
}

fn free(block: u64) {
    if block != 0 {
        s_ex_free_pool(block);
    }
}

fn supply_owner_table(resource: u64, bytes: usize) -> bool {
    let table = unsafe { pool_alloc(bytes as u64) };
    if table == 0 {
        return false;
    }
    let unused = with_lock(resource, |native| unsafe {
        native.install_owner_table(table as *mut u8, bytes)
    });
    free(unused as u64);
    true
}

fn supply_wait_objects(resource: u64) -> bool {
    let semaphore = unsafe { pool_alloc(SEMAPHORE_BYTES + EVENT_BYTES) };
    if semaphore == 0 {
        return false;
    }
    let event = semaphore + SEMAPHORE_BYTES;
    s_ke_initialize_semaphore(semaphore, 0, i32::MAX);
    s_ke_initialize_event(event, 1, 0);
    if !with_lock(resource, |native| unsafe { native.install_wait_objects(semaphore, event) }) {
        free(semaphore);
    }
    true
}

fn wait_for(resource: u64, thread: u64, object: u64) {
    let status = s_ke_wait_for_single_object(object, 0, 0, 0, 0);
    if status != STATUS_SUCCESS {
        fail(resource, thread, status as u32 as u64);
    }
}

fn acquire(resource: u64, request: Request, wait: u8) -> u8 {
    let thread = s_current_thread();
    loop {
        let (attempt, (semaphore, event)) = with_lock(resource, |native| unsafe {
            (native.request(thread, request, wait != 0), native.wait_objects())
        });
        let supplied = match attempt {
            Attempt::Acquired => return 1,
            Attempt::Refused => return 0,
            Attempt::WaitShared => {
                wait_for(resource, thread, semaphore);
                return 1;
            }
            Attempt::WaitExclusive => {
                wait_for(resource, thread, event);
                with_lock(resource, |native| unsafe { native.finish_exclusive(thread) });
                return 1;
            }
            Attempt::NeedOwnerTable(bytes) => supply_owner_table(resource, bytes),
            Attempt::NeedWaitObjects => supply_wait_objects(resource),
        };
        // Without `Wait` the driver handles a refusal; with it, only pool can end this.
        if !supplied {
            if wait == 0 {
                return 0;
            }
            crate::yield_now();
        }
    }
}

fn hand_over(
    resource: u64,
    thread: u64,
    operation: impl FnOnce(&NativeResource) -> Result<Wake, NotOwned>,
) {
    let (wake, (semaphore, event)) =
        with_lock(resource, |native| (operation(native), unsafe { native.wait_objects() }));
    let Ok(wake) = wake else { fail(resource, thread, 3) };
    if wake.shared != 0 {
        s_ke_release_semaphore(semaphore, 0, wake.shared as i32, 0);
    }
    if wake.exclusive {
        s_ke_set_event(event, 0, 0);
    }
}

/// `NTSTATUS ExInitializeResourceLite(PERESOURCE)`.
extern "win64" fn initialize(resource: u64) -> i32 {
    if resource == 0 {
        return STATUS_INVALID_PARAMETER;
    }
    unsafe { NativeResource::initialize(resource as *mut u8) };
    STATUS_SUCCESS
}

/// `NTSTATUS ExDeleteResourceLite(PERESOURCE)`.
extern "win64" fn delete(resource: u64) -> i32 {
    let (table, semaphore) = with_lock(resource, |native| unsafe { native.delete() });
    free(table as u64);
    free(semaphore);
    STATUS_SUCCESS
}

/// `BOOLEAN ExAcquireResourceExclusiveLite(PERESOURCE, BOOLEAN Wait)`.
pub(super) extern "win64" fn acquire_exclusive(resource: u64, wait: u8) -> u8 {
    acquire(resource, Request::Exclusive, wait)
}

/// `BOOLEAN ExAcquireResourceSharedLite(PERESOURCE, BOOLEAN Wait)`.
pub(super) extern "win64" fn acquire_shared(resource: u64, wait: u8) -> u8 {
    acquire(resource, Request::Shared, wait)
}

/// `BOOLEAN ExAcquireSharedStarveExclusive(PERESOURCE, BOOLEAN Wait)`.
extern "win64" fn acquire_shared_starve_exclusive(resource: u64, wait: u8) -> u8 {
    acquire(resource, Request::SharedStarveExclusive, wait)
}

/// `BOOLEAN ExAcquireSharedWaitForExclusive(PERESOURCE, BOOLEAN Wait)`.
extern "win64" fn acquire_shared_wait_for_exclusive(resource: u64, wait: u8) -> u8 {
    acquire(resource, Request::SharedWaitForExclusive, wait)
}

/// `VOID ExReleaseResourceLite(PERESOURCE)`.
pub(super) extern "win64" fn release(resource: u64) {
    release_for_thread(resource, s_current_thread());
}

/// `VOID ExReleaseResourceForThreadLite(PERESOURCE, ERESOURCE_THREAD)`.
extern "win64" fn release_for_thread(resource: u64, thread: u64) {
    hand_over(resource, thread, |native| unsafe { native.release(thread) });
}

/// `VOID ExSetResourceOwnerPointer(PERESOURCE, PVOID OwnerPointer)`.
extern "win64" fn set_owner_pointer(resource: u64, owner: u64) {
    let thread = s_current_thread();
    if with_lock(resource, |native| unsafe { native.set_owner(thread, owner) }).is_err() {
        fail(resource, thread, 3);
    }
}

/// `VOID ExConvertExclusiveToSharedLite(PERESOURCE)`.
extern "win64" fn convert_exclusive_to_shared(resource: u64) {
    let thread = s_current_thread();
    hand_over(resource, thread, |native| unsafe { native.convert_to_shared(thread) });
}

/// `BOOLEAN ExIsResourceAcquiredExclusiveLite(PERESOURCE)`.
extern "win64" fn is_acquired_exclusive(resource: u64) -> u8 {
    let thread = s_current_thread();
    with_lock(resource, |native| unsafe { native.is_exclusive(thread) }) as u8
}

/// `ULONG ExIsResourceAcquiredSharedLite(PERESOURCE)`.
extern "win64" fn is_acquired_shared(resource: u64) -> u32 {
    let thread = s_current_thread();
    with_lock(resource, |native| unsafe { native.held_count(thread) })
}

/// `ULONG ExGetExclusiveWaiterCount(PERESOURCE)`.
extern "win64" fn exclusive_waiter_count(resource: u64) -> u32 {
    with_lock(resource, |native| unsafe { native.exclusive_waiters() })
}

/// `ULONG ExGetSharedWaiterCount(PERESOURCE)`.
extern "win64" fn shared_waiter_count(resource: u64) -> u32 {
    with_lock(resource, |native| unsafe { native.shared_waiters() })
}

/// `PVOID ExEnterCriticalRegionAndAcquireResourceExclusive(PERESOURCE)`. The result is the
/// thread's `Win32Thread`, which a driver's thread does not have.
extern "win64" fn enter_region_and_acquire_exclusive(resource: u64) -> u64 {
    hosted_driver_apc_region::enter_critical_region();
    acquire(resource, Request::Exclusive, 1);
    0
}

/// `VOID ExReleaseResourceAndLeaveCriticalRegion(PERESOURCE)`.
extern "win64" fn release_and_leave_region(resource: u64) {
    release(resource);
    hosted_driver_apc_region::leave_critical_region();
}

pub(super) fn bind(reg: &mut DriverExportRegistry) {
    for (name, address) in [
        ("ExInitializeResourceLite", initialize as *const () as usize),
        ("ExDeleteResourceLite", delete as *const () as usize),
        ("ExAcquireResourceExclusiveLite", acquire_exclusive as *const () as usize),
        ("ExAcquireResourceSharedLite", acquire_shared as *const () as usize),
        ("ExAcquireSharedStarveExclusive", acquire_shared_starve_exclusive as *const () as usize),
        (
            "ExAcquireSharedWaitForExclusive",
            acquire_shared_wait_for_exclusive as *const () as usize,
        ),
        ("ExReleaseResourceLite", release as *const () as usize),
        ("ExReleaseResourceForThreadLite", release_for_thread as *const () as usize),
        ("ExSetResourceOwnerPointer", set_owner_pointer as *const () as usize),
        ("ExConvertExclusiveToSharedLite", convert_exclusive_to_shared as *const () as usize),
        ("ExIsResourceAcquiredExclusiveLite", is_acquired_exclusive as *const () as usize),
        ("ExIsResourceAcquiredSharedLite", is_acquired_shared as *const () as usize),
        ("ExGetExclusiveWaiterCount", exclusive_waiter_count as *const () as usize),
        ("ExGetSharedWaiterCount", shared_waiter_count as *const () as usize),
        (
            "ExEnterCriticalRegionAndAcquireResourceExclusive",
            enter_region_and_acquire_exclusive as *const () as usize,
        ),
        ("ExReleaseResourceAndLeaveCriticalRegion", release_and_leave_region as *const () as usize),
    ] {
        reg.bind(name, address as u64);
    }
}
