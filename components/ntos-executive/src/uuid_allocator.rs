//! The kernel's one UUID allocator, shared by hosted drivers and the native UUID services.

use crate::*;
use nt_kernel_exec::uuid_v1::UuidAllocator;

static UUID_LOCK: AtomicBool = AtomicBool::new(false);
static mut UUID_ALLOCATOR: Option<UuidAllocator> = None;

struct UuidLock;

impl UuidLock {
    fn acquire() -> Self {
        while UUID_LOCK
            .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            core::hint::spin_loop();
        }
        Self
    }
}

impl Drop for UuidLock {
    fn drop(&mut self) {
        UUID_LOCK.store(false, Ordering::Release);
    }
}

/// Run `operation` alone with the allocator and the current system time.
///
/// The sequence number starts from the boot clock on every boot: nothing saves it to the registry
/// yet, which NT does so that a clock set back between boots still changes it.
pub(crate) fn with_uuid_allocator<R>(
    operation: impl FnOnce(&mut UuidAllocator, u64) -> R,
) -> R {
    let _guard = UuidLock::acquire();
    let now = nt_system_time_100ns();
    // SAFETY: the lock admits one user at a time and the reference does not leave this call.
    let allocator = unsafe { &mut *core::ptr::addr_of_mut!(UUID_ALLOCATOR) }
        .get_or_insert_with(|| {
            let boot = nt_system_boot_time_100ns();
            UuidAllocator::new(boot.min(now), (boot ^ now ^ (boot >> 32)) as u32)
        });
    operation(allocator, now)
}
