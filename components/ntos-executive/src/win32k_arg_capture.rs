//! Exact ownership of the provider-visible win32k ARG capture slots.
//!
//! The pure pool in `nt-user-callback` owns the lifetime rule. This adapter only
//! serializes its transitions and keeps pre-entry reservations scoped to the root
//! syscall. No lock is held while probing a client, writing ARG memory, or pumping
//! the provider.

use core::sync::atomic::{AtomicBool, Ordering};
use nt_user_callback::{
    ArgSlotError, ArgSlotLease, ArgSlotPool, DispatchReturn, SharedPageLeaseIdentity,
    SharedPageProvisionalIdentity,
};

pub(crate) const SLOT_COUNT: usize = 16;

static POOL_BUSY: AtomicBool = AtomicBool::new(false);
static mut POOL: ArgSlotPool<SLOT_COUNT> = ArgSlotPool::new();

struct PoolGuard;

impl PoolGuard {
    fn acquire() -> Self {
        while POOL_BUSY
            .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            core::hint::spin_loop();
        }
        Self
    }
}

impl Drop for PoolGuard {
    fn drop(&mut self) {
        POOL_BUSY.store(false, Ordering::Release);
    }
}

fn transition<R>(f: impl FnOnce(&mut ArgSlotPool<SLOT_COUNT>) -> R) -> R {
    let _guard = PoolGuard::acquire();
    // The guard is held only for this call. No pool reference escapes the closure.
    f(unsafe { &mut *core::ptr::addr_of_mut!(POOL) })
}

/// The root syscall's pre-entry reservations. Dropping the scope cancels only slots
/// which never entered a provider lane. Entered and uncertain slots remain owned by
/// the pool until an authenticated, output-settled terminal return.
pub(crate) struct CaptureScope {
    owner: Option<SharedPageProvisionalIdentity>,
    leases: [Option<ArgSlotLease>; SLOT_COUNT],
    count: usize,
    error: Option<ArgSlotError>,
}

impl CaptureScope {
    pub(crate) const fn new(owner: Option<SharedPageProvisionalIdentity>) -> Self {
        Self {
            owner,
            leases: [None; SLOT_COUNT],
            count: 0,
            error: None,
        }
    }

    /// Reserve a slot before its first write. The caller maps this index to the
    /// corresponding provider-visible VA and must check `error()` before entry.
    pub(crate) fn reserve_slot(&mut self) -> Option<usize> {
        if self.error.is_some() {
            return None;
        }
        if self.count == SLOT_COUNT {
            self.error = Some(ArgSlotError::Capacity);
            return None;
        }
        let Some(owner) = self.owner else {
            self.error.get_or_insert(ArgSlotError::InvalidIdentity);
            return None;
        };
        let lease = match transition(|pool| pool.reserve(owner)) {
            Ok(lease) => lease,
            Err(error) => {
                self.error.get_or_insert(error);
                return None;
            }
        };
        self.leases[self.count] = Some(lease);
        self.count += 1;
        Some(lease.slot())
    }

    pub(crate) const fn error(&self) -> Option<ArgSlotError> {
        self.error
    }
}

impl Drop for CaptureScope {
    fn drop(&mut self) {
        let Some(owner) = self.owner else { return };
        for lease in self.leases[..self.count].iter().flatten() {
            // Missing means an inline terminal already released it. WrongState
            // means the provider entered and owns it; cancellation is forbidden.
            let _ = transition(|pool| pool.cancel(*lease, owner));
        }
    }
}

/// Bind every reserved slot for this dispatch to the actual admitted lane.
/// `Missing` is normal for a call that did not need ARG capture slots.
pub(crate) fn enter(
    owner: SharedPageProvisionalIdentity,
    exact: SharedPageLeaseIdentity,
) -> Result<(), ArgSlotError> {
    match transition(|pool| pool.enter(owner, exact)) {
        Err(ArgSlotError::Missing) => Ok(()),
        other => other,
    }
}

/// Retire only after the native pump authenticated the physical handler return
/// and the caller's outputs have been settled. A dispatch with no captured slots
/// needs no retirement; a missing receipt for one that has slots is a refusal.
pub(crate) fn complete_dispatch(
    dispatch_id: u64,
    exact: Option<SharedPageLeaseIdentity>,
    returned: Option<DispatchReturn>,
    handler_result: u64,
    outputs_settled: bool,
) -> Result<(), ArgSlotError> {
    transition(|pool| {
        if !pool.has_dispatch(dispatch_id) {
            return Ok(());
        }
        let exact = exact.ok_or(ArgSlotError::InvalidIdentity)?;
        if exact.dispatch.dispatch_id != dispatch_id {
            return Err(ArgSlotError::WrongOwner);
        }
        let returned = returned.ok_or(ArgSlotError::UnmatchedReturn)?;
        pool.complete(exact, returned, handler_result, outputs_settled)
    })
}

/// Check an entered lease before another abandoned-output stage is discarded.
/// A dispatch with no ARG slots has nothing to retire.
pub(crate) fn can_complete_dispatch(
    dispatch_id: u64,
    exact: Option<SharedPageLeaseIdentity>,
    returned: Option<DispatchReturn>,
    handler_result: u64,
) -> Result<(), ArgSlotError> {
    transition(|pool| {
        if !pool.has_dispatch(dispatch_id) {
            return Ok(());
        }
        let exact = exact.ok_or(ArgSlotError::InvalidIdentity)?;
        if exact.dispatch.dispatch_id != dispatch_id {
            return Err(ArgSlotError::WrongOwner);
        }
        let returned = returned.ok_or(ArgSlotError::UnmatchedReturn)?;
        pool.can_complete(exact, returned, handler_result, true)
    })
}
