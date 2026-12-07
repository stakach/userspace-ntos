//! Exact ownership of the provider-visible win32k ARG capture slots.
//!
//! The pure pool in `nt-user-callback` owns the lifetime rule. This adapter only
//! serializes its transitions and keeps pre-entry reservations scoped to the root
//! syscall. No lock is held while probing a client, writing ARG memory, or pumping
//! the provider.

use core::sync::atomic::{AtomicBool, Ordering};
use nt_user_callback::{
    ArgSlotError, ArgSlotLease, ArgSlotPool, DispatchContext, DispatchReturn,
    SharedPageClientIdentity, SharedPageLeaseIdentity, SharedPageProvisionalIdentity,
    UserconnectOutputClaim, USERCONNECT_BYTES, USERCONNECT_SLOT_BYTES,
};

pub(crate) const SLOT_COUNT: usize = 16;

const _: () = assert!(USERCONNECT_SLOT_BYTES == crate::service_sec_image::RC_ARG_CAPTURE_SLOT);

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

    /// Certify that every slot owned by this never-entered root call was
    /// cancelled before its physical Call/Reply may be returned to ingress.
    pub(crate) fn cancel_no_effect(
        &mut self,
        owner: SharedPageProvisionalIdentity,
    ) -> Result<(), ArgSlotError> {
        if self.owner != Some(owner) {
            return Err(ArgSlotError::WrongOwner);
        }
        for lease in &mut self.leases[..self.count] {
            if let Some(held) = *lease {
                transition(|pool| pool.cancel(held, owner))?;
                *lease = None;
            }
        }
        self.owner = None;
        Ok(())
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

/// Read a successful ProcessConnect result only from the generation-bearing slot
/// entered by this exact provider dispatch. The physical return receipt must
/// already have been authenticated by the native pump; the pure policy checks
/// it again before any byte is read. An uncertain completion retains the slot.
pub(crate) unsafe fn capture_userconnect_output(
    context: DispatchContext,
    client: SharedPageClientIdentity,
    returned: Option<DispatchReturn>,
    status: u64,
) -> Option<[u8; USERCONNECT_BYTES]> {
    let stage = context.output_stage?;
    if context.ssn != crate::win32k_subsystem::SSN_NT_USER_INITIALIZE
        || u64::from(stage.capacity) != USERCONNECT_BYTES as u64
    {
        return None;
    }
    let base = crate::win32k_subsystem::WIN32K_ARG_CAPTURE_BASE;
    let offset = stage.provider_pointer.checked_sub(base)?;
    if offset % USERCONNECT_SLOT_BYTES != 0 {
        return None;
    }
    let index = usize::try_from(offset / USERCONNECT_SLOT_BYTES).ok()?;
    if index >= SLOT_COUNT {
        return None;
    }
    let owner = SharedPageProvisionalIdentity {
        dispatch_id: context.dispatch_id,
        client,
        request_ssn: context.ssn,
        request_kind: crate::win32k_subsystem::WIN32K_REQUEST_SSDT,
    };
    let exact = SharedPageLeaseIdentity { dispatch: context, client };
    transition(|pool| {
        let lease = pool.entered_lease(owner, exact, index)?;
        nt_user_callback::capture_userconnect_output(
            pool,
            UserconnectOutputClaim {
                owner,
                exact,
                lease,
                capture_base: base,
                provider_va: stage.provider_pointer,
                returned,
                status,
            },
            |address, bytes| {
                unsafe { core::ptr::copy_nonoverlapping(address as *const u8, bytes.as_mut_ptr(), bytes.len()) };
                true
            },
        )
    })
}
