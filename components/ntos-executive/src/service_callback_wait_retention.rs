//! Callback-suspended wait admissions that did not return `Accepted` (#336).
//!
//! A user callback completed and left its dispatch suspended in a wait. The wait's admission
//! is attempted with the Reply bound to that callback. A no-effect refusal keeps the wait and
//! its Reply for a later attempt; an indeterminate outcome quarantines both. Neither is ever
//! answered or restarted without an `Accepted` admission.

use super::*;
use crate::retained_admissions::{Disposition, RetainedAdmissions};

#[derive(Clone, Copy)]
pub(super) enum CallbackWait {
    Provider(win32k_glue::PendingProviderWaitDispatch),
    Lpc(win32k_glue::PendingLpcWaitDispatch),
    Receive(win32k_glue::PendingReceiveDispatch),
    Service(win32k_glue::PendingServiceWaitDispatch),
    NestedRestore(win32k_glue::PendingNestedRestoreDispatch),
}

#[derive(Clone, Copy)]
pub(super) struct RetainedCallbackWait {
    pub(super) wait: CallbackWait,
    pub(super) reply_cap: u64,
    pub(super) transfer: NestedWaitTransfer,
    pub(super) destination: HostedContinuationDestination,
}

impl RetainedCallbackWait {
    /// The record of a user callback that completed into a suspended wait, bound to the
    /// caller's `reply_cap`. `None` for every completion that left no wait.
    pub(super) fn suspended(
        completion: win32k_glue::CompletedUserCallback,
        reply_cap: u64,
    ) -> Option<Self> {
        let (wait, token, context) = match completion {
            win32k_glue::CompletedUserCallback::ProviderWaitSuspended {
                pending, callback_token, callback_context,
            } => (CallbackWait::Provider(pending), callback_token, callback_context),
            win32k_glue::CompletedUserCallback::LpcWaitSuspended {
                pending, callback_token, callback_context,
            } => (CallbackWait::Lpc(pending), callback_token, callback_context),
            win32k_glue::CompletedUserCallback::ReceiveSuspended {
                pending, callback_token, callback_context,
            } => (CallbackWait::Receive(pending), callback_token, callback_context),
            win32k_glue::CompletedUserCallback::ServiceWaitSuspended {
                pending, callback_token, callback_context,
            } => (CallbackWait::Service(pending), callback_token, callback_context),
            win32k_glue::CompletedUserCallback::NestedRestoreSuspended {
                pending, callback_token, callback_context,
            } => (CallbackWait::NestedRestore(pending), callback_token, callback_context),
            win32k_glue::CompletedUserCallback::PageBusy
            | win32k_glue::CompletedUserCallback::PageFenced
            | win32k_glue::CompletedUserCallback::Completed { .. }
            | win32k_glue::CompletedUserCallback::CaptureRefused { .. } => return None,
        };
        Some(Self {
            wait,
            reply_cap,
            transfer: NestedWaitTransfer::CallbackReturn(
                ComponentCallbackTransfer { token, context }),
            destination: HostedContinuationDestination::Win32k,
        })
    }

    /// The suspended win32k dispatch this wait resumes.
    pub(super) fn dispatch_id(&self) -> u64 {
        match self.wait {
            CallbackWait::Provider(pending) => pending.dispatch.dispatch_id,
            CallbackWait::Lpc(pending) => pending.dispatch.dispatch_id,
            CallbackWait::Receive(pending) => pending.snapshot.dispatch.dispatch_id,
            CallbackWait::Service(pending) => pending.snapshot.dispatch.dispatch_id,
            CallbackWait::NestedRestore(pending) => pending.snapshot.dispatch.dispatch_id,
        }
    }

    fn client_pi(&self) -> u32 {
        match self.wait {
            CallbackWait::Provider(pending) => pending.client.pi,
            CallbackWait::Lpc(pending) => pending.client.pi,
            CallbackWait::Receive(pending) => pending.snapshot.client.pi,
            CallbackWait::Service(pending) => pending.snapshot.client.pi,
            CallbackWait::NestedRestore(pending) => pending.snapshot.client.pi,
        }
    }

    unsafe fn admit(&self, handler: &mut ExecNtHandler) -> RetainedWaitAdmission {
        let transfer = self.transfer;
        match self.wait {
            CallbackWait::Provider(pending) => provider_wait_admit_with_transfer(
                handler, pending, self.reply_cap, transfer, self.destination,
            ),
            CallbackWait::Lpc(pending) => lpc_wait_admit_with_transfer(
                handler, pending, self.reply_cap, transfer, self.destination,
            ),
            CallbackWait::Receive(pending) => receive_admit_with_transfer(
                pending, self.reply_cap, transfer, self.destination,
            ),
            CallbackWait::Service(pending) => service_wait_admit_with_transfer(
                pending, self.reply_cap, transfer, self.destination,
            ),
            CallbackWait::NestedRestore(pending) => nested_restore_owner::admit_finished_callback(
                pending, self.reply_cap, transfer, self.destination,
            ),
        }
    }
}

static mut RETAINED: RetainedAdmissions<RetainedCallbackWait> = RetainedAdmissions::new();

pub(super) unsafe fn has_wait_for_pi(pi: u32) -> bool {
    (&*core::ptr::addr_of!(RETAINED)).any(|wait| wait.client_pi() == pi)
}

/// Capacity for a possible wait outcome, owned before completing an ordinary user callback.
/// If that callback does not yield a wait, dropping the token releases only its reservation.
pub(crate) struct WaitRecordReservation {
    active: bool,
}

impl Drop for WaitRecordReservation {
    fn drop(&mut self) {
        if self.active {
            unsafe { (&mut *core::ptr::addr_of_mut!(RETAINED)).cancel_reservation() };
        }
    }
}

pub(crate) unsafe fn reserve_wait_record() -> Option<WaitRecordReservation> {
    (&mut *core::ptr::addr_of_mut!(RETAINED))
        .reserve_one()
        .then_some(WaitRecordReservation { active: true })
}

/// A reserved ordinary callback can record every outcome without allocating after effects.
pub(super) unsafe fn admit_reserved_callback_wait(
    handler: &mut ExecNtHandler,
    wait: RetainedCallbackWait,
    mut reservation: WaitRecordReservation,
) -> Disposition {
    let outcome = wait.admit(handler);
    let disposition = (&mut *core::ptr::addr_of_mut!(RETAINED)).retain_reserved(wait, outcome);
    reservation.active = false;
    if disposition != Disposition::Admitted {
        trace(b"ordinary callback wait retained", wait.reply_cap);
    }
    disposition
}

/// Keep the wait that win32k entered after the callback of a dead client was failed. It ends
/// without a Reply, and then the callbacks around it can be unwound.
///
/// The wait for a service is admitted at once: the service may end before the next pass, and its
/// end looks for the suspended frame. The next pass admits the other kinds, as they need the
/// handler, and what was refused here.
pub(crate) unsafe fn retain_dead_client_wait(
    wait: win32k_glue::DispatcherWait,
    callback_token: u64,
    mut reservation: WaitRecordReservation,
) {
    let wait = RetainedCallbackWait {
        wait: match wait {
            win32k_glue::DispatcherWait::Provider(pending) => CallbackWait::Provider(pending),
            win32k_glue::DispatcherWait::Lpc(pending) => CallbackWait::Lpc(pending),
            win32k_glue::DispatcherWait::Service(pending) => CallbackWait::Service(pending),
            win32k_glue::DispatcherWait::NestedRestore(pending) =>
                CallbackWait::NestedRestore(pending),
        },
        reply_cap: 0,
        transfer: NestedWaitTransfer::DeadClient { token: callback_token },
        destination: HostedContinuationDestination::Win32k,
    };
    let outcome = match wait.wait {
        CallbackWait::Service(pending) => service_wait_admit_with_transfer(
            pending, wait.reply_cap, wait.transfer, wait.destination,
        ),
        _ => RetainedWaitAdmission::RefusedNoEffect,
    };
    let disposition =
        (&mut *core::ptr::addr_of_mut!(RETAINED)).retain_reserved(wait, outcome);
    reservation.active = false;
    if disposition != Disposition::Admitted {
        trace(b"dead client wait retained", 0);
    }
}

/// Hold the wait of a caller that cannot be continued (#729): its callback completed into a
/// suspended wait, but its Ps identity could not be published. The record keeps the lane's
/// only resume record (pending dispatch, callback token and context) with the caller's Reply
/// for good. The wait is never admitted, so the lane and the caller stay blocked, like a hung
/// NT thread, and the process VM cannot retire under them.
pub(super) unsafe fn contain_reserved_callback_wait(
    wait: RetainedCallbackWait,
    mut reservation: WaitRecordReservation,
) {
    (&mut *core::ptr::addr_of_mut!(RETAINED)).quarantine_reserved(wait);
    reservation.active = false;
    trace(b"unpublished caller contained", wait.reply_cap);
}

unsafe fn trace(stage: &[u8], reply_cap: u64) {
    static TRACED: AtomicU64 = AtomicU64::new(0);
    if TRACED.fetch_add(1, Ordering::Relaxed) < 32 {
        let retained = &*core::ptr::addr_of!(RETAINED);
        print_str(b"[callback-wait-admission] ");
        print_str(stage);
        print_str(b" reply=");
        print_u64(reply_cap);
        print_str(b" retrying/quarantined=");
        print_u64(retained.retrying() as u64);
        print_str(b"/");
        print_u64(retained.quarantined() as u64);
        print_str(b"\n");
    }
}

/// Admit `wait` with its bound Reply. `Ok` transfers ownership to the continuation or this
/// retained owner. `Err` returns the complete unrecorded wait to its caller for quarantine;
/// neither outcome permits an answer or restart without an accepted admission.
pub(super) unsafe fn admit_callback_wait(
    handler: &mut ExecNtHandler,
    wait: RetainedCallbackWait,
) -> Result<Disposition, RetainedCallbackWait> {
    let outcome = wait.admit(handler);
    match (&mut *core::ptr::addr_of_mut!(RETAINED)).retain(wait, outcome) {
        Ok(Disposition::Admitted) => Ok(Disposition::Admitted),
        Ok(Disposition::RetryLater) => {
            trace(b"refused-no-effect retained-for-retry", wait.reply_cap);
            Ok(Disposition::RetryLater)
        }
        Ok(Disposition::Quarantined) => {
            trace(b"indeterminate quarantined", wait.reply_cap);
            Ok(Disposition::Quarantined)
        }
        Err(unrecorded) => {
            // Return the full wait and exact Reply to its caller. No owner was recorded here.
            trace(b"retained-without-record", unrecorded.reply_cap);
            Err(unrecorded)
        }
    }
}

/// Retry every no-effect refusal once. Returns the number newly admitted.
pub(super) unsafe fn retry_callback_waits(handler: &mut ExecNtHandler) -> usize {
    let retained = &mut *core::ptr::addr_of_mut!(RETAINED);
    if retained.retrying() == 0 {
        return 0;
    }
    let admitted = retained.retry(|wait| wait.admit(&mut *handler));
    if admitted != 0 {
        trace(b"retry admitted", 0);
        let _ = component_resume::drain_hosted_ready(core::ptr::from_mut(handler));
    }
    admitted
}
