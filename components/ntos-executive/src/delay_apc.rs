//! User APC delivery to a thread parked in an alertable NtDelayExecution.
//!
//! CALLS owns the parked Call and its single Reply. This table holds only what an interruption
//! adds: where the caller resumes, and the exact queued APC once one is claimed. A claim makes
//! the CALLS row due at once, so an interrupted delay leaves through the ordinary due path.

use crate::*;
use nt_thread_start::amd64_context::UserApcContinuation;
use nt_user_host::provider_logical_caller::ProviderLogicalCaller;
use spawn_hosts::shared_ingress::owner::runtime::{
    alert_parked_timer, has_deferred_timer_thread, TimerReturn,
};

type Binding = nt_user_host::thread_binding::ThreadBinding<HostedThreadRole>;

/// `ntstatus.h`: the wait ended because a user APC was delivered.
pub(crate) const STATUS_USER_APC: u32 = 0x0000_00C0;
const TRACE_LIMIT: u64 = 32;

struct AlertableDelay {
    caller: Binding,
    continuation: UserApcContinuation,
    interruption: Option<Interruption>,
}

enum Interruption {
    Apc(ProviderLogicalCaller, nt_process::UserApcClaim),
    Alert,
}

static mut DELAYS: Vec<AlertableDelay> = Vec::new();
static DELIVERIES: AtomicU64 = AtomicU64::new(0);

/// Room for one more delay, taken before its Call can park.
pub(crate) unsafe fn reserve() -> bool {
    (&mut *core::ptr::addr_of_mut!(DELAYS)).try_reserve(1).is_ok()
}

unsafe fn remove(caller: Binding) -> Option<AlertableDelay> {
    let delays = &mut *core::ptr::addr_of_mut!(DELAYS);
    let index = delays.iter().position(|delay| delay.caller == caller)?;
    Some(delays.swap_remove(index))
}

/// Record `caller`'s new delay, alertable only with a continuation. An APC queued since the
/// service's entry check interrupts the delay here.
pub(crate) unsafe fn parked(
    handler: &mut ExecNtHandler,
    caller: Binding,
    continuation: Option<UserApcContinuation>,
) {
    // A terminated thread's delay leaves CALLS without completing; its APC queue is gone too.
    let delays = &mut *core::ptr::addr_of_mut!(DELAYS);
    delays.retain(|delay| delay.caller != caller && has_deferred_timer_thread(delay.caller.tid));
    let Some(continuation) = continuation else { return; };
    delays.push(AlertableDelay { caller, continuation, interruption: None });
    if !request(handler, caller.tid)
        && handler.pm.take_wait_interruption(caller.tid as nt_process::ThreadId)
            == Some(nt_process::thread_alert::WaitInterruption::Alerted)
    {
        alert(handler, caller.tid);
    }
}

/// End the thread's parked alertable delay with `STATUS_ALERTED`. A delay that is already being
/// interrupted is not alerted.
pub(crate) unsafe fn alert(handler: &mut ExecNtHandler, tid: u64) -> bool {
    let Some(delay) = (&mut *core::ptr::addr_of_mut!(DELAYS))
        .iter_mut()
        .find(|delay| delay.caller.tid == tid && delay.interruption.is_none())
    else {
        return false;
    };
    if alert_parked_timer(delay.caller).is_err() {
        return false;
    }
    delay.interruption = Some(Interruption::Alert);
    let _message = ipc_message::SavedMessageBuffer::capture();
    let _ = delay_timer_rearm(handler);
    true
}

/// Claim the thread's queued APC and make its parked alertable delay due. Returns whether the
/// delay is, or already was, being interrupted.
pub(crate) unsafe fn request(handler: &mut ExecNtHandler, tid: u64) -> bool {
    let Some((caller, interrupted)) = (&*core::ptr::addr_of!(DELAYS))
        .iter()
        .find(|delay| delay.caller.tid == tid)
        .map(|delay| (delay.caller, delay.interruption.is_some()))
    else {
        return false;
    };
    if interrupted {
        return true;
    }
    let Some(logical) =
        handler.capture_provider_logical_caller(caller.pi, caller.tid, caller.badge, caller.tcb)
    else {
        return false;
    };
    let Ok(Some(mut apc)) = handler.pm.claim_user_apc(logical.thread().thread_id()) else {
        return false;
    };
    if alert_parked_timer(caller).is_err() {
        handler
            .pm
            .release_user_apc_claim(&mut apc)
            .expect("unpublished delay APC claim lost its manager");
        return false;
    }
    (&mut *core::ptr::addr_of_mut!(DELAYS))
        .iter_mut()
        .find(|delay| delay.caller == caller)
        .expect("alerted delay lost its record")
        .interruption = Some(Interruption::Apc(logical, apc));
    // Nothing else need wake the root before the original deadline, if there is one.
    let _message = ipc_message::SavedMessageBuffer::capture();
    let _ = delay_timer_rearm(handler);
    true
}

/// How `caller`'s due delay returns. A claimed APC is installed in the blocked thread's context
/// here, so the caller must send the matching Reply next. An APC that cannot be installed stays
/// queued and its failure status ends the delay, as on the service's entry path.
pub(crate) unsafe fn complete(handler: &mut ExecNtHandler, caller: Binding) -> TimerReturn {
    let Some(AlertableDelay { continuation, interruption: Some(interruption), .. }) =
        remove(caller)
    else {
        return TimerReturn::Status(0);
    };
    let Interruption::Apc(logical, mut apc) = interruption else {
        crate::wake_boost::apply_alert(handler, caller.tid);
        return TimerReturn::Status(crate::exec_handler::STATUS_ALERTED);
    };
    let installed =
        user_apc::install_claimed(handler, logical, &mut apc, continuation, STATUS_USER_APC);
    if installed.is_err() {
        handler
            .pm
            .release_user_apc_claim(&mut apc)
            .expect("refused delay APC claim lost its manager");
    }
    let result = match installed {
        Ok(()) => TimerReturn::UserApc,
        Err(status) => TimerReturn::Status(status),
    };
    let n = DELIVERIES.fetch_add(1, Ordering::Relaxed) + 1;
    if n <= TRACE_LIMIT {
        print_str(b"[delay-apc] pi=");
        print_u64(caller.pi as u64);
        print_str(b" tid=");
        print_u64(caller.tid);
        print_str(b" n=");
        print_u64(n);
        print_str(b" status=");
        print_hex(result.status());
        print_str(b"\n");
    }
    result
}
