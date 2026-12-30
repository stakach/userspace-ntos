//! Receive-only adapter for shared ingress with exact execution-owner admission.
//! Live provider pumps retain arrivals here and acknowledge Replies independently of receive.

#[path = "component_ingress_owner.rs"]
pub(crate) mod owner;

use core::convert::Infallible;
use nt_component_suspension::peer_registry::{PeerRegistry, PeerRoute};
use nt_component_suspension::{
    classify_received_call, require_free_reply, ComponentSuspensionLanes, IngressExecutionOwner,
    IngressReceiveDisposition, IngressReceiver, ReceiveProbeError, ReceivedMessage,
    ReservedReceiveError, ReservedReceivePhase,
};
use nt_component_suspension::{IngressReplyPool, ReplyPoolError};
use nt_hosted_runtime::{SharedReceiveCensus, SharedReceiveOwner, SharedReceiveReturn};

// The executive alone owns this ingress and runs its root loop and nested pumps serially. No
// borrow of the census crosses a receive syscall or a callback boundary.
static mut SHARED_RECEIVE_CENSUS: SharedReceiveCensus = SharedReceiveCensus::new();

pub(crate) fn receive_census_snapshot() -> SharedReceiveCensus {
    // A value copy at a serialized executive event boundary; no reference escapes.
    unsafe { *core::ptr::addr_of!(SHARED_RECEIVE_CENSUS) }
}

pub(crate) fn classify_receive_census(sequence: u64, reason: SharedReceiveReturn) {
    // Classification immediately follows capture on the sole executive ingress owner. A nested
    // receive replaces the pending token, so a stale result cannot be charged to the next call.
    unsafe {
        let census = &mut *core::ptr::addr_of_mut!(SHARED_RECEIVE_CENSUS);
        if reason == SharedReceiveReturn::Timer {
            if let Some(ticks) = census.idle_elapsed(sequence) {
                crate::charge_timer_sleep(ticks);
            }
        }
        census.classify_return(sequence, reason);
    }
}

pub(crate) enum ReceiveError {
    StartupFault(nt_component_suspension::StartupFaultError<sel4_rt::reply_binding::Error>),
    PendingReplyRecovery,
    Ready(nt_component_suspension::StartupReadyError<sel4_rt::reply_binding::Error>),
    Complete(nt_component_suspension::StoredCompletionError<sel4_rt::reply_binding::Error>),
    Interim(nt_component_suspension::InterimAdoptionError<sel4_rt::reply_binding::Error>),
    InvalidReplyLength,
    Reply(nt_component_suspension::StoredReplyError<sel4_rt::reply_binding::Error>),
    Probe(ReceiveProbeError<sel4_rt::reply_binding::Error>),
    Ownership(ReservedReceiveError<Infallible>),
    Capture(ReservedReceiveError<Infallible>, ReceivedMessage, u64),
    Retain(ReplyPoolError<sel4_rt::reply_binding::Error>),
    Admit(nt_component_suspension::ReplyAdmissionError<sel4_rt::reply_binding::Error>),
}

/// Retain a classified Call using a separately owned replacement Reply. The resolver validates
/// the route's exact domain generation and physical lifetime independently of registry metadata.
/// Both pools and their capabilities must
/// remain exclusive; queries cannot reenter root scheduling or mutate ownership in another domain.
pub(crate) unsafe fn retain<C, R, T>(
    owner: &mut IngressReceiver<ReceivedMessage>,
    replacements: &mut IngressReplyPool<ReceivedMessage>,
    lanes: &ComponentSuspensionLanes<C, R, T>,
    peers: &mut PeerRegistry,
    probe_tcb: u64,
    resolve_caller: impl FnOnce(PeerRoute) -> Option<u64>,
) -> Result<(), ReceiveError> {
    if owner.phase() != Some(ReservedReceivePhase::Held) {
        return Err(ReceiveError::Ownership(ReservedReceiveError::InvalidPhase));
    }
    let badge = owner.message().expect("held shared receive").badge();
    let _saved = crate::ipc_message::SavedMessageBuffer::capture();
    let route = peers
        .resolve(badge)
        .or_else(|| peers.resolve_retiring(badge))
        .ok_or(ReceiveError::Probe(ReceiveProbeError::UnknownCaller))?;
    if route.endpoint() != owner.endpoint()
        || resolve_caller(route) != Some(route.identity().executor)
    {
        return Err(ReceiveError::Probe(ReceiveProbeError::UnknownCaller));
    }
    replacements
        .retain(
            owner,
            lanes,
            peers,
            badge,
            |reply| super::query_component_reply_binding(probe_tcb, reply),
            |tcb, reply| super::query_component_reply_binding(tcb, reply),
        )
        .map_err(ReceiveError::Retain)
}

/// The caller owns the endpoint and Reply exclusively, validates the live probe TCB, and
/// excludes Replies retained by all other domains. No event handler or root scheduler may
/// reenter this owner across the syscall. This is not combined reply-and-receive.
pub(crate) unsafe fn receive<C, R, T>(
    owner: &mut IngressReceiver<ReceivedMessage>,
    lanes: &ComponentSuspensionLanes<C, R, T>,
    execution: IngressExecutionOwner,
    probe_tcb: u64,
    blocking: bool,
    trace_enclosed: bool,
) -> Result<u64, ReceiveError> {
    let endpoint = owner.endpoint();
    let reply = owner.reply();
    {
        let _saved = crate::ipc_message::SavedMessageBuffer::capture();
        require_free_reply(super::query_component_reply_binding(probe_tcb, reply))
            .map_err(ReceiveError::Probe)?;
    }
    owner
        .begin_receive_for_owner(lanes, execution)
        .map_err(ReceiveError::Ownership)?;
    let badge: u64;
    let info: u64;
    let m0: u64;
    let m1: u64;
    let m2: u64;
    let m3: u64;
    let syscall = if blocking {
        crate::SYS_RECV
    } else {
        crate::SYS_NB_RECV
    };
    if trace_enclosed {
        trace_enclosed_native_receive(b"syscall-enter", endpoint, reply, probe_tcb,
            execution, blocking, 0, 0);
    }
    let recv_started = crate::disk_census_ticks();
    core::arch::asm!(
        "syscall",
        in("rdx") syscall as u64,
        inout("rdi") endpoint => badge,
        lateout("rsi") info,
        lateout("r10") m0,
        lateout("r8") m1,
        lateout("r9") m2,
        lateout("r15") m3,
        in("r12") reply,
        in("r13") 0u64,
        lateout("rax") _, lateout("rcx") _, lateout("r11") _,
        options(nostack),
    );
    let recv_finished = crate::disk_census_ticks();
    crate::turn_phase_census::blocked(recv_started, recv_finished);
    // Capture the returned register bank before any diagnostic or ownership query.
    let message = crate::ipc_message::capture_received(badge, info, [m0, m1, m2, m3]);
    if trace_enclosed {
        trace_enclosed_native_receive(b"syscall-return", endpoint, reply, probe_tcb,
            execution, blocking, badge, info);
    }
    let census_owner = match execution {
        IngressExecutionOwner::Idle => SharedReceiveOwner::Idle,
        IngressExecutionOwner::Dispatch(_) => SharedReceiveOwner::Dispatch,
        IngressExecutionOwner::Startup(_) => SharedReceiveOwner::Startup,
    };
    let sequence = (*core::ptr::addr_of_mut!(SHARED_RECEIVE_CENSUS)).observe(
        census_owner, blocking, recv_started, recv_finished,
    );
    // Own the captured bank before binding queries or notification processing reuse it.
    owner
        .capture(message)
        .map_err(|(error, message)| ReceiveError::Capture(error, message, sequence))?;
    Ok(sequence)
}

/// This selector is set only for an exact retained enclosed wait in the shared pump.
/// The receipt carries physical Reply/TCB and dispatch generation across the native syscall;
/// it never follows a guest pointer, changes ownership, or uses a shared trace counter.
fn trace_enclosed_native_receive(
    stage: &[u8], endpoint: u64, reply: u64, tcb: u64,
    execution: IngressExecutionOwner, blocking: bool, badge: u64, info: u64,
) {
    let (lane, generation, epoch) = match execution {
        IngressExecutionOwner::Dispatch(dispatch) =>
            (u64::from(dispatch.lane().index), dispatch.lane().generation, dispatch.epoch()),
        IngressExecutionOwner::Idle | IngressExecutionOwner::Startup(_) => (0, 0, 0),
    };
    crate::print_str(b"[enclosed-native-receive] stage="); crate::print_str(stage);
    crate::print_str(b" endpoint/reply/tcb/lane/generation/epoch/blocking/badge/info=");
    for value in [endpoint, reply, tcb, lane, generation, epoch,
        u64::from(blocking), badge, info] {
        crate::print_str(b"/"); crate::print_u64(value);
    }
    crate::print_str(b"\n");
}

/// Resolve only after complete capture. The resolver must authenticate badge, endpoint,
/// canonical physical domain generation and live TCB; registry badge lookup alone is not enough.
/// Query failure leaves the owner captured and charged. NoCall returns its full snapshot for
/// separate notification/Send handling, never silently discarding it as an empty receive.
pub(crate) unsafe fn classify(
    owner: &mut IngressReceiver<ReceivedMessage>,
    probe_tcb: u64,
    resolve_caller: impl FnOnce(u64) -> Option<u64>,
) -> Result<Option<ReceivedMessage>, ReceiveError> {
    if owner.phase() != Some(ReservedReceivePhase::Captured) {
        return Err(ReceiveError::Ownership(ReservedReceiveError::InvalidPhase));
    }
    let badge = owner.message().expect("captured shared receive").badge();
    let reply = owner.reply();
    let _saved = crate::ipc_message::SavedMessageBuffer::capture();
    let call = classify_received_call(
        probe_tcb,
        |tcb| super::query_component_reply_binding(tcb, reply),
        || resolve_caller(badge),
    )
    .map_err(ReceiveError::Probe)?;
    owner
        .resolve(if call {
            IngressReceiveDisposition::Call
        } else {
            IngressReceiveDisposition::NoCall
        })
        .map_err(ReceiveError::Ownership)
}
