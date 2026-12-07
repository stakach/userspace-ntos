//! Exact NtAlpcDisconnectPort owner for process-published native ALPC ports.
//! The handle stays published; the original Reply survives every uncertain service result, and an
//! uncertain submission is polled, never replayed (a second disconnect is not the first one).

use crate::root_reply_park::RootReplyPark;
use crate::*;
use nt_alpc_native_later::disconnect::{disconnect_request, DisconnectTarget};

const STATUS_DEVICE_BUSY: u32 = 0x8000_0011;
const STATUS_DEVICE_NOT_READY: u32 = 0xC000_00A3;
const STATUS_INVALID_HANDLE: u32 = 0xC000_0008;
const STATUS_INSUFFICIENT_RESOURCES: u32 = 0xC000_009A;

#[derive(Clone, Copy)]
enum Flight { Ready, Submitted(u64), ReplyReady, ReplyIndeterminate, InvalidTerminal }

struct OwnedDisconnect {
    request: nt_alpc_abi::AlpcCloseCreatedPortRequest,
    thread: u64,
    reply_cap: u64,
    flight: Flight,
    status: i32,
    reply_attempted: bool,
}

static mut OWNED_DISCONNECT: Option<OwnedDisconnect> = None;

/// Resolve the caller's exact published port and park the original Reply.
pub(crate) unsafe fn begin(handler: &mut ExecNtHandler, args: [u64; 2]) -> Result<(), u32> {
    let [port, flags] = args;
    if lpc_client().is_none() { return Err(STATUS_DEVICE_NOT_READY); }
    if !handler.current_native_call_transport { return Err(STATUS_INVALID_HANDLE); }
    let slot = &mut *core::ptr::addr_of_mut!(OWNED_DISCONNECT);
    if slot.is_some() { return Err(STATUS_DEVICE_BUSY); }
    let pi = handler.pi;
    let badge = handler.current_badge;
    if handler.hosted_thread_pi_for_badge(badge) != Some(pi) { return Err(STATUS_INVALID_HANDLE); }
    let thread = handler.hosted_thread_tid_for_badge(badge)
        .filter(|tid| *tid != 0 && *tid == handler.current_tid).ok_or(STATUS_INVALID_HANDLE)?;
    handler.hosted_thread_tcb_for_badge(badge)
        .filter(|tcb| *tcb != 0).ok_or(STATUS_INVALID_HANDLE)?;
    let generation = handler.hosted_process_generation(pi)
        .filter(|generation| *generation != 0).ok_or(STATUS_INVALID_HANDLE)?;
    let caller = handler.native_handle_caller(nt_syscall::ProcessorMode::UserMode)?;
    let identity = handler.pm.lookup_native_alpc_port(caller, port, generation)?;
    let target = match identity.kind {
        nt_process::native_alpc_port::AlpcPortKind::Created => DisconnectTarget::ConnectionPort,
        nt_process::native_alpc_port::AlpcPortKind::Later => DisconnectTarget::CommunicationPort {
            service_handle: identity.service_handle,
            owner_process: identity.owner_process as u64,
            owner_generation: identity.owner_generation,
            invocation: (identity.invocation_hi, identity.invocation_lo),
        },
    };
    let request = disconnect_request(target, flags, thread)?;
    let park = RootReplyPark::prepare().ok_or(STATUS_INSUFFICIENT_RESOURCES)?;
    let reply_cap = REPLY_MAIN_SLOT.load(Ordering::Relaxed);
    *slot = Some(OwnedDisconnect { request, thread, reply_cap,
        flight: Flight::Ready, status: 0, reply_attempted: false });
    park.commit();
    Ok(())
}

enum Step { Idle, NoEffect(i32), Exact(i32), Uncertain(u64) }

unsafe fn retire(handler: &mut ExecNtHandler) {
    let owner = (&mut *core::ptr::addr_of_mut!(OWNED_DISCONNECT)).take()
        .expect("ALPC disconnect Reply owner disappeared");
    thread_wait_state_clear_tid_ready(handler, owner.thread);
    release_reply_pool_cap(owner.reply_cap);
}

pub(crate) unsafe fn redrive(handler: &mut ExecNtHandler) {
    let slot = &mut *core::ptr::addr_of_mut!(OWNED_DISCONNECT);
    let Some(owner) = slot.as_mut() else { return };
    if matches!(owner.flight, Flight::ReplyIndeterminate) {
        let cap = owner.reply_cap;
        if spawn_hosts::shared_ingress::owner::runtime::owns_hosted_reply(cap)
            && matches!(spawn_hosts::shared_ingress::owner::runtime::finish_acknowledged_hosted_reply(cap), Ok(true))
        { retire(handler); }
        return;
    }
    if matches!(owner.flight, Flight::InvalidTerminal) { return; }
    let step = {
        let Some(client) = lpc_client() else { return };
        let channel = &mut client.backend_mut().0;
        match owner.flight {
            Flight::Ready if channel.completion_inbox.active_request().is_some() => Step::Idle,
            Flight::Ready => match channel.raw_owned(
                nt_alpc_abi::opcode::ALPC_OP_DISCONNECT_LATER_PORT,
                bytemuck::bytes_of(&owner.request), &mut [])
            {
                RingCallOutcome::NoEffect(status) => Step::NoEffect(status),
                RingCallOutcome::Completed(status, _, _, _, _) => Step::Exact(status),
                RingCallOutcome::Indeterminate { request_id } => Step::Uncertain(request_id),
            },
            Flight::Submitted(request_id) => match channel.poll_owned(request_id, &mut []) {
                Some((status, _, _, _, _)) => Step::Exact(status),
                None => Step::Idle,
            },
            Flight::ReplyReady | Flight::ReplyIndeterminate | Flight::InvalidTerminal => Step::Idle,
        }
    };
    match step {
        Step::Idle => {}
        Step::Uncertain(request_id) => owner.flight = Flight::Submitted(request_id),
        // A transport that reports no effect cannot also report success.
        Step::NoEffect(0) => owner.flight = Flight::InvalidTerminal,
        Step::NoEffect(status) | Step::Exact(status) => {
            owner.status = status;
            owner.flight = Flight::ReplyReady;
        }
    }
    if matches!(owner.flight, Flight::ReplyReady) {
        if owner.reply_attempted { owner.flight = Flight::InvalidTerminal; return; }
        owner.reply_attempted = true;
        let cap = owner.reply_cap;
        if reply_parked_syscall(cap, owner.status as u64)
            || (spawn_hosts::shared_ingress::owner::runtime::owns_hosted_reply(cap)
                && matches!(spawn_hosts::shared_ingress::owner::runtime::finish_acknowledged_hosted_reply(cap), Ok(true)))
        { retire(handler); } else { owner.flight = Flight::ReplyIndeterminate; }
    }
}
