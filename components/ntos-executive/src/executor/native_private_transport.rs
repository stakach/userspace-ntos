//! Physical private worker transport shared by routed syscall owners.
//!
//! A caller must record its job and Call entry before `call`. A returned tuple does not settle
//! the worker or the hosted Reply. Only a matching result and an exact offered Reply prove the
//! worker rearmed its next receive; the route then checks its own job and terminal state.

use crate::*;
use nt_component_suspension::{
    ExactPassiveReceiveProof, ExecutorHandle, LiveJobId, LiveNormalTerminal, RootReplyIdentity,
};
use nt_component_suspension::executor_local::PhysicalWorkerEndpointClaim;

pub(super) fn call(endpoint: u64, reply: u64, request_info: u64, nonce: u64) -> (u64, u64, u64) {
    let info: u64;
    let result: u64;
    let echoed: u64;
    unsafe {
        core::arch::asm!(
            "syscall",
            inout("rdx") SYS_CALL as u64 => _,
            inout("rdi") endpoint => _,
            inout("rsi") request_info => info,
            inout("r10") nonce => result,
            inout("r8") 0u64 => echoed,
            inout("r9") 0u64 => _, inout("r15") 0u64 => _,
            in("r12") reply, in("r13") 0u64,
            lateout("rax") _, lateout("rcx") _, lateout("r11") _,
            options(nostack),
        );
    }
    (info, result, echoed)
}

/// This observation is scoped to the same physical TCB, Reply, endpoint, and job nonce.
/// A false or uncertain result leaves the routed owner retained; it does not permit a retry.
pub(super) fn checked_reoffer(
    info: u64,
    result: u64,
    echoed: u64,
    expected_info: u64,
    expected_nonce: u64,
    tcb: u64,
    reply: u64,
    endpoint: u64,
) -> bool {
    info == expected_info
        && result <= u32::MAX as u64
        && echoed == expected_nonce
        && unsafe { sel4_rt::reply_binding::query_exact_offer(tcb, reply, endpoint) } == Ok(true)
}

/// Convert one private Call result into the table's exact terminal owner. The worker's
/// reoffered Reply is checked against the same physical TCB and endpoint used for the Call.
/// An uncertain result is represented explicitly and must retain the live job; it cannot
/// authorize a hosted Reply or a retry of this private Call.
pub(super) unsafe fn checked_normal_terminal(
    executor: ExecutorHandle,
    job: LiveJobId,
    endpoint_claim: &PhysicalWorkerEndpointClaim,
    private_reply: RootReplyIdentity,
    tcb: u64,
    reply: u64,
    endpoint: u64,
    returned: (u64, u64, u64),
    expected_info: u64,
) -> (bool, Option<LiveNormalTerminal>) {
    let (info, result, echoed) = returned;
    let exact = checked_reoffer(
        info, result, echoed, expected_info, job.nonce(), tcb, reply, endpoint,
    );
    let terminal = if exact {
        unsafe { ExactPassiveReceiveProof::after_checked_query(executor, endpoint_claim, private_reply) }
            .and_then(|rearm| unsafe {
                LiveNormalTerminal::acknowledged(job, result as u32, private_reply, rearm)
            })
    } else {
        unsafe { LiveNormalTerminal::uncertain(job, private_reply) }
    };
    (exact, terminal)
}

pub(super) fn receive(endpoint: u64, reply: u64) -> (u64, u64) {
    let info: u64;
    let word: u64;
    unsafe {
        core::arch::asm!(
            "syscall",
            in("rdx") SYS_RECV as u64,
            inout("rdi") endpoint => _,
            in("r12") reply,
            in("r13") 0u64,
            lateout("rsi") info,
            lateout("r10") word,
            lateout("r8") _, lateout("r9") _, lateout("r15") _,
            lateout("rax") _, lateout("rcx") _, lateout("r11") _,
            options(nostack),
        );
    }
    (info, word)
}

pub(super) fn reply_receive(
    endpoint: u64,
    reply: u64,
    label: u64,
    result: u32,
    nonce: u64,
) -> (u64, u64) {
    let info: u64;
    let word: u64;
    unsafe {
        core::arch::asm!(
            "syscall",
            in("rdx") SYS_NB_SEND_RECV as u64,
            inout("rdi") endpoint => _,
            inout("rsi") label => info,
            inout("r10") result as u64 => word,
            inout("r8") nonce => _,
            inout("r9") 0u64 => _,
            inout("r15") 0u64 => _,
            in("r12") reply,
            in("r13") reply,
            lateout("rax") _, lateout("rcx") _, lateout("r11") _,
            options(nostack),
        );
    }
    (info, word)
}

/// One root turn's request (#382 step 2a): the job nonce in MR0 and two turn words in MR1 and
/// MR2. The result returns in MR0 and the echoed nonce in MR1, as for every private Call.
pub(super) fn call_turn(
    endpoint: u64,
    reply: u64,
    request_info: u64,
    nonce: u64,
    words: [u64; 2],
) -> (u64, u64, u64) {
    let info: u64;
    let result: u64;
    let echoed: u64;
    unsafe {
        core::arch::asm!(
            "syscall",
            inout("rdx") SYS_CALL as u64 => _,
            inout("rdi") endpoint => _,
            inout("rsi") request_info => info,
            inout("r10") nonce => result,
            inout("r8") words[0] => echoed,
            inout("r9") words[1] => _, inout("r15") 0u64 => _,
            in("r12") reply, in("r13") 0u64,
            lateout("rax") _, lateout("rcx") _, lateout("r11") _,
            options(nostack),
        );
    }
    (info, result, echoed)
}

/// A member's receive of its next turn request: (info, nonce, turn words).
pub(super) fn receive_turn(endpoint: u64, reply: u64) -> (u64, u64, [u64; 2]) {
    let info: u64;
    let (nonce, first, second): (u64, u64, u64);
    unsafe {
        core::arch::asm!(
            "syscall",
            in("rdx") SYS_RECV as u64,
            inout("rdi") endpoint => _,
            in("r12") reply,
            in("r13") 0u64,
            lateout("rsi") info,
            lateout("r10") nonce,
            lateout("r8") first, lateout("r9") second, lateout("r15") _,
            lateout("rax") _, lateout("rcx") _, lateout("r11") _,
            options(nostack),
        );
    }
    (info, nonce, [first, second])
}

/// Answer the current turn and receive the next one: (info, nonce, turn words).
pub(super) fn reply_receive_turn(
    endpoint: u64,
    reply: u64,
    label: u64,
    result: u32,
    nonce: u64,
) -> (u64, u64, [u64; 2]) {
    let info: u64;
    let (next, first, second): (u64, u64, u64);
    unsafe {
        core::arch::asm!(
            "syscall",
            in("rdx") SYS_NB_SEND_RECV as u64,
            inout("rdi") endpoint => _,
            inout("rsi") label => info,
            inout("r10") result as u64 => next,
            inout("r8") nonce => first,
            inout("r9") 0u64 => second,
            inout("r15") 0u64 => _,
            in("r12") reply,
            in("r13") reply,
            lateout("rax") _, lateout("rcx") _, lateout("r11") _,
            options(nostack),
        );
    }
    (info, next, [first, second])
}
