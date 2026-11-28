//! Private production worker transport for the first routed NT syscall.
//!
//! The worker reads only a root-published, heap-stable placement loan. Root retains the loan,
//! hosted Reply and physical caller while the private Call is outstanding. One atomic
//! ReplyRecv sends the result and rearms the same private Reply on the same endpoint.

use super::*;
use nt_component_suspension::{
    ExactPassiveReceiveProof, ExecutorFaultBinding, ExecutorResume, ExecutorRun, ExecutorState,
    ExecutorYield, HostedIngressClaim, IngressReplyObservation,
    LiveHostedReplySettlementObservation, LiveJobId, LiveJobNoEffect, LiveJobSettlement,
    LiveNormalTerminal, RootReplyIdentity, RootReplySlotState,
    RootReplySlotTable, ReplyBindingObservation,
};
use nt_user_host::processor_route::ProcessorReadRoute;
use core::sync::atomic::Ordering;

/// Root's durable owner for one physical worker Call. The worker only borrows `route` through
/// the separately boxed, atomically published entry arguments. A terminal or hosted Reply
/// refusal leaves this entire owner in place for exact reconciliation or retirement.
pub(super) struct ProcessorCallOwner {
    pub(super) run: Option<ExecutorRun>,
    pub(super) job: Option<LiveJobId>,
    pub(super) hosted_reply: RootReplyIdentity,
    pub(super) route: Option<ProcessorReadRoute>,
    pub(super) settlement: Option<LiveJobSettlement>,
    pub(super) no_effect: Option<LiveJobNoEffect>,
    pub(super) refused_ingress: Option<HostedIngressClaim>,
    pub(super) fault_replies: RootReplySlotTable,
    pub(super) refused_terminal: Option<LiveNormalTerminal>,
    pub(super) refused_settlement: Option<LiveHostedReplySettlementObservation>,
    pub(super) checked_result: Option<u32>,
    pub(super) hosted_reply_acknowledged: bool,
    pub(super) placement_settled: bool,
    pub(super) caller: HostedThreadRuntime,
}

/// `Owned` means root has detached the old hosted Reply; the syscall loop must receive with
/// selector zero. `Refused` is strictly pre-effect and leaves the original selector in place.
pub(crate) enum ProcessorDispatch {
    Refused(u32),
    Owned,
    RetainedFailure,
}

const BUSY: u32 = nt_status::NtStatus::DEVICE_BUSY.raw() as u32;

fn detached_receive() -> ProcessorDispatch {
    if REPLY_MAIN_SLOT.load(Ordering::Relaxed) == 0 {
        ProcessorDispatch::Owned
    } else {
        ProcessorDispatch::RetainedFailure
    }
}

unsafe fn quarantined_receive() -> ProcessorDispatch {
    if unsafe { crate::root_reply_park::quarantine_current_hosted_reply() } {
        detached_receive()
    } else {
        ProcessorDispatch::RetainedFailure
    }
}

fn private_call(endpoint: u64, reply: u64, nonce: u64) -> (u64, u64, u64) {
    let info: u64;
    let result: u64;
    let echoed: u64;
    unsafe {
        core::arch::asm!(
            "syscall",
            inout("rdx") SYS_CALL as u64 => _,
            inout("rdi") endpoint => _,
            inout("rsi") ((PROCESSOR_QUERY_LABEL << 12) | 1) => info,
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

impl NativeWorkerProbe {
    /// Reconcile only an already acknowledged send; this path never invokes the hosted Reply
    /// again. A shared-ingress Free query or parent settlement may finish on a later turn.
    unsafe fn settle_acknowledged_processor(&mut self, nt_handler: &mut ExecNtHandler) -> bool {
        let Some(owner) = self.processor_call.as_mut() else { return false; };
        let (Some(job), Some(result), Some(executor)) = (
            owner.job, owner.checked_result, self.production.executor,
        ) else { return false; };
        let hosted_cap = owner.hosted_reply.cap();
        if !owner.hosted_reply_acknowledged {
            if !matches!(unsafe { crate::spawn_hosts::shared_ingress::owner::runtime
                ::finish_acknowledged_hosted_reply(hosted_cap) }, Ok(true))
            {
                return false;
            }
            owner.hosted_reply_acknowledged = true;
        }
        if !owner.placement_settled {
            if owner.settlement.is_none() {
                let observation = if let Some(observation) = owner.refused_settlement.take() {
                    observation
                } else {
                    let Some(observation) = (unsafe { LiveHostedReplySettlementObservation
                        ::after_checked_native_completion(wait_reply_pool_ref(),
                            owner.hosted_reply, IngressReplyObservation::Acknowledged) })
                    else { return false; };
                    observation
                };
                let Some(root) = self.root.as_ref() else {
                    owner.refused_settlement = Some(observation);
                    return false;
                };
                match self.table.observe_live_hosted_reply_settlement(
                    root, executor, job, observation,
                ) {
                    Ok(settlement) => owner.settlement = Some(settlement),
                    Err((_, observation)) => {
                        owner.refused_settlement = Some(observation);
                        return false;
                    }
                }
            }
            if owner.route.is_none() || owner.settlement.is_none() {
                return false;
            }
            let route = owner.route.take().expect("checked retained route");
            let settlement = owner.settlement.take().expect("checked settlement receipt");
            if let Err((_, route, settlement)) = nt_handler.thread_runtime
                .settle_processor_route(owner.caller, route, settlement)
            {
                owner.route = Some(route);
                owner.settlement = Some(settlement);
                return false;
            }
            owner.placement_settled = true;
        }
        if unsafe { crate::spawn_hosts::shared_ingress::owner::runtime
            ::release_hosted_reply(hosted_cap) }.is_err()
        {
            crate::print_str(b"[executor-processor-route] FAIL stage=semantic-release\n");
            return false;
        }
        let caller = owner.caller;
        crate::print_str(b"[executor-processor-route] pi=");
        crate::print_u64(caller.pi as u64);
        crate::print_str(b" pid=");
        crate::print_u64(caller.process.pid as u64);
        crate::print_str(b" tid=");
        crate::print_u64(caller.tid);
        crate::print_str(b" badge=");
        crate::print_u64(caller.badge);
        crate::print_str(b" result=");
        crate::print_hex_u64(result as u64);
        crate::print_str(b"\n");
        self.processor_call = None;
        true
    }

    /// Undo a bound job only before private Call entry. A refusal retains its run and loan;
    /// root must not publish a replacement selector or retry that job.
    unsafe fn abort_processor_before_call(
        table: &mut ExecutorTable,
        root: &mut Option<RunToken>,
        processor_call: &mut Option<Box<ProcessorCallOwner>>,
        endpoint: &PhysicalWorkerEndpointClaim,
        nt_handler: &mut ExecNtHandler,
    ) -> bool {
        let Some(owner) = processor_call.as_mut() else { return false; };
        let Some(job) = owner.job else { return false; };
        let Some(run) = owner.run.take() else { return false; };
        let receipt = match unsafe { table.abort_live_job_before_native(
            run, job, wait_reply_pool_ref(), owner.hosted_reply, endpoint,
        ) } {
            Ok((token, receipt)) => {
                *root = Some(token);
                receipt
            }
            Err((_, run)) => {
                owner.run = Some(run);
                return false;
            }
        };
        if let Some(route) = owner.route.take() {
            if let Err((_, route, receipt)) = nt_handler.thread_runtime
                .cancel_processor_route(owner.caller, route, receipt)
            {
                owner.route = Some(route);
                owner.no_effect = Some(receipt);
                return false;
            }
        }
        *processor_call = None;
        true
    }

    /// Execute one authenticated production syscall on the separate passive worker. Root is
    /// the only mutator of this owner and the hosted runtime; the worker sees only the immutable
    /// boxed route after Release publication. Every uncertain effect retains its physical owner.
    pub(crate) unsafe fn dispatch_processor_number(
        &mut self,
        nt_handler: &mut ExecNtHandler,
        caller: HostedThreadRuntime,
    ) -> ProcessorDispatch {
        if self.processor_call.is_some() {
            let _ = unsafe { self.settle_acknowledged_processor(nt_handler) };
        }
        if self.processor_call.is_some() || self.root.is_none() {
            return ProcessorDispatch::Refused(BUSY);
        }
        let worker = &self.production;
        let Some(executor) = worker.executor else { return ProcessorDispatch::Refused(BUSY); };
        if self.table.state(executor) != Ok(ExecutorState::Idle)
            || nt_handler.thread_runtime.executable_by_tid(caller.tid).is_none_or(|published| {
                published.binding() != caller.binding()
                    || published.mechanism.sched_context != caller.mechanism.sched_context
            })
        {
            return ProcessorDispatch::Refused(BUSY);
        }
        let (Some(identity), Some(anchor), Some(tcb), Some(endpoint), Some(reply),
            Some(private_reply), Some(endpoint_claim), Some(entry_args)) = (
                worker.identity, worker.anchor, worker.tcb.as_ref(), worker.endpoint.as_ref(),
                worker.reply.as_ref(), worker.private_reply, worker.ingress_claim.as_ref(),
                worker.entry_args.as_ref(),
            ) else { return ProcessorDispatch::Refused(BUSY); };
        let (tcb, endpoint, reply) = (tcb.value(), endpoint.value(), reply.value());
        let Some(supervisor_cap) = self.production_supervisor.as_ref()
            .and_then(|supervisor| supervisor.fault_reply())
        else { return ProcessorDispatch::Refused(BUSY); };
        let Ok(mut fault_replies) = RootReplySlotTable::new(1)
        else { return ProcessorDispatch::Refused(BUSY); };
        let Ok(supervisor_reply) = fault_replies.insert_used(supervisor_cap)
        else { return ProcessorDispatch::Refused(BUSY); };
        let hosted_cap = REPLY_MAIN_SLOT.load(Ordering::Relaxed);
        let Some(hosted_reply) = (unsafe { wait_reply_pool_ref().find_cap(hosted_cap) })
        else { return ProcessorDispatch::Refused(BUSY); };
        if unsafe { wait_reply_pool_ref().state(hosted_reply) } != Ok(RootReplySlotState::Used)
            || unsafe { crate::spawn_hosts::shared_ingress::owner::runtime
                ::parkable_hosted_reply_binding(hosted_cap) } != Some(caller.binding())
            || crate::spawn_hosts::query_component_reply_binding(caller.tcb, hosted_cap)
                != Ok(ReplyBindingObservation::BoundToTarget)
            || unsafe { sel4_rt::reply_binding::query_exact_offer(tcb, reply, endpoint) } != Ok(true)
        {
            return ProcessorDispatch::Refused(BUSY);
        }
        let Some(park) = (unsafe { crate::root_reply_park::RootReplyPark::prepare_exact_hosted(hosted_cap) })
        else { return ProcessorDispatch::Refused(BUSY); };
        let Ok(claim) = self.locals.physical_claim_for(anchor, identity, executor)
        else { return ProcessorDispatch::Refused(BUSY); };
        let Some(binding) = (unsafe { ExecutorFaultBinding::from_native(
            executor, &claim, private_reply, supervisor_reply,
        ) }) else { return ProcessorDispatch::Refused(BUSY); };
        let Some(ingress) = (unsafe { HostedIngressClaim::after_checked_native_ingress(
            caller.pi, caller.process, caller.tid, caller.badge, caller.tcb,
            caller.mechanism.sched_context, hosted_reply,
        ) }) else { return ProcessorDispatch::Refused(BUSY); };
        let Ok(owner) = try_box(ProcessorCallOwner {
            run: None, job: None, hosted_reply, route: None, settlement: None,
            no_effect: None, refused_ingress: None, fault_replies,
            refused_terminal: None, refused_settlement: None,
            checked_result: None, hosted_reply_acknowledged: false,
            placement_settled: false, caller,
        }, b"processor-call-owner") else { return ProcessorDispatch::Refused(BUSY); };
        self.processor_call = Some(owner);
        let token = self.root.take().expect("checked root token");
        let run = match self.table.resume(token, ExecutorResume::Unrouted) {
            Ok(run) => run,
            Err((_, token)) => {
                self.root = Some(token);
                self.processor_call = None;
                return ProcessorDispatch::Refused(BUSY);
            }
        };
        if run.executor() != executor {
            match self.table.accept_yield(run, ExecutorYield::Idle) {
                Ok(token) => {
                    self.root = Some(token);
                    self.processor_call = None;
                    return ProcessorDispatch::Refused(BUSY);
                }
                Err((_, run)) => self.processor_call.as_mut().expect("owner").run = Some(run),
            }
            return unsafe { quarantined_receive() };
        }
        self.processor_call.as_mut().expect("owner").run = Some(run);
        let run = self.processor_call.as_ref().and_then(|owner| owner.run.as_ref()).expect("run");
        if self.table.bind_fault(run, binding).is_err() {
            let run = self.processor_call.as_mut().expect("owner").run.take().expect("run");
            match self.table.accept_yield(run, ExecutorYield::Idle) {
                Ok(token) => {
                    self.root = Some(token);
                    self.processor_call = None;
                    return ProcessorDispatch::Refused(BUSY);
                }
                Err((_, run)) => self.processor_call.as_mut().expect("owner").run = Some(run),
            }
            return unsafe { quarantined_receive() };
        }
        let run = self.processor_call.as_ref().and_then(|owner| owner.run.as_ref()).expect("run");
        let job = match unsafe { self.table.bind_live_job(run, wait_reply_pool_ref(),
            hosted_reply, endpoint_claim, ingress) } {
            Ok(job) => job,
            Err((_, ingress)) => {
                self.processor_call.as_mut().expect("owner").refused_ingress = Some(ingress);
                let run = self.processor_call.as_mut().expect("owner").run.take().expect("run");
                let binding = unsafe { ExecutorFaultBinding::from_native(
                    executor, &claim, private_reply, supervisor_reply,
                ) }.expect("retained exact fault binding");
                match unsafe { self.table.abort_fault_binding_before_native(run, binding) } {
                    Ok(token) => {
                        self.root = Some(token);
                        self.processor_call = None;
                        return ProcessorDispatch::Refused(BUSY);
                    }
                    Err((_, run, _binding)) => {
                        self.processor_call.as_mut().expect("owner").run = Some(run);
                        return unsafe { quarantined_receive() };
                    }
                }
            }
        };
        self.processor_call.as_mut().expect("owner").job = Some(job);
        let route = match unsafe { nt_handler.thread_runtime.acquire_processor_route(caller, job) } {
            Ok(route) => route,
            Err(_) => {
                if !unsafe { Self::abort_processor_before_call(
                    &mut self.table, &mut self.root, &mut self.processor_call,
                    endpoint_claim, nt_handler) } {
                    return unsafe { quarantined_receive() };
                }
                return ProcessorDispatch::Refused(BUSY);
            }
        };
        self.processor_call.as_mut().expect("owner").route = Some(route);
        if unsafe { park.try_commit() }.is_err() {
            if !unsafe { Self::abort_processor_before_call(
                &mut self.table, &mut self.root, &mut self.processor_call,
                endpoint_claim, nt_handler) } {
                return unsafe { quarantined_receive() };
            }
            return ProcessorDispatch::Refused(BUSY);
        }
        let run = self.processor_call.as_ref().and_then(|owner| owner.run.as_ref()).expect("run");
        if self.table.mark_live_job_call_entered(run, job,
            unsafe { wait_reply_pool_ref() }, hosted_reply, endpoint_claim).is_err()
        {
            let aborted = unsafe { Self::abort_processor_before_call(
                &mut self.table, &mut self.root, &mut self.processor_call,
                endpoint_claim, nt_handler) };
            if aborted {
                if !unsafe { client_reply_on(hosted_cap, 1, BUSY as u64, 0, 0, 0) } {
                    // The shared-ingress row retains an uncertain Reply send. There is no
                    // worker loan left to settle and the old selector remains detached.
                    crate::print_str(b"[executor-processor-route] FAIL stage=precall-reply\n");
                }
            }
            return detached_receive();
        }
        let route_ptr = self.processor_call.as_mut().and_then(|owner| owner.route.as_mut())
            .expect("entered job retains placement") as *mut ProcessorReadRoute;
        entry_args.processor_route.store(route_ptr, Ordering::Release);
        entry_args.processor_nonce.store(job.nonce(), Ordering::Release);
        let (info, result, echoed) = private_call(endpoint, reply, job.nonce());
        let exact = info == 2 && result <= u32::MAX as u64 && echoed == job.nonce()
            && unsafe { sel4_rt::reply_binding::query_exact_offer(tcb, reply, endpoint) } == Ok(true);
        let terminal = if exact {
            unsafe { ExactPassiveReceiveProof::after_checked_query(executor, endpoint_claim, private_reply) }
                .and_then(|rearm| unsafe { LiveNormalTerminal::acknowledged(
                    job, result as u32, private_reply, rearm,
                ) })
        } else {
            unsafe { LiveNormalTerminal::uncertain(job, private_reply) }
        };
        let Some(terminal) = terminal else { return detached_receive(); };
        let run = self.processor_call.as_mut().expect("owner").run.take().expect("run");
        let checked_result = match self.table.accept_live_terminal(run, terminal) {
            Ok((token, checked)) => { self.root = Some(token); checked }
            Err((_, run, terminal)) => {
                let owner = self.processor_call.as_mut().expect("owner");
                owner.run = Some(run);
                owner.refused_terminal = Some(terminal);
                return detached_receive();
            }
        };
        self.processor_call.as_mut().expect("owner").checked_result = Some(checked_result);
        entry_args.processor_route.store(core::ptr::null_mut(), Ordering::Release);
        entry_args.processor_nonce.store(0, Ordering::Release);
        if !unsafe { client_reply_on(hosted_cap, 1, checked_result as u64, 0, 0, 0) } {
            // The native send might have happened. Do not replay or settle the placement loan.
            return detached_receive();
        }
        self.processor_call.as_mut().expect("owner").hosted_reply_acknowledged = true;
        let _ = unsafe { self.settle_acknowledged_processor(nt_handler) };
        detached_receive()
    }
}

pub(super) const PROCESSOR_QUERY_LABEL: u64 = 0x383;

fn private_receive(args: &WorkerEntryArgs) -> (u64, u64) {
    let info: u64;
    let word: u64;
    unsafe {
        core::arch::asm!(
            "syscall",
            in("rdx") SYS_RECV as u64,
            inout("rdi") args.endpoint => _,
            in("r12") args.reply,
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

fn private_reply_receive(args: &WorkerEntryArgs, result: u32, nonce: u64) -> (u64, u64) {
    let info: u64;
    let word: u64;
    unsafe {
        core::arch::asm!(
            "syscall",
            in("rdx") SYS_NB_SEND_RECV as u64,
            inout("rdi") args.endpoint => _,
            inout("rsi") 2u64 => info,
            inout("r10") result as u64 => word,
            inout("r8") nonce => _,
            inout("r9") 0u64 => _,
            inout("r15") 0u64 => _,
            in("r12") args.reply,
            in("r13") args.reply,
            lateout("rax") _, lateout("rcx") _, lateout("r11") _,
            options(nostack),
        );
    }
    (info, word)
}

pub(super) fn worker_loop(args: &WorkerEntryArgs) -> ! {
    let mut request = private_receive(args);
    loop {
        if request.0 != ((PROCESSOR_QUERY_LABEL << 12) | 1) {
            unsafe { core::arch::asm!("ud2", options(noreturn)) }
        }
        let nonce = args.processor_nonce.load(core::sync::atomic::Ordering::Acquire);
        let route = args.processor_route.load(core::sync::atomic::Ordering::Acquire);
        if nonce == 0 || request.1 != nonce || route.is_null() {
            unsafe { core::arch::asm!("ud2", options(noreturn)) }
        }
        // SAFETY: root publishes this pointer only after placing the move-only route in the
        // durable worker owner. It cannot move or drop it until the exact next-receive proof.
        let result = unsafe { (&*route).result() };
        request = private_reply_receive(args, result, nonce);
    }
}
