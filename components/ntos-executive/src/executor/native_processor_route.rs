//! Private production worker transport for the first routed NT syscall.
//!
//! The worker reads only a root-published, heap-stable placement loan. Root retains the loan,
//! hosted Reply and physical caller while the private Call is outstanding. One atomic
//! ReplyRecv sends the result and rearms the same private Reply on the same endpoint.

use super::*;
use nt_component_suspension::{
    ExactPassiveReceiveProof, ExecutorError, ExecutorFaultBinding, ExecutorResume, ExecutorRun, ExecutorState,
    ExecutorYield, HostedIngressClaim, IngressReplyObservation,
    LiveHostedReplySettlementObservation, LiveJobId, LiveJobNoEffect, LiveJobSettlement,
    LiveNormalTerminal, RootReplyIdentity, RootReplySlotState,
    RootReplySlotTable, ReplyBindingObservation,
};
use nt_user_host::processor_route::ProcessorReadRoute;
use nt_user_host::processor_deferred_query::{DeferredProcessorQuery, ReadyProcessorQuery};
use nt_user_host::thread_physical_placement::PlacementIdentity;
use crate::spawn_hosts::shared_ingress::owner::runtime::{
    ProcessorDeferredTicket, park_processor_query, take_deferred_processor_query,
    restore_deferred_processor_query, mark_deferred_processor_call_entry_intent,
    mark_deferred_processor_call_entered,
    demote_deferred_processor_before_call,
    reply_deferred_processor, finish_acknowledged_deferred_processor_reply,
    finish_deferred_processor_query,
};
use core::sync::atomic::Ordering;

/// Root's durable owner for one physical worker Call. The worker only borrows `route` through
/// the separately boxed, atomically published entry arguments. A terminal or hosted Reply
/// refusal leaves this entire owner in place for exact reconciliation or retirement.
#[derive(Clone, Copy, Eq, PartialEq)]
enum ProcessorPhase {
    CheckedOut,
    RunUnbound,
    FaultBound,
    JobBoundNoCall,
    NoEffectPending,
    RestorePending,
    Entered,
    Accepted,
}

pub(super) struct ProcessorCallOwner {
    phase: ProcessorPhase,
    pub(super) ticket: ProcessorDeferredTicket,
    pub(super) deferred: Option<DeferredProcessorQuery<HostedThreadRole>>,
    pub(super) ready: Option<ReadyProcessorQuery<HostedThreadRole>>,
    call_marker_intent: bool,
    pub(super) run: Option<ExecutorRun>,
    pub(super) job: Option<LiveJobId>,
    pub(super) hosted_reply: RootReplyIdentity,
    pub(super) route: Option<ProcessorReadRoute>,
    pub(super) settlement: Option<LiveJobSettlement>,
    pub(super) no_effect: Option<LiveJobNoEffect>,
    pub(super) refused_ingress: Option<HostedIngressClaim>,
    pub(super) fault_binding: Option<ExecutorFaultBinding>,
    pub(super) fault_replies: RootReplySlotTable,
    pub(super) refused_terminal: Option<LiveNormalTerminal>,
    refused_terminal_error: Option<ExecutorError>,
    private_result_exact: bool,
    pub(super) refused_settlement: Option<LiveHostedReplySettlementObservation>,
    pub(super) checked_result: Option<u32>,
    reply_attempted: bool,
    pub(super) hosted_reply_acknowledged: bool,
    pub(super) placement_settled: bool,
    pub(super) deferred_finished: bool,
    pub(super) caller: HostedThreadRuntime,
}

/// `Owned` means root detached the old hosted Reply and may receive with selector zero.
/// `RetainedFailure` means no new receive is permitted until the exact owner is reconciled.
pub(crate) enum ProcessorDispatch {
    Owned,
    RetainedFailure,
}

fn detached_receive() -> ProcessorDispatch {
    if REPLY_MAIN_SLOT.load(Ordering::Relaxed) == 0 {
        ProcessorDispatch::Owned
    } else {
        ProcessorDispatch::RetainedFailure
    }
}

/// Name the first preflight frontier once; maintenance retries retain the exact parked owner.
fn initial_preflight_block(stage: &'static [u8], ticket: ProcessorDeferredTicket,
    trace_initial: bool) -> bool {
    if trace_initial {
        crate::print_str(b"[executor-processor-route] stage=preflight-block reason=");
        crate::print_str(stage);
        crate::print_str(b" pi=");
        crate::print_u64(ticket.caller.pi as u64);
        crate::print_str(b" tid=");
        crate::print_u64(ticket.caller.tid);
        crate::print_str(b"\n");
    }
    false
}

/// Current ingress enters the existing CALLS owner before any private worker or table effect.
/// A pre-park refusal retains the original selected Reply and yields no ULONG value.
pub(crate) unsafe fn park_current_processor_number(
    caller: HostedThreadRuntime,
) -> Result<ProcessorDeferredTicket, ProcessorDispatch> {
    let cap = REPLY_MAIN_SLOT.load(Ordering::Relaxed);
    let Some(reply) = (unsafe { wait_reply_pool_ref().find_cap(cap) }) else {
        return Err(ProcessorDispatch::RetainedFailure);
    };
    let placement = PlacementIdentity {
        process: caller.process, tid: caller.tid, tcb: caller.tcb,
        sched_context: caller.mechanism.sched_context,
    };
    unsafe { park_processor_query(caller.binding(), placement, reply) }
        .map_err(|_| ProcessorDispatch::RetainedFailure)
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
    /// Retry only post-send acknowledgement and settlement. It never re-enters the worker
    /// Call or sends the hosted Reply a second time.
    pub(crate) unsafe fn reconcile_active_processor_number(
        &mut self,
        nt_handler: &mut ExecNtHandler,
    ) {
        let Some(phase) = self.processor_call.as_ref().map(|owner| owner.phase) else { return; };
        match phase {
            ProcessorPhase::CheckedOut | ProcessorPhase::RestorePending => {
                let _ = unsafe { Self::restore_unstarted_processor(&mut self.processor_call) };
            }
            ProcessorPhase::RunUnbound => {
                let Some(run) = self.processor_call.as_mut().and_then(|owner| owner.run.take())
                else { return; };
                match self.table.accept_yield(run, ExecutorYield::Idle) {
                    Ok(token) => {
                        self.root = Some(token);
                        let _ = unsafe { Self::restore_unstarted_processor(&mut self.processor_call) };
                    }
                    Err((_, run)) => self.processor_call.as_mut().expect("retained owner").run = Some(run),
                }
            }
            ProcessorPhase::FaultBound => {
                let owner = self.processor_call.as_mut().expect("retained owner");
                let (Some(run), Some(binding)) = (owner.run.take(), owner.fault_binding.take())
                else { return; };
                match unsafe { self.table.abort_fault_binding_before_native(run, binding) } {
                    Ok(token) => {
                        self.root = Some(token);
                        let _ = unsafe { Self::restore_unstarted_processor(&mut self.processor_call) };
                    }
                    Err((_, run, binding)) => {
                        let owner = self.processor_call.as_mut().expect("retained owner");
                        owner.run = Some(run);
                        owner.fault_binding = Some(binding);
                    }
                }
            }
            ProcessorPhase::JobBoundNoCall => {
                let Some(endpoint) = self.production.ingress_claim.as_ref() else { return; };
                let _ = unsafe { Self::abort_processor_before_call(
                    &mut self.table, &mut self.root, &mut self.processor_call,
                    endpoint, nt_handler) };
            }
            ProcessorPhase::NoEffectPending => {
                let _ = unsafe { Self::finish_processor_no_effect(&mut self.processor_call, nt_handler) };
            }
            ProcessorPhase::Entered => {
                let Some(owner) = self.processor_call.as_ref() else { return; };
                let retryable = owner.private_result_exact
                    && matches!(owner.refused_terminal_error,
                        Some(ExecutorError::WrongTable | ExecutorError::FaultBindingState));
                let (Some(executor), Some(job)) = (self.production.executor, owner.job)
                else { return; };
                if !retryable || self.table.state(executor) != Ok(ExecutorState::Running)
                    || self.table.live_job(executor) != Ok(Some(job))
                { return; }
                let owner = self.processor_call.as_mut().expect("retained entered owner");
                let (Some(run), Some(terminal)) = (owner.run.take(), owner.refused_terminal.take())
                else { return; };
                match self.table.accept_live_terminal(run, terminal) {
                    Ok((token, checked)) => {
                        self.root = Some(token);
                        let owner = self.processor_call.as_mut().expect("retained entered owner");
                        owner.checked_result = Some(checked);
                        owner.refused_terminal_error = None;
                        owner.phase = ProcessorPhase::Accepted;
                        if let Some(args) = self.production.entry_args.as_ref() {
                            args.processor_route.store(core::ptr::null_mut(), Ordering::Release);
                            args.processor_nonce.store(0, Ordering::Release);
                        }
                        unsafe { self.send_checked_processor_reply(nt_handler) };
                    }
                    Err((error, run, terminal)) => {
                        let owner = self.processor_call.as_mut().expect("retained entered owner");
                        owner.run = Some(run);
                        owner.refused_terminal = Some(terminal);
                        owner.refused_terminal_error = Some(error);
                    }
                }
            }
            ProcessorPhase::Accepted => {
                unsafe { self.send_checked_processor_reply(nt_handler) };
            }
        }
    }

    /// A checked-out CALLS row stays owned until its move-only model is put back. This
    /// routine applies only before a table job exists and before any private Call.
    unsafe fn restore_unstarted_processor(
        processor_call: &mut Option<Box<ProcessorCallOwner>>,
    ) -> bool {
        let Some(owner) = processor_call.as_mut() else { return false; };
        let Some(deferred) = owner.deferred.take() else { return false; };
        match unsafe { restore_deferred_processor_query(owner.ticket, deferred) } {
            Ok(()) => { *processor_call = None; true }
            Err((_, deferred)) => {
                owner.deferred = Some(deferred);
                owner.phase = ProcessorPhase::RestorePending;
                false
            }
        }
    }

    unsafe fn finish_processor_no_effect(
        processor_call: &mut Option<Box<ProcessorCallOwner>>,
        nt_handler: &mut ExecNtHandler,
    ) -> bool {
        let Some(owner) = processor_call.as_mut() else { return false; };
        if owner.phase != ProcessorPhase::NoEffectPending { return false; }
        let Some(receipt) = owner.no_effect.take() else { return false; };
        if owner.call_marker_intent {
            let Some(job) = owner.job else {
                owner.no_effect = Some(receipt);
                return false;
            };
            if unsafe { demote_deferred_processor_before_call(owner.ticket, job, &receipt) }.is_err() {
                owner.no_effect = Some(receipt);
                return false;
            }
            owner.call_marker_intent = false;
        }
        let receipt = if let Some(route) = owner.route.take() {
            match nt_handler.thread_runtime.cancel_processor_route(owner.caller, route, receipt) {
                Ok(receipt) => receipt,
                Err((_, route, receipt)) => {
                    owner.route = Some(route);
                    owner.no_effect = Some(receipt);
                    return false;
                }
            }
        } else { receipt };
        let deferred = if let Some(ready) = owner.ready.take() {
            match ready.defer_no_effect(receipt) {
                Ok(deferred) => deferred,
                Err((_, ready, receipt)) => {
                    owner.ready = Some(ready);
                    owner.no_effect = Some(receipt);
                    return false;
                }
            }
        } else if let Some(deferred) = owner.deferred.take() {
            let _exact_no_effect = receipt;
            deferred
        } else {
            owner.no_effect = Some(receipt);
            return false;
        };
        owner.deferred = Some(deferred);
        owner.phase = ProcessorPhase::RestorePending;
        unsafe { Self::restore_unstarted_processor(processor_call) }
    }

    /// Reconcile only an already acknowledged send; this path never invokes the hosted Reply
    /// again. A shared-ingress Free query or parent settlement may finish on a later turn.
    unsafe fn settle_acknowledged_processor(&mut self, nt_handler: &mut ExecNtHandler) -> bool {
        let Some(owner) = self.processor_call.as_mut() else { return false; };
        let (Some(job), Some(result), Some(executor)) = (
            owner.job, owner.checked_result, self.production.executor,
        ) else { return false; };
        let hosted_cap = owner.hosted_reply.cap();
        if !owner.hosted_reply_acknowledged {
            if !matches!(unsafe { finish_acknowledged_deferred_processor_reply(
                owner.ticket, job) }, Ok(true))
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
        if !owner.deferred_finished {
            if unsafe { finish_deferred_processor_query(owner.ticket, job) }.is_err() {
                return false;
            }
            owner.deferred_finished = true;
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

    /// Submit the checked ULONG at most once. A failed send may have happened; later turns
    /// only inspect its acknowledgement and never replay the hosted Reply.
    unsafe fn send_checked_processor_reply(&mut self, nt_handler: &mut ExecNtHandler) {
        let Some(owner) = self.processor_call.as_mut() else { return; };
        if owner.phase != ProcessorPhase::Accepted { return; }
        if !owner.reply_attempted {
            let (Some(job), Some(result)) = (owner.job, owner.checked_result) else { return; };
            let ticket = owner.ticket;
            owner.reply_attempted = true;
            if unsafe { reply_deferred_processor(ticket, job, 1, [result as u64, 0, 0, 0]) }.is_ok() {
                if let Some(owner) = self.processor_call.as_mut() {
                    owner.hosted_reply_acknowledged = true;
                }
            }
        }
        let _ = unsafe { self.settle_acknowledged_processor(nt_handler) };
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
        owner.no_effect = Some(receipt);
        owner.phase = ProcessorPhase::NoEffectPending;
        unsafe { Self::finish_processor_no_effect(processor_call, nt_handler) }
    }

    /// Park the current hosted Call, then try one exact worker attempt. A worker shortage
    /// retains the parked caller in CALLS without fabricating a processor number.
    pub(crate) unsafe fn dispatch_processor_number(
        &mut self,
        nt_handler: &mut ExecNtHandler,
        caller: HostedThreadRuntime,
    ) -> ProcessorDispatch {
        let ticket = match unsafe { park_current_processor_number(caller) } {
            Ok(ticket) => ticket,
            Err(outcome) => return outcome,
        };
        crate::print_str(b"[executor-processor-route] stage=parked pi=");
        crate::print_u64(caller.pi as u64);
        crate::print_str(b" tid=");
        crate::print_u64(caller.tid);
        crate::print_str(b"\n");
        unsafe { self.drive_deferred_processor_number(nt_handler, ticket, true) };
        detached_receive()
    }

    /// One ready CALLS row may enter the separate passive worker. The row remains parked
    /// on an unavailable worker or unresolved physical placement.
    pub(crate) unsafe fn drive_deferred_processor_number(
        &mut self,
        nt_handler: &mut ExecNtHandler,
        ticket: ProcessorDeferredTicket,
        trace_initial: bool,
    ) -> bool {
        let mut attempted = false;
        if self.processor_call.is_some() {
            let _ = unsafe { self.settle_acknowledged_processor(nt_handler) };
        }
        if self.processor_call.is_some() || self.root.is_none() {
            return initial_preflight_block(b"worker-owned", ticket, trace_initial);
        }
        let Some(caller) = nt_handler.thread_runtime.executable_by_tid(ticket.caller.tid)
            .filter(|runtime| runtime.binding() == ticket.caller
                && runtime.mechanism.sched_context == ticket.placement.sched_context)
        else { return initial_preflight_block(b"caller-changed", ticket, trace_initial); };
        let Ok(core) = nt_handler.thread_runtime.known_physical_core(ticket.caller,
            ticket.placement.sched_context) else {
            return initial_preflight_block(b"physical-core", ticket, trace_initial);
        };
        let worker = &self.production;
        let Some(executor) = worker.executor else {
            return initial_preflight_block(b"worker-missing", ticket, trace_initial);
        };
        if self.table.state(executor) != Ok(ExecutorState::Idle)
            || nt_handler.thread_runtime.executable_by_tid(caller.tid).is_none_or(|published| {
                published.binding() != caller.binding()
                    || published.mechanism.sched_context != caller.mechanism.sched_context
            })
        {
            return initial_preflight_block(b"worker-not-idle", ticket, trace_initial);
        }
        let (Some(identity), Some(anchor), Some(tcb), Some(endpoint), Some(reply),
            Some(private_reply), Some(endpoint_claim), Some(entry_args)) = (
                worker.identity, worker.anchor, worker.tcb.as_ref(), worker.endpoint.as_ref(),
                worker.reply.as_ref(), worker.private_reply, worker.ingress_claim.as_ref(),
                worker.entry_args.as_ref(),
        ) else { return initial_preflight_block(b"worker-incomplete", ticket, trace_initial); };
        let (tcb, endpoint, reply) = (tcb.value(), endpoint.value(), reply.value());
        let Some(supervisor_cap) = self.production_supervisor.as_ref()
            .and_then(|supervisor| supervisor.fault_reply())
        else { return initial_preflight_block(b"supervisor-missing", ticket, trace_initial); };
        let Ok(mut fault_replies) = RootReplySlotTable::new(1)
        else { return initial_preflight_block(b"fault-reply-table", ticket, trace_initial); };
        let Ok(supervisor_reply) = fault_replies.insert_used(supervisor_cap)
        else { return initial_preflight_block(b"supervisor-reply", ticket, trace_initial); };
        let hosted_reply = ticket.reply;
        let hosted_cap = hosted_reply.cap();
        if unsafe { wait_reply_pool_ref().state(hosted_reply) } != Ok(RootReplySlotState::Used)
            || crate::spawn_hosts::query_component_reply_binding(caller.tcb, hosted_cap)
                != Ok(ReplyBindingObservation::BoundToTarget)
            || unsafe { sel4_rt::reply_binding::query_exact_offer(tcb, reply, endpoint) } != Ok(true)
        {
            return initial_preflight_block(b"reply-binding", ticket, trace_initial);
        }
        let Ok(claim) = self.locals.physical_claim_for(anchor, identity, executor)
        else { return initial_preflight_block(b"physical-claim", ticket, trace_initial); };
        let Some(binding) = (unsafe { ExecutorFaultBinding::from_native(
            executor, &claim, private_reply, supervisor_reply,
        ) }) else { return initial_preflight_block(b"fault-binding", ticket, trace_initial); };
        let Some(ingress) = (unsafe { HostedIngressClaim::after_checked_native_ingress(
            caller.pi, caller.process, caller.tid, caller.badge, caller.tcb,
            caller.mechanism.sched_context, hosted_reply,
        ) }) else { return initial_preflight_block(b"hosted-ingress", ticket, trace_initial); };
        let Ok(mut owner) = try_box(ProcessorCallOwner {
            phase: ProcessorPhase::CheckedOut,
            ticket, deferred: None, ready: None, call_marker_intent: false,
            run: None, job: None, hosted_reply, route: None, settlement: None,
            no_effect: None, refused_ingress: None, fault_binding: None, fault_replies,
            refused_terminal: None, refused_settlement: None,
            refused_terminal_error: None, private_result_exact: false,
            checked_result: None, reply_attempted: false,
            hosted_reply_acknowledged: false,
            placement_settled: false, deferred_finished: false, caller,
        }, b"processor-call-owner") else {
            return initial_preflight_block(b"owner-allocation", ticket, trace_initial);
        };
        owner.deferred = match unsafe { take_deferred_processor_query(ticket) } {
            Ok(deferred) => { attempted = true; Some(deferred) },
            Err(_) => return initial_preflight_block(b"deferred-checkout", ticket, trace_initial),
        };
        if trace_initial {
            crate::print_str(b"[executor-processor-route] stage=worker-attempt pi=");
            crate::print_u64(caller.pi as u64);
            crate::print_str(b" tid=");
            crate::print_u64(caller.tid);
            crate::print_str(b"\n");
        }
        self.processor_call = Some(owner);
        let token = self.root.take().expect("checked root token");
        let run = match self.table.resume(token, ExecutorResume::Unrouted) {
            Ok(run) => run,
            Err((_, token)) => {
                self.root = Some(token);
                let _ = unsafe { Self::restore_unstarted_processor(&mut self.processor_call) };
                return attempted;
            }
        };
        if run.executor() != executor {
            let owner = self.processor_call.as_mut().expect("owner");
            owner.run = Some(run);
            owner.phase = ProcessorPhase::RunUnbound;
            unsafe { self.reconcile_active_processor_number(nt_handler) };
            return attempted;
        }
        self.processor_call.as_mut().expect("owner").run = Some(run);
        self.processor_call.as_mut().expect("owner").phase = ProcessorPhase::RunUnbound;
        let run = self.processor_call.as_ref().and_then(|owner| owner.run.as_ref()).expect("run");
        if self.table.bind_fault(run, binding).is_err() {
            unsafe { self.reconcile_active_processor_number(nt_handler) };
            return attempted;
        }
        self.processor_call.as_mut().expect("owner").phase = ProcessorPhase::FaultBound;
        self.processor_call.as_mut().expect("owner").fault_binding = unsafe {
            ExecutorFaultBinding::from_native(executor, &claim, private_reply, supervisor_reply)
        };
        let run = self.processor_call.as_ref().and_then(|owner| owner.run.as_ref()).expect("run");
        let job = match unsafe { self.table.bind_live_job(run, wait_reply_pool_ref(),
            hosted_reply, endpoint_claim, ingress) } {
            Ok(job) => job,
            Err((_, ingress)) => {
                self.processor_call.as_mut().expect("owner").refused_ingress = Some(ingress);
                unsafe { self.reconcile_active_processor_number(nt_handler) };
                return attempted;
            }
        };
        self.processor_call.as_mut().expect("owner").job = Some(job);
        self.processor_call.as_mut().expect("owner").phase = ProcessorPhase::JobBoundNoCall;
        let deferred = self.processor_call.as_mut().expect("owner").deferred.take()
            .expect("checked-out exact CALLS owner");
        let ready = match deferred.redrive_once(caller.binding(), ticket.placement,
            unsafe { wait_reply_pool_ref() }, hosted_reply, ticket.admission_sequence,
            REPLY_MAIN_SLOT.load(Ordering::Relaxed), Some(job), Ok(core)) {
            Ok(ready) => ready,
            Err((_, deferred)) => {
                self.processor_call.as_mut().expect("owner").deferred = Some(deferred);
                let _ = unsafe { Self::abort_processor_before_call(
                    &mut self.table, &mut self.root, &mut self.processor_call,
                    endpoint_claim, nt_handler) };
                return attempted;
            }
        };
        self.processor_call.as_mut().expect("owner").ready = Some(ready);
        let route = match unsafe { nt_handler.thread_runtime.acquire_processor_route(caller, job) } {
            Ok(route) => route,
            Err(_) => {
                let _ = unsafe { Self::abort_processor_before_call(
                    &mut self.table, &mut self.root, &mut self.processor_call,
                    endpoint_claim, nt_handler) };
                return attempted;
            }
        };
        self.processor_call.as_mut().expect("owner").route = Some(route);
        if unsafe { mark_deferred_processor_call_entry_intent(ticket, job) }.is_err() {
            let _ = unsafe { Self::abort_processor_before_call(
                &mut self.table, &mut self.root, &mut self.processor_call,
                endpoint_claim, nt_handler) };
            return attempted;
        }
        self.processor_call.as_mut().expect("owner").call_marker_intent = true;
        let run = self.processor_call.as_ref().and_then(|owner| owner.run.as_ref()).expect("run");
        if self.table.mark_live_job_call_entered(run, job,
            unsafe { wait_reply_pool_ref() }, hosted_reply, endpoint_claim).is_err()
        {
            let _ = unsafe { Self::abort_processor_before_call(
                &mut self.table, &mut self.root, &mut self.processor_call,
                endpoint_claim, nt_handler) };
            return attempted;
        }
        if unsafe { mark_deferred_processor_call_entered(ticket, job) }.is_err() {
            // The table has recorded Call entry. No private syscall may occur without
            // confirmed matching CALLS ownership; retain both instead of replaying.
            self.processor_call.as_mut().expect("owner").phase = ProcessorPhase::Entered;
            crate::print_str(b"[executor-processor-route] FAIL stage=call-owner\n");
            return attempted;
        }
        self.processor_call.as_mut().expect("owner").call_marker_intent = false;
        self.processor_call.as_mut().expect("owner").phase = ProcessorPhase::Entered;
        let route_ptr = self.processor_call.as_mut().and_then(|owner| owner.route.as_mut())
            .expect("entered job retains placement") as *mut ProcessorReadRoute;
        entry_args.processor_route.store(route_ptr, Ordering::Release);
        entry_args.processor_nonce.store(job.nonce(), Ordering::Release);
        let (info, result, echoed) = private_call(endpoint, reply, job.nonce());
        let exact = info == 2 && result <= u32::MAX as u64 && echoed == job.nonce()
            && unsafe { sel4_rt::reply_binding::query_exact_offer(tcb, reply, endpoint) } == Ok(true);
        self.processor_call.as_mut().expect("owner").private_result_exact = exact;
        let terminal = if exact {
            unsafe { ExactPassiveReceiveProof::after_checked_query(executor, endpoint_claim, private_reply) }
                .and_then(|rearm| unsafe { LiveNormalTerminal::acknowledged(
                    job, result as u32, private_reply, rearm,
                ) })
        } else {
            unsafe { LiveNormalTerminal::uncertain(job, private_reply) }
        };
        let Some(terminal) = terminal else { return attempted; };
        let run = self.processor_call.as_mut().expect("owner").run.take().expect("run");
        let checked_result = match self.table.accept_live_terminal(run, terminal) {
            Ok((token, checked)) => { self.root = Some(token); checked }
            Err((error, run, terminal)) => {
                let owner = self.processor_call.as_mut().expect("owner");
                owner.run = Some(run);
                owner.refused_terminal = Some(terminal);
                owner.refused_terminal_error = Some(error);
                crate::print_str(b"[executor-processor-route] FAIL stage=private-terminal\n");
                return attempted;
            }
        };
        self.processor_call.as_mut().expect("owner").checked_result = Some(checked_result);
        self.processor_call.as_mut().expect("owner").phase = ProcessorPhase::Accepted;
        entry_args.processor_route.store(core::ptr::null_mut(), Ordering::Release);
        entry_args.processor_nonce.store(0, Ordering::Release);
        unsafe { self.send_checked_processor_reply(nt_handler) };
        return attempted;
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

fn private_reply_receive(args: &WorkerEntryArgs, label: u64, result: u32, nonce: u64) -> (u64, u64) {
    let info: u64;
    let word: u64;
    unsafe {
        core::arch::asm!(
            "syscall",
            in("rdx") SYS_NB_SEND_RECV as u64,
            inout("rdi") args.endpoint => _,
            inout("rsi") label => info,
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
        // Label 3 is a private no-value terminal. Root retains the exact job, loan and hosted
        // Reply; an unreadable or inconsistent core is never encoded as an ULONG for the guest.
        request = match unsafe { (&*route).result() } {
            Ok(core) => private_reply_receive(args, 2, core, nonce),
            Err(_) => private_reply_receive(args, 3, 0, nonce),
        };
    }
}
