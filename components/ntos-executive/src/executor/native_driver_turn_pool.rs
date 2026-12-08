//! The driver-turn executor pool (#382 step 1).
//!
//! Each member is a passive worker on a 256 KiB painted stack in its own
//! `DRIVER_TURN_EXECUTORS` cell, with a boxed executor-local block whose transient lane is that
//! cell's, and its own fault supervisor. Root proves each one with a private idle round trip,
//! then runs one real root-owned turn on it (#382 step 2a): the state census, a `TurnJobId`
//! bound to the member's supervisor binding, which reports the executor-local state the
//! member runs executive code with. Root accepts only the exact terminal and compares every
//! reported word with its own view. Turns are admitted through `ExecutorPool`'s reserve rule
//! once pumps yield `Parked` (step 2c).

use nt_component_suspension::{
    stack_high_water, ExactPassiveReceiveProof, ExecutorFaultBinding, ExecutorResume,
    ExecutorYield, RootReplySlotTable, RootTurn, TurnTerminal, STACK_PAINT,
};

use crate::executor::{local, ClientContext};

use super::{
    private_transport, NativeWorkerProbe, NativeWorkerRole, ProbeFailure, WorkerCell,
    WorkerEntryArgs,
};

/// Members started at boot. Two would satisfy the reserve rule only for one top-level turn and
/// its child; four is the design's provisional size until `[executor-pool]` receipts size it.
pub(super) const EXECUTORS: usize = 4;
const _: () = assert!(EXECUTORS <= nt_executive_layout::root::DRIVER_TURN_EXECUTOR_SLOTS);
const _: () = assert!(EXECUTORS >= nt_component_suspension::TOP_LEVEL_FREE_RESERVE);

/// Root's private idle request and the member's matching yield.
const IDLE_REQUEST_INFO: u64 = (0x384 << 12) | 1;
const IDLE_YIELD_INFO: u64 = 2;
/// Root's state-census turn request and the member's matching terminal.
const CENSUS_REQUEST_INFO: u64 = (0x384 << 12) | 3;
const CENSUS_YIELD_INFO: u64 = 4;

/// The census result word: what the member saw while running executive code.
mod census {
    /// Its block's IPC buffer is seeded (nonzero).
    pub(super) const IPC_SEEDED: u32 = 1 << 0;
    /// A message saved through that buffer was restored intact after a scribble.
    pub(super) const MESSAGE_RESTORED: u32 = 1 << 1;
    /// Root's AddDevice fence, as `parked_turn_snapshot` reported it on the member.
    pub(super) const ADD_DEVICE_FENCE: u32 = 1 << 2;
    /// Root's queued-callback fence, likewise.
    pub(super) const QUEUED_CALLBACK_FENCE: u32 = 1 << 3;
    /// The turn's client scratch window was installed and read back.
    pub(super) const SCRATCH_INSTALLED: u32 = 1 << 4;
    /// The turn's client process index, read back, occupies the bits from here.
    pub(super) const CLIENT_SHIFT: u32 = 8;
    /// A process index that does not fit is not echoed.
    pub(super) const CLIENT_LIMIT: u64 = 1 << (32 - CLIENT_SHIFT);
    /// The IPC buffer word the census saves and scribbles: a message register above four.
    pub(super) const PROBE_WORD: usize = 6;
}

/// Fill a freshly mapped pool stack with [`STACK_PAINT`] before its executor first runs.
///
/// # Safety
/// `stack` must be mapped writable in the root VSpace and not yet in use by any thread.
pub(super) unsafe fn paint_stack(stack: nt_executive_layout::Region) {
    let words = (stack.len / 8) as usize;
    let base = stack.base as *mut u64;
    for index in 0..words {
        unsafe { base.add(index).write_volatile(STACK_PAINT) };
    }
}

/// Bytes of a pool stack ever used. The stack stays mapped in root for its executor's life.
unsafe fn high_water(stack: nt_executive_layout::Region) -> usize {
    let words = unsafe {
        core::slice::from_raw_parts(stack.base as *const u64, (stack.len / 8) as usize)
    };
    stack_high_water(words)
}

impl NativeWorkerProbe {
    /// Build every member's owner, then start and prove each in turn. A failure leaves every
    /// owner and resource it reached retained; started members stay idle and admitted.
    ///
    /// # Safety
    /// Root is the sole accessor of this published owner and holds the run token.
    pub(crate) unsafe fn start_driver_turn_pool(&mut self) -> Result<(), ProbeFailure> {
        if !self.driver_turns.is_empty() {
            return Err(ProbeFailure::at(b"driver-turn-pool-started", u64::MAX));
        }
        for index in 0..EXECUTORS {
            let slot = nt_executive_layout::root::driver_turn_executor_slot(index)
                .ok_or(ProbeFailure::at(b"driver-turn-slot", index as u64))?;
            let cell = WorkerCell {
                stack: slot.stack,
                ipc: slot.ipc,
                transient: Some(slot.transient),
                supervisor: Some(slot.supervisor),
            };
            // Capacity was reserved with the probe, so this push never moves a member.
            self.driver_turns.push(super::NativePassiveWorker::try_new(cell)?);
        }
        for index in 0..EXECUTORS {
            unsafe { self.start_one(NativeWorkerRole::DriverTurn(index as u8))? };
            let executor = self.driver_turns[index]
                .executor
                .ok_or(ProbeFailure::at(b"driver-turn-executor", index as u64))?;
            self.driver_turn_pool
                .try_add(&self.table, executor)
                .map_err(|_| ProbeFailure::at(b"driver-turn-pool-add", index as u64))?;
            unsafe { self.prove_idle_round_trip(index)? };
            unsafe { self.run_state_census(index)? };
        }
        Ok(())
    }

    /// Run the state-census turn on exactly this member. The turn is bound to the member's
    /// supervisor before the Call, so a fault ends it with the supervisor's terminal rather
    /// than leaving root blocked. Only the exact terminal, with every reported word equal to
    /// root's own view, returns the run token; anything else quarantines and keeps the run.
    unsafe fn run_state_census(&mut self, index: usize) -> Result<(), ProbeFailure> {
        let at = |stage| ProbeFailure::at(stage, index as u64);
        let worker = &self.driver_turns[index];
        let executor = worker.executor.ok_or(at(b"census-executor"))?;
        let identity = worker.identity.ok_or(at(b"census-identity"))?;
        let anchor = worker.anchor.ok_or(at(b"census-anchor"))?;
        let tcb = worker.tcb.as_ref().ok_or(at(b"census-tcb"))?.value();
        let endpoint = worker.endpoint.as_ref().ok_or(at(b"census-endpoint"))?.value();
        let reply = worker.reply.as_ref().ok_or(at(b"census-reply"))?.value();
        let private_reply = worker.private_reply.ok_or(at(b"census-private-reply"))?;
        let supervisor_cap = worker.supervisor.as_ref()
            .and_then(|supervisor| supervisor.fault_reply())
            .ok_or(at(b"census-supervisor"))?;
        // The binding names the supervisor's Reply in a table the member's owner retains for
        // as long as the binding can be reported.
        let mut fault_replies = RootReplySlotTable::new(1).map_err(|_| at(b"census-fault-table"))?;
        let supervisor_reply = fault_replies.insert_used(supervisor_cap)
            .map_err(|_| at(b"census-supervisor-reply"))?;
        self.driver_turns[index].turn_fault_replies = Some(fault_replies);
        let claim = self.locals.physical_claim_for(anchor, identity, executor)
            .map_err(|_| at(b"census-physical-claim"))?;
        let binding = unsafe {
            ExecutorFaultBinding::from_native(executor, &claim, private_reply, supervisor_reply)
        }
        .ok_or(at(b"census-fault-binding"))?;
        // The turn's client: root's own, as the member must install for any turn it runs.
        let client = ClientContext {
            pi: local().client_pi.load(core::sync::atomic::Ordering::Relaxed),
            scratch_base: local().scratch_base.load(core::sync::atomic::Ordering::Relaxed),
        };
        let fences = crate::service_sec_image::parked_turn_snapshot();

        let token = self.root.take().ok_or(at(b"census-root-token"))?;
        let run = match self.table.resume(token, ExecutorResume::UnroutedTo(executor)) {
            Ok(run) => run,
            Err((_, token)) => {
                self.root = Some(token);
                return Err(at(b"census-resume"));
            }
        };
        if self.table.bind_fault(&run, binding).is_err() {
            return self.retain_census_run(run, at(b"census-bind-fault"));
        }
        let Some(endpoint_claim) = self.driver_turns[index].ingress_claim.as_ref() else {
            return self.retain_census_run(run, at(b"census-endpoint-claim"));
        };
        let job = match self.table.bind_turn_job(&run, endpoint_claim, RootTurn::StateCensus) {
            Ok(job) => job,
            Err(_) => return self.retain_census_run(run, at(b"census-bind-turn")),
        };
        if self.table.mark_turn_call_entered(&run, job, endpoint_claim).is_err() {
            return self.retain_census_run(run, at(b"census-call-entry"));
        }
        let returned = private_transport::call_turn(
            endpoint, reply, CENSUS_REQUEST_INFO, job.nonce(), [client.pi, client.scratch_base],
        );
        let (info, result, echoed) = returned;
        let exact = private_transport::checked_reoffer(
            info, result, echoed, CENSUS_YIELD_INFO, job.nonce(), tcb, reply, endpoint,
        );
        let Some(endpoint_claim) = self.driver_turns[index].ingress_claim.as_ref() else {
            return self.retain_census_run(run, at(b"census-endpoint-claim"));
        };
        let terminal = if exact {
            unsafe { ExactPassiveReceiveProof::after_checked_query(executor, endpoint_claim, private_reply) }
                .and_then(|rearm| unsafe {
                    TurnTerminal::acknowledged(job, result, private_reply, rearm)
                })
        } else {
            unsafe { TurnTerminal::uncertain(job, private_reply) }
        };
        let Some(terminal) = terminal else {
            return self.retain_census_run(run, ProbeFailure::at(b"census-terminal", info));
        };
        let result = match self.table.accept_turn_terminal(run, terminal) {
            Ok((token, result)) => {
                self.root = Some(token);
                result
            }
            Err((_, run, _terminal)) => {
                return self.retain_census_run(run, ProbeFailure::at(b"census-terminal", info));
            }
        };
        let mut expected = census::IPC_SEEDED | census::MESSAGE_RESTORED | census::SCRATCH_INSTALLED;
        if fences.add_device_exclusive { expected |= census::ADD_DEVICE_FENCE; }
        if fences.queued_callback_exclusive { expected |= census::QUEUED_CALLBACK_FENCE; }
        if client.pi < census::CLIENT_LIMIT {
            expected |= (client.pi as u32) << census::CLIENT_SHIFT;
        }
        crate::print_str(b"[executor-turn] slot/turn/result/expected=");
        crate::print_u64(index as u64);
        crate::print_str(b"/census/");
        crate::print_hex_u64(result);
        crate::print_str(b"/");
        crate::print_hex_u64(u64::from(expected));
        crate::print_str(b"\n");
        unsafe { self.report_stack_high_water(index) };
        if result != u64::from(expected) {
            return Err(ProbeFailure::at(b"census-mismatch", result));
        }
        Ok(())
    }

    /// A census turn that could not end exactly keeps its run: it holds the run token, so no
    /// other executor runs until root reconciles it, and it is never yielded or retried.
    fn retain_census_run(
        &mut self,
        run: nt_component_suspension::ExecutorRun,
        failure: ProbeFailure,
    ) -> Result<(), ProbeFailure> {
        self.retained_driver_turn_run = Some(run);
        Err(failure)
    }

    /// Lend the run token to exactly this member for one private request it answers with an
    /// idle yield. An inexact or uncertain answer keeps the run with the member: it is never
    /// yielded or retried.
    unsafe fn prove_idle_round_trip(&mut self, index: usize) -> Result<(), ProbeFailure> {
        let worker = &self.driver_turns[index];
        let at = |stage| ProbeFailure::at(stage, index as u64);
        let executor = worker.executor.ok_or(at(b"idle-executor"))?;
        let tcb = worker.tcb.as_ref().ok_or(at(b"idle-tcb"))?.value();
        let endpoint = worker.endpoint.as_ref().ok_or(at(b"idle-endpoint"))?.value();
        let reply = worker.reply.as_ref().ok_or(at(b"idle-reply"))?.value();
        let token = self.root.take().ok_or(at(b"idle-root-token"))?;
        let run = match self.table.resume(token, ExecutorResume::UnroutedTo(executor)) {
            Ok(run) => run,
            Err((_, token)) => {
                self.root = Some(token);
                return Err(at(b"idle-resume"));
            }
        };
        // The nonce names this member's incarnation and is echoed by its yield.
        let nonce = (executor.generation() << 8) | index as u64 | 0x3840_0000_0000;
        let (info, result, echoed) =
            private_transport::call(endpoint, reply, IDLE_REQUEST_INFO, nonce);
        let exact = private_transport::checked_reoffer(
            info, result, echoed, IDLE_YIELD_INFO, nonce, tcb, reply, endpoint,
        );
        if !exact {
            self.retained_driver_turn_run = Some(run);
            return Err(ProbeFailure::at(b"idle-yield-uncertain", info));
        }
        match self.table.accept_yield(run, ExecutorYield::Idle) {
            Ok(token) => self.root = Some(token),
            Err((_, run)) => {
                self.retained_driver_turn_run = Some(run);
                return Err(at(b"idle-yield-refused"));
            }
        }
        unsafe { self.report_driver_turn_yield(index) };
        Ok(())
    }

    /// `[executor-stack] slot/high-water` and `[executor-pool] parked/high/nested-depth`.
    unsafe fn report_driver_turn_yield(&mut self, index: usize) {
        unsafe { self.report_stack_high_water(index) };
        let receipt = self.driver_turn_pool.receipt(&self.table);
        crate::print_str(b"[executor-pool] parked/high/nested-depth=");
        crate::print_u64(receipt.parked as u64);
        crate::print_str(b"/");
        crate::print_u64(receipt.high as u64);
        crate::print_str(b"/");
        crate::print_u64(receipt.nested_depth as u64);
        crate::print_str(b"\n");
    }

    /// `[executor-stack] slot/high-water` after a member's turn ends: on the slot's first
    /// receipt and whenever its high-water rises, so a deeper turn is never hidden.
    ///
    /// # Safety
    /// The member is idle: root holds the run token, so its stack is not being written.
    pub(super) unsafe fn report_stack_high_water(&mut self, index: usize) {
        let worker = &mut self.driver_turns[index];
        let used = unsafe { high_water(worker.slot.stack) };
        let Some(used) = worker.stack_report.observe(used) else { return };
        crate::print_str(b"[executor-stack] slot/high-water=");
        crate::print_u64(index as u64);
        crate::print_str(b"/");
        crate::print_u64(used as u64);
        crate::print_str(b"\n");
    }
}

/// A member answers each exact idle request with an idle yield, each census turn with its
/// census and each CONNECT turn with its terminal after any parks, then rearms its receive. Any other request is a protocol violation.
pub(super) fn worker_loop(args: &WorkerEntryArgs) -> ! {
    let (mut info, mut nonce, mut words) = private_transport::receive_turn(args.endpoint, args.reply);
    loop {
        let (label, result) = match info {
            IDLE_REQUEST_INFO => (IDLE_YIELD_INFO, 0),
            CENSUS_REQUEST_INFO => (CENSUS_YIELD_INFO, unsafe {
                state_census(ClientContext { pi: words[0], scratch_base: words[1] })
            }),
            super::connect_turn::CONNECT_REQUEST_INFO => {
                unsafe { super::connect_turn::run_member_connect_turn(args, nonce) };
                (super::connect_turn::CONNECT_DONE_INFO, 0)
            }
            _ => unsafe { core::arch::asm!("ud2", options(noreturn)) },
        };
        (info, nonce, words) = private_transport::reply_receive_turn(
            args.endpoint, args.reply, label, result, nonce,
        );
    }
}

/// The census, run on the member with root blocked in its Call: install the turn's client,
/// save and scribble a message through the block's IPC buffer, and read root's fences.
unsafe fn state_census(client: ClientContext) -> u32 {
    use core::sync::atomic::Ordering;
    let local = local();
    local.client_pi.store(client.pi, Ordering::Relaxed);
    local.scratch_base.store(client.scratch_base, Ordering::Relaxed);
    let mut result = 0;
    let base = local.ipc_buffer.load(Ordering::Relaxed) as *mut u64;
    if !base.is_null() {
        result |= census::IPC_SEEDED;
        let word = unsafe { base.add(census::PROBE_WORD) };
        let before = unsafe { word.read_volatile() };
        {
            let _saved = unsafe { crate::ipc_message::SavedMessageBuffer::capture() };
            unsafe { word.write_volatile(!before) };
        }
        if unsafe { word.read_volatile() } == before {
            result |= census::MESSAGE_RESTORED;
        }
    }
    let fences = crate::service_sec_image::parked_turn_snapshot();
    if fences.add_device_exclusive { result |= census::ADD_DEVICE_FENCE; }
    if fences.queued_callback_exclusive { result |= census::QUEUED_CALLBACK_FENCE; }
    if local.scratch_base.load(Ordering::Relaxed) == client.scratch_base {
        result |= census::SCRATCH_INSTALLED;
    }
    let pi = local.client_pi.load(Ordering::Relaxed);
    if pi < census::CLIENT_LIMIT {
        result |= (pi as u32) << census::CLIENT_SHIFT;
    }
    result
}
