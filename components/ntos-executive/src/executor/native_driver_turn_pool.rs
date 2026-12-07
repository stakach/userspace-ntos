//! The driver-turn executor pool (#382 step 1).
//!
//! Each member is a passive worker on a 256 KiB painted stack in its own
//! `DRIVER_TURN_EXECUTORS` cell, with a boxed executor-local block whose transient lane is that
//! cell's. Members only ever yield `Idle` in this step: root proves each one with a single
//! private round trip and reports its stack high-water and the pool's occupancy. Turns are
//! admitted through `ExecutorPool`'s reserve rule once pumps yield `Parked` (step 2).

use nt_component_suspension::{stack_high_water, ExecutorResume, ExecutorYield, STACK_PAINT};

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
        }
        Ok(())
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
        let stack = worker.slot.stack;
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
        unsafe { self.report_driver_turn_yield(index, stack) };
        Ok(())
    }

    /// `[executor-stack] slot/high-water` and `[executor-pool] parked/high/nested-depth`.
    unsafe fn report_driver_turn_yield(&self, index: usize, stack: nt_executive_layout::Region) {
        crate::print_str(b"[executor-stack] slot/high-water=");
        crate::print_u64(index as u64);
        crate::print_str(b"/");
        crate::print_u64(unsafe { high_water(stack) } as u64);
        crate::print_str(b"\n");
        let receipt = self.driver_turn_pool.receipt(&self.table);
        crate::print_str(b"[executor-pool] parked/high/nested-depth=");
        crate::print_u64(receipt.parked as u64);
        crate::print_str(b"/");
        crate::print_u64(receipt.high as u64);
        crate::print_str(b"/");
        crate::print_u64(receipt.nested_depth as u64);
        crate::print_str(b"\n");
    }
}

/// A member answers each exact idle request with an idle yield and rearms its receive. Any
/// other request is a protocol violation.
pub(super) fn worker_loop(args: &WorkerEntryArgs) -> ! {
    let mut request = private_transport::receive(args.endpoint, args.reply);
    loop {
        if request.0 != IDLE_REQUEST_INFO {
            unsafe { core::arch::asm!("ud2", options(noreturn)) }
        }
        request =
            private_transport::reply_receive(args.endpoint, args.reply, IDLE_YIELD_INFO, 0, request.1);
    }
}
