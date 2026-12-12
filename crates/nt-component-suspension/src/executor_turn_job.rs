//! Root-owned turns: work root itself sends to one driver-turn pool member.
//!
//! A turn is the sibling of a hosted live job. It shares the job nonce sequence, the supervisor
//! fault binding and the exact private-Call checks, but no hosted caller or hosted Reply exists:
//! an exact terminal returns the worker straight to Idle. A slot never holds both kinds of job.

use super::{
    ExactPassiveReceiveProof, ExecutorError, ExecutorResume, ExecutorRun, ExecutorState,
    ExecutorTable, ExecutorWait, RunToken, WorkerEndpointIdentity,
};
use crate::{
    executor_local::PhysicalWorkerEndpointClaim, root_reply_replacement::RootReplyIdentity,
};

/// The exact turn root sends to a pool member.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RootTurn {
    /// Ask the member to report the executor-local state it runs with: its IPC buffer, its
    /// turn client and root's parked-turn fences (#382 step 2a).
    StateCensus,
    /// Run the recorded CONNECT pump step: the member parks at its provider's receive and
    /// root performs each arrival for it (#382 step 2c).
    ConnectPump,
    /// Run one queued callback's provider step: resume its recorded child step or retry its
    /// restore. Root keeps the queue row; the member parks like CONNECT (#382 T3).
    QueuedCallback,
    /// Run one AddDevice provider step while root retains the batch, leases and rollback.
    AddDevice,
}

/// Table-issued identity for one root-owned private Call. Its nonce comes from the same
/// nonwrapping sequence as `LiveJobId`, so no turn ever aliases a live job or an earlier turn.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TurnJobId {
    table: u64,
    sequence: u64,
    turn: RootTurn,
}

impl TurnJobId {
    pub const fn nonce(self) -> u64 {
        self.sequence
    }

    pub const fn turn(self) -> RootTurn {
        self.turn
    }
}

pub(super) struct TurnJobRecord {
    id: TurnJobId,
    endpoint: WorkerEndpointIdentity,
    call_entered: bool,
    /// The arrival the turn last parked on. A resume that never entered its private Call goes
    /// back to waiting on it: the arrival is still retained, so the turn is never Idle.
    parked_at: Option<ExecutorWait>,
}

impl TurnJobRecord {
    /// Follow the turn's park to its provider job's refreshed witness.
    pub(super) fn advance_park(&mut self, current: ExecutorWait) {
        if self.parked_at.is_some() {
            self.parked_at = Some(current);
        }
    }
}

/// The checked result of one root turn's private Call, or an uncertain native result.
#[must_use = "settle this terminal against the exact bound turn"]
#[derive(Debug)]
pub struct TurnTerminal {
    job: TurnJobId,
    result: Option<u64>,
    private_reply: RootReplyIdentity,
    rearm: Option<ExactPassiveReceiveProof>,
}

impl TurnTerminal {
    /// # Safety
    /// Root must have received the complete checked result on `private_reply`, and the supplied
    /// rearm proof must come from a checked query after that same atomic ReplyRecv.
    pub unsafe fn acknowledged(
        job: TurnJobId,
        result: u64,
        private_reply: RootReplyIdentity,
        rearm: ExactPassiveReceiveProof,
    ) -> Option<Self> {
        (private_reply.cap() != 0).then_some(Self {
            job,
            result: Some(result),
            private_reply,
            rearm: Some(rearm),
        })
    }

    /// # Safety
    /// Native effects or ReplyRecv state must be indeterminate. The caller must retain the
    /// original turn, worker, and private Replies without replay or reuse.
    pub unsafe fn uncertain(job: TurnJobId, private_reply: RootReplyIdentity) -> Option<Self> {
        (private_reply.cap() != 0).then_some(Self {
            job,
            result: None,
            private_reply,
            rearm: None,
        })
    }
}

/// The attestation that no START batch drive is in progress on the yielding executor. A turn
/// parks only with it, so no drive guard can outlive the turn's run (#382 step 2c). It is
/// neither `Clone` nor `Copy`: each park consumes the attestation taken for it.
///
/// Outside this crate it is built only by attesting:
///
/// ```compile_fail
/// let _ = nt_component_suspension::NoBatchDrive { _attested: () };
/// ```
///
/// One attestation cannot serve two parks:
///
/// ```compile_fail
/// fn twice(
///     once: nt_component_suspension::NoBatchDrive,
/// ) -> (nt_component_suspension::NoBatchDrive, nt_component_suspension::NoBatchDrive) {
///     (once, once)
/// }
/// ```
///
/// And no park is built without one:
///
/// ```compile_fail
/// # use nt_component_suspension::*;
/// fn park(job: TurnJobId, wait: ExecutorWait, reply: RootReplyIdentity,
///     rearm: ExactPassiveReceiveProof) -> Option<TurnParked> {
///     unsafe { TurnParked::acknowledged(job, wait, reply, rearm) }
/// }
/// ```
#[derive(Debug, Eq, PartialEq)]
pub struct NoBatchDrive {
    _attested: (),
}

impl NoBatchDrive {
    /// # Safety
    /// The caller must have observed, on the executor that is about to park, that no START batch
    /// drive guard is live.
    pub unsafe fn attest() -> Self {
        Self { _attested: () }
    }
}

/// A root turn's checked park: the member reached its provider's receive and waits for the
/// exact arrival on `wait`.
#[must_use = "settle this park against the exact bound turn"]
#[derive(Debug)]
pub struct TurnParked {
    job: TurnJobId,
    wait: ExecutorWait,
    private_reply: RootReplyIdentity,
    rearm: ExactPassiveReceiveProof,
    _no_batch_drive: NoBatchDrive,
}

impl TurnParked {
    /// The control for the compile-fail cases on [`NoBatchDrive`]:
    ///
    /// ```
    /// # use nt_component_suspension::*;
    /// fn park(job: TurnJobId, wait: ExecutorWait, reply: RootReplyIdentity,
    ///     rearm: ExactPassiveReceiveProof) -> Option<TurnParked> {
    ///     unsafe { TurnParked::acknowledged(job, wait, reply, rearm, NoBatchDrive::attest()) }
    /// }
    /// ```
    ///
    /// # Safety
    /// Root must have received the complete checked park on `private_reply`, and the rearm proof
    /// must come from a checked query after that same atomic ReplyRecv.
    pub unsafe fn acknowledged(
        job: TurnJobId,
        wait: ExecutorWait,
        private_reply: RootReplyIdentity,
        rearm: ExactPassiveReceiveProof,
        no_batch_drive: NoBatchDrive,
    ) -> Option<Self> {
        (private_reply.cap() != 0).then_some(Self {
            job,
            wait,
            private_reply,
            rearm,
            _no_batch_drive: no_batch_drive,
        })
    }

    /// The turn that parked.
    pub const fn job(&self) -> TurnJobId {
        self.job
    }

    /// The exact arrival it waits for.
    pub const fn wait(&self) -> ExecutorWait {
        self.wait
    }
}

impl ExecutorTable {
    /// The exact root turn still retained by this executor, including after a fault or quarantine.
    pub fn turn_job(
        &self,
        executor: super::ExecutorHandle,
    ) -> Result<Option<TurnJobId>, ExecutorError> {
        self.state(executor)?;
        Ok(self.slots[executor.index as usize]
            .turn
            .as_ref()
            .map(|turn| turn.id))
    }

    /// Record a root-owned turn against the running worker before root Calls its private
    /// endpoint. The supervisor binding must already exist so a fault of the turn is settleable,
    /// and the endpoint must belong to the bound physical worker. A refusal records nothing and
    /// consumes no nonce; the run, its fault binding and the endpoint claim stay with root.
    pub fn bind_turn_job(
        &mut self,
        run: &ExecutorRun,
        endpoint: &PhysicalWorkerEndpointClaim,
        turn: RootTurn,
    ) -> Result<TurnJobId, ExecutorError> {
        if run.token.table != self.id {
            return Err(ExecutorError::WrongTable);
        }
        if self.state(run.executor) != Ok(ExecutorState::Running) {
            return Err(ExecutorError::FaultBindingState);
        }
        let slot = &self.slots[run.executor.index as usize];
        if slot.live.is_some() || slot.turn.is_some() {
            return Err(ExecutorError::LiveJobOutstanding);
        }
        let Some(fault) = slot.fault.as_ref() else {
            return Err(ExecutorError::FaultBindingState);
        };
        let endpoint = WorkerEndpointIdentity::from_claim(endpoint);
        if endpoint.tcb != fault.binding.tcb || endpoint.target_cap != fault.binding.target_cap {
            return Err(ExecutorError::LiveJobIdentityMismatch);
        }
        let Some(next) = self.next_job_sequence.checked_add(1) else {
            return Err(ExecutorError::IdentityExhausted);
        };
        let id = TurnJobId {
            table: self.id,
            sequence: self.next_job_sequence,
            turn,
        };
        self.next_job_sequence = next;
        self.slots[run.executor.index as usize].turn = Some(TurnJobRecord {
            id,
            endpoint,
            call_entered: false,
            parked_at: None,
        });
        Ok(id)
    }

    /// Record private Call entry before invoking the kernel. A later no-effect abort is then
    /// forbidden even if the syscall returns an uncertain result. A refusal changes nothing.
    pub fn mark_turn_call_entered(
        &mut self,
        run: &ExecutorRun,
        job: TurnJobId,
        endpoint: &PhysicalWorkerEndpointClaim,
    ) -> Result<(), ExecutorError> {
        if run.token.table != self.id {
            return Err(ExecutorError::WrongTable);
        }
        if self.state(run.executor) != Ok(ExecutorState::Running) {
            return Err(ExecutorError::FaultBindingState);
        }
        let turn = self.slots[run.executor.index as usize]
            .turn
            .as_mut()
            .ok_or(ExecutorError::LiveJobIdentityMismatch)?;
        if turn.id != job
            || turn.endpoint != WorkerEndpointIdentity::from_claim(endpoint)
            || turn.call_entered
        {
            return Err(ExecutorError::LiveJobIdentityMismatch);
        }
        turn.call_entered = true;
        Ok(())
    }

    /// Undo a bound turn and its fault binding before the private Call entered the kernel,
    /// returning the run token with the worker Idle. A refusal leaves the run and turn intact.
    ///
    /// # Safety
    /// The native caller must prove that it has not invoked the private endpoint for this turn.
    /// Once Call is entered or its effect is uncertain, the turn, run and Replies stay retained
    /// until a checked terminal or exact physical retirement. This method must never be used to
    /// retry an uncertain Call.
    pub unsafe fn abort_turn_job_before_native(
        &mut self,
        run: ExecutorRun,
        job: TurnJobId,
        endpoint: &PhysicalWorkerEndpointClaim,
    ) -> Result<RunToken, (ExecutorError, ExecutorRun)> {
        if run.token.table != self.id {
            return Err((ExecutorError::WrongTable, run));
        }
        if self.state(run.executor) != Ok(ExecutorState::Running) {
            return Err((ExecutorError::FaultBindingState, run));
        }
        let slot = &mut self.slots[run.executor.index as usize];
        let Some(turn) = slot.turn.as_ref() else {
            return Err((ExecutorError::LiveJobIdentityMismatch, run));
        };
        if turn.id != job
            || turn.endpoint != WorkerEndpointIdentity::from_claim(endpoint)
            || slot.fault.is_none()
        {
            return Err((ExecutorError::LiveJobIdentityMismatch, run));
        }
        if turn.call_entered {
            return Err((ExecutorError::LiveJobOutstanding, run));
        }
        slot.fault = None;
        slot.state = match turn.parked_at {
            Some(wait) => ExecutorState::Parked(wait),
            None => {
                slot.turn = None;
                ExecutorState::Idle
            }
        };
        Ok(run.token)
    }

    /// Accept a turn result only after its exact private Reply and next receive are checked.
    /// With no hosted Reply to settle, an exact terminal clears the turn and fault binding and
    /// leaves the worker Idle. A mismatch or uncertain effect quarantines the worker, retains the
    /// turn, and returns the run and terminal for native reconciliation.
    /// Accept a turn's park only after its exact private Reply and next receive are checked. The
    /// turn and its job stay bound while it waits; its fault binding ends with this Call, and
    /// the next resume binds and enters a fresh one. A second waiter on the route, or a turn
    /// resumed because its route retired, is refused with no state change. A mismatch or an
    /// unentered Call quarantines the worker and retains the turn.
    pub fn accept_turn_parked(
        &mut self,
        run: ExecutorRun,
        parked: TurnParked,
    ) -> Result<RunToken, (ExecutorError, ExecutorRun, TurnParked)> {
        if run.token.table != self.id {
            return Err((ExecutorError::WrongTable, run, parked));
        }
        if self.state(run.executor) != Ok(ExecutorState::Running) {
            return Err((ExecutorError::FaultBindingState, run, parked));
        }
        // Nothing more can arrive on a retired route: that turn must end.
        if matches!(run.cause, ExecutorResume::RouteRetired(_)) {
            return Err((ExecutorError::NotParked, run, parked));
        }
        if self.waiter(parked.wait.route()).is_some() {
            return Err((ExecutorError::RouteOccupied, run, parked));
        }
        let slot = &mut self.slots[run.executor.index as usize];
        let call_entered = slot.turn.as_ref().is_some_and(|turn| turn.call_entered);
        let exact = slot
            .turn
            .as_ref()
            .zip(slot.fault.as_ref())
            .is_some_and(|(turn, fault)| {
                parked.job == turn.id
                    && turn.call_entered
                    && parked.private_reply == fault.binding.root_reply
                    && parked.rearm.reply == fault.binding.root_reply
                    && parked.rearm.executor == run.executor
                    && parked.rearm.endpoint == turn.endpoint
            });
        if !exact {
            slot.state = ExecutorState::Quarantined;
            let error = if call_entered {
                ExecutorError::LiveJobIdentityMismatch
            } else {
                ExecutorError::LiveTerminalUncertain
            };
            return Err((error, run, parked));
        }
        let turn = slot.turn.as_mut().expect("checked exact turn");
        turn.call_entered = false;
        turn.parked_at = Some(parked.wait);
        slot.fault = None;
        slot.state = ExecutorState::Parked(parked.wait);
        Ok(run.token)
    }

    pub fn accept_turn_terminal(
        &mut self,
        run: ExecutorRun,
        terminal: TurnTerminal,
    ) -> Result<(RunToken, u64), (ExecutorError, ExecutorRun, TurnTerminal)> {
        if run.token.table != self.id {
            return Err((ExecutorError::WrongTable, run, terminal));
        }
        if self.state(run.executor) != Ok(ExecutorState::Running) {
            return Err((ExecutorError::FaultBindingState, run, terminal));
        }
        let slot = &mut self.slots[run.executor.index as usize];
        let call_entered = slot.turn.as_ref().is_some_and(|turn| turn.call_entered);
        let exact = slot
            .turn
            .as_ref()
            .zip(slot.fault.as_ref())
            .zip(terminal.rearm.as_ref())
            .is_some_and(|((turn, fault), proof)| {
                terminal.job == turn.id
                    && turn.call_entered
                    && terminal.private_reply == fault.binding.root_reply
                    && proof.reply == fault.binding.root_reply
                    && proof.executor == run.executor
                    && proof.endpoint == turn.endpoint
            });
        let Some(result) = terminal.result.filter(|_| exact) else {
            slot.state = ExecutorState::Quarantined;
            let error = if !call_entered || terminal.result.is_none() || terminal.rearm.is_none() {
                ExecutorError::LiveTerminalUncertain
            } else {
                ExecutorError::LiveJobIdentityMismatch
            };
            return Err((error, run, terminal));
        };
        slot.turn = None;
        slot.fault = None;
        slot.state = ExecutorState::Idle;
        Ok((run.token, result))
    }
}
