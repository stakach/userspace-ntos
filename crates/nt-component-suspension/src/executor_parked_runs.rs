//! Root's parked runs: turns parked on a pool member that outlive the root turn that ran them
//! (#382 T2, G1).
//!
//! The executor table already owns each member's state and the single route-to-waiter view.
//! What it does not hold is what root itself keeps for a parked turn: the member's identities
//! and the turn's own context. This table holds exactly that, keyed by the turn's exact wait,
//! and is the only way a turn parks or resumes. An arrival is classified against it before
//! ordinary admission: a Call on a waited route either resumes exactly that member or, for any
//! other dispatch or a newer route on the lane, is refused while the parked run stays retained.

use alloc::vec::Vec;

use super::{
    ExecutorError, ExecutorHandle, ExecutorResume, ExecutorRun, ExecutorState, ExecutorTable,
    ExecutorWait, RunToken, TurnJobId, TurnParked,
};
use crate::{peer_registry::PeerRoute, LaneDispatchIdentity};

/// One parked turn as root retains it while its member waits.
#[derive(Debug)]
pub struct ParkedRun<C> {
    executor: ExecutorHandle,
    job: TurnJobId,
    wait: ExecutorWait,
    quarantined: bool,
    context: C,
}

impl<C> ParkedRun<C> {
    pub const fn executor(&self) -> ExecutorHandle {
        self.executor
    }

    pub const fn job(&self) -> TurnJobId {
        self.job
    }

    pub const fn wait(&self) -> ExecutorWait {
        self.wait
    }

    pub const fn quarantined(&self) -> bool {
        self.quarantined
    }

    pub const fn context(&self) -> &C {
        &self.context
    }

    pub fn into_context(self) -> C {
        self.context
    }
}

/// Why an arrival on a waited lane must not resume or be admitted.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ParkedRunRefusal {
    /// The route's parked run waits on another dispatch of that lane.
    WrongDispatch,
    /// The lane's parked run waits on a route this arrival's route replaced.
    RetiredRoute,
    /// The route's parked run is quarantined.
    Quarantined,
}

/// What root does with one Call arrival.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ParkedArrival {
    /// No parked run waits on this lane: ordinary admission.
    Admit,
    /// Resume exactly the run parked on this wait.
    Resume(ExecutorWait),
    /// Neither: the parked run stays retained and the arrival is not admitted.
    Refused(ParkedRunRefusal),
}

/// The parked runs root retains across its own turns.
#[derive(Debug)]
pub struct ParkedRuns<C> {
    runs: Vec<ParkedRun<C>>,
    high: usize,
}

impl<C> ParkedRuns<C> {
    pub const fn new() -> Self {
        Self {
            runs: Vec::new(),
            high: 0,
        }
    }

    pub fn len(&self) -> usize {
        self.runs.len()
    }

    pub fn is_empty(&self) -> bool {
        self.runs.is_empty()
    }

    /// The most runs ever parked at once.
    pub const fn high(&self) -> usize {
        self.high
    }

    pub fn get(&self, wait: ExecutorWait) -> Option<&ParkedRun<C>> {
        self.runs.iter().find(|run| run.wait == wait)
    }

    /// Park a running turn and retain `context` with it. Storage is reserved before the table
    /// changes, so a park the table accepts is always retained here. A refusal retains nothing
    /// here and returns the run, the park and the context.
    #[allow(clippy::type_complexity)]
    pub fn accept(
        &mut self,
        table: &mut ExecutorTable,
        run: ExecutorRun,
        parked: TurnParked,
        context: C,
    ) -> Result<RunToken, (ExecutorError, ExecutorRun, TurnParked, C)> {
        if self.runs.try_reserve(1).is_err() {
            return Err((ExecutorError::NoCapacity, run, parked, context));
        }
        let (executor, job, wait) = (run.executor(), parked.job(), parked.wait());
        match table.accept_turn_parked(run, parked) {
            Ok(token) => {
                self.runs.push(ParkedRun {
                    executor,
                    job,
                    wait,
                    quarantined: false,
                    context,
                });
                self.high = self.high.max(self.runs.len());
                Ok(token)
            }
            Err((error, run, parked)) => Err((error, run, parked, context)),
        }
    }

    /// Classify a Call on `route` for the lane's current `dispatch`. The table refuses a second
    /// waiter on a route, so at most one run matches.
    pub fn classify(&self, route: PeerRoute, dispatch: LaneDispatchIdentity) -> ParkedArrival {
        let lane = route.identity().lane;
        let Some(run) = self
            .runs
            .iter()
            .find(|run| run.wait.route().identity().lane == lane)
        else {
            return ParkedArrival::Admit;
        };
        if run.wait.route() != route {
            ParkedArrival::Refused(ParkedRunRefusal::RetiredRoute)
        } else if run.quarantined {
            ParkedArrival::Refused(ParkedRunRefusal::Quarantined)
        } else if run.wait.dispatch() != Some(dispatch) {
            ParkedArrival::Refused(ParkedRunRefusal::WrongDispatch)
        } else {
            ParkedArrival::Resume(run.wait)
        }
    }

    /// Resume exactly the run parked on `wait`, handing its retained context back with the run.
    /// A refusal returns the token and keeps the run parked and retained.
    #[allow(clippy::type_complexity)]
    pub fn resume(
        &mut self,
        table: &mut ExecutorTable,
        token: RunToken,
        wait: ExecutorWait,
    ) -> Result<(ExecutorRun, ParkedRun<C>), (ExecutorError, RunToken)> {
        let Some(index) = self.runs.iter().position(|run| run.wait == wait) else {
            return Err((ExecutorError::NotParked, token));
        };
        let run = &self.runs[index];
        if run.quarantined {
            return Err((ExecutorError::RunQuarantined, token));
        }
        // The table selects the route's waiter; only the retained member may be that waiter.
        if table.state(run.executor) != Ok(ExecutorState::Parked(wait)) {
            return Err((ExecutorError::StaleGeneration, token));
        }
        let resumed = table.resume(token, ExecutorResume::Routed(wait))?;
        Ok((resumed, self.runs.swap_remove(index)))
    }

    /// Follow a parked run to its provider job's refreshed witness, in the table and here.
    /// A refusal changes neither.
    pub fn advance(
        &mut self,
        table: &mut ExecutorTable,
        retired: ExecutorWait,
        current: ExecutorWait,
    ) -> Result<(), ExecutorError> {
        let run = self
            .runs
            .iter_mut()
            .find(|run| run.wait == retired)
            .ok_or(ExecutorError::NotParked)?;
        table.advance_wait(run.executor, retired, current)?;
        run.wait = current;
        Ok(())
    }

    /// Keep a run root cannot resume: it stays retained here and its member stays parked, so
    /// its route stays occupied, every arrival for it is refused, and nothing resumes it.
    pub fn quarantine(&mut self, wait: ExecutorWait) -> Result<(), ExecutorError> {
        let run = self
            .runs
            .iter_mut()
            .find(|run| run.wait == wait)
            .ok_or(ExecutorError::NotParked)?;
        run.quarantined = true;
        Ok(())
    }
}

impl<C> Default for ParkedRuns<C> {
    fn default() -> Self {
        Self::new()
    }
}
