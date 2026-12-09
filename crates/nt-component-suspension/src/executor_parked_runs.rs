//! Root's parked runs: turns parked on a pool member while root serves their parks (#382 T2).
//!
//! The executor table already owns each member's state and the single route-to-waiter view.
//! What it does not hold is what root itself keeps for a parked turn: the member's identities
//! and the turn's own context. This table holds exactly that, keyed by the turn's exact wait,
//! and is the only way a turn parks or resumes. No turn's run outlives one root call, so no
//! arrival is classified against it at root's main receive.

use alloc::vec::Vec;

use super::{
    ExecutorError, ExecutorHandle, ExecutorResume, ExecutorRun, ExecutorState, ExecutorTable,
    ExecutorWait, RunToken, TurnJobId, TurnParked,
};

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
    #[cfg(test)]
    pub const fn executor(&self) -> ExecutorHandle {
        self.executor
    }

    pub const fn job(&self) -> TurnJobId {
        self.job
    }

    #[cfg(test)]
    pub const fn wait(&self) -> ExecutorWait {
        self.wait
    }

    #[cfg(test)]
    pub const fn quarantined(&self) -> bool {
        self.quarantined
    }

    #[cfg(test)]
    pub const fn context(&self) -> &C {
        &self.context
    }

    pub fn into_context(self) -> C {
        self.context
    }
}

/// The parked runs root retains while it serves their parks.
#[derive(Debug)]
pub struct ParkedRuns<C> {
    runs: Vec<ParkedRun<C>>,
}

impl<C> ParkedRuns<C> {
    pub const fn new() -> Self {
        Self { runs: Vec::new() }
    }

    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.runs.len()
    }

    #[cfg(test)]
    pub fn is_empty(&self) -> bool {
        self.runs.is_empty()
    }

    #[cfg(test)]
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
                Ok(token)
            }
            Err((error, run, parked)) => Err((error, run, parked, context)),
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

    /// Keep a run root cannot resume: it stays retained here and its member stays parked, so
    /// its route stays occupied and nothing resumes it.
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
