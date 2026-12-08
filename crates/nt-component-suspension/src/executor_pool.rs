//! Admission policy of the driver-turn executor pool (#382).
//!
//! A fixed pool can deadlock: every executor may be parked on a turn whose progress needs a
//! child step on *another* executor. Only the root routes an arrival to a parked executor, so
//! a parked executor never needs a fresh one to resume. Fresh executors are therefore admitted
//! by nesting: a new top-level turn needs [`TOP_LEVEL_FREE_RESERVE`] free executors, which
//! always leaves one for a nested child of a turn that is already running. A nested child may
//! take the last free executor. A refusal lends nothing and returns the run token unchanged,
//! so the turn waits for an executor to go idle without leaving the service loop.

use alloc::vec::Vec;

use crate::executor_table::{
    ExecutorError, ExecutorHandle, ExecutorResume, ExecutorRun, ExecutorState, ExecutorTable,
    RunToken,
};

/// Free pool executors a new top-level turn needs: one for itself and one held back for a
/// nested child of any turn already running.
pub const TOP_LEVEL_FREE_RESERVE: usize = 2;

/// Why a registered executor cannot join a pool.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PoolMemberError {
    /// It is already a member.
    Duplicate,
    /// It is not idle at loop-top, or the table does not know it.
    NotIdle,
    NoCapacity,
}

/// Where a turn asking for an executor sits in its dependency chain.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TurnNesting {
    /// A turn no running turn waits on.
    TopLevel,
    /// A child step a running or parked turn needs; `depth` counts its ancestors.
    Nested { depth: u32 },
}

/// `[executor-pool] parked/high/nested-depth`: evidence to size the pool and its reserve.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct PoolReceipt {
    /// Pool executors running or parked now.
    pub parked: usize,
    /// The most pool executors ever running or parked at once.
    pub high: usize,
    /// The deepest nested child ever admitted.
    pub nested_depth: u32,
}

/// The executors of one pool, all registered in the root's single [`ExecutorTable`]. The table
/// stays the only owner of their states; the pool only selects among its own members.
pub struct ExecutorPool {
    members: Vec<ExecutorHandle>,
    high: usize,
    nested_depth: u32,
}

impl ExecutorPool {
    pub const fn new() -> Self {
        Self {
            members: Vec::new(),
            high: 0,
            nested_depth: 0,
        }
    }

    /// Add an idle registered executor. A busy, unknown or duplicate executor is refused.
    pub fn try_add(
        &mut self,
        table: &ExecutorTable,
        executor: ExecutorHandle,
    ) -> Result<(), PoolMemberError> {
        if self.members.contains(&executor) {
            return Err(PoolMemberError::Duplicate);
        }
        if table.state(executor) != Ok(ExecutorState::Idle) {
            return Err(PoolMemberError::NotIdle);
        }
        self.members
            .try_reserve(1)
            .map_err(|_| PoolMemberError::NoCapacity)?;
        self.members.push(executor);
        Ok(())
    }

    pub fn members(&self) -> &[ExecutorHandle] {
        &self.members
    }

    fn count(&self, table: &ExecutorTable, matches: impl Fn(ExecutorState) -> bool) -> usize {
        self.members
            .iter()
            .filter(|&&executor| table.state(executor).is_ok_and(&matches))
            .count()
    }

    /// Idle members.
    pub fn free(&self, table: &ExecutorTable) -> usize {
        self.count(table, |state| state == ExecutorState::Idle)
    }

    /// Members running or parked on a turn.
    pub fn occupied(&self, table: &ExecutorTable) -> usize {
        self.count(table, |state| {
            matches!(state, ExecutorState::Running | ExecutorState::Parked(_))
        })
    }

    /// Lend the run token to an idle member for a new turn at `nesting`. Without the free
    /// executors `nesting` needs, the token returns with `NoIdleExecutor` and nothing changes.
    pub fn admit(
        &mut self,
        table: &mut ExecutorTable,
        token: RunToken,
        nesting: TurnNesting,
    ) -> Result<ExecutorRun, (ExecutorError, RunToken)> {
        let needed = match nesting {
            TurnNesting::TopLevel => TOP_LEVEL_FREE_RESERVE,
            TurnNesting::Nested { .. } => 1,
        };
        if self.free(table) < needed {
            return Err((ExecutorError::NoIdleExecutor, token));
        }
        let Some(&executor) = self
            .members
            .iter()
            .find(|&&executor| table.state(executor) == Ok(ExecutorState::Idle))
        else {
            return Err((ExecutorError::NoIdleExecutor, token));
        };
        let run = table.resume(token, ExecutorResume::UnroutedTo(executor))?;
        self.high = self.high.max(self.occupied(table));
        if let TurnNesting::Nested { depth } = nesting {
            self.nested_depth = self.nested_depth.max(depth);
        }
        Ok(run)
    }

    pub fn receipt(&self, table: &ExecutorTable) -> PoolReceipt {
        PoolReceipt {
            parked: self.occupied(table),
            high: self.high,
            nested_depth: self.nested_depth,
        }
    }
}

impl Default for ExecutorPool {
    fn default() -> Self {
        Self::new()
    }
}

/// A word every pool stack holds before its executor first runs.
pub const STACK_PAINT: u64 = 0x5afe_57ac_5afe_57ac;

/// Bytes of a painted stack ever used: from the lowest overwritten word to the top. `words`
/// is the whole stack in ascending address order; the stack grows downward.
pub fn stack_high_water(words: &[u64]) -> usize {
    match words.iter().position(|&word| word != STACK_PAINT) {
        Some(lowest) => (words.len() - lowest) * core::mem::size_of::<u64>(),
        None => 0,
    }
}

/// The high-water a pool slot last reported. A receipt is due on the first observation and
/// whenever the slot's high-water rises past the last one reported, so a deeper turn is never
/// hidden behind an earlier, shallower receipt.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct StackHighWaterReport {
    reported: Option<usize>,
}

impl StackHighWaterReport {
    pub const fn new() -> Self {
        Self { reported: None }
    }

    /// The high-water to report now, if a receipt is due.
    pub fn observe(&mut self, high_water: usize) -> Option<usize> {
        if self.reported.is_some_and(|reported| high_water <= reported) {
            return None;
        }
        self.reported = Some(high_water);
        Some(high_water)
    }
}

#[cfg(test)]
#[path = "executor_pool_tests.rs"]
mod tests;
