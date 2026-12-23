//! One-shot startup for autonomous producers without a readiness or dispatch loop.

use super::*;
use crate::{LaneBinding, LanePhase, ReplyBindingObservation, StartupError};

/// A refusal at the caller's commit boundary is distinct from a failed
/// preflight and from a Resume that may already have entered the worker.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AutonomousStartError<Q, E, F> {
    Peer(PeerStartupError<Q, E>),
    CommitRefused(F),
}

impl PeerInstallation {
    /// Authenticate the stopped physical source before a one-shot resume. The caller retains
    /// all physical resources and excludes reentrant root receive during the effect. Successful
    /// resume makes this source eligible for its first independently authenticated service Call,
    /// not "ready" for dispatch. No execution epoch or readiness message is synthesized.
    /// An uncertain resume keeps Staged and Resuming; no Call admission or replay is authorized.
    pub fn start_autonomous<C, R, T, Q, E>(
        &mut self,
        peers: &PeerRegistry,
        domain: u64,
        generation: u64,
        lanes: &mut ComponentSuspensionLanes<C, R, T>,
        binding: LaneBinding,
        space: PeerSpaceBinding,
        query: impl FnOnce(u64, u64) -> Result<ReplyBindingObservation, Q>,
        resume: impl FnOnce(u64) -> Result<(), E>,
    ) -> Result<(), PeerStartupError<Q, E>> {
        self.start_autonomous_after_commit(
            peers, domain, generation, lanes, binding, space, query,
            || Ok::<(), Infallible>(()), resume,
        ).map_err(|error| match error {
            AutonomousStartError::Peer(error) => error,
            AutonomousStartError::CommitRefused(never) => match never {},
        })
    }

    /// Run a single synchronous commit after the complete physical preflight.
    /// The callback must not reenter ingress, scheduling or capability ownership.
    /// Refusal leaves the stopped installation and lane intact. Success enters
    /// Resume immediately, with no intervening fallible work or cancellation.
    pub fn start_autonomous_after_commit<C, R, T, Q, E, F>(
        &mut self,
        peers: &PeerRegistry,
        domain: u64,
        generation: u64,
        lanes: &mut ComponentSuspensionLanes<C, R, T>,
        binding: LaneBinding,
        space: PeerSpaceBinding,
        query: impl FnOnce(u64, u64) -> Result<ReplyBindingObservation, Q>,
        commit: impl FnOnce() -> Result<(), F>,
        resume: impl FnOnce(u64) -> Result<(), E>,
    ) -> Result<(), AutonomousStartError<Q, E, F>> {
        self.preflight_autonomous::<_, _, _, _, E>(peers, domain, generation, lanes, binding, space, query)
            .map_err(AutonomousStartError::Peer)?;
        commit().map_err(AutonomousStartError::CommitRefused)?;
        self.phase = PeerInstallationPhase::Resuming;
        resume(binding.executor_id)
            .map_err(|error| AutonomousStartError::Peer(PeerStartupError::Resume(error)))?;
        let handle = self.route.identity().lane;
        lanes.lane_mut(handle).expect("preflight autonomous source").phase = LanePhase::Idle;
        lanes.lane_became_idle(handle);
        self.phase = PeerInstallationPhase::ResumeAcknowledged;
        self.autonomous_started = true;
        Ok(())
    }

    fn preflight_autonomous<C, R, T, Q, E>(
        &self,
        peers: &PeerRegistry,
        domain: u64,
        generation: u64,
        lanes: &ComponentSuspensionLanes<C, R, T>,
        binding: LaneBinding,
        space: PeerSpaceBinding,
        query: impl FnOnce(u64, u64) -> Result<ReplyBindingObservation, Q>,
    ) -> Result<(), PeerStartupError<Q, E>> {
        if self.phase != PeerInstallationPhase::SpaceBound {
            return Err(PeerStartupError::InvalidPhase);
        }
        let route = peers
            .resolve_lane(self.route.badge(), domain, generation, lanes)
            .map_err(PeerStartupError::Route)?;
        let lane = lanes
            .lane(route.identity().lane)
            .map_err(|error| PeerStartupError::Route(PeerLaneError::Lane(error)))?;
        if route != self.route
            || lane.shared_peer != Some(route)
            || lane.binding != binding
            || self.space_binding != Some(space)
            || space.executor != binding.executor_id
        {
            return Err(PeerStartupError::BindingMismatch);
        }
        if lane.phase != LanePhase::Staged
            || lane.dispatch.is_some()
            || lane.bootstrap_dispatch.is_some()
            || lane.terminal.is_some()
            || !lane.suspensions.is_empty()
            || !lane.external_tokens.is_empty()
        {
            return Err(PeerStartupError::InvalidPhase);
        }
        if query(binding.executor_id, binding.reply_object)
            .map_err(|error| PeerStartupError::Startup(StartupError::Query(error)))?
            != ReplyBindingObservation::Free
        {
            return Err(PeerStartupError::BindingMismatch);
        }
        Ok(())
    }
}

#[cfg(test)]
#[path = "peer_autonomous/tests.rs"]
mod tests;
