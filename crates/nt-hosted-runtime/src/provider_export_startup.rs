//! Exact startup transitions for a provider-export worker lane.
//!
//! The native lane owns its phase and physical resources; each dependent service continuation
//! separately retains its Reply and parent. These functions decide when that lane may start or
//! publish Ready without moving either kind of owner into a second queue.

use crate::{HostedProviderObjectOwner, HostedProviderWorkerIdentity};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HostedProviderExportDependent {
    Hosted(usize),
    Win32k,
}

/// A reusable instance index alone cannot identify the provider or its dependent.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HostedProviderExportStartupKey {
    provider_instance: usize,
    dependent: HostedProviderExportDependent,
    owner: HostedProviderObjectOwner,
    publication: u64,
    ordinal: u64,
}

impl HostedProviderExportStartupKey {
    pub const fn new(
        provider_instance: usize,
        dependent: HostedProviderExportDependent,
        owner: HostedProviderObjectOwner,
        publication: u64,
        ordinal: u64,
    ) -> Option<Self> {
        if publication == 0
            || ordinal == 0
            || owner.provider_domain_id == 0
            || owner.provider_domain_cookie == 0
            || owner.dependent_domain_id == 0
            || owner.dependent_domain_cookie == 0
        {
            return None;
        }
        Some(Self {
            provider_instance,
            dependent,
            owner,
            publication,
            ordinal,
        })
    }
}

/// The startup portion of the native lane phase. Other dispatch and retirement phases remain
/// owned by that lane; this value is not a second stored state machine.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HostedProviderExportStartupPhase {
    Queued,
    Preparing,
    Ready,
    RetainedUncertain,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HostedProviderExportStartError {
    WrongIdentity,
    NotOuterTurn,
    AlreadyStarted,
    StaleClaim,
    Uncertain,
    NotReady,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HostedProviderExportWait {
    Pending,
    Ready,
}

/// Unique one-shot attempt for one exact row. The adapter stores `attempt` on the native lane.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HostedProviderExportStartClaim {
    key: HostedProviderExportStartupKey,
    attempt: u64,
}

impl HostedProviderExportStartClaim {
    pub const fn attempt(self) -> u64 {
        self.attempt
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HostedProviderExportStartupOutcome {
    /// The adapter has verified the exact live route and generation after startup. Current
    /// receive admission may still be temporarily Busy while another lane runs.
    Ready {
        worker: HostedProviderWorkerIdentity,
        route_identity_verified: bool,
    },
    /// The adapter proved that no native startup effect occurred and can retry this row.
    RefusedNoEffect,
    /// A physical effect may have occurred. Keep the lane and all dependent tails fenced.
    RetainedUncertain,
}

impl HostedProviderExportStartupPhase {
    /// A dependent's retained service tail may wait for the exact row, even while it is starting.
    /// This returns no Reply owner; the service continuation must keep that move-only owner.
    pub fn wait(
        self,
        lane: HostedProviderExportStartupKey,
        dependent: HostedProviderExportStartupKey,
    ) -> Result<HostedProviderExportWait, HostedProviderExportStartError> {
        if lane != dependent {
            return Err(HostedProviderExportStartError::WrongIdentity);
        }
        match self {
            Self::Queued | Self::Preparing => Ok(HostedProviderExportWait::Pending),
            Self::Ready => Ok(HostedProviderExportWait::Ready),
            Self::RetainedUncertain => Err(HostedProviderExportStartError::Uncertain),
        }
    }

    /// Only the top-level root turn may claim a queued startup. A no-effect retry receives a new
    /// attempt number, so a delayed result from the previous claim cannot settle this one.
    pub fn begin_outer(
        self,
        lane: HostedProviderExportStartupKey,
        requested: HostedProviderExportStartupKey,
        last_attempt: u64,
        outer: bool,
    ) -> Result<(Self, HostedProviderExportStartClaim), HostedProviderExportStartError> {
        if lane != requested {
            return Err(HostedProviderExportStartError::WrongIdentity);
        }
        if !outer {
            return Err(HostedProviderExportStartError::NotOuterTurn);
        }
        match self {
            Self::Queued => {}
            Self::RetainedUncertain => return Err(HostedProviderExportStartError::Uncertain),
            _ => return Err(HostedProviderExportStartError::AlreadyStarted),
        }
        let Some(attempt) = last_attempt.checked_add(1) else {
            return Err(HostedProviderExportStartError::Uncertain);
        };
        Ok((
            Self::Preparing,
            HostedProviderExportStartClaim { key: lane, attempt },
        ))
    }

    /// Classify one physical attempt. An unproven route never becomes Ready and is fenced as an
    /// uncertain effect; a proved no-effect refusal alone permits another outer attempt.
    pub fn finish(
        self,
        key: HostedProviderExportStartupKey,
        active_attempt: u64,
        claim: HostedProviderExportStartClaim,
        outcome: HostedProviderExportStartupOutcome,
    ) -> Result<(Self, Option<HostedProviderWorkerIdentity>), HostedProviderExportStartError> {
        if self != Self::Preparing || claim.key != key || claim.attempt != active_attempt {
            return Err(HostedProviderExportStartError::StaleClaim);
        }
        Ok(match outcome {
            HostedProviderExportStartupOutcome::RefusedNoEffect => (Self::Queued, None),
            HostedProviderExportStartupOutcome::RetainedUncertain => {
                (Self::RetainedUncertain, None)
            }
            HostedProviderExportStartupOutcome::Ready {
                worker,
                route_identity_verified: true,
            } => (Self::Ready, Some(worker)),
            HostedProviderExportStartupOutcome::Ready {
                route_identity_verified: false,
                ..
            } => (Self::RetainedUncertain, None),
        })
    }

    /// A ready tail may proceed only with the same row key and the full current worker identity,
    /// including its Reply CNode and route generation. A numeric badge alone is insufficient.
    pub fn ready_worker(
        self,
        lane: HostedProviderExportStartupKey,
        dependent: HostedProviderExportStartupKey,
        published: Option<HostedProviderWorkerIdentity>,
        live: HostedProviderWorkerIdentity,
    ) -> Option<HostedProviderWorkerIdentity> {
        if self == Self::Ready && lane == dependent && published == Some(live) {
            Some(live)
        } else {
            None
        }
    }
}
