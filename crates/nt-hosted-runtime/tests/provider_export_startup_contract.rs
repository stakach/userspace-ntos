use nt_hosted_runtime::{
    HostedProviderExportDependent, HostedProviderExportStartError, HostedProviderExportStartupKey,
    HostedProviderExportStartupOutcome, HostedProviderExportStartupPhase as Phase,
    HostedProviderExportWait, HostedProviderObjectOwner, HostedProviderWorkerIdentity,
};

#[derive(Debug, Eq, PartialEq)]
struct RetainedCaller {
    reply: u64,
    parent: u64,
}

/// Each service continuation keeps its own move-only Reply and parent, independent of the lane.
struct ServiceTail {
    key: HostedProviderExportStartupKey,
    caller: Option<RetainedCaller>,
}

impl ServiceTail {
    fn new(key: HostedProviderExportStartupKey, caller: RetainedCaller) -> Self {
        Self {
            key,
            caller: Some(caller),
        }
    }
    fn wait(
        &self,
        lane: HostedProviderExportStartupKey,
        phase: Phase,
    ) -> Result<HostedProviderExportWait, HostedProviderExportStartError> {
        phase.wait(lane, self.key)
    }
    fn take_ready(
        &mut self,
        lane: HostedProviderExportStartupKey,
        phase: Phase,
        published: Option<HostedProviderWorkerIdentity>,
        live: HostedProviderWorkerIdentity,
    ) -> Option<RetainedCaller> {
        phase.ready_worker(lane, self.key, published, live)?;
        self.caller.take()
    }
}

fn owner() -> HostedProviderObjectOwner {
    HostedProviderObjectOwner::new(11, 12, 21, 22).unwrap()
}

fn key() -> HostedProviderExportStartupKey {
    HostedProviderExportStartupKey::new(
        7,
        HostedProviderExportDependent::Hosted(9),
        owner(),
        301,
        1 << 62 | 3,
    )
    .unwrap()
}

fn worker(generation: u64) -> HostedProviderWorkerIdentity {
    HostedProviderWorkerIdentity::new(100, 101, 102, 103, 104, 105, generation).unwrap()
}

#[test]
fn two_distinct_service_tails_wait_for_one_outer_start() {
    let mut first = ServiceTail::new(
        key(),
        RetainedCaller {
            reply: 201,
            parent: 301,
        },
    );
    let mut second = ServiceTail::new(
        key(),
        RetainedCaller {
            reply: 202,
            parent: 302,
        },
    );
    assert_eq!(
        first.wait(key(), Phase::Queued),
        Ok(HostedProviderExportWait::Pending)
    );
    assert_eq!(
        second.wait(key(), Phase::Queued),
        Ok(HostedProviderExportWait::Pending)
    );
    assert_eq!(
        Phase::Queued.begin_outer(key(), key(), 0, false),
        Err(HostedProviderExportStartError::NotOuterTurn)
    );
    let (phase, claim) = Phase::Queued.begin_outer(key(), key(), 0, true).unwrap();
    assert_eq!(phase, Phase::Preparing);
    assert_eq!(
        phase.begin_outer(key(), key(), claim.attempt(), true),
        Err(HostedProviderExportStartError::AlreadyStarted)
    );
    assert_eq!(
        first.wait(key(), phase),
        Ok(HostedProviderExportWait::Pending)
    );
    assert_eq!(
        second.wait(key(), phase),
        Ok(HostedProviderExportWait::Pending)
    );
    let (phase, published) = phase
        .finish(
            key(),
            claim.attempt(),
            claim,
            HostedProviderExportStartupOutcome::Ready {
                worker: worker(4),
                route_identity_verified: true,
            },
        )
        .unwrap();
    assert_eq!(phase, Phase::Ready);
    assert_eq!(
        first.take_ready(key(), phase, published, worker(4)),
        Some(RetainedCaller {
            reply: 201,
            parent: 301
        })
    );
    assert_eq!(
        second.take_ready(key(), phase, published, worker(4)),
        Some(RetainedCaller {
            reply: 202,
            parent: 302
        })
    );
    assert_eq!(first.take_ready(key(), phase, published, worker(4)), None);
}

#[test]
fn no_effect_busy_keeps_service_tails_and_requires_a_new_outer_claim() {
    let mut first = ServiceTail::new(
        key(),
        RetainedCaller {
            reply: 201,
            parent: 301,
        },
    );
    let mut second = ServiceTail::new(
        key(),
        RetainedCaller {
            reply: 202,
            parent: 302,
        },
    );
    let (phase, old) = Phase::Queued.begin_outer(key(), key(), 0, true).unwrap();
    let (phase, published) = phase
        .finish(
            key(),
            old.attempt(),
            old,
            HostedProviderExportStartupOutcome::RefusedNoEffect,
        )
        .unwrap();
    assert_eq!((phase, published), (Phase::Queued, None));
    assert_eq!(
        first.wait(key(), phase),
        Ok(HostedProviderExportWait::Pending)
    );
    assert_eq!(
        second.wait(key(), phase),
        Ok(HostedProviderExportWait::Pending)
    );
    assert!(first.caller.is_some() && second.caller.is_some());
    assert_eq!(
        phase.begin_outer(key(), key(), old.attempt(), false),
        Err(HostedProviderExportStartError::NotOuterTurn)
    );
    let (phase, new) = phase
        .begin_outer(key(), key(), old.attempt(), true)
        .unwrap();
    assert_ne!(old, new);
    assert_eq!(
        phase.finish(
            key(),
            new.attempt(),
            old,
            HostedProviderExportStartupOutcome::RefusedNoEffect
        ),
        Err(HostedProviderExportStartError::StaleClaim)
    );
    let (phase, published) = phase
        .finish(
            key(),
            new.attempt(),
            new,
            HostedProviderExportStartupOutcome::Ready {
                worker: worker(5),
                route_identity_verified: true,
            },
        )
        .unwrap();
    assert_eq!(
        first.take_ready(key(), phase, published, worker(5)),
        Some(RetainedCaller {
            reply: 201,
            parent: 301
        })
    );
    assert_eq!(
        second.take_ready(key(), phase, published, worker(5)),
        Some(RetainedCaller {
            reply: 202,
            parent: 302
        })
    );
}

#[test]
fn uncertain_startup_fences_replay_without_releasing_a_reply_or_parent() {
    let mut tail = ServiceTail::new(
        key(),
        RetainedCaller {
            reply: 201,
            parent: 301,
        },
    );
    let (phase, claim) = Phase::Queued.begin_outer(key(), key(), 0, true).unwrap();
    let (phase, published) = phase
        .finish(
            key(),
            claim.attempt(),
            claim,
            HostedProviderExportStartupOutcome::RetainedUncertain,
        )
        .unwrap();
    assert_eq!((phase, published), (Phase::RetainedUncertain, None));
    assert_eq!(
        phase.begin_outer(key(), key(), claim.attempt(), true),
        Err(HostedProviderExportStartError::Uncertain)
    );
    assert_eq!(
        tail.wait(key(), phase),
        Err(HostedProviderExportStartError::Uncertain)
    );
    assert_eq!(tail.take_ready(key(), phase, published, worker(4)), None);
    assert_eq!(
        tail.caller,
        Some(RetainedCaller {
            reply: 201,
            parent: 301
        })
    );
}

#[test]
fn unproven_route_fences_and_ready_rechecks_the_full_live_generation() {
    let mut tail = ServiceTail::new(
        key(),
        RetainedCaller {
            reply: 201,
            parent: 301,
        },
    );
    let (phase, claim) = Phase::Queued.begin_outer(key(), key(), 0, true).unwrap();
    let (phase, published) = phase
        .finish(
            key(),
            claim.attempt(),
            claim,
            HostedProviderExportStartupOutcome::Ready {
                worker: worker(4),
                route_identity_verified: false,
            },
        )
        .unwrap();
    assert_eq!((phase, published), (Phase::RetainedUncertain, None));
    assert_eq!(tail.take_ready(key(), phase, published, worker(4)), None);
    assert!(tail.caller.is_some());

    let (phase, claim) = Phase::Queued.begin_outer(key(), key(), 0, true).unwrap();
    let (phase, published) = phase
        .finish(
            key(),
            claim.attempt(),
            claim,
            HostedProviderExportStartupOutcome::Ready {
                worker: worker(4),
                route_identity_verified: true,
            },
        )
        .unwrap();
    assert_eq!(tail.take_ready(key(), phase, published, worker(5)), None);
    assert!(tail.caller.is_some());
    assert_eq!(
        tail.take_ready(key(), phase, published, worker(4)),
        Some(RetainedCaller {
            reply: 201,
            parent: 301
        })
    );
}

#[test]
fn reused_instance_or_dependent_generation_cannot_claim_another_lane() {
    let foreign = HostedProviderExportStartupKey::new(
        7,
        HostedProviderExportDependent::Hosted(9),
        HostedProviderObjectOwner::new(11, 12, 21, 23).unwrap(),
        301,
        1 << 62 | 3,
    )
    .unwrap();
    let tail = ServiceTail::new(
        foreign,
        RetainedCaller {
            reply: 203,
            parent: 303,
        },
    );
    assert_eq!(
        tail.wait(key(), Phase::Queued),
        Err(HostedProviderExportStartError::WrongIdentity)
    );
    assert_eq!(
        Phase::Queued.begin_outer(key(), foreign, 0, true),
        Err(HostedProviderExportStartError::WrongIdentity)
    );
    let (phase, claim) = Phase::Queued.begin_outer(key(), key(), 0, true).unwrap();
    assert_eq!(
        phase.finish(
            foreign,
            claim.attempt(),
            claim,
            HostedProviderExportStartupOutcome::Ready {
                worker: worker(4),
                route_identity_verified: true
            }
        ),
        Err(HostedProviderExportStartError::StaleClaim)
    );
    assert!(HostedProviderExportStartupKey::new(
        0,
        HostedProviderExportDependent::Hosted(9),
        owner(),
        0,
        1 << 62 | 3,
    )
    .is_none());
}
