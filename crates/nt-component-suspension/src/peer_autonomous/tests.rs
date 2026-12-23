use super::*;

type Lanes = ComponentSuspensionLanes<(), (), ()>;
fn binding() -> LaneBinding {
    LaneBinding {
        executor_id: 11,
        receive_endpoint: 22,
        reply_object: 33,
    }
}
fn space() -> PeerSpaceBinding {
    PeerSpaceBinding {
        executor: 11,
        cnode: 55,
        vspace: 66,
        fault_slot: 6,
    }
}
fn free(_: u64, _: u64) -> Result<ReplyBindingObservation, u8> {
    Ok(ReplyBindingObservation::Free)
}
fn no_query(_: u64, _: u64) -> Result<ReplyBindingObservation, u8> {
    panic!("preflight refusal")
}
fn no_resume(_: u64) -> Result<(), u8> {
    panic!("resume forbidden")
}
fn setup() -> (Lanes, PeerRegistry, PeerInstallation) {
    let mut lanes = Lanes::new(2, 2);
    let mut peers = PeerRegistry::new(22, 2);
    let (_, registration) = lanes
        .allocate_shared_staged(&mut peers, 7, 8, binding())
        .unwrap();
    let mut owner = PeerInstallation::new(registration, 44).ok().unwrap();
    owner.install(|_, _| Ok::<_, u8>(())).unwrap();
    owner.publish(&mut peers, 7, 8, &lanes).unwrap();
    owner
        .export(
            &peers,
            7,
            8,
            &lanes,
            PeerCapabilityDestination { cnode: 55, slot: 6 },
            |_, _| Ok::<_, u8>(()),
        )
        .unwrap();
    owner.bind_space(66, |_| Ok::<_, u8>(())).unwrap();
    (lanes, peers, owner)
}

#[test]
fn acknowledged_autonomous_start_is_idle_without_epoch_or_readiness() {
    let (mut lanes, peers, mut owner) = setup();
    let route = owner.route();
    owner
        .start_autonomous(&peers, 7, 8, &mut lanes, binding(), space(), free, |tcb| {
            assert_eq!(tcb, 11);
            Ok::<_, u8>(())
        })
        .unwrap();
    assert_eq!(lanes.phase(route.identity().lane), Ok(LanePhase::Idle));
    assert_eq!(
        lanes.active_dispatch_identity(route.identity().lane),
        Ok(None)
    );
    assert_eq!(lanes.running(), None);
    assert_eq!(peers.state(route).unwrap().1, 0);
    assert_eq!(owner.phase(), PeerInstallationPhase::ResumeAcknowledged);
    assert_eq!(
        owner.start_autonomous(
            &peers,
            7,
            8,
            &mut lanes,
            binding(),
            space(),
            no_query,
            no_resume
        ),
        Err(PeerStartupError::InvalidPhase)
    );
}

#[test]
fn uncertain_resume_preserves_staged_fence_and_forbids_replay() {
    let (mut lanes, peers, mut owner) = setup();
    let route = owner.route();
    assert_eq!(
        owner.start_autonomous(&peers, 7, 8, &mut lanes, binding(), space(), free, |_| Err(
            9
        )),
        Err(PeerStartupError::Resume(9))
    );
    assert_eq!(owner.phase(), PeerInstallationPhase::Resuming);
    assert_eq!(lanes.phase(route.identity().lane), Ok(LanePhase::Staged));
    assert!(lanes.begin_dispatch(route.identity().lane, 33).is_err());
    assert_eq!(
        owner.start_autonomous(
            &peers,
            7,
            8,
            &mut lanes,
            binding(),
            space(),
            no_query,
            no_resume
        ),
        Err(PeerStartupError::InvalidPhase)
    );
    assert_eq!(owner.space_binding(), Some(space()));
}

#[test]
fn wrong_identity_and_query_refusals_never_enter_resume() {
    let (mut lanes, peers, mut owner) = setup();
    let mut wrong = binding();
    wrong.reply_object = 99;
    assert_eq!(
        owner.start_autonomous(
            &peers,
            7,
            8,
            &mut lanes,
            wrong,
            space(),
            no_query,
            no_resume
        ),
        Err(PeerStartupError::BindingMismatch)
    );
    let mut wrong_space = space();
    wrong_space.vspace = 99;
    assert_eq!(
        owner.start_autonomous(
            &peers,
            7,
            8,
            &mut lanes,
            binding(),
            wrong_space,
            no_query,
            no_resume
        ),
        Err(PeerStartupError::BindingMismatch)
    );
    assert!(owner
        .start_autonomous(
            &peers,
            7,
            9,
            &mut lanes,
            binding(),
            space(),
            no_query,
            no_resume
        )
        .is_err());
    assert!(owner
        .start_autonomous(
            &peers,
            7,
            8,
            &mut lanes,
            binding(),
            space(),
            |_, _| Err(3u8),
            no_resume
        )
        .is_err());
    assert_eq!(
        owner.start_autonomous(
            &peers,
            7,
            8,
            &mut lanes,
            binding(),
            space(),
            |_, _| Ok::<_, u8>(ReplyBindingObservation::BoundToTarget),
            no_resume
        ),
        Err(PeerStartupError::BindingMismatch)
    );
    assert_eq!(owner.phase(), PeerInstallationPhase::SpaceBound);
    assert_eq!(
        lanes.phase(owner.route().identity().lane),
        Ok(LanePhase::Staged)
    );
}

#[test]
fn autonomous_resume_does_not_steal_other_running_execution() {
    let (mut lanes, peers, mut owner) = setup();
    let other = lanes
        .allocate(LaneBinding {
            executor_id: 100,
            receive_endpoint: 200,
            reply_object: 300,
        })
        .unwrap();
    lanes.begin_dispatch(other, 300).unwrap();
    let dispatch = lanes.active_dispatch_identity(other).unwrap();
    owner
        .start_autonomous(&peers, 7, 8, &mut lanes, binding(), space(), free, |_| {
            Ok::<_, u8>(())
        })
        .unwrap();
    assert_eq!(lanes.running(), Some(other));
    assert_eq!(lanes.active_dispatch_identity(other), Ok(dispatch));
}

#[test]
fn commit_refusal_keeps_the_exact_stopped_installation() {
    let (mut lanes, peers, mut owner) = setup();
    let route = owner.route();
    let queried = core::cell::Cell::new(false);
    let result = owner.start_autonomous_after_commit(
        &peers, 7, 8, &mut lanes, binding(), space(),
        |tcb, reply| {
            assert_eq!((tcb, reply), (11, 33));
            queried.set(true);
            free(tcb, reply)
        },
        || {
            assert!(queried.get());
            Err("not published")
        },
        no_resume,
    );
    assert_eq!(result, Err(AutonomousStartError::CommitRefused("not published")));
    assert_eq!(owner.phase(), PeerInstallationPhase::SpaceBound);
    assert_eq!(owner.space_binding(), Some(space()));
    assert_eq!(lanes.phase(route.identity().lane), Ok(LanePhase::Staged));
}

#[test]
fn commit_follows_preflight_and_precedes_the_only_resume_attempt() {
    let (mut lanes, peers, mut owner) = setup();
    let no_commit = || -> Result<(), u32> { panic!("commit forbidden") };
    let result = owner.start_autonomous_after_commit(
        &peers, 7, 8, &mut lanes, binding(), space(),
        |_, _| Ok::<_, u8>(ReplyBindingObservation::Offered), no_commit, no_resume,
    );
    assert_eq!(result, Err(AutonomousStartError::Peer(PeerStartupError::BindingMismatch)));
    let committed = core::cell::Cell::new(false);
    let result = owner.start_autonomous_after_commit(
        &peers, 7, 8, &mut lanes, binding(), space(), free,
        || {
            committed.set(true);
            Ok::<_, u32>(())
        },
        |_| {
            assert!(committed.get());
            Err(19u8)
        },
    );
    assert_eq!(result, Err(AutonomousStartError::Peer(PeerStartupError::Resume(19))));
    assert_eq!(owner.phase(), PeerInstallationPhase::Resuming);
    let replay = owner.start_autonomous_after_commit(
        &peers, 7, 8, &mut lanes, binding(), space(), no_query, no_commit, no_resume,
    );
    assert_eq!(replay, Err(AutonomousStartError::Peer(PeerStartupError::InvalidPhase)));
}
