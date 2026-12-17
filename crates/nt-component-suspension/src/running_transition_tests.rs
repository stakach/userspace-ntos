use super::*;

type Lanes = ComponentSuspensionLanes<u64, u32>;

fn binding(id: u64) -> LaneBinding {
    LaneBinding {
        executor_id: 0x100 + id,
        receive_endpoint: 0x200 + id,
        reply_object: 0x300 + id,
    }
}

/// #732: the root's idle-receive gate names the operation that last made a lane running and
/// the one that last stopped it, so an undriven running lane is attributable.
#[test]
fn each_running_change_records_its_operation_lane_and_dispatch() {
    let mut lanes = Lanes::new(2, 4);
    let lane = lanes.allocate(binding(1)).unwrap();
    let reply = binding(1).reply_object;
    assert_eq!(lanes.running_transitions(), RunningTransitions::new());

    lanes.begin_dispatch(lane, reply).unwrap();
    let epoch = lanes
        .active_dispatch_identity(lane)
        .unwrap()
        .unwrap()
        .epoch();
    let set = lanes.running_transitions().last_set.unwrap();
    assert_eq!(
        (set.op, set.lane, set.dispatch_epoch, set.sequence),
        (RunningOp::BeginDispatch, lane, Some(epoch), 1)
    );
    assert_eq!(lanes.running_transitions().last_clear, None);

    lanes.suspend_running(lane, reply, 41).unwrap();
    let clear = lanes.running_transitions().last_clear.unwrap();
    assert_eq!(
        (clear.op, clear.lane, clear.dispatch_epoch, clear.sequence),
        (RunningOp::Suspend, lane, Some(epoch), 2)
    );
    assert_eq!(lanes.idle_epoch(), 0, "suspension clears execution without making a lane idle");

    lanes.resume_external(lane, reply, 41).unwrap();
    let set = lanes.running_transitions().last_set.unwrap();
    assert_eq!((set.op, set.sequence), (RunningOp::ResumeExternal, 3));
    assert_eq!(lanes.running_transitions().last_clear, Some(clear));
}

#[test]
fn a_refused_change_records_nothing() {
    let mut lanes = Lanes::new(2, 4);
    let lane = lanes.allocate(binding(1)).unwrap();
    let peer = lanes.allocate(binding(2)).unwrap();
    lanes.begin_dispatch(lane, binding(1).reply_object).unwrap();
    let before = lanes.running_transitions();
    assert_eq!(
        lanes.begin_dispatch(peer, binding(2).reply_object),
        Err(LaneError::Busy)
    );
    assert_eq!(
        lanes.resume_external(peer, binding(2).reply_object, 9),
        Err(LaneError::Busy)
    );
    assert_eq!(lanes.running_transitions(), before);
}

#[test]
fn busy_poll_does_not_wake_until_the_running_lane_really_clears() {
    let mut lanes = Lanes::new(2, 4);
    let running = lanes.allocate(binding(1)).unwrap();
    let waiting = lanes.allocate(binding(2)).unwrap();
    lanes.begin_dispatch(running, binding(1).reply_object).unwrap();
    let clear_before = lanes.running_transitions().last_clear;
    for _ in 0..3 {
        assert_eq!(lanes.begin_dispatch(waiting, binding(2).reply_object), Err(LaneError::Busy));
        assert_eq!(lanes.running_transitions().last_clear, clear_before);
    }
    lanes.finish_dispatch(running, binding(1).reply_object).unwrap();
    let clear = lanes.running_transitions().last_clear.unwrap();
    assert_eq!(clear.op, RunningOp::FinishDispatch);
    assert_eq!(lanes.idle_epoch(), 1);
    assert!(clear.sequence > clear_before.map_or(0, |clear| clear.sequence));
    lanes.begin_dispatch(waiting, binding(2).reply_object).unwrap();
}

#[test]
fn every_operation_has_a_receipt_name() {
    let names = [
        RunningOp::BeginDispatch,
        RunningOp::FinishDispatch,
        RunningOp::Suspend,
        RunningOp::ResumeExternal,
        RunningOp::ReparkExternal,
        RunningOp::CompleteExternal,
        RunningOp::RetireServiceWaitExternal,
        RunningOp::ReplaceExternal,
        RunningOp::TransferExternalToSuspension,
        RunningOp::AdmitRunning,
        RunningOp::RollbackAdmission,
        RunningOp::BeginResume,
        RunningOp::Rearm,
    ]
    .map(RunningOp::name);
    for (index, name) in names.iter().enumerate() {
        assert!(!name.is_empty() && !names[..index].contains(name), "{name}");
    }
}
