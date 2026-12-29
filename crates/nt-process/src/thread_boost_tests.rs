use super::*;

fn state(base: i32, priority: i32, decrement: i8, quantum: i8) -> ThreadSchedulingState {
    ThreadSchedulingState {
        base_priority: base, priority, quantum_reset: 18, quantum,
        priority_decrement: decrement, saturation: 0,
    }
}

fn values(state: ThreadSchedulingState) -> (i32, i8, i8) {
    (state.priority, state.priority_decrement, state.quantum)
}

#[test]
fn a_wake_adds_the_increment_and_the_foreground_part() {
    assert_eq!(values(state(8, 8, 0, 9).after_wait(1, 0, true)), (9, 0, 17));
    assert_eq!(values(state(8, 8, 0, 9).after_wait(1, 2, true)), (11, 2, 17));
    // Without an increment the quantum goes on, one unit shorter.
    assert_eq!(values(state(8, 8, 0, 9).after_wait(0, 2, true)), (10, 2, 8));
    assert_eq!(values(state(8, 8, 0, 9).after_wait(0, 0, true)), (8, 0, 8));
}

#[test]
fn a_boost_stays_below_the_realtime_range_and_never_lowers() {
    assert_eq!(values(state(10, 10, 0, 9).after_wait(6, 2, true)), (15, 0, 17));
    assert_eq!(values(state(8, 14, 0, 9).after_wait(1, 2, true)), (14, 0, 17));
    assert_eq!(values(state(15, 15, 0, 3).after_wait(6, 2, true)), (15, 0, 18));
    assert_eq!(values(state(24, 24, 0, 3).after_wait(6, 2, true)), (24, 0, 18));
}

#[test]
fn an_outstanding_or_disabled_boost_is_not_added_to() {
    assert_eq!(values(state(8, 11, 2, 9).after_wait(6, 2, true)), (11, 2, 8));
    assert_eq!(values(state(8, 8, 0, 9).after_wait(6, 2, false)), (8, 0, 17));
}

#[test]
fn a_wait_that_ends_the_quantum_takes_the_old_boost_first() {
    assert_eq!(values(state(8, 12, 2, 1).after_wait(0, 0, true)), (9, 0, 18));
    assert_eq!(values(state(8, 12, 2, 1).after_wait(1, 2, true)), (11, 2, 18));
}

#[test]
fn a_boost_wears_off_quantum_by_quantum() {
    let mut woken = state(8, 8, 0, 9).after_wait(6, 2, true);
    assert_eq!(values(woken), (15, 1, 17));
    let mut seen = Vec::new();
    for _ in 0..7 {
        woken.end_quantum();
        seen.push(woken.priority);
    }
    assert_eq!(seen, [13, 12, 11, 10, 9, 8, 8]);
    let mut realtime = state(24, 24, 0, 1);
    realtime.end_quantum();
    assert_eq!(values(realtime), (24, 0, 18));
}

#[test]
fn an_event_pair_lifts_the_woken_thread_just_above_the_setter() {
    assert_eq!(values(state(8, 8, 0, 9).after_event_pair(10, true)), (11, 3, 8));
    assert_eq!(values(state(8, 8, 0, 1).after_event_pair(15, true)), (13, 5, 3));
    assert_eq!(values(state(8, 11, 0, 9).after_event_pair(10, true)), (11, 0, 8));
    assert_eq!(values(state(8, 8, 0, 9).after_event_pair(10, false)), (8, 0, 8));
}

#[test]
fn the_manager_uses_the_process_and_the_policy() {
    let mut pm = ProcessManager::new();
    let pid = pm.create_process("gui.exe", None, None);
    let tid = pm.create_thread(pid, 0, 0, false).unwrap();
    let wake = WakeBoost::Increment(1);
    assert_eq!(pm.boost_woken_thread(tid, WakeBoost::Increment(0)), Ok(None));
    assert!(!pm.thread_is_boosted(tid));
    let policy = ProcessPriorityQuantumPolicy::from_priority_separation(2, false);
    pm.set_quantum_policy(policy).unwrap();
    let plan = pm.prepare_process_priority_class(pid, 2, 0, policy).unwrap();
    pm.commit_process_priority_by_class(plan).unwrap();
    assert_eq!(pm.boost_woken_thread(tid, wake), Ok(Some(11)));
    assert!(pm.thread_is_boosted(tid));
    assert_eq!(pm.boost_woken_thread(tid, wake), Ok(None));
    // The end of a charged quantum takes the boost back.
    assert_eq!(pm.charge_thread_quantum(tid, 1_000_000, 10_000), Ok(true));
    assert_eq!(pm.thread_scheduling_state(tid).unwrap().priority, 8);
    let other = pm.create_thread(pid, 0, 0, false).unwrap();
    assert_eq!(pm.boost_woken_thread(other, WakeBoost::EventPair(tid)), Ok(Some(9)));
    assert_eq!(pm.boost_woken_thread(0xffff, wake), Err(STATUS_INVALID_HANDLE));
}
