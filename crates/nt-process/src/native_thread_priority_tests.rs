use super::*;

fn state(base: i32, priority: i32, decrement: i8) -> ThreadSchedulingState {
    ThreadSchedulingState {
        base_priority: base, priority, quantum_reset: 6, quantum: 2,
        priority_decrement: decrement, saturation: 0,
    }
}

fn values(state: ThreadSchedulingState) -> (i32, i32, i8, i8, i8) {
    (state.base_priority, state.priority, state.quantum, state.priority_decrement, state.saturation)
}

#[test]
fn an_increment_counts_from_the_base_of_the_process() {
    assert_eq!(values(state(8, 8, 0).at_base_increment(8, 1)), (9, 9, 6, 0, 0));
    assert_eq!(values(state(9, 9, 0).at_base_increment(8, -2)), (6, 6, 6, 0, 0));
    // The same increment changes nothing, so the quantum goes on.
    assert_eq!(values(state(9, 9, 0).at_base_increment(8, 1)), (9, 9, 2, 0, 0));
}

#[test]
fn a_boost_beyond_the_decrement_moves_with_the_base() {
    // Base 8, boosted to 12, of which 2 are to be taken back.
    assert_eq!(values(state(8, 12, 2).at_base_increment(8, 2)), (10, 12, 2, 0, 0));
    assert_eq!(values(state(8, 14, 0).at_base_increment(8, 2)), (10, 15, 6, 0, 0));
}

#[test]
fn a_large_increment_saturates_within_its_range() {
    assert_eq!(values(state(8, 8, 0).at_base_increment(8, 16)), (15, 15, 6, 0, 1));
    assert_eq!(values(state(8, 8, 0).at_base_increment(8, -16)), (1, 1, 6, 0, -1));
    assert_eq!(values(state(24, 24, 0).at_base_increment(24, 16)), (31, 31, 6, 0, 1));
    assert_eq!(values(state(24, 24, 0).at_base_increment(24, -16)), (16, 16, 6, 0, -1));
    // The end of the range without saturation.
    assert_eq!(values(state(13, 13, 0).at_base_increment(14, 2)), (15, 15, 6, 0, 0));
}

#[test]
fn an_absolute_priority_leaves_the_base_and_ends_a_boost() {
    assert_eq!(values(state(8, 10, 2).at_priority(12)), (8, 12, 6, 0, 0));
    assert_eq!(values(state(8, 10, 2).at_priority(10)), (8, 10, 2, 0, 0));
    assert_eq!(values(state(8, 8, 0).at_priority(0)), (8, 1, 6, 0, 0));
}

fn thread_of(class: u8) -> (ProcessManager, crate::ProcessId, ThreadId) {
    let mut pm = ProcessManager::new();
    let pid = pm.create_process("worker.exe", None, None);
    pm.set_process_priority_class(pid, class).unwrap();
    let tid = pm.create_thread(pid, 0, 0, false).unwrap();
    (pm, pid, tid)
}

#[test]
fn the_services_check_the_range_and_answer_the_increment() {
    let (mut pm, _, tid) = thread_of(crate::PROCESS_PRIORITY_CLASS_NORMAL);
    let normal = crate::PROCESS_PRIORITY_CLASS_NORMAL;
    for refused in [3, -3, 15, 17, -15, -17] {
        assert_eq!(pm.prepare_thread_base_priority(tid, refused, normal).err(),
            Some(STATUS_INVALID_PARAMETER));
    }
    assert!(pm.prepare_thread_base_priority(tid, 3, PROCESS_PRIORITY_CLASS_REALTIME).is_ok());
    for increment in [2, -2, 16, -16, 0] {
        let plan = pm.prepare_thread_base_priority(tid, increment, normal).unwrap();
        pm.commit_kernel_thread_priority(plan).unwrap();
        assert_eq!(pm.thread_base_priority_increment(tid), Ok(increment));
    }
    assert_eq!(pm.prepare_thread_priority(tid, 0).err(), Some(STATUS_INVALID_PARAMETER));
    assert_eq!(pm.prepare_thread_priority(tid, 32).err(), Some(STATUS_INVALID_PARAMETER));
    assert_eq!(pm.prepare_thread_priority(0xffff, 8).err(), Some(STATUS_INVALID_HANDLE));
}
