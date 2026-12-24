use super::*;

#[test]
fn processes_are_visited_once_each_in_both_directions() {
    let mut pm = ProcessManager::new();
    let first = pm.create_process("one", None, None);
    let second = pm.create_process("two", None, None);
    let third = pm.create_process("three", None, None);

    assert_eq!(pm.next_process(None, IterationOrder::Forward), Some(first));
    assert_eq!(pm.next_process(Some(first), IterationOrder::Forward), Some(second));
    assert_eq!(pm.next_process(Some(third), IterationOrder::Forward), None);

    assert_eq!(pm.next_process(None, IterationOrder::Backward), Some(third));
    assert_eq!(pm.next_process(Some(second), IterationOrder::Backward), Some(first));
    assert_eq!(pm.next_process(Some(first), IterationOrder::Backward), None);
}

#[test]
fn threads_of_other_processes_are_passed_over() {
    let mut pm = ProcessManager::new();
    let pid = pm.create_process("client", None, None);
    let other = pm.create_process("other", None, None);
    let main = pm.create_thread(pid, 0, 0, false).unwrap();
    let foreign = pm.create_thread(other, 0, 0, false).unwrap();
    let worker = pm.create_thread(pid, 0, 0, false).unwrap();

    assert_eq!(pm.next_thread(pid, None, IterationOrder::Forward), Some(main));
    assert_eq!(pm.next_thread(pid, Some(main), IterationOrder::Forward), Some(worker));
    assert_eq!(pm.next_thread(pid, Some(worker), IterationOrder::Forward), None);
    // The previous thread only marks a position, so it may belong to another process.
    assert_eq!(pm.next_thread(pid, Some(foreign), IterationOrder::Forward), Some(worker));
    assert_eq!(pm.next_thread(pid, None, IterationOrder::Backward), Some(worker));
    assert_eq!(pm.next_thread(pid, Some(worker), IterationOrder::Backward), Some(main));
}

#[test]
fn a_process_that_is_gone_has_no_threads() {
    let pm = ProcessManager::new();
    assert_eq!(pm.next_thread(44, None, IterationOrder::Forward), None);
}

#[test]
fn only_the_direction_flag_is_accepted() {
    assert_eq!(IterationOrder::from_flags(0), Ok(IterationOrder::Forward));
    assert_eq!(IterationOrder::from_flags(1), Ok(IterationOrder::Backward));
    for flags in [2, 3, u32::MAX] {
        assert_eq!(IterationOrder::from_flags(flags), Err(STATUS_INVALID_PARAMETER));
    }
}
