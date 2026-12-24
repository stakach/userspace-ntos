use super::*;

#[test]
fn clearing_needs_an_earlier_request_from_the_same_process() {
    let mut pm = ProcessManager::new();
    let first = pm.create_process("first.exe", None, None);
    let second = pm.create_process("second.exe", None, None);

    assert_eq!(pm.request_timer_resolution(first, false), STATUS_TIMER_RESOLUTION_NOT_SET);
    assert_eq!(pm.request_timer_resolution(first, true), STATUS_SUCCESS);
    // Another process's request is not this process's to clear.
    assert_eq!(pm.request_timer_resolution(second, false), STATUS_TIMER_RESOLUTION_NOT_SET);
    assert_eq!(pm.request_timer_resolution(first, false), STATUS_SUCCESS);
    assert_eq!(pm.request_timer_resolution(first, false), STATUS_TIMER_RESOLUTION_NOT_SET);
}

#[test]
fn a_process_holds_one_request_however_often_it_asks() {
    let mut pm = ProcessManager::new();
    let pid = pm.create_process("client.exe", None, None);
    assert_eq!(pm.request_timer_resolution(pid, true), STATUS_SUCCESS);
    assert_eq!(pm.request_timer_resolution(pid, true), STATUS_SUCCESS);
    assert_eq!(pm.request_timer_resolution(pid, false), STATUS_SUCCESS);
    assert_eq!(pm.request_timer_resolution(pid, false), STATUS_TIMER_RESOLUTION_NOT_SET);
}

#[test]
fn an_unknown_process_has_no_request() {
    let mut pm = ProcessManager::new();
    assert_eq!(pm.request_timer_resolution(0x4444, true), STATUS_INVALID_HANDLE);
}
