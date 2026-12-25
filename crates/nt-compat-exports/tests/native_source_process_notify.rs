//! The released dxgkrnl eager init registers a process-exit callback. This regression keeps the
//! native import, authenticated broker, and terminal delivery hooked to the tested policy ledger.

#[test]
fn ps_process_exit_notify_is_bound_routed_and_drained_before_process_retirement() {
    let launch = include_str!("../../../components/ntos-executive/src/driver_launch.rs");
    let pump = include_str!("../../../components/ntos-executive/src/spawn_hosts.rs");
    let terminal = include_str!("../../../components/ntos-executive/src/exec_handler.rs");
    let adapter = include_str!("../../../components/ntos-executive/src/hosted_driver_process_notify.rs");

    assert!(launch.contains("mod hosted_driver_process_notify;"));
    assert!(launch.contains("\"PsSetCreateProcessNotifyRoutineEx\""));
    assert!(launch.contains("hosted_driver_process_notify::ps_set_create_process_notify_routine_ex"));
    assert!(launch.contains("hosted_driver_process_notify::publish_image"));
    assert!(launch.contains("hosted_driver_process_notify::blocks_instance_retirement"));
    assert!(launch.contains("hosted_driver_process_notify::retire_instance_images"));
    assert!(pump.contains("hosted_driver_process_notify::LABEL"));
    assert!(pump.contains("hosted_driver_process_notify::service"));
    assert!(terminal.contains("process_terminal_receipt::drain_hosted_process_exit_notifications(self)"));
    assert!(adapter.contains("register_process_exit_notify"));
    assert!(adapter.contains("complete_process_exit_notification"));
    assert!(adapter.contains("dispatch_hosted_component_target"));
}

/// A driver parked in a wait cannot take the callback, and its request page still belongs to the
/// parked dispatch (#1132). The refusal must reach the ledger as one, so the callback is sent later.
#[test]
fn a_busy_driver_is_neither_written_to_nor_forgotten() {
    let adapter = include_str!("../../../components/ntos-executive/src/hosted_driver_process_notify.rs");
    let from = adapter.find("unsafe fn dispatch_exit_notification(").unwrap();
    let dispatch = &adapter[from..from + adapter[from..].find("\n}\n").unwrap()];
    let ready = dispatch.find("local_admission_readiness(").expect("ask before preparing");
    let projected = dispatch.find("lookup_kernel_process_by_id(").unwrap();
    let sent = dispatch.find("dispatch_hosted_component_target_at_root(").unwrap();
    assert!(ready < projected && projected < sent);
    assert!(dispatch.contains("ProcessExitDispatchResult::NotEntered"));
    assert!(adapter.contains("release_process_exit_notification("));

    let launch = include_str!("../../../components/ntos-executive/src/driver_launch.rs");
    let from = launch.find("unsafe fn dispatch_hosted_component_target_at_root(").unwrap();
    let root = &launch[from..from + launch[from..].find("\n}\n").unwrap()];
    assert!(root.contains("refused_before_entry"));
}
