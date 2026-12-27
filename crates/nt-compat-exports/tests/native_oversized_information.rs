//! A driver may report more bytes than the caller's buffer holds, for example to answer a size
//! query with success. NT passes that count on; only the copy is bounded (#1141).

const HANDLER: &str = include_str!("../../../components/ntos-executive/src/exec_handler.rs");
const DISPATCH: &str = include_str!("../../../components/ntos-executive/src/driver_launch.rs");
const DELIVERY: &str = include_str!("../../../components/ntos-executive/src/service_sec_image.rs");

#[test]
fn an_inline_completion_keeps_the_drivers_status_and_count() {
    assert_eq!(HANDLER.matches("copy_len > output.len()").count(), 0);
    assert_eq!(HANDLER.matches("completed > output.len() as u64").count(), 0);
    assert!(HANDLER.matches("completed_output_len(").count() >= 5, "four callers and the rule");
    let rule = HANDLER.split_once("fn completed_output_len(").expect("the rule").1;
    let rule = &rule[..rule.find("\n}\n").unwrap()];
    assert!(rule.contains("caller_output_transfer_len("));
}

/// A driver writes direct and neither output into the caller's buffer, and may complete with a
/// count of zero, as afd does for getsockname. Its caller must not find its own old bytes.
#[test]
fn a_nonbuffered_control_returns_what_its_driver_wrote() {
    let service = HANDLER.split_once("fn nt_device_io_control_file_service(").unwrap().1;
    let service = &service[..service.find("\n    }\n").unwrap()];
    assert!(service.contains("method != nt_io_abi::ioctl::METHOD_BUFFERED {\n            self.capture_user_into(args[8], &mut output)"),
        "bytes the driver leaves alone stay the caller's");
    assert!(service.contains("completed_output_len(\n                major::IRP_MJ_DEVICE_CONTROL, ioctl, status, information"));
    assert!(DELIVERY.contains("completed_output_len(\n                pending.major, pending.control_code, terminal_status"));
    let dispatch = DISPATCH
        .split_once("fn dispatch_external_irp_to_device_record_result_exact_with_origin(").unwrap().1;
    let dispatch = &dispatch[..dispatch.find("\n}\n").unwrap()];
    assert_eq!(dispatch.matches("output_len_for_caller(status, information)").count(), 2);
    assert!(dispatch.contains("caller_output_transfer_len("));
    assert!(dispatch.contains("ExternalFileIrpDispatchPolicy::for_file_request(major)"));
}

#[test]
fn a_pended_completion_cannot_stop_the_system_with_its_count() {
    assert!(!DELIVERY.contains("terminal File output exceeds delivery target"));
    assert!(DELIVERY.contains("completed_output_len("));
}

/// The queue for a busy driver takes every request a caller makes on a File, not one policy.
#[test]
fn a_busy_driver_never_becomes_the_status_of_a_callers_device_control() {
    let owners = include_str!("../../../components/ntos-executive/src/hosted_file_owners.rs");
    let queued = owners.split_once("row(id).queue_not_admitted = admission == Admission::Queue")
        .expect("queue decision").1.split_once(';').unwrap().0;
    assert!(queued.contains("policy.targets_open_file()"),
        "RED: a device control on a busy driver fails with STATUS_DEVICE_BUSY");
}
