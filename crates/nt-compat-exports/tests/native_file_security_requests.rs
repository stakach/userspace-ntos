//! A file's security request goes to the file's driver. `nt-security` and `nt-io-manager` test
//! what the I/O manager makes of the answer; this keeps the native path whole.

const LAUNCH: &str = include_str!("../../../components/ntos-executive/src/driver_launch.rs");
const SECURITY: &str = include_str!("../../../components/ntos-executive/src/exec_file_security.rs");
const HANDLER: &str = include_str!("../../../components/ntos-executive/src/exec_handler.rs");
const DELIVERY: &str = include_str!("../../../components/ntos-executive/src/service_sec_image.rs");

#[test]
fn both_requests_are_sent_to_the_driver() {
    assert!(HANDLER.contains("self.query_file_driver_security("));
    assert!(HANDLER.contains("self.set_file_driver_security("));
    assert!(SECURITY.contains("self.dispatch_hosted_file_irp_for("));
    assert!(!SECURITY.contains("STATUS_NOT_IMPLEMENTED"));
}

#[test]
fn the_driver_sees_the_wdk_stack_parameters_and_its_whole_output_returns() {
    assert!(LAUNCH.contains("WdmIoStackParameters::QuerySecurity {"));
    assert!(LAUNCH.contains("security_descriptor: input_data,"));
    let output = &LAUNCH[LAUNCH.find("fn pending_irp_returns_read_bytes").unwrap()..];
    assert!(output[..900].contains("major::IRP_MJ_QUERY_SECURITY as u64"));
    assert_eq!(LAUNCH.matches("nt_io_manager::irp_output_transfer_len(major").count(), 2);
}

#[test]
fn a_pended_request_gives_the_same_answer_as_an_immediate_one() {
    let sent = SECURITY.find("unsafe fn send_file_security_request").unwrap();
    assert!(SECURITY[sent..].contains("PendingFileIoOperation::Security(request)"));
    assert!(SECURITY[sent..].contains("self.publish_file_security_answer("));
    assert!(DELIVERY.contains("nt_handler.publish_file_security_answer("));
}
