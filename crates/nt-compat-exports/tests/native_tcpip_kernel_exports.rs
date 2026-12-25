//! The kernel exports LiberNT's `tcpip.sys` and `netio.sys` import (#1141).

const LIST: &str = include_str!("../src/ntoskrnl.rs");
const LAUNCH: &str = include_str!("../../../components/ntos-executive/src/driver_launch.rs");
const HANDLER: &str = include_str!("../../../components/ntos-executive/src/exec_handler.rs");
const CONTROL: &str =
    include_str!("../../../components/ntos-executive/src/hosted_driver_control_access.rs");
const NAME: &str =
    include_str!("../../../components/ntos-executive/src/hosted_driver_process_image_name.rs");

#[test]
fn every_export_is_bound_and_listed() {
    for name in [
        "IoCreateDeviceSecure",
        "IoValidateDeviceIoControlAccess",
        "RtlDowncaseUnicodeChar",
        "RtlInitUnicodeStringEx",
        "RtlValidSid",
        "SeLocateProcessImageName",
    ] {
        assert!(LAUNCH.contains(&format!("reg.bind(\n        \"{name}\",")), "{name} is not bound");
        assert!(LIST.contains(&format!("e(\"{name}\", Implemented")), "{name} is not listed");
    }
}

#[test]
fn a_control_request_tells_the_driver_what_its_sender_may_do() {
    assert_eq!(HANDLER.matches("match self.dispatch_hosted_file_control_for(").count(), 2);
    assert!(HANDLER.contains("nt_io_abi::ioctl::granted_access_flags(granted)"));
    assert!(CONTROL.contains("validate_access(major, requestor_mode == 0, flags, required)"));
}

#[test]
fn a_driver_can_name_only_a_process_it_holds() {
    let service = &NAME[NAME.find("pub(crate) unsafe fn service(").unwrap()..];
    assert!(
        service.find("authorized_process(").unwrap() < service.find("process_image_path(").unwrap()
    );
}
