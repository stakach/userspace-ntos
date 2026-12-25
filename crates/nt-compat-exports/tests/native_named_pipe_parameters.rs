//! npfs sees the caller's own NAMED_PIPE_CREATE_PARAMETERS (#1137).

const SERVICES: &str = include_str!("../../../components/ntos-executive/src/exec_handler.rs");
const MAILSLOT: &str = include_str!("../../../components/ntos-executive/src/exec_mailslot.rs");
const PUBLISH: &str = "pub(crate) unsafe fn publish_registered_create(";
const DRIVER: &str = include_str!("../../../components/ntos-executive/src/driver_launch.rs");

fn between<'a>(source: &'a str, start: &str, end: &str) -> &'a str {
    let rest = source.split_once(start).unwrap_or_else(|| panic!("missing {start}")).1;
    rest.split_once(end).unwrap_or_else(|| panic!("missing {end}")).0
}

#[test]
fn the_service_passes_every_pipe_argument() {
    let service = between(
        SERVICES,
        "NativeService::NtCreateNamedPipeFile => unsafe {",
        "NativeService::NtDeviceIoControlFile => unsafe {",
    );
    for (field, argument) in [
        ("pipe_type", 7),
        ("read_mode", 8),
        ("completion_mode", 9),
        ("maximum_instances", 10),
        ("inbound_quota", 11),
        ("outbound_quota", 12),
    ] {
        let expected = format!("{field}: nt_ulong_arg(args[{argument}])");
        assert!(service.contains(&expected), "{expected}");
    }
    let timeout = service.find("capture_optional_large_integer(args[13])").unwrap();
    let validate = service.find("endpoint.validate(").unwrap();
    let name = service.find("capture_file_object_attributes(").unwrap();
    assert!(timeout < validate && validate < name, "IopCreateFile checks before it parses");
}

#[test]
fn the_component_copies_the_request_block() {
    let create = between(
        DRIVER,
        "let named_pipe_parameters =",
        "WdmIoStackParameters::Create {",
    );
    assert!(create.contains("nt_io_abi::create_endpoint_size(request.major)"));
    assert!(create.contains("request.create_endpoint"));
    assert!(!create.contains("write_unaligned("), "no field is filled in here");
}

#[test]
fn a_mailslot_create_goes_to_the_driver_that_owns_the_name() {
    let service = between(MAILSLOT, "fn nt_create_mailslot_file_service(", "fn create_mailslot_from");
    let order = [
        "capture_optional_large_integer(args[7])",
        ".validate(",
        "probe_copy_output(self.pi, args[0], 8)",
        "capture_file_object_attributes(args[2])",
        "resolve_hosted_device_file_name(",
        "Kind::Mailslot(parameters)",
    ]
    .map(|step| service.find(step).unwrap_or_else(|| panic!("missing {step}")));
    assert!(order.is_sorted(), "IopCreateFile checks and captures before it parses");
    assert!(service.contains("quota: nt_ulong_arg(args[5])"));
    assert!(service.contains("maximum_message_size: nt_ulong_arg(args[6])"));
    assert!(!MAILSLOT.contains("MailSlot\""), "the device comes from the name");
    // It has no pipe-name metadata, so its handle is bound like any other CREATE's.
    let ordinary = between(SERVICES, PUBLISH, "bind_reserved_file_handle(");
    assert!(ordinary.contains("major::IRP_MJ_CREATE | major::IRP_MJ_CREATE_MAILSLOT"));
}
