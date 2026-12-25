//! An open by absolute path is checked against the device's security before any driver sees it
//! (`IopParseDevice`, ReactOS `ntoskrnl/io/iomgr/file.c`).

const OPEN: &str = include_str!("../../../components/ntos-executive/src/exec_handler.rs");
const CREATE: &str = include_str!("../../../components/ntos-executive/src/exec_file_create.rs");
const MAILSLOT: &str = include_str!("../../../components/ntos-executive/src/exec_mailslot.rs");
const PARKED: &str =
    include_str!("../../../components/ntos-executive/src/native_file_target_open_work.rs");
const CHECK: &str = include_str!("../../../components/ntos-executive/src/exec_device_open.rs");

fn function<'a>(source: &'a str, name: &str) -> &'a str {
    let start = source.find(&format!("fn {name}(")).unwrap_or_else(|| panic!("{name} is missing"));
    let end = source[start + 1..].find("\n    }\n").expect("the function ends");
    &source[start..start + 1 + end]
}

#[test]
fn every_absolute_open_is_checked_before_a_driver_is_called() {
    for (source, name, provider) in [
        (OPEN, "nt_open_file_captured", "create_registered_driver_peer_file_from_resolved("),
        (CREATE, "nt_create_file_captured", "create_registered_driver_peer_file_from_resolved("),
        (MAILSLOT, "nt_create_mailslot_file_captured", "create_mailslot_from_target("),
    ] {
        let body = function(source, name);
        let check = body.find("authorize_absolute_file_open(").expect(name);
        assert!(check < body.find(provider).expect(name), "{name} calls a driver first");
        assert!(body[check..].contains("Err(status) => return status"), "{name} drops a refusal");
    }
    let pipe = &OPEN[OPEN.find("NativeService::NtCreateNamedPipeFile => ").unwrap()..];
    assert!(
        pipe.find("authorize_absolute_file_open(").unwrap()
            < pipe.find("self.npfs_create_file(").unwrap()
    );
}

#[test]
fn a_parked_lookup_keeps_the_mode_its_caller_had() {
    assert_eq!(PARKED.matches("work.previous_mode").count(), 4);
    for (source, name) in [
        (OPEN, "nt_open_file_service"),
        (CREATE, "nt_create_file_service"),
        (MAILSLOT, "nt_create_mailslot_file_service"),
    ] {
        let body = function(source, name);
        let parked = &body[body.find("native_file_target_open_work::capture(").expect(name)..];
        let call = &parked[..parked.find(") {").unwrap()];
        assert!(call.contains("previous_mode"), "{name} loses the previous mode");
    }
}

#[test]
fn only_a_kernel_mode_caller_skips_the_check_and_a_refusal_is_reported() {
    let body = function(CHECK, "authorize_named_device_open");
    let kernel = body.find("ProcessorMode::KernelMode").unwrap();
    let check = body.find("authorize_device_open(").unwrap();
    assert!(kernel < check);
    assert_eq!(body.matches("return Ok(desired_access)").count(), 1);
    assert!(body[check..].contains("DeniedObject::Device"));
}

#[test]
fn a_secure_create_with_bad_security_makes_no_device() {
    const LAUNCH: &str =
        include_str!("../../../components/ntos-executive/src/driver_launch.rs");
    let create = &LAUNCH[LAUNCH.find("if op == HOSTED_DEVICE_OP_CREATE || op ==").unwrap()..];
    let staged = create.find("staged_creator_descriptor(").expect("root reads the security");
    assert!(create[staged..].contains("Err(status) => return (status, 0, 0, 0)"));
    assert!(staged < create.find("io.create_device_secure(").unwrap());
    assert!(LAUNCH.contains("\"IoCreateDeviceSecure\","));
}
