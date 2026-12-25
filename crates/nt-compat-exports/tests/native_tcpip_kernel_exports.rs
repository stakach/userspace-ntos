//! The kernel exports LiberNT's `tcpip.sys` and `netio.sys` import (#1141).

const LIST: &str = include_str!("../src/ntoskrnl.rs");
const LAUNCH: &str = include_str!("../../../components/ntos-executive/src/driver_launch.rs");
const HANDLER: &str = include_str!("../../../components/ntos-executive/src/exec_handler.rs");
const CONTROL: &str =
    include_str!("../../../components/ntos-executive/src/hosted_driver_control_access.rs");
const FAST_MUTEX: &str =
    include_str!("../../../components/ntos-executive/src/hosted_driver_fast_mutex.rs");
const NAME: &str =
    include_str!("../../../components/ntos-executive/src/hosted_driver_process_image_name.rs");

#[test]
fn every_export_is_bound_and_listed() {
    for name in [
        "ExAcquireFastMutexUnsafe",
        "ExReleaseFastMutexUnsafe",
        "IoCreateDeviceSecure",
        "IoValidateDeviceIoControlAccess",
        "RtlDowncaseUnicodeChar",
        "RtlInitUnicodeStringEx",
        "RtlValidSid",
        "SeLocateProcessImageName",
        "atoi",
        "islower",
        "isspace",
        "isxdigit",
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

#[test]
fn an_unsafe_fast_mutex_acquire_leaves_the_irql_and_the_saved_irql_alone() {
    let body = |name: &str| {
        let start = FAST_MUTEX.find(&format!("fn {name}(")).unwrap();
        &FAST_MUTEX[start..start + FAST_MUTEX[start..].find("\n}\n").unwrap()]
    };
    for name in ["acquire_unsafe", "release_unsafe"] {
        assert!(!body(name).contains("irql") && !body(name).contains("IRQL"), "{name}");
    }
    assert!(body("acquire").contains("acquire_unsafe(mutex)"));
    assert!(body("release").contains("release_unsafe(mutex)"));
}

#[test]
fn a_refused_image_names_every_import_it_lacks() {
    let start = LAUNCH.find("// Patch the IAT: resolve each provider DLL").unwrap();
    let walk = &LAUNCH[start..start + LAUNCH[start..].find("Some((entry_rva, size_of_image))").unwrap()];
    assert!(walk.contains("unresolved = true;"));
    assert!(walk.contains("if unresolved {\n        return None;"));
}
