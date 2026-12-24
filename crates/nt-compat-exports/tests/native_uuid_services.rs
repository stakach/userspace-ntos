//! #28: NtAllocateUuids, NtSetUuidSeed and ExUuidCreate share the kernel's one UUID allocator.

const UUID: &str = include_str!("../../../components/ntos-executive/src/exec_uuid.rs");
const DRIVER: &str = include_str!("../../../components/ntos-executive/src/hosted_driver_uuid.rs");
const HANDLER: &str = include_str!("../../../components/ntos-executive/src/exec_handler.rs");
const MAIN: &str = include_str!("../../../components/ntos-executive/src/main.rs");

fn body<'a>(source: &'a str, declaration: &str) -> &'a str {
    let start = source.find(declaration).unwrap_or_else(|| panic!("missing {declaration}"));
    let end = source[start..].find("\n    }\n").expect("function end");
    &source[start..start + end]
}

fn position(body: &str, needle: &str) -> usize {
    body.find(needle).unwrap_or_else(|| panic!("missing {needle}"))
}

#[test]
fn both_services_and_the_driver_export_use_one_allocator() {
    assert!(HANDLER.contains("NativeService::NtAllocateUuids => unsafe { self.nt_allocate_uuids(args) }"));
    assert!(HANDLER.contains("NativeService::NtSetUuidSeed => unsafe { self.nt_set_uuid_seed(args) }"));
    assert!(MAIN.contains("(NativeService::NtAllocateUuids, 0x408)"));
    assert!(DRIVER.contains("with_uuid_allocator("));
    assert!(!DRIVER.contains("static mut"));
}

#[test]
fn every_output_is_probed_before_time_is_consumed() {
    let allocate = body(UUID, "fn nt_allocate_uuids(");
    assert!(position(allocate, "probe_user_output(") < position(allocate, "allocate_range("));
}

/// ReactOS checks the caller's logon session before it reads the seed.
#[test]
fn only_the_system_logon_session_may_set_the_seed() {
    let seed = body(UUID, "fn nt_set_uuid_seed(");
    let token = position(seed, "authentication_id");
    let denied = position(seed, "STATUS_ACCESS_DENIED");
    let capture = position(seed, "capture_user::<6>(");
    let store = position(seed, "set_node(");
    assert!(token < denied && denied < capture && capture < store);
}
