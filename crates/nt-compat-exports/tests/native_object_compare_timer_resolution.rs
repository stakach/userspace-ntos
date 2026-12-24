//! #28: NtCompareObjects, NtSetTimerResolution and NtQueryTimerResolution reach the executive at
//! the numbers ntdll issues, and the executive leaves their policy to `nt-process`.

const MAIN: &str = include_str!("../../../components/ntos-executive/src/main.rs");
const EXEC: &str = include_str!("../../../components/ntos-executive/src/exec_handler.rs");
const SERVICES: &str =
    include_str!("../../../components/ntos-executive/src/exec_object_compare_timer_resolution.rs");

fn body(name: &str) -> &'static str {
    let start = SERVICES.find(&format!("fn {name}(")).expect(name);
    let rest = &SERVICES[start..];
    &rest[..rest.find("\n    }\n").expect("method end")]
}

fn position(body: &str, needle: &str) -> usize {
    body.find(needle).unwrap_or_else(|| panic!("missing {needle}"))
}

#[test]
fn the_executive_registers_and_dispatches_each_service() {
    // `nt-syscall/tests/object_and_timer_services.rs` pins these numbers to ntdll's.
    for (name, number) in [
        ("NtCompareObjects", "0x301"),
        ("NtSetTimerResolution", "254"),
        ("NtQueryTimerResolution", "0x477"),
    ] {
        assert!(MAIN.contains(&format!("(NativeService::{name}, {number}),")), "{name}");
        assert!(EXEC.contains(&format!("NativeService::{name} =>")), "{name}");
    }
}

#[test]
fn comparison_uses_the_authenticated_caller() {
    let body = body("nt_compare_objects");
    assert!(position(body, "native_handle_caller(previous_mode)")
        < position(body, "compare_native_objects(caller, args[0], args[1])"));
}

#[test]
fn a_resolution_request_is_recorded_only_after_its_output_is_written() {
    // ReactOS ex/time.c updates EPROCESS.SetTimerResolution last, so a faulting output leaves
    // the process's request as it was.
    let body = body("nt_set_timer_resolution");
    assert!(position(body, "xas_write_u32(args[2], SYSTEM_TIME_INCREMENT_100NS)")
        < position(body, "request_timer_resolution("));
    assert!(body.contains("args[1] as u8 != 0"), "SetResolution is a BOOLEAN");
}

#[test]
fn a_resolution_query_probes_every_output_before_writing_one() {
    let body = body("nt_query_timer_resolution");
    assert!(position(body, "probe_user_output(") < position(body, "xas_write_u32("));
    assert!(body.contains("SYSTEM_TIME_INCREMENT_100NS"));
}
