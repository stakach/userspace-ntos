//! #1326: a directory query reaches a hosted file system with its class, its pattern and its
//! flags. It used to be refused before the driver saw it, so `dir` listed nothing.

const DRIVER: &str = include_str!("../../../components/ntos-executive/src/driver_launch.rs");
const FILES: &str = include_str!("../../../components/ntos-executive/src/hosted_file_dispatch.rs");

fn function(source: &'static str, signature: &str) -> &'static str {
    let body = &source[source.find(signature).unwrap_or_else(|| panic!("{signature}"))..];
    &body[..body.find("\n}\n").unwrap()]
}

#[test]
fn a_query_is_not_refused_for_a_hosted_driver() {
    let query = function(DRIVER, "unsafe fn dispatch_hosted_file_directory_query_result_exact(");
    assert!(!query.contains("NOT_SUPPORTED"));
    assert!(query.contains("dispatch_external_irp_parameters_exact("));
    assert!(query.contains("IoParameters::QueryDirectory(parameters)"));
}

#[test]
fn the_class_and_the_filter_travel_in_the_code_word() {
    let code = function(DRIVER, "fn projection_fsctl(");
    assert!(code.contains("IoParameters::QueryDirectory(p) => p.information_class as u64"));
    assert!(code.contains("IoParameters::NotifyDirectory(p) => p.completion_filter as u64"));
}

#[test]
fn both_ways_into_a_driver_send_the_pattern() {
    for signature in ["pub(super) fn execute_kept(", "fn execute_retaining("] {
        let body = function(FILES, signature);
        let pattern = body.find("query_pattern(projection)").expect(signature);
        assert!(pattern < body.find("prepare_dispatch_request(").unwrap(), "{signature}");
    }
    assert!(function(DRIVER, "fn projection_uses_separate_output(")
        .contains("IoParameters::QueryDirectory(_)"), "the pattern may not overlap the output");
}

#[test]
fn the_driver_sees_a_query_stack_location() {
    let dispatch = DRIVER.split_once("unsafe fn run_irp_with_bank(").unwrap().1;
    let arm = dispatch.split_once("value if value as u8 == major::IRP_MJ_DIRECTORY_CONTROL").unwrap().1;
    let arm = arm.split_once("major::IRP_MJ_LOCK_CONTROL").unwrap().0;
    assert!(arm.contains("WdmIoStackParameters::QueryDirectory {"));
    assert!(arm.contains("WdmIoStackParameters::NotifyDirectory {"));
    let bound = dispatch.find("bind_query_pattern(").expect("the pattern's pointer is bound");
    assert!(bound < dispatch.find("if write_wdm_irp(").unwrap());
}
