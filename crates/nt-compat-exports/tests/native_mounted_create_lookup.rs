//! Run the executive's mounted CREATE ownership tests on the host.

extern crate alloc;

#[path = "../../../components/ntos-executive/src/mounted_create_lookup.rs"]
mod mounted_create_lookup;

#[test]
fn actual_lookup_receipt_retains_request_kind_and_bounded_terminal_sample() {
    let trace = include_str!("../../../components/ntos-executive/src/mounted_create_owner_trace.rs");
    let progress = trace.split_once("pub(crate) fn lookup_progress(").unwrap().1
        .split_once("fn print_elapsed_ms(").unwrap().0;
    assert!(progress.contains("directory-cache/fat-cache/directory-physical/fat-physical="),
        "the real exact mounted CREATE receipt must identify what the aggregate counts mean");
    assert!(progress.contains("terminal="), "distinguish final counts from progress samples");
    assert!(progress.contains("LOOKUP_TERMINAL_SAMPLES"),
        "an accepted terminal needs its own finite receipt budget");
}

#[test]
fn actual_lookup_receipt_discloses_contiguous_cached_link_evidence() {
    let trace = include_str!("../../../components/ntos-executive/src/mounted_create_owner_trace.rs");
    let progress = trace.split_once("pub(crate) fn lookup_progress(").unwrap().1
        .split_once("fn print_elapsed_ms(").unwrap().0;
    assert!(progress.contains("cached-contiguous-fat-links/same-fat-sector="));
}

#[test]
fn actual_lookup_receipt_is_one_standalone_serial_record() {
    let trace = include_str!("../../../components/ntos-executive/src/mounted_create_owner_trace.rs");
    let progress = trace.split_once("pub(crate) fn lookup_progress(").unwrap().1
        .split_once("fn print_elapsed_ms(").unwrap().0;
    assert_eq!(progress.matches("print_exact_line(format_args!(").count(), 1);
    assert!(!progress.contains("crate::print_str(") && !progress.contains("crate::print_u64("),
        "the complete measurement must survive unrelated partial serial output");
}
