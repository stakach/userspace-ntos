//! The native stack trace must reserve each kind's first receipt only after
//! the selected root stack and exact owner have passed validation (#629).

const TRACE: &str = include_str!("../../../components/ntos-executive/src/hosted_win32k_source_nested_trace.rs");

#[test]
fn invalid_stack_samples_cannot_consume_first_valid_kind_receipts() {
    let trace = TRACE
        .split("pub(crate) fn trace_after_work(&self) {")
        .nth(1)
        .expect("native selected Work trace")
        .split("\n#[derive(Clone, Copy)]")
        .next()
        .unwrap();
    let validation = trace.find("let witness = match measure_selected_source_work(")
        .expect("exact root stack validation");
    let validated = trace.find("let headroom = witness.selected_headroom_bytes();")
        .expect("validated headroom");
    let first_kind = trace.find("SOURCE_STACK_KIND_SEEN.fetch_or(kind_bit")
        .expect("first valid kind reservation");
    let invalid = &trace[validation..validated];

    assert!(validation < validated && validated < first_kind);
    assert!(invalid.contains("Err(error) =>") && invalid.contains("return;"));
    assert!(!invalid.contains("SOURCE_STACK_KIND_SEEN"));
    assert!(trace.contains("should_trace_selected_source_work(sample, headroom, prior, first_of_kind)"));
}
