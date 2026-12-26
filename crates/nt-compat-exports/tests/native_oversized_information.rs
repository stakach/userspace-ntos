//! A driver may report more bytes than the caller's buffer holds, for example to answer a size
//! query with success. NT passes that count on; only the copy is bounded (#1141).

const HANDLER: &str = include_str!("../../../components/ntos-executive/src/exec_handler.rs");
const DELIVERY: &str = include_str!("../../../components/ntos-executive/src/service_sec_image.rs");

#[test]
fn an_inline_completion_keeps_the_drivers_status_and_count() {
    assert_eq!(HANDLER.matches("copy_len > output.len()").count(), 0);
    assert_eq!(HANDLER.matches("completed > output.len() as u64").count(), 0);
    assert!(HANDLER.matches("completed_output_len(").count() >= 5, "four callers and the rule");
    let rule = HANDLER.split_once("fn completed_output_len(").expect("the rule").1;
    let rule = &rule[..rule.find("\n}\n").unwrap()];
    assert!(rule.contains("file_io_status_copies_output(status)"));
    assert!(rule.contains("completion_output_transfer_len("));
}

#[test]
fn a_pended_completion_cannot_stop_the_system_with_its_count() {
    assert!(!DELIVERY.contains("terminal File output exceeds delivery target"));
    assert!(DELIVERY.contains("completed_output_len("));
}
