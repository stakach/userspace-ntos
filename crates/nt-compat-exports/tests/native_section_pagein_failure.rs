//! #727: a mapped-file page-in that cannot complete ends its fault with an exception, as an
//! image page-in does. MmAccessFault returns the read's status and KiPageFault raises it.

const SECTION: &str = include_str!("../../../components/ntos-executive/src/section_pagein_work.rs");
const IMAGE: &str = include_str!("../../../components/ntos-executive/src/native_image_pagein_work.rs");

fn arm<'a>(source: &'a str, from: &str, to: &str) -> &'a str {
    let start = source.find(from).unwrap_or_else(|| panic!("`{from}`"));
    let end = source[start..].find(to).unwrap_or_else(|| panic!("`{to}`")) + start;
    &source[start..end]
}

#[test]
fn a_failed_mapped_page_raises_before_any_thread_is_stopped() {
    let cancel = arm(SECTION, "        Phase::Cancel => {", "        Phase::Cancelled => {");
    let restart = cancel.find("restart_fault(").expect("a changed view restarts the instruction");
    let raise = cancel.find("raise_parked_page_fault(").expect("a failed read raises its exception");
    let stop = cancel.find("stop_and_cancel_hosted").expect("a dead thread's Call is cancelled");
    assert!(restart < raise && raise < stop);
    // An entered Reply may have been sent, so neither a restart, an exception nor a syscall
    // status follows it.
    assert_eq!(cancel.matches("!work.answer_spent").count(), 2, "{cancel}");
    let entered = arm(SECTION, "        Phase::ReplyEntered => {", "        Phase::ReplySent => {");
    assert!(entered.contains("work.answer_spent = true;\n                    work.phase = Phase::Cancel;"), "{entered}");
}

#[test]
fn every_failed_step_keeps_its_status() {
    let publish = arm(SECTION, "        Phase::Publish(_) => {", "        Phase::ReadyReply => {");
    assert!(publish.contains("work.failure = Some(status);"), "{publish}");
    let ready = arm(SECTION, "        Phase::ReadyReply => {", "        Phase::ReplyEntered => {");
    assert!(ready.contains("Err(status) => {\n                    work.failure = Some(status);"), "{ready}");
}

#[test]
fn both_page_ins_ask_one_question_about_a_gone_thread() {
    for source in [SECTION, IMAGE] {
        assert_eq!(source.matches("parked_page_fault::thread_gone(").count(), 1);
        assert!(source.contains("let cancelled = caller_gone(handler, work) || !valid(handler, work);"));
        assert!(source.contains("caller_gone(handler, &work)"), "a row with no context asks it too");
    }
}
