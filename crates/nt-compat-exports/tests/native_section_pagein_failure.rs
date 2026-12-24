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
    assert!(cancel.contains("work.raise_refused"), "a refused raise is not repeated");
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
        assert!(source.contains("parked_page_fault::thread_gone("));
        assert!(!source.contains("ProcessState::Terminated"), "a second copy of the question");
    }
}
