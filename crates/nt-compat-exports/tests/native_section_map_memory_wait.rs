//! #984: win32k maps a large bitmap's section in steps of one page. When memory runs out in the
//! middle, the map waits for the pager, as NT5's page faults on such a view do.

const WORK: &str = include_str!("../../../components/ntos-executive/src/provider_section_map_work.rs");
const WAIT: &str = "if crate::low_memory::fault_must_wait() {";

fn phase(start: &str, end: &str) -> &'static str {
    let (_, advance) = WORK.split_once("unsafe fn advance(").expect("advance");
    let (_, body) = advance.split_once(start).expect(start);
    body.split_once(end).expect(end).0
}

fn at(body: &str, text: &str) -> usize {
    body.find(text).unwrap_or_else(|| panic!("{text}"))
}

/// A waiting step leaves the phase and the page as they are, so `redrive` repeats it later.
fn waits_without_effect(body: &str) {
    let (_, wait) = body.split_once(WAIT).unwrap();
    assert_eq!(wait.split_once('}').unwrap().0.trim(), "return;");
}

#[test]
fn a_map_waits_before_it_takes_a_new_page() {
    let frame = phase("Phase::Frame => {", "Phase::ReadPending(irp) => {");
    assert!(at(frame, "if cancelled {") < at(frame, WAIT), "a cancelled map never waits");
    assert!(at(frame, ".page_frame(") < at(frame, WAIT), "a page in memory needs no new one");
    assert!(at(frame, WAIT) < at(frame, "plan_data_section_read_window("));
    assert!(at(frame, WAIT) < at(frame, "service_generic_section_frame("));
    waits_without_effect(frame);
}

#[test]
fn a_map_keeps_the_bytes_it_read_while_it_waits() {
    let publish = phase("Phase::PublishFrame => {", "Phase::ReadyReply => {");
    assert!(at(publish, "if cancelled {") < at(publish, WAIT));
    assert!(at(publish, WAIT) < at(publish, "service_publish_section_frame_from_bytes("));
    waits_without_effect(publish);
}
