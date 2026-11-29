//! An acknowledged GUI Reply may receive another GUI copyout packet on the same dispatch.
//! That packet owns a new physical shared publication, not the first packet's saved page.

const OWNER: &str = include_str!("../../../components/ntos-executive/src/ordinary_gui_copyout_owner.rs");

#[test]
fn subsequent_gui_packet_captures_and_parks_its_own_page() {
    let begin = OWNER.find("pub(crate) unsafe fn resume_capture_and_reply(").unwrap();
    let end = OWNER[begin..].find("pub(crate) unsafe fn next_retry(").unwrap() + begin;
    let reply = &OWNER[begin..end];
    let followup = &reply[reply.find("Ok(next) if next.gui_copyout_pending.is_some() || next.gui_copyout_reply.is_some()").unwrap()..];
    let capture = followup.find("try_capture_exact_shared_resume_snapshot(")
        .expect("capture the new physical page while it is authoritative");
    let settle = followup.find("settle_pump_page(")
        .expect("park the new publication before a Busy retry or another dispatch");
    let reset = followup.find("row.page_restored = false")
        .expect("next Reply must restore its own saved page");
    assert!(capture < settle && settle < reset,
        "capture, settle, and reset must occur in physical effect order");
}
