//! A Receive child that ends by exception delivery or rundown settles its parent (#727 F1).
//!
//! A held Receive parent waits for its child's Call to end. Only a positive ACK used to settle
//! the child barrier: a definite context restart (the child's exception delivered) or a sealed
//! stop and cancellation (thread rundown) left the child pending for good, so the loop served
//! that child alone. Each definite end now mints its own settlement, and the parent's outer
//! boundary accepts any of them. The crate tests cover the settlement and the barrier; these
//! pins hold the executive to them.

const HOSTED: &str =
    include_str!("../../../components/ntos-executive/src/component_ingress_hosted.rs");

fn body<'a>(source: &'a str, declaration: &str) -> &'a str {
    let start = source.find(declaration).unwrap_or_else(|| panic!("missing {declaration}"));
    let end = source[start..].find("\n}\n").expect("end of function") + start;
    &source[start..end]
}

#[test]
fn a_definite_restart_settles_the_receive_child() {
    let restart = body(HOSTED, "pub(crate) unsafe fn restart_hosted(");
    let finish = restart.find(".finish_restarted_external_with_settlement(&mut row.call,")
        .expect("the restart finish issues its settlement");
    let completion = restart.find("row.completion = Some(Completion::Restarted);").unwrap();
    let settle = restart.find("settle_receive(row.binding, receive, settlement)")
        .expect("the restart settles a held Receive parent's child barrier");
    assert!(finish < completion && completion < settle, "{restart}");
}

#[test]
fn a_definite_cancellation_settles_the_receive_child() {
    let start = HOSTED.find(".finish_cancelled_external_with_settlement(&mut row.call,")
        .expect("the cancellation finish issues its settlement");
    let tail = &HOSTED[start..];
    let completion = tail.find("row.completion = Some(Completion::Cancelled);").unwrap();
    let settle = tail.find("settle_receive(row.binding, receive, settlement)")
        .expect("the cancellation settles a held Receive parent's child barrier");
    assert!(completion < settle && settle < tail.find("\n}\n").unwrap(), "{}", &tail[..settle]);
}

#[test]
fn the_outer_boundary_accepts_every_definite_child_completion() {
    let boundary = body(HOSTED, "pub(crate) unsafe fn take_outer_boundary()");
    assert!(boundary.contains(".filter(|row| row.completion.is_some())")
        && boundary.contains(".find(|receive| receive.state.is_selected())"),
        "an unsettled child is skipped; an acknowledged, restarted or cancelled one is not");
    assert!(!boundary.contains("Some(Completion::Acknowledged)"),
        "the boundary does not require a Reply ACK");
}

/// The scheduling hint agrees with the boundary, and so does the wait for the shared page: a
/// parent whose child ended by exception or cancellation waits for the page as after a Reply
/// (#727 7c). The exact child, its recycled Reply and its parent still have to match.
#[test]
fn the_boundary_hint_and_the_page_wait_accept_the_same_completions() {
    let ready = body(HOSTED, "pub(crate) unsafe fn outer_boundary_ready()");
    assert!(ready.contains("&& row.completion.is_some())"), "{ready}");
    assert!(!ready.contains("Completion::Acknowledged"), "the hint still requires a Reply ACK");
    let exact = body(HOSTED, "pub(crate) unsafe fn receive_child_pending_exact(");
    assert!(exact.contains("&& row.completion.is_some()"), "{exact}");
    assert!(exact.contains("row.admission == key.child") && exact.contains("key.parent"), "{exact}");
}
