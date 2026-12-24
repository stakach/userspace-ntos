//! #727 7e: a Receive parent whose page stays busy waits outside the loop instead of ending the
//! root. `native_receive_boundary_page_claim_red` runs the boundary itself.

const LOOP: &str = include_str!("../../../components/ntos-executive/src/executor/receive.rs");
const INGRESS: &str = include_str!("../../../components/ntos-executive/src/executive_ingress.rs");
const HOSTED: &str = include_str!("../../../components/ntos-executive/src/component_ingress_hosted.rs");

fn body<'a>(source: &'a str, declaration: &str) -> &'a str {
    let start = source.find(declaration).unwrap_or_else(|| panic!("`{declaration}`"));
    let end = source[start..].find("\n}\n").expect("end of item") + start;
    &source[start..end]
}

/// The terminal page-holder decision first tries to let the exact parent wait. Only a child
/// that is no longer the exact one still stops the root under its receipt.
#[test]
fn an_exhausted_page_holder_lets_the_parent_wait() {
    let busy = body(LOOP, "pub(super) unsafe fn page_busy_turn(");
    let wait = busy.find("let_receive_parent_wait(blocker)").expect("the parent waits");
    let rescan = wait + busy[wait..].find("return Turn::Rescan;")
        .expect("no event was received, so the next turn is a selection pass");
    let stop = busy.find("exit.record_receive_stop(").expect("the receipt of a changed child");
    assert!(rescan < stop, "{busy}");
    let transition = body(HOSTED, "pub(crate) unsafe fn let_receive_parent_wait(");
    let exact = transition.find("receive_child_pending_exact(key)").expect("the exact child");
    assert!(exact < transition.find(".wait_for_page()").expect("the transition"));
}

/// The boundary goes only to a receive whose caller restores it: an executor receive, with or
/// without a parked turn, but never a nested one or one that owns a File-entry receipt.
#[test]
fn only_an_executor_receive_takes_a_waiting_boundary() {
    let scope = body(INGRESS, "impl ReceiveScope {");
    assert!(scope.contains("matches!(self, Self::OrdinaryExecutor | Self::HeldExecutor)"), "{scope}");
    let waiting = body(INGRESS, "pub(crate) unsafe fn receive_waiting(");
    let gate = waiting.find("if scope.restores_waiting_parent() {").expect("the scope gate");
    let take = waiting.find("runtime::take_waiting_boundary()").expect("the boundary");
    let native = waiting.find("runtime::receive(IngressExecutionOwner::Idle").unwrap();
    assert!(gate < take && take < native, "the root never blocks before it tried the boundary");
    let prepare = body(LOOP, "unsafe fn prepare_receive(");
    assert!(prepare.contains("let mut scope = ReceiveScope::HeldExecutor;"), "{prepare}");
    let child = prepare.find("return ControlFlow::Continue((true, ReceiveScope::Isolated));")
        .expect("a page-in child's receive stays isolated");
    assert!(child < prepare.find("ReceiveScope::HeldExecutor").unwrap());
}
