//! KVM 51640934082, boot 2 (#612): the nested parent of dispatch 3683 was restored and entered
//! its receive half while CSRSS dispatch 94 held the win32k page. Nothing had been written, yet
//! the row was quarantined, its lane stayed running with no driver and the service loop stopped.

const NESTED: &str = include_str!("../../../components/ntos-executive/src/nested_restore_owner.rs");
const RECEIVE: &str = include_str!("../../../components/ntos-executive/src/win32k_receive.rs");

fn function<'a>(source: &'a str, name: &str) -> &'a str {
    let start = source.find(name).unwrap_or_else(|| panic!("{name} exists"));
    let body = &source[start..];
    &body[..body.find("\n}\n").expect("function ends at column zero")]
}

#[test]
fn a_parent_is_not_restored_while_another_dispatch_holds_its_page() {
    let run = function(NESTED, "unsafe fn run_one(");
    let busy = run.find("nested_receive_page_busy(")
        .expect("the row checks its page before any physical effect");
    let claim = run.find("begin_retry(").expect("the row claims its restore");
    let restore = run.find("restore_nested_parent(").expect("the row restores its parent");
    assert!(busy < claim && claim < restore,
        "a restored parent's lane runs, so the page holder could not run to release the page");
}

#[test]
fn a_busy_page_refusal_keeps_the_receive_retryable() {
    let resume = function(RECEIVE, "unsafe fn resume_suspended_nested_restore_receive(");
    let busy = resume.find("NestedReceiveRefusal::PageBusy")
        .expect("a busy page is reported apart from an uncertain receive");
    let entered = resume.find("component_pump_continue_nested_restore_receive(").unwrap();
    assert!(busy < entered, "only a refusal before the receive may be retried");
    assert!(resume.contains("select_and_restore_shared_resume_snapshot_outcome("),
        "the refusal must come from the outcome that certifies no effect");

    let enter = function(NESTED, "unsafe fn enter_nested_receive(");
    let arm = enter.find("Err(win32k_glue::NestedReceiveRefusal::PageBusy)")
        .expect("the row handles a busy page by itself");
    let keep = enter[arm..].find("refuse_receive_no_effects(").expect("the receive is kept");
    let fence = enter[arm..].find("quarantine_receive_traced(")
        .expect("every other refusal is still fenced");
    assert!(keep < fence);
}
