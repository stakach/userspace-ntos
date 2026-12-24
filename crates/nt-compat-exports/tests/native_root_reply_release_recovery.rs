//! A process exit may leave a received Call's physical Reply unresolved.
//! Root receive must preserve that Reply and continue only with a fresh offered cap.

const INGRESS: &str = include_str!("../../../components/ntos-executive/src/executive_ingress.rs");

fn function_body<'a>(source: &'a str, signature: &str) -> &'a str {
    source.split_once(signature).expect(signature).1
        .split("\n}\n").next().expect("function end")
}

#[test]
fn refused_hosted_release_quarantines_the_exact_reply_before_receive() {
    let receive = INGRESS
        .split_once("pub(crate) unsafe fn receive_waiting(")
        .expect("root receive")
        .1
        .split_once("pub(crate) unsafe fn reply_receive(")
        .expect("root receive boundary")
        .0;
    assert!(!receive.contains("release_hosted_reply(reply_cptr).expect("));
    assert!(receive.contains("quarantine_current_hosted_reply()"));
    assert!(receive.contains("RetainedFailure"));
}

#[test]
fn uncertain_root_reply_quarantines_exact_owner_before_fresh_receive() {
    let ordinary = function_body(INGRESS, "pub(crate) unsafe fn reply_receive_waiting(");
    let observed = function_body(INGRESS, "pub(crate) unsafe fn reply_receive_observed(");
    let after_reply = function_body(INGRESS, "unsafe fn receive_after_reply(");

    assert!(ordinary.contains("let delivered = client_reply_on(")
        && ordinary.contains("receive_after_reply(reply_cptr, delivered, blocking, scope)"));
    assert!(observed.contains("let observation = client_reply_on_observed(")
        && observed.contains("receive_after_reply(reply_cptr, observation.delivered(), blocking, scope)"));
    let refusal = after_reply.split_once("if !delivered {")
        .expect("refused Reply is handled before receiving").1;
    let fresh_receive = refusal.find("return receive_waiting(0, blocking, retry_scope)").expect("fresh Reply slot");
    // An executor receive stays one (#727 7e), but may no longer contain an autonomous exit.
    assert!(refusal[..fresh_receive].contains("ReceiveScope::Isolated => ReceiveScope::Isolated"));
    assert!(!refusal[..fresh_receive].contains("=> ReceiveScope::OrdinaryExecutor"));
    assert!(refusal[..fresh_receive].contains("ReceiveScope::FileEntryZwWait(_) | ReceiveScope::QueuedZwWait(_)"));
    assert!(refusal[..fresh_receive].contains("ReceiveScope::QueuedFileEntryZwWait { .. } => scope"));
    for guard in ["runtime::owns_hosted_reply(reply_cptr)",
        "REPLY_MAIN_SLOT.load(Ordering::Relaxed) == reply_cptr",
        "quarantine_current_hosted_reply()"] {
        assert!(refusal[..fresh_receive].contains(guard),
            "a refused Reply must retain its exact owner before a fresh receive: {guard}");
    }
    assert!(refusal.contains("return ReceiveOutcome::RetainedFailure"),
        "a refused Reply without a proven hosted owner must remain retained");
}

#[test]
fn receive_failure_retains_incomplete_ingress_without_panicking() {
    let receive = INGRESS
        .split_once("pub(crate) unsafe fn receive_waiting(")
        .expect("root receive")
        .1
        .split_once("pub(crate) unsafe fn reply_receive(")
        .expect("root receive boundary")
        .0;
    assert!(!receive.contains("panic!(\"unified executive ingress retained after receive failure\")"));
    assert!(!receive.contains(".expect(\"settled child retains its exact parent restoration permit\")"),
        "a rejected child settlement must return a retained failure without unwinding root ingress");
    assert!(receive.contains("return ReceiveOutcome::RetainedFailure"),
        "an unclassified or unretained Call must stay owned at the service boundary");
}

#[test]
fn retained_hosted_handoff_refusal_does_not_unwind_root_ingress() {
    let receive = INGRESS
        .split_once("pub(crate) unsafe fn receive_waiting(")
        .expect("root receive")
        .1
        .split_once("pub(crate) unsafe fn reply_receive(")
        .expect("root receive boundary")
        .0;
    assert!(receive.contains("match runtime::take_hosted_with("));
    assert!(!receive.contains(".expect(\"hosted ingress handoff retained after refusal\")"));
    assert!(receive.contains("return ReceiveOutcome::RetainedFailure"));
}
