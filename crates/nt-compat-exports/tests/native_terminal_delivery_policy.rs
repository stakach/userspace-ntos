//! #671: the hosted terminal drain delivers and retires through the one host-tested policy in
//! `nt_user_host::terminal_delivery`, never through its own reading of the lane token.

const TERMINAL: &str = include_str!("../../../components/ntos-executive/src/component_terminal.rs");

fn body<'a>(source: &'a str, signature: &str) -> &'a str {
    let start = source
        .find(signature)
        .unwrap_or_else(|| panic!("{signature}"));
    let end = source[start..]
        .find("\n}\n")
        .unwrap_or_else(|| panic!("{signature} end"));
    &source[start..start + end]
}

#[test]
fn the_drain_routes_each_ready_stage_through_the_policy() {
    let drain = body(TERMINAL, "unsafe fn drain_for(");
    assert!(drain.contains(
        "match stage_route(hosted_terminal_shape(step), stage == TerminalStage::Output) {"
    ));
    assert!(!drain.contains("if identity.external_token().is_some() {"));
    let shape = body(TERMINAL, "unsafe fn hosted_terminal_shape(");
    assert!(shape.contains("callback_attached: payload.callback.is_some(),"));
}

#[test]
fn retirement_takes_its_external_return_from_the_policy() {
    let retire = body(TERMINAL, "unsafe fn retire_acknowledged(");
    assert!(retire.contains("let action = if let Some(external) = external_return(shape) {"));
    assert!(!retire.contains("if let Some(token) = identity.external_token() {"));
}

/// KVM evidence: a terminal that names an external token reports the retire action it took.
#[test]
fn a_tokened_terminal_reports_its_retire_action() {
    let retire = body(TERMINAL, "unsafe fn retire_acknowledged(");
    let shared = retire.find("let is_shared =").expect("shared check");
    let receipt = retire.find("trace_external_retire(identity, &continuation.pending, shared.map(|(_, _, action)| action));")
        .expect("retire receipt");
    assert!(receipt < shared, "the receipt precedes every refusal");
    let trace = body(TERMINAL, "fn trace_external_retire(");
    assert!(trace.contains("let Some(token) = identity.external_token() else { return; };"));
    assert!(trace.contains("EXTERNAL_RETIRE_TRACES.fetch_add(1, Ordering::Relaxed) >= 64"));
    for action in ["b\"repark\"", "b\"continue-repark\"", "b\"complete\"", "b\"none\""] {
        assert!(trace.contains(action), "{action}");
    }
}
