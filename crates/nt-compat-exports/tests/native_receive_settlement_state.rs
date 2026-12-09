//! #727 PR 3: a Receive child's CALLS row has one settlement state, and every predicate
//! that gates the root's loop reads it through one accessor, `selected(row)`.
//! Refactor only: Selected and Rejected own the loop exactly as `!transferred` did.

const HOSTED: &str =
    include_str!("../../../components/ntos-executive/src/component_ingress_hosted.rs");

fn function(name: &str) -> &'static str {
    let start = HOSTED
        .find(&format!("fn {name}"))
        .unwrap_or_else(|| panic!("missing fn {name}"));
    let end = HOSTED[start..]
        .find("\n}\n")
        .unwrap_or_else(|| panic!("unclosed fn {name}"))
        + start;
    &HOSTED[start..end]
}

#[test]
fn the_row_has_one_settlement_state() {
    let row = HOSTED
        .split("struct ReceiveSettlement {")
        .nth(1)
        .expect("ReceiveSettlement")
        .split("\n}\n")
        .next()
        .unwrap();
    assert!(row.contains(
        "state: nt_user_host::receive_settlement_state::ReceiveSettlementState<\n        nt_component_suspension::ExternalSettlement,\n    >,"
    ));
    assert!(!row.contains("transferred:") && !row.contains("rejected:"));
    for field in ["receive.transferred", "receive.rejected", ".transferred = ", ".rejected = "] {
        assert!(!HOSTED.contains(field), "{field} is replaced by the settlement state");
    }
}

#[test]
fn every_loop_predicate_reads_the_selected_accessor() {
    let accessor = function("selected(row: &HostedCall) -> Option<&ReceiveSettlement>");
    assert!(accessor.contains(".filter(|receive| receive.state.is_selected())"));
    for predicate in [
        "receive_child_pending()",
        "pending_receive_child()",
        "receive_child_pending_exact(",
        "receive_child_is_current(",
        "receive_child_observation(",
        "receive_child_delivery_allowed(",
        "outer_boundary_ready()",
    ] {
        assert!(
            function(predicate).contains("selected(row)"),
            "{predicate} must derive from selected(row)",
        );
    }
    let take = function("take_outer_boundary()");
    assert!(take.contains("receive.state.is_rejected()"));
    assert!(take.contains("receive.state.transfer()"));
}

#[test]
fn a_refused_settlement_stays_in_the_state() {
    let settle = function("settle_receive(");
    assert!(settle.contains("receive.state.reject(settlement)"));
    let consumed = function("receive_settlement_consumed(");
    assert!(consumed.contains("receive.state.is_transferred() && receive.parent.is_none()"));
}
