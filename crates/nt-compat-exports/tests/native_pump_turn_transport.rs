//! #382 T1: one generic pump-turn transport. Root lends any pump turn to a pool member through
//! the same cell, park protocol and terminal; the CONNECT step is its first turn and runs
//! unchanged. Later turns (queued callback, AddDevice) add a selector variant, not a transport.

const TURN: &str =
    include_str!("../../../components/ntos-executive/src/executor/native_pump_turn.rs");
const POOL: &str =
    include_str!("../../../components/ntos-executive/src/executor/native_driver_turn_pool.rs");
const WORKER: &str =
    include_str!("../../../components/ntos-executive/src/executor/native_worker.rs");

/// Body of one function, by brace matching from its signature.
fn function<'a>(source: &'a str, signature: &str) -> &'a str {
    let start = source.find(signature).unwrap_or_else(|| panic!("{signature}"));
    let open = start + source[start..].find('{').expect("function body");
    let mut depth = 0usize;
    for (offset, byte) in source[open..].bytes().enumerate() {
        match byte {
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 { return &source[start..=open + offset]; }
            }
            _ => {}
        }
    }
    panic!("unterminated {signature}");
}

#[test]
fn every_pump_turn_shares_one_cell_and_one_driver() {
    assert!(WORKER.contains("pump_turn: pump_turn::PumpTurnCell,"),
        "a member has one turn cell, not one per turn kind");
    assert!(!WORKER.contains("ConnectTurnCell"));
    assert!(TURN.contains("pub(crate) enum PumpTurnSelector")
        && TURN.contains("pub(crate) enum PumpTurnProgress"),
        "a turn kind is a selector variant with its progress");
    let driver = function(TURN, "pub(crate) unsafe fn run_pump_turn(");
    assert!(driver.contains("selector: PumpTurnSelector")
        && driver.contains("Result<PumpTurnProgress, PumpTurnError>"));
    assert!(driver.contains("bind_turn_job(&run, endpoint_claim, turn)"),
        "the bound job names the selector's own RootTurn");
    assert!(!driver.contains("RootTurn::ConnectPump"),
        "the driver is not specific to one turn");
    assert!(!driver.contains("b\"connect-"),
        "the generic driver names its stages by turn, not by CONNECT");
    for helper in ["connect_cell(", "settle_connect_"] {
        assert!(!TURN.contains(helper), "{helper} belongs to the generic transport now");
    }
}

#[test]
fn the_connect_step_is_a_thin_turn_over_the_transport() {
    let connect = function(TURN, "pub(crate) unsafe fn run_connect_pump_turn(");
    assert!(connect.contains("require_root(b\"connect-pump-turn\")"));
    assert!(connect.contains("self.run_pump_turn(PumpTurnSelector::ConnectPump(selector))"));
    for transport in ["call_turn(", "accept_turn_parked(", "accept_turn_terminal(", "admit("] {
        assert!(!connect.contains(transport), "the CONNECT wrapper must not own {transport}");
    }
}

#[test]
fn the_member_runs_any_posted_turn_through_one_request() {
    let worker = function(POOL, "pub(super) fn worker_loop(");
    assert!(worker.contains("super::pump_turn::PUMP_TURN_REQUEST_INFO =>")
        && worker.contains("run_member_pump_turn(args, nonce)"));
    assert!(!worker.contains("CONNECT_REQUEST_INFO"));
    let member = function(TURN, "pub(super) unsafe fn run_member_pump_turn(");
    assert!(member.contains("PumpTurnSelector::ConnectPump(selector) =>")
        && member.contains("redrive_recorded_connect_pump(selector)"),
        "the member dispatches by selector variant");
}

#[test]
fn a_mismatched_progress_kind_is_never_returned_as_the_turns_result() {
    let driver = function(TURN, "unsafe fn settle_pump_terminal(");
    assert!(driver.contains("progress.turn() != turn"),
        "root accepts only the progress of the turn it posted");
}
