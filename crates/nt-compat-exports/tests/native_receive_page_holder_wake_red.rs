//! #675 (KVM 47848473403b): the root exited `receive-page-holder-retained` (site 123) before the
//! desktop sealed. A Receive child waited for the shared page while winlogon's dispatch held it
//! and owed its provider's next Call. The holder-call receive armed the earliest of the
//! page-in, native block, DPC and holder deadlines. The child's finished page-in row kept a
//! past deadline, so every wake came about 1 ms later, and the 16-wake budget was spent in
//! 0.3 s instead of the intended 16 s.
//!
//! The rules, tested in `nt-user-host`: a holder-call receive arms only the holder's own
//! deadline (`receive_child_wake`), and the holder's window is time, not wakes. Pin that the
//! native receive uses both.

const PAGEIN: &str =
    include_str!("../../../components/ntos-executive/src/receive_child_pagein.rs");
const RECEIVE: &str = include_str!("../../../components/ntos-executive/src/executor/receive.rs");

fn body<'a>(source: &'a str, declaration: &str) -> &'a str {
    let start = source.find(declaration).unwrap_or_else(|| panic!("`{declaration}`"));
    let end = source[start..].find("\n}\n").expect("end of function") + start;
    &source[start..end]
}

#[test]
fn the_holder_call_shot_is_chosen_by_the_receive_child_wake_policy() {
    let prepare = body(PAGEIN, "unsafe fn prepare_receive_with_holder_deadline(");
    assert!(prepare.contains("receive_child_wake(now, [pagein, block, dpc], holder_deadline)"),
        "the shot must come from the tested wake policy");
    assert!(!prepare.contains(".min()"),
        "folding every deadline into one minimum lets a stale page-in deadline wake the holder call");
    assert!(prepare.contains("ReceiveChildWake::Holder(deadline)")
        && prepare.contains("DELAY_TIMER_SOURCE_RECEIVE_PAGE_HOLDER_CALL"));
}

#[test]
fn the_holder_ingress_window_is_measured_in_time() {
    let busy = body(RECEIVE, "pub(super) unsafe fn page_busy_turn(");
    assert!(busy.contains("blocker, pass.after, yielded, evidence, monotonic_time_100ns(),"),
        "the holder's window must be measured against the current time");
}
