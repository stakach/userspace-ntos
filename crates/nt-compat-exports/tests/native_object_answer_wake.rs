//! An answered Object Manager request is used at the next root receive, not at the next retry
//! (#1083).
//!
//! The object service puts its answer in the shared ring and signals only a client that waits
//! there. `NtOpenDirectoryObject` and the directory `NtClose` never wait there, so each request
//! was found by a 100 ms poll, and the close then waited 100 ms more before its Reply.

#[path = "../../../components/ntos-executive/src/answer_retry_gate.rs"]
mod answer_retry_gate;

use answer_retry_gate::RetryGate;

const MAIN: &str = include_str!("../../../components/ntos-executive/src/main.rs");
const SERVICE: &str = include_str!("../../../components/ntos-executive/src/service_sec_image.rs");
const WAKE: &str = include_str!("../../../components/ntos-executive/src/object_answer_wake.rs");
const OPEN: &str =
    include_str!("../../../components/ntos-executive/src/native_directory_open_work.rs");
const EFFECT: &str =
    include_str!("../../../components/ntos-executive/src/native_directory_effect_work.rs");
const TARGET: &str =
    include_str!("../../../components/ntos-executive/src/native_file_target_open_work.rs");
const BROKER: &str =
    include_str!("../../../components/ntos-executive/src/provider_directory_broker.rs");

const RETRY: u64 = 1_000_000;

fn body<'a>(source: &'a str, signature: &str) -> &'a str {
    source
        .split_once(signature)
        .unwrap_or_else(|| panic!("no {signature}"))
        .1
        .split_once("\n}\n")
        .unwrap()
        .0
}

fn method<'a>(source: &'a str, signature: &str) -> &'a str {
    source
        .split_once(signature)
        .unwrap_or_else(|| panic!("no {signature}"))
        .1
        .split_once("\n    }\n")
        .unwrap()
        .0
}

#[test]
fn a_step_that_moved_makes_the_next_one_due_at_once() {
    let gate = RetryGate::new();
    gate.after_pass(500, true, RETRY);
    assert!(gate.due(500));
    gate.after_pass(500, false, RETRY);
    assert!(!gate.due(500 + RETRY - 1));
    assert!(gate.due(500 + RETRY));
}

#[test]
fn an_answer_only_ever_moves_the_deadline_earlier() {
    let gate = RetryGate::new();
    gate.after_pass(0, false, RETRY);
    gate.wake(700);
    assert_eq!(gate.deadline(), 700);
    gate.wake(900);
    assert_eq!(gate.deadline(), 700, "an earlier wake is kept");
}

#[test]
fn the_first_request_of_an_idle_owner_is_due_from_its_arrival() {
    // The timer census reported a request as 163 s late: the owner had been idle for so long, and
    // the deadline of its last pass was still there (#637).
    let gate = RetryGate::new();
    gate.after_pass(500, true, RETRY);
    gate.request_added(9_000_000, true);
    assert_eq!(gate.deadline(), 9_000_000);
    // A request that joins others does not hide how long they have been due.
    gate.request_added(9_500_000, false);
    assert_eq!(gate.deadline(), 9_000_000);
    gate.after_pass(9_500_000, false, RETRY);
    gate.request_added(9_600_000, false);
    assert_eq!(gate.deadline(), 9_600_000);
}

#[test]
fn every_queue_tells_the_gate_whether_it_was_idle() {
    for (owner, source, gate) in [
        ("open", OPEN, "RETRY"),
        ("effect", EFFECT, "EFFECT_RETRY"),
        ("target", TARGET, "RETRY"),
    ] {
        let park = source.split_once("pub(crate) unsafe fn park").unwrap().1;
        let park = park.split_once("\n}\n").unwrap().0;
        let idle = park.find("let idle = ").unwrap_or_else(|| panic!("{owner} asks first"));
        let push = park.find(".push(work)").unwrap();
        let added = park
            .find(&format!("{gate}.request_added(monotonic_time_100ns(), idle)"))
            .unwrap_or_else(|| panic!("{owner} starts its gate"));
        assert!(idle < push && push < added, "{owner}");
    }
}

#[test]
fn a_detached_close_and_the_broker_start_their_idle_gate_too() {
    // Handles closed at process exit do not go through `park`: 162 s late in the guest (#637).
    let wake = EFFECT.split_once("pub(crate) fn wake_now()").unwrap().1;
    let wake = wake.split_once("\n}\n").unwrap().0;
    assert!(wake.contains("let idle = !HAS_DETACHED.swap(true, Ordering::AcqRel);"));
    assert!(wake.contains("DETACHED_RETRY.request_added(monotonic_time_100ns(), idle);"));

    for (entry, join) in [
        ("unsafe fn submit_publish(", "self.pending[index].publish = Some("),
        ("unsafe fn submit_effect(", "self.effects.push("),
    ] {
        let body = BROKER.split_once(entry).unwrap_or_else(|| panic!("no {entry}")).1;
        let body = body.split_once("\n    }\n").unwrap().0;
        let idle = body.find("let idle = !self.has_timed_work();").unwrap_or_else(|| panic!("{entry}"));
        let join = body.find(join).unwrap_or_else(|| panic!("{entry} joins"));
        let added = body.find("RETRY.request_added(crate::monotonic_time_100ns(), idle);").unwrap();
        assert!(idle < join && join < added, "{entry}");
    }
}

#[test]
fn a_close_no_longer_costs_two_retry_periods() {
    // Submit (no progress yet), answer at 300, take it, then deliver the Reply.
    let gate = RetryGate::new();
    gate.after_pass(0, false, RETRY);
    gate.wake(300);
    assert!(gate.due(300));
    gate.after_pass(300, true, RETRY);
    assert!(gate.due(300), "the Reply follows in the next pass");
}

#[test]
fn the_receive_boundary_collects_the_answer_before_it_prepares_to_block() {
    let prepare = body(SERVICE, "unsafe fn prepare_service_receive(");
    let collect = prepare
        .find("crate::object_answer_wake::collect_before_receive();")
        .expect("the root collects an owned answer before it blocks");
    // Ticks consumed by that short wait must still be drained by `prepare_receive`.
    let looped = prepare.find("loop {").unwrap();
    let ready = prepare
        .find("component_resume::prepare_receive(handler)")
        .unwrap();
    assert!(looped < collect && collect < ready);
}

#[test]
fn an_answer_wakes_every_object_request_owner_once() {
    let collect = body(WAKE, "pub(crate) unsafe fn collect_before_receive() {");
    let settle = collect
        .find("crate::settle_owned_object_request();")
        .unwrap();
    // A level test would spin on an answer whose owner is quarantined and never takes it.
    let edge = collect
        .find("if !ANSWERED.swap(false, Ordering::AcqRel)")
        .expect("one wake per answer");
    assert!(settle < edge);
    for owner in [
        "native_directory_open_work",
        "native_directory_effect_work",
        "native_file_target_open_work",
        "provider_directory_broker",
    ] {
        let call = format!("crate::{owner}::object_answered(now);");
        assert!(collect.find(&call).is_some_and(|at| at > edge), "{owner}");
    }
    assert!(OPEN.contains("RETRY.wake(now)"));
    assert!(TARGET.contains("RETRY.wake(now)"));
    assert!(BROKER.contains("RETRY.wake(now)"));
    let effect = body(EFFECT, "pub(crate) fn object_answered(now: u64) {");
    assert!(
        effect.contains("DETACHED_RETRY.wake(now)") && effect.contains("EFFECT_RETRY.wake(now)")
    );
}

#[test]
fn an_answer_taken_early_by_a_borrowed_call_also_counts() {
    // A borrowed call copies the owned answer out of the shared frame first. Its owner is then
    // as ready as if the receive boundary had taken it.
    let park = method(MAIN, "    fn park_owned_terminal_before_raw(&mut self) -> bool {");
    let parked = park.find(".park_active_owned(request_id, terminal)").unwrap();
    assert!(park
        .find("object_answer_wake::note_answered();")
        .is_some_and(|at| at > parked));
}

#[test]
fn each_owner_schedules_its_next_pass_from_what_the_last_one_did() {
    let open = body(OPEN, "pub(crate) unsafe fn redrive(");
    assert!(open.contains("RETRY.after_pass(monotonic_time_100ns(), moved, delay)"));
    let target = body(TARGET, "pub(crate) unsafe fn redrive(");
    assert!(target.contains("RETRY.after_pass(monotonic_time_100ns(), moved, RETRY_100NS)"));
    assert!(body(EFFECT, "fn schedule_detached(").contains("DETACHED_RETRY.after_pass("));
    assert!(body(EFFECT, "fn schedule_effects(").contains("EFFECT_RETRY.after_pass("));
}
