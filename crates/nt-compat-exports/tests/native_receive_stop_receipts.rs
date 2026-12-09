//! #727 PR 1: each Receive-child stop records one structured receipt in the loop exit, not
//! only trace text. The receipt names the sub-cause and is printed by the post-loop report.

const BODY: &str = include_str!("../../../components/ntos-executive/src/executor/body.rs");
const ADMISSION: &str = include_str!("../../../components/ntos-executive/src/executor/admission.rs");
const RECEIVE: &str = include_str!("../../../components/ntos-executive/src/executor/receive.rs");
const MAINTENANCE: &str =
    include_str!("../../../components/ntos-executive/src/executor/maintenance.rs");
const LOOP_STATE: &str =
    include_str!("../../../components/ntos-executive/src/executor/loop_state.rs");
const POST_LOOP: &str = include_str!("../../../components/ntos-executive/src/diag/post_loop.rs");
const INGRESS: &str = include_str!("../../../components/ntos-executive/src/executive_ingress.rs");
const SEC_IMAGE: &str =
    include_str!("../../../components/ntos-executive/src/service_sec_image.rs");
const PAGEIN: &str = include_str!("../../../components/ntos-executive/src/receive_child_pagein.rs");
const PAGEIN_WORK: &str =
    include_str!("../../../components/ntos-executive/src/native_image_pagein_work.rs");

/// Body of one `fn name(` or `fn name<` item, by brace matching from its signature.
fn function<'a>(source: &'a str, name: &str) -> &'a str {
    let start = source.find(&format!("fn {name}("))
        .or_else(|| source.find(&format!("fn {name}<")))
        .unwrap_or_else(|| panic!("fn {name}"));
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
    panic!("unterminated fn {name}");
}

const REASONS: [&str; 6] = [
    "receive-page-boundary-retained",
    "receive-child-fault-retained",
    "receive-child-ack-retained",
    "receive-page-holder-retained",
    "receive-child-pagein-identity",
    "receive-child-pagein-shot",
];

#[test]
fn the_loop_exit_retains_one_structured_receive_stop() {
    assert!(LOOP_STATE.contains("receive_stop: Option<ReceiveStopReceipt>"),
        "the exit owns the structured receipt, not only a reason string");
    let record = function(LOOP_STATE, "record_receive_stop");
    assert!(record.contains("self.record(receipt.reason())")
        && record.contains("self.receive_stop = Some(receipt)"));
    let at = LOOP_STATE.find("fn record_receive_stop(").unwrap();
    assert!(LOOP_STATE[at.saturating_sub(40)..at].contains("#[track_caller]"),
        "the site line stays the caller's");
    assert!(POST_LOOP.contains("receive_stop") && POST_LOOP.contains("[receive-stop]"),
        "the post-loop report prints the receipt and its class");
}

#[test]
fn every_receive_child_stop_records_its_receipt() {
    for (source, variant) in [
        (BODY, "ReceiveStopReceipt::PageBoundary"),
        (ADMISSION, "ReceiveStopReceipt::ChildFault"),
        (ADMISSION, "ReceiveStopReceipt::ChildAck"),
        (RECEIVE, "ReceiveStopReceipt::PageHolder"),
        (MAINTENANCE, "ReceiveStopReceipt::PageInIdentity"),
        (RECEIVE, "ReceiveStopReceipt::PageInShot"),
    ] {
        assert!(source.contains(variant), "{variant} is recorded at its site");
    }
    for source in [BODY, ADMISSION, RECEIVE, MAINTENANCE] {
        for reason in REASONS {
            assert!(!source.contains(&format!("record(b\"{reason}\")")),
                "{reason} must be recorded through its structured receipt");
            assert!(!source.contains(&format!("fail(exit, b\"{reason}\")")),
                "{reason} must be recorded through its structured receipt");
        }
    }
}

#[test]
fn the_page_busy_retry_cannot_return_a_message() {
    let retry = function(INGRESS, "retry_page_busy_boundary");
    assert!(retry.contains("-> PageBusyRetry"), "the retry has its own return type");
    assert!(!retry.contains("ReceiveOutcome::"), "Message and Empty are unrepresentable");
    let serve = function(BODY, "serve");
    assert!(!serve.contains("Outcome::Message") && !serve.contains("Outcome::Empty"));
}

#[test]
fn retained_receives_name_their_retention() {
    assert!(INGRESS.contains("RetainedFailure(ReceiveRetention)"));
    let waiting = function(INGRESS, "receive_waiting");
    assert!(!waiting.contains("ReceiveOutcome::RetainedFailure;"),
        "every retained return names its cause");
    for cause in ["HandoffExcluded", "Boundary(refusal)", "UnsettledChild", "ReceiveError"] {
        assert!(waiting.contains(&format!("ReceiveRetention::{cause}")), "{cause}");
    }
}

#[test]
fn the_ack_receipt_separates_acknowledged_from_not_delivered() {
    let admission = function(ADMISSION, "admit");
    assert!(admission.contains("child_ack_row("),
        "the ACK stop observes how far the child's Reply got");
    let fault = function(SEC_IMAGE, "service_receive_child_fault");
    assert!(fault.contains("-> Result<ReceiveChildFaultOutcome, ChildFaultStop>"));
    assert!(fault.contains("ChildFaultEffect::NoEffect")
        && fault.contains("ChildFaultEffect::Unproven"),
        "fault receipts say whether a service ran");
}

#[test]
fn the_pagein_receipts_name_their_sub_cause() {
    let prepare = function(PAGEIN, "prepare_receive");
    assert!(prepare.contains("Result<(), ReceiveWakeRefusal>"));
    let wake = function(PAGEIN, "prepare_receive_with_holder_deadline");
    for refusal in ["NoDeadline", "HolderExpired", "TimerUnavailable", "TimerProgramFailed"] {
        assert!(wake.contains(&format!("ReceiveWakeRefusal::{refusal}")), "{refusal}");
    }
    let action = function(PAGEIN_WORK, "receive_child_root_action");
    assert!(action.contains("ReplyStillEntered"),
        "a delivery still entered after SettleFirst is named apart from A1");
    assert!(MAINTENANCE.contains("Action::RefuseIdentity(stop)"),
        "the refusal's own receipt (A1 or A2) is recorded");
    for stop in ["RetainedChildRedelivered", "UnrelatedDeferRefused"] {
        assert!(MAINTENANCE.contains(&format!("PageInIdentityStop::{stop}")), "{stop}");
    }
}
