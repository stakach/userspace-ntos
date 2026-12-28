//! #615: a direct source IOCTL can finish while NtUserInitialize's physical page is parked.
//! A later service wait happened to restore it in one boot, but the one-monitor path has no
//! such extra wait. The validated direct terminal must hand its one-shot evidence to the
//! exact retained outer continuation before the Work owner is discarded.

const SOURCE: &str = include_str!(
    "../../../components/ntos-executive/src/hosted_kernel_win32k_source_ioctl.rs"
);
const HANDOFF: &str = include_str!(
    "../../../components/ntos-executive/src/component_direct_source_page.rs"
);
const PENDING: &str = include_str!(
    "../../../components/ntos-executive/src/win32k_pending_dispatch.rs"
);
const RECEIVE: &str = include_str!(
    "../../../components/ntos-executive/src/win32k_receive.rs"
);

fn between<'a>(source: &'a str, start: &str, end: &str) -> &'a str {
    source.split_once(start).expect("source entry").1
        .split_once(end).expect("following source entry").0
}

#[test]
fn direct_redrive_moves_the_validated_terminal_receipt_before_discarding_work() {
    let work = between(
        SOURCE,
        "unsafe fn advance(&mut self, handler: *mut ExecNtHandler, direct: bool,\n        hold_inline_terminal: bool) -> bool {",
        "/// Read-only progress of the exact retained inline terminal.",
    );
    assert!(work.find("if direct && !self.pending && self.terminal_ack_receipt.is_some()").unwrap()
        < work.rfind("self.retire()").unwrap(),
        "the direct service owner must not retire before its parent page handoff");
    let direct = between(
        SOURCE,
        "unsafe fn redrive_one(handler: *mut ExecNtHandler, nested_ready_only: bool) -> bool {",
        "unsafe fn retire_released_monitor_arrays() -> bool {",
    );
    let receipt = direct.find("terminal_ack_receipt.take()")
        .expect("RED: direct completion must move its validated terminal ACK out of Work");
    let handoff = direct.find("settle_direct_source_ioctl_terminal(")
        .expect("RED: the exact retained continuation must own direct child settlement");
    assert!(receipt < handoff,
        "the move-only receipt must reach its parent owner before Work is dropped");
    assert!(handoff < direct.find("done = work.retire()").unwrap(),
        "the in-flight parent must be physically restored before service retirement wakes it");
    assert!(direct.contains("if work.awaiting_page_handoff { false }")
        && direct.contains("work.terminal_ack_receipt = Some(settled.into_ack())")
        && direct.contains("work.indeterminate = true"),
        "Busy must retain the ACK without replay and uncertainty must fence the Work");
    assert!(SOURCE.contains("let done = work.advance(handler, false, false);"),
        "selected nested child settlement keeps its own physical checkpoint");
}

#[test]
fn sealed_stop_without_terminal_ack_cannot_fake_a_direct_child_settlement() {
    let discard = between(
        SOURCE,
        "unsafe fn deliver_terminal(&mut self) -> bool {",
        "unsafe fn accept_terminal_ack(&mut self) -> bool {",
    );
    assert!(discard.find("if self.discarding { return true; }").unwrap()
        < discard.find("self.terminal_ack_receipt = Some(receipt);").unwrap(),
        "a discarded packet cannot mint the validated terminal receipt");
    let stopped = between(
        SOURCE,
        "unsafe fn finish_stopped(&mut self, handler: *mut ExecNtHandler) -> bool {",
        "unsafe fn advance(&mut self, handler: *mut ExecNtHandler, direct: bool,\n        hold_inline_terminal: bool) -> bool {",
    );
    assert!(stopped.contains("retained_service_owner_stopped_at_broker(")
        && stopped.contains("self.discarding = true"),
        "only a sealed broker stop may retire without a direct terminal ACK");
}

#[test]
fn direct_terminal_handoff_uses_the_retained_service_wait_page_and_full_source_identity() {
    let pending = between(
        PENDING,
        "pub(crate) struct PendingServiceWaitDispatch {",
        "pub(super) static mut SERVICE_WAIT_PENDING_DISPATCH:",
    );
    assert!(pending.contains("SuspendedPumpSnapshot"));
    assert!(PENDING.contains("pub shared_resume: SharedResumeSnapshot"),
        "the continuation must retain the outer request, callback payload, and client context");

    let handoff = HANDOFF.split_once("fn settle_direct_source_ioctl_terminal(")
        .expect("RED: direct source terminal has an exact retained-continuation owner").1
        .split_once("\n}").expect("handoff body").0;
    assert!(HANDOFF.contains("COMPONENT_SUSPENSIONS")
        && HANDOFF.contains("continuation_mut(")
        && HANDOFF.contains("PendingComponentDispatch::ServiceWait"),
        "the generic Work cursor or global admission slot cannot select the parent page");
    let exact = between(HANDOFF, "fn exact_wait(", "pub(crate) unsafe fn restored_page_is_current(");
    for field in ["route", "dispatch", "reply", "token"] {
        assert!(exact.contains(field), "source {field} must be checked against the wait");
    }
    assert!(handoff.contains("claim_parked_page(")
        && handoff.contains("select_and_restore_claimed_page_snapshot(")
        && handoff.contains("State::Applied(key)"),
        "the exact page claim and applied restore must precede direct Work retirement");
    assert!(!HANDOFF.contains("source_ioctl_page_observation("),
        "diagnostic page values are not restoration authority");
    assert!(RECEIVE.contains("DirectSourcePageRestore::Applied(_)")
        && RECEIVE.contains("restored_page_is_current(pending)")
        && RECEIVE.contains("DirectSourcePageRestore::InFlight(_) => return ServiceWaitPumpCompletion::Fenced"),
        "the resumed wait must consume one already applied page, never restore it twice");
    let post_retire = between(
        HANDOFF,
        "pub(crate) unsafe fn restored_page_is_current(",
        "/// Return the exact retained frame's owner and full page",
    );
    assert!(!post_retire.contains("current_reply("),
        "post-retirement page proof must use the retained key and authority, not a retired Reply");
}
