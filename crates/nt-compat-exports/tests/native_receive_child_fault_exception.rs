//! #727 7a: a selected Receive child whose page fault definitely fails gets its exception. It
//! must not end the service loop, and its held parent settles as after a Reply.

const ADMISSION: &str = include_str!("../../../components/ntos-executive/src/executor/admission.rs");
const SEC_IMAGE: &str = include_str!("../../../components/ntos-executive/src/service_sec_image.rs");
const RESIDENCY: &str =
    include_str!("../../../components/ntos-executive/src/exec_private_residency.rs");

fn between<'a>(source: &'a str, start: &str, end: &str) -> &'a str {
    let at = source.find(start).unwrap_or_else(|| panic!("missing {start}"));
    let len = source[at..].find(end).unwrap_or_else(|| panic!("missing {end}"));
    &source[at..at + len]
}

fn service() -> &'static str {
    between(SEC_IMAGE, "unsafe fn service_receive_child_fault(", "\n}\n")
}

fn child_turn() -> &'static str {
    between(ADMISSION, "match service_receive_child_fault(", "lp.exit.iters += 1;")
}

#[test]
fn a_definite_failure_reaches_the_threads_handlers_and_settles_the_parent() {
    let raise = between(child_turn(), "Ok(ReceiveChildFaultOutcome::Raise { outcome, undelivered })", "Err(stop)");
    let deliver = raise.find("deliver(").expect("the exception goes to the thread");
    let restarted = raise.find("Delivery::Restarted").expect("a delivered exception");
    assert!(deliver < restarted, "{raise}");
    assert!(!raise.contains("deliver_to_user(") && !raise.contains("finalize_service_loop_state("),
        "the parent is still held: no deferred work runs before its boundary");
    assert!(child_turn().contains("crate::executive_ingress::receive(child_reply)"),
        "a restarted child sends no Reply; the receive takes its parent's boundary");
}

#[test]
fn an_undelivered_exception_keeps_the_child_and_parent_retained() {
    let raise = between(child_turn(), "Ok(ReceiveChildFaultOutcome::Raise { outcome, undelivered })", "Err(stop)");
    assert!(raise.contains("Delivery::NotDelivered"), "{raise}");
    assert!(raise.contains("retain_child_fault(&mut lp.exit, undelivered)"), "{raise}");
}

#[test]
fn a_changed_mapping_restarts_the_instruction() {
    assert!(child_turn().contains("Ok(ReceiveChildFaultOutcome::Stale)"));
    let service = service();
    assert!(service.matches("Ok(ReceiveChildFaultOutcome::Stale)").count() >= 3,
        "each capture kind can go stale");
    assert!(service.contains("pagefile_work::is_away(binding.pi, image.page)"),
        "an image page's private copy that moved out is not read from the image again");
    let resident = between(RESIDENCY, "pub(crate) unsafe fn service_captured_private_read_fault(",
        "\n    }\n");
    assert!(resident.contains("Result<ResidentReadFaultService, u32>")
        && resident.contains("ResidentReadFaultService::Stale"), "{resident}");
}

#[test]
fn the_service_classifies_failures_and_raises_stack_overflow() {
    let service = service();
    assert!(service.contains("service_failure("), "{service}");
    assert!(service.contains("PageFaultOutcome::from_access_fault_status("));
    assert!(service.contains("PageFaultOutcome::StackOverflow"));
}

/// 7b: the process ends through the shared termination turn, which cancels the child's Call and
/// so settles the held parent. Nothing is quarantined and the loop keeps running.
#[test]
fn an_uncertain_fault_terminates_the_childs_process() {
    let end = between(child_turn(), "Ok(ReceiveChildFaultOutcome::Terminate { refused })", "Err(stop)");
    assert!(end.contains("terminate_for_exception("), "{end}");
    assert!(end.contains("STATUS_IN_PAGE_ERROR"), "{end}");
    assert!(end.contains("retain_child_fault(&mut lp.exit, refused)"),
        "a refused termination keeps the named stop");
}

#[test]
fn a_refused_page_in_admission_is_classified_like_any_failed_page() {
    let service = service();
    let submit = &service[service.find("submit_receive_child(").unwrap()..];
    let submit = &submit[..submit.find("service_native_image_page_residency").unwrap()];
    assert!(submit.contains("Err(status) => return failed(Capture::NativeImage, status)"), "{submit}");
}
