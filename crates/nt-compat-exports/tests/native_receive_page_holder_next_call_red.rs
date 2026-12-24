//! KVM 47649353516: a selected Receive child needed dispatch 93's page while its
//! exact ServiceWait was ACKed but had no retained next Call. The ordinary root
//! selector is gated by that child, so only the current page holder may be driven.

const HOLDER: &str = include_str!("../../../components/ntos-executive/src/component_resume_receive_page.rs");
const RESUME: &str = include_str!("../../../components/ntos-executive/src/component_resume.rs");
const LOOP: &str = include_str!("../../../components/ntos-executive/src/executor/receive.rs");
const BODY: &str = include_str!("../../../components/ntos-executive/src/executor/body.rs");
const INGRESS: &str = include_str!("../../../components/ntos-executive/src/executive_ingress.rs");
const HOSTED: &str = include_str!("../../../components/ntos-executive/src/component_ingress_hosted.rs");
const REPLY_PARK: &str = include_str!("../../../components/ntos-executive/src/root_reply_park.rs");
const TIMER: &str = include_str!("../../../components/ntos-executive/src/receive_child_pagein.rs");

fn body<'a>(source: &'a str, function: &str) -> &'a str {
    source.split_once(function).and_then(|(_, tail)| tail.split_once("\n}\n"))
        .map(|(body, _)| body).expect("native function")
}

#[test]
fn held_page_capture_retries_before_old_event_maintenance() {
    let busy = body(LOOP, "pub(super) unsafe fn page_busy_turn(");
    assert!(busy.contains("pending_page_busy = Some(blocker)"),
        "a captured Call must retain a retry checkpoint before ending the turn");

    let turn = body(BODY, "unsafe fn serve(");
    let retry = turn.find("pending_page_busy.take()")
        .expect("held child must intercept the next turn");
    let maintenance = turn.find("loop_maintenance::maintain(lp, rescan)")
        .expect("ordinary maintenance remains available after the child settles");
    assert!(retry < maintenance, "old event maintenance must not run before held-child retry");

    let boundary = body(INGRESS, "pub(crate) unsafe fn retry_page_busy_boundary(");
    assert!(boundary.contains("owns_parked_receive_child(")
        && boundary.contains("take_outer_boundary("),
        "retry may claim only the same physical child settlement");
    for forbidden in ["release_hosted_reply(", "install_hosted_reply(", "runtime::receive("] {
        assert!(!boundary.contains(forbidden), "held-child retry must not run {forbidden}");
    }
}

#[test]
fn exact_waiting_page_holder_can_select_only_after_its_next_call_is_retained() {
    let progress = body(HOLDER, "pub(crate) unsafe fn progress_receive_page_holder(");
    let select = progress.find("select_exact_page_holder_service_wait(")
        .expect("PageBusy must select the authenticated holder's ready ServiceWait");
    let search = progress.find("next_resumable_if(").expect("exact selected-holder search");
    assert!(select < search, "Waiting ServiceWait must be selected before resume search");

    let exact = body(HOLDER, "unsafe fn select_exact_page_holder_service_wait(");
    for guard in [
        "SharedPageCurrentHolder::Active(identity)",
        "pending_is_page_holder(hosted.pending, identity)",
        "SuspensionKey::service_wait(yielded.token)",
        "yielded.route.identity().lane != identity.dispatch.lane",
    ] {
        assert!(exact.contains(guard), "holder selection lacks {guard}");
    }
    assert!(exact.contains("select_ready_service_wait("),
        "holder selection must reuse the ACK + retained next-Call admission");

    let common = body(RESUME, "unsafe fn select_ready_service_wait(");
    assert!(common.contains("resume_service_component_wait("),
        "the exact native wait must revalidate Reply, token and retained next Call");
    assert!(common.find("resume_service_component_wait(").unwrap()
        < common.find(".select(").expect("typed frame selection"));
}

#[test]
fn held_page_wait_acquires_a_call_without_releasing_the_selected_child() {
    let busy = body(LOOP, "pub(super) unsafe fn page_busy_turn(");
    let evidence = busy.find("page_holder_wait_evidence(")
        .expect("the current holder must provide exact wait evidence");
    let permit = busy.find("receive_page_holder_ingress.permit(")
        .expect("the finite child gate must issue a move-only permit");
    let acquire = busy.find("receive_page_holder_call(")
        .expect("PageBusy must acquire the holder's physical next Call");
    let terminal = busy.find("[receive-page-holder-acquire] terminal-stage=")
        .expect("terminal refusal must distinguish selector, permit and native capture");
    assert!(evidence < permit && permit < acquire && acquire < terminal,
        "the native receive must follow the exact holder proof and finite permit");

    let exact_child = body(HOSTED, "pub(crate) unsafe fn receive_child_pending_exact(");
    // Any definite completion recycles the exact Reply: ACK, restart or cancellation (#727 7c).
    for proof in ["receive.barrier.admission_key()", "parent.identity()", "row.completion.is_some()", "selected(row)", "!receive.state.is_rejected()", "row.recycled.as_ref()"] {
        assert!(exact_child.contains(proof), "the selected child proof lacks {proof}");
    }

    let call = body(INGRESS, "pub(crate) unsafe fn receive_page_holder_call(");
    let check_child = call.find("owns_parked_receive_child(")
        .expect("the permit must still name the held physical child");
    let check_wait = call.find("service_wait_page_holder_witness(")
        .expect("the permit must still name the same ACKed physical wait");
    let timer = call.find("prepare_holder_call_receive(")
        .expect("the blocking receive must have a finite timer wake");
    let receive = call.find("runtime::receive(IngressExecutionOwner::Idle, ROOT_THREAD_CAP, true, false)")
        .expect("shared ingress must retain each physical arrival before dispatch");
    assert!(check_child < receive && check_wait < receive && timer < receive,
        "revalidate the child and wait, then arm the timer, before receiving");
    for forbidden in ["take_outer_boundary(", "release_hosted_reply(", "install_hosted_reply(", "service_autonomous("] {
        assert!(!call.contains(forbidden), "holder capture must not run {forbidden}");
    }

    let notification = body(TIMER, "pub(crate) unsafe fn service_holder_call_notification(");
    assert!(notification.contains("ack_held_receive_timer("));
    assert!(notification.contains("latch_hosted_irq_badge("));
    for forbidden in ["redrive_receive_child(", "drain_pending_hosted_irqs(", "drain_hosted_driver_dpcs("] {
        assert!(!notification.contains(forbidden), "holder notification must defer {forbidden}");
    }
}

#[test]
fn acknowledged_receive_child_keeps_its_reply_with_a_vacant_root_selector() {
    // A parked hosted Reply remains owned after the root selector clears. ACK moves the
    // exact child into the recycled row; neither phase restores it to REPLY_MAIN_SLOT.
    assert!(REPLY_PARK.contains("REPLY_MAIN_SLOT.store(0, Ordering::Relaxed)"));
    let ack = body(HOSTED, "unsafe fn finish_acknowledged(");
    assert!(ack.contains("row.recycled = Some(ready)"));
    let child = body(HOSTED, "pub(crate) unsafe fn receive_child_pending_exact(");
    assert!(child.contains("row.recycled.as_ref()")
        && child.contains("row.completion.is_some()")
        && child.contains("parent.identity() == key.parent"));

    assert!(INGRESS.contains("unsafe fn owns_parked_receive_child("),
        "the ACKed parked child needs one exact authority gate with a vacant root selector");
    let owned = body(INGRESS, "unsafe fn owns_parked_receive_child(");
    assert!(owned.contains("receive_child_pending_exact(key)")
        && owned.contains("owns_hosted_reply(key.child.reply())")
        && owned.contains("REPLY_MAIN_SLOT.load(Ordering::Relaxed) == 0"),
        "the exact recycled child owns its Reply while the root selector is vacant");
    assert!(!owned.contains("== key.child.reply()")
        && !owned.contains("!= key.child.reply()"),
        "a parked child Reply cannot be the current root main Reply");
    let call = body(INGRESS, "pub(crate) unsafe fn receive_page_holder_call(");
    let retry = body(INGRESS, "pub(crate) unsafe fn retry_page_busy_boundary(");
    assert!(call.contains("owns_parked_receive_child(child)"));
    assert!(retry.contains("owns_parked_receive_child(key)"));
}
