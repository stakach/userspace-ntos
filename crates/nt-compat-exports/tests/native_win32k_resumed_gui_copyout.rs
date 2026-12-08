//! #671 B2.2: a provider-wait, LPC-wait or service-wait resume that pauses on a GUI copyout
//! keeps its exact page until the ordinary GUI copyout owner has captured it. The frame stays
//! Resuming, and the owner finishes it through the same `finish_hosted_resume`; the pause
//! is never reduced to a status.

const GLUE: &str = include_str!("../../../components/ntos-executive/src/win32k_glue.rs");
const RECEIVE: &str = include_str!("../../../components/ntos-executive/src/win32k_receive.rs");
const EXECUTE: &str =
    include_str!("../../../components/ntos-executive/src/component_resume_execute.rs");
const RESUME: &str = include_str!("../../../components/ntos-executive/src/component_resume.rs");
const OWNER: &str =
    include_str!("../../../components/ntos-executive/src/ordinary_gui_copyout_owner.rs");

fn body<'a>(source: &'a str, signature: &str) -> &'a str {
    let start = source
        .find(signature)
        .unwrap_or_else(|| panic!("{signature}"));
    let end = source[start..]
        .find("\n}\n")
        .unwrap_or_else(|| panic!("{signature} end"));
    &source[start..start + end]
}

fn before(body: &str, first: &str, second: &str) -> bool {
    match (body.find(first), body.find(second)) {
        (Some(first), Some(second)) => first < second,
        _ => false,
    }
}

/// (source, signature, page settlement, the owned GUI return, what makes it nested)
const OWNED: [(&str, &str, &str, &str, &str); 3] = [
    (
        GLUE,
        "pub(crate) unsafe fn resume_suspended_provider_wait_component(",
        "settle_pump_page(",
        "ProviderWaitResume::GuiCopyoutPending(pump, channel)",
        "!pending.nested_user_callback",
    ),
    (
        GLUE,
        "pub(crate) unsafe fn resume_suspended_lpc_wait_component(",
        "settle_pump_page(",
        "LpcWaitPumpCompletion::GuiCopyoutPending(pump, channel)",
        "!pending.nested_user_callback",
    ),
    (
        RECEIVE,
        // #703: the returned ServiceWait pump is classified in its own frame.
        "unsafe fn classify_resumed_service_wait(",
        "settle_service_wait_pump_page(",
        "ServiceWaitPumpCompletion::GuiCopyoutPending(pump, channel)",
        "pending.snapshot.callback_token.is_none()",
    ),
];

#[test]
fn a_resumed_gui_copyout_classifies_before_its_page_is_settled() {
    for (source, signature, settle, owned, ordinary) in OWNED {
        let body = body(source, signature);
        assert!(
            before(body, "let pause = pump.pause().resumed();", settle),
            "{signature} classifies before settling its page"
        );
        let flat = body.split_whitespace().collect::<Vec<_>>().join(" ");
        assert!(
            flat.contains(&format!(
                "let gui_owned = pause == ResumePumpPause::GuiCopyoutPending && {ordinary};"
            )),
            "{signature} owns only an ordinary GUI copyout"
        );
        let guarded = body
            .find("if !gui_owned {")
            .unwrap_or_else(|| panic!("{signature} keeps an owned GUI page"));
        assert!(
            before(&body[guarded..], "if !gui_owned {", settle),
            "{signature}"
        );
        let returned = body
            .find("if gui_owned {")
            .unwrap_or_else(|| panic!("{signature} returns an owned GUI copyout"));
        let arm = &body[returned..returned + body[returned..].find("\n    }").unwrap()];
        assert!(arm.contains(owned), "{signature} hands back {owned}");
        assert!(
            !arm.contains("Failed("),
            "{signature} never fails a GUI copyout"
        );
        assert!(
            before(body, "if gui_owned {", "capture_win32k_dispatch_return(")
                || !body.contains("capture_win32k_dispatch_return("),
            "{signature} leaves the dispatch return to the GUI owner"
        );
    }
}

#[test]
fn a_nested_or_receive_gui_copyout_stays_retained() {
    for (source, signature) in [
        (
            GLUE,
            "pub(crate) unsafe fn resume_suspended_provider_wait_component(",
        ),
        (
            GLUE,
            "pub(crate) unsafe fn resume_suspended_lpc_wait_component(",
        ),
        (RECEIVE, "unsafe fn classify_resumed_service_wait("),
        (
            RECEIVE,
            "pub(crate) unsafe fn resume_suspended_receive_component(",
        ),
    ] {
        let body = body(source, signature);
        let at = body
            .find("retained @ (ResumePumpPause::RootIngress")
            .unwrap_or_else(|| panic!("{signature}"));
        let pattern = body[at..].split_once("=>").unwrap().0;
        assert!(
            pattern.contains("ResumePumpPause::GuiCopyoutPending"),
            "{signature} retains a GUI copyout it does not own"
        );
    }
}

#[test]
fn the_resume_reserves_the_gui_owner_and_hands_the_frame_over() {
    let run = body(EXECUTE, "pub(crate) unsafe fn run_hosted(");
    assert!(before(
        run,
        "ordinary_gui_copyout_owner::Reservation::new()",
        ".begin_resume("
    ));
    // #703: each continuation kind pumps in its own frame after run_hosted claimed it.
    let run = &EXECUTE[EXECUTE.find("pub(crate) unsafe fn run_hosted(").unwrap()
        ..EXECUTE.find("pub(crate) unsafe fn resume_gui_copyout(").unwrap()];
    for completion in [
        "win32k_glue::ProviderWaitResume::GuiCopyoutPending(pump, channel)",
        "win32k_glue::LpcWaitPumpCompletion::GuiCopyoutPending(pump, channel)",
        "win32k_glue::ServiceWaitPumpCompletion::GuiCopyoutPending(pump, channel)",
    ] {
        let at = run
            .find(completion)
            .unwrap_or_else(|| panic!("{completion}"));
        assert!(
            run[at..at + 300].contains("ComponentPumpCompletion::GuiCopyoutPending("),
            "{completion}"
        );
    }
    let finish = body(EXECUTE, "unsafe fn finish_hosted_resume(");
    let arm = finish
        .split_once("ComponentPumpCompletion::GuiCopyoutPending(")
        .expect("finish owns a resumed GUI copyout")
        .1;
    let arm = &arm[..arm.find("\n        ComponentPumpCompletion::").unwrap()];
    assert!(arm.contains("retain_gui_copyout(row, origin, ticket, previous, pump, channel, evidence)"));
    let arm = body(EXECUTE, "unsafe fn retain_gui_copyout(");
    assert!(arm.contains("win32k_glue::retain_resumed_gui_copyout("));
    assert!(arm.contains("ComponentSuspensionRuntimeOutcome::Parked"));
    assert!(arm.contains("component_terminal::retain_paused_pump("));
    assert!(!arm.contains("Failed("));
    let retain = body(GLUE, "pub(crate) unsafe fn retain_resumed_gui_copyout(");
    assert!(
        before(
            retain,
            "ordinary_gui_copyout_owner::retain_resumed(",
            "settle_pump_page("
        ),
        "the owner captures the page before it is parked"
    );
}

#[test]
fn the_gui_owner_finishes_a_resumed_frame_through_its_own_key() {
    let drive = body(EXECUTE, "pub(crate) unsafe fn resume_gui_copyout(");
    let mut at = 0;
    for step in [
        "use win32k_glue::ordinary_gui_copyout_owner as gui;",
        "gui::resumed_origin(ticket)",
        "nt_component_suspension::SuspensionPhase::Resuming",
        "frame.owner != origin.owner || frame.admission_sequence != origin.admission_sequence",
        "CallbackTransfer::reserve()",
        "EvidenceReservation::reserve()",
        "gui::resume_capture_and_reply(ticket)",
        "finish_gui_copyout(",
        "gui::retire_resumed(ticket)",
    ] {
        let next = drive[at..]
            .find(step)
            .unwrap_or_else(|| panic!("resume_gui_copyout: {step}"));
        at += next + step.len();
    }
    // #703: the captured copyout is classified and finished in its own frame.
    let finish = body(EXECUTE, "unsafe fn finish_gui_copyout(");
    let mut at = 0;
    for step in [
        "ordinary_gui_copyout_owner::classify_once(ticket)",
        "component_completion(",
        "finish_hosted_resume(",
    ] {
        let next = finish[at..]
            .find(step)
            .unwrap_or_else(|| panic!("finish_gui_copyout: {step}"));
        at += next + step.len();
    }
    assert!(OWNER.contains("Resumed(ResumedOrigin)"));
    assert!(body(OWNER, "pub(crate) unsafe fn pending_dispatch(").contains("Origin::Unattached"));
    let retry = &RESUME[RESUME
        .find("if let Some(ticket) = win32k_glue::ordinary_gui_copyout_owner::next_retry()")
        .unwrap()..];
    let retry = &retry[..retry.find("\n    }\n").unwrap()];
    assert!(retry.contains("execute::resume_gui_copyout(handler, ticket)"));
    assert!(retry.contains("super::run_ordinary_gui_copyout(ticket, handler)"));
}

/// A resumed service wait keeps its HandlerReturn page contract through the GUI owner.
#[test]
fn a_resumed_service_wait_gui_copyout_keeps_its_page_contract() {
    let finish = body(EXECUTE, "unsafe fn finish_hosted_resume(");
    assert!(finish
        .contains("service_wait: matches!(previous, PendingComponentDispatch::ServiceWait(_)),"));
    let classify = body(
        GLUE,
        "pub(crate) unsafe fn classify_ordinary_gui_copyout_result(",
    );
    assert!(before(
        classify,
        "if service_wait {\n        settle_service_wait_pump_page(",
        "} else {\n        settle_pump_page("
    ));
    assert!(OWNER.contains("Origin::Resumed(ResumedOrigin { service_wait: true, .. })"));
}
