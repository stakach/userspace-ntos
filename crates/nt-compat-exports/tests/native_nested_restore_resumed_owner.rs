//! KVM 52046605609, boot 1 (#1243): a win32k call resumed after a provider wait ran nested file
//! work, and its parked lane could not be restored yet. A first dispatch hands that pause to the
//! nested restore owner; the resumed one had no owner and panicked in the terminal quarantine.

const OWNER: &str = include_str!("../../../components/ntos-executive/src/nested_restore_owner.rs");
const EXECUTE: &str =
    include_str!("../../../components/ntos-executive/src/component_resume_execute.rs");
const RESUME: &str = include_str!("../../../components/ntos-executive/src/component_resume.rs");
const RECEIVE: &str = include_str!("../../../components/ntos-executive/src/win32k_receive.rs");

fn body<'a>(source: &'a str, signature: &str) -> &'a str {
    let start = source.find(signature).unwrap_or_else(|| panic!("{signature} exists"));
    let body = &source[start..];
    &body[..body.find("\n}\n").expect("function ends at column zero")]
}

fn in_order(name: &str, body: &str, steps: &[&str]) {
    let mut at = 0;
    for step in steps {
        let next = body[at..].find(step).unwrap_or_else(|| panic!("{name}: {step}"));
        at += next + step.len();
    }
}

#[test]
fn a_resumed_nested_restore_pause_goes_to_the_nested_owner() {
    let finish = body(EXECUTE, "unsafe fn finish_hosted_resume(");
    let arm = finish
        .split_once("ComponentPumpCompletion::PauseRetained(previous, pump, channel, pause) =>")
        .expect("finish handles a paused pump")
        .1;
    in_order("finish_hosted_resume", arm, &[
        "ResumePumpPause::NestedRestore | ResumePumpPause::NestedRestoreQuarantined",
        "retain_nested_restore(",
        "retain_paused(row, previous, pump, channel, *pause, evidence)",
    ]);
    let retain = body(EXECUTE, "unsafe fn retain_nested_restore(");
    in_order("retain_nested_restore", retain, &[
        "try_capture_exact_shared_resume_snapshot(",
        "nested_restore_owner::retain_resumed(",
        "ComponentSuspensionRuntimeOutcome::Parked",
        "component_terminal::retain_paused_pump(",
    ]);
}

#[test]
fn every_resume_holds_a_nested_row_before_its_pump_enters() {
    let run = body(EXECUTE, "pub(crate) unsafe fn run_hosted(");
    in_order("run_hosted", run, &["nested_restore_owner::CapacityHold::new()", ".begin_resume("]);
    let receive = body(EXECUTE, "pub(crate) unsafe fn run_receive(");
    in_order("run_receive", receive,
        &["nested_restore_owner::CapacityHold::new()", "prepare_receive("]);
    let gui = body(EXECUTE, "pub(crate) unsafe fn resume_gui_copyout(");
    in_order("resume_gui_copyout", gui,
        &["nested_restore_owner::CapacityHold::new()", "gui::resume_capture_and_reply(ticket)"]);
    // Another reservation may not take the slot a running pump holds.
    let reserve = body(OWNER, "pub(crate) unsafe fn reserve_capacity(");
    assert!(reserve.contains("HELD_ROWS"));
}

#[test]
fn the_nested_owner_finishes_a_resumed_frame_through_its_own_key() {
    let drive = body(EXECUTE, "pub(crate) unsafe fn resume_nested_restore(");
    in_order("resume_nested_restore", drive, &[
        "nested::resumed_origin(ticket)",
        "nt_component_suspension::SuspensionPhase::Resuming",
        "frame.owner != origin.owner || frame.admission_sequence != origin.admission_sequence",
        "EvidenceReservation::reserve()",
        "nested::settle_result(ticket)",
        "nested::take_callback_reservation(ticket)",
        "nested_completion(",
        "finish_hosted_resume(",
        "nested::retire_resumed(ticket)",
    ]);
    // A root row's transfers never see a resumed row, and the outer turn picks one route.
    let turn = body(RESUME, "unsafe fn drive_nested_restore(");
    in_order("drive_nested_restore", turn, &[
        "nested_restore_owner::run_one(ticket)",
        "nested_restore_owner::resumed_origin(ticket).is_some()",
        "execute::resume_nested_restore(handler, ticket)",
        "nested_restore_owner::settle_result(ticket)",
    ]);
}

#[test]
fn a_resumed_service_wait_keeps_its_page_contract_through_the_nested_owner() {
    let settle = body(RECEIVE, "unsafe fn settle_nested_restore_page(");
    in_order("settle_nested_restore_page", settle, &[
        "if pending.origin.service_wait {",
        "settle_service_wait_pump_page(",
        "settle_pump_page(",
    ]);
    for entry in ["unsafe fn resume_suspended_nested_restore_receive(",
        "unsafe fn resume_nested_gui_copyout_reply("]
    {
        assert!(body(RECEIVE, entry).contains("settle_nested_restore_page("), "{entry}");
    }
}
