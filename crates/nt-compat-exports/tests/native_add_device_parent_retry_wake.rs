//! #382 step D, KVM 47825354837 (main): a parked AddDevice whose parent restore is refused
//! (`RetryParent`) loses main's 100 ms retry shot. Its refusals are root state released only
//! while the root handles an event, so the AddDevice pass must retry the parent once per root
//! event, before the turn's parked receive, and arm no timer for it.

const BODY: &str = include_str!("../../../components/ntos-executive/src/executor/body.rs");
const MAINTENANCE: &str =
    include_str!("../../../components/ntos-executive/src/executor/maintenance.rs");
const PARKED: &str =
    include_str!("../../../components/ntos-executive/src/executor/parked_turns.rs");
const RECEIVE_ARM: &str =
    include_str!("../../../components/ntos-executive/src/executor/receive_arm.rs");

fn body_of<'a>(source: &'a str, declaration: &str) -> &'a str {
    let start = source.find(declaration).unwrap_or_else(|| panic!("`{declaration}`"));
    let end = source[start..].find("\n}\n").expect("end of item") + start;
    &source[start..end]
}

#[test]
fn every_turn_runs_the_add_device_pass_before_its_event() {
    let serve = body_of(BODY, "unsafe fn serve(");
    let maintain = serve.find("loop_maintenance::maintain(lp, rescan)").expect("maintenance");
    let admit = serve.find("loop_admission::admit(").expect("admission");
    assert!(maintain < admit, "a rescan or any event first runs maintenance");
}

#[test]
fn the_add_device_pass_redrives_its_parent_before_the_parked_receive() {
    let pass = MAINTENANCE.split_once("'queued_callback_settlement: loop {")
        .expect("AddDevice pass").1;
    let redrive = pass.find("redrive_flat_root_add_device_selected(&mut nt_handler, reservation)")
        .expect("the selected parent is retried in the pass");
    let decision = pass.find("root_add_device_disposition(&nt_handler, reservation)")
        .expect("decision");
    let park = pass[decision..].find("lp.ingress.parked_turns.observe_park();")
        .map(|at| at + decision).expect("park");
    let receive = pass[park..].find("prepare_parked_add_device_receive(&mut lp.ingress.parked_turns, nt_handler)")
        .map(|at| at + park).expect("parked receive");
    assert!(redrive < decision && decision < park && park < receive,
        "one parent retry per pass, then park, then the receive the next event ends");
}

/// No parent-retry shot: only the CONNECT child's, and a time-gated nested runner's own
/// deadline (#656), which no root event follows.
#[test]
fn a_parked_add_device_arms_only_the_connect_child_and_nested_runner_shots() {
    let prepare = body_of(PARKED, "pub(super) unsafe fn prepare_parked_add_device_receive(");
    assert!(prepare.contains("arm_connect_child_retry_shot(awaiting_connect_child)"));
    assert_eq!(prepare.matches("delay_timer_program(").count(), 1);
    assert!(prepare.contains("DELAY_TIMER_SOURCE_ROOT_CONNECT_CHILD_RETRY"));
    assert_eq!(prepare.matches("arm_root_receive(handler, ReceiveArm::Parked)").count(), 2,
        "on both exits");
    let nested = RECEIVE_ARM.split_once("ReceiveArm::Parked => {").expect("parked arm").1;
    assert!(nested.contains("nested_hosted_file_work_next_deadline(monotonic_time_100ns())"));
    assert!(nested.contains("DELAY_TIMER_SOURCE_ROOT_NESTED_RETRY"));
}

const SERVICE: &str =
    include_str!("../../../components/ntos-executive/src/service_sec_image.rs");

/// #656: every time-gated runner behind `nested_hosted_file_work_ready` contributes its own
/// deadline to the parked turn's shot, and a deadline already due arms nothing (no spin).
#[test]
fn the_nested_runner_shot_covers_every_time_gated_runner() {
    let deadline = body_of(SERVICE, "pub(crate) unsafe fn nested_hosted_file_work_next_deadline(");
    assert!(deadline.contains("nested_runner_deadlines().into_iter()"));
    // The same deadline list identifies the ready nested runners for the ready-now poll.
    let runners = body_of(SERVICE, "unsafe fn nested_runner_deadlines(");
    for runner in [
        "crate::driver_launch::nested_hosted_capture_deadlines()",
        "crate::provider_section_broker::nested_next_deadline()",
        "crate::provider_section_map_broker::next_deadline()",
        "win32k_file_object_device_name_next_deadline()",
        "crate::provider_directory_broker::next_deadline()",
    ] {
        assert!(runners.contains(runner), "missing {runner}");
    }
    assert!(deadline.contains(".filter(|deadline| *deadline > now).min()"));
    let ready = body_of(SERVICE, "pub(crate) unsafe fn nested_hosted_file_work_ready(");
    for gate in [
        "crate::provider_directory_broker::nested_work_ready()",
        "crate::provider_section_broker::nested_work_ready()",
        "crate::provider_section_map_broker::nested_work_ready()",
        "provider_file_objects::device_name_nested_ready()",
    ] {
        assert!(ready.contains(gate), "the deadline set follows the readiness gate {gate}");
    }
}
