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

/// No parent-retry or CONNECT-child shot (#652): the parked receive arms only from the root's
/// registry of polled owners (#656), and the CONNECT child wakes through its own epoch.
#[test]
fn a_parked_add_device_arms_only_from_the_registry() {
    let prepare = body_of(PARKED, "pub(super) unsafe fn prepare_parked_add_device_receive(");
    assert!(!prepare.contains("delay_timer_program("), "no shot of its own");
    assert!(!PARKED.contains("connect_child_retry"), "no CONNECT-child deadline");
    assert_eq!(
        prepare.matches("arm_root_receive(handler, ReceiveArm::Parked(&mut current.due_owners))")
            .count(),
        1, "one exit");
    assert!(body_of(PARKED, "unsafe fn wake_epochs(")
        .contains("local_child: nt_driver_start::local_child_identity(local_child_inputs())"));
    let parked = RECEIVE_ARM.split_once("ReceiveArm::Parked(due_owners) => {")
        .expect("parked arm").1;
    assert!(parked.contains("root_polled_owners(handler, now)"));
    assert!(parked.contains("due_owners.select_with_publication(now.monotonic_100ns, &owners, publication)"));
}

const SERVICE: &str =
    include_str!("../../../components/ntos-executive/src/service_sec_image.rs");
const TIMER: &str = include_str!("../../../components/ntos-executive/src/timer_deadline.rs");

/// #656: every time-gated runner behind `nested_hosted_file_work_ready` is a registry owner, so
/// the parked receive arms its deadline; the same list identifies ready runners for the poll.
#[test]
fn the_nested_runner_deadlines_are_registry_owners() {
    let runners = body_of(SERVICE, "unsafe fn nested_runner_deadlines(");
    let owners = body_of(TIMER, "pub(super) unsafe fn owners(");
    for runner in [
        "driver_launch::hosted_win32k_create_capture_next_deadline()",
        "driver_launch::win32k_file_query_capture_next_deadline()",
        "driver_launch::win32k_async_read_capture_next_deadline()",
        "provider_section_broker::nested_next_deadline()",
        "provider_section_map_broker::next_deadline()",
        "win32k_file_object_device_name_next_deadline()",
        "provider_directory_broker::next_deadline()",
    ] {
        assert!(runners.contains(runner), "missing {runner}");
        assert!(owners.contains(runner), "{runner} is not a registry owner");
    }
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
