//! #382 step D, KVM 47825354837 (main): a parked AddDevice whose parent restore is refused
//! (`RetryParent`) loses main's 100 ms retry shot. Its refusals are root state released only
//! while the root handles an event, so the AddDevice pass must retry the parent once per root
//! event, before the turn's parked receive, and arm no timer for it.

const BODY: &str = include_str!("../../../components/ntos-executive/src/executor/body.rs");
const MAINTENANCE: &str =
    include_str!("../../../components/ntos-executive/src/executor/maintenance.rs");
const PARKED: &str =
    include_str!("../../../components/ntos-executive/src/executor/parked_turns.rs");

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
    let receive = pass[park..].find("prepare_parked_add_device_receive(&mut lp.ingress.parked_turns)")
        .map(|at| at + park).expect("parked receive");
    assert!(redrive < decision && decision < park && park < receive,
        "one parent retry per pass, then park, then the receive the next event ends");
}

#[test]
fn a_parked_add_device_arms_only_the_connect_child_shot() {
    let prepare = body_of(PARKED, "pub(super) unsafe fn prepare_parked_add_device_receive(");
    assert!(prepare.contains("arm_connect_child_retry_shot(awaiting_connect_child)"));
    assert_eq!(prepare.matches("delay_timer_program(").count(), 1);
    assert!(prepare.contains("DELAY_TIMER_SOURCE_ROOT_CONNECT_CHILD_RETRY"));
}
