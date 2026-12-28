//! A driver's Call that wakes its own pump is taken where it arrives (#620).
//!
//! The receive loop's pass over root-wide work runs before each physical Receive. Repeating it
//! between the arrival and the take cost every driver message a second full pass.

const SHARED: &str =
    include_str!("../../../components/ntos-executive/src/component_shared_pump.rs");

fn function<'a>(name: &str) -> &'a str {
    let start = SHARED.find(name).unwrap_or_else(|| panic!("{name} is missing"));
    let rest = &SHARED[start..];
    &rest[..rest.find("\n}\n").expect("function end")]
}

fn arrival_arm() -> &'static str {
    let body = function("pub(super) unsafe fn receive(");
    let start = body.find("Ok(runtime::Arrival::Call {").expect("Call arrival arm");
    let rest = &body[start..];
    &rest[..rest.find("Ok(runtime::Arrival::Notification(").expect("next arm")]
}

#[test]
fn the_pumps_own_call_is_taken_where_it_arrives() {
    let arm = arrival_arm();
    let guard = arm.find("if sender == route && enclosed_wait.is_none()")
        .expect("only this pump's own Call, and only without an enclosed wait, skips the pass");
    let take = arm[guard..].find("take_own_call(ch, route)").expect("own Call is taken here");
    assert!(arm[guard + take..].contains("return message;"));
}

#[test]
fn both_ways_to_the_call_share_one_take() {
    let body = function("pub(super) unsafe fn receive(");
    assert_eq!(body.matches("take_own_call(ch, route)").count(), 2);
    assert!(!body.contains("runtime::next_message("), "the take has one owner");
}

#[test]
fn the_take_resumes_the_route_first_and_adopts_before_it_returns_the_call() {
    let take = function("unsafe fn take_own_call(");
    let at = |needle: &str| take.find(needle).unwrap_or_else(|| panic!("{needle} is missing"));
    assert!(at("runtime::resume_service(route)") < at("runtime::next_message(route)"));
    assert!(at("runtime::next_message(route)") < at("runtime::adopt(route, reply)"));
    assert!(at("runtime::adopt(route, reply)") < at("PumpMessage::from_received(message)"));
}

#[test]
fn a_pass_still_runs_before_every_physical_receive() {
    let body = function("pub(super) unsafe fn receive(");
    let at = |needle: &str| body.find(needle).unwrap_or_else(|| panic!("{needle} is missing"));
    assert!(at("nested_root_progress_pass(") < at("take_own_call(ch, route)"));
    assert!(at("take_own_call(ch, route)") < at("receive_or_park(route, execution"));
}
