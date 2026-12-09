//! #732: when the root finds a lane running with nothing driving it, its exit receipt names
//! the lane-table operation that last started a running lane and the one that last stopped
//! one. Evidence only: no decision reads the record.

const SEC_IMAGE: &str = include_str!("../../../components/ntos-executive/src/service_sec_image.rs");
const LANES: &str = include_str!("../../../crates/nt-component-suspension/src/lib.rs");

#[test]
fn the_undriven_gate_prints_the_last_running_transitions() {
    let undriven = SEC_IMAGE
        .split_once("print_str(b\"[running-lane-gate] undriven lane/gen/route=\");")
        .expect("undriven receipt")
        .1;
    let block = &undriven[..undriven.find("\n    gate\n").expect("gate end")];
    assert!(block.contains("trace_running_lane_transitions();"));
    assert!(SEC_IMAGE.contains("print_str(b\"[running-lane-last-transition]\");"));
    assert!(SEC_IMAGE.contains(".running_transitions();"));
}

#[test]
fn every_running_lane_change_goes_through_the_recording_writer() {
    assert_eq!(LANES.matches("self.running = ").count(), 1, "one writer");
    assert_eq!(LANES.matches("self.set_running(").count(), 13);
}
