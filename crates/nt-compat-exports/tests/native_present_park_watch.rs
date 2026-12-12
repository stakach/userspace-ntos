//! Exercise the present/input park watch: input that no present follows names the thread that
//! presented last, without reporting an idle desktop or boot-time input.

#[allow(dead_code)] // The root glue is exercised only on the native heartbeat.
#[path = "../../../components/ntos-executive/src/present_park_watch.rs"]
mod watch;

use watch::{LastPresent, PresentPark, PresentParkWatch, REPORT_LIMIT, STALL_100NS};

const AT: u64 = 7_000_000_000;

fn present(at: u64) -> LastPresent {
    LastPresent { lane_index: 12, lane_generation: 1, epoch: 0xaad2, at }
}

#[test]
fn input_no_present_follows_names_the_last_presenter_after_the_stall_threshold() {
    let mut watch = PresentParkWatch::new();
    watch.present(present(AT));
    watch.input(3);
    assert_eq!(watch.park(AT + STALL_100NS - 1), None);
    assert_eq!(
        watch.park(AT + STALL_100NS),
        Some(PresentPark { last: present(AT), presents: 1, decoded: 0, age: STALL_100NS, input_since: 3 })
    );
}

#[test]
fn a_present_settles_the_input_before_it() {
    let mut watch = PresentParkWatch::new();
    watch.present(present(AT));
    watch.input(3);
    watch.present(present(AT + 1));
    assert_eq!(watch.park(AT + 10 * STALL_100NS), None);
}

#[test]
fn an_idle_desktop_and_boot_input_never_report() {
    let mut watch = PresentParkWatch::new();
    watch.input(5); // before any present: no presenter to name
    assert_eq!(watch.park(AT), None);
    watch.present(present(AT));
    assert_eq!(watch.park(AT + 10 * STALL_100NS), None); // presented, no input since
}

#[test]
fn progress_distinguishes_decoded_requests_from_retirements_after_input_settles() {
    let mut watch = PresentParkWatch::new();
    assert_eq!(watch.progress(AT), None);
    watch.present_decoded();
    watch.present(present(AT));
    watch.input(2);
    watch.present_decoded();
    watch.present(present(AT + 1));
    watch.present_decoded();
    assert_eq!(watch.progress(AT + 12), Some(PresentPark {
        last: present(AT + 1), presents: 2, decoded: 3, age: 11, input_since: 0,
    }));
    assert_eq!(watch.park(AT + 10 * STALL_100NS), None);
}

#[test]
fn reports_are_bounded() {
    let mut watch = PresentParkWatch::new();
    watch.present(present(AT));
    watch.input(1);
    for _ in 0..REPORT_LIMIT {
        assert!(watch.park(AT + STALL_100NS).is_some());
    }
    assert_eq!(watch.park(AT + STALL_100NS), None);
}
