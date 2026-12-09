//! #744: a native directory open that is lost, quarantined or delivered late must leave a
//! receipt, while the healthy path stays quiet.
//!
//! In KVM run 48158981657, boot 2, smss parked on NtOpenDirectoryObject. Its Object Manager
//! request finished late, after display and PnP start-up, and smss never ran again. Nothing in
//! `native_directory_open_work` printed where the Reply went. A first receipt per phase change
//! hit its cap on both boots of KVM for #746, before display and PnP start-up, so a late loss
//! would have fallen into sampling: healthy completions are now only counted.

const WORK: &str =
    include_str!("../../../components/ntos-executive/src/native_directory_open_work.rs");
const MAIN: &str = include_str!("../../../components/ntos-executive/src/main.rs");

fn body<'a>(source: &'a str, signature: &str) -> &'a str {
    source.split_once(signature).unwrap().1.split_once("\n}\n").unwrap().0
}

#[test]
fn every_phase_change_passes_through_the_traced_redrive_step() {
    // `step` is the only writer of a retained phase; it runs only from `redrive`.
    assert_eq!(WORK.matches("step(handler, ").count(), 1, "step has a single caller");
    let redrive = body(WORK, "pub(crate) unsafe fn redrive(");
    let call = redrive.find("step(handler, &mut work)").unwrap();
    let trace = redrive.find("trace_phase_change(").expect("redrive traces each phase change");
    assert!(trace > call, "the receipt follows the step that changed the phase");
    assert!(redrive.contains("trace_stalled_step("));
}

#[test]
fn only_abnormal_or_late_outcomes_are_printed() {
    let change = body(WORK, "unsafe fn trace_phase_change(");
    // A prompt delivery is counted only; a late or acknowledged-late one is receipted.
    assert!(change.contains("Phase::Done if work.abandoned => print_outcome("),
        "an abandoned caller's cancelled Reply is not counted as delivered");
    assert!(change.contains("Phase::Done if from == Phase::ReplyIndeterminate.code() || slow(work)"));
    let quiet = change.split_once("Phase::Done => {").unwrap().1.split_once("}\n        }").unwrap().0;
    assert!(!quiet.contains("print_"), "a prompt delivery must not print");
    for site in ["b\"indeterminate\"", "b\"quarantined\"", "b\"abnormal\"", "b\"slow-step\""] {
        assert!(change.contains(site), "missing receipt {site}");
    }
    let abnormal = body(WORK, "const fn abnormal(");
    for phase in ["InvalidateOutput", "Rollback", "QuarantinedRollback", "ReplyIndeterminate",
        "Quarantined"]
    {
        assert!(abnormal.contains(phase), "{phase} is off the healthy path");
    }
    let stalled = body(WORK, "unsafe fn trace_stalled_step(");
    assert!(stalled.contains("slow(work) && work.stalls.is_power_of_two()"));
}

#[test]
fn the_receipt_names_the_caller_wait_owner_and_reply() {
    let fields = body(WORK, "unsafe fn print_fields(");
    for field in ["work.pi", "work.tid", "work.badge", "work.reply", "work.reserved.value()",
        "work.abandoned", "owns_hosted_reply(work.reply)", "age_100ns(work)"]
    {
        assert!(fields.contains(field), "receipt misses {field}");
    }
    assert!(WORK.contains("[native-directory-open]"));
}

#[test]
fn parks_are_capped_and_abandonment_is_receipted() {
    let park = body(WORK, "pub(crate) unsafe fn park(");
    assert!(park.contains("work.parked_at_100ns = monotonic_time_100ns();"));
    assert!(park.contains("trace_park(&work)"));
    assert!(body(WORK, "unsafe fn trace_park(").contains("sample <= PARK_TRACE_CAP"));
    assert!(body(WORK, "unsafe fn abandon_one(").contains("print_outcome("));
    let capped = body(WORK, "unsafe fn print_outcome(");
    assert!(capped.contains("TRACE_SAMPLE_CAP") && capped.contains("is_power_of_two()"));
}

#[test]
fn the_periodic_census_counts_outcomes_and_names_retained_opens() {
    let census = body(WORK, "pub(crate) unsafe fn print_census(");
    for counter in ["PARKED", "DELIVERED", "SLOW_DELIVERED", "INDETERMINATE", "QUARANTINED",
        "ABANDONED"]
    {
        assert!(census.contains(counter), "census misses {counter}");
    }
    assert!(census.contains("b\"census-retained\""));
    assert!(MAIN.contains("native_directory_open_work::print_census()"));
}
