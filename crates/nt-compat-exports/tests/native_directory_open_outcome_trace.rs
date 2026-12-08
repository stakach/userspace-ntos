//! #744: every native directory open must leave a receipt where it finishes, is quarantined
//! or delivers its Reply.
//!
//! In KVM run 48158981657, boot 2, smss parked on NtOpenDirectoryObject. Its Object Manager
//! request finished late, after display and PnP start-up, and smss never ran again. Nothing in
//! `native_directory_open_work` printed where the Reply went, so the log could not show whether
//! it was delivered, quarantined or left waiting for a retry.

const WORK: &str =
    include_str!("../../../components/ntos-executive/src/native_directory_open_work.rs");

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
    assert!(redrive.contains("trace_stalled_step("),
        "a step that leaves its phase unchanged is sampled too");
}

#[test]
fn the_receipt_names_the_caller_wait_owner_and_reply() {
    let trace = body(WORK, "unsafe fn print_outcome(");
    for field in ["work.pi", "work.tid", "work.badge", "work.reply", "work.reserved.value()",
        "work.abandoned", "owns_hosted_reply(work.reply)"]
    {
        assert!(trace.contains(field), "receipt misses {field}");
    }
    assert!(WORK.contains("[native-directory-open]"));
}

#[test]
fn park_and_abandonment_leave_receipts() {
    let park = body(WORK, "pub(crate) unsafe fn park(");
    assert!(park.contains("print_outcome("), "the parked Reply is the first receipt");
    let abandon = body(WORK, "unsafe fn abandon_one(");
    assert!(abandon.contains("print_outcome("), "abandonment changes Reply ownership");
}

#[test]
fn the_trace_is_capped() {
    assert!(WORK.contains("TRACE_SAMPLE_CAP"));
    let trace = body(WORK, "unsafe fn print_outcome(");
    assert!(trace.contains("TRACE_SAMPLE_CAP") && trace.contains("is_power_of_two()"));
}
