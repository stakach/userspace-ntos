//! A contained callback-wait caller keeps its lane's continuation (#729).
//!
//! An ordinary NtCallbackReturn completed into a suspended provider, LPC, Receive or service
//! wait, and the caller's Ps identity could not be published. The wait record (pending
//! dispatch, callback token and staged context) is the suspended win32k lane's only resume
//! record. The caller is contained like a hung NT thread: the record and the caller's Reply
//! are kept together in a quarantined callback-wait row, the wait is never admitted, and the
//! loop keeps serving every other owner. Only a refused Reply park, which leaves the Reply in
//! root's slot with no owner to take it, still stops the loop.

extern crate alloc;

#[path = "../../../components/ntos-executive/src/retained_admissions.rs"]
mod retained_admissions;

use retained_admissions::{RetainedAdmissions, RetainedWaitAdmission as A};

const SYSCALL: &str = include_str!("../../../components/ntos-executive/src/executor/syscall.rs");
const RETENTION: &str =
    include_str!("../../../components/ntos-executive/src/service_callback_wait_retention.rs");

fn between<'a>(source: &'a str, start: &str, end: &str) -> &'a str {
    let tail = source.split_once(start).unwrap_or_else(|| panic!("missing {start}")).1;
    tail.split_once(end).unwrap_or_else(|| panic!("missing {end}")).0
}

/// A reserved item is held for good with no admission attempt: never retried, never released.
#[test]
fn a_reserved_wait_is_quarantined_without_an_admission() {
    let mut owner = RetainedAdmissions::new();
    assert!(owner.reserve_one());
    owner.retain(1u32, A::RefusedNoEffect).unwrap();
    owner.quarantine_reserved(7u32);
    assert_eq!((owner.retrying(), owner.quarantined()), (1, 1));
    assert!(owner.any(|item| *item == 7), "the lane's resume record is kept");
    let mut admitted = Vec::new();
    assert_eq!(owner.retry(|item| {
        admitted.push(*item);
        A::Accepted
    }), 1);
    assert_eq!(admitted, [1], "the contained wait is never admitted");
    assert!(owner.any(|item| *item == 7), "and stays held after every retry");
    // The reservation was consumed: a later reservation still has room without a refusal.
    assert!(owner.reserve_one());
    owner.cancel_reservation();
}

/// The retention owner records a contained wait from the turn's reservation, without
/// allocating and without admitting it.
#[test]
fn the_retention_owner_contains_a_wait_from_its_reservation() {
    let contain = between(RETENTION, "pub(super) unsafe fn contain_reserved_callback_wait(", "\n}\n");
    assert!(contain.contains(".quarantine_reserved(wait);"), "{contain}");
    assert!(contain.contains("reservation.active = false;"), "the reservation is consumed");
    for absent in ["admit(", "try_reserve", "retain("] {
        assert!(!contain.contains(absent), "containment must not {absent}:\n{contain}");
    }
}

/// The -wait branch keeps the wait record with the caller's Reply in one owner, and stops
/// only when the Reply cannot be parked.
#[test]
fn an_unpublished_callback_wait_is_contained_with_its_continuation() {
    let branch = between(SYSCALL,
        "// A suspended wait holds the lane's only resume record.",
        "let staged_context = match completion {");
    let record = branch.find("let wait = RetainedCallbackWait::suspended(")
        .expect("the wait record is built from the completion");
    let park = branch.find("let Some(reply_park) = root_reply_park::RootReplyPark::prepare() else {")
        .expect("the caller's Reply is parked");
    let contain = branch
        .find("callback_wait_retention::contain_reserved_callback_wait(")
        .expect("the wait is recorded in its quarantined owner");
    assert!(branch[contain..].contains("wait, wait_record_reservation,"),
        "the contained row keeps this exact wait and its reservation");
    let commit = branch.find("reply_park.commit();").expect("the park commits");
    let receipt = branch.find("receive_after_contained_caller(").expect("receipt, then receive");
    assert!(record < park && park < contain && contain < commit && commit < receipt,
        "record, park, contain, commit, then receive:\n{branch}");
    let refused = between(branch, "RootReplyPark::prepare() else {", "};");
    assert!(refused.contains("fence_uncertain_callback_completion("),
        "a refused park keeps the named stop:\n{refused}");
    let after = &branch[contain..];
    for absent in ["admit_reserved_callback_wait", "admit_callback_wait",
        "fence_win32k_handoff_caller", "contain_fenced_caller", "fence_uncertain_callback_completion"]
    {
        assert!(!after.contains(absent), "a contained wait must not {absent}:\n{after}");
    }
    assert_eq!(branch.matches("b\"callback-context-publication-uncertain-wait\"").count(), 1);
}

const SERVICE: &str =
    include_str!("../../../components/ntos-executive/src/service_sec_image.rs");

/// The deferred drain applies the same rule: a suspended wait whose caller's Ps identity was
/// not published is never admitted. Its own deferred row keeps the wait record and the Reply.
#[test]
fn the_deferred_drain_never_admits_an_unpublished_callback_wait() {
    let drain = between(SERVICE, "unsafe fn drain_deferred_user_callback_returns(", "\n}\n");
    let arm = between(drain,
        "| win32k_glue::CompletedUserCallback::ServiceWaitSuspended { .. } => {",
        "retained_reply = true;");
    let guard = arm.find("if !effects_ok {").expect("the arm checks the publication first");
    let quarantine = arm.find(
        "quarantine_deferred_user_callback_return(\n                            slot, deferred, Some(wait.transfer.context), Some(wait),\n                        );")
        .expect("an unpublished wait stays in its deferred row");
    let admit = arm.find("admit_or_quarantine_deferred_callback_wait(").expect("admission");
    assert!(guard < quarantine && quarantine < admit, "quarantine before any admission:\n{arm}");
    let refused = &arm[guard..admit];
    assert!(refused.contains("continue;"), "an unpublished wait is never admitted:\n{refused}");
}
