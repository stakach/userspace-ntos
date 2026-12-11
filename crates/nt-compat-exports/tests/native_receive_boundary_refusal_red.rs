//! #696 (KVM 47980477602): a page-busy retry after a finished receive-child page-in exited
//! with an untyped `boundary-error`. The refusal must be named, and only the page holder's
//! own execution fence may wait in the bounded page-busy loop.

const INGRESS: &str = include_str!("../../../components/ntos-executive/src/executive_ingress.rs");
const CLAIM: &str =
    include_str!("../../../components/ntos-executive/src/component_resume_receive_page.rs");

fn body<'a>(source: &'a str, signature: &str) -> &'a str {
    source.split_once(signature)
        .and_then(|(_, body)| body.split_once("\n}\n").map(|(body, _)| body))
        .unwrap_or_else(|| panic!("missing {signature}"))
}

#[test]
fn busy_retry_names_every_boundary_refusal() {
    let retry = body(INGRESS, "pub(crate) unsafe fn retry_page_busy_boundary(");
    assert!(!retry.contains("Err(_)"), "an untyped arm discards the refusing check");
    assert!(retry.contains("OuterBoundaryError::Refused(refusal)"));
    assert!(retry.contains("trace_boundary_refusal("));
    assert!(retry.contains("OuterBoundaryError::Deferred(blocker)"),
        "a holder-fenced boundary re-enters the bounded page-busy turn");
}

#[test]
fn readiness_refusal_keeps_its_lane_error_and_waits_only_on_the_holder_fence() {
    let claim = body(CLAIM, "pub(crate) unsafe fn claim_receive_page(");
    assert!(!claim.contains("map_err(|_| runtime::Error::Admission)"),
        "NotTop and every other lane error must not collapse into Admission");
    assert!(claim.contains("Check::Readiness, Cause::Lane(error)"));
    assert!(claim.contains("receive_restore_fence_snapshot("),
        "the wait must be proven against a snapshot of the exact holder lane");
    assert!(claim.contains("waits_on_page_holder("));
}
