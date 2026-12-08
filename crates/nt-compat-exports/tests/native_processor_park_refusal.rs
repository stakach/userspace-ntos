//! #382 S4b: a refused processor-number park that provably left no effect rejects the one
//! Call instead of stopping the loop. Any partial admission stays a named stop.
//!
//! The proof is the post-state (nt_user_host::processor_park_refusal): the same Reply object
//! still in root's slot and the exact witnessed CALLS row with no deferred owner attached.

const ROUTE: &str =
    include_str!("../../../components/ntos-executive/src/executor/native_processor_route.rs");
const SYSCALL_NT: &str =
    include_str!("../../../components/ntos-executive/src/executor/syscall_nt.rs");
const HOSTED: &str =
    include_str!("../../../components/ntos-executive/src/component_ingress_hosted.rs");

fn body<'a>(source: &'a str, declaration: &str) -> &'a str {
    let at = source.find(declaration).unwrap_or_else(|| panic!("`{declaration}`"));
    let end = source[at..].find("\n}\n").expect("end of item") + at;
    &source[at..end]
}

#[test]
fn a_no_effect_refusal_rejects_the_call_and_a_retained_failure_still_stops() {
    let selector = SYSCALL_NT
        .find("crate::executor::ProcessorDispatch::Refused => {")
        .expect("the route names a proven no-effect refusal");
    let arm = &SYSCALL_NT[selector..selector + 600];
    assert!(arm.contains("lp.reject_hosted_ingress()"), "the refused Call is rejected:\n{arm}");
    assert!(!arm.contains("exit.record("), "a proven refusal does not stop the loop:\n{arm}");
    let retained = SYSCALL_NT
        .find("crate::executor::ProcessorDispatch::RetainedFailure => {")
        .expect("partial admission stays named");
    assert!(
        SYSCALL_NT[retained..retained + 600].contains("b\"processor-route-retained\""),
        "a partial admission still stops under its reason"
    );
}

#[test]
fn every_park_refusal_is_classified_by_its_post_state() {
    let park = body(ROUTE, "pub(crate) unsafe fn park_current_processor_number(");
    let witness = park.find("witness_processor_ingress(").expect("witness before the park");
    let attempt = park.find("park_processor_query(").expect("the park");
    assert!(witness < attempt, "the Call is witnessed before the park:\n{park}");
    assert!(
        !park.contains("Err(ProcessorDispatch::RetainedFailure)")
            && !park.contains("map_err(|_| ProcessorDispatch::RetainedFailure)"),
        "no refusal is classified by its error kind:\n{park}"
    );
    let proof = body(HOSTED, "pub(crate) unsafe fn processor_park_left_no_effect(");
    assert!(proof.contains("park_left_no_effect("), "the pure proof decides:\n{proof}");
    assert!(
        proof.contains(".find_cap(") && proof.contains("RootReplySlotState::Used"),
        "root's Reply is compared by exact pool identity:\n{proof}"
    );
}
