//! KVM 47545304538: dispatch 93 was terminally quarantined after a foreign active
//! page made its parked provider resume Busy. Page admission belongs before the
//! selected continuation or Reply is consumed.

const RESUME: &str = include_str!("../../../components/ntos-executive/src/component_resume.rs");
const EXECUTE: &str = include_str!("../../../components/ntos-executive/src/component_resume_execute.rs");
const AUTHORITY: &str = include_str!("../../../components/ntos-executive/src/win32k_shared_page_authority.rs");

#[test]
fn selected_hosted_resume_checks_exact_page_before_claiming_its_frame() {
    let eligible = &RESUME[RESUME.find("unsafe fn eligible(").unwrap()..];
    let eligible = &eligible[..eligible.find("unsafe fn candidate(").unwrap()];
    assert!(eligible.contains("page_resume_admission(&hosted.pending)"),
        "the scheduler must skip a parked provider while another dispatch owns the page");

    let run = &EXECUTE[EXECUTE.find("pub(crate) unsafe fn run_hosted(").unwrap()..];
    let preclaim = &run[..run.find(".begin_resume(").unwrap()];
    assert!(preclaim.contains("page_resume_admission(&continuation.pending)"),
        "revalidate exact page readiness immediately before consuming a selected frame");
    assert!(preclaim.contains("PageResumeAdmission::Busy"),
        "Busy must leave the same frame, completion and Reply for another pass");
}

#[test]
fn page_readiness_uses_the_parked_identity_and_exempts_only_its_own_applied_restore() {
    let helper = &RESUME[RESUME.find("unsafe fn page_resume_admission(").unwrap()..];
    let helper = &helper[..helper.find("unsafe fn eligible(").unwrap()];
    assert!(helper.contains("reacquire_readiness(identity)"),
        "a foreign active holder must be reported as Busy before provider entry");
    assert!(helper.contains("restored_page_is_current"),
        "a direct Work handoff can resume only the exact already restored ServiceWait");
    assert!(AUTHORITY.contains("authority.reacquire_readiness(identity)"),
        "native scheduling must consult the same pure authority used by physical reacquire");
}
