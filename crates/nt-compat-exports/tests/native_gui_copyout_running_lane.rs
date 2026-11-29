//! A GUI pool-Busy return retains its provider lane in Running. The owner must be able to
//! redrive that exact lane without requiring the global execution fence to be idle.

const RESUME: &str = include_str!("../../../components/ntos-executive/src/component_resume.rs");
const SERVICE: &str = include_str!("../../../components/ntos-executive/src/service_sec_image.rs");

#[test]
fn ordinary_gui_retry_uses_its_exact_running_lane() {
    let begin = RESUME.find("if let Some(ticket) = win32k_glue::ordinary_gui_copyout_owner::next_retry()")
        .expect("GUI retry owner is scheduled");
    let path = &RESUME[begin.saturating_sub(200)..begin + 500.min(RESUME.len() - begin)];
    assert!(!path.contains("if !component_execution_is_busy()"),
        "the GUI owner itself leaves the provider lane Running");
    let begin = SERVICE.find("unsafe fn run_ordinary_gui_copyout(").unwrap();
    let end = SERVICE[begin..].find("unsafe fn admit_pending_win32k_dispatch(").unwrap() + begin;
    assert!(SERVICE[begin..end].contains("lanes.running() == Some(snapshot.dispatch.lane)"),
        "only the exact retained provider lane may enter another GUI capture or Reply");
}
