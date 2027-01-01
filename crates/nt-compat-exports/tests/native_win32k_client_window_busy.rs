//! #1510, KVM run 53076786685: win32k's client window could not be switched while a page of the
//! previous client was being retired. The display lane's resume was refused for good because of
//! it. Like a busy shared page, a busy window has to be seen before anything is claimed.

const ATTACH: &str = include_str!("../../../components/ntos-executive/src/win32k_attach.rs");
const RESUME: &str = include_str!("../../../components/ntos-executive/src/component_resume.rs");
const EXECUTE: &str = include_str!("../../../components/ntos-executive/src/component_resume_execute.rs");
const GLUE: &str = include_str!("../../../components/ntos-executive/src/win32k_glue.rs");
const SERVICE: &str = include_str!("../../../components/ntos-executive/src/service_sec_image.rs");

fn function<'a>(source: &'a str, start: &str) -> &'a str {
    let body = &source[source.find(start).unwrap_or_else(|| panic!("{start}"))..];
    &body[..body.find("\n}\n").unwrap()]
}

#[test]
fn the_switch_and_its_forecast_use_one_rule() {
    let busy = function(ATTACH, "unsafe fn client_window_is_busy(");
    assert!(busy.contains("is_claimed()") && busy.contains("hosted_thread_memory_access("));
    let switch = function(ATTACH, "unsafe fn w32_client_attach_effect(");
    let detach = function(ATTACH, "unsafe fn detach_attached_client_process(");
    for user in [switch, detach] {
        assert!(user.contains("client_window_is_busy()"));
        assert!(!user.contains("is_claimed()"));
    }
}

/// `next_ready` and `run_hosted` both ask `page_resume_admission` before they claim a frame.
#[test]
fn a_resume_waits_for_the_window() {
    let admission = function(RESUME, "unsafe fn page_resume_admission(");
    let parked = &admission[admission.find("match crate::win32k_shared_page_authority::").unwrap()..];
    let window = parked.find("client_window_is_busy() => Busy,").expect("the window is asked about");
    assert!(window < parked.find("Ok(Readiness::Ready) => Ready,").unwrap());
    let run = function(EXECUTE, "pub(crate) unsafe fn run_hosted(");
    assert!(run.find("PageResumeAdmission::Busy").unwrap() < run.find(".begin_resume(").unwrap());
}

/// The restored page of a direct handoff also selects the window again before it goes on.
#[test]
fn a_direct_handoff_waits_for_the_window() {
    let admission = function(RESUME, "unsafe fn page_resume_admission(");
    let direct = &admission[admission.find("restored_page_is_current(").unwrap()..];
    let direct = &direct[..direct.find("};").unwrap()];
    assert!(direct.contains("client_window_is_busy()"));
}

#[test]
fn a_callback_return_waits_for_the_window() {
    let readiness = function(GLUE, "pub(crate) unsafe fn user_callback_return_readiness(");
    let window = readiness.find("client_window_is_busy()").expect("the window is asked about");
    assert!(readiness[window..].contains("UserCallbackReturnReadiness::Deferred"));
}

#[test]
fn a_new_call_waits_for_the_window() {
    let busy = function(SERVICE, "pub(crate) unsafe fn component_shared_publication_is_busy(");
    assert!(busy.contains("client_window_is_busy()"));
}
