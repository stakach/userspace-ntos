//! A retained GUI Reply can meet a pure transfer refusal. Its owner must remain eligible
//! without making a past-due timer spin the root executor.

const RESUME: &str = include_str!("../../../components/ntos-executive/src/component_resume.rs");
const OWNER: &str = include_str!("../../../components/ntos-executive/src/ordinary_gui_copyout_owner.rs");

#[test]
fn ordinary_gui_attempt_defers_before_a_retryable_transfer() {
    let begin = RESUME.find("if let Some(ticket) = win32k_glue::ordinary_gui_copyout_owner::next_retry()")
        .expect("ordinary GUI retry selector");
    let body = &RESUME[begin..];
    let defer = body.find("ordinary_gui_copyout_owner::defer_retry(ticket)")
        .expect("selected GUI ticket must have a bounded next deadline");
    let run = body.find("run_ordinary_gui_copyout(ticket, handler)")
        .expect("the retained ticket is retried");
    assert!(defer < run, "a pure refusal must not leave the retry deadline in the past");
    assert!(OWNER.contains("pub(crate) unsafe fn defer_retry(ticket: Ticket)"));
}
