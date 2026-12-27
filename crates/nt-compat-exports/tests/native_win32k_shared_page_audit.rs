//! #419 stage 1: every write-to-dispatch transition of the singleton win32k shared page goes
//! through the authority (audited, not yet enforcing).

const GLUE: &str = include_str!("../../../components/ntos-executive/src/win32k_glue.rs");
const PENDING: &str = include_str!("../../../components/ntos-executive/src/win32k_pending_dispatch.rs");
const RECEIVE: &str = include_str!("../../../components/ntos-executive/src/win32k_receive.rs");
const NESTED: &str = include_str!("../../../components/ntos-executive/src/nested_restore_owner.rs");
const ROOT: &str = include_str!("../../../components/ntos-executive/src/executor/syscall_win32k.rs");
const AUTHORITY: &str =
    include_str!("../../../components/ntos-executive/src/win32k_shared_page_authority.rs");

fn compact(source: &str) -> String {
    source.chars().filter(|ch| !ch.is_whitespace()).collect()
}

#[test]
fn the_funnel_holds_the_page_before_any_effect_and_promotes_before_its_first_publish() {
    let glue = compact(GLUE);
    let funnel = glue.find("unsafefnwin32k_dispatch_wide_observed_inner(").unwrap();
    let body = &glue[funnel..];
    let displaced = body.find("capture_displaced_shared_resume(").unwrap();
    let reserve = body.find("win32k_shared_page_authority::reserve(").expect("funnel reserves");
    let select = body.find("select_win32k_client_window(client)").unwrap();
    let promote = body.find("win32k_shared_page_authority::promote_page(").expect("funnel promotes");
    let publish = body.find("letprevious_dispatch=publish_initial_win32k_request(").unwrap();
    assert!(displaced < reserve, "a displaced parent parks before its child takes the page");
    assert!(reserve < select, "the page is held before any client selection");
    assert!(promote < publish, "the page is bound to the lane before its request is written");
    assert!(body[..reserve].contains("root_reservation(dispatch_id)"),
        "a root-reserved dispatch adopts the root's reservation");
}

#[test]
fn every_resume_reacquires_before_it_selects_and_restores() {
    let pending = compact(PENDING);
    let restore = pending.find("pub(crate)unsafefnselect_and_restore_shared_resume_snapshot(").unwrap();
    let body = &pending[restore..];
    let reacquire = body.find("audit_reacquire(").expect("resume reacquires the page");
    let select = body.find("select_win32k_client_window(client)").unwrap();
    assert!(reacquire < select, "the page is held before the client window is selected");
    let restore = body.find("restore_shared_resume_snapshot_effect(").expect("resume restores the page");
    assert!(select < restore, "the exact client window is selected before its page is restored");
    assert!(body.contains("audit_restored("), "the restore's physical evidence is acknowledged");
    assert!(NESTED.contains("b\"nested-displace\""), "a displaced parent parks before its child");
    assert!(AUTHORITY.contains("pub(crate) const ENFORCING: bool = true;"),
        "a refused transition is refused, not repaired");
}

/// The body of the function that contains `needle`, from its `fn` to the next top-level `fn`.
fn enclosing_fn<'a>(source: &'a str, needle: &str) -> &'a str {
    let at = source.find(needle).unwrap_or_else(|| panic!("{needle} is present"));
    let start = source[..at].rfind("\nunsafe fn ").into_iter()
        .chain(source[..at].rfind("\npub(crate) unsafe fn "))
        .max().expect("enclosing fn");
    let end = source[at..].find("\n}\n").map_or(source.len(), |offset| at + offset);
    &source[start..end]
}

// #419 boot 44647857225: provider-wait, LPC-wait and callback resumes built their pending records
// without parking (591k not-top/empty violations). The page settles once per pump return, right
// where the pump returns, before any classification can pick an exit.
#[test]
fn every_win32k_pump_return_settles_the_page_once() {
    for (source, pump) in [
        (GLUE, "crate::spawn_hosts::component_pump(&ch);"),
        (GLUE, "component_pump_resume_user_callback(&channel);"),
        (GLUE, "component_pump_resume_provider_wait(&channel);"),
        (GLUE, "component_pump_resume_lpc_wait(&channel);"),
        (RECEIVE, "component_pump_continue_nested_restore_receive("),
        (RECEIVE, "component_pump_continue_receive(&channel"),
        (RECEIVE, "component_pump_continue_service_wait("),
    ] {
        let body = enclosing_fn(source, pump);
        let after = &body[body.find(pump).unwrap()..];
        if pump == "component_pump_continue_service_wait(" {
            // #703: the returned pump is classified in its own frame, which settles the page.
            assert_eq!(after.matches("classify_resumed_service_wait(").count(), 1,
                "{pump} hands its returned pump to the classifier exactly once");
            let classify = enclosing_fn(source, "classify_resumed_service_wait(\n    pending:");
            assert_eq!(classify.matches("settle_service_wait_pump_page(").count(), 1,
                "{pump} settles the shared page exactly once after it returns");
            continue;
        }
        if pump == "component_pump_continue_receive(&channel" {
            assert_eq!(after.matches("classify_resumed_receive(").count(), 1,
                "{pump} hands its returned pump to the classifier exactly once");
            let classify = enclosing_fn(source, "classify_resumed_receive(\n    pending:");
            assert_eq!(classify.matches("settle_pump_page(").count(), 1,
                "{pump} settles the shared page exactly once after it returns");
            continue;
        }
        if pump == "component_pump_continue_nested_restore_receive(" {
            // #1243: a resumed service wait's page keeps its handler contract through the row.
            assert_eq!(after.matches("settle_nested_restore_page(").count(), 1,
                "{pump} settles the shared page exactly once after it returns");
            let settle = enclosing_fn(source, "settle_nested_restore_page(\n    pending:");
            assert_eq!(settle.matches("settle_service_wait_pump_page(").count(), 1);
            assert_eq!(settle.matches("settle_pump_page(").count(), 1);
            continue;
        }
        assert_eq!(after.matches("settle_pump_page(").count(), 1,
            "{pump} settles the shared page exactly once after it returns");
    }
    let pending = compact(PENDING);
    assert!(pending.contains("SharedPageTerminalContract::HandlerReturn"),
        "service waits require a handler receipt before page release");
    assert!(pending.contains("SharedPageTerminalContract::Transport"),
        "provider and source requests keep their transport terminal contract");
    assert!(!pending.contains("fnreparked("), "no exit-by-exit park wrapper remains");
}

// The callback paths write the callback header: a reply after NtCallbackReturn, a failure reply
// on cancel or dead-client unwind. Each takes the page back first.
#[test]
fn callback_replies_are_written_only_after_the_page_is_reacquired() {
    for failure in ["write_callback_failure_reply(request, STATUS_UNSUCCESSFUL);",
        "write_callback_failure_reply(request, STATUS_THREAD_IS_TERMINATING);"] {
        let at = GLUE.find(failure).unwrap();
        let claim = GLUE[..at].rfind("reserve_callback_resume(").unwrap();
        let reacquire = GLUE[..claim].rfind("reacquire_parked_callback_page(").unwrap();
        assert!(claim - reacquire < 600,
            "{failure}: the page is taken back before the resume is claimed");
    }
    let completion = GLUE.split_once("pub(crate) unsafe fn complete_controlled_user_callback(")
        .and_then(|(_, body)| body.split_once("\n}\n").map(|(body, _)| body))
        .expect("NtCallbackReturn completion");
    let restore = completion.find("select_and_restore_shared_resume_snapshot_outcome(").unwrap();
    let copy = completion.find("copy_callback_result_to_shared(").unwrap();
    let reply = completion.find("if !publish_callback_reply(").unwrap();
    assert!(restore < copy && copy < reply,
        "NtCallbackReturn must restore its page before payload copy and Reply publication");
}

// #419 boot 44660203546: every NtCallbackReturn restore was "restore-not-applied". The page was
// parked when the pump returned, after the callback rendezvous had already lifted the client
// context out of it, so the parked page never matched the frame's recorded publication.
#[test]
fn a_callback_suspension_parks_its_page_before_the_root_lifts_the_client_context() {
    let glue = compact(GLUE);
    let suspend = glue.find("ifsuspend_component{").expect("callback rendezvous suspends");
    let body = &glue[suspend..];
    let park = body.find("park_callback_suspended_page(").expect("the rendezvous parks the page");
    let lift = body.find("capture_suspended_published_win32k_context(client);").unwrap();
    assert!(park < lift, "the exact page is parked before its context cells are cleared");
    let pending = compact(PENDING);
    let settle = pending.find("pub(crate)unsafefnsettle_pump_page(").unwrap();
    let body = &pending[settle..];
    let skip = body.find("}elseifpump.callback_suspended{").expect("callback suspension already parked");
    assert!(skip < body.find("}elseifpump.page_yielded(){").unwrap());
}

// #419 boot 44660203546: a kernel job's source-work resume returned, then its runner resumed
// dispatch 93 over the page the job still held (reacquire not-top, then finish empty).
#[test]
fn a_returned_kernel_job_leaves_its_runner_before_another_dispatch_resumes() {
    const ACTIVATION: &str =
        include_str!("../../../components/ntos-executive/src/kernel_provider_activation.rs");
    let source = compact(ACTIVATION);
    let runner = source.find("pub(crate)unsafefnrun_kernel_job(").unwrap();
    let body = &source[runner..];
    let looped = body.find("loop{").unwrap();
    let body = &body[looped..];
    let returned = body.find("ifletSome(status)=result.returned(){returnOk(KernelJobRun::Returned(status));}").unwrap();
    let resume = body.find("component_resume::run_outer(handler);").unwrap();
    assert!(returned < resume);
}

// #419 boot 44689472419: both remaining violations were a kernel job parked for the service
// loop (wait captured) that kept the page active, so the next resume found it not-top and the
// next root ingress found it held. A parked job runs on without a publication.
#[test]
fn a_kernel_job_releases_the_page_where_its_run_returns_or_parks() {
    const ACTIVATION: &str =
        include_str!("../../../components/ntos-executive/src/kernel_provider_activation.rs");
    let source = compact(ACTIVATION);
    let runner = source.find("pub(crate)unsafefnrun_kernel_job(").unwrap();
    let body = &source[runner..source[runner..].find("unsafefndrive_kernel_job(").unwrap() + runner];
    assert!(body.contains("Ok(KernelJobRun::Returned(_)|KernelJobRun::Parked)"));
    assert!(body.contains("SharedPagePumpSettlement::Completed"));
    assert!(!compact(GLUE).contains("b\"kernel-job-complete\""), "one settlement owner");
}
