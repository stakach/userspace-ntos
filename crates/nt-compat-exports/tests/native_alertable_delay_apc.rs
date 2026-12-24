//! #979: a user APC ends a parked alertable NtDelayExecution, as ReactOS
//! `KeDelayExecutionThread` (`ke/wait.c`) does with STATUS_USER_APC.

const DELAY_APC: &str = include_str!("../../../components/ntos-executive/src/delay_apc.rs");
const USER_APC: &str = include_str!("../../../components/ntos-executive/src/user_apc.rs");
const SERVICE: &str = include_str!("../../../components/ntos-executive/src/service_sec_image.rs");
const ROUTE: &str =
    include_str!("../../../components/ntos-executive/src/executor/native_timer_route.rs");
const MAIN: &str = include_str!("../../../components/ntos-executive/src/main.rs");
const HANDLER: &str = include_str!("../../../components/ntos-executive/src/exec_handler.rs");

fn function<'a>(source: &'a str, declaration: &str) -> &'a str {
    let start = source.find(declaration).unwrap_or_else(|| panic!("missing {declaration}"));
    let indent = &source[source[..start].rfind('\n').map_or(0, |at| at + 1)..start];
    let indent: String = indent.chars().take_while(|c| *c == ' ').collect();
    let end = source[start..].find(&format!("\n{indent}}}\n")).expect("function end");
    &source[start..start + end]
}

fn position(body: &str, needle: &str) -> usize {
    body.find(needle).unwrap_or_else(|| panic!("missing {needle}"))
}

#[test]
fn a_queued_apc_reconciles_parked_delays_with_the_other_alertable_waits() {
    assert!(function(SERVICE, "unsafe fn reconcile_user_apc_waits(")
        .contains("crate::delay_apc::request(nt_handler, tid)"));
}

#[test]
fn the_apc_is_claimed_before_the_wait_becomes_due_and_released_if_it_cannot() {
    let body = function(DELAY_APC, "pub(crate) unsafe fn request(");
    let claim = position(body, "claim_user_apc(");
    let alert = position(body, "alert_parked_timer(");
    let release = position(body, "release_user_apc_claim(");
    let rearm = position(body, "delay_timer_rearm(");
    assert!(claim < alert && alert < release && release < rearm);
}

#[test]
fn an_apc_queued_between_the_entry_check_and_the_park_is_not_lost() {
    let body = function(MAIN, "unsafe fn delay_park(");
    assert!(position(body, "delay_apc::reserve()") < position(body, "park_timer_call("));
    assert!(position(body, "park_timer_call(") < position(body, "delay_apc::parked("));
    assert!(position(function(DELAY_APC, "pub(crate) unsafe fn parked("), "request(") > 0);
}

#[test]
fn the_due_reply_installs_the_claimed_apc_before_its_single_send() {
    let body = function(ROUTE, "unsafe fn send_and_settle_timer_reply(");
    let guard = position(body, "owner.reply_attempted = true");
    let stage = position(body, "delay_apc::complete(nt_handler, id.caller())");
    let send = position(body, "reply_deferred_timer(id, job, ");
    assert!(guard < stage && stage < send);
    let complete = function(DELAY_APC, "pub(crate) unsafe fn complete(");
    assert!(complete.contains("STATUS_USER_APC") && complete.contains("release_user_apc_claim("));
}

#[test]
fn the_exact_claim_is_rechecked_after_copyout_and_consumed_last() {
    let body = function(USER_APC, "pub(crate) unsafe fn install_claimed(");
    let stage = position(body, "stage_frame(");
    let recheck = stage + position(&body[stage..], "validate_user_apc_claim(");
    let write = position(body, "thread_context::write(");
    let commit = position(body, "commit_user_apc_claim(");
    assert!(stage < recheck && recheck < write && write < commit);
}

#[test]
fn the_alertable_argument_reaches_the_park_as_a_continuation() {
    let arm = &HANDLER[position(HANDLER, "NativeService::NtDelayExecution =>")..];
    assert!(arm[..900].contains("alertable.then(|| self.current_user_apc_continuation())"));
}
