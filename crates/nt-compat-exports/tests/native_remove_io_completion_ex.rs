//! #28: NtRemoveIoCompletion and NtRemoveIoCompletionEx share one remove, and a user APC ends a
//! parked alertable one. Behaviour reference: Wine `ntdll/tests/file.c` `test_set_io_completion`.

const REMOVE: &str =
    include_str!("../../../components/ntos-executive/src/exec_remove_io_completion.rs");
const APC: &str = include_str!("../../../components/ntos-executive/src/io_completion_apc.rs");
const HANDLER: &str = include_str!("../../../components/ntos-executive/src/exec_handler.rs");
const MAIN: &str = include_str!("../../../components/ntos-executive/src/main.rs");
const SERVICE: &str = include_str!("../../../components/ntos-executive/src/service_sec_image.rs");
const TAIL: &str = include_str!("../../../components/ntos-executive/src/executor/syscall_tail.rs");

fn body<'a>(source: &'a str, declaration: &str) -> &'a str {
    let start = source.find(declaration).unwrap_or_else(|| panic!("missing {declaration}"));
    let line = source[..start].rfind('\n').map_or(0, |at| at + 1);
    let indent: String = source[line..].chars().take_while(|c| *c == ' ').collect();
    let end = source[start..].find(&format!("\n{indent}}}\n")).expect("function end");
    &source[start..start + end]
}

fn position(body: &str, needle: &str) -> usize {
    body.find(needle).unwrap_or_else(|| panic!("missing {needle}"))
}

#[test]
fn both_services_reach_one_remove() {
    assert!(HANDLER.contains("NativeService::NtRemoveIoCompletion => unsafe { self.nt_remove_io_completion(args) }"));
    assert!(HANDLER.contains("NativeService::NtRemoveIoCompletionEx => unsafe {"));
    assert!(MAIN.contains("(NativeService::NtRemoveIoCompletionEx, 0x309)"));
    for service in ["fn nt_remove_io_completion(", "fn nt_remove_io_completion_ex("] {
        assert!(body(REMOVE, service).contains("self.remove_io_completion("));
    }
}

#[test]
fn a_zero_count_is_refused_before_any_output() {
    let ex = body(REMOVE, "fn nt_remove_io_completion_ex(");
    assert!(position(ex, "return nt_io_completion::STATUS_INVALID_PARAMETER")
        < position(ex, "self.remove_io_completion("));
}

#[test]
fn the_apc_choice_precedes_association_and_association_precedes_removal() {
    let remove = body(REMOVE, "unsafe fn remove_io_completion(");
    let probe = position(remove, "probe_user_output(");
    let choice = position(remove, "apc_precedes_remove(");
    let deliver = position(remove, "interrupt_alertable_wait(");
    let associate = position(remove, "associate_thread(");
    let take = position(remove, "take_io_completion_packet(");
    assert!(probe < choice && choice < deliver && deliver < associate && associate < take);
}

#[test]
fn a_thread_loses_its_association_when_it_retires() {
    assert!(body(MAIN, "unsafe fn io_completion_cancel_thread(").contains("forget_thread("));
}

#[test]
fn a_parked_remove_is_reconciled_with_queued_apcs() {
    assert!(body(SERVICE, "unsafe fn reconcile_user_apc_waits(")
        .contains("crate::io_completion_apc::request(nt_handler, tid)"));
    assert!(position(TAIL, "io_completion_park(") < position(TAIL, "io_completion_apc::request("));
}

#[test]
fn the_row_is_fenced_across_copyout_and_replied_once() {
    let request = body(APC, "pub(crate) unsafe fn request(");
    let claim = position(request, "claim_user_apc(");
    let fence = position(request, "begin_reply_exact(");
    let install = position(request, "install_claimed(");
    let owned = position(request, "owns_reply_exact(");
    let send = position(request, "client_reply_on(");
    let finish = position(request, "finish(handler, waiter, sent)");
    assert!(claim < fence && fence < install && install < owned && owned < send && send < finish);
    assert!(request.contains("release_user_apc_claim("));
    assert!(body(APC, "unsafe fn finish(").contains("finish_exact(waiter, sent)"));
}

#[test]
fn an_alert_fences_the_row_before_it_replies() {
    let alert = body(APC, "pub(crate) unsafe fn alert(");
    let fence = position(alert, "begin_reply_exact(");
    let send = position(alert, "reply_parked_syscall(");
    let finish = position(alert, "finish(handler, waiter, sent)");
    assert!(fence < send && send < finish);
}
