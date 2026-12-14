//! #753 slice 1b: token opens and widened token duplicates check the token's descriptor.
//!
//! - `NtOpenProcessTokenEx` (ReactOS `ps/security.c:404`): `PsOpenTokenOfProcess` (:481)
//!   references the process with `PROCESS_QUERY_INFORMATION` at PreviousMode, then
//!   `ObOpenObjectByPointer` runs `ObCheckObjectAccess` on the token.
//! - `SepOpenThreadToken` (`se/token.c:1192`): a direct open is `ObOpenObjectByPointer`, checked
//!   as the caller with impersonation disabled for `OpenAsSelf`; a copy-on-open token is inserted
//!   unnamed (`ObInsertObject`), with no check.
//! - `ObDuplicateObject` checks a widened Token duplicate against its descriptor; a token that was
//!   never inserted has none and is granted (`ob/obsecure.c:468-473`).
//!
//! The policy is tested in `nt-security` and `nt-user-host` (`token_object_security_tests.rs`,
//! `duplicate_access_tests.rs`).

const HANDLER: &str = include_str!("../../../components/ntos-executive/src/exec_handler.rs");
const GLUE: &str =
    include_str!("../../../components/ntos-executive/src/exec_token_object_security.rs");
const DUPLICATE: &str =
    include_str!("../../../components/ntos-executive/src/exec_duplicate_object.rs");
const TRACE: &str = include_str!("../../../components/ntos-executive/src/access_denial_trace.rs");

fn squash(source: &str) -> String {
    source.split_whitespace().collect()
}

fn body(source: &str, signature: &str) -> String {
    let start = source.split_once(signature).unwrap().1;
    squash(start.split_once("\n    }\n").unwrap().0)
}

fn position(haystack: &str, needle: &str) -> usize {
    haystack
        .find(&squash(needle))
        .unwrap_or_else(|| panic!("missing `{needle}`"))
}

#[test]
fn open_process_token_needs_query_information_then_the_token_check() {
    let handler = squash(HANDLER);
    for dispatch in [
        "self.nt_open_process_token(args[0], nt_ulong_arg(args[1]), args[2], ctx.previous_mode",
        "self.nt_open_process_token(args[0], nt_ulong_arg(args[1]), args[3], ctx.previous_mode",
    ] {
        assert!(handler.contains(&squash(dispatch)), "{dispatch}");
    }
    let nt = body(HANDLER, "pub(crate) unsafe fn nt_open_process_token(");
    // ObReferenceObjectByHandle skips the access check for a kernel caller.
    assert!(nt.contains(&squash("nt_syscall::ProcessorMode::KernelMode => 0,")));
    assert!(nt.contains(&squash(
        "nt_syscall::ProcessorMode::UserMode => PROCESS_QUERY_INFORMATION,"
    )));
    let process = position(
        &nt,
        "self.pm.resolve_process_handle(caller_pid, process_handle, query_access)",
    );
    let check = position(
        &nt,
        "self.authorize_token_open(token, desired_access, previous_mode, false)",
    );
    let handle = position(
        &nt,
        "self.insert_granted_token_handle(caller_pid, token, granted, out)",
    );
    assert!(process < check && check < handle);
}

#[test]
fn a_direct_thread_token_open_is_checked_and_a_copy_is_not() {
    let nt = body(HANDLER, "unsafe fn nt_open_thread_token(");
    let check = position(
        &nt,
        "self.authorize_token_open(context.token, desired_access, previous_mode, open_as_self",
    );
    let retain = position(&nt, "self.token_store.retain(context.token)");
    assert!(check < retain);
    // The copied token's unnamed ObInsertObject grants the mapped request.
    assert!(nt.contains(&squash("nt_security::map_token_access(desired_access)")));
    assert!(nt.contains(&squash(
        "self.insert_granted_token_handle(caller_pid, owned, access, out)"
    )));
    assert!(!nt.contains("notyetcheck"));
}

#[test]
fn token_open_refusals_are_traced_as_token_denials() {
    let wrapper = body(GLUE, "pub(super) fn authorize_token_open(");
    assert!(wrapper.contains(&squash("self.authorize_token_open_with_check_mode(")));
    let glue = body(GLUE, "pub(super) fn authorize_token_open_with_check_mode(");
    assert!(glue.contains(&squash("authorize_token_object_open_with_check_mode(")));
    assert!(glue.contains(&squash("DeniedObject::Token")));
    assert!(squash(TRACE).contains(&squash("Self::Token => b\"Token\",")));
}

#[test]
fn widened_token_duplicates_use_the_token_descriptor() {
    let classify = body(DUPLICATE, "fn duplicate_security(");
    for arm in [
        "DuplicateSecurity::Token(self.token_duplicate_security(Some(token)))",
        "DuplicateSecurity::Token(self.token_duplicate_security(self.pm.process_primary_token(pid)),)",
    ] {
        assert!(classify.contains(&squash(arm)), "{arm}");
    }
    // Token access is mapped by the duplicate policy, not pre-mapped by the executive.
    let duplicate = body(
        DUPLICATE,
        "pub(crate) fn duplicate_process_handle_with_access(",
    );
    assert!(!duplicate.contains("map_token_access"));
}
