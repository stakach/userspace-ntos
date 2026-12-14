//! #753 slice 1a: every token the executive inserts gets its object descriptor before a handle
//! or process publishes it, as `ObInsertObject` assigns one to a `SecurityRequired` type.
//!
//! | Site | Reference | Descriptor |
//! |---|---|---|
//! | NtCreateToken | ReactOS `se/tokenlif.c:411` | ObjectAttributes SD, else caller defaults |
//! | NtDuplicateToken | ReactOS `se/tokenlif.c:1984` | ObjectAttributes SD, else caller defaults |
//! | NtFilterToken | ReactOS `se/tokenlif.c:2239` | caller defaults |
//! | NtOpenThreadToken copy-on-open | ReactOS `se/token.c:1250-1315` | impersonation-token DACL |
//! | new process primary token | ReactOS `se/token.c:1396`, NT5 `ps/create.c:1583` | creator defaults |
//! | job ONLY_TOKEN replacement | NT5 `ps/psjob.c:365` | assigning thread's defaults |
//!
//! Client copies (`SeCopyClientToken`) and `SeFastFilterToken` results are never inserted, so they
//! keep none. The policy itself is tested in `nt-security` and `nt-user-host`
//! (`token_object_security_tests.rs`).

const HANDLER: &str = include_str!("../../../components/ntos-executive/src/exec_handler.rs");
const GLUE: &str =
    include_str!("../../../components/ntos-executive/src/exec_token_object_security.rs");

fn squash(source: &str) -> String {
    source.split_whitespace().collect()
}

fn body(signature: &str) -> String {
    let start = HANDLER.split_once(signature).unwrap().1;
    squash(start.split_once("\n    }\n").unwrap().0)
}

fn position(haystack: &str, needle: &str) -> usize {
    haystack
        .find(&squash(needle))
        .unwrap_or_else(|| panic!("missing `{needle}`"))
}

#[test]
fn token_services_receive_the_callers_previous_mode() {
    let handler = squash(HANDLER);
    for dispatch in [
        "NativeService::NtOpenThreadToken => unsafe { self.nt_open_thread_token(args, false, ctx.previous_mode) }",
        "NativeService::NtOpenThreadTokenEx => unsafe { self.nt_open_thread_token(args, true, ctx.previous_mode) }",
        "NativeService::NtDuplicateToken => unsafe { self.nt_duplicate_token(args, ctx.previous_mode) }",
        "NativeService::NtFilterToken => unsafe { self.nt_filter_token(args, ctx.previous_mode) }",
        "NativeService::NtCreateToken => unsafe { self.nt_create_token(args, ctx.previous_mode) }",
    ] {
        assert!(handler.contains(&squash(dispatch)), "{dispatch}");
    }
}

#[test]
fn duplicate_and_create_assign_the_object_attributes_descriptor_before_the_handle() {
    let duplicate = body("unsafe fn nt_duplicate_token(");
    assert!(position(&duplicate, "self.capture_token_creator_security(&oa)")
        < position(&duplicate, "self.insert_service_token_security(duplicate, previous_mode, false, creator.as_deref()")
        && position(&duplicate, "self.insert_service_token_security(duplicate, previous_mode, false, creator.as_deref()")
            < position(&duplicate, "self.insert_owned_token_handle("));

    let create = body("unsafe fn nt_create_token(");
    assert!(position(&create, "self.capture_token_creator_security(&oa)")
        < position(&create, "self.insert_service_token_security_with_parent(token, previous_mode, false, creator.as_deref(), parent_descriptor,")
        && position(&create, "self.insert_service_token_security_with_parent(token, previous_mode, false, creator.as_deref(), parent_descriptor,")
            < create.rfind(&squash("self.insert_granted_token_handle(caller_pid, token, granted, out)"))
                .expect("new-token handle insert"));
}

#[test]
fn filter_assigns_the_caller_defaults_before_the_handle() {
    let nt = body("unsafe fn nt_filter_token(");
    let assign = position(
        &nt,
        "self.insert_service_token_security(filtered, previous_mode, false, None)",
    );
    assert!(assign < position(&nt, "self.insert_owned_token_handle("));
}

#[test]
fn a_copied_thread_token_gets_the_impersonation_dacl_inserted_as_open_as_self_selects() {
    let nt = body("unsafe fn nt_open_thread_token(");
    let dacl = position(
        &nt,
        "nt_security::impersonation_token_descriptor(impersonation, primary)",
    );
    let assign = position(
        &nt,
        "self.insert_service_token_security(token, previous_mode, open_as_self, Some(&creator)",
    );
    assert!(dacl < assign && assign < position(&nt, "self.insert_granted_token_handle("));
    // The DACL names the target thread's process primary token (`Thread2->ThreadsProcess`).
    assert!(nt.contains(&squash("self.pm.process_primary_token(target_pid)")));
}

#[test]
fn new_and_job_replacement_primary_tokens_are_inserted_before_publication() {
    let create = body("fn allocate_hosted_process_slot(");
    let assign = position(&create, "self.insert_sub_process_token_security(token)");
    assert!(assign < position(&create, "self.pm.create_process_with_job_policy("));

    let assign_job = squash(HANDLER)
        .split_once(&squash(
            "self.job_token_policies.prepare_primary_replacement(",
        ))
        .unwrap()
        .1
        .to_string();
    let assign = position(
        &assign_job,
        "self.insert_sub_process_token_security(replacement)",
    );
    assert!(
        assign
            < position(
                &assign_job,
                "self.pm.commit_process_job_assignment(assignment)"
            )
    );
}

#[test]
fn uninserted_client_copies_keep_no_descriptor() {
    for signature in [
        "pub(crate) unsafe fn install_port_client_impersonation(",
        "unsafe fn nt_impersonate_thread(",
        "fn capture_lpc_static_security(",
    ] {
        assert!(!body(signature).contains("token_security"), "{signature}");
    }
    // A service-owned token is released when assignment fails; a process creator keeps its own.
    let glue = squash(GLUE);
    assert!(glue.contains(&squash(
        "if result.is_err() { let _ = self.token_store.release(token); }"
    )));
}
