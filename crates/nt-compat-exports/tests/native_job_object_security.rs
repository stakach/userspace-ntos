//! #753 slice 2: Job objects carry their own descriptor, as a ReactOS `SecurityRequired` type
//! (`ps/psmgr.c:411-443`).
//!
//! - `NtCreateJobObject`'s `ObInsertObject` (`ps/job.c:1808`) assigns it from the caller's
//!   ObjectAttributes descriptor, the parent directory of a named job and the caller's defaults,
//!   and grants the creator its mapped request. An OPENIF create of an existing job is an open.
//! - `NtOpenJobObject`'s `ObOpenObjectByName` (`ps/job.c:1890`) checks the descriptor.
//! - `ObDuplicateObject` checks a widened Job duplicate against it.
//!
//! The policy is tested in `nt-security` (`job_object_security_tests.rs`,
//! `duplicate_access_tests.rs`), `nt-process` and `nt-user-host` (`ps_object_security_tests.rs`).

const HANDLER: &str = include_str!("../../../components/ntos-executive/src/exec_handler.rs");
const GLUE: &str =
    include_str!("../../../components/ntos-executive/src/exec_job_object_security.rs");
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
fn job_services_receive_the_callers_previous_mode() {
    let handler = squash(HANDLER);
    for dispatch in [
        "self.nt_create_job_object(args, ctx.previous_mode",
        "self.nt_open_job_object(args, ctx.previous_mode",
    ] {
        assert!(handler.contains(&squash(dispatch)), "{dispatch}");
    }
}

#[test]
fn a_new_job_is_assigned_its_descriptor_before_a_name_or_handle_publishes_it() {
    let nt = body(HANDLER, "unsafe fn nt_create_job_object(");
    let assign = position(&nt, "self.assign_created_job_security(");
    let create = position(&nt, "self.pm.create_job(session_id)");
    let insert = position(&nt, "self.pm.insert_job_security(id, descriptor)");
    let name = position(&nt, "self.publish_object_name(name, OBJ_KIND_JOB");
    let handle = position(
        &nt,
        "self.mint_job_handle(id, nt_process::job::map_job_access(desired_access),",
    );
    assert!(assign < create && create < insert && insert < name && name < handle);
}

#[test]
fn an_existing_job_is_opened_only_through_its_descriptor_check() {
    let create = body(HANDLER, "unsafe fn nt_create_job_object(");
    let check = position(
        &create,
        "self.authorize_job_open(id, desired_access, previous_mode, path)",
    );
    assert!(check < position(&create, "self.mint_job_handle(id, granted, captured.attributes)"));

    let open = body(HANDLER, "unsafe fn nt_open_job_object(");
    let check = position(
        &open,
        "self.authorize_job_open(id, nt_ulong_arg(args[1]), previous_mode, path)",
    );
    assert!(check < position(&open, "self.mint_job_handle(id, granted, captured.attributes)"));

    // The handle stores exactly the access its caller decided.
    let mint = body(HANDLER, "fn mint_job_handle(");
    assert!(!mint.contains("map_job_access"));
}

#[test]
fn job_refusals_are_traced_and_widened_duplicates_check_the_descriptor() {
    let glue = body(GLUE, "pub(super) fn authorize_job_open(");
    assert!(glue.contains(&squash("authorize_job_object_open(")));
    assert!(glue.contains(&squash("DeniedObject::Job")));
    assert!(squash(TRACE).contains(&squash("Self::Job => b\"Job\",")));

    let classify = body(DUPLICATE, "fn duplicate_security(");
    assert!(classify.contains(&squash(
        "HandleObject::Job(job) => DuplicateSecurity::Job(self.pm.job_security(job).ok_or(nt_process::STATUS_INVALID_HANDLE)"
    )));
    let duplicate = body(
        DUPLICATE,
        "pub(crate) fn duplicate_process_handle_with_access(",
    );
    assert!(!duplicate.contains("map_job_access"));
}
