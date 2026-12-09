//! #753 slice 3a: debug objects carry their own descriptor and may be named, as a ReactOS
//! `SecurityRequired` type (`dbgk/dbgkobj.c:1515`).
//!
//! - `NtCreateDebugObject`'s `ObInsertObject` (`dbgk/dbgkobj.c:1632`) assigns it from the
//!   caller's ObjectAttributes descriptor, the parent directory of a named object and the
//!   caller's defaults, inserts the name, and grants the creator its mapped request. An OPENIF
//!   create of an existing named object is an open checked against its descriptor.
//! - `DbgkOpenProcessDebugPort` (`dbgk/dbgkobj.c:1551`) opens the port with MAXIMUM_ALLOWED
//!   through `ObOpenObjectByPointer` at PreviousMode, so the descriptor decides the access.
//! - `DbgkpCloseObject` runs on the last handle; a permanent name keeps the inactive body.
//!
//! The policy is tested in `nt-security` (`debug_object_security_tests.rs`), `nt-process` and
//! `nt-user-host` (`ps_object_security_tests.rs`).

const HANDLER: &str = include_str!("../../../components/ntos-executive/src/exec_handler.rs");
const DEBUG: &str = include_str!("../../../components/ntos-executive/src/exec_debug_object.rs");
const MAIN: &str = include_str!("../../../components/ntos-executive/src/main.rs");
const DIRECTORY_QUERY: &str =
    include_str!("../../../components/ntos-executive/src/exec_directory_query.rs");
const TRACE: &str = include_str!("../../../components/ntos-executive/src/access_denial_trace.rs");

fn squash(source: &str) -> String {
    source.split_whitespace().collect()
}

fn body(source: &str, signature: &str) -> String {
    let start = source
        .split_once(signature)
        .unwrap_or_else(|| panic!("missing `{signature}`"))
        .1;
    squash(start.split_once("\n    }\n").unwrap().0)
}

fn position(haystack: &str, needle: &str) -> usize {
    haystack
        .find(&squash(needle))
        .unwrap_or_else(|| panic!("missing `{needle}`"))
}

#[test]
fn debug_object_services_receive_the_callers_previous_mode() {
    let handler = squash(HANDLER);
    for dispatch in [
        "self.nt_create_debug_object(args, ctx.previous_mode",
        "nt_ulong_arg(args[3]), args[4], ctx.previous_mode",
    ] {
        assert!(handler.contains(&squash(dispatch)), "{dispatch}");
    }
}

#[test]
fn a_new_debug_object_is_assigned_its_descriptor_before_a_name_or_handle_publishes_it() {
    let nt = body(DEBUG, "unsafe fn nt_create_debug_object(");
    let flags = position(&nt, "flags & !nt_process::dbgk::DBGK_ALL_FLAGS != 0");
    let capture = position(&nt, "self.capture_named_object_attributes(address)");
    let assign = position(&nt, "self.assign_created_debug_object_security(");
    let create = position(&nt, "self.pm.create_debug_object(flags)");
    let insert = position(
        &nt,
        "self.pm.insert_debug_object_security(object, descriptor)",
    );
    let name = position(&nt, "self.obj_create(path, root, OBJ_KIND_DEBUG_OBJECT");
    let handle = position(
        &nt,
        "nt_process::dbgk::map_debug_object_access(desired_access)",
    );
    assert!(
        flags < capture
            && capture < assign
            && assign < create
            && create < insert
            && insert < name
            && name < handle
    );
}

#[test]
fn an_openif_create_of_an_existing_name_is_a_checked_open() {
    let nt = body(DEBUG, "unsafe fn nt_create_debug_object(");
    let resolve = position(&nt, "self.obj_resolve(path, root)");
    let assign = position(&nt, "self.assign_created_debug_object_security(");
    assert!(resolve < assign);
    let open = body(DEBUG, "fn open_existing_named_debug_object(");
    let kind = position(&open, "!= OBJ_KIND_DEBUG_OBJECT");
    let openif = position(&open, "attributes & OBJ_OPENIF == 0");
    let check = position(
        &open,
        "self.authorize_debug_object_open(object, desired_access, previous_mode, path)",
    );
    let handle = position(
        &open,
        "nt_process::HandleObject::DebugObject(object), granted",
    );
    let exists = position(&open, "STATUS_OBJECT_NAME_EXISTS");
    assert!(kind < openif && openif < check && check < handle && handle < exists);
}

#[test]
fn a_named_debug_object_is_assigned_under_its_parent_directory() {
    let assign = body(DEBUG, "fn assign_created_debug_object_security(");
    let parent = position(&assign, "self.obj_parent(path, root)");
    let descriptor = position(&assign, "self.directory_security_descriptor(index)");
    let caller = position(&assign, "self.native_handle_caller(previous_mode)");
    let assigned = position(&assign, "assign_debug_object_security(");
    assert!(parent < descriptor && descriptor < caller && caller < assigned);
}

#[test]
fn process_debug_object_handle_opens_with_maximum_allowed_at_previous_mode() {
    let query = body(HANDLER, "unsafe fn query_process_information_captured(");
    let class = query.split_once("30=>{").unwrap().1;
    let class = class.split_once("31=>{").unwrap().0;
    let port = position(class, "self.pm.process_debug_port(pid)");
    let check = position(
        class,
        "self.authorize_debug_object_open(object, MAXIMUM_ALLOWED, previous_mode,",
    );
    let handle = position(
        class,
        "nt_process::HandleObject::DebugObject(object), granted",
    );
    assert!(port < check && check < handle);
    assert!(!class.contains("DEBUG_OBJECT_ALL_ACCESS"));
}

#[test]
fn the_last_handle_closes_the_object_and_only_a_permanent_name_keeps_its_body() {
    let handler = squash(HANDLER);
    assert!(handler.contains(&squash("self.close_last_debug_object_handle(object)")));
    let close = body(DEBUG, "fn close_last_debug_object_handle(");
    let permanent = position(&close, "self.obj_ns[index].permanent");
    let keep = position(&close, "self.pm.close_debug_object(object)");
    let unlink = position(&close, "self.obj_ns[index].unlink()");
    let destroy = position(&close, "self.pm.destroy_debug_object(object)");
    assert!(permanent < keep && keep < unlink && unlink < destroy);
}

#[test]
fn a_named_debug_object_is_a_namespace_kind_of_its_own() {
    assert!(MAIN.contains("const OBJ_KIND_DEBUG_OBJECT: u8 = 10;"));
    assert!(squash(DIRECTORY_QUERY).contains("OBJ_KIND_DEBUG_OBJECT=>\"DebugObject\""));
    let namespace = body(HANDLER, "fn query_object_namespace_index(");
    assert!(namespace.contains(&squash(
        "if let nt_process::HandleObject::DebugObject(object) = object {
            return self.debug_object_namespace_index(object);"
    )));
}

#[test]
fn debug_object_refusals_are_traced_by_type() {
    let trace = squash(TRACE);
    assert!(trace.contains("DebugObject=9,"));
    assert!(trace.contains("Self::DebugObject=>b\"DebugObject\""));
    let open = body(DEBUG, "fn authorize_debug_object_open(");
    assert!(open.contains("DeniedObject::DebugObject"));
}

#[test]
fn a_widened_debug_object_duplicate_checks_its_descriptor() {
    const DUPLICATE: &str =
        include_str!("../../../components/ntos-executive/src/exec_duplicate_object.rs");
    let classify = body(DUPLICATE, "fn duplicate_security(");
    assert!(classify.contains(&squash(
        "HandleObject::DebugObject(object) => DuplicateSecurity::DebugObject(
            self.pm
                .debug_object_security(object)
                .ok_or(nt_process::STATUS_INVALID_HANDLE),"
    )));
}
