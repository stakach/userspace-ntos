//! #753: naming a dispatcher object or I/O completion port is checked against the Directories on
//! its path. ReactOS `ObpLookupObjectName` checks `DIRECTORY_TRAVERSE` while it walks the name
//! (`ob/obname.c:802-827`) and `DIRECTORY_CREATE_OBJECT` on the parent before it inserts a new
//! object (`ob/obname.c:871-884`).
//!
//! The access decision itself is tested in `nt-security` (`tests/directory_security.rs`).

const HANDLER: &str = include_str!("../../../components/ntos-executive/src/exec_handler.rs");
const DEBUG_OBJECT: &str =
    include_str!("../../../components/ntos-executive/src/exec_debug_object.rs");
const NAMED: &str = include_str!("../../../components/ntos-executive/src/exec_named_objects.rs");
const NAMESPACE: &str =
    include_str!("../../../components/ntos-executive/src/exec_namespace_security.rs");

fn squash(source: &str) -> String {
    source.split_whitespace().collect()
}

fn section(source: &str, start: &str) -> String {
    let tail = source
        .split_once(start)
        .unwrap_or_else(|| panic!("missing `{start}`"))
        .1;
    squash(tail.split_once("\n    }\n").unwrap().0)
}

fn position(haystack: &str, needle: &str) -> usize {
    haystack
        .find(&squash(needle))
        .unwrap_or_else(|| panic!("missing `{needle}`"))
}

#[test]
fn one_admission_checks_traversal_then_the_right_to_create() {
    let admission = section(NAMESPACE, "fn admit_named_object_directory(");
    let traverse = position(&admission, "DIRECTORY_TRAVERSE_ACCESS");
    let resolve = position(&admission, "self.obj_resolve_authorized_case(");
    let create = position(&admission, "DIRECTORY_CREATE_OBJECT_ACCESS");
    assert!(traverse < resolve && resolve < create);
    // An open of a missing name reports it without asking for the right to create.
    assert!(position(&admission, "if !insert {") < create);
    // A refusal is visible in the serial evidence.
    position(&admission, "DeniedObject::Directory");
    position(&admission, "subject.release(&mut self.token_store)");
}

#[test]
fn a_create_is_admitted_by_its_directory_before_it_is_published_there() {
    let create = section(NAMED, "fn create_named_object_as(");
    let admit = position(&create, "self.admit_named_object_create(");
    let assign = position(&create, "assign_named_object_security(");
    let publish = position(&create, "self.publish_named_object(&name, kind,");
    assert!(admit < assign && assign < publish);
    assert!(!create.contains("self.obj_resolve("), "the name is looked up unchecked");
}

#[test]
fn both_lookups_walk_the_checked_path() {
    for owner in ["fn admit_named_object_create<", "fn admit_named_object_open("] {
        position(&section(NAMED, owner), "self.admit_named_object_directory(");
    }
}

#[test]
fn an_open_walks_the_checked_path() {
    let open = section(NAMED, "fn open_named_object(");
    let admit = position(&open, "self.admit_named_object_open(");
    assert!(admit < position(&open, "self.authorize_named_object_open("));
    assert!(!open.contains("self.obj_resolve("), "the name is looked up unchecked");
}

#[test]
fn a_named_token_uses_the_same_admission() {
    let create = section(HANDLER, "unsafe fn nt_create_token(");
    position(&create, "self.admit_named_object_directory(");
}

#[test]
fn a_provider_create_is_checked_on_the_directory_not_on_its_handle() {
    // `ObpLookupObjectName` references the RootDirectory handle for no access
    // (`ob/obname.c:505-510`); the Directory's descriptor decides.
    let provider = section(NAMED, "fn provider_create_named_event");
    assert!(!provider.contains("DIRECTORY_CREATE_OBJECT_ACCESS"));
    position(&provider, "self.create_named_object_as(caller,");
}

#[test]
fn jobs_debug_objects_and_keyed_events_use_the_same_admission() {
    let job = section(HANDLER, "unsafe fn nt_create_job_object(");
    let debug = section(DEBUG_OBJECT, "unsafe fn nt_create_debug_object(");
    let keyed = squash(
        HANDLER
            .split_once("NativeService::NtCreateKeyedEvent => unsafe {")
            .unwrap()
            .1
            .split_once("\n            NativeService::")
            .unwrap()
            .0,
    );
    for (create, kind, assign) in [
        (&job, "OBJ_KIND_JOB", "self.assign_created_job_security("),
        (&debug, "OBJ_KIND_DEBUG_OBJECT", "self.assign_created_debug_object_security("),
        (&keyed, "OBJ_KIND_KEYED_EVENT", "self.assign_created_keyed_event_security("),
    ] {
        let admit = position(create, "self.admit_named_object_create(");
        let assign = position(create, assign);
        let publish = position(create, "self.publish_object_name(");
        assert!(admit < assign && assign < publish, "{kind}");
        assert!(create[admit..].contains(kind), "{kind}");
        assert!(!create.contains("self.obj_resolve("), "{kind} is looked up unchecked");
        assert!(!create.contains("self.obj_create("), "{kind} is published unchecked");
    }

    let open = section(HANDLER, "unsafe fn nt_open_job_object(");
    position(&open, "self.admit_named_object_open(");
    assert!(!open.contains("self.obj_resolve("));
    let open = squash(
        HANDLER
            .split_once("NativeService::NtOpenKeyedEvent => unsafe {")
            .unwrap()
            .1
            .split_once("\n            NativeService::")
            .unwrap()
            .0,
    );
    position(&open, "self.admit_named_object_open(");
    assert!(!open.contains("self.obj_resolve("));
}
