//! #789 native wiring RED. The executive is not a host-executable crate, so these guards cover
//! the two boundaries that pure TokenStore/name-policy tests cannot reach: the caller's captured
//! OBJECT_ATTRIBUTES snapshot and NtQueryObject's handle-to-namespace lookup.

const HANDLER: &str = include_str!("../../../components/ntos-executive/src/exec_handler.rs");
const NAMESPACE_SECURITY: &str =
    include_str!("../../../components/ntos-executive/src/exec_namespace_security.rs");
const TOKEN_SECURITY: &str =
    include_str!("../../../components/ntos-executive/src/exec_token_object_security.rs");

fn between<'a>(source: &'a str, start: &str, end: &str) -> &'a str {
    source
        .split_once(start)
        .expect("native entry point")
        .1
        .split_once(end)
        .expect("following native entry point")
        .0
}

#[test]
fn token_name_creation_uses_the_captured_oa_and_its_case_policy() {
    let create = between(
        HANDLER,
        "unsafe fn nt_create_token(",
        "unsafe fn nt_open_thread_token(",
    );
    assert_eq!(
        create
            .matches("self.capture_user(object_attributes)")
            .count(),
        1
    );
    assert!(create.contains("captured_oa"));
    assert!(
        !create.contains("self.capture_named_object_attributes(object_attributes)"),
        "name admission must not re-read the 48-byte OA after privilege/QoS capture"
    );
    assert!(
        !create.contains("return STATUS_NOT_SUPPORTED"),
        "a representable ObjectName must reach name admission"
    );
    assert!(
        create.contains("OBJ_KIND_TOKEN"),
        "a named Token needs its own namespace kind"
    );
    assert!(
        create.contains("admit_named_create"),
        "OBJ_OPENIF and collision/type decisions must use the tested name policy"
    );
    assert!(
        create.contains("original_path()")
            && (create.contains("0x40") || create.contains("OBJ_CASE_INSENSITIVE")),
        "OBJ_CASE_INSENSITIVE must choose whether the original name spelling matches"
    );
    assert!(
        create.contains("obj_resolve_authorized_case") || create.contains("obj_child_case"),
        "a case-sensitive request cannot reuse a differently cased Token name"
    );
    let captured = create.find("nt_security::capture_token(").unwrap();
    let creator = create.find("self.capture_token_creator_security(&oa)").unwrap();
    let openif = create.find("self.admit_named_object_directory(").unwrap();
    assert!(captured < openif && creator < openif,
        "malformed Token arguments and creator SD must fail before OPENIF returns NAME_EXISTS");
    assert!(create.contains("let force_access_check = attributes & 0x400 != 0"));
    assert!(create.contains("self.native_handle_caller(previous_mode)"),
        "forced access checks cannot change kernel RootDirectory handle lookup scope");
    assert!(create.contains("token, desired_access, previous_mode, false, force_access_check,"),
        "OBJ_FORCE_ACCESS_CHECK must apply to OPENIF's Token DACL check");
    assert!(create.contains("token, previous_mode, false, creator.as_deref(), parent_descriptor,"),
        "creator assignment must keep the authenticated caller mode");
    assert!(create.contains("force_access_check,"),
        "creator assignment must receive the independent forced check mode");
    assert!(create.contains("self.grant_created_token_handle(")
        && create.contains("self.insert_granted_token_handle(caller_pid, token, granted, out)"),
        "a new Token handle must privilege-check ACCESS_SYSTEM_SECURITY before publication");
    assert!(create.find("self.grant_created_token_handle(").unwrap()
        < create.find("self.token_store.insert_created(").unwrap(),
        "a denied create grant cannot leave a provisional Token object");
}

#[test]
fn token_handle_query_resolves_only_its_live_namespace_entry() {
    let lookup = between(
        HANDLER,
        "fn query_object_namespace_index(",
        "fn query_object_resolve(",
    );
    assert!(
        lookup.contains("HandleObject::TokenObject(token)"),
        "NtQueryObject must find a named Token from the real token handle"
    );
    assert!(
        lookup.contains("OBJ_KIND_TOKEN") && lookup.contains("entry.payload"),
        "a Token name lookup must check the live entry kind and token payload"
    );
}

#[test]
fn token_namespace_pseudo_handle_is_rejected_before_query_or_mutation() {
    let resolve = between(HANDLER, "fn query_object_resolve(", "fn query_object_handle_flags(");
    assert!(resolve.contains("entry.is_live() && entry.kind != OBJ_KIND_TOKEN"),
        "OBJ_HANDLE_BASE must not grant Token query, DELETE, or permanence mutation");
    assert!(resolve.contains("HandleObject::Opaque(handle)"));
    for (start, end) in [
        ("fn nt_make_temporary_object(", "fn nt_make_permanent_object("),
        ("fn nt_make_permanent_object(", "fn pipe_leaf16_into("),
    ] {
        assert!(between(HANDLER, start, end).contains("self.query_object_resolve(handle)"));
    }
}

#[test]
fn named_token_checks_directory_rights_and_inherits_the_exact_parent_descriptor() {
    let create = between(HANDLER, "unsafe fn nt_create_token(", "unsafe fn nt_open_thread_token(");
    let admission = between(
        NAMESPACE_SECURITY,
        "pub(super) fn admit_named_object_directory(",
        "pub(super) fn capture_named_creator_security_descriptor(",
    );
    assert!(create.contains("self.admit_named_object_directory("));
    assert!(admission.contains("obj_resolve_authorized_case(")
        && admission.contains("DIRECTORY_TRAVERSE_ACCESS")
        && admission.contains("DIRECTORY_CREATE_OBJECT_ACCESS")
        && admission.contains("authorize_directory_open(")
        && admission.contains("check(parent, DIRECTORY_CREATE_OBJECT_ACCESS)")
        && admission.contains("directory_security_descriptor(parent)"));
    assert!(admission.contains("subject.release(&mut self.token_store)"));
    assert!(create.contains("self.insert_service_token_security_with_parent("));
    assert!(TOKEN_SECURITY.contains("assign_inserted_token_security_with_parent("));
    assert!(create.contains("entry.identity == parent_identity"));
}
