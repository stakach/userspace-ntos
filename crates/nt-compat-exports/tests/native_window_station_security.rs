//! #753 slice 3b: a created window station is assigned its descriptor by the hosted
//! `ObInsertObject`, as ReactOS `IntCreateWindowStation` gets it (`winsta.c:706,767`).
//!
//! - `ObCreateObject` keeps the ObjectAttributes `(RootDirectory, ObjectName)` with the creator
//!   descriptor (`ObpCaptureObjectCreateInformation`).
//! - `ObInsertObject` assigns the descriptor before the first handle, as the inserting thread,
//!   from the creator descriptor and the Directory the name resolves into
//!   (`ob/obhandle.c:3180-3195`). A refused assignment consumes the creator reference.
//! - Root resolves that Directory in the creating caller's namespace and reads its descriptor.
//!
//! The policy is tested in `nt-user-host` (`win32k_object_security.rs`) and the create
//! information in `nt-object-manager` (`win32k_user_objects/tests.rs`).

const WIN32K: &str = include_str!("../../../components/ntos-executive/src/win32k_subsystem.rs");
const SECURITY: &str =
    include_str!("../../../components/ntos-executive/src/win32k_subsystem/object_security.rs");
const SUBJECT: &str =
    include_str!("../../../components/ntos-executive/src/provider_win32k_subject.rs");
const NAMESPACE: &str =
    include_str!("../../../components/ntos-executive/src/exec_namespace_security.rs");

fn squash(source: &str) -> String {
    source.split_whitespace().collect()
}

fn body(source: &str, signature: &str) -> String {
    let start = source
        .split_once(signature)
        .unwrap_or_else(|| panic!("missing `{signature}`"))
        .1;
    squash(start.split_once("\n}\n").unwrap().0)
}

fn position(haystack: &str, needle: &str) -> usize {
    haystack
        .find(&squash(needle))
        .unwrap_or_else(|| panic!("missing `{needle}`"))
}

#[test]
fn create_retains_the_window_station_name_for_insert() {
    let create = body(WIN32K, "extern \"win64\" fn s_ob_create_object(");
    let capture = position(&create, "object_attributes_create_name(object_attributes)");
    let created = position(&create, ".create(kind, obj_type, body, descriptor, name, attributes)");
    let retained = position(&create, ".retain_create_name(body, generation, create_name)");
    assert!(capture < created && created < retained);
}

#[test]
fn malformed_nonnull_object_name_is_refused_instead_of_becoming_unnamed() {
    // ObjectAttributes == NULL, ObjectName == NULL, and a zero-length name may be unnamed.
    // A nonzero odd Length, a nonzero Length with NULL Buffer, and oversize must be errors;
    // otherwise ObInsertObject omits the named object's parent-directory descriptor.
    let create_name = body(WIN32K, "unsafe fn object_attributes_create_name(");
    position(
        &create_name,
        "classify_object_name_header(root, header).map_err(|status| status as i32)?",
    );
    assert!(!create_name.contains("object_attributes_unicode_buffer(object_attributes)"));
    // Other win32k ObjectAttributes probes intentionally retain their old permissive helper.
    position(
        &squash(WIN32K),
        "unsafe fn object_attributes_unicode_buffer(",
    );
}

#[test]
fn insert_assigns_before_the_first_handle_and_a_refusal_consumes_the_creator_reference() {
    let insert = body(WIN32K, "extern \"win64\" fn s_ob_insert_object(");
    let assign = position(&insert, "object_security::assign_on_insert(object)");
    let refused = position(&insert, "s_ob_dereference_object(object); return status;");
    let published = position(&insert, "user_object_handle::store().insert(object)");
    assert!(assign < refused && refused < published);
}

#[test]
fn insert_assignment_names_the_create_directory_as_the_inserting_thread() {
    let assign = body(SECURITY, "pub(super) unsafe fn assign_on_insert(");
    position(&assign, ".pending_create_info(object)");
    position(&assign, "AssignmentDirectory { root: create_name.root(),");
    // No caller AccessState: SeCreateAccessState on the current thread.
    position(&assign, "assign_from_descriptors( 0, None,");
    let policy = body(SECURITY, "pub(crate) unsafe fn assign(");
    position(&policy, "assign_exact_user_object(");
    assert!(!policy.contains("desktop_object_type_addr"));
}

#[test]
fn root_resolves_the_parent_directory_before_policy() {
    let advance = squash(SUBJECT);
    let resolve = position(
        &advance,
        "resolve_parent_descriptor(self.owner.caller, directory)",
    );
    let policy = position(&advance, "win32k_subsystem::object_security::assign(");
    assert!(resolve < policy);
    position(&advance, "directory.ascii_parent_path()?");
    let parent = body(NAMESPACE, "pub(crate) fn created_object_parent_descriptor(");
    let root = position(
        &parent,
        "self.native_directory_root_and_path(caller, root, parent_path)?",
    );
    let directory = position(&parent, "self.obj_resolve(parent_path, root)");
    let descriptor = position(&parent, "self.directory_security_descriptor(parent)?");
    assert!(root < directory && directory < descriptor);
    assert!(!parent.contains("self.obj_parent("));
}

#[test]
fn window_station_assignments_are_counted() {
    position(&squash(SECURITY), "print_str(b\" window-stations=\");");
}
