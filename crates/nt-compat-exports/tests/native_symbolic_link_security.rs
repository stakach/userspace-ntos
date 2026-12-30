//! #753: a symbolic link is opened and created like any named object. ReactOS
//! `NtOpenSymbolicLinkObject` and `NtCreateSymbolicLinkObject` (`ob/oblink.c`) go through
//! `ObOpenObjectByName` and `ObInsertObject`, so the Directories on the path and the link's own
//! descriptor are checked, and the final link is not followed.
//!
//! The access decisions are tested in `nt-security` (`named_object_security_tests.rs`).

const HANDLER: &str = include_str!("../../../components/ntos-executive/src/exec_handler.rs");
const LINKS: &str =
    include_str!("../../../components/ntos-executive/src/exec_named_symbolic_links.rs");
const DRIVER_LINKS: &str =
    include_str!("../../../components/ntos-executive/src/exec_driver_symbolic_links.rs");
const DIRECTORY: &str =
    include_str!("../../../components/ntos-executive/src/exec_directory_query.rs");
const NAMED: &str = include_str!("../../../components/ntos-executive/src/exec_named_objects.rs");
const NAMESPACE: &str =
    include_str!("../../../components/ntos-executive/src/exec_namespace_security.rs");
const BOOT: &str =
    include_str!("../../../components/ntos-executive/src/exec_directory_security.rs");

fn squash(source: &str) -> String {
    source.split_whitespace().collect()
}

fn section(source: &str, start: &str, end: &str) -> String {
    let tail = source
        .split_once(start)
        .unwrap_or_else(|| panic!("missing `{start}`"))
        .1;
    squash(tail.split_once(end).unwrap().0)
}

fn method(source: &str, start: &str) -> String {
    section(source, start, "\n    }\n")
}

fn position(haystack: &str, needle: &str) -> usize {
    haystack
        .find(&squash(needle))
        .unwrap_or_else(|| panic!("missing `{needle}`"))
}

#[test]
fn an_open_checks_the_path_and_the_link_before_a_handle_exists() {
    let open = method(LINKS, "unsafe fn nt_open_symbolic_link_object(");
    let admit = position(&open, "self.open_named_object(OBJ_KIND_SYMBOLIC_LINK,");
    assert!(admit < position(&open, "self.publish_symbolic_link_handle(index, access, captured.attributes, out)"));
    assert!(!open.contains("self.mint_object_namespace_handle("));
    position(&squash(HANDLER), "self.nt_open_symbolic_link_object(args, ctx.previous_mode)");
}

#[test]
fn a_create_is_admitted_then_assigned_then_published() {
    let create = method(LINKS, "unsafe fn nt_create_symbolic_link_object(");
    let capture = position(&create, "self.capture_named_creator_security_descriptor(");
    let admit = position(&create, "self.admit_named_object_create(caller, OBJ_KIND_SYMBOLIC_LINK,");
    let assign = position(&create, "assign_named_object_security(NamedObjectType::SymbolicLink,");
    let canonical = position(&create, "object_manager_create_symbolic_link_any_case(");
    let publish = position(&create, "self.publish_named_object(&name, OBJ_KIND_SYMBOLIC_LINK,");
    let mint = position(&create,
        "let access = NamedObjectType::SymbolicLink.creator_access(desired_access);");
    assert!(!create.contains("self.mint_object_namespace_handle("));
    assert!(capture < admit && admit < assign && assign < canonical);
    assert!(canonical < publish && publish < mint);
}

#[test]
fn an_existing_link_is_opened_only_through_its_descriptor() {
    let create = method(LINKS, "unsafe fn nt_create_symbolic_link_object(");
    assert_eq!(create.matches("self.authorize_named_object_open(").count(), 1);
}

/// #1169: a driver's link reaches the processes' name table before any lookup or listing.
#[test]
fn driver_links_are_followed_before_a_name_is_looked_up_or_listed() {
    let admission = method(NAMESPACE, "fn admit_named_object_directory(");
    assert!(position(&admission, "self.follow_driver_links();")
        < position(&admission, "self.obj_resolve_authorized_case("));
    let listing = method(DIRECTORY, "fn snapshot_directory_entries(");
    assert!(position(&listing, "self.follow_driver_links();")
        < position(&listing, "self.obj_ns"));
    // `IoCreateSymbolicLink` names SePublicDefaultSd.
    let driver = method(DRIVER_LINKS, "fn apply_driver_link(");
    position(&driver, "public_default_security_descriptor()");
    position(&driver, "assign_system_named_object_security(NamedObjectType::SymbolicLink,");
    // A deleted name goes at once; the link lives as long as its handles.
    let unname = method(DRIVER_LINKS, "fn unname_symbolic_link(");
    assert!(position(&unname, "OBJ_PARENT_ANONYMOUS")
        < position(&unname, "self.release_opaque_namespace_reference(tag)"));
}

#[test]
fn neither_service_looks_a_name_up_unchecked() {
    for unchecked in ["self.obj_resolve", "self.obj_create(", "self.event_root_and_path("] {
        assert!(!LINKS.contains(unchecked), "`{unchecked}`");
    }
}

#[test]
fn the_final_link_is_followed_unless_a_link_is_named() {
    let admission = method(NAMESPACE, "fn admit_named_object_directory(");
    position(&admission, "path, root, follow_final_link, case_insensitive, check_traverse,");
    for owner in ["fn admit_named_object_create<", "fn admit_named_object_open("] {
        position(&method(NAMED, owner), "kind != OBJ_KIND_SYMBOLIC_LINK");
    }
}

#[test]
fn links_created_during_boot_have_descriptors() {
    let seed = section(BOOT, "fn prepare_boot_symbolic_link_security(", "\n}\n");
    position(&seed, "dos_devices_security_descriptor(protection_mode)");
    position(&seed, "public_default_security_descriptor()");
    position(&seed, "assign_system_named_object_security(");
    position(&squash(HANDLER),
        "write_field!(named_object_security, symbolic_link_security)");
}
