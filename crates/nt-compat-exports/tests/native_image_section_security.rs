//! #753: a named image Section is created and opened like any named object. ReactOS
//! `NtCreateSection` inserts it with `ObInsertObject` and `NtOpenSection` uses
//! `ObOpenObjectByName` (`mm/ARM3/section.c`), so the Directories on its path and its own
//! descriptor are checked. The name is admitted when the service is called and published after the
//! file is read.
//!
//! The access decisions are tested in `nt-security` (`named_object_security_tests.rs`).

const HANDLER: &str = include_str!("../../../components/ntos-executive/src/exec_handler.rs");
const CREATE: &str =
    include_str!("../../../components/ntos-executive/src/exec_section_create_service.rs");
const IMAGE: &str =
    include_str!("../../../components/ntos-executive/src/exec_image_section_create.rs");
const SECTIONS: &str =
    include_str!("../../../components/ntos-executive/src/exec_named_sections.rs");
const DUPLICATE: &str =
    include_str!("../../../components/ntos-executive/src/exec_duplicate_object.rs");
const SERVICES: &str =
    include_str!("../../../components/ntos-executive/src/exec_object_security_services.rs");

fn squash(source: &str) -> String {
    source.split_whitespace().collect()
}

fn method(source: &str, start: &str) -> String {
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
fn a_create_admits_its_name_and_assigns_its_descriptor_before_the_file_is_read() {
    let service = squash(
        CREATE
            .split_once("if allocation_attrs & SEC_IMAGE != 0 {")
            .unwrap()
            .1
            .split_once("if let Some(i) = registry_slot {")
            .unwrap()
            .0,
    );
    let admit = position(&service, "self.admit_image_section_name(");
    assert!(admit < position(&service, "submit_local_image_section("));
    assert!(admit < position(&service, "submit_hosted("));

    let admission = method(SECTIONS, "fn admit_image_section_name(");
    let creator = position(&admission, "self.capture_named_creator_security_descriptor(");
    let name = position(&admission, "self.admit_named_object_create(caller, OBJ_KIND_SECTION,");
    let assign = position(&admission, "assign_named_object_security(NamedObjectType::Section,");
    assert!(creator < name && name < assign);
}

#[test]
fn a_name_taken_while_the_file_was_read_is_a_collision() {
    let reserve = method(IMAGE, "unsafe fn reserve_image_section(");
    let parent = position(&reserve, "parent.identity != name.parent_identity");
    let taken = position(&reserve, "self.obj_child_case(name.parent, &name.leaf, name.ignores_case).is_some()");
    let publish = position(&reserve, "self.publish_named_object(");
    assert!(parent < taken && taken < publish);
    assert!(!reserve.contains("self.obj_create("), "the name is published unchecked");
}

#[test]
fn an_open_checks_the_path_and_the_descriptor_before_a_handle_exists() {
    let open = method(SECTIONS, "unsafe fn nt_open_section_service(");
    let checked = position(&open, "self.open_named_object(OBJ_KIND_SECTION,");
    assert!(checked < position(&open, "self.publish_image_section_handle("));
    let publish = method(SECTIONS, "unsafe fn publish_image_section_handle(");
    position(&publish, "publication.bind(&mut self.pm, section_id, granted_access)");
}

#[test]
fn every_removal_of_the_name_forgets_its_descriptor() {
    let unlink = method(IMAGE, "fn unlink_image_section_name(");
    position(&unlink, "self.drop_named_object_security(");
    position(&unlink, "self.image_sections.withdraw_permanent(");
    assert_eq!(squash(IMAGE).matches("withdraw_permanent(").count(), 2,
        "only the shared removal, and the rollback of a name that was never published");
    assert!(!squash(HANDLER).contains("image_sections.withdraw_permanent("));
}

#[test]
fn duplicate_and_security_services_use_the_stored_descriptor() {
    let duplicate = method(DUPLICATE, "fn duplicate_security(");
    position(&duplicate, "self.image_section_security(image)");
    let stored = method(SERVICES, "fn stored_security_object(");
    position(&stored, "NativeImageSectionId::from_section_id(");
}
