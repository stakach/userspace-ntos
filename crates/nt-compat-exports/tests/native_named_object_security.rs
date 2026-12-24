//! #753: named dispatcher objects and I/O completion ports carry a descriptor, as ReactOS
//! `ObInsertObject` (`ob/obhandle.c:3167-3195`) assigns one to every named object. None of these
//! types is `SecurityRequired`, so an unnamed one has none and `ObCheckObjectAccess` grants it.
//!
//! The policy is tested in `nt-security` (`named_object_security.rs`,
//! `duplicate_access_tests.rs`) and `nt-user-host` (`ps_object_security_tests.rs`,
//! `named_object_admission.rs`).

const HANDLER: &str = include_str!("../../../components/ntos-executive/src/exec_handler.rs");
const NAMED: &str = include_str!("../../../components/ntos-executive/src/exec_named_objects.rs");
const DUPLICATE: &str =
    include_str!("../../../components/ntos-executive/src/exec_duplicate_object.rs");
const TRACE: &str = include_str!("../../../components/ntos-executive/src/access_denial_trace.rs");

const CREATES: [(&str, &str); 5] = [
    ("NativeService::NtCreateEvent => {", "OBJ_KIND_EVENT"),
    ("NativeService::NtCreateTimer => unsafe {", "OBJ_KIND_TIMER"),
    ("NativeService::NtCreateSemaphore => unsafe {", "OBJ_KIND_SEMAPHORE"),
    ("NativeService::NtCreateMutant => unsafe {", "OBJ_KIND_MUTANT"),
    ("NativeService::NtCreateIoCompletion => unsafe {", "OBJ_KIND_IO_COMPLETION"),
];
const OPENS: [(&str, &str); 5] = [
    ("NativeService::NtOpenEvent => unsafe {", "OBJ_KIND_EVENT"),
    ("NativeService::NtOpenTimer => unsafe {", "OBJ_KIND_TIMER"),
    ("NativeService::NtOpenSemaphore => unsafe {", "OBJ_KIND_SEMAPHORE"),
    ("NativeService::NtOpenMutant => unsafe {", "OBJ_KIND_MUTANT"),
    ("NativeService::NtOpenIoCompletion => unsafe {", "OBJ_KIND_IO_COMPLETION"),
];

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

fn position(haystack: &str, needle: &str) -> usize {
    haystack
        .find(&squash(needle))
        .unwrap_or_else(|| panic!("missing `{needle}`"))
}

#[test]
fn every_named_create_goes_through_the_one_admission_and_publication_owner() {
    for (arm, kind) in CREATES {
        let create = section(HANDLER, arm, "\n            NativeService::");
        assert!(
            create.contains(&squash(&format!("self.create_named_object({kind},"))),
            "{arm}"
        );
        assert!(!create.contains("self.obj_create("), "{arm} publishes by itself");
        assert!(!create.contains("self.obj_resolve("), "{arm} resolves by itself");
    }
}

#[test]
fn every_named_open_checks_the_descriptor_and_mints_the_granted_access() {
    for (arm, kind) in OPENS {
        let open = section(HANDLER, arm, "\n            NativeService::");
        let check = position(&open, &format!("self.open_named_object({kind},"));
        let after = &open[check..];
        let mint = after.find("self.mint_").unwrap_or_else(|| panic!("{arm} mints first"));
        assert!(after[mint..].split_once(';').unwrap().0.contains(",granted)"), "{arm}");
    }
}

#[test]
fn a_create_is_admitted_checked_or_assigned_before_publication() {
    let create = section(NAMED, "fn create_named_object_as(", "\n    }\n");
    let admit = position(&create, "admit_named_create(");
    let authorize = position(&create, "self.authorize_named_object_open(");
    let assign = position(&create, "assign_named_object_security(");
    let publish = position(&create, "self.publish_named_object(");
    assert!(admit < authorize && authorize < assign && assign < publish);

    let publish = section(NAMED, "fn publish_named_object(", "\n    }\n");
    let reserve = position(&publish, "self.named_object_security.try_reserve(1)");
    let name = position(&publish, "self.obj_create(");
    let store = position(&publish, "self.named_object_security.push((identity, descriptor))");
    assert!(reserve < name && name < store);
}

#[test]
fn provider_and_kernel_creates_use_their_own_authenticated_subject() {
    let provider = section(NAMED, "fn provider_create_named_event", "\n    }\n");
    position(&provider, "self.create_named_object_as(caller,");
    let kernel = section(NAMED, "fn provision_kernel_event(", "\n    }\n");
    let assign = position(&kernel, "assign_system_named_object_security(");
    assert!(assign < position(&kernel, "self.publish_named_object("));
    // `SeRmInitPhase1` (`se/srm.c`) and `SepInitializationPhase1` (`se/semgr.c`).
    let srm = section(HANDLER, "fn provision_kernel_srm_objects(", "\n    }\n");
    position(&srm, "self.provision_kernel_event(b\"\\\\SeLsaInitEvent\", false, None)");
    position(&srm, "nt_security::public_default_security_descriptor()");
    position(&srm, "b\"\\\\Security\\\\LSA_AUTHENTICATION_INITIALIZED\", true, Some(&public)");
}

#[test]
fn every_retirement_path_drops_the_descriptor() {
    for owner in [
        "fn rollback_new_event(",
        "fn rollback_new_timer(",
        "fn rollback_new_semaphore(",
        "fn rollback_new_mutant(",
        "fn rollback_new_namespace_object(",
        "fn obj_delete_name_check(",
        "fn try_release_io_completion_reference(",
        "fn finalize_retired_event_object(",
        "fn release_dispatcher_wait_reference(",
    ] {
        let body = section(HANDLER, owner, "\n    }\n");
        assert!(body.contains("self.drop_named_object_security("), "{owner}");
    }
}

#[test]
fn widened_duplicates_and_refusals_are_typed() {
    let classify = section(DUPLICATE, "fn duplicate_security(", "\n    }\n");
    position(&classify, "HandleObject::Event(id) => self.event_duplicate_security(id)");
    position(&classify, "HandleObject::IoCompletion(id) => self.io_completion_duplicate_security(id)");
    position(&classify, "HandleObject::Opaque(tag) => self.opaque_duplicate_security(tag)");
    for label in ["Event", "Timer", "Semaphore", "Mutant", "IoCompletion"] {
        position(&squash(TRACE), &format!("Self::{label} => b\"{label}\","));
    }
}

#[test]
fn an_io_completion_handle_never_stores_generic_rights() {
    let mint = section(HANDLER, "fn mint_io_completion_handle(", "\n    }\n");
    position(&mint, "NamedObjectType::IoCompletion.creator_access(access)");
}
