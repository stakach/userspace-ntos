//! #753: named Events carry a descriptor, as ReactOS `ObInsertObject` (`ob/obhandle.c:3167-3195`)
//! assigns one to every named object. Event is not `SecurityRequired` (`ex/event.c:55`), so an
//! unnamed Event has none and `ObCheckObjectAccess` grants it.
//!
//! The policy is tested in `nt-security` (`event_object_security.rs`,
//! `duplicate_access_tests.rs`) and `nt-user-host` (`ps_object_security_tests.rs`,
//! `named_object_admission.rs`).

const HANDLER: &str = include_str!("../../../components/ntos-executive/src/exec_handler.rs");
const EVENTS: &str = include_str!("../../../components/ntos-executive/src/exec_named_events.rs");
const DUPLICATE: &str =
    include_str!("../../../components/ntos-executive/src/exec_duplicate_object.rs");
const TRACE: &str = include_str!("../../../components/ntos-executive/src/access_denial_trace.rs");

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
fn a_named_create_admits_openif_and_assigns_security_before_publication() {
    let create = section(HANDLER, "NativeService::NtCreateEvent => {", "NativeService::NtSetEvent");
    let admit = position(&create, "named_object_admission::admit_named_create(");
    let authorize = position(&create, "self.authorize_named_event_open(");
    let assign = position(&create, "self.assign_created_event_security(");
    let publish = position(&create, "self.publish_named_event(");
    assert!(admit < authorize && admit < assign && assign < publish);
    assert!(!create.contains("self.obj_create("), "publication has one owner");
}

#[test]
fn an_existing_event_is_opened_only_through_its_descriptor_check() {
    let open = section(HANDLER, "NativeService::NtOpenEvent => unsafe {", "NativeService::NtCreateTimer");
    let authorize = position(&open, "self.authorize_named_event_open(");
    assert!(authorize < position(&open, "self.mint_event_handle(i, granted)"));
}

#[test]
fn provider_creates_assign_and_check_security_as_their_authenticated_caller() {
    let provider = section(EVENTS, "fn provider_create_named_event", "\n    }\n");
    let authorize = position(&provider, "self.authorize_event_open_as(caller,");
    let assign = position(&provider, "self.assign_event_security_as(");
    let publish = position(&provider, "self.publish_named_event(");
    assert!(authorize < assign && assign < publish);
}

#[test]
fn publication_stores_the_descriptor_with_the_name_and_every_rollback_drops_it() {
    let publish = section(EVENTS, "fn publish_named_event(", "\n    }\n");
    let reserve = position(&publish, "self.named_event_security.try_reserve(1)");
    let name = position(&publish, "self.obj_create(");
    let store = position(&publish, "self.named_event_security.push((identity, descriptor))");
    assert!(reserve < name && name < store);
    let rollback = section(HANDLER, "fn rollback_new_event(", "\n    }\n");
    assert!(rollback.contains(&squash("self.named_event_security.retain(")));
}

#[test]
fn the_kernel_srm_event_is_published_with_system_security() {
    let provision = section(EVENTS, "fn provision_kernel_event(", "\n    }\n");
    let assign = position(&provision, "self.assign_system_event_security(");
    assert!(assign < position(&provision, "self.publish_named_event("));
    // `SeRmInitPhase1` (`se/srm.c`) and `SepInitializationPhase1` (`se/semgr.c`).
    let srm = section(HANDLER, "fn provision_kernel_srm_objects(", "\n    }\n");
    position(&srm, "self.provision_kernel_event(b\"\\\\SeLsaInitEvent\", false, None)");
    position(&srm, "nt_security::public_default_security_descriptor()");
    position(&srm, "b\"\\\\Security\\\\LSA_AUTHENTICATION_INITIALIZED\", true, Some(&public)");
}

#[test]
fn widened_duplicates_and_refusals_are_typed_as_events() {
    let classify = section(DUPLICATE, "fn duplicate_security(", "\n    }\n");
    assert!(classify.contains(&squash(
        "HandleObject::Event(id) => DuplicateSecurity::Event(self.event_duplicate_security(id))"
    )));
    assert!(squash(TRACE).contains(&squash("Self::Event => b\"Event\",")));
    assert!(squash(EVENTS).contains(&squash("DeniedObject::Event")));
}
