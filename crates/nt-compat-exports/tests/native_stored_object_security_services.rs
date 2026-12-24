//! #753: NtQuerySecurityObject and NtSetSecurityObject reach the descriptor of every object that
//! stores one. Before this, an Event, keyed event, timer, semaphore, mutant, completion port,
//! job, token or debug object handle fell through to the registry key path.
//!
//! The policy is tested in `nt-security` (`stored_object_security.rs`).

const HANDLER: &str = include_str!("../../../components/ntos-executive/src/exec_handler.rs");
const SERVICES: &str =
    include_str!("../../../components/ntos-executive/src/exec_object_security_services.rs");

fn section(source: &str, start: &str, end: &str) -> String {
    let tail = source
        .split_once(start)
        .unwrap_or_else(|| panic!("missing `{start}`"))
        .1;
    tail.split_once(end).unwrap().0.split_whitespace().collect()
}

fn position(haystack: &str, needle: &str) -> usize {
    let needle: String = needle.split_whitespace().collect();
    haystack
        .find(&needle)
        .unwrap_or_else(|| panic!("missing `{needle}`"))
}

#[test]
fn both_services_resolve_stored_descriptors_before_the_registry_path() {
    let end = "\n            NativeService::";
    let query = section(HANDLER, "NativeService::NtQuerySecurityObject => unsafe {", end);
    let set = section(HANDLER, "NativeService::NtSetSecurityObject => {", end);
    for (service, route) in [
        (&query, "self.query_stored_object_security(object, security_information)"),
        (&set, "self.set_stored_object_security(object, security_information, args[2])"),
    ] {
        let resolve = position(service, "self.stored_security_object(caller, args[0], required_access)");
        let serve = position(service, route);
        assert!(resolve < serve && serve < position(service, "self.resolve_registry_key(args[0]"));
    }
}

#[test]
fn only_a_user_mode_reference_is_access_checked() {
    let resolve = section(SERVICES, "fn stored_security_object(", "\n    }\n");
    position(&resolve, "self.pm.inspect_native_close_target(caller, handle)");
    position(&resolve, "caller.mode() == nt_types::AccessMode::UserMode");
    position(&resolve, "nt_security::STATUS_ACCESS_DENIED");
}

#[test]
fn a_set_captures_first_and_stores_in_the_objects_own_record() {
    let set = section(SERVICES, "fn set_stored_object_security(", "\n    }\n");
    let capture = position(&set, "self.capture_user_security_descriptor(");
    let update = position(&set, "nt_security::set_object_security(");
    assert!(capture < update);
    for store in [
        "self.pm.insert_job_security(",
        "self.pm.insert_debug_object_security(",
        "self.token_store.insert_object_security(",
        "self.keyed_event_security",
        "self.named_object_security",
    ] {
        assert!(update < position(&set, store), "{store}");
    }
}
