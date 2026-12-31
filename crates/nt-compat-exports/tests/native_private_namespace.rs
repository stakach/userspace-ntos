//! The boundary of a private namespace lives exactly as long as its directory (#27).
//!
//! `nt_object_manager::private_namespace` and `nt_security` test the rules, and the native file
//! acceptance case shows the services. What neither shows is the lifetime of the table's rows.

const SECURITY: &str =
    include_str!("../../../components/ntos-executive/src/exec_directory_security.rs");
const HANDLER: &str = include_str!("../../../components/ntos-executive/src/exec_handler.rs");

fn body<'a>(source: &'a str, signature: &str) -> &'a str {
    let start = source.find(signature).unwrap_or_else(|| panic!("no {signature}"));
    source[start..].split_once("\n    }\n").unwrap().0
}

fn order(text: &str, parts: &[&str]) {
    let mut at = 0;
    for part in parts {
        at += text[at..].find(part).unwrap_or_else(|| panic!("{part} is missing or too early"));
    }
}

#[test]
fn every_way_a_directory_ends_frees_its_boundary() {
    order(body(SECURITY, "fn retire_directory_security_body("), &[
        "self.private_namespaces.remove(identity);",
        "self.obj_ns[index].unlink();",
    ]);
    order(body(HANDLER, "fn rollback_new_namespace_object("), &[
        "self.retire_namespace_slot(index);",
        "self.private_namespaces.remove(identity);",
    ]);
}

#[test]
fn a_new_namespace_is_kept_by_a_handle_its_caller_does_not_see_yet() {
    // It has no name and no other owner, so the sweep between output copy and publication would
    // retire it if only published handles counted.
    let retire = body(SECURITY, "fn retire_directory_security_body(");
    assert!(retire.contains("handle_object_reference_count("));
    assert!(!retire.contains("handle_object_count("));
}

#[test]
fn a_boundary_taken_while_the_create_waited_is_a_collision() {
    // The object service answers later; another create may have finished in between.
    order(body(SECURITY, "fn commit_directory_object_security("), &[
        "self.private_namespaces.find(boundary).is_some()",
        "if occupied {",
        "self.private_namespaces.try_reserve()",
        "self.obj_ns.push_dir(",
        "self.private_namespaces.insert(boundary, identity)",
    ]);
}
