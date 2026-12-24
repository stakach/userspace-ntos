//! #986: NtRenameKey, and everything that would otherwise keep a renamed key's old path.

const SERVICE: &str = include_str!("../../../components/ntos-executive/src/exec_registry_rename.rs");
const HANDLER: &str = include_str!("../../../components/ntos-executive/src/exec_handler.rs");
const MAIN: &str = include_str!("../../../components/ntos-executive/src/main.rs");
const EDITS: &str = include_str!("../../../components/ntos-executive/src/mutable_hive_mutation_work.rs");
const SYSTEM: &str = include_str!("../../../components/ntos-executive/src/registry_mutation_work.rs");
const RETRY: &str = include_str!("../../../components/ntos-executive/src/registry_mutation_retry.rs");

fn body<'a>(source: &'a str, declaration: &str) -> &'a str {
    let start = source.find(declaration).unwrap_or_else(|| panic!("missing {declaration}"));
    let indent = source[..start].rsplit('\n').next().unwrap();
    let indent = &indent[..indent.len() - indent.trim_start().len()];
    let end = source[start..].find(&format!("\n{indent}}}\n")).expect("function end");
    &source[start..start + end]
}

fn position(body: &str, needle: &str) -> usize {
    body.find(needle).unwrap_or_else(|| panic!("missing {needle}"))
}

/// Wine: a NULL or empty name is refused before the handle; a path only after KEY_WRITE.
#[test]
fn checks_run_in_wine_order() {
    assert!(HANDLER.contains("NativeService::NtRenameKey => unsafe { self.nt_rename_key(args) }"));
    assert!(MAIN.contains("(NativeService::NtRenameKey, 200)"));
    let service = body(SERVICE, "fn nt_rename_key(");
    let name = position(service, "read_registry_name_checked(");
    let empty = position(service, "name.is_empty()");
    let access = position(service, "resolve_registry_key(args[0], KEY_WRITE)");
    let component = position(service, "valid_key_name(");
    assert!(name < empty && empty < access && access < component);
}

/// An edit queued behind a rename must use the name the key has when its turn comes.
#[test]
fn queued_hive_edits_do_not_capture_a_path() {
    let pending = body(EDITS, "enum Pending ");
    assert!(!pending.contains("path"), "{pending}");
    assert!(body(EDITS, "unsafe fn advance(").contains("mutable_key_relative_path("));
}

/// Later requests validate a handle's path against CM's, so it changes with CM's receipt.
#[test]
fn system_handles_take_the_new_name_with_the_commit_receipt() {
    let advance = &SYSTEM[position(SYSTEM, "Phase::Commit => {")..];
    let receipt = position(advance, "cm_mutation_transport::commit(");
    let renamed = position(advance, "rename_committed_key(&mut work.caller)");
    let durable = position(advance, "Phase::CommitDurable => {");
    assert!(receipt < renamed && renamed < durable);
    assert!(body(SYSTEM, "fn rename_committed_key(").contains("registry_key_targets::rename_system("));
    assert!(SYSTEM.contains("retry_acknowledged_revision_at_path("));
    assert!(body(RETRY, "unsafe fn revalidate_hosted_revision(").contains("information.path"));
}
