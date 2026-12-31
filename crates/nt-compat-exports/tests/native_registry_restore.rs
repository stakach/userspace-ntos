//! #27: NtRestoreKey, and everything that would otherwise keep a replaced key's old content.

const SERVICE: &str = include_str!("../../../components/ntos-executive/src/exec_registry_restore.rs");
const HANDLER: &str = include_str!("../../../components/ntos-executive/src/exec_handler.rs");
const MAIN: &str = include_str!("../../../components/ntos-executive/src/main.rs");
const EDITS: &str = include_str!("../../../components/ntos-executive/src/mutable_hive_mutation_work.rs");
const SYSTEM: &str = include_str!("../../../components/ntos-executive/src/registry_mutation_work.rs");
const FILE: &str = include_str!("../../../components/ntos-executive/src/exec_save_key_file.rs");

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

/// The privilege is the only authority for the change, so nothing is read before it is checked.
#[test]
fn the_privilege_comes_before_the_key_and_the_file() {
    assert!(HANDLER.contains("NativeService::NtRestoreKey => unsafe { self.nt_restore_key(args) }"));
    assert!(MAIN.contains("(NativeService::NtRestoreKey, 212)"));
    let service = body(SERVICE, "fn nt_restore_key(");
    let flags = position(service, "flags & !KNOWN");
    let privilege = position(service, "SE_RESTORE");
    let key = position(service, "resolve_registry_key(");
    let file = position(service, "registry_file_for(args[1], FILE_READ_DATA | GENERIC_READ)");
    let read = position(service, "read_registry_file(");
    assert!(flags < privilege && privilege < key && key < file && file < read);
}

/// A key below can be opened while the restore waits for an earlier edit of its hive, so the check
/// belongs to the edit's turn and not to its submission.
#[test]
fn open_keys_below_are_checked_when_the_edit_is_prepared() {
    let advance = body(EDITS, "unsafe fn advance(");
    let prepare = &advance[..position(advance, "Phase::Begin => {")];
    assert!(position(prepare, "handler.mutable_key_open_below(")
        < position(prepare, "prepare_owned_restore_key("));
    assert!(prepare.contains("Pending::RestoreKey { key, force: false, .. }"));
    // The routes that finish at once check just before the edit.
    let service = body(SERVICE, "unsafe fn restore_mutable_key(");
    assert!(position(service, "mutable_key_open_below(mutable)") < position(service, "journal(self,"));
}

/// Volatile keys live outside the hive, under the names they had before the restore.
#[test]
fn a_published_restore_takes_the_volatile_keys_below_with_it() {
    let publish = &EDITS[position(EDITS, "Phase::Publish => {")..];
    assert!(position(publish, "prepared.publish(") < position(publish, "mutable_registry_key_restored("));
    let system = body(SYSTEM, "unsafe fn report_committed(");
    assert!(system.contains("CommittedChange::KeyRestored => handler.registry_key_restored(path)"));
    let restored = body(SERVICE, "unsafe fn registry_key_restored(");
    assert!(position(restored, "overlay.detach_below(") < position(restored, "registry_subtree_replaced("));
}

/// Only a request that completed at once has an owner here.
#[test]
fn a_request_left_pending_is_never_taken_for_the_file_content() {
    assert!(body(FILE, "fn inline_result(").contains("(_, _, Some(_), _) => Err("));
    let read = body(FILE, "unsafe fn read_registry_file(");
    assert!(read.contains("inline_result(driver_launch::dispatch_hosted_file_read_write_irp"));
}
