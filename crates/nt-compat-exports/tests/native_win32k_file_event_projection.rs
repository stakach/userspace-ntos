//! Execute native File Event publication against the real canonical completion table.
//!
//! The projected Event is observable WDM memory; wait selection remains canonical.

use std::{path::Path, process::Command};

const EXEC: &str = include_str!("../../../components/ntos-executive/src/main.rs");
const WIN32K: &str = include_str!("../../../components/ntos-executive/src/win32k_file_owners.rs");
const IO_ABI: &str = include_str!("../../nt-io-abi/src/lib.rs");
const HOSTED_FILE: &str = include_str!("../../nt-io-manager/src/hosted_file.rs");
const HOSTED_DOMAIN: &str = include_str!("../../nt-io-manager/src/hosted_domain.rs");
const WDM: &str = include_str!("../../nt-io-manager/src/wdm_x64.rs");

fn body<'a>(source: &'a str, marker: &str) -> &'a str {
    let start = source.find(marker).expect(marker);
    let open = start + source[start..].find('{').unwrap();
    let mut depth = 0;
    for (offset, ch) in source[open..].char_indices() {
        match ch {
            '{' => depth += 1,
            '}' => {
                depth -= 1;
                if depth == 0 { return &source[start..=open + offset]; }
            }
            _ => {}
        }
    }
    panic!("unterminated {marker}");
}

fn line<'a>(source: &'a str, marker: &str) -> &'a str {
    source.lines().find(|line| line.starts_with(marker)).expect(marker)
}

fn rustc(input: &Path, args: &[&str]) {
    let result = Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .args(["--edition=2021", "-Awarnings"])
        .args(args)
        .arg(input)
        .output()
        .unwrap();
    assert!(result.status.success(), "fixture compile failed for {}:\n{}", input.display(),
        String::from_utf8_lossy(&result.stderr));
}

fn fixture_source() -> String {
    let ids_start = IO_ABI.find("pub const IO_ID_GEN_BITS:").unwrap();
    let ids_end = ids_start + IO_ABI[ids_start..].find("\nio_id! {").unwrap();
    let ids = &IO_ABI[ids_start..ids_end];
    let hosted_domain = body(HOSTED_DOMAIN,
        "#[repr(C)]\n#[derive(Clone, Copy, Debug, PartialEq, Eq)]\npub struct HostedDomainIdentity");
    let hosted_file = body(HOSTED_FILE,
        "#[derive(Clone, Copy, Debug, PartialEq, Eq)]\npub struct HostedFileIdentity");
    let file_identity_methods = body(HOSTED_FILE, "impl HostedFileIdentity {");
    let size = line(WDM, "pub const WDM_X64_FILE_OBJECT_SIZE:");
    let offset = line(WDM, "pub const WDM_X64_FILE_OBJECT_EVENT_SIGNAL_STATE_OFFSET:");
    let table = line(EXEC, "type ExecFileCompletionTable =");
    let wrapper = body(EXEC, "struct ExecFileCompletion {");
    let methods = ["fn set_signaled(&mut self, file_id: u64", "fn mirror_driver_event(",
        "fn is_signaled(&self, file_id: u64", "fn complete_file(&mut self, file_id: u64",
        "fn signal_on_completion_association(&mut self, file_id: u64"]
        .map(|marker| body(EXEC, marker)).join("\n");
    let sync = body(WIN32K, "pub(crate) unsafe fn sync_event_signal(");
    format!("{ids}\nio_id! {{ FileId }}\nio_id! {{ HostedDomainId }}\n{hosted_domain}\n{hosted_file}\n{file_identity_methods}\n{size}\n{offset}\n{table}\n{wrapper}\nimpl ExecFileCompletion {{ {methods} }}\n{SUPPORT}\nmod driver_launch {{ pub mod win32k_file_owners {{ use super::super::*; {sync} }} }}\n{CASES}")
}

#[test]
fn native_win32k_file_event_projection_tracks_canonical_completion() {
    let directory = std::env::temp_dir().join(format!(
        "ntos-win32k-file-event-projection-{}", std::process::id()));
    std::fs::create_dir_all(&directory).unwrap();
    struct Remove(std::path::PathBuf);
    impl Drop for Remove {
        fn drop(&mut self) { let _ = std::fs::remove_dir_all(&self.0); }
    }
    let _remove = Remove(directory.clone());
    let crates = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();

    // Build the actual completion library, with its real time types and the exact
    // process-identity module it imports. No completion or generation policy is mocked.
    let types = directory.join("libnt_types.rlib");
    rustc(&crates.join("nt-types/src/process_identity.rs"), &[
        "--crate-type=rlib", "--crate-name=nt_types", "-o", types.to_str().unwrap()]);
    let time = directory.join("libnt_time.rlib");
    rustc(&crates.join("nt-time/src/lib.rs"), &[
        "--crate-type=rlib", "--crate-name=nt_time", "-o", time.to_str().unwrap()]);
    let completion = directory.join("libnt_io_completion.rlib");
    let types_extern = format!("nt_types={}", types.display());
    let time_extern = format!("nt_time={}", time.display());
    let dependencies = format!("dependency={}", directory.display());
    rustc(&crates.join("nt-io-completion/src/lib.rs"), &[
        "--crate-type=rlib", "--crate-name=nt_io_completion", "--extern", &types_extern,
        "--extern", &time_extern, "-L", &dependencies, "-o", completion.to_str().unwrap()]);

    let input = directory.join("fixture.rs");
    let binary = directory.join("fixture-tests");
    std::fs::write(&input, fixture_source()).unwrap();
    let completion_extern = format!("nt_io_completion={}", completion.display());
    rustc(&input, &["--test", "--extern", &completion_extern,
        "-L", &dependencies, "-o", binary.to_str().unwrap()]);
    let result = Command::new(binary).arg("--test-threads=1").output().unwrap();
    assert!(result.status.success(), "native File Event publication:\n{}\n{}",
        String::from_utf8_lossy(&result.stdout), String::from_utf8_lossy(&result.stderr));
}

const SUPPORT: &str = r#"
use nt_io_completion::{DriverEventMirror, STATUS_INVALID_HANDLE, STATUS_SUCCESS};
use std::sync::atomic::{AtomicI32, Ordering};

// Preserve actual typed File identity and WDM offset. Only the already-owned
// projection receipt and pool allocation are modeled by local fixture storage.
struct Row {
    address: u64,
    identity: Option<HostedFileIdentity>,
    projection: Option<()>,
}
static mut ROWS: Vec<Row> = Vec::new();
unsafe fn rows() -> &'static mut Vec<Row> {
    &mut *core::ptr::addr_of_mut!(ROWS)
}
const FILE: FileId = FileId::new(7, 42);
const REUSED_SLOT: FileId = FileId::new(8, 42);
const DEVICE: u64 = 13;
const SIGNAL_WORD: usize = WDM_X64_FILE_OBJECT_EVENT_SIGNAL_STATE_OFFSET / 4;
const BODY_WORDS: usize = WDM_X64_FILE_OBJECT_SIZE / 4;
const GUARD: i32 = 0x1234_5678;

struct Projections {
    bodies: Vec<Box<[AtomicI32; BODY_WORDS]>>,
}
impl Projections {
    fn new() -> Self {
        assert_eq!(WDM_X64_FILE_OBJECT_EVENT_SIGNAL_STATE_OFFSET % 4, 0);
        assert_eq!(WDM_X64_FILE_OBJECT_SIZE % 4, 0);
        unsafe { assert!(rows().is_empty()); }
        Self { bodies: Vec::new() }
    }
    fn add(&mut self, file: Option<FileId>, published: bool, signaled: i32) -> usize {
        let body = Box::new(std::array::from_fn(|_| AtomicI32::new(GUARD)));
        body[SIGNAL_WORD].store(signaled, Ordering::Relaxed);
        let address = body.as_ptr() as u64;
        let next = self.bodies.len();
        let identity = file.map(|file| HostedFileIdentity {
            manager: 1, domain: HostedDomainIdentity { domain_id: HostedDomainId::new(3, 5), cookie: 9 },
            file, address, sequence: next as u64 + 1,
        });
        self.bodies.push(body);
        unsafe { rows().push(Row { address, identity, projection: published.then_some(()) }); }
        next
    }
    fn assert_signal(&self, index: usize, expected: i32) {
        let body = &self.bodies[index];
        assert_eq!(body[SIGNAL_WORD].load(Ordering::Acquire), expected,
            "File Event projection {index} differs from the canonical state");
        assert_eq!(body[SIGNAL_WORD - 1].load(Ordering::Relaxed), GUARD);
        assert_eq!(body[SIGNAL_WORD + 1].load(Ordering::Relaxed), GUARD);
    }
}
impl Drop for Projections {
    fn drop(&mut self) { unsafe { rows().clear(); } }
}
"#;

const CASES: &str = r#"
#[test]
fn driver_event_adoption_updates_each_exact_live_projection() {
    let mut table = ExecFileCompletionTable::new();
    table.insert_file(FILE.raw(), DEVICE, false).unwrap();
    let mut completion = ExecFileCompletion { table: &mut table };
    let mut projections = Projections::new();
    let first = projections.add(Some(FILE), true, 1);
    let alias = projections.add(Some(FILE), true, 1);
    let unrelated = projections.add(Some(REUSED_SLOT), true, 1);
    let building = projections.add(Some(FILE), false, 1);
    let unbound = projections.add(None, true, 1);

    assert_eq!(completion.mirror_driver_event(FILE.raw(), false), Ok(DriverEventMirror::Adopted));
    assert_eq!(completion.is_signaled(FILE.raw()), Ok(false));
    projections.assert_signal(first, 0);
    projections.assert_signal(alias, 0);
    projections.assert_signal(unrelated, 1);
    projections.assert_signal(building, 1);
    projections.assert_signal(unbound, 1);
}

#[test]
fn later_driver_signal_and_clear_are_visible_without_manager_completion() {
    let mut table = ExecFileCompletionTable::new();
    table.insert_file(FILE.raw(), DEVICE, false).unwrap();
    assert_eq!(table.mirror_driver_event(FILE.raw(), false), Ok(DriverEventMirror::Adopted));
    let mut completion = ExecFileCompletion { table: &mut table };
    let mut projections = Projections::new();
    let body = projections.add(Some(FILE), true, 0);
    assert_eq!(completion.mirror_driver_event(FILE.raw(), true),
        Ok(DriverEventMirror::Updated { signaled: true }));
    assert_eq!(completion.is_signaled(FILE.raw()), Ok(true));
    projections.assert_signal(body, 1);
    assert_eq!(completion.mirror_driver_event(FILE.raw(), false),
        Ok(DriverEventMirror::Updated { signaled: false }));
    assert_eq!(completion.is_signaled(FILE.raw()), Ok(false));
    projections.assert_signal(body, 0);
}

#[test]
fn ordinary_manager_signal_and_completion_mirror_the_canonical_state() {
    let mut table = ExecFileCompletionTable::new();
    table.insert_file(FILE.raw(), DEVICE, false).unwrap();
    let mut completion = ExecFileCompletion { table: &mut table };
    let mut projections = Projections::new();
    let body = projections.add(Some(FILE), true, 1);
    let unrelated = projections.add(Some(REUSED_SLOT), true, 1);
    completion.set_signaled(FILE.raw(), false).unwrap();
    projections.assert_signal(body, 0);
    assert_eq!(completion.complete_file(FILE.raw(), STATUS_SUCCESS), Ok(true));
    projections.assert_signal(body, 1);
    completion.set_signaled(FILE.raw(), false).unwrap();
    projections.assert_signal(body, 0);
    assert_eq!(completion.signal_on_completion_association(FILE.raw()), Ok(true));
    projections.assert_signal(body, 1);
    projections.assert_signal(unrelated, 1);
}

#[test]
fn driver_owned_state_remains_authoritative_when_manager_attempts_to_edit_it() {
    let mut table = ExecFileCompletionTable::new();
    table.insert_file(FILE.raw(), DEVICE, false).unwrap();
    table.mirror_driver_event(FILE.raw(), false).unwrap();
    let mut completion = ExecFileCompletion { table: &mut table };
    let mut projections = Projections::new();
    let body = projections.add(Some(FILE), true, 0);
    completion.set_signaled(FILE.raw(), true).unwrap();
    assert_eq!(completion.complete_file(FILE.raw(), STATUS_SUCCESS), Ok(false));
    assert_eq!(completion.signal_on_completion_association(FILE.raw()), Ok(false));
    assert_eq!(completion.is_signaled(FILE.raw()), Ok(false));
    projections.assert_signal(body, 0);
}

#[test]
fn unobserved_and_invalid_mirrors_leave_existing_projection_bytes_untouched() {
    let mut table = ExecFileCompletionTable::new();
    table.insert_file(FILE.raw(), DEVICE, false).unwrap();
    table.mirror_driver_event(FILE.raw(), false).unwrap();
    table.release_handle(FILE.raw()).unwrap();
    table.mark_cleanup_lifecycle_started(FILE.raw()).unwrap();
    table.release_cleanup_reference(FILE.raw()).unwrap();
    let mut completion = ExecFileCompletion { table: &mut table };
    let mut projections = Projections::new();
    let body = projections.add(Some(FILE), true, 0);
    let unrelated = projections.add(Some(REUSED_SLOT), true, 0);
    assert_eq!(completion.is_signaled(FILE.raw()), Err(STATUS_INVALID_HANDLE));
    assert_eq!(completion.mirror_driver_event(FILE.raw(), true), Ok(DriverEventMirror::Unobserved));
    assert_eq!(completion.mirror_driver_event(0, true), Err(STATUS_INVALID_HANDLE));
    projections.assert_signal(body, 0);
    projections.assert_signal(unrelated, 0);
}
"#;
