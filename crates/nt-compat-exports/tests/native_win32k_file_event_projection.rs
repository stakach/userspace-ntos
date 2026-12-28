//! Execute native File Event publication against the real canonical completion table.
//!
//! The projected Event is observable WDM memory; wait selection remains canonical.

use std::{path::Path, process::Command};

const EXEC: &str = include_str!("../../../components/ntos-executive/src/main.rs");
const HANDLER: &str = include_str!("../../../components/ntos-executive/src/exec_handler.rs");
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

fn fixture_prelude() -> String {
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
        "fn signal_on_completion_association(&mut self, file_id: u64",
        "fn retain_file(&mut self, file_id: u64", "fn release_file(",
        "fn release_handle(", "fn release_cleanup_reference(",
        "fn begin_cleanup(", "fn mark_cleanup_lifecycle_started("]
        .map(|marker| body(EXEC, marker)).join("\n");
    format!("{ids}\nio_id! {{ FileId }}\nio_id! {{ DeviceId }}\nio_id! {{ HostedDomainId }}\n{hosted_domain}\n{hosted_file}\n{file_identity_methods}\n{size}\n{offset}\n{table}\n{wrapper}\nimpl ExecFileCompletion {{ {methods} }}")
}

fn fixture_source() -> String {
    let prelude = fixture_prelude();
    let sync = body(WIN32K, "pub(crate) unsafe fn sync_event_signal(");
    format!("{prelude}\n{SUPPORT}\nmod driver_launch {{ pub mod win32k_file_owners {{ use super::super::*; {sync} }} }}\n{CASES}")
}

fn owner_fixture_source() -> String {
    let prelude = fixture_prelude();
    let owners = [
        "#[derive(Clone, Copy, PartialEq, Eq)]\nenum Phase",
        "#[derive(Clone, Copy, Debug, PartialEq, Eq)]\npub(crate) enum BuildError",
        "struct Row {", "unsafe fn rows()", "unsafe fn row(id:",
        "unsafe fn id_for_handle(", "unsafe fn id_for_address(",
        "pub(crate) unsafe fn prepare_reference_handle(",
        "pub(crate) unsafe fn try_build(", "unsafe fn try_allocate_file_body(",
        "pub(crate) unsafe fn sync_event_signal(", "unsafe fn release_completion_reference(",
        "unsafe fn retire(id:", "unsafe fn wait_identity_for_row(",
        "pub(crate) unsafe fn finish_pending(", "pub(crate) unsafe fn dereference_pointer(",
        "pub(crate) unsafe fn reference_pointer(", "pub(crate) unsafe fn try_related_device_address(",
        "fn mark_row_handle_closed(", "pub(crate) unsafe fn handle_closed(",
        "pub(crate) unsafe fn mark_last_handle_closed(", "pub(crate) unsafe fn redrive()",
    ].map(|marker| body(WIN32K, marker)).join("\n");
    let final_release = body(HANDLER, "pub(crate) fn complete_file_reference_release(");
    let acquire = body(EXEC, "unsafe fn acquire_last_handle_cleanup(");
    let rows = line(WIN32K, "static mut ROWS:");
    let next = line(WIN32K, "static mut NEXT_ID:");
    format!("{prelude}\n{OWNER_SUPPORT}\nimpl ExecFileCompletion {{ {acquire} }}\nimpl ExecNtHandler {{ {final_release} }}\nmod driver_launch {{ pub mod hosted_consumer_file_objects {{ use super::super::*; pub unsafe fn last_handle_closed(file_id: u64) -> Result<(), i32> {{ assert_eq!(file_id, FILE.raw()); GENERIC_CLOSES += 1; Ok(()) }} }} pub mod win32k_file_owners {{ use super::super::*; {rows}\n{next}\n{owners}\n{OWNER_CASES} }} }}")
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

    // Build the actual completion library, with its real time types and the exact identity
    // index, process-identity and APC-continuation modules it imports. No completion or generation policy is mocked.
    let types = directory.join("libnt_types.rlib");
    let types_root = directory.join("nt_types.rs");
    let modules = ["identity_index", "process_identity", "user_apc"].map(|module| {
        let path = crates.join("nt-types/src").join(module).with_extension("rs");
        format!("#[path = {path:?}] mod {module}; pub use {module}::*;\n")
    });
    std::fs::write(&types_root, format!("extern crate alloc;\n{}", modules.concat())).unwrap();
    rustc(&types_root, &[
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

    let completion_extern = format!("nt_io_completion={}", completion.display());
    for (name, source) in [("publication", fixture_source()), ("owners", owner_fixture_source())] {
        let input = directory.join(format!("{name}.rs"));
        let binary = directory.join(format!("{name}-tests"));
        std::fs::write(&input, source).unwrap();
        rustc(&input, &["--test", "--extern", &completion_extern,
            "-L", &dependencies, "-o", binary.to_str().unwrap()]);
        let result = Command::new(binary).arg("--test-threads=1").output().unwrap();
        assert!(result.status.success(), "native File Event {name}:\n{}\n{}",
            String::from_utf8_lossy(&result.stdout), String::from_utf8_lossy(&result.stderr));
    }
}

const SUPPORT: &str = r#"
use nt_io_completion::{DriverEventMirror, STATUS_INVALID_HANDLE, STATUS_SUCCESS};
use std::sync::atomic::{AtomicI32, Ordering};

// Preserve actual typed File identity and WDM offset. Only the already-owned
// projection receipt and pool allocation are modeled by local fixture storage.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Phase { Building, Live, Uncertain }
struct Row {
    address: u64,
    identity: Option<HostedFileIdentity>,
    projection: Option<()>,
    phase: Phase,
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
        let phase = if published { Phase::Live } else { Phase::Building };
        unsafe { rows().push(Row { address, identity, projection: published.then_some(()), phase }); }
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

// The owner fixture executes the actual Win32k Row admission, build, close,
// pointer drop and retirement functions. Its PM, IoManager receipt and provider
// pool adapters model only the already-authenticated/native allocation edges.
// Completion-state policy and all FileReferenceRelease outcomes are real.
const OWNER_SUPPORT: &str = r#"
use core::ptr::{addr_of, addr_of_mut};
use nt_io_completion::{DriverEventMirror, FileCompletionBinding, FileReferenceRelease};
const STATUS_INVALID_HANDLE: i32 = 0xc000_0008u32 as i32;
const STATUS_INVALID_PARAMETER: i32 = 0xc000_000du32 as i32;
const STATUS_INVALID_DEVICE_REQUEST: i32 = 0xc000_0010u32 as i32;
const STATUS_ACCESS_DENIED: i32 = 0xc000_0022u32 as i32;
const STATUS_INSUFFICIENT_RESOURCES: i32 = 0xc000_009au32 as i32;
const FILE: FileId = FileId::new(7, 42);
const DEVICE: DeviceId = DeviceId::new(2, 8);
const DOMAIN: HostedDomainIdentity = HostedDomainIdentity { domain_id: HostedDomainId::new(3, 5), cookie: 9 };
const HANDLE: u64 = 0x74;
const PORT: u32 = 3;
const OWNER: ProcessId = 17;
static mut CLOSE_TRACE: Vec<u8> = Vec::new();
fn print_str(bytes: &[u8]) { unsafe { (&mut *addr_of_mut!(CLOSE_TRACE)).extend_from_slice(bytes); } }
fn print_u64(value: u64) { print_str(value.to_string().as_bytes()); }
fn print_hex64(value: u64) { print_str(format!("0x{value:016x}").as_bytes()); }

mod nt_status {
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct NtStatus(pub i32);
    impl NtStatus {
        pub const DEVICE_BUSY: Self = Self(0x8000_0011u32 as i32);
        pub const fn raw(self) -> i32 { self.0 }
    }
}
use nt_status::NtStatus;
mod allocator { pub fn enter_durable() {} }

type ProcessId = u32;
#[derive(Clone, Copy)]
struct NativeHandleCaller { owner: ProcessId }
enum NativeHandleScope { Table { owner: ProcessId }, Other }
#[derive(Clone, Copy, PartialEq, Eq)]
enum HandleObject { RoutedFile { file_id: u64, device_id: u64 } }
struct HandleInformation { granted_access: Option<u32>, attributes: u32 }
struct CloseTarget;
impl CloseTarget {
    fn object(&self) -> HandleObject { HandleObject::RoutedFile { file_id: FILE.raw(), device_id: DEVICE.raw() } }
    fn information(&self) -> HandleInformation { HandleInformation { granted_access: Some(0x1f_ffff), attributes: 0 } }
}
struct ProcessManager;
impl ProcessManager {
    fn validate_native_handle_caller(&self, caller: NativeHandleCaller) -> Result<(), u32> {
        if caller.owner == OWNER { Ok(()) } else { Err(STATUS_INVALID_HANDLE as u32) }
    }
    fn lookup_native_routed_file_handle(&self, caller: NativeHandleCaller, handle: u64, _: u32) -> Result<(u64, u64), u32> {
        self.validate_native_handle_caller(caller)?;
        if handle != HANDLE || !io_manager_mut().handle_open { return Err(STATUS_INVALID_HANDLE as u32); }
        Ok((FILE.raw(), DEVICE.raw()))
    }
    fn inspect_native_close_target(&self, caller: NativeHandleCaller, handle: u64) -> Result<CloseTarget, u32> {
        self.lookup_native_routed_file_handle(caller, handle, 0).map(|_| CloseTarget)
    }
    fn decode_native_handle(&self, caller: NativeHandleCaller, handle: u64) -> Result<NativeHandleScope, u32> {
        self.lookup_native_routed_file_handle(caller, handle, 0).map(|_| NativeHandleScope::Table { owner: caller.owner })
    }
}
// Only unrelated final-release effects are sinks. The actual handler method and
// real completion table decide when CLEANUP or the final port release can enter.
#[derive(Default)]
struct InstallPipeDiagnostic { retired: Vec<u64> }
impl InstallPipeDiagnostic {
    fn retire_server_file(&mut self, file_id: u64) { self.retired.push(file_id); }
}
#[derive(Default)]
struct RpcCapture { retired: Vec<u64> }
impl RpcCapture {
    fn retire_file(&mut self, file_id: u64) { self.retired.push(file_id); }
}
#[derive(Debug, PartialEq, Eq)]
struct CleanupRow {
    id: u64,
    building: bool,
    retiring: bool,
    handle_closed: bool,
    projection: bool,
    projection_handle_open: bool,
    pending: usize,
    completion_held: bool,
}
struct ExecNtHandler {
    file_completion: ExecFileCompletion,
    port_releases: Vec<u32>,
    cleanup_entries: Vec<Vec<CleanupRow>>,
    install_pipe_diagnostic: InstallPipeDiagnostic,
    rpc_op6_client_capture: RpcCapture,
}
impl ExecNtHandler {
    fn release_io_completion_reference(&mut self, port_id: u32) {
        self.port_releases.push(port_id);
    }
}
static mut HANDLER: *mut ExecNtHandler = core::ptr::null_mut();
static mut GENERIC_CLOSES: usize = 0;
static mut FINAL_HANDLE_RELEASE_ACTIVE: bool = false;
mod service_sec_image {
    use super::*;
    pub unsafe fn with_provider_process_manager<R>(f: impl FnOnce(&mut ProcessManager) -> Result<R, u32>) -> Result<R, u32> {
        f(&mut ProcessManager)
    }
    pub fn registry_live_handler_pointer() -> Result<*mut ExecNtHandler, u32> {
        unsafe {
            assert!(!FINAL_HANDLE_RELEASE_ACTIVE, "final-handle marker reentered its borrowed handler");
            if HANDLER.is_null() { Err(STATUS_INVALID_HANDLE as u32) } else { Ok(HANDLER) }
        }
    }
    pub unsafe fn start_file_cleanup(handler: &mut ExecNtHandler, file_id: u64) {
        assert_eq!(file_id, FILE.raw());
        assert!(FINAL_HANDLE_RELEASE_ACTIVE);
        assert_eq!(GENERIC_CLOSES, 1);
        assert_eq!(handler.install_pipe_diagnostic.retired, [file_id]);
        assert_eq!(handler.rpc_op6_client_capture.retired, [file_id]);
        // Capture owner state at the real CLEANUP call boundary, before any outer
        // redrive. A marker may not free storage or release the completion pin here.
        handler.cleanup_entries.push(driver_launch::win32k_file_owners::cleanup_rows(file_id));
    }
}

struct Io {
    handle_open: bool,
    references: usize,
    binding: Option<HostedFileIdentity>,
    refuse_prepare: bool,
}
impl Io {
    fn hosted_file_identity_at(&self, domain: HostedDomainIdentity, file: FileId, address: u64)
        -> Result<Option<HostedFileIdentity>, NtStatus> {
        Ok(self.binding.filter(|identity| identity.domain() == domain
            && identity.file_id() == file && identity.address() == address))
    }
}
static mut IO: Io = Io { handle_open: true, references: 0, binding: None, refuse_prepare: false };
fn io_manager_mut() -> &'static mut Io { unsafe { &mut *addr_of_mut!(IO) } }
struct PreparedConsumerFileReference { file: FileId, device: DeviceId, domain: HostedDomainIdentity }
struct ConsumerFileProjection { identity: HostedFileIdentity, handle_open: bool, references: usize }
impl ConsumerFileProjection {
    fn prepare_handle_reference(io: &mut Io, file: FileId, device: DeviceId, domain: HostedDomainIdentity)
        -> Result<PreparedConsumerFileReference, NtStatus> {
        if io.refuse_prepare { return Err(NtStatus(STATUS_INSUFFICIENT_RESOURCES)); }
        if !io.handle_open || file != FILE || device != DEVICE || domain != DOMAIN {
            return Err(NtStatus(STATUS_INVALID_HANDLE));
        }
        io.references += 1;
        Ok(PreparedConsumerFileReference { file, device, domain })
    }
    fn identity(&self) -> HostedFileIdentity { self.identity }
    fn opening_handle_is_open(&self) -> bool { self.handle_open }
    fn handle_closed(&mut self, identity: HostedFileIdentity) -> Result<(), NtStatus> {
        if self.identity != identity || !self.handle_open { return Err(NtStatus(STATUS_INVALID_HANDLE)); }
        self.handle_open = false;
        Ok(())
    }
    fn pointer_reference_count(&self) -> usize { self.references }
    fn is_ready_to_retire(&self) -> bool { !self.handle_open && self.references == 0 }
}
impl PreparedConsumerFileReference {
    fn file_id(&self) -> FileId { self.file }
    fn device_id(&self) -> DeviceId { self.device }
    fn domain(&self) -> HostedDomainIdentity { self.domain }
    fn bind_file_identity(&self, io: &mut Io, address: u64) -> Result<HostedFileIdentity, NtStatus> {
        if io.binding.is_some() || address == 0 || io.references == 0 { return Err(NtStatus(STATUS_INVALID_HANDLE)); }
        let identity = HostedFileIdentity { manager: 1, domain: self.domain, file: self.file, address, sequence: 1 };
        io.binding = Some(identity);
        Ok(identity)
    }
    fn adopt(self, io: &mut Io, identity: HostedFileIdentity, registration: (DeviceId, HostedDomainIdentity), bytes: &mut [u8])
        -> Result<ConsumerFileProjection, (NtStatus, Self)> {
        if io.binding != Some(identity) || identity.file_id() != self.file || identity.domain() != self.domain
            || registration != (self.device, self.domain) || bytes.len() != WDM_X64_FILE_OBJECT_SIZE {
            return Err((NtStatus(STATUS_INVALID_HANDLE), self));
        }
        // Actual generic completed-CREATE consumer writer initializes 1 here.
        // Native ordinary Win32k publication must initialize current canonical state.
        bytes.fill(0xa5);
        let offset = WDM_X64_FILE_OBJECT_EVENT_SIGNAL_STATE_OFFSET;
        bytes[offset..offset + 4].copy_from_slice(&1u32.to_le_bytes());
        Ok(ConsumerFileProjection { identity, handle_open: io.handle_open, references: 1 })
    }
    fn adopt_existing(self, io: &mut Io, projection: &mut ConsumerFileProjection) -> Result<u64, (NtStatus, Self)> {
        if io.binding != Some(projection.identity) || projection.identity.file_id() != self.file
            || projection.identity.domain() != self.domain { return Err((NtStatus(STATUS_INVALID_HANDLE), self)); }
        projection.references += 1;
        Ok(projection.identity.address())
    }
    fn release(self, io: &mut Io) -> Result<(), (NtStatus, Self)> {
        assert!(io.references > 0);
        io.references -= 1;
        Ok(())
    }
}

mod win32k_device_consumer {
    use super::*;
    #[derive(Debug, PartialEq, Eq)]
    pub enum ProjectionError { BusyNoEffect, Indeterminate, Status(i32) }
    pub fn try_ensure_projection(device: DeviceId) -> Result<(), ProjectionError> {
        assert_eq!(device, DEVICE); Ok(())
    }
    pub fn file_device_registration(device: DeviceId, domain: HostedDomainIdentity) -> Result<(DeviceId, HostedDomainIdentity), i32> {
        assert_eq!((device, domain), (DEVICE, DOMAIN)); Ok((device, domain))
    }
    pub fn retire_file_owner(projection: &mut ConsumerFileProjection) -> Result<(), i32> {
        assert!(projection.is_ready_to_retire());
        retire_file_projection(projection.identity)
    }
    pub fn retire_file_projection(identity: HostedFileIdentity) -> Result<(), i32> {
        let io = io_manager_mut();
        assert_eq!(io.binding, Some(identity));
        io.binding = None;
        Ok(())
    }
    pub fn reference_file_by_pointer(projection: &mut ConsumerFileProjection, identity: HostedFileIdentity) -> Result<u64, i32> {
        assert_eq!(projection.identity, identity);
        assert!(projection.references > 0);
        projection.references += 1;
        io_manager_mut().references += 1;
        Ok(identity.address())
    }
    pub fn try_related_file_device_address(projection: &ConsumerFileProjection) -> Result<u64, ProjectionError> {
        assert!(projection.references > 0);
        Ok(0x7000)
    }
    pub fn dereference_file_owner(projection: &mut ConsumerFileProjection, identity: HostedFileIdentity) -> Result<(), i32> {
        assert_eq!(projection.identity, identity);
        assert!(projection.references > 0 && io_manager_mut().references > 0);
        projection.references -= 1;
        io_manager_mut().references -= 1;
        Ok(())
    }
}

mod win32k_subsystem {
    use super::*;
    #[derive(Clone, Copy)]
    pub struct RootProviderPoolAllocation { address: u64 }
    impl RootProviderPoolAllocation { pub fn address(self) -> u64 { self.address } }
    pub enum RootPoolError { BusyNoEffect, Indeterminate, InvalidIdentity, InsufficientResources }
    pub static mut ALLOC_BUSY: bool = false;
    pub static mut FREE_BUSY: bool = false;
    pub static mut BODY: Option<*mut [u64; WDM_X64_FILE_OBJECT_SIZE / 8]> = None;
    pub static mut ALLOCATIONS: usize = 0;
    pub static mut FREES: usize = 0;
    pub unsafe fn try_allocate_root_provider_pool_allocation(size: u64) -> Result<RootProviderPoolAllocation, RootPoolError> {
        assert_eq!(size, WDM_X64_FILE_OBJECT_SIZE as u64);
        if ALLOC_BUSY { return Err(RootPoolError::BusyNoEffect); }
        assert!(BODY.is_none());
        let body = Box::into_raw(Box::new([0; WDM_X64_FILE_OBJECT_SIZE / 8]));
        let address = body.cast::<u64>() as u64;
        BODY = Some(body);
        ALLOCATIONS += 1;
        Ok(RootProviderPoolAllocation { address })
    }
    pub unsafe fn try_retire_root_provider_pool_allocation(allocation: RootProviderPoolAllocation) -> Result<(), RootPoolError> {
        if FREE_BUSY { return Err(RootPoolError::BusyNoEffect); }
        let body = BODY.take().unwrap();
        assert_eq!(body.cast::<u64>() as u64, allocation.address());
        drop(Box::from_raw(body));
        FREES += 1;
        Ok(())
    }
}

// No wait operation is admitted by these tests. Allow explicit retirement gates;
// independent canonical waiter references are exercised with the real table.
struct WaitLeases { busy: bool, lease: Option<(u64, HostedFileIdentity)> }
static mut WAIT: WaitLeases = WaitLeases { busy: false, lease: None };
impl WaitLeases {
    fn can_retire(&self, _: u64) -> bool { !self.busy }
    fn has_lease(&self, id: u64, identity: HostedFileIdentity) -> bool { self.lease == Some((id, identity)) }
}
unsafe fn wait_leases() -> &'static mut WaitLeases { &mut *addr_of_mut!(WAIT) }
struct WaitReceipt { token: u64, identity: HostedFileIdentity, releasing: bool }
static mut WAIT_RECEIPTS: Vec<WaitReceipt> = Vec::new();
unsafe fn wait_receipts() -> &'static mut Vec<WaitReceipt> { &mut *addr_of_mut!(WAIT_RECEIPTS) }
unsafe fn release_wait_identity(_: HostedDomainIdentity, _: u64) -> Result<(), i32> { panic!("no fixture wait receipt") }
"#;

const OWNER_CASES: &str = r#"
struct Fixture {
    table: *mut ExecFileCompletionTable,
    handler: *mut ExecNtHandler,
}
impl Fixture {
    fn new() -> Self {
        let mut table = Box::new(ExecFileCompletionTable::new());
        table.insert_file(FILE.raw(), DEVICE.raw(), false).unwrap();
        table.associate(FILE.raw(), FileCompletionBinding { port_id: PORT, key_context: 0x81 }).unwrap();
        let table = Box::into_raw(table);
        let handler = Box::into_raw(Box::new(ExecNtHandler {
            file_completion: ExecFileCompletion { table }, port_releases: Vec::new(),
            cleanup_entries: Vec::new(), install_pipe_diagnostic: InstallPipeDiagnostic::default(),
            rpc_op6_client_capture: RpcCapture::default(),
        }));
        unsafe {
            IO = Io { handle_open: true, references: 0, binding: None, refuse_prepare: false };
            assert!(rows().is_empty());
            HANDLER = handler;
            GENERIC_CLOSES = 0;
            FINAL_HANDLE_RELEASE_ACTIVE = false;
            NEXT_ID = 1;
            WAIT.busy = false;
            WAIT.lease = None;
            (&mut *addr_of_mut!(CLOSE_TRACE)).clear();
            win32k_subsystem::ALLOC_BUSY = false;
            win32k_subsystem::FREE_BUSY = false;
            win32k_subsystem::ALLOCATIONS = 0;
            win32k_subsystem::FREES = 0;
        }
        Self { table, handler }
    }
    fn prepare(&self) -> (u64, Option<PreparedConsumerFileReference>) {
        let (id, prepared, _, _) = unsafe { prepare_reference_handle(NativeHandleCaller { owner: OWNER }, HANDLE, 0, 0, DOMAIN) }.unwrap();
        (id, Some(prepared))
    }
    fn completion(&mut self) -> &mut ExecFileCompletion { unsafe { &mut (*self.handler).file_completion } }
    fn port_releases(&self) -> &[u32] { unsafe { &(*self.handler).port_releases } }
    fn close_and_cleanup(&mut self) -> FileReferenceRelease {
        io_manager_mut().handle_open = false;
        // Routed close has the exact table/handle notification before canonical last release.
        unsafe { handle_closed(OWNER, HANDLE, FILE.raw()); }
        self.generic_close_and_cleanup()
    }
    fn generic_close_and_cleanup(&mut self) -> FileReferenceRelease {
        io_manager_mut().handle_open = false;
        let close = self.completion().release_handle(FILE.raw()).unwrap();
        assert!(close.cleanup_required && !close.close_required);
        assert_eq!(close.port_id, None);
        unsafe {
            FINAL_HANDLE_RELEASE_ACTIVE = true;
            (*self.handler).complete_file_reference_release(FILE.raw(), close);
            FINAL_HANDLE_RELEASE_ACTIVE = false;
        }
        // The native cleanup runner returns separately after its real entry was issued.
        self.completion().mark_cleanup_lifecycle_started(FILE.raw()).unwrap();
        self.completion().release_cleanup_reference(FILE.raw()).unwrap()
    }
    fn cleanup_rows(&self) -> &[CleanupRow] {
        unsafe {
            let entries = &(*self.handler).cleanup_entries;
            assert_eq!(entries.len(), 1);
            &entries[0]
        }
    }
    fn assert_signal(address: u64, expected: u32) {
        let offset = WDM_X64_FILE_OBJECT_EVENT_SIGNAL_STATE_OFFSET;
        let bytes = unsafe { core::slice::from_raw_parts(address as *const u8, WDM_X64_FILE_OBJECT_SIZE) };
        assert_eq!(u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap()), expected);
        assert_eq!((bytes[offset - 1], bytes[offset + 4]), (0xa5, 0xa5));
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        unsafe {
            rows().clear();
            HANDLER = core::ptr::null_mut();
            FINAL_HANDLE_RELEASE_ACTIVE = false;
            if let Some(body) = win32k_subsystem::BODY.take() { drop(Box::from_raw(body)); }
            drop(Box::from_raw(self.handler));
            drop(Box::from_raw(self.table));
        }
    }
}

// The cleanup sink can only observe rows, not invent the final-handle transition.
pub(crate) unsafe fn cleanup_rows(file_id: u64) -> Vec<CleanupRow> {
    rows().iter().filter(|owner| owner.file_id.raw() == file_id).map(|owner| CleanupRow {
        id: owner.id,
        building: owner.phase == Phase::Building,
        retiring: owner.phase == Phase::Retiring,
        handle_closed: owner.handle_closed,
        projection: owner.projection.is_some(),
        projection_handle_open: owner.projection.as_ref().is_some_and(|projection| projection.opening_handle_is_open()),
        pending: owner.pending,
        completion_held: owner.completion_held,
    }).collect()
}

#[test]
fn generic_final_close_marks_unreferenced_projection_before_cleanup_and_retires_later() {
    let mut fixture = Fixture::new();
    let (id, mut prepared) = fixture.prepare();
    unsafe {
        let pointer = try_build(id, &mut prepared).unwrap();
        finish_pending(id).unwrap();
        dereference_pointer(DOMAIN, pointer).unwrap();
        assert!(row(id).unwrap().phase == Phase::Live);
        assert_eq!(io_manager_mut().references, 0);
        assert_eq!(win32k_subsystem::FREES, 0);
    }
    // Process teardown, duplicate-close-source and generic close release the canonical
    // handle entry without the routed worker's per-handle projection notification.
    let cleanup = fixture.generic_close_and_cleanup();
    assert!(!cleanup.close_required);
    assert_eq!(cleanup.port_id, None);
    assert_eq!(fixture.cleanup_rows(), [CleanupRow {
        id, building: false, retiring: true, handle_closed: true, projection: true,
        projection_handle_open: false, pending: 0, completion_held: true,
    }], "canonical final receipt must mark the exact projection before CLEANUP");
    unsafe {
        assert_eq!(win32k_subsystem::FREES, 0, "logical marker must not enter physical retirement");
        assert!(row(id).unwrap().completion_held);
        assert!(fixture.port_releases().is_empty());
        redrive();
        assert!(rows().is_empty());
        assert_eq!(win32k_subsystem::FREES, 1);
    }
    assert_eq!(fixture.completion().is_signaled(FILE.raw()), Err(STATUS_INVALID_HANDLE as u32));
    assert_eq!(fixture.port_releases(), &[PORT]);
}

#[test]
fn generic_final_close_marks_pending_projection_and_keeps_its_exact_owner() {
    let mut fixture = Fixture::new();
    let (id, mut prepared) = fixture.prepare();
    let cleanup = fixture.generic_close_and_cleanup();
    assert!(!cleanup.close_required);
    assert_eq!(cleanup.port_id, None);
    assert_eq!(fixture.cleanup_rows(), [CleanupRow {
        id, building: true, retiring: false, handle_closed: true, projection: false,
        projection_handle_open: false, pending: 1, completion_held: true,
    }], "canonical final receipt must preserve and mark the pending owner");
    assert_eq!(io_manager_mut().references, 1);
    assert!(fixture.port_releases().is_empty());
    fixture.completion().mirror_driver_event(FILE.raw(), false).unwrap();
    unsafe {
        redrive();
        assert_eq!(win32k_subsystem::ALLOCATIONS, 0);
        assert_eq!(win32k_subsystem::FREES, 0);
        let pointer = try_build(id, &mut prepared).unwrap();
        assert!(prepared.is_none());
        assert_eq!(win32k_subsystem::ALLOCATIONS, 1);
        assert!(row(id).unwrap().phase == Phase::Retiring);
        Fixture::assert_signal(pointer, 0);
        finish_pending(id).unwrap();
        assert_eq!(io_manager_mut().references, 1);
        assert!(fixture.port_releases().is_empty());
        dereference_pointer(DOMAIN, pointer).unwrap();
        assert!(rows().is_empty());
        assert_eq!(win32k_subsystem::FREES, 1);
    }
    assert_eq!(fixture.completion().is_signaled(FILE.raw()), Err(STATUS_INVALID_HANDLE as u32));
    assert_eq!(fixture.port_releases(), &[PORT]);
}

fn quarantine_live_projection() -> (Fixture, u64, u64) {
    let mut fixture = Fixture::new();
    let (id, mut prepared) = fixture.prepare();
    let pointer = unsafe {
        let pointer = try_build(id, &mut prepared).unwrap();
        finish_pending(id).unwrap();
        let owner = row(id).unwrap();
        assert!(owner.phase == Phase::Live);
        // The bound identity and reference are still exact, but a Live row's
        // projection incorrectly claims its opening handle is already closed.
        owner.projection.as_mut().unwrap().handle_open = false;
        pointer
    };
    let cleanup = fixture.generic_close_and_cleanup();
    assert!(!cleanup.close_required);
    assert_eq!(cleanup.port_id, None);
    assert_eq!(fixture.cleanup_rows(), [CleanupRow {
        id, building: false, retiring: false, handle_closed: true, projection: true,
        projection_handle_open: false, pending: 0, completion_held: true,
    }]);
    unsafe { assert!(row(id).unwrap().phase == Phase::Uncertain); }
    (fixture, id, pointer)
}

#[test]
fn inconsistent_final_close_quarantines_exact_owner_and_still_issues_cleanup() {
    let (fixture, id, pointer) = quarantine_live_projection();
    let trace = unsafe { String::from_utf8((&*addr_of!(CLOSE_TRACE)).clone()).unwrap() };
    assert!(trace.contains(&format!("[win32k-file-close-quarantine] row={id} file=0x{:016x}", FILE.raw())));
    assert!(trace.contains(&format!("address=0x{pointer:016x} binding=1 status=0x{:016x}", STATUS_INVALID_HANDLE as u32)));
    assert_eq!(trace.lines().count(), 1);
    unsafe {
        mark_last_handle_closed(FILE.raw());
        handle_closed(OWNER, HANDLE, FILE.raw());
        assert_eq!(&*addr_of!(CLOSE_TRACE), trace.as_bytes());
        // A retained exact pointer can still be dereferenced. Quarantine does
        // not authorize pool retirement or a second canonical release.
        assert_eq!(dereference_pointer(DOMAIN, pointer), Ok(1));
        redrive();
        let owner = row(id).unwrap();
        assert!(owner.phase == Phase::Uncertain && owner.completion_held);
        assert!(owner.projection.is_some() && owner.allocation.is_some());
        assert_eq!(win32k_subsystem::FREES, 0);
    }
    assert_eq!(io_manager_mut().references, 0);
    assert!(fixture.port_releases().is_empty());
}

#[test]
fn quarantined_projection_refuses_fresh_pointer_related_and_wait_admission() {
    let (_fixture, id, pointer) = quarantine_live_projection();
    unsafe {
        let identity = row(id).unwrap().identity.unwrap();
        // Exercise all independent admission boundaries before comparing results.
        let reference = reference_pointer(DOMAIN, pointer);
        let related = try_related_device_address(DOMAIN, pointer);
        let fresh_wait = wait_identity_for_row(id, false);
        let unleased_wait = wait_identity_for_row(id, true);
        assert_eq!((reference, related, fresh_wait, unleased_wait), (
            Err(STATUS_INVALID_HANDLE),
            Err(win32k_device_consumer::ProjectionError::Status(STATUS_INVALID_HANDLE)),
            Err(STATUS_INVALID_HANDLE), Err(STATUS_INVALID_HANDLE),
        ));
        assert_eq!(io_manager_mut().references, 1);
        WAIT.lease = Some((id, identity));
        assert_eq!(wait_identity_for_row(id, false), Err(STATUS_INVALID_HANDLE));
        assert_eq!(wait_identity_for_row(id, true), Ok(identity));
        WAIT.lease = None;
    }
}

#[test]
fn quarantined_projection_does_not_receive_raw_event_mirrors() {
    let (mut fixture, _id, pointer) = quarantine_live_projection();
    Fixture::assert_signal(pointer, 1);
    assert_eq!(fixture.completion().mirror_driver_event(FILE.raw(), false), Ok(DriverEventMirror::Adopted));
    assert_eq!(fixture.completion().is_signaled(FILE.raw()), Ok(false));
    Fixture::assert_signal(pointer, 1);
}

#[test]
fn pending_build_publishes_latest_canonical_state_after_pool_busy() {
    let mut fixture = Fixture::new();
    let (id, mut prepared) = fixture.prepare();
    unsafe {
        win32k_subsystem::ALLOC_BUSY = true;
        assert_eq!(try_build(id, &mut prepared), Err(BuildError::BusyNoEffect));
        let owner = row(id).unwrap();
        assert!(owner.projection.is_none() && owner.allocation.is_none() && owner.phase == Phase::Building);
        assert_eq!(win32k_subsystem::ALLOCATIONS, 0);
        assert!(prepared.is_some());
    }
    fixture.completion().set_signaled(FILE.raw(), false).unwrap();
    assert_eq!(fixture.completion().is_signaled(FILE.raw()), Ok(false));
    unsafe {
        win32k_subsystem::ALLOC_BUSY = false;
        let pointer = try_build(id, &mut prepared).unwrap();
        assert!(prepared.is_none());
        assert_eq!(win32k_subsystem::ALLOCATIONS, 1);
        Fixture::assert_signal(pointer, 0);
        // Once published, the existing #946 mirror path continues to own updates.
        fixture.completion().mirror_driver_event(FILE.raw(), true).unwrap();
        Fixture::assert_signal(pointer, 1);
        finish_pending(id).unwrap();
        dereference_pointer(DOMAIN, pointer).unwrap();
    }
    let release = fixture.close_and_cleanup();
    assert!(release.close_required);
    assert_eq!(release.port_id, Some(PORT));
    assert_eq!(io_manager_mut().references, 0);
    unsafe { assert!(rows().is_empty()); }
}

#[test]
fn pending_aliases_keep_canonical_event_through_final_cleanup_and_retire_once() {
    let mut fixture = Fixture::new();
    let (id, mut first) = fixture.prepare();
    let (alias, mut second) = fixture.prepare();
    assert_eq!(id, alias);
    let cleanup = fixture.close_and_cleanup();
    assert!(!cleanup.close_required, "prepared File owner lost its canonical completion entry at CLEANUP");
    assert_eq!(cleanup.port_id, None);
    assert_eq!(fixture.completion().mirror_driver_event(FILE.raw(), false), Ok(DriverEventMirror::Adopted));
    assert_eq!(fixture.completion().is_signaled(FILE.raw()), Ok(false));
    unsafe {
        let pointer = try_build(id, &mut first).unwrap();
        assert_eq!(try_build(alias, &mut second), Ok(pointer));
        assert!(first.is_none() && second.is_none());
        assert_eq!(win32k_subsystem::ALLOCATIONS, 1);
        Fixture::assert_signal(pointer, 0);
        fixture.completion().mirror_driver_event(FILE.raw(), true).unwrap();
        Fixture::assert_signal(pointer, 1);
        // Independent wait reference can still be acquired after actual cleanup.
        fixture.completion().retain_file(FILE.raw()).unwrap();
        let wait = fixture.completion().release_file(FILE.raw()).unwrap();
        assert!(!wait.close_required);
        assert_eq!(wait.port_id, None);
        finish_pending(id).unwrap();
        finish_pending(alias).unwrap();
        dereference_pointer(DOMAIN, pointer).unwrap();
        assert_eq!(fixture.completion().is_signaled(FILE.raw()), Ok(true));
        // Logical retirement may complete while the physical pool is still held.
        win32k_subsystem::FREE_BUSY = true;
        dereference_pointer(DOMAIN, pointer).unwrap();
        assert!(row(id).unwrap().projection.is_none());
        assert_eq!(io_manager_mut().references, 0);
        assert_eq!(fixture.completion().is_signaled(FILE.raw()), Err(STATUS_INVALID_HANDLE as u32));
        assert_eq!(fixture.port_releases(), &[PORT]);
        assert_eq!(fixture.completion().mirror_driver_event(FILE.raw(), false), Ok(DriverEventMirror::Unobserved));
        Fixture::assert_signal(pointer, 1);
        redrive();
        assert_eq!(fixture.port_releases(), &[PORT]);
        assert_eq!(win32k_subsystem::FREES, 0);
        win32k_subsystem::FREE_BUSY = false;
        redrive();
        assert!(rows().is_empty());
        assert_eq!(win32k_subsystem::FREES, 1);
        assert_eq!(fixture.port_releases(), &[PORT]);
    }
}

#[test]
fn cancelled_unbuilt_reference_releases_owner_without_pool_or_completion_leak() {
    let mut fixture = Fixture::new();
    let (id, mut prepared) = fixture.prepare();
    assert!(prepared.take().unwrap().release(io_manager_mut()).is_ok());
    unsafe {
        finish_pending(id).unwrap();
        assert!(rows().is_empty());
        assert_eq!(win32k_subsystem::ALLOCATIONS, 0);
    }
    assert_eq!(io_manager_mut().references, 0);
    assert_eq!(fixture.completion().is_signaled(FILE.raw()), Ok(true));
    let release = fixture.close_and_cleanup();
    assert!(release.close_required);
    assert_eq!(release.port_id, Some(PORT));
}

#[test]
fn failed_prepare_does_not_leak_completion_reference() {
    let mut fixture = Fixture::new();
    io_manager_mut().refuse_prepare = true;
    unsafe {
        assert!(matches!(prepare_reference_handle(NativeHandleCaller { owner: OWNER }, HANDLE, 0, 0, DOMAIN),
            Err(STATUS_INSUFFICIENT_RESOURCES)));
        assert!(rows().is_empty());
        assert_eq!(win32k_subsystem::ALLOCATIONS, 0);
    }
    assert_eq!(io_manager_mut().references, 0);
    let release = fixture.close_and_cleanup();
    assert!(release.close_required);
    assert_eq!(release.port_id, Some(PORT));
}
"#;
