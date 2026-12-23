//! Execute the native local SET entry with an owned Overlay File and observable metadata.
//! A FileBasic mutation must remain unentered until its delivery and preparation owners exist.

use std::process::Command;

#[test]
fn local_file_basic_waits_for_its_retained_owner_before_mutating() {
    let source = include_str!(
        "../../../components/ntos-executive/src/exec_file_set_information.rs"
    );
    let signature = "    pub(super) unsafe fn try_set_local_file_information(";
    let (_, tail) = source.split_once(signature).expect("native local SET entry");
    let (body, helper_tail) = tail
        .split_once("\n    /// Check both possible Basic row shapes")
        .expect("native Basic preflight boundary");
    let (helper, _) = helper_tail
        .split_once("\n    unsafe fn set_overlay_file_information(")
        .expect("native local SET entry boundary");
    let method = format!("{signature}{body}");
    let helper = format!("    /// Check both possible Basic row shapes{helper}");
    syn::parse_str::<syn::ImplItemFn>(method.trim())
        .expect("extract the complete production local SET method");
    syn::parse_str::<syn::ImplItemFn>(helper.trim())
        .expect("extract the complete production Basic preflight");

    // Include the native class-41 branch and the canonical setter/getter.
    // Only the local store, delivery and address-space boundaries are controlled.
    let ports = include_str!("../../../components/ntos-executive/src/exec_file_completion_port.rs");
    let completion = &ports[ports.find("    pub(super) unsafe fn set_local_file_completion_information(").unwrap()
        ..ports.find("    unsafe fn announce_local_completion_owner(").unwrap()];
    let mode = &ports[ports.find("fn local_file_io_mode(").unwrap()..];
    let query = include_str!("../../../components/ntos-executive/src/exec_handler.rs")
        .split_once("NativeService::NtQueryInformationFile => unsafe {").unwrap().1;
    let query = &query[query.find("if class == 41 {").unwrap()
        ..query.find("if let Some(status) = nt_fs::absent_optional_query_facility_status(class)").unwrap()];
    let policy = include_str!("../../nt-io-completion/src/lib.rs");
    let flags = &policy[policy.find("pub const FILE_SKIP_COMPLETION_PORT_ON_SUCCESS:").unwrap()
        ..policy.find("/// FILE_OBJECT I/O mode").unwrap()];
    let modes = &policy[policy.find("    pub fn set_notification_modes(").unwrap()
        ..policy.find("    pub fn is_synchronous(&self, file_id:").unwrap()];
    let fixture = format!(r#"
        {MOCKS}
        mod nt_io_completion {{
            use super::*;
            use nt_fs::{{STATUS_INVALID_HANDLE, STATUS_INVALID_PARAMETER}};
            {flags}
            impl FileCompletionTable {{ {modes} }}
        }}
        mod native {{
            use super::*;
            const FILE_COMPLETION_INFORMATION: u32 = 30;
            const FILE_IO_COMPLETION_NOTIFICATION_INFORMATION: u32 = 41;
            {mode}
            impl ExecNtHandler {{
                {method}
                {helper}
                {completion}
                pub(super) unsafe fn query(&mut self, args: [u64; 3], class: u32) -> u32 {{
                    let [_, iosb, output] = args;
                    {query}
                    unreachable!()
                }}
            }}
        }}
        {CASES}
    "#);
    let directory = std::env::temp_dir().join(format!(
        "nt-native-basic-set-admission-{}", std::process::id()
    ));
    std::fs::create_dir_all(&directory).unwrap();
    let input = directory.join("fixture.rs");
    let binary = directory.join("fixture-tests");
    std::fs::write(&input, fixture).unwrap();
    let compiled = Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .args(["--edition=2021", "--test", "-Awarnings"])
        .arg(&input)
        .arg("-o")
        .arg(&binary)
        .output()
        .unwrap();
    assert!(compiled.status.success(), "native Basic fixture compile:\n{}",
        String::from_utf8_lossy(&compiled.stderr));
    let result = Command::new(&binary).arg("--test-threads=1").output().unwrap();
    let _ = std::fs::remove_dir_all(&directory);
    assert!(result.status.success(), "native Basic admission regression:\n{}{}",
        String::from_utf8_lossy(&result.stdout), String::from_utf8_lossy(&result.stderr));
}

const MOCKS: &str = r#"
use std::sync::atomic::{AtomicUsize, Ordering};
static PREFLIGHTS: AtomicUsize = AtomicUsize::new(0);
static REFUSE_PREFLIGHT: AtomicUsize = AtomicUsize::new(0);
const STATUS_PENDING: u32 = 0x103;
const STATUS_INSUFFICIENT_RESOURCES: u32 = 0xc000_009a;
static mut PENDING_BASIC_PREPARED: BasicSidecar = BasicSidecar;
struct BasicSidecar;
impl BasicSidecar {
    fn cancel_admission(&mut self, _: u64) -> bool { true }
    fn admission_live(&self, _: &u64) -> bool { true }
}
static mut PENDING_FILE_IO: PendingFileTable = PendingFileTable;
struct PendingFileTable;
impl PendingFileTable {
    fn preflight_basic_primary(&self, _: &u64, row: nt_io_manager::PendingFileIo)
        -> Result<(), u32> {
        assert_eq!(row.reply_cap, 41);
        assert!(row.reply_required);
        PREFLIGHTS.fetch_add(1, Ordering::SeqCst);
        if REFUSE_PREFLIGHT.load(Ordering::SeqCst) != 0 { Err(1) } else { Ok(()) }
    }
}
mod inline_file_retirement {
    pub fn active_owner(_: u64) -> u64 { 19 }
}

mod nt_fs {
    pub const FILE_BASIC_INFORMATION: u32 = 4;
    pub const FILE_POSITION_INFORMATION: u32 = 14;
    pub const STATUS_SUCCESS: u32 = 0;
    pub const STATUS_INVALID_PARAMETER: u32 = 0xc000_000d;
    pub const STATUS_INVALID_HANDLE: u32 = 0xc000_0008;
    pub const STATUS_INFO_LENGTH_MISMATCH: u32 = 0xc000_0004;
    pub const STATUS_INSUFFICIENT_RESOURCES: u32 = 0xc000_009a;
    pub const STATUS_DATA_ERROR: u32 = 0xc000_003e;
}

mod major { pub const IRP_MJ_SET_INFORMATION: u8 = 6; }

mod writable_fs {
    pub fn prepare_basic_owner(_: u64, input: [u8; 40])
        -> Result<super::nt_io_manager::PendingBasicPreparedOwner, u32> {
        Ok(super::nt_io_manager::PendingBasicPreparedOwner { input })
    }
    pub fn checkpoint_epochs() -> (u64, u64) { (0, 0) }
}

mod nt_process {
    pub struct Handle(pub u64);
    impl TryFrom<u64> for Handle {
        type Error = ();
        fn try_from(value: u64) -> Result<Self, Self::Error> { Ok(Self(value)) }
    }
    pub enum HandleObject { OverlayFile(u64), DiskFile { file: u64 } }
}

struct ProcessManager;
impl ProcessManager {
    fn lookup_handle(&self, _pid: u64, handle: nt_process::Handle)
        -> Option<nt_process::HandleObject> {
        Some(nt_process::HandleObject::OverlayFile(handle.0))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LocalFileObject { Overlay(u64), ReadonlyFile(u32) }
#[derive(Clone, Copy)]
struct LocalByteLockRoute { file_object: LocalFileObject, synchronous: bool, alertable: bool }
const STATUS_ACCESS_VIOLATION: u32 = 0xc000_0005;
type FileCompletionId = LocalFileObject;
impl LocalFileObject { fn completion_id(self) -> Self { self } }
#[derive(Clone, Copy)]
enum FileIoMode { Asynchronous, SynchronousAlertable, SynchronousNonAlertable }
impl FileIoMode { fn is_synchronous(self) -> bool { !matches!(self, Self::Asynchronous) } }
struct Entry { file: FileCompletionId, io_mode: FileIoMode, notification_modes: u32 }
#[derive(Default)]
struct FileCompletionTable(Vec<Entry>);
impl FileCompletionTable {
    fn entry(&self, file: impl Into<FileCompletionId>) -> Option<&Entry> {
        let file = file.into();
        self.0.iter().find(|e| e.file == file)
    }
    fn entry_mut(&mut self, file: impl Into<FileCompletionId>) -> Option<&mut Entry> {
        let file = file.into();
        self.0.iter_mut().find(|e| e.file == file)
    }
    fn insert_local_file(&mut self, file: FileCompletionId, io_mode: FileIoMode) -> Result<(), u32> {
        assert!(self.entry(file).is_none());
        self.0.push(Entry { file, io_mode, notification_modes: 0 });
        Ok(())
    }
    fn release_file(&mut self, _: FileCompletionId) -> Result<(), u32> { unreachable!() }
}
struct BasicReplyReservation;
impl BasicReplyReservation { fn active(&self) -> u64 { 41 } }
struct ReadonlyFile { current_offset: u64 }
struct ReadonlyFileOpens { file: ReadonlyFile }
impl ReadonlyFileOpens {
    fn get_mut(&mut self, _id: u32) -> Option<&mut ReadonlyFile> { Some(&mut self.file) }
}

mod nt_io_manager {
    use super::{nt_fs, LocalFileObject};
    #[derive(Clone, Copy)]
    pub struct Status(pub u32);
    impl Status { pub fn raw(self) -> i32 { self.0 as i32 } }
    pub fn validate_set_information_value(class: u32, payload: &[u8])
        -> Result<(), Status> {
        if (class == nt_fs::FILE_BASIC_INFORMATION && payload.len() == 40) || class == 41 {
            Ok(())
        } else {
            Err(Status(0xc000_000d))
        }
    }
    pub struct SetInformationCompletionPolicy;
    impl SetInformationCompletionPolicy {
        pub fn capture(_: u32, _: bool) -> Self { Self }
        pub fn resets_file_signal(&self) -> bool { true }
        pub fn publishes_iosb(&self, _: u32) -> bool { true }
        pub fn signals_file(&self, _: u32) -> bool { true }
    }
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum PendingFileRoute { Local(LocalFileObject) }
    impl Default for PendingFileRoute {
        fn default() -> Self { Self::Local(LocalFileObject::Overlay(0)) }
    }
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct PendingOwnedInline { pub status: u32, pub information: u64 }
    pub struct PendingBasicPreparedOwner { pub input: [u8; 40] }
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct PendingFileBusy(pub u64);
    impl PendingFileBusy { pub fn new(owner: u64) -> Self { Self(owner) } }
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct PendingOwnedBasicPreflight(pub u64);
    impl PendingOwnedBasicPreflight {
        pub fn new(required_epoch: u64) -> Self { Self(required_epoch) }
    }
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum PendingFileIoOperation {
        Empty,
        OwnedInline(PendingOwnedInline),
        OwnedBasicPreflight(PendingOwnedBasicPreflight),
    }
    impl Default for PendingFileIoOperation {
        fn default() -> Self { Self::Empty }
    }
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub struct PendingFileIo {
        pub route: PendingFileRoute,
        pub irp_id: u64,
        pub major: u8,
        pub operation: PendingFileIoOperation,
        pub pi: u32,
        pub tid: u64,
        pub badge: u64,
        pub busy: Option<PendingFileBusy>,
        pub iosb_va: u64,
        pub signal_file: bool,
        pub completion_port_suppressed: bool,
        pub event_obj_idx: u64,
        pub reply_cap: u64,
        pub reply_required: bool,
    }
    impl PendingFileIo {
        pub fn owned_terminal_result(&self) -> Option<(u32, u64)> {
            match self.operation {
                PendingFileIoOperation::OwnedInline(result) => {
                    Some((result.status, result.information))
                }
                _ => None,
            }
        }
    }
}
use nt_io_manager::PendingFileRoute;

struct ExecNtHandler {
    pm: ProcessManager,
    pi: usize,
    current_tid: u64,
    current_badge: u64,
    readonly_file_opens: ReadonlyFileOpens,
    pending_file_io_transfer: Option<nt_io_manager::PendingFileIo>,
    pending_basic_prepared_transfer: Option<nt_io_manager::PendingBasicPreparedOwner>,
    pending_basic_primary_reservation: Option<u64>,
    pending_basic_sidecar_reservation: Option<u64>,
    pending_basic_reply_reservation: Option<BasicReplyReservation>,
    current_synchronous_file: Option<u64>,
    pending_file_io_wait: bool,
    metadata_last_write: u64,
    metadata_effects: usize,
    file_references: usize,
    reservations: usize,
    file_completion: FileCompletionTable,
    mode: u32,
    readonly: bool,
    output: Option<u32>,
    iosb: Option<(u32, u64)>,
    fault: u64,
    held: Option<LocalFileObject>,
}

impl ExecNtHandler {
    fn new() -> Self {
        Self {
            pm: ProcessManager, pi: 1, current_tid: 7, current_badge: 9,
            readonly_file_opens: ReadonlyFileOpens {
                file: ReadonlyFile { current_offset: 0 },
            },
            pending_file_io_transfer: None, pending_basic_prepared_transfer: None,
            pending_basic_primary_reservation: None,
            pending_basic_sidecar_reservation: None,
            pending_basic_reply_reservation: None,
            current_synchronous_file: Some(19),
            pending_file_io_wait: false,
            reservations: 0, file_completion: FileCompletionTable::default(),
            mode: 0x20, readonly: false, output: None, iosb: None, fault: 0, held: None,
            metadata_last_write: 0, metadata_effects: 0, file_references: 0,
        }
    }
    fn pm_pid_for_pi(&self, _: usize) -> Option<u64> { Some(1) }
    fn local_file_io_route_for(&self, handle: u64)
        -> Result<Option<LocalByteLockRoute>, u32> {
        Ok(Some(LocalByteLockRoute {
            file_object: if self.readonly { LocalFileObject::ReadonlyFile(handle as u32) }
                else { LocalFileObject::Overlay(handle) },
            synchronous: self.mode != 0, alertable: self.mode == 0x10,
        }))
    }
    fn reserve_local_file_io_delivery(&mut self) -> Result<u64, u32> { self.reservations += 1; Ok(17) }
    fn reserve_local_basic_file_io_delivery(&mut self) -> Result<u64, u32> {
        self.pending_basic_primary_reservation = Some(17);
        self.pending_basic_sidecar_reservation = Some(18);
        self.pending_basic_reply_reservation = Some(BasicReplyReservation);
        Ok(17)
    }
    fn begin_local_file_io(&mut self, _: LocalFileObject) -> Result<(), u32> {
        if self.pending_basic_primary_reservation.is_some() { assert_eq!(PREFLIGHTS.load(Ordering::SeqCst), 2,
            "Basic row/Reply checks must precede the File retain and signal reset"); }
        self.file_references += 1;
        Ok(())
    }
    fn retain_local_file_io_reference(&mut self, file: LocalFileObject) -> Result<(), u32> {
        if self.fault == 1 { return Err(nt_fs::STATUS_INVALID_HANDLE); }
        assert_eq!(self.held.replace(file), None);
        Ok(())
    }
    fn release_local_file_io_reference(&mut self, file: LocalFileObject) {
        assert_eq!(self.held.take(), Some(file));
    }
    fn xas_try_write_buf(&mut self, address: u64, bytes: &[u8]) -> bool {
        assert_eq!(address, 0x3000);
        assert!(self.held.is_some());
        if self.fault == address { return false; }
        self.output = Some(u32::from_le_bytes(bytes.try_into().unwrap()));
        // Simulate handle reuse during copyout. Release must use the retained object.
        self.readonly = !self.readonly;
        true
    }
    fn write_current_iosb(&mut self, address: u64, status: u32, information: u64) -> bool {
        assert_eq!(address, 0x2000);
        assert!(self.held.is_some());
        if self.fault == address { return false; }
        self.iosb = Some((status, information));
        true
    }
    fn bind_local_file_completion_port(&mut self, _: LocalByteLockRoute, _: &[u8]) -> u32 { unreachable!() }
    fn release_retired_local_completion_bindings(&mut self) {}
    fn announce_local_completion_owner(&mut self, _: LocalFileObject) -> Result<(), u32> { Ok(()) }
    fn set_overlay_file_information(&mut self, _: u64, class: u32, payload: &[u8]) -> u32 {
        assert_eq!(class, nt_fs::FILE_BASIC_INFORMATION);
        self.metadata_last_write = u64::from_le_bytes(payload[16..24].try_into().unwrap());
        self.metadata_effects += 1;
        nt_fs::STATUS_SUCCESS
    }
}
"#;

const CASES: &str = r#"
#[test]
fn valid_file_basic_has_no_effect_before_its_delivery_owner_is_published() {
    PREFLIGHTS.store(0, Ordering::SeqCst);
    REFUSE_PREFLIGHT.store(0, Ordering::SeqCst);
    let mut handler = ExecNtHandler::new();
    let mut basic = [0u8; 40];
    basic[16..24].copy_from_slice(&777u64.to_le_bytes());
    let status = unsafe {
        handler.try_set_local_file_information(
            19, 0x2000, nt_fs::FILE_BASIC_INFORMATION, &basic,
        )
    };
    assert_eq!(status, Some(STATUS_PENDING));
    assert_eq!(handler.file_references, 1);
    assert_eq!(handler.metadata_effects, 0,
        "FileBasic must not mutate before the retained preparation and Reply are admitted");
    assert_eq!(handler.metadata_last_write, 0);
    let staged = handler.pending_file_io_transfer
        .expect("accepted Basic must stage a delivery owner");
    assert_eq!(staged.irp_id, 17);
    assert_eq!(staged.iosb_va, 0x2000);
    assert_eq!(staged.owned_terminal_result(), None,
        "Basic cannot be terminal before its owned preflight runs");
    assert_eq!(handler.pending_basic_prepared_transfer.as_ref().unwrap().input, basic);
    assert_eq!(handler.pending_basic_primary_reservation, Some(17));
    assert_eq!(handler.pending_basic_sidecar_reservation, Some(18));
    assert_eq!(PREFLIGHTS.load(Ordering::SeqCst), 2);
    assert!(handler.pending_file_io_wait);
}
#[test]
fn refused_basic_preflight_does_not_retain_or_reset_the_file() {
    PREFLIGHTS.store(0, Ordering::SeqCst);
    REFUSE_PREFLIGHT.store(1, Ordering::SeqCst);
    let mut handler = ExecNtHandler::new();
    let basic = [0u8; 40];
    let status = unsafe {
        handler.try_set_local_file_information(
            19, 0x2000, nt_fs::FILE_BASIC_INFORMATION, &basic,
        )
    };
    assert_eq!(status, Some(nt_fs::STATUS_DATA_ERROR));
    assert_eq!(handler.file_references, 0);
    assert_eq!(handler.metadata_effects, 0);
    assert!(handler.pending_file_io_transfer.is_none());
    REFUSE_PREFLIGHT.store(0, Ordering::SeqCst);
}

#[test]
fn synchronous_notification_set_never_reserves_delivery_or_publishes_iosb() {
    for mode in [0x10, 0x20] {
        for flags in [0u32, 1, 2, 4, 7, 0x100, 0xffff_fff8, 0xdead_beef] {
            let mut h = ExecNtHandler::new();
            h.mode = mode;
            assert_eq!(unsafe { h.try_set_local_file_information(19, 0x2000, 41, &flags.to_le_bytes()) },
                Some(nt_fs::STATUS_INVALID_PARAMETER));
            assert_eq!((h.reservations, h.file_references), (0, 0));
            assert!(h.pending_file_io_transfer.is_none());
            assert!(h.file_completion.0.is_empty());
        }
    }
}

#[test]
fn local_notification_queries_report_four_bytes_and_preserve_each_file_identity() {
    for mode in [0, 0x10, 0x20] {
        let mut h = ExecNtHandler::new();
        h.mode = mode;
        assert_eq!(unsafe { h.query([19, 0x2000, 0x3000], 41) }, 0);
        assert_eq!((h.output, h.iosb, h.held), (Some(0), Some((0, 4)), None));
        assert!(h.file_completion.0.is_empty());
    }
    let mut h = ExecNtHandler::new();
    h.mode = 0;
    for (flags, expected) in [(0u32, 0), (0x100, 0), (1, 1), (0x104, 5), (0, 5), (0xdead_beef, 7)] {
        h.readonly = false;
        assert_eq!(unsafe { h.try_set_local_file_information(19, 0x2000, 41, &flags.to_le_bytes()) },
            Some(STATUS_PENDING));
        let row = h.pending_file_io_transfer.take().unwrap();
        assert_eq!((row.iosb_va, row.owned_terminal_result()), (0x2000, Some((0, 0))));
        h.file_references -= 1;
        h.pending_file_io_wait = false;
        for (readonly, result) in [(true, 0), (false, expected)] {
            h.readonly = readonly;
            h.output = None;
            h.iosb = None;
            assert_eq!(unsafe { h.query([19, 0x2000, 0x3000], 41) }, 0);
            assert_eq!((h.output, h.iosb, h.held), (Some(result), Some((0, 4)), None));
        }
    }
}

#[test]
fn notification_query_does_not_hide_owner_failure_or_leak_on_copy_fault() {
    for (fault, status) in [(1, nt_fs::STATUS_INVALID_HANDLE), (0x2000, STATUS_ACCESS_VIOLATION),
        (0x3000, STATUS_ACCESS_VIOLATION)] {
        let mut h = ExecNtHandler::new();
        h.fault = fault;
        assert_eq!(unsafe { h.query([19, 0x2000, 0x3000], 41) }, status);
        assert_eq!((h.iosb, h.held), (None, None));
        assert_eq!(h.output.is_some(), fault == 0x2000);
    }
}
"#;
