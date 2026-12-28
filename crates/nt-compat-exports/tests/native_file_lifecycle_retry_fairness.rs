//! Exercise the actual retained File lifecycle retry selector, wake and bounded outer pump.
//! The canonical manager accepts or refuses an exact returned owner in this fixture;
//! no physical driver dispatch, process reference release or queued preparation is modeled.

const LIFECYCLE: &str = include_str!("../../../components/ntos-executive/src/hosted_file_lifecycle_owners.rs");
const CYCLIC: &str = include_str!("../../nt-kernel-exec/src/cyclic_ids.rs");

fn block<'a>(source: &'a str, marker: &str) -> &'a str {
    let start = source.find(marker).unwrap_or_else(|| panic!("missing {marker}"));
    let open = source[start..].find('{').unwrap() + start;
    let mut depth = 0;
    for (offset, byte) in source.as_bytes()[open..].iter().enumerate() {
        match byte {
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 { return &source[start..=open + offset]; }
            }
            _ => {}
        }
    }
    panic!("unterminated {marker}");
}

#[test]
fn retained_lifecycle_retry_wake_reaches_its_exact_bounded_pump_owner() {
    let mut fixture = String::from(SUPPORT);
    for marker in ["enum Payload {", "struct Row {", "fn rows(", "fn rows_mut(", "fn quiet(", "fn index(",
        "fn retain(", "fn retry_candidate(", "pub(super) fn retry_deadline(",
        "fn trace_overdue_retry(", "pub(super) fn retry_wake_due(", "fn payload_kind(",
        "fn finish_returned(", "fn collect_running(", "fn drive_payload(", "pub(super) fn pump(",
        "pub(super) fn retire("] {
        fixture.push_str(block(LIFECYCLE, marker));
        fixture.push('\n');
    }
    for marker in ["static mut ROWS:", "static QUIET_AT:", "static RETRY_READY:", "static mut NEXT_PUMP_FILE_ID:",
        "static LIFECYCLE_OVERDUE_TRACE_N:"] {
        fixture.push_str(LIFECYCLE.lines().find(|line| line.starts_with(marker)).unwrap());
        fixture.push('\n');
    }
    fixture.push_str(CASES);
    let dir = std::env::temp_dir().join(format!("nt-file-lifecycle-retry-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    struct Remove(std::path::PathBuf);
    impl Drop for Remove { fn drop(&mut self) { let _ = std::fs::remove_dir_all(&self.0); } }
    let _remove = Remove(dir.clone());
    let source = dir.join("fixture.rs");
    let binary = dir.join("fixture-tests");
    // Retain the production pub(super) visibility by placing the extraction in a module.
    let cyclic = CYCLIC.split("#[cfg(test)]").next().unwrap();
    std::fs::write(&source, format!("{SERIAL_SUPPORT}\nmod allocator {{ pub fn enter_durable() {{}} }}\nmod service_sec_image {{ pub static FILE_IO_DELIVERY_RETRY_PENDING: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false); }}\nmod nt_kernel_exec {{\n{cyclic}\n}}\nmod lifecycle {{\n{fixture}\n}}")).unwrap();
    let built = std::process::Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .args(["--edition=2021", "--test", "-Awarnings"]).arg(&source).arg("-o").arg(&binary)
        .output().unwrap();
    assert!(built.status.success(), "File lifecycle fixture compile:\n{}", String::from_utf8_lossy(&built.stderr));
    let ran = std::process::Command::new(&binary).arg("--test-threads=1").output().unwrap();
    assert!(ran.status.success(), "File lifecycle bounded pump fixture:\n{}{}",
        String::from_utf8_lossy(&ran.stdout), String::from_utf8_lossy(&ran.stderr));
}

const SERIAL_SUPPORT: &str = r#"
mod serial_records {
    pub(crate) static RECORDS: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());
    pub(crate) fn print_exact_line(args: std::fmt::Arguments<'_>) {
        RECORDS.lock().unwrap().push(args.to_string());
    }
}
"#;

const SUPPORT: &str = r#"
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use crate::nt_kernel_exec;
static NOW: AtomicU64 = AtomicU64::new(0);
fn monotonic_time_100ns() -> u64 { NOW.load(Ordering::Acquire) }
fn set_now(now: u64) { NOW.store(now, Ordering::Release); }
mod nt_status {
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct NtStatus(pub i32);
    impl NtStatus {
        pub const DEVICE_BUSY: Self = Self(-1);
        pub fn raw(self) -> i32 { self.0 }
    }
}
use nt_status::NtStatus;
#[derive(Clone, Copy, Debug, PartialEq, Eq)] struct FileId(u64);
impl FileId { fn raw(self) -> u64 { self.0 } }
#[derive(Clone, Copy)] struct NativeHandleCaller;
struct NativeThreadProcessReference(u32);
impl NativeThreadProcessReference {
    fn thread_lifetime(&self) -> &Self { self }
    fn thread_id(&self) -> u32 { self.0 }
}
struct PreparedFileLifecycle { file: FileId }
impl PreparedFileLifecycle { fn file_id(&self) -> FileId { self.file } }
struct FileLifecycleInvocation(OwnerKey);
impl FileLifecycleInvocation {
    fn returned(self, _: ()) -> FileLifecycleReturn { FileLifecycleReturn(self.0) }
}
struct FileLifecycleAckInvocation;
struct FileLifecycleAckReturn;
struct BackendTicket(u64);
enum BackendCollected { Pending(BackendTicket), Collected((), ()) }
fn outcome(_: ()) {}
static mut COLLECTIONS: Vec<u64> = Vec::new();
mod hosted_backend_pumps {
    use super::*;
    pub fn collect(ticket: BackendTicket) -> BackendCollected {
        unsafe { (&mut *core::ptr::addr_of_mut!(COLLECTIONS)).push(ticket.0); }
        BackendCollected::Pending(ticket)
    }
}
struct RetainedFileLifecycle;
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct OwnerKey { file: FileId, irp: u64, generation: u64 }
struct FileLifecycleReturn(OwnerKey);
enum FileLifecycleResult {
    Returned {}, Outstanding(RetainedFileLifecycle),
    NotEntered { status: NtStatus, prepared: PreparedFileLifecycle },
}
struct Rejection(FileLifecycleReturn);
impl Rejection {
    fn into_parts(self) -> (NtStatus, FileLifecycleReturn) { (NtStatus::DEVICE_BUSY, self.0) }
}
struct Manager { attempted: Vec<OwnerKey>, reject: Option<FileId>, stamp: Option<u64>, asked: std::cell::Cell<u32> }
static mut MANAGER: Manager = Manager { attempted: Vec::new(), reject: None,
    stamp: Some(0), asked: std::cell::Cell::new(0) };
fn io_manager_mut() -> &'static mut Manager { unsafe { &mut *core::ptr::addr_of_mut!(MANAGER) } }
impl Manager {
    fn finish_file_lifecycle(&mut self, returned: FileLifecycleReturn) -> Result<FileLifecycleResult, Rejection> {
        let key = returned.0;
        let row = &rows()[index(key.file).expect("exact File row retained during manager call")];
        assert!(row.executing && row.payload.is_none());
        self.attempted.push(key);
        if self.reject == Some(key.file) { Err(Rejection(returned)) } else { Ok(FileLifecycleResult::Returned {}) }
    }
    fn prepare_next_queued_peer_file_lifecycle(&mut self, _: impl Fn(FileId) -> Option<u64>) -> Result<Option<PreparedFileLifecycle>, ()> {
        Ok(None)
    }
    fn file(&self, _: FileId) -> Option<()> { self.asked.set(self.asked.get() + 1); Some(()) }
    fn settled_files_stamp(&self) -> Option<u64> { self.stamp }
}
fn release_requestor(_: usize) { panic!("fixture retains all live File references") }
mod closer { pub fn release_closers(_: super::NativeHandleCaller) {} }
fn dispatch_prepared(_: FileId, _: PreparedFileLifecycle, _: NativeHandleCaller) -> bool { panic!("no dispatch") }
fn drive_retained(_: FileId, _: RetainedFileLifecycle) -> bool { panic!("no native retained ACK") }
fn collect_ack_running(_: FileId, _: FileLifecycleAckInvocation, _: BackendTicket) -> bool { panic!("no running ACK") }
fn finish_ack(_: FileId, _: FileLifecycleAckReturn) -> bool { panic!("no native ACK") }
fn reset() {
    rows_mut().clear();
    io_manager_mut().stamp = Some(0);
    unsafe { (&mut *core::ptr::addr_of_mut!(COLLECTIONS)).clear(); }
    io_manager_mut().attempted.clear();
    io_manager_mut().reject = None;
    RETRY_READY.store(false, Ordering::Release);
    unsafe { NEXT_PUMP_FILE_ID = 0; }
    LIFECYCLE_OVERDUE_TRACE_N.store(0, Ordering::Relaxed);
    crate::serial_records::RECORDS.lock().unwrap().clear();
    crate::service_sec_image::FILE_IO_DELIVERY_RETRY_PENDING.store(false, Ordering::Release);
    set_now(100);
}
fn insert_inert(id: u64) -> FileId {
    let file = FileId(id);
    rows_mut().push(Row { file_id: file, caller: NativeHandleCaller,
        requestor: NativeThreadProcessReference(id as u32), payload: None,
        retry_after: 0, blocked: None, executing: false });
    file
}
fn insert_returned(id: u64) -> OwnerKey {
    let file = insert_inert(id);
    let key = OwnerKey { file, irp: 0x1000 + id, generation: 0x2000 + id };
    retain(file, Payload::Returned(FileLifecycleReturn(key)), NtStatus::DEVICE_BUSY);
    key
}
fn insert_running(id: u64) -> OwnerKey {
    let file = insert_inert(id);
    let key = OwnerKey { file, irp: 0x1000 + id, generation: 0x2000 + id };
    rows_mut()[index(file).unwrap()].payload = Some(Payload::Running(
        FileLifecycleInvocation(key), BackendTicket(0x3000 + id)));
    key
}
fn row(file: FileId) -> &'static Row { &rows()[index(file).unwrap()] }
fn payload_key(file: FileId) -> Option<OwnerKey> {
    match row(file).payload.as_ref() { Some(Payload::Returned(owner)) => Some(owner.0), _ => None }
}
"#;

const CASES: &str = r#"
#[test]
fn quiet_rows_are_asked_again_after_a_file_or_a_row_changed() {
    reset();
    for id in 1..=3 { insert_inert(id); }
    let asked = || io_manager_mut().asked.replace(0);
    asked();
    assert!(quiet());
    assert_eq!(asked(), 3);
    assert!(quiet() && retry_deadline().is_none() && retire() == 0);
    assert_eq!(asked(), 0, "nothing changed, so no row is read");
    io_manager_mut().stamp = Some(1); // a File went away
    assert!(quiet());
    assert_eq!(asked(), 3);
    io_manager_mut().stamp = None; // a File waits to be closed
    assert!(!quiet());
    io_manager_mut().stamp = Some(1);
    let returned = insert_returned(4);
    assert!(!quiet());
    assert_eq!(retry_deadline(), Some(row(returned.file).retry_after));
}
#[test]
fn due_owner_after_32_inert_rows_consumes_its_published_retry() {
    reset();
    for id in 1..=32 { insert_inert(id); }
    let wanted = insert_returned(33);
    let due = row(wanted.file).retry_after;
    set_now(200);
    let future = insert_returned(34);
    let future_due = row(future.file).retry_after;
    set_now(100);
    let executing = insert_returned(35);
    rows_mut()[index(executing.file).unwrap()].executing = true;
    set_now(due);
    assert_eq!(retry_deadline(), Some(due));
    assert_eq!(retry_wake_due(due), 1);
    assert!(crate::service_sec_image::FILE_IO_DELIVERY_RETRY_PENDING.load(Ordering::Acquire));
    assert_eq!(retry_deadline(), None);
    assert_eq!(retry_wake_due(due), 0);
    assert!(io_manager_mut().attempted.is_empty(), "wake must not execute the owner");
    // The exact same old deadline used to reappear after every empty bounded pump.
    let first = pump(NativeHandleCaller);
    let after = retry_deadline();
    set_now(due + 1);
    let second_wake = retry_wake_due(due + 1);
    let second = pump(NativeHandleCaller);
    assert_eq!((first, after, second_wake, second), (1, Some(future_due), 0, 0));
    assert_eq!(io_manager_mut().attempted, [wanted]);
    assert!(row(wanted.file).payload.is_none());
    assert_eq!(row(wanted.file).retry_after, 0);
    assert_eq!(payload_key(future.file), Some(future));
    assert_eq!(row(future.file).retry_after, future_due);
    assert_eq!(payload_key(executing.file), Some(executing));
    assert!(row(executing.file).executing);
    for id in 1..=32 {
        let inert = row(FileId(id));
        assert!(inert.payload.is_none() && inert.retry_after == 0 && !inert.executing);
        assert_eq!(inert.requestor.thread_id(), id as u32);
    }
}

#[test]
fn bounded_pump_advances_remaining_due_rows_after_first_batch() {
    reset();
    let expected: Vec<_> = (1..=33).map(insert_returned).collect();
    let due = row(expected[0].file).retry_after;
    set_now(due);
    assert_eq!(retry_wake_due(due), 1);
    let first = pump(NativeHandleCaller);
    assert_eq!(first, 32);
    assert_eq!(io_manager_mut().attempted.len(), 32);
    assert_eq!(retry_deadline(), Some(due));
    assert_eq!(retry_wake_due(due), 1);
    assert_eq!(pump(NativeHandleCaller), 1);
    assert_eq!(retry_deadline(), None);
    // Every exact returned owner is passed to the manager once, independent of visit order.
    let mut attempted = io_manager_mut().attempted.clone();
    attempted.sort_by_key(|key| key.file.0);
    assert_eq!(attempted, expected);
}

#[test]
fn thirty_two_still_pending_running_owners_cannot_starve_a_due_returned_owner() {
    reset();
    let running: Vec<_> = (1..=32).map(insert_running).collect();
    let wanted = insert_returned(33);
    let due = row(wanted.file).retry_after;
    set_now(due);
    assert_eq!(retry_wake_due(due), 1);
    // The first batch sees all 32 exact still-pending backend tickets. No physical
    // dispatch or fake terminal is created, and the next ready owner must survive.
    assert_eq!(pump(NativeHandleCaller), 0);
    let first: Vec<_> = unsafe { (&*core::ptr::addr_of!(COLLECTIONS)).clone() };
    assert_eq!(first, (1..=32).map(|id| 0x3000 + id).collect::<Vec<_>>());
    assert_eq!(retry_deadline(), Some(due));
    assert_eq!(retry_wake_due(due), 1);
    assert_eq!(pump(NativeHandleCaller), 1, "bounded redrive must rotate past persistent rows");
    assert_eq!(io_manager_mut().attempted, [wanted]);
    assert_eq!(retry_deadline(), None);
    let attempts = unsafe { (&*core::ptr::addr_of!(COLLECTIONS)).len() };
    assert!(attempts <= 63, "each retained payload batch is bounded at 32");
    for key in running {
        let current = row(key.file);
        match current.payload.as_ref().unwrap() {
            Payload::Running(invocation, ticket) => {
                assert_eq!(invocation.0, key);
                assert_eq!(ticket.0, 0x3000 + key.file.0);
            }
            _ => panic!("pending backend owner changed"),
        }
        assert!(!current.executing && current.retry_after == 0);
    }
}

#[test]
fn overdue_notification_receipt_names_the_exact_minimum_and_is_bounded() {
    reset();
    let early = insert_returned(1);
    let early_due = row(early.file).retry_after;
    set_now(early_due + 9_999_999);
    assert_eq!(retry_wake_due(early_due + 9_999_999), 1);
    assert!(crate::serial_records::RECORDS.lock().unwrap().is_empty());
    reset();
    for id in 1..=32 { insert_inert(id); }
    let wanted = insert_returned(33);
    let due = row(wanted.file).retry_after;
    set_now(200);
    let later = insert_returned(34);
    assert!(row(later.file).retry_after > due);
    // The timer scans before selecting, but neither selection nor a subsecond due wake logs.
    let now = due + 10_000_000;
    set_now(now);
    assert_eq!(retry_deadline(), Some(due));
    assert!(crate::serial_records::RECORDS.lock().unwrap().is_empty());
    assert_eq!(retry_wake_due(now), 1);
    assert_eq!(retry_wake_due(now), 0);
    assert_eq!(*crate::serial_records::RECORDS.lock().unwrap(), [format!(
        "[file-lifecycle-retry-overdue] file=33 row-index=32 rows=34 payload=2 blocked=4294967295 deadline-100ns={due} now-100ns={now}")]);
    assert!(io_manager_mut().attempted.is_empty());
    assert_eq!(payload_key(wanted.file), Some(wanted));
    assert_eq!(payload_key(later.file), Some(later));
    for previous in [7, 8] {
        reset(); let key = insert_returned(1); let due = row(key.file).retry_after;
        LIFECYCLE_OVERDUE_TRACE_N.store(previous, Ordering::Relaxed);
        set_now(due + 10_000_000);
        assert_eq!(retry_wake_due(due + 10_000_000), 1);
        assert_eq!(crate::serial_records::RECORDS.lock().unwrap().len(), usize::from(previous == 7));
        assert_eq!(payload_key(key.file), Some(key));
    }
}

#[test]
fn selected_refusal_retains_exact_owner_and_arms_only_new_future_deadline() {
    reset();
    let key = insert_returned(1);
    let due = row(key.file).retry_after;
    set_now(due - 1);
    assert_eq!(retry_wake_due(due - 1), 0);
    assert_eq!(pump(NativeHandleCaller), 0);
    assert!(io_manager_mut().attempted.is_empty());
    assert_eq!(payload_key(key.file), Some(key));
    set_now(due);
    io_manager_mut().reject = Some(key.file);
    assert_eq!(retry_wake_due(due), 1);
    assert_eq!(pump(NativeHandleCaller), 0);
    let next = row(key.file).retry_after;
    assert!(next > due);
    assert_eq!(retry_deadline(), Some(next));
    assert_eq!(payload_key(key.file), Some(key));
    assert_eq!(row(key.file).blocked, Some(NtStatus::DEVICE_BUSY));
    assert_eq!(retry_wake_due(due), 0);
    assert_eq!(pump(NativeHandleCaller), 0);
    assert_eq!(io_manager_mut().attempted, [key]);
    io_manager_mut().reject = None;
    set_now(next);
    assert_eq!(retry_wake_due(next), 1);
    assert_eq!(pump(NativeHandleCaller), 1);
    assert_eq!(io_manager_mut().attempted, [key, key]);
    assert_eq!(retry_deadline(), None);
}
"#;
