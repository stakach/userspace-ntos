//! #810: the last live caller can park while its exact owned File row still needs
//! the root's first post-park redrive. That row must veto terminal quiescence.

use std::process::Command;

const SERVICE: &str =
    include_str!("../../../components/ntos-executive/src/service_sec_image.rs");
const FLOW: &str = include_str!("../../../components/ntos-executive/src/executor/flow.rs");
const TAIL: &str = include_str!("../../../components/ntos-executive/src/executor/syscall_tail.rs");
const MAIN: &str = include_str!("../../../components/ntos-executive/src/main.rs");

fn production_function(source: &'static str, signature: &str) -> &'static str {
    let start = source.find(signature).expect("production function");
    let open = start + source[start..].find('{').expect("function open");
    let mut depth = 0usize;
    for (offset, byte) in source.as_bytes()[open..].iter().enumerate() {
        match byte {
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 {
                    return &source[start..=open + offset];
                }
            }
            _ => {}
        }
    }
    panic!("unterminated production function");
}

#[test]
fn committed_owned_file_work_vetoes_terminal_quiescence_before_redrive() {
    let parked = production_function(FLOW, "pub(super) unsafe fn mark_wait_parked(");
    assert!(parked.contains("quiesce_if_all_live_parked("));
    let gate = production_function(FLOW, "pub(super) unsafe fn quiesce_if_all_live_parked(");
    assert!(gate.contains("defer_quiesce_for_root_continuations("));
    let crash = production_function(FLOW, "pub(super) unsafe fn park_and_log(");
    assert!(crash.contains("defer_quiesce_for_root_continuations("),
        "a crashed last process must not strand a retained keyed owner");
    let handoff = production_function(TAIL, "pub(super) unsafe fn syscall_tail(");
    let published = handoff.find("if let Some(published) = sc.published_file_io.take()")
        .expect("published File owner handoff");
    let branch = &handoff[published..];
    let park = branch.find("mark_wait_parked(").expect("published owner park");
    let redrive = branch.find("pending_file_io_redrive_all(").expect("owned File redrive");
    assert!(park < redrive,
        "the post-park redrive needs the retained owner to veto the gate first");

    let root = production_function(SERVICE, "fn defer_quiesce_for_root_continuations(site: &[u8])");
    assert!(root.contains("keyed_wait_reconciliation_outstanding()"));
    let keyed = production_function(MAIN, "fn keyed_wait_reconciliation_outstanding(");
    assert!(keyed.contains("KEYED_WAITERS") && keyed.contains("KEYED_RELEASE_WAITERS"));
    assert_eq!(keyed.matches(".has_retained()").count(), 2,
        "both complete retained-owner tables must veto quiescence independent of deadline");
    assert!(!keyed.contains("addr_of_mut!"));
    let fixture = FIXTURE.replace("/* PRODUCTION_GATE */", root)
        .replace("/* PRODUCTION_KEYED_GATE */", keyed);
    let directory = std::env::temp_dir().join(format!("nt-owned-file-quiesce-{}", std::process::id()));
    std::fs::create_dir_all(&directory).unwrap();
    let source = directory.join("fixture.rs");
    let binary = directory.join("fixture");
    std::fs::write(&source, fixture).unwrap();
    let compiled = Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .args(["--edition=2021", "--test", "-Awarnings"])
        .arg(&source).arg("-o").arg(&binary).output().unwrap();
    assert!(compiled.status.success(), "fixture compile:\n{}",
        String::from_utf8_lossy(&compiled.stderr));
    let run = Command::new(&binary).arg("--test-threads=1").output().unwrap();
    let _ = std::fs::remove_dir_all(&directory);
    assert!(run.status.success(), "production quiescence regression:\n{}{}",
        String::from_utf8_lossy(&run.stdout), String::from_utf8_lossy(&run.stderr));
}

const FIXTURE: &str = r#"
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

static OWNED: AtomicBool = AtomicBool::new(false);
static PARKED_TURN: AtomicBool = AtomicBool::new(false);
static QUEUED_TURN: AtomicBool = AtomicBool::new(false);
static ACTIVE_CALLBACK: AtomicBool = AtomicBool::new(false);
static INITIAL_REPLY: AtomicBool = AtomicBool::new(false);
static PRE_CAPACITY: AtomicBool = AtomicBool::new(false);
static NATIVE_ADMISSION: AtomicBool = AtomicBool::new(false);
mod writable_fs {
    pub fn system_wal_fold_retry_pending() -> bool {
        crate::PRE_CAPACITY.load(std::sync::atomic::Ordering::Relaxed)
            || crate::NATIVE_ADMISSION.load(std::sync::atomic::Ordering::Relaxed)
    }
}
static OWNED_FILE_QUIESCE_DEFER_TRACE: AtomicU64 = AtomicU64::new(0);
static INITIAL_REPLY_QUIESCE_DEFER_TRACE: AtomicUsize = AtomicUsize::new(0);

struct Turns { add_device_exclusive: bool, queued_callback_exclusive: bool }
fn parked_turn_snapshot() -> Turns {
    Turns { add_device_exclusive: PARKED_TURN.load(Ordering::Relaxed),
        queued_callback_exclusive: QUEUED_TURN.load(Ordering::Relaxed) }
}
mod exec_handler {
    pub mod initial_thread_creation {
        pub fn retained_initial_reply_pending() -> bool {
            crate::INITIAL_REPLY.load(std::sync::atomic::Ordering::Relaxed)
        }
    }
}
fn print_str(_: &[u8]) {}
fn defer_quiesce_for_active_user_callbacks(_: &[u8]) -> bool {
    ACTIVE_CALLBACK.load(Ordering::Relaxed)
}
struct KeyedTable { retained: AtomicBool }
impl KeyedTable {
    fn has_retained(&self) -> bool { self.retained.load(Ordering::Relaxed) }
}
static KEYED_WAITERS: KeyedTable = KeyedTable { retained: AtomicBool::new(false) };
static KEYED_RELEASE_WAITERS: KeyedTable = KeyedTable { retained: AtomicBool::new(false) };
/* PRODUCTION_KEYED_GATE */
fn pending_owned_file_work_outstanding() -> bool { OWNED.load(Ordering::Relaxed) }
static DEVICE_CONTROL: AtomicBool = AtomicBool::new(false);
fn pending_device_control_outstanding() -> bool { DEVICE_CONTROL.load(Ordering::Relaxed) }

/* PRODUCTION_GATE */

#[test]
fn only_exact_owned_work_or_an_existing_root_owner_defers() {
    assert!(!defer_quiesce_for_root_continuations(b"all-live-waiting"));
    OWNED.store(true, Ordering::Relaxed);
    assert!(defer_quiesce_for_root_continuations(b"all-live-waiting"),
        "committed OwnedModeInputCapture needs its first post-park redrive");
    OWNED.store(false, Ordering::Relaxed);
    assert!(!defer_quiesce_for_root_continuations(b"all-live-waiting"),
        "an unrelated external pending row is not a root-owned work claim");
    PARKED_TURN.store(true, Ordering::Relaxed);
    assert!(defer_quiesce_for_root_continuations(b"all-live-waiting"));
    PARKED_TURN.store(false, Ordering::Relaxed);
    QUEUED_TURN.store(true, Ordering::Relaxed);
    assert!(defer_quiesce_for_root_continuations(b"all-live-waiting"));
    QUEUED_TURN.store(false, Ordering::Relaxed);
    INITIAL_REPLY.store(true, Ordering::Relaxed);
    assert!(defer_quiesce_for_root_continuations(b"all-live-waiting"));
    INITIAL_REPLY.store(false, Ordering::Relaxed);
    ACTIVE_CALLBACK.store(true, Ordering::Relaxed);
    assert!(defer_quiesce_for_root_continuations(b"all-live-waiting"));
    ACTIVE_CALLBACK.store(false, Ordering::Relaxed);
    assert!(!defer_quiesce_for_root_continuations(b"all-live-waiting"));
}

#[test]
fn a_control_a_driver_still_owes_defers_until_it_completes() {
    DEVICE_CONTROL.store(true, Ordering::Relaxed);
    assert!(defer_quiesce_for_root_continuations(b"all-live-waiting"),
        "the driver's timer or interrupt ends this wait, not a process");
    DEVICE_CONTROL.store(false, Ordering::Relaxed);
    assert!(!defer_quiesce_for_root_continuations(b"all-live-waiting"));
}

#[test]
fn pending_fold_retry_vetoes_quiescence_until_its_owner_settles() {
    assert!(!defer_quiesce_for_root_continuations(b"all-live-waiting"));
    PRE_CAPACITY.store(true, Ordering::Relaxed);
    assert!(defer_quiesce_for_root_continuations(b"all-live-waiting"));
    NATIVE_ADMISSION.store(true, Ordering::Relaxed);
    PRE_CAPACITY.store(false, Ordering::Relaxed);
    assert!(defer_quiesce_for_root_continuations(b"all-live-waiting"));
    NATIVE_ADMISSION.store(false, Ordering::Relaxed);
    assert!(!defer_quiesce_for_root_continuations(b"all-live-waiting"));
}

#[test]
fn exact_keyed_owners_veto_wait_and_crash_quiescence_without_a_deadline() {
    for site in [b"all-live-waiting".as_slice(), b"all-live-parked".as_slice()] {
        assert!(!defer_quiesce_for_root_continuations(site));
        KEYED_WAITERS.retained.store(true, Ordering::Relaxed);
        assert!(defer_quiesce_for_root_continuations(site));
        KEYED_RELEASE_WAITERS.retained.store(true, Ordering::Relaxed);
        KEYED_WAITERS.retained.store(false, Ordering::Relaxed);
        assert!(defer_quiesce_for_root_continuations(site));
        KEYED_RELEASE_WAITERS.retained.store(false, Ordering::Relaxed);
        assert!(!defer_quiesce_for_root_continuations(site));
    }
}
"#;
