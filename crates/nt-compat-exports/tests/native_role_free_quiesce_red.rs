//! #706: a terminal worker cannot stop the loop before the ordinary parked census.
//! Compile the actual unserviced-listener branch with a fallible owner snapshot.

use std::process::Command;

const TAIL: &str = include_str!("../../../components/ntos-executive/src/executor/syscall_tail.rs");
const SERVICE: &str = include_str!("../../../components/ntos-executive/src/service_sec_image.rs");

fn production_slice(source: &str, anchor: &str) -> String {
    let start = source.find(anchor).expect("production function or branch");
    let open = start + source[start..].find('{').expect("native body");
    let mut depth = 0;
    for (offset, byte) in source.as_bytes()[open..].iter().enumerate() {
        match byte {
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 {
                    return source[start..=open + offset].to_owned();
                }
            }
            _ => {}
        }
    }
    panic!("unterminated production listener branch");
}

#[test]
fn worker_containment_uses_the_ordinary_owner_census() {
    let census_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../nt-hosted-runtime/src/hosted_thread_parked_census.rs");
    let mut fixture = format!(
        "#[path = {:?}] mod census;\n",
        census_path.to_str().expect("UTF-8 census path")
    );
    fixture.push_str(
        r#"
use std::ops::ControlFlow;
use std::sync::atomic::{AtomicU64, Ordering};
use census::{hosted_thread_parked_census, HostedThreadParkState as State};

static WINLOGON_MAIN_EVENT_WAIT_PARKED: AtomicU64 = AtomicU64::new(0);
static LSA_SERVER_WALL_SSN: AtomicU64 = AtomicU64::new(0);
static DROP_COUNT: AtomicU64 = AtomicU64::new(0);
static MARK_COUNT: AtomicU64 = AtomicU64::new(0);
static RECV_COUNT: AtomicU64 = AtomicU64::new(0);
static LOCAL_REPLY: AtomicU64 = AtomicU64::new(1);

const ROOT_ADD_DEVICE: u64 = 1;
const ROOT_QUEUED_CALLBACK: u64 = 2;
const ROOT_OWNED_FILE: u64 = 4;
const ROOT_INITIAL_REPLY: u64 = 8;
const ROOT_ACTIVE_CALLBACK: u64 = 16;
const ROOT_KEYED: u64 = 32;
const ROOT_PRE_CAPACITY_FOLD: u64 = 64;
const ROOT_NATIVE_FOLD_ADMISSION: u64 = 128;
static ROOT_OWNERS: AtomicU64 = AtomicU64::new(0);
static OWNED_FILE_QUIESCE_DEFER_TRACE: AtomicU64 = AtomicU64::new(0);
static INITIAL_REPLY_QUIESCE_DEFER_TRACE: AtomicU64 = AtomicU64::new(0);

struct Turns { add_device_exclusive: bool, queued_callback_exclusive: bool }
fn parked_turn_snapshot() -> Turns {
    let mask = ROOT_OWNERS.load(Ordering::Relaxed);
    Turns { add_device_exclusive: mask & ROOT_ADD_DEVICE != 0,
        queued_callback_exclusive: mask & ROOT_QUEUED_CALLBACK != 0 }
}
fn pending_owned_file_work_outstanding() -> bool {
    ROOT_OWNERS.load(Ordering::Relaxed) & ROOT_OWNED_FILE != 0
}
mod exec_handler { pub mod initial_thread_creation {
    pub fn retained_initial_reply_pending() -> bool {
        crate::ROOT_OWNERS.load(std::sync::atomic::Ordering::Relaxed) & crate::ROOT_INITIAL_REPLY != 0
    }
} }
fn defer_quiesce_for_active_user_callbacks(_: &[u8]) -> bool {
    ROOT_OWNERS.load(Ordering::Relaxed) & ROOT_ACTIVE_CALLBACK != 0
}
mod writable_fs {
    pub fn system_wal_fold_retry_pending() -> bool {
        crate::ROOT_OWNERS.load(std::sync::atomic::Ordering::Relaxed)
            & (crate::ROOT_PRE_CAPACITY_FOLD | crate::ROOT_NATIVE_FOLD_ADMISSION) != 0
    }
}
fn keyed_wait_reconciliation_outstanding() -> bool {
    ROOT_OWNERS.load(Ordering::Relaxed) & ROOT_KEYED != 0
}

/* NATIVE_ROOT_GATE */

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Turn { Exit, Next }
struct Exit { stop: u64, faults: u64, first: u64, ntfaults: u64, reason: &'static [u8] }
impl Exit { fn record(&mut self, reason: &'static [u8]) { self.reason = reason; } }
#[derive(Default)]
struct Proc { faults: u64, first: u64, ntfaults: u64 }
#[derive(Default)]
struct Message { badge: u64, mi: u64, m0: u64, m1: u64, m2: u64, m3: u64 }
#[derive(Default)]
struct Parks { crash_parked: u64, wait_parked: u64 }
struct LoopState { msg: Message, exit: Exit, parks: Parks, ingress: () }
struct ExecNtHandler { states: Vec<State>, overflow: bool }
impl ExecNtHandler {
    fn hosted_thread_lpc_client_process(&self, _badge: u64) -> u64 { 0 }
}
struct Local { reply_main_slot: &'static AtomicU64 }
fn local() -> Local { Local { reply_main_slot: &LOCAL_REPLY } }
fn print_str(_text: &[u8]) {}
fn print_u64(_value: u64) {}
fn drop_current_hosted_reply() -> bool {
    DROP_COUNT.fetch_add(1, Ordering::Relaxed);
    true
}
fn mark_wait_parked(
    _parks: &mut Parks, handler: &mut ExecNtHandler, exit: &mut Exit,
    _badge: u64, _pi: usize, ip: u64,
) -> ControlFlow<Turn> {
    MARK_COUNT.fetch_add(1, Ordering::Relaxed);
    let snapshot = hosted_thread_parked_census(handler.states.iter().copied(), handler.overflow);
    if snapshot.live && snapshot.all_parked
        && !defer_quiesce_for_root_continuations(b"all-live-waiting")
    {
        exit.stop = ip;
        exit.record(b"wait-all-live-parked");
        ControlFlow::Break(Turn::Exit)
    } else {
        ControlFlow::Continue(())
    }
}
fn finalize_service_loop_state(_handler: &mut ExecNtHandler) -> bool { true }
fn receive(
    _ingress: &mut (), _handler: &mut ExecNtHandler, _exit: &mut Exit,
    _fault_ep: u64, _reply: impl FnOnce() -> u64,
) -> ControlFlow<Turn, (u64, u64, u64, u64, u64, u64)> {
    RECV_COUNT.fetch_add(1, Ordering::Relaxed);
    ControlFlow::Continue((3, 0, 0, 0, 0, 0))
}

fn production_listener_turn(handler: &mut ExecNtHandler) -> (Turn, &'static [u8]) {
    let mut lp = LoopState {
        msg: Message { badge: 3, m0: 190, ..Message::default() },
        exit: Exit { stop: 0, faults: 0, first: 0, ntfaults: 0, reason: b"" },
        parks: Parks::default(), ingress: (),
    };
    let mut procs = [Proc::default()];
    let mut pfilled = [0u64];
    let filled_pages = &0u64;
    let pi = 0usize;
    let fault_ep = 0u64;
    let is_svc_listener = false;
    let is_scm_worker = false;
    let is_lsass_listener = false;
    let is_lsass_listener2 = false;
    let is_lsass_listener3 = false;
    let is_lsa_worker = false;
    let is_lsa_auth_server = false;
    let is_wl_worker = true;
    let mut nt_handler = handler;
    let turn = (|| -> ControlFlow<Turn> {
"#,
    );
    fixture.push_str(&production_slice(TAIL, "if is_svc_listener\n"));
    fixture.push_str(
        r#"
        ControlFlow::Continue(())
    })();
    let turn = match turn { ControlFlow::Break(turn) => turn, ControlFlow::Continue(()) => Turn::Next };
    (turn, lp.exit.reason)
}

fn scenario(states: Vec<State>, overflow: bool, root_owners: u64,
    expected: Turn, reason: &'static [u8]) {
    DROP_COUNT.store(0, Ordering::Relaxed);
    MARK_COUNT.store(0, Ordering::Relaxed);
    RECV_COUNT.store(0, Ordering::Relaxed);
    WINLOGON_MAIN_EVENT_WAIT_PARKED.store(1, Ordering::Relaxed);
    ROOT_OWNERS.store(root_owners, Ordering::Relaxed);
    let mut handler = ExecNtHandler { states, overflow };
    let (turn, actual_reason) = production_listener_turn(&mut handler);
    assert_eq!(turn, expected, "role flag cannot bypass the owner census");
    assert_eq!(actual_reason, reason, "only the ordinary gate may stop the loop");
    assert_eq!(DROP_COUNT.load(Ordering::Relaxed), 1, "contain the current Call once");
    assert_eq!(MARK_COUNT.load(Ordering::Relaxed), 1, "always consult the ordinary gate");
    assert_eq!(RECV_COUNT.load(Ordering::Relaxed), u64::from(expected == Turn::Next));
}

#[test]
fn worker_role_flag_cannot_hide_a_runnable_or_unknown_sibling() {
    scenario(vec![State::Waiting { parked: true }, State::ReadyOrRunning], false,
        0, Turn::Next, b"");
    scenario(vec![State::Waiting { parked: true }, State::Unknown], false,
        0, Turn::Next, b"");
    scenario(vec![State::Waiting { parked: true }], true,
        0, Turn::Next, b"");
}

#[test]
fn only_the_ordinary_gate_may_stop_an_all_parked_owner() {
    scenario(vec![State::Waiting { parked: true }, State::Inactive], false,
        0, Turn::Exit, b"wait-all-live-parked");
    for owner in [ROOT_ADD_DEVICE, ROOT_QUEUED_CALLBACK, ROOT_OWNED_FILE, ROOT_INITIAL_REPLY, ROOT_ACTIVE_CALLBACK, ROOT_KEYED, ROOT_PRE_CAPACITY_FOLD, ROOT_NATIVE_FOLD_ADMISSION] {
        scenario(vec![State::Waiting { parked: true }, State::Inactive], false,
            owner, Turn::Next, b"");
    }
}
"#,
    );

    let directory = std::env::temp_dir().join(format!(
        "nt-role-free-quiesce-red-{}",
        std::process::id()
    ));
    std::fs::create_dir_all(&directory).unwrap();
    struct Remove(std::path::PathBuf);
    impl Drop for Remove {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    let _remove = Remove(directory.clone());
    let input = directory.join("fixture.rs");
    let binary = directory.join("fixture-tests");
    let fixture = fixture.replace("/* NATIVE_ROOT_GATE */", &production_slice(
        SERVICE, "fn defer_quiesce_for_root_continuations(site: &[u8])"));
    std::fs::write(&input, fixture).unwrap();
    let compiled = Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .args(["--edition=2021", "--test", "-Awarnings"])
        .arg(&input)
        .arg("-o")
        .arg(&binary)
        .output()
        .unwrap();
    assert!(
        compiled.status.success(),
        "listener fixture compile:\n{}",
        String::from_utf8_lossy(&compiled.stderr)
    );
    let run = Command::new(&binary).arg("--test-threads=1").output().unwrap();
    assert!(
        run.status.success(),
        "listener shortcut RED:\n{}{}",
        String::from_utf8_lossy(&run.stdout),
        String::from_utf8_lossy(&run.stderr)
    );
}
