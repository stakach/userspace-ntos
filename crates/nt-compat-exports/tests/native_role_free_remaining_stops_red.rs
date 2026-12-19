//! #706: containing a SAS frontier or a terminal worker fault must not stop the
//! service loop on a process role. Execute the two native branches against the
//! ordinary per-thread parked census before changing their exit policy.

use std::process::Command;

const SYSCALL_TAIL: &str =
    include_str!("../../../components/ntos-executive/src/executor/syscall_tail.rs");
const VM_FAULT: &str = include_str!("../../../components/ntos-executive/src/executor/vm_fault.rs");
const SERVICE: &str = include_str!("../../../components/ntos-executive/src/service_sec_image.rs");

fn branch(source: &str, anchor: &str) -> String {
    let start = source.find(anchor).unwrap_or_else(|| panic!("missing native {anchor}"));
    let open = start + source[start..].find('{').expect("branch body");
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
    panic!("unterminated native {anchor}");
}

struct FixtureDirectory(std::path::PathBuf);
impl Drop for FixtureDirectory {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn sas_and_fault_containment_use_the_ordinary_parked_gate() {
    let census = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../nt-hosted-runtime/src/hosted_thread_parked_census.rs");
    let mut fixture = format!(
        "#[path = {:?}] mod census;\n",
        census.to_str().expect("UTF-8 census path")
    );
    fixture.push_str(SUPPORT);
    fixture.push_str(&branch(SERVICE, "fn defer_quiesce_for_root_continuations(site: &[u8])"));
    fixture.push('\n');
    fixture.push_str(SAS_FUNCTION_START);
    fixture.push_str(&branch(SYSCALL_TAIL, "if sc.wl_milestone_park {"));
    fixture.push_str(FUNCTION_END);
    fixture.push_str(FAULT_FUNCTION_START);
    fixture.push_str(&branch(VM_FAULT, "if is_svc_listener\n"));
    fixture.push_str(FUNCTION_END);
    fixture.push_str(CASES);

    let directory = FixtureDirectory(std::env::temp_dir().join(format!(
        "nt-role-free-remaining-red-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos(),
    )));
    std::fs::create_dir(&directory.0).unwrap();
    let input = directory.0.join("fixture.rs");
    let binary = directory.0.join("fixture-tests");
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
        "native role-stop fixture compile:\n{}",
        String::from_utf8_lossy(&compiled.stderr)
    );
    let run = Command::new(&binary).arg("--test-threads=1").output().unwrap();
    assert!(
        run.status.success(),
        "native role-stop RED:\n{}{}",
        String::from_utf8_lossy(&run.stdout),
        String::from_utf8_lossy(&run.stderr)
    );
}

const SUPPORT: &str = r#"
use std::ops::ControlFlow;
use std::sync::atomic::{AtomicU64, Ordering};
use census::{hosted_thread_parked_census, HostedThreadParkState as State};

static WINLOGON_KEY_OPENED: AtomicU64 = AtomicU64::new(1);
static LSA_RPC_SERVER_ACTIVE_SIGNALLED: AtomicU64 = AtomicU64::new(1);
static WINLOGON_MAIN_EVENT_WAIT_PARKED: AtomicU64 = AtomicU64::new(1);
static LOCAL_REPLY: AtomicU64 = AtomicU64::new(1);
static DROP_COUNT: AtomicU64 = AtomicU64::new(0);
static MARK_COUNT: AtomicU64 = AtomicU64::new(0);
static RECV_COUNT: AtomicU64 = AtomicU64::new(0);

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
struct Outcome { wl_milestone_park: bool }
struct Local { reply_main_slot: &'static AtomicU64 }
fn local() -> Local { Local { reply_main_slot: &LOCAL_REPLY } }
fn print_str(_text: &[u8]) {}
fn print_hex(_value: u32) {}
fn drop_current_hosted_reply() -> bool {
    DROP_COUNT.fetch_add(1, Ordering::Relaxed);
    true
}
fn owner_bit_for_badge(_handler: &ExecNtHandler, _badge: u64) -> u64 { 1 }
fn service_watchdog_record_crash_parked(_mask: u64) {}
fn userinit_shell_frontier_pending(_handler: &ExecNtHandler, _crash: u64, _wait: u64) -> bool { false }
fn interactive_shell_chrome_frontier_pending(_handler: &ExecNtHandler, _crash: u64, _wait: u64) -> bool { false }
fn pre_user_shell_frontier_pending(_handler: &ExecNtHandler, _crash: u64, _wait: u64, _reason: &[u8]) -> bool { false }
fn mark_wait_parked(
    parks: &mut Parks, handler: &mut ExecNtHandler, exit: &mut Exit,
    _badge: u64, _pi: usize, ip: u64,
) -> ControlFlow<Turn> {
    MARK_COUNT.fetch_add(1, Ordering::Relaxed);
    let census = hosted_thread_parked_census(handler.states.iter().copied(), handler.overflow);
    if census.live && census.all_parked && parks.crash_parked == 0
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
"#;

const SAS_FUNCTION_START: &str = r#"
fn production_sas_turn(handler: &mut ExecNtHandler) -> (Turn, &'static [u8], u64) {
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
    let sc = Outcome { wl_milestone_park: true };
    let mut nt_handler = handler;
    let turn = (|| -> ControlFlow<Turn> {
"#;

const FAULT_FUNCTION_START: &str = r#"
fn production_fault_turn(handler: &mut ExecNtHandler) -> (Turn, &'static [u8], u64) {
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
    let addr = 0xdead_u64;
    let is_svc_listener = false;
    let is_scm_worker = false;
    let is_lsass_listener = false;
    let is_lsass_listener2 = false;
    let is_lsass_listener3 = false;
    let is_lsa_worker = false;
    let is_wl_worker = true;
    let mut nt_handler = handler;
    let turn = (|| -> ControlFlow<Turn> {
"#;

const FUNCTION_END: &str = r#"
        ControlFlow::Continue(())
    })();
    let turn = match turn { ControlFlow::Break(turn) => turn, ControlFlow::Continue(()) => Turn::Next };
    (turn, lp.exit.reason, lp.parks.crash_parked)
}
"#;

const CASES: &str = r#"
type Branch = fn(&mut ExecNtHandler) -> (Turn, &'static [u8], u64);
fn scenario(branch: Branch, states: Vec<State>, overflow: bool, root_owners: u64,
    expected: Turn, reason: &'static [u8]) {
    DROP_COUNT.store(0, Ordering::Relaxed);
    MARK_COUNT.store(0, Ordering::Relaxed);
    RECV_COUNT.store(0, Ordering::Relaxed);
    ROOT_OWNERS.store(root_owners, Ordering::Relaxed);
    let mut handler = ExecNtHandler { states, overflow };
    let (turn, actual_reason, crash_mask) = branch(&mut handler);
    assert_eq!(turn, expected, "role milestone cannot bypass the owner census");
    assert_eq!(actual_reason, reason, "only the ordinary gate may stop the loop");
    assert_eq!(crash_mask, 0, "a contained thread cannot claim its runnable siblings parked");
    assert_eq!(DROP_COUNT.load(Ordering::Relaxed), 1, "retire this Call exactly once");
    assert_eq!(MARK_COUNT.load(Ordering::Relaxed), 1, "consult the ordinary gate");
    assert_eq!(RECV_COUNT.load(Ordering::Relaxed), u64::from(expected == Turn::Next));
}

fn runnable_siblings(branch: Branch) {
    scenario(branch, vec![State::Waiting { parked: true }, State::ReadyOrRunning],
        false, 0, Turn::Next, b"");
    scenario(branch, vec![State::Waiting { parked: true }, State::Unknown],
        false, 0, Turn::Next, b"");
    scenario(branch, vec![State::Waiting { parked: true }],
        true, 0, Turn::Next, b"");
}

#[test]
fn sas_role_stop_does_not_hide_runnable_siblings() { runnable_siblings(production_sas_turn); }
#[test]
fn fault_role_stop_does_not_hide_runnable_siblings() { runnable_siblings(production_fault_turn); }

fn all_parked(branch: Branch) {
    scenario(branch, vec![State::Waiting { parked: true }, State::Inactive],
        false, 0, Turn::Exit, b"wait-all-live-parked");
    for owner in [ROOT_ADD_DEVICE, ROOT_QUEUED_CALLBACK, ROOT_OWNED_FILE, ROOT_INITIAL_REPLY, ROOT_ACTIVE_CALLBACK, ROOT_KEYED, ROOT_PRE_CAPACITY_FOLD, ROOT_NATIVE_FOLD_ADMISSION] {
        scenario(branch, vec![State::Waiting { parked: true }, State::Inactive],
            false, owner, Turn::Next, b"");
    }
}
#[test]
fn sas_only_the_ordinary_gate_can_stop_an_all_parked_owner() { all_parked(production_sas_turn); }
#[test]
fn fault_only_the_ordinary_gate_can_stop_an_all_parked_owner() { all_parked(production_fault_turn); }
"#;
