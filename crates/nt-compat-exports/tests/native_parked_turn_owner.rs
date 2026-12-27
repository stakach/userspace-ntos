//! #382 item B: pin the root's parked AddDevice and queued-callback turn behaviour.
//!
//! Compile the production turn bodies (receive preparation, release, settlement, the wake
//! record and the exclusive fences) against stubs for the timer and the queue owner, and
//! drive them through a thin harness. The cases describe what other code observes: which
//! fence is up, which timer is programmed, which wake polls, and when each is cleared. The consolidation of
//! this state into one owner must leave every case passing unchanged.

use std::process::Command;

const INGRESS: &str = include_str!("../../../components/ntos-executive/src/executive_ingress.rs");
const SERVICE: &str = include_str!("../../../components/ntos-executive/src/service_sec_image.rs");
const LOCAL: &str = include_str!("../../../components/ntos-executive/src/executor/local.rs");
const PARKED: &str =
    include_str!("../../../components/ntos-executive/src/executor/parked_turns.rs");
const RECEIVE_ARM: &str =
    include_str!("../../../components/ntos-executive/src/executor/receive_arm.rs");
const WAKE: &str = include_str!("../../nt-driver-start/src/parked_turn_wake.rs");
const RETRY_WAKE: &str = include_str!("../../nt-time/src/deferred_work.rs");
const CALL: &str = include_str!("../../nt-driver-start/src/parked_turn_call.rs");
const ADMISSION: &str = include_str!("../../nt-driver-start/src/start_device_admission.rs");

/// One item with its attributes and doc comments, by brace matching from its declaration.
fn item(source: &str, declaration: &str) -> String {
    let found = source.match_indices(declaration)
        .filter(|(at, _)| *at == 0 || source.as_bytes()[at - 1] == b'\n')
        .map(|(at, _)| at)
        .collect::<Vec<_>>();
    assert_eq!(found.len(), 1, "one top-level `{declaration}`");
    let declared = found[0];
    let mut start = declared;
    while let Some(previous) = source[..start.saturating_sub(1)].rfind('\n').map(|at| at + 1)
        .or((start > 0).then_some(0))
    {
        let line = source[previous..start].trim_start();
        if !(line.starts_with("#[") || line.starts_with("///")) { break; }
        start = previous;
    }
    let body = declared + source[declared..].find(['{', ';']).expect("item body");
    let visible = |text: &str| text.replace("pub(super) ", "pub(crate) ");
    if source.as_bytes()[body] == b';' {
        return visible(&source[start..=body]);
    }
    let mut depth = 0usize;
    for (offset, byte) in source.as_bytes()[body..].iter().enumerate() {
        match byte {
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 { return visible(&source[start..=body + offset]); }
            }
            _ => {}
        }
    }
    panic!("unterminated `{declaration}`");
}

/// A model source file as a submodule: inner docs and its host unit tests dropped.
fn model_module(name: &str, source: &str) -> String {
    let mut text = String::new();
    let mut skip = false;
    for line in source.lines() {
        if line.starts_with("//!") { continue; }
        if line == "#[cfg(test)]" { skip = true; continue; }
        if skip { skip = !line.ends_with(';'); continue; }
        text.push_str(line);
        text.push('\n');
    }
    format!("pub mod {name} {{\n{text}\n}}\npub use {name}::*;\n")
}

const SERVICE_ITEMS: &[&str] = &[
    "enum RootAddDeviceOwner",
    "enum ConnectPumpSettlement",
    "enum FilePumpTurn",
    "static QUEUED_SETTLEMENT_BUDGETS_SPENT",
    "static QUEUED_SETTLEMENT_WORK_LEFT",
    "fn queued_settlement_ready(",
    "unsafe fn settle_queued_callbacks(",
    "fn note_settlement_work_left(",
    "pub(crate) unsafe fn root_work_ready_now(",
    "pub(crate) struct ParkedRootQueuedCallbackPermit",
    "impl ParkedRootQueuedCallbackPermit",
];

/// A whole hoisted loop file at the fixture's crate root: its imports and inner docs dropped.
fn hoisted(source: &str) -> String {
    source.lines()
        .filter(|line| !line.starts_with("use ") && !line.starts_with("//!"))
        .map(|line| line.replace("pub(super) ", "pub(crate) ") + "\n")
        .collect()
}

/// The only part that names the owner's spelling: everything the cases call goes through here.
const HARNESS: &str = r#"
static QUEUED_ROOT_RECEIVE_ARM_TRACED: AtomicU64 = AtomicU64::new(0);
struct ExecutorLocal { parked_turns: &'static ParkedTurnSignals }
static ROOT_PARKED_TURN_SIGNALS: ParkedTurnSignals = ParkedTurnSignals::new();
static ROOT_LOCAL: ExecutorLocal = ExecutorLocal { parked_turns: &ROOT_PARKED_TURN_SIGNALS };
fn root_parked_turn_signals() -> &'static ParkedTurnSignals { &ROOT_PARKED_TURN_SIGNALS }
/// Root runs the harness, so it holds the witness.
struct RootSchedulingWitness;
fn root_scheduling_witness() -> Option<RootSchedulingWitness> { Some(RootSchedulingWitness) }
fn root_publisher() -> ParkedTurnPublisher { ParkedTurnPublisher::for_root(&RootSchedulingWitness) }
fn local() -> &'static ExecutorLocal { &ROOT_LOCAL }

type Parked = ParkedTurns;
fn parked() -> Parked { ParkedTurns::new(root_publisher()) }
fn reset_signals() {
    let signals = &local().parked_turns;
    signals.add_device_exclusive.store(false, Ordering::Release);
    signals.queued_callback_exclusive.store(false, Ordering::Release);
    signals.add_device_owner_drive.store(false, Ordering::Release);
    signals.start_deferred.store(false, Ordering::Release);
}
fn install_add(p: &mut Parked, owner: RootAddDeviceOwner) { p.install_add_device(owner) }
fn add_owner(p: &Parked) -> Option<RootAddDeviceOwner> { p.add_device() }
unsafe fn park(p: &mut Parked) { p.observe_park() }
fn budget_left(p: &mut Parked) { p.note_budget_remaining() }
/// The root's receive decision with the ready-now facts the test set.
unsafe fn blocks(p: &mut Parked) -> bool { p.receive_blocks(*READY.lock().unwrap()) }
/// The root's receive decision with the production ready-now predicate (#700).
unsafe fn blocks_now(p: &mut Parked) -> bool {
    let ready = root_work_ready_now(&ExecNtHandler, p);
    p.receive_blocks(ready)
}
unsafe fn prepare_add(p: &mut Parked) -> bool { prepare_parked_add_device_receive(p, &ExecNtHandler) }
unsafe fn release_add(p: &mut Parked, owner: RootAddDeviceOwner) -> Result<(), &'static [u8]> {
    release_root_add_device_turn(p, owner)
}
fn queued_owners(p: &Parked) -> Vec<driver_launch::QueuedCallbackSelector> {
    p.queued_callbacks().to_vec()
}
unsafe fn can_park_queued(p: &Parked) -> bool { queued_callback_turn_can_park(p) }
unsafe fn prepare_queued(p: &mut Parked) -> bool {
    prepare_parked_queued_callback_receive(p, &ExecNtHandler)
}
unsafe fn prepare_retained(p: &mut Parked) -> bool {
    prepare_parked_retained_receive(p, &ExecNtHandler)
}
unsafe fn ensure_queued(p: &mut Parked, permit: &ParkedRootQueuedCallbackPermit) -> bool {
    ensure_queued_callback_root_turn(p, permit)
}
unsafe fn settle_queued(p: &mut Parked) -> bool { settle_parked_queued_callback_turn(p) }
unsafe fn refresh_after_notification(
    p: &mut Parked, expected: driver_launch::QueuedCallbackSelector,
) -> Option<ParkedRootQueuedCallbackPermit> {
    p.refresh_queued_callback_after_notification(expected)
}
/// What code outside the root loop reads: (AddDevice fence, queued fence).
fn observed() -> (bool, bool) {
    let snapshot = parked_turn_snapshot();
    (snapshot.add_device_exclusive, snapshot.queued_callback_exclusive)
}
/// One batch drive; `turn_owner` only for the flat-root AddDevice phase's drive.
fn batch_drive(turn_owner: bool) -> StartAdmissionDrive { StartAdmissionDrive::enter(&RootSchedulingWitness, turn_owner) }
/// What an unentered StartDevice reached in the current batch drive gets.
fn start_dispatched() -> bool {
    start_device_admission(&RootSchedulingWitness) == nt_driver_start::StartDeviceAdmission::Admit
}
fn deferred_start_wake() -> bool { take_deferred_start_wake(&parked()) }
"#;

#[test]
fn parked_turn_fences_deadlines_and_settlement_are_pinned() {
    let mut fixture = String::from(STUBS);
    // The exact wake publication counter is private in the current crate. Give this
    // fixture a read-only accessor while compiling the real retained wake policy.
    let retry_wake = RETRY_WAKE.split_once("\n#[cfg(test)]").unwrap().0;
    fixture.push_str(&model_module("retry_wake", &format!(
        "{retry_wake}\nimpl CoalescedRetryWake {{\n \
         pub fn publication_for_fixture(&self) -> u64 {{ self.publication.load(Ordering::Acquire) }}\n}}"
    )));
    fixture.push_str(&model_module("start_device_admission_model", ADMISSION));
    fixture.push_str(&STUBS_DRIVER_START.replace(
        "WAKE_MODEL",
        &(model_module("wake", WAKE) + &model_module("call", CALL)),
    ));
    for declaration in SERVICE_ITEMS {
        fixture.push_str(&item(SERVICE, declaration));
        fixture.push('\n');
    }
    for declaration in [
        "pub(crate) struct ParkedTurnSignals",
        "impl ParkedTurnSignals",
        "pub(crate) struct ParkedTurnPublisher",
        "impl ParkedTurnPublisher",
    ] {
        fixture.push_str(&item(LOCAL, declaration));
        fixture.push('\n');
    }
    fixture.push_str("pub mod executive_ingress {\n");
    fixture.push_str(&item(INGRESS, "pub(crate) enum ReceiveScope"));
    fixture.push_str("\n}\n");
    fixture.push_str(&hoisted(PARKED));
    fixture.push_str(&hoisted(RECEIVE_ARM));
    fixture.push_str(HARNESS);
    fixture.push_str(CASES);
    let directory = std::env::temp_dir().join(format!(
        "nt-parked-turn-owner-{}-{}",
        std::process::id(),
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)
            .unwrap().as_nanos(),
    ));
    std::fs::create_dir(&directory).unwrap();
    struct Remove(std::path::PathBuf);
    impl Drop for Remove {
        fn drop(&mut self) { let _ = std::fs::remove_dir_all(&self.0); }
    }
    let _remove = Remove(directory.clone());
    let input = directory.join("fixture.rs");
    let binary = directory.join("fixture-tests");
    std::fs::write(&input, fixture).unwrap();
    let compiled = Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .args(["--edition=2021", "--test", "-Awarnings"])
        .arg(&input).arg("-o").arg(&binary).output().unwrap();
    assert!(compiled.status.success(), "native parked-turn fixture compile:\n{}",
        String::from_utf8_lossy(&compiled.stderr));
    let run = Command::new(&binary).arg("--test-threads=1").output().unwrap();
    let stdout = String::from_utf8_lossy(&run.stdout);
    assert!(run.status.success(), "native parked-turn regression:\n{}{}",
        stdout, String::from_utf8_lossy(&run.stderr));
    assert!(stdout.contains("test result: ok. 29 passed"), "every case ran:\n{stdout}");
}

const STUBS_DRIVER_START: &str = r#"
pub mod nt_driver_start {
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub struct PendingOperationReservation(pub u64);
    pub use crate::start_device_admission_model::{start_device_admission, StartDeviceAdmission};
    WAKE_MODEL
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub enum ParkedAddDeviceDisposition { RunChild, AwaitOwnWake }
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub enum RootAddDeviceStop { ParentRetained, Settle, Notification }
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub enum RootAddDeviceStopAction { FailDevnode, Terminal }
    pub const fn root_add_device_stop_action(stop: RootAddDeviceStop) -> RootAddDeviceStopAction {
        match stop {
            RootAddDeviceStop::ParentRetained => RootAddDeviceStopAction::FailDevnode,
            _ => RootAddDeviceStopAction::Terminal,
        }
    }
}

"#;

const STUBS: &str = r#"
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

static TEST_LOCK: Mutex<()> = Mutex::new(());
static LOG: Mutex<Vec<String>> = Mutex::new(Vec::new());
fn log(event: impl Into<String>) { LOG.lock().unwrap().push(event.into()); }
fn take_log() -> Vec<String> { core::mem::take(&mut *LOG.lock().unwrap()) }
// Timer assertions compare effects. Receive-arm receipts are observation only.
fn take_effect_log() -> Vec<String> {
    take_log().into_iter().filter(|entry| !entry.starts_with("print:")).collect()
}

static NOW: AtomicU64 = AtomicU64::new(0);
fn monotonic_time_100ns() -> u64 { NOW.load(Ordering::Relaxed) }
static DELAY_TIMER_TICKS_PENDING: AtomicU64 = AtomicU64::new(0);
static PUMP_TIMER_TICKS_DRAINED: AtomicU64 = AtomicU64::new(0);
/// The inputs of a CONNECT pump's empty child decision, as `local_child_inputs` reads them.
static LOCAL_CHILD: Mutex<nt_driver_start::LocalChildInputs> = Mutex::new(
    nt_driver_start::LocalChildInputs {
        ready: 0, nested_parked: 0, admission: 0, execution_busy: false, fresh_dispatch_busy: false,
    });
unsafe fn local_child_inputs() -> nt_driver_start::LocalChildInputs { *LOCAL_CHILD.lock().unwrap() }
/// The settlement owner `held_settlement_owner` reports: one that holds a physical parent and
/// its Reply with no turn parked on it (#382 S2).
static HELD: Mutex<Option<nt_driver_start::ParkedTurn>> = Mutex::new(None);
unsafe fn held_settlement_owner() -> Option<nt_driver_start::ParkedTurn> { *HELD.lock().unwrap() }
/// What `root_work_ready_now` would report (#656).
static READY: Mutex<nt_driver_start::ReadyNow> = Mutex::new(nt_driver_start::ReadyNow::NONE);
pub mod kernel_provider_activation {
    pub fn process_exit_retry_ready_identity() -> Option<u64> { None }
}
/// The root's handler: the parked receive reads its owners only through the registry stub.
struct ExecNtHandler;
pub mod timer_deadline {
    pub fn arm_queued_work_receive_poll(_: u64) { super::log("queued-work-poll"); }
}
struct Rearm;
impl Rearm { fn deadline_programmed(self) -> bool { true } }
unsafe fn delay_timer_rearm(_: &ExecNtHandler) -> Rearm { log("rearm"); Rearm }
/// The root-polled owners the registry holds, as `root_polled_owners` would report them:
/// (next deadline, timer source).
static OWNERS: Mutex<Vec<(Option<u64>, u64)>> = Mutex::new(Vec::new());
const DELAY_TIMER_SOURCE_PROVIDER_DIRECTORY: u64 = 24;
const DELAY_TIMER_SOURCE_NATIVE_DIRECTORY_OPEN: u64 = 42;
const DELAY_TIMER_SOURCE_MOUNTED_NATIVE_BLOCK: u64 = 25;
const DELAY_TIMER_SOURCE_SYSTEM_WAL_BATCH: u64 = 71;
const DELAY_TIMER_SOURCE_HOSTED_ZW_WAIT: u64 = 74;
const DELAY_TIMER_SOURCE_HOSTED_FILE_ENTRY_ZW_WAIT: u64 = 75;
static BATCH_WAKE: retry_wake::CoalescedRetryWake = retry_wake::CoalescedRetryWake::new();
static BATCH_AVAILABLE: AtomicBool = AtomicBool::new(false);
pub mod nt_time {
    #[derive(Clone, Copy)]
    pub struct TimeSnapshot { pub monotonic_100ns: u64 }
}
pub mod nt_delay_execution { pub use crate::nt_time::TimeSnapshot; }
struct TimerShot;
impl TimerShot {
    fn is_armed(&self) -> bool { false }
    fn physical_wake_100ns(&self) -> u64 { 0 }
}
static LAST_REARM_AUTHORITY: TimerShot = TimerShot;
static LAST_REARM_SOURCE: AtomicU64 = AtomicU64::new(0);
static TIMER_SHOTS_PROGRAMMED: AtomicU64 = AtomicU64::new(0);
static TIMER_SHOTS_RETAINED: AtomicU64 = AtomicU64::new(0);
static DELAY_TIMER_IRQ_STATE: AtomicU64 = AtomicU64::new(0);
static TIMER_TICKS_SEEN: AtomicU64 = AtomicU64::new(0);
fn nt_time_snapshot() -> nt_time::TimeSnapshot {
    nt_time::TimeSnapshot { monotonic_100ns: monotonic_time_100ns() }
}
/// The registry: the test's owners. The parked turns publish no deadline of their own.
unsafe fn root_polled_owners(_: &ExecNtHandler, _: nt_time::TimeSnapshot,
    scoped_zw_wait: Option<u64>, file_deadline: Option<u64>) -> Vec<(Option<u64>, u64)> {
    let mut owners = OWNERS.lock().unwrap().clone();
    if let Some(row) = owners.iter_mut().find(|row| row.1 == DELAY_TIMER_SOURCE_HOSTED_ZW_WAIT) {
        row.0 = scoped_zw_wait;
    } else {
        owners.push((scoped_zw_wait, DELAY_TIMER_SOURCE_HOSTED_ZW_WAIT));
    }
    if let Some(row)=owners.iter_mut().find(|row| row.1==DELAY_TIMER_SOURCE_HOSTED_FILE_ENTRY_ZW_WAIT) {
        row.0=file_deadline;
    } else {
        owners.push((file_deadline, DELAY_TIMER_SOURCE_HOSTED_FILE_ENTRY_ZW_WAIT));
    }
    owners.push((BATCH_WAKE.next_deadline(BATCH_AVAILABLE.load(Ordering::Relaxed)),
        DELAY_TIMER_SOURCE_SYSTEM_WAL_BATCH));
    owners
}
static PROGRAM_OK: AtomicBool = AtomicBool::new(true);
unsafe fn delay_timer_program(deadline: u64, source: u64) -> bool {
    log(format!("program:{source}:{deadline}"));
    PROGRAM_OK.load(Ordering::Relaxed)
}

pub mod driver_launch {
    use super::*;
    #[derive(Clone,Copy,Debug,Eq,PartialEq)]
    pub struct GenericFileEntryWaitSelector(pub u64);
    impl GenericFileEntryWaitSelector {
        pub fn token(self) -> u64 { self.0 }
    }
    #[derive(Clone,Copy,Eq,PartialEq)]
    pub enum GenericFileEntryReceiveScope { Absent, Exact(GenericFileEntryWaitSelector), Fenced }
    pub static FILE_ENTRY_SCOPE:Mutex<GenericFileEntryReceiveScope>=Mutex::new(GenericFileEntryReceiveScope::Absent);
    pub unsafe fn generic_file_entry_receive_scope()->GenericFileEntryReceiveScope {
        *FILE_ENTRY_SCOPE.lock().unwrap()
    }
    pub fn system_wal_batch_timer_publication(now: u64) -> Option<u64> {
        BATCH_WAKE.next_deadline(BATCH_AVAILABLE.load(Ordering::Relaxed))
            .filter(|&deadline| deadline <= now)
            .map(|_| BATCH_WAKE.publication_for_fixture())
    }
    /// No settlement fault arises in this fixture (#382 S3a).
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub enum SettlementFault {}
    impl SettlementFault {
        pub const fn reason(self) -> &'static [u8] { match self {} }
    }
    /// A queue claim plus the physical Reply witness last authenticated for it.
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub struct QueuedCallbackSelector { pub claim: u64, pub reply: u64 }
    impl QueuedCallbackSelector {
        pub fn refreshes(self, retired: Self) -> bool {
            self.claim == retired.claim && self.reply != retired.reply
        }
        pub fn diagnostic_identity(self) -> (u64, u64) { (self.claim, self.reply) }
    }
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub enum QueuedCallbackRootAction {
        NeedsChild(QueuedCallbackSelector),
        ResumeRecordedStep(QueuedCallbackSelector),
        RetryRestore(QueuedCallbackSelector),
        ServiceOwnedWait(QueuedCallbackSelector),
    }
    pub static ACTION: Mutex<Option<QueuedCallbackRootAction>> = Mutex::new(None);
    pub static REFRESHED: Mutex<Option<QueuedCallbackSelector>> = Mutex::new(None);
    // Independently supplied retained-receive receipt, keyed by the physical
    // callback selector. A timer deadline alone is not receive authority.
    pub static QUEUED_RECEIVE_SCOPE: Mutex<Option<(QueuedCallbackSelector, executive_ingress::ReceiveScope)>> =
        Mutex::new(None);
    pub unsafe fn queued_zw_wait_receive_scope(selector: QueuedCallbackSelector)
        -> Result<Option<executive_ingress::ReceiveScope>, ()>
    {
        Ok(QUEUED_RECEIVE_SCOPE.lock().unwrap()
            .filter(|(owner, _)| *owner == selector)
            .map(|(_, scope)| scope))
    }
    // Independent exact WaitWork deadline result for the selected callback. Outer Some
    // is a ServiceOwnedWait scope; inner Some is an eligible deadline and saved token.
    pub static ZW_TIMER: Mutex<Option<(QueuedCallbackSelector, Option<(u64,u64)>)>> = Mutex::new(None);
    // None means no exact File-entry owner; Some(None) means retained owner without
    // an eligible Parked wait deadline (ACKed, uncertain or infinite). The row and
    // exact parent/token admission are independently tested in entry-parent fixture.
    pub static FILE_ENTRY_TIMER: Mutex<Option<Option<(u64,u64)>>> = Mutex::new(None);
    pub unsafe fn generic_file_entry_wait_timer(_: nt_time::TimeSnapshot) -> Option<Option<(u64,u64)>> {
        *FILE_ENTRY_TIMER.lock().unwrap()
    }

    pub unsafe fn hosted_zw_wait_timer(_: nt_time::TimeSnapshot) -> Option<(u64,u64)> { None }
    pub unsafe fn queued_callback_zw_wait_timer(_: nt_time::TimeSnapshot) -> Option<Option<(u64,u64)>> {
        let Some(QueuedCallbackRootAction::ServiceOwnedWait(selector)) = *ACTION.lock().unwrap()
            else { return None; };
        Some(ZW_TIMER.lock().unwrap().filter(|(owner,_)| *owner==selector)
            .and_then(|(_,deadline)| deadline))
    }

    pub static RETIRED: Mutex<Vec<u64>> = Mutex::new(Vec::new());
    pub static UNSETTLED: AtomicBool = AtomicBool::new(false);
    pub unsafe fn queued_callback_root_action() -> Option<QueuedCallbackRootAction> {
        *ACTION.lock().unwrap()
    }
    pub unsafe fn queued_callback_refreshed_selector(
        retired: QueuedCallbackSelector,
    ) -> Option<QueuedCallbackSelector> {
        REFRESHED.lock().unwrap().filter(|current| current.claim == retired.claim && *current != retired)
    }
    pub unsafe fn queued_callback_file_floor(_: QueuedCallbackSelector) -> Option<()> { Some(()) }
    pub unsafe fn queued_callback_newer_root_child(
        current: QueuedCallbackSelector, newer: QueuedCallbackSelector,
    ) -> bool {
        newer.claim > current.claim
    }
    pub unsafe fn watch_queued_callback_root_retirement(selector: QueuedCallbackSelector) -> bool {
        log(format!("watch:{}", selector.claim));
        true
    }
    pub unsafe fn queued_callback_root_retired(selector: QueuedCallbackSelector) -> bool {
        RETIRED.lock().unwrap().contains(&selector.claim)
    }
    pub unsafe fn queued_callback_claim_quarantined(_: QueuedCallbackSelector) -> bool { false }
    pub unsafe fn consume_queued_callback_root_retirement(selector: QueuedCallbackSelector) -> bool {
        log(format!("consume:{}", selector.claim));
        true
    }
    pub unsafe fn unsettled_queued_callback() -> bool { UNSETTLED.load(Ordering::Relaxed) }
    pub static RETIRE_EPOCH: AtomicU64 = AtomicU64::new(0);
    pub static QUARANTINE_EPOCH: AtomicU64 = AtomicU64::new(0);
    pub static COMPLETION_EPOCH: AtomicU64 = AtomicU64::new(0);
    pub static FILE_BLOCK_EPOCH: AtomicU64 = AtomicU64::new(0);
    pub fn file_row_block_epoch() -> u64 { FILE_BLOCK_EPOCH.load(Ordering::Relaxed) }
    pub static CONNECT_QUARANTINE_EPOCH: AtomicU64 = AtomicU64::new(0);
    pub fn connect_row_quarantine_epoch() -> u64 {
        CONNECT_QUARANTINE_EPOCH.load(Ordering::Relaxed)
    }
    pub unsafe fn queued_callback_settlement_epochs() -> (u64, u64) {
        (RETIRE_EPOCH.load(Ordering::Relaxed), QUARANTINE_EPOCH.load(Ordering::Relaxed))
    }
    pub struct IoManager;
    impl IoManager {
        pub fn completion_sequence(&self) -> u64 { COMPLETION_EPOCH.load(Ordering::Relaxed) }
    }
    pub unsafe fn io_manager_mut() -> &'static mut IoManager {
        static mut IO: IoManager = IoManager;
        &mut *core::ptr::addr_of_mut!(IO)
    }
    pub fn plain_file_restore_ready_identity() -> Option<u64> { None }
    pub fn kept_receive_ready_identity() -> Option<u64> { None }
    pub struct Services;
    impl Services {
        pub fn ready_identity(&self) -> Option<u64> { None }
    }
    pub fn with_service_continuations<T>(observe: impl FnOnce(&Services) -> T) -> T {
        observe(&Services)
    }
    pub static CLASS_STARTUP_IDENTITY: AtomicU64 = AtomicU64::new(0);
    pub fn nested_hosted_hook_class_startup_retry_identity() -> Option<u64> {
        let identity = CLASS_STARTUP_IDENTITY.load(Ordering::Relaxed);
        (identity != 0).then_some(identity)
    }
}

pub mod spawn_hosts { pub mod shared_ingress { pub mod owner { pub mod runtime {
    use std::sync::atomic::{AtomicU64, Ordering};
    pub static LANE_IDLE: AtomicU64 = AtomicU64::new(0);
    pub fn lane_idle_epoch() -> u64 { LANE_IDLE.load(Ordering::Relaxed) }
}}}}
use spawn_hosts::shared_ingress::owner::runtime::LANE_IDLE;
pub mod executor {
    use std::sync::atomic::{AtomicU64, Ordering};
    /// Pool members released back to idle (#382 T3).
    pub static MEMBER_RELEASES: AtomicU64 = AtomicU64::new(0);
    pub fn member_release_epoch() -> u64 { MEMBER_RELEASES.load(Ordering::Relaxed) }
}

mod nt_status { #[derive(Clone,Copy)]pub struct NtStatus; impl NtStatus {pub const DEVICE_BUSY:Self=Self;} }
fn badge_has_delay_timer(badge:u64)->bool {badge&1!=0}
fn hosted_irq_lines_from_badge(badge:u64)->u64 {badge&2}
unsafe fn ack_parked_file_entry_notification(_:u64)->Result<(),nt_status::NtStatus> {log("file-ack");Ok(())}
fn print_str(bytes: &[u8]) { log(format!("print:{}", std::str::from_utf8(bytes).unwrap())); }
fn print_u64(value: u64) { log(format!("print:{value}")); }

/// The queue owner's settlement turns, scripted: `Progressed` while any remain (#700).
static PROGRESSED_TURNS: AtomicU64 = AtomicU64::new(0);
unsafe fn settle_queued_callback_turn() -> FilePumpTurn {
    if PROGRESSED_TURNS.load(Ordering::Relaxed) == 0 { return FilePumpTurn::Settled; }
    PROGRESSED_TURNS.fetch_sub(1, Ordering::Relaxed);
    FilePumpTurn::Progressed
}
/// The other ready-now owners have nothing ready in these cases.
static NESTED_CLASS_READY: AtomicBool = AtomicBool::new(false);
unsafe fn nested_hosted_file_work_ready() -> bool {
    NESTED_CLASS_READY.load(Ordering::Relaxed)
}
unsafe fn nested_runner_deadlines() -> [Option<u64>; 7] { [None; 7] }
unsafe fn root_add_device_disposition(_: &ExecNtHandler, _: RootAddDeviceOwner)
    -> Option<(nt_driver_start::ParkedAddDeviceDisposition, u64)>
{
    None
}
mod parked_turns { pub(crate) use super::deferred_start_ready; }

unsafe fn trace_queued_callback_root_failure(
    stage: &str, _: &[QueuedCallbackSelector], _: Option<&ParkedRootQueuedCallbackPermit>,
) {
    log(format!("root-failure:{stage}"));
}
"#;

const CASES: &str = r#"
use driver_launch::{QueuedCallbackRootAction as Action, QueuedCallbackSelector as Selector};

const DRIVER_START: RootAddDeviceOwner =
    RootAddDeviceOwner::DriverStart(nt_driver_start::PendingOperationReservation(7));
const REBALANCE: RootAddDeviceOwner =
    RootAddDeviceOwner::PnpRebalance(nt_driver_start::PendingOperationReservation(7));
const RETRY: u64 = 1_000_000;

fn begin() -> std::sync::MutexGuard<'static, ()> {
    let guard = TEST_LOCK.lock().unwrap_or_else(|poison| poison.into_inner());
    reset_signals();
    take_log();
    NOW.store(1_000, Ordering::Relaxed);
    DELAY_TIMER_TICKS_PENDING.store(0, Ordering::Relaxed);
    PUMP_TIMER_TICKS_DRAINED.store(0, Ordering::Relaxed);
    PROGRAM_OK.store(true, Ordering::Relaxed);
    *driver_launch::ACTION.lock().unwrap() = None;
    *driver_launch::REFRESHED.lock().unwrap() = None;
    *driver_launch::QUEUED_RECEIVE_SCOPE.lock().unwrap() = None;
    *driver_launch::ZW_TIMER.lock().unwrap() = None;
    *driver_launch::FILE_ENTRY_TIMER.lock().unwrap() = None;
    *driver_launch::FILE_ENTRY_SCOPE.lock().unwrap()=driver_launch::GenericFileEntryReceiveScope::Absent;
    driver_launch::RETIRED.lock().unwrap().clear();
    driver_launch::UNSETTLED.store(false, Ordering::Relaxed);
    OWNERS.lock().unwrap().clear();
    BATCH_AVAILABLE.store(false, Ordering::Relaxed);
    *READY.lock().unwrap() = nt_driver_start::ReadyNow::NONE;
    *LOCAL_CHILD.lock().unwrap() = nt_driver_start::LocalChildInputs::default();
    *HELD.lock().unwrap() = None;
    PROGRESSED_TURNS.store(0, Ordering::Relaxed);
    NESTED_CLASS_READY.store(false, Ordering::Relaxed);
    driver_launch::CLASS_STARTUP_IDENTITY.store(0, Ordering::Relaxed);
    guard
}

#[test]
fn add_device_turn_raises_its_fence_and_programs_no_shot_of_its_own() {
    let _guard = begin();
    let mut p = parked();
    unsafe {
        assert_eq!(observed(), (false, false));
        assert!(!prepare_add(&mut p), "no turn, nothing to park on");
        assert!(take_log().is_empty(), "no shot without a turn");

        // Every parked state wakes on an event or a polled owner's deadline (#652): no shot.
        install_add(&mut p, DRIVER_START);
        assert!(add_owner(&p) == Some(DRIVER_START));
        assert_eq!(observed(), (true, false));
        assert!(prepare_add(&mut p));
        assert!(take_log().is_empty(), "an event-woken AddDevice programs no timer");

        // Nested pump ticks are drained into the turn and arm nothing.
        DELAY_TIMER_TICKS_PENDING.store(2, Ordering::Relaxed);
        assert!(prepare_add(&mut p));
        assert_eq!(DELAY_TIMER_TICKS_PENDING.load(Ordering::Relaxed), 0);
        assert_eq!(PUMP_TIMER_TICKS_DRAINED.load(Ordering::Relaxed), 2);
        assert!(take_log().is_empty());

        // A polled owner's deadline is the registry's, armed as it is; a failed program is
        // reported and the turn is retained.
        *OWNERS.lock().unwrap() = vec![(Some(5_000), DELAY_TIMER_SOURCE_PROVIDER_DIRECTORY)];
        PROGRAM_OK.store(false, Ordering::Relaxed);
        assert!(!prepare_add(&mut p), "a failed program is reported");
        assert_eq!(take_log(), vec!["program:24:5000".to_owned()]);
        assert!(add_owner(&p) == Some(DRIVER_START), "the turn is retained");
    }
}

/// #652: a parked CONNECT pump's empty child observation kept a 100 ms shot. It now waits on
/// its decision's inputs: each change polls once, and an unchanged decision blocks.
#[test]
fn add_device_connect_child_wakes_on_its_inputs_and_release_clears_the_fence() {
    let _guard = begin();
    let mut p = parked();
    let polls = |log: &[String]| log.iter().filter(|event| *event == "print:local-child").count();
    unsafe {
        install_add(&mut p, DRIVER_START);
        *LOCAL_CHILD.lock().unwrap() = nt_driver_start::LocalChildInputs {
            ready: 1 << 7, nested_parked: 12, admission: 7,
            execution_busy: true, fresh_dispatch_busy: true,
        };
        park(&mut p);
        assert!(prepare_add(&mut p));
        assert!(take_log().is_empty(), "the CONNECT child takes no retry shot");
        assert!(blocks(&mut p), "an unchanged decision blocks");

        let transitions: [(&str, fn(&mut nt_driver_start::LocalChildInputs)); 5] = [
            ("ready", |inputs| inputs.ready |= 1 << 2),
            ("nested-parked", |inputs| inputs.nested_parked += 1),
            ("admission", |inputs| inputs.admission += 1),
            ("execution", |inputs| inputs.execution_busy = false),
            ("fresh-dispatch", |inputs| inputs.fresh_dispatch_busy = false),
        ];
        for (transition, change) in transitions {
            park(&mut p);
            change(&mut LOCAL_CHILD.lock().unwrap());
            assert!(!blocks(&mut p), "{transition}: the parked CONNECT child stranded");
            assert!(blocks(&mut p), "{transition}: the poll consumed its change");
            assert_eq!(polls(&take_log()), 1, "{transition}");
        }

        // Another reservation's release keeps the turn and its fence.
        assert_eq!(release_add(&mut p, REBALANCE), Err(&b"add-device-settle"[..]));
        assert!(add_owner(&p) == Some(DRIVER_START));
        assert_eq!(observed().0, true);
        assert_eq!(release_add(&mut p, DRIVER_START), Ok(()));
        assert!(add_owner(&p) == None);
        assert_eq!(observed(), (false, false));
        assert_eq!(release_add(&mut p, DRIVER_START), Err(&b"add-device-settle"[..]),
            "nothing left to release");
    }
}

#[test]
fn queued_callback_turn_follows_its_claim_and_programs_no_timer() {
    let _guard = begin();
    let mut p = parked();
    let first = Selector { claim: 1, reply: 70 };
    unsafe {
        assert!(!prepare_queued(&mut p) && !can_park_queued(&p), "no turn");
        *driver_launch::ACTION.lock().unwrap() = Some(Action::NeedsChild(first));
        driver_launch::UNSETTLED.store(true, Ordering::Relaxed);
        let permit = ParkedRootQueuedCallbackPermit::retained().expect("exact permit");
        assert!(ensure_queued(&mut p, &permit));
        assert_eq!(queued_owners(&p), vec![first]);
        assert_eq!(observed(), (false, true));
        assert_eq!(take_log(), vec!["watch:1".to_owned()]);
        // The same claim's turn is reused rather than pushed again.
        assert!(ensure_queued(&mut p, &permit));
        assert_eq!(queued_owners(&p), vec![first]);

        assert!(can_park_queued(&p));
        assert!(prepare_queued(&mut p));
        assert_eq!(observed(), (false, true));
        assert!(take_effect_log().is_empty(), "its child's Call or the wake epochs end the wait");

        // A recorded step is not a parkable action.
        *driver_launch::ACTION.lock().unwrap() = Some(Action::ResumeRecordedStep(first));
        assert!(!can_park_queued(&p) && !prepare_queued(&mut p));

        // The claim's Reply is refreshed: the turn follows its own claim's new witness.
        let refreshed = Selector { claim: 1, reply: 71 };
        *driver_launch::REFRESHED.lock().unwrap() = Some(refreshed);
        *driver_launch::ACTION.lock().unwrap() = Some(Action::RetryRestore(refreshed));
        assert!(prepare_queued(&mut p));
        assert_eq!(queued_owners(&p), vec![refreshed]);
        assert!(take_effect_log().is_empty(), "a restore retry wakes on the next root event, not a shot");

        // A newer claim pushes its own turn above it; an older one is refused.
        let newer = Selector { claim: 2, reply: 80 };
        *driver_launch::ACTION.lock().unwrap() = Some(Action::NeedsChild(newer));
        let permit = ParkedRootQueuedCallbackPermit::retained().expect("newer permit");
        assert!(ensure_queued(&mut p, &permit));
        assert_eq!(queued_owners(&p), vec![refreshed, newer]);
        let older = Selector { claim: 0, reply: 60 };
        *driver_launch::ACTION.lock().unwrap() = Some(Action::NeedsChild(older));
        let permit = ParkedRootQueuedCallbackPermit::retained().expect("older permit");
        take_log();
        assert!(!ensure_queued(&mut p, &permit));
        assert_eq!(take_log(), vec!["root-failure:not-newer-child".to_owned()]);
        assert_eq!(queued_owners(&p), vec![refreshed, newer]);
    }
}

#[test]
fn serviced_notification_reselects_only_the_same_claims_current_reply() {
    let _guard = begin();
    let mut p = parked();
    let original = Selector { claim: 1, reply: 70 };
    unsafe {
        *driver_launch::ACTION.lock().unwrap() = Some(Action::NeedsChild(original));
        driver_launch::UNSETTLED.store(true, Ordering::Relaxed);
        let permit = ParkedRootQueuedCallbackPermit::retained().unwrap();
        assert!(ensure_queued(&mut p, &permit));
        take_log();

        // The ACKed timer serviced the callback, and its own row parked a new Reply.
        let refreshed = Selector { claim: 1, reply: 71 };
        *driver_launch::REFRESHED.lock().unwrap() = Some(refreshed);
        *driver_launch::ACTION.lock().unwrap() = Some(Action::NeedsChild(refreshed));
        assert_eq!(refresh_after_notification(&mut p, original).unwrap().0, refreshed);
        assert_eq!(queued_owners(&p), vec![refreshed]);
        assert!(take_log().is_empty(), "refresh keeps one retirement watch");

        // A stale arrival cannot claim the new Reply. A duplicate can observe it again,
        // but this observation alone grants no scheduler credit.
        assert!(refresh_after_notification(&mut p, original).is_none());
        assert_eq!(refresh_after_notification(&mut p, refreshed).unwrap().0, refreshed);

        // An action for another claim never changes this turn.
        let foreign = Selector { claim: 2, reply: 80 };
        *driver_launch::ACTION.lock().unwrap() = Some(Action::NeedsChild(foreign));
        assert!(refresh_after_notification(&mut p, refreshed).is_none());
        assert_eq!(queued_owners(&p), vec![refreshed]);

        // An uncertain service with no authenticated current action grants no owner.
        *driver_launch::ACTION.lock().unwrap() = None;
        assert!(refresh_after_notification(&mut p, refreshed).is_none());
        assert_eq!(queued_owners(&p), vec![refreshed]);
    }
}

#[test]
fn queued_callback_fence_outlives_its_turns_until_no_callback_is_unsettled() {
    let _guard = begin();
    let mut p = parked();
    let first = Selector { claim: 1, reply: 70 };
    unsafe {
        *driver_launch::ACTION.lock().unwrap() = Some(Action::NeedsChild(first));
        driver_launch::UNSETTLED.store(true, Ordering::Relaxed);
        let permit = ParkedRootQueuedCallbackPermit::retained().expect("exact permit");
        assert!(ensure_queued(&mut p, &permit));
        assert!(prepare_queued(&mut p));
        take_log();

        // An unretired top turn stays.
        assert!(settle_queued(&mut p));
        assert_eq!(queued_owners(&p), vec![first]);

        // Its claim retires while another callback is still unsettled: the turn ends, but
        // the fence stays up.
        driver_launch::RETIRED.lock().unwrap().push(1);
        assert!(settle_queued(&mut p));
        assert!(queued_owners(&p).is_empty());
        assert_eq!(take_log(), vec!["consume:1".to_owned()]);
        assert_eq!(observed(), (false, true));
        *driver_launch::ACTION.lock().unwrap() = Some(Action::NeedsChild(first));
        assert!(!prepare_queued(&mut p), "a fence without a turn cannot park");

        // Only when no callback is unsettled does the fence fall.
        driver_launch::UNSETTLED.store(false, Ordering::Relaxed);
        assert!(settle_queued(&mut p));
        assert_eq!(observed(), (false, false));
    }
}

#[test]
fn a_refreshed_claim_keeps_its_turn_and_settling_a_newer_turn_reveals_it() {
    let _guard = begin();
    let mut p = parked();
    let first = Selector { claim: 1, reply: 70 };
    unsafe {
        *driver_launch::ACTION.lock().unwrap() = Some(Action::NeedsChild(first));
        driver_launch::UNSETTLED.store(true, Ordering::Relaxed);
        let permit = ParkedRootQueuedCallbackPermit::retained().expect("exact permit");
        assert!(ensure_queued(&mut p, &permit));
        take_log();

        // The claim's Reply is refreshed: it is the same owner, so no second turn or watch.
        let refreshed = Selector { claim: 1, reply: 71 };
        *driver_launch::REFRESHED.lock().unwrap() = Some(refreshed);
        *driver_launch::ACTION.lock().unwrap() = Some(Action::NeedsChild(refreshed));
        let permit = ParkedRootQueuedCallbackPermit::retained().expect("refreshed permit");
        assert!(ensure_queued(&mut p, &permit));
        assert_eq!(queued_owners(&p), vec![refreshed]);
        assert!(take_log().is_empty(), "the refreshed claim keeps its single retirement watch");

        // A newer claim parks above it; its retirement reveals the older turn intact.
        let newer = Selector { claim: 2, reply: 80 };
        *driver_launch::ACTION.lock().unwrap() = Some(Action::NeedsChild(newer));
        let permit = ParkedRootQueuedCallbackPermit::retained().expect("newer permit");
        assert!(ensure_queued(&mut p, &permit));
        assert_eq!(queued_owners(&p), vec![refreshed, newer]);
        driver_launch::RETIRED.lock().unwrap().push(2);
        assert!(settle_queued(&mut p));
        assert_eq!(queued_owners(&p), vec![refreshed]);
        assert!(observed().1, "the older callback still owns the root");
    }
}

/// #656 (KVM 47836735695, 47836742106): each pass parked its turn with work ready to run and no
/// epoch moved: a kept service pump its lane replied to, a ready AddDevice child. Main's 100 ms
/// shot ran the next pass by accident. The root must never block while work is ready now, and
/// must block once a pass leaves that work unchanged (a refusal), or it would spin.
#[test]
fn a_parked_receive_polls_for_work_ready_now_and_blocks_once_it_is_unchanged() {
    let _guard = begin();
    use nt_driver_start::ReadyNow;
    let kinds = [
        (ReadyNow { kept_pumps: Some(4), ..ReadyNow::NONE }, "kept-pump"),
        (ReadyNow { nested_runner: Some(9), ..ReadyNow::NONE }, "nested-runner"),
        (ReadyNow { add_device_child: Some(81), ..ReadyNow::NONE }, "add-device-child"),
        (ReadyNow { deferred_start: Some(0), ..ReadyNow::NONE }, "deferred-start"),
        (ReadyNow { plain_file_restore: Some(11), ..ReadyNow::NONE }, "plain-file-restore"),
        (ReadyNow { kept_receive: Some(18), ..ReadyNow::NONE }, "kept-receive"),
    ];
    for install_queued in [false, true] {
        for (ready, source) in kinds {
            let mut p = parked();
            unsafe {
                if install_queued {
                    let owner = driver_launch::QueuedCallbackSelector { claim: 1, reply: 70 };
                    *driver_launch::ACTION.lock().unwrap() =
                        Some(driver_launch::QueuedCallbackRootAction::NeedsChild(owner));
                    driver_launch::UNSETTLED.store(true, Ordering::Relaxed);
                    let permit = ParkedRootQueuedCallbackPermit::retained().expect("exact permit");
                    assert!(ensure_queued(&mut p, &permit));
                } else {
                    install_add(&mut p, DRIVER_START);
                }
                park(&mut p);
                *READY.lock().unwrap() = ReadyNow::NONE;
                assert!(blocks(&mut p), "{source}: nothing ready blocks");
                *READY.lock().unwrap() = ready;
                take_log();
                assert!(!blocks(&mut p), "{source}: ready work must not let the receive block");
                assert!(take_log().contains(&format!("print:{source}")), "{source}: wake receipt");
                park(&mut p);
                assert!(blocks(&mut p), "{source}: unchanged after its pass, it must not spin");
            }
        }
    }
}

/// A root-owned File restore may become temporarily ineligible without a parked turn.
#[test]
fn a_plain_file_restore_reappearing_without_a_holder_gets_a_new_poll() {
    let _guard = begin();
    let mut p = parked();
    let ready = nt_driver_start::ReadyNow {
        plain_file_restore: Some(73), ..nt_driver_start::ReadyNow::NONE
    };
    unsafe {
        assert_eq!(observed(), (false, false));
        assert!(HELD.lock().unwrap().is_none());

        *READY.lock().unwrap() = ready;
        take_log();
        assert!(!blocks(&mut p), "the initial exact File restore gets one poll");
        assert!(blocks(&mut p), "unchanged readiness does not spin");

        *READY.lock().unwrap() = nt_driver_start::ReadyNow::NONE;
        assert!(blocks(&mut p), "no ready work or holder permits a blocking receive");
        assert_eq!(take_log().iter().filter(|line| **line == "print:plain-file-restore").count(), 1);

        *READY.lock().unwrap() = ready;
        assert!(!blocks(&mut p),
            "the same ticket becoming eligible again after an absent observation needs a new poll");
        assert!(blocks(&mut p), "the renewed eligible interval still gets only one poll");
        assert_eq!(take_log().iter().filter(|line| **line == "print:plain-file-restore").count(), 1);
    }
}

/// Other root-owned settlement readiness enjoys the same reset, even if an unheld
/// service-registry pump remains ready but cannot consult the parked wake record alone.
#[test]
fn unheld_root_owned_readiness_can_reappear_while_other_work_stays_ready() {
    let _guard = begin();
    use nt_driver_start::ReadyNow;
    let other = ReadyNow { kept_pumps: Some(41), ..ReadyNow::NONE };
    let kinds = [
        ReadyNow { plain_file_restore: Some(73), ..other },
        ReadyNow { kept_receive: Some(18), ..other },
        ReadyNow { queued_settlement: Some(2), ..other },
        ReadyNow { ps_exit_retry: Some(4), ..other },
    ];
    unsafe {
        assert_eq!(observed(), (false, false));
        assert!(HELD.lock().unwrap().is_none());
        for ready in kinds {
            let mut p = parked();
            *READY.lock().unwrap() = ready;
            assert!(!blocks(&mut p));
            assert!(blocks(&mut p));

            *READY.lock().unwrap() = other;
            assert!(blocks(&mut p), "the kept pump alone has no held owner");

            *READY.lock().unwrap() = ready;
            assert!(!blocks(&mut p), "root-owned ready work can poll again");
            assert!(blocks(&mut p));
        }
    }
}

#[test]
fn a_parked_receive_polls_once_per_advance_after_its_park_and_blocks_otherwise() {
    let _guard = begin();
    let mut p = parked();
    let polls = |log: &[String], source: &str| log.iter()
        .filter(|event| **event == format!("print:{source}")).count();
    unsafe {
        assert!(blocks(&mut p), "with no parked turn the root's receive blocks");
        install_add(&mut p, DRIVER_START);
        park(&mut p);
        assert!(blocks(&mut p), "unchanged epochs block");

        // Progress the pass made before parking is not a wake: the settlement wait drives
        // its owner, then parks again, and must block (the step C spin).
        for _ in 0..16 {
            LANE_IDLE.fetch_add(1, Ordering::Relaxed);
            driver_launch::COMPLETION_EPOCH.fetch_add(1, Ordering::Relaxed);
            park(&mut p);
            assert!(blocks(&mut p), "self-made progress before the park must not poll");
        }
        take_log();

        for (epoch, source) in [
            (&LANE_IDLE, "lane-idle"),
            (&driver_launch::RETIRE_EPOCH, "callback-retire"),
            (&driver_launch::QUARANTINE_EPOCH, "quarantine"),
            (&driver_launch::COMPLETION_EPOCH, "completion"),
            (&driver_launch::FILE_BLOCK_EPOCH, "file-block"),
            (&driver_launch::CONNECT_QUARANTINE_EPOCH, "connect-quarantine"),
        ] {
            park(&mut p);
            epoch.fetch_add(1, Ordering::Relaxed);
            assert!(!blocks(&mut p), "{source}: an advance after the park polls");
            assert!(blocks(&mut p), "{source}: the poll consumed its advance");
            assert_eq!(polls(&take_log(), source), 1);
        }

        park(&mut p);
        budget_left(&mut p);
        assert!(!blocks(&mut p), "a spent START budget polls");
        assert!(blocks(&mut p));
        assert_eq!(polls(&take_log(), "budget"), 1);
    }
}

#[test]
fn queued_turn_admissions_are_counted_with_a_bounded_receipt() {
    let _guard = begin();
    let receipts = |log: Vec<String>| log.iter()
        .filter(|event| *event == "print:[queued-callback-turn] admitted=").count();
    for _ in 0..8 { note_queued_callback_turn_admission(&parked()); }
    assert_eq!(receipts(take_log()), 8, "the first eight admissions each leave a receipt");
    for _ in 8..64 { note_queued_callback_turn_admission(&parked()); }
    let log = take_log();
    assert_eq!(receipts(log.clone()), 3, "then only powers of two: 16, 32 and 64");
    assert!(log.contains(&"print:64".to_string()));
    assert_eq!(local().parked_turns.queued_callback_admitted.load(Ordering::Relaxed), 64);
    local().parked_turns.queued_callback_admitted.store(u64::MAX, Ordering::Relaxed);
    note_queued_callback_turn_admission(&parked());
    assert_eq!(local().parked_turns.queued_callback_admitted.load(Ordering::Relaxed), u64::MAX,
        "the count saturates");
}

/// #656 (KVM 47788636284, 47829896746): a provider's directory create was pending on the Object
/// Manager ring (ob-owned id=168, polled once). The broker polls it again only once its retry
/// deadline passes, and the ring's completion raises no root event. With the turn parked and no
/// timer programmed, nothing ran that poll: the boot stopped.
#[test]
fn a_parked_turn_wakes_for_a_time_gated_nested_runner_deadline() {
    let _guard = begin();
    let mut p = parked();
    let first = Selector { claim: 1, reply: 70 };
    unsafe {
        *driver_launch::ACTION.lock().unwrap() = Some(Action::NeedsChild(first));
        driver_launch::UNSETTLED.store(true, Ordering::Relaxed);
        let permit = ParkedRootQueuedCallbackPermit::retained().expect("exact permit");
        assert!(ensure_queued(&mut p, &permit));
        take_log();

        let deadline = 1_000 + RETRY;
        let set = |deadline| *OWNERS.lock().unwrap() =
            vec![(deadline, DELAY_TIMER_SOURCE_PROVIDER_DIRECTORY)];
        set(Some(deadline));
        assert!(prepare_queued(&mut p));
        assert_eq!(take_effect_log(), vec![format!("program:24:{deadline}")],
            "a parked queued-callback turn stranded the nested runner's retry deadline");

        // A due deadline the pass did not run arms once, then waits for it to move: no spin.
        set(Some(1_000));
        assert!(prepare_queued(&mut p));
        assert_eq!(take_effect_log(), vec!["program:24:1000".to_owned()]);
        assert!(prepare_queued(&mut p));
        assert!(take_effect_log().is_empty(), "an unchanged due owner would program an immediate shot: a spin");
        set(None);
        assert!(prepare_queued(&mut p));
        assert!(take_effect_log().is_empty());

        // The AddDevice turn's parked receive takes the same shot.
        install_add(&mut p, DRIVER_START);
        set(Some(deadline));
        assert!(prepare_add(&mut p));
        assert_eq!(take_effect_log(), vec![format!("program:24:{deadline}")],
            "a parked AddDevice turn stranded the nested runner's retry deadline");
    }
}

/// Boot 49560358098: a selected Hook service wait owns an exact newer File
/// class source. A worker startup retained by its own scheduler Service/Restore
/// has no later Call or timer deadline to wake the root. Each changed startup
/// identity grants one poll; an unchanged refusal cannot spin.
#[test]
fn retained_class_startup_wakes_the_queued_turn_once_per_owned_phase() {
    let _guard = begin();
    let mut p = parked();
    unsafe {
        let selector = Selector { claim: 16, reply: 81955 };
        *driver_launch::ACTION.lock().unwrap() = Some(Action::ServiceOwnedWait(selector));
        driver_launch::UNSETTLED.store(true, Ordering::Relaxed);
        let permit = ParkedRootQueuedCallbackPermit::retained().expect("exact permit");
        assert!(ensure_queued(&mut p, &permit));
        NESTED_CLASS_READY.store(true, Ordering::Relaxed);
        park(&mut p);
        assert!(!blocks_now(&mut p), "the class source gets its initial poll");
        assert!(blocks_now(&mut p), "an unchanged source cannot spin");

        driver_launch::CLASS_STARTUP_IDENTITY.store(0x1b00_0001, Ordering::Relaxed);
        assert!(!blocks_now(&mut p), "new Preparing Service owner gets one root poll");
        assert!(blocks_now(&mut p), "the same refused Service phase cannot spin");
        driver_launch::CLASS_STARTUP_IDENTITY.store(0x1b00_0002, Ordering::Relaxed);
        assert!(!blocks_now(&mut p), "a changed exact restore phase gets one root poll");
        assert!(blocks_now(&mut p));
        assert!(queued_owners(&p).contains(&selector), "the callback still owns its Reply");
    }
}

/// #895: the retained ServiceOwnedWait's exact timer owner is independent of the
/// ordinary Zw wait table's minimum. The selected future deadline must survive
/// an older unrelated waiter and this receive keeps its callback retirement watch.
#[test]
fn queued_service_wait_arms_its_exact_future_deadline() {
    let _guard = begin();
    let mut p = parked();
    unsafe {
        let selector = Selector { claim: 27, reply: 81955 };
        *driver_launch::ACTION.lock().unwrap() = Some(Action::ServiceOwnedWait(selector));
        driver_launch::UNSETTLED.store(true, Ordering::Relaxed);
        let permit = ParkedRootQueuedCallbackPermit::retained().expect("exact permit");
        assert!(ensure_queued(&mut p,&permit));
        take_effect_log();
        *OWNERS.lock().unwrap()=vec![(Some(900),DELAY_TIMER_SOURCE_HOSTED_ZW_WAIT)];
        *driver_launch::ZW_TIMER.lock().unwrap()=Some((selector,Some((5000,24))));
        assert!(!can_park_queued(&p));
        assert!(prepare_retained(&mut p));
        assert_eq!(take_effect_log(),vec!["program:74:5000".to_owned()]);
        assert_eq!(queued_owners(&p),vec![selector]);
        assert_eq!(queued_callback_notification_owner(&mut p),Some(selector));
    }
}

/// A new exact token can replace the old wait at an identical already-due time.
/// The existing due-owner guard must distinguish one fresh publication from an
/// unchanged refusal, without changing another timer's publication identity.
#[test]
fn queued_service_wait_same_timestamp_new_token_arms_once() {
    let _guard = begin();
    let mut p = parked();
    unsafe {
        let selector = Selector { claim: 27, reply: 81955 };
        *driver_launch::ACTION.lock().unwrap() = Some(Action::ServiceOwnedWait(selector));
        driver_launch::UNSETTLED.store(true, Ordering::Relaxed);
        assert!(ensure_queued(&mut p,&ParkedRootQueuedCallbackPermit::retained().unwrap()));
        take_effect_log();
        *OWNERS.lock().unwrap()=vec![(Some(900),DELAY_TIMER_SOURCE_HOSTED_ZW_WAIT)];
        *driver_launch::ZW_TIMER.lock().unwrap()=Some((selector,Some((900,24))));
        BATCH_AVAILABLE.store(true, Ordering::Relaxed);
        BATCH_WAKE.publish(950);
        assert!(prepare_retained(&mut p));
        assert_eq!(take_effect_log(),vec!["program:74:900".to_owned()]);
        assert!(prepare_retained(&mut p));
        assert!(take_effect_log().is_empty());
        *driver_launch::ZW_TIMER.lock().unwrap()=Some((selector,Some((900,25))));
        assert!(prepare_retained(&mut p));
        assert_eq!(take_effect_log(),vec!["program:74:900".to_owned()],
            "a changed token is a new exact due owner, even at the same timestamp");
        assert!(prepare_retained(&mut p));
        assert!(take_effect_log().is_empty(),"the same selected token cannot spin");
        BATCH_WAKE.publish(950);
        assert!(prepare_retained(&mut p));
        assert!(!take_effect_log().is_empty(),"the independent WAL publication still wakes");
    }
}

/// An ACKed, uncertain, absent or foreign selected Zw row has no authority to
/// arm a new send. Keep the actual root hold and ordinary unrelated registry rows.
#[test]
fn queued_service_wait_without_eligible_timer_does_not_arm_foreign_zw_row() {
    let _guard = begin();
    let mut p = parked();
    unsafe {
        let selector = Selector { claim: 27, reply: 81955 };
        *driver_launch::ACTION.lock().unwrap() = Some(Action::ServiceOwnedWait(selector));
        driver_launch::UNSETTLED.store(true, Ordering::Relaxed);
        assert!(ensure_queued(&mut p,&ParkedRootQueuedCallbackPermit::retained().unwrap()));
        take_effect_log();
        *OWNERS.lock().unwrap()=vec![(Some(900),DELAY_TIMER_SOURCE_HOSTED_ZW_WAIT),
            (Some(6000),DELAY_TIMER_SOURCE_NATIVE_DIRECTORY_OPEN)];
        for observation in [None,Some((selector,None)),
            Some((Selector {claim:28,reply:81955},Some((900,24))))] {
            *driver_launch::ZW_TIMER.lock().unwrap()=observation;
            assert!(prepare_retained(&mut p));
            assert_eq!(take_effect_log(),vec!["program:42:6000".to_owned()]);
            assert_eq!(queued_owners(&p),vec![selector]);
        }
    }
}

/// #895: a queued ServiceOwnedWait may own one exact Zw wait while its newer
/// Hook File entry parent above the claim's floor owns a distinct exact wait.
/// A spent earlier callback timer cannot mask the File child's future deadline.
#[test]
fn held_file_entry_wait_has_an_independent_deadline_below_queue_claim() {
    let _guard = begin();
    let mut p=parked();
    unsafe {
        let selector=Selector{claim:27,reply:81955};
        *driver_launch::ACTION.lock().unwrap()=Some(Action::ServiceOwnedWait(selector));
        driver_launch::UNSETTLED.store(true,Ordering::Relaxed);
        assert!(ensure_queued(&mut p,&ParkedRootQueuedCallbackPermit::retained().unwrap()));
        take_effect_log();
        *OWNERS.lock().unwrap()=vec![(Some(900),DELAY_TIMER_SOURCE_HOSTED_ZW_WAIT),
            (None,DELAY_TIMER_SOURCE_HOSTED_FILE_ENTRY_ZW_WAIT)];
        *driver_launch::ZW_TIMER.lock().unwrap()=Some((selector,Some((900,24))));
        *driver_launch::FILE_ENTRY_TIMER.lock().unwrap()=Some(Some((5000,25)));
        assert!(prepare_retained(&mut p));
        assert_eq!(take_effect_log(),vec!["program:74:900".to_owned()]);
        assert!(prepare_retained(&mut p));
        assert_eq!(take_effect_log(),vec!["program:75:5000".to_owned()],
            "unchanged earlier due callback cannot hide the independently eligible File child");
        assert_eq!(queued_owners(&p),vec![selector]);
    }
}
#[test]
fn same_timestamp_file_token_changes_independently_of_queue_and_wal() {
    let _guard=begin();
    let mut p=parked();
    unsafe {
        let selector=Selector{claim:27,reply:81955};
        *driver_launch::ACTION.lock().unwrap()=Some(Action::ServiceOwnedWait(selector));
        driver_launch::UNSETTLED.store(true,Ordering::Relaxed);
        assert!(ensure_queued(&mut p,&ParkedRootQueuedCallbackPermit::retained().unwrap()));
        take_effect_log();
        *OWNERS.lock().unwrap()=vec![(Some(950),DELAY_TIMER_SOURCE_HOSTED_ZW_WAIT),
            (None,DELAY_TIMER_SOURCE_HOSTED_FILE_ENTRY_ZW_WAIT)];
        *driver_launch::ZW_TIMER.lock().unwrap()=Some((selector,Some((950,24))));
        *driver_launch::FILE_ENTRY_TIMER.lock().unwrap()=Some(Some((900,25)));
        BATCH_AVAILABLE.store(true,Ordering::Relaxed);
        BATCH_WAKE.publish(1000);
        assert!(prepare_retained(&mut p));
        assert_eq!(take_effect_log(),vec!["program:75:900".to_owned()]);
        assert!(prepare_retained(&mut p));
        assert!(take_effect_log().is_empty());
        *driver_launch::FILE_ENTRY_TIMER.lock().unwrap()=Some(Some((900,26)));
        assert!(prepare_retained(&mut p));
        assert_eq!(take_effect_log(),vec!["program:75:900".to_owned()]);
        assert!(prepare_retained(&mut p));
        assert!(take_effect_log().is_empty());
        *driver_launch::FILE_ENTRY_TIMER.lock().unwrap()=Some(None);
        assert!(prepare_retained(&mut p));
        assert_eq!(take_effect_log(),vec!["program:74:950".to_owned()],
            "removing the File owner leaves the independent callback candidate");
    }
}
/// A genuine retained File scope still arms isolated after the send-only
/// deadline disappears. It must not expose an unrelated ordinary Zw timer.
#[test]
fn exact_file_entry_receipt_keeps_parked_scope_after_ack() {
    let _guard=begin();
    let mut p=parked();
    unsafe {
        let selector=driver_launch::GenericFileEntryWaitSelector(25);
        *driver_launch::FILE_ENTRY_SCOPE.lock().unwrap()=driver_launch::GenericFileEntryReceiveScope::Exact(selector);
        *driver_launch::FILE_ENTRY_TIMER.lock().unwrap()=None;
        *OWNERS.lock().unwrap()=vec![(Some(900),DELAY_TIMER_SOURCE_HOSTED_ZW_WAIT),
            (Some(6000),DELAY_TIMER_SOURCE_NATIVE_DIRECTORY_OPEN)];
        assert_eq!(prepare_parked_file_entry_receive(&mut p,&ExecNtHandler),Some(true));
        assert_eq!(take_effect_log(),vec!["program:42:6000".to_owned()]);
        assert!(p.file_entry_receive_pending());
        let scope = executive_ingress::ReceiveScope::FileEntryZwWait(25);
        assert_eq!(p.file_entry_receive_token(), Some(25));
        assert!(p.retained_zw_wait_receipt_exact(scope));
        assert!(!p.retained_zw_wait_receipt_exact(
            executive_ingress::ReceiveScope::FileEntryZwWait(26)));
        assert_eq!(prepare_parked_file_entry_receive(&mut p,&ExecNtHandler),Some(false));
    }
}

/// #831 (KVM 49946953218 boot 2): one callback claim moved from Reply 81990 to
/// 81998 while its member remained parked on a root-owned service wait. The
/// retained receive must follow that same claim before the next timer arrival;
/// its old Reply cannot receive the new notification credit.
#[test]
fn retained_service_wait_refreshes_the_same_claims_reply() {
    let _guard = begin();
    let mut p = parked();
    unsafe {
        let first = Selector { claim: 18, reply: 81990 };
        *driver_launch::ACTION.lock().unwrap() = Some(Action::NeedsChild(first));
        driver_launch::UNSETTLED.store(true, Ordering::Relaxed);
        let permit = ParkedRootQueuedCallbackPermit::retained().expect("exact claim");
        assert!(ensure_queued(&mut p, &permit));
        assert_eq!(queued_owners(&p), vec![first]);

        let refreshed = Selector { claim: 18, reply: 81998 };
        *driver_launch::REFRESHED.lock().unwrap() = Some(refreshed);
        *driver_launch::ACTION.lock().unwrap() = Some(Action::ServiceOwnedWait(refreshed));
        assert!(!can_park_queued(&p), "a service-owned wait uses the retained receive");
        assert!(prepare_retained(&mut p));
        assert_eq!(queued_owners(&p), vec![refreshed],
            "a retained receive kept the old Reply after this claim moved");
        let scope = executive_ingress::ReceiveScope::QueuedZwWait(24);
        *driver_launch::QUEUED_RECEIVE_SCOPE.lock().unwrap() = Some((first, scope));
        assert!(!p.retained_zw_wait_receipt_exact(scope),
            "the former physical Reply cannot still authorize a receive");
        *driver_launch::QUEUED_RECEIVE_SCOPE.lock().unwrap() = Some((refreshed, scope));
        assert!(p.retained_zw_wait_receipt_exact(scope));
        assert_eq!(queued_callback_notification_owner(&mut p), Some(refreshed),
            "the next notification must credit the refreshed physical owner");
        assert_eq!(observed(), (false, true), "the same claim keeps its root fence");
        assert_eq!(take_log(), vec!["watch:18".to_owned()],
            "Reply rotation must not create a second retirement watch");

        let other = Selector { claim: 19, reply: 82006 };
        *driver_launch::REFRESHED.lock().unwrap() = Some(other);
        *driver_launch::ACTION.lock().unwrap() = Some(Action::ServiceOwnedWait(other));
        assert_eq!(queued_callback_notification_owner(&mut p), None,
            "a different claim cannot inherit the retained turn's notification");
        assert_eq!(queued_owners(&p), vec![refreshed]);
    }
}

/// #656 (KVM 47880434135 boot 2): only the idle receive armed some root-polled owners, such
/// as a native directory open waiting on its Object Manager request. With an AddDevice turn
/// parked, its receive armed only the nested runners, and the owner's retry never ran.
#[test]
fn a_parked_add_device_arms_an_outstanding_idle_only_owner() {
    let _guard = begin();
    let mut p = parked();
    unsafe {
        install_add(&mut p, DRIVER_START);
        let deadline = 1_000 + RETRY;
        OWNERS.lock().unwrap().push((Some(deadline), DELAY_TIMER_SOURCE_NATIVE_DIRECTORY_OPEN));
        assert!(prepare_add(&mut p));
        assert_eq!(take_log(), vec![format!("program:42:{deadline}")],
            "a parked AddDevice turn stranded an owner only the idle receive armed");
    }
}

/// #865: while parked, the old due sector remains unnotified. It must not hide the
/// batch's separate future deadline or a newly due batch owner at the same scan.
#[test]
fn parked_batch_future_deadline_survives_an_unchanged_due_sector() {
    let _guard = begin();
    let mut p = parked();
    unsafe {
        install_add(&mut p, DRIVER_START);
        *OWNERS.lock().unwrap() = vec![(Some(900), DELAY_TIMER_SOURCE_MOUNTED_NATIVE_BLOCK)];
        assert!(prepare_add(&mut p));
        assert_eq!(take_log(), vec!["program:25:900".to_owned()]);
        BATCH_AVAILABLE.store(true, Ordering::Relaxed);
        BATCH_WAKE.publish(1_200);
        assert!(prepare_add(&mut p));
        assert_eq!(take_log(), vec!["program:71:1200".to_owned()],
            "the earlier unchanged due sector hid a future batch deadline");
        // A new publication still due in the future cannot rearm the old sector.
        BATCH_WAKE.publish(1_200);
        assert!(prepare_add(&mut p));
        assert_eq!(take_log(), vec!["program:71:1200".to_owned()]);
        NOW.store(1_200, Ordering::Relaxed);
        assert!(prepare_add(&mut p));
        assert_eq!(take_log(), vec!["program:25:900".to_owned()],
            "the newly due batch changes the due set even before the sector runs");
        assert!(prepare_add(&mut p));
        assert!(take_log().is_empty(), "unchanged owners must not spin");
    }
}

/// The real parked receiver ACKs a shot without consuming either retained owner.
/// A new exact batch publication may keep its already-due deadline (e.g. cancel
/// reopens an idle batch's original eligibility). The timestamp and source alone
/// cannot identify the new publication. No other state or clock changes here.
#[test]
fn parked_batch_same_timestamp_republication_arms_once() {
    let _guard = begin();
    let mut p = parked();
    unsafe {
        install_add(&mut p, DRIVER_START);
        *OWNERS.lock().unwrap() = vec![(Some(900), DELAY_TIMER_SOURCE_MOUNTED_NATIVE_BLOCK)];
        BATCH_AVAILABLE.store(true, Ordering::Relaxed);
        BATCH_WAKE.publish(900);
        assert!(prepare_add(&mut p));
        assert_eq!(take_log(), vec!["program:25:900".to_owned()]);
        assert!(prepare_add(&mut p));
        assert!(take_log().is_empty());
        let old = BATCH_WAKE.publication_for_fixture();
        BATCH_WAKE.publish(900);
        assert_ne!(BATCH_WAKE.publication_for_fixture(), old);
        assert!(prepare_add(&mut p));
        assert_eq!(take_log(), vec!["program:25:900".to_owned()],
            "the same timestamp belonged to a new exact batch publication");
        assert!(prepare_add(&mut p));
        assert!(take_log().is_empty(), "the new publication arms once");
    }
}

/// #658 (KVM 47825354837): a Call the parked AddDevice turn admitted ran the syscall-tail
/// pump. Its unselected redrive started storahci, E1000 and bochsmp while Disk's AddDevice
/// was parked, and the turn's parent restore was refused from then on.
#[test]
fn a_parked_add_device_turn_keeps_every_other_batch_start_unentered() {
    let _guard = begin();
    let mut p = parked();
    unsafe {
        install_add(&mut p, DRIVER_START);
        {
            let _pump = batch_drive(false);
            assert!(!start_dispatched(),
                "the admitted Call's pump started another batch during the AddDevice turn");
        }
        {
            let _owner = batch_drive(true);
            assert!(start_dispatched(), "the turn owner's drive starts its own devnode");
            {
                let _nested = batch_drive(false);
                assert!(!start_dispatched(),
                    "a pump nested in the owner's drive inherited the owner's standing");
            }
            assert!(start_dispatched(), "the owner's standing is restored after the nested drive");
        }
        assert!(!deferred_start_wake(), "a deferred START is not due while the turn is held");
        assert!(add_owner(&p) == Some(DRIVER_START));
    }
}

#[test]
fn the_turn_release_admits_the_deferred_start_and_wakes_it_once() {
    let _guard = begin();
    let mut p = parked();
    unsafe {
        install_add(&mut p, DRIVER_START);
        {
            let _pump = batch_drive(false);
            assert!(!start_dispatched());
        }
        assert_eq!(release_add(&mut p, DRIVER_START), Ok(()));
        assert!(deferred_start_wake(), "the release must redrive the deferred START");
        assert!(!deferred_start_wake(), "the wake is consumed once");
        let _pump = batch_drive(false);
        assert!(start_dispatched(), "the deferred START is admitted after the turn");
        assert!(!deferred_start_wake(), "an admitted START raises no wake");
    }
}

/// #850 (KVM 51621956629): a CONNECT callback was parked when the same pump started pci and
/// serial. Serial's START held a newer receive scope, so the callback could not restore under
/// it, and the root drives no START child while a callback is unsettled.
#[test]
fn an_unsettled_queued_callback_keeps_every_start_unentered() {
    let _guard = begin();
    let mut p = parked();
    let callback = Selector { claim: 1, reply: 70 };
    unsafe {
        *driver_launch::ACTION.lock().unwrap() = Some(Action::NeedsChild(callback));
        driver_launch::UNSETTLED.store(true, Ordering::Relaxed);
        for turn_owner in [false, true] {
            let _drive = batch_drive(turn_owner);
            assert!(!start_dispatched(), "a START began over the unsettled callback");
        }
        let permit = ParkedRootQueuedCallbackPermit::retained().expect("exact permit");
        assert!(ensure_queued(&mut p, &permit));
        assert!(!deferred_start_wake(), "a deferred START is not due while the callback runs");

        driver_launch::RETIRED.lock().unwrap().push(1);
        driver_launch::UNSETTLED.store(false, Ordering::Relaxed);
        assert!(!deferred_start_wake(), "the callback's fence is still up");
        assert!(settle_queued(&mut p));
        assert!(deferred_start_wake(), "settling the callback must redrive the deferred START");
        let _pump = batch_drive(false);
        assert!(start_dispatched());
    }
}

/// #700: a queued-callback settlement that spends its budget on real progress has work left
/// and no native completion to follow. The root's next receive must run another pass, once per
/// spent budget, never block as though an owner waited on its own completion.
#[test]
fn a_spent_queued_settlement_budget_is_ready_now_work() {
    let _guard = begin();
    let mut p = parked();
    unsafe {
        install_add(&mut p, DRIVER_START);
        park(&mut p);
        assert!(blocks_now(&mut p), "nothing ready: the parked receive blocks");

        PROGRESSED_TURNS.store(600, Ordering::Relaxed);
        assert!(matches!(settle_queued_callbacks(), ConnectPumpSettlement::Retained));
        park(&mut p);
        assert!(!blocks_now(&mut p), "a spent budget left work: the receive polls");
        assert!(blocks_now(&mut p), "one poll per spent budget, no spin");

        // The next pass spends the budget again on new progress: a new identity, one poll.
        PROGRESSED_TURNS.store(600, Ordering::Relaxed);
        let _ = settle_queued_callbacks();
        park(&mut p);
        assert!(!blocks_now(&mut p), "new progress spent the budget again");
        assert!(blocks_now(&mut p));

        // The settlement finishes within its budget: nothing is ready now.
        let _ = settle_queued_callbacks();
        park(&mut p);
        assert!(blocks_now(&mut p), "a finished settlement leaves no ready work");
    }
}

/// The same spent budget with no turn parked: the root's receive must not block either.
#[test]
fn a_spent_queued_settlement_budget_never_blocks_an_unparked_receive() {
    let _guard = begin();
    let mut p = parked();
    unsafe {
        PROGRESSED_TURNS.store(600, Ordering::Relaxed);
        let _ = settle_queued_callbacks();
        assert!(!blocks_now(&mut p), "a spent budget is ready now with no turn parked");
        assert!(blocks_now(&mut p), "one poll per spent budget, no spin");
    }
}

/// #382 S3d: a File or CONNECT pump whose child step found nothing holds the root with no turn
/// parked: the settlement parks it through the retained-owner wait, and a START child's File
/// pump parks there too. Its child becomes runnable by the root's own progress (a lane going
/// idle, a nested child parking), which raises no endpoint event. The receive compares that
/// child decision's inputs while such an owner is held, as a parked turn's does.
#[test]
fn a_held_pump_with_no_turn_parked_wakes_on_its_child_decisions_inputs() {
    let _guard = begin();
    let mut p = parked();
    let polls = |log: &[String]| log.iter().filter(|event| *event == "print:local-child").count();
    let transitions: [(&str, fn(&mut nt_driver_start::LocalChildInputs)); 5] = [
        ("ready", |inputs| inputs.ready |= 1 << 2),
        ("nested-parked", |inputs| inputs.nested_parked += 1),
        ("admission", |inputs| inputs.admission += 1),
        ("execution", |inputs| inputs.execution_busy = !inputs.execution_busy),
        ("fresh-dispatch", |inputs| inputs.fresh_dispatch_busy = !inputs.fresh_dispatch_busy),
    ];
    unsafe {
        for owner in [nt_driver_start::ParkedTurn::FilePump, nt_driver_start::ParkedTurn::ConnectPump] {
            // A fresh owner per pump: its poll receipt is bounded to the first eight wakes.
            p = parked();
            *HELD.lock().unwrap() = Some(owner);
            *LOCAL_CHILD.lock().unwrap() = nt_driver_start::LocalChildInputs::default();
            park(&mut p);
            assert!(blocks(&mut p), "{owner:?}: an unchanged decision blocks");
            for (transition, change) in transitions {
                park(&mut p);
                change(&mut LOCAL_CHILD.lock().unwrap());
                assert!(!blocks(&mut p), "{owner:?} {transition}: the held pump's child stranded");
                assert!(blocks(&mut p), "{owner:?} {transition}: the poll consumed its change");
                assert_eq!(polls(&take_log()), 1, "{owner:?} {transition}");
            }
        }
        assert_eq!(observed(), (false, false), "no turn was parked");
        // Once nothing is held, the root's receive waits for its next event again.
        *HELD.lock().unwrap() = None;
        park(&mut p);
        LOCAL_CHILD.lock().unwrap().admission += 1;
        assert!(blocks(&mut p), "nothing held: the receive blocks");
    }
}
"#;
