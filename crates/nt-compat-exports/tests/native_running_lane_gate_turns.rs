//! KVM 47970263104 (#693): the root exited `idle-receive-running-lane` with the Disk START
//! dispatch running on lane 45 under the AddDevice turn its own owner held. One gate pass
//! redrove that owner's AddDevice parent, which returned; the owner's START then took lane
//! 45. The next pass still used the turn the gate captured before its first pass, so the
//! reserved path refused it (the owner was no longer parked) and the unreserved path refused
//! it (a turn was named). Nothing drove the lane.
//!
//! The rule: the gate captures no parked-turn state. Each pass reads the turns as they are
//! now, and a turn whose owner has left its parked wait ends there, as maintenance ends it.
//!
//! Compile the production gate, its exact START driver and the root's receive entry to the
//! gate, with the pure gate loop from nt-user-host and the START selection from nt-driver-start,
//! against a scripted world.

use std::process::Command;

const RECEIVE: &str = include_str!("../../../components/ntos-executive/src/executor/receive.rs");
const SERVICE: &str = include_str!("../../../components/ntos-executive/src/service_sec_image.rs");
const PUMP: &str = include_str!("../../../crates/nt-user-host/src/component_pump.rs");
const PREREQUISITE: &str =
    include_str!("../../../crates/nt-driver-start/src/add_device_start_prerequisite.rs");
const POLICY: &str = include_str!("../../../crates/nt-driver-start/src/add_device_root_policy.rs");

/// One item, from its doc comment and attributes to its closing brace.
fn item(source: &str, declaration: &str) -> String {
    let found = source
        .find(declaration)
        .unwrap_or_else(|| panic!("`{declaration}`"));
    let mut start = source[..found].rfind('\n').map_or(0, |at| at + 1);
    while let Some(above) = source[..start.saturating_sub(1)].rfind('\n') {
        let line = source[above + 1..start - 1].trim_start();
        if !(line.starts_with("///") || line.starts_with("#[")) {
            break;
        }
        start = above + 1;
    }
    let end = source[start..].find("\n}\n").expect("end of item") + start + 3;
    source[start..end]
        .replace("pub(super) ", "pub(crate) ")
        .replace("#[track_caller]\n", "")
}

#[test]
fn a_turn_whose_owner_left_its_wait_never_leaves_its_running_start_undriven() {
    let production = [
        item(RECEIVE, "pub(super) unsafe fn drive_running_lane("),
        item(RECEIVE, "pub(super) enum QueuedSettlement {"),
        item(RECEIVE, "pub(super) unsafe fn settle_queued_callbacks_before_receive("),
        item(SERVICE, "unsafe fn running_lane_gate("),
        item(SERVICE, "unsafe fn drive_exact_running_start_parent("),
        item(SERVICE, "unsafe fn current_add_device_turn("),
        item(SERVICE, "pub(crate) struct ParkedRootAddDevicePermit<'a> {"),
        item(SERVICE, "impl<'a> ParkedRootAddDevicePermit<'a> {"),
    ]
    .join("\n");
    let gate_loop = [
        item(PUMP, "pub enum RunningLaneGate {"),
        item(PUMP, "pub fn drive_running_lane_before_idle_receive<L, B>("),
    ]
    .join("\n");
    let selection = [
        item(PREREQUISITE, "pub struct StartChildCandidate {"),
        item(PREREQUISITE, "pub enum AddDeviceStartPrerequisite {"),
        item(
            PREREQUISITE,
            "pub fn select_running_lane_start_parent<O: Copy + Eq>(",
        ),
        item(PREREQUISITE, "pub fn select_exact_running_start_parent("),
        item(
            PREREQUISITE,
            "pub fn select_running_start_after_cross_lane_defer(",
        ),
        item(POLICY, "pub enum ParkedAddDeviceDisposition {"),
    ]
    .join("\n");
    let fixture = format!(
        "{SUPPORT}\nmod nt_user_host {{ pub mod component_pump {{\nuse std::ops::ControlFlow;\n{gate_loop}\n}} }}\n\
         mod nt_driver_start {{\nuse crate::PeerRoute;\n{selection}\n}}\n{production}\n{CASES}"
    );
    let directory = std::env::temp_dir().join(format!(
        "nt-running-lane-gate-turns-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos(),
    ));
    std::fs::create_dir(&directory).unwrap();
    struct Remove(std::path::PathBuf);
    impl Drop for Remove {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    let _remove = Remove(directory.clone());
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
    assert!(
        compiled.status.success(),
        "running-lane gate fixture compile:\n{}",
        String::from_utf8_lossy(&compiled.stderr)
    );
    let run = Command::new(&binary)
        .arg("--test-threads=1")
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&run.stdout);
    assert!(
        run.status.success(),
        "running-lane gate regression:\n{}{}",
        stdout,
        String::from_utf8_lossy(&run.stderr)
    );
    assert!(
        stdout.contains("test result: ok. 16 passed"),
        "every case ran:\n{stdout}"
    );
}

/// The invariant itself: the gate is handed the parked turns, never a turn read from them, and
/// each pass reads the AddDevice turn before it chooses a START driver.
#[test]
fn the_running_lane_gate_takes_no_snapshot_of_the_parked_turns() {
    let entry = item(RECEIVE, "pub(super) unsafe fn drive_running_lane(");
    assert!(entry.contains("&mut ingress.parked_turns, &mut ingress.root_start_prerequisite"));
    assert!(
        !entry.contains("parked_turns.add_device()"),
        "no turn read before the gate"
    );
    let gate = item(SERVICE, "unsafe fn running_lane_gate(");
    let signature = &gate[..gate.find(") -> ").expect("gate signature")];
    assert!(signature.contains("turns: &mut ParkedTurns,"));
    assert!(
        !signature.contains("RootAddDeviceOwner"),
        "the gate takes no turn value"
    );
    assert!(
        !gate.contains("turns.add_device()"),
        "the gate reads the turn only per pass"
    );
    let pass = &gate[gate.find("passes += 1;").expect("pass")..];
    let read = pass
        .find("let add_device = current_add_device_turn(turns, prerequisite, handler);")
        .expect("each pass reads the turn as it is now");
    for driver in [
        "settle_queued_callbacks_before_receive()",
        "drive_exact_running_start_parent(",
        "redrive_flat_root_add_device_selected(",
    ] {
        assert!(
            read < pass.find(driver).unwrap(),
            "`{driver}` after the pass reads the turn"
        );
    }
}

const SUPPORT: &str = r#"
use std::ops::ControlFlow;
use std::sync::Mutex;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PeerRoute(u64);
impl PeerRoute { pub fn badge(self) -> u64 { self.0 } }

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Lane { pub index: u16, pub generation: u64 }
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Dispatch(u64);
#[derive(Clone, Copy, Debug)]
pub struct RunningSnapshot {
    pub lane: Lane,
    pub route: Option<PeerRoute>,
    pub dispatch: Option<Dispatch>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Turn { Next, Exit }
/// No settlement fault arises in this fixture (#382 S3a).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum SettlementFault {}
impl SettlementFault {
    const fn reason(self) -> &'static [u8] { match self {} }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ConnectPumpSettlement { Settled, AwaitingLocalChild, RetryableRestore, Retained, Blocked, Fault(SettlementFault) }
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RootAddDeviceOwner { DriverStart(u64) }
pub struct RootStartPrerequisite;

/// Where the turn's owner is.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Stage { AddDevice, Start }

/// The maintenance selector's boundary is scripted here. Its actual retained
/// scheduler witness and durable Reply ownership are covered by the owner fixture.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum MaintenanceWitness { PostReceive, WaitingForPage, Fenced }
#[derive(Clone, Copy)]
struct MaintenanceOwner {
    running: RunningSnapshot,
    witness: MaintenanceWitness,
    due_at: u64,
    progresses: bool,
}

/// A GUI copyout row retained on pool Busy, scripted at its owner's boundary.
#[derive(Clone, Copy)]
struct GuiCopyoutOwner {
    running: RunningSnapshot,
    due_at: u64,
    fenced: bool,
    progresses: bool,
}

struct State {
    running: Option<RunningSnapshot>,
    receives: u64,
    stage: Stage,
    /// The owner's AddDevice parent is ready for its retry.
    retry_parent: bool,
    fence: bool,
    /// What the queued callbacks settle to, and whether that settlement retires the lane.
    queued: ConnectPumpSettlement,
    queued_retires_lane: bool,
    connect: ConnectPumpSettlement,
    queued_settled: bool,
    connect_settled: bool,
    maintenance: Vec<MaintenanceOwner>,
    gui: Vec<GuiCopyoutOwner>,
    /// The dispatches whose wait is kept until the ingress admits it.
    waits: Vec<RunningSnapshot>,
    effects: Vec<&'static str>,
}
static STATE: Mutex<State> = Mutex::new(State {
    running: None, receives: 0, stage: Stage::AddDevice, retry_parent: false, fence: false,
    queued: ConnectPumpSettlement::Settled, queued_retires_lane: false,
    connect: ConnectPumpSettlement::Settled, queued_settled: false, connect_settled: false,
    maintenance: Vec::new(), gui: Vec::new(), waits: Vec::new(), effects: Vec::new(),
});
fn state() -> std::sync::MutexGuard<'static, State> {
    STATE.lock().unwrap_or_else(|poison| poison.into_inner())
}
fn effect(name: &'static str) { state().effects.push(name); }

const OWNER: RootAddDeviceOwner = RootAddDeviceOwner::DriverStart(4);
const ADD_DEVICE_LANE: RunningSnapshot = RunningSnapshot {
    lane: Lane { index: 17, generation: 1 }, route: Some(PeerRoute(997)), dispatch: Some(Dispatch(1696)),
};
const START_LANE: RunningSnapshot = RunningSnapshot {
    lane: Lane { index: 45, generation: 1 }, route: Some(PeerRoute(1025)), dispatch: Some(Dispatch(1706)),
};
const OTHER_LANE: RunningSnapshot = RunningSnapshot {
    lane: Lane { index: 99, generation: 1 }, route: Some(PeerRoute(5)), dispatch: Some(Dispatch(7)),
};
const MAINTENANCE_LANE: RunningSnapshot = RunningSnapshot {
    lane: Lane { index: 48, generation: 1 },
    route: Some(PeerRoute(1_152_921_504_606_847_028)), dispatch: Some(Dispatch(302_846)),
};
/// KVM 51549154070: the lane, route and dispatch the root stopped on.
const GUI_LANE: RunningSnapshot = RunningSnapshot {
    lane: Lane { index: 50, generation: 1 },
    route: Some(PeerRoute(1_152_921_504_606_847_030)), dispatch: Some(Dispatch(364_586)),
};
const CLOCK: u64 = 100;
const RETRY_DUE: u64 = CLOCK + 1_600_000;
const START_TICKET: u64 = 20;

pub struct ParkedTurns { add_device: Option<RootAddDeviceOwner> }
impl ParkedTurns {
    pub fn add_device(&self) -> Option<RootAddDeviceOwner> { self.add_device }
}
pub struct Ingress {
    parked_turns: ParkedTurns,
    root_start_prerequisite: Option<RootStartPrerequisite>,
}
pub struct ExecNtHandler;
#[derive(Default)]
pub struct LoopExit { stop: u64, stop_ssn: u64, reason: Option<&'static [u8]> }
impl LoopExit { fn record(&mut self, reason: &'static [u8]) { self.reason = Some(reason); } }
mod nt_status {
    pub struct NtStatus;
    impl NtStatus { pub const DEVICE_BUSY: Self = Self; pub fn raw(self) -> i32 { 0x80000011u32 as i32 } }
}
fn print_str(_: &[u8]) {}
fn print_u64(_: u64) {}
unsafe fn trace_running_lane_transitions() {}

pub struct Snapshot { pub add_device_exclusive: bool, pub queued_callback_exclusive: bool }
fn parked_turn_snapshot() -> Snapshot {
    Snapshot { add_device_exclusive: state().fence, queued_callback_exclusive: false }
}
/// Production: the same reservation ends its turn and lowers the published fence.
unsafe fn release_root_add_device_turn(
    current: &mut ParkedTurns,
    owner: RootAddDeviceOwner,
) -> Result<(), &'static [u8]> {
    if current.add_device != Some(owner) { return Err(b"add-device-settle"); }
    effect("release-turn");
    current.add_device = None;
    state().fence = false;
    Ok(())
}
fn root_add_device_owner_exact_present(_: &ExecNtHandler, owner: RootAddDeviceOwner) -> bool {
    owner == OWNER
}
fn root_add_device_still_parked(_: &ExecNtHandler, owner: RootAddDeviceOwner) -> bool {
    owner == OWNER && state().stage == Stage::AddDevice
}
fn root_add_device_disposition(_: &ExecNtHandler, owner: RootAddDeviceOwner)
    -> Option<(nt_driver_start::ParkedAddDeviceDisposition, u64)>
{
    let state = state();
    (owner == OWNER && state.stage == Stage::AddDevice).then(|| (if state.retry_parent {
        nt_driver_start::ParkedAddDeviceDisposition::RetryParent
    } else {
        nt_driver_start::ParkedAddDeviceDisposition::AwaitOwnWake
    }, 0))
}
/// The owner's AddDevice parent returns on its lane; its START enters on the filter's lane.
unsafe fn redrive_flat_root_add_device_selected(_: &mut ExecNtHandler, _: RootAddDeviceOwner) {
    effect("redrive-add-device");
    let mut state = state();
    if state.stage == Stage::AddDevice && state.retry_parent {
        state.receives += 1;
        state.stage = Stage::Start;
        state.running = Some(START_LANE);
    }
}
fn print_root_add_device_owner(_: &ExecNtHandler, _: RootAddDeviceOwner) {}
/// The queue owner's settlement, scripted. A settlement other than `Settled` is logged.
fn settle_queued_callbacks() -> ConnectPumpSettlement {
    let mut state = state();
    let settlement = state.queued;
    state.queued_settled = settlement == ConnectPumpSettlement::Settled;
    if settlement != ConnectPumpSettlement::Settled {
        state.effects.push("settle-queued");
        if state.queued_retires_lane {
            state.receives += 1;
            state.running = None;
        }
    }
    settlement
}
#[derive(Clone, Copy)]
pub struct DeferredRunningLane;
impl DeferredRunningLane {
    fn matches_current(self, _: &RunningSnapshot) -> bool { false }
}
unsafe fn settle_suspended_connect_pumps_with_defer()
    -> (ConnectPumpSettlement, Option<DeferredRunningLane>)
{
    let mut state = state();
    let settlement = state.connect;
    state.connect_settled = settlement == ConnectPumpSettlement::Settled;
    if !state.connect_settled { state.effects.push("settle-connect"); }
    (settlement, None)
}
mod loop_receive {
    pub(crate) use crate::{settle_queued_callbacks_before_receive, QueuedSettlement};
}
/// No queued callback here owns a yielded child's running dispatch.
struct ParkedRootQueuedCallbackPermit;
impl ParkedRootQueuedCallbackPermit {
    fn retained() -> Option<Self> { None }
}
unsafe fn queued_child_yield_owns_dispatch(_: &ParkedRootQueuedCallbackPermit) -> bool {
    panic!("no permit is retained")
}
fn trace_running_lane_gate(_: &RunningSnapshot, _: u64, _: bool) {}
fn trace_unreserved_running_start(_: u64, _: u64, _: u64, _: u64) {}
fn trace_cross_lane_running_start_refusal(_: ConnectPumpSettlement, _: bool, _: u64, _: u64, _: u64) {}

mod ipc_message {
    pub struct SavedMessageBuffer;
    impl SavedMessageBuffer { pub fn capture() -> Self { Self } }
}
mod nested_restore_owner {
    pub fn trace_running_lane_owner(_: &crate::RunningSnapshot) {}
}
mod root_maintenance_owner {
    pub fn trace_running_lane_owner(_: &crate::RunningSnapshot) {}
}
mod callback_wait_retention {
    /// Every kept wait is admitted; the lane of a running one stops there.
    pub unsafe fn retry_callback_waits(_: &mut crate::ExecNtHandler) -> usize {
        let mut state = crate::state();
        let waits = std::mem::take(&mut state.waits);
        for wait in &waits {
            state.effects.push("admit-wait");
            if state.running.is_some_and(|running| running.dispatch == wait.dispatch) {
                state.running = None;
            }
        }
        waits.len()
    }
}
mod component_resume {
    use crate::{state, ExecNtHandler, MaintenanceWitness, RunningSnapshot, CLOCK};

    /// The row retained at the exact running dispatch, whatever its retry deadline.
    pub unsafe fn redrive_exact_running_gui_copyout(
        _: *mut ExecNtHandler,
        running: &RunningSnapshot,
    ) -> bool {
        let mut state = state();
        assert!(state.queued_settled && state.connect_settled,
            "the gate must first settle both existing lower-level owners");
        let mut exact = state.gui.iter().filter(|owner|
            owner.running.lane == running.lane && owner.running.dispatch == running.dispatch
                && !owner.fenced);
        let Some(owner) = exact.next().copied() else { return false; };
        if exact.next().is_some() { return false; }
        state.effects.push("gui-copyout");
        if owner.progresses {
            state.receives += 1;
            state.running = None;
        }
        true
    }

    /// A positive owner receipt is scoped to the exact running dispatch and its
    /// retained scheduler receive, irrespective of the ordinary retry deadline.
    pub unsafe fn redrive_exact_running_root_maintenance(
        _: *mut ExecNtHandler,
        running: &RunningSnapshot,
    ) -> bool {
        let mut state = state();
        assert!(state.queued_settled && state.connect_settled,
            "the gate must first settle both existing lower-level owners");
        let mut exact = state.maintenance.iter().filter(|owner|
            owner.running.lane == running.lane
                && owner.running.route == running.route
                && owner.running.dispatch == running.dispatch
                && owner.witness != MaintenanceWitness::Fenced);
        let Some(owner) = exact.next().copied() else { return false; };
        if exact.next().is_some() { return false; }
        assert!(owner.due_at > CLOCK, "the fixture bypasses only this running owner's future retry");
        state.effects.push("maintenance-parent");
        if owner.progresses {
            state.receives += 1;
            state.running = None;
        }
        true
    }
}
mod spawn_hosts { pub mod shared_ingress { pub mod owner { pub mod runtime {
    pub use crate::RunningSnapshot;
    pub struct Hold { pub running: Option<RunningSnapshot> }
    pub fn outer_boundary_ready() -> bool { false }
    pub fn hold_snapshot() -> Hold { Hold { running: crate::state().running } }
    pub fn lane_receives() -> u64 { crate::state().receives }
}}}}
mod driver_launch {
    use crate::{state, effect, nt_driver_start::StartChildCandidate, PeerRoute, RunningSnapshot};
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub enum ExactStartPrerequisiteProgress { Blocked, Retained, Returned }
    pub fn redrive_entered_hosted_connect_completions() {}
    /// The START's kept parent owns the running filter lane's next receive.
    pub unsafe fn running_start_parent_candidates(running: &RunningSnapshot)
        -> Option<[StartChildCandidate; 2]>
    {
        let route = running.route?;
        let empty = StartChildCandidate {
            ticket: 0, route, child_ready: false, parent_retryable: false, refused_at_epoch: None,
        };
        let mut candidates = [empty; 2];
        if running.lane == crate::START_LANE.lane {
            candidates[0] = StartChildCandidate { ticket: crate::START_TICKET, parent_retryable: true,
                ..empty };
        }
        Some(candidates)
    }
    /// Production checks the turn again and takes the START parent's own receive.
    pub unsafe fn run_one_exact_running_start_parent_step(
        ticket: u64,
        _: PeerRoute,
        _: &RunningSnapshot,
        mut exact: impl FnMut() -> bool,
    ) -> ExactStartPrerequisiteProgress {
        if ticket != crate::START_TICKET || !exact() {
            return ExactStartPrerequisiteProgress::Blocked;
        }
        effect("start-parent");
        let mut state = state();
        state.receives += 1;
        state.running = None;
        ExactStartPrerequisiteProgress::Returned
    }
    pub fn pending_start_parent_retryable() -> bool { false }
    pub unsafe fn drive_kept_pumps() -> u32 { 0 }
    pub fn trace_kept_start_owners_for_running_route(_: PeerRoute) -> bool { false }
}
"#;

const CASES: &str = r#"
static TEST_LOCK: Mutex<()> = Mutex::new(());

struct Outcome {
    flow: ControlFlow<Turn, ()>,
    reason: Option<&'static [u8]>,
    turn: Option<RootAddDeviceOwner>,
    prerequisite: bool,
    fence: bool,
    effects: Vec<&'static str>,
}

fn gate(running: RunningSnapshot, retry_parent: bool) -> Outcome {
    gate_queued(running, retry_parent, ConnectPumpSettlement::Settled, false)
}

fn gate_queued(
    running: RunningSnapshot, retry_parent: bool, queued: ConnectPumpSettlement,
    queued_retires_lane: bool,
) -> Outcome {
    {
        let mut state = state();
        state.queued = queued;
        state.queued_retires_lane = queued_retires_lane;
        state.connect = ConnectPumpSettlement::Settled;
        state.queued_settled = false;
        state.connect_settled = false;
        state.maintenance.clear();
        state.gui.clear();
        state.running = Some(running);
        state.receives = 0;
        state.stage = Stage::AddDevice;
        state.retry_parent = retry_parent;
        state.fence = true;
        state.effects.clear();
    }
    let mut ingress = Ingress {
        parked_turns: ParkedTurns { add_device: Some(OWNER) },
        root_start_prerequisite: Some(RootStartPrerequisite),
    };
    let mut exit = LoopExit::default();
    let flow = unsafe { drive_running_lane(&mut ingress, &mut ExecNtHandler, &mut exit) };
    let (fence, effects) = {
        let mut state = state();
        (state.fence, std::mem::take(&mut state.effects))
    };
    Outcome {
        flow,
        reason: exit.reason,
        turn: ingress.parked_turns.add_device(),
        prerequisite: ingress.root_start_prerequisite.is_some(),
        fence,
        effects,
    }
}

fn named(reason: Option<&'static [u8]>) -> Option<String> {
    reason.map(|reason| String::from_utf8_lossy(reason).into_owned())
}

fn maintenance_gate(
    owners: &[MaintenanceOwner], queued: ConnectPumpSettlement, connect: ConnectPumpSettlement,
) -> Outcome {
    owned_gate(MAINTENANCE_LANE, owners, &[], queued, connect)
}

fn gui_gate(owners: &[GuiCopyoutOwner], connect: ConnectPumpSettlement) -> Outcome {
    owned_gate(GUI_LANE, &[], owners, ConnectPumpSettlement::Settled, connect)
}

fn owned_gate(
    running: RunningSnapshot, maintenance: &[MaintenanceOwner], gui: &[GuiCopyoutOwner],
    queued: ConnectPumpSettlement, connect: ConnectPumpSettlement,
) -> Outcome {
    {
        let mut state = state();
        state.queued = queued;
        state.queued_retires_lane = false;
        state.connect = connect;
        state.queued_settled = false;
        state.connect_settled = false;
        state.maintenance = maintenance.to_vec();
        state.gui = gui.to_vec();
        state.running = Some(running);
        state.receives = 0;
        state.stage = Stage::Start;
        state.retry_parent = false;
        state.fence = false;
        state.effects.clear();
    }
    let mut ingress = Ingress {
        parked_turns: ParkedTurns { add_device: None },
        root_start_prerequisite: None,
    };
    let mut exit = LoopExit::default();
    let flow = unsafe { drive_running_lane(&mut ingress, &mut ExecNtHandler, &mut exit) };
    let (fence, effects) = {
        let mut state = state();
        (state.fence, std::mem::take(&mut state.effects))
    };
    Outcome {
        flow,
        reason: exit.reason,
        turn: ingress.parked_turns.add_device(),
        prerequisite: ingress.root_start_prerequisite.is_some(),
        fence,
        effects,
    }
}

fn maintenance_owner(witness: MaintenanceWitness) -> MaintenanceOwner {
    MaintenanceOwner { running: MAINTENANCE_LANE, witness, due_at: RETRY_DUE, progresses: true }
}

/// KVM 51289568462: a renewed maintenance receive still owns lane 48, with its
/// ordinary retry deferred. The exact continuation must run before idle receive.
#[test]
fn future_due_post_receive_maintenance_owner_drives_its_running_lane() {
    let _guard = TEST_LOCK.lock().unwrap_or_else(|poison| poison.into_inner());
    let foreign_due = MaintenanceOwner { running: OTHER_LANE, due_at: CLOCK,
        ..maintenance_owner(MaintenanceWitness::PostReceive) };
    let outcome = maintenance_gate(
        &[foreign_due, maintenance_owner(MaintenanceWitness::PostReceive)],
        ConnectPumpSettlement::Settled, ConnectPumpSettlement::Settled,
    );
    assert_eq!(named(outcome.reason), None);
    assert!(matches!(outcome.flow, ControlFlow::Continue(())));
    assert_eq!(outcome.effects, ["maintenance-parent"], "only the running owner may run");
}

#[test]
fn future_due_maintenance_owner_waiting_for_page_drives_its_running_lane() {
    let _guard = TEST_LOCK.lock().unwrap_or_else(|poison| poison.into_inner());
    let outcome = maintenance_gate(&[maintenance_owner(MaintenanceWitness::WaitingForPage)],
        ConnectPumpSettlement::Settled, ConnectPumpSettlement::Settled);
    assert_eq!(named(outcome.reason), None);
    assert!(matches!(outcome.flow, ControlFlow::Continue(())));
    assert_eq!(outcome.effects, ["maintenance-parent"]);
}

#[test]
fn maintenance_owner_for_other_dispatch_or_fenced_witness_never_drives() {
    let _guard = TEST_LOCK.lock().unwrap_or_else(|poison| poison.into_inner());
    let foreign = MaintenanceOwner {
        running: RunningSnapshot { dispatch: Some(Dispatch(302_847)), ..MAINTENANCE_LANE },
        ..maintenance_owner(MaintenanceWitness::PostReceive)
    };
    let outcome = maintenance_gate(&[foreign, maintenance_owner(MaintenanceWitness::Fenced)],
        ConnectPumpSettlement::Settled, ConnectPumpSettlement::Settled);
    assert_eq!(named(outcome.reason).as_deref(), Some("idle-receive-running-lane"));
    assert!(matches!(outcome.flow, ControlFlow::Break(Turn::Exit)));
    assert!(outcome.effects.is_empty());
}

#[test]
fn maintenance_owner_that_makes_no_receive_progress_still_stops_the_root() {
    let _guard = TEST_LOCK.lock().unwrap_or_else(|poison| poison.into_inner());
    let owner = MaintenanceOwner { progresses: false,
        ..maintenance_owner(MaintenanceWitness::WaitingForPage) };
    let outcome = maintenance_gate(&[owner],
        ConnectPumpSettlement::Settled, ConnectPumpSettlement::Settled);
    assert_eq!(named(outcome.reason).as_deref(), Some("idle-receive-running-lane"));
    assert!(matches!(outcome.flow, ControlFlow::Break(Turn::Exit)));
    assert_eq!(outcome.effects, ["maintenance-parent"], "one attempted owner is not evidence of progress");
}

#[test]
fn unsettled_queued_or_connect_owner_defers_even_exact_maintenance() {
    let _guard = TEST_LOCK.lock().unwrap_or_else(|poison| poison.into_inner());
    let owner = maintenance_owner(MaintenanceWitness::PostReceive);
    let queued = maintenance_gate(&[owner],
        ConnectPumpSettlement::Blocked, ConnectPumpSettlement::Settled);
    assert_eq!(named(queued.reason).as_deref(), Some("queued-callback-blocked"));
    assert_eq!(queued.effects, ["settle-queued"]);
    let connect = maintenance_gate(&[owner],
        ConnectPumpSettlement::Settled, ConnectPumpSettlement::Retained);
    assert_eq!(named(connect.reason).as_deref(), Some("idle-receive-running-lane"));
    assert_eq!(connect.effects, ["settle-connect"]);
}

const GUI_OWNER: GuiCopyoutOwner =
    GuiCopyoutOwner { running: GUI_LANE, due_at: CLOCK, fenced: false, progresses: true };

/// KVM 51549154070: a GUI copyout retained inside a user callback left lane 50 running, and
/// the root's next receive found no owner for it. Its exact row must run before that receive,
/// also when an earlier refusal deferred its ordinary retry.
#[test]
fn a_retained_gui_copyout_drives_its_running_lane() {
    let _guard = TEST_LOCK.lock().unwrap_or_else(|poison| poison.into_inner());
    for due_at in [CLOCK, RETRY_DUE] {
        let outcome = gui_gate(&[GuiCopyoutOwner { due_at, ..GUI_OWNER }],
            ConnectPumpSettlement::Settled);
        assert_eq!(named(outcome.reason), None, "the running lane has an owner: no exit");
        assert!(matches!(outcome.flow, ControlFlow::Continue(())));
        assert_eq!(outcome.effects, ["gui-copyout"]);
    }
}

#[test]
fn a_gui_copyout_of_another_dispatch_or_a_fenced_one_never_drives() {
    let _guard = TEST_LOCK.lock().unwrap_or_else(|poison| poison.into_inner());
    let foreign = GuiCopyoutOwner {
        running: RunningSnapshot { dispatch: Some(Dispatch(364_585)), ..GUI_LANE }, ..GUI_OWNER };
    let outcome = gui_gate(&[foreign, GuiCopyoutOwner { fenced: true, ..GUI_OWNER }],
        ConnectPumpSettlement::Settled);
    assert_eq!(named(outcome.reason).as_deref(), Some("idle-receive-running-lane"));
    assert!(outcome.effects.is_empty());
}

#[test]
fn a_gui_copyout_that_makes_no_receive_progress_still_stops_the_root() {
    let _guard = TEST_LOCK.lock().unwrap_or_else(|poison| poison.into_inner());
    let outcome = gui_gate(&[GuiCopyoutOwner { progresses: false, ..GUI_OWNER }],
        ConnectPumpSettlement::Settled);
    assert_eq!(named(outcome.reason).as_deref(), Some("idle-receive-running-lane"));
    assert_eq!(outcome.effects, ["gui-copyout"], "one attempt is not evidence of progress");
}

#[test]
fn an_unsettled_connect_owner_defers_a_gui_copyout() {
    let _guard = TEST_LOCK.lock().unwrap_or_else(|poison| poison.into_inner());
    let outcome = gui_gate(&[GUI_OWNER], ConnectPumpSettlement::Retained);
    assert_eq!(named(outcome.reason).as_deref(), Some("idle-receive-running-lane"));
    assert_eq!(outcome.effects, ["settle-connect"]);
}

/// KVM 52003066670: a killed program's callback was failed and win32k went on into a wait. The
/// wait was kept for the next pass, and the root's receive came first.
#[test]
fn a_kept_callback_wait_is_admitted_before_the_receive() {
    let _guard = TEST_LOCK.lock().unwrap_or_else(|poison| poison.into_inner());
    state().waits = vec![OTHER_LANE];
    let outcome = gui_gate(&[], ConnectPumpSettlement::Settled);
    assert_eq!(named(outcome.reason).as_deref(), Some("idle-receive-running-lane"),
        "the wait of another lane does not account for this one");
    assert_eq!(outcome.effects, ["admit-wait"]);
    state().waits = vec![GUI_LANE];
    let outcome = gui_gate(&[], ConnectPumpSettlement::Settled);
    assert_eq!(named(outcome.reason), None);
    assert!(matches!(outcome.flow, ControlFlow::Continue(())));
    assert_eq!(outcome.effects, ["admit-wait"]);
}

/// The admission of another lane's wait does not take the running lane's own owner away.
#[test]
fn the_running_lanes_owner_still_runs_after_another_lanes_wait() {
    let _guard = TEST_LOCK.lock().unwrap_or_else(|poison| poison.into_inner());
    state().waits = vec![OTHER_LANE];
    let outcome = gui_gate(&[GUI_OWNER], ConnectPumpSettlement::Settled);
    assert_eq!(named(outcome.reason), None);
    assert_eq!(outcome.effects, ["admit-wait", "gui-copyout"]);
}

/// KVM 47970263104: the turn's owner left AddDevice in one pass and its START took lane 45.
#[test]
fn a_start_the_turns_own_owner_entered_is_driven_after_its_turn_ends() {
    let _guard = TEST_LOCK.lock().unwrap_or_else(|poison| poison.into_inner());
    let outcome = gate(ADD_DEVICE_LANE, true);
    assert_eq!(named(outcome.reason), None, "the running START has an owner: no exit");
    assert!(matches!(outcome.flow, ControlFlow::Continue(())));
    assert_eq!(outcome.turn, None, "the owner left its AddDevice wait: its turn ended");
    assert!(!outcome.fence && !outcome.prerequisite, "ended as maintenance ends it");
    assert_eq!(outcome.effects, ["redrive-add-device", "release-turn", "start-parent"]);
}

/// The reserved path is unchanged: a parked owner's turn stays, and the exact START parent
/// on the running lane is driven under it.
#[test]
fn a_parked_owner_keeps_its_turn_while_the_running_start_is_driven() {
    let _guard = TEST_LOCK.lock().unwrap_or_else(|poison| poison.into_inner());
    let outcome = gate(START_LANE, false);
    assert_eq!(named(outcome.reason), None);
    assert_eq!(outcome.turn, Some(OWNER));
    assert!(outcome.fence && outcome.prerequisite);
    assert_eq!(outcome.effects, ["start-parent"]);
}

/// A lane with no owner is still reported, never waited on.
#[test]
fn a_lane_no_owner_drives_still_stops_the_root() {
    let _guard = TEST_LOCK.lock().unwrap_or_else(|poison| poison.into_inner());
    let outcome = gate(OTHER_LANE, false);
    assert!(matches!(outcome.flow, ControlFlow::Break(Turn::Exit)));
    assert_eq!(named(outcome.reason).as_deref(), Some("idle-receive-running-lane"));
    assert_eq!(outcome.turn, Some(OWNER), "an exit changes no turn");
}

/// A `Blocked` queued settlement is a proven stop. At the queued fence's receive preparation it
/// is the exit `queued-callback-blocked`; the gate's pass must be the same exit, not an
/// `idle-receive-running-lane` that names the wrong owner. The source here: a resumed child's
/// pump came back with a step it does not own, so the row keeps both and settles `Blocked`.
#[test]
fn a_blocked_queued_settlement_stops_the_root_with_its_own_reason() {
    let _guard = TEST_LOCK.lock().unwrap_or_else(|poison| poison.into_inner());
    let outcome = gate_queued(OTHER_LANE, false, ConnectPumpSettlement::Blocked, false);
    assert!(matches!(outcome.flow, ControlFlow::Break(Turn::Exit)));
    assert_eq!(named(outcome.reason).as_deref(), Some("queued-callback-blocked"));
    assert_eq!(outcome.effects, ["settle-queued"], "nothing runs after a proven stop");
    assert_eq!(outcome.turn, Some(OWNER), "an exit changes no turn");
}

/// The same `Blocked` settlement, where the settlement's own progress retired the lane. The
/// gate then saw an idle root and the receive went ahead: the stop was discarded.
#[test]
fn a_blocked_queued_settlement_is_never_discarded() {
    let _guard = TEST_LOCK.lock().unwrap_or_else(|poison| poison.into_inner());
    let outcome = gate_queued(OTHER_LANE, false, ConnectPumpSettlement::Blocked, true);
    assert!(matches!(outcome.flow, ControlFlow::Break(Turn::Exit)),
        "a Blocked settlement never lets the receive go ahead");
    assert_eq!(named(outcome.reason).as_deref(), Some("queued-callback-blocked"));
    assert_eq!(outcome.effects, ["settle-queued"]);
}
"#;
