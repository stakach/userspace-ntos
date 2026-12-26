//! #382 step C: a parked queued-callback turn admits an unrelated Call, as an AddDevice turn
//! does (#420). It defers only what the root defers for every Call (a win32k Call while the
//! shared publication is busy, any Call while the registry journal owns the volume), and the
//! selected Receive child still returns to its exact ingress owner under the callback permit.
//!
//! A callback still unsettled but unable to park (a `Retained` settlement) applies the same
//! policy to a Call delivered meanwhile, so the root's next receive cannot replace it. So does
//! a `Retained` settlement under a parked AddDevice turn: a Call it returned to its row would be
//! delivered again by the very next receive, and the root would spin without blocking.
//!
//! #382 S2: a `Retained` CONNECT or File pump holds the root the same way. Its Call delivered
//! meanwhile runs, or returns to its row under the held owner's permit when it is that owner's
//! own selected Receive child. The root received over it instead, which quarantined the
//! unrelated Call's Reply. A Retained wait that names no held owner is a refusal, not a receive.
//!
//! Compile the production `park_queued_callback_root_receive`, `wait_retained_settlement` and
//! their Call policy helper with only the physical receive, ingress-owner and turn-owner
//! effects mocked.

use std::process::Command;

const FLOW: &str = include_str!("../../../components/ntos-executive/src/executor/flow.rs");
const POLICY: &str = include_str!("../../nt-driver-start/src/parked_turn_call.rs");

/// One top-level function, from its declaration to its closing brace at column zero.
fn function(declaration: &str) -> String {
    let start = FLOW.find(declaration).unwrap_or_else(|| panic!("`{declaration}` in flow.rs"));
    let end = FLOW[start..].find("\n}\n").expect("end of function") + start + 3;
    FLOW[start..end].replacen("pub(super) unsafe fn", "unsafe fn", 1)
}

#[test]
fn queued_callback_turn_admits_unrelated_calls_and_keeps_the_root_deferrals() {
    let policy: String = POLICY.lines().filter(|line| !line.starts_with("//!"))
        .map(|line| format!("{line}\n")).collect();
    let fixture = format!(
        "{SUPPORT}\nmod nt_driver_start {{\n{policy}\n}}\n{}\n{}\n{}\n{}\n{}\n{CASES}",
        function("pub(super) unsafe fn parked_turn_call("),
        function("pub(super) unsafe fn park_queued_callback_root_receive("),
        function("pub(super) unsafe fn queued_child_yield_owns_dispatch("),
        function("pub(super) unsafe fn wait_retained_settlement("),
        function("unsafe fn service_parked_queued_callback_scheduler("),
    );
    let directory = std::env::temp_dir().join(format!(
        "nt-queued-callback-turn-call-{}-{}",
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
    assert!(compiled.status.success(), "queued-callback turn Call fixture compile:\n{}",
        String::from_utf8_lossy(&compiled.stderr));
    let run = Command::new(&binary).arg("--test-threads=1").output().unwrap();
    let stdout = String::from_utf8_lossy(&run.stdout);
    assert!(run.status.success(), "queued-callback turn Call regression:\n{}{}",
        stdout, String::from_utf8_lossy(&run.stderr));
    assert!(stdout.contains("test result: ok. 29 passed"), "every case ran:\n{stdout}");
}


const SUPPORT: &str = r#"
use std::ops::ControlFlow;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

const CALL_BADGE: u64 = 47;
const CHILD_BADGE: u64 = 48;
const TIMER_BADGE: u64 = 1 << 63;
const CALL_REPLY: u64 = 79087;
const NATIVE_LABEL: u64 = 0x30;
const WIN32K_BASE: u64 = 0x1000;
const CALLBACK: u64 = 7;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Turn { Next, Exit }
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum QueuedCallbackPark { Retry, Turn(Turn), Admit(ParkedTurn) }
use nt_driver_start::ParkedTurn;
struct Message { badge: u64, mi: u64, m0: u64, m1: u64, m2: u64, m3: u64 }
struct QueuedTurn;
struct ParkedTurns { queued: QueuedTurn }
impl ParkedTurns {
    /// The newest turn is the permit's exact claim.
    fn queued_callback_top(&self) -> Option<u64> { effect("exact-turn"); Some(CALLBACK) }
    fn refresh_queued_callback_after_notification(
        &mut self, expected: u64,
    ) -> Option<ParkedRootQueuedCallbackPermit> {
        (self.queued_callback_top() == Some(expected))
            .then(ParkedRootQueuedCallbackPermit::retained).flatten()
    }
    fn add_device(&self) -> Option<&()> { state().add_device.then_some(&()) }
    fn queued_callbacks(&self) -> &[()] {
        if state().nested_callback { &[()] } else { &[] }
    }
    /// The wake record's park snapshot (#382 step D), counted apart from the effects.
    fn observe_park(&mut self) { state().parks += 1; }
}
struct Ingress { parked_turns: ParkedTurns, fault_ep: u64 }
struct ExecNtHandler;
struct LoopExit { stop: u64, stop_ssn: u64, reason: Option<&'static [u8]> }
impl LoopExit { fn record(&mut self, reason: &'static [u8]) { self.reason = Some(reason); } }
mod nt_status {
    pub struct NtStatus;
    impl NtStatus { pub const DEVICE_BUSY: Self = Self; pub fn raw(self) -> i32 { 0xc00000e8u32 as i32 } }
}
struct ParkedRootQueuedCallbackPermit(u64, u64);
impl ParkedRootQueuedCallbackPermit {
    fn retained() -> Option<Self> { Some(Self(CALLBACK, 7)) }
}
/// The innermost held settlement owner: a queued callback while one is unsettled, else `held`.
struct ParkedRootHeldOwnerPermit(ParkedTurn);
impl ParkedRootHeldOwnerPermit {
    unsafe fn retained() -> Option<Self> {
        let state = state();
        if state.unsettled { Some(Self(ParkedTurn::QueuedCallback)) } else { state.held.map(Self) }
    }
    fn owner(&self) -> ParkedTurn { self.0 }
}

#[derive(Default)]
struct State {
    effects: Vec<&'static str>,
    win32k_busy: bool,
    owns_volume: bool,
    child_selected: bool,
    can_park: bool,
    unsettled: bool,
    delivery: u8,
    add_device: bool,
    nested_callback: bool,
    parks: u32,
    held: Option<ParkedTurn>,
    held_defer_refused: bool,
    untouched: bool,
    /// The parked row's retried child yielded and still owns the running dispatch.
    child_yield: bool,
    /// Whether root's next park service does timer, IRQ, DPC or storage work (once).
    root_work: bool,
    scheduler_completes: bool,
    notification_ok: bool,
    notification_credit: Option<u64>,
    idle_retries: u64,
    /// Whether the held owner's storage work moves on its next pass (once), and its passes.
    storage_moves: bool,
    storage_passes: u32,
    work_left: bool,
}
/// Root's scheduler-service epoch and the epoch the row's member yield was retained under.
static EPOCH: AtomicU64 = AtomicU64::new(0);
static ROW_EPOCH: AtomicU64 = AtomicU64::new(0);
static STATE: Mutex<State> = Mutex::new(State {
    effects: Vec::new(), win32k_busy: false, owns_volume: false, child_selected: false,
    can_park: true, unsettled: true, delivery: 1, add_device: false, nested_callback: false,
    parks: 0, held: None,
    held_defer_refused: false, untouched: false, child_yield: false, root_work: false,
    scheduler_completes: true, notification_ok: true, notification_credit: None, idle_retries: 0,
    storage_moves: false, storage_passes: 0, work_left: false,
});
fn state() -> std::sync::MutexGuard<'static, State> {
    STATE.lock().unwrap_or_else(|poison| poison.into_inner())
}
fn effect(name: &'static str) { state().effects.push(name); }
fn effects() -> Vec<&'static str> { state().effects.clone() }

struct Local { reply_main_slot: AtomicU64 }
static LOCAL: Local = Local { reply_main_slot: AtomicU64::new(CALL_REPLY) };
fn local() -> &'static Local { &LOCAL }

fn badge_has_delay_timer(badge: u64) -> bool { badge == TIMER_BADGE }
fn hosted_irq_lines_from_badge(_: u64) -> u64 { 0 }
fn monotonic_time_100ns() -> u64 { 1 }
fn service_parked_queued_callback_notification(_: u64) -> Result<(), ()> {
    effect("notification");
    if state().notification_ok { Ok(()) } else { Err(()) }
}
unsafe fn service_held_owner_storage(_: &mut ExecNtHandler) -> u64 {
    let mut state = state();
    assert!(!state.effects.contains(&"receive"), "the storage work comes before the receive");
    state.storage_passes += 1;
    u64::from(std::mem::take(&mut state.storage_moves))
}
fn note_settlement_work_left() { state().work_left = true; }
fn hosted_ingress_binding(badge: u64) -> Option<u64> { Some(badge) }
unsafe fn ensure_queued_callback_root_turn(_: &mut ParkedTurns, permit: &ParkedRootQueuedCallbackPermit) -> bool {
    permit.0 == CALLBACK
}
unsafe fn prepare_parked_queued_callback_receive(_: &mut ParkedTurns, _: &ExecNtHandler) -> bool { true }
fn trace_retained_settlement_wait(_: bool, _: bool, _: bool, _: bool, _: u64) {}
fn trace_retained_add_device_owner(_: &ExecNtHandler, _: Option<&()>) {}
unsafe fn queued_callback_turn_can_park(_: &ParkedTurns) -> bool { state().can_park }
fn prepare_parked_add_device_receive(_: &mut ParkedTurns, _: &ExecNtHandler) -> bool {
    assert!(state().add_device); effect("prepare-add-device"); true
}
struct ParkedRootAddDevicePermit;
impl ParkedRootAddDevicePermit {
    fn retained(_: &(), _: &ExecNtHandler) -> Option<Self> {
        assert!(state().add_device); Some(Self)
    }
}
unsafe fn component_shared_publication_is_busy() -> bool { state().win32k_busy }

mod writable_fs {
    pub mod volume_owner { pub fn owns_volume() -> bool { crate::state().owns_volume } }
}
mod driver_launch {
    pub struct Selector;
    impl Selector { pub fn dispatch_reply(self) -> (u64, u64) { (0, 0) } }
    impl PartialEq<u64> for Selector {
        fn eq(&self, permit: &u64) -> bool { *permit == crate::CALLBACK && crate::state().child_yield }
    }
    pub enum QueuedCallbackRootAction { RetryRestore(Selector) }
    pub fn queued_callback_root_action() -> Option<QueuedCallbackRootAction> {
        crate::state().child_yield.then_some(QueuedCallbackRootAction::RetryRestore(Selector))
    }
    pub fn note_root_scheduler_service() {
        crate::EPOCH.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    }
    pub unsafe fn record_queued_callback_notification(selector: u64) -> bool {
        if selector != crate::CALLBACK { return false; }
        crate::state().notification_credit = Some(selector);
        true
    }
    pub unsafe fn take_queued_callback_notification_credit(selector: u64, completed: bool) -> bool {
        let mut state = crate::state();
        if !completed || state.notification_credit != Some(selector) { return false; }
        state.notification_credit = None;
        true
    }
    pub fn scheduler_service_epoch() -> u64 {
        crate::EPOCH.load(std::sync::atomic::Ordering::SeqCst)
    }
    pub unsafe fn trace_queued_callback_service_decision(
        _: u64, _: bool, _: bool, _: bool, _: bool, _: bool,
    ) {}
    /// The row's member yield still owes root's service: the epoch has not moved past it.
    pub unsafe fn queued_callback_awaits_root_service(permit: u64) -> bool {
        use std::sync::atomic::Ordering::SeqCst;
        assert_eq!(permit, crate::CALLBACK);
        crate::state().child_yield && crate::EPOCH.load(SeqCst) == crate::ROW_EPOCH.load(SeqCst)
    }
    pub unsafe fn queued_callback_first_owed_service(permit: u64) -> bool {
        assert_eq!(permit, crate::CALLBACK);
        let row = crate::state();
        row.child_yield && row.idle_retries == 0
            && crate::EPOCH.load(std::sync::atomic::Ordering::SeqCst)
                == crate::ROW_EPOCH.load(std::sync::atomic::Ordering::SeqCst)
    }
    pub unsafe fn unsettled_queued_callback() -> bool { crate::state().unsettled }
}
pub(crate) mod runtime {
    pub(crate) fn receive_child_pending() -> bool { crate::state().child_selected }
    pub(crate) fn receive_child_is_current(binding: u64, _: u64) -> bool {
        binding == crate::CHILD_BADGE
    }
    pub(crate) fn root_idle_receive_after_child_yield(_: u64, _: u64) -> bool {
        crate::state().child_yield
    }
    pub(crate) fn is_win32k_native_call(info: u64, ssn: u64) -> bool {
        (info >> 12) == crate::NATIVE_LABEL && ssn >= crate::WIN32K_BASE
    }
    pub(crate) unsafe fn defer_hosted_delivery(reply: u64, _: u64) -> Result<(), ()> {
        assert_eq!(reply, crate::CALL_REPLY);
        crate::effect("defer"); Ok(())
    }
    pub(crate) enum CurrentUnexecutedHostedDelivery { None, Exact, ChangedReply, Refused }
    pub(crate) unsafe fn current_unexecuted_hosted_delivery(
        _: u64, _: u64,
    ) -> CurrentUnexecutedHostedDelivery {
        match crate::state().delivery {
            0 => CurrentUnexecutedHostedDelivery::None,
            1 => CurrentUnexecutedHostedDelivery::Exact,
            2 => CurrentUnexecutedHostedDelivery::ChangedReply,
            _ => CurrentUnexecutedHostedDelivery::Refused,
        }
    }
    pub(crate) unsafe fn defer_hosted_delivery_for_queued_callback(
        reply: u64, _: u64, permit: &crate::ParkedRootQueuedCallbackPermit,
    ) -> Result<(), ()> {
        assert_eq!((reply, permit.0), (crate::CALL_REPLY, crate::CALLBACK));
        crate::effect("defer-queued"); Ok(())
    }
    pub(crate) struct DeliveredCallWitness;
    pub(crate) unsafe fn witness_delivered_badge(_: u64) -> Option<DeliveredCallWitness> {
        Some(DeliveredCallWitness)
    }
    pub(crate) unsafe fn delivered_call_left_untouched(_: &DeliveredCallWitness) -> bool {
        crate::effect("untouched?");
        crate::state().untouched
    }
    pub(crate) unsafe fn defer_hosted_delivery_for_held_owner(
        reply: u64, _: u64, permit: &crate::ParkedRootHeldOwnerPermit,
    ) -> Result<(), ()> {
        assert_eq!(reply, crate::CALL_REPLY);
        if crate::state().held_defer_refused {
            crate::effect("defer-held-refused");
            return Err(());
        }
        crate::effect(match permit.owner() {
            crate::ParkedTurn::QueuedCallback => "defer-held-queued",
            crate::ParkedTurn::ConnectPump => "defer-held-connect",
            crate::ParkedTurn::FilePump => "defer-held-file",
            crate::ParkedTurn::AddDevice => unreachable!("an AddDevice turn parks on its own"),
        });
        Ok(())
    }
}
mod spawn_hosts {
    pub(crate) mod shared_ingress {
        pub(crate) mod owner { pub(crate) use crate::runtime; }
    }
    /// Root's scheduler service and progress pass for its parked callback (#382 C'): records
    /// which effects had run when it ran.
    pub(crate) struct ParkedCallbackRootService {
        pub(crate) scheduler_completed: bool,
        pub(crate) worked: bool,
    }
    pub(crate) unsafe fn service_root_for_parked_callback(_: u64, _: u64) -> Result<ParkedCallbackRootService, ()> {
        let at = crate::effects();
        crate::ROOT_SERVICES.lock().unwrap().push(at);
        // One pass's worth of work: the next pass finds none.
        let mut state = crate::state();
        Ok(ParkedCallbackRootService {
            scheduler_completed: state.scheduler_completes,
            worked: std::mem::take(&mut state.root_work),
        })
    }
}
mod nt_component_suspension {
    pub fn queued_callback_service_epoch_advances(
        completed: bool, event: bool, worked: bool, first: bool,
    ) -> bool {
        completed && (event || worked || first)
    }
}
static ROOT_SERVICES: std::sync::Mutex<Vec<Vec<&'static str>>> = std::sync::Mutex::new(Vec::new());

fn trace_handback_refusal(_: &[u8], _: u64, _: bool) {}
fn trace_ingress_owner_refusal(cause: &[u8]) {
    effect(if cause == b"changed-reply" { "owner-changed-reply" } else { "owner-refused" });
}
unsafe fn reject_hosted_ingress(
    _: &mut Ingress, _: &mut ExecNtHandler, _: &mut LoopExit, _: &mut Message,
) -> Turn {
    effect("reject");
    Turn::Next
}
unsafe fn receive(
    _: &mut Ingress, _: &mut ExecNtHandler, _: &mut LoopExit, _: u64,
    _: impl FnOnce() -> u64,
) -> ControlFlow<Turn, (u64, u64, u64, u64, u64, u64)> {
    effect("receive");
    ControlFlow::Continue((99, 0, 0, 0, 0, 0))
}
"#;

const CASES: &str = r#"
fn park(badge: u64, mi: u64, m0: u64) -> (QueuedCallbackPark, bool, Vec<&'static str>) {
    state().effects.clear();
    let mut msg = Message { badge, mi, m0, m1: 0, m2: 0, m3: 0 };
    let mut ingress = Ingress { parked_turns: ParkedTurns { queued: QueuedTurn }, fault_ep: 10 };
    let mut exit = LoopExit { stop: 0, stop_ssn: 0, reason: None };
    let mut consumed = false;
    let result = unsafe { park_queued_callback_root_receive(
        &mut msg, &mut ingress, &mut ExecNtHandler, &mut exit, &mut consumed, false,
    ) };
    assert_eq!(exit.reason, None);
    (result, consumed, effects())
}
fn reset(win32k_busy: bool, owns_volume: bool, child_selected: bool) {
    let mut state = state();
    state.win32k_busy = win32k_busy;
    state.owns_volume = owns_volume;
    state.child_selected = child_selected;
    state.can_park = true;
    state.unsettled = true;
    state.delivery = 1;
    state.add_device = false;
    state.nested_callback = false;
    state.held = None;
    state.held_defer_refused = false;
    state.untouched = false;
    state.child_yield = false;
    state.root_work = false;
    state.scheduler_completes = true;
    state.notification_ok = true;
    state.notification_credit = None;
    state.idle_retries = 0;
}

/// Root's settlement loop over a parked row whose member's idle receive yields on every
/// retry turn: each `Retry` runs one member turn, which yields again under the current epoch.
/// Returns the member turns run and the final park result.
fn settle_idle_row(badge: u64, event: bool) -> (u32, QueuedCallbackPark, Vec<&'static str>) {
    use std::sync::atomic::Ordering::SeqCst;
    state().effects.clear();
    state().child_yield = true;
    ROW_EPOCH.store(EPOCH.load(SeqCst), SeqCst);
    let mut msg = Message { badge, mi: 0, m0: 0, m1: 0, m2: 0, m3: 0 };
    let mut ingress = Ingress { parked_turns: ParkedTurns { queued: QueuedTurn }, fault_ep: 10 };
    let mut exit = LoopExit { stop: 0, stop_ssn: 0, reason: None };
    let mut consumed = !event;
    let mut member_turns = 0;
    loop {
        let result = unsafe { park_queued_callback_root_receive(
            &mut msg, &mut ingress, &mut ExecNtHandler, &mut exit, &mut consumed, true,
        ) };
        assert_eq!(exit.reason, None);
        if result != QueuedCallbackPark::Retry { return (member_turns, result, effects()); }
        member_turns += 1;
        assert!(member_turns < 64, "root retried an idle row without blocking");
        // The member's receive is still idle: it yields again under the current epoch.
        ROW_EPOCH.store(EPOCH.load(SeqCst), SeqCst);
        state().idle_retries += 1;
    }
}
/// A `Retained` settlement: the callback is unsettled but has no parkable root action.
fn wait(delivery: u8, unsettled: bool) -> (QueuedCallbackPark, bool, Option<&'static [u8]>, Vec<&'static str>) {
    wait_after(delivery, unsettled, false)
}
fn wait_on_timer(consumed: bool)
    -> (QueuedCallbackPark, bool, Option<&'static [u8]>, Vec<&'static str>)
{
    reset(false, false, false);
    wait_on_timer_as_set(consumed)
}
fn wait_on_timer_as_set(consumed: bool)
    -> (QueuedCallbackPark, bool, Option<&'static [u8]>, Vec<&'static str>)
{
    { let mut state = state(); state.effects.clear(); state.can_park = false; state.delivery = 0; }
    let mut msg = Message { badge: TIMER_BADGE, mi: 0, m0: 0, m1: 0, m2: 0, m3: 0 };
    let mut ingress = Ingress { parked_turns: ParkedTurns { queued: QueuedTurn }, fault_ep: 10 };
    let mut exit = LoopExit { stop: 0, stop_ssn: 0, reason: None };
    let mut consumed = consumed;
    let result = unsafe { wait_retained_settlement(
        &mut msg, &mut ingress, &mut ExecNtHandler, &mut exit, &mut consumed, true,
    ) };
    (result, consumed, exit.reason, effects())
}
/// `consumed`: the pass already consumed its event, or is a rescan with no event (#382).
fn wait_after(delivery: u8, unsettled: bool, consumed: bool)
    -> (QueuedCallbackPark, bool, Option<&'static [u8]>, Vec<&'static str>)
{
    {
        let mut state = state();
        state.effects.clear();
        state.parks = 0;
        state.can_park = false;
        state.unsettled = unsettled;
        state.delivery = delivery;
    }
    let mut msg = Message { badge: CALL_BADGE, mi: NATIVE, m0: 4, m1: 0, m2: 0, m3: 0 };
    let mut ingress = Ingress { parked_turns: ParkedTurns { queued: QueuedTurn }, fault_ep: 10 };
    let mut exit = LoopExit { stop: 0, stop_ssn: 0, reason: None };
    let mut consumed = consumed;
    let result = unsafe { wait_retained_settlement(
        &mut msg, &mut ingress, &mut ExecNtHandler, &mut exit, &mut consumed, true,
    ) };
    (result, consumed, exit.reason, effects())
}
const NATIVE: u64 = NATIVE_LABEL << 12;

#[test]
fn an_unrelated_call_is_admitted_without_a_retained_ticket_or_receive() {
    reset(false, false, false);
    let (result, consumed, effects) = park(CALL_BADGE, NATIVE, 4);
    assert_eq!(effects, Vec::<&str>::new(),
        "the Call was retained behind the parked callback instead of running");
    assert_eq!(result, QueuedCallbackPark::Admit(ParkedTurn::QueuedCallback));
    assert!(!consumed, "an admitted Call is the turn's root event, not a consumed one");
}

#[test]
fn a_win32k_call_with_a_busy_publication_is_deferred_to_ingress() {
    reset(true, false, false);
    let (result, consumed, effects) = park(CALL_BADGE, NATIVE, WIN32K_BASE + 1);
    assert_eq!(effects, ["defer-queued", "receive"]);
    assert_eq!(result, QueuedCallbackPark::Turn(Turn::Next));
    assert!(consumed);
    // An ordinary Call still runs while the publication is busy.
    let (result, _, effects) = park(CALL_BADGE, NATIVE, 4);
    assert_eq!((result, effects), (QueuedCallbackPark::Admit(ParkedTurn::QueuedCallback), Vec::new()));
}

#[test]
fn a_call_while_the_journal_owns_the_volume_is_deferred_to_ingress() {
    reset(false, true, false);
    let (result, consumed, effects) = park(CALL_BADGE, NATIVE, 4);
    assert_eq!(effects, ["defer-queued", "receive"]);
    assert_eq!(result, QueuedCallbackPark::Turn(Turn::Next));
    assert!(consumed);
}

#[test]
fn the_selected_receive_child_returns_under_the_callback_permit() {
    reset(false, false, true);
    let (result, consumed, effects) = park(CHILD_BADGE, NATIVE, 4);
    assert_eq!(effects, ["defer-queued", "receive"]);
    assert_eq!(result, QueuedCallbackPark::Turn(Turn::Next));
    assert!(consumed);
}

#[test]
fn roots_callback_park_runs_the_owed_service_before_it_receives() {
    // #382 C': root's park runs the scheduler service and progress pass a member's yield owes,
    // after its own arrival is serviced and before it receives; an admitted Call returns first.
    reset(false, false, false);
    ROOT_SERVICES.lock().unwrap().clear();
    let (_, _, effects) = park(TIMER_BADGE, 0, 0);
    assert_eq!(effects, ["notification", "exact-turn", "receive"]);
    assert_eq!(*ROOT_SERVICES.lock().unwrap(), [vec!["notification", "exact-turn"]]);
    reset(false, false, false);
    ROOT_SERVICES.lock().unwrap().clear();
    let (result, _, _) = park(CALL_BADGE, NATIVE, 4);
    assert_eq!(result, QueuedCallbackPark::Admit(ParkedTurn::QueuedCallback));
    assert!(ROOT_SERVICES.lock().unwrap().is_empty(), "an admitted Call runs first");
}

#[test]
fn uncertain_notification_ack_never_refreshes_or_services_the_callback() {
    reset(false, false, false);
    state().effects.clear();
    ROOT_SERVICES.lock().unwrap().clear();
    state().notification_ok = false;
    let mut msg = Message { badge: TIMER_BADGE, mi: 0, m0: 0, m1: 0, m2: 0, m3: 0 };
    let mut ingress = Ingress { parked_turns: ParkedTurns { queued: QueuedTurn }, fault_ep: 10 };
    let mut exit = LoopExit { stop: 0, stop_ssn: 0, reason: None };
    let mut consumed = false;
    let result = unsafe { park_queued_callback_root_receive(
        &mut msg, &mut ingress, &mut ExecNtHandler, &mut exit, &mut consumed, false,
    ) };
    assert_eq!(result, QueuedCallbackPark::Turn(Turn::Exit));
    assert_eq!(exit.reason, Some(b"queued-callback-notification".as_slice()));
    assert!(!consumed);
    assert_eq!(effects(), ["notification"]);
    assert_eq!(state().notification_credit, None);
    assert!(ROOT_SERVICES.lock().unwrap().is_empty());
}

#[test]
fn acked_arrival_survives_refused_scheduler_service_and_duplicate_notification() {
    reset(false, false, false);
    state().scheduler_completes = false;
    state().idle_retries = 1;
    EPOCH.store(0, Ordering::SeqCst);
    let (turn, consumed, _) = park(TIMER_BADGE, 0, 0);
    assert_eq!(turn, QueuedCallbackPark::Turn(Turn::Next));
    assert!(consumed);
    assert_eq!(state().notification_credit, Some(CALLBACK),
        "ACKed arrival remains owned until a completed scheduler service");
    assert_eq!(EPOCH.load(Ordering::SeqCst), 0);

    // A second ACK for the same parked claim coalesces with the first.
    let _ = park(TIMER_BADGE, 0, 0);
    assert_eq!(state().notification_credit, Some(CALLBACK));
    state().scheduler_completes = true;
    let permit = ParkedRootQueuedCallbackPermit::retained().unwrap();
    assert!(unsafe { service_parked_queued_callback_scheduler(&permit, false) }.unwrap());
    assert_eq!(state().notification_credit, None);
    assert!(!unsafe { service_parked_queued_callback_scheduler(&permit, false) }.unwrap());
    assert_eq!(EPOCH.load(Ordering::SeqCst), 1,
        "duplicate notification authorizes only one completed epoch");
}

#[test]
fn a_repeated_idle_yield_with_no_event_and_no_root_work_blocks_root() {
    // An earlier empty credit bought its first retry. Repeating the same idle yield without
    // any event or actual work cannot buy another turn.
    reset(false, false, false);
    state().idle_retries = 1;
    let (member_turns, result, effects) = settle_idle_row(TIMER_BADGE, false);
    assert_eq!(member_turns, 0, "no event and no work: the member must not run");
    assert_eq!(result, QueuedCallbackPark::Turn(Turn::Next));
    assert_eq!(effects, ["receive"], "root blocks in its receive");
}

#[test]
fn a_refused_scheduler_service_cannot_credit_the_first_owed_yield() {
    reset(false, false, false);
    state().scheduler_completes = false;
    let (member_turns, result, effects) = settle_idle_row(TIMER_BADGE, false);
    assert_eq!((member_turns, result), (0, QueuedCallbackPark::Turn(Turn::Next)));
    assert_eq!(effects, ["receive"]);
}

#[test]
fn first_newly_owed_member_yield_gets_one_empty_service_credit() {
    // The member has newly yielded, but maintenance already consumed the outer event. Root's
    // scheduler service succeeds with an empty sample. Its completion still owes this exact
    // row one retry; if that retry yields again, the same empty pass cannot spin the root.
    reset(false, false, false);
    let (member_turns, result, effects) = settle_idle_row(TIMER_BADGE, false);
    assert_eq!(member_turns, 1, "a completed empty service must release the first owed yield");
    assert_eq!(result, QueuedCallbackPark::Turn(Turn::Next));
    assert_eq!(effects, ["receive"], "the repeated idle yield must block after one turn");
}

#[test]
fn each_root_event_or_root_work_buys_an_idle_row_at_most_one_member_turn() {
    reset(false, false, false);
    let (member_turns, result, effects) = settle_idle_row(TIMER_BADGE, true);
    assert_eq!(member_turns, 1, "one fresh root event, one member turn");
    assert_eq!(result, QueuedCallbackPark::Turn(Turn::Next));
    assert_eq!(effects, ["notification", "exact-turn", "receive"]);
    // Root's own service did work with no event: the same single turn, then a block.
    reset(false, false, false);
    state().root_work = true;
    let (member_turns, result, effects) = settle_idle_row(TIMER_BADGE, false);
    assert_eq!((member_turns, result), (1, QueuedCallbackPark::Turn(Turn::Next)));
    assert_eq!(effects, ["receive"]);
    let (member_turns, result, effects) = settle_idle_row(TIMER_BADGE, false);
    assert_eq!((member_turns, result), (0, QueuedCallbackPark::Turn(Turn::Next)));
    assert_eq!(effects, ["receive"]);
}

#[test]
fn a_timer_is_serviced_as_the_turn_arrival() {
    reset(false, false, false);
    let (result, consumed, effects) = park(TIMER_BADGE, 0, 0);
    assert_eq!(effects, ["notification", "exact-turn", "receive"]);
    assert_eq!(result, QueuedCallbackPark::Turn(Turn::Next));
    assert!(consumed);
}

#[test]
fn a_retained_callback_admits_a_call_delivered_meanwhile() {
    reset(false, false, false);
    let (result, consumed, reason, effects) = wait(1, true);
    assert_eq!((result, consumed, reason), (QueuedCallbackPark::Admit(ParkedTurn::QueuedCallback), false, None));
    assert!(effects.is_empty(), "the root may not receive over the delivered Call");
}

#[test]
fn a_retained_callback_returns_a_deferred_call_before_receiving() {
    reset(false, true, false);
    let (result, consumed, reason, effects) = wait(1, true);
    assert_eq!((result, consumed, reason), (QueuedCallbackPark::Turn(Turn::Next), true, None));
    assert_eq!(effects, ["defer-held-queued", "receive"]);
}

#[test]
fn a_retained_callback_cannot_receive_over_an_inexact_delivery() {
    reset(false, false, false);
    for delivery in [2, 3] {
        let (result, _, reason, effects) = wait(delivery, true);
        assert_eq!(result, QueuedCallbackPark::Turn(Turn::Exit));
        assert_eq!(reason, Some(&b"retained-settlement-ingress-owner"[..]));
        assert_eq!(effects.len(), 1, "only the sub-cause is recorded: {effects:?}");
    }
    // With nothing delivered, the wait is the plain receive.
    assert_eq!(wait(0, true).3, ["receive"]);
    assert_eq!(wait(0, false).3, ["receive"]);
}

/// #1229: the held callback may wait for a disk read that no other event starts.
#[test]
fn a_retained_wait_runs_the_storage_work_its_owner_waits_for() {
    for moves in [false, true] {
        reset(false, false, false);
        { let mut state = state();
          state.storage_moves = moves; state.storage_passes = 0; state.work_left = false; }
        let (result, _, reason, effects) = wait(0, true);
        assert_eq!((result, reason), (QueuedCallbackPark::Turn(Turn::Next), None));
        assert_eq!(effects, ["receive"]);
        let seen = { let state = state(); (state.storage_passes, state.work_left) };
        assert_eq!(seen, (1, moves),
            "work that moved may have finished the wait: the receive must not block");
    }
}

/// #1229: the interrupt that ends that read arrives in this wait, and nobody else handles it.
#[test]
fn a_retained_wait_handles_its_own_notification_once() {
    for (consumed, expected) in [(false, vec!["notification", "receive"]), (true, vec!["receive"])] {
        let (result, consumed, reason, effects) = wait_on_timer(consumed);
        assert_eq!((result, consumed, reason), (QueuedCallbackPark::Turn(Turn::Next), true, None));
        assert_eq!(effects, expected);
    }
}

#[test]
fn a_retained_wait_stops_when_its_notification_cannot_be_acknowledged() {
    reset(false, false, false);
    state().notification_ok = false;
    let (result, _, reason, effects) = wait_on_timer_as_set(false);
    assert_eq!((result, reason), (QueuedCallbackPark::Turn(Turn::Exit),
        Some(&b"retained-settlement-notification"[..])));
    assert_eq!(effects, ["notification"]);
}

/// A Retained wait over a delivered Call with no held owner to answer for it is a refusal: a
/// receive there would replace the delivered Call and quarantine its Reply.
#[test]
fn a_retained_wait_with_no_held_owner_never_receives_over_a_delivered_call() {
    reset(false, false, false);
    let (result, consumed, reason, effects) = wait(1, false);
    assert_eq!(effects, Vec::<&str>::new(), "the root received over the delivered Call");
    assert_eq!(result, QueuedCallbackPark::Turn(Turn::Exit));
    assert_eq!((consumed, reason), (false, Some(&b"retained-settlement-owner"[..])));
}

/// Wait on a Retained CONNECT or File pump with no queued callback or AddDevice turn (#382 S2).
fn wait_held(held: ParkedTurn, badge: u64, child_selected: bool)
    -> (QueuedCallbackPark, bool, Option<&'static [u8]>, Vec<&'static str>)
{
    reset(false, false, child_selected);
    {
        let mut state = state();
        state.effects.clear();
        state.can_park = false;
        state.unsettled = false;
        state.held = Some(held);
    }
    let mut msg = Message { badge, mi: NATIVE, m0: 4, m1: 0, m2: 0, m3: 0 };
    let mut ingress = Ingress { parked_turns: ParkedTurns { queued: QueuedTurn }, fault_ep: 10 };
    let mut exit = LoopExit { stop: 0, stop_ssn: 0, reason: None };
    let mut consumed = false;
    let result = unsafe { wait_retained_settlement(
        &mut msg, &mut ingress, &mut ExecNtHandler, &mut exit, &mut consumed, false,
    ) };
    (result, consumed, exit.reason, effects())
}

#[test]
fn a_held_connect_or_file_pump_admits_an_unrelated_call_delivered_meanwhile() {
    for held in [ParkedTurn::ConnectPump, ParkedTurn::FilePump] {
        let (result, consumed, reason, effects) = wait_held(held, CALL_BADGE, false);
        assert_eq!(effects, Vec::<&str>::new(),
            "{held:?}: the root received over the unrelated Call instead of running it");
        assert_eq!((result, consumed, reason), (QueuedCallbackPark::Admit(held), false, None));
    }
}

#[test]
fn a_held_connect_or_file_pump_returns_its_own_receive_child_to_its_row() {
    for (held, defer) in [
        (ParkedTurn::ConnectPump, "defer-held-connect"),
        (ParkedTurn::FilePump, "defer-held-file"),
    ] {
        let (result, consumed, reason, effects) = wait_held(held, CHILD_BADGE, true);
        assert_eq!(effects, [defer, "receive"],
            "{held:?}: its settlement's own Receive child was admitted as a fresh Call");
        assert_eq!((result, consumed, reason), (QueuedCallbackPark::Turn(Turn::Next), true, None));
    }
}

/// #382 S4e: a refused handback of a Call that provably stayed untouched rejects that one
/// Call; a refusal with any partial effect still stops under its reason.
#[test]
fn a_refused_held_owner_handback_rejects_only_an_untouched_call() {
    for (untouched, expected, reason) in [
        (true, vec!["defer-held-connect-refused", "untouched?", "reject"], None),
        (false, vec!["defer-held-connect-refused", "untouched?"],
            Some(&b"retained-settlement-ingress-defer"[..])),
    ] {
        reset(false, false, true);
        {
            let mut state = state();
            state.effects.clear();
            state.can_park = false;
            state.unsettled = false;
            state.held = Some(ParkedTurn::ConnectPump);
            state.held_defer_refused = true;
            state.untouched = untouched;
        }
        let mut msg = Message { badge: CHILD_BADGE, mi: NATIVE, m0: 4, m1: 0, m2: 0, m3: 0 };
        let mut ingress = Ingress { parked_turns: ParkedTurns { queued: QueuedTurn }, fault_ep: 10 };
        let mut exit = LoopExit { stop: 0, stop_ssn: 0, reason: None };
        let mut consumed = false;
        let result = unsafe { wait_retained_settlement(
            &mut msg, &mut ingress, &mut ExecNtHandler, &mut exit, &mut consumed, false,
        ) };
        let effects: Vec<&str> = effects().into_iter()
            .map(|effect| if effect == "defer-held-refused" { "defer-held-connect-refused" } else { effect })
            .collect();
        assert_eq!(effects, expected, "untouched={untouched}");
        assert_eq!(exit.reason, reason, "untouched={untouched}");
        let turn = if untouched { Turn::Next } else { Turn::Exit };
        assert_eq!(result, QueuedCallbackPark::Turn(turn));
    }
}

#[test]
fn a_retained_callback_names_why_an_inexact_delivery_stops() {
    reset(false, false, false);
    for (delivery, cause) in [(2, "owner-changed-reply"), (3, "owner-refused")] {
        let (_, _, reason, effects) = wait(delivery, true);
        assert_eq!(reason, Some(&b"retained-settlement-ingress-owner"[..]));
        assert_eq!(effects, [cause], "the stop names its sub-cause");
    }
}

/// KVM 48928637961: the i8042 AddDevice held root ingress while a younger callback
/// owed scheduler service. A recurring empty yield still waits for actual progress.
#[test]
fn nested_callback_scheduler_service_runs_before_the_add_device_receive() {
    reset(false, false, false);
    {
        let mut state = state();
        state.add_device = true;
        state.nested_callback = true;
        state.child_yield = true;
    }
    ROOT_SERVICES.lock().unwrap().clear();
    ROW_EPOCH.store(EPOCH.load(Ordering::SeqCst), Ordering::SeqCst);
    let (result, consumed, reason, effects) = wait_after(0, true, true);
    assert_eq!((result, consumed, reason), (QueuedCallbackPark::Retry, true, None));
    assert!(!effects.contains(&"receive"));
    assert_eq!(ROOT_SERVICES.lock().unwrap().len(), 1);
    assert!(EPOCH.load(Ordering::SeqCst) > ROW_EPOCH.load(Ordering::SeqCst));

    state().idle_retries = 1;
    ROW_EPOCH.store(EPOCH.load(Ordering::SeqCst), Ordering::SeqCst);
    let (result, _, reason, effects) = wait_after(0, true, true);
    assert_eq!((result, reason), (QueuedCallbackPark::Turn(Turn::Next), None));
    assert!(effects.ends_with(&["prepare-add-device", "receive"]));
    assert_eq!(ROOT_SERVICES.lock().unwrap().len(), 2);
    assert_eq!(EPOCH.load(Ordering::SeqCst), ROW_EPOCH.load(Ordering::SeqCst));
}

#[test]
fn nested_callback_scheduler_service_preserves_add_devices_delivered_call() {
    reset(false, false, false);
    {
        let mut state = state();
        state.add_device = true;
        state.nested_callback = true;
        state.child_yield = true;
    }
    ROOT_SERVICES.lock().unwrap().clear();
    ROW_EPOCH.store(EPOCH.load(Ordering::SeqCst), Ordering::SeqCst);
    let (result, consumed, reason, effects) = wait(1, true);
    assert_eq!((result, consumed, reason), (QueuedCallbackPark::Admit(ParkedTurn::AddDevice), false, None));
    assert!(!effects.contains(&"receive"));
    assert!(ROOT_SERVICES.lock().unwrap().is_empty());
}

#[test]
fn a_retained_wait_under_add_device_admits_the_call_instead_of_redelivering_it() {
    reset(false, false, false);
    state().add_device = true;
    let (result, consumed, reason, effects) = wait(1, false);
    assert_eq!(effects, Vec::<&str>::new(),
        "the Call went back to its row, whose next receive redelivers it: the root spins");
    assert_eq!((result, consumed, reason), (QueuedCallbackPark::Admit(ParkedTurn::AddDevice), false, None));
    // Nothing delivered: the turn's plain parked receive.
    assert_eq!(wait(0, false).3, ["prepare-add-device", "receive"]);
}

#[test]
fn a_retained_wait_under_add_device_keeps_the_root_deferrals() {
    reset(false, true, false);
    state().add_device = true;
    let (result, consumed, reason, effects) = wait(1, false);
    assert_eq!(effects, ["defer", "prepare-add-device", "receive"]);
    assert_eq!((result, consumed, reason), (QueuedCallbackPark::Turn(Turn::Next), true, None));
}

#[test]
fn a_rescan_settlement_wait_parks_once_and_receives_without_redelivery() {
    // The step C spin path under step D: a rescan pass has no event, so the stale message is
    // not a delivery to admit or defer. The wait snapshots its park and receives once.
    for add_device in [true, false] {
        reset(false, false, false);
        state().add_device = add_device;
        let (result, consumed, reason, effects) = wait_after(1, true, true);
        assert_eq!((result, consumed, reason), (QueuedCallbackPark::Turn(Turn::Next), true, None));
        let expected: &[&str] = if add_device { &["prepare-add-device", "receive"] } else { &["receive"] };
        assert_eq!(effects, expected);
        assert_eq!(state().parks, 1, "the wait parks its turn exactly once before the receive");
    }
}

#[test]
fn a_parkable_callback_takes_the_parked_turn_path() {
    reset(false, false, false);
    let mut msg = Message { badge: CALL_BADGE, mi: NATIVE, m0: 4, m1: 0, m2: 0, m3: 0 };
    let mut ingress = Ingress { parked_turns: ParkedTurns { queued: QueuedTurn }, fault_ep: 10 };
    let mut exit = LoopExit { stop: 0, stop_ssn: 0, reason: None };
    let mut consumed = false;
    let result = unsafe { wait_retained_settlement(
        &mut msg, &mut ingress, &mut ExecNtHandler, &mut exit, &mut consumed, true,
    ) };
    assert_eq!(result, QueuedCallbackPark::Admit(ParkedTurn::QueuedCallback));
}
"#;
