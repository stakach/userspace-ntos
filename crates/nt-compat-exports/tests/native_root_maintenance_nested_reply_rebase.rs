//! A nested root-maintenance receive can adopt the provider's next Call.
//! Its durable owner must retain the authenticated new Reply without changing
//! the original syscall Reply, route, dispatch or suspension owner.
//! This isolates acceptance of a certified returned non-child-work scheduler
//! continuation. The producer's receive and page transitions are tested separately.

use std::process::Command;

const OWNER: &str = include_str!("../../../components/ntos-executive/src/root_maintenance_owner.rs");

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

#[test]
fn native_nested_result_rebases_retained_root_reply_before_selection() {
    let actual = [
        "#[derive(Clone, Copy, Debug, Eq, PartialEq)]\npub(crate) struct RootMaintenanceTicket",
        "#[derive(Clone, Copy, Eq, PartialEq)]\nenum State",
        "#[derive(Clone, Copy, Debug, Eq, PartialEq)]\npub(crate) enum RootMaintenanceTransferKind",
        "#[derive(Clone, Copy, Debug, Eq, PartialEq)]\npub(crate) enum RootMaintenanceAcceptedTransfer",
        "#[derive(Clone, Copy, Debug, Eq, PartialEq)]\npub(crate) enum RootMaintenanceTransferPhase",
        "#[derive(Clone, Copy)]\nstruct PostPump",
        "enum Slot {", "fn row_matches(", "unsafe fn row(ticket:", "unsafe fn row_mut(ticket:", "fn gui_step_ready(", "fn result_ready_on_running_lane(",
        "pub(crate) unsafe fn return_nested(", "pub(crate) unsafe fn next_returned_ticket(",
        "pub(crate) unsafe fn next_running_ticket(",
    ].map(|marker| body(OWNER, marker)).join("\n");
    let source = format!("{SUPPORT}\nmod owner {{ use super::*; {actual}\n{ROW}\n{CASES} }}");
    let directory = std::env::temp_dir().join(format!("ntos-root-maintenance-nested-reply-{}", std::process::id()));
    std::fs::create_dir_all(&directory).unwrap();
    struct Remove(std::path::PathBuf);
    impl Drop for Remove { fn drop(&mut self) { let _ = std::fs::remove_dir_all(&self.0); } }
    let _remove = Remove(directory.clone());
    let input = directory.join("fixture.rs");
    let binary = directory.join("fixture-tests");
    std::fs::write(&input, source).unwrap();
    let compiled = Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .args(["--edition=2021", "--test", "-Awarnings"])
        .arg(&input).arg("-o").arg(&binary).output().unwrap();
    assert!(compiled.status.success(), "native nested owner fixture compile:\n{}",
        String::from_utf8_lossy(&compiled.stderr));
    let result = Command::new(binary).arg("--test-threads=1").output().unwrap();
    assert!(result.status.success(), "native nested owner reply rebase:\n{}\n{}",
        String::from_utf8_lossy(&result.stdout), String::from_utf8_lossy(&result.stderr));
}

const SUPPORT: &str = r#"
use std::sync::atomic::{AtomicU64, Ordering};
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct PeerRoute(u64);
impl PeerRoute {
    fn identity(self) -> PeerIdentity { PeerIdentity { executor: TCB, lane: LANE } }
    fn endpoint(self) -> u64 { 2 }
}
struct PeerIdentity { executor: u64, lane: LaneHandle }
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct LaneHandle { index: u16, generation: u64 }
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct LaneDispatchIdentity { lane: LaneHandle, epoch: u64 }
impl LaneDispatchIdentity {
    fn lane(self) -> LaneHandle { self.lane }
    fn epoch(self) -> u64 { self.epoch }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct SuspensionOwner { dispatch_id: u64 }
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum SuspensionKind { RootMaintenance }
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct SuspensionKey { kind: SuspensionKind, id: u64 }
#[derive(Clone, Copy)]
enum SuspensionPhase { MaintenanceResuming { observed_pass: u64 } }
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct TerminalIdentity { lane: LaneHandle, key: SuspensionKey, owner: SuspensionOwner }
impl TerminalIdentity {
    fn lane(self) -> LaneHandle { self.lane }
    fn key(self) -> SuspensionKey { self.key }
    fn owner(self) -> SuspensionOwner { self.owner }
}
mod nt_component_suspension {
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub enum LanePhase { Running, NestedExecution(u64), Suspended }
    pub enum TerminalPhase { Ready {}, Acknowledged {} }
}
use nt_component_suspension::LanePhase;
struct Terminal { phase: nt_component_suspension::TerminalPhase }
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Binding { executor_id: u64, reply_object: u64, receive_endpoint: u64 }
#[derive(Clone, Copy)]
struct Frame { key: SuspensionKey, owner: SuspensionOwner, phase: SuspensionPhase }
#[derive(Clone, Copy)]
struct Lanes { route: PeerRoute, dispatch: LaneDispatchIdentity, binding: Binding, frame: Frame, phase: LanePhase }
impl Lanes {
    fn active_dispatch_identity(&self, lane: LaneHandle) -> Result<Option<LaneDispatchIdentity>, ()> {
        Ok((lane == self.dispatch.lane()).then_some(self.dispatch))
    }
    fn peer_route(&self, lane: LaneHandle) -> Result<Option<PeerRoute>, ()> {
        Ok((lane == self.dispatch.lane()).then_some(self.route))
    }
    fn binding(&self, lane: LaneHandle) -> Result<Binding, ()> {
        if lane == self.dispatch.lane() { Ok(self.binding) } else { Err(()) }
    }
    fn frame(&self, lane: LaneHandle, key: SuspensionKey) -> Result<Option<Frame>, ()> {
        Ok((lane == self.dispatch.lane() && self.frame.key == key).then_some(self.frame))
    }
    fn phase(&self, lane: LaneHandle) -> Result<LanePhase, ()> {
        if lane == self.dispatch.lane() { Ok(self.phase) } else { Err(()) }
    }
    fn external_depth(&self, lane: LaneHandle) -> Result<usize, ()> { self.phase(lane).map(|_| 0) }
    fn suspension_count(&self, lane: LaneHandle) -> Result<usize, ()> { self.phase(lane).map(|_| 1) }
    fn validate_root_maintenance_return_reply(&self, route: PeerRoute, dispatch: LaneDispatchIdentity,
        key: SuspensionKey, owner: SuspensionOwner, reply: u64) -> Result<(), ()> {
        if (route, dispatch, key, owner, reply, self.phase)
            == (self.route, self.dispatch, self.frame.key, self.frame.owner, self.binding.reply_object, LanePhase::Running)
            && reply != 0 { Ok(()) } else { Err(()) }
    }
    fn terminal(&self, _: TerminalIdentity, _: u64) -> Result<Terminal, ()> {
        panic!("fixture holds a nested continuation, not a terminal")
    }
}
const LANE: LaneHandle = LaneHandle { index: 48, generation: 1 };
const ROUTE: PeerRoute = PeerRoute(1_152_921_504_606_847_028);
const DISPATCH: LaneDispatchIdentity = LaneDispatchIdentity { lane: LANE, epoch: 302_846 };
const OWNER: SuspensionOwner = SuspensionOwner { dispatch_id: 1749 };
const KEY: SuspensionKey = SuspensionKey { kind: SuspensionKind::RootMaintenance, id: 9 };
const ORIGIN: u64 = 86_077;
const OLD_REPLY: u64 = 86_090;
const NEW_REPLY: u64 = 85_974;
const ROOT_REPLY: u64 = 86_003;
const SERVICE_TICKET: u64 = 128_145;
const TCB: u64 = 375_348;
const PML4: u64 = 0x4140;
const FAULT_EP: u64 = 0x333;
const SHARED_VA: u64 = 0x1000;
const CLOCK: u64 = 100;
static NOW: AtomicU64 = AtomicU64::new(CLOCK);
static SERVICE_SETTLED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(true);
fn monotonic_time_100ns() -> u64 { NOW.load(Ordering::Relaxed) }
static mut COMPONENT_SUSPENSIONS: Lanes = Lanes {
    route: ROUTE, dispatch: DISPATCH,
    binding: Binding { executor_id: TCB, reply_object: OLD_REPLY, receive_endpoint: 2 },
    frame: Frame { key: KEY, owner: OWNER, phase: SuspensionPhase::MaintenanceResuming { observed_pass: 20 } },
    phase: LanePhase::Running,
};
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct PhysicalSource { tcb: u64, pml4: u64 }
const SOURCE: PhysicalSource = PhysicalSource { tcb: TCB, pml4: PML4 };
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct ChildWorkPhysicalIdentity {
    route: PeerRoute, dispatch: LaneDispatchIdentity, reply_cap: u64,
    tcb: u64, pml4: u64, shared_va: u64,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Channel { ingress_route: Option<PeerRoute>, reply_cap: u64, tcb: u64, pml4: u64, fault_ep: u64, shared_va: u64 }
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct NestedRestoreTicket { route: PeerRoute, dispatch: LaneDispatchIdentity, sequence: u64, reply: u64 }
impl NestedRestoreTicket {
    fn identity(self) -> Self { self }
    fn route(self) -> PeerRoute { self.route }
    fn dispatch(self) -> LaneDispatchIdentity { self.dispatch }
    fn sequence(self) -> u64 { self.sequence }
}
#[derive(Clone, Copy)]
struct Yielded { route: PeerRoute, dispatch: LaneDispatchIdentity, reply: u64, owner: SuspensionOwner }
#[derive(Clone, Copy)]
struct Pump { reply_cap: u64 }
#[derive(Clone, Copy)]
struct Snapshot { pump: Pump, channel: Channel }
#[derive(Clone, Copy)]
struct Pending { yielded: Yielded, snapshot: Snapshot }
#[derive(Clone, Copy)]
enum RootMaintenancePumpCompletion { GuiCopyoutReply(()), GuiCopyoutPending(()), Completed, ServiceReparked, Refused }

// These boundary observations model the shared lane and physical receiver. No
// scheduler service, transfer or receive is run by a selection-only fixture.
mod driver_launch {
    use super::*;
    #[derive(Debug, Eq, PartialEq)]
    pub struct PendingSchedulerYield {
        pub physical: ChildWorkPhysicalIdentity,
        pub channel_reply: u64,
        pub child_work_capable: bool,
        pub fault_ep: u64,
        pub retryable: bool,
        pub restore: Option<NestedRestoreTicket>,
        pub post_receive: bool,
        pub waiting_for_page: bool,
    }
    #[derive(Debug, Eq, PartialEq)]
    pub enum HostedPumpRestore { SchedulerYieldRetained(PendingSchedulerYield) }
    impl HostedPumpRestore {
        pub fn scheduler(&self) -> &PendingSchedulerYield {
            let Self::SchedulerYieldRetained(pending) = self; pending
        }
        pub fn scheduler_mut(&mut self) -> &mut PendingSchedulerYield {
            let Self::SchedulerYieldRetained(pending) = self; pending
        }
        pub fn child_work_identity(&self) -> Option<ChildWorkPhysicalIdentity> {
            let pending = self.scheduler();
            (pending.physical.reply_cap != 0 && pending.channel_reply == pending.physical.reply_cap)
                .then_some(pending.physical)
        }
        pub unsafe fn root_nested_receive_channel(&self, route: PeerRoute, dispatch: LaneDispatchIdentity)
            -> Option<(Channel, Option<NestedRestoreTicket>)> {
            use crate::spawn_hosts::shared_ingress::owner::runtime;
            let pending = self.scheduler();
            let identity = self.child_work_identity()?;
            if !pending.retryable || pending.child_work_capable || identity.route != route || identity.dispatch != dispatch
                || runtime::dispatch(route).ok() != Some(dispatch)
                || runtime::current_reply(route).ok() != Some(identity.reply_cap)
                || runtime::physical_source(route).ok() != Some(PhysicalSource { tcb: identity.tcb, pml4: identity.pml4 })
            { return None; }
            Some((Channel { ingress_route: Some(route), reply_cap: identity.reply_cap, tcb: identity.tcb,
                pml4: identity.pml4, fault_ep: pending.fault_ep, shared_va: identity.shared_va }, pending.restore))
        }
        pub unsafe fn root_nested_running_receive_channel(&self, route: PeerRoute, dispatch: LaneDispatchIdentity)
            -> Option<Channel> {
            let pending = self.scheduler();
            if !pending.post_receive && !pending.waiting_for_page { return None; }
            let (channel, restore) = self.root_nested_receive_channel(route, dispatch)?;
            restore.is_none().then_some(channel)
        }
        pub fn retryable_continuation(&self) -> bool { self.scheduler().retryable }
        pub fn awaiting_own_wake(&self) -> bool { false }
    }
    pub struct Services;
    impl Services {
        pub fn settled(&self, ticket: u64) -> bool {
            ticket == SERVICE_TICKET && SERVICE_SETTLED.load(Ordering::Relaxed)
        }
    }
    pub fn with_service_continuations<T>(operation: impl FnOnce(&Services) -> T) -> T { operation(&Services) }
}
mod spawn_hosts { pub mod shared_ingress { pub mod owner { pub mod runtime {
    use crate::*;
    #[derive(Clone, Copy, Debug)]
    pub struct RunningSnapshot {
        pub lane: LaneHandle,
        pub binding: Option<Binding>,
        pub dispatch: Option<LaneDispatchIdentity>,
        pub route: Option<PeerRoute>,
        pub physical: Option<PhysicalSource>,
        pub quarantined: Option<bool>,
    }
    pub struct HoldSnapshot { pub running: Option<RunningSnapshot> }
    pub unsafe fn hold_snapshot() -> HoldSnapshot {
        let lanes = &*core::ptr::addr_of!(COMPONENT_SUSPENSIONS);
        HoldSnapshot { running: (lanes.phase == LanePhase::Running).then_some(RunningSnapshot {
            lane: lanes.dispatch.lane(), binding: Some(lanes.binding), dispatch: Some(lanes.dispatch),
            route: Some(lanes.route), physical: physical_source(lanes.route).ok(), quarantined: Some(false),
        }) }
    }
    pub unsafe fn dispatch(route: PeerRoute) -> Result<LaneDispatchIdentity, ()> {
        let lanes = &*core::ptr::addr_of!(COMPONENT_SUSPENSIONS);
        if lanes.route == route { Ok(lanes.dispatch) } else { Err(()) }
    }
    pub unsafe fn current_reply(route: PeerRoute) -> Result<u64, ()> {
        let lanes = &*core::ptr::addr_of!(COMPONENT_SUSPENSIONS);
        if lanes.route == route { Ok(lanes.binding.reply_object) } else { Err(()) }
    }
    pub unsafe fn physical_source(route: PeerRoute) -> Result<PhysicalSource, ()> {
        if route == ROUTE { Ok(SOURCE) } else { Err(()) }
    }
    pub mod nested {
        use crate::*;
        pub unsafe fn ticket_matches_channel(ticket: NestedRestoreTicket, route: PeerRoute, reply: u64) -> bool {
            ticket.route == route && ticket.reply == reply
                && super::dispatch(route).ok() == Some(ticket.dispatch)
                && super::current_reply(route).ok() == Some(reply)
        }
    }
} } } }
"#;

const ROW: &str = r#"
// Only fields touched by the actual retained-result and selector functions are
// modeled. Post-pump transfers are deliberately unreachable, and their guard
// sinks panic if a nested continuation is ever misclassified as one.
struct Row {
    generation: u64,
    pending: Pending,
    active_reply: u64,
    root_reply: u64,
    state: State,
    key: Option<SuspensionKey>,
    due_at: u64,
    nested_service: Option<driver_launch::HostedPumpRestore>,
    nested_refused: Option<driver_launch::HostedPumpRestore>,
    refused_return: Option<()>,
    nested_ticket: Option<u64>,
    nested_channel: Option<Channel>,
    nested_entering: bool,
    nested_started: bool,
    post_pump: Option<PostPump>,
    gui_reply_in_flight: bool,
    gui_capture_in_flight: bool,
}
static mut ROWS: Vec<Option<Slot>> = Vec::new();
static NEXT_READY_CURSOR: AtomicU64 = AtomicU64::new(0);
fn result_kind(result: RootMaintenancePumpCompletion) -> Option<RootMaintenanceTransferKind> {
    match result {
        RootMaintenancePumpCompletion::Completed => Some(RootMaintenanceTransferKind::Terminal),
        RootMaintenancePumpCompletion::ServiceReparked => Some(RootMaintenanceTransferKind::ServiceWait),
        _ => None,
    }
}
fn expected_key_kind(_: RootMaintenanceTransferKind) -> SuspensionKind { panic!("not a frame transfer") }
fn returned_service_wait_external_is_exact(_: RootMaintenanceTicket, _: RootMaintenancePumpCompletion) -> bool {
    panic!("not a service-wait transfer")
}
fn returned_receive_parent_is_exact(_: RootMaintenanceTicket, _: RootMaintenancePumpCompletion) -> bool {
    panic!("not a receive transfer")
}
fn transferred_receive_parent_is_exact(_: RootMaintenanceTicket, _: RootMaintenancePumpCompletion, _: SuspensionKey) -> bool {
    panic!("not a transferred receive")
}
"#;

const CASES: &str = r#"
fn channel(reply: u64) -> Channel {
    Channel { ingress_route: Some(ROUTE), reply_cap: reply, tcb: TCB, pml4: PML4, fault_ep: FAULT_EP, shared_va: SHARED_VA }
}
fn continued(reply: u64) -> driver_launch::HostedPumpRestore {
    driver_launch::HostedPumpRestore::SchedulerYieldRetained(driver_launch::PendingSchedulerYield {
        physical: ChildWorkPhysicalIdentity { route: ROUTE, dispatch: DISPATCH, reply_cap: reply,
            tcb: TCB, pml4: PML4, shared_va: SHARED_VA }, channel_reply: reply,
        child_work_capable: false, fault_ep: FAULT_EP, retryable: true, restore: None,
        post_receive: false, waiting_for_page: false,
    })
}
struct Fixture;
impl Fixture {
    unsafe fn new(binding_reply: u64) -> (Self, RootMaintenanceTicket) {
        COMPONENT_SUSPENSIONS = Lanes {
            route: ROUTE, dispatch: DISPATCH,
            binding: Binding { executor_id: TCB, reply_object: binding_reply, receive_endpoint: 2 },
            frame: Frame { key: KEY, owner: OWNER, phase: SuspensionPhase::MaintenanceResuming { observed_pass: 20 } },
            phase: LanePhase::Running,
        };
        NOW.store(CLOCK, Ordering::Relaxed);
        SERVICE_SETTLED.store(true, Ordering::Relaxed);
        let rows = &mut *core::ptr::addr_of_mut!(ROWS);
        assert!(rows.is_empty());
        rows.push(Some(Slot::Active(Row {
            generation: 3,
            pending: Pending { yielded: Yielded { route: ROUTE, dispatch: DISPATCH, reply: ORIGIN, owner: OWNER },
                snapshot: Snapshot { pump: Pump { reply_cap: ORIGIN }, channel: channel(ORIGIN) } },
            active_reply: OLD_REPLY, root_reply: ROOT_REPLY, state: State::Resuming,
            key: Some(KEY), due_at: 0, nested_service: None, nested_refused: None,
            refused_return: None, nested_ticket: Some(SERVICE_TICKET),
            nested_channel: Some(channel(OLD_REPLY)), nested_entering: true, nested_started: true,
            post_pump: None, gui_reply_in_flight: false, gui_capture_in_flight: false,
        })));
        (Self, RootMaintenanceTicket { index: 0, generation: 3, route: ROUTE, dispatch: DISPATCH,
            reply: OLD_REPLY, origin_reply: ORIGIN, root_reply: ROOT_REPLY, owner: OWNER })
    }
}
impl Drop for Fixture { fn drop(&mut self) { unsafe { (&mut *core::ptr::addr_of_mut!(ROWS)).clear(); } } }

#[test]
fn a_retained_nested_receive_with_a_later_authenticated_call_is_selectable() {
    unsafe {
        let (_fixture, old) = Fixture::new(NEW_REPLY);
        // The restored receive already adopted a later Call. The continuation
        // retains the new channel/result Reply and the same physical dispatch.
        // Selection is deliberately made with an elapsed deadline; failure is
        // about stale Reply identity, independent of the running-lane gate.
        let returned = return_nested(old, continued(NEW_REPLY)).expect("exact owner must accept its returned continuation");
        let rebased = RootMaintenanceTicket { reply: NEW_REPLY, ..old };
        assert_eq!(returned, rebased);
        assert_eq!(next_returned_ticket(), Some(rebased), "durable row retained the old physical Reply and lost selection");
        assert!(row(old).is_none(), "stale active-Reply selector must no longer address the row");
        let stored = row(rebased).expect("rebased row");
        assert_eq!(stored.pending.yielded.reply, ORIGIN);
        assert_eq!(stored.pending.snapshot.pump.reply_cap, ORIGIN);
        assert_eq!(stored.root_reply, ROOT_REPLY);
        assert_eq!(stored.nested_service.as_ref().unwrap().scheduler().physical.reply_cap, NEW_REPLY);
        assert_eq!(stored.nested_channel, Some(channel(NEW_REPLY)));
        assert!(!stored.nested_entering);
    }
}

#[test]
fn unchanged_reply_remains_selectable_and_due_at_is_respected() {
    unsafe {
        let (_fixture, old) = Fixture::new(OLD_REPLY);
        assert_eq!(return_nested(old, continued(OLD_REPLY)).expect("unchanged Reply can return"), old);
        assert_eq!(next_returned_ticket(), Some(old));
        row_mut(old).unwrap().due_at = CLOCK + 1;
        assert_eq!(next_returned_ticket(), None);
        NOW.store(CLOCK + 1, Ordering::Relaxed);
        assert_eq!(next_returned_ticket(), Some(old));
    }
}

// A returned, already-renewed physical receive must not use the ordinary
// maintenance backoff as an owner-selection barrier while its lane runs.
unsafe fn running_fixture(post_receive: bool, waiting_for_page: bool)
    -> (Fixture, RootMaintenanceTicket, runtime::RunningSnapshot) {
    let (fixture, old) = Fixture::new(NEW_REPLY);
    let mut witness = continued(NEW_REPLY);
    witness.scheduler_mut().post_receive = post_receive;
    witness.scheduler_mut().waiting_for_page = waiting_for_page;
    let ticket = return_nested(old, witness).unwrap();
    row_mut(ticket).unwrap().due_at = CLOCK + 100;
    let running = runtime::hold_snapshot().running.unwrap();
    (fixture, ticket, running)
}
use crate::spawn_hosts::shared_ingress::owner::runtime;

#[test]
fn a_running_post_receive_owner_can_be_selected_before_its_ordinary_retry_deadline() {
    unsafe {
        let (_fixture, ticket, running) = running_fixture(true, false);
        assert_eq!(next_returned_ticket(), None, "ordinary selection still honors the deadline");
        assert_eq!(next_running_ticket(&running), Some(ticket),
            "the current running receive has one authenticated maintenance owner");
        let stored = row(ticket).unwrap();
        assert_eq!(stored.due_at, CLOCK + 100, "exact selection must not clear ordinary backoff");
        assert!(stored.nested_service.is_some() && !stored.nested_entering,
            "selection grants no effect or continuation transfer");
    }
}

#[test]
fn a_running_page_wait_has_the_same_exact_selection_without_fresh_service() {
    unsafe {
        let (_fixture, ticket, running) = running_fixture(false, true);
        assert_eq!(next_returned_ticket(), None);
        assert_eq!(next_running_ticket(&running), Some(ticket));
        assert_eq!(row(ticket).unwrap().due_at, CLOCK + 100);
    }
}

/// The row after its nested continuation returned: only the stored result is left.
unsafe fn returned_fixture(result: RootMaintenancePumpCompletion)
    -> (Fixture, RootMaintenanceTicket, runtime::RunningSnapshot) {
    let (fixture, old) = Fixture::new(OLD_REPLY);
    let row = row_mut(old).unwrap();
    row.nested_ticket = None;
    row.nested_channel = None;
    row.nested_entering = false;
    row.nested_started = false;
    row.post_pump = Some(PostPump { result, phase: RootMaintenanceTransferPhase::Returned });
    row.due_at = CLOCK + 100;
    let running = runtime::hold_snapshot().running.unwrap();
    (fixture, old, running)
}

/// #732: a result deferred without effect leaves its lane running, and no other row can
/// continue that lane. The root stopped here because only the ordinary selector knew it.
#[test]
fn a_deferred_result_is_selected_for_its_own_running_lane() {
    for result in [RootMaintenancePumpCompletion::GuiCopyoutPending(()),
        RootMaintenancePumpCompletion::GuiCopyoutReply(()), RootMaintenancePumpCompletion::Completed] {
        unsafe {
            let (_fixture, ticket, running) = returned_fixture(result);
            assert_eq!(next_returned_ticket(), None, "ordinary selection still honors the deadline");
            assert_eq!(next_running_ticket(&running), Some(ticket));
            assert_eq!(row(ticket).unwrap().due_at, CLOCK + 100);
        }
    }
}

#[test]
fn a_result_that_may_not_be_repeated_is_never_selected_for_a_running_lane() {
    unsafe {
        for result in [RootMaintenancePumpCompletion::ServiceReparked,
            RootMaintenancePumpCompletion::Refused] {
            let (_fixture, _, running) = returned_fixture(result);
            assert_eq!(next_running_ticket(&running), None);
        }
        let changes: [fn(&mut Row); 6] = [
            |row| row.gui_reply_in_flight = true,
            |row| row.gui_capture_in_flight = true,
            |row| row.refused_return = Some(()),
            |row| row.state = State::Quarantined,
            |row| row.post_pump.as_mut().unwrap().phase = RootMaintenanceTransferPhase::Indeterminate,
            |row| row.active_reply = NEW_REPLY,
        ];
        for change in changes {
            let (_fixture, ticket, running) =
                returned_fixture(RootMaintenancePumpCompletion::GuiCopyoutReply(()));
            change(row_mut(ticket).unwrap());
            assert_eq!(next_running_ticket(&running), None);
        }
    }
}

#[test]
fn running_selection_refuses_stale_or_incomplete_physical_witnesses() {
    unsafe {
        let (_fixture, ticket, running) = running_fixture(true, false);
        let mut stale = [running; 12];
        stale[0].lane.generation += 1;
        stale[1].dispatch = Some(LaneDispatchIdentity { epoch: DISPATCH.epoch + 1, ..DISPATCH });
        stale[2].route = Some(PeerRoute(ROUTE.0 + 1));
        stale[3].binding.as_mut().unwrap().reply_object = OLD_REPLY;
        stale[4].binding.as_mut().unwrap().executor_id += 1;
        stale[5].binding.as_mut().unwrap().receive_endpoint += 1;
        stale[6].physical.as_mut().unwrap().tcb += 1;
        stale[7].physical.as_mut().unwrap().pml4 += 1;
        stale[8].quarantined = Some(true);
        stale[9].quarantined = None;
        stale[10].physical = None;
        stale[11].binding = None;
        for witness in stale {
            assert_eq!(next_running_ticket(&witness), None, "stale witness {witness:?}");
        }
        // Even a formerly correct snapshot cannot authorize work after a newer Call.
        COMPONENT_SUSPENSIONS.binding.reply_object = NEW_REPLY + 1;
        assert_eq!(next_running_ticket(&running), None);
        assert_eq!(row(ticket).unwrap().due_at, CLOCK + 100);
    }
}

#[test]
fn running_selection_refuses_quarantined_entering_unready_and_unwitnessed_rows() {
    unsafe {
        let (_fixture, ticket, running) = running_fixture(true, false);
        row_mut(ticket).unwrap().state = State::Quarantined;
        assert_eq!(next_running_ticket(&running), None);
        row_mut(ticket).unwrap().state = State::Resuming;
        row_mut(ticket).unwrap().nested_entering = true;
        assert_eq!(next_running_ticket(&running), None);
        row_mut(ticket).unwrap().nested_entering = false;
        row_mut(ticket).unwrap().nested_started = false;
        SERVICE_SETTLED.store(false, Ordering::Relaxed);
        assert_eq!(next_running_ticket(&running), None);
        SERVICE_SETTLED.store(true, Ordering::Relaxed);
        row_mut(ticket).unwrap().nested_started = true;
        row_mut(ticket).unwrap().nested_service.as_mut().unwrap().scheduler_mut().post_receive = false;
        assert_eq!(next_running_ticket(&running), None, "ordinary scheduler retry is not a running receive witness");
        NOW.store(CLOCK + 100, Ordering::Relaxed);
        assert_eq!(next_returned_ticket(), Some(ticket), "ordinary retry retains its independent selection contract");
    }
}

#[test]
fn running_selection_refuses_two_rows_claiming_the_same_physical_receive() {
    unsafe {
        let (_fixture, ticket, running) = running_fixture(true, false);
        let original = row(ticket).unwrap();
        let mut duplicate = continued(NEW_REPLY);
        duplicate.scheduler_mut().post_receive = true;
        let second = Row {
            generation: original.generation + 1, pending: original.pending,
            active_reply: original.active_reply, root_reply: original.root_reply,
            state: State::Resuming, key: original.key, due_at: original.due_at,
            nested_service: Some(duplicate), nested_refused: None, refused_return: None,
            nested_ticket: original.nested_ticket,
            nested_channel: original.nested_channel, nested_entering: false, nested_started: true,
            post_pump: None, gui_reply_in_flight: false, gui_capture_in_flight: false,
        };
        (&mut *core::ptr::addr_of_mut!(ROWS)).push(Some(Slot::Active(second)));
        assert_eq!(next_running_ticket(&running), None, "two matching owners cannot authorize one receive");
        assert!(row(ticket).unwrap().nested_service.is_some());
    }
}

#[test]
fn a_renewed_nested_execution_requires_its_exact_restore_scope() {
    unsafe {
        let (_fixture, old) = Fixture::new(NEW_REPLY);
        COMPONENT_SUSPENSIONS.phase = LanePhase::NestedExecution(19);
        let mut parked = continued(NEW_REPLY);
        parked.scheduler_mut().restore = Some(NestedRestoreTicket { route: ROUTE,
            dispatch: DISPATCH, sequence: 18, reply: NEW_REPLY });
        let mut parked = return_nested(old, parked).expect_err("foreign nested scope must not rebase");
        assert!(row(old).unwrap().nested_entering);
        parked.scheduler_mut().restore = Some(NestedRestoreTicket { route: ROUTE,
            dispatch: DISPATCH, sequence: 19, reply: NEW_REPLY });
        let rebased = RootMaintenanceTicket { reply: NEW_REPLY, ..old };
        assert_eq!(return_nested(old, parked).expect("exact nested restore witness"), rebased);
        assert_eq!(next_returned_ticket(), Some(rebased));
    }
}

#[test]
fn retryable_unwitnessed_return_is_fenced_but_nonretryable_unchanged_owner_can_be_retained() {
    unsafe {
        let (_fixture, old) = Fixture::new(OLD_REPLY);
        let mut unwitnessed = continued(OLD_REPLY);
        unwitnessed.scheduler_mut().channel_reply = NEW_REPLY;
        let mut unwitnessed = return_nested(old, unwitnessed).expect_err("no retry authority without exact witness");
        assert!(row(old).unwrap().nested_entering);
        unwitnessed.scheduler_mut().retryable = false;
        assert_eq!(return_nested(old, unwitnessed).expect("unchanged Reply can remain owned for quarantine"), old);
        let stored = row(old).unwrap();
        assert!(!stored.nested_service.as_ref().unwrap().retryable_continuation());
        assert_eq!(stored.active_reply, OLD_REPLY);
    }
}

#[test]
fn stale_owner_ticket_does_not_take_custody() {
    unsafe {
        let (_fixture, old) = Fixture::new(NEW_REPLY);
        for stale in [RootMaintenanceTicket { generation: 2, ..old },
            RootMaintenanceTicket { origin_reply: ORIGIN + 1, ..old },
            RootMaintenanceTicket { root_reply: ROOT_REPLY + 1, ..old },
            RootMaintenanceTicket { dispatch: LaneDispatchIdentity { epoch: DISPATCH.epoch + 1, ..DISPATCH }, ..old }] {
            assert_eq!(return_nested(stale, continued(NEW_REPLY)).err(), Some(continued(NEW_REPLY)));
            assert!(row(old).unwrap().nested_service.is_none());
            assert!(row(old).unwrap().nested_entering);
            assert_eq!(next_returned_ticket(), None);
        }
    }
}

#[test]
fn a_foreign_or_incomplete_physical_witness_cannot_rebase_to_the_running_reply() {
    unsafe {
        for variant in 0..8 {
            let (_fixture, old) = Fixture::new(NEW_REPLY);
            let mut foreign = continued(NEW_REPLY);
            let pending = foreign.scheduler_mut();
            match variant {
                0 => pending.physical.route = PeerRoute(ROUTE.0 + 1),
                1 => pending.physical.dispatch.epoch += 1,
                2 => pending.physical.tcb += 1,
                3 => pending.physical.pml4 += 1,
                4 => pending.channel_reply = OLD_REPLY,
                5 => pending.physical.shared_va += 1,
                6 => pending.fault_ep += 1,
                _ => pending.child_work_capable = true,
            }
            // An uncertain continuation may be returned to its caller or held
            // without retry authority, but never rebase the selected exact row.
            let rejected = return_nested(old, foreign).expect_err("foreign witness must retain old owner custody");
            assert!(row(old).unwrap().nested_entering);
            assert!(row(old).unwrap().nested_service.is_none());
            assert_eq!(next_returned_ticket(), None);
            assert!(row(RootMaintenanceTicket { reply: NEW_REPLY, ..old }).is_none());
            drop(rejected);
        }
    }
}
"#;
