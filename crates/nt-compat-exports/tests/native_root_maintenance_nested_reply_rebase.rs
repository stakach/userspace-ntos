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
        "enum Slot {", "fn row_matches(", "unsafe fn row(ticket:", "unsafe fn row_mut(ticket:",
        "pub(crate) unsafe fn return_nested(", "pub(crate) unsafe fn next_returned_ticket(",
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
    pub enum LanePhase { Running, Suspended }
    pub enum TerminalPhase { Ready {}, Acknowledged {} }
}
use nt_component_suspension::LanePhase;
struct Terminal { phase: nt_component_suspension::TerminalPhase }
#[derive(Clone, Copy)]
struct Binding { executor_id: u64, reply_object: u64, receive_endpoint: u64 }
#[derive(Clone, Copy)]
struct Frame { key: SuspensionKey, owner: SuspensionOwner, phase: SuspensionPhase }
#[derive(Clone, Copy)]
struct Lanes { route: PeerRoute, dispatch: LaneDispatchIdentity, binding: Binding, frame: Frame }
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
        if lane == self.dispatch.lane() { Ok(LanePhase::Running) } else { Err(()) }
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
const SHARED_VA: u64 = 0x1000;
const CLOCK: u64 = 100;
static NOW: AtomicU64 = AtomicU64::new(CLOCK);
fn monotonic_time_100ns() -> u64 { NOW.load(Ordering::Relaxed) }
static mut COMPONENT_SUSPENSIONS: Lanes = Lanes {
    route: ROUTE, dispatch: DISPATCH,
    binding: Binding { executor_id: TCB, reply_object: OLD_REPLY, receive_endpoint: 2 },
    frame: Frame { key: KEY, owner: OWNER, phase: SuspensionPhase::MaintenanceResuming { observed_pass: 20 } },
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
struct Channel { ingress_route: Option<PeerRoute>, reply_cap: u64, tcb: u64, pml4: u64, shared_va: u64 }
#[derive(Clone, Copy)]
struct Yielded { route: PeerRoute, dispatch: LaneDispatchIdentity, reply: u64, owner: SuspensionOwner }
#[derive(Clone, Copy)]
struct Pump { reply_cap: u64 }
#[derive(Clone, Copy)]
struct Snapshot { pump: Pump, channel: Channel }
#[derive(Clone, Copy)]
struct Pending { yielded: Yielded, snapshot: Snapshot }
#[derive(Clone, Copy)]
enum RootMaintenancePumpCompletion { GuiCopyoutReply(()), GuiCopyoutPending(()) }

// These boundary observations model the shared lane and physical receiver. No
// scheduler service, transfer or receive is run by a selection-only fixture.
mod driver_launch {
    use super::*;
    #[derive(Debug, Eq, PartialEq)]
    pub struct PendingSchedulerYield {
        pub physical: ChildWorkPhysicalIdentity,
        pub channel_reply: u64,
        pub child_work_capable: bool,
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
        pub fn retryable_continuation(&self) -> bool { true }
        pub fn awaiting_own_wake(&self) -> bool { false }
    }
    pub struct Services;
    impl Services { pub fn settled(&self, ticket: u64) -> bool { ticket == SERVICE_TICKET } }
    pub fn with_service_continuations<T>(operation: impl FnOnce(&Services) -> T) -> T { operation(&Services) }
}
mod spawn_hosts { pub mod shared_ingress { pub mod owner { pub mod runtime {
    use crate::*;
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
fn result_kind(_: RootMaintenancePumpCompletion) -> Option<RootMaintenanceTransferKind> {
    panic!("nested fixture has no post-pump result")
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
    Channel { ingress_route: Some(ROUTE), reply_cap: reply, tcb: TCB, pml4: PML4, shared_va: SHARED_VA }
}
fn continued(reply: u64) -> driver_launch::HostedPumpRestore {
    driver_launch::HostedPumpRestore::SchedulerYieldRetained(driver_launch::PendingSchedulerYield {
        physical: ChildWorkPhysicalIdentity { route: ROUTE, dispatch: DISPATCH, reply_cap: reply,
            tcb: TCB, pml4: PML4, shared_va: SHARED_VA }, channel_reply: reply,
        child_work_capable: false,
    })
}
struct Fixture;
impl Fixture {
    unsafe fn new(binding_reply: u64) -> (Self, RootMaintenanceTicket) {
        COMPONENT_SUSPENSIONS = Lanes {
            route: ROUTE, dispatch: DISPATCH,
            binding: Binding { executor_id: TCB, reply_object: binding_reply, receive_endpoint: 2 },
            frame: Frame { key: KEY, owner: OWNER, phase: SuspensionPhase::MaintenanceResuming { observed_pass: 20 } },
        };
        NOW.store(CLOCK, Ordering::Relaxed);
        let rows = &mut *core::ptr::addr_of_mut!(ROWS);
        assert!(rows.is_empty());
        rows.push(Some(Slot::Active(Row {
            generation: 3,
            pending: Pending { yielded: Yielded { route: ROUTE, dispatch: DISPATCH, reply: ORIGIN, owner: OWNER },
                snapshot: Snapshot { pump: Pump { reply_cap: ORIGIN }, channel: channel(ORIGIN) } },
            active_reply: OLD_REPLY, root_reply: ROOT_REPLY, state: State::Resuming,
            key: Some(KEY), due_at: 0, nested_service: None, nested_ticket: Some(SERVICE_TICKET),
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
        return_nested(old, continued(NEW_REPLY)).expect("exact owner must accept its returned continuation");
        let rebased = RootMaintenanceTicket { reply: NEW_REPLY, ..old };
        assert_eq!(next_returned_ticket(), Some(rebased), "durable row retained the old physical Reply and lost selection");
        assert!(row(old).is_none(), "stale active-Reply selector must no longer address the row");
        let stored = row(rebased).expect("rebased row");
        assert_eq!(stored.pending.yielded.reply, ORIGIN);
        assert_eq!(stored.pending.snapshot.pump.reply_cap, ORIGIN);
        assert_eq!(stored.root_reply, ROOT_REPLY);
        assert_eq!(stored.nested_service.as_ref().unwrap().scheduler().physical.reply_cap, NEW_REPLY);
        assert!(!stored.nested_entering);
    }
}

#[test]
fn unchanged_reply_remains_selectable_and_due_at_is_respected() {
    unsafe {
        let (_fixture, old) = Fixture::new(OLD_REPLY);
        return_nested(old, continued(OLD_REPLY)).expect("unchanged Reply can return");
        assert_eq!(next_returned_ticket(), Some(old));
        row_mut(old).unwrap().due_at = CLOCK + 1;
        assert_eq!(next_returned_ticket(), None);
        NOW.store(CLOCK + 1, Ordering::Relaxed);
        assert_eq!(next_returned_ticket(), Some(old));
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
        for variant in 0..5 {
            let (_fixture, old) = Fixture::new(NEW_REPLY);
            let mut foreign = continued(NEW_REPLY);
            let pending = foreign.scheduler_mut();
            match variant {
                0 => pending.physical.route = PeerRoute(ROUTE.0 + 1),
                1 => pending.physical.dispatch.epoch += 1,
                2 => pending.physical.tcb += 1,
                3 => pending.physical.pml4 += 1,
                _ => pending.channel_reply = OLD_REPLY,
            }
            // An uncertain continuation may be returned to its caller or held
            // without retry authority, but never rebase the selected exact row.
            let _ = return_nested(old, foreign);
            assert_eq!(next_returned_ticket(), None);
            assert!(row(RootMaintenanceTicket { reply: NEW_REPLY, ..old }).is_none());
        }
    }
}
"#;
