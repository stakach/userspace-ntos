//! Execute the actual File root-restore witness and settlement, with a real
//! detached-row identity check and the crate's real policy. Only the native
//! route queries and legacy settlement effect are sinks. This does not drive a
//! physical restore or reproduce its occurrence on a guest.
use std::process::Command;

const SERVICE: &str = include_str!("../../../components/ntos-executive/src/hosted_service_continuation.rs");
const SCHEDULER: &str = include_str!("../../../components/ntos-executive/src/component_scheduler.rs");
const FILE: &str = include_str!("../../../components/ntos-executive/src/driver_launch.rs");
const OWNERS: &str = include_str!("../../../components/ntos-executive/src/hosted_file_owners.rs");
const POLICY: &str = include_str!("../../nt-component-suspension/src/parked_dispatch.rs");

fn block<'a>(source: &'a str, marker: &str) -> &'a str {
    let start = source.find(marker).expect(marker);
    let open = start + source[start..].find('{').expect("block body");
    let mut depth = 0;
    for (offset, byte) in source[open..].bytes().enumerate() {
        match byte {
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 { return &source[start..=open + offset]; }
            }
            _ => {}
        }
    }
    panic!("unclosed {marker}");
}

#[test]
fn actual_retained_file_root_restore_requires_the_exact_live_owner() {
    let owner = OWNERS.split_once("/// Exact detached File row whose invocation").unwrap().1
        .split_once("/// Match only the executing retained File IRP").unwrap().0;
    let entry = FILE.split_once("impl EntryFileWait {").unwrap().1;
    let mut fixture = SUPPORT.to_owned();
    fixture.push_str("\nmod hosted_file_owners { use super::*;\n/// Exact detached File row whose invocation");
    fixture.push_str(owner);
    fixture.push_str(ROW_SUPPORT);
    fixture.push_str("\n}\nimpl EntryFileWait {\n");
    fixture.push_str(block(entry, "fn capture("));
    fixture.push_str("\n}\nmod nt_component_suspension {\n    #[derive(Clone, Copy, Debug, Eq, PartialEq)]\n");
    fixture.push_str(block(POLICY, "pub enum UnfinishedSettle {"));
    for marker in ["pub const fn settle_unfinished(", "pub const fn settle_unfinished_with_root_retry("] {
        fixture.push('\n'); fixture.push_str(block(POLICY, marker));
    }
    fixture.push_str("\n}\nimpl HostedPumpRestore {\n");
    for marker in ["fn child_work_identity(", "unsafe fn retained_scheduler_restore(", "unsafe fn ready_scheduler_restore(", "fn has_outer_parent("] {
        fixture.push_str(block(SCHEDULER, marker)); fixture.push('\n');
    }
    // None of these pumps waits with an entry parent: see native_entry_parent_file_wait.
    fixture.push_str("unsafe fn release_entry_parent(&mut self) {}\n");
    fixture.push_str("\n}\nimpl PendingSchedulerYield {\n");
    fixture.push_str(block(SCHEDULER, "fn retry_progress("));
    fixture.push_str("\n}\n");
    fixture.push_str(block(SCHEDULER, "enum PendingSchedulerProgress {"));
    fixture.push('\n');
    // Instrument only the legacy entry; its body and actual crate decision stay intact.
    fixture.push_str(&block(SERVICE, "unsafe fn settle_for_file_owner(")
        .replacen("settle_for_file_owner(", "settle_for_file_owner_actual(", 1));
    for marker in ["unsafe fn retained_root_restore_exact(", "unsafe fn settle_for_retained_file_owner("] {
        fixture.push('\n'); fixture.push_str(block(SERVICE, marker));
    }
    fixture.push_str(CASES);
    let dir = std::env::temp_dir().join(format!("ntos-owned-root-restore-{}-{}", std::process::id(),
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));
    std::fs::create_dir(&dir).unwrap();
    let input = dir.join("fixture.rs");
    let binary = dir.join("fixture-test");
    std::fs::write(&input, fixture).unwrap();
    let compiled = Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .args(["--edition=2021", "--test", "-Awarnings"]).arg(&input).arg("-o").arg(&binary)
        .output().unwrap();
    assert!(compiled.status.success(), "native restore witness fixture compile:\n{}", String::from_utf8_lossy(&compiled.stderr));
    let result = Command::new(&binary).arg("--test-threads=1").output().unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    assert!(result.status.success(), "native restore witness fixture:\n{}\n{}",
        String::from_utf8_lossy(&result.stdout), String::from_utf8_lossy(&result.stderr));
}

const SUPPORT: &str = r#"
use std::cell::Cell;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct IrpId(u64);
impl IrpId { fn raw(self) -> u64 { self.0 } }
mod nt_process { pub mod native_handle { pub type NativeHandleCaller = u64; } }
const IRP: IrpId = IrpId(73);
const ROW: u64 = 27;
const INSTANCE: usize = 5;
const CALLER: u64 = 19;
const REPLY: u64 = 41;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct PeerRoute(u64);
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Dispatch { lane: u64, generation: u64, epoch: u64 }
const ROUTE: PeerRoute = PeerRoute(17);
const DISPATCH: Dispatch = Dispatch { lane: 4, generation: 6, epoch: 23 };
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct TicketIdentity { route: PeerRoute, dispatch: Dispatch, sequence: u64 }
impl TicketIdentity { fn dispatch(self) -> Dispatch { self.dispatch } }
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Ticket { index: usize, generation: u64, identity: TicketIdentity }
impl Ticket { fn identity(self) -> TicketIdentity { self.identity } }
const TICKET: Ticket = Ticket { index: 2, generation: 9,
    identity: TicketIdentity { route: ROUTE, dispatch: DISPATCH, sequence: 12 } };

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Channel { ingress_route: Option<PeerRoute>, reply_cap: u64, tcb: u64, pml4: u64, shared_va: u64 }
const CHANNEL: Channel = Channel { ingress_route: Some(ROUTE), reply_cap: REPLY, tcb: 53, pml4: 59, shared_va: 61 };
#[derive(Clone, Copy)]
struct Wait { route: PeerRoute, dispatch: Dispatch, reply: u64, token: u64 }
#[derive(Clone, Copy)]
struct PumpResult { reply_cap: u64, service_wait_yield: Option<Wait>, nested_wait: bool }
impl PumpResult {
    fn is_nested_acknowledged_wait_yield(&self) -> bool { self.nested_wait }
    fn is_service_wait_yield(&self) -> bool { self.service_wait_yield.is_some() && !self.nested_wait }
}
const RESULT: PumpResult = PumpResult { reply_cap: REPLY, service_wait_yield: None, nested_wait: false };

#[derive(Clone, Copy, Eq, PartialEq)]
enum SchedulerYieldOrigin { ServiceRefused, PhysicalParkRetained }
#[derive(Clone, Copy)]
enum SchedulerYieldStep { Service, Restore(Ticket), Receive, Quarantined(Ticket) }
struct Entered { parent: Option<u64>, route: Option<PeerRoute>, channel: Channel, result: PumpResult, step: SchedulerYieldStep }
struct PendingSchedulerYield {
    entered: Entered, dispatch: Option<Dispatch>, origin: SchedulerYieldOrigin,
    waiting_for_projection: bool, waiting_for_page: bool,
    // The actual continuation is move-only. Keep a noncopy witness of its allocation.
    owner: Box<u64>,
}
struct ChildPending { parent: Option<u64>, channel: Channel, dispatch: Dispatch, result: PumpResult }
struct WaitPending { entered: Entered, wait: Wait, retryable: bool, entry_wait: bool }
impl WaitPending { fn has_entry_file_wait(&self) -> bool { self.entry_wait } }
enum HostedPumpRestore {
    Restored(u64), Unattributed(u64), Retained { result: u64 },
    WallRetained { parent: Option<u64>, owner: Box<u64> },
    ChildWorkReady { parent: Option<u64>, result: PumpResult, channel: Channel, dispatch: Dispatch },
    ChildWorkQuarantined { parent: Option<u64> }, ChildWorkPending(ChildPending),
    SchedulerYieldRetained(PendingSchedulerYield),
    ParkedDispatchWait(WaitPending), NestedAcknowledgedWait(WaitPending),
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct ChildWorkPhysicalIdentity {
    route: PeerRoute, dispatch: Dispatch, reply_cap: u64, tcb: u64, pml4: u64, shared_va: u64,
}
#[derive(Clone, Copy)]
pub(crate) struct EntryFileWait { owner: hosted_file_owners::EntryFileWaitOwner, parent: Option<()> }
mod driver_launch { pub(crate) use super::EntryFileWait; }

#[derive(Clone, Copy, Eq, PartialEq)]
enum TicketPhase { RestorePending, ServiceAwait, Invalid }
#[derive(Clone, Copy)]
struct State {
    root: bool, bootstrap: bool, may_block: bool, scheduler: bool, continuing: bool,
    running: bool, current_dispatch: Dispatch, current_reply: u64, ticket_phase: TicketPhase,
}
const NORMAL: State = State { root: true, bootstrap: false, may_block: true, scheduler: false,
    continuing: false, running: false, current_dispatch: DISPATCH, current_reply: REPLY,
    ticket_phase: TicketPhase::RestorePending };
thread_local! {
    static STATE: Cell<State> = const { Cell::new(NORMAL) };
    static FALLBACK: Cell<usize> = const { Cell::new(0) };
    static SETTLE: Cell<usize> = const { Cell::new(0) };
    static EXACT_TRACE: Cell<usize> = const { Cell::new(0) };
    static CHANNEL_QUERIES: Cell<usize> = const { Cell::new(0) };
}
fn state() -> State { STATE.with(Cell::get) }
fn change(f: impl FnOnce(&mut State)) { STATE.with(|cell| { let mut s = cell.get(); f(&mut s); cell.set(s); }); }
mod serial_records { pub fn is_root_executor() -> bool { super::state().root } }
mod dispatcher_bootstrap { pub unsafe fn is_owned() -> bool { super::state().bootstrap } }
mod service_sec_image { pub unsafe fn root_wait_may_block() -> bool { super::state().may_block } }
mod component_scheduler { pub fn is_active() -> bool { super::state().scheduler } }
fn continuing() -> Option<()> { state().continuing.then_some(()) }
mod spawn_hosts {
    pub fn autonomous_continuation_parent_fenced(_: super::Ticket) -> bool { false }
    pub fn autonomous_continuation_parent_current(_: super::Ticket) -> bool { false }
    pub fn autonomous_continuation_parent_due(_: super::Ticket) -> bool { false }
    pub mod shared_ingress {
        pub mod owner {
            pub mod runtime {
                use crate::{state, PeerRoute, Dispatch, Channel, ROUTE, CHANNEL, CHANNEL_QUERIES};
                pub fn running_lane() -> Option<u64> { state().running.then_some(5) }
                // The channel query authenticates the physical TCB/address-space separately
                // from the copy of the numeric route in PumpChannel.
                pub fn channel_route(channel: &Channel) -> Result<Option<PeerRoute>, ()> {
                    CHANNEL_QUERIES.with(|n| n.set(n.get() + 1));
                    if channel.ingress_route != CHANNEL.ingress_route || channel.tcb != CHANNEL.tcb
                        || channel.pml4 != CHANNEL.pml4 || channel.shared_va != CHANNEL.shared_va { return Err(()); }
                    Ok(Some(ROUTE))
                }
                pub fn dispatch(route: PeerRoute) -> Result<Dispatch, ()> {
                    if route == ROUTE { Ok(state().current_dispatch) } else { Err(()) }
                }
                pub fn current_reply(route: PeerRoute) -> Result<u64, ()> {
                    if route == ROUTE { Ok(state().current_reply) } else { Err(()) }
                }
                pub mod nested {
                    use crate::{state, Ticket, TicketPhase, PeerRoute, ROUTE, REPLY, TICKET};
                    pub(crate) type NestedRestoreTicket = Ticket;
                    pub fn ticket_matches_channel(ticket: Ticket, route: PeerRoute, reply: u64) -> bool {
                        state().ticket_phase != TicketPhase::Invalid && ticket == TICKET
                            && route == ROUTE && reply == REPLY
                    }
                    pub fn restore_ready_ticket(ticket: Ticket) -> bool {
                        state().ticket_phase == TicketPhase::RestorePending && ticket == TICKET
                    }
                }
            }
        }
    }
}
use spawn_hosts::shared_ingress::owner::runtime::nested;
struct KeptPump;
enum KeptFence { Result(u64), Walled(()) }
impl KeptPump { fn fence(self) -> KeptFence { KeptFence::Result(999) } }
struct RootTurn { pump: HostedPumpRestore }
enum ServicePump { Finished(u64), Fenced(u64), RootTurn(RootTurn), Kept(KeptPump) }
// Legacy physical settlement is a sink: no retry or receive is performed here.
fn settle(pump: HostedPumpRestore) -> ServicePump {
    SETTLE.with(|n| n.set(n.get() + 1));
    match pump {
        HostedPumpRestore::Restored(n) | HostedPumpRestore::Unattributed(n)
        | HostedPumpRestore::Retained { result: n } => ServicePump::Finished(n),
        _ => ServicePump::Finished(999),
    }
}
unsafe fn settle_for_file_owner(pump: HostedPumpRestore) -> HostedPumpRestore {
    FALLBACK.with(|n| n.set(n.get() + 1));
    settle_for_file_owner_actual(pump)
}
fn trace_file_owner(_: &[u8]) {}
fn trace_retained_root_restore(owner: &EntryFileWait, ticket: Ticket, physical: &ChildWorkPhysicalIdentity) {
    assert_eq!(owner.owner.trace_identity(), (ROW, IRP.raw()));
    assert_eq!(ticket, TICKET);
    assert_eq!(*physical, ChildWorkPhysicalIdentity { route: ROUTE, dispatch: DISPATCH,
        reply_cap: REPLY, tcb: CHANNEL.tcb, pml4: CHANNEL.pml4, shared_va: CHANNEL.shared_va });
    EXACT_TRACE.with(|n| n.set(n.get() + 1));
}
"#;

// The exact EntryFileWaitOwner and capture are extracted above. Model the row's
// mutable lifecycle and the live-route observation, not its owner matching.
const ROW_SUPPORT: &str = r#"
#[derive(Clone, Copy, Eq, PartialEq)]
enum Flight { Dispatch, PumpSuspended }
enum Payload { PumpSuspended(()) }
struct Authority { instance: usize }
struct Row { id: u64, irp_id: Option<IrpId>, flight: Flight, payload: Option<Payload>,
    authorities: Vec<Authority>, caller: u64, live: bool }
impl Row { fn live_route(&self) -> bool { self.live } }
static mut ROWS: Vec<Row> = Vec::new();
pub(super) fn reset() { unsafe {
    let rows = &mut *core::ptr::addr_of_mut!(ROWS);
    rows.clear(); rows.push(Row { id: ROW, irp_id: Some(IRP), flight: Flight::Dispatch,
        payload: None, authorities: vec![Authority { instance: INSTANCE }], caller: CALLER, live: true });
} }
pub(super) fn invalidate(case: u8) { unsafe {
    let row = &mut (&mut *core::ptr::addr_of_mut!(ROWS))[0];
    match case {
        0 => row.id += 1,
        1 => row.irp_id = Some(IrpId(IRP.0 + 1)),
        2 => row.flight = Flight::PumpSuspended,
        3 => row.payload = Some(Payload::PumpSuspended(())),
        4 => row.authorities[0].instance += 1,
        5 => row.live = false,
        _ => unreachable!(),
    }
} }
"#;

const CASES: &str = r#"
fn setup() -> (EntryFileWait, HostedPumpRestore) {
    STATE.with(|s| s.set(NORMAL));
    for cell in [&FALLBACK, &SETTLE, &EXACT_TRACE, &CHANNEL_QUERIES] { cell.with(|n| n.set(0)); }
    hosted_file_owners::reset();
    let owner = EntryFileWait::capture(IRP, INSTANCE, CALLER).unwrap();
    (owner, HostedPumpRestore::SchedulerYieldRetained(PendingSchedulerYield {
        entered: Entered { parent: None, route: Some(ROUTE), channel: CHANNEL, result: RESULT,
            step: SchedulerYieldStep::Restore(TICKET) },
        dispatch: Some(DISPATCH), origin: SchedulerYieldOrigin::ServiceRefused,
        waiting_for_projection: false, waiting_for_page: false, owner: Box::new(87),
    }))
}
fn pending_mut(pump: &mut HostedPumpRestore) -> &mut PendingSchedulerYield {
    let HostedPumpRestore::SchedulerYieldRetained(pending) = pump else { panic!("expected scheduler owner") };
    pending
}
fn address(pump: &HostedPumpRestore) -> usize {
    let HostedPumpRestore::SchedulerYieldRetained(pending) = pump else { panic!("expected scheduler owner") };
    assert_eq!(*pending.owner, 87);
    pending.owner.as_ref() as *const u64 as usize
}
fn counts() -> (usize, usize, usize) { (FALLBACK.with(Cell::get), SETTLE.with(Cell::get), EXACT_TRACE.with(Cell::get)) }
fn assert_falls_back(pump: HostedPumpRestore, owner: Option<EntryFileWait>) {
    let result = unsafe { settle_for_retained_file_owner(pump, owner) };
    assert!(matches!(result, HostedPumpRestore::Restored(999)));
    assert_eq!(counts(), (1, 1, 0));
}
#[test]
fn exact_parentless_restore_keeps_the_same_move_only_pump() {
    let (owner, pump) = setup();
    let saved = address(&pump);
    let result = unsafe { settle_for_retained_file_owner(pump, Some(owner)) };
    assert_eq!(address(&result), saved);
    let HostedPumpRestore::SchedulerYieldRetained(pending) = result else { panic!("lost owner") };
    assert!(matches!(pending.entered.step, SchedulerYieldStep::Restore(ticket) if ticket == TICKET));
    assert_eq!(pending.entered.channel, CHANNEL);
    assert_eq!(counts(), (0, 0, 1));
    assert_eq!(CHANNEL_QUERIES.with(Cell::get), 1);
}
#[test]
fn stale_or_absent_file_witness_cannot_transfer() {
    for case in 0..6 {
        let (owner, pump) = setup(); hosted_file_owners::invalidate(case);
        assert_falls_back(pump, Some(owner));
    }
    let (_, pump) = setup();
    assert!(EntryFileWait::capture(IRP, INSTANCE, CALLER + 1).is_none());
    assert_falls_back(pump, None);
    let (mut owner, pump) = setup(); owner.parent = Some(());
    assert_falls_back(pump, Some(owner));
}
#[test]
fn stale_ticket_route_dispatch_reply_or_channel_cannot_transfer() {
    for case in 0..12 {
        let (owner, mut pump) = setup(); let pending = pending_mut(&mut pump);
        match case {
            0 => pending.entered.step = SchedulerYieldStep::Restore(Ticket { generation: TICKET.generation + 1, ..TICKET }),
            1 => pending.entered.step = SchedulerYieldStep::Restore(Ticket { identity: TicketIdentity { dispatch: Dispatch { epoch: DISPATCH.epoch + 1, ..DISPATCH }, ..TICKET.identity }, ..TICKET }),
            2 => pending.entered.route = Some(PeerRoute(18)),
            // Same numeric route and Reply; only the underlying physical channel changed.
            3 => pending.entered.channel.tcb += 1,
            4 => pending.entered.channel.pml4 += 1,
            5 => change(|s| s.current_dispatch.generation += 1),
            6 => change(|s| s.current_reply += 1),
            7 => pending.entered.result.reply_cap += 1,
            8 => change(|s| s.ticket_phase = TicketPhase::Invalid),
            9 => pending.dispatch = None,
            10 => pending.entered.step = SchedulerYieldStep::Restore(Ticket { identity: TicketIdentity { route: PeerRoute(18), ..TICKET.identity }, ..TICKET }),
            11 => pending.entered.channel.reply_cap += 1,
            _ => unreachable!(),
        }
        assert_falls_back(pump, Some(owner));
        if matches!(case, 3 | 4) { assert_eq!(CHANNEL_QUERIES.with(Cell::get), 1); }
    }
}
#[test]
fn a_held_service_await_ticket_remains_on_the_legacy_path() {
    let (owner, pump) = setup();
    change(|s| s.ticket_phase = TicketPhase::ServiceAwait);
    // It is still authenticated as a pending channel; only its restore eligibility differs.
    assert!(nested::ticket_matches_channel(TICKET, ROUTE, REPLY));
    assert!(!nested::restore_ready_ticket(TICKET));
    let result = unsafe { settle_for_retained_file_owner(pump, Some(owner)) };
    assert!(matches!(result, HostedPumpRestore::Restored(999)),
        "ServiceAwait is still service-owned and must use legacy settlement");
    assert_eq!(counts(), (1, 1, 0));
}
#[test]
fn only_the_runtime_parentless_root_restore_can_take_the_new_path() {
    for case in 0..5 {
        let (owner, mut pump) = setup();
        match case {
            0 => change(|s| s.root = false),
            1 => change(|s| s.bootstrap = true),
            2 => change(|s| s.running = true),
            3 => change(|s| s.continuing = true),
            4 => pending_mut(&mut pump).entered.parent = Some(88),
            _ => unreachable!(),
        }
        assert_falls_back(pump, Some(owner));
    }
    // When the old rule already keeps the pump, preserve it via the legacy adapter.
    for case in 0..2 {
        let (owner, pump) = setup(); let saved = address(&pump);
        if case == 0 { change(|s| s.scheduler = true); } else { change(|s| s.may_block = false); }
        let next = unsafe { settle_for_retained_file_owner(pump, Some(owner)) };
        assert_eq!(address(&next), saved);
        assert_eq!(counts(), (1, 0, 0));
    }
}
#[test]
fn unentered_service_uncertain_or_different_retry_phase_stays_on_legacy_path() {
    for case in 0..5 {
        let (owner, mut pump) = setup(); let pending = pending_mut(&mut pump);
        match case {
            0 => pending.entered.step = SchedulerYieldStep::Service,
            1 => pending.entered.step = SchedulerYieldStep::Quarantined(TICKET),
            2 => pending.origin = SchedulerYieldOrigin::PhysicalParkRetained,
            3 => pending.waiting_for_projection = true,
            4 => pending.waiting_for_page = true,
            _ => unreachable!(),
        }
        assert_falls_back(pump, Some(owner));
    }
}
#[test]
fn unchanged_wall_and_terminal_do_not_give_new_restore_authority() {
    let (owner, _) = setup();
    let wall = Box::new(91); let saved = wall.as_ref() as *const u64 as usize;
    let result = unsafe { settle_for_retained_file_owner(
        HostedPumpRestore::WallRetained { parent: Some(88), owner: wall }, Some(owner)) };
    assert!(matches!(result, HostedPumpRestore::WallRetained { parent: Some(88), owner } if owner.as_ref() as *const u64 as usize == saved));
    assert_eq!(counts(), (1, 0, 0));
    let (owner, _) = setup();
    let result = unsafe { settle_for_retained_file_owner(HostedPumpRestore::Restored(101), Some(owner)) };
    assert!(matches!(result, HostedPumpRestore::Restored(101)));
    assert_eq!(counts(), (1, 1, 0));
}
#[test]
fn actual_legacy_wait_retention_is_unchanged() {
    for nested in [false, true] {
        let (owner, _) = setup();
        let wait = Wait { route: ROUTE, dispatch: DISPATCH, reply: REPLY, token: 95 };
        let pending = WaitPending { entered: Entered { parent: nested.then_some(88),
            route: Some(ROUTE), channel: CHANNEL, result: PumpResult { reply_cap: REPLY,
                service_wait_yield: Some(wait), nested_wait: nested }, step: SchedulerYieldStep::Receive },
            wait, retryable: true, entry_wait: nested };
        let pump = if nested { HostedPumpRestore::NestedAcknowledgedWait(pending) }
            else { HostedPumpRestore::ParkedDispatchWait(pending) };
        let result = unsafe { settle_for_retained_file_owner(pump, Some(owner)) };
        match result {
            HostedPumpRestore::NestedAcknowledgedWait(pending) if nested => {
                assert_eq!(pending.entered.parent, Some(88)); assert_eq!(pending.wait.token, 95);
            }
            HostedPumpRestore::ParkedDispatchWait(pending) if !nested => {
                assert_eq!(pending.entered.parent, None); assert_eq!(pending.wait.token, 95);
            }
            _ => panic!("legacy wait lost its continuation"),
        }
        assert_eq!(counts(), (1, 0, 0));
    }
}
"#;
