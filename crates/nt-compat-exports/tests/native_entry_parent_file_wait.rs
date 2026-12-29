//! #853: a File's retained depth-one receive can own a real parked entry parent.
//! Execute the native parent park, scheduler admission, parked-receive decision
//! and yielded-result retention. Mock only the physical/query boundary; the
//! fixture does not supply a logical-parent decision or a continuing service.

use std::process::Command;

const NESTED: &str = include_str!("../../../components/ntos-executive/src/component_ingress_nested.rs");
const SCHEDULER: &str = include_str!("../../../components/ntos-executive/src/component_scheduler.rs");
const PUMP: &str = include_str!("../../../components/ntos-executive/src/component_shared_pump.rs");
const SERVICE: &str = include_str!("../../../components/ntos-executive/src/hosted_service_continuation.rs");
const FILE: &str = include_str!("../../../components/ntos-executive/src/driver_launch.rs");
const BACKEND: &str = include_str!("../../../components/ntos-executive/src/hosted_backend_pumps.rs");
const FILE_OWNERS: &str = include_str!("../../../components/ntos-executive/src/hosted_file_owners.rs");
const SCOPE: &str = include_str!("../../nt-component-suspension/src/ingress_receiver/nested_execution.rs");

fn block<'a>(source: &'a str, start: &str, end: &str) -> &'a str {
    let start = source.find(start).unwrap_or_else(|| panic!("missing {start}"));
    let end = source[start..].find(end).unwrap_or_else(|| panic!("missing {end}"));
    &source[start..start + end]
}

fn item<'a>(source: &'a str, declaration: &str) -> &'a str {
    let start=source.find(declaration).expect(declaration);
    let open=start+source[start..].find('{').unwrap();
    let mut depth=0;
    for (offset,byte) in source.as_bytes()[open..].iter().enumerate() {
        match byte {
            b'{' => depth+=1,
            b'}' => { depth-=1; if depth==0 { return &source[start..=open+offset]; } }
            _ => {}
        }
    }
    panic!("unterminated {declaration}");
}

#[test]
fn retained_file_entry_parent_transfers_its_exact_depth_one_receive() {
    let handle = block(NESTED, "pub(crate) struct ParkedParentHandle {", "\n/// Issued only");
    let ticket = block(NESTED, "pub(crate) struct NestedRestoreTicket {", "\n/// Ownership rule");
    let handle_impl = block(NESTED, "impl Drop for ParkedParentHandle {", "\n/// Capture the exact semantic result key");
    let witness = block(NESTED, "pub(crate) unsafe fn result_key(", "\nstruct Parent {");
    let ordinary = block(NESTED, "fn ordinary_row(", "\n/// The `Drop` half");
    let file_owner = block(FILE_OWNERS, "/// Exact detached File row whose invocation", "\n/// Match only the executing retained File IRP");
    let entry_wait = block(FILE, "/// The detached File invocation is retained", "\n/// How an owned File dispatch").replace("pub(super) ", "pub(crate) ");
    let has_entry_wait = block(SCHEDULER, "    fn has_entry_file_wait(", "\n    fn ready(");
    let park_wrapper = block(NESTED, "fn row_matches(", "\n/// Park a service's current lane");
    let park = block(NESTED, "unsafe fn park_current_attempt(", "\n/// The exact parent row fences");
    let scope = block(SCOPE, "pub struct NestedExecutionScope {", "\nimpl<C, R, T> ComponentSuspensionLanes");
    let scheduler_admission = block(SCHEDULER, "    let Ok(route) = runtime::channel_route(&channel)", "\n    if let Some(timeline)");
    let caps = block(SCHEDULER, "    channel.caps.nested_acknowledged_wait_yield =", "\n    let channel = &mut channel;");
    let adapter = block(PUMP, "unsafe fn parked_dispatch_wait_yield(", "\n/// One live shared receive");
    let exact = block(SCHEDULER, "unsafe fn nested_acknowledged_wait_exact(", "\nimpl PendingNestedAcknowledgedWait");
    // Locate the branch that actually moves the outer parent into the yielded pump,
    // not a copy of the child's wait or the parent ticket.
    let returned = block(SCHEDULER, "    if result.nested_acknowledged_wait_yield {", "\n    // A semantic service can park");
    let settle = block(SERVICE, "pub(in crate::driver_launch) unsafe fn settle_for_file_owner(", "\n    let unfinished =");
    let settle = settle.replace("pub(in crate::driver_launch) ", "");
    // How an ordinary File row, which a root turn drives again, keeps an unfinished pump.
    let settle_retained = item(SERVICE, "pub(in crate::driver_launch) unsafe fn settle_for_retained_file_owner(")
        .replace("pub(in crate::driver_launch) ", "");
    let release = if SCHEDULER.contains("fn release_entry_parent(") {
        format!("impl HostedPumpRestore {{ {} }}", item(SCHEDULER, "unsafe fn release_entry_parent("))
    } else { String::new() };
    let occupies=item(FILE_OWNERS,"fn pump_occupies(");
    let newest=format!("pub(super) {}",item(FILE_OWNERS,"fn newest_generic_file_pump("));
    let selected=item(FILE_OWNERS,"fn selected_suspended_entry_file(");
    let parked_owner=if FILE.contains("fn parked_child_owner(") {
        r#"unsafe fn entry_owner(cap: EntryFileWait, parent: &ParkedParentHandle,
            wait: win32k_glue::ServiceWaitYield) -> Option<hosted_file_owners::EntryFileWaitOwner> {
            cap.parked_child_owner(parent, wait)
        }"#
    } else {
        // The active Dispatch predicate cannot authenticate a suspended row, so the
        // current code has no parked entry-parent selector.
        r#"unsafe fn entry_owner(_: EntryFileWait, _: &ParkedParentHandle,
            _: win32k_glue::ServiceWaitYield) -> Option<hosted_file_owners::EntryFileWaitOwner> { None }"#
    };
    let scoped_row=item(FILE_OWNERS,"pub(super) unsafe fn parked_entry_file_wait(");
    let scoped_service=item(FILE,"pub(crate) unsafe fn service_generic_file_entry_wait(");
    let retained_owner=if FILE.contains("fn retained_child_owner(") {
        r#"unsafe fn retained_entry_owner(cap: EntryFileWait, parent: &ParkedParentHandle,
            wait: win32k_glue::ServiceWaitYield) -> Option<hosted_file_owners::EntryFileWaitOwner> {
            cap.retained_child_owner(parent, wait)
        }"#
    } else {
        // The current parked-only authority cannot observe a retained uncertain
        // or acknowledged child while the exact File still holds its parent.
        r#"unsafe fn retained_entry_owner(_: EntryFileWait, _: &ParkedParentHandle,
            _: win32k_glue::ServiceWaitYield) -> Option<hosted_file_owners::EntryFileWaitOwner>{None}"#
    };
    let retained_row=format!("#[derive(Clone,Copy,Debug,Eq,PartialEq)]\n{}\n{}\n{}",
        item(FILE_OWNERS,"pub(crate) struct GenericFileEntryWaitSelector {"),
        item(FILE_OWNERS,"impl GenericFileEntryWaitSelector {"),
        item(FILE_OWNERS,"pub(super) unsafe fn retained_entry_file_wait("));
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let fixture = format!(
        "#[path={:?}] mod parked_dispatch;\n{SUPPORT}\n{scope}\n{handle}\n#[derive(Clone, Copy, Debug, Eq, PartialEq)]\n{ticket}\n{handle_impl}\n{witness}\n{ordinary}\n{park_wrapper}\n{park}\n{entry_wait}\n\
         mod hosted_file_owners {{ use super::*; {FILE_ROW} {file_owner} {occupies} {newest} {selected} {scoped_row} {retained_row} }}\n\
         {parked_owner}\n{retained_owner}\n{scoped_service}\n\
         impl PendingNestedAcknowledgedWait {{ {has_entry_wait} }}\n\
         unsafe fn enter_channel(mut channel: PumpChannel) -> Admission {{\n{scheduler_admission}\n{caps}\nAdmission::Admitted(channel, parent)\n}}\n\
         {adapter}\n{exact}\nunsafe fn retain_entered(mut channel_value: PumpChannel, route: Option<PeerRoute>, parent: Option<ParkedParentHandle>, mut result: PumpResult) -> HostedPumpRestore {{\n\
         let channel = &mut channel_value; let caller = None; let step = (); let ordinals = (None, None);\n{returned}\npanic!(\"fixture requires a yielded receive\")\n}}\n\
         {settle}\npanic!(\"the exact retryable File wait must take the retained branch\")\n}}\n{release}\n{settle_retained}\n{CASES}",
        root.join("nt-component-suspension/src/parked_dispatch.rs"),
    );
    let dir = std::env::temp_dir().join(format!("nt-entry-parent-file-wait-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    struct Remove(std::path::PathBuf);
    impl Drop for Remove { fn drop(&mut self) { let _ = std::fs::remove_dir_all(&self.0); } }
    let _remove = Remove(dir.clone());
    let input = dir.join("fixture.rs");
    let binary = dir.join("fixture-tests");
    std::fs::write(&input, fixture).unwrap();
    let built = Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .args(["--edition=2021", "--test", "-Awarnings"])
        .arg(&input).arg("-o").arg(&binary).output().unwrap();
    assert!(built.status.success(), "entry-parent fixture compile:\n{}", String::from_utf8_lossy(&built.stderr));
    let ran = Command::new(&binary).arg("--test-threads=1").output().unwrap();
    assert!(ran.status.success(), "entry-parent fixture:\n{}{}", String::from_utf8_lossy(&ran.stdout), String::from_utf8_lossy(&ran.stderr));
}

#[test]
fn unfinished_file_invocation_has_a_distinct_retention_path() {
    // This source guard is complementary to the executable parent/pump fixture
    // and the manager's pump_suspension_tests. The retained owner must originate
    // at these callers, not from the generic parked-yield bit.
    let file_entry = block(FILE, "    let pump = match (mode, scsi_srb_pump_owner.as_ref())", "\n    drop(scsi_srb_pump_owner);");
    assert!(file_entry.contains("Some(FilePumpMode::ChildWork)") && file_entry.contains("Some(FilePumpMode::Retained)"));
    assert!(file_entry.contains("hosted_component_pump_with_caller_child_work") && file_entry.contains("settle_for_retained_file_owner"));
    assert_eq!(file_entry.matches("parked_dispatch_yield: true, entry_file_wait,").count(), 2);
    assert!(FILE.contains("let entry_file_wait = mode.and_then(|_| EntryFileWait::capture("));
    let handoff = block(FILE, "    let mut continuation = FileIrpPumpContinuation {", "\n    Some(continuation.finish(out))");
    assert!(handoff.contains("pump: Some(pump)") && handoff.contains("*slot = Some(continuation)"));
    let backend = block(BACKEND, "pub(super) unsafe fn dispatch_exact_child_work(", "\n/// One authoritative predicate");
    assert!(backend.find("kept().reserve()").unwrap() < backend.find("dispatch_irp_for_instance_exact_suspend_aware(").unwrap());
    let row = block(FILE_OWNERS, "pub(super) fn suspend_dispatch_for_pump(", "\npub(super) fn resume_dispatch_from_pump(");
    assert!(row.contains("suspend_for_pump(key)") && row.contains("Payload::PumpSuspended"));
}

/// The generic File selector must use the exact move-only retained continuation,
/// not loosen the active Dispatch-phase mint/resume proof.
#[test]
fn held_file_wake_uses_the_sealed_suspended_owner_before_child_selection() {
    let continuation=include_str!("../../../components/ntos-executive/src/hosted_file_dispatch.rs");
    let root_service=include_str!("../../../components/ntos-executive/src/service_sec_image.rs");
    let active=item(FILE_OWNERS,"fn matches(self, row: &Row)");
    assert!(active.contains("Flight::Dispatch") && active.contains("row.payload.is_none()"));
    let pump=item(SCHEDULER,"pub(super) unsafe fn parked_entry_file_service_wait(");
    assert!(pump.contains("parked_service_wait_for_owner(") && pump.contains("parked_child_owner("));
    let adapter=item(continuation,"pub(super) unsafe fn parked_entry_file_service_wait(");
    assert!(adapter.contains("self.native.parked_entry_file_service_wait("));
    let row=item(FILE_OWNERS,"pub(super) unsafe fn parked_entry_file_wait(");
    assert!(row.contains("selected_suspended_entry_file()") && row.contains("parked_entry_file_service_wait("));
    let selected=item(FILE_OWNERS,"fn selected_suspended_entry_file(");
    assert!(selected.contains("newest_generic_file_pump()"));
    let root=item(root_service,"unsafe fn settle_one_generic_file_pump(");
    let service=root.find("service_generic_file_entry_wait()").expect("exact File wake");
    let returned=root.find("returned_hook_pump_ready()").unwrap();
    let child=root.find("claim_suspended_generic_file_pump()").unwrap();
    assert!(returned<service && service<child,"collect terminal first; wake owner before selecting child");
}

const SUPPORT: &str = r#"
use std::cell::Cell;
use std::sync::atomic::{AtomicU64, Ordering};
#[derive(Clone, Copy, Debug, Eq, PartialEq)] struct PeerIdentity { executor: u64, lane: u64 }
#[derive(Clone, Copy, Debug, Eq, PartialEq)] pub(crate) struct PeerRoute { badge: u64, endpoint: u64, identity: PeerIdentity }
impl PeerRoute { fn identity(self) -> PeerIdentity { self.identity } fn endpoint(self) -> u64 { self.endpoint } fn badge(self) -> u64 { self.badge } }
#[derive(Clone, Copy, Debug, Eq, PartialEq)] pub(crate) struct LaneDispatchIdentity { lane: u64, generation: u64, epoch: u64 }
#[derive(Clone, Copy, Debug, Eq, PartialEq)] struct IrpId(u64);
impl IrpId { fn raw(self) -> u64 { self.0 } }
struct ReceiptLane { index: u64, generation: u64 }
impl LaneDispatchIdentity {
    fn lane(self) -> ReceiptLane { ReceiptLane { index: self.lane, generation: self.generation } }
    fn epoch(self) -> u64 { self.epoch }
}
const PARENT_ROUTE: PeerRoute = PeerRoute { badge: 1152921504606846996, endpoint: 82151, identity: PeerIdentity { executor: 211085, lane: 16 } };
const PARENT_DISPATCH: LaneDispatchIdentity = LaneDispatchIdentity { lane: 16, generation: 1, epoch: 1835 };
const PARENT_REPLY: u64 = 82318;
const CHILD_ROUTE: PeerRoute = PeerRoute { badge: 1152921504606847008, endpoint: 82152, identity: PeerIdentity { executor: 273720, lane: 28 } };
const CHILD_DISPATCH: LaneDispatchIdentity = LaneDispatchIdentity { lane: 28, generation: 1, epoch: 1841 };
const CHILD_REPLY: u64 = 82350;
const CHILD_TOKEN: u64 = 141;
const FILE_IRP: u64 = 0x100_0000_0001;
#[derive(Clone, Copy, Debug, Eq, PartialEq)] enum Error { Admission, Capacity }
#[derive(Clone, Copy, Eq, PartialEq)] enum ParentPhase { Acquiring, Parked, Quarantined, AbortPending }
#[derive(Clone, Copy)] struct ReplyBindingObservation(u64);
struct PhysicalExecutionHold { held: bool, canonical_pending: bool }
impl PhysicalExecutionHold {
    fn new(_: PeerRoute, _: LaneDispatchIdentity) -> Self { Self { held: false, canonical_pending: false } }
    fn acquire(&mut self) -> Result<(), Error> {
        ACQUIRES.with(|value| value.set(value.get() + 1));
        if PHYSICAL_REFUSE.with(Cell::get) { return Err(Error::Admission); }
        self.held = true; self.canonical_pending = true; Ok(())
    }
    fn acquire_has_no_effects(&self) -> bool { !self.held }
    fn held(&self) -> bool { self.held }
    fn canonical_pending(&self) -> bool { self.canonical_pending }
    fn begin_abort_after_failed_scope(&mut self) -> Result<(), Error> { Err(Error::Admission) }
}
struct SourceKey { route: PeerRoute, dispatch: LaneDispatchIdentity, reply: u64 }
struct Selection;
impl Selection { fn key(&self) -> SourceKey { unreachable!("fixture never enters source IOCTL") } }
struct SourceCheckpoint;
impl SourceCheckpoint {
    fn parent_route(&self) -> PeerRoute { unreachable!() }
    fn parent_dispatch(&self) -> LaneDispatchIdentity { unreachable!() }
    fn parent_reply_object(&self) -> u64 { unreachable!() }
    fn park(&mut self, _: &mut Lanes, _: &NestedExecutionScope, page: ParkedSourceIoctlPage) -> Result<(), (u32, ParkedSourceIoctlPage)> { Err((1, page)) }
}
struct SourceIoctlParent { checkpoint: SourceCheckpoint, selection: Option<Selection> }
struct ParkedSourceIoctlPage(NestedExecutionIdentity);
enum ParkAttemptOutcome {
    NoRunningLane(Option<Box<SourceIoctlParent>>), Parked(ParkedParentHandle),
    RefusedNoEffect(Error, Option<Box<SourceIoctlParent>>), Retained(Error),
    RetainedPreflight(Box<SourceIoctlParent>),
}
struct Parent {
    generation: u64, route: PeerRoute, dispatch: LaneDispatchIdentity, reply: u64,
    phase: ParentPhase, child_work_retained: bool, physical: PhysicalExecutionHold,
    scope: Option<NestedExecutionScope>, receive_child: bool, receive_restore: Option<()>,
    claimed_receive: Option<()>, source_ioctl: Option<Box<SourceIoctlParent>>, root_queued: bool,
    parked_by: &'static core::panic::Location<'static>,
}
static mut PARENTS: Vec<Option<Parent>> = Vec::new();
static NEXT_PARENT_GENERATION: AtomicU64 = AtomicU64::new(1);
fn trace_source_park(_: &[u8]) {} fn print_str(_: &[u8]) {} fn print_hex_u64(_: u64) {}
fn attempt_abort(_: &mut Parent) -> bool { false }
unsafe fn queue_dropped_refusal(_: NestedRestoreTicket) { HANDLE_DROPS.with(|v| v.set(v.get() + 1)); }
unsafe fn retain_parked_parent_for_restore(_: &ParkedParentHandle, _: bool) -> Result<(), Error> { unreachable!("no restore attempted") }
mod allocator { pub fn enter_durable() {} }
mod nt_printf { pub mod record {
    pub struct RecordBuffer<const N: usize> { text: String, overflow: bool }
    impl<const N: usize> RecordBuffer<N> {
        pub fn new() -> Self { Self { text: String::new(), overflow: false } }
        pub fn overflowed(&self) -> bool { self.overflow }
        pub fn bytes(&self) -> &[u8] { self.text.as_bytes() }
    }
    impl<const N: usize> std::fmt::Write for RecordBuffer<N> {
        fn write_str(&mut self, text: &str) -> std::fmt::Result {
            if self.text.len() + text.len() > N { self.overflow = true; return Err(std::fmt::Error); }
            self.text.push_str(text); Ok(())
        }
    }
}}
mod sel4_rt {
    pub fn print_record(record: &[u8]) {
        super::LOGICAL_TRANSFER_RECEIPTS.with(|rows| rows.borrow_mut().push(String::from_utf8(record.to_vec()).unwrap()));
    }
}
mod ipc_message { pub struct SavedMessageBuffer; impl SavedMessageBuffer { pub fn capture() -> Self { Self } } }
mod nt_component_suspension {
    #[derive(Eq, PartialEq)] pub enum UnfinishedSettle { Keep }
    pub fn settle_unfinished_with_root_retry(_: bool, _: bool, _: bool, _: bool, _: bool, _: bool) -> UnfinishedSettle { UnfinishedSettle::Keep }
    pub use crate::parked_dispatch::*;
    pub(crate) use crate::LaneDispatchIdentity;
    pub mod peer_registry { pub(crate) use crate::PeerRoute; }
    pub(crate) struct NestedRestoreResultKey { pub identity: crate::NestedExecutionIdentity, pub reply: u64 }
    impl NestedRestoreResultKey {
        pub fn new(identity: crate::NestedExecutionIdentity, reply: u64) -> Option<Self> { (reply != 0).then_some(Self { identity, reply }) }
    }
}
struct Lanes { running: Option<u64>, parent_scope: Option<u64> }
struct NestedRestoreCensus { scope_current: bool }
impl Lanes {
    fn running(&self) -> Option<u64> { self.running }
    fn peer_route(&self, lane: u64) -> Result<Option<PeerRoute>, Error> {
        Ok(match lane { 16 => Some(PARENT_ROUTE), 28 => Some(CHILD_ROUTE), _ => None })
    }
    fn nested_restore_census(&self, scope: &NestedExecutionScope) -> NestedRestoreCensus {
        NestedRestoreCensus { scope_current: self.parent_scope == Some(scope.identity().sequence())
            && scope.route() == PARENT_ROUTE && scope.dispatch() == PARENT_DISPATCH && !scope.is_consumed() }
    }
}
static mut LANES: Lanes = Lanes { running: None, parent_scope: None };
unsafe fn lanes() -> &'static mut Lanes { &mut *core::ptr::addr_of_mut!(LANES) }
struct Receiver;
impl Receiver {
    // Mock the physical ingress adapter boundary, preserving an exact scope from
    // the acknowledged held Call. Production park_current_attempt mints the row
    // generation and move-only handle only after this boundary succeeds.
    fn suspend_for_nested_execution(&mut self, route: PeerRoute, dispatch: LaneDispatchIdentity,
        lanes: &mut Lanes, _: &(), query: impl FnOnce(u64, u64) -> Result<ReplyBindingObservation, Error>) -> Result<NestedExecutionScope, Error> {
        if route != PARENT_ROUTE || dispatch != PARENT_DISPATCH || lanes.running != Some(16) || PHYSICAL_REFUSE.with(Cell::get) { return Err(Error::Admission); }
        let expected = query(route.identity().executor, PARENT_REPLY)?;
        assert_eq!(expected.0, PARENT_REPLY);
        let sequence = NEXT_SCOPE.with(|v| { let s = v.get(); v.set(s + 1); s });
        lanes.running = None; lanes.parent_scope = Some(sequence);
        Ok(NestedExecutionScope { route, dispatch, reply: PARENT_REPLY, sequence, expected, consumed: false })
    }
}
struct Owner { receiver: Option<Receiver>, peers: Option<()> }
static mut OWNER: Owner = Owner { receiver: Some(Receiver), peers: Some(()) };
unsafe fn owner() -> &'static mut Owner { &mut *core::ptr::addr_of_mut!(OWNER) }
#[derive(Clone, Copy, Debug, Eq, PartialEq)] enum ReqKind { Irp, Other }
#[derive(Clone, Copy, Debug, Eq, PartialEq)] pub(crate) enum InitialAction { ReplyRequest }
// The actual File selector lookup below authenticates a modeled executing row.
// The scheduler, not the fixture, binds that selector to its actual parent.
#[derive(Clone, Copy)] struct Caps { parked_dispatch_yield: bool, nested_acknowledged_wait_yield: bool, kind: ReqKind, entry_file_wait: Option<EntryFileWait> }
#[derive(Clone, Copy)] pub(crate) struct PumpChannel { caps: Caps, kernel_caller: Option<()>, initial: InitialAction, route: PeerRoute, reply_cap: u64 }
struct FileReservation { irp: u64, route: PeerRoute }
impl FileReservation {
    fn channel(&self) -> PumpChannel { PumpChannel { caps: Caps { parked_dispatch_yield: true, nested_acknowledged_wait_yield: false, kind: ReqKind::Irp,
        entry_file_wait: EntryFileWait::capture(IrpId(self.irp), 14, ()) }, kernel_caller: None, initial: InitialAction::ReplyRequest, route: self.route, reply_cap: 0 } }
}
thread_local! {
    static NEXT_SCOPE: Cell<u64> = const { Cell::new(1) };
    static PHYSICAL_REFUSE: Cell<bool> = const { Cell::new(false) };
    static ACQUIRES: Cell<u64> = const { Cell::new(0) };
    static ADMISSIONS: Cell<u64> = const { Cell::new(0) };
    static HANDLE_DROPS: Cell<u64> = const { Cell::new(0) };
    static RECEIVE_DEPTH: Cell<u64> = const { Cell::new(1) };
    static CHILD_CURRENT_REPLY: Cell<u64> = const { Cell::new(CHILD_REPLY) };
    static CHILD_CURRENT_DISPATCH: Cell<LaneDispatchIdentity> = const { Cell::new(CHILD_DISPATCH) };
    static PARKED_CHILD: Cell<Option<(u64,u64)>> = const { Cell::new(None) };
    // The exact canonical retained row survives physical ACK or uncertainty.
    // The real phase/identity predicate is exercised in native_file_entry_retained_reply_scope.
    static RETAINED_CHILD: Cell<Option<(u64,u64)>> = const { Cell::new(None) };
    static TRANSFER: Cell<Option<win32k_glue::ServiceWaitYield>> = const { Cell::new(None) };
    static LOGICAL_TRANSFER_RECEIPTS: std::cell::RefCell<Vec<String>> = const { std::cell::RefCell::new(Vec::new()) };
    static FENCES: Cell<u64> = const { Cell::new(0) };
    static RESTORE_REFUSES: Cell<bool> = const { Cell::new(false) };
    static RESTORES: Cell<u64> = const { Cell::new(0) };
    static DEFERRED_PARENT: Cell<Option<NestedRestoreTicket>> = const { Cell::new(None) };
}
/// The physical half of a parent restore: the lane leaves its hold and runs again.
pub(crate) unsafe fn restore(handle: &mut Option<ParkedParentHandle>) -> Result<(), Error> {
    let ticket = handle.as_ref().unwrap().ticket();
    let row = (&mut *core::ptr::addr_of_mut!(PARENTS))[ticket.index].as_mut().unwrap();
    assert!(ticket_matches(ticket, row) && row.physical.held() && lanes().running.is_none());
    if RESTORE_REFUSES.with(Cell::get) { return Err(Error::Capacity); }
    row.physical.held = false;
    lanes().running = Some(16); lanes().parent_scope = None;
    RESTORES.with(|v| v.set(v.get() + 1));
    let _ = handle.take().unwrap().into_ticket();
    Ok(())
}
pub(crate) fn claim_refused(handle: &mut Option<ParkedParentHandle>) -> Option<NestedRestoreTicket> {
    handle.take().map(ParkedParentHandle::into_ticket)
}
mod service_sec_image { pub fn root_wait_may_block() -> bool { false } }
mod component_scheduler { pub fn is_active() -> bool { false } }
pub(crate) unsafe fn dispatch(route: PeerRoute) -> Result<LaneDispatchIdentity, Error> {
    if route == PARENT_ROUTE { Ok(PARENT_DISPATCH) } else if route == CHILD_ROUTE { Ok(CHILD_CURRENT_DISPATCH.with(Cell::get)) } else { Err(Error::Admission) }
}
pub(crate) unsafe fn current_reply(route: PeerRoute) -> Result<u64, Error> {
    if route == PARENT_ROUTE { Ok(PARENT_REPLY) } else if route == CHILD_ROUTE { Ok(CHILD_CURRENT_REPLY.with(Cell::get)) } else { Err(Error::Admission) }
}
enum Admission { Admitted(PumpChannel, Option<ParkedParentHandle>), Refused(Option<ParkedParentHandle>) }
mod refusal {
    use super::*;
    pub enum Invariant { PhysicalIngressIdentity, EnrolledSource, NestedParentPark, DispatchAdmission(Error), AdmittedCanonicalReply, YieldedReceiveContinuation }
    pub fn refuse(_: Invariant, _: &PumpChannel, parent: Option<ParkedParentHandle>) -> Admission { Admission::Refused(parent) }
    pub fn retain_uncertain(_: Invariant, _: &PumpChannel, _: &mut PumpResult, _: bool) { FENCES.with(|v| v.set(v.get()+1)); }
}
mod driver_launch {
    pub(crate) use super::EntryFileWait;
    use super::*;
    pub fn trace_port_connect_handoff_probe(_: u64, _: &PumpChannel, _: u64) {}
    pub fn trace_port_connect_pump_boundary(_: u64, _: &PumpChannel, _: u64, _: u64) {}
}
mod spawn_hosts {
    pub(crate) use crate::{PumpChannel, PumpResult, InitialAction};
    pub unsafe fn defer_reply_until_ticket_restored(ticket: crate::NestedRestoreTicket) {
        crate::DEFERRED_PARENT.with(|v| assert_eq!(v.replace(Some(ticket)), None));
    }
    pub fn query_component_reply_binding(tcb: u64, reply: u64) -> Result<crate::ReplyBindingObservation, crate::Error> {
        assert_eq!(tcb, crate::PARENT_ROUTE.identity.executor); assert_eq!(reply, crate::PARENT_REPLY); Ok(crate::ReplyBindingObservation(reply))
    }
    pub mod shared_ingress { pub mod owner { pub mod runtime {
        pub(crate) use crate::{current_reply, dispatch};
        use crate::*;
        pub mod nested { pub(crate) use crate::{restore, claim_refused, park_current, with_receive_scope, entry_file_parent_reply, ParkedParentHandle, NestedRestoreTicket}; }
        pub fn channel_route(ch: &PumpChannel) -> Result<Option<PeerRoute>, Error> { Ok(Some(ch.route)) }
        pub unsafe fn admit_named(route: PeerRoute) -> Result<(), Error> {
            if route != CHILD_ROUTE || lanes().running.is_some() { return Err(Error::Admission); }
            ADMISSIONS.with(|v| v.set(v.get() + 1)); lanes().running = Some(28); Ok(())
        }
        pub struct Hold { pub running: Option<u64> }
        pub fn hold_snapshot() -> Hold { Hold { running: unsafe { lanes().running() } } }
        pub fn parked_service_wait_identity(route: PeerRoute, dispatch: LaneDispatchIdentity) -> Result<Option<(u64,u64)>, Error> {
            if route != CHILD_ROUTE || CHILD_CURRENT_DISPATCH.with(Cell::get) != dispatch { return Err(Error::Admission); }
            Ok(PARKED_CHILD.with(Cell::get))
        }
        pub fn acknowledged_service_wait_identity(_: PeerRoute, _: LaneDispatchIdentity) -> Result<Option<(u64,u64)>, Error> { Ok(None) }
        pub fn retained_service_wait_current_exact(route: PeerRoute, dispatch: LaneDispatchIdentity,
            reply:u64,token:u64)->Result<bool,Error>{
            Ok(route==CHILD_ROUTE && CHILD_CURRENT_DISPATCH.with(Cell::get)==dispatch
                && CHILD_CURRENT_REPLY.with(Cell::get)==reply
                && RETAINED_CHILD.with(Cell::get)==Some((reply,token)))
        }
        pub fn trace_enclosed_service_wait_transfer(route: PeerRoute, dispatch: LaneDispatchIdentity, reply:u64, token:u64) {
            TRANSFER.with(|v| assert_eq!(v.replace(Some(win32k_glue::ServiceWaitYield { route, dispatch, reply, token })), None));
        }
    }}}
}
use crate::spawn_hosts::shared_ingress::owner::runtime;
mod service_continuation {
    pub fn continuing_service() -> bool { false }
    pub fn continuing_service_ticket() -> Option<super::NestedRestoreTicket> { None }
}
fn trace_external_wait_retainer(_: &PumpChannel, _: PeerRoute, _: NestedRestoreTicket) {
    panic!("this EntryParent fixture has no external continuing service");
}
mod writable_fs { pub mod volume_owner { pub fn owns_volume() -> bool { false } } }
struct PumpReceiveScope;
impl PumpReceiveScope { fn enclosed() -> bool { RECEIVE_DEPTH.with(|v| v.get() > 1) } }
fn trace_enclosed_dispatch_wait(_: &PumpChannel, _: PeerRoute, _: LaneDispatchIdentity, _: (u64,u64)) -> u64 { 1 }
fn trace_parked_dispatch_preflight(_: &PumpChannel, _: PeerRoute) {}
mod win32k_glue {
    use super::*;
    #[derive(Clone, Copy, Debug, Eq, PartialEq)] pub struct ServiceWaitYield { pub route: PeerRoute, pub dispatch: LaneDispatchIdentity, pub reply: u64, pub token: u64 }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)] struct EnclosedDispatchWait { route: PeerRoute, dispatch: LaneDispatchIdentity, reply: u64, token: u64, sample: u64 }
#[derive(Clone, Copy, Debug, Eq, PartialEq)] enum ParkedDispatchWaitDecision {
    NoWait, YieldToRoot(win32k_glue::ServiceWaitYield), TransferEnclosed(win32k_glue::ServiceWaitYield), ContinueEnclosed(EnclosedDispatchWait),
}
#[derive(Clone, Copy)] pub(crate) struct PumpResult { nested_acknowledged_wait_yield: bool, service_wait_yield: Option<win32k_glue::ServiceWaitYield>, reply_cap: u64 }
impl PumpResult { fn is_nested_acknowledged_wait_yield(&self) -> bool { self.nested_acknowledged_wait_yield } }
mod nt_process { pub mod native_handle { pub type NativeHandleCaller = (); } }
enum ReceiveResume { SchedulerService }
struct EnteredPump { channel: PumpChannel, route: Option<PeerRoute>, caller: Option<()>, parent: Option<ParkedParentHandle>, result: PumpResult,
    step: (), resume: ReceiveResume, ordinals: (Option<u64>,Option<u64>) }
struct PendingNestedAcknowledgedWait { entered: EnteredPump, wait: win32k_glue::ServiceWaitYield, retryable: bool }
enum HostedPumpRestore { NestedAcknowledgedWait(PendingNestedAcknowledgedWait), ChildWorkQuarantined { result: PumpResult, parent: Option<ParkedParentHandle>, channel: PumpChannel, caller: Option<()> }, WallRetained { }, SchedulerYieldRetained(()) }
fn trace_nested_ack_wait(_: &[u8], _: &PendingNestedAcknowledgedWait, _: u64, _: Option<()>) {}
fn fence_nested_acknowledged_wait(mut pending: PendingNestedAcknowledgedWait) -> HostedPumpRestore { pending.retryable = false; FENCES.with(|v| v.set(v.get()+1)); HostedPumpRestore::NestedAcknowledgedWait(pending) }
fn trace_file_owner(_: &[u8]) {}
unsafe fn retained_root_restore_exact(_: &HostedPumpRestore, _: &EntryFileWait) -> Option<(NestedRestoreTicket, u64)> { None }
fn trace_retained_root_restore(_: &EntryFileWait, _: NestedRestoreTicket, _: &u64) {}
fn continuing() -> Option<()> { None }
impl HostedPumpRestore { fn has_outer_parent(&self) -> bool { matches!(self, Self::NestedAcknowledgedWait(p) if p.entered.parent.is_some()) } }
"#;

const FILE_ROW: &str = r#"
#[derive(Clone, Copy, Eq, PartialEq)] enum Flight { Dispatch, PumpSuspended, PumpReturned, Blocked }
struct Authority { instance: usize }
impl Authority { fn live(&self)->bool { true } }
#[derive(Clone,Copy)] struct HookPumpIdentity { device:u64,current_key:u64 }
type ExternalFileIrpPumpKey=u64;
struct Invocation { key:u64 }
impl Invocation { fn key(&self)->u64 { self.key } }
struct FileDispatchContinuation { pump:HostedPumpRestore }
impl FileDispatchContinuation {
    fn child_work_ready(&self)->bool { false }
    // Independently exercise the actual entry-parent proof and canonical wait in
    // this fixture. The native File continuation delegates to the actual pump
    // identity method tested separately in native_queued_wait_identity.
    unsafe fn parked_entry_file_service_wait(&self) -> Option<(EntryFileWaitOwner,win32k_glue::ServiceWaitYield)> {
        let HostedPumpRestore::NestedAcknowledgedWait(pending)=&self.pump else{return None;};
        let entered=&pending.entered;
        let wait=pending.wait;
        if !pending.retryable || !nested_acknowledged_wait_exact(&entered.result,&entered.channel,entered.route,wait)
            || PARKED_CHILD.with(Cell::get)!=Some((wait.reply,wait.token)) {return None;}
        let owner=entry_owner(entered.channel.caps.entry_file_wait?,entered.parent.as_ref()?,wait)?;
        Some((owner,wait))
    }
    unsafe fn retained_entry_file_service_wait(&self)
        -> Option<(EntryFileWaitOwner,NestedRestoreTicket,u64,win32k_glue::ServiceWaitYield)>
    {
        let HostedPumpRestore::NestedAcknowledgedWait(pending)=&self.pump else{return None;};
        let entered=&pending.entered;
        let wait=pending.wait;
        if !pending.retryable || entered.route!=Some(wait.route)
            || entered.result.service_wait_yield!=Some(wait)
            || entered.result.reply_cap!=wait.reply
            || entered.channel.reply_cap!=wait.reply
            || entered.channel.route!=wait.route
        {return None;}
        let parent=entered.parent.as_ref()?;
        let owner=retained_entry_owner(entered.channel.caps.entry_file_wait?,parent,wait)?;
        Some((owner,parent.ticket(),entry_file_parent_reply(parent.ticket())?,wait))
    }
}
struct SuspendedFilePumpOwner { invocation:Invocation,continuation:FileDispatchContinuation }
enum Payload { PumpSuspended(SuspendedFilePumpOwner),Other }
struct Row { id: u64, irp_id: Option<IrpId>, caller: (), flight: Flight, payload: Option<Payload>,
    authorities: Vec<Authority>, live: bool, hook_pump:Option<HookPumpIdentity>,
    hook_pump_claimed:bool, primary_device:Option<u64>, recorded_generic_child_ran:Option<bool> }
impl Row { fn live_route(&self) -> bool { self.live && !self.authorities.is_empty() } }
static mut ROWS: Vec<Row> = Vec::new();
fn rows()->&'static mut Vec<Row>{unsafe{&mut *core::ptr::addr_of_mut!(ROWS)}}
pub(super) fn clear(){rows().clear();}
pub(super) fn install(irp: IrpId) {
    *rows()=vec![Row { id:7,irp_id:Some(irp),caller:(),flight:Flight::Dispatch,payload:None,
        authorities:vec![Authority{instance:14}],live:true,hook_pump:None,hook_pump_claimed:false,
        primary_device:Some(22),recorded_generic_child_ran:None }];
}
pub(super) fn invalidate(case: u64) {
    let row=&mut rows()[0];
    match case { 9 => row.id += 1, 10 => row.irp_id = None, 11 => row.flight = Flight::PumpSuspended,
        12 => row.payload = Some(Payload::Other), 13 => row.live = false, 14 => row.authorities.clear(), _ => unreachable!() }
}
pub(super) fn install_suspended(pump:HostedPumpRestore) {
    let row=&mut rows()[0];
    assert_eq!(row.id,7);
    row.flight=Flight::PumpSuspended;
    row.payload=Some(Payload::PumpSuspended(SuspendedFilePumpOwner {invocation:Invocation{key:81},
        continuation:FileDispatchContinuation{pump}}));
    row.hook_pump=Some(HookPumpIdentity{device:22,current_key:81});
}
pub(super) fn obstruct(case:u64) {
    let row=&mut rows()[0];
    match case {
        0=>row.hook_pump_claimed=true,
        1=>row.flight=Flight::Blocked,
        2=>row.hook_pump.as_mut().unwrap().current_key=82,
        3=>row.primary_device=Some(23),
        4=>row.recorded_generic_child_ran=Some(true),
        5=>row.live=false,
        6=>row.authorities[0].instance=99,
        7=>row.irp_id=Some(IrpId(FILE_IRP+1)),
        8=>row.id=8,
        9|10=>rows().push(Row{id:8,irp_id:Some(IrpId(FILE_IRP+2)),caller:(),
            flight:if case==9{Flight::PumpSuspended}else{Flight::Blocked},
            payload:Some(Payload::Other),authorities:vec![Authority{instance:99}],live:true,
            hook_pump:Some(HookPumpIdentity{device:22,current_key:82}),hook_pump_claimed:false,
            primary_device:Some(22),recorded_generic_child_ran:None}),
        _=>unreachable!(),
    }
}
"#;

const CASES: &str = r#"
// Controlled final Reply sink: the actual WaitWork selection/ACK behavior is
// executed separately in native_zw_file_wait_exact_owner. No parent restore.
thread_local!{ static SCOPED_SENDS: Cell<u64> = const { Cell::new(0) }; }
mod hosted_kernel_file_control {
    use super::*;
    pub unsafe fn reconcile_wait_for_owner(_:win32k_glue::ServiceWaitYield)->u64 {0}
    pub unsafe fn redrive_wait_for_owner(wait:win32k_glue::ServiceWaitYield)->u64 {
        assert_eq!(wait,expected_wait());
        if PARKED_CHILD.with(Cell::get)!=Some((wait.reply,wait.token)){return 0;}
        SCOPED_SENDS.with(|v|v.set(v.get()+1));
        PARKED_CHILD.with(|v|v.set(None));1
    }
}

unsafe fn reset(parent_running: bool, depth: u64) {
    hosted_file_owners::clear();
    (&mut *core::ptr::addr_of_mut!(PARENTS)).clear();
    LANES.running = parent_running.then_some(16); LANES.parent_scope = None;
    RECEIVE_DEPTH.with(|v| v.set(depth));
    PHYSICAL_REFUSE.with(|v| v.set(false));
    CHILD_CURRENT_REPLY.with(|v| v.set(CHILD_REPLY));
    CHILD_CURRENT_DISPATCH.with(|v| v.set(CHILD_DISPATCH));
    PARKED_CHILD.with(|v| v.set(None)); TRANSFER.with(|v| v.set(None)); RETAINED_CHILD.with(|v|v.set(None));
    LOGICAL_TRANSFER_RECEIPTS.with(|rows| rows.borrow_mut().clear());
    SCOPED_SENDS.with(|v|v.set(0));
    RESTORE_REFUSES.with(|v| v.set(false)); DEFERRED_PARENT.with(|v| v.set(None));
    for counter in [&RESTORES, &ACQUIRES, &ADMISSIONS, &HANDLE_DROPS, &FENCES] { counter.with(|v| v.set(0)); }
}
fn reservation() -> FileReservation {
    hosted_file_owners::install(IrpId(FILE_IRP));
    FileReservation { irp: FILE_IRP, route: CHILD_ROUTE }
}
unsafe fn admitted(channel: PumpChannel) -> (PumpChannel, Option<ParkedParentHandle>) {
    match enter_channel(channel) {
        Admission::Admitted(channel, parent) => (channel, parent),
        Admission::Refused(_) => panic!("unexpected parent/child admission refusal"),
    }
}
unsafe fn mark_own_wait() {
    assert_eq!(lanes().running, Some(28)); lanes().running = None;
    PARKED_CHILD.with(|v| v.set(Some((CHILD_REPLY, CHILD_TOKEN))));
    RETAINED_CHILD.with(|v|v.set(Some((CHILD_REPLY, CHILD_TOKEN))));
}
fn expected_wait() -> win32k_glue::ServiceWaitYield { win32k_glue::ServiceWaitYield { route: CHILD_ROUTE, dispatch: CHILD_DISPATCH, reply: CHILD_REPLY, token: CHILD_TOKEN } }
unsafe fn assert_parked_parent(handle: &ParkedParentHandle) -> NestedRestoreTicket {
    let ticket = handle.ticket();
    assert_eq!(ticket.identity.route(), PARENT_ROUTE);
    assert_eq!(ticket.identity.dispatch(), PARENT_DISPATCH);
    assert_eq!(with_receive_scope(handle, |scope| Ok(scope.identity())).unwrap(), ticket.identity);
    assert_eq!(result_key(handle).unwrap().reply, PARENT_REPLY);
    let row = (&*core::ptr::addr_of!(PARENTS))[ticket.index].as_ref().unwrap();
    assert!(ticket_matches(ticket, row) && row.physical.held() && row.physical.canonical_pending());
    assert!(lanes().nested_restore_census(row.scope.as_ref().unwrap()).scope_current);
    ticket
}
unsafe fn assert_transferred_parent(channel: PumpChannel, parent: Option<ParkedParentHandle>, ticket: NestedRestoreTicket) {
    let wait = match parked_dispatch_wait_yield(&channel, CHILD_ROUTE) {
        ParkedDispatchWaitDecision::TransferEnclosed(wait) => wait,
        other => panic!("a retained EntryParent File receive must transfer, got {other:?}"),
    };
    assert_eq!(wait, expected_wait());
    let result = PumpResult { nested_acknowledged_wait_yield: true, service_wait_yield: Some(wait), reply_cap: CHILD_REPLY };
    let retained = settle_for_file_owner(retain_entered(channel, Some(CHILD_ROUTE), parent, result));
    let HostedPumpRestore::NestedAcknowledgedWait(pending) = retained else { panic!("the exact File owner must keep the continuation") };
    assert!(pending.retryable);
    assert_eq!(pending.wait, wait);
    assert_eq!(assert_parked_parent(pending.entered.parent.as_ref().unwrap()), ticket);
    assert_eq!(ACQUIRES.with(Cell::get), 1);
    assert_eq!(ADMISSIONS.with(Cell::get), 1);
    assert_eq!(HANDLE_DROPS.with(Cell::get), 0, "move the parent, do not drop/restore it before child completion");
    assert_eq!(FENCES.with(Cell::get), 0);
    assert_eq!(TRANSFER.with(|v| v.take()), Some(wait));
    // The physical parent is still owned by the move-only retained result. This
    // fixture does not simulate actual seL4 release or child completion.
}
#[test]
fn real_entry_parent_at_depth_one_retains_exact_file_receive() {
    unsafe {
        reset(true, 1);
        let file = reservation();
        let (channel, parent) = admitted(file.channel());
        let ticket = assert_parked_parent(parent.as_ref().unwrap());
        assert_eq!(channel.reply_cap, CHILD_REPLY);
        assert!(!channel.caps.parked_dispatch_yield && channel.caps.nested_acknowledged_wait_yield);
        mark_own_wait();
        assert!(!PumpReceiveScope::enclosed());
        assert_transferred_parent(channel, parent, ticket);
        assert_eq!(RECEIVE_DEPTH.with(Cell::get), 1, "physical nesting is never fabricated");
        LOGICAL_TRANSFER_RECEIPTS.with(|rows| {
            let rows = rows.borrow();
            assert_eq!(rows.len(), 1);
            let record = &rows[0];
            assert!(record.contains(&format!("owner=7/{}", FILE_IRP)));
            let (index, generation) = ticket.trace_selector();
            assert!(record.contains(&format!("parent-ticket={index}/{generation}")));
            assert!(record.contains(&format!("parent-reply={PARENT_REPLY}")));
            assert!(record.contains("parent-dispatch=16/1/1835"));
            assert!(record.contains(&format!("child-route={}", CHILD_ROUTE.badge())));
            assert!(record.contains("child-dispatch=28/1/1841"));
            assert!(record.contains(&format!("child-reply={CHILD_REPLY} child-token={CHILD_TOKEN}")));
        });
    }
}
#[test]
fn physically_enclosed_parent_still_retains_exact_file_receive() {
    unsafe {
        reset(true, 2);
        let file = reservation();
        let (channel, parent) = admitted(file.channel());
        let ticket = assert_parked_parent(parent.as_ref().unwrap());
        mark_own_wait();
        assert_transferred_parent(channel, parent, ticket);
        assert_eq!(RECEIVE_DEPTH.with(Cell::get), 2);
        LOGICAL_TRANSFER_RECEIPTS.with(|rows| assert!(rows.borrow().is_empty()));
    }
}
#[test]
fn ordinary_root_file_still_yields_without_a_parent() {
    unsafe {
        reset(false, 1);
        let file = reservation();
        let (channel, parent) = admitted(file.channel());
        assert!(parent.is_none());
        assert_eq!(ACQUIRES.with(Cell::get), 0);
        mark_own_wait();
        assert_eq!(parked_dispatch_wait_yield(&channel, CHILD_ROUTE), ParkedDispatchWaitDecision::YieldToRoot(expected_wait()));
    }
}
#[test]
fn stale_parent_or_foreign_file_capability_cannot_transfer_logically() {
    unsafe {
        for case in 0..15 {
            reset(true, 1);
            let file = reservation();
            let mut original = file.channel();
            if case == 0 { original.caps.entry_file_wait = None; }
            let (channel, parent) = admitted(original);
            let handle = parent.as_ref().unwrap();
            let ticket = assert_parked_parent(handle);
            mark_own_wait();
            let row = (&mut *core::ptr::addr_of_mut!(PARENTS))[ticket.index].as_mut().unwrap();
            match case {
                1 => row.generation += 1,
                2 => row.phase = ParentPhase::Quarantined,
                3 => row.physical.held = false,
                4 => CHILD_CURRENT_DISPATCH.with(|v| v.set(LaneDispatchIdentity { epoch: 1842, ..CHILD_DISPATCH })),
                5 => CHILD_CURRENT_REPLY.with(|v| v.set(CHILD_REPLY + 1)),
                6 => row.scope.as_mut().unwrap().consumed = true,
                7 => row.physical.canonical_pending = false,
                8 => row.receive_child = true,
                9..=14 => hosted_file_owners::invalidate(case),
                _ => {}
            }
            assert_eq!(parked_dispatch_wait_yield(&channel, CHILD_ROUTE), ParkedDispatchWaitDecision::NoWait);
            assert_eq!(TRANSFER.with(|v| v.take()), None);
            LOGICAL_TRANSFER_RECEIPTS.with(|rows| assert!(rows.borrow().is_empty()));
            assert_eq!(ADMISSIONS.with(Cell::get), 1);
        }
    }
}
#[test]
fn changed_child_wait_token_fences_retention_without_releasing_parent() {
    unsafe {
        reset(true, 2);
        let (channel, parent) = admitted(reservation().channel());
        let ticket = assert_parked_parent(parent.as_ref().unwrap());
        mark_own_wait();
        let ParkedDispatchWaitDecision::TransferEnclosed(wait) = parked_dispatch_wait_yield(&channel, CHILD_ROUTE) else { panic!("enclosed control must transfer") };
        // A different Call reaches this lane before the scheduler classifies the
        // copied result. The old token cannot authorize resuming its receive.
        PARKED_CHILD.with(|v| v.set(Some((CHILD_REPLY, CHILD_TOKEN + 1))));
        let result = PumpResult { nested_acknowledged_wait_yield: true, service_wait_yield: Some(wait), reply_cap: CHILD_REPLY };
        let HostedPumpRestore::NestedAcknowledgedWait(pending) = settle_for_file_owner(retain_entered(channel, Some(CHILD_ROUTE), parent, result)) else { panic!("the uncertain File transition must retain its parent") };
        assert!(!pending.retryable);
        assert_eq!(assert_parked_parent(pending.entered.parent.as_ref().unwrap()), ticket);
        assert_eq!(HANDLE_DROPS.with(Cell::get), 0);
        assert_eq!(FENCES.with(Cell::get), 1);
        assert_eq!(ADMISSIONS.with(Cell::get), 1);
    }
}
/// A File request queued for a busy lane was redriven inside another driver's running START.
/// It waits for a request of its own there, which may need the very lane START holds.
unsafe fn settled_with_an_ordinary_file_row() -> (HostedPumpRestore, NestedRestoreTicket) {
    let (channel, parent) = admitted(reservation().channel());
    let ticket = assert_parked_parent(parent.as_ref().unwrap());
    mark_own_wait();
    let ParkedDispatchWaitDecision::TransferEnclosed(wait) = parked_dispatch_wait_yield(&channel, CHILD_ROUTE)
        else { panic!("the exact File wait must reach its owner") };
    let result = PumpResult { nested_acknowledged_wait_yield: true, service_wait_yield: Some(wait), reply_cap: CHILD_REPLY };
    let owner = channel.caps.entry_file_wait;
    (settle_for_retained_file_owner(retain_entered(channel, Some(CHILD_ROUTE), parent, result), owner), ticket)
}
#[test]
fn an_ordinary_file_row_releases_the_entry_parent_when_its_request_waits() {
    unsafe {
        reset(true, 1);
        let (kept, ticket) = settled_with_an_ordinary_file_row();
        let HostedPumpRestore::NestedAcknowledgedWait(pending) = kept else { panic!("the File row keeps its request") };
        assert!(pending.retryable);
        assert_eq!(pending.wait, expected_wait());
        assert!(pending.entered.parent.is_none(), "the parent must run again: the request may wait for it");
        assert_eq!(RESTORES.with(Cell::get), 1);
        assert_eq!(lanes().running, Some(16));
        assert_eq!(entry_file_parent_reply(ticket), None);
        assert!(entry_file_wait_current(&pending.entered.channel, None, pending.wait),
            "the request continues as one entered without a parent");
        assert_eq!(FENCES.with(Cell::get), 0);
        assert_eq!(HANDLE_DROPS.with(Cell::get), 0);
        assert_eq!(DEFERRED_PARENT.with(|v| v.take()), None);
    }
}
#[test]
fn a_refused_release_leaves_the_restore_owed_before_the_parents_reply() {
    unsafe {
        reset(true, 1);
        RESTORE_REFUSES.with(|v| v.set(true));
        let (kept, ticket) = settled_with_an_ordinary_file_row();
        let HostedPumpRestore::NestedAcknowledgedWait(pending) = kept else { panic!("the File row keeps its request") };
        assert!(pending.retryable && pending.entered.parent.is_none());
        assert_eq!(RESTORES.with(Cell::get), 0);
        assert_eq!(DEFERRED_PARENT.with(|v| v.take()), Some(ticket));
        assert_eq!(HANDLE_DROPS.with(Cell::get), 0);
    }
}
unsafe fn suspended_hook_entry_parent() -> NestedRestoreTicket {
    reset(true,1);
    let (channel,parent)=admitted(reservation().channel());
    let ticket=assert_parked_parent(parent.as_ref().unwrap());
    mark_own_wait();
    let ParkedDispatchWaitDecision::TransferEnclosed(wait)=parked_dispatch_wait_yield(&channel,CHILD_ROUTE)
        else { panic!("exact File must first transfer through actual active classifier"); };
    let result=PumpResult{nested_acknowledged_wait_yield:true,service_wait_yield:Some(wait),reply_cap:CHILD_REPLY};
    let retained=settle_for_file_owner(retain_entered(channel,Some(CHILD_ROUTE),parent,result));
    assert!(matches!(&retained,HostedPumpRestore::NestedAcknowledgedWait(p) if p.retryable));
    hosted_file_owners::install_suspended(retained);
    ticket
}
#[test]
fn exact_suspended_hook_file_wakes_only_its_owned_wait() { unsafe {
    let ticket=suspended_hook_entry_parent();
    assert_eq!(hosted_file_owners::newest_generic_file_pump(),Some(7));
    assert_eq!(service_generic_file_entry_wait(),1,
        "exact suspended File's selected owner needs its own scoped Zw wait ACK");
    assert_eq!(SCOPED_SENDS.with(Cell::get),1);
    assert_eq!(service_generic_file_entry_wait(),0,"ACKed wait cannot send again");
    assert_eq!(SCOPED_SENDS.with(Cell::get),1);
    assert_eq!(entry_file_parent_reply(ticket),Some(PARENT_REPLY));
    assert_eq!(HANDLE_DROPS.with(Cell::get),0,"wake never restores the File entry parent");
} }
#[test]
fn stale_or_newer_generic_file_owner_cannot_borrow_the_older_entry_parent() { unsafe {
    for case in 0..11 {
        let _ticket=suspended_hook_entry_parent();
        hosted_file_owners::obstruct(case);
        assert_eq!(service_generic_file_entry_wait(),0,"row control {case}");
        assert_eq!(SCOPED_SENDS.with(Cell::get),0);
        assert_eq!(HANDLE_DROPS.with(Cell::get),0);
    }
} }
#[test]
fn suspended_file_cannot_wake_foreign_wait_or_stale_parent_receipt() { unsafe {
    for case in 0..9 {
        let ticket=suspended_hook_entry_parent();
        let row=(&mut *core::ptr::addr_of_mut!(PARENTS))[ticket.index].as_mut().unwrap();
        match case {
            0=>row.generation+=1,
            1=>row.reply+=1,
            2=>row.phase=ParentPhase::Quarantined,
            3=>row.physical.held=false,
            4=>row.physical.canonical_pending=false,
            5=>row.scope.as_mut().unwrap().consumed=true,
            6=>CHILD_CURRENT_DISPATCH.with(|v|v.set(LaneDispatchIdentity{epoch:1842,..CHILD_DISPATCH})),
            7=>CHILD_CURRENT_REPLY.with(|v|v.set(CHILD_REPLY+1)),
            8=>PARKED_CHILD.with(|v|v.set(Some((CHILD_REPLY,CHILD_TOKEN+1)))),
            _=>unreachable!(),
        }
        assert_eq!(service_generic_file_entry_wait(),0,"parent/wait control {case}");
        assert_eq!(SCOPED_SENDS.with(Cell::get),0);
    }
} }

#[test]
fn exact_file_row_retains_scope_after_successful_ack_and_uncertain_entry(){unsafe{
    let ticket=suspended_hook_entry_parent();
    assert!(hosted_file_owners::parked_entry_file_wait().is_some());
    let receipt=hosted_file_owners::retained_entry_file_wait().expect("exact suspended owner");
    assert_eq!(service_generic_file_entry_wait(),1);
    assert!(hosted_file_owners::parked_entry_file_wait().is_none());
    assert_eq!(hosted_file_owners::retained_entry_file_wait(),Some(receipt),
        "the real parked parent retains the same receive scope after its child's ACK");
    assert_eq!(entry_file_parent_reply(ticket),Some(PARENT_REPLY));
    assert_eq!(HANDLE_DROPS.with(Cell::get),0);
    let ticket=suspended_hook_entry_parent();
    let receipt=hosted_file_owners::retained_entry_file_wait().expect("exact suspended owner");
    // Physical Reply entry is indeterminate; preserve its canonical row but
    // withdraw the Parked-only send authority.
    PARKED_CHILD.with(|v|v.set(None));
    assert_eq!(service_generic_file_entry_wait(),0);
    assert_eq!(SCOPED_SENDS.with(Cell::get),0);
    assert_eq!(hosted_file_owners::retained_entry_file_wait(),Some(receipt));
    assert_eq!(entry_file_parent_reply(ticket),Some(PARENT_REPLY));
    assert_eq!(HANDLE_DROPS.with(Cell::get),0);
}}
#[test]
fn retained_scope_still_excludes_stale_parent_or_foreign_wait_after_entry(){unsafe{
    for case in 0..5{
        let ticket=suspended_hook_entry_parent();
        PARKED_CHILD.with(|v|v.set(None));
        let row=(&mut *core::ptr::addr_of_mut!(PARENTS))[ticket.index].as_mut().unwrap();
        match case{
            0=>row.reply+=1,
            1=>row.physical.canonical_pending=false,
            2=>RETAINED_CHILD.with(|v|v.set(None)),
            3=>RETAINED_CHILD.with(|v|v.set(Some((CHILD_REPLY,CHILD_TOKEN+1)))),
            4=>hosted_file_owners::obstruct(2),
            _=>unreachable!(),
        }
        assert!(hosted_file_owners::retained_entry_file_wait().is_none());
        assert_eq!(SCOPED_SENDS.with(Cell::get),0);
        assert_eq!(HANDLE_DROPS.with(Cell::get),0);
    }
}}
#[test]
fn failed_physical_parent_acquire_does_not_admit_a_child() {
    unsafe {
        reset(true, 1);
        PHYSICAL_REFUSE.with(|v| v.set(true));
        match enter_channel(reservation().channel()) {
            Admission::Refused(None) => {},
            _ => panic!("no-effect parent refusal must leave child unentered"),
        }
        assert_eq!(ADMISSIONS.with(Cell::get), 0);
        assert_eq!(lanes().running, Some(16));
        assert!((&*core::ptr::addr_of!(PARENTS)).iter().all(Option::is_none));
    }
}
"#;
