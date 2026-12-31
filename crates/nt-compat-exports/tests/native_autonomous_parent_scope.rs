//! Native held-autonomous parent checks using actual shared-ingress scopes.
use std::{path::Path, process::Command};

const NESTED: &str = include_str!("../../../components/ntos-executive/src/component_ingress_nested.rs");
const CRATE_FIXTURE: &str = include_str!("../../nt-component-suspension/src/ingress_receiver/nested_execution/tests.rs");

fn body(source: &str, marker: &str) -> String {
    let start = source.find(marker).expect(marker);
    let open = start + source[start..].find('{').unwrap();
    let mut depth = 0;
    for (offset, ch) in source[open..].char_indices() {
        match ch {
            '{' => depth += 1,
            '}' => {
                depth -= 1;
                if depth == 0 { return source[start..=open + offset].to_owned(); }
            }
            _ => {}
        }
    }
    panic!("unterminated {marker}");
}

fn rustc(args: &[&str], input: &Path) {
    let output = Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .args(["--edition=2021", "-Awarnings"]).args(args).arg(input).output().unwrap();
    assert!(output.status.success(), "fixture compile failed:\n{}", String::from_utf8_lossy(&output.stderr));
}

#[test]
fn native_autonomous_parent_scope_is_exact_and_lifo() {
    let directory = std::env::temp_dir().join(format!("ntos-autonomous-parent-scope-{}", std::process::id()));
    std::fs::create_dir_all(&directory).unwrap();
    struct Remove(std::path::PathBuf);
    impl Drop for Remove { fn drop(&mut self) { let _ = std::fs::remove_dir_all(&self.0); } }
    let _remove = Remove(directory.clone());
    let crates = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    let types = directory.join("libnt_types.rlib");
    rustc(&["--crate-type=rlib", "--crate-name=nt_types", "-o", types.to_str().unwrap()],
        &crates.join("nt-types/src/process_identity.rs"));
    let suspension = directory.join("libnt_component_suspension.rlib");
    rustc(&["--crate-type=rlib", "--crate-name=nt_component_suspension", "--extern",
        &format!("nt_types={}", types.display()), "-o", suspension.to_str().unwrap()],
        &crates.join("nt-component-suspension/src/lib.rs"));
    let actual = ["fn row_matches(", "fn ticket_matches(", "fn ordinary_row(",
        "pub(crate) unsafe fn retained_autonomous_parent(",
        "pub(crate) unsafe fn held_autonomous_parent(",
        "pub(crate) unsafe fn quarantine_held_autonomous_parent(",
        "pub(crate) unsafe fn finish_autonomous_service_await(",
        "pub(crate) unsafe fn await_service(",
        "pub(crate) unsafe fn await_kept_service(",
        "pub(crate) unsafe fn leave_restore_order(",
        "pub(crate) unsafe fn retained_autonomous_park_failure("]
        .map(|marker| body(NESTED, marker)).join("\n");
    let actual_parent = body(CRATE_FIXTURE, "fn parent(&mut self, domain: u64)");
    let source = format!("{SUPPORT}\nimpl Fixture {{ {actual_parent} }}\n{actual}\n{CASES}");
    let input = directory.join("fixture.rs");
    let binary = directory.join("fixture-tests");
    std::fs::write(&input, source).unwrap();
    rustc(&["--test", "--extern", &format!("nt_component_suspension={}", suspension.display()),
        "-L", &format!("dependency={}",directory.display()), "-o", binary.to_str().unwrap()], &input);
    let result = Command::new(&binary).arg("--test-threads=1").output().unwrap();
    assert!(result.status.success(), "held parent fixture:\n{}\n{}",
        String::from_utf8_lossy(&result.stdout), String::from_utf8_lossy(&result.stderr));
}

const SUPPORT: &str = r#"
use nt_component_suspension::*;
use nt_component_suspension::peer_registry::{PeerRegistry, PeerRoute};
type Lanes = ComponentSuspensionLanes<u64, u32, ()>;
fn free(_: u64, _: u64) -> Result<ReplyBindingObservation, u8> { Ok(ReplyBindingObservation::Free) }
fn bound(_: u64, _: u64) -> Result<ReplyBindingObservation, u8> { Ok(ReplyBindingObservation::BoundToTarget) }
struct Fixture { lanes: Lanes, peers: PeerRegistry, receiver: IngressReceiver<u64>, displaced: Vec<ComponentIngress<u64>> }
impl Fixture {
    fn new() -> Self { Self { lanes: Lanes::new(4,4), peers: PeerRegistry::new(20,4),
        receiver: IngressReceiver::new(20,40,4).unwrap(), displaced: Vec::new() } }
    fn park(&mut self, domain: u64, generation: u64) -> Parent {
        let (route, dispatch) = self.parent(domain);
        let reply = self.lanes.binding(dispatch.lane()).unwrap().reply_object;
        let scope = self.receiver.suspend_for_nested_execution(route, dispatch, &mut self.lanes, &self.peers, bound).unwrap();
        Parent { generation, route, dispatch, reply, phase: ParentPhase::Parked,
            child_work_retained: false, physical: Hold { route, held: true, pending: true }, scope: Some(scope),
            receive_child: false, receive_restore: None, claimed_receive: None, source_ioctl: None, root_queued: false }
    }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)] enum ParentPhase { Parked, ServiceAwait, RestorePending, Quarantined }
#[derive(Clone, Copy, Debug, Eq, PartialEq)] enum Error { Admission }
struct Hold { route: PeerRoute, held: bool, pending: bool }
impl Hold {
    fn route(&self) -> PeerRoute { self.route }
    fn held(&self) -> bool { self.held }
    fn canonical_pending(&self) -> bool { self.pending }
}
struct Parent {
    generation: u64, route: PeerRoute, dispatch: LaneDispatchIdentity, reply: u64, phase: ParentPhase,
    child_work_retained: bool, physical: Hold, scope: Option<NestedExecutionScope>, receive_child: bool,
    receive_restore: Option<()>, claimed_receive: Option<()>, source_ioctl: Option<()>, root_queued: bool,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)] struct NestedRestoreTicket {
    index: usize, generation: u64, identity: NestedExecutionIdentity,
}
#[derive(Debug)] struct ParkedParentHandle { index: usize, generation: u64, identity: NestedExecutionIdentity }
impl ParkedParentHandle {
    fn ticket(&self) -> NestedRestoreTicket { NestedRestoreTicket { index: self.index, generation: self.generation, identity: self.identity } }
    fn into_ticket(self) -> NestedRestoreTicket { self.ticket() }
}
static mut PARENTS: Vec<Option<Parent>> = Vec::new();
static mut LANES: Lanes = Lanes::new(4,4);
unsafe fn lanes() -> &'static mut Lanes { &mut *core::ptr::addr_of_mut!(LANES) }
unsafe fn handle(index: usize) -> ParkedParentHandle {
    let parent = PARENTS[index].as_ref().unwrap();
    ParkedParentHandle { index, generation: parent.generation, identity: parent.scope.as_ref().unwrap().identity() }
}
"#;

const CASES: &str = r#"
#[test]
fn exact_ancestor_is_retained_but_only_innermost_parent_has_child_authority() { unsafe {
    let mut f = Fixture::new();
    let outer = f.park(1, 10);
    let inner = f.park(2, 11);
    LANES = f.lanes;
    PARENTS = vec![Some(outer), Some(inner)];
    let outer = handle(0);
    let inner = handle(1);
    let outer_ticket = outer.ticket();
    let inner_ticket = inner.ticket();
    assert!(retained_autonomous_parent(outer_ticket));
    assert!(!held_autonomous_parent(outer_ticket));
    assert!(retained_autonomous_parent(inner_ticket));
    assert!(held_autonomous_parent(inner_ticket));
    assert!(!held_autonomous_parent(NestedRestoreTicket { generation: 12, ..inner_ticket }));
    PARENTS[1].as_mut().unwrap().source_ioctl = Some(());
    assert!(!held_autonomous_parent(inner_ticket));
    PARENTS[1].as_mut().unwrap().source_ioctl = None;
    PARENTS[1].as_mut().unwrap().physical.pending = false;
    assert!(!held_autonomous_parent(inner_ticket));
    PARENTS[1].as_mut().unwrap().physical.pending = true;
    await_service(&outer).unwrap();
    await_service(&inner).unwrap();
    let outer = finish_autonomous_service_await(outer).unwrap_err();
    assert_eq!(outer.ticket(), outer_ticket);
    assert_eq!(PARENTS[0].as_ref().unwrap().phase, ParentPhase::ServiceAwait);
    assert_eq!(finish_autonomous_service_await(inner).unwrap(), inner_ticket);
    assert_eq!(PARENTS[1].as_ref().unwrap().phase, ParentPhase::RestorePending);
    let mut released = PARENTS[1].take().unwrap();
    let mut scope = released.scope.take().unwrap();
    f.receiver.resume_nested_execution(&mut scope, lanes(), &f.peers, bound).unwrap();
    assert!(lanes().execution_busy());
    let outer = finish_autonomous_service_await(outer).unwrap_err();
    assert_eq!(outer.ticket(), outer_ticket, "restored child still owns its active execution");
    f.receiver.reply_stored(released.route, released.dispatch, lanes(), bound,
        |_| IngressReplyObservation::Acknowledged).unwrap();
    f.receiver.complete_stored(released.route, released.dispatch, lanes(), &mut f.peers, free).unwrap();
    assert!(!lanes().execution_busy());
    assert!(held_autonomous_parent(outer_ticket));
    assert_eq!(finish_autonomous_service_await(outer).unwrap(), outer_ticket);
    assert_eq!(PARENTS[0].as_ref().unwrap().phase, ParentPhase::RestorePending);
} }

/// #1269: KVM 52836880504. The service of the newest parent waited for ndis.sys, whose own lane was
/// held for an older one. That one waited for the newest to be restored first.
#[test]
fn an_older_parent_is_restored_while_a_newer_one_waits_for_a_kept_service() { unsafe {
    let mut f = Fixture::new();
    let ndis = f.park(1, 30);
    let completion = f.park(2, 31);
    LANES = f.lanes;
    PARENTS = vec![Some(ndis), Some(completion)];
    let mut ndis = PARENTS[0].as_mut().unwrap().scope.take().unwrap();
    assert!(!lanes().nested_restore_turn(&ndis), "the newer one is still on the root stack");
    let completion = handle(1);
    await_kept_service(&completion).unwrap();
    assert_eq!(PARENTS[1].as_ref().unwrap().phase, ParentPhase::ServiceAwait);
    assert!(await_kept_service(&completion).is_err(), "it waits for one service");
    f.receiver.resume_nested_execution(&mut ndis, lanes(), &f.peers, bound).unwrap();
} }

#[test]
fn uncertain_parent_quarantine_retains_actual_scope_without_granting_restore() { unsafe {
    let mut f = Fixture::new();
    let parent = f.park(1, 20);
    LANES = f.lanes;
    PARENTS = vec![Some(parent)];
    let handle = handle(0);
    let ticket = handle.ticket();
    await_service(&handle).unwrap();
    quarantine_held_autonomous_parent(&handle).unwrap();
    let parent = PARENTS[0].as_ref().unwrap();
    assert_eq!(parent.phase, ParentPhase::Quarantined);
    assert!(parent.physical.held());
    assert_eq!(retained_autonomous_park_failure(parent.route, parent.dispatch, parent.reply), Some(ticket));
    assert_eq!(retained_autonomous_park_failure(parent.route, parent.dispatch, parent.reply+1), None);
    assert!(!held_autonomous_parent(ticket));
    assert_eq!(finish_autonomous_service_await(handle).unwrap_err().ticket(), ticket);
    assert!(!PARENTS[0].as_ref().unwrap().root_queued);
} }
"#;
