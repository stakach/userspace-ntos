//! A nested File child may park its own service Call after both parents are restored.
//! The original File row must retain that exact receive, rather than finish an
//! incomplete pump and retire the provider (#494, boot 46333149783).
//! An ACKed nested service wait must keep the same receive owner until its held
//! next Call is ready (#593, boot 46787479846); it is not a parked-wait yield.
//! A service that parks the dispatch's own Call stops the pump with neither a wall nor a
//! yield. Passing that on as finished retired pnpcpu in the middle of two overlapping
//! processor STARTs (#1153, boot 51879967526).

use std::process::Command;

const SCHEDULER: &str =
    include_str!("../../../components/ntos-executive/src/component_scheduler.rs");
const SHARED_PUMP: &str =
    include_str!("../../../components/ntos-executive/src/component_shared_pump.rs");

struct FixtureDirectory(std::path::PathBuf);

impl Drop for FixtureDirectory {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn nested_source_transfers_parked_receive_before_its_ack() {
    let body = SHARED_PUMP
        .split_once("unsafe fn parked_dispatch_wait_yield(")
        .expect("production parked dispatch adapter")
        .1
        .split_once("\n}\n\n/// One live shared receive")
        .expect("end of production adapter")
        .0;
    let fixture = ADAPTER_HARNESS.replace(
        "/* adapter */",
        &format!("unsafe fn parked_dispatch_wait_yield({body}\n}}"),
    );
    let directory = FixtureDirectory(std::env::temp_dir().join(format!(
        "nt-nested-dispatch-adapter-{}", std::process::id(),
    )));
    std::fs::create_dir(&directory.0).unwrap();
    let input = directory.0.join("fixture.rs");
    let binary = directory.0.join("fixture-tests");
    std::fs::write(&input, fixture).unwrap();
    let compiled = Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .args(["--edition=2021", "--test", "-Awarnings"])
        .arg(&input).arg("-o").arg(&binary).output().unwrap();
    assert!(compiled.status.success(), "adapter fixture compile:\n{}",
        String::from_utf8_lossy(&compiled.stderr));
    let run = Command::new(&binary).arg("--test-threads=1").output().unwrap();
    assert!(run.status.success(), "nested receive adapter regression:\n{}{}",
        String::from_utf8_lossy(&run.stdout), String::from_utf8_lossy(&run.stderr));
}

const ADAPTER_HARNESS: &str = r#"
#[derive(Clone, Copy, Debug, Eq, PartialEq)] struct PeerRoute(u64);
#[derive(Clone, Copy, Debug, Eq, PartialEq)] struct Dispatch(u64);
#[derive(Clone, Copy, Debug, Eq, PartialEq)] enum ReqKind { Irp, Other }
#[derive(Clone, Copy)] struct Caps {
    parked_dispatch_yield: bool, nested_acknowledged_wait_yield: bool, kind: ReqKind,
    entry_file_wait: Option<LegacyEntryWait>,
}
#[derive(Clone, Copy)] struct LegacyEntryWait;
impl LegacyEntryWait {
    fn current_child(self, _: PeerRoute, _: Dispatch) -> bool { unreachable!("legacy physical fixture never has an entry witness") }
    fn trace_transfer(&self, _: u64, _: u64) { unreachable!("legacy physical fixture never emits a logical transfer") }
}
struct PumpChannel { caps: Caps, kernel_caller: Option<()>, reply_cap: u64 }
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct EnclosedDispatchWait { route: PeerRoute, dispatch: Dispatch, reply: u64, token: u64, sample: u64 }
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ParkedDispatchWaitDecision {
    NoWait, YieldToRoot(win32k_glue::ServiceWaitYield),
    TransferEnclosed(win32k_glue::ServiceWaitYield), ContinueEnclosed(EnclosedDispatchWait),
}
mod win32k_glue {
    use super::*;
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub struct ServiceWaitYield { pub route: PeerRoute, pub dispatch: Dispatch, pub reply: u64, pub token: u64 }
}
mod writable_fs { pub mod volume_owner { pub fn owns_volume() -> bool { false } } }
struct PumpReceiveScope;
impl PumpReceiveScope { fn enclosed() -> bool { true } }
fn trace_enclosed_dispatch_wait(_: &PumpChannel, _: PeerRoute, _: Dispatch, _: (u64, u64)) -> u64 { 1 }
fn trace_parked_dispatch_preflight(_: &PumpChannel, _: PeerRoute) {}
mod runtime {
    use super::*;
    pub struct Hold { pub running: Option<()> }
    pub fn hold_snapshot() -> Hold { Hold { running: Some(()) } }
    pub fn dispatch(route: PeerRoute) -> Result<Dispatch, ()> { Ok(Dispatch(route.0)) }
    pub fn parked_service_wait_identity(route: PeerRoute, _: Dispatch) -> Result<Option<(u64, u64)>, ()> {
        Ok((route.0 != 7004).then_some((81828, 39)))
    }
    pub fn current_reply(route: PeerRoute) -> Result<u64, ()> {
        Ok(if route.0 == 7003 { 81829 } else { 81828 })
    }
    thread_local! {
        pub static TRANSFER_TRACE: std::cell::Cell<Option<win32k_glue::ServiceWaitYield>> =
            const { std::cell::Cell::new(None) };
    }
    pub fn trace_enclosed_service_wait_transfer(route: PeerRoute, dispatch: Dispatch, reply: u64, token: u64) {
        TRANSFER_TRACE.with(|trace| {
            assert_eq!(trace.replace(Some(win32k_glue::ServiceWaitYield { route, dispatch, reply, token })), None);
        });
    }
}
mod nt_component_suspension {
    #[derive(Clone, Copy)]
    pub struct ParkedDispatch {
        pub own_wait_parked: bool, pub owner_keeps_continuation: bool,
        pub nested_in_lane: bool, pub enclosing_receive: bool,
        pub enclosed_receive_retainer: bool,
    }
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub enum ParkedDispatchReceive { Continue, YieldToRoot, TransferEnclosed }
    pub fn parked_dispatch_receive(d: ParkedDispatch) -> ParkedDispatchReceive {
        if !d.own_wait_parked || !d.owner_keeps_continuation { return ParkedDispatchReceive::Continue; }
        if d.enclosing_receive && d.enclosed_receive_retainer { return ParkedDispatchReceive::TransferEnclosed; }
        if !d.enclosing_receive && !d.nested_in_lane { return ParkedDispatchReceive::YieldToRoot; }
        ParkedDispatchReceive::Continue
    }
}
/* adapter */
fn channel(retained: bool) -> PumpChannel {
    PumpChannel { caps: Caps { parked_dispatch_yield: false,
        nested_acknowledged_wait_yield: retained, kind: ReqKind::Irp, entry_file_wait: None },
        kernel_caller: None, reply_cap: 81828 }
}
#[test]
fn nested_source_wait_transfers_before_ack() {
    assert_eq!(unsafe { parked_dispatch_wait_yield(&channel(true), PeerRoute(7002)) },
        ParkedDispatchWaitDecision::TransferEnclosed(win32k_glue::ServiceWaitYield {
            route: PeerRoute(7002), dispatch: Dispatch(7002), reply: 81828, token: 39,
        }));
    assert_eq!(runtime::TRANSFER_TRACE.with(|trace| trace.take()),
        Some(win32k_glue::ServiceWaitYield {
            route: PeerRoute(7002), dispatch: Dispatch(7002), reply: 81828, token: 39,
        }));
}
#[test]
fn replacement_reply_cannot_take_wait() {
    assert_eq!(unsafe { parked_dispatch_wait_yield(&channel(true), PeerRoute(7003)) },
        ParkedDispatchWaitDecision::NoWait);
    assert_eq!(runtime::TRANSFER_TRACE.with(|trace| trace.take()), None);
}
#[test]
fn nested_source_without_retainer_cannot_transfer() {
    assert_eq!(unsafe { parked_dispatch_wait_yield(&channel(false), PeerRoute(7002)) },
        ParkedDispatchWaitDecision::NoWait);
    assert_eq!(runtime::TRANSFER_TRACE.with(|trace| trace.take()), None);
}
#[test]
fn no_parked_wait_cannot_transfer() {
    assert_eq!(unsafe { parked_dispatch_wait_yield(&channel(true), PeerRoute(7004)) },
        ParkedDispatchWaitDecision::NoWait);
    assert_eq!(runtime::TRANSFER_TRACE.with(|trace| trace.take()), None);
}
"#;

#[test]
fn resumed_child_service_wait_remains_owned_by_its_file_row() {
    // Compile the production classification after the nested child receive.
    // This starts after any scheduler service and includes all native result
    // branches up to the former incomplete-result fallthrough.
    let body = SCHEDULER
        .split_once("unsafe fn resume_pending_child_work(")
        .expect("native nested child continuation")
        .1;
    let start = body
        .find("    if let Some(crate::spawn_hosts::NestedChildWorkState::Ready(_)) = result.nested_child_work {")
        .expect("post-receive child result classification");
    let end = body[start..]
        .find("\n}\n\n/// Preserve the exact dispatch generation")
        .expect("end of nested child continuation");
    let classification = &body[start..start + end];
    let exact = SCHEDULER
        .split_once("unsafe fn nested_acknowledged_wait_exact(")
        .expect("shared native ACKed wait witness")
        .1
        .split_once("\n}\n\nimpl PendingNestedAcknowledgedWait")
        .expect("end of ACKed wait witness")
        .0;
    let exact = format!("fn nested_acknowledged_wait_exact({exact}\n}}")
        .replace("&crate::spawn_hosts::PumpResult", "&PumpResult")
        .replace("&crate::spawn_hosts::PumpChannel", "&Channel")
        .replace("Option<nt_component_suspension::peer_registry::PeerRoute>", "Option<Route>")
        .replace("crate::win32k_glue::ServiceWaitYield", "ServiceWait")
        .replace("crate::spawn_hosts::shared_ingress::owner::runtime::nested::ParkedParentHandle", "Parent")
        .replace("unsafe fn entry_file_wait_current(", "fn entry_file_wait_current(")
        .replace("    use crate::spawn_hosts::shared_ingress::owner::runtime;\n", "");
    let promote = SCHEDULER
        .split_once("unsafe fn promote_parked_service_wait(")
        .expect("shared parked service wait promotion")
        .1
        .split_once("\n}\n")
        .expect("end of the promotion")
        .0;
    let promote = format!("fn promote_parked_service_wait({promote}\n}}")
        .replace("crate::spawn_hosts::PumpResult", "PumpResult")
        .replace("crate::spawn_hosts::PumpChannel", "Channel")
        .replace("nt_component_suspension::peer_registry::PeerRoute", "Route")
        .replace("crate::win32k_glue::ServiceWaitYield", "ServiceWait")
        .replace("    use crate::spawn_hosts::shared_ingress::owner::runtime;\n", "");
    let fixture = format!(
        "{SUPPORT}\n{exact}\n{promote}\nfn classify(mut pending: PendingChildWorkRestore, mut result: PumpResult, mut channel: Channel, route: Route) -> HostedPumpRestore {{\n{classification}\n}}\n{CASES}"
    );
    let directory = FixtureDirectory(std::env::temp_dir().join(format!(
        "nt-nested-child-dispatch-wait-{}-{}",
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
        .arg(&input).arg("-o").arg(&binary).output().unwrap();
    assert!(
        compiled.status.success(),
        "nested child production classification fixture compile:\n{}",
        String::from_utf8_lossy(&compiled.stderr),
    );
    let run = Command::new(&binary).arg("--test-threads=1").output().unwrap();
    assert!(
        run.status.success(),
        "nested child dispatch-wait ownership regression:\n{}{}",
        String::from_utf8_lossy(&run.stdout),
        String::from_utf8_lossy(&run.stderr),
    );
}

const SUPPORT: &str = r#"
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Route(u64);
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Lane(u64);
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Identity { lane: Lane }
impl Route { fn identity(self) -> Identity { Identity { lane: Lane(22) } } }
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Dispatch { route: Route, epoch: u64 }
impl Dispatch { fn lane(self) -> Lane { self.route.identity().lane } }
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct ServiceWait { route: Route, dispatch: Dispatch, reply: u64, token: u64 }
#[derive(Clone, Copy, Debug)]
struct Caps { parked_dispatch_yield: bool, nested_acknowledged_wait_yield: bool, kind: ReqKind, entry_file_wait: Option<LegacyEntryWait> }
#[derive(Clone, Copy, Debug)] struct LegacyEntryWait;
impl LegacyEntryWait {
    fn parent_is(self, _: u64) -> bool { unreachable!("post-child fixture has no entry witness") }
    fn current_child(self, _: Route, _: Dispatch) -> bool { unreachable!("post-child fixture has no entry witness") }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ReqKind { Irp }
#[derive(Clone, Copy, Debug)]
struct Channel { caps: Caps, reply_cap: u64, ingress_route: Option<Route>, pml4: u64 }
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Caller(u64);
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Parent(u64);
impl Parent { fn ticket(&self) -> u64 { self.0 } }
#[derive(Clone, Copy, Debug)]
struct PumpResult {
    service_wait_yield: Option<ServiceWait>,
    nested_acknowledged_wait_yield: bool,
    nested_child_work: Option<spawn_hosts::NestedChildWorkState>,
    nested_restore_yield: Option<u64>,
    nested_restore_quarantined: Option<u64>,
    scheduler_yielded: bool,
    completed: bool,
    reply_cap: u64,
    service_deferred: bool,
}
impl PumpResult {
    fn service_wait_deferred(&self) -> bool { self.service_deferred }
    fn promote_deferred_service_wait(&mut self, wait: ServiceWait) -> bool {
        if self.reply_cap != wait.reply { return false; }
        self.service_deferred = false;
        self.service_wait_yield = Some(wait);
        self.is_service_wait_yield()
    }
    fn is_service_wait_yield(&self) -> bool {
        self.reply_cap != 0 && self.service_wait_yield.is_some()
            && !self.nested_acknowledged_wait_yield
            && self.nested_child_work.is_none()
            && self.nested_restore_yield.is_none()
            && self.nested_restore_quarantined.is_none()
            && !self.scheduler_yielded && !self.completed
    }
    fn is_nested_acknowledged_wait_yield(&self) -> bool {
        let mut ordinary = *self;
        ordinary.nested_acknowledged_wait_yield = false;
        self.nested_acknowledged_wait_yield && ordinary.is_service_wait_yield()
    }
}
mod spawn_hosts {
    #[derive(Clone, Copy, Debug)]
    pub enum NestedChildWorkState { Ready(()), Quarantined(()) }
}
mod runtime {
    use super::*;
    pub fn dispatch(route: Route) -> Result<Dispatch, ()> {
        (route == Route(7002)).then_some(Dispatch { route, epoch: 756 }).ok_or(())
    }
    pub fn current_reply(route: Route) -> Result<u64, ()> {
        (route == Route(7002)).then_some(79045).ok_or(())
    }
    pub fn channel_route(channel: &Channel) -> Result<Option<Route>, ()> {
        Ok(channel.ingress_route)
    }
    pub fn parked_service_wait_identity(route: Route, dispatch: Dispatch) -> Result<Option<(u64, u64)>, ()> {
        Ok((route == Route(7002) && dispatch == Dispatch { route, epoch: 756 })
            .then_some((79045, 54)))
    }
    pub fn acknowledged_service_wait_identity(route: Route, dispatch: Dispatch) -> Result<Option<(u64, u64)>, ()> {
        Ok((route == Route(7002) && dispatch == Dispatch { route, epoch: 756 })
            .then_some((79045, 55)))
    }
}
mod provider_registry_caller {
    use super::*;
    pub fn resolve_retained(_: Route, _: Dispatch, _: u64) -> Result<Caller, ()> {
        Ok(Caller(6150))
    }
}
fn authenticate_component_completion(_: &Channel, _: &PumpResult) -> Result<(), ()> { Ok(()) }
#[derive(Clone, Copy, Debug)]
enum PendingReceiveMode { ChildWork, NestedRestore }
#[derive(Clone, Copy, Debug)]
struct PendingChildWorkRestore {
    mode: PendingReceiveMode,
    result: PumpResult,
    channel: Channel,
    dispatch: Dispatch,
    caller: Option<Caller>,
    inner_ticket: Option<u64>,
    inner_restored: bool,
    inner_receipt: Option<()>,
    parent: Option<Parent>,
    outer_restored: bool,
    retryable: bool,
}
#[derive(Clone, Copy, Debug)]
enum SchedulerYieldStep { Service }
#[derive(Clone, Copy, Debug)]
enum ReceiveResume { SchedulerService }
#[derive(Clone, Copy, Debug)]
struct EnteredPump {
    channel: Channel,
    route: Option<Route>,
    caller: Option<Caller>,
    parent: Option<Parent>,
    result: PumpResult,
    step: SchedulerYieldStep,
    resume: ReceiveResume,
    ordinals: (Option<u64>, Option<u64>),
}
#[derive(Clone, Copy, Debug)]
struct PendingDispatchWait { entered: EnteredPump, wait: ServiceWait }
#[derive(Clone, Copy, Debug)]
struct PendingNestedAcknowledgedWait {
    entered: EnteredPump,
    wait: ServiceWait,
    retryable: bool,
}
#[derive(Clone, Copy, Debug)]
enum HostedPumpRestore {
    ChildWorkReady { result: PumpResult, parent: Option<Parent>, channel: Channel,
        dispatch: Dispatch, caller: Option<Caller> },
    ChildWorkPending(PendingChildWorkRestore),
    ParkedDispatchWait(PendingDispatchWait),
    NestedAcknowledgedWait(PendingNestedAcknowledgedWait),
    Restored(PumpResult),
}
fn retain_uncertain_receive(
    mut pending: PendingChildWorkRestore, result: PumpResult, channel: Channel, _: u64,
) -> HostedPumpRestore {
    pending.result = result;
    pending.channel = channel;
    pending.retryable = false;
    HostedPumpRestore::ChildWorkPending(pending)
}
fn fence_nested_acknowledged_wait(mut pending: PendingNestedAcknowledgedWait) -> HostedPumpRestore {
    pending.retryable = false;
    pending.entered.result.service_wait_yield = None;
    pending.entered.result.nested_acknowledged_wait_yield = false;
    HostedPumpRestore::NestedAcknowledgedWait(pending)
}
fn trace_connect_child_restore(_: u64, _: &PendingChildWorkRestore) {}
fn trace_child_pending_reason(_: u64, _: &PendingChildWorkRestore) {}
fn trace_nested_ack_wait(_: &[u8], _: &PendingNestedAcknowledgedWait, _: u64, _: Option<Option<Lane>>) {}
"#;

const CASES: &str = r#"
fn dispatch() -> Dispatch { Dispatch { route: Route(7002), epoch: 756 } }
fn channel() -> Channel {
    Channel { caps: Caps { parked_dispatch_yield: true,
            nested_acknowledged_wait_yield: false, kind: ReqKind::Irp, entry_file_wait: None },
        reply_cap: 79046, ingress_route: Some(Route(7002)), pml4: 0x1234 }
}
fn result(wait: ServiceWait) -> PumpResult {
    PumpResult { service_wait_yield: Some(wait), nested_acknowledged_wait_yield: false,
        nested_child_work: None,
        nested_restore_yield: None, nested_restore_quarantined: None,
        scheduler_yielded: false, completed: false, reply_cap: wait.reply,
        service_deferred: false }
}
fn pending() -> PendingChildWorkRestore {
    PendingChildWorkRestore { mode: PendingReceiveMode::ChildWork,
        result: result(ServiceWait { route: Route(7002), dispatch: dispatch(),
            reply: 79046, token: 53 }), channel: channel(), dispatch: dispatch(),
        caller: Some(Caller(6150)), inner_ticket: None, inner_restored: true,
        inner_receipt: None, parent: None, outer_restored: true, retryable: true }
}
fn classify_wait(wait: ServiceWait, pending: PendingChildWorkRestore) -> HostedPumpRestore {
    let channel = pending.channel;
    classify(pending, result(wait), channel, Route(7002))
}
fn classify_nested_ack(wait: ServiceWait, pending: PendingChildWorkRestore) -> HostedPumpRestore {
    let channel = pending.channel;
    let mut result = result(wait);
    result.nested_acknowledged_wait_yield = true;
    classify(pending, result, channel, Route(7002))
}
/// The service parked the lane's own Call; the receive saw no wait, wall or completion.
fn classify_deferred(reply: u64, pending: PendingChildWorkRestore) -> HostedPumpRestore {
    let channel = pending.channel;
    let mut result = result(ServiceWait { route: Route(7002), dispatch: dispatch(), reply, token: 0 });
    result.service_wait_yield = None;
    result.service_deferred = true;
    classify(pending, result, channel, Route(7002))
}
#[test]
fn a_wait_its_own_call_parked_is_a_receive_only_file_continuation() {
    let HostedPumpRestore::ParkedDispatchWait(saved) = classify_deferred(79045, pending()) else {
        panic!("a parked provider was passed on as a finished pump and retired");
    };
    assert_eq!(saved.wait,
        ServiceWait { route: Route(7002), dispatch: dispatch(), reply: 79045, token: 54 });
    assert_eq!(saved.entered.channel.reply_cap, 79045);
    assert!(saved.entered.result.is_service_wait_yield());
}
#[test]
fn an_unproven_parked_call_stays_with_its_owner() {
    let HostedPumpRestore::ChildWorkPending(saved) = classify_deferred(79046, pending()) else {
        panic!("a Reply the parked wait does not own cannot finish or resume the pump");
    };
    assert!(!saved.retryable);
}
fn nested_pending() -> PendingChildWorkRestore {
    let mut pending = pending();
    pending.channel.caps.parked_dispatch_yield = false;
    pending.channel.caps.nested_acknowledged_wait_yield = true;
    pending
}
#[test]
fn exact_wait_is_a_receive_only_file_continuation() {
    let wait = ServiceWait { route: Route(7002), dispatch: dispatch(), reply: 79045, token: 54 };
    let HostedPumpRestore::ParkedDispatchWait(saved) = classify_wait(wait, pending()) else {
        panic!("nested child wait fell through as an incomplete File transport result");
    };
    assert_eq!(saved.wait, wait);
    assert_eq!(saved.entered.route, Some(wait.route));
    assert_eq!(saved.entered.channel.reply_cap, wait.reply,
        "the receive adopted a newer canonical service Call");
    assert_eq!(saved.entered.parent, None);
    assert!(saved.entered.result.is_service_wait_yield());
}
#[test]
fn stale_reply_or_dispatch_cannot_claim_the_wait() {
    for wait in [
        ServiceWait { route: Route(7002), dispatch: dispatch(), reply: 79046, token: 54 },
        ServiceWait { route: Route(7002), dispatch: Dispatch { epoch: 757, ..dispatch() },
            reply: 79045, token: 54 },
        ServiceWait { route: Route(7002), dispatch: dispatch(), reply: 79045, token: 55 },
        ServiceWait { route: Route(7003), dispatch: dispatch(), reply: 79045, token: 54 },
    ] {
        assert!(matches!(classify_wait(wait, pending()), HostedPumpRestore::ChildWorkPending(_)),
            "stale authority must retain the original File owner without replay");
    }
}
#[test]
fn unrestored_parent_or_missing_capability_cannot_yield_to_root() {
    let wait = ServiceWait { route: Route(7002), dispatch: dispatch(), reply: 79045, token: 54 };
    let mut parent = pending();
    parent.parent = Some(Parent(9));
    parent.outer_restored = false;
    assert!(matches!(classify_wait(wait, parent), HostedPumpRestore::ChildWorkPending(_)),
        "the outer parent must stay owned until physically restored");
    let mut inner = pending();
    inner.inner_ticket = Some(41);
    inner.inner_restored = false;
    assert!(matches!(classify_wait(wait, inner), HostedPumpRestore::ChildWorkPending(_)),
        "the inner parent must stay owned until physically restored");
    let mut no_cap = pending();
    no_cap.channel.caps.parked_dispatch_yield = false;
    assert!(matches!(classify_wait(wait, no_cap), HostedPumpRestore::ChildWorkPending(_)),
        "only the File row's own retained receive can leave a parked wait at root");
}
#[test]
fn acknowledged_nested_wait_retains_the_exact_file_receive_owner() {
    let wait = ServiceWait { route: Route(7002), dispatch: dispatch(), reply: 79045, token: 55 };
    let HostedPumpRestore::NestedAcknowledgedWait(saved) = classify_nested_ack(wait, nested_pending()) else {
        panic!("ACKed child wait must retain the existing nested File receive continuation");
    };
    assert!(saved.retryable, "the exact acknowledged wait may resume only after its next Call");
    assert_eq!(saved.wait, wait);
    assert_eq!(saved.entered.route, Some(wait.route));
    assert_eq!(saved.entered.channel.reply_cap, wait.reply);
    assert_eq!(saved.entered.caller, Some(Caller(6150)));
    assert_eq!(saved.entered.parent, None, "both physical parents were already restored");
    assert!(saved.entered.result.is_nested_acknowledged_wait_yield());
    assert!(!saved.entered.result.is_service_wait_yield());
}
#[test]
fn enclosed_wait_retains_its_receive_before_the_ack_and_next_call() {
    // The lower CONNECT is still parked when this receive is about to block. Its ACK can
    // arrive from another owner without delivering an interim Call to this receive.
    let wait = ServiceWait { route: Route(7002), dispatch: dispatch(), reply: 79045, token: 54 };
    let HostedPumpRestore::NestedAcknowledgedWait(saved) =
        classify_nested_ack(wait, nested_pending()) else {
            panic!("the pre-ACK wait lost its receive owner before the physical Receive");
        };
    assert!(saved.retryable, "the exact parked token must wait for ACK and the next Call");
    assert_eq!(saved.wait, wait);
    assert_eq!(saved.entered.channel.reply_cap, wait.reply);
    assert_eq!(saved.entered.parent, None);
    for stale in [
        ServiceWait { dispatch: Dispatch { epoch: 757, ..dispatch() }, ..wait },
        ServiceWait { reply: 79046, ..wait },
        ServiceWait { token: 53, ..wait },
        ServiceWait { route: Route(7003), ..wait },
    ] {
        match classify_nested_ack(stale, nested_pending()) {
            HostedPumpRestore::ChildWorkPending(saved) => assert!(!saved.retryable),
            HostedPumpRestore::NestedAcknowledgedWait(saved) => assert!(!saved.retryable),
            _ => panic!("a stale pre-ACK owner cannot resume or replay CONNECT"),
        }
    }
}
#[test]
fn stale_nested_wait_or_missing_capability_remains_fenced() {
    let exact = ServiceWait { route: Route(7002), dispatch: dispatch(), reply: 79045, token: 55 };
    let mut no_cap = nested_pending();
    no_cap.channel.caps.nested_acknowledged_wait_yield = false;
    for (wait, pending) in [
        (ServiceWait { dispatch: Dispatch { epoch: 757, ..dispatch() }, ..exact }, nested_pending()),
        (ServiceWait { reply: 79046, ..exact }, nested_pending()),
        (ServiceWait { token: 56, ..exact }, nested_pending()),
        (exact, no_cap),
    ] {
        match classify_nested_ack(wait, pending) {
            HostedPumpRestore::ChildWorkPending(saved) => assert!(!saved.retryable),
            HostedPumpRestore::NestedAcknowledgedWait(saved) => assert!(!saved.retryable),
            _ => panic!("stale or unauthorized nested wait cannot enter a receive"),
        }
    }
}
"#;

/// A pump entered under another running lane cannot leave a wait at root while it holds that
/// lane parked. Once it has restored the lane it can, and must: otherwise its next parked wait
/// blocks root in a physical Receive (#494, KVM 51580603848).
#[test]
fn restoring_the_outer_parent_returns_the_root_yield() {
    let restore = SCHEDULER
        .split_once("unsafe fn restore_outer_parent(")
        .expect("outer parent restore")
        .1
        .split_once("\n}\n")
        .expect("end of the outer parent restore")
        .0
        .replace("    use crate::spawn_hosts::shared_ingress::owner::runtime;\n", "");
    let support = SUPPORT.replace("mod runtime {", RESTORE_RUNTIME);
    let policy = include_str!("../../nt-component-suspension/src/parked_dispatch.rs");
    let fixture = format!(
        "{support}\n{RESTORE_SUPPORT}\nmod nt_component_suspension {{\n{policy}\n}}\n\
         unsafe fn restore_outer_parent({restore}\n}}\n\
         fn restore(mut pending: PendingChildWorkRestore) -> HostedPumpRestore {{\n    \
         let _ = unsafe {{ restore_outer_parent(&mut pending) }};\n    \
         HostedPumpRestore::ChildWorkPending(pending)\n}}\n{RESTORE_CASES}"
    );
    let directory = FixtureDirectory(std::env::temp_dir().join(format!(
        "nt-outer-parent-root-yield-{}", std::process::id(),
    )));
    std::fs::create_dir(&directory.0).unwrap();
    let input = directory.0.join("fixture.rs");
    let binary = directory.0.join("fixture-tests");
    std::fs::write(&input, fixture).unwrap();
    let compiled = Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .args(["--edition=2021", "--test", "-Awarnings"])
        .arg(&input).arg("-o").arg(&binary).output().unwrap();
    assert!(compiled.status.success(), "outer restore fixture compile:\n{}",
        String::from_utf8_lossy(&compiled.stderr));
    let run = Command::new(&binary).args(["--test-threads=1", "restore_case"]).output().unwrap();
    assert!(run.status.success(), "outer restore regression:\n{}{}",
        String::from_utf8_lossy(&run.stdout), String::from_utf8_lossy(&run.stderr));
}

const RESTORE_RUNTIME: &str = r#"mod runtime {
    pub mod nested {
        use super::super::*;
        /// Parent 13 refuses its restore and stays retained.
        pub fn restore_or_retain(parent: &mut Option<Parent>) -> Result<(), ()> {
            if *parent == Some(Parent(13)) { return Err(()); }
            parent.take().map(|_| ()).ok_or(())
        }
        pub unsafe fn pending_ticket(_: u64) -> bool { true }
    }
"#;

const RESTORE_SUPPORT: &str = r#"
thread_local! { static CONTINUING: std::cell::Cell<bool> = const { std::cell::Cell::new(false) }; }
mod service_continuation {
    pub fn continuing_service() -> bool { super::CONTINUING.with(|value| value.get()) }
}
"#;

const RESTORE_CASES: &str = r#"
fn under_parent(ticket: u64, retained: bool) -> PendingChildWorkRestore {
    let dispatch = Dispatch { route: Route(7002), epoch: 755 };
    PendingChildWorkRestore {
        mode: PendingReceiveMode::ChildWork,
        result: PumpResult { service_wait_yield: None, nested_acknowledged_wait_yield: false,
            nested_child_work: None, nested_restore_yield: None, nested_restore_quarantined: None,
            scheduler_yielded: false, completed: false, reply_cap: 79045,
            service_deferred: false },
        channel: Channel { caps: Caps { parked_dispatch_yield: false,
                nested_acknowledged_wait_yield: retained, kind: ReqKind::Irp,
                entry_file_wait: None },
            reply_cap: 79045, ingress_route: Some(Route(7002)), pml4: 0x1234 },
        dispatch, caller: None, inner_ticket: None, inner_restored: true, inner_receipt: None,
        parent: Some(Parent(ticket)), outer_restored: false, retryable: true,
    }
}
fn restored(ticket: u64, retained: bool) -> PendingChildWorkRestore {
    let HostedPumpRestore::ChildWorkPending(pending) = restore(under_parent(ticket, retained))
        else { panic!("the restore step keeps its owner") };
    pending
}
#[test]
fn restore_case_returns_the_yield() {
    let pending = restored(9, true);
    assert!(pending.outer_restored && pending.parent.is_none());
    assert!(pending.channel.caps.parked_dispatch_yield);
}
#[test]
fn restore_case_refused_parent_keeps_it_withheld() {
    let pending = restored(13, true);
    assert!(!pending.outer_restored && pending.parent == Some(Parent(13)));
    assert!(!pending.channel.caps.parked_dispatch_yield);
}
#[test]
fn restore_case_never_grants_a_missing_capability() {
    assert!(!restored(9, false).channel.caps.parked_dispatch_yield);
}
#[test]
fn restore_case_continuing_service_keeps_the_pump() {
    CONTINUING.with(|value| value.set(true));
    assert!(!restored(9, true).channel.caps.parked_dispatch_yield);
}
"#;
