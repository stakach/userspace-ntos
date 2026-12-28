//! Execute the native retained scheduler resume against exact and foreign running lanes.
//! A fair return after a serviced receive leaves its own lane runnable; the root must be
//! able to service that lane's next yield without admitting another physical parent.

use std::process::Command;

const SCHEDULER: &str =
    include_str!("../../../components/ntos-executive/src/component_scheduler.rs");

struct FixtureDirectory(std::path::PathBuf);

impl Drop for FixtureDirectory {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn retained_scheduler_resume_distinguishes_its_own_running_lane() {
    let start = SCHEDULER
        .find("pub(super) unsafe fn resume_scheduler_yield(")
        .expect("native retained scheduler resume");
    let end = SCHEDULER[start..]
        .find("\n/// An ordinary File dispatch stopped")
        .expect("native retained scheduler resume end") + start;
    let native = &SCHEDULER[start..end];
    let rebase_start = SCHEDULER.find("unsafe fn rebase_root_receive_reply(")
        .expect("native root receive Reply rebase");
    let rebase_end = SCHEDULER[rebase_start..].find("\n/// A member's scheduler yield")
        .expect("root receive Reply boundary") + rebase_start;
    let rebase = &SCHEDULER[rebase_start..rebase_end];
    syn::parse_file(native).expect("complete native resume functions");

    // The production predicate a retained yield answers (#382 C').
    let impl_at = SCHEDULER.find("impl PendingSchedulerYield {").expect("retained yield impl");
    let awaits_at = SCHEDULER[impl_at..].find("    pub(crate) fn awaits_root_service(&self) -> bool {")
        .expect("retained yield predicate") + impl_at;
    let awaits_end = SCHEDULER[awaits_at..].find("\n    }\n").expect("predicate end") + awaits_at + 7;
    let awaits = &SCHEDULER[awaits_at..awaits_end];
    let fixture = format!(
        "{SUPPORT}\nimpl PendingSchedulerYield {{\n{awaits}\n}}\nmod native {{ use super::*; {rebase} {native} \n pub(super) unsafe fn resume_root(pending: PendingSchedulerYield) -> HostedPumpRestore {{ let mut page = win32k_glue::RootMaintenanceReceivePage; resume_scheduler_yield_with_page(pending, Some(&mut page)) }} }}\n{RUNNER}");
    let directory = FixtureDirectory(std::env::temp_dir().join(format!(
        "nt-running-lane-resume-red-{}-{}",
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
        "native resume fixture must compile before behavioral RED:\n{}",
        String::from_utf8_lossy(&compiled.stderr),
    );
    let run = Command::new(&binary).arg("--test-threads=1").output().unwrap();
    assert!(
        run.status.success(),
        "retained scheduler running-lane behavioral RED:\n{}{}",
        String::from_utf8_lossy(&run.stdout),
        String::from_utf8_lossy(&run.stderr),
    );
}

const SUPPORT: &str = r#"
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

const OWN_LANE: u64 = 20;
const FOREIGN_LANE: u64 = 21;
const REPLY: u64 = 79_377;
const PARENT: u64 = 79_359;
const ADOPTED_REPLY: u64 = 79_401;
static CURRENT_REPLY: AtomicU64 = AtomicU64::new(REPLY);
static NESTED_RECEIVE: AtomicBool = AtomicBool::new(false);
static NESTED_RESULT: AtomicU64 = AtomicU64::new(ADOPTED_REPLY);
static RUNNING: AtomicU64 = AtomicU64::new(0);
static RUNNING_TCB: AtomicU64 = AtomicU64::new(240_101);
static SERVICE_RECEIVES: AtomicUsize = AtomicUsize::new(0);
static ENTERED_OWING_SERVICE: AtomicBool = AtomicBool::new(false);
static UNCERTAIN: AtomicBool = AtomicBool::new(false);
static EXACT_PARENT_HELD: AtomicBool = AtomicBool::new(false);
static MEMBER: AtomicBool = AtomicBool::new(false);
static SERVICE_EPOCH: AtomicU64 = AtomicU64::new(7);
fn scheduler_service_epoch() -> u64 { SERVICE_EPOCH.load(Ordering::SeqCst) }
mod executor {
    pub fn on_turn_member() -> bool { super::MEMBER.load(super::Ordering::SeqCst) }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Route(u64);
const ROUTE: Route = Route(1_152_921_504_606_847_000);
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Dispatch { lane: u64, generation: u64 }
const DISPATCH: Dispatch = Dispatch { lane: OWN_LANE, generation: 90 };
impl Dispatch { fn lane(self) -> u64 { self.lane } }
mod nt_component_suspension { pub(super) type LaneDispatchIdentity = super::Dispatch; }
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct PhysicalSource { tcb: u64, pml4: u64 }
const SOURCE: PhysicalSource = PhysicalSource { tcb: 240_101, pml4: 0x1000 };
#[derive(Clone, Copy)]
struct LaneBinding { reply_object: u64 }
#[derive(Clone, Copy)]
struct RunningSnapshot {
    lane: u64,
    dispatch: Option<Dispatch>,
    route: Option<Route>,
    binding: Option<LaneBinding>,
    physical: Option<PhysicalSource>,
    quarantined: Option<bool>,
}
struct HoldSnapshot { running: Option<RunningSnapshot> }
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Channel { tcb: u64, pml4: u64, reply_cap: u64 }
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct PumpResult { scheduler_yielded: bool, reply_cap: u64, nested_restore_yield: Option<u64> }
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum SchedulerYieldStep { Service, Receive, Restore(Ticket), Quarantined(Ticket) }
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Ticket;
impl Ticket {
    fn identity(self) -> Self { self }
    fn route(self) -> Route { ROUTE }
    fn dispatch(self) -> Dispatch { DISPATCH }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ReceiveResume { SchedulerService, NestedRestore }
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum SchedulerYieldOrigin { ServiceRefused, PostReceive, NestedRestore, PhysicalParkRetained }
struct EnteredPump {
    channel: Channel,
    route: Option<Route>,
    caller: Option<u64>,
    parent: Option<u64>,
    result: PumpResult,
    step: SchedulerYieldStep,
    resume: ReceiveResume,
}
struct PendingSchedulerYield {
    entered: EnteredPump, dispatch: Option<Dispatch>, origin: SchedulerYieldOrigin,
    waiting_for_projection: bool, waiting_for_page: bool, service_epoch: Option<u64>,
}
enum HostedPumpRestore {
    SchedulerYieldRetained(PendingSchedulerYield),
    Restored(PumpResult),
    Unattributed(PumpResult),
}
mod win32k_glue {
    use super::PumpResult;
    pub struct RootMaintenanceReceivePage;
    pub enum RootMaintenancePageError { RefusedNoEffect, Uncertain }
    impl RootMaintenanceReceivePage {
        pub fn prepare_receive(&mut self) -> Result<(), RootMaintenancePageError> { Ok(()) }
        pub fn park_active(&mut self) -> Result<(), RootMaintenancePageError> { Ok(()) }
        pub fn after_receive(&mut self, _: &PumpResult) -> Result<(), RootMaintenancePageError> { Ok(()) }
    }
}
struct ComponentSchedulerScope;
impl ComponentSchedulerScope { fn enter() -> Self { Self } }
fn redrive_autonomous_restore_dependency(_: Ticket) -> bool { panic!("no autonomous chain in running-lane fixture") }
fn retry_scheduler_yield_restore(step: SchedulerYieldStep) -> SchedulerYieldStep { step }

mod spawn_hosts {
    use super::*;
    pub fn autonomous_continuation_parent_fenced(_: Ticket) -> bool { false }
    pub fn autonomous_continuation_parent_current(_: Ticket) -> bool { false }
    pub mod shared_ingress { pub mod owner { pub mod runtime {
        use super::super::super::super::*;
        pub fn channel_route(_: &Channel) -> Result<Option<Route>, ()> { Ok(Some(ROUTE)) }
        pub mod nested {
            use super::*;
            pub fn ticket_matches_channel(_: Ticket, _: Route, _: u64) -> bool { false }
            pub fn pending_ticket(_: Ticket) -> bool { false }
        }
        pub fn running_lane() -> Option<u64> {
            let lane = RUNNING.load(Ordering::SeqCst);
            (lane != 0).then_some(lane)
        }
        pub fn hold_snapshot() -> HoldSnapshot {
            HoldSnapshot { running: running_lane().map(|lane| RunningSnapshot {
                lane, dispatch: Some(DISPATCH), route: Some(ROUTE),
                binding: Some(LaneBinding { reply_object: CURRENT_REPLY.load(Ordering::SeqCst) }),
                physical: Some(PhysicalSource {
                    tcb: RUNNING_TCB.load(Ordering::SeqCst), pml4: SOURCE.pml4,
                }),
                quarantined: Some(false),
            }) }
        }
        pub fn dispatch(route: Route) -> Result<Dispatch, ()> {
            (route == ROUTE).then_some(DISPATCH).ok_or(())
        }
        pub fn physical_source(route: Route) -> Result<PhysicalSource, ()> {
            (route == ROUTE).then_some(SOURCE).ok_or(())
        }
        pub fn current_reply(route: Route) -> Result<u64, ()> {
            (route == ROUTE).then_some(CURRENT_REPLY.load(Ordering::SeqCst)).ok_or(())
        }
    } } }
    pub fn component_pump_continue_nested_restore_receive(
        channel: &Channel, previous: &PumpResult,
    ) -> Result<PumpResult, ()> {
        assert_eq!(channel.reply_cap, CURRENT_REPLY.load(Ordering::SeqCst));
        assert_eq!(previous.reply_cap, channel.reply_cap);
        assert!(previous.nested_restore_yield.is_some());
        assert!(NESTED_RECEIVE.swap(false, Ordering::SeqCst), "scheduler-service continuation must not replay a nested restore");
        CURRENT_REPLY.store(ADOPTED_REPLY, Ordering::SeqCst);
        Ok(PumpResult { scheduler_yielded: true, reply_cap: NESTED_RESULT.load(Ordering::SeqCst), nested_restore_yield: None })
    }
}
mod provider_registry_caller {
    use super::*;
    pub fn resolve_retained(_: Route, _: Dispatch, _: u64) -> Result<u64, ()> {
        panic!("this fixture has no provider registry caller")
    }
}
mod driver_launch {
    use super::*;
    pub mod driver_thread_projection {
        use super::*;
        pub fn enter(channel: &Channel, _: Option<u64>) -> Result<(), ()> {
            assert_eq!(channel.tcb, 240_101);
            assert_eq!(channel.reply_cap, REPLY);
            if EXACT_PARENT_HELD.load(Ordering::SeqCst) {
                return Err(());
            }
            Ok(())
        }
        pub fn exact_projection_blocked(route: Route, dispatch: Dispatch) -> bool {
            assert_eq!(route, ROUTE);
            assert_eq!(dispatch, DISPATCH);
            EXACT_PARENT_HELD.load(Ordering::SeqCst)
        }
    }
}
mod refusal {
    use super::*;
    pub enum Invariant { YieldedReceiveContinuation, YieldedCanonicalReply }
    pub fn retain_uncertain(_: Invariant, _: &Channel, _: &mut PumpResult, _: bool) {
        UNCERTAIN.store(true, Ordering::SeqCst);
    }
}
unsafe fn drive_entered_pump(
    _: &ComponentSchedulerScope, entered: EnteredPump, _: Option<()>, _: Option<()>,
    _: Option<&mut win32k_glue::RootMaintenanceReceivePage>,
) -> HostedPumpRestore {
    assert_eq!(entered.route, Some(ROUTE));
    assert_eq!(entered.channel.tcb, 240_101);
    assert_eq!(entered.channel.reply_cap, CURRENT_REPLY.load(Ordering::SeqCst),
        "the retained receive channel must follow the actual authenticated Reply");
    assert_eq!(entered.result.reply_cap, entered.channel.reply_cap);
    if entered.parent.is_none() {
        // Model the next no-effect service refusal: it keeps the entered channel and result.
        return HostedPumpRestore::SchedulerYieldRetained(PendingSchedulerYield {
            entered, dispatch: Some(DISPATCH), origin: SchedulerYieldOrigin::ServiceRefused,
            waiting_for_projection: false, waiting_for_page: false, service_epoch: None,
        });
    }
    assert_eq!(entered.parent, Some(PARENT));
    assert!(matches!(entered.step, SchedulerYieldStep::Service | SchedulerYieldStep::Receive));
    // A member enters with Service only for a root-retained yield; the receive operation's
    // member branch then leaves that service to root (see the fairness fixture).
    assert!(entered.result.scheduler_yielded);
    ENTERED_OWING_SERVICE.store(entered.step == SchedulerYieldStep::Service, Ordering::SeqCst);
    SERVICE_RECEIVES.fetch_add(1, Ordering::SeqCst);
    HostedPumpRestore::Restored(PumpResult {
        scheduler_yielded: false, reply_cap: REPLY, nested_restore_yield: None,
    })
}
"#;

const RUNNER: &str = r#"
fn pending(post_receive: bool) -> PendingSchedulerYield {
    PendingSchedulerYield {
        entered: EnteredPump {
            channel: Channel { tcb: 240_101, pml4: 0x1000, reply_cap: REPLY },
            route: Some(ROUTE), caller: None, parent: Some(PARENT),
            result: PumpResult {
                scheduler_yielded: true, reply_cap: REPLY, nested_restore_yield: None,
            },
            step: SchedulerYieldStep::Service,
            resume: ReceiveResume::SchedulerService,
        },
        dispatch: Some(DISPATCH),
        origin: if post_receive { SchedulerYieldOrigin::PostReceive }
            else { SchedulerYieldOrigin::ServiceRefused },
        waiting_for_projection: false,
        waiting_for_page: false,
        // Retained on root: no member owes root a service for it.
        service_epoch: None,
    }
}

/// A member's yield whose scheduler service it left to root (its lane parked, #382 C').
fn owed(mut pending: PendingSchedulerYield) -> PendingSchedulerYield {
    pending.service_epoch = Some(scheduler_service_epoch());
    pending
}

fn reset(lane: u64) {
    RUNNING.store(lane, Ordering::SeqCst);
    RUNNING_TCB.store(SOURCE.tcb, Ordering::SeqCst);
    SERVICE_RECEIVES.store(0, Ordering::SeqCst);
    ENTERED_OWING_SERVICE.store(false, Ordering::SeqCst);
    UNCERTAIN.store(false, Ordering::SeqCst);
    EXACT_PARENT_HELD.store(false, Ordering::SeqCst);
    MEMBER.store(false, Ordering::SeqCst);
    CURRENT_REPLY.store(REPLY, Ordering::SeqCst);
    NESTED_RECEIVE.store(false, Ordering::SeqCst);
    NESTED_RESULT.store(ADOPTED_REPLY, Ordering::SeqCst);
}

#[test]
fn a_root_retained_yield_on_its_running_lane_is_driven_by_the_next_member_turn() {
    // KVM 48287752356: root's inline queued-callback pump resumed its lane (resume-external)
    // and retained a post-receive yield while that lane still ran. Nothing owed root a
    // service, yet the yield was treated as awaiting it: no member turn drove the lane and
    // root's idle receive exited on the running lane. The retry must drive it now.
    reset(OWN_LANE);
    MEMBER.store(true, Ordering::SeqCst);
    let yielded = pending(true);
    assert!(!yielded.awaits_root_service(), "a root-retained yield owes root nothing");
    let result = unsafe { native::resume_scheduler_yield(yielded) };
    assert!(matches!(result, HostedPumpRestore::Restored(_)),
        "the running lane was left undriven by its own retry turn");
    assert_eq!(SERVICE_RECEIVES.load(Ordering::SeqCst), 1);
    // Root never ran this yield's service: the member's turn still owes it (and so parks the
    // lane for root), rather than receiving as though root had serviced it.
    assert!(ENTERED_OWING_SERVICE.load(Ordering::SeqCst), "the member skipped the owed service");
    assert!(!UNCERTAIN.load(Ordering::SeqCst));
}

#[test]
fn a_members_owed_service_waits_for_roots_service_epoch() {
    // #382 C': a member's owed scheduler service is root's. Until root's pass beside a parked provider
    // advances the epoch, the retry retains the exact yield without receiving; afterwards the
    // owed step completes as a receive without the member running the service.
    reset(0);
    MEMBER.store(true, Ordering::SeqCst);
    let HostedPumpRestore::SchedulerYieldRetained(retained) =
        (unsafe { native::resume_scheduler_yield(owed(pending(false))) }) else {
            panic!("no root service since the yield: the member must not receive")
        };
    assert_eq!(retained.entered.step, SchedulerYieldStep::Service);
    assert_eq!(retained.entered.parent, Some(PARENT));
    assert_eq!(SERVICE_RECEIVES.load(Ordering::SeqCst), 0);

    SERVICE_EPOCH.fetch_add(1, Ordering::SeqCst);
    let result = unsafe { native::resume_scheduler_yield(retained) };
    assert!(matches!(result, HostedPumpRestore::Restored(PumpResult {
        scheduler_yielded: false, reply_cap: REPLY, ..
    })), "root serviced: the owed step resumes as a new member turn's receive");
    assert_eq!(SERVICE_RECEIVES.load(Ordering::SeqCst), 1);
    assert!(!UNCERTAIN.load(Ordering::SeqCst));
}

#[test]
fn an_uncertain_physical_park_never_receives_even_after_a_root_epoch() {
    reset(OWN_LANE);
    MEMBER.store(true, Ordering::SeqCst);
    let mut retained = pending(false);
    retained.origin = SchedulerYieldOrigin::PhysicalParkRetained;
    for _ in 0..2 {
        let HostedPumpRestore::SchedulerYieldRetained(still_retained) =
            (unsafe { native::resume_scheduler_yield(retained) }) else {
                panic!("an uncertain physical park cannot enter Receive")
            };
        assert_eq!(still_retained.entered.route, Some(ROUTE));
        assert_eq!(still_retained.entered.channel.reply_cap, REPLY);
        assert_eq!(still_retained.entered.result.reply_cap, REPLY);
        assert_eq!(still_retained.entered.parent, Some(PARENT));
        assert_eq!(still_retained.origin, SchedulerYieldOrigin::PhysicalParkRetained);
        assert_eq!(SERVICE_RECEIVES.load(Ordering::SeqCst), 0);
        assert!(!UNCERTAIN.load(Ordering::SeqCst));
        SERVICE_EPOCH.fetch_add(1, Ordering::SeqCst);
        retained = still_retained;
    }
}

#[test]
fn post_receive_owner_services_its_own_running_lane_once() {
    reset(OWN_LANE);
    let result = unsafe { native::resume_scheduler_yield(pending(true)) };
    assert!(matches!(result, HostedPumpRestore::Restored(PumpResult {
        scheduler_yielded: false, reply_cap: REPLY, ..
    })), "the exact retained START owns this lane's next receive");
    assert_eq!(SERVICE_RECEIVES.load(Ordering::SeqCst), 1);
    assert!(!UNCERTAIN.load(Ordering::SeqCst));
}

#[test]
fn foreign_running_lane_cannot_resume_this_start() {
    reset(FOREIGN_LANE);
    let HostedPumpRestore::SchedulerYieldRetained(retained) =
        (unsafe { native::resume_scheduler_yield(pending(true)) }) else {
            panic!("foreign lane must not enter the retained START")
        };
    assert_eq!(retained.dispatch, Some(DISPATCH));
    assert_eq!(retained.entered.parent, Some(PARENT));
    assert_eq!(retained.entered.channel.reply_cap, REPLY);
    assert_eq!(SERVICE_RECEIVES.load(Ordering::SeqCst), 0);
    assert!(!UNCERTAIN.load(Ordering::SeqCst));
}

#[test]
fn old_park_refusal_does_not_acquire_a_second_parent() {
    reset(OWN_LANE);
    let HostedPumpRestore::SchedulerYieldRetained(retained) =
        (unsafe { native::resume_scheduler_yield(pending(false)) }) else {
            panic!("old park refusal is not a certified post-receive owner turn")
        };
    assert_eq!(retained.entered.parent, Some(PARENT));
    assert_eq!(SERVICE_RECEIVES.load(Ordering::SeqCst), 0);
    assert!(!UNCERTAIN.load(Ordering::SeqCst));
}

#[test]
fn changed_physical_executor_cannot_resume_the_retained_start() {
    reset(OWN_LANE);
    RUNNING_TCB.store(SOURCE.tcb + 1, Ordering::SeqCst);
    let HostedPumpRestore::SchedulerYieldRetained(retained) =
        (unsafe { native::resume_scheduler_yield(pending(true)) }) else {
            panic!("changed physical TCB must not enter the retained START")
        };
    assert_eq!(retained.entered.parent, Some(PARENT));
    assert_eq!(SERVICE_RECEIVES.load(Ordering::SeqCst), 0);
    assert!(!UNCERTAIN.load(Ordering::SeqCst));
}

#[test]
fn exact_parked_parent_defers_scheduler_receive_until_its_projection_is_restored() {
    reset(0);
    EXACT_PARENT_HELD.store(true, Ordering::SeqCst);
    let HostedPumpRestore::SchedulerYieldRetained(retained) =
        (unsafe { native::resume_scheduler_yield(pending(false)) }) else {
            panic!("the held physical parent must retain its receive continuation")
        };
    assert_eq!(retained.dispatch, Some(DISPATCH));
    assert_eq!(retained.entered.parent, Some(PARENT));
    assert!(retained.waiting_for_projection);
    assert_eq!(SERVICE_RECEIVES.load(Ordering::SeqCst), 0);
    assert!(!UNCERTAIN.load(Ordering::SeqCst));

    EXACT_PARENT_HELD.store(false, Ordering::SeqCst);
    let result = unsafe { native::resume_scheduler_yield(retained) };
    assert!(matches!(result, HostedPumpRestore::Restored(PumpResult {
        scheduler_yielded: false, reply_cap: REPLY, ..
    })), "only the restored exact projection may continue the receive");
    assert_eq!(SERVICE_RECEIVES.load(Ordering::SeqCst), 1);
    assert!(!UNCERTAIN.load(Ordering::SeqCst));
}

#[test]
fn already_serviced_receive_keeps_its_retry_authority_while_projection_is_held() {
    reset(0);
    EXACT_PARENT_HELD.store(true, Ordering::SeqCst);
    let mut continuation = pending(false);
    continuation.entered.step = SchedulerYieldStep::Receive;
    let HostedPumpRestore::SchedulerYieldRetained(retained) =
        (unsafe { native::resume_scheduler_yield(continuation) }) else {
            panic!("a serviced receive still waits for its exact physical parent")
        };
    assert_eq!(retained.entered.step, SchedulerYieldStep::Receive);
    assert!(retained.waiting_for_projection,
        "physical hold, not a fresh scheduler service, owns the next retry");
    assert!(!UNCERTAIN.load(Ordering::SeqCst));

    EXACT_PARENT_HELD.store(false, Ordering::SeqCst);
    assert!(matches!(unsafe { native::resume_scheduler_yield(retained) },
        HostedPumpRestore::Restored(_)));
    assert_eq!(SERVICE_RECEIVES.load(Ordering::SeqCst), 1);
}

#[test]
fn root_nested_receive_rebases_channel_before_a_new_retained_service() {
    reset(0);
    let mut continuation = pending(false);
    continuation.entered.parent = None;
    continuation.entered.resume = ReceiveResume::NestedRestore;
    continuation.origin = SchedulerYieldOrigin::NestedRestore;
    continuation.entered.step = SchedulerYieldStep::Receive;
    continuation.entered.result.scheduler_yielded = false;
    continuation.entered.result.nested_restore_yield = Some(1);
    NESTED_RECEIVE.store(true, Ordering::SeqCst);
    let HostedPumpRestore::SchedulerYieldRetained(retained) =
        (unsafe { native::resume_root(continuation) }) else {
            panic!("new scheduler yield must retain its physical receive after service refusal")
        };
    assert_eq!(retained.entered.channel.reply_cap, ADOPTED_REPLY);
    assert_eq!(retained.entered.result.reply_cap, ADOPTED_REPLY);
    assert_eq!(retained.dispatch, Some(DISPATCH));
    assert!(!UNCERTAIN.load(Ordering::SeqCst));
}

#[test]
fn root_nested_receive_refuses_a_result_that_disagrees_with_the_canonical_reply() {
    reset(0);
    let mut continuation = pending(false);
    continuation.entered.parent = None;
    continuation.entered.resume = ReceiveResume::NestedRestore;
    continuation.origin = SchedulerYieldOrigin::NestedRestore;
    continuation.entered.step = SchedulerYieldStep::Receive;
    continuation.entered.result.scheduler_yielded = false;
    continuation.entered.result.nested_restore_yield = Some(1);
    NESTED_RECEIVE.store(true, Ordering::SeqCst);
    NESTED_RESULT.store(ADOPTED_REPLY + 1, Ordering::SeqCst);
    let result = unsafe { native::resume_root(continuation) };
    assert!(matches!(result, HostedPumpRestore::Unattributed(_)));
    assert!(UNCERTAIN.load(Ordering::SeqCst));
    assert_eq!(SERVICE_RECEIVES.load(Ordering::SeqCst), 0);
}
"#;
