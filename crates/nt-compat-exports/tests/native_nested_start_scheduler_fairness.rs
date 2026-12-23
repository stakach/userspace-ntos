//! Execute the native scheduler receive iteration and its caller's loop for the nested
//! disk.sys START_DEVICE receive seen in KVM 46596516567. Repeated DPC/block demand must
//! give the exact retained START owner a turn before this receive exhausts its budget.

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
fn nested_start_repeated_yields_return_to_the_exact_owner() {
    let enum_start = SCHEDULER
        .find("enum SchedulerReceiveIteration {")
        .expect("native scheduler iteration result");
    let helper_start = SCHEDULER
        .find("unsafe fn drive_scheduler_receive_once(")
        .expect("native one-receive operation");
    let drive_start = SCHEDULER
        .find("unsafe fn drive_entered_pump(")
        .expect("native entered pump");
    let native_enum = SCHEDULER[enum_start..helper_start]
        .split_once("/// Service one yielded scheduler checkpoint")
        .expect("iteration boundary")
        .0;
    let native_helper = &SCHEDULER[helper_start..drive_start];
    syn::parse_str::<syn::ItemEnum>(native_enum).expect("complete native iteration result");
    // The receive operation and the member's owed-service retention it returns.
    syn::parse_str::<syn::File>(native_helper).expect("complete native receive operation");

    let loop_start = SCHEDULER[drive_start..]
        .find("    while entered.result.scheduler_yielded {")
        .expect("native scheduler loop") + drive_start;
    let loop_end = SCHEDULER[loop_start..]
        .find("\n    let EnteredPump {")
        .expect("native scheduler loop end") + loop_start;
    let native_loop = &SCHEDULER[loop_start..loop_end];
    syn::parse_str::<syn::ExprWhile>(native_loop.trim())
        .expect("complete native scheduler loop");

    // The production retained-yield owed-service field and the predicate root's settlement
    // gates a retry turn on (#382 C'): a root-retained yield must never await root.
    let struct_at = SCHEDULER.find("pub(super) struct PendingSchedulerYield {").expect("retained yield");
    let field_at = SCHEDULER[struct_at..].find("    service_epoch: ").expect("owed-service field")
        + struct_at + "    service_epoch: ".len();
    let field_end = SCHEDULER[field_at..].find(",\n").expect("field end") + field_at;
    let service_epoch = &SCHEDULER[field_at..field_end];
    let impl_at = SCHEDULER.find("impl PendingSchedulerYield {").expect("retained yield impl");
    let awaits_at = SCHEDULER[impl_at..].find("    pub(crate) fn awaits_root_service(&self) -> bool {")
        .expect("retained yield predicate") + impl_at;
    let awaits_end = SCHEDULER[awaits_at..].find("\n    }\n").expect("predicate end") + awaits_at + 7;
    let awaits = &SCHEDULER[awaits_at..awaits_end];
    let retry_at = SCHEDULER[impl_at..].find("    pub(super) const fn retryable(&self) -> bool {")
        .expect("retained yield retry gate") + impl_at;
    let retry_end = SCHEDULER[retry_at..].find("\n    }\n").expect("retry gate end") + retry_at + 7;
    let retryable = SCHEDULER[retry_at..retry_end]
        .replace("pub(super) const fn retryable", "pub(crate) const fn retryable");
    let fixture = format!(
        "{SUPPORT}\nimpl PendingSchedulerYield {{\n{awaits}\n{retryable}\n}}\n{native_enum}\n{native_helper}\n{RUNNER}")
        .replace("/* NATIVE_SERVICE_EPOCH */", service_epoch)
        .replace("/* NATIVE_SCHEDULER_LOOP */", native_loop);
    let directory = FixtureDirectory(std::env::temp_dir().join(format!(
        "nt-nested-start-scheduler-red-{}-{}",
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
        "native scheduler fixture must compile before behavioral RED:\n{}",
        String::from_utf8_lossy(&compiled.stderr),
    );
    let run = Command::new(&binary).arg("--test-threads=1").output().unwrap();
    assert!(
        run.status.success(),
        "nested START scheduler ownership behavioral RED:\n{}{}",
        String::from_utf8_lossy(&run.stdout),
        String::from_utf8_lossy(&run.stderr),
    );
}

const SUPPORT: &str = r#"
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

const SCSI_SRB_PUMP_OWNER_SLOTS: usize = 1;
const START_ROUTE: Route = Route(1_152_921_504_606_846_997);
const START_REPLY: u64 = 79_381;
const ADOPTED_REPLY: u64 = 79_382;
const OUTER_PARENT: Parent = Parent(79_324);
static REFUSE_SERVICE: AtomicBool = AtomicBool::new(false);
static CORRUPT_ADOPTED_REPLY: AtomicBool = AtomicBool::new(false);
static CURRENT_REPLY: AtomicU64 = AtomicU64::new(START_REPLY);
static RECEIVES: AtomicUsize = AtomicUsize::new(0);
static HANDOFFS: AtomicUsize = AtomicUsize::new(0);
static UNCERTAIN: AtomicBool = AtomicBool::new(false);
static MEMBER: AtomicBool = AtomicBool::new(false);
static SERVICES: AtomicUsize = AtomicUsize::new(0);
static LANE_RUNNING: AtomicBool = AtomicBool::new(false);
static PARK_ATTEMPTS: AtomicUsize = AtomicUsize::new(0);
static PARK_RETAINED: AtomicBool = AtomicBool::new(false);
static PARK_REFUSED_NO_EFFECT: AtomicBool = AtomicBool::new(false);
const SERVICE_EPOCH: u64 = 41;
fn scheduler_service_epoch() -> u64 { SERVICE_EPOCH }
mod executor {
    pub fn on_turn_member() -> bool { super::MEMBER.load(super::Ordering::SeqCst) }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Route(u64);
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Parent(u64);
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Dispatch { route: Route, epoch: u64 }
mod nt_component_suspension { pub(super) type LaneDispatchIdentity = super::Dispatch; }
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Ticket(u64);
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum SchedulerYieldStep { Service, Restore(Ticket), Receive, Quarantined(Ticket) }
impl SchedulerYieldStep {
    fn may_receive(self) -> bool { self == Self::Receive }
    const fn retryable(&self) -> bool { matches!(self, Self::Service | Self::Restore(_)) }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ReceiveResume { SchedulerService }
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum SchedulerYieldOrigin { ServiceRefused, PostReceive, NestedRestore, PhysicalParkRetained }
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum StartupKind { Source, Class }
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct PumpChannel {
    shared_va: u64, tcb: u64, ingress_route: Option<Route>,
    reply_cap: u64, child_work_capable: bool,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct PumpResult { scheduler_yielded: bool, reply_cap: u64, nested_restore_yield: Option<Ticket> }
struct EnteredPump {
    channel: PumpChannel,
    route: Option<Route>,
    caller: Option<()>,
    parent: Option<Parent>,
    result: PumpResult,
    step: SchedulerYieldStep,
    resume: ReceiveResume,
    ordinals: (Option<u64>, Option<u64>),
}
struct PendingSchedulerYield {
    entered: EnteredPump, dispatch: Option<Dispatch>, origin: SchedulerYieldOrigin,
    waiting_for_projection: bool, waiting_for_page: bool,
    service_epoch: /* NATIVE_SERVICE_EPOCH */,
}
enum HostedPumpRestore { SchedulerYieldRetained(PendingSchedulerYield), Uncertain(EnteredPump) }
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
impl ComponentSchedulerScope {
    fn service_irq_yield(&self, _bank: u64) -> Result<scsi_srb_pump_owner::SchedulerServiceSample, ()> {
        SERVICES.fetch_add(1, Ordering::SeqCst);
        if REFUSE_SERVICE.load(Ordering::SeqCst) { Err(()) }
        else { Ok(scsi_srb_pump_owner::SchedulerServiceSample) }
    }
}
fn scheduler_yield_step(service: Result<scsi_srb_pump_owner::SchedulerServiceSample, ()>)
    -> SchedulerYieldStep
{
    if service.is_ok() { SchedulerYieldStep::Receive } else { SchedulerYieldStep::Service }
}
fn handoff_exact_component_once(tcb: u64) -> bool {
    assert_eq!(tcb, 216_198, "disk.sys instance 15 physical TCB");
    HANDOFFS.fetch_add(1, Ordering::SeqCst);
    true
}
fn disk_census_ticks() -> u64 { 0 }
fn trace_worker_startup_pump(_: StartupKind, _: Option<u64>, _: u64, _: Option<&PumpResult>) {}
mod scsi_srb_pump_owner {
    #[derive(Clone, Copy)]
    pub struct SchedulerServiceSample;
    pub enum ScsiSrbPumpStage { SchedulerService, ReceiveContinuation }
    pub struct ScsiSrbPumpTimeline<'a, const N: usize>(std::marker::PhantomData<&'a [(); N]>);
    impl<const N: usize> ScsiSrbPumpTimeline<'_, N> {
        pub fn transition(&mut self, _: ScsiSrbPumpStage, _: u64) {}
    }
    pub struct ScsiSrbPumpOwnerClaim<'a, const N: usize>(std::marker::PhantomData<&'a [(); N]>);
    impl<const N: usize> ScsiSrbPumpOwnerClaim<'_, N> {
        pub fn record_scheduler_service(&self, _: SchedulerServiceSample) {}
    }
}
mod refusal {
    use super::*;
    pub enum Invariant { YieldedCanonicalReply, YieldedReceiveContinuation }
    pub fn retain_uncertain(_: Invariant, _: &PumpChannel, _: &mut PumpResult, _: bool) {
        UNCERTAIN.store(true, Ordering::SeqCst);
    }
}
mod spawn_hosts {
    use super::*;
    pub mod shared_ingress { pub mod owner { pub mod runtime {
        use super::super::super::super::*;
        pub fn channel_route(channel: &PumpChannel) -> Result<Option<Route>, ()> { Ok(channel.ingress_route) }
        pub fn dispatch(route: Route) -> Result<Dispatch, ()> {
            (route == START_ROUTE).then_some(Dispatch { route, epoch: 1_888 }).ok_or(())
        }
        pub fn current_reply(route: Route) -> Result<u64, ()> {
            (route == START_ROUTE).then(|| CURRENT_REPLY.load(Ordering::SeqCst)).ok_or(())
        }
        pub mod nested {
            use super::super::super::super::super::*;
            pub struct ParkedParent(u64);
            impl ParkedParent {
                pub fn into_ticket(self) -> Ticket { Ticket(self.0) }
                pub fn into_scheduler_service_ticket(self) -> Result<Ticket, Ticket> {
                    Ok(self.into_ticket())
                }
            }
            pub enum ServiceParkOutcome {
                NoRunningLane, Parked(ParkedParent), RefusedNoEffect(()), Retained(()),
            }
            /// A retained park may already own the physical lane, unlike a no-effect refusal.
            pub fn park_current_service() -> ServiceParkOutcome {
                PARK_ATTEMPTS.fetch_add(1, Ordering::SeqCst);
                if PARK_RETAINED.swap(false, Ordering::SeqCst) {
                    LANE_RUNNING.store(false, Ordering::SeqCst);
                    return ServiceParkOutcome::Retained(());
                }
                if PARK_REFUSED_NO_EFFECT.load(Ordering::SeqCst) {
                    return ServiceParkOutcome::RefusedNoEffect(());
                }
                match LANE_RUNNING.swap(false, Ordering::SeqCst) {
                    true => ServiceParkOutcome::Parked(ParkedParent(79_400)),
                    false => ServiceParkOutcome::NoRunningLane,
                }
            }
        }
    } } }
    pub fn component_pump_continue_receive_after_scheduler_service(
        channel: &PumpChannel, previous: &PumpResult,
    ) -> Result<PumpResult, ()> {
        let current = CURRENT_REPLY.load(Ordering::SeqCst);
        assert_eq!(channel.reply_cap, current);
        assert_eq!(previous.reply_cap, current);
        let n = RECEIVES.fetch_add(1, Ordering::SeqCst) + 1;
        if n >= 4 { return Err(()); }
        // The captured receive reported reason=3 with alternating queued DPC (bit 2)
        // and mounted block nested-ready (bit 3) demand. The port keeps renewing it.
        let demand = if n % 2 == 1 { 4 } else { 8 };
        if n == 1 {
            CURRENT_REPLY.store(
                ADOPTED_REPLY + u64::from(CORRUPT_ADOPTED_REPLY.load(Ordering::SeqCst)),
                Ordering::SeqCst,
            );
            return Ok(PumpResult { scheduler_yielded: demand != 0,
                reply_cap: ADOPTED_REPLY, nested_restore_yield: None });
        }
        Ok(PumpResult { scheduler_yielded: demand != 0, ..*previous })
    }
}
"#;

const RUNNER: &str = r#"
unsafe fn drive(mut entered: EnteredPump) -> HostedPumpRestore {
    let scope = &ComponentSchedulerScope;
    let mut timeline: Option<scsi_srb_pump_owner::ScsiSrbPumpTimeline<'_, SCSI_SRB_PUMP_OWNER_SLOTS>> = None;
    let observed_owner: Option<&scsi_srb_pump_owner::ScsiSrbPumpOwnerClaim<'_, SCSI_SRB_PUMP_OWNER_SLOTS>> = None;
    let mut root_page: Option<&mut win32k_glue::RootMaintenanceReceivePage> = None;
    /* NATIVE_SCHEDULER_LOOP */
    HostedPumpRestore::Uncertain(entered)
}

unsafe fn nested_start(child_work_capable: bool) -> HostedPumpRestore {
    drive(EnteredPump {
        channel: PumpChannel {
            shared_va: 0x1000, tcb: 216_198, ingress_route: Some(START_ROUTE),
            reply_cap: START_REPLY,
            child_work_capable,
        },
        route: Some(START_ROUTE), caller: None, parent: Some(OUTER_PARENT),
        result: PumpResult { scheduler_yielded: true, reply_cap: START_REPLY, nested_restore_yield: None },
        step: SchedulerYieldStep::Service, resume: ReceiveResume::SchedulerService,
        ordinals: (None, None),
    })
}

fn assert_exact_retained(
    result: HostedPumpRestore, expected_reply: u64, expected_origin: SchedulerYieldOrigin,
) -> PendingSchedulerYield {
    let HostedPumpRestore::SchedulerYieldRetained(pending) = result else {
        panic!("repeated scheduler yields reached a refused fourth receive before the typed START owner got a turn");
    };
    assert_eq!(pending.entered.route, Some(START_ROUTE));
    assert_eq!(pending.entered.channel.reply_cap, expected_reply);
    assert_eq!(pending.entered.result.reply_cap, expected_reply);
    assert!(pending.entered.result.scheduler_yielded);
    assert_eq!(pending.entered.step, SchedulerYieldStep::Service);
    assert_eq!(pending.entered.channel.tcb, 216_198);
    assert!(pending.entered.channel.child_work_capable);
    assert_eq!(pending.entered.parent, Some(OUTER_PARENT));
    assert_eq!(pending.dispatch, Some(Dispatch { route: START_ROUTE, epoch: 1_888 }));
    assert_eq!(pending.origin, expected_origin);
    // Root ran (or was refused) the service itself: no member owes root one for this yield.
    // KVM 48287752356: a post-receive yield retained on root with its lane still running
    // was treated as awaiting root's service, so no member turn drove that lane.
    assert!(!pending.awaits_root_service(), "a root-retained yield never awaits root's service");
    assert!(!UNCERTAIN.load(Ordering::SeqCst), "an exact owner turn must not fence the live START");
    pending
}

fn reset() {
    MEMBER.store(false, Ordering::SeqCst);
    SERVICES.store(0, Ordering::SeqCst);
    LANE_RUNNING.store(false, Ordering::SeqCst);
    PARK_ATTEMPTS.store(0, Ordering::SeqCst);
    PARK_RETAINED.store(false, Ordering::SeqCst);
    PARK_REFUSED_NO_EFFECT.store(false, Ordering::SeqCst);
    RECEIVES.store(0, Ordering::SeqCst);
    HANDOFFS.store(0, Ordering::SeqCst);
    UNCERTAIN.store(false, Ordering::SeqCst);
    CORRUPT_ADOPTED_REPLY.store(false, Ordering::SeqCst);
    CURRENT_REPLY.store(START_REPLY, Ordering::SeqCst);
}

#[test]
fn service_refusal_keeps_the_exact_start_and_parent_without_receiving() {
    reset();
    REFUSE_SERVICE.store(true, Ordering::SeqCst);
    assert_exact_retained(
        unsafe { nested_start(true) }, START_REPLY, SchedulerYieldOrigin::ServiceRefused,
    );
    assert_eq!(RECEIVES.load(Ordering::SeqCst), 0);
    assert_eq!(HANDOFFS.load(Ordering::SeqCst), 0);
}

#[test]
fn a_member_owes_roots_service_and_parks_its_running_lane() {
    // #382 C': a driver-turn member never runs root's timer, IRQ or DPC service. It parks
    // the running lane for root and retains the yield under the current service epoch.
    reset();
    MEMBER.store(true, Ordering::SeqCst);
    LANE_RUNNING.store(true, Ordering::SeqCst);
    let HostedPumpRestore::SchedulerYieldRetained(pending) = (unsafe { nested_start(true) })
    else { panic!("a member's owed service must retain its exact yield") };
    assert_eq!(SERVICES.load(Ordering::SeqCst), 0, "the member ran root's service");
    assert_eq!(RECEIVES.load(Ordering::SeqCst), 0);
    assert_eq!(HANDOFFS.load(Ordering::SeqCst), 0);
    assert!(!LANE_RUNNING.load(Ordering::SeqCst), "the member left the lane running");
    assert_eq!(pending.entered.step, SchedulerYieldStep::Restore(Ticket(79_400)));
    assert_eq!(pending.entered.parent, Some(OUTER_PARENT));
    assert_eq!(pending.entered.channel.reply_cap, START_REPLY);
    assert_eq!(pending.origin, SchedulerYieldOrigin::ServiceRefused);
    assert!(pending.awaits_root_service(), "the member owes root this service");
    assert_eq!(pending.dispatch, Some(Dispatch { route: START_ROUTE, epoch: 1_888 }));
    // With no lane running nothing is parked: only the service is owed.
    reset();
    MEMBER.store(true, Ordering::SeqCst);
    let HostedPumpRestore::SchedulerYieldRetained(pending) = (unsafe { nested_start(true) })
    else { panic!("a member's owed service must retain its exact yield") };
    assert_eq!(pending.entered.step, SchedulerYieldStep::Service);
    assert_eq!(SERVICES.load(Ordering::SeqCst), 0);
    assert_eq!(RECEIVES.load(Ordering::SeqCst), 0);
    assert!(!UNCERTAIN.load(Ordering::SeqCst));
}

#[test]
fn a_retained_member_park_keeps_the_exact_pump_reply_and_parent_without_replay() {
    reset();
    MEMBER.store(true, Ordering::SeqCst);
    LANE_RUNNING.store(true, Ordering::SeqCst);
    PARK_RETAINED.store(true, Ordering::SeqCst);
    let HostedPumpRestore::SchedulerYieldRetained(pending) = (unsafe { nested_start(true) })
    else { panic!("a physically retained park lost its exact pump") };
    assert_eq!(pending.entered.route, Some(START_ROUTE));
    assert_eq!(pending.entered.channel.tcb, 216_198);
    assert_eq!(pending.entered.channel.reply_cap, START_REPLY);
    assert_eq!(pending.entered.result.reply_cap, START_REPLY);
    assert_eq!(pending.entered.parent, Some(OUTER_PARENT));
    assert_eq!(pending.entered.step, SchedulerYieldStep::Service);
    assert_eq!(pending.origin, SchedulerYieldOrigin::PhysicalParkRetained);
    assert_eq!(pending.service_epoch, None);
    assert!(!pending.retryable(), "an uncertain park has no safe replay ticket");
    assert!(!pending.awaits_root_service(), "root service cannot authorize a receive");
    assert_eq!(PARK_ATTEMPTS.load(Ordering::SeqCst), 1);
    assert_eq!(SERVICES.load(Ordering::SeqCst), 0);
    assert_eq!(RECEIVES.load(Ordering::SeqCst), 0);
    assert_eq!(HANDOFFS.load(Ordering::SeqCst), 0);

    // The same typed boundary must preserve the distinct no-effect retry authority.
    reset();
    MEMBER.store(true, Ordering::SeqCst);
    LANE_RUNNING.store(true, Ordering::SeqCst);
    PARK_REFUSED_NO_EFFECT.store(true, Ordering::SeqCst);
    let HostedPumpRestore::SchedulerYieldRetained(refused) = (unsafe { nested_start(true) })
    else { panic!("a no-effect refusal lost its exact pump") };
    assert_eq!(refused.entered.parent, Some(OUTER_PARENT));
    assert_eq!(refused.entered.channel.reply_cap, START_REPLY);
    assert_eq!(refused.origin, SchedulerYieldOrigin::ServiceRefused);
    assert!(refused.retryable());
    assert!(refused.awaits_root_service());
    assert!(LANE_RUNNING.load(Ordering::SeqCst));
    assert_eq!(RECEIVES.load(Ordering::SeqCst), 0);
}

#[test]
fn renewed_dpc_and_block_demand_gives_the_start_owner_a_fair_turn() {
    reset();
    REFUSE_SERVICE.store(false, Ordering::SeqCst);
    let first = assert_exact_retained(
        unsafe { nested_start(true) }, ADOPTED_REPLY, SchedulerYieldOrigin::PostReceive,
    );
    assert_eq!(RECEIVES.load(Ordering::SeqCst), 1);
    assert_eq!(HANDOFFS.load(Ordering::SeqCst), 1);
    assert_exact_retained(
        unsafe { drive(first.entered) }, ADOPTED_REPLY, SchedulerYieldOrigin::PostReceive,
    );
    assert_eq!(RECEIVES.load(Ordering::SeqCst), 2);
    assert_eq!(HANDOFFS.load(Ordering::SeqCst), 2);
}

#[test]
fn unowned_receive_keeps_its_existing_settlement_path() {
    reset();
    REFUSE_SERVICE.store(false, Ordering::SeqCst);
    assert!(matches!(unsafe { nested_start(false) }, HostedPumpRestore::Uncertain(_)));
    assert_eq!(RECEIVES.load(Ordering::SeqCst), 4);
    assert!(UNCERTAIN.load(Ordering::SeqCst));
}

#[test]
fn changed_physical_reply_never_becomes_a_retained_start_authority() {
    reset();
    REFUSE_SERVICE.store(false, Ordering::SeqCst);
    CORRUPT_ADOPTED_REPLY.store(true, Ordering::SeqCst);
    let HostedPumpRestore::Uncertain(entered) = (unsafe { nested_start(true) }) else {
        panic!("a changed physical Reply must not authorize the typed START continuation");
    };
    assert_eq!(entered.parent, Some(OUTER_PARENT));
    assert_eq!(entered.channel.reply_cap, START_REPLY);
    assert_eq!(RECEIVES.load(Ordering::SeqCst), 1);
    assert!(UNCERTAIN.load(Ordering::SeqCst));
}

fn root_scheduler_receive() -> EnteredPump {
    EnteredPump {
        channel: PumpChannel {
            shared_va: 0x1000, tcb: 216_198, ingress_route: Some(START_ROUTE),
            reply_cap: START_REPLY, child_work_capable: false,
        },
        route: Some(START_ROUTE), caller: None, parent: None,
        result: PumpResult { scheduler_yielded: true, reply_cap: START_REPLY, nested_restore_yield: None },
        step: SchedulerYieldStep::Service, resume: ReceiveResume::SchedulerService,
        ordinals: (None, None),
    }
}

#[test]
fn root_page_scheduler_receive_retains_the_new_reply_if_next_service_refuses() {
    reset();
    REFUSE_SERVICE.store(false, Ordering::SeqCst);
    let mut entered = root_scheduler_receive();
    let mut page = win32k_glue::RootMaintenanceReceivePage;
    let scope = ComponentSchedulerScope;
    assert!(matches!(unsafe { drive_scheduler_receive_once(&scope, &mut entered,
        None, None, Some(&mut page)) }, SchedulerReceiveIteration::Continue));
    REFUSE_SERVICE.store(true, Ordering::SeqCst);
    let SchedulerReceiveIteration::Retained(pending) = (unsafe {
        drive_scheduler_receive_once(&scope, &mut entered, None, None, Some(&mut page))
    }) else { panic!("the refused second service must keep the entered receive") };
    assert_eq!(pending.entered.channel.reply_cap, ADOPTED_REPLY);
    assert_eq!(pending.entered.result.reply_cap, ADOPTED_REPLY);
    assert_eq!(pending.origin, SchedulerYieldOrigin::PostReceive,
        "the root-owned exact previous receive must authorize its own running-lane retry");
    assert_eq!(RECEIVES.load(Ordering::SeqCst), 1);
    assert!(!UNCERTAIN.load(Ordering::SeqCst));
}

#[test]
fn root_page_scheduler_receive_fences_an_unattributed_adopted_reply() {
    reset();
    REFUSE_SERVICE.store(false, Ordering::SeqCst);
    CORRUPT_ADOPTED_REPLY.store(true, Ordering::SeqCst);
    let mut entered = root_scheduler_receive();
    let mut page = win32k_glue::RootMaintenanceReceivePage;
    let SchedulerReceiveIteration::Retained(pending) = (unsafe {
        drive_scheduler_receive_once(&ComponentSchedulerScope, &mut entered,
            None, None, Some(&mut page))
    }) else { panic!("a receipt with a foreign current Reply must remain retained") };
    assert_eq!(pending.origin, SchedulerYieldOrigin::PhysicalParkRetained);
    assert!(!pending.retryable());
    assert!(UNCERTAIN.load(Ordering::SeqCst));
    assert_eq!(RECEIVES.load(Ordering::SeqCst), 1);
}
"#;
