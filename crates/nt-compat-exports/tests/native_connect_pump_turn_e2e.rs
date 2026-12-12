//! #382 step 2c, end to end on the host: a recorded CONNECT pump step that yields once runs as a
//! root turn on a driver-turn member, from the service loop to the pump's physical receive.
//!
//! The production chain is compiled as it is: `settle_suspended_connect_pumps_inner` calls
//! `redrive_recorded_connect_pump_turn`, which runs `run_connect_pump_turn` on root. Root Calls
//! the member's production `worker_loop`, which runs `run_member_pump_turn`; the scripted port
//! row yields once at `receive_or_park`, whose production `park_receive` answers root with the
//! park. Root performs that receive itself (`receive_for_parked`) and resumes the member with the
//! arrival or an executive event's remainder. Root and the member are real threads joined only by
//! a Call/Reply transport stub, so a receive on the wrong executor is visible as such.
//!
//! The executor table, its proofs and the seL4 reply query are scripted. The arrival
//! classification and the turn mailbox are the production `nt-component-suspension` sources.

use std::process::Command;

const TURN: &str =
    include_str!("../../../components/ntos-executive/src/executor/native_pump_turn.rs");
const POOL: &str =
    include_str!("../../../components/ntos-executive/src/executor/native_driver_turn_pool.rs");
const TRANSPORT: &str =
    include_str!("../../../components/ntos-executive/src/executor/native_private_transport.rs");
const PUMP: &str = include_str!("../../../components/ntos-executive/src/component_shared_pump.rs");
const SPAWN: &str = include_str!("../../../components/ntos-executive/src/spawn_hosts.rs");
const SERVICE: &str = include_str!("../../../components/ntos-executive/src/service_sec_image.rs");
const BADGE: &str = include_str!("../../nt-component-suspension/src/badge.rs");
const PARKED: &str = include_str!("../../nt-component-suspension/src/parked_receive.rs");
const MAILBOX: &str = include_str!("../../nt-component-suspension/src/turn_mailbox.rs");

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
    source[start..end].replace("pub(super) ", "pub(crate) ")
}

/// A crate module without its unit tests.
fn module(source: &str) -> &str {
    source
        .find("#[cfg(test)]")
        .map_or(source, |at| &source[..at])
}

/// A member's protocol violation stops it; on the host that is a panic the transport reports.
fn host(source: &str) -> String {
    source.replace(
        "core::arch::asm!(\"ud2\", options(noreturn))",
        "panic!(\"ud2\")",
    )
}

#[test]
fn a_yielding_connect_step_runs_end_to_end_as_a_member_turn() {
    let suspension = format!(
        "pub mod badge {{\n{}\n}}\nmod parked_receive {{\n{}\n}}\npub use parked_receive::*;\n\
         mod turn_mailbox {{\n{}\n}}\npub use turn_mailbox::*;\n",
        module(BADGE),
        module(PARKED).replace("use crate::badge::", "use super::badge::"),
        module(MAILBOX),
    );
    let fixture = format!(
        "{SUPPORT}\npub mod nt_component_suspension {{\n{suspension}\n{SUSPENSION_STUBS}\n}}\n\
         pub mod executor {{\n{EXECUTOR}\n\
         pub mod private_transport {{\nuse crate::sel4_rt;\n{checked}\n{TRANSPORT_STUBS}\n}}\n\
         mod pump_turn {{\n{turn}\nuse crate::nt_component_suspension;\n{TURN_HOOKS}\n}}\n\
         pub(crate) use pump_turn::{{park_receive, ParkedReceive, ParkedReceiveOutcome, \
         PumpTurnError, PumpTurnSelector, member_release_epoch}};\n\
         pub(crate) use pump_turn::test_hooks;\n\
         pub mod driver_turn_pool {{\n{POOL_STUBS}\n{worker}\n}}\n}}\n\
         pub mod component_shared_pump {{\n\
         use crate::nt_component_suspension;\nuse crate::spawn_hosts::shared_ingress::owner::runtime;\n\
         use crate::nt_component_suspension::peer_registry::PeerRoute;\n\
         use crate::spawn_hosts::ReqKind;\n{pump}\n}}\n\
         pub mod spawn_receipts {{\nuse core::sync::atomic::{{AtomicU64, Ordering}};\n\
         use crate::spawn_hosts::ReqKind;\nuse crate::nt_component_suspension;\n{refused}\n}}\n\
         pub mod service_sec_image {{\n{SERVICE_STUBS}\n#[derive(Debug, PartialEq, Eq)]\n{settlement}\n\
         {redrive}\n{settle}\n}}\n{CASES}",
        checked = item(TRANSPORT, "pub(super) fn checked_reoffer("),
        turn = host(TURN),
        worker = host(&item(POOL, "pub(super) fn worker_loop(")),
        pump = item(PUMP, "unsafe fn receive_or_park(")
            .replacen("unsafe fn receive_or_park(", "pub(crate) unsafe fn receive_or_park(", 1),
        settlement = item(SERVICE, "enum ConnectPumpSettlement {")
            .replacen("enum ConnectPumpSettlement", "pub enum ConnectPumpSettlement", 1),
        redrive = item(SERVICE, "unsafe fn redrive_recorded_connect_pump_turn("),
        settle = item(SERVICE, "unsafe fn settle_suspended_connect_pumps_inner("),
        refused = item(SPAWN, "pub(crate) fn trace_member_idle_park_refused("),
    );
    let directory = std::env::temp_dir().join(format!(
        "nt-connect-pump-turn-e2e-{}-{}",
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
        .args(["--cfg", "feature=\"executor-processor-number-route\""])
        .arg(&input)
        .arg("-o")
        .arg(&binary)
        .output()
        .unwrap();
    assert!(
        compiled.status.success(),
        "CONNECT turn fixture compile:\n{}",
        String::from_utf8_lossy(&compiled.stderr)
    );
    let run = Command::new(&binary)
        .arg("--test-threads=1")
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&run.stdout);
    assert!(
        run.status.success(),
        "CONNECT turn regression:\n{}{}",
        stdout,
        String::from_utf8_lossy(&run.stderr)
    );
    assert!(
        stdout.contains("test result: ok. 15 passed"),
        "every case ran:\n{stdout}"
    );
}

const SUPPORT: &str = r##"
use std::cell::Cell;
use std::collections::VecDeque;
use std::sync::Mutex;

use crate::nt_component_suspension::ExecutiveEventSeen;
use crate::spawn_hosts::shared_ingress::owner::runtime::{Arrival, Error};

/// Everything the world observed, and what it is scripted to answer.
pub struct World {
    pub out: String,
    /// What root's physical receive returns, in order.
    pub arrivals: VecDeque<Result<Arrival, Error>>,
    /// The seL4 reply query's answers, in order; true once spent.
    pub exact_offers: VecDeque<bool>,
    /// The port row: true while its pump is suspended and recorded.
    pub suspended: bool,
    /// Which executor ran each pump step, physical receive, executive event and census tick.
    pub pump_steps: Vec<&'static str>,
    pub receives: Vec<&'static str>,
    pub handled: Vec<(&'static str, u64)>,
    pub ticks: Vec<&'static str>,
    /// What the member's receive returned: the arrival and any root-handled remainder.
    pub member_saw: Vec<(Result<Arrival, Error>, Option<Option<ExecutiveEventSeen>>)>,
    pub member_panicked: bool,
    /// Root's receive finds the member's outcome slot already answered (#382 S3c).
    pub spoil_outcome: bool,
}

pub static WORLD: Mutex<World> = Mutex::new(World {
    out: String::new(),
    arrivals: VecDeque::new(),
    exact_offers: VecDeque::new(),
    suspended: false,
    pump_steps: Vec::new(),
    receives: Vec::new(),
    handled: Vec::new(),
    ticks: Vec::new(),
    member_saw: Vec::new(),
    member_panicked: false,
    spoil_outcome: false,
});

pub fn world() -> std::sync::MutexGuard<'static, World> {
    WORLD.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

thread_local! {
    static IS_ROOT: Cell<bool> = Cell::new(false);
}

pub fn who() -> &'static str {
    if IS_ROOT.with(Cell::get) { "root" } else { "member" }
}

pub fn print_str(bytes: &[u8]) {
    world().out.push_str(&String::from_utf8_lossy(bytes));
}
pub fn print_u64(value: u64) {
    world().out.push_str(&value.to_string());
}
pub fn print_hex_u64(value: u64) {
    world().out.push_str(&format!("{value:#x}"));
}
pub fn census_tick_static(_now: u64) {
    world().ticks.push(who());
}
pub fn monotonic_time_100ns() -> u64 {
    0
}

pub mod sel4_rt {
    pub mod reply_binding {
        pub unsafe fn query_exact_offer(_tcb: u64, _reply: u64, _endpoint: u64) -> Result<bool, ()> {
            Ok(crate::world().exact_offers.pop_front().unwrap_or(true))
        }
    }
}

pub mod spawn_hosts {
    use crate::nt_component_suspension::badge::{ENDPOINT_BADGE_MAX, IRQ_BADGE, TIMER_BADGE};

    #[derive(Clone, Copy, PartialEq, Eq)]
    pub enum ReqKind { Irp, Syscall }
    /// The production receipt (spawn_hosts.rs).
    pub(crate) use crate::spawn_receipts::trace_member_idle_park_refused;

    pub mod shared_ingress {
        pub mod owner {
            pub mod runtime {
                use crate::nt_component_suspension::{IngressExecutionOwner, ReceivedMessage};

                #[derive(Clone, Debug, PartialEq)]
                pub enum Arrival {
                    Hosted,
                    Call { badge: u64 },
                    Notification(ReceivedMessage),
                }
                #[derive(Clone, Copy, Debug, PartialEq)]
                pub enum Error {
                    Receive,
                }

                pub unsafe fn receive(
                    _execution: IngressExecutionOwner,
                    _probe_tcb: u64,
                    _blocking: bool,
                    _trace_enclosed: bool,
                ) -> Result<Arrival, Error> {
                    let (arrival, spoil) = {
                        let mut world = crate::world();
                        world.receives.push(crate::who());
                        (world.arrivals.pop_front().expect("a scripted arrival"),
                            core::mem::take(&mut world.spoil_outcome))
                    };
                    if spoil {
                        let owner = crate::service_sec_image::NATIVE_WORKER_PROBE_OWNER
                            .load(std::sync::atomic::Ordering::Acquire);
                        let args = unsafe { &*owner }.driver_turns[0].entry_args.unwrap();
                        unsafe { crate::executor::test_hooks::spoil_outcome(args) };
                    }
                    arrival
                }
            }
        }
    }

    /// The executive's event handling: (event, timer, irq), recorded by executor.
    pub unsafe fn pump_handle_executive_event_badge(badge: u64) -> (bool, bool, bool) {
        crate::world().handled.push((crate::who(), badge));
        let timer = badge & TIMER_BADGE != 0;
        let irq = badge & IRQ_BADGE != 0 && badge & ENDPOINT_BADGE_MAX != 0;
        (timer || irq, timer, irq)
    }
}

pub mod driver_launch {
    /// No settlement fault arises in this fixture (#382 S3a).
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub enum SettlementFault {}
    impl SettlementFault {
        pub const fn reason(self) -> &'static [u8] { match self {} }
    }
    /// Nor does a CONNECT pump fault: the scripted row never drifts.
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub enum ConnectPumpFault {}
    impl From<ConnectPumpFault> for SettlementFault {
        fn from(fault: ConnectPumpFault) -> Self { match fault {} }
    }
    use crate::nt_component_suspension::peer_registry::PeerRoute;
    use crate::nt_component_suspension::{DispatchId, IngressExecutionOwner};

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct PortConnectPumpSelector(pub u64);
    /// A move-only provider step owning a scripted pump.
    #[derive(Debug, PartialEq, Eq)]
    pub struct ProviderPumpStep(pub u64);
    pub type ProviderPumpStepResult = Result<u64, (u64, u64)>;
    /// A step whose pump receives with no lane executing (an idle receive), as a queued
    /// callback's restore did (#382 T3, KVM 48257714558): a nested non-child-work Syscall pump
    /// that has no yield returning the receive to its owner.
    pub const IDLE_RECEIVE_STEP: u64 = 9;
    pub const DISPATCH_RECEIVE_STEP: u64 = 63;
    /// The provider step: it records which executor ran it, and for `IDLE_RECEIVE_STEP`
    /// receives through the production park.
    pub unsafe fn run_provider_pump_step(step: ProviderPumpStep) -> ProviderPumpStepResult {
        crate::world().pump_steps.push(crate::who());
        if step.0 == IDLE_RECEIVE_STEP {
            let saw = unsafe {
                crate::component_shared_pump::receive_or_park(
                    ROUTE, IngressExecutionOwner::Idle, 0x7cb, true, false,
                    crate::spawn_hosts::ReqKind::Syscall, false,
                )
            };
            crate::world().member_saw.push(saw);
        }
        if step.0 == DISPATCH_RECEIVE_STEP {
            let saw = unsafe {
                crate::component_shared_pump::receive_or_park(
                    ROUTE, IngressExecutionOwner::Dispatch(DISPATCH), 0x7cb, true, false,
                    crate::spawn_hosts::ReqKind::Irp, true,
                )
            };
            crate::world().member_saw.push(saw);
        }
        Ok(step.0 + 1)
    }
    #[derive(Debug)]
    pub struct DeferredRunningLane;
    #[derive(Debug)]
    pub enum PortConnectPumpProgress {
        NoWork,
        Returned,
        Yielded,
        Retained,
        Blocked,
        DeferredRunning(DeferredRunningLane),
        Quarantined,
        Fault(ConnectPumpFault),
    }

    pub const SELECTOR: PortConnectPumpSelector = PortConnectPumpSelector(0x5e1);
    pub const ROUTE: PeerRoute = PeerRoute(0x41);
    pub const DISPATCH: DispatchId = DispatchId(0xd15);

    pub fn trace_port_connect_root_probe(_stage: u64, _detail: u64) {}

    pub fn recorded_suspended_connect_pump() -> Option<PortConnectPumpSelector> {
        crate::world().suspended.then_some(SELECTOR)
    }

    /// The scripted port row: its provider's CONNECT dispatch yields once at the pump's
    /// physical receive, then returns.
    pub unsafe fn redrive_recorded_connect_pump(
        selector: PortConnectPumpSelector,
    ) -> PortConnectPumpProgress {
        assert_eq!(selector, SELECTOR, "exactly the recorded step");
        crate::world().pump_steps.push(crate::who());
        let saw = unsafe {
            crate::component_shared_pump::receive_or_park(
                ROUTE, IngressExecutionOwner::Dispatch(DISPATCH), 0x7cb, true, false,
                crate::spawn_hosts::ReqKind::Irp, true,
            )
        };
        let mut world = crate::world();
        world.member_saw.push(saw);
        world.suspended = false;
        PortConnectPumpProgress::Returned
    }

    pub fn redrive_retryable_connect_pump() -> PortConnectPumpProgress {
        PortConnectPumpProgress::NoWork
    }
    pub fn claim_suspended_port_connect_pump() -> Option<PortConnectPumpSelector> {
        None
    }
    pub fn record_suspended_connect_pump_child_step(
        _selector: PortConnectPumpSelector,
        _step: crate::service_sec_image::ChildStep,
    ) -> PortConnectPumpProgress {
        unreachable!("no CONNECT is claimed in this world")
    }
    pub fn unsettled_suspended_connect_pump() -> bool {
        crate::world().suspended
    }
}
"##;

const SUSPENSION_STUBS: &str = r##"
pub mod peer_registry {
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct PeerRoute(pub u64);
    impl PeerRoute { pub fn badge(self) -> u64 { self.0 } }
}
use peer_registry::PeerRoute;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExecutorId(pub u64);
impl ExecutorId {
    pub fn index(self) -> u32 {
        self.0 as u32
    }
}
#[derive(Debug)]
pub struct RunToken;
#[derive(Debug)]
pub struct ExecutorRun {
    executor: ExecutorId,
}
impl ExecutorRun {
    pub fn executor(&self) -> ExecutorId {
        self.executor
    }
}
pub enum TurnNesting {
    TopLevel,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RootTurn {
    StateCensus,
    ConnectPump,
    QueuedCallback,
    AddDevice,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExecutorError {
    NoIdleExecutor,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TurnJobId(pub u64);
impl TurnJobId {
    pub fn nonce(self) -> u64 {
        self.0
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RootReplyIdentity(pub u64);
pub struct RootReplySlotTable;
impl RootReplySlotTable {
    pub fn new(_slots: usize) -> Result<Self, ()> {
        Ok(Self)
    }
    pub fn insert_used(&mut self, cap: u64) -> Result<RootReplyIdentity, ()> {
        Ok(RootReplyIdentity(cap))
    }
}
pub struct PhysicalWorkerEndpointClaim;
pub struct PhysicalClaim;
pub struct ExecutorFaultBinding;
impl ExecutorFaultBinding {
    pub unsafe fn from_native(
        _executor: ExecutorId,
        _claim: &PhysicalClaim,
        _private: RootReplyIdentity,
        _supervisor: RootReplyIdentity,
    ) -> Option<Self> {
        Some(Self)
    }
}
pub struct Rearm;
pub struct ExactPassiveReceiveProof;
impl ExactPassiveReceiveProof {
    pub unsafe fn after_checked_query(
        _executor: ExecutorId,
        _claim: &PhysicalWorkerEndpointClaim,
        _reply: RootReplyIdentity,
    ) -> Option<Rearm> {
        Some(Rearm)
    }
}
pub struct NoBatchDrive;
impl NoBatchDrive {
    pub fn attest() -> Self {
        Self
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DispatchId(pub u64);
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IngressExecutionOwner {
    Idle,
    Dispatch(DispatchId),
    Startup(PeerRoute),
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExecutorWait {
    route: PeerRoute,
    dispatch: DispatchId,
}
impl ExecutorWait {
    /// As production: only a dispatch names a wait (#382 T3 C').
    pub fn for_receive(route: PeerRoute, owner: IngressExecutionOwner) -> Option<Self> {
        match owner {
            IngressExecutionOwner::Dispatch(dispatch) => Some(Self { route, dispatch }),
            IngressExecutionOwner::Idle | IngressExecutionOwner::Startup(_) => None,
        }
    }
}
pub enum ExecutorResume {
    Routed(ExecutorWait),
}
pub struct TurnParked {
    job: TurnJobId,
    wait: ExecutorWait,
}
impl TurnParked {
    pub unsafe fn acknowledged(
        job: TurnJobId,
        wait: ExecutorWait,
        _reply: RootReplyIdentity,
        _rearm: Rearm,
        _batch: NoBatchDrive,
    ) -> Option<Self> {
        Some(Self { job, wait })
    }
}
pub struct TurnTerminal {
    job: TurnJobId,
    exact: bool,
}
impl TurnTerminal {
    pub unsafe fn acknowledged(
        job: TurnJobId,
        _result: u64,
        _reply: RootReplyIdentity,
        _rearm: Rearm,
    ) -> Option<Self> {
        Some(Self { job, exact: true })
    }
    pub unsafe fn uncertain(job: TurnJobId, _reply: RootReplyIdentity) -> Option<Self> {
        Some(Self { job, exact: false })
    }
}
#[derive(Clone, Debug, PartialEq)]
pub struct ReceivedMessage {
    pub badge: u64,
    pub info: u64,
}
impl ReceivedMessage {
    pub fn badge(&self) -> u64 {
        self.badge
    }
    pub fn info(&self) -> u64 {
        self.info
    }
}

/// The run's lifecycle, as the table enforces it: one turn job, each Call entered before its
/// answer, a park resumed only on its own wait, and one exact terminal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Phase {
    Root,
    Admitted,
    Bound(TurnJobId),
    Entered(TurnJobId),
    Parked(TurnJobId, ExecutorWait),
    Resumed(TurnJobId),
}

pub enum ExecutorYield {
    Idle,
}

pub struct ExecutorTable {
    pub phase: Phase,
    pub refuse_park: bool,
    pub refuse_resume: bool,
    /// One-shot refusals of a turn's binding or its Call entry (#382 S3c).
    pub refuse_bind_job: bool,
    pub refuse_call_entry: bool,
    pub log: Vec<&'static str>,
}
impl ExecutorTable {
    pub fn new(refuse_park: bool) -> Self {
        Self {
            phase: Phase::Root, refuse_park, refuse_resume: false, refuse_bind_job: false,
            refuse_call_entry: false, log: Vec::new(),
        }
    }
    /// An admitted run with nothing bound goes back Idle.
    pub fn accept_yield(
        &mut self,
        run: ExecutorRun,
        _yielded: ExecutorYield,
    ) -> Result<RunToken, ((), ExecutorRun)> {
        if self.phase != Phase::Admitted {
            return Err(((), run));
        }
        self.phase = Phase::Root;
        self.log.push("run-unwound");
        Ok(RunToken)
    }
    pub unsafe fn abort_fault_binding_before_native(
        &mut self,
        run: ExecutorRun,
        binding: ExecutorFaultBinding,
    ) -> Result<RunToken, ((), ExecutorRun, ExecutorFaultBinding)> {
        if self.phase != Phase::Admitted || !self.log.ends_with(&["bind-fault"]) {
            return Err(((), run, binding));
        }
        self.phase = Phase::Root;
        self.log.push("fault-unwound");
        Ok(RunToken)
    }
    pub unsafe fn abort_turn_job_before_native(
        &mut self,
        run: ExecutorRun,
        job: TurnJobId,
        _claim: &PhysicalWorkerEndpointClaim,
    ) -> Result<RunToken, ((), ExecutorRun)> {
        if self.phase != Phase::Bound(job) {
            return Err(((), run));
        }
        self.phase = Phase::Root;
        self.log.push("job-unwound");
        Ok(RunToken)
    }
    pub fn bind_fault(&mut self, _run: &ExecutorRun, _binding: ExecutorFaultBinding) -> Result<(), ()> {
        self.log.push("bind-fault");
        Ok(())
    }
    pub fn bind_turn_job(
        &mut self,
        _run: &ExecutorRun,
        _claim: &PhysicalWorkerEndpointClaim,
        _turn: RootTurn,
    ) -> Result<TurnJobId, ()> {
        if self.phase != Phase::Admitted || core::mem::take(&mut self.refuse_bind_job) {
            return Err(());
        }
        let job = TurnJobId(0x10b);
        self.phase = Phase::Bound(job);
        self.log.push("bind-job");
        Ok(job)
    }
    pub fn mark_turn_call_entered(
        &mut self,
        _run: &ExecutorRun,
        job: TurnJobId,
        _claim: &PhysicalWorkerEndpointClaim,
    ) -> Result<(), ()> {
        if core::mem::take(&mut self.refuse_call_entry) {
            return Err(());
        }
        match self.phase {
            Phase::Bound(held) | Phase::Resumed(held) if held == job => {
                self.phase = Phase::Entered(job);
                self.log.push("call-entered");
                Ok(())
            }
            _ => Err(()),
        }
    }
    pub fn accept_turn_parked(
        &mut self,
        run: ExecutorRun,
        parked: TurnParked,
    ) -> Result<RunToken, ((), ExecutorRun, TurnParked)> {
        if self.refuse_park || self.phase != Phase::Entered(parked.job) {
            self.log.push("park-refused");
            return Err(((), run, parked));
        }
        self.phase = Phase::Parked(parked.job, parked.wait);
        self.log.push("parked");
        Ok(RunToken)
    }
    pub fn resume(
        &mut self,
        token: RunToken,
        resume: ExecutorResume,
    ) -> Result<ExecutorRun, ((), RunToken)> {
        let ExecutorResume::Routed(wait) = resume;
        if self.refuse_resume {
            self.log.push("resume-refused");
            return Err(((), token));
        }
        match self.phase {
            Phase::Parked(job, held) if held == wait => {
                self.phase = Phase::Resumed(job);
                self.log.push("resumed");
                Ok(ExecutorRun { executor: MEMBER })
            }
            _ => Err(((), token)),
        }
    }
    pub fn accept_turn_terminal(
        &mut self,
        run: ExecutorRun,
        terminal: TurnTerminal,
    ) -> Result<(RunToken, ()), ((), ExecutorRun, TurnTerminal)> {
        if !terminal.exact || self.phase != Phase::Entered(terminal.job) {
            return Err(((), run, terminal));
        }
        self.phase = Phase::Root;
        self.log.push("terminal");
        Ok((RunToken, ()))
    }
}

pub const MEMBER: ExecutorId = ExecutorId(7);

/// Root's parked-run table, over the scripted executor table: a turn parks and resumes only
/// through it, keyed by its exact wait.
pub struct ParkedRun<C> {
    job: TurnJobId,
    context: C,
}
impl<C> ParkedRun<C> {
    pub fn job(&self) -> TurnJobId {
        self.job
    }
    pub fn into_context(self) -> C {
        self.context
    }
}
pub struct ParkedRuns<C> {
    runs: Vec<(ExecutorWait, TurnJobId, bool, C)>,
    pub log: Vec<&'static str>,
}
impl<C> ParkedRuns<C> {
    pub const fn new() -> Self {
        Self { runs: Vec::new(), log: Vec::new() }
    }
    pub fn len(&self) -> usize {
        self.runs.len()
    }
    pub fn quarantined(&self) -> usize {
        self.runs.iter().filter(|run| run.2).count()
    }
    pub fn accept(
        &mut self,
        table: &mut ExecutorTable,
        run: ExecutorRun,
        parked: TurnParked,
        context: C,
    ) -> Result<RunToken, ((), ExecutorRun, TurnParked, C)> {
        let (job, wait) = (parked.job, parked.wait);
        match table.accept_turn_parked(run, parked) {
            Ok(token) => {
                self.runs.push((wait, job, false, context));
                self.log.push("accepted");
                Ok(token)
            }
            Err((error, run, parked)) => Err((error, run, parked, context)),
        }
    }
    pub fn resume(
        &mut self,
        table: &mut ExecutorTable,
        token: RunToken,
        wait: ExecutorWait,
    ) -> Result<(ExecutorRun, ParkedRun<C>), ((), RunToken)> {
        let Some(index) = self.runs.iter().position(|run| run.0 == wait && !run.2) else {
            return Err(((), token));
        };
        let run = table.resume(token, ExecutorResume::Routed(wait))?;
        let (_, job, _, context) = self.runs.remove(index);
        self.log.push("resumed");
        Ok((run, ParkedRun { job, context }))
    }
    pub fn quarantine(&mut self, wait: ExecutorWait) -> Result<(), ()> {
        let run = self.runs.iter_mut().find(|run| run.0 == wait).ok_or(())?;
        run.2 = true;
        self.log.push("quarantined");
        Ok(())
    }
}

pub struct ExecutorPool;
impl ExecutorPool {
    pub fn admit(
        &mut self,
        table: &mut ExecutorTable,
        token: RunToken,
        _nesting: TurnNesting,
    ) -> Result<ExecutorRun, (ExecutorError, RunToken)> {
        if table.phase != Phase::Root {
            return Err((ExecutorError::NoIdleExecutor, token));
        }
        table.phase = Phase::Admitted;
        table.log.push("admit");
        Ok(ExecutorRun { executor: MEMBER })
    }
}
"##;

const EXECUTOR: &str = r##"
use std::sync::atomic::AtomicPtr;

use crate::nt_component_suspension::{
    ExecutorId, ExecutorPool, ExecutorRun, ExecutorTable, ParkedRuns, PhysicalClaim,
    PhysicalWorkerEndpointClaim, RootReplyIdentity, RootReplySlotTable, RunToken,
};

pub struct Local {
    pub turn_park: AtomicPtr<()>,
    pub member_releases: std::sync::atomic::AtomicU64,
}
thread_local! {
    static LOCAL: &'static Local =
        Box::leak(Box::new(Local {
            turn_park: AtomicPtr::new(std::ptr::null_mut()),
            member_releases: std::sync::atomic::AtomicU64::new(0),
        }));
}
pub(crate) fn local() -> &'static Local {
    LOCAL.with(|local| *local)
}

#[derive(Clone, Copy)]
pub(crate) struct ProbeFailure {
    pub stage: &'static [u8],
    pub status: u64,
}
impl ProbeFailure {
    pub(crate) const fn at(stage: &'static [u8], status: u64) -> Self {
        Self { stage, status }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExecutorLocalAnchor;
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TcbIdentity;
pub struct Cap(pub u64);
impl Cap {
    pub fn value(&self) -> u64 {
        self.0
    }
}
pub struct Supervisor(pub u64);
impl Supervisor {
    pub fn fault_reply(&self) -> Option<u64> {
        Some(self.0)
    }
}
pub struct Locals;
impl Locals {
    pub fn physical_claim_for(
        &self,
        _anchor: ExecutorLocalAnchor,
        _identity: TcbIdentity,
        _executor: ExecutorId,
    ) -> Result<PhysicalClaim, ()> {
        Ok(PhysicalClaim)
    }
}

pub struct DriverTurn {
    pub executor: Option<ExecutorId>,
    pub identity: Option<TcbIdentity>,
    pub anchor: Option<ExecutorLocalAnchor>,
    pub tcb: Option<Cap>,
    pub endpoint: Option<Cap>,
    pub reply: Option<Cap>,
    pub private_reply: Option<RootReplyIdentity>,
    pub supervisor: Option<Supervisor>,
    pub turn_fault_replies: Option<RootReplySlotTable>,
    pub ingress_claim: Option<PhysicalWorkerEndpointClaim>,
    pub entry_args: Option<&'static WorkerEntryArgs>,
}

pub struct NativeWorkerProbe {
    pub root: Option<RunToken>,
    pub table: ExecutorTable,
    pub driver_turn_pool: ExecutorPool,
    pub driver_turns: Vec<DriverTurn>,
    pub locals: Locals,
    pub retained_driver_turn_run: Option<ExecutorRun>,
    pub turn_receipts: u64,
    pub add_device_turn_receipts: u64,
    pub turn_quarantine_receipts: u64,
    pub quarantined_turn_members: Vec<pump_turn::QuarantinedTurnMember>,
    pub parked_turn_runs: ParkedRuns<pump_turn::TurnMember>,
}

impl NativeWorkerProbe {
    /// The slot's stack receipt, due once its turn has ended.
    pub(crate) unsafe fn report_stack_high_water(&mut self, index: usize) {
        crate::print_str(format!("[executor-stack] observed slot={index}\n").as_bytes());
    }
}

pub struct WorkerEntryArgs {
    pub endpoint: u64,
    pub reply: u64,
    pub pump_turn: pump_turn::PumpTurnCell,
}

/// A pool member with its own endpoint, running the production worker loop on its own thread.
pub fn spawn_member(endpoint: u64, refuse_park: bool) -> &'static mut NativeWorkerProbe {
    let args: &'static WorkerEntryArgs = Box::leak(Box::new(WorkerEntryArgs {
        endpoint,
        reply: endpoint + 1,
        pump_turn: pump_turn::PumpTurnCell::new(),
    }));
    private_transport::open(endpoint);
    std::thread::spawn(move || {
        let ran = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            driver_turn_pool::worker_loop(args)
        }));
        if ran.is_err() {
            crate::world().member_panicked = true;
            private_transport::member_lost(endpoint);
        }
    });
    Box::leak(Box::new(NativeWorkerProbe {
        root: Some(RunToken),
        table: ExecutorTable::new(refuse_park),
        driver_turn_pool: ExecutorPool,
        driver_turns: vec![DriverTurn {
            executor: Some(crate::nt_component_suspension::MEMBER),
            identity: Some(TcbIdentity),
            anchor: Some(ExecutorLocalAnchor),
            tcb: Some(Cap(0x7cb)),
            endpoint: Some(Cap(endpoint)),
            reply: Some(Cap(endpoint + 1)),
            private_reply: Some(RootReplyIdentity(endpoint + 1)),
            supervisor: Some(Supervisor(0x5f)),
            turn_fault_replies: None,
            ingress_claim: Some(PhysicalWorkerEndpointClaim),
            entry_args: Some(args),
        }],
        locals: Locals,
        retained_driver_turn_run: None,
        turn_receipts: 0,
        add_device_turn_receipts: 0,
        turn_quarantine_receipts: 0,
        quarantined_turn_members: Vec::new(),
        parked_turn_runs: ParkedRuns::new(),
    }))
}
"##;

/// The private Call and its Reply between root and one member, as two channels. Root's Call
/// blocks until the member answers; a member that stopped answers nothing.
const TRANSPORT_STUBS: &str = r##"
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::time::Duration;

struct Link {
    to_member: Sender<(u64, u64, [u64; 2])>,
    member_rx: Mutex<Receiver<(u64, u64, [u64; 2])>>,
    to_root: Sender<(u64, u64, u64)>,
    root_rx: Mutex<Receiver<(u64, u64, u64)>>,
}

static LINKS: Mutex<Vec<(u64, Arc<Link>)>> = Mutex::new(Vec::new());

fn link(endpoint: u64) -> Arc<Link> {
    LINKS.lock().unwrap().iter()
        .find(|(held, _)| *held == endpoint)
        .map(|(_, link)| link.clone())
        .expect("an open member endpoint")
}

pub fn open(endpoint: u64) {
    let (to_member, member_rx) = channel();
    let (to_root, root_rx) = channel();
    LINKS.lock().unwrap().push((endpoint, Arc::new(Link {
        to_member, member_rx: Mutex::new(member_rx), to_root, root_rx: Mutex::new(root_rx),
    })));
}

/// A member that stopped: root's Call returns an answer no check accepts.
pub fn member_lost(endpoint: u64) {
    let _ = link(endpoint).to_root.send((u64::MAX, u64::MAX, u64::MAX));
}

pub(crate) fn call_turn(
    endpoint: u64,
    _reply: u64,
    request_info: u64,
    nonce: u64,
    words: [u64; 2],
) -> (u64, u64, u64) {
    assert_eq!(crate::who(), "root", "only root Calls a member");
    let link = link(endpoint);
    link.to_member.send((request_info, nonce, words)).unwrap();
    let answer = link.root_rx.lock().unwrap().recv_timeout(Duration::from_secs(20));
    answer.expect("the member answers root's Call")
}

pub(crate) fn receive_turn(endpoint: u64, _reply: u64) -> (u64, u64, [u64; 2]) {
    let link = link(endpoint);
    let next = link.member_rx.lock().unwrap().recv();
    match next {
        Ok(request) => request,
        // The world ended with this member blocked in its receive.
        Err(_) => loop {
            std::thread::park();
        },
    }
}

pub(crate) fn reply_receive_turn(
    endpoint: u64,
    reply: u64,
    label: u64,
    result: u32,
    nonce: u64,
) -> (u64, u64, [u64; 2]) {
    assert_eq!(crate::who(), "member", "only a member answers root");
    link(endpoint).to_root.send((label, u64::from(result), nonce)).unwrap();
    receive_turn(endpoint, reply)
}
"##;

const POOL_STUBS: &str = r##"
use super::{private_transport, WorkerEntryArgs};

const IDLE_REQUEST_INFO: u64 = (0x384 << 12) | 1;
const IDLE_YIELD_INFO: u64 = 2;
const CENSUS_REQUEST_INFO: u64 = (0x384 << 12) | 3;
const CENSUS_YIELD_INFO: u64 = 4;

pub struct ClientContext {
    pub pi: u64,
    pub scratch_base: u64,
}
unsafe fn state_census(_client: ClientContext) -> u32 {
    unreachable!("no census turn in this world")
}
"##;

const SERVICE_STUBS: &str = r##"
use std::sync::atomic::{AtomicPtr, AtomicU64, Ordering};

use crate::executor::NativeWorkerProbe;

pub static NATIVE_WORKER_PROBE_OWNER: AtomicPtr<NativeWorkerProbe> =
    AtomicPtr::new(std::ptr::null_mut());

pub struct RootSchedulingWitness;
pub fn require_root(site: &'static [u8]) -> RootSchedulingWitness {
    assert_eq!(crate::who(), "root", "{}", String::from_utf8_lossy(site));
    RootSchedulingWitness
}

fn settle_queued_callbacks() -> ConnectPumpSettlement {
    ConnectPumpSettlement::Settled
}
fn settle_suspended_file_pumps() -> ConnectPumpSettlement {
    ConnectPumpSettlement::Settled
}
pub struct ChildStep;
impl ChildStep {
    fn ran_child(&self) -> bool {
        false
    }
}
fn drive_one_nested_file_child_step() -> ChildStep {
    ChildStep
}
unsafe fn trace_connect_pump_progress(_progress: &crate::driver_launch::PortConnectPumpProgress) {}

pub(crate) unsafe fn settle() -> ConnectPumpSettlement {
    let mut deferred_running = None;
    unsafe { settle_suspended_connect_pumps_inner(&mut deferred_running) }
}
"##;

/// Fixture-only access to the turn module's private cell and quarantine records.
const TURN_HOOKS: &str = r##"
pub(crate) mod test_hooks {
    use super::*;

    /// Answer the member's outcome slot before root does, so root's own post is refused.
    pub(crate) unsafe fn spoil_outcome(args: &crate::executor::WorkerEntryArgs) {
        let cell = &args.pump_turn;
        let nonce = cell.nonce.load(Ordering::Relaxed);
        let spoiled = ParkedReceiveOutcome::Pump(Err(runtime::Error::Receive));
        assert!(unsafe { cell.receives() }.post_response(nonce, spoiled).is_ok());
    }

    fn describe(outcome: &ParkedReceiveOutcome) -> String {
        match outcome {
            ParkedReceiveOutcome::Pump(arrival) => format!("pump:{arrival:?}"),
            ParkedReceiveOutcome::Executive { message, .. } =>
                format!("executive:{:#x}", message.badge()),
        }
    }

    /// Each quarantined member: its slot, its turn's nonce and the arrival retained with it.
    pub(crate) fn quarantined(
        probe: &crate::executor::NativeWorkerProbe,
    ) -> Vec<(usize, u64, Option<String>)> {
        probe.quarantined_turn_members.iter()
            .map(|held| (held.slot, held.job.nonce(), held.unposted.as_ref().map(describe)))
            .collect()
    }
}
"##;

const CASES: &str = r##"
mod cases {
    use std::sync::atomic::{AtomicU64, Ordering};

    use crate::executor::NativeWorkerProbe;
    use crate::nt_component_suspension::badge::{IRQ_BADGE, TIMER_BADGE};
    use crate::nt_component_suspension::{ExecutiveEventSeen, Phase, ReceivedMessage, TurnJobId};
    use crate::service_sec_image::{settle, ConnectPumpSettlement, NATIVE_WORKER_PROBE_OWNER};
    use crate::spawn_hosts::shared_ingress::owner::runtime::Arrival;

    static NEXT_ENDPOINT: AtomicU64 = AtomicU64::new(0x100);

    /// A fresh world: a recorded CONNECT pump whose dispatch yields once, on this thread as
    /// root, and (with a pool) one member on its own thread.
    fn world(pool: bool, refuse_park: bool) -> Option<*const NativeWorkerProbe> {
        crate::IS_ROOT.with(|root| root.set(true));
        {
            let mut world = crate::world();
            *world = crate::World {
                out: String::new(),
                arrivals: Default::default(),
                exact_offers: Default::default(),
                suspended: true,
                pump_steps: Vec::new(),
                receives: Vec::new(),
                handled: Vec::new(),
                ticks: Vec::new(),
                member_saw: Vec::new(),
                member_panicked: false,
                spoil_outcome: false,
            };
        }
        if !pool {
            NATIVE_WORKER_PROBE_OWNER.store(std::ptr::null_mut(), Ordering::Release);
            return None;
        }
        let endpoint = NEXT_ENDPOINT.fetch_add(0x10, Ordering::Relaxed);
        let probe = crate::executor::spawn_member(endpoint, refuse_park);
        NATIVE_WORKER_PROBE_OWNER.store(probe as *mut NativeWorkerProbe, Ordering::Release);
        Some(probe as *const NativeWorkerProbe)
    }

    fn turn_ran_exactly(probe: &NativeWorkerProbe) {
        let world = crate::world();
        assert!(!world.member_panicked, "{}", world.out);
        assert_eq!(world.pump_steps, ["member"], "the step ran once, on the member");
        assert_eq!(world.receives, ["root"], "root performed the parked receive");
        assert!(!world.suspended, "the port row's step returned");
        assert_eq!(
            probe.table.log,
            ["admit", "bind-fault", "bind-job", "call-entered", "parked", "resumed",
             "bind-fault", "call-entered", "terminal"],
        );
        assert_eq!(probe.table.phase, Phase::Root);
        // #382 T2: the turn parked and resumed through root's parked-run table, which no
        // longer holds it once it resumed.
        assert_eq!(probe.parked_turn_runs.log, ["accepted", "resumed"]);
        assert_eq!(probe.parked_turn_runs.len(), 0);
        assert!(probe.root.is_some(), "the terminal returned root's run token");
        assert!(probe.retained_driver_turn_run.is_none());
        let parked = world.out.find("[executor-turn] slot/turn=0/connect/parked\n");
        let terminal = world.out.find("[executor-turn] slot/turn=0/connect/terminal\n");
        assert!(parked.is_some() && terminal > parked, "{}", world.out);
        let stack = world.out.find("[executor-stack] observed slot=0\n");
        assert!(stack > terminal, "the slot's stack is observed after its terminal");
        assert_eq!(world.out.matches("[executor-stack]").count(), 1);
        assert!(!world.out.contains("connect-refused"), "{}", world.out);
    }

    #[test]
    fn a_pump_owned_arrival_reaches_the_parked_member_whole() {
        let owner = world(true, false).unwrap();
        crate::world().arrivals.push_back(Ok(Arrival::Call { badge: 0x41 }));
        assert_eq!(unsafe { settle() }, ConnectPumpSettlement::Settled);
        turn_ran_exactly(unsafe { &*owner });
        let world = crate::world();
        assert_eq!(world.member_saw, [(Ok(Arrival::Call { badge: 0x41 }), None)]);
        assert!(world.handled.is_empty() && world.ticks.is_empty(), "no executive event");
    }

    #[test]
    fn a_root_owned_event_is_handled_on_root_and_only_its_remainder_resumes_the_member() {
        for (badge, seen) in [
            (TIMER_BADGE, ExecutiveEventSeen { timer: true, irq: false }),
            (IRQ_BADGE | 1, ExecutiveEventSeen { timer: false, irq: true }),
        ] {
            let owner = world(true, false).unwrap();
            let message = ReceivedMessage { badge, info: 0 };
            crate::world().arrivals.push_back(Ok(Arrival::Notification(message.clone())));
            assert_eq!(unsafe { settle() }, ConnectPumpSettlement::Settled);
            turn_ran_exactly(unsafe { &*owner });
            let world = crate::world();
            assert_eq!(world.handled, [("root", badge)], "root handled the event, once");
            assert_eq!(world.ticks, ["root"]);
            assert_eq!(
                world.member_saw,
                [(Ok(Arrival::Notification(message)), Some(Some(seen)))],
                "the member resumed with the arrival and root's remainder",
            );
        }
    }

    /// The member's park answer is not an exact reoffer of its Reply: root keeps the run with
    /// the member, performs no receive, and never admits or runs the step again.
    #[test]
    fn an_inexact_park_answer_retains_the_run_and_never_replays_the_step() {
        let owner = world(true, false).unwrap();
        crate::world().exact_offers.push_back(false);
        assert_eq!(unsafe { settle() }, ConnectPumpSettlement::Blocked);
        let probe = unsafe { &*owner };
        retained(probe, "stage=turn-park-uncertain");
        assert_eq!(probe.table.log, ["admit", "bind-fault", "bind-job", "call-entered"]);
        assert_eq!(probe.table.phase, Phase::Entered(TurnJobId(0x10b)));
        // The next settlement finds the run still retained and the step still recorded.
        assert_eq!(unsafe { settle() }, ConnectPumpSettlement::Blocked);
        let world = crate::world();
        assert!(world.out.contains("stage=turn-run-retained"),
            "the stop names the member that holds the run: {}", world.out);
        assert!(!world.out.contains("stage=turn-root-token"), "{}", world.out);
        assert_eq!(world.pump_steps, ["member"], "the step never runs twice");
        let probe = unsafe { &*owner };
        assert_eq!(probe.table.log.iter().filter(|step| **step == "admit").count(), 1);
    }

    /// The table refuses the exact park: the same retention.
    #[test]
    fn a_refused_park_retains_the_run() {
        let owner = world(true, true).unwrap();
        assert_eq!(unsafe { settle() }, ConnectPumpSettlement::Blocked);
        let probe = unsafe { &*owner };
        retained(probe, "stage=turn-park-refused");
        assert_eq!(
            probe.table.log,
            ["admit", "bind-fault", "bind-job", "call-entered", "park-refused"],
        );
        assert_eq!(probe.parked_turn_runs.len(), 0, "a refused park retains nothing there");
    }

    /// #382 S3c: root consumed an arrival for the parked member, but the member's cell refused
    /// it. The arrival stays with the quarantined member, which keeps its pump and private
    /// Reply on its wait; it is never resumed, and the run token stays with root.
    #[test]
    fn a_refused_outcome_post_keeps_the_consumed_arrival_with_the_parked_member() {
        let owner = world(true, false).unwrap();
        {
            let mut world = crate::world();
            world.arrivals.push_back(Ok(Arrival::Call { badge: 0x52 }));
            world.spoil_outcome = true;
        }
        assert_eq!(unsafe { settle() }, ConnectPumpSettlement::Blocked);
        let probe = unsafe { &*owner };
        quarantined(probe, "turn-outcome", "retained");
        assert_eq!(
            crate::executor::test_hooks::quarantined(probe),
            [(0, 0x10b, Some("pump:Ok(Call { badge: 82 })".to_string()))],
            "the consumed arrival is retained whole",
        );
    }

    /// The outcome was posted, but the table refused the resume: the arrival stays in the
    /// parked member's cell, and the member is quarantined the same way.
    #[test]
    fn a_refused_resume_keeps_the_posted_arrival_in_the_parked_members_cell() {
        let owner = world(true, false).unwrap();
        crate::world().arrivals.push_back(Ok(Arrival::Call { badge: 0x53 }));
        unsafe { (*(owner as *mut NativeWorkerProbe)).table.refuse_resume = true };
        assert_eq!(unsafe { settle() }, ConnectPumpSettlement::Blocked);
        let probe = unsafe { &*owner };
        quarantined(probe, "turn-resume", "in-cell");
        assert_eq!(crate::executor::test_hooks::quarantined(probe), [(0, 0x10b, None)]);
        assert_eq!(probe.table.log.last(), Some(&"resume-refused"));
        assert_eq!(probe.parked_turn_runs.log, ["accepted", "quarantined"]);
    }

    fn quarantined(probe: &NativeWorkerProbe, stage: &str, arrival: &str) {
        let world = crate::world();
        assert!(!world.member_panicked, "{}", world.out);
        let receipt = format!(
            "[executor-turn-quarantine] slot=0 turn=connect job=267 stage={stage} arrival={arrival}\n");
        assert!(world.out.contains(&receipt), "{}", world.out);
        assert!(world.out.contains(&format!("connect-refused stage={stage}")), "{}", world.out);
        assert!(world.member_saw.is_empty(), "the member is never resumed");
        assert_eq!(world.pump_steps, ["member"], "the step never runs twice");
        assert_eq!(world.receives, ["root"], "root consumed exactly one arrival");
        assert!(matches!(probe.table.phase, crate::nt_component_suspension::Phase::Parked(
            TurnJobId(0x10b), _)), "the member stays parked on its wait");
        // #382 T2: the run stays in root's parked-run table, never resumable again.
        assert_eq!((probe.parked_turn_runs.len(), probe.parked_turn_runs.quarantined()), (1, 1));
        assert!(probe.root.is_some(), "a parked member leaves the run token with root");
        assert!(probe.retained_driver_turn_run.is_none());
    }

    /// #382 T3: a queued callback's provider step runs on the member, never on root, and its
    /// exact terminal releases the member, which advances the release epoch.
    #[test]
    fn a_queued_callback_step_runs_on_the_member() {
        let owner = world(true, false).unwrap() as *mut NativeWorkerProbe;
        let released = crate::executor::member_release_epoch();
        let step = crate::driver_launch::ProviderPumpStep(5);
        let result = unsafe { (*owner).run_queued_callback_turn(step) };
        assert!(matches!(result, Ok(Ok(6))));
        let world = crate::world();
        assert!(!world.member_panicked, "{}", world.out);
        assert_eq!(world.pump_steps, ["member"], "the step ran once, on the member");
        drop(world);
        let probe = unsafe { &*owner };
        assert_eq!(probe.table.phase, Phase::Root);
        assert!(probe.root.is_some());
        assert!(crate::executor::member_release_epoch() > released);
    }

    /// #382 T3, KVM 48257714558: a queued callback's pump receives with no lane executing (an
    /// idle receive). On the member it parks like a dispatch receive: root receives for it and
    /// resumes it with the arrival whole, never a receive failure the pump turns into a wall.
    #[test]
    fn a_queued_callback_steps_idle_receive_never_parks_and_root_never_receives_for_it() {
        // #382 T3 C': a driver-turn member never serves root traffic. Its idle receive is
        // refused at the park, before any post or Reply: root receives nothing for it, the
        // turn never parks, and the step sees a receive failure (its pump walls).
        let owner = world(true, false).unwrap() as *mut NativeWorkerProbe;
        crate::world().arrivals.push_back(Ok(Arrival::Call { badge: 0x41 }));
        let before = crate::world().out.len();
        let step = crate::driver_launch::ProviderPumpStep(crate::driver_launch::IDLE_RECEIVE_STEP);
        let result = unsafe { (*owner).run_queued_callback_turn(step) };
        assert!(matches!(result, Ok(Ok(10))));
        let world = crate::world();
        let out = &world.out[before..];
        assert!(out.contains(
            "[executor-turn] idle-park-refused kind=syscall child-work=0 route=65\n"), "{out}");
        assert!(!out.contains("/parked"), "the turn must never park: {out}");
        assert_eq!(world.pump_steps, ["member"], "the step ran once, on the member");
        assert!(world.receives.is_empty(), "root received for the member: {:?}", world.receives);
        assert_eq!(world.arrivals.len(), 1, "the Call stays for root's own receive");
        assert_eq!(world.member_saw, [(Err(crate::spawn_hosts::shared_ingress::owner::runtime::Error::Receive), None)]);
        drop(world);
        let probe = unsafe { &*owner };
        assert_eq!(probe.table.phase, Phase::Root);
        assert!(probe.root.is_some());
        crate::world().arrivals.clear();
    }

    /// #382 T3: with no admissible member the step never runs and comes back whole, named as
    /// the one refusal a member's release lifts; the run token stays with root.
    #[test]
    fn with_no_admissible_member_the_unrun_step_comes_back_whole() {
        let owner = world(true, false).unwrap() as *mut NativeWorkerProbe;
        unsafe { (*owner).table.phase = Phase::Admitted };
        let step = crate::driver_launch::ProviderPumpStep(5);
        match unsafe { (*owner).run_queued_callback_turn(step) } {
            Err(crate::executor::PumpTurnError::Unrun {
                selector: crate::executor::PumpTurnSelector::QueuedCallback(step),
                no_member: true,
                ..
            }) => assert_eq!(step, crate::driver_launch::ProviderPumpStep(5)),
            _ => panic!("the unrun step must come back whole"),
        }
        assert!(crate::world().pump_steps.is_empty(), "the step never ran");
        assert!(unsafe { &*owner }.root.is_some());
    }

    #[test]
    fn add_device_runs_one_exact_member_step_and_releases_the_member() {
        let owner = world(true, false).unwrap() as *mut NativeWorkerProbe;
        let epoch = crate::executor::member_release_epoch();
        let step = crate::driver_launch::ProviderPumpStep(5);
        let result = unsafe { (*owner).run_add_device_turn(step) };
        assert!(matches!(result, Ok(Ok(6))));
        assert_eq!(crate::world().pump_steps, ["member"]);
        assert_eq!(unsafe { &*owner }.table.phase, Phase::Root);
        assert_eq!(crate::executor::member_release_epoch(), epoch + 1);
    }

    #[test]
    fn add_device_dispatch_receive_parks_and_returns_the_exact_arrival() {
        use crate::driver_launch::{DISPATCH_RECEIVE_STEP, ProviderPumpStep};
        let owner = world(true, false).unwrap() as *mut NativeWorkerProbe;
        unsafe { (*owner).turn_receipts = u64::MAX };
        let arrival = Arrival::Call { badge: 0x54 };
        crate::world().arrivals.push_back(Ok(arrival.clone()));
        let result = unsafe { (*owner).run_add_device_turn(ProviderPumpStep(DISPATCH_RECEIVE_STEP)) };
        assert!(matches!(result, Ok(Ok(64))));
        let world = crate::world();
        assert_eq!(world.pump_steps, ["member"]);
        assert_eq!(world.receives, ["root"]);
        assert_eq!(world.member_saw, [(Ok(arrival), None)]);
        assert!(world.out.contains("add-device/parked"), "{}", world.out);
        let probe = unsafe { &*owner };
        assert_eq!(probe.table.phase, Phase::Root);
        assert!(probe.root.is_some());
    }

    #[test]
    fn add_device_without_a_member_returns_the_unrun_exact_step() {
        let owner = world(true, false).unwrap() as *mut NativeWorkerProbe;
        unsafe { (*owner).table.phase = Phase::Admitted };
        let epoch = crate::executor::member_release_epoch();
        let step = crate::driver_launch::ProviderPumpStep(41);
        match unsafe { (*owner).run_add_device_turn(step) } {
            Err(crate::executor::PumpTurnError::Unrun {
                selector: crate::executor::PumpTurnSelector::AddDevice(step),
                no_member: true,
                ..
            }) => assert_eq!(step, crate::driver_launch::ProviderPumpStep(41)),
            _ => panic!("the exact AddDevice step must remain unrun"),
        }
        assert!(crate::world().pump_steps.is_empty());
        assert!(unsafe { &*owner }.root.is_some());
        assert_eq!(crate::executor::member_release_epoch(), epoch);
    }

    /// With no pool the step never runs, and never on root's own stack.
    #[test]
    fn without_a_pool_the_step_is_a_named_stop() {
        assert!(world(false, false).is_none());
        assert_eq!(unsafe { settle() }, ConnectPumpSettlement::Blocked);
        let world = crate::world();
        assert!(world.out.contains("[executor-turn] connect-refused stage=no-pool"), "{}", world.out);
        assert!(world.pump_steps.is_empty() && world.receives.is_empty());
        assert!(world.suspended, "the step stays recorded");
        drop(world);
        for _ in 0..40 {
            assert_eq!(unsafe { settle() }, ConnectPumpSettlement::Blocked);
        }
        // The bound is per boot; earlier cases in this process spent some of it.
        assert!(crate::world().out.matches("connect-refused").count() <= 16,
            "the refusal receipt is bounded");
    }

    /// #382 S3c: a turn refused before its private Call never ran its step. Root unwinds the
    /// run exactly, takes the run token back, and the step stays recorded: a later turn is
    /// refused under the same name, never for a missing run token.
    #[test]
    fn a_turn_refused_before_its_call_unwinds_exactly_and_returns_the_run_token() {
        let owner = world(true, false).unwrap();
        for _ in 0..2 {
            unsafe { (*(owner as *mut NativeWorkerProbe)).table.refuse_bind_job = true };
            assert_eq!(unsafe { settle() }, ConnectPumpSettlement::Blocked);
        }
        let probe = unsafe { &*owner };
        let world = crate::world();
        assert_eq!(world.out.matches("connect-refused stage=turn-bind-turn").count(), 2,
            "{}", world.out);
        assert!(!world.out.contains("turn-root-token"), "{}", world.out);
        assert_eq!(probe.table.log,
            ["admit", "bind-fault", "fault-unwound", "admit", "bind-fault", "fault-unwound"]);
        assert_eq!(probe.table.phase, crate::nt_component_suspension::Phase::Root);
        assert!(probe.root.is_some() && probe.retained_driver_turn_run.is_none());
        assert!(world.pump_steps.is_empty(), "the step never ran");
        assert!(world.suspended, "the step stays recorded");
    }

    /// A refused Call entry also takes its posted selector back, so the next turn runs the
    /// recorded step exactly once.
    #[test]
    fn a_refused_call_entry_takes_its_selector_back_and_the_next_turn_runs_the_step_once() {
        let owner = world(true, false).unwrap();
        unsafe { (*(owner as *mut NativeWorkerProbe)).table.refuse_call_entry = true };
        assert_eq!(unsafe { settle() }, ConnectPumpSettlement::Blocked);
        assert!(crate::world().out.contains("connect-refused stage=turn-call-entry"));
        assert_eq!(unsafe { &*owner }.table.log, ["admit", "bind-fault", "bind-job", "job-unwound"]);
        crate::world().arrivals.push_back(Ok(Arrival::Call { badge: 0x54 }));
        assert_eq!(unsafe { settle() }, ConnectPumpSettlement::Settled);
        let probe = unsafe { &*owner };
        let world = crate::world();
        assert!(!world.member_panicked, "{}", world.out);
        assert_eq!(world.pump_steps, ["member"], "the step ran once, on the member");
        assert!(!world.suspended && probe.root.is_some());
        assert_eq!(probe.table.phase, crate::nt_component_suspension::Phase::Root);
    }

    fn retained(probe: &NativeWorkerProbe, stage: &str) {
        let world = crate::world();
        assert!(!world.member_panicked, "{}", world.out);
        assert!(world.out.contains(stage), "{}", world.out);
        assert!(probe.retained_driver_turn_run.is_some(), "the run stays with the member");
        assert!(probe.root.is_none(), "root holds no run token while the member holds the run");
        assert!(world.receives.is_empty(), "root performed no receive for an unaccepted park");
        assert!(world.member_saw.is_empty(), "the member was never resumed");
        assert_eq!(world.pump_steps, ["member"]);
        assert!(world.suspended, "the step stays recorded");
        assert!(!world.out.contains("[executor-stack]"), "a retained run's stack is live");
    }
}
"##;
