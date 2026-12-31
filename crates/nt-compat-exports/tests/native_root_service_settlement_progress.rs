//! Exercise the actual blocking root pass and service-tail settlement before a direct
//! root pump's next retry. Native receipt/restore effects are independent counted sinks.
use std::process::Command;

const ROOT: &str = include_str!("../../../components/ntos-executive/src/service_sec_image.rs");
const SERVICE: &str = include_str!("../../../components/ntos-executive/src/hosted_service_continuation.rs");
const NESTED: &str = include_str!("../../../components/ntos-executive/src/component_ingress_nested.rs");
const KERNEL: &str = include_str!("../../../components/ntos-executive/src/kernel_provider_activation.rs");
const CONTINUATIONS: &str = include_str!("../../nt-component-suspension/src/service_continuation.rs");
const WAIT: &str = include_str!("../../nt-component-suspension/src/root_pump_wait.rs");
const QUEUE: &str = include_str!("../../nt-component-suspension/src/root_restore_queue.rs");

fn item<'a>(source: &'a str, signature: &str) -> &'a str {
    let start = source.find(signature).expect(signature);
    let end = source[start..].find("\n}\n").expect(signature) + start + 3;
    &source[start..end]
}

fn model(source: &str) -> &str {
    source.split("\n#[cfg(test)]").next().unwrap()
}

#[test]
fn actual_root_wait_retries_after_settlement_without_an_incidental_wake() {
    let mut fixture = format!(
        "mod nt_component_suspension {{\n{}\nmod root_pump_wait {{\n{}\n}} pub use root_pump_wait::*;\nmod root_restore_queue {{\n{}\n}} pub use root_restore_queue::*;\n#[derive(Debug,Eq,PartialEq)] pub enum IngressExecutionOwner {{Idle}}\n}}\n{SUPPORT}",
        model(CONTINUATIONS), model(WAIT), model(QUEUE),
    );
    for (source, signature) in [
        (ROOT, "pub(crate) unsafe fn drain_root_restores("),
        (ROOT, "pub(crate) unsafe fn start_queued_provider_worker("),
        (ROOT, "pub(crate) enum RootPassError"),
        (ROOT, "pub(crate) unsafe fn root_progress_pass("),
        (SERVICE, "unsafe fn drive_unguarded("),
        (SERVICE, "unsafe fn drive_kept_pumps("),
        (SERVICE, "unsafe fn drive_tails("),
        (NESTED, "fn ticket_matches("),
        (NESTED, "fn restore_refusal_is_retryable("),
        (NESTED, "unsafe fn pending_ticket_phase("),
        (NESTED, "pub(crate) unsafe fn pending_ticket("),
        (NESTED, "pub(crate) unsafe fn restore_ready_ticket("),
        (NESTED, "pub(crate) unsafe fn finish_service_await("),
        (NESTED, "pub(crate) unsafe fn restore_pending_ticket("),
        (NESTED, "pub(crate) fn claim_refused("),
    ] {
        fixture.push('\n');
        fixture.push_str(item(source, signature));
    }
    fixture.push_str(CASES);
    let dir = std::env::temp_dir().join(format!(
        "ntos-root-service-settlement-{}-{}", std::process::id(),
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos(),
    ));
    std::fs::create_dir(&dir).unwrap();
    let input = dir.join("fixture.rs");
    let binary = dir.join("fixture-tests");
    std::fs::write(&input, fixture).unwrap();
    let compile = Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .args(["--edition=2021", "--test", "-Awarnings"])
        .arg(&input).arg("-o").arg(&binary).output().unwrap();
    assert!(compile.status.success(), "actual root wait fixture compile:\n{}", String::from_utf8_lossy(&compile.stderr));
    let result = Command::new(&binary).arg("--test-threads=1").output().unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    assert!(result.status.success(), "actual root wait fixture:\n{}\n{}",
        String::from_utf8_lossy(&result.stdout), String::from_utf8_lossy(&result.stderr));
}

#[test]
fn kernel_job_wait_also_reconsiders_root_settlement_before_sleep() {
    let runner = item(KERNEL, "unsafe fn drive_kernel_job(");
    let drain = runner.find("crate::service_sec_image::drain_root_restores()").unwrap();
    let before = &runner[..drain];
    let after = &runner[drain..runner[drain..].find("component_resume::prepare_receive(").unwrap() + drain];
    let prefix = before.rsplit('\n').next().unwrap().trim();
    // Support a direct early continue or a named local carried to the pre-receive gate.
    let guarded = if prefix == "if" {
        after.split('}').next().unwrap().contains("continue;")
    } else if let Some(binding) = prefix.strip_prefix("let ").and_then(|local| local.strip_suffix(" =")) {
        after.contains(&format!("if {binding}")) && after.contains("continue;")
    } else {
        false
    };
    assert!(guarded, "kernel job must consume actual root settlement progress before blocking");
}

const SUPPORT: &str = r#"
extern crate alloc;
use std::sync::atomic::{AtomicU64, Ordering};
use nt_component_suspension::{Completion, PumpProgress, RootPass, RootPumpWait, ServiceContinuations, SettledParent, TailCompletion};

static TAIL_ATTEMPTS: AtomicU64 = AtomicU64::new(0);
static RESTORES: AtomicU64 = AtomicU64::new(0);
static REPLIES: AtomicU64 = AtomicU64::new(0);
static PREPARES: AtomicU64 = AtomicU64::new(0);
static RECEIVES: AtomicU64 = AtomicU64::new(0);
static RETRIES: AtomicU64 = AtomicU64::new(0);
static ROOT_QUEUE_RESTORED: AtomicU64 = AtomicU64::new(0);
static PLAIN_RETURNED: AtomicU64 = AtomicU64::new(0);
static QUEUED_WORKERS: AtomicU64 = AtomicU64::new(0);
static STACK_FULL: AtomicU64 = AtomicU64::new(0);
static ADD_DEVICE: AtomicU64 = AtomicU64::new(0);
static CHILD_PENDING: AtomicU64 = AtomicU64::new(0);
static SERVICE_DELAY_DRAIN_HANDLER: AtomicU64 = AtomicU64::new(0);
fn count(counter: &AtomicU64) -> u64 { counter.load(Ordering::Relaxed) }
fn inc(counter: &AtomicU64) { counter.fetch_add(1, Ordering::Relaxed); }

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Identity { route: u64, dispatch: u64 }
impl Identity {
    fn identity(&self) -> Self { *self }
    fn route(self) -> u64 { self.route }
    fn dispatch(self) -> u64 { self.dispatch }
}
type NestedExecutionScope = Identity;
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct NestedRestoreTicket { index: usize, generation: u64, identity: Identity }
type Ticket = NestedRestoreTicket;
#[derive(Debug)]
pub(crate) struct ParkedParentHandle { index: usize, generation: u64, identity: Identity }
impl ParkedParentHandle {
    fn into_ticket(self) -> Ticket {
        Ticket { index: self.index, generation: self.generation, identity: self.identity }
    }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ParentPhase { ServiceAwait, RestorePending, Quarantined }
#[derive(Clone, Copy)]
enum RestoreStep { Canonical, Projection, Finalize, Uncertain }
struct Physical { held: bool, step: RestoreStep }
impl Physical {
    fn held(&self) -> bool { self.held }
    fn restore_step(&self) -> Result<RestoreStep, ()> { Ok(self.step) }
}
struct Parent {
    generation: u64, scope: Option<Identity>, route: u64, dispatch: u64,
    phase: ParentPhase, physical: Physical, claimed_receive: Option<u64>,
}
static mut PARENTS: Vec<Option<Parent>> = Vec::new();
#[derive(Debug)] pub(crate) enum Error { Admission }
const TARGET: Ticket = Ticket { index: 0, generation: 8, identity: Identity { route: 19, dispatch: 69 } };
const OTHER: Ticket = Ticket { index: 1, generation: 9, identity: Identity { route: 23, dispatch: 71 } };
fn parent(ticket: Ticket) -> Parent {
    Parent { generation: ticket.generation, scope: Some(ticket.identity), route: ticket.identity.route,
        dispatch: ticket.identity.dispatch, phase: ParentPhase::ServiceAwait,
        physical: Physical { held: true, step: RestoreStep::Canonical }, claimed_receive: None }
}
fn handle(ticket: Ticket) -> ParkedParentHandle {
    ParkedParentHandle { index: ticket.index, generation: ticket.generation, identity: ticket.identity }
}
// Native parent restoration is an explicit sink; real restore_pending_ticket selects it.
unsafe fn restore_or_retain(owner: &mut Option<ParkedParentHandle>) -> Result<(), Error> {
    let handle = owner.as_ref().ok_or(Error::Admission)?;
    let ticket = Ticket { index: handle.index, generation: handle.generation, identity: handle.identity };
    if !restore_ready_ticket(ticket) { return Err(Error::Admission); }
    inc(&RESTORES);
    (&mut *core::ptr::addr_of_mut!(PARENTS))[ticket.index] = None;
    *owner = None;
    Ok(())
}

#[derive(Debug, Clone, Copy)] enum Step { Reply, Busy, Fenced }
#[derive(Debug, Clone, Copy)] enum Pump { Finished, Busy, Fenced }
type Services = ServiceContinuations<Ticket, ParkedParentHandle, Step, Pump, u64, i32>;
static mut SERVICES: Services = Services::new();
unsafe fn services() -> &'static mut Services { &mut *core::ptr::addr_of_mut!(SERVICES) }
unsafe fn retry_with_reason(pump: Pump) -> (PumpProgress<Pump, i32>, u64) {
    (match pump {
        Pump::Finished => PumpProgress::Finished(0),
        Pump::Busy => PumpProgress::Unfinished(pump),
        Pump::Fenced => PumpProgress::Fenced(pump),
    }, 0)
}
unsafe fn finish_kept_service_step(_: Ticket, step: Step, result: i32) -> Completion<Step, Pump, i32> {
    match step {
        Step::Reply => Completion::Reply(result),
        Step::Busy => Completion::RetryTail(step),
        Step::Fenced => Completion::FenceTail(step),
    }
}
// This represents the true provider-tail semantic outcome; the actual native loop and registry
// store it and transition exact held-parent authority. Failed/Busy outcomes retain their owner.
unsafe fn drive_tail_step(_: Ticket, step: Step) -> TailCompletion<Step, Pump, i32> {
    inc(&TAIL_ATTEMPTS);
    match step {
        Step::Reply => TailCompletion::Reply(0),
        Step::Busy => TailCompletion::Retry(step),
        Step::Fenced => TailCompletion::Fence(step),
    }
}
unsafe fn retry_fenced() -> usize { 0 }
fn trace(_: &[u8], _: Ticket) {}
fn trace_kept_service(_: &[u8], _: Ticket, _: u64, _: u64, _: u64) {}
fn clear_kept_service_sample(_: Ticket) {}
mod nested { pub(crate) use crate::finish_service_await; }

struct ExecNtHandler;
static mut HANDLER: ExecNtHandler = ExecNtHandler;
struct Snapshot { add_device_exclusive: bool }
fn parked_turn_snapshot() -> Snapshot { Snapshot { add_device_exclusive: count(&ADD_DEVICE) != 0 } }
mod root_stack_room {
    pub fn admits_nested_work() -> bool { crate::count(&crate::STACK_FULL) == 0 }
}
fn redrive_nested_hosted_file_work() -> (usize, bool) { (0, false) }
fn trace_root_restore_drain(_: nt_component_suspension::RootRestoreDrain) {}
fn drain_nested_pump_timer_delivery() -> bool { false }
mod driver_launch {
    pub mod hosted_provider_export_lane {
        pub unsafe fn drain_queued_startups() -> usize {
            let queued = crate::count(&crate::QUEUED_WORKERS);
            crate::QUEUED_WORKERS.store(queued.saturating_sub(1), crate::Ordering::Relaxed);
            queued.min(1) as usize
        }
    }
    pub struct ComponentSchedulerScope;
    impl ComponentSchedulerScope {
        pub fn enter() -> Self { Self }
        pub fn service_irq_yield(&self, _: u64) -> Result<(), ()> { Ok(()) }
    }
    pub fn redrive_plain_file_pumps() -> usize {
        crate::PLAIN_RETURNED.swap(0, crate::Ordering::Relaxed) as usize
    }
    pub unsafe fn drive_kept_pumps() -> usize { crate::drive_unguarded() }
}
mod registry_mutation_work { pub fn redrive_provider() {} }
mod mutable_hive_mutation_work { pub fn redrive_nested() {} }
mod writable_fs { pub mod volume_owner { pub fn owns_volume() -> bool { false } } }
mod executive_ingress { pub enum AutonomousServiceProgress { Idle, Progressed, RootRetained, Fenced } }
mod native_driver_wall_transfer { pub fn redrive(_: &mut crate::ExecNtHandler) -> u64 { 0 } }
mod kernel_provider_activation { pub fn redrive_ready_completions() -> bool { false } }
mod component_resume {
    pub enum ReceivePreparation { Ready, PendingDelivery }
    pub fn run_outer(_: *mut crate::ExecNtHandler) {}
    pub fn prepare_receive(_: &mut crate::ExecNtHandler) -> ReceivePreparation {
        crate::inc(&crate::PREPARES);
        ReceivePreparation::Ready
    }
}
mod spawn_hosts {
    pub unsafe fn redrive_autonomous_roots() -> usize { 0 }
    pub fn pump_handle_executive_event_badge(_: u64) { panic!("no incidental wake") }
    pub mod shared_ingress { pub mod owner { pub mod runtime {
        use crate::{executive_ingress::AutonomousServiceProgress, nt_component_suspension::IngressExecutionOwner};
        pub struct Message;
        impl Message { pub fn badge(&self) -> u64 { 0 } }
        pub fn receive_child_pending() -> bool { crate::count(&crate::CHILD_PENDING) != 0 }
        pub enum Arrival { Notification(Message), Hosted }
        pub fn resume_acknowledged_retained_services() -> Result<bool, ()> { Ok(false) }
        pub fn service_autonomous() -> Result<AutonomousServiceProgress, ()> { Ok(AutonomousServiceProgress::Idle) }
        pub fn receive(owner: IngressExecutionOwner, reply: u64, blocks: bool, _: bool) -> Result<Arrival, ()> {
            assert_eq!(owner, IngressExecutionOwner::Idle);
            assert_eq!(reply, 1);
            assert!(blocks);
            crate::inc(&crate::RECEIVES);
            // A real blocking receive here would never wake. Return a refusal so RED is finite.
            Err(())
        }
        pub mod nested {
            pub fn drain_root_restore_queue() -> crate::nt_component_suspension::RootRestoreDrain {
                let restored = crate::ROOT_QUEUE_RESTORED.swap(0, crate::Ordering::Relaxed);
                crate::nt_component_suspension::drain_root_restores(
                    0..restored,
                    |_| crate::nt_component_suspension::QueuedRestoreState::NoEffectRefusal,
                    |_| true,
                )
            }
        }
    }}}
}
"#;

const CASES: &str = r#"
unsafe fn reset() {
    for counter in [&TAIL_ATTEMPTS, &RESTORES, &REPLIES, &PREPARES, &RECEIVES, &RETRIES,
        &ROOT_QUEUE_RESTORED, &PLAIN_RETURNED, &QUEUED_WORKERS, &STACK_FULL, &ADD_DEVICE,
        &CHILD_PENDING] {
        counter.store(0, Ordering::Relaxed);
    }
    SERVICE_DELAY_DRAIN_HANDLER.store(core::ptr::addr_of_mut!(HANDLER) as u64, Ordering::Relaxed);
    *services() = Services::new();
    *core::ptr::addr_of_mut!(PARENTS) = vec![Some(parent(TARGET)), Some(parent(OTHER))];
}
unsafe fn register_tail(ticket: Ticket, step: Step, intercept: bool) {
    let reserved = services().reserve().unwrap();
    services().register_tail_reserved(reserved, ticket, handle(ticket), step).unwrap();
    if intercept {
        assert_eq!(services().intercept(|key| key == ticket, ticket.identity.route + 1000), Ok(ticket));
    }
}
// This is the exact kept pump owner's receive and Reply sink. No other owner may restore its
// parent. A ready parent still needs the real nested restore selector before taking its reply.
unsafe fn retry_exact(ticket: Ticket) -> PumpProgress<Ticket, i32> {
    inc(&RETRIES);
    if !restore_ready_ticket(ticket) { return PumpProgress::Unfinished(ticket); }
    assert!(restore_pending_ticket(ticket).is_ok());
    let (envelope, result) = services().take_reply(ticket).expect("stored exact reply");
    assert_eq!(envelope, ticket.identity.route + 1000);
    inc(&REPLIES);
    PumpProgress::Finished(result)
}
unsafe fn wait_for_target() -> RootPumpWait<Ticket, i32> {
    let mut passes = 0;
    nt_component_suspension::await_root_pump_refusable(TARGET, || {
        passes += 1;
        assert!(passes <= 3, "a retained settled row cannot cause a global spin");
        match root_progress_pass() {
            Ok(()) => RootPass::Ran,
            Err(RootPassError::Transport) => RootPass::Refused,
        }
    }, |ticket| retry_exact(ticket))
}
#[test]
fn intercepted_terminal_tail_advances_exact_waiter_before_receive() { unsafe {
    reset();
    register_tail(TARGET, Step::Reply, true);
    assert!(!restore_ready_ticket(TARGET));
    assert_eq!(wait_for_target(), RootPumpWait::Finished(0), "settled parent must reach its exact pump owner before idle receive");
    assert_eq!((count(&TAIL_ATTEMPTS), count(&RESTORES), count(&REPLIES), count(&RETRIES)), (1, 1, 1, 1));
    assert_eq!((count(&PREPARES), count(&RECEIVES)), (0, 0));
    assert!(services().take_reply(TARGET).is_none(), "one-use Reply");
}}
#[test]
fn idle_unintercepted_busy_and_fenced_rows_do_not_replace_receive() { unsafe {
    for state in [None, Some((Step::Reply, false)), Some((Step::Busy, true)), Some((Step::Fenced, true))] {
        reset();
        if let Some((step, intercepted)) = state { register_tail(TARGET, step, intercepted); }
        assert_eq!(wait_for_target(), RootPumpWait::Retained(TARGET));
        assert_eq!((count(&PREPARES), count(&RECEIVES)), (1, 1));
        assert_eq!((count(&RESTORES), count(&REPLIES), count(&RETRIES)), (0, 0, 0));
        assert!(!restore_ready_ticket(TARGET));
    }
}}
#[test]
fn unrelated_new_settlement_yields_once_then_idle_wait_is_retained() { unsafe {
    reset();
    register_tail(OTHER, Step::Reply, true);
    assert_eq!(wait_for_target(), RootPumpWait::Retained(TARGET));
    assert_eq!((count(&PREPARES), count(&RECEIVES)), (1, 1));
    assert_eq!(count(&TAIL_ATTEMPTS), 1);
    assert_eq!(count(&RETRIES), 1, "new unrelated progress gives the waiter one retry");
    assert_eq!((count(&RESTORES), count(&REPLIES)), (0, 0));
    assert!(restore_ready_ticket(OTHER));
    assert!(services().settled(OTHER));
    // Further idle passes must not spin just because another owner has a stored reply.
    assert_eq!(wait_for_target(), RootPumpWait::Retained(TARGET));
    assert_eq!(count(&RECEIVES), 2);
    assert_eq!(count(&TAIL_ATTEMPTS), 1);
    assert_eq!(count(&RETRIES), 1, "an already settled unrelated row cannot suppress receive");
}}
#[test]
fn completed_root_queue_or_plain_file_work_gets_one_retry_without_spinning() { unsafe {
    for counter in [&ROOT_QUEUE_RESTORED, &PLAIN_RETURNED] {
        reset();
        counter.store(1, Ordering::Relaxed);
        assert_eq!(wait_for_target(), RootPumpWait::Retained(TARGET));
        assert_eq!((count(&PREPARES), count(&RECEIVES), count(&RETRIES)), (1, 1, 1));
        assert_eq!(count(counter), 0);
        assert_eq!(wait_for_target(), RootPumpWait::Retained(TARGET));
        assert_eq!((count(&PREPARES), count(&RECEIVES), count(&RETRIES)), (2, 2, 1));
        assert_eq!((count(&RESTORES), count(&REPLIES)), (0, 0));
    }
}}
/// #1269: a request waited here for a call that waited for a worker, and only the turn after
/// the request started workers.
#[test]
fn a_queued_worker_starts_while_root_waits_in_place() { unsafe {
    reset();
    QUEUED_WORKERS.store(1, Ordering::Relaxed);
    assert_eq!(wait_for_target(), RootPumpWait::Retained(TARGET));
    assert_eq!(count(&QUEUED_WORKERS), 0, "the worker must start before root sleeps");
    assert_eq!((count(&RETRIES), count(&RECEIVES)), (1, 1), "its waiter gets one retry first");
    // The worker stays queued where it may not start or has no stack, and root does not spin.
    for reason in [&STACK_FULL, &ADD_DEVICE, &CHILD_PENDING] {
        reset();
        QUEUED_WORKERS.store(1, Ordering::Relaxed);
        reason.store(1, Ordering::Relaxed);
        assert_eq!(wait_for_target(), RootPumpWait::Retained(TARGET));
        assert_eq!((count(&QUEUED_WORKERS), count(&RECEIVES)), (1, 1));
    }
}}
#[test]
fn stale_generation_never_authorizes_restore_or_reply_and_cannot_spin() { unsafe {
    reset();
    register_tail(TARGET, Step::Reply, true);
    (&mut *core::ptr::addr_of_mut!(PARENTS))[TARGET.index].as_mut().unwrap().generation += 1;
    assert_eq!(wait_for_target(), RootPumpWait::Retained(TARGET));
    assert_eq!((count(&PREPARES), count(&RECEIVES)), (1, 1));
    assert_eq!((count(&RESTORES), count(&REPLIES)), (0, 0));
    assert!(!restore_ready_ticket(TARGET));
    assert_eq!(wait_for_target(), RootPumpWait::Retained(TARGET));
    assert_eq!(count(&RECEIVES), 2);
    assert_eq!(count(&TAIL_ATTEMPTS), 1);
}}
#[test]
fn kept_pump_completion_has_the_same_liveness_contract() { unsafe {
    reset();
    services().register(TARGET, handle(TARGET), Step::Reply, Pump::Finished).unwrap();
    assert_eq!(services().intercept(|key| key == TARGET, TARGET.identity.route + 1000), Ok(TARGET));
    assert_eq!(wait_for_target(), RootPumpWait::Finished(0));
    assert_eq!((count(&RESTORES), count(&REPLIES), count(&RETRIES)), (1, 1, 1));
    assert_eq!((count(&PREPARES), count(&RECEIVES)), (0, 0));
}}
"#;
