//! #628: a queued callback whose resumed child is Indeterminate must quarantine locally.
//! #652: so must a returned callback whose terminal ACK is refused. The ACK is a local CAS on
//! the provider ring; no native completion follows a refusal, so nothing can ever retry it.
//!
//! Compile the production queue owner, queued-callback settlement and root-turn settlement
//! bodies, plus the host model they use, against stubs for the provider pump and physical
//! runtime. The quarantined row keeps its claim, pump, Reply and parent; it leaves selection
//! and the unsettled predicate; root settlement no longer reports Blocked (which ends the
//! service loop); and an unrelated callback on another lane is still driven.

use std::process::Command;

const QUEUE: &str =
    include_str!("../../../components/ntos-executive/src/hosted_work_queue_owner.rs");
const INGRESS: &str = include_str!("../../../components/ntos-executive/src/executive_ingress.rs");
const SERVICE: &str = include_str!("../../../components/ntos-executive/src/service_sec_image.rs");
const SCHEDULER: &str =
    include_str!("../../../components/ntos-executive/src/component_scheduler.rs");
const FAULT: &str = include_str!("../../../components/ntos-executive/src/settlement_fault.rs");
const LOCAL: &str = include_str!("../../../components/ntos-executive/src/executor/local.rs");
const PARKED: &str =
    include_str!("../../../components/ntos-executive/src/executor/parked_turns.rs");
const WAKE: &str = include_str!("../../nt-driver-start/src/parked_turn_wake.rs");
const CALL: &str = include_str!("../../nt-driver-start/src/parked_turn_call.rs");
const MODEL: [&str; 4] = [
    include_str!("../../nt-component-suspension/src/hosted_work_queue_admission.rs"),
    include_str!("../../nt-component-suspension/src/hosted_work_queue_claim.rs"),
    include_str!("../../nt-component-suspension/src/root_child_retirement.rs"),
    include_str!("../../nt-component-suspension/src/queued_callback_continuation.rs"),
];

/// One item with its attributes and doc comments, by brace matching from its declaration.
fn item(source: &str, declaration: &str) -> String {
    let found = source.match_indices(declaration)
        .filter(|(at, _)| *at == 0 || source.as_bytes()[at - 1] == b'\n')
        .map(|(at, _)| at)
        .collect::<Vec<_>>();
    assert_eq!(found.len(), 1, "one top-level `{declaration}`");
    let declared = found[0];
    let mut start = declared;
    while let Some(previous) = source[..start.saturating_sub(1)].rfind('\n').map(|at| at + 1)
        .or((start > 0).then_some(0))
    {
        let line = source[previous..start].trim_start();
        if !(line.starts_with("#[") || line.starts_with("///")) { break; }
        start = previous;
    }
    let body = declared + source[declared..].find(['{', ';']).expect("item body");
    // The crate root has no parent module; the extracted items keep crate visibility.
    let visible = |text: &str| text.replace("pub(super) ", "pub(crate) ");
    if source.as_bytes()[body] == b';' {
        return visible(&source[start..=body]);
    }
    let mut depth = 0usize;
    for (offset, byte) in source.as_bytes()[body..].iter().enumerate() {
        match byte {
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 { return visible(&source[start..=body + offset]); }
            }
            _ => {}
        }
    }
    panic!("unterminated `{declaration}`");
}

/// A model source file as a submodule: inner docs and its host unit tests dropped.
fn model_module(name: &str, source: &str) -> String {
    let mut text = String::new();
    let mut skip = false;
    for line in source.lines() {
        if line.starts_with("//!") { continue; }
        if line == "#[cfg(test)]" { skip = true; continue; }
        if skip { skip = !line.ends_with(';'); continue; }
        text.push_str(line);
        text.push('\n');
    }
    format!("pub mod {name} {{\n{text}\n}}\npub use {name}::*;\n")
}

const QUEUE_ITEMS: &[&str] = &[
    "pub(super) struct QueueEntryKey",
    "impl QueueEntryKey",
    "pub(super) struct QueueEntry ",
    "struct Row",
    "enum QuarantineCause",
    "enum TerminalRefusal",
    "impl QuarantineCause",
    "static mut CLAIMS",
    "static mut ROOT_RETIREMENT_WATCHES",
    "static NEXT_SEQUENCE",
    "static ROWS_RETIRED",
    "static ROWS_QUARANTINED",
    "fn retire_row(",
    "pub(crate) fn queued_callback_settlement_epochs(",
    "pub(crate) struct QueuedCallbackClaim",
    "impl QueuedCallbackClaim",
    "pub(crate) struct QueuedCallbackSelector",
    "impl QueuedCallbackSelector",
    "pub(crate) enum QueuedCallbackRootAction",
    "pub(crate) enum QueuedCallbackProgress",
    "fn trace_queued_callback(",
    "pub(super) unsafe fn claim(",
    "pub(super) unsafe fn record_admission(",
    "unsafe fn acknowledge_admission(",
    "pub(super) unsafe fn pending(",
    "pub(super) unsafe fn lane_admission(",
    "pub(crate) enum RetainedCallback",
    "pub(super) unsafe fn retain_pump(",
    "pub(super) unsafe fn enter(",
    "unsafe fn acknowledge_resumed_return(",
    "pub(crate) enum IdentityCheck",
    "impl IdentityCheck",
    "pub(crate) enum QueueFault",
    "pub(crate) enum OrphanStage",
    "impl OrphanStage",
    "impl QueueFault",
    "fn selector_for(",
    "pub(crate) unsafe fn queued_callback_root_action(",
    "pub(crate) enum UnselectableRow",
    "pub(crate) unsafe fn settle_unselectable_queued_callback(",
    "fn trace_queued_callback_identity_drift(",
    "pub(crate) unsafe fn watch_queued_callback_root_retirement(",
    "pub(crate) unsafe fn queued_callback_root_retired(",
    "pub(crate) unsafe fn consume_queued_callback_root_retirement(",
    "pub(crate) unsafe fn queued_callback_file_floor(",
    "pub(crate) unsafe fn record_queued_callback_child_step(",
    "pub(crate) unsafe fn unsettled_queued_callback(",
    "fn newer_row_fences(",
    "fn same_selector(",
    "unsafe fn retain_result(",
    "unsafe fn quarantine(",
    "fn trace_queued_callback_quarantine(",
    "fn row_occupancies(",
    "fn waits_on_quarantined(",
    "fn waits_on_quarantined_file(",
    "fn row_waits(",
    "unsafe fn note_quarantined_file_wait(",
    "unsafe fn note_row_quarantined(",
    "fn trace_queued_callback_waits(",
    "fn orphaned<",
    "fn trace_queued_callback_orphan(",
    "pub(crate) unsafe fn queued_callback_claim_quarantined(",
    "unsafe fn finish_returned_callback(",
    "unsafe fn refuse_terminal(",
    "unsafe fn restore_unrun_step(",
    "pub(crate) unsafe fn resume_queued_callback_after_file_settlement(",
    "const IDLE_RETRY_STALL",
    "unsafe fn note_idle_retry(",
];

const SERVICE_ITEMS: &[&str] = &[
    "pub(crate) struct ParkedRootQueuedCallbackPermit",
    "impl ParkedRootQueuedCallbackPermit",
    "enum ConnectPumpSettlement",
    "enum FilePumpTurn",
    "unsafe fn settle_queued_callback_turn(",
    "static QUEUED_SETTLEMENT_BUDGETS_SPENT",
    "static QUEUED_SETTLEMENT_WORK_LEFT",
    "unsafe fn settle_queued_callbacks(",
    "fn note_settlement_work_left(",
];

/// The provider step a member turn runs (#382 T3): compiled over the scripted pump below.
const SCHEDULER_ITEMS: &[&str] = &[
    "pub(crate) struct ProviderPumpStep",
    "pub(crate) type ProviderPumpStepResult",
    "pub(crate) unsafe fn run_provider_pump_step(",
];

/// The words the parked-turn owner publishes in the executor-local block.
const LOCAL_ITEMS: &[&str] = &[
    "pub(crate) struct ParkedTurnSignals",
    "impl ParkedTurnSignals",
    "pub(crate) struct ParkedTurnPublisher",
    "impl ParkedTurnPublisher",
];

/// The parked-turn owner's queued-callback state and settlement.
const PARKED_ITEMS: &[&str] = &[
    // The alias `QueuedCallbackSelector` is the queue owner's own type, compiled above.
    "pub(crate) struct ParkedTurnSnapshot",
    "pub(crate) fn parked_turn_snapshot(",
    "enum FileEntryReceiveState",
    "pub(super) struct ParkedTurns",
    "unsafe fn wake_epochs(",
    "impl ParkedTurns",
    "fn lower_queued_callback_fence(",
    "pub(super) unsafe fn settle_parked_queued_callback_turn(",
];

/// #382 S3a: no orphan list exists. Every lost pump or step is a named stop at its own site,
/// and only one helper keeps such a value for good, so no other code learns to forget handles.
#[test]
fn no_queued_callback_orphan_list_exists() {
    assert!(!QUEUE.contains("ORPHANED_PUMPS") && !QUEUE.contains("ORPHANED_STEPS"),
        "the queue owner keeps no orphan list");
    assert!(!QUEUE.contains("core::mem::forget("), "the queue owner forgets nothing itself");
    assert_eq!(FAULT.matches("core::mem::forget(").count(), 1,
        "only retain_orphan forgets a value");
    let helper = item(FAULT, "pub(crate) fn retain_orphan<");
    assert!(helper.contains("core::mem::forget(orphan)"), "{helper}");
    let unsettled = item(QUEUE, "pub(crate) unsafe fn unsettled_queued_callback(");
    assert!(!unsettled.contains("ORPHAN"), "the unsettled census reads only the rows");
}

#[test]
fn indeterminate_queued_callback_child_quarantines_locally() {
    let mut fixture = String::from(STUBS);
    fixture.push_str("pub mod nt_component_suspension {\n");
    for (name, source) in ["admission", "claim", "retirement", "continuation"].into_iter().zip(MODEL) {
        fixture.push_str(&model_module(name, source));
    }
    fixture.push_str(MODEL_STUBS);
    fixture.push_str("}\n");
    fixture.push_str("pub mod nt_driver_start {\n");
    fixture.push_str(&model_module("wake", WAKE));
    fixture.push_str(&model_module("call", CALL));
    fixture.push_str("}\n");
    for declaration in QUEUE_ITEMS {
        let source = item(QUEUE, declaration);
        // This fixture's compact pump uses a struct variant for its scripted readiness.
        if *declaration == "pub(crate) unsafe fn queued_callback_root_action(" {
            fixture.push_str(&source.replace(
                "component_scheduler::HostedPumpRestore::ParkedDispatchWait(_)",
                "component_scheduler::HostedPumpRestore::ParkedDispatchWait { .. }",
            ));
        } else {
            fixture.push_str(&source);
        }
        fixture.push('\n');
    }
    fixture.push_str("unsafe fn trace_queued_callback_wait_action(_: usize, _: &Row) {}\n");
    for declaration in SERVICE_ITEMS {
        fixture.push_str(&item(SERVICE, declaration));
        fixture.push('\n');
    }
    fixture.push_str("pub mod scheduler_step {\n    use crate::component_scheduler::*;\n");
    for declaration in SCHEDULER_ITEMS {
        fixture.push_str(&item(SCHEDULER, declaration));
        fixture.push('\n');
    }
    fixture.push_str("}\n");
    for declaration in [
        "pub(crate) enum SettlementFault", "impl SettlementFault", "impl From<QueueFault>",
        "impl From<FilePumpFault>", "impl From<ConnectPumpFault>", "pub(crate) fn retain_orphan<",
    ] {
        fixture.push_str(&item(FAULT, declaration));
        fixture.push('\n');
    }
    for declaration in LOCAL_ITEMS {
        fixture.push_str(&item(LOCAL, declaration));
        fixture.push('\n');
    }
    fixture.push_str("pub mod executive_ingress {\n");
    fixture.push_str(&item(INGRESS, "pub(crate) enum ReceiveScope"));
    fixture.push_str("\n}\n");
    for declaration in PARKED_ITEMS {
        fixture.push_str(&item(PARKED, declaration));
        fixture.push('\n');
    }
    fixture.push_str(CASES);
    let directory = std::env::temp_dir().join(format!(
        "nt-queued-callback-quarantine-{}-{}",
        std::process::id(),
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)
            .unwrap().as_nanos(),
    ));
    std::fs::create_dir(&directory).unwrap();
    struct Remove(std::path::PathBuf);
    impl Drop for Remove {
        fn drop(&mut self) { let _ = std::fs::remove_dir_all(&self.0); }
    }
    let _remove = Remove(directory.clone());
    let input = directory.join("fixture.rs");
    let binary = directory.join("fixture-tests");
    std::fs::write(&input, fixture).unwrap();
    let compiled = Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .args(["--edition=2021", "--test", "-Awarnings"])
        .arg(&input).arg("-o").arg(&binary).output().unwrap();
    assert!(compiled.status.success(), "native queued-callback fixture compile:\n{}",
        String::from_utf8_lossy(&compiled.stderr));
    let run = Command::new(&binary).arg("--test-threads=1").output().unwrap();
    let stdout = String::from_utf8_lossy(&run.stdout);
    assert!(run.status.success(), "native queued-callback quarantine regression:\n{}{}",
        stdout, String::from_utf8_lossy(&run.stderr));
    assert!(stdout.contains("test result: ok. 30 passed"), "every case ran:\n{stdout}");
}

const STUBS: &str = r#"
extern crate alloc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use core::ptr::{read_volatile, write_volatile};
use nt_component_suspension::*;

/// This fixture drives no generic File pump, so no File pump fault arises.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum FilePumpFault {}
impl FilePumpFault {
    pub(crate) const fn reason(self) -> &'static [u8] { match self {} }
}

/// Nor does it drive a CONNECT pump, so no CONNECT pump fault arises.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ConnectPumpFault {}
impl ConnectPumpFault {
    pub(crate) const fn reason(self) -> &'static [u8] { match self {} }
}

static TEST_LOCK: Mutex<()> = Mutex::new(());
static LOG: Mutex<Vec<String>> = Mutex::new(Vec::new());
static OUT: Mutex<String> = Mutex::new(String::new());
fn log(event: impl Into<String>) { LOG.lock().unwrap().push(event.into()); }
fn print_str(bytes: &[u8]) { OUT.lock().unwrap().push_str(std::str::from_utf8(bytes).unwrap()); }
// The fixture exercises queue ownership, not bounded native serial diagnostics.
fn trace_unresumable_pump(_: &component_scheduler::HostedPumpRestore) {}
fn print_u64(value: u64) { OUT.lock().unwrap().push_str(&value.to_string()); }

const STATUS_SUCCESS: i32 = 0;
const SH_REQ_STATUS: u64 = 0;
const SH_WORK_QUEUE_DRAINED: u64 = 8;
const SH_WORK_QUEUE_CAPACITY: u64 = 4;
type Ring = HostedWorkQueueAdmission<4>;

/// Each provider's shared page: request status, then the drained count.
static mut SHARED: [[u64; 2]; 8] = [[0; 2]; 8];
#[derive(Clone, Copy)]
struct DriverInstance { hosted_domain_id: u64, hosted_domain_cookie: u64, exec_shared_va: u64 }
fn driver(index: usize) -> DriverInstance {
    DriverInstance {
        hosted_domain_id: 100 + index as u64, hosted_domain_cookie: 7,
        exec_shared_va: unsafe { core::ptr::addr_of_mut!(SHARED[index]) as u64 },
    }
}
unsafe fn instance(index: usize) -> Option<DriverInstance> { Some(driver(index)) }
fn instance_domain_identity(inst: DriverInstance) -> Option<(u64, u64)> {
    Some((inst.hosted_domain_id, inst.hosted_domain_cookie))
}
/// The exact port lane a quarantined CONNECT pump holds, if any (#382 S3c).
static CONNECT_LANE: Mutex<Option<(usize, (u64, u64))>> = Mutex::new(None);
/// The provider ring in each shared page. Replacing one models a ring this claim never held.
static RINGS: Mutex<Vec<(u64, &'static Ring)>> = Mutex::new(Vec::new());
fn hosted_work_queue_admission(shared_va: u64) -> &'static Ring {
    let mut rings = RINGS.lock().unwrap();
    if let Some((_, ring)) = rings.iter().find(|(va, _)| *va == shared_va) { return ring; }
    let ring: &'static Ring = Box::leak(Box::new(Ring::new()));
    rings.push((shared_va, ring));
    ring
}
fn replace_ring(index: usize) {
    let shared_va = driver(index).exec_shared_va;
    RINGS.lock().unwrap().retain(|(va, _)| *va != shared_va);
}
fn mark_hosted_provider_ndis_work_item_dispatch_indeterminate(_: HostedProviderNdisWorkItemDispatch) {
    panic!("no NDIS work item in these cases")
}
fn complete_hosted_provider_ndis_work_item_dispatch(_: HostedProviderNdisWorkItemDispatch) -> bool {
    panic!("no NDIS work item in these cases")
}
unsafe fn register_instance_ready(index: usize, ready: bool) { log(format!("ready:{index}:{ready}")); }

#[derive(Clone, Copy)]
struct HostedProviderNdisWorkItemDispatch;

pub mod component_scheduler {
    pub(crate) use crate::scheduler_step::*;
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub struct PeerRoute(pub u64);
    impl PeerRoute { pub fn badge(self) -> u64 { self.0 } }
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub struct ChildWorkPhysicalIdentity {
        pub route: PeerRoute,
        pub dispatch: crate::nt_component_suspension::LaneDispatchIdentity,
        pub reply_cap: u64,
        pub tcb: u64,
        pub pml4: u64,
        pub shared_va: u64,
    }
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub struct PumpResult { pub reply_cap: u64, pub completed: bool }
    /// Move-only stand-ins: a pump owns its Reply and an outer parked parent.
    #[derive(Debug)]
    pub enum HostedPumpRestore {
        Restored(PumpResult),
        ChildWorkReady { identity: ChildWorkPhysicalIdentity, parent: Box<u64> },
        ChildWorkQuarantined { reply: u64, parent: Box<u64> },
        /// The exact receive half and parent stay in this File-owned service wait.
        ParkedDispatchWait { ready: bool, identity: ChildWorkPhysicalIdentity,
            reply: u64, parent: Box<u64> },
        NestedAcknowledgedWait(()),
        /// A child continuation whose retry is fenced for good: an identity, never retryable.
        ChildWorkUnretryable { identity: ChildWorkPhysicalIdentity, parent: Box<u64> },
        /// A member's scheduler yield retained under root's service epoch (#382 C').
        SchedulerYieldRetained(PendingYield),
    }
    #[derive(Debug)]
    pub struct PendingYield { epoch: u64, identity: ChildWorkPhysicalIdentity, parent: Box<u64> }
    /// Root's scheduler-service epoch: advanced by root's queued-callback park.
    pub static SERVICE_EPOCH: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    /// How the next retry turns end: a renewed yield (the default) or needing a child step.
    pub static RETRY_WAKES: std::sync::atomic::AtomicBool =
        std::sync::atomic::AtomicBool::new(false);
    pub static PARKED_WAIT_READY: std::sync::atomic::AtomicBool =
        std::sync::atomic::AtomicBool::new(false);
    pub unsafe fn settle_chain_on_root(_: Option<()>) -> bool { true }
    impl HostedPumpRestore {
        pub fn trace_queued_callback_returned(&self, _: u64) {}
        pub fn child_work_identity(&self) -> Option<ChildWorkPhysicalIdentity> {
            match self {
                Self::ChildWorkReady { identity, .. }
                | Self::ChildWorkUnretryable { identity, .. }
                | Self::SchedulerYieldRetained(PendingYield { identity, .. })
                | Self::ParkedDispatchWait { identity, .. } => Some(*identity),
                _ => None,
            }
        }
        pub fn retryable_continuation(&self) -> bool {
            matches!(self, Self::ParkedDispatchWait { ready: true, .. }
                | Self::SchedulerYieldRetained(_))
                || matches!(self, Self::ParkedDispatchWait { .. }
                    if PARKED_WAIT_READY.load(std::sync::atomic::Ordering::Relaxed))
        }
        pub fn chain_parent(&self) -> Option<()> { None }
        pub fn awaits_root_service(&self) -> bool {
            matches!(self, Self::SchedulerYieldRetained(PendingYield { epoch, .. })
                if *epoch == SERVICE_EPOCH.load(std::sync::atomic::Ordering::Relaxed))
        }
        pub fn awaiting_own_wake(&self) -> bool {
            matches!(self, Self::ParkedDispatchWait { ready: false, .. }
                if !PARKED_WAIT_READY.load(std::sync::atomic::Ordering::Relaxed))
        }
        pub fn retained_service_wait(&self) -> bool {
            matches!(self, Self::ParkedDispatchWait { .. }
                | Self::NestedAcknowledgedWait(_))
        }
    }
    /// What the next resume stops with instead of returning, when a case scripts it.
    pub static NEXT_STOP: std::sync::Mutex<Option<&'static str>> = std::sync::Mutex::new(None);
    pub static RESUMES: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    pub static RETRIES: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    /// The production decision: an Indeterminate step quarantines the CONNECT parent and
    /// returns the retained pump; any other step restores the parent and returns.
    pub unsafe fn resume_child_work(
        pump: HostedPumpRestore, step: crate::service_sec_image::NestedChildStep,
    ) -> Result<HostedPumpRestore, (HostedPumpRestore, crate::service_sec_image::NestedChildStep)> {
        RESUMES.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let HostedPumpRestore::ChildWorkReady { identity, parent } = pump else {
            return Err((pump, step));
        };
        if step.indeterminate {
            crate::log("connect-parent-quarantined");
            return Ok(HostedPumpRestore::ChildWorkQuarantined { reply: identity.reply_cap, parent });
        }
        match NEXT_STOP.lock().unwrap().take() {
            Some("dispatch-wait") => return Ok(HostedPumpRestore::ParkedDispatchWait {
                ready: false, identity, reply: identity.reply_cap, parent,
            }),
            Some("woken-dispatch-wait") => return Ok(HostedPumpRestore::ParkedDispatchWait {
                ready: true, identity, reply: identity.reply_cap, parent,
            }),
            Some("unretryable") =>
                return Ok(HostedPumpRestore::ChildWorkUnretryable { identity, parent }),
            Some("scheduler-yield") => return Ok(HostedPumpRestore::SchedulerYieldRetained(
                PendingYield {
                    epoch: SERVICE_EPOCH.load(std::sync::atomic::Ordering::Relaxed),
                    identity, parent,
                })),
            Some(other) => panic!("unscripted stop {other}"),
            None => {}
        }
        Ok(HostedPumpRestore::Restored(PumpResult { reply_cap: identity.reply_cap, completed: true }))
    }
    pub unsafe fn retry_child_work(pump: HostedPumpRestore) -> HostedPumpRestore {
        use std::sync::atomic::Ordering;
        RETRIES.fetch_add(1, Ordering::Relaxed);
        match pump {
            // The member's receive is still idle: it yields again under the current epoch,
            // unless a case scripts the retry to end needing its next child step instead.
            HostedPumpRestore::SchedulerYieldRetained(PendingYield { identity, parent, .. }) =>
                if RETRY_WAKES.load(Ordering::Relaxed) {
                    HostedPumpRestore::ChildWorkReady { identity, parent }
                } else {
                    HostedPumpRestore::SchedulerYieldRetained(PendingYield {
                        epoch: SERVICE_EPOCH.load(Ordering::Relaxed), identity, parent,
                    })
                },
            HostedPumpRestore::ParkedDispatchWait { ready, identity, reply, .. }
                if ready || PARKED_WAIT_READY.load(Ordering::Relaxed) =>
                    HostedPumpRestore::Restored(PumpResult { reply_cap: reply,
                        completed: identity.reply_cap == reply }),
            pump => pump,
        }
    }
}

pub mod service_sec_image {
    #[derive(Debug)]
    pub struct NestedChildStep { pub ran: bool, pub indeterminate: bool }
    impl NestedChildStep {
        pub fn ran_child(&self) -> bool { self.ran }
        pub fn progressed(&self) -> bool { self.ran && !self.indeterminate }
    }
    use crate::component_scheduler::{ProviderPumpStep, ProviderPumpStepResult};
    /// The member-turn outcome, as production names it (#382 T3).
    pub(crate) enum ProviderPumpStepTurn {
        Ran(ProviderPumpStepResult),
        NoMember(ProviderPumpStep),
        Refused(ProviderPumpStep),
        #[allow(dead_code)]
        Lost,
    }
    /// Scripted pool: how many next turns find no admissible member, and whether the next
    /// turn is refused for another reason.
    pub static NO_MEMBER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    pub static REFUSE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    /// The member runs the production provider step; root never does.
    pub(crate) unsafe fn run_queued_callback_step_turn(
        step: ProviderPumpStep,
    ) -> ProviderPumpStepTurn {
        use std::sync::atomic::Ordering;
        if REFUSE.swap(false, Ordering::Relaxed) {
            crate::log("turn-refused");
            return ProviderPumpStepTurn::Refused(step);
        }
        if NO_MEMBER.load(Ordering::Relaxed) > 0 {
            NO_MEMBER.fetch_sub(1, Ordering::Relaxed);
            crate::log("turn-no-member");
            return ProviderPumpStepTurn::NoMember(step);
        }
        crate::log("member-turn");
        ProviderPumpStepTurn::Ran(crate::component_scheduler::run_provider_pump_step(step))
    }
}

pub mod executor {
    use std::sync::atomic::{AtomicU64, Ordering};
    /// Pool members released back to idle (#382 T3).
    pub static MEMBER_RELEASES: AtomicU64 = AtomicU64::new(0);
    pub fn member_release_epoch() -> u64 { MEMBER_RELEASES.load(Ordering::Relaxed) }
}

static NEXT_STEP_INDETERMINATE: AtomicBool = AtomicBool::new(false);
static FILE_RETRY_PENDING: AtomicBool = AtomicBool::new(false);
static FILE_UNREADY_PENDING: AtomicBool = AtomicBool::new(false);
static FILE_AWAITING_CHILD: AtomicBool = AtomicBool::new(false);
static NEWEST_FILE_ROW: AtomicU64 = AtomicU64::new(1);
static HOOK_CHILD_PARENT_FILE_ROW: AtomicU64 = AtomicU64::new(0);
static HOOK_CHILD_WORKER_READY: AtomicBool = AtomicBool::new(true);
static UNRELATED_GENERIC_READY: AtomicBool = AtomicBool::new(false);
static HOOK_CHILD_PREENTRY_REFUSAL: AtomicBool = AtomicBool::new(false);
/// The steps of the request a callback's own service wait is waiting for. The last one
/// completes the request, which readies the wait.
static SERVICE_WAIT_REQUEST_STEPS: AtomicU64 = AtomicU64::new(0);
unsafe fn drive_one_nested_file_child_step() -> service_sec_image::NestedChildStep {
    log("child-step");
    if matches!(queued_callback_root_action(), Some(QueuedCallbackRootAction::ServiceOwnedWait(_))) {
        let steps = SERVICE_WAIT_REQUEST_STEPS.load(Ordering::Relaxed);
        if steps != 0 {
            log("request-step");
            SERVICE_WAIT_REQUEST_STEPS.store(steps - 1, Ordering::Relaxed);
            if steps == 1 {
                component_scheduler::PARKED_WAIT_READY.store(true, Ordering::Relaxed);
            }
        } else if UNRELATED_GENERIC_READY.swap(false, Ordering::Relaxed) {
            log("unrelated-child");
        } else {
            return service_sec_image::NestedChildStep {
                ran: NEXT_STEP_INDETERMINATE.load(Ordering::Relaxed),
                indeterminate: NEXT_STEP_INDETERMINATE.load(Ordering::Relaxed),
            };
        }
        return service_sec_image::NestedChildStep { ran: true, indeterminate: false };
    }
    if UNRELATED_GENERIC_READY.load(Ordering::Relaxed) {
        log("unrelated-child");
    } else if HOOK_CHILD_PARENT_FILE_ROW.load(Ordering::Relaxed) == 1 {
        log("hook-child");
        FILE_UNREADY_PENDING.store(false, Ordering::Relaxed);
    }
    service_sec_image::NestedChildStep {
        ran: true, indeterminate: NEXT_STEP_INDETERMINATE.load(Ordering::Relaxed),
    }
}
unsafe fn drive_one_nested_hook_class_child_step_for_parent_file(
    row: u64,
) -> service_sec_image::NestedChildStep {
    assert_eq!(row, HOOK_CHILD_PARENT_FILE_ROW.load(Ordering::Relaxed));
    if HOOK_CHILD_PREENTRY_REFUSAL.load(Ordering::Relaxed) {
        log("hook-refused");
        return service_sec_image::NestedChildStep { ran: false, indeterminate: false };
    }
    if !HOOK_CHILD_WORKER_READY.swap(true, Ordering::Relaxed) {
        log("hook-prepare");
        return service_sec_image::NestedChildStep { ran: false, indeterminate: false };
    }
    log("hook-child");
    FILE_UNREADY_PENDING.store(false, Ordering::Relaxed);
    service_sec_image::NestedChildStep { ran: true, indeterminate: false }
}
unsafe fn settle_one_generic_file_pump_after(floor: u64) -> FilePumpTurn {
    if FILE_AWAITING_CHILD.load(Ordering::Relaxed) {
        log("file-awaiting-child");
        FilePumpTurn::AwaitingLocalChild
    } else if FILE_RETRY_PENDING.swap(false, Ordering::Relaxed) {
        assert_eq!(floor, 0, "only the callback's captured File floor authorizes this retry");
        log("file-retry");
        FilePumpTurn::Progressed
    } else if FILE_UNREADY_PENDING.load(Ordering::Relaxed) {
        log("file-unready");
        FilePumpTurn::Retained
    } else {
        FilePumpTurn::Settled
    }
}
fn trace_hook_queued_callback_no_child(_: QueuedCallbackSelector) {}

/// The scheduler's live physical check of the returned callback's exact source.
static PHYSICAL_BOUND: AtomicBool = AtomicBool::new(true);
unsafe fn terminal_physical_bound(_: QueuedCallbackSelector, _: DriverInstance) -> bool {
    PHYSICAL_BOUND.load(Ordering::Relaxed)
}
/// The live route check a test makes fail, or `None` while the provider is unchanged.
static IDENTITY_FAILS: std::sync::Mutex<Option<IdentityCheck>> = std::sync::Mutex::new(None);
/// The scheduler's live route check, reduced to the retained pump's own identity.
unsafe fn exact_physical_identity(
    _: usize, row: &Row,
) -> Result<component_scheduler::ChildWorkPhysicalIdentity, IdentityCheck> {
    let pump = row.continuation.parked().ok_or(IdentityCheck::NotParked)?;
    let identity = pump.child_work_identity().ok_or(IdentityCheck::NoChildIdentity)?;
    match *IDENTITY_FAILS.lock().unwrap() {
        Some(check) => Err(check),
        None => Ok(identity),
    }
}

/// The innermost held settlement owner (#382 S2). This fixture holds no File or CONNECT pump,
/// so only the real queue owner's census can hold the root.
unsafe fn held_settlement_owner() -> Option<nt_driver_start::ParkedTurn> {
    unsettled_queued_callback().then_some(nt_driver_start::ParkedTurn::QueuedCallback)
}

pub mod driver_launch {
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub struct GenericFileEntryWaitSelector(pub u64);
    impl GenericFileEntryWaitSelector {
        pub fn token(self) -> u64 { self.0 }
    }
    #[derive(Clone, Copy, Eq, PartialEq)]
    pub enum GenericFileEntryReceiveScope { Absent, Exact(GenericFileEntryWaitSelector), Fenced }
    // These cases exercise callback settlement, not an authenticated File
    // entry or queued Zw receive. No such receipt is supplied by their sinks.
    pub unsafe fn generic_file_entry_receive_scope() -> GenericFileEntryReceiveScope {
        GenericFileEntryReceiveScope::Absent
    }
    pub unsafe fn queued_zw_wait_receive_scope(_: QueuedCallbackSelector)
        -> Result<Option<executive_ingress::ReceiveScope>, ()>
    {
        Ok(None)
    }
    pub(crate) unsafe fn service_queued_callback_owner_due_wait(
        _: QueuedCallbackSelector, _: QueuedCallbackRootAction,
    ) -> u64 { 0 }
    pub(crate) unsafe fn nested_hosted_hook_class_ready_for_parent_file(row: u64) -> bool {
        crate::HOOK_CHILD_PARENT_FILE_ROW.load(std::sync::atomic::Ordering::Relaxed) == row
    }
    pub(crate) unsafe fn redrive_nested_hosted_hook_class_for_parent_file_service_wait(
        row: u64,
    ) -> crate::nt_component_suspension::NestedChildRedrive {
        use crate::nt_component_suspension::NestedChildRedrive as Outcome;
        let before = crate::HOOK_CHILD_WORKER_READY.load(std::sync::atomic::Ordering::Relaxed);
        let step = crate::drive_one_nested_hook_class_child_step_for_parent_file(row);
        if step.indeterminate { Outcome::Uncertain }
        else if step.ran || (!before &&
            crate::HOOK_CHILD_WORKER_READY.load(std::sync::atomic::Ordering::Relaxed)) {
            Outcome::Progressed
        } else { Outcome::Waiting }
    }
    pub(crate) fn top_generic_file_waiting_for_child_after(floor: u64) -> Option<u64> {
        let row = crate::NEWEST_FILE_ROW.load(std::sync::atomic::Ordering::Relaxed);
        (row > floor && crate::FILE_UNREADY_PENDING.load(std::sync::atomic::Ordering::Relaxed))
            .then_some(row)
    }
    pub(crate) use super::*;
    /// The one File row a case quarantines above callback floors, if any.
    pub(crate) static FILE_QUARANTINED: std::sync::Mutex<Option<u64>> =
        std::sync::Mutex::new(None);
    pub(crate) unsafe fn generic_file_pump_fences_after(floor: u64) -> bool {
        generic_file_pump_quarantined_after(floor)
    }
    pub(crate) fn generic_file_pump_quarantined_after(floor: u64) -> bool {
        FILE_QUARANTINED.lock().unwrap().is_some_and(|row| row > floor)
    }
    /// No live File row: the only File row a case holds is quarantined.
    pub(crate) fn generic_file_pump_unsettled_after(_: u64) -> bool { false }
    /// This fixture holds no File row, so none ever blocks.
    pub(crate) fn file_row_block_epoch() -> u64 { 0 }
    pub(crate) fn connect_row_quarantine_epoch() -> u64 { 0 }
    pub(crate) fn connect_port_lane_quarantined(instance: usize, domain: (u64, u64)) -> bool {
        *CONNECT_LANE.lock().unwrap() == Some((instance, domain))
    }
    pub(crate) struct IoManager;
    impl IoManager {
        pub(crate) fn completion_sequence(&self) -> u64 { 0 }
    }
    pub(crate) unsafe fn io_manager_mut() -> &'static mut IoManager {
        static mut IO: IoManager = IoManager;
        &mut *core::ptr::addr_of_mut!(IO)
    }
}
mod nt_status {
    #[derive(Clone, Copy)]
    pub struct NtStatus;
    impl NtStatus { pub const DEVICE_BUSY: Self = Self; }
}
fn badge_has_delay_timer(_: u64) -> bool { unreachable!("no File entry receive in this fixture") }
fn hosted_irq_lines_from_badge(_: u64) -> u64 { unreachable!("no File entry receive in this fixture") }
unsafe fn ack_parked_file_entry_notification(_: u64) -> Result<(), nt_status::NtStatus> {
    unreachable!("no File entry notification ACK in this fixture")
}
pub mod spawn_hosts {
    pub use crate::component_scheduler::PumpResult;
    pub mod shared_ingress { pub mod owner { pub mod runtime {
    pub fn lane_idle_epoch() -> u64 { 0 }
}}}}
unsafe fn local_child_inputs() -> nt_driver_start::LocalChildInputs {
    nt_driver_start::LocalChildInputs::default()
}
unsafe fn trace_queued_callback_root_failure(
    stage: &str, _: &[QueuedCallbackSelector], _: Option<&()>,
) {
    log(format!("root-failure:{stage}"));
}

/// The parked-turn owner also holds an AddDevice turn, unused by these cases.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum RootAddDeviceOwner {}
struct ExecutorLocal { parked_turns: &'static ParkedTurnSignals }
static ROOT_PARKED_TURN_SIGNALS: ParkedTurnSignals = ParkedTurnSignals::new();
static ROOT_LOCAL: ExecutorLocal = ExecutorLocal { parked_turns: &ROOT_PARKED_TURN_SIGNALS };
fn root_parked_turn_signals() -> &'static ParkedTurnSignals { &ROOT_PARKED_TURN_SIGNALS }
/// Root runs the harness, so it holds the witness.
struct RootSchedulingWitness;
fn root_scheduling_witness() -> Option<RootSchedulingWitness> { Some(RootSchedulingWitness) }
fn root_publisher() -> ParkedTurnPublisher { ParkedTurnPublisher::for_root(&RootSchedulingWitness) }
fn local() -> &'static ExecutorLocal { &ROOT_LOCAL }
"#;

const MODEL_STUBS: &str = r#"
pub mod peer_registry { pub use crate::component_scheduler::PeerRoute; }
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NestedChildRedrive { Progressed, Waiting, OwnedPending, Uncertain }
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Lane { pub index: u32, pub generation: u64 }
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LaneDispatchIdentity { pub lane: Lane, pub epoch: u64 }
impl LaneDispatchIdentity {
    pub fn lane(self) -> Lane { self.lane }
    pub fn epoch(self) -> u64 { self.epoch }
}
"#;

const CASES: &str = r#"
const Q: usize = 2;
const N: usize = 4;

fn identity(index: usize, reply: u64) -> component_scheduler::ChildWorkPhysicalIdentity {
    component_scheduler::ChildWorkPhysicalIdentity {
        route: component_scheduler::PeerRoute(index as u64),
        dispatch: LaneDispatchIdentity {
            lane: Lane { index: 30 + index as u32, generation: 9 }, epoch: 40 + index as u64,
        },
        reply_cap: reply, tcb: 50, pml4: 60, shared_va: 0,
    }
}

fn key(index: usize, head: u64) -> QueueEntryKey { QueueEntryKey::new(driver(index), head, 0x77) }

/// Claim, enter and retain a stopped callback exactly as the drain does: the provider
/// publishes one ring entry and the root claims it.
unsafe fn park(index: usize, reply: u64) -> QueuedCallbackSelector {
    let ring = hosted_work_queue_admission(driver(index).exec_shared_va);
    ring.publish(ring.reserve().unwrap()).unwrap();
    let ready = ring.claim_ready().expect("one published entry");
    let key = key(index, ready.sequence());
    let entry = QueueEntry { kind: 1, work_item: 0x77, routine: 0x1000, arg0: 0, arg1: 0 };
    assert!(claim(index, key, entry, 0), "claim lane {index}");
    assert!(record_admission(index, key, ready), "admission lane {index}");
    assert!(enter(index, key).is_some(), "enter lane {index}");
    assert_eq!(retain_pump(index, key, component_scheduler::HostedPumpRestore::ChildWorkReady {
        identity: identity(index, reply), parent: Box::new(reply + 1000),
    }), Some(RetainedCallback::Parked));
    match queued_callback_root_action() {
        Some(QueuedCallbackRootAction::NeedsChild(selector)) => selector,
        _ => panic!("lane {index} is the newest drivable callback"),
    }
}

fn reset() {
    unsafe {
        (&mut *core::ptr::addr_of_mut!(CLAIMS)).clear();
        *core::ptr::addr_of_mut!(ROOT_RETIREMENT_WATCHES) = RootChildRetirementWatches::new();
    }
    LOG.lock().unwrap().clear();
    OUT.lock().unwrap().clear();
    RINGS.lock().unwrap().clear();
    *CONNECT_LANE.lock().unwrap() = None;
    unsafe { *core::ptr::addr_of_mut!(SHARED) = [[0; 2]; 8]; }
    PHYSICAL_BOUND.store(true, Ordering::Relaxed);
    *IDENTITY_FAILS.lock().unwrap() = None;
    *driver_launch::FILE_QUARANTINED.lock().unwrap() = None;
    local().parked_turns.queued_callback_exclusive.store(false, Ordering::Release);
    component_scheduler::RESUMES.store(0, Ordering::Relaxed);
    component_scheduler::RETRIES.store(0, Ordering::Relaxed);
    *component_scheduler::NEXT_STOP.lock().unwrap() = None;
    FILE_RETRY_PENDING.store(false, Ordering::Relaxed);
    FILE_UNREADY_PENDING.store(false, Ordering::Relaxed);
    FILE_AWAITING_CHILD.store(false, Ordering::Relaxed);
    NEWEST_FILE_ROW.store(1, Ordering::Relaxed);
    HOOK_CHILD_PARENT_FILE_ROW.store(0, Ordering::Relaxed);
    HOOK_CHILD_WORKER_READY.store(true, Ordering::Relaxed);
    UNRELATED_GENERIC_READY.store(false, Ordering::Relaxed);
    HOOK_CHILD_PREENTRY_REFUSAL.store(false, Ordering::Relaxed);
    SERVICE_WAIT_REQUEST_STEPS.store(0, Ordering::Relaxed);
    service_sec_image::NO_MEMBER.store(0, Ordering::Relaxed);
    service_sec_image::REFUSE.store(false, Ordering::Relaxed);
    component_scheduler::SERVICE_EPOCH.store(0, Ordering::Relaxed);
    component_scheduler::RETRY_WAKES.store(false, Ordering::Relaxed);
    component_scheduler::PARKED_WAIT_READY.store(false, Ordering::Relaxed);
}

fn settled(settlement: ConnectPumpSettlement) -> &'static str {
    match settlement {
        ConnectPumpSettlement::Settled => "settled",
        ConnectPumpSettlement::AwaitingLocalChild => "awaiting-local-child",
        ConnectPumpSettlement::RetryableRestore => "retryable-restore",
        ConnectPumpSettlement::Retained => "retained",
        ConnectPumpSettlement::Blocked => "blocked",
        ConnectPumpSettlement::Fault(fault) => std::str::from_utf8(fault.reason()).unwrap(),
    }
}

/// Boot 49206702146: the newer Hook File row owns an ACKed receive-only retry, while the
/// enclosing queued callback still asks for a child. The File retry must run first; a new
/// child request cannot consume the same root turn while its exact next Call is already ready.
#[test]
fn ready_file_above_queued_callback_floor_runs_before_another_child_step() {
    let _guard = TEST_LOCK.lock().unwrap_or_else(|poison| poison.into_inner());
    reset();
    unsafe {
        let selector = park(Q, 79);
        assert_eq!(queued_callback_file_floor(selector), Some(0));
        FILE_RETRY_PENDING.store(true, Ordering::Relaxed);
        let _ = settle_queued_callbacks();
        let log = LOG.lock().unwrap().clone();
        let file = log.iter().position(|event| event == "file-retry")
            .expect("the exact newer File retry was skipped");
        let child = log.iter().position(|event| event == "child-step")
            .expect("the queued callback still needs its child after File settlement");
        assert!(file < child, "the queued child ran before its newer File owner: {log:?}");
    }
}

/// Boot 49245858181: the newer Hook File row could not run itself, while a ready Hook source
/// created above this callback's floor needed its one retained child step. Returning Retained
/// on the unready File row before that step leaves both owners parked indefinitely.
#[test]
fn unready_newer_file_allows_its_ready_hook_child() {
    let _guard = TEST_LOCK.lock().unwrap_or_else(|poison| poison.into_inner());
    reset();
    unsafe {
        let selector = park(Q, 79);
        assert_eq!(queued_callback_file_floor(selector), Some(0));
        FILE_UNREADY_PENDING.store(true, Ordering::Relaxed);
        HOOK_CHILD_PARENT_FILE_ROW.store(1, Ordering::Relaxed);
        UNRELATED_GENERIC_READY.store(true, Ordering::Relaxed);
        let _ = settle_queued_callbacks();
        let log = LOG.lock().unwrap().clone();
        assert!(log.iter().any(|event| event == "hook-child"),
            "the queued child never advanced the unready Hook source: {log:?}");
        assert!(!FILE_UNREADY_PENDING.load(Ordering::Relaxed),
            "the newer File row still waits after its Hook child ran");
        assert!(!log.iter().any(|event| event == "unrelated-child"),
            "generic work consumed the callback's exact Hook child step: {log:?}");
    }
}

#[test]
fn unready_newer_file_without_its_hook_child_remains_retained() {
    let _guard = TEST_LOCK.lock().unwrap_or_else(|poison| poison.into_inner());
    reset();
    unsafe {
        let _selector = park(Q, 79);
        FILE_UNREADY_PENDING.store(true, Ordering::Relaxed);
        assert_eq!(settled(settle_queued_callbacks()), "retained");
        assert!(!LOG.lock().unwrap().iter().any(|event| event == "child-step"));
    }
}

#[test]
fn ready_hook_child_of_older_file_cannot_pass_unready_top_file() {
    let _guard = TEST_LOCK.lock().unwrap_or_else(|poison| poison.into_inner());
    reset();
    unsafe {
        let _selector = park(Q, 79);
        FILE_UNREADY_PENDING.store(true, Ordering::Relaxed);
        NEWEST_FILE_ROW.store(2, Ordering::Relaxed);
        HOOK_CHILD_PARENT_FILE_ROW.store(1, Ordering::Relaxed);
        assert_eq!(settled(settle_queued_callbacks()), "retained");
        assert!(!LOG.lock().unwrap().iter().any(|event| event == "child-step"));
    }
}

#[test]
fn exact_hook_preentry_refusal_keeps_callback_child_unspent() {
    let _guard = TEST_LOCK.lock().unwrap_or_else(|poison| poison.into_inner());
    reset();
    unsafe {
        let _selector = park(Q, 79);
        FILE_UNREADY_PENDING.store(true, Ordering::Relaxed);
        HOOK_CHILD_PARENT_FILE_ROW.store(1, Ordering::Relaxed);
        HOOK_CHILD_PREENTRY_REFUSAL.store(true, Ordering::Relaxed);
        assert_eq!(settled(settle_queued_callbacks()), "awaiting-local-child");
        assert!(FILE_UNREADY_PENDING.load(Ordering::Relaxed));
        HOOK_CHILD_PREENTRY_REFUSAL.store(false, Ordering::Relaxed);
        let _ = settle_queued_callbacks();
        assert!(!FILE_UNREADY_PENDING.load(Ordering::Relaxed));
        assert!(LOG.lock().unwrap().iter().any(|event| event == "hook-child"));
    }
}

#[test]
fn indeterminate_child_quarantines_the_row_without_blocking_the_root() {
    let _guard = TEST_LOCK.lock().unwrap_or_else(|poison| poison.into_inner());
    reset();
    unsafe {
        let selector = park(Q, 79);
        // The root took this callback's turn.
        let mut parked = ParkedTurns::new(root_publisher());
        let turn = selector;
        assert!(watch_queued_callback_root_retirement(selector));
        parked.push_queued_callback(turn);
        assert!(parked_turn_snapshot().queued_callback_exclusive);
        parked.observe_park();
        assert!(parked.receive_blocks(nt_driver_start::ReadyNow::NONE), "a parked turn with unchanged epochs blocks");
        let (retired, quarantined) = queued_callback_settlement_epochs();

        NEXT_STEP_INDETERMINATE.store(true, Ordering::Relaxed);
        let settlement = settle_queued_callbacks();
        assert_eq!(settled(settlement), "settled",
            "an Indeterminate child is local to its row; Blocked ends the service loop");
        assert_eq!(component_scheduler::RESUMES.load(Ordering::Relaxed), 1);

        // The exact claim, pump, Reply and parent stay owned by the row.
        let rows = &*core::ptr::addr_of!(CLAIMS);
        let row = rows[Q].as_ref().expect("the quarantined claim is retained");
        assert!(selector.claim.owns(row) && row.claim.entered(), "claim still entered, never ACKed");
        match &row.continuation {
            QueuedCallbackContinuation::Quarantined { pump, witness } => {
                assert!(matches!(pump,
                    component_scheduler::HostedPumpRestore::ChildWorkQuarantined { reply: 79, parent }
                        if **parent == 1079));
                assert_eq!(*witness, Some(selector.physical), "witness is the authenticated resume");
            }
            other => panic!("row not quarantined: {other:?}"),
        }
        assert!(row.child_step.is_none(), "the consumed step is not re-recorded");

        // The quarantine is the event that wakes the parked turn, exactly once (#382).
        assert_eq!(queued_callback_settlement_epochs(), (retired, quarantined + 1));
        assert!(!parked.receive_blocks(nt_driver_start::ReadyNow::NONE), "the quarantine epoch wakes the parked receive");
        assert!(parked.receive_blocks(nt_driver_start::ReadyNow::NONE), "the wake is consumed");
        assert!(OUT.lock().unwrap().contains("[parked-turn-wake] source=quarantine count=1\n"));

        // It leaves selection and stops owning the root.
        assert!(queued_callback_root_action().is_none());
        assert!(!unsettled_queued_callback(), "a quarantined row must not close root gates");

        // One bounded receipt names the exact claim, lane and Reply.
        let out = OUT.lock().unwrap().clone();
        let expected = format!(
            "[queued-callback-quarantine] claim={Q} seq={} lane={} generation=9 epoch={} reply=79 \
             cause=child-indeterminate\n",
            selector.claim.sequence, 30 + Q, 40 + Q);
        assert_eq!(out.matches("[queued-callback-quarantine]").count(), 1, "{out}");
        assert!(out.contains(&expected), "{out}");

        // Its root turn ends; deferred Calls stay with ingress; exclusivity clears.
        assert!(settle_parked_queued_callback_turn(&mut parked));
        assert!(parked.queued_callbacks().is_empty(), "a quarantined claim no longer owns a root turn");
        assert!(!parked_turn_snapshot().queued_callback_exclusive);
        assert!(queued_callback_root_watch_present_for(selector),
            "the claim stays watched, so no terminal ACK can retire it");

        // No later pass redispatches, retries, or prints again.
        assert_eq!(settled(settle_queued_callbacks()), "settled");
        assert_eq!(component_scheduler::RESUMES.load(Ordering::Relaxed), 1);
        assert_eq!(component_scheduler::RETRIES.load(Ordering::Relaxed), 0);
        assert!(matches!(resume_queued_callback_after_file_settlement(selector),
            QueuedCallbackProgress::Blocked), "a stale selector cannot resume it");
        assert!(matches!((&*core::ptr::addr_of!(CLAIMS))[Q].as_ref().unwrap().continuation,
            QueuedCallbackContinuation::Quarantined { .. }));
        assert_eq!(OUT.lock().unwrap().matches("[queued-callback-quarantine]").count(), 1);
        assert!(!LOG.lock().unwrap().iter().any(|event| event.starts_with("root-failure")),
            "{:?}", LOG.lock().unwrap());
    }
}

/// The parked turn follows only a changed witness of its own claim (#598 class).
#[test]
fn a_refreshed_witness_names_only_the_same_claim() {
    let _guard = TEST_LOCK.lock().unwrap_or_else(|poison| poison.into_inner());
    reset();
    unsafe {
        let turn = park(Q, 79);
        let refreshed = QueuedCallbackSelector { physical: identity(Q, 80), ..turn };
        assert!(refreshed.refreshes(turn), "a new Reply witnesses the same claim");
        assert!(!turn.refreshes(turn), "an unchanged witness is not a refresh");
        let other = park(N, 91);
        let foreign = QueuedCallbackSelector { physical: identity(Q, 80), ..other };
        assert!(!foreign.refreshes(turn), "another claim is never a refresh");
    }
}

#[test]
fn a_quarantined_connect_pump_fences_only_its_exact_port_lane() {
    let _guard = TEST_LOCK.lock().unwrap_or_else(|poison| poison.into_inner());
    reset();
    unsafe {
        let domain = instance_domain_identity(driver(N)).unwrap();
        *CONNECT_LANE.lock().unwrap() = Some((N, domain));
        assert_eq!(lane_admission(N), QueuedCallbackLaneAdmission::Fenced,
            "no work item enters a driver whose CONNECT dispatch stopped for good");
        assert_eq!(lane_admission(Q), QueuedCallbackLaneAdmission::Admit,
            "every other lane keeps running");
        *CONNECT_LANE.lock().unwrap() = Some((N, (domain.0, domain.1 + 1)));
        assert_eq!(lane_admission(N), QueuedCallbackLaneAdmission::Admit,
            "only the exact domain generation is fenced");
    }
}

#[test]
fn unrelated_lane_callback_still_runs_behind_a_quarantined_row() {
    let _guard = TEST_LOCK.lock().unwrap_or_else(|poison| poison.into_inner());
    reset();
    unsafe {
        park(Q, 79);
        NEXT_STEP_INDETERMINATE.store(true, Ordering::Relaxed);
        assert_eq!(settled(settle_queued_callbacks()), "settled");
        // The quarantined lane cannot be claimed again; another provider lane can.
        assert!(pending(Q));
        let entry = QueueEntry { kind: 1, work_item: 0x77, routine: 0x1000, arg0: 0, arg1: 0 };
        assert!(!claim(Q, key(Q, 12), entry, 0), "the quarantined lane is fenced");
        assert_eq!(lane_admission(Q), QueuedCallbackLaneAdmission::Fenced,
            "the drain skips only this lane instead of suspending every provider");
        assert_eq!(lane_admission(N), QueuedCallbackLaneAdmission::Admit);
        let newer = park(N, 91);
        assert!(newer.claim.sequence > 0);
        NEXT_STEP_INDETERMINATE.store(false, Ordering::Relaxed);
        assert_eq!(settled(settle_queued_callbacks()), "settled");
        assert!((&*core::ptr::addr_of!(CLAIMS))[N].is_none(), "the unrelated callback returned");
        assert_eq!(hosted_work_queue_admission(driver(N).exec_shared_va).cursors().retired(), 1,
            "its exact ring slot was acknowledged");
        assert_eq!((*core::ptr::addr_of!(SHARED))[N][1], 1, "and counted as drained");
        assert!(matches!((&*core::ptr::addr_of!(CLAIMS))[Q].as_ref().unwrap().continuation,
            QueuedCallbackContinuation::Quarantined { .. }), "the quarantined row is untouched");
        assert!(!unsettled_queued_callback());
    }
}

/// #382 S3b: a parked row below a quarantined row waits on a child that can never finish. Its
/// work item stays pending, as under a hung driver, while the rest of the system runs: it no
/// longer owns the root, its lane alone is fenced, and an unrelated lane's callback drains.
#[test]
fn an_unrelated_lane_drains_while_a_parent_waits_below_a_quarantined_row() {
    let _guard = TEST_LOCK.lock().unwrap_or_else(|poison| poison.into_inner());
    reset();
    unsafe {
        const P: usize = 1;
        let parent = park(P, 71);
        let child = park(Q, 79);
        assert!(child.claim.sequence > parent.claim.sequence);
        NEXT_STEP_INDETERMINATE.store(true, Ordering::Relaxed);
        assert_eq!(settled(settle_queued_callbacks()), "settled",
            "the parent waiting below the quarantined row must not park the root on it");
        NEXT_STEP_INDETERMINATE.store(false, Ordering::Relaxed);
        assert!(matches!((&*core::ptr::addr_of!(CLAIMS))[P].as_ref().unwrap().continuation,
            QueuedCallbackContinuation::Parked(_)), "the parent keeps its pump and Reply");
        assert!(!unsettled_queued_callback(), "a waiting parent is lane-local");
        assert_eq!(lane_admission(P), QueuedCallbackLaneAdmission::Fenced,
            "only the parent's own lane is fenced; the drain continues to other lanes");
        assert_eq!(lane_admission(N), QueuedCallbackLaneAdmission::Admit);
        park(N, 91);
        assert_eq!(settled(settle_queued_callbacks()), "settled");
        assert!((&*core::ptr::addr_of!(CLAIMS))[N].is_none(), "the unrelated callback returned");
        assert!(matches!((&*core::ptr::addr_of!(CLAIMS))[P].as_ref().unwrap().continuation,
            QueuedCallbackContinuation::Parked(_)), "the waiting parent is untouched");
        let out = OUT.lock().unwrap().clone();
        let expected = format!("[queued-callback-waits-on-quarantined] claim={P} seq={} below={}\n",
            parent.claim.sequence, child.claim.sequence);
        assert!(out.contains(&expected), "{out}");
    }
}

/// #382 S3b: a parked callback whose own child left a File row nested above its floor, and that
/// row quarantined, can never resume. It waits lane-local, as under a hung driver: it does not
/// own the root, its lane alone is fenced, and an unrelated lane's callback drains.
#[test]
fn an_unrelated_lane_drains_while_a_callback_waits_below_a_quarantined_file_row() {
    let _guard = TEST_LOCK.lock().unwrap_or_else(|poison| poison.into_inner());
    reset();
    unsafe {
        const P: usize = 1;
        let parent = park(P, 71);
        *driver_launch::FILE_QUARANTINED.lock().unwrap() = Some(5);
        assert_eq!(settled(settle_queued_callbacks()), "settled",
            "a callback waiting below a quarantined File row must not park the root on it");
        assert!(matches!((&*core::ptr::addr_of!(CLAIMS))[P].as_ref().unwrap().continuation,
            QueuedCallbackContinuation::Parked(_)), "the callback keeps its pump and Reply");
        assert!(!unsettled_queued_callback(), "a waiting callback is lane-local");
        assert_eq!(lane_admission(P), QueuedCallbackLaneAdmission::Fenced);
        assert_eq!(lane_admission(N), QueuedCallbackLaneAdmission::Admit);
        // The unrelated callback's floor is above the quarantined File row.
        let ring = hosted_work_queue_admission(driver(N).exec_shared_va);
        ring.publish(ring.reserve().unwrap()).unwrap();
        let ready = ring.claim_ready().expect("one published entry");
        let other = key(N, ready.sequence());
        let entry = QueueEntry { kind: 1, work_item: 0x77, routine: 0x1000, arg0: 0, arg1: 0 };
        assert!(claim(N, other, entry, 5));
        assert!(record_admission(N, other, ready));
        assert!(enter(N, other).is_some());
        assert_eq!(retain_pump(N, other, component_scheduler::HostedPumpRestore::ChildWorkReady {
            identity: identity(N, 91), parent: Box::new(1091),
        }), Some(RetainedCallback::Parked));
        assert_eq!(settled(settle_queued_callbacks()), "settled");
        assert!((&*core::ptr::addr_of!(CLAIMS))[N].is_none(), "the unrelated callback returned");
        assert!(matches!((&*core::ptr::addr_of!(CLAIMS))[P].as_ref().unwrap().continuation,
            QueuedCallbackContinuation::Parked(_)), "the waiting callback is untouched");
        let out = OUT.lock().unwrap().clone();
        let expected = format!(
            "[queued-callback-waits-on-quarantined-file] claim={P} seq={} floor=0\n",
            parent.claim.sequence);
        assert_eq!(out.matches(&expected).count(), 1, "{out}");
    }
}

/// Drive a parked callback whose child returns, under a refusal of its terminal, and prove the
/// row quarantines locally: a refused terminal has no native event that could ever retry it.
unsafe fn refused_terminal_quarantines(cause: &str, refuse: impl FnOnce()) {
    let selector = park(Q, 79);
    refuse();
    let mut parked = ParkedTurns::new(root_publisher());
    assert!(watch_queued_callback_root_retirement(selector));
    parked.push_queued_callback(selector);
    parked.observe_park();
    let (retired, quarantined) = queued_callback_settlement_epochs();
    let ring = hosted_work_queue_admission(driver(Q).exec_shared_va).cursors();

    assert_eq!(settled(settle_queued_callbacks()), "settled",
        "a refused terminal is local to its row; Blocked ends the service loop");
    assert_eq!(component_scheduler::RESUMES.load(Ordering::Relaxed), 1);
    let row = (&*core::ptr::addr_of!(CLAIMS))[Q].as_ref().expect("the claim is retained");
    assert!(selector.claim.owns(row) && row.claim.entered(), "the claim was never acknowledged");
    match &row.continuation {
        QueuedCallbackContinuation::Quarantined { pump, witness } => {
            assert!(matches!(pump, component_scheduler::HostedPumpRestore::Restored(
                component_scheduler::PumpResult { reply_cap: 79, completed: true })));
            assert_eq!(*witness, Some(selector.physical));
        }
        other => panic!("{cause}: row not quarantined: {other:?}"),
    }
    assert_eq!(hosted_work_queue_admission(driver(Q).exec_shared_va).cursors(), ring,
        "{cause}: the ring is untouched");
    assert_eq!((*core::ptr::addr_of!(SHARED))[Q][1], 0, "{cause}: nothing drained");

    // The quarantine wakes and ends the parked turn; the row leaves selection for good.
    assert_eq!(queued_callback_settlement_epochs(), (retired, quarantined + 1));
    assert!(!parked.receive_blocks(nt_driver_start::ReadyNow::NONE));
    assert!(settle_parked_queued_callback_turn(&mut parked));
    assert!(parked.queued_callbacks().is_empty());
    assert!(queued_callback_root_action().is_none());
    assert!(!unsettled_queued_callback());
    assert_eq!(lane_admission(Q), QueuedCallbackLaneAdmission::Fenced);

    // One bounded receipt names the exact claim and the refusal.
    let out = OUT.lock().unwrap().clone();
    let expected = format!(
        "[queued-callback-quarantine] claim={Q} seq={} lane={} generation=9 epoch={} reply=79 \
         cause={cause}\n",
        selector.claim.sequence, 30 + Q, 40 + Q);
    assert_eq!(out.matches("[queued-callback-quarantine]").count(), 1, "{out}");
    assert!(out.contains(&expected), "{out}");

    // No later pass retries the ACK or prints again.
    assert_eq!(settled(settle_queued_callbacks()), "settled");
    assert_eq!(component_scheduler::RESUMES.load(Ordering::Relaxed), 1);
    assert_eq!(OUT.lock().unwrap().matches("[queued-callback-quarantine]").count(), 1);
}

/// The ring this claim was admitted from is gone: the ACK's CAS is refused (#652).
#[test]
fn a_refused_terminal_ack_quarantines_and_names_the_refusal() {
    let _guard = TEST_LOCK.lock().unwrap_or_else(|poison| poison.into_inner());
    reset();
    unsafe { refused_terminal_quarantines("ring-wrong-claim", || replace_ring(Q)); }
}

/// The returned callback's source is no longer the exact physical binding the claim had.
#[test]
fn an_unbound_terminal_quarantines_before_any_ack() {
    let _guard = TEST_LOCK.lock().unwrap_or_else(|poison| poison.into_inner());
    reset();
    unsafe {
        refused_terminal_quarantines("physical-unbound",
            || PHYSICAL_BOUND.store(false, Ordering::Relaxed));
    }
}

/// #382 S3a: a resumed callback that stops on a pump the queue owner can never drive again
/// (no child to run and no retry to take, or no child identity to select it by) used to be put
/// back Parked and reported Blocked, which stopped the service loop. It is quarantined in its
/// row, named, and the root keeps serving.
unsafe fn undrivable_resume_quarantines(stop: &'static str, cause: &str) {
    let selector = park(Q, 79);
    *component_scheduler::NEXT_STOP.lock().unwrap() = Some(stop);
    assert_eq!(settled(settle_queued_callbacks()), "settled", "{stop}: the row is local");
    let row = (&*core::ptr::addr_of!(CLAIMS))[Q].as_ref().expect("the row is retained");
    assert!(selector.claim.owns(row) && row.claim.entered(), "{stop}: never ACKed");
    match &row.continuation {
        QueuedCallbackContinuation::Quarantined { witness, .. } =>
            assert_eq!(*witness, Some(selector.physical), "{stop}"),
        other => panic!("{stop}: row not quarantined: {other:?}"),
    }
    assert!(!unsettled_queued_callback(), "{stop}: the row no longer owns the root");
    assert!(queued_callback_root_action().is_none(), "{stop}");
    let out = OUT.lock().unwrap().clone();
    assert!(out.contains(&format!(" cause={cause}\n")), "{stop}: {out}");
    assert_eq!(out.matches("[queued-callback-quarantine]").count(), 1, "{out}");
}

#[test]
fn a_callback_stopped_on_its_own_service_wait_retains_until_exact_wake() {
    let _guard = TEST_LOCK.lock().unwrap_or_else(|poison| poison.into_inner());
    reset();
    unsafe {
        let selector = park(Q, 79);
        let step = service_sec_image::NestedChildStep { ran: true, indeterminate: false };
        assert!(matches!(record_queued_callback_child_step(selector, step),
            QueuedCallbackProgress::RecordedStep));
        *component_scheduler::NEXT_STOP.lock().unwrap() = Some("dispatch-wait");
        expect_progress(resume_queued_callback_after_file_settlement(selector), "PendingRestore");
        let row = (&*core::ptr::addr_of!(CLAIMS))[Q].as_ref().expect("wait row retained");
        assert_eq!(row.continuation.occupancy(), QueuedCallbackOccupancy::Parked);
        assert!(selector.claim.owns(row) && row.claim.entered());
        assert!(matches!(&row.continuation, QueuedCallbackContinuation::Parked(
            component_scheduler::HostedPumpRestore::ParkedDispatchWait {
                reply: 79, parent, .. }) if **parent == 1079));
        assert!(unsettled_queued_callback(), "the wait still owns the root");
        assert!(matches!(queued_callback_root_action(),
            Some(QueuedCallbackRootAction::ServiceOwnedWait(current)) if current == selector),
            "the exact unACKed wait may be serviced without restoring the callback");
        assert!(settle_unselectable_queued_callback().is_none(), "an exact wait stays live");
        assert_eq!(component_scheduler::RETRIES.load(Ordering::Relaxed), 0);
        component_scheduler::PARKED_WAIT_READY.store(true, Ordering::Relaxed);
        let mut stale_claim = selector;
        stale_claim.claim.sequence += 1;
        let mut stale_generation = selector;
        stale_generation.physical.dispatch.lane.generation += 1;
        let mut stale_dispatch = selector;
        stale_dispatch.physical.dispatch.epoch += 1;
        let mut stale_reply = selector;
        stale_reply.physical.reply_cap += 1;
        for stale in [stale_claim, stale_generation, stale_dispatch, stale_reply] {
            assert!(matches!(resume_queued_callback_after_file_settlement(stale),
                QueuedCallbackProgress::Blocked), "stale owner cannot consume the wake");
        }
        assert_eq!(component_scheduler::RETRIES.load(Ordering::Relaxed), 0);
        let retry = match queued_callback_root_action() {
            Some(QueuedCallbackRootAction::RetryRestore(retry)) => retry,
            _ => panic!("the exact wake selects the retained receive"),
        };
        assert!(retry == selector, "the wake must not select another queue claim");
        expect_progress(resume_queued_callback_after_file_settlement(retry), "Completed");
        assert!((&*core::ptr::addr_of!(CLAIMS))[Q].is_none(), "one terminal ACK retires the row");
        assert_eq!(component_scheduler::RETRIES.load(Ordering::Relaxed), 1);
        assert!(queued_callback_root_action().is_none());
        assert!(matches!(resume_queued_callback_after_file_settlement(retry),
            QueuedCallbackProgress::Blocked), "a duplicate retry has no owner");
        assert_eq!(component_scheduler::RETRIES.load(Ordering::Relaxed), 1);
    }
}

/// Boot 49560358098: the Port Hook's unACKed service wait is waiting for a
/// newer File row, whose exact class child has no selectable worker yet. The
/// root must prepare an independent worker and drive that child without
/// spending a callback child step or ACKing the Port Hook Reply.
#[test]
fn service_wait_newer_file_prepares_and_drives_its_exact_class_child() {
    let _guard = TEST_LOCK.lock().unwrap_or_else(|poison| poison.into_inner());
    reset();
    unsafe {
        let selector = park(Q, 79);
        let step = service_sec_image::NestedChildStep { ran: true, indeterminate: false };
        assert!(matches!(record_queued_callback_child_step(selector, step),
            QueuedCallbackProgress::RecordedStep));
        *component_scheduler::NEXT_STOP.lock().unwrap() = Some("dispatch-wait");
        expect_progress(resume_queued_callback_after_file_settlement(selector), "PendingRestore");
        assert_eq!(queued_callback_file_floor(selector), Some(0));
        FILE_UNREADY_PENDING.store(true, Ordering::Relaxed);
        NEWEST_FILE_ROW.store(1, Ordering::Relaxed);
        HOOK_CHILD_PARENT_FILE_ROW.store(1, Ordering::Relaxed);
        HOOK_CHILD_WORKER_READY.store(false, Ordering::Relaxed);
        UNRELATED_GENERIC_READY.store(true, Ordering::Relaxed);

        let _ = settle_queued_callbacks();
        let _ = settle_queued_callbacks();
        let log = LOG.lock().unwrap().clone();
        let prepared = log.iter().position(|event| event == "hook-prepare")
            .expect("the exact child never prepared an independent class worker");
        let entered = log.iter().position(|event| event == "hook-child")
            .expect("the exact class child never entered after worker preparation");
        assert!(prepared < entered, "class dispatch preceded worker preparation: {log:?}");
        assert!(!log[..entered].iter().any(|event| event == "unrelated-child"),
            "unrelated generic work passed the retained File owner: {log:?}");
        assert!(!FILE_UNREADY_PENDING.load(Ordering::Relaxed),
            "the exact class child did not advance its File parent");
        assert!(matches!(queued_callback_root_action(),
            Some(QueuedCallbackRootAction::ServiceOwnedWait(current)) if current == selector));
        assert!(!(&*core::ptr::addr_of!(ROOT_RETIREMENT_WATCHES)).watched(selector.claim));
        assert_eq!(component_scheduler::RETRIES.load(Ordering::Relaxed), 0,
            "the unACKed callback Reply was restored");
        assert!(!component_scheduler::PARKED_WAIT_READY.load(Ordering::Relaxed),
            "the child must not ACK the Port Hook's service wait");
    }
}

/// Boot 52016732388 (#1229): the mount manager's work item waited for its own file request.
/// Only the root runs that request, no other lane was active, and the root waited for ever.
#[test]
fn a_service_wait_runs_the_request_it_waits_for() {
    let _guard = TEST_LOCK.lock().unwrap_or_else(|poison| poison.into_inner());
    reset();
    unsafe {
        let selector = park(Q, 79);
        let step = service_sec_image::NestedChildStep { ran: true, indeterminate: false };
        assert!(matches!(record_queued_callback_child_step(selector, step),
            QueuedCallbackProgress::RecordedStep));
        *component_scheduler::NEXT_STOP.lock().unwrap() = Some("dispatch-wait");
        expect_progress(resume_queued_callback_after_file_settlement(selector), "PendingRestore");
        SERVICE_WAIT_REQUEST_STEPS.store(3, Ordering::Relaxed);
        assert_eq!(settled(settle_queued_callbacks()), "settled",
            "the callback's own request was left for another event");
        let log = LOG.lock().unwrap().clone();
        assert_eq!(log.iter().filter(|event| *event == "request-step").count(), 3, "{log:?}");
        assert_eq!(component_scheduler::RETRIES.load(Ordering::Relaxed), 1,
            "the callback resumes once, after its wait is answered");
    }
}

/// A step that made no provable progress leaves the callback waiting; it neither spins nor
/// quarantines the callback, whose own Reply is untouched.
#[test]
fn a_service_wait_whose_request_cannot_move_stays_retained() {
    let _guard = TEST_LOCK.lock().unwrap_or_else(|poison| poison.into_inner());
    for uncertain in [false, true] {
        reset();
        unsafe {
            let selector = park(Q, 79);
            let step = service_sec_image::NestedChildStep { ran: true, indeterminate: false };
            assert!(matches!(record_queued_callback_child_step(selector, step),
                QueuedCallbackProgress::RecordedStep));
            *component_scheduler::NEXT_STOP.lock().unwrap() = Some("dispatch-wait");
            expect_progress(resume_queued_callback_after_file_settlement(selector), "PendingRestore");
            LOG.lock().unwrap().clear();
            NEXT_STEP_INDETERMINATE.store(uncertain, Ordering::Relaxed);
            let settlement = settled(settle_queued_callbacks());
            NEXT_STEP_INDETERMINATE.store(false, Ordering::Relaxed);
            assert_eq!(settlement, "retained");
            let log = LOG.lock().unwrap().clone();
            assert_eq!(log.iter().filter(|event| *event == "child-step").count(), 1, "{log:?}");
            assert!(matches!(queued_callback_root_action(),
                Some(QueuedCallbackRootAction::ServiceOwnedWait(current)) if current == selector));
            assert_eq!(component_scheduler::RETRIES.load(Ordering::Relaxed), 0);
        }
    }
}

#[test]
fn service_wait_newer_file_refuses_an_unrelated_class_child() {
    let _guard = TEST_LOCK.lock().unwrap_or_else(|poison| poison.into_inner());
    reset();
    unsafe {
        let selector = park(Q, 79);
        let step = service_sec_image::NestedChildStep { ran: true, indeterminate: false };
        assert!(matches!(record_queued_callback_child_step(selector, step),
            QueuedCallbackProgress::RecordedStep));
        *component_scheduler::NEXT_STOP.lock().unwrap() = Some("dispatch-wait");
        expect_progress(resume_queued_callback_after_file_settlement(selector), "PendingRestore");
        FILE_UNREADY_PENDING.store(true, Ordering::Relaxed);
        NEWEST_FILE_ROW.store(2, Ordering::Relaxed);
        HOOK_CHILD_PARENT_FILE_ROW.store(1, Ordering::Relaxed);
        HOOK_CHILD_WORKER_READY.store(false, Ordering::Relaxed);
        assert_eq!(settled(settle_queued_callbacks()), "retained");
        let log = LOG.lock().unwrap().clone();
        assert!(!log.iter().any(|event| event == "hook-prepare" || event == "hook-child"),
            "an unrelated class child claimed the top File owner: {log:?}");
        assert!(FILE_UNREADY_PENDING.load(Ordering::Relaxed));
        assert!(matches!(queued_callback_root_action(),
            Some(QueuedCallbackRootAction::ServiceOwnedWait(current)) if current == selector));
        assert_eq!(component_scheduler::RETRIES.load(Ordering::Relaxed), 0);
    }
}

#[test]
fn service_wait_newer_file_preentry_refusal_keeps_child_and_reply() {
    let _guard = TEST_LOCK.lock().unwrap_or_else(|poison| poison.into_inner());
    reset();
    unsafe {
        let selector = park(Q, 79);
        let step = service_sec_image::NestedChildStep { ran: true, indeterminate: false };
        assert!(matches!(record_queued_callback_child_step(selector, step),
            QueuedCallbackProgress::RecordedStep));
        *component_scheduler::NEXT_STOP.lock().unwrap() = Some("dispatch-wait");
        expect_progress(resume_queued_callback_after_file_settlement(selector), "PendingRestore");
        FILE_UNREADY_PENDING.store(true, Ordering::Relaxed);
        HOOK_CHILD_PARENT_FILE_ROW.store(1, Ordering::Relaxed);
        HOOK_CHILD_WORKER_READY.store(false, Ordering::Relaxed);
        HOOK_CHILD_PREENTRY_REFUSAL.store(true, Ordering::Relaxed);
        assert_eq!(settled(settle_queued_callbacks()), "retained");
        let log = LOG.lock().unwrap().clone();
        assert!(log.iter().any(|event| event == "hook-refused"),
            "the exact child refusal was never observed: {log:?}");
        assert!(!log.iter().any(|event| event == "hook-prepare" || event == "hook-child"));
        assert!(FILE_UNREADY_PENDING.load(Ordering::Relaxed));
        assert!(matches!(queued_callback_root_action(),
            Some(QueuedCallbackRootAction::ServiceOwnedWait(current)) if current == selector));
        assert!(!(&*core::ptr::addr_of!(ROOT_RETIREMENT_WATCHES)).watched(selector.claim));
        assert_eq!(component_scheduler::RETRIES.load(Ordering::Relaxed), 0);
    }
}

#[test]
fn parked_wait_and_newer_file_child_take_retained_receive_without_callback_watch() {
    let _guard = TEST_LOCK.lock().unwrap_or_else(|poison| poison.into_inner());
    reset();
    unsafe {
        let selector = park(Q, 79);
        let step = service_sec_image::NestedChildStep { ran: true, indeterminate: false };
        assert!(matches!(record_queued_callback_child_step(selector, step),
            QueuedCallbackProgress::RecordedStep));
        *component_scheduler::NEXT_STOP.lock().unwrap() = Some("dispatch-wait");
        expect_progress(resume_queued_callback_after_file_settlement(selector), "PendingRestore");
        assert!(matches!(queued_callback_root_action(),
            Some(QueuedCallbackRootAction::ServiceOwnedWait(current)) if current == selector));
        FILE_AWAITING_CHILD.store(true, Ordering::Relaxed);
        assert_eq!(settled(settle_queued_callbacks()), "retained",
            "an unACKed callback wait cannot open a callback child receive turn");
        assert!(LOG.lock().unwrap().iter().any(|event| event == "file-awaiting-child"));
        assert!(!(&*core::ptr::addr_of!(ROOT_RETIREMENT_WATCHES)).watched(selector.claim),
            "the callback has no terminal ACK to watch before its own wait ACK");
        assert_eq!(component_scheduler::RETRIES.load(Ordering::Relaxed), 0);
    }
}

#[test]
fn new_service_wait_after_callback_restore_takes_retained_receive() {
    let _guard = TEST_LOCK.lock().unwrap_or_else(|poison| poison.into_inner());
    reset();
    unsafe {
        let selector = park(Q, 79);
        let step = service_sec_image::NestedChildStep { ran: true, indeterminate: false };
        assert!(matches!(record_queued_callback_child_step(selector, step),
            QueuedCallbackProgress::RecordedStep));
        *component_scheduler::NEXT_STOP.lock().unwrap() = Some("dispatch-wait");
        assert_eq!(settled(settle_queued_callbacks()), "retained",
            "the newly parked wait needs its own ACK before a callback restore turn");
        assert!(matches!(queued_callback_root_action(),
            Some(QueuedCallbackRootAction::ServiceOwnedWait(current)) if current == selector));
        assert!(!(&*core::ptr::addr_of!(ROOT_RETIREMENT_WATCHES)).watched(selector.claim));
        assert_eq!(component_scheduler::RETRIES.load(Ordering::Relaxed), 0);
    }
}

#[test]
fn a_callback_stopped_on_an_unretryable_continuation_quarantines_as_unresumable() {
    let _guard = TEST_LOCK.lock().unwrap_or_else(|poison| poison.into_inner());
    reset();
    unsafe { undrivable_resume_quarantines("unretryable", "unresumable"); }
}

/// #714: the first entry keeps its exact parked receive and queue admission until the ACK.
#[test]
fn a_first_entry_stopped_on_its_own_service_wait_stays_parked() {
    let _guard = TEST_LOCK.lock().unwrap_or_else(|poison| poison.into_inner());
    reset();
    unsafe {
        let ring = hosted_work_queue_admission(driver(Q).exec_shared_va);
        ring.publish(ring.reserve().unwrap()).unwrap();
        let ready = ring.claim_ready().expect("one published entry");
        let key = key(Q, ready.sequence());
        let entry = QueueEntry { kind: 1, work_item: 0x77, routine: 0x1000, arg0: 0, arg1: 0 };
        assert!(claim(Q, key, entry, 0));
        assert!(record_admission(Q, key, ready));
        assert!(enter(Q, key).is_some());
        assert_eq!(
            retain_pump(Q, key, component_scheduler::HostedPumpRestore::ParkedDispatchWait {
                ready: false, identity: identity(Q, 79), reply: 79, parent: Box::new(1079),
            }),
            Some(RetainedCallback::Parked),
        );
        let row = (&*core::ptr::addr_of!(CLAIMS))[Q].as_ref().expect("the row is retained");
        assert_eq!(row.continuation.occupancy(), QueuedCallbackOccupancy::Parked);
        match &row.continuation {
            QueuedCallbackContinuation::Parked(pump) => {
                assert!(matches!(pump, component_scheduler::HostedPumpRestore::ParkedDispatchWait {
                    reply: 79, parent, .. } if **parent == 1079), "the pump stays in its row");
            }
            other => panic!("not parked: {other:?}"),
        }
        assert!(row.claim.entered(), "never ACKed");
        assert!(unsettled_queued_callback());
        assert_eq!(lane_admission(Q), QueuedCallbackLaneAdmission::SettleFirst);
        assert!(matches!(queued_callback_root_action(),
            Some(QueuedCallbackRootAction::ServiceOwnedWait(_))));
        assert!(settle_unselectable_queued_callback().is_none());
        assert!(!OUT.lock().unwrap().contains("[queued-callback-quarantine]"));
    }
}

/// #382 S3a: the provider of a parked row was relaunched or torn down (its route no longer
/// resolves to the row's thread). The root could never select the row again, yet it owned the
/// root: every settlement returned Retained, a silent stall. It is quarantined and named.
#[test]
fn a_parked_row_whose_provider_changed_quarantines_as_physical_unbound() {
    let _guard = TEST_LOCK.lock().unwrap_or_else(|poison| poison.into_inner());
    for check in [IdentityCheck::InstanceGone, IdentityCheck::Domain, IdentityCheck::Route,
        IdentityCheck::Thread, IdentityCheck::Source]
    {
        reset();
        unsafe {
            let selector = park(Q, 79);
            *IDENTITY_FAILS.lock().unwrap() = Some(check);
            assert_eq!(settled(settle_queued_callbacks()), "settled", "{check:?}");
            let row = (&*core::ptr::addr_of!(CLAIMS))[Q].as_ref().expect("the row is retained");
            assert!(selector.claim.owns(row) && row.claim.entered(), "{check:?}: never ACKed");
            assert_eq!(row.continuation.occupancy(), QueuedCallbackOccupancy::Quarantined,
                "{check:?}");
            assert!(!unsettled_queued_callback(), "{check:?}");
            assert_eq!(component_scheduler::RESUMES.load(Ordering::Relaxed), 0,
                "{check:?}: nothing resumed the stale pump");
            let out = OUT.lock().unwrap().clone();
            let name = std::str::from_utf8(check.name()).unwrap();
            assert!(out.contains(&format!(" cause=physical-unbound check={name}\n")),
                "{check:?}: {out}");
        }
    }
}

/// #382 S3a: a parked row's pump holds its lane's Reply, so neither the lane's active dispatch
/// nor its Reply can move under it. If one did, the root's own records disagree: the loop
/// stops under its own name, after a receipt naming the check, and the row is left untouched.
#[test]
fn a_parked_rows_dispatch_or_reply_drift_stops_under_its_own_name() {
    let _guard = TEST_LOCK.lock().unwrap_or_else(|poison| poison.into_inner());
    for check in [IdentityCheck::Dispatch, IdentityCheck::Reply] {
        reset();
        unsafe {
            let selector = park(Q, 79);
            *IDENTITY_FAILS.lock().unwrap() = Some(check);
            assert_eq!(settled(settle_queued_callbacks()), "queued-callback-identity-drift",
                "{check:?}");
            let row = (&*core::ptr::addr_of!(CLAIMS))[Q].as_ref().expect("the row is retained");
            assert_eq!(row.continuation.occupancy(), QueuedCallbackOccupancy::Parked,
                "{check:?}: the row is not contained");
            let out = OUT.lock().unwrap().clone();
            let name = std::str::from_utf8(check.name()).unwrap();
            assert!(out.contains(&format!(
                "[queued-callback-identity-drift] claim={Q} seq={} check={name}\n",
                selector.claim.sequence)), "{check:?}: {out}");
        }
    }
}

/// #382 S3a: a child step the root ran for a row that no longer takes it is an orphan. It went
/// to a global list that fenced every provider for good (a silent stall). Now the receipt names
/// the claim and stage, and the settlement stops the loop under queued-callback-orphaned.
#[test]
fn an_orphaned_child_step_is_a_named_stop() {
    let _guard = TEST_LOCK.lock().unwrap_or_else(|poison| poison.into_inner());
    reset();
    unsafe {
        let selector = park(Q, 79);
        let first = service_sec_image::NestedChildStep { ran: true, indeterminate: false };
        assert!(matches!(record_queued_callback_child_step(selector, first),
            QueuedCallbackProgress::RecordedStep));
        // A second step for the same row: the row already holds one.
        let second = service_sec_image::NestedChildStep { ran: true, indeterminate: false };
        assert!(matches!(record_queued_callback_child_step(selector, second),
            QueuedCallbackProgress::Fault(QueueFault::Orphaned(OrphanStage::ChildStep))));
        let out = OUT.lock().unwrap().clone();
        assert!(out.contains(&format!(
            "[queued-callback-orphaned] claim={Q} seq={} stage=child-step\n",
            selector.claim.sequence)), "{out}");
        assert!(unsettled_queued_callback(), "the row itself still owns the root");
    }
}

/// #382 S3a: a first entry whose reserved row is gone has no settlement to stop through: the
/// drain fails fast, after its receipt, so the panic is never the only evidence.
#[test]
fn an_orphaned_first_entry_fails_fast_after_its_receipt() {
    let _guard = TEST_LOCK.lock().unwrap_or_else(|poison| poison.into_inner());
    reset();
    let key = key(Q, 1);
    let panicked = std::panic::catch_unwind(|| unsafe {
        retain_pump(Q, key, component_scheduler::HostedPumpRestore::ChildWorkReady {
            identity: identity(Q, 79), parent: Box::new(1079),
        })
    });
    let message = panicked.expect_err("an orphaned entry must not return");
    let message = message.downcast_ref::<String>().cloned()
        .or_else(|| message.downcast_ref::<&str>().map(|text| text.to_string()))
        .unwrap_or_default();
    assert!(message.contains("queued-callback-orphaned stage=entry"), "{message}");
    let out = OUT.lock().unwrap().clone();
    assert!(out.contains(&format!("[queued-callback-orphaned] claim={Q} seq=none stage=entry\n")),
        "{out}");
}

/// #382 T3: with no admissible pool member the provider step never runs, on root or anywhere.
/// The row takes back its exact pump and recorded step, the turn stays retained (not Blocked),
/// and its parked receive blocks until a member is released; the next pass runs the step once.
#[test]
fn an_exhausted_pool_retains_the_step_until_a_member_is_released() {
    let _guard = TEST_LOCK.lock().unwrap_or_else(|poison| poison.into_inner());
    reset();
    unsafe {
        let selector = park(Q, 79);
        let mut parked = ParkedTurns::new(root_publisher());
        assert!(watch_queued_callback_root_retirement(selector));
        parked.push_queued_callback(selector);
        service_sec_image::NO_MEMBER.store(1, Ordering::Relaxed);

        assert_eq!(settled(settle_queued_callbacks()), "retained",
            "an exhausted pool is a wait, not a stop");
        assert_eq!(component_scheduler::RESUMES.load(Ordering::Relaxed), 0, "the step never ran");
        let row = (&*core::ptr::addr_of!(CLAIMS))[Q].as_ref().expect("the row is retained");
        assert!(selector.claim.owns(row));
        assert_eq!(row.continuation.occupancy(), QueuedCallbackOccupancy::Parked,
            "the exact pump is back in its row");
        assert!(row.child_step.is_some(), "the recorded step is back in its row");
        assert!(unsettled_queued_callback());

        // Only a member's release wakes the turn: no periodic re-pass.
        parked.observe_park();
        assert!(parked.receive_blocks(nt_driver_start::ReadyNow::NONE),
            "with unchanged epochs the parked receive blocks");
        executor::MEMBER_RELEASES.fetch_add(1, Ordering::Relaxed);
        assert!(!parked.receive_blocks(nt_driver_start::ReadyNow::NONE),
            "a member's release wakes the parked receive");
        assert!(OUT.lock().unwrap().contains("[parked-turn-wake] source=member-release count=1\n"),
            "{}", OUT.lock().unwrap());

        // The woken pass runs the same step exactly once, on a member.
        assert_eq!(settled(settle_queued_callbacks()), "settled");
        assert_eq!(component_scheduler::RESUMES.load(Ordering::Relaxed), 1);
        let log = LOG.lock().unwrap().clone();
        assert_eq!(log.iter().filter(|event| *event == "turn-no-member").count(), 1, "{log:?}");
        assert_eq!(log.iter().filter(|event| *event == "member-turn").count(), 1, "{log:?}");
    }
}

/// #382 T3: a turn refused for any other reason never runs the step on root's stack instead;
/// the row keeps it and the settlement stops under its name.
#[test]
fn a_refused_member_turn_keeps_the_step_and_never_runs_it_inline() {
    let _guard = TEST_LOCK.lock().unwrap_or_else(|poison| poison.into_inner());
    reset();
    unsafe {
        let selector = park(Q, 79);
        let step = service_sec_image::NestedChildStep { ran: true, indeterminate: false };
        assert!(matches!(record_queued_callback_child_step(selector, step),
            QueuedCallbackProgress::RecordedStep));
        service_sec_image::REFUSE.store(true, Ordering::Relaxed);
        assert!(matches!(resume_queued_callback_after_file_settlement(selector),
            QueuedCallbackProgress::Blocked));
        assert_eq!(LOG.lock().unwrap().iter().filter(|event| *event == "turn-refused").count(), 1);
        assert_eq!(component_scheduler::RESUMES.load(Ordering::Relaxed), 0, "the step never ran");
        let row = (&*core::ptr::addr_of!(CLAIMS))[Q].as_ref().expect("the row is retained");
        assert_eq!(row.continuation.occupancy(), QueuedCallbackOccupancy::Parked);
        assert!(row.child_step.is_some());
    }
}

fn expect_progress(progress: QueuedCallbackProgress, expected: &str) {
    let name = match progress {
        QueuedCallbackProgress::PendingRestore => "PendingRestore",
        QueuedCallbackProgress::AwaitingRootService => "AwaitingRootService",
        QueuedCallbackProgress::Blocked => "Blocked",
        QueuedCallbackProgress::NeedsChild => "NeedsChild",
        QueuedCallbackProgress::Completed => "Completed",
        QueuedCallbackProgress::Fault(_) => "Fault",
        QueuedCallbackProgress::Quarantined => "Quarantined",
        QueuedCallbackProgress::InnerFilePending => "InnerFilePending",
        QueuedCallbackProgress::AwaitingLocalChild => "AwaitingLocalChild",
        QueuedCallbackProgress::AwaitingMember => "AwaitingMember",
        QueuedCallbackProgress::RecordedStep => "RecordedStep",
        QueuedCallbackProgress::TerminalFailure(_) => "TerminalFailure",
    };
    let out = OUT.lock().unwrap().clone();
    assert_eq!(name, expected, "{out}");
}

/// #382 C': a member's idle receive retains a scheduler yield. Its retry starts no member turn
/// until root's queued-callback park has run the service it owes (the epoch moved); each retry
/// into the same yield is counted, and past the threshold the row reports a bounded stall.
#[test]
fn a_member_yield_retries_only_after_root_service_and_reports_a_bounded_stall() {
    let _guard = TEST_LOCK.lock().unwrap_or_else(|poison| poison.into_inner());
    reset();
    unsafe {
        let selector = park(Q, 79);
        let step = service_sec_image::NestedChildStep { ran: true, indeterminate: false };
        assert!(matches!(record_queued_callback_child_step(selector, step),
            QueuedCallbackProgress::RecordedStep));
        *component_scheduler::NEXT_STOP.lock().unwrap() = Some("scheduler-yield");
        expect_progress(resume_queued_callback_after_file_settlement(selector), "PendingRestore");
        let row = (&*core::ptr::addr_of!(CLAIMS))[Q].as_ref().expect("the row is retained");
        assert_eq!(row.continuation.occupancy(), QueuedCallbackOccupancy::Parked,
            "the yield keeps the row Parked: it still owns the root");
        let retry = match queued_callback_root_action() {
            Some(QueuedCallbackRootAction::RetryRestore(retry)) => retry,
            _ => panic!("the retained yield is the row's retry"),
        };
        let member_turns = || LOG.lock().unwrap().iter()
            .filter(|event| *event == "member-turn").count();
        assert_eq!(member_turns(), 1);

        // No root service since the yield: no member turn.
        expect_progress(resume_queued_callback_after_file_settlement(retry), "AwaitingRootService");
        assert_eq!(member_turns(), 1, "the skipped retry started a member turn");
        assert_eq!(component_scheduler::RETRIES.load(Ordering::Relaxed), 0);

        // Each root service lets exactly one retry turn run; each renews the same yield.
        for turn in 1..=200u64 {
            component_scheduler::SERVICE_EPOCH.fetch_add(1, Ordering::Relaxed);
            expect_progress(resume_queued_callback_after_file_settlement(retry), "PendingRestore");
            expect_progress(resume_queued_callback_after_file_settlement(retry), "AwaitingRootService");
            let row = (&*core::ptr::addr_of!(CLAIMS))[Q].as_ref().unwrap();
            assert_eq!(row.idle_retries, turn);
        }
        assert_eq!(component_scheduler::RETRIES.load(Ordering::Relaxed), 200);
        assert_eq!(member_turns(), 201);
        let out = OUT.lock().unwrap().clone();
        let stalls = out.lines().filter(|line| line.starts_with("[executor-turn] parked-idle-stall"))
            .collect::<Vec<_>>();
        assert!(!out.contains("retries=64\n"), "{out}");
        assert_eq!(stalls.first().copied(),
            Some("[executor-turn] parked-idle-stall route=2 wait=idle retries=65"), "{out}");
        // Bounded: the first eight past the threshold, then powers of two (80, 96, 128, 192).
        assert_eq!(stalls.len(), 12, "{out}");
        assert_eq!(stalls.last().copied(),
            Some("[executor-turn] parked-idle-stall route=2 wait=idle retries=192"));

        // A retry that ends anywhere else is progress: the count resets.
        component_scheduler::RETRY_WAKES.store(true, Ordering::Relaxed);
        component_scheduler::SERVICE_EPOCH.fetch_add(1, Ordering::Relaxed);
        expect_progress(resume_queued_callback_after_file_settlement(retry), "NeedsChild");
        let row = (&*core::ptr::addr_of!(CLAIMS))[Q].as_ref().unwrap();
        assert_eq!(row.idle_retries, 0);
        assert_eq!(row.continuation.occupancy(), QueuedCallbackOccupancy::Parked);
    }
}

unsafe fn queued_callback_root_watch_present_for(selector: QueuedCallbackSelector) -> bool {
    (&*core::ptr::addr_of!(ROOT_RETIREMENT_WATCHES)).watched(selector.claim)
}
"#;
