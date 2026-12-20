//! Execute the native DPC terminal path with refused arena and activation transitions.

use std::process::Command;

#[test]
fn terminal_refusal_keeps_the_entered_dpc_owner() {
    let source = include_str!("../../../components/ntos-executive/src/hosted_irq_broker.rs");
    let start = source.find("unsafe fn finish_dpc_dispatch(").unwrap();
    let end = source[start..].find("\n}\n").unwrap() + start + "\n}".len();
    let native = source[start..end].replace("super::hosted_dpc_transition_trace", "hosted_dpc_transition_trace");
    let fixture = format!("{SUPPORT}\n{native}\n{CASES}");
    let directory = std::env::temp_dir().join(format!("nt-dpc-terminal-{}", std::process::id()));
    std::fs::create_dir_all(&directory).unwrap();
    let input = directory.join("fixture.rs");
    let binary = directory.join("fixture-tests");
    std::fs::write(&input, fixture).unwrap();
    let compiled = Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .args(["--edition=2021", "--test", "-Awarnings"])
        .arg(&input).arg("-o").arg(&binary).output().unwrap();
    assert!(compiled.status.success(), "{}", String::from_utf8_lossy(&compiled.stderr));
    let ran = Command::new(&binary).arg("--test-threads=1").output().unwrap();
    let _ = std::fs::remove_dir_all(&directory);
    assert!(ran.status.success(), "{}{}", String::from_utf8_lossy(&ran.stdout),
        String::from_utf8_lossy(&ran.stderr));
}

const SUPPORT: &str = r#"
use std::sync::atomic::{AtomicUsize, Ordering};
use std::ptr::{read_volatile, write_volatile};
static RETAINED: AtomicUsize = AtomicUsize::new(0);
static FINISHES: AtomicUsize = AtomicUsize::new(0);
static COMPLETES: AtomicUsize = AtomicUsize::new(0);
static FAIL_FINISH: AtomicUsize = AtomicUsize::new(0);
static FAIL_COMPLETE: AtomicUsize = AtomicUsize::new(0);
static STALE_ACTIVATION: AtomicUsize = AtomicUsize::new(0);
const STATUS_SUCCESS: i32 = 0;
const SH_DPC_DELIVERIES: u64 = 0;
mod nt_status {
    #[derive(Clone, Copy, Debug)]
    pub struct NtStatus(pub i32);
    impl NtStatus {
        pub const INVALID_DEVICE_REQUEST: Self = Self(-1);
        pub const UNSUCCESSFUL: Self = Self(-2);
        pub fn raw(self) -> i32 { self.0 }
    }
}
mod nt_hosted_runtime {
    pub struct HostedIrqArenaResult {
        pub status: i32, pub faulted: bool, pub value_count: u8,
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Owner(u64);
#[derive(Clone, Copy)]
struct Identity { owner: Owner, dpc_token: u64, generation: u64 }
#[derive(Clone, Copy)]
struct HostedDpcActivation { identity: Identity, sequence: u64 }
#[derive(Clone, Copy)]
struct LaneIdentity(u64);
#[derive(Clone, Copy)]
struct Lane { identity: LaneIdentity, shared_va: u64 }
struct Arena { control: Control }
struct Control;
impl Control {
    fn root_finish_transaction(&self, _: LaneIdentity, _: u64) -> Result<(), i32> {
        FINISHES.fetch_add(1, Ordering::SeqCst);
        if FAIL_FINISH.load(Ordering::SeqCst) != 0 { Err(-3) } else { Ok(()) }
    }
}
impl Lane {
    fn arena(self) -> &'static Arena { static ARENA: Arena = Arena { control: Control }; &ARENA }
}
struct State { lane: Lane, transaction: u64, parked_services: Vec<u64> }
struct HostedIrqRootSession {
    lanes: Vec<State>, service_locks: Vec<u64>, call_frames: Vec<u64>, pending_imports: Vec<()>,
    wall: Option<()>, deferred_class_step: Option<u64>, dma_gate_wait: Option<u64>,
}
impl HostedIrqRootSession {
    fn quarantine_unacknowledged_class_callbacks(&mut self) -> bool { false }
    fn release_service_locks(&mut self) -> Result<(), nt_status::NtStatus> { Ok(()) }
}
struct DpcTable;
impl DpcTable {
    fn owns_activation(&self, _: HostedDpcActivation) -> bool {
        STALE_ACTIVATION.load(Ordering::SeqCst) == 0
    }
    fn complete(&mut self, _: HostedDpcActivation) -> Result<(), i32> {
        COMPLETES.fetch_add(1, Ordering::SeqCst);
        if FAIL_COMPLETE.load(Ordering::SeqCst) != 0 { Err(-4) } else { Ok(()) }
    }
}
fn hosted_dpcs_mut() -> &'static mut DpcTable {
    static mut TABLE: DpcTable = DpcTable;
    unsafe { &mut *std::ptr::addr_of_mut!(TABLE) }
}
fn arena_status(status: i32) -> nt_status::NtStatus { nt_status::NtStatus(status) }
fn hosted_dpc_status(status: i32) -> nt_status::NtStatus { nt_status::NtStatus(status) }
fn retain_quarantined_session(session: HostedIrqRootSession, activation: Option<HostedDpcActivation>) {
    assert_eq!(session.lanes.len(), 1);
    assert_eq!(activation.unwrap().sequence, 29);
    RETAINED.fetch_add(1, Ordering::SeqCst);
}
fn trace_hosted_dpc_failure_stage(_: Lane, _: HostedDpcActivation, _: &[u8], _: nt_status::NtStatus) {}
mod hosted_dpc_transition_trace {
    use super::*;
    pub fn record(_: u64, _: Option<Owner>, _: u64, _: u64, _: u64, _: i32, _: u64, _: u64) {}
}
enum HostedDpcRootDispatchOutcome { Completed, DeferredBusy, Parked }
"#;

const CASES: &str = r#"
unsafe fn invoke() -> Result<HostedDpcRootDispatchOutcome, nt_status::NtStatus> {
    invoke_with_running_service(false)
}
unsafe fn invoke_with_running_service(parked: bool) -> Result<HostedDpcRootDispatchOutcome, nt_status::NtStatus> {
    static mut DELIVERIES: u64 = 0;
    let session = HostedIrqRootSession {
        lanes: vec![State { lane: Lane { identity: LaneIdentity(7),
            shared_va: std::ptr::addr_of_mut!(DELIVERIES) as u64 }, transaction: 11,
            parked_services: if parked { vec![23] } else { vec![] } }],
        service_locks: vec![], call_frames: vec![], pending_imports: vec![], wall: None,
        deferred_class_step: None, dma_gate_wait: None,
    };
    let activation = HostedDpcActivation {
        identity: Identity { owner: Owner(5), dpc_token: 17, generation: 19 }, sequence: 29,
    };
    finish_dpc_dispatch(session, activation, Ok(nt_hosted_runtime::HostedIrqArenaResult {
        status: STATUS_SUCCESS, faulted: false, value_count: 0,
    }))
}
#[test]
fn refused_transaction_finish_retains_activation_and_skips_completion() {
    RETAINED.store(0, Ordering::SeqCst);
    FINISHES.store(0, Ordering::SeqCst);
    COMPLETES.store(0, Ordering::SeqCst);
    FAIL_FINISH.store(1, Ordering::SeqCst);
    FAIL_COMPLETE.store(0, Ordering::SeqCst);
    assert!(unsafe { invoke() }.is_err());
    assert_eq!(RETAINED.load(Ordering::SeqCst), 1);
    assert_eq!(FINISHES.load(Ordering::SeqCst), 1);
    assert_eq!(COMPLETES.load(Ordering::SeqCst), 0);
}
fn assert_retains_without_terminal_effects(parked: bool, stale: bool) {
    RETAINED.store(0, Ordering::SeqCst);
    FINISHES.store(0, Ordering::SeqCst);
    COMPLETES.store(0, Ordering::SeqCst);
    FAIL_FINISH.store(0, Ordering::SeqCst);
    FAIL_COMPLETE.store(0, Ordering::SeqCst);
    STALE_ACTIVATION.store(usize::from(stale), Ordering::SeqCst);
    let result = unsafe { invoke_with_running_service(parked) };
    STALE_ACTIVATION.store(0, Ordering::SeqCst);
    assert!(result.is_err());
    assert_eq!(RETAINED.load(Ordering::SeqCst), 1);
    assert_eq!(FINISHES.load(Ordering::SeqCst), 0);
    assert_eq!(COMPLETES.load(Ordering::SeqCst), 0);
}
#[test]
fn running_service_cannot_reach_terminal_effects() {
    assert_retains_without_terminal_effects(true, false);
}
#[test]
fn stale_activation_cannot_reach_terminal_effects() {
    assert_retains_without_terminal_effects(false, true);
}
#[test]
fn refused_activation_completion_retains_its_exact_owner() {
    RETAINED.store(0, Ordering::SeqCst);
    FINISHES.store(0, Ordering::SeqCst);
    COMPLETES.store(0, Ordering::SeqCst);
    FAIL_FINISH.store(0, Ordering::SeqCst);
    FAIL_COMPLETE.store(1, Ordering::SeqCst);
    assert!(unsafe { invoke() }.is_err());
    assert_eq!(RETAINED.load(Ordering::SeqCst), 1);
    assert_eq!(COMPLETES.load(Ordering::SeqCst), 1);
}
"#;
