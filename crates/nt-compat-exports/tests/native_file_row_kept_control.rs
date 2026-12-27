//! #1266: a File row sends copy, acknowledge and cancel controls to its driver. When the driver
//! needs another turn, the control has been entered and is not finished. The row must keep it and
//! collect the true result later. Reporting it as failed retired the whole driver, and with
//! storahci the disk.
//!
//! Compiles the native row steps with doubles for the I/O manager and the backend pump.

use std::process::Command;

const OWNERS: &str = include_str!("../../../components/ntos-executive/src/hosted_file_owners.rs");
const DISPATCH: &str = include_str!("../../../components/ntos-executive/src/hosted_file_dispatch.rs");
const REDRIVE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../nt-component-suspension/src/nested_child_redrive.rs"
);

/// A top-level item of the native source, or nothing when the source has no such item.
fn item(marker: &str) -> &'static str {
    let Some(start) = OWNERS.find(marker) else { return "" };
    let end = OWNERS[start..].find("\n}\n").expect("native item end") + start + 3;
    &OWNERS[start..end]
}

#[test]
fn a_control_whose_driver_has_not_returned_stays_with_its_row() {
    let native: String = [
        "enum RunningControl {", "impl RunningControl {", "fn keep_running(", "fn still_running(",
        "fn settle_running_control(", "fn settle_returned_controls(", "fn ensure_completion(",
        "pub(super) fn completion(", "fn copy_chunk(", "fn finish_copy(",
        "pub(super) fn copy_output(", "fn copy_captured(", "pub(super) fn acknowledge(irp_id",
        "fn admit_acknowledgement(", "fn acknowledge_with_buffers(", "fn cancel_queued(",
        "fn finish_cancel(", "fn retry_later(",
    ].into_iter().map(item).collect::<Vec<_>>().join("\n").replace("pub(super)", "pub");
    // Before the fix the row had no kept state; the doubles need a stand-in for it.
    let stand_in = if native.contains("enum RunningControl") { "" } else {
        "enum RunningControl {}\nfn settle_returned_controls() -> usize { 0 }"
    };
    let fixture = format!(
        "#[path = {REDRIVE:?}]\nmod redrive;\n{SUPPORT}\n{stand_in}\n{native}\n{CASES}");

    let directory = std::env::temp_dir().join(format!("nt-file-row-control-{}", std::process::id()));
    std::fs::create_dir_all(&directory).unwrap();
    let (input, binary) = (directory.join("fixture.rs"), directory.join("fixture"));
    std::fs::write(&input, fixture).unwrap();
    let compiled = Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .args(["--edition=2021", "--test", "-Awarnings"])
        .arg(&input).arg("-o").arg(&binary)
        .output().unwrap();
    assert!(compiled.status.success(), "{}", String::from_utf8_lossy(&compiled.stderr));
    let run = Command::new(&binary).arg("--test-threads=1").output().unwrap();
    std::fs::remove_dir_all(&directory).unwrap();
    assert!(run.status.success(), "{}", String::from_utf8_lossy(&run.stdout));
}

/// Every File control goes through the entry that can keep an unfinished pump.
#[test]
fn no_file_control_is_sent_without_an_owner() {
    assert!(!DISPATCH.contains("pub(super) fn control(\n"), "a control without a continuation");
    for name in ["acknowledge", "cancel", "copy"] {
        let start = DISPATCH.find(&format!("pub(super) fn {name}(")).expect(name);
        let end = DISPATCH[start..].find("\n}\n").unwrap() + start;
        assert!(DISPATCH[start..end].contains("control_kept("), "{name} keeps its ticket");
    }
}

const SUPPORT: &str = r#"
use std::sync::atomic::{AtomicU64, Ordering};
use redrive::{nested_rows_pass, AdmissionCounts, NestedChildRedrive};

mod nt_status {
    #[derive(Clone, Copy, Debug, PartialEq)]
    pub struct NtStatus(pub u32);
    impl NtStatus {
        pub const PENDING: Self = Self(0x103);
        pub const DEVICE_BUSY: Self = Self(0x80000011);
        pub const INVALID_HANDLE: Self = Self(0xc0000008);
        pub const INVALID_PARAMETER: Self = Self(0xc000000d);
        pub const DEVICE_NOT_CONNECTED: Self = Self(0xc000009d);
    }
}
use nt_status::NtStatus;
#[derive(Clone, Copy, PartialEq, Debug)] pub struct IrpId(pub u64);
#[derive(Clone, Copy, PartialEq, Debug)] pub struct CompletedIrp { pub id: IrpId }
pub struct ClientId(u64);
const IO_MANAGER_COMPONENT_ID: u64 = 0;
pub mod allocator { pub fn enter_durable() {} }

/// The driver's answer: `None` while it needs another turn.
static mut ANSWER: Option<bool> = None;
static mut SENT: Vec<&'static str> = Vec::new();
static mut REMOVED: bool = false;
static mut ABANDONED: bool = false;
fn sent(name: &'static str) { unsafe { (*core::ptr::addr_of_mut!(SENT)).push(name) } }
fn sends() -> Vec<&'static str> { unsafe { (*core::ptr::addr_of!(SENT)).clone() } }

#[derive(Clone, Copy, PartialEq)] pub enum Out { Entered, Refused, Unfinished }
pub type ExternalFileIrpBuffers = Buffers;
#[derive(Debug, PartialEq, Clone)] pub struct Buffers(Vec<u8>);
impl Buffers { pub fn input(&self) -> &[u8] { &self.0 } pub fn output(&self) -> &[u8] { &self.0 } }
pub struct ExternalFileIrpCompletionInvocation { done: CompletedIrp, buffers: Buffers }
impl ExternalFileIrpCompletionInvocation {
    fn completion(&self) -> &CompletedIrp { &self.done }
    fn capture_len(&self) -> usize { 2 }
    fn captured_len(&self) -> usize { self.buffers.0.len() }
    fn capture_complete(&self) -> bool { self.captured_len() == 2 }
    fn buffers(&self) -> &Buffers { &self.buffers }
    fn owes_backend_acknowledgement(&self) -> bool { true }
}
pub struct ExternalFileIrpCopyInvocation(ExternalFileIrpCompletionInvocation);
pub struct ExternalFileIrpCopyReturn(ExternalFileIrpCompletionInvocation, Out, Vec<u8>);
impl ExternalFileIrpCopyReturn {
    fn retry(self) -> ExternalFileIrpCopyInvocation { ExternalFileIrpCopyInvocation(self.0) }
    fn into_completion(self) -> ExternalFileIrpCompletionInvocation { self.0 }
}
pub struct ExternalFileIrpAckInvocation(ExternalFileIrpCompletionInvocation);
impl ExternalFileIrpAckInvocation {
    fn acknowledged(self, _: nt_io_manager::detached_file_irp::ExternalFileIrpAcknowledgement)
        -> ExternalFileIrpCompletionReturn { ExternalFileIrpCompletionReturn(self.0, Out::Refused) }
}
pub struct ExternalFileIrpCompletionReturn(ExternalFileIrpCompletionInvocation, Out);
impl ExternalFileIrpCompletionReturn {
    fn retry(self) -> Result<ExternalFileIrpAckInvocation, Self> {
        if self.1 == Out::Refused { Ok(ExternalFileIrpAckInvocation(self.0)) } else { Err(self) }
    }
}
pub struct RetainedExternalFileIrp;
pub struct ExternalFileIrpCancelInvocation;
pub struct ExternalFileIrpCancelReturn(Out);
pub struct Terminal; impl Terminal { fn completion(&self) -> &CompletedIrp { unreachable!() } }
pub struct HookReturned { state: HookReturnedState }
pub enum HookReturnedState { Terminal(Terminal), Retired }
pub mod nt_io_manager {
    pub use crate::CompletedIrp;
    pub mod detached_file_irp {
        pub enum ExternalFileIrpAcknowledgement { NotEntered { status: crate::NtStatus } }
        #[derive(PartialEq, Clone, Copy)] pub enum ExternalFileIrpOutputCapture { Output, MethodNeitherInput }
        pub enum ExternalFileIrpCancelOutcome { NotEntered { status: () }, Rejected { status: () }, Accepted }
    }
}
use nt_io_manager::detached_file_irp::{ExternalFileIrpOutputCapture, ExternalFileIrpCancelOutcome};

/// The manager accepts an entered result, retries a refused one and keeps an unfinished one.
struct Manager; fn io_manager_mut() -> Manager { Manager }
struct Rejection<T>(NtStatus, T); impl<T> Rejection<T> { fn into_parts(self) -> (NtStatus, T) { (self.0, self.1) } }
struct Receipt; impl Receipt { fn backend_acknowledged(&self) -> bool { true } }
struct Intent { abandoned: bool }
struct CancelResult(ExternalFileIrpCancelOutcome);
impl CancelResult { fn into_parts(self) -> (RetainedExternalFileIrp, ExternalFileIrpCancelOutcome) { (RetainedExternalFileIrp, self.0) } }
impl Manager {
    fn detached_file_irp_intent(&self, _: ClientId, _: IrpId) -> Result<Intent, NtStatus> {
        Ok(Intent { abandoned: unsafe { ABANDONED } })
    }
    fn begin_external_file_irp_copy(&mut self, c: ExternalFileIrpCompletionInvocation, _: usize)
        -> Result<ExternalFileIrpCopyInvocation, Rejection<ExternalFileIrpCompletionInvocation>> { Ok(ExternalFileIrpCopyInvocation(c)) }
    fn finish_external_file_irp_copy(&mut self, mut r: ExternalFileIrpCopyReturn)
        -> Result<ExternalFileIrpCompletionInvocation, Rejection<ExternalFileIrpCopyReturn>> {
        if r.1 != Out::Entered { return Err(Rejection(NtStatus::DEVICE_BUSY, r)); }
        r.0.buffers.0 = r.2; Ok(r.0)
    }
    fn begin_external_file_irp_acknowledgement(&mut self, c: ExternalFileIrpCompletionInvocation)
        -> Result<ExternalFileIrpAckInvocation, Rejection<ExternalFileIrpCompletionInvocation>> { Ok(ExternalFileIrpAckInvocation(c)) }
    fn finish_external_file_irp_completion(&mut self, r: ExternalFileIrpCompletionReturn)
        -> Result<(Receipt, Buffers), Rejection<ExternalFileIrpCompletionReturn>> {
        if r.1 == Out::Entered { Ok((Receipt, r.0.buffers)) } else { Err(Rejection(NtStatus::DEVICE_BUSY, r)) }
    }
    fn retire_external_file_irp_completion_without_backend(&mut self, _: ExternalFileIrpCompletionInvocation)
        -> Result<(Receipt, Buffers), Rejection<ExternalFileIrpCompletionInvocation>> { unreachable!() }
    fn accepts_external_file_irp_receipt(&self, _: &Receipt) -> bool { true }
    fn prepare_external_file_irp_completion_with_capture(&mut self, r: RetainedExternalFileIrp, _: ExternalFileIrpOutputCapture)
        -> Result<ExternalFileIrpCompletionInvocation, Rejection<RetainedExternalFileIrp>> { Err(Rejection(NtStatus::PENDING, r)) }
    fn external_file_irp_completion_ready(&self, _: &RetainedExternalFileIrp, _: ExternalFileIrpOutputCapture)
        -> Result<(), NtStatus> { Err(NtStatus::PENDING) }
    fn begin_external_file_irp_cancel(&mut self, _: RetainedExternalFileIrp)
        -> Result<ExternalFileIrpCancelInvocation, Rejection<RetainedExternalFileIrp>> { Ok(ExternalFileIrpCancelInvocation) }
    fn finish_external_file_irp_cancel(&mut self, r: ExternalFileIrpCancelReturn)
        -> Result<CancelResult, Rejection<ExternalFileIrpCancelReturn>> {
        if r.0 == Out::Entered { Ok(CancelResult(ExternalFileIrpCancelOutcome::Accepted)) } else { Err(Rejection(NtStatus::DEVICE_BUSY, r)) }
    }
}

pub mod nt_hosted_runtime { pub struct BackendTicket; }
pub mod hosted_backend_pumps {
    use crate::nt_hosted_runtime::BackendTicket;
    pub enum BackendCollected { Pending(BackendTicket), Collected(bool, Vec<u8>) }
    pub fn collectable(_: &BackendTicket) -> bool { unsafe { crate::ANSWER.is_some() } }
    pub fn collect(ticket: BackendTicket) -> BackendCollected {
        match unsafe { crate::ANSWER } {
            None => BackendCollected::Pending(ticket),
            Some(entered) => BackendCollected::Collected(entered, vec![7, 8]),
        }
    }
}
/// Old controls answer in place, an unfinished one as an uncertain result. New ones can wait.
pub mod hosted_file_dispatch {
    use super::*;
    pub enum KeptControl<I, R> { Returned(R), Pending { invocation: I, ticket: nt_hosted_runtime::BackendTicket } }
    pub fn out(entered: bool) -> Out { if entered { Out::Entered } else { Out::Refused } }
    pub trait Answer<I, R>: Sized { fn answer(invocation: I, finish: fn(I, Out) -> R) -> Self; }
    impl<I, R> Answer<I, R> for KeptControl<I, R> {
        fn answer(invocation: I, finish: fn(I, Out) -> R) -> Self {
            match unsafe { ANSWER } {
                Some(entered) => Self::Returned(finish(invocation, out(entered))),
                None => Self::Pending { invocation, ticket: nt_hosted_runtime::BackendTicket },
            }
        }
    }
    fn unfinished() -> Out { unsafe { ANSWER }.map_or(Out::Unfinished, out) }
    impl Answer<ExternalFileIrpCopyInvocation, ExternalFileIrpCopyReturn> for ExternalFileIrpCopyReturn {
        fn answer(i: ExternalFileIrpCopyInvocation, f: fn(ExternalFileIrpCopyInvocation, Out) -> Self) -> Self { f(i, unfinished()) } }
    impl Answer<ExternalFileIrpAckInvocation, ExternalFileIrpCompletionReturn> for ExternalFileIrpCompletionReturn {
        fn answer(i: ExternalFileIrpAckInvocation, f: fn(ExternalFileIrpAckInvocation, Out) -> Self) -> Self { f(i, unfinished()) } }
    impl Answer<ExternalFileIrpCancelInvocation, ExternalFileIrpCancelReturn> for ExternalFileIrpCancelReturn {
        fn answer(i: ExternalFileIrpCancelInvocation, f: fn(ExternalFileIrpCancelInvocation, Out) -> Self) -> Self { f(i, unfinished()) } }
    fn copied(i: ExternalFileIrpCopyInvocation, o: Out) -> ExternalFileIrpCopyReturn { ExternalFileIrpCopyReturn(i.0, o, vec![7, 8]) }
    fn acked(i: ExternalFileIrpAckInvocation, o: Out) -> ExternalFileIrpCompletionReturn { ExternalFileIrpCompletionReturn(i.0, o) }
    fn cancelled(_: ExternalFileIrpCancelInvocation, o: Out) -> ExternalFileIrpCancelReturn { ExternalFileIrpCancelReturn(o) }
    pub fn copy<A: Answer<ExternalFileIrpCopyInvocation, ExternalFileIrpCopyReturn>>(i: ExternalFileIrpCopyInvocation) -> A { sent("copy"); A::answer(i, copied) }
    pub fn acknowledge<A: Answer<ExternalFileIrpAckInvocation, ExternalFileIrpCompletionReturn>>(i: ExternalFileIrpAckInvocation) -> A { sent("ack"); A::answer(i, acked) }
    pub fn cancel<A: Answer<ExternalFileIrpCancelInvocation, ExternalFileIrpCancelReturn>>(i: ExternalFileIrpCancelInvocation) -> A { sent("cancel"); A::answer(i, cancelled) }
    pub fn copy_collected(i: ExternalFileIrpCopyInvocation, entered: bool, o: &[u8]) -> ExternalFileIrpCopyReturn { ExternalFileIrpCopyReturn(i.0, out(entered), o.to_vec()) }
    pub fn acknowledge_collected(i: ExternalFileIrpAckInvocation, entered: bool, _: &[u8]) -> ExternalFileIrpCompletionReturn { acked(i, out(entered)) }
    pub fn cancel_returned(i: ExternalFileIrpCancelInvocation, entered: bool) -> ExternalFileIrpCancelReturn { cancelled(i, out(entered)) }
}
use hosted_file_dispatch::KeptControl;

#[derive(Clone, Copy, PartialEq, Debug)] enum Flight { Copy, Cancel, Acknowledge, Idle, Blocked }
enum Payload {
    Retained(RetainedExternalFileIrp), Completion(ExternalFileIrpCompletionInvocation),
    Acknowledgement(ExternalFileIrpCompletionReturn), Copy(ExternalFileIrpCopyReturn),
    Cancel(ExternalFileIrpCancelReturn), Terminal(Terminal), NoEntry(()), HookReturned(HookReturned),
    Running(RunningControl),
}
struct Row {
    id: u64, flight: Flight, payload: Option<Payload>, blocked_status: Option<NtStatus>,
    completion: Option<CompletedIrp>, output_capture: ExternalFileIrpOutputCapture, retry_after: u64,
    port_connect_control_storage: Option<usize>, terminal_receipt: Option<Receipt>, settled_buffers: Option<Buffers>,
}
static mut ROWS: Vec<Row> = Vec::new();
fn rows() -> &'static mut Vec<Row> { unsafe { &mut *core::ptr::addr_of_mut!(ROWS) } }
/// How often the native code used the row while its payload was moved out of it.
static EMPTY: AtomicU64 = AtomicU64::new(0);
fn row(_: u64) -> &'static mut Row {
    let row = &mut rows()[0];
    if row.payload.is_none() { EMPTY.fetch_add(1, Ordering::Relaxed); }
    row
}
fn find(_: IrpId) -> Option<u64> { rows().first().map(|row| row.id) }
fn remove(_: u64) -> Result<Row, NtStatus> { unsafe { REMOVED = true; } Ok(rows().remove(0)) }
fn keep(id: u64, payload: Payload) { let row = row(id); row.payload = Some(payload); row.flight = Flight::Idle; row.blocked_status = None; row.retry_after = 0; }
enum BlockCause { RouteLost }
fn block(id: u64, payload: Payload, status: NtStatus) { row(id).payload = Some(payload); block_row(id, status, BlockCause::RouteLost) }
fn block_row(id: u64, status: NtStatus, _: BlockCause) { row(id).flight = Flight::Blocked; row(id).blocked_status = Some(status); }
fn quarantine_release(_: u64, _: NtStatus) { unreachable!() }
fn live_route(_: u64) -> bool { true }
fn monotonic_time_100ns() -> u64 { 0 }
fn trace_file_terminal_ack(_: u64, _: u64, _: IrpId, _: Option<NtStatus>) {}
fn reconcile_terminal_create_name(_: u64, _: &CompletedIrp) -> Result<(), NtStatus> { Ok(()) }
fn retain_create_name_refusal(_: u64, _: Payload, _: NtStatus) {}
fn publish_terminal(_: u64, _: IrpId, _: Terminal) -> Result<(), NtStatus> { unreachable!() }
static ADMISSION_REFUSALS: AtomicU64 = AtomicU64::new(0);
fn counts() -> AdmissionCounts { AdmissionCounts { refusals: ADMISSION_REFUSALS.load(Ordering::Acquire), admitted: 0 } }

const IRP: IrpId = IrpId(5);
const DONE: CompletedIrp = CompletedIrp { id: IRP };
fn start(payload: Payload, answer: Option<bool>) {
    unsafe { ANSWER = answer; SENT = Vec::new(); REMOVED = false; ABANDONED = false; }
    let completion = matches!(payload, Payload::Completion(_)).then_some(DONE);
    *rows() = vec![Row { id: 1, flight: Flight::Idle, payload: Some(payload), blocked_status: None, completion,
        output_capture: ExternalFileIrpOutputCapture::Output, retry_after: 0,
        port_connect_control_storage: None, terminal_receipt: None, settled_buffers: None }];
}
fn completed(captured: &[u8]) -> Payload {
    Payload::Completion(ExternalFileIrpCompletionInvocation { done: DONE, buffers: Buffers(captured.to_vec()) })
}
"#;

const CASES: &str = r#"
#[test]
fn an_unfinished_acknowledgement_is_sent_once_and_collected_later() {
    start(completed(&[7, 8]), None);
    assert_eq!(acknowledge(IRP), Err(NtStatus::PENDING));
    assert_eq!(acknowledge(IRP), Err(NtStatus::PENDING));
    assert_eq!(completion(IRP), Ok(DONE), "the completion itself is known");
    unsafe { ANSWER = Some(true); }
    assert_eq!(acknowledge(IRP), Ok(()));
    assert_eq!((sends(), unsafe { REMOVED }), (vec!["ack"], true));
}

#[test]
fn an_unfinished_copy_is_sent_once_and_its_bytes_arrive_later() {
    start(completed(&[]), None);
    let mut out = [0u8; 2];
    assert_eq!(copy_output(IRP, 0, &mut out), Err(NtStatus::PENDING));
    assert_eq!(copy_output(IRP, 0, &mut out), Err(NtStatus::PENDING));
    unsafe { ANSWER = Some(true); }
    assert_eq!((copy_output(IRP, 0, &mut out), out), (Ok(2), [7, 8]));
    assert_eq!(sends(), ["copy"]);
    assert_eq!(acknowledge(IRP), Ok(()));
}

#[test]
fn an_unfinished_cancel_keeps_its_row_until_the_driver_answers() {
    start(Payload::Retained(RetainedExternalFileIrp), None);
    assert!(cancel_queued(1));
    assert!(!cancel_queued(1), "it is not sent again");
    assert_eq!(row(1).flight, Flight::Cancel);
    unsafe { ANSWER = Some(true); }
    assert_eq!(settle_returned_controls(), 1);
    assert!(row(1).flight == Flight::Idle && matches!(row(1).payload, Some(Payload::Retained(_))));
    assert_eq!(sends(), ["cancel"]);
}

#[test]
fn a_collected_refusal_is_sent_again() {
    start(completed(&[7, 8]), None);
    assert_eq!(acknowledge(IRP), Err(NtStatus::PENDING));
    unsafe { ANSWER = Some(false); }
    assert_eq!(settle_returned_controls(), 1);
    unsafe { ANSWER = Some(true); }
    assert_eq!(acknowledge(IRP), Ok(()));
    assert_eq!(sends(), ["ack", "ack"]);
}

#[test]
fn a_row_whose_caller_left_during_the_copy_is_still_acknowledged() {
    start(completed(&[]), None);
    assert_eq!(copy_output(IRP, 0, &mut [0; 2]), Err(NtStatus::PENDING));
    unsafe { ABANDONED = true; ANSWER = Some(true); }
    assert_eq!(settle_returned_controls(), 1);
    assert_eq!(acknowledge(IRP), Ok(()));
    assert_eq!(sends(), ["copy", "ack"]);
}

/// A row is asked far more often than it changes, and its payload is large (#620).
#[test]
fn asking_a_row_that_does_not_change_moves_nothing() {
    let asks: [(Payload, fn() -> Result<(), NtStatus>, Result<(), NtStatus>); 3] = [
        (Payload::Retained(RetainedExternalFileIrp), || completion(IRP).map(|_| ()), Err(NtStatus::PENDING)),
        (completed(&[7, 8]), || completion(IRP).map(|_| ()), Ok(())),
        (Payload::Running(RunningControl::Acknowledge(
            ExternalFileIrpAckInvocation(ExternalFileIrpCompletionInvocation { done: DONE, buffers: Buffers(vec![7, 8]) }),
            nt_hosted_runtime::BackendTicket)), || acknowledge(IRP), Err(NtStatus::PENDING)),
    ];
    for (payload, ask, answer) in asks {
        start(payload, None);
        let before = EMPTY.load(Ordering::Relaxed);
        for _ in 0..3 { assert_eq!(ask(), answer); }
        assert_eq!(EMPTY.load(Ordering::Relaxed), before);
    }
}

#[test]
fn a_nested_pass_that_finds_the_kept_control_is_waiting() {
    start(completed(&[7, 8]), None);
    for _ in 0..2 {
        let (_, pass) = nested_rows_pass(1, counts, || acknowledge(IRP).is_ok());
        assert_eq!(pass, Some(NestedChildRedrive::Waiting));
    }
}
"#;
