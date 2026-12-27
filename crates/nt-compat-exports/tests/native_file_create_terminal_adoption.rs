//! A completed canonical CREATE must retain its exact terminal until returned FileName
//! storage has been reconciled. Execute the actual inline, deferred, and pending gates.
#[path = "support/create_name_fixture.rs"]
mod create_name_fixture;

const SOURCE: &str = include_str!("../../../components/ntos-executive/src/hosted_file_owners.rs");

#[test]
fn canonical_create_terminal_waits_for_exact_name_reconciliation() {
    let mut fixture = HARNESS.to_owned();
    for (name, marker) in [
        ("publish_terminal", "/* publish */"),
        ("retire_returned_terminal", "/* retire */"),
        ("ensure_completion", "/* ensure */"),
        ("retain_create_name_refusal", "/* retain */"),
    ] {
        let start = format!("fn {name}(");
        let body = SOURCE
            .split_once(&start)
            .unwrap()
            .1
            .split_once("\n}\n")
            .unwrap()
            .0;
        fixture = fixture.replace(marker, &format!("{start}{body}\n}}"));
    }
    create_name_fixture::run(&fixture);
}

const HARNESS: &str = r#"
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
mod nt_status {
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub struct NtStatus(pub i32);
    impl NtStatus {
        pub const DEVICE_BUSY: Self = Self(-1);
        pub const INVALID_PARAMETER: Self = Self(-2);
        pub const INSUFFICIENT_RESOURCES: Self = Self(-3);
    }
}
use nt_status::NtStatus;
type IrpId = u64;
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct CompletedIrp {
    id: IrpId,
    status: NtStatus,
    information: u64,
    file_context: Option<u64>,
}
fn exact() -> CompletedIrp {
    CompletedIrp {
        id: 7,
        status: NtStatus(0),
        information: 3,
        file_context: Some(42),
    }
}
struct ExternalFileIrpTerminal(CompletedIrp);
struct Completion(CompletedIrp);
impl ExternalFileIrpTerminal {
    fn completion(&self) -> &CompletedIrp {
        &self.0
    }
}
impl Completion {
    fn completion(&self) -> &CompletedIrp {
        &self.0
    }
}
// No row here has a control its driver still runs (#1266).
fn settle_running_control(_: u64) -> Result<(), NtStatus> { Ok(()) }
enum Payload {
    Retained(CompletedIrp),
    NoEntry(u64),
    Completion(Completion),
    Terminal(ExternalFileIrpTerminal),
    Copy(u64),
    Acknowledgement(u64),
}
#[derive(Clone, Copy, Eq, PartialEq)]
enum Flight {
    Idle,
    Blocked,
}
struct Receipt;
struct Row {
    flight: Flight,
    payload: Option<Payload>,
    blocked_status: Option<NtStatus>,
    output_capture: (),
    completion: Option<CompletedIrp>,
    terminal_receipt: Option<Receipt>,
    settled_buffers: Option<u64>,
    retry_after: u64,
}
static mut ROW: Option<Row> = None;
fn row(_: u64) -> &'static mut Row {
    unsafe { ROW.as_mut().unwrap() }
}
fn remove(_: u64) -> Result<Row, NtStatus> {
    Ok(unsafe { ROW.take().unwrap() })
}
fn keep(id: u64, payload: Payload) {
    let r = row(id);
    r.payload = Some(payload);
    r.flight = Flight::Idle;
    r.retry_after = 0;
    r.blocked_status = None;
}
fn block(id: u64, payload: Payload, status: NtStatus) {
    let r = row(id);
    r.payload = Some(payload);
    r.flight = Flight::Blocked;
    r.blocked_status = Some(status);
}
fn retry_later(id: u64, payload: Payload, status: NtStatus) {
    keep(id, payload);
    row(id).blocked_status = Some(status);
    row(id).retry_after = monotonic_time_100ns() + 10;
}
static NOW: AtomicU64 = AtomicU64::new(0);
fn monotonic_time_100ns() -> u64 {
    NOW.load(Ordering::Relaxed)
}
static ALLOW: AtomicBool = AtomicBool::new(false);
static INVALID: AtomicBool = AtomicBool::new(false);
static RECONCILE: AtomicU64 = AtomicU64::new(0);
static PREPARE: AtomicU64 = AtomicU64::new(0);
static QUEUE: AtomicU64 = AtomicU64::new(0);
static RETIRE: AtomicU64 = AtomicU64::new(0);
fn reconcile_terminal_create_name(_: u64, completion: &CompletedIrp) -> Result<(), NtStatus> {
    assert_eq!(*completion, exact());
    RECONCILE.fetch_add(1, Ordering::Relaxed);
    if ALLOW.load(Ordering::Relaxed) {
        Ok(())
    } else if INVALID.load(Ordering::Relaxed) {
        Err(NtStatus::INVALID_PARAMETER)
    } else {
        Err(NtStatus::DEVICE_BUSY)
    }
}
/* retain */
struct Reject<T>(T);
impl<T> Reject<T> {
    fn into_parts(self) -> (NtStatus, T) {
        (NtStatus::INVALID_PARAMETER, self.0)
    }
}
struct Io;
fn io_manager_mut() -> Io {
    Io
}
impl Io {
    fn external_file_irp_completion_ready(&self, _: &CompletedIrp, _: ()) -> Result<(), NtStatus> {
        Ok(())
    }
    fn prepare_external_file_irp_completion_with_capture(
        &mut self,
        r: CompletedIrp,
        _: (),
    ) -> Result<Completion, Reject<CompletedIrp>> {
        PREPARE.fetch_add(1, Ordering::Relaxed);
        Ok(Completion(r))
    }
    fn queue_external_file_irp_terminal(
        &mut self,
        t: ExternalFileIrpTerminal,
        _: (),
    ) -> Result<Completion, Reject<ExternalFileIrpTerminal>> {
        QUEUE.fetch_add(1, Ordering::Relaxed);
        Ok(Completion(t.0))
    }
    fn retire_external_file_irp_terminal(
        &mut self,
        _: ExternalFileIrpTerminal,
    ) -> Result<(Receipt, u64), Reject<ExternalFileIrpTerminal>> {
        RETIRE.fetch_add(1, Ordering::Relaxed);
        Ok((Receipt, 99))
    }
    fn accepts_external_file_irp_receipt(&self, _: &Receipt) -> bool {
        true
    }
}
#[derive(Debug)]
enum DispatchResult {
    Outstanding {
        irp_id: IrpId,
    },
    Returned {
        irp_id: IrpId,
        status: NtStatus,
        information: u64,
        file_context: Option<u64>,
        buffers: u64,
    },
}
fn trace_file_terminal_ack(_: u64, _: u64, _: IrpId, _: Option<NtStatus>) {}
fn trace_file_return_probe(_: u64, _: IrpId) {}
fn trace_file_return_probe_status(_: u64, _: IrpId, _: Option<NtStatus>) {}
fn trace_plain_pump(_: &[u8], _: IrpId) {}
mod service_sec_image {
    pub static FILE_IO_DELIVERY_RETRY_PENDING: super::AtomicBool = super::AtomicBool::new(false);
}
/* publish */
/* retire */
/* ensure */
fn init(payload: Option<Payload>) {
    unsafe {
        ROW = Some(Row {
            flight: Flight::Idle,
            payload,
            blocked_status: None,
            output_capture: (),
            completion: None,
            terminal_receipt: None,
            settled_buffers: None,
            retry_after: 0,
        });
    }
    for count in [&RECONCILE, &PREPARE, &QUEUE, &RETIRE, &NOW] {
        count.store(0, Ordering::Relaxed);
    }
    ALLOW.store(false, Ordering::Relaxed);
    INVALID.store(false, Ordering::Relaxed);
}
fn counter(x: &AtomicU64) -> u64 {
    x.load(Ordering::Relaxed)
}
fn allow_after_deadline() {
    NOW.store(10, Ordering::Relaxed);
    ALLOW.store(true, Ordering::Relaxed);
}
#[test]
fn inline_terminal_refusal_preserves_original_for_pending_delivery() {
    init(None);
    assert!(matches!(
        retire_returned_terminal(1, 7, ExternalFileIrpTerminal(exact())),
        DispatchResult::Outstanding { irp_id: 7 }
    ));
    assert_eq!(counter(&RETIRE), 0);
    assert!(row(1).completion.is_none());
    assert!(matches!(row(1).payload.as_ref(), Some(Payload::Terminal(t)) if t.0 == exact()));
    allow_after_deadline();
    assert!(ensure_completion(1).is_ok());
    assert_eq!(row(1).completion, Some(exact()));
    assert_eq!(counter(&QUEUE), 1);
}
#[test]
fn deferred_terminal_refusal_prevents_queue_publication() {
    init(None);
    assert_eq!(
        publish_terminal(1, 7, ExternalFileIrpTerminal(exact())),
        Err(NtStatus::DEVICE_BUSY)
    );
    assert_eq!(counter(&QUEUE), 0);
    assert!(row(1).completion.is_none());
    assert!(matches!(row(1).payload.as_ref(), Some(Payload::Terminal(t)) if t.0 == exact()));
    assert_eq!(ensure_completion(1), Err(NtStatus::DEVICE_BUSY));
    assert_eq!(counter(&RECONCILE), 1);
    allow_after_deadline();
    assert!(ensure_completion(1).is_ok());
    assert_eq!(row(1).completion, Some(exact()));
    assert_eq!(counter(&QUEUE), 1);
}
#[test]
fn pending_provider_completion_is_prepared_once_and_hidden_until_reconciled() {
    init(Some(Payload::Retained(exact())));
    assert_eq!(ensure_completion(1), Err(NtStatus::DEVICE_BUSY));
    assert_eq!(counter(&PREPARE), 1);
    assert!(row(1).completion.is_none());
    assert!(matches!(row(1).payload.as_ref(), Some(Payload::Completion(c)) if c.0 == exact()));
    assert_eq!(ensure_completion(1), Err(NtStatus::DEVICE_BUSY));
    assert_eq!(counter(&RECONCILE), 1);
    allow_after_deadline();
    assert!(ensure_completion(1).is_ok());
    assert_eq!(row(1).completion, Some(exact()));
    assert_eq!(counter(&PREPARE), 1);
    assert!(ensure_completion(1).is_ok());
    assert_eq!(counter(&RECONCILE), 2);
}
#[test]
fn malformed_identity_remains_blocked_and_exact() {
    init(Some(Payload::Retained(exact())));
    INVALID.store(true, Ordering::Relaxed);
    assert_eq!(ensure_completion(1), Err(NtStatus::INVALID_PARAMETER));
    assert_eq!(counter(&PREPARE), 1);
    assert!(row(1).completion.is_none());
    assert!(matches!(row(1).payload.as_ref(), Some(Payload::Completion(c)) if c.0 == exact()));
    assert!(row(1).flight == Flight::Blocked);
    allow_after_deadline();
    assert_eq!(ensure_completion(1), Err(NtStatus::INVALID_PARAMETER));
    assert_eq!(counter(&PREPARE), 1);
    assert_eq!(counter(&RECONCILE), 1);
}
#[test]
fn inline_success_reconciles_before_retiring() {
    init(None);
    ALLOW.store(true, Ordering::Relaxed);
    assert!(matches!(
        retire_returned_terminal(1, 7, ExternalFileIrpTerminal(exact())),
        DispatchResult::Returned {
            irp_id: 7,
            buffers: 99,
            ..
        }
    ));
    assert_eq!(counter(&RECONCILE), 1);
    assert_eq!(counter(&RETIRE), 1);
}
"#;
