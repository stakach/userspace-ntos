//! #790: execute the native raw-PDO START settlement at refused ledger boundaries.
//! The lifecycle receipt and one-shot Reply stay owned by the exact pending row.

use std::process::Command;

const SERVICE: &str = include_str!("../../../components/ntos-executive/src/service_sec_image.rs");

fn settlement_source() -> &'static str {
    let start = SERVICE.find("unsafe fn settle_pending_raw_start(")
        .expect("native raw START settlement function");
    let end = SERVICE[start..].find("\n}\n")
        .expect("native raw START settlement function body") + start + 2;
    &SERVICE[start..end]
}

#[test]
fn refused_raw_start_settlement_keeps_receipt_and_reply() {
    let fixture = format!("{SUPPORT}\n{}\n{CASES}", settlement_source());
    let directory = std::env::temp_dir().join(format!(
        "nt-raw-start-settlement-{}", std::process::id(),
    ));
    std::fs::create_dir_all(&directory).unwrap();
    struct Cleanup(std::path::PathBuf);
    impl Drop for Cleanup {
        fn drop(&mut self) { let _ = std::fs::remove_dir_all(&self.0); }
    }
    let _cleanup = Cleanup(directory.clone());
    let input = directory.join("fixture.rs");
    let binary = directory.join("fixture-tests");
    std::fs::write(&input, fixture).unwrap();
    let compiled = Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .args(["--edition=2021", "--test", "-Awarnings"])
        .arg(&input).arg("-o").arg(&binary).output().unwrap();
    assert!(compiled.status.success(), "native raw START fixture compile:\n{}",
        String::from_utf8_lossy(&compiled.stderr));
    let run = Command::new(&binary).arg("--test-threads=1").output().unwrap();
    assert!(run.status.success(), "native raw START settlement regression:\n{}{}",
        String::from_utf8_lossy(&run.stdout), String::from_utf8_lossy(&run.stderr));
}

const SUPPORT: &str = r#"
use std::cell::Cell;
use std::rc::Rc;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Request(u64);
#[derive(Debug)]
struct Receipt { id: u64, dropped: Rc<Cell<u64>> }
impl Drop for Receipt { fn drop(&mut self) { self.dropped.set(self.dropped.get() + 1); } }
struct Reply { reply_cap: u64, send_attempted: bool, send_succeeded: bool,
    receive_detached: bool, abandoned: bool, delivery_retired: bool }
impl Reply {
    unsafe fn retire_delivery(&mut self) { self.delivery_retired = true; }
    unsafe fn send_once(&mut self, handler: &mut ExecNtHandler, _: u32) -> bool {
        if self.send_attempted { return false; }
        self.send_attempted = true;
        handler.sends += 1;
        self.send_succeeded = !handler.refuse_send;
        self.send_succeeded
    }
}

enum RawPdoStartProgress {
    Awaiting,
    NotEntered { request: Option<Request>, status: u32 },
    Complete { request: Option<Request>, receipt: Receipt, status: u32 },
    OwnershipLost { request: Request, irp_id: u64, status: u32 },
    Released,
}

enum RawStartSettlement {
    Observed(RawPdoStartProgress),
    LedgerRecorded { request: Request, status: u32, ownership_lost: bool },
    LateReceipt(Receipt),
}
struct PendingRawStart { reply: Option<Reply>, settlement: Option<RawStartSettlement>,
    ledger_abandoned: bool }
struct PendingPnpOperation { raw_start: Option<PendingRawStart> }
struct Table { row: Option<PendingPnpOperation> }
impl Table {
    fn take(&mut self, slot: usize) -> Option<PendingPnpOperation> {
        (slot == 0).then(|| self.row.take()).flatten()
    }
    fn get_mut(&mut self, slot: usize) -> Option<&mut PendingPnpOperation> {
        (slot == 0).then(|| self.row.as_mut()).flatten()
    }
    fn get(&self, slot: usize) -> Option<&PendingPnpOperation> {
        (slot == 0).then_some(self.row.as_ref()).flatten()
    }
}

#[derive(Default)]
struct Ledger { refuse_completion: bool, refuse_reply: bool, refuse_abandon: bool,
    completion: u64, reply: u64 }
impl Ledger {
    fn abandon(&mut self, _: Request) -> Result<(), &'static str> {
        if self.refuse_abandon { Err("refused") } else { Ok(()) }
    }
    fn complete_protocol_without_start_irp(&mut self, _: Request, _: u32) -> Result<(), &'static str> {
        self.complete_without_start_irp(Request(0), 0)
    }
    fn complete_without_start_irp(&mut self, _: Request, _: u32) -> Result<(), &'static str> {
        if self.refuse_completion { Err("refused") } else { self.completion += 1; Ok(()) }
    }
    fn complete_lifecycle_retaining(&mut self, _: Request, receipt: Receipt, _: u32)
        -> Result<(), (&'static str, Receipt)> {
        if self.refuse_completion { Err(("refused", receipt)) }
        else { self.completion += 1; drop(receipt); Ok(()) }
    }
    fn complete_ownership_lost(&mut self, _: Request, _: u64, _: Option<Receipt>, _: u32)
        -> Result<(), &'static str> {
        if self.refuse_completion { Err("refused") } else { self.completion += 1; Ok(()) }
    }
}
struct ExecNtHandler { pending_pnp_operations: Table, pnp_start_device_calls: Ledger,
    sends: u64, records: u64, refuse_send: bool }
enum RawStartTracePhase {
    LedgerRefused, LedgerRecorded, ReplyRefused, ReplyPending, ReplySent, ReplyRecorded,
}
#[derive(Default)]
struct RawStartTraceDetail {
    slot: u64, status: u32, provider_irp: u64, reply_cap: u64, flags: u64,
}
fn trace_raw_start(_: Request, _: RawStartTracePhase, _: RawStartTraceDetail) {}
fn record_pending_start_reply(handler: &mut ExecNtHandler, _: Request, _: u32, _: bool) -> bool {
    handler.records += 1;
    !handler.pnp_start_device_calls.refuse_reply
}
"#;

const CASES: &str = r#"
fn handler(refuse_completion: bool, refuse_reply: bool) -> ExecNtHandler {
    ExecNtHandler {
        pending_pnp_operations: Table {
            row: Some(PendingPnpOperation { raw_start: Some(PendingRawStart {
                reply: Some(Reply { reply_cap: 71, send_attempted: false, send_succeeded: false,
                    receive_detached: true, abandoned: false, delivery_retired: false }),
                settlement: None,
                ledger_abandoned: false,
            }) }),
        },
        pnp_start_device_calls: Ledger { refuse_completion, refuse_reply, ..Ledger::default() },
        sends: 0, records: 0, refuse_send: false,
    }
}

#[test]
fn refused_lifecycle_keeps_exact_receipt_before_any_reply_send() {
    let dropped = Rc::new(Cell::new(0));
    let mut state = handler(true, false);
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| unsafe {
        settle_pending_raw_start(&mut state, 0, RawPdoStartProgress::Complete {
            request: Some(Request(9)), receipt: Receipt { id: 83, dropped: dropped.clone() },
            status: 0,
        })
    }));
    assert!(result.is_ok(), "a refused ledger transition cannot panic the root");
    assert!(state.pending_pnp_operations.row.is_some(), "the entered row remains retained");
    assert_eq!(dropped.get(), 0, "the exact lifecycle receipt remains retained");
    assert_eq!(state.sends, 0, "no Reply before lifecycle publication");
}

#[test]
fn refused_proven_no_irp_keeps_request_and_caller() {
    let mut state = handler(true, false);
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| unsafe {
        settle_pending_raw_start(&mut state, 0, RawPdoStartProgress::NotEntered {
            request: Some(Request(9)), status: 0xc000_0001,
        })
    }));
    assert!(result.is_ok());
    assert!(state.pending_pnp_operations.row.is_some());
    assert_eq!(state.sends, 0);
}

#[test]
fn refused_ownership_loss_keeps_provider_barrier_and_caller() {
    let mut state = handler(true, false);
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| unsafe {
        settle_pending_raw_start(&mut state, 0, RawPdoStartProgress::OwnershipLost {
            request: Request(9), irp_id: 33, status: 0xc000_0001,
        })
    }));
    assert!(result.is_ok());
    assert!(state.pending_pnp_operations.row.is_some());
    assert_eq!(state.sends, 0);
}

#[test]
fn refused_reply_record_keeps_send_receipt_without_replaying_reply() {
    let dropped = Rc::new(Cell::new(0));
    let mut state = handler(false, true);
    unsafe { settle_pending_raw_start(&mut state, 0, RawPdoStartProgress::Complete {
        request: Some(Request(9)), receipt: Receipt { id: 84, dropped }, status: 0,
    }); }
    assert!(state.pending_pnp_operations.row.is_some(), "send receipt remains in its row");
    assert_eq!(state.sends, 1);
    unsafe { settle_pending_raw_start(&mut state, 0, RawPdoStartProgress::Awaiting); }
    assert_eq!(state.sends, 1, "physical one-shot Reply cannot be replayed");
}

#[test]
fn uncertain_physical_reply_keeps_capability_without_replay_or_root_panic() {
    let dropped = Rc::new(Cell::new(0));
    let mut state = handler(false, false);
    state.refuse_send = true;
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| unsafe {
        settle_pending_raw_start(&mut state, 0, RawPdoStartProgress::Complete {
            request: Some(Request(9)), receipt: Receipt { id: 85, dropped }, status: 0,
        })
    }));
    assert!(result.is_ok(), "uncertain Reply must not panic the root");
    assert!(state.pending_pnp_operations.row.is_some(), "exact Reply cap remains in its row");
    assert_eq!(state.sends, 1);
    unsafe { settle_pending_raw_start(&mut state, 0, RawPdoStartProgress::Awaiting); }
    assert_eq!(state.sends, 1, "an uncertain Reply cannot be sent twice");
}

#[test]
fn late_lifecycle_after_ownership_loss_keeps_receipt_without_second_reply() {
    let dropped = Rc::new(Cell::new(0));
    let mut state = handler(false, false);
    unsafe { settle_pending_raw_start(&mut state, 0, RawPdoStartProgress::OwnershipLost {
        request: Request(9), irp_id: 33, status: 0xc000_0001,
    }); }
    assert_eq!(state.sends, 1);
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| unsafe {
        settle_pending_raw_start(&mut state, 0, RawPdoStartProgress::Complete {
            request: None, receipt: Receipt { id: 86, dropped: dropped.clone() }, status: 0,
        })
    }));
    assert!(result.is_ok(), "late lifecycle cannot panic the root");
    assert!(state.pending_pnp_operations.row.is_some(), "provider barrier remains retained");
    assert_eq!(dropped.get(), 0, "late canonical receipt remains retained for reconciliation");
    assert_eq!(state.sends, 1, "caller already had exactly one Reply");
}

#[test]
fn absent_reply_keeps_ledger_recorded_terminal_in_its_row() {
    let dropped = Rc::new(Cell::new(0));
    let mut state = handler(false, false);
    state.pending_pnp_operations.row.as_mut().unwrap()
        .raw_start.as_mut().unwrap().reply = None;
    unsafe { settle_pending_raw_start(&mut state, 0, RawPdoStartProgress::Complete {
        request: Some(Request(9)), receipt: Receipt { id: 87, dropped }, status: 0,
    }); }
    let row = state.pending_pnp_operations.row.as_ref().unwrap();
    assert!(matches!(row.raw_start.as_ref().unwrap().settlement,
        Some(RawStartSettlement::LedgerRecorded { request: Request(9), status: 0,
            ownership_lost: false })),
        "a missing Reply cannot drop the published ledger terminal");
    assert_eq!(state.sends, 0);
}

#[test]
fn retired_caller_without_ledger_abandon_proof_keeps_exact_reply_and_request() {
    let dropped = Rc::new(Cell::new(0));
    let mut state = handler(false, false);
    state.pnp_start_device_calls.refuse_abandon = true;
    let reply = state.pending_pnp_operations.row.as_mut().unwrap()
        .raw_start.as_mut().unwrap().reply.as_mut().unwrap();
    reply.abandoned = true;
    reply.delivery_retired = true;
    unsafe { settle_pending_raw_start(&mut state, 0, RawPdoStartProgress::Complete {
        request: Some(Request(9)), receipt: Receipt { id: 88, dropped }, status: 0,
    }); }
    let raw = state.pending_pnp_operations.row.as_ref().unwrap().raw_start.as_ref().unwrap();
    assert!(raw.reply.is_some(), "physical retirement alone cannot erase the Reply receipt");
    assert!(matches!(raw.settlement,
        Some(RawStartSettlement::LedgerRecorded { request: Request(9), .. })),
        "ledger refusal leaves the exact request in its settlement row");
    assert_eq!(state.sends, 0);
}
"#;
