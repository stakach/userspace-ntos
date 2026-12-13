//! #790: synchronous raw-PDO START must retain an entered terminal when its ledger refuses.

use std::process::Command;

const HANDLER: &str = include_str!("../../../components/ntos-executive/src/exec_handler.rs");

fn method(name: &str) -> &'static str {
    let start = HANDLER.find(&format!("    unsafe fn {name}("))
        .or_else(|| HANDLER.find(&format!("    fn {name}(")))
        .unwrap_or_else(|| panic!("native raw START method missing: {name}"));
    let end = HANDLER[start..].find("\n    }\n")
        .unwrap_or_else(|| panic!("native raw START method unclosed: {name}")) + start + 6;
    &HANDLER[start..end]
}

#[test]
fn refused_sync_raw_start_keeps_entered_terminal_and_caller() {
    let source = format!("{SUPPORT}\nimpl ExecNtHandler {{\n{}\n{}\n}}\n{CASES}",
        method("pnp_complete_start_lifecycle"), method("start_hosted_raw_pdo"));
    let directory = std::env::temp_dir().join(format!(
        "nt-raw-start-sync-{}", std::process::id(),
    ));
    std::fs::create_dir_all(&directory).unwrap();
    struct Cleanup(std::path::PathBuf);
    impl Drop for Cleanup {
        fn drop(&mut self) { let _ = std::fs::remove_dir_all(&self.0); }
    }
    let _cleanup = Cleanup(directory.clone());
    let input = directory.join("fixture.rs");
    let binary = directory.join("fixture-tests");
    std::fs::write(&input, source).unwrap();
    let compiled = Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .args(["--edition=2021", "--test", "-Awarnings"])
        .arg(&input).arg("-o").arg(&binary).output().unwrap();
    assert!(compiled.status.success(), "native synchronous raw START fixture compile:\n{}",
        String::from_utf8_lossy(&compiled.stderr));
    let run = Command::new(&binary).arg("--test-threads=1").output().unwrap();
    assert!(run.status.success(), "native synchronous raw START regression:\n{}{}",
        String::from_utf8_lossy(&run.stdout), String::from_utf8_lossy(&run.stderr));
}

const SUPPORT: &str = r#"
use std::cell::Cell;
use std::rc::Rc;
use std::sync::atomic::{AtomicU64, Ordering};

static REPLY_MAIN_SLOT: AtomicU64 = AtomicU64::new(71);
const STATUS_INSUFFICIENT_RESOURCES: u32 = 0xc000_009a;
const STATUS_INVALID_DEVICE_REQUEST: u32 = 0xc000_0010;
fn wait_reply_pool_has_free() -> bool { true }
enum RawStartTracePhase { PrepRejected, ProviderPrepared, Dispatch, InitialProgress }
#[derive(Default)]
struct RawStartTraceDetail {
    slot: u64, status: u32, provider_irp: u64, reply_cap: u64, flags: u64,
}
fn trace_raw_start(_: Request, _: RawStartTracePhase, _: RawStartTraceDetail) {}
fn trace_raw_start_snapshot(_: Request, _: &str) {}

mod nt_status {
    #[derive(Clone, Copy)]
    pub struct NtStatus(pub u32);
    impl NtStatus {
        pub const PENDING: Self = Self(0x103);
        pub fn raw(self) -> u32 { self.0 }
    }
}
mod nt_pnp_manager {
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub struct StartDeviceRequestIdentity(pub u64);
    #[derive(Debug)]
    pub struct StartDeviceLifecycleReceipt {
        pub id: u64,
        pub dropped: std::rc::Rc<std::cell::Cell<u64>>,
    }
    impl Drop for StartDeviceLifecycleReceipt {
        fn drop(&mut self) { self.dropped.set(self.dropped.get() + 1); }
    }
}
use nt_pnp_manager::{StartDeviceLifecycleReceipt as Receipt, StartDeviceRequestIdentity as Request};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Reservation(u64);
impl Reservation { fn slot(self) -> usize { self.0 as usize } }
struct Table { reserved: bool, row: Option<PendingPnpOperation> }
impl Table {
    fn reserve(&mut self) -> Result<Reservation, ()> { self.reserved = true; Ok(Reservation(3)) }
    fn cancel(&mut self, _: Reservation) -> Result<(), &'static str> {
        self.reserved = false; Ok(())
    }
    fn publish(&mut self, _: Reservation, row: PendingPnpOperation) -> Result<(), &'static str> {
        self.row = Some(row); self.reserved = false; Ok(())
    }
}

struct PnpFreeze;
struct PnpDeviceActions;
impl PnpDeviceActions { fn of(_: &PnpFreeze) -> Self { Self } }
#[derive(Clone, Copy)]
struct IrpId(u64);
impl IrpId { fn raw(self) -> u64 { self.0 } }
struct ProviderOwner { irp: Option<IrpId> }
impl ProviderOwner { fn direct_provider_irp(&self) -> Option<IrpId> { self.irp } }
struct OwnedHostedRawPdoStart;
impl OwnedHostedRawPdoStart {
    fn new(_: u64, _: ProviderOwner, _: IrpId, _: u64, _: Request) -> Self { Self }
    fn without_token(_: u64, _: ProviderOwner, _: IrpId, _: Request, _: u32) -> Self { Self }
    fn drive(&mut self, _: PnpDeviceActions) -> RawPdoStartProgress {
        RawPdoStartProgress::Complete {
            request: Some(Request(9)), receipt: Receipt {
                id: 83, dropped: DROPPED.with(Clone::clone),
            }, status: 0,
        }
    }
}
enum RawPdoStartProgress {
    Awaiting,
    NotEntered { request: Option<Request>, status: u32 },
    Complete { request: Option<Request>, receipt: Receipt, status: u32 },
    OwnershipLost { request: Request, irp_id: u64, status: u32 },
    Released,
}
enum OwnedPendingPnpOperation {
    RawStart(OwnedHostedRawPdoStart), RawStartNoProvider,
    RawStartUnroutable { owner: Option<ProviderOwner>, request: Option<Request> },
}
enum RawStartSettlement {
    Observed(RawPdoStartProgress),
    LedgerRecorded { request: Request, status: u32, ownership_lost: bool },
    LateReceipt(Receipt),
}
struct PendingStartSyscallReply { reply_cap: u64 }
impl PendingStartSyscallReply {
    unsafe fn before_native(_: &ExecNtHandler, _: usize) -> Option<Self> {
        Some(Self { reply_cap: 71 })
    }
}
struct PendingRawStart { reply: Option<PendingStartSyscallReply>,
    settlement: Option<RawStartSettlement>, ledger_abandoned: bool }
struct PendingPnpOperation { operation: OwnedPendingPnpOperation,
    reservation: Reservation, reply: Option<()>, raw_start: Option<PendingRawStart> }
struct PendingPnpOperationTransfer { operation: OwnedPendingPnpOperation,
    reservation: Reservation, raw_start: Option<PendingRawStart> }
mod driver_launch {
    use super::*;
    pub fn prepare_hosted_raw_pdo_start_for_instance(_: &str)
        -> Result<(u64, ProviderOwner), nt_status::NtStatus> {
        Ok((17, ProviderOwner { irp: MISSING_IRP.with(|missing|
            (!missing.get()).then_some(IrpId(31))) }))
    }
    pub fn begin_hosted_raw_pdo_start_dispatch(_: u64, _: IrpId)
        -> Result<u64, nt_status::NtStatus> { Ok(41) }
}

thread_local! { static DROPPED: Rc<Cell<u64>> = Rc::new(Cell::new(0)); }
thread_local! { static MISSING_IRP: Cell<bool> = Cell::new(false); }
struct Ledger { refuse: bool }
impl Ledger {
    fn mark_pending(&mut self, _: Request) -> Result<(), &'static str> { Ok(()) }
    fn complete_lifecycle(&mut self, _: Request, receipt: Receipt, _: u32)
        -> Result<(), &'static str> {
        if self.refuse { Err("wrong phase") } else { drop(receipt); Ok(()) }
    }
}
struct ExecNtHandler {
    pending_pnp_operations: Table,
    pending_pnp_operation_transfer: Option<PendingPnpOperationTransfer>,
    pnp_start_device_calls: Ledger,
    pnp_freeze: PnpFreeze,
    reply_tail: Option<Request>,
}
impl ExecNtHandler {
    fn pnp_complete_start_without_irp(&mut self, _: Request, status: u32) -> u32 { status }
    fn pnp_complete_start_ownership_lost(&mut self, _: Request, _: u64,
        _: Option<Receipt>, status: u32) -> u32 { status }
    fn pnp_stage_start_device_reply(&mut self, request: Request) {
        self.reply_tail = Some(request);
    }
}
"#;

const CASES: &str = r#"
#[test]
fn ledger_refusal_after_provider_completion_retains_terminal_and_reply() {
    DROPPED.with(|dropped| dropped.set(0));
    let mut handler = ExecNtHandler {
        pending_pnp_operations: Table { reserved: false, row: None },
        pending_pnp_operation_transfer: None,
        pnp_start_device_calls: Ledger { refuse: true },
        pnp_freeze: PnpFreeze,
        reply_tail: None,
    };
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| unsafe {
        handler.start_hosted_raw_pdo("ROOT\\RAW", Request(9))
    }));
    assert!(result.is_ok(), "an entered raw START cannot panic on ledger refusal");
    assert_eq!(result.unwrap(), nt_status::NtStatus::PENDING.raw());
    assert!(handler.pending_pnp_operation_transfer.is_some()
        || handler.pending_pnp_operations.row.is_some(),
        "the entered owner and caller must remain in a transfer or row");
    DROPPED.with(|dropped| assert_eq!(dropped.get(), 0,
        "the canonical lifecycle receipt remains retained"));
    assert!(handler.reply_tail.is_none(), "no synchronous Reply after ledger refusal");
}

#[test]
fn prepared_provider_without_direct_irp_retains_owner_and_caller() {
    MISSING_IRP.with(|missing| missing.set(true));
    let mut handler = ExecNtHandler {
        pending_pnp_operations: Table { reserved: false, row: None },
        pending_pnp_operation_transfer: None,
        pnp_start_device_calls: Ledger { refuse: false },
        pnp_freeze: PnpFreeze,
        reply_tail: None,
    };
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| unsafe {
        handler.start_hosted_raw_pdo("ROOT\\RAW", Request(10))
    }));
    MISSING_IRP.with(|missing| missing.set(false));
    assert!(result.is_ok(), "a malformed prepared provider cannot panic the root");
    assert_eq!(result.unwrap(), nt_status::NtStatus::PENDING.raw());
    assert!(handler.pending_pnp_operation_transfer.is_some(),
        "the prepared owner and caller stay in their exact transfer");
    assert!(handler.reply_tail.is_none());
}
"#;
