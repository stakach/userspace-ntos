//! #790: a refused post-entry raw START row publication keeps its exact owner and Reply.

use std::process::Command;

const SERVICE: &str = include_str!("../../../components/ntos-executive/src/service_sec_image.rs");

fn transfer_source() -> &'static str {
    let start = SERVICE.find("unsafe fn pending_pnp_operation_transfer(")
        .expect("native PnP transfer function");
    let end = SERVICE[start..].find("\n}\n")
        .expect("native PnP transfer body") + start + 2;
    &SERVICE[start..end]
}

#[test]
fn refused_raw_start_publication_retains_owning_transfer() {
    let source = format!("{SUPPORT}\n{}\n{CASES}", transfer_source());
    let directory = std::env::temp_dir().join(format!(
        "nt-raw-start-transfer-{}", std::process::id(),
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
    assert!(compiled.status.success(), "native raw START transfer fixture compile:\n{}",
        String::from_utf8_lossy(&compiled.stderr));
    let run = Command::new(&binary).arg("--test-threads=1").output().unwrap();
    assert!(run.status.success(), "native raw START transfer regression:\n{}{}",
        String::from_utf8_lossy(&run.stdout), String::from_utf8_lossy(&run.stderr));
}

const SUPPORT: &str = r#"
use std::sync::atomic::{AtomicU64, Ordering};
static REPLY_MAIN_SLOT: AtomicU64 = AtomicU64::new(71);
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Reservation(u64);
impl Reservation { fn slot(self) -> usize { self.0 as usize } }
#[derive(Clone, Copy)]
struct Request(u64);
struct Operation { id: u64 }
impl Operation { fn request_identity(&self) -> Option<Request> { Some(Request(self.id)) } }
enum OwnedPendingPnpOperation {
    RawStart(Operation),
    RawStartUnroutable { request: Option<Request> },
}
enum RawStartTracePhase { TransferPublished, TransferRefused }
#[derive(Default)]
struct RawStartTraceDetail {
    slot: u64, status: u32, provider_irp: u64, reply_cap: u64, flags: u64,
}
fn trace_raw_start(_: Request, _: RawStartTracePhase, _: RawStartTraceDetail) {}
struct Reply { admit: bool, reply_cap: u64 }
impl Reply { unsafe fn publish_selector(&mut self) -> bool { self.admit } }
struct PendingRawStart { reply: Option<Reply> }
struct PendingPnpSyscallReply { tid: u64, badge: u64, reply_cap: u64 }
struct PendingPnpOperation { operation: OwnedPendingPnpOperation, reservation: Reservation,
    reply: Option<PendingPnpSyscallReply>, raw_start: Option<PendingRawStart> }
struct PendingPnpOperationTransfer { operation: OwnedPendingPnpOperation, reservation: Reservation,
    raw_start: Option<PendingRawStart> }
struct Table { refuse: bool, row: Option<PendingPnpOperation> }
impl Table {
    fn publish(&mut self, _: Reservation, row: PendingPnpOperation) -> Result<usize, &'static str> {
        if self.refuse { Err("stale") } else { self.row = Some(row); Ok(0) }
    }
    fn publish_from(&mut self, _: Reservation, owner: &mut Option<PendingPnpOperation>)
        -> Result<usize, &'static str> {
        if self.refuse { Err("stale") }
        else { self.row = owner.take(); Ok(0) }
    }
    fn get_mut(&mut self, _: usize) -> Option<&mut PendingPnpOperation> { self.row.as_mut() }
}
struct ExecNtHandler { pending_pnp_operations: Table,
    pending_pnp_operation_transfer: Option<PendingPnpOperationTransfer>,
    current_tid: u64, current_badge: u64 }
mod root_reply_park {
    pub struct RootReplyPark;
    impl RootReplyPark {
        pub fn prepare() -> Option<Self> { Some(Self) }
        pub fn commit(self) {}
    }
}
"#;

const CASES: &str = r#"
#[test]
fn refused_publication_retains_exact_operation_and_caller() {
    let mut handler = ExecNtHandler {
        pending_pnp_operations: Table { refuse: true, row: None },
        pending_pnp_operation_transfer: None, current_tid: 9, current_badge: 17,
    };
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| unsafe {
        pending_pnp_operation_transfer(&mut handler,
            PendingPnpOperationTransfer { operation: OwnedPendingPnpOperation::RawStart(Operation { id: 83 }),
                reservation: Reservation(3), raw_start: Some(PendingRawStart {
                    reply: Some(Reply { admit: true, reply_cap: 71 }),
                }) })
    }));
    assert!(result.is_ok(), "a stale table generation cannot panic the root");
    assert!(handler.pending_pnp_operation_transfer.is_some(),
        "the exact post-entry owner remains in the handler transfer");
}

#[test]
fn refused_selector_keeps_published_row_and_blocks_receive() {
    let mut handler = ExecNtHandler {
        pending_pnp_operations: Table { refuse: false, row: None },
        pending_pnp_operation_transfer: None, current_tid: 9, current_badge: 17,
    };
    let admitted = unsafe { pending_pnp_operation_transfer(&mut handler,
        PendingPnpOperationTransfer { operation: OwnedPendingPnpOperation::RawStart(Operation { id: 84 }),
            reservation: Reservation(3), raw_start: Some(PendingRawStart {
                reply: Some(Reply { admit: false, reply_cap: 71 }),
            }) }) };
    assert!(!admitted, "a refused Reply selector cannot authorize another receive");
    assert!(handler.pending_pnp_operations.row.is_some(), "raw owner remains published");
}
"#;
