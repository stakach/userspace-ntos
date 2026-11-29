//! Bounded observations of one real parked NtUserGetClassName output lifetime.
//! The retained dispatch and terminal are the authority; this module owns no dispatch state.

use crate::win32k_glue;
use core::fmt::Write;
use core::sync::atomic::{AtomicU64, Ordering};

static RECEIPTS: AtomicU64 = AtomicU64::new(0);
const RECEIPT_LIMIT: u64 = 4096;

#[derive(Clone, Copy)]
pub(super) struct ClassOutputReceiptIdentity {
    dispatch: u64,
    pi: u32,
    pid: u64,
    pgen: u64,
    tid: u64,
    lane: nt_component_suspension::LaneHandle,
}

pub(super) fn admitted_class_output(
    context: nt_user_callback::DispatchContext,
    client: win32k_glue::Win32kClientContext,
) -> Option<ClassOutputReceiptIdentity> {
    if context.ssn != 0x107c || context.dispatch_id == 0 || !context.lane.is_valid()
        || client.pid == 0 || client.generation == 0 || client.tid == 0
    {
        return None;
    }
    Some(ClassOutputReceiptIdentity {
        dispatch: context.dispatch_id,
        pi: client.pi,
        pid: client.pid,
        pgen: client.generation,
        tid: client.tid,
        lane: context.lane,
    })
}

pub(super) fn authenticated_class_output(
    completed: win32k_glue::CompletedWin32kDispatch,
    client: win32k_glue::Win32kClientContext,
    status: u64,
) -> Option<ClassOutputReceiptIdentity> {
    let context = completed.dispatch_context?;
    if completed.ssn != context.ssn || completed.status != status
        || completed.arg_client? != win32k_glue::shared_page_client_identity(client)
        || completed.dispatch_return
            .and_then(nt_user_callback::DispatchReturn::handler_value) != Some(status)
    {
        return None;
    }
    admitted_class_output(context, client)
}

pub(super) enum ClassOutputReceiptStage {
    Park,
    HandlerReturn { result: u64 },
    Capture { bytes: usize, hash: u64 },
    Copyback { result: u64, bytes: usize, hash: u64 },
    Reply { result: u64 },
}

pub(super) fn class_output_receipt(
    identity: ClassOutputReceiptIdentity,
    stage: ClassOutputReceiptStage,
) {
    if RECEIPTS.fetch_add(1, Ordering::Relaxed) >= RECEIPT_LIMIT {
        return;
    }
    let mut record = nt_printf::record::RecordBuffer::<320>::new();
    let name = match stage {
        ClassOutputReceiptStage::Park => "park",
        ClassOutputReceiptStage::HandlerReturn { .. } => "handler-return",
        ClassOutputReceiptStage::Capture { .. } => "capture",
        ClassOutputReceiptStage::Copyback { .. } => "copyback",
        ClassOutputReceiptStage::Reply { .. } => "reply",
    };
    let _ = write!(record,
        "[win32k-class-output] stage={} dispatch={} ssn=0x107c pi={} pid={} pgen={} tid={} lane={}/{}",
        name, identity.dispatch, identity.pi, identity.pid, identity.pgen, identity.tid,
        identity.lane.index, identity.lane.generation,
    );
    match stage {
        ClassOutputReceiptStage::Park => {
            let _ = writeln!(record, " kind=class-name wait=provider");
        }
        ClassOutputReceiptStage::HandlerReturn { result } => {
            let _ = writeln!(record, " result={} returned=HandlerReturned({})", result, result);
        }
        ClassOutputReceiptStage::Capture { bytes, hash } => {
            let _ = writeln!(record, " bytes={} hash=0x{:016x} outcome=accepted", bytes, hash);
        }
        ClassOutputReceiptStage::Copyback { result, bytes, hash } => {
            let _ = writeln!(record,
                " result={} bytes={} hash=0x{:016x} effect=Settled", result, bytes, hash);
        }
        ClassOutputReceiptStage::Reply { result } => {
            let _ = writeln!(record, " result={} outcome=ack", result);
        }
    }
    sel4_rt::print_record(record.bytes());
}
