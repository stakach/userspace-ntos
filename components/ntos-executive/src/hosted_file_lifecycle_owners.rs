//! Retained native CLEANUP/CLOSE owners. The requestor identity survives handle
//! removal and process rundown; only the live system caller executes the driver.

use super::*;
use hosted_backend_pumps::{BackendCollected, BackendDispatch};
use nt_hosted_runtime::BackendTicket;
use nt_io_manager::owned_file_lifecycle::{
    FileLifecycleAckInvocation, FileLifecycleAckOutcome, FileLifecycleAckResult,
    FileLifecycleAckReturn, FileLifecycleInvocation, FileLifecycleOutcome, FileLifecycleResult,
    FileLifecycleReturn, PreparedFileLifecycle, RetainedFileLifecycle,
};
use nt_process::native_handle::{NativeHandleCaller, NativeThreadProcessReference};

#[path = "lifecycle_ready_scan.rs"]
mod ready_scan;
use ready_scan::{first_ready, PassClock};
#[path = "lifecycle_closer.rs"]
mod closer;

enum Payload {
    Prepared(PreparedFileLifecycle),
    /// The provider is running the lifecycle IRP (#420); the row's next turn collects its true
    /// return into this exact invocation. Cancellation and retirement wait.
    Running(FileLifecycleInvocation, BackendTicket),
    Returned(FileLifecycleReturn),
    Retained(RetainedFileLifecycle),
    /// The provider is running the completion ACK (#420), collected as `Running` is.
    AckRunning(FileLifecycleAckInvocation, BackendTicket),
    AckReturned(FileLifecycleAckReturn),
}

struct Row {
    file_id: FileId,
    caller: NativeHandleCaller,
    requestor: NativeThreadProcessReference,
    payload: Option<Payload>,
    retry_after: u64,
    blocked: Option<nt_status::NtStatus>,
    executing: bool,
}

static mut ROWS: Vec<Row> = Vec::new();
static RETRY_READY: AtomicBool = AtomicBool::new(false);
// Stable File identities, not vector positions, survive swap-removal of retired rows.
static mut NEXT_PUMP_FILE_ID: u64 = 0;

/// The stamp of the I/O manager's Files when no row had or awaited work. `u64::MAX` is no stamp.
static QUIET_AT: AtomicU64 = AtomicU64::new(u64::MAX);

fn rows() -> &'static [Row] {
    // Executive work is serialized. No row borrow spans a hosted invocation.
    unsafe { &*core::ptr::addr_of!(ROWS) }
}

/// The only way to change a row, so that a change also ends the quiet.
fn rows_mut() -> &'static mut Vec<Row> {
    QUIET_AT.store(u64::MAX, Ordering::Relaxed);
    unsafe { &mut *core::ptr::addr_of_mut!(ROWS) }
}

/// Nearly always every row just waits for its File to be closed. The File says so by queueing
/// the close or by going away, and until then every question about the rows has the same answer.
fn quiet() -> bool {
    let stamp = io_manager_mut().settled_files_stamp();
    if stamp.is_none() {
        return false;
    }
    if stamp == Some(QUIET_AT.load(Ordering::Relaxed)) {
        return true;
    }
    let quiet = rows().iter().all(|row| !row.executing && row.payload.is_none()
        && row.retry_after == 0 && io_manager_mut().file(row.file_id).is_some());
    if let (true, Some(stamp)) = (quiet, stamp) {
        QUIET_AT.store(stamp, Ordering::Relaxed);
    }
    quiet
}

fn index(file_id: FileId) -> Option<usize> {
    rows().iter().position(|row| row.file_id == file_id)
}

fn release_requestor(index: usize) {
    unsafe {
        crate::with_provider_process_manager(|pm| rows_mut()[index].requestor.release(pm))
    }
    .expect("retained lifecycle requestor must release its exact Ps pair");
    rows_mut().swap_remove(index);
}

/// Reserve the exact original thread before the last handle or thread can go away.
/// On failure ownership of the held reference returns to the caller.
pub(super) fn reserve(
    file_id: FileId,
    caller: NativeHandleCaller,
    requestor: NativeThreadProcessReference,
) -> Result<(), (nt_status::NtStatus, NativeThreadProcessReference)> {
    if file_id.raw() == 0
        || caller.original_thread() != requestor.thread_lifetime()
        || !requestor.is_held()
    {
        return Err((nt_status::NtStatus::INVALID_PARAMETER, requestor));
    }
    if let Err(status) = unsafe {
        crate::with_provider_process_manager(|pm| {
            pm.validate_native_handle_caller(caller)?;
            requestor.validate(pm)
        })
    } {
        return Err((nt_status::NtStatus(status as i32), requestor));
    }
    if index(file_id).is_some() {
        return Err((nt_status::NtStatus::OBJECT_NAME_COLLISION, requestor));
    }
    if let Err(_) = rows_mut().try_reserve(1) {
        return Err((nt_status::NtStatus::INSUFFICIENT_RESOURCES, requestor));
    }
    rows_mut().push(Row {
        file_id,
        caller,
        requestor,
        payload: None,
        retry_after: 0,
        blocked: None,
        executing: false,
    });
    Ok(())
}

/// Undo a reservation only when the manager release was not queued. After
/// preparation, cancellation would discard a canonical IRP and is forbidden.
pub(super) fn cancel(file_id: FileId) -> bool {
    let Some(index) = index(file_id) else { return false };
    if rows()[index].payload.is_some()
        || io_manager_mut()
            .file(file_id)
            .is_some_and(|file| file.close_deferred)
    {
        return false;
    }
    release_requestor(index);
    true
}

fn retain(file_id: FileId, payload: Payload, status: nt_status::NtStatus) {
    let index = index(file_id).expect("lifecycle File owner missing");
    rows_mut()[index].payload = Some(payload);
    rows_mut()[index].blocked = Some(status);
    rows_mut()[index].retry_after = monotonic_time_100ns().saturating_add(1_000_000);
}

/// Use the same minimum for the timer and its due notification. The row index is
/// diagnostic evidence, never authority to claim the generational File owner.
fn retry_candidate(owners: &[Row]) -> Option<(usize, &Row)> {
    owners.iter().enumerate()
        .filter(|(_, row)| !row.executing && row.payload.is_some() && row.retry_after != 0)
        .min_by_key(|(_, row)| row.retry_after)
}

/// A refused lifecycle operation retains its exact File and IRP owner until an
/// outer pump can retry it. Timer delivery only requests that pump.
pub(super) fn retry_deadline() -> Option<u64> {
    if RETRY_READY.load(Ordering::Acquire) {
        return None;
    }
    if quiet() {
        return None;
    }
    retry_candidate(rows()).map(|(_, row)| row.retry_after)
}

static LIFECYCLE_OVERDUE_TRACE_N: AtomicU64 = AtomicU64::new(0);

#[cold]
#[inline(never)]
fn trace_overdue_retry(fields: [u64; 7]) {
    crate::serial_records::print_exact_line(format_args!(
        "[file-lifecycle-retry-overdue] file={} row-index={} rows={} payload={} blocked={} deadline-100ns={} now-100ns={}",
        fields[0], fields[1], fields[2], fields[3], fields[4], fields[5], fields[6]));
}

pub(super) fn retry_wake_due(now: u64) -> u64 {
    if RETRY_READY.load(Ordering::Acquire) {
        return 0;
    }
    let owners = rows();
    let count = owners.len();
    if let Some((index, row)) = retry_candidate(owners) {
        let deadline = row.retry_after;
        if deadline <= now {
            RETRY_READY.store(true, Ordering::Release);
            crate::service_sec_image::FILE_IO_DELIVERY_RETRY_PENDING.store(true, Ordering::Release);
            // Only the first eight actual notifications overdue by at least one second.
            // Capture scalars from this exact minimum; no row borrow crosses the receipt.
            if now - deadline >= 10_000_000
                && LIFECYCLE_OVERDUE_TRACE_N.fetch_update(Ordering::Relaxed, Ordering::Relaxed,
                    |used| (used < 8).then_some(used + 1)).is_ok()
            {
                let fields = [row.file_id.raw(), index as u64, count as u64, payload_kind(row),
                    row.blocked.map_or(0, |status| status.raw() as u32 as u64), deadline, now];
                trace_overdue_retry(fields);
            }
            return 1;
        }
    }
    0
}

/// Inspect one exact retained File without changing driver or retry ownership.
pub(super) fn receive_owner_snapshot() -> Option<[u64; 6]> {
    let rows = rows();
    let row = rows.iter().find(|row| row.payload.is_some() || row.retry_after != 0)?;
    Some(receive_owner_fields(row, rows))
}

fn payload_kind(row: &Row) -> u64 {
    match row.payload.as_ref() {
        None => 0,
        Some(Payload::Prepared(_)) => 1,
        Some(Payload::Returned(_)) => 2,
        Some(Payload::Retained(_)) => 3,
        Some(Payload::AckReturned(_)) => 4,
        Some(Payload::Running(..)) => 5,
        Some(Payload::AckRunning(..)) => 6,
    }
}

fn receive_owner_fields(row: &Row, rows: &[Row]) -> [u64; 6] {
    [
        row.file_id.raw(), payload_kind(row),
        row.blocked.map_or(0, |status| status.raw() as u64),
        row.retry_after, u64::from(row.executing),
        rows.iter().filter(|row| row.payload.is_some() || row.retry_after != 0).count() as u64,
    ]
}

pub(super) fn trace_receive_owner_rows() {
    let rows = rows();
    for row in rows.iter().filter(|row| row.payload.is_some() || row.retry_after != 0).take(4) {
        print_str(b"[retained-receive-lifecycle] file/payload/blocked/retry-after/executing/count=");
        for (index, value) in receive_owner_fields(row, rows).into_iter().enumerate() {
            if index != 0 { print_str(b"/"); }
            print_u64(value);
        }
        print_str(b"\n");
    }
}

fn route_live(projection: &IrpProjection) -> Option<usize> {
    let (index, _) = instance_by_driver_id(projection.driver_id.raw())?;
    let (physical, _, _) = hosted_driver_device_route_by_device_id(projection.device_id.raw())?;
    (physical == index).then_some(index)
}

fn finish_returned(file_id: FileId, returned: FileLifecycleReturn) -> bool {
    match io_manager_mut().finish_file_lifecycle(returned) {
        Ok(FileLifecycleResult::Returned { .. }) => true,
        Ok(FileLifecycleResult::Outstanding(owner)) => {
            rows_mut()[index(file_id).unwrap()].payload = Some(Payload::Retained(owner));
            true
        }
        Ok(FileLifecycleResult::NotEntered { status, prepared }) => {
            // No driver entry occurred. The manager can retry this exact preparation.
            retain(file_id, Payload::Prepared(prepared), status);
            true
        }
        Err(rejection) => {
            let (status, returned) = rejection.into_parts();
            retain(file_id, Payload::Returned(returned), status);
            false
        }
    }
}

fn dispatch_prepared(
    file_id: FileId,
    prepared: PreparedFileLifecycle,
    executor: NativeHandleCaller,
) -> bool {
    let projection = prepared.projection().clone();
    let Some(route) = route_live(&projection) else {
        // This operation has not entered a driver, so it remains retryable.
        retain(
            file_id,
            Payload::Prepared(prepared),
            nt_status::NtStatus::DEVICE_NOT_CONNECTED,
        );
        return false;
    };
    let executor_live = unsafe {
        crate::with_provider_process_manager(|pm| pm.validate_native_handle_caller(executor))
    };
    if executor_live.is_err() {
        retain(
            file_id,
            Payload::Prepared(prepared),
            nt_status::NtStatus::INVALID_HANDLE,
        );
        return false;
    }
    let row = &rows()[index(file_id).expect("lifecycle File owner missing")];
    let requestor_valid = projection.requestor_tid
        == u64::from(row.requestor.thread_lifetime().thread_id())
        && row.caller.original_thread() == row.requestor.thread_lifetime()
        && unsafe {
            crate::with_provider_process_manager(|pm| row.requestor.validate(pm))
        }
        .is_ok();
    if !requestor_valid {
        retain(
            file_id,
            Payload::Prepared(prepared),
            nt_status::NtStatus::INVALID_HANDLE,
        );
        return false;
    }
    let invocation = match io_manager_mut().begin_prepared_file_lifecycle(prepared) {
        Ok(invocation) => invocation,
        Err(rejection) => {
            let (status, prepared) = rejection.into_parts();
            retain(file_id, Payload::Prepared(prepared), status);
            return false;
        }
    };
    // The projection retains the original requestor TID. The system caller is
    // execution authority only, and does not reauthenticate an exited thread.
    match hosted_file_dispatch::execute_kept(route, executor, &projection, &[], &mut []) {
        BackendDispatch::Returned(result) => finish_returned(file_id, invocation.returned(outcome(result))),
        BackendDispatch::Pending(ticket) => {
            rows_mut()[index(file_id).expect("lifecycle File owner missing")].payload =
                Some(Payload::Running(invocation, ticket));
            true
        }
    }
}

/// The running lifecycle IRP's next turn: its true return, exactly once, or nothing yet.
fn collect_running(file_id: FileId, invocation: FileLifecycleInvocation, ticket: BackendTicket) -> bool {
    match hosted_backend_pumps::collect(ticket) {
        BackendCollected::Pending(ticket) => {
            rows_mut()[index(file_id).expect("lifecycle File owner missing")].payload =
                Some(Payload::Running(invocation, ticket));
            false
        }
        BackendCollected::Collected(result, _) =>
            finish_returned(file_id, invocation.returned(outcome(result))),
    }
}

fn outcome(result: HostedIrpTransportResult) -> FileLifecycleOutcome {
    match result {
        HostedIrpTransportResult::NotDispatched { status } => {
            FileLifecycleOutcome::NotEntered { status }
        }
        HostedIrpTransportResult::Returned {
            status: nt_status::NtStatus::PENDING,
            ..
        } => FileLifecycleOutcome::Pending,
        HostedIrpTransportResult::Returned {
            status,
            information,
            ..
        } => FileLifecycleOutcome::Returned { status, information },
        HostedIrpTransportResult::Indeterminate { transport_status } => {
            FileLifecycleOutcome::Indeterminate { transport_status }
        }
    }
}

fn ack_outcome(result: HostedIrpTransportResult) -> FileLifecycleAckOutcome {
    match result {
        HostedIrpTransportResult::NotDispatched { status } => {
            FileLifecycleAckOutcome::NotEntered { status }
        }
        HostedIrpTransportResult::Returned {
            status: nt_status::NtStatus::SUCCESS,
            information: 0,
            file_context: 0,
        } => FileLifecycleAckOutcome::Acknowledged,
        HostedIrpTransportResult::Returned {
            status,
            information: 0,
            file_context: 0,
        } if status.is_error() => FileLifecycleAckOutcome::Rejected { status },
        HostedIrpTransportResult::Indeterminate { transport_status } => {
            FileLifecycleAckOutcome::Indeterminate { transport_status }
        }
        HostedIrpTransportResult::Returned { .. } => FileLifecycleAckOutcome::Indeterminate {
            transport_status: nt_status::NtStatus::INVALID_PARAMETER,
        },
    }
}

fn finish_ack(file_id: FileId, returned: FileLifecycleAckReturn) -> bool {
    match io_manager_mut().finish_retained_file_lifecycle_ack(returned) {
        Ok(FileLifecycleAckResult::Acknowledged { .. }) => true,
        Ok(FileLifecycleAckResult::Retained(owner)) => {
            let uncertain = owner.acknowledgement_is_uncertain();
            rows_mut()[index(file_id).unwrap()].payload = Some(Payload::Retained(owner));
            if uncertain {
                rows_mut()[index(file_id).unwrap()].blocked = Some(nt_status::NtStatus::DEVICE_BUSY);
            } else {
                rows_mut()[index(file_id).unwrap()].retry_after =
                    monotonic_time_100ns().saturating_add(1_000_000);
            }
            true
        }
        Err(rejection) => {
            let (status, returned) = rejection.into_parts();
            retain(file_id, Payload::AckReturned(returned), status);
            false
        }
    }
}

fn drive_retained(file_id: FileId, owner: RetainedFileLifecycle) -> bool {
    if owner.acknowledgement_is_uncertain() {
        rows_mut()[index(file_id).unwrap()].payload = Some(Payload::Retained(owner));
        return false;
    }
    let ack = match io_manager_mut().begin_retained_file_lifecycle_ack(owner) {
        Ok(ack) => ack,
        Err(rejection) => {
            let (status, owner) = rejection.into_parts();
            rows_mut()[index(file_id).unwrap()].payload = Some(Payload::Retained(owner));
            if status != nt_status::NtStatus::DELETE_PENDING {
                rows_mut()[index(file_id).unwrap()].blocked = Some(status);
            }
            return false;
        }
    };
    let result = match route_live(ack.projection()) {
        Some(route) => match hosted_file_dispatch::control_kept(
            route,
            ack.irp_id(),
            FSD_DISPATCH_ACK_COMPLETION,
            0,
            &mut [],
        ) {
            BackendDispatch::Returned(result) => result,
            BackendDispatch::Pending(ticket) => {
                rows_mut()[index(file_id).unwrap()].payload = Some(Payload::AckRunning(ack, ticket));
                return true;
            }
        },
        None => HostedIrpTransportResult::NotDispatched {
            status: nt_status::NtStatus::DEVICE_NOT_CONNECTED,
        },
    };
    finish_ack(file_id, ack.returned(ack_outcome(result)))
}

/// The running ACK's next turn: its true result, exactly once, or nothing yet.
fn collect_ack_running(file_id: FileId, ack: FileLifecycleAckInvocation, ticket: BackendTicket) -> bool {
    match hosted_backend_pumps::collect(ticket) {
        BackendCollected::Pending(ticket) => {
            rows_mut()[index(file_id).unwrap()].payload = Some(Payload::AckRunning(ack, ticket));
            false
        }
        BackendCollected::Collected(result, _) =>
            finish_ack(file_id, ack.returned(ack_outcome(result))),
    }
}

fn drive_payload(file_id: FileId, executor: NativeHandleCaller) -> bool {
    let slot = index(file_id).expect("lifecycle File owner missing");
    if rows()[slot].executing
        || (rows()[slot].retry_after != 0
            && rows()[slot].retry_after > monotonic_time_100ns())
    {
        return false;
    }
    let Some(payload) = rows_mut()[slot].payload.take() else { return false };
    rows_mut()[slot].executing = true;
    rows_mut()[slot].blocked = None;
    rows_mut()[slot].retry_after = 0;
    let progress = match payload {
        Payload::Prepared(prepared) => dispatch_prepared(file_id, prepared, executor),
        Payload::Running(invocation, ticket) => collect_running(file_id, invocation, ticket),
        Payload::Returned(returned) => finish_returned(file_id, returned),
        Payload::Retained(owner) => drive_retained(file_id, owner),
        Payload::AckRunning(ack, ticket) => collect_ack_running(file_id, ack, ticket),
        Payload::AckReturned(returned) => finish_ack(file_id, returned),
    };
    rows_mut()[index(file_id).expect("executing lifecycle owner retained")].executing = false;
    progress
}

fn route_ready(instance_index: usize) -> bool {
    use crate::spawn_hosts::shared_ingress::owner::runtime;
    if !instance(instance_index).is_some_and(|instance| instance.ready) { return false; }
    let provider = unsafe { hosted_provider_dispatch_route_for_instance(instance_index) }
        .map_or(instance_index, |route| route.provider_instance);
    if !instance(provider).is_some_and(|instance| instance.ready) { return false; }
    let Some(route) = hosted_ingress_sources::primary_route(provider) else { return false; };
    matches!(unsafe { runtime::ready_for_admission(route) }, Ok(true))
}

fn projection_ready(projection: &IrpProjection) -> bool {
    route_live(projection).is_some_and(route_ready)
}

fn queued_route_ready(file_id: FileId) -> bool {
    let Some(file) = io_manager_mut().file(file_id) else { return false; };
    let Some((instance, _, _)) = hosted_driver_device_route_by_device_id(file.device_id.raw())
        else { return false; };
    route_ready(instance)
}

/// No queue claims, backend polling or native effects occur before parent parking.
pub(super) fn nested_ready(file_id: FileId) -> bool {
    let Some(slot) = index(file_id) else { return false; };
    nested_ready_at(slot, &mut PassClock::new(|| monotonic_time_100ns()))
}

/// Readiness of the row in `slot`; a scan passes the slot it holds instead of searching for it.
fn nested_ready_at<F: FnMut() -> u64>(slot: usize, clock: &mut PassClock<F>) -> bool {
    let row = &rows()[slot];
    let file_id = row.file_id;
    if row.executing || clock.deferred(row.retry_after) {
        return false;
    }
    match row.payload.as_ref() {
        Some(Payload::Prepared(prepared)) => projection_ready(prepared.projection()),
        Some(Payload::Returned(_)) | Some(Payload::AckReturned(_)) => true,
        Some(Payload::Running(_, ticket)) | Some(Payload::AckRunning(_, ticket)) =>
            hosted_backend_pumps::collectable(ticket),
        Some(Payload::Retained(owner)) => !owner.acknowledgement_is_uncertain()
            && projection_ready(owner.projection())
            && (io_manager_mut().retained_file_lifecycle_ack_ready(owner)
                || (io_manager_mut().completed_irp(owner.irp_id()).is_none()
                    && unsafe { nested_file_irp_completion_ready_exact(owner.irp_id().raw()) })),
        None => io_manager_mut().file(file_id).is_none()
            || (io_manager_mut().queued_peer_file_lifecycle_ready(file_id).unwrap_or(false)
                && queued_route_ready(file_id)),
    }
}

/// Drive only this canonical File's lifecycle, never another queued owner's operation.
pub(super) fn nested_step(file_id: FileId, executor: NativeHandleCaller) -> bool {
    if !nested_ready(file_id) { return false; }
    let _durable = crate::allocator::enter_durable();
    let slot = index(file_id).expect("ready lifecycle owner");
    if rows()[slot].payload.is_none() && io_manager_mut().file(file_id).is_none() {
        release_requestor(slot);
        return true;
    }
    let before = (rows()[slot].retry_after, rows()[slot].blocked);
    let mut completion_progress = false;
    if matches!(rows()[slot].payload, Some(Payload::Retained(_))) {
        // The exact READY hint was observed above. Transfer native completion to the
        // canonical manager before selecting its authenticated completion ACK.
        let was_ready = match rows()[slot].payload.as_ref() {
            Some(Payload::Retained(owner)) => io_manager_mut().retained_file_lifecycle_ack_ready(owner),
            _ => false,
        };
        rows_mut()[slot].executing = true;
        pump_io_manager();
        let slot = index(file_id).expect("completion-draining lifecycle owner retained");
        rows_mut()[slot].executing = false;
        completion_progress = !was_ready && match rows()[slot].payload.as_ref() {
            Some(Payload::Retained(owner)) => io_manager_mut().retained_file_lifecycle_ack_ready(owner),
            _ => false,
        };
    }
    let slot = index(file_id).expect("ready lifecycle owner retained");
    let progress = if rows()[slot].payload.is_some() {
        drive_payload(file_id, executor)
    } else {
        let tid = rows()[slot].requestor.thread_lifetime().thread_id() as u64;
        let prepared = match io_manager_mut().prepare_queued_peer_file_lifecycle(file_id, tid) {
            Ok(Some(prepared)) => prepared,
            _ => return false,
        };
        rows_mut()[slot].executing = true;
        let progress = dispatch_prepared(file_id, prepared, executor);
        rows_mut()[index(file_id).expect("executing lifecycle owner")].executing = false;
        progress
    };
    let slot = index(file_id).expect("stepped lifecycle owner retained");
    progress || completion_progress || before != (rows()[slot].retry_after, rows()[slot].blocked)
}

fn first_nested_ready() -> Option<FileId> {
    if quiet() {
        return None;
    }
    let mut clock = PassClock::new(|| monotonic_time_100ns());
    first_ready(rows().len(), &mut clock, nested_ready_at).map(|slot| rows()[slot].file_id)
}

pub(super) fn nested_work_ready() -> bool {
    first_nested_ready().is_some()
}

pub(super) fn nested_work_step(executor: NativeHandleCaller) -> bool {
    first_nested_ready().is_some_and(|file_id| nested_step(file_id, executor))
}

/// Drive bounded work without keeping an I/O-manager borrow across driver entry.
/// A pending or uncertain effect remains held by its exact File and generation.
pub(super) fn pump(executor: NativeHandleCaller) -> usize {
    let _durable = crate::allocator::enter_durable();
    RETRY_READY.store(false, Ordering::Release);
    let mut progress = 0;
    let mut ids = [0u64; 32];
    let now = monotonic_time_100ns();
    let cursor = unsafe { NEXT_PUMP_FILE_ID };
    let selection = nt_kernel_exec::select_cyclic_ids(
        rows().iter()
            .filter(|row| !row.executing && row.payload.is_some() && row.retry_after <= now)
            .map(|row| row.file_id.raw()),
        cursor,
        &mut ids,
    );
    // Publish the next cursor before driving: nested effects can change the row table.
    unsafe { NEXT_PUMP_FILE_ID = selection.next_cursor; }
    for id in ids[..selection.count].iter().copied() {
        let file_id = FileId(id);
        // An earlier exact driver entry may retire another selected File. Revalidate its
        // generational identity; drive_payload still checks execution and the retry gate.
        if index(file_id).is_some() {
            progress += usize::from(drive_payload(file_id, executor));
        }
    }
    for _ in 0..32 {
        let prepared = match io_manager_mut().prepare_next_queued_peer_file_lifecycle(|file_id| {
            rows()
                .iter()
                .find(|row| row.file_id == file_id && row.payload.is_none() && !row.executing)
                .map(|row| row.requestor.thread_lifetime().thread_id() as u64)
        }) {
            Ok(Some(prepared)) => prepared,
            Ok(None) => break,
            Err(_) => break,
        };
        let file_id = prepared.file_id();
        rows_mut()[index(file_id).expect("queued lifecycle owner")].executing = true;
        progress += usize::from(dispatch_prepared(file_id, prepared, executor));
        rows_mut()[index(file_id).expect("executing lifecycle owner")].executing = false;
    }
    closer::release_closers(executor);
    progress + retire()
}

/// Retire only after the canonical File is gone and every outstanding lifecycle
/// IRP has resolved. The manager's generational FileId prevents ABA reuse.
pub(super) fn retire() -> usize {
    if quiet() {
        return 0;
    }
    let mut retired = 0;
    let mut cursor = 0;
    while cursor < rows().len() {
        if !rows()[cursor].executing && rows()[cursor].payload.is_none()
            && io_manager_mut().file(rows()[cursor].file_id).is_none()
        {
            release_requestor(cursor);
            retired += 1;
        } else {
            cursor += 1;
        }
    }
    retired
}
