//! Borrowed backend dispatches whose pump stopped unfinished (#420).
//!
//! A backend caller (a video ACK, a lifecycle ACK, `execute`, or the video START intercept's
//! FindAdapter) borrows its output and has no File row. When its pump stops with no lane to keep it, where the root cannot wait for it,
//! the native continuation and an owned copy of the output stay here instead of becoming an
//! uncertain result. The root boundary resumes each kept pump; the caller keeps the ticket in
//! its own row and collects the true result on a later turn, exactly once
//! (`nt_hosted_runtime::KeptBackendPumps`).

use super::*;
use hosted_file_dispatch::BackendTail;
use nt_hosted_runtime::{BackendCollect, BackendTicket, KeptBackendPumps};

/// The native half a kept backend pump resumes.
enum Continuation {
    /// An exact IRP dispatch or completion-storage control.
    File(FileIrpPumpContinuation),
    /// The video START intercept's FindAdapter, on its own channel.
    VideoFindAdapter(hosted_video_find_adapter::Kept),
}

impl Continuation {
    fn nested_wait_identity(&self) -> Option<crate::win32k_glue::ServiceWaitYield> {
        match self {
            Self::File(continuation) => continuation.pump.as_ref()
                .and_then(component_scheduler::HostedPumpRestore::nested_wait_identity),
            Self::VideoFindAdapter(_) => None,
        }
    }

    fn retryable(&self) -> bool {
        match self {
            Self::File(continuation) => continuation.retry_without_new_child(),
            Self::VideoFindAdapter(kept) => kept.retryable(),
        }
    }

    /// Resume once. `Err` is a pump that has not returned yet; it stays kept.
    unsafe fn resume(self, output: &mut [u8]) -> Result<HostedIrpTransportResult, Self> {
        match self {
            Self::File(continuation) => match continuation.resume_after_child(output) {
                Ok(FileIrpResumeProgress::Completed(result)) => Ok(result),
                Ok(FileIrpResumeProgress::ChildWorkYield(continuation)) | Err(continuation) =>
                    Err(Self::File(continuation)),
            },
            Self::VideoFindAdapter(kept) => kept.resume().map_err(Self::VideoFindAdapter),
        }
    }
}

struct KeptBackend {
    continuation: Continuation,
    output: Vec<u8>,
    /// Owed once, when the native pump returns.
    tail: BackendTail,
    /// Only a START dispatched in child-work mode may claim a root child step.
    start_irp_id: Option<u64>,
    /// A proven no-entry child refusal is retried only after a lane goes idle.
    refused_child_epoch: Option<u64>,
}

/// The exact parked START parent, removed from the backend table while the flat root runs
/// one child. The caller must deposit a child observation or put this owner back unchanged.
#[must_use = "return the exact START parent to its kept backend row"]
pub(super) struct StartChildClaim {
    id: u64,
    parent: KeptBackend,
}

type Returned = (HostedIrpTransportResult, Vec<u8>);

static mut KEPT: KeptBackendPumps<KeptBackend, Returned> = KeptBackendPumps::new();

fn kept() -> &'static mut KeptBackendPumps<KeptBackend, Returned> {
    unsafe { &mut *core::ptr::addr_of_mut!(KEPT) }
}

/// Diagnostic only: a kept File/PnP pump that still owns this exact physical ingress route.
pub(super) struct RetainedFileRouteSnapshot {
    pub count: u64,
    pub irp_id: u64,
    pub dispatch_seq: u64,
    pub major: u64,
    pub instance: usize,
    pub dispatch_instance: usize,
    pub executor_tcb: u64,
    pub shared_va: u64,
    pub ordinary_worker: bool,
    pub pump_kind: u64,
    pub retryable: bool,
    pub awaiting_own_wake: bool,
    pub scheduler_yield_pending: bool,
}

pub(super) fn retained_file_route_snapshot(
    route: nt_component_suspension::peer_registry::PeerRoute,
) -> Option<RetainedFileRouteSnapshot> {
    let mut sample = None;
    let mut count = 0u64;
    kept().inspect_kept(|_, row| {
        let Continuation::File(continuation) = &row.continuation else { return; };
        if continuation.ingress_route != route { return; }
        count = count.saturating_add(1);
        if sample.is_none() {
            sample = Some(RetainedFileRouteSnapshot {
                count: 0,
                irp_id: continuation.canonical_irp_id,
                dispatch_seq: continuation.epoch(),
                major: continuation.major,
                instance: continuation.inst,
                dispatch_instance: continuation.dispatch_index,
                executor_tcb: continuation.executor_tcb,
                shared_va: continuation.shared_va,
                ordinary_worker: continuation.ordinary_worker,
                pump_kind: continuation.pump_kind_for_census(),
                retryable: continuation.retry_without_new_child(),
                awaiting_own_wake: continuation.awaiting_own_wake(),
                scheduler_yield_pending: continuation.scheduler_yield_pending(),
            });
        }
    });
    sample.map(|mut sample| {
        sample.count = count;
        sample
    })
}

/// Copy the kept START owners before an undriven root gate prints them. A ticket is a selector,
/// and the physical identity is an observation only; neither grants permission to redrive it.
#[derive(Clone, Copy)]
struct StartOwnerReceipt {
    ticket: u64,
    irp_id: u64,
    driver_domain: u64,
    driver_cookie: u64,
    route: Option<nt_component_suspension::peer_registry::PeerRoute>,
    dispatch_epoch: u64,
    pump_kind: u64,
    child_ready: bool,
    retryable: bool,
    awaiting_wake: bool,
    refused_epoch: Option<u64>,
    physical: Option<component_scheduler::ChildWorkPhysicalIdentity>,
}

pub(super) fn trace_start_owners_for_running_route(
    running_route: nt_component_suspension::peer_registry::PeerRoute,
) -> bool {
    static SAMPLES: AtomicU64 = AtomicU64::new(0);
    let sample = SAMPLES.fetch_add(1, Ordering::Relaxed) + 1;
    if sample > 16 && !sample.is_power_of_two() { return false; }
    trace_start_owners(sample, Some(running_route), None)
}

/// The lifecycle census also reaches a suspended, idle lane. Filter by its exact canonical IRP
/// so this diagnostic cannot accidentally attribute another driver's START to that lifecycle.
pub(super) fn trace_start_owners_for_lifecycle_irp(irp_id: u64) {
    static SAMPLES: AtomicU64 = AtomicU64::new(0);
    let sample = SAMPLES.fetch_add(1, Ordering::Relaxed) + 1;
    if sample <= 16 || sample.is_power_of_two() {
        let _ = trace_start_owners(sample, None, Some(irp_id));
        // A nested provider can own a different START IRP from this lifecycle row.
        // Preserve its own wait/Call receipt instead of attributing it to the parent.
        unsafe { trace_nested_start_receives(sample); }
    }
}

unsafe fn trace_nested_start_receives(sample: u64) {
    use crate::spawn_hosts::shared_ingress::owner::runtime;
    #[derive(Clone, Copy)]
    struct Receipt {
        ticket: u64,
        irp: u64,
        wait: crate::win32k_glue::ServiceWaitYield,
        phase: u64,
        rows: u64,
        readiness: u64,
        held: u64,
        held_reply: u64,
        held_info: u64,
        exact_ready: bool,
    }
    let mut receipts = [None; 8];
    let mut total = 0usize;
    kept().inspect_kept(|ticket, row| {
        let Some(irp) = row.start_irp_id else { return; };
        let Continuation::File(continuation) = &row.continuation else { return; };
        let Some(wait) = continuation.pump.as_ref()
            .and_then(component_scheduler::HostedPumpRestore::nested_wait_identity) else { return; };
        let slot = total;
        total += 1;
        if slot >= receipts.len() { return; }
        let witness = runtime::service_wait_page_holder_witness(wait.route, wait.dispatch, wait.reply, wait.token);
        let (held, held_reply, held_info) = match runtime::pending_route_snapshot(wait.route) {
            Ok(Some((reply, info))) => (1, reply, info),
            Ok(None) => (0, 0, 0),
            Err(_) => (2, 0, 0),
        };
        let exact_ready = continuation.canonical_irp_id == irp && continuation.ingress_route == wait.route
            && continuation.pump.as_ref().is_some_and(|pump| pump.ready_nested_acknowledged_wait().is_some());
        receipts[slot] = Some(Receipt { ticket, irp, wait, phase: witness.phase, rows: witness.exact_rows,
            readiness: u64::from(witness.readiness as u8), held, held_reply, held_info, exact_ready });
    });
    if total == 0 { return; }
    let fences = ordinary_start_fences();
    let scoped = !backend_resume_scope_available();
    let running = runtime::running_lane().is_some();
    for row in receipts.into_iter().flatten() {
        let wait = row.wait;
        let route = wait.route.identity();
        crate::serial_records::print_exact_line(format_args!(
            "[kept-receive] sample={} ticket={} irp={} route={} domain={} dgen={} executor={} lane={} lgen={} epoch={} reply={} token={} rows={} phase={} readiness={} held={} hreply={} hinfo=0x{:x} exact-ready={} scope={} fences=0x{:x} running={} total={}",
            sample, row.ticket, row.irp, wait.route.badge(), route.domain, route.domain_generation,
            route.executor, u64::from(route.lane.index), route.lane.generation, wait.dispatch.epoch(),
            wait.reply, wait.token, row.rows, row.phase, row.readiness, row.held, row.held_reply,
            row.held_info, u64::from(row.exact_ready), u64::from(scoped), fences, u64::from(running), total));
    }
}

fn trace_start_owners(
    sample: u64,
    running_route: Option<nt_component_suspension::peer_registry::PeerRoute>,
    lifecycle_irp: Option<u64>,
) -> bool {
    let mut receipts = [None; 8];
    let mut total = 0u64;
    let mut captured = 0usize;
    kept().inspect_kept(|ticket, row| {
        let Some(irp_id) = row.start_irp_id else { return; };
        if lifecycle_irp.is_some_and(|wanted| wanted != irp_id) { return; }
        total = total.saturating_add(1);
        if captured == receipts.len() { return; }
        let (driver_domain, driver_cookie, route, dispatch_epoch, pump_kind, child_ready, retryable, awaiting_wake, physical) =
            match &row.continuation {
                Continuation::File(continuation) => (
                    continuation.d.hosted_domain_id, continuation.d.hosted_domain_cookie,
                    Some(continuation.ingress_route), continuation.epoch(),
                    continuation.pump_kind_for_census(),
                    continuation.child_work_ready(), continuation.retry_without_new_child(),
                    continuation.awaiting_own_wake(), continuation.pump.as_ref()
                        .and_then(component_scheduler::HostedPumpRestore::child_work_identity),
                ),
                Continuation::VideoFindAdapter(_) => (0, 0, None, 0, 0, false, false, false, None),
            };
        receipts[captured] = Some(StartOwnerReceipt {
            ticket, irp_id, driver_domain, driver_cookie, route, dispatch_epoch, pump_kind,
            child_ready, retryable,
            awaiting_wake, refused_epoch: row.refused_child_epoch, physical,
        });
        captured += 1;
    });

    print_str(b"[kept-start-owner-census] sample/total/captured/running-route/lifecycle-irp=");
    for value in [sample, total, captured as u64,
        running_route.map_or(0, |route| route.badge()), lifecycle_irp.unwrap_or(0)] {
        print_str(b"/"); print_u64(value);
    }
    print_str(b"\n");
    if total == 0 {
        if let Some(irp_id) = lifecycle_irp {
            unsafe {
                super::hosted_lower_pnp_work::trace_lower_pnp_owners_for_start(
                    sample, 0, irp_id, 0, 0,
                );
            }
        }
    }
    for receipt in receipts.into_iter().flatten() {
        let route = receipt.route;
        print_str(b"[kept-start-owner] sample/ticket/irp/driver-domain/driver-cookie/route/domain/domain-gen/lane/lane-gen/executor/epoch/route-match/child-ready/retryable/awaiting-wake/refused-epoch/pump-kind=");
        for value in [sample, receipt.ticket, receipt.irp_id,
            receipt.driver_domain, receipt.driver_cookie,
            route.map_or(0, |route| route.badge()),
            route.map_or(0, |route| route.identity().domain),
            route.map_or(0, |route| route.identity().domain_generation),
            route.map_or(0, |route| u64::from(route.identity().lane.index)),
            route.map_or(0, |route| route.identity().lane.generation),
            route.map_or(0, |route| route.identity().executor), receipt.dispatch_epoch,
            u64::from(running_route.is_some() && route == running_route), u64::from(receipt.child_ready),
            u64::from(receipt.retryable), u64::from(receipt.awaiting_wake),
            receipt.refused_epoch.unwrap_or(0), receipt.pump_kind] {
            print_str(b"/"); print_u64(value);
        }
        print_str(b"\n");
        unsafe {
            super::hosted_lower_pnp_work::trace_lower_pnp_owners_for_start(
                sample, receipt.ticket, receipt.irp_id,
                receipt.driver_domain, receipt.driver_cookie,
            );
        }
        let physical = receipt.physical;
        print_str(b"[kept-start-physical] sample/ticket/present/route/domain/domain-gen/lane/lane-gen/epoch/reply/tcb=");
        for value in [sample, receipt.ticket, u64::from(physical.is_some()),
            physical.map_or(0, |physical| physical.route.badge()),
            physical.map_or(0, |physical| physical.route.identity().domain),
            physical.map_or(0, |physical| physical.route.identity().domain_generation),
            physical.map_or(0, |physical| u64::from(physical.dispatch.lane().index)),
            physical.map_or(0, |physical| physical.dispatch.lane().generation),
            physical.map_or(0, |physical| physical.dispatch.epoch()),
            physical.map_or(0, |physical| physical.reply_cap),
            physical.map_or(0, |physical| physical.tcb)] {
            print_str(b"/"); print_u64(value);
        }
        print_str(b"\n");
    }
    true
}

/// Read-only census of exact retained STARTs before any root turn can return early.
pub(super) fn start_child_probe(epoch: u64) -> (u64, u64, u64, u64) {
    let (mut retained, mut ready, mut refused, mut retryable) = (0, 0, 0, 0);
    kept().inspect_kept(|_, row| {
        if row.start_irp_id.is_none() { return; }
        retained += 1;
        if matches!(&row.continuation,
            Continuation::File(continuation) if continuation.child_work_ready()) {
            ready += 1;
        }
        if row.refused_child_epoch == Some(epoch) { refused += 1; }
        if row.continuation.retryable() { retryable += 1; }
    });
    (retained, ready, refused, retryable)
}

/// What a backend dispatch gave its caller.
#[must_use = "a pending backend dispatch must be kept and collected"]
pub(super) enum BackendDispatch {
    /// Returned in place; the output is already in the caller's buffer.
    Returned(HostedIrpTransportResult),
    /// Still running; keep the ticket and collect it on a later turn.
    Pending(BackendTicket),
}

/// What the caller's turn found for its ticket.
pub(super) enum BackendCollected {
    /// Still running: the ticket is handed back and this turn has no other effect.
    Pending(BackendTicket),
    /// The true result and the output the dispatch wrote, exactly once.
    Collected(HostedIrpTransportResult, Vec<u8>),
}

/// Dispatch `major` to `inst` exactly as `dispatch_irp_for_instance_exact`, except that an
/// unfinished pump with no lane to keep it is kept here for the caller (#420). The row and the
/// owned output are reserved before the provider can enter; a refused reservation is a
/// certainly unentered `INSUFFICIENT_RESOURCES`. `tail` runs once, on whichever path the native
/// return arrives. `None` is the exact dispatch's own "the instance is not available", when the
/// tail leaves it as such.
pub(super) unsafe fn dispatch_exact(
    inst: usize,
    major: u64,
    minor: u64,
    device_object: u64,
    canonical_irp_id: u64,
    canonical_file_id: u64,
    fsctl: u64,
    file_id: u64,
    requestor_tid: u64,
    dispatch_request: Option<IrpDispatchRequest>,
    in_data: &[u8],
    out: &mut [u8],
    caller: nt_process::native_handle::NativeHandleCaller,
    tail: BackendTail,
) -> Option<BackendDispatch> {
    let mut output = Vec::new();
    if kept().reserve().is_err() || output.try_reserve_exact(out.len()).is_err() {
        return tail.finish(Some(HostedIrpTransportResult::NotDispatched {
            status: nt_status::NtStatus::INSUFFICIENT_RESOURCES,
        })).map(BackendDispatch::Returned);
    }
    match dispatch_irp_for_instance_exact_retaining(
        inst, major, minor, device_object, canonical_irp_id, canonical_file_id, fsctl, file_id,
        requestor_tid, dispatch_request, in_data, out, caller,
    ) {
        HostedIrpDispatchProgress::Returned(result) =>
            tail.finish(result).map(BackendDispatch::Returned),
        HostedIrpDispatchProgress::ChildWorkYield(continuation) => {
            // The native output is copied only when the pump returns; size it exactly as the
            // caller's buffer.
            output.resize(out.len(), 0);
            let ticket = kept().keep(KeptBackend {
                continuation: Continuation::File(continuation), output, tail,
                start_irp_id: None,
                refused_child_epoch: None,
            });
            trace(b"kept", ticket.id());
            Some(BackendDispatch::Pending(ticket))
        }
    }
}

/// Enter only an exact PnP START with a child-work-capable pump. The caller retains the
/// backend ticket and the canonical I/O Manager IRP while the root owns any selected child.
/// Other backend dispatches continue through [`dispatch_exact`] in retaining mode.
pub(super) unsafe fn dispatch_exact_child_work(
    inst: usize,
    major: u64,
    minor: u64,
    device_object: u64,
    canonical_irp_id: u64,
    canonical_file_id: u64,
    fsctl: u64,
    file_id: u64,
    requestor_tid: u64,
    dispatch_request: Option<IrpDispatchRequest>,
    in_data: &[u8],
    out: &mut [u8],
    caller: nt_process::native_handle::NativeHandleCaller,
    tail: BackendTail,
) -> Option<BackendDispatch> {
    if major != IRP_MJ_PNP || minor != IRP_MN_START_DEVICE || canonical_irp_id == 0 {
        return tail.finish(Some(HostedIrpTransportResult::NotDispatched {
            status: nt_status::NtStatus::INVALID_PARAMETER,
        })).map(BackendDispatch::Returned);
    }
    let mut output = Vec::new();
    if kept().reserve().is_err() || output.try_reserve_exact(out.len()).is_err() {
        return tail.finish(Some(HostedIrpTransportResult::NotDispatched {
            status: nt_status::NtStatus::INSUFFICIENT_RESOURCES,
        })).map(BackendDispatch::Returned);
    }
    match dispatch_irp_for_instance_exact_suspend_aware(
        inst, major, minor, device_object, canonical_irp_id, canonical_file_id, fsctl, file_id,
        requestor_tid, dispatch_request, in_data, out, caller,
    ) {
        HostedIrpDispatchProgress::Returned(result) =>
            tail.finish(result).map(BackendDispatch::Returned),
        HostedIrpDispatchProgress::ChildWorkYield(continuation) => {
            output.resize(out.len(), 0);
            let nested_wait = continuation.pump.as_ref()
                .and_then(component_scheduler::HostedPumpRestore::nested_wait_identity);
            let ticket = kept().keep(KeptBackend {
                continuation: Continuation::File(continuation), output, tail,
                start_irp_id: Some(canonical_irp_id),
                refused_child_epoch: None,
            });
            trace(b"start-child-kept", ticket.id());
            if let Some(wait) = nested_wait {
                trace_start_nested_wait_owner(ticket.id(), canonical_irp_id, wait);
            }
            Some(BackendDispatch::Pending(ticket))
        }
    }
}

/// One authoritative predicate for both the read-only root recheck and the exact claim.
fn claimable_start_child(row: &KeptBackend, epoch: u64) -> bool {
    row.start_irp_id.is_some()
        && row.refused_child_epoch != Some(epoch)
        && matches!(&row.continuation,
            Continuation::File(continuation) if continuation.child_work_ready())
}

/// A parent redrive may produce another child after the root's prior selector pass.
pub(super) fn start_child_ready(epoch: u64) -> bool {
    kept().resumable(|row| claimable_start_child(row, epoch)).next().is_some()
}

/// Claim the newest exact START parent that needs a child, without running a child or
/// borrowing the table across the root's child pass. Older parents remain parked.
pub(super) fn claim_newest_start_child(epoch: u64) -> Option<StartChildClaim> {
    let id = kept().resumable(|row| claimable_start_child(row, epoch)).max()?;
    let parent = kept().take_pump(id)?;
    Some(StartChildClaim { id, parent })
}

/// Two matching STARTs are enough to prove ambiguity without allocating during a
/// retained AddDevice turn. These are read-only candidates; the exact kept row is
/// revalidated when claimed.
pub(super) fn matching_start_prerequisite_candidates(
    route: nt_component_suspension::peer_registry::PeerRoute,
    epoch: u64,
) -> [nt_driver_start::StartChildCandidate; 2] {
    let empty = nt_driver_start::StartChildCandidate {
        ticket: 0, route, child_ready: false, parent_retryable: false,
        refused_at_epoch: None,
    };
    let mut candidates = [empty; 2];
    let mut found = 0;
    kept().inspect_kept(|id, row| {
        if row.start_irp_id.is_some() {
            trace_start_candidate_reasons(id, row, route, epoch);
        }
        if found == 2 || !start_same_physical_route(row, route)
            || row.refused_child_epoch == Some(epoch) { return; }
        let child_ready = claimable_start_child(row, epoch);
        let parent_retryable = row.continuation.retryable();
        if !child_ready && !parent_retryable { return; }
        candidates[found] = nt_driver_start::StartChildCandidate {
            ticket: id, route, child_ready, parent_retryable,
            refused_at_epoch: row.refused_child_epoch,
        };
        found += 1;
    });
    candidates
}

/// Diagnostic only: bit 0 is START, 1 no same-epoch refusal, 2 File,
/// 3 child ready, 4 exact route, 5 exact instance/domain and executor,
/// 6 current primary route. No bit grants admission or changes ownership.
fn trace_start_candidate_reasons(
    id: u64,
    row: &KeptBackend,
    route: nt_component_suspension::peer_registry::PeerRoute,
    epoch: u64,
) {
    static TRACED: AtomicU64 = AtomicU64::new(0);
    let n = TRACED.fetch_add(1, Ordering::Relaxed) + 1;
    if n > 24 && !n.is_power_of_two() { return; }
    let mut bits = 1u64;
    if row.refused_child_epoch != Some(epoch) { bits |= 1 << 1; }
    if let Continuation::File(continuation) = &row.continuation {
        bits |= 1 << 2;
        if continuation.child_work_ready() { bits |= 1 << 3; }
        if continuation.ingress_route == route { bits |= 1 << 4; }
        if instance(continuation.inst).is_some_and(|current| {
            instance_domain_identity(current) == instance_domain_identity(continuation.d)
                && current.tcb == route.identity().executor
        }) { bits |= 1 << 5; }
        if hosted_ingress_sources::primary_route(continuation.inst) == Some(route) {
            bits |= 1 << 6;
        }
    }
    print_str(b"[start-candidate-reasons] n/id/epoch/bits=");
    print_u64(n); print_str(b"/"); print_u64(id);
    print_str(b"/"); print_u64(epoch);
    print_str(b"/"); print_u64(bits);
    print_str(b"\n");
}

fn start_matches_route(
    row: &KeptBackend,
    route: nt_component_suspension::peer_registry::PeerRoute,
    epoch: u64,
) -> bool {
    claimable_start_child(row, epoch) && start_same_physical_route(row, route)
}

fn start_same_physical_route(
    row: &KeptBackend,
    route: nt_component_suspension::peer_registry::PeerRoute,
) -> bool {
    if row.start_irp_id.is_none() { return false; }
    let Continuation::File(continuation) = &row.continuation else { return false; };
    continuation.ingress_route == route
        && instance(continuation.inst).is_some_and(|current| {
            instance_domain_identity(current) == instance_domain_identity(continuation.d)
                && current.tcb == route.identity().executor
        })
        && hosted_ingress_sources::primary_route(continuation.inst) == Some(route)
}

/// Read-only exact prerequisite probe. A numeric ticket is only a selector: the
/// claim below repeats every route, instance, executor and readiness check before
/// removing the physical owner from the kept table.
pub(super) fn exact_start_prerequisite_candidate(
    id: u64,
    route: nt_component_suspension::peer_registry::PeerRoute,
    epoch: u64,
) -> Option<nt_driver_start::StartChildCandidate> {
    let mut candidate = None;
    kept().inspect_kept(|current, row| {
        if current == id && start_same_physical_route(row, route)
            && row.refused_child_epoch != Some(epoch) {
            let child_ready = claimable_start_child(row, epoch);
            let parent_retryable = row.continuation.retryable();
            if !child_ready && !parent_retryable { return; }
            candidate = Some(nt_driver_start::StartChildCandidate {
                ticket: id,
                route,
                child_ready,
                parent_retryable,
                refused_at_epoch: row.refused_child_epoch,
            });
        }
    });
    candidate
}

/// Check one kept parent's current physical route and service-call readiness before
/// an exact parent redrive. The redrive repeats these checks after claiming it.
pub(super) fn exact_start_parent_retryable(
    id: u64,
    route: nt_component_suspension::peer_registry::PeerRoute,
) -> bool {
    let mut ready = false;
    kept().inspect_kept(|current, row| {
        if current == id {
            ready = start_same_physical_route(row, route) && row.continuation.retryable();
        }
    });
    ready
}

/// Read-only candidates for the *current* running dispatch. A kept ticket and
/// matching badge alone are insufficient: the physical scheduler continuation
/// must still hold this lane generation, dispatch, Reply, and executor source.
pub(super) unsafe fn running_start_parent_candidates(
    running: &crate::spawn_hosts::shared_ingress::owner::runtime::RunningSnapshot,
) -> Option<[nt_driver_start::StartChildCandidate; 2]> {
    let route = running.route?;
    let empty = nt_driver_start::StartChildCandidate {
        ticket: 0, route, child_ready: false, parent_retryable: false,
        refused_at_epoch: None,
    };
    let mut candidates = [empty; 2];
    let Ok(reply) = crate::spawn_hosts::shared_ingress::owner::runtime::current_reply(route)
    else { return None; };
    let mut found = 0;
    kept().inspect_kept(|id, row| {
        if found == candidates.len() || !running_start_physical_matches(row, running, reply) {
            return;
        }
        let Continuation::File(continuation) = &row.continuation else { return; };
        candidates[found] = nt_driver_start::StartChildCandidate {
            ticket: id, route, child_ready: continuation.child_work_ready(),
            parent_retryable: continuation.retry_without_new_child(),
            refused_at_epoch: row.refused_child_epoch,
        };
        found += 1;
    });
    Some(candidates)
}

fn running_start_physical_matches(
    row: &KeptBackend,
    running: &crate::spawn_hosts::shared_ingress::owner::runtime::RunningSnapshot,
    reply: u64,
) -> bool {
    let (Some(route), Some(dispatch), Some(source)) =
        (running.route, running.dispatch, running.physical) else { return false; };
    if running.quarantined != Some(false)
        || running.lane != dispatch.lane()
        || !start_same_physical_route(row, route)
    { return false; }
    let Continuation::File(continuation) = &row.continuation else { return false; };
    continuation.pump.as_ref()
        .and_then(component_scheduler::HostedPumpRestore::child_work_identity)
        .is_some_and(|physical| physical.route == route
            && physical.dispatch == dispatch
            && physical.reply_cap == reply
            && physical.tcb == source.tcb
            && physical.pml4 == source.pml4)
}

/// Recheck all physical identities immediately before the exact kept-ticket
/// claim. The claimed continuation and scheduler authenticate them again before
/// their native receive; this function never redrives another START.
pub(super) unsafe fn redrive_exact_running_start(
    id: u64,
    route: nt_component_suspension::peer_registry::PeerRoute,
    running: &crate::spawn_hosts::shared_ingress::owner::runtime::RunningSnapshot,
) -> bool {
    if running.route != Some(route) { return false; }
    let Some(candidates) = running_start_parent_candidates(running) else { return false; };
    if candidates.iter().filter(|candidate| candidate.ticket != 0).count() != 1
        || !candidates.iter().any(|candidate| candidate.ticket == id
            && candidate.parent_retryable && !candidate.child_ready)
    { return false; }
    redrive_exact_start(id, route)
}

/// Remove only the chosen START. A reused ticket or changed physical route never
/// consumes the owner's child observation.
pub(super) fn claim_exact_start_child(
    id: u64,
    route: nt_component_suspension::peer_registry::PeerRoute,
    epoch: u64,
) -> Option<StartChildClaim> {
    let mut eligible = false;
    kept().inspect_kept(|current, row| {
        if current == id { eligible = start_matches_route(row, route, epoch); }
    });
    if !eligible { return None; }
    let parent = kept().take_pump(id)?;
    if !start_matches_route(&parent, route, epoch) {
        if kept().unfinished(id, parent).is_err() {
            unreachable!("exact START owner lost its kept backend row");
        }
        return None;
    }
    trace(b"start-prerequisite-claimed", id);
    Some(StartChildClaim { id, parent })
}

/// An admission refusal ran no child. Return the unchanged parent so the root can wait for
/// the next lane-idle epoch without manufacturing a child observation.
pub(super) fn release_start_child(mut claim: StartChildClaim, refused_epoch: Option<u64>) {
    claim.parent.refused_child_epoch = refused_epoch;
    if kept().unfinished(claim.id, claim.parent).is_err() {
        unreachable!("claimed START parent lost its kept backend row");
    }
}

/// Deposit the root's one-use child observation in the exact claimed START continuation.
/// A rejected observation is returned to the root; the parent remains parked unchanged.
pub(super) fn deposit_start_child(
    mut claim: StartChildClaim,
    step: crate::service_sec_image::NestedChildStep,
) -> Result<u64, crate::service_sec_image::NestedChildStep> {
    let result = match &mut claim.parent.continuation {
        Continuation::File(continuation) => continuation.record_child_step(step),
        Continuation::VideoFindAdapter(_) => unreachable!("START claim selected video channel"),
    };
    let id = claim.id;
    release_start_child(claim, None);
    result.map(|()| id)
}

/// Hold room for one FindAdapter pump before it enters, so [`keep_channel`] never allocates.
pub(super) fn reserve_channel() -> Result<(), ()> {
    kept().reserve()
}

/// Keep the video START intercept's unfinished FindAdapter pump, after a successful
/// [`reserve_channel`]. It writes no output; its return is collected like any kept dispatch's.
pub(super) fn keep_channel(pump: hosted_video_find_adapter::Kept) -> BackendTicket {
    let ticket = kept().keep(KeptBackend {
        continuation: Continuation::VideoFindAdapter(pump),
        output: Vec::new(),
        tail: BackendTail::None,
        start_irp_id: None,
        refused_child_epoch: None,
    });
    trace(b"kept", ticket.id());
    ticket
}

/// Run first in the caller's turn, before any other effect.
pub(super) fn collect(ticket: BackendTicket) -> BackendCollected {
    match kept().collect(ticket).expect("a move-only backend ticket names its kept row") {
        BackendCollect::Pending(ticket) => BackendCollected::Pending(ticket),
        BackendCollect::Collected((result, output)) => BackendCollected::Collected(result, output),
    }
}

/// Whether a kept pump returned since the last call; taking it clears it (#420). The root's
/// collection pass opens on this alone, so a return never waits for an unrelated event.
pub(super) fn take_return_wake() -> bool {
    kept().take_return_wake()
}

/// Whether the ticket's next collection would find its true result. Changes nothing.
pub(super) fn collectable(ticket: &BackendTicket) -> bool {
    kept().collectable(ticket)
}

/// Both ordinary readiness and redrive must respect the same scoped proof owner.
unsafe fn backend_resume_scope_available() -> bool {
    let unscoped: Option<ActivePendingScsiProofAuthority> = None;
    matches!(nt_hosted_runtime::scoped_resume(pending_scsi_proof_slot(), unscoped),
        nt_hosted_runtime::ScopedResume::Resume)
}

/// Ordinary START redrive waits behind younger physical owners and a parked AddDevice.
/// That turn may resume only its independently checked START prerequisite.
unsafe fn ordinary_start_fences() -> u64 {
    let turns = crate::service_sec_image::parked_turn_snapshot();
    u64::from(crate::driver_launch::unsettled_queued_callback())
        | (u64::from(turns.queued_callback_exclusive) << 1)
        | (u64::from(crate::driver_launch::generic_file_pump_unsettled_after(0)) << 2)
        | (u64::from(turns.add_device_exclusive) << 3)
}

/// The ordinary root pass may have seen a kept row before its provider's next Call was
/// stored, and no later event announces a stored Call. Publish the rows [`redrive`] would now
/// resume as a stable observation, without claiming one. Only a START waits behind the fences.
pub(super) unsafe fn ready_receive_identity() -> Option<u64> {
    if kept().is_empty() || !backend_resume_scope_available() { return None; }
    let start_fenced = ordinary_start_fences() != 0;
    let mut count = 0u64;
    let mut identity = 0u64;
    kept().inspect_kept(|ticket, row| {
        if row.start_irp_id.is_some() && start_fenced { return; }
        let Continuation::File(continuation) = &row.continuation else { return; };
        let Some(wait) = continuation.pump.as_ref()
            .and_then(|pump| pump.ready_service_wait()) else { return; };
        let irp = continuation.canonical_irp_id;
        if continuation.ingress_route != wait.route
            || row.start_irp_id.is_some_and(|start| start != irp)
        {
            return;
        }
        let hash = [ticket, irp, component_scheduler::service_wait_identity(wait)]
            .into_iter().fold(0xcbf2_9ce4_8422_2325u64, |hash, value|
                (hash ^ value).wrapping_mul(0x100_0000_01b3));
        count += 1;
        identity = identity.wrapping_add(hash);
    });
    (count != 0).then_some((identity ^ count).wrapping_mul(0x100_0000_01b3))
}

/// The held waits of kept dispatches other than START, which has its own receipts.
pub(super) unsafe fn held_wait_receipts(visit: &mut dyn FnMut(u64, [u64; 9])) {
    kept().inspect_kept(|_, row| {
        if row.start_irp_id.is_some() { return; }
        let Continuation::File(continuation) = &row.continuation else { return; };
        if let Some(receipt) = continuation.pump.as_ref()
            .and_then(|pump| pump.held_wait_receipt())
        {
            visit(continuation.canonical_irp_id, receipt);
        }
    });
}

/// Root boundary only: resume each kept backend pump once. A return is held for its caller; a
/// pump that stops again, or refuses with no effect, stays kept and is never replayed.
pub(super) unsafe fn redrive() -> usize {
    if kept().is_empty() || !backend_resume_scope_available() { return 0; }
    let mut ids = Vec::new();
    let start_fenced = ordinary_start_fences() != 0;
    let ready = |kept: &KeptBackend| kept.continuation.retryable()
        && (kept.start_irp_id.is_none() || !start_fenced);
    let count = kept().resumable(ready).count();
    if count == 0 || ids.try_reserve(count).is_err() { return 0; }
    ids.extend(kept().resumable(ready));
    let mut progressed = 0;
    for id in ids {
        // A resume may keep or collect another row: hold no borrow across it.
        let Some(parent) = kept().take_pump(id)
        else { continue };
        progressed += usize::from(resume_claimed_backend(id, parent));
    }
    if progressed != 0 {
        // File rows (lifecycle, lower File work) collect on the File delivery retry.
        crate::service_sec_image::FILE_IO_DELIVERY_RETRY_PENDING.store(true, Ordering::Release);
    }
    progressed
}

/// Resume one deposited START certificate while its matching AddDevice turn remains
/// parked. The ordinary redrive's younger-owner and scoped-SCSI fences still apply.
pub(super) unsafe fn redrive_exact_start(
    id: u64,
    route: nt_component_suspension::peer_registry::PeerRoute,
) -> bool {
    if !exact_start_resume_allowed() {
        trace_exact_start_redrive(1, id, false);
        return false;
    }
    let mut eligible = false;
    kept().inspect_kept(|current, row| {
        if current == id {
            eligible = start_same_physical_route(row, route) && row.continuation.retryable();
        }
    });
    if !eligible {
        trace_exact_start_redrive(2, id, false);
        return false;
    }
    let Some(parent) = kept().take_pump(id) else {
        trace_exact_start_redrive(3, id, false);
        return false;
    };
    if !start_same_physical_route(&parent, route) || !parent.continuation.retryable() {
        if kept().unfinished(id, parent).is_err() {
            unreachable!("exact START owner lost its kept backend row");
        }
        trace_exact_start_redrive(2, id, false);
        return false;
    }
    trace(b"start-prerequisite-resume", id);
    let returned = resume_claimed_backend(id, parent);
    if returned {
        crate::service_sec_image::FILE_IO_DELIVERY_RETRY_PENDING.store(true, Ordering::Release);
    }
    trace_exact_start_redrive(4, id, returned);
    returned
}

/// Diagnostic only: 1 fence, 2 not retryable, 3 claim lost, 4 resumed.
/// The row fields are read after the decision and never authorize another effect.
fn trace_exact_start_redrive(stage: u64, id: u64, returned: bool) {
    static TRACED: AtomicU64 = AtomicU64::new(0);
    let n = TRACED.fetch_add(1, Ordering::Relaxed) + 1;
    if n > 16 && !n.is_power_of_two() { return; }
    let mut row_state = [0u64; 5];
    kept().inspect_kept(|current, row| {
        if current != id { return; }
        row_state[0] = 1;
        if let Continuation::File(continuation) = &row.continuation {
            row_state[1] = u64::from(continuation.retry_without_new_child());
            row_state[2] = u64::from(continuation.child_work_ready());
            row_state[3] = continuation.pump_kind_for_census();
            row_state[4] = u64::from(continuation.awaiting_own_wake());
        }
    });
    let fences = u64::from(unsafe { crate::driver_launch::unsettled_queued_callback() })
        | (u64::from(crate::service_sec_image::parked_turn_snapshot().queued_callback_exclusive) << 1)
        | (u64::from(crate::driver_launch::generic_file_pump_unsettled_after(0)) << 2);
    print_str(b"[start-exact-redrive] n/stage/id/returned/row/retryable/ready/kind/own-wake/fences=");
    for value in [n, stage, id, u64::from(returned), row_state[0], row_state[1],
        row_state[2], row_state[3], row_state[4], fences] {
        print_u64(value); print_str(b"/");
    }
    print_str(b"\n");
}

pub(super) unsafe fn exact_start_resume_allowed() -> bool {
    if !backend_resume_scope_available() { return false; }
    if crate::driver_launch::unsettled_queued_callback()
        || crate::service_sec_image::parked_turn_snapshot().queued_callback_exclusive
        || crate::driver_launch::generic_file_pump_unsettled_after(0)
    { return false; }
    true
}

unsafe fn resume_claimed_backend(id: u64, parent: KeptBackend) -> bool {
    let KeptBackend { continuation, mut output, tail, start_irp_id, refused_child_epoch } = parent;
    let prior_nested_wait = continuation.nested_wait_identity();
    match continuation.resume(&mut output) {
        Ok(result) => {
            let result = tail.finish_returned(result);
            if kept().returned(id, (result, output)).is_err() {
                trace(b"unowned-return", id);
                return false;
            }
            trace(b"returned", id);
            crate::completion_retry::returned();
            true
        }
        Err(continuation) => {
            if let (Some(irp), Some(wait)) = (start_irp_id, continuation.nested_wait_identity()) {
                let same = prior_nested_wait.is_some_and(|prior| prior.route == wait.route
                    && prior.dispatch == wait.dispatch && prior.reply == wait.reply
                    && prior.token == wait.token);
                if !same { trace_start_nested_wait_owner(id, irp, wait); }
            }
            if kept().unfinished(id, KeptBackend {
                continuation, output, tail, start_irp_id, refused_child_epoch,
            }).is_err() {
                trace(b"unowned-pump", id);
            }
            false
        }
    }
}

fn trace_start_nested_wait_owner(
    ticket: u64, irp: u64, wait: crate::win32k_glue::ServiceWaitYield,
) {
    static TRACED: AtomicU64 = AtomicU64::new(0);
    let sample = TRACED.fetch_add(1, Ordering::Relaxed) + 1;
    if sample > 64 && !sample.is_power_of_two() { return; }
    print_str(b"[start-nested-wait-owner] ticket/irp/route/lane/gen/epoch/reply/token=");
    for value in [ticket, irp, wait.route.badge(),
        u64::from(wait.dispatch.lane().index), wait.dispatch.lane().generation,
        wait.dispatch.epoch(), wait.reply, wait.token] {
        print_str(b"/"); print_u64(value);
    }
    print_str(b"\n");
}

fn trace(stage: &[u8], id: u64) {
    static TRACED: AtomicU64 = AtomicU64::new(0);
    let n = TRACED.fetch_add(1, Ordering::Relaxed) + 1;
    if n > 32 && !n.is_power_of_two() { return; }
    print_str(b"[backend-pump] n=");
    print_u64(n);
    print_str(b" stage=");
    print_str(stage);
    print_str(b" id=");
    print_u64(id);
    print_str(b"\n");
}
