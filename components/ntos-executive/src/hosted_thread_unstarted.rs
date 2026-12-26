//! Cancel an uncommitted, staged Ps worker without starting a nested retirement.

use super::*;
use crate::spawn_hosts::shared_ingress::owner::runtime as ingress;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum UnstartedCleanup {
    Abort,
    Cancel,
}

/// Only callers with proof that activation did not enter may schedule an abort.
/// Consume the publication attempt even if the PM transaction must wait.
pub(super) fn defer_unstarted_abort(row: &mut Construction) {
    let Some(pending) = row.pending_publication.as_mut() else { return; };
    pending.publication_attempted = true;
    row.unstarted_cleanup = Some(UnstartedCleanup::Abort);
    ingress::request_unstarted_cleanup();
}

pub(super) fn mark_unstarted_cancelled(row: &mut Construction) {
    if row.pending_publication.is_some() { return; }
    row.unstarted_cleanup = Some(UnstartedCleanup::Cancel);
    ingress::request_unstarted_cleanup();
}

/// The runtime vector is compacted on removal. Authenticate the append-only
/// construction, table row, unique physical source and exact Reply together.
unsafe fn worker(id: usize) -> Option<(HostedDriverThreadRuntime, hosted_ingress_sources::Enrollment, bool)> {
    let row = (&*core::ptr::addr_of!(OWNERS)).get(id)?;
    if row.entered || row.held_autonomous_retirement.is_some() { return None; }
    let mut runtimes = (&*core::ptr::addr_of!(HOSTED_DRIVER_THREAD_RUNTIMES)).as_ref()?
        .iter().filter(|rt| rt.instance == row.instance && rt.handle == row.handle);
    let runtime = *runtimes.next()?;
    if runtimes.next().is_some() || runtime.construction != id || !matches(id, runtime) {
        return None;
    }
    let route = runtime.ingress_route?;
    let enrollment = hosted_ingress_sources::thread_enrollment(runtime.instance, runtime.handle)?;
    let source = enrollment.physical;
    if enrollment.phase != hosted_ingress_sources::EnrollmentPhase::Published
        || enrollment.route != Some(route) || enrollment.cnode != runtime.cnode
        || enrollment.first_reply != runtime.reply_cap
        || source.kind != (PhysicalSourceKind::SystemThread { handle: runtime.handle })
        || source.domain != ingress::PhysicalDomain::Hosted(runtime.domain)
        || source.tcb != runtime.tcb || source.pml4 != runtime.pml4
        || !hosted_ingress_sources::verify(source)
    { return None; }
    let thread = (&*core::ptr::addr_of!(HOSTED_DRIVER_THREAD_TABLES)).as_ref()?
        .get(runtime.instance)?.get(runtime.handle)?;
    Some((runtime, enrollment, thread.exit_status.is_some()))
}

pub(super) unsafe fn unstarted_runtime(id: usize) -> Option<HostedDriverThreadRuntime> {
    let (runtime, enrollment, exited) = worker(id)?;
    let row = owner(id);
    if exited || row.shared_retired || row.stopped || row.finished || row.thread.is_none()
        || row.autonomous_retirement.is_some() || row.unstarted_cleanup.is_some()
    { return None; }
    (ingress::physical_source(runtime.ingress_route?).ok()? == enrollment.physical).then_some(runtime)
}

/// None fences stale evidence or an entered effect. A finite refusal leaves
/// the retained phase eligible for a later outer turn.
unsafe fn retry(id: usize) -> Option<bool> {
    if owner(id).unstarted_cleanup == Some(UnstartedCleanup::Abort) {
        if abort_publication(owner(id)).is_err() { return Some(false); }
        owner(id).unstarted_cleanup = Some(UnstartedCleanup::Cancel);
    }
    if owner(id).pending_publication.is_some() { return None; }
    let (runtime, enrollment, exited) = worker(id)?;
    let route = runtime.ingress_route?;
    if !owner(id).shared_retired && !ingress::unstarted_retirement_ready(route, enrollment.physical) {
        return None;
    }
    if let Some(captured) = owner(id).autonomous_retirement {
        if !autonomous_enrollment_matches(captured, enrollment, runtime, route) { return None; }
    } else {
        owner(id).autonomous_retirement = Some(enrollment);
    }
    if !exited {
        hosted_driver_thread_table_mut(runtime.instance)?
            .terminate(runtime.handle, nt_status::NtStatus::CANCELLED.raw() as i32).ok()?;
    }
    if retire_thread(runtime.instance, runtime.handle) {
        owner(id).unstarted_cleanup = None;
        return Some(true);
    }
    (!owner(id).entered && (owner(id).shared_retired
        || ingress::unstarted_retirement_ready(route, enrollment.physical))).then_some(false)
}

pub(crate) unsafe fn retry_unstarted_system_threads() -> (usize, bool) {
    let count = (&*core::ptr::addr_of!(OWNERS)).len();
    let mut completed = 0;
    let mut pending = false;
    for id in 0..count {
        if owner(id).unstarted_cleanup.is_none() { continue; }
        match retry(id) {
            Some(true) => completed += 1,
            Some(false) => pending = true,
            None => {}
        }
    }
    (completed, pending)
}
