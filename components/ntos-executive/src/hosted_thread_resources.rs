//! One-shot construction/retirement receipts for hosted arbitrary-entry thread resources.

use super::*;
use crate::spawn_hosts::shared_ingress::owner::runtime::{PhysicalSource, PhysicalSourceKind, ProtocolStartFailure};
use nt_component_suspension::{peer_registry::PeerRoute, LaneDispatchIdentity};
use nt_process::native_handle::{NativeHandleCaller, NativePsHandlePublication};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct SystemThreadHandlePublicationOrigin {
    pub(super) creator: NativeHandleCaller,
    pub(super) route: PeerRoute,
    pub(super) source: PhysicalSource,
    pub(super) dispatch: LaneDispatchIdentity,
    pub(super) reply: u64,
    // Derived from the authenticated stored Call. A Reply slot can be reused
    // after CREATE is acknowledged, even inside the same lane dispatch.
    pub(super) is_publish: bool,
}

struct PendingPublicHandlePublication {
    origin: SystemThreadHandlePublicationOrigin,
    publication: NativePsHandlePublication,
    // CREATE MR0 and the PUBLISH echo name the exact same retained ETHREAD.
    client_id_word: u64,
    prepared_reply_acknowledged: bool,
    publication_attempted: bool,
}

pub(super) enum PublicHandlePublicationResult {
    Published { instance: usize, handle: u64 },
    Refused { status: u32, instance: usize, handle: u64 },
    Uncertain,
}

#[derive(Clone, Copy)]
enum Resource {
    Root { cap: u64, mapped: bool },
    Child { cnode: u64, slot: u64 },
    TransferredReply(u64),
}

#[derive(Clone, Copy, PartialEq)]
enum Step {
    Unmap,
    Delete,
    Recycle,
}

#[path = "hosted_thread_unstarted.rs"]
mod unstarted;
use unstarted::{defer_unstarted_abort, mark_unstarted_cancelled, unstarted_runtime, UnstartedCleanup};
pub(crate) use unstarted::retry_unstarted_system_threads;

struct Construction {
    unstarted_cleanup: Option<UnstartedCleanup>,
    instance: usize,
    handle: u64,
    domain: HostedDomainIdentity,
    pml4: u64,
    tcb: u64,
    resources: Vec<Resource>,
    ready: bool,
    shared_entered: bool,
    shared_retired: bool,
    /// An authenticated autonomous failure retains its exact transport enrollment
    /// even after shared ingress no longer resolves the route.
    autonomous_retirement: Option<hosted_ingress_sources::Enrollment>,
    /// Only the continuation retaining this exact ticket may retry its child transport.
    held_autonomous_retirement: Option<crate::spawn_hosts::shared_ingress::owner::runtime::AutonomousRetirementKey>,
    stopped: bool,
    entered: bool,
    cursor: usize,
    step: Step,
    finished: bool,
    thread: Option<nt_process::ThreadLifetime>,
    object: Option<nt_hosted_runtime::HostedDriverThreadObjectRecord>,
    pending_publication: Option<PendingPublicHandlePublication>,
    caller: Option<nt_process::native_handle::NativeHandleCaller>,
    reference: Option<nt_process::native_handle::NativeThreadProcessReference>,
    priority_plan: Option<nt_process::KernelThreadPriorityPlan>,
    /// The worker stack's component base and the frame cap mapped at each of its pages.
    stack: Option<(u64, [u64; FSD_WORKER_STACK_FRAMES as usize])>,
}

static mut OWNERS: Vec<Construction> = Vec::new();
// Serialized with the Construction rows; zero bypasses scans on ordinary Replies.
static mut PENDING_PUBLICATIONS: usize = 0;

unsafe fn owner(id: usize) -> &'static mut Construction {
    (&mut *core::ptr::addr_of_mut!(OWNERS))
        .get_mut(id)
        .expect("retained thread construction")
}

pub(super) unsafe fn begin(
    instance: usize,
    handle: u64,
    domain: HostedDomainIdentity,
    pml4: u64,
    additional_resources: usize,
) -> Option<usize> {
    let _durable = crate::allocator::enter_durable();
    let mut resources = Vec::new();
    let capacity = (FSD_WORKER_STACK_FRAMES as usize).checked_mul(2)?
        .checked_add(16)?.checked_add(additional_resources)?;
    resources.try_reserve_exact(capacity).ok()?;
    let owners = &mut *core::ptr::addr_of_mut!(OWNERS);
    owners.try_reserve(1).ok()?;
    let id = owners.len();
    owners.push(Construction {
        unstarted_cleanup: None,
        instance,
        handle,
        domain,
        pml4,
        tcb: 0,
        resources,
        ready: false,
        shared_entered: false,
        shared_retired: false,
        autonomous_retirement: None,
        held_autonomous_retirement: None,
        stopped: false,
        entered: false,
        cursor: 0,
        step: Step::Unmap,
        finished: false,
        thread: None,
        object: None,
        pending_publication: None,
        caller: None,
        reference: None,
        priority_plan: None,
        stack: None,
    });
    Some(id)
}

pub(super) unsafe fn internal_system_target() -> Result<nt_process::InitialSystemIdentity, u32> {
    crate::service_sec_image::with_provider_process_manager(|pm| {
        pm.initial_system_identity().ok_or(nt_process::STATUS_INVALID_HANDLE)
    })
}

pub(super) unsafe fn initialize_actor(
    id: usize, entry: u64, argument: u64, system: nt_process::InitialSystemIdentity,
) -> Result<(), u32> {
    let lifetime = crate::service_sec_image::with_provider_security_managers(|pm, tokens| {
        // Keep the target selected before construction, even if the handle was closed.
        if !pm.validate_initial_system_caller(system) {
            return Err(nt_process::STATUS_INVALID_HANDLE);
        }
        // PsCreateSystemThread: PspCreateThread's subject is the target System process.
        let security = nt_user_host::ps_object_security::assign_thread_object_security(
            pm, tokens, system.process_id(),
        )?;
        let tid = pm.create_thread(system.process_id(), entry, argument, true)?;
        pm.insert_thread_security(tid, security)?;
        pm.thread_lifetime(tid).ok_or(nt_process::STATUS_INVALID_HANDLE)
    })?;
    // Construction retains the new identity before body allocation can enter native effects.
    owner(id).thread = Some(lifetime);
    crate::service_sec_image::with_provider_process_manager(|pm| {
        crate::ps_object_backing::prepare_thread(
            pm, lifetime, crate::executor::local().scratch_base.load(Ordering::Relaxed),
        )?;
        crate::ps_object_backing::publish_system_worker(pm, lifetime)?;
        let caller = pm.capture_native_handle_caller(lifetime, nt_types::AccessMode::KernelMode)?;
        let reference = pm.reference_native_requestor(caller)?;
        owner(id).caller = Some(caller);
        owner(id).reference = Some(reference);
        Ok(())
    })
}

pub(super) unsafe fn registry_caller(
    runtime: HostedDriverThreadRuntime,
) -> Result<nt_process::native_handle::NativeHandleCaller, u32> {
    if !matches(runtime.construction, runtime) || owner(runtime.construction).stopped {
        return Err(nt_process::STATUS_INVALID_HANDLE);
    }
    crate::service_sec_image::with_provider_process_manager(|pm| {
        let row = owner(runtime.construction);
        row.reference.as_ref().ok_or(nt_process::STATUS_INVALID_HANDLE)?.validate(pm)?;
        let caller = row.caller.ok_or(nt_process::STATUS_INVALID_HANDLE)?;
        pm.validate_native_handle_caller(caller)?;
        Ok(caller)
    })
}

/// Prepare a still-invisible Thread handle in the admitted handle table. The worker's
/// canonical reference and the bound handle remain separate owners until the
/// provider acknowledges its own output copyout.
pub(super) unsafe fn publish_object(
    runtime: HostedDriverThreadRuntime,
    origin: SystemThreadHandlePublicationOrigin,
    granted_access: u32,
    handle_attributes: u32,
    wants_client_id: bool,
) -> Result<(u64, u64), u32> {
    let selector = u64::try_from(runtime.construction).ok()
        .and_then(|id| id.checked_add(1)).ok_or(nt_process::STATUS_INVALID_HANDLE)?;
    let row = owner(runtime.construction);
    if row.instance != runtime.instance || row.handle != runtime.handle
        || row.domain != runtime.domain || row.pml4 != runtime.pml4
        || row.tcb != runtime.tcb || !row.ready || row.shared_entered
    { return Err(nt_process::STATUS_INVALID_HANDLE); }
    let lifetime = row.thread.ok_or(nt_process::STATUS_INVALID_HANDLE)?;
    let reference = row.reference.as_ref().ok_or(nt_process::STATUS_INVALID_HANDLE)?;
    if row.object.is_some() || row.pending_publication.is_some() || row.stopped || row.finished
        || reference.thread_lifetime() != lifetime || origin.reply == 0 || origin.is_publish
    { return Err(nt_process::STATUS_INVALID_HANDLE); }
    let client_id_word = if wants_client_id {
        nt_process::native_handle::system_thread_client_id_word(lifetime.process_id(), lifetime.thread_id())
            .ok_or(nt_process::STATUS_INVALID_HANDLE)?
    } else {
        0
    };
    let next_count = PENDING_PUBLICATIONS.checked_add(1).ok_or(nt_process::STATUS_INSUFFICIENT_RESOURCES)?;
    let (key, publication) = crate::service_sec_image::with_provider_process_manager(|pm| {
        pm.validate_native_handle_caller(origin.creator)?;
        let body = pm.thread_kernel_object(lifetime.thread_id())
            .ok_or(nt_process::STATUS_INVALID_HANDLE)?;
        if reference.thread_body() != Some(body) {
            return Err(nt_process::STATUS_INVALID_HANDLE);
        }
        let key = nt_hosted_runtime::HostedDriverThreadObjectKey::new(
            runtime.instance, runtime.domain.domain_id.raw(), runtime.domain.cookie,
            runtime.handle, runtime.tcb, body,
        ).ok_or(nt_process::STATUS_INVALID_HANDLE)?;
        let publication = pm.prepare_authorized_native_thread_handle(
            origin.creator, reference, granted_access, handle_attributes,
        )?;
        Ok((key, publication))
    })?;
    let public = publication.value();
    // Retain the move-only bound generation before any subsequent fallible operation.
    row.pending_publication = Some(PendingPublicHandlePublication {
        origin, publication, client_id_word, prepared_reply_acknowledged: false, publication_attempted: false,
    });
    PENDING_PUBLICATIONS = next_count;
    let mut object = nt_hosted_runtime::HostedDriverThreadObjectRecord::new(key);
    if !object.publish_canonical(
        key, u64::from(lifetime.process_id()), u64::from(lifetime.thread_id()),
        public, granted_access,
    ) {
        abort_publication(row)?;
        return Err(nt_process::STATUS_INVALID_HANDLE);
    }
    row.object = Some(object);
    Ok((public, selector))
}

/// Abort the exact bound generation. On any refusal the original Construction
/// retains its transaction; a numeric handle cannot authorize a replacement close.
unsafe fn abort_publication(row: &mut Construction) -> Result<(), u32> {
    let pending = row.pending_publication.as_mut().ok_or(nt_process::STATUS_INVALID_HANDLE)?;
    crate::service_sec_image::with_provider_process_manager(|pm| pending.publication.abort(pm))?;
    row.pending_publication = None;
    PENDING_PUBLICATIONS -= 1;
    Ok(())
}

/// Creation failed before its prepared Reply was acknowledged. No provider can
/// publish an output for this exact origin once its bound generation is aborted.
pub(super) unsafe fn withdraw_unreturned_public_handle(
    runtime: HostedDriverThreadRuntime,
    origin: SystemThreadHandlePublicationOrigin,
    public: u64,
) -> Result<(), u32> {
    let row = owner(runtime.construction);
    if row.instance != runtime.instance || row.handle != runtime.handle
        || row.domain != runtime.domain || row.pml4 != runtime.pml4 || row.tcb != runtime.tcb
        || !row.pending_publication.as_ref().is_some_and(|pending| {
            pending.origin == origin && pending.publication.value() == public
                && !pending.prepared_reply_acknowledged
        })
    { return Err(nt_process::STATUS_INVALID_HANDLE); }
    abort_publication(row)
}

/// Locate the exact unacknowledged prepared Reply before the pump enters its
/// physical send. The driver adapter authenticates the current admitted Call.
pub(super) unsafe fn prepared_reply_for(
    route: PeerRoute,
    reply: u64,
) -> Result<Option<(SystemThreadHandlePublicationOrigin, [u64; 4])>, ()> {
    if PENDING_PUBLICATIONS == 0 { return Ok(None); }
    let mut rows = (&*core::ptr::addr_of!(OWNERS)).iter().enumerate().filter_map(|(id, row)| {
        let pending = row.pending_publication.as_ref()?;
        if pending.origin.route != route || pending.origin.reply != reply
            || pending.prepared_reply_acknowledged
        { return None; }
        let selector = u64::try_from(id).ok()?.checked_add(1)?;
        Some((pending.origin, [
            pending.client_id_word, pending.publication.value(), selector, pending.origin.dispatch.epoch(),
        ]))
    });
    let first = rows.next();
    if rows.next().is_some() { return Err(()); }
    Ok(first)
}

unsafe fn publication_owner(selector: u64) -> Option<&'static mut Construction> {
    let id = usize::try_from(selector.checked_sub(1)?).ok()?;
    (&mut *core::ptr::addr_of_mut!(OWNERS)).get_mut(id)
}

/// Called only on the exact acknowledged prepare Reply, before retiring its
/// admission or accepting an interim Call on the physical source.
pub(super) unsafe fn acknowledge_prepared_reply(
    origin: SystemThreadHandlePublicationOrigin,
    [client_id_word, public, selector, epoch]: [u64; 4],
) -> bool {
    let Some(pending) = publication_owner(selector).and_then(|row| row.pending_publication.as_mut())
    else { return false; };
    if pending.origin != origin || pending.publication.value() != public
        || pending.client_id_word != client_id_word || origin.dispatch.epoch() != epoch
        || pending.prepared_reply_acknowledged
    { return false; }
    pending.prepared_reply_acknowledged = true;
    true
}

/// The current Call and Reply have been independently authenticated by the
/// driver adapter. Ordinary providers continue within their job; an autonomous
/// source can issue a later admitted epoch after its acknowledged predecessor.
/// Global epoch allocation means intervening lanes may also advance the counter.
pub(super) unsafe fn finish_public_handle_publication(
    current: SystemThreadHandlePublicationOrigin,
    public: u64,
    selector: u64,
    origin_epoch: u64,
    client_id_word: u64,
) -> PublicHandlePublicationResult {
    let Some(row) = publication_owner(selector) else { return PublicHandlePublicationResult::Uncertain; };
    let Some(pending) = row.pending_publication.as_mut() else { return PublicHandlePublicationResult::Uncertain; };
    let origin = pending.origin;
    if !pending.prepared_reply_acknowledged || pending.publication_attempted
        || origin.is_publish || !current.is_publish
        || pending.publication.value() != public || pending.client_id_word != client_id_word
        || origin.dispatch.epoch() != origin_epoch || current.creator != origin.creator
        || current.route != origin.route || current.source != origin.source || current.reply == 0
        || current.dispatch.lane() != origin.dispatch.lane()
        || !(current.dispatch == origin.dispatch
            || matches!(origin.source.kind, PhysicalSourceKind::SystemThread { .. })
                && current.dispatch.epoch() > origin_epoch)
    { return PublicHandlePublicationResult::Uncertain; }
    let (instance, handle) = (row.instance, row.handle);
    // The binding query can refuse before the PM commit. Once the commit
    // succeeds, even a failed Resume may have exposed a running worker.
    pending.publication_attempted = true;
    let result = start_prepared_worker(selector, instance, handle, || {
        let pending = publication_owner(selector)
            .and_then(|row| row.pending_publication.as_mut())
            .ok_or(nt_process::STATUS_INVALID_HANDLE)?;
        crate::service_sec_image::with_provider_process_manager(|pm| {
            pm.validate_native_handle_caller(current.creator)?;
            pending.publication.publish(pm).map(|_| ())
        })
    });
    let Some(row) = publication_owner(selector) else { return PublicHandlePublicationResult::Uncertain; };
    let status = match result {
        Some(Ok(())) => {
            row.pending_publication = None;
            PENDING_PUBLICATIONS -= 1;
            return PublicHandlePublicationResult::Published { instance, handle };
        }
        Some(Err(ProtocolStartFailure::NoEffect(_))) => nt_process::STATUS_INSUFFICIENT_RESOURCES,
        Some(Err(ProtocolStartFailure::CommitRefused(status))) => status,
        Some(Err(ProtocolStartFailure::ResumeUncertain(_))) | None =>
            return PublicHandlePublicationResult::Uncertain,
    };
    if abort_publication(row).is_err() {
        defer_unstarted_abort(row);
        return PublicHandlePublicationResult::Uncertain;
    }
    mark_unstarted_cancelled(row);
    PublicHandlePublicationResult::Refused { status, instance, handle }
}

/// Give back a thread that root built for itself and never started.
pub(super) unsafe fn cancel_unstarted(id: usize) {
    mark_unstarted_cancelled(owner(id));
}

/// A lost physical identity cannot justify starting or cancelling a different worker.
unsafe fn start_prepared_worker(
    selector: u64, instance: usize, handle: u64,
    commit: impl FnOnce() -> Result<(), u32>,
) -> Option<Result<(), ProtocolStartFailure>> {
    let id = usize::try_from(selector.checked_sub(1)?).ok()?;
    let runtime = unstarted_runtime(id)?;
    if runtime.instance != instance || runtime.handle != handle || !stack_live(runtime) {
        return None;
    }
    let result = crate::spawn_hosts::shared_ingress::owner::runtime::start_autonomous(
        runtime.ingress_route?, runtime.cnode, runtime.sched_context, commit,
    );
    match &result {
        Ok(()) => { HOSTED_DRIVER_SYSTEM_THREAD_SPAWNS.fetch_add(1, Ordering::Relaxed); }
        Err(failure) => crate::serial_records::print_exact_line(format_args!(
            "[driver-thread] autonomous startup failed worker={handle} stage={failure:?}",
        )),
    }
    Some(result)
}

/// Only confirmed creator transport retirement (not worker termination) may
/// reclaim a still-bound output. Keep failed aborts in their exact durable rows.
pub(super) unsafe fn retire_confirmed_publications(route: PeerRoute, physical: PhysicalSource) {
    if PENDING_PUBLICATIONS == 0 { return; }
    let count = (&*core::ptr::addr_of!(OWNERS)).len();
    for id in 0..count {
        let row = owner(id);
        if row.unstarted_cleanup.is_some() || !row.pending_publication.as_ref().is_some_and(|pending| {
            !pending.publication_attempted && pending.origin.route == route && pending.origin.source == physical
        }) { continue; }
        // No new native Stop inside the creator's source retirement callback.
        if abort_publication(row).is_ok() {
            mark_unstarted_cancelled(row);
        } else {
            defer_unstarted_abort(row);
        }
    }
}

/// Admit only an exact ETHREAD belonging to a retained worker of this instance.
pub(super) unsafe fn wait_body(instance: usize, body: u64) -> Option<(u64, bool)> {
    (&*core::ptr::addr_of!(OWNERS)).iter().find_map(|row| {
        let object = row.object?;
        (row.instance == instance && object.key().body() == body)
            .then_some((body, object.wait_ready(object.key())))
    })
}

pub(super) unsafe fn wait_ready(body: u64) -> Option<bool> {
    (&*core::ptr::addr_of!(OWNERS)).iter().find_map(|row| {
        let object = row.object?;
        (object.key().body() == body).then_some(object.wait_ready(object.key()))
    })
}

/// Retain the canonical PM plan before changing this exact worker's native TCB. The actor
/// cannot retire or accept a second priority effect until the first one commits.
pub(super) unsafe fn prepare_priority(
    runtime: HostedDriverThreadRuntime,
    lifetime: nt_process::ThreadLifetime,
    thread: u64,
    priority: i32,
) -> Result<(i32, i32), u32> {
    if !matches(runtime.construction, runtime) {
        return Err(nt_process::STATUS_INVALID_HANDLE);
    }
    let row = owner(runtime.construction);
    if row.stopped || row.finished || row.priority_plan.is_some()
        || row.thread != Some(lifetime) || row.tcb != runtime.tcb
    {
        return Err(nt_process::STATUS_INVALID_HANDLE);
    }
    let plan = crate::service_sec_image::with_provider_process_manager(|pm| {
        if !pm.validate_thread_lifetime(lifetime)
            || pm.thread_kernel_object(lifetime.thread_id()) != Some(thread)
        {
            return Err(nt_process::STATUS_INVALID_HANDLE);
        }
        pm.prepare_kernel_thread_priority(thread, priority)
    })?;
    let result = (plan.previous(), plan.next());
    row.priority_plan = Some(plan);
    Ok(result)
}

/// Acknowledged native effect precedes PM commit. On a post-effect refusal the plan remains
/// owned, preventing retry, retirement, or TCB reuse with uncertain scheduler state.
pub(super) unsafe fn commit_priority(
    runtime: HostedDriverThreadRuntime,
    lifetime: nt_process::ThreadLifetime,
) -> Result<i32, u32> {
    if !matches(runtime.construction, runtime) { return Err(nt_process::STATUS_INVALID_HANDLE); }
    let row = owner(runtime.construction);
    if row.stopped || row.thread != Some(lifetime) || row.tcb != runtime.tcb {
        return Err(nt_process::STATUS_INVALID_HANDLE);
    }
    let plan = row.priority_plan.as_ref().ok_or(nt_process::STATUS_INVALID_HANDLE)?;
    let previous = crate::service_sec_image::with_provider_process_manager(|pm| {
        pm.commit_kernel_thread_priority_retained(plan)
    })?;
    row.priority_plan = None;
    Ok(previous)
}

pub(super) unsafe fn initialize_kpcr(
    id: usize, inst: DriverInstance, component: u64, executive: u64,
) -> Result<(), u32> {
    let caller = owner(id).caller.ok_or(nt_process::STATUS_INVALID_HANDLE)?;
    let (_, _, _, thread, _) = driver_ps_context::project(inst, caller)?;
    core::ptr::write_bytes(executive as *mut u8, 0, 0x1000);
    write_volatile((executive + 0x18) as *mut u64, component);
    write_volatile((executive + 0x20) as *mut u64, component + 0x180);
    write_volatile((executive + 0x188) as *mut u64, thread);
    Ok(())
}

unsafe fn retire_actor(id: usize) -> Result<(), u32> {
    let exit_status = (&*core::ptr::addr_of!(HOSTED_DRIVER_THREAD_TABLES)).as_ref()
        .and_then(|tables| tables.get(owner(id).instance))
        .and_then(|table| table.get(owner(id).handle))
        .and_then(|thread| thread.exit_status)
        .unwrap_or(STATUS_UNSUCCESSFUL) as u32;
    crate::service_sec_image::with_provider_process_manager(|pm| {
        let row = owner(id);
        if let Some(lifetime) = row.thread {
            if pm.thread_lifetime(lifetime.thread_id()) != Some(lifetime) {
                return Err(nt_process::STATUS_INVALID_HANDLE);
            }
            pm.terminate_thread(lifetime.thread_id(), exit_status)?;
            if let Some(object) = row.object.as_mut() {
                if !object.terminate(object.key()) { return Err(nt_process::STATUS_INVALID_HANDLE); }
            }
            if let Some(reference) = row.reference.as_mut() { reference.release(pm)?; }
            row.reference = None;
            row.caller = None;
            row.thread = None;
        }
        Ok(())
    })
}

pub(super) unsafe fn root(id: usize, cap: u64) {
    let row = owner(id);
    assert!(!row.ready && cap != 0 && row.resources.len() < row.resources.capacity());
    row.resources.push(Resource::Root { cap, mapped: false });
}

/// Record a possible mapping before the syscall. Cleanup requires an acknowledged Unmap even
/// when construction failed before the map outcome could be established.
pub(super) unsafe fn mapping(id: usize, cap: u64) {
    let row = owner(id);
    let resource = row
        .resources
        .iter_mut()
        .find(
            |resource| matches!(resource, Resource::Root { cap: retained, .. } if *retained == cap),
        )
        .expect("mapping without retained cap");
    *resource = Resource::Root { cap, mapped: true };
}

/// Record the frame mapped at one worker stack page, so an MDL over the stack has a real PFN.
pub(super) unsafe fn stack_frame(id: usize, base: u64, index: usize, cap: u64) {
    let row = owner(id);
    assert!(!row.ready && index < FSD_WORKER_STACK_FRAMES as usize);
    let stack = row.stack.get_or_insert((base, [0; FSD_WORKER_STACK_FRAMES as usize]));
    assert_eq!(stack.0, base);
    stack.1[index] = cap;
}

/// The physical page behind a live worker stack page of this exact instance VSpace.
pub(super) unsafe fn stack_page_physical(
    instance: usize,
    domain: HostedDomainIdentity,
    pml4: u64,
    page: u64,
) -> Option<u64> {
    (&*core::ptr::addr_of!(OWNERS)).iter().find_map(|row| {
        if row.instance != instance || row.domain != domain || row.pml4 != pml4
            || !row.ready || row.stopped || row.finished
        {
            return None;
        }
        let (base, frames) = row.stack?;
        let index = usize::try_from(page.checked_sub(base)? / 0x1000).ok()?;
        let cap = *frames.get(index).filter(|cap| **cap != 0)?;
        crate::get_frame_paddr_checked(cap).ok()
    })
}

pub(super) unsafe fn child(id: usize, cnode: u64, slot: u64) {
    let row = owner(id);
    assert!(!row.ready && row.resources.len() < row.resources.capacity());
    row.resources.push(Resource::Child { cnode, slot });
}

pub(super) unsafe fn tcb(id: usize, tcb: u64) {
    owner(id).tcb = tcb;
}

pub(super) unsafe fn ready(id: usize) {
    owner(id).ready = true;
}

pub(super) unsafe fn shared_reply(id: usize, reply: u64) {
    let row = owner(id);
    assert!(!row.ready && reply != 0 && row.resources.len() < row.resources.capacity());
    row.resources.push(Resource::TransferredReply(reply));
}

pub(super) unsafe fn enter_shared(id: usize, reply: u64) {
    let row = owner(id);
    assert!(row.ready && !row.shared_entered);
    let resource = row
        .resources
        .iter_mut()
        .find(|resource| matches!(resource, Resource::TransferredReply(cap) if *cap == reply))
        .expect("shared enrollment without retained empty Reply");
    let _ = resource;
    row.shared_entered = true;
}

pub(super) unsafe fn matches(id: usize, runtime: HostedDriverThreadRuntime) -> bool {
    let row = owner(id);
    row.instance == runtime.instance
        && row.handle == runtime.handle
        && row.domain == runtime.domain
        && row.pml4 == runtime.pml4
        && row.tcb == runtime.tcb
        && row.ready
        && row.shared_entered
}

/// The append-only construction receipt is the worker stack mapping generation. Both aliases
/// remain owned by this row until retirement, which is fenced by source stack leases.
pub(super) unsafe fn stack_live(runtime: HostedDriverThreadRuntime) -> bool {
    let row = owner(runtime.construction);
    row.instance == runtime.instance
        && row.handle == runtime.handle
        && row.domain == runtime.domain
        && row.pml4 == runtime.pml4
        && row.tcb == runtime.tcb
        && row.ready
        && row.shared_entered
        && !row.stopped
        && !row.entered
        && !row.finished
        && row.thread.is_some()
        && row.resources.iter().any(|resource| {
            matches!(resource, Resource::TransferredReply(reply) if *reply == runtime.reply_cap)
        })
}

/// No root/child alias may be released until transport retirement has acknowledged Stop and
/// drained the exact peer. Each entered cleanup effect is permanently fenced on failure.
pub(super) unsafe fn retire(id: usize, shared_retired: bool) -> bool {
    if owner(id).finished {
        return true;
    }
    let port_cnode = (&*core::ptr::addr_of!(HOSTED_DRIVER_THREAD_RUNTIMES))
        .as_ref()
        .and_then(|rows| rows.iter().find(|runtime| runtime.construction == id))
        .map(|runtime| (runtime.cnode, hosted_port_projection::PhysicalOwner::Thread {
            construction: id,
            domain_id: runtime.domain.domain_id.raw(),
            cookie: runtime.domain.cookie,
            tcb: runtime.tcb,
        }));
    if port_cnode.is_some_and(|(cnode, projection)|
        !hosted_port_projection::retirement_allowed(cnode, projection)) {
        return false;
    }
    if owner(id).priority_plan.is_some() {
        return false;
    }
    if owner(id).pending_publication.is_some() { return false; }
    if hosted_source_stack_lease::blocks_worker_retirement(id) {
        return false;
    }
    if owner(id).entered || (owner(id).shared_entered && !shared_retired) {
        return false;
    }
    if !owner(id).stopped {
        if owner(id).shared_entered {
            owner(id).stopped = true;
        } else {
            let tcb = owner(id).tcb;
            if tcb != 0 {
                owner(id).entered = true;
                if tcb_suspend_r(tcb) != 0 {
                    return false;
                }
                owner(id).entered = false;
            }
            owner(id).stopped = true;
        }
        owner(id).cursor = owner(id).resources.len();
    }
    if retire_actor(id).is_err() { return false; }
    while owner(id).cursor != 0 {
        let index = owner(id).cursor - 1;
        let resource = owner(id).resources[index];
        if let Resource::TransferredReply(reply) = resource {
            if !owner(id).shared_entered
                && crate::spawn_hosts::shared_ingress::owner::runtime::return_initial_reply(
                    reply,
                    owner(id).tcb,
                )
                .is_err()
            {
                return false;
            }
            owner(id).cursor -= 1;
            owner(id).step = Step::Unmap;
            continue;
        }
        let step = owner(id).step;
        let status = match (resource, step) {
            (Resource::Root { cap, mapped: true }, Step::Unmap) => {
                owner(id).entered = true;
                page_unmap_r(cap)
            }
            (_, Step::Unmap) => 0,
            (Resource::Root { cap, .. }, Step::Delete) => {
                owner(id).entered = true;
                cnode_delete_r(cap)
            }
            (Resource::Child { cnode, slot }, Step::Delete) => {
                owner(id).entered = true;
                cnode_delete_in_cnode_r(cnode, slot)
            }
            (Resource::Root { cap, .. }, Step::Recycle) => {
                owner(id).entered = true;
                if crate::root_slot_recycle::publish_empty(cap).is_ok() {
                    0
                } else {
                    u64::MAX
                }
            }
            (_, Step::Recycle) => 0,
            (Resource::TransferredReply(_), _) => unreachable!(),
        };
        if status != 0 {
            return false;
        }
        owner(id).entered = false;
        owner(id).step = match step {
            Step::Unmap => Step::Delete,
            Step::Delete => Step::Recycle,
            Step::Recycle => {
                owner(id).cursor -= 1;
                Step::Unmap
            }
        };
    }
    if let Some((cnode, projection)) = port_cnode {
        owner(id).entered = true;
        if !hosted_port_projection::retired(cnode, projection) {
            return false;
        }
        owner(id).entered = false;
    }
    owner(id).finished = true;
    true
}

/// Failed pre-enrollment builders have no shared executor authority; reclaim only their exact
/// retained construction, and keep uncertain effects visible to domain-quiescence checks.
pub(super) unsafe fn retire_unpublished(instance: usize) {
    let count = (&*core::ptr::addr_of!(OWNERS)).len();
    for id in 0..count {
        if owner(id).instance != instance || owner(id).shared_entered || owner(id).finished {
            continue;
        }
        if retire(id, false) {
            let handle = owner(id).handle;
            if let Some(table) = hosted_driver_thread_table_mut(instance) {
                let _ = table.remove(handle);
            }
        }
    }
}

pub(super) unsafe fn quiescent(instance: usize) -> bool {
    (&*core::ptr::addr_of!(OWNERS))
        .iter()
        .all(|row| row.instance != instance || row.finished)
}

pub(super) unsafe fn retained(instance: usize, handle: u64) -> bool {
    (&*core::ptr::addr_of!(OWNERS))
        .iter()
        .any(|row| row.instance == instance && row.handle == handle && !row.finished)
}

/// End the exact failed autonomous thread and report only confirmed shared transport
/// retirement. Semantic resource retirement may still depend on the creator's retained
/// public handle or another independent owner. Its Construction remains durable.
pub(super) unsafe fn retire_failed_autonomous_thread(
    runtime: HostedDriverThreadRuntime,
    source: crate::spawn_hosts::shared_ingress::owner::runtime::PhysicalSource,
    route: nt_component_suspension::peer_registry::PeerRoute,
    root_containment: bool,
) -> AutonomousRetirementOutcome {
    use crate::spawn_hosts::shared_ingress::owner::runtime as ingress;
    let origin = root_containment.then_some(ingress::AutonomousRetirementOrigin::OrdinaryRoot);
    let Ok(key) = start_failed_autonomous_thread(runtime, source, route, origin) else {
        return AutonomousRetirementOutcome::Retained;
    };
    if owner(runtime.construction).shared_retired {
        AutonomousRetirementOutcome::SharedRetired
    } else if key.is_some_and(|key| ingress::contain_root_autonomous_retirement(key)) {
        AutonomousRetirementOutcome::RootContained
    } else {
        AutonomousRetirementOutcome::Retained
    }
}

pub(super) unsafe fn retire_failed_held_autonomous_thread(
    runtime: HostedDriverThreadRuntime,
    source: crate::spawn_hosts::shared_ingress::owner::runtime::PhysicalSource,
    route: nt_component_suspension::peer_registry::PeerRoute,
    parent: crate::spawn_hosts::shared_ingress::owner::runtime::nested::NestedRestoreTicket,
) -> HeldAutonomousRetirement {
    use crate::spawn_hosts::shared_ingress::owner::runtime as ingress;
    let Ok(Some(key)) = start_failed_autonomous_thread(runtime, source, route,
        Some(ingress::AutonomousRetirementOrigin::HeldParent(parent))) else {
        return HeldAutonomousRetirement::RefusedNoEffect;
    };
    if owner(runtime.construction).shared_retired {
        HeldAutonomousRetirement::SharedRetired
    } else if ingress::contain_held_autonomous_retirement(key, parent) {
        HeldAutonomousRetirement::Retryable(key)
    } else {
        HeldAutonomousRetirement::Quarantined(key)
    }
}

/// Reserve the exact child drain and publish Construction authority before the
/// first semantic termination or native Stop. Once a key is published, even a
/// subsequent refusal returns that exact owner to its caller.
unsafe fn start_failed_autonomous_thread(
    runtime: HostedDriverThreadRuntime,
    source: crate::spawn_hosts::shared_ingress::owner::runtime::PhysicalSource,
    route: nt_component_suspension::peer_registry::PeerRoute,
    origin: Option<crate::spawn_hosts::shared_ingress::owner::runtime::AutonomousRetirementOrigin>,
) -> Result<Option<crate::spawn_hosts::shared_ingress::owner::runtime::AutonomousRetirementKey>, ()> {
    use crate::spawn_hosts::shared_ingress::owner::runtime as ingress;
    if !matches(runtime.construction, runtime) || runtime.ingress_route != Some(route) {
        return Err(());
    }
    let id = runtime.construction;
    if owner(id).finished || owner(id).shared_retired || owner(id).autonomous_retirement.is_some() {
        return Err(());
    }
    let enrollment = hosted_ingress_sources::thread_enrollment(runtime.instance, runtime.handle)
        .filter(|enrollment| enrollment.physical == source && enrollment.route == Some(route)
            && enrollment.phase == hosted_ingress_sources::EnrollmentPhase::Published).ok_or(())?;
    let table = hosted_driver_thread_table_mut(runtime.instance).ok_or(())?;
    let state = table.get(runtime.handle).ok_or(())?;
    let key = match origin {
        Some(ingress::AutonomousRetirementOrigin::OrdinaryRoot) => Some(
            ingress::prepare_root_autonomous_retirement(route, source, id).map_err(|_| ())?),
        Some(ingress::AutonomousRetirementOrigin::HeldParent(parent)) => Some(
            ingress::prepare_held_autonomous_retirement(route, source, id, parent).map_err(|_| ())?),
        None => None,
    };
    owner(id).autonomous_retirement = Some(enrollment);
    let held = key.filter(|key| matches!(key.origin, ingress::AutonomousRetirementOrigin::HeldParent(_)));
    owner(id).held_autonomous_retirement = held;
    if state.exit_status.is_none()
        && table.terminate(runtime.handle, nt_status::NtStatus::UNSUCCESSFUL.raw() as i32).is_err()
    { return Ok(key); }
    let _ = retire_thread_scoped(runtime.instance, runtime.handle, held);
    Ok(key)
}

/// Use the retained Construction/enrollment and the exact original physical
/// runtime, never a new live route, for root retry of its stopped transport.
pub(super) unsafe fn retry_stopped_autonomous_retirement(
    key: crate::spawn_hosts::shared_ingress::owner::runtime::AutonomousRetirementKey,
) -> Option<bool> {
    use crate::spawn_hosts::shared_ingress::owner::runtime as ingress;
    let id = key.construction;
    let row = (&*core::ptr::addr_of!(OWNERS)).get(id)?;
    let captured = row.autonomous_retirement?;
    if captured.route != Some(key.route) || captured.physical != key.source { return None; }
    let held = match key.origin {
        ingress::AutonomousRetirementOrigin::OrdinaryRoot => {
            if row.held_autonomous_retirement.is_some()
                || !ingress::root_autonomous_transport_stopped(key.route, id, key.source) { return None; }
            None
        }
        ingress::AutonomousRetirementOrigin::HeldParent(_) => {
            if row.held_autonomous_retirement != Some(key)
                || !ingress::held_autonomous_transport_stopped(key) { return None; }
            Some(key)
        }
    };
    if row.shared_retired { return Some(true); }
    let (instance, handle) = (row.instance, row.handle);
    let runtime = (&*core::ptr::addr_of!(HOSTED_DRIVER_THREAD_RUNTIMES)).as_ref()
        .and_then(|rows| rows.iter().find(|runtime|
            runtime.construction == id && runtime.instance == instance && runtime.handle == handle
                && runtime.ingress_route == Some(key.route))).copied()?;
    if !matches(id, runtime) { return None; }
    let enrollment = hosted_ingress_sources::thread_enrollment(instance, handle)?;
    if !autonomous_enrollment_matches(captured, enrollment, runtime, key.route) { return None; }
    let thread = (&*core::ptr::addr_of!(HOSTED_DRIVER_THREAD_TABLES)).as_ref()
        .and_then(|tables| tables.get(instance)).and_then(|table| table.get(handle))?;
    if thread.exit_status.is_none() { return None; }
    let _ = retire_thread_scoped(instance, handle, held);
    Some(owner(id).shared_retired)
}

fn autonomous_enrollment_matches(
    captured: hosted_ingress_sources::Enrollment,
    enrollment: hosted_ingress_sources::Enrollment,
    runtime: HostedDriverThreadRuntime,
    route: nt_component_suspension::peer_registry::PeerRoute,
) -> bool {
    captured.route == Some(route) && enrollment.route == Some(route)
        && runtime.ingress_route == Some(route)
        && captured.physical == enrollment.physical && captured.phase == enrollment.phase
        && captured.cnode == enrollment.cnode && captured.first_reply == enrollment.first_reply
}

/// Semantic termination precedes transport cancellation; the physical source remains resolvable
/// until shared ingress has acknowledged stop, drained Calls and removed endpoint aliases.
pub(super) unsafe fn retire_thread(instance_index: usize, handle: u64) -> bool {
    retire_thread_scoped(instance_index, handle, None)
}

unsafe fn retire_thread_scoped(
    instance_index: usize, handle: u64,
    held: Option<crate::spawn_hosts::shared_ingress::owner::runtime::AutonomousRetirementKey>,
) -> bool {
    use crate::spawn_hosts::shared_ingress::owner::runtime as ingress;
    let Some(runtime) = (&*core::ptr::addr_of!(HOSTED_DRIVER_THREAD_RUNTIMES))
        .as_ref()
        .and_then(|rows| {
            rows.iter()
                .find(|row| row.instance == instance_index && row.handle == handle)
        })
        .copied()
    else {
        return true;
    };
    if !matches(runtime.construction, runtime) {
        return false;
    }
    let Some(thread) = (&*core::ptr::addr_of!(HOSTED_DRIVER_THREAD_TABLES))
        .as_ref()
        .and_then(|tables| tables.get(instance_index))
        .and_then(|table| table.get(handle))
    else {
        return false;
    };
    if thread.exit_status.is_none() {
        return false;
    }
    let Some(enrollment) = hosted_ingress_sources::thread_enrollment(instance_index, handle) else {
        return false;
    };
    let Some(route) = enrollment.route else {
        return false;
    };
    if let Some(captured) = owner(runtime.construction).autonomous_retirement {
        // Subsequent existing cleanup callers select by instance/handle. Reauthenticate
        // the saved enrollment instead of treating a reused numeric selector as authority.
        // Shared retirement may already have removed the route from the ingress resolver.
        if !autonomous_enrollment_matches(captured, enrollment, runtime, route) {
            return false;
        }
    }
    if !owner(runtime.construction).shared_retired {
        // A live held child belongs only to its exact parent continuation. The
        // ordinary publication/rundown callers can still reclaim semantic resources
        // once that owner confirms shared retirement.
        if owner(runtime.construction).held_autonomous_retirement != held { return false; }
        if let Some(key) = held {
            let ingress::AutonomousRetirementOrigin::HeldParent(parent) = key.origin else { return false; };
            if !ingress::nested::held_autonomous_parent(parent) { return false; }
        }
        // Once the exact source tombstone is acknowledged, live route resolution
        // must refuse. The remaining shared operation is the retained heap tail;
        // a stale receipt cannot authorize repeating earlier cancellation or Stop.
        let source_acknowledged = match ingress::source_retirement_acknowledged(route, enrollment.physical) {
            Ok(acknowledged) => acknowledged,
            Err(_) => return false,
        };
        if !source_acknowledged {
            let _ = cancel_hosted_driver_waits_for_thread(instance_index, handle);
            let stopped = if let Some(key) = held {
                ingress::held_autonomous_transport_stopped(key)
            } else {
                owner(runtime.construction).autonomous_retirement.is_some_and(|captured|
                    ingress::root_autonomous_transport_stopped(route, runtime.construction, captured.physical))
            };
            if !stopped {
                let _ = ingress::quarantine(route);
            }
            if ingress::cancel_parked_service(route).is_err() {
                return false;
            }
            ingress::note_autonomous_service_cancelled(route, runtime.construction);
        }
        let retired = if let Some(key) = held { ingress::retire_held_autonomous_transport(key) }
            else { ingress::retire(route) };
        if retired.is_err() { return false; }
        owner(runtime.construction).shared_retired = true;
    }
    // A worker stopped inside a dispatch still names its caller; release it before its pages go.
    if driver_thread_projection::retire_stopped(route, runtime.tcb, runtime.pml4).is_err() {
        return false;
    }
    if !retire(runtime.construction, true) {
        return false;
    }
    // These are memory-only removals after every native owner acknowledged retirement.
    if let Some(waiters) = (&mut *core::ptr::addr_of_mut!(HOSTED_DRIVER_WAITERS)).as_mut() {
        waiters.retain(|row| row.instance != instance_index || row.thread_handle != handle);
    }
    if !hosted_ingress_sources::finish_physical_retirement(enrollment.physical) {
        return false;
    }
    hosted_driver_thread_table_mut(instance_index)
        .expect("retiring thread table")
        .remove(handle)
        .expect("retiring thread receipt");
    let rows = hosted_driver_thread_runtimes_mut();
    let index = rows
        .iter()
        .position(|row| {
            row.instance == instance_index
                && row.handle == handle
                && row.domain == runtime.domain
                && row.tcb == runtime.tcb
                && row.pml4 == runtime.pml4
                && row.construction == runtime.construction
                && row.ingress_route == runtime.ingress_route
        })
        .expect("retiring physical thread");
    rows.remove(index);
    true
}
