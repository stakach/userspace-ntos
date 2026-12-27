//! KPCR projections of a driver's lanes, owned by exact physical invocations.
//!
//! A driver runs a request in its caller's thread, and reads that thread from the KPCR of the
//! lane it is on. The primary and every worker lane therefore carry the caller of the dispatch
//! they run. A thread the driver created keeps its own, and an IRQ lane has its own arena.

use super::*;
use crate::spawn_hosts::shared_ingress::owner::runtime;
use nt_component_suspension::{peer_registry::PeerRoute, LaneDispatchIdentity};
use nt_process::{native_handle::NativeHandleCaller, STATUS_INVALID_HANDLE};
use nt_user_host::provider_thread_projection::{
    ProjectionEntry, ProjectionEntryDiagnostic, ProjectionHoldReservation, ProjectionOwners,
    ThreadProjection,
};
use core::sync::atomic::{AtomicU64, Ordering};

pub(crate) type HoldReservation = ProjectionHoldReservation<PeerRoute, LaneDispatchIdentity>;

static mut OWNERS: ProjectionOwners<PeerRoute, LaneDispatchIdentity> = ProjectionOwners::new();
static ENTRY_REFUSALS: AtomicU64 = AtomicU64::new(0);

fn trace_entry_refusal(stage: u64, status: u32, route: Option<PeerRoute>,
    dispatch: Option<LaneDispatchIdentity>,
    diagnostic: Option<ProjectionEntryDiagnostic<LaneDispatchIdentity>>) {
    let count = ENTRY_REFUSALS.fetch_add(1, Ordering::Relaxed).saturating_add(1);
    if count > 64 && !count.is_power_of_two() { return; }
    print_str(b"[projection-entry-refusal] n/stage/status/route/epoch/owner-epoch/reason/phase/caller-equal/projection-equal/route-rows=");
    print_u64(count); print_str(b"/"); print_u64(stage); print_str(b"/");
    print_hex(status); print_str(b"/");
    print_u64(route.map_or(0, PeerRoute::badge)); print_str(b"/");
    print_u64(dispatch.map_or(0, LaneDispatchIdentity::epoch)); print_str(b"/");
    print_u64(diagnostic.and_then(|value| value.owner_dispatch)
        .map_or(0, LaneDispatchIdentity::epoch)); print_str(b"/");
    print_u64(diagnostic.map_or(0, |value| value.reason as u64)); print_str(b"/");
    print_u64(diagnostic.map_or(0, |value| value.phase as u64)); print_str(b"/");
    print_u64(diagnostic.is_some_and(|value| value.caller_equal) as u64); print_str(b"/");
    print_u64(diagnostic.is_some_and(|value| value.projection_equal) as u64); print_str(b"/");
    print_u64(diagnostic.map_or(0, |value| value.route_rows as u64)); print_str(b"\n");
}

/// The physical lane behind a route that runs requests for their callers.
struct Lane {
    inst: DriverInstance,
    tcb: u64,
    component_kpcr: u64,
    executive_kpcr: u64,
    primary: bool,
}

unsafe fn lane(route: PeerRoute) -> Result<Option<Lane>, u32> {
    let source = runtime::physical_source(route).map_err(|_| STATUS_INVALID_HANDLE)?;
    let runtime::PhysicalDomain::Hosted(domain) = source.domain else { return Ok(None); };
    if !matches!(source.kind, runtime::PhysicalSourceKind::Primary
        | runtime::PhysicalSourceKind::DispatchWorker { .. }) { return Ok(None); }
    let (index, inst) = driver_instances().and_then(|rows| rows.iter().copied().enumerate()
        .find(|(_, inst)| instance_domain_identity(*inst) == Some(domain)
            && inst.pml4 == source.pml4))
        .ok_or(STATUS_INVALID_HANDLE)?;
    let (tcb, component_kpcr, executive_kpcr) = match source.kind {
        runtime::PhysicalSourceKind::DispatchWorker { ordinal } => {
            let worker = hosted_ingress_sources::dispatch_worker(index, ordinal)
                .ok_or(STATUS_INVALID_HANDLE)?;
            let (component, executive) = hosted_worker_kpcr(worker).ok_or(STATUS_INVALID_HANDLE)?;
            (worker.tcb, component, executive)
        }
        _ => {
            let window = ExecVaWindow::try_for_instance(index).ok_or(STATUS_INVALID_HANDLE)?;
            (inst.tcb, FSD_KPCR_VA, window.data_va + 0x1000)
        }
    };
    if tcb != source.tcb { return Err(STATUS_INVALID_HANDLE); }
    Ok(Some(Lane { inst, tcb, component_kpcr, executive_kpcr,
        primary: source.kind == runtime::PhysicalSourceKind::Primary }))
}

unsafe fn projection(route: PeerRoute, caller: NativeHandleCaller)
    -> Result<Option<ThreadProjection>, u32> {
    let Some(lane) = lane(route)? else { return Ok(None); };
    let (_, _, _, thread_body, _) = driver_ps_context::project(lane.inst, caller)?;
    Ok(Some(ThreadProjection { executor: lane.tcb, address_space: lane.inst.pml4,
        component_kpcr: lane.component_kpcr, executive_kpcr: lane.executive_kpcr,
        thread_body }))
}

unsafe fn write(projection: ThreadProjection) {
    write_volatile((projection.executive_kpcr + 0x18) as *mut u64, projection.component_kpcr);
    write_volatile((projection.executive_kpcr + 0x20) as *mut u64, projection.component_kpcr + 0x180);
    write_volatile((projection.executive_kpcr + 0x188) as *mut u64, projection.thread_body);
}

/// The freshly enrolled primary TCB is still suspended. Retain before its first Resume.
pub(crate) unsafe fn bootstrap(route: PeerRoute, caller: NativeHandleCaller) -> Result<(), u32> {
    let _durable = crate::allocator::enter_durable();
    let projection = projection(route, caller)?.ok_or(STATUS_INVALID_HANDLE)?;
    crate::service_sec_image::with_provider_process_manager(|pm| {
        (&mut *core::ptr::addr_of_mut!(OWNERS)).capture(pm, route, None, caller, projection)
    })?;
    write(projection);
    Ok(())
}

/// Admission owns the exact blocked Call; no driver code runs before the pump releases it.
pub(crate) unsafe fn enter(channel: &crate::spawn_hosts::PumpChannel,
    caller: Option<NativeHandleCaller>) -> Result<(), u32> {
    let mut stage = 1u64;
    let mut receipt_route = None;
    let mut receipt_dispatch = None;
    let mut diagnostic = None;
    let result = (|| {
        let route = runtime::channel_route(channel).map_err(|_| STATUS_INVALID_HANDLE)?;
        let Some(route) = route else { return Ok(()); };
        receipt_route = Some(route);
        stage = 2;
        let Some(lane) = lane(route)? else { return Ok(()); };
        let dispatch = runtime::dispatch(route).map_err(|_| STATUS_INVALID_HANDLE)?;
        receipt_dispatch = Some(dispatch);
        let entry = (&*core::ptr::addr_of!(OWNERS)).entry(route, dispatch, lane.primary,
            channel.initial == crate::spawn_hosts::InitialAction::ReplyRequest);
        if entry == ProjectionEntry::KeepOwn { return Ok(()); }
        stage = 3;
        let caller = match caller { Some(caller) => caller,
            None => crate::provider_registry_caller::resolve(channel)? };
        stage = 4;
        if entry == ProjectionEntry::Refuse { return Err(STATUS_INVALID_HANDLE); }
        let _durable = crate::allocator::enter_durable();
        stage = 5;
        let projection = projection(route, caller)?.ok_or(STATUS_INVALID_HANDLE)?;
        let initialized = crate::service_sec_image::with_provider_process_manager(|pm| {
            let owners = &mut *core::ptr::addr_of_mut!(OWNERS);
            if entry == ProjectionEntry::Bind {
                stage = 6;
                let result = owners.bind(pm, route, dispatch, caller, projection);
                if result.is_err() {
                    diagnostic = Some(owners.diagnose_bind(pm, route, dispatch, caller, projection));
                }
                result?;
                Ok(false)
            } else {
                stage = 7;
                let result = owners.capture(pm, route, Some(dispatch), caller, projection);
                if result.is_err() {
                    diagnostic = Some(owners.diagnose_capture(pm, route, Some(dispatch),
                        caller, projection));
                }
                result?;
                Ok(true)
            }
        })?;
        if initialized { write(projection); }
        Ok(())
    })();
    if let Err(status) = result {
        trace_entry_refusal(stage, status, receipt_route, receipt_dispatch, diagnostic);
    }
    result
}

/// Reserve the exact projection before the physical hold can enter the microkernel.
pub(crate) unsafe fn prepare_hold(route: PeerRoute, dispatch: LaneDispatchIdentity)
    -> Result<Option<HoldReservation>, u32> {
    if lane(route)?.is_none() { return Ok(None); }
    (&mut *core::ptr::addr_of_mut!(OWNERS)).prepare_hold(route, dispatch)
}

/// Read-only scheduling witness. The exact parent retains its physical hold and Reply;
/// another continuation must wait for its owner to finish restoration before binding.
pub(crate) unsafe fn exact_projection_blocked(
    route: PeerRoute, dispatch: LaneDispatchIdentity,
) -> bool {
    (&*core::ptr::addr_of!(OWNERS)).exact_projection_blocked(route, dispatch)
}

/// Publish only after seL4 acknowledges the hold; retain a refused lease with its owner.
pub(crate) unsafe fn acknowledge_hold(reservation: HoldReservation)
    -> Result<(), (u32, HoldReservation)> {
    (&mut *core::ptr::addr_of_mut!(OWNERS)).acknowledge_hold(reservation)
}

pub(crate) unsafe fn cancel_hold_no_effects(reservation: HoldReservation)
    -> Result<(), (u32, HoldReservation)> {
    (&mut *core::ptr::addr_of_mut!(OWNERS)).cancel_hold_no_effects(reservation)
}

pub(crate) unsafe fn restore(route: PeerRoute, dispatch: LaneDispatchIdentity) -> Result<(), u32> {
    let projection = crate::service_sec_image::with_provider_process_manager(|pm| {
        (&mut *core::ptr::addr_of_mut!(OWNERS)).begin_restore(pm, route, dispatch)
    })?;
    if let Some(projection) = projection { write(projection); }
    Ok(())
}

pub(crate) unsafe fn restored(route: PeerRoute, dispatch: LaneDispatchIdentity) -> Result<(), u32> {
    (&mut *core::ptr::addr_of_mut!(OWNERS)).restored(route, dispatch)
}

/// The canonical completion keeps the driver blocked in its final Call. Clear its pointer
/// before releasing references; an uncertain pump return never reaches this hook.
pub(crate) unsafe fn complete(route: PeerRoute, dispatch: LaneDispatchIdentity) -> Result<(), u32> {
    let owners = &mut *core::ptr::addr_of_mut!(OWNERS);
    if let Some(projection) = owners.completing(route, dispatch)? {
        write_volatile((projection.executive_kpcr + 0x188) as *mut u64, 0);
    }
    crate::service_sec_image::with_provider_process_manager(|pm| owners.retire(pm, route, dispatch))
}

/// Lane retirement has already stopped the exact TCB and drained its canonical ingress. Its
/// KPCR page is still mapped.
pub(crate) unsafe fn retire_stopped(route: PeerRoute, tcb: u64, pml4: u64) -> Result<(), u32> {
    let owners = &mut *core::ptr::addr_of_mut!(OWNERS);
    if let Some(projection) = owners.stopped_projection(route, tcb, pml4)? {
        write_volatile((projection.executive_kpcr + 0x188) as *mut u64, 0);
    }
    crate::service_sec_image::with_provider_process_manager(|pm| {
        owners.retire_stopped(pm, route, tcb, pml4)
    })
}
