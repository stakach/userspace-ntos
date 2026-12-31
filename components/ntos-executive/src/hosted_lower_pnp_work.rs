//! Retained PCI-to-ACPI lower-edge PnP START forwarding.

use super::*;
use crate::spawn_hosts::shared_ingress::owner::runtime;
use nt_pnp_manager::{
    DiscardedLowerPnpForward, LowerPnpForwardDiscardResult, LowerPnpForwardResult,
    PreparedLowerPnpForward, RetainedLowerPnpForward, TerminalLowerPnpForward,
};
use nt_process::native_handle::{NativeHandleCaller, NativeThreadProcessReference};

const STATUS_INVALID_HANDLE_LOCAL: i32 = 0xc000_0008u32 as i32;
const STATUS_INVALID_DEVICE_REQUEST_LOCAL: i32 = 0xc000_0010u32 as i32;
const STATUS_INVALID_PARAMETER_LOCAL: i32 = 0xc000_000du32 as i32;
const STATUS_INSUFFICIENT_RESOURCES_LOCAL: i32 = 0xc000_009au32 as i32;
const STATUS_DEVICE_BUSY_LOCAL: i32 = nt_status::NtStatus::DEVICE_BUSY.raw();

/// One exact worker-startup state already tried by this retained lower request. A stage change
/// or the worker's own READY Call may authorize one more preparation attempt; an unchanged
/// pending startup does not make nested work ready again.
#[derive(Clone, Copy, Eq, PartialEq)]
struct WorkerPreparationAttempt {
    provider_instance: usize,
    parent: nt_component_suspension::TransientNestedParent<
        nt_component_suspension::peer_registry::PeerRoute,
        nt_component_suspension::LaneDispatchIdentity,
    >,
    startup_phase: Option<component_scheduler::PendingSchedulerProgress>,
    ready_receipt: Option<(
        nt_component_suspension::peer_registry::PeerRoute,
        nt_component_suspension::LaneDispatchIdentity,
        u64,
    )>,
}

struct Work {
    source: hosted_lower_pnp_capture::CapturedLowerPnpStart,
    source_instance: DriverInstance,
    caller: NativeHandleCaller,
    actor: NativeThreadProcessReference,
    route: nt_component_suspension::peer_registry::PeerRoute,
    dispatch: nt_component_suspension::LaneDispatchIdentity,
    reply: u64,
    token: u64,
    prepared: Option<PreparedLowerPnpForward>,
    discarded: Option<DiscardedLowerPnpForward>,
    retained: Option<RetainedLowerPnpForward>,
    terminal: Option<TerminalLowerPnpForward>,
    initial_status: Option<i32>,
    reply_entered: bool,
    ack: Option<RetainedAck>,
    source_released: bool,
    cancel_requested: bool,
    worker_preparation_attempt: Option<WorkerPreparationAttempt>,
    /// Set only by this attempt's typed provider NotEntered Busy result. A prior
    /// prepared row or an unchanged progress snapshot is not a no-effect witness.
    no_entry_busy_this_attempt: bool,
}

struct RetainedAck {
    route: nt_component_suspension::peer_registry::PeerRoute,
    dispatch: nt_component_suspension::LaneDispatchIdentity,
    reply: u64,
    token: u64,
    reply_entered: bool,
}

static mut WORK: Vec<Option<Work>> = Vec::new();
static mut EXECUTING: Vec<(usize, DriverInstance, u64)> = Vec::new();
static CURSOR: AtomicU64 = AtomicU64::new(0);

/// A retained START may cause a lower request in another driver's domain. The START identity
/// here is context, not proof that this Work belongs to it. No guest memory is dereferenced.
fn trace_owner(stage: &[u8], sample: u64, start_ticket: u64, start_irp: u64, slot: usize, work: &Work) {
    let source = work.source.source_ticket();
    let provider_irp = work.prepared.as_ref().map(PreparedLowerPnpForward::provider_irp)
        .or_else(|| work.retained.as_ref().map(RetainedLowerPnpForward::provider_irp))
        .or_else(|| work.terminal.as_ref().map(TerminalLowerPnpForward::provider_irp));
    let phase = if work.ack.is_some() { 6 } else if work.reply_entered { 5 }
        else if work.terminal.is_some() { 4 } else if work.retained.is_some() { 3 }
        else if work.discarded.is_some() { 2 } else if work.prepared.is_some() { 1 }
        else { 0 };
    print_str(b"[lower-pnp-owner] stage="); print_str(stage);
    print_str(b" sample/start-ticket/start-irp/slot/source-domain/source-cookie/source-ticket/source-gen/source-irp/target/provider-irp/phase/route/route-domain/route-gen/executor/lane/lane-gen/epoch/reply/token/status/reply-entered/source-released/cancel/retained/terminal=");
    for value in [sample, start_ticket, start_irp, slot as u64,
        work.source_instance.hosted_domain_id, work.source_instance.hosted_domain_cookie,
        source.id.get(), source.generation.get(), work.source.source_irp_address(),
        work.source.target_device_address(), provider_irp.map_or(0, |irp| irp.raw()),
        phase, work.route.badge(), work.route.identity().domain,
        work.route.identity().domain_generation, work.route.identity().executor,
        u64::from(work.dispatch.lane().index), work.dispatch.lane().generation,
        work.dispatch.epoch(), work.reply, work.token,
        work.initial_status.unwrap_or(0) as u32 as u64,
        u64::from(work.reply_entered), u64::from(work.source_released),
        u64::from(work.cancel_requested), u64::from(work.retained.is_some()),
        u64::from(work.terminal.is_some())] {
        print_str(b"/"); print_u64(value);
    }
    print_str(b"\n");
}

/// Observe the exact parked lane without changing the retained Call or its Reply. An ACKed
/// pending reply needs a held next Call before the saved receive can resume; the two absences
/// have different causes and must not be collapsed into a generic START timeout.
unsafe fn trace_wait_readiness(sample: u64, slot: usize, work: &Work) {
    let admission = runtime::admission_readiness(work.route);
    let wait_ready = runtime::service_wait_resume_ready_exact(
        work.route, work.dispatch, work.reply, work.token,
    );
    let next = runtime::next_message(work.route);
    let provider_irp = work.retained.as_ref().map(RetainedLowerPnpForward::provider_irp);
    let provider_complete = provider_irp.is_some_and(|irp| {
        io_manager_mut().completed_irp(irp).is_some()
    });
    print_str(b"[lower-pnp-wait-readiness] sample/slot/route/epoch/reply/token/admission/receive-busy/held-call/held-reply/lane-idle/receiver-current-reply/retained-reply-owner/wait-ready/next-call/provider-complete=");
    for value in [
        sample, slot as u64, work.route.badge(), work.dispatch.epoch(), work.reply, work.token,
        u64::from(admission.is_ok()),
        u64::from(admission.as_ref().is_ok_and(|state| state.receive_busy)),
        u64::from(admission.as_ref().is_ok_and(|state| state.held_call)),
        u64::from(admission.as_ref().is_ok_and(|state| state.held_call_reply)),
        u64::from(admission.as_ref().is_ok_and(|state| state.lane_idle)),
        u64::from(admission.as_ref().is_ok_and(|state| state.receiver_current_reply)),
        u64::from(admission.as_ref().is_ok_and(|state| state.retained_reply_owner.is_some())),
        match wait_ready { Ok(true) => 1, Ok(false) => 0, Err(_) => 2 },
        match next { Ok(Some(_)) => 1, Ok(None) => 0, Err(_) => 2 },
        u64::from(provider_complete),
    ] {
        print_str(b"/"); print_u64(value);
    }
    print_str(b"\n");
    if sample == 1 || sample.is_power_of_two() {
        crate::win32k_glue::trace_hosted_tcb_debug_state(
            b"lower-pnp-wait", work.route.identity().executor, work.reply,
        );
    }
}

/// The enclosed pump's selected physical wait may have a lower PnP Work row that needs a
/// provider dispatch before any receive can wake it. Sample only that exact retained row;
/// a missing row is reported as missing, never reconstructed from a badge or source address.
pub(super) unsafe fn trace_enclosed_wait_readiness(
    route: nt_component_suspension::peer_registry::PeerRoute,
    dispatch: nt_component_suspension::LaneDispatchIdentity,
    reply: u64, token: u64, sample: u64,
) {
    if sample > 16 && !sample.is_power_of_two() { return; }
    let row = (&*core::ptr::addr_of!(WORK)).iter().enumerate()
        .find(|(_, row)| row.as_ref().is_some_and(|work|
            work.route == route && work.dispatch == dispatch
                && work.reply == reply && work.token == token));
    print_str(b"[enclosed-lower-pnp-readiness] sample/route/lane/lane-gen/epoch/reply/token/matched/slot/initial/prepared/retained/terminal/reply-entered/provider-ready=");
    for value in [sample, route.badge(), u64::from(dispatch.lane().index),
        dispatch.lane().generation, dispatch.epoch(), reply, token,
        u64::from(row.is_some()), row.map_or(0, |(slot, _)| slot as u64)] {
        print_str(b"/"); print_u64(value);
    }
    if let Some((_, Some(work))) = row {
        let provider_ready = if work.initial_status.is_none() && !work.reply_entered
            && work.prepared.is_none() {
            u64::from(work.provider_dispatch_ready())
        } else { 2 };
        for value in [u64::from(work.initial_status.is_some()),
            u64::from(work.prepared.is_some()), u64::from(work.retained.is_some()),
            u64::from(work.terminal.is_some()), u64::from(work.reply_entered), provider_ready] {
            print_str(b"/"); print_u64(value);
        }
        // Only the matched Work may identify a provider. Missing catalog/primary-route evidence
        // stays unknown; neither a badge nor a successful readiness default grants authority.
        let provider_instance = work.provider_instance_if_exact();
        let provider_route = provider_instance.and_then(hosted_ingress_sources::primary_route);
        let admission = if work.initial_status.is_none() && !work.reply_entered
            && work.prepared.is_none() {
            provider_route.map(|route| runtime::local_admission_readiness(route))
        } else { None };
        let (admission_state, detail) = match admission {
            Some(Ok(Ok(()))) => (1, 0),
            Some(Ok(Err(refusal))) => (2, refusal as u8 as u64),
            Some(Err(error)) => (3, error.diagnostic_code()),
            None if provider_route.is_none() => (0, 0),
            None => (4, 0),
        };
        let identity = provider_route.map(|route| route.identity());
        print_str(b"\n[enclosed-lower-pnp-provider] sample/work-route/work-epoch/reply/token/instance-known/instance/route-known/route/domain/domain-gen/executor/lane/lane-gen/admission-state/detail=");
        for value in [sample, route.badge(), dispatch.epoch(), reply, token,
            u64::from(provider_instance.is_some()), provider_instance.map_or(0, |index| index as u64),
            u64::from(provider_route.is_some()), provider_route.map_or(0, |route| route.badge()),
            identity.map_or(0, |identity| identity.domain),
            identity.map_or(0, |identity| identity.domain_generation),
            identity.map_or(0, |identity| identity.executor),
            identity.map_or(0, |identity| u64::from(identity.lane.index)),
            identity.map_or(0, |identity| identity.lane.generation),
            admission_state, detail] {
            print_str(b"/"); print_u64(value);
        }
        if let (Some(index), Some(route)) = (provider_instance, provider_route) {
            let admission = runtime::admission_readiness(route).ok();
            let child = runtime::nested::retained_child_work_census(route);
            let (workers, entered, ready, preparing, fenced) =
                hosted_class_irp_lane::ordinary_pool_census(index);
            print_str(b"\n[enclosed-lower-pnp-provider-owners] sample/route/lane-phase/held-call/receive-busy/service-wait-divertible/retained-child-divertible/parent-count/exact-parent-count/parent-phase/parent-flags/current-reply/parent-reply/workers/entered/ready/preparing/fenced=");
            let lane_phase = admission.as_ref().and_then(|snapshot| snapshot.lane_phase);
            let lane_phase_code = match lane_phase {
                Some(nt_component_suspension::LanePhase::Idle) => 1,
                Some(nt_component_suspension::LanePhase::Running) => 2,
                Some(nt_component_suspension::LanePhase::NestedExecution(_)) => 3,
                Some(nt_component_suspension::LanePhase::Suspended) => 4,
                Some(nt_component_suspension::LanePhase::Terminal) => 5,
                Some(_) => 6,
                None => 0,
            };
            for value in [sample, route.badge(), lane_phase_code,
                u64::from(admission.as_ref().is_some_and(|snapshot| snapshot.held_call)),
                u64::from(admission.as_ref().is_some_and(|snapshot| snapshot.receive_busy)),
                u64::from(runtime::primary_dispatch_service_wait_divertible(route)),
                u64::from(runtime::nested::retained_child_work_divertible(route)),
                child.route_parent_count as u64, child.exact_parent_count as u64,
                child.parent_phase, child.flags,
                child.current_reply.unwrap_or(0), child.parent_reply,
                workers, entered, ready, preparing, fenced] {
                print_str(b"/"); print_u64(value);
            }
        }
    } else {
        // An absent exact Work row has no admissible provider readiness.
        for _ in 0..6 { print_str(b"/2"); }
    }
    print_str(b"\n");
}

/// Called only by the bounded kept-START census. Inspect all live Work rows, since a nested PCI
/// request has a different source domain from its E1000 parent. Executing rows lack a Work
/// snapshot, so report their source identities separately rather than guessing a route or Reply.
pub(super) unsafe fn trace_lower_pnp_owners_for_start(
    sample: u64, start_ticket: u64, start_irp: u64, domain: u64, cookie: u64,
) {
    let rows = &*core::ptr::addr_of!(WORK);
    let total = rows.iter().filter(|row| row.is_some()).count() as u64;
    let mut captured = 0u64;
    // Prefer entered or acknowledged forwards when the bounded receipt must truncate.
    for priority in [true, false] {
        for (slot, row) in rows.iter().enumerate() {
            let Some(work) = row.as_ref() else { continue; };
            let entered = work.ack.is_some() || work.retained.is_some()
                || work.terminal.is_some() || work.prepared.is_some();
            if entered != priority || captured == 16 { continue; }
            trace_owner(b"start-context", sample, start_ticket, start_irp, slot, work);
            unsafe { trace_wait_readiness(sample, slot, work); }
            captured += 1;
        }
    }
    let mut executing = 0u64;
    for (slot, instance, source_irp) in &*core::ptr::addr_of!(EXECUTING) {
        executing += 1;
        if executing <= 16 {
            print_str(b"[lower-pnp-executing] sample/start-ticket/start-irp/slot/source-domain/source-cookie/source-irp=");
            for value in [sample, start_ticket, start_irp, *slot as u64,
                instance.hosted_domain_id, instance.hosted_domain_cookie, *source_irp] {
                print_str(b"/"); print_u64(value);
            }
            print_str(b"\n");
        }
    }
    print_str(b"[lower-pnp-owner-census] sample/start-ticket/start-irp/start-domain/start-cookie/total/captured/truncated/executing/executing-captured/executing-truncated=");
    for value in [sample, start_ticket, start_irp, domain, cookie, total, captured,
        total.saturating_sub(captured), executing, executing.min(16),
        executing.saturating_sub(16)] {
        print_str(b"/"); print_u64(value);
    }
    print_str(b"\n");
}


fn status_for_capture(error: hosted_lower_pnp_capture::CaptureError) -> i32 {
    use hosted_lower_pnp_capture::CaptureError;
    match error {
        CaptureError::InvalidCaller | CaptureError::InvalidSourceIrp => STATUS_INVALID_HANDLE_LOCAL,
        CaptureError::InvalidTarget => STATUS_INVALID_DEVICE_REQUEST_LOCAL,
        CaptureError::InvalidResources => STATUS_INVALID_PARAMETER_LOCAL,
        CaptureError::InsufficientResources => STATUS_INSUFFICIENT_RESOURCES_LOCAL,
    }
}

fn status_for_forward(error: nt_pnp_manager::LowerPnpForwardError) -> i32 {
    use nt_pnp_manager::{AcceptedPdoProviderError, LowerPnpForwardError};
    match error {
        LowerPnpForwardError::Consumer(status)
        | LowerPnpForwardError::Provider(status)
        | LowerPnpForwardError::Prepare(status)
        | LowerPnpForwardError::Dispatch(status) => status.raw(),
        LowerPnpForwardError::Authority(AcceptedPdoProviderError::InsufficientResources) => {
            STATUS_INSUFFICIENT_RESOURCES_LOCAL
        }
        LowerPnpForwardError::InvalidStart => STATUS_INVALID_PARAMETER_LOCAL,
        _ => STATUS_INVALID_DEVICE_REQUEST_LOCAL,
    }
}

fn source_work_index(source_instance: DriverInstance, source_irp_address: u64) -> Option<usize> {
    let active = unsafe { &*core::ptr::addr_of!(EXECUTING) }
        .iter()
        .find(|(_, instance, address)| {
            instance.pml4 == source_instance.pml4
                && instance.hosted_domain_id == source_instance.hosted_domain_id
                && instance.hosted_domain_cookie == source_instance.hosted_domain_cookie
                && *address == source_irp_address
        })
        .map(|(index, _, _)| *index);
    active.or_else(|| {
        unsafe { &*core::ptr::addr_of!(WORK) }
            .iter()
            .position(|slot| {
                slot.as_ref().is_some_and(|work| {
                    !work.source_released
                        && work.source_instance.pml4 == source_instance.pml4
                        && work.source_instance.exec_pool_va == source_instance.exec_pool_va
                        && work.source_instance.hosted_domain_id == source_instance.hosted_domain_id
                        && work.source_instance.hosted_domain_cookie
                            == source_instance.hosted_domain_cookie
                        && work.source.source_irp_address() == source_irp_address
                })
            })
    })
}

/// `None` retains the authenticated PCI Call until the ACPI terminal is known.
pub(super) unsafe fn submit(
    ch: &crate::spawn_hosts::PumpChannel,
    source_irp_address: u64,
    target_device_address: u64,
    caller_badge: u64,
    active_reply_cap: u64,
) -> Option<i32> {
    let Some((_, source_instance)) = instance_for_pump_channel(ch, active_reply_cap) else {
        return Some(STATUS_INVALID_HANDLE_LOCAL);
    };
    if hosted_driver_pump_caller_tcb(ch, active_reply_cap, caller_badge).is_none() {
        return Some(STATUS_INVALID_HANDLE_LOCAL);
    }
    let Some(route) = runtime::channel_route(ch).ok().flatten() else {
        return Some(STATUS_INVALID_HANDLE_LOCAL);
    };
    if !nt_component_suspension::retire_finished_rows(
        &mut *core::ptr::addr_of_mut!(WORK),
        |work| work.ack.as_ref().filter(|ack| ack.route == route).map(|ack| ack.reply_entered),
        |work| work.advance_ack(),
    ) {
        return Some(STATUS_DEVICE_BUSY_LOCAL);
    }
    if source_work_index(source_instance, source_irp_address).is_some() {
        return Some(STATUS_DEVICE_BUSY_LOCAL);
    }
    let mut source = match hosted_lower_pnp_capture::capture(
        ch,
        active_reply_cap,
        source_irp_address,
        target_device_address,
    ) {
        Ok(source) => source,
        Err(error) => return Some(status_for_capture(error)),
    };
    let Ok(dispatch) = runtime::dispatch(route) else {
        source
            .release()
            .expect("unentered lower PnP dispatch rollback");
        return Some(STATUS_INVALID_HANDLE_LOCAL);
    };
    let Ok(reply) = runtime::current_reply(route) else {
        source
            .release()
            .expect("unentered lower PnP Reply rollback");
        return Some(STATUS_INVALID_HANDLE_LOCAL);
    };
    let Ok(caller) = crate::provider_registry_caller::resolve(ch) else {
        source
            .release()
            .expect("unentered lower PnP caller rollback");
        return Some(STATUS_INVALID_HANDLE_LOCAL);
    };
    let actor = match crate::service_sec_image::with_provider_process_manager(|pm| {
        pm.reference_native_requestor(caller)
    }) {
        Ok(actor) => actor,
        Err(status) => {
            source
                .release()
                .expect("unentered lower PnP actor rollback");
            return Some(status as i32);
        }
    };
    let slot = (&*core::ptr::addr_of!(WORK))
        .iter()
        .enumerate()
        .find_map(|(index, row)| {
            (row.is_none()
                && !(&*core::ptr::addr_of!(EXECUTING))
                    .iter()
                    .any(|(active, _, _)| *active == index))
            .then_some(index)
        });
    if slot.is_none()
        && (&mut *core::ptr::addr_of_mut!(WORK))
            .try_reserve(1)
            .is_err()
    {
        let mut actor = actor;
        crate::service_sec_image::with_provider_process_manager(|pm| actor.release(pm))
            .expect("unentered lower PnP actor release");
        source
            .release()
            .expect("unentered lower PnP allocation rollback");
        return Some(STATUS_INSUFFICIENT_RESOURCES_LOCAL);
    }
    let token = match runtime::next_service_wait_token() {
        Ok(token) => token,
        Err(_) => {
            let mut actor = actor;
            crate::service_sec_image::with_provider_process_manager(|pm| actor.release(pm))
                .expect("unentered lower PnP actor release");
            source
                .release()
                .expect("unentered lower PnP token rollback");
            return Some(STATUS_INSUFFICIENT_RESOURCES_LOCAL);
        }
    };
    let work = Work {
        source,
        source_instance,
        caller,
        actor,
        route,
        dispatch,
        reply,
        token,
        prepared: None,
        discarded: None,
        retained: None,
        terminal: None,
        initial_status: None,
        reply_entered: false,
        ack: None,
        source_released: false,
        cancel_requested: false,
        worker_preparation_attempt: None,
        no_entry_busy_this_attempt: false,
    };
    let index = if let Some(index) = slot {
        (&mut *core::ptr::addr_of_mut!(WORK))[index] = Some(work);
        index
    } else {
        let rows = &mut *core::ptr::addr_of_mut!(WORK);
        rows.push(Some(work));
        rows.len() - 1
    };
    if runtime::park_retained_service(route, token).is_err() {
        let mut work = (&mut *core::ptr::addr_of_mut!(WORK))[index]
            .take()
            .expect("unparked lower PnP owner");
        work.actor_release().expect("unparked lower PnP actor");
        work.source.release().expect("unparked lower PnP source");
        return Some(STATUS_INSUFFICIENT_RESOURCES_LOCAL);
    }
    None
}

pub(super) unsafe fn service(
    ch: &crate::spawn_hosts::PumpChannel,
    reply_cap: u64,
    caller_badge: u64,
    operation: u64,
    address: u64,
    source_irp: u64,
) -> Option<(i32, bool)> {
    match operation {
        0 => Some(
            u8::try_from(source_irp)
                .map(|minor| classify(ch, reply_cap, caller_badge, address, minor))
                .unwrap_or((STATUS_INVALID_PARAMETER_LOCAL, false)),
        ),
        1 => submit(ch, source_irp, address, caller_badge, reply_cap).map(|status| (status, false)),
        2 if source_irp == 0 => {
            acknowledge(ch, reply_cap, caller_badge, address).map(|status| (status, false))
        }
        3 => Some(service_hosted_accepted_pdo_filter_terminal(
            ch,
            address,
            source_irp,
            caller_badge,
            reply_cap,
        )),
        _ => Some((STATUS_INVALID_PARAMETER_LOCAL, false)),
    }
}

/// Select the lower edge from authenticated broker authority before either service has an effect.
/// `SUCCESS,false` names an executive root PDO; `SUCCESS,true` names an accepted foreign provider.
/// An unknown or ambiguous target is rejected rather than attempted through either path.
unsafe fn classify(
    ch: &crate::spawn_hosts::PumpChannel,
    reply_cap: u64,
    caller_badge: u64,
    target_device_address: u64,
    minor: u8,
) -> (i32, bool) {
    if minor != nt_pnp_abi::IRP_MN_START_DEVICE
        || hosted_driver_pump_caller_tcb(ch, reply_cap, caller_badge).is_none()
    {
        return (STATUS_INVALID_DEVICE_REQUEST_LOCAL, false);
    }
    let (_, instance, device_id) =
        match authenticated_hosted_device(ch, target_device_address, reply_cap) {
            Ok(target) => target,
            Err(status) => return (status.raw(), false),
        };
    let consumer_domain = HostedDomainIdentity {
        domain_id: nt_io_manager::HostedDomainId(instance.hosted_domain_id),
        cookie: instance.hosted_domain_cookie,
    };
    if io_manager_mut()
        .hosted_device_pointer_registration(consumer_domain, target_device_address)
        .is_none_or(|registration| registration.device_id() != device_id)
    {
        return (STATUS_INVALID_DEVICE_REQUEST_LOCAL, false);
    }
    if hosted_root_bus_mut().pdo(device_id).is_some() {
        return (STATUS_SUCCESS, false);
    }
    let authority = match hosted_accepted_pdo_provider_catalog().resolve(
        hosted_pnp_manager_mut(),
        hosted_bus_relations(),
        io_manager_mut(),
        device_id.raw(),
    ) {
        Ok(authority) => authority,
        Err(error) => {
            return (
                status_for_forward(nt_pnp_manager::LowerPnpForwardError::Authority(error)),
                false,
            )
        }
    };
    if authority.provider().domain() == consumer_domain {
        return (STATUS_INVALID_DEVICE_REQUEST_LOCAL, false);
    }
    (STATUS_SUCCESS, true)
}

impl Work {
    unsafe fn actor_release(&mut self) -> Result<(), u32> {
        crate::service_sec_image::with_provider_process_manager(|pm| self.actor.release(pm))
    }

    unsafe fn provider_instance_if_exact(&self) -> Option<usize> {
        self.source.validate_source().ok()?;
        let device_id = io_manager_mut().hosted_device_by_identity(
            self.source.consumer_domain(),
            self.source.target_device_address(),
        )?;
        let authority = hosted_accepted_pdo_provider_catalog()
            .resolve(
                hosted_pnp_manager_mut(),
                hosted_bus_relations(),
                io_manager_mut(),
                device_id.raw(),
            )
            .ok()?;
        driver_instances()?
            .iter()
            .enumerate()
            .find_map(|(index, instance)| {
                (instance.used
                    && instance_domain_identity(*instance) == Some(authority.provider().domain()))
                .then_some(index)
            })
    }

    unsafe fn provider_dispatch_ready(&self) -> bool {
        let Some(index) = self.provider_instance_if_exact() else {
            return true;
        };
        let Some(route) = hosted_ingress_sources::primary_route(index) else {
            return true;
        };
        !matches!(runtime::ready_for_admission(route), Ok(false))
            || hosted_class_irp_lane::nested_primary_uses_worker(index)
    }

    unsafe fn worker_preparation_observation(&self) -> Option<WorkerPreparationAttempt> {
        let index = self.provider_instance_if_exact()?;
        let primary = hosted_ingress_sources::primary_route(index)?;
        let parent = runtime::nested::transient_nested_parent(primary)?;
        Some(WorkerPreparationAttempt {
            provider_instance: index,
            parent,
            startup_phase: hosted_class_irp_lane::startup_retry_progress(index),
            ready_receipt: hosted_class_irp_lane::startup_ready_receipt(index),
        })
    }

    fn nested_progress_state(&self) -> (Option<i32>, bool, bool, bool, bool, bool, Option<bool>, bool) {
        (self.initial_status, self.prepared.is_some(), self.discarded.is_some(),
            self.retained.is_some(), self.terminal.is_some(), self.reply_entered,
            self.ack.as_ref().map(|ack| ack.reply_entered), self.source_released)
    }

    unsafe fn worker_progress_state(&self) -> Option<(
        usize, (u64, u64, u64, u64, u64),
        Option<component_scheduler::PendingSchedulerProgress>,
        Option<(
            nt_component_suspension::peer_registry::PeerRoute,
            nt_component_suspension::LaneDispatchIdentity,
            u64,
        )>, bool,
    )> {
        let index = self.provider_instance_if_exact()?;
        Some((index, hosted_class_irp_lane::ordinary_pool_census(index),
            hosted_class_irp_lane::startup_retry_progress(index),
            hosted_class_irp_lane::startup_ready_receipt(index),
            hosted_class_irp_lane::ordinary_ready(index)))
    }

    unsafe fn ready_for_nested_step(&self) -> bool {
        if let Some(ack) = &self.ack {
            return !ack.reply_entered;
        }
        if self.reply_entered {
            return false;
        }
        if self.initial_status.is_none() || self.prepared.is_some() {
            return self.provider_dispatch_ready()
                || self.worker_preparation_observation().is_some_and(|observation|
                    self.worker_preparation_attempt != Some(observation));
        }
        if self.retained.is_some() {
            pump_io_manager();
        }
        self.terminal.is_some()
            || self.retained.as_ref().is_some_and(|retained| {
                io_manager_mut()
                    .completed_irp(retained.provider_irp())
                    .is_some()
            })
    }

    unsafe fn dispatch_provider(&mut self, handler: *mut ExecNtHandler, slot: usize) {
        assert!(self.prepared.is_none() && self.retained.is_none() && self.terminal.is_none());
        if let Err(status) = self.actor.validate(&(*handler).pm) {
            self.initial_status = Some(status as i32);
            return;
        }
        let (raw_len, translated_len, payload) = match self.source.take_payload() {
            Ok(payload) => payload,
            Err(error) => {
                self.initial_status = Some(status_for_capture(error));
                return;
            }
        };
        let prepared = match PreparedLowerPnpForward::start(
            hosted_pnp_manager_mut(),
            hosted_bus_relations(),
            hosted_accepted_pdo_provider_catalog(),
            io_manager_mut(),
            self.source.source_ticket(),
            self.source.consumer_domain(),
            self.source.target_device_address(),
            ClientId(IO_MANAGER_COMPONENT_ID),
            u64::from(self.caller.original_thread().thread_id()),
            raw_len,
            translated_len,
            payload,
        ) {
            Ok(prepared) => prepared,
            Err(error) => {
                self.initial_status = Some(status_for_forward(error));
                return;
            }
        };
        self.dispatch_prepared(prepared, slot);
    }

    unsafe fn dispatch_prepared(&mut self, prepared: PreparedLowerPnpForward, slot: usize) {
        let identity = prepared.identity();
        let result = prepared.dispatch(
            hosted_pnp_manager_mut(),
            hosted_bus_relations(),
            hosted_accepted_pdo_provider_catalog(),
            io_manager_mut(),
            identity,
        );
        match result {
            LowerPnpForwardResult::Terminal(terminal) => {
                self.initial_status = Some(terminal.status().raw());
                self.terminal = Some(terminal);
            }
            LowerPnpForwardResult::Retained(retained) => {
                self.initial_status = Some(STATUS_PENDING as i32);
                self.retained = Some(retained);
            }
            LowerPnpForwardResult::NotEntered { error, prepared } => {
                self.initial_status = Some(status_for_forward(error));
                self.prepared = Some(prepared);
                if self.initial_status == Some(STATUS_DEVICE_BUSY_LOCAL) {
                    self.no_entry_busy_this_attempt = true;
                    static BUSY_SAMPLES: AtomicU64 = AtomicU64::new(0);
                    let sample = BUSY_SAMPLES.fetch_add(1, Ordering::Relaxed) + 1;
                    if sample <= 16 || sample.is_power_of_two() {
                        trace_owner(b"not-entered-busy", sample, 0, 0, slot, self);
                    }
                }
            }
            LowerPnpForwardResult::Rejected { retained, .. } => {
                self.initial_status = Some(STATUS_INVALID_DEVICE_REQUEST_LOCAL);
                self.retained = Some(retained);
            }
        }
    }

    unsafe fn poll_provider(&mut self) {
        let Some(retained) = self.retained.take() else {
            return;
        };
        let identity = retained.identity();
        let irp = retained.provider_irp();
        let Some(receipt) = io_manager_mut().take_completed_external_pnp_receipt(irp) else {
            self.retained = Some(retained);
            return;
        };
        match retained.complete(io_manager_mut(), identity, receipt) {
            LowerPnpForwardResult::Terminal(terminal) => {
                self.terminal = Some(terminal)
            }
            LowerPnpForwardResult::Retained(retained)
            | LowerPnpForwardResult::Rejected { retained, .. } => self.retained = Some(retained),
            LowerPnpForwardResult::NotEntered { .. } => {
                panic!("entered lower PnP terminal became unentered")
            }
        }
    }

    unsafe fn publish_source(&self) {
        let terminal = self.terminal.as_ref().expect("lower PnP provider terminal");
        self.source
            .publish_terminal(terminal.status(), terminal.information())
            .expect("lower PnP source packet changed before completion");
    }

    unsafe fn retire_after_source_completion(&mut self) -> bool {
        if let Some(mut terminal) = self.terminal.take() {
            if terminal.acknowledge_provider(io_manager_mut()).is_err() {
                self.terminal = Some(terminal);
                return false;
            }
            match terminal.retire(io_manager_mut()) {
                Ok(_) => {}
                Err((_, terminal)) => {
                    self.terminal = Some(terminal);
                    return false;
                }
            }
        } else {
            return false;
        }
        if !self.source_released {
            if self.source.release().is_err() {
                return false;
            }
            self.source_released = true;
        }
        !self.actor.is_held() || self.actor_release().is_ok()
    }

    unsafe fn retire_after_source_stop(&mut self) -> bool {
        if let Some(mut terminal) = self.terminal.take() {
            if terminal.acknowledge_provider(io_manager_mut()).is_err() {
                self.terminal = Some(terminal);
                return false;
            }
            match terminal.retire_after_source_stop(io_manager_mut()) {
                Ok(_) => {}
                Err((_, terminal)) => {
                    self.terminal = Some(terminal);
                    return false;
                }
            }
        } else {
            return false;
        }
        if !self.source_released {
            if self.source.release().is_err() {
                return false;
            }
            self.source_released = true;
        }
        !self.actor.is_held() || self.actor_release().is_ok()
    }

    unsafe fn release_unentered_owners(&mut self) -> bool {
        if !self.source_released {
            if self.source.release().is_err() {
                return false;
            }
            self.source_released = true;
        }
        !self.actor.is_held() || self.actor_release().is_ok()
    }

    unsafe fn advance_ack(&mut self) -> bool {
        let ack = self.ack.as_ref().expect("retained lower PnP ACK");
        if ack.reply_entered {
            let acknowledged = runtime::reconcile_retained_service_reply(
                ack.route,
                ack.dispatch,
                ack.reply,
                ack.token,
            )
            .expect("lower PnP ACK Reply identity");
            if !acknowledged {
                return false;
            }
            runtime::retire_stopped_acknowledged_retained_service(
                ack.route,
                ack.dispatch,
                ack.reply,
                ack.token,
            )
            .expect("lower PnP ACK Reply retirement");
            return true;
        }
        if !self.retire_after_source_completion() {
            return false;
        }
        let ack = self.ack.as_mut().expect("retained lower PnP ACK");
        ack.reply_entered = true;
        let _ = runtime::wake_query_path_service(ack.route, ack.dispatch, ack.reply, ack.token, 0);
        false
    }

    unsafe fn advance_cancelled(&mut self) -> bool {
        if let Some(prepared) = self.prepared.take() {
            match prepared.discard(io_manager_mut()) {
                LowerPnpForwardDiscardResult::Retired => {}
                LowerPnpForwardDiscardResult::NotDiscarded { prepared, .. } => {
                    self.prepared = Some(prepared);
                    return false;
                }
                LowerPnpForwardDiscardResult::Retained { discarded, .. } => {
                    self.discarded = Some(discarded);
                }
            }
        }
        if let Some(discarded) = self.discarded.take() {
            if let Err((_, discarded)) = discarded.retire(io_manager_mut()) {
                self.discarded = Some(discarded);
                return false;
            }
        }
        if !self.cancel_requested {
            if let Some(retained) = self.retained.as_ref() {
                let _ = cancel_irp_if_pending(retained.provider_irp().raw());
            }
            self.cancel_requested = true;
        }
        if self.retained.is_some() {
            self.poll_provider();
        }
        if self.terminal.is_some() && !self.retire_after_source_stop() {
            return false;
        }
        if self.prepared.is_some()
            || self.discarded.is_some()
            || self.retained.is_some()
            || self.terminal.is_some()
        {
            return false;
        }
        if !self.source_released {
            if self.source.release().is_err() {
                return false;
            }
            self.source_released = true;
        }
        if self.actor.is_held() && self.actor_release().is_err() {
            return false;
        }
        runtime::acknowledge_retained_service_cancellation(
            self.route,
            self.dispatch,
            self.reply,
            self.token,
        )
        .expect("cancelled lower PnP Call retirement");
        true
    }

    unsafe fn advance(&mut self, handler: *mut ExecNtHandler, slot: usize) -> bool {
        if self.ack.is_some() {
            return self.advance_ack();
        }
        if self.reply_entered {
            let acknowledged = runtime::reconcile_retained_service_reply(
                self.route,
                self.dispatch,
                self.reply,
                self.token,
            )
            .expect("lower PnP Reply identity");
            if !acknowledged || self.terminal.is_some() {
                return false;
            }
            if !self.release_unentered_owners() {
                return false;
            }
            runtime::retire_stopped_acknowledged_retained_service(
                self.route,
                self.dispatch,
                self.reply,
                self.token,
            )
            .expect("rejected lower PnP service retirement");
            return true;
        }
        if runtime::retained_service_cancelled(self.route, self.dispatch, self.reply, self.token) {
            return self.advance_cancelled();
        }
        if self.initial_status.is_none() || self.prepared.is_some() {
            if !self.provider_dispatch_ready() {
                let Some(observation) = self.worker_preparation_observation() else {
                    return false;
                };
                if self.worker_preparation_attempt == Some(observation) {
                    return false;
                }
                self.worker_preparation_attempt = Some(observation);
                // This attempt has exact provider authority and a parked physical primary.
                // A pending startup owns its scheduler yield in the class lane; the lower
                // Work still owns its source payload, actor and Reply until a real wake.
                if hosted_class_irp_lane::prepare_available(observation.provider_instance).is_err() {
                    return false;
                }
                if !self.provider_dispatch_ready() {
                    return false;
                }
            }
        }
        if self.initial_status.is_none() {
            self.dispatch_provider(handler, slot);
        }
        if self.prepared.is_some() && self.provider_dispatch_ready() {
            let prepared = self.prepared.take().unwrap();
            self.dispatch_prepared(prepared, slot);
        }
        if self.prepared.is_some() {
            return false;
        }
        if self.retained.is_some() {
            self.poll_provider();
        }
        if self.retained.is_some() || self.terminal.is_none() {
            if self.initial_status.is_some() && self.retained.is_none() {
                self.reply_entered = true;
                let _ = runtime::wake_query_path_rejected_service(
                    self.route,
                    self.dispatch,
                    self.reply,
                    self.token,
                    self.initial_status.unwrap(),
                );
            }
            return false;
        }
        // The source's memory is written under its pool lock: wait until no thread holds it.
        if !hosted_instance_pool_quiescent(self.source_instance.exec_pool_va) {
            return false;
        }
        self.publish_source();
        self.reply_entered = true;
        let _ = runtime::wake_query_path_service(
            self.route,
            self.dispatch,
            self.reply,
            self.token,
            self.initial_status.expect("lower PnP initial status"),
        );
        false
    }
}

unsafe fn redrive_one(
    handler: *mut ExecNtHandler,
    nested_ready_only: bool,
) -> nt_component_suspension::NestedChildRedrive {
    use nt_component_suspension::NestedChildRedrive as Outcome;
    let _durable = crate::allocator::enter_durable();
    let count = (&*core::ptr::addr_of!(WORK)).len();
    if count == 0 {
        return Outcome::Uncertain;
    }
    let start = CURSOR.load(Ordering::Relaxed) as usize % count;
    let Some((index, mut work)) = (0..count).find_map(|step| {
        let index = (start + step) % count;
        if (&*core::ptr::addr_of!(EXECUTING))
            .iter()
            .any(|(active, _, _)| *active == index)
        {
            return None;
        }
        if nested_ready_only
            && !(&*core::ptr::addr_of!(WORK))[index]
                .as_ref()
                .is_some_and(|work| work.ready_for_nested_step())
        {
            return None;
        }
        (&mut *core::ptr::addr_of_mut!(WORK))[index]
            .take()
            .map(|work| (index, work))
    }) else {
        return Outcome::Uncertain;
    };
    if (&mut *core::ptr::addr_of_mut!(EXECUTING))
        .try_reserve(1)
        .is_err()
    {
        (&mut *core::ptr::addr_of_mut!(WORK))[index] = Some(work);
        return Outcome::Uncertain;
    }
    (&mut *core::ptr::addr_of_mut!(EXECUTING)).push((
        index,
        work.source_instance,
        work.source.source_irp_address(),
    ));
    CURSOR.store(index as u64 + 1, Ordering::Relaxed);
    let before = nested_ready_only.then(||
        (work.nested_progress_state(), work.worker_progress_state()));
    work.no_entry_busy_this_attempt = false;
    let done = work.advance(handler, index);
    let progressed = !nested_ready_only || done || before != Some((
        work.nested_progress_state(), work.worker_progress_state()));
    let no_entry_busy = nested_ready_only && !progressed
        && work.no_entry_busy_this_attempt
        && work.prepared.is_some()
        && work.initial_status == Some(STATUS_DEVICE_BUSY_LOCAL)
        && work.retained.is_none() && work.terminal.is_none()
        && !work.reply_entered && !work.source_released && !work.cancel_requested;
    work.no_entry_busy_this_attempt = false;
    if !done {
        (&mut *core::ptr::addr_of_mut!(WORK))[index] = Some(work);
    }
    assert_eq!(
        (&mut *core::ptr::addr_of_mut!(EXECUTING))
            .pop()
            .map(|row| row.0),
        Some(index)
    );
    if progressed { Outcome::Progressed }
    else if no_entry_busy { Outcome::Waiting }
    else { Outcome::Uncertain }
}

pub(super) unsafe fn redrive(handler: *mut ExecNtHandler) {
    let _ = redrive_one(handler, false);
}

pub(super) unsafe fn nested_work_ready() -> bool {
    (&*core::ptr::addr_of!(WORK))
        .iter()
        .enumerate()
        .any(|(index, row)| {
            !(&*core::ptr::addr_of!(EXECUTING))
                .iter()
                .any(|(active, _, _)| *active == index)
                && row
                    .as_ref()
                    .is_some_and(|work| work.ready_for_nested_step())
        })
}

pub(super) unsafe fn redrive_nested_ready(
    handler: *mut ExecNtHandler,
) -> nt_component_suspension::NestedChildRedrive {
    redrive_one(handler, true)
}

/// A second authenticated Call proves that the source-local completion routine returned.
pub(super) unsafe fn acknowledge(
    ch: &crate::spawn_hosts::PumpChannel,
    reply_cap: u64,
    caller_badge: u64,
    source_irp_address: u64,
) -> Option<i32> {
    let Some((_, source_instance)) = instance_for_pump_channel(ch, reply_cap) else {
        return Some(STATUS_INVALID_HANDLE_LOCAL);
    };
    if hosted_driver_pump_caller_tcb(ch, reply_cap, caller_badge).is_none() {
        return Some(STATUS_INVALID_HANDLE_LOCAL);
    }
    let Some(index) = source_work_index(source_instance, source_irp_address) else {
        return Some(STATUS_INVALID_HANDLE_LOCAL);
    };
    if (&*core::ptr::addr_of!(EXECUTING))
        .iter()
        .any(|(active, _, _)| *active == index)
    {
        return Some(STATUS_DEVICE_BUSY_LOCAL);
    }
    let Some(work) = (&mut *core::ptr::addr_of_mut!(WORK))[index].as_mut() else {
        return Some(STATUS_INVALID_HANDLE_LOCAL);
    };
    if crate::provider_registry_caller::resolve(ch) != Ok(work.caller)
        || work.ack.is_some()
        || !work.reply_entered
        || work.terminal.is_none()
    {
        return Some(STATUS_INVALID_DEVICE_REQUEST_LOCAL);
    }
    if !matches!(
        runtime::reconcile_retained_service_reply(
            work.route,
            work.dispatch,
            work.reply,
            work.token,
        ),
        Ok(true)
    ) {
        return Some(STATUS_DEVICE_BUSY_LOCAL);
    }
    work.source
        .validate_source()
        .expect("ACK lower PnP source identity");
    let route = match runtime::channel_route(ch) {
        Ok(Some(route)) if route == work.route => route,
        _ => return Some(STATUS_INVALID_HANDLE_LOCAL),
    };
    let dispatch = match runtime::dispatch(route) {
        Ok(dispatch) => dispatch,
        Err(_) => return Some(STATUS_INVALID_HANDLE_LOCAL),
    };
    let reply = match runtime::current_reply(route) {
        Ok(reply) => reply,
        Err(_) => return Some(STATUS_INVALID_HANDLE_LOCAL),
    };
    let token = match runtime::next_service_wait_token() {
        Ok(token) => token,
        Err(_) => return Some(STATUS_INSUFFICIENT_RESOURCES_LOCAL),
    };
    runtime::retire_stopped_acknowledged_retained_service(
        work.route,
        work.dispatch,
        work.reply,
        work.token,
    )
    .expect("ACK original lower PnP Reply retirement");
    runtime::park_retained_service(route, token)
        .expect("ACK lower PnP Call admission after original retirement");
    work.ack = Some(RetainedAck {
        route,
        dispatch,
        reply,
        token,
        reply_entered: false,
    });
    None
}
