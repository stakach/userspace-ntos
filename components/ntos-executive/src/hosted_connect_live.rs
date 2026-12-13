//! Live class-to-port CONNECT source and provider ownership.
//!
//! A parked source Call, port-local detached IRP, reverse aliases and callback thunk are one
//! transaction. The slot is stable across reentrant i8042 HOOK dispatch. A pending provider
//! return is never treated as completion, and neither the source nor port IRP can be replayed.

use super::*;
use super::settlement_fault::retain_orphan;
use super::hosted_connect_occupancy::ConnectPumpOccupancy;
use alloc::boxed::Box;
use alloc::vec::Vec;
use crate::spawn_hosts::shared_ingress::owner::runtime;
use nt_io_manager::hosted_forward_progress::HostedForwardDispatchReply;
use nt_io_manager::retained_connect_forward::{
    ConnectDispatchReturn, ConnectForwardPhase, ConnectPayloadIdentity, HookForwardPhase,
    I8042ConnectHookSequence, RetainedConnectForward,
};
use nt_io_manager::{HostedDevicePointerRegistration, HostedDomainIdentity};

const INVALID: i32 = nt_status::NtStatus::INVALID_DEVICE_REQUEST.raw();
const HANDLE: i32 = nt_status::NtStatus::INVALID_HANDLE.raw();
const BUSY: i32 = nt_status::NtStatus::DEVICE_BUSY.raw();

struct Work {
    class_instance: usize,
    class_domain: HostedDomainIdentity,
    class_port_address: u64,
    port_instance: usize,
    port_domain: HostedDomainIdentity,
    port_storage_instance: usize,
    port_storage_domain: HostedDomainIdentity,
    reverse_owner_id: u64,
    source: hosted_connect_work::RetainedConnectWork,
    port: hosted_input_connect_dispatch::PortLocalConnect,
    permit: hosted_class_callback_lane::ClassCallbackExecutionPermit,
    sequence: I8042ConnectHookSequence,
    caller: nt_process::native_handle::NativeHandleCaller,
    provider_entered: bool,
    /// Why the row stopped, set only by [`block_work`]. Every selector skips a blocked row.
    block: Option<WorkBlock>,
    /// The exact witness of a quarantined port pump, recorded once by
    /// [`note_connect_row_quarantined`].
    quarantine: Option<ConnectRowQuarantine>,
    source_acknowledged: bool,
    port_acknowledged: bool,
}

/// Why a CONNECT Work row stopped (#382 S3c). Only a reply-unconfirmed row can resume: its
/// exact source arm reconciles the Reply. Every other block keeps the row's owners for good.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum WorkBlock {
    /// The port pump stopped with an uncertain handoff and keeps every owner.
    PumpQuarantined,
    /// The Pending source reply was not confirmed; the source arm reconciles it.
    ReplyUnconfirmed,
    /// The retained class source failed validation before provider entry.
    SourceInvalid,
    /// The source refused its entry into the provider projection.
    EntryRefused,
    /// The reverse owner refused provider entry.
    ProviderEntryRefused,
    /// The source terminal's completion preparation is uncertain.
    PreparationUncertain,
}

impl WorkBlock {
    const fn name(self) -> &'static [u8] {
        match self {
            Self::PumpQuarantined => b"pump-quarantined",
            Self::ReplyUnconfirmed => b"reply-unconfirmed",
            Self::SourceInvalid => b"source-invalid",
            Self::EntryRefused => b"entry-refused",
            Self::ProviderEntryRefused => b"provider-entry-refused",
            Self::PreparationUncertain => b"preparation-uncertain",
        }
    }
}

/// The one transition into a blocked Work row. A reconcilable reply-unconfirmed block never
/// replaces a permanent one.
fn block_work(work: &mut Work, cause: WorkBlock) {
    if work.block.is_some_and(|held| held != WorkBlock::ReplyUnconfirmed) {
        return;
    }
    work.block = Some(cause);
    trace_work_blocked(work, cause);
}

fn trace_work_blocked(work: &Work, cause: WorkBlock) {
    static COUNT: AtomicU64 = AtomicU64::new(0);
    if COUNT.fetch_add(1, Ordering::Relaxed) >= 32 { return; }
    print_str(b"[connect-work-blocked] irp=");
    print_hex64(work.source.source_irp_address());
    print_str(b" owner=");
    print_u64(work.reverse_owner_id);
    print_str(b" cause=");
    print_str(cause.name());
    print_str(b"\n");
}

/// The exact identity a quarantined CONNECT row keeps for good (#382 S3c): its slot, its
/// reverse owner and class source, the port pump it stopped, and the source origin's dispatch
/// and Reply that stay unissued.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct ConnectRowQuarantine {
    row_index: usize,
    reverse_owner_id: u64,
    source_irp: u64,
    irp_id: Option<nt_io_manager::IrpId>,
    key: Option<nt_io_manager::detached_file_irp::ExternalFileIrpPumpKey>,
    route: nt_component_suspension::peer_registry::PeerRoute,
    dispatch: nt_component_suspension::LaneDispatchIdentity,
    reply: u64,
    cause: hosted_input_connect_dispatch::ConnectQuarantineCause,
}

/// CONNECT rows quarantined, ever: an epoch a parked root turn compares (#382 S3c).
static CONNECT_ROWS_QUARANTINED: AtomicU64 = AtomicU64::new(0);

pub(super) fn connect_row_quarantine_epoch() -> u64 {
    CONNECT_ROWS_QUARANTINED.load(Ordering::Acquire)
}

/// The one Work-level record of a quarantined port pump: it stores the exact witness, blocks
/// the row, emits the bounded receipt and advances the epoch parked turns compare.
fn note_connect_row_quarantined(
    row_index: usize,
    work: &mut Work,
    cause: hosted_input_connect_dispatch::ConnectQuarantineCause,
) {
    let (irp_id, key) = work.port.quarantined_irp();
    let origin = work.source.origin();
    let quarantine = ConnectRowQuarantine {
        row_index,
        reverse_owner_id: work.reverse_owner_id,
        source_irp: work.source.source_irp_address(),
        irp_id,
        key,
        route: origin.route,
        dispatch: origin.dispatch,
        reply: origin.reply,
        cause,
    };
    work.quarantine = Some(quarantine);
    block_work(work, WorkBlock::PumpQuarantined);
    trace_connect_row_quarantine(work.port_storage_instance, quarantine);
    CONNECT_ROWS_QUARANTINED.fetch_add(1, Ordering::Release);
}

fn trace_connect_row_quarantine(port_lane: usize, quarantine: ConnectRowQuarantine) {
    static COUNT: AtomicU64 = AtomicU64::new(0);
    if COUNT.fetch_add(1, Ordering::Relaxed) >= 32 { return; }
    print_str(b"[connect-row-quarantine] row=");
    print_u64(quarantine.row_index as u64);
    print_str(b" port-lane=");
    print_u64(port_lane as u64);
    print_str(b" dispatch=");
    print_u64(u64::from(quarantine.dispatch.lane().index));
    print_str(b"/");
    print_u64(quarantine.dispatch.lane().generation);
    print_str(b"/");
    print_u64(quarantine.dispatch.epoch());
    print_str(b" reply=");
    print_hex64(quarantine.reply);
    print_str(b" cause=");
    print_str(quarantine.cause.name());
    print_str(b"\n");
}

static mut WORK: Vec<Option<Box<Work>>> = Vec::new();

fn trace_connect_live(stage: u64, source_irp: u64, first: u64, second: u64) {
    static TRACE_COUNT: AtomicU64 = AtomicU64::new(0);
    if TRACE_COUNT.fetch_add(1, Ordering::Relaxed) >= 64 {
        return;
    }
    print_str(b"[hosted-connect-live] stage=");
    print_u64(stage);
    print_str(b" irp=");
    print_hex64(source_irp);
    print_str(b" first=");
    print_hex64(first);
    print_str(b" second=");
    print_hex64(second);
    print_str(b"\n");
}

fn trace_connect_gate(stage: u64, source_irp: u64, detail: u64) {
    static TRACE_COUNT: AtomicU64 = AtomicU64::new(0);
    if TRACE_COUNT.fetch_add(1, Ordering::Relaxed) < 12 {
        trace_connect_live(stage, source_irp, detail, 0);
    }
}

// Capped caller and return markers for the first live CONNECT provider entry.
// Stages: 0 wrapper entry, 1 dispatch entry, 2 dispatch return, 3 observe return,
// 4 loop continue, 5 wrapper return, 6 loop end. caller: 0 root, 1 nested.
fn trace_connect_redrive(stage: u64, nested: bool, source_irp: u64) {
    static COUNT: AtomicU64 = AtomicU64::new(0);
    if COUNT.fetch_add(1, Ordering::Relaxed) >= 40 { return; }
    print_str(b"[hosted-connect-redrive] stage/caller/irp=");
    print_u64(stage); print_str(b"/");
    print_u64(u64::from(nested)); print_str(b"/");
    print_hex64(source_irp); print_str(b"\n");
}

fn trace_connect_redrive_if_pending(stage: u64, nested: bool) {
    if let Some(work) = rows().iter().flatten().find(|work| work.source.origin().pending()) {
        trace_connect_redrive(stage, nested, work.source.source_irp_address());
    }
}

fn trace_parked_connect_gate(stage: u64, tcb: u64, detail: u64) {
    static TRACE_COUNT: AtomicU64 = AtomicU64::new(0);
    if TRACE_COUNT.fetch_add(1, Ordering::Relaxed) >= 20 {
        return;
    }
    print_str(b"[hosted-connect-receiver] stage=");
    print_u64(stage);
    print_str(b" tcb=");
    print_hex64(tcb);
    print_str(b" detail=");
    print_hex64(detail);
    print_str(b"\n");
}

fn rows() -> &'static mut Vec<Option<Box<Work>>> {
    unsafe { &mut *core::ptr::addr_of_mut!(WORK) }
}

/// A parked CONNECT has not replied to its class source yet. Keep only that physical
/// dispatch receiver in its nested pump so the retained row can enter the port provider.
pub(super) unsafe fn parked_source_channel(ch: &crate::spawn_hosts::PumpChannel) -> bool {
    if !rows().iter().flatten().any(|work| !work.port_acknowledged && work.source.source_pin_owned()) {
        return false;
    }
    let Ok(Some(route)) = runtime::channel_route(ch) else {
        trace_parked_connect_gate(0, ch.tcb, 0);
        return false;
    };
    let Ok(dispatch) = runtime::dispatch(route) else {
        trace_parked_connect_gate(1, ch.tcb, 0);
        return false;
    };
    let Ok(reply) = runtime::current_reply(route) else {
        trace_parked_connect_gate(2, ch.tcb, 0);
        return false;
    };
    rows().iter_mut().flatten().any(|work| {
        let state = u64::from(work.blocked())
            | (u64::from(work.provider_entered) << 1)
            | (u64::from(work.source_acknowledged) << 2)
            | (u64::from(work.source.source_pin_owned()) << 3)
            | (u64::from(ch.physical_domain == Some(work.class_domain)) << 4)
            | (u64::from(instance(work.class_instance).is_some_and(|inst| inst.pml4 == ch.pml4)) << 5);
        trace_parked_connect_gate(3, ch.tcb, state);
        if work.blocked() || work.provider_entered || work.source_acknowledged
            || !work.source.source_pin_owned() || ch.physical_domain != Some(work.class_domain)
            || instance(work.class_instance).is_none_or(|inst| inst.pml4 != ch.pml4)
        {
            return false;
        }
        let origin = work.source.origin_mut();
        let identity = u64::from(origin.route == route)
            | (u64::from(origin.dispatch == dispatch) << 1)
            | (u64::from(origin.reply == reply) << 2)
            | (u64::from(!origin.reply_entered) << 3);
        trace_parked_connect_gate(4, ch.tcb, identity);
        origin.route == route && origin.dispatch == dispatch && origin.reply == reply
            && !origin.reply_entered
    })
}

unsafe fn work_for_source(source_instance: DriverInstance, source_irp: u64) -> Option<usize> {
    rows().iter().position(|slot| {
        slot.as_ref().is_some_and(|work| {
            work.class_instance < driver_instances().map_or(0, |table| table.len())
                && instance(work.class_instance).is_some_and(|owned| {
                    owned.pml4 == source_instance.pml4
                        && owned.hosted_domain_id == source_instance.hosted_domain_id
                        && owned.hosted_domain_cookie == source_instance.hosted_domain_cookie
                })
                && work.source.source_irp_address() == source_irp
                && work.source.source_pin_owned()
        })
    })
}

/// Resolve the exact class PortDO alias used by i8042's queued HOOK. Only a live source owner
/// can authorize the reverse path; the alias registration by itself is insufficient.
pub(super) unsafe fn lookup_hook_owner(
    port_domain: HostedDomainIdentity,
    class_port_address: u64,
) -> Option<(u64, ConnectPayloadIdentity)> {
    rows().iter().flatten().find_map(|work| {
        let aliases = hosted_reverse_class_projection::validate(work.reverse_owner_id).ok()?;
        (aliases.port_do_registration.domain() == port_domain
            && aliases.port_domain_port_do == class_port_address
            && work.source.source_pin_owned())
            .then_some((work.reverse_owner_id, work.source.payload()))
    })
}

/// The boxed row stays in the registry during provider entry. The HOOK owner may borrow the
/// immutable CONNECT identity and its separate ordering witness during nested dispatch.
pub(super) unsafe fn with_hook_sequence<R>(
    reverse_owner_id: u64,
    f: impl FnOnce(&RetainedConnectForward, &mut I8042ConnectHookSequence) -> R,
) -> Option<R> {
    let work = rows().iter_mut().flatten().find(|work| {
        work.reverse_owner_id == reverse_owner_id && work.provider_entered
            && !work.blocked() && !work.source_acknowledged && !work.port_acknowledged
            && work.source.source_pin_owned()
    })?;
    let forward = work.source.forward()?;
    Some(f(forward, &mut work.sequence))
}

unsafe fn abort_capture(mut source: hosted_connect_capture::CapturedConnect) {
    if source.abort_unentered().is_err() {
        core::mem::forget(source);
        crate::provider_bugcheck::report(0xc4, [FSD_SERVICE_CONNECT_FORWARD_LABEL, 9, 0, 0]);
    }
}

unsafe fn abort_published_unentered(
    source: hosted_connect_capture::CapturedConnect,
    reverse_owner_id: u64,
    thunk_cookie: u64,
) {
    if hosted_class_callback_thunk::retire_after_quiescence(thunk_cookie).is_err() {
        hosted_class_callback_thunk::block(thunk_cookie);
        hosted_reverse_class_projection::block_uncertain(reverse_owner_id);
    } else if hosted_reverse_class_projection::abort_before_provider_entry(reverse_owner_id)
        .is_err()
    {
        hosted_reverse_class_projection::block_uncertain(reverse_owner_id);
    }
    abort_capture(source);
}

/// Operation 1 captures the source before any foreign effect. All fallible owner storage is
/// reserved before entering i8042. Once a thunk or alias publication is uncertain, the exact
/// owner is quarantined; no second CONNECT may reuse its source or target.
unsafe fn submit(
    ch: &crate::spawn_hosts::PumpChannel,
    reply_cap: u64,
    badge: u64,
    address: u64,
    source_irp: u64,
) -> Option<(i32, bool)> {
    trace_connect_live(0, source_irp, address, badge);
    if address == 0 || source_irp == 0
        || hosted_driver_pump_caller_tcb(ch, reply_cap, badge).is_none()
    {
        return Some((HANDLE, false));
    }
    let Some((class_index, class_inst)) = instance_for_pump_channel(ch, reply_cap) else {
        return Some((HANDLE, false));
    };
    let Some(class_domain) = instance_domain_identity(class_inst) else {
        return Some((HANDLE, false));
    };
    if work_for_source(class_inst, source_irp).is_some() {
        return Some((BUSY, false));
    }
    let Ok(Some((target, class_driver))) =
        hosted_upper_filter_projection::entered_lower_registration(class_domain, address)
    else {
        trace_connect_live(1, source_irp, address, 0);
        return Some((INVALID, false));
    };
    let Ok(Some(class_port)) = hosted_add_device_rollback::inflight_created_above_lower(
        class_domain, ch, reply_cap, badge, target.device_id(), class_driver,
    ) else { return Some((INVALID, false)); };
    let source = match hosted_connect_capture::capture(
        ch, reply_cap, source_irp, address, class_port.address(), class_driver,
    ) {
        Ok(source) => source,
        Err(_) => {
            trace_connect_live(2, source_irp, address, 0);
            return Some((INVALID, false));
        }
    };
    super::mark_connect_source_completion_probe(source_irp);
    if source.payload().forward.target != target {
        abort_capture(source);
        return Some((INVALID, false));
    }
    let Some(lower_origin) = hosted_upper_filter_projection::entered_lower_origin_registration(
        class_domain, address,
    ).ok().flatten().filter(|origin| origin.device_id() == target.device_id())
    else {
        abort_capture(source);
        return Some((INVALID, false));
    };
    let Some(port_index) = driver_instances().and_then(|table| {
        table.iter().copied().enumerate().find_map(|(index, candidate)| {
            (candidate.used && instance_domain_identity(candidate) == Some(lower_origin.domain()))
                .then_some(index)
        })
    }) else {
        abort_capture(source);
        return Some((INVALID, false));
    };
    let Some(route) = runtime::channel_route(ch).ok().flatten() else {
        abort_capture(source);
        return Some((HANDLE, false));
    };
    let Ok(dispatch) = runtime::dispatch(route) else {
        abort_capture(source);
        return Some((HANDLE, false));
    };
    let Ok(reply) = runtime::current_reply(route) else {
        abort_capture(source);
        return Some((HANDLE, false));
    };
    let Ok(token) = runtime::next_service_wait_token() else {
        abort_capture(source);
        return Some((nt_status::NtStatus::INSUFFICIENT_RESOURCES.raw(), false));
    };
    let Ok(caller) = crate::provider_registry_caller::resolve(ch) else {
        abort_capture(source);
        return Some((HANDLE, false));
    };
    if rows().try_reserve(1).is_err() {
        abort_capture(source);
        return Some((nt_status::NtStatus::INSUFFICIENT_RESOURCES.raw(), false));
    }
    // The continuation row is held before any port effect, so keeping an unfinished stage can
    // never be refused for capacity once the port driver has been entered (#420).
    let slot = match component_scheduler::service_continuation::reserve_slot() {
        Ok(slot) => slot,
        Err(status) => {
            abort_capture(source);
            return Some((status, false));
        }
    };
    let quarantine = match component_scheduler::service_continuation::SourceQuarantineSlot::reserve(
        ch, reply_cap,
    ) {
        Ok(quarantine) => quarantine,
        Err(status) => {
            abort_capture(source);
            return Some((status, false));
        }
    };
    let owner_id = match hosted_reverse_class_projection::begin(
        class_index, port_index, class_port, source.payload().class_device, lower_origin,
    ) {
        Ok(owner_id) => owner_id,
        Err(status) => {
            abort_capture(source);
            return Some((status.raw(), false));
        }
    };
    let submit = ConnectSubmit {
        source, class_index, class_domain, class_port_address: class_port.address(),
        port_index, lower_origin, route, dispatch, reply, token, caller, source_irp,
        owner_id, configured: None, quarantine: Some(quarantine),
    };
    match submit.advance(nt_hosted_runtime::ConnectSubmitNext::Enter(
        nt_hosted_runtime::ConnectSubmitStage::FIRST))
    {
        SubmitRun::Reply(reply) => Some(reply),
        SubmitRun::Park(parked) => parked.park(),
        SubmitRun::Kept(kept, pending) => match kept.register(
            slot, crate::driver_launch::ServiceStep::ConnectSubmit(pending),
        ) {
            // The class driver stays parked; this reply is intercepted and never sent.
            component_scheduler::service_continuation::ServiceRegistration::Registered =>
                Some((nt_status::NtStatus::PENDING.raw(), false)),
            component_scheduler::service_continuation::ServiceRegistration::WallUnregistered(
                kept, step,
            ) => {
                if let Err((kept, step)) = step.quarantine_wall(kept, Some(ch)) {
                    component_scheduler::service_continuation::retain_unregistered_wall(
                        kept, step, ch, reply_cap,
                    );
                }
                None
            }
            // The class driver is still running here, so a park is made at once.
            component_scheduler::service_continuation::ServiceRegistration::Refused(
                uncertain, step,
            ) => match step.answer(uncertain) {
                Some(component_scheduler::service_continuation::ServiceAnswer::Reply(reply)) =>
                    Some((reply.words[0] as u32 as i32, reply.words[1] != 0)),
                Some(component_scheduler::service_continuation::ServiceAnswer::ParkConnect(parked)) =>
                    parked.park(),
                None => None,
            },
        },
    }
}

/// A CONNECT submit between its pumped stages (#420). It owns the captured source, the
/// reverse-class owner row (staged, then `Entered`) and every identity the tail publishes.
pub(crate) struct ConnectSubmit {
    source: hosted_connect_capture::CapturedConnect,
    class_index: usize,
    class_domain: HostedDomainIdentity,
    class_port_address: u64,
    port_index: usize,
    lower_origin: HostedDevicePointerRegistration,
    route: nt_component_suspension::peer_registry::PeerRoute,
    dispatch: nt_component_suspension::LaneDispatchIdentity,
    reply: u64,
    token: u64,
    caller: nt_process::native_handle::NativeHandleCaller,
    source_irp: u64,
    owner_id: u64,
    configured: Option<hosted_reverse_class_projection::PreparedReverseClassProjection>,
    quarantine: Option<component_scheduler::service_continuation::SourceQuarantineSlot>,
}

/// A kept submit: the stage whose pump is still running in the port driver.
pub(crate) struct PendingConnectSubmit {
    submit: ConnectSubmit,
    stage: Pending,
}

enum Pending {
    Alias(nt_hosted_runtime::ConnectSubmitStage, PdoProjectionFinish),
    Configure(hosted_reverse_class_projection::ConfigureFinish),
}

pub(crate) enum SubmitRun {
    Reply((i32, bool)),
    /// Every stage returned: park the class driver's Call on its retained service.
    Park(ParkedConnect),
    Kept(component_scheduler::service_continuation::KeptPump, PendingConnectSubmit),
}

impl ConnectSubmit {
    unsafe fn advance(mut self, mut next: nt_hosted_runtime::ConnectSubmitNext) -> SubmitRun {
        use nt_hosted_runtime::{ConnectStageEnd, ConnectSubmitNext as Next, ConnectSubmitStage as Stage};
        loop {
            match next {
                Next::Enter(stage) => {
                    let end = match stage {
                        Stage::PortAlias | Stage::ClassAlias => {
                            match hosted_reverse_class_projection::enter_alias(self.owner_id) {
                                Err(status) => Err(status),
                                Ok(PdoProjection::Done(alias)) =>
                                    hosted_reverse_class_projection::finish_alias(
                                        self.owner_id, stage == Stage::PortAlias, alias),
                                Ok(PdoProjection::Kept(kept, finish)) => return SubmitRun::Kept(
                                    kept, PendingConnectSubmit {
                                        submit: self, stage: Pending::Alias(stage, finish),
                                    }),
                            }
                        }
                        Stage::Configure => match hosted_reverse_class_projection::finish_prepare(
                            self.owner_id,
                        ).and_then(|prepared| hosted_reverse_class_projection::dispatch_configure(
                            prepared, crate::initial_system_driver_caller()))
                        {
                            Err(status) => Err(status),
                            Ok(hosted_reverse_class_projection::ConfigurePump::Done(configured)) =>
                                configured.map(|configured| self.configured = Some(configured)),
                            Ok(hosted_reverse_class_projection::ConfigurePump::Kept(kept, finish)) =>
                                return SubmitRun::Kept(kept, PendingConnectSubmit {
                                    submit: self, stage: Pending::Configure(finish),
                                }),
                        },
                    };
                    next = stage.after(ConnectStageEnd::Returned(end.map_err(|status| status.raw())));
                }
                // `after` keeps a stage only for a kept end, which returns above instead.
                Next::Keep(_) => unreachable!("a returned CONNECT stage is never kept"),
                Next::Rollback(status) => {
                    // A component effect may have happened. The reverse owner quarantines its
                    // aliases; the source IRP has not entered the provider and can retire.
                    abort_capture(self.source);
                    return SubmitRun::Reply((status, false));
                }
                Next::Tail => return self.tail(),
            }
        }
    }

    unsafe fn tail(self) -> SubmitRun {
        let Self {
            source, class_index, class_domain, class_port_address, port_index, lower_origin,
            route, dispatch, reply, token, caller, source_irp, owner_id: _, configured,
            quarantine: _quarantine,
        } = self;
        let Some(configured) = configured else {
            abort_capture(source);
            return SubmitRun::Reply((INVALID, false));
        };
        let thunk = match hosted_class_callback_thunk::publish(
            configured.owner_id, port_index, class_index, source.payload().class_device,
            source.payload().class_service, source.payload().forward.control,
        ) {
            Ok(thunk) => thunk,
            Err(status) => {
                // Publication may have reserved executable bytes before a failed component ACK.
                // Keep both alias generations until that effect can be reconciled.
                hosted_reverse_class_projection::block_uncertain(configured.owner_id);
                abort_capture(source);
                return SubmitRun::Reply((status.raw(), false));
            }
        };
        let permit = match hosted_class_callback_thunk::issue_permit(thunk) {
            Ok(permit) => permit,
            Err(status) => {
                abort_published_unentered(source, configured.owner_id, thunk.cookie);
                return SubmitRun::Reply((status.raw(), false));
            }
        };
        let port = match hosted_input_connect_dispatch::PortLocalConnect::prepare(
            source.payload(), configured.owner_id, lower_origin, thunk,
        ) {
            Ok(port) => port,
            Err(status) => {
                abort_published_unentered(source, configured.owner_id, thunk.cookie);
                return SubmitRun::Reply((status.raw(), false));
            }
        };
        let port_storage_instance = hosted_completion_storage_instance(port_index);
        let Some(port_storage_domain) =
            instance(port_storage_instance).and_then(instance_domain_identity)
        else {
            abort_published_unentered(source, configured.owner_id, thunk.cookie);
            return SubmitRun::Reply((nt_status::NtStatus::DEVICE_NOT_CONNECTED.raw(), false));
        };
        let sequence = I8042ConnectHookSequence::new(source.payload().forward);
        let origin = hosted_forward_origin::HostedForwardOrigin::new(route, dispatch, reply, token);
        let work = Box::new(Work {
            class_instance: class_index,
            class_domain,
            class_port_address,
            port_instance: port_index,
            port_domain: lower_origin.domain(),
            port_storage_instance,
            port_storage_domain,
            reverse_owner_id: configured.owner_id,
            source: hosted_connect_work::RetainedConnectWork::new(source, origin),
            port,
            permit,
            sequence,
            caller,
            provider_entered: false,
            block: None,
            quarantine: None,
            source_acknowledged: false,
            port_acknowledged: false,
        });
        SubmitRun::Park(ParkedConnect {
            work, route, token, thunk_cookie: thunk.cookie, owner_id: configured.owner_id,
            source_irp, port_index,
        })
    }
}

impl PendingConnectSubmit {
    pub(crate) fn take_quarantine_slot(
        &mut self,
    ) -> Option<component_scheduler::service_continuation::SourceQuarantineSlot> {
        self.submit.quarantine.take()
    }

    /// The kept stage's pump returned: finish that stage on its true result and continue.
    pub(crate) unsafe fn complete(self, result: crate::spawn_hosts::PumpResult) -> SubmitRun {
        use nt_hosted_runtime::ConnectStageEnd;
        let Self { mut submit, stage } = self;
        let (stage, end) = match stage {
            Pending::Alias(stage, finish) => (stage, hosted_reverse_class_projection::finish_alias(
                submit.owner_id, stage == nt_hosted_runtime::ConnectSubmitStage::PortAlias,
                finish.after(result))),
            Pending::Configure(finish) => (nt_hosted_runtime::ConnectSubmitStage::Configure,
                finish.after(result).map(|configured| submit.configured = Some(configured))),
        };
        submit.advance(stage.after(ConnectStageEnd::Returned(end.map_err(|status| status.raw()))))
    }
}

/// A submit whose stages all returned: the class driver's Call is parked on its retained
/// service only while that lane runs, so a kept submit parks it as its restored receive's
/// first act.
pub(crate) struct ParkedConnect {
    work: Box<Work>,
    route: nt_component_suspension::peer_registry::PeerRoute,
    token: u64,
    thunk_cookie: u64,
    owner_id: u64,
    source_irp: u64,
    port_index: usize,
}

impl ParkedConnect {
    /// Park the class driver's Call: `None` when parked (no reply now), else the reply.
    pub(crate) unsafe fn park(self) -> Option<(i32, bool)> {
        let Self { work, route, token, thunk_cookie, owner_id, source_irp, port_index } = self;
        if rows().try_reserve(1).is_err() || runtime::park_retained_service(route, token).is_err() {
            // No provider effect has occurred; retire the published thunk before its aliases.
            let mut work = work;
            if hosted_class_callback_thunk::retire_after_quiescence(thunk_cookie).is_err() {
                hosted_class_callback_thunk::block(thunk_cookie);
                hosted_reverse_class_projection::block_uncertain(owner_id);
            } else if hosted_reverse_class_projection::abort_before_provider_entry(owner_id)
                .is_err() {
                hosted_reverse_class_projection::block_uncertain(owner_id);
            }
            if !work.source.abort_unentered() {
                core::mem::forget(work);
                crate::provider_bugcheck::report(
                    0xc4, [FSD_SERVICE_CONNECT_FORWARD_LABEL, 10, source_irp, token],
                );
            }
            return Some((nt_status::NtStatus::INSUFFICIENT_RESOURCES.raw(), false));
        }
        rows().push(Some(work));
        trace_connect_live(3, source_irp, token, port_index as u64);
        None
    }
}

unsafe fn arm(
    ch: &crate::spawn_hosts::PumpChannel,
    reply_cap: u64,
    badge: u64,
    source_irp: u64,
    token: u64,
) -> Option<(i32, bool)> {
    trace_connect_live(4, source_irp, token, badge);
    let Some((_, inst)) = instance_for_pump_channel(ch, reply_cap) else {
        return Some((HANDLE, false));
    };
    if hosted_driver_pump_caller_tcb(ch, reply_cap, badge).is_none() {
        return Some((HANDLE, false));
    }
    let Some(index) = work_for_source(inst, source_irp) else {
        return Some((HANDLE, false));
    };
    let work = rows()[index].as_mut().unwrap();
    if crate::provider_registry_caller::resolve(ch) != Ok(work.caller)
        || runtime::channel_route(ch).ok().flatten() != Some(work.source.origin_mut().route)
        || token != work.source.origin_mut().token
        || work.source.completion_command().is_err()
    {
        return Some((HANDLE, false));
    }
    let status = work.source.origin_mut().arm(token).map_or_else(|status| status, |_| 0);
    trace_connect_live(5, source_irp, token, status as u32 as u64);
    if status == 0 && work.block == Some(WorkBlock::ReplyUnconfirmed) {
        // A failed wake can still consume the Reply. This exact source arm reconciles its
        // acknowledgement without a second wake or provider dispatch. It never resumes a
        // row blocked for any other cause: that row keeps its owners for good.
        work.block = None;
    }
    Some((status, false))
}

pub(super) unsafe fn service(
    ch: &crate::spawn_hosts::PumpChannel,
    reply_cap: u64,
    badge: u64,
    operation: u64,
    address: u64,
    irp_or_token: u64,
) -> Option<(i32, bool)> {
    match operation {
        1 => submit(ch, reply_cap, badge, address, irp_or_token),
        3 => arm(ch, reply_cap, badge, address, irp_or_token),
        _ => Some((INVALID, false)),
    }
}

pub(super) unsafe fn redrive() {
    trace_connect_redrive_if_pending(0, false);
    redrive_inner(RedriveMode::General);
    trace_connect_redrive_if_pending(5, false);
}

/// An exclusive AddDevice turn can import an already-entered CONNECT completion while
/// retaining its parent Reply. It must not dispatch a new port provider or queue worker.
pub(super) unsafe fn redrive_entered_completions() {
    redrive_inner(RedriveMode::EnteredCompletion);
}

#[must_use = "run one outer child and deposit its sealed step in the claimed Work row"]
#[derive(Clone, Copy)]
pub(crate) struct PortConnectPumpSelector {
    row_index: usize,
    reverse_owner_id: u64,
    source_irp: u64,
    irp_id: nt_io_manager::IrpId,
    key: nt_io_manager::detached_file_irp::ExternalFileIrpPumpKey,
}

/// Claim one exact source before the outer root loop runs a child. Work rows are boxed and
/// never removed while their source/port ownership remains unsettled.
pub(super) fn claim_suspended_port_connect_pump() -> Option<PortConnectPumpSelector> {
    rows().iter_mut().enumerate().find_map(|(row_index, slot)| {
        let work = slot.as_deref_mut()?;
        if work.blocked() || work.port_acknowledged || !work.provider_entered
            || !work.source.source_pin_owned()
        {
            return None;
        }
        let (irp_id, key) = work.port.claim_suspended_pump_step()?;
        Some(PortConnectPumpSelector {
            row_index,
            reverse_owner_id: work.reverse_owner_id,
            source_irp: work.source.source_irp_address(),
            irp_id,
            key,
        })
    })
}

/// The child receipt was deposited on a previous root turn, but an inner Hook File pump
/// deferred this parent. Select it again without running or admitting another child.
pub(super) fn recorded_suspended_connect_pump() -> Option<PortConnectPumpSelector> {
    rows().iter().enumerate().find_map(|(row_index, slot)| {
        let work = slot.as_deref()?;
        if work.blocked() || work.port_acknowledged || !work.source.source_pin_owned() {
            return None;
        }
        let (irp_id, key) = work.port.recorded_pump_selector()?;
        Some(PortConnectPumpSelector {
            row_index,
            reverse_owner_id: work.reverse_owner_id,
            source_irp: work.source.source_irp_address(),
            irp_id,
            key,
        })
    })
}

/// Root must not enter unrelated providers or admit another ingress while any CONNECT parent
/// still owns a parked physical pump it can drive. A quarantined pump never settles: it
/// fences only its own port lane.
pub(super) fn unsettled_suspended_connect_pump() -> bool {
    rows().iter().flatten().any(|work| work.port.phase().occupancy().owns_root())
}

/// What one parked AddDevice parent meets in the CONNECT table (#382 S4f).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ConnectOccupancy {
    /// No row holds a pump.
    Vacant,
    /// A row holds a pump the root still drives: the parent waits for it to settle.
    Live,
    /// Every pump-holding row is quarantined: none of them ever settles.
    Quarantined(QuarantinedConnect),
}

/// The quarantined row a parked AddDevice parent meets, and how the two were joined.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct QuarantinedConnect {
    pub(crate) row: usize,
    /// The row's source origin is the parent's own Call: route, dispatch and Reply.
    pub(crate) exact: bool,
    pub(crate) cause: &'static [u8],
}

/// The parent's exact physical Call against each pump-holding row. A row the root still
/// drives wins; among quarantined rows, the one whose source origin is the parent's own
/// route, dispatch and Reply wins, else the first.
pub(super) fn connect_occupancy_for(
    parent: Option<component_scheduler::ChildWorkPhysicalIdentity>,
) -> ConnectOccupancy {
    let mut quarantined = None;
    for (row, work) in rows().iter().enumerate() {
        let Some(work) = work else { continue };
        let occupancy = work.port.phase().occupancy();
        if occupancy.owns_root() { return ConnectOccupancy::Live; }
        if !occupancy.occupies_lane() { continue; }
        let Some(witness) = work.quarantine else { return ConnectOccupancy::Live };
        let exact = parent.is_some_and(|parent| parent.route == witness.route
            && parent.dispatch == witness.dispatch && parent.reply_cap == witness.reply);
        trace_connect_add_device_join(row, witness, parent, exact);
        let candidate = QuarantinedConnect { row, exact, cause: witness.cause.name() };
        match quarantined {
            Some(QuarantinedConnect { exact: true, .. }) => {}
            _ if exact || quarantined.is_none() => quarantined = Some(candidate),
            _ => {}
        }
    }
    quarantined.map_or(ConnectOccupancy::Vacant, ConnectOccupancy::Quarantined)
}

/// Both identities, once per (row, parent Reply) pair and bounded: whether a parked AddDevice
/// parent's Call is the quarantined row's source origin (#382 S4f).
fn trace_connect_add_device_join(
    row: usize,
    witness: ConnectRowQuarantine,
    parent: Option<component_scheduler::ChildWorkPhysicalIdentity>,
    exact: bool,
) {
    static COUNT: AtomicU64 = AtomicU64::new(0);
    static LAST: AtomicU64 = AtomicU64::new(u64::MAX);
    let key = (row as u64) << 48 ^ parent.map_or(0, |parent| parent.reply_cap);
    if LAST.swap(key, Ordering::Relaxed) == key || COUNT.fetch_add(1, Ordering::Relaxed) >= 16 {
        return;
    }
    print_str(b"[connect-add-device-join] row=");
    print_u64(row as u64);
    print_str(if exact { b" join=exact" } else { b" join=any" });
    print_str(b" row-route=");
    print_hex64(witness.route.endpoint());
    print_str(b"/");
    print_hex64(witness.route.badge());
    print_str(b" row-dispatch=");
    print_dispatch(witness.dispatch);
    print_str(b" row-reply=");
    print_hex64(witness.reply);
    match parent {
        Some(parent) => {
            print_str(b" parent-route=");
            print_hex64(parent.route.endpoint());
            print_str(b"/");
            print_hex64(parent.route.badge());
            print_str(b" parent-dispatch=");
            print_dispatch(parent.dispatch);
            print_str(b" parent-reply=");
            print_hex64(parent.reply_cap);
        }
        None => print_str(b" parent=none"),
    }
    print_str(b"\n");
}

fn print_dispatch(dispatch: nt_component_suspension::LaneDispatchIdentity) {
    print_u64(u64::from(dispatch.lane().index));
    print_str(b"/");
    print_u64(dispatch.lane().generation);
    print_str(b"/");
    print_u64(dispatch.epoch());
}

/// A quarantined CONNECT pump holds this exact port lane for good: no new entry may use it.
pub(super) fn port_lane_quarantined(instance: usize, domain: HostedDomainIdentity) -> bool {
    rows().iter().flatten().any(|work| {
        work.port.phase().occupancy() == ConnectPumpOccupancy::Quarantined
            && work.port_storage_instance == instance
            && work.port_storage_domain == domain
    })
}

pub(crate) enum PortConnectPumpProgress {
    NoWork,
    Returned,
    Yielded,
    Retained,
    /// The retained pump stopped before its next receive behind another exact
    /// running dispatch. Its Reply and any earlier restores remain owned.
    DeferredRunning(component_scheduler::DeferredRunningLane),
    Blocked,
    /// The row was quarantined for good holding its pump (#382 S3c): progress, since the row
    /// no longer owns the root.
    Quarantined,
    /// The root's own records disagree: the loop stops under the fault's name.
    Fault(ConnectPumpFault),
}

/// A CONNECT pump's root bookkeeping invariant broke (#382 S3c). Nothing can be contained.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ConnectPumpFault {
    /// The row the root selected no longer matches its selector.
    SelectorDrift,
    /// The File row refused to quarantine the CONNECT pump it holds.
    QuarantineRefused,
    /// A pump's child step or return had no row that could hold it.
    Orphaned(ConnectOrphanStage),
}

/// Where a CONNECT pump's child step or return lost its row.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ConnectOrphanStage {
    /// A root-issued child step (`record_suspended_connect_pump_child_step`).
    ChildStep,
    /// A resumed pump's manager return whose File row is gone.
    Return,
}

impl ConnectOrphanStage {
    const fn name(self) -> &'static [u8] {
        match self {
            Self::ChildStep => b"child-step",
            Self::Return => b"return",
        }
    }
}

impl ConnectPumpFault {
    /// The loop's stop reason. Exhaustive, with no default arm.
    pub(crate) const fn reason(self) -> &'static [u8] {
        match self {
            Self::SelectorDrift => b"connect-pump-selector-drift",
            Self::QuarantineRefused => b"connect-pump-quarantine-refused",
            Self::Orphaned(_) => b"connect-pump-orphaned",
        }
    }
}

/// Bounded receipt of a CONNECT pump fault, before the loop stops under its name.
fn trace_connect_pump_fault(selector: PortConnectPumpSelector, fault: ConnectPumpFault) {
    static COUNT: AtomicU64 = AtomicU64::new(0);
    if COUNT.fetch_add(1, Ordering::Relaxed) >= 16 { return; }
    print_str(b"[connect-pump-fault] row=");
    print_u64(selector.row_index as u64);
    print_str(b" owner=");
    print_u64(selector.reverse_owner_id);
    print_str(b" irp=");
    print_hex64(selector.irp_id.raw());
    print_str(b" reason=");
    print_str(fault.reason());
    if let ConnectPumpFault::Orphaned(stage) = fault {
        print_str(b" stage=");
        print_str(stage.name());
    }
    print_str(b"\n");
}

/// A fault found while driving `selector`: its receipt, then the progress that stops the loop.
fn connect_pump_fault(
    selector: PortConnectPumpSelector,
    fault: ConnectPumpFault,
) -> PortConnectPumpProgress {
    trace_connect_pump_fault(selector, fault);
    PortConnectPumpProgress::Fault(fault)
}

/// An orphan found at `stage`: its receipt, then the value kept for good and the stop.
fn connect_pump_orphaned<T>(
    selector: PortConnectPumpSelector,
    stage: ConnectOrphanStage,
    orphan: T,
) -> PortConnectPumpProgress {
    let progress = connect_pump_fault(selector, ConnectPumpFault::Orphaned(stage));
    retain_orphan(orphan);
    progress
}

/// Resume an exact retained pump after its own scheduler yield or a recorded child step. This
/// does not run another child or reissue the original provider entry.
pub(super) unsafe fn redrive_retryable_connect_pump() -> PortConnectPumpProgress {
    static REDRIVE_PASSES: AtomicU64 = AtomicU64::new(0);
    let pass = REDRIVE_PASSES.fetch_add(1, Ordering::Relaxed) + 1;
    if pass <= 32 || pass.is_power_of_two() {
        print_str(b"[connect-restore-pass] n/rows=");
        print_u64(pass); print_str(b"/"); print_u64(rows().len() as u64);
        print_str(b"\n");
    }
    for (row_index, slot) in rows().iter_mut().enumerate() {
        let Some(work) = slot.as_deref_mut() else { continue; };
        if work.blocked() { continue; }
        let Some((irp_id, key)) = work.port.restore_retryable_selector() else { continue; };
        let phase = match work.port.resume_pump_after_child() {
            Ok(phase) => phase,
            Err(fault) => return connect_pump_fault(PortConnectPumpSelector {
                row_index,
                reverse_owner_id: work.reverse_owner_id,
                source_irp: work.source.source_irp_address(),
                irp_id,
                key,
            }, fault),
        };
        let observed = observe_port_dispatch_result(row_index, work, Ok(phase));
        if work.quarantine.is_some() { return PortConnectPumpProgress::Quarantined; }
        if work.blocked() { return PortConnectPumpProgress::Blocked; }
        return match phase {
            hosted_input_connect_dispatch::PortConnectPhase::PumpSuspended(_, _) =>
                PortConnectPumpProgress::Yielded,
            hosted_input_connect_dispatch::PortConnectPhase::PumpRestoreRetry(_, _) =>
                work.port.deferred_running_lane().map_or(
                    PortConnectPumpProgress::Retained,
                    PortConnectPumpProgress::DeferredRunning,
                ),
            hosted_input_connect_dispatch::PortConnectPhase::PumpQuarantined(_) =>
                PortConnectPumpProgress::Quarantined,
            _ if observed => PortConnectPumpProgress::Returned,
            _ => PortConnectPumpProgress::Retained,
        };
    }
    PortConnectPumpProgress::NoWork
}

/// Deposit the one-use child certificate before any operation that may return to root. A
/// missing or changed Work row is the root's broken invariant: the already-run receipt is kept
/// for good and the loop stops by name, never handing it to a different Work in the same slot.
pub(super) unsafe fn record_suspended_connect_pump_child_step(
    selector: PortConnectPumpSelector,
    step: crate::service_sec_image::NestedChildStep,
) -> PortConnectPumpProgress {
    let Some(work) = rows().get_mut(selector.row_index).and_then(Option::as_deref_mut) else {
        return connect_pump_orphaned(selector, ConnectOrphanStage::ChildStep, step);
    };
    if work.reverse_owner_id != selector.reverse_owner_id
        || work.source.source_irp_address() != selector.source_irp
        || work.port.phase() != hosted_input_connect_dispatch::PortConnectPhase::PumpStepClaimed(
            selector.irp_id, selector.key,
        )
    {
        let progress = connect_pump_fault(selector, ConnectPumpFault::SelectorDrift);
        retain_orphan(step);
        return progress;
    }
    work.port.retain_child_step(step);
    PortConnectPumpProgress::Retained
}

/// Resume only after the exact Work row already owns the sealed child receipt. This may be
/// delayed while an inner Hook File child finishes without exposing an unowned CONNECT step.
pub(super) unsafe fn redrive_recorded_connect_pump(
    selector: PortConnectPumpSelector,
) -> PortConnectPumpProgress {
    let Some(work) = rows().get_mut(selector.row_index).and_then(Option::as_deref_mut) else {
        return connect_pump_fault(selector, ConnectPumpFault::SelectorDrift);
    };
    if work.reverse_owner_id != selector.reverse_owner_id
        || work.source.source_irp_address() != selector.source_irp
        || work.port.phase() != hosted_input_connect_dispatch::PortConnectPhase::PumpStepClaimed(
            selector.irp_id, selector.key,
        )
    {
        return connect_pump_fault(selector, ConnectPumpFault::SelectorDrift);
    }
    let phase = match work.port.resume_pump_after_child() {
        Ok(phase) => phase,
        Err(fault) => return connect_pump_fault(selector, fault),
    };
    let observed = observe_port_dispatch_result(selector.row_index, work, Ok(phase));
    if work.quarantine.is_some() { return PortConnectPumpProgress::Quarantined; }
    if work.blocked() { return PortConnectPumpProgress::Blocked; }
    match phase {
        hosted_input_connect_dispatch::PortConnectPhase::PumpSuspended(_, _) =>
            PortConnectPumpProgress::Yielded,
        hosted_input_connect_dispatch::PortConnectPhase::PumpStepClaimed(_, _)
        | hosted_input_connect_dispatch::PortConnectPhase::PumpRestoreRetry(_, _) =>
            work.port.deferred_running_lane().map_or(
                PortConnectPumpProgress::Retained,
                PortConnectPumpProgress::DeferredRunning,
            ),
        hosted_input_connect_dispatch::PortConnectPhase::PumpQuarantined(_) =>
            PortConnectPumpProgress::Quarantined,
        _ if observed => PortConnectPumpProgress::Returned,
        _ => PortConnectPumpProgress::Retained,
    }
}

unsafe fn observe_port_dispatch_result(
    row_index: usize,
    work: &mut Work,
    phase: Result<hosted_input_connect_dispatch::PortConnectPhase, nt_status::NtStatus>,
) -> bool {
    // A row still holding its pump has not returned: its source Reply stays unissued.
    match phase {
        Ok(hosted_input_connect_dispatch::PortConnectPhase::PumpQuarantined(cause)) => {
            note_connect_row_quarantined(row_index, work, cause);
            return false;
        }
        Ok(phase) if phase.occupancy().occupies_lane() => return false,
        Ok(_) | Err(_) => {}
    }
    let (phase_kind, phase_detail) = match phase {
        Ok(hosted_input_connect_dispatch::PortConnectPhase::AwaitingCompletion(irp)) => (1, irp.0),
        Ok(hosted_input_connect_dispatch::PortConnectPhase::Terminal(status)) => (2, status.raw() as u32 as u64),
        Ok(hosted_input_connect_dispatch::PortConnectPhase::Rejected(status)) => (3, status.raw() as u32 as u64),
        Err(status) => (4, status.raw() as u32 as u64),
        _ => (0, 0),
    };
    trace_connect_live(8, work.source.source_irp_address(), phase_kind, phase_detail);
    match phase {
        Ok(hosted_input_connect_dispatch::PortConnectPhase::AwaitingCompletion(_)) => {
            let observed = work.source.observe_dispatch(ConnectDispatchReturn::Pending);
            trace_connect_live(9, work.source.source_irp_address(),
                u64::from(observed.is_ok()), u64::from(work.source.origin_mut().armed()));
        }
        Ok(hosted_input_connect_dispatch::PortConnectPhase::Terminal(status)) => {
            if matches!(work.sequence.phase(), HookForwardPhase::Terminal(_, _)) {
                if let Some(forward) = work.source.forward_mut() {
                    if work.sequence.observe_connect_terminal(io_manager_mut(), forward, status).is_ok() {
                        work.source.set_terminal_after_hook(status);
                    }
                }
            } else if matches!(work.sequence.phase(), HookForwardPhase::AwaitingHook)
                && status != nt_status::NtStatus::SUCCESS
            {
                let _ = work.source.observe_dispatch(ConnectDispatchReturn::Terminal(status));
            }
        }
        Ok(hosted_input_connect_dispatch::PortConnectPhase::Rejected(status)) | Err(status) => {
            let _ = work.source.observe_dispatch(ConnectDispatchReturn::Terminal(status));
        }
        _ => {}
    }
    let replied = work.source.origin_mut().reply_dispatch(
        HostedForwardDispatchReply::Pending, false);
    trace_connect_live(10, work.source.source_irp_address(),
        u64::from(replied), u64::from(work.blocked()));
    if !replied {
        block_work(work, WorkBlock::ReplyUnconfirmed);
    }
    true
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum RedriveMode {
    General,
    NestedReady,
    EnteredCompletion,
}

unsafe fn redrive_inner(mode: RedriveMode) -> bool {
    let mut advanced = false;
    let count = rows().len();
    for index in 0..count {
        // A parked i8042 dispatch can synchronously reenter the executive for HOOK. The boxed
        // row stays at one address even if a nested CONNECT grows the slot vector. Do not keep
        // a borrow of the vector or the whole row across the foreign call.
        let work_ptr = match rows().get_mut(index).and_then(Option::as_deref_mut) {
            Some(work) => work as *mut Work,
            None => continue,
        };
        if (*work_ptr).port_acknowledged || (*work_ptr).blocked()
            || (mode == RedriveMode::NestedReady && !(*work_ptr).nested_ready())
            || (mode == RedriveMode::EnteredCompletion
                && (!(*work_ptr).provider_entered
                    || !(*work_ptr).source.origin_mut().armed()
                    || !matches!((*work_ptr).port.phase(),
                        hosted_input_connect_dispatch::PortConnectPhase::AwaitingCompletion(_)
                        | hosted_input_connect_dispatch::PortConnectPhase::Terminal(_)))) {
            continue;
        }
        static REDRIVE_TRACE_COUNT: AtomicU64 = AtomicU64::new(0);
        if REDRIVE_TRACE_COUNT.fetch_add(1, Ordering::Relaxed) < 8 {
            trace_connect_live(
                6,
                (*work_ptr).source.source_irp_address(),
                u64::from((*work_ptr).provider_entered)
                    | (u64::from((*work_ptr).source.origin_mut().armed()) << 1)
                    | (u64::from((*work_ptr).source_acknowledged) << 2),
                (*work_ptr).reverse_owner_id,
            );
        }
        if (*work_ptr).provider_entered
            && (*work_ptr).source.origin_mut().armed()
            && matches!((*work_ptr).port.phase(),
                hosted_input_connect_dispatch::PortConnectPhase::AwaitingCompletion(_))
        {
            let pending_irp = match (*work_ptr).port.phase() {
                hosted_input_connect_dispatch::PortConnectPhase::AwaitingCompletion(irp) => irp,
                _ => unreachable!(),
            };
            if mode != RedriveMode::EnteredCompletion
                && io_manager_mut().completed_irp(pending_irp).is_none()
            {
                let queue_progress = drain_hosted_connect_io_work_item(
                    (*work_ptr).port_instance,
                    (*work_ptr).port_domain,
                    (*work_ptr).port_storage_instance,
                    (*work_ptr).port_storage_domain,
                    (*work_ptr).source.payload().forward.target.device_id(),
                    pending_irp,
                );
                trace_connect_live(11, (*work_ptr).source.source_irp_address(),
                    u64::from(matches!(queue_progress, Ok(HostedWorkQueueDrainProgress::Suspended))),
                    u64::from(queue_progress.is_err()));
                if matches!(queue_progress, Ok(HostedWorkQueueDrainProgress::Drained(count)) if count != 0) {
                    advanced = true;
                }
                if matches!(queue_progress, Ok(HostedWorkQueueDrainProgress::Suspended)) {
                    return advanced;
                }
            }
        }
        if !(*work_ptr).provider_entered {
            let work = &mut *work_ptr;
            let Ok(command) = work.source.completion_command() else {
                trace_connect_gate(11, work.source.source_irp_address(), 0);
                continue;
            };
            if !matches!(work.source.origin_mut().prepare_lane(command),
                hosted_source_completion_lane::SourceCompletionPreparation::Ready) {
                trace_connect_gate(12, work.source.source_irp_address(), 0);
                continue;
            }
            let Ok(projection) = hosted_connect_work::ProviderConnectProjection::admitted(
                work.reverse_owner_id, work.port_thunk(), &work.permit,
            ) else {
                trace_connect_gate(13, work.source.source_irp_address(), work.reverse_owner_id);
                continue;
            };
            if work.source.validate_source().is_err() {
                block_work(work, WorkBlock::SourceInvalid);
                hosted_class_callback_thunk::block(work.port_thunk().cookie);
                hosted_reverse_class_projection::block_uncertain(work.reverse_owner_id);
                continue;
            }
            // A synchronous CONNECT can need its mutable input copy before dispatch returns.
            // Admit the exact port completion worker before entering that native request.
            if instance(work.port_storage_instance).is_none_or(|inst| {
                instance_domain_identity(inst) != Some(work.port_storage_domain)
            }) || hosted_class_irp_lane::prepare_available(work.port_storage_instance).is_err()
                || hosted_class_irp_lane::select_new(work.port_storage_instance).is_none()
            {
                trace_connect_gate(14, work.source.source_irp_address(), work.port_storage_instance as u64);
                continue;
            }
            if work.source.enter(projection).is_err() {
                block_work(work, WorkBlock::EntryRefused);
                hosted_class_callback_thunk::block(work.port_thunk().cookie);
                hosted_reverse_class_projection::block_uncertain(work.reverse_owner_id);
                continue;
            }
            if hosted_reverse_class_projection::begin_provider_entry(work.reverse_owner_id)
                .is_err() {
                block_work(work, WorkBlock::ProviderEntryRefused);
                hosted_class_callback_thunk::block(work.port_thunk().cookie);
                hosted_reverse_class_projection::block_uncertain(work.reverse_owner_id);
                continue;
            }
            work.provider_entered = true;
            advanced = true;
            trace_connect_live(7, work.source.source_irp_address(), work.reverse_owner_id, 0);
            trace_connect_redrive(1, mode == RedriveMode::NestedReady,
                work.source.source_irp_address());
            let phase = {
                let port = &mut (*work_ptr).port;
                let permit = &(*work_ptr).permit;
                let caller = (*work_ptr).caller;
                port.dispatch(permit, caller)
            };
            trace_connect_redrive(2, mode == RedriveMode::NestedReady,
                (*work_ptr).source.source_irp_address());
            let work = &mut *work_ptr;
            let _ = observe_port_dispatch_result(index, work, phase);
            if work.blocked() { return false; }
            trace_connect_redrive(3, mode == RedriveMode::NestedReady,
                work.source.source_irp_address());
            trace_connect_redrive(4, mode == RedriveMode::NestedReady,
                work.source.source_irp_address());
            continue;
        }
        let work = &mut *work_ptr;
        if !work.source.origin_mut().armed() {
            continue;
        }
        if work.source.terminal_status().is_none() {
            let phase_before = work.port.phase();
            let Ok(Some(status)) = work.port.poll_terminal() else { continue; };
            advanced |= work.port.phase() != phase_before;
            trace_connect_live(9, work.source.source_irp_address(), status.raw() as u32 as u64,
                u64::from(matches!(work.sequence.phase(), HookForwardPhase::Terminal(_, _))));
            if !matches!(work.sequence.phase(), HookForwardPhase::Terminal(_, _)) {
                continue;
            }
            let Some(forward) = work.source.forward_mut() else { continue; };
            if work.sequence.observe_connect_terminal(io_manager_mut(), forward, status).is_err() {
                continue;
            }
            work.source.set_terminal_after_hook(status);
            advanced = true;
        }
        if !work.source_acknowledged {
            let source_before = work.source.terminal_progress();
            work.source_acknowledged = work.source.complete_terminal();
            if work.source.origin().preparation_uncertain() {
                block_work(work, WorkBlock::PreparationUncertain);
                return false;
            }
            advanced |= work.source.terminal_progress() != source_before;
            trace_connect_live(10, work.source.source_irp_address(), u64::from(work.source_acknowledged), 0);
        }
        if work.source_acknowledged {
            // A nested ACK can finish while this caller is parked in the provider ACK.
            // Preserve the completed ownership transition across the older retry.
            work.port_acknowledged |= match work.port.phase() {
                hosted_input_connect_dispatch::PortConnectPhase::Prepared
                | hosted_input_connect_dispatch::PortConnectPhase::Rejected(_) => true,
                _ => work.port.acknowledge_after_source_completion(&work.source).is_ok(),
            };
            advanced |= work.port_acknowledged;
            // Published aliases and the callback thunk remain installed for subsequent input.
        }
    }
    trace_connect_redrive_if_pending(6, mode == RedriveMode::NestedReady);
    advanced
}

pub(super) fn nested_work_ready() -> bool {
    rows().iter().flatten().any(|work| work.nested_ready())
}

/// Read-only witness that the CONNECT source Reply has been issued as Pending.
pub(super) fn pending_reply_published() -> bool {
    rows().iter().flatten().any(|work| work.source.origin().pending())
}

/// Read-only phase of the first live CONNECT row for the AddDevice root probe.
pub(super) fn root_probe_phase() -> u64 {
    rows().iter().flatten().find(|work| work.provider_entered)
        .map_or(0, |work| match work.port.phase() {
            hosted_input_connect_dispatch::PortConnectPhase::Prepared => 1,
            hosted_input_connect_dispatch::PortConnectPhase::Entered => 2,
            hosted_input_connect_dispatch::PortConnectPhase::Rejected(_) => 3,
            hosted_input_connect_dispatch::PortConnectPhase::PumpSuspended(_, _) => 4,
            hosted_input_connect_dispatch::PortConnectPhase::PumpStepClaimed(_, _) => 5,
            hosted_input_connect_dispatch::PortConnectPhase::PumpRestoreRetry(_, _) => 6,
            hosted_input_connect_dispatch::PortConnectPhase::PumpQuarantined(_) => 7,
            hosted_input_connect_dispatch::PortConnectPhase::AwaitingCompletion(_) => 8,
            hosted_input_connect_dispatch::PortConnectPhase::Terminal(_) => 9,
            hosted_input_connect_dispatch::PortConnectPhase::Acknowledged => 10,
        })
}

/// Pending Reply, source arm, and exact provider entry for the retained CONNECT row.
pub(super) fn root_probe_origin_bits() -> u64 {
    rows().iter().flatten().find(|work| work.provider_entered).map_or(0, |work| {
        u64::from(work.source.origin().pending())
            | (u64::from(work.source.origin().armed()) << 1)
            | (u64::from(work.source_acknowledged) << 2)
    })
}

pub(super) unsafe fn redrive_nested_ready() -> bool {
    trace_connect_redrive_if_pending(0, true);
    let advanced = redrive_inner(RedriveMode::NestedReady);
    trace_connect_redrive_if_pending(5, true);
    advanced
}

impl Work {
    const fn blocked(&self) -> bool {
        self.block.is_some()
    }

    fn entered_nested_step_ready(&self) -> bool {
        if !self.source.origin().armed() { return false; }
        if self.source.terminal_status().is_some() {
            return unsafe { self.source.terminal_step_ready() }
                || (self.source_acknowledged && !self.port_acknowledged);
        }
        match self.port.phase() {
            hosted_input_connect_dispatch::PortConnectPhase::AwaitingCompletion(irp) => {
                unsafe {
                    if io_manager_mut().completed_irp(irp).is_some() {
                        return true;
                    }
                    if hosted_work_queue_owner::unsettled_queued_callback()
                        || hosted_work_queue_owner::pending(self.port_storage_instance)
                    { return false; }
                    hosted_connect_io_work_candidate(
                                self.port_instance, self.port_domain,
                                self.port_storage_instance, self.port_storage_domain,
                                self.source.payload().forward.target.device_id(), irp,
                            ).ok().flatten().is_some()
                }
            }
            hosted_input_connect_dispatch::PortConnectPhase::Terminal(_) =>
                matches!(self.sequence.phase(), HookForwardPhase::Terminal(_, _)),
            _ => false,
        }
    }

    fn nested_ready(&self) -> bool {
        // A parked provider parent cannot be its own child. Its source Reply is still held,
        // and redriving this Work before native receive resumes makes no progress.
        if self.port.phase().occupancy().occupies_lane() {
            return false;
        }
        let active = !self.blocked() && !self.port_acknowledged;
        let source_admissible = active && !self.provider_entered
            && unsafe { self.source.nested_preparation_ready() };
        nt_io_manager::source_completion_preparation::nested_connect_ready(
            active, self.provider_entered, source_admissible,
            self.provider_entered && self.entered_nested_step_ready(),
        )
    }

    fn port_thunk(&self) -> hosted_class_callback_thunk::PublishedClassServiceThunk {
        self.port.thunk()
    }
}
