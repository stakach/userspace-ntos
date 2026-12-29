//! Kernel-mode ZwLoadDriver/ZwUnloadDriver from a hosted driver into the live CM and loader.

use super::*;
use crate::spawn_hosts::shared_ingress::owner::runtime;

const STATUS_INVALID_HANDLE_LOCAL: i32 = 0xC000_0008u32 as i32;
const STATUS_OBJECT_NAME_NOT_FOUND_LOCAL: i32 = 0xC000_0034u32 as i32;
const STATUS_INSUFFICIENT_RESOURCES_LOCAL: i32 = 0xC000_009Au32 as i32;
const STATUS_IMAGE_ALREADY_LOADED_LOCAL: i32 = 0xC000_010Eu32 as i32;

/// A Zw call is from KernelMode, so no user token privilege check applies. The executive must
/// still authenticate the physical hosted sender before it reads either caller pointer.
pub(super) extern "win64" fn s_zw_load_driver(service_name: u64) -> i32 {
    if let Some(status) = unsafe { hosted_framework_library::load(service_name) } {
        return status;
    }
    loop {
        let status = zw_load_driver(service_name);
        if status as u32 != hosted_driver_image_fetch::STATUS_RETRY {
            return status;
        }
        // The image is being read from its volume. Nothing of the load has begun.
        let interval = -IMAGE_POLL_100NS;
        s_ke_delay_execution_thread(0, 0, &interval as *const i64 as u64);
    }
}

const IMAGE_POLL_100NS: i64 = 100_000;

fn zw_load_driver(service_name: u64) -> i32 {
    let (label, status, _, _, _) = unsafe {
        call_on4(
            (FSD_SERVICE_ZW_LOAD_DRIVER_LABEL << 12) | 1,
            service_name,
            0,
            0,
            0,
        )
    };
    if label != 0 {
        unsafe {
            crate::provider_bugcheck::report(
                0xC4,
                [
                    FSD_SERVICE_ZW_LOAD_DRIVER_LABEL,
                    service_name,
                    label,
                    status,
                ],
            );
        }
    }
    status as u32 as i32
}

pub(super) extern "win64" fn s_zw_unload_driver(service_name: u64) -> i32 {
    if let Some(status) = unsafe { hosted_framework_library::unload(service_name) } {
        return status;
    }
    let (label, status, _, _, _) = unsafe {
        call_on4(
            (FSD_SERVICE_ZW_UNLOAD_DRIVER_LABEL << 12) | 1,
            service_name,
            0,
            0,
            0,
        )
    };
    if label != 0 {
        unsafe {
            crate::provider_bugcheck::report(0xC4, [FSD_SERVICE_ZW_UNLOAD_DRIVER_LABEL, label, status, 0]);
        }
    }
    status as u32 as i32
}

static mut ACTIVE_DRIVER_TRANSITIONS: Vec<alloc::string::String> = Vec::new();

struct DriverTransitionReservation {
    path: alloc::string::String,
}

fn source_reply_unchanged(
    channel: &crate::spawn_hosts::PumpChannel,
    instance_index: usize,
    route: nt_component_suspension::peer_registry::PeerRoute,
    dispatch: nt_component_suspension::LaneDispatchIdentity,
    reply_cap: u64,
) -> bool {
    unsafe {
        runtime::dispatch(route).ok() == Some(dispatch)
            && runtime::current_reply(route).ok() == Some(reply_cap)
            && instance_for_pump_channel(channel, reply_cap)
                .is_some_and(|(index, _)| index == instance_index)
    }
}

struct CapturedDriverCall {
    instance_index: usize,
    route: nt_component_suspension::peer_registry::PeerRoute,
    dispatch: nt_component_suspension::LaneDispatchIdentity,
    path: alloc::string::String,
}

/// Authenticate the exact physical caller before dereferencing its UNICODE_STRING or buffer.
unsafe fn capture_driver_call(
    channel: &crate::spawn_hosts::PumpChannel,
    service_name: u64,
    badge: u64,
    reply_cap: u64,
) -> Result<CapturedDriverCall, i32> {
    let (instance_index, inst) = instance_for_pump_channel(channel, reply_cap)
        .ok_or(STATUS_INVALID_HANDLE_LOCAL)?;
    let caller = hosted_driver_caller(instance_index, inst, badge)
        .ok_or(STATUS_INVALID_HANDLE_LOCAL)?;
    if caller.route.endpoint() != channel.fault_ep
        || caller.runtime.map_or(inst.tcb, |worker| worker.tcb) != channel.tcb
    {
        return Err(STATUS_INVALID_HANDLE_LOCAL);
    }
    let route = caller.route;
    let dispatch = runtime::dispatch(route).map_err(|_| STATUS_INVALID_HANDLE_LOCAL)?;
    if runtime::current_reply(route).ok() != Some(reply_cap) {
        return Err(STATUS_INVALID_HANDLE_LOCAL);
    }
    let path = nt_config_client::capture_driver_service_name(service_name, |va, output| {
        let Some(exec_va) =
            hosted_driver_component_object_exec_va(instance_index, inst, va, output.len() as u64)
        else {
            return false;
        };
        unsafe {
            core::ptr::copy_nonoverlapping(exec_va as *const u8, output.as_mut_ptr(), output.len());
        }
        true
    })?;
    if !source_reply_unchanged(channel, instance_index, route, dispatch, reply_cap) {
        panic!("Zw driver control source Reply or dispatch changed during name capture");
    }
    Ok(CapturedDriverCall { instance_index, route, dispatch, path })
}

impl DriverTransitionReservation {
    unsafe fn acquire(path: &str) -> Result<Self, i32> {
        let active = &mut *core::ptr::addr_of_mut!(ACTIVE_DRIVER_TRANSITIONS);
        if active
            .iter()
            .any(|existing| existing.eq_ignore_ascii_case(path))
        {
            return Err(nt_status::NtStatus::DEVICE_BUSY.raw());
        }
        let mut owned = alloc::string::String::new();
        owned
            .try_reserve_exact(path.len())
            .map_err(|_| STATUS_INSUFFICIENT_RESOURCES_LOCAL)?;
        owned.push_str(path);
        let mut guard_path = alloc::string::String::new();
        guard_path
            .try_reserve_exact(path.len())
            .map_err(|_| STATUS_INSUFFICIENT_RESOURCES_LOCAL)?;
        guard_path.push_str(path);
        active
            .try_reserve(1)
            .map_err(|_| STATUS_INSUFFICIENT_RESOURCES_LOCAL)?;
        active.push(owned);
        Ok(Self { path: guard_path })
    }
}

impl Drop for DriverTransitionReservation {
    fn drop(&mut self) {
        unsafe {
            let active = &mut *core::ptr::addr_of_mut!(ACTIVE_DRIVER_TRANSITIONS);
            let index = active
                .iter()
                .position(|existing| existing.eq_ignore_ascii_case(&self.path))
                .expect("hosted driver transition reservation disappeared");
            active.swap_remove(index);
        }
    }
}

pub(super) unsafe fn service(
    channel: &crate::spawn_hosts::PumpChannel,
    service_name: u64,
    badge: u64,
    reply_cap: u64,
) -> Option<i32> {
    let _durable = crate::allocator::enter_durable();
    let call = match capture_driver_call(channel, service_name, badge, reply_cap) {
        Ok(call) => call,
        Err(status) => return Some(status),
    };
    let selected = crate::live_config_driver_service_launch_spec_from_registry_path(
        &call.path,
        nt_config_manager::SERVICE_DEMAND_START,
    );
    if !source_reply_unchanged(channel, call.instance_index, call.route, call.dispatch, reply_cap) {
        panic!("ZwLoadDriver source Reply or dispatch changed during CM lookup");
    }
    let spec = match selected {
        Ok(spec) => spec,
        Err(status) => return Some(status),
    };
    if driver_id_by_name(&spec.driver_object_path).is_some() {
        return Some(STATUS_IMAGE_ALREADY_LOADED_LOCAL);
    }
    if let Err(status) = hosted_driver_image_fetch::admit_driver(&spec.image_path) {
        return Some(status as i32);
    }
    let _reservation = match DriverTransitionReservation::acquire(&spec.driver_object_path) {
        Ok(reservation) => reservation,
        Err(status) => return Some(status),
    };
    let Some(fs) = crate::exec_fs() else {
        return Some(STATUS_OBJECT_NAME_NOT_FOUND_LOCAL);
    };
    // Hold the continuation row before DriverEntry can be entered (#420).
    let slot = match crate::driver_launch::reserve_service_slot() {
        Ok(slot) => slot,
        Err(status) => return Some(status),
    };
    let quarantine = match crate::driver_launch::component_scheduler::service_continuation::SourceQuarantineSlot::reserve(
        channel, reply_cap,
    ) {
        Ok(slot) => slot,
        Err(status) => return Some(status),
    };
    // A later reinitialization stage can stop after the initial service row is registered.
    // Reserve its no-reply owner before DriverEntry too, so that transition cannot allocate.
    let continuation_quarantine = match crate::driver_launch::component_scheduler::service_continuation::SourceQuarantineSlot::reserve(
        channel, reply_cap,
    ) {
        Ok(slot) => slot,
        Err(status) => return Some(status),
    };
    let source = SourceCall {
        channel: *channel, instance_index: call.instance_index, route: call.route,
        dispatch: call.dispatch, reply_cap,
    };
    let system_caller = crate::initial_system_driver_caller();
    let outcome = begin_load_driver(
        &fs,
        &spec.image_path,
        spec.class,
        &spec.service_name,
        &spec.driver_object_path,
        system_caller,
    );
    // The load copied what it needs before it entered the driver.
    hosted_driver_image_fetch::discard(&spec.image_path);
    let pending = match outcome {
        DriverLoad::Done(result) => {
            let owner = RetainedZwLoad {
                outcome: DriverLoad::Done(result), source,
                driver_object_path: spec.driver_object_path, _reservation,
            };
            return match owner.try_finish() {
                Ok(status) => Some(status),
                Err(owner) => {
                    quarantine.publish(channel,
                        crate::driver_launch::component_scheduler::service_continuation::SourceQuarantineOwner::ZwLoad(owner));
                    None
                }
            };
        }
        DriverLoad::Kept(pending) => pending,
        DriverLoad::TerminalWithParent(terminal) => {
            let (result, parent) = terminal.into_parts();
            let step = crate::driver_launch::ServiceStep::ZwLoadTerminal(PendingZwLoadTerminal {
                result, source: PendingZwLoadSource {
                    source, driver_object_path: spec.driver_object_path, _reservation,
                    quarantine: Some(continuation_quarantine),
                },
            });
            return match crate::driver_launch::component_scheduler::service_continuation::register_parked_tail(
                slot, parent, step,
            ) {
                Ok(()) => Some(nt_status::NtStatus::PENDING.raw()),
                Err((parent, step)) => {
                    quarantine.publish(channel,
                        crate::driver_launch::component_scheduler::service_continuation::SourceQuarantineOwner::ParkedTail(parent, step));
                    None
                }
            };
        }
        pending @ (DriverLoad::Pending(_) | DriverLoad::RootTurn(_)) => {
            quarantine.publish(channel,
                crate::driver_launch::component_scheduler::service_continuation::SourceQuarantineOwner::ZwLoad(
                    RetainedZwLoad { outcome: pending, source,
                        driver_object_path: spec.driver_object_path, _reservation }));
            return None;
        }
    };
    // DriverEntry (or a reinitialization callback) is still running: this lane stays parked,
    // and the load's own finish replies with its true status. The reservation stays held.
    let step = PendingZwLoad {
        rest: pending.rest, source, driver_object_path: spec.driver_object_path,
        _reservation, quarantine: Some(continuation_quarantine),
    };
    match pending.kept.register(slot, crate::driver_launch::ServiceStep::ZwLoadDriver(step)) {
        // The reply this returns is intercepted and never sent.
        crate::driver_launch::component_scheduler::service_continuation::ServiceRegistration::Registered =>
            Some(nt_status::NtStatus::PENDING.raw()),
        crate::driver_launch::component_scheduler::service_continuation::ServiceRegistration::Refused(uncertain, step) => {
            quarantine.publish(channel,
                crate::driver_launch::component_scheduler::service_continuation::SourceQuarantineOwner::RefusedStep(step, uncertain));
            None
        }
        crate::driver_launch::component_scheduler::service_continuation::ServiceRegistration::WallUnregistered(kept, step) => {
            quarantine.publish(channel,
                crate::driver_launch::component_scheduler::service_continuation::SourceQuarantineOwner::Kept(kept, step));
            None
        }
    }
}

/// The calling lane's exact parked dispatch, checked again before the load's status is
/// published. A nested DriverEntry may run another provider pump.
#[derive(Clone, Copy)]
struct SourceCall {
    channel: crate::spawn_hosts::PumpChannel,
    instance_index: usize,
    route: nt_component_suspension::peer_registry::PeerRoute,
    dispatch: nt_component_suspension::LaneDispatchIdentity,
    reply_cap: u64,
}

/// An entered root-turn load from Zw that could not be attached to the source lane.
/// Its source Reply and transition reservation stay owned by a pre-entry quarantine slot.
pub(crate) struct RetainedZwLoad {
    outcome: DriverLoad,
    source: SourceCall,
    driver_object_path: alloc::string::String,
    _reservation: DriverTransitionReservation,
}

/// The analogous retained unload, including its exact source and transition reservation.
pub(crate) struct RetainedZwUnload {
    outcome: DriverUnload,
    source: SourceCall,
    _reservation: DriverTransitionReservation,
}

impl RetainedZwLoad {
    /// Release a terminal result only while its original source and published driver are
    /// still exact. A failed proof returns every owner to the caller's pre-entry fence.
    unsafe fn try_finish(self) -> Result<i32, Self> {
        let source = self.source;
        let source_current = source_reply_unchanged(&source.channel, source.instance_index,
            source.route, source.dispatch, source.reply_cap);
        let publication_exact = match &self.outcome {
            DriverLoad::Done(Ok(loaded)) =>
                driver_id_by_name(&self.driver_object_path) == Some(loaded.driver_id),
            DriverLoad::Done(Err(_)) => true,
            _ => false,
        };
        let owner = nt_component_suspension::gate_terminal_reply(
            self, source_current, publication_exact,
        )?;
        match owner {
            Self { outcome: DriverLoad::Done(Ok(_)), .. } => Ok(0),
            Self { outcome: DriverLoad::Done(Err(status)), .. } => Ok(status.raw()),
            owner => Err(owner),
        }
    }
}

/// The rest of a `ZwLoadDriver` whose DriverEntry or reinitialization had not finished (#420).
pub(crate) struct PendingZwLoad {
    rest: PendingLoadRest,
    source: SourceCall,
    driver_object_path: alloc::string::String,
    _reservation: DriverTransitionReservation,
    quarantine: Option<crate::driver_launch::component_scheduler::service_continuation::SourceQuarantineSlot>,
}

/// A true load result with a still-parked source. The registered no-pump tail owns it
/// until the source envelope is intercepted and its parent can be restored.
pub(crate) struct PendingZwLoadTerminal {
    result: Result<DriverComponent, nt_status::NtStatus>,
    source: PendingZwLoadSource,
}

pub(crate) struct PendingZwLoadSource {
    source: SourceCall,
    driver_object_path: alloc::string::String,
    _reservation: DriverTransitionReservation,
    quarantine: Option<crate::driver_launch::component_scheduler::service_continuation::SourceQuarantineSlot>,
}

impl PendingZwLoadSource {
    /// Keep a second parked parent and the load's true result with the original source Reply.
    /// The enclosing service row also fences its own intercepted envelope.
    pub(crate) unsafe fn quarantine_terminal(
        mut self, terminal: PendingDriverLoadTerminal,
    ) -> Result<(), (PendingDriverLoadTerminal, Self)> {
        let Some(slot) = self.quarantine.take() else { return Err((terminal, self)) };
        slot.publish_captured(
            crate::driver_launch::component_scheduler::service_continuation::SourceQuarantineOwner::ZwLoad(
                RetainedZwLoad {
                    outcome: DriverLoad::TerminalWithParent(terminal),
                    source: self.source, driver_object_path: self.driver_object_path,
                    _reservation: self._reservation,
                }));
        Ok(())
    }
}

impl PendingZwLoadTerminal {
    pub(crate) unsafe fn finish(self) -> Result<i32, Self> {
        let source = self.source.source;
        let source_current = source_reply_unchanged(&source.channel, source.instance_index,
            source.route, source.dispatch, source.reply_cap);
        let publication_exact = match &self.result {
            Ok(loaded) => driver_id_by_name(&self.source.driver_object_path)
                == Some(loaded.driver_id),
            Err(_) => true,
        };
        let terminal = nt_component_suspension::gate_terminal_reply(
            self, source_current, publication_exact,
        )?;
        Ok(match terminal.result { Ok(_) => 0, Err(status) => status.raw() })
    }
}

/// A load step's next act after its kept pump returned.
pub(crate) enum ZwLoadRun {
    Reply(i32),
    /// The exact source or publication changed after DriverEntry. The pre-entry slot now
    /// owns the completed load and original Reply; the service row keeps its envelope.
    Quarantined,
    /// Another pump of the same load stopped unfinished; it continues the same parked lane.
    Kept(crate::driver_launch::component_scheduler::service_continuation::KeptPump, PendingZwLoad),
    /// A nested parent still owns this true result. The enclosing service row must fence
    /// its original Reply while this second parent remains parked.
    Terminal(PendingDriverLoadTerminal, PendingZwLoadSource),
}

impl PendingZwLoad {
    /// A continuing row already owns the source Reply. Fence a refused next pump in the
    /// pre-entry slot instead of recursively running this same semantic step on uncertainty.
    pub(crate) unsafe fn quarantine_refused(
        mut self, uncertain: crate::spawn_hosts::PumpResult,
    ) -> Result<(), (crate::spawn_hosts::PumpResult, crate::driver_launch::ServiceStep)> {
        let Some(slot) = self.quarantine.take() else {
            return Err((uncertain, crate::driver_launch::ServiceStep::ZwLoadDriver(self)));
        };
        slot.publish_captured(
            crate::driver_launch::component_scheduler::service_continuation::SourceQuarantineOwner::RefusedStep(
                crate::driver_launch::ServiceStep::ZwLoadDriver(self), uncertain));
        Ok(())
    }

    pub(crate) unsafe fn quarantine_wall(
        mut self,
        kept: crate::driver_launch::component_scheduler::service_continuation::KeptPump,
    ) -> Result<(), (crate::driver_launch::component_scheduler::service_continuation::KeptPump,
                    crate::driver_launch::ServiceStep)> {
        let Some(slot) = self.quarantine.take() else {
            return Err((kept, crate::driver_launch::ServiceStep::ZwLoadDriver(self)));
        };
        slot.publish_captured(
            crate::driver_launch::component_scheduler::service_continuation::SourceQuarantineOwner::Kept(
                kept, crate::driver_launch::ServiceStep::ZwLoadDriver(self)));
        Ok(())
    }

    pub(crate) unsafe fn complete(self, pr: crate::spawn_hosts::PumpResult) -> ZwLoadRun {
        let _durable = crate::allocator::enter_durable();
        let Self { rest, source, driver_object_path, _reservation, quarantine } = self;
        match rest.finish(pr) {
            DriverLoad::Done(outcome) => {
                let owner = RetainedZwLoad {
                    outcome: DriverLoad::Done(outcome), source, driver_object_path, _reservation,
                };
                match owner.try_finish() {
                    Ok(status) => ZwLoadRun::Reply(status),
                    Err(owner) => {
                        if let Some(slot) = quarantine {
                            slot.publish_captured(
                                crate::driver_launch::component_scheduler::service_continuation::SourceQuarantineOwner::ZwLoad(owner));
                        } else {
                            print_str(b"[zw-load] terminal source slot missing; owner fenced\n");
                            core::mem::forget(owner);
                        }
                        ZwLoadRun::Quarantined
                    }
                }
            }
            DriverLoad::Kept(pending) => ZwLoadRun::Kept(pending.kept, Self {
                rest: pending.rest, source, driver_object_path, _reservation, quarantine,
            }),
            DriverLoad::TerminalWithParent(terminal) => ZwLoadRun::Terminal(terminal,
                PendingZwLoadSource { source, driver_object_path, _reservation, quarantine }),
            // A continuing service step supplies the source's parked parent. The load's
            // next callback therefore returns Kept rather than a parentless root turn.
            DriverLoad::Pending(_) | DriverLoad::RootTurn(_) =>
                unreachable!("ZwLoadDriver continuation retains its source parent"),
        }
    }
}

pub(super) unsafe fn service_unload(
    channel: &crate::spawn_hosts::PumpChannel,
    service_name: u64,
    badge: u64,
    reply_cap: u64,
) -> Option<i32> {
    let _durable = crate::allocator::enter_durable();
    let call = match capture_driver_call(channel, service_name, badge, reply_cap) {
        Ok(call) => call,
        Err(status) => return Some(status),
    };
    // Hold the continuation row before DriverUnload can be entered (#420).
    let slot = match crate::driver_launch::reserve_service_slot() {
        Ok(slot) => slot,
        Err(status) => return Some(status),
    };
    let selected = crate::live_config_driver_service_launch_spec_from_registry_path(
        &call.path,
        nt_config_manager::SERVICE_DEMAND_START,
    );
    if !source_reply_unchanged(channel, call.instance_index, call.route, call.dispatch, reply_cap) {
        panic!("ZwUnloadDriver source Reply or dispatch changed during CM lookup");
    }
    let spec = match selected {
        Ok(spec) => spec,
        Err(status) => return Some(status),
    };
    let Some(target_driver_id) = driver_id_by_name(&spec.driver_object_path) else {
        return Some(STATUS_OBJECT_NAME_NOT_FOUND_LOCAL);
    };
    if instance_by_driver_id(target_driver_id).is_some_and(|(index, _)| index == call.instance_index) {
        return Some(nt_status::NtStatus::DEVICE_BUSY.raw());
    }
    let _reservation = match DriverTransitionReservation::acquire(&spec.driver_object_path) {
        Ok(reservation) => reservation,
        Err(status) => return Some(status),
    };
    let quarantine = match crate::driver_launch::component_scheduler::service_continuation::SourceQuarantineSlot::reserve(
        channel, reply_cap,
    ) {
        Ok(slot) => slot,
        Err(status) => return Some(status),
    };
    let source = SourceCall {
        channel: *channel, instance_index: call.instance_index, route: call.route,
        dispatch: call.dispatch, reply_cap,
    };
    let outcome = begin_driver_unload(&spec.driver_object_path);
    if !source_reply_unchanged(channel, call.instance_index, call.route, call.dispatch, reply_cap) {
        quarantine.publish(channel,
            crate::driver_launch::component_scheduler::service_continuation::SourceQuarantineOwner::ZwUnload(
                RetainedZwUnload { outcome, source, _reservation }));
        return None;
    }
    let pending = match outcome {
        DriverUnload::Done(Ok(())) => return Some(0),
        DriverUnload::Done(Err(status)) => return Some(status.raw()),
        DriverUnload::Kept(pending) => pending,
        pending @ DriverUnload::RootTurn(_) => {
            quarantine.publish(channel,
                crate::driver_launch::component_scheduler::service_continuation::SourceQuarantineOwner::ZwUnload(
                    RetainedZwUnload { outcome: pending, source, _reservation }));
            return None;
        }
        DriverUnload::Stopping(finish) =>
            return park_stopping_unload(slot, PendingZwUnload { finish, _reservation }),
    };
    // DriverUnload is still running: this lane stays parked, and the stop's finish replies
    // with the true status. The reservation stays held until then.
    let step = PendingZwUnload { finish: pending.finish, _reservation: _reservation };
    match pending.kept.register(slot, crate::driver_launch::ServiceStep::ZwUnloadDriver(step)) {
        // The reply this returns is intercepted and never sent.
        crate::driver_launch::component_scheduler::service_continuation::ServiceRegistration::Registered =>
            Some(nt_status::NtStatus::PENDING.raw()),
        crate::driver_launch::component_scheduler::service_continuation::ServiceRegistration::Refused(uncertain, step) => {
            quarantine.publish(channel,
                crate::driver_launch::component_scheduler::service_continuation::SourceQuarantineOwner::RefusedStep(step, uncertain));
            None
        }
        crate::driver_launch::component_scheduler::service_continuation::ServiceRegistration::WallUnregistered(kept, step) => {
            quarantine.publish(channel,
                crate::driver_launch::component_scheduler::service_continuation::SourceQuarantineOwner::Kept(kept, step));
            None
        }
    }
}

/// `DriverUnload` returned, and the driver's work item workers still end. This lane stays parked;
/// root's pass over the service tails replies the true status.
unsafe fn park_stopping_unload(
    slot: crate::driver_launch::component_scheduler::service_continuation::ServiceSlot,
    step: PendingZwUnload,
) -> Option<i32> {
    use crate::driver_launch::component_scheduler::service_continuation;
    use crate::spawn_hosts::shared_ingress::owner::runtime::nested::{self, ServiceParkOutcome};
    let parent = match nested::park_current_service() {
        ServiceParkOutcome::Parked(parent) => parent,
        // Nothing waits for the workers; another request finishes the unload.
        ServiceParkOutcome::NoRunningLane | ServiceParkOutcome::RefusedNoEffect(_) =>
            return Some(nt_status::NtStatus::DEVICE_BUSY.raw()),
        ServiceParkOutcome::Retained(_) => return None,
    };
    match service_continuation::register_parked_tail(
        slot, parent, crate::driver_launch::ServiceStep::ZwUnloadDriver(step),
    ) {
        Ok(()) => Some(nt_status::NtStatus::PENDING.raw()),
        Err((parent, step)) => {
            service_continuation::fence_unregistered_tail(parent, step);
            None
        }
    }
}

/// The rest of a `ZwUnloadDriver` whose `DriverUnload` or workers had not finished (#420, #1316).
pub(crate) struct PendingZwUnload {
    finish: DriverUnloadFinish,
    _reservation: DriverTransitionReservation,
}

impl PendingZwUnload {
    /// The stop's true status once `DriverUnload` has returned and the workers have ended; until
    /// then the step comes back. The reservation drops with the status.
    pub(crate) unsafe fn finish(self, pr: crate::spawn_hosts::PumpResult) -> Result<i32, Self> {
        let _durable = crate::allocator::enter_durable();
        let unload = self.finish.after_callback(pr);
        self.settle(unload)
    }

    /// Ask again whether the workers have ended.
    pub(crate) unsafe fn stop(self) -> Result<i32, Self> {
        let _durable = crate::allocator::enter_durable();
        let unload = self.finish.stop();
        self.settle(unload)
    }

    fn settle(self, unload: DriverUnload) -> Result<i32, Self> {
        match unload {
            DriverUnload::Done(Ok(())) => Ok(0),
            DriverUnload::Done(Err(status)) => Ok(status.raw()),
            DriverUnload::Stopping(finish) => Err(Self { finish, ..self }),
            DriverUnload::Kept(_) | DriverUnload::RootTurn(_) =>
                unreachable!("a finished DriverUnload has no pump"),
        }
    }
}
