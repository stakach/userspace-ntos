//! Retained cross-domain WRITE forwarded by a hosted file-system driver.
//!
//! The source IRP and completion routine remain in the forwarding driver's address space.
//! Only an owned byte snapshot and canonical File identity cross into the provider domain.

use super::*;
use super::hosted_forward_projection::{ForwardProjection, ForwardSource};
use super::hosted_write_capture::CapturedSourceWrite;
use crate::spawn_hosts::shared_ingress::owner::runtime;
use nt_io_manager::hosted_forward_progress::HostedForwardWorkProgress;
use nt_io_manager::{
    retained_write_forward::{
        RetainedWriteForward, TerminalWriteForward, WriteCompletion, WriteForwardOutcome,
        WriteForwardResult,
    },
    source_irp_ledger::SourceIrpForwardIdentity,
};
use nt_process::native_handle::{NativeHandleCaller, NativeThreadProcessReference};

const STATUS_INVALID_HANDLE_LOCAL: i32 = 0xc000_0008u32 as i32;
const STATUS_INVALID_DEVICE_REQUEST_LOCAL: i32 = 0xc000_0010u32 as i32;
const STATUS_INSUFFICIENT_RESOURCES_LOCAL: i32 = 0xc000_009au32 as i32;
const STATUS_DEVICE_BUSY_LOCAL: i32 = nt_status::NtStatus::DEVICE_BUSY.raw();

struct Work {
    /// The dispatch's pump kept in its File row (#420); collected before anything else.
    kept_pump: Option<hosted_file_owners::KeptPumpSelector>,
    source: hosted_write_capture::CapturedSourceWrite,
    source_instance: DriverInstance,
    provider_instance: DriverInstance,
    caller: NativeHandleCaller,
    actor: NativeThreadProcessReference,
    route: nt_component_suspension::peer_registry::PeerRoute,
    dispatch: nt_component_suspension::LaneDispatchIdentity,
    reply: u64,
    token: u64,
    retained: Option<RetainedWriteForward>,
    terminal: Option<TerminalWriteForward>,
    canonical_irp: Option<IrpId>,
    completion: Option<WriteCompletion>,
    ack: Option<RetainedAck>,
    source_released: bool,
    initial_status: Option<i32>,
    cancel_requested: bool,
    reply_entered: bool,
}

struct RetainedAck {
    route: nt_component_suspension::peer_registry::PeerRoute,
    dispatch: nt_component_suspension::LaneDispatchIdentity,
    reply: u64,
    token: u64,
    reply_entered: bool,
}

static mut WORK: Vec<Option<Work>> = Vec::new();
static mut EXECUTING: Vec<(usize, DriverInstance, SourceIrpForwardIdentity, bool)> = Vec::new();
static CURSOR: AtomicU64 = AtomicU64::new(0);

fn status_for_capture(error: hosted_write_capture::CaptureError) -> i32 {
    CapturedSourceWrite::refusal_status(error)
}

fn source_work_index(source_instance: DriverInstance, incoming: SourceIrpForwardIdentity) -> Option<usize> {
    let active = unsafe { &*core::ptr::addr_of!(EXECUTING) }
        .iter()
        .find(|(_, instance, identity, source_pin_owned)| {
            instance.pml4 == source_instance.pml4
                && instance.hosted_domain_id == source_instance.hosted_domain_id
                && instance.hosted_domain_cookie == source_instance.hosted_domain_cookie
                && identity.duplicates_owned(incoming, *source_pin_owned)
        })
        .map(|(index, _, _, _)| *index);
    if active.is_some() {
        return active;
    }
    unsafe { &*core::ptr::addr_of!(WORK) }
        .iter()
        .position(|slot| {
            slot.as_ref().is_some_and(|work| {
                work.source_instance.pml4 == source_instance.pml4
                    && work.source_instance.exec_pool_va == source_instance.exec_pool_va
                    && work.source_instance.hosted_domain_id == source_instance.hosted_domain_id
                    && work.source_instance.hosted_domain_cookie == source_instance.hosted_domain_cookie
                    && work.source.source_identity().duplicates_owned(incoming, work.source.source_pin_owned())
            })
        })
}

fn source_ack_work_index(source_instance: DriverInstance, source_irp_address: u64) -> Option<usize> {
    unsafe { &*core::ptr::addr_of!(WORK) }.iter().position(|slot| {
        slot.as_ref().is_some_and(|work| {
            !work.source_released && work.source.source_pin_owned()
                && work.source_instance.pml4 == source_instance.pml4
                && work.source_instance.exec_pool_va == source_instance.exec_pool_va
                && work.source_instance.hosted_domain_id == source_instance.hosted_domain_id
                && work.source_instance.hosted_domain_cookie == source_instance.hosted_domain_cookie
                && work.source.source_irp_address() == source_irp_address
                && work.source.validate_source().is_ok()
        })
    })
}

unsafe fn reconcile_source_acks(route: nt_component_suspension::peer_registry::PeerRoute) -> bool {
    let count = (&*core::ptr::addr_of!(WORK)).len();
    for index in 0..count {
        let rows = &mut *core::ptr::addr_of_mut!(WORK);
        let Some(work) = rows[index].as_ref() else { continue; };
        let Some(ack) = work.ack.as_ref().filter(|ack| ack.route == route) else { continue; };
        if !work.source_released || work.actor.is_held() || !ack.reply_entered {
            return false;
        }
        match runtime::reconcile_retained_service_reply(
            ack.route, ack.dispatch, ack.reply, ack.token,
        ) {
            Ok(true) => {},
            _ => return false,
        }
        if runtime::retire_stopped_acknowledged_retained_service(
            ack.route, ack.dispatch, ack.reply, ack.token,
        ).is_err() { return false; }
        rows[index] = None;
    }
    true
}

/// `None` retains the authenticated source Call. A duplicate cannot dispatch again.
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
    if !reconcile_source_acks(route) {
        return Some(STATUS_DEVICE_BUSY_LOCAL);
    }
    let captured = ForwardSource::for_pump_channel(ch, active_reply_cap)
        .ok_or(hosted_write_capture::CaptureError::InvalidCaller)
        .and_then(|source| CapturedSourceWrite::capture(
            source, source_irp_address, target_device_address,
        ));
    let mut source = match captured {
        Ok(source) => source,
        Err(error) => return Some(status_for_capture(error)),
    };
    let identity = source.source_identity();
    if source_work_index(source_instance, identity).is_some() {
        source.release().expect("duplicate WRITE capture rollback");
        return Some(STATUS_DEVICE_BUSY_LOCAL);
    }
    let Some((_, provider_instance)) =
        hosted_forward_projection::target_provider(source.device_id())
    else {
        source.release().expect("unentered WRITE provider rejection");
        return Some(STATUS_INVALID_DEVICE_REQUEST_LOCAL);
    };
    let Ok(dispatch) = runtime::dispatch(route) else {
        source.release().expect("unentered WRITE dispatch rollback");
        return Some(STATUS_INVALID_HANDLE_LOCAL);
    };
    let Ok(reply) = runtime::current_reply(route) else {
        source.release().expect("unentered WRITE reply rollback");
        return Some(STATUS_INVALID_HANDLE_LOCAL);
    };
    let Ok(caller) = crate::provider_registry_caller::resolve(ch) else {
        source.release().expect("unentered WRITE caller rollback");
        return Some(STATUS_INVALID_HANDLE_LOCAL);
    };
    let actor = match crate::service_sec_image::with_provider_process_manager(|pm| {
        pm.reference_native_requestor(caller)
    }) {
        Ok(actor) => actor,
        Err(status) => {
            source.release().expect("unentered WRITE actor rollback");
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
                    .any(|(active, _, _, _)| *active == index))
            .then_some(index)
        });
    if slot.is_none() && (&mut *core::ptr::addr_of_mut!(WORK)).try_reserve(1).is_err() {
        let mut actor = actor;
        crate::service_sec_image::with_provider_process_manager(|pm| actor.release(pm))
            .expect("unentered WRITE actor release");
        source.release().expect("unentered WRITE allocation rollback");
        return Some(STATUS_INSUFFICIENT_RESOURCES_LOCAL);
    }
    let token = match runtime::next_service_wait_token() {
        Ok(token) => token,
        Err(_) => {
            let mut actor = actor;
            crate::service_sec_image::with_provider_process_manager(|pm| actor.release(pm))
                .expect("unentered WRITE actor release");
            source.release().expect("unentered WRITE token rollback");
            return Some(STATUS_INSUFFICIENT_RESOURCES_LOCAL);
        }
    };
    let work = Work {
        kept_pump: None,
        source, source_instance, provider_instance, caller, actor, route, dispatch, reply, token,
        retained: None, terminal: None, canonical_irp: None, completion: None, ack: None,
        source_released: false, initial_status: None, cancel_requested: false,
        reply_entered: false,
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
            .take().expect("unparked WRITE owner");
        work.actor_release().expect("unparked WRITE actor");
        work.source.release().expect("unparked WRITE source");
        return Some(STATUS_INSUFFICIENT_RESOURCES_LOCAL);
    }
    None
}

impl Work {
    fn progress(&self) -> HostedForwardWorkProgress {
        HostedForwardWorkProgress {
            initial_status: self.initial_status,
            canonical_irp: self.canonical_irp.map(|irp| irp.raw()),
            kept_pump: self.kept_pump.is_some(),
            retained: self.retained.is_some(),
            terminal: self.terminal.is_some(),
            completion: self.completion.is_some(),
            source_released: self.source_released,
            source_published: false,
            cancel_requested: self.cancel_requested,
            actor_held: self.actor.is_held(),
            reply_entered: self.reply_entered,
            origin: None,
            ack: self.ack.as_ref().map(|ack| ack.reply_entered),
        }
    }

    unsafe fn release_source(&mut self) -> bool {
        if self.source_released { return true; }
        if self.source.release().is_err() { return false; }
        self.source_released = true;
        let identity = self.source.source_identity();
        for (_, _, active, source_pin_owned) in &mut *core::ptr::addr_of_mut!(EXECUTING) {
            if *active == identity { *source_pin_owned = false; }
        }
        true
    }

    unsafe fn ready_for_nested_step(&self) -> bool {
        if let Some(ack) = &self.ack { return !ack.reply_entered; }
        if self.reply_entered { return false; }
        if self.terminal.is_some() { return true; }
        if let Some(kept) = self.kept_pump {
            return hosted_file_owners::kept_pump_ready(kept);
        }
        if self.initial_status.is_none() { return true; }
        self.retained.is_some() && self.canonical_irp
            .is_some_and(|irp| completed_irp_exact(irp.raw()).is_some())
    }

    unsafe fn actor_release(&mut self) -> Result<(), u32> {
        crate::service_sec_image::with_provider_process_manager(|pm| self.actor.release(pm))
    }

    unsafe fn release_unentered_owners(&mut self) -> bool {
        if !self.release_source() { return false; }
        !self.actor.is_held() || self.actor_release().is_ok()
    }

    unsafe fn provider_still_exact(&self) -> bool {
        hosted_forward_projection::target_provider_is(self.source.device_id(), self.provider_instance)
            .is_some()
    }

    unsafe fn dispatch_provider(&mut self, handler: *mut ExecNtHandler) {
        assert!(self.retained.is_none() && self.terminal.is_none());
        // A kept pump is collected first, before any other effect of this turn (#420).
        let result = match hosted_file_owners::collect_kept(&mut self.kept_pump) {
            hosted_file_owners::KeptCollect::Pending => return,
            hosted_file_owners::KeptCollect::Collected(result) => result,
            hosted_file_owners::KeptCollect::Absent => {
                if let Err(status) = self.actor.validate(&(*handler).pm) {
                    self.initial_status = Some(status as i32);
                    return;
                }
                if self.source.validate_source().is_err() || !self.provider_still_exact() {
                    self.initial_status = Some(STATUS_INVALID_DEVICE_REQUEST_LOCAL);
                    return;
                }
                let requestor_tid = u64::from(self.caller.original_thread().thread_id());
                let result = self.source.target_request(&(), requestor_tid)
                    .dispatch_primary(self.caller);
                match hosted_file_owners::keep_or_ready(&mut self.kept_pump, result) {
                    Some(result) => result,
                    None => return,
                }
            }
        };
        let result = match result {
            Ok(result) => result,
            Err(status) => {
                self.initial_status = Some(status.raw());
                return;
            }
        };
        let prepared = self.source.prepare().expect("entered WRITE source owner");
        let identity = prepared.identity();
        let invocation = prepared.begin(io_manager_mut(), identity)
            .expect("entered WRITE forward identity");
        let outcome = match result {
            hosted_file_owners::DispatchResult::Returned { status, information, .. } => {
                self.initial_status = Some(status.raw());
                WriteForwardOutcome::Returned(WriteCompletion {
                    status: status.raw() as u32, information,
                })
            }
            hosted_file_owners::DispatchResult::Outstanding { irp_id } => {
                self.initial_status = Some(STATUS_PENDING as i32);
                self.canonical_irp = Some(irp_id);
                WriteForwardOutcome::Pending
            }
        };
        match invocation.returned(outcome).finish(io_manager_mut(), identity) {
            WriteForwardResult::Terminal(terminal) => self.terminal = Some(terminal),
            WriteForwardResult::Retained(retained) => self.retained = Some(retained),
            WriteForwardResult::Rejected { error, retained } => {
                self.reconcile_rejected_completion(error, retained);
            }
        }
    }

    unsafe fn reconcile_rejected_completion(
        &mut self,
        error: nt_io_manager::retained_write_forward::WriteForwardError,
        retained: RetainedWriteForward,
    ) {
        use nt_io_manager::retained_write_forward::WriteForwardError;
        if matches!(error, WriteForwardError::PendingTerminal | WriteForwardError::ExcessInformation) {
            let identity = retained.identity();
            match retained.complete(io_manager_mut(), identity, WriteCompletion {
                status: STATUS_INVALID_DEVICE_REQUEST_LOCAL as u32, information: 0,
            }) {
                WriteForwardResult::Terminal(terminal) => {
                    self.initial_status = Some(STATUS_INVALID_DEVICE_REQUEST_LOCAL);
                    self.terminal = Some(terminal);
                    return;
                }
                WriteForwardResult::Retained(retained)
                | WriteForwardResult::Rejected { retained, .. } => self.retained = Some(retained),
            }
        } else {
            self.retained = Some(retained);
        }
        panic!("completed WRITE result has no reconcilable target identity");
    }

    unsafe fn poll_provider(&mut self) {
        let Some(irp) = self.canonical_irp else { return; };
        let Some(completion) = completed_irp_exact(irp.raw()) else { return; };
        assert_eq!(completion.file_id, self.source.file_id().raw());
        assert_eq!(completion.requestor_tid, u64::from(self.caller.original_thread().thread_id()));
        assert_eq!(completion.major, major::IRP_MJ_WRITE);
        let retained = self.retained.take().expect("pending WRITE forward owner");
        let identity = retained.identity();
        match retained.complete(io_manager_mut(), identity, WriteCompletion {
            status: completion.status, information: completion.information,
        }) {
            WriteForwardResult::Terminal(terminal) => self.terminal = Some(terminal),
            WriteForwardResult::Retained(retained) => self.retained = Some(retained),
            WriteForwardResult::Rejected { error, retained } => {
                self.reconcile_rejected_completion(error, retained);
            }
        }
    }

    unsafe fn publish_source(&mut self) {
        let completion = self.terminal.as_ref().expect("WRITE provider terminal").completion();
        self.source.publish(completion.status, completion.information, &[])
            .expect("WRITE publication has no refusal");
    }

    unsafe fn retire_after_terminal(&mut self, stopped: bool) -> bool {
        if self.completion.is_none() {
            let Some(terminal) = self.terminal.take() else { return false; };
            let result = if stopped {
                self.source.retire_target_after_source_stop(terminal)
            } else {
                self.source.retire_target_after_source_completion(terminal)
            };
            match result {
                Ok(completion) => self.completion = Some(completion),
                Err((_, terminal)) => {
                    self.terminal = Some(terminal);
                    return false;
                }
            }
        }
        if let Some(irp) = self.canonical_irp {
            if crate::completion_retry::retried(acknowledge_completed_irp(irp.raw())).is_err() { return false; }
            self.canonical_irp = None;
        }
        if !self.release_source() { return false; }
        !self.actor.is_held() || self.actor_release().is_ok()
    }

    unsafe fn advance_ack(&mut self) -> bool {
        let ack = self.ack.as_ref().expect("retained WRITE ACK");
        if ack.reply_entered {
            let acknowledged = runtime::reconcile_retained_service_reply(
                ack.route, ack.dispatch, ack.reply, ack.token,
            ).expect("WRITE ACK Reply identity");
            if !acknowledged { return false; }
            runtime::retire_stopped_acknowledged_retained_service(
                ack.route, ack.dispatch, ack.reply, ack.token,
            ).expect("WRITE ACK Reply retirement");
            return true;
        }
        if !self.retire_after_terminal(false) { return false; }
        let ack = self.ack.as_mut().expect("retained WRITE ACK");
        ack.reply_entered = true;
        let _ = runtime::wake_query_path_service(ack.route, ack.dispatch, ack.reply, ack.token, 0);
        false
    }

    unsafe fn advance_stopped_source(&mut self) -> bool {
        if !self.cancel_requested {
            if let Some(irp) = self.canonical_irp { let _ = cancel_irp_if_pending(irp.raw()); }
            self.cancel_requested = true;
        }
        if self.retained.is_some() { self.poll_provider(); }
        if !self.retire_after_terminal(true) { return false; }
        runtime::acknowledge_retained_service_cancellation(
            self.route, self.dispatch, self.reply, self.token,
        ).expect("stopped WRITE Call retirement");
        true
    }

    unsafe fn advance(&mut self, handler: *mut ExecNtHandler) -> bool {
        if self.ack.is_some() { return self.advance_ack(); }
        if self.reply_entered {
            let acked = runtime::reconcile_retained_service_reply(
                self.route, self.dispatch, self.reply, self.token,
            ).expect("WRITE Reply identity");
            if !acked || self.terminal.is_some() { return false; }
            if !self.release_unentered_owners() { return false; }
            runtime::retire_stopped_acknowledged_retained_service(
                self.route, self.dispatch, self.reply, self.token,
            ).expect("rejected WRITE service retirement");
            return true;
        }
        if runtime::retained_service_cancelled(self.route, self.dispatch, self.reply, self.token) {
            // A kept pump is an entered, uninterruptible dispatch: wait for its return (#420).
            if self.kept_pump.is_some() { return false; }
            if self.retained.is_none() && self.terminal.is_none() && self.canonical_irp.is_none() {
                if !self.release_unentered_owners() { return false; }
                runtime::acknowledge_retained_service_cancellation(
                    self.route, self.dispatch, self.reply, self.token,
                ).expect("unentered WRITE cancellation");
                return true;
            }
            return self.advance_stopped_source();
        }
        if self.initial_status.is_none() { self.dispatch_provider(handler); }
        // A kept pump waits for its own turn (#420).
        if self.kept_pump.is_some() { return false; }
        if self.retained.is_some() { self.poll_provider(); }
        if self.terminal.is_none() && self.canonical_irp.is_some() { return false; }
        // The source's memory is written under its pool lock: wait until no thread holds it.
        if self.terminal.is_some() && !hosted_instance_pool_quiescent(self.source_instance.exec_pool_va) { return false; }
        if self.terminal.is_some() { self.publish_source(); }
        self.reply_entered = true;
        let status = self.initial_status.expect("WRITE dispatch status");
        let accepted = self.terminal.is_some();
        let _ = if accepted {
            runtime::wake_query_path_service(self.route, self.dispatch, self.reply, self.token, status)
        } else {
            runtime::wake_query_path_rejected_service(
                self.route, self.dispatch, self.reply, self.token, status,
            )
        };
        false
    }
}

unsafe fn redrive_one(handler: *mut ExecNtHandler, nested_ready_only: bool) -> bool {
    let _durable = crate::allocator::enter_durable();
    let count = (&*core::ptr::addr_of!(WORK)).len();
    if count == 0 { return false; }
    let start = CURSOR.load(Ordering::Relaxed) as usize % count;
    let Some((index, mut work)) = (0..count).find_map(|step| {
        let index = (start + step) % count;
        if (&*core::ptr::addr_of!(EXECUTING)).iter().any(|(active, _, _, _)| *active == index) {
            return None;
        }
        if nested_ready_only && !(&*core::ptr::addr_of!(WORK))[index]
            .as_ref().is_some_and(|work| work.ready_for_nested_step()) {
            return None;
        }
        (&mut *core::ptr::addr_of_mut!(WORK))[index].take().map(|work| (index, work))
    }) else { return false; };
    if (&mut *core::ptr::addr_of_mut!(EXECUTING)).try_reserve(1).is_err() {
        (&mut *core::ptr::addr_of_mut!(WORK))[index] = Some(work);
        return false;
    }
    (&mut *core::ptr::addr_of_mut!(EXECUTING)).push((
        index, work.source_instance, work.source.source_identity(), work.source.source_pin_owned(),
    ));
    CURSOR.store(index as u64 + 1, Ordering::Relaxed);
    let before = work.progress();
    let done = work.advance(handler);
    let progressed = HostedForwardWorkProgress::advanced(before, work.progress(), done);
    if !done { (&mut *core::ptr::addr_of_mut!(WORK))[index] = Some(work); }
    assert_eq!((&mut *core::ptr::addr_of_mut!(EXECUTING)).pop().map(|row| row.0), Some(index));
    progressed
}

pub(super) unsafe fn redrive(handler: *mut ExecNtHandler) {
    let _ = redrive_one(handler, false);
}

pub(super) unsafe fn nested_work_ready() -> bool {
    (&*core::ptr::addr_of!(WORK)).iter().enumerate().any(|(index, row)| {
        !(&*core::ptr::addr_of!(EXECUTING)).iter().any(|(active, _, _, _)| *active == index)
            && row.as_ref().is_some_and(|work| work.ready_for_nested_step())
    })
}

pub(super) unsafe fn redrive_nested_ready(handler: *mut ExecNtHandler) -> bool {
    let attempts = (&*core::ptr::addr_of!(WORK)).len();
    crate::service_sec_image::nested_ready_pass(attempts, || {
        redrive_one(handler, true)
    })
}

/// A new authenticated Call acknowledges `IoFreeIrp` issued by the source completion routine.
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
    let Some(index) = source_ack_work_index(source_instance, source_irp_address) else {
        return Some(STATUS_INVALID_HANDLE_LOCAL);
    };
    if (&*core::ptr::addr_of!(EXECUTING)).iter().any(|(active, _, _, _)| *active == index) {
        return Some(STATUS_DEVICE_BUSY_LOCAL);
    }
    let Some(work) = (&mut *core::ptr::addr_of_mut!(WORK))[index].as_mut() else {
        return Some(STATUS_INVALID_HANDLE_LOCAL);
    };
    if crate::provider_registry_caller::resolve(ch) != Ok(work.caller) {
        return Some(STATUS_INVALID_HANDLE_LOCAL);
    }
    if work.ack.is_some() || !work.reply_entered || work.terminal.is_none()
        || !work.source.callback_requested_free()
    {
        return Some(STATUS_INVALID_DEVICE_REQUEST_LOCAL);
    }
    if !matches!(runtime::reconcile_retained_service_reply(
        work.route, work.dispatch, work.reply, work.token,
    ), Ok(true)) {
        return Some(STATUS_DEVICE_BUSY_LOCAL);
    }
    work.source.validate_source().expect("ACK WRITE IRP and File identity");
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
        work.route, work.dispatch, work.reply, work.token,
    ).expect("ACK original WRITE Reply retirement");
    runtime::park_retained_service(route, token)
        .expect("ACK WRITE Call admission after original retirement");
    work.ack = Some(RetainedAck { route, dispatch, reply, token, reply_entered: false });
    None
}
