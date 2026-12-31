//! Requests on a File that one hosted driver has passed to another driver's device.
//!
//! The source IRP and its completion routines stay in the forwarding driver's address space. The
//! canonical request runs in the provider. Its output is owned here before that request is
//! acknowledged, and is copied back into the source before the source's completion routine sees
//! IoStatus. A pending request stays here until its exact terminal.
//!
//! One owner serves every kind of request ([`FileForwardSource`]). Each kind keeps its own table,
//! so one that waits does not hold up another.

use super::hosted_file_forward_source::{CaptureError, FileForwardSource};
use super::hosted_forward_origin::HostedForwardOrigin;
use super::hosted_forward_projection::ForwardSource;
use super::hosted_source_completion_lane::SourceCompletionPreparation;
use super::*;
use crate::spawn_hosts::shared_ingress::owner::runtime;
use nt_component_suspension::{peer_registry::PeerRoute, LaneDispatchIdentity};
use nt_io_manager::hosted_forward_progress::{
    HostedForwardDispatchReply, HostedForwardWorkProgress,
};
use nt_io_manager::source_irp_ledger::SourceIrpForwardIdentity;
use nt_process::native_handle::{NativeHandleCaller, NativeThreadProcessReference};

const DEVICE_BUSY: i32 = nt_status::NtStatus::DEVICE_BUSY.raw();
const INSUFFICIENT_RESOURCES: i32 = nt_status::NtStatus::INSUFFICIENT_RESOURCES.raw();

/// How the provider finished the request.
struct Terminal {
    status: i32,
    information: u64,
    output: Vec<u8>,
}

impl Terminal {
    /// The provider broke the completion contract: it reported a pending terminal, or more bytes
    /// than the buffer holds.
    fn invalid() -> Self {
        Self { status: STATUS_INVALID_DEVICE_REQUEST, information: 0, output: Vec::new() }
    }
}

struct RetainedAck {
    route: PeerRoute,
    dispatch: LaneDispatchIdentity,
    reply: u64,
    token: u64,
    reply_entered: bool,
}

struct Work<S> {
    /// The dispatch's pump kept in its File row (#420); collected before anything else.
    kept_pump: Option<hosted_file_owners::KeptPumpSelector>,
    source: S,
    source_instance: DriverInstance,
    provider_instance: DriverInstance,
    caller: NativeHandleCaller,
    actor: NativeThreadProcessReference,
    origin: HostedForwardOrigin,
    /// The provider was entered. It must finish before the source may be released.
    entered: bool,
    terminal: Option<Terminal>,
    /// The source has seen the terminal, or is gone.
    terminal_retired: bool,
    canonical_irp: Option<IrpId>,
    source_published: bool,
    source_released: bool,
    initial_status: Option<i32>,
    /// The source called `IoCancelIrp`. The provider is told on this row's own turn.
    cancel_due: bool,
    /// The provider was told.
    cancel_requested: bool,
    ack: Option<RetainedAck>,
}

/// A row that `advance` has taken out of the table. Nested work can look at the table meanwhile.
struct Executing {
    index: usize,
    source_instance: DriverInstance,
    identity: SourceIrpForwardIdentity,
    source_pin_owned: bool,
}

pub(super) struct Forwards<S> {
    work: Vec<Option<Work<S>>>,
    executing: Vec<Executing>,
    cursor: usize,
}

impl<S> Forwards<S> {
    pub(super) const fn new() -> Self {
        Self { work: Vec::new(), executing: Vec::new(), cursor: 0 }
    }

    fn is_executing(&self, index: usize) -> bool {
        self.executing.iter().any(|row| row.index == index)
    }
}

/// The table of one kind of request. Keep the reference only for one statement: a call that
/// leaves this module can come back to the same table.
unsafe fn forwards<S: FileForwardSource>() -> &'static mut Forwards<S> {
    &mut *S::forwards()
}

fn same_instance(left: DriverInstance, right: DriverInstance) -> bool {
    left.pml4 == right.pml4
        && left.exec_pool_va == right.exec_pool_va
        && left.hosted_domain_id == right.hosted_domain_id
        && left.hosted_domain_cookie == right.hosted_domain_cookie
}

unsafe fn is_duplicate<S: FileForwardSource>(
    source_instance: DriverInstance,
    incoming: SourceIrpForwardIdentity,
) -> bool {
    forwards::<S>().executing.iter().any(|row| {
        same_instance(row.source_instance, source_instance)
            && row.identity.duplicates_owned(incoming, row.source_pin_owned)
    }) || forwards::<S>().work.iter().flatten().any(|work| {
        same_instance(work.source_instance, source_instance)
            && work
                .source
                .source_identity()
                .duplicates_owned(incoming, work.source.source_pin_owned())
    })
}

/// The unreleased row of a source IRP, optionally with the token of its dispatch.
unsafe fn source_row<S: FileForwardSource>(
    source_instance: DriverInstance,
    source_irp: u64,
    token: Option<u64>,
) -> Option<usize> {
    forwards::<S>().work.iter().position(|slot| {
        slot.as_ref().is_some_and(|work| {
            !work.source_released
                && work.source.source_pin_owned()
                && token.is_none_or(|token| work.origin.token == token)
                && same_instance(work.source_instance, source_instance)
                && work.source.source_irp_address() == source_irp
                && work.source.validate_source().is_ok()
        })
    })
}

/// Retire the acknowledgements of `route` whose Reply was consumed. The route's next Call may
/// not be parked while one is still held.
unsafe fn reconcile_source_acks<S: FileForwardSource>(route: PeerRoute) -> bool {
    for index in 0..forwards::<S>().work.len() {
        let Some(work) = forwards::<S>().work[index].as_ref() else { continue };
        let Some(ack) = work.ack.as_ref().filter(|ack| ack.route == route) else { continue };
        if !work.source_released || work.actor.is_held() || !ack.reply_entered {
            return false;
        }
        let (dispatch, reply, token) = (ack.dispatch, ack.reply, ack.token);
        let acknowledged =
            runtime::reconcile_retained_service_reply(route, dispatch, reply, token);
        if !matches!(acknowledged, Ok(true))
            || runtime::retire_stopped_acknowledged_retained_service(route, dispatch, reply, token)
            .is_err()
        {
            return false;
        }
        forwards::<S>().work[index] = None;
    }
    true
}

/// Pass a source IRP to `target_device`. `None` keeps the source's Call until the provider has
/// taken the request; a status refuses it, and the provider was not entered.
pub(super) unsafe fn submit<S: FileForwardSource>(
    ch: &crate::spawn_hosts::PumpChannel,
    source_irp: u64,
    target_device: u64,
    caller_badge: u64,
    reply_cap: u64,
) -> Option<i32> {
    let Some((_, source_instance)) = instance_for_pump_channel(ch, reply_cap) else {
        return Some(STATUS_INVALID_HANDLE);
    };
    if hosted_driver_pump_caller_tcb(ch, reply_cap, caller_badge).is_none() {
        return Some(STATUS_INVALID_HANDLE);
    }
    let Some(route) = runtime::channel_route(ch).ok().flatten() else {
        return Some(STATUS_INVALID_HANDLE);
    };
    if !reconcile_source_acks::<S>(route) {
        return Some(DEVICE_BUSY);
    }
    let captured = ForwardSource::for_pump_channel(ch, reply_cap)
        .ok_or(CaptureError::InvalidCaller)
        .and_then(|source| S::capture(source, source_irp, target_device));
    let mut source = match captured {
        Ok(source) => source,
        Err(error) => return Some(error.status()),
    };
    let accepted = accept(ch, route, source_instance, &source);
    let (provider_instance, caller, actor, origin) = match accepted {
        Ok(accepted) => accepted,
        Err(status) => {
            source.release(false).expect("unentered File forward rollback");
            return Some(status);
        }
    };
    let token = origin.token;
    let work = Work {
        kept_pump: None,
        source,
        source_instance,
        provider_instance,
        caller,
        actor,
        origin,
        entered: false,
        terminal: None,
        terminal_retired: false,
        canonical_irp: None,
        source_published: false,
        source_released: false,
        initial_status: None,
        cancel_due: false,
        cancel_requested: false,
        ack: None,
    };
    let table = forwards::<S>();
    let index = match free_row(table) {
        Some(index) => {
            table.work[index] = Some(work);
            index
        }
        None => {
            table.work.push(Some(work));
            table.work.len() - 1
        }
    };
    if runtime::park_retained_service(route, token).is_err() {
        let mut work = forwards::<S>().work[index].take().expect("unparked File forward");
        work.actor_release().expect("unparked File forward actor");
        work.source.release(false).expect("unparked File forward source");
        return Some(INSUFFICIENT_RESOURCES);
    }
    None
}

fn is_error(status: i32) -> bool {
    status as u32 >> 30 == 3
}

fn free_row<S>(table: &Forwards<S>) -> Option<usize> {
    (0..table.work.len()).find(|index| table.work[*index].is_none() && !table.is_executing(*index))
}

/// Find everything a new row needs. A refusal leaves nothing behind.
unsafe fn accept<S: FileForwardSource>(
    ch: &crate::spawn_hosts::PumpChannel,
    route: PeerRoute,
    source_instance: DriverInstance,
    source: &S,
) -> Result<
    (DriverInstance, NativeHandleCaller, NativeThreadProcessReference, HostedForwardOrigin),
    i32,
> {
    if is_duplicate::<S>(source_instance, source.source_identity()) {
        return Err(DEVICE_BUSY);
    }
    let (_, provider) = hosted_forward_projection::target_provider(source.device_id())
        .ok_or(STATUS_INVALID_DEVICE_REQUEST)?;
    let dispatch = runtime::dispatch(route).map_err(|_| STATUS_INVALID_HANDLE)?;
    let reply = runtime::current_reply(route).map_err(|_| STATUS_INVALID_HANDLE)?;
    let caller =
        crate::provider_registry_caller::resolve(ch).map_err(|_| STATUS_INVALID_HANDLE)?;
    let table = forwards::<S>();
    if free_row(table).is_none() && table.work.try_reserve(1).is_err() {
        return Err(INSUFFICIENT_RESOURCES);
    }
    let token = runtime::next_service_wait_token().map_err(|_| INSUFFICIENT_RESOURCES)?;
    let actor = crate::service_sec_image::with_provider_process_manager(|pm| {
        pm.reference_native_requestor(caller)
    })
    .map_err(|status| status as i32)?;
    Ok((provider, caller, actor, HostedForwardOrigin::new(route, dispatch, reply, token)))
}

impl<S: FileForwardSource> Work<S> {
    fn progress(&self) -> HostedForwardWorkProgress {
        HostedForwardWorkProgress {
            initial_status: self.initial_status,
            canonical_irp: self.canonical_irp.map(|irp| irp.raw()),
            kept_pump: self.kept_pump.is_some(),
            retained: self.outstanding(),
            terminal: self.terminal.is_some(),
            completion: self.terminal_retired,
            source_released: self.source_released,
            source_published: self.source_published,
            cancel_requested: self.cancel_requested,
            actor_held: self.actor.is_held(),
            reply_entered: self.origin.reply_entered,
            origin: Some(self.origin.progress()),
            ack: self.ack.as_ref().map(|ack| ack.reply_entered),
        }
    }

    /// The provider was entered and has not finished.
    fn outstanding(&self) -> bool {
        self.entered && self.terminal.is_none()
    }

    /// Only looks. Root asks this at every pump, for as long as the request waits.
    unsafe fn terminal_known(&self) -> bool {
        self.terminal.is_some()
            || self
                .canonical_irp
                .is_some_and(|irp| nested_file_irp_completion_ready_exact(irp.raw()))
    }

    unsafe fn completion_lane_ready(&self) -> bool {
        self.source
            .completion_command(self.origin.token)
            .is_ok_and(|command| self.origin.terminal_ready(command))
    }

    unsafe fn ready_for_nested_step(&self) -> bool {
        if self.origin.inline_held() {
            return self.source_released
                || self.source.completion_finished()
                || self.origin.stopped();
        }
        if let Some(ack) = &self.ack {
            return !ack.reply_entered;
        }
        if self.origin.pending() {
            if self.origin.stopped() {
                return self.origin.may_discard();
            }
            if !self.origin.armed() {
                return false;
            }
            if self.origin.completed() || self.origin.held() && self.source.completion_finished() {
                return true;
            }
            if self.cancel_due && !self.cancel_requested && self.outstanding() {
                return true;
            }
            return self.terminal_known() && self.completion_lane_ready();
        }
        if self.origin.reply_entered {
            return false;
        }
        if let Some(kept) = self.kept_pump {
            return hosted_file_owners::kept_pump_ready(kept);
        }
        match self.initial_status {
            None => {
                !self.origin.preparation_uncertain()
                    && self.provider_dispatch_ready()
                    && self.completion_lane_ready()
            }
            Some(status) if status as u32 == STATUS_PENDING => self.completion_lane_ready(),
            Some(_) => self.terminal_known(),
        }
    }

    unsafe fn actor_release(&mut self) -> Result<(), u32> {
        crate::service_sec_image::with_provider_process_manager(|pm| self.actor.release(pm))
    }

    unsafe fn release_source(&mut self, pending_terminal: bool) -> bool {
        if self.source_released {
            return true;
        }
        let identity = self.source.source_identity();
        if self.source.release(pending_terminal).is_err() {
            return false;
        }
        self.source_released = true;
        // Publish pin retirement before any reentrant actor or Reply effect.
        for row in &mut forwards::<S>().executing {
            if row.identity == identity {
                row.source_pin_owned = false;
            }
        }
        true
    }

    unsafe fn release_unentered_owners(&mut self) -> bool {
        self.origin.release_prepared()
            && self.release_source(false)
            && (!self.actor.is_held() || self.actor_release().is_ok())
    }

    unsafe fn provider_index(&self) -> Option<usize> {
        hosted_forward_projection::target_provider_is(
            self.source.device_id(),
            self.provider_instance,
        )
    }

    unsafe fn provider_dispatch_ready(&self) -> bool {
        self.provider_index()
            .and_then(|index| hosted_ingress_sources::primary_route(index))
            .is_none_or(|route| !matches!(runtime::ready_for_admission(route), Ok(false)))
    }

    /// The terminal the source gets for what the provider reported.
    fn terminal(&self, status: i32, information: u64, mut output: Vec<u8>) -> Terminal {
        match self.source.returned_bytes(information) {
            _ if status as u32 == STATUS_PENDING => Terminal::invalid(),
            Some(bytes) if bytes <= output.len() => {
                output.truncate(bytes);
                Terminal { status, information, output }
            }
            // The request failed before the provider could write anything.
            Some(_) if is_error(status) && output.is_empty() => {
                Terminal { status, information, output }
            }
            _ => Terminal::invalid(),
        }
    }

    /// Tell the provider once that its request is no longer wanted.
    unsafe fn cancel_provider(&mut self) {
        if self.cancel_requested {
            return;
        }
        if let Some(irp) = self.canonical_irp {
            let _ = cancel_irp_if_pending(irp.raw());
        }
        self.cancel_requested = true;
    }

    unsafe fn dispatch_provider(&mut self, handler: *mut ExecNtHandler) {
        assert!(!self.entered);
        // A kept pump is collected first, before any other effect of this turn (#420).
        let result = match hosted_file_owners::collect_kept(&mut self.kept_pump) {
            hosted_file_owners::KeptCollect::Pending => return,
            hosted_file_owners::KeptCollect::Collected(result) => result,
            hosted_file_owners::KeptCollect::Absent => {
                if let Err(status) = self.actor.validate(&(*handler).pm) {
                    self.initial_status = Some(status as i32);
                    return;
                }
                if self.source.validate_source().is_err() || self.provider_index().is_none() {
                    self.initial_status = Some(STATUS_INVALID_DEVICE_REQUEST);
                    return;
                }
                let requestor_tid = u64::from(self.caller.original_thread().thread_id());
                let result =
                    self.source.target_request(&(), requestor_tid).dispatch_primary(self.caller);
                match hosted_file_owners::keep_or_ready(&mut self.kept_pump, result) {
                    Some(result) => result,
                    None => return,
                }
            }
        };
        match result {
            Err(status) if status == nt_status::NtStatus::DEVICE_BUSY => {}
            Err(status) => self.initial_status = Some(status.raw()),
            Ok(hosted_file_owners::DispatchResult::Returned {
                status, information, buffers, ..
            }) => {
                let (_, output) = buffers.into_parts();
                let terminal = self.terminal(status.raw(), information, output);
                self.entered = true;
                self.initial_status = Some(terminal.status);
                self.terminal = Some(terminal);
            }
            Ok(hosted_file_owners::DispatchResult::Outstanding { irp_id }) => {
                self.entered = true;
                self.initial_status = Some(STATUS_PENDING as i32);
                self.canonical_irp = Some(irp_id);
            }
        }
    }

    unsafe fn poll_provider(&mut self) {
        if !self.outstanding() {
            return;
        }
        let Some(irp) = self.canonical_irp else { return };
        let Some(completion) = completed_irp_exact(irp.raw()) else { return };
        assert_eq!(completion.client_id, IO_MANAGER_COMPONENT_ID);
        assert_eq!(completion.file_id, self.source.file_id().raw());
        assert_eq!(completion.device_id, self.source.device_id().raw());
        assert_eq!(completion.requestor_tid, u64::from(self.caller.original_thread().thread_id()));
        assert_eq!(completion.major, S::MAJOR);
        let mut output = Vec::new();
        if completion.status != STATUS_PENDING {
            let length = self
                .source
                .returned_bytes(completion.information)
                .filter(|length| *length <= self.source.output_length() as usize)
                .unwrap_or(0);
            if output.try_reserve_exact(length).is_err() {
                return;
            }
            output.resize(length, 0);
            let copied = crate::completion_retry::retried(copy_completed_irp_output_exact(
                irp.raw(),
                0,
                &mut output,
            ));
            if copied == Ok(0) && is_error(completion.status as i32) {
                output.clear();
            } else if copied != Ok(length) {
                return;
            }
        }
        let terminal = self.terminal(completion.status as i32, completion.information, output);
        self.terminal = Some(terminal);
    }

    unsafe fn publish_source(&mut self) {
        let terminal = self.terminal.as_ref().expect("provider terminal");
        let published =
            self.source.publish(terminal.status as u32, terminal.information, &terminal.output);
        if let Err(error) = published {
            self.initial_status = Some(error.status());
        }
        self.source_published = true;
    }

    /// Give up the terminal, the canonical request and the source, in that order. `stopped`
    /// says that the source never completed its IRP, because its driver is gone.
    unsafe fn retire_after_terminal(&mut self, stopped: bool) -> bool {
        if !self.terminal_retired {
            if self.terminal.is_none() || self.source.completion_finished() == stopped {
                return false;
            }
            self.terminal_retired = true;
        }
        if let Some(irp) = self.canonical_irp {
            if crate::completion_retry::retried(acknowledge_completed_irp(irp.raw())).is_err() {
                return false;
            }
            self.canonical_irp = None;
        }
        if !self.release_source((self.origin.pending() || self.origin.inline_held()) && !stopped) {
            return false;
        }
        !self.actor.is_held() || self.actor_release().is_ok()
    }

    unsafe fn advance_inline_held(&mut self) -> bool {
        let finished = self.source_released || self.source.completion_finished();
        let stopped = self.origin.stopped();
        if !finished && !stopped {
            return false;
        }
        if !self.retire_after_terminal(!finished) || !self.origin.retire_receipt() {
            return false;
        }
        self.origin.retire_inline_held(finished, stopped)
    }

    unsafe fn advance_ack(&mut self) -> bool {
        let ack = self.ack.as_ref().expect("retained File forward ACK");
        if ack.reply_entered {
            let acknowledged = runtime::reconcile_retained_service_reply(
                ack.route, ack.dispatch, ack.reply, ack.token,
            )
            .expect("File forward ACK Reply identity");
            if !acknowledged {
                return false;
            }
            runtime::retire_stopped_acknowledged_retained_service(
                ack.route, ack.dispatch, ack.reply, ack.token,
            )
            .expect("File forward ACK Reply retirement");
            return true;
        }
        if !self.retire_after_terminal(false) {
            return false;
        }
        let ack = self.ack.as_mut().expect("retained File forward ACK");
        ack.reply_entered = true;
        let _ = runtime::wake_query_path_service(ack.route, ack.dispatch, ack.reply, ack.token, 0);
        false
    }

    unsafe fn advance_stopped_source(&mut self) -> bool {
        if !self.origin.release_prepared() {
            return false;
        }
        self.cancel_provider();
        self.poll_provider();
        let finished = self.source_released || self.source.completion_finished();
        self.retire_after_terminal(!finished) && self.origin.retire_receipt()
    }

    unsafe fn advance_pending(&mut self) -> bool {
        if self.origin.stopped() {
            return self.origin.may_discard() && self.advance_stopped_source();
        }
        if !self.origin.armed() {
            return false;
        }
        self.poll_provider();
        if self.cancel_due && self.outstanding() {
            self.cancel_provider();
            self.poll_provider();
        }
        if self.terminal.is_none() {
            return false;
        }
        // The source's memory is written under its pool lock: wait until no thread holds it.
        if !self.source_published && !hosted_instance_pool_quiescent(self.source_instance.exec_pool_va) {
            return false;
        }
        if !self.source_published {
            self.publish_source();
        }
        if self.origin.held() && self.source.completion_finished() {
            self.origin.acknowledge_held_completion();
        }
        if !self.origin.completed() {
            let command = self
                .source
                .completion_command(self.origin.token)
                .expect("pending File forward completion owner");
            if !self.origin.begin_terminal(command) {
                return false;
            }
        }
        self.retire_after_terminal(false) && self.origin.retire_receipt()
    }

    unsafe fn advance(&mut self, handler: *mut ExecNtHandler) -> bool {
        if self.origin.inline_held() {
            return self.advance_inline_held();
        }
        if self.ack.is_some() {
            return self.advance_ack();
        }
        if self.origin.pending() {
            return self.advance_pending();
        }
        let HostedForwardOrigin { route, dispatch, reply, token, .. } = self.origin;
        if self.origin.reply_entered {
            let acknowledged =
                runtime::reconcile_retained_service_reply(route, dispatch, reply, token)
                    .expect("File forward Reply identity");
            if !acknowledged || self.entered || !self.release_unentered_owners() {
                return false;
            }
            runtime::retire_stopped_acknowledged_retained_service(route, dispatch, reply, token)
                .expect("rejected File forward retirement");
            return true;
        }
        if runtime::retained_service_cancelled(route, dispatch, reply, token) {
            // A kept pump is an entered, uninterruptible dispatch: wait for its return (#420).
            if self.kept_pump.is_some() {
                return false;
            }
            if self.entered {
                return self.advance_stopped_source();
            }
            if !self.release_unentered_owners() {
                return false;
            }
            runtime::acknowledge_retained_service_cancellation(route, dispatch, reply, token)
                .expect("unentered File forward cancellation");
            return true;
        }
        if self.kept_pump.is_some() {
            // The kept pump's own turn: collect it, with no lane preparation repeated (#420).
            self.dispatch_provider(handler);
            if self.kept_pump.is_some() {
                return false;
            }
        }
        if self.initial_status.is_none() {
            if !self.provider_dispatch_ready() {
                return false;
            }
            match self.source.completion_command(token) {
                Ok(command) => match self.origin.prepare_lane(command) {
                    SourceCompletionPreparation::Ready => self.dispatch_provider(handler),
                    SourceCompletionPreparation::KnownRejected(status) => {
                        self.initial_status = Some(status as i32)
                    }
                    SourceCompletionPreparation::InProgress
                    | SourceCompletionPreparation::RetainedUncertain => return false,
                },
                Err(error) => self.initial_status = Some(error.status()),
            }
        }
        self.reply_to_source()
    }

    /// Tell the source what became of its call, once that is known.
    unsafe fn reply_to_source(&mut self) -> bool {
        let Some(status) = self.initial_status else { return false };
        self.poll_provider();
        let finished_early = self.terminal.is_some() && self.source.always_pends();
        let disposition = if status as u32 == STATUS_PENDING || finished_early {
            HostedForwardDispatchReply::Pending
        } else {
            if self.terminal.is_some() && !hosted_instance_pool_quiescent(self.source_instance.exec_pool_va) {
                return false;
            }
            if !self.origin.release_prepared() {
                return false;
            }
            if self.terminal.is_some() {
                self.publish_source();
                HostedForwardDispatchReply::InlineTerminal(
                    self.initial_status.expect("published status"),
                )
            } else {
                HostedForwardDispatchReply::Rejected(status)
            }
        };
        self.origin.reply_dispatch(disposition, self.source_published);
        if self.outstanding() && self.source.always_pends() {
            // The terminal takes a lane that is free then.
            let _ = self.origin.release_prepared();
        }
        false
    }
}

unsafe fn redrive_one<S: FileForwardSource>(
    handler: *mut ExecNtHandler,
    nested_ready_only: bool,
) -> bool {
    let _durable = crate::allocator::enter_durable();
    let count = forwards::<S>().work.len();
    if count == 0 {
        return false;
    }
    let start = forwards::<S>().cursor % count;
    let eligible = (0..count).map(|step| (start + step) % count).find(|index| {
        !forwards::<S>().is_executing(*index)
            && forwards::<S>().work[*index]
                .as_ref()
                .is_some_and(|work| !nested_ready_only || work.ready_for_nested_step())
    });
    let Some(index) = eligible else { return false };
    if forwards::<S>().executing.try_reserve(1).is_err() {
        return false;
    }
    let mut work = forwards::<S>().work[index].take().expect("eligible File forward");
    let row = Executing {
        index,
        source_instance: work.source_instance,
        identity: work.source.source_identity(),
        source_pin_owned: work.source.source_pin_owned(),
    };
    forwards::<S>().executing.push(row);
    forwards::<S>().cursor = index + 1;
    let before = work.progress();
    let done = work.advance(handler);
    let progressed = HostedForwardWorkProgress::advanced(before, work.progress(), done);
    if !done {
        forwards::<S>().work[index] = Some(work);
    }
    let finished = forwards::<S>().executing.pop();
    assert_eq!(finished.map(|row| row.index), Some(index));
    progressed
}

pub(super) unsafe fn redrive<S: FileForwardSource>(handler: *mut ExecNtHandler) {
    let _ = redrive_one::<S>(handler, false);
}

pub(super) unsafe fn nested_work_ready<S: FileForwardSource>() -> bool {
    let table = forwards::<S>();
    table.work.iter().enumerate().any(|(index, row)| {
        !table.is_executing(index)
            && row.as_ref().is_some_and(|work| work.ready_for_nested_step())
    })
}

pub(super) unsafe fn redrive_nested_ready<S: FileForwardSource>(
    handler: *mut ExecNtHandler,
) -> bool {
    let attempts = forwards::<S>().work.len();
    crate::service_sec_image::nested_ready_pass(attempts, || redrive_one::<S>(handler, true))
}

/// The row that a further Call of the source names, if that Call is from the same caller on the
/// same route.
unsafe fn called_row<S: FileForwardSource>(
    ch: &crate::spawn_hosts::PumpChannel,
    reply_cap: u64,
    caller_badge: u64,
    source_irp: u64,
    token: Option<u64>,
) -> Result<&'static mut Work<S>, i32> {
    let (_, source_instance) =
        instance_for_pump_channel(ch, reply_cap).ok_or(STATUS_INVALID_HANDLE)?;
    hosted_driver_pump_caller_tcb(ch, reply_cap, caller_badge).ok_or(STATUS_INVALID_HANDLE)?;
    let index =
        source_row::<S>(source_instance, source_irp, token).ok_or(STATUS_INVALID_HANDLE)?;
    if forwards::<S>().is_executing(index) {
        return Err(DEVICE_BUSY);
    }
    let work = forwards::<S>().work[index].as_mut().ok_or(STATUS_INVALID_HANDLE)?;
    if crate::provider_registry_caller::resolve(ch) != Ok(work.caller)
        || runtime::channel_route(ch).ok().flatten() != Some(work.origin.route)
        || work.source.completion_command(work.origin.token).is_err()
    {
        return Err(STATUS_INVALID_HANDLE);
    }
    Ok(work)
}

/// Arm terminal delivery only after the exact source consumed its pending dispatch Reply.
pub(super) unsafe fn arm_pending<S: FileForwardSource>(
    ch: &crate::spawn_hosts::PumpChannel,
    reply_cap: u64,
    caller_badge: u64,
    source_irp: u64,
    token: u64,
) -> i32 {
    called_row::<S>(ch, reply_cap, caller_badge, source_irp, Some(token))
        .and_then(|work| work.origin.arm(token))
        .err()
        .unwrap_or(STATUS_SUCCESS)
}

/// The source's completion routine kept the IRP. The row stays until the source completes it.
pub(super) unsafe fn acknowledge_held<S: FileForwardSource>(
    ch: &crate::spawn_hosts::PumpChannel,
    reply_cap: u64,
    caller_badge: u64,
    source_irp: u64,
    token: u64,
) -> i32 {
    called_row::<S>(ch, reply_cap, caller_badge, source_irp, Some(token))
        .and_then(|work| {
            if work.ack.is_some() || work.terminal.is_none() {
                return Err(STATUS_INVALID_HANDLE);
            }
            work.origin.hold_inline(token)
        })
        .err()
        .unwrap_or(STATUS_SUCCESS)
}

/// The source no longer wants a request that it passed on. Whether the provider still had it.
unsafe fn cancel<S: FileForwardSource>(
    ch: &crate::spawn_hosts::PumpChannel,
    reply_cap: u64,
    caller_badge: u64,
    source_irp: u64,
) -> Result<bool, i32> {
    let (_, source_instance) =
        instance_for_pump_channel(ch, reply_cap).ok_or(STATUS_INVALID_HANDLE)?;
    hosted_driver_pump_caller_tcb(ch, reply_cap, caller_badge).ok_or(STATUS_INVALID_HANDLE)?;
    let Some(index) = source_row::<S>(source_instance, source_irp, None) else {
        return Ok(false);
    };
    let Some(work) = forwards::<S>().work[index].as_mut() else {
        return Ok(false);
    };
    if !work.outstanding() || work.cancel_due {
        return Ok(false);
    }
    work.cancel_due = true;
    Ok(true)
}

/// The source completed its IRP inline. `None` keeps this Call until the row has retired.
pub(super) unsafe fn acknowledge<S: FileForwardSource>(
    ch: &crate::spawn_hosts::PumpChannel,
    reply_cap: u64,
    caller_badge: u64,
    source_irp: u64,
) -> Option<i32> {
    let work = match called_row::<S>(ch, reply_cap, caller_badge, source_irp, None) {
        Ok(work) => work,
        Err(status) => return Some(status),
    };
    if work.ack.is_some()
        || !work.origin.reply_entered
        || work.terminal.is_none()
        || !work.source.completion_finished()
    {
        return Some(STATUS_INVALID_DEVICE_REQUEST);
    }
    let HostedForwardOrigin { route, dispatch, reply, token, .. } = work.origin;
    let acknowledged = runtime::reconcile_retained_service_reply(route, dispatch, reply, token);
    if !matches!(acknowledged, Ok(true)) {
        return Some(DEVICE_BUSY);
    }
    let Ok(ack_dispatch) = runtime::dispatch(route) else {
        return Some(STATUS_INVALID_HANDLE);
    };
    let Ok(ack_reply) = runtime::current_reply(route) else {
        return Some(STATUS_INVALID_HANDLE);
    };
    let Ok(ack_token) = runtime::next_service_wait_token() else {
        return Some(INSUFFICIENT_RESOURCES);
    };
    runtime::retire_stopped_acknowledged_retained_service(route, dispatch, reply, token)
        .expect("ACK original File forward Reply retirement");
    runtime::park_retained_service(route, ack_token)
        .expect("ACK File forward Call admission after original retirement");
    work.ack = Some(RetainedAck {
        route,
        dispatch: ack_dispatch,
        reply: ack_reply,
        token: ack_token,
        reply_entered: false,
    });
    None
}

/// The Calls that a source makes about one kind of forwarded request.
pub(super) unsafe fn service<S: FileForwardSource>(
    ch: &crate::spawn_hosts::PumpChannel,
    reply_cap: u64,
    badge: u64,
    operation: u64,
    address: u64,
    irp: u64,
) -> Option<(i32, bool)> {
    let status = match operation {
        1 => submit::<S>(ch, irp, address, badge, reply_cap)?,
        2 if irp == 0 => acknowledge::<S>(ch, reply_cap, badge, address)?,
        3 => arm_pending::<S>(ch, reply_cap, badge, address, irp),
        4 => acknowledge_held::<S>(ch, reply_cap, badge, address, irp),
        5 if irp == 0 => {
            return Some(match cancel::<S>(ch, reply_cap, badge, address) {
                Ok(cancelled) => (STATUS_SUCCESS, cancelled),
                Err(status) => (status, false),
            });
        }
        _ => STATUS_INVALID_PARAMETER,
    };
    Some((status, false))
}
