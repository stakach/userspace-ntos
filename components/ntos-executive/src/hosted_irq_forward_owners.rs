//! Durable root ownership for a source IRP accepted into a target IRQ lane.
//!
//! A root session is stack-local and may end while a target IRP is pending. These move-only rows
//! keep the canonical invocation, source capture, target pool pins and PM requestor together.
//! The broker never holds a table borrow while entering a provider or resuming a lane.

use super::*;
use super::super::hosted_forward_projection::ForwardProjection;
use nt_io_manager::detached_file_irp::{ExternalFileIrpOutcome, ExternalFileIrpResult};
use nt_io_manager::retained_read_forward::{
    PreparedReadForward, ReadCompletion, ReadForwardOutcome, ReadForwardResult,
    RetainedReadForward,
};
use core::ops::{Deref, DerefMut};

/// Prepublication ownership. The target has no dispatch token while this value exists, so each
/// refusal can be reconciled without inventing a target completion or a source ACK.
pub(super) struct UnpublishedRead {
    pub source: Option<hosted_read_capture::CapturedSourceRead>,
    pub requestor: Option<nt_process::native_handle::NativeIrpRequestorReference>,
    pub requestor_mode: nt_types::AccessMode,
    pub prepared: Option<nt_io_manager::detached_file_irp::PreparedExternalFileIrp>,
    pub completion_store: Option<hosted_file_dispatch::CapturedCompletionStore>,
    pub input: Option<hosted_irq_irp_pool::TargetIrpPoolPin>,
    pub output: Option<hosted_irq_irp_pool::TargetIrpPoolPin>,
    pub bank: Option<nt_hosted_runtime::HostedIrqIrpBank<hosted_irq_irp_pool::TargetIrpPoolPin>>,
    input_retired: bool,
    output_retired: bool,
}

impl UnpublishedRead {
    pub(super) fn new(
        source: hosted_read_capture::CapturedSourceRead,
        requestor: Option<nt_process::native_handle::NativeIrpRequestorReference>,
        requestor_mode: nt_types::AccessMode,
    ) -> Self {
        Self {
            source: Some(source), requestor, requestor_mode, prepared: None,
            completion_store: None,
            input: None, output: None, bank: None,
            input_retired: false, output_retired: false,
        }
    }

    /// Only a proved no-effect path may call this. It returns the same owner on any refusal;
    /// the caller must quarantine it rather than claim a retryable source reply.
    pub(super) unsafe fn rollback(&mut self) -> Result<(), nt_status::NtStatus> {
        if self.bank.as_ref().is_some_and(|bank| !bank.is_unpublished()) {
            return Err(nt_status::NtStatus::DEVICE_BUSY);
        }
        if let Some(prepared) = self.prepared.take() {
            if let Err(rejection) = io_manager_mut().discard_prepared_external_file_irp(prepared) {
                let (error, prepared) = rejection.into_parts();
                self.prepared = Some(prepared);
                return Err(error);
            }
        }
        if let Some(source) = self.source.as_mut() {
            source.rollback_unpublished_admitted().map_err(|error| nt_status::NtStatus(
                hosted_read_capture::CapturedSourceRead::refusal_status(error),
            ))?;
            self.source = None;
        }
        if let Some(reference) = self.requestor.as_mut() {
            crate::service_sec_image::with_provider_process_manager(|pm| reference.release(pm))
                .map_err(|status| nt_status::NtStatus(status as i32))?;
            self.requestor = None;
        }
        if let Some(bank) = self.bank.as_mut() {
            if !self.input_retired {
                bank.input_mut().retire_unpublished()?;
                self.input_retired = true;
            }
            if !self.output_retired {
                bank.output_mut().retire_unpublished()?;
                self.output_retired = true;
            }
        } else {
            if let Some(input) = self.input.as_mut() {
                input.retire_unpublished()?;
                self.input = None;
            }
            if let Some(output) = self.output.as_mut() {
                output.retire_unpublished()?;
                self.output = None;
            }
        }
        Ok(())
    }

    pub(super) fn retain_uncertain(&self) {
        if let Some(bank) = self.bank.as_ref() {
            if !self.input_retired { bank.input().retain_uncertain(); }
            if !self.output_retired { bank.output().retain_uncertain(); }
        } else {
            if let Some(input) = self.input.as_ref() { input.retain_uncertain(); }
            if let Some(output) = self.output.as_ref() { output.retain_uncertain(); }
        }
    }

    pub(super) fn into_forwarded(
        mut self,
        canonical: nt_io_manager::detached_file_irp::ExternalFileIrpInvocation,
        target_instance_index: usize,
        target_instance: DriverInstance,
        target_lane: nt_hosted_runtime::HostedIrqLaneIdentity,
        target_transaction: nt_hosted_runtime::HostedIrqTransaction,
    ) -> Result<ForwardedIrpOwners, (Self, nt_io_manager::detached_file_irp::ExternalFileIrpInvocation)> {
        if self.prepared.is_some() || self.input.is_some() || self.output.is_some()
            || self.source.is_none() || self.bank.is_none() || self.completion_store.is_none()
        {
            return Err((self, canonical));
        }
        let source = match self.source.take() {
            Some(source) => source,
            None => return Err((self, canonical)),
        };
        let bank = match self.bank.take() {
            Some(bank) => bank,
            None => {
                self.source = Some(source);
                return Err((self, canonical));
            }
        };
        Ok(ForwardedIrpOwners {
            source,
            bank,
            completion_store: self.completion_store.take().unwrap(),
            requestor: self.requestor.take(), requestor_mode: self.requestor_mode,
            canonical: Some(canonical), canonical_return: None, canonical_terminal: None,
            canonical_prepared: None, canonical_pending: None, canonical_output: None,
            read_prepared: None, read_retained: None, read_terminal: None,
            source_publication_attempted: false,
            source_completion_command: None,
            target_instance_index, target_instance, target_lane, target_transaction,
            source_released: false,
            input_retired: false, output_retired: false,
        })
    }
}

enum PendingCanonical {
    Waiting(nt_io_manager::detached_file_irp::RetainedExternalFileIrp),
    Prepared(nt_io_manager::detached_file_irp::ExternalFileIrpCompletionInvocation),
    Copy(nt_io_manager::detached_file_irp::ExternalFileIrpCopyReturn),
    CopyRunning {
        invocation: nt_io_manager::detached_file_irp::ExternalFileIrpCopyInvocation,
        ticket: nt_hosted_runtime::BackendTicket,
    },
    Acknowledgement(nt_io_manager::detached_file_irp::ExternalFileIrpCompletionReturn),
    AcknowledgementRunning {
        invocation: nt_io_manager::detached_file_irp::ExternalFileIrpAckInvocation,
        ticket: nt_hosted_runtime::BackendTicket,
    },
}

enum PendingPhaseAdvance {
    Prepared,
    Completed(bool),
}

pub(super) struct ForwardedIrpOwners {
    pub source: hosted_read_capture::CapturedSourceRead,
    pub bank: nt_hosted_runtime::HostedIrqIrpBank<hosted_irq_irp_pool::TargetIrpPoolPin>,
    pub completion_store: hosted_file_dispatch::CapturedCompletionStore,
    pub requestor: Option<nt_process::native_handle::NativeIrpRequestorReference>,
    pub requestor_mode: nt_types::AccessMode,
    pub canonical: Option<nt_io_manager::detached_file_irp::ExternalFileIrpInvocation>,
    pub canonical_return: Option<nt_io_manager::detached_file_irp::ExternalFileIrpReturn>,
    pub canonical_terminal: Option<nt_io_manager::detached_file_irp::ExternalFileIrpTerminal>,
    pub canonical_prepared: Option<nt_io_manager::detached_file_irp::PreparedExternalFileIrp>,
    canonical_pending: Option<PendingCanonical>,
    pub canonical_output: Option<ReadCompletion>,
    pub read_prepared: Option<PreparedReadForward>,
    pub read_retained: Option<RetainedReadForward>,
    pub read_terminal: Option<nt_io_manager::retained_read_forward::TerminalReadForward>,
    pub source_publication_attempted: bool,
    source_completion_command: Option<hosted_source_completion_lane::SourceCompletionCommand>,
    pub target_instance_index: usize,
    pub target_instance: DriverInstance,
    pub target_lane: nt_hosted_runtime::HostedIrqLaneIdentity,
    pub target_transaction: nt_hosted_runtime::HostedIrqTransaction,
    pub source_released: bool,
    pub input_retired: bool,
    pub output_retired: bool,
}

/// Keep the large move-only owner at a stable heap address while its small
/// retained-row header crosses nested callbacks. Reserve before the target
/// dispatch page is published so an allocation refusal is still no-effect.
pub(super) struct DurableForwardedOwners(Vec<ForwardedIrpOwners>);

impl DurableForwardedOwners {
    pub(super) fn try_new(owners: ForwardedIrpOwners) -> Result<Self, ForwardedIrpOwners> {
        let mut storage = Vec::new();
        if storage.try_reserve_exact(1).is_err() {
            return Err(owners);
        }
        storage.push(owners);
        Ok(Self(storage))
    }

    pub(super) fn into_inner(mut self) -> ForwardedIrpOwners {
        self.0.pop().expect("durable forwarded owner has one row")
    }
}

impl Deref for DurableForwardedOwners {
    type Target = ForwardedIrpOwners;

    fn deref(&self) -> &Self::Target {
        &self.0[0]
    }
}

impl DerefMut for DurableForwardedOwners {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0[0]
    }
}

impl ForwardedIrpOwners {
    /// The same canonical NotEntered transition applies before publication and after an exact
    /// acknowledged target NoEntry. The physical source and bank have different release gates.
    unsafe fn finish_not_entered_canonical(
        &mut self,
        status: nt_status::NtStatus,
    ) -> Result<(), nt_status::NtStatus> {
        if self.canonical_return.is_some() || self.canonical_terminal.is_some()
            || self.canonical_pending.is_some() || self.canonical_output.is_some()
            || self.read_prepared.is_some() || self.read_retained.is_some()
            || self.read_terminal.is_some()
        {
            return Err(nt_status::NtStatus::DEVICE_BUSY);
        }
        if let Some(invocation) = self.canonical.take() {
            let returned = invocation.returned(ExternalFileIrpOutcome::NotEntered { status });
            match io_manager_mut().finish_external_file_irp(returned) {
                Ok(ExternalFileIrpResult::NotEntered { prepared, .. }) => {
                    self.canonical_prepared = Some(prepared);
                }
                Ok(ExternalFileIrpResult::NotAdmitted { prepared }) => {
                    self.canonical_prepared = Some(prepared);
                    return Err(nt_status::NtStatus::INVALID_DEVICE_REQUEST);
                }
                Ok(ExternalFileIrpResult::Pending(retained))
                | Ok(ExternalFileIrpResult::Indeterminate { retained, .. }) => {
                    self.canonical_pending = Some(PendingCanonical::Waiting(retained));
                    return Err(nt_status::NtStatus::DEVICE_BUSY);
                }
                Ok(ExternalFileIrpResult::Returned(terminal)) => {
                    self.canonical_terminal = Some(terminal);
                    return Err(nt_status::NtStatus::DEVICE_BUSY);
                }
                Err(rejection) => {
                    let (error, returned) = rejection.into_parts();
                    self.canonical_return = Some(returned);
                    return Err(error);
                }
            }
        }
        if let Some(prepared) = self.canonical_prepared.take() {
            if let Err(rejection) = io_manager_mut().discard_prepared_external_file_irp(prepared) {
                let (error, prepared) = rejection.into_parts();
                self.canonical_prepared = Some(prepared);
                return Err(error);
            }
        }
        Ok(())
    }

    /// A target that genuinely returned STATUS_PENDING has entered the canonical manager, but
    /// has produced no source-visible terminal. The retained canonical, source and pool owners
    /// stay together until an independently authenticated target completion arrives.
    pub(super) fn settle_pending_read(&mut self) -> Result<(), nt_status::NtStatus> {
        if self.source_publication_attempted || self.read_terminal.is_some()
            || self.canonical_return.is_some() || self.canonical_terminal.is_some()
            || self.canonical_prepared.is_some() || self.canonical_pending.is_some()
            || self.canonical_output.is_some() || self.read_prepared.is_some()
            || self.read_retained.is_some()
        {
            return Err(nt_status::NtStatus::DEVICE_BUSY);
        }
        let Some(invocation) = self.canonical.take() else {
            return Err(nt_status::NtStatus::INVALID_HANDLE);
        };
        let returned = invocation.returned(ExternalFileIrpOutcome::Pending);
        match io_manager_mut().finish_external_file_irp(returned) {
            Ok(ExternalFileIrpResult::Pending(retained)) => {
                self.canonical_pending = Some(PendingCanonical::Waiting(retained));
                Ok(())
            }
            Ok(ExternalFileIrpResult::Indeterminate { retained, .. }) => {
                self.canonical_pending = Some(PendingCanonical::Waiting(retained));
                Err(nt_status::NtStatus::DEVICE_BUSY)
            }
            Ok(ExternalFileIrpResult::Returned(terminal)) => {
                self.canonical_terminal = Some(terminal);
                Err(nt_status::NtStatus::DEVICE_BUSY)
            }
            Ok(ExternalFileIrpResult::NotEntered { prepared, .. })
            | Ok(ExternalFileIrpResult::NotAdmitted { prepared }) => {
                self.canonical_prepared = Some(prepared);
                Err(nt_status::NtStatus::INVALID_DEVICE_REQUEST)
            }
            Err(rejection) => {
                let (error, returned) = rejection.into_parts();
                self.canonical_return = Some(returned);
                Err(error)
            }
        }
    }

    /// The normal provider pump has published the canonical completion. Move its
    /// retained Pending owner into a completion invocation exactly once, and keep
    /// that invocation in the same durable row until output/ACK can be settled.
    #[inline(never)]
    pub(super) fn prepare_pending_terminal(
        &mut self, status: u32, information: u64,
    ) -> Result<(), nt_status::NtStatus> {
        let Some(pending) = self.canonical_pending.take() else {
            return Err(nt_status::NtStatus::INVALID_HANDLE);
        };
        let completion = match pending {
            PendingCanonical::Prepared(completion) => completion,
            other @ (PendingCanonical::Copy(_)
                | PendingCanonical::CopyRunning { .. }
                | PendingCanonical::Acknowledgement(_)
                | PendingCanonical::AcknowledgementRunning { .. }) => {
                self.canonical_pending = Some(other);
                return Err(nt_status::NtStatus::DEVICE_BUSY);
            }
            PendingCanonical::Waiting(retained) => {
                if retained.is_indeterminate() {
                    self.canonical_pending = Some(PendingCanonical::Waiting(retained));
                    return Err(nt_status::NtStatus::DEVICE_BUSY);
                }
                match io_manager_mut().prepare_external_file_irp_completion(retained) {
                    Ok(completion) => completion,
                    Err(rejection) => {
                        let (error, retained) = rejection.into_parts();
                        self.canonical_pending = Some(PendingCanonical::Waiting(retained));
                        return Err(error);
                    }
                }
            }
        };
        let exact = completion.completion().status.raw() as u32 == status
            && completion.completion().information == information;
        self.canonical_pending = Some(PendingCanonical::Prepared(completion));
        if exact { Ok(()) } else { Err(nt_status::NtStatus::INVALID_DEVICE_REQUEST) }
    }

    /// Advance at most one copy chunk or one backend ACK per root pump. Every
    /// returned transport owner is kept in this row on refusal; only a real
    /// acknowledged canonical terminal may publish bytes to the source.
    #[inline(never)]
    pub(super) unsafe fn settle_pending_source_terminal(
        &mut self,
    ) -> Result<bool, nt_status::NtStatus> {
        if self.source_publication_attempted || self.canonical_output.is_some() {
            return Err(nt_status::NtStatus::DEVICE_BUSY);
        }
        // A route or physical completion-store replacement is a no-effect
        // refusal. The root keeps this row and quarantines it; it must never
        // retry against a newly registered provider.
        if !self.completion_store.current() {
            return Err(nt_status::NtStatus::DEVICE_NOT_CONNECTED);
        }
        match self.advance_pending_phase()? {
            PendingPhaseAdvance::Completed(progress) => Ok(progress),
            PendingPhaseAdvance::Prepared => {
                let pending = self.canonical_pending.take();
                match pending {
                    Some(PendingCanonical::Prepared(completion)) =>
                        self.settle_prepared_completion(completion),
                    other => {
                        self.canonical_pending = other;
                        Err(nt_status::NtStatus::INVALID_DEVICE_REQUEST)
                    }
                }
            }
        }
    }

    /// Select one retained canonical phase, replacing the large value in its
    /// durable owner before returning. The prepared copy/ACK phase runs only
    /// after this selector's stack frame has been released.
    #[inline(never)]
    unsafe fn advance_pending_phase(&mut self) -> Result<PendingPhaseAdvance, nt_status::NtStatus> {
        let Some(pending) = self.canonical_pending.take() else {
            return Err(nt_status::NtStatus::INVALID_HANDLE);
        };
        match pending {
            PendingCanonical::Waiting(retained) => {
                self.canonical_pending = Some(PendingCanonical::Waiting(retained));
                return Err(nt_status::NtStatus::PENDING);
            }
            PendingCanonical::Copy(returned) => self.retry_pending_copy(returned),
            PendingCanonical::CopyRunning { invocation, ticket } =>
                self.collect_pending_copy(invocation, ticket),
            PendingCanonical::Prepared(completion) => {
                self.canonical_pending = Some(PendingCanonical::Prepared(completion));
                Ok(PendingPhaseAdvance::Prepared)
            }
            PendingCanonical::Acknowledgement(returned) => self.retry_pending_ack(returned),
            PendingCanonical::AcknowledgementRunning { invocation, ticket } =>
                self.collect_pending_ack(invocation, ticket),
        }
    }

    #[inline(never)]
    unsafe fn retry_pending_copy(
        &mut self,
        returned: nt_io_manager::detached_file_irp::ExternalFileIrpCopyReturn,
    ) -> Result<PendingPhaseAdvance, nt_status::NtStatus> {
        if matches!(returned.outcome(),
            nt_io_manager::detached_file_irp::ExternalFileIrpCopyOutcome::Indeterminate { .. })
        {
            self.canonical_pending = Some(PendingCanonical::Copy(returned));
            return Err(nt_status::NtStatus::DEVICE_BUSY);
        }
        let copy = match hosted_file_dispatch::copy_kept_exact(
            returned.retry(), self.completion_store) {
            hosted_file_dispatch::KeptControl::Returned(copy) => copy,
            hosted_file_dispatch::KeptControl::Pending { invocation, ticket } => {
                self.canonical_pending = Some(PendingCanonical::CopyRunning { invocation, ticket });
                return Err(nt_status::NtStatus::PENDING);
            }
        };
        match io_manager_mut().finish_external_file_irp_copy(copy) {
            Ok(completion) => {
                self.canonical_pending = Some(PendingCanonical::Prepared(completion));
                Ok(PendingPhaseAdvance::Prepared)
            }
            Err(rejection) => {
                let (_, returned) = rejection.into_parts();
                self.canonical_pending = Some(PendingCanonical::Copy(returned));
                Err(nt_status::NtStatus::PENDING)
            }
        }
    }

    #[inline(never)]
    unsafe fn collect_pending_copy(
        &mut self,
        invocation: nt_io_manager::detached_file_irp::ExternalFileIrpCopyInvocation,
        ticket: nt_hosted_runtime::BackendTicket,
    ) -> Result<PendingPhaseAdvance, nt_status::NtStatus> {
        let copy = match hosted_backend_pumps::collect(ticket) {
            hosted_backend_pumps::BackendCollected::Pending(ticket) => {
                self.canonical_pending = Some(PendingCanonical::CopyRunning { invocation, ticket });
                return Err(nt_status::NtStatus::PENDING);
            }
            hosted_backend_pumps::BackendCollected::Collected(result, output) =>
                hosted_file_dispatch::copy_collected(invocation, result, &output),
        };
        match io_manager_mut().finish_external_file_irp_copy(copy) {
            Ok(completion) => {
                self.canonical_pending = Some(PendingCanonical::Prepared(completion));
                Ok(PendingPhaseAdvance::Prepared)
            }
            Err(rejection) => {
                let (_, returned) = rejection.into_parts();
                let uncertain = matches!(returned.outcome(),
                    nt_io_manager::detached_file_irp::ExternalFileIrpCopyOutcome::Indeterminate { .. });
                self.canonical_pending = Some(PendingCanonical::Copy(returned));
                Err(if uncertain { nt_status::NtStatus::DEVICE_BUSY }
                    else { nt_status::NtStatus::PENDING })
            }
        }
    }

    #[inline(never)]
    unsafe fn retry_pending_ack(
        &mut self,
        returned: nt_io_manager::detached_file_irp::ExternalFileIrpCompletionReturn,
    ) -> Result<PendingPhaseAdvance, nt_status::NtStatus> {
        let acknowledgement = match returned.retry() {
            Ok(invocation) => match hosted_file_dispatch::acknowledge_kept_exact(
                invocation, self.completion_store) {
                hosted_file_dispatch::KeptControl::Returned(returned) => returned,
                hosted_file_dispatch::KeptControl::Pending { invocation, ticket } => {
                    self.canonical_pending = Some(PendingCanonical::AcknowledgementRunning {
                        invocation, ticket,
                    });
                    return Err(nt_status::NtStatus::PENDING);
                }
            },
            Err(returned) => return self.finish_pending_acknowledgement(returned)
                .map(PendingPhaseAdvance::Completed),
        };
        self.finish_pending_acknowledgement(acknowledgement)
            .map(PendingPhaseAdvance::Completed)
    }

    #[inline(never)]
    unsafe fn collect_pending_ack(
        &mut self,
        invocation: nt_io_manager::detached_file_irp::ExternalFileIrpAckInvocation,
        ticket: nt_hosted_runtime::BackendTicket,
    ) -> Result<PendingPhaseAdvance, nt_status::NtStatus> {
        let acknowledgement = match hosted_backend_pumps::collect(ticket) {
            hosted_backend_pumps::BackendCollected::Pending(ticket) => {
                self.canonical_pending = Some(PendingCanonical::AcknowledgementRunning {
                    invocation, ticket,
                });
                return Err(nt_status::NtStatus::PENDING);
            }
            hosted_backend_pumps::BackendCollected::Collected(result, output) =>
                hosted_file_dispatch::acknowledge_collected(invocation, result, &output),
        };
        self.finish_pending_acknowledgement(acknowledgement)
            .map(PendingPhaseAdvance::Completed)
    }

    /// Copy or ACK one prepared canonical completion after the retained phase
    /// has been selected. Keep its large invocation locals out of the phase
    /// selector's root stack frame.
    #[inline(never)]
    unsafe fn settle_prepared_completion(
        &mut self,
        completion: nt_io_manager::detached_file_irp::ExternalFileIrpCompletionInvocation,
    ) -> Result<bool, nt_status::NtStatus> {
        let information = completion.completion().information;
        if information > u64::from(self.source.read().length())
            || usize::try_from(information).ok() != Some(completion.capture_len())
        {
            self.canonical_pending = Some(PendingCanonical::Prepared(completion));
            return Err(nt_status::NtStatus::INVALID_DEVICE_REQUEST);
        }
        if !completion.capture_complete() {
            return self.start_prepared_copy(completion);
        }
        self.start_prepared_ack(completion)
    }

    #[inline(never)]
    unsafe fn start_prepared_copy(
        &mut self,
        completion: nt_io_manager::detached_file_irp::ExternalFileIrpCompletionInvocation,
    ) -> Result<bool, nt_status::NtStatus> {
        let copy = match io_manager_mut().begin_external_file_irp_copy(completion, 4096) {
            Ok(copy) => copy,
            Err(rejection) => {
                let (error, completion) = rejection.into_parts();
                self.canonical_pending = Some(PendingCanonical::Prepared(completion));
                return Err(error);
            }
        };
        let returned = match hosted_file_dispatch::copy_kept_exact(
            copy, self.completion_store) {
            hosted_file_dispatch::KeptControl::Returned(returned) => returned,
            hosted_file_dispatch::KeptControl::Pending { invocation, ticket } => {
                self.canonical_pending = Some(PendingCanonical::CopyRunning { invocation, ticket });
                return Err(nt_status::NtStatus::PENDING);
            }
        };
        match io_manager_mut().finish_external_file_irp_copy(returned) {
            Ok(completion) => {
                self.canonical_pending = Some(PendingCanonical::Prepared(completion));
                Ok(false)
            }
            Err(rejection) => {
                let (_, returned) = rejection.into_parts();
                self.canonical_pending = Some(PendingCanonical::Copy(returned));
                Err(nt_status::NtStatus::PENDING)
            }
        }
    }

    #[inline(never)]
    unsafe fn start_prepared_ack(
        &mut self,
        completion: nt_io_manager::detached_file_irp::ExternalFileIrpCompletionInvocation,
    ) -> Result<bool, nt_status::NtStatus> {
        let invocation = match io_manager_mut()
            .begin_external_file_irp_acknowledgement(completion)
        {
            Ok(invocation) => invocation,
            Err(rejection) => {
                let (error, completion) = rejection.into_parts();
                self.canonical_pending = Some(PendingCanonical::Prepared(completion));
                return Err(error);
            }
        };
        let acknowledgement = match hosted_file_dispatch::acknowledge_kept_exact(
            invocation, self.completion_store) {
            hosted_file_dispatch::KeptControl::Returned(returned) => returned,
            hosted_file_dispatch::KeptControl::Pending { invocation, ticket } => {
                self.canonical_pending = Some(PendingCanonical::AcknowledgementRunning {
                    invocation, ticket,
                });
                return Err(nt_status::NtStatus::PENDING);
            }
        };
        // The backend ACK is a separate physical effect. Its result is retained
        // until manager retirement certifies it; status alone never clears a row.
        self.finish_pending_acknowledgement(acknowledgement)
    }

    unsafe fn finish_pending_acknowledgement(
        &mut self,
        acknowledgement: nt_io_manager::detached_file_irp::ExternalFileIrpCompletionReturn,
    ) -> Result<bool, nt_status::NtStatus> {
        let (receipt, buffers) = match io_manager_mut()
            .finish_external_file_irp_completion(acknowledgement)
        {
            Ok(retired) => retired,
            Err(rejection) => {
                let (_, returned) = rejection.into_parts();
                let uncertain = matches!(returned.acknowledgement(),
                    nt_io_manager::detached_file_irp::ExternalFileIrpAcknowledgement::Indeterminate { .. });
                self.canonical_pending = Some(PendingCanonical::Acknowledgement(returned));
                return Err(if uncertain { nt_status::NtStatus::DEVICE_BUSY }
                    else { nt_status::NtStatus::PENDING });
            }
        };
        let status = receipt.completion().status.raw() as u32;
        let information = receipt.completion().information;
        let (_, mut output) = buffers.into_parts();
        let exact = receipt.backend_acknowledged()
            && usize::try_from(information).is_ok_and(|length| length <= output.len())
            && information <= u64::from(self.source.read().length());
        if exact { output.truncate(information as usize); }
        self.canonical_output = Some(ReadCompletion::from_owned(status, information, output));
        if !exact {
            return Err(nt_status::NtStatus::INVALID_DEVICE_REQUEST);
        }
        self.publish_canonical_output_to_source(status, information)?;
        Ok(true)
    }

    /// The source's initial Pending reply has already been acknowledged. Drive
    /// its exact native completion command in a separate worker and retain that
    /// worker's continuation across a suspended or yielded callback. The command
    /// is recorded before any native unwind effect can occur.
    #[inline(never)]
    pub(super) unsafe fn drive_pending_source_completion(
        &mut self, token: u64,
    ) -> hosted_source_completion_lane::SourceCompletionDispatch {
        use hosted_source_completion_lane::{SourceCompletionDispatch as Dispatch,
            SourceCompletionPreparation as Preparation};
        let Ok(command) = self.source.completion_command(token) else {
            return Dispatch::Uncertain;
        };
        let index = match command.allocation.owner {
            nt_io_manager::source_irp_ledger::SourceIrpOwner::HostedDriver(index)
            | nt_io_manager::source_irp_ledger::SourceIrpOwner::HostedCaller(index) => index,
            nt_io_manager::source_irp_ledger::SourceIrpOwner::Win32k =>
                return Dispatch::Uncertain,
        };
        if self.source_completion_command.is_none() {
            match hosted_source_completion_lane::prepare(index, command) {
                Preparation::Ready => self.source_completion_command = Some(command),
                Preparation::InProgress => return Dispatch::Suspended,
                Preparation::KnownRejected(_) => return Dispatch::NotEntered,
                Preparation::RetainedUncertain => return Dispatch::Uncertain,
            }
        } else if self.source_completion_command != Some(command) {
            return Dispatch::Uncertain;
        }
        match hosted_source_completion_lane::dispatch(index, command) {
            Dispatch::Suspended => hosted_source_completion_lane::poll(index, command),
            other => other,
        }
    }

    /// Release only the exact completed source worker, leaving the physical
    /// source and target owners in this row until the root's phase-2 policy and
    /// target retirement both succeed.
    pub(super) unsafe fn acknowledge_pending_source_lane(&mut self) -> bool {
        let Some(command) = self.source_completion_command else { return false };
        let index = match command.allocation.owner {
            nt_io_manager::source_irp_ledger::SourceIrpOwner::HostedDriver(index)
            | nt_io_manager::source_irp_ledger::SourceIrpOwner::HostedCaller(index) => index,
            nt_io_manager::source_irp_ledger::SourceIrpOwner::Win32k => return false,
        };
        if !hosted_source_completion_lane::acknowledge(index, command) { return false; }
        self.source_completion_command = None;
        true
    }

    /// The target page was never published or entered. Reconcile the begun canonical IRP as
    /// NotEntered and discard its preparation, then release every independently pinned owner.
    /// A refusal retains this whole object for quarantine; the caller must not turn it into a
    /// retryable source reply or silently drop it.
    pub(super) unsafe fn rollback_unpublished_read(
        &mut self,
        status: nt_status::NtStatus,
    ) -> Result<(), nt_status::NtStatus> {
        if !self.bank.is_unpublished()
            || self.source_publication_attempted || self.read_terminal.is_some()
            || self.canonical_return.is_some() || self.canonical_terminal.is_some()
            || self.canonical_pending.is_some() || self.canonical_output.is_some()
            || self.read_prepared.is_some() || self.read_retained.is_some()
        {
            return Err(nt_status::NtStatus::DEVICE_BUSY);
        }
        self.finish_not_entered_canonical(status)?;
        if !self.source_released {
            self.source.rollback_unpublished_admitted().map_err(|error| nt_status::NtStatus(
                hosted_read_capture::CapturedSourceRead::refusal_status(error),
            ))?;
            self.source_released = true;
        }
        if let Some(reference) = self.requestor.as_mut() {
            crate::service_sec_image::with_provider_process_manager(|pm| reference.release(pm))
                .map_err(|status| nt_status::NtStatus(status as i32))?;
            self.requestor = None;
        }
        if !self.input_retired {
            self.bank.input_mut().retire_unpublished()?;
            self.input_retired = true;
        }
        if !self.output_retired {
            self.bank.output_mut().retire_unpublished()?;
            self.output_retired = true;
        }
        Ok(())
    }

    /// The acknowledged target page reports a typed NoEntry, so the published dispatch had no
    /// MajorFunction effect. Reconcile the canonical invocation as NotEntered, consume the
    /// already accepted source pin once, and retire both exact target pool allocations. A failed
    /// step leaves this row available for quarantine rather than issuing a retryable refusal.
    pub(super) unsafe fn rollback_published_no_entry(
        &mut self,
        dispatch: nt_hosted_runtime::HostedIrqArenaToken,
        status: nt_status::NtStatus,
    ) -> Result<(), nt_status::NtStatus> {
        if !self.bank.matches_acknowledged_dispatch(dispatch)
            || self.source_publication_attempted || self.read_terminal.is_some()
            || self.canonical_return.is_some() || self.canonical_terminal.is_some()
            || self.canonical_pending.is_some() || self.canonical_output.is_some()
            || self.read_prepared.is_some() || self.read_retained.is_some()
        {
            return Err(nt_status::NtStatus::DEVICE_BUSY);
        }
        self.finish_not_entered_canonical(status)?;
        if !self.source_released {
            self.source.rollback_published_no_entry().map_err(|error| nt_status::NtStatus(
                hosted_read_capture::CapturedSourceRead::refusal_status(error),
            ))?;
            self.source_released = true;
        }
        if let Some(reference) = self.requestor.as_mut() {
            crate::service_sec_image::with_provider_process_manager(|pm| reference.release(pm))
                .map_err(|status| nt_status::NtStatus(status as i32))?;
            self.requestor = None;
        }
        if !self.input_retired {
            self.bank.input_mut().retire_after_no_entry()?;
            self.input_retired = true;
        }
        if !self.output_retired {
            self.bank.output_mut().retire_after_no_entry()?;
            self.output_retired = true;
        }
        Ok(())
    }

    /// Settle a real target return through the canonical I/O Manager before the source IRP can
    /// observe its bytes. Each refusal keeps its move-only owner in this durable row; no source
    /// publication is retried after an uncertain write or callback-free admission.
    pub(super) unsafe fn settle_inline_read(
        &mut self,
        status: u32,
        information: u64,
    ) -> Result<(), nt_status::NtStatus> {
        if self.source_publication_attempted || self.read_terminal.is_some()
            || self.canonical_return.is_some() || self.canonical_terminal.is_some()
            || self.canonical_prepared.is_some() || self.canonical_pending.is_some()
            || self.read_retained.is_some()
        {
            return Err(nt_status::NtStatus::DEVICE_BUSY);
        }
        if self.canonical_output.is_none() {
            let Some(mut invocation) = self.canonical.take() else {
                return Err(nt_status::NtStatus::INVALID_HANDLE);
            };
            let (_, output) = invocation.buffers_mut().split();
            if status == nt_status::NtStatus::PENDING.raw() as u32
                || information > output.len() as u64
                || information > u64::from(self.source.read().length())
            {
                self.canonical = Some(invocation);
                return Err(nt_status::NtStatus::INVALID_DEVICE_REQUEST);
            }
            if let Err(error) = self.bank.output().copy_output(output) {
                self.canonical = Some(invocation);
                return Err(error);
            }
            let returned = invocation.returned(ExternalFileIrpOutcome::Returned {
                status: nt_status::NtStatus(status as i32), information, file_context: None,
            });
            let terminal = match io_manager_mut().finish_external_file_irp(returned) {
                Ok(ExternalFileIrpResult::Returned(terminal)) => terminal,
                Ok(ExternalFileIrpResult::Pending(retained))
                | Ok(ExternalFileIrpResult::Indeterminate { retained, .. }) => {
                    self.canonical_pending = Some(PendingCanonical::Waiting(retained));
                    return Err(nt_status::NtStatus::DEVICE_BUSY);
                }
                Ok(ExternalFileIrpResult::NotEntered { prepared, .. })
                | Ok(ExternalFileIrpResult::NotAdmitted { prepared }) => {
                    self.canonical_prepared = Some(prepared);
                    return Err(nt_status::NtStatus::INVALID_DEVICE_REQUEST);
                }
                Err(rejection) => {
                    let (error, returned) = rejection.into_parts();
                    self.canonical_return = Some(returned);
                    return Err(error);
                }
            };
            if terminal.completion().status.raw() as u32 != status
                || terminal.completion().information != information
            {
                self.canonical_terminal = Some(terminal);
                return Err(nt_status::NtStatus::INVALID_DEVICE_REQUEST);
            }
            let (_, buffers) = match io_manager_mut().retire_external_file_irp_terminal(terminal) {
                Ok(retired) => retired,
                Err(rejection) => {
                    let (error, terminal) = rejection.into_parts();
                    self.canonical_terminal = Some(terminal);
                    return Err(error);
                }
            };
            let (_, mut output) = buffers.into_parts();
            output.truncate(information as usize);
            self.canonical_output = Some(ReadCompletion::from_owned(status, information, output));
        }
        self.publish_canonical_output_to_source(status, information)

    }

    /// Shared source publication tail for an inline return and a later, fully
    /// acknowledged canonical Pending completion. The source publish is attempted
    /// once; an uncertain result retains this whole row for quarantine.
    pub(super) unsafe fn publish_canonical_output_to_source(
        &mut self, status: u32, information: u64,
    ) -> Result<(), nt_status::NtStatus> {
        if self.source_publication_attempted {
            return Err(nt_status::NtStatus::DEVICE_BUSY);
        }
        if !self.canonical_output.as_ref().is_some_and(|output|
            output.status() == status && output.information() == information)
        {
            return Err(nt_status::NtStatus::INVALID_DEVICE_REQUEST);
        }
        let prepared = match self.read_prepared.take() {
            Some(prepared) => prepared,
            None => self.source.prepare().map_err(|error| {
                nt_status::NtStatus(hosted_read_capture::CapturedSourceRead::refusal_status(error))
            })?,
        };
        let identity = prepared.identity();
        let invocation = match prepared.begin(io_manager_mut(), identity) {
            Ok(invocation) => invocation,
            Err((_, prepared)) => {
                self.read_prepared = Some(prepared);
                return Err(nt_status::NtStatus::INVALID_DEVICE_REQUEST);
            }
        };
        let read = self.canonical_output.take().expect("retired canonical READ output");
        let terminal = match invocation.returned(ReadForwardOutcome::Returned(read))
            .finish(io_manager_mut(), identity)
        {
            ReadForwardResult::Terminal(terminal) => terminal,
            ReadForwardResult::Retained(retained)
            | ReadForwardResult::Rejected { retained, .. } => {
                self.read_retained = Some(retained);
                return Err(nt_status::NtStatus::INVALID_DEVICE_REQUEST);
            }
        };
        self.read_terminal = Some(terminal);
        let completion = self.read_terminal.as_ref().expect("retained terminal").completion();
        self.source_publication_attempted = true;
        self.source.publish(completion.status(), completion.information(), completion.bytes())
            .map_err(|error| nt_status::NtStatus(
                hosted_read_capture::CapturedSourceRead::refusal_status(error),
            ))
    }

    /// Called only after the retained policy accepts the exact phase-2 source terminal ACK.
    /// Every physical release is tracked separately so a refusal leaves the row and all other
    /// owners available for reconciliation; a partial or uncertain free never authorizes reuse.
    pub(super) unsafe fn retire_after_ack(&mut self) -> Result<(), nt_status::NtStatus> {
        if self.canonical.is_some() || self.canonical_return.is_some()
            || self.canonical_terminal.is_some() || self.canonical_prepared.is_some()
            || self.canonical_pending.is_some() || self.canonical_output.is_some()
            || self.read_prepared.is_some() || self.read_retained.is_some()
            || !self.source_publication_attempted
        {
            return Err(nt_status::NtStatus::DEVICE_BUSY);
        }
        if let Some(terminal) = self.read_terminal.take() {
            if let Err((error, terminal)) =
                self.source.retire_target_after_source_completion(terminal)
            {
                self.read_terminal = Some(terminal);
                return Err(nt_status::NtStatus(
                    hosted_read_capture::CapturedSourceRead::refusal_status(error),
                ));
            }
        }
        if !self.source_released {
            self.source.release_after_terminal().map_err(|error| nt_status::NtStatus(
                hosted_read_capture::CapturedSourceRead::refusal_status(error),
            ))?;
            self.source_released = true;
        }
        if let Some(reference) = self.requestor.as_mut() {
            crate::service_sec_image::with_provider_process_manager(|pm| reference.release(pm))
                .map_err(|status| nt_status::NtStatus(status as i32))?;
            self.requestor = None;
        }
        if !self.input_retired {
            self.bank.input_mut().retire_after_ack()?;
            self.input_retired = true;
        }
        if !self.output_retired {
            self.bank.output_mut().retire_after_ack()?;
            self.output_retired = true;
        }
        Ok(())
    }

    pub(super) fn retain_uncertain(&self) {
        if !self.input_retired { self.bank.input().retain_uncertain(); }
        if !self.output_retired { self.bank.output().retain_uncertain(); }
    }
}

type Row = nt_hosted_runtime::HostedIrqRetainedIrp<DurableForwardedOwners>;
type RowSlot = nt_hosted_runtime::HostedIrqRetainedIrpSlot<DurableForwardedOwners>;

static mut ROWS: Vec<RowSlot> = Vec::new();
static mut PENDING_SCAN: nt_hosted_runtime::HostedIrqPendingScanCursor =
    nt_hosted_runtime::HostedIrqPendingScanCursor::new();

fn rows() -> &'static mut Vec<RowSlot> {
    // The executive's root event loop owns this table. Nested lane calls run on the same root
    // thread; callers must drop a returned borrow before entering a driver or resuming a lane.
    unsafe { &mut *core::ptr::addr_of_mut!(ROWS) }
}

/// Reserve table capacity before publishing a target arena command. A duplicate live source or
/// canonical target cannot enter even if it arrives through a fresh lane transaction.
pub(super) fn reserve(
    source: nt_hosted_runtime::HostedIrqIrpSourceIdentity,
    canonical_irp_id: u64,
) -> Result<usize, nt_status::NtStatus> {
    if canonical_irp_id == 0 || rows().iter().any(|slot| {
        slot.matches_source_identity(source) || slot.matches_canonical(canonical_irp_id)
    }) {
        return Err(nt_status::NtStatus::DEVICE_BUSY);
    }
    if let Some(index) = rows().iter().position(RowSlot::is_vacant) {
        return Ok(index);
    }
    let rows = rows();
    rows.try_reserve(1).map_err(|_| nt_status::NtStatus::INSUFFICIENT_RESOURCES)?;
    rows.push(RowSlot::vacant());
    Ok(rows.len() - 1)
}

/// The target dispatch page is published, but no component has been resumed yet. Install all
/// concrete owners in the reserved slot before the first possible target effect.
pub(super) fn retain_forwarded_irp(slot: usize, row: Row) -> Result<(), Row> {
    match rows().get_mut(slot) {
        Some(entry) if entry.is_vacant() => { *entry = RowSlot::new(row); Ok(()) }
        _ => Err(row),
    }
}

pub(super) fn target_row_index(
    cursor: nt_hosted_runtime::HostedIrqServiceCursor,
) -> Option<usize> {
    rows().iter().position(|slot| slot.matches_target(cursor))
}

pub(super) fn permits_target_service(
    cursor: nt_hosted_runtime::HostedIrqServiceCursor,
    grant: nt_hosted_runtime::HostedIrqGrantIdentity,
) -> bool {
    target_row_index(cursor).is_some_and(|slot| {
        rows()[slot].row().is_some_and(|row| row.permits_service(cursor, grant))
    })
}

pub(super) fn source_row_index(
    lane: nt_hosted_runtime::HostedIrqLaneIdentity,
    source_irp: u64,
    token: u64,
) -> Option<usize> {
    rows().iter().position(|slot| slot.matches_source_lane(lane, source_irp, token))
}

/// The ordinary provider pump is the wake owner for every completion context,
/// including passive threads with no IRQ lane. Scan only retained Pending rows;
/// physical op6 and canonical manager receipts must agree before one transition.
pub(super) unsafe fn reconcile_pending_forwarded_irps() -> usize {
    let mut published = 0;
    let window = (&mut *core::ptr::addr_of_mut!(PENDING_SCAN)).next_window(rows().len());
    for slot in window {
        let Some(mut row) = take(slot) else { continue };
        if row.awaits_verified_late_terminal() {
            let target_index = row.owners().target_instance_index;
            let target = row.owners().target_instance;
            let exact_instance = instance(target_index).is_some_and(|current|
                current.pml4 == target.pml4
                    && current.exec_pool_va == target.exec_pool_va
                    && instance_domain_identity(current) == instance_domain_identity(target));
            let physical = if exact_instance {
                row.dispatch().recorded_projected_packet().and_then(
                    |(claims, ticket, generation)| {
                        hosted_source_irp_ledger::verify_projected_irq_terminal(
                            target_index, target, claims[0], claims[1], claims[2],
                            ticket, generation,
                        ).map(|completion| (claims, ticket, generation, completion))
                    },
                )
            } else { None };
            if let Some((claims, ticket, generation, (status, information))) = physical {
                let canonical = row.owners_mut().prepare_pending_terminal(status, information);
                if canonical.is_ok() {
                    let dispatch = row.dispatch().dispatch();
                    let source = row.dispatch().source();
                    if row.observe_verified_late_target_terminal(
                        dispatch, source, claims, ticket, generation,
                    ) {
                        published += 1;
                    } else {
                        row.retain_uncertain();
                        row.owners().retain_uncertain();
                    }
                } else if canonical != Err(nt_status::NtStatus::PENDING) {
                    row.retain_uncertain();
                    row.owners().retain_uncertain();
                }
            }
        }
        if row.awaits_pending_source_publication() {
            match row.owners_mut().settle_pending_source_terminal() {
                Ok(true) => {
                    let source = row.dispatch().source();
                    if row.publish_source_terminal(source) {
                        published += 1;
                    } else {
                        row.retain_uncertain();
                        row.owners().retain_uncertain();
                    }
                }
                Ok(false) => published += 1,
                Err(nt_status::NtStatus::PENDING) => {}
                Err(_) => {
                    row.retain_uncertain();
                    row.owners().retain_uncertain();
                }
            }
        }
        if row.awaits_pending_source_completion() {
            let token = row.forward_token().get();
            match row.owners_mut().drive_pending_source_completion(token) {
                hosted_source_completion_lane::SourceCompletionDispatch::Completed(
                    HostedIrpUnwindOutcome::Terminal,
                ) => {
                    let source = row.dispatch().source();
                    let token = row.forward_token().get();
                    let identity = row.owners().source.source_identity();
                    let exact = irq_forward_source_identity(identity) == Some(source)
                        && row.owners().source.validate_source().is_ok()
                        && hosted_source_irp_ledger::verify_pending_source_terminal(identity);
                    if !exact
                        || !row.observe_verified_pending_source_terminal(source, token)
                        || !row.owners_mut().acknowledge_pending_source_lane()
                        || !row.acknowledge_source(source, token, 2)
                        || row.owners_mut().retire_after_ack().is_err()
                    {
                        row.retain_uncertain();
                        row.owners().retain_uncertain();
                    } else {
                        match retire(slot, row) {
                            Ok(_owners) => { published += 1; continue; }
                            Err(mut row) => {
                                row.retain_uncertain();
                                row.owners().retain_uncertain();
                                if let Err(row) = restore(slot, row) { core::mem::forget(row); }
                                break;
                            }
                        }
                    }
                }
                hosted_source_completion_lane::SourceCompletionDispatch::Completed(
                    HostedIrpUnwindOutcome::MoreProcessingRequired,
                ) => {
                    // The source completion worker is held. Do not redrive its
                    // callback: only a later native terminal marker can admit
                    // its phase-2 ACK and exact target retirement.
                    let source = row.dispatch().source();
                    if !row.acknowledge_source(source, token, 4) {
                        row.retain_uncertain();
                        row.owners().retain_uncertain();
                    }
                }
                hosted_source_completion_lane::SourceCompletionDispatch::Suspended
                | hosted_source_completion_lane::SourceCompletionDispatch::NotEntered => {}
                hosted_source_completion_lane::SourceCompletionDispatch::Uncertain => {
                    row.retain_uncertain();
                    row.owners().retain_uncertain();
                }
            }
        }
        if row.awaits_verified_held_source_terminal() {
            let source = row.dispatch().source();
            let token = row.forward_token().get();
            let identity = row.owners().source.source_identity();
            if irq_forward_source_identity(identity) != Some(source)
                || row.owners().source.validate_source().is_err()
            {
                row.retain_uncertain();
                row.owners().retain_uncertain();
            } else if hosted_source_irp_ledger::verify_held_source_terminal(identity) {
                let lane_ack_required = row.held_source_requires_lane_ack();
                if !row.observe_verified_held_source_terminal(source, token)
                    || (lane_ack_required
                        && !row.owners_mut().acknowledge_pending_source_lane())
                    || !row.acknowledge_source(source, token, 2)
                    || row.owners_mut().retire_after_ack().is_err()
                {
                    row.retain_uncertain();
                    row.owners().retain_uncertain();
                } else {
                    match retire(slot, row) {
                        Ok(_owners) => { published += 1; continue; }
                        Err(mut row) => {
                            row.retain_uncertain();
                            row.owners().retain_uncertain();
                            if let Err(row) = restore(slot, row) { core::mem::forget(row); }
                            break;
                        }
                    }
                }
            }
        }
        if let Err(row) = restore(slot, row) {
            row.owners().retain_uncertain();
            core::mem::forget(row);
            break;
        }
    }
    published
}

/// Move the whole row out while processing a terminal. A refused or uncertain effect puts the
/// same row back; only `HostedIrqRetainedIrp::retire` may surrender its concrete owners.
pub(super) fn take(slot: usize) -> Option<Row> { rows().get_mut(slot)?.take() }

pub(super) fn in_flight(slot: usize) -> bool {
    rows().get(slot).is_some_and(RowSlot::is_in_flight)
}

pub(super) fn restore(slot: usize, row: Row) -> Result<(), Row> {
    match rows().get_mut(slot) {
        Some(entry) => entry.restore(row),
        _ => Err(row),
    }
}

pub(super) fn retire(slot: usize, row: Row) -> Result<DurableForwardedOwners, Row> {
    match rows().get_mut(slot) {
        Some(entry) => entry.retire(row),
        None => Err(row),
    }
}

pub(super) fn retire_no_entry(slot: usize, row: Row) -> Result<DurableForwardedOwners, Row> {
    match rows().get_mut(slot) {
        Some(entry) => entry.retire_no_entry(row),
        None => Err(row),
    }
}
