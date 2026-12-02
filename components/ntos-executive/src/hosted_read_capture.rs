//! Source-domain ownership and buffered output for a hosted READ forward.

use super::*;
use super::hosted_forward_projection::{
    write_source_io_status, ForwardProjection, ForwardRequest, ForwardSource,
};
use super::hosted_source_pool_memory::SourcePoolMemory;
use nt_io_manager::{
    detached_file_irp::{ExternalFileIrpDispatchPolicy, ExternalFileIrpRequest},
    forward_projection::next_stack_location,
    hosted_forward_target::HostedForwardTarget,
    retained_query_path_forward::SourceIrpTicket,
    retained_read_forward::{
        CapturedRead, PreparedReadForward, ReadCompletion, ReadForwardIdentity,
        TerminalReadForward,
    },
    source_irp_ledger::{SourceIrpAllocation, SourceIrpForwardIdentity},
    DeviceFlags, HostedDomainIdentity, IoParameters, ReadWriteParameters, StackFlags,
};
use nt_io_manager::forward_projection::HostedForwardSourcePin;
use nt_kernel_abi::{IoStackLocation, Irp};
use nt_security::ClientMemory;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum CaptureError {
    InvalidCaller,
    InvalidSourceIrp,
    InvalidSourceBuffer,
    InvalidFile,
    InvalidTarget,
    UnsupportedBuffer,
}

enum SourceReleaseKind { Plain, PendingTerminal, ForwardTerminal }

#[must_use = "retain until source-local completion and exact target retirement"]
pub(super) struct CapturedSourceRead {
    instance_index: usize,
    allocation: SourceIrpAllocation,
    source: SourceIrpTicket,
    source_stack_address: u64,
    system_buffer: u64,
    source_file_address: u64,
    target_device_address: u64,
    source_file: Option<hosted_consumer_file_objects::ForwardFileOwner>,
    target: Option<HostedForwardTarget>,
    read: Option<CapturedRead>,
    pinned: bool,
    admitted_pin: Option<HostedForwardSourcePin>,
    accepted_publication: bool,
    forward_identity: Option<ReadForwardIdentity>,
    target_retired: bool,
}

impl CapturedSourceRead {
    fn accepted_publication(&self) -> bool { self.accepted_publication }

    pub(super) fn admitted_pin(&self) -> Result<&HostedForwardSourcePin, CaptureError> {
        if !self.pinned || self.accepted_publication() {
            return Err(CaptureError::InvalidSourceIrp);
        }
        self.admitted_pin.as_ref().ok_or(CaptureError::InvalidSourceIrp)
    }

    /// Move the one ledger pin out for the root's source-backed target publication. No source
    /// or pool lock is held while the target arena slot is published.
    pub(super) fn take_admitted_publication_pin(
        &mut self,
    ) -> Result<HostedForwardSourcePin, CaptureError> {
        self.validate_source()?;
        if !self.pinned || self.accepted_publication() {
            return Err(CaptureError::InvalidSourceIrp);
        }
        self.admitted_pin.take().ok_or(CaptureError::InvalidSourceIrp)
    }

    /// Reattach only the exact pin returned by an Accepted coordinator reconciliation. The
    /// published source must remain pinned through the target terminal and source-local ACK.
    pub(super) fn accept_published_pin(
        &mut self,
        pin: HostedForwardSourcePin,
    ) -> Result<(), (CaptureError, HostedForwardSourcePin)> {
        if !self.pinned || self.accepted_publication()
            || self.admitted_pin.is_some() || pin.identity() != self.source_identity()
            || self.validate_source().is_err()
        {
            return Err((CaptureError::InvalidSourceIrp, pin));
        }
        self.admitted_pin = Some(pin);
        self.accepted_publication = true;
        Ok(())
    }

    /// No target slot was published. Consume the admitted pin through the ledger's exact
    /// NoEffect reconciliation before releasing the captured File and target registration.
    /// A failed reconciliation leaves the source pinned and requires quarantine.
    pub(super) fn rollback_unpublished_admitted(&mut self) -> Result<(), CaptureError> {
        if self.accepted_publication() { return Err(CaptureError::InvalidSourceIrp); }
        if self.pinned {
            let pin = self.admitted_pin.take().ok_or(CaptureError::InvalidSourceIrp)?;
            if !hosted_source_irp_ledger::rollback_unentered_forward_pin(pin) {
                return Err(CaptureError::InvalidSourceIrp);
            }
        }
        self.accept_no_effect_publication()
    }

    /// The root acknowledged the exact target page's typed NoEntry result. Publication was
    /// accepted, but no MajorFunction ran and no source completion exists to ACK. Consume the
    /// same retained pin through NoEffect reconciliation, then release File/target owners.
    pub(super) fn rollback_published_no_entry(&mut self) -> Result<(), CaptureError> {
        if !self.pinned || !self.accepted_publication()
            || self.forward_identity.is_some() || self.target_retired
        {
            return Err(CaptureError::InvalidSourceIrp);
        }
        self.validate_source()?;
        let pin = self.admitted_pin.take().ok_or(CaptureError::InvalidSourceIrp)?;
        if !hosted_source_irp_ledger::rollback_unentered_forward_pin(pin) {
            return Err(CaptureError::InvalidSourceIrp);
        }
        self.accepted_publication = false;
        self.accept_no_effect_publication()
    }

    /// The coordinator already proved no target publication and consumed exactly one pin.
    /// Release only the separately retained File and target; never unpin the ticket again.
    pub(super) fn accept_no_effect_publication(&mut self) -> Result<(), CaptureError> {
        if self.accepted_publication() || self.admitted_pin.is_some()
            || self.forward_identity.is_some() || self.target_retired
        {
            return Err(CaptureError::InvalidSourceIrp);
        }
        self.pinned = false;
        self.release_capture_resources()
    }

    fn release_capture_resources(&mut self) -> Result<(), CaptureError> {
        if let Some(file) = self.source_file.as_mut() {
            file.release().map_err(|_| CaptureError::InvalidFile)?;
            self.source_file = None;
        }
        if let Some(target) = self.target.as_mut() {
            target.release(io_manager_mut()).map_err(|_| CaptureError::InvalidTarget)?;
            self.target = None;
        }
        Ok(())
    }

    pub(super) fn completion_command(&self, token: u64) -> Result<hosted_source_completion_lane::SourceCompletionCommand, CaptureError> {
        self.validate_source()?;
        Ok(hosted_source_completion_lane::SourceCompletionCommand {
            ticket: self.source, allocation: self.allocation, token,
        })
    }
    pub(super) fn source_identity(&self) -> SourceIrpForwardIdentity {
        SourceIrpForwardIdentity::new(self.source, self.allocation)
            .expect("captured source allocation and ticket identity")
    }

    pub(super) fn source_pin_owned(&self) -> bool {
        self.pinned
    }

    pub(super) fn source_irp_address(&self) -> u64 { self.allocation.component_address }
    pub(super) fn file_id(&self) -> nt_io_manager::FileId {
        self.source_file.as_ref().expect("source File released").file_id()
    }
    pub(super) fn device_id(&self) -> nt_io_manager::DeviceId {
        self.source_file.as_ref().expect("source File released").device_id()
    }
    pub(super) fn read(&self) -> &CapturedRead {
        self.read.as_ref().expect("READ parameters prepared")
    }

    pub(super) fn validate_source(&self) -> Result<(), CaptureError> {
        if self.admitted_pin.as_ref().is_some_and(|pin| {
            pin.identity() != self.source_identity()
        }) {
            return Err(CaptureError::InvalidSourceIrp);
        }
        if !hosted_source_irp_ledger::matches(self.instance_index, self.allocation, self.source) {
            return Err(CaptureError::InvalidSourceIrp);
        }
        let inst = instance(self.instance_index).ok_or(CaptureError::InvalidSourceIrp)?;
        if instance_domain_identity(inst) != Some(self.allocation.domain) {
            return Err(CaptureError::InvalidSourceIrp);
        }
        self.source_file.as_ref().ok_or(CaptureError::InvalidFile)?
            .validate().map_err(|_| CaptureError::InvalidFile)?;
        if let Some(target) = self.target.as_ref() {
            target.validate(io_manager_mut()).map_err(|_| CaptureError::InvalidTarget)?;
        }
        Ok(())
    }

    pub(super) unsafe fn source_irp_exec(&self) -> Result<u64, CaptureError> {
        self.validate_source()?;
        let inst = instance(self.instance_index).ok_or(CaptureError::InvalidSourceIrp)?;
        hosted_instance_pool_allocation_exec_if_live(
            inst, self.allocation.component_address, self.allocation.bytes,
        ).ok_or(CaptureError::InvalidSourceIrp)
    }

    /// Write only into the captured, still-live source buffer before local completion unwinds.
    unsafe fn write_output(&self, information: u64, bytes: &[u8]) -> Result<(), CaptureError> {
        self.validate_source()?;
        let read = self.read();
        if information > u64::from(read.length()) || bytes.len() as u64 != information {
            return Err(CaptureError::InvalidSourceBuffer);
        }
        let inst = instance(self.instance_index).ok_or(CaptureError::InvalidSourceIrp)?;
        let memory = SourcePoolMemory::new(inst).ok_or(CaptureError::InvalidSourceIrp)?;
        let irp = memory.read_value::<Irp>(self.allocation.component_address)
            .ok_or(CaptureError::InvalidSourceIrp)?;
        let stack = memory.read_value::<IoStackLocation>(self.source_stack_address)
            .ok_or(CaptureError::InvalidSourceIrp)?;
        if irp.type_ != WDM_X64_IO_TYPE_IRP as i16
            || irp.size as u64 != self.allocation.bytes
            || irp.associated_irp_system_buffer.0 != self.system_buffer
            || irp._tail_post[..8] != self.source_file_address.to_le_bytes()
            || stack.major_function != major::IRP_MJ_READ
            || stack.file_object.0 != self.source_file_address
            || stack.device_object.0 != self.target_device_address
            || stack.read_write().length != read.length()
            || stack.read_write().key != read.key()
            || stack.read_write().byte_offset != read.byte_offset()
        {
            return Err(CaptureError::InvalidSourceIrp);
        }
        if !bytes.is_empty() && !memory.write(self.system_buffer, bytes) {
            return Err(CaptureError::InvalidSourceBuffer);
        }
        Ok(())
    }

    pub(super) fn arm_callback_free(&self) -> Result<(), CaptureError> {
        self.validate_source()?;
        hosted_source_irp_ledger::arm_deferred_free(self.source)
            .then_some(()).ok_or(CaptureError::InvalidSourceIrp)
    }

    pub(super) fn callback_requested_free(&self) -> bool {
        hosted_source_irp_ledger::deferred_free_requested(self.source)
    }

    pub(super) fn completion_finished(&self) -> bool {
        match self.allocation.owner {
            nt_io_manager::source_irp_ledger::SourceIrpOwner::HostedDriver(_) =>
                self.callback_requested_free(),
            nt_io_manager::source_irp_ledger::SourceIrpOwner::HostedCaller(_) =>
                hosted_source_irp_ledger::caller_terminal_ready(self.source, self.allocation),
            nt_io_manager::source_irp_ledger::SourceIrpOwner::Win32k => false,
        }
    }

    pub(super) fn retire_target_after_pending_source_completion(
        &mut self,
        terminal: TerminalReadForward,
    ) -> Result<ReadCompletion, (CaptureError, TerminalReadForward)> {
        self.retire_target_after_source_completion(terminal)
    }

    pub(super) fn prepare(&mut self) -> Result<PreparedReadForward, CaptureError> {
        self.validate_source()?;
        let target = self.target.take().ok_or(CaptureError::InvalidTarget)?;
        let read = *self.read();
        let prepared = PreparedReadForward::new(self.source, target, self.file_id(), read);
        self.forward_identity = Some(prepared.identity());
        Ok(prepared)
    }

    pub(super) fn retire_target_after_source_completion(
        &mut self, terminal: TerminalReadForward,
    ) -> Result<ReadCompletion, (CaptureError, TerminalReadForward)> {
        if self.forward_identity != Some(terminal.identity())
            || self.target_retired || !self.completion_finished()
        {
            return Err((CaptureError::InvalidTarget, terminal));
        }
        match terminal.retire(io_manager_mut()) {
            Ok(completion) => { self.target_retired = true; Ok(completion) }
            Err((_, terminal)) => Err((CaptureError::InvalidTarget, terminal)),
        }
    }

    pub(super) fn retire_target_after_source_stop(
        &mut self, terminal: TerminalReadForward,
    ) -> Result<ReadCompletion, (CaptureError, TerminalReadForward)> {
        if self.forward_identity != Some(terminal.identity())
            || self.target_retired || self.callback_requested_free()
        {
            return Err((CaptureError::InvalidTarget, terminal));
        }
        match terminal.retire(io_manager_mut()) {
            Ok(completion) => { self.target_retired = true; Ok(completion) }
            Err((_, terminal)) => Err((CaptureError::InvalidTarget, terminal)),
        }
    }

    pub(super) fn release(&mut self) -> Result<(), CaptureError> {
        self.release_owned(SourceReleaseKind::Plain)
    }

    pub(super) fn release_pending_terminal(&mut self) -> Result<(), CaptureError> {
        self.release_owned(SourceReleaseKind::PendingTerminal)
    }

    pub(super) fn release_after_terminal(&mut self) -> Result<(), CaptureError> {
        self.release_owned(SourceReleaseKind::ForwardTerminal)
    }

    fn release_owned(&mut self, release: SourceReleaseKind) -> Result<(), CaptureError> {
        if !self.pinned { return Err(CaptureError::InvalidSourceIrp); }
        if self.admitted_pin.is_some()
            && (!self.accepted_publication() || !self.target_retired)
        {
            return Err(CaptureError::InvalidTarget);
        }
        if self.forward_identity.is_some() && !self.target_retired {
            return Err(CaptureError::InvalidTarget);
        }
        self.release_capture_resources()?;
        let released = match release {
            SourceReleaseKind::Plain => hosted_source_irp_ledger::unpin(self.source),
            SourceReleaseKind::PendingTerminal =>
                hosted_source_irp_ledger::release_pending_terminal(self.source, self.allocation),
            SourceReleaseKind::ForwardTerminal =>
                hosted_source_irp_ledger::release_forward_terminal(self.source, self.allocation),
        };
        if !released {
            return Err(CaptureError::InvalidSourceIrp);
        }
        self.pinned = false;
        self.admitted_pin = None;
        self.accepted_publication = false;
        Ok(())
    }
}

/// The one READ packet/File/target validation path. Its caller already owns exactly one live
/// source pin, either from the primary pump or from the IRQ broker's admitted ticket.
unsafe fn capture_pinned(
    forward_source: ForwardSource,
    source: SourceIrpTicket,
    allocation: SourceIrpAllocation,
    target_device_address: u64,
) -> Result<CapturedSourceRead, CaptureError> {
    let (instance_index, inst) = (forward_source.index(), forward_source.instance());
    let domain: HostedDomainIdentity = forward_source.domain();
    let source_irp_address = allocation.component_address;
    (|| {
        let (initial_irp, initial_stack, stack_address) = {
            let memory = SourcePoolMemory::new(inst).ok_or(CaptureError::InvalidSourceIrp)?;
            let irp = memory.read_value::<Irp>(source_irp_address)
                .ok_or(CaptureError::InvalidSourceIrp)?;
            let stack_address = next_stack_location(allocation, &irp)
                .ok_or(CaptureError::InvalidSourceIrp)?;
            let stack = memory.read_value::<IoStackLocation>(stack_address)
                .ok_or(CaptureError::InvalidSourceIrp)?;
            (irp, stack, stack_address)
        };
        if initial_stack.major_function != major::IRP_MJ_READ
            || initial_stack.device_object.0 != target_device_address
            || initial_stack.file_object.0 == 0
            || initial_irp._tail_post[..8] != initial_stack.file_object.0.to_le_bytes()
        {
            return Err(CaptureError::InvalidSourceIrp);
        }
        let mut source_file = hosted_consumer_file_objects::capture_forward_file(
            domain, initial_stack.file_object.0, target_device_address,
        ).map_err(|_| CaptureError::InvalidFile)?;
        let mut target = match HostedForwardTarget::capture(
            io_manager_mut(), domain, target_device_address,
        ) {
            Ok(target) => target,
            Err(_) => {
                source_file.release().expect("unentered READ File rollback");
                return Err(CaptureError::InvalidTarget);
            }
        };
        let captured = (|| {
            if target.device_id() != source_file.device_id() {
                return Err(CaptureError::InvalidTarget);
            }
            let flags: DeviceFlags = io_manager_mut().device(target.device_id())
                .ok_or(CaptureError::InvalidTarget)?.flags;
            if !flags.contains(DeviceFlags::BUFFERED_IO) {
                return Err(CaptureError::UnsupportedBuffer);
            }
            let params = initial_stack.read_write();
            let buffer = initial_irp.associated_irp_system_buffer.0;
            let memory = SourcePoolMemory::new(inst).ok_or(CaptureError::InvalidSourceIrp)?;
            if params.length != 0 && (buffer == 0 || !memory.contains(buffer, params.length as usize)) {
                return Err(CaptureError::InvalidSourceBuffer);
            }
            let irp = memory.read_value::<Irp>(source_irp_address)
                .ok_or(CaptureError::InvalidSourceIrp)?;
            let stack = memory.read_value::<IoStackLocation>(stack_address)
                .ok_or(CaptureError::InvalidSourceIrp)?;
            if irp != initial_irp || stack != initial_stack {
                return Err(CaptureError::InvalidSourceIrp);
            }
            // The packet's request-wide Irp->Flags (a filesystem's paging READ) are forwarded.
            let read = CapturedRead::capture(
                params.length, params.key, params.byte_offset,
                StackFlags::from_bits_retain(initial_stack.flags), initial_irp.flags,
            ).map_err(|_| CaptureError::InvalidSourceIrp)?;
            Ok((buffer, read))
        })();
        let (system_buffer, read) = match captured {
            Ok(value) => value,
            Err(error) => {
                target.release(io_manager_mut()).expect("unentered READ target rollback");
                source_file.release().expect("unentered READ File rollback");
                return Err(error);
            }
        };
        Ok(CapturedSourceRead {
            instance_index, allocation, source, source_stack_address: stack_address,
            system_buffer, source_file_address: initial_stack.file_object.0,
            target_device_address, source_file: Some(source_file), target: Some(target),
            read: Some(read), pinned: true, admitted_pin: None,
            accepted_publication: false,
            forward_identity: None, target_retired: false,
        })
    })()
}

unsafe fn capture(
    source: ForwardSource,
    source_irp_address: u64,
    target_device_address: u64,
) -> Result<CapturedSourceRead, CaptureError> {
    let (ticket, allocation) = hosted_source_irp_ledger::pin(
        source.index(), source.domain(), source_irp_address,
    ).ok_or(CaptureError::InvalidSourceIrp)?;
    let result = capture_pinned(source, ticket, allocation, target_device_address);
    if result.is_err() {
        assert!(hosted_source_irp_ledger::unpin(ticket), "unentered READ source rollback");
    }
    result
}

/// Consume the broker's move-only exact source pin without acquiring another. A validation
/// refusal returns the still-held pin so the broker can reconcile a proved no-effect path.
pub(super) unsafe fn capture_admitted(
    source: ForwardSource,
    pin: HostedForwardSourcePin,
    target_device_address: u64,
) -> Result<CapturedSourceRead, (CaptureError, HostedForwardSourcePin)> {
    let identity = pin.identity();
    let allocation = identity.allocation();
    if allocation.domain != source.domain()
        || allocation.component_address == 0
        || !matches!(allocation.owner,
            nt_io_manager::source_irp_ledger::SourceIrpOwner::HostedDriver(index)
                | nt_io_manager::source_irp_ledger::SourceIrpOwner::HostedCaller(index)
                if index == source.index())
    {
        return Err((CaptureError::InvalidSourceIrp, pin));
    }
    match capture_pinned(source, identity.ticket(), allocation, target_device_address) {
        Ok(mut captured) => {
            captured.admitted_pin = Some(pin);
            Ok(captured)
        }
        Err(error) => Err((error, pin)),
    }
}

impl ForwardProjection for CapturedSourceRead {
    const MAJOR: u8 = major::IRP_MJ_READ;
    type Error = CaptureError;
    type TargetInput = ();

    unsafe fn capture(
        source: ForwardSource,
        source_irp: u64,
        target_device: u64,
    ) -> Result<Self, CaptureError> {
        capture(source, source_irp, target_device)
    }

    fn refusal_status(error: CaptureError) -> i32 {
        match error {
            CaptureError::InvalidCaller | CaptureError::InvalidSourceIrp | CaptureError::InvalidFile => {
                STATUS_INVALID_HANDLE
            }
            CaptureError::InvalidSourceBuffer | CaptureError::UnsupportedBuffer => {
                STATUS_INVALID_PARAMETER
            }
            CaptureError::InvalidTarget => STATUS_INVALID_DEVICE_REQUEST,
        }
    }

    fn target_request<'a>(&'a self, _: &'a (), requestor_tid: u64) -> ForwardRequest<'a> {
        let read = self.read();
        ForwardRequest {
            request: ExternalFileIrpRequest {
                client: nt_types::ClientId(IO_MANAGER_COMPONENT_ID),
                device_id: self.device_id(),
                file_id: Some(self.file_id()),
                user_data: 0,
                requestor_tid,
                major: major::IRP_MJ_READ,
                parameters: IoParameters::Read(ReadWriteParameters {
                    length: read.length(), key: read.key(), offset: read.byte_offset(),
                }),
                stack_flags: read.stack_flags(),
                request_flags: read.request_flags(),
                initial_information: 0,
            },
            input: &[],
            output_length: read.length() as usize,
            policy: ExternalFileIrpDispatchPolicy::File,
        }
    }

    unsafe fn publish(&self, status: u32, information: u64, output: &[u8])
        -> Result<(), CaptureError>
    {
        let irp = self.source_irp_exec().expect("live source READ IRP");
        let written = self.write_output(information, output);
        match written {
            Ok(()) => write_source_io_status(irp, status, information),
            Err(error) => write_source_io_status(irp, Self::refusal_status(error) as u32, 0),
        }
        self.arm_callback_free().expect("deferred source READ IRP free");
        written
    }
}
