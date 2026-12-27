//! What every request on a File has in common when one driver passes it to another's device.
//!
//! The IRP stays in the forwarding driver's pool. It is pinned there, and its File and target
//! device are referenced, until its own completion has run. The kinds of request differ only in
//! the parameters they carry and in the output they copy back.

use super::hosted_forward_projection::{
    write_source_io_status, ForwardProjection, ForwardSource,
};
use super::hosted_source_completion_lane::SourceCompletionCommand;
use super::hosted_source_pool_memory::SourcePoolMemory;
use super::*;
use nt_io_manager::{
    forward_projection::next_stack_location,
    hosted_forward_target::HostedForwardTarget,
    retained_query_path_forward::SourceIrpTicket,
    source_irp_ledger::{SourceIrpAllocation, SourceIrpForwardIdentity, SourceIrpOwner},
    DeviceId, FileId,
};
use nt_kernel_abi::{IoStackLocation, Irp};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum CaptureError {
    InvalidCaller,
    InvalidSourceIrp,
    InvalidSourceBuffer,
    InvalidFile,
    InvalidTarget,
    UnsupportedBuffer,
    InsufficientResources,
}

impl CaptureError {
    /// The status the source observes.
    pub(super) fn status(self) -> i32 {
        match self {
            Self::InvalidCaller | Self::InvalidSourceIrp | Self::InvalidFile => {
                STATUS_INVALID_HANDLE
            }
            Self::InvalidSourceBuffer | Self::UnsupportedBuffer => STATUS_INVALID_PARAMETER,
            Self::InvalidTarget => STATUS_INVALID_DEVICE_REQUEST,
            Self::InsufficientResources => nt_status::NtStatus::INSUFFICIENT_RESOURCES.raw(),
        }
    }
}

/// How a request names its File.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum SourceFile {
    /// The File the request was made on, sent to that File's own device.
    Original,
    /// A File that only the stack location names, sent to any device.
    InStackLocation,
}

/// A captured request that `hosted_file_forward_work` keeps until its source has completed it.
pub(super) trait FileForwardSource:
    ForwardProjection<TargetInput = (), Error = CaptureError> + 'static
{
    /// The requests of this kind that are under way.
    fn forwards() -> *mut hosted_file_forward_work::Forwards<Self>;

    fn source_identity(&self) -> SourceIrpForwardIdentity;
    fn source_pin_owned(&self) -> bool;
    fn source_irp_address(&self) -> u64;
    fn file_id(&self) -> FileId;
    fn device_id(&self) -> DeviceId;
    fn validate_source(&self) -> Result<(), CaptureError>;
    /// The source's own completion routines have run and gave the IRP up.
    fn completion_finished(&self) -> bool;
    fn completion_command(&self, token: u64) -> Result<SourceCompletionCommand, CaptureError>;
    /// Drop the File, the target and the pin. After a terminal that the source has seen, an IRP
    /// that its owner frees later keeps its allocation until then.
    fn release(&mut self, pending_terminal: bool) -> Result<(), CaptureError>;

    /// The size of the output buffer.
    fn output_length(&self) -> u32;
    /// How many bytes of it a terminal with this `Information` returns; `None` if the provider
    /// reports more than fits.
    fn returned_bytes(&self, information: u64) -> Option<usize> {
        (information <= u64::from(self.output_length())).then_some(information as usize)
    }
    /// The call returns `STATUS_PENDING` even if the provider has already finished. Such a
    /// request can wait for a peer without limit, so it keeps no completion lane meanwhile.
    fn always_pends(&self) -> bool {
        false
    }
}

/// A request whose owner is a [`SourceFileIrp`] and its parameters.
pub(super) trait FileIrpSource:
    ForwardProjection<TargetInput = (), Error = CaptureError> + 'static
{
    fn forwards() -> *mut hosted_file_forward_work::Forwards<Self>;
    fn irp(&self) -> &SourceFileIrp;
    fn irp_mut(&mut self) -> &mut SourceFileIrp;
    fn output_length(&self) -> u32;
    fn returned_bytes(&self, information: u64) -> Option<usize> {
        (information <= u64::from(self.output_length())).then_some(information as usize)
    }
    fn always_pends(&self) -> bool {
        false
    }
}

impl<T: FileIrpSource> FileForwardSource for T {
    fn forwards() -> *mut hosted_file_forward_work::Forwards<Self> {
        T::forwards()
    }
    fn source_identity(&self) -> SourceIrpForwardIdentity {
        self.irp().identity()
    }
    fn source_pin_owned(&self) -> bool {
        self.irp().pinned
    }
    fn source_irp_address(&self) -> u64 {
        self.irp().source_irp_address()
    }
    fn file_id(&self) -> FileId {
        self.irp().file_id()
    }
    fn device_id(&self) -> DeviceId {
        self.irp().device_id()
    }
    fn validate_source(&self) -> Result<(), CaptureError> {
        self.irp().validate()
    }
    fn completion_finished(&self) -> bool {
        completion_finished(self.irp().source, self.irp().allocation)
    }
    fn completion_command(&self, token: u64) -> Result<SourceCompletionCommand, CaptureError> {
        self.irp().validate()?;
        Ok(SourceCompletionCommand {
            ticket: self.irp().source,
            allocation: self.irp().allocation,
            token,
        })
    }
    fn release(&mut self, pending_terminal: bool) -> Result<(), CaptureError> {
        self.irp_mut().release(pending_terminal)
    }
    fn output_length(&self) -> u32 {
        T::output_length(self)
    }
    fn returned_bytes(&self, information: u64) -> Option<usize> {
        T::returned_bytes(self, information)
    }
    fn always_pends(&self) -> bool {
        T::always_pends(self)
    }
}

pub(super) fn completion_finished(
    source: SourceIrpTicket,
    allocation: SourceIrpAllocation,
) -> bool {
    match allocation.owner {
        SourceIrpOwner::HostedDriver(_) => {
            hosted_source_irp_ledger::deferred_free_requested(source)
        }
        SourceIrpOwner::HostedCaller(_) => {
            hosted_source_irp_ledger::caller_terminal_ready(source, allocation)
        }
        SourceIrpOwner::Win32k => false,
    }
}

/// One pinned source IRP, with its File and its target device.
#[must_use = "retain until source-local completion and exact target retirement"]
pub(super) struct SourceFileIrp {
    instance_index: usize,
    allocation: SourceIrpAllocation,
    source: SourceIrpTicket,
    stack_address: u64,
    system_buffer: u64,
    original_file: [u8; 8],
    /// The next stack location as it was captured. Nothing in it may change before completion.
    stack: IoStackLocation,
    file: Option<hosted_consumer_file_objects::ForwardFileOwner>,
    target: Option<HostedForwardTarget>,
    pinned: bool,
}

impl SourceFileIrp {
    /// Pin the IRP at `address` and reference its File and `target_device`. `parameters` reads
    /// what the kind of request needs from the packet, while the pool is locked.
    pub(super) unsafe fn capture<T>(
        source: ForwardSource,
        address: u64,
        target_device: u64,
        major: u8,
        named: SourceFile,
        parameters: impl FnOnce(
            &SourcePoolMemory,
            &Irp,
            &IoStackLocation,
        ) -> Result<T, CaptureError>,
    ) -> Result<(Self, T), CaptureError> {
        let (instance_index, domain) = (source.index(), source.domain());
        let (ticket, allocation) = hosted_source_irp_ledger::pin(instance_index, domain, address)
            .ok_or(CaptureError::InvalidSourceIrp)?;
        let mut captured = Self {
            instance_index,
            allocation,
            source: ticket,
            stack_address: 0,
            system_buffer: 0,
            original_file: [0; 8],
            stack: core::mem::zeroed(),
            file: None,
            target: None,
            pinned: true,
        };
        let result = captured.fill(source, target_device, major, named, parameters);
        match result {
            Ok(value) => Ok((captured, value)),
            Err(error) => {
                captured.release(false).expect("unentered File forward rollback");
                Err(error)
            }
        }
    }

    unsafe fn fill<T>(
        &mut self,
        source: ForwardSource,
        target_device: u64,
        major: u8,
        named: SourceFile,
        parameters: impl FnOnce(
            &SourcePoolMemory,
            &Irp,
            &IoStackLocation,
        ) -> Result<T, CaptureError>,
    ) -> Result<T, CaptureError> {
        let allocation = self.allocation;
        let read = |stack_address: Option<u64>| {
            let memory =
                SourcePoolMemory::new(source.instance()).ok_or(CaptureError::InvalidSourceIrp)?;
            let irp = memory
                .read_value::<Irp>(allocation.component_address)
                .ok_or(CaptureError::InvalidSourceIrp)?;
            let stack_address = stack_address
                .or_else(|| next_stack_location(allocation, &irp))
                .ok_or(CaptureError::InvalidSourceIrp)?;
            let stack = memory
                .read_value::<IoStackLocation>(stack_address)
                .ok_or(CaptureError::InvalidSourceIrp)?;
            Ok::<_, CaptureError>((memory, irp, stack_address, stack))
        };
        let (irp, stack_address, stack) = {
            let (_, irp, stack_address, stack) = read(None)?;
            (irp, stack_address, stack)
        };
        let mut original_file = [0; 8];
        original_file.copy_from_slice(&irp._tail_post[..8]);
        if stack.major_function != major
            || stack.device_object.0 != target_device
            || stack.file_object.0 == 0
            || named == SourceFile::Original
                && original_file != stack.file_object.0.to_le_bytes()
        {
            return Err(CaptureError::InvalidSourceIrp);
        }
        let (domain, address) = (source.domain(), stack.file_object.0);
        let file = match named {
            SourceFile::Original => hosted_consumer_file_objects::capture_forward_file(
                domain, address, target_device,
            ),
            SourceFile::InStackLocation => {
                hosted_consumer_file_objects::capture_source_file(domain, address)
            }
        }
        .map_err(|_| CaptureError::InvalidFile)?;
        let file_device = file.device_id();
        self.file = Some(file);
        let target =
            HostedForwardTarget::capture(io_manager_mut(), source.domain(), target_device)
                .map_err(|_| CaptureError::InvalidTarget)?;
        let target_id = target.device_id();
        self.target = Some(target);
        if named == SourceFile::Original && target_id != file_device {
            return Err(CaptureError::InvalidTarget);
        }
        // The lookups above ran without the pool's lock.
        let (memory, now, _, stack_now) = read(Some(stack_address))?;
        if now != irp || stack_now != stack {
            return Err(CaptureError::InvalidSourceIrp);
        }
        let value = parameters(&memory, &irp, &stack)?;
        drop(memory);
        self.stack_address = stack_address;
        self.system_buffer = irp.associated_irp_system_buffer.0;
        self.original_file = original_file;
        self.stack = stack;
        Ok(value)
    }

    fn identity(&self) -> SourceIrpForwardIdentity {
        SourceIrpForwardIdentity::new(self.source, self.allocation)
            .expect("captured source allocation and ticket identity")
    }

    pub(super) fn file_id(&self) -> FileId {
        self.file.as_ref().expect("source File released").file_id()
    }

    pub(super) fn device_id(&self) -> DeviceId {
        self.target.as_ref().expect("source target released").device_id()
    }

    pub(super) fn source_irp_address(&self) -> u64 {
        self.allocation.component_address
    }

    pub(super) fn stack(&self) -> &IoStackLocation {
        &self.stack
    }

    fn validate(&self) -> Result<(), CaptureError> {
        if !hosted_source_irp_ledger::matches(self.instance_index, self.allocation, self.source) {
            return Err(CaptureError::InvalidSourceIrp);
        }
        let inst = instance(self.instance_index).ok_or(CaptureError::InvalidSourceIrp)?;
        if instance_domain_identity(inst) != Some(self.allocation.domain) {
            return Err(CaptureError::InvalidSourceIrp);
        }
        self.file
            .as_ref()
            .ok_or(CaptureError::InvalidFile)?
            .validate()
            .map_err(|_| CaptureError::InvalidFile)?;
        self.target
            .as_ref()
            .ok_or(CaptureError::InvalidTarget)?
            .validate(io_manager_mut())
            .map_err(|_| CaptureError::InvalidTarget)?;
        Ok(())
    }

    /// Write the terminal into the live source IRP: `output` through `write`, then the status.
    /// The packet must be the one that was captured; an output that is refused publishes the
    /// refusal. The IRP's owner may free it once this has returned.
    pub(super) unsafe fn publish(
        &self,
        status: u32,
        information: u64,
        write: impl FnOnce(&SourcePoolMemory, u64) -> bool,
    ) -> Result<(), CaptureError> {
        self.validate().expect("live source File IRP");
        let inst = instance(self.instance_index).expect("live source driver");
        let written = (|| {
            let memory = SourcePoolMemory::new(inst).ok_or(CaptureError::InvalidSourceIrp)?;
            let irp = memory
                .read_value::<Irp>(self.allocation.component_address)
                .ok_or(CaptureError::InvalidSourceIrp)?;
            let stack = memory
                .read_value::<IoStackLocation>(self.stack_address)
                .ok_or(CaptureError::InvalidSourceIrp)?;
            if irp.type_ != WDM_X64_IO_TYPE_IRP as i16
                || irp.size as u64 != self.allocation.bytes
                || irp.associated_irp_system_buffer.0 != self.system_buffer
                || irp._tail_post[..8] != self.original_file
                || stack.major_function != self.stack.major_function
                || stack.minor_function != self.stack.minor_function
                || stack.file_object != self.stack.file_object
                || stack.device_object != self.stack.device_object
                || stack.parameters != self.stack.parameters
            {
                return Err(CaptureError::InvalidSourceIrp);
            }
            write(&memory, self.system_buffer)
                .then_some(())
                .ok_or(CaptureError::InvalidSourceBuffer)
        })();
        let irp = hosted_instance_pool_allocation_exec_if_live(
            inst,
            self.allocation.component_address,
            self.allocation.bytes,
        )
        .expect("live source File IRP");
        match written {
            Ok(()) => write_source_io_status(irp, status, information),
            Err(error) => write_source_io_status(irp, error.status() as u32, 0),
        }
        assert!(
            hosted_source_irp_ledger::arm_deferred_free(self.source),
            "deferred source File IRP free"
        );
        written
    }

    fn release(&mut self, pending_terminal: bool) -> Result<(), CaptureError> {
        if !self.pinned {
            return Err(CaptureError::InvalidSourceIrp);
        }
        if let Some(file) = self.file.as_mut() {
            file.release().map_err(|_| CaptureError::InvalidFile)?;
            self.file = None;
        }
        if let Some(target) = self.target.as_mut() {
            target
                .release(io_manager_mut())
                .map_err(|_| CaptureError::InvalidTarget)?;
            self.target = None;
        }
        let released = if pending_terminal {
            hosted_source_irp_ledger::release_pending_terminal(self.source, self.allocation)
        } else {
            hosted_source_irp_ledger::unpin(self.source)
        };
        if !released {
            return Err(CaptureError::InvalidSourceIrp);
        }
        self.pinned = false;
        Ok(())
    }
}
