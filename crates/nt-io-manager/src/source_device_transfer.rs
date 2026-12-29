//! Admission of a retained kernel READ, WRITE, FLUSH or SHUTDOWN without a File at an exact
//! device: how a file system reaches its volume, a partition driver its disk, and a filter the
//! file system below it.
//!
//! The native adapter obtains the buffers from the protected source ledger and
//! revalidates their physical allocations before copying the data. This
//! contract binds the source packet, transfer method, and completion owner before
//! any provider effect can occur.

use nt_io_abi::major;

use crate::kernel_irp_builder::{
    IRP_BUFFERED_IO, IRP_DEALLOCATE_BUFFER, IRP_INPUT_OPERATION,
    SL_OVERRIDE_VERIFY_VOLUME, SL_WRITE_THROUGH,
};
use crate::retained_query_path_forward::SourceIrpTicket;
use crate::source_irp_auxiliary::{
    SourceIrpAuxiliary, SourceIrpCompletionOwner,
    SourceMdlAllocationIdentity, SourceMemoryIdentity, SourcePoolAllocationIdentity,
};
use crate::source_irp_ledger::SourceIrpAllocation;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeviceTransferKind {
    Read,
    Write,
    Flush,
    Shutdown,
}

impl DeviceTransferKind {
    pub const fn from_major(major: u8) -> Option<Self> {
        match major {
            major::IRP_MJ_READ => Some(Self::Read),
            major::IRP_MJ_WRITE => Some(Self::Write),
            major::IRP_MJ_FLUSH_BUFFERS => Some(Self::Flush),
            major::IRP_MJ_SHUTDOWN => Some(Self::Shutdown),
            _ => None,
        }
    }

    pub const fn major(self) -> u8 {
        match self {
            Self::Read => major::IRP_MJ_READ,
            Self::Write => major::IRP_MJ_WRITE,
            Self::Flush => major::IRP_MJ_FLUSH_BUFFERS,
            Self::Shutdown => major::IRP_MJ_SHUTDOWN,
        }
    }

    /// Whether the request moves data. The stack location of one that does not has no parameters.
    pub const fn has_data(self) -> bool {
        matches!(self, Self::Read | Self::Write)
    }

    const fn stack_flags(self) -> u8 {
        match self {
            Self::Read => SL_OVERRIDE_VERIFY_VOLUME,
            Self::Write => SL_OVERRIDE_VERIFY_VOLUME | SL_WRITE_THROUGH,
            Self::Flush => SL_OVERRIDE_VERIFY_VOLUME,
            Self::Shutdown => 0,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SourceDeviceTransferRequest {
    pub source: SourceIrpAllocation,
    pub ticket: SourceIrpTicket,
    pub major: u8,
    pub minor: u8,
    pub device_object: u64,
    pub target_device_object: u64,
    pub file_object: u64,
    pub length: u32,
    pub key: u32,
    pub byte_offset: u64,
    pub stack_flags: u8,
    pub irp_flags: u32,
    pub system_buffer: u64,
    pub mdl: u64,
    pub user_buffer: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SourceDeviceTransfer {
    pub source: SourceIrpAllocation,
    pub ticket: SourceIrpTicket,
    pub kind: DeviceTransferKind,
    pub device_object: u64,
    pub length: u32,
    pub byte_offset: u64,
    pub stack_flags: u8,
    /// The request-wide part of the source `Irp->Flags`, carried to the forwarded IRP.
    pub request_flags: crate::irp_request_flags::IrpRequestFlags,
    pub buffers: SourceDeviceTransferBuffers,
}

impl SourceDeviceTransfer {
    /// Bytes the lower driver returns.
    pub const fn output_length(&self) -> u32 {
        if matches!(self.kind, DeviceTransferKind::Read) { self.length } else { 0 }
    }

    /// Bytes the lower driver is given.
    pub const fn input_length(&self) -> u32 {
        if matches!(self.kind, DeviceTransferKind::Write) { self.length } else { 0 }
    }
}

/// The memory that is read or written, held live by its exact source packet. Only a READ or WRITE has any.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SourceDeviceTransferBuffers {
    pub source: SourceIrpAllocation,
    pub ticket: SourceIrpTicket,
    /// The caller's memory. A buffered WRITE has only its copy in the system buffer.
    pub memory: Option<SourceMemoryIdentity>,
    pub system_buffer: Option<SourcePoolAllocationIdentity>,
    pub mdl: Option<SourceMdlAllocationIdentity>,
    /// Who waits for a tracked packet that this driver built. An untracked one ends in its
    /// completion routine, and one the driver was sent completes to the dispatch that sent it.
    pub completion: Option<SourceIrpCompletionOwner>,
}

impl SourceDeviceTransferBuffers {
    /// What the driver that built the packet published with it.
    pub fn built(auxiliary: SourceIrpAuxiliary) -> Option<Self> {
        if auxiliary.buffered_control.is_some() {
            return None;
        }
        Some(Self {
            source: auxiliary.source,
            ticket: auxiliary.ticket,
            memory: auxiliary.transfer_buffer,
            system_buffer: auxiliary.system_buffer,
            mdl: auxiliary.mdl,
            completion: Some(auxiliary.completion),
        })
    }
}

pub fn admit_source_device_transfer(
    request: SourceDeviceTransferRequest,
    buffers: SourceDeviceTransferBuffers,
) -> Option<SourceDeviceTransfer> {
    let kind = DeviceTransferKind::from_major(request.major)?;
    if request.source != buffers.source
        || request.ticket != buffers.ticket
        || request.minor != 0
        || request.device_object == 0
        || request.device_object != request.target_device_object
        || request.file_object != 0
        || request.stack_flags & !kind.stack_flags() != 0
    {
        return None;
    }
    // The source packet's request-wide bits travel with the forward; only its transfer-method
    // bits describe where the data is.
    let flags = crate::irp_request_flags::IrpRequestFlags::from_driver_irp(
        request.major, request.minor, request.irp_flags,
    )?;
    let (length, byte_offset) = if kind.has_data() {
        admits_data(kind, &request, &buffers, flags.buffer_method)
            .then_some((request.length, request.byte_offset))?
    } else {
        admits_no_data(&request, &buffers, flags.buffer_method).then_some((0, 0))?
    };
    Some(SourceDeviceTransfer {
        source: request.source,
        ticket: request.ticket,
        kind,
        device_object: request.device_object,
        length,
        byte_offset,
        stack_flags: request.stack_flags,
        request_flags: flags.request,
        buffers,
    })
}

fn admits_no_data(
    request: &SourceDeviceTransferRequest,
    buffers: &SourceDeviceTransferBuffers,
    buffer_method: u32,
) -> bool {
    buffer_method == 0
        && request.system_buffer == 0
        && request.mdl == 0
        && request.user_buffer == 0
        && buffers.memory.is_none()
        && buffers.system_buffer.is_none()
        && buffers.mdl.is_none()
}

fn admits_data(
    kind: DeviceTransferKind,
    request: &SourceDeviceTransferRequest,
    buffers: &SourceDeviceTransferBuffers,
    buffer_method: u32,
) -> bool {
    if request.length == 0
        || request.key != 0
        || request.byte_offset.checked_add(u64::from(request.length)).is_none()
    {
        return false;
    }
    let memory = buffers.memory.map(|memory| match memory {
        SourceMemoryIdentity::Pool { component_address, bytes, .. }
        | SourceMemoryIdentity::MappedRange { component_address, bytes, .. } => {
            (component_address, bytes)
        }
    });
    if memory.is_some_and(|(_, bytes)| bytes != u64::from(request.length)) {
        return false;
    }
    let address = memory.map(|(address, _)| address);
    match (buffers.system_buffer, buffers.mdl) {
        (Some(system), None) => {
            let copied = match kind {
                DeviceTransferKind::Read => buffer_method
                    == IRP_BUFFERED_IO | IRP_DEALLOCATE_BUFFER | IRP_INPUT_OPERATION
                    && address == Some(request.user_buffer),
                // The data was copied when the packet was built.
                _ => buffer_method == IRP_BUFFERED_IO | IRP_DEALLOCATE_BUFFER
                    && address.is_none(),
            };
            copied
                && request.system_buffer == system.component_address
                && system.capacity >= u64::from(request.length)
                && request.mdl == 0
        }
        // The MDL describes the memory. `UserBuffer` may name it too, as in a paging request that
        // a file system passes down, and says nothing more.
        (None, Some(mdl)) => {
            buffer_method == 0
                && address.is_some()
                && request.system_buffer == 0
                && request.mdl == mdl.pool.component_address
        }
        (None, None) => {
            buffer_method == 0
                && request.system_buffer == 0
                && request.mdl == 0
                && address == Some(request.user_buffer)
        }
        (Some(_), Some(_)) => false,
    }
}
