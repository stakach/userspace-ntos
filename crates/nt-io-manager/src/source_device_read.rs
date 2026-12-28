//! Admission of a retained, fileless kernel READ at an exact device.
//!
//! The native adapter obtains the buffers from the protected source ledger and
//! revalidates their physical allocations before copying provider output. This
//! contract binds the source packet, output mode, and completion owner before
//! any provider effect can occur.

use nt_io_abi::major;

use crate::kernel_irp_builder::{
    IRP_BUFFERED_IO, IRP_DEALLOCATE_BUFFER, IRP_INPUT_OPERATION,
    SL_OVERRIDE_VERIFY_VOLUME,
};
use crate::retained_query_path_forward::SourceIrpTicket;
use crate::source_irp_auxiliary::{
    SourceIrpAuxiliary, SourceIrpCompletionOwner,
    SourceMdlAllocationIdentity, SourceMemoryIdentity, SourcePoolAllocationIdentity,
};
use crate::source_irp_ledger::SourceIrpAllocation;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SourceDeviceReadRequest {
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
pub struct SourceDeviceRead {
    pub source: SourceIrpAllocation,
    pub ticket: SourceIrpTicket,
    pub device_object: u64,
    pub length: u32,
    pub byte_offset: u64,
    pub stack_flags: u8,
    /// The request-wide part of the source `Irp->Flags`, carried to the forwarded IRP.
    pub request_flags: crate::irp_request_flags::IrpRequestFlags,
    pub buffers: SourceDeviceReadBuffers,
}

/// The memory a fileless READ fills, held live by its exact source packet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SourceDeviceReadBuffers {
    pub source: SourceIrpAllocation,
    pub ticket: SourceIrpTicket,
    pub output: SourceMemoryIdentity,
    pub system_buffer: Option<SourcePoolAllocationIdentity>,
    pub mdl: Option<SourceMdlAllocationIdentity>,
    /// Who waits for a tracked packet that this driver built. An untracked one ends in its
    /// completion routine, and one the driver was sent completes to the dispatch that sent it.
    pub completion: Option<SourceIrpCompletionOwner>,
}

impl SourceDeviceReadBuffers {
    /// What the driver that built the packet published with it.
    pub fn built(auxiliary: SourceIrpAuxiliary) -> Option<Self> {
        if auxiliary.buffered_control.is_some() {
            return None;
        }
        Some(Self {
            source: auxiliary.source,
            ticket: auxiliary.ticket,
            output: auxiliary.transfer_buffer?,
            system_buffer: auxiliary.system_buffer,
            mdl: auxiliary.mdl,
            completion: Some(auxiliary.completion),
        })
    }
}

pub fn admit_source_device_read(
    request: SourceDeviceReadRequest,
    buffers: SourceDeviceReadBuffers,
) -> Option<SourceDeviceRead> {
    if request.source != buffers.source
        || request.ticket != buffers.ticket
        || request.major != major::IRP_MJ_READ
        || request.minor != 0
        || request.device_object == 0
        || request.device_object != request.target_device_object
        || request.file_object != 0
        || request.length == 0
        || request.key != 0
        || request.byte_offset.checked_add(u64::from(request.length)).is_none()
        || request.stack_flags & !SL_OVERRIDE_VERIFY_VOLUME != 0
    {
        return None;
    }
    let (output_address, output_bytes) = match buffers.output {
        SourceMemoryIdentity::Pool { component_address, bytes, .. }
        | SourceMemoryIdentity::MappedRange { component_address, bytes, .. } => {
            (component_address, bytes)
        }
    };
    if output_bytes != u64::from(request.length) {
        return None;
    }
    // The source packet's request-wide bits travel with the forward; only its transfer-method
    // bits describe this output mode.
    let flags = crate::irp_request_flags::IrpRequestFlags::from_driver_irp(
        request.major, request.minor, request.irp_flags,
    )?;
    let expected_buffered = IRP_BUFFERED_IO | IRP_DEALLOCATE_BUFFER | IRP_INPUT_OPERATION;
    let valid_mode = match (buffers.system_buffer, buffers.mdl) {
        (Some(system), None) => {
            flags.buffer_method == expected_buffered
                && request.system_buffer == system.component_address
                && system.capacity >= u64::from(request.length)
                && request.mdl == 0
                && request.user_buffer == output_address
        }
        (None, Some(mdl)) => {
            flags.buffer_method == 0
                && request.system_buffer == 0
                && request.mdl == mdl.pool.component_address
                && request.user_buffer == 0
        }
        (None, None) => {
            flags.buffer_method == 0
                && request.system_buffer == 0
                && request.mdl == 0
                && request.user_buffer == output_address
        }
        (Some(_), Some(_)) => false,
    };
    if !valid_mode {
        return None;
    }
    Some(SourceDeviceRead {
        source: request.source,
        ticket: request.ticket,
        device_object: request.device_object,
        length: request.length,
        byte_offset: request.byte_offset,
        stack_flags: request.stack_flags,
        request_flags: flags.request,
        buffers,
    })
}
