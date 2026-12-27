//! Driver-side capture for the ordinary kernel IoCreateFile contract.

use super::*;
use nt_io_manager::io_create_file_capture::{
    capture_nt_open_file, capture_ordinary, CapturedDriverCreate, DriverMemoryReader,
    RawIoCreateFileArguments, RawNtOpenFileArguments,
};
use nt_io_manager::io_create_file_reply::IoCreateFileReply;
use nt_io_manager::io_create_file_wire::{encode_into, encoded_len, IoCreateFileWireError};
use nt_types::AccessMode;

const STATUS_PROTOCOL_ERROR: u32 = 0xc000_0010;

struct DriverMemory;

impl DriverMemoryReader for DriverMemory {
    fn read(&self, address: u64, destination: &mut [u8]) -> bool {
        if address == 0 || address.checked_add(destination.len() as u64).is_none() {
            return false;
        }
        // The copy executes in the caller's VSpace. An unmapped address takes the driver's
        // normal fault path; an executive never dereferences a transmitted driver pointer.
        unsafe {
            core::ptr::copy_nonoverlapping(
                address as *const u8,
                destination.as_mut_ptr(),
                destination.len(),
            );
        }
        true
    }
}

pub(super) fn previous_mode() -> Result<AccessMode, u32> {
    let thread = current_ps_value(3);
    if thread == 0 {
        return Err(STATUS_INVALID_HANDLE as u32);
    }
    let mode = unsafe {
        read_unaligned(
            (thread + nt_kernel_abi::ps_hosted_x64::KTHREAD_PREVIOUS_MODE as u64) as *const u8,
        )
    };
    match mode {
        0 => Ok(AccessMode::KernelMode),
        1 => Ok(AccessMode::UserMode),
        _ => Err(STATUS_PROTOCOL_ERROR),
    }
}

/// `KPROCESSOR_MODE ExGetPreviousMode()` uses the authenticated selected thread.
pub(super) extern "win64" fn s_ex_get_previous_mode() -> u8 {
    match previous_mode() {
        Ok(AccessMode::KernelMode) => 0,
        Ok(AccessMode::UserMode) => 1,
        Err(status) => unsafe {
            crate::provider_bugcheck::report(
                0xc4,
                [0x50524d44, current_ps_value(3), u64::from(status), 0],
            );
        },
    }
}

fn wire_status(error: IoCreateFileWireError) -> u32 {
    match error {
        IoCreateFileWireError::InsufficientResources => STATUS_INSUFFICIENT_RESOURCES as u32,
        IoCreateFileWireError::TooLarge | IoCreateFileWireError::BufferTooSmall => {
            STATUS_INVALID_BUFFER_SIZE as u32
        }
        IoCreateFileWireError::Malformed | IoCreateFileWireError::UnsupportedVersion => {
            STATUS_INVALID_PARAMETER as u32
        }
    }
}

fn dispatch_captured(captured: CapturedDriverCreate) -> i32 {
    let length = match encoded_len(&captured.request) {
        Ok(length) => length,
        Err(error) => return wire_status(error) as i32,
    };
    let frame = unsafe { pool_alloc(length as u64) };
    if frame == 0 {
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    let encoded = unsafe {
        encode_into(
            &captured.request,
            core::slice::from_raw_parts_mut(frame as *mut u8, length),
        )
    };
    if let Err(error) = encoded {
        unsafe { pool_free(frame) };
        return wire_status(error) as i32;
    }

    // The root owns a copied request before replying. Keep this unique pool allocation alive
    // across the parked Call; the caller's output addresses never cross the service boundary.
    let (label, status_word, iosb_status, information, handle) = unsafe {
        call_on4(
            (FSD_SERVICE_IO_CREATE_FILE_LABEL << 12) | 4,
            frame,
            length as u64,
            0,
            0,
        )
    };
    unsafe { pool_free(frame) };
    if label != 0 {
        return STATUS_PROTOCOL_ERROR as i32;
    }
    match IoCreateFileReply::decode([status_word, iosb_status, information, handle]) {
        Ok(IoCreateFileReply::Rejected { status }) => status as i32,
        Ok(IoCreateFileReply::Completed {
            status,
            iosb_status,
            information,
            handle,
        }) => {
            unsafe {
                write_unaligned(captured.outputs.io_status_block as *mut u32, iosb_status);
                write_unaligned(
                    (captured.outputs.io_status_block + 8) as *mut u64,
                    information,
                );
                if handle != 0 {
                    write_unaligned(captured.outputs.file_handle as *mut u64, handle);
                }
            }
            status as i32
        }
        Err(_) => STATUS_PROTOCOL_ERROR as i32,
    }
}

fn capture_and_dispatch_create(args: RawIoCreateFileArguments, mode: AccessMode) -> i32 {
    match capture_ordinary(&DriverMemory, args, mode) {
        Ok(captured) => dispatch_captured(captured),
        Err(status) => status as i32,
    }
}

fn capture_and_dispatch_open(args: RawNtOpenFileArguments, mode: AccessMode) -> i32 {
    match capture_nt_open_file(&DriverMemory, args, mode) {
        Ok(captured) => dispatch_captured(captured),
        Err(status) => status as i32,
    }
}

/// The complete Win64 kernel ABI, including its six stack arguments after the first four.
pub(super) extern "win64" fn s_io_create_file(
    file_handle_out: u64,
    desired_access: u32,
    object_attributes: u64,
    io_status_block_out: u64,
    allocation_size: u64,
    file_attributes: u32,
    share_access: u32,
    disposition: u32,
    create_options: u32,
    ea_buffer: u64,
    ea_length: u32,
    create_file_type: u32,
    extra_create_parameters: u64,
    io_options: u32,
) -> i32 {
    let mode = match previous_mode() {
        Ok(mode) => mode,
        Err(status) => return status as i32,
    };
    capture_and_dispatch_create(
        RawIoCreateFileArguments {
            file_handle_out,
            desired_access,
            object_attributes,
            io_status_block_out,
            allocation_size,
            file_attributes,
            share_access,
            disposition,
            create_options,
            ea_buffer,
            ea_length,
            create_file_type,
            extra_create_parameters,
            io_options,
        }, mode,
    )
}

/// `IoCreateFileEx`: `IoCreateFile` with an optional `IO_DRIVER_CREATE_CONTEXT`. A create here
/// cannot carry extra parameters, start below a hinted device or join a transaction, so a context
/// that asks for one of these is refused before the name is opened.
pub(super) unsafe extern "win64" fn s_io_create_file_ex(
    file_handle_out: u64,
    desired_access: u32,
    object_attributes: u64,
    io_status_block_out: u64,
    allocation_size: u64,
    file_attributes: u32,
    share_access: u32,
    disposition: u32,
    create_options: u32,
    ea_buffer: u64,
    ea_length: u32,
    create_file_type: u32,
    extra_create_parameters: u64,
    io_options: u32,
    driver_context: *const DriverCreateContext,
) -> i32 {
    if !driver_context.is_null() {
        if core::ptr::addr_of!((*driver_context).size).read_unaligned()
            < core::mem::size_of::<DriverCreateContext>() as i16
        {
            return STATUS_INVALID_PARAMETER;
        }
        let context = driver_context.read_unaligned();
        if context.extra_parameters != 0 || context.device_hint != 0 || context.transaction != 0 {
            return STATUS_NOT_SUPPORTED;
        }
    }
    s_io_create_file(
        file_handle_out, desired_access, object_attributes, io_status_block_out, allocation_size,
        file_attributes, share_access, disposition, create_options, ea_buffer, ea_length,
        create_file_type, extra_create_parameters, io_options,
    )
}

/// The part of `IO_DRIVER_CREATE_CONTEXT` that every version has.
#[repr(C)]
pub(super) struct DriverCreateContext {
    size: i16,
    extra_parameters: u64,
    device_hint: u64,
    transaction: u64,
}

const _: () = assert!(core::mem::size_of::<DriverCreateContext>() == 0x20);

/// The six-argument NtOpenFile ABI has no create-only fields.
pub(super) extern "win64" fn s_nt_open_file(
    file_handle_out: u64,
    desired_access: u32,
    object_attributes: u64,
    io_status_block_out: u64,
    share_access: u32,
    open_options: u32,
) -> i32 {
    let mode = match previous_mode() {
        Ok(mode) => mode,
        Err(status) => return status as i32,
    };
    capture_and_dispatch_open(
        RawNtOpenFileArguments {
            file_handle_out,
            desired_access,
            object_attributes,
            io_status_block_out,
            share_access,
            open_options,
        }, mode,
    )
}

/// Zw entry points treat their pointer arguments as kernel-mode callers.
pub(super) extern "win64" fn s_zw_open_file(
    file_handle_out: u64,
    desired_access: u32,
    object_attributes: u64,
    io_status_block_out: u64,
    share_access: u32,
    open_options: u32,
) -> i32 {
    capture_and_dispatch_open(
        RawNtOpenFileArguments {
            file_handle_out, desired_access, object_attributes, io_status_block_out,
            share_access, open_options,
        },
        AccessMode::KernelMode,
    )
}

pub(super) extern "win64" fn s_zw_create_file(
    file_handle_out: u64,
    desired_access: u32,
    object_attributes: u64,
    io_status_block_out: u64,
    allocation_size: u64,
    file_attributes: u32,
    share_access: u32,
    disposition: u32,
    create_options: u32,
    ea_buffer: u64,
    ea_length: u32,
) -> i32 {
    capture_and_dispatch_create(
        RawIoCreateFileArguments {
            file_handle_out, desired_access, object_attributes, io_status_block_out,
            allocation_size, file_attributes, share_access, disposition, create_options,
            ea_buffer, ea_length, create_file_type: 0, extra_create_parameters: 0,
            io_options: 0,
        },
        AccessMode::KernelMode,
    )
}

pub(super) extern "win64" fn s_nt_close(handle: u64) -> i32 {
    match previous_mode() {
        Ok(AccessMode::KernelMode) => super::s_zw_close(handle),
        Ok(AccessMode::UserMode) => STATUS_NOT_SUPPORTED,
        Err(status) => status as i32,
    }
}
