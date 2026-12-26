//! The driver's side of `ZwReadFile`, `ZwQueryInformationFile`, `ZwSetInformationFile`,
//! `ZwQueryVolumeInformationFile` and `ZwQueryDirectoryFile`, and the `Rtl` helper that creates a
//! volume's system folder.

use super::*;
use crate::win32k_subsystem::file_query::capture_pattern;
use nt_io_manager::file_directory_query_wire::{
    self as directory_wire, DirectoryQueryRequest, DirectoryQueryWireError,
};
use nt_io_manager::file_read_query_wire::{
    self as wire, FileReadQueryRequest, FileReadQueryWireError,
};

const STATUS_INVALID_INFO_CLASS: i32 = nt_fs::STATUS_INVALID_INFO_CLASS as i32;
const STATUS_INFO_LENGTH_MISMATCH: i32 = nt_fs::STATUS_INFO_LENGTH_MISMATCH as i32;
const COMPLETED_OFF: u64 = 24;

const SYSTEM_VOLUME_FOLDER: &[u8] = b"System Volume Information";
const OBJECT_ATTRIBUTES_BYTES: u64 = 0x30;
const OBJ_KERNEL_HANDLE: u64 = nt_process::native_handle::OBJ_KERNEL_HANDLE as u64;

fn wire_status(error: FileReadQueryWireError) -> i32 {
    match error {
        FileReadQueryWireError::InvalidClass => STATUS_INVALID_INFO_CLASS,
        FileReadQueryWireError::LengthMismatch => STATUS_INFO_LENGTH_MISMATCH,
        FileReadQueryWireError::BufferTooSmall => STATUS_INVALID_BUFFER_SIZE as i32,
        FileReadQueryWireError::Malformed => STATUS_INVALID_PARAMETER,
    }
}

fn directory_wire_status(error: DirectoryQueryWireError) -> i32 {
    match error {
        DirectoryQueryWireError::InvalidClass => STATUS_INVALID_INFO_CLASS,
        DirectoryQueryWireError::LengthMismatch => STATUS_INFO_LENGTH_MISMATCH,
        DirectoryQueryWireError::BufferTooSmall => STATUS_INVALID_BUFFER_SIZE as i32,
        DirectoryQueryWireError::Malformed => STATUS_INVALID_PARAMETER,
    }
}

/// One request packet: how to write it, and how to read the provider's answer from it.
struct Packet<E> {
    bytes: usize,
    encode: E,
    decode: fn(&[u8]) -> Option<(u32, u64, &[u8])>,
}

fn file_packet<'a>(
    request: FileReadQueryRequest,
    input: &'a [u8],
) -> Result<Packet<impl FnOnce(&mut [u8]) -> Result<(), i32> + 'a>, i32> {
    Ok(Packet {
        bytes: wire::packet_len(request.body_len()).map_err(wire_status)?,
        encode: move |packet: &mut [u8]| {
            wire::encode_request(request, packet).map_err(wire_status)?;
            packet[wire::HEADER_BYTES..][..input.len()].copy_from_slice(input);
            Ok(())
        },
        decode: |packet| wire::decode_completion(packet).ok(),
    })
}

fn invoke(
    handle: u64,
    iosb: u64,
    output: u64,
    output_length: u32,
    request: Packet<impl FnOnce(&mut [u8]) -> Result<(), i32>>,
) -> i32 {
    if iosb == 0 || (output_length != 0 && output == 0) {
        return STATUS_INVALID_PARAMETER;
    }
    if iosb.checked_add(15).is_none() {
        return nt_address_space::STATUS_ACCESS_VIOLATION as i32;
    }
    let total = request.bytes;
    if total as u64 >= FSD_POOL_FRAMES * 0x1000 {
        return STATUS_INVALID_BUFFER_SIZE as i32;
    }
    let packet = unsafe { pool_alloc(total as u64) };
    if packet == 0 {
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    if let Err(status) =
        (request.encode)(unsafe { core::slice::from_raw_parts_mut(packet as *mut u8, total) })
    {
        unsafe { pool_free(packet) };
        return status;
    }
    let (label, status, _, _, _) = unsafe {
        call_on4(
            (FSD_SERVICE_ZW_READ_QUERY_FILE_LABEL << 12) | 4,
            packet,
            total as u64,
            handle,
            0,
        )
    };
    let malformed = |detail| unsafe {
        crate::provider_bugcheck::report(
            0xc4,
            [FSD_SERVICE_ZW_READ_QUERY_FILE_LABEL, packet, detail, status],
        )
    };
    if label != 0 {
        malformed(label);
    }
    let result = if unsafe { read_unaligned((packet + COMPLETED_OFF) as *const u32) } == 1 {
        let Some((terminal, information, bytes)) =
            (request.decode)(unsafe { core::slice::from_raw_parts(packet as *const u8, total) })
        else {
            malformed(total as u64)
        };
        let copied = if nt_io_completion::file_io_status_copies_output(terminal) {
            nt_io_manager::completion_output_transfer_len(information, u64::from(output_length))
                as usize
        } else {
            0
        };
        if copied != 0 {
            unsafe {
                core::ptr::copy_nonoverlapping(bytes.as_ptr(), output as *mut u8, copied);
            }
        }
        match nt_address_space::native_output::publish_file_io_status_checked(
            iosb, terminal, information, |address, bytes| {
                unsafe {
                    core::ptr::copy_nonoverlapping(bytes.as_ptr(), address as *mut u8, bytes.len());
                }
                Ok(())
            },
        ) {
            Ok(()) => terminal as i32,
            Err(failure) => failure.status() as i32,
        }
    } else {
        status as u32 as i32
    };
    unsafe { pool_free(packet) };
    result
}

fn request(
    handle: u64,
    iosb: u64,
    output: u64,
    length: u32,
    request: FileReadQueryRequest,
) -> i32 {
    match file_packet(request, &[]) {
        Ok(packet) => invoke(handle, iosb, output, length, packet),
        Err(status) => status,
    }
}

extern "win64" fn zw_query_information_file(
    handle: u64,
    iosb: u64,
    output: u64,
    length: u32,
    class: u32,
) -> i32 {
    request(handle, iosb, output, length, FileReadQueryRequest::Query { class, length })
}

extern "win64" fn zw_query_volume_information_file(
    handle: u64,
    iosb: u64,
    output: u64,
    length: u32,
    class: u32,
) -> i32 {
    request(handle, iosb, output, length, FileReadQueryRequest::QueryVolume { class, length })
}

/// Only the classes that are the file system's alone to carry out. The others change state the
/// I/O manager keeps, or name a second file, and are refused.
extern "win64" fn zw_set_information_file(
    handle: u64,
    iosb: u64,
    information: u64,
    length: u32,
    class: u32,
) -> i32 {
    if nt_io_manager::set_information_contract(class).is_none() {
        return STATUS_INVALID_INFO_CLASS;
    }
    if !nt_io_manager::set_information_is_provider_only(class) {
        return STATUS_NOT_SUPPORTED;
    }
    if information == 0 {
        return STATUS_ACCESS_VIOLATION;
    }
    let input = unsafe { core::slice::from_raw_parts(information as *const u8, length as usize) };
    match file_packet(FileReadQueryRequest::Set { class, length }, input) {
        Ok(packet) => invoke(handle, iosb, 0, 0, packet),
        Err(status) => status,
    }
}

extern "win64" fn zw_read_file(
    handle: u64,
    event: u64,
    apc_routine: u64,
    apc_context: u64,
    iosb: u64,
    output: u64,
    length: u32,
    byte_offset: u64,
    key: u64,
) -> i32 {
    if event != 0 || apc_routine != 0 || apc_context != 0 || byte_offset == 0 {
        return STATUS_NOT_SUPPORTED;
    }
    let offset = unsafe { read_unaligned(byte_offset as *const u64) };
    if (offset as i64) < 0 {
        return STATUS_NOT_SUPPORTED;
    }
    let key = if key == 0 { 0 } else { unsafe { read_unaligned(key as *const u32) } };
    request(
        handle,
        iosb,
        output,
        length,
        FileReadQueryRequest::Read(ReadWriteParameters { length, key, offset }),
    )
}

extern "win64" fn zw_query_directory_file(
    handle: u64,
    event: u64,
    apc_routine: u64,
    apc_context: u64,
    iosb: u64,
    output: u64,
    length: u32,
    class: u32,
    return_single_entry: u8,
    file_name: u64,
    restart_scan: u8,
) -> i32 {
    if event != 0 || apc_routine != 0 || apc_context != 0 {
        return STATUS_NOT_SUPPORTED;
    }
    if class != nt_fs::FILE_DIRECTORY_INFORMATION {
        return STATUS_INVALID_INFO_CLASS;
    }
    let pattern = match unsafe { capture_pattern(file_name) } {
        Ok(pattern) => pattern,
        Err(status) => return status,
    };
    let bytes = match directory_wire::packet_len(length, pattern.as_ref().map_or(0, Vec::len)) {
        Ok(bytes) => bytes,
        Err(error) => return directory_wire_status(error),
    };
    let request = DirectoryQueryRequest {
        output_len: length,
        restart_scan: restart_scan != 0,
        return_single_entry: return_single_entry != 0,
        pattern: pattern.as_deref(),
    };
    invoke(handle, iosb, output, length, Packet {
        bytes,
        encode: |packet: &mut [u8]| {
            directory_wire::encode_request(request, packet).map_err(directory_wire_status)
        },
        decode: |packet| directory_wire::decode_completion(packet).ok(),
    })
}

/// `NTSTATUS RtlCreateSystemVolumeInformationFolder(PUNICODE_STRING VolumeRootPath)`: create the
/// volume's `System Volume Information` folder, which only the system may use, or accept the one
/// that is there. A create that cannot carry the folder's security fails as a whole.
extern "win64" fn rtl_create_system_volume_information_folder(root: u64) -> i32 {
    unsafe {
        let Some((length, _, buffer)) = unicode_string_triplet(root) else {
            return STATUS_INVALID_PARAMETER;
        };
        if length < 2 || length & 1 != 0 || buffer == 0 {
            return STATUS_INVALID_PARAMETER;
        }
        let units = core::slice::from_raw_parts(buffer as *const u16, usize::from(length / 2));
        let separator = (*units.last().unwrap() != u16::from(b'\\')).then_some(u16::from(b'\\'));
        let mut path = Vec::new();
        if path.try_reserve_exact(units.len() + 1 + SYSTEM_VOLUME_FOLDER.len()).is_err() {
            return STATUS_INSUFFICIENT_RESOURCES;
        }
        path.extend_from_slice(units);
        path.extend(separator);
        path.extend(SYSTEM_VOLUME_FOLDER.iter().map(|&byte| u16::from(byte)));
        let Ok(bytes) = u16::try_from(path.len() * 2) else {
            return STATUS_INVALID_PARAMETER;
        };
        let name = [u64::from(bytes) | (u64::from(bytes) << 16), path.as_ptr() as u64];
        let descriptor = nt_security::SYSTEM_VOLUME_FOLDER_DESCRIPTOR;
        let attributes = [
            OBJECT_ATTRIBUTES_BYTES,
            0,
            name.as_ptr() as u64,
            OBJ_KERNEL_HANDLE,
            descriptor.as_ptr() as u64,
            0,
        ];
        create_folder(attributes.as_ptr() as u64)
    }
}

unsafe fn create_folder(attributes: u64) -> i32 {
    const SYNCHRONIZE_WRITE_OWNER_DAC_READ_CONTROL: u32 = 0x001e_0000;
    const HIDDEN_AND_SYSTEM: u32 = 0x6;
    const SHARE_ALL: u32 = 0x7;
    const FILE_OPEN_IF: u32 = 3;
    const DIRECTORY_AND_SYNCHRONOUS: u32 = 0x21;
    let (mut handle, mut iosb) = (0u64, [0u64; 2]);
    let status = hosted_io_create_file_adapter::s_zw_create_file(
        core::ptr::addr_of_mut!(handle) as u64,
        SYNCHRONIZE_WRITE_OWNER_DAC_READ_CONTROL,
        attributes,
        iosb.as_mut_ptr() as u64,
        0,
        HIDDEN_AND_SYSTEM,
        SHARE_ALL,
        FILE_OPEN_IF,
        DIRECTORY_AND_SYNCHRONOUS,
        0,
        0,
    );
    if status >= 0 {
        s_zw_close(handle);
    }
    status
}

pub(super) fn bind(reg: &mut DriverExportRegistry) {
    let mut add = |name, address: *const ()| reg.bind(name, address as usize as u64);
    add("ZwReadFile", zw_read_file as *const ());
    add("ZwQueryInformationFile", zw_query_information_file as *const ());
    add("ZwSetInformationFile", zw_set_information_file as *const ());
    add("ZwQueryVolumeInformationFile", zw_query_volume_information_file as *const ());
    add("ZwQueryDirectoryFile", zw_query_directory_file as *const ());
    add(
        "RtlCreateSystemVolumeInformationFolder",
        rtl_create_system_volume_information_folder as *const (),
    );
}
