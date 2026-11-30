//! Win32k File ObjectNameInformation from the live filesystem name and Device identity.

use super::*;
use nt_io_manager::file_object_name::{answer_file_object_name, FILE_OBJECT_NAME_SCRATCH_BYTES};

const STATUS_INFO_LENGTH_MISMATCH: i32 = 0xC000_0004u32 as i32;
const STATUS_INVALID_PARAMETER_LOCAL: i32 = 0xC000_000Du32 as i32;
const STATUS_NOT_SUPPORTED_LOCAL: i32 = 0xC000_00BBu32 as i32;
const STATUS_INSUFFICIENT_RESOURCES_LOCAL: i32 = 0xC000_009Au32 as i32;

/// Publish the shared `IopQueryNameFile` answer into the provider's own buffers.
unsafe fn publish_name(
    device_name: &[u16],
    query_status: i32,
    file_information: &[u8],
    query_information: u64,
    information: u64,
    length: u32,
    return_length: u64,
) -> i32 {
    let capacity = (length as usize).min(u16::MAX as usize + 18);
    let mut output = Vec::new();
    if output.try_reserve_exact(capacity).is_err() {
        return STATUS_INSUFFICIENT_RESOURCES_LOCAL;
    }
    output.resize(capacity, 0);
    let answer = answer_file_object_name(
        device_name, query_status as u32, file_information, query_information, information,
        length, &mut output,
    );
    if answer.copy != 0 {
        core::ptr::copy_nonoverlapping(output.as_ptr(), information as *mut u8, answer.copy);
    }
    if let Some(reported) = answer.return_length {
        if return_length != 0 {
            write_unaligned(return_length as *mut u32, reported);
        }
    }
    answer.status as i32
}

/// `ZwQueryObject` routes handle flags and File ObjectNameInformation to their exact owners.
/// Other classes fail explicitly rather than returning an invented object record.
pub(super) extern "win64" fn query_object(
    handle: u64,
    class: u32,
    information: u64,
    length: u32,
    return_length: u64,
) -> i32 {
    if class == 4 {
        return object_handle_flags::query_information(handle, information, length, return_length);
    }
    if class != 1 {
        return STATUS_NOT_SUPPORTED_LOCAL;
    }
    if handle == 0 {
        return STATUS_INVALID_PARAMETER_LOCAL;
    }
    if length < 16 {
        if return_length != 0 {
            unsafe { write_unaligned(return_length as *mut u32, 16) };
        }
        return STATUS_INFO_LENGTH_MISMATCH;
    }
    if information == 0 {
        return STATUS_INVALID_PARAMETER_LOCAL;
    }
    unsafe {
        let device_packet = pool_alloc(FILE_OBJECT_NAME_SCRATCH_BYTES as u64);
        if device_packet == 0 {
            return STATUS_INSUFFICIENT_RESOURCES_LOCAL;
        }
        let generation = provider_pool_allocation_identity(device_packet)
            .expect("File ObjectNameInformation packet identity").allocation_generation;
        let pin = pin_component_provider_pool_packet_exact(
            device_packet, FILE_OBJECT_NAME_SCRATCH_BYTES, generation,
        ).expect("File ObjectNameInformation exact packet pin");
        let (words, raw, device_bytes, file_id, spare) = crate::driver_launch::call_on5_raw(
            (W32_FILE_OBJECT_LABEL << 12) | 5,
            W32_FILE_OBJECT_DEVICE_NAME,
            device_packet,
            FILE_OBJECT_NAME_SCRATCH_BYTES as u64,
            handle,
            generation,
        );
        let canonical = raw == raw as u32 as u64 || raw == raw as u32 as i32 as i64 as u64;
        if words != 4 || !canonical || spare != 0 {
            crate::provider_bugcheck::report(0xc4, [W32_FILE_OBJECT_LABEL, device_packet, words, raw]);
        }
        if !release_component_provider_pool_packet_exact(pin) {
            crate::provider_bugcheck::report(0xc4,
                [W32_FILE_OBJECT_LABEL, device_packet, generation, 0]);
        }
        let status = raw as u32 as i32;
        if status != 0 {
            if !provider_pool_free(device_packet) {
                crate::provider_bugcheck::report(
                    0xc4,
                    [W32_FILE_OBJECT_LABEL, device_packet, 0, 0],
                );
            }
            return status;
        }
        let count = read_unaligned(device_packet as *const u32) as usize;
        if count % 2 != 0
            || count > FILE_OBJECT_NAME_SCRATCH_BYTES - 4
            || count as u64 != device_bytes
            || file_id == 0
        {
            crate::provider_bugcheck::report(
                0xc4,
                [
                    W32_FILE_OBJECT_LABEL,
                    device_packet,
                    count as u64,
                    device_bytes,
                ],
            );
        }
        let mut device_name = Vec::new();
        if device_name.try_reserve_exact(count / 2).is_err() {
            if !provider_pool_free(device_packet) {
                crate::provider_bugcheck::report(
                    0xc4,
                    [W32_FILE_OBJECT_LABEL, device_packet, 3, 0],
                );
            }
            return STATUS_INSUFFICIENT_RESOURCES_LOCAL;
        }
        for offset in (0..count).step_by(2) {
            device_name.push(read_unaligned(
                (device_packet + 4 + offset as u64) as *const u16,
            ));
        }
        if !provider_pool_free(device_packet) {
            crate::provider_bugcheck::report(0xc4, [W32_FILE_OBJECT_LABEL, device_packet, 1, 0]);
        }

        let file_info = pool_alloc(FILE_OBJECT_NAME_SCRATCH_BYTES as u64);
        if file_info == 0 {
            return STATUS_INSUFFICIENT_RESOURCES_LOCAL;
        }
        let mut iosb = [0u64; 2];
        let query_status = file_query::query_information_expected(
            handle,
            iosb.as_mut_ptr() as u64,
            file_info,
            FILE_OBJECT_NAME_SCRATCH_BYTES as u32,
            9, // FileNameInformation
            file_id,
        );
        let source =
            core::slice::from_raw_parts(file_info as *const u8, FILE_OBJECT_NAME_SCRATCH_BYTES);
        let result = publish_name(
            &device_name, query_status, source, iosb[1], information, length, return_length,
        );
        if !provider_pool_free(file_info) {
            crate::provider_bugcheck::report(0xc4, [W32_FILE_OBJECT_LABEL, file_info, 2, 0]);
        }
        result
    }
}
