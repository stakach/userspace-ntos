//! The driver's side of `ObOpenObjectByPointer` for file objects.

use super::*;

pub(super) const OPERATION: u64 = 14;
const STATUS_OBJECT_TYPE_MISMATCH: i32 = nt_process::native_handle::STATUS_OBJECT_TYPE_MISMATCH as i32;

unsafe fn is_file_object(object: u64) -> bool {
    hosted_file_objects::fo_is_registered(object) || consumer_file_object_in_local_pool(object)
}

/// `None` when neither the object nor the requested type is a file.
pub(super) unsafe fn open_if_file(
    object: u64,
    handle_attributes: u32,
    passed_access_state: u64,
    desired_access: u32,
    object_type: u64,
    access_mode: u8,
    handle_out: u64,
) -> Option<i32> {
    let wants_file = object_type == FSD_DATA_IO_FILE_OBJECT_TYPE_BODY_VA;
    if !wants_file && object_type != 0 {
        return None;
    }
    if object == 0 || !is_file_object(object) {
        return wants_file.then_some(STATUS_OBJECT_TYPE_MISMATCH);
    }
    if handle_out == 0 {
        return Some(STATUS_ACCESS_VIOLATION);
    }
    write_unaligned(handle_out as *mut u64, 0);
    if access_mode > 1 {
        return Some(STATUS_INVALID_PARAMETER);
    }
    if passed_access_state != 0 {
        return Some(STATUS_NOT_SUPPORTED);
    }
    let access = u64::from(desired_access) | (u64::from(handle_attributes) << 32);
    let (words, status, handle, unused0, unused1) = call_on4_raw(
        (FSD_SERVICE_FILE_LABEL << 12) | 4,
        OPERATION,
        object,
        access,
        u64::from(access_mode),
    );
    let result = status as u32 as i32;
    if words != 4
        || unused0 != 0
        || unused1 != 0
        || (result == STATUS_SUCCESS) != (handle != 0)
    {
        crate::provider_bugcheck::report(0xc4, [FSD_SERVICE_FILE_LABEL, OPERATION, words, status]);
    }
    if result == STATUS_SUCCESS {
        write_unaligned(handle_out as *mut u64, handle);
    }
    Some(result)
}
