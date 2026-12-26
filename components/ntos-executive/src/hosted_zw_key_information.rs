//! Hosted-driver `ZwQueryKey` and `ZwEnumerateKey` over the same authenticated registry handle
//! table used by its other Zw registry calls.

use super::*;

/// Stage one encoded information record in the caller's argument frame.
pub(super) unsafe fn stage_information(
    arg: u64,
    information: Result<(alloc::vec::Vec<u8>, usize), i32>,
) -> (i32, u64, u64) {
    let (encoded, minimum) = match information {
        Ok(information) => information,
        Err(status) => return (status, 0, 0),
    };
    let sizes = (encoded.len() as u64, minimum as u64);
    if encoded.len() > HOSTED_REGISTRY_VALUE_SCRATCH_MAX || minimum > encoded.len() {
        return (STATUS_BUFFER_TOO_SMALL, sizes.0, sizes.1);
    }
    core::ptr::copy_nonoverlapping(
        encoded.as_ptr(),
        (arg + HOSTED_REGISTRY_ARG_DATA_OFF) as *mut u8,
        encoded.len(),
    );
    write_volatile((arg + HOSTED_REGISTRY_ARG_DATA_LEN) as *mut u32, encoded.len() as u32);
    (STATUS_SUCCESS, sizes.0, sizes.1)
}

/// The enclosing registry broker has authenticated the physical call, native
/// caller, and retained Reply. Only a copied information buffer crosses back
/// into the component's shared argument frame.
pub(super) unsafe fn service_query(
    caller: nt_process::native_handle::NativeHandleCaller,
    arg: u64,
    handle: u64,
    information_class: u64,
) -> (i32, u64, u64) {
    let Ok(class) = u32::try_from(information_class) else {
        return (STATUS_INVALID_PARAMETER, 0, 0);
    };
    let Ok(slot) = driver_registry_handle_slot(caller, handle, 1) else {
        return (STATUS_INVALID_HANDLE, 0, 0);
    };
    stage_information(arg, driver_registry_operations::query_key(slot.target, class))
}

/// The enumerated child is described exactly as `ZwQueryKey` describes an open key.
pub(super) unsafe fn service_enumerate(
    caller: nt_process::native_handle::NativeHandleCaller,
    arg: u64,
    handle: u64,
    index: u64,
    information_class: u64,
) -> (i32, u64, u64) {
    let (Ok(index), Ok(class @ 0..=2)) =
        (u32::try_from(index), u32::try_from(information_class))
    else {
        return (STATUS_INVALID_PARAMETER, 0, 0);
    };
    let Ok(slot) = driver_registry_handle_slot(caller, handle, 8) else {
        return (STATUS_INVALID_HANDLE, 0, 0);
    };
    stage_information(
        arg,
        driver_registry_operations::enumerate_key(slot.target, index, class),
    )
}

/// `NTSTATUS ZwQueryKey(HANDLE, KEY_INFORMATION_CLASS, PVOID, ULONG, PULONG)`.
pub(super) extern "win64" fn s_zw_query_key(
    handle: u64,
    information_class: u32,
    information: u64,
    length: u32,
    result_length: u64,
) -> i32 {
    unsafe {
        if result_length == 0 {
            return STATUS_ACCESS_VIOLATION;
        }
        let staged = hosted_registry_broker_call(
            HOSTED_REGISTRY_OP_QUERY_KEY,
            handle,
            information_class as u64,
            0,
        );
        deliver_key_information(staged, information, length, result_length)
    }
}

/// `NTSTATUS ZwEnumerateKey(HANDLE, ULONG, KEY_INFORMATION_CLASS, PVOID, ULONG, PULONG)`.
pub(super) extern "win64" fn s_zw_enumerate_key(
    handle: u64,
    index: u32,
    information_class: u32,
    information: u64,
    length: u32,
    result_length: u64,
) -> i32 {
    unsafe {
        if result_length == 0 {
            return STATUS_ACCESS_VIOLATION;
        }
        let staged = hosted_registry_broker_call(
            HOSTED_REGISTRY_OP_ENUMERATE_KEY,
            handle,
            index as u64,
            information_class as u64,
        );
        deliver_key_information(staged, information, length, result_length)
    }
}

/// Copy the staged record to the driver: nothing below the class's fixed part, a truncated
/// record with STATUS_BUFFER_OVERFLOW below its full size.
unsafe fn deliver_key_information(
    (status, required, minimum): (i32, u64, u64),
    information: u64,
    length: u32,
    result_length: u64,
) -> i32 {
    if status != STATUS_SUCCESS {
        write_unaligned(
            result_length as *mut u32,
            if status == STATUS_BUFFER_TOO_SMALL {
                u32::try_from(required).unwrap_or(0)
            } else {
                0
            },
        );
        return status;
    }
    let (Ok(required), Ok(minimum)) = (usize::try_from(required), usize::try_from(minimum)) else {
        return STATUS_INVALID_PARAMETER;
    };
    if required > HOSTED_REGISTRY_VALUE_SCRATCH_MAX || minimum > required {
        return STATUS_INVALID_PARAMETER;
    }
    write_unaligned(result_length as *mut u32, required as u32);
    if (length as usize) < minimum {
        return STATUS_BUFFER_TOO_SMALL;
    }
    let copy_len = (length as usize).min(required);
    if copy_len != 0 {
        if information == 0 {
            return STATUS_ACCESS_VIOLATION;
        }
        core::ptr::copy_nonoverlapping(
            registry_arg_data_slice(required as u32).as_ptr(),
            information as *mut u8,
            copy_len,
        );
    }
    if copy_len < required {
        STATUS_BUFFER_OVERFLOW as i32
    } else {
        STATUS_SUCCESS
    }
}
