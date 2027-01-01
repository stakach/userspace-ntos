//! Objects a driver opens or names by path: `ZwOpenEvent`, `ZwOpenSymbolicLinkObject`,
//! `ZwQuerySymbolicLinkObject`, `ObQueryNameString` and `MmGetSystemRoutineAddress`.
//!
//! Names cross in the lane's argument page. The executive looks them up in the same namespace, and
//! puts the handles in the same tables, as it does for a user-mode caller.

use super::*;
use crate::spawn_hosts::PumpChannel;
use nt_object_manager::name_query::{object_name_information_bytes, write_object_name_information};

pub(super) const LABEL: u64 = 0x7F7;

const OPEN_EVENT: u64 = 1;
const OPEN_SYMBOLIC_LINK: u64 = 2;
const QUERY_SYMBOLIC_LINK: u64 = 3;
const DEVICE_NAME: u64 = 4;
const SYSTEM_ROUTINE: u64 = 5;

const OBJECT_ATTRIBUTES_BYTES: u32 = 0x30;
const STATUS_OBJECT_NAME_INVALID: i32 = 0xC000_0033_u32 as i32;
const STATUS_INFO_LENGTH_MISMATCH: i32 = 0xC000_0004_u32 as i32;

type ObjectName = HostedAscii<HOSTED_REGISTRY_PATH_MAX>;

// --- in the driver ---

unsafe fn call(operation: u64, a1: u64, a2: u64, a3: u64) -> (i32, u64) {
    let (words, raw, value, unused0, unused1) =
        call_on4_raw((LABEL << 12) | 4, operation, a1, a2, a3);
    if words != 4 || raw >> 32 != 0 || unused0 != 0 || unused1 != 0 {
        crate::provider_bugcheck::report(0xc4, [LABEL, operation, words, raw]);
    }
    (raw as u32 as i32, value)
}

unsafe fn open(operation: u64, handle_out: u64, desired_access: u32, attributes: u64) -> i32 {
    if handle_out == 0 {
        return STATUS_ACCESS_VIOLATION;
    }
    write_unaligned(handle_out as *mut u64, 0);
    if attributes == 0 || read_unaligned(attributes as *const u32) != OBJECT_ATTRIBUTES_BYTES {
        return STATUS_INVALID_PARAMETER;
    }
    let flags = read_unaligned((attributes + 0x18) as *const u32);
    let Some((root, name)) =
        object_attributes_root_and_name::<HOSTED_REGISTRY_PATH_MAX>(attributes)
    else {
        return STATUS_OBJECT_NAME_INVALID;
    };
    if name.is_empty()
        || !write_registry_arg_ascii(HOSTED_REGISTRY_ARG_KEY_LEN, HOSTED_REGISTRY_ARG_KEY_OFF, &name)
    {
        return STATUS_OBJECT_NAME_INVALID;
    }
    let (status, handle) = call(operation, u64::from(desired_access), u64::from(flags), root);
    if status == STATUS_SUCCESS {
        write_unaligned(handle_out as *mut u64, handle);
    }
    status
}

/// `NTSTATUS ZwOpenEvent(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES)`.
extern "win64" fn zw_open_event(handle_out: u64, desired_access: u32, attributes: u64) -> i32 {
    unsafe { open(OPEN_EVENT, handle_out, desired_access, attributes) }
}

/// `NTSTATUS ZwOpenSymbolicLinkObject(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES)`.
extern "win64" fn zw_open_symbolic_link_object(
    handle_out: u64,
    desired_access: u32,
    attributes: u64,
) -> i32 {
    unsafe { open(OPEN_SYMBOLIC_LINK, handle_out, desired_access, attributes) }
}

/// The name an operation answered with, from this lane's argument page.
unsafe fn answered_name() -> Option<ObjectName> {
    read_registry_arg_ascii_at(
        hosted_lane_window::component_arg(),
        HOSTED_REGISTRY_ARG_KEY_LEN,
        HOSTED_REGISTRY_ARG_KEY_OFF,
        true,
    )
}

/// `NTSTATUS ZwQuerySymbolicLinkObject(HANDLE, PUNICODE_STRING LinkTarget, PULONG ReturnedLength)`.
extern "win64" fn zw_query_symbolic_link_object(handle: u64, target: u64, length: u64) -> i32 {
    unsafe {
        if target == 0 {
            return STATUS_ACCESS_VIOLATION;
        }
        let (status, _) = call(QUERY_SYMBOLIC_LINK, handle, 0, 0);
        if status != STATUS_SUCCESS {
            return status;
        }
        let Some(name) = answered_name() else {
            return STATUS_OBJECT_NAME_INVALID;
        };
        let bytes = name.as_bytes().len() * 2;
        if length != 0 {
            write_unaligned(length as *mut u32, bytes as u32);
        }
        if bytes > usize::from(read_unaligned((target + 2) as *const u16)) {
            return STATUS_BUFFER_TOO_SMALL;
        }
        let buffer = read_unaligned((target + 8) as *const u64);
        for (index, &byte) in name.as_bytes().iter().enumerate() {
            write_unaligned((buffer + index as u64 * 2) as *mut u16, u16::from(byte));
        }
        write_unaligned(target as *mut u16, bytes as u16);
        STATUS_SUCCESS
    }
}

/// The name of one of this driver's devices, if it has one.
pub(super) unsafe fn name_of_device(device: u64) -> Option<ObjectName> {
    (call(DEVICE_NAME, device, 0, 0).0 == STATUS_SUCCESS).then(|| answered_name())?
}

/// `NTSTATUS ObQueryNameString(PVOID Object, POBJECT_NAME_INFORMATION, ULONG Length,
/// PULONG ReturnLength)`. Device and driver objects are named here; another object is refused.
extern "win64" fn ob_query_name_string(
    object: u64,
    information: u64,
    length: u32,
    return_length: u64,
) -> i32 {
    unsafe {
        let name = if is_driver_object(object) {
            unicode_string_to_hosted_ascii::<HOSTED_REGISTRY_PATH_MAX>(
                object + crate::hosted_driver_projection::WDM_X64_DRIVER_OBJECT_NAME_OFFSET,
                false,
            )
        } else {
            let (status, _) = call(DEVICE_NAME, object, 0, 0);
            if status != STATUS_SUCCESS {
                return status;
            }
            answered_name()
        };
        let Some(name) = name else {
            return STATUS_OBJECT_NAME_INVALID;
        };
        let needed = object_name_information_bytes(name.as_bytes());
        write_unaligned(return_length as *mut u32, needed as u32);
        if needed > length as usize {
            return STATUS_INFO_LENGTH_MISMATCH;
        }
        let output = core::slice::from_raw_parts_mut(information as *mut u8, needed);
        match write_object_name_information(name.as_bytes(), information, output) {
            Some(_) => STATUS_SUCCESS,
            None => STATUS_OBJECT_NAME_INVALID,
        }
    }
}

/// A DRIVER_OBJECT carries its own path. Drivers only ever see their own and copies of others.
unsafe fn is_driver_object(object: u64) -> bool {
    read_unaligned(object as *const u16) == crate::hosted_driver_projection::IO_TYPE_DRIVER
}

/// `PVOID MmGetSystemRoutineAddress(PUNICODE_STRING)`: null when the kernel has no such export.
extern "win64" fn mm_get_system_routine_address(name: u64) -> u64 {
    unsafe {
        let Some(name) = unicode_string_to_hosted_ascii::<HOSTED_REGISTRY_PATH_MAX>(name, false)
        else {
            return 0;
        };
        if name.is_empty()
            || !write_registry_arg_ascii(
                HOSTED_REGISTRY_ARG_KEY_LEN,
                HOSTED_REGISTRY_ARG_KEY_OFF,
                &name,
            )
        {
            return 0;
        }
        let (status, address) = call(SYSTEM_ROUTINE, 0, 0, 0);
        if status == STATUS_SUCCESS { address } else { 0 }
    }
}

pub(super) fn bind(reg: &mut DriverExportRegistry) {
    reg.bind("ZwOpenEvent", zw_open_event as *const () as usize as u64);
    reg.bind(
        "ZwOpenSymbolicLinkObject",
        zw_open_symbolic_link_object as *const () as usize as u64,
    );
    reg.bind(
        "ZwQuerySymbolicLinkObject",
        zw_query_symbolic_link_object as *const () as usize as u64,
    );
    reg.bind(
        "MmGetSystemRoutineAddress",
        mm_get_system_routine_address as *const () as usize as u64,
    );
    reg.bind("ObQueryNameString", ob_query_name_string as *const () as usize as u64);
}

// --- in the executive ---

/// The pump authenticated the badge and Reply; the driver instance and its caller are resolved
/// again here.
pub(crate) unsafe fn service(
    channel: &PumpChannel,
    reply_cap: u64,
    words: [u64; 4],
) -> (i32, u64) {
    match serve(channel, reply_cap, words) {
        Ok(handle) => (STATUS_SUCCESS, handle),
        Err(status) => (status as i32, 0),
    }
}

unsafe fn serve(
    channel: &PumpChannel,
    reply_cap: u64,
    [operation, a1, a2, a3]: [u64; 4],
) -> Result<u64, u32> {
    const INVALID: u32 = nt_process::STATUS_INVALID_PARAMETER;
    let (_, instance) = instance_for_pump_channel(channel, reply_cap).ok_or(INVALID)?;
    let arguments = hosted_lane_window::executive_arg(channel.shared_va, instance.exec_arg_va);
    if arguments == 0 {
        return Err(INVALID);
    }
    if operation == DEVICE_NAME {
        return answer_name(arguments, &device_name(instance, a1)?).map(|()| 0);
    }
    if operation == SYSTEM_ROUTINE {
        return system_routine(instance, &staged_name(arguments)?);
    }
    let caller = crate::provider_registry_caller::resolve(channel)?;
    let live = crate::service_sec_image::registry_live_handler();
    if operation == QUERY_SYMBOLIC_LINK {
        return match live {
            Ok(handler) => {
                answer_name(arguments, handler.provider_symbolic_link_target(caller, a1)?)
            }
            Err(_) => answer_name(
                arguments, &crate::boot_named_objects::symbolic_link_target(caller, a1)?),
        }
        .map(|()| 0);
    }
    let name = staged_name(arguments)?;
    let access = u32::try_from(a1).map_err(|_| INVALID)?;
    let attributes = u32::try_from(a2).map_err(|_| INVALID)?;
    let handler = match live {
        Ok(handler) => handler,
        Err(_) if operation == OPEN_SYMBOLIC_LINK => {
            return crate::boot_named_objects::open_symbolic_link(
                caller, access, attributes, a3, name.as_bytes());
        }
        Err(status) => return Err(status),
    };
    match operation {
        OPEN_EVENT => {
            handler.provider_open_named_event(caller, access, attributes, a3, name.as_bytes())
        }
        OPEN_SYMBOLIC_LINK => {
            handler.provider_open_symbolic_link(caller, access, attributes, a3, name.as_bytes())
        }
        _ => Err(INVALID),
    }
}

unsafe fn staged_name(arguments: u64) -> Result<ObjectName, u32> {
    read_registry_arg_ascii_at(
        arguments,
        HOSTED_REGISTRY_ARG_KEY_LEN,
        HOSTED_REGISTRY_ARG_KEY_OFF,
        false,
    )
    .ok_or(STATUS_OBJECT_NAME_INVALID as u32)
}

/// The address an import of this name would get in this driver's image.
fn system_routine(instance: DriverInstance, name: &ObjectName) -> Result<u64, u32> {
    const INVALID: u32 = STATUS_OBJECT_NAME_INVALID as u32;
    let name = core::str::from_utf8(name.as_bytes()).map_err(|_| INVALID)?;
    let raised = instance.seh_linkage.and_then(|linkage| linkage.kernel_export(name));
    Ok(raised.or_else(|| kernel_export_addr(name)).unwrap_or(0))
}

/// The name of the device behind a DEVICE_OBJECT of this driver's domain; empty when it has none.
fn device_name(instance: DriverInstance, address: u64) -> Result<Vec<u8>, u32> {
    let domain = instance_domain_identity(instance).ok_or(nt_process::STATUS_INVALID_HANDLE)?;
    let io = io_manager_mut();
    let device = io
        .hosted_device_by_identity(domain, address)
        .and_then(|id| io.device(id))
        .ok_or(STATUS_NOT_SUPPORTED as u32)?;
    let Some(name) = device.name.as_ref() else {
        return Ok(Vec::new());
    };
    name.to_units()
        .iter()
        .map(|&unit| u8::try_from(unit).ok().filter(u8::is_ascii))
        .collect::<Option<Vec<u8>>>()
        .ok_or(STATUS_OBJECT_NAME_INVALID as u32)
}

unsafe fn answer_name(arguments: u64, name: &[u8]) -> Result<(), u32> {
    if name.len() > HOSTED_REGISTRY_PATH_MAX {
        return Err(STATUS_OBJECT_NAME_INVALID as u32);
    }
    core::ptr::copy_nonoverlapping(
        name.as_ptr(),
        (arguments + HOSTED_REGISTRY_ARG_KEY_OFF) as *mut u8,
        name.len(),
    );
    write_volatile((arguments + HOSTED_REGISTRY_ARG_KEY_LEN) as *mut u32, name.len() as u32);
    Ok(())
}
