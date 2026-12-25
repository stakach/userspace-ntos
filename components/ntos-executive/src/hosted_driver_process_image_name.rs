//! `SeLocateProcessImageName`: the name of the File a process was created from.
//!
//! The root answers for a process the driver may use, a few units per call. The name of a live
//! process does not change, so the calls read one name.

use super::*;
use nt_io_abi::name_chunk;

pub(super) const LABEL: u64 = 0x7DE;
const UNICODE_STRING_BYTES: u64 = 0x10;
const MAX_UNITS: u64 = 0x7ffe;

fn request(process: u64, offset: u64) -> (i32, u64, [u64; 2]) {
    unsafe {
        let (words, raw, units, low, high) =
            call_on4_raw((LABEL << 12) | 4, process, offset, 0, 0);
        let status = raw as u32 as i32;
        if words != 4 || raw >> 32 != 0 || units > MAX_UNITS
            || (status == STATUS_SUCCESS) != (units != 0)
        {
            crate::provider_bugcheck::report(0xc4, [LABEL, offset, words, raw]);
        }
        (status, units, [low, high])
    }
}

/// `NTSTATUS SeLocateProcessImageName(PEPROCESS, PUNICODE_STRING *)`. The caller frees the
/// string and its characters as one pool block.
pub(super) unsafe extern "win64" fn se_locate_process_image_name(
    process: u64,
    name_out: *mut u64,
) -> i32 {
    write_unaligned(name_out, 0);
    let (status, units, mut words) = request(process, 0);
    if status != STATUS_SUCCESS {
        return status;
    }
    let string = pool_alloc(UNICODE_STRING_BYTES + (units + 1) * 2);
    if string == 0 {
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    let characters = string + UNICODE_STRING_BYTES;
    let mut offset = 0;
    loop {
        for (index, unit) in name_chunk::decode(words).into_iter().enumerate() {
            let at = offset + index as u64;
            if at < units {
                write_unaligned((characters + at * 2) as *mut u16, unit);
            }
        }
        offset += name_chunk::UNITS as u64;
        if offset >= units {
            break;
        }
        let (status, total, next) = request(process, offset);
        if status != STATUS_SUCCESS || total != units {
            pool_free(string);
            return if status != STATUS_SUCCESS { status } else { STATUS_UNSUCCESSFUL };
        }
        words = next;
    }
    write_unaligned((characters + units * 2) as *mut u16, 0);
    write_unaligned(string as *mut u16, (units * 2) as u16);
    write_unaligned((string + 2) as *mut u16, (units * 2 + 2) as u16);
    write_unaligned((string + 8) as *mut u64, characters);
    write_unaligned(name_out, string);
    STATUS_SUCCESS
}

/// Root: `(status, units in the name, the units at offset)`.
pub(crate) unsafe fn service(
    ch: &crate::spawn_hosts::PumpChannel,
    process: u64,
    offset: u64,
    active_reply_cap: u64,
) -> (i32, u64, [u64; 2]) {
    let name = || -> Result<Vec<u16>, u32> {
        let (_, instance) = instance_for_pump_channel(ch, active_reply_cap)
            .ok_or(nt_process::STATUS_INVALID_HANDLE)?;
        let caller = crate::provider_registry_caller::resolve(ch)?;
        let (pid, _) = crate::service_sec_image::with_provider_process_manager(|pm| {
            hosted_driver_process_identity::authorized_process(pm, caller, instance, process)
        })?;
        // A process with no image File, such as System, has no name.
        let name = crate::service_sec_image::registry_live_handler()?
            .process_image_path(pid)
            .ok_or(STATUS_UNSUCCESSFUL as u32)?;
        if name.is_empty() || name.len() as u64 > MAX_UNITS {
            return Err(STATUS_UNSUCCESSFUL as u32);
        }
        Ok(name)
    };
    match name() {
        Ok(name) => {
            let offset = usize::try_from(offset).unwrap_or(usize::MAX);
            (STATUS_SUCCESS, name.len() as u64, name_chunk::encode(&name, offset))
        }
        Err(status) => (status as i32, 0, [0; 2]),
    }
}
