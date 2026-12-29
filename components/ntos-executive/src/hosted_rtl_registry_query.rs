//! `RtlQueryRegistryValues` for drivers: `nt_rtl::registry_query` over our `Zw` registry calls.

use alloc::vec::Vec;

use super::*;
use nt_config_client::{plan_rtl_registry_delete, RtlRegistryDeleteTarget};
use nt_rtl::registry_query::{
    query_registry_values, QueryCallback, QueryTableEntry, RegistrySource, RegistryValue,
};

const RTL_REGISTRY_HANDLE: u32 = 0x4000_0000;
const MAXIMUM_ALLOWED: u32 = 0x0200_0000;
const OBJ_CASE_INSENSITIVE_KERNEL_HANDLE: u64 = 0x240;
const KEY_VALUE_FULL_INFORMATION: u32 = 1;
/// Enough for most values, so that they are read once.
const FIRST_READ: usize = 0x100;

/// The strings of the query's `Environment` are only needed for a value with a `%variable%`.
struct DriverRegistry {
    environment: u64,
}

fn unicode_string(units: &[u16]) -> Result<[u64; 2], i32> {
    let bytes = u16::try_from(units.len() * 2).map_err(|_| STATUS_INVALID_PARAMETER)?;
    Ok([u64::from(bytes) | u64::from(bytes) << 16, units.as_ptr() as u64])
}

unsafe fn name_units(name: u64) -> Vec<u16> {
    let mut units = Vec::new();
    loop {
        let unit = read_unaligned((name + units.len() as u64 * 2) as *const u16);
        if unit == 0 {
            return units;
        }
        units.push(unit);
    }
}

unsafe fn open_key(root: u64, name: &[u16]) -> Result<u64, i32> {
    let name = unicode_string(name)?;
    let attributes =
        [48u64, root, name.as_ptr() as u64, OBJ_CASE_INSENSITIVE_KERNEL_HANDLE, 0, 0];
    let mut handle = 0u64;
    let handle_out = &raw mut handle as u64;
    match s_zw_open_key(handle_out, MAXIMUM_ALLOWED, attributes.as_ptr() as u64) {
        STATUS_SUCCESS => Ok(handle),
        status => Err(status),
    }
}

/// `read(buffer, length, result_length)` with a buffer that is large enough.
unsafe fn full_information(
    read: impl Fn(u64, u32, u64) -> i32,
) -> Result<RegistryValue, i32> {
    let mut buffer = Vec::<u8>::new();
    let mut size = FIRST_READ;
    loop {
        buffer.clear();
        buffer.try_reserve_exact(size).map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
        buffer.resize(size, 0);
        let mut required = 0u32;
        let status = read(buffer.as_mut_ptr() as u64, size as u32, &raw mut required as u64);
        let too_small = status == STATUS_BUFFER_TOO_SMALL || status == STATUS_BUFFER_OVERFLOW as i32;
        if too_small && required as usize > size {
            size = required as usize;
            continue;
        }
        if status != STATUS_SUCCESS {
            return Err(status);
        }
        let field = |at: usize| u32::from_le_bytes(buffer[at..at + 4].try_into().unwrap()) as usize;
        let (data_offset, data_length, name_length) = (field(8), field(12), field(16));
        let name = buffer.get(20..20 + name_length).ok_or(STATUS_INVALID_PARAMETER)?;
        // An empty value has no data to point at.
        let data = match data_length {
            0 => &[][..],
            _ => buffer.get(data_offset..data_offset + data_length)
                .ok_or(STATUS_INVALID_PARAMETER)?,
        };
        return Ok(RegistryValue {
            name: name.chunks_exact(2).map(|unit| u16::from_le_bytes([unit[0], unit[1]])).collect(),
            value_type: field(4) as u32,
            data: data.to_vec(),
        });
    }
}

impl RegistrySource for DriverRegistry {
    fn open(&mut self, parent: u64, name: u64) -> Result<u64, i32> {
        unsafe { open_key(parent, &name_units(name)) }
    }

    fn close(&mut self, key: u64) {
        let _ = s_zw_close(key);
    }

    fn query(&mut self, key: u64, name: u64) -> Result<RegistryValue, i32> {
        unsafe {
            let units = name_units(name);
            let name = unicode_string(&units)?;
            full_information(|buffer, length, required| {
                s_zw_query_value_key(
                    key, name.as_ptr() as u64, KEY_VALUE_FULL_INFORMATION, buffer, length, required,
                )
            })
        }
    }

    fn enumerate(&mut self, key: u64, index: u32) -> Result<RegistryValue, i32> {
        unsafe {
            full_information(|buffer, length, required| {
                hosted_zw_enumerate_value_key::s_zw_enumerate_value_key(
                    key, index, KEY_VALUE_FULL_INFORMATION, buffer, length, required,
                )
            })
        }
    }

    fn delete(&mut self, key: u64, name: u64) -> i32 {
        let units = unsafe { name_units(name) };
        match unicode_string(&units) {
            Ok(name) => s_zw_delete_value_key(key, name.as_ptr() as u64),
            Err(status) => status,
        }
    }

    /// The kernel has no environment of its own, and an unknown variable stays as it is.
    fn expand(&mut self, text: &[u16]) -> Result<Vec<u16>, i32> {
        if self.environment != 0 {
            return Err(STATUS_NOT_SUPPORTED);
        }
        Ok(text.to_vec())
    }

    fn allocate_string(&mut self, bytes: usize) -> u64 {
        unsafe { pool_alloc(bytes as u64) }
    }

    unsafe fn call(&mut self, routine: u64, call: &QueryCallback) -> i32 {
        call_hosted_pe(routine, &[
            call.name, u64::from(call.value_type), call.data, u64::from(call.length), call.context,
            call.entry_context,
        ]) as u32 as i32
    }
}

/// `NTSTATUS RtlQueryRegistryValues(ULONG, PCWSTR, PRTL_QUERY_REGISTRY_TABLE, PVOID, PVOID)`.
pub(super) extern "win64" fn query_registry_values_export(
    relative_to: u32,
    path: u64,
    query_table: u64,
    context: u64,
    environment: u64,
) -> i32 {
    if query_table == 0 {
        return STATUS_INVALID_PARAMETER;
    }
    unsafe {
        let is_handle = relative_to & RTL_REGISTRY_HANDLE != 0;
        let key_path = if is_handle || path == 0 {
            None
        } else {
            match wide_cstr_to_hosted_ascii::<HOSTED_REGISTRY_PATH_MAX>(path) {
                Some(path) => Some(path),
                None => return STATUS_INVALID_PARAMETER,
            }
        };
        let plan = plan_rtl_registry_delete(relative_to, key_path.as_ref().map(HostedAscii::as_str));
        let top = match plan {
            Ok(RtlRegistryDeleteTarget::BorrowedHandle) => path,
            Ok(RtlRegistryDeleteTarget::CreateKey(path)) => {
                match open_key(0, &path.encode_utf16().collect::<Vec<_>>()) {
                    Ok(key) => key,
                    Err(status) => return status,
                }
            }
            Err(status) => return status,
        };
        let status = query_registry_values(
            &mut DriverRegistry { environment }, top, query_table as *const QueryTableEntry, context,
        );
        if !is_handle {
            let _ = s_zw_close(top);
        }
        status
    }
}
