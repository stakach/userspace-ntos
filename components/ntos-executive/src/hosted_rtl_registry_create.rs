//! Registry helpers that create a key: `RtlCreateRegistryKey` and `IoSetSystemPartition`.

use super::*;
use nt_config_client::RtlRegistryDeleteTarget;

const SETUP_KEY: &str = r"\Registry\Machine\SYSTEM\Setup";
const SYSTEM_PARTITION_VALUE: &[u8] = b"SystemPartition";
const REG_SZ: u32 = 1;

/// `NTSTATUS RtlCreateRegistryKey(ULONG RelativeTo, PWSTR Path)`: create the key or open the
/// existing one, then close it.
extern "win64" fn create_registry_key(relative_to: u32, path: u64) -> i32 {
    unsafe {
        match hosted_rtl_registry_delete::open_target(relative_to, path) {
            Ok((handle, true)) => s_zw_close(handle),
            Ok((_, false)) => STATUS_SUCCESS,
            Err(status) => status,
        }
    }
}

/// `NTSTATUS IoSetSystemPartition(PUNICODE_STRING VolumeNameString)`: record the volume the system
/// started from as `HKLM\SYSTEM\Setup!SystemPartition`.
extern "win64" fn io_set_system_partition(volume_name: u64) -> i32 {
    unsafe {
        let length = u64::from(read_unaligned(volume_name as *const u16));
        let source = read_unaligned((volume_name + 8) as *const u64);
        // The stored string ends in a NUL, which a counted name need not have.
        let text = pool_alloc(length + 2);
        if text == 0 {
            return nt_process::STATUS_INSUFFICIENT_RESOURCES as i32;
        }
        core::ptr::copy_nonoverlapping(source as *const u8, text as *mut u8, length as usize);
        write_unaligned((text + length) as *mut u16, 0);
        let status = write_system_partition(text, (length + 2) as u32);
        s_ex_free_pool(text);
        status
    }
}

unsafe fn write_system_partition(text: u64, bytes: u32) -> i32 {
    let mut name = [0u16; SYSTEM_PARTITION_VALUE.len() + 1];
    for (unit, byte) in name.iter_mut().zip(SYSTEM_PARTITION_VALUE) {
        *unit = u16::from(*byte);
    }
    let name_bytes = (SYSTEM_PARTITION_VALUE.len() * 2) as u64;
    let value_name = [name_bytes | ((name_bytes + 2) << 16), name.as_ptr() as u64];
    let target = RtlRegistryDeleteTarget::CreateKey(SETUP_KEY.into());
    let (handle, _) = match hosted_rtl_registry_delete::open_planned_target(target, 0) {
        Ok(opened) => opened,
        Err(status) => return status,
    };
    let status =
        s_zw_set_value_key(handle, value_name.as_ptr() as u64, 0, REG_SZ, text, bytes);
    let _ = s_zw_close(handle);
    status
}

pub(super) fn bind(reg: &mut DriverExportRegistry) {
    reg.bind("RtlCreateRegistryKey", create_registry_key as *const () as usize as u64);
    reg.bind("IoSetSystemPartition", io_set_system_partition as *const () as usize as u64);
}
