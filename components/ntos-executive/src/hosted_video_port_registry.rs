//! The registry parameters of a display adapter, below `<RegistryPath>\Device<n>`. The device map
//! names the same key, so the display driver finds them there.

use super::*;

const RTL_REGISTRY_ABSOLUTE: u32 = 0;

unsafe fn adapter_key() -> Option<HostedAscii<HOSTED_REGISTRY_PATH_MAX>> {
    let initialization = HOSTED_VIDEO_PORT_INITIALIZATION?;
    let mut path = initialization.registry_path_ascii;
    (!path.is_empty()
        && path.push_str(r"\Device")
        && hosted_ascii_push_decimal_u32(&mut path, initialization.data.starting_device_number))
    .then_some(path)
}

/// `VP_STATUS VideoPortSetRegistryParameters(PVOID, PWSTR ValueName, PVOID ValueData, ULONG)`.
pub(super) extern "win64" fn set_registry_parameters(
    _hw_device_extension: u64,
    value_name: u64,
    value_data: u64,
    value_length: u32,
) -> u32 {
    if value_name == 0 || (value_length != 0 && value_data == 0) {
        return VP_ERROR_INVALID_PARAMETER;
    }
    let Some(key) = (unsafe { adapter_key() }) else {
        return VP_ERROR_DEV_NOT_EXIST;
    };
    let mut path = [0u16; HOSTED_REGISTRY_PATH_MAX + 1];
    for (unit, byte) in path.iter_mut().zip(key.as_bytes()) {
        *unit = u16::from(*byte);
    }
    let status = hosted_rtl_registry_write::write_registry_value(
        RTL_REGISTRY_ABSOLUTE,
        path.as_ptr() as u64,
        value_name,
        REG_BINARY,
        value_data,
        value_length,
    );
    if status < 0 {
        VP_ERROR_INVALID_PARAMETER
    } else {
        VP_NO_ERROR
    }
}
