//! `IoCreateDeviceSecure`: a device created with the security its driver names, or with what the
//! administrator set for its device class (`Class\{guid}\Properties`).
//!
//! The component stages an SDDL string or a self-relative descriptor on its argument page; root
//! reads it once and refuses the create if it is malformed, so no device is made without it.

use super::*;
use nt_io_abi::device_mutation::{DeviceSecurityForm, DeviceSecurityHeader};

const PAYLOAD_CAP: usize = FSD_ARG_BYTES as usize - DeviceSecurityHeader::SIZE;

/// `NTSTATUS IoCreateDeviceSecure(PDRIVER_OBJECT, ULONG DeviceExtensionSize, PUNICODE_STRING
/// DeviceName, DEVICE_TYPE, ULONG Characteristics, BOOLEAN Exclusive, PCUNICODE_STRING
/// DefaultSDDLString, LPCGUID DeviceClassGuid, PDEVICE_OBJECT *DeviceObject)`.
pub(super) extern "win64" fn io_create_device_secure(
    driver: u64,
    extension_size: u32,
    name: u64,
    device_type: u32,
    characteristics: u32,
    exclusive: u8,
    default_sddl: u64,
    class_guid: u64,
    device_out: u64,
) -> i32 {
    if driver == 0 || device_out == 0 {
        return STATUS_INVALID_PARAMETER;
    }
    unsafe {
        write_unaligned(device_out as *mut u64, 0);
        let mut settings = ClassSettings {
            device_type,
            characteristics,
            exclusive: u32::from(exclusive != 0),
            security: PoolBytes::EMPTY,
        };
        if class_guid != 0 {
            let status = settings.apply_class_overrides(class_guid);
            if status < 0 {
                return status;
            }
        }
        let (form, source, length) = if settings.security.length != 0 {
            (DeviceSecurityForm::Descriptor, settings.security.address, settings.security.length)
        } else {
            let Some((length, _, buffer)) = unicode_string_triplet(default_sddl) else {
                return STATUS_INVALID_PARAMETER;
            };
            if buffer == 0 || length == 0 || length & 1 != 0 {
                return STATUS_INVALID_PARAMETER;
            }
            (DeviceSecurityForm::Sddl, buffer, usize::from(length))
        };
        if length > PAYLOAD_CAP {
            return STATUS_INVALID_PARAMETER;
        }
        let _reply_guard = component_device_reply_lock();
        let header = DeviceSecurityHeader { form, length: length as u32 }.encode();
        core::ptr::copy_nonoverlapping(header.as_ptr(), hosted_lane_window::component_arg() as *mut u8, header.len());
        core::ptr::copy_nonoverlapping(
            source as *const u8,
            (hosted_lane_window::component_arg() + DeviceSecurityHeader::SIZE as u64) as *mut u8,
            length,
        );
        create_component_device(
            driver,
            extension_size,
            name,
            settings.device_type,
            settings.characteristics,
            (settings.exclusive != 0) as u8,
            HOSTED_DEVICE_OP_CREATE_SECURE,
            device_out,
        )
    }
}

struct PoolBytes {
    address: u64,
    length: usize,
}

impl PoolBytes {
    const EMPTY: Self = Self { address: 0, length: 0 };
}

impl Drop for PoolBytes {
    fn drop(&mut self) {
        if self.address != 0 {
            unsafe { pool_free(self.address) };
        }
    }
}

struct ClassSettings {
    device_type: u32,
    characteristics: u32,
    exclusive: u32,
    security: PoolBytes,
}

impl ClassSettings {
    /// Replace each setting the class key holds with the right type. A class without the key, or
    /// without a value, changes nothing.
    unsafe fn apply_class_overrides(&mut self, class_guid: u64) -> i32 {
        let Some(guid) = guid_to_hosted_ascii(class_guid) else {
            return STATUS_INVALID_PARAMETER;
        };
        let mut key = HostedAscii::<HOSTED_REGISTRY_PATH_MAX>::empty();
        if !key.push_str("\\Registry\\Machine\\System\\CurrentControlSet\\Control\\Class\\")
            || !key.push_ascii(&guid)
            || !key.push_str("\\Properties")
        {
            return STATUS_INVALID_PARAMETER;
        }
        for (name, setting) in [
            ("DeviceType", &mut self.device_type),
            ("DeviceCharacteristics", &mut self.characteristics),
            ("Exclusive", &mut self.exclusive),
        ] {
            if let Some((REG_DWORD, data)) = class_value(&key, name) {
                if let Ok(data) = <[u8; 4]>::try_from(data) {
                    *setting = u32::from_le_bytes(data);
                }
            }
        }
        if let Some((REG_BINARY, data)) = class_value(&key, "Security") {
            const SE_DACL_PRESENT: u8 = 0x04;
            if nt_security::validate_security_descriptor_bytes(data).is_ok()
                && data[2] & SE_DACL_PRESENT != 0
            {
                let address = pool_alloc(data.len() as u64);
                if address == 0 {
                    return STATUS_INSUFFICIENT_RESOURCES;
                }
                core::ptr::copy_nonoverlapping(data.as_ptr(), address as *mut u8, data.len());
                self.security = PoolBytes { address, length: data.len() };
            }
        }
        STATUS_SUCCESS
    }
}

/// A value of `key`; its data stays valid until the next registry request.
unsafe fn class_value(
    key: &HostedAscii<HOSTED_REGISTRY_PATH_MAX>,
    name: &str,
) -> Option<(u32, &'static [u8])> {
    let mut value = HostedAscii::<HOSTED_REGISTRY_PATH_MAX>::empty();
    if !value.set_str(name) {
        return None;
    }
    let (status, value_type, length) = broker_query_registry_path_value(key, &value);
    (status == STATUS_SUCCESS).then(|| (value_type, registry_arg_data_slice(length)))
}

/// Root: the descriptor a secure create staged on the instance's argument page.
pub(super) unsafe fn staged_creator_descriptor(argument_page: u64) -> Result<Vec<u8>, i32> {
    if argument_page == 0 {
        return Err(STATUS_INVALID_DEVICE_REQUEST);
    }
    let mut header = [0u8; DeviceSecurityHeader::SIZE];
    core::ptr::copy_nonoverlapping(argument_page as *const u8, header.as_mut_ptr(), header.len());
    let header = DeviceSecurityHeader::decode(header, PAYLOAD_CAP)
        .ok_or(STATUS_INVALID_PARAMETER)?;
    let length = header.length as usize;
    let mut bytes = Vec::new();
    bytes.try_reserve_exact(length).map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
    bytes.resize(length, 0);
    core::ptr::copy_nonoverlapping(
        (argument_page + DeviceSecurityHeader::SIZE as u64) as *const u8,
        bytes.as_mut_ptr(),
        length,
    );
    match header.form {
        DeviceSecurityForm::Sddl => {
            let mut sddl = Vec::new();
            sddl.try_reserve_exact(length / 2).map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
            sddl.extend(bytes.chunks_exact(2).map(|unit| u16::from_le_bytes([unit[0], unit[1]])));
            nt_security::device_security_descriptor_from_sddl(&sddl).map_err(|status| status as i32)
        }
        DeviceSecurityForm::Descriptor => {
            nt_security::validate_security_descriptor_bytes(&bytes)
                .map_err(|status| status as i32)?;
            Ok(bytes)
        }
    }
}
