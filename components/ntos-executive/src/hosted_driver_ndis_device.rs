//! `NdisMGetDeviceProperty`, as a miniport calls it (#1164).
//!
//! The device objects it returns are `ndis.sys`'s pointers, which mean nothing in the miniport's
//! address space. Root returns the devices' identities in their place, and the calling thread
//! turns each into the miniport's own pointer.

use super::*;

/// `PhysicalDeviceObject`, `FunctionalDeviceObject` and `NextDeviceObject`.
const DEVICES: core::ops::RangeInclusive<usize> = 1..=3;

provider_export_gate!("hosted_driver_ndis_device_gate", "s_hosted_driver_ndis_device_gate_body");

extern "win64" {
    fn hosted_driver_ndis_device_gate();
}

/// The gate a driver's import of `name` goes through, when it is not the ordinary one.
pub(super) fn gate(dll: &str, name: &str) -> Option<u64> {
    (dll.eq_ignore_ascii_case("ndis.sys") && name == "NdisMGetDeviceProperty")
        .then_some(hosted_driver_ndis_device_gate as *const () as usize as u64)
}

#[no_mangle]
extern "win64" fn s_hosted_driver_ndis_device_gate_body(
    provider_export_rva: u64,
    provider_publication_cookie: u64,
    provider_domain_id: u64,
    provider_domain_cookie: u64,
    arg0: u64,
    arg1: u64,
    arg2: u64,
    arg3: u64,
    caller_rsp: u64,
) -> u64 {
    unsafe {
        let arguments = capture_hosted_provider_arguments(arg0, arg1, arg2, arg3, caller_rsp);
        let result = call_hosted_provider_export(
            provider_export_rva, provider_publication_cookie, provider_domain_id,
            provider_domain_cookie, arguments, caller_rsp,
        );
        for device in arguments[DEVICES].iter().map(|output| *output as *mut u64) {
            if !device.is_null() {
                write_unaligned(device, hosted_stack_device_copy::own_pointer(read_unaligned(device)));
            }
        }
        result
    }
}
