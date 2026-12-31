//! Hosted WDM projection allocation for isolated driver components.
//!
//! The canonical I/O Manager owns driver/device ids and namespace records. A hosted ReactOS driver
//! still receives component-local WDM object memory. This module owns that compatibility allocation
//! and linking boundary so ntoskrnl trampolines do not open-code object construction.

use core::ptr::{read_unaligned, write_unaligned};
use core::sync::atomic::{fence, Ordering};

use nt_io_manager::{write_wdm_device_object, WdmDeviceObjectInit, WdmDeviceObjectAllocationLayout};

const STATUS_INVALID_PARAMETER: i32 = 0xC000_000Du32 as i32;
const STATUS_INSUFFICIENT_RESOURCES: i32 = 0xC000_009Au32 as i32;
const WDM_X64_DRIVER_OBJECT_DEVICE_OBJECT_OFFSET: u64 = 0x08;
const WDM_X64_DEVICE_OBJECT_DRIVER_OBJECT_OFFSET: u64 = 0x08;
const WDM_X64_DEVICE_OBJECT_NEXT_DEVICE_OFFSET: u64 = 0x10;
const WDM_X64_DEVICE_OBJECT_ATTACHED_DEVICE_OFFSET: u64 = 0x18;
const WDM_X64_DEVICE_OBJECT_STACK_SIZE_OFFSET: u64 = 0x4c;
const WDM_X64_DEVICE_OBJECT_EXTENSION_OFFSET: u64 = 0x40;
const WDM_X64_DEVICE_OBJECT_SECURITY_DESCRIPTOR_OFFSET: u64 = 0x110;
const WDM_X64_DRIVER_OBJECT_SIZE: u32 = 0x150;
pub(crate) const WDM_X64_DRIVER_OBJECT_NAME_OFFSET: u64 = 0x38;
pub(crate) const IO_TYPE_DRIVER: u16 = 4;

pub(crate) struct HostedDeviceProjection {
    device_object: u64,
}

impl HostedDeviceProjection {
    pub(crate) fn device_object(&self) -> u64 {
        self.device_object
    }
}

/// Allocate and link a component-local x64 `DEVICE_OBJECT` plus optional device extension.
///
/// `allocate`/`free` must operate in the hosted driver's pool address space. On success, the new
/// device is inserted at `DriverObject->DeviceObject`; on failure, any allocation made here is
/// released before returning the NTSTATUS.
pub(crate) unsafe fn create_hosted_device_projection(
    driver_object: u64,
    extension_size: u32,
    device_type: u32,
    flags: u32,
    characteristics: u32,
    allocate: unsafe fn(u64) -> u64,
    free: unsafe fn(u64),
) -> Result<HostedDeviceProjection, i32> {
    let layout = WdmDeviceObjectAllocationLayout::plan(extension_size)
        .map_err(|_| STATUS_INVALID_PARAMETER)?;
    let allocation_len_usize = layout.allocation_size();
    let device_object = allocate(allocation_len_usize as u64);
    if device_object == 0 {
        return Err(STATUS_INSUFFICIENT_RESOURCES);
    }

    let next_device = if driver_object != 0 {
        read_unaligned((driver_object + 8) as *const u64)
    } else {
        0
    };
    let device_bytes =
        core::slice::from_raw_parts_mut(device_object as *mut u8, allocation_len_usize);
    if write_wdm_device_object(
        device_bytes,
        WdmDeviceObjectInit {
            device_object_address: device_object,
            driver_extension_size: extension_size,
            driver_object,
            next_device,
            flags,
            characteristics,
            device_type,
            stack_size: 1,
        },
    )
    .is_err()
    {
        free(device_object);
        return Err(STATUS_INVALID_PARAMETER);
    }

    if driver_object != 0 {
        write_unaligned((driver_object + 8) as *mut u64, device_object);
    }

    Ok(HostedDeviceProjection { device_object })
}

/// The longest security descriptor that a copy of a foreign device holds.
pub(crate) const FOREIGN_SECURITY_BYTES: usize = 512;
/// The driver object of a copy with room for two descriptors: a new one never overwrites the one
/// that is being read.
const FOREIGN_DRIVER_BYTES: u32 = WDM_X64_DRIVER_OBJECT_SIZE + 2 * FOREIGN_SECURITY_BYTES as u32;
/// A copy without the name of its driver.
pub(crate) const FOREIGN_DEVICE_FIXED_BYTES: u64 =
    match WdmDeviceObjectAllocationLayout::plan(FOREIGN_DRIVER_BYTES) {
        Ok(layout) => layout.allocation_size() as u64,
        Err(_) => panic!("a foreign device has a layout"),
    };

/// Give a copy the security that its device has now. The driver has the copy at `device`; the
/// caller sees it at `view`. A descriptor that is too long leaves the copy without one, with
/// which every access check is refused.
pub(crate) unsafe fn write_foreign_security(view: u64, device: u64, security: &[u8]) {
    let driver = read_unaligned((view + WDM_X64_DEVICE_OBJECT_DRIVER_OBJECT_OFFSET) as *const u64);
    let first = driver + u64::from(WDM_X64_DRIVER_OBJECT_SIZE);
    let pointer = (view + WDM_X64_DEVICE_OBJECT_SECURITY_DESCRIPTOR_OFFSET) as *mut u64;
    let place = match security.len() {
        1..=FOREIGN_SECURITY_BYTES if pointer.read_volatile() == first => {
            first + FOREIGN_SECURITY_BYTES as u64
        }
        1..=FOREIGN_SECURITY_BYTES => first,
        _ => 0,
    };
    if place != 0 {
        let seen = (view + (place - device)) as *mut u8;
        core::ptr::copy_nonoverlapping(security.as_ptr(), seen, security.len());
        fence(Ordering::Release);
    }
    pointer.write_volatile(place);
}

/// A copy of another driver's device for a driver that lives in a different address space, with a
/// copy of that driver's `DRIVER_OBJECT` behind it. One allocation holds both, the device's
/// security and the name.
///
/// The copy is on no driver's device list: the driver object only says who owns the device.
pub(crate) unsafe fn create_foreign_device_projection(
    device_type: u32,
    flags: u32,
    characteristics: u32,
    stack_size: u8,
    driver_name: &[u16],
    security: &[u8],
    allocate: unsafe fn(u64) -> u64,
    free: unsafe fn(u64),
) -> Result<u64, i32> {
    let name_bytes = u16::try_from(driver_name.len() * 2).map_err(|_| STATUS_INVALID_PARAMETER)?;
    let device = create_hosted_device_projection(
        0,
        FOREIGN_DRIVER_BYTES + u32::from(name_bytes),
        device_type,
        flags,
        characteristics,
        allocate,
        free,
    )?
    .device_object;
    let driver = read_unaligned((device + WDM_X64_DEVICE_OBJECT_EXTENSION_OFFSET) as *const u64);
    let name = driver + u64::from(FOREIGN_DRIVER_BYTES);
    core::ptr::write_bytes(driver as *mut u8, 0, WDM_X64_DRIVER_OBJECT_SIZE as usize);
    core::ptr::copy_nonoverlapping(driver_name.as_ptr(), name as *mut u16, driver_name.len());
    write_unaligned(driver as *mut u16, IO_TYPE_DRIVER);
    write_unaligned((driver + 2) as *mut u16, WDM_X64_DRIVER_OBJECT_SIZE as u16);
    let unicode = driver + WDM_X64_DRIVER_OBJECT_NAME_OFFSET;
    write_unaligned(unicode as *mut [u16; 2], [name_bytes; 2]);
    write_unaligned((unicode + 8) as *mut u64, name);
    write_unaligned((device + WDM_X64_DEVICE_OBJECT_DRIVER_OBJECT_OFFSET) as *mut u64, driver);
    write_unaligned((device + WDM_X64_DEVICE_OBJECT_EXTENSION_OFFSET) as *mut u64, 0);
    write_unaligned((device + WDM_X64_DEVICE_OBJECT_STACK_SIZE_OFFSET) as *mut u8, stack_size);
    write_foreign_security(device, device, security);
    Ok(device)
}

/// Unlink and release a component-local `DEVICE_OBJECT` allocated by
/// [`create_hosted_device_projection`].
///
/// The caller is responsible for checking canonical I/O Manager lifetime first. This only mutates the
/// hosted driver's local WDM list (`DriverObject->DeviceObject` / `DeviceObject->NextDevice`) and
/// returns the allocation to the hosted pool.
pub(crate) unsafe fn delete_hosted_device_projection(
    projection: HostedDeviceProjection, free: unsafe fn(u64),
) {
    let device_object = projection.device_object;
    if device_object == 0 {
        return;
    }

    let driver_object =
        read_unaligned((device_object + WDM_X64_DEVICE_OBJECT_DRIVER_OBJECT_OFFSET) as *const u64);
    let next_device =
        read_unaligned((device_object + WDM_X64_DEVICE_OBJECT_NEXT_DEVICE_OFFSET) as *const u64);
    if driver_object != 0 {
        unlink_driver_device(driver_object, device_object, next_device);
    }

    write_unaligned(device_object as *mut u16, 0);
    free(device_object);
}

/// Component-local half of `IoAttachDeviceToDeviceStack`.
///
/// Returns the lower device object that `source_device` attached to, matching the WDM API. The
/// canonical I/O Manager stack should be updated by the caller when both pointers correspond to
/// registered devices.
pub(crate) unsafe fn attach_hosted_device_projection(
    source_device: u64,
    target_device: u64,
) -> Option<u64> {
    if source_device == 0 || target_device == 0 || source_device == target_device {
        return None;
    }

    let mut lower = target_device;
    let mut guard = 0usize;
    loop {
        let upper =
            read_unaligned((lower + WDM_X64_DEVICE_OBJECT_ATTACHED_DEVICE_OFFSET) as *const u64);
        if upper == 0 {
            break;
        }
        if upper == source_device || guard >= 1024 {
            return None;
        }
        lower = upper;
        guard += 1;
    }

    let lower_stack =
        read_unaligned((lower + WDM_X64_DEVICE_OBJECT_STACK_SIZE_OFFSET) as *const u8);
    let source_stack = lower_stack.max(1).saturating_add(1);
    write_unaligned(
        (lower + WDM_X64_DEVICE_OBJECT_ATTACHED_DEVICE_OFFSET) as *mut u64,
        source_device,
    );
    write_unaligned(
        (source_device + WDM_X64_DEVICE_OBJECT_ATTACHED_DEVICE_OFFSET) as *mut u64,
        0,
    );
    write_unaligned(
        (source_device + WDM_X64_DEVICE_OBJECT_STACK_SIZE_OFFSET) as *mut u8,
        source_stack,
    );
    Some(lower)
}

/// Component-local half of `IoDetachDevice`.
pub(crate) unsafe fn detach_hosted_device_projection(lower_device: u64) {
    if lower_device == 0 {
        return;
    }
    let upper =
        read_unaligned((lower_device + WDM_X64_DEVICE_OBJECT_ATTACHED_DEVICE_OFFSET) as *const u64);
    if upper != 0 {
        write_unaligned(
            (lower_device + WDM_X64_DEVICE_OBJECT_ATTACHED_DEVICE_OFFSET) as *mut u64,
            0,
        );
        write_unaligned(
            (upper + WDM_X64_DEVICE_OBJECT_STACK_SIZE_OFFSET) as *mut u8,
            1,
        );
    }
}

pub(crate) unsafe fn hosted_attached_device(lower_device: u64) -> u64 {
    if lower_device == 0 {
        return 0;
    }
    read_unaligned((lower_device + WDM_X64_DEVICE_OBJECT_ATTACHED_DEVICE_OFFSET) as *const u64)
}

unsafe fn unlink_driver_device(driver_object: u64, device_object: u64, next_device: u64) {
    let head_slot = (driver_object + WDM_X64_DRIVER_OBJECT_DEVICE_OBJECT_OFFSET) as *mut u64;
    let head = read_unaligned(head_slot as *const u64);
    if head == device_object {
        write_unaligned(head_slot, next_device);
        return;
    }

    let mut current = head;
    let mut guard = 0usize;
    while current != 0 && guard < 1024 {
        let next_slot = (current + WDM_X64_DEVICE_OBJECT_NEXT_DEVICE_OFFSET) as *mut u64;
        let candidate = read_unaligned(next_slot as *const u64);
        if candidate == device_object {
            write_unaligned(next_slot, next_device);
            return;
        }
        current = candidate;
        guard += 1;
    }
}
