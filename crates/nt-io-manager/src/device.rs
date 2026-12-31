//! Device records (spec §11).

use alloc::vec::Vec;
use nt_io_abi::{DeviceId, DriverId};
use nt_types::{NtPath, ObjectId};

/// An NT device type (`FILE_DEVICE_*`). A `u32` on the wire; a few common values
/// are named here.
#[repr(transparent)]
#[derive(Copy, Clone, PartialEq, Eq, Hash, Debug, Default)]
pub struct DeviceType(pub u32);

impl DeviceType {
    pub const BEEP: DeviceType = DeviceType(0x0000_0001);
    pub const CD_ROM: DeviceType = DeviceType(0x0000_0002);
    pub const VIRTUAL_DISK: DeviceType = DeviceType(0x0000_0024);
    pub const DISK: DeviceType = DeviceType(0x0000_0007);
    pub const MASS_STORAGE: DeviceType = DeviceType(0x0000_002d);
    pub const DISK_FILE_SYSTEM: DeviceType = DeviceType(0x0000_0008);
    pub const CD_ROM_FILE_SYSTEM: DeviceType = DeviceType(0x0000_0003);
    pub const FILE_SYSTEM: DeviceType = DeviceType(0x0000_0009);
    pub const NETWORK: DeviceType = DeviceType(0x0000_0012);
    pub const NETWORK_FILE_SYSTEM: DeviceType = DeviceType(0x0000_0014);
    pub const TAPE_FILE_SYSTEM: DeviceType = DeviceType(0x0000_0020);
    pub const KEYBOARD: DeviceType = DeviceType(0x0000_000b);
    pub const MAILSLOT: DeviceType = DeviceType(0x0000_000c);
    pub const NAMED_PIPE: DeviceType = DeviceType(0x0000_0011);
    pub const NULL: DeviceType = DeviceType(0x0000_0015);
    pub const SERIAL_PORT: DeviceType = DeviceType(0x0000_001b);
    pub const UNKNOWN: DeviceType = DeviceType(0x0000_0022);
    /// The function driver of the system's own power.
    pub const ACPI: DeviceType = DeviceType(0x0000_0032);
}

bitflags::bitflags! {
    /// `FILE_*` device characteristics.
    #[repr(transparent)]
    #[derive(Copy, Clone, PartialEq, Eq, Hash, Debug, Default)]
    pub struct DeviceCharacteristics: u32 {
        const REMOVABLE_MEDIA = 0x0000_0001;
        const READ_ONLY_DEVICE = 0x0000_0002;
        const FLOPPY_DISKETTE = 0x0000_0004;
        const WRITE_ONCE_MEDIA = 0x0000_0008;
        const AUTO_GENERATED_DEVICE_NAME = 0x0000_0080;
        const DEVICE_SECURE_OPEN = 0x0000_0100;
    }
}

bitflags::bitflags! {
    /// `DO_*` device-object flags. `DO_BUFFERED_IO` / `DO_DIRECT_IO` select the
    /// transfer model for reads/writes (v0.1 honours buffered).
    #[repr(transparent)]
    #[derive(Copy, Clone, PartialEq, Eq, Hash, Debug, Default)]
    pub struct DeviceFlags: u32 {
        const BUFFERED_IO = 0x0000_0004;
        const EXCLUSIVE = 0x0000_0008;
        const DIRECT_IO = 0x0000_0010;
        const DEVICE_HAS_NAME = 0x0000_0040;
        const DEVICE_INITIALIZING = 0x0000_0080;
        const LOW_PRIORITY_FILESYSTEM = 0x0001_0000;
    }
}

/// Canonical I/O Manager device record (spec §11.1). `object_id` points at the
/// Object Manager `Device` object. Attachment stacks are represented by the
/// lower device in `attached_to`; every live device records the current
/// `top_of_stack` for fast dispatch/open routing.
pub struct DeviceRecord {
    pub id: DeviceId,
    pub object_id: ObjectId,
    pub driver_id: DriverId,
    pub name: Option<NtPath>,
    /// Internal Object Manager name for an otherwise unnamed PnP device interface target.
    /// This does not change the WDM DeviceObject name exposed to the driver.
    pub(crate) interface_endpoint: Option<NtPath>,
    pub device_type: DeviceType,
    pub characteristics: DeviceCharacteristics,
    pub flags: DeviceFlags,
    pub stack_size: u8,
    pub alignment_requirement: u32,
    pub extension_size: u32,
    pub attached_to: Option<DeviceId>,
    /// The device it was detached from. Requests sent before that are still on their way.
    pub(crate) detached_from: Option<DeviceId>,
    pub top_of_stack: DeviceId,
    pub delete_pending: bool,
    /// The file system device mounted on this volume, as its VPB names it.
    pub(crate) mounted_file_system: Option<DeviceId>,
    pub(crate) device_power_state: nt_power_types::DevicePowerState,
    pub(crate) system_power_state: nt_power_types::SystemPowerState,
    /// The object's self-relative security descriptor. Empty only on a record that was never
    /// made by `IoManager::create_device`; an open of such a device is refused.
    pub(crate) security_descriptor: Vec<u8>,
}

impl DeviceRecord {
    /// Whether requests of this device went to `lower`, which it was or still is attached to.
    pub fn sent_requests_to(&self, lower: DeviceId) -> bool {
        self.attached_to == Some(lower) || self.detached_from == Some(lower)
    }

    /// A newly-created device (id/top_of_stack filled in by the caller once the
    /// store assigns the id).
    pub fn new(
        object_id: ObjectId,
        driver_id: DriverId,
        name: Option<NtPath>,
        device_type: DeviceType,
        characteristics: DeviceCharacteristics,
        flags: DeviceFlags,
        extension_size: u32,
    ) -> Self {
        Self {
            id: DeviceId::NULL,
            object_id,
            driver_id,
            name,
            interface_endpoint: None,
            device_type,
            characteristics,
            flags,
            stack_size: 1,
            alignment_requirement: 0,
            extension_size,
            attached_to: None,
            detached_from: None,
            top_of_stack: DeviceId::NULL,
            delete_pending: false,
            mounted_file_system: None,
            device_power_state: nt_power_types::DevicePowerState::Unspecified,
            system_power_state: nt_power_types::SystemPowerState::Unspecified,
            security_descriptor: Vec::new(),
        }
    }

    /// True if reads/writes on this device use the buffered model.
    pub fn is_buffered_io(&self) -> bool {
        self.flags.contains(DeviceFlags::BUFFERED_IO)
    }
}
