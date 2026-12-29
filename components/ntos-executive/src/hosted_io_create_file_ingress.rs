//! Authenticated capture of a hosted kernel IoCreateFile request.

use super::*;
use nt_io_manager::io_create_file_wire::{decode, IoCreateFileWireError};

const STATUS_OBJECT_NAME_INVALID: u32 = 0xc000_0033;

pub(super) fn copy_name(name: &[u16]) -> Result<Vec<u16>, u32> {
    let mut owned = Vec::new();
    owned
        .try_reserve_exact(name.len())
        .map_err(|_| STATUS_INSUFFICIENT_RESOURCES as u32)?;
    owned.extend_from_slice(name);
    Ok(owned)
}

pub(super) fn resolve_absolute_name(
    name: &[u16],
    case_insensitive: bool,
    name_use: DeviceNameUse,
) -> Result<(u64, Vec<u16>), u32> {
    match resolve_named_file(name, case_insensitive, name_use)? {
        NamedFile::Device(device_id, relative_name) => Ok((device_id, relative_name)),
        // This caller cannot wait: the open goes to an owner that can.
        NamedFile::Mounting(_) => Err(nt_status::NtStatus::DEVICE_BUSY.raw() as u32),
    }
}

fn resolve_named_file(
    name: &[u16],
    case_insensitive: bool,
    name_use: DeviceNameUse,
) -> Result<NamedFile, u32> {
    let (device_object, remaining_name) = unsafe {
        crate::object_manager_resolve_file_target_owned(name, case_insensitive)
    }
    .map_err(|status| status.raw() as u32)?;
    from_resolved_file_target(
        nt_object_client::FilePathTarget { device_object, remaining_name }, name_use)
}

/// Where a name leads.
pub(crate) enum NamedFile {
    Device(u64, Vec<u16>),
    /// To a volume that is being offered to the file systems.
    Mounting(VolumeNameWait),
}

/// Map a terminal Object Manager target to the live registered Device without repeating its
/// namespace traversal, then follow a mounted volume to its file system. Both synchronous and retained native callers use this exact authority.
pub(super) fn from_resolved_file_target(
    target: nt_object_client::FilePathTarget,
    name_use: DeviceNameUse,
) -> Result<NamedFile, u32> {
    let io = unsafe { io_manager_mut() };
    let named = io.device_id_by_object_id(target.device_object)
        .ok_or(STATUS_OBJECT_NAME_NOT_FOUND as u32)?;
    if io.needs_mount(named, &target.remaining_name, name_use) {
        return unsafe { VolumeNameWait::begin(named, target.remaining_name, name_use) }
            .map(NamedFile::Mounting);
    }
    let device_id = io.named_device_target(named, &target.remaining_name, name_use);
    Ok(NamedFile::Device(device_id.raw(), target.remaining_name))
}

/// Where an open goes: the device with the rest of the name, or the volume itself and a wait for
/// its file system.
pub(super) struct OpenTarget {
    pub device_id: u64,
    pub mounting: Option<VolumeNameWait>,
    pub relative_name: Vec<u16>,
}

pub(super) fn open_target(
    name: &[u16],
    case_insensitive: bool,
    desired_access: u32,
) -> Result<OpenTarget, u32> {
    Ok(match resolve_named_file(name, case_insensitive, DeviceNameUse::Open { desired_access })? {
        NamedFile::Device(device_id, relative_name) =>
            OpenTarget { device_id, mounting: None, relative_name },
        NamedFile::Mounting(wait) => OpenTarget {
            device_id: wait.volume(), mounting: Some(wait), relative_name: Vec::new(),
        },
    })
}

pub(super) struct CapturedCreate {
    pub origin: crate::mounted_provider_open_trace::CreateOrigin,
    pub caller: nt_process::native_handle::NativeHandleCaller,
    pub request: nt_io_manager::io_create_file::OwnedIoCreateFileRequest,
    /// The volume itself while `mounting` waits for its file system.
    pub device_id: u64,
    pub mounting: Option<VolumeNameWait>,
    pub related_file_id: Option<u64>,
    pub related_file: Option<crate::driver_launch::hosted_file_capture::Capture>,
    pub relative_name: Vec<u16>,
}

fn wire_status(error: IoCreateFileWireError) -> u32 {
    match error {
        IoCreateFileWireError::InsufficientResources => STATUS_INSUFFICIENT_RESOURCES as u32,
        IoCreateFileWireError::TooLarge | IoCreateFileWireError::BufferTooSmall => {
            STATUS_INVALID_BUFFER_SIZE as u32
        }
        IoCreateFileWireError::Malformed | IoCreateFileWireError::UnsupportedVersion => {
            STATUS_INVALID_PARAMETER as u32
        }
    }
}

/// The source pool allocation is used only to copy an exact packet. No driver pointer survives
/// this function; caller and device authority come from the physical ingress and canonical tables.
pub(super) fn capture(
    channel: &crate::spawn_hosts::PumpChannel,
    active_reply_cap: u64,
    component_packet: u64,
    packet_length: u64,
) -> Result<CapturedCreate, u32> {
    let _durable = crate::allocator::enter_durable();
    let (_, instance) =
        instance_for_pump_channel(channel, active_reply_cap).ok_or(STATUS_ACCESS_DENIED as u32)?;
    let caller = unsafe { crate::provider_registry_caller::resolve(channel)? };
    let length = usize::try_from(packet_length).map_err(|_| STATUS_INVALID_BUFFER_SIZE as u32)?;
    if length < nt_io_manager::io_create_file_wire::IO_CREATE_FILE_WIRE_HEADER_BYTES
        || packet_length >= FSD_POOL_FRAMES * 0x1000
    {
        return Err(STATUS_INVALID_BUFFER_SIZE as u32);
    }
    let exec_packet = unsafe {
        hosted_instance_pool_allocation_exec_if_live(instance, component_packet, packet_length)
    }
    .ok_or(STATUS_INVALID_PARAMETER as u32)?;
    let packet = unsafe { core::slice::from_raw_parts(exec_packet as *const u8, length) };
    let request = decode(packet).map_err(wire_status)?;
    resolve_request(crate::mounted_provider_open_trace::CreateOrigin::HostedDriver, caller, request)
}

pub(super) fn capture_win32k_bytes(
    caller: nt_process::native_handle::NativeHandleCaller,
    packet: &[u8],
) -> Result<CapturedCreate, u32> {
    let _durable = crate::allocator::enter_durable();
    if packet.len() < nt_io_manager::io_create_file_wire::IO_CREATE_FILE_WIRE_HEADER_BYTES {
        return Err(STATUS_INVALID_BUFFER_SIZE as u32);
    }
    let request = decode(packet).map_err(wire_status)?;
    resolve_request(crate::mounted_provider_open_trace::CreateOrigin::Win32k, caller, request)
}

fn resolve_request(
    origin: crate::mounted_provider_open_trace::CreateOrigin,
    caller: nt_process::native_handle::NativeHandleCaller,
    request: nt_io_manager::io_create_file::OwnedIoCreateFileRequest,
) -> Result<CapturedCreate, u32> {
    let case_insensitive = request.object_attributes & 0x40 != 0;
    let (target, related_file_id, related_file) = if request.root_directory == 0 {
        (open_target(&request.name, case_insensitive, request.desired_access)?, None, None)
    } else {
        let (file_id, device_id) = unsafe {
            crate::service_sec_image::with_provider_process_manager(|pm| {
                pm.lookup_native_routed_file_handle(caller, request.root_directory, 0)
            })?
        };
        if request.name.first() == Some(&(b'\\' as u16)) {
            return Err(STATUS_OBJECT_NAME_INVALID as u32);
        }
        let related_file = crate::driver_launch::hosted_file_capture::capture(file_id, device_id, 0)?;
        let target = OpenTarget {
            device_id, mounting: None, relative_name: copy_name(&request.name)?,
        };
        (target, Some(file_id), Some(related_file))
    };
    let OpenTarget { device_id, mounting, relative_name } = target;
    Ok(CapturedCreate {
        origin,
        caller,
        request,
        device_id,
        mounting,
        related_file_id,
        related_file,
        relative_name,
    })
}
