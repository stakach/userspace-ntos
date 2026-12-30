//! NT5 x64 WDM compatibility object layouts used by hosted Driver Host peers.
//!
//! The canonical I/O Manager owns ids and records. A hosted ReactOS driver still
//! expects local WDM-shaped `DRIVER_OBJECT`, `DEVICE_OBJECT`, `FILE_OBJECT`, IRP,
//! and `IO_STACK_LOCATION` memory. This module centralizes those compatibility
//! layouts as pure byte writers so the executive transport does not open-code
//! offsets.

pub const WDM_X64_DRIVER_OBJECT_SIZE: usize = 0x150;
pub const WDM_X64_DRIVER_EXTENSION_OFFSET: usize = 0x30;
pub const WDM_X64_DRIVER_EXTENSION_SIZE: usize = 0x50;
pub const WDM_X64_DRIVER_UNLOAD_OFFSET: usize = 0x68;
pub const WDM_X64_DRIVER_MAJOR_FUNCTION_OFFSET: usize = 0x70;

pub const WDM_X64_DEVICE_OBJECT_SIZE: usize = 0x150;
pub const WDM_X64_FILE_OBJECT_SIZE: usize = 0x100;
pub const WDM_X64_FILE_OBJECT_EVENT_OFFSET: usize = 0x98;
pub const WDM_X64_FILE_OBJECT_EVENT_SIGNAL_STATE_OFFSET: usize = 0x9c;
pub const WDM_X64_IRP_SIZE: usize = core::mem::size_of::<nt_kernel_abi::Irp>();
pub const WDM_X64_IRP_REQUESTOR_MODE_OFFSET: usize =
    core::mem::offset_of!(nt_kernel_abi::Irp, requestor_mode);
pub const WDM_X64_IRP_APC_ENVIRONMENT_OFFSET: usize =
    core::mem::offset_of!(nt_kernel_abi::Irp, apc_environment);
pub const WDM_X64_IRP_THREAD_OFFSET: usize = 0x98;

#[cfg(test)]
mod requestor_header_tests {
    use super::*;

    #[test]
    fn requestor_mode_does_not_impersonate_attached_apc_environment() {
        let mut packet = [0u8; WDM_X64_IRP_SIZE];
        packet[0x40] = 1; // UserMode
        packet[0x46] = 0; // OriginalApcEnvironment
        packet[0x98..0xa0].copy_from_slice(&0x5000u64.to_le_bytes());
        assert_eq!(read_wdm_irp_requestor(&packet), Ok((0x5000, 0)));
        packet[0x46] = 1; // AttachedApcEnvironment
        assert_eq!(read_wdm_irp_requestor(&packet), Ok((0x5000, 1)));
        assert!(read_wdm_irp_requestor(&packet[..WDM_X64_IRP_SIZE - 1]).is_err());
        let header = crate::source_irp_requestor_bindings::ProjectedRequestorHeader::caller(
            0x6000, nt_types::AccessMode::UserMode, 1,
        ).unwrap();
        write_wdm_irp_requestor(&mut packet, header).unwrap();
        assert_eq!(packet[0x40], 1);
        assert_eq!(packet[0x46], 1, "binding must preserve the captured APC environment");
        assert_eq!(read_wdm_irp_requestor(&packet), Ok((0x6000, 1)));
    }

    /// A driver may write its result through `UserIosb`: NT never sends it a packet without one.
    #[test]
    fn a_packet_can_receive_its_own_result() {
        let address = 0x1_0000u64;
        let mut packet = [0u8; WDM_X64_IRP_SIZE];
        packet[0x50..0x58].copy_from_slice(&0x7000u64.to_le_bytes());
        write_wdm_irp_own_status_block(&mut packet, address).unwrap();
        let word = |offset: usize| u64::from_le_bytes(packet[offset..offset + 8].try_into().unwrap());
        assert_eq!(word(0x48), address + WDM_X64_IRP_IO_STATUS_OFFSET as u64);
        assert_eq!(word(0x50), 0x7000, "the completion event is not touched");
        assert!(write_wdm_irp_own_status_block(&mut packet, 0).is_err());
        assert!(write_wdm_irp_own_status_block(&mut packet, u64::MAX).is_err());
        assert!(write_wdm_irp_own_status_block(&mut packet[..0x40], address).is_err());
    }

    #[test]
    fn newly_built_caller_packet_publishes_authenticated_attached_apc_environment() {
        let mut packet = alloc::vec![0u8; WDM_X64_IRP_SIZE + WDM_X64_IO_STACK_LOCATION_SIZE];
        let packet_size = packet.len() as u16;
        write_wdm_irp(&mut packet, WdmIrpInit {
            packet_size,
            stack_count: 1,
            current_location: 2,
            current_stack_location: 0x9000,
            ..Default::default()
        }).unwrap();
        assert_eq!(read_wdm_irp_requestor(&packet), Ok((0, 0)));
        let header = crate::source_irp_requestor_bindings::ProjectedRequestorHeader::caller(
            0x6000, nt_types::AccessMode::UserMode, 1,
        ).unwrap();
        write_wdm_irp_requestor(&mut packet, header).unwrap();
        assert_eq!(packet[WDM_X64_IRP_REQUESTOR_MODE_OFFSET], 1);
        assert_eq!(packet[WDM_X64_IRP_APC_ENVIRONMENT_OFFSET], 1);
        assert_eq!(read_wdm_irp_requestor(&packet), Ok((0x6000, 1)));
    }
}
pub const WDM_X64_IO_STACK_LOCATION_SIZE: usize = 0x48;
/// `IRP.IoStatus`, an `IO_STATUS_BLOCK`.
pub const WDM_X64_IRP_IO_STATUS_OFFSET: usize = 0x30;

pub const WDM_X64_IO_TYPE_DRIVER: i16 = 4;
pub const WDM_X64_IO_TYPE_DEVICE: i16 = 3;
pub const WDM_X64_IO_TYPE_FILE: i16 = 5;

mod vpb;
pub use vpb::{device_type_needs_vpb, write_wdm_vpb, WDM_X64_IO_TYPE_VPB, WDM_X64_VPB_SIZE};

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum WdmLayoutError {
    BufferTooSmall,
    InvalidField,
}

#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct WdmDriverObjectInit {
    pub size_field: u16,
    pub device_object: u64,
    pub driver_extension: u64,
    pub driver_unload: u64,
}

#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct WdmDeviceObjectInit {
    /// Final WDM virtual address, which may differ from this writer's output slice address.
    pub device_object_address: u64,
    pub driver_extension_size: u32,
    pub driver_object: u64,
    pub next_device: u64,
    pub flags: u32,
    pub characteristics: u32,
    pub device_type: u32,
    pub stack_size: u8,
}

#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct WdmFileObjectInit {
    /// Final WDM virtual address, which may differ from this writer's output slice address.
    pub file_object_address: u64,
    /// Original canonical CREATE options, excluding the disposition byte.
    pub create_options: u32,
    pub opened_case_sensitive: bool,
    /// Opened directly on the device: `FO_DIRECT_DEVICE_OPEN`.
    pub direct_device_open: bool,
    pub device_object: u64,
    pub fs_context: u64,
    pub related_file_object: u64,
    pub file_name_len: u16,
    pub file_name_max_len: u16,
    pub file_name_buffer: u64,
}

#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct WdmOpenDeviceProjectionInit {
    pub file_object_address: u64,
    pub driver_object: u64,
    pub driver_extension: u64,
    pub driver_name_len: u16,
    pub driver_name_max_len: u16,
    pub driver_name_buffer: u64,
    pub device_object: u64,
    pub file_object_context: u64,
    pub device_type: u32,
    pub device_flags: u32,
    pub device_characteristics: u32,
    pub device_stack_size: u8,
    pub file_create_options: u32,
    pub file_opened_case_sensitive: bool,
    pub file_related_file_object: u64,
    pub file_name_len: u16,
    pub file_name_max_len: u16,
    pub file_name_buffer: u64,
}

#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct WdmIrpInit {
    /// Total bytes in the contiguous IRP plus stack-location packet.
    pub packet_size: u16,
    pub mdl_address: u64,
    pub flags: u32,
    pub system_buffer: u64,
    pub user_buffer: u64,
    /// `IRP.Tail.Overlay.Thread`; NPFS uses this for client-security capture.
    pub thread: u64,
    /// `IRP.Tail.Overlay.AuxiliaryBuffer`.
    pub auxiliary_buffer: u64,
    /// Initial scalar `IRP.IoStatus.Information`; pointer-valued PnP overrides
    /// are applied separately by the caller after projecting typed parameters.
    pub initial_information: u64,
    pub stack_count: u8,
    pub current_location: u8,
    pub current_stack_location: u64,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum WdmIoStackParameters {
    None,
    Create {
        security_context: u64,
        options: u32,
        file_attributes: u16,
        share_access: u16,
        ea_length: u32,
        named_pipe_parameters: Option<u64>,
    },
    Read {
        length: u32,
        key: u32,
        byte_offset: u64,
    },
    Write {
        length: u32,
        key: u32,
        byte_offset: u64,
    },
    QueryInformation {
        length: u32,
        information_class: u32,
    },
    SetInformation {
        length: u32,
        information_class: u32,
        target_file_object: u64,
        control: crate::SetInformationControl,
    },
    QueryEa {
        length: u32,
        ea_list: u64,
        ea_list_length: u32,
        ea_index: u32,
    },
    SetEa {
        length: u32,
    },
    QueryQuota {
        length: u32,
        sid_list: u64,
        sid_list_length: u32,
        start_sid: u64,
    },
    SetQuota {
        length: u32,
    },
    QueryVolumeInformation {
        length: u32,
        information_class: u32,
    },
    SetVolumeInformation {
        length: u32,
        information_class: u32,
    },
    QuerySecurity {
        security_information: u32,
        length: u32,
    },
    SetSecurity {
        security_information: u32,
        security_descriptor: u64,
    },
    QueryDirectory {
        length: u32,
        /// The `UNICODE_STRING` to match, or zero.
        file_name: u64,
        information_class: u32,
    },
    NotifyDirectory {
        length: u32,
        completion_filter: u32,
    },
    LockControl {
        length: u64,
        key: u32,
        byte_offset: u64,
    },
    DeviceControl {
        output_buffer_length: u32,
        input_buffer_length: u32,
        io_control_code: u32,
        type3_input_buffer: u64,
    },
    /// `IRP_MJ_SCSI` aliases internal device control (0x0f), but its parameter union is a
    /// single SRB pointer. Decode it only when the caller has authenticated a SCSI PDO route.
    Scsi { srb: u64 },
    /// `Parameters` of a TDI request, whose layout depends on its minor code.
    Tdi { parameters: [u8; crate::tdi_request::PARAMETERS_BYTES] },
    Wmi {
        provider_id: u64,
        data_path: u64,
        buffer_size: u32,
        buffer: u64,
    },
    Power {
        system_context: u32,
        state_type: u32,
        state: u32,
        shutdown_type: u32,
    },
    WaitWake {
        state: u32,
    },
    PnpStartDevice {
        allocated_resources: u64,
        allocated_resources_translated: u64,
    },
    PnpQueryDeviceRelations {
        relation_type: u32,
    },
    PnpQueryId {
        id_type: u32,
    },
    PnpQueryDeviceText {
        text_type: u32,
        locale_id: u32,
    },
    PnpQueryCapabilities {
        capabilities: u64,
    },
    PnpFilterResourceRequirements {
        requirements: u64,
    },
}

impl Default for WdmIoStackParameters {
    fn default() -> Self {
        Self::None
    }
}

#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct WdmIoStackLocationInit {
    pub major: u8,
    pub minor: u8,
    pub flags: u8,
    pub control: u8,
    pub device_object: u64,
    pub file_object: u64,
    pub parameters: WdmIoStackParameters,
}

pub fn write_wdm_driver_object(
    bytes: &mut [u8],
    init: WdmDriverObjectInit,
) -> Result<(), WdmLayoutError> {
    require(bytes, 4)?;
    require(bytes, WDM_X64_DRIVER_MAJOR_FUNCTION_OFFSET)?;
    zero(bytes);
    put_i16(bytes, 0x00, WDM_X64_IO_TYPE_DRIVER);
    put_u16(bytes, 0x02, init.size_field);
    put_u64(bytes, 0x08, init.device_object);
    put_u64(
        bytes,
        WDM_X64_DRIVER_EXTENSION_OFFSET,
        init.driver_extension,
    );
    put_u64(bytes, WDM_X64_DRIVER_UNLOAD_OFFSET, init.driver_unload);
    Ok(())
}

pub fn write_wdm_file_object(
    bytes: &mut [u8],
    init: WdmFileObjectInit,
) -> Result<(), WdmLayoutError> {
    require(bytes, WDM_X64_FILE_OBJECT_SIZE)?;
    validate_file_object_address(init.file_object_address)?;
    if init.create_options & 0xff00_0000 != 0 {
        return Err(WdmLayoutError::InvalidField);
    }
    let mode = crate::FileModeState::from_create_options(crate::CreateOptions::from_bits_retain(
        init.create_options,
    ));
    // NT initializes these flags before CREATE; the filesystem owns FO_DELETE_ON_CLOSE.
    let mut flags = mode
        .wdm_mode_flags()
        .map_err(|_| WdmLayoutError::InvalidField)?
        & !0x0001_0000;
    if init.create_options & 0x0000_0800 != 0 {
        flags |= 0x0010_0000; // FO_RANDOM_ACCESS
    }
    if init.opened_case_sensitive {
        flags |= 0x0002_0000;
    }
    if init.direct_device_open {
        flags |= crate::direct_device_open::FO_DIRECT_DEVICE_OPEN;
    }
    zero(bytes);
    put_i16(bytes, 0x00, WDM_X64_IO_TYPE_FILE);
    put_u16(bytes, 0x02, WDM_X64_FILE_OBJECT_SIZE as u16);
    put_u64(bytes, 0x08, init.device_object);
    put_u64(bytes, 0x18, init.fs_context);
    put_u64(bytes, 0x40, init.related_file_object);
    put_u32(bytes, 0x50, flags);
    put_u16(bytes, 0x58, init.file_name_len);
    put_u16(bytes, 0x5a, init.file_name_max_len);
    put_u64(bytes, 0x60, init.file_name_buffer);
    if flags & 0x0000_0002 != 0 {
        write_file_event(bytes, 0x80, init.file_object_address, 1);
    }
    write_file_event(bytes, WDM_X64_FILE_OBJECT_EVENT_OFFSET, init.file_object_address, 0);
    Ok(())
}

const WDM_X64_FILE_OBJECT_FLAGS_OFFSET: usize = 0x50;
const WDM_X64_FILE_OBJECT_CURRENT_BYTE_OFFSET_OFFSET: usize = 0x68;
pub(crate) const FO_SYNCHRONOUS_IO: u32 = 0x0000_0002;

/// The `Parameters.Read/Write.ByteOffset` a driver receives for this FILE_OBJECT: a synchronous
/// File's file-pointer sentinel becomes its `CurrentByteOffset` (NT5 read.c/write.c).
pub fn wdm_file_object_transfer_offset(
    file_object: &[u8],
    irp_offset: u64,
) -> Result<u64, WdmLayoutError> {
    let end = WDM_X64_FILE_OBJECT_CURRENT_BYTE_OFFSET_OFFSET + 8;
    if file_object.len() < end {
        return Err(WdmLayoutError::BufferTooSmall);
    }
    let flags = u32::from_le_bytes(
        file_object[WDM_X64_FILE_OBJECT_FLAGS_OFFSET..WDM_X64_FILE_OBJECT_FLAGS_OFFSET + 4]
            .try_into()
            .unwrap(),
    );
    let current = i64::from_le_bytes(
        file_object[WDM_X64_FILE_OBJECT_CURRENT_BYTE_OFFSET_OFFSET..end].try_into().unwrap(),
    );
    let synchronous = flags & FO_SYNCHRONOUS_IO != 0;
    let resolved = crate::resolve_file_object_byte_offset(irp_offset, synchronous, current as u64);
    if synchronous && irp_offset == crate::FILE_USE_FILE_POINTER_POSITION as u64 && current < 0 {
        return Err(WdmLayoutError::InvalidField);
    }
    Ok(resolved)
}

fn validate_file_object_address(address: u64) -> Result<(), WdmLayoutError> {
    if address == 0
        || address & 7 != 0
        || address
            .checked_add(WDM_X64_FILE_OBJECT_SIZE as u64)
            .is_none()
    {
        return Err(WdmLayoutError::InvalidField);
    }
    Ok(())
}

fn write_file_event(bytes: &mut [u8], offset: usize, file_address: u64, kind: u8) {
    put_u8(bytes, offset, kind);
    put_u8(bytes, offset + 2, 6);
    put_u32(bytes, offset + 4, 0);
    let head = file_address + offset as u64 + 8;
    put_u64(bytes, offset + 8, head);
    put_u64(bytes, offset + 0x10, head);
}

pub fn write_wdm_open_device_projection(
    driver_bytes: &mut [u8],
    device_bytes: &mut [u8],
    file_bytes: &mut [u8],
    init: WdmOpenDeviceProjectionInit,
) -> Result<(), WdmLayoutError> {
    validate_file_object_address(init.file_object_address)?;
    if init.driver_name_len > init.driver_name_max_len
        || init.driver_name_len & 1 != 0
        || init.driver_name_max_len & 1 != 0
        || (init.driver_name_max_len != 0
            && (init.driver_name_buffer == 0
                || init.driver_name_buffer & 1 != 0
                || init
                    .driver_name_buffer
                    .checked_add(init.driver_name_max_len as u64)
                    .is_none()))
        || init.device_stack_size == 0
        || init.file_name_len > init.file_name_max_len
        || init.file_name_len & 1 != 0
        || init.file_name_max_len & 1 != 0
        || (init.file_name_max_len != 0
            && (init.file_name_buffer == 0
                || init.file_name_buffer & 1 != 0
                || init
                    .file_name_buffer
                    .checked_add(init.file_name_max_len as u64)
                    .is_none()))
        || init.file_create_options & 0xff00_0000 != 0
        || crate::FileModeState::from_create_options(crate::CreateOptions::from_bits_retain(
            init.file_create_options,
        ))
        .wdm_mode_flags()
        .is_err()
    {
        return Err(WdmLayoutError::InvalidField);
    }
    require(driver_bytes, WDM_X64_DRIVER_OBJECT_SIZE)?;
    require(device_bytes, WDM_X64_DEVICE_OBJECT_SIZE)?;
    require(file_bytes, WDM_X64_FILE_OBJECT_SIZE)?;
    let prepared_device = device_object::prepare_device_object(
        device_bytes.len(),
        WdmDeviceObjectInit {
            device_object_address: init.device_object,
            driver_extension_size: 0,
            driver_object: init.driver_object,
            next_device: 0,
            flags: init.device_flags,
            characteristics: init.device_characteristics,
            device_type: init.device_type,
            stack_size: init.device_stack_size,
        },
    )?;
    write_wdm_driver_object(
        driver_bytes,
        WdmDriverObjectInit {
            size_field: WDM_X64_DRIVER_OBJECT_SIZE as u16,
            device_object: init.device_object,
            driver_extension: init.driver_extension,
            driver_unload: 0,
        },
    )?;
    put_u16(driver_bytes, 0x38, init.driver_name_len);
    put_u16(driver_bytes, 0x3a, init.driver_name_max_len);
    put_u64(driver_bytes, 0x40, init.driver_name_buffer);
    device_object::commit_device_object(device_bytes, prepared_device);
    write_wdm_file_object(
        file_bytes,
        WdmFileObjectInit {
            file_object_address: init.file_object_address,
            create_options: init.file_create_options,
            opened_case_sensitive: init.file_opened_case_sensitive,
            direct_device_open: false,
            device_object: init.device_object,
            fs_context: init.file_object_context,
            related_file_object: init.file_related_file_object,
            file_name_len: init.file_name_len,
            file_name_max_len: init.file_name_max_len,
            file_name_buffer: init.file_name_buffer,
        },
    )
}

pub fn write_wdm_irp(bytes: &mut [u8], init: WdmIrpInit) -> Result<(), WdmLayoutError> {
    require(bytes, WDM_X64_IRP_SIZE)?;
    let required_packet_size = WDM_X64_IRP_SIZE
        .checked_add(init.stack_count as usize * WDM_X64_IO_STACK_LOCATION_SIZE)
        .ok_or(WdmLayoutError::InvalidField)?;
    let terminal_location = init
        .stack_count
        .checked_add(1)
        .ok_or(WdmLayoutError::InvalidField)?;
    if init.stack_count == 0
        || init.current_location == 0
        || init.current_location > terminal_location
        || (init.packet_size as usize) < required_packet_size
    {
        return Err(WdmLayoutError::InvalidField);
    }
    zero(bytes);
    put_u16(bytes, 0x00, 6);
    put_u16(bytes, 0x02, init.packet_size);
    put_u64(bytes, 0x08, init.mdl_address);
    put_u32(bytes, 0x10, init.flags);
    put_u64(bytes, 0x18, init.system_buffer);
    put_u64(bytes, 0x38, init.initial_information);
    put_u8(bytes, 0x42, init.stack_count);
    put_u8(bytes, 0x43, init.current_location);
    put_u64(bytes, 0x70, init.user_buffer);
    put_u64(bytes, 0x98, init.thread);
    put_u64(bytes, 0xa0, init.auxiliary_buffer);
    put_u64(bytes, 0xb8, init.current_stack_location);
    Ok(())
}

/// Read only the validated packet's requestor fields. RequestorMode and ApcEnvironment are
/// distinct bytes in the NT5 x64 IRP; the caller still must authenticate the thread witness.
pub fn read_wdm_irp_requestor(bytes: &[u8]) -> Result<(u64, u8), WdmLayoutError> {
    require(bytes, WDM_X64_IRP_SIZE)?;
    let mut thread = [0u8; 8];
    thread.copy_from_slice(&bytes[WDM_X64_IRP_THREAD_OFFSET..WDM_X64_IRP_THREAD_OFFSET + 8]);
    Ok((u64::from_le_bytes(thread), bytes[WDM_X64_IRP_APC_ENVIRONMENT_OFFSET]))
}

/// Publish only the requestor identity selected by the root before MajorFunction entry.
pub fn write_wdm_irp_requestor(
    bytes: &mut [u8],
    header: crate::source_irp_requestor_bindings::ProjectedRequestorHeader,
) -> Result<(), WdmLayoutError> {
    require(bytes, WDM_X64_IRP_SIZE)?;
    put_u8(bytes, WDM_X64_IRP_REQUESTOR_MODE_OFFSET, header.requestor_mode());
    put_u8(bytes, WDM_X64_IRP_APC_ENVIRONMENT_OFFSET, header.apc_environment());
    put_u64(bytes, WDM_X64_IRP_THREAD_OFFSET, header.thread_body());
    Ok(())
}

/// Initialize a caller-supplied x64 IRP packet as ReactOS `IoInitializeIrp` does.
/// `irp_address` is its final provider virtual address, not the address of this slice.
pub fn initialize_wdm_irp_packet(
    bytes: &mut [u8],
    irp_address: u64,
    packet_size: u16,
    stack_count: u8,
    apc_environment: u8,
) -> Result<(), WdmLayoutError> {
    let size = usize::from(packet_size);
    let minimum = WDM_X64_IRP_SIZE
        .checked_add(usize::from(stack_count) * WDM_X64_IO_STACK_LOCATION_SIZE)
        .ok_or(WdmLayoutError::InvalidField)?;
    let stack_end = irp_address
        .checked_add(minimum as u64)
        .ok_or(WdmLayoutError::InvalidField)?;
    irp_address.checked_add(size as u64)
        .ok_or(WdmLayoutError::InvalidField)?;
    let entry = irp_address
        .checked_add(0x20)
        .ok_or(WdmLayoutError::InvalidField)?;
    if irp_address == 0 || stack_count == 0 || stack_count >= i8::MAX as u8
        || size < minimum || apc_environment > 1
    {
        return Err(WdmLayoutError::InvalidField);
    }
    require(bytes, size)?;
    bytes[..size].fill(0);
    put_u16(bytes, 0, 6);
    put_u16(bytes, 2, packet_size);
    put_u64(bytes, 0x20, entry);
    put_u64(bytes, 0x28, entry);
    put_u8(bytes, 0x42, stack_count);
    put_u8(bytes, 0x43, stack_count + 1);
    put_u8(bytes, 0x46, apc_environment);
    put_u64(bytes, 0xb8, stack_end);
    Ok(())
}

/// Reuse an idle IRP while retaining its allocation provenance. `active_owner` must be
/// determined by the canonical source/caller ownership ledger under its mutation lock.
pub fn reuse_wdm_irp_packet(
    bytes: &mut [u8],
    irp_address: u64,
    status: i32,
    active_owner: bool,
    apc_environment: u8,
) -> Result<(), WdmLayoutError> {
    require(bytes, WDM_X64_IRP_SIZE)?;
    let packet_size = u16::from_le_bytes(bytes[2..4].try_into().unwrap());
    let stack_count = bytes[0x42];
    let allocation_flags = bytes[0x47];
    let thread_entry = irp_address
        .checked_add(0x20)
        .ok_or(WdmLayoutError::InvalidField)?;
    if active_owner
        || u16::from_le_bytes(bytes[..2].try_into().unwrap()) != 6
        || u64::from_le_bytes(bytes[0x20..0x28].try_into().unwrap()) != thread_entry
        || u64::from_le_bytes(bytes[0x28..0x30].try_into().unwrap()) != thread_entry
        || u64::from_le_bytes(bytes[0x68..0x70].try_into().unwrap()) != 0
    {
        return Err(WdmLayoutError::InvalidField);
    }
    initialize_wdm_irp_packet(bytes, irp_address, packet_size, stack_count, apc_environment)?;
    bytes[0x30..0x34].copy_from_slice(&status.to_le_bytes());
    bytes[0x47] = allocation_flags;
    Ok(())
}

/// Complete IoInitializeIrp's self-linked ThreadListEntry once the packet has
/// its final address. The requestor-thread queue is a separate ownership step.
pub fn initialize_wdm_irp_thread_list(
    bytes: &mut [u8],
    irp_address: u64,
) -> Result<(), WdmLayoutError> {
    require(bytes, WDM_X64_IRP_SIZE)?;
    let entry = irp_address
        .checked_add(0x20)
        .filter(|_| irp_address != 0)
        .ok_or(WdmLayoutError::InvalidField)?;
    put_u64(bytes, 0x20, entry);
    put_u64(bytes, 0x28, entry);
    Ok(())
}

/// Let `UserIosb` name the packet's own `IoStatus`, as NT does for a request whose sender waits
/// for it and then reads the result from the packet (`NtQueryInformationFile`,
/// `NtQueryVolumeInformationFile`). A driver may then write through either.
pub fn write_wdm_irp_own_status_block(
    bytes: &mut [u8],
    irp_address: u64,
) -> Result<(), WdmLayoutError> {
    require(bytes, WDM_X64_IRP_SIZE)?;
    let status_block = irp_address
        .checked_add(WDM_X64_IRP_IO_STATUS_OFFSET as u64)
        .filter(|_| irp_address != 0)
        .ok_or(WdmLayoutError::InvalidField)?;
    put_u64(bytes, 0x48, status_block);
    Ok(())
}

/// Set the caller-owned completion destinations on an allocated IRP. A NULL
/// destination is valid; completion must then skip that publication or signal.
pub fn write_wdm_irp_completion_targets(
    bytes: &mut [u8],
    user_iosb: u64,
    user_event: u64,
) -> Result<(), WdmLayoutError> {
    require(bytes, WDM_X64_IRP_SIZE)?;
    put_u64(bytes, 0x48, user_iosb);
    put_u64(bytes, 0x50, user_event);
    Ok(())
}

pub fn write_wdm_io_stack_location(
    bytes: &mut [u8],
    init: WdmIoStackLocationInit,
) -> Result<(), WdmLayoutError> {
    require(bytes, WDM_X64_IO_STACK_LOCATION_SIZE)?;
    zero(bytes);
    put_u8(bytes, 0x00, init.major);
    put_u8(bytes, 0x01, init.minor);
    put_u8(bytes, 0x02, init.flags);
    put_u8(bytes, 0x03, init.control);
    put_u64(bytes, 0x28, init.device_object);
    put_u64(bytes, 0x30, init.file_object);
    match init.parameters {
        WdmIoStackParameters::None => {}
        WdmIoStackParameters::Create {
            security_context,
            options,
            file_attributes,
            share_access,
            ea_length,
            named_pipe_parameters,
        } => {
            put_u64(bytes, 0x08, security_context);
            put_u32(bytes, 0x10, options);
            put_u16(bytes, 0x18, file_attributes);
            put_u16(bytes, 0x1a, share_access);
            put_u32(bytes, 0x1c, ea_length);
            if let Some(parameters) = named_pipe_parameters {
                put_u64(bytes, 0x20, parameters);
            }
        }
        WdmIoStackParameters::Read {
            length,
            key,
            byte_offset,
        }
        | WdmIoStackParameters::Write {
            length,
            key,
            byte_offset,
        } => {
            put_u32(bytes, 0x08, length);
            put_u32(bytes, 0x10, key);
            put_u64(bytes, 0x18, byte_offset);
        }
        WdmIoStackParameters::QueryInformation {
            length,
            information_class,
        } => {
            put_u32(bytes, 0x08, length);
            put_u32(bytes, 0x10, information_class);
        }
        WdmIoStackParameters::SetInformation {
            length,
            information_class,
            target_file_object,
            control,
        } => {
            put_u32(bytes, 0x08, length);
            put_u32(bytes, 0x10, information_class);
            put_u64(bytes, 0x18, target_file_object);
            put_u32(bytes, 0x20, control.wire_value());
        }
        WdmIoStackParameters::QueryEa {
            length,
            ea_list,
            ea_list_length,
            ea_index,
        } => {
            put_u32(bytes, 0x08, length);
            put_u64(bytes, 0x10, ea_list);
            put_u32(bytes, 0x18, ea_list_length);
            put_u32(bytes, 0x1c, ea_index);
        }
        WdmIoStackParameters::SetEa { length } => {
            put_u32(bytes, 0x08, length);
        }
        WdmIoStackParameters::QueryQuota {
            length,
            sid_list,
            sid_list_length,
            start_sid,
        } => {
            put_u32(bytes, 0x08, length);
            put_u64(bytes, 0x10, sid_list);
            put_u32(bytes, 0x18, sid_list_length);
            put_u64(bytes, 0x20, start_sid);
        }
        WdmIoStackParameters::SetQuota { length } => {
            put_u32(bytes, 0x08, length);
        }
        WdmIoStackParameters::QueryVolumeInformation {
            length,
            information_class,
        }
        | WdmIoStackParameters::SetVolumeInformation {
            length,
            information_class,
        } => {
            put_u32(bytes, 0x08, length);
            put_u32(bytes, 0x10, information_class);
        }
        WdmIoStackParameters::QuerySecurity { security_information, length } => {
            put_u32(bytes, 0x08, security_information);
            put_u32(bytes, 0x10, length);
        }
        WdmIoStackParameters::SetSecurity { security_information, security_descriptor } => {
            put_u32(bytes, 0x08, security_information);
            put_u64(bytes, 0x10, security_descriptor);
        }
        WdmIoStackParameters::QueryDirectory {
            length,
            file_name,
            information_class,
        } => {
            put_u32(bytes, 0x08, length);
            put_u64(bytes, 0x10, file_name);
            put_u32(bytes, 0x18, information_class);
        }
        WdmIoStackParameters::NotifyDirectory {
            length,
            completion_filter,
        } => {
            put_u32(bytes, 0x08, length);
            put_u32(bytes, 0x10, completion_filter);
        }
        WdmIoStackParameters::LockControl {
            length,
            key,
            byte_offset,
        } => {
            put_u64(bytes, 0x08, length);
            put_u32(bytes, 0x10, key);
            put_u64(bytes, 0x18, byte_offset);
        }
        WdmIoStackParameters::DeviceControl {
            output_buffer_length,
            input_buffer_length,
            io_control_code,
            type3_input_buffer,
        } => {
            put_u32(bytes, 0x08, output_buffer_length);
            put_u32(bytes, 0x10, input_buffer_length);
            put_u32(bytes, 0x18, io_control_code);
            put_u64(bytes, 0x20, type3_input_buffer);
        }
        WdmIoStackParameters::Scsi { srb } => {
            if init.major != nt_io_abi::major::IRP_MJ_INTERNAL_DEVICE_CONTROL || srb == 0 {
                return Err(WdmLayoutError::InvalidField);
            }
            put_u64(bytes, 0x08, srb);
        }
        WdmIoStackParameters::Tdi { parameters } => {
            if init.major != nt_io_abi::major::IRP_MJ_INTERNAL_DEVICE_CONTROL || init.minor == 0 {
                return Err(WdmLayoutError::InvalidField);
            }
            bytes[0x08..0x28].copy_from_slice(&parameters);
        }
        WdmIoStackParameters::Wmi {
            provider_id,
            data_path,
            buffer_size,
            buffer,
        } => {
            if init.major != nt_io_abi::major::IRP_MJ_SYSTEM_CONTROL {
                return Err(WdmLayoutError::InvalidField);
            }
            put_u64(bytes, 0x08, provider_id);
            put_u64(bytes, 0x10, data_path);
            put_u32(bytes, 0x18, buffer_size);
            put_u64(bytes, 0x20, buffer);
        }
        WdmIoStackParameters::Power { system_context, state_type, state, shutdown_type } => {
            put_u32(bytes, nt_power_types::PARAM_POWER_SYSTEM_CONTEXT_OFFSET as usize,
                system_context);
            put_u32(bytes, nt_power_types::PARAM_POWER_TYPE_OFFSET as usize, state_type);
            put_u32(bytes, nt_power_types::PARAM_POWER_STATE_OFFSET as usize, state);
            put_u32(bytes, nt_power_types::PARAM_POWER_SHUTDOWN_TYPE_OFFSET as usize,
                shutdown_type);
        }
        WdmIoStackParameters::WaitWake { state } => {
            put_u32(bytes, 0x08, state);
        }
        WdmIoStackParameters::PnpStartDevice {
            allocated_resources,
            allocated_resources_translated,
        } => {
            put_u64(bytes, 0x08, allocated_resources);
            put_u64(bytes, 0x10, allocated_resources_translated);
        }
        WdmIoStackParameters::PnpQueryDeviceRelations { relation_type } => {
            put_u32(bytes, 0x08, relation_type);
        }
        WdmIoStackParameters::PnpQueryId { id_type } => {
            put_u32(bytes, 0x08, id_type);
        }
        WdmIoStackParameters::PnpQueryDeviceText {
            text_type,
            locale_id,
        } => {
            put_u32(bytes, 0x08, text_type);
            put_u32(bytes, 0x10, locale_id);
        }
        WdmIoStackParameters::PnpQueryCapabilities { capabilities } => {
            put_u64(bytes, 0x08, capabilities);
        }
        WdmIoStackParameters::PnpFilterResourceRequirements { requirements } => {
            put_u64(bytes, 0x08, requirements);
        }
    }
    Ok(())
}

/// Decode the SCSI form of major 0x0f after the caller has authenticated the target as a
/// storage PDO. The generic decoder must continue interpreting 0x0f as device control.
pub fn decode_wdm_kernel_built_scsi_stack(
    bytes: &[u8],
) -> Result<WdmIoStackLocationInit, WdmLayoutError> {
    require(bytes, WDM_X64_IO_STACK_LOCATION_SIZE)?;
    if bytes[0] != nt_io_abi::major::IRP_MJ_INTERNAL_DEVICE_CONTROL || bytes[1] != 0 {
        return Err(WdmLayoutError::InvalidField);
    }
    let pointer = |offset: usize| u64::from_le_bytes(bytes[offset..offset + 8].try_into().unwrap());
    let srb = pointer(0x08);
    if srb == 0 {
        return Err(WdmLayoutError::InvalidField);
    }
    Ok(WdmIoStackLocationInit {
        major: bytes[0],
        minor: bytes[1],
        flags: bytes[2],
        control: bytes[3],
        device_object: pointer(0x28),
        file_object: pointer(0x30),
        parameters: WdmIoStackParameters::Scsi { srb },
    })
}

/// Decode the next stack location of a kernel-built IRP before it enters the I/O manager.
/// Device and File addresses are untrusted WDM projection values; the caller must authenticate
/// them against its own projection ledger before dispatching the returned operation.
pub fn decode_wdm_kernel_built_io_stack(
    bytes: &[u8],
) -> Result<WdmIoStackLocationInit, WdmLayoutError> {
    require(bytes, WDM_X64_IO_STACK_LOCATION_SIZE)?;
    let u32_at = |offset: usize| u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap());
    let u64_at = |offset: usize| u64::from_le_bytes(bytes[offset..offset + 8].try_into().unwrap());
    let major = bytes[0];
    let minor = bytes[1];
    let parameters = match major {
        nt_io_abi::major::IRP_MJ_PNP if minor == nt_pnp_abi::IRP_MN_QUERY_DEVICE_RELATIONS => {
            WdmIoStackParameters::PnpQueryDeviceRelations {
                relation_type: u32_at(0x08),
            }
        }
        nt_io_abi::major::IRP_MJ_READ if minor == 0 => WdmIoStackParameters::Read {
            length: u32_at(0x08),
            key: u32_at(0x10),
            byte_offset: u64_at(0x18),
        },
        nt_io_abi::major::IRP_MJ_WRITE if minor == 0 => WdmIoStackParameters::Write {
            length: u32_at(0x08),
            key: u32_at(0x10),
            byte_offset: u64_at(0x18),
        },
        nt_io_abi::major::IRP_MJ_DEVICE_CONTROL
        | nt_io_abi::major::IRP_MJ_INTERNAL_DEVICE_CONTROL
            if minor == 0 =>
        {
            WdmIoStackParameters::DeviceControl {
                output_buffer_length: u32_at(0x08),
                input_buffer_length: u32_at(0x10),
                io_control_code: u32_at(0x18),
                type3_input_buffer: u64_at(0x20),
            }
        }
        _ => return Err(WdmLayoutError::InvalidField),
    };
    Ok(WdmIoStackLocationInit {
        major,
        minor,
        flags: bytes[2],
        control: bytes[3],
        device_object: u64_at(0x28),
        file_object: u64_at(0x30),
        parameters,
    })
}

fn require(bytes: &[u8], len: usize) -> Result<(), WdmLayoutError> {
    if bytes.len() < len {
        Err(WdmLayoutError::BufferTooSmall)
    } else {
        Ok(())
    }
}

fn zero(bytes: &mut [u8]) {
    for b in bytes {
        *b = 0;
    }
}

fn put_u8(bytes: &mut [u8], offset: usize, value: u8) {
    bytes[offset] = value;
}

fn put_i16(bytes: &mut [u8], offset: usize, value: i16) {
    bytes[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
}

fn put_u16(bytes: &mut [u8], offset: usize, value: u16) {
    bytes[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
}

fn put_u32(bytes: &mut [u8], offset: usize, value: u32) {
    bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

fn put_u64(bytes: &mut [u8], offset: usize, value: u64) {
    bytes[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
}

#[cfg(test)]
mod file_object_tests;

#[cfg(test)]
mod device_object_tests;

mod device_object;
pub use device_object::{write_wdm_device_object, WdmDeviceObjectAllocationLayout,
    WDM_X64_DEVICE_OBJECT_EXTENSION_SIZE};

mod dispatch_stack;
pub use dispatch_stack::DispatchStack;
