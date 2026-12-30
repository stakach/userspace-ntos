//! `CurrentByteOffset` of a File whose FILE_OBJECT a hosted driver holds.
//!
//! The caller owns the File's I/O lock and a reference, so its FILE_OBJECTs stay where they are
//! and no transfer moves the position meanwhile. A File of a file system in the executive has no
//! FILE_OBJECT; its position is answered by that file system.

use super::*;
use nt_io_manager::file_position::{
    validate_file_position, DEVICE_OBJECT_SECTOR_SIZE, FILE_OBJECT_CURRENT_BYTE_OFFSET,
};

const FILE_FLAGS: u64 = 0x50;

/// The FILE_OBJECT that the File's requests carry, and the device they go to.
struct Held {
    file: u64,
    device: u64,
}

unsafe fn held(file: FileId) -> Option<Held> {
    let io = io_manager_mut();
    let top = io.top_of_device_stack(io.file(file)?.device_id).ok()?;
    let (index, inst, device) = device_holder(top)?;
    let address = io_manager_mut()
        .owned_hosted_file_address(instance_domain_identity(inst)?, file)
        .ok()??;
    let at = |address, bytes: usize| {
        component_to_exec_va_for_instance(index, inst, address, bytes as u64)
    };
    Some(Held {
        file: at(address, WDM_X64_FILE_OBJECT_SIZE)?,
        device: at(device, WDM_X64_DEVICE_OBJECT_SIZE)?,
    })
}

unsafe fn alias(identity: nt_io_manager::HostedFileIdentity) -> Result<u64, u32> {
    if let Some(alias) = crate::win32k_file_owners::mode_projection_address(identity)? {
        return Ok(alias);
    }
    driver_instances()
        .and_then(|instances| {
            instances.iter().enumerate().find(|(_, inst)| {
                inst.used && instance_domain_identity(**inst) == Some(identity.domain())
            })
        })
        .and_then(|(index, inst)| {
            component_to_exec_va_for_instance(
                index, *inst, identity.address(), WDM_X64_FILE_OBJECT_SIZE as u64,
            )
        })
        .ok_or(STATUS_INVALID_HANDLE as u32)
}

/// Whether a driver holds the FILE_OBJECT that carries this File's position.
pub(crate) unsafe fn is_held(file_id: u64) -> bool {
    held(FileId(file_id)).is_some()
}

pub(crate) unsafe fn read(file_id: u64) -> Result<i64, u32> {
    let held = held(FileId(file_id)).ok_or(STATUS_INVALID_HANDLE as u32)?;
    Ok(read_volatile((held.file + FILE_OBJECT_CURRENT_BYTE_OFFSET as u64) as *const i64))
}

/// Set the position in every driver's FILE_OBJECT of the File, or in none.
pub(crate) unsafe fn write(file_id: u64, position: i64) -> Result<(), u32> {
    let _transient = crate::allocator::enter_transient();
    let file = FileId(file_id);
    let held = held(file).ok_or(STATUS_INVALID_HANDLE as u32)?;
    validate_file_position(
        position,
        read_volatile((held.file + FILE_FLAGS) as *const u32),
        read_volatile((held.device + DEVICE_OBJECT_SECTOR_SIZE as u64) as *const u16),
    )
    .map_err(|status| status.raw() as u32)?;
    let identities = io_manager_mut()
        .hosted_file_identities(file)
        .map_err(|status| status.raw() as u32)?;
    let mut copies = Vec::new();
    copies
        .try_reserve_exact(identities.len())
        .map_err(|_| STATUS_INSUFFICIENT_RESOURCES as u32)?;
    for identity in identities {
        copies.push(alias(identity)?);
    }
    for copy in copies {
        write_volatile((copy + FILE_OBJECT_CURRENT_BYTE_OFFSET as u64) as *mut i64, position);
    }
    Ok(())
}
