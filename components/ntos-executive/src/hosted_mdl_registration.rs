//! Root's row for an MDL that a driver allocated in its own pool, made at its first use.

use super::*;

/// Give the MDL at `key` a row unless its block already has one.
pub(super) unsafe fn adopt(inst: DriverInstance, key: MdlKey) -> Result<(), i32> {
    let mdl = key.component_va;
    let storage = hosted_mdl_storage_generation(inst, mdl).ok_or(STATUS_INVALID_PARAMETER)?;
    let new = hosted_mdl_registry_mut()
        .adopt(key, storage, || {
            let header =
                hosted_instance_pool_allocation_exec_if_live(inst, mdl, nt_mdl::MDL_SIZE as u64)?;
            let description = nt_mdl::MdlDescription::read(
                &core::ptr::read_volatile(header as *const [u8; nt_mdl::MDL_SIZE]),
            )?;
            let whole = u64::from(description.allocated_bytes);
            hosted_instance_pool_allocation_exec_if_live(inst, mdl, whole)?;
            Some(description)
        })
        .map_err(|error| hosted_mdl_status(error).raw())?;
    if new {
        // An MDL that was freed as plain pool can have left a lock behind.
        locked_pages::release(key).map_err(|status| status as i32)?;
    }
    Ok(())
}
