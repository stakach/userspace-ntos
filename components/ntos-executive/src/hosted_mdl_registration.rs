//! Root's row for an MDL that a driver allocated in its own pool, made at its first use.

use super::*;

unsafe fn pool_guard(inst: DriverInstance) -> Result<ExecutivePoolLockGuard, i32> {
    hosted_instance_pool_lock(inst.exec_pool_va).ok_or(STATUS_INVALID_PARAMETER)
}

/// Give the MDL at `key` a row unless its block already has one.
pub(super) unsafe fn adopt(inst: DriverInstance, key: MdlKey) -> Result<(), i32> {
    let _guard = pool_guard(inst)?;
    adopt_unlocked(inst, key).map(|_| ())
}

/// As `adopt`, for a use that needs the MDL built. A driver builds an MDL over its own pool
/// itself (`hosted_mdl_pool_pages`); its row then takes the frames from root's own records.
pub(super) unsafe fn adopt_built(inst: DriverInstance, key: MdlKey) -> Result<(), i32> {
    let _guard = pool_guard(inst)?;
    adopt_built_unlocked(inst, key)
}

/// Returns the executive address of the descriptor. The caller holds the pool lock.
unsafe fn adopt_unlocked(inst: DriverInstance, key: MdlKey) -> Result<u64, i32> {
    let mdl = key.component_va;
    let block = hosted_source_irp_ledger::exact_pool_identity_unlocked(
        inst,
        mdl,
        nt_mdl::MDL_SIZE as u64,
    )
    .ok_or(STATUS_INVALID_PARAMETER)?;
    let header = inst.exec_pool_va + (mdl - FSD_POOL_VADDR);
    let new = hosted_mdl_registry_mut()
        .adopt(key, block.pool_generation, || {
            nt_mdl::MdlDescription::read(&core::ptr::read_volatile(
                header as *const [u8; nt_mdl::MDL_SIZE],
            ))
            .filter(|description| u64::from(description.allocated_bytes) <= block.capacity)
        })
        .map_err(|error| hosted_mdl_status(error).raw())?;
    if new {
        // An MDL that was freed as plain pool can have left a lock behind.
        locked_pages::release(key).map_err(|status| status as i32)?;
    }
    Ok(header)
}

/// The caller holds the pool lock.
pub(super) unsafe fn adopt_built_unlocked(inst: DriverInstance, key: MdlKey) -> Result<(), i32> {
    let header = adopt_unlocked(inst, key)?;
    let registry = hosted_mdl_registry_mut();
    let id = registry.id_for(key).ok_or(STATUS_INVALID_PARAMETER)?;
    let flags = read_unaligned((header + nt_mdl::MDL_OFF_FLAGS) as *const i16);
    if flags & nt_mdl::MDL_SOURCE_IS_NONPAGED_POOL == 0
        || flags & nt_mdl::MDL_PARTIAL != 0
        || registry.is_locked(id)
    {
        return Ok(());
    }
    let (Some(address), Some(length), Some(allocated)) = (
        registry.virtual_address(id),
        registry.byte_count(id),
        registry.allocated_bytes_for_key(key),
    ) else {
        return Err(STATUS_INVALID_PARAMETER);
    };
    if !describes(header, address, length)
        || hosted_mdl_pfn::populate_pool(inst, header, allocated).is_err()
    {
        return Err(STATUS_INVALID_PARAMETER);
    }
    registry.build_for_nonpaged_key(key).map_err(|error| hosted_mdl_status(error).raw())
}

/// Whether the descriptor at `header` still names the range of its row.
pub(super) unsafe fn describes(header: u64, address: u64, length: u32) -> bool {
    read_unaligned((header + nt_mdl::MDL_OFF_START_VA) as *const u64) == address & !0xfff
        && read_unaligned((header + nt_mdl::MDL_OFF_BYTE_OFFSET) as *const u32)
            == (address & 0xfff) as u32
        && read_unaligned((header + nt_mdl::MDL_OFF_BYTE_COUNT) as *const u32) == length
}
