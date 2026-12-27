//! The kernel transaction manager, which this system does not have. Every call says so, and the
//! object type exports hold no type.

use super::*;

const ENLISTMENT_TYPE_CELL_OFF: u64 = 0xA30;
const RESOURCE_MANAGER_TYPE_CELL_OFF: u64 = 0xA38;

/// The cells are zero from the start: no object of these types can exist.
pub(super) fn data_export(name: &str) -> Option<u64> {
    let offset = match name {
        "TmEnlistmentObjectType" => ENLISTMENT_TYPE_CELL_OFF,
        "TmResourceManagerObjectType" => RESOURCE_MANAGER_TYPE_CELL_OFF,
        _ => return None,
    };
    Some(FSD_DATA_VADDR + offset)
}

extern "win64" fn not_supported() -> i32 {
    STATUS_NOT_SUPPORTED
}

/// The two that give a handle leave none behind.
unsafe extern "win64" fn create(handle: *mut u64) -> i32 {
    if !handle.is_null() {
        handle.write_unaligned(0);
    }
    STATUS_NOT_SUPPORTED
}

pub(super) fn bind(reg: &mut DriverExportRegistry) {
    for name in [
        "TmCommitComplete",
        "TmEnableCallbacks",
        "TmPrePrepareComplete",
        "TmPrepareComplete",
        "TmRollbackComplete",
        "TmRollbackEnlistment",
    ] {
        reg.bind(name, not_supported as *const () as usize as u64);
    }
    for name in ["TmCreateEnlistment", "ZwCreateResourceManager", "ZwCreateTransactionManager"] {
        reg.bind(name, create as *const () as usize as u64);
    }
}
