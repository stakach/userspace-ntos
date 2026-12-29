//! Values that a native service itself keeps in the SYSTEM hive.

use super::*;

impl ExecNtHandler {
    /// Store a value for the current native call. `None`: the call now waits for the commit and
    /// has to return `STATUS_PENDING`. `Some(generation)`: the value was there already. A default
    /// system `locale` takes effect with the commit of its value.
    pub(super) fn store_system_hive_value(
        &mut self,
        path: &str,
        name: &str,
        value_type: u32,
        data: &[u8],
        locale: Option<u32>,
    ) -> Result<Option<u64>, u32> {
        let opened =
            unsafe { config_manager_open_system_hive_key(path) }.map_err(|status| status as u32)?;
        let lease = opened.lease;
        let current = (|| {
            let information =
                unsafe { config_manager_query_leased_system_hive_key_information(lease) }
                    .map_err(|status| status as u32)?;
            let generation =
                crate::LIVE_CONFIG_MANAGER_SYSTEM_PUBLISHED_GENERATION.load(Ordering::Acquire);
            if information.mount_generation != generation
                || nt_hive_core::canon_path(&information.path)
                    != nt_hive_core::canon_path(&opened.physical_path)
            {
                return Err(0xC000_022D);
            }
            let unchanged =
                match unsafe { config_manager_query_leased_system_hive_value(lease, name) } {
                    Ok(value) => {
                        value.mount_generation == generation
                            && value.value_type == value_type
                            && value.data == data
                    }
                    Err(status) if status as u32 == STATUS_OBJECT_NAME_NOT_FOUND => false,
                    Err(status) => return Err(status as u32),
                };
            Ok((generation, information.path, unchanged))
        })();
        let (generation, physical_path, unchanged) = match current {
            Ok(current) => current,
            Err(status) => {
                let _ = unsafe { config_manager_retire_system_hive_key(lease) };
                return Err(status);
            }
        };
        if unchanged {
            unsafe { config_manager_retire_system_hive_key(lease) }
                .map_err(|status| status as u32)?;
            return Ok(Some(generation));
        }
        unsafe {
            crate::registry_mutation_work::submit_hosted_system_value(
                self,
                lease,
                generation,
                &physical_path,
                name,
                value_type,
                data,
                locale,
            )
        }?;
        Ok(None)
    }
}
