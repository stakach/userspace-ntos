//! One mounted alias resolver for key acquisition, snapshots and durable mutation addressing.

use super::{
    system_hive_relative_path_into, HiveMutation, MountedSystemHive, String,
    STATUS_INSUFFICIENT_RESOURCES, STATUS_INVALID_PARAMETER, STATUS_OBJECT_NAME_NOT_FOUND,
    SYSTEM_HIVE_PATH,
};

impl MountedSystemHive {
    pub(super) fn resolve_relative_path(&self, path: &str) -> Result<String, i32> {
        let mut relative = String::new();
        let capacity = path
            .len()
            .checked_add(self.current_control_set.as_str().len())
            .and_then(|len| len.checked_add(10))
            .ok_or(STATUS_INSUFFICIENT_RESOURCES)?;
        relative
            .try_reserve_exact(capacity)
            .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
        if !system_hive_relative_path_into(path, &self.current_control_set, &mut relative) {
            return Err(STATUS_INVALID_PARAMETER);
        }
        self.hardware_profile
            .resolve_relative_path(&mut relative)
            .map_err(|error| match error {
                nt_hive_core::HardwareProfileError::Capacity => STATUS_INSUFFICIENT_RESOURCES,
                _ => STATUS_OBJECT_NAME_NOT_FOUND,
            })?;
        Ok(relative)
    }

    /// The full path `key` has now. A lease holds only the cell, so a rename of the key or of any
    /// key above it is seen by every later use of the lease.
    pub(super) fn physical_key_path(&self, key: nt_hive_core::CellId) -> Option<String> {
        let mut path = self.hive.key_path(key)?;
        path.insert_str(0, SYSTEM_HIVE_PATH);
        Some(path)
    }

    pub(super) fn resolve_physical_path(&self, path: &str) -> Result<String, i32> {
        let mut relative = self.resolve_relative_path(path)?;
        relative
            .try_reserve(SYSTEM_HIVE_PATH.len() + 1)
            .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
        if !relative.is_empty() {
            relative.insert(0, '\\');
        }
        relative.insert_str(0, SYSTEM_HIVE_PATH);
        Ok(relative)
    }

    /// Freeze alias addressing before validation, durable-log encoding and retained commit.
    /// No later selector edit can redirect a prepared mutation to another key. The decoded
    /// decoded mutations are discarded on PREPARE error, but the original upload remains owned.
    /// This method changes no CM state.
    pub(super) fn resolve_mutation_paths(&self, leases: &super::SystemKeyLeaseBank, mutations: &mut [HiveMutation]) -> Result<(), i32> {
        for mutation in mutations {
            if let HiveMutation::CreateChild { authority, parent, name, .. } = mutation {
                if let super::mutation::ChildParentAuthority::Lease(token) = authority {
                    let lease = leases.get(*token).ok_or(super::STATUS_INVALID_HANDLE)?;
                    let path = self.physical_key_path(lease.key).ok_or(0xc000_017cu32 as i32)?;
                    super::child_creation::validate_path(&path, name)?;
                    *parent = path;
                    *authority = super::mutation::ChildParentAuthority::Cell(lease.key);
                    continue;
                }
            }
            let path = match mutation {
                HiveMutation::CreateChild { parent, .. } => parent,
                HiveMutation::CreateKey { path }
                | HiveMutation::SetValue { path, .. }
                | HiveMutation::DeleteValue { path, .. }
                | HiveMutation::DeleteKey { path }
                | HiveMutation::RenameKey { path, .. }
                | HiveMutation::CopyKey { path, .. }
                | HiveMutation::DeleteSubtree { path }
                | HiveMutation::RestoreSubtree { path, .. }
                | HiveMutation::SetKeyClass { path, .. }
                | HiveMutation::SetLastWriteTime { path, .. }
                | HiveMutation::SetKeySecurity { path, .. } => path,
                HiveMutation::WriteTime { .. }
                | HiveMutation::PublishDeviceAction { .. } => continue,
            };
            *path = self.resolve_physical_path(path)?;
            if let HiveMutation::CreateChild { parent, name, .. } = mutation {
                super::child_creation::validate_path(parent, name)?;
            }
        }
        Ok(())
    }
}
