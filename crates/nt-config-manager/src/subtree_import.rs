//! Bring the parts of the registry that the SYSTEM hive owns up to date from a fresh import.
//!
//! The rest of the registry has no other source: the HARDWARE tree and the device interfaces are
//! made while the system runs, and drivers hold ids of keys in it.

use alloc::vec::Vec;

use crate::registry::{Registry, RegistryKeyId};
use crate::{
    ConfigManager, CONTROL_CLASS_PATH, CONTROL_NETWORK_PATH, CRITICAL_DEVICE_DATABASE_PATH,
    ENUM_PATH, SERVICES_PATH, SERVICE_GROUP_ORDER_PATH,
};

/// The keys that are imported from the selected control set, each with all it holds.
const HIVE_PATHS: [&str; 6] = [
    SERVICES_PATH,
    SERVICE_GROUP_ORDER_PATH,
    CRITICAL_DEVICE_DATABASE_PATH,
    ENUM_PATH,
    CONTROL_CLASS_PATH,
    CONTROL_NETWORK_PATH,
];

impl ConfigManager {
    /// Make every key imported from the hive equal to that of `fresh`. A key that is in both
    /// keeps its id, and a device that is still there keeps its record.
    pub fn take_hive_keys(&mut self, fresh: &ConfigManager) {
        for path in HIVE_PATHS {
            self.registry_mut().take_subtree(path, fresh.registry());
        }
        self.refresh_registry_devnodes();
    }
}

impl Registry {
    fn take_subtree(&mut self, path: &str, fresh: &Registry) {
        match (fresh.open_key(path), self.open_key(path)) {
            (Some(source), _) => {
                let target = self.create_key(path);
                self.take_key(target, fresh, source);
            }
            (None, Some(gone)) => {
                self.delete_key(gone, true);
            }
            (None, None) => {}
        }
    }

    fn take_key(&mut self, target: RegistryKeyId, fresh: &Registry, source: RegistryKeyId) {
        let mut pending = Vec::from([(target, source)]);
        while let Some((target, source)) = pending.pop() {
            for name in self.enum_subkeys(target) {
                if fresh.open_subkey(source, &name).is_none() {
                    let gone = self
                        .open_subkey(target, &name)
                        .expect("the key was just listed");
                    self.delete_key(gone, true);
                }
            }
            for name in fresh.enum_subkeys(source) {
                let child = fresh
                    .open_subkey(source, &name)
                    .expect("the key was just listed");
                pending.push((self.create_subkey(target, &name), child));
            }
            self.take_contents(target, fresh, source);
        }
    }
}
