//! `NtInitializeRegistry`: the registry's initialization and the acceptance of the boot.

use super::*;
use nt_config_manager::{RegistryBoot, RegistryBootStep};

const LAST_KNOWN_GOOD_POLICY: &str = r"\Registry\Machine\System\CurrentControlSet\Control\Session Manager\Configuration Manager\LastKnownGood";
const REG_DWORD: u32 = 4;

static REGISTRY_BOOT: RegistryBoot = RegistryBoot::new();

/// The policy's `Enabled`. A key that cannot be opened leaves Last Known Good off.
unsafe fn last_known_good_enabled() -> Option<u32> {
    let _transient = allocator::enter_transient();
    let policy = config_manager_query_system_hive_key(LAST_KNOWN_GOOD_POLICY).ok()?;
    let value = policy
        .values
        .iter()
        .find(|value| value.name.eq_ignore_ascii_case("Enabled"))
        .filter(|value| value.value_type == REG_DWORD)?;
    Some(u32::from_le_bytes(value.data.get(..4)?.try_into().ok()?))
}

pub(super) unsafe fn nt_initialize_registry(argument: u64) -> u32 {
    match REGISTRY_BOOT.enter(RegistryBoot::flag(argument as u32)) {
        Ok(RegistryBootStep::ReadPolicy) => {
            REGISTRY_BOOT.set_last_known_good_policy(last_known_good_enabled());
            0
        }
        Ok(RegistryBootStep::NothingToSave) => 0,
        // The SYSTEM hive has no operation that clones a control set yet (#1101).
        Ok(RegistryBootStep::SaveControlSet) => nt_fs::STATUS_NOT_SUPPORTED,
        Err(status) => status,
    }
}
