//! `NtInitializeRegistry`: the registry's initialization and the acceptance of the boot.

use super::*;
use nt_config_client::SystemHiveMutation;
use nt_config_manager::{ControlSetSave, RegistryBoot, RegistryBootStep};

const LAST_KNOWN_GOOD_POLICY: &str = r"\Registry\Machine\System\CurrentControlSet\Control\Session Manager\Configuration Manager\LastKnownGood";
const SYSTEM: &str = r"\Registry\Machine\System";
const SELECT: &str = r"\Registry\Machine\System\Select";
const REG_DWORD: u32 = 4;

static REGISTRY_BOOT: RegistryBoot = RegistryBoot::new();

/// Whether the programs that need volumes to themselves have run. Drivers share this static.
pub(crate) fn boot_programs_ended() -> bool {
    REGISTRY_BOOT.is_initialized()
}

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

/// `Select`'s value `name`: the number of a control set, 0 when none has that role.
unsafe fn selected(lease: nt_config_client::SystemHiveKeyLease, generation: u64, name: &str) -> Result<u32, u32> {
    match config_manager_query_leased_system_hive_value(lease, name) {
        Ok(value) if value.mount_generation != generation => Err(0xC000_022D),
        Ok(value) if value.value_type == REG_DWORD => value.data.get(..4)
            .map(|data| u32::from_le_bytes([data[0], data[1], data[2], data[3]]))
            .ok_or(nt_fs::STATUS_INVALID_PARAMETER),
        Ok(_) => Err(nt_fs::STATUS_INVALID_PARAMETER),
        Err(status) if status as u32 == STATUS_OBJECT_NAME_NOT_FOUND => Ok(0),
        Err(status) => Err(status as u32),
    }
}

impl ExecNtHandler {
    pub(super) unsafe fn nt_initialize_registry(&mut self, argument: u64) -> u32 {
        match REGISTRY_BOOT.enter(RegistryBoot::flag(argument as u32)) {
            Ok(RegistryBootStep::ReadPolicy) => {
                REGISTRY_BOOT.set_last_known_good_policy(last_known_good_enabled());
                0
            }
            Ok(RegistryBootStep::NothingToSave) => 0,
            Ok(RegistryBootStep::SaveControlSet) => match self.save_last_known_good() {
                Ok(()) => 0x103, // STATUS_PENDING: answered with the commit
                Err(status) => {
                    REGISTRY_BOOT.withdraw_acceptance();
                    status
                }
            },
            Err(status) => status,
        }
    }

    /// Copy the current control set, name the copy in `Select` and drop the one it replaces, in
    /// one durable commit.
    unsafe fn save_last_known_good(&mut self) -> Result<(), u32> {
        let opened = config_manager_open_system_hive_key(SELECT).map_err(|status| status as u32)?;
        let lease = opened.lease;
        let plan = (|| {
            let information = config_manager_query_leased_system_hive_key_information(lease)
                .map_err(|status| status as u32)?;
            let generation = information.mount_generation;
            let system = config_manager_query_system_hive_key(SYSTEM).map_err(|status| status as u32)?;
            if system.mount_generation != generation {
                return Err(0xC000_022D);
            }
            let number = |name| selected(lease, generation, name);
            let save = ControlSetSave::plan(
                number("Current")?, number("Default")?, number("Failed")?, number("LastKnownGood")?,
                |number| {
                    let name = ControlSetSave::name(number);
                    system.subkeys.iter().any(|key| key.name.eq_ignore_ascii_case(&name))
                },
            ).ok_or(nt_fs::STATUS_INVALID_PARAMETER)?;
            Ok((generation, information.path, save))
        })();
        let (generation, select, save) = match plan {
            Ok(plan) => plan,
            Err(status) => {
                let _ = config_manager_retire_system_hive_key(lease);
                return Err(status);
            }
        };
        let system = select.rsplit_once('\\').map_or("", |(system, _)| system);
        let control_set = |number| alloc::format!("{system}\\{}", ControlSetSave::name(number));
        let current = control_set(save.current);
        let name = ControlSetSave::name(save.saved);
        let number = save.saved.to_le_bytes();
        let retired = save.retired.map(control_set);
        let mutations = [
            SystemHiveMutation::CopyKey { path: &current, name: &name },
            SystemHiveMutation::SetValue {
                path: &select, name: "LastKnownGood", value_type: REG_DWORD, data: &number,
            },
            SystemHiveMutation::DeleteSubtree { path: retired.as_deref().unwrap_or("") },
        ];
        let used = if retired.is_some() { 3 } else { 2 };
        crate::registry_mutation_work::submit_hosted_control_set(
            self, lease, generation, &select, &control_set(save.saved), retired.as_deref(),
            &mutations[..used],
        )
    }
}
