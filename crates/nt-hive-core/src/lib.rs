//! # `nt-hive-core` — NT registry hive model + Hive I/O Provider
//!
//! The registry expressed as NT **hives** (spec: NT Hive Manager + Configuration Manager Hive
//! I/O Provider): a [`Hive`] is a cell arena of [`hive::KeyCell`]s + [`hive::ValueCell`]s
//! addressed by a stable [`CellId`] (never a raw pointer). A [`HiveMountTable`] resolves a full
//! NT registry path to a mounted hive + a relative path, applying that SYSTEM generation's
//! validated `CurrentControlSet` alias.
//! Hives persist through a versioned, checksummed **image** + an append-only **log** (replayed
//! on boot) behind a pluggable [`HiveIoProvider`] (Memory / FaultInjection / filesystem-backed
//! providers), with
//! a [`HiveManager`] boot / mutate / flush engine. `no_std` + `alloc`; explicit TLV wire format.

#![no_std]

extern crate alloc;

mod codec;
mod boot_object_policy;
mod config_import;
mod hive;
mod io;
mod overlay;
mod quiesce;
mod reactos_registration;
pub mod registry_wal;
pub mod writeback_owner;

pub use boot_object_policy::{
    boot_object_protection_mode, boot_object_protection_mode_from_image, BootObjectPolicyError,
};

pub use overlay::{canon_path, RegistryOverlay};
pub use quiesce::{v2_hive_quiesce_decision, HiveJournalEvidence, HiveQuiesceDecision,
    VolumeSnapshotEvidence};
pub use reactos_registration::{
    collect_reactos_network_adapter_bindings, reactos_network_ipv4_defaults_for_interface,
    reactos_time_zone_index_for_language, reactos_time_zone_setup_from_mutable_hives,
    reactos_user_profile_shell_folders_complete_in_target,
    seed_reactos_default_user_shell_folders_in_mutable_hives,
    seed_reactos_explorer_shell_com_classes,
    seed_reactos_explorer_shell_com_classes_in_mutable_hives,
    seed_reactos_explorer_shell_com_classes_into_target,
    seed_reactos_network_adapter_bindings_into_target,
    seed_reactos_network_bindings_from_config_manager_into_target,
    seed_reactos_network_setup_in_config_manager, seed_reactos_network_setup_in_mutable_hives,
    seed_reactos_network_setup_into_target, seed_reactos_print_setup_in_mutable_hives,
    seed_reactos_print_setup_into_target, seed_reactos_time_zone_setup_into_target,
    seed_reactos_user_profile_shell_folders_in_mutable_hives,
    seed_reactos_user_profile_shell_folders_into_target, utf16le_sz,
    ReactOsComClassRegistrationScript, ReactOsNetworkAdapterBinding, ReactOsNetworkIpv4Defaults,
    ReactOsNetworkSetupSeedStats, ReactOsPrintEnvironmentRegistration, ReactOsPrintSetupSeedStats,
    ReactOsProfileShellFolder, ReactOsProfileShellFolderSeedStats, ReactOsSetupSeedTarget,
    ReactOsTimeZoneDatabaseError, ReactOsTimeZoneSeedError, ReactOsTimeZoneSeedOutcome,
    ReactOsTimeZoneSetup, CLSID_REBAR_BAND_SITE, CLSID_START_MENU,
    REACTOS_EXPLORER_SHELL_COM_CLASS_MASK_REBAR_BAND_SITE,
    REACTOS_EXPLORER_SHELL_COM_CLASS_MASK_START_MENU,
    REACTOS_EXPLORER_SHELL_COM_REGISTRATION_SCRIPTS, REACTOS_PRINT_ENVIRONMENTS,
    REACTOS_TIME_ZONE_INFORMATION_PATH, REACTOS_USER_PROFILE_SHELL_FOLDERS,
};

pub use codec::{
    decode_image, encode_image, encode_log_record, try_encode_log_record, encoded_image_len, image_len_if_valid,
    image_root_subkey_count_if_valid, image_value_len_if_valid, replay_log, try_encode_image,
    try_encode_subtree_image, try_replay_log, try_replay_log_complete,
    complete_hive_log_end_sequence, complete_log_sequence_span, complete_log_sequence_span_from,
    validate_first_hive_wal_append,
    HiveDecodeError, HiveEncodeError, HiveLogOp,
    HiveLogReplayError, HiveSubtreeEncodeError, HIVE_IMAGE_MAGIC,
};
pub use config_import::{
    import_control_set_class_into_config_manager,
    import_control_set_critical_device_database_into_config_manager,
    import_control_set_enum_into_config_manager, import_control_set_network_into_config_manager,
    import_control_set_service_group_order_into_config_manager,
    import_control_set_services_into_config_manager,
};
pub use hive::{
    CreateChildError, OwnedPreparedCreateChild, OwnedPreparedSetKeySecurity, SetKeySecurityError,
    compose_hive_overlay, compose_system_hive_overlay, compose_system_hive_overlay_secured,
    CellId, CurrentControlSet, KeyKind,
    CurrentControlSetError, DeleteKeyEditError, DeleteKeyError, DeleteValueEditError, Hive, HiveId, HiveKind, HiveMountTable,
    HiveOverlayError, HiveTransaction, HiveValueBlobCompactError, HiveValueBlobCompaction,
    MutableHiveSet, RegistryValueCopyProvenance, RegistryValueCopyProvenanceTable,
    HiveValueJournalPhase, WriteClock, WriteStamp, OwnedPreparedDeleteKey, OwnedPreparedDeleteValue, OwnedPreparedSetValue,
    LastWriteTimeError, OwnedPreparedLastWriteTime, OwnedPreparedRenameKey, OwnedPreparedRestoreKey, PreparedSetValue, RegistryValueType, RenameKeyError, ResolvedHiveKey,
    renamed_path, valid_key_name, MAX_KEY_NAME_UNITS,
    ResolvedHiveValue, RetainedHiveValueJournal, SetValueError, SubtreeEditError,
    SYSTEM_HIVE_PATH,
};
mod hardware_profile;
mod symbolic_link;
pub use symbolic_link::{
    parse_symbolic_link_value, reparse_with_rest, symbolic_link_target, walk_following_links, walk_following_links_from, LinkWalk, SymbolicLinkError, MAX_REPARSE,
    SYMBOLIC_LINK_VALUE,
};
#[cfg(test)]
mod hive_retained_mutation_tests;
#[cfg(test)]
mod hive_rename_tests;
#[cfg(test)]
mod hive_subtree_tests;
#[cfg(test)]
mod hive_restore_tests;
pub use hardware_profile::{HardwareProfileAlias, HardwareProfileError};
pub use io::{
    FaultInjectionHiveIoProvider, FlushMode, HiveBootError, HiveFlushError, HiveIoError,
    HiveIoProvider, HiveIoProviderKind, HiveIoStatus, HiveManager, MemoryHiveIoProvider,
    HiveSetValueError, HiveSetValueReceipt,
};

#[cfg(test)]
mod tests;
#[cfg(test)]
mod writeback_owner_tests;
#[cfg(test)]
mod registry_wal_tests;

#[cfg(test)]
mod key_kind_tests;

#[cfg(test)]
mod last_write_time_tests;

#[cfg(test)]
mod allocation_growth_tests;
