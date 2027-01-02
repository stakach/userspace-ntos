//! # `nt-fs` — NT File Object + File System Runtime
//!
//! The NT filesystem layer (spec: NT File Object + File System Runtime): an NT path/mount
//! resolver ([`MountManager`]), an in-memory file system ([`MemFs`]) implementing the native
//! [`NtFileSystemRuntime`] semantics, the Zw* native file API surface on a [`FileSystem`] facade
//! (`ZwCreateFile`/`ZwReadFile`/`ZwWriteFile`/`ZwFlushBuffersFile`/`ZwQueryInformationFile`/
//! `ZwClose`), and a real [`NtFileHiveIoProvider`] that persists a hive image + log through those
//! file APIs — the storage seam the M21 Hive Manager stub reserved. `no_std` + `alloc`.

#![no_std]

extern crate alloc;

mod byte_lock;
mod boot_paths;
mod boot_system_pre_read;
mod boot_volume_links;
mod async_block_route;
mod bounded_read;
mod directory;
mod directory_records;
mod disk_backed_file;
mod fat_directory;
mod fat_directory_walk;
mod fat_path_lookup;
mod fat_path_lookup_census;
mod fat_directory_lookup;
mod cluster_runs;
mod fat_range_lookup;
mod fat_overlay_prepare;
mod fat_range_cursor;
mod fat_sector_cache;
mod fat_volume_fsctl;
mod installed_data_blocks;
mod installed_metadata_sector_cache;
mod installed_metadata_read_through_fence;
mod mounted_sector_error;
mod mounted_installed_read;
mod file_backing;
mod file_mode;
mod flush;
mod fs;
mod hive_provider;
mod installation_root;
mod layered_directory;
mod layered_directory_open;
mod layered_open;
mod layered_rename;
mod layered_set_information;
mod layered_watch;
mod notify;
mod partition;
mod partition_layout;
mod partition_mutation;
mod disk_signature;
mod path;
mod query;
mod retained_file_contents;
mod snapshot_store;
mod snapshot_publication;
mod volume_change_mark;
mod hive_log_baseline;
mod snapshot_reserve;
mod snapshot_region;
mod registry_wal_store;
mod system_wal_batch_payload;
mod hive_wal_publication;
mod volume_wal_payload;
mod file_delta_wal_payload;
mod file_basic_wal_payload;
mod file_create_wal_payload;
mod file_rename_wal_payload;
mod volume_wal_sequence;
#[cfg(test)]
mod snapshot_test_device;
mod status;
mod volume;
mod volume_owner;
mod volume_open_route;

pub use byte_lock::*;
pub use boot_paths::*;
pub use boot_system_pre_read::BootSystemPreRead;
pub use boot_volume_links::*;
pub use async_block_route::*;
pub use bounded_read::published_file_size;
pub use directory::*;
pub use directory_records::directory_record_count;
pub use disk_backed_file::{DiskFileClaim, DiskFileError, DiskFileQueue, SectorRun};
pub use fat_directory::*;
pub use fat_directory_walk::*;
pub use fat_path_lookup::*;
pub use fat_path_lookup_census::FatPathLookupCensus;
pub use fat_directory_lookup::*;
pub use fat_range_lookup::*;
pub use fat_overlay_prepare::*;
pub use fat_range_cursor::{FatRangeBatch, FatRangeCursor, FatRangeCursorSet};
pub use fat_sector_cache::FatSectorCache;
pub use fat_volume_fsctl::*;
pub use installed_data_blocks::{InstalledDataBlocks, DATA_BLOCK_SECTORS};
pub use installed_metadata_sector_cache::InstalledMetadataSectorCache;
pub use installed_metadata_read_through_fence::{
    InstalledMetadataReadThroughFence, PhysicalSectorRange, PossibleScsiEffect,
};
pub use mounted_sector_error::MountedSectorError;
pub use mounted_installed_read::{ReadCompletions, ReadError, ReadSectorClaim, SectorFetch};
pub use file_backing::FileBacking;
pub use file_mode::FileModeState;
pub use flush::{extended_flush, file_flush_access_allowed};
pub(crate) use fs::BasicInformationChange;
pub use fs::{
    admit_create_over_sections, admit_set_over_sections, FileSectionChecks,
    installed_file_open_action, layered_file_open_decision,
    parse_file_basic_information_attributes,
    parse_move_cluster_information, parse_set_file_name_information, parse_short_name_information,
    validate_file_create_parameters, CreateResult, FileCleanupEffects, FileIoState, FileMetadata,
    FileObjectInformation, FileOpenPrivileges, FileRenameRoot, FileShareAccess, FileSystem,
    InstalledDirectory, InstalledFileOpenAction, LayeredFileOpenDecision, MemFs, MemFsBlobCompactError,
    MemFsBlobCompaction, MemFsSnapshotError, SnapshotCapacityReservation,
    MemFsSnapshotInfo, MoveClusterInformation, PreparedBasicInformation, VolumeSnapshotCaptureProof,
    SetFileNameInformation, SetInformationEffect,
    StandardInformation,
    INVALID_HANDLE, SnapshotJournal, SnapshotJournalDurability, SnapshotJournalError,
    SnapshotJournalOpenError, SnapshotJournalPhase, OwnedSnapshotJournal, OwnedSnapshotJournalOpenError,
};
pub use hive_provider::NtFileHiveIoProvider;
pub use installation_root::*;
pub use layered_directory::merge_layered_directory_entries;
pub use layered_directory_open::{
    directory_open_may_delete, layered_directory_open_decision, LayeredDirectoryOpenDecision,
};
pub use layered_rename::*;
pub use layered_set_information::*;
pub use layered_watch::*;
pub use layered_open::{
    join_layered_relative_name_into, LayeredOpenContextId, LayeredOpenRecord, LayeredOpenSource,
    LayeredOpenTable, LAYERED_OPEN_NAME_CAP, OVERLAY_FILE_INDEX_BIT,
};
pub use notify::*;
pub use partition::*;
pub use partition_layout::*;
pub use partition_mutation::*;
pub use disk_signature::*;
pub use path::{
    is_named_pipe_path, is_under_prefix, named_pipe_root_name, normalize_separators,
    nt_file_relative_path_into, volume_path_capacity,
    nt_path_to_volume_relative, nt_path_to_volume_relative_into, writable_mount_relative, CreateName,
    writable_mount_relative_into, process_device_map_from_links, MountError, MountManager,
    DOS_DRIVE_FIXED, MEMFS_VOLUME,
};
pub use query::*;
pub use retained_file_contents::RetainedFileContents;
pub use volume_open_route::{
    absolute_file_routes_to_mounted_volume, installed_image_reader,
    mounted_volume_owns_installed_names, AbsoluteFileName, InstalledImageReader, ResolvedFileTarget,
};
pub use snapshot_store::{
    AnchoredWalPublication, AsyncSnapshotCommit, AsyncSnapshotCommitError, AsyncSnapshotHeaderRecheck,
    ASYNC_SNAPSHOT_MAX_BATCH_SECTORS,
    AsyncSnapshotIoKind, AsyncSnapshotRequest, AsyncWalSnapshotAnchorUpdate, AsyncWalEpochRollover,
    RecheckedPairedWalSnapshot, BootSnapshotRecovery,
    PayloadSectorReader, PayloadSectorWriter, SnapshotBlockDevice, SnapshotBlockStore,
    SnapshotBlockStoreError, SnapshotPayloadReader, SnapshotPayloadSink, SnapshotReadFormat,
    StoredSnapshot, StoredSnapshotMetadata, StoredWalSnapshot, WalSnapshotAnchor,
    WalSnapshotAnchorUpdate, WalSnapshotEpochRollover, WalSnapshotManifest, VerifiedPairedWalSnapshot,
};
pub use snapshot_reserve::{SnapshotReserve, SnapshotReserveLease};
pub use snapshot_publication::{SnapshotCaptureEpoch, SnapshotPublicationError, SnapshotPublicationState};
pub use volume_change_mark::VolumeChangeMark;
pub use hive_log_baseline::{
    AcknowledgedHiveLog, HiveLogBaselineAuthority, HiveLogBaselineMismatch,
};
pub use volume_owner::{VolumeOwner, VolumeOwnerError, VolumeOwnerGate};
pub use snapshot_region::{BoundedBlockRange, OwnedBoundedBlockRange};
pub use registry_wal_store::{AsyncWalIoKind, AsyncWalIoRequest, AsyncWalRefusal, RegistryWal, RegistryWalContinuation, RegistryWalError, RegistryWalFrameRoom, RegistryWalRecord, RegistryWalState, RegistryWalVerifiedDevice, RegistryWalVerifiedPrefix};
pub use system_wal_batch_payload::{
    SealedSystemWalBatch, SystemWalBatchError, SystemWalBatchPayload, SystemWalBatchReservation,
};
pub use hive_wal_publication::{
    publish_anchored_hive_child, publish_anchored_hive_delete_key,
    publish_anchored_hive_delete_value, publish_anchored_hive_last_write_time,
    publish_anchored_hive_rename_key, publish_anchored_hive_restore_key,
    publish_anchored_hive_security,
    publish_anchored_hive_value, HiveChildWalPublicationRefusal,
    HiveDeleteKeyWalPublicationRefusal, HiveDeleteValueWalPublicationRefusal,
    HiveLastWriteTimeWalPublicationRefusal,
    HiveRenameKeyWalPublicationRefusal, HiveRestoreKeyWalPublicationRefusal, HiveSecurityWalPublicationRefusal,
    HiveWalPublicationError, HiveWalPublicationRefusal,
};
pub use volume_wal_payload::{decode_volume_wal_payload, encode_hive_log_wal_payload, HiveLogWalPayload, HiveLogWalReplay, HiveLogWalReplayError, VolumeWalPayload, VolumeWalPayloadError};
pub use file_delta_wal_payload::{
    changed_file_delta_extents, decode_file_delta_wal_payload, encode_file_delta_wal_payload,
    FileDeltaExtent, FileDeltaRecord, FileDeltaReplayCursor, FileDeltaWalPayload,
    FileDeltaWalPayloadError, FileDeltaWalReplayError, FILE_DELTA_BLOCK_BYTES,
};
pub use file_basic_wal_payload::{
    decode_file_basic_wal_payload, encode_file_basic_wal_payload, FileBasicWalPayload,
};
pub use file_create_wal_payload::{
    decode_file_create_wal_payload, encode_file_create_wal_payload, FileCreateWalPayload,
};
pub use file_rename_wal_payload::{
    decode_file_rename_wal_payload, encode_file_rename_wal_payload, FileRenameWalPayload,
};
pub use volume_wal_sequence::VolumeWalReplayCursor;
mod snapshot_baseline_repair;
pub use snapshot_baseline_repair::WalSnapshotBaselineRepair;
pub use status::*;
pub use volume::*;

#[cfg(test)]
mod tests;
#[cfg(test)]
mod snapshot_capacity_tests;
#[cfg(test)]
mod hive_log_capacity_red_tests;
#[cfg(test)]
mod system_wal_batch_payload_tests;
#[cfg(test)]
mod registry_wal_frame_room_tests;
