//! Where the journal and the snapshot slots are within the reserved sectors behind the partitions.

const MIB_SECTORS: u64 = 1024 * 1024 / 512;
pub const WAL_START_SECTORS: u64 = 16 * MIB_SECTORS;
pub const WAL_SECTORS: u64 = 16 * MIB_SECTORS;
pub const SNAPSHOT_START_SECTORS: u64 = 32 * MIB_SECTORS;
pub const SNAPSHOT_SECTORS: u64 = 64 * MIB_SECTORS;
pub const RESERVE_SECTORS: u64 = SNAPSHOT_START_SECTORS + SNAPSHOT_SECTORS;

pub fn snapshot_store() -> nt_fs::SnapshotBlockStore {
    nt_fs::SnapshotBlockStore::new(SNAPSHOT_START_SECTORS, SNAPSHOT_SECTORS)
}
