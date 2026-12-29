//! Finish a change of the snapshot slots that the last boot did not get to the end of.

use nt_fs::{OwnedBoundedBlockRange, SnapshotBlockDevice, SnapshotBlockStore};

use crate::{RecoveryError, RESERVE_SECTORS, WAL_SECTORS, WAL_START_SECTORS};

/// Runs before the snapshot is decoded. A repair that failed keeps the device: only a later boot
/// can tell what reached the disk.
pub(crate) fn finish_interrupted_change<D: SnapshotBlockDevice>(
    store: SnapshotBlockStore,
    mut dev: D,
) -> Result<D, RecoveryError> {
    match store.boot_recovery_state(&mut dev).map_err(RecoveryError::Snapshot)? {
        nt_fs::BootSnapshotRecovery::Ready => Ok(dev),
        nt_fs::BootSnapshotRecovery::InterruptedEmptyBaseline { incarnation } => {
            let range = OwnedBoundedBlockRange::new(dev, WAL_START_SECTORS, WAL_SECTORS)
                .map_err(|(error, _dev)| RecoveryError::Snapshot(error))?;
            let mut wal = nt_fs::RegistryWal::recover(range, incarnation)
                .map_err(|_| RecoveryError::Volume(nt_fs::STATUS_INVALID_DEVICE_REQUEST))?;
            if wal.state() == nt_fs::RegistryWalState::RecoveredUncommitted {
                if wal.clear_recovered_tail().is_err() {
                    core::mem::forget(wal);
                    return Err(RecoveryError::Volume(nt_fs::STATUS_INVALID_DEVICE_REQUEST));
                }
            }
            let verified = match wal.into_verified_device() {
                Ok(verified) => verified.into_full_device(),
                Err(wal) => {
                    core::mem::forget(wal);
                    return Err(RecoveryError::Volume(nt_fs::STATUS_INVALID_DEVICE_REQUEST));
                }
            };
            let mut repair = nt_fs::WalSnapshotBaselineRepair::admit(store, verified)
                .map_err(|(_error, _verified)| RecoveryError::Volume(nt_fs::STATUS_INVALID_DEVICE_REQUEST))?;
            if let Err(error) = repair.repair() {
                core::mem::forget(repair);
                return Err(RecoveryError::Snapshot(error));
            }
            Ok(repair.into_verified_device()
                .expect("completed WAL baseline repair")
                .into_device())
        }
        nt_fs::BootSnapshotRecovery::Resetting => {
            if dev.sector_count() < RESERVE_SECTORS {
                return Err(RecoveryError::Volume(nt_fs::STATUS_INVALID_DEVICE_REQUEST));
            }
            let mut rollover = nt_fs::WalSnapshotEpochRollover::resume(
                store, dev, WAL_START_SECTORS, WAL_SECTORS,
            ).map_err(|(error, _dev)| RecoveryError::Snapshot(error))?;
            if let Err(error) = rollover.finish() {
                core::mem::forget(rollover);
                return Err(RecoveryError::Snapshot(error));
            }
            match rollover.into_device() {
                Ok(dev) => Ok(dev),
                Err(rollover) => {
                    core::mem::forget(rollover);
                    Err(RecoveryError::Volume(nt_fs::STATUS_INVALID_DEVICE_REQUEST))
                }
            }
        }
    }
}
