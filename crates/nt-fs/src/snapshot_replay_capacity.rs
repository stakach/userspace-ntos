//! Pre-entry capacity for a named-hive append on every recoverable paired image.

use super::{RecheckedPairedWalSnapshot, SnapshotBlockDevice, VerifiedPairedWalSnapshot};
use crate::{RegistryWalContinuation, STATUS_DATA_ERROR, STATUS_DEVICE_NOT_READY,
    STATUS_DISK_FULL, STATUS_INVALID_PARAMETER};

impl VerifiedPairedWalSnapshot {
    /// Both independently valid snapshots must have room for the existing anchored suffix
    /// and the proposed append. The caller retains the matching physical reserve, paired
    /// proof and continuation from this check through WAL entry and anchor publication.
    ///
    /// This proves named-hive replay capacity; the mounted filesystem still needs its
    /// independent live append reservation.
    pub fn check_named_hive_replay_capacity<D: SnapshotBlockDevice>(
        &self, dev: &D, continuation: &RegistryWalContinuation, record_len: usize,
    ) -> Result<(), u32> {
        if self.anchor() != continuation.anchor() {
            return Err(STATUS_DATA_ERROR);
        }
        if record_len == 0 {
            return Err(STATUS_INVALID_PARAMETER);
        }
        let capacity = self.store.payload_capacity(dev)
            .map_err(|_| STATUS_DATA_ERROR)?;
        let charge = record_len.checked_add(crate::fs::SNAP_EXTENT_HEADER_LEN)
            .ok_or(STATUS_DISK_FULL)?;
        for (base, normalized_len) in self.normalized_replay_bases() {
            let normalized_len = normalized_len.ok_or(STATUS_DEVICE_NOT_READY)?;
            let growth = continuation.named_hive_replay_growth_after(base)
                .ok_or(STATUS_DEVICE_NOT_READY)?;
            let growth = usize::try_from(growth).map_err(|_| STATUS_DISK_FULL)?;
            if normalized_len.checked_add(growth).and_then(|len| len.checked_add(charge))
                .is_none_or(|len| len > capacity) {
                return Err(STATUS_DISK_FULL);
            }
        }
        Ok(())
    }
}

impl RecheckedPairedWalSnapshot {
    pub fn check_named_hive_replay_capacity<D: SnapshotBlockDevice>(
        &self, dev: &D, continuation: &RegistryWalContinuation, record_len: usize,
    ) -> Result<(), u32> {
        self.pair.check_named_hive_replay_capacity(dev, continuation, record_len)
    }
}
