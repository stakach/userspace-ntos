//! A range of the recorded disk, with a cut's own sectors laid over what is permanent.

use std::collections::HashMap;

use nt_fs::{SnapshotBlockDevice, SnapshotBlockStoreError};

use crate::Epoch;

pub const SECTOR: usize = 512;

/// What recovery writes stays in this one cut.
pub struct CutDisk<'a> {
    permanent: &'a [u8],
    over: HashMap<u64, [u8; SECTOR]>,
}

impl<'a> CutDisk<'a> {
    pub fn new(permanent: &'a [u8]) -> Self {
        Self { permanent, over: HashMap::new() }
    }

    pub fn put(&mut self, lba: u64, data: &[u8]) {
        self.over.insert(lba, data.try_into().expect("one sector"));
    }

    fn check(&self, lba: u64, bytes: usize) -> Result<(), SnapshotBlockStoreError> {
        let end = lba.checked_add((bytes / SECTOR) as u64);
        if bytes % SECTOR != 0 || end.is_none_or(|end| end > self.sector_count()) {
            return Err(SnapshotBlockStoreError::InvalidGeometry);
        }
        Ok(())
    }
}

impl SnapshotBlockDevice for CutDisk<'_> {
    fn sector_size(&self) -> usize {
        SECTOR
    }

    fn sector_count(&self) -> u64 {
        (self.permanent.len() / SECTOR) as u64
    }

    fn max_transfer_sectors(&self) -> usize {
        256
    }

    fn read_sector(&mut self, lba: u64, out: &mut [u8]) -> Result<(), SnapshotBlockStoreError> {
        self.read_sectors(lba, out)
    }

    fn read_sectors(&mut self, lba: u64, out: &mut [u8]) -> Result<(), SnapshotBlockStoreError> {
        self.check(lba, out.len())?;
        let start = lba as usize * SECTOR;
        out.copy_from_slice(&self.permanent[start..start + out.len()]);
        if !self.over.is_empty() {
            for (lba, sector) in (lba..).zip(out.chunks_exact_mut(SECTOR)) {
                if let Some(data) = self.over.get(&lba) {
                    sector.copy_from_slice(data);
                }
            }
        }
        Ok(())
    }

    fn write_sector(&mut self, lba: u64, data: &[u8]) -> Result<(), SnapshotBlockStoreError> {
        self.check(lba, data.len())?;
        self.put(lba, data);
        Ok(())
    }

    fn flush(&mut self) -> Result<(), SnapshotBlockStoreError> {
        Ok(())
    }
}

/// Write a whole epoch into `permanent`, the sectors from `start` on. Returns how many of its
/// sectors lie elsewhere on the disk.
pub(crate) fn settle(permanent: &mut [u8], start: u64, epoch: &Epoch, only_permanent: bool) -> usize {
    let mut elsewhere = 0;
    for write in epoch.writes.iter().filter(|write| write.permanent || !only_permanent) {
        for (lba, data) in (write.lba..).zip(write.data.chunks_exact(SECTOR)) {
            match within(permanent, start, lba) {
                Some(at) => permanent[at..at + SECTOR].copy_from_slice(data),
                None => elsewhere += 1,
            }
        }
    }
    elsewhere
}

fn within(range: &[u8], start: u64, lba: u64) -> Option<usize> {
    let at = usize::try_from(lba.checked_sub(start)?).ok()?.checked_mul(SECTOR)?;
    (at < range.len()).then_some(at)
}
