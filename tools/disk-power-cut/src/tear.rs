//! Turn the disk from before a recording into the one that a cut left.

use std::io::{self, Seek, SeekFrom, Write};
use std::ops::Range;

use crate::{Choice, Recording, SECTOR};

pub struct Torn {
    /// The last flush whose writes are all there.
    pub flush: usize,
    pub kept: usize,
    pub lost: usize,
}

/// Cut the power during the largest write to the sectors `area` in the second half of the
/// recording. `None` if there is no write to cut in two.
pub fn tear(
    disk: &mut (impl Write + Seek),
    area: Range<u64>,
    recording: &Recording,
    seed: u64,
) -> io::Result<Option<Torn>> {
    let half = recording.epochs.len() / 2;
    let size = |flush: usize| {
        recording.epochs[flush].sectors().filter(|(lba, _)| area.contains(lba)).count()
    };
    let Some(flush) = (half..recording.epochs.len()).max_by_key(|flush| size(*flush)) else {
        return Ok(None);
    };
    if size(flush) < 2 {
        return Ok(None);
    }
    let mut put = |lba: u64, data: &[u8]| {
        disk.seek(SeekFrom::Start(lba * SECTOR as u64))?;
        disk.write_all(data)
    };
    for (index, epoch) in recording.epochs[..=flush].iter().enumerate() {
        for write in epoch.writes.iter().filter(|write| index < flush || write.permanent) {
            put(write.lba, &write.data)?;
        }
    }
    let mut torn = Torn { flush, kept: 0, lost: 0 };
    let mut choice = Choice::new(seed);
    for (lba, data) in recording.epochs[flush].sectors() {
        if choice.coin() {
            put(lba, data)?;
            torn.kept += 1;
        } else {
            torn.lost += 1;
        }
    }
    disk.flush()?;
    Ok(Some(torn))
}
