//! QEMU's `blklogwrites` recording, in the format of the Linux `dm-log-writes` target.

use std::io::{self, Read, Seek, SeekFrom};

use crate::SECTOR;

const MAGIC: u64 = 0x006a_7366_7773_6872;
const VERSION: u64 = 1;
const FLUSH: u64 = 1;
const FUA: u64 = 2;
const DISCARD: u64 = 4;

#[derive(Debug)]
pub enum RecordingError {
    Io(io::Error),
    /// Not a recording that this tool can read.
    Format(&'static str),
}

impl From<io::Error> for RecordingError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

pub struct Write {
    pub lba: u64,
    pub data: Vec<u8>,
    /// The drive answered only when this write itself was permanent.
    pub permanent: bool,
}

/// The writes between two flushes. The last epoch of a recording may lack its flush.
#[derive(Default)]
pub struct Epoch {
    pub writes: Vec<Write>,
}

pub struct Recording {
    pub epochs: Vec<Epoch>,
}

fn word(bytes: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap())
}

impl Recording {
    pub fn read(mut input: impl Read + Seek) -> Result<Self, RecordingError> {
        let mut header = [0u8; 28];
        input.read_exact(&mut header)?;
        if word(&header, 0) != MAGIC || word(&header, 8) != VERSION {
            return Err(RecordingError::Format("not a write log of version 1"));
        }
        let entries = word(&header, 16);
        let unit = u64::from(u32::from_le_bytes(header[24..28].try_into().unwrap()));
        if unit < SECTOR as u64 || unit % SECTOR as u64 != 0 {
            return Err(RecordingError::Format("sector size"));
        }
        let mut at = unit;
        let mut epochs = vec![Epoch::default()];
        for _ in 0..entries {
            input.seek(SeekFrom::Start(at))?;
            let mut entry = [0u8; 32];
            input.read_exact(&mut entry)?;
            let (sector, sectors, flags) = (word(&entry, 0), word(&entry, 8), word(&entry, 16));
            at += unit;
            if flags & DISCARD != 0 {
                return Err(RecordingError::Format("a discard leaves unknown contents"));
            }
            // A flush carried by a write comes before it.
            if flags & FLUSH != 0 {
                epochs.push(Epoch::default());
            }
            if sectors != 0 {
                let length = sectors
                    .checked_mul(unit)
                    .and_then(|bytes| usize::try_from(bytes).ok())
                    .ok_or(RecordingError::Format("write length"))?;
                let mut data = Vec::new();
                input.seek(SeekFrom::Start(at))?;
                if input.by_ref().take(length as u64).read_to_end(&mut data)? != length {
                    return Err(RecordingError::Format("the last write is cut off"));
                }
                at += length as u64;
                epochs.last_mut().unwrap().writes.push(Write {
                    lba: sector * (unit / SECTOR as u64),
                    data,
                    permanent: flags & FUA != 0,
                });
            }
        }
        Ok(Self { epochs })
    }
}

impl Epoch {
    /// The sectors that a power cut could have lost, in the order they were written.
    pub fn sectors(&self) -> impl Iterator<Item = (u64, &[u8])> {
        self.writes
            .iter()
            .filter(|write| !write.permanent)
            .flat_map(|write| (write.lba..).zip(write.data.chunks_exact(SECTOR)))
    }
}
