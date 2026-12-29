//! The `REG_BINARY` value `AppCompatCache`, in the 64-bit NT 5.2 layout: a header, one record for
//! each entry from the most to the least recently used, and the names that the records point to.

use alloc::vec::Vec;

use crate::{Entry, FileStamp, OutOfMemory, ShimCache, MAX_ENTRIES};

const MAGIC: u32 = 0xBADC_0FFE;
const HEADER_BYTES: usize = 8;
const RECORD_BYTES: usize = 32;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FormatError {
    /// Not a cache value, or a record that points outside it.
    Invalid,
    OutOfMemory,
}

impl From<OutOfMemory> for FormatError {
    fn from(_: OutOfMemory) -> Self {
        Self::OutOfMemory
    }
}

/// The bytes of a name with its terminator, or `None` when a `UNICODE_STRING` cannot hold it.
fn stored_name_bytes(name: &[u16]) -> Option<u16> {
    u16::try_from((name.len() + 1) * 2).ok()
}

impl ShimCache {
    pub fn encode(&self) -> Result<Vec<u8>, FormatError> {
        let mut length = HEADER_BYTES + self.entries.len() * RECORD_BYTES;
        for entry in &self.entries {
            length += usize::from(stored_name_bytes(&entry.name).ok_or(FormatError::Invalid)?);
        }
        let length = length.next_multiple_of(8);
        let mut bytes = Vec::new();
        bytes
            .try_reserve_exact(length)
            .map_err(|_| FormatError::OutOfMemory)?;
        bytes.resize(length, 0);
        bytes[..4].copy_from_slice(&MAGIC.to_le_bytes());
        bytes[4..8].copy_from_slice(&(self.entries.len() as u32).to_le_bytes());
        let mut name_offset = length;
        for (index, entry) in self.entries.iter().enumerate() {
            let stored = (entry.name.len() + 1) * 2;
            name_offset -= stored;
            for (to, unit) in bytes[name_offset..]
                .as_chunks_mut::<2>()
                .0
                .iter_mut()
                .zip(&entry.name)
            {
                to.copy_from_slice(&unit.to_le_bytes());
            }
            let record = &mut bytes[HEADER_BYTES + index * RECORD_BYTES..][..RECORD_BYTES];
            record[..2].copy_from_slice(&((stored - 2) as u16).to_le_bytes());
            record[2..4].copy_from_slice(&(stored as u16).to_le_bytes());
            record[8..16].copy_from_slice(&(name_offset as u64).to_le_bytes());
            record[16..24].copy_from_slice(&entry.stamp.last_write_time.to_le_bytes());
            record[24..32].copy_from_slice(&entry.stamp.size.to_le_bytes());
        }
        Ok(bytes)
    }

    /// Entries beyond the cache's limit, and repeated names, are left out.
    pub fn decode(bytes: &[u8]) -> Result<Self, FormatError> {
        let header = bytes.get(..HEADER_BYTES).ok_or(FormatError::Invalid)?;
        if u32::from_le_bytes(header[..4].try_into().unwrap()) != MAGIC {
            return Err(FormatError::Invalid);
        }
        let count = u32::from_le_bytes(header[4..].try_into().unwrap()) as usize;
        let records = count
            .checked_mul(RECORD_BYTES)
            .and_then(|length| bytes[HEADER_BYTES..].get(..length))
            .ok_or(FormatError::Invalid)?;
        let mut cache = Self::new();
        for record in records
            .as_chunks::<RECORD_BYTES>()
            .0
            .iter()
            .take(MAX_ENTRIES)
        {
            let entry = decode_record(bytes, record)?;
            if !cache.contains(&entry.name) {
                cache
                    .entries
                    .try_reserve(1)
                    .map_err(|_| FormatError::OutOfMemory)?;
                cache.entries.push(entry);
            }
        }
        Ok(cache)
    }
}

fn decode_record(bytes: &[u8], record: &[u8]) -> Result<Entry, FormatError> {
    let quad = |at: usize| <[u8; 8]>::try_from(&record[at..at + 8]).unwrap();
    let length = usize::from(u16::from_le_bytes([record[0], record[1]]));
    let name = usize::try_from(u64::from_le_bytes(quad(8)))
        .ok()
        .and_then(|offset| bytes.get(offset..)?.get(..length))
        .filter(|name| !name.is_empty() && name.len() % 2 == 0)
        .ok_or(FormatError::Invalid)?;
    let mut units = Vec::new();
    units
        .try_reserve_exact(length / 2)
        .map_err(|_| FormatError::OutOfMemory)?;
    units.extend(
        name.as_chunks()
            .0
            .iter()
            .map(|unit| u16::from_le_bytes(*unit)),
    );
    Ok(Entry {
        name: units,
        stamp: FileStamp {
            last_write_time: i64::from_le_bytes(quad(16)),
            size: i64::from_le_bytes(quad(24)),
        },
    })
}
