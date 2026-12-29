//! The application compatibility (shim) cache behind `NtApphelpCacheControl`.
//!
//! The cache remembers which images were already checked for compatibility fixes. An entry names an
//! image and may carry the write time and size of its file; a lookup with a file that no longer
//! matches drops the entry.
#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

mod persistent;

use alloc::vec::Vec;

pub use persistent::FormatError;

/// The most images the cache remembers; the one unused for longest goes first.
pub const MAX_ENTRIES: usize = 512;

/// What a file looked like when its image was checked. Zero in both when nobody named a file.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FileStamp {
    pub last_write_time: i64,
    pub size: i64,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Entry {
    name: Vec<u16>,
    stamp: FileStamp,
}

impl Entry {
    pub fn name(&self) -> &[u16] {
        &self.name
    }

    pub const fn stamp(&self) -> FileStamp {
        self.stamp
    }
}

/// Memory for an entry could not be had; the cache is unchanged.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OutOfMemory;

/// Entries from the most to the least recently used.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct ShimCache {
    entries: Vec<Entry>,
}

impl ShimCache {
    pub const fn new() -> Self {
        Self {
            entries: Vec::new(),
        }
    }

    pub fn entries(&self) -> &[Entry] {
        &self.entries
    }

    fn position(&self, name: &[u16]) -> Option<usize> {
        self.entries
            .iter()
            .position(|entry| same_name(&entry.name, name))
    }

    pub fn contains(&self, name: &[u16]) -> bool {
        self.position(name).is_some()
    }

    /// Whether `name` is known with exactly this file. A match becomes the most recently used
    /// entry; a file that differs or cannot be read (`None`) drops the entry.
    pub fn validate(&mut self, name: &[u16], stamp: Option<FileStamp>) -> bool {
        let Some(index) = self.position(name) else {
            return false;
        };
        let valid = stamp == Some(self.entries[index].stamp);
        if valid {
            self.entries[..=index].rotate_right(1);
        } else {
            self.entries.remove(index);
        }
        valid
    }

    /// Remember `name` as the most recently used entry.
    pub fn update(&mut self, name: &[u16], stamp: FileStamp) -> Result<(), OutOfMemory> {
        if let Some(index) = self.position(name) {
            self.entries[index].stamp = stamp;
            self.entries[..=index].rotate_right(1);
            return Ok(());
        }
        let entry = Entry {
            name: copy_name(name)?,
            stamp,
        };
        self.entries.try_reserve(1).map_err(|_| OutOfMemory)?;
        self.entries.truncate(MAX_ENTRIES - 1);
        self.entries.insert(0, entry);
        Ok(())
    }

    /// Returns whether the entry existed.
    pub fn remove(&mut self, name: &[u16]) -> bool {
        self.position(name)
            .map(|index| self.entries.remove(index))
            .is_some()
    }

    pub fn clear(&mut self) {
        self.entries.clear();
    }
}

fn copy_name(name: &[u16]) -> Result<Vec<u16>, OutOfMemory> {
    let mut copy = Vec::new();
    copy.try_reserve_exact(name.len())
        .map_err(|_| OutOfMemory)?;
    copy.extend_from_slice(name);
    Ok(copy)
}

fn same_name(left: &[u16], right: &[u16]) -> bool {
    left.len() == right.len()
        && left
            .iter()
            .zip(right)
            .all(|(a, b)| nt_nls::simple_upcase(*a) == nt_nls::simple_upcase(*b))
}

#[cfg(test)]
mod tests;
