//! `TUNNEL`: what a file system remembers for a moment about names that left a directory.
//!
//! A program that saves a file by deleting or renaming the old one and creating a new one gets
//! the old file's other name and data back this way. The cache is small, so it is one list.

use crate::list::ListEntry;
use core::mem::{offset_of, size_of};

/// How long a name is remembered, in units of 100 ns.
pub const MAX_AGE: i64 = 15 * 10_000_000;
pub const MAX_ENTRIES: u16 = 256;

#[repr(C)]
pub struct Tunnel {
    /// `FAST_MUTEX`. The caller holds it for every call.
    pub mutex: [u64; 7],
    /// `PRTL_SPLAY_LINKS`, unused here.
    cache: u64,
    /// Oldest first.
    entries: ListEntry,
    count: u16,
}

const _: () = {
    assert!(offset_of!(Tunnel, entries) == 0x40);
    assert!(offset_of!(Tunnel, count) == 0x50);
    assert!(size_of::<Tunnel>() == 0x58);
};

/// One name. The short name, the long name and the data follow in the same block.
#[repr(C)]
pub struct Entry {
    links: ListEntry,
    time: i64,
    directory: u64,
    data_length: u32,
    /// In characters.
    short: u16,
    long: u16,
    keyed_by_short: bool,
}

pub struct Remembered<'a> {
    pub directory: u64,
    pub short: &'a [u16],
    pub long: &'a [u16],
    /// The name a new file must have to get this entry: the short one, otherwise the long one.
    pub keyed_by_short: bool,
    pub data: &'a [u8],
}

impl Remembered<'_> {
    /// The size of the block that [`Entry::initialize`] fills.
    pub fn block_size(&self) -> usize {
        size_of::<Entry>() + (self.short.len() + self.long.len()) * 2 + self.data.len()
    }
}

impl Entry {
    pub unsafe fn initialize(this: *mut Self, from: &Remembered<'_>, now: i64) {
        this.write(Self {
            links: ListEntry::UNLINKED,
            time: now,
            directory: from.directory,
            data_length: from.data.len() as u32,
            short: from.short.len() as u16,
            long: from.long.len() as u16,
            keyed_by_short: from.keyed_by_short,
        });
        let short = this.add(1).cast::<u16>();
        short.copy_from_nonoverlapping(from.short.as_ptr(), from.short.len());
        let long = short.add(from.short.len());
        long.copy_from_nonoverlapping(from.long.as_ptr(), from.long.len());
        let data = long.add(from.long.len()).cast::<u8>();
        data.copy_from_nonoverlapping(from.data.as_ptr(), from.data.len());
    }

    pub unsafe fn remembered<'a>(this: *const Self) -> Remembered<'a> {
        let short = this.add(1).cast::<u16>();
        let long = short.add(usize::from((*this).short));
        let data = long.add(usize::from((*this).long)).cast::<u8>();
        Remembered {
            directory: (*this).directory,
            short: core::slice::from_raw_parts(short, usize::from((*this).short)),
            long: core::slice::from_raw_parts(long, usize::from((*this).long)),
            keyed_by_short: (*this).keyed_by_short,
            data: core::slice::from_raw_parts(data, (*this).data_length as usize),
        }
    }

    unsafe fn key<'a>(this: *const Self) -> &'a [u16] {
        let entry = Self::remembered(this);
        if entry.keyed_by_short {
            entry.short
        } else {
            entry.long
        }
    }
}

impl Tunnel {
    /// Everything but the mutex.
    pub unsafe fn initialize(this: *mut Self) {
        (&raw mut (*this).cache).write(0);
        (&raw mut (*this).count).write(0);
        ListEntry::initialize_head(&raw mut (*this).entries);
    }

    /// Find by directory and key name. `equal` compares two characters without their case.
    pub unsafe fn find(
        this: *const Self,
        directory: u64,
        name: &[u16],
        equal: impl Fn(u16, u16) -> bool,
    ) -> Option<*mut Entry> {
        Self::first(this, |entry| {
            let key = Entry::key(entry);
            (*entry).directory == directory
                && key.len() == name.len()
                && key
                    .iter()
                    .zip(name)
                    .all(|(left, right)| equal(*left, *right))
        })
    }

    unsafe fn first(
        this: *const Self,
        mut is: impl FnMut(*mut Entry) -> bool,
    ) -> Option<*mut Entry> {
        ListEntry::find(&raw const (*this).entries, |entry| is(entry.cast()))
            .map(|entry| entry.cast())
    }

    unsafe fn unlink(this: *mut Self, entry: *mut Entry) {
        ListEntry::remove(entry.cast());
        (*this).count -= 1;
    }

    /// Add an entry. The one with the same key that it replaces is the caller's to free.
    pub unsafe fn add(
        this: *mut Self,
        entry: *mut Entry,
        equal: impl Fn(u16, u16) -> bool,
    ) -> Option<*mut Entry> {
        let replaced = Self::find(this, (*entry).directory, Entry::key(entry), equal);
        if let Some(replaced) = replaced {
            Self::unlink(this, replaced);
        }
        ListEntry::insert_tail(&raw mut (*this).entries, entry.cast());
        (*this).count += 1;
        replaced
    }

    /// Take one entry that is too old, or one too many. A clock that went back makes an entry
    /// look as if it came from the future, and that one goes too.
    pub unsafe fn take_expired(this: *mut Self, now: i64) -> Option<*mut Entry> {
        let full = (*this).count > MAX_ENTRIES;
        let entry = Self::first(this, |entry| {
            full || !(0..=MAX_AGE).contains(&now.wrapping_sub((*entry).time))
        })?;
        Self::unlink(this, entry);
        Some(entry)
    }

    /// Take one entry of a directory, or of any.
    pub unsafe fn take(this: *mut Self, directory: Option<u64>) -> Option<*mut Entry> {
        let entry = Self::first(this, |entry| {
            directory.is_none_or(|directory| (*entry).directory == directory)
        })?;
        Self::unlink(this, entry);
        Some(entry)
    }
}

#[cfg(test)]
#[path = "tunnel_tests.rs"]
mod tests;
