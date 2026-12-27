//! `NOTIFY_CHANGE`: who watches a directory of a file system, and what they have not seen yet.
//!
//! A file system keeps its watches in a list of its own (`PLIST_ENTRY NotifyList`). Each has
//! the requests that wait for a change, and the changes that no request has taken yet.

use crate::list::ListEntry;
use crate::STATUS_SUCCESS;

/// Where a request is linked: `Irp->Tail.Overlay.ListEntry`.
pub type RequestLink = ListEntry;

pub const STATUS_NOTIFY_ENUM_DIR: i32 = 0x0000_010C;
pub const FILE_ACTION_RENAMED_OLD_NAME: u32 = 4;

const SEPARATOR: u8 = b'\\';
const RECORD_NAME: usize = 12;

/// A chain of `FILE_NOTIFY_INFORMATION` records in a buffer that the caller owns.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ChangeRecords {
    length: usize,
    last: usize,
}

impl ChangeRecords {
    pub const fn length(&self) -> usize {
        self.length
    }

    /// Where a next record with a name of `units` characters would end.
    pub fn end_with(&self, units: usize) -> Option<usize> {
        self.length
            .checked_next_multiple_of(4)?
            .checked_add(RECORD_NAME)?
            .checked_add(units.checked_mul(2)?)
    }

    /// Add a record. False, without any effect, when it does not fit.
    pub fn append(
        &mut self,
        buffer: &mut [u8],
        action: u32,
        name: impl Iterator<Item = u16> + Clone,
    ) -> bool {
        let units = name.clone().count();
        let Some(end) = self.end_with(units).filter(|end| *end <= buffer.len()) else {
            return false;
        };
        let start = end - RECORD_NAME - units * 2;
        if start != 0 {
            let link = ((start - self.last) as u32).to_le_bytes();
            buffer[self.last..self.last + 4].copy_from_slice(&link);
        }
        buffer[self.length..start + 4].fill(0);
        buffer[start + 4..start + 8].copy_from_slice(&action.to_le_bytes());
        buffer[start + 8..start + 12].copy_from_slice(&(units as u32 * 2).to_le_bytes());
        for (to, unit) in buffer[start + RECORD_NAME..end]
            .as_chunks_mut()
            .0
            .iter_mut()
            .zip(name)
        {
            *to = unit.to_le_bytes();
        }
        self.last = start;
        self.length = end;
        true
    }
}

/// File systems pass Unicode names, or names in the OEM code page, through the same `PSTRING`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Width {
    Oem = 1,
    Unicode = 2,
}

impl Width {
    /// A Unicode path starts with a backslash, so its second byte is zero.
    fn of(directory: &[u8]) -> Self {
        match directory {
            [_, 0, ..] => Self::Unicode,
            _ => Self::Oem,
        }
    }

    fn units(self, bytes: &[u8]) -> impl Iterator<Item = u16> + Clone + '_ {
        bytes
            .chunks_exact(self as usize)
            .map(|unit| u16::from_le_bytes([unit[0], unit.get(1).copied().unwrap_or(0)]))
    }

    fn separators(self, bytes: &[u8]) -> impl Iterator<Item = usize> + '_ {
        self.units(bytes)
            .enumerate()
            .filter(|(_, unit)| *unit == u16::from(SEPARATOR))
            .map(move |(at, _)| at * self as usize)
    }

    /// The code page is not known here, so an OEM name can only be translated when it is ASCII.
    fn translates(self, bytes: &[u8]) -> bool {
        self == Self::Unicode || bytes.is_ascii()
    }
}

/// What happened to one name. All strings have the width of the watched directory's name.
#[derive(Clone, Copy, Debug)]
pub struct Change<'a> {
    pub full_name: &'a [u8],
    /// Where the last part of the name starts, in bytes.
    pub target: usize,
    pub stream: Option<&'a [u8]>,
    /// The parent directory in the spelling that watched names have, when it is another one.
    pub normalized_parent: Option<&'a [u8]>,
}

/// A name below a watched directory.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Below<'a> {
    /// The changed name is in the watched directory itself.
    pub direct: bool,
    /// The directories in between, or `None` when the two spellings do not agree on them.
    directories: Option<&'a [u8]>,
}

impl<'a> Change<'a> {
    /// `None` when the change is not one of `watched`.
    pub fn below(&self, watched: &[u8], tree: bool) -> Option<Below<'a>> {
        let width = Width::of(watched);
        let unit = width as usize;
        if watched.is_empty() || self.target < unit || self.target > self.full_name.len() {
            return None;
        }
        let parent_end = if self.target == unit {
            unit
        } else {
            self.target - unit
        };
        let directory = &self.full_name[..parent_end];
        let parent = self.normalized_parent.unwrap_or(directory);
        let rest = parent.strip_prefix(watched)?;
        if rest.is_empty() {
            return Some(Below {
                direct: true,
                directories: Some(&[]),
            });
        }
        let root = watched.len() == unit;
        if !tree || !(root || width.separators(rest).next() == Some(0)) {
            return None;
        }
        let depth = if root {
            0
        } else {
            width.separators(watched).count()
        };
        Some(Below {
            direct: false,
            directories: width
                .separators(directory)
                .nth(depth)
                .map(|separator| &directory[separator + unit..]),
        })
    }
}

/// How a request that got its answer ends.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Answer {
    pub status: i32,
    /// The records, in a block that is the caller's from now on. Null without any.
    pub block: *mut u8,
    pub length: usize,
}

impl Answer {
    pub const fn without_records(status: i32) -> Self {
        Self {
            status,
            block: core::ptr::null_mut(),
            length: 0,
        }
    }
}

/// What the first request of an open directory asks for. It counts for all later ones.
#[derive(Clone, Copy)]
pub struct Registration {
    /// The lock of the list that the watch is in, for a request that is cancelled.
    pub sync: u64,
    /// What the file system identifies the open directory by.
    pub fs_context: u64,
    /// `FileObject->FsContext`: what it identifies the directory itself by.
    pub stream: u64,
    /// The file system's own string, or null when it watches something that has no name.
    pub directory: *const DirectoryName,
    pub tree: bool,
    pub filter: u32,
    /// The most bytes of records to keep. Zero when the changes themselves are not wanted.
    pub capacity: u32,
    /// `PCHECK_FOR_TRAVERSE_ACCESS`, or zero.
    pub traverse: u64,
    /// `PFILTER_REPORT_CHANGE`, or zero.
    pub report: u64,
    /// The caller's subject context. For a watch without a name it is only a value to match.
    pub subject: u64,
}

/// `STRING`.
#[repr(C)]
pub struct DirectoryName {
    pub length: u16,
    pub maximum: u16,
    pub buffer: *const u8,
}

impl DirectoryName {
    pub unsafe fn bytes<'a>(this: *const Self) -> &'a [u8] {
        if (*this).length == 0 {
            &[]
        } else {
            core::slice::from_raw_parts((*this).buffer, usize::from((*this).length))
        }
    }
}

#[repr(C)]
pub struct Watch {
    links: ListEntry,
    pub registration: Registration,
    /// Oldest first.
    requests: ListEntry,
    /// `capacity` bytes, or null while there is nothing to keep.
    block: *mut u8,
    records: ChangeRecords,
    /// A change was not kept, so the caller has to list the directory again.
    overflowed: bool,
    /// The old name of a rename came, and its new name has not yet.
    incomplete: bool,
    /// The directory is no longer open. Only requests that are being cancelled are left.
    closed: bool,
}

impl Watch {
    pub unsafe fn initialize(this: *mut Self, registration: Registration) {
        this.write(Self {
            links: ListEntry::UNLINKED,
            registration,
            requests: ListEntry::UNLINKED,
            block: core::ptr::null_mut(),
            records: ChangeRecords::default(),
            overflowed: false,
            incomplete: false,
            closed: false,
        });
        ListEntry::initialize_head(&raw mut (*this).requests);
    }

    pub unsafe fn insert(list: *mut ListEntry, this: *mut Self) {
        ListEntry::insert_tail(list, this.cast());
    }

    /// The first watch of a list that satisfies the predicate.
    pub unsafe fn find(
        list: *const ListEntry,
        mut is: impl FnMut(*mut Self) -> bool,
    ) -> Option<*mut Self> {
        ListEntry::find(list, |entry| is(entry.cast())).map(|entry| entry.cast())
    }

    /// The directory is no longer open: nothing finds the watch from now on.
    pub unsafe fn close(this: *mut Self) {
        ListEntry::remove(this.cast());
        (*this).closed = true;
    }

    /// Nobody uses a closed watch without requests, so its block is the caller's to free.
    pub unsafe fn is_unused(this: *const Self) -> bool {
        (*this).closed && ListEntry::is_empty(&raw const (*this).requests)
    }

    /// Take the block of a watch that is about to be freed.
    pub unsafe fn take_block(this: *mut Self) -> *mut u8 {
        core::mem::replace(&mut (*this).block, core::ptr::null_mut())
    }

    pub unsafe fn queue(this: *mut Self, request: *mut RequestLink) {
        ListEntry::insert_tail(&raw mut (*this).requests, request);
    }

    pub unsafe fn unlink(request: *mut RequestLink) {
        ListEntry::remove(request);
    }

    /// Take the oldest request that `claim` gets from its cancel routine.
    pub unsafe fn take_request(
        this: *mut Self,
        claim: impl FnMut(*mut RequestLink) -> bool,
    ) -> Option<*mut RequestLink> {
        let request = ListEntry::find(&raw const (*this).requests, claim)?;
        ListEntry::remove(request);
        Some(request)
    }

    /// Whether a request can end now.
    pub unsafe fn has_answer(this: *const Self) -> bool {
        !(*this).incomplete && ((*this).overflowed || (*this).records.length() != 0)
    }

    /// Take what was kept, for a request with room for `room` bytes. A block that it does not
    /// use comes back as the second value.
    pub unsafe fn answer(this: *mut Self, room: u32) -> (Answer, *mut u8) {
        let block = Self::take_block(this);
        let length = core::mem::take(&mut (*this).records).length();
        let lost = core::mem::take(&mut (*this).overflowed);
        if lost || length == 0 || length > room as usize {
            return (Answer::without_records(STATUS_NOTIFY_ENUM_DIR), block);
        }
        let answer = Answer {
            status: STATUS_SUCCESS,
            block,
            length,
        };
        (answer, core::ptr::null_mut())
    }

    /// The change of a watch without a name. Its record is the stream name alone.
    pub unsafe fn record_unnamed(
        this: *mut Self,
        action: u32,
        name: &[u8],
        allocate: impl FnOnce(u32) -> *mut u8,
    ) {
        Self::record_units(this, action, Some(Width::Unicode.units(name)), allocate);
    }

    /// Keep a change that [`Change::below`] placed in the watched directory.
    pub unsafe fn record(
        this: *mut Self,
        action: u32,
        change: &Change<'_>,
        below: Below<'_>,
        allocate: impl FnOnce(u32) -> *mut u8,
    ) {
        let width = Width::of(DirectoryName::bytes((*this).registration.directory));
        let target = &change.full_name[change.target..];
        let stream = change.stream;
        let units = below
            .directories
            .filter(|directories| {
                width.translates(directories)
                    && width.translates(target)
                    && stream.is_none_or(|stream| width.translates(stream))
            })
            .map(|directories| {
                let one = |present: bool, unit: u8| present.then_some(u16::from(unit)).into_iter();
                width
                    .units(directories)
                    .chain(one(!directories.is_empty(), SEPARATOR))
                    .chain(width.units(target))
                    .chain(one(stream.is_some(), b':'))
                    .chain(width.units(stream.unwrap_or_default()))
            });
        Self::record_units(this, action, units, allocate);
    }

    unsafe fn record_units(
        this: *mut Self,
        action: u32,
        name: Option<impl Iterator<Item = u16> + Clone>,
        allocate: impl FnOnce(u32) -> *mut u8,
    ) {
        (*this).incomplete = action == FILE_ACTION_RENAMED_OLD_NAME;
        if (*this).overflowed {
            return;
        }
        let capacity = (*this).registration.capacity;
        let kept = name.is_some_and(|name| {
            let fits = |end| end <= capacity as usize;
            if !(*this)
                .records
                .end_with(name.clone().count())
                .is_some_and(fits)
            {
                return false;
            }
            if (*this).block.is_null() {
                (*this).block = allocate(capacity);
            }
            if (*this).block.is_null() {
                return false;
            }
            let buffer = core::slice::from_raw_parts_mut((*this).block, capacity as usize);
            (*this).records.append(buffer, action, name)
        });
        if !kept {
            (*this).records = ChangeRecords::default();
            (*this).overflowed = true;
        }
    }
}

#[cfg(test)]
#[path = "notify_tests.rs"]
mod tests;
