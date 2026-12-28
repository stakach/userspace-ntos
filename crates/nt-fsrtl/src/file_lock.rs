//! `FILE_LOCK`: the byte-range locks of one file and the requests that wait for one.
//!
//! The structure is part of a file system's own control block. Its locks are blocks of the
//! driver's pool, linked from one more block that exists from the first lock on.

use crate::byte_range::{self, ByteRange, LockOwner, RangeLock};
use crate::list::ListEntry;
use core::mem::offset_of;

/// `FILE_LOCK_INFO`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FileLockInfo {
    pub start: u64,
    pub length: u64,
    pub exclusive: u8,
    pub key: u32,
    pub file_object: u64,
    pub process: u64,
    pub end: u64,
}

impl FileLockInfo {
    pub const fn new(lock: RangeLock) -> Self {
        Self {
            start: lock.range.start,
            length: lock.range.length,
            exclusive: lock.exclusive as u8,
            key: lock.owner.key,
            file_object: lock.owner.file_object,
            process: lock.owner.process_id,
            end: lock
                .range
                .start
                .wrapping_add(lock.range.length)
                .wrapping_sub(1),
        }
    }

    pub const fn lock(&self) -> RangeLock {
        RangeLock {
            range: ByteRange {
                start: self.start,
                length: self.length,
            },
            owner: LockOwner::new(self.file_object, self.process, self.key),
            exclusive: self.exclusive != 0,
        }
    }
}

#[repr(C)]
pub struct FileLock {
    /// `PCOMPLETE_LOCK_IRP_ROUTINE`, or zero.
    pub complete: u64,
    /// `PUNLOCK_ROUTINE`, or zero.
    pub unlock: u64,
    /// File systems read this to learn whether the file has locks.
    pub fast_io_questionable: u8,
    /// The block with the lists, or zero while there never was a lock.
    pub locks: u64,
    pub last_returned: FileLockInfo,
    pub last_returned_lock: u64,
    pub requests_in_progress: i32,
}

const _: () = {
    assert!(size_of::<FileLockInfo>() == 0x30 && offset_of!(FileLockInfo, key) == 0x14);
    assert!(offset_of!(FileLock, fast_io_questionable) == 0x10);
    assert!(offset_of!(FileLock, locks) == 0x18);
    assert!(offset_of!(FileLock, last_returned_lock) == 0x50);
    assert!(size_of::<FileLock>() == 0x60);
};

/// One lock, granted or waited for.
#[repr(C)]
pub struct Entry {
    links: ListEntry,
    pub info: FileLockInfo,
    /// The request that waits, zero once it was granted.
    pub irp: u64,
    pub context: u64,
}

impl Entry {
    pub const fn new(lock: RangeLock, irp: u64, context: u64) -> Self {
        Self {
            links: ListEntry::UNLINKED,
            info: FileLockInfo::new(lock),
            irp,
            context,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    Granted,
    Waiting,
    /// The entry is in no list.
    Refused,
}

#[repr(C)]
pub struct Locks {
    /// By first byte.
    granted: ListEntry,
    /// Oldest first.
    waiting: ListEntry,
}

/// The first entry of a list that satisfies the predicate.
unsafe fn first(head: *const ListEntry, mut is: impl FnMut(*mut Entry) -> bool) -> *mut Entry {
    ListEntry::find(head, |entry| is(entry.cast()))
        .map_or(core::ptr::null_mut(), |entry| entry.cast())
}

impl Locks {
    pub unsafe fn initialize(this: *mut Self) {
        ListEntry::initialize_head(&raw mut (*this).granted);
        ListEntry::initialize_head(&raw mut (*this).waiting);
    }

    pub unsafe fn has_granted(this: *const Self) -> bool {
        !ListEntry::is_empty(&raw const (*this).granted)
    }

    pub unsafe fn has_waiting(this: *const Self) -> bool {
        !ListEntry::is_empty(&raw const (*this).waiting)
    }

    unsafe fn granted(this: *const Self) -> impl Iterator<Item = RangeLock> {
        let head = &raw const (*this).granted;
        let mut entry = (*head).flink;
        core::iter::from_fn(move || {
            if core::ptr::eq(entry, head) {
                return None;
            }
            let lock = (*entry.cast::<Entry>()).info.lock();
            entry = (*entry).flink;
            Some(lock)
        })
    }

    /// Whether a granted lock, or a request that was made before `limit`, stands in the way.
    /// Without the second a request for a busy range could wait forever.
    unsafe fn is_blocked(this: *const Self, lock: RangeLock, limit: *const Entry) -> bool {
        Self::granted(this).any(|granted| granted.blocks(lock)) || {
            let before = first(&raw const (*this).waiting, |entry| {
                core::ptr::eq(entry, limit) || (*entry).info.lock().blocks(lock)
            });
            !before.is_null() && !core::ptr::eq(before, limit)
        }
    }

    unsafe fn grant(this: *mut Self, entry: *mut Entry) {
        let head = &raw mut (*this).granted;
        let start = (*entry).info.start;
        let next = first(head, |other| (*other).info.start > start);
        // Before the next one, which for the last lock is the head itself.
        let next = if next.is_null() { head } else { next.cast() };
        ListEntry::insert_tail(next, entry.cast());
    }

    /// Add a new lock. An entry without a request cannot wait.
    pub unsafe fn request(this: *mut Self, entry: *mut Entry, may_wait: bool) -> Outcome {
        if !Self::is_blocked(this, (*entry).info.lock(), core::ptr::null()) {
            Self::grant(this, entry);
            return Outcome::Granted;
        }
        if !may_wait || (*entry).irp == 0 {
            return Outcome::Refused;
        }
        ListEntry::insert_tail(&raw mut (*this).waiting, entry.cast());
        Outcome::Waiting
    }

    /// Grant the oldest waiting request that nothing blocks. `claim` takes it from whoever may
    /// cancel it; a request that is being cancelled stays for that routine to remove.
    pub unsafe fn grant_next(
        this: *mut Self,
        mut claim: impl FnMut(*mut Entry) -> bool,
    ) -> Option<*mut Entry> {
        let entry = first(&raw const (*this).waiting, |entry| {
            !Self::is_blocked(this, (*entry).info.lock(), entry) && claim(entry)
        });
        if entry.is_null() {
            return None;
        }
        ListEntry::remove(entry.cast());
        Self::grant(this, entry);
        Some(entry)
    }

    pub unsafe fn take_granted(
        this: *mut Self,
        mut is: impl FnMut(&Entry) -> bool,
    ) -> Option<*mut Entry> {
        Self::take(&raw const (*this).granted, |entry| is(&*entry))
    }

    /// Take a waiting request; `is` also claims it, as in [`Self::grant_next`].
    pub unsafe fn take_waiting(
        this: *mut Self,
        mut is: impl FnMut(&Entry) -> bool,
    ) -> Option<*mut Entry> {
        Self::take(&raw const (*this).waiting, |entry| is(&*entry))
    }

    unsafe fn take(
        head: *const ListEntry,
        is: impl FnMut(*mut Entry) -> bool,
    ) -> Option<*mut Entry> {
        let entry = first(head, is);
        if entry.is_null() {
            return None;
        }
        ListEntry::remove(entry.cast());
        Some(entry)
    }

    pub unsafe fn may_read(this: *const Self, owner: LockOwner, range: ByteRange) -> bool {
        byte_range::may_read(Self::granted(this), owner, range)
    }

    pub unsafe fn may_write(this: *const Self, owner: LockOwner, range: ByteRange) -> bool {
        byte_range::may_write(Self::granted(this), owner, range)
    }

    /// The lock after the one that was returned last, or the first one. A last lock that is gone
    /// by now is skipped by its place in the order.
    pub unsafe fn next(this: *const Self, last: Option<(u64, u64)>) -> Option<*mut Entry> {
        let head = &raw const (*this).granted;
        let entry = match last {
            None => first(head, |_| true),
            Some((last, start)) => {
                let found = first(head, |entry| entry as u64 == last);
                if found.is_null() {
                    first(head, |entry| (*entry).info.start > start)
                } else {
                    let next = (*found).links.flink;
                    if core::ptr::eq(next, head) {
                        return None;
                    }
                    next.cast()
                }
            }
        };
        (!entry.is_null()).then_some(entry)
    }
}

#[cfg(test)]
#[path = "file_lock_tests.rs"]
mod tests;
