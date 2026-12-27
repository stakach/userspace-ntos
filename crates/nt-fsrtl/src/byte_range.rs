//! When byte-range locks conflict with each other and with reads and writes.

/// Who holds a lock. One process may hold several under different keys or open files.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LockOwner {
    pub file_object: u64,
    pub process_id: u64,
    pub key: u32,
}

impl LockOwner {
    pub const fn new(file_object: u64, process_id: u64, key: u32) -> Self {
        Self {
            file_object,
            process_id,
            key,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ByteRange {
    pub start: u64,
    pub length: u64,
}

impl ByteRange {
    /// The last byte must have an offset.
    pub const fn is_valid(self) -> bool {
        self.length == 0 || self.start.checked_add(self.length - 1).is_some()
    }

    const fn end(self) -> u128 {
        self.start as u128 + self.length as u128
    }

    /// A range of no bytes meets only a range that has bytes on both sides of it.
    pub const fn overlaps(self, other: Self) -> bool {
        (self.start as u128) < other.end() && (other.start as u128) < self.end()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RangeLock {
    pub range: ByteRange,
    pub owner: LockOwner,
    pub exclusive: bool,
}

impl RangeLock {
    /// Whether `candidate` cannot be granted while this lock exists. An exclusive lock tolerates
    /// no other, not even one of its own holder.
    pub fn blocks(self, candidate: Self) -> bool {
        self.range.overlaps(candidate.range)
            && (candidate.exclusive || self.exclusive && self.owner != candidate.owner)
    }
}

/// Nobody else may read what a holder locked exclusively.
pub fn may_read(
    mut locks: impl Iterator<Item = RangeLock>,
    owner: LockOwner,
    range: ByteRange,
) -> bool {
    range.length == 0
        || locks.all(|lock| !lock.exclusive || lock.owner == owner || !lock.range.overlaps(range))
}

/// A shared lock forbids writing to everybody, also to its holder, unless the same holder has the
/// whole range under one exclusive lock as well.
pub fn may_write(
    locks: impl Iterator<Item = RangeLock>,
    owner: LockOwner,
    range: ByteRange,
) -> bool {
    if range.length == 0 {
        return true;
    }
    let mut allowed = true;
    for lock in locks {
        let own_exclusive = lock.exclusive && lock.owner == owner;
        if own_exclusive && lock.range.start <= range.start && lock.range.end() >= range.end() {
            return true;
        }
        allowed &= own_exclusive || !lock.range.overlaps(range);
    }
    allowed
}

#[cfg(test)]
mod tests {
    use super::*;

    const HOLDER: LockOwner = LockOwner {
        file_object: 10,
        process_id: 1,
        key: 5,
    };

    fn lock(start: u64, length: u64, exclusive: bool) -> RangeLock {
        RangeLock {
            range: ByteRange { start, length },
            owner: HOLDER,
            exclusive,
        }
    }

    fn at(start: u64, length: u64) -> ByteRange {
        ByteRange { start, length }
    }

    #[test]
    fn a_range_of_no_bytes_meets_only_what_spans_it() {
        let empty = at(100, 0);
        assert!(empty.overlaps(at(98, 4)) && at(98, 4).overlaps(empty));
        for other in [at(90, 10), at(100, 10), at(100, 0), at(0, 0)] {
            assert!(
                !empty.overlaps(other) && !other.overlaps(empty),
                "{other:?}"
            );
        }
        assert!(!at(0, 0).overlaps(at(0, 5)));
    }

    #[test]
    fn the_last_byte_of_the_address_range_can_be_locked() {
        assert!(at(u64::MAX, 1).is_valid() && !at(u64::MAX, 2).is_valid());
        assert!(at(u64::MAX, 1).overlaps(at(u64::MAX - 1, 2)));
        assert!(!at(u64::MAX, 1).overlaps(at(u64::MAX - 1, 1)));
    }

    #[test]
    fn a_holder_may_write_beyond_its_own_exclusive_lock() {
        let held = [lock(10, 10, true)];
        for range in [at(12, 2), at(15, 20), at(0, 40)] {
            assert!(may_write(held.into_iter(), HOLDER, range), "{range:?}");
            let other = LockOwner { key: 6, ..HOLDER };
            assert!(!may_write(held.into_iter(), other, range), "{range:?}");
        }
    }

    #[test]
    fn a_shared_lock_stops_writes_that_no_exclusive_lock_covers() {
        let held = [lock(10, 10, false), lock(10, 5, true)];
        assert!(may_write(held.into_iter(), HOLDER, at(10, 5)));
        assert!(!may_write(held.into_iter(), HOLDER, at(10, 6)));
        assert!(may_read(held.into_iter(), HOLDER, at(10, 10)));
    }
}
