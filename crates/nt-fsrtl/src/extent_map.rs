//! Map control blocks (`LARGE_MCB`): where on the volume each part of a file lies.
//!
//! A map is a sorted array of runs that covers a file from its start without a break. A part
//! that is not on the volume is a run too, a hole. The last run is never a hole, and two runs
//! that one run could describe are always one.

use core::mem::size_of;
use core::ptr;

/// The volume address that stands for a hole.
pub const HOLE: i64 = -1;

/// One run: the file address behind it, and the volume address of its start. It starts where
/// the run before it ends.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Pair {
    next: i64,
    volume: i64,
}

pub const PAIR_SIZE: usize = size_of::<Pair>();

/// `BASE_MCB` of the WDK. The memory of `mapping` belongs to the map.
#[repr(C)]
pub struct ExtentMap {
    maximum_pairs: u32,
    pairs: u32,
    pub pool_type: u16,
    pub flags: u16,
    mapping: *mut Pair,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Run {
    pub index: u32,
    pub start: i64,
    pub length: i64,
    /// Or [`HOLE`].
    pub volume: i64,
}

impl Run {
    fn end(&self) -> i64 {
        self.start + self.length
    }

    /// The volume address of `at`, a file address in this run.
    pub fn volume_at(&self, at: i64) -> i64 {
        if self.volume == HOLE {
            HOLE
        } else {
            self.volume + (at - self.start)
        }
    }
}

/// The map has no room for the change and must be given more with [`ExtentMap::grow`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NeedsRoom {
    pub pairs: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Added {
    Yes,
    /// Part of the range lies elsewhere already, or it is not a range.
    Conflict,
}

/// What replaces a stretch of runs: the run before the change, what is left of the first and the
/// last changed run, the change with a hole in front of it, and the run behind.
struct Pieces {
    pairs: [Pair; 6],
    count: usize,
    start: i64,
}

impl Pieces {
    fn push(&mut self, next: i64, volume: i64) {
        let from = self
            .count
            .checked_sub(1)
            .map_or(self.start, |last| self.pairs[last].next);
        if next <= from {
            return;
        }
        if let Some(last) = self.count.checked_sub(1) {
            let start = last
                .checked_sub(1)
                .map_or(self.start, |before| self.pairs[before].next);
            let last = &mut self.pairs[last];
            let continued = if last.volume == HOLE {
                volume == HOLE
            } else {
                volume != HOLE && last.volume + (last.next - start) == volume
            };
            if continued {
                last.next = next;
                return;
            }
        }
        self.pairs[self.count] = Pair { next, volume };
        self.count += 1;
    }
}

impl ExtentMap {
    pub fn empty(pool_type: u16) -> Self {
        Self {
            maximum_pairs: 0,
            pairs: 0,
            pool_type,
            flags: 0,
            mapping: ptr::null_mut(),
        }
    }

    pub fn runs(&self) -> u32 {
        self.pairs
    }

    fn pair(&self, index: u32) -> Pair {
        assert!(index < self.pairs);
        // SAFETY: `mapping` holds `pairs` of them.
        unsafe { *self.mapping.add(index as usize) }
    }

    pub fn run(&self, index: u32) -> Option<Run> {
        if index >= self.pairs {
            return None;
        }
        let Pair { next, volume } = self.pair(index);
        let start = if index == 0 {
            0
        } else {
            self.pair(index - 1).next
        };
        Some(Run {
            index,
            start,
            length: next - start,
            volume,
        })
    }

    pub fn last(&self) -> Option<Run> {
        self.run(self.pairs.checked_sub(1)?)
    }

    fn end(&self) -> i64 {
        self.last().map_or(0, |run| run.end())
    }

    /// The run that holds the file address `at`; none behind the last run.
    pub fn find(&self, at: i64) -> Option<Run> {
        if at < 0 || at >= self.end() {
            return None;
        }
        let (mut low, mut high) = (0, self.pairs - 1);
        while low < high {
            let middle = low + (high - low) / 2;
            if self.pair(middle).next <= at {
                low = middle + 1
            } else {
                high = middle
            }
        }
        self.run(low)
    }

    /// Use `block` of `pairs` places from now on, unless the map has as many already. Answers
    /// with the block to free, or null.
    ///
    /// # Safety
    /// `block` is writable, aligned, has [`PAIR_SIZE`] bytes for each of `pairs`, and is not used
    /// by anybody else.
    pub unsafe fn grow(&mut self, block: *mut u8, pairs: u32) -> *mut u8 {
        if pairs <= self.maximum_pairs {
            return block;
        }
        let block = block.cast::<Pair>();
        if self.pairs != 0 {
            ptr::copy_nonoverlapping(self.mapping, block, self.pairs as usize);
        }
        self.maximum_pairs = pairs;
        ptr::replace(&mut self.mapping, block).cast()
    }

    /// Forget every run. Answers with the block to free, or null.
    pub fn take_block(&mut self) -> *mut u8 {
        let block = self.mapping;
        *self = Self {
            flags: self.flags,
            ..Self::empty(self.pool_type)
        };
        block.cast()
    }

    /// The `length` addresses from `at` lie at `volume` on the volume. Nothing changes when any of
    /// them lies elsewhere already.
    pub fn add(&mut self, at: i64, volume: i64, length: i64) -> Result<Added, NeedsRoom> {
        if at < 0 || volume < 0 || length <= 0 || volume.checked_add(length).is_none() {
            return Ok(Added::Conflict);
        }
        let Some(end) = at.checked_add(length) else {
            return Ok(Added::Conflict);
        };
        let mut run = self.find(at);
        while let Some(seen) = run.filter(|run| run.start < end) {
            let shared = seen.start.max(at);
            if seen.volume != HOLE && seen.volume_at(shared) != volume + (shared - at) {
                return Ok(Added::Conflict);
            }
            run = self.run(seen.index + 1);
        }
        self.set(at, end, volume).map(|()| Added::Yes)
    }

    /// Make the `length` addresses from `at` a hole; at the end of the map they are cut off.
    pub fn remove(&mut self, at: i64, length: i64) -> Result<(), NeedsRoom> {
        if at < 0 || length <= 0 || at >= self.end() {
            return Ok(());
        }
        self.set(at, at.saturating_add(length).min(self.end()), HOLE)
    }

    /// Cut off everything from `at` on. This never needs room.
    pub fn truncate(&mut self, at: i64) {
        let done = self.remove(at.max(0), i64::MAX);
        debug_assert_eq!(done, Ok(()));
    }

    /// Replace what the map says of `at..end`. It is not empty, and a hole ends in the map.
    fn set(&mut self, at: i64, end: i64, volume: i64) -> Result<(), NeedsRoom> {
        let first = self.find(at);
        let last = self.find(end - 1);
        // The neighbours may continue the change, so they are written again with it.
        let from = first.map_or(self.pairs, |run| run.index).saturating_sub(1);
        let behind = last.map_or(self.pairs, |run| run.index + 1);
        let to = (behind + 1).min(self.pairs);
        let mut pieces = Pieces {
            pairs: [Pair {
                next: 0,
                volume: HOLE,
            }; 6],
            count: 0,
            start: self.run(from).map_or(0, |run| run.start),
        };
        if let Some(before) = self.run(from).filter(|run| run.end() <= at) {
            pieces.push(before.end(), before.volume);
        }
        match first {
            Some(first) => pieces.push(at, first.volume),
            None => pieces.push(at, HOLE),
        }
        pieces.push(end, volume);
        if let Some(last) = last {
            pieces.push(last.end(), last.volume_at(end));
        }
        if let Some(next) = self.run(behind) {
            pieces.push(next.end(), next.volume);
        }
        if to == self.pairs {
            while pieces.count > 0 && pieces.pairs[pieces.count - 1].volume == HOLE {
                pieces.count -= 1;
            }
        }
        let count = self.pairs - (to - from) + pieces.count as u32;
        if count > self.maximum_pairs {
            return Err(NeedsRoom { pairs: count });
        }
        // SAFETY: `mapping` has `maximum_pairs` places, at least `count` and `pairs`.
        unsafe {
            let place = self.mapping.add(from as usize);
            ptr::copy(
                self.mapping.add(to as usize),
                place.add(pieces.count),
                (self.pairs - to) as usize,
            );
            ptr::copy_nonoverlapping(pieces.pairs.as_ptr(), place, pieces.count);
        }
        self.pairs = count;
        Ok(())
    }
}
