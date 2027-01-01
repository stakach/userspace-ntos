//! Record slots in an order the caller defines, kept in chunks.
//!
//! win32k holds thousands of live allocations, and each temporary surface allocates and frees.
//! One sorted array moves half of its slots for each of these; a chunk moves at most its own.

use alloc::vec::Vec;

const CHUNK_CAPACITY: usize = 128;
const SPLIT: usize = CHUNK_CAPACITY / 2;

/// Each chunk has the capacity for `CHUNK_CAPACITY` slots. Only a sole chunk can be empty.
pub(super) struct LiveIndex {
    chunks: Vec<Vec<usize>>,
    /// Every slot moved to make or to close a gap, for complexity tests.
    #[cfg(test)]
    pub(super) moves: usize,
}

/// A gap between two slots, valid until the index changes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct Position {
    chunk: usize,
    at: usize,
}

impl LiveIndex {
    pub(super) const fn new() -> Self {
        Self {
            chunks: Vec::new(),
            #[cfg(test)]
            moves: 0,
        }
    }

    pub(super) fn iter(&self) -> impl Iterator<Item = usize> + '_ {
        self.chunks.iter().flatten().copied()
    }

    /// The gap after the last slot that is `below`. No slot after one that is not may be.
    pub(super) fn position(&self, mut below: impl FnMut(usize) -> bool) -> Position {
        let after = self.chunks.partition_point(|chunk| chunk.first().is_some_and(|&slot| below(slot)));
        let chunk = after.saturating_sub(1);
        let at = self.chunks.get(chunk).map_or(0, |slots| slots.partition_point(|&slot| below(slot)));
        Position { chunk, at }
    }

    /// The slot before the gap.
    pub(super) fn before(&self, position: Position) -> Option<usize> {
        // Only the first chunk can have a gap before its first slot.
        self.chunks.get(position.chunk)?.get(position.at.checked_sub(1)?).copied()
    }

    /// The slots after the gap, in order.
    pub(super) fn after(&self, position: Position) -> impl Iterator<Item = usize> + '_ {
        let chunks = self.chunks.get(position.chunk..).unwrap_or(&[]);
        chunks.iter().flatten().skip(position.at).copied()
    }

    /// Makes room for one slot in the gap. What is returned replaces the position, and an insert
    /// there cannot fail.
    pub(super) fn try_reserve(&mut self, position: Position) -> Result<Position, ()> {
        if self.chunks.get(position.chunk).is_some_and(|chunk| chunk.len() < CHUNK_CAPACITY) {
            return Ok(position);
        }
        self.chunks.try_reserve(1).map_err(|_| ())?;
        let mut added = Vec::new();
        added.try_reserve_exact(CHUNK_CAPACITY).map_err(|_| ())?;
        let Some(lower) = self.chunks.get_mut(position.chunk) else {
            self.chunks.push(added);
            return Ok(position);
        };
        added.extend_from_slice(&lower[SPLIT..]);
        lower.truncate(SPLIT);
        #[cfg(test)]
        {
            self.moves += added.len();
        }
        self.chunks.insert(position.chunk + 1, added);
        Ok(match position.at.checked_sub(SPLIT) {
            Some(at) if at > 0 => Position { chunk: position.chunk + 1, at },
            _ => position,
        })
    }

    pub(super) fn insert(&mut self, position: Position, slot: usize) {
        let chunk = &mut self.chunks[position.chunk];
        debug_assert!(chunk.len() < chunk.capacity());
        #[cfg(test)]
        {
            self.moves += chunk.len() - position.at;
        }
        chunk.insert(position.at, slot);
    }

    /// Takes the slot after the gap.
    pub(super) fn remove(&mut self, position: Position) -> Option<usize> {
        // The gap at the end of a chunk is the one before the next chunk.
        let position = match self.chunks.get(position.chunk)?.len() == position.at {
            true => Position { chunk: position.chunk + 1, at: 0 },
            false => position,
        };
        let chunk = self.chunks.get_mut(position.chunk).filter(|chunk| !chunk.is_empty())?;
        let slot = chunk.remove(position.at);
        #[cfg(test)]
        {
            self.moves += chunk.len() - position.at;
        }
        if chunk.is_empty() && self.chunks.len() > 1 {
            self.chunks.remove(position.chunk);
        }
        Some(slot)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_index_of_chunks_behaves_as_one_sorted_array() {
        let mut index = LiveIndex::new();
        let mut model: Vec<usize> = Vec::new();
        let mut seed = 0x9e37_79b9_7f4a_7c15u64;
        let mut next = || { seed ^= seed << 13; seed ^= seed >> 7; seed ^= seed << 17; seed as usize };
        let mut largest = 0;
        for turn in 0..60_000 {
            let value = next() % 4_096;
            let at = model.partition_point(|&other| other < value);
            let position = index.position(|other| other < value);
            assert_eq!(index.before(position), at.checked_sub(1).map(|at| model[at]));
            assert!(index.after(position).take(3).eq(model[at..].iter().copied().take(3)));
            // Grow first, then drain to nothing and grow again.
            let grow = turn % 30_000 < 12_000;
            if model.get(at) == Some(&value) {
                if !grow {
                    assert_eq!(index.remove(position), Some(value));
                    model.remove(at);
                }
            } else if grow {
                let position = index.try_reserve(position).unwrap();
                assert_eq!(index.before(position), at.checked_sub(1).map(|at| model[at]));
                index.insert(position, value);
                model.insert(at, value);
            } else if let Some(&other) = model.get(at) {
                assert_eq!(index.remove(position), Some(other));
                model.remove(at);
            } else {
                assert_eq!(index.remove(position), None);
            }
            largest = largest.max(model.len());
            if turn % 512 == 0 {
                assert!(index.iter().eq(model.iter().copied()));
            }
        }
        assert!(largest > 8 * CHUNK_CAPACITY);
        assert!(index.chunks.iter().all(|chunk| chunk.capacity() >= CHUNK_CAPACITY));
    }
}
