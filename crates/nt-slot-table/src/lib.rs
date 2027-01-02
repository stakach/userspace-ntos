//! A table that grows while its entries keep their place.
//!
//! A table never allocates: whoever needs more room allocates it before they lock the table. Ntdll
//! allocates from the process heap, whose lock another thread can hold while it waits for the table.

#![no_std]

extern crate alloc;

use alloc::{boxed::Box, vec::Vec};

/// The slots of the first block. Each further block doubles the table.
const FIRST_BLOCK: usize = 16;
const BLOCKS: usize = 16;

const TAG: u64 = 0x5250;
const INDEX_BITS: u32 = 20;
const INDEX_MASK: u64 = (1 << INDEX_BITS) - 1;
const GENERATION_MASK: u32 = 0x00FF_FFFF;

struct Slot<T> {
    /// Counts the uses of the slot, so that the token of an earlier entry names nothing.
    generation: u32,
    next_free: Option<u32>,
    entry: Option<T>,
}

/// More slots for a table, which [`SlotTable::add_room`] takes.
pub struct Room<T> {
    block: usize,
    slots: Box<[Slot<T>]>,
}

/// The table has no free slot. It needs the room that this allocates.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Full {
    block: usize,
}

/// Why a table got no new entry.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Refusal {
    /// It needs more room first.
    Full(Full),
    Status(u32),
}

impl Full {
    /// Allocate the room, without the lock of the table. `None` if memory or the table ends.
    pub fn allocate<T>(self) -> Option<Room<T>> {
        if self.block >= BLOCKS {
            return None;
        }
        let count = FIRST_BLOCK << self.block;
        let mut slots = Vec::new();
        slots.try_reserve_exact(count).ok()?;
        slots.extend((0..count).map(|_| Slot {
            generation: 0,
            next_free: None,
            entry: None,
        }));
        Some(Room {
            block: self.block,
            slots: slots.into_boxed_slice(),
        })
    }
}

/// Entries, each with a token that names its kind, its slot and this use of the slot.
pub struct SlotTable<T> {
    kind: u8,
    blocks: [Option<Box<[Slot<T>]>>; BLOCKS],
    first_free: Option<u32>,
}

const fn block_start(block: usize) -> usize {
    FIRST_BLOCK * ((1 << block) - 1)
}

impl<T> SlotTable<T> {
    /// An empty table. Tokens of tables with another `kind` name nothing in it.
    pub const fn new(kind: u8) -> Self {
        assert!(kind < 16);
        Self {
            kind,
            blocks: [const { None }; BLOCKS],
            first_free: None,
        }
    }

    fn place(index: usize) -> (usize, usize) {
        let block = (index / FIRST_BLOCK + 1).ilog2() as usize;
        (block, index - block_start(block))
    }

    fn slot(&self, index: usize) -> Option<&Slot<T>> {
        let (block, offset) = Self::place(index);
        self.blocks.get(block)?.as_ref()?.get(offset)
    }

    fn slot_mut(&mut self, index: usize) -> Option<&mut Slot<T>> {
        let (block, offset) = Self::place(index);
        self.blocks.get_mut(block)?.as_mut()?.get_mut(offset)
    }

    fn token(kind: u8, index: usize, generation: u32) -> u64 {
        TAG << 48 | (kind as u64) << 44 | (generation as u64) << INDEX_BITS | (index as u64 + 1)
    }

    /// The slot and the generation that `token` names.
    fn parts(&self, token: u64) -> Option<(usize, u32)> {
        let index = (token & INDEX_MASK).checked_sub(1)? as usize;
        let generation = (token >> INDEX_BITS) as u32 & GENERATION_MASK;
        (token == Self::token(self.kind, index, generation)).then_some((index, generation))
    }

    /// The slot of `token`, which may have ended.
    pub fn index(&self, token: u64) -> Option<usize> {
        self.parts(token).map(|(index, _)| index)
    }

    /// Take `room` for the table. Returns it if another thread was faster; free it without the lock.
    #[must_use = "free it without the lock of the table"]
    pub fn add_room(&mut self, mut room: Room<T>) -> Option<Room<T>> {
        if self.blocks[room.block].is_some() {
            return Some(room);
        }
        let start = block_start(room.block);
        let mut next = self.first_free;
        for (offset, slot) in room.slots.iter_mut().enumerate().rev() {
            slot.next_free = next;
            next = Some((start + offset) as u32);
        }
        self.first_free = next;
        self.blocks[room.block] = Some(room.slots);
        None
    }

    /// Put the entry that `make` returns into a free slot, and return its token.
    pub fn insert_with(&mut self, make: impl FnOnce(usize) -> T) -> Result<u64, Full> {
        let Some(index) = self.first_free else {
            let block = self
                .blocks
                .iter()
                .position(Option::is_none)
                .unwrap_or(BLOCKS);
            return Err(Full { block });
        };
        let index = index as usize;
        let slot = self.slot_mut(index).expect("a free slot is in a block");
        let next = slot.next_free.take();
        slot.generation = (slot.generation.wrapping_add(1) & GENERATION_MASK).max(1);
        slot.entry = Some(make(index));
        let token = Self::token(
            self.kind,
            index,
            self.slot(index).map_or(0, |slot| slot.generation),
        );
        self.first_free = next;
        Ok(token)
    }

    pub fn get(&self, token: u64) -> Option<&T> {
        let (index, generation) = self.parts(token)?;
        let slot = self.slot(index)?;
        slot.entry
            .as_ref()
            .filter(|_| slot.generation == generation)
    }

    pub fn get_mut(&mut self, token: u64) -> Option<&mut T> {
        let (index, generation) = self.parts(token)?;
        let slot = self.slot_mut(index)?;
        slot.entry
            .as_mut()
            .filter(|_| slot.generation == generation)
    }

    pub fn remove(&mut self, token: u64) -> Option<T> {
        let (index, generation) = self.parts(token)?;
        let first_free = self.first_free;
        let slot = self.slot_mut(index)?;
        if slot.generation != generation {
            return None;
        }
        let entry = slot.entry.take()?;
        slot.next_free = first_free;
        self.first_free = Some(index as u32);
        Some(entry)
    }

    /// Remove the entries for which `keep` returns false.
    pub fn retain(&mut self, mut keep: impl FnMut(&mut T) -> bool) {
        let mut first_free = self.first_free;
        for (block, slots) in self.blocks.iter_mut().enumerate() {
            for (offset, slot) in slots.iter_mut().flatten().enumerate() {
                if slot.entry.as_mut().is_some_and(|entry| !keep(entry)) {
                    slot.entry = None;
                    slot.next_free = first_free;
                    first_free = Some((block_start(block) + offset) as u32);
                }
            }
        }
        self.first_free = first_free;
    }

    /// The tokens and entries of the slots from `first` to `first + count`.
    pub fn range(&self, first: usize, count: usize) -> impl Iterator<Item = (u64, &T)> {
        (first..first + count)
            .map_while(|index| Some((index, self.slot(index)?)))
            .filter_map(|(index, slot)| {
                Some((
                    Self::token(self.kind, index, slot.generation),
                    slot.entry.as_ref()?,
                ))
            })
    }

    /// The tokens and entries of the whole table.
    pub fn iter(&self) -> impl Iterator<Item = (u64, &T)> {
        self.range(0, block_start(BLOCKS))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn insert<T: Copy>(table: &mut SlotTable<T>, value: T) -> u64 {
        loop {
            match table.insert_with(|_| value) {
                Ok(token) => return token,
                Err(full) => assert!(table.add_room(full.allocate().unwrap()).is_none()),
            }
        }
    }

    #[test]
    fn entries_keep_their_place_while_the_table_grows() {
        let mut table = SlotTable::new(2);
        let first = insert(&mut table, 0);
        let place = core::ptr::from_ref(table.get(first).unwrap());
        let tokens: Vec<u64> = core::iter::once(first)
            .chain((1..5000).map(|n| insert(&mut table, n)))
            .collect();
        assert_eq!(core::ptr::from_ref(table.get(first).unwrap()), place);
        for (value, token) in tokens.iter().enumerate() {
            assert_eq!(table.get(*token), Some(&(value as i32)));
        }
        assert!(table
            .iter()
            .map(|(token, value)| (token, *value))
            .eq(tokens.iter().copied().zip(0..)));
        assert!(table.range(60, 7).map(|(_, value)| *value).eq(60..67));
    }

    #[test]
    fn a_token_names_one_use_of_a_slot() {
        let mut table = SlotTable::new(3);
        let old = insert(&mut table, 'a');
        assert_eq!(table.remove(old), Some('a'));
        assert_eq!(table.remove(old), None);
        let new = insert(&mut table, 'b');
        assert_ne!(old, new);
        assert_eq!((table.get(old), table.get(new)), (None, Some(&'b')));
        assert_eq!(table.get_mut(old), None);
        for other in [
            0,
            1,
            u64::MAX,
            new ^ 1 << 44,
            new ^ 1 << 60,
            new & INDEX_MASK,
        ] {
            assert_eq!(table.get(other), None);
        }
    }

    #[test]
    fn room_that_came_too_late_is_given_back() {
        let mut table = SlotTable::new(1);
        let full = table.insert_with(|_| 1).unwrap_err();
        assert!(table.add_room(full.allocate().unwrap()).is_none());
        assert!(table.add_room(full.allocate().unwrap()).is_some());
        assert!(table.insert_with(|index| index as i32).is_ok());
    }

    #[test]
    fn a_table_ends_when_tokens_can_name_no_more_slots() {
        assert!(Full { block: BLOCKS }.allocate::<u8>().is_none());
        assert!(block_start(BLOCKS) < INDEX_MASK as usize);
    }
}
