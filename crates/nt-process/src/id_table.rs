//! Records in the order of their client ids.
//!
//! A thread or process record is large and is looked up several times for every message, so the
//! ids have a list of their own: a search reads one or two cache lines instead of one in each
//! record that it compares.

use alloc::collections::TryReserveError;
use alloc::vec::Vec;

pub(crate) struct IdTable<T> {
    /// `ids[n]` is the id of `records[n]`.
    ids: Vec<u32>,
    records: Vec<T>,
}

impl<T> Default for IdTable<T> {
    fn default() -> Self {
        Self {
            ids: Vec::new(),
            records: Vec::new(),
        }
    }
}

impl<T> IdTable<T> {
    pub fn reserve_capacity(&mut self, capacity: usize) {
        let additional = capacity.saturating_sub(self.len());
        self.ids.reserve_exact(additional);
        self.records.reserve_exact(additional);
    }

    pub fn try_reserve_exact(&mut self, additional: usize) -> Result<(), TryReserveError> {
        self.ids.try_reserve_exact(additional)?;
        self.records.try_reserve_exact(additional)
    }

    pub fn capacity(&self) -> usize {
        self.ids.capacity().min(self.records.capacity())
    }

    fn position(&self, id: u32) -> Result<usize, usize> {
        self.ids.binary_search(&id)
    }

    pub fn insert(&mut self, id: u32, record: T) -> Option<T> {
        match self.position(id) {
            Ok(index) => Some(core::mem::replace(&mut self.records[index], record)),
            Err(index) => {
                self.ids.insert(index, id);
                self.records.insert(index, record);
                None
            }
        }
    }

    pub fn get(&self, id: &u32) -> Option<&T> {
        self.position(*id).ok().map(|index| &self.records[index])
    }

    pub fn get_mut(&mut self, id: &u32) -> Option<&mut T> {
        let index = self.position(*id).ok()?;
        Some(&mut self.records[index])
    }

    pub fn contains_key(&self, id: &u32) -> bool {
        self.position(*id).is_ok()
    }

    pub fn remove(&mut self, id: &u32) -> Option<T> {
        let index = self.position(*id).ok()?;
        self.ids.remove(index);
        Some(self.records.remove(index))
    }

    pub fn len(&self) -> usize {
        self.ids.len()
    }

    pub fn iter(&self) -> impl DoubleEndedIterator<Item = (&u32, &T)> {
        self.ids.iter().zip(&self.records)
    }

    pub fn values(&self) -> impl Iterator<Item = &T> {
        self.records.iter()
    }

    pub fn values_mut(&mut self) -> impl Iterator<Item = &mut T> {
        self.records.iter_mut()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn table() -> IdTable<&'static str> {
        let mut table = IdTable::default();
        for (id, record) in [(12, "c"), (4, "a"), (8, "b"), (16, "d")] {
            assert_eq!(table.insert(id, record), None);
        }
        table
    }

    #[test]
    fn records_stay_with_their_ids_in_order() {
        let mut table = table();
        assert!(table.iter().eq([(&4, &"a"), (&8, &"b"), (&12, &"c"), (&16, &"d")]));
        assert_eq!(table.remove(&8), Some("b"));
        assert_eq!((table.remove(&8), table.get(&8)), (None, None));
        assert_eq!(table.insert(6, "e"), None);
        assert!(table.iter().rev().eq([(&16, &"d"), (&12, &"c"), (&6, &"e"), (&4, &"a")]));
        assert!(table.values().eq(&["a", "e", "c", "d"]));
        assert_eq!(table.len(), 4);
    }

    #[test]
    fn a_second_record_for_an_id_replaces_the_first() {
        let mut table = table();
        assert_eq!(table.insert(12, "new"), Some("c"));
        *table.get_mut(&4).unwrap() = "changed";
        assert_eq!((table.get(&12), table.get(&4)), (Some(&"new"), Some(&"changed")));
        assert!(table.contains_key(&16) && !table.contains_key(&15));
        assert_eq!(table.len(), 4);
    }

    #[test]
    fn a_reservation_covers_ids_and_records() {
        let mut table = table();
        table.reserve_capacity(40);
        assert!(table.capacity() >= 40);
        table.try_reserve_exact(60).unwrap();
        let room = table.capacity();
        assert!(room >= 64);
        for id in 100..100 + room as u32 - 4 {
            table.insert(id, "x");
        }
        assert_eq!(table.capacity(), room, "no insert allocated");
        assert!(table.try_reserve_exact(usize::MAX).is_err());
    }
}
