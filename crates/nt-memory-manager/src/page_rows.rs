//! Rows that each belong to one page of one process, found by that page without a walk.

use core::ops::Index;

mod index;
mod storage;

pub(crate) use index::PageKeyIndex;
#[cfg(test)]
pub(crate) use storage::RECORDS_PER_CHUNK;
pub(crate) use storage::RecordStorage;

/// A row with its process index and page. Neither may change while the row is in a table.
pub trait PageRow {
    fn page_key(&self) -> (u64, u64);
}

/// Why a row was not added. The table is as it was, and the row is given back.
#[derive(Debug, PartialEq, Eq)]
pub enum PageRowRefusal<R> {
    Occupied(R),
    NoMemory(R),
}

/// At most one row for each page of each process.
pub struct PageRows<R> {
    rows: RecordStorage<R>,
    index: PageKeyIndex,
}

impl<R> PageRows<R> {
    pub const fn new() -> Self {
        Self { rows: RecordStorage::new(), index: PageKeyIndex::new() }
    }

    pub fn len(&self) -> usize {
        self.rows.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn iter(&self) -> impl Iterator<Item = &R> {
        self.rows.iter()
    }
}

impl<R> Default for PageRows<R> {
    fn default() -> Self {
        Self::new()
    }
}

impl<R: PageRow> PageRows<R> {
    /// Where the row of this page is, until the next change of the table.
    pub fn find(&self, pi: u64, page: u64) -> Option<usize> {
        self.index.find(&self.rows, pi, page).0.map(|(_, row)| row)
    }

    pub fn insert(&mut self, row: R) -> Result<(), PageRowRefusal<R>> {
        let (pi, page) = row.page_key();
        if self.find(pi, page).is_some() {
            return Err(PageRowRefusal::Occupied(row));
        }
        let at = self.rows.len();
        if self.rows.try_reserve(1).is_err() || self.index.try_reserve(&self.rows, at + 1).is_err() {
            return Err(PageRowRefusal::NoMemory(row));
        }
        self.rows.push(row);
        self.index.insert(pi, page, at);
        Ok(())
    }

    /// The row at `at`, to change anything but its page.
    pub fn row_mut(&mut self, at: usize) -> Option<&mut R> {
        (at < self.rows.len()).then(|| &mut self.rows[at])
    }

    /// Take the row at `at`. The last row moves there, so a walk looks at `at` again.
    pub fn swap_remove(&mut self, at: usize) -> Option<R> {
        (at < self.rows.len()).then(|| self.index.swap_remove(&mut self.rows, at))
    }
}

impl<R> Index<usize> for PageRows<R> {
    type Output = R;

    fn index(&self, at: usize) -> &R {
        &self.rows[at]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::collections::BTreeMap;

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    struct Row {
        pi: u64,
        page: u64,
        value: u64,
    }

    impl PageRow for Row {
        fn page_key(&self) -> (u64, u64) {
            (self.pi, self.page)
        }
    }

    #[test]
    fn rows_are_found_by_their_page_through_any_order_of_changes() {
        let mut table = PageRows::new();
        let mut model = BTreeMap::new();
        let mut random = 0x9e37_79b9_7f4a_7c15u64;
        for value in 0..20_000 {
            random ^= random << 13;
            random ^= random >> 7;
            random ^= random << 17;
            // More rows than one chunk holds, and often a page that is there already.
            let (pi, page) = (random % 5, (random >> 8) % 300 * 0x1000);
            let row = Row { pi, page, value };
            match table.find(pi, page) {
                Some(at) if random >> 40 & 1 == 0 => {
                    assert_eq!(table.swap_remove(at), model.remove(&(pi, page)));
                }
                Some(at) => {
                    assert_eq!(Some(&table[at]), model.get(&(pi, page)));
                    assert_eq!(table.insert(row), Err(PageRowRefusal::Occupied(row)));
                }
                None => {
                    assert!(!model.contains_key(&(pi, page)));
                    assert_eq!(table.insert(row), Ok(()));
                    model.insert((pi, page), row);
                }
            }
            assert_eq!(table.len(), model.len());
        }
        assert!(table.len() > RECORDS_PER_CHUNK);
        for (&(pi, page), row) in &model {
            assert_eq!(table.find(pi, page).map(|at| table[at]), Some(*row));
        }
        assert_eq!(table.iter().count(), model.len());
        assert_eq!(table.swap_remove(table.len()), None);
    }

    #[test]
    fn a_row_can_change_in_place() {
        let mut table = PageRows::new();
        table.insert(Row { pi: 1, page: 0x1000, value: 0 }).unwrap();
        table.row_mut(0).unwrap().value = 7;
        assert_eq!(table[table.find(1, 0x1000).unwrap()].value, 7);
        assert!(table.row_mut(1).is_none());
    }

    #[test]
    fn a_walk_that_removes_rows_visits_every_row_once() {
        let mut table = PageRows::new();
        for page in 0..600 {
            table.insert(Row { pi: page % 3, page, value: 0 }).unwrap();
        }
        let (mut at, mut seen) = (0, 0);
        while at < table.len() {
            seen += 1;
            if table[at].pi == 1 {
                table.swap_remove(at).unwrap();
            } else {
                at += 1;
            }
        }
        assert_eq!((seen, table.len()), (600, 400));
        assert!(table.iter().all(|row| row.pi != 1));
        assert!((0..600).all(|page| table.find(page % 3, page).is_some() == (page % 3 != 1)));
    }
}
