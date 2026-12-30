//! Which file a driver means by a `SECTION_OBJECT_POINTERS`. The structure is the driver's own, one
//! for each file; a section names the file by its volume and index.
use alloc::vec::Vec;

use crate::SectionFileIdentity;

struct Row<D> {
    domain: D,
    pointers: u64,
    file: SectionFileIdentity,
}

pub struct SectionPointerFiles<D> {
    rows: Vec<Row<D>>,
}

impl<D: Copy + Eq> Default for SectionPointerFiles<D> {
    fn default() -> Self {
        Self::new()
    }
}

impl<D: Copy + Eq> SectionPointerFiles<D> {
    pub const fn new() -> Self {
        Self { rows: Vec::new() }
    }

    /// A section of `file` is about to be made, whose driver keeps its pointers at `pointers`.
    /// The section holds the file open, so the driver keeps the structure as long. What was
    /// recorded for a file without sections is dropped: its structure may be gone. False without
    /// memory.
    pub fn record(
        &mut self,
        domain: D,
        pointers: u64,
        file: SectionFileIdentity,
        has_sections: impl Fn(SectionFileIdentity) -> bool,
    ) -> bool {
        self.rows.retain(|row| {
            let replaced = row.domain == domain && (row.pointers == pointers || row.file == file);
            !replaced && (row.file == file || has_sections(row.file))
        });
        if self.rows.try_reserve(1).is_err() {
            return false;
        }
        self.rows.push(Row { domain, pointers, file });
        true
    }

    /// The file whose sections `pointers` stands for; `None` when no section of it was made.
    pub fn file(&self, domain: D, pointers: u64) -> Option<SectionFileIdentity> {
        self.rows
            .iter()
            .find(|row| row.domain == domain && row.pointers == pointers)
            .map(|row| row.file)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SectionMountIds;

    fn files() -> [SectionFileIdentity; 3] {
        let mount = SectionMountIds::new().allocate().unwrap();
        [1, 2, 3].map(|file_id| SectionFileIdentity { mount, file_id })
    }

    #[test]
    fn each_driver_has_its_own_pointers() {
        let [a, b, _] = files();
        let mut known = SectionPointerFiles::new();
        assert!(known.record(1, 0x1000, a, |_| true));
        assert!(known.record(2, 0x1000, b, |_| true));
        // Two drivers may hold a file object of one file.
        assert!(known.record(2, 0x2000, a, |_| true));
        assert_eq!(known.file(1, 0x1000), Some(a));
        assert_eq!(known.file(2, 0x1000), Some(b));
        assert_eq!(known.file(2, 0x2000), Some(a));
        assert_eq!(known.file(1, 0x2000), None);
    }

    #[test]
    fn an_address_or_a_file_that_is_used_again_replaces_what_was_known() {
        let [a, b, _] = files();
        let mut known = SectionPointerFiles::new();
        known.record(1, 0x1000, a, |_| true);
        known.record(1, 0x1000, b, |_| true);
        assert_eq!(known.file(1, 0x1000), Some(b));
        known.record(1, 0x3000, b, |_| true);
        assert_eq!(known.file(1, 0x1000), None);
        assert_eq!(known.file(1, 0x3000), Some(b));
    }

    #[test]
    fn a_file_without_sections_is_forgotten() {
        let [a, b, c] = files();
        let mut known = SectionPointerFiles::new();
        known.record(1, 0x1000, a, |_| true);
        known.record(1, 0x2000, b, |_| true);
        known.record(1, 0x3000, c, |file| file == a);
        assert_eq!(known.file(1, 0x1000), Some(a));
        assert_eq!(known.file(1, 0x2000), None);
        assert_eq!(known.file(1, 0x3000), Some(c));
    }
}
