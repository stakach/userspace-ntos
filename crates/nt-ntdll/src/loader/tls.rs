//! Static-image TLS catalog construction shared by process and thread loader initialization.

use super::try_push;
use alloc::vec::Vec;

#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct ImageTlsDirectory {
    pub start_address_of_raw_data: u64,
    pub end_address_of_raw_data: u64,
    pub address_of_index: u64,
    pub address_of_callbacks: u64,
    pub size_of_zero_fill: u32,
}

#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct StaticTlsEntry {
    pub module_base: u64,
    pub raw_data_address: u64,
    pub raw_data_size: usize,
    pub zero_fill_size: usize,
    pub address_of_index: u64,
    pub address_of_callbacks: u64,
    pub index: u32,
}

impl StaticTlsEntry {
    pub fn allocation_size(&self) -> Option<usize> {
        self.raw_data_size.checked_add(self.zero_fill_size)
    }
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum StaticTlsError {
    InvalidModule,
    InvalidRawDataRange,
    MissingIndexAddress,
    AllocationTooLarge,
    NoMemory,
}

#[derive(Debug, Default, Eq, PartialEq)]
pub struct StaticTlsCatalog {
    entries: Vec<StaticTlsEntry>,
}

impl StaticTlsCatalog {
    pub const fn new() -> Self {
        Self {
            entries: Vec::new(),
        }
    }

    /// Return the fixed-index catalog backing. Entries whose `module_base` is zero are forgotten
    /// unload tombstones; callers that walk this slice must skip them.
    pub fn entries(&self) -> &[StaticTlsEntry] {
        &self.entries
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn entry_for_module(&self, module_base: u64) -> Option<&StaticTlsEntry> {
        self.entries()
            .iter()
            .find(|entry| entry.module_base == module_base)
    }

    /// Forget a module that has been unloaded while preserving all published TLS indexes. Existing
    /// and future thread TLS vectors stay dense enough for later modules, but the unloaded image's
    /// raw-data pointers are no longer visited after its view is unmapped.
    pub fn forget_module_preserving_index(&mut self, module_base: u64) -> Option<StaticTlsEntry> {
        let index = self
            .entries()
            .iter()
            .position(|entry| entry.module_base == module_base)?;
        let previous = self.entries[index];
        self.entries[index] = StaticTlsEntry {
            index: previous.index,
            ..StaticTlsEntry::default()
        };
        Some(previous)
    }

    pub fn clear(&mut self) {
        self.entries.clear();
    }

    /// Restore a previous catalog length. Callers use this to roll back a failed append before any
    /// callbacks observe the new TLS slot.
    pub fn truncate(&mut self, len: usize) {
        self.entries.truncate(len);
    }

    pub fn add(
        &mut self,
        module_base: u64,
        directory: ImageTlsDirectory,
    ) -> Result<&StaticTlsEntry, StaticTlsError> {
        if module_base == 0 {
            return Err(StaticTlsError::InvalidModule);
        }
        if directory.end_address_of_raw_data < directory.start_address_of_raw_data {
            return Err(StaticTlsError::InvalidRawDataRange);
        }
        if directory.address_of_index == 0 {
            return Err(StaticTlsError::MissingIndexAddress);
        }
        let index = u32::try_from(self.entries.len()).map_err(|_| StaticTlsError::NoMemory)?;
        let raw_data_size = directory
            .end_address_of_raw_data
            .checked_sub(directory.start_address_of_raw_data)
            .and_then(|size| usize::try_from(size).ok())
            .ok_or(StaticTlsError::AllocationTooLarge)?;
        let zero_fill_size = usize::try_from(directory.size_of_zero_fill)
            .map_err(|_| StaticTlsError::AllocationTooLarge)?;
        raw_data_size
            .checked_add(zero_fill_size)
            .ok_or(StaticTlsError::AllocationTooLarge)?;

        let entry = StaticTlsEntry {
            module_base,
            raw_data_address: directory.start_address_of_raw_data,
            raw_data_size,
            zero_fill_size,
            address_of_index: directory.address_of_index,
            address_of_callbacks: directory.address_of_callbacks,
            index,
        };
        if !try_push(&mut self.entries, entry) {
            return Err(StaticTlsError::NoMemory);
        }
        Ok(&self.entries[index as usize])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn directory(start: u64, end: u64, index: u64, zero: u32) -> ImageTlsDirectory {
        ImageTlsDirectory {
            start_address_of_raw_data: start,
            end_address_of_raw_data: end,
            address_of_index: index,
            address_of_callbacks: 0x8000,
            size_of_zero_fill: zero,
        }
    }

    #[test]
    fn catalog_assigns_stable_dense_indices_and_sizes() {
        let mut catalog = StaticTlsCatalog::new();
        assert_eq!(
            catalog
                .add(0x1000, directory(0x2000, 0x2010, 0x3000, 8))
                .unwrap()
                .index,
            0
        );
        assert_eq!(
            catalog
                .add(0x4000, directory(0x5000, 0x5004, 0x6000, 12))
                .unwrap()
                .index,
            1
        );
        assert_eq!(catalog.len(), 2);
        assert_eq!(catalog.entries()[0].raw_data_size, 16);
        assert_eq!(catalog.entries()[0].allocation_size(), Some(24));
        assert_eq!(catalog.entries()[1].allocation_size(), Some(16));
    }

    #[test]
    fn catalog_rejects_malformed_directories_without_mutation() {
        let mut catalog = StaticTlsCatalog::new();
        assert_eq!(
            catalog.add(0, directory(1, 2, 3, 0)),
            Err(StaticTlsError::InvalidModule)
        );
        assert_eq!(
            catalog.add(1, directory(3, 2, 4, 0)),
            Err(StaticTlsError::InvalidRawDataRange)
        );
        assert_eq!(
            catalog.add(1, directory(2, 3, 0, 0)),
            Err(StaticTlsError::MissingIndexAddress)
        );
        assert!(catalog.is_empty());
    }

    #[test]
    fn catalog_can_be_rebuilt_in_place() {
        let mut catalog = StaticTlsCatalog::new();
        catalog.add(1, directory(2, 3, 4, 0)).unwrap();
        catalog.clear();
        assert!(catalog.is_empty());
        assert_eq!(catalog.add(5, directory(6, 7, 8, 0)).unwrap().index, 0);
    }

    #[test]
    fn catalog_can_find_entries_and_rollback_append() {
        let mut catalog = StaticTlsCatalog::new();
        catalog
            .add(0x1000, directory(0x2000, 0x2008, 0x3000, 0))
            .unwrap();
        let checkpoint = catalog.len();
        catalog
            .add(0x4000, directory(0x5000, 0x5010, 0x6000, 4))
            .unwrap();

        assert_eq!(catalog.entry_for_module(0x4000).unwrap().index, 1);
        catalog.truncate(checkpoint);
        assert_eq!(catalog.len(), 1);
        assert!(catalog.entry_for_module(0x4000).is_none());
        assert_eq!(catalog.entry_for_module(0x1000).unwrap().index, 0);
    }

    #[test]
    fn catalog_forgets_modules_without_reusing_or_renumbering_slots() {
        let mut catalog = StaticTlsCatalog::new();
        catalog
            .add(0x1000, directory(0x2000, 0x2008, 0x3000, 0))
            .unwrap();
        catalog
            .add(0x4000, directory(0x5000, 0x5010, 0x6000, 4))
            .unwrap();

        let removed = catalog.forget_module_preserving_index(0x1000).unwrap();
        assert_eq!(removed.index, 0);
        assert!(catalog.entry_for_module(0x1000).is_none());
        assert_eq!(catalog.entry_for_module(0x4000).unwrap().index, 1);
        assert_eq!(
            catalog
                .add(0x7000, directory(0x8000, 0x8004, 0x9000, 0))
                .unwrap()
                .index,
            2
        );
    }
}
