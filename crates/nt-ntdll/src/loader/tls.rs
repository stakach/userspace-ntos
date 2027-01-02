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

    /// The entries by index. One whose `module_base` is zero is free.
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

    /// Forget a module that leaves, once no thread has a block for it. The other modules keep their
    /// indexes, and its own one is free.
    pub fn forget_module(&mut self, module_base: u64) -> Option<StaticTlsEntry> {
        let entry = self
            .entries
            .iter_mut()
            .find(|entry| module_base != 0 && entry.module_base == module_base)?;
        Some(core::mem::take(entry))
    }

    pub fn clear(&mut self) {
        self.entries.clear();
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
        let place = self
            .entries
            .iter()
            .position(|entry| entry.module_base == 0)
            .unwrap_or(self.entries.len());
        let index = u32::try_from(place).map_err(|_| StaticTlsError::NoMemory)?;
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
        if place == self.entries.len() && !try_push(&mut self.entries, entry) {
            return Err(StaticTlsError::NoMemory);
        }
        self.entries[place] = entry;
        Ok(&self.entries[place])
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
    fn a_free_index_goes_to_the_next_module() {
        let mut catalog = StaticTlsCatalog::new();
        for base in [0x1000, 0x4000, 0x7000] {
            catalog.add(base, directory(0x2000, 0x2008, 0x3000, 0)).unwrap();
        }
        assert_eq!(catalog.forget_module(0x4000).unwrap().index, 1);
        assert_eq!(catalog.forget_module(0x4000), None);
        assert_eq!(catalog.forget_module(0), None);
        assert!(catalog.entry_for_module(0x4000).is_none());
        assert_eq!(catalog.entry_for_module(0x7000).unwrap().index, 2);
        for (base, index) in [(0xa000, 1), (0xb000, 3)] {
            let entry = catalog.add(base, directory(0x2000, 0x2008, 0x3000, 0)).unwrap();
            assert_eq!((entry.module_base, entry.index), (base, index));
        }
        assert_eq!(catalog.len(), 4);
    }
}
