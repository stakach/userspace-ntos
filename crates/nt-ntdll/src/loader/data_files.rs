//! The files that a program loaded as data (`LdrAddLoadAsDataTable`).
//!
//! `LoadLibraryEx` with `LOAD_LIBRARY_AS_DATAFILE` records each file here, by the base of its
//! mapping. The name is a pointer that programs get, so it stays as it is until the file leaves.

use nt_slot_table::{Full, SlotTable};

const KIND: u8 = 5;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DataFile {
    /// The mapping, without the tag bits of the module handle.
    pub base: usize,
    /// The caller's copy of the path, or zero.
    pub name: usize,
    pub size: usize,
    pub handle: usize,
}

pub struct DataFiles {
    files: SlotTable<DataFile>,
}

impl DataFiles {
    pub const fn new() -> Self {
        Self {
            files: SlotTable::new(KIND),
        }
    }

    /// The table that [`Self::add`] needs room in.
    pub fn table(&mut self) -> &mut SlotTable<DataFile> {
        &mut self.files
    }

    fn token(&self, base: usize) -> Option<u64> {
        let (token, _) = self.files.iter().find(|(_, file)| file.base == base)?;
        Some(token)
    }

    /// Record `file`. Another record of the same mapping is returned, and its name can be freed.
    pub fn add(&mut self, file: DataFile) -> Result<Option<DataFile>, Full> {
        if let Some(recorded) = self
            .token(file.base)
            .and_then(|token| self.files.get_mut(token))
        {
            return Ok(Some(core::mem::replace(recorded, file)));
        }
        self.files.insert_with(|_| file).map(|_| None)
    }

    pub fn find(&self, base: usize) -> Option<DataFile> {
        self.files.get(self.token(base)?).copied()
    }

    pub fn remove(&mut self, base: usize) -> Option<DataFile> {
        self.files.remove(self.token(base)?)
    }
}

impl Default for DataFiles {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn file(number: usize) -> DataFile {
        DataFile {
            base: number << 16,
            name: number + 1,
            size: number * 3,
            handle: 0,
        }
    }

    fn add(files: &mut DataFiles, file: DataFile) -> Option<DataFile> {
        loop {
            match files.add(file) {
                Ok(replaced) => return replaced,
                Err(full) => assert!(files.table().add_room(full.allocate().unwrap()).is_none()),
            }
        }
    }

    #[test]
    fn a_program_has_any_number_of_data_files() {
        let mut files = DataFiles::new();
        for number in 1..=300 {
            assert_eq!(add(&mut files, file(number)), None);
        }
        for number in 1..=300 {
            assert_eq!(files.find(number << 16), Some(file(number)));
        }
        assert_eq!(files.find(301 << 16), None);
    }

    #[test]
    fn a_record_is_replaced_and_leaves_once() {
        let mut files = DataFiles::new();
        add(&mut files, file(1));
        let renamed = DataFile { name: 9, ..file(1) };
        assert_eq!(add(&mut files, renamed), Some(file(1)));
        assert_eq!(files.remove(1 << 16), Some(renamed));
        assert_eq!(files.remove(1 << 16), None);
        assert_eq!(files.find(1 << 16), None);
    }
}
