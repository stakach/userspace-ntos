//! Contents of boot-volume files that outlive the reader they were opened through.
//!
//! The boot reader loses the disk for good when the native storage driver takes the controller.
//! A file opened before that keeps its handles, Sections and image views, which may ask for
//! bytes nobody has read yet. Those files are read whole while the reader still has the disk.

use alloc::vec::Vec;

struct RetainedFile {
    first_cluster: u32,
    bytes: Vec<u8>,
}

/// The boot volume is never written through its reader, so its files are named by first cluster
/// and one copy serves every open of the same file.
pub struct RetainedFileContents {
    files: Vec<RetainedFile>,
}

impl RetainedFileContents {
    pub const fn new() -> Self {
        Self { files: Vec::new() }
    }

    /// Whether a file still has to be read. An empty file has no contents to lose.
    pub fn needs(&self, first_cluster: u32, size: u32) -> bool {
        size != 0 && self.find(first_cluster, size).is_none()
    }

    /// Keep a file's complete contents.
    pub fn insert(&mut self, first_cluster: u32, bytes: Vec<u8>) -> Result<(), u32> {
        self.files
            .try_reserve(1)
            .map_err(|_| crate::STATUS_INSUFFICIENT_RESOURCES)?;
        self.files.push(RetainedFile { first_cluster, bytes });
        Ok(())
    }

    /// Copy from `offset`, ending at the end of the file. `None` when the file was not kept.
    pub fn read(
        &self,
        first_cluster: u32,
        size: u32,
        offset: u32,
        output: &mut [u8],
    ) -> Option<usize> {
        let bytes = self.find(first_cluster, size)?;
        let rest = bytes.get(offset as usize..).unwrap_or_default();
        let count = rest.len().min(output.len());
        output[..count].copy_from_slice(&rest[..count]);
        Some(count)
    }

    pub fn file_count(&self) -> usize {
        self.files.len()
    }

    pub fn byte_count(&self) -> usize {
        self.files.iter().map(|file| file.bytes.len()).sum()
    }

    fn find(&self, first_cluster: u32, size: u32) -> Option<&[u8]> {
        self.files
            .iter()
            .find(|file| file.first_cluster == first_cluster && file.bytes.len() == size as usize)
            .map(|file| file.bytes.as_slice())
    }
}

impl Default for RetainedFileContents {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    #[test]
    fn a_kept_file_supplies_any_range_and_stops_at_its_end() {
        let mut kept = RetainedFileContents::new();
        assert!(kept.needs(9, 5));
        kept.insert(9, vec![1, 2, 3, 4, 5]).unwrap();
        assert!(!kept.needs(9, 5));
        let mut output = [0; 4];
        assert_eq!(kept.read(9, 5, 1, &mut output), Some(4));
        assert_eq!(output, [2, 3, 4, 5]);
        assert_eq!(kept.read(9, 5, 3, &mut output), Some(2));
        assert_eq!(output, [4, 5, 4, 5]);
        assert_eq!(kept.read(9, 5, 5, &mut output), Some(0));
        assert_eq!(kept.read(9, 5, 6, &mut output), Some(0));
        assert_eq!((kept.file_count(), kept.byte_count()), (1, 5));
    }

    #[test]
    fn a_file_that_was_not_kept_is_not_answered() {
        let mut kept = RetainedFileContents::new();
        kept.insert(9, vec![1, 2, 3]).unwrap();
        assert_eq!(kept.read(8, 3, 0, &mut [0; 1]), None);
        assert_eq!(kept.read(9, 4, 0, &mut [0; 1]), None);
        assert!(!kept.needs(3, 0), "an empty file has nothing to keep");
    }
}
