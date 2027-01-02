//! Checked file reads and union metadata probes. Absence is never a read or validation failure.

use super::*;

impl FileSystem {
    fn optional_relative_node(&self, relative: &[u8]) -> Result<Option<u64>, u32> {
        let folded = core::str::from_utf8(relative).is_ok_and(|path| {
            path.chars()
                .all(|character| fold_char(character) == character && !matches!(character, '\0' | '/' | ':'))
        });
        if !folded || (!relative.is_empty()
            && relative
                .split(|byte| *byte == b'\\')
                .any(|component| component.is_empty() || component == b"." || component == b".."))
        {
            return Err(STATUS_OBJECT_NAME_INVALID);
        }
        let mut id = 0;
        for component in relative
            .split(|byte| *byte == b'\\')
            .filter(|part| !part.is_empty())
        {
            let parent = self.volume.node(id).ok_or(STATUS_DATA_ERROR)?;
            if !parent.is_dir {
                return Err(STATUS_NOT_A_DIRECTORY);
            }
            let Some(child) = self.volume.lookup_folded_from(id, component) else {
                return Ok(None);
            };
            id = child;
        }
        self.volume.node(id).ok_or(STATUS_DATA_ERROR)?;
        Ok(Some(id))
    }

    /// Query a canonical folded volume-relative path. A missing leaf or intermediate
    /// directory returns None for union lookup, but an existing non-directory parent is an error.
    /// The empty path names the volume root. Invalid backing cannot masquerade as shorter metadata.
    pub fn try_query_metadata_relative(
        &self,
        relative: &[u8],
    ) -> Result<Option<FileMetadata>, u32> {
        let Some(id) = self.optional_relative_node(relative)? else {
            return Ok(None);
        };
        let node = self.volume.node(id).ok_or(STATUS_DATA_ERROR)?;
        if !node.is_dir {
            node.data.checked_len(&self.volume.blobs)?;
        }
        self.volume
            .metadata(id, false)
            .map(Some)
            .ok_or(STATUS_DATA_ERROR)
    }

    /// Snapshot one writable-layer directory by canonical lowercase volume-relative path.
    /// Absence is distinct from an existing file, and no child is reopened by name.
    pub fn try_directory_entries_relative(
        &self,
        relative: &[u8],
    ) -> Result<Option<Vec<DirectoryEntry>>, u32> {
        let Some(id) = self.optional_relative_node(relative)? else {
            return Ok(None);
        };
        self.directory_entries_for_node(id).map(Some)
    }

    /// Snapshot the directory retained by an open File, independent of later path changes.
    pub fn try_directory_entries_opened(
        &self,
        handle: u64,
    ) -> Result<Vec<DirectoryEntry>, u32> {
        let id = self.obj(handle).ok_or(STATUS_INVALID_HANDLE)?.node_id;
        self.directory_entries_for_node(id)
    }

    fn directory_entries_for_node(&self, id: u64) -> Result<Vec<DirectoryEntry>, u32> {
        let directory = self.volume.node(id).ok_or(STATUS_DATA_ERROR)?;
        if !directory.is_dir {
            return Err(STATUS_NOT_A_DIRECTORY);
        }
        let count = directory
            .children
            .len()
            .checked_add(2)
            .ok_or(STATUS_DATA_ERROR)?;
        let mut entries = Vec::new();
        entries
            .try_reserve_exact(count)
            .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
        for index in 0..count {
            let target_id = match index {
                0 => id,
                1 => directory.parent,
                _ => directory.children[index - 2].node_id,
            };
            let target = self.volume.node(target_id).ok_or(STATUS_DATA_ERROR)?;
            if !target.is_dir {
                target.data.checked_len(&self.volume.blobs)?;
            }
            let mut entry = self
                .volume
                .directory_entry(id, index)
                .ok_or(STATUS_DATA_ERROR)?;
            entry.file_id = target.file_id;
            entries.push(entry);
        }
        Ok(entries)
    }

    /// Read a complete file by canonical lowercase ASCII volume-relative path without allocating
    /// or opening a FILE_OBJECT. Validate all backing and destination capacity before copying;
    /// failures and missing entries leave the entire destination unchanged.
    pub fn try_read_file_relative_into(
        &self,
        relative: &[u8],
        dst: &mut [u8],
    ) -> Result<Option<usize>, u32> {
        let Some(id) = self.optional_relative_node(relative)? else {
            return Ok(None);
        };
        let node = self.volume.node(id).ok_or(STATUS_DATA_ERROR)?;
        if node.is_dir {
            return Err(STATUS_FILE_IS_A_DIRECTORY);
        }
        let len = node.data.checked_len(&self.volume.blobs)?;
        if len > dst.len() {
            return Err(0xC000_0023); // STATUS_BUFFER_TOO_SMALL
        }
        // checked_len proves every extent and the sum before the first destination write.
        let copied = node.data.read_into(&self.volume.blobs, 0, &mut dst[..len]);
        debug_assert_eq!(copied, len);
        Ok(Some(len))
    }

    fn optional_file_node(&self, path: &str) -> Result<Option<u64>, u32> {
        if path.is_empty() || path.contains('\0') {
            return Err(STATUS_OBJECT_NAME_INVALID);
        }
        let relative = self
            .to_relative(&normalize_separators(path))
            .ok_or(STATUS_OBJECT_PATH_NOT_FOUND)?;
        if let Some(id) = self.volume.lookup(&relative) {
            if self.volume.is_dir(id) {
                return Err(STATUS_FILE_IS_A_DIRECTORY);
            }
            return Ok(Some(id));
        }
        let (parent, _) =
            MemFs::parent_and_leaf_relative(&relative).ok_or(STATUS_OBJECT_PATH_NOT_FOUND)?;
        let parent = self
            .volume
            .lookup(parent)
            .ok_or(STATUS_OBJECT_PATH_NOT_FOUND)?;
        if !self.volume.is_dir(parent) {
            return Err(STATUS_NOT_A_DIRECTORY);
        }
        Ok(None)
    }

    /// Inspect an internal file without opening a FILE_OBJECT. Only a missing leaf on this mounted
    /// volume returns None. Invalid paths, directories and invalid backing extents return errors.
    pub fn try_file_len(&self, path: &str) -> Result<Option<u64>, u32> {
        let Some(id) = self.optional_file_node(path)? else {
            return Ok(None);
        };
        let node = self.volume.node(id).ok_or(STATUS_DATA_ERROR)?;
        let len = node.data.checked_len(&self.volume.blobs)?;
        Ok(Some(u64::try_from(len).map_err(|_| STATUS_DATA_ERROR)?))
    }

    /// Copy a complete internal file, including extent-backed files. A present empty file is
    /// Some(empty), so callers cannot mistake a corrupt zero-byte hive primary for a missing one.
    pub fn try_file_bytes_owned(&self, path: &str) -> Result<Option<Vec<u8>>, u32> {
        let Some(id) = self.optional_file_node(path)? else {
            return Ok(None);
        };
        let node = self.volume.node(id).ok_or(STATUS_DATA_ERROR)?;
        let len = node.data.checked_len(&self.volume.blobs)?;
        let mut bytes = Vec::new();
        bytes
            .try_reserve_exact(len)
            .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
        bytes.resize(len, 0);
        if node.data.read_into(&self.volume.blobs, 0, &mut bytes) != len {
            return Err(STATUS_DATA_ERROR);
        }
        Ok(Some(bytes))
    }
}

impl FileData {
    pub(super) fn checked_len(&self, blobs: &[Vec<u8>]) -> Result<usize, u32> {
        match self {
            Self::Bytes(bytes) => Ok(bytes.len()),
            Self::Extents(extents) => extents.iter().try_fold(0usize, |total, extent| {
                if extent.blob != ZERO_EXTENT_BLOB {
                    let blob = blobs.get(extent.blob).ok_or(STATUS_DATA_ERROR)?;
                    let end = extent
                        .offset
                        .checked_add(extent.len)
                        .ok_or(STATUS_DATA_ERROR)?;
                    if end > blob.len() {
                        return Err(STATUS_DATA_ERROR);
                    }
                }
                total.checked_add(extent.len).ok_or(STATUS_DATA_ERROR)
            }),
        }
    }
}

#[cfg(test)]
#[path = "optional_file/tests.rs"]
mod tests;
