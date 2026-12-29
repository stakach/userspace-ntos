//! What the memory manager must allow before a file is truncated, overwritten or deleted.

use super::file_create::PreparedCreate;
use super::*;

/// The memory manager's answers about one file, named by its stable file id.
pub trait FileSectionChecks {
    /// `MmCanFileBeTruncated`
    fn can_be_truncated(&self, file_id: u64, size: u64) -> bool;
    /// `MmFlushImageSection(MmFlushForWrite)`
    fn image_free_for_write(&self, file_id: u64) -> bool;
    /// `MmFlushImageSection(MmFlushForDelete)`
    fn free_for_delete(&self, file_id: u64) -> bool;
}

/// CREATE of an existing file: whoever may write or will delete needs its image free, and an
/// overwrite cuts it to nothing.
pub fn admit_create_over_sections(
    checks: &dyn FileSectionChecks,
    file_id: u64,
    share: FileShareAccess,
    overwrites: bool,
    options: u32,
) -> Result<(), u32> {
    let delete_on_close = options & FILE_DELETE_ON_CLOSE != 0;
    if (share.writes_data() || delete_on_close) && !checks.image_free_for_write(file_id) {
        return Err(if delete_on_close { STATUS_CANNOT_DELETE } else { STATUS_SHARING_VIOLATION });
    }
    if overwrites && !checks.can_be_truncated(file_id, 0) {
        return Err(STATUS_USER_MAPPED_FILE);
    }
    Ok(())
}

/// `NtSetInformationFile` of a class that cuts or deletes the file.
pub fn admit_set_over_sections(
    checks: &dyn FileSectionChecks,
    file_id: u64,
    class: u32,
    data: &[u8],
) -> Result<(), u32> {
    match class {
        FILE_END_OF_FILE_INFORMATION | FILE_ALLOCATION_INFORMATION => {
            let size = data.first_chunk().map(|bytes| u64::from_le_bytes(*bytes));
            if size.is_some_and(|size| !checks.can_be_truncated(file_id, size)) {
                return Err(STATUS_USER_MAPPED_FILE);
            }
        }
        FILE_DISPOSITION_INFORMATION | FILE_DISPOSITION_INFORMATION_EX => {
            let extended = class == FILE_DISPOSITION_INFORMATION_EX;
            let deletes = data.first().is_some_and(|&first| match extended {
                true => u32::from(first) & FILE_DISPOSITION_DELETE != 0,
                false => first != 0,
            });
            if deletes && !checks.free_for_delete(file_id) {
                return Err(STATUS_CANNOT_DELETE);
            }
        }
        _ => {}
    }
    Ok(())
}

impl FileSystem {
    /// Ask `checks` from now on. Without it no file counts as mapped.
    pub fn set_section_checks(&mut self, checks: &'static dyn FileSectionChecks) {
        self.section_checks = Some(checks);
    }

    /// The checks with the file they are for. A directory has no sections.
    fn sections_of(&self, node_id: u64) -> Option<(&'static dyn FileSectionChecks, u64)> {
        let node = self.volume.node(node_id).filter(|node| !node.is_dir)?;
        Some((self.section_checks?, node.file_id))
    }

    pub(super) fn check_create_sections(
        &self,
        plan: &PreparedCreate,
        share: FileShareAccess,
        options: u32,
    ) -> Result<(), u32> {
        let PreparedCreate::Existing { node, information, .. } = plan else {
            return Ok(());
        };
        let Some((checks, file_id)) = self.sections_of(*node) else {
            return Ok(());
        };
        let overwrites = matches!(*information, FILE_OVERWRITTEN | FILE_SUPERSEDED);
        admit_create_over_sections(checks, file_id, share, overwrites, options)
    }

    /// A smaller end of file or allocation.
    pub(super) fn check_truncation(&self, node_id: u64, size: u64) -> Result<(), u32> {
        let length = self.volume.node(node_id).map_or(0, |node| node.data.len(&self.volume.blobs) as u64);
        match self.sections_of(node_id) {
            Some((checks, file_id)) if size < length && !checks.can_be_truncated(file_id, size) => {
                Err(STATUS_USER_MAPPED_FILE)
            }
            _ => Ok(()),
        }
    }

    pub(super) fn free_for_delete(&self, node_id: u64) -> bool {
        self.sections_of(node_id).is_none_or(|(checks, file_id)| checks.free_for_delete(file_id))
    }
}

#[cfg(test)]
#[path = "file_sections_tests.rs"]
mod tests;
