//! What the section tables hold of each file: the part of NT's `SECTION_OBJECT_POINTERS` that a
//! file system asks about before it truncates, overwrites or deletes a file.
//!
//! The section tables own the sections. They write their answer here whenever it changes, so a
//! file system can ask while a table is busy.
use alloc::vec::Vec;
use core::cell::RefCell;

use crate::SectionFileIdentity;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ImageUse {
    #[default]
    None,
    /// Nobody maps the image; its pages are only kept for the next user.
    Kept,
    InUse,
}

/// `MMFLUSH_TYPE`
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FlushFor {
    Write,
    Delete,
}

struct Row {
    file: SectionFileIdentity,
    /// Size of the data segment while a user section of it lives.
    data_extent: Option<u64>,
    image: ImageUse,
    /// The file may have changed since the kept image was read.
    image_outdated: bool,
}

pub struct FileSectionUse {
    rows: RefCell<Vec<Row>>,
}

impl Default for FileSectionUse {
    fn default() -> Self {
        Self::new()
    }
}

impl FileSectionUse {
    pub const fn new() -> Self {
        Self { rows: RefCell::new(Vec::new()) }
    }

    /// Make room for one more file, before a table changes anything.
    pub(crate) fn reserve(&self) -> bool {
        self.rows.borrow_mut().try_reserve(1).is_ok()
    }

    fn update(&self, file: SectionFileIdentity, change: impl FnOnce(&mut Row)) {
        let mut rows = self.rows.borrow_mut();
        let index = rows.iter().position(|row| row.file == file).unwrap_or_else(|| {
            rows.push(Row { file, data_extent: None, image: ImageUse::None, image_outdated: false });
            rows.len() - 1
        });
        change(&mut rows[index]);
        if rows[index].data_extent.is_none() && rows[index].image == ImageUse::None {
            rows.swap_remove(index);
        }
    }

    pub(crate) fn set_data(&self, file: SectionFileIdentity, extent: Option<u64>) {
        self.update(file, |row| row.data_extent = extent);
    }

    pub(crate) fn set_image(&self, file: SectionFileIdentity, image: ImageUse) {
        self.update(file, |row| {
            row.image = image;
            row.image_outdated &= image != ImageUse::None;
        });
    }

    /// `MmFlushImageSection`: false while somebody uses the image or, for a delete, maps the
    /// file's data. An image that is only kept will not be used again.
    pub fn flush_image(&self, file: SectionFileIdentity, purpose: FlushFor) -> bool {
        let mut rows = self.rows.borrow_mut();
        let Some(row) = rows.iter_mut().find(|row| row.file == file) else {
            return true;
        };
        if row.image == ImageUse::InUse
            || (purpose == FlushFor::Delete && row.data_extent.is_some())
        {
            return false;
        }
        row.image_outdated = row.image == ImageUse::Kept;
        true
    }

    /// `MmCanFileBeTruncated`: whether the file may be cut to `size` bytes.
    pub fn can_be_truncated(&self, file: SectionFileIdentity, size: u64) -> bool {
        self.flush_image(file, FlushFor::Write)
            && !self
                .rows
                .borrow()
                .iter()
                .any(|row| row.file == file && row.data_extent.is_some_and(|mapped| size < mapped))
    }

    /// The kept image of `file` must be dropped before its next use.
    pub fn image_outdated(&self, file: SectionFileIdentity) -> bool {
        self.rows.borrow().iter().any(|row| row.file == file && row.image_outdated)
    }
}

#[cfg(test)]
#[path = "file_section_use_tests.rs"]
mod tests;
