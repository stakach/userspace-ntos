//! File-backed section admission and exact EOF-bounded page reads.

use crate::{STATUS_INVALID_PAGE_PROTECTION, STATUS_SECTION_TOO_BIG};

pub const STATUS_MAPPED_FILE_SIZE_ZERO: u32 = 0xc000_011e;
pub const STATUS_INVALID_FILE_FOR_SECTION: u32 = 0xc000_0020;
pub const STATUS_IO_DEVICE_ERROR: u32 = 0xc000_0185;
const STATUS_INVALID_PARAMETER: u32 = 0xc000_000d;
const STATUS_ACCESS_DENIED: u32 = 0xc000_0022;
const STATUS_END_OF_FILE: u32 = 0xc000_0011;
pub const DATA_PAGE_SIZE: usize = 0x1000;
/// NT5's data-section extent bound, independent of the size of any individual mapped view.
pub const MAX_DATA_SECTION_SIZE: u64 = (1u64 << 54) - DATA_PAGE_SIZE as u64;

/// NT5 MmMakeFileAccess: private copy-on-write needs no write access to the file.
pub fn data_section_file_access(protection: u32) -> Result<u32, u32> {
    match protection {
        0x02 | 0x08 => Ok(0x01),
        0x04 => Ok(0x03),
        0x10 => Ok(0x20),
        0x20 | 0x80 => Ok(0x21),
        0x40 => Ok(0x23),
        _ => Err(STATUS_INVALID_PAGE_PROTECTION),
    }
}

pub fn check_data_section_file_access(protection: u32, mut granted: u32) -> Result<(), u32> {
    let required = data_section_file_access(protection)?;
    // Expand only the data/execute rights needed by this operation. Generic write does not read.
    if granted & 0x1000_0000 != 0 {
        granted |= 0x23;
    }
    if granted & 0x8000_0000 != 0 {
        granted |= 0x01;
    }
    if granted & 0x4000_0000 != 0 {
        granted |= 0x02;
    }
    if granted & 0x2000_0000 != 0 {
        granted |= 0x20;
    }
    if granted & required != required {
        return Err(STATUS_ACCESS_DENIED);
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DataSectionFileInfo {
    pub end_of_file: u64,
    pub is_directory: bool,
    pub read_only_volume: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DataSectionFileExtent {
    pub section_size: u64,
    pub file_size: u64,
}

pub trait DataSectionFileIo {
    fn query_file(&mut self) -> Result<DataSectionFileInfo, u32>;
    fn extend_file(&mut self, size: u64) -> Result<(), u32>;
}

/// What a data section over a file needs before it can be published (NT5 MmCreateSection,
/// creasect.c): the file already covers the section, or the file must first grow to it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DataSectionFilePlan {
    Ready(DataSectionFileExtent),
    /// `FsRtlSetFileSize` to `section_size`, then [`complete_data_section_extension`].
    Extend { section_size: u64 },
}

/// Size a data section against the file's queried metadata without any file effect.
pub fn plan_data_section_file(
    maximum_size: u64,
    protection: u32,
    granted_access: u32,
    info: DataSectionFileInfo,
) -> Result<DataSectionFilePlan, u32> {
    check_data_section_file_access(protection, granted_access)?;
    if info.is_directory {
        return Err(STATUS_INVALID_FILE_FOR_SECTION);
    }
    if info.read_only_volume && matches!(protection, 0x04 | 0x40) {
        return Err(0xc000_00a2); // STATUS_MEDIA_WRITE_PROTECTED
    }
    if info.end_of_file > MAX_DATA_SECTION_SIZE {
        return Err(STATUS_SECTION_TOO_BIG);
    }
    let section_size = if maximum_size == 0 {
        info.end_of_file
    } else {
        maximum_size
    };
    if section_size == 0 {
        return Err(STATUS_MAPPED_FILE_SIZE_ZERO);
    }
    if section_size > MAX_DATA_SECTION_SIZE && section_size <= i64::MAX as u64 {
        return Err(STATUS_SECTION_TOO_BIG);
    }
    if section_size <= info.end_of_file {
        return Ok(DataSectionFilePlan::Ready(DataSectionFileExtent {
            section_size,
            file_size: info.end_of_file,
        }));
    }
    // A section larger than its file needs page-write protection (MmCreateSection).
    if !matches!(protection, 0x04 | 0x40) {
        return Err(STATUS_SECTION_TOO_BIG);
    }
    if section_size > i64::MAX as u64 {
        return Err(STATUS_INVALID_PARAMETER);
    }
    Ok(DataSectionFilePlan::Extend { section_size })
}

/// The file's metadata after its filesystem accepted the new end of file.
pub fn complete_data_section_extension(
    section_size: u64,
    info: DataSectionFileInfo,
) -> Result<DataSectionFileExtent, u32> {
    if info.is_directory
        || info.read_only_volume
        || info.end_of_file < section_size
        || info.end_of_file > MAX_DATA_SECTION_SIZE
    {
        return Err(STATUS_IO_DEVICE_ERROR);
    }
    Ok(DataSectionFileExtent {
        section_size,
        file_size: info.end_of_file,
    })
}

/// Complete real file sizing before the caller can publish a section object or retain its backing.
pub fn prepare_data_section_file(
    maximum_size: u64,
    protection: u32,
    granted_access: u32,
    io: &mut impl DataSectionFileIo,
) -> Result<DataSectionFileExtent, u32> {
    check_data_section_file_access(protection, granted_access)?;
    let info = io.query_file()?;
    match plan_data_section_file(maximum_size, protection, granted_access, info)? {
        DataSectionFilePlan::Ready(extent) => Ok(extent),
        DataSectionFilePlan::Extend { section_size } => {
            io.extend_file(section_size)?;
            complete_data_section_extension(section_size, io.query_file()?)
        }
    }
}

pub trait DataSectionReadIo {
    /// Return actual accepted bytes. Only a complete successful prefix may become a resident page.
    fn read(&mut self, offset: u64, output: &mut [u8]) -> (u32, usize);
}

/// Immutable EOF-bounded work that can outlive a pending provider read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DataSectionPageRead {
    offset: u64,
    length: usize,
}

/// A bounded sequential read that stages complete pages before any frame is published.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DataSectionReadWindow {
    offset: u64,
    length: usize,
    pages: usize,
}

impl DataSectionReadWindow {
    pub const fn offset(self) -> u64 { self.offset }
    pub const fn length(self) -> usize { self.length }
    pub const fn pages(self) -> usize { self.pages }
    pub const fn capacity(self) -> usize { self.pages * DATA_PAGE_SIZE }

    /// Select a complete page only from a fully staged window. The final
    /// page's bytes beyond EOF have already been zeroed by `complete`.
    pub fn page_bytes(self, page_index: u64, staged: &[u8]) -> Option<&[u8]> {
        if staged.len() != self.capacity() {
            return None;
        }
        let index = usize::try_from(page_index.checked_sub(self.offset / DATA_PAGE_SIZE as u64)?).ok()?;
        if index >= self.pages {
            return None;
        }
        let start = index * DATA_PAGE_SIZE;
        staged.get(start..start + DATA_PAGE_SIZE)
    }

    /// Bound one retained output copy to both the planned read and the caller's scratch.
    pub fn next_copy_len(self, copied: usize, scratch_capacity: usize) -> Option<usize> {
        if copied >= self.length || scratch_capacity == 0 { return None; }
        Some((self.length - copied).min(scratch_capacity))
    }

    pub fn complete(self, status: u32, read: usize, output: &mut [u8]) -> Result<(), u32> {
        if status != 0 { return Err(status); }
        if read != self.length || output.len() != self.capacity() {
            return Err(STATUS_IO_DEVICE_ERROR);
        }
        output[self.length..].fill(0);
        Ok(())
    }

    pub const fn from_page(plan: DataSectionPageRead) -> Self {
        Self { offset: plan.offset, length: plan.length, pages: 1 }
    }
}

/// The most pages of one window: 128 KB, which a disk takes in one request.
pub const MAX_DATA_READ_WINDOW_PAGES: usize = 32;

pub fn plan_data_section_read_window(
    page_index: u64,
    section_size: u64,
    file_size: u64,
    max_pages: usize,
) -> Result<DataSectionReadWindow, u32> {
    let first = plan_data_section_page_read(page_index, section_size, file_size)?;
    if max_pages == 0 || max_pages > MAX_DATA_READ_WINDOW_PAGES {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let section_pages = section_size.div_ceil(DATA_PAGE_SIZE as u64);
    let file_pages = file_size.div_ceil(DATA_PAGE_SIZE as u64);
    let pages = (section_pages - page_index)
        .min(file_pages - page_index)
        .min(max_pages as u64) as usize;
    let length = (file_size - first.offset())
        .min((pages * DATA_PAGE_SIZE) as u64) as usize;
    Ok(DataSectionReadWindow { offset: first.offset(), length, pages })
}

impl DataSectionPageRead {
    pub const fn offset(self) -> u64 {
        self.offset
    }

    pub const fn length(self) -> usize {
        self.length
    }

    /// A failed or short provider completion must not publish this page as resident.
    pub fn complete(
        self,
        status: u32,
        read: usize,
        output: &mut [u8; DATA_PAGE_SIZE],
    ) -> Result<(), u32> {
        if status != 0 {
            return Err(status);
        }
        if read != self.length {
            return Err(STATUS_IO_DEVICE_ERROR);
        }
        output[self.length..].fill(0);
        Ok(())
    }
}

/// A whole page past current EOF is an error, not an anonymous zero-page fallback.
pub fn plan_data_section_page_read(
    page_index: u64,
    section_size: u64,
    file_size: u64,
) -> Result<DataSectionPageRead, u32> {
    let offset = page_index
        .checked_mul(DATA_PAGE_SIZE as u64)
        .filter(|offset| *offset < section_size)
        .ok_or(crate::STATUS_INVALID_VIEW_SIZE)?;
    let length = file_size
        .checked_sub(offset)
        .filter(|length| *length != 0)
        .ok_or(STATUS_END_OF_FILE)?
        .min(DATA_PAGE_SIZE as u64) as usize;
    Ok(DataSectionPageRead { offset, length })
}

/// Read the file prefix exactly; zero only the remainder of its final partial page.
pub fn read_data_section_page(
    page_index: u64,
    section_size: u64,
    file_size: u64,
    output: &mut [u8; DATA_PAGE_SIZE],
    io: &mut impl DataSectionReadIo,
) -> Result<(), u32> {
    let plan = plan_data_section_page_read(page_index, section_size, file_size)?;
    output.fill(0);
    let (status, read) = io.read(plan.offset, &mut output[..plan.length]);
    plan.complete(status, read, output)
}

#[cfg(test)]
#[path = "data_section_tests.rs"]
mod tests;
