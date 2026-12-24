//! `NtAreMappedFilesTheSame`: whether two addresses are views of one file.

use crate::SectionFileIdentity;

pub const STATUS_INVALID_ADDRESS: u32 = 0xC000_0141;
pub const STATUS_CONFLICTING_ADDRESSES: u32 = 0xC000_0018;
pub const STATUS_NOT_SAME_DEVICE: u32 = 0xC000_00D4;

/// A view of a file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MappedFileView {
    pub base: u64,
    pub image: bool,
    /// The file's identity; `None` when it was mapped before its volume had one.
    pub file: Option<SectionFileIdentity>,
}

/// What an address in use belongs to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AddressUse {
    /// Private memory, or a view of the paging file.
    NoFile,
    File(MappedFileView),
}

/// `first` and `second` are the uses of the two addresses, `None` where nothing is allocated.
/// Only an image view can be compared with another view.
pub fn compare_mapped_files(first: Option<AddressUse>, second: Option<AddressUse>) -> Result<(), u32> {
    let (Some(first), Some(second)) = (first, second) else {
        return Err(STATUS_INVALID_ADDRESS);
    };
    let (AddressUse::File(first), AddressUse::File(second)) = (first, second) else {
        return Err(STATUS_CONFLICTING_ADDRESSES);
    };
    let same_file = first.image && first.file.is_some() && first.file == second.file;
    if first.base == second.base || same_file {
        Ok(())
    } else {
        Err(STATUS_NOT_SAME_DEVICE)
    }
}
