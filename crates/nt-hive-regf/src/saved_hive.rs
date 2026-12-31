//! The file a key is restored from (`NtRestoreKey`): a `regf` hive, or the image `NtSaveKey`
//! writes here.

use crate::{RegfHive, RegfHiveImportError};
use alloc::vec::Vec;
use nt_hive_core::{HiveDecodeError, HiveEncodeError, HiveKind};

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum SavedHiveError {
    /// The file has neither format.
    NotRegistryFile,
    /// The file has one of the formats and is damaged.
    Corrupt,
    OutOfMemory,
}

/// The hive in `file` as a hive image, whichever format it was saved in.
pub fn saved_hive_image(file: Vec<u8>) -> Result<Vec<u8>, SavedHiveError> {
    if file.starts_with(b"regf") {
        let hive = RegfHive::new(&file).ok_or(SavedHiveError::Corrupt)?;
        // A subtree import: the copy never becomes a live hive, so it needs no room to grow.
        let (hive, _) =
            crate::try_import_regf_subtree_into_hive(&hive, hive.root(), HiveKind::System)
                .map_err(|error| match error {
                    RegfHiveImportError::OutOfMemory => SavedHiveError::OutOfMemory,
                    _ => SavedHiveError::Corrupt,
                })?;
        return nt_hive_core::try_encode_image(&hive).map_err(|error| match error {
            HiveEncodeError::OutOfMemory | HiveEncodeError::SizeOverflow => {
                SavedHiveError::OutOfMemory
            }
        });
    }
    match nt_hive_core::decode_image(&file) {
        Ok(_) => Ok(file),
        Err(HiveDecodeError::BadMagic) => Err(SavedHiveError::NotRegistryFile),
        // Too short even for the magic.
        Err(HiveDecodeError::Truncated) if file.len() < 8 => Err(SavedHiveError::NotRegistryFile),
        Err(_) => Err(SavedHiveError::Corrupt),
    }
}
