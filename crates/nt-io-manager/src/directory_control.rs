//! Typed `IRP_MJ_DIRECTORY_CONTROL` query and notification parameters.

use alloc::vec::Vec;

use nt_status::NtStatus;
use nt_types::{AccessMask, UnicodeString};

use crate::{IoParameters, IrpProjection, StackFlags};

pub const IRP_MN_QUERY_DIRECTORY: u8 = 0x01;
pub const IRP_MN_NOTIFY_CHANGE_DIRECTORY: u8 = 0x02;
pub const SL_WATCH_TREE: u8 = 0x01;

pub const FILE_NOTIFY_VALID_MASK: u32 = 0x0000_0fff;
const FILE_LIST_DIRECTORY: u32 = 0x0000_0001;

#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct DirectoryNotifyParameters {
    pub length: u32,
    pub completion_filter: u32,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DirectoryQueryParameters {
    pub length: u32,
    pub information_class: u32,
    pub file_index: u32,
    pub pattern: Option<UnicodeString>,
}

/// `UNICODE_STRING` on x64: Length, MaximumLength, Buffer at 8.
const UNICODE_STRING_SIZE: usize = 16;

impl DirectoryQueryParameters {
    /// The pattern as NT hands it to a driver: a `UNICODE_STRING` with its characters behind it
    /// (`NtQueryDirectoryFile`). The receiver binds the pointer with [`bind_query_pattern`].
    pub fn pattern_image(&self) -> Option<Vec<u8>> {
        let units = self.pattern.as_ref()?.as_units();
        let bytes = u16::try_from(units.len() * 2)
            .expect("an admitted pattern is at most MAX_DIRECTORY_NAME characters");
        let mut image = alloc::vec![0; UNICODE_STRING_SIZE];
        image[..2].copy_from_slice(&bytes.to_le_bytes());
        image[2..4].copy_from_slice(&bytes.to_le_bytes());
        image.extend(units.iter().flat_map(|unit| unit.to_le_bytes()));
        Some(image)
    }
}

/// Let a received pattern's `Buffer` name the characters behind it, now that the image is at
/// `address`. False when the image is not one whole pattern.
#[must_use]
pub fn bind_query_pattern(image: &mut [u8], address: u64) -> bool {
    let Some(characters) = image.len().checked_sub(UNICODE_STRING_SIZE) else {
        return false;
    };
    let length = u16::from_le_bytes([image[0], image[1]]);
    let maximum = u16::from_le_bytes([image[2], image[3]]);
    let Some(buffer) = address.checked_add(UNICODE_STRING_SIZE as u64) else {
        return false;
    };
    if usize::from(length) != characters || length % 2 != 0 || maximum != length {
        return false;
    }
    image[8..16].copy_from_slice(&buffer.to_le_bytes());
    true
}

pub fn valid_directory_query_parameters(parameters: &DirectoryQueryParameters) -> bool {
    parameters
        .pattern
        .as_ref()
        .is_none_or(|pattern| pattern.as_units().len() <= nt_fs::MAX_DIRECTORY_NAME)
}

pub const fn valid_directory_notify_parameters(parameters: DirectoryNotifyParameters) -> bool {
    parameters.completion_filter != 0 && parameters.completion_filter & !FILE_NOTIFY_VALID_MASK == 0
}

pub fn directory_notify_access_granted(granted: AccessMask) -> bool {
    granted.contains(AccessMask::GENERIC_ALL)
        || granted.contains(AccessMask::GENERIC_READ)
        || granted.bits() & FILE_LIST_DIRECTORY != 0
}

/// `SL_QUERY_DIRECTORY_MASK`.
const CALLER_QUERY_FLAGS: StackFlags = StackFlags::RESTART_SCAN
    .union(StackFlags::RETURN_SINGLE_ENTRY)
    .union(StackFlags::RETURN_ON_DISK_ENTRIES_ONLY)
    .union(StackFlags::NO_CURSOR_UPDATE);

/// Every flag that an `IRP_MN_QUERY_DIRECTORY` stack location may carry.
pub(crate) const QUERY_DIRECTORY_STACK_FLAGS: StackFlags =
    CALLER_QUERY_FLAGS.union(StackFlags::INDEX_SPECIFIED);

/// The stack flags for the `QueryFlags` of `NtQueryDirectoryFileEx`, which have the same values.
/// `None` for a flag outside `SL_QUERY_DIRECTORY_MASK`: a position means something else in every
/// file system, so only a request made in the kernel may name one.
pub fn directory_query_flags(query_flags: u32) -> Option<StackFlags> {
    let flags = StackFlags::from_bits(u8::try_from(query_flags).ok()?)?;
    CALLER_QUERY_FLAGS.contains(flags).then_some(flags)
}

/// An admitted `IRP_MN_QUERY_DIRECTORY` on a directory File. A filesystem keeps this owned
/// request across a pending completion and runs it against the File's own cursor.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DirectoryQueryRequest {
    parameters: DirectoryQueryParameters,
    return_single_entry: bool,
    restart_scan: bool,
    updates_cursor: bool,
}

impl DirectoryQueryRequest {
    /// Admit the exact stack location. Positional (`SL_INDEX_SPECIFIED`) queries are refused
    /// until seek semantics exist; no part of the request is synthesized.
    pub fn admit(
        irp: &IrpProjection,
        is_directory: bool,
        granted_access: u32,
        system_buffer_len: usize,
    ) -> Result<Self, NtStatus> {
        if !is_directory {
            return Err(NtStatus::INVALID_DEVICE_REQUEST);
        }
        if !directory_notify_access_granted(AccessMask::from_bits_retain(granted_access)) {
            return Err(NtStatus::ACCESS_DENIED);
        }
        let IoParameters::QueryDirectory(parameters) = &irp.parameters else {
            return Err(NtStatus::INVALID_PARAMETER);
        };
        if irp.minor != IRP_MN_QUERY_DIRECTORY {
            return Err(NtStatus::INVALID_DEVICE_REQUEST);
        }
        if irp.flags.contains(StackFlags::INDEX_SPECIFIED) || parameters.file_index != 0 {
            return Err(NtStatus::NOT_SUPPORTED);
        }
        if parameters.length as usize > system_buffer_len {
            return Err(NtStatus::INVALID_PARAMETER);
        }
        Ok(Self {
            parameters: parameters.clone(),
            return_single_entry: irp.flags.contains(StackFlags::RETURN_SINGLE_ENTRY),
            restart_scan: irp.flags.contains(StackFlags::RESTART_SCAN),
            updates_cursor: !irp.flags.contains(StackFlags::NO_CURSOR_UPDATE),
        })
    }

    /// The caller's output length; the encoder never writes beyond it.
    pub fn length(&self) -> usize {
        self.parameters.length as usize
    }

    /// Encode the next records of a complete directory listing into `output` and advance the
    /// File's cursor, or read from the start of the directory without it. The returned status and information are the IRP's `IoStatus`.
    pub fn query(
        &self,
        cursor: &mut nt_fs::DirectoryQueryState,
        entries: &[nt_fs::DirectoryEntry],
        output: &mut [u8],
    ) -> nt_fs::DirectoryQueryResult {
        let length = self.length().min(output.len());
        let mut apart = nt_fs::DirectoryQueryState::new();
        let cursor = if self.updates_cursor { cursor } else { &mut apart };
        nt_fs::query_directory(
            cursor,
            entries,
            self.parameters.information_class,
            self.return_single_entry,
            self.parameters.pattern.as_ref().map(|pattern| pattern.as_units()),
            self.restart_scan,
            &mut output[..length],
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_driver_gets_its_pattern_as_one_unicode_string() {
        let query = |pattern: Option<&str>| DirectoryQueryParameters {
            length: 128,
            information_class: nt_fs::FILE_BOTH_DIRECTORY_INFORMATION,
            file_index: 0,
            pattern: pattern.map(UnicodeString::from_str),
        };
        assert_eq!(query(None).pattern_image(), None);
        let mut image = query(Some("*.txt")).pattern_image().unwrap();
        assert_eq!(image.len(), 16 + 10);
        assert_eq!(image[8..16], [0; 8], "a pointer means nothing before it is bound");
        assert!(bind_query_pattern(&mut image, 0x1_0000));
        assert_eq!(image[..4], [10, 0, 10, 0], "Length and MaximumLength");
        assert_eq!(image[8..16], 0x1_0010u64.to_le_bytes());
        assert_eq!(image[16..20], [b'*', 0, b'.', 0]);

        let mut empty = query(Some("")).pattern_image().unwrap();
        assert_eq!(empty.len(), 16);
        assert!(bind_query_pattern(&mut empty, 0x1_0000));

        let mut short = query(Some("*")).pattern_image().unwrap();
        short.pop();
        assert!(!bind_query_pattern(&mut short, 0x1_0000), "Length must match what was sent");
        assert!(!bind_query_pattern(&mut [0; 15], 0x1_0000));
        assert!(!bind_query_pattern(&mut query(Some("*")).pattern_image().unwrap(), u64::MAX));
    }

    #[test]
    fn validates_filter_and_directory_access() {
        assert!(valid_directory_notify_parameters(
            DirectoryNotifyParameters {
                length: 0,
                completion_filter: 1,
            }
        ));
        assert!(!valid_directory_notify_parameters(
            DirectoryNotifyParameters {
                length: 64,
                completion_filter: 0,
            }
        ));
        assert!(!valid_directory_notify_parameters(
            DirectoryNotifyParameters {
                length: 64,
                completion_filter: 0x1000,
            }
        ));
        assert!(directory_notify_access_granted(
            AccessMask::from_bits_retain(FILE_LIST_DIRECTORY)
        ));
        assert!(!directory_notify_access_granted(AccessMask::GENERIC_WRITE));
    }

    #[test]
    fn query_pattern_is_bounded_without_changing_notification_policy() {
        let query = DirectoryQueryParameters {
            length: 512,
            information_class: nt_fs::FILE_BOTH_DIRECTORY_INFORMATION,
            file_index: 4,
            pattern: Some(UnicodeString::from_str("*.dll")),
        };
        assert!(valid_directory_query_parameters(&query));
        let oversized = UnicodeString::from_units(&[b'x' as u16; nt_fs::MAX_DIRECTORY_NAME + 1]);
        assert!(!valid_directory_query_parameters(&DirectoryQueryParameters {
            pattern: Some(oversized),
            ..query
        }));
    }
}
