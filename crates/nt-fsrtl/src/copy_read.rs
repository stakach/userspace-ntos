//! `FsRtlCopyRead`: may a read be answered from the cache at once?

pub const STATUS_END_OF_FILE: i32 = 0xC000_0011_u32 as i32;

/// The part of `FSRTL_COMMON_FCB_HEADER` this decision needs.
#[derive(Clone, Copy, Debug)]
pub struct FcbHeader {
    pub fast_io: u8,
    pub resource: u64,
    pub file_size: i64,
}

const HEADER_IS_FAST_IO_POSSIBLE: usize = 0x05;
const HEADER_RESOURCE: usize = 0x08;
const HEADER_FILE_SIZE: usize = 0x20;
const FAST_IO_IS_NOT_POSSIBLE: u8 = 0;
const FAST_IO_IS_QUESTIONABLE: u8 = 2;

impl FcbHeader {
    pub unsafe fn read(header: *const u8) -> Self {
        unsafe {
            Self {
                fast_io: header.add(HEADER_IS_FAST_IO_POSSIBLE).read(),
                resource: header.add(HEADER_RESOURCE).cast::<u64>().read_unaligned(),
                file_size: header.add(HEADER_FILE_SIZE).cast::<i64>().read_unaligned(),
            }
        }
    }

    /// `FastIoIsQuestionable`: the file system's `FastIoCheckIfPossible` decides.
    pub fn must_ask(&self) -> bool {
        self.fast_io == FAST_IO_IS_QUESTIONABLE
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CopyRead {
    /// The caller sends an IRP instead.
    Refused,
    EndOfFile,
    /// Copy this many bytes.
    Copy(u32),
}

/// With the header's resource held. `length` is not zero and `offset + length` does not overflow.
pub fn plan(header: &FcbHeader, cached: bool, offset: i64, length: u32) -> CopyRead {
    if !cached || header.fast_io == FAST_IO_IS_NOT_POSSIBLE {
        return CopyRead::Refused;
    }
    if offset >= header.file_size {
        return CopyRead::EndOfFile;
    }
    let left = header.file_size - offset;
    CopyRead::Copy(u32::try_from(left).map_or(length, |left| left.min(length)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn header(fast_io: u8, file_size: i64) -> FcbHeader {
        let mut bytes = [0xaa_u8; 0x30];
        bytes[5] = fast_io;
        bytes[8..16].copy_from_slice(&0x1234_u64.to_le_bytes());
        bytes[0x20..0x28].copy_from_slice(&file_size.to_le_bytes());
        // SAFETY: the array covers the header.
        unsafe { FcbHeader::read(bytes.as_ptr()) }
    }

    #[test]
    fn the_header_is_read_at_its_wdk_offsets() {
        let read = header(2, 77);
        assert_eq!(
            (read.fast_io, read.resource, read.file_size),
            (2, 0x1234, 77)
        );
        assert!(read.must_ask());
        assert!(!header(1, 77).must_ask());
    }

    #[test]
    fn a_read_needs_a_cache_and_the_file_systems_consent() {
        assert_eq!(plan(&header(1, 100), false, 0, 10), CopyRead::Refused);
        assert_eq!(plan(&header(0, 100), true, 0, 10), CopyRead::Refused);
        assert_eq!(plan(&header(2, 100), true, 0, 10), CopyRead::Copy(10));
    }

    #[test]
    fn a_read_stops_at_the_end_of_the_file() {
        let file = header(1, 100);
        assert_eq!(plan(&file, true, 95, 10), CopyRead::Copy(5));
        assert_eq!(plan(&file, true, 90, 10), CopyRead::Copy(10));
        assert_eq!(plan(&file, true, 100, 1), CopyRead::EndOfFile);
        assert_eq!(
            plan(&header(1, i64::MAX), true, 0, u32::MAX),
            CopyRead::Copy(u32::MAX)
        );
    }
}
