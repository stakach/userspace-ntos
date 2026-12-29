//! `FsRtlCopyRead`, `FsRtlCopyWrite` and their MDL forms: may the cache serve a request at once?

pub const STATUS_END_OF_FILE: i32 = 0xC000_0011_u32 as i32;

/// The part of `FSRTL_COMMON_FCB_HEADER` these decisions need.
#[derive(Clone, Copy, Debug)]
pub struct FcbHeader {
    pub fast_io: u8,
    pub resource: u64,
    /// Zero when the file system has none.
    pub paging_io_resource: u64,
    pub allocation_size: i64,
    pub file_size: i64,
    pub valid_data_length: i64,
}

const HEADER_IS_FAST_IO_POSSIBLE: usize = 0x05;
const HEADER_RESOURCE: usize = 0x08;
const HEADER_PAGING_IO_RESOURCE: usize = 0x10;
const HEADER_ALLOCATION_SIZE: usize = 0x18;
pub const HEADER_FILE_SIZE: usize = 0x20;
const HEADER_VALID_DATA_LENGTH: usize = 0x28;
/// A write may leave a hole of less than this behind the valid data; it is zeroed.
const MAXIMUM_HOLE: i64 = 0x2000;
/// The write offset that means the end of the file.
pub const APPEND: i64 = -1;
const FAST_IO_IS_NOT_POSSIBLE: u8 = 0;
const FAST_IO_IS_QUESTIONABLE: u8 = 2;

impl FcbHeader {
    pub unsafe fn read(header: *const u8) -> Self {
        unsafe {
            Self {
                fast_io: header.add(HEADER_IS_FAST_IO_POSSIBLE).read(),
                resource: header.add(HEADER_RESOURCE).cast::<u64>().read_unaligned(),
                paging_io_resource: header
                    .add(HEADER_PAGING_IO_RESOURCE)
                    .cast::<u64>()
                    .read_unaligned(),
                allocation_size: header
                    .add(HEADER_ALLOCATION_SIZE)
                    .cast::<i64>()
                    .read_unaligned(),
                file_size: header.add(HEADER_FILE_SIZE).cast::<i64>().read_unaligned(),
                valid_data_length: header
                    .add(HEADER_VALID_DATA_LENGTH)
                    .cast::<i64>()
                    .read_unaligned(),
            }
        }
    }

    /// With the header's locks held.
    pub unsafe fn store_sizes(header: *mut u8, file_size: i64, valid_data_length: i64) {
        unsafe {
            header
                .add(HEADER_FILE_SIZE)
                .cast::<i64>()
                .write_unaligned(file_size);
            header
                .add(HEADER_VALID_DATA_LENGTH)
                .cast::<i64>()
                .write_unaligned(valid_data_length);
        }
    }

    /// Whether a write changes neither size, so that others may use the file meanwhile.
    pub fn write_is_inside(&self, offset: i64, length: u32) -> bool {
        offset >= 0
            && offset
                .checked_add(i64::from(length))
                .is_some_and(|end| end <= self.valid_data_length)
    }

    /// `FastIoIsQuestionable`: the file system's `FastIoCheckIfPossible` decides.
    pub fn must_ask(&self) -> bool {
        self.fast_io == FAST_IO_IS_QUESTIONABLE
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FastRead {
    /// The caller sends an IRP instead.
    Refused,
    EndOfFile,
    /// Copy this many bytes.
    Copy(u32),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FastWrite {
    pub offset: i64,
    pub end: i64,
    /// Zero from here to `offset` first.
    pub zero_from: Option<i64>,
    /// The file grows to `end`.
    pub extends: bool,
}

/// With the header's resource held, exclusively unless the write is inside. `length` is not
/// zero. `None` when the caller sends an IRP instead.
pub fn plan_write(header: &FcbHeader, cached: bool, offset: i64, length: u32) -> Option<FastWrite> {
    let offset = match offset {
        APPEND => header.file_size,
        offset => offset,
    };
    let end = offset.checked_add(i64::from(length))?;
    let valid = header.valid_data_length;
    let allowed = cached
        && header.fast_io != FAST_IO_IS_NOT_POSSIBLE
        && offset >= 0
        && end <= header.allocation_size
        && offset < valid.saturating_add(MAXIMUM_HOLE);
    allowed.then_some(FastWrite {
        offset,
        end,
        zero_from: (offset > valid).then_some(valid),
        extends: end > header.file_size,
    })
}

/// With the header's resource held. `length` is not zero and `offset + length` does not overflow.
pub fn plan_read(header: &FcbHeader, cached: bool, offset: i64, length: u32) -> FastRead {
    if !cached || header.fast_io == FAST_IO_IS_NOT_POSSIBLE {
        return FastRead::Refused;
    }
    if offset >= header.file_size {
        return FastRead::EndOfFile;
    }
    let left = header.file_size - offset;
    FastRead::Copy(u32::try_from(left).map_or(length, |left| left.min(length)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn header(fast_io: u8, file_size: i64) -> FcbHeader {
        let mut bytes = [0xaa_u8; 0x30];
        bytes[5] = fast_io;
        bytes[8..16].copy_from_slice(&0x1234_u64.to_le_bytes());
        bytes[0x10..0x18].copy_from_slice(&0x5678_u64.to_le_bytes());
        bytes[0x18..0x20].copy_from_slice(&0x3000_i64.to_le_bytes());
        bytes[0x20..0x28].copy_from_slice(&file_size.to_le_bytes());
        bytes[0x28..0x30].copy_from_slice(&50_i64.to_le_bytes());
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
        assert_eq!(
            (
                read.paging_io_resource,
                read.allocation_size,
                read.valid_data_length
            ),
            (0x5678, 0x3000, 50)
        );
        assert!(read.must_ask());
        assert!(!header(1, 77).must_ask());
    }

    #[test]
    fn a_read_needs_a_cache_and_the_file_systems_consent() {
        assert_eq!(plan_read(&header(1, 100), false, 0, 10), FastRead::Refused);
        assert_eq!(plan_read(&header(0, 100), true, 0, 10), FastRead::Refused);
        assert_eq!(plan_read(&header(2, 100), true, 0, 10), FastRead::Copy(10));
    }

    #[test]
    fn a_read_stops_at_the_end_of_the_file() {
        let file = header(1, 100);
        assert_eq!(plan_read(&file, true, 95, 10), FastRead::Copy(5));
        assert_eq!(plan_read(&file, true, 90, 10), FastRead::Copy(10));
        assert_eq!(plan_read(&file, true, 100, 1), FastRead::EndOfFile);
        assert_eq!(
            plan_read(&header(1, i64::MAX), true, 0, u32::MAX),
            FastRead::Copy(u32::MAX)
        );
    }

    #[test]
    fn the_sizes_are_written_where_they_are_read() {
        let mut bytes = [0xaa_u8; 0x30];
        // SAFETY: the array covers the header.
        let read = unsafe {
            FcbHeader::store_sizes(bytes.as_mut_ptr(), 9, 8);
            FcbHeader::read(bytes.as_ptr())
        };
        assert_eq!((read.file_size, read.valid_data_length), (9, 8));
        assert!(bytes[..0x20].iter().all(|byte| *byte == 0xaa));
    }

    fn write(offset: i64, end: i64, zero_from: Option<i64>, extends: bool) -> Option<FastWrite> {
        Some(FastWrite {
            offset,
            end,
            zero_from,
            extends,
        })
    }

    #[test]
    fn a_write_needs_a_cache_consent_and_allocated_space() {
        assert_eq!(plan_write(&header(1, 100), false, 0, 10), None);
        assert_eq!(plan_write(&header(0, 100), true, 0, 10), None);
        let file = header(1, 0x3000);
        assert_eq!(plan_write(&file, true, 0x10, 0x2ff1), None);
        assert_eq!(
            plan_write(&file, true, 0x10, 0x2ff0),
            write(0x10, 0x3000, None, false)
        );
        assert_eq!(plan_write(&file, true, -2, 10), None);
        assert_eq!(plan_write(&file, true, i64::MAX, 10), None);
    }

    #[test]
    fn a_write_may_grow_the_file_and_leave_a_small_hole() {
        let file = header(1, 77); // valid up to 50
        assert_eq!(plan_write(&file, true, 40, 37), write(40, 77, None, false));
        assert_eq!(plan_write(&file, true, 50, 28), write(50, 78, None, true));
        assert_eq!(
            plan_write(&file, true, 60, 5),
            write(60, 65, Some(50), false)
        );
        let last = 50 + 0x2000 - 1;
        assert_eq!(
            plan_write(&file, true, last, 1),
            write(last, last + 1, Some(50), true)
        );
        assert_eq!(plan_write(&file, true, last + 1, 1), None);
        assert_eq!(
            plan_write(&file, true, APPEND, 3),
            write(77, 80, Some(50), true)
        );
    }

    #[test]
    fn only_a_write_inside_the_valid_data_shares_the_file() {
        let file = header(1, 77);
        assert!(file.write_is_inside(40, 10));
        assert!(!file.write_is_inside(40, 11));
        assert!(!file.write_is_inside(APPEND, 1));
        assert!(!file.write_is_inside(i64::MAX, 1));
    }
}
