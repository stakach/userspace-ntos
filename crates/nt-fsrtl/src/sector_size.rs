//! `FILE_FS_SECTOR_SIZE_INFORMATION` from what a storage device says about its sectors.

use core::mem::size_of;

/// `STORAGE_PROPERTY_QUERY` for `StorageAccessAlignmentProperty`.
pub const ALIGNMENT_QUERY: [u32; 3] = [6, 0, 0];
const OFFSET_UNKNOWN: u32 = u32::MAX;
/// NT assumes no larger sector to be written as a whole, however large the device's are.
const LARGEST_EFFECTIVE_SECTOR: u32 = 4096;

/// `STORAGE_ACCESS_ALIGNMENT_DESCRIPTOR`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct AlignmentDescriptor {
    pub version: u32,
    pub size: u32,
    pub bytes_per_cache_line: u32,
    pub cache_alignment_offset: u32,
    pub bytes_per_logical_sector: u32,
    pub bytes_per_physical_sector: u32,
    pub sector_alignment_offset: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SectorSizeInformation {
    pub logical: u32,
    pub physical_for_atomicity: u32,
    pub physical_for_performance: u32,
    pub effective_physical_for_atomicity: u32,
    pub flags: u32,
    pub sector_alignment_offset: u32,
    pub partition_alignment_offset: u32,
}

impl SectorSizeInformation {
    /// A device that does not answer the query has sectors of `device_sector` bytes. Where its
    /// partitions begin is not asked, so no alignment is claimed.
    pub fn new(answer: Option<AlignmentDescriptor>, device_sector: u32) -> Self {
        let answer = answer.filter(|answer| {
            let (logical, physical) = (
                answer.bytes_per_logical_sector,
                answer.bytes_per_physical_sector,
            );
            answer.size as usize >= size_of::<AlignmentDescriptor>()
                && logical.is_power_of_two()
                && physical.is_power_of_two()
                && logical <= physical
        });
        let (logical, physical, offset) = match answer {
            Some(answer) => (
                answer.bytes_per_logical_sector,
                answer.bytes_per_physical_sector,
                answer.sector_alignment_offset,
            ),
            None => (device_sector, device_sector, OFFSET_UNKNOWN),
        };
        Self {
            logical,
            physical_for_atomicity: physical,
            physical_for_performance: physical,
            effective_physical_for_atomicity: physical.min(LARGEST_EFFECTIVE_SECTOR).max(logical),
            flags: 0,
            sector_alignment_offset: offset,
            partition_alignment_offset: OFFSET_UNKNOWN,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sizes_come_from_the_device_or_its_object() {
        let answer = AlignmentDescriptor {
            size: 28,
            bytes_per_logical_sector: 512,
            bytes_per_physical_sector: 8192,
            sector_alignment_offset: 512,
            ..Default::default()
        };
        let known = SectorSizeInformation::new(Some(answer), 2048);
        assert_eq!((known.logical, known.physical_for_atomicity), (512, 8192));
        assert_eq!(known.effective_physical_for_atomicity, 4096);
        assert_eq!(known.sector_alignment_offset, 512);
        let unknown = SectorSizeInformation::new(None, 2048);
        assert_eq!(
            (unknown.logical, unknown.physical_for_performance),
            (2048, 2048)
        );
        assert_eq!(unknown.sector_alignment_offset, u32::MAX);
        for bad in [
            AlignmentDescriptor { size: 27, ..answer },
            AlignmentDescriptor {
                bytes_per_logical_sector: 0,
                ..answer
            },
            AlignmentDescriptor {
                bytes_per_physical_sector: 256,
                ..answer
            },
        ] {
            assert_eq!(SectorSizeInformation::new(Some(bad), 2048), unknown);
        }
    }
}
