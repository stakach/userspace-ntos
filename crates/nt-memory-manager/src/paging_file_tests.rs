extern crate std;

use super::*;
use std::vec::Vec;

const MIB: i64 = 1 << 20;
const PAGE: i64 = 4096;

fn one(minimum: i64, maximum: i64) -> PagingFiles<u32> {
    let mut files = PagingFiles::new();
    files.add(7, PagingFileSizes::new(minimum, maximum).unwrap()).unwrap();
    files
}

#[test]
fn sizes_are_checked_minimum_first() {
    let sizes = |minimum, maximum| PagingFileSizes::new(minimum, maximum).err();
    assert_eq!(sizes(MIB, MIB), None);
    assert_eq!(sizes(MIB - 1, 0), Some(STATUS_INVALID_PARAMETER_2));
    assert_eq!(sizes(-1, MIB), Some(STATUS_INVALID_PARAMETER_2));
    assert_eq!(sizes(i64::MAX, i64::MAX), Some(STATUS_INVALID_PARAMETER_2));
    assert_eq!(sizes(2 * MIB, MIB), Some(STATUS_INVALID_PARAMETER_3));
    assert_eq!(sizes(MIB, i64::MAX), Some(STATUS_INVALID_PARAMETER_3));
}

#[test]
fn every_slot_but_the_header_is_used_once() {
    let mut files = one(MIB, MIB);
    assert_eq!(files.free_pages(), 255);
    let slots: Vec<_> = core::iter::from_fn(|| files.allocate()).collect();
    let mut offsets: Vec<_> = slots.iter().map(|slot| slot.offset()).collect();
    offsets.sort_unstable();
    let expected: Vec<u64> = (1..256).map(|page| page * PAGE as u64).collect();
    assert_eq!(offsets, expected);
    assert!(slots.iter().all(|slot| files.file(*slot) == Some(7)));
    assert_eq!(files.free_pages(), 0);

    files.release(slots[9]).unwrap();
    assert_eq!(files.release(slots[9]), Err(STATUS_INVALID_PARAMETER));
    assert_eq!(files.allocate().map(|slot| slot.offset()), Some(slots[9].offset()));
}

#[test]
fn usage_keeps_its_peak() {
    let mut files = one(MIB, 4 * MIB);
    let slots: Vec<_> = (0..3).filter_map(|_| files.allocate()).collect();
    files.release(slots[0]).unwrap();
    let usage: Vec<_> = files.usage().collect();
    assert_eq!(
        usage,
        [PagingFileUsage { file: 7, size: 256, maximum: 1024, in_use: 2, peak: 3 }]
    );
}

#[test]
fn a_file_grows_to_its_maximum_only_after_the_new_size_is_set() {
    let mut files = one(MIB, MIB + 300 * PAGE);
    while files.allocate().is_some() {}
    let growth = files.growth().unwrap();
    assert_eq!(growth.file(), 7);
    assert_eq!(growth.end_of_file(), 2 * MIB as u64);
    assert!(files.allocate().is_none(), "the file has not grown yet");
    files.commit_growth(growth).unwrap();
    assert_eq!(files.commit_growth(growth), Err(STATUS_INVALID_PARAMETER));
    assert_eq!(files.free_pages(), 256);
    assert_eq!(files.allocate().unwrap().offset(), MIB as u64);
    let growth = files.growth().unwrap();
    assert_eq!(growth.end_of_file(), (MIB + 300 * PAGE) as u64);
    files.commit_growth(growth).unwrap();
    assert!(files.growth().is_none());
}

#[test]
fn there_are_at_most_sixteen_files_and_no_duplicates() {
    let mut files = PagingFiles::new();
    let sizes = PagingFileSizes::new(MIB, MIB).unwrap();
    for file in 0..16 {
        assert!(!files.is_full());
        files.add(file, sizes).unwrap();
    }
    assert!(files.is_full());
    assert_eq!(files.add(16, sizes), Err(STATUS_TOO_MANY_PAGING_FILES));
    let mut files = one(MIB, MIB);
    assert_eq!(files.add(7, sizes), Err(STATUS_INVALID_PARAMETER));
    files.add(8, sizes).unwrap();
    let slots: Vec<_> = core::iter::from_fn(|| files.allocate()).collect();
    let used: Vec<_> = slots.iter().filter_map(|slot| files.file(*slot)).collect();
    assert_eq!(used.iter().filter(|file| **file == 8).count(), 255);
}

#[test]
fn an_existing_file_gets_larger_sizes_but_never_smaller_ones() {
    let mut files = one(2 * MIB, 4 * MIB);
    let extension = |files: &PagingFiles<u32>, minimum, maximum| {
        files.extension(7, PagingFileSizes::new(minimum, maximum).unwrap())
    };
    assert_eq!(extension(&files, MIB, 4 * MIB).err(), Some(STATUS_INVALID_PARAMETER_2));
    assert_eq!(extension(&files, 2 * MIB, 3 * MIB).err(), Some(STATUS_INVALID_PARAMETER_3));
    let growth = extension(&files, 3 * MIB, 8 * MIB).unwrap();
    assert_eq!((growth.file(), growth.end_of_file()), (7, 3 * MIB as u64));
    files.commit_growth(growth).unwrap();
    let usage = files.usage().next().unwrap();
    assert_eq!((usage.size, usage.maximum), (768, 2048));

    // Only the maximum changes when the file is already large enough.
    let growth = extension(&files, 2 * MIB, 9 * MIB).unwrap();
    assert_eq!(growth.end_of_file(), 3 * MIB as u64);
    files.commit_growth(growth).unwrap();
    assert_eq!(files.usage().next().unwrap().maximum, 2304);
}
