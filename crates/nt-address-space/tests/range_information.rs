//! `NtSetInformationVirtualMemory` checks, in the order of Wine's `test_prefetch`.

use nt_address_space::range_information::{check_request, MemoryRange, VmInformation};

const INVALID_2: u32 = 0xC000_00F0;
const INVALID_3: u32 = 0xC000_00F1;
const INVALID_4: u32 = 0xC000_00F2;
const INVALID_5: u32 = 0xC000_00F3;
const INVALID_6: u32 = 0xC000_00F4;

#[test]
fn an_unknown_class_is_refused_before_anything_else() {
    for (count, information, length) in [(1, 0, 32), (0, 0, 0), (0, 0x1000, 4)] {
        assert_eq!(check_request(u32::MAX, count, information, length), Err(INVALID_2));
    }
}

#[test]
fn prefetch_arguments_are_checked_from_the_last_to_the_count() {
    assert_eq!(check_request(0, 1, 0, 0), Err(INVALID_5));
    assert_eq!(check_request(0, 0, 0, 0), Err(INVALID_5));
    assert_eq!(check_request(0, 1, 0x1000, 8), Err(INVALID_6));
    assert_eq!(check_request(0, 0, 0x1000, 2), Err(INVALID_6));
    assert_eq!(check_request(0, 0, 0x1000, 4), Err(INVALID_3));
    assert_eq!(check_request(0, 1, 0x1000, 4), Ok(VmInformation::Prefetch));
}

#[test]
fn a_range_may_be_unmapped_but_not_empty() {
    let mut bytes = [0u8; MemoryRange::BYTES];
    assert_eq!(MemoryRange::parse(&bytes), Err(INVALID_4));
    bytes[8..].copy_from_slice(&0x1000u64.to_le_bytes());
    assert_eq!(MemoryRange::parse(&bytes), Ok(MemoryRange { base: 0, size: 0x1000 }));
}
