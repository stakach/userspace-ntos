//! `ZeroBits` of the x64 services (`references/wine/dlls/ntdll/tests/virtual.c`,
//! `test_NtAllocateVirtualMemory` and `test_NtMapViewOfSection`).

use nt_address_space::zero_bits::{highest_address, placement};
use nt_address_space::{
    validate_allocate_parameters, MEM_COMMIT, MEM_RESERVE, PAGE_READWRITE,
    STATUS_INVALID_PARAMETER_3,
};

const LIMIT: u64 = 0x0000_07ff_fffe_0000;

fn admitted(zero_bits: u64) -> Result<(), u32> {
    validate_allocate_parameters(zero_bits, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE)
}

#[test]
fn a_count_is_of_the_upper_bits_of_a_32_bit_address() {
    assert_eq!(highest_address(0), Some(u64::MAX));
    assert_eq!(highest_address(1), Some(0x7fff_ffff));
    assert_eq!(highest_address(20), Some(0xfff));
    assert_eq!(highest_address(21), Some(0x7ff));
    for count in 22..32 {
        assert_eq!(highest_address(count), None);
    }
}

#[test]
fn a_mask_counts_by_its_leading_zeroes_only() {
    assert_eq!(highest_address(0x7fff_ffff), Some(0x7fff_ffff));
    assert_eq!(highest_address(0x1aaa_aaaa), Some(0x1fff_ffff));
    assert_eq!(highest_address(0xffff_ffff), Some(0xffff_ffff));
    assert_eq!(highest_address(0x7ffe_ffff), Some(0x7fff_ffff));
    assert_eq!(highest_address(u64::MAX), Some(u64::MAX));
    assert_eq!(highest_address(0xff), None);
}

#[test]
fn an_allocation_takes_the_same_values_as_a_view() {
    for zero_bits in [0, 1, 21, 0x7fff_ffff, 0xffff_ffff, u64::MAX] {
        assert_eq!(admitted(zero_bits), Ok(()), "{zero_bits:#x}");
    }
    for zero_bits in [22, 31, 32, 0xff] {
        assert_eq!(admitted(zero_bits), Err(STATUS_INVALID_PARAMETER_3), "{zero_bits:#x}");
    }
}

#[test]
fn only_a_chosen_address_is_limited() {
    assert_eq!(placement(0x7fff_ffff, 0, LIMIT).unwrap().limit, 0x8000_0000);
    assert_eq!(placement(1, 0, LIMIT).unwrap().limit, 0x8000_0000);
    assert_eq!(placement(1, 0x1_4000_0000, LIMIT).unwrap().limit, LIMIT);
    assert_eq!(placement(0, 0, LIMIT).unwrap().limit, LIMIT);
    assert_eq!(placement(u64::MAX, 0, LIMIT).unwrap().limit, LIMIT);
    assert!(placement(22, 0, LIMIT).is_none());
}
