//! `NtAllocateVirtualMemoryEx` parameters and placement, from Wine's
//! `test_NtAllocateVirtualMemoryEx` and `test_NtAllocateVirtualMemoryEx_address_requirements`.

use nt_address_space::extended_allocation::{service_status, ExtendedParameters, VmPlacement};
use nt_address_space::{
    VmRegionMap, MEM_RESERVE, MEM_TOP_DOWN, PAGE_NOACCESS, PAGE_READWRITE, STATUS_NO_MEMORY,
};

const INVALID: u32 = 0xC000_000D;
const NOT_SUPPORTED: u32 = 0xC000_00BB;
const ADDRESS_REQUIREMENTS: u8 = 1;
const NUMA_NODE: u8 = 2;
const PARTITION: u8 = 3;
const ATTRIBUTES: u8 = 5;
const MACHINE: u8 = 6;
const MAXIMUM_APPLICATION_ADDRESS: u64 = 0x7ff_fffe_ffff;

fn entry(kind: u8, value: u64) -> [u8; ExtendedParameters::ENTRY_BYTES] {
    let mut bytes = [0u8; ExtendedParameters::ENTRY_BYTES];
    bytes[0] = kind;
    bytes[8..].copy_from_slice(&value.to_le_bytes());
    bytes
}

fn requirements(
    lowest: u64,
    highest: u64,
    alignment: u64,
) -> [u8; ExtendedParameters::REQUIREMENTS_BYTES] {
    let mut bytes = [0u8; ExtendedParameters::REQUIREMENTS_BYTES];
    for (slot, value) in bytes.chunks_exact_mut(8).zip([lowest, highest, alignment]) {
        slot.copy_from_slice(&value.to_le_bytes());
    }
    bytes
}

fn required(lowest: u64, highest: u64, alignment: u64) -> Result<ExtendedParameters, u32> {
    let mut parameters = ExtendedParameters::default();
    assert_eq!(parameters.admit(&entry(ADDRESS_REQUIREMENTS, 0x5000)), Ok(Some(0x5000)));
    parameters.set_requirements(&requirements(lowest, highest, alignment)).map(|()| parameters)
}

#[test]
fn each_parameter_type_is_valid_once() {
    let mut parameters = ExtendedParameters::default();
    assert_eq!(parameters.admit(&entry(0, 0)), Err(INVALID));
    assert_eq!(parameters.admit(&entry(7, 0)), Err(INVALID));
    assert_eq!(parameters.admit(&entry(ATTRIBUTES, 0)), Ok(None));
    assert_eq!(parameters.admit(&entry(ATTRIBUTES, 0)), Err(INVALID));
}

/// What cannot be honoured is refused, not ignored.
#[test]
fn unsupported_values_are_refused() {
    let admit = |kind, value| ExtendedParameters::default().admit(&entry(kind, value));
    const EC_CODE: u64 = 0x40;
    const NONPAGED: u64 = 0x2;
    assert_eq!(admit(ATTRIBUTES, EC_CODE), Err(INVALID));
    assert_eq!(admit(ATTRIBUTES, NONPAGED), Err(NOT_SUPPORTED));
    assert_eq!(admit(NUMA_NODE, 0), Ok(None));
    assert_eq!(admit(NUMA_NODE, 1), Err(INVALID));
    assert_eq!(admit(MACHINE, 0x8664), Ok(None));
    assert_eq!(admit(MACHINE, 0x14c), Err(INVALID));
    assert_eq!(admit(PARTITION, 0x44), Err(NOT_SUPPORTED));
}

#[test]
fn address_requirements_follow_the_wine_limits() {
    assert!(required(0, 0, 0).unwrap().allows_fixed_base());
    for highest in [0x2000_1001, 0x2000_0ffe, 0x2000_07ff, MAXIMUM_APPLICATION_ADDRESS + 0x1000] {
        assert_eq!(required(0, highest, 0).err(), Some(INVALID), "{highest:#x}");
    }
    assert!(required(0, MAXIMUM_APPLICATION_ADDRESS, 0).is_ok());
    for alignment in [0x8000, 0x3_0000] {
        assert_eq!(required(0, 0, alignment).err(), Some(INVALID), "{alignment:#x}");
    }
    assert!(!required(0, 0, 0x4_0000).unwrap().allows_fixed_base());
    assert_eq!(required(0x1234, 0, 0).err(), Some(INVALID));
    assert_eq!(required(0x20_0000, 0x1f_ffff, 0).err(), Some(INVALID));
}

fn place(
    placement: VmPlacement, size: u64, allocation_type: u32,
) -> Result<u64, u32> {
    let mut map = VmRegionMap::<8>::new(0x1_0000, 0x100_0000_0000);
    map.allocate_placed(None, 0x5_0000, MEM_RESERVE, PAGE_NOACCESS, VmPlacement::below(u64::MAX))?;
    map.allocate_placed(None, size, allocation_type, PAGE_READWRITE, placement).map(|plan| plan.base)
}

#[test]
fn placement_honours_the_window_and_the_alignment_in_both_directions() {
    let limit = 0x100_0000_0000;
    let window = required(0, 0x2000_0fff, 0).unwrap().placement(limit);
    assert_eq!(place(window, 0x4_0000, MEM_RESERVE), Ok(0x6_0000));
    assert_eq!(place(window, 0x4_0000, MEM_RESERVE | MEM_TOP_DOWN), Ok(0x1ffc_0000));
    let aligned = required(0, 0x2000_0fff, 0x4_0000).unwrap().placement(limit);
    assert_eq!(place(aligned, 0x1000, MEM_RESERVE), Ok(0x8_0000));
    assert_eq!(place(aligned, 0x2000, MEM_RESERVE | MEM_TOP_DOWN), Ok(0x1ffc_0000));
    let above = required(0x100_0000, 0, 0).unwrap().placement(limit);
    assert_eq!(place(above, 0x1000, MEM_RESERVE), Ok(0x100_0000));
    let impossible = required(0, 0x2000_0fff, 0x2000_0000).unwrap().placement(limit);
    assert_eq!(place(impossible, 0x2000, MEM_RESERVE), Err(STATUS_NO_MEMORY));
}

/// The extended service reports one generic code where `NtAllocateVirtualMemory` numbers them.
#[test]
fn numbered_parameter_errors_become_generic() {
    for status in 0xC000_00EF..=0xC000_00F4 {
        assert_eq!(service_status(status), INVALID);
    }
    assert_eq!(service_status(STATUS_NO_MEMORY), STATUS_NO_MEMORY);
    assert_eq!(service_status(0xC000_0045), 0xC000_0045);
}
