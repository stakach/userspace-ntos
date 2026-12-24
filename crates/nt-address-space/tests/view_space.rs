//! Where `NtMapViewOfSection` and `NtMapViewOfSectionEx` may put a view.

use nt_address_space::extended_allocation::{ExtendedParameters, VmPlacement};
use nt_address_space::view_space::{UnmappedSpace, ViewSpace};
use nt_address_space::{
    MEM_TOP_DOWN, STATUS_INVALID_PARAMETER, STATUS_INVALID_PARAMETER_4,
};

const REPLACE_PLACEHOLDER: u32 = 0x4000;
const LARGE_PAGES: u32 = 0x2000_0000;
const ROUND_TO_PAGE: u32 = 0x4000_0000;
const LIMIT: u64 = 0x7ff_0000_0000;
const STATUS_MAPPED_ALIGNMENT: u32 = 0xC000_0220;
const STATUS_INVALID_VIEW_SIZE: u32 = 0xC000_001F;
const STATUS_NOT_SUPPORTED: u32 = 0xC000_00BB;

fn requirements(lowest: u64, highest: u64, alignment: u64) -> ExtendedParameters {
    let mut parameters = ExtendedParameters::default();
    let mut entry = [0; ExtendedParameters::ENTRY_BYTES];
    entry[0] = 1;
    parameters.admit(&entry).unwrap();
    let words = [lowest, highest, alignment].map(u64::to_le_bytes).concat();
    parameters.set_requirements(&words.try_into().unwrap()).unwrap();
    parameters
}

fn extended(allocation_type: u32) -> ViewSpace {
    ViewSpace::extended(allocation_type, ExtendedParameters::default()).unwrap().0
}

#[test]
fn zero_bits_bound_automatic_placement_only() {
    let space = ViewSpace::ZeroBits(0x7fff_ffff);
    assert_eq!(space.placement(0, LIMIT), Ok(VmPlacement::below(0x8000_0000)));
    assert_eq!(space.placement(0x1_0000, LIMIT), Ok(VmPlacement::below(LIMIT)));
    assert_eq!(ViewSpace::ZeroBits(0).placement(0, LIMIT), Ok(VmPlacement::below(LIMIT)));
    assert_eq!(ViewSpace::ZeroBits(22).placement(0, LIMIT), Err(STATUS_INVALID_PARAMETER_4));
}

#[test]
fn address_requirements_bound_the_view_and_exclude_a_fixed_base() {
    let parameters = requirements(0x10_0000, 0x1f_ffff, 0);
    let (space, rest) = ViewSpace::extended(MEM_TOP_DOWN, parameters).unwrap();
    assert_eq!(rest, MEM_TOP_DOWN);
    let placement = space.placement(0, LIMIT).unwrap();
    assert_eq!((placement.lowest, placement.limit), (0x10_0000, 0x20_0000));
    assert_eq!(space.admit(0, 0), Ok(()));
    assert_eq!(space.admit(0x11_0000, 0), Err(STATUS_INVALID_PARAMETER));
}

#[test]
fn a_view_takes_no_alignment_requirement() {
    assert_eq!(
        ViewSpace::extended(0, requirements(0, 0, 0x2_0000)),
        Err(STATUS_INVALID_PARAMETER)
    );
}

#[test]
fn unusable_allocation_types_are_refused() {
    let with = |kind| ViewSpace::extended(kind, ExtendedParameters::default());
    assert_eq!(with(ROUND_TO_PAGE), Err(STATUS_INVALID_PARAMETER));
    assert_eq!(with(0x1000), Err(STATUS_INVALID_PARAMETER));
    assert_eq!(with(LARGE_PAGES), Err(STATUS_NOT_SUPPORTED));
}

#[test]
fn only_a_replaced_placeholder_is_page_aligned() {
    let plain = extended(0);
    assert_eq!(plain.admit(0x1_0000, 0x1_0000), Ok(()));
    assert_eq!(plain.admit(0x1_1000, 0), Err(STATUS_MAPPED_ALIGNMENT));
    assert_eq!(plain.admit(0, 0x1000), Err(STATUS_MAPPED_ALIGNMENT));

    let replace = extended(REPLACE_PLACEHOLDER);
    assert!(replace.replaces_placeholder() && !plain.replaces_placeholder());
    assert_eq!(replace.admit(0x1_1000, 0x1000), Ok(()));
    assert_eq!(replace.admit(0x1_1001, 0), Err(STATUS_MAPPED_ALIGNMENT));
    assert_eq!(replace.admit(0, 0), Err(STATUS_INVALID_PARAMETER));
}

#[test]
fn an_extended_view_never_shrinks_to_its_section() {
    assert_eq!(ViewSpace::ZeroBits(0).view_size(0x3000, 0x2000), Ok(0x2000));
    assert_eq!(extended(0).view_size(0x3000, 0x2000), Err(STATUS_INVALID_VIEW_SIZE));
    assert_eq!(extended(0).view_size(0x1000, 0x2000), Ok(0x1000));
    assert_eq!(extended(0).view_size(0, 0x2000), Ok(0x2000));
}

#[test]
fn unmap_flags_choose_what_is_left() {
    assert_eq!(UnmappedSpace::from_flags(0), Ok(UnmappedSpace::Free));
    assert_eq!(UnmappedSpace::from_flags(1), Ok(UnmappedSpace::Free));
    assert_eq!(UnmappedSpace::from_flags(2), Ok(UnmappedSpace::Placeholder));
    assert_eq!(UnmappedSpace::from_flags(3), Ok(UnmappedSpace::Placeholder));
    assert_eq!(UnmappedSpace::from_flags(4), Err(STATUS_INVALID_PARAMETER));
}
