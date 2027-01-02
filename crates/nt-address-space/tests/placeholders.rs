//! Placeholder reservations, following Wine's `test_NtAllocateVirtualMemoryEx`.

use nt_address_space::placeholder::PlaceholderUse;
use nt_address_space::view_space::UnmappedSpace;
use nt_address_space::{
    VmExtentState, VmRegionMap, MEM_COMMIT, MEM_DECOMMIT, MEM_MAPPED, MEM_PRIVATE, MEM_RELEASE, MEM_RESERVE, PAGE_NOACCESS,
    PAGE_READONLY, PAGE_READWRITE, STATUS_CONFLICTING_ADDRESSES, STATUS_FREE_VM_NOT_AT_BASE,
    STATUS_INVALID_PARAMETER, STATUS_INVALID_PARAMETER_3, STATUS_MEMORY_NOT_ALLOCATED,
    STATUS_UNABLE_TO_FREE_VM,
};

const RESERVE_PLACEHOLDER: u32 = 0x4_0000;
const REPLACE_PLACEHOLDER: u32 = 0x4000;
const COALESCE: u32 = MEM_RELEASE | 1;
const PRESERVE: u32 = MEM_RELEASE | 2;
const BASE: u64 = 0x1_0000;
const SIZE: u64 = 0x1_0000;

type Map = VmRegionMap;

fn placeholder() -> Map {
    let mut map = Map::new(BASE, 0x100_0000);
    let plan = map.allocate(None, SIZE, MEM_RESERVE, PAGE_NOACCESS).unwrap();
    assert_eq!((plan.base, plan.size), (BASE, SIZE));
    map.mark_placeholder(BASE).unwrap();
    map
}

/// The base and size of each allocation, in address order.
fn allocations(map: &Map) -> Vec<(u64, u64)> {
    let mut found: Vec<(u64, u64)> = Vec::new();
    let mut page = BASE;
    while page < BASE + 2 * SIZE {
        if let Some(extent) = map.extent_at(page) {
            match found.last_mut() {
                Some(last) if last.0 == extent.allocation_base => last.1 += 0x1000,
                _ => found.push((extent.allocation_base, 0x1000)),
            }
        }
        page += 0x1000;
    }
    found
}

#[test]
fn the_flags_are_valid_only_in_their_own_combinations() {
    let split = |kind, protection| PlaceholderUse::split(kind, protection);
    assert_eq!(split(MEM_COMMIT, PAGE_READWRITE), Ok((PlaceholderUse::None, MEM_COMMIT)));
    assert_eq!(
        split(MEM_RESERVE | RESERVE_PLACEHOLDER, PAGE_NOACCESS),
        Ok((PlaceholderUse::Reserve, MEM_RESERVE))
    );
    assert_eq!(
        split(MEM_RESERVE | MEM_COMMIT | REPLACE_PLACEHOLDER, PAGE_READONLY),
        Ok((PlaceholderUse::Replace, MEM_RESERVE | MEM_COMMIT))
    );
    for (kind, protection) in [
        (MEM_RESERVE | RESERVE_PLACEHOLDER, PAGE_READWRITE),
        (MEM_RESERVE | MEM_COMMIT | RESERVE_PLACEHOLDER, PAGE_NOACCESS),
        (REPLACE_PLACEHOLDER, PAGE_READWRITE),
        (MEM_COMMIT | REPLACE_PLACEHOLDER, PAGE_READWRITE),
        (MEM_RESERVE | RESERVE_PLACEHOLDER | REPLACE_PLACEHOLDER, PAGE_NOACCESS),
    ] {
        assert_eq!(split(kind, protection), Err(STATUS_INVALID_PARAMETER), "{kind:#x}");
    }
}

#[test]
fn a_placeholder_is_replaced_whole_and_can_come_back() {
    let mut map = placeholder();
    let committed = MEM_RESERVE | MEM_COMMIT;
    assert_eq!(map.allocate(Some(BASE), SIZE, MEM_COMMIT, PAGE_READWRITE),
        Err(STATUS_CONFLICTING_ADDRESSES));
    assert_eq!(map.replace_placeholder(BASE, 0x1000, committed, PAGE_READWRITE, MEM_PRIVATE),
        Err(STATUS_CONFLICTING_ADDRESSES));
    map.replace_placeholder(BASE, SIZE, committed, PAGE_READONLY, MEM_PRIVATE).unwrap();
    let extent = map.extent_at(BASE).unwrap();
    assert_eq!((extent.state, extent.protection), (VmExtentState::Committed, PAGE_READONLY));
    assert_eq!(map.replace_placeholder(BASE, SIZE, committed, PAGE_READONLY, MEM_PRIVATE),
        Err(STATUS_INVALID_PARAMETER));

    assert_eq!(map.free(BASE, SIZE, PRESERVE).unwrap().size, SIZE);
    let extent = map.extent_at(BASE).unwrap();
    assert_eq!((extent.state, extent.protection), (VmExtentState::Reserved, PAGE_NOACCESS));
    map.replace_placeholder(BASE, SIZE, MEM_RESERVE, PAGE_READWRITE, MEM_PRIVATE).unwrap();
    map.allocate(Some(BASE), SIZE, MEM_COMMIT, PAGE_READWRITE).unwrap();
}

#[test]
fn only_a_placeholder_can_be_split() {
    let mut map = Map::new(BASE, 0x100_0000);
    map.allocate(None, SIZE, MEM_RESERVE, PAGE_NOACCESS).unwrap();
    assert_eq!(map.free(BASE, SIZE / 2, PRESERVE), Err(STATUS_CONFLICTING_ADDRESSES));
    let mut map = placeholder();
    assert_eq!(map.free(BASE, SIZE, PRESERVE), Err(STATUS_CONFLICTING_ADDRESSES));
    assert_eq!(map.free(BASE, 0, PRESERVE), Err(STATUS_INVALID_PARAMETER_3));
    assert_eq!(map.free(BASE, SIZE + 0x1000, PRESERVE), Err(STATUS_UNABLE_TO_FREE_VM));
    assert_eq!(map.free(BASE + 0x1000, 0, PRESERVE), Err(STATUS_FREE_VM_NOT_AT_BASE));
}

#[test]
fn a_split_from_the_middle_leaves_three_allocations() {
    let mut map = placeholder();
    let plan = map.free(BASE + 0x8000, 0x4000, PRESERVE).unwrap();
    assert_eq!((plan.base, plan.size), (BASE + 0x8000, 0x4000));
    assert_eq!(allocations(&map),
        [(BASE, 0x8000), (BASE + 0x8000, 0x4000), (BASE + 0xc000, 0x4000)]);
    // Each one is released, replaced or split on its own.
    map.replace_placeholder(BASE + 0xc000, 0x4000, MEM_RESERVE, PAGE_READWRITE, MEM_PRIVATE).unwrap();
    map.free(BASE + 0x8000, 0, MEM_RELEASE).unwrap();
    assert_eq!(map.free(BASE + 0x8000, 0, MEM_RELEASE), Err(STATUS_MEMORY_NOT_ALLOCATED));
    assert_eq!(allocations(&map), [(BASE, 0x8000), (BASE + 0xc000, 0x4000)]);
}

#[test]
fn part_of_a_replaced_placeholder_can_become_one_again() {
    let mut map = placeholder();
    map.replace_placeholder(BASE, SIZE, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE, MEM_PRIVATE).unwrap();
    map.free(BASE, 0x4000, PRESERVE).unwrap();
    assert_eq!(allocations(&map), [(BASE, 0x4000), (BASE + 0x4000, 0xc000)]);
    assert_eq!(map.extent_at(BASE + 0x4000).unwrap().state, VmExtentState::Committed);
    // The part that stayed is still a replaced placeholder.
    map.free(BASE + 0x4000, 0xc000, PRESERVE).unwrap();
    map.free(BASE, SIZE, COALESCE).unwrap();
    assert_eq!(allocations(&map), [(BASE, SIZE)]);
}

#[test]
fn only_whole_adjacent_placeholders_coalesce() {
    let mut map = placeholder();
    assert_eq!(map.free(BASE, SIZE, COALESCE), Err(STATUS_CONFLICTING_ADDRESSES));
    map.free(BASE, 0x4000, PRESERVE).unwrap();
    map.free(BASE + 0x4000, 0x4000, PRESERVE).unwrap();
    assert_eq!(map.free(BASE, 0, COALESCE), Err(STATUS_INVALID_PARAMETER_3));
    for (base, size) in [
        (BASE, 0x4000), (BASE, SIZE + 0x1000), (BASE, SIZE - 0x1000),
        (BASE + 0x1000, SIZE - 0x1000),
    ] {
        assert_eq!(map.free(base, size, COALESCE), Err(STATUS_CONFLICTING_ADDRESSES));
    }
    assert_eq!(map.free(BASE, SIZE, MEM_RELEASE), Err(STATUS_UNABLE_TO_FREE_VM));
    let plan = map.free(BASE, SIZE, COALESCE).unwrap();
    assert_eq!((plan.base, plan.size), (BASE, SIZE));
    assert_eq!(allocations(&map), [(BASE, SIZE)]);

    map.free(BASE, 0x4000, PRESERVE).unwrap();
    map.replace_placeholder(BASE + 0x4000, 0xc000, MEM_RESERVE, PAGE_READWRITE, MEM_PRIVATE).unwrap();
    assert_eq!(map.free(BASE, SIZE, COALESCE), Err(STATUS_CONFLICTING_ADDRESSES));
    map.free(BASE + 0x4000, 0xc000, MEM_RELEASE).unwrap();
    assert_eq!(map.free(BASE, SIZE, COALESCE), Err(STATUS_CONFLICTING_ADDRESSES));
}

#[test]
fn a_placeholder_keeps_its_kind_through_a_decommit() {
    let mut map = placeholder();
    map.free(BASE, SIZE, MEM_DECOMMIT).unwrap();
    map.replace_placeholder(BASE, SIZE, MEM_RESERVE, PAGE_READWRITE, MEM_PRIVATE).unwrap();
}

/// Wine's `test_mapping_placeholder`: a view replaces a placeholder and leaves one behind.
#[test]
fn a_view_replaces_a_placeholder_and_can_leave_one_behind() {
    let committed = MEM_RESERVE | MEM_COMMIT;
    let mut map = placeholder();
    map.replace_placeholder(BASE, SIZE, committed, PAGE_READWRITE, MEM_MAPPED).unwrap();
    assert_eq!(map.extent_at(BASE).unwrap().type_, MEM_MAPPED);

    let plan = map.retire_mapped(BASE + 0x1000, UnmappedSpace::Placeholder).unwrap();
    assert_eq!((plan.base, plan.size), (BASE, SIZE));
    map.replace_placeholder(BASE, SIZE, committed, PAGE_READWRITE, MEM_MAPPED).unwrap();

    map.retire_mapped(BASE, UnmappedSpace::Free).unwrap();
    assert_eq!(map.extent_at(BASE), None);
}

#[test]
fn a_view_that_replaced_nothing_leaves_no_placeholder() {
    let mut map = Map::new(BASE, 0x100_0000);
    let committed = MEM_RESERVE | MEM_COMMIT;
    map.allocate_mapped_between(Some(BASE), SIZE, committed, PAGE_READWRITE, BASE, 0x100_0000)
        .unwrap();
    assert_eq!(
        map.retire_mapped(BASE, UnmappedSpace::Placeholder),
        Err(STATUS_CONFLICTING_ADDRESSES)
    );
    assert_eq!(map.extent_at(BASE).unwrap().type_, MEM_MAPPED);
}
