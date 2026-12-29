use super::*;

const BLOCK: u64 = 7;

fn key() -> MdlKey {
    MdlKey::new(3, 4, 0x9000).unwrap()
}

/// What `IoAllocateMdl` leaves in a new descriptor.
fn header(virtual_address: u64, length: u32, size: u16) -> [u8; MDL_SIZE] {
    let mut mdl = [0; MDL_SIZE];
    let mut put = |offset: u64, bytes: &[u8]| {
        mdl[offset as usize..][..bytes.len()].copy_from_slice(bytes);
    };
    put(MDL_OFF_SIZE, &size.to_le_bytes());
    put(MDL_OFF_START_VA, &(virtual_address & !0xfff).to_le_bytes());
    put(
        MDL_OFF_BYTE_OFFSET,
        &((virtual_address & 0xfff) as u32).to_le_bytes(),
    );
    put(MDL_OFF_BYTE_COUNT, &length.to_le_bytes());
    mdl
}

fn description(virtual_address: u64, length: u32) -> MdlDescription {
    let size = mdl_allocation_size(virtual_address, length).unwrap();
    MdlDescription::read(&header(virtual_address, length, size)).unwrap()
}

#[test]
fn the_descriptor_says_what_its_allocation_said() {
    let read = description(0x7123, 0x2000);
    assert_eq!((read.virtual_address, read.byte_count), (0x7123, 0x2000));
    assert_eq!(
        read.allocated_bytes,
        mdl_allocation_size(0x7123, 0x2000).unwrap()
    );
}

#[test]
fn a_partial_range_may_need_fewer_pages_than_the_descriptor_holds() {
    let read = MdlDescription::read(&header(0x8000, 0x10, MDL_SIZE as u16 + 24)).unwrap();
    assert_eq!(
        (read.byte_count, read.allocated_bytes),
        (0x10, MDL_SIZE as u16 + 24)
    );
}

#[test]
fn a_descriptor_too_small_for_its_range_is_refused() {
    assert_eq!(MdlDescription::read(&header(0x7fff, 2, 56)), None);
    assert_eq!(MdlDescription::read(&header(0x7000, 0, 56)), None);
    assert_eq!(MdlDescription::read(&header(0x7000, 1, 0x8038)), None);
    let mut offset = header(0x7000, 1, 64);
    offset[MDL_OFF_BYTE_OFFSET as usize + 1] = 0x10;
    assert_eq!(
        MdlDescription::read(&offset),
        None,
        "an offset stays inside its first page"
    );
    let mut start = header(0x7000, 1, 64);
    start[MDL_OFF_START_VA as usize] = 1;
    assert_eq!(MdlDescription::read(&start), None, "a start is a page");
}

#[test]
fn the_first_use_registers_a_descriptor_and_later_ones_find_it() {
    let mut registry = MdlRegistry::new();
    assert_eq!(
        registry.adopt(key(), BLOCK, || Some(description(0x7123, 0x2000))),
        Ok(true)
    );
    let id = registry.id_for(key()).unwrap();
    assert_eq!(registry.virtual_address(id), Some(0x7123));
    registry.build_for_nonpaged_key(key()).unwrap();
    assert_eq!(
        registry.adopt(key(), BLOCK, || Some(description(0x7123, 0x2000))),
        Ok(false)
    );
    assert_eq!(registry.id_for(key()), Some(id));
    assert!(registry.is_locked(id), "a known descriptor keeps its state");
}

#[test]
fn a_new_block_at_the_address_ends_the_row_of_the_old_one() {
    let mut registry = MdlRegistry::new();
    registry
        .adopt(key(), BLOCK, || Some(description(0x7000, 0x1000)))
        .unwrap();
    registry.build_for_nonpaged_key(key()).unwrap();
    assert_eq!(
        registry.adopt(key(), BLOCK + 1, || Some(description(0xa000, 0x20))),
        Ok(true)
    );
    let id = registry.id_for(key()).unwrap();
    assert_eq!(registry.virtual_address(id), Some(0xa000));
    assert!(!registry.is_locked(id));
}

#[test]
fn the_row_keeps_the_room_of_the_descriptor() {
    let mut registry = MdlRegistry::new();
    let partial = MdlDescription::read(&header(0x8000, 0x10, MDL_SIZE as u16 + 24)).unwrap();
    registry.adopt(key(), BLOCK, || Some(partial)).unwrap();
    assert_eq!(
        registry.allocated_bytes_for_key(key()),
        Some(MDL_SIZE as u16 + 24)
    );
}

/// The descriptor of [`header`] with `flags` in it.
fn flagged(virtual_address: u64, length: u32, flags: i16) -> MdlDescription {
    let size = mdl_allocation_size(virtual_address, length).unwrap();
    let mut mdl = header(virtual_address, length, size);
    mdl[crate::MDL_OFF_FLAGS as usize..][..2].copy_from_slice(&flags.to_le_bytes());
    MdlDescription::read(&mdl).unwrap()
}

#[test]
fn a_descriptor_initialized_again_describes_its_new_range() {
    // `MmInitializeMdl` over one long-lived block: a small transfer first, then a larger one.
    let mut registry = MdlRegistry::new();
    registry
        .adopt(key(), BLOCK, || Some(description(0x7000, 0x200)))
        .unwrap();
    registry.build_for_nonpaged_key(key()).unwrap();
    let id = registry.id_for(key()).unwrap();
    assert_eq!(
        registry.adopt(key(), BLOCK, || Some(description(0xa000, 0x3000))),
        Ok(true)
    );
    assert_eq!(registry.id_for(key()), Some(id));
    assert_eq!(
        (registry.virtual_address(id), registry.byte_count(id)),
        (Some(0xa000), Some(0x3000))
    );
    assert_eq!(
        registry.allocated_bytes_for_key(key()),
        mdl_allocation_size(0xa000, 0x3000)
    );
    assert!(!registry.is_locked(id), "its pages are not known yet");
}

#[test]
fn only_a_descriptor_that_names_pages_of_its_own_moves_its_row() {
    let mut registry = MdlRegistry::new();
    registry
        .adopt(key(), BLOCK, || Some(description(0x7000, 0x1000)))
        .unwrap();
    registry.build_for_nonpaged_key(key()).unwrap();
    let id = registry.id_for(key()).unwrap();
    // A driver may trim the count of locked pages. `IoBuildPartialMdl` binds its target itself.
    for flags in [crate::MDL_PAGES_LOCKED, crate::MDL_PARTIAL] {
        assert_eq!(
            registry.adopt(key(), BLOCK, || Some(flagged(0x7000, 0x800, flags))),
            Ok(false)
        );
        assert_eq!(registry.byte_count(id), Some(0x1000));
        assert!(registry.is_locked(id));
    }
    // Somebody still reads the old range.
    registry.add_mapping(id).unwrap();
    assert_eq!(
        registry.adopt(key(), BLOCK, || Some(description(0xa000, 0x20))),
        Ok(false)
    );
    assert_eq!(registry.virtual_address(id), Some(0x7000));
}
