use nt_address_space::memory_information::*;
use nt_address_space::*;

const BASE: u64 = 0x1_0000;

fn run(at: u64, pages: u64, state: u32, protect: u32, type_: u32) -> VmBasicInformation {
    VmBasicInformation {
        base_address: at,
        allocation_base: BASE,
        allocation_protect: PAGE_READWRITE,
        region_size: pages * PAGE_SIZE,
        state,
        protect,
        type_,
    }
}

/// Answers from `runs`, and as free or another allocation past them.
fn query(runs: &[VmBasicInformation], past: VmBasicInformation) -> impl Fn(u64) -> Result<VmBasicInformation, u32> + '_ {
    move |address| {
        Ok(runs
            .iter()
            .find(|run| (run.base_address..run.base_address + run.region_size).contains(&address))
            .map_or(past, |run| VmBasicInformation {
                base_address: address & !(PAGE_SIZE - 1),
                region_size: run.base_address + run.region_size - (address & !(PAGE_SIZE - 1)),
                ..*run
            }))
    }
}

fn free() -> VmBasicInformation {
    VmBasicInformation { allocation_base: 0, ..run(0, 1, MEM_FREE, PAGE_NOACCESS, 0) }
}

#[test]
fn a_region_is_the_whole_allocation_from_any_page() {
    let runs = [
        run(BASE, 1, MEM_COMMIT, PAGE_READWRITE, MEM_PRIVATE),
        run(BASE + 0x1000, 1, MEM_COMMIT, PAGE_NOACCESS, MEM_PRIVATE),
        run(BASE + 0x2000, 2, MEM_RESERVE, 0, MEM_PRIVATE),
    ];
    for address in [BASE, BASE + 0x1234, BASE + 0x3000] {
        let region = AllocationInformation::walk(address, query(&runs, free())).unwrap();
        assert_eq!((region.base, region.size, region.commit), (BASE, 0x4000, 0x2000));
        assert_eq!(region.protect, PAGE_READWRITE);
    }
    let next = VmBasicInformation {
        allocation_base: BASE + 0x4000,
        ..run(BASE + 0x4000, 1, MEM_COMMIT, PAGE_READWRITE, MEM_PRIVATE)
    };
    assert_eq!(AllocationInformation::walk(BASE, query(&runs, next)).unwrap().size, 0x4000);
}

#[test]
fn free_addresses_have_no_region() {
    assert_eq!(
        AllocationInformation::walk(BASE, query(&[], free())),
        Err(STATUS_INVALID_ADDRESS)
    );
}

#[test]
fn a_view_is_charged_for_its_copy_on_write_pages() {
    for (protect, commit) in [(PAGE_READONLY, 0), (PAGE_READWRITE, 0), (PAGE_WRITECOPY, 0x1000)] {
        let runs = [run(BASE, 1, MEM_COMMIT, protect, MEM_MAPPED)];
        let region = AllocationInformation::walk(BASE, query(&runs, free())).unwrap();
        assert_eq!(region.commit, commit);
    }
}

#[test]
fn only_images_have_image_information() {
    let image = AllocationInformation { base: BASE, type_: MEM_IMAGE, size: 0x5000, ..Default::default() };
    let encoded = image.encode_image();
    assert_eq!(encoded[..8], BASE.to_le_bytes());
    assert_eq!(encoded[8..16], 0x5000u64.to_le_bytes());
    assert_eq!(encoded[16..], [0; 8]);
    let private = AllocationInformation { type_: MEM_PRIVATE, ..image };
    assert_eq!(private.encode_image(), [0; IMAGE_BYTES]);
}

#[test]
fn working_set_attributes_describe_resident_accessible_pages() {
    let page = run(BASE, 1, MEM_COMMIT, PAGE_READWRITE, MEM_PRIVATE);
    assert_eq!(working_set_attributes(&page, Some(true)), 0x41);
    assert_eq!(working_set_attributes(&page, Some(false)), 0x8043);
    assert_eq!(working_set_attributes(&page, None), 0);
    let guarded = run(BASE, 1, MEM_COMMIT, PAGE_READWRITE | PAGE_GUARD, MEM_PRIVATE);
    assert_eq!(working_set_attributes(&guarded, Some(true)), 0);
    assert_eq!(working_set_attributes(&free(), Some(true)), 0);
}
