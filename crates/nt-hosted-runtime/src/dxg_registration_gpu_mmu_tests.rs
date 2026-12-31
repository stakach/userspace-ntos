//! QueryAdapterInfo questions whose input and output hold no pointers.

use super::{
    dxg_query_adapter_info_bytes, dxg_query_is_flat, dxg_query_restores_nested_pointer,
    DxgQueryAdapterInfoPrefix,
};

fn prefix(
    kind: u32,
    input_address: u64,
    input_bytes: u32,
    output_address: u64,
    output_bytes: u32,
    capacity: u64,
) -> Option<DxgQueryAdapterInfoPrefix> {
    let mut wire = [0u8; 0x28];
    wire[0..4].copy_from_slice(&kind.to_le_bytes());
    wire[8..16].copy_from_slice(&input_address.to_le_bytes());
    wire[0x10..0x14].copy_from_slice(&input_bytes.to_le_bytes());
    wire[0x18..0x20].copy_from_slice(&output_address.to_le_bytes());
    wire[0x20..0x24].copy_from_slice(&output_bytes.to_le_bytes());
    DxgQueryAdapterInfoPrefix::parse(&wire, capacity)
}

/// UMDRIVERPRIVATE, NUMPOWERCOMPONENTS, POWERCOMPONENTINFO, GPUMMUCAPS, PAGETABLELEVELDESC,
/// PHYSICALADAPTERCAPS, NODEPERFDATA, ADAPTERPERFDATA, ADAPTERPERFDATA_CAPS, GPUVERSION.
const FLAT: [u32; 10] = [0, 6, 7, 13, 14, 15, 24, 25, 26, 27];

#[test]
fn a_question_without_pointers_is_the_miniports_to_answer() {
    for kind in FLAT {
        assert!(dxg_query_is_flat(kind), "kind {kind}");
        assert!(!dxg_query_restores_nested_pointer(kind),
            "flat output has no descriptor pointer to rewrite");
    }
}

/// Driver caps and the segment questions have layouts of their own; SEGMENTMEMORYSTATE and
/// UEFIFRAMEBUFFERRANGES carry a pointer in their input.
#[test]
fn a_question_with_pointers_or_of_unknown_shape_is_not_flat() {
    for kind in (0..64).filter(|kind| !FLAT.contains(kind)) {
        assert!(!dxg_query_is_flat(kind), "kind {kind}");
    }
}

#[test]
fn regions_outside_the_window_are_refused_before_the_callback() {
    assert!(prefix(13, 0, 4, 0x2000, 0x18, 0x100).is_none());
    assert!(prefix(13, 0x1000, 4, 0, 0x18, 0x100).is_none());
    assert!(prefix(13, 0x1000, 4, 0x2000, 0x18, 0x17).is_none());
    assert!(prefix(13, u64::MAX - 1, 4, 0x2000, 0x18, 0x100).is_none());
    assert!(prefix(6, 0, 0, 0x2000, 4, 0x100).is_some(), "a question may have no input");
}

/// `hKmdProcessHandle` at 0x28 came with WDDM 2.4 (0x9006). A miniport that reads it must not
/// find the query's input there.
#[test]
fn the_question_is_as_long_as_the_miniports_version_reads_it() {
    for (version, bytes) in [(0x5022, 0x28), (0x5023, 0x28), (0x8001, 0x28), (0x9005, 0x28),
        (0x9006, 0x30), (0x11007, 0x30)] {
        assert_eq!(dxg_query_adapter_info_bytes(version), bytes, "version {version:#x}");
    }
}
