//! `DxgkDdiRecommendMonitorModes`: the miniport may add modes to a monitor's mode set through a
//! table of dxgkrnl's functions. Layouts from the public x64 headers.

use nt_hosted_runtime::{
    DxgDdiSignature, DxgModeSetMethod, DxgRecommendMonitorModesRequest, DxgVidPnInterfaceLayout,
    DxgVidPnTableKind,
};

const KIND: DxgVidPnTableKind = DxgVidPnTableKind::MonitorModeSet;

#[test]
fn the_call_is_known_at_its_offset() {
    for version in [0x5022, 0x5023, 0x11007] {
        let signature = DxgDdiSignature::for_offset(version, 0x160);
        assert_eq!(signature, Some(DxgDdiSignature::RecommendMonitorModes));
        assert_eq!(signature.unwrap().argument_count(), 2);
    }
}

/// `DXGK_MONITORSOURCEMODESET_INTERFACE`: GetNumModes, AcquirePreferredModeInfo,
/// AcquireFirstModeInfo, AcquireNextModeInfo, CreateNewModeInfo, AddMode, ReleaseModeInfo.
#[test]
fn each_slot_has_its_method_and_argument_count() {
    use DxgModeSetMethod::*;
    let expected = [(Count, 2), (Acquire, 2), (Acquire, 2), (AcquireNext, 3), (Create, 2),
        (Add, 2), (Release, 2)];
    assert_eq!(KIND.slot_count(), expected.len());
    assert_eq!(KIND.bytes(), 0x38);
    for (slot, (method, arguments)) in expected.into_iter().enumerate() {
        assert_eq!(KIND.mode_set_method(slot), Some(method), "slot {slot}");
        assert_eq!(KIND.argument_count(slot), Some(arguments), "slot {slot}");
        assert_eq!(KIND.slot_offset(slot), Some(slot * 8));
    }
    assert_eq!(KIND.mode_set_method(7), None);
    assert_eq!(KIND.object_bytes(), 0x60, "D3DKMDT_MONITOR_SOURCE_MODE");
}

/// The other two mode sets keep their own order: a pinned mode in slot 3, then release, create,
/// add and pin.
#[test]
fn source_and_target_sets_keep_their_order() {
    use DxgModeSetMethod::*;
    for kind in [DxgVidPnTableKind::SourceModeSet, DxgVidPnTableKind::TargetModeSet] {
        for (slot, method) in [Count, Acquire, AcquireNext, Acquire, Release, Create, Add, Pin]
            .into_iter().enumerate()
        {
            assert_eq!(kind.mode_set_method(slot), Some(method));
        }
    }
    assert_eq!(DxgVidPnTableKind::VidPn.mode_set_method(0), None);
}

#[test]
fn a_table_with_an_empty_slot_is_no_table() {
    let mut table = [0u8; 0x38];
    for slot in table.chunks_exact_mut(8) { slot.copy_from_slice(&0x1_0000u64.to_le_bytes()); }
    assert!(DxgVidPnInterfaceLayout::parse(KIND, &table).is_some());
    table[0x30..].fill(0);
    assert!(DxgVidPnInterfaceLayout::parse(KIND, &table).is_none());
}

#[test]
fn the_request_names_a_target_a_set_and_a_table() {
    let mut bytes = [0u8; DxgRecommendMonitorModesRequest::BYTES];
    bytes[..4].copy_from_slice(&5u32.to_le_bytes());
    bytes[4..8].fill(0xcc); // padding
    bytes[8..16].copy_from_slice(&0x1000u64.to_le_bytes());
    bytes[16..].copy_from_slice(&0x2000u64.to_le_bytes());
    let request = DxgRecommendMonitorModesRequest::parse(&bytes).unwrap();
    assert_eq!((request.target(), request.mode_set(), request.interface()), (5, 0x1000, 0x2000));
    for missing in [8, 16] {
        let mut bytes = bytes;
        bytes[missing..missing + 8].fill(0);
        assert!(DxgRecommendMonitorModesRequest::parse(&bytes).is_none());
    }
}
