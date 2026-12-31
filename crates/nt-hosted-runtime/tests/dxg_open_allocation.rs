//! #1447: every shared surface is opened for the device that presents it.

use nt_hosted_runtime::{DxgCloseAllocationRequest, DxgDdiSignature, DxgMarshalRoom,
    DxgOpenAllocationInfo, DxgOpenAllocationRequest};

fn bytes<const N: usize>(fields: &[(usize, &[u8])]) -> [u8; N] {
    let mut bytes = [0; N];
    for (offset, field) in fields { bytes[*offset..*offset + field.len()].copy_from_slice(field); }
    bytes
}

#[test]
fn both_calls_have_a_signature_in_every_version() {
    for version in [0x5022, 0x5023, 0x11007] {
        assert_eq!(DxgDdiSignature::for_offset(version, 0x198), Some(DxgDdiSignature::OpenAllocation));
        assert_eq!(DxgDdiSignature::for_offset(version, 0x1a0), Some(DxgDdiSignature::CloseAllocation));
    }
    assert_eq!(DxgDdiSignature::OpenAllocation.argument_count(), 2);
    assert_eq!(DxgDdiSignature::CloseAllocation.argument_count(), 2);
}

#[test]
fn a_request_names_its_allocations_and_their_private_data() {
    let request = |count: u32, infos: u64, private: u64, length: u32| DxgOpenAllocationRequest::parse(
        &bytes(&[(0, &count.to_le_bytes()), (8, &infos.to_le_bytes()), (0x10, &private.to_le_bytes()),
            (0x18, &length.to_le_bytes())]));
    assert_eq!(request(2, 0x1000, 0x2000, 40),
        Some(DxgOpenAllocationRequest { count: 2, infos: 0x1000, private: (0x2000, 40) }));
    assert_eq!(request(1, 0x1000, 0, 0).unwrap().private, (0, 0));
    assert_eq!(request(1, 0x1000, 0x2000, 0).unwrap().private, (0, 0), "an address of nothing");
    assert_eq!(request(0, 0x1000, 0, 0), None);
    assert_eq!(request(1, 0, 0, 0), None);
    assert_eq!(request(1, 0x1000, 0, 40), None);
    let info = |private: u64, length: u32| DxgOpenAllocationInfo::parse(
        &bytes(&[(8, &private.to_le_bytes()), (0x10, &length.to_le_bytes())]));
    assert_eq!(info(0x3000, 80), Some(DxgOpenAllocationInfo { private: (0x3000, 80) }));
    assert_eq!(info(0, 80), None);
}

#[test]
fn a_close_names_its_handles() {
    let request = |count: u32, handles: u64| DxgCloseAllocationRequest::parse(
        &bytes(&[(0, &count.to_le_bytes()), (8, &handles.to_le_bytes())]));
    assert_eq!(request(3, 0x1000), Some(DxgCloseAllocationRequest { count: 3, handles: 0x1000 }));
    assert_eq!(request(0, 0x1000), None);
    assert_eq!(request(1, 0), None);
}

#[test]
fn room_is_aligned_and_ends() {
    let mut room = DxgMarshalRoom::new(0x24);
    assert_eq!((room.place(0x10), room.place(5), room.place(8)), (Some(0), Some(0x10), Some(0x18)));
    assert_eq!((room.place(5), room.place(u64::MAX)), (None, None));
    assert_eq!((room.place(4), room.used()), (Some(0x20), 0x24));
    assert_eq!(room.place(1), None);
}
