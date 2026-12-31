//! A create that a driver issues itself keeps the security its object attributes name: the
//! creator's descriptor and the client's quality of service reach the target's CREATE.

use nt_io_manager::io_create_file::OwnedIoCreateFileRequest;
use nt_io_manager::io_create_file_capture::{
    capture_ordinary, DriverMemoryReader, RawIoCreateFileArguments,
};
use nt_io_manager::io_create_file_wire::{decode, encode_into, encoded_len};
use nt_security::client_qos_word;
use nt_types::AccessMode;

const ATTRIBUTES: u64 = 0x1000;
const DESCRIPTOR: u64 = 0x7000;
const QOS: u64 = 0x8000;
const ACCESS_VIOLATION: u32 = 0xc000_0005;
const INVALID_PARAMETER: u32 = 0xc000_000d;

struct Memory(Vec<(u64, Vec<u8>)>);

impl DriverMemoryReader for Memory {
    fn read(&self, address: u64, destination: &mut [u8]) -> bool {
        self.0.iter().any(|(base, bytes)| {
            let Some(start) = address.checked_sub(*base).map(|offset| offset as usize) else {
                return false;
            };
            let Some(source) = bytes.get(start..start + destination.len()) else {
                return false;
            };
            destination.copy_from_slice(source);
            true
        })
    }
}

/// `O:SY` followed by a DACL that grants SYSTEM everything, self-relative.
fn descriptor() -> Vec<u8> {
    let system = [1u8, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0];
    let mut bytes = vec![1u8, 0, 0x04, 0x80];
    for offset in [20u32, 0, 0, 32] {
        bytes.extend_from_slice(&offset.to_le_bytes());
    }
    bytes.extend_from_slice(&system);
    bytes.extend_from_slice(&[2, 0, 28, 0, 1, 0, 0, 0]);
    bytes.extend_from_slice(&[0, 0, 20, 0]);
    bytes.extend_from_slice(&0x001f_01ffu32.to_le_bytes());
    bytes.extend_from_slice(&system);
    bytes
}

/// `SECURITY_QUALITY_OF_SERVICE`: impersonation, dynamic tracking, effective only.
fn qos() -> Vec<u8> {
    vec![12, 0, 0, 0, 2, 0, 0, 0, 1, 1, 0, 0]
}

fn memory(descriptor_address: u64, qos_address: u64) -> Memory {
    let mut attributes = vec![0u8; 48];
    attributes[0..4].copy_from_slice(&48u32.to_le_bytes());
    attributes[16..24].copy_from_slice(&0x2000u64.to_le_bytes());
    attributes[24..28].copy_from_slice(&0x240u32.to_le_bytes());
    attributes[32..40].copy_from_slice(&descriptor_address.to_le_bytes());
    attributes[40..48].copy_from_slice(&qos_address.to_le_bytes());
    let mut name = vec![4u8, 0, 4, 0, 0, 0, 0, 0];
    name.extend_from_slice(&0x3000u64.to_le_bytes());
    Memory(vec![
        (ATTRIBUTES, attributes),
        (0x2000, name),
        (0x3000, vec![b'\\', 0, b'D', 0]),
        (DESCRIPTOR, descriptor()),
        (QOS, qos()),
    ])
}

fn captured(memory: &Memory) -> Result<OwnedIoCreateFileRequest, u32> {
    let arguments = RawIoCreateFileArguments {
        file_handle_out: 0x5000,
        desired_access: 1,
        object_attributes: ATTRIBUTES,
        io_status_block_out: 0x6000,
        allocation_size: 0,
        file_attributes: 0,
        share_access: 3,
        disposition: nt_fs::FILE_OPEN,
        create_options: 0,
        ea_buffer: 0,
        ea_length: 0,
        create_file_type: 0,
        extra_create_parameters: 0,
        io_options: 0,
    };
    capture_ordinary(memory, arguments, AccessMode::KernelMode).map(|create| create.request)
}

/// The request as root sees it, after the transfer.
fn transferred(request: &OwnedIoCreateFileRequest) -> OwnedIoCreateFileRequest {
    let mut packet = vec![0; encoded_len(request).unwrap()];
    encode_into(request, &mut packet).unwrap();
    decode(&packet).unwrap()
}

#[test]
fn both_reach_the_targets_create() {
    let request = transferred(&captured(&memory(DESCRIPTOR, QOS)).unwrap());
    let security = request.create_security().unwrap();
    assert_eq!(security.descriptor, descriptor());
    let client = client_qos_word::decode(security.client_qos).unwrap().unwrap();
    assert_eq!(client.impersonation_level as u32, 2);
    assert!(client.effective_only);
}

#[test]
fn the_descriptor_follows_the_name_and_the_attributes() {
    let mut request = captured(&memory(DESCRIPTOR, 0)).unwrap();
    request.ea = vec![0xea; 8];
    let input = request.create_irp_input(&[b'x' as u16]).unwrap();
    assert_eq!(input[..2], [b'x', 0]);
    assert_eq!(input[2..10], [0xea; 8]);
    assert_eq!(input[10..], descriptor()[..]);
}

#[test]
fn a_create_without_security_names_none() {
    let request = transferred(&captured(&memory(0, 0)).unwrap());
    let security = request.create_security().unwrap();
    assert!(security.descriptor.is_empty());
    assert_eq!(security.client_qos, 0);
    assert_eq!(request.create_irp_input(&[b'x' as u16]).unwrap(), [b'x', 0]);
}

#[test]
fn an_unreadable_structure_stops_the_create() {
    assert_eq!(captured(&memory(0x9000, 0)).err(), Some(ACCESS_VIOLATION));
    assert_eq!(captured(&memory(0, 0x9000)).err(), Some(ACCESS_VIOLATION));
}

#[test]
fn a_malformed_structure_stops_the_create() {
    let mut bad = memory(DESCRIPTOR, 0);
    bad.0[3].1[0] = 9;
    assert!(captured(&bad).is_err());
    let mut bad = memory(0, QOS);
    bad.0[4].1[4] = 7;
    assert_eq!(captured(&bad).err(), Some(INVALID_PARAMETER));
}

/// The packet comes from a driver, so root believes neither structure.
#[test]
fn root_checks_what_the_driver_sent() {
    let good = captured(&memory(DESCRIPTOR, QOS)).unwrap();
    for descriptor in [vec![], vec![1, 0, 4, 0x80], good.security_descriptor.clone().unwrap()[..40].to_vec()] {
        let mut request = good.clone();
        request.security_descriptor = Some(descriptor);
        assert!(transferred(&request).create_security().is_err());
    }
    for qos in [vec![], vec![0; 11], vec![12, 0, 0, 0, 9, 0, 0, 0, 0, 0, 0, 0]] {
        let mut request = good.clone();
        request.security_qos = Some(qos);
        assert!(transferred(&request).create_security().is_err());
    }
}
