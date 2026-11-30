//! A source READ/WRITE request carries the exact native generation of every
//! provider-pool allocation that root may inspect after retaining the Reply.

use nt_io_abi::major;
use nt_io_manager::win32k_source_fsd_wire::{
    self as wire, SourceFsdRequest, SourceFsdResponse, WireError,
    BUFFERED, DIRECT, NEITHER,
};

const SYSTEM_VA: u64 = 0x1_0000_3000;
const SYSTEM_GENERATION: u64 = 0x8a19_2756_3bc4_de05;
const MDL_VA: u64 = 0x1_0000_4000;
const MDL_GENERATION: u64 = 0x7b28_3645_4ad3_ef16;

fn read(mode: u32) -> SourceFsdRequest<'static> {
    SourceFsdRequest {
        nonce: 11,
        source_irp_va: 0x1_0000_1000,
        source_ticket_serial: 12,
        native_allocation_generation: 13,
        device_object_va: 0x1_0000_2000,
        major: major::IRP_MJ_READ,
        transfer_mode: mode,
        byte_offset: 4096,
        input: &[],
        output_initial: if mode == BUFFERED { &[] } else { &[9, 8, 7, 6] },
        output_capacity: 4,
        event: None,
        system_buffer_va: if mode == BUFFERED { SYSTEM_VA } else { 0 },
        system_buffer_generation: if mode == BUFFERED { SYSTEM_GENERATION } else { 0 },
        mdl_va: if mode == DIRECT { MDL_VA } else { 0 },
        mdl_generation: if mode == DIRECT { MDL_GENERATION } else { 0 },
    }
}

fn write(mode: u32) -> SourceFsdRequest<'static> {
    SourceFsdRequest {
        major: major::IRP_MJ_WRITE,
        input: &[1, 2, 3],
        output_initial: &[],
        output_capacity: 0,
        ..read(mode)
    }
}

fn encoded(request: SourceFsdRequest<'_>) -> Vec<u8> {
    let mut packet = vec![0; wire::packet_len(request).expect("valid transfer mode")];
    wire::encode_request(request, &mut packet).expect("valid source FSD request");
    packet
}

fn generation_offset(packet: &[u8], generation: u64) -> usize {
    let bytes = generation.to_le_bytes();
    let matches: Vec<_> = packet.windows(8).enumerate()
        .filter_map(|(at, window)| (window == bytes).then_some(at)).collect();
    assert_eq!(matches.len(), 1, "one exact generation word in encoded request");
    matches[0]
}

#[test]
fn each_transfer_mode_roundtrips_only_its_owned_allocation_generation() {
    for request in [read(BUFFERED), read(DIRECT), read(NEITHER),
        write(BUFFERED), write(DIRECT), write(NEITHER)] {
        let mut packet = encoded(request);
        assert_eq!(wire::decode_request(&packet), Ok(request));
        match request.transfer_mode {
            BUFFERED => {
                assert_eq!(request.system_buffer_generation, SYSTEM_GENERATION);
                assert_eq!(request.mdl_generation, 0);
            }
            DIRECT => {
                assert_eq!(request.system_buffer_generation, 0);
                assert_eq!(request.mdl_generation, MDL_GENERATION);
            }
            NEITHER => {
                assert_eq!(request.system_buffer_generation, 0);
                assert_eq!(request.mdl_generation, 0);
            }
            _ => unreachable!(),
        }
        if request.major == major::IRP_MJ_READ {
            wire::publish_inline_terminal(&mut packet, 19, 0, 2, &[4, 5]).unwrap();
            assert_eq!(wire::decode_response(&packet), Ok(SourceFsdResponse::Inline {
                token: 19, status: 0, information: 2, output: &[4, 5],
            }));
        } else {
            wire::publish_pending(&mut packet, 19).unwrap();
            assert_eq!(wire::decode_response(&packet), Ok(SourceFsdResponse::Pending { token: 19 }));
        }
        if request.system_buffer_generation != 0 {
            generation_offset(&packet, SYSTEM_GENERATION);
        }
        if request.mdl_generation != 0 {
            generation_offset(&packet, MDL_GENERATION);
        }
    }
}

#[test]
fn missing_generation_or_address_is_rejected_for_buffered_and_direct_modes() {
    for (request, is_system) in [(read(BUFFERED), true), (read(DIRECT), false),
        (write(BUFFERED), true), (write(DIRECT), false)] {
        let missing_generation = if is_system {
            SourceFsdRequest { system_buffer_generation: 0, ..request }
        } else {
            SourceFsdRequest { mdl_generation: 0, ..request }
        };
        assert_eq!(wire::packet_len(missing_generation), Err(WireError::Malformed));
        let missing_address = if is_system {
            SourceFsdRequest { system_buffer_va: 0, ..request }
        } else {
            SourceFsdRequest { mdl_va: 0, ..request }
        };
        assert_eq!(wire::packet_len(missing_address), Err(WireError::Malformed));

        let mut packet = encoded(request);
        let generation = if is_system { SYSTEM_GENERATION } else { MDL_GENERATION };
        let offset = generation_offset(&packet, generation);
        packet[offset..offset + 8].fill(0);
        assert_eq!(wire::decode_request(&packet), Err(WireError::Malformed),
            "decoded request cannot silently lose the pool generation");
    }
}

#[test]
fn stale_nonzero_generation_stays_visible_for_exact_root_lease_validation() {
    for (request, is_system) in [(read(BUFFERED), true), (read(DIRECT), false)] {
        let mut packet = encoded(request);
        let original = if is_system { SYSTEM_GENERATION } else { MDL_GENERATION };
        let stale = original + 1;
        let offset = generation_offset(&packet, original);
        packet[offset..offset + 8].copy_from_slice(&stale.to_le_bytes());
        let decoded = wire::decode_request(&packet).expect("nonzero generation is correlation data");
        assert_ne!(decoded, request, "root must see and reject a stale allocation generation");
        assert_eq!(if is_system { decoded.system_buffer_generation } else { decoded.mdl_generation }, stale);
    }
}

#[test]
fn unused_allocation_identity_is_forbidden_by_the_transfer_mode() {
    for request in [
        SourceFsdRequest { mdl_va: MDL_VA, mdl_generation: MDL_GENERATION, ..read(BUFFERED) },
        SourceFsdRequest { system_buffer_va: SYSTEM_VA,
            system_buffer_generation: SYSTEM_GENERATION, ..read(DIRECT) },
        SourceFsdRequest { system_buffer_va: SYSTEM_VA,
            system_buffer_generation: SYSTEM_GENERATION, ..read(NEITHER) },
        SourceFsdRequest { mdl_va: MDL_VA, mdl_generation: MDL_GENERATION, ..read(NEITHER) },
    ] {
        assert_eq!(wire::packet_len(request), Err(WireError::Malformed));
    }
    for mode in [BUFFERED, DIRECT, NEITHER] {
        let empty = SourceFsdRequest {
            output_initial: &[], output_capacity: 0,
            system_buffer_va: 0, system_buffer_generation: 0,
            mdl_va: 0, mdl_generation: 0,
            ..read(mode)
        };
        assert_eq!(wire::decode_request(&encoded(empty)), Ok(empty),
            "zero-byte transfer owns no auxiliary allocation");
    }
}
