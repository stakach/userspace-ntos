use super::*;

const QUERY: PendingSecurityRequest = PendingSecurityRequest::Query {
    security_information: 4,
    descriptor_va: 0x7000,
    length: 64,
    return_length_va: 0x6ff8,
};

fn request(irp: u64, request: PendingSecurityRequest) -> PendingFileIo {
    PendingFileIo {
        route: PendingFileRoute::Hosted(11),
        irp_id: irp,
        major: request.major(),
        operation: PendingFileIoOperation::Security(request),
        tid: 13,
        completion_port_suppressed: true,
        event_obj_idx: u64::MAX,
        ..PendingFileIo::default()
    }
}

#[test]
fn a_pended_security_request_has_its_own_major_and_no_generic_surface() {
    let mut table = PendingFileIoTable::new();
    assert!(table.park(request(20, QUERY)).is_some());
    assert!(table.park(request(21, PendingSecurityRequest::Set)).is_some());
    for broken in [
        PendingFileIo { major: nt_io_abi::major::IRP_MJ_SET_SECURITY, ..request(22, QUERY) },
        PendingFileIo { major: nt_io_abi::major::IRP_MJ_QUERY_INFORMATION, ..request(23, QUERY) },
        PendingFileIo { output_va: 0x7000, output_len: 64, ..request(24, QUERY) },
        PendingFileIo { iosb_va: 0x5000, ..request(25, PendingSecurityRequest::Set) },
        PendingFileIo {
            route: PendingFileRoute::Local(LocalFileObject::Overlay(1)),
            ..request(26, QUERY)
        },
    ] {
        assert_eq!(table.park(broken), None);
    }
}

#[test]
fn the_answer_settles_the_row_once() {
    let mut table = PendingFileIoTable::new();
    for (irp, operation) in [(20, QUERY), (21, PendingSecurityRequest::Set)] {
        let slot = table.park(request(irp, operation)).unwrap();
        let identity = table.identity(slot).unwrap();
        assert_eq!(table.get(slot).unwrap().owned_terminal_result(), None);
        assert_eq!(table.complete_formatted_answer_exact(identity, irp + 9, 0), None);
        assert_eq!(table.complete_formatted_answer_exact(identity, irp, 0xc000_0023), Some(()));
        assert_eq!(table.get(slot).unwrap().owned_syscall_status(), Some(0xc000_0023));
        assert_eq!(table.complete_formatted_answer_exact(identity, irp, 0), None);
    }
}
