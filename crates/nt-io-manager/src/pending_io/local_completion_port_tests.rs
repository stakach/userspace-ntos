//! Completion-port packets of local and hosted File operations.

use super::*;
use nt_io_completion::FileCompletionId;

const ID: u64 = 81;
const STATUS_PENDING: u32 = nt_status::NtStatus::PENDING.raw() as u32;

fn request(route: PendingFileRoute, major: u8, operation: PendingFileIoOperation) -> PendingFileIo {
    PendingFileIo {
        route,
        irp_id: ID,
        major,
        operation,
        tid: 82,
        badge: 83,
        iosb_va: 0x1000,
        apc_context: 0x3000,
        completion_port_suppressed: false,
        signal_file: true,
        publish_iocp: true,
        event_obj_idx: u64::MAX,
        ..PendingFileIo::default()
    }
}

fn inline_read(route: PendingFileRoute) -> PendingFileIo {
    request(
        route,
        nt_io_abi::major::IRP_MJ_LOCK_CONTROL,
        PendingFileIoOperation::OwnedInline(PendingOwnedInline {
            status: 0,
            information: 8,
        }),
    )
}

fn byte_lock() -> PendingFileIo {
    request(
        PendingFileRoute::Local(LocalFileObject::ReadonlyFile(4)),
        nt_io_abi::major::IRP_MJ_LOCK_CONTROL,
        PendingFileIoOperation::LocalByteLock(PendingLocalByteLock {
            wait_id: 1,
            status: STATUS_PENDING,
            alertable: false,
        }),
    )
}

fn directory_notify() -> PendingFileIo {
    request(
        PendingFileRoute::Local(LocalFileObject::Overlay(0)),
        nt_io_abi::major::IRP_MJ_DIRECTORY_CONTROL,
        PendingFileIoOperation::LocalDirectoryNotify(PendingLocalDirectoryNotify {
            notify_id: 1,
            status: STATUS_PENDING,
            information: 0,
            alertable: false,
        }),
    )
}

#[test]
fn hosted_packets_are_routed_exactly_as_before() {
    for mut hosted in [
        request(
            PendingFileRoute::Hosted(41),
            nt_io_abi::major::IRP_MJ_READ,
            PendingFileIoOperation::Transfer,
        ),
        inline_read(PendingFileRoute::Hosted(41)),
    ] {
        hosted.completion_port_suppressed = true;
        assert_eq!(
            hosted.completion_packet(0x8000_0005, 12),
            FileCompletionPacketRequest {
                file: FileCompletionId::hosted(41),
                apc_context: 0x3000,
                status: 0x8000_0005,
                information: 12,
                completed_inline: false,
                suppressed: true,
            }
        );
    }
    // A hosted inline completion still never owns a port packet.
    assert!(PendingFileIoTable::new()
        .park(inline_read(PendingFileRoute::Hosted(41)))
        .is_none());
}

#[test]
fn local_packets_name_the_file_object_and_whether_it_completed_inline() {
    let overlay = PendingFileRoute::Local(LocalFileObject::Overlay(0));
    let inline = inline_read(overlay).completion_packet(0, 8);
    assert_eq!(inline.file, FileCompletionId::local_overlay(0));
    assert!(inline.completed_inline);
    let mut buffered = inline_read(PendingFileRoute::Local(LocalFileObject::ReadonlyFile(4)));
    buffered.major = nt_io_abi::major::IRP_MJ_READ;
    buffered.operation = PendingFileIoOperation::LocalBuffered(PendingLocalBuffered {
        status: 0,
        information: 0,
    });
    let packet = buffered.completion_packet(0, 0);
    assert_eq!(packet.file, FileCompletionId::local_readonly(4));
    assert!(packet.completed_inline);
    for pending in [byte_lock(), directory_notify()] {
        assert!(!pending.completion_packet(0, 0).completed_inline);
    }
}

#[test]
fn local_operations_owe_their_port_packet_before_acknowledgement() {
    for pending in [
        inline_read(PendingFileRoute::Local(LocalFileObject::Overlay(0))),
        byte_lock(),
        directory_notify(),
    ] {
        let mut table = PendingFileIoTable::new();
        let slot = table
            .park(pending)
            .expect("a local port packet is a valid surface");
        for flag in [IO_DELIVERY_IOSB_PUBLISHED, IO_DELIVERY_FILE_PUBLISHED] {
            table.mark_delivery_exact(slot, ID, flag).unwrap();
        }
        assert!(!table.completion_surfaces_settled_exact(slot, ID));
        table
            .mark_delivery_exact(slot, ID, IO_DELIVERY_IOCP_PUBLISHED)
            .unwrap();
        assert!(table.completion_surfaces_settled_exact(slot, ID));
    }
    // An APC routine still excludes the port.
    let mut apc = byte_lock();
    apc.apc_routine = 0x2000;
    assert!(PendingFileIoTable::new().park(apc).is_none());
}
