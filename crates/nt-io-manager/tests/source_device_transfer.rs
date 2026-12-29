use nt_io_manager::kernel_irp_builder::{
    IRP_BUFFERED_IO, IRP_DEALLOCATE_BUFFER, IRP_INPUT_OPERATION,
    SL_OVERRIDE_VERIFY_VOLUME, SL_WRITE_THROUGH,
};
use nt_io_manager::retained_query_path_forward::SourceIrpTicket;
use nt_io_manager::source_device_transfer::{
    admit_source_device_transfer, DeviceTransferKind, SourceDeviceTransfer, SourceDeviceTransferBuffers, SourceDeviceTransferRequest,
};
use nt_io_manager::source_irp_auxiliary::{
    SourceIrpAuxiliary, SourceIrpCompletionOwner,
    SourceMdlAllocationIdentity, SourceMemoryIdentity, SourcePoolAllocationIdentity,
};
use nt_io_manager::source_irp_ledger::{SourceIrpAllocation, SourceIrpOwner};
use nt_io_manager::{HostedDomainId, HostedDomainIdentity};

const DEVICE: u64 = 0x4000;
const SYSTEM: u64 = 0x9000;
const MDL: u64 = 0xa000;
const OUTPUT: u64 = 0xb000;

fn auxiliary() -> SourceIrpAuxiliary {
    let domain = HostedDomainIdentity {
        domain_id: HostedDomainId(7), cookie: 11,
    };
    SourceIrpAuxiliary {
        source: SourceIrpAllocation {
            owner: SourceIrpOwner::HostedDriver(3), domain,
            component_address: 0x2000, bytes: 0x150,
            stack_count: 2, pool_generation: 4,
        },
        ticket: SourceIrpTicket::new(domain, 5, 6).unwrap(),
        system_buffer: None,
        mdl: None,
        transfer_buffer: Some(SourceMemoryIdentity::MappedRange {
            component_address: OUTPUT, bytes: 512, exec_address: 0xc000,
        }),
        buffered_control: None,
        completion: SourceIrpCompletionOwner {
            thread_handle: 9, thread_object: 0x3000,
            event: SourceMemoryIdentity::MappedRange {
                component_address: 0x5000, bytes: 24, exec_address: 0x6000,
            },
            iosb: SourceMemoryIdentity::MappedRange {
                component_address: 0x7000, bytes: 16, exec_address: 0x8000,
            },
        },
    }
}

fn admit(
    request: SourceDeviceTransferRequest,
    auxiliary: SourceIrpAuxiliary,
) -> Option<SourceDeviceTransfer> {
    admit_source_device_transfer(request, SourceDeviceTransferBuffers::built(auxiliary)?)
}

fn request(auxiliary: SourceIrpAuxiliary) -> SourceDeviceTransferRequest {
    SourceDeviceTransferRequest {
        source: auxiliary.source,
        ticket: auxiliary.ticket,
        major: nt_io_abi::major::IRP_MJ_READ,
        minor: 0,
        device_object: DEVICE,
        target_device_object: DEVICE,
        file_object: 0,
        length: 512,
        key: 0,
        byte_offset: 0,
        stack_flags: SL_OVERRIDE_VERIFY_VOLUME,
        irp_flags: 0,
        system_buffer: 0,
        mdl: 0,
        user_buffer: OUTPUT,
    }
}

#[test]
fn fileless_read_retains_exact_neither_and_buffered_output_through_completion() {
    let neither = auxiliary();
    let admitted = admit(request(neither), neither).unwrap();
    assert_eq!(admitted.buffers.memory, neither.transfer_buffer);
    assert_eq!(admitted.buffers.completion, Some(neither.completion));
    assert_eq!(admitted.byte_offset, 0);

    let mut buffered = auxiliary();
    buffered.system_buffer = Some(SourcePoolAllocationIdentity {
        component_address: SYSTEM, capacity: 512, pool_generation: 8,
    });
    let buffered_request = SourceDeviceTransferRequest {
        irp_flags: IRP_BUFFERED_IO | IRP_DEALLOCATE_BUFFER | IRP_INPUT_OPERATION,
        system_buffer: SYSTEM,
        ..request(buffered)
    };
    let admitted = admit(buffered_request, buffered).unwrap();
    assert_eq!(admitted.buffers.memory, buffered.transfer_buffer);
    assert_eq!(admitted.buffers.system_buffer, buffered.system_buffer);
}

#[test]
fn direct_read_requires_the_pinned_mdl_and_output_mapping() {
    let mut direct = auxiliary();
    direct.mdl = Some(SourceMdlAllocationIdentity {
        pool: SourcePoolAllocationIdentity {
            component_address: MDL, capacity: 48, pool_generation: 12,
        },
        registry_generation: 13,
    });
    let direct_request = SourceDeviceTransferRequest {
        mdl: MDL, user_buffer: 0,
        ..request(direct)
    };
    let admitted = admit(direct_request, direct).unwrap();
    assert_eq!(admitted.buffers.mdl, direct.mdl);
    assert_eq!(admitted.buffers.memory, direct.transfer_buffer);
    assert!(admit(SourceDeviceTransferRequest {
        mdl: MDL + 1, ..direct_request
    }, direct).is_none());
    // A paging request that a file system passes down also names its buffer.
    assert_eq!(admit(SourceDeviceTransferRequest {
        user_buffer: OUTPUT, ..direct_request
    }, direct), Some(admitted));
}

#[test]
fn read_rejects_wrong_device_source_generation_and_mutated_shape() {
    let auxiliary = auxiliary();
    let valid = request(auxiliary);
    for wrong in [
        SourceDeviceTransferRequest { target_device_object: DEVICE + 8, ..valid },
        SourceDeviceTransferRequest { file_object: 0x1000, ..valid },
        SourceDeviceTransferRequest { major: nt_io_abi::major::IRP_MJ_CREATE, ..valid },
        SourceDeviceTransferRequest { major: nt_io_abi::major::IRP_MJ_FLUSH_BUFFERS, ..valid },
        SourceDeviceTransferRequest { stack_flags: SL_WRITE_THROUGH, ..valid },
        SourceDeviceTransferRequest { length: 513, ..valid },
        SourceDeviceTransferRequest { irp_flags: IRP_INPUT_OPERATION, ..valid },
        SourceDeviceTransferRequest { system_buffer: SYSTEM, ..valid },
        SourceDeviceTransferRequest { stack_flags: 0x80, ..valid },
        SourceDeviceTransferRequest {
            source: SourceIrpAllocation {
                pool_generation: auxiliary.source.pool_generation + 1,
                ..auxiliary.source
            }, ..valid
        },
        SourceDeviceTransferRequest {
            ticket: SourceIrpTicket::new(auxiliary.source.domain, 5, 7).unwrap(), ..valid
        },
    ] {
        assert!(admit(wrong, auxiliary).is_none(), "{wrong:?}");
    }
}

#[test]
fn filesystem_paging_and_noncached_reads_keep_their_request_flags() {
    // A filesystem reads its volume non-cached, and passes a paging read down with
    // IoPageRead's IRP_PAGING_IO|IRP_NOCACHE|IRP_SYNCHRONOUS_PAGING_IO (NT5 fastfat read.c).
    let neither = auxiliary();
    for (raw, expected) in [
        (0x43, nt_io_manager::irp_request_flags::IrpRequestFlags::paging(
            nt_io_manager::irp_request_flags::PagingTransfer::Read)),
        (0x01, nt_io_manager::irp_request_flags::IrpRequestFlags::api(false, true)),
    ] {
        let admitted = admit(
            SourceDeviceTransferRequest { irp_flags: raw, ..request(neither) }, neither,
        )
        .unwrap_or_else(|| panic!("driver word {raw:#x}"));
        assert_eq!(admitted.request_flags, expected);
    }
    let mut buffered = auxiliary();
    buffered.system_buffer = Some(SourcePoolAllocationIdentity {
        component_address: SYSTEM, capacity: 512, pool_generation: 8,
    });
    let admitted = admit(SourceDeviceTransferRequest {
        irp_flags: IRP_BUFFERED_IO | IRP_DEALLOCATE_BUFFER | IRP_INPUT_OPERATION | 0x03,
        system_buffer: SYSTEM,
        ..request(buffered)
    }, buffered).unwrap();
    assert!(admitted.request_flags.is_paging_io());
    // Words NT never issues for READ, or I/O Manager completion state, are refused.
    for raw in [0x02, 0x03, 0x80, 0x800] {
        assert!(admit(
            SourceDeviceTransferRequest { irp_flags: raw, ..request(neither) }, neither,
        ).is_none(), "{raw:#x}");
    }
}

/// #1300: a partition driver adds its offset to a file system's READ and passes the packet on to
/// the disk. Nobody in that driver waits for it.
#[test]
fn a_read_the_driver_was_sent_is_passed_on_without_a_waiter() {
    let built = auxiliary();
    let source = SourceIrpAllocation { owner: SourceIrpOwner::HostedCaller(3), ..built.source };
    let sent = SourceDeviceTransferBuffers {
        source,
        ticket: built.ticket,
        memory: built.transfer_buffer,
        system_buffer: None,
        mdl: None,
        completion: None,
    };
    let passed_on = SourceDeviceTransferRequest { source, byte_offset: 0x10_0000, ..request(built) };
    let admitted = admit_source_device_transfer(passed_on, sent).unwrap();
    assert_eq!((admitted.byte_offset, admitted.buffers), (0x10_0000, sent));
    assert!(admit_source_device_transfer(request(built), sent).is_none(), "another packet's memory");
}

/// #1367: exFAT makes its packets with `IoAllocateIrp`, gives them the MDL of its own pool, and
/// names the operation in `Irp->Flags`.
#[test]
fn a_file_system_reads_and_writes_with_a_packet_of_its_own() {
    let mut direct = auxiliary();
    direct.mdl = Some(SourceMdlAllocationIdentity {
        pool: SourcePoolAllocationIdentity {
            component_address: MDL, capacity: 48, pool_generation: 12,
        },
        registry_generation: 13,
    });
    let packet = |major, irp_flags| SourceDeviceTransferRequest {
        major, irp_flags, mdl: MDL, user_buffer: 0, ..request(direct)
    };
    use nt_io_abi::major::{IRP_MJ_READ, IRP_MJ_WRITE};
    let read = admit(packet(IRP_MJ_READ, 0x100), direct).unwrap();
    assert_eq!((read.kind, read.input_length(), read.output_length()),
        (DeviceTransferKind::Read, 0, 512));
    let write = admit(packet(IRP_MJ_WRITE, 0x200), direct).unwrap();
    assert_eq!((write.kind, write.input_length(), write.output_length()),
        (DeviceTransferKind::Write, 512, 0));
    assert_eq!(write.buffers.memory, direct.transfer_buffer);
    assert!(admit(SourceDeviceTransferRequest {
        stack_flags: SL_WRITE_THROUGH, ..packet(IRP_MJ_WRITE, 0)
    }, direct).is_some());
    // The bit of another operation.
    assert!(admit(packet(IRP_MJ_READ, 0x200), direct).is_none());
    assert!(admit(packet(IRP_MJ_WRITE, 0x100), direct).is_none());
}

#[test]
fn a_buffered_write_has_its_data_in_the_system_buffer() {
    let mut buffered = auxiliary();
    buffered.transfer_buffer = None;
    buffered.system_buffer = Some(SourcePoolAllocationIdentity {
        component_address: SYSTEM, capacity: 512, pool_generation: 8,
    });
    let write = SourceDeviceTransferRequest {
        major: nt_io_abi::major::IRP_MJ_WRITE,
        irp_flags: IRP_BUFFERED_IO | IRP_DEALLOCATE_BUFFER,
        system_buffer: SYSTEM,
        user_buffer: 0,
        ..request(buffered)
    };
    let admitted = admit(write, buffered).unwrap();
    assert_eq!((admitted.buffers.memory, admitted.buffers.system_buffer),
        (None, buffered.system_buffer));
    assert!(admit(SourceDeviceTransferRequest { length: 513, ..write }, buffered).is_none());
    assert!(admit(SourceDeviceTransferRequest { system_buffer: SYSTEM + 8, ..write }, buffered)
        .is_none());
    // Without any buffer there is nothing to write.
    buffered.system_buffer = None;
    assert!(admit(SourceDeviceTransferRequest { system_buffer: 0, irp_flags: 0, ..write }, buffered)
        .is_none());
}

#[test]
fn a_flush_and_a_shutdown_have_no_data() {
    let mut nothing = auxiliary();
    nothing.transfer_buffer = None;
    for (major, kind) in [
        (nt_io_abi::major::IRP_MJ_FLUSH_BUFFERS, DeviceTransferKind::Flush),
        (nt_io_abi::major::IRP_MJ_SHUTDOWN, DeviceTransferKind::Shutdown),
    ] {
        // Whatever its parameters say.
        let request = SourceDeviceTransferRequest {
            major,
            user_buffer: 0,
            stack_flags: 0,
            ..request(nothing)
        };
        let admitted = admit(request, nothing).unwrap();
        assert_eq!((admitted.kind, admitted.length), (kind, 0));
        assert_eq!((admitted.kind.major(), admitted.kind.has_data()), (major, false));
        assert_eq!((admitted.input_length(), admitted.output_length()), (0, 0));
        for wrong in [
            SourceDeviceTransferRequest { user_buffer: OUTPUT, ..request },
            SourceDeviceTransferRequest { file_object: 0x1000, ..request },
        ] {
            assert!(admit(wrong, nothing).is_none());
        }
    }
}
