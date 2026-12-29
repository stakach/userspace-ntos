use super::*;

fn device(f: &mut Fixture, path: &str) -> (DriverId, DeviceId) {
    let mut majors = MajorFunctionTable::new();
    majors.set_all(DispatchTarget::DriverPeer(DriverPeerId(0)));
    let driver =
        f.io.create_driver_peer_with_major_table(
            &NtPath::parse_str(path).unwrap(),
            Box::new(MockDriverBackend::new()),
            majors,
        )
        .unwrap();
    let device =
        f.io.create_device(
            driver,
            None,
            DeviceType::UNKNOWN,
            DeviceCharacteristics::empty(),
            DeviceFlags::BUFFERED_IO,
            0,
        )
        .unwrap();
    (driver, device)
}

fn stack_fixture() -> (Fixture, DeviceId, DriverId, DeviceId) {
    let mut f = fixture();
    let (_, lower) = device(&mut f, r"\Driver\ExactLower");
    let (upper_driver, upper) = device(&mut f, r"\Driver\ExactUpper");
    f.io.attach_device_to_stack(f.device, lower).unwrap();
    f.io.attach_device_to_stack(upper, f.device).unwrap();
    (f, lower, upper_driver, upper)
}

fn request(f: &Fixture, method: u32, internal: bool) -> ExternalFileIrpRequest {
    let control = crate::DeviceControlParameters {
        ioctl_code: 0x0022_0000 | method,
        input_len: 4,
        output_len: 4,
        output_address: 0,
    };
    ExternalFileIrpRequest {
        file_id: None,
        user_data: 0,
        major: if internal {
            major::IRP_MJ_INTERNAL_DEVICE_CONTROL
        } else {
            major::IRP_MJ_DEVICE_CONTROL
        },
        parameters: if internal {
            IoParameters::InternalDeviceControl(control)
        } else {
            IoParameters::DeviceControl(control)
        },
        ..read(f)
    }
}

fn control_buffers() -> ExternalFileIrpBuffers {
    ExternalFileIrpBuffers::new(vec![1, 2, 3, 4], vec![9; 4])
}

#[test]
fn fileless_partition_read_dispatches_at_exact_lower_device() {
    let (mut f, lower, _, upper) = stack_fixture();
    let request = ExternalFileIrpRequest {
        device_id: lower,
        file_id: None,
        user_data: 0,
        parameters: IoParameters::Read(ReadWriteParameters {
            length: 512,
            offset: 512,
            ..Default::default()
        }),
        stack_flags: StackFlags::from_bits_retain(
            crate::kernel_irp_builder::SL_OVERRIDE_VERIFY_VOLUME,
        ),
        ..read(&f)
    };
    let policy = ExternalFileIrpDispatchPolicy::TransferAtDevice;
    let buffers = || ExternalFileIrpBuffers::new(vec![], vec![0; 512]);
    let prepared = policy.prepare(&mut f.io, request, buffers()).unwrap();
    assert_eq!(prepared.route().device_id(), lower);
    assert_ne!(prepared.route().device_id(), upper);
    assert_eq!(prepared.projection().file_id, None);
    assert_eq!(prepared.projection().flags.bits(),
        crate::kernel_irp_builder::SL_OVERRIDE_VERIFY_VOLUME);
    assert_eq!(policy.output_capture(), ExternalFileIrpOutputCapture::Information);
    let invocation = f.io.begin_prepared_external_file_irp(prepared).unwrap();
    let owner = match f.io.finish_external_file_irp(
        invocation.returned(ExternalFileIrpOutcome::Pending),
    ).unwrap() {
        ExternalFileIrpResult::Pending(owner) => owner,
        other => panic!("expected pending exact-device READ, got {other:?}"),
    };
    publish_policy_completion(&mut f, &owner, NtStatus::SUCCESS, 512);
    let completion = f.io.prepare_external_file_irp_completion_with_capture(
        owner, policy.output_capture(),
    ).unwrap();
    assert_eq!(completion.capture_len(), 512);
    let mut copy = f.io.begin_external_file_irp_copy(completion, 512).unwrap();
    copy.staging_mut().fill(0x5a);
    let completion = f.io.finish_external_file_irp_copy(
        copy.returned(ExternalFileIrpCopyOutcome::Copied { bytes: 512 }),
    ).unwrap();
    let ack = f.io.begin_external_file_irp_acknowledgement(completion).unwrap();
    let (receipt, returned_buffers) = f.io.finish_external_file_irp_completion(
        ack.acknowledged(ExternalFileIrpAcknowledgement::Acknowledged),
    ).unwrap();
    assert!(f.io.accepts_external_file_irp_receipt(&receipt));
    assert_eq!(receipt.completion().information, 512);
    assert_eq!(returned_buffers.output(), &[0x5a; 512]);

    let mut wrong_file = read(&f);
    wrong_file.device_id = lower;
    wrong_file.parameters = IoParameters::Read(ReadWriteParameters { length: 512, ..Default::default() });
    assert_eq!(policy.prepare(&mut f.io, wrong_file, buffers()).err(), Some(NtStatus::INVALID_PARAMETER));

    let mut wrong_device = read(&f);
    wrong_device.file_id = None;
    wrong_device.device_id = DeviceId::new(8, 9);
    wrong_device.parameters = IoParameters::Read(ReadWriteParameters { length: 512, ..Default::default() });
    assert_eq!(policy.prepare(&mut f.io, wrong_device, buffers()).err(), Some(NtStatus::INVALID_PARAMETER));

    let mut wrong_major = read(&f);
    wrong_major.file_id = None;
    wrong_major.device_id = lower;
    wrong_major.major = major::IRP_MJ_WRITE;
    wrong_major.parameters = IoParameters::Read(ReadWriteParameters { length: 512, ..Default::default() });
    assert_eq!(policy.prepare(&mut f.io, wrong_major, buffers()).err(), Some(NtStatus::INVALID_PARAMETER));

    let mut wrong_length = read(&f);
    wrong_length.file_id = None;
    wrong_length.device_id = lower;
    wrong_length.parameters = IoParameters::Read(ReadWriteParameters { length: 511, ..Default::default() });
    assert_eq!(policy.prepare(&mut f.io, wrong_length, buffers()).err(), Some(NtStatus::INVALID_PARAMETER));
}

/// #1367: a file system writes to its volume and flushes it, without a File.
#[test]
fn fileless_write_and_flush_dispatch_at_the_exact_device() {
    let (mut f, lower, _, _) = stack_fixture();
    let at_lower = |f: &Fixture, major, parameters| ExternalFileIrpRequest {
        device_id: lower, file_id: None, user_data: 0, major, parameters, ..read(f)
    };
    let policy = ExternalFileIrpDispatchPolicy::TransferAtDevice;
    let data = ReadWriteParameters { length: 4, offset: 512, ..Default::default() };
    let write = at_lower(&f, major::IRP_MJ_WRITE, IoParameters::Write(data));
    let prepared = policy.prepare(&mut f.io, write,
        ExternalFileIrpBuffers::new(vec![1, 2, 3, 4], vec![])).unwrap();
    assert_eq!(prepared.route().device_id(), lower);
    assert_eq!(prepared.projection().major, major::IRP_MJ_WRITE);
    // A filter also passes a shutdown on to the file system below it.
    for (major, parameters) in [
        (major::IRP_MJ_FLUSH_BUFFERS, IoParameters::FlushBuffers),
        (major::IRP_MJ_SHUTDOWN, IoParameters::Shutdown),
    ] {
        let request = at_lower(&f, major, parameters);
        let prepared = policy.prepare(&mut f.io, request,
            ExternalFileIrpBuffers::new(vec![], vec![])).unwrap();
        assert_eq!((prepared.route().device_id(), prepared.projection().major), (lower, major));
    }
    let mismatch = at_lower(&f, major::IRP_MJ_READ, IoParameters::Write(data));
    assert_eq!(policy.prepare(&mut f.io, mismatch,
        ExternalFileIrpBuffers::new(vec![1, 2, 3, 4], vec![])).err(),
        Some(NtStatus::INVALID_PARAMETER));
}

#[test]
fn buffered_lower_control_retains_full_header_until_copy_and_ack() {
    let (mut f, lower, _, _) = stack_fixture();
    let policy = ExternalFileIrpDispatchPolicy::BufferedDeviceControlAtDevice;
    let request = ExternalFileIrpRequest {
        device_id: lower,
        parameters: IoParameters::DeviceControl(crate::DeviceControlParameters {
            ioctl_code: 0x002d_1400, // IOCTL_STORAGE_QUERY_PROPERTY, METHOD_BUFFERED
            input_len: 12,
            output_len: 8,
            output_address: 0,
        }),
        ..request(&f, 0, false)
    };
    let query = vec![0u8; 12]; // StorageDeviceProperty / PropertyStandardQuery
    let prepared = policy.prepare(&mut f.io, request, ExternalFileIrpBuffers::new(query.clone(), vec![0; 8])).unwrap();
    assert_eq!(prepared.route().device_id(), lower);
    assert_eq!(prepared.projection().file_id, None);
    assert_eq!(policy.output_capture(), ExternalFileIrpOutputCapture::BufferedDeviceControlCapacity);
    let invocation = f.io.begin_prepared_external_file_irp(prepared).unwrap();
    let owner = match f.io.finish_external_file_irp(invocation.returned(ExternalFileIrpOutcome::Pending)).unwrap() {
        ExternalFileIrpResult::Pending(owner) => owner,
        other => panic!("expected pending lower control, got {other:?}"),
    };
    publish_policy_completion(&mut f, &owner, NtStatus::SUCCESS, 0);
    let completion = f.io.prepare_external_file_irp_completion_with_capture(owner, policy.output_capture()).unwrap();
    assert_eq!(completion.capture_len(), 8);
    let completion = f.io.begin_external_file_irp_acknowledgement(completion).unwrap_err().into_owner();
    let mut copy = f.io.begin_external_file_irp_copy(completion, 8).unwrap();
    let header = [8u8, 0, 0, 0, 0x30, 0, 0, 0];
    copy.staging_mut().copy_from_slice(&header);
    let completion = f.io.finish_external_file_irp_copy(copy.returned(ExternalFileIrpCopyOutcome::Copied { bytes: 8 })).unwrap();
    let ack = f.io.begin_external_file_irp_acknowledgement(completion).unwrap();
    let (receipt, buffers) = f.io.finish_external_file_irp_completion(
        ack.acknowledged(ExternalFileIrpAcknowledgement::Acknowledged),
    ).unwrap();
    assert!(f.io.accepts_external_file_irp_receipt(&receipt));
    assert_eq!(receipt.completion().information, 0);
    assert_eq!(buffers.input(), query);
    assert_eq!(buffers.output(), header);
}

/// A driver may name the File it opened in the control it builds for that File's device, as the
/// mount manager does (#1169).
#[test]
fn a_kernel_control_may_carry_the_file_opened_on_its_device() {
    for policy in [ExternalFileIrpDispatchPolicy::BufferedDeviceControlAtDevice,
        ExternalFileIrpDispatchPolicy::DeviceControlAtDevice]
    {
        let (mut f, lower, _, upper) = stack_fixture();
        let file = read(&f).file_id;
        assert!(file.is_some());
        // The device of the File, or what `IoGetAttachedDeviceReference` returns for it.
        for device_id in [f.device, upper] {
            let request = ExternalFileIrpRequest { file_id: file, device_id, ..request(&f, 0, false) };
            let prepared = policy.prepare(&mut f.io, request, control_buffers()).unwrap();
            assert_eq!(prepared.route().device_id(), device_id);
            assert_eq!(prepared.projection().file_id, file);
            // The request still belongs to the device of the File.
            assert_eq!(f.io.irp(prepared.irp_id()).unwrap().origin_device_id, f.device);
            assert!(f.io.discard_prepared_external_file_irp(prepared).is_ok());
        }
        let request = ExternalFileIrpRequest { file_id: file, device_id: lower, ..request(&f, 0, false) };
        assert_eq!(policy.prepare(&mut f.io, request, control_buffers()).err(),
            Some(NtStatus::INVALID_HANDLE), "a File of another device");
    }
}

#[test]
fn capacity_capture_policy_rejects_other_methods_and_mismatched_lengths() {
    let mut f = fixture();
    let policy = ExternalFileIrpDispatchPolicy::BufferedDeviceControlAtDevice;
    for method in [1u32, 2, 3] {
        let mut request = request(&f, method, false);
        request.parameters = IoParameters::DeviceControl(crate::DeviceControlParameters {
            ioctl_code: 0x002d_1400 | method,
            input_len: 12,
            output_len: 8,
            output_address: 0,
        });
        assert_eq!(
            policy.prepare(&mut f.io, request, ExternalFileIrpBuffers::new(vec![0; 12], vec![0; 8])).err(),
            Some(NtStatus::INVALID_PARAMETER),
        );
    }
    let mut wrong_length = request(&f, 0, false);
    wrong_length.parameters = IoParameters::DeviceControl(crate::DeviceControlParameters {
        ioctl_code: 0x002d_1400,
        input_len: 12,
        output_len: 8,
        output_address: 0,
    });
    assert_eq!(
        policy.prepare(&mut f.io, wrong_length, ExternalFileIrpBuffers::new(vec![0; 11], vec![0; 8])).err(),
        Some(NtStatus::INVALID_PARAMETER),
    );
}

#[test]
fn scsi_srb_requires_pointer_free_exact_pdo_admission() {
    use crate::scsi_srb_transport::{ScsiParameters, ScsiSrbRoute, WDM_X64_LEGACY_SRB_SIZE};
    use crate::{HostedDomainId, HostedDomainIdentity};

    let (mut f, _, _, _) = stack_fixture();
    let route = ScsiSrbRoute {
        pdo: f.device,
        provider: HostedDomainIdentity {
            domain_id: HostedDomainId::new(3, 2), cookie: 9,
        },
        relation_generation: 7,
        provider_pdo: 0x9000,
    };
    let mut source = [0u8; WDM_X64_LEGACY_SRB_SIZE];
    source[..2].copy_from_slice(&(WDM_X64_LEGACY_SRB_SIZE as u16).to_le_bytes());
    source[0x0b] = 2;
    source[0x10..0x14].copy_from_slice(&3u32.to_le_bytes());
    source[0x18..0x20].copy_from_slice(&0x1111u64.to_le_bytes());
    source[0x20..0x28].copy_from_slice(&0x2222u64.to_le_bytes());
    let parameters = IoParameters::Scsi(
        ScsiParameters::from_source(route, &source, 3, 2).unwrap(),
    );
    let mut ordinary = request(&f, 0, true);
    ordinary.parameters = parameters.clone();
    let buffers = || ExternalFileIrpBuffers::new(vec![1; 5], vec![0; 64 + 0x58 + 5]);
    assert_eq!(f.io.prepare_external_file_irp_owned(ordinary, buffers()).err(),
        Some(NtStatus::INVALID_PARAMETER));

    let mut exact = request(&f, 0, true);
    exact.parameters = parameters.clone();
    let policy = ExternalFileIrpDispatchPolicy::ScsiAtDevice;
    assert_eq!(policy.output_capture(), ExternalFileIrpOutputCapture::Scsi);
    let prepared = policy.prepare(&mut f.io, exact, buffers()).unwrap();
    assert_eq!(prepared.route().device_id(), f.device);
    assert_eq!(prepared.projection().parameters, parameters);
    assert_eq!(prepared.projection().major, major::IRP_MJ_INTERNAL_DEVICE_CONTROL);

    let mut bad_route = route;
    bad_route.pdo = DeviceId::new(8, 9);
    let mut stale = request(&f, 0, true);
    stale.parameters = IoParameters::Scsi(
        ScsiParameters::from_source(bad_route, &source, 3, 2).unwrap(),
    );
    assert_eq!(f.io.prepare_external_scsi_irp_owned_at_device(stale, buffers()).err(),
        Some(NtStatus::INVALID_PARAMETER));
}

/// The whole block comes back, whatever the status: a query reports no length, and a failed
/// receive may still name its sender.
#[test]
fn a_tdi_request_keeps_its_minor_code_file_and_whole_block() {
    let policy = ExternalFileIrpDispatchPolicy::TdiAtDevice;
    assert_eq!(policy.output_capture(), ExternalFileIrpOutputCapture::Tdi);
    let mut f = fixture();
    let tdi = |f: &Fixture, minor: u8, image_len: u32, with_file: bool| {
        let mut request = request(f, 0, true);
        request.file_id = with_file.then_some(f.file);
        request.parameters = IoParameters::Tdi(crate::TdiParameters { minor, image_len });
        request
    };
    let block = || ExternalFileIrpBuffers::new(vec![1; 88], vec![0; 88]);
    for refused in [tdi(&f, 9, 87, true), tdi(&f, 0, 88, true), tdi(&f, 9, 88, false)] {
        assert_eq!(policy.prepare(&mut f.io, refused, block()).err(),
            Some(NtStatus::INVALID_PARAMETER));
    }
    let other = tdi(&f, 9, 88, true);
    assert_eq!(
        ExternalFileIrpDispatchPolicy::DeviceControlAtDevice.prepare(&mut f.io, other, block()).err(),
        Some(NtStatus::INVALID_PARAMETER),
    );
    let accepted = tdi(&f, 9, 88, true);
    let prepared = policy.prepare(&mut f.io, accepted, block()).unwrap();
    assert_eq!(prepared.projection().minor, 9);
    assert_eq!(prepared.projection().file_id, Some(f.file));
    let invocation = f.io.begin_prepared_external_file_irp(prepared).unwrap();
    let returned = invocation.returned(ExternalFileIrpOutcome::Pending);
    let owner = match f.io.finish_external_file_irp(returned).unwrap() {
        ExternalFileIrpResult::Pending(owner) => owner,
        other => panic!("{other:?}"),
    };
    publish_policy_completion(&mut f, &owner, NtStatus::CANCELLED, 0);
    let completion = f
        .io
        .prepare_external_file_irp_completion_with_capture(owner, policy.output_capture())
        .unwrap();
    assert_eq!(completion.capture_len(), 88);
}

#[test]
fn method_neither_mutable_input_is_captured_before_ack_with_zero_output_length() {
    for len in [16usize, 40, 48] {
        let mut f = fixture();
        let mut request = request(&f, nt_io_abi::ioctl::METHOD_NEITHER, true);
        request.parameters = IoParameters::InternalDeviceControl(crate::DeviceControlParameters {
            ioctl_code: 0x0022_0000 | nt_io_abi::ioctl::METHOD_NEITHER,
            input_len: len as u32,
            output_len: 0,
            output_address: 0,
        });
        let policy = ExternalFileIrpDispatchPolicy::MutableMethodNeitherInputAtDevice;
        assert_eq!(
            policy.output_capture(),
            ExternalFileIrpOutputCapture::MethodNeitherInput
        );
        let prepared = policy
            .prepare(
                &mut f.io,
                request,
                ExternalFileIrpBuffers::new(vec![1; len], vec![]),
            )
            .unwrap();
        let invocation = f.io.begin_prepared_external_file_irp(prepared).unwrap();
        let owner = match f
            .io
            .finish_external_file_irp(invocation.returned(ExternalFileIrpOutcome::Pending))
            .unwrap()
        {
            ExternalFileIrpResult::Pending(owner) => owner,
            other => panic!("expected pending mutable input, got {other:?}"),
        };
        publish_policy_completion(&mut f, &owner, NtStatus::SUCCESS, 0);
        let completion =
            f.io.prepare_external_file_irp_completion_with_capture(
                owner,
                ExternalFileIrpOutputCapture::MethodNeitherInput,
            )
            .unwrap();
        assert_eq!(completion.capture_len(), len);
        let rejection =
            f.io.begin_external_file_irp_acknowledgement(completion)
                .err()
                .expect("mutable input is required before ACK");
        assert_eq!(rejection.status(), NtStatus::DELETE_PENDING);
        let mut copy =
            f.io.begin_external_file_irp_copy(rejection.into_owner(), len)
                .unwrap();
        assert_eq!(
            copy.capture_kind(),
            ExternalFileIrpOutputCapture::MethodNeitherInput
        );
        copy.staging_mut().fill(7);
        let completion =
            f.io.finish_external_file_irp_copy(
                copy.returned(ExternalFileIrpCopyOutcome::Copied { bytes: len }),
            )
            .unwrap();
        let ack =
            f.io.begin_external_file_irp_acknowledgement(completion)
                .unwrap();
        let (_, buffers) =
            f.io.finish_external_file_irp_completion(
                ack.acknowledged(ExternalFileIrpAcknowledgement::Acknowledged),
            )
            .unwrap();
        assert_eq!(buffers.input(), vec![7; len].as_slice());
        assert!(buffers.output().is_empty());
    }
}

#[test]
fn mutable_method_neither_input_rejects_more_than_one_page() {
    let mut f = fixture();
    let mut request = request(&f, nt_io_abi::ioctl::METHOD_NEITHER, true);
    let len = 4097usize;
    request.parameters = IoParameters::InternalDeviceControl(crate::DeviceControlParameters {
        ioctl_code: 0x0022_0000 | nt_io_abi::ioctl::METHOD_NEITHER,
        input_len: len as u32,
        output_len: 0,
        output_address: 0,
    });
    let result = ExternalFileIrpDispatchPolicy::MutableMethodNeitherInputAtDevice.prepare(
        &mut f.io,
        request,
        ExternalFileIrpBuffers::new(vec![1; len], vec![]),
    );
    assert_eq!(result.err(), Some(NtStatus::INVALID_PARAMETER));
}

#[test]
fn exact_middle_control_skips_upper_but_ordinary_preparation_keeps_top_routing() {
    let (mut f, lower, upper_driver, upper) = stack_fixture();
    for internal in [false, true] {
        let prepared =
            f.io.prepare_external_device_control_irp_owned_at_device(
                request(&f, 0, internal),
                control_buffers(),
            )
            .unwrap();
        assert_eq!(prepared.route().driver_id(), f.driver);
        assert_eq!(prepared.route().device_id(), f.device);
        let record = f.io.irp(prepared.irp_id()).unwrap();
        assert_eq!(record.file_id, None);
        assert_eq!(record.origin_device_id, f.device);
        assert_eq!(
            record
                .stack
                .iter()
                .map(|entry| entry.device_id)
                .collect::<Vec<_>>(),
            vec![f.device, lower]
        );
        f.io.discard_prepared_external_file_irp(prepared).unwrap();
    }
    let prepared =
        f.io.prepare_external_file_irp_owned(request(&f, 0, false), control_buffers())
            .unwrap();
    assert_eq!(prepared.route().driver_id(), upper_driver);
    assert_eq!(prepared.route().device_id(), upper);
    assert_eq!(
        f.io.irp(prepared.irp_id())
            .unwrap()
            .stack
            .iter()
            .map(|entry| entry.device_id)
            .collect::<Vec<_>>(),
        vec![upper, f.device, lower]
    );
    f.io.discard_prepared_external_file_irp(prepared).unwrap();
    assert!(f.trace.borrow().calls.is_empty());
    assert_eq!(f.io.file(f.file).unwrap().outstanding_irp_refs, 0);
    assert_eq!(f.io.irp_count(), 0);
}

#[test]
fn exact_control_rejects_noncontrol_admission_before_retaining_irp() {
    let mut f = fixture();
    for case in 1..7 {
        let mut request = request(&f, 0, false);
        let mut buffers = control_buffers();
        match case {
            1 => request.major = major::IRP_MJ_FILE_SYSTEM_CONTROL,
            2 => request.major = major::IRP_MJ_INTERNAL_DEVICE_CONTROL,
            3 => request = create(&f, f.file),
            4 => {
                request.major = major::IRP_MJ_FLUSH_BUFFERS;
                request.parameters = IoParameters::FlushBuffers;
            }
            5 => buffers = ExternalFileIrpBuffers::new(vec![1; 3], vec![9; 4]),
            6 => request.initial_information = 1,
            _ => unreachable!(),
        }
        assert_eq!(
            f.io.prepare_external_device_control_irp_owned_at_device(request, buffers)
                .err(),
            Some(NtStatus::INVALID_PARAMETER)
        );
        assert_eq!(f.io.irp_count(), 0);
        assert_eq!(f.io.file_count(), 1);
        assert_eq!(f.io.file(f.file).unwrap().outstanding_irp_refs, 0);
    }
    let (_, stale) = device(&mut f, r"\Driver\ExactStale");
    f.io.destroy_device(stale).unwrap();
    let mut request = request(&f, 0, false);
    request.device_id = stale;
    assert_eq!(
        f.io.prepare_external_device_control_irp_owned_at_device(request, control_buffers())
            .err(),
        Some(NtStatus::INVALID_PARAMETER)
    );
    assert_eq!(f.io.irp_count(), 0);
}

#[test]
fn pending_exact_controls_retain_topology_until_method_aware_copy_and_strict_ack() {
    for method in 0..4 {
        for status in [
            NtStatus::SUCCESS,
            NtStatus(0x8000_0005u32 as i32),
            NtStatus(0x8000_0016u32 as i32),
            NtStatus::INVALID_PARAMETER,
        ] {
            let (mut f, lower, _, _) = stack_fixture();
            let prepared =
                f.io.prepare_external_device_control_irp_owned_at_device(
                    request(&f, method, false),
                    control_buffers(),
                )
                .unwrap();
            let id = prepared.irp_id();
            assert_eq!(
                f.io.detach_device_from_stack(f.device),
                Err(NtStatus::DEVICE_BUSY)
            );
            let invocation = f.io.begin_prepared_external_file_irp(prepared).unwrap();
            let owner = match f
                .io
                .finish_external_file_irp(invocation.returned(ExternalFileIrpOutcome::Pending))
                .unwrap()
            {
                ExternalFileIrpResult::Pending(owner) => owner,
                other => panic!("unexpected {other:?}"),
            };
            f.trace.borrow_mut().ready.push(DriverCompletion {
                irp_id: id,
                status,
                information: 2,
                file_context: None,
            });
            f.io.pump();
            assert_eq!(
                f.io.acknowledge_completed_irp(id),
                Err(NtStatus::DELETE_PENDING)
            );
            let completion =
                f.io.prepare_external_file_irp_completion_with_capture(
                    owner,
                    ExternalFileIrpOutputCapture::DeviceControl,
                )
                .unwrap();
            let ack = capture_and_ack(&mut f, completion);
            assert_eq!(
                f.io.detach_device_from_stack(f.device),
                Err(NtStatus::DEVICE_BUSY)
            );
            let (_, output) =
                f.io.finish_external_file_irp_completion(
                    ack.acknowledged(ExternalFileIrpAcknowledgement::Acknowledged),
                )
                .unwrap();
            let expected = if method != 0 {
                vec![5, 6, 7, 8]
            } else if status.raw() as u32 >> 30 == 3 || status.raw() as u32 == 0x8000_0016 {
                vec![9; 4]
            } else {
                vec![5, 6, 9, 9]
            };
            assert_eq!(output.output(), expected);
            assert!(f.io.irp(id).is_none());
            assert_eq!(f.io.file_count(), 1);
            assert_eq!(f.io.file(f.file).unwrap().outstanding_irp_refs, 0);
            assert_eq!(f.io.detach_device_from_stack(f.device), Ok(lower));
        }
    }
}

fn prepare_policy_owner(
    f: &mut Fixture,
    policy: ExternalFileIrpDispatchPolicy,
    method: u32,
    seed: u8,
) -> RetainedExternalFileIrp {
    let request = request(f, method, false);
    let prepared = policy
        .prepare(
            &mut f.io,
            request,
            ExternalFileIrpBuffers::new(vec![1, 2, 3, 4], vec![seed; 4]),
        )
        .unwrap();
    let invocation = f.io.begin_prepared_external_file_irp(prepared).unwrap();
    match f
        .io
        .finish_external_file_irp(invocation.returned(ExternalFileIrpOutcome::Pending))
        .unwrap()
    {
        ExternalFileIrpResult::Pending(owner) => owner,
        other => panic!("expected retained policy owner, got {other:?}"),
    }
}

fn publish_policy_completion(
    f: &mut Fixture,
    owner: &RetainedExternalFileIrp,
    status: NtStatus,
    information: u64,
) {
    assert!(f.io.publish_driver_completion(
        owner.route().driver_id(),
        DriverCompletion {
            irp_id: owner.irp_id(),
            status,
            information,
            file_context: None,
        }
    ));
}

#[test]
fn explicit_policy_prepares_same_request_with_distinct_route_and_completion_capture() {
    let (mut f, _, upper_driver, upper) = stack_fixture();
    for policy in [
        ExternalFileIrpDispatchPolicy::File,
        ExternalFileIrpDispatchPolicy::FileDeviceControl,
        ExternalFileIrpDispatchPolicy::DeviceControlAtDevice,
    ] {
        let owner = prepare_policy_owner(&mut f, policy, 3, 9);
        let expected_route = match policy {
            ExternalFileIrpDispatchPolicy::File
            | ExternalFileIrpDispatchPolicy::FileDeviceControl => (upper_driver, upper),
            ExternalFileIrpDispatchPolicy::DeviceControlAtDevice
            | ExternalFileIrpDispatchPolicy::BufferedDeviceControlAtDevice
            | ExternalFileIrpDispatchPolicy::MutableMethodNeitherInputAtDevice => {
                (f.driver, f.device)
            }
            ExternalFileIrpDispatchPolicy::TransferAtDevice
            | ExternalFileIrpDispatchPolicy::ScsiAtDevice
            | ExternalFileIrpDispatchPolicy::TdiAtDevice => unreachable!("not in this policy list"),
        };
        assert_eq!(
            (owner.route().driver_id(), owner.route().device_id()),
            expected_route
        );
        assert_eq!(owner.projection().file_id, None);
        let information = if policy == ExternalFileIrpDispatchPolicy::FileDeviceControl {
            0
        } else {
            1
        };
        publish_policy_completion(&mut f, &owner, NtStatus::SUCCESS, information);
        let completion =
            f.io.prepare_external_file_irp_completion_with_capture(owner, policy.output_capture())
                .unwrap();
        let mut copy =
            f.io.begin_external_file_irp_copy(completion, usize::MAX)
                .unwrap();
        let expected_len = if policy == ExternalFileIrpDispatchPolicy::File {
            1
        } else {
            4
        };
        assert_eq!(copy.requested_len(), expected_len);
        copy.staging_mut()
            .copy_from_slice(&[5, 6, 9, 9][..expected_len]);
        let completion =
            f.io.finish_external_file_irp_copy(copy.returned(ExternalFileIrpCopyOutcome::Copied {
                bytes: expected_len,
            }))
            .unwrap();
        let ack =
            f.io.begin_external_file_irp_acknowledgement(completion)
                .unwrap();
        let (_, output) =
            f.io.finish_external_file_irp_completion(
                ack.acknowledged(ExternalFileIrpAcknowledgement::Acknowledged),
            )
            .unwrap();
        assert_eq!(
            output.output(),
            if expected_len == 1 {
                &[5, 9, 9, 9]
            } else {
                &[5, 6, 9, 9]
            }
        );
    }
    assert_eq!(f.io.irp_count(), 0);
    assert_eq!(f.io.file(f.file).unwrap().outstanding_irp_refs, 0);
    assert!(f.trace.borrow().calls.is_empty());
}

#[test]
fn concurrent_policy_owners_complete_out_of_order_and_keep_capture_through_cancel_copy_and_ack_retries(
) {
    for method in 0..4 {
        for (status, information) in [
            (NtStatus(0x8000_0005u32 as i32), 2),
            (NtStatus::INVALID_PARAMETER, 2),
            (NtStatus::INVALID_PARAMETER, 0),
            (NtStatus::SUCCESS, 0),
        ] {
            let (mut f, _, _, upper) = stack_fixture();
            let file_policy = ExternalFileIrpDispatchPolicy::File;
            let control_policy = ExternalFileIrpDispatchPolicy::DeviceControlAtDevice;
            let file_owner = prepare_policy_owner(&mut f, file_policy, method, 0x11);
            let control_owner = prepare_policy_owner(&mut f, control_policy, method, 0x99);
            let file_id = file_owner.irp_id();
            let control_id = control_owner.irp_id();
            assert_ne!(file_id, control_id);
            assert_eq!(file_owner.route().device_id(), upper);
            assert_eq!(control_owner.route().device_id(), f.device);
            assert_eq!(f.io.irp_count(), 2);

            f.io.cancel(f.client, control_id).unwrap();
            let cancel = f.io.begin_external_file_irp_cancel(control_owner).unwrap();
            let (control_owner, outcome) =
                f.io.finish_external_file_irp_cancel(
                    cancel.returned(ExternalFileIrpCancelOutcome::Accepted),
                )
                .unwrap()
                .into_parts();
            assert_eq!(outcome, ExternalFileIrpCancelOutcome::Accepted);
            assert_eq!(
                f.io.detached_file_irp_intent(f.client, control_id)
                    .unwrap()
                    .cancel,
                ExternalFileIrpCancelPhase::Accepted
            );
            assert_eq!(
                control_policy.output_capture(),
                ExternalFileIrpOutputCapture::DeviceControl
            );
            publish_policy_completion(&mut f, &control_owner, status, information);
            let control_completion =
                f.io.prepare_external_file_irp_completion_with_capture(
                    control_owner,
                    control_policy.output_capture(),
                )
                .unwrap();
            let control_len = if method != 0 {
                4
            } else if status.raw() as u32 >> 30 == 3 {
                0
            } else {
                information as usize
            };
            assert_eq!(control_completion.capture_complete(), control_len == 0);
            // Retain the no-copy owner too while the older File-policy request completes.
            let (mut control_copy, mut no_copy) = if control_len == 0 {
                (None, Some(control_completion))
            } else {
                (
                    Some(
                        f.io.begin_external_file_irp_copy(control_completion, usize::MAX)
                            .unwrap(),
                    ),
                    None,
                )
            };

            publish_policy_completion(&mut f, &file_owner, status, information);
            let file_completion =
                f.io.prepare_external_file_irp_completion_with_capture(
                    file_owner,
                    file_policy.output_capture(),
                )
                .unwrap();
            let file_completion = if information == 0 {
                file_completion
            } else {
                let mut copy =
                    f.io.begin_external_file_irp_copy(file_completion, usize::MAX)
                        .unwrap();
                assert_eq!(copy.requested_len(), information as usize);
                copy.staging_mut()
                    .copy_from_slice(&[0x21, 0x22][..information as usize]);
                f.io.finish_external_file_irp_copy(copy.returned(
                    ExternalFileIrpCopyOutcome::Copied {
                        bytes: information as usize,
                    },
                ))
                .unwrap()
            };
            let ack =
                f.io.begin_external_file_irp_acknowledgement(file_completion)
                    .unwrap();
            let (_, file_output) =
                f.io.finish_external_file_irp_completion(
                    ack.acknowledged(ExternalFileIrpAcknowledgement::Acknowledged),
                )
                .unwrap();
            assert_eq!(
                file_output.output(),
                if information == 0 {
                    &[0x11; 4]
                } else {
                    &[0x21, 0x22, 0x11, 0x11]
                }
            );
            assert!(f.io.irp(file_id).is_none());
            assert!(f.io.irp(control_id).is_some());

            let control_completion = if let Some(mut copy) = control_copy.take() {
                assert_eq!(copy.requested_len(), control_len);
                copy.staging_mut().fill(0xee);
                let rejected =
                    f.io.finish_external_file_irp_copy(copy.returned(
                        ExternalFileIrpCopyOutcome::Rejected {
                            status: NtStatus::UNSUCCESSFUL,
                        },
                    ))
                    .unwrap_err();
                assert_eq!(rejected.status(), NtStatus::UNSUCCESSFUL);
                let mut copy = rejected.into_owner().retry();
                assert_eq!(copy.irp_id(), control_id);
                assert_eq!(copy.route().device_id(), f.device);
                copy.staging_mut()
                    .copy_from_slice(&[0xa1, 0xa2, 0x99, 0x99][..control_len]);
                f.io.finish_external_file_irp_copy(
                    copy.returned(ExternalFileIrpCopyOutcome::Copied { bytes: control_len }),
                )
                .unwrap()
            } else {
                no_copy.take().unwrap()
            };
            let ack =
                f.io.begin_external_file_irp_acknowledgement(control_completion)
                    .unwrap();
            assert_eq!(ack.completion().status, status);
            assert_eq!(ack.completion().information, information);
            let rejected =
                f.io.finish_external_file_irp_completion(ack.acknowledged(
                    ExternalFileIrpAcknowledgement::Rejected {
                        status: NtStatus::UNSUCCESSFUL,
                    },
                ))
                .unwrap_err();
            assert_eq!(rejected.status(), NtStatus::UNSUCCESSFUL);
            let ack = rejected.into_owner().retry().unwrap();
            assert_eq!(ack.irp_id(), control_id);
            let (_, output) =
                f.io.finish_external_file_irp_completion(
                    ack.acknowledged(ExternalFileIrpAcknowledgement::Acknowledged),
                )
                .unwrap();
            assert_eq!(
                output.output(),
                if control_len == 0 {
                    &[0x99; 4]
                } else {
                    &[0xa1, 0xa2, 0x99, 0x99]
                }
            );
            assert_eq!(f.io.irp_count(), 0);
            assert_eq!(f.io.file_count(), 1);
            assert_eq!(f.io.file(f.file).unwrap().outstanding_irp_refs, 0);
            assert!(f.trace.borrow().calls.is_empty());
            assert!(f.trace.borrow().cancellations.is_empty());
        }
    }
}

#[test]
fn nonbuffered_seed_and_retained_output_preserve_untouched_bytes_through_owned_capture() {
    // Compose production wire/capture policies with a modeled partial native write. This does not
    // execute native IPC; the prepared owner supplies the actual captured caller-output seed.
    for internal in [false, true] {
        for method in 1..=3 {
            for status in [NtStatus::SUCCESS, NtStatus::INVALID_PARAMETER] {
                for information in [0, 1] {
                    let (mut f, _, _, _) = stack_fixture();
                    let policy = ExternalFileIrpDispatchPolicy::DeviceControlAtDevice;
                    let request = request(&f, method, internal);
                    let request_major = request.major;
                    let ioctl_code = 0x0022_0000 | method;
                    let prepared = policy
                        .prepare(
                            &mut f.io,
                            request,
                            ExternalFileIrpBuffers::new(
                                vec![1, 2, 3, 4],
                                vec![0xa1, 0xb2, 0xc3, 0xd4],
                            ),
                        )
                        .unwrap();
                    assert_eq!(prepared.route().device_id(), f.device);
                    let mut native_output = [0; 4];
                    assert!(nt_io_abi::initial_output_required(
                        request_major,
                        ioctl_code,
                        4
                    ));
                    if nt_io_abi::initial_output_required(request_major, ioctl_code, 4) {
                        native_output.copy_from_slice(prepared.buffers().output());
                    }
                    native_output[..2].copy_from_slice(&[0x51, 0x52]);
                    let invocation = f.io.begin_prepared_external_file_irp(prepared).unwrap();
                    let owner = match f
                        .io
                        .finish_external_file_irp(
                            invocation.returned(ExternalFileIrpOutcome::Pending),
                        )
                        .unwrap()
                    {
                        ExternalFileIrpResult::Pending(owner) => owner,
                        other => panic!("expected retained seeded control, got {other:?}"),
                    };
                    let retained_length = crate::retained_control_output_transfer_len(
                        request_major,
                        method as u8,
                        information,
                        native_output.len() as u64,
                    ) as usize;
                    assert_eq!(retained_length, 4);
                    let retained_source = &native_output[..retained_length];
                    publish_policy_completion(&mut f, &owner, status, information);
                    let completion =
                        f.io.prepare_external_file_irp_completion_with_capture(
                            owner,
                            policy.output_capture(),
                        )
                        .unwrap();
                    let mut copy =
                        f.io.begin_external_file_irp_copy(completion, usize::MAX)
                            .unwrap();
                    assert_eq!(copy.requested_len(), retained_length);
                    copy.staging_mut().copy_from_slice(retained_source);
                    let completion =
                        f.io.finish_external_file_irp_copy(copy.returned(
                            ExternalFileIrpCopyOutcome::Copied {
                                bytes: retained_length,
                            },
                        ))
                        .unwrap();
                    let ack =
                        f.io.begin_external_file_irp_acknowledgement(completion)
                            .unwrap();
                    assert_eq!(ack.completion().status, status);
                    assert_eq!(ack.completion().information, information);
                    let (_, output) =
                        f.io.finish_external_file_irp_completion(
                            ack.acknowledged(ExternalFileIrpAcknowledgement::Acknowledged),
                        )
                        .unwrap();
                    assert_eq!(output.output(), &[0x51, 0x52, 0xc3, 0xd4]);
                    assert_eq!(f.io.irp_count(), 0);
                    assert_eq!(f.io.file(f.file).unwrap().outstanding_irp_refs, 0);
                }
            }
        }
    }
}

#[test]
fn a_system_power_request_enters_the_top_of_the_devices_stack_without_a_file() {
    use crate::power_irp_request::PowerParameters;
    use nt_power_types::{IRP_MN_SET_POWER, SystemPowerState};
    let (mut f, lower, _, upper) = stack_fixture();
    let policy = ExternalFileIrpDispatchPolicy::File;
    let file_id = read(&f).file_id;
    let system = PowerParameters::system(IRP_MN_SET_POWER, SystemPowerState::Shutdown as u32)
        .and_then(|power| power.with_forwarded_context(0, 6))
        .unwrap();
    let device = PowerParameters::device(IRP_MN_SET_POWER, 4).unwrap();
    let mut prepare = |major, file_id, power, input: usize| {
        let request = ExternalFileIrpRequest {
            device_id: lower,
            file_id,
            user_data: 0,
            major,
            parameters: IoParameters::Power(power),
            ..read(&f)
        };
        let buffers = ExternalFileIrpBuffers::new(vec![0; input], vec![]);
        let prepared = policy.prepare(&mut f.io, request, buffers)?;
        let projection = prepared.projection();
        Ok((prepared.route().device_id(), projection.file_id, projection.minor))
    };
    for (major, file_id, power, input) in [
        (major::IRP_MJ_SHUTDOWN, None, system, 0),
        (major::IRP_MJ_POWER, file_id, system, 0),
        (major::IRP_MJ_POWER, None, device, 0),
        (major::IRP_MJ_POWER, None, system, 4),
    ] {
        assert_eq!(prepare(major, file_id, power, input), Err(NtStatus::INVALID_PARAMETER));
    }
    assert_eq!(prepare(major::IRP_MJ_POWER, None, system, 0), Ok((upper, None, IRP_MN_SET_POWER)));
}

#[test]
fn a_shutdown_enters_the_top_of_the_registered_devices_stack_without_a_file() {
    let (mut f, lower, _, upper) = stack_fixture();
    let policy = ExternalFileIrpDispatchPolicy::File;
    let file_id = read(&f).file_id;
    let mut prepare = |major, file_id, input: usize| {
        let request = ExternalFileIrpRequest {
            device_id: lower,
            file_id,
            user_data: 0,
            major,
            parameters: IoParameters::Shutdown,
            ..read(&f)
        };
        let buffers = ExternalFileIrpBuffers::new(vec![0; input], vec![]);
        let prepared = policy.prepare(&mut f.io, request, buffers)?;
        Ok((prepared.route().device_id(), prepared.projection().file_id))
    };
    for (major, file_id, input) in [
        (major::IRP_MJ_FLUSH_BUFFERS, None, 0),
        (major::IRP_MJ_SHUTDOWN, file_id, 0),
        (major::IRP_MJ_SHUTDOWN, None, 4),
    ] {
        assert_eq!(prepare(major, file_id, input), Err(NtStatus::INVALID_PARAMETER));
    }
    assert_eq!(prepare(major::IRP_MJ_SHUTDOWN, None, 0), Ok((upper, None)));
}
