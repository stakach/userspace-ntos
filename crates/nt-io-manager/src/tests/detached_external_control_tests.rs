//! A lower control request retains both canonical and native owners until terminal ACK.

use super::*;
use crate::lower_control_request::LowerControlRequest;
use crate::power_irp_request::PowerParameters;
use crate::CompletionAcknowledgement;
use std::vec;

#[test]
fn exact_power_entry_excludes_upper_filter_and_preserves_request_fields() {
    let mut io = io();
    let (client, root, _, device) = pnp_test_stack(&mut io, Box::new(MockDriverBackend::new()));
    let (_, upper) = {
        let backend = io.register_backend(Box::new(MockDriverBackend::new()));
        let mut dispatch = MajorFunctionTable::new();
        dispatch.set_all(DispatchTarget::DriverPeer(DriverPeerId(backend as u64)));
        let driver = io.register_driver(DriverRecord::new(
            ObjectId::NULL, path("\\Driver\\PowerUpper"), DriverBackendId(backend as u64), dispatch,
        ));
        let upper = io.create_device(driver, None, DeviceType::UNKNOWN,
            DeviceCharacteristics::empty(), DeviceFlags::empty(), 0).unwrap();
        io.attach_device_to_stack(upper, device).unwrap();
        (driver, upper)
    };
    let parameters = PowerParameters::device(nt_power_types::IRP_MN_SET_POWER, 3).unwrap();
    let prepared = io.prepare_external_control_to_exact_device(client, device, 42,
        LowerControlRequest::Power(parameters)).unwrap();
    let irp = io.irp(prepared.irp_id()).unwrap();
    assert_eq!(irp.origin_device_id, device);
    assert_eq!(irp.origin_minor, nt_power_types::IRP_MN_SET_POWER);
    assert_eq!(irp.current_stack().unwrap().parameters, IoParameters::Power(parameters));
    assert_eq!(irp.stack.iter().map(|s| s.device_id).collect::<Vec<_>>(), vec![device, root]);
    assert!(!irp.stack.iter().any(|s| s.device_id == upper));
    io.discard_prepared_external_control(prepared).unwrap();
    assert_eq!(io.irp_count(), 0);
}

#[test]
fn pending_power_completion_requires_real_terminal_and_one_exact_ack() {
    let mut io = io();
    let ready = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
    let release = std::rc::Rc::new(std::cell::Cell::new(false));
    let (client, _, _, device) = pnp_test_stack(&mut io,
        Box::new(PendingPnpBackend { ready, release: release.clone() }));
    let parameters = PowerParameters::device(nt_power_types::IRP_MN_QUERY_POWER, 1).unwrap();
    let prepared = io.prepare_external_control_to_exact_device(client, device, 11,
        LowerControlRequest::Power(parameters)).unwrap();
    let id = prepared.irp_id();
    let invocation = io.begin_prepared_external_control(prepared).unwrap();
    let backend = io.driver(invocation.projection().driver_id).unwrap().backend.0 as usize;
    let returned = invocation.invoke(|ctx, projection|
        io.backends[backend].dispatch_power_irp(ctx, projection));
    let retained = match io.finish_external_control(returned).unwrap() {
        ExternalControlFinishResult::Retained(owner) => owner,
        result => panic!("pending POWER owner missing: {result:?}"),
    };
    assert_eq!(retained.irp_id(), id);
    let rejection = io.prepare_external_control_completion(retained).unwrap_err();
    assert_eq!(rejection.status(), NtStatus::PENDING);
    let retained = rejection.into_owner();
    assert_eq!(io.pump(), 0);
    release.set(true);
    assert_eq!(io.pump(), 1);
    let completion = io.prepare_external_control_completion(retained).unwrap();
    assert_eq!(completion.completion().minor, nt_power_types::IRP_MN_QUERY_POWER);
    let returned = completion.invoke(|_| CompletionAcknowledgement::Acknowledged);
    let receipt = io.finish_external_control_completion(returned).unwrap();
    assert_eq!(receipt.status(), NtStatus::SUCCESS);
    assert!(io.irp(id).is_none());
}

#[test]
fn a_relations_query_reaches_the_lower_driver_with_the_status_it_was_passed_down_with() {
    let mut io = io();
    let (client, _, _, device) = pnp_test_stack(&mut io, Box::new(MockDriverBackend::new()));
    let request = LowerControlRequest::BusRelations { initial_status: NtStatus::SUCCESS };
    let prepared = io.prepare_external_control_to_exact_device(client, device, 7, request).unwrap();
    let invocation = io.begin_prepared_external_control(prepared).unwrap();
    let projection = invocation.projection().clone();
    assert_eq!(projection.major, nt_io_abi::major::IRP_MJ_PNP);
    assert_eq!(projection.minor, nt_pnp_abi::IRP_MN_QUERY_DEVICE_RELATIONS);
    let IoParameters::Pnp(parameters) = projection.parameters else { panic!("not a PnP request") };
    assert_eq!(parameters.relation_type(), Some(nt_pnp_abi::BUS_RELATIONS));
    assert_eq!(parameters.initial_status(), NtStatus::SUCCESS);
    let returned = invocation.invoke(|_, _| crate::PnpBackendDispatch::Returned {
        status: NtStatus::SUCCESS, information: 0,
    });
    let ExternalControlFinishResult::Terminal(receipt) =
        io.finish_external_control(returned).unwrap() else { panic!("not finished") };
    let answer = request.answer(receipt.status(), receipt.information()).unwrap();
    assert_eq!((answer.status, answer.information), (NtStatus::SUCCESS, None));
    assert_eq!(io.irp_count(), 0);
}

#[test]
fn a_lower_list_is_refused_and_a_power_result_is_taken_whole() {
    let relations = LowerControlRequest::BusRelations { initial_status: NtStatus::NOT_SUPPORTED };
    assert_eq!(relations.answer(NtStatus::SUCCESS, 0x1000), Err(NtStatus::NOT_SUPPORTED));
    let kept = relations.answer(NtStatus::NOT_SUPPORTED, 0).unwrap();
    assert_eq!((kept.status, kept.information), (NtStatus::NOT_SUPPORTED, None));
    let power = LowerControlRequest::Power(
        PowerParameters::device(nt_power_types::IRP_MN_SET_POWER, 1).unwrap());
    let taken = power.answer(NtStatus::SUCCESS, 0).unwrap();
    assert_eq!((taken.status, taken.information), (NtStatus::SUCCESS, Some(0)));
}

#[test]
fn the_pnp_manager_starts_a_request_as_not_supported() {
    let parameters = PnpParameters::query_device_relations(nt_pnp_abi::BUS_RELATIONS);
    assert_eq!(parameters.initial_status(), NtStatus::NOT_SUPPORTED);
}

/// The answer to `IRP_MN_QUERY_CAPABILITIES` is what the driver leaves in the structure.
struct CapabilitiesBackend {
    pends: bool,
    pending: Option<(IrpId, crate::lower_control_request::DeviceCapabilitiesImage)>,
    reported: bool,
}

impl DriverDispatchBackend for CapabilitiesBackend {
    fn dispatch_irp(&mut self, _: DispatchContext<'_>, _: &IrpProjection)
        -> Result<DispatchOutcome, NtStatus> {
        Err(NtStatus::INVALID_DEVICE_REQUEST)
    }
    fn dispatch_pnp_irp(&mut self, ctx: DispatchContext<'_>, irp: &IrpProjection)
        -> PnpBackendDispatch {
        assert_eq!(ctx.system_buffer.len(), nt_pnp_abi::DEVICE_CAPABILITIES_X64_SIZE);
        assert_eq!(ctx.system_buffer[8], 0x11, "the upper driver's address");
        if self.pends {
            let mut image = [0; nt_pnp_abi::DEVICE_CAPABILITIES_X64_SIZE];
            image.copy_from_slice(ctx.system_buffer);
            image[5] = 0x01;
            self.pending = Some((irp.irp_id, image));
            return PnpBackendDispatch::Pending;
        }
        ctx.system_buffer[5] = 0x01;
        PnpBackendDispatch::Returned { status: NtStatus::SUCCESS, information: 0 }
    }
    fn cancel_irp(&mut self, _: IrpId) -> Result<(), NtStatus> { Err(NtStatus::NOT_SUPPORTED) }
    fn poll_completion(&mut self) -> Option<DriverCompletion> {
        let (irp_id, _) = self.pending.filter(|_| !self.reported)?;
        self.reported = true;
        Some(DriverCompletion {
            irp_id, status: NtStatus::SUCCESS, information: 0, file_context: None,
        })
    }
    fn copy_completion_output(&mut self, irp: IrpId, offset: u64, output: &mut [u8])
        -> Result<usize, NtStatus> {
        let (id, image) = self.pending.as_ref().ok_or(NtStatus::INVALID_PARAMETER)?;
        assert_eq!((*id, offset), (irp, 0));
        output.copy_from_slice(image);
        Ok(output.len())
    }
}

#[test]
fn a_capability_query_carries_the_structure_down_and_back() {
    for pends in [false, true] {
        let mut io = io();
        let (client, _, _, device) = pnp_test_stack(&mut io,
            Box::new(CapabilitiesBackend { pends, pending: None, reported: false }));
        let mut image = [0; nt_pnp_abi::DEVICE_CAPABILITIES_X64_SIZE];
        (image[0], image[2], image[8]) = (64, 1, 0x11);
        let prepared = io.prepare_external_control_to_exact_device(client, device, 0,
            LowerControlRequest::Capabilities { initial_status: NtStatus::NOT_SUPPORTED, image })
            .unwrap();
        let invocation = io.begin_prepared_external_control(prepared).unwrap();
        let backend = io.driver(invocation.projection().driver_id).unwrap().backend.0 as usize;
        let returned = invocation.invoke(|ctx, projection|
            io.backends[backend].dispatch_pnp_irp(ctx, projection));
        let receipt = match io.finish_external_control(returned).unwrap() {
            ExternalControlFinishResult::Terminal(receipt) => receipt,
            ExternalControlFinishResult::Retained(retained) => {
                assert_eq!(io.pump(), 1);
                let completion = io.prepare_external_control_completion(retained).unwrap();
                io.finish_external_control_completion(
                    completion.invoke(|_| CompletionAcknowledgement::Acknowledged)).unwrap()
            }
        };
        image[5] = 0x01;
        assert_eq!((receipt.status(), receipt.capabilities()), (NtStatus::SUCCESS, Some(image)));
        assert_eq!(io.irp_count(), 0);
    }
}
