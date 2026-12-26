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
