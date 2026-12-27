use super::*;

#[test]
fn pending_failed_create_release_waits_for_exact_ack_and_projection_unbind() {
    let mut f = fixture();
    let child = create_file(&mut f, false);
    let domain = f.io.register_hosted_domain();
    let binding =
        f.io.bind_hosted_file_identity(domain, 0x9000, child)
            .unwrap();
    let object_reference = f.io.file(child).unwrap().object_reference;
    let calls_before = f.trace.borrow().calls.clone();
    let prepared =
        f.io.prepare_external_file_irp_owned(
            create(&f, child),
            ExternalFileIrpBuffers::new(vec![], vec![]),
        )
        .unwrap();
    assert_eq!(prepared.projection().major, major::IRP_MJ_CREATE);
    let invocation = f.io.begin_prepared_external_file_irp(prepared).unwrap();
    let ExternalFileIrpResult::Pending(owner) =
        f.io.finish_external_file_irp(invocation.returned(ExternalFileIrpOutcome::Pending))
            .unwrap()
    else {
        panic!("CREATE must retain its pending owner")
    };
    let irp = owner.irp_id();

    f.io.queue_external_file_release(f.client, child).unwrap();
    f.io.queue_external_file_release(f.client, child).unwrap();
    assert!(
        f.io.detached_file_irp_intent(f.client, irp)
            .unwrap()
            .abandoned
    );
    let file = f.io.file(child).unwrap();
    assert!(file.close_deferred && file.close_retry_queued);
    assert_eq!(file.object_reference, object_reference);
    assert_eq!(file.outstanding_irp_refs, 1);
    assert_eq!(
        f.io.hosted_file_identity_at(domain, child, 0x9000),
        Ok(Some(binding))
    );
    assert_eq!(f.trace.borrow().calls, calls_before);
    assert!(f.trace.borrow().cancellations.is_empty());

    f.trace.borrow_mut().ready.push(DriverCompletion {
        irp_id: irp,
        status: NtStatus::ACCESS_DENIED,
        information: 0,
        file_context: None,
    });
    f.io.pump();
    let completion = f.io.prepare_external_file_irp_completion(owner).unwrap();
    assert_eq!(
        f.io.file(child).unwrap().state,
        FileState::Closed,
        "failed CREATE cannot retain abandoned success's CLOSE obligation"
    );
    assert_eq!(completion.completion().status, NtStatus::ACCESS_DENIED);
    assert_eq!(completion.capture_len(), 0);
    assert!(
        f.io.irp(irp).is_some(),
        "terminal completion is not acknowledgement"
    );
    assert_eq!(f.io.file(child).unwrap().outstanding_irp_refs, 1);
    let ack =
        f.io.begin_external_file_irp_acknowledgement(completion)
            .unwrap();
    let (receipt, buffers) =
        f.io.finish_external_file_irp_completion(
            ack.acknowledged(ExternalFileIrpAcknowledgement::Acknowledged),
        )
        .unwrap();
    assert_eq!(receipt.completion().status, NtStatus::ACCESS_DENIED);
    assert!(buffers.output().is_empty());
    assert!(f.io.irp(irp).is_none());
    f.io.pump();
    let file = f.io.file(child).unwrap();
    assert_eq!(file.object_reference, object_reference);
    assert_eq!(file.outstanding_irp_refs, 0);
    assert_eq!(file.state, FileState::Closed);
    assert!(file.close_deferred);
    assert!(!file.close_dispatched);
    assert_eq!(
        f.io.hosted_file_identity_at(domain, child, 0x9000),
        Ok(Some(binding))
    );
    assert_eq!(
        f.trace.borrow().calls,
        calls_before,
        "failed unopened CREATE must not receive CLEANUP or CLOSE"
    );

    assert_eq!(
        f.io.unbind_hosted_file_identity(binding),
        Ok(crate::HostedFileUnbindOutcome::Removed)
    );
    f.io.pump();
    assert!(f.io.file(child).is_none());
    assert!(f.io.irp(irp).is_none());
    assert_eq!(
        f.io.hosted_file_identity_at(domain, child, 0x9000),
        Ok(None)
    );
    assert_eq!(f.trace.borrow().calls, calls_before);
    f.io.unregister_hosted_domain(domain).unwrap();
}

#[test]
fn reparse_create_does_not_open_the_source_file() {
    let mut f = fixture();
    let file = create_file(&mut f, false);
    let prepared =
        f.io.prepare_external_file_irp_owned(
            create(&f, file),
            ExternalFileIrpBuffers::new(vec![], vec![]),
        )
        .unwrap();
    let invocation = f.io.begin_prepared_external_file_irp(prepared).unwrap();
    let ExternalFileIrpResult::Returned(terminal) =
        f.io.finish_external_file_irp(invocation.returned(ExternalFileIrpOutcome::Returned {
            status: NtStatus::REPARSE,
            information: 0,
            file_context: None,
        }))
        .unwrap()
    else {
        panic!("expected reparse terminal")
    };
    assert_eq!(f.io.file(file).unwrap().state, FileState::Closed);
    let (receipt, _) = f.io.retire_external_file_irp_terminal(terminal).unwrap();
    assert_eq!(receipt.completion().status, NtStatus::REPARSE);
    f.io.release_external_file(f.client, file).unwrap();
    f.io.pump();
    assert!(f.io.file(file).is_none());
}

#[test]
fn owner_out_cancel_is_durable_selection_without_backend_entry() {
    let mut f = fixture();
    let prepared =
        f.io.prepare_external_file_irp_owned(read(&f), buffers())
            .unwrap();
    let invocation = f.io.begin_prepared_external_file_irp(prepared).unwrap();
    let id = invocation.irp_id();
    assert!(f.io.cancel_if_pending(f.client, id).unwrap());
    assert_eq!(f.io.irp(id).unwrap().state, IrpState::Dispatched);
    assert_eq!(
        f.io.detached_file_irp_intent(f.client, id).unwrap().cancel,
        ExternalFileIrpCancelPhase::Queued
    );
    assert!(f.trace.borrow().cancellations.is_empty());
    let ExternalFileIrpResult::Pending(owner) =
        f.io.finish_external_file_irp(invocation.returned(ExternalFileIrpOutcome::Pending))
            .unwrap()
    else {
        panic!()
    };
    assert_eq!(f.io.irp(id).unwrap().state, IrpState::CancelRequested);
    let cancel = f.io.begin_external_file_irp_cancel(owner).unwrap();
    assert!(f.io.cancel_if_pending(f.client, id).unwrap());
    let (owner, _) = f
        .io
        .finish_external_file_irp_cancel(cancel.returned(ExternalFileIrpCancelOutcome::Accepted))
        .unwrap()
        .into_parts();
    assert_eq!(
        f.io.detached_file_irp_intent(f.client, id).unwrap().cancel,
        ExternalFileIrpCancelPhase::Accepted
    );
    let owner =
        f.io.begin_external_file_irp_cancel(owner)
            .unwrap_err()
            .into_owner();
    complete(&mut f, id);
    let completion = f.io.prepare_external_file_irp_completion(owner).unwrap();
    assert_eq!(completion.completion().status, NtStatus::SUCCESS);
}

#[test]
fn cancellation_wrong_client_and_prepared_cancel_are_failure_atomic() {
    let mut f = fixture();
    let wrong = f.io.register_client();
    let prepared =
        f.io.prepare_external_file_irp_owned(read(&f), buffers())
            .unwrap();
    let id = prepared.irp_id();
    assert_eq!(
        f.io.cancel_if_pending(wrong, id).unwrap_err(),
        NtStatus::ACCESS_DENIED
    );
    assert_eq!(
        f.io.abandon_irp_delivery(wrong, id).unwrap_err(),
        NtStatus::ACCESS_DENIED
    );
    assert_eq!(
        f.io.detached_file_irp_intent(f.client, id).unwrap(),
        ExternalFileIrpIntent::default()
    );
    assert!(f.io.cancel_if_pending(f.client, id).unwrap());
    let error = f.io.begin_prepared_external_file_irp(prepared).unwrap_err();
    assert_eq!(error.status(), NtStatus::CANCELLED);
    f.io.discard_prepared_external_file_irp(error.into_owner())
        .unwrap();
    assert!(f.io.irp(id).is_none());
    assert!(f.trace.borrow().cancellations.is_empty());
}

#[test]
fn queued_read_cancel_before_entry_retains_no_backend_terminal_until_delivery() {
    let mut f = fixture();
    let prepared = f.io.prepare_external_file_irp_owned(read(&f), buffers()).unwrap();
    let id = prepared.irp_id();
    assert_eq!(f.io.irp(id).unwrap().state, IrpState::Initialized);
    assert!(f.io.cancel_if_pending(f.client, id).unwrap());
    let retained = f.io.complete_prepared_external_file_irp_without_entry(
        prepared,
        ExternalFileIrpPreEntryFailure::Cancelled,
    ).unwrap();
    assert_eq!(f.io.irp(id).unwrap().state, IrpState::Completed);
    assert_eq!(f.io.completed_irp(id).unwrap().completion_origin,
        IrpCompletionOrigin::NoBackendEntry);
    assert!(f.trace.borrow().calls.is_empty());
    assert!(f.trace.borrow().cancellations.is_empty());
    let rejected = f.io.prepare_external_file_irp_completion_with_capture(
        retained,
        ExternalFileIrpOutputCapture::BufferedDeviceControlCapacity,
    ).unwrap_err();
    assert_eq!(rejected.status(), NtStatus::INVALID_PARAMETER);
    let completion = f.io.prepare_external_file_irp_completion(rejected.into_owner()).unwrap();
    assert_eq!(completion.completion().status, NtStatus::CANCELLED);
    assert_eq!(completion.capture_len(), 0);
    let rejection = f.io.begin_external_file_irp_acknowledgement(completion).unwrap_err();
    assert_eq!(rejection.status(), NtStatus::INVALID_PARAMETER);
    let completion = rejection.into_owner();
    let (receipt, _) = f.io.retire_external_file_irp_completion_without_backend(completion).unwrap();
    assert!(!receipt.backend_acknowledged());
    assert!(f.io.irp(id).is_none());
    assert!(f.trace.borrow().acknowledgements.is_empty());
}

#[test]
fn queued_read_driver_fault_before_entry_is_delivered_without_provider_ack() {
    let mut f = fixture();
    let prepared = f.io.prepare_external_file_irp_owned(read(&f), buffers()).unwrap();
    let id = prepared.irp_id();
    assert_eq!(f.io.fault_driver(f.driver), 0);
    let refusal = f.io.begin_prepared_external_file_irp(prepared).unwrap_err();
    assert_eq!(refusal.status(), NtStatus::DEVICE_NOT_CONNECTED);
    let retained = f.io.complete_prepared_external_file_irp_without_entry(
        refusal.into_owner(),
        ExternalFileIrpPreEntryFailure::ManagerRouteUnavailable,
    ).unwrap();
    assert_eq!(f.io.irp(id).unwrap().state, IrpState::Completed);
    let completion = f.io.prepare_external_file_irp_completion(retained).unwrap();
    assert_eq!(completion.completion().status, NtStatus::DEVICE_NOT_CONNECTED);
    let (receipt, _) = f.io.retire_external_file_irp_completion_without_backend(completion).unwrap();
    assert!(!receipt.backend_acknowledged());
    assert!(f.io.irp(id).is_none());
    assert!(f.trace.borrow().calls.is_empty());
    assert!(f.trace.borrow().acknowledgements.is_empty());
}

#[test]
fn queued_read_live_route_cannot_forge_no_backend_completion() {
    let mut f = fixture();
    let prepared = f.io.prepare_external_file_irp_owned(read(&f), buffers()).unwrap();
    let id = prepared.irp_id();
    let refusal = f.io.complete_prepared_external_file_irp_without_entry(
        prepared,
        ExternalFileIrpPreEntryFailure::ManagerRouteUnavailable,
    ).unwrap_err();
    assert_eq!(refusal.status(), NtStatus::INVALID_PARAMETER);
    assert_eq!(f.io.irp(id).unwrap().state, IrpState::Initialized);
    let invocation = f.io.begin_prepared_external_file_irp(refusal.into_owner()).unwrap();
    assert_eq!(invocation.irp_id(), id);
    assert!(f.trace.borrow().calls.is_empty());
}

#[test]
fn parked_read_not_entered_receipt_preserves_transport_status_and_buffers() {
    let mut f = fixture();
    let prepared = f.io.prepare_external_file_irp_owned(read(&f), buffers()).unwrap();
    let id = prepared.irp_id();
    let invocation = f.io.begin_prepared_external_file_irp(prepared).unwrap();
    let result = f.io.finish_external_file_irp(invocation.returned(
        ExternalFileIrpOutcome::NotEntered { status: NtStatus::DEVICE_BUSY },
    )).unwrap();
    let receipt = result.into_no_entry_receipt().unwrap();
    assert_eq!(receipt.status(), NtStatus::DEVICE_BUSY);
    assert_eq!(receipt.irp_id(), id);
    assert_eq!(f.io.irp(id).unwrap().state, IrpState::Initialized);
    let retained = f.io.complete_external_file_irp_not_entered(receipt).unwrap();
    let completion = f.io.prepare_external_file_irp_completion(retained).unwrap();
    assert_eq!(completion.completion().status, NtStatus::DEVICE_BUSY);
    assert_eq!(completion.completion().completion_origin, IrpCompletionOrigin::NoBackendEntry);
    assert_eq!(completion.capture_len(), 0);
    let (retired, buffers) = f.io.retire_external_file_irp_completion_without_backend(completion).unwrap();
    assert_eq!(retired.completion().status, NtStatus::DEVICE_BUSY);
    assert!(!retired.backend_acknowledged());
    assert_eq!(buffers.output(), &[7; 4]);
    assert!(f.io.irp(id).is_none());
    assert!(f.trace.borrow().calls.is_empty());
    assert!(f.trace.borrow().acknowledgements.is_empty());
}

#[test]
fn parked_read_not_entered_receipt_rejects_nonfailure_without_losing_owner() {
    for status in [NtStatus::SUCCESS, NtStatus::PENDING] {
        let mut f = fixture();
        let prepared = f.io.prepare_external_file_irp_owned(read(&f), buffers()).unwrap();
        let id = prepared.irp_id();
        let invocation = f.io.begin_prepared_external_file_irp(prepared).unwrap();
        let result = f.io.finish_external_file_irp(invocation.returned(
            ExternalFileIrpOutcome::NotEntered { status },
        )).unwrap();
        let ExternalFileIrpResult::NotEntered { status: returned, prepared } =
            result.into_no_entry_receipt().unwrap_err()
        else { panic!("nonfailure must retain exact preparation") };
        assert_eq!(returned, status);
        assert_eq!(prepared.irp_id(), id);
        assert_eq!(f.io.irp(id).unwrap().state, IrpState::Initialized);
        f.io.discard_prepared_external_file_irp(prepared).unwrap();
        assert!(f.io.irp(id).is_none());
    }
}

#[test]
fn parked_read_not_entered_wrong_manager_rejection_retains_receipt() {
    let mut f = fixture();
    let mut other = fixture();
    let prepared = f.io.prepare_external_file_irp_owned(read(&f), buffers()).unwrap();
    let id = prepared.irp_id();
    let invocation = f.io.begin_prepared_external_file_irp(prepared).unwrap();
    let result = f.io.finish_external_file_irp(invocation.returned(
        ExternalFileIrpOutcome::NotEntered { status: NtStatus::DEVICE_NOT_CONNECTED },
    )).unwrap();
    let receipt = result.into_no_entry_receipt().unwrap();
    let refusal = other.io.complete_external_file_irp_not_entered(receipt).unwrap_err();
    assert_eq!(refusal.status(), NtStatus::INVALID_PARAMETER);
    assert_eq!(f.io.irp(id).unwrap().state, IrpState::Initialized);
    let retained = f.io.complete_external_file_irp_not_entered(refusal.into_owner()).unwrap();
    let completion = f.io.prepare_external_file_irp_completion(retained).unwrap();
    assert_eq!(completion.completion().status, NtStatus::DEVICE_NOT_CONNECTED);
    f.io.retire_external_file_irp_completion_without_backend(completion).unwrap();
    assert!(f.io.irp(id).is_none());
}

#[test]
fn exact_thread_cancel_selection_terminates_with_owner_out_and_indeterminate() {
    let mut f = fixture();
    let selected = pending(&mut f, true);
    let mut request = read(&f);
    request.requestor_tid = 99;
    let sibling =
        f.io.prepare_external_file_irp_owned(request, buffers())
            .unwrap();
    let selected_out =
        f.io.prepare_external_file_irp_owned(read(&f), buffers())
            .unwrap();
    let selected_out = f.io.begin_prepared_external_file_irp(selected_out).unwrap();
    let state = f.io.cancel_file_thread_io(f.client, f.file, 42).unwrap();
    assert_eq!(state.total, 2);
    assert_eq!(state.cancel_requested, 2);
    assert_eq!(
        f.io.cancel_file_thread_io(f.client, f.file, 42).unwrap(),
        state
    );
    assert_eq!(
        f.io.detached_file_irp_intent(f.client, sibling.irp_id())
            .unwrap()
            .cancel,
        ExternalFileIrpCancelPhase::None
    );
    assert!(f.io.cancel_if_pending(f.client, selected.irp_id()).unwrap());
    assert!(f
        .io
        .cancel_if_pending(f.client, selected_out.irp_id())
        .unwrap());
    assert!(f.trace.borrow().cancellations.is_empty());
}

#[test]
fn cancel_return_preserves_accepted_evidence_on_wrong_manager_and_completion_race() {
    let mut f = fixture();
    let mut other = fixture();
    let owner = pending(&mut f, false);
    let id = owner.irp_id();
    f.io.cancel(f.client, id).unwrap();
    let invocation = f.io.begin_external_file_irp_cancel(owner).unwrap();
    complete(&mut f, id);
    let report = invocation.returned(ExternalFileIrpCancelOutcome::Accepted);
    let report = other
        .io
        .finish_external_file_irp_cancel(report)
        .unwrap_err()
        .into_owner();
    assert_eq!(report.outcome(), ExternalFileIrpCancelOutcome::Accepted);
    let (owner, _) =
        f.io.finish_external_file_irp_cancel(report)
            .unwrap()
            .into_parts();
    assert_eq!(f.io.completed_irp(id).unwrap().status, NtStatus::SUCCESS);
    let completion = f.io.prepare_external_file_irp_completion(owner).unwrap();
    let ack = capture_and_ack(&mut f, completion);
    f.io.finish_external_file_irp_completion(
        ack.acknowledged(ExternalFileIrpAcknowledgement::Acknowledged),
    )
    .unwrap();
}

#[test]
fn cancel_retries_only_definite_nonacceptance() {
    for first in [
        ExternalFileIrpCancelOutcome::NotEntered {
            status: NtStatus::DEVICE_BUSY,
        },
        ExternalFileIrpCancelOutcome::Rejected {
            status: NtStatus::INVALID_PARAMETER,
        },
    ] {
        let mut f = fixture();
        let owner = pending(&mut f, false);
        let id = owner.irp_id();
        f.io.cancel(f.client, id).unwrap();
        let invocation = f.io.begin_external_file_irp_cancel(owner).unwrap();
        let (owner, result) =
            f.io.finish_external_file_irp_cancel(invocation.returned(first))
                .unwrap()
                .into_parts();
        assert_eq!(result, first);
        let invocation = f.io.begin_external_file_irp_cancel(owner).unwrap();
        let (owner, _) =
            f.io.finish_external_file_irp_cancel(invocation.returned(
                ExternalFileIrpCancelOutcome::Indeterminate {
                    transport_status: NtStatus::UNSUCCESSFUL,
                },
            ))
            .unwrap()
            .into_parts();
        assert_eq!(
            f.io.detached_file_irp_intent(f.client, id).unwrap().cancel,
            ExternalFileIrpCancelPhase::Indeterminate
        );
        let owner =
            f.io.begin_external_file_irp_cancel(owner)
                .unwrap_err()
                .into_owner();
        complete(&mut f, id);
        assert!(f.io.prepare_external_file_irp_completion(owner).is_ok());
    }
}

#[test]
fn partial_copy_wrong_manager_and_unknown_read_preserve_range_and_original_output() {
    let mut f = fixture();
    let mut other = fixture();
    let owner = pending(&mut f, false);
    complete(&mut f, owner.irp_id());
    let completion = f.io.prepare_external_file_irp_completion(owner).unwrap();
    let completion =
        f.io.begin_external_file_irp_acknowledgement(completion)
            .unwrap_err()
            .into_owner();
    let mut copy = f.io.begin_external_file_irp_copy(completion, 2).unwrap();
    copy.staging_mut().copy_from_slice(&[1, 2]);
    let report = copy.returned(ExternalFileIrpCopyOutcome::Copied { bytes: 1 });
    let report =
        f.io.finish_external_file_irp_copy(report)
            .unwrap_err()
            .into_owner();
    let copy = report.retry();
    assert_eq!(copy.offset(), 0);
    let report = copy.returned(ExternalFileIrpCopyOutcome::Copied { bytes: 2 });
    let report = other
        .io
        .finish_external_file_irp_copy(report)
        .unwrap_err()
        .into_owner();
    let completion = f.io.finish_external_file_irp_copy(report).unwrap();
    assert_eq!(completion.buffers().output(), &[1, 2, 7, 7]);
    assert_eq!(completion.captured_len(), 2);
    let completion =
        f.io.begin_external_file_irp_acknowledgement(completion)
            .unwrap_err()
            .into_owner();
    let mut copy = f.io.begin_external_file_irp_copy(completion, 64).unwrap();
    copy.staging_mut().copy_from_slice(&[3, 4]);
    let report = copy.returned(ExternalFileIrpCopyOutcome::Indeterminate {
        transport_status: NtStatus::UNSUCCESSFUL,
    });
    let report =
        f.io.finish_external_file_irp_copy(report)
            .unwrap_err()
            .into_owner();
    let copy = report.retry();
    assert_eq!(copy.offset(), 2);
    assert_eq!(copy.requested_len(), 2);
    let completion =
        f.io.finish_external_file_irp_copy(
            copy.returned(ExternalFileIrpCopyOutcome::Copied { bytes: 2 }),
        )
        .unwrap();
    assert_eq!(completion.buffers().output(), &[1, 2, 3, 4]);
    let ack =
        f.io.begin_external_file_irp_acknowledgement(completion)
            .unwrap();
    let (_, buffers) =
        f.io.finish_external_file_irp_completion(
            ack.acknowledged(ExternalFileIrpAcknowledgement::Acknowledged),
        )
        .unwrap();
    assert_eq!(buffers.output(), &[1, 2, 3, 4]);
}

#[test]
fn discarded_failed_copy_never_commits_staging_and_abandonment_allows_ack() {
    let mut f = fixture();
    let owner = pending(&mut f, false);
    let id = owner.irp_id();
    complete(&mut f, id);
    let completion = f.io.prepare_external_file_irp_completion(owner).unwrap();
    let mut copy = f.io.begin_external_file_irp_copy(completion, 4).unwrap();
    copy.staging_mut().fill(0xff);
    f.io.abandon_irp_delivery(f.client, id).unwrap();
    let completion = copy
        .returned(ExternalFileIrpCopyOutcome::Copied { bytes: 9 })
        .into_completion();
    assert_eq!(completion.buffers().output(), &[7; 4]);
    assert_eq!(completion.captured_len(), 0);
    let ack =
        f.io.begin_external_file_irp_acknowledgement(completion)
            .unwrap();
    f.io.finish_external_file_irp_completion(
        ack.acknowledged(ExternalFileIrpAcknowledgement::Acknowledged),
    )
    .unwrap();
}

#[test]
fn abandonment_never_fabricates_completion_or_releases_file_before_real_ack() {
    let mut f = fixture();
    let owner = pending(&mut f, false);
    let id = owner.irp_id();
    f.io.close(f.client, f.handle).unwrap();
    f.io.abandon_irp_delivery(f.client, id).unwrap();
    f.io.pump();
    assert!(f.io.completed_irp(id).is_none());
    assert!(f.io.file(f.file).is_some());
    assert!(!f.io.manager_owned_irps.contains(&id));
    let owner =
        f.io.prepare_external_file_irp_completion(owner)
            .unwrap_err()
            .into_owner();
    complete(&mut f, id);
    let completion = f.io.prepare_external_file_irp_completion(owner).unwrap();
    assert_eq!(completion.completion().status, NtStatus::SUCCESS);
    let ack =
        f.io.begin_external_file_irp_acknowledgement(completion)
            .unwrap();
    f.io.pump();
    assert!(f.io.file(f.file).is_some());
    f.io.finish_external_file_irp_completion(
        ack.acknowledged(ExternalFileIrpAcknowledgement::Acknowledged),
    )
    .unwrap();
    f.io.pump();
    assert!(f.io.file(f.file).is_none());
}

#[test]
fn legacy_copy_cancel_retry_and_ack_cannot_bypass_detached_owner() {
    let mut f = fixture();
    let owner = pending(&mut f, false);
    let id = owner.irp_id();
    f.io.cancel(f.client, id).unwrap();
    f.io.cancel_dispatch_retries.push(id);
    f.io.pump();
    assert!(f.trace.borrow().cancellations.is_empty());
    assert!(!f.io.cancel_dispatch_retries.contains(&id));
    complete(&mut f, id);
    assert_eq!(
        f.io.copy_completed_irp_output(id, 0, &mut [0; 4])
            .unwrap_err(),
        NtStatus::DELETE_PENDING
    );
    assert_eq!(
        f.io.copy_completed_pnp_payload(id, 0, &mut [0; 4])
            .unwrap_err(),
        NtStatus::DELETE_PENDING
    );
    assert_eq!(
        f.io.copy_completed_buffered_device_control_payload(id, 0, &mut [0; 4])
            .unwrap_err(),
        NtStatus::DELETE_PENDING
    );
    assert_eq!(
        f.io.acknowledge_completed_irp(id).unwrap_err(),
        NtStatus::DELETE_PENDING
    );
    assert!(f.trace.borrow().copies.is_empty());
    assert!(f.trace.borrow().acknowledgements.is_empty());
    assert!(!f.io.cancel_if_pending(f.client, id).unwrap());
}

#[test]
fn zero_copy_budget_and_overreported_chunk_do_not_advance_owner() {
    let mut f = fixture();
    let owner = pending(&mut f, false);
    complete(&mut f, owner.irp_id());
    let completion = f.io.prepare_external_file_irp_completion(owner).unwrap();
    let completion =
        f.io.begin_external_file_irp_copy(completion, 0)
            .unwrap_err()
            .into_owner();
    let copy = f.io.begin_external_file_irp_copy(completion, 4).unwrap();
    let completion =
        f.io.finish_external_file_irp_copy(
            copy.returned(ExternalFileIrpCopyOutcome::Copied { bytes: 5 }),
        )
        .unwrap_err()
        .into_owner()
        .into_completion();
    assert_eq!(completion.captured_len(), 0);
    assert_eq!(completion.buffers().output(), &[7; 4]);
}

#[test]
fn declared_buffered_control_capture_is_explicit_and_not_information_bounded() {
    let mut f = fixture();
    let request = ExternalFileIrpRequest {
        major: major::IRP_MJ_DEVICE_CONTROL,
        parameters: IoParameters::DeviceControl(crate::DeviceControlParameters {
            ioctl_code: 0x222000,
            input_len: 0,
            output_len: 4,
            output_address: 0,
        }),
        ..read(&f)
    };
    let prepared =
        f.io.prepare_external_file_irp_owned(request, buffers())
            .unwrap();
    let invocation = f.io.begin_prepared_external_file_irp(prepared).unwrap();
    let ExternalFileIrpResult::Pending(owner) =
        f.io.finish_external_file_irp(invocation.returned(ExternalFileIrpOutcome::Pending))
            .unwrap()
    else {
        panic!()
    };
    f.trace.borrow_mut().ready.push(DriverCompletion {
        irp_id: owner.irp_id(),
        status: NtStatus(0x8000_0005u32 as i32),
        information: 0,
        file_context: None,
    });
    f.io.pump();
    let completion =
        f.io.prepare_external_file_irp_completion_with_capture(
            owner,
            ExternalFileIrpOutputCapture::BufferedDeviceControlCapacity,
        )
        .unwrap();
    assert_eq!(completion.capture_len(), 4);
    let completion =
        f.io.begin_external_file_irp_acknowledgement(completion)
            .unwrap_err()
            .into_owner();
    let ack = capture_and_ack(&mut f, completion);
    let (receipt, output) =
        f.io.finish_external_file_irp_completion(
            ack.acknowledged(ExternalFileIrpAcknowledgement::Acknowledged),
        )
        .unwrap();
    assert_eq!(receipt.completion().information, 0);
    assert_eq!(receipt.completion().status, NtStatus(0x8000_0005u32 as i32));
    assert_eq!(output.output(), &[5, 6, 7, 8]);
}

#[test]
fn read_cannot_claim_buffered_control_capacity_and_write_information_is_not_output() {
    let mut f = fixture();
    let owner = pending(&mut f, false);
    let information = ExternalFileIrpOutputCapture::Information;
    assert_eq!(f.io.external_file_irp_completion_ready(&owner, information), Err(NtStatus::PENDING));
    complete(&mut f, owner.irp_id());
    // The question gives the answer the preparation gives, and leaves the owner in place.
    assert_eq!(f.io.external_file_irp_completion_ready(&owner, information), Ok(()));
    assert_eq!(
        f.io.external_file_irp_completion_ready(
            &owner,
            ExternalFileIrpOutputCapture::BufferedDeviceControlCapacity,
        ),
        Err(NtStatus::INVALID_PARAMETER)
    );
    let owner =
        f.io.prepare_external_file_irp_completion_with_capture(
            owner,
            ExternalFileIrpOutputCapture::BufferedDeviceControlCapacity,
        )
        .unwrap_err()
        .into_owner();
    assert!(f.io.prepare_external_file_irp_completion(owner).is_ok());

    let request = ExternalFileIrpRequest {
        major: major::IRP_MJ_WRITE,
        parameters: IoParameters::Write(ReadWriteParameters {
            length: 4,
            ..Default::default()
        }),
        ..read(&f)
    };
    let prepared = f
        .io
        .prepare_external_file_irp_owned(request, ExternalFileIrpBuffers::new(vec![1; 4], vec![]))
        .unwrap();
    let invocation = f.io.begin_prepared_external_file_irp(prepared).unwrap();
    let ExternalFileIrpResult::Pending(owner) =
        f.io.finish_external_file_irp(invocation.returned(ExternalFileIrpOutcome::Pending))
            .unwrap()
    else {
        panic!()
    };
    complete(&mut f, owner.irp_id());
    let completion = f.io.prepare_external_file_irp_completion(owner).unwrap();
    assert_eq!(completion.completion().information, 4);
    assert_eq!(completion.capture_len(), 0);
    let ack =
        f.io.begin_external_file_irp_acknowledgement(completion)
            .unwrap();
    f.io.finish_external_file_irp_completion(
        ack.acknowledged(ExternalFileIrpAcknowledgement::Acknowledged),
    )
    .unwrap();
}
