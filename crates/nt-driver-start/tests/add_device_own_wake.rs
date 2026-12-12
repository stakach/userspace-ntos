use nt_driver_start::{
    parked_add_device_disposition, BatchPhase, DriverStartBatch,
    ParkedAddDeviceDisposition as Disposition, ParkedAddDeviceReadiness as Readiness,
    STATUS_UNSUCCESSFUL,
};

#[test]
fn an_exact_own_wake_parent_keeps_its_ready_cursor() {
    let readiness = Readiness {
        retry_parent: true,
        awaiting_own_wake: true,
        ..Readiness::default()
    };
    let disposition = parked_add_device_disposition(readiness);
    let mut batch = DriverStartBatch::new(7, 2);
    if disposition == Disposition::Uncertain {
        batch.fail_entered_add_device(STATUS_UNSUCCESSFUL).unwrap();
    }
    assert_eq!(disposition, Disposition::AwaitOwnWake);
    assert_eq!(batch.phase(), BatchPhase::Ready);
    assert_eq!(batch.next_devnode(), 0);
}

#[test]
fn child_retry_connect_and_uncertainty_have_distinct_dispositions() {
    assert_eq!(
        parked_add_device_disposition(Readiness {
            child_ready: true,
            ..Readiness::default()
        }),
        Disposition::RunChild
    );
    assert_eq!(
        parked_add_device_disposition(Readiness {
            retry_parent: true,
            ..Readiness::default()
        }),
        Disposition::RetryParent
    );
    assert_eq!(
        parked_add_device_disposition(Readiness {
            child_recorded: true,
            ..Readiness::default()
        }),
        Disposition::RetryParent
    );
    assert_eq!(
        parked_add_device_disposition(Readiness {
            child_ready: true,
            retry_parent: true,
            ..Readiness::default()
        }),
        Disposition::RetryParent
    );
    assert_eq!(
        parked_add_device_disposition(Readiness {
            child_ready: true,
            awaiting_connect: true,
            ..Readiness::default()
        }),
        Disposition::AwaitConnect
    );
    for readiness in [
        Readiness::default(),
        Readiness {
            blocked: true,
            awaiting_own_wake: true,
            ..Readiness::default()
        },
        Readiness {
            quarantined: true,
            child_ready: true,
            ..Readiness::default()
        },
    ] {
        assert_eq!(
            parked_add_device_disposition(readiness),
            Disposition::Uncertain
        );
    }
}

#[test]
fn only_the_exact_unblocked_parent_can_request_root_scheduler_service() {
    let ready = Readiness {
        awaiting_own_wake: true,
        awaits_root_scheduler_service: true,
        ..Readiness::default()
    };
    assert_eq!(
        parked_add_device_disposition(ready),
        Disposition::AwaitRootSchedulerService
    );
    assert_eq!(
        parked_add_device_disposition(Readiness {
            awaiting_connect: true,
            ..ready
        }),
        Disposition::AwaitConnect
    );
    assert_eq!(
        parked_add_device_disposition(Readiness {
            quarantined: true,
            ..ready
        }),
        Disposition::Uncertain
    );
}
