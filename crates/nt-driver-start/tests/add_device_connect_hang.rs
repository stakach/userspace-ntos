//! A parked AddDevice whose CONNECT can never settle (#382 S4f).
//!
//! Every CONNECT row holding a pump is quarantined: its provider pump keeps its owners for
//! good and never returns. The parent's AddDevice is not uncertain - it is still waiting -
//! but nothing will wake it. On NT this is a hung AddDevice holding the device-action
//! worker: the devnode is not failed, and no other PnP action runs.

use nt_driver_start::{
    parked_add_device_disposition, ParkedAddDeviceDisposition as Disposition,
    ParkedAddDeviceReadiness as Readiness,
};

fn hung() -> Readiness {
    Readiness {
        awaiting_connect: true,
        connect_hung: true,
        ..Readiness::default()
    }
}

#[test]
fn a_parent_on_a_quarantined_connect_awaits_it_for_good() {
    assert_eq!(
        parked_add_device_disposition(hung()),
        Disposition::AwaitQuarantinedConnect
    );
    assert_eq!(
        parked_add_device_disposition(Readiness {
            awaiting_connect: true,
            ..Readiness::default()
        }),
        Disposition::AwaitConnect,
        "a CONNECT the root still drives keeps the parent waiting on it"
    );
}

#[test]
fn the_hang_outranks_every_wake_and_retry_of_the_parent() {
    for readiness in [
        Readiness {
            awaiting_own_wake: true,
            ..hung()
        },
        Readiness {
            retry_parent: true,
            ..hung()
        },
        Readiness {
            child_recorded: true,
            ..hung()
        },
        Readiness {
            child_ready: true,
            ..hung()
        },
    ] {
        assert_eq!(
            parked_add_device_disposition(readiness),
            Disposition::AwaitQuarantinedConnect,
            "{readiness:?}"
        );
    }
}

#[test]
fn the_parents_own_uncertainty_still_fails_its_devnode() {
    for readiness in [
        Readiness {
            blocked: true,
            ..hung()
        },
        Readiness {
            quarantined: true,
            ..hung()
        },
    ] {
        assert_eq!(
            parked_add_device_disposition(readiness),
            Disposition::Uncertain
        );
    }
}

#[test]
fn a_hung_parent_releases_the_turn_without_failing_its_devnode() {
    use nt_driver_start::{
        parked_add_device_turn_action as action, ParkedAddDeviceTurnAction as Action,
    };
    assert_eq!(
        action(Some(Disposition::AwaitQuarantinedConnect)),
        Action::ReleaseHung,
        "a CONNECT that never returns must not hold the root's turn"
    );
    assert_eq!(action(Some(Disposition::Uncertain)), Action::FailDevnode);
    assert_eq!(action(None), Action::FailDevnode);
    for waiting in [
        Disposition::AwaitConnect,
        Disposition::AwaitOwnWake,
        Disposition::RetryParent,
        Disposition::RunChild,
    ] {
        assert_eq!(action(Some(waiting)), Action::Park, "{waiting:?}");
    }
}
