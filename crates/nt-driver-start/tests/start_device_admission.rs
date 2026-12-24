//! A parked AddDevice turn defers every other batch's unentered StartDevice (#658).
//!
//! KVM run 47825354837 hung before the desktop. Disk's AddDevice turn was parked on a
//! refused parent restore (RetryParent). A Call it admitted ran the syscall-tail pump, whose
//! unselected redrive dispatched StartDevice for storahci, E1000 and bochsmp. Their START
//! children were then fenced behind the parked turn, and the turn's parent restore was
//! refused on every later pass: a livelock. In the good runs those STARTs were dispatched
//! only after Disk's AddDevice had settled. NT's PnP device-action worker runs one device
//! action at a time, so no other devnode starts while a devnode is in AddDevice.

use nt_driver_start::{start_device_admission, StartDeviceAdmission};

#[test]
fn another_batch_start_waits_for_the_parked_add_device_turn() {
    assert_eq!(
        start_device_admission(true, false, false),
        StartDeviceAdmission::AfterParkedTurn,
        "an unselected redrive started another devnode while an AddDevice turn was parked"
    );
}

/// The turn owner's own drive takes its devnode from AddDevice through FILTER into START.
/// Deferring that START would stall the owner behind its own turn.
#[test]
fn the_turn_owner_drive_starts_its_own_devnode() {
    assert_eq!(
        start_device_admission(true, true, false),
        StartDeviceAdmission::Admit
    );
}

#[test]
fn every_start_is_admitted_once_no_add_device_turn_is_parked() {
    for owner_drive in [false, true] {
        assert_eq!(
            start_device_admission(false, owner_drive, false),
            StartDeviceAdmission::Admit,
            "the fence outlived the AddDevice turn"
        );
    }
}

/// Not even the turn owner's drive: its START child would be fenced behind the callback too.
#[test]
fn every_start_waits_for_a_held_queued_callback() {
    for (parked, owner_drive) in [(false, false), (true, false), (true, true)] {
        assert_eq!(
            start_device_admission(parked, owner_drive, true),
            StartDeviceAdmission::AfterParkedTurn
        );
    }
}
