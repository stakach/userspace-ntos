//! Which unentered StartDevice the root admits while an AddDevice turn is parked (#658).
//!
//! NT's PnP device-action worker runs one device action at a time: while a devnode is in
//! AddDevice, no other devnode is started. Here the root parks a devnode's AddDevice turn on
//! its nested child or parent restore, and Calls keep running meanwhile (#420). The pump at
//! the tail of such a Call redrives every pending batch. Without this fence it dispatched
//! other batches' StartDevice, whose START children were then fenced behind the parked turn
//! while the turn's parent restore was refused: a livelock (KVM 47825354837).
//!
//! The fence covers only a START not yet dispatched. A START already admitted keeps its own
//! continuation, and the AddDevice START prerequisite (#589) still resumes it.

/// Whether an unentered StartDevice may be dispatched now.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StartDeviceAdmission {
    /// Dispatch it now.
    Admit,
    /// Keep it unentered; the root redrives it once the AddDevice turn has been released.
    AfterAddDeviceTurn,
}

/// `add_device_turn_parked`: the root holds a parked AddDevice turn.
/// `turn_owner_drive`: the batch is being driven by the flat-root AddDevice phase, which
/// drives only the turn owner's batch. Its devnode goes from AddDevice to START in that drive.
pub const fn start_device_admission(
    add_device_turn_parked: bool,
    turn_owner_drive: bool,
) -> StartDeviceAdmission {
    if add_device_turn_parked && !turn_owner_drive {
        StartDeviceAdmission::AfterAddDeviceTurn
    } else {
        StartDeviceAdmission::Admit
    }
}
