//! A CONNECT Work row's place in the root's pump stack (#382 S3c).
//!
//! A port CONNECT parent whose provider has not returned holds a physical pump: its exact
//! detached IRP, the native continuation and the class source's Reply. While it holds one,
//! the row occupies its lane. Whether it also owns the root, so the root may not enter an
//! unrelated provider or admit another ingress, is a separate question answered here once.

/// How a CONNECT Work row holds its provider pump.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ConnectPumpOccupancy {
    /// No pump: the provider was never entered, or it returned.
    Absent,
    /// The provider parked; resume this exact pump after its child or own yield.
    Suspended,
    /// The row owns one claimed outer child pass before any child enters.
    Claimed,
    /// The one-use child receipt is in the native continuation; retry only restoration.
    RestoreRetry,
    /// An uncertain handoff keeps every owner for good; nothing drives the pump again.
    Quarantined,
}

impl ConnectPumpOccupancy {
    /// The row holds a pump, so it is not a nested child and its lane stays held.
    pub(crate) const fn occupies_lane(self) -> bool {
        !matches!(self, Self::Absent)
    }

    /// The row holds a pump the root still drives. A quarantined pump never settles, so it
    /// holds only its own port lane: the rest of the system keeps running.
    pub(crate) const fn owns_root(self) -> bool {
        matches!(self, Self::Suspended | Self::Claimed | Self::RestoreRetry)
    }
}
