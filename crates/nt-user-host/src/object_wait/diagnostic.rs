//! Read-only comparison of a retained dispatcher wait with its current namespace entry.
//! Raw slot numbers alone cannot identify an object after slot reuse.

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ObjectWaitTargetStamp {
    pub object_raw: u64,
    pub namespace_identity: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CurrentWaitTarget {
    pub object_raw: u64,
    pub namespace_identity: u64,
    pub kind: u8,
    pub ready_for_waiter: bool,
    pub retained_wait_references: u32,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WaitTargetClassification {
    Current(CurrentWaitTarget),
    ChangedIdentity { captured: u64, current: u64 },
    Unavailable,
}

/// A replacement occupant's state must never be presented as the captured target's state.
/// This classification grants no authority to select or wake a wait owner.
pub fn classify_wait_target(
    captured: ObjectWaitTargetStamp,
    current: Option<CurrentWaitTarget>,
) -> WaitTargetClassification {
    let Some(current) = current else { return WaitTargetClassification::Unavailable; };
    if captured.namespace_identity == 0
        || current.object_raw != captured.object_raw
        || current.namespace_identity == 0
    {
        return WaitTargetClassification::Unavailable;
    }
    if current.namespace_identity != captured.namespace_identity {
        return WaitTargetClassification::ChangedIdentity {
            captured: captured.namespace_identity,
            current: current.namespace_identity,
        };
    }
    WaitTargetClassification::Current(current)
}
