//! Why the root's hosted work-queue drain refused an instance's entry (#382 S4d).

/// The drain refused at a named stage of one instance's queue entry.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct QueuedDrainRefusal {
    pub(crate) instance: usize,
    pub(crate) status: i32,
    pub(crate) stage: &'static [u8],
    pub(crate) kind: QueuedDrainRefusalKind,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum QueuedDrainRefusalKind {
    /// Root storage for the claim, or the instance's ring, ran out.
    Capacity,
    /// The entry could not be admitted, entered or settled.
    Entry,
}

impl QueuedDrainRefusal {
    pub(crate) const fn capacity(instance: usize, status: i32, stage: &'static [u8]) -> Self {
        Self { instance, status, stage, kind: QueuedDrainRefusalKind::Capacity }
    }

    pub(crate) const fn entry(instance: usize, status: i32, stage: &'static [u8]) -> Self {
        Self { instance, status, stage, kind: QueuedDrainRefusalKind::Entry }
    }
}
