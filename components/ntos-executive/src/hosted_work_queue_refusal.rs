//! Why the root's hosted work-queue drain refused an instance's entry (#382 S4d).
//!
//! An entry that cannot be admitted, entered or settled fails its driver instance: the sticky
//! instance fault makes every later drain skip that instance, as NT treats a driver whose work
//! item cannot run as failed. The fault touches nothing the instance's queue row owns. Its claim,
//! NDIS work-item token and any indeterminate dispatch stay retained where the refusing stage
//! left them, and other instances' queues keep draining. Only a capacity refusal stops the root.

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
    /// The entry could not be admitted, entered or settled; its instance is faulted.
    InstanceFaulted,
}

impl QueuedDrainRefusal {
    pub(crate) const fn capacity(instance: usize, status: i32, stage: &'static [u8]) -> Self {
        Self { instance, status, stage, kind: QueuedDrainRefusalKind::Capacity }
    }

    /// Fail the instance whose entry was refused. Every entry refusal is built here, so none
    /// can leave its instance eligible for the next drain.
    pub(crate) fn fault_instance(instance: usize, status: i32, stage: &'static [u8]) -> Self {
        super::register_instance_ready(instance, false);
        Self { instance, status, stage, kind: QueuedDrainRefusalKind::InstanceFaulted }
    }

    /// Bounded: an instance fault is sticky, so each instance is named at most once.
    pub(crate) fn trace_instance_faulted(self) {
        crate::print_str(b"[queued-callback-instance-faulted] instance=");
        crate::print_u64(self.instance as u64);
        crate::print_str(b" driver=");
        super::print_instance_driver_name(self.instance);
        crate::print_str(b" stage=");
        crate::print_str(self.stage);
        crate::print_str(b" status=0x");
        crate::print_hex_u64(self.status as u32 as u64);
        crate::print_str(b"\n");
    }
}
