//! Wire operations for changing a hosted source IRP's native lifetime.
//!
//! These values share the source-IRP service label. Keep packet initialization,
//! reuse, and the post-finish terminal receipt distinct at that boundary.

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u64)]
pub enum SourceIrpLifecycleOperation {
    Initialize = 15,
    Reuse = 16,
    FinishLocalCompletion = 19,
    FreeCompletedSystemBuffer = 20,
}

impl SourceIrpLifecycleOperation {
    pub const fn wire(self) -> u64 {
        self as u64
    }

    pub const fn from_wire(word: u64) -> Option<Self> {
        if word == Self::Initialize.wire() {
            Some(Self::Initialize)
        } else if word == Self::Reuse.wire() {
            Some(Self::Reuse)
        } else if word == Self::FinishLocalCompletion.wire() {
            Some(Self::FinishLocalCompletion)
        } else if word == Self::FreeCompletedSystemBuffer.wire() {
            Some(Self::FreeCompletedSystemBuffer)
        } else {
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::SourceIrpLifecycleOperation as Operation;

    #[test]
    fn packet_mutation_and_post_finish_receipt_have_distinct_wire_values() {
        for operation in [Operation::Initialize, Operation::Reuse,
            Operation::FinishLocalCompletion, Operation::FreeCompletedSystemBuffer] {
            assert_eq!(Operation::from_wire(operation.wire()), Some(operation));
        }
        assert_ne!(Operation::Initialize.wire(), Operation::FinishLocalCompletion.wire());
        assert_ne!(Operation::Reuse.wire(), Operation::FinishLocalCompletion.wire());
        assert_ne!(Operation::FinishLocalCompletion.wire(), Operation::FreeCompletedSystemBuffer.wire());
        assert_eq!(Operation::from_wire(0), None);
        assert_eq!(Operation::from_wire(18), None);
    }
}
