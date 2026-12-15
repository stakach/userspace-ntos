//! Value-only selection of a live owner for the USER critical-section probe.
//!
//! A provider's ETHREAD is evidence, not authority to inspect a hosted TCB.
//! The adapter must independently resolve the current process role and thread lifetime.

use crate::SpanOwner;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct UserCritOwnerWitness {
    pub ethread: u64,
    pub image_map_owner: u64,
    pub process_index: usize,
    pub process_generation: u64,
    pub thread_id: u64,
}

impl UserCritOwnerWitness {
    pub fn select(
        self,
        live_subsystem: Option<(usize, u64)>,
        observed_thread: Option<SpanOwner>,
        current_ethread: Option<u64>,
    ) -> Option<SpanOwner> {
        let thread = observed_thread?;
        (self.ethread != 0
            && self.image_map_owner != 0
            && self.process_generation != 0
            && self.thread_id != 0
            && current_ethread == Some(self.ethread)
            && live_subsystem == Some((self.process_index, self.process_generation))
            && (thread.process_index, thread.process_generation, thread.thread_id)
                == (self.process_index, self.process_generation, self.thread_id))
            .then_some(thread)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const WITNESS: UserCritOwnerWitness = UserCritOwnerWitness {
        ethread: 0x4080_0001_5000,
        image_map_owner: 9,
        process_index: 7,
        process_generation: 2,
        thread_id: 120,
    };
    const THREAD: SpanOwner = SpanOwner {
        process_index: 7,
        process_generation: 2,
        thread_id: 120,
        thread_generation: 3,
    };

    #[test]
    fn selects_only_the_live_subsystem_thread() {
        assert_eq!(WITNESS.select(Some((7, 2)), Some(THREAD), Some(WITNESS.ethread)), Some(THREAD));
        assert_eq!(WITNESS.select(None, Some(THREAD), Some(WITNESS.ethread)), None);
        assert_eq!(WITNESS.select(Some((7, 3)), Some(THREAD), Some(WITNESS.ethread)), None);
        assert_eq!(WITNESS.select(Some((8, 2)), Some(THREAD), Some(WITNESS.ethread)), None);
    }

    #[test]
    fn rejects_recycled_or_missing_thread_binding() {
        assert_eq!(WITNESS.select(Some((7, 2)), None, Some(WITNESS.ethread)), None);
        assert_eq!(WITNESS.select(Some((7, 2)), Some(THREAD), None), None);
        assert_eq!(WITNESS.select(Some((7, 2)), Some(THREAD), Some(0x4080_0001_6000)), None);
        assert_eq!(WITNESS.select(Some((7, 2)), Some(SpanOwner {
            thread_id: 124, ..THREAD
        }), Some(WITNESS.ethread)), None);
        assert_eq!(WITNESS.select(Some((7, 2)), Some(SpanOwner {
            process_generation: 3, ..THREAD
        }), Some(WITNESS.ethread)), None);
        assert_eq!(UserCritOwnerWitness { ethread: 0, ..WITNESS }
            .select(Some((7, 2)), Some(THREAD), Some(WITNESS.ethread)), None);
        assert_eq!(UserCritOwnerWitness { image_map_owner: 0, ..WITNESS }
            .select(Some((7, 2)), Some(THREAD), Some(WITNESS.ethread)), None);
    }
}
