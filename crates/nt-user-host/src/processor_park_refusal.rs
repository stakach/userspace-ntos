//! Proof that a refused processor-number park left no effect (#382 S4b).
//!
//! A refused park is safe to reject as ordinary ingress only if nothing moved. The proof comes
//! from the post-state, never from the refusal's error kind:
//! - root's Reply slot still holds the same Reply object (its exact pool identity, generation
//!   included, not a matching or non-zero capability number), still in use;
//! - exactly one CALLS row is the witnessed Call (exact caller binding, the same Reply and
//!   admission sequence), and no deferred owner is attached to it.
//!
//! Anything else is a partial admission and stays the caller's retained owner.

/// The exact Call and Reply seen before the park was attempted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProcessorIngressWitness<B, R> {
    pub caller: B,
    pub reply: R,
    pub reply_cap: u64,
    pub admission_sequence: u64,
}

/// One CALLS row, as observed after the refusal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ObservedCallRow<B> {
    pub binding: B,
    pub delivered: bool,
    pub released: bool,
    pub completed: bool,
    pub reply_cap: u64,
    pub admission_sequence: u64,
    /// A deferred processor, timer, root-ingress, receive-settlement or quarantine owner.
    pub owner_attached: bool,
}

/// `root_reply` is the pool identity of root's current Reply and whether it is in use.
pub fn park_left_no_effect<B: Eq, R: Eq>(
    witness: &ProcessorIngressWitness<B, R>,
    root_reply: Option<(R, bool)>,
    rows: impl IntoIterator<Item = ObservedCallRow<B>>,
) -> bool {
    let Some((reply, used)) = root_reply else {
        return false;
    };
    if reply != witness.reply || !used {
        return false;
    }
    let mut exact = rows.into_iter().filter(|row| {
        row.binding == witness.caller
            && row.delivered
            && !row.released
            && !row.completed
            && row.reply_cap == witness.reply_cap
    });
    let Some(row) = exact.next() else {
        return false;
    };
    exact.next().is_none()
        && row.admission_sequence == witness.admission_sequence
        && !row.owner_attached
}

#[cfg(test)]
mod tests {
    use super::*;

    /// (process generation, tid)
    type Caller = (u64, u64);
    /// (slot, slot generation)
    type Reply = (usize, u64);

    const WITNESS: ProcessorIngressWitness<Caller, Reply> = ProcessorIngressWitness {
        caller: (1, 0x2a),
        reply: (4, 9),
        reply_cap: 0x51,
        admission_sequence: 77,
    };

    fn row() -> ObservedCallRow<Caller> {
        ObservedCallRow {
            binding: (1, 0x2a),
            delivered: true,
            released: false,
            completed: false,
            reply_cap: 0x51,
            admission_sequence: 77,
            owner_attached: false,
        }
    }

    #[test]
    fn an_untouched_row_and_the_same_reply_object_prove_no_effect() {
        assert!(park_left_no_effect(&WITNESS, Some(((4, 9), true)), [row()]));
    }

    #[test]
    fn a_reused_reply_slot_of_another_generation_is_not_the_same_reply() {
        assert!(!park_left_no_effect(&WITNESS, Some(((4, 10), true)), [row()]));
    }

    #[test]
    fn a_rotated_or_unused_root_reply_is_an_effect() {
        assert!(!park_left_no_effect(&WITNESS, None, [row()]));
        assert!(!park_left_no_effect(&WITNESS, Some(((5, 1), true)), [row()]));
        assert!(!park_left_no_effect(&WITNESS, Some(((4, 9), false)), [row()]));
    }

    #[test]
    fn an_attached_deferred_owner_is_a_partial_admission() {
        let parked = ObservedCallRow { owner_attached: true, ..row() };
        assert!(!park_left_no_effect(&WITNESS, Some(((4, 9), true)), [parked]));
    }

    #[test]
    fn the_row_must_be_the_witnessed_call_of_the_same_caller_generation() {
        let later = ObservedCallRow { binding: (2, 0x2a), ..row() };
        assert!(!park_left_no_effect(&WITNESS, Some(((4, 9), true)), [later]));
        let readmitted = ObservedCallRow { admission_sequence: 78, ..row() };
        assert!(!park_left_no_effect(&WITNESS, Some(((4, 9), true)), [readmitted]));
        let released = ObservedCallRow { released: true, ..row() };
        assert!(!park_left_no_effect(&WITNESS, Some(((4, 9), true)), [released]));
    }

    #[test]
    fn an_ambiguous_or_missing_row_proves_nothing() {
        assert!(!park_left_no_effect(&WITNESS, Some(((4, 9), true)), [row(), row()]));
        assert!(!park_left_no_effect(&WITNESS, Some(((4, 9), true)), []));
    }
}
