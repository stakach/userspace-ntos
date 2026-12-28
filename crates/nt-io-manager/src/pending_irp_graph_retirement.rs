//! The steps that end a projected caller packet, in the order the root requires.
//!
//! The provider used to send each step as its own message. A packet with five members took nine
//! round trips. The root now runs the whole sequence for one message. If it refuses a step, the
//! steps before it stay done, and each has a receipt in the root's row. The provider then goes
//! through the single steps, which read those receipts.

/// Wire value of the request that runs the whole sequence.
pub const RETIRE_WHOLE_GRAPH: u64 = 21;

/// One step of the sequence. The values are the wire operations of the single requests.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u64)]
pub enum GraphRetirementStep {
    /// Start the terminal. Answers the member count and the address of an adopted replacement.
    Begin = 7,
    /// The packet's ledger entry ends. Every member and the replacement are free.
    Finish = 8,
    /// Free one member, named by its index.
    Member = 9,
    /// Free the replacement, named by its address.
    Replacement = 10,
    /// Drop the row with its receipts.
    Acknowledge = 13,
}

/// The step and status that ended the sequence early.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct GraphRetirementRefusal {
    pub step: GraphRetirementStep,
    pub status: i32,
}

/// Run the sequence for the packet at `irp`. `control` performs one step with its argument and
/// answers its status and two values. Nothing follows a refused step.
pub fn retire_whole_graph(
    irp: u64,
    mut control: impl FnMut(GraphRetirementStep, u64) -> (i32, u64, u64),
) -> Result<(), GraphRetirementRefusal> {
    let mut run = |step, argument| match control(step, argument) {
        (0, first, second) => Ok((first, second)),
        (status, ..) => Err(GraphRetirementRefusal { step, status }),
    };
    let (members, replacement) = run(GraphRetirementStep::Begin, irp)?;
    for index in 0..members {
        run(GraphRetirementStep::Member, index)?;
    }
    if replacement != 0 {
        run(GraphRetirementStep::Replacement, replacement)?;
    }
    run(GraphRetirementStep::Finish, irp)?;
    run(GraphRetirementStep::Acknowledge, 0).map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::{GraphRetirementStep as Step, *};
    use alloc::vec::Vec;

    const IRP: u64 = 0x1000;
    const REPLACEMENT: u64 = 0x9000;
    const REFUSED: i32 = 0xC000_0008u32 as i32;

    fn steps(
        replacement: u64,
        refuse_at: Option<usize>,
    ) -> (Result<(), GraphRetirementRefusal>, Vec<(Step, u64)>) {
        let mut seen = Vec::new();
        let result = retire_whole_graph(IRP, |step, argument| {
            seen.push((step, argument));
            if refuse_at == Some(seen.len() - 1) {
                return (REFUSED, 0, 0);
            }
            if step == Step::Begin {
                (0, 3, replacement)
            } else {
                (0, 0, 0)
            }
        });
        (result, seen)
    }

    #[test]
    fn every_member_is_freed_before_the_ledger_entry_ends() {
        assert_eq!(
            steps(0, None),
            (
                Ok(()),
                alloc::vec![
                    (Step::Begin, IRP),
                    (Step::Member, 0),
                    (Step::Member, 1),
                    (Step::Member, 2),
                    (Step::Finish, IRP),
                    (Step::Acknowledge, 0),
                ]
            )
        );
    }

    #[test]
    fn an_adopted_replacement_is_freed_after_the_members() {
        let (result, seen) = steps(REPLACEMENT, None);
        assert_eq!(result, Ok(()));
        assert_eq!(seen[4], (Step::Replacement, REPLACEMENT));
        assert_eq!(seen[5], (Step::Finish, IRP));
    }

    #[test]
    fn nothing_follows_a_refused_step() {
        let (_, all) = steps(REPLACEMENT, None);
        for (at, (step, _)) in all.iter().enumerate() {
            let (result, seen) = steps(REPLACEMENT, Some(at));
            assert_eq!(
                result,
                Err(GraphRetirementRefusal {
                    step: *step,
                    status: REFUSED
                })
            );
            assert_eq!(seen, all[..=at]);
        }
    }

    #[test]
    fn the_whole_request_has_its_own_wire_value() {
        use crate::source_irp_lifecycle_operation::SourceIrpLifecycleOperation;
        assert_eq!(
            SourceIrpLifecycleOperation::from_wire(RETIRE_WHOLE_GRAPH),
            None
        );
        assert!(!(1..=20).contains(&RETIRE_WHOLE_GRAPH));
    }
}
