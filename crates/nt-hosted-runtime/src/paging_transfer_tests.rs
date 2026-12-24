use super::*;
use alloc::{vec, vec::Vec};
use PagingDirection::{Read, Write};

const SUCCESS: PagingTerminal = PagingTerminal { status: 0, information: 8 };

struct Driver {
    dispatch: PagingDispatch,
    observations: Vec<PagingObservation>,
    copies: Vec<CompletionStep<usize>>,
    acknowledgements: Vec<CompletionStep<()>>,
    calls: Vec<&'static str>,
}

impl Driver {
    fn pending(observation: PagingObservation) -> Self {
        Self {
            dispatch: PagingDispatch::Pending(7),
            observations: vec![observation],
            copies: vec![CompletionStep::Done(8)],
            acknowledgements: vec![CompletionStep::Done(())],
            calls: vec![],
        }
    }

    fn count(&self, call: &str) -> usize {
        self.calls.iter().filter(|made| **made == call).count()
    }
}

impl PagingTransferIo for Driver {
    fn dispatch(&mut self, bytes: &mut [u8]) -> PagingDispatch {
        self.calls.push("dispatch");
        if matches!(self.dispatch, PagingDispatch::Completed(_)) {
            bytes.fill(0xa5);
        }
        self.dispatch
    }

    fn observe(&mut self, irp: u64) -> PagingObservation {
        assert_eq!(irp, 7);
        self.calls.push("observe");
        self.observations.remove(0)
    }

    fn copy(&mut self, irp: u64, offset: usize, bytes: &mut [u8]) -> CompletionStep<usize> {
        assert_eq!(irp, 7);
        self.calls.push("copy");
        let step = self.copies.remove(0);
        if let CompletionStep::Done(copied) = step {
            for (index, byte) in bytes.iter_mut().take(copied).enumerate() {
                *byte = (offset + index) as u8 + 1;
            }
        }
        step
    }

    fn acknowledge(&mut self, irp: u64) -> CompletionStep<()> {
        assert_eq!(irp, 7);
        self.calls.push("acknowledge");
        self.acknowledgements.remove(0)
    }
}

fn row(direction: PagingDirection) -> PagingTransferRow {
    PagingTransferRow::new(direction, vec![0; 8])
}

#[test]
fn a_transfer_completed_at_dispatch_needs_no_acknowledgement() {
    let mut driver = Driver::pending(PagingObservation::Waiting);
    driver.dispatch = PagingDispatch::Completed(SUCCESS);
    let mut read = row(Read);
    assert_eq!(read.advance(&mut driver), Some(PagingOutcome::Done));
    assert_eq!(read.bytes_mut(), [0xa5; 8]);
    assert_eq!(driver.calls, ["dispatch"]);
    driver.dispatch = PagingDispatch::Refused(0xC000_009A);
    assert_eq!(row(Write).advance(&mut driver), Some(PagingOutcome::Failed(0xC000_009A)));
}

#[test]
fn a_pended_read_is_copied_in_parts_before_it_is_acknowledged() {
    let mut driver = Driver::pending(PagingObservation::Waiting);
    driver.observations.push(PagingObservation::Terminal(SUCCESS));
    driver.copies = vec![CompletionStep::Done(3), CompletionStep::Retry, CompletionStep::Done(5)];
    let mut read = row(Read);
    assert_eq!(read.advance(&mut driver), None);
    assert!(read.is_in_flight());
    assert_eq!(read.advance(&mut driver), None, "the copy is still running");
    assert_eq!(read.advance(&mut driver), Some(PagingOutcome::Done));
    assert!(!read.is_in_flight());
    assert_eq!(read.bytes_mut(), [1, 2, 3, 4, 5, 6, 7, 8]);
    assert_eq!(
        driver.calls,
        ["dispatch", "observe", "observe", "copy", "copy", "copy", "acknowledge"]
    );
}

#[test]
fn a_write_settles_only_after_its_acknowledgement() {
    let mut driver = Driver::pending(PagingObservation::Terminal(SUCCESS));
    driver.acknowledgements = vec![
        CompletionStep::Retry,
        CompletionStep::Failed(0xC000_0001),
        CompletionStep::Done(()),
    ];
    let mut write = row(Write);
    assert_eq!(write.advance(&mut driver), None);
    assert_eq!(write.advance(&mut driver), None);
    assert!(write.is_in_flight());
    assert_eq!(write.advance(&mut driver), Some(PagingOutcome::Done));
    assert_eq!(write.advance(&mut driver), Some(PagingOutcome::Done), "the outcome is kept");
    assert_eq!((driver.count("dispatch"), driver.count("copy")), (1, 0));
}

#[test]
fn a_foreign_terminal_is_uncertain_and_never_repeated() {
    let mut driver = Driver::pending(PagingObservation::Foreign);
    let mut write = row(Write);
    assert_eq!(write.advance(&mut driver), Some(PagingOutcome::Uncertain));
    assert_eq!(write.advance(&mut driver), Some(PagingOutcome::Uncertain));
    assert_eq!(driver.calls, ["dispatch", "observe"]);
}

#[test]
fn errors_and_wrong_lengths_fail_after_the_acknowledgement() {
    for (status, information, expected) in [
        (0xC000_0011, 0, 0xC000_0011),
        (0, 4, STATUS_UNSUCCESSFUL),
        (0, 9, STATUS_IO_DEVICE_ERROR),
    ] {
        for direction in [Read, Write] {
            let terminal = PagingTerminal { status, information };
            let mut driver = Driver::pending(PagingObservation::Terminal(terminal));
            let outcome = row(direction).advance(&mut driver);
            assert_eq!(outcome, Some(PagingOutcome::Failed(expected)));
            assert_eq!((driver.count("copy"), driver.count("acknowledge")), (0, 1));
        }
    }
}

#[test]
fn a_failed_copy_fails_the_read_after_the_acknowledgement() {
    for (copy, expected) in [
        (CompletionStep::Done(0), STATUS_IO_DEVICE_ERROR),
        (CompletionStep::Done(9), STATUS_IO_DEVICE_ERROR),
        (CompletionStep::Failed(0xC000_0008), 0xC000_0008),
    ] {
        let mut driver = Driver::pending(PagingObservation::Terminal(SUCCESS));
        driver.copies = vec![copy];
        assert_eq!(row(Read).advance(&mut driver), Some(PagingOutcome::Failed(expected)));
        assert_eq!(driver.count("acknowledge"), 1);
    }
}
