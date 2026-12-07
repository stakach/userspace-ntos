use nt_user_callback::{
    GdiBatchFlushReceipt, PublishedCharMessage, TextPaintTrace, TextTraceCaller,
    TextTraceCandidate, TextTraceFidelity,
    TEXT_TRACE_MAX_CANDIDATES,
};

fn caller(tid: u64, thread_generation: u64) -> TextTraceCaller {
    TextTraceCaller { pi: 9, pid: 620, process_generation: 4,
        tid, thread_generation, badge: 12, tcb: 31 }
}

fn arm_unit(trace: &mut TextPaintTrace, owner: TextTraceCaller,
            hwnd: u64, unit: u16, tick: u32) {
    trace.arm_with_code_unit(owner, PublishedCharMessage { hwnd, time: tick },
        unit, tick as u64).expect("published character");
}

fn utf16_bytes(units: &[u16]) -> Vec<u8> {
    units.iter().flat_map(|unit| unit.to_le_bytes()).collect()
}

#[test]
fn exact_consecutive_chars_match_only_the_exact_bounded_batch_text() {
    let mut trace = TextPaintTrace::new();
    let owner = caller(624, 2);
    arm_unit(&mut trace, owner, 0x301, 0x41, 99);
    let one = trace.capture(owner, 49, 99).unwrap();
    assert_eq!(trace.compare_candidate_text(owner, one,
        &utf16_bytes(&[0x41]), 0, 99), TextTraceFidelity::Unavailable);
    let mut trace = TextPaintTrace::new();
    for (index, unit) in [0x41, 0x42, 0x43].iter().enumerate() {
        arm_unit(&mut trace, owner, 0x301, *unit, 100 + index as u32);
    }
    let uncaptured = TextTraceCandidate { epoch: 3, hwnd: 0x301,
        message_time: 102, dispatch: 50, ordinal: 1 };
    assert_eq!(trace.compare_candidate_text(owner, uncaptured,
        &utf16_bytes(&[0x41, 0x42, 0x43]), 0, 104), TextTraceFidelity::Unavailable);
    let candidate = trace.capture(owner, 50, 104).unwrap();
    assert_eq!(trace.compare_candidate_text(owner, candidate,
        &utf16_bytes(&[0x41, 0x42, 0x43]), 0, 105), TextTraceFidelity::Same);
    assert_eq!(trace.compare_candidate_text(owner, candidate,
        &utf16_bytes(&[0x41, 0x51, 0x43]), 0, 105), TextTraceFidelity::Different);
    assert_eq!(trace.compare_candidate_text(owner, candidate,
        &utf16_bytes(&[0x41, 0x42]), 0, 105), TextTraceFidelity::Unavailable);
    assert_eq!(trace.compare_candidate_text(owner, candidate,
        &[0x41, 0, 0x42, 0, 0x43], 0, 105), TextTraceFidelity::Unavailable);
    assert_eq!(trace.compare_candidate_text(caller(624, 3), candidate,
        &utf16_bytes(&[0x41, 0x42, 0x43]), 0, 105), TextTraceFidelity::Unavailable);
    assert_eq!(trace.compare_candidate_text(owner, candidate,
        &utf16_bytes(&[0x41, 0x42, 0x43]), 0x10, 105), TextTraceFidelity::Unavailable);
    trace.settle(owner, 50, 106, GdiBatchFlushReceipt::default()).unwrap();
    assert_eq!(trace.compare_candidate_text(owner, candidate,
        &utf16_bytes(&[0x41, 0x42, 0x43]), 0, 107), TextTraceFidelity::Unavailable);
}

#[test]
fn candidates_across_dispatches_keep_their_epoch_ordinal_and_settlement() {
    let mut trace = TextPaintTrace::new();
    let owner = caller(624, 2);
    arm_unit(&mut trace, owner, 0x301, 0x41, 100);
    arm_unit(&mut trace, owner, 0x301, 0x42, 101);
    let first = trace.capture(owner, 50, 102).unwrap();
    let later = trace.capture(owner, 51, 103).unwrap();
    let interleaved = trace.capture(owner, 50, 104).unwrap();
    assert_eq!((first.ordinal, later.ordinal, interleaved.ordinal), (1, 2, 3));
    let bytes = utf16_bytes(&[0x41, 0x42]);
    assert_eq!(trace.compare_candidate_text(owner, first, &bytes, 0, 104),
        TextTraceFidelity::Same);
    assert_eq!(trace.compare_candidate_text(owner, later, &bytes, 0, 104),
        TextTraceFidelity::Same);
    assert_eq!(trace.compare_candidate_text(owner, interleaved, &bytes, 0, 104),
        TextTraceFidelity::Same);
    let wrong_dispatch = TextTraceCandidate { dispatch: 50, ..later };
    assert_eq!(trace.compare_candidate_text(owner, wrong_dispatch, &bytes, 0, 104),
        TextTraceFidelity::Unavailable);
    trace.settle(owner, 50, 105, GdiBatchFlushReceipt::default()).unwrap();
    assert_eq!(trace.compare_candidate_text(owner, first, &bytes, 0, 106),
        TextTraceFidelity::Unavailable);
    assert_eq!(trace.compare_candidate_text(owner, later, &bytes, 0, 106),
        TextTraceFidelity::Same);
}

#[test]
fn reused_dispatch_cannot_claim_a_second_pending_epoch() {
    let mut trace = TextPaintTrace::new();
    let owner = caller(624, 2);
    arm_unit(&mut trace, owner, 0x301, 0x41, 100);
    let first = trace.capture(owner, 50, 101).unwrap();
    arm_unit(&mut trace, owner, 0x301, 0x42, 102);
    assert!(trace.capture(owner, 50, 103).is_none());
    let settled = trace.settle(owner, 50, 104, GdiBatchFlushReceipt::default()).unwrap();
    assert_eq!(settled.epoch, first.epoch);
}

#[test]
fn interleaving_identity_eviction_and_overlimit_never_claim_a_match() {
    let owner = caller(624, 2);
    let other = caller(625, 2);
    let mut trace = TextPaintTrace::new();
    arm_unit(&mut trace, owner, 0x301, 0x41, 100);
    arm_unit(&mut trace, other, 0x301, 0x42, 101);
    arm_unit(&mut trace, owner, 0x301, 0x43, 102);
    let candidate = trace.capture(owner, 50, 103).unwrap();
    assert_eq!(trace.compare_candidate_text(owner, candidate,
        &utf16_bytes(&[0x41, 0x42, 0x43]), 0, 104), TextTraceFidelity::Unavailable);
    arm_unit(&mut trace, owner, 0x302, 0x44, 105);
    let candidate = trace.capture(owner, 51, 106).unwrap();
    assert_eq!(trace.compare_candidate_text(owner, candidate,
        &utf16_bytes(&[0x41, 0x42, 0x43, 0x44]), 0, 107), TextTraceFidelity::Unavailable);

    let mut trace = TextPaintTrace::new();
    for index in 0..9 {
        arm_unit(&mut trace, owner, 0x301, 0x41 + index, 200 + index as u32);
    }
    let candidate = trace.capture(owner, 52, 210).unwrap();
    assert_eq!(trace.compare_candidate_text(owner, candidate,
        &utf16_bytes(&[0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48]), 0, 211),
        TextTraceFidelity::Unavailable);
    assert_eq!(trace.compare_candidate_text(owner, candidate,
        &utf16_bytes(&[0x49]), 0, 211), TextTraceFidelity::Unavailable);
    let stale = 200 + nt_user_callback::TEXT_TRACE_MAX_AGE_100NS + 1;
    assert_eq!(trace.compare_candidate_text(owner, candidate,
        &utf16_bytes(&[0x49]), 0, stale), TextTraceFidelity::Unavailable);
}

#[test]
fn unproven_peek_retrieval_breaks_private_char_continuity() {
    let owner = caller(624, 2);
    let mut trace = TextPaintTrace::new();
    arm_unit(&mut trace, owner, 0x301, 0x41, 100);
    // A published Peek may have used PM_NOREMOVE. Its identity still arms the
    // ordinary trace, but no code unit may join a consumed-character sequence.
    trace.arm(owner, PublishedCharMessage { hwnd: 0x301, time: 100 }, 101).unwrap();
    arm_unit(&mut trace, owner, 0x301, 0x42, 102);
    let candidate = trace.capture(owner, 53, 103).unwrap();
    assert_eq!(trace.compare_candidate_text(owner, candidate,
        &utf16_bytes(&[0x41, 0x42]), 0, 104), TextTraceFidelity::Unavailable);
}

#[test]
fn a_dropped_diagnostic_arm_breaks_private_char_continuity() {
    let owner = caller(624, 2);
    let mut trace = TextPaintTrace::new();
    arm_unit(&mut trace, owner, 0x301, 0x41, 100);
    trace.break_content_continuity();
    arm_unit(&mut trace, owner, 0x301, 0x42, 102);
    let candidate = trace.capture(owner, 54, 103).unwrap();
    assert_eq!(trace.compare_candidate_text(owner, candidate,
        &utf16_bytes(&[0x41, 0x42]), 0, 104), TextTraceFidelity::Unavailable);
}

#[test]
fn only_the_exact_caller_and_generation_can_capture_a_published_char_epoch() {
    let mut trace = TextPaintTrace::new();
    let owner = caller(624, 2);
    let arm = trace.arm(owner, PublishedCharMessage { hwnd: 0x300fc, time: 127 }, 100)
        .expect("published edit char arms an epoch");
    assert_eq!((arm.hwnd, arm.message_time), (0x300fc, 127));
    assert!(trace.capture(caller(625, 2), 10, 101).is_none());
    assert!(trace.capture(caller(624, 3), 10, 101).is_none());
    assert!(trace.capture(TextTraceCaller { process_generation: 5, ..owner }, 10, 101).is_none());
    let candidate = trace.capture(owner, 10, 101).expect("same caller candidate");
    assert_eq!((candidate.epoch, candidate.hwnd, candidate.dispatch),
               (arm.epoch, 0x300fc, 10));
    assert!(trace.settle(caller(624, 3), 10, 102, GdiBatchFlushReceipt::default()).is_none());
    let settled = trace.settle(owner, 10, 102, GdiBatchFlushReceipt { records: 2, failed_flushes: 0 })
        .expect("same dispatch settles");
    assert_eq!((settled.epoch, settled.candidates, settled.receipt.records),
               (arm.epoch, 1, 2));
    assert!(trace.settle(owner, 10, 103, GdiBatchFlushReceipt::default()).is_none());
}

#[test]
fn no_prepublication_or_expired_epoch_and_failed_flush_is_not_paint_proof() {
    let mut trace = TextPaintTrace::new();
    let owner = caller(624, 2);
    assert!(trace.capture(owner, 12, 100).is_none());
    trace.arm(owner, PublishedCharMessage { hwnd: 0x300fc, time: 128 }, 100);
    assert!(trace.capture(owner, 13, 100 + nt_user_callback::TEXT_TRACE_MAX_AGE_100NS + 1)
        .is_none());
    let arm = trace.arm(owner, PublishedCharMessage { hwnd: 0x300fc, time: 129 }, 200)
        .unwrap();
    trace.capture(owner, 14, 201).unwrap();
    let settled = trace.settle(owner, 14, 202, GdiBatchFlushReceipt { records: 0, failed_flushes: 1 })
        .unwrap();
    assert_eq!(settled.epoch, arm.epoch);
    assert_eq!(settled.receipt.records, 0);
    assert_eq!(settled.receipt.failed_flushes, 1);
}

#[test]
fn candidate_budget_is_bounded_and_drops_are_counted() {
    let mut trace = TextPaintTrace::new();
    let owner = caller(624, 2);
    trace.arm(owner, PublishedCharMessage { hwnd: 0x300fc, time: 130 }, 100);
    for dispatch in 1..=TEXT_TRACE_MAX_CANDIDATES {
        assert!(trace.capture(owner, dispatch as u64, 101).is_some());
    }
    assert!(trace.capture(owner, 999, 101).is_none());
    assert_eq!(trace.dropped_candidates(), 1);
}

#[test]
fn uncertain_pending_dispatches_expire_without_becoming_settled() {
    let mut trace = TextPaintTrace::new();
    let owner = caller(624, 2);
    trace.arm(owner, PublishedCharMessage { hwnd: 0x300fc, time: 130 }, 100);
    for dispatch in 1..=TEXT_TRACE_MAX_CANDIDATES {
        trace.capture(owner, dispatch as u64, 101).unwrap();
    }
    let later = 102 + nt_user_callback::TEXT_TRACE_MAX_AGE_100NS;
    trace.arm(owner, PublishedCharMessage { hwnd: 0x300fc, time: 131 }, later).unwrap();
    assert!(trace.capture(owner, 999, later + 1).is_some());
    assert!(trace.settle(owner, 1, later + 2, GdiBatchFlushReceipt::default()).is_none());
}

#[test]
fn later_published_char_reclaims_oldest_epoch_without_settling_its_dispatch() {
    let mut trace = TextPaintTrace::new();
    let owner = caller(624, 2);
    trace.arm(owner, PublishedCharMessage { hwnd: 0x300fc, time: 1 }, 100).unwrap();
    trace.capture(owner, 1, 101).unwrap();
    let mut latest = None;
    for time in 2..=9 {
        latest = trace.arm(owner, PublishedCharMessage { hwnd: 0x300fc, time }, 100 + time as u64);
    }
    let latest = latest.expect("the newest published char remains observable at capacity");
    assert_eq!(trace.capture(owner, 99, 110).unwrap().epoch, latest.epoch);
    assert!(trace.settle(owner, 1, 111, GdiBatchFlushReceipt::default()).is_some());
}
