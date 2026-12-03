use nt_user_callback::{
    GdiBatchFlushReceipt, PublishedCharMessage, TextPaintTrace, TextTraceCaller,
    TEXT_TRACE_MAX_CANDIDATES,
};

fn caller(tid: u64, thread_generation: u64) -> TextTraceCaller {
    TextTraceCaller { pi: 9, pid: 620, process_generation: 4,
        tid, thread_generation, badge: 12, tcb: 31 }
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
