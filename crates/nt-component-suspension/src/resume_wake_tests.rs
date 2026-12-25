use super::*;

#[test]
fn demand_distinguishes_physical_exclusion_from_stopped_publication() {
    for busy in [false, true] {
        for stopped in [false, true] {
            for ready in [false, true] {
                let inspected = core::cell::Cell::new(false);
                let demand = ResumeDemand::observe(busy, stopped, || {
                    inspected.set(true);
                    ready
                });
                let expected = if busy && !stopped {
                    ResumeDemand::ExecutionBlocked
                } else if stopped || ready {
                    ResumeDemand::Pending
                } else {
                    ResumeDemand::Empty
                };
                assert_eq!(demand, expected);
                assert_eq!(inspected.get(), !busy && !stopped);
                assert_eq!(demand.can_schedule(), !busy || stopped);
                assert_eq!(demand.retains_work(), busy || stopped || ready);
            }
        }
    }
}

#[test]
fn excluded_observations_preserve_backoff_and_running_pass_ownership() {
    let mut wake = ResumeWake::new(10, 40).unwrap();
    wake.reconcile_demand(ResumeDemand::Pending, 100);
    let mut pass = wake.begin_pass(100).unwrap().unwrap();
    wake.reconcile_demand(ResumeDemand::Empty, 105);
    assert!(wake.is_running());
    wake.finish_pass(
        &mut pass,
        110,
        ResumeDemand::ExecutionBlocked.retains_work(),
        false,
    )
    .unwrap();
    assert_eq!(wake.next_deadline(), Some(120));
    wake.reconcile_demand(ResumeDemand::ExecutionBlocked, 200);
    assert_eq!(wake.next_deadline(), Some(120));
    wake.reconcile_demand(ResumeDemand::Pending, 200);
    let mut pass = wake.begin_pass(200).unwrap().unwrap();
    wake.finish_pass(&mut pass, 200, true, false).unwrap();
    assert_eq!(wake.next_deadline(), Some(220));
    wake.reconcile_demand(ResumeDemand::Empty, 210);
    assert_eq!(wake.next_deadline(), None);
}

#[test]
fn intervals_require_a_positive_bounded_yield() {
    for (minimum, maximum) in [(0, 0), (0, 10), (20, 10)] {
        assert!(matches!(
            ResumeWake::new(minimum, maximum),
            Err(ResumeWakeError::InvalidIntervals)
        ));
    }
    assert!(ResumeWake::new(1, 1).is_ok());
    assert!(ResumeWake::new(u64::MAX, u64::MAX).is_ok());
}

#[test]
fn repeated_scans_and_failed_timer_programming_do_not_acknowledge_or_postpone_work() {
    let mut wake = ResumeWake::new(10, 40).unwrap();
    assert_eq!(wake.next_deadline(), None);
    wake.reconcile(true, 0);
    for now in [0, 10, 1_000] {
        wake.reconcile(true, now);
        // Deadline observation is also the only state access a failed timer programmer needs.
        assert_eq!(wake.next_deadline(), Some(0));
    }
    let mut pass = wake.begin_pass(1_000).unwrap().unwrap();
    assert_eq!(wake.next_deadline(), None);
    wake.finish_pass(&mut pass, 1_010, false, true).unwrap();
    assert_eq!(wake.next_deadline(), None);
}

#[test]
fn readiness_during_backoff_cannot_restart_the_deadline() {
    let mut wake = ResumeWake::new(10, 40).unwrap();
    wake.reconcile(true, 100);
    let mut now = 100;
    for delay in [10, 20, 40, 40, 40] {
        let mut pass = wake.begin_pass(now).unwrap().unwrap();
        wake.finish_pass(&mut pass, now, true, false).unwrap();
        assert_eq!(wake.next_deadline(), Some(now + delay));
        wake.reconcile(true, now + 1);
        assert_eq!(wake.next_deadline(), Some(now + delay));
        assert!(wake.begin_pass(now + delay - 1).unwrap().is_none());
        now += delay;
    }
    // Progress ends the backoff: the next step is due at once, the next refusal waits least.
    let mut pass = wake.begin_pass(now).unwrap().unwrap();
    wake.finish_pass(&mut pass, now, true, true).unwrap();
    assert_eq!(wake.next_deadline(), Some(now));
    let mut pass = wake.begin_pass(now + 10).unwrap().unwrap();
    wake.finish_pass(&mut pass, now + 10, true, false).unwrap();
    assert_eq!(wake.next_deadline(), Some(now + 20));
}

#[test]
fn running_pass_excludes_reentry_and_requires_fresh_post_effect_scan() {
    let mut wake = ResumeWake::new(10, 40).unwrap();
    wake.reconcile(true, 100);
    let mut pass = wake.begin_pass(100).unwrap().unwrap();
    for has_work in [false, true, false] {
        wake.reconcile(has_work, 200);
        assert!(wake.is_running());
        assert!(wake.begin_pass(200).unwrap().is_none());
        assert_eq!(wake.next_deadline(), None);
    }
    wake.finish_pass(&mut pass, 200, true, true).unwrap();
    assert_eq!(wake.next_deadline(), Some(200));
    assert!(!wake.is_running());
}

/// Run one pass at the wake's own deadline and return the next deadline.
fn pass_at_deadline(wake: &mut ResumeWake, has_work: bool, progress: bool) -> Option<u64> {
    let now = wake.next_deadline().unwrap();
    let mut pass = wake.begin_pass(now).unwrap().unwrap();
    wake.finish_pass(&mut pass, now, has_work, progress)
        .unwrap();
    wake.next_deadline()
}

#[test]
fn the_steps_of_one_operation_do_not_wait_between_each_other() {
    let mut wake = ResumeWake::new(10, 40).unwrap();
    wake.reconcile(true, 100);
    for _ in 0..PRODUCTIVE_BURST {
        assert_eq!(pass_at_deadline(&mut wake, true, true), Some(100));
    }
    assert_eq!(pass_at_deadline(&mut wake, false, true), None);
}

#[test]
fn endless_progress_still_yields_after_a_bounded_burst() {
    let mut wake = ResumeWake::new(10, 40).unwrap();
    wake.reconcile(true, 100);
    for round in 0..3 {
        let now = 100 + 10 * round;
        for _ in 0..PRODUCTIVE_BURST {
            assert_eq!(pass_at_deadline(&mut wake, true, true), Some(now));
        }
        assert_eq!(pass_at_deadline(&mut wake, true, true), Some(now + 10));
    }
}

#[test]
fn a_refused_pass_starts_a_new_burst() {
    let mut wake = ResumeWake::new(10, 40).unwrap();
    wake.reconcile(true, 100);
    for _ in 0..PRODUCTIVE_BURST {
        pass_at_deadline(&mut wake, true, true);
    }
    assert_eq!(pass_at_deadline(&mut wake, true, false), Some(110));
    for _ in 0..PRODUCTIVE_BURST {
        assert_eq!(pass_at_deadline(&mut wake, true, true), Some(110));
    }
}

/// Work that finishes and returns at once is still endless progress: it may not avoid the yield.
#[test]
fn work_that_finishes_and_returns_cannot_extend_the_burst() {
    let mut wake = ResumeWake::new(10, 40).unwrap();
    for _ in 0..PRODUCTIVE_BURST {
        wake.reconcile(true, 100);
        assert_eq!(pass_at_deadline(&mut wake, false, true), None);
    }
    wake.reconcile(true, 100);
    assert_eq!(pass_at_deadline(&mut wake, false, true), None);
    wake.reconcile(true, 101);
    assert_eq!(wake.next_deadline(), Some(110));
    // Once that interval has passed, new work is due at once again.
    assert_eq!(pass_at_deadline(&mut wake, false, true), None);
    wake.reconcile(true, 500);
    assert_eq!(wake.next_deadline(), Some(500));
}

#[test]
fn a_due_wake_that_no_pass_claims_backs_off() {
    let mut wake = ResumeWake::new(10, 40).unwrap();
    assert!(!wake.is_due(u64::MAX));
    wake.reconcile(true, 100);
    assert!(!wake.is_due(99));
    assert!(wake.is_due(100));
    let mut now = 100;
    for delay in [10, 20, 40, 40] {
        wake.back_off_unclaimed(now);
        assert!(!wake.is_due(now));
        now += delay;
        assert_eq!(wake.next_deadline(), Some(now));
    }
    // A wake that is not due yet, or that a pass owns, is left alone.
    wake.back_off_unclaimed(now - 1);
    assert_eq!(wake.next_deadline(), Some(now));
    let before = wake.passes();
    let mut pass = wake.begin_pass(now).unwrap().unwrap();
    assert_eq!(wake.passes(), before + 1);
    assert!(!wake.is_due(u64::MAX));
    wake.back_off_unclaimed(now);
    wake.finish_pass(&mut pass, now, true, true).unwrap();
    assert!(wake.is_due(now));
}

#[test]
fn foreign_and_consumed_tickets_cannot_finish_a_current_pass() {
    let mut first = ResumeWake::new(10, 40).unwrap();
    let mut second = ResumeWake::new(10, 40).unwrap();
    first.reconcile(true, 0);
    second.reconcile(true, 0);
    let mut a = first.begin_pass(0).unwrap().unwrap();
    let mut b = second.begin_pass(0).unwrap().unwrap();
    assert_eq!(
        second.finish_pass(&mut a, 1, false, true),
        Err(ResumeWakeError::WrongPass)
    );
    assert!(second.is_running());
    first.finish_pass(&mut a, 1, false, true).unwrap();
    first.reconcile(true, 2);
    let mut next = first.begin_pass(2).unwrap().unwrap();
    assert_eq!(
        first.finish_pass(&mut a, 2, false, true),
        Err(ResumeWakeError::WrongPass)
    );
    assert!(first.is_running());
    first.finish_pass(&mut next, 2, false, true).unwrap();
    second.finish_pass(&mut b, 2, false, true).unwrap();
}

#[test]
fn dropping_a_ticket_retains_uncertain_execution() {
    let mut wake = ResumeWake::new(10, 40).unwrap();
    wake.reconcile(true, 0);
    drop(wake.begin_pass(0).unwrap().unwrap());
    wake.reconcile(false, 10);
    wake.reconcile(true, 20);
    assert!(wake.is_running());
    assert!(wake.begin_pass(100).unwrap().is_none());
}

#[test]
fn disappearing_work_cancels_pending_wake_and_resets_backoff() {
    let mut wake = ResumeWake::new(10, 40).unwrap();
    wake.reconcile(true, 100);
    let mut pass = wake.begin_pass(100).unwrap().unwrap();
    wake.finish_pass(&mut pass, 100, true, false).unwrap();
    wake.reconcile(false, 105);
    assert_eq!(wake.next_deadline(), None);
    wake.reconcile(true, 106);
    assert_eq!(wake.next_deadline(), Some(106));
    let mut pass = wake.begin_pass(106).unwrap().unwrap();
    wake.finish_pass(&mut pass, 106, true, false).unwrap();
    assert_eq!(wake.next_deadline(), Some(116));
}

#[test]
fn exhausted_identity_and_overflow_preserve_pending_or_running_ownership() {
    let mut wake = ResumeWake::new(10, 40).unwrap();
    wake.reconcile(true, 100);
    for invalid in [0, u64::MAX] {
        let counter = AtomicU64::new(invalid);
        assert!(matches!(
            wake.begin_pass_with_counter(100, &counter),
            Err(ResumeWakeError::IdentityExhausted)
        ));
        assert_eq!(wake.next_deadline(), Some(100));
        assert_eq!(counter.load(Ordering::Relaxed), invalid);
    }
    let mut pass = wake.begin_pass(100).unwrap().unwrap();
    assert_eq!(
        wake.finish_pass(&mut pass, u64::MAX - 5, true, false),
        Err(ResumeWakeError::DeadlineOverflow)
    );
    assert!(wake.is_running());
    assert_eq!(wake.next_deadline(), None);
    wake.finish_pass(&mut pass, u64::MAX, false, true).unwrap();
    assert!(!wake.is_running());
}

#[test]
fn completion_overflow_retains_backoff_and_excludes_reentry() {
    for made_progress in [false, true] {
        let mut wake = ResumeWake::new(10, 40).unwrap();
        wake.reconcile(true, 100);
        let mut first = wake.begin_pass(100).unwrap().unwrap();
        wake.finish_pass(&mut first, 100, true, false).unwrap();
        let mut pass = wake.begin_pass(110).unwrap().unwrap();
        let identity = pass.identity;
        let retry_delay = wake.retry_delay;
        if made_progress {
            wake.burst = PRODUCTIVE_BURST; // Only a full burst has a delay that can overflow.
        }
        let burst = wake.burst;
        assert_eq!(
            wake.finish_pass(&mut pass, u64::MAX - 5, true, made_progress),
            Err(ResumeWakeError::DeadlineOverflow)
        );
        assert_eq!(pass.identity, identity);
        assert_eq!((wake.retry_delay, wake.burst), (retry_delay, burst));
        for has_work in [false, true] {
            wake.reconcile(has_work, u64::MAX);
            assert!(wake.is_running());
            assert_eq!(wake.next_deadline(), None);
            assert!(wake.begin_pass(u64::MAX).unwrap().is_none());
        }
        // Only the retained ticket can acknowledge a later observation that work has drained.
        wake.finish_pass(&mut pass, u64::MAX, false, false).unwrap();
        assert_eq!(pass.identity, 0);
        assert!(!wake.is_running());
    }
}
