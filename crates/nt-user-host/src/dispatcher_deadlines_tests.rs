use super::*;
use nt_delay_execution::{Deadline, WaitActivation, WaitOwner, Waiter};
use nt_provider_wait::{ProviderDomainIdentity, ProviderTimerKind};

fn now(monotonic_100ns: u64, system_time_100ns: u64) -> TimeSnapshot {
    TimeSnapshot {
        monotonic_100ns,
        system_time_100ns,
        clock_generation: 0,
    }
}

fn queue(deadline: Deadline) -> Queue {
    let mut queue = Queue::new();
    queue
        .insert(Waiter {
            deadline,
            sequence: 0,
            owner: WaitOwner::RootReply(core::num::NonZeroU64::new(17).unwrap()),
            thread_id: 23,
            badge: 29,
            activation: WaitActivation {
                process: nt_types::ProcessIdentity {
                    pid: 19,
                    generation: nt_types::ProcessGeneration::Hosted(1),
                },
                thread_generation: 1,
            },
            observation: None,
        })
        .unwrap();
    queue
}

fn executor_queue(deadline: Deadline) -> Queue<u64> {
    let mut queue = Queue::new();
    queue.insert(Waiter {
        deadline,
        sequence: 0,
        owner: WaitOwner::Executor(83),
        thread_id: 24,
        badge: 30,
        activation: WaitActivation {
            process: nt_types::ProcessIdentity {
                pid: 20,
                generation: nt_types::ProcessGeneration::Hosted(2),
            },
            thread_generation: 3,
        },
        observation: None,
    })
    .unwrap();
    queue
}

fn timers(interval: i64) -> ProviderTimerTable {
    let mut timers = ProviderTimerTable::new(ProviderDomainIdentity {
        domain: 7,
        generation: 3,
    })
    .unwrap();
    timers
        .publish(51, ProviderTimerKind::Synchronization)
        .unwrap();
    timers.set_local(51, interval, 0, now(10, 1_000)).unwrap();
    timers
}

#[test]
fn collection_preserves_due_records_across_dispatcher_handoff() {
    let mut queue = queue(Deadline::from_nt_timeout(Some(-50), now(10, 1_000)));
    let mut dispatcher = crate::dispatcher_state::DispatcherState::new(1, 1);
    dispatcher.provider_timers = Some(timers(-100));
    let expected = DispatcherDeadlines {
        delay: Some(60),
        provider_timer: Some(110),
    };
    for _ in 0..2 {
        assert_eq!(
            DispatcherDeadlines::collect(
                &queue,
                dispatcher.provider_timers.as_ref(),
                now(10, 1_000)
            ),
            expected
        );
    }
    let moved = dispatcher;
    let mut timers = moved.provider_timers.unwrap();
    assert_eq!(
        DispatcherDeadlines::collect(&queue, Some(&timers), now(110, 1_100)),
        expected
    );
    assert_eq!(queue.len(), 1);
    let due = queue.begin_due(now(110, 1_100)).unwrap();
    assert_eq!(due.waiter().owner, WaitOwner::RootReply(core::num::NonZeroU64::new(17).unwrap()));
    assert!(queue.begin_due(now(110, 1_100)).is_none());
    assert_eq!(queue.finish_due_exact(due, true), Some(due.waiter()));
    assert!(timers.expire_next_due(now(110, 1_100)).is_some());
    assert!(timers.expire_next_due(now(110, 1_100)).is_none());
}

#[test]
fn absolute_targets_share_the_supplied_clock_snapshot() {
    let queue = queue(Deadline::from_nt_timeout(Some(2_000), now(10, 1_000)));
    let timers = timers(3_000);
    assert_eq!(
        DispatcherDeadlines::collect(&queue, Some(&timers), now(10, 1_000)),
        DispatcherDeadlines {
            delay: Some(1_010),
            provider_timer: Some(2_010)
        }
    );
    assert_eq!(
        DispatcherDeadlines::collect(&queue, Some(&timers), now(20, 4_000)),
        DispatcherDeadlines {
            delay: Some(20),
            provider_timer: Some(20)
        }
    );
    assert_eq!(
        DispatcherDeadlines::collect(&queue, Some(&timers), now(30, 500)),
        DispatcherDeadlines {
            delay: Some(1_530),
            provider_timer: Some(2_530)
        }
    );
    assert_eq!(queue.len(), 1);
}

#[test]
fn a_timer_pass_keeps_its_snapshot_when_the_system_clock_changes_between_sources() {
    for (initial, changed, due) in [(1_000, 4_000, false), (4_000, 1_000, true)] {
        let mut clock = nt_time::AdjustableClock::new(10, initial);
        let sampled = clock.snapshot(10);
        let mut queue = queue(Deadline::from_nt_timeout(Some(2_000), sampled));
        let mut timers = timers(2_000);
        let collected = DispatcherDeadlines::collect(&queue, Some(&timers), sampled);
        let delay = queue.begin_due(sampled);

        // A nested service adjusts system time after one source has already been scanned.
        clock.set_system_time(20, changed).unwrap();
        let expiry = timers.expire_next_due(sampled);
        assert_eq!(delay.is_some(), due);
        if let Some(due) = delay {
            assert_eq!(queue.finish_due_exact(due, true), Some(due.waiter()));
        }
        assert_eq!(expiry.is_some(), due);
        assert_eq!(collected.delay.is_some_and(|target| target <= 10), due);
        assert_eq!(
            collected.provider_timer.is_some_and(|target| target <= 10),
            due
        );

        let fresh = clock.snapshot(20);
        assert_ne!(fresh.clock_generation, sampled.clock_generation);
        if !due {
            let due = queue.begin_due(fresh).unwrap();
            assert_eq!(queue.finish_due_exact(due, true), Some(due.waiter()));
            assert!(timers.expire_next_due(fresh).is_some());
        }
        assert!(queue.begin_due(fresh).is_none());
        assert!(timers.expire_next_due(fresh).is_none());
    }
}

#[test]
fn infinite_wait_and_absent_or_cancelled_timer_have_no_target() {
    let queue = queue(Deadline::Infinite);
    let expected = DispatcherDeadlines {
        delay: None,
        provider_timer: None,
    };
    assert_eq!(
        DispatcherDeadlines::collect(&queue, None, now(10, 1_000)),
        expected
    );
    let mut timers = timers(-100);
    timers.cancel_local(51).unwrap();
    assert_eq!(
        DispatcherDeadlines::collect(&queue, Some(&timers), now(10, 1_000)),
        expected
    );
    assert_eq!(queue.len(), 1);
}

#[test]
fn executor_delay_wins_only_when_earlier_than_root_delay() {
    let root = queue(Deadline::from_nt_timeout(Some(-200), now(10, 1_000)));
    let executor = executor_queue(Deadline::from_nt_timeout(Some(-50), now(10, 1_000)));
    let baseline = DispatcherDeadlines::collect(&root, None, now(10, 1_000));
    assert_eq!(baseline.delay, Some(210));
    assert_eq!(
        baseline
            .with_executor_delay(executor.next_deadline(now(10, 1_000)))
            .delay,
        Some(60)
    );
    assert_eq!(baseline.with_executor_delay(Some(250)).delay, Some(210));
    assert_eq!(baseline.with_executor_delay(None).delay, Some(210));
    assert_eq!(root.len(), 1, "deadline selection must not claim the root waiter");
    assert_eq!(executor.len(), 1, "deadline selection must not claim the CALLS waiter");
}

#[test]
fn executor_delay_is_visible_without_a_root_waiter() {
    let root: Queue<()> = Queue::new();
    let executor = executor_queue(Deadline::from_nt_timeout(Some(-50), now(10, 1_000)));
    let baseline = DispatcherDeadlines::collect(&root, None, now(10, 1_000));
    assert_eq!(baseline.delay, None);
    assert_eq!(
        baseline
            .with_executor_delay(executor.next_deadline(now(10, 1_000)))
            .delay,
        Some(60)
    );
    assert_eq!(root.len(), 0);
    assert_eq!(executor.len(), 1);
}
