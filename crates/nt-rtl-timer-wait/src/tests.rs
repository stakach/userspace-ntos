use super::{registered_wait::*, timer::*, *};
use alloc::vec::Vec;
use nt_rtl_work_item::WorkItemFlags;

const DEFAULT: WorkItemFlags = WorkItemFlags::EXECUTE_DEFAULT;

fn with_room<M, T, R>(
    model: &mut M,
    table: fn(&mut M) -> &mut SlotTable<T>,
    mut make: impl FnMut(&mut M) -> Result<R, Full>,
) -> R {
    loop {
        match make(model) {
            Ok(made) => return made,
            Err(full) => drop(table(model).add_room(full.allocate().unwrap())),
        }
    }
}

fn queue(queues: &mut TimerQueues) -> u64 {
    with_room(queues, TimerQueues::queue_table, TimerQueues::create_queue)
}

fn timer(
    queues: &mut TimerQueues,
    queue: u64,
    now_ms: u64,
    (due_ms, period_ms): (u32, u32),
    flags: WorkItemFlags,
) -> (u64, WakeScheduler) {
    let spec = TimerSpec {
        callback: 0x1000,
        context: 0x2000,
        due_ms,
        period_ms,
        flags,
    };
    with_room(queues, TimerQueues::timer_table, |queues| {
        queues
            .create_timer(queue, now_ms, spec)
            .map_err(|refusal| match refusal {
                Refusal::Full(full) => full,
                Refusal::Status(status) => panic!("{status:#x}"),
            })
    })
}

fn expire(queues: &mut TimerQueues, now_ms: u64) -> timer::Dispatch {
    match queues.next(now_ms) {
        Next::Dispatch(dispatch) => dispatch,
        sleep => panic!("expected a callback, got {sleep:?}"),
    }
}

#[test]
fn a_process_has_as_many_queues_and_timers_as_it_makes() {
    let mut queues = TimerQueues::new();
    let all: Vec<u64> = (0..40).map(|_| queue(&mut queues)).collect();
    for (index, queue) in all.iter().cycle().take(2000).enumerate() {
        timer(&mut queues, *queue, 0, (index as u32, 0), DEFAULT);
    }
    for now in 0..2000 {
        let dispatch = expire(&mut queues, now);
        assert_eq!(queues.callback_finished(dispatch.ticket), [None; 2]);
        assert_eq!(queues.next(now), Next::Sleep((now < 1999).then_some(1)));
    }
    for queue in all {
        let plan = queues
            .delete_queue(queue, CompletionMode::Event(0x44))
            .unwrap();
        assert_eq!(
            (plan.status, plan.signal_event),
            (STATUS_PENDING, Some(0x44))
        );
        assert_eq!(
            queues.delete_queue(queue, CompletionMode::Async),
            Err(STATUS_INVALID_HANDLE)
        );
    }
    assert!(queues.timer_table().iter().next().is_none());
    assert!(queues.queue_table().iter().next().is_none());
}

#[test]
fn timers_are_stable_at_equal_deadlines_and_wake_for_a_new_first_one() {
    let mut queues = TimerQueues::new();
    let one = queue(&mut queues);
    let other = queue(&mut queues);
    let (first, wake) = timer(&mut queues, one, 100, (20, 0), DEFAULT);
    assert_eq!(wake, WakeScheduler(true));
    let (second, wake) = timer(&mut queues, other, 100, (20, 0), DEFAULT);
    assert_eq!(wake, WakeScheduler(false));
    let (third, wake) = timer(&mut queues, other, 100, (30, 0), DEFAULT);
    assert_eq!(wake, WakeScheduler(false));
    assert_eq!(
        queues.update_timer(third, 100, 10, 0),
        Ok(WakeScheduler(true))
    );
    assert_eq!(
        queues.update_timer(third, 100, 40, 0),
        Ok(WakeScheduler(false))
    );
    assert_eq!(queues.next(119), Next::Sleep(Some(1)));
    for expected in [first, second] {
        let dispatch = expire(&mut queues, 120);
        assert!(queues.has_callback(expected));
        queues.callback_finished(dispatch.ticket);
        assert!(!queues.has_callback(expected));
    }
    assert_eq!(queues.next(120), Next::Sleep(Some(20)));
}

#[test]
fn a_periodic_timer_keeps_its_cadence_and_skips_missed_periods() {
    let mut queues = TimerQueues::new();
    let queue = queue(&mut queues);
    timer(&mut queues, queue, 100, (10, 20), DEFAULT);
    for (now, sleep) in [(110, 20), (130, 20), (145, 5), (150, 20), (200, 20)] {
        if now != 145 {
            let dispatch = expire(&mut queues, now);
            queues.callback_finished(dispatch.ticket);
        }
        assert_eq!(queues.next(now), Next::Sleep(Some(sleep)), "{now}");
    }
}

#[test]
fn a_slow_callback_does_not_hold_back_the_next_ones() {
    let mut queues = TimerQueues::new();
    let queue = queue(&mut queues);
    let (slow, _) = timer(&mut queues, queue, 0, (0, 1), DEFAULT);
    let running: Vec<_> = (0..50).map(|now| expire(&mut queues, now).ticket).collect();
    let plan = queues
        .delete_timer(slow, CompletionMode::Event(0x44))
        .unwrap();
    assert_eq!((plan.status, plan.signal_event), (STATUS_PENDING, None));
    assert_eq!(queues.next(100), Next::Sleep(None));
    let events: Vec<_> = running
        .into_iter()
        .map(|ticket| queues.callback_finished(ticket))
        .collect();
    assert!(events[..49].iter().all(|events| *events == [None; 2]));
    assert_eq!(events[49], [Some(0x44), None]);
}

#[test]
fn the_dispatch_has_only_the_flags_for_a_worker() {
    let mut queues = TimerQueues::new();
    let queue = queue(&mut queues);
    let inline = WorkItemFlags::EXECUTE_IN_TIMER_THREAD.with(WorkItemFlags::EXECUTE_LONG_FUNCTION);
    timer(&mut queues, queue, 0, (0, 0), inline);
    assert_eq!(expire(&mut queues, 0).kind, DispatchKind::Inline);
    let kept = WorkItemFlags::EXECUTE_IN_IO_THREAD.with(WorkItemFlags::TRANSFER_IMPERSONATION);
    timer(
        &mut queues,
        queue,
        0,
        (0, 0),
        kept.with(WorkItemFlags::EXECUTE_ONLY_ONCE),
    );
    assert_eq!(expire(&mut queues, 0).kind, DispatchKind::QueueWork(kept));
}

#[test]
fn a_timer_without_a_period_fires_once_and_then_ignores_updates() {
    let mut queues = TimerQueues::new();
    let queue = queue(&mut queues);
    let (once, _) = timer(&mut queues, queue, 0, (0, 0), DEFAULT);
    let dispatch = expire(&mut queues, 0);
    assert_eq!((dispatch.callback, dispatch.context), (0x1000, 0x2000));
    assert_eq!(
        queues.update_timer(once, 10, 20, 30),
        Ok(WakeScheduler(false))
    );
    queues.callback_finished(dispatch.ticket);
    assert_eq!(queues.next(1000), Next::Sleep(None));
    for (mode, status) in [
        (CompletionMode::Async, STATUS_PENDING),
        (CompletionMode::Event(1), STATUS_SUCCESS),
        (CompletionMode::Synchronous(1), STATUS_SUCCESS),
    ] {
        let (idle, _) = timer(&mut queues, queue, 0, (5, 0), DEFAULT);
        let plan = queues.delete_timer(idle, mode).unwrap();
        assert_eq!((plan.status, plan.wait_event), (status, None));
        assert_eq!(queues.delete_timer(idle, mode), Err(STATUS_INVALID_HANDLE));
        assert_eq!(
            queues.update_timer(idle, 0, 1, 0),
            Err(STATUS_INVALID_HANDLE)
        );
    }
}

#[test]
fn a_queue_ends_with_its_last_callback() {
    let mut queues = TimerQueues::new();
    let queue = queue(&mut queues);
    timer(&mut queues, queue, 0, (100, 0), DEFAULT);
    let (fired, _) = timer(&mut queues, queue, 0, (0, 0), DEFAULT);
    let (waiting, _) = timer(&mut queues, queue, 0, (0, 0), DEFAULT);
    let first = expire(&mut queues, 0);
    let second = expire(&mut queues, 0);
    assert!(queues.has_callback(queue));
    queues
        .delete_timer(waiting, CompletionMode::Event(0x44))
        .unwrap();
    let plan = queues
        .delete_queue(queue, CompletionMode::Synchronous(0x55))
        .unwrap();
    assert_eq!((plan.status, plan.wait_event), (STATUS_SUCCESS, Some(0x55)));
    assert_eq!(
        queues.delete_timer(fired, CompletionMode::Async),
        Err(STATUS_INVALID_HANDLE)
    );
    let spec = TimerSpec {
        callback: 1,
        context: 0,
        due_ms: 0,
        period_ms: 0,
        flags: DEFAULT,
    };
    assert_eq!(
        queues.create_timer(queue, 0, spec).err(),
        Some(Refusal::Status(STATUS_INVALID_HANDLE))
    );
    assert_eq!(queues.next(200), Next::Sleep(None));
    assert_eq!(queues.callback_finished(first.ticket), [None; 2]);
    assert_eq!(
        queues.callback_finished(second.ticket),
        [Some(0x44), Some(0x55)]
    );
    assert!(!queues.has_callback(queue));
}

#[test]
fn a_deleted_default_queue_is_made_again() {
    let mut queues = TimerQueues::new();
    let make = |queues: &mut TimerQueues| {
        with_room(queues, TimerQueues::queue_table, TimerQueues::default_queue)
    };
    let first = make(&mut queues);
    assert_eq!(make(&mut queues), first);
    queues.delete_queue(first, CompletionMode::Async).unwrap();
    assert_ne!(make(&mut queues), first);
    let spec = TimerSpec {
        callback: 0,
        context: 0,
        due_ms: 0,
        period_ms: 0,
        flags: DEFAULT,
    };
    let queue = make(&mut queues);
    assert_eq!(
        queues.create_timer(queue, 0, spec).err(),
        Some(Refusal::Status(STATUS_INVALID_PARAMETER))
    );
}

fn spec(object: u64, timeout_ms: u32, flags: WorkItemFlags) -> WaitSpec {
    WaitSpec {
        object,
        callback: 0x30,
        context: 0x40,
        timeout_ms,
        flags,
        token: 0x50,
    }
}

fn wait(waits: &mut RegisteredWaits, spec: WaitSpec) -> u64 {
    let (token, group) = with_room(waits, RegisteredWaits::table, |waits| waits.reserve(spec));
    assert_eq!(waits.group_of(token), group);
    waits.publish(token, 0, false);
    token
}

fn dispatch(waits: &mut RegisteredWaits, group: usize) -> registered_wait::Dispatch {
    match waits.next_work(group) {
        Some(Work::Dispatch(dispatch)) => dispatch,
        work => panic!("expected a callback, got {work:?}"),
    }
}

fn cleanup(signal_event: Option<u64>) -> Cleanup {
    Cleanup {
        close_token: 0x50,
        signal_event,
    }
}

#[test]
fn every_thread_waits_for_its_own_group() {
    let mut waits = RegisteredWaits::new();
    let tokens: Vec<u64> = (0..200)
        .map(|n| wait(&mut waits, spec(0x1000 + n, u32::MAX, DEFAULT)))
        .collect();
    let mut seen = Vec::new();
    for group in 0..4 {
        let set = waits.wait_set(group, 0x99, 0);
        assert_eq!(set.handles()[0], 0x99);
        assert!(set.handles().len() <= 64);
        assert_eq!((set.timeout_ms, set.alertable), (None, false));
        assert_eq!(set.result(0), WaitResult::Wake);
        for (index, (token, object)) in set.waits().enumerate() {
            assert_eq!(waits.group_of(token), group);
            assert_eq!(set.result(index as u32 + 1), WaitResult::Object(token));
            assert_eq!(set.handles()[index + 1], object);
            seen.push((token, object));
        }
        let end = set.handles().len() as u32;
        assert_eq!(set.result(end), WaitResult::Failed(end));
        assert_eq!(set.result(STATUS_TIMEOUT), WaitResult::Timeout);
        assert_eq!(set.result(STATUS_USER_APC), WaitResult::UserApc);
    }
    assert!(seen
        .iter()
        .copied()
        .eq(tokens.iter().copied().zip(0x1000..)));
    assert!(waits.observe(tokens[150], Outcome::Object));
    for group in [0, 1, 3] {
        assert_eq!(waits.next_work(group), None);
    }
    assert_eq!(dispatch(&mut waits, 2).wait, tokens[150]);
}

#[test]
fn a_wait_starts_again_after_its_callback() {
    let mut waits = RegisteredWaits::new();
    let token = wait(
        &mut waits,
        spec(0x10, 50, WorkItemFlags::EXECUTE_IN_IO_THREAD),
    );
    let set = waits.wait_set(0, 1, 20);
    assert_eq!((set.timeout_ms, set.alertable), (Some(30), true));
    assert!(waits.observe(token, Outcome::Object));
    assert!(!waits.observe(token, Outcome::Object));
    let first = dispatch(&mut waits, 0);
    assert_eq!(
        (first.callback, first.context, first.timed_out),
        (0x30, 0x40, false)
    );
    assert_eq!(
        (first.token, first.flags),
        (0x50, WorkItemFlags::EXECUTE_IN_IO_THREAD)
    );
    assert_eq!(waits.wait_set(0, 1, 20).handles(), [1]);
    assert_eq!(waits.callback_finished(token, 100), None);
    assert_eq!(waits.wait_set(0, 1, 120).timeout_ms, Some(30));
    waits.expire(0, 149);
    assert_eq!(waits.next_work(0), None);
    waits.expire(0, 150);
    assert!(dispatch(&mut waits, 0).timed_out);
}

#[test]
fn all_expired_waits_time_out_together() {
    let mut waits = RegisteredWaits::new();
    for timeout in [10, 10, 30] {
        wait(&mut waits, spec(0x10, timeout, DEFAULT));
    }
    waits.expire(0, 20);
    assert!(dispatch(&mut waits, 0).timed_out && dispatch(&mut waits, 0).timed_out);
    assert_eq!(waits.next_work(0), None);
}

#[test]
fn an_object_that_is_signalled_at_first_starts_with_a_callback() {
    let mut waits = RegisteredWaits::new();
    let (token, _) = with_room(&mut waits, RegisteredWaits::table, |waits| {
        waits.reserve(spec(0x10, 0, WorkItemFlags::EXECUTE_ONLY_ONCE))
    });
    assert_eq!(waits.is_ended(token), None);
    assert_eq!(
        waits.deregister(token, CompletionMode::Async),
        Err(STATUS_INVALID_HANDLE)
    );
    assert_eq!(waits.wait_set(0, 1, 0).handles(), [1]);
    waits.publish(token, 0, true);
    assert!(!dispatch(&mut waits, 0).timed_out);
    assert_eq!(waits.is_ended(token), Some(false));
    assert_eq!(waits.callback_finished(token, 0), None);
    assert_eq!(waits.is_ended(token), Some(true));
    assert_eq!(waits.wait_set(0, 1, 0).handles(), [1]);
    assert_eq!(
        waits.deregister(token, CompletionMode::Event(0x77)),
        Ok(Deregistration {
            status: STATUS_SUCCESS,
            cleanup: Some(cleanup(Some(0x77)))
        })
    );
    assert!(waits.is_gone(token));

    let (token, _) = waits.reserve(spec(0x10, 0, DEFAULT)).unwrap();
    waits.withdraw(token);
    assert!(waits.is_gone(token));
}

#[test]
fn a_deregistered_wait_ends_without_a_callback() {
    let mut waits = RegisteredWaits::new();
    let token = wait(&mut waits, spec(0x10, 0, DEFAULT));
    assert_eq!(
        waits.deregister(token, CompletionMode::Event(0x77)),
        Ok(Deregistration {
            status: STATUS_SUCCESS,
            cleanup: None
        })
    );
    assert_eq!(
        waits.deregister(token, CompletionMode::Async),
        Err(STATUS_INVALID_HANDLE)
    );
    assert!(waits.observe(token, Outcome::Object));
    waits.expire(0, 10);
    assert_eq!(waits.next_work(0), Some(Work::Cleanup(cleanup(Some(0x77)))));
    assert!(waits.is_gone(token));
}

#[test]
fn a_wait_that_is_deregistered_in_its_callback_ends_after_it() {
    for (mode, status) in [
        (CompletionMode::Async, STATUS_PENDING),
        (CompletionMode::Event(0x70), STATUS_PENDING),
        (CompletionMode::Synchronous(0x71), STATUS_SUCCESS),
    ] {
        let mut waits = RegisteredWaits::new();
        let token = wait(&mut waits, spec(0x10, 0, DEFAULT));
        waits.observe(token, Outcome::Object);
        dispatch(&mut waits, 0);
        assert_eq!(
            waits.deregister(token, mode),
            Ok(Deregistration {
                status,
                cleanup: None
            })
        );
        assert_eq!(waits.next_work(0), None);
        assert_eq!(
            waits.callback_finished(token, 0),
            Some(cleanup(mode.event()))
        );
        assert!(waits.is_gone(token));
    }
}

#[test]
fn a_callback_that_cannot_be_queued_is_tried_three_times() {
    let mut waits = RegisteredWaits::new();
    let token = wait(&mut waits, spec(0x10, 0, DEFAULT));
    waits.observe(token, Outcome::Timeout);
    for again in [true, true, false] {
        assert!(dispatch(&mut waits, 0).timed_out);
        assert_eq!(waits.dispatch_failed(token), (again, None));
    }
    assert_eq!(waits.next_work(0), None);
    assert_eq!(waits.is_ended(token), Some(true));
}

#[test]
fn a_wait_for_an_object_that_fails_ends() {
    let mut waits = RegisteredWaits::new();
    let token = wait(&mut waits, spec(0x10, 0, DEFAULT));
    assert!(waits.observe(token, Outcome::Failed));
    assert_eq!(
        (waits.next_work(0), waits.is_ended(token)),
        (None, Some(true))
    );
}
