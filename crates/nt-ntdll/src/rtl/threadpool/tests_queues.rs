//! Deterministic ports of Wine's `test_tp_timer`, `test_tp_window_length`, `test_tp_wait`,
//! `test_tp_multi_wait` and `test_tp_io`. The test owns both clocks and every signal: it moves
//! the time, decides what each bucket's `NtWaitForMultipleObjects` returned and which packets
//! the I/O port delivered, then steps the queue thread and the workers itself.

use alloc::vec;
use alloc::vec::Vec;

use super::tests::*;
use super::*;

const MS: u64 = 10_000;
const NEVER: u64 = i64::MAX as u64;
const IDLE: i64 = -(WORKER_TIMEOUT_MS as i64) * 10_000;
const TIMER: usize = 0x400;
const TIMER2: usize = 0x410;
const WAIT: usize = 0x500;
const SEMAPHORE: usize = 0x5e;
const IO: usize = 0x600;
const FILE: usize = 0xf11e;
const STATUS_WAIT_0: u32 = 0;

fn timer_pool(host: &mut Recorder) -> Threadpool {
    host.system = 0x01d9_0000_0000_0000;
    host.monotonic = 5_000 * MS;
    new_pool(host, 8)
}

fn create(tp: &mut Threadpool, host: &mut Recorder, object: usize, kind: Kind) {
    tp.create(object, kind, CALLBACK, 9, &pool_environment(POOL), host)
        .unwrap();
}

#[test]
fn timers_fire_once_for_relative_absolute_and_zero_due_times() {
    let mut host = Recorder::default();
    let mut tp = timer_pool(&mut host);
    create(&mut tp, &mut host, TIMER, Kind::Timer);
    create(&mut tp, &mut host, TIMER2, Kind::Timer);
    // One queue thread with its two NT timers serves every timer.
    assert_eq!(host.timer_queue_starts, 1);
    assert!(!tp.is_timer_set(TIMER).unwrap());

    // Relative: due on the monotonic clock, armed on the relative NT timer.
    tp.set_timer(TIMER, Some(-200 * MS as i64), 0, 0, &mut host)
        .unwrap();
    assert!(tp.is_timer_set(TIMER).unwrap());
    assert_eq!(host.armed.last(), Some(&(NEVER, -200 * MS as i64)));
    host.monotonic += 100 * MS;
    tp.run_timer_queue(&mut host);
    assert!(drain(&mut tp, &mut host, POOL).is_empty());
    host.monotonic += 100 * MS;
    tp.run_timer_queue(&mut host);
    assert_eq!(drain(&mut tp, &mut host, POOL), vec![TIMER]);
    tp.run_timer_queue(&mut host);
    assert!(drain(&mut tp, &mut host, POOL).is_empty());
    // A timer stays "set" after its one-shot expiry, as on Windows.
    assert!(tp.is_timer_set(TIMER).unwrap());

    // Absolute: due on the system clock, armed on the absolute NT timer.
    let due = host.system + 200 * MS;
    tp.set_timer(TIMER, Some(due as i64), 0, 0, &mut host)
        .unwrap();
    assert_eq!(host.armed.last().unwrap().0, due);
    host.system += 199 * MS;
    tp.run_timer_queue(&mut host);
    assert!(drain(&mut tp, &mut host, POOL).is_empty());
    host.system += MS;
    tp.run_timer_queue(&mut host);
    assert_eq!(drain(&mut tp, &mut host, POOL), vec![TIMER]);

    // Zero: submitted at once, without the queue.
    tp.set_timer(TIMER, Some(0), 0, 0, &mut host).unwrap();
    assert!(tp.is_timer_set(TIMER).unwrap());
    assert_eq!(drain(&mut tp, &mut host, POOL), vec![TIMER]);

    // Two timers due at once fire in due order.
    tp.set_timer(TIMER, Some(-30 * MS as i64), 0, 0, &mut host)
        .unwrap();
    tp.set_timer(TIMER2, Some(-20 * MS as i64), 0, 0, &mut host)
        .unwrap();
    assert_eq!(host.armed.last().unwrap().1, -20 * MS as i64);
    host.monotonic += 30 * MS;
    tp.run_timer_queue(&mut host);
    assert_eq!(drain(&mut tp, &mut host, POOL), vec![TIMER2, TIMER]);
}

#[test]
fn periodic_timers_rearm_from_their_due_time() {
    let mut host = Recorder::default();
    let mut tp = timer_pool(&mut host);
    create(&mut tp, &mut host, TIMER, Kind::Timer);
    tp.set_timer(TIMER, Some(-200 * MS as i64), 200, 0, &mut host)
        .unwrap();
    host.monotonic += 200 * MS;
    tp.run_timer_queue(&mut host);
    assert_eq!(drain(&mut tp, &mut host, POOL), vec![TIMER]);
    assert_eq!(host.armed.last().unwrap().1, -200 * MS as i64);
    // A late wake still fires once and keeps the period's grid (due at 400, then 600).
    host.monotonic += 250 * MS;
    tp.run_timer_queue(&mut host);
    assert_eq!(drain(&mut tp, &mut host, POOL), vec![TIMER]);
    assert_eq!(host.armed.last().unwrap().1, -150 * MS as i64);
    host.monotonic += 150 * MS;
    tp.run_timer_queue(&mut host);
    assert_eq!(drain(&mut tp, &mut host, POOL), vec![TIMER]);

    // A zero due time with a period runs now and again one period later.
    tp.set_timer(TIMER, Some(0), 100, 0, &mut host).unwrap();
    assert_eq!(drain(&mut tp, &mut host, POOL), vec![TIMER]);
    assert_eq!(host.armed.last().unwrap().1, -100 * MS as i64);
    host.monotonic += 100 * MS;
    tp.run_timer_queue(&mut host);
    assert_eq!(drain(&mut tp, &mut host, POOL), vec![TIMER]);
}

#[test]
fn null_due_time_cancels_and_the_last_timer_lets_the_queue_exit() {
    let mut host = Recorder::default();
    let mut tp = timer_pool(&mut host);
    create(&mut tp, &mut host, TIMER, Kind::Timer);
    tp.set_timer(TIMER, Some(-100 * MS as i64), 100, 0, &mut host)
        .unwrap();
    tp.set_timer(TIMER, None, 0, 0, &mut host).unwrap();
    assert!(!tp.is_timer_set(TIMER).unwrap());
    host.monotonic += 1_000 * MS;
    tp.run_timer_queue(&mut host);
    assert!(drain(&mut tp, &mut host, POOL).is_empty());
    assert!(!tp.timer_queue_exit());

    // TpWaitForTimer(TRUE) drops a queued expiry.
    tp.set_timer(TIMER, Some(0), 0, 0, &mut host).unwrap();
    tp.cancel(TIMER, &mut host).unwrap();
    assert!(tp.is_finished(TIMER, false));
    assert!(drain(&mut tp, &mut host, POOL).is_empty());

    tp.release(TIMER, &mut host).unwrap();
    assert!(host.freed.contains(&Freed::Object(TIMER)));
    // With no timers left the relative timer only bounds the thread's idle wait.
    assert_eq!(host.armed.last(), Some(&(NEVER, IDLE)));
    assert!(tp.timer_queue_exit());
    // The next timer starts a new queue thread.
    create(&mut tp, &mut host, TIMER2, Kind::Timer);
    assert_eq!(host.timer_queue_starts, 2);
}

#[test]
fn window_lengths_coalesce_expiries_deterministically() {
    let mut host = Recorder::default();
    let mut tp = timer_pool(&mut host);
    create(&mut tp, &mut host, TIMER, Kind::Timer);
    create(&mut tp, &mut host, TIMER2, Kind::Timer);
    let start = host.system;

    // Not merged: the 75 ms window of the 100 ms timer ends before the 250 ms timer.
    tp.set_timer(TIMER2, Some((start + 250 * MS) as i64), 0, 0, &mut host)
        .unwrap();
    tp.set_timer(TIMER, Some((start + 100 * MS) as i64), 0, 75, &mut host)
        .unwrap();
    assert_eq!(host.armed.last().unwrap().0, start + 100 * MS);
    host.system = start + 100 * MS;
    tp.run_timer_queue(&mut host);
    assert_eq!(drain(&mut tp, &mut host, POOL), vec![TIMER]);
    assert_eq!(host.armed.last().unwrap().0, start + 250 * MS);
    host.system = start + 250 * MS;
    tp.run_timer_queue(&mut host);
    assert_eq!(drain(&mut tp, &mut host, POOL), vec![TIMER2]);

    // Merged: a 200 ms window covers the later timer, so the queue wakes once for both.
    let start = host.system;
    tp.set_timer(TIMER2, Some((start + 250 * MS) as i64), 0, 0, &mut host)
        .unwrap();
    tp.set_timer(TIMER, Some((start + 100 * MS) as i64), 0, 200, &mut host)
        .unwrap();
    assert_eq!(host.armed.last().unwrap().0, start + 250 * MS);
    host.system = start + 250 * MS;
    tp.run_timer_queue(&mut host);
    assert_eq!(drain(&mut tp, &mut host, POOL), vec![TIMER, TIMER2]);
}

fn wait_pool(host: &mut Recorder) -> Threadpool {
    host.system = 0x01d9_0000_0000_0000;
    let mut tp = new_pool(host, 8);
    create(&mut tp, host, WAIT, Kind::Wait);
    tp
}

/// Run one bucket-thread round: `status` is what `NtWaitForMultipleObjects` returned.
fn wait_round(tp: &mut Threadpool, host: &mut Recorder, status: u32) -> Option<usize> {
    let plan = tp.prepare_wait(1, host);
    tp.complete_wait(plan, status, host)
}

fn results(tp: &mut Threadpool, host: &mut Recorder) -> Vec<u32> {
    drain_callbacks(tp, host, POOL)
        .iter()
        .map(|callback| callback.wait_result)
        .collect()
}

#[test]
fn waits_deliver_signal_and_timeout_exactly_once() {
    let mut host = Recorder::default();
    let mut tp = wait_pool(&mut host);
    let event = EVENT_BASE + 1;
    assert_eq!(host.buckets, vec![1]);

    // Infinite timeout: the bucket waits on a duplicate of the handle plus its update event.
    tp.set_wait(WAIT, SEMAPHORE, None, &mut host).unwrap();
    assert_eq!(host.events_set, vec![event]);
    let plan = tp.prepare_wait(1, &mut host);
    assert_eq!(plan.handles, vec![SEMAPHORE | DUPLICATE, event]);
    assert_eq!(plan.timeout, None);
    assert_eq!(tp.complete_wait(plan, STATUS_WAIT_0, &mut host), None);
    assert_eq!(results(&mut tp, &mut host), vec![WAIT_OBJECT_0]);
    // TpAllocWait objects fire once per TpSetWait.
    assert_eq!(tp.prepare_wait(1, &mut host).handles, vec![event]);

    // Relative timeout, never signaled.
    tp.set_wait(WAIT, SEMAPHORE, Some(-200 * MS as i64), &mut host)
        .unwrap();
    let plan = tp.prepare_wait(1, &mut host);
    assert_eq!(plan.timeout, Some((host.system + 200 * MS) as i64));
    tp.complete_wait(plan, STATUS_TIMEOUT, &mut host);
    assert!(results(&mut tp, &mut host).is_empty());
    host.system += 200 * MS;
    wait_round(&mut tp, &mut host, STATUS_TIMEOUT);
    assert_eq!(results(&mut tp, &mut host), vec![WAIT_TIMEOUT]);
    host.system += 200 * MS;
    wait_round(&mut tp, &mut host, STATUS_TIMEOUT);
    assert!(results(&mut tp, &mut host).is_empty());

    // Absolute timeout, signaled first: the timeout no longer applies.
    tp.set_wait(
        WAIT,
        SEMAPHORE,
        Some((host.system + 200 * MS) as i64),
        &mut host,
    )
    .unwrap();
    wait_round(&mut tp, &mut host, STATUS_WAIT_0);
    assert_eq!(results(&mut tp, &mut host), vec![WAIT_OBJECT_0]);
    host.system += 300 * MS;
    wait_round(&mut tp, &mut host, STATUS_TIMEOUT);
    assert!(results(&mut tp, &mut host).is_empty());

    // A zero timeout times out on the bucket's next round.
    tp.set_wait(WAIT, SEMAPHORE, Some(0), &mut host).unwrap();
    wait_round(&mut tp, &mut host, STATUS_TIMEOUT);
    assert_eq!(results(&mut tp, &mut host), vec![WAIT_TIMEOUT]);
}

#[test]
fn unset_and_cancelled_waits_drop_stale_signals() {
    let mut host = Recorder::default();
    let mut tp = wait_pool(&mut host);

    // A signal from a wait round that began before TpSetWait(NULL) is ignored.
    tp.set_wait(WAIT, SEMAPHORE, Some(-250 * MS as i64), &mut host)
        .unwrap();
    let plan = tp.prepare_wait(1, &mut host);
    tp.set_wait(WAIT, 0, None, &mut host).unwrap();
    assert!(host.closed.contains(&(SEMAPHORE | DUPLICATE)));
    tp.complete_wait(plan, STATUS_WAIT_0, &mut host);
    assert!(results(&mut tp, &mut host).is_empty());

    // TpWaitForWait(TRUE) drops a queued signal along with its count, so the next callback
    // of the object reports its own result.
    tp.set_wait(WAIT, SEMAPHORE, Some(-100 * MS as i64), &mut host)
        .unwrap();
    wait_round(&mut tp, &mut host, STATUS_WAIT_0);
    tp.cancel(WAIT, &mut host).unwrap();
    assert!(tp.is_finished(WAIT, false));
    assert!(results(&mut tp, &mut host).is_empty());
    tp.set_wait(WAIT, SEMAPHORE, Some(0), &mut host).unwrap();
    wait_round(&mut tp, &mut host, STATUS_TIMEOUT);
    assert_eq!(results(&mut tp, &mut host), vec![WAIT_TIMEOUT]);

    // Release leaves the bucket, closes the duplicate, and the idle bucket thread exits.
    tp.set_wait(WAIT, SEMAPHORE, None, &mut host).unwrap();
    tp.release(WAIT, &mut host).unwrap();
    assert!(host.freed.contains(&Freed::Object(WAIT)));
    assert_eq!(host.closed.last(), Some(&(SEMAPHORE | DUPLICATE)));
    let plan = tp.prepare_wait(1, &mut host);
    assert_eq!(plan.handles, vec![EVENT_BASE + 1]);
    assert_eq!(plan.timeout, Some(IDLE));
    assert_eq!(
        tp.complete_wait(plan, STATUS_TIMEOUT, &mut host),
        Some(EVENT_BASE + 1)
    );
}

#[test]
fn waits_fill_buckets_of_maximum_wait_objects_minus_one() {
    let mut host = Recorder::default();
    host.system = 0x01d9_0000_0000_0000;
    let mut tp = new_pool(&mut host, 8);
    let wait = |index: usize| 0x1_0000_0000 + index * 0x10;
    for index in 0..=MAXIMUM_WAITQUEUE_OBJECTS {
        create(&mut tp, &mut host, wait(index), Kind::Wait);
        tp.set_wait(wait(index), 0x100 + index, None, &mut host)
            .unwrap();
    }
    assert_eq!(MAXIMUM_WAITQUEUE_OBJECTS, 63);
    assert_eq!(host.buckets, vec![1, 2]);
    let first = tp.prepare_wait(1, &mut host);
    assert_eq!(first.handles.len(), MAXIMUM_WAITQUEUE_OBJECTS + 1);
    assert_eq!(first.handles[5], (0x100 + 5) | DUPLICATE);
    assert_eq!(first.handles[63], EVENT_BASE + 1);
    let second = tp.prepare_wait(2, &mut host);
    assert_eq!(
        second.handles,
        vec![(0x100 + 63) | DUPLICATE, EVENT_BASE + 2]
    );

    // Only the signaled object's callback runs.
    tp.complete_wait(first, STATUS_WAIT_0 + 5, &mut host);
    tp.complete_wait(second, STATUS_WAIT_0 + 1, &mut host);
    let ran = drain_callbacks(&mut tp, &mut host, POOL);
    assert_eq!(
        ran.iter()
            .map(|callback| (callback.object, callback.wait_result))
            .collect::<Vec<_>>(),
        vec![(wait(5), WAIT_OBJECT_0)]
    );
}

fn io_pool(host: &mut Recorder) -> Threadpool {
    let mut tp = new_pool(host, 8);
    tp.create_io(IO, FILE, CALLBACK, 3, &pool_environment(POOL), host)
        .unwrap();
    tp
}

fn packet(information: usize) -> IoCompletion {
    IoCompletion {
        overlapped: 0x0bad,
        status: STATUS_SUCCESS,
        information,
    }
}

#[test]
fn io_objects_bind_to_the_pool_port_and_count_pending_operations() {
    let mut host = Recorder::default();
    let mut tp = io_pool(&mut host);
    assert_eq!((host.io_ports, host.io_starts), (1, 1));
    assert_eq!(host.bound, vec![(FILE, PORT, IO)]);
    assert_eq!(tp.io_port(), PORT);
    assert!(!tp.io_queue_idle());
    assert!(tp.is_finished(IO, false));

    // TpStartAsyncIoOperation makes TpWaitForIoCompletion wait for the packet.
    tp.start_async_io(IO).unwrap();
    assert!(!tp.is_finished(IO, false));
    tp.io_packet(IO, packet(4), &mut host);
    let ran = drain_callbacks(&mut tp, &mut host, POOL);
    assert_eq!(ran.len(), 1);
    assert_eq!((ran[0].kind, ran[0].io), (Kind::Io, packet(4)));
    assert!(tp.is_finished(IO, false));

    // A packet without a started operation runs nothing.
    tp.io_packet(IO, packet(5), &mut host);
    assert!(drain(&mut tp, &mut host, POOL).is_empty());

    // TpCancelAsyncIoOperation returns an operation that will not complete.
    tp.start_async_io(IO).unwrap();
    tp.cancel_async_io(IO, &mut host).unwrap();
    assert!(tp.is_finished(IO, false));
    assert!(host.woken_waiters.contains(&IO));

    // The last I/O object leaves the queue and wakes its thread, which may then exit.
    tp.release_io(IO, &mut host).unwrap();
    assert!(host.freed.contains(&Freed::Object(IO)));
    assert_eq!(host.io_wakeups, vec![PORT]);
    assert!(tp.io_queue_idle());
    assert!(tp.io_queue_exit());
    // A later object reuses the port and starts a new thread.
    tp.create_io(IO, FILE, CALLBACK, 3, &pool_environment(POOL), &mut host)
        .unwrap();
    assert_eq!((host.io_ports, host.io_starts), (1, 2));
}

#[test]
fn released_io_objects_outlive_their_pending_and_skipped_completions() {
    let mut host = Recorder::default();
    let mut tp = io_pool(&mut host);
    tp.start_async_io(IO).unwrap();
    tp.start_async_io(IO).unwrap();
    tp.release_io(IO, &mut host).unwrap();
    assert!(!host.freed.contains(&Freed::Object(IO)));
    tp.io_packet(IO, packet(1), &mut host);
    tp.io_packet(IO, packet(2), &mut host);
    let ran = drain_callbacks(&mut tp, &mut host, POOL);
    assert_eq!(ran.len(), 2);
    assert!(host.freed.contains(&Freed::Object(IO)));
    assert!(tp.io_queue_idle());

    // TpWaitForIoCompletion(TRUE) turns pending operations into skipped packets; the object
    // goes once the last skipped packet arrives, without a callback.
    tp.create_io(IO, FILE, CALLBACK, 3, &pool_environment(POOL), &mut host)
        .unwrap();
    tp.start_async_io(IO).unwrap();
    tp.cancel(IO, &mut host).unwrap();
    assert!(tp.is_finished(IO, false));
    tp.release_io(IO, &mut host).unwrap();
    let frees = host.freed.len();
    tp.io_packet(IO, packet(3), &mut host);
    assert!(drain(&mut tp, &mut host, POOL).is_empty());
    assert_eq!(host.freed[frees..], [Freed::Object(IO)]);

    // A refused FileCompletionInformation binding leaves nothing behind.
    host.refuse_bind = true;
    assert_eq!(
        tp.create_io(IO, FILE, CALLBACK, 3, &pool_environment(POOL), &mut host),
        Err(STATUS_INVALID_PARAMETER)
    );
    assert!(tp.io_queue_idle());
}

#[test]
fn group_release_takes_members_out_of_their_queues() {
    let mut host = Recorder::default();
    let mut tp = timer_pool(&mut host);
    tp.alloc_group(GROUP);
    let environment = group_environment(POOL, GROUP, 0);
    tp.create(TIMER, Kind::Timer, CALLBACK, 1, &environment, &mut host)
        .unwrap();
    tp.create(WAIT, Kind::Wait, CALLBACK, 2, &environment, &mut host)
        .unwrap();
    tp.set_timer(TIMER, Some(-10 * MS as i64), 0, 0, &mut host)
        .unwrap();
    tp.set_wait(WAIT, SEMAPHORE, None, &mut host).unwrap();
    let members = tp.begin_release_members(GROUP, true, &mut host).unwrap();
    // Out of the queues: nothing fires, and both queue threads may exit.
    host.monotonic += 10 * MS;
    tp.run_timer_queue(&mut host);
    assert_eq!(tp.prepare_wait(1, &mut host).handles, vec![EVENT_BASE + 1]);
    for member in members {
        tp.finish_member_release(member, &mut host);
    }
    assert!(drain(&mut tp, &mut host, POOL).is_empty());
    assert!(host.freed.contains(&Freed::Object(TIMER)));
    assert!(host.freed.contains(&Freed::Object(WAIT)));
    assert!(tp.timer_queue_exit());
}

#[test]
fn queue_objects_join_after_their_pool_and_leave_nothing_on_failure() {
    let mut host = Recorder::default();
    let mut tp = new_pool(&mut host, 8);
    // An I/O object needs its file; the generic constructor refuses it.
    assert_eq!(
        tp.create(
            IO,
            Kind::Io,
            CALLBACK,
            0,
            &pool_environment(POOL),
            &mut host
        ),
        Err(STATUS_INVALID_PARAMETER)
    );
    tp.release_pool(POOL, &mut host).unwrap();
    // The failed object held no pool reference, so the pool is gone with its last worker.
    let worker = host.started.len();
    for _ in 0..worker {
        tp.worker_exit(POOL, &mut host);
    }
    assert_eq!(host.freed.last(), Some(&Freed::Pool(POOL)));
}
