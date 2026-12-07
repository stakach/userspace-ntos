//! Deterministic ports of Wine's `ntdll/tests/threadpool.c` pool, work, group and instance
//! tests. The test drives each worker step itself, so every interleaving is explicit.

use alloc::vec;
use alloc::vec::Vec;

use super::*;

pub(super) const POOL: usize = 0x100;
const DEFAULT_POOL: usize = 0x900;
pub(super) const GROUP: usize = 0x200;
const WORK: usize = 0x300;
const WORK2: usize = 0x310;
const SIMPLE: usize = 0x320;
pub(super) const CALLBACK: usize = 0xc0de;
/// Update events of wait buckets are `EVENT_BASE + bucket`.
pub(super) const EVENT_BASE: usize = 0xe000;
/// Duplicated wait handles are `handle | DUPLICATE`.
pub(super) const DUPLICATE: usize = 0x1_0000;
pub(super) const PORT: usize = 0xf00;
const STACK: StackInformation = StackInformation {
    reserve: 0x10_0000,
    commit: 0x1000,
};

#[derive(Default)]
pub(super) struct Recorder {
    pub(super) started: Vec<usize>,
    refuse_start: bool,
    woken_workers: Vec<usize>,
    pub(super) woken_waiters: Vec<usize>,
    dll_refs: Vec<isize>,
    pub(super) freed: Vec<Freed>,
    pub(super) system: u64,
    pub(super) monotonic: u64,
    pub(super) timer_queue_starts: u32,
    /// Every `arm_timer_queue(absolute, relative)`.
    pub(super) armed: Vec<(u64, i64)>,
    pub(super) buckets: Vec<usize>,
    pub(super) events_set: Vec<usize>,
    pub(super) closed: Vec<usize>,
    pub(super) io_ports: u32,
    pub(super) io_starts: u32,
    pub(super) refuse_bind: bool,
    pub(super) bound: Vec<(usize, usize, usize)>,
    pub(super) io_wakes: u32,
    pub(super) io_wakeups: Vec<usize>,
}

impl Host for Recorder {
    fn start_worker(&mut self, pool: usize, stack: StackInformation) -> u32 {
        assert_eq!(stack, STACK);
        if self.refuse_start {
            return STATUS_UNSUCCESSFUL;
        }
        self.started.push(pool);
        STATUS_SUCCESS
    }
    fn allocate_default_pool(&mut self) -> Result<(usize, StackInformation), u32> {
        Ok((DEFAULT_POOL, STACK))
    }
    fn wake_worker(&mut self, pool: usize) {
        self.woken_workers.push(pool);
    }
    fn wake_waiters(&mut self, object: usize) {
        self.woken_waiters.push(object);
    }
    fn add_ref_dll(&mut self, module: usize) {
        self.dll_refs.push(module as isize);
    }
    fn unload_dll(&mut self, module: usize) {
        self.dll_refs.push(-(module as isize));
    }
    fn free(&mut self, freed: Freed) {
        self.freed.push(freed);
    }
    fn system_time(&mut self) -> u64 {
        self.system
    }
    fn monotonic_time(&mut self) -> u64 {
        self.monotonic
    }
    fn start_timer_queue(&mut self) -> u32 {
        self.timer_queue_starts += 1;
        STATUS_SUCCESS
    }
    fn arm_timer_queue(&mut self, absolute: u64, relative: i64) {
        self.armed.push((absolute, relative));
    }
    fn start_wait_bucket(&mut self, bucket: usize) -> Result<usize, u32> {
        self.buckets.push(bucket);
        Ok(EVENT_BASE + bucket)
    }
    fn set_event(&mut self, event: usize) {
        self.events_set.push(event);
    }
    fn duplicate_handle(&mut self, handle: usize) -> Option<usize> {
        Some(handle | DUPLICATE)
    }
    fn close_handle(&mut self, handle: usize) {
        self.closed.push(handle);
    }
    fn create_io_port(&mut self) -> Result<usize, u32> {
        self.io_ports += 1;
        Ok(PORT)
    }
    fn start_io_queue(&mut self) -> u32 {
        self.io_starts += 1;
        STATUS_SUCCESS
    }
    fn bind_io_completion(&mut self, file: usize, port: usize, key: usize) -> u32 {
        if self.refuse_bind {
            return STATUS_INVALID_PARAMETER;
        }
        self.bound.push((file, port, key));
        STATUS_SUCCESS
    }
    fn wake_io_queue(&mut self) {
        self.io_wakes += 1;
    }
    fn post_io_wakeup(&mut self, port: usize) {
        self.io_wakeups.push(port);
    }
}

pub(super) fn pool_environment(pool: usize) -> Environment {
    Environment {
        pool,
        ..Environment::default()
    }
}

pub(super) fn group_environment(pool: usize, group: usize, cancel: usize) -> Environment {
    Environment {
        pool,
        group,
        group_cancel_callback: cancel,
        ..Environment::default()
    }
}

pub(super) fn new_pool(host: &mut Recorder, max: u32) -> Threadpool {
    let mut tp = Threadpool::new();
    tp.alloc_pool(POOL, STACK);
    tp.set_max_threads(POOL, max).unwrap();
    assert!(host.started.is_empty());
    tp
}

/// Run every queued callback of `pool` the way one worker would, returning the objects run.
pub(super) fn drain(tp: &mut Threadpool, host: &mut Recorder, pool: usize) -> Vec<usize> {
    drain_callbacks(tp, host, pool)
        .into_iter()
        .map(|callback| callback.object)
        .collect()
}

/// [`drain`], returning each callback as the worker received it.
pub(super) fn drain_callbacks(
    tp: &mut Threadpool,
    host: &mut Recorder,
    pool: usize,
) -> Vec<Callback> {
    let mut ran = Vec::new();
    while let Some(callback) = tp.next_callback(pool) {
        let instance = Instance::new(callback.object, 1, callback.may_run_long);
        ran.push(callback);
        tp.finish_callback(pool, &instance, host);
    }
    ran
}

#[test]
fn simple_callbacks_use_a_lazily_created_default_pool() {
    let mut host = Recorder::default();
    let mut tp = Threadpool::new();
    tp.create(
        SIMPLE,
        Kind::Simple,
        CALLBACK,
        7,
        &Environment::default(),
        &mut host,
    )
    .unwrap();
    // The default pool is created on first use and always has one worker.
    assert_eq!(host.started, vec![DEFAULT_POOL]);
    let callback = tp.next_callback(DEFAULT_POOL).unwrap();
    assert_eq!(
        (
            callback.object,
            callback.kind,
            callback.callback,
            callback.userdata
        ),
        (SIMPLE, Kind::Simple, CALLBACK, 7)
    );
    let instance = Instance::new(SIMPLE, 1, false);
    tp.finish_callback(DEFAULT_POOL, &instance, &mut host);
    // A simple callback is released after its single run.
    assert_eq!(host.freed, vec![Freed::Object(SIMPLE)]);
    assert!(tp.next_callback(DEFAULT_POOL).is_none());
}

#[test]
fn environments_validate_version_and_priority() {
    let mut v3 = CallbackEnvironV3::default();
    v3.v1.version = 3;
    v3.v1.pool = POOL;
    v3.size = core::mem::size_of::<CallbackEnvironV3>() as u32;
    for (raw, priority) in [
        (0, Priority::High),
        (1, Priority::Normal),
        (2, Priority::Low),
    ] {
        v3.callback_priority = raw;
        let environment = unsafe { Environment::read(&v3.v1) }.unwrap();
        assert_eq!((environment.pool, environment.priority), (POOL, priority));
    }
    v3.callback_priority = 10;
    assert_eq!(
        unsafe { Environment::read(&v3.v1) },
        Err(STATUS_INVALID_PARAMETER)
    );
    let mut v1 = CallbackEnvironV1 {
        version: 9999,
        ..CallbackEnvironV1::default()
    };
    assert_eq!(
        unsafe { Environment::read(&v1) },
        Err(STATUS_INVALID_PARAMETER)
    );
    v1.version = 1;
    v1.flags = 1;
    let environment = unsafe { Environment::read(&v1) }.unwrap();
    assert!(environment.may_run_long);
    assert_eq!(environment.priority, Priority::Normal);
    v1.activation_context = 0x1234;
    assert_eq!(unsafe { Environment::read(&v1) }, Err(STATUS_NOT_SUPPORTED));
    assert_eq!(
        unsafe { Environment::read(core::ptr::null()) },
        Ok(Environment::default())
    );
}

#[test]
fn queues_run_high_priority_before_normal_and_low() {
    let mut host = Recorder::default();
    let mut tp = new_pool(&mut host, 1);
    for (key, priority) in [
        (0x401, Priority::Low),
        (0x402, Priority::Normal),
        (0x403, Priority::High),
    ] {
        let environment = Environment {
            pool: POOL,
            priority,
            ..Environment::default()
        };
        tp.create(key, Kind::Simple, CALLBACK, 0, &environment, &mut host)
            .unwrap();
    }
    assert_eq!(drain(&mut tp, &mut host, POOL), vec![0x403, 0x402, 0x401]);
}

#[test]
fn pool_stack_information_round_trips_without_validation() {
    let mut host = Recorder::default();
    let mut tp = new_pool(&mut host, 1);
    assert_eq!(tp.stack_information(POOL), Ok(STACK));
    let tiny = StackInformation {
        reserve: 1,
        commit: 1,
    };
    tp.set_stack_information(POOL, tiny).unwrap();
    assert_eq!(tp.stack_information(POOL), Ok(tiny));
    assert_eq!(tp.stack_information(0xdead), Err(STATUS_INVALID_PARAMETER));
}

#[test]
fn work_runs_once_per_post_and_cancellation_drops_pending_posts() {
    // test_tp_work: one thread, five posts, then ten posts cancelled at once.
    let mut host = Recorder::default();
    let mut tp = new_pool(&mut host, 1);
    tp.create(
        WORK,
        Kind::Work,
        CALLBACK,
        0,
        &pool_environment(POOL),
        &mut host,
    )
    .unwrap();
    assert_eq!(host.started, vec![POOL]);
    for _ in 0..5 {
        tp.post(WORK, &mut host).unwrap();
    }
    assert!(!tp.is_finished(WORK, false));
    assert_eq!(drain(&mut tp, &mut host, POOL), vec![WORK; 5]);
    assert!(tp.is_finished(WORK, false));
    for _ in 0..10 {
        tp.post(WORK, &mut host).unwrap();
    }
    tp.cancel(WORK, &mut host).unwrap();
    assert!(tp.is_finished(WORK, false));
    assert!(drain(&mut tp, &mut host, POOL).is_empty());
    tp.release(WORK, &mut host).unwrap();
    assert_eq!(host.freed, vec![Freed::Object(WORK)]);
    assert_eq!(tp.post(WORK, &mut host), Err(STATUS_INVALID_PARAMETER));
}

#[test]
fn objects_with_pending_posts_take_turns() {
    // test_tp_work_scheduler: posts of one object never starve another's.
    let mut host = Recorder::default();
    let mut tp = new_pool(&mut host, 1);
    tp.create(
        WORK,
        Kind::Work,
        CALLBACK,
        0,
        &pool_environment(POOL),
        &mut host,
    )
    .unwrap();
    tp.create(
        WORK2,
        Kind::Work,
        CALLBACK,
        0,
        &pool_environment(POOL),
        &mut host,
    )
    .unwrap();
    for _ in 0..3 {
        tp.post(WORK, &mut host).unwrap();
    }
    for _ in 0..3 {
        tp.post(WORK2, &mut host).unwrap();
    }
    assert_eq!(
        drain(&mut tp, &mut host, POOL),
        vec![WORK, WORK2, WORK, WORK2, WORK, WORK2]
    );
}

#[test]
fn submissions_grow_workers_up_to_the_maximum_then_wake_one() {
    let mut host = Recorder::default();
    let mut tp = new_pool(&mut host, 2);
    tp.create(
        WORK,
        Kind::Work,
        CALLBACK,
        0,
        &pool_environment(POOL),
        &mut host,
    )
    .unwrap();
    tp.create(
        WORK2,
        Kind::Work,
        CALLBACK,
        0,
        &pool_environment(POOL),
        &mut host,
    )
    .unwrap();
    assert_eq!(host.started, vec![POOL]);
    tp.post(WORK, &mut host).unwrap();
    tp.post(WORK2, &mut host).unwrap();
    // First post: one worker and nothing busy wakes it; the second finds it busy and grows.
    assert_eq!(host.started, vec![POOL, POOL]);
    assert_eq!(host.woken_workers, vec![POOL]);
    tp.post(WORK2, &mut host).unwrap();
    assert_eq!(host.started.len(), 2);
    assert_eq!(host.woken_workers, vec![POOL, POOL]);
}

#[test]
fn minimum_threads_start_eagerly_and_maximum_clamps_minimum() {
    let mut host = Recorder::default();
    let mut tp = new_pool(&mut host, 10);
    assert_eq!(tp.set_min_threads(POOL, 3, &mut host), Ok(true));
    assert_eq!(host.started, vec![POOL; 3]);
    tp.set_max_threads(POOL, 0).unwrap();
    // Maximum is at least one and the minimum never exceeds it.
    assert_eq!(tp.limits(POOL), Some((1, 1)));
    host.refuse_start = true;
    assert_eq!(tp.set_min_threads(POOL, 5, &mut host), Ok(false));
    assert_eq!(tp.limits(POOL), Some((1, 1)));
    assert_eq!(tp.set_min_threads(POOL, 2, &mut host), Ok(true));
    assert_eq!(tp.limits(POOL), Some((2, 2)));
}

#[test]
fn idle_workers_exit_only_above_the_minimum_or_without_objects() {
    let mut host = Recorder::default();
    let mut tp = new_pool(&mut host, 10);
    tp.create(
        WORK,
        Kind::Work,
        CALLBACK,
        0,
        &pool_environment(POOL),
        &mut host,
    )
    .unwrap();
    // The last worker of a pool that still has objects stays.
    assert!(!tp.worker_may_exit(POOL, true));
    assert!(!tp.worker_may_exit(POOL, false));
    tp.set_min_threads(POOL, 2, &mut host).unwrap();
    assert!(!tp.worker_may_exit(POOL, true));
    tp.post(WORK, &mut host).unwrap();
    // Queued work keeps every worker.
    tp.set_max_threads(POOL, 10).unwrap();
    assert!(!tp.worker_may_exit(POOL, true));
    drain(&mut tp, &mut host, POOL);
    tp.release(WORK, &mut host).unwrap();
    // Without objects and with min workers 2 of 2 started, nothing may exit...
    assert!(!tp.worker_may_exit(POOL, true));
    // ...until the minimum drops back to zero.
    tp.set_min_threads(POOL, 0, &mut host).unwrap();
    assert!(tp.worker_may_exit(POOL, true));
    assert!(!tp.worker_may_exit(POOL, false));
}

#[test]
fn a_released_pool_is_freed_after_its_objects_and_workers() {
    let mut host = Recorder::default();
    let mut tp = new_pool(&mut host, 1);
    tp.create(
        WORK,
        Kind::Work,
        CALLBACK,
        0,
        &pool_environment(POOL),
        &mut host,
    )
    .unwrap();
    tp.post(WORK, &mut host).unwrap();
    tp.release_pool(POOL, &mut host).unwrap();
    assert!(
        !tp.worker_may_exit(POOL, false),
        "queued work still runs on a shut-down pool"
    );
    assert_eq!(drain(&mut tp, &mut host, POOL), vec![WORK]);
    assert!(
        tp.worker_may_exit(POOL, false),
        "shutdown stops idle workers"
    );
    tp.release(WORK, &mut host).unwrap();
    assert_eq!(host.freed, vec![Freed::Object(WORK)]);
    tp.worker_exit(POOL, &mut host);
    assert_eq!(host.freed, vec![Freed::Object(WORK), Freed::Pool(POOL)]);
    assert_eq!(
        tp.create(
            WORK2,
            Kind::Work,
            CALLBACK,
            0,
            &pool_environment(POOL),
            &mut host
        ),
        Err(STATUS_INVALID_PARAMETER)
    );
}

#[test]
fn releasing_a_running_object_frees_it_after_the_callback() {
    let mut host = Recorder::default();
    let mut tp = new_pool(&mut host, 1);
    let environment = Environment {
        pool: POOL,
        race_dll: 0x7000,
        ..Environment::default()
    };
    tp.create(WORK, Kind::Work, CALLBACK, 0, &environment, &mut host)
        .unwrap();
    assert_eq!(host.dll_refs, vec![0x7000]);
    tp.post(WORK, &mut host).unwrap();
    let callback = tp.next_callback(POOL).unwrap();
    tp.release(WORK, &mut host).unwrap();
    assert!(host.freed.is_empty());
    let instance = Instance::new(callback.object, 1, false);
    tp.finish_callback(POOL, &instance, &mut host);
    assert_eq!(host.freed, vec![Freed::Object(WORK)]);
    assert_eq!(host.dll_refs, vec![0x7000, -0x7000]);
}

#[test]
fn may_run_long_grows_a_busy_pool_or_reports_too_many_threads() {
    let mut host = Recorder::default();
    let mut tp = new_pool(&mut host, 2);
    tp.create(
        WORK,
        Kind::Work,
        CALLBACK,
        0,
        &pool_environment(POOL),
        &mut host,
    )
    .unwrap();
    tp.post(WORK, &mut host).unwrap();
    let callback = tp.next_callback(POOL).unwrap();
    let mut instance = Instance::new(callback.object, 7, false);
    assert_eq!(
        tp.may_run_long(&mut instance, 8, &mut host),
        STATUS_UNSUCCESSFUL
    );
    assert_eq!(tp.may_run_long(&mut instance, 7, &mut host), STATUS_SUCCESS);
    assert_eq!(host.started, vec![POOL, POOL]);
    // Once marked, later calls succeed without starting another worker.
    assert_eq!(tp.may_run_long(&mut instance, 7, &mut host), STATUS_SUCCESS);
    assert_eq!(host.started.len(), 2);
    // A second long callback on a pool at its maximum: test_tp_group_cancel.
    tp.post(WORK, &mut host).unwrap();
    tp.post(WORK, &mut host).unwrap();
    let second = tp.next_callback(POOL).unwrap();
    let mut second_instance = Instance::new(second.object, 9, false);
    assert_eq!(
        tp.may_run_long(&mut second_instance, 9, &mut host),
        STATUS_TOO_MANY_THREADS
    );
}

#[test]
fn disassociated_callbacks_release_object_waits_but_not_group_waits() {
    // test_tp_disassociate: TpWaitForWork returns while the callback still runs.
    let mut host = Recorder::default();
    let mut tp = new_pool(&mut host, 1);
    tp.create(
        WORK,
        Kind::Work,
        CALLBACK,
        0,
        &pool_environment(POOL),
        &mut host,
    )
    .unwrap();
    tp.post(WORK, &mut host).unwrap();
    let callback = tp.next_callback(POOL).unwrap();
    let mut instance = Instance::new(callback.object, 3, false);
    assert!(!tp.is_finished(WORK, false));
    tp.disassociate(&mut instance, 4, &mut host);
    assert!(
        instance.associated(),
        "only the callback's own thread disassociates"
    );
    tp.disassociate(&mut instance, 3, &mut host);
    assert!(!instance.associated());
    assert!(tp.is_finished(WORK, false));
    assert!(host.woken_waiters.contains(&WORK));
    assert!(
        !tp.is_finished(WORK, true),
        "group waits still see the running callback"
    );
    tp.disassociate(&mut instance, 3, &mut host);
    tp.finish_callback(POOL, &instance, &mut host);
    assert!(tp.is_finished(WORK, true));
    assert!(tp.is_finished(WORK, false));
}

#[test]
fn completion_actions_keep_the_first_setting_and_stop_after_a_failure() {
    #[derive(Default)]
    struct Ops {
        log: Vec<(&'static str, usize, u32)>,
        fail_semaphore: bool,
    }
    impl CompletionOps for Ops {
        fn leave_critical_section(&mut self, cs: usize) {
            self.log.push(("cs", cs, 0));
        }
        fn release_mutant(&mut self, mutant: usize) -> u32 {
            self.log.push(("mutex", mutant, 0));
            STATUS_SUCCESS
        }
        fn release_semaphore(&mut self, semaphore: usize, count: u32) -> u32 {
            self.log.push(("semaphore", semaphore, count));
            if self.fail_semaphore {
                STATUS_UNSUCCESSFUL
            } else {
                STATUS_SUCCESS
            }
        }
        fn set_event(&mut self, event: usize) -> u32 {
            self.log.push(("event", event, 0));
            STATUS_SUCCESS
        }
        fn unload_dll(&mut self, module: usize) {
            self.log.push(("dll", module, 0));
        }
    }
    let mut actions = CompletionActions::default();
    actions.unload_dll(0x50);
    actions.set_event(0x40);
    actions.release_semaphore(0x30, 2);
    actions.release_semaphore(0x31, 5);
    actions.release_mutex(0x20);
    actions.leave_critical_section(0x10);
    actions.leave_critical_section(0x11);
    let mut ops = Ops::default();
    actions.run(&mut ops);
    assert_eq!(
        ops.log,
        vec![
            ("cs", 0x10, 0),
            ("mutex", 0x20, 0),
            ("semaphore", 0x30, 2),
            ("event", 0x40, 0),
            ("dll", 0x50, 0)
        ]
    );
    let mut failing = Ops {
        fail_semaphore: true,
        ..Ops::default()
    };
    actions.run(&mut failing);
    assert_eq!(failing.log.len(), 3);
}

#[test]
fn finalization_callbacks_and_long_functions_reach_the_worker() {
    let mut host = Recorder::default();
    let mut tp = new_pool(&mut host, 1);
    let environment = Environment {
        pool: POOL,
        finalization_callback: 0xf1,
        may_run_long: true,
        ..Environment::default()
    };
    tp.create(SIMPLE, Kind::Simple, CALLBACK, 5, &environment, &mut host)
        .unwrap();
    let callback = tp.next_callback(POOL).unwrap();
    assert_eq!(
        (callback.finalization_callback, callback.may_run_long),
        (0xf1, true)
    );
}

#[test]
fn group_release_waits_for_members_and_runs_one_cancel_callback_per_object() {
    // test_tp_group_cancel: ten posts of one object yield one cancellation callback, and
    // test_tp_simple: one hundred pending simple callbacks are cancelled before they run.
    let mut host = Recorder::default();
    let mut tp = new_pool(&mut host, 1);
    tp.alloc_group(GROUP);
    let environment = group_environment(POOL, GROUP, 0xcc);
    tp.create(WORK, Kind::Work, CALLBACK, 0x11, &environment, &mut host)
        .unwrap();
    for _ in 0..10 {
        tp.post(WORK, &mut host).unwrap();
    }
    for index in 0..100 {
        tp.create(
            0x1000 + index,
            Kind::Simple,
            CALLBACK,
            0,
            &environment,
            &mut host,
        )
        .unwrap();
    }
    let members = tp.begin_release_members(GROUP, true, &mut host).unwrap();
    assert_eq!(members.len(), 101);
    assert!(
        tp.next_callback(POOL).is_none(),
        "cancelled callbacks never run"
    );
    let mut cancel_callbacks = Vec::new();
    for &member in &members {
        assert!(tp.is_finished(member, true));
        if let Some(cancel) = tp.member_cancel_callback(member, true) {
            cancel_callbacks.push(cancel);
        }
        tp.finish_member_release(member, &mut host);
    }
    // Every member that never finished on its own gets one callback, cancelled simple
    // callbacks included: test_tp_group_cancel expects one for a pending TpSimpleTryPost.
    assert_eq!(cancel_callbacks.len(), 101);
    assert_eq!(cancel_callbacks[0], (0xcc, 0x11));
    assert_eq!(host.freed.len(), 101);
    assert!(tp.post(WORK, &mut host).is_err());
    tp.release_group(GROUP, &mut host).unwrap();
    assert_eq!(host.freed.last(), Some(&Freed::Group(GROUP)));
}

#[test]
fn group_release_without_cancel_lets_pending_callbacks_run() {
    // test_tp_work_scheduler: TpReleaseCleanupGroupMembers(FALSE) waits for all three posts.
    let mut host = Recorder::default();
    let mut tp = new_pool(&mut host, 1);
    tp.alloc_group(GROUP);
    tp.create(
        WORK2,
        Kind::Work,
        CALLBACK,
        0,
        &group_environment(POOL, GROUP, 0xcc),
        &mut host,
    )
    .unwrap();
    for _ in 0..3 {
        tp.post(WORK2, &mut host).unwrap();
    }
    let members = tp.begin_release_members(GROUP, false, &mut host).unwrap();
    assert_eq!(members, vec![WORK2]);
    assert!(!tp.is_finished(WORK2, true));
    assert_eq!(drain(&mut tp, &mut host, POOL), vec![WORK2; 3]);
    assert!(tp.is_finished(WORK2, true));
    assert_eq!(tp.member_cancel_callback(WORK2, false), None);
    tp.finish_member_release(WORK2, &mut host);
    assert_eq!(host.freed, vec![Freed::Object(WORK2)]);
}

#[test]
fn an_object_released_during_group_release_gets_no_cancel_callback() {
    // test_tp_group_cancel: work_release_cb releases its own work while the group waits.
    let mut host = Recorder::default();
    let mut tp = new_pool(&mut host, 1);
    tp.alloc_group(GROUP);
    tp.create(
        WORK,
        Kind::Work,
        CALLBACK,
        0,
        &group_environment(POOL, GROUP, 0xcc),
        &mut host,
    )
    .unwrap();
    tp.post(WORK, &mut host).unwrap();
    let callback = tp.next_callback(POOL).unwrap();
    let members = tp.begin_release_members(GROUP, true, &mut host).unwrap();
    assert_eq!(members, vec![WORK]);
    assert!(!tp.is_finished(WORK, true));
    tp.release(WORK, &mut host).unwrap();
    tp.finish_callback(POOL, &Instance::new(callback.object, 1, false), &mut host);
    assert!(tp.is_finished(WORK, true));
    assert_eq!(tp.member_cancel_callback(WORK, true), None);
    tp.finish_member_release(WORK, &mut host);
    assert_eq!(host.freed, vec![Freed::Object(WORK)]);
}

#[test]
fn a_released_group_is_freed_after_its_last_member() {
    let mut host = Recorder::default();
    let mut tp = new_pool(&mut host, 1);
    tp.alloc_group(GROUP);
    tp.create(
        WORK,
        Kind::Work,
        CALLBACK,
        0,
        &group_environment(POOL, GROUP, 0),
        &mut host,
    )
    .unwrap();
    tp.release_group(GROUP, &mut host).unwrap();
    assert!(host.freed.is_empty());
    tp.release(WORK, &mut host).unwrap();
    // Wine's tp_object_release drops the group reference before freeing the object.
    assert_eq!(host.freed, vec![Freed::Group(GROUP), Freed::Object(WORK)]);
    assert_eq!(
        tp.create(
            WORK2,
            Kind::Work,
            CALLBACK,
            0,
            &group_environment(POOL, GROUP, 0),
            &mut host
        ),
        Err(STATUS_INVALID_PARAMETER)
    );
}

#[test]
fn creation_fails_closed_when_the_first_worker_cannot_start() {
    let mut host = Recorder {
        refuse_start: true,
        ..Recorder::default()
    };
    let mut tp = new_pool(&mut host, 1);
    assert_eq!(
        tp.create(
            WORK,
            Kind::Work,
            CALLBACK,
            0,
            &pool_environment(POOL),
            &mut host
        ),
        Err(STATUS_UNSUCCESSFUL)
    );
    assert!(tp.post(WORK, &mut host).is_err());
    assert!(
        host.freed.is_empty(),
        "the caller still owns the unused header"
    );
}

#[test]
fn a_simple_callback_that_ran_gets_no_cancel_callback() {
    // test_tp_group_cancel: terminated simple callbacks do not trigger the cancel callback.
    let mut host = Recorder::default();
    let mut tp = new_pool(&mut host, 1);
    tp.alloc_group(GROUP);
    tp.create(
        SIMPLE,
        Kind::Simple,
        CALLBACK,
        0,
        &group_environment(POOL, GROUP, 0xcc),
        &mut host,
    )
    .unwrap();
    let callback = tp.next_callback(POOL).unwrap();
    let members = tp.begin_release_members(GROUP, true, &mut host).unwrap();
    assert_eq!(members, vec![SIMPLE]);
    tp.finish_callback(POOL, &Instance::new(callback.object, 1, false), &mut host);
    assert!(tp.is_finished(SIMPLE, true));
    assert_eq!(tp.member_cancel_callback(SIMPLE, true), None);
    tp.finish_member_release(SIMPLE, &mut host);
    assert_eq!(host.freed, vec![Freed::Object(SIMPLE)]);
}
