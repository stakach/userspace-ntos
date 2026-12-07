//! User-mode thread pool after Wine's `dlls/ntdll/threadpool.c`: pools of worker threads,
//! work, simple-callback, timer, wait and I/O objects, cleanup groups and callback instances.
//!
//! This is the bookkeeping only. The caller holds one process-wide lock around every call and
//! supplies the native effects through [`Host`]: starting a worker with `RtlCreateUserThread`,
//! waking condition variables, DLL references, the clocks, the timer-queue, wait-bucket and
//! I/O-queue threads, and freeing the caller-visible headers whose addresses are the keys here.
//! Callbacks always run outside the lock; a worker takes one with
//! [`Threadpool::next_callback`] and returns it with [`Threadpool::finish_callback`].

mod environment;
mod group;
mod instance;
mod io;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_queues;
mod timer;
mod wait;

use alloc::collections::{BTreeMap, VecDeque};

pub use environment::{CallbackEnvironV1, CallbackEnvironV3, Environment};
pub use instance::{CompletionActions, CompletionOps, Instance};
pub use io::IoCompletion;
pub use wait::{WaitPlan, MAXIMUM_WAITQUEUE_OBJECTS, WAIT_OBJECT_0, WAIT_TIMEOUT};

use io::{IoQueue, IoState};
use timer::{TimerQueue, TimerState};
use wait::{WaitQueue, WaitState};

pub const STATUS_SUCCESS: u32 = 0;
pub const STATUS_UNSUCCESSFUL: u32 = 0xC000_0001;
pub const STATUS_INVALID_PARAMETER: u32 = 0xC000_000D;
pub const STATUS_NOT_SUPPORTED: u32 = 0xC000_00BB;
pub const STATUS_TOO_MANY_THREADS: u32 = 0xC000_0129;
pub const STATUS_TIMEOUT: u32 = 0x0000_0102;

/// Wine's default `max_workers` for a new pool.
pub const DEFAULT_MAX_WORKERS: u32 = 500;
/// An idle worker waits this long (Wine's `THREADPOOL_WORKER_TIMEOUT`) before it may exit.
pub const WORKER_TIMEOUT_MS: u32 = 5_000;

/// `TP_CALLBACK_PRIORITY`; the queue order is high, normal, low.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum Priority {
    High = 0,
    #[default]
    Normal = 1,
    Low = 2,
}

impl Priority {
    pub fn from_raw(raw: u32) -> Option<Self> {
        match raw {
            0 => Some(Self::High),
            1 => Some(Self::Normal),
            2 => Some(Self::Low),
            _ => None,
        }
    }
}

/// `TP_POOL_STACK_INFORMATION`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct StackInformation {
    pub reserve: usize,
    pub commit: usize,
}

/// The callback shape of an object.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Kind {
    /// `TP_SIMPLE_CALLBACK(instance, context)`, shut down after its one run.
    Simple,
    /// `TP_WORK_CALLBACK(instance, context, work)`.
    Work,
    /// `TP_TIMER_CALLBACK(instance, context, timer)`.
    Timer,
    /// `TP_WAIT_CALLBACK(instance, context, wait, result)`.
    Wait,
    /// `TP_IO_CALLBACK(instance, context, overlapped, iosb, io)`.
    Io,
}

/// A caller-visible header the host allocated and must now free.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Freed {
    Pool(usize),
    Object(usize),
    Group(usize),
}

/// The native effects of the thread pool, called with the pool lock held.
///
/// The clocks are 100 ns counts: [`system_time`](Self::system_time) is `NtQuerySystemTime`,
/// against which absolute due times run, and [`monotonic_time`](Self::monotonic_time) is the
/// performance counter relative due times run against.
pub trait Host {
    /// Start one worker for `pool` with `stack` (`RtlCreateUserThread`).
    fn start_worker(&mut self, pool: usize, stack: StackInformation) -> u32;
    /// Allocate the process default pool's header and report the image's stack sizes.
    fn allocate_default_pool(&mut self) -> Result<(usize, StackInformation), u32>;
    /// Wake one idle worker of `pool`.
    fn wake_worker(&mut self, pool: usize);
    /// Wake every thread waiting for `object`'s callbacks to finish.
    fn wake_waiters(&mut self, object: usize);
    fn add_ref_dll(&mut self, module: usize);
    fn unload_dll(&mut self, module: usize);
    fn free(&mut self, freed: Freed);

    fn system_time(&mut self) -> u64;
    fn monotonic_time(&mut self) -> u64;
    /// Create the timer queue's absolute and relative notification timers and start the
    /// timer-queue thread.
    fn start_timer_queue(&mut self) -> u32;
    /// Arm the timer queue: `absolute` is a system time; `relative` is an NT relative interval
    /// (negative, or 0 for now).
    fn arm_timer_queue(&mut self, absolute: u64, relative: i64);
    /// Create a wait bucket's synchronization update event and start its thread with `bucket`
    /// as the parameter; returns the event handle.
    fn start_wait_bucket(&mut self, bucket: usize) -> Result<usize, u32>;
    fn set_event(&mut self, event: usize);
    /// `NtDuplicateObject` with the same access, so the caller may close its own handle.
    fn duplicate_handle(&mut self, handle: usize) -> Option<usize>;
    fn close_handle(&mut self, handle: usize);
    /// `NtCreateIoCompletion` for the process I/O queue.
    fn create_io_port(&mut self) -> Result<usize, u32>;
    /// Start the I/O-queue thread that removes the port's packets.
    fn start_io_queue(&mut self) -> u32;
    /// `NtSetInformationFile(FileCompletionInformation)` binding `file` to `port` with `key`.
    fn bind_io_completion(&mut self, file: usize, port: usize, key: usize) -> u32;
    /// Wake the idle I/O-queue thread (its condition variable).
    fn wake_io_queue(&mut self);
    /// Post an empty packet so the I/O-queue thread notices the queue emptied.
    fn post_io_wakeup(&mut self, port: usize);
}

/// One callback a worker runs outside the lock.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Callback {
    pub object: usize,
    pub kind: Kind,
    pub callback: usize,
    pub userdata: usize,
    pub finalization_callback: usize,
    pub may_run_long: bool,
    /// A wait callback's `WAIT_OBJECT_0` or `WAIT_TIMEOUT`.
    pub wait_result: u32,
    /// An I/O callback's completion.
    pub io: IoCompletion,
}

#[derive(Debug)]
struct Pool {
    refcount: u32,
    objcount: u32,
    shutdown: bool,
    queues: [VecDeque<usize>; 3],
    max_workers: u32,
    min_workers: u32,
    num_workers: u32,
    num_busy_workers: u32,
    stack: StackInformation,
}

#[derive(Debug)]
struct Object {
    kind: Kind,
    callback: usize,
    userdata: usize,
    refcount: u32,
    shutdown: bool,
    pool: usize,
    group: usize,
    is_group_member: bool,
    group_cancel_callback: usize,
    finalization_callback: usize,
    may_run_long: bool,
    race_dll: usize,
    priority: Priority,
    pending: u32,
    running: u32,
    associated: u32,
    detail: Detail,
}

/// The per-type state of timer, wait and I/O objects.
#[derive(Debug, Default)]
enum Detail {
    #[default]
    None,
    Timer(TimerState),
    Wait(WaitState),
    Io(IoState),
}

#[derive(Debug)]
struct Group {
    refcount: u32,
    shutdown: bool,
    members: alloc::vec::Vec<usize>,
}

/// Every pool, object and cleanup group of the process, keyed by header address.
#[derive(Debug, Default)]
pub struct Threadpool {
    pools: BTreeMap<usize, Pool>,
    objects: BTreeMap<usize, Object>,
    groups: BTreeMap<usize, Group>,
    default_pool: usize,
    timers: TimerQueue,
    waits: WaitQueue,
    io: IoQueue,
}

impl Threadpool {
    pub const fn new() -> Self {
        Self {
            pools: BTreeMap::new(),
            objects: BTreeMap::new(),
            groups: BTreeMap::new(),
            default_pool: 0,
            timers: TimerQueue::new(),
            waits: WaitQueue::new(),
            io: IoQueue::new(),
        }
    }
}

impl Pool {
    fn new(stack: StackInformation) -> Self {
        Self {
            refcount: 1,
            objcount: 0,
            shutdown: false,
            queues: [VecDeque::new(), VecDeque::new(), VecDeque::new()],
            max_workers: DEFAULT_MAX_WORKERS,
            min_workers: 0,
            num_workers: 0,
            num_busy_workers: 0,
            stack,
        }
    }

    fn has_work(&self) -> bool {
        self.queues.iter().any(|queue| !queue.is_empty())
    }

    /// `tp_new_worker_thread`: a started worker holds a pool reference.
    fn start_worker(&mut self, key: usize, host: &mut impl Host) -> u32 {
        let status = host.start_worker(key, self.stack);
        if status == STATUS_SUCCESS {
            self.refcount += 1;
            self.num_workers += 1;
        }
        status
    }
}

impl Object {
    /// `object_is_finished`: a group wait ignores disassociation, an object wait does not.
    fn is_finished(&self, group_wait: bool) -> bool {
        self.pending == 0
            && !matches!(&self.detail, Detail::Io(io) if io.pending != 0)
            && if group_wait {
                self.running == 0
            } else {
                self.associated == 0
            }
    }
}

impl Threadpool {
    /// `TpAllocPool`: a new pool with the image's stack sizes and no workers yet.
    pub fn alloc_pool(&mut self, pool: usize, stack: StackInformation) {
        self.pools.insert(pool, Pool::new(stack));
    }

    /// `TpReleasePool`: shut the pool down and drop the caller's reference.
    pub fn release_pool(&mut self, pool: usize, host: &mut impl Host) -> Result<(), u32> {
        let state = self.live_pool(pool)?;
        state.shutdown = true;
        host.wake_worker(pool);
        self.release_pool_ref(pool, host);
        Ok(())
    }

    /// `TpSetPoolMaxThreads`: at least one worker, and the minimum never exceeds it.
    pub fn set_max_threads(&mut self, pool: usize, maximum: u32) -> Result<(), u32> {
        let state = self.live_pool(pool)?;
        state.max_workers = maximum.max(1);
        state.min_workers = state.min_workers.min(state.max_workers);
        Ok(())
    }

    /// `TpSetPoolMinThreads`: start workers up to the minimum; on failure keep the old limits.
    pub fn set_min_threads(
        &mut self,
        pool: usize,
        minimum: u32,
        host: &mut impl Host,
    ) -> Result<bool, u32> {
        let state = self.live_pool(pool)?;
        while state.num_workers < minimum {
            if state.start_worker(pool, host) != STATUS_SUCCESS {
                return Ok(false);
            }
        }
        state.min_workers = minimum;
        state.max_workers = state.max_workers.max(minimum);
        Ok(true)
    }

    /// The pool's `(minimum, maximum)` worker limits.
    pub fn limits(&self, pool: usize) -> Option<(u32, u32)> {
        self.pools
            .get(&pool)
            .map(|state| (state.min_workers, state.max_workers))
    }

    /// `TpQueryPoolStackInformation`.
    pub fn stack_information(&self, pool: usize) -> Result<StackInformation, u32> {
        self.pools
            .get(&pool)
            .map(|state| state.stack)
            .ok_or(STATUS_INVALID_PARAMETER)
    }

    /// `TpSetPoolStackInformation`: later workers use these sizes; nothing is validated.
    pub fn set_stack_information(
        &mut self,
        pool: usize,
        stack: StackInformation,
    ) -> Result<(), u32> {
        self.pools
            .get_mut(&pool)
            .map(|state| state.stack = stack)
            .ok_or(STATUS_INVALID_PARAMETER)
    }

    /// `TpAllocWork` / `TpSimpleTryPost` / `TpAllocTimer` / `TpAllocWait`: bind a new object
    /// to its pool (`tp_threadpool_lock`), its timer or wait queue, and its group
    /// (`tp_object_initialize`). A simple callback is submitted at once and keeps only that
    /// submission's reference. On failure nothing refers to `object`. I/O objects need their
    /// file: [`create_io`](Self::create_io).
    pub fn create<H: Host>(
        &mut self,
        object: usize,
        kind: Kind,
        callback: usize,
        userdata: usize,
        environment: &Environment,
        host: &mut H,
    ) -> Result<(), u32> {
        let attach = |tp: &mut Self, host: &mut H| match kind {
            Kind::Simple | Kind::Work => Ok(Detail::None),
            Kind::Timer => tp.timer_queue_lock(host).map(Detail::Timer),
            Kind::Wait => tp.wait_queue_lock(object, host).map(Detail::Wait),
            Kind::Io => Err(STATUS_INVALID_PARAMETER),
        };
        self.create_object(object, kind, callback, userdata, environment, host, attach)
    }

    /// The shared body of every `TpAlloc*`: `attach` joins the object's queue after its pool
    /// is locked, as in Wine, and its failure unlocks the pool again.
    #[allow(clippy::too_many_arguments)]
    fn create_object<H: Host>(
        &mut self,
        object: usize,
        kind: Kind,
        callback: usize,
        userdata: usize,
        environment: &Environment,
        host: &mut H,
        attach: impl FnOnce(&mut Self, &mut H) -> Result<Detail, u32>,
    ) -> Result<(), u32> {
        if self.objects.contains_key(&object) {
            return Err(STATUS_INVALID_PARAMETER);
        }
        if environment.group != 0
            && self
                .groups
                .get(&environment.group)
                .is_none_or(|group| group.shutdown)
        {
            return Err(STATUS_INVALID_PARAMETER);
        }
        let pool = self.lock_pool(environment.pool, host)?;
        let detail = match attach(self, host) {
            Ok(detail) => detail,
            Err(status) => {
                self.unlock_pool(pool, host);
                return Err(status);
            }
        };
        if environment.race_dll != 0 {
            host.add_ref_dll(environment.race_dll);
        }
        self.objects.insert(
            object,
            Object {
                kind,
                callback,
                userdata,
                refcount: 1,
                shutdown: false,
                pool,
                group: environment.group,
                is_group_member: false,
                group_cancel_callback: environment.group_cancel_callback,
                finalization_callback: environment.finalization_callback,
                may_run_long: environment.may_run_long,
                race_dll: environment.race_dll,
                priority: environment.priority,
                pending: 0,
                running: 0,
                associated: 0,
                detail,
            },
        );
        if kind == Kind::Simple {
            self.submit(object, false, host);
        }
        if environment.group != 0 {
            let group = self.groups.get_mut(&environment.group).unwrap();
            group.refcount += 1;
            group.members.push(object);
            self.objects.get_mut(&object).unwrap().is_group_member = true;
        }
        if kind == Kind::Simple {
            self.release_ref(object, host);
        }
        Ok(())
    }

    /// `TpPostWork`.
    pub fn post(&mut self, object: usize, host: &mut impl Host) -> Result<(), u32> {
        let state = self.objects.get(&object).ok_or(STATUS_INVALID_PARAMETER)?;
        if state.shutdown || self.pools[&state.pool].shutdown {
            return Err(STATUS_INVALID_PARAMETER);
        }
        self.submit(object, false, host);
        Ok(())
    }

    /// `tp_object_cancel`: drop every pending callback of `object`.
    pub fn cancel(&mut self, object: usize, host: &mut impl Host) -> Result<(), u32> {
        let state = self
            .objects
            .get_mut(&object)
            .ok_or(STATUS_INVALID_PARAMETER)?;
        let pending = core::mem::take(&mut state.pending);
        match &mut state.detail {
            Detail::Wait(wait) if pending != 0 => wait.signaled = 0,
            Detail::Io(io) => io.skipped += core::mem::take(&mut io.pending),
            _ => {}
        }
        if pending != 0 {
            let (pool, priority) = (state.pool, state.priority);
            let pool = self.pools.get_mut(&pool).unwrap();
            pool.queues[priority as usize].retain(|&queued| queued != object);
        }
        for _ in 0..pending {
            self.release_ref(object, host);
        }
        Ok(())
    }

    /// Whether a `TpWaitFor*` (`group_wait` false) or cleanup-group wait may return. An object
    /// that no longer exists has nothing left to wait for.
    pub fn is_finished(&self, object: usize, group_wait: bool) -> bool {
        self.objects
            .get(&object)
            .is_none_or(|state| state.is_finished(group_wait))
    }

    /// `TpReleaseWork` / `TpReleaseTimer` / `TpReleaseWait`: leave the object's queue, shut
    /// it down and drop the caller's reference.
    pub fn release(&mut self, object: usize, host: &mut impl Host) -> Result<(), u32> {
        let state = self
            .objects
            .get_mut(&object)
            .ok_or(STATUS_INVALID_PARAMETER)?;
        if state.shutdown || state.kind == Kind::Io {
            return Err(STATUS_INVALID_PARAMETER);
        }
        self.prepare_shutdown(object, host);
        let state = self.objects.get_mut(&object).unwrap();
        state.shutdown = true;
        self.release_ref(object, host);
        Ok(())
    }

    /// `tp_object_prepare_shutdown`: leave the timer, wait or I/O queue. Safe to repeat.
    fn prepare_shutdown(&mut self, object: usize, host: &mut impl Host) {
        match self.objects[&object].kind {
            Kind::Timer => self.timer_queue_unlock(object, host),
            Kind::Wait => self.wait_queue_unlock(object, host),
            Kind::Io => self.io_queue_unlock(object, host),
            Kind::Simple | Kind::Work => {}
        }
    }

    /// Take the next callback of `pool` (`threadpool_worker_proc` + `tp_object_execute` up to
    /// the call): an object with more pending posts moves to the back of its queue.
    pub fn next_callback(&mut self, pool: usize) -> Option<Callback> {
        let state = self.pools.get_mut(&pool)?;
        let queue = state.queues.iter_mut().find(|queue| !queue.is_empty())?;
        let object = queue.pop_front().unwrap();
        let entry = self.objects.get_mut(&object).unwrap();
        if entry.pending > 1 {
            queue.push_back(object);
            state.num_busy_workers += 1;
        }
        entry.pending -= 1;
        entry.associated += 1;
        entry.running += 1;
        let mut wait_result = 0;
        let mut io = IoCompletion::default();
        match &mut entry.detail {
            Detail::Wait(wait) => wait_result = wait.take_result(),
            Detail::Io(state) => io = state.completions.pop().unwrap_or_default(),
            _ => {}
        }
        Some(Callback {
            object,
            kind: entry.kind,
            callback: entry.callback,
            userdata: entry.userdata,
            finalization_callback: entry.finalization_callback,
            may_run_long: entry.may_run_long,
            wait_result,
            io,
        })
    }

    /// Return a finished callback (`tp_object_execute` after the call, then the worker's
    /// release). Completion actions have already run outside the lock.
    pub fn finish_callback(&mut self, pool: usize, instance: &Instance, host: &mut impl Host) {
        let object = instance.object;
        let state = self.objects.get_mut(&object).unwrap();
        if state.kind == Kind::Simple {
            state.shutdown = true;
        }
        state.running -= 1;
        let mut wake = state.is_finished(true);
        if instance.associated {
            state.associated -= 1;
            wake |= state.is_finished(false);
        }
        if wake {
            host.wake_waiters(object);
        }
        self.pools.get_mut(&pool).unwrap().num_busy_workers -= 1;
        self.release_ref(object, host);
    }

    /// Whether an idle worker leaves: its pool is shut down, or a wait timed out with nothing
    /// queued and the pool keeps its minimum (and one worker while objects exist).
    pub fn worker_may_exit(&self, pool: usize, timed_out: bool) -> bool {
        let Some(state) = self.pools.get(&pool) else {
            return true;
        };
        if state.has_work() {
            return false;
        }
        state.shutdown
            || (timed_out
                && (state.num_workers > state.min_workers.max(1)
                    || (state.min_workers == 0 && state.objcount == 0)))
    }

    /// A worker leaves its pool and drops the pool reference it held.
    pub fn worker_exit(&mut self, pool: usize, host: &mut impl Host) {
        self.pools.get_mut(&pool).unwrap().num_workers -= 1;
        self.release_pool_ref(pool, host);
    }

    /// `TpCallbackMayRunLong`: make sure another worker can take queued work.
    pub fn may_run_long(
        &mut self,
        instance: &mut Instance,
        thread_id: u64,
        host: &mut impl Host,
    ) -> u32 {
        if instance.thread_id != thread_id {
            return STATUS_UNSUCCESSFUL;
        }
        if instance.may_run_long {
            return STATUS_SUCCESS;
        }
        let pool = self.objects[&instance.object].pool;
        let state = self.pools.get_mut(&pool).unwrap();
        let mut status = STATUS_SUCCESS;
        if state.num_busy_workers >= state.num_workers {
            status = if state.num_workers < state.max_workers {
                state.start_worker(pool, host)
            } else {
                STATUS_TOO_MANY_THREADS
            };
        }
        instance.may_run_long = true;
        status
    }

    /// `TpDisassociateCallback`: object waits stop waiting for this callback.
    pub fn disassociate(&mut self, instance: &mut Instance, thread_id: u64, host: &mut impl Host) {
        if instance.thread_id != thread_id || !instance.associated {
            return;
        }
        let state = self.objects.get_mut(&instance.object).unwrap();
        state.associated -= 1;
        if state.is_finished(false) {
            host.wake_waiters(instance.object);
        }
        instance.associated = false;
    }

    fn live_pool(&mut self, pool: usize) -> Result<&mut Pool, u32> {
        self.pools
            .get_mut(&pool)
            .filter(|state| !state.shutdown)
            .ok_or(STATUS_INVALID_PARAMETER)
    }

    /// `tp_threadpool_lock`: the requested or default pool, with at least one worker, gains
    /// an object.
    fn lock_pool(&mut self, requested: usize, host: &mut impl Host) -> Result<usize, u32> {
        let pool = if requested != 0 {
            requested
        } else {
            if self.default_pool == 0 {
                let (pool, stack) = host.allocate_default_pool()?;
                self.alloc_pool(pool, stack);
                self.default_pool = pool;
            }
            self.default_pool
        };
        let state = self.live_pool(pool)?;
        if state.num_workers == 0 {
            let status = state.start_worker(pool, host);
            if status != STATUS_SUCCESS {
                return Err(status);
            }
        }
        state.refcount += 1;
        state.objcount += 1;
        Ok(pool)
    }

    /// `tp_threadpool_unlock`.
    fn unlock_pool(&mut self, pool: usize, host: &mut impl Host) {
        self.pools.get_mut(&pool).unwrap().objcount -= 1;
        self.release_pool_ref(pool, host);
    }

    /// `tp_object_submit`: grow the pool if every worker is busy, else wake one. A wait counts
    /// each `signaled` submission so its callback reports `WAIT_OBJECT_0`.
    fn submit(&mut self, object: usize, signaled: bool, host: &mut impl Host) {
        let entry = self.objects.get_mut(&object).unwrap();
        let pool = entry.pool;
        let state = self.pools.get_mut(&pool).unwrap();
        let mut started = false;
        if state.num_busy_workers >= state.num_workers && state.num_workers < state.max_workers {
            started = state.start_worker(pool, host) == STATUS_SUCCESS;
        }
        entry.refcount += 1;
        entry.pending += 1;
        if let (Detail::Wait(wait), true) = (&mut entry.detail, signaled) {
            wait.signaled += 1;
        }
        if entry.pending == 1 {
            state.num_busy_workers += 1;
            state.queues[entry.priority as usize].push_back(object);
        }
        if !started {
            host.wake_worker(pool);
        }
    }

    /// `tp_object_release`: the last reference leaves the group and pool, drops the race DLL
    /// and frees the header.
    fn release_ref(&mut self, object: usize, host: &mut impl Host) {
        let state = self.objects.get_mut(&object).unwrap();
        state.refcount -= 1;
        if state.refcount != 0 {
            return;
        }
        let state = self.objects.remove(&object).unwrap();
        debug_assert!(state.shutdown && state.pending == 0 && state.running == 0);
        if state.group != 0 {
            if state.is_group_member {
                let group = self.groups.get_mut(&state.group).unwrap();
                group.members.retain(|&member| member != object);
            }
            self.release_group_ref(state.group, host);
        }
        if let Detail::Wait(wait) = &state.detail {
            if wait.duplicate != 0 {
                host.close_handle(wait.duplicate);
            }
        }
        self.unlock_pool(state.pool, host);
        if state.race_dll != 0 {
            host.unload_dll(state.race_dll);
        }
        host.free(Freed::Object(object));
    }

    fn release_pool_ref(&mut self, pool: usize, host: &mut impl Host) {
        let state = self.pools.get_mut(&pool).unwrap();
        state.refcount -= 1;
        if state.refcount == 0 {
            self.pools.remove(&pool);
            host.free(Freed::Pool(pool));
        }
    }
}
