//! Timer queues and registered waits: the threads and system calls around the models of
//! `nt-rtl-timer-wait`.
//!
//! The first wait thread also serves the timers. Each one waits for the registered waits of its
//! group and for its own wake event; callbacks run on the worker threads of the pool.

use super::*;
use core::sync::atomic::AtomicPtr;
use nt_rtl_timer_wait::{
    registered_wait::{
        earlier, Cleanup, Dispatch, Outcome, RegisteredWaits, WaitResult, WaitSet, WaitSpec, Work,
    },
    timer::{CallbackTicket, CompletionEvents, DispatchKind, Next, Refusal, TimerQueues, TimerSpec},
    CompletionMode, DeletePlan, Full, SlotTable, STATUS_INVALID_PARAMETER, STATUS_NO_MEMORY,
};
use nt_rtl_work_item::{nt_success, WorkItemFlags};

const SSN_NT_QUERY_SYSTEM_TIME: u32 = 182;
const SSN_NT_WAIT_FOR_MULTIPLE_OBJECTS: u32 = 280;
const SSN_NT_WAIT_FOR_SINGLE_OBJECT: u32 = 281;
const WAIT_ANY: u64 = 1;
const STATUS_INSUFFICIENT_RESOURCES: u32 = 0xC000_009A;
const STATUS_CANT_WAIT: u32 = 0xC000_00D8;

static TIMERS: ProcessLock<TimerQueues> = ProcessLock::new(TimerQueues::new());
static WAITS: ProcessLock<RegisteredWaits> = ProcessLock::new(RegisteredWaits::new());

/// A thread that serves one group of registered waits. It lives as long as the process.
struct WaitThread {
    group: usize,
    state: AtomicU32,
    tid: AtomicU64,
    wake_event: AtomicU64,
    /// The thread of the next group.
    next: AtomicPtr<WaitThread>,
}

/// The thread of the first group and of the timers.
static SCHEDULER: WaitThread = WaitThread::new(0);

impl WaitThread {
    const fn new(group: usize) -> Self {
        Self {
            group,
            state: AtomicU32::new(WORKER_STOPPED),
            tid: AtomicU64::new(0),
            wake_event: AtomicU64::new(0),
            next: AtomicPtr::new(core::ptr::null_mut()),
        }
    }

    fn all() -> impl Iterator<Item = &'static Self> {
        // SAFETY: a record of the chain is complete before it joins, and it is never freed.
        core::iter::successors(Some(&SCHEDULER), |thread| unsafe {
            thread.next.load(Ordering::Acquire).as_ref()
        })
    }

    /// The record of the `group`'s thread, which is made if it is the first use of the group.
    fn of_group(group: usize) -> Option<&'static Self> {
        loop {
            let mut last = &SCHEDULER;
            for thread in Self::all() {
                if thread.group == group {
                    return Some(thread);
                }
                last = thread;
            }
            // SAFETY: the allocation has the size and alignment of a record, and only this thread
            // knows it until the exchange succeeds.
            unsafe {
                let record = crate::process_heap_alloc(size_of::<Self>()).cast::<Self>();
                if record.is_null() {
                    return None;
                }
                record.write(Self::new(last.group + 1));
                if last.next
                    .compare_exchange(
                        core::ptr::null_mut(),
                        record,
                        Ordering::AcqRel,
                        Ordering::Acquire,
                    )
                    .is_err()
                {
                    crate::process_heap_free(record.cast());
                }
            }
        }
    }

    fn wake(&self) {
        // SAFETY: the event lives as long as the thread; before that it is no handle at all.
        unsafe { set_event(self.wake_event.load(Ordering::Acquire)) };
    }

    /// Start the thread if it does not run yet.
    unsafe fn start(&'static self) -> u32 {
        loop {
            match self.state.compare_exchange(
                WORKER_STOPPED,
                WORKER_STARTING,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => break,
                Err(WORKER_ALIVE) => return STATUS_SUCCESS_U32,
                Err(_) => {
                    let _ = unsafe { work_pool_delay(-10_000) };
                }
            }
        }
        let status = unsafe { self.start_once() };
        let state = if nt_success(status) { WORKER_ALIVE } else { WORKER_STOPPED };
        self.state.store(state, Ordering::Release);
        status
    }

    unsafe fn start_once(&'static self) -> u32 {
        if self.wake_event.load(Ordering::Acquire) == 0 {
            match unsafe { rtl_async_create_event(SYNCHRONIZATION_EVENT) } {
                Ok(event) => self.wake_event.store(event, Ordering::Release),
                Err(status) => return status,
            }
        }
        let start =
            WaitThreadStart { latch: nt_rtl_work_item::WorkerStartLatch::new(), thread: self };
        let parameter = core::ptr::from_ref(&start).cast_mut().cast();
        unsafe { drive_pool_worker_start(rtlp_worker_thread, parameter, &start.latch) }
    }
}

/// The parameter of a new wait thread. It is on the stack of the starter until the latch is set.
struct WaitThreadStart {
    latch: nt_rtl_work_item::WorkerStartLatch,
    thread: &'static WaitThread,
}

pub(super) unsafe fn reset_for_new_process() {
    unsafe {
        TIMERS.reset(TimerQueues::new());
        WAITS.reset(RegisteredWaits::new());
    }
    SCHEDULER.state.store(WORKER_STOPPED, Ordering::Release);
    SCHEDULER.tid.store(0, Ordering::Release);
    SCHEDULER.wake_event.store(0, Ordering::Release);
    SCHEDULER.next.store(core::ptr::null_mut(), Ordering::Release);
}

/// Call `make` until its table has room, which is allocated without the lock.
fn with_room<M, T, R>(
    lock: &ProcessLock<M>,
    table: fn(&mut M) -> &mut SlotTable<T>,
    mut make: impl FnMut(&mut M) -> Result<R, Refusal>,
) -> Result<R, u32> {
    loop {
        let full = match make(&mut lock.lock()) {
            Ok(made) => return Ok(made),
            Err(Refusal::Status(status)) => return Err(status),
            Err(Refusal::Full(full)) => full,
        };
        let room = Full::allocate(full).ok_or(STATUS_NO_MEMORY)?;
        let unused = table(&mut lock.lock()).add_room(room);
        drop(unused);
    }
}

pub(super) unsafe fn set_event(handle: u64) {
    if handle != 0 {
        let _ = unsafe { nt_ntdll::trap_stubs::nt_set_event(handle, 0) };
    }
}

fn relative_timeout(milliseconds: u32) -> i64 {
    i64::from(milliseconds) * -10_000
}

unsafe fn wait_for_object(handle: u64, timeout_ms: Option<u32>) -> u32 {
    let timeout = timeout_ms.map(relative_timeout);
    unsafe {
        syscall4(
            SSN_NT_WAIT_FOR_SINGLE_OBJECT,
            handle,
            0,
            timeout.as_ref().map_or(0, |timeout| core::ptr::from_ref(timeout) as u64),
            0,
        ) as u32
    }
}

unsafe fn wait_for_set(set: &WaitSet, timeout_ms: Option<u32>) -> WaitResult {
    let timeout = timeout_ms.map(relative_timeout);
    let status = unsafe {
        syscall6(
            SSN_NT_WAIT_FOR_MULTIPLE_OBJECTS,
            set.handles().len() as u64,
            set.handles().as_ptr() as u64,
            WAIT_ANY,
            set.alertable.into(),
            timeout.as_ref().map_or(0, |timeout| core::ptr::from_ref(timeout) as u64),
            0,
        ) as u32
    };
    set.result(status)
}

unsafe fn now_ms() -> u64 {
    let mut time_100ns = 0i64;
    let status = unsafe {
        syscall4(SSN_NT_QUERY_SYSTEM_TIME, core::ptr::addr_of_mut!(time_100ns) as u64, 0, 0, 0)
    };
    if nt_success(status as u32) { time_100ns.max(0) as u64 / 10_000 } else { 0 }
}

/// Whether the current thread runs callbacks. Waiting for one there could wait for itself.
unsafe fn on_callback_thread() -> bool {
    let current = unsafe { rtl_async_current_tid() };
    WaitThread::all().map(|thread| &thread.tid).chain(&RTL_COMPLETION_WORKER_TIDS)
        .any(|tid| tid.load(Ordering::Acquire) == current)
}

unsafe fn start_scheduler() -> u32 {
    let status = unsafe { initialize_work_pool() };
    if nt_success(status) { unsafe { SCHEDULER.start() } } else { status }
}

/// What the completion event of a delete call asks for, and the event to wait for.
unsafe fn completion_mode(completion_event: u64) -> Result<(CompletionMode, Option<u64>), u32> {
    Ok(match completion_event {
        0 => (CompletionMode::Async, None),
        u64::MAX => {
            let event = unsafe { rtl_async_create_event(SYNCHRONIZATION_EVENT) }?;
            (CompletionMode::Synchronous(event), Some(event))
        }
        event => (CompletionMode::Event(event), None),
    })
}

/// Signal or wait as the `plan` of a deletion says, and return the status of the call.
unsafe fn complete_deletion(plan: Result<DeletePlan, u32>, internal_event: Option<u64>) -> u32 {
    let status = match plan {
        Ok(plan) => {
            unsafe { set_event(plan.signal_event.unwrap_or(0)) };
            let waited = plan.wait_event.map_or(0, |event| unsafe { wait_for_object(event, None) });
            if nt_success(waited) { plan.status } else { waited }
        }
        Err(status) => status,
    };
    unsafe { rtl_async_close(internal_event.unwrap_or(0)) };
    status
}

pub unsafe fn rtl_create_timer_queue(timer_queue: *mut u64) -> u32 {
    if timer_queue.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let status = unsafe { start_scheduler() };
    if !nt_success(status) {
        return status;
    }
    let made = with_room(&TIMERS, TimerQueues::queue_table, |timers| {
        timers.create_queue().map_err(Refusal::Full)
    });
    match made {
        Ok(queue) => {
            unsafe { timer_queue.write(queue) };
            STATUS_SUCCESS_U32
        }
        Err(status) => status,
    }
}

pub unsafe fn rtl_create_timer(
    timer_queue: u64,
    timer: *mut u64,
    callback: u64,
    context: u64,
    due_ms: u32,
    period_ms: u32,
    flags: u32,
) -> u32 {
    if timer.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let status = unsafe { start_scheduler() };
    if !nt_success(status) {
        return status;
    }
    let queue = match timer_queue {
        0 => with_room(&TIMERS, TimerQueues::queue_table, |timers| {
            timers.default_queue().map_err(Refusal::Full)
        }),
        queue => Ok(queue),
    };
    // A bad pointer must not fault under the lock.
    unsafe { timer.write_volatile(timer.read_volatile()) };
    let flags = WorkItemFlags::from_bits_retain(flags);
    let spec = TimerSpec { callback, context, due_ms, period_ms, flags };
    let now_ms = unsafe { now_ms() };
    let made = queue.and_then(|queue| {
        with_room(&TIMERS, TimerQueues::timer_table, |timers| {
            // The program must know the timer before its callback runs.
            timers.create_timer(queue, now_ms, spec)
                .inspect(|(token, _)| unsafe { timer.write(*token) })
        })
    });
    match made {
        Ok((_, wake)) => {
            if wake.0 {
                SCHEDULER.wake();
            }
            STATUS_SUCCESS_U32
        }
        Err(status) => status,
    }
}

pub unsafe fn rtl_update_timer(timer: u64, due_ms: u32, period_ms: u32) -> u32 {
    let now_ms = unsafe { now_ms() };
    let updated = TIMERS.lock().update_timer(timer, now_ms, due_ms, period_ms);
    match updated {
        Ok(wake) => {
            if wake.0 {
                SCHEDULER.wake();
            }
            STATUS_SUCCESS_U32
        }
        Err(status) => status,
    }
}

/// Delete a timer or a queue.
unsafe fn delete(
    token: u64,
    completion_event: u64,
    delete: fn(&mut TimerQueues, u64, CompletionMode) -> Result<DeletePlan, u32>,
) -> u32 {
    if completion_event == u64::MAX
        && unsafe { on_callback_thread() }
        && TIMERS.lock().has_callback(token)
    {
        return STATUS_CANT_WAIT;
    }
    let (mode, internal_event) = match unsafe { completion_mode(completion_event) } {
        Ok(mode) => mode,
        Err(status) => return status,
    };
    let plan = delete(&mut TIMERS.lock(), token, mode);
    unsafe { complete_deletion(plan, internal_event) }
}

pub unsafe fn rtl_delete_timer(timer: u64, completion_event: u64) -> u32 {
    unsafe { delete(timer, completion_event, TimerQueues::delete_timer) }
}

pub unsafe fn rtl_delete_timer_queue(timer_queue: u64, completion_event: u64) -> u32 {
    unsafe { delete(timer_queue, completion_event, TimerQueues::delete_queue) }
}

/// The token that the callback of a wait impersonates, or 0.
unsafe fn capture_token(flags: WorkItemFlags) -> Result<u64, u32> {
    if !flags.transfers_impersonation() {
        return Ok(0);
    }
    let mut token = 0u64;
    let status = unsafe {
        syscall4(
            SSN_NT_OPEN_THREAD_TOKEN,
            NT_CURRENT_THREAD,
            TOKEN_IMPERSONATE,
            1,
            core::ptr::addr_of_mut!(token) as u64,
        ) as u32
    };
    let capture = nt_rtl_work_item::normalize_token_capture(flags, status, token);
    if nt_success(capture.status()) { Ok(capture.token_handle()) } else { Err(capture.status()) }
}

pub unsafe fn rtl_register_wait(
    new_wait: *mut u64,
    object: u64,
    callback: u64,
    context: u64,
    timeout_ms: u32,
    flags: u32,
) -> u32 {
    if new_wait.is_null() || object == 0 || callback == 0 {
        return STATUS_INVALID_PARAMETER;
    }
    let flags = WorkItemFlags::from_bits_retain(flags);
    let mut status = unsafe { start_scheduler() };
    if nt_success(status) {
        status = unsafe { start_completion_worker_for(flags) };
    }
    if !nt_success(status) {
        return status;
    }
    let token = match unsafe { capture_token(flags) } {
        Ok(token) => token,
        Err(status) => return status,
    };
    let spec = WaitSpec { object, callback, context, timeout_ms, flags, token };
    let status = unsafe { register_wait(new_wait, spec) };
    if !nt_success(status) {
        unsafe { rtl_async_close(token) };
    }
    status
}

unsafe fn register_wait(new_wait: *mut u64, spec: WaitSpec) -> u32 {
    let reserved = with_room(&WAITS, RegisteredWaits::table, |waits| {
        waits.reserve(spec).map_err(Refusal::Full)
    });
    let (wait, group) = match reserved {
        Ok(reserved) => reserved,
        Err(status) => return status,
    };
    let Some(thread) = WaitThread::of_group(group) else {
        WAITS.lock().withdraw(wait);
        return STATUS_NO_MEMORY;
    };
    let mut status = unsafe { thread.start() };
    if nt_success(status) {
        // Check the object after everything else that can fail: success takes a synchronization
        // event or semaphore, and is the first signal of this wait.
        status = unsafe { wait_for_object(spec.object, Some(0)) };
    }
    if status != STATUS_SUCCESS_U32 && status != STATUS_TIMEOUT_U32 {
        WAITS.lock().withdraw(wait);
        return status;
    }
    unsafe { commit_completion_worker_persistent_floor_if_needed(spec.flags) };
    // The program must know the wait before its callback runs.
    unsafe { new_wait.write(wait) };
    let now_ms = unsafe { now_ms() };
    WAITS.lock().publish(wait, now_ms, status == STATUS_SUCCESS_U32);
    thread.wake();
    STATUS_SUCCESS_U32
}

pub unsafe fn rtl_deregister_wait(wait: u64, completion_event: u64) -> u32 {
    if completion_event == u64::MAX
        && unsafe { on_callback_thread() }
        && WAITS.lock().is_ended(wait) == Some(false)
    {
        return STATUS_CANT_WAIT;
    }
    let (mode, internal_event) = match unsafe { completion_mode(completion_event) } {
        Ok(mode) => mode,
        Err(status) => return status,
    };
    let (group, result) = {
        let mut waits = WAITS.lock();
        (waits.group_of(wait), waits.deregister(wait, mode))
    };
    let plan = result.map(|deregistration| {
        match deregistration.cleanup {
            Some(cleanup) => unsafe { clean_up(cleanup) },
            None => wake_group(group),
        }
        DeletePlan {
            status: deregistration.status,
            signal_event: None,
            // The cleanup signals it, now or later.
            wait_event: internal_event,
        }
    });
    unsafe { complete_deletion(plan, internal_event) }
}

fn wake_group(group: usize) {
    if let Some(thread) = WaitThread::all().nth(group) {
        thread.wake();
    }
}

unsafe fn clean_up(cleanup: Cleanup) {
    unsafe {
        rtl_async_close(cleanup.close_token);
        set_event(cleanup.signal_event.unwrap_or(0));
    }
}

type TimerCallback = unsafe extern "system" fn(*mut c_void, u8);

unsafe fn call(callback: u64, context: u64, timed_out: bool) {
    let callback: TimerCallback = unsafe { core::mem::transmute(callback as usize) };
    unsafe { callback(context as *mut c_void, timed_out.into()) };
}

/// Run `worker` with `packet` on a thread of the pool. Returns the packet if that fails.
unsafe fn queue_packet<T>(
    worker: unsafe extern "system" fn(*mut c_void),
    packet: T,
    flags: WorkItemFlags,
) -> Result<(), T> {
    unsafe {
        let address = crate::process_heap_alloc(size_of::<T>()).cast::<T>();
        if address.is_null() {
            return Err(packet);
        }
        address.write(packet);
        let status = rtl_queue_work_item(worker as usize as u64, address as u64, flags.bits());
        if nt_success(status) { Ok(()) } else { Err(take_packet(address.cast())) }
    }
}

unsafe fn take_packet<T>(address: *mut c_void) -> T {
    unsafe {
        let packet = address.cast::<T>().read();
        crate::process_heap_free(address.cast());
        packet
    }
}

struct TimerPacket {
    callback: u64,
    context: u64,
    ticket: CallbackTicket,
}

unsafe fn finish_timer_callback(ticket: CallbackTicket) {
    let events: CompletionEvents = TIMERS.lock().callback_finished(ticket);
    for event in events.into_iter().flatten() {
        unsafe { set_event(event) };
    }
}

unsafe extern "system" fn timer_callback_worker(context: *mut c_void) {
    unsafe {
        let TimerPacket { callback, context, ticket } = take_packet(context);
        call(callback, context, true);
        finish_timer_callback(ticket);
    }
}

unsafe fn run_wait_callback(dispatch: Dispatch) {
    let impersonates = dispatch.token != 0 && unsafe { impersonate(dispatch.token) };
    unsafe { call(dispatch.callback, dispatch.context, dispatch.timed_out) };
    if impersonates {
        unsafe { impersonate(0) };
    }
}

unsafe fn impersonate(token: u64) -> bool {
    let status = unsafe {
        syscall4(
            SSN_NT_SET_INFORMATION_THREAD,
            NT_CURRENT_THREAD,
            THREAD_IMPERSONATION_TOKEN,
            core::ptr::addr_of!(token) as u64,
            size_of::<u64>() as u64,
        )
    };
    nt_success(status as u32)
}

unsafe extern "system" fn wait_callback_worker(context: *mut c_void) {
    let dispatch: Dispatch = unsafe { take_packet(context) };
    unsafe { run_wait_callback(dispatch) };
    let now_ms = unsafe { now_ms() };
    let (group, cleanup) = {
        let mut waits = WAITS.lock();
        (waits.group_of(dispatch.wait), waits.callback_finished(dispatch.wait, now_ms))
    };
    match cleanup {
        Some(cleanup) => unsafe { clean_up(cleanup) },
        None => wake_group(group),
    }
}

/// Do the work of the thread's waits before it waits again.
unsafe fn serve_waits(thread: &WaitThread) {
    loop {
        let work = WAITS.lock().next_work(thread.group);
        let dispatch = match work {
            None => return,
            Some(Work::Cleanup(cleanup)) => {
                unsafe { clean_up(cleanup) };
                continue;
            }
            Some(Work::Dispatch(dispatch)) => dispatch,
        };
        if unsafe { queue_packet(wait_callback_worker, dispatch, dispatch.flags) }.is_err() {
            let (again, cleanup) = WAITS.lock().dispatch_failed(dispatch.wait);
            unsafe {
                cleanup.into_iter().for_each(|cleanup| clean_up(cleanup));
                if again {
                    rtl_async_backoff();
                }
            }
        }
    }
}

/// Run the timers that are due. Returns how long the thread can sleep.
unsafe fn serve_timers() -> Option<u32> {
    loop {
        let now_ms = unsafe { now_ms() };
        let next = TIMERS.lock().next(now_ms);
        let dispatch = match next {
            Next::Sleep(timeout_ms) => return timeout_ms,
            Next::Dispatch(dispatch) => dispatch,
        };
        let packet = TimerPacket {
            callback: dispatch.callback,
            context: dispatch.context,
            ticket: dispatch.ticket,
        };
        let finished = match dispatch.kind {
            DispatchKind::Inline => {
                unsafe { call(packet.callback, packet.context, true) };
                Err(packet)
            }
            DispatchKind::QueueWork(flags) => {
                unsafe { queue_packet(timer_callback_worker, packet, flags) }
            }
        };
        if let Err(packet) = finished {
            unsafe { finish_timer_callback(packet.ticket) };
        }
    }
}

/// Find the objects that made the whole system call fail. Returns whether there was any.
unsafe fn check_each_wait(set: &WaitSet) -> bool {
    let mut found = false;
    for (wait, object) in set.waits() {
        let outcome = match unsafe { wait_for_object(object, Some(0)) } {
            STATUS_SUCCESS_U32 => Outcome::Object,
            STATUS_TIMEOUT_U32 => continue,
            _ => Outcome::Failed,
        };
        found |= WAITS.lock().observe(wait, outcome);
    }
    found
}

pub unsafe extern "system" fn rtlp_worker_thread(parameter: *mut c_void) -> u32 {
    // SAFETY: the starter keeps the parameter until the latch is set.
    let Some(start) = (unsafe { parameter.cast::<WaitThreadStart>().as_ref() }) else {
        unsafe { terminate_current_pool_thread(STATUS_INVALID_PARAMETER) };
    };
    let thread = start.thread;
    thread.tid.store(unsafe { rtl_async_current_tid() }, Ordering::Release);
    start.latch.acknowledge();

    let wake_event = thread.wake_event.load(Ordering::Acquire);
    loop {
        unsafe { serve_waits(thread) };
        let timer_timeout =
            if thread.group == 0 { unsafe { serve_timers() } } else { None };
        let set = {
            let now_ms = unsafe { now_ms() };
            WAITS.lock().wait_set(thread.group, wake_event, now_ms)
        };
        match unsafe { wait_for_set(&set, earlier(timer_timeout, set.timeout_ms)) } {
            WaitResult::Wake | WaitResult::UserApc => {}
            WaitResult::Object(wait) => {
                WAITS.lock().observe(wait, Outcome::Object);
            }
            WaitResult::Timeout => {
                let now_ms = unsafe { now_ms() };
                WAITS.lock().expire(thread.group, now_ms);
            }
            WaitResult::Failed(status) => unsafe {
                if status == STATUS_INSUFFICIENT_RESOURCES || !check_each_wait(&set) {
                    rtl_async_backoff();
                }
            },
        }
    }
}
