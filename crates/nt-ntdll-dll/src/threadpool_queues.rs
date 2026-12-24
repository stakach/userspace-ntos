//! Timer, wait and I/O-completion thread-pool objects, after Wine's `threadpool.c` queues:
//!
//! - one timer-queue thread waits on an absolute and a relative NT notification timer, each
//!   armed (`NtSetTimer`) for its list's next due time;
//! - each wait bucket's thread waits with `NtWaitForMultipleObjects` on up to
//!   `MAXIMUM_WAIT_OBJECTS - 1` duplicated handles plus its synchronization update event;
//! - one I/O-queue thread removes packets from the process completion port that each
//!   `TpAllocIoCompletion` binds its file to with `NtSetInformationFile(FileCompletionInformation)`.
//!
//! The queue threads only decide what is due; every callback runs on a pool worker.

use core::ffi::c_void;
use core::ptr::addr_of_mut;

use nt_ntdll::rtl::threadpool::{
    IoCompletion, Kind, StackInformation, STATUS_SUCCESS, STATUS_TIMEOUT, WORKER_TIMEOUT_MS,
};
use nt_ntdll::trap_stubs as nt;

use crate::threadpool::{
    alloc_object, enter, leave, locked, locked_or_raise, sleep, start_thread, state,
    wait_for_object, NativeHost, NT_CURRENT_PROCESS,
};

const ALL_ACCESS: u64 = 0x001F_0003;
const NOTIFICATION_TIMER: u64 = 0;
const SYNCHRONIZATION_EVENT: u64 = 1;
const WAIT_ANY: u64 = 1;
const DUPLICATE_SAME_ACCESS: u64 = 2;
const FILE_COMPLETION_INFORMATION: u64 = 30;

/// The timer queue's absolute and relative NT timers; guarded by the pool lock.
static mut TIMERS: [usize; 2] = [0; 2];
/// The condition variable the idle I/O-queue thread sleeps on.
static mut IO_UPDATE: usize = 0;

fn null_or<T>(value: &Option<T>) -> u64 {
    value.as_ref().map_or(0, |value| value as *const T as u64)
}

pub(crate) fn system_time() -> u64 {
    let mut now = 0u64;
    let _ = unsafe { nt::nt_query_system_time(&mut now as *mut u64 as u64) };
    now
}

/// The performance counter in 100 ns units, the clock relative NT timeouts count against.
pub(crate) fn monotonic_time() -> u64 {
    let (mut counter, mut frequency) = (0u64, 0u64);
    let _ = unsafe {
        nt::nt_query_performance_counter(
            &mut counter as *mut u64 as u64,
            &mut frequency as *mut u64 as u64,
        )
    };
    if frequency == 0 {
        return counter;
    }
    (u128::from(counter) * 10_000_000 / u128::from(frequency)) as u64
}

pub(crate) fn duplicate_handle(handle: usize) -> Option<usize> {
    let mut duplicate = 0u64;
    let status = unsafe {
        nt::nt_duplicate_object(
            NT_CURRENT_PROCESS as u64,
            handle as u64,
            NT_CURRENT_PROCESS as u64,
            &mut duplicate as *mut u64 as u64,
            0,
            0,
            DUPLICATE_SAME_ACCESS,
        )
    } as u32;
    (status == STATUS_SUCCESS).then_some(duplicate as usize)
}

fn close(handle: usize) {
    let _ = unsafe { nt::nt_close(handle as u64) };
}

fn exit_thread() -> ! {
    unsafe { crate::exports::rtl_exit_user_thread(0) };
    loop {
        core::hint::spin_loop();
    }
}

/// `tp_timerqueue_lock`'s first-timer path: two notification timers and the queue thread.
pub(crate) fn start_timer_queue() -> u32 {
    let mut timers = [0u64; 2];
    for index in 0..2 {
        let status = unsafe {
            nt::nt_create_timer(
                &mut timers[index] as *mut u64 as u64,
                ALL_ACCESS,
                0,
                NOTIFICATION_TIMER,
            )
        } as u32;
        if status != STATUS_SUCCESS {
            timers[..index]
                .iter()
                .for_each(|&timer| close(timer as usize));
            return status;
        }
    }
    // The thread arms these under the pool lock this caller holds.
    unsafe { *addr_of_mut!(TIMERS) = timers.map(|timer| timer as usize) };
    let status = start_thread(timer_queue_proc, 0, StackInformation::default());
    if status != STATUS_SUCCESS {
        core::mem::take(unsafe { &mut *addr_of_mut!(TIMERS) })
            .into_iter()
            .for_each(close);
    }
    status
}

/// `update_timers`: `absolute` is a system time, `relative` an NT relative interval.
pub(crate) fn arm_timer_queue(absolute: u64, relative: i64) {
    let timers = unsafe { *addr_of_mut!(TIMERS) };
    for (timer, due) in timers.into_iter().zip([absolute as i64, relative]) {
        let _ = unsafe { nt::nt_set_timer(timer as u64, &due as *const i64 as u64, 0, 0, 0, 0, 0) };
    }
}

/// `timerqueue_thread_proc`.
unsafe extern "system" fn timer_queue_proc(_parameter: *mut c_void) -> u32 {
    enter();
    loop {
        state().run_timer_queue(&mut NativeHost);
        leave();
        let timers = unsafe { *addr_of_mut!(TIMERS) }.map(|timer| timer as u64);
        let _ =
            unsafe { nt::nt_wait_for_multiple_objects(2, timers.as_ptr() as u64, WAIT_ANY, 0, 0) };
        enter();
        if state().timer_queue_exit() {
            break;
        }
    }
    let timers = core::mem::take(unsafe { &mut *addr_of_mut!(TIMERS) });
    timers.into_iter().for_each(close);
    leave();
    exit_thread()
}

/// `tp_waitqueue_lock`'s new-bucket path: the update event and the bucket thread.
pub(crate) fn start_wait_bucket(bucket: usize) -> Result<usize, u32> {
    let mut event = 0u64;
    let status = unsafe {
        nt::nt_create_event(
            &mut event as *mut u64 as u64,
            ALL_ACCESS,
            0,
            SYNCHRONIZATION_EVENT,
            0,
        )
    } as u32;
    if status != STATUS_SUCCESS {
        return Err(status);
    }
    let status = start_thread(wait_bucket_proc, bucket, StackInformation::default());
    if status != STATUS_SUCCESS {
        close(event as usize);
        return Err(status);
    }
    Ok(event as usize)
}

/// `waitqueue_thread_proc`.
unsafe extern "system" fn wait_bucket_proc(parameter: *mut c_void) -> u32 {
    let bucket = parameter as usize;
    enter();
    loop {
        let plan = state().prepare_wait(bucket, &mut NativeHost);
        leave();
        let status = unsafe {
            nt::nt_wait_for_multiple_objects(
                plan.handles.len() as u64,
                plan.handles.as_ptr() as u64,
                WAIT_ANY,
                0,
                null_or(&plan.timeout),
            )
        } as u32;
        enter();
        if let Some(update_event) = state().complete_wait(plan, status, &mut NativeHost) {
            leave();
            close(update_event);
            exit_thread();
        }
    }
}

pub(crate) fn create_io_port() -> Result<usize, u32> {
    let mut port = 0u64;
    let status =
        unsafe { nt::nt_create_io_completion(&mut port as *mut u64 as u64, ALL_ACCESS, 0, 0) }
            as u32;
    if status != STATUS_SUCCESS {
        return Err(status);
    }
    Ok(port as usize)
}

pub(crate) fn start_io_queue() -> u32 {
    start_thread(io_queue_proc, 0, StackInformation::default())
}

/// `FILE_COMPLETION_INFORMATION`: the port and the key its packets carry.
pub(crate) fn bind_io_completion(file: usize, port: usize, key: usize) -> u32 {
    let information = [port as u64, key as u64];
    let mut iosb = [0u64; 2];
    unsafe {
        nt::nt_set_information_file(
            file as u64,
            iosb.as_mut_ptr() as u64,
            information.as_ptr() as u64,
            core::mem::size_of_val(&information) as u64,
            FILE_COMPLETION_INFORMATION,
        ) as u32
    }
}

pub(crate) fn wake_io_queue() {
    unsafe { crate::srw_lock::rtl_wake_condition_variable(addr_of_mut!(IO_UPDATE).cast()) };
}

/// `ioqueue_thread_proc`.
unsafe extern "system" fn io_queue_proc(_parameter: *mut c_void) -> u32 {
    enter();
    loop {
        let port = state().io_port();
        leave();
        let (mut key, mut overlapped, mut iosb) = (0u64, 0u64, [0u64; 2]);
        let status = unsafe {
            nt::nt_remove_io_completion(
                port as u64,
                &mut key as *mut u64 as u64,
                &mut overlapped as *mut u64 as u64,
                iosb.as_mut_ptr() as u64,
                0,
            )
        } as u32;
        enter();
        if status == STATUS_SUCCESS {
            let completion = IoCompletion {
                overlapped: overlapped as usize,
                status: iosb[0] as u32,
                information: iosb[1] as usize,
            };
            state().io_packet(key as usize, completion, &mut NativeHost);
        }
        if state().io_queue_idle() {
            let timeout = -i64::from(WORKER_TIMEOUT_MS) * 10_000;
            let status = sleep(addr_of_mut!(IO_UPDATE), Some(timeout));
            if status == STATUS_TIMEOUT && state().io_queue_exit() {
                break;
            }
        }
    }
    leave();
    exit_thread()
}

/// # Safety
/// `out` is writable; `callback` is a TP_TIMER_CALLBACK; `environment` is null or a readable
/// V1/V3 callback environment.
#[export_name = "TpAllocTimer"]
pub unsafe extern "system" fn tp_alloc_timer(
    out: *mut *mut c_void,
    callback: *mut c_void,
    context: *mut c_void,
    environment: *const c_void,
) -> u32 {
    unsafe {
        alloc_object(
            out,
            callback,
            environment,
            |tp, timer, environment, host| {
                tp.create(
                    timer,
                    Kind::Timer,
                    callback as usize,
                    context as usize,
                    environment,
                    host,
                )
            },
        )
    }
}

/// # Safety
/// `timer` is a live TP_TIMER; `due_time` is null or a readable NT time.
#[export_name = "TpSetTimer"]
pub unsafe extern "system" fn tp_set_timer(
    timer: *mut c_void,
    due_time: *const i64,
    period: u32,
    window: u32,
) {
    let due = (!due_time.is_null()).then(|| unsafe { due_time.read_unaligned() });
    locked_or_raise(|tp, host| tp.set_timer(timer as usize, due, period, window, host));
}

/// # Safety
/// `timer` is a live TP_TIMER.
#[export_name = "TpIsTimerSet"]
pub unsafe extern "system" fn tp_is_timer_set(timer: *mut c_void) -> u32 {
    match locked(|tp, _| tp.is_timer_set(timer as usize)) {
        Ok(set) => u32::from(set),
        Err(status) => crate::threadpool::raise(status),
    }
}

/// # Safety
/// `timer` is a live TP_TIMER the caller keeps until this returns.
#[export_name = "TpWaitForTimer"]
pub unsafe extern "system" fn tp_wait_for_timer(timer: *mut c_void, cancel_pending: u32) {
    wait_for_object(timer as usize, cancel_pending);
}

/// # Safety
/// `timer` is a live TP_TIMER, not used again.
#[export_name = "TpReleaseTimer"]
pub unsafe extern "system" fn tp_release_timer(timer: *mut c_void) {
    locked_or_raise(|tp, host| tp.release(timer as usize, host));
}

/// # Safety
/// `out` is writable; `callback` is a TP_WAIT_CALLBACK; `environment` is null or a readable
/// V1/V3 callback environment.
#[export_name = "TpAllocWait"]
pub unsafe extern "system" fn tp_alloc_wait(
    out: *mut *mut c_void,
    callback: *mut c_void,
    context: *mut c_void,
    environment: *const c_void,
) -> u32 {
    unsafe {
        alloc_object(out, callback, environment, |tp, wait, environment, host| {
            tp.create(
                wait,
                Kind::Wait,
                callback as usize,
                context as usize,
                environment,
                host,
            )
        })
    }
}

/// # Safety
/// `wait` is a live TP_WAIT; `timeout` is null or a readable NT time.
#[export_name = "TpSetWait"]
pub unsafe extern "system" fn tp_set_wait(
    wait: *mut c_void,
    handle: *mut c_void,
    timeout: *const i64,
) {
    // The timeout is only read when there is a handle to wait for.
    let timeout =
        (!handle.is_null() && !timeout.is_null()).then(|| unsafe { timeout.read_unaligned() });
    locked_or_raise(|tp, host| tp.set_wait(wait as usize, handle as usize, timeout, host));
}

/// # Safety
/// `wait` is a live TP_WAIT the caller keeps until this returns.
#[export_name = "TpWaitForWait"]
pub unsafe extern "system" fn tp_wait_for_wait(wait: *mut c_void, cancel_pending: u32) {
    wait_for_object(wait as usize, cancel_pending);
}

/// # Safety
/// `wait` is a live TP_WAIT, not used again.
#[export_name = "TpReleaseWait"]
pub unsafe extern "system" fn tp_release_wait(wait: *mut c_void) {
    locked_or_raise(|tp, host| tp.release(wait as usize, host));
}

/// # Safety
/// `out` is writable; `file` is an open file handle; `callback` is a TP_IO_CALLBACK;
/// `environment` is null or a readable V1/V3 callback environment.
#[export_name = "TpAllocIoCompletion"]
pub unsafe extern "system" fn tp_alloc_io_completion(
    out: *mut *mut c_void,
    file: *mut c_void,
    callback: *mut c_void,
    context: *mut c_void,
    environment: *const c_void,
) -> u32 {
    unsafe {
        alloc_object(out, callback, environment, |tp, io, environment, host| {
            tp.create_io(
                io,
                file as usize,
                callback as usize,
                context as usize,
                environment,
                host,
            )
        })
    }
}

/// # Safety
/// `io` is a live TP_IO.
#[export_name = "TpStartAsyncIoOperation"]
pub unsafe extern "system" fn tp_start_async_io_operation(io: *mut c_void) {
    locked_or_raise(|tp, _| tp.start_async_io(io as usize));
}

/// # Safety
/// `io` is a live TP_IO with a started operation that will post no packet.
#[export_name = "TpCancelAsyncIoOperation"]
pub unsafe extern "system" fn tp_cancel_async_io_operation(io: *mut c_void) {
    locked_or_raise(|tp, host| tp.cancel_async_io(io as usize, host));
}

/// # Safety
/// `io` is a live TP_IO the caller keeps until this returns.
#[export_name = "TpWaitForIoCompletion"]
pub unsafe extern "system" fn tp_wait_for_io_completion(io: *mut c_void, cancel_pending: u32) {
    wait_for_object(io as usize, cancel_pending);
}

/// # Safety
/// `io` is a live TP_IO, not used again.
#[export_name = "TpReleaseIoCompletion"]
pub unsafe extern "system" fn tp_release_io_completion(io: *mut c_void) {
    locked_or_raise(|tp, host| tp.release_io(io as usize, host));
}

#[used]
pub static THREADPOOL_QUEUES_EXPORT_ANCHOR_FN: unsafe extern "C" fn() =
    threadpool_queues_export_anchor;

/// Linker retention anchor; never called.
///
/// # Safety
/// Stored only in a `#[used]` static.
pub unsafe extern "C" fn threadpool_queues_export_anchor() {
    core::hint::black_box([
        tp_alloc_timer as *const () as usize,
        tp_set_timer as *const () as usize,
        tp_is_timer_set as *const () as usize,
        tp_wait_for_timer as *const () as usize,
        tp_release_timer as *const () as usize,
        tp_alloc_wait as *const () as usize,
        tp_set_wait as *const () as usize,
        tp_wait_for_wait as *const () as usize,
        tp_release_wait as *const () as usize,
        tp_alloc_io_completion as *const () as usize,
        tp_start_async_io_operation as *const () as usize,
        tp_cancel_async_io_operation as *const () as usize,
        tp_wait_for_io_completion as *const () as usize,
        tp_release_io_completion as *const () as usize,
    ]);
}
