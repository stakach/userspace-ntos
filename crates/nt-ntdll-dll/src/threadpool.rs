//! Thread-pool exports over [`nt_ntdll::rtl::threadpool`], in Wine's user-mode design: each pool
//! starts its own workers with `RtlCreateUserThread`, callbacks run outside the pool lock, and
//! waits sleep on condition variables until the bookkeeping reports the object finished. The
//! timer, wait and I/O queue threads and their exports are in [`crate::threadpool_queues`].
//!
//! One process-wide critical section guards the bookkeeping. Pools, objects and cleanup groups
//! are heap headers whose addresses are the opaque `TP_*` pointers; an object's first slot stays
//! free for the Win32 callback kernelbase stores there, as in Wine's `threadpool_object`.

use core::ffi::c_void;
use core::ptr::addr_of_mut;

use nt_ntdll::rtl::threadpool::{
    Callback, CallbackEnvironV1, CompletionOps, Environment, Freed, Host, Instance, Kind,
    StackInformation, Threadpool, STATUS_INVALID_PARAMETER, STATUS_SUCCESS, STATUS_TIMEOUT,
    WORKER_TIMEOUT_MS,
};

use crate::threadpool_queues as queues;

use crate::exports::{
    rtl_enter_critical_section, rtl_leave_critical_section, rtl_sleep_condition_variable_cs,
    LoaderCriticalSection,
};

const STATUS_NO_MEMORY: u32 = 0xC000_0017;
pub(crate) const NT_CURRENT_PROCESS: usize = usize::MAX;

type SimpleCallback = unsafe extern "system" fn(*mut c_void, *mut c_void);
/// `TP_WORK_CALLBACK` and `TP_TIMER_CALLBACK`.
type WorkCallback = unsafe extern "system" fn(*mut c_void, *mut c_void, *mut c_void);
type WaitCallback = unsafe extern "system" fn(*mut c_void, *mut c_void, *mut c_void, u32);
type IoCallback = unsafe extern "system" fn(
    *mut c_void,
    *mut c_void,
    *mut c_void,
    *mut IoStatusBlock,
    *mut c_void,
);
type GroupCancelCallback = unsafe extern "system" fn(*mut c_void, *mut c_void);

static mut LOCK: LoaderCriticalSection = LoaderCriticalSection::new();
static mut STATE: Threadpool = Threadpool::new();

/// `TP_POOL`: the condition variable idle workers sleep on.
#[repr(C)]
struct PoolHeader {
    update: usize,
}

/// `IO_STATUS_BLOCK` as an I/O callback receives it.
#[repr(C)]
struct IoStatusBlock {
    status: usize,
    information: usize,
}

/// Every `TP_*` object.
#[repr(C)]
struct ObjectHeader {
    win32_callback: usize,
    finished: usize,
}

/// `TP_CLEANUP_GROUP`.
#[repr(C)]
struct GroupHeader {
    reserved: usize,
}

pub(crate) fn enter() {
    unsafe { rtl_enter_critical_section(addr_of_mut!(LOCK).cast()) };
}

pub(crate) fn leave() {
    unsafe { rtl_leave_critical_section(addr_of_mut!(LOCK).cast()) };
}

/// The bookkeeping; only called between [`enter`] and [`leave`].
pub(crate) fn state() -> &'static mut Threadpool {
    unsafe { &mut *addr_of_mut!(STATE) }
}

/// Run `operation` on the bookkeeping under the lock.
pub(crate) fn locked<T>(operation: impl FnOnce(&mut Threadpool, &mut NativeHost) -> T) -> T {
    enter();
    let result = operation(state(), &mut NativeHost);
    leave();
    result
}

pub(crate) fn raise(status: u32) -> ! {
    unsafe { crate::exports::rtl_raise_status(status) };
    loop {
        core::hint::spin_loop();
    }
}

/// Sleep on `condition` with the pool lock held; returns the wait status.
pub(crate) fn sleep(condition: *mut usize, timeout: Option<i64>) -> u32 {
    let timeout = timeout
        .as_ref()
        .map_or(core::ptr::null(), |value| value as *const i64);
    unsafe { rtl_sleep_condition_variable_cs(condition.cast(), addr_of_mut!(LOCK).cast(), timeout) }
}

fn finished_condition(object: usize) -> *mut usize {
    unsafe { addr_of_mut!((*(object as *mut ObjectHeader)).finished) }
}

unsafe fn alloc_header<T>(header: T) -> usize {
    let allocation = unsafe { crate::process_heap_alloc(core::mem::size_of::<T>()) }.cast::<T>();
    if !allocation.is_null() {
        unsafe { allocation.write(header) };
    }
    allocation as usize
}

/// The process image's stack sizes, as Wine's `tp_threadpool_alloc` reads them.
fn image_stack() -> StackInformation {
    const PE32_PLUS: u16 = 0x20b;
    let peb: usize;
    unsafe {
        core::arch::asm!("mov {}, gs:[0x60]", out(reg) peb, options(nostack, preserves_flags, readonly));
        let image = *((peb + 0x10) as *const usize);
        let nt = crate::exports::rtl_image_nt_header(image as *mut c_void) as usize;
        if nt == 0 || *((nt + 0x18) as *const u16) != PE32_PLUS {
            return StackInformation::default();
        }
        StackInformation {
            reserve: *((nt + 0x18 + 0x48) as *const usize),
            commit: *((nt + 0x18 + 0x50) as *const usize),
        }
    }
}

/// Start a pool-internal thread running `procedure(parameter)` (`RtlCreateUserThread`).
pub(crate) fn start_thread(
    procedure: unsafe extern "system" fn(*mut c_void) -> u32,
    parameter: usize,
    stack: StackInformation,
) -> u32 {
    let mut thread: *mut c_void = core::ptr::null_mut();
    let status = unsafe {
        crate::exports::rtl_create_user_thread(
            NT_CURRENT_PROCESS as *mut c_void,
            core::ptr::null_mut(),
            0,
            0,
            stack.reserve,
            stack.commit,
            procedure as *mut c_void,
            parameter as *mut c_void,
            &mut thread,
            core::ptr::null_mut(),
        )
    };
    if status == STATUS_SUCCESS {
        let _ = unsafe { nt_ntdll::trap_stubs::nt_close(thread as u64) };
    }
    status
}

pub(crate) struct NativeHost;

impl Host for NativeHost {
    fn start_worker(&mut self, pool: usize, stack: StackInformation) -> u32 {
        start_thread(worker_proc, pool, stack)
    }

    fn allocate_default_pool(&mut self) -> Result<(usize, StackInformation), u32> {
        match unsafe { alloc_header(PoolHeader { update: 0 }) } {
            0 => Err(STATUS_NO_MEMORY),
            pool => Ok((pool, image_stack())),
        }
    }

    fn wake_worker(&mut self, pool: usize) {
        let update = unsafe { addr_of_mut!((*(pool as *mut PoolHeader)).update) };
        unsafe { crate::exports::rtl_wake_condition_variable(update.cast()) };
    }

    fn wake_waiters(&mut self, object: usize) {
        unsafe {
            crate::exports::rtl_wake_all_condition_variable(finished_condition(object).cast())
        };
    }

    fn add_ref_dll(&mut self, module: usize) {
        let _ = unsafe { crate::exports::ldr_add_ref_dll(0, module as *mut c_void) };
    }

    fn unload_dll(&mut self, module: usize) {
        let _ = unsafe { crate::exports::ldr_unload_dll(module as *mut c_void) };
    }

    fn free(&mut self, freed: Freed) {
        let (Freed::Pool(header) | Freed::Object(header) | Freed::Group(header)) = freed;
        let _ = unsafe { crate::process_heap_free(header as *mut u8) };
    }

    fn system_time(&mut self) -> u64 {
        queues::system_time()
    }

    fn monotonic_time(&mut self) -> u64 {
        queues::monotonic_time()
    }

    fn start_timer_queue(&mut self) -> u32 {
        queues::start_timer_queue()
    }

    fn arm_timer_queue(&mut self, absolute: u64, relative: i64) {
        queues::arm_timer_queue(absolute, relative);
    }

    fn start_wait_bucket(&mut self, bucket: usize) -> Result<usize, u32> {
        queues::start_wait_bucket(bucket)
    }

    fn set_event(&mut self, event: usize) {
        let _ = unsafe { nt_ntdll::trap_stubs::nt_set_event(event as u64, 0) };
    }

    fn duplicate_handle(&mut self, handle: usize) -> Option<usize> {
        queues::duplicate_handle(handle)
    }

    fn close_handle(&mut self, handle: usize) {
        let _ = unsafe { nt_ntdll::trap_stubs::nt_close(handle as u64) };
    }

    fn create_io_port(&mut self) -> Result<usize, u32> {
        queues::create_io_port()
    }

    fn start_io_queue(&mut self) -> u32 {
        queues::start_io_queue()
    }

    fn bind_io_completion(&mut self, file: usize, port: usize, key: usize) -> u32 {
        queues::bind_io_completion(file, port, key)
    }

    fn wake_io_queue(&mut self) {
        queues::wake_io_queue();
    }

    fn post_io_wakeup(&mut self, port: usize) {
        let _ = unsafe { nt_ntdll::trap_stubs::nt_set_io_completion(port as u64, 0, 0, 0, 0) };
    }
}

struct NativeCompletion;

impl CompletionOps for NativeCompletion {
    fn leave_critical_section(&mut self, critical_section: usize) {
        unsafe { rtl_leave_critical_section(critical_section as *mut c_void) };
    }

    fn release_mutant(&mut self, mutant: usize) -> u32 {
        unsafe { nt_ntdll::trap_stubs::nt_release_mutant(mutant as u64, 0) as u32 }
    }

    fn release_semaphore(&mut self, semaphore: usize, count: u32) -> u32 {
        unsafe {
            nt_ntdll::trap_stubs::nt_release_semaphore(semaphore as u64, u64::from(count), 0) as u32
        }
    }

    fn set_event(&mut self, event: usize) -> u32 {
        unsafe { nt_ntdll::trap_stubs::nt_set_event(event as u64, 0) as u32 }
    }

    fn unload_dll(&mut self, module: usize) {
        let _ = unsafe { crate::exports::ldr_unload_dll(module as *mut c_void) };
    }
}

/// Call the object's callback, then its finalization callback, with `instance`.
unsafe fn run_callback(callback: &Callback, instance: &mut Instance) {
    let instance = (instance as *mut Instance).cast::<c_void>();
    let userdata = callback.userdata as *mut c_void;
    unsafe {
        match callback.kind {
            Kind::Simple => {
                core::mem::transmute::<usize, SimpleCallback>(callback.callback)(instance, userdata)
            }
            Kind::Work | Kind::Timer => core::mem::transmute::<usize, WorkCallback>(
                callback.callback,
            )(
                instance, userdata, callback.object as *mut c_void
            ),
            Kind::Wait => core::mem::transmute::<usize, WaitCallback>(callback.callback)(
                instance,
                userdata,
                callback.object as *mut c_void,
                callback.wait_result,
            ),
            Kind::Io => {
                let mut iosb = IoStatusBlock {
                    status: callback.io.status as usize,
                    information: callback.io.information,
                };
                core::mem::transmute::<usize, IoCallback>(callback.callback)(
                    instance,
                    userdata,
                    callback.io.overlapped as *mut c_void,
                    &mut iosb,
                    callback.object as *mut c_void,
                )
            }
        }
        if callback.finalization_callback != 0 {
            core::mem::transmute::<usize, SimpleCallback>(callback.finalization_callback)(
                instance, userdata,
            );
        }
    }
}

/// `threadpool_worker_proc`.
unsafe extern "system" fn worker_proc(parameter: *mut c_void) -> u32 {
    let pool = parameter as usize;
    enter();
    loop {
        while let Some(callback) = state().next_callback(pool) {
            leave();
            let mut instance = Instance::new(
                callback.object,
                crate::current_thread_id(),
                callback.may_run_long,
            );
            unsafe { run_callback(&callback, &mut instance) };
            instance.actions.run(&mut NativeCompletion);
            enter();
            state().finish_callback(pool, &instance, &mut NativeHost);
        }
        if state().worker_may_exit(pool, false) {
            break;
        }
        let update = unsafe { addr_of_mut!((*(pool as *mut PoolHeader)).update) };
        let timeout = -i64::from(WORKER_TIMEOUT_MS) * 10_000;
        let status = sleep(update, Some(timeout));
        if state().worker_may_exit(pool, status == STATUS_TIMEOUT) {
            break;
        }
    }
    state().worker_exit(pool, &mut NativeHost);
    leave();
    unsafe { crate::exports::rtl_exit_user_thread(0) };
    loop {
        core::hint::spin_loop();
    }
}

/// Sleep until `object`'s callbacks finish (`tp_object_wait`).
pub(crate) fn wait_finished(object: usize, group_wait: bool) {
    while crate::exports::rtl_dll_shutdown_in_progress() == 0
        && !state().is_finished(object, group_wait)
    {
        sleep(finished_condition(object), None);
    }
}

/// Validate the environment, allocate a header and create the object in its pool with
/// `create(bookkeeping, header, environment, host)`.
pub(crate) unsafe fn create_object(
    callback: *mut c_void,
    environment: *const c_void,
    create: impl FnOnce(&mut Threadpool, usize, &Environment, &mut NativeHost) -> Result<(), u32>,
) -> Result<usize, u32> {
    if callback.is_null() {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let environment = unsafe { Environment::read(environment.cast::<CallbackEnvironV1>()) }?;
    let header = unsafe {
        alloc_header(ObjectHeader {
            win32_callback: 0,
            finished: 0,
        })
    };
    if header == 0 {
        return Err(STATUS_NO_MEMORY);
    }
    let created = locked(|tp, host| create(tp, header, &environment, host));
    if let Err(status) = created {
        let _ = unsafe { crate::process_heap_free(header as *mut u8) };
        return Err(status);
    }
    Ok(header)
}

/// A `TpAllocWork`/`TpAlloc*` body: clear `*out`, create the object, publish it.
pub(crate) unsafe fn alloc_object(
    out: *mut *mut c_void,
    callback: *mut c_void,
    environment: *const c_void,
    create: impl FnOnce(&mut Threadpool, usize, &Environment, &mut NativeHost) -> Result<(), u32>,
) -> u32 {
    if out.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    unsafe { *out = core::ptr::null_mut() };
    match unsafe { create_object(callback, environment, create) } {
        Ok(object) => {
            unsafe { *out = object as *mut c_void };
            STATUS_SUCCESS
        }
        Err(status) => status,
    }
}

/// A `TpWaitFor*` body: optionally cancel pending callbacks, then wait for the rest.
pub(crate) fn wait_for_object(object: usize, cancel_pending: u32) {
    enter();
    if cancel_pending != 0 {
        if let Err(status) = state().cancel(object, &mut NativeHost) {
            leave();
            raise(status);
        }
    }
    wait_finished(object, false);
    leave();
}

/// Run a void bookkeeping operation under the lock, raising its failure.
pub(crate) fn locked_or_raise(
    operation: impl FnOnce(&mut Threadpool, &mut NativeHost) -> Result<(), u32>,
) {
    if let Err(status) = locked(operation) {
        raise(status);
    }
}

fn status_of(result: Result<(), u32>) -> u32 {
    result.err().unwrap_or(STATUS_SUCCESS)
}

/// # Safety
/// `out` is writable.
#[export_name = "TpAllocPool"]
pub unsafe extern "system" fn tp_alloc_pool(out: *mut *mut c_void, _reserved: *mut c_void) -> u32 {
    if out.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let pool = unsafe { alloc_header(PoolHeader { update: 0 }) };
    if pool == 0 {
        return STATUS_NO_MEMORY;
    }
    let stack = image_stack();
    locked(|tp, _| tp.alloc_pool(pool, stack));
    unsafe { *out = pool as *mut c_void };
    STATUS_SUCCESS
}

/// # Safety
/// `pool` came from `TpAllocPool` and is not used again.
#[export_name = "TpReleasePool"]
pub unsafe extern "system" fn tp_release_pool(pool: *mut c_void) {
    if let Err(status) = locked(|tp, host| tp.release_pool(pool as usize, host)) {
        raise(status);
    }
}

/// # Safety
/// `pool` came from `TpAllocPool`.
#[export_name = "TpSetPoolMaxThreads"]
pub unsafe extern "system" fn tp_set_pool_max_threads(pool: *mut c_void, maximum: u32) {
    if let Err(status) = locked(|tp, _| tp.set_max_threads(pool as usize, maximum)) {
        raise(status);
    }
}

/// # Safety
/// `pool` came from `TpAllocPool`.
#[export_name = "TpSetPoolMinThreads"]
pub unsafe extern "system" fn tp_set_pool_min_threads(pool: *mut c_void, minimum: u32) -> u32 {
    match locked(|tp, host| tp.set_min_threads(pool as usize, minimum, host)) {
        Ok(started) => u32::from(started),
        Err(status) => raise(status),
    }
}

/// # Safety
/// `pool` came from `TpAllocPool`; `information` is readable when non-null.
#[export_name = "TpSetPoolStackInformation"]
pub unsafe extern "system" fn tp_set_pool_stack_information(
    pool: *mut c_void,
    information: *const StackInformation,
) -> u32 {
    if information.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let stack = unsafe { information.read_unaligned() };
    status_of(locked(|tp, _| {
        tp.set_stack_information(pool as usize, stack)
    }))
}

/// # Safety
/// `pool` came from `TpAllocPool`; `information` is writable when non-null.
#[export_name = "TpQueryPoolStackInformation"]
pub unsafe extern "system" fn tp_query_pool_stack_information(
    pool: *mut c_void,
    information: *mut StackInformation,
) -> u32 {
    if information.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    match locked(|tp, _| tp.stack_information(pool as usize)) {
        Ok(stack) => {
            unsafe { information.write_unaligned(stack) };
            STATUS_SUCCESS
        }
        Err(status) => status,
    }
}

/// # Safety
/// `out` is writable.
#[export_name = "TpAllocCleanupGroup"]
pub unsafe extern "system" fn tp_alloc_cleanup_group(out: *mut *mut c_void) -> u32 {
    if out.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let group = unsafe { alloc_header(GroupHeader { reserved: 0 }) };
    if group == 0 {
        return STATUS_NO_MEMORY;
    }
    locked(|tp, _| tp.alloc_group(group));
    unsafe { *out = group as *mut c_void };
    STATUS_SUCCESS
}

/// # Safety
/// `group` came from `TpAllocCleanupGroup` and is not used again.
#[export_name = "TpReleaseCleanupGroup"]
pub unsafe extern "system" fn tp_release_cleanup_group(group: *mut c_void) {
    if let Err(status) = locked(|tp, host| tp.release_group(group as usize, host)) {
        raise(status);
    }
}

/// Wait for every member, run each cancel callback on this thread, and release the members.
///
/// # Safety
/// `group` came from `TpAllocCleanupGroup`.
#[export_name = "TpReleaseCleanupGroupMembers"]
pub unsafe extern "system" fn tp_release_cleanup_group_members(
    group: *mut c_void,
    cancel_pending: u32,
    cleanup_context: *mut c_void,
) {
    let cancel = cancel_pending != 0;
    enter();
    let members = match state().begin_release_members(group as usize, cancel, &mut NativeHost) {
        Ok(members) => members,
        Err(status) => {
            leave();
            raise(status);
        }
    };
    for member in members {
        wait_finished(member, true);
        if let Some((callback, context)) = state().member_cancel_callback(member, cancel) {
            leave();
            let callback = unsafe { core::mem::transmute::<usize, GroupCancelCallback>(callback) };
            unsafe { callback(context as *mut c_void, cleanup_context) };
            enter();
        }
        state().finish_member_release(member, &mut NativeHost);
    }
    leave();
}

/// # Safety
/// `out` is writable; `callback` is a TP_WORK_CALLBACK; `environment` is null or a readable
/// V1/V3 callback environment.
#[export_name = "TpAllocWork"]
pub unsafe extern "system" fn tp_alloc_work(
    out: *mut *mut c_void,
    callback: *mut c_void,
    context: *mut c_void,
    environment: *const c_void,
) -> u32 {
    unsafe {
        alloc_object(out, callback, environment, |tp, work, environment, host| {
            tp.create(
                work,
                Kind::Work,
                callback as usize,
                context as usize,
                environment,
                host,
            )
        })
    }
}

/// # Safety
/// `callback` is a TP_SIMPLE_CALLBACK; `environment` is null or a readable V1/V3 environment.
#[export_name = "TpSimpleTryPost"]
pub unsafe extern "system" fn tp_simple_try_post(
    callback: *mut c_void,
    context: *mut c_void,
    environment: *const c_void,
) -> u32 {
    let created = unsafe {
        create_object(callback, environment, |tp, simple, environment, host| {
            tp.create(
                simple,
                Kind::Simple,
                callback as usize,
                context as usize,
                environment,
                host,
            )
        })
    };
    status_of(created.map(|_| ()))
}

/// # Safety
/// `work` is a live TP_WORK.
#[export_name = "TpPostWork"]
pub unsafe extern "system" fn tp_post_work(work: *mut c_void) {
    locked_or_raise(|tp, host| tp.post(work as usize, host));
}

/// # Safety
/// `work` is a live TP_WORK, not used again.
#[export_name = "TpReleaseWork"]
pub unsafe extern "system" fn tp_release_work(work: *mut c_void) {
    locked_or_raise(|tp, host| tp.release(work as usize, host));
}

/// # Safety
/// `work` is a live TP_WORK the caller keeps until this returns.
#[export_name = "TpWaitForWork"]
pub unsafe extern "system" fn tp_wait_for_work(work: *mut c_void, cancel_pending: u32) {
    wait_for_object(work as usize, cancel_pending);
}

/// The running callback behind a `TP_CALLBACK_INSTANCE`.
///
/// # Safety
/// `instance` is the pointer the pool passed to a callback that is still running.
unsafe fn instance<'a>(instance: *mut c_void) -> &'a mut Instance {
    if instance.is_null() {
        raise(STATUS_INVALID_PARAMETER);
    }
    unsafe { &mut *instance.cast::<Instance>() }
}

/// # Safety
/// `callback_instance` is the running callback's instance.
#[export_name = "TpCallbackLeaveCriticalSectionOnCompletion"]
pub unsafe extern "system" fn tp_callback_leave_critical_section_on_completion(
    callback_instance: *mut c_void,
    critical_section: *mut c_void,
) {
    unsafe { instance(callback_instance) }
        .actions
        .leave_critical_section(critical_section as usize);
}

/// # Safety
/// `callback_instance` is the running callback's instance.
#[export_name = "TpCallbackReleaseMutexOnCompletion"]
pub unsafe extern "system" fn tp_callback_release_mutex_on_completion(
    callback_instance: *mut c_void,
    mutex: *mut c_void,
) {
    unsafe { instance(callback_instance) }
        .actions
        .release_mutex(mutex as usize);
}

/// # Safety
/// `callback_instance` is the running callback's instance.
#[export_name = "TpCallbackReleaseSemaphoreOnCompletion"]
pub unsafe extern "system" fn tp_callback_release_semaphore_on_completion(
    callback_instance: *mut c_void,
    semaphore: *mut c_void,
    count: u32,
) {
    unsafe { instance(callback_instance) }
        .actions
        .release_semaphore(semaphore as usize, count);
}

/// # Safety
/// `callback_instance` is the running callback's instance.
#[export_name = "TpCallbackSetEventOnCompletion"]
pub unsafe extern "system" fn tp_callback_set_event_on_completion(
    callback_instance: *mut c_void,
    event: *mut c_void,
) {
    unsafe { instance(callback_instance) }
        .actions
        .set_event(event as usize);
}

/// # Safety
/// `callback_instance` is the running callback's instance.
#[export_name = "TpCallbackUnloadDllOnCompletion"]
pub unsafe extern "system" fn tp_callback_unload_dll_on_completion(
    callback_instance: *mut c_void,
    module: *mut c_void,
) {
    unsafe { instance(callback_instance) }
        .actions
        .unload_dll(module as usize);
}

/// # Safety
/// `callback_instance` is the running callback's instance.
#[export_name = "TpCallbackMayRunLong"]
pub unsafe extern "system" fn tp_callback_may_run_long(callback_instance: *mut c_void) -> u32 {
    let instance = unsafe { instance(callback_instance) };
    let thread = crate::current_thread_id();
    locked(|tp, host| tp.may_run_long(instance, thread, host))
}

/// # Safety
/// `callback_instance` is the running callback's instance.
#[export_name = "TpDisassociateCallback"]
pub unsafe extern "system" fn tp_disassociate_callback(callback_instance: *mut c_void) {
    let instance = unsafe { instance(callback_instance) };
    let thread = crate::current_thread_id();
    locked(|tp, host| tp.disassociate(instance, thread, host));
}

#[used]
pub static THREADPOOL_EXPORT_ANCHOR_FN: unsafe extern "C" fn() = threadpool_export_anchor;

/// Linker retention anchor; never called.
///
/// # Safety
/// Stored only in a `#[used]` static.
pub unsafe extern "C" fn threadpool_export_anchor() {
    core::hint::black_box([
        tp_alloc_pool as *const () as usize,
        tp_release_pool as *const () as usize,
        tp_set_pool_max_threads as *const () as usize,
        tp_set_pool_min_threads as *const () as usize,
        tp_set_pool_stack_information as *const () as usize,
        tp_query_pool_stack_information as *const () as usize,
        tp_alloc_cleanup_group as *const () as usize,
        tp_release_cleanup_group as *const () as usize,
        tp_release_cleanup_group_members as *const () as usize,
        tp_alloc_work as *const () as usize,
        tp_simple_try_post as *const () as usize,
        tp_post_work as *const () as usize,
        tp_release_work as *const () as usize,
        tp_wait_for_work as *const () as usize,
        tp_callback_leave_critical_section_on_completion as *const () as usize,
        tp_callback_release_mutex_on_completion as *const () as usize,
        tp_callback_release_semaphore_on_completion as *const () as usize,
        tp_callback_set_event_on_completion as *const () as usize,
        tp_callback_unload_dll_on_completion as *const () as usize,
        tp_callback_may_run_long as *const () as usize,
        tp_disassociate_callback as *const () as usize,
    ]);
}
