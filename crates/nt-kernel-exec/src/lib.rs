//! # `nt-kernel-exec` — the local NT kernel execution runtime
//!
//! The IRQL / spin-lock / DPC / timer / event / work-item runtime a Driver Host
//! provides to a loaded driver, so drivers can defer work and complete IRPs
//! asynchronously (spec: NT Dispatcher/DPC/Timer/Work-Item, Milestone 10). DPC /
//! timer / work-item callbacks are function pointers into the loaded driver image
//! and run **inside** the Driver Host at the correct simulated IRQL. `no_std` +
//! `alloc`; the driver-visible dispatcher structures are opaque storage keyed by
//! the driver's pointer in runtime-side tables.

#![no_std]

extern crate alloc;

mod completion;
pub mod arena_heap;
pub mod cache_invalidation;
pub mod callback_object;
pub mod apc_state;
mod cyclic_ids;
pub mod dbg;
pub mod delay_execution;
mod dispatcher_wait;
mod event_signal;
mod dpc;
mod driver_thread;
mod event;
mod event_deferred_signal;
mod event_object;
mod event_wait;
pub mod ex_spin_lock;
mod ex_rundown;
mod ex_rundown_export;
mod ex_cache_aware_rundown;
mod ex_work_queue;
pub mod executive_sync;
pub mod gdi_bitmap;
pub mod gdi_text_metrics;
pub mod hosted_spin_wait;
mod hosted_dpc;
pub mod hosted_kmutex;
pub mod hosted_process_exit_notify;
mod interrupt;
mod interrupt_lock;
mod interrupt_rundown;
pub mod interlocked_arithmetic;
mod irql;
pub mod kevent;
mod lookaside;
pub mod luid;
mod mutant;
pub mod np_prefix;
pub mod pc_speaker;
pub mod provider_pool;
pub mod provider_kernel_alias;
pub mod process_attach;
pub mod processor_topology;
pub mod system_affinity;
pub mod ipi_broadcast;
pub mod push_lock;
pub mod provider_bugcheck;
pub mod provider_park;
pub mod rtl_atom;
pub mod rtl_bitmap;
pub mod rtl_time;
mod runtime;
mod semaphore;
pub mod service_arg;
pub mod session_section;
pub mod single_list;
pub mod slist;
mod spin;
pub mod spin_watch;
pub mod stall;
mod timer;
pub mod timezone;
pub mod unload_safe_completion;
pub mod user_class;
pub mod user_string;
pub mod user_window_list;
pub mod uuid_v1;
pub mod wait_handle_array;
pub mod win32k_lane_context;
pub mod win32k_staged_output;
pub mod win32k_class_output;
mod work_item;
pub mod x86_io;
pub mod x86_cr8;
pub mod x86_lane_instruction;

pub use completion::{CancelResult, CompleteResult, CompletionState, CompletionTracker};
pub use cyclic_ids::{select_cyclic_ids, CyclicIdSelection};
pub use dispatcher_wait::{
    classify_dispatcher_wait_timeout, consume_dispatcher, dispatcher_ready,
    poll_dispatchers, signal_dispatcher_for_wait,
    DispatcherConsumeResult, DispatcherObject, DispatcherSignalError, DispatcherSignalObject,
    DispatcherWaitResult, DispatcherWaitSource, DispatcherWaitTimeout,
};
pub use dpc::{DpcImportance, DpcQueue};
pub use event_signal::{
    select_event_signal, signal_unobserved_provider_event, EventSignalMode, EventSignalSelector,
    UnobservedEventSignalError,
};
pub use driver_thread::{
    HostedDispatcherCompletion, HostedDispatcherWaitAdmission, HostedDispatcherWaitError,
    HostedDispatcherWaitQueue, HostedDispatcherWaiter, HostedDispatcherWake, HostedDriverThread,
    HostedDriverThreadError, HostedDriverThreadState, HostedDriverThreadTable,
    HOSTED_DRIVER_THREAD_HANDLE_BASE,
};
pub use event::{map_event_access, EventKind, EventStore, WaitManyResult, WaitResult};
pub use event_deferred_signal::DeferredEventSignal;
pub use event_wait::{
    acquire_projected_provider_event_wait, acquire_provider_local_event_wait,
    consume_provider_event_wait, provider_event_wait_is_ready, ProviderEventWaitError,
};
pub use ex_rundown::{ExRundownRef, ExRundownRelease, ExRundownWaitBlock};
pub use ex_cache_aware_rundown::ExCacheAwareRundownRef;
pub use ex_rundown_export::ExRundownExport;
pub use ex_work_queue::{ExQueuedWork, ExWorkQueue, ExWorkQueueError};
pub use event_object::{
    EventLeaseId, EventLeaseKind, EventObjectError, EventObjectId, EventObjectOwner,
    EventObjectRegistry, EventObjectSnapshot, PendingEventSignal, ProviderEventProjectionCatalog,
    ProviderEventProjectionError, ProviderEventProjectionReclaim, ProviderEventProjectionWaitLease,
    RetiredEventObject,
    SignalQueueResult,
};
pub use hosted_dpc::{
    HostedDpcActivation, HostedDpcError, HostedDpcIdentity, HostedDpcImportance, HostedDpcOwner,
    HostedDpcQueueResult, HostedDpcResourceIdentity, HostedDpcSnapshot, HostedDpcTable,
};
pub use interrupt::{
    InterruptConnectError, InterruptConnection, InterruptMode, InterruptScan,
    InterruptScanBuildError, InterruptScanProgress, InterruptTable, ReadyIsr,
    RetainedInterruptScanError, RetainedInterruptScanOwner, SYNTHETIC_DIRQL,
    rescan_after_acknowledgement,
    take_next_retained_interrupt_row,
};
pub use interrupt_lock::{
    InterruptActualLockError, InterruptActualLockIdentity, InterruptActualLockLease,
    InterruptActualLockSnapshot, InterruptActualLockTable,
};
pub use interrupt_rundown::{
    InterruptConnectionDisposition, InterruptConnectionIdentity, InterruptConnectionLease,
    InterruptConnectionLeaseError, InterruptConnectionRundown, InterruptLineDelivery,
    InterruptLineDeliveryPhase, InterruptLineDisposition, InterruptLineError,
    InterruptLineIdentity, InterruptLineMask, InterruptLineRundown, InterruptLineScanCompletion,
    InterruptRundownState,
};
pub use irql::{IrqlState, IrqlTransitionError, APC_LEVEL, DISPATCH_LEVEL, PASSIVE_LEVEL};
pub use lookaside::{
    general_lookaside, init_general_lookaside, DEFAULT_MAXIMUM_DEPTH, POOL_TYPE_NONPAGED,
    POOL_TYPE_PAGED,
};
pub use mutant::{map_mutant_access, MutantAcquire, MutantBasicState, MutantError, MutantStore};
pub use nt_time::{Deadline, TimeSnapshot};
pub use runtime::{KernelExecRuntime, ReadyCallback};
pub use semaphore::{
    init_ksemaphore, ksemaphore_read_state, ksemaphore_release, ksemaphore_try_wait,
    map_semaphore_access, SemaphoreError, SemaphoreStore, SEMAPHORE_OBJECT,
};
pub use spin::{SpinError, SpinLockTable};
pub use timer::{
    map_timer_access, pit_oneshot_covers_deadline, pit_oneshot_for_deadline,
    ActiveTimerSnapshot, Clock, FakeClock, PitOneShot, PitOneShotAuthority, TimerExpiry,
    TimerQueue, TimerRearmDemand, TimerRearmOutcome, TimerReceiveError, TimerReceiveState,
    PIT_INPUT_HZ,
};
pub use work_item::WorkQueue;

/// Invokes driver callbacks (DPC / timer-DPC / work-item routines) — function
/// pointers into the loaded driver image (spec §7.2). Calling into driver code is
/// `unsafe` in the real Driver Host (the impl wraps a Microsoft-x64 call);
/// host tests use a recording mock. `irql` is the simulated IRQL the callback runs
/// at, passed so tests can assert the context (spec §6.1) — the real driver reads
/// it via `KeGetCurrentIrql`.
pub trait DriverCallbackInvoker {
    /// `Routine(Dpc, DeferredContext, SystemArgument1, SystemArgument2)`.
    fn call_dpc(
        &mut self,
        irql: u8,
        routine: u64,
        dpc: u64,
        deferred_context: u64,
        arg1: u64,
        arg2: u64,
    );

    /// `Routine(DeviceObject, Context)` for an `IO_WORKITEM`.
    fn call_work_item(&mut self, irql: u8, routine: u64, device_object: u64, context: u64);

    /// `Routine(Parameter)` for a static `WORK_QUEUE_ITEM`. Defaults to a no-op —
    /// host tests + drivers that only use `IO_WORKITEM` need not override it.
    fn call_ex_work_item(&mut self, _irql: u8, _routine: u64, _parameter: u64) {}
}
