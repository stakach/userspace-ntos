//! Private pages moving between frames and paging files, and the callers waiting for them.
//!
//! The modified page writer (NT5 modwrite.c) and the page-in of a paging-file page (pagfault.c).
//! Each transfer owns its page from the store's begin to the driver's acknowledged terminal; an
//! uncertain one is never finished, so its frame and slot are never reused.
//!
//! A write sends the driver a copy, so its page stays usable. A thread that faults on a page that
//! has to be read, or whose call needs one, is parked here. Once the page is in a frame again the
//! thread repeats its instruction or its call and takes the ordinary synchronous restore.

use super::*;
use crate::parked_caller::{Answer, ParkedCaller};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use nt_hosted_runtime::paging_transfer::{PagingDirection, PagingOutcome, PagingTransferRow};
use nt_io_manager::irp_request_flags::PagingTransfer;
use nt_memory_manager::{MemoryLifetime, PageResidency, PageTransfer, ProcessIdentity};
use nt_user_host::provider_logical_caller::ProviderLogicalCaller;

const RETRY_DELAY: u64 = 1_000_000;
const RESOURCES: u32 = nt_address_space::STATUS_INSUFFICIENT_RESOURCES;
const INVALID: u32 = nt_fs::STATUS_INVALID_HANDLE;
const STATUS_IO_DEVICE_ERROR: u32 = nt_memory_manager::data_section::STATUS_IO_DEVICE_ERROR;
const PAGE: usize = nt_memory_manager::WORKING_SET_PAGE_SIZE as usize;

enum TransferPhase {
    Moving,
    Settled(PagingOutcome),
    /// The page no longer needs this frame.
    Release(u64),
}

struct Transfer {
    page: PageTransfer,
    request: crate::paging_transfer::Request,
    row: PagingTransferRow,
    phase: TransferPhase,
}

enum Purpose {
    Fault,
    /// Repeat the call, or return `status` if the page cannot be read.
    Retry { retry: nt_syscall_abi::SyscallRetryReply, status: u32 },
}

/// Who is told that the page is back.
enum Owner {
    Caller(ParkedCaller, Purpose),
    /// A service that parked its caller itself and stays where it is until then.
    VmLock { token: u64 },
    VmCopy { token: u64 },
}

struct Waiter {
    owner: Owner,
    pi: usize,
    process: ProcessIdentity,
    page: u64,
    failure: Option<u32>,
}

impl Waiter {
    fn caller(&self) -> Option<&ParkedCaller> {
        match &self.owner {
            Owner::Caller(caller, _) => Some(caller),
            Owner::VmLock { .. } | Owner::VmCopy { .. } => None,
        }
    }

    fn tid(&self) -> Option<u64> {
        self.caller().map(ParkedCaller::tid)
    }
}

/// A thread that is about to repeat a fault whose page could not be read.
struct FailedFault {
    caller: ProviderLogicalCaller,
    page: u64,
    status: u32,
}

/// Retained paging files. A file's name in the store is its index plus one.
static mut FILES: Vec<driver_launch::hosted_file_capture::Capture> = Vec::new();
static mut TRANSFERS: Vec<Option<Transfer>> = Vec::new();
static mut WAITERS: Vec<Option<Waiter>> = Vec::new();
static mut FAILED: Vec<FailedFault> = Vec::new();
static ACTIVE: AtomicBool = AtomicBool::new(false);
static COMPLETED: AtomicBool = AtomicBool::new(false);
static NEXT: AtomicU64 = AtomicU64::new(0);
static EXECUTING_TID: AtomicU64 = AtomicU64::new(0);
static EXECUTING_PI: AtomicU64 = AtomicU64::new(u64::MAX);
static FAILURES: AtomicU64 = AtomicU64::new(0);
static NEXT_TOKEN: AtomicU64 = AtomicU64::new(1);

unsafe fn store() -> &'static mut nt_memory_manager::PagefileStore {
    &mut *core::ptr::addr_of_mut!(PROCESS_PAGEFILE)
}

unsafe fn insert<T>(rows: *mut Vec<Option<T>>, row: T) {
    let rows = &mut *rows;
    match rows.iter().position(Option::is_none) {
        Some(index) => rows[index] = Some(row),
        None => rows.push(Some(row)),
    }
}

/// Make room for one [`insert`].
unsafe fn reserve<T>(rows: *mut Vec<Option<T>>) -> Result<(), u32> {
    (&mut *rows).try_reserve(1).map_err(|_| RESOURCES)
}

pub(crate) fn next_deadline() -> Option<u64> {
    // SAFETY: only the root service thread uses these rows.
    let outstanding = unsafe {
        (&*core::ptr::addr_of!(TRANSFERS)).iter().any(Option::is_some)
            || (&*core::ptr::addr_of!(WAITERS)).iter().any(Option::is_some)
    };
    (ACTIVE.load(Ordering::Acquire) || outstanding).then(|| {
        if COMPLETED.load(Ordering::Acquire) {
            0
        } else {
            crate::completion_retry::row_deadline(NEXT.load(Ordering::Acquire))
        }
    })
}

pub(crate) fn wake_due(now: u64) -> u64 {
    u64::from(next_deadline().is_some_and(|deadline| now >= deadline))
}

pub(crate) fn has_thread(tid: u64) -> bool {
    EXECUTING_TID.load(Ordering::Acquire) == tid
        || unsafe {
            (&*core::ptr::addr_of!(WAITERS)).iter().flatten().any(|waiter| waiter.tid() == Some(tid))
        }
}

pub(crate) fn has_process(pi: usize, preserve_tid: Option<u64>) -> bool {
    (EXECUTING_PI.load(Ordering::Acquire) == pi as u64
        && preserve_tid != Some(EXECUTING_TID.load(Ordering::Acquire)))
        || unsafe {
            (&*core::ptr::addr_of!(WAITERS)).iter().flatten().any(|waiter| {
                (waiter.pi == pi
                    || waiter.caller().is_some_and(|caller| caller.caller().pi() == pi))
                    && (preserve_tid.is_none() || preserve_tid != waiter.tid())
            })
        }
}

/// The ordinary Receive boundary can observe completions published after maintenance; wake for
/// them at once instead of at the next retry.
pub(crate) unsafe fn refresh_completed_wake() {
    if ACTIVE.load(Ordering::Acquire) {
        return;
    }
    let mut pending = (&*core::ptr::addr_of!(TRANSFERS))
        .iter()
        .flatten()
        .filter_map(|transfer| transfer.row.pending_irp())
        .peekable();
    // A foreign frame may still own the manager; do not look at it then.
    let parked = parked_turn_snapshot();
    let foreign = pending.peek().is_some()
        && (parked.add_device_exclusive
            || parked.queued_callback_exclusive
            || held_settlement_owner().is_some()
            || crate::spawn_hosts::shared_ingress::owner::runtime::receive_child_pending());
    let completed = !foreign
        && pending.any(|irp| {
            driver_launch::io_manager_mut()
                .completed_irp(nt_io_manager::IrpId(irp))
                .is_some()
        });
    COMPLETED.store(completed, Ordering::Release);
}

/// Whether a page can only be used once it has been read from its paging file.
pub(crate) unsafe fn is_away(pi: usize, page: u64) -> bool {
    matches!(
        store().residency(pi as u64, page),
        Some(PageResidency::InFile | PageResidency::Reading)
    )
}

/// The live process that owns the stored page.
unsafe fn page_process(
    handler: &ExecNtHandler,
    pi: usize,
    page: u64,
) -> Result<ProcessIdentity, u32> {
    let process = handler.capture_process_identity(pi).ok_or(INVALID)?;
    if store().lifetime(pi as u64, page) != Some(MemoryLifetime::Process(process)) {
        return Err(INVALID);
    }
    Ok(process)
}

/// Queue a waiter. Room for it was reserved.
unsafe fn enqueue(owner: Owner, pi: usize, process: ProcessIdentity, page: u64) {
    insert(
        core::ptr::addr_of_mut!(WAITERS),
        Waiter { owner, pi, process, page, failure: None },
    );
    NEXT.store(monotonic_time_100ns(), Ordering::Release);
}

unsafe fn park(
    handler: &mut ExecNtHandler,
    pi: usize,
    page: u64,
    purpose: Purpose,
) -> Result<(), u32> {
    let _durable = allocator::enter_durable();
    let process = page_process(handler, pi, page)?;
    reserve(core::ptr::addr_of_mut!(WAITERS))?;
    let (caller, park) = ParkedCaller::prepare(handler)?;
    enqueue(Owner::Caller(caller, purpose), pi, process, page);
    park.commit();
    Ok(())
}

unsafe fn submit_service(
    handler: &ExecNtHandler,
    pi: usize,
    page: u64,
    owner: impl FnOnce(u64) -> Owner,
) -> Result<u64, u32> {
    let _durable = allocator::enter_durable();
    let process = page_process(handler, pi, page)?;
    reserve(core::ptr::addr_of_mut!(WAITERS))?;
    let token = NEXT_TOKEN.fetch_add(1, Ordering::Relaxed);
    enqueue(owner(token), pi, process, page);
    Ok(token)
}

/// Report to `vm_lock_pagein_work::page_returned` under the returned token.
pub(crate) unsafe fn submit_for_vm_lock(
    handler: &ExecNtHandler,
    pi: usize,
    page: u64,
) -> Result<u64, u32> {
    submit_service(handler, pi, page, |token| Owner::VmLock { token })
}

/// Report to `vm_copy_work::page_returned` under the returned token.
pub(crate) unsafe fn submit_for_vm_copy(
    handler: &ExecNtHandler,
    pi: usize,
    page: u64,
) -> Result<u64, u32> {
    submit_service(handler, pi, page, |token| Owner::VmCopy { token })
}

/// Park a fault on a page that is away. `Ok(false)` leaves the fault to the ordinary service; an
/// error is the I/O failure that kept the page away.
pub(crate) unsafe fn submit_fault(
    handler: &mut ExecNtHandler,
    pi: usize,
    page: u64,
) -> Result<bool, u32> {
    let failed = &mut *core::ptr::addr_of_mut!(FAILED);
    let tid = handler.current_tid;
    if let Some(index) = failed
        .iter()
        .position(|row| row.caller.thread().thread_id() as u64 == tid && row.page == page)
    {
        return Err(failed.swap_remove(index).status);
    }
    if !is_away(pi, page) {
        return Ok(false);
    }
    park(handler, pi, page, Purpose::Fault).map(|()| true)
}

/// Park a call whose capture needed a page that is away, and repeat it once the page is back.
pub(crate) unsafe fn submit_syscall_retry(
    handler: &mut ExecNtHandler,
    input: nt_syscall::input_pagein::DeferredInputPage,
    retry: nt_syscall_abi::SyscallRetryReply,
    status: u32,
) -> bool {
    let purpose = Purpose::Retry { retry, status };
    input.caller_thread == handler.current_tid
        && park(handler, input.process_index, input.page, purpose).is_ok()
}

/// Write to a page that is away; the bytes go into its frame when it has been read.
pub(crate) unsafe fn write(
    handler: &ExecNtHandler,
    pi: usize,
    address: u64,
    bytes: &[u8],
) -> Result<(), u32> {
    let _durable = allocator::enter_durable();
    let process = page_process(handler, pi, address & !(PAGE as u64 - 1))?;
    store().write_paged(pi as u64, MemoryLifetime::Process(process), address, bytes)
}

fn page_buffer() -> Result<Vec<u8>, u32> {
    let mut bytes = Vec::new();
    bytes.try_reserve_exact(PAGE).map_err(|_| RESOURCES)?;
    bytes.resize(PAGE, 0);
    Ok(bytes)
}

/// Run `transfer` on a mapping of the frame.
unsafe fn with_frame(
    handler: &ExecNtHandler,
    frame: u64,
    transfer: impl FnOnce(*mut u8),
) -> Result<(), u32> {
    let scratch = handler.loop_ctx.map(|ctx| ctx.scratch_base).ok_or(INVALID)?;
    let (status, copied) = section_scratch::with_section_frame(frame, scratch, |address| {
        transfer(address as *mut u8);
        (0, PAGE)
    });
    match (status, copied) {
        (0, PAGE) => Ok(()),
        (0, _) => Err(STATUS_IO_DEVICE_ERROR),
        (status, _) => Err(status),
    }
}

/// Store a begun transfer. Room for its row was reserved before the page was taken.
unsafe fn start(page: PageTransfer, transfer: PagingTransfer, bytes: Vec<u8>) {
    let file = &(&*core::ptr::addr_of!(FILES))[page.file() as usize - 1];
    let direction = match transfer {
        PagingTransfer::Read => PagingDirection::Read,
        PagingTransfer::SynchronousWrite | PagingTransfer::AsynchronousWrite => {
            PagingDirection::Write
        }
    };
    insert(
        core::ptr::addr_of_mut!(TRANSFERS),
        Transfer {
            page,
            request: crate::paging_transfer::Request {
                device_id: file.device_id(),
                file_id: file.file_id(),
                transfer,
                offset: page.offset(),
            },
            row: PagingTransferRow::new(direction, bytes),
            phase: TransferPhase::Moving,
        },
    );
}

/// Read one page back into a frame of its own.
unsafe fn start_read(handler: &ExecNtHandler, waiter: &Waiter) -> Result<(), u32> {
    let scratch = handler.loop_ctx.map(|ctx| ctx.scratch_base).ok_or(INVALID)?;
    reserve(core::ptr::addr_of_mut!(TRANSFERS))?;
    let bytes = page_buffer()?;
    let lifetime = MemoryLifetime::Process(waiter.process);
    let frame = frame_acquisition::acquire(scratch)?;
    match store().begin_read(waiter.pi as u64, lifetime, waiter.page, frame) {
        Ok(page) => {
            start(page, PagingTransfer::Read, bytes);
            Ok(())
        }
        Err(status) => {
            release_frame(frame)?;
            Err(status)
        }
    }
}

unsafe fn release_frame(frame: u64) -> Result<(), u32> {
    frame_recycle::prepare(frame)?;
    if page_unmap_r(frame) != 0 || cnode_revoke_r(frame) != 0 {
        return Err(RESOURCES);
    }
    frame_recycle::publish(frame)
}

fn report(what: &[u8], page: PageTransfer, status: u32) {
    let count = FAILURES.fetch_add(1, Ordering::Relaxed) + 1;
    if count > 16 && !count.is_power_of_two() {
        return;
    }
    print_str(b"[pagefile] ");
    print_str(what);
    print_str(b" pi=");
    print_u64(page.page().owner);
    print_str(b" page=0x");
    print_hex_u64(page.page().page);
    print_str(b" offset=0x");
    print_hex_u64(page.offset());
    print_str(b" status=0x");
    print_hex(status);
    print_str(b"\n");
}

/// Put the bytes just read, and any written meanwhile, into the page's frame.
unsafe fn fill_frame(handler: &ExecNtHandler, transfer: &mut Transfer) -> Result<(), u32> {
    store().apply_paged_writes(transfer.page, transfer.row.bytes_mut())?;
    let bytes = transfer.row.bytes_mut();
    with_frame(handler, transfer.page.frame(), |address| {
        core::ptr::copy_nonoverlapping(bytes.as_ptr(), address, PAGE)
    })
}

/// Go as far as possible without waiting. Returns true once the row can go.
unsafe fn advance_transfer(handler: &ExecNtHandler, transfer: &mut Transfer) -> bool {
    let is_read = matches!(transfer.request.transfer, PagingTransfer::Read);
    loop {
        let outcome = match transfer.phase {
            TransferPhase::Moving => match transfer.row.advance(&mut transfer.request) {
                Some(outcome) => {
                    transfer.phase = TransferPhase::Settled(outcome);
                    continue;
                }
                None => return false,
            },
            TransferPhase::Settled(outcome) => outcome,
            TransferPhase::Release(frame) => return release_frame(frame).is_ok(),
        };
        let failure = match outcome {
            PagingOutcome::Done => None,
            PagingOutcome::Failed(status) => Some(status),
            PagingOutcome::Uncertain => {
                report(b"uncertain transfer; page kept", transfer.page, STATUS_IO_DEVICE_ERROR);
                return true;
            }
        };
        let finished = if is_read {
            let wanted = failure.is_none() && !store().is_released(transfer.page);
            if wanted && fill_frame(handler, transfer).is_err() {
                return false;
            }
            store().finish_read(transfer.page, wanted)
        } else {
            store().finish_write(transfer.page, failure.is_none()).map(|()| None)
        };
        if let Some(status) = failure {
            report(if is_read { b"read failed" } else { b"write failed" }, transfer.page, status);
            if is_read {
                fail_waiters(transfer.page, status);
            }
        }
        match finished {
            Ok(None) => return true,
            Ok(Some(frame)) => transfer.phase = TransferPhase::Release(frame),
            Err(status) => {
                report(b"settlement lost its page", transfer.page, status);
                return true;
            }
        }
    }
}

unsafe fn fail_waiters(page: PageTransfer, status: u32) {
    let page = page.page();
    for waiter in (&mut *core::ptr::addr_of_mut!(WAITERS)).iter_mut().flatten() {
        if waiter.pi as u64 == page.owner && waiter.page == page.page {
            waiter.failure = Some(status);
        }
    }
}

/// Whether a transfer can still bring the page back.
unsafe fn is_moving(waiter: &Waiter) -> bool {
    (&*core::ptr::addr_of!(TRANSFERS)).iter().flatten().any(|transfer| {
        let page = transfer.page.page();
        page.owner == waiter.pi as u64 && page.page == waiter.page
    })
}

/// What a waiter learns once its page has stopped moving: nothing yet, the page can be used, or
/// the failure that keeps it away.
unsafe fn page_result(handler: &ExecNtHandler, waiter: &Waiter) -> Option<Result<(), u32>> {
    if let Some(status) = waiter.failure {
        return Some(Err(status));
    }
    match store().residency(waiter.pi as u64, waiter.page) {
        Some(PageResidency::InFile) => {
            // Without a frame or a buffer this is tried again later.
            let _ = start_read(handler, waiter);
            None
        }
        Some(PageResidency::Reading) if is_moving(waiter) => None,
        Some(PageResidency::Reading) => Some(Err(STATUS_IO_DEVICE_ERROR)),
        Some(PageResidency::InMemory | PageResidency::Retiring) | None => Some(Ok(())),
    }
}

unsafe fn answer(caller: &mut ParkedCaller, purpose: &Purpose, page: u64, result: Result<(), u32>) {
    let failed = &mut *core::ptr::addr_of_mut!(FAILED);
    if failed.try_reserve(1).is_err() || !caller.enter_answer() {
        return;
    }
    let answer = match (purpose, result) {
        (Purpose::Fault, Ok(())) => Answer::Fault,
        (Purpose::Fault, Err(status)) => {
            // The thread faults again and gets the in-page error there.
            failed.push(FailedFault { caller: caller.caller(), page, status });
            Answer::Fault
        }
        (Purpose::Retry { retry, .. }, Ok(())) => Answer::Reissue(*retry),
        (Purpose::Retry { status, .. }, Err(_)) => Answer::Status(*status),
    };
    caller.answer(answer);
}

/// Returns true once the row can go.
unsafe fn advance_waiter(handler: &mut ExecNtHandler, waiter: &mut Waiter) -> bool {
    let gone = handler.capture_process_identity(waiter.pi) != Some(waiter.process);
    let result = match &waiter.owner {
        Owner::Caller(caller, _) if !caller.is_parked() => None,
        _ if gone => Some(Err(INVALID)),
        _ => page_result(handler, waiter),
    };
    match &mut waiter.owner {
        Owner::Caller(caller, purpose) => {
            if caller.is_parked() {
                if gone || caller.is_gone(handler) {
                    caller.cancel();
                } else if let Some(result) = result {
                    answer(caller, purpose, waiter.page, result);
                }
            }
            caller.settle(handler)
        }
        Owner::VmLock { token } => {
            result.is_some_and(|result| {
                crate::vm_lock_pagein_work::page_returned(*token, result);
                true
            })
        }
        Owner::VmCopy { token } => {
            result.is_some_and(|result| {
                crate::vm_copy_work::page_returned(*token, result);
                true
            })
        }
    }
}

unsafe fn drive_waiters(handler: &mut ExecNtHandler) {
    let waiters = core::ptr::addr_of_mut!(WAITERS);
    for index in 0..(*waiters).len() {
        let Some(mut waiter) = (&mut *waiters)[index].take() else { continue };
        EXECUTING_TID.store(waiter.tid().unwrap_or(0), Ordering::Release);
        EXECUTING_PI.store(waiter.pi as u64, Ordering::Release);
        if !advance_waiter(handler, &mut waiter) {
            (&mut *waiters)[index] = Some(waiter);
        }
        EXECUTING_TID.store(0, Ordering::Release);
        EXECUTING_PI.store(u64::MAX, Ordering::Release);
    }
}

unsafe fn drive_transfers(handler: &ExecNtHandler) {
    let transfers = core::ptr::addr_of_mut!(TRANSFERS);
    for index in 0..(*transfers).len() {
        let Some(mut transfer) = (&mut *transfers)[index].take() else { continue };
        if !advance_transfer(handler, &mut transfer) {
            (&mut *transfers)[index] = Some(transfer);
        }
    }
}

pub(crate) unsafe fn redrive(handler: &mut ExecNtHandler) {
    if next_deadline().is_none_or(|deadline| monotonic_time_100ns() < deadline)
        || ACTIVE.swap(true, Ordering::AcqRel)
    {
        return;
    }
    COMPLETED.store(false, Ordering::Release);
    let _durable = allocator::enter_durable();
    (&mut *core::ptr::addr_of_mut!(FAILED))
        .retain(|row| handler.validate_provider_logical_caller(row.caller));
    // A waiter starts its read, and a read that completes inline is answered in the same turn.
    drive_waiters(handler);
    drive_transfers(handler);
    drive_waiters(handler);
    NEXT.store(monotonic_time_100ns().saturating_add(RETRY_DELAY), Ordering::Release);
    ACTIVE.store(false, Ordering::Release);
}
