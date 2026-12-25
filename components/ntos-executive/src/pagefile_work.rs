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
use crate::file_irp::{FileIrp, FileIrpStep};
use crate::parked_caller::{Answer, ParkedCaller};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use nt_hosted_runtime::paging_transfer::{PagingDirection, PagingOutcome, PagingTransferRow};
use nt_io_manager::irp_request_flags::PagingTransfer;
use nt_memory_manager::memory_balance::PagerWork;
use nt_memory_manager::paging_file::{PagingFileGrowth, PagingFileSizes, PagingFileUsage};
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
    /// Repeat the instruction once memory is available or the pager can free no more.
    Memory,
    /// Repeat the call, or return `status` if the page cannot be read.
    Retry { retry: nt_syscall_abi::SyscallRetryReply, status: u32 },
}

/// Who is told that the page is back.
enum Owner {
    Caller(ParkedCaller, Purpose),
    /// A service that parked its caller itself and stays where it is until then.
    VmLock { token: u64 },
    VmCopy { token: u64 },
    /// win32k repeats its access until the page is there or its failure is reported.
    Provider,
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
            Owner::VmLock { .. } | Owner::VmCopy { .. } | Owner::Provider => None,
        }
    }

    fn tid(&self) -> Option<u64> {
        self.caller().map(ParkedCaller::tid)
    }
}

/// Who repeats a fault whose page could not be read.
enum Faulter {
    Thread(ProviderLogicalCaller),
    /// win32k, using a page of this client.
    Provider { pi: usize, process: ProcessIdentity },
}

struct FailedFault {
    faulter: Faulter,
    page: u64,
    status: u32,
}

/// One paging file, referenced for as long as the system runs.
struct RetainedFile {
    capture: driver_launch::hosted_file_capture::Capture,
    /// Its name on the volume, and the name it was created with.
    relative: Vec<u16>,
    name: Vec<u16>,
}

/// Pages the writer waits for before it starts, unless memory is low (NT5
/// `MmModifiedPageMaximum`).
const MODIFIED_PAGES: usize = 800;
const MAX_WRITES: usize = 8;

/// A file's name in the store is its index plus one.
static mut FILES: Vec<RetainedFile> = Vec::new();
static mut GROWTH: Option<(PagingFileGrowth<u64>, FileIrp)> = None;
/// A file is being made larger, here or by `NtCreatePagingFile`.
static GROWING: AtomicBool = AtomicBool::new(false);
/// Pages have left working sets since the writer last found nothing to do.
static MODIFIED: AtomicBool = AtomicBool::new(false);
static WRITTEN: AtomicU64 = AtomicU64::new(0);
static READ_BACK: AtomicU64 = AtomicU64::new(0);
static mut TRANSFERS: Vec<Option<Transfer>> = Vec::new();
static mut WAITERS: Vec<Option<Waiter>> = Vec::new();
static mut FAILED: Vec<FailedFault> = Vec::new();
static ACTIVE: AtomicBool = AtomicBool::new(false);
static COMPLETED: AtomicBool = AtomicBool::new(false);
static NEXT: nt_hosted_runtime::WorkDeadline = nt_hosted_runtime::WorkDeadline::new();
static EXECUTING_TID: AtomicU64 = AtomicU64::new(0);
static EXECUTING_PI: AtomicU64 = AtomicU64::new(u64::MAX);
static MEMORY_WAITS: AtomicU64 = AtomicU64::new(0);
static FAILURES: AtomicU64 = AtomicU64::new(0);
static NEXT_TOKEN: AtomicU64 = AtomicU64::new(1);

pub(crate) unsafe fn store() -> &'static mut nt_memory_manager::PagefileStore {
    &mut *core::ptr::addr_of_mut!(PROCESS_PAGEFILE)
}

unsafe fn insert<T>(rows: *mut Vec<Option<T>>, row: T) {
    let rows = &mut *rows;
    match rows.iter().position(Option::is_none) {
        Some(index) => rows[index] = Some(row),
        None => rows.push(Some(row)),
    }
}

fn same_name(one: &[u16], other: &[u16]) -> bool {
    nt_types::UnicodeString::from_units(one)
        .eq_ignore_ascii_case(&nt_types::UnicodeString::from_units(other))
}

/// The paging file with this name on this volume.
pub(crate) unsafe fn find(device: u64, relative: &[u16]) -> Option<u64> {
    (&*core::ptr::addr_of!(FILES))
        .iter()
        .position(|file| file.capture.device_id() == device && same_name(&file.relative, relative))
        .map(|index| index as u64 + 1)
}

/// Start using a file whose end is at its minimum size.
pub(crate) unsafe fn add(
    capture: driver_launch::hosted_file_capture::Capture,
    relative: Vec<u16>,
    name: Vec<u16>,
    sizes: PagingFileSizes,
) -> Result<(), u32> {
    let files = &mut *core::ptr::addr_of_mut!(FILES);
    files.try_reserve(1).map_err(|_| RESOURCES)?;
    store().add_file(files.len() as u64 + 1, sizes)?;
    files.push(RetainedFile { capture, relative, name });
    print_str(b"[pagefile] created #");
    print_u64(files.len() as u64);
    print_str(b" free-pages=");
    print_u64(store().files().free_pages());
    print_str(b"\n");
    pages_trimmed();
    Ok(())
}

/// Every paging file's name and page counts.
pub(crate) unsafe fn usage() -> impl Iterator<Item = (&'static [u16], PagingFileUsage<u64>)> {
    let files = &*core::ptr::addr_of!(FILES);
    store().files().usage().map(|usage| (files[usage.file as usize - 1].name.as_slice(), usage))
}

/// Take the right to make a file larger. Settle it with [`finish_growth`] or
/// [`release_growth`].
pub(crate) fn claim_growth() -> bool {
    !GROWING.swap(true, Ordering::AcqRel)
}

pub(crate) fn release_growth() {
    GROWING.store(false, Ordering::Release);
}

pub(crate) unsafe fn set_size(growth: PagingFileGrowth<u64>) -> FileIrp {
    let file = &(&*core::ptr::addr_of!(FILES))[growth.file() as usize - 1].capture;
    FileIrp::set_end_of_file(file.device_id(), file.file_id(), growth.end_of_file())
}

/// Use the space of a growth whose size update ended with `status`.
pub(crate) unsafe fn finish_growth(growth: PagingFileGrowth<u64>, status: u32) -> u32 {
    release_growth();
    if status != 0 {
        return status;
    }
    store().commit_growth(growth).err().unwrap_or(0)
}

/// Pages have left a working set, so there may be something to write.
pub(crate) fn pages_trimmed() {
    MODIFIED.store(true, Ordering::Release);
}

/// Make room for one [`insert`].
unsafe fn reserve<T>(rows: *mut Vec<Option<T>>) -> Result<(), u32> {
    (&mut *rows).try_reserve(1).map_err(|_| RESOURCES)
}

/// Whether [`redrive`] has anything to do.
pub(crate) fn outstanding() -> bool {
    // SAFETY: only the root service thread uses these rows.
    ACTIVE.load(Ordering::Acquire) || unsafe {
        (&*core::ptr::addr_of!(TRANSFERS)).iter().any(Option::is_some)
            || (&*core::ptr::addr_of!(WAITERS)).iter().any(Option::is_some)
            || (&*core::ptr::addr_of!(GROWTH)).is_some()
            || (!(&*core::ptr::addr_of!(FILES)).is_empty()
                && (MODIFIED.load(Ordering::Acquire) || crate::low_memory::is_low()))
    }
}

pub(crate) fn next_deadline(now: u64) -> Option<u64> {
    let deadline = NEXT.observe(outstanding(), now)?;
    Some(if COMPLETED.load(Ordering::Acquire) {
        0
    } else {
        crate::completion_retry::row_deadline(deadline)
    })
}

pub(crate) fn wake_due(now: u64) -> u64 {
    u64::from(next_deadline(now).is_some_and(|deadline| now >= deadline))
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
    NEXT.run_at(monotonic_time_100ns());
}

unsafe fn park(
    handler: &mut ExecNtHandler,
    pi: usize,
    process: ProcessIdentity,
    page: u64,
    purpose: Purpose,
) -> Result<(), u32> {
    let _durable = allocator::enter_durable();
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
        .position(|row| {
            row.page == page
                && matches!(&row.faulter, Faulter::Thread(caller)
                    if caller.thread().thread_id() as u64 == tid)
        })
    {
        return Err(failed.swap_remove(index).status);
    }
    if !is_away(pi, page) {
        return Ok(false);
    }
    let process = page_process(handler, pi, page)?;
    park(handler, pi, process, page, Purpose::Fault).map(|()| true)
}

/// Park a fault while too little memory is left and the pager can still free some. `false` leaves
/// the fault to the ordinary service.
pub(crate) unsafe fn wait_for_memory(handler: &mut ExecNtHandler, pi: usize, page: u64) -> bool {
    if !crate::low_memory::fault_must_wait() {
        return false;
    }
    let Some(process) = handler.capture_process_identity(pi) else { return false };
    if park(handler, pi, process, page, Purpose::Memory).is_err() {
        return false;
    }
    // Log each time the total doubles.
    let waits = MEMORY_WAITS.fetch_add(1, Ordering::Relaxed) + 1;
    if waits.is_power_of_two() {
        print_str(b"[low-memory] faults waited=");
        print_u64(waits);
        print_str(b" available=");
        print_u64(crate::low_memory::available_bytes());
        print_str(b"\n");
    }
    true
}

/// win32k touched `page` of its client. `None` when the page is not away; otherwise the page is
/// being read, or the error is the failure that kept it away.
pub(crate) unsafe fn provider_fault(
    client: u64,
    generation: u64,
    page: u64,
) -> Option<Result<(), u32>> {
    let pi = usize::try_from(client).ok()?;
    let failed = &mut *core::ptr::addr_of_mut!(FAILED);
    let reported = |row: &FailedFault| {
        row.page == page && matches!(row.faulter, Faulter::Provider { pi: owner, .. } if owner == pi)
    };
    let failure = failed.iter().position(reported).map(|index| failed.swap_remove(index).status);
    if !is_away(pi, page) {
        return None;
    }
    if let Some(status) = failure {
        return Some(Err(status));
    }
    let pointer = SERVICE_DELAY_DRAIN_HANDLER.load(Ordering::Acquire) as *mut ExecNtHandler;
    if pointer.is_null() || (*pointer).hosted_process_generation(pi) != Some(generation) {
        return Some(Err(INVALID));
    }
    Some(submit_for_provider(&*pointer, pi, page))
}

unsafe fn submit_for_provider(handler: &ExecNtHandler, pi: usize, page: u64) -> Result<(), u32> {
    let _durable = allocator::enter_durable();
    let process = page_process(handler, pi, page)?;
    let waiting = (&*core::ptr::addr_of!(WAITERS)).iter().flatten().any(|waiter| {
        matches!(waiter.owner, Owner::Provider) && waiter.process == process && waiter.page == page
    });
    if !waiting {
        reserve(core::ptr::addr_of_mut!(WAITERS))?;
        enqueue(Owner::Provider, pi, process, page);
    }
    Ok(())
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
        && page_process(handler, input.process_index, input.page)
            .and_then(|process| park(handler, input.process_index, process, input.page, purpose))
            .is_ok()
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

fn scratch_base(handler: &ExecNtHandler) -> Result<u64, u32> {
    handler.loop_ctx.map(|ctx| ctx.scratch_base).ok_or(INVALID)
}

/// Store a begun transfer. Room for its row was reserved before the page was taken.
unsafe fn start(page: PageTransfer, transfer: PagingTransfer, bytes: Vec<u8>) {
    let file = &(&*core::ptr::addr_of!(FILES))[page.file() as usize - 1].capture;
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

/// Grow a file when every slot is in use.
unsafe fn drive_growth() {
    let slot = &mut *core::ptr::addr_of_mut!(GROWTH);
    if let Some((growth, irp)) = slot {
        let status = match irp.poll() {
            FileIrpStep::Waiting => return,
            FileIrpStep::Done(status) => finish_growth(*growth, status),
            // The size is unknown: no file grows again.
            FileIrpStep::Uncertain => STATUS_IO_DEVICE_ERROR,
        };
        *slot = None;
        crate::low_memory::note_write(status == 0);
        if status != 0 {
            print_str(b"[pagefile] growth failed status=0x");
            print_hex(status);
            print_str(b"\n");
        }
    }
}

unsafe fn start_growth() {
    let Some(growth) = store().files().growth() else { return };
    if claim_growth() {
        let irp = set_size(growth);
        *core::ptr::addr_of_mut!(GROWTH) = Some((growth, irp));
    }
}

/// Pages all paging files hold together.
pub(crate) unsafe fn total_pages() -> u64 {
    store().files().usage().map(|usage| u64::from(usage.size)).sum()
}

/// Whether another page can go to a paging file, now or after a file has grown.
pub(crate) unsafe fn has_room() -> bool {
    let files = store().files();
    files.free_pages() != 0 || files.growth().is_some()
}

/// Whether pages are on their way to a paging file.
pub(crate) unsafe fn is_writing() -> bool {
    writes_in_progress() != 0 || store().modified_pages() != 0
}

pub(crate) unsafe fn pager_work() -> PagerWork {
    PagerWork {
        standby: store().has_standby(),
        writing: writes_in_progress() != 0,
        modified: store().modified_pages() != 0,
        room: has_room(),
    }
}

/// Return the frame of the oldest written page to the free frames.
pub(crate) unsafe fn reuse_standby() -> Result<bool, u32> {
    store().reuse_standby_with(|frame| release_frame(frame))
}

unsafe fn writes_in_progress() -> usize {
    (&*core::ptr::addr_of!(TRANSFERS)).iter().flatten()
        .filter(|transfer| !matches!(transfer.request.transfer, PagingTransfer::Read))
        .count()
}

/// Start writing the oldest page. False when there is nothing to write or nowhere to put it.
unsafe fn start_write(handler: &ExecNtHandler) -> Result<bool, u32> {
    reserve(core::ptr::addr_of_mut!(TRANSFERS))?;
    let scratch = scratch_base(handler)?;
    let mut bytes = page_buffer()?;
    let Some(page) = store().begin_write()? else {
        return Ok(false);
    };
    let copy = |frame: &[u8; PAGE]| {
        bytes.copy_from_slice(frame);
        (0, PAGE)
    };
    let (status, _) = section_scratch::read_section_frame(page.frame(), scratch, copy);
    if status != 0 {
        store().finish_write(page, false)?;
        return Err(status);
    }
    start(page, PagingTransfer::AsynchronousWrite, bytes);
    Ok(true)
}

/// The modified page writer: write trimmed pages once there are enough, or at once when memory is
/// low. A written page keeps its frame until somebody needs the memory.
unsafe fn write_pages(handler: &ExecNtHandler) {
    if !MODIFIED.load(Ordering::Acquire) || (&*core::ptr::addr_of!(FILES)).is_empty() {
        return;
    }
    let mut writing = writes_in_progress();
    let modified = store().modified_pages();
    if modified == 0
        || (writing == 0 && modified < MODIFIED_PAGES && !crate::low_memory::is_low())
    {
        // The next page that leaves a working set asks again.
        MODIFIED.store(false, Ordering::Release);
        return;
    }
    while writing < MAX_WRITES {
        match start_write(handler) {
            Ok(true) => writing += 1,
            Ok(false) => {
                if store().files().free_pages() == 0 {
                    start_growth();
                    if (&*core::ptr::addr_of!(GROWTH)).is_none() {
                        // Every file is full at its maximum; a freed slot comes with a trim.
                        MODIFIED.store(false, Ordering::Release);
                    }
                }
                return;
            }
            // Without a buffer or a mapping this is tried again later.
            Err(_) => return,
        }
    }
}

/// Read one page back into a frame of its own.
unsafe fn start_read(handler: &ExecNtHandler, waiter: &Waiter) -> Result<(), u32> {
    let scratch = scratch_base(handler)?;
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

/// The first transfers and then every power of two, so a boot log shows that paging works.
fn note_transfer(is_read: bool) {
    let counter = if is_read { &READ_BACK } else { &WRITTEN };
    if (counter.fetch_add(1, Ordering::Relaxed) + 1).is_power_of_two() {
        print_str(b"[pagefile] pages written/read-back=");
        print_u64(WRITTEN.load(Ordering::Relaxed));
        print_str(b"/");
        print_u64(READ_BACK.load(Ordering::Relaxed));
        print_str(b"\n");
    }
}

/// Put the bytes just read, and any written meanwhile, into the page's frame.
unsafe fn fill_frame(handler: &ExecNtHandler, transfer: &mut Transfer) -> Result<(), u32> {
    store().apply_paged_writes(transfer.page, transfer.row.bytes_mut())?;
    let bytes = transfer.row.bytes_mut();
    section_scratch::write_section_frame(transfer.page.frame(), scratch_base(handler)?, |frame| {
        frame.copy_from_slice(bytes)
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
        if !is_read {
            crate::low_memory::note_write(matches!(outcome, PagingOutcome::Done));
        }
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
        if failure.is_none() {
            note_transfer(is_read);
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
    if matches!(waiter.owner, Owner::Caller(_, Purpose::Memory)) {
        return (!crate::low_memory::fault_must_wait()).then_some(Ok(()));
    }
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
        (Purpose::Fault, Ok(())) | (Purpose::Memory, _) => Answer::Fault,
        (Purpose::Fault, Err(status)) => {
            // The thread faults again and gets the in-page error there.
            failed.push(FailedFault { faulter: Faulter::Thread(caller.caller()), page, status });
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
        Owner::Provider => match result {
            None => false,
            Some(Err(status)) if !gone => {
                let failed = &mut *core::ptr::addr_of_mut!(FAILED);
                let faulter = Faulter::Provider { pi: waiter.pi, process: waiter.process };
                let room = failed.try_reserve(1).is_ok();
                if room {
                    failed.push(FailedFault { faulter, page: waiter.page, status });
                }
                room
            }
            Some(_) => true,
        },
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
    let now = monotonic_time_100ns();
    if next_deadline(now).is_none_or(|deadline| now < deadline)
        || ACTIVE.swap(true, Ordering::AcqRel)
    {
        return;
    }
    COMPLETED.store(false, Ordering::Release);
    let _durable = allocator::enter_durable();
    (&mut *core::ptr::addr_of_mut!(FAILED))
        .retain(|row| match row.faulter {
            Faulter::Thread(caller) => handler.validate_provider_logical_caller(caller),
            Faulter::Provider { pi, process } => {
                handler.capture_process_identity(pi) == Some(process)
            }
        });
    // A waiter starts its read, and a read that completes inline is answered in the same turn.
    drive_waiters(handler);
    drive_growth();
    crate::low_memory::balance(handler);
    write_pages(handler);
    drive_transfers(handler);
    drive_waiters(handler);
    NEXT.run_at(monotonic_time_100ns().saturating_add(RETRY_DELAY));
    ACTIVE.store(false, Ordering::Release);
}
