//! Images of drivers that start after the disk was handed to its own driver.
//!
//! `hosted_driver_preload` holds the drivers that boot needs. Any other image is read through the
//! mounted volume, with every image it imports, before its load begins. The service call that
//! wants to load it waits here and is issued again when the images are in memory. A driver that
//! loads another one asks again itself.

use super::*;
use crate::mounted_system_image_read::{MountedSystemImageRead, SnapshotStep};
use crate::parked_caller::{Answer, ParkedCaller};
use alloc::vec::Vec;
use nt_driver_start::image_closure::{ClosureError, ImageClosure};
use nt_syscall_abi::SyscallRetryReply;

const RESOURCES: u32 = 0xc000_009a;
const IO_ERROR: u32 = nt_memory_manager::data_section::STATUS_IO_DEVICE_ERROR;
const INVALID: u32 = nt_fs::STATUS_INVALID_PARAMETER;
/// A driver's call that has to be made again. No load ends with it.
pub(crate) const STATUS_RETRY: u32 = 0xc000_022d;
/// The disk answers within milliseconds.
const RETRY_DELAY: u64 = 100_000;
/// A caller that was told to load the driver now does so at once, or never.
const KEEP: u64 = 60 * 10_000_000;
const MAX_FETCHES: usize = 8;

struct Waiter {
    caller: ParkedCaller,
    retry: SyscallRetryReply,
}

struct Fetch {
    closure: ImageClosure,
    read: Option<MountedSystemImageRead>,
    waiters: Vec<Waiter>,
    /// Set once every image was read.
    keep_until: Option<u64>,
}

static mut FETCHES: Vec<Fetch> = Vec::new();
/// The image that the current service call has to wait for, and the thread that made the call.
static mut WANTED: Option<(u64, Vec<u8>)> = None;
static ACTIVE: AtomicBool = AtomicBool::new(false);
static NEXT: AtomicU64 = AtomicU64::new(0);

unsafe fn fetches() -> &'static mut Vec<Fetch> {
    &mut *core::ptr::addr_of_mut!(FETCHES)
}

unsafe fn position(path: &[u8]) -> Option<usize> {
    fetches().iter().position(|fetch| fetch.closure.root().eq_ignore_ascii_case(path))
}

unsafe fn canonical(path: &[u8]) -> Option<Vec<u8>> {
    crate::registry_ascii_path(core::str::from_utf8(path).ok()?)
}

/// Whether the driver image at the canonical `path` can be loaded now, or still has to be read.
unsafe fn available(path: &[u8]) -> Result<bool, u32> {
    if crate::boot_storage_dma_handoff::boot_disk_reads_admitted()
        || hosted_driver_preload::holds(path)
    {
        return Ok(true);
    }
    match position(path).and_then(|index| fetches()[index].closure.outcome()) {
        Some(Ok(())) => Ok(true),
        Some(Err(status)) => {
            discard(path);
            Err(status)
        }
        None => Ok(false),
    }
}

/// Whether the driver image at `path` can be loaded now. When it still has to be read, the
/// returned status is only used if the caller cannot wait: [`park`] then holds the call back.
pub(crate) unsafe fn admit(tid: u64, path: &[u8]) -> Result<(), u32> {
    let _durable = crate::allocator::enter_durable();
    let path = canonical(path).ok_or(INVALID)?;
    if available(&path)? {
        return Ok(());
    }
    *core::ptr::addr_of_mut!(WANTED) = Some((tid, path));
    Err(RESOURCES)
}

/// [`admit`] for a driver or a device start, which asks again while the answer is
/// [`STATUS_RETRY`].
pub(crate) unsafe fn admit_driver(path: &[u8]) -> Result<(), u32> {
    let _durable = crate::allocator::enter_durable();
    let path = canonical(path).ok_or(INVALID)?;
    if available(&path)? {
        return Ok(());
    }
    begin(&path).ok_or(RESOURCES)?;
    Err(STATUS_RETRY)
}

/// The fetch of the image at the canonical `path`, begun if there is none.
unsafe fn begin(path: &[u8]) -> Option<&'static mut Fetch> {
    let index = match position(path) {
        Some(index) => index,
        None => {
            let fetches = fetches();
            // A row never moves: another call may arrive while one is driven.
            if fetches.len() == MAX_FETCHES
                || (fetches.capacity() < MAX_FETCHES
                    && fetches.try_reserve_exact(MAX_FETCHES).is_err())
            {
                return None;
            }
            let closure = ImageClosure::new(path).ok()?;
            fetches.push(Fetch { closure, read: None, waiters: Vec::new(), keep_until: None });
            NEXT.store(monotonic_time_100ns(), Ordering::Release);
            fetches.len() - 1
        }
    };
    Some(&mut fetches()[index])
}

/// Whether the service call of `tid` was refused only because an image has to be read first.
pub(crate) unsafe fn wanted_by(tid: u64) -> bool {
    (*core::ptr::addr_of!(WANTED)).as_ref().is_some_and(|(wanted, _)| *wanted == tid)
}

/// The image that the service call of `tid`, which ends now, has to wait for.
pub(crate) unsafe fn take_wanted(tid: u64) -> Option<Vec<u8>> {
    (*core::ptr::addr_of_mut!(WANTED)).take_if(|(wanted, _)| *wanted == tid).map(|(_, path)| path)
}

/// Hold the current call back until the image at `path` is in memory. `retry` issues it again.
/// False leaves the call to be answered with its own status.
pub(crate) unsafe fn park(handler: &ExecNtHandler, path: &[u8], retry: SyscallRetryReply) -> bool {
    let _durable = crate::allocator::enter_durable();
    let Some(fetch) = begin(path) else { return false };
    let waiters = &mut fetch.waiters;
    if waiters.try_reserve(1).is_err() {
        return false;
    }
    let Ok((caller, park)) = ParkedCaller::prepare(handler) else { return false };
    waiters.push(Waiter { caller, retry });
    park.commit();
    NEXT.store(monotonic_time_100ns(), Ordering::Release);
    true
}

/// The bytes of an image that was read for a load. They stay where they are until [`discard`].
pub(super) unsafe fn source(canonical: &[u8]) -> Option<(u64, u32)> {
    fetches().iter().filter(|fetch| fetch.keep_until.is_some())
        .find_map(|fetch| fetch.closure.image(canonical))
        .and_then(|bytes| Some((bytes.as_ptr() as u64, u32::try_from(bytes.len()).ok()?)))
}

/// The load of the driver at `path` is over. Another one reads the files again.
pub(crate) unsafe fn discard(path: &[u8]) {
    let Some(path) = canonical(path) else { return };
    if let Some(index) = position(&path) {
        let fetch = &mut fetches()[index];
        if fetch.keep_until.is_some() {
            fetch.keep_until = Some(0);
            NEXT.store(0, Ordering::Release);
        }
    }
}

pub(crate) fn next_deadline() -> Option<u64> {
    // SAFETY: only the root service thread uses these rows.
    (ACTIVE.load(Ordering::Acquire) || unsafe { !fetches().is_empty() })
        .then(|| crate::completion_retry::row_deadline(NEXT.load(Ordering::Acquire)))
}

/// Whether an image is being read or somebody waits for one.
pub(crate) fn outstanding() -> bool {
    ACTIVE.load(Ordering::Acquire)
        || unsafe { fetches().iter() }
            .any(|fetch| fetch.keep_until.is_none() || !fetch.waiters.is_empty())
}

pub(crate) fn wake_due(now: u64) -> u64 {
    u64::from(next_deadline().is_some_and(|deadline| now >= deadline))
}

pub(crate) fn has_thread(tid: u64) -> bool {
    unsafe { fetches().iter() }.flat_map(|fetch| &fetch.waiters)
        .any(|waiter| waiter.caller.tid() == tid)
}

pub(crate) fn has_process(pi: usize, preserve_tid: Option<u64>) -> bool {
    unsafe { fetches().iter() }.flat_map(|fetch| &fetch.waiters).any(|waiter| {
        waiter.caller.caller().pi() == pi && preserve_tid != Some(waiter.caller.tid())
    })
}

/// Read on until the disk has to answer.
unsafe fn read(fetch: &mut Fetch) {
    while let Some(path) = fetch.closure.next() {
        let step = match fetch.read.as_mut() {
            Some(read) => read.advance(),
            None => match MountedSystemImageRead::at_path(path) {
                Ok(read) => {
                    fetch.read = Some(read);
                    continue;
                }
                Err(status) => SnapshotStep::Ready(Err(status)),
            },
        };
        let recorded = match step {
            SnapshotStep::Progress => continue,
            SnapshotStep::Wait => return,
            SnapshotStep::Ready(result) => {
                fetch.read = None;
                match result {
                    Ok(image) => {
                        // The loader reports an image whose imports cannot be read.
                        let imports = hosted_driver_preload::dependency_paths(
                            &image.path, image.bytes.as_ptr() as u64, image.bytes.len() as u32,
                        ).unwrap_or_default();
                        fetch.closure.read(image.bytes, &imports)
                    }
                    Err(status) => fetch.closure.missing(status),
                }
            }
            SnapshotStep::Indeterminate => {
                // Its request may still be under way, so its File and buffers stay for good.
                core::mem::forget(fetch.read.take());
                fetch.closure.missing(IO_ERROR)
            }
        };
        if let Err(ClosureError::TooLarge | ClosureError::NoMemory) = recorded {
            fetch.closure.missing(RESOURCES).expect("the image that was just read");
        }
    }
}

/// Returns true once the row can go.
unsafe fn drive(handler: &mut ExecNtHandler, fetch: &mut Fetch, now: u64) -> bool {
    read(fetch);
    let done = fetch.closure.outcome().is_some();
    if done && fetch.keep_until.is_none() {
        fetch.keep_until = Some(now.saturating_add(KEEP));
        print_str(b"[driver-image] read ");
        print_str(fetch.closure.root());
        print_str(b" images/bytes=");
        print_u64(fetch.closure.count() as u64);
        print_str(b"/");
        print_u64(fetch.closure.bytes() as u64);
        print_str(b" status=0x");
        print_hex(fetch.closure.outcome().and_then(Result::err).unwrap_or(0));
        print_str(b"\n");
    }
    let mut index = 0;
    while index < fetch.waiters.len() {
        let waiter = &mut fetch.waiters[index];
        if waiter.caller.is_parked() {
            if waiter.caller.is_gone(handler) {
                waiter.caller.cancel();
            } else if done && waiter.caller.enter_answer() {
                waiter.caller.answer(Answer::Reissue(waiter.retry));
            }
        }
        if waiter.caller.settle(handler) {
            fetch.waiters.swap_remove(index);
        } else {
            index += 1;
        }
    }
    fetch.waiters.is_empty() && fetch.keep_until.is_some_and(|until| now >= until)
}

pub(crate) unsafe fn redrive(handler: &mut ExecNtHandler) {
    let now = monotonic_time_100ns();
    if next_deadline().is_none_or(|deadline| now < deadline) || ACTIVE.swap(true, Ordering::AcqRel) {
        return;
    }
    let _durable = crate::allocator::enter_durable();
    let mut index = 0;
    // Only this pass removes rows, and new ones go behind the others.
    while index < fetches().len() {
        let fetch: *mut Fetch = &mut fetches()[index];
        if drive(handler, &mut *fetch, now) {
            fetches().remove(index);
        } else {
            index += 1;
        }
    }
    let next = fetches().iter().map(|fetch| match fetch.keep_until {
        Some(until) if fetch.waiters.is_empty() => until,
        _ => now.saturating_add(RETRY_DELAY),
    }).min();
    NEXT.store(next.unwrap_or(0), Ordering::Release);
    ACTIVE.store(false, Ordering::Release);
}
