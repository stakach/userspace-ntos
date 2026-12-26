//! `NtCreatePagingFile` (ReactOS `ntoskrnl/mm/pagefile.c`).
//!
//! The file is opened through its own file system with `SL_OPEN_PAGING_FILE`, given its minimum
//! size and then kept referenced for as long as the system runs. A paging file that already exists
//! gets the larger sizes instead. The driver may pend every step, so the caller is parked first.

use super::*;
use crate::file_irp::{FileIrp, FileIrpStep};
use crate::parked_caller::{Answer, ParkedCaller};
use crate::pagefile_work;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use driver_launch::hosted_file_capture::{self, Capture};
use nt_io_manager::{CreateOptions, CreateParameters, ShareAccess, StackFlags};
use nt_memory_manager::paging_file::{PagingFileGrowth, PagingFileSizes};
use nt_types::AccessMask;

const RETRY_DELAY: u64 = 1_000_000;
const RESOURCES: u32 = 0xc000_009a;
const STATUS_PRIVILEGE_NOT_HELD: u32 = 0xc000_0061;
const STATUS_OBJECT_NAME_INVALID: u32 = 0xc000_0033;
const STATUS_DEVICE_BUSY: u32 = nt_status::NtStatus::DEVICE_BUSY.raw() as u32;
const STATUS_FLOPPY_VOLUME: u32 = 0xc000_0164;
const STATUS_IO_DEVICE_ERROR: u32 = nt_memory_manager::data_section::STATUS_IO_DEVICE_ERROR;
const MAXIMUM_NAME_BYTES: u16 = 256;
const CASE_INSENSITIVE: bool = true;

// Delete-on-close needs DELETE; NT5 skips that check with IO_NO_PARAMETER_CHECKING.
const ACCESS: u32 = nt_fs::FILE_READ_DATA | nt_fs::FILE_WRITE_DATA | nt_fs::DELETE
    | nt_fs::SYNCHRONIZE;
const OPTIONS: u32 = nt_fs::FILE_DELETE_ON_CLOSE | nt_fs::FILE_NO_COMPRESSION
    | nt_fs::FILE_NO_INTERMEDIATE_BUFFERING;

enum Stage {
    /// The Object Manager may be busy with another request, or the volume still wait for its
    /// native disk driver. Nothing is open yet.
    Resolve,
    Create { device: u64, file: u64, relative: Vec<u16>, irp: FileIrp },
    Size { file: Capture, relative: Vec<u16>, irp: FileIrp },
    /// Another growth of a paging file may be in progress.
    Extend { file: u64 },
    Extending { growth: PagingFileGrowth<u64>, irp: FileIrp },
    Answer(u32),
    Answered,
}

struct Request {
    caller: ParkedCaller,
    name: Vec<u16>,
    sizes: PagingFileSizes,
    minimum_bytes: u64,
    stage: Stage,
}

static mut REQUESTS: Vec<Option<Request>> = Vec::new();
static ACTIVE: AtomicBool = AtomicBool::new(false);
static NEXT: AtomicU64 = AtomicU64::new(0);
static EXECUTING_TID: AtomicU64 = AtomicU64::new(0);

unsafe fn rows() -> impl Iterator<Item = &'static Request> {
    (&*core::ptr::addr_of!(REQUESTS)).iter().flatten()
}

pub(crate) fn next_deadline() -> Option<u64> {
    // SAFETY: only the root service thread uses these rows.
    (ACTIVE.load(Ordering::Acquire) || unsafe { rows() }.next().is_some())
        .then(|| crate::completion_retry::row_deadline(NEXT.load(Ordering::Acquire)))
}

pub(crate) fn wake_due(now: u64) -> u64 {
    u64::from(next_deadline().is_some_and(|deadline| now >= deadline))
}

pub(crate) fn has_thread(tid: u64) -> bool {
    EXECUTING_TID.load(Ordering::Acquire) == tid
        || unsafe { rows() }.any(|row| row.caller.tid() == tid)
}

pub(crate) fn has_process(pi: usize, preserve_tid: Option<u64>) -> bool {
    unsafe { rows() }.any(|row| {
        row.caller.caller().pi() == pi && preserve_tid != Some(row.caller.tid())
    })
}

/// NtCreatePagingFile(FileName, MinimumSize, MaximumSize, Reserved). `Ok(true)` parks the caller.
pub(crate) unsafe fn submit(handler: &mut ExecNtHandler, args: &[u64]) -> Result<bool, u32> {
    let _durable = allocator::enter_durable();
    let &[name, minimum, maximum, ..] = args else {
        return Err(nt_fs::STATUS_INVALID_PARAMETER);
    };
    if pagefile_work::store().files().is_full() {
        return Err(nt_memory_manager::paging_file::STATUS_TOO_MANY_PAGING_FILES);
    }
    if !handler.current_token_has_privilege(nt_security::SE_CREATE_PAGEFILE) {
        return Err(STATUS_PRIVILEGE_NOT_HELD);
    }
    let pi = handler.pi;
    let mut read = |address: u64| -> Result<i64, u32> {
        if address & 7 != 0 {
            return Err(nt_syscall::system_information::STATUS_DATATYPE_MISALIGNMENT);
        }
        let mut bytes = [0; 8];
        handler.process_memory_read_status(pi, address, &mut bytes)?;
        Ok(i64::from_le_bytes(bytes))
    };
    let minimum = read(minimum)?;
    let maximum = read(maximum)?;
    let sizes = PagingFileSizes::new(minimum, maximum)?;
    let name = handler.capture_process_unicode_string16(pi, name, |header| {
        let length = header.length;
        if length == 0 || length > MAXIMUM_NAME_BYTES {
            return Err(STATUS_OBJECT_NAME_INVALID);
        }
        Ok(())
    })?;

    let requests = &mut *core::ptr::addr_of_mut!(REQUESTS);
    let slot = requests.iter().position(Option::is_none);
    if slot.is_none() {
        requests.try_reserve(1).map_err(|_| RESOURCES)?;
    }
    let (caller, park) = ParkedCaller::prepare(handler)?;
    let request =
        Request { caller, name, sizes, minimum_bytes: minimum as u64, stage: Stage::Resolve };
    match slot {
        Some(index) => requests[index] = Some(request),
        None => requests.push(Some(request)),
    }
    park.commit();
    NEXT.store(monotonic_time_100ns(), Ordering::Release);
    Ok(true)
}

/// Only a disk file system can hold a paging file, and not one on a floppy.
fn check_device(device: u64) -> Result<(), u32> {
    driver_launch::require_registered_kernel_filesystem_device(device)?;
    let floppy = driver_launch::io_manager_mut()
        .device(nt_io_manager::DeviceId(device))
        .is_some_and(|device| device.characteristics
            .contains(nt_io_manager::DeviceCharacteristics::FLOPPY_DISKETTE));
    if floppy { Err(STATUS_FLOPPY_VOLUME) } else { Ok(()) }
}

unsafe fn open(name: &[u16]) -> Result<Stage, u32> {
    let (device, relative) =
        driver_launch::resolve_hosted_device_file_name(
            name, CASE_INSENSITIVE, driver_launch::DeviceNameUse::Open { desired_access: ACCESS })?;
    check_device(device)?;
    // NT starts smss after its boot drivers. Here it can be first, and the pages need the driver.
    if crate::mounted_volume::exec_volume_device() == Some(device)
        && crate::boot_storage_dma_handoff::native_takeover_pending()
    {
        return Err(STATUS_DEVICE_BUSY);
    }
    if let Some(file) = pagefile_work::find(device, &relative) {
        return Ok(Stage::Extend { file });
    }
    let file = driver_launch::allocate_hosted_file(
        device, ACCESS, ShareAccess::WRITE.bits(), OPTIONS, &relative)?;
    let parameters = CreateParameters {
        desired_access: AccessMask::from_bits_retain(ACCESS),
        share_access: ShareAccess::WRITE,
        create_options: CreateOptions::from_bits_retain(OPTIONS),
        create_disposition: nt_fs::FILE_SUPERSEDE,
        file_attributes: nt_fs::FILE_ATTRIBUTE_SYSTEM | nt_fs::FILE_ATTRIBUTE_HIDDEN,
        ..CreateParameters::default()
    };
    let irp = FileIrp::create(device, file, parameters, StackFlags::OPEN_PAGING_FILE);
    Ok(Stage::Create { device, file, relative, irp })
}

/// Give up a File this request opened, or tried to.
fn abandon(file: u64, status: u32) -> Stage {
    if let Err(refused) = driver_launch::abandon_unpublished_hosted_file(file) {
        print_str(b"[pagefile] close refused status=0x");
        print_hex(refused);
        print_str(b"\n");
    }
    Stage::Answer(status)
}

/// Do the next step. Returns false when it has to wait.
unsafe fn advance(request: &mut Request) -> bool {
    let stage = core::mem::replace(&mut request.stage, Stage::Answered);
    let (stage, moved) = match stage {
        Stage::Resolve => match open(&request.name) {
            Ok(stage) => (stage, true),
            Err(STATUS_DEVICE_BUSY) => (Stage::Resolve, false),
            Err(status) => (Stage::Answer(status), true),
        },
        Stage::Create { device, file, relative, mut irp } => match irp.poll() {
            FileIrpStep::Waiting => (Stage::Create { device, file, relative, irp }, false),
            FileIrpStep::Done(0) => match hosted_file_capture::capture(file, device, ACCESS) {
                Ok(capture) => {
                    let irp = FileIrp::set_end_of_file(device, file, request.minimum_bytes);
                    (Stage::Size { file: capture, relative, irp }, true)
                }
                Err(status) => (abandon(file, status), true),
            },
            FileIrpStep::Done(status) => (abandon(file, status), true),
            FileIrpStep::Uncertain => (Stage::Answer(STATUS_IO_DEVICE_ERROR), true),
        },
        Stage::Size { file, relative, mut irp } => match irp.poll() {
            FileIrpStep::Waiting => (Stage::Size { file, relative, irp }, false),
            FileIrpStep::Done(0) => {
                let id = file.file_id();
                let name = core::mem::take(&mut request.name);
                match pagefile_work::add(file, relative, name, request.sizes) {
                    Ok(()) => (Stage::Answer(0), true),
                    Err(status) => (abandon(id, status), true),
                }
            }
            FileIrpStep::Done(status) => {
                let id = file.file_id();
                drop(file);
                (abandon(id, status), true)
            }
            FileIrpStep::Uncertain => {
                // The driver may still use the File, so it stays referenced for good.
                core::mem::forget(file);
                (Stage::Answer(STATUS_IO_DEVICE_ERROR), true)
            }
        },
        Stage::Extend { file } => {
            if !pagefile_work::claim_growth() {
                (Stage::Extend { file }, false)
            } else {
                match pagefile_work::store().files().extension(file, request.sizes) {
                    Ok(growth) => {
                        let irp = pagefile_work::set_size(growth);
                        (Stage::Extending { growth, irp }, true)
                    }
                    Err(status) => {
                        pagefile_work::release_growth();
                        (Stage::Answer(status), true)
                    }
                }
            }
        }
        Stage::Extending { growth, mut irp } => match irp.poll() {
            FileIrpStep::Waiting => (Stage::Extending { growth, irp }, false),
            FileIrpStep::Done(status) => {
                let status = pagefile_work::finish_growth(growth, status);
                (Stage::Answer(status), true)
            }
            // The size is unknown: no file grows again.
            FileIrpStep::Uncertain => (Stage::Answer(STATUS_IO_DEVICE_ERROR), true),
        },
        done @ (Stage::Answer(_) | Stage::Answered) => (done, false),
    };
    request.stage = stage;
    moved
}

/// Returns true once the row can go.
unsafe fn drive(handler: &mut ExecNtHandler, request: &mut Request) -> bool {
    if matches!(request.stage, Stage::Resolve) && request.caller.is_gone(handler) {
        request.caller.cancel();
        request.stage = Stage::Answered;
    }
    while advance(request) {}
    if let Stage::Answer(status) = request.stage {
        if request.caller.is_gone(handler) {
            request.caller.cancel();
            request.stage = Stage::Answered;
        } else if request.caller.enter_answer() {
            request.caller.answer(Answer::Status(status));
            request.stage = Stage::Answered;
        }
    }
    matches!(request.stage, Stage::Answered) && request.caller.settle(handler)
}

pub(crate) unsafe fn redrive(handler: &mut ExecNtHandler) {
    if next_deadline().is_none_or(|deadline| monotonic_time_100ns() < deadline)
        || ACTIVE.swap(true, Ordering::AcqRel)
    {
        return;
    }
    let _durable = allocator::enter_durable();
    let requests = core::ptr::addr_of_mut!(REQUESTS);
    for index in 0..(*requests).len() {
        let Some(mut request) = (&mut *requests)[index].take() else { continue };
        EXECUTING_TID.store(request.caller.tid(), Ordering::Release);
        if !drive(handler, &mut request) {
            (&mut *requests)[index] = Some(request);
        }
        EXECUTING_TID.store(0, Ordering::Release);
    }
    NEXT.store(monotonic_time_100ns().saturating_add(RETRY_DELAY), Ordering::Release);
    ACTIVE.store(false, Ordering::Release);
}
