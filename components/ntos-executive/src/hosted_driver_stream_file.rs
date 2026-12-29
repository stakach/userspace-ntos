//! `IoCreateStreamFileObject[Lite]`: a file object a file system makes for itself, without an open.
//!
//! It lives in the driver's own pool and only that driver knows it, so its reference count is
//! kept here. The last reference sends `IRP_MJ_CLOSE`.

use super::hosted_driver_file_request::FileRequest;
use super::*;
use nt_io_manager::irp_request_flags::IRP_SYNCHRONOUS_API;

const IRP_CLOSE_OPERATION: u32 = 0x0000_0400;
const IRP_CREATE_OPERATION: u32 = 0x0000_0080;
const FILE_OPEN: u32 = 1;
const FILE_FLAGS: u64 = 0x50;
const FILE_VPB: u64 = 0x10;
const FILE_NAME_BUFFER: u64 = 0x60;
const FO_STREAM_FILE: u32 = 0x0000_0100;
const FO_CLEANUP_COMPLETE: u32 = 0x0000_4000;
const FO_HANDLE_CREATED: u32 = 0x0004_0000;
const DEVICE_VPB: u64 = 0x38;
const VPB_REFERENCE_COUNT: u64 = 0x1C;
const HIGHEST_CLOSE_IRQL: u8 = APC_LEVEL;

/// What follows the FILE_OBJECT in its allocation.
#[repr(C)]
struct Trailer {
    references: AtomicU64,
    /// WORK_QUEUE_ITEM, for a last reference dropped at DISPATCH_LEVEL.
    close_later: [u64; 4],
}

const TRAILER: u64 = (WDM_X64_FILE_OBJECT_SIZE as u64).next_multiple_of(8);
const ALLOCATION: u64 = TRAILER + core::mem::size_of::<Trailer>() as u64;

unsafe fn trailer(file: u64) -> Option<&'static Trailer> {
    let known = file_object_in_local_pool(file)
        && read_unaligned((file + FILE_FLAGS) as *const u32) & FO_STREAM_FILE != 0
        && component_pool_allocation_capacity(file).is_some_and(|size| size >= ALLOCATION)
        && !hosted_file_objects::fo_is_registered(file);
    known.then(|| &*((file + TRAILER) as *const Trailer))
}

/// Whether `object` is a stream file object; if so it has one more reference.
pub(super) unsafe fn retain_if_stream(object: u64) -> bool {
    let Some(trailer) = trailer(object) else { return false };
    if trailer.references.fetch_add(1, Ordering::Relaxed) == 0 {
        crate::provider_bugcheck::report(0x18, [0, object, 1, 0]); // REFERENCE_BY_POINTER
    }
    true
}

/// Whether `object` is a stream file object; if so it has one reference less.
pub(super) unsafe fn release_if_stream(object: u64) -> bool {
    let Some(trailer) = trailer(object) else { return false };
    match trailer.references.fetch_sub(1, Ordering::AcqRel) {
        0 => crate::provider_bugcheck::report(0x18, [0, object, 2, u64::MAX]),
        1 if hosted_current_irql() <= HIGHEST_CLOSE_IRQL => delete(object),
        1 => {
            let item = trailer.close_later.as_ptr() as u64;
            write_unaligned((item + 0x10) as *mut u64, delete as *const () as usize as u64);
            write_unaligned((item + 0x18) as *mut u64, object);
            s_ex_queue_work_item(item, 1);
        }
        _ => {}
    }
    true
}

/// `IopDeleteFile` for an object without an open.
extern "win64" fn delete(file: u64) {
    unsafe {
        let close = FileRequest::new(file, major::IRP_MJ_CLOSE, IRP_CLOSE_OPERATION | IRP_SYNCHRONOUS_API);
        let _ = close.send();
        release_storage(file);
    }
}

unsafe fn release_storage(file: u64) {
    let device = read_unaligned((file + 0x08) as *const u64);
    // The file system named the volume block when it adopted the object.
    count_volume_block(read_unaligned((file + FILE_VPB) as *const u64), false);
    let name = read_unaligned((file + FILE_NAME_BUFFER) as *const u64);
    if name != 0 {
        s_ex_free_pool(name);
    }
    pool_free(file);
    s_obf_dereference_object(device);
}

unsafe fn count_volume_block(vpb: u64, up: bool) {
    if vpb != 0 {
        let count = &*((vpb + VPB_REFERENCE_COUNT) as *const AtomicU32);
        count.fetch_add(if up { 1 } else { u32::MAX }, Ordering::Relaxed);
    }
}

/// `PFILE_OBJECT IoCreateStreamFileObject(PFILE_OBJECT, PDEVICE_OBJECT)`; a failure is raised.
/// `IoCreateStreamFileObjectLite` does the same without the cleanup request.
pub(super) unsafe fn create(related: u64, device: u64, cleanup: bool) -> Result<u64, i32> {
    let device = if related != 0 { read_unaligned((related + 0x08) as *const u64) } else { device };
    let file = allocate(device)?;
    if cleanup {
        send_cleanup(file);
    }
    Ok(file)
}

/// A kernel-mode open of `device`, which belongs to this driver, whose handle is closed again. The
/// file object has one reference, as `IoGetDeviceObjectPointer` leaves it.
pub(super) unsafe fn open(device: u64, desired_access: u32) -> Result<u64, i32> {
    let file = allocate(device)?;
    // IO_SECURITY_CONTEXT: { SecurityQos, AccessState, DesiredAccess, FullCreateOptions }.
    let security_context = [0u64, 0, u64::from(desired_access)];
    let mut create = FileRequest::new(file, major::IRP_MJ_CREATE, IRP_CREATE_OPERATION | IRP_SYNCHRONOUS_API);
    create.parameters = WdmIoStackParameters::Create {
        security_context: security_context.as_ptr() as u64,
        options: FILE_OPEN << 24,
        file_attributes: 0,
        share_access: 0,
        ea_length: 0,
        named_pipe_parameters: None,
    };
    let (Ok((status, _)) | Err(status)) = create.send();
    if status < 0 {
        // A file that was never opened gets no close.
        release_storage(file);
        return Err(status);
    }
    send_cleanup(file);
    Ok(file)
}

/// The handle NT makes and closes at once ends in this request.
unsafe fn send_cleanup(file: u64) {
    let cleanup = FileRequest::new(file, major::IRP_MJ_CLEANUP, IRP_CLOSE_OPERATION | IRP_SYNCHRONOUS_API);
    let _ = cleanup.send();
    let flags = (file + FILE_FLAGS) as *mut u32;
    flags.write_unaligned(flags.read_unaligned() | FO_CLEANUP_COMPLETE);
}

unsafe fn allocate(device: u64) -> Result<u64, i32> {
    if hosted_synchronous_fsd_request::device_contract(device).is_none() {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let file = pool_alloc_zeroed(ALLOCATION);
    if file == 0 {
        return Err(STATUS_INSUFFICIENT_RESOURCES);
    }
    let bytes = core::slice::from_raw_parts_mut(file as *mut u8, WDM_X64_FILE_OBJECT_SIZE);
    let init = nt_io_manager::WdmFileObjectInit {
        file_object_address: file,
        device_object: device,
        ..Default::default()
    };
    if nt_io_manager::write_wdm_file_object(bytes, init).is_err() {
        pool_free(file);
        return Err(STATUS_INVALID_PARAMETER);
    }
    (*((file + TRAILER) as *const Trailer)).references.store(1, Ordering::Relaxed);
    let flags = (file + FILE_FLAGS) as *mut u32;
    flags.write_unaligned(FO_STREAM_FILE | FO_HANDLE_CREATED);
    s_obf_reference_object(device);
    count_volume_block(read_unaligned((device + DEVICE_VPB) as *const u64), true);
    Ok(file)
}
