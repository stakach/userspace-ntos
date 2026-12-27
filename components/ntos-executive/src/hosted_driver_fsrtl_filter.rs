//! What a file system filter manager imports beyond contexts and create parameters: the
//! section and flush callbacks, a wait that ends with its request, and the calls whose
//! mechanism this system does not have.

use super::*;

/// `EXTENDED_DRIVER_EXTENSION.FsFilterCallbacks`.
const FS_FILTER_CALLBACKS: u64 = 0x30;
/// `FS_FILTER_CALLBACKS`: its size, padding and seven pairs of routines.
const CALLBACKS_BYTES: u32 = 8 + 14 * 8;
const _: () = assert!(FS_FILTER_CALLBACKS + 8 <= WDM_X64_DRIVER_EXTENSION_SIZE as u64);

/// `NTSTATUS FsRtlRegisterFileSystemFilterCallbacks(PDRIVER_OBJECT, PFS_FILTER_CALLBACKS)`.
/// The driver extension owns the copy. Whoever acquires a file for a section or a flush reads it
/// there; nothing in this system does that for a driver's file system yet.
unsafe extern "win64" fn register_callbacks(driver: u64, callbacks: *const u32) -> i32 {
    if driver == 0 || callbacks.is_null() || callbacks.read_unaligned() != CALLBACKS_BYTES {
        return STATUS_INVALID_PARAMETER;
    }
    let extension = read_unaligned((driver + WDM_X64_DRIVER_EXTENSION_OFFSET as u64) as *const u64);
    if extension == 0 {
        return STATUS_INVALID_PARAMETER;
    }
    let copy = pool_alloc(u64::from(CALLBACKS_BYTES));
    if copy == 0 {
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    core::ptr::copy_nonoverlapping(
        callbacks.cast::<u8>(),
        copy as *mut u8,
        CALLBACKS_BYTES as usize,
    );
    let slot = &*((extension + FS_FILTER_CALLBACKS) as *const AtomicU64);
    let previous = slot.swap(copy, Ordering::AcqRel);
    if previous != 0 {
        s_ex_free_pool(previous);
    }
    STATUS_SUCCESS
}

/// `NTSTATUS FsRtlCancellableWaitForMultipleObjects(ULONG, PVOID[], WAIT_TYPE, PLARGE_INTEGER,
/// PKWAIT_BLOCK, PIRP)`. A request that is cancelled during the wait does not end it early: the
/// caller sees the cancellation once one of the objects or the timeout does.
unsafe extern "win64" fn cancellable_wait(
    count: u32,
    objects: u64,
    wait_type: u32,
    timeout: u64,
    wait_blocks: u64,
    irp: u64,
) -> i32 {
    let cancelled = || {
        irp != 0
            && (&*((irp + WDM_X64_IRP_CANCEL_OFFSET) as *const core::sync::atomic::AtomicU8))
                .load(Ordering::Acquire)
                != 0
    };
    if cancelled() {
        return nt_status::NtStatus::CANCELLED.raw();
    }
    let status =
        s_ke_wait_for_multiple_objects(count, objects, wait_type, 0, 0, 0, timeout, wait_blocks);
    if status == nt_status::NtStatus::TIMEOUT.raw() && cancelled() {
        return nt_status::NtStatus::CANCELLED.raw();
    }
    status
}

/// `NTSTATUS FsRtlCreateSectionForDataScan(PHANDLE, PVOID *, PLARGE_INTEGER, ...)`. A driver's
/// file object has no data section here.
unsafe extern "win64" fn section_for_data_scan(
    handle: *mut u64,
    object: *mut u64,
    file_size: *mut i64,
) -> i32 {
    if !handle.is_null() {
        handle.write_unaligned(0);
    }
    if !object.is_null() {
        object.write_unaligned(0);
    }
    if !file_size.is_null() {
        file_size.write_unaligned(0);
    }
    STATUS_NOT_SUPPORTED
}

/// `NTSTATUS ObReferenceObjectByName(PUNICODE_STRING, ULONG, PACCESS_STATE, ACCESS_MASK,
/// POBJECT_TYPE, KPROCESSOR_MODE, PVOID, PVOID *)`. `ObCreateObject` refuses a name, so a driver's
/// own type has no named object to find.
unsafe extern "win64" fn reference_by_name(
    _name: u64,
    _attributes: u32,
    _access_state: u64,
    _access: u32,
    _object_type: u64,
    _mode: u8,
    _parse_context: u64,
    object: *mut u64,
) -> i32 {
    if !object.is_null() {
        object.write_unaligned(0);
    }
    STATUS_NOT_SUPPORTED
}

/// `NTSTATUS ObGetObjectSecurity(PVOID, PSECURITY_DESCRIPTOR *, PBOOLEAN)`. Success without a
/// descriptor would mean that everybody has access.
unsafe extern "win64" fn object_security(
    _object: u64,
    descriptor: *mut u64,
    allocated: *mut u8,
) -> i32 {
    if !descriptor.is_null() {
        descriptor.write_unaligned(0);
    }
    if !allocated.is_null() {
        allocated.write_unaligned(0);
    }
    STATUS_NOT_SUPPORTED
}

/// `VOID ObReleaseObjectSecurity(PSECURITY_DESCRIPTOR, BOOLEAN)`.
unsafe extern "win64" fn release_object_security(descriptor: u64, allocated: u8) {
    if descriptor != 0 && allocated != 0 {
        s_ex_free_pool(descriptor);
    }
}

pub(super) fn bind(reg: &mut DriverExportRegistry) {
    let exports: [(&'static str, u64); 6] = [
        ("FsRtlRegisterFileSystemFilterCallbacks", register_callbacks as *const () as u64),
        ("FsRtlCancellableWaitForMultipleObjects", cancellable_wait as *const () as u64),
        ("FsRtlCreateSectionForDataScan", section_for_data_scan as *const () as u64),
        ("ObReferenceObjectByName", reference_by_name as *const () as u64),
        ("ObGetObjectSecurity", object_security as *const () as u64),
        ("ObReleaseObjectSecurity", release_object_security as *const () as u64),
    ];
    for (name, address) in exports {
        reg.bind(name, address);
    }
}
