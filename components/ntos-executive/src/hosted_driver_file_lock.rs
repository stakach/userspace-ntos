//! Byte-range locks for file system drivers (`FsRtl*FileLock*`), over [`nt_fsrtl::file_lock`].
//!
//! The word that holds the lists is their lock. A request is completed, and a routine of the
//! driver called, only while nobody has it.

use super::*;
use nt_fsrtl::byte_range::{ByteRange, LockOwner, RangeLock};
use nt_fsrtl::file_lock::{Entry, FileLock, FileLockInfo, Locks, Outcome};
use nt_status::NtStatus;

/// The stack location of a lock, read or write request.
#[repr(C)]
struct AccessLocation {
    major: u8,
    minor: u8,
    flags: u8,
    control: u8,
    /// `PLARGE_INTEGER` for a lock request, otherwise a count of bytes.
    length: u64,
    key: u32,
    offset: u64,
    /// The rest of the parameter union.
    _parameters: u64,
    device: u64,
    file_object: u64,
}
const _: () = {
    assert!(core::mem::offset_of!(AccessLocation, length) == 0x08);
    assert!(core::mem::offset_of!(AccessLocation, key) == 0x10);
    assert!(core::mem::offset_of!(AccessLocation, offset) == 0x18);
    assert!(core::mem::offset_of!(AccessLocation, device) == WDM_X64_IO_STACK_DEVICE_OBJECT_OFFSET as usize);
    assert!(core::mem::offset_of!(AccessLocation, file_object) == 0x30);
    assert!(core::mem::offset_of!(AccessLocation, control) == WDM_X64_IO_STACK_CONTROL_OFFSET as usize);
};

const IRP_MN_LOCK: u8 = 1;
const IRP_MN_UNLOCK_SINGLE: u8 = 2;
const IRP_MN_UNLOCK_ALL: u8 = 3;
const IRP_MN_UNLOCK_ALL_BY_KEY: u8 = 4;
const SL_FAIL_IMMEDIATELY: u8 = 1;
const SL_EXCLUSIVE_LOCK: u8 = 2;
const SL_PENDING_RETURNED: u8 = 1;

const IRP_CURRENT_STACK_LOCATION: u64 = 0xB8;

unsafe fn location(irp: u64) -> *mut AccessLocation {
    read_unaligned((irp + IRP_CURRENT_STACK_LOCATION) as *const *mut AccessLocation)
}

unsafe fn slot<'a>(lock: *mut FileLock) -> &'a AtomicU64 {
    AtomicU64::from_ptr(&raw mut (*lock).locks)
}

/// Run `work` on the file's locks, if it ever had one, and publish afterwards whether it has any.
unsafe fn with_locks<T>(lock: *mut FileLock, work: impl FnOnce(*mut Locks) -> T) -> Option<T> {
    nt_fsrtl::with_locked_slot(slot(lock), crate::yield_now, |locks| {
        let locks = *locks as *mut Locks;
        if locks.is_null() { return None; }
        let result = work(locks);
        publish(lock, locks);
        Some(result)
    })
}

unsafe fn publish(lock: *mut FileLock, locks: *const Locks) {
    let any = Locks::has_granted(locks) || Locks::has_waiting(locks);
    write_volatile(&raw mut (*lock).fast_io_questionable, u8::from(any));
}

/// Take a waiting request from its cancel routine. False says that routine has it already.
unsafe fn claim(irp: u64) -> bool {
    s_io_set_cancel_routine(irp, 0) != 0
}

/// Complete a lock request the way the file system asked for. The routine's answer decides
/// whether a lock that was granted stays.
unsafe fn complete(lock: *mut FileLock, context: u64, irp: u64, status: i32) -> i32 {
    write_unaligned((irp + WDM_X64_IRP_IO_STATUS_STATUS_OFFSET) as *mut i32, status);
    let routine = (*lock).complete;
    if routine != 0 {
        return call_hosted_pe(routine, &[context, irp]) as i32;
    }
    write_unaligned((irp + WDM_X64_IRP_IO_STATUS_INFORMATION_OFFSET) as *mut u64, 0);
    s_io_complete_request(irp, 0);
    status
}

/// Grant every waiting request that nothing blocks any more.
unsafe fn grant_waiting(lock: *mut FileLock) {
    while let Some(Some((entry, irp, context))) = with_locks(lock, |locks| {
        Locks::grant_next(locks, |entry| claim((*entry).irp)).map(|entry| {
            let irp = core::mem::take(&mut (*entry).irp);
            (entry as u64, irp, (*entry).context)
        })
    }) {
        if complete(lock, context, irp, STATUS_SUCCESS) < 0 {
            withdraw(lock, entry);
        }
    }
}

/// Take back a granted lock that the file system did not accept, unless it is gone already.
unsafe fn withdraw(lock: *mut FileLock, entry: u64) {
    let taken = with_locks(lock, |locks| {
        Locks::take_granted(locks, |granted| core::ptr::from_ref(granted) as u64 == entry)
    });
    if let Some(Some(entry)) = taken {
        s_ex_free_pool(entry as u64);
    }
}

/// `DRIVER_CANCEL` of a waiting lock request.
unsafe extern "win64" fn cancel(_device: u64, irp: u64) {
    let irql = read_unaligned((irp + WDM_X64_IRP_CANCEL_IRQL_OFFSET) as *const u8);
    let lock = read_unaligned(
        (irp + WDM_X64_IRP_IO_STATUS_INFORMATION_OFFSET) as *const *mut FileLock);
    s_io_release_cancel_spin_lock(irql);
    let Some(Some(entry)) =
        with_locks(lock, |locks| Locks::take_waiting(locks, |entry| entry.irp == irp))
    else { return; };
    let context = (*entry).context;
    s_ex_free_pool(entry as u64);
    // Later requests waited for this one too.
    grant_waiting(lock);
    complete(lock, context, irp, NtStatus::CANCELLED.raw());
}

unsafe fn initialize(lock: *mut FileLock, complete: u64, unlock: u64) {
    lock.write(FileLock {
        complete,
        unlock,
        fast_io_questionable: 0,
        locks: 0,
        last_returned: FileLockInfo::default(),
        last_returned_lock: 0,
        requests_in_progress: 0,
    });
}

/// Ask for a lock. `None` says that it would have to wait and there is no request to do so.
unsafe fn request(
    file: *mut FileLock,
    lock: RangeLock,
    fail_immediately: bool,
    irp: u64,
    context: u64,
) -> Option<i32> {
    let answer = |status: i32| {
        Some(if irp == 0 { status } else { unsafe { complete(file, context, irp, status) } })
    };
    if !lock.range.is_valid() { return answer(nt_fsrtl::STATUS_INVALID_PARAMETER); }
    // The pool may wait, so everything is made before the lists are taken.
    let entry = pool_alloc(core::mem::size_of::<Entry>() as u64) as *mut Entry;
    let made = if slot(file).load(Ordering::Acquire) == 0 {
        pool_alloc(core::mem::size_of::<Locks>() as u64) as *mut Locks
    } else {
        core::ptr::null_mut()
    };
    if entry.is_null() || (made.is_null() && slot(file).load(Ordering::Acquire) == 0) {
        if !entry.is_null() { s_ex_free_pool(entry as u64); }
        return answer(STATUS_INSUFFICIENT_RESOURCES);
    }
    entry.write(Entry::new(lock, irp, context));
    let (outcome, used) = nt_fsrtl::with_locked_slot(slot(file), crate::yield_now, |head| {
        let used = *head == 0;
        if used {
            Locks::initialize(made);
            *head = made as u64;
        }
        let locks = *head as *mut Locks;
        let mut outcome = Some(Locks::request(locks, entry, !fail_immediately));
        if outcome == Some(Outcome::Waiting) {
            (*location(irp)).control |= SL_PENDING_RETURNED;
            write_unaligned(
                (irp + WDM_X64_IRP_IO_STATUS_INFORMATION_OFFSET) as *mut u64, file as u64);
            s_io_set_cancel_routine(irp, cancel as *const () as usize as u64);
            // Cancelled before it had a routine: nobody else will end it.
            let cancelled = read_volatile((irp + WDM_X64_IRP_CANCEL_OFFSET) as *const u8) != 0;
            if cancelled && claim(irp) {
                Locks::take_waiting(locks, |waiting| waiting.irp == irp);
                outcome = None;
            }
        } else if outcome == Some(Outcome::Granted) {
            (*entry).irp = 0;
        }
        publish(file, locks);
        (outcome, used)
    });
    if !used && !made.is_null() { s_ex_free_pool(made as u64); }
    match outcome {
        Some(Outcome::Granted) => {
            let status = answer(STATUS_SUCCESS);
            if status.is_some_and(|status| status < 0) { withdraw(file, entry as u64); }
            status
        }
        Some(Outcome::Waiting) => Some(NtStatus::PENDING.raw()),
        Some(Outcome::Refused) => {
            s_ex_free_pool(entry as u64);
            if irp == 0 && !fail_immediately { return None; }
            answer(NtStatus::LOCK_NOT_GRANTED.raw())
        }
        None => {
            s_ex_free_pool(entry as u64);
            complete(file, context, irp, NtStatus::CANCELLED.raw());
            Some(NtStatus::PENDING.raw())
        }
    }
}

/// Release the granted locks that `is` selects, and tell the file system about each.
unsafe fn unlock(
    file: *mut FileLock,
    context: u64,
    only_one: bool,
    is: impl Fn(&FileLockInfo) -> bool,
) -> usize {
    let mut released = 0;
    while let Some(Some(entry)) =
        with_locks(file, |locks| Locks::take_granted(locks, |entry| is(&entry.info)))
    {
        released += 1;
        if (*file).unlock != 0 {
            call_hosted_pe((*file).unlock, &[context, &raw mut (*entry).info as u64]);
        }
        s_ex_free_pool(entry as u64);
        if only_one { break; }
    }
    released
}

/// End the waiting requests that `is` selects. One that is being cancelled ends by itself.
unsafe fn refuse_waiting(file: *mut FileLock, status: i32, is: impl Fn(&FileLockInfo) -> bool) {
    while let Some(Some(entry)) =
        with_locks(file, |locks| Locks::take_waiting(locks, |entry| is(&entry.info) && claim(entry.irp)))
    {
        let (irp, context) = ((*entry).irp, (*entry).context);
        s_ex_free_pool(entry as u64);
        complete(file, context, irp, status);
    }
}

unsafe fn unlock_many(
    file: *mut FileLock,
    context: u64,
    is: impl Fn(&FileLockInfo) -> bool,
) -> i32 {
    if with_locks(file, |locks| Locks::has_granted(locks)) != Some(true) {
        return NtStatus::RANGE_NOT_LOCKED.raw();
    }
    unlock(file, context, false, &is);
    refuse_waiting(file, NtStatus::CANCELLED.raw(), &is);
    grant_waiting(file);
    STATUS_SUCCESS
}

unsafe extern "win64" fn initialize_file_lock(lock: *mut FileLock, complete: u64, unlock: u64) {
    if !lock.is_null() { initialize(lock, complete, unlock); }
}

unsafe extern "win64" fn allocate_file_lock(complete: u64, unlock: u64) -> *mut FileLock {
    let lock = pool_alloc(core::mem::size_of::<FileLock>() as u64) as *mut FileLock;
    if !lock.is_null() { initialize(lock, complete, unlock); }
    lock
}

unsafe extern "win64" fn uninitialize_file_lock(lock: *mut FileLock) {
    if lock.is_null() || slot(lock).load(Ordering::Acquire) == 0 { return; }
    while let Some(Some(entry)) = with_locks(lock, |locks| Locks::take_granted(locks, |_| true)) {
        s_ex_free_pool(entry as u64);
    }
    refuse_waiting(lock, NtStatus::RANGE_NOT_LOCKED.raw(), |_| true);
    // A cancel routine on its way still has to find its request.
    while with_locks(lock, |locks| Locks::has_waiting(locks)) == Some(true) { crate::yield_now(); }
    let locks = nt_fsrtl::with_locked_slot(slot(lock), crate::yield_now, core::mem::take);
    s_ex_free_pool(locks);
}

unsafe extern "win64" fn free_file_lock(lock: *mut FileLock) {
    if lock.is_null() { return; }
    uninitialize_file_lock(lock);
    s_ex_free_pool(lock as u64);
}

/// `BOOLEAN FsRtlPrivateLock(...)`: false when a caller without a request would have to wait.
unsafe extern "win64" fn private_lock(
    file: *mut FileLock,
    file_object: u64,
    offset: *const u64,
    length: *const u64,
    process: u64,
    key: u32,
    fail_immediately: u8,
    exclusive: u8,
    iosb: *mut [u64; 2],
    irp: u64,
    context: u64,
    _synchronized: u8,
) -> u8 {
    let lock = RangeLock {
        range: ByteRange { start: offset.read_unaligned(), length: length.read_unaligned() },
        owner: LockOwner::new(file_object, process, key),
        exclusive: exclusive != 0,
    };
    let Some(status) = request(file, lock, fail_immediately != 0, irp, context) else { return 0; };
    iosb.write_unaligned([u64::from(status as u32), 0]);
    1
}

unsafe extern "win64" fn unlock_single(
    file: *mut FileLock,
    file_object: u64,
    offset: *const u64,
    length: *const u64,
    process: u64,
    key: u32,
    context: u64,
    _synchronized: u8,
) -> i32 {
    let range = ByteRange { start: offset.read_unaligned(), length: length.read_unaligned() };
    let owner = LockOwner::new(file_object, process, key);
    let released = unlock(file, context, true, |info| {
        let lock = info.lock();
        lock.range == range && lock.owner == owner
    });
    if released == 0 { return NtStatus::RANGE_NOT_LOCKED.raw(); }
    grant_waiting(file);
    STATUS_SUCCESS
}

unsafe extern "win64" fn unlock_all(
    file: *mut FileLock, file_object: u64, process: u64, context: u64,
) -> i32 {
    unlock_many(file, context, |info| info.file_object == file_object && info.process == process)
}

unsafe extern "win64" fn unlock_all_by_key(
    file: *mut FileLock, file_object: u64, process: u64, key: u32, context: u64,
) -> i32 {
    unlock_many(file, context, |info| {
        info.file_object == file_object && info.process == process && info.key == key
    })
}

/// `NTSTATUS FsRtlProcessFileLock(PFILE_LOCK, PIRP, PVOID)`: completes the request, now or later.
unsafe extern "win64" fn process_file_lock(file: *mut FileLock, irp: u64, context: u64) -> i32 {
    let stack = location(irp);
    let (file_object, key, offset) = ((*stack).file_object, (*stack).key, &raw const (*stack).offset);
    let process = s_io_get_requestor_process(irp);
    let status = match (*stack).minor {
        IRP_MN_LOCK => {
            let lock = RangeLock {
                range: ByteRange {
                    start: (*stack).offset,
                    length: ((*stack).length as *const u64).read_unaligned(),
                },
                owner: LockOwner::new(file_object, process, key),
                exclusive: (*stack).flags & SL_EXCLUSIVE_LOCK != 0,
            };
            let fail_immediately = (*stack).flags & SL_FAIL_IMMEDIATELY != 0;
            return request(file, lock, fail_immediately, irp, context)
                .unwrap_or(NtStatus::LOCK_NOT_GRANTED.raw());
        }
        IRP_MN_UNLOCK_SINGLE => unlock_single(
            file, file_object, offset, (*stack).length as *const u64, process, key, context, 0),
        IRP_MN_UNLOCK_ALL => unlock_all(file, file_object, process, context),
        IRP_MN_UNLOCK_ALL_BY_KEY => unlock_all_by_key(file, file_object, process, key, context),
        _ => nt_fsrtl::STATUS_INVALID_DEVICE_REQUEST,
    };
    complete(file, context, irp, status)
}

unsafe fn may_access(
    file: *mut FileLock, owner: LockOwner, range: ByteRange, write: bool,
) -> u8 {
    let allowed = with_locks(file, |locks| {
        if write { Locks::may_write(locks, owner, range) } else { Locks::may_read(locks, owner, range) }
    });
    u8::from(allowed.unwrap_or(true))
}

unsafe fn may_transfer(file: *mut FileLock, irp: u64, write: bool) -> u8 {
    if slot(file).load(Ordering::Acquire) == 0 { return 1; }
    let stack = location(irp);
    let owner = LockOwner::new((*stack).file_object, s_io_get_requestor_process(irp), (*stack).key);
    let length = u64::from((*stack).length as u32);
    may_access(file, owner, ByteRange { start: (*stack).offset, length }, write)
}

unsafe extern "win64" fn check_read(file: *mut FileLock, irp: u64) -> u8 {
    may_transfer(file, irp, false)
}

unsafe extern "win64" fn check_write(file: *mut FileLock, irp: u64) -> u8 {
    may_transfer(file, irp, true)
}

unsafe extern "win64" fn fast_check_read(
    file: *mut FileLock, start: *const u64, length: *const u64,
    key: u32, file_object: u64, process: u64,
) -> u8 {
    let range = ByteRange { start: start.read_unaligned(), length: length.read_unaligned() };
    may_access(file, LockOwner::new(file_object, process, key), range, false)
}

unsafe extern "win64" fn fast_check_write(
    file: *mut FileLock, start: *const u64, length: *const u64,
    key: u32, file_object: u64, process: u64,
) -> u8 {
    let range = ByteRange { start: start.read_unaligned(), length: length.read_unaligned() };
    may_access(file, LockOwner::new(file_object, process, key), range, true)
}

/// `BOOLEAN FsRtlCheckLockForOplockRequest(PFILE_LOCK, PLARGE_INTEGER)`: true when no lock lies
/// within the file's allocation.
unsafe extern "win64" fn check_oplock(file: *mut FileLock, allocation: *const u64) -> u8 {
    let allocation = allocation.read_unaligned();
    let first = with_locks(file, |locks| Locks::next(locks, None).map(|entry| (*entry).info.start));
    u8::from(!matches!(first, Some(Some(start)) if start < allocation))
}

/// `PFILE_LOCK_INFO FsRtlGetNextFileLock(PFILE_LOCK, BOOLEAN)`. The record is the lock's own.
unsafe extern "win64" fn next_file_lock(file: *mut FileLock, restart: u8) -> *mut FileLockInfo {
    let last = (restart == 0).then(|| ((*file).last_returned_lock, (*file).last_returned.start));
    let next = with_locks(file, |locks| {
        Locks::next(locks, last).map(|entry| (entry as u64, (*entry).info))
    });
    let Some(Some((entry, info))) = next else { return core::ptr::null_mut(); };
    (*file).last_returned_lock = entry;
    (*file).last_returned = info;
    &raw mut (*file).last_returned
}

unsafe extern "win64" fn has_waiting(file: *mut FileLock) -> u8 {
    u8::from(with_locks(file, |locks| Locks::has_waiting(locks)) == Some(true))
}

unsafe extern "win64" fn has_locks_or_requests(file: *mut FileLock) -> u8 {
    u8::from(read_volatile(&raw const (*file).fast_io_questionable) != 0
        || read_volatile(&raw const (*file).requests_in_progress) != 0)
}

pub(super) fn bind(reg: &mut DriverExportRegistry) {
    let exports: [(&'static str, u64); 17] = [
        ("FsRtlInitializeFileLock", initialize_file_lock as *const () as u64),
        ("FsRtlUninitializeFileLock", uninitialize_file_lock as *const () as u64),
        ("FsRtlAllocateFileLock", allocate_file_lock as *const () as u64),
        ("FsRtlFreeFileLock", free_file_lock as *const () as u64),
        ("FsRtlProcessFileLock", process_file_lock as *const () as u64),
        ("FsRtlPrivateLock", private_lock as *const () as u64),
        ("FsRtlFastUnlockSingle", unlock_single as *const () as u64),
        ("FsRtlFastUnlockAll", unlock_all as *const () as u64),
        ("FsRtlFastUnlockAllByKey", unlock_all_by_key as *const () as u64),
        ("FsRtlCheckLockForReadAccess", check_read as *const () as u64),
        ("FsRtlCheckLockForWriteAccess", check_write as *const () as u64),
        ("FsRtlFastCheckLockForRead", fast_check_read as *const () as u64),
        ("FsRtlFastCheckLockForWrite", fast_check_write as *const () as u64),
        ("FsRtlCheckLockForOplockRequest", check_oplock as *const () as u64),
        ("FsRtlGetNextFileLock", next_file_lock as *const () as u64),
        ("FsRtlAreThereWaitingFileLocks", has_waiting as *const () as u64),
        ("FsRtlAreThereCurrentOrInProgressFileLocks", has_locks_or_requests as *const () as u64),
    ];
    for (name, address) in exports {
        reg.bind(name, address);
    }
}
