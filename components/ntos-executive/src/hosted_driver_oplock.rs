//! Opportunistic locks for file system drivers (`FsRtl*Oplock*`), over [`nt_fsrtl::oplock`].
//!
//! The driver's `OPLOCK` word points to the state and is its lock. A request is completed, and a
//! routine of the driver called, only while nobody has it.

use super::*;
use nt_fsrtl::oplock::{self, Acknowledged, CachingRequest, Check, Entry, Kind, Left, Request, State};
use nt_status::NtStatus;

const FSCTL_REQUEST_OPLOCK_LEVEL_1: u32 = 0x0009_0000;
const FSCTL_REQUEST_OPLOCK_LEVEL_2: u32 = 0x0009_0004;
const FSCTL_REQUEST_BATCH_OPLOCK: u32 = 0x0009_0008;
const FSCTL_OPLOCK_BREAK_ACKNOWLEDGE: u32 = 0x0009_000c;
const FSCTL_OPBATCH_ACK_CLOSE_PENDING: u32 = 0x0009_0010;
const FSCTL_OPLOCK_BREAK_NOTIFY: u32 = 0x0009_0014;
const FSCTL_OPLOCK_BREAK_ACK_NO_2: u32 = 0x0009_0050;
const FSCTL_REQUEST_FILTER_OPLOCK: u32 = 0x0009_005c;
const FSCTL_REQUEST_OPLOCK: u32 = 0x0009_0240;

const OPLOCK_FLAG_COMPLETE_IF_OPLOCKED: u32 = 1;
const OPLOCK_FLAG_OPLOCK_KEY_CHECK_ONLY: u32 = 2;
const OPLOCK_FLAG_BACK_OUT_ATOMIC_OPLOCK: u32 = 4;

const SL_PENDING_RETURNED: u8 = 1;
const IRP_PAGING_IO: u32 = 2;
const FO_CLEANUP_COMPLETE: u32 = 0x4000;
const FILE_OBJECT_FLAGS: u64 = 0x50;
const IRP_FLAGS: u64 = 0x10;
const IRP_CURRENT_STACK_LOCATION: u64 = 0xB8;
const STACK_FILE_OBJECT: u64 = 0x30;
const STACK_FS_CONTROL_CODE: u64 = 0x18;
const STACK_FS_INPUT_LENGTH: u64 = 0x10;
const IRP_SYSTEM_BUFFER: u64 = 0x18;
const PENDING: i32 = NtStatus::PENDING.raw();

unsafe fn slot<'a>(oplock: u64) -> &'a AtomicU64 {
    AtomicU64::from_ptr(oplock as *mut u64)
}

/// Run `work` on the state, if this file ever had a lock.
unsafe fn with_state<T>(oplock: u64, work: impl FnOnce(*mut State) -> T) -> Option<T> {
    nt_fsrtl::with_locked_slot(slot(oplock), crate::yield_now, |state| {
        (*state != 0).then(|| work(*state as *mut State))
    })
}

unsafe fn stack(irp: u64) -> u64 {
    read_unaligned((irp + IRP_CURRENT_STACK_LOCATION) as *const u64)
}

unsafe fn file_object(irp: u64) -> u64 {
    read_unaligned((stack(irp) + STACK_FILE_OBJECT) as *const u64)
}

/// Take a request from its cancel routine. False says that routine has it already.
unsafe fn claim(irp: u64) -> bool {
    s_io_set_cancel_routine(irp, 0) != 0
}

unsafe fn complete(irp: u64, status: i32, information: u64) -> i32 {
    write_unaligned((irp + WDM_X64_IRP_IO_STATUS_STATUS_OFFSET) as *mut i32, status);
    write_unaligned((irp + WDM_X64_IRP_IO_STATUS_INFORMATION_OFFSET) as *mut u64, information);
    s_io_complete_request(irp, 1);
    status
}

/// Let a request be cancelled, while the state is held. False if it was cancelled before; then
/// nobody else ends it.
unsafe fn let_cancel(oplock: u64, irp: u64) -> bool {
    write_unaligned((irp + WDM_X64_IRP_IO_STATUS_INFORMATION_OFFSET) as *mut u64, oplock);
    s_io_set_cancel_routine(irp, cancel as *const () as usize as u64);
    read_volatile((irp + WDM_X64_IRP_CANCEL_OFFSET) as *const u8) == 0 || !claim(irp)
}

unsafe fn mark_pending(irp: u64) {
    let control = (stack(irp) + WDM_X64_IO_STACK_CONTROL_OFFSET as u64) as *mut u8;
    *control |= SL_PENDING_RETURNED;
}

/// A request that waited goes on, or ends if it was cancelled.
unsafe fn resume(entry: *mut Entry, status: i32) {
    let Entry { irp, routine, context, information, .. } = *entry;
    s_ex_free_pool(entry as u64);
    write_unaligned((irp + WDM_X64_IRP_IO_STATUS_STATUS_OFFSET) as *mut i32, status);
    write_unaligned((irp + WDM_X64_IRP_IO_STATUS_INFORMATION_OFFSET) as *mut u64, information);
    if routine != 0 {
        call_hosted_pe(routine, &[context, irp]);
    } else if context != 0 {
        s_ke_set_event(context, 0, 0);
    } else {
        s_io_complete_request(irp, 1);
    }
}

/// End the level 2 locks that `is` selects. One that is being cancelled ends by itself.
unsafe fn end_level_2(oplock: u64, is: impl Fn(&Entry) -> bool) {
    while let Some(Some(entry)) =
        with_state(oplock, |state| State::take_level_2(state, |entry| is(entry) && claim(entry.irp)))
    {
        let irp = (*entry).irp;
        s_ex_free_pool(entry as u64);
        complete(irp, STATUS_SUCCESS, oplock::BROKEN_TO_NONE);
    }
}

/// Let every request go on whose break is over.
unsafe fn resume_released(oplock: u64) {
    while let Some(Some(entry)) =
        with_state(oplock, |state| State::take_released(state, |entry| claim(entry.irp)))
    {
        if (*entry).breaks_level_2 {
            end_level_2(oplock, |_| true);
        }
        resume(entry, STATUS_SUCCESS);
    }
}

/// `DRIVER_CANCEL` of a holder's or a waiting request.
unsafe extern "win64" fn cancel(_device: u64, irp: u64) {
    let irql = read_unaligned((irp + WDM_X64_IRP_CANCEL_IRQL_OFFSET) as *const u8);
    let oplock = read_unaligned((irp + WDM_X64_IRP_IO_STATUS_INFORMATION_OFFSET) as *const u64);
    s_io_release_cancel_spin_lock(irql);
    let cancelled = NtStatus::CANCELLED.raw();
    let found = with_state(oplock, |state| {
        if State::cancelled(state, irp) { return (true, None, None); }
        let level_2 = State::take_level_2(state, |entry| entry.irp == irp);
        (false, level_2, State::take_waiting(state, |entry| entry.irp == irp))
    });
    match found {
        Some((true, _, _)) => {
            // The file system may free the word once nobody waits, so this comes first.
            resume_released(oplock);
            complete(irp, cancelled, 0);
        }
        Some((_, Some(entry), _)) => {
            s_ex_free_pool(entry as u64);
            complete(irp, cancelled, 0);
        }
        Some((_, _, Some(entry))) => resume(entry, cancelled),
        _ => {}
    }
}

unsafe fn new_entry(irp: u64, file: u64) -> *mut Entry {
    let entry = pool_alloc(core::mem::size_of::<Entry>() as u64) as *mut Entry;
    if !entry.is_null() { entry.write(Entry::new(irp, file)); }
    entry
}

/// Make the state for the first lock on a file.
unsafe fn ensure_state(oplock: u64) -> bool {
    if slot(oplock).load(Ordering::Acquire) != 0 { return true; }
    // The pool may wait, so the block is made before the word is taken.
    let made = pool_alloc(core::mem::size_of::<State>() as u64) as *mut State;
    if made.is_null() { return false; }
    State::initialize(made);
    let used = nt_fsrtl::with_locked_slot(slot(oplock), crate::yield_now, |state| {
        let empty = *state == 0;
        if empty { *state = made as u64; }
        empty
    });
    if !used { s_ex_free_pool(made as u64); }
    true
}

/// Whether this request can stay open until its lock breaks.
unsafe fn may_hold(irp: u64) -> bool {
    let flags = read_unaligned((file_object(irp) + FILE_OBJECT_FLAGS) as *const u32);
    hosted_driver_fs_support::is_synchronous(irp) == 0 && flags & FO_CLEANUP_COMPLETE == 0
}

unsafe fn request_exclusive(oplock: u64, irp: u64, kind: Kind) -> i32 {
    if !ensure_state(oplock) { return complete(irp, STATUS_INSUFFICIENT_RESOURCES, 0); }
    let granted = with_state(oplock, |state| {
        if !State::request(state, kind, irp, file_object(irp)) { return None; }
        mark_pending(irp);
        let kept = let_cancel(oplock, irp);
        if !kept { State::cancelled(state, irp); }
        Some(kept)
    }).flatten();
    match granted {
        None => complete(irp, oplock::STATUS_OPLOCK_NOT_GRANTED, 0),
        Some(true) => {
            end_level_2(oplock, |_| true);
            PENDING
        }
        Some(false) => {
            resume_released(oplock);
            complete(irp, NtStatus::CANCELLED.raw(), 0);
            PENDING
        }
    }
}

/// Let the request of a level 2 lock that was just added be cancelled.
unsafe fn keep_level_2(oplock: u64, state: *mut State, irp: u64) -> bool {
    mark_pending(irp);
    let kept = let_cancel(oplock, irp);
    if !kept { State::take_level_2(state, |entry| entry.irp == irp); }
    kept
}

unsafe fn request_level_2(oplock: u64, irp: u64) -> i32 {
    let entry = new_entry(irp, file_object(irp));
    if entry.is_null() || !ensure_state(oplock) {
        if !entry.is_null() { s_ex_free_pool(entry as u64); }
        return complete(irp, STATUS_INSUFFICIENT_RESOURCES, 0);
    }
    let granted = with_state(oplock, |state| {
        State::request_level_2(state, entry).then(|| keep_level_2(oplock, state, irp))
    }).flatten();
    if granted == Some(true) { return PENDING; }
    s_ex_free_pool(entry as u64);
    match granted {
        None => complete(irp, oplock::STATUS_OPLOCK_NOT_GRANTED, 0),
        Some(_) => {
            complete(irp, NtStatus::CANCELLED.raw(), 0);
            PENDING
        }
    }
}

unsafe fn acknowledge(oplock: u64, irp: u64, level_2: bool) -> i32 {
    // A synchronous request cannot stay open, so its answer leaves nothing.
    let entry = if level_2 && may_hold(irp) {
        let entry = new_entry(irp, file_object(irp));
        if entry.is_null() { return complete(irp, STATUS_INSUFFICIENT_RESOURCES, 0); }
        entry
    } else {
        core::ptr::null_mut()
    };
    let (answer, kept) = with_state(oplock, |state| {
        let answer = State::acknowledge(state, file_object(irp), entry);
        (answer, answer == Acknowledged::Level2 && keep_level_2(oplock, state, irp))
    }).unwrap_or((Acknowledged::Invalid, false));
    if !kept && !entry.is_null() { s_ex_free_pool(entry as u64); }
    if answer != Acknowledged::Invalid { resume_released(oplock); }
    match answer {
        Acknowledged::Invalid => complete(irp, oplock::STATUS_INVALID_OPLOCK_PROTOCOL, 0),
        Acknowledged::Done => complete(irp, STATUS_SUCCESS, 0),
        Acknowledged::Level2 => {
            if !kept { complete(irp, NtStatus::CANCELLED.raw(), 0); }
            PENDING
        }
    }
}

unsafe fn acknowledge_closing(oplock: u64, irp: u64) -> i32 {
    let answer = with_state(oplock, |state| State::acknowledge_closing(state, file_object(irp)));
    if answer != Some(Acknowledged::Done) {
        return complete(irp, oplock::STATUS_INVALID_OPLOCK_PROTOCOL, 0);
    }
    resume_released(oplock);
    complete(irp, STATUS_SUCCESS, 0)
}

/// Complete the request once no break is under way.
unsafe fn notify(oplock: u64, irp: u64) -> i32 {
    let entry = new_entry(irp, file_object(irp));
    if entry.is_null() { return complete(irp, STATUS_INSUFFICIENT_RESOURCES, 0); }
    let waits = with_state(oplock, |state| {
        if !State::is_breaking(state) { return false; }
        State::wait(state, entry);
        mark_pending(irp);
        true
    });
    if waits != Some(true) {
        s_ex_free_pool(entry as u64);
        return complete(irp, STATUS_SUCCESS, 0);
    }
    arm(oplock, entry);
    PENDING
}

/// The driver let go of its waiting request: it may be cancelled and may go on.
unsafe fn arm(oplock: u64, entry: *mut Entry) {
    let kept = with_state(oplock, |_| {
        (*entry).armed = true;
        let_cancel(oplock, (*entry).irp)
    });
    if kept == Some(false) {
        let irp = (*entry).irp;
        with_state(oplock, |state| State::take_waiting(state, |waiting| waiting.irp == irp));
        resume(entry, NtStatus::CANCELLED.raw());
    }
    resume_released(oplock);
}

/// End what the closing open holds. Its request completes as after a break.
unsafe fn cleanup(oplock: u64, file: u64) {
    if let Some(Some(irp)) = with_state(oplock, |state| State::close(state, file, |irp| claim(irp))) {
        complete(irp, STATUS_SUCCESS, oplock::BROKEN_TO_NONE);
    }
    end_level_2(oplock, |entry| entry.file == file);
    resume_released(oplock);
}

/// `NTSTATUS FsRtlCheckOplock(POPLOCK, PIRP, PVOID Context, CompletionRoutine, PostIrpRoutine)`.
unsafe extern "win64" fn check_oplock(
    oplock: u64, irp: u64, context: u64, completion: u64, post: u64,
) -> i32 {
    check_oplock_ex(oplock, irp, 0, context, completion, post)
}

/// `NTSTATUS FsRtlCheckOplockEx(POPLOCK, PIRP, ULONG Flags, PVOID Context, CompletionRoutine,
/// PostIrpRoutine)`. No lock has a key or is granted together with an open, so there is neither a
/// key to compare nor such a lock to take back. A directory never has a lock.
unsafe extern "win64" fn check_oplock_ex(
    oplock: u64, irp: u64, flags: u32, context: u64, completion: u64, post: u64,
) -> i32 {
    if flags & (OPLOCK_FLAG_OPLOCK_KEY_CHECK_ONLY | OPLOCK_FLAG_BACK_OUT_ATOMIC_OPLOCK) != 0 {
        return STATUS_SUCCESS;
    }
    if slot(oplock).load(Ordering::Acquire) == 0
        || read_unaligned((irp + IRP_FLAGS) as *const u32) & IRP_PAGING_IO != 0
    {
        return STATUS_SUCCESS;
    }
    let (location, file) = (stack(irp), file_object(irp));
    if read_unaligned(location as *const u8) == major::IRP_MJ_CLEANUP {
        cleanup(oplock, file);
        return STATUS_SUCCESS;
    }
    let Some(mut request) = Request::at(location as *const u8) else { return STATUS_SUCCESS; };
    request.may_go_on |= flags & OPLOCK_FLAG_COMPLETE_IF_OPLOCKED != 0;
    // Usually nothing has to wait, but the pool cannot be asked while the state is held.
    let entry = if request.may_go_on { core::ptr::null_mut() } else { new_entry(irp, file) };
    if entry.is_null() && !request.may_go_on { return STATUS_INSUFFICIENT_RESOURCES; }
    let mut event = [0u64; 3];
    if !entry.is_null() {
        (*entry).breaks_level_2 = request.access.breaks_level_2();
        (*entry).information =
            read_unaligned((irp + WDM_X64_IRP_IO_STATUS_INFORMATION_OFFSET) as *const u64);
        ((*entry).routine, (*entry).context) = if completion != 0 {
            (completion, context)
        } else {
            s_ke_initialize_event(event.as_mut_ptr() as u64, 0, 0);
            (0, event.as_mut_ptr() as u64)
        };
    }
    let check = with_state(oplock, |state| {
        let check = State::check(state, request.access, file, |irp| claim(irp));
        if matches!(check, Check::Wait(_)) && !entry.is_null() { State::wait(state, entry); }
        check
    }).unwrap_or(Check::Proceed);
    let Check::Wait(holder) = check else {
        if !entry.is_null() { s_ex_free_pool(entry as u64); }
        if check == Check::EndLevel2 { end_level_2(oplock, |_| true); }
        return STATUS_SUCCESS;
    };
    if completion != 0 && !request.may_go_on {
        if post != 0 { call_hosted_pe(post, &[context, irp]); }
        mark_pending(irp);
    }
    if let Some((holder, left)) = holder {
        complete(holder, STATUS_SUCCESS, Left::information(left));
    }
    if request.may_go_on { return oplock::STATUS_OPLOCK_BREAK_IN_PROGRESS; }
    // From here the request can end at any moment.
    arm(oplock, entry);
    if completion != 0 { return PENDING; }
    let status = s_ke_wait_for_single_object(event.as_mut_ptr() as u64, 0, 0, 0, 0);
    if status != STATUS_SUCCESS {
        // The event is still in use, so this frame cannot be left.
        crate::provider_bugcheck::report(0x34, [oplock, irp, status as u32 as u64, 0]);
    }
    read_unaligned((irp + WDM_X64_IRP_IO_STATUS_STATUS_OFFSET) as *const i32)
}

/// `NTSTATUS FsRtlOplockFsctrl(POPLOCK, PIRP, ULONG OpenCount)`: completes the request, now or
/// later. For a create it answers only, and no lock is granted together with an open.
unsafe extern "win64" fn oplock_fsctrl(oplock: u64, irp: u64, open_count: u32) -> i32 {
    let location = stack(irp);
    if read_unaligned(location as *const u8) == major::IRP_MJ_CREATE {
        return oplock::STATUS_OPLOCK_NOT_GRANTED;
    }
    let exclusive = |kind| {
        if open_count == 1 && may_hold(irp) {
            request_exclusive(oplock, irp, kind)
        } else {
            complete(irp, oplock::STATUS_OPLOCK_NOT_GRANTED, 0)
        }
    };
    match read_unaligned((location + STACK_FS_CONTROL_CODE) as *const u32) {
        FSCTL_REQUEST_OPLOCK_LEVEL_1 => exclusive(Kind::Level1),
        FSCTL_REQUEST_BATCH_OPLOCK => exclusive(Kind::Batch),
        FSCTL_REQUEST_FILTER_OPLOCK => exclusive(Kind::Filter),
        // Here the count is that of byte-range locks.
        FSCTL_REQUEST_OPLOCK_LEVEL_2 if open_count == 0 && may_hold(irp) =>
            request_level_2(oplock, irp),
        FSCTL_REQUEST_OPLOCK_LEVEL_2 => complete(irp, oplock::STATUS_OPLOCK_NOT_GRANTED, 0),
        FSCTL_OPLOCK_BREAK_ACKNOWLEDGE => acknowledge(oplock, irp, true),
        FSCTL_OPLOCK_BREAK_ACK_NO_2 => acknowledge(oplock, irp, false),
        FSCTL_OPBATCH_ACK_CLOSE_PENDING => acknowledge_closing(oplock, irp),
        FSCTL_OPLOCK_BREAK_NOTIFY => notify(oplock, irp),
        FSCTL_REQUEST_OPLOCK => match caching_request(irp) {
            None => complete(irp, STATUS_INVALID_PARAMETER, 0),
            Some(request) if request.asks() =>
                complete(irp, oplock::STATUS_OPLOCK_NOT_GRANTED, 0),
            Some(_) => complete(irp, oplock::STATUS_INVALID_OPLOCK_PROTOCOL, 0),
        },
        _ => complete(irp, STATUS_INVALID_PARAMETER, 0),
    }
}

unsafe fn caching_request(irp: u64) -> Option<CachingRequest> {
    let buffer = read_unaligned((irp + IRP_SYSTEM_BUFFER) as *const u64);
    let length = read_unaligned((stack(irp) + STACK_FS_INPUT_LENGTH) as *const u32);
    (buffer != 0 && length >= CachingRequest::BYTES)
        .then(|| CachingRequest::at(buffer as *const u8))
}

/// `BOOLEAN FsRtlOplockIsSharedRequest(PIRP)`.
unsafe extern "win64" fn is_shared_request(irp: u64) -> u8 {
    let location = stack(irp);
    if read_unaligned(location as *const u8) != major::IRP_MJ_FILE_SYSTEM_CONTROL { return 0; }
    match read_unaligned((location + STACK_FS_CONTROL_CODE) as *const u32) {
        FSCTL_REQUEST_OPLOCK_LEVEL_2 => 1,
        FSCTL_REQUEST_OPLOCK => caching_request(irp).is_some_and(CachingRequest::is_shared).into(),
        _ => 0,
    }
}

/// `NTSTATUS FsRtlOplockBreakH(POPLOCK, PIRP, ULONG Flags, PVOID Context, CompletionRoutine,
/// PostIrpRoutine)`. Locks that let the holder keep its handle are never granted, so there is
/// nothing to wait for.
unsafe extern "win64" fn break_handle_caching(
    _oplock: u64, _irp: u64, _flags: u32, _context: u64, _completion: u64, _post: u64,
) -> i32 {
    STATUS_SUCCESS
}

/// `BOOLEAN FsRtlCurrentOplockH(POPLOCK)`: as above.
unsafe extern "win64" fn has_handle_caching(_oplock: u64) -> u8 {
    0
}

unsafe extern "win64" fn initialize_oplock(oplock: u64) {
    write_unaligned(oplock as *mut u64, 0);
}

/// The file's control block goes away, so nobody can ask for or answer anything any more.
unsafe extern "win64" fn uninitialize_oplock(oplock: u64) {
    if slot(oplock).load(Ordering::Acquire) == 0 { return; }
    if let Some(Some(irp)) = with_state(oplock, |state| State::end(state, |irp| claim(irp))) {
        complete(irp, STATUS_SUCCESS, oplock::BROKEN_TO_NONE);
    }
    end_level_2(oplock, |_| true);
    resume_released(oplock);
    // A cancel routine on its way still has to find its request.
    while with_state(oplock, |state| State::is_idle(state)) == Some(false) { crate::yield_now(); }
    let state = nt_fsrtl::with_locked_slot(slot(oplock), crate::yield_now, core::mem::take);
    s_ex_free_pool(state);
}

unsafe extern "win64" fn is_fast_io_possible(oplock: u64) -> u8 {
    u8::from(with_state(oplock, |state| State::is_fast_io_possible(state)) != Some(false))
}

unsafe extern "win64" fn current_batch_oplock(oplock: u64) -> u8 {
    u8::from(with_state(oplock, |state| State::is_batch(state)) == Some(true))
}

pub(super) fn bind(reg: &mut DriverExportRegistry) {
    let exports: [(&'static str, u64); 10] = [
        ("FsRtlInitializeOplock", initialize_oplock as *const () as u64),
        ("FsRtlUninitializeOplock", uninitialize_oplock as *const () as u64),
        ("FsRtlOplockFsctrl", oplock_fsctrl as *const () as u64),
        ("FsRtlCheckOplock", check_oplock as *const () as u64),
        ("FsRtlCheckOplockEx", check_oplock_ex as *const () as u64),
        ("FsRtlOplockBreakH", break_handle_caching as *const () as u64),
        ("FsRtlCurrentOplockH", has_handle_caching as *const () as u64),
        ("FsRtlOplockIsSharedRequest", is_shared_request as *const () as u64),
        ("FsRtlOplockIsFastIoPossible", is_fast_io_possible as *const () as u64),
        ("FsRtlCurrentBatchOplock", current_batch_oplock as *const () as u64),
    ];
    for (name, address) in exports {
        reg.bind(name, address);
    }
}
