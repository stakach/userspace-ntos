//! Directory change notification for file system drivers (`FsRtlNotify*`), over
//! [`nt_fsrtl::notify`].
//!
//! The `PNOTIFY_SYNC` of a volume guards its list of watches. Its owner may take it again,
//! because the file system's own routines are called under it. A request is completed only after
//! it was released.

use super::*;
use nt_fsrtl::notify::{Answer, Change, DirectoryName, Registration, RequestLink, Watch};
use nt_status::NtStatus;

/// `REAL_NOTIFY_SYNC`. Drivers only keep a pointer to it.
#[repr(C)]
struct Sync {
    mutex: [u64; 7],
    owner: AtomicU64,
    depth: u32,
}

const IRP_CURRENT_STACK_LOCATION: u64 = 0xB8;
const IRP_LIST_ENTRY: u64 = 0xA8;
const IRP_MDL: u64 = 0x08;
const IRP_FLAGS: u64 = 0x10;
const IRP_SYSTEM_BUFFER: u64 = 0x18;
const STACK_LENGTH: u64 = 0x08;
const STACK_FILE_OBJECT: u64 = 0x30;
const SL_PENDING_RETURNED: u8 = 1;
const FILE_OBJECT_FS_CONTEXT: u64 = 0x18;
const FILE_OBJECT_FLAGS: u64 = 0x50;
const FO_CLEANUP_COMPLETE: u32 = 0x4000;

type List = *mut RequestLink;

/// Run `work` as the owner of the volume's watches.
unsafe fn owned<T>(sync: *mut Sync, work: impl FnOnce() -> T) -> T {
    let thread = hosted_thread_correlation();
    if (*sync).owner.load(Ordering::Relaxed) != thread {
        hosted_driver_fast_mutex::acquire(sync as u64);
        (*sync).owner.store(thread, Ordering::Relaxed);
    }
    (*sync).depth += 1;
    let result = work();
    (*sync).depth -= 1;
    if (*sync).depth == 0 {
        (*sync).owner.store(0, Ordering::Relaxed);
        hosted_driver_fast_mutex::release(sync as u64);
    }
    result
}

unsafe fn stack(irp: u64) -> u64 {
    read_unaligned((irp + IRP_CURRENT_STACK_LOCATION) as *const u64)
}

unsafe fn room(irp: u64) -> u32 {
    read_unaligned((stack(irp) + STACK_LENGTH) as *const u32)
}

fn link(irp: u64) -> *mut RequestLink {
    (irp + IRP_LIST_ENTRY) as *mut RequestLink
}

/// Take a waiting request from its cancel routine. False says that routine has it already.
unsafe fn claim(link: *mut RequestLink) -> bool {
    s_io_set_cancel_routine(link as u64 - IRP_LIST_ENTRY, 0) != 0
}

unsafe fn take_request(watch: *mut Watch) -> Option<u64> {
    Watch::take_request(watch, |link| claim(link)).map(|link| link as u64 - IRP_LIST_ENTRY)
}

unsafe fn free(block: *mut u8) {
    if !block.is_null() { s_ex_free_pool(block as u64); }
}

/// Give a request its answer. The driver returned, or returns, `STATUS_PENDING` for it.
unsafe fn complete(irp: u64, mut answer: Answer) {
    let control = (stack(irp) + WDM_X64_IO_STACK_CONTROL_OFFSET as u64) as *mut u8;
    write_unaligned(control, read_unaligned(control) | SL_PENDING_RETURNED);
    if !answer.block.is_null() {
        let own = read_unaligned((irp + IRP_SYSTEM_BUFFER) as *const u64);
        let mdl = read_unaligned((irp + IRP_MDL) as *const u64);
        if own == 0 && mdl == 0 {
            // The I/O manager copies it to the caller, in the caller's process, and frees it.
            write_unaligned((irp + IRP_SYSTEM_BUFFER) as *mut u64, answer.block as u64);
            let flags = (irp + IRP_FLAGS) as *mut u32;
            write_unaligned(flags, read_unaligned(flags)
                | IRP_BUFFERED_IO | IRP_DEALLOCATE_BUFFER | IRP_INPUT_OPERATION);
        } else {
            let buffer = if own != 0 { own } else { s_mm_map_locked_pages(mdl, 0) };
            if buffer != 0 {
                core::ptr::copy_nonoverlapping(answer.block, buffer as *mut u8, answer.length);
            }
            free(answer.block);
            if buffer == 0 {
                answer = Answer::without_records(NtStatus::INSUFFICIENT_RESOURCES.raw());
            }
        }
    }
    write_unaligned((irp + WDM_X64_IRP_IO_STATUS_STATUS_OFFSET) as *mut i32, answer.status);
    write_unaligned(
        (irp + WDM_X64_IRP_IO_STATUS_INFORMATION_OFFSET) as *mut u64, answer.length as u64);
    s_io_complete_request(irp, 0);
}

unsafe fn end(irp: u64, status: NtStatus) {
    complete(irp, Answer::without_records(status.raw()));
}

/// Free a watch that nobody uses any more.
unsafe fn free_unused(watch: *mut Watch) {
    if Watch::is_unused(watch) {
        free(Watch::take_block(watch));
        s_ex_free_pool(watch as u64);
    }
}

/// `DRIVER_CANCEL` of a waiting request.
unsafe extern "win64" fn cancel(_device: u64, irp: u64) {
    let irql = read_unaligned((irp + WDM_X64_IRP_CANCEL_IRQL_OFFSET) as *const u8);
    let watch = read_unaligned(
        (irp + WDM_X64_IRP_IO_STATUS_INFORMATION_OFFSET) as *const *mut Watch);
    let sync = (*watch).registration.sync as *mut Sync;
    s_io_release_cancel_spin_lock(irql);
    owned(sync, || {
        Watch::unlink(link(irp));
        free_unused(watch);
    });
    end(irp, NtStatus::CANCELLED);
}

/// Let a request wait. False when it was cancelled before it had a cancel routine.
unsafe fn queue(watch: *mut Watch, irp: u64) -> bool {
    let control = (stack(irp) + WDM_X64_IO_STACK_CONTROL_OFFSET as u64) as *mut u8;
    write_unaligned(control, read_unaligned(control) | SL_PENDING_RETURNED);
    write_unaligned((irp + WDM_X64_IRP_IO_STATUS_INFORMATION_OFFSET) as *mut u64, watch as u64);
    Watch::queue(watch, link(irp));
    s_io_set_cancel_routine(irp, cancel as *const () as usize as u64);
    let cancelled = read_volatile((irp + WDM_X64_IRP_CANCEL_OFFSET) as *const u8) != 0;
    if cancelled && claim(link(irp)) {
        Watch::unlink(link(irp));
        return false;
    }
    true
}

/// `VOID FsRtlNotifyInitializeSync(PNOTIFY_SYNC *)`.
unsafe extern "win64" fn initialize_sync(output: *mut *mut Sync) {
    let sync = pool_alloc(core::mem::size_of::<Sync>() as u64) as *mut Sync;
    if !sync.is_null() {
        hosted_driver_fast_mutex::initialize(sync as u64);
        (&raw mut (*sync).owner).write(AtomicU64::new(0));
        (&raw mut (*sync).depth).write(0);
    }
    output.write_unaligned(sync);
}

/// `VOID FsRtlNotifyUninitializeSync(PNOTIFY_SYNC *)`.
unsafe extern "win64" fn uninitialize_sync(slot: *mut *mut Sync) {
    let sync = slot.read_unaligned();
    if !sync.is_null() {
        slot.write_unaligned(core::ptr::null_mut());
        s_ex_free_pool(sync as u64);
    }
}

/// End the waiting requests of every watch that `is` selects.
unsafe fn end_waiting(
    sync: *mut Sync, list: List, status: NtStatus, is: impl Fn(&Registration) -> bool,
) {
    while let Some(irp) = owned(sync, || {
        let mut request = None;
        Watch::find(list, |watch| {
            if is(&(*watch).registration) { request = take_request(watch); }
            request.is_some()
        });
        request
    }) {
        end(irp, status);
    }
}

/// What to do with a new request once the watches are free again.
enum Admission {
    Waiting,
    Answered(Answer, *mut u8),
}

unsafe fn admit(list: List, registration: Registration, irp: u64) -> Admission {
    let refuse = |status: NtStatus| {
        Admission::Answered(Answer::without_records(status.raw()), core::ptr::null_mut())
    };
    let known = Watch::find(list, |watch| {
        (*watch).registration.fs_context == registration.fs_context
    });
    let watch = match known {
        Some(watch) => {
            if Watch::has_answer(watch) {
                let (answer, unused) = Watch::answer(watch, room(irp));
                return Admission::Answered(answer, unused);
            }
            watch
        }
        None => {
            let watch = pool_alloc(core::mem::size_of::<Watch>() as u64) as *mut Watch;
            if watch.is_null() { return refuse(NtStatus::INSUFFICIENT_RESOURCES); }
            Watch::initialize(watch, registration);
            Watch::insert(list, watch);
            watch
        }
    };
    if queue(watch, irp) { Admission::Waiting } else { refuse(NtStatus::CANCELLED) }
}

/// Release the subject context of a watch. One without a name only names a value to match.
unsafe fn release_subject(registration: &Registration) {
    if registration.subject != 0 && !registration.directory.is_null() {
        hosted_driver_client_security::se_release_subject_context(registration.subject);
        s_ex_free_pool(registration.subject);
    }
}

/// `VOID FsRtlNotifyFilterChangeDirectory(...)`. Without a request, the directory whose file
/// objects have this `FsContext` is being deleted.
unsafe extern "win64" fn filter_change_directory(
    sync: *mut Sync,
    list: List,
    fs_context: u64,
    directory: *const DirectoryName,
    tree: u8,
    ignore_buffer: u8,
    filter: u32,
    irp: u64,
    traverse: u64,
    subject: u64,
    report: u64,
) {
    if irp == 0 {
        end_waiting(sync, list, NtStatus::DELETE_PENDING, |watch| watch.stream == fs_context);
        return;
    }
    let file = read_unaligned((stack(irp) + STACK_FILE_OBJECT) as *const u64);
    let registration = Registration {
        sync: sync as u64,
        fs_context,
        stream: read_unaligned((file + FILE_OBJECT_FS_CONTEXT) as *const u64),
        directory,
        tree: tree != 0,
        filter,
        capacity: if ignore_buffer != 0 { 0 } else { room(irp) },
        traverse,
        report,
        subject,
    };
    let closed =
        read_unaligned((file + FILE_OBJECT_FLAGS) as *const u32) & FO_CLEANUP_COMPLETE != 0;
    let (admission, kept) = owned(sync, || {
        if closed {
            let answer = Answer::without_records(NtStatus::NOTIFY_CLEANUP.raw());
            return (Admission::Answered(answer, core::ptr::null_mut()), false);
        }
        let admission = admit(list, registration, irp);
        // The context belongs to the watch that this very request made.
        let kept = Watch::find(list, |watch| {
            subject != 0 && (*watch).registration.subject == subject
        });
        (admission, kept.is_some())
    });
    if !kept { release_subject(&registration); }
    if let Admission::Answered(answer, unused) = admission {
        free(unused);
        complete(irp, answer);
    }
}

/// `VOID FsRtlNotifyFullChangeDirectory(...)`.
unsafe extern "win64" fn full_change_directory(
    sync: *mut Sync,
    list: List,
    fs_context: u64,
    directory: *const DirectoryName,
    tree: u8,
    ignore_buffer: u8,
    filter: u32,
    irp: u64,
    traverse: u64,
    subject: u64,
) {
    filter_change_directory(
        sync, list, fs_context, directory, tree, ignore_buffer, filter, irp, traverse, subject, 0);
}

/// One reported change, as the arguments of the export give it.
struct Report<'a> {
    change: Option<Change<'a>>,
    stream: Option<&'a [u8]>,
    filter: u32,
    action: u32,
    target_context: u64,
    filter_context: u64,
}

impl Report<'_> {
    /// Keep the change in a watch that it concerns. False when it does not.
    unsafe fn keep(&self, watch: *mut Watch) -> bool {
        let allocate = |size: u32| pool_alloc(u64::from(size)) as *mut u8;
        let registration = &raw const (*watch).registration;
        let Some(change) = &self.change else {
            if !(*registration).directory.is_null()
                || (*registration).subject != self.target_context { return false; }
            Watch::record_unnamed(watch, self.action, self.stream.unwrap_or_default(), allocate);
            return true;
        };
        if (*registration).directory.is_null() || (*registration).filter & self.filter == 0 {
            return false;
        }
        let watched = DirectoryName::bytes((*registration).directory);
        let Some(below) = change.below(watched, (*registration).tree) else { return false; };
        let (context, traverse) = ((*registration).fs_context, (*registration).traverse);
        if !below.direct && traverse != 0
            && call_hosted_pe(
                traverse, &[context, self.target_context, (*registration).subject]) as u8 == 0
        { return false; }
        let report = (*registration).report;
        if report != 0 && self.filter_context != 0
            && call_hosted_pe(report, &[context, self.filter_context]) as u8 == 0
        { return false; }
        Watch::record(watch, self.action, change, below, allocate);
        true
    }
}

/// What the oldest waiting request of a watch gets. The caller completes it without the lock.
unsafe fn answer_oldest(watch: *mut Watch) -> Option<(u64, Answer, *mut u8)> {
    if !Watch::has_answer(watch) { return None; }
    let irp = take_request(watch)?;
    let (answer, unused) = Watch::answer(watch, room(irp));
    Some((irp, answer, unused))
}

/// `VOID FsRtlNotifyFilterReportChange(...)`.
unsafe extern "win64" fn filter_report_change(
    sync: *mut Sync,
    list: List,
    full_name: *const DirectoryName,
    target: u16,
    stream: *const DirectoryName,
    normalized_parent: *const DirectoryName,
    filter: u32,
    action: u32,
    target_context: u64,
    filter_context: u64,
) {
    if !full_name.is_null() && target == 0 { return; }
    let bytes = |name: *const DirectoryName| {
        (!name.is_null()).then(|| unsafe { DirectoryName::bytes(name) })
    };
    let stream = bytes(stream);
    let report = Report {
        change: bytes(full_name).map(|full_name| Change {
            full_name,
            target: usize::from(target),
            stream,
            normalized_parent: bytes(normalized_parent),
        }),
        stream,
        filter,
        action,
        target_context,
        filter_context,
    };
    owned(sync, || {
        Watch::find(list, |watch| {
            report.keep(watch);
            false
        });
    });
    // Each watch gives what it kept to one request. A watch that has none waiting keeps it.
    while let Some((irp, answer, unused)) = owned(sync, || {
        let mut answered = None;
        Watch::find(list, |watch| {
            answered = answer_oldest(watch);
            answered.is_some()
        });
        answered
    }) {
        free(unused);
        complete(irp, answer);
    }
}

/// `VOID FsRtlNotifyFullReportChange(...)`.
unsafe extern "win64" fn full_report_change(
    sync: *mut Sync,
    list: List,
    full_name: *const DirectoryName,
    target: u16,
    stream: *const DirectoryName,
    normalized_parent: *const DirectoryName,
    filter: u32,
    action: u32,
    target_context: u64,
) {
    filter_report_change(
        sync, list, full_name, target, stream, normalized_parent, filter, action,
        target_context, 0);
}

/// End the watches that `is` selects, with their requests.
unsafe fn close(sync: *mut Sync, list: List, is: impl Fn(&Registration) -> bool) {
    while let Some((request, registration)) = owned(sync, || {
        let watch = Watch::find(list, |watch| is(&(*watch).registration))?;
        let registration = (*watch).registration;
        let request = take_request(watch);
        if request.is_none() {
            Watch::close(watch);
            free_unused(watch);
        }
        Some((request, registration))
    }) {
        match request {
            Some(irp) => end(irp, NtStatus::NOTIFY_CLEANUP),
            None => release_subject(&registration),
        }
    }
}

/// `VOID FsRtlNotifyCleanup(PNOTIFY_SYNC, PLIST_ENTRY, PVOID FsContext)`.
unsafe extern "win64" fn cleanup(sync: *mut Sync, list: List, fs_context: u64) {
    close(sync, list, |watch| watch.fs_context == fs_context);
}

/// `VOID FsRtlNotifyCleanupAll(PNOTIFY_SYNC, PLIST_ENTRY)`.
unsafe extern "win64" fn cleanup_all(sync: *mut Sync, list: List) {
    close(sync, list, |_| true);
}

pub(super) fn bind(reg: &mut DriverExportRegistry) {
    let exports: [(&'static str, u64); 8] = [
        ("FsRtlNotifyInitializeSync", initialize_sync as *const () as u64),
        ("FsRtlNotifyUninitializeSync", uninitialize_sync as *const () as u64),
        ("FsRtlNotifyFullChangeDirectory", full_change_directory as *const () as u64),
        ("FsRtlNotifyFilterChangeDirectory", filter_change_directory as *const () as u64),
        ("FsRtlNotifyFullReportChange", full_report_change as *const () as u64),
        ("FsRtlNotifyFilterReportChange", filter_report_change as *const () as u64),
        ("FsRtlNotifyCleanup", cleanup as *const () as u64),
        ("FsRtlNotifyCleanupAll", cleanup_all as *const () as u64),
    ];
    for (name, address) in exports {
        reg.bind(name, address);
    }
}
