//! The Cache Manager's exports. `nt_cache_manager::driver_cache` keeps one cache for each driver
//! domain; this gives it memory, a lock, paging requests and a lazy writer.

use super::hosted_driver_file_request::FileRequest;
use super::*;
use alloc::vec::Vec;
use nt_cache_manager::driver_cache::{
    CacheHost, CcFileSizes, DriverCache, LazyWriteOwner, VIEW_BYTES,
};
use nt_fsrtl::copy_read::{self, CopyRead, FcbHeader};
use nt_io_manager::irp_request_flags::{
    IRP_NOCACHE, IRP_PAGING_IO, IRP_SYNCHRONOUS_API, IRP_SYNCHRONOUS_PAGING_IO,
};

/// A quarter of the domain's pool.
const MAXIMUM_VIEWS: usize = (FSD_POOL_FRAMES * 0x1000 / 4 / VIEW_BYTES) as usize;
const LAZY_WRITE_DELAY_100NS: i64 = 10_000_000;

const FILE_FS_CONTEXT: u64 = 0x18;
const FILE_SECTION_OBJECT_POINTER: u64 = 0x28;
const FILE_PRIVATE_CACHE_MAP: u64 = 0x30;
const FILE_FLAGS: u64 = 0x50;
const FILE_CURRENT_BYTE_OFFSET: u64 = 0x68;
const FO_WRITE_THROUGH: u32 = 0x0000_0010;
const FO_FILE_FAST_IO_READ: u32 = 0x0008_0000;
const SECTION_SHARED_CACHE_MAP: u64 = 0x08;
const UNINITIALIZE_EVENT: u64 = 0x08;
const DRIVER_OBJECT_FAST_IO_DISPATCH: u64 = 0x50;
const FAST_IO_CHECK_IF_POSSIBLE: u64 = 0x08;
const FILE_END_OF_FILE_INFORMATION: u32 = 20;
const FSRTL_FAST_IO_TOP_LEVEL_IRP: u64 = 4;

/// A thread that waits for the cache, on its own stack.
struct Waiter {
    event: [u64; 3],
    next: *mut Waiter,
}

struct Host {
    mutex: [u64; 7], // FAST_MUTEX
    timer: [u64; 8],
    dpc: [u64; 8],
    work_item: [u64; 4],
    waiters: AtomicU64,
    timer_armed: AtomicBool,
    work_queued: AtomicBool,
}

type Cache = DriverCache<Host>;

const _: () = assert!(nt_kernel_exec::executive_sync::fast_mutex_layout::SIZE_OF <= 56);
const _: () = assert!(KDPC_SIZE <= 64);

impl Host {
    fn mutex(&self) -> u64 {
        self.mutex.as_ptr() as u64
    }

    fn queue_lazy_write(&self) {
        if self.work_queued.swap(true, Ordering::AcqRel) {
            return;
        }
        let item = self.work_item.as_ptr() as u64;
        let queued = unsafe {
            write_unaligned((item + 0x10) as *mut u64, run_lazy_write as *const () as usize as u64);
            enqueue_hosted_work_item(
                HOSTED_WORK_QUEUE_KIND_EX, item, run_lazy_write as *const () as usize as u64, 0, 0,
            )
        };
        if !queued {
            // The queue is full: the timer asks again.
            self.work_queued.store(false, Ordering::Release);
            self.arm_timer();
        }
    }

    fn arm_timer(&self) {
        if !self.timer_armed.swap(true, Ordering::AcqRel) {
            let due = (-LAZY_WRITE_DELAY_100NS) as u64;
            s_ke_set_timer(self.timer.as_ptr() as u64, due, self.dpc.as_ptr() as u64);
        }
    }
}

impl CacheHost for Host {
    fn lock(&self) {
        hosted_driver_fast_mutex::acquire(self.mutex());
    }

    fn unlock(&self) {
        hosted_driver_fast_mutex::release(self.mutex());
    }

    fn wait(&self) {
        let mut waiter = Waiter {
            event: [0; 3],
            next: self.waiters.load(Ordering::Relaxed) as *mut Waiter,
        };
        let event = waiter.event.as_mut_ptr() as u64;
        s_ke_initialize_event(event, 0, 0);
        self.waiters.store(&raw mut waiter as u64, Ordering::Relaxed);
        self.unlock();
        let status = s_ke_wait_for_single_object(event, 0, 0, 0, 0);
        if status != STATUS_SUCCESS {
            // The event is still on the list, so this frame cannot be left.
            unsafe { crate::provider_bugcheck::report(0x34, [event, status as u32 as u64, 0, 0]) };
        }
        self.lock();
    }

    fn notify(&self) {
        let mut waiter = self.waiters.swap(0, Ordering::Relaxed) as *mut Waiter;
        while !waiter.is_null() {
            // SAFETY: the lock is held, and a waiter needs it to leave its frame.
            unsafe {
                let next = (*waiter).next;
                s_ke_set_event((*waiter).event.as_mut_ptr() as u64, 0, 0);
                waiter = next;
            }
        }
    }

    fn allocate_view(&self) -> *mut u8 {
        let view = unsafe { pool_alloc(VIEW_BYTES) };
        debug_assert!(view.is_multiple_of(0x1000));
        view as *mut u8
    }

    unsafe fn free_view(&self, view: *mut u8) {
        pool_free(view as u64);
    }

    fn schedule(&self, soon: bool) {
        if soon {
            self.queue_lazy_write();
        } else {
            self.arm_timer();
        }
    }

    fn attach(&self, stream: u64) {
        unsafe { write_unaligned((stream + SECTION_SHARED_CACHE_MAP) as *mut u64, stream) }
    }

    fn detach(&self, stream: u64) {
        unsafe { write_unaligned((stream + SECTION_SHARED_CACHE_MAP) as *mut u64, 0) }
    }

    fn read(&self, file: u64, offset: u64, buffer: *mut u8, length: u32) -> Result<u32, i32> {
        let parameters = WdmIoStackParameters::Read { length, key: 0, byte_offset: offset };
        let moved = page(file, major::IRP_MJ_READ, parameters, buffer as u64, length)?;
        Ok(moved.min(u64::from(length)) as u32)
    }

    fn write(&self, file: u64, offset: u64, buffer: *const u8, length: u32) -> Result<(), i32> {
        let parameters = WdmIoStackParameters::Write { length, key: 0, byte_offset: offset };
        page(file, major::IRP_MJ_WRITE, parameters, buffer as u64, length).map(|_| ())
    }

    fn advance_valid_data(&self, file: u64, valid_data_length: i64) -> Result<(), i32> {
        let end_of_file = valid_data_length;
        let mut request = FileRequest::new(file, major::IRP_MJ_SET_INFORMATION, IRP_SYNCHRONOUS_API);
        request.system_buffer = &raw const end_of_file as u64;
        request.advance_only = true;
        request.parameters = WdmIoStackParameters::SetInformation {
            length: 8,
            information_class: FILE_END_OF_FILE_INFORMATION,
            target_file_object: file,
            control: Default::default(),
        };
        outcome(unsafe { request.send() }).map(|_| ())
    }

    fn acquire_for_lazy_write(&self, owner: LazyWriteOwner) -> bool {
        match callback(owner, 0) {
            0 => true,
            acquire => unsafe { call_hosted_pe(acquire, &[owner.context, 1]) as u8 != 0 },
        }
    }

    fn release_from_lazy_write(&self, owner: LazyWriteOwner) {
        let release = callback(owner, 1);
        if release != 0 {
            unsafe { call_hosted_pe(release, &[owner.context]) };
        }
    }

    fn lost_write(&self, file: u64, status: i32) {
        print_str(b"[driver-cache] unwritten data of a closed file is lost file=0x");
        print_hex64(file);
        print_str(b" status=0x");
        print_hex(status as u32);
        print_str(b"\n");
    }

    fn closed(&self, file: u64, events: Vec<u64>) {
        if file != 0 {
            s_obf_dereference_object(file);
        }
        for event in events {
            s_ke_set_event(event + UNINITIALIZE_EVENT, 0, 0);
        }
    }
}

fn callback(owner: LazyWriteOwner, index: u64) -> u64 {
    if owner.callbacks == 0 {
        return 0;
    }
    unsafe { read_unaligned((owner.callbacks + index * 8) as *const u64) }
}

fn outcome(sent: Result<(i32, u64), i32>) -> Result<u64, i32> {
    match sent? {
        (status, _) if status < 0 => Err(status),
        (_, information) => Ok(information),
    }
}

fn page(file: u64, major: u8, parameters: WdmIoStackParameters, buffer: u64, length: u32) -> Result<u64, i32> {
    let flags = IRP_PAGING_IO | IRP_NOCACHE | IRP_SYNCHRONOUS_PAGING_IO;
    let mut request = FileRequest::new(file, major, flags);
    request.parameters = parameters;
    request.transfer = Some((buffer, length));
    outcome(unsafe { request.send() })
}

fn cell() -> &'static AtomicU64 {
    unsafe { &*((FSD_DATA_VADDR + FSD_DATA_FILE_CACHE_OFF) as *const AtomicU64) }
}

/// This domain's cache, once a file system has used it.
fn existing() -> Option<&'static Cache> {
    let cache = cell().load(Ordering::Acquire) as *const Cache;
    // SAFETY: the cell holds zero or a cache that is never freed.
    unsafe { cache.as_ref() }
}

fn cache() -> Result<&'static Cache, i32> {
    if let Some(cache) = existing() {
        return Ok(cache);
    }
    unsafe {
        let memory = pool_alloc_zeroed(core::mem::size_of::<Cache>() as u64);
        if memory == 0 {
            return Err(STATUS_INSUFFICIENT_RESOURCES);
        }
        let host = Host {
            mutex: [0; 7],
            timer: [0; 8],
            dpc: [0; 8],
            work_item: [0; 4],
            waiters: AtomicU64::new(0),
            timer_armed: AtomicBool::new(false),
            work_queued: AtomicBool::new(false),
        };
        (memory as *mut Cache).write(Cache::new(host, MAXIMUM_VIEWS));
        let made = &*(memory as *const Cache);
        hosted_driver_fast_mutex::initialize(made.host.mutex());
        s_ke_initialize_timer(made.host.timer.as_ptr() as u64);
        let routine = lazy_write_due as *const () as usize as u64;
        s_ke_initialize_dpc(made.host.dpc.as_ptr() as u64, routine, 0);
        match cell().compare_exchange(0, memory, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => Ok(made),
            Err(other) => {
                pool_free(memory);
                Ok(&*(other as *const Cache))
            }
        }
    }
}

/// The timer's DPC.
extern "win64" fn lazy_write_due(_dpc: u64, _context: u64, _argument1: u64, _argument2: u64) {
    if let Some(cache) = existing() {
        cache.host.timer_armed.store(false, Ordering::Release);
        cache.host.queue_lazy_write();
    }
}

extern "win64" fn run_lazy_write(_context: u64) {
    if let Some(cache) = existing() {
        cache.host.work_queued.store(false, Ordering::Release);
        if cache.lazy_write() {
            cache.host.arm_timer();
        }
    }
}

unsafe fn stream_of(file: u64) -> u64 {
    read_unaligned((file + FILE_SECTION_OBJECT_POINTER) as *const u64)
}

unsafe fn is_cached(file: u64) -> bool {
    read_unaligned((file + FILE_PRIVATE_CACHE_MAP) as *const u64) != 0
}

unsafe fn offset_at(offset: u64) -> Result<u64, i32> {
    u64::try_from(read_unaligned(offset as *const i64)).map_err(|_| STATUS_INVALID_PARAMETER)
}

/// One of `seh_linkage_image::RAISING_CALLS`. `arguments` is the driver's argument list; a
/// negative status is raised in the driver.
pub(super) unsafe extern "win64" fn raising_call_step(
    number: u32,
    arguments: *const u64,
    result: *mut u64,
) -> i32 {
    let argument = |index: usize| arguments.add(index).read();
    let outcome = match nt_unwind::seh_linkage_image::RAISING_CALLS.get(number as usize) {
        Some(&"CcCopyRead") => copy_read_export(
            argument(0), argument(1), argument(2) as u32, argument(3) as u8 != 0, argument(4),
            argument(5),
        )
        .map(u64::from),
        Some(&"CcCopyWrite") => copy_write_export(
            argument(0), argument(1), argument(2) as u32, argument(3) as u8 != 0, argument(4),
        )
        .map(u64::from),
        Some(&"CcInitializeCacheMap") => {
            initialize_cache_map(argument(0), argument(1), argument(3), argument(4)).map(|()| 0)
        }
        Some(&"IoCreateStreamFileObject") => {
            hosted_driver_stream_file::create(argument(0), argument(1))
        }
        _ => Err(STATUS_NOT_IMPLEMENTED),
    };
    match outcome {
        Ok(value) => {
            result.write(value);
            STATUS_SUCCESS
        }
        Err(status) => status,
    }
}

/// `VOID CcInitializeCacheMap(PFILE_OBJECT, PCC_FILE_SIZES, BOOLEAN PinAccess,
/// PCACHE_MANAGER_CALLBACKS, PVOID LazyWriteContext)`.
unsafe fn initialize_cache_map(file: u64, sizes: u64, callbacks: u64, context: u64) -> Result<(), i32> {
    let stream = stream_of(file);
    if stream == 0 {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let cache = cache()?;
    // The cache keeps the file object for its paging requests until the data is written.
    reference_file_object(file)?;
    let sizes = read_unaligned(sizes as *const CcFileSizes);
    let opened = cache.open(stream, file, sizes, LazyWriteOwner { callbacks, context });
    if opened != Ok(true) {
        s_obf_dereference_object(file);
    }
    opened?;
    write_unaligned((file + FILE_PRIVATE_CACHE_MAP) as *mut u64, stream);
    Ok(())
}

/// `BOOLEAN CcCopyRead(PFILE_OBJECT, PLARGE_INTEGER, ULONG Length, BOOLEAN Wait, PVOID Buffer,
/// PIO_STATUS_BLOCK)`.
unsafe fn copy_read_export(
    file: u64, offset: u64, length: u32, wait: bool, buffer: u64, iosb: u64,
) -> Result<bool, i32> {
    let cache = existing().ok_or(STATUS_INVALID_PARAMETER)?;
    let offset = offset_at(offset)?;
    let read = cache.read(stream_of(file), offset, buffer as *mut u8, length as usize, wait)?;
    if let Some(bytes) = read {
        complete(iosb, STATUS_SUCCESS, bytes as u64);
    }
    Ok(read.is_some())
}

/// `BOOLEAN CcCopyWrite(PFILE_OBJECT, PLARGE_INTEGER, ULONG Length, BOOLEAN Wait, PVOID Buffer)`.
unsafe fn copy_write_export(
    file: u64, offset: u64, length: u32, wait: bool, buffer: u64,
) -> Result<bool, i32> {
    let cache = existing().ok_or(STATUS_INVALID_PARAMETER)?;
    let through = read_unaligned((file + FILE_FLAGS) as *const u32) & FO_WRITE_THROUGH != 0;
    let offset = offset_at(offset)?;
    cache.write(stream_of(file), offset, buffer as *const u8, length as usize, wait, through)
}

unsafe fn complete(iosb: u64, status: i32, information: u64) {
    write_unaligned(iosb as *mut u64, u64::from(status as u32));
    write_unaligned((iosb + 8) as *mut u64, information);
}

/// `BOOLEAN CcCanIWrite(PFILE_OBJECT, ULONG BytesToWrite, BOOLEAN Wait, UCHAR Retrying)`.
extern "win64" fn can_i_write(_file: u64, bytes: u32, wait: u8, _retrying: u8) -> u8 {
    existing().is_none_or(|cache| cache.can_write(u64::from(bytes), wait != 0)).into()
}

/// `VOID CcFlushCache(PSECTION_OBJECT_POINTERS, PLARGE_INTEGER, ULONG Length, PIO_STATUS_BLOCK)`.
unsafe extern "win64" fn flush_cache(stream: u64, offset: u64, length: u32, iosb: u64) {
    let range = if offset == 0 { Ok(None) } else { offset_at(offset).map(|at| Some((at, u64::from(length)))) };
    let (result, bytes) = match (range, existing()) {
        (Err(status), _) => (Err(status), 0),
        (Ok(_), None) => (Ok(()), 0),
        (Ok(range), Some(cache)) => cache.flush(stream, range),
    };
    if iosb != 0 {
        complete(iosb, result.err().unwrap_or(STATUS_SUCCESS), bytes);
    }
}

/// `BOOLEAN CcPurgeCacheSection(PSECTION_OBJECT_POINTERS, PLARGE_INTEGER, ULONG Length,
/// ULONG UninitializeCacheMaps)`.
unsafe extern "win64" fn purge_cache_section(
    stream: u64, offset: u64, length: u32, uninitialize: u32,
) -> u8 {
    let Some(cache) = existing() else { return 1 };
    let range = if offset == 0 {
        None
    } else {
        let Ok(at) = offset_at(offset) else { return 0 };
        Some((at, u64::from(length)))
    };
    for file in cache.purge(stream, range, uninitialize & 1 != 0) {
        write_unaligned((file + FILE_PRIVATE_CACHE_MAP) as *mut u64, 0);
    }
    1
}

/// `VOID CcSetFileSizes(PFILE_OBJECT, PCC_FILE_SIZES)`.
unsafe extern "win64" fn set_file_sizes(file: u64, sizes: u64) {
    if let Some(cache) = existing() {
        cache.set_sizes(stream_of(file), read_unaligned(sizes as *const CcFileSizes));
    }
}

/// `VOID CcSetReadAheadGranularity(PFILE_OBJECT, ULONG)`. The cache reads whole views, which is
/// all the reading ahead it does, so there is nothing to tune.
extern "win64" fn set_read_ahead_granularity(_file: u64, _granularity: u32) {}

/// `BOOLEAN CcUninitializeCacheMap(PFILE_OBJECT, PLARGE_INTEGER TruncateSize,
/// PCACHE_UNINITIALIZE_EVENT)`.
unsafe extern "win64" fn uninitialize_cache_map(file: u64, truncate: u64, event: u64) -> u8 {
    let Some(cache) = existing() else {
        if event != 0 {
            s_ke_set_event(event + UNINITIALIZE_EVENT, 0, 0);
        }
        return 0;
    };
    let truncate = (truncate != 0).then(|| read_unaligned(truncate as *const i64));
    let had_map = is_cached(file);
    // The last close may let go of the file object.
    write_unaligned((file + FILE_PRIVATE_CACHE_MAP) as *mut u64, 0);
    cache.close(stream_of(file), file, truncate, (event != 0).then_some(event));
    if event != 0 {
        // The driver waits for the event, perhaps on the lane that would run the lazy writer.
        cache.lazy_write();
    }
    had_map.into()
}

/// `BOOLEAN FsRtlCopyRead(PFILE_OBJECT, PLARGE_INTEGER, ULONG Length, BOOLEAN Wait, ULONG LockKey,
/// PVOID Buffer, PIO_STATUS_BLOCK, PDEVICE_OBJECT)`.
unsafe extern "win64" fn fsrtl_copy_read(
    file: u64, offset: u64, length: u32, wait: u8, lock_key: u32, buffer: u64, iosb: u64,
    device: u64,
) -> u8 {
    if length == 0 {
        complete(iosb, STATUS_SUCCESS, 0);
        return 1;
    }
    let start = read_unaligned(offset as *const i64);
    if start < 0 || start.checked_add(i64::from(length)).is_none() {
        complete(iosb, STATUS_INVALID_PARAMETER, 0);
        return 0;
    }
    let context = read_unaligned((file + FILE_FS_CONTEXT) as *const u64) as *const u8;
    let resource = FcbHeader::read(context).resource;
    hosted_driver_apc_region::enter_critical_region();
    if hosted_driver_resource::acquire_shared(resource, wait) == 0 {
        hosted_driver_apc_region::leave_critical_region();
        return 0;
    }
    let header = FcbHeader::read(context);
    let cached = is_cached(file);
    let allowed = !(cached && header.must_ask())
        || ask_file_system(file, offset, length, lock_key, iosb, device);
    let plan = if allowed {
        copy_read::plan(&header, cached, start, length)
    } else {
        CopyRead::Refused
    };
    let done = match plan {
        CopyRead::Refused => false,
        CopyRead::EndOfFile => {
            complete(iosb, copy_read::STATUS_END_OF_FILE, 0);
            true
        }
        CopyRead::Copy(length) => {
            let outer = hosted_driver_top_level_irp::get();
            hosted_driver_top_level_irp::set(FSRTL_FAST_IO_TOP_LEVEL_IRP);
            let copied = copy_read_export(file, offset, length, wait != 0, buffer, iosb);
            hosted_driver_top_level_irp::set(outer);
            if copied == Ok(true) {
                let read = read_unaligned((iosb + 8) as *const u64) as i64;
                write_unaligned((file + FILE_CURRENT_BYTE_OFFSET) as *mut i64, start + read);
                let flags = &*((file + FILE_FLAGS) as *const AtomicU32);
                flags.fetch_or(FO_FILE_FAST_IO_READ, Ordering::Relaxed);
            }
            // A failed read is repeated as a request, which reports the failure.
            copied == Ok(true)
        }
    };
    hosted_driver_resource::release(resource);
    hosted_driver_apc_region::leave_critical_region();
    done.into()
}

/// `FastIoCheckIfPossible` of the file system.
unsafe fn ask_file_system(
    file: u64, offset: u64, length: u32, lock_key: u32, iosb: u64, device: u64,
) -> bool {
    let driver = read_unaligned((device + 0x08) as *const u64);
    let table = read_unaligned((driver + DRIVER_OBJECT_FAST_IO_DISPATCH) as *const u64);
    if table == 0 {
        return false;
    }
    let check = read_unaligned((table + FAST_IO_CHECK_IF_POSSIBLE) as *const u64);
    let arguments =
        [file, offset, u64::from(length), 1, u64::from(lock_key), 1, iosb, device];
    check != 0 && call_hosted_pe(check, &arguments) as u8 != 0
}

pub(super) fn bind(reg: &mut DriverExportRegistry) {
    reg.bind("CcCanIWrite", can_i_write as *const () as usize as u64);
    reg.bind("CcFlushCache", flush_cache as *const () as usize as u64);
    reg.bind("CcPurgeCacheSection", purge_cache_section as *const () as usize as u64);
    reg.bind("CcSetFileSizes", set_file_sizes as *const () as usize as u64);
    reg.bind(
        "CcSetReadAheadGranularity",
        set_read_ahead_granularity as *const () as usize as u64,
    );
    reg.bind("CcUninitializeCacheMap", uninitialize_cache_map as *const () as usize as u64);
    reg.bind("FsRtlCopyRead", fsrtl_copy_read as *const () as usize as u64);
}
