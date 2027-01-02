//! The heaps of a process: the process heap, and those that `RtlCreateHeap` makes.
//!
//! A heap itself is [`nt_ntdll::heap::Heap`]. Here are the list of them, the segments a heap grows
//! by, and the lock of each.

use crate::{exports, on_target};
use core::ffi::c_void;
use core::sync::atomic::{AtomicI32, AtomicU64, Ordering};
use nt_ntdll::heap::{
    process_heap_segment_size, reallocate_in_process_segments, take_redundant_empty_peer, Heap,
    HeapListStorage, HeapRefusal, HeapUserInfo, HeapWalkError, HeapWalkOutcome, RtlHeapWalkEntry,
};

/// One part of a heap, in memory from `NtAllocateVirtualMemory` or from the creator of the heap.
type ProcessHeap = Heap<on_target::HeapBacking>;

/// `RtlWalkHeap` numbers the segments of a heap in one byte.
const HEAP_SEGMENT_CAPACITY: usize = u8::MAX as usize;

type HeapSegments = [Option<ProcessHeap>; HEAP_SEGMENT_CAPACITY];
type RegisteredHeap =
    nt_ntdll::heap::RegisteredHeap<'static, on_target::HeapBacking, HEAP_SEGMENT_CAPACITY>;
type HeapRegistry =
    nt_ntdll::heap::HeapRegistry<'static, on_target::HeapBacking, HEAP_SEGMENT_CAPACITY>;
pub(crate) type HeapRemoval =
    nt_ntdll::heap::HeapRemoval<'static, on_target::HeapBacking, HEAP_SEGMENT_CAPACITY>;

/// All heaps of the process. Only the holder of [`PROCESS_HEAP_REGISTRY_LOCK`] may use the list,
/// and it must not allocate meanwhile.
static mut PROCESS_HEAPS: HeapRegistry = HeapRegistry::new();

unsafe fn allocate_heap_segments() -> Option<&'static mut HeapSegments> {
    let base = unsafe { on_target::nt_allocate_virtual_memory(size_of::<HeapSegments>()) };
    if base == 0 {
        return None;
    }
    let slot = base as *mut Option<ProcessHeap>;
    for index in 0..HEAP_SEGMENT_CAPACITY {
        unsafe { slot.add(index).write(None) };
    }
    Some(unsafe { &mut *(base as *mut HeapSegments) })
}

pub(crate) fn current_thread_id() -> u64 {
    let thread_id: u64;
    unsafe {
        core::arch::asm!(
            "mov {}, gs:[0x48]",
            out(reg) thread_id,
            options(nostack, preserves_flags, readonly)
        )
    };
    thread_id
}

unsafe fn critical_section_owned_by(lock: *mut c_void, thread_id: u64) -> bool {
    if lock.is_null() || thread_id == 0 {
        return false;
    }
    let owner = unsafe { &*(lock.byte_add(0x10) as *const AtomicU64) };
    owner.load(Ordering::Acquire) == thread_id
}

unsafe fn critical_section_is_idle(lock: *mut c_void) -> bool {
    if lock.is_null() {
        return true;
    }
    let lock_count = unsafe { &*(lock.byte_add(0x08) as *const AtomicI32) };
    let recursion = unsafe { core::ptr::read_volatile(lock.byte_add(0x0c) as *const i32) };
    let owner = unsafe { &*(lock.byte_add(0x10) as *const AtomicU64) };
    lock_count.load(Ordering::Acquire) == -1 && recursion == 0 && owner.load(Ordering::Acquire) == 0
}

const HEAP_LOCK_FREE: u8 = 0;
const HEAP_LOCK_LIVE: u8 = 1;
const HEAP_LOCK_RETIRED: u8 = 2;
const HEAP_NO_SERIALIZE: u32 = 0x0000_0001;

#[repr(C, align(8))]
struct HeapCriticalSection {
    debug_info: u64,
    lock_count: AtomicI32,
    recursion_count: i32,
    owning_thread: AtomicU64,
    lock_semaphore: AtomicU64,
    spin_count: usize,
}

impl HeapCriticalSection {
    const fn new() -> Self {
        Self {
            debug_info: u64::MAX,
            lock_count: AtomicI32::new(-1),
            recursion_count: 0,
            owning_thread: AtomicU64::new(0),
            lock_semaphore: AtomicU64::new(0),
            spin_count: 0,
        }
    }

    fn reset_preserving_wait_handle(&mut self) {
        self.debug_info = u64::MAX;
        self.lock_count.store(-1, Ordering::Release);
        self.recursion_count = 0;
        self.owning_thread.store(0, Ordering::Release);
        self.spin_count = 0;
    }
}

static mut PROCESS_HEAP_REGISTRY_LOCK: HeapCriticalSection = HeapCriticalSection::new();

struct ProcessHeapLockGuard;

#[inline]
fn process_heap_registry_lock_ptr() -> *mut c_void {
    core::ptr::addr_of_mut!(PROCESS_HEAP_REGISTRY_LOCK).cast()
}

impl Drop for ProcessHeapLockGuard {
    fn drop(&mut self) {
        let _ = unsafe { exports::rtl_leave_critical_section(process_heap_registry_lock_ptr()) };
    }
}

fn lock_process_heap() -> ProcessHeapLockGuard {
    let status = unsafe { exports::rtl_enter_critical_section(process_heap_registry_lock_ptr()) };
    debug_assert!(
        (status as i32) >= 0,
        "process heap registry critical section failed"
    );
    ProcessHeapLockGuard
}

/// The lock of a heap. Its users hold a pointer to it, so a record keeps its place, and one that
/// is free again waits for the next heap.
struct HeapLockRecord {
    /// The next record of the process.
    next: *mut HeapLockRecord,
    state: u8,
    handle: u64,
    serialized: bool,
    custom_lock: u64,
    active_users: u32,
    critical_section: HeapCriticalSection,
}

impl HeapLockRecord {
    const fn new() -> Self {
        Self {
            next: core::ptr::null_mut(),
            state: HEAP_LOCK_FREE,
            handle: 0,
            serialized: true,
            custom_lock: 0,
            active_users: 0,
            critical_section: HeapCriticalSection::new(),
        }
    }

    fn lock_pointer(&mut self) -> Option<*mut c_void> {
        if !self.serialized {
            None
        } else if self.custom_lock != 0 {
            Some(self.custom_lock as *mut c_void)
        } else {
            Some(core::ptr::addr_of_mut!(self.critical_section).cast())
        }
    }
}

/// The lock of the process heap, with which the records of the other heaps start.
static mut HEAP_LOCKS: HeapLockRecord = HeapLockRecord::new();

/// Memory for the lock of one more heap.
struct SpareHeapLock(*mut HeapLockRecord);

impl SpareHeapLock {
    const NONE: Self = Self(core::ptr::null_mut());

    /// The process heap has it, so this must not run under the lock of the registry.
    fn allocate() -> Option<Self> {
        // SAFETY: a plain allocation, which the record then fills.
        let record = unsafe { process_heap_alloc(size_of::<HeapLockRecord>()) };
        let record = record.cast::<HeapLockRecord>();
        if record.is_null() {
            return None;
        }
        // SAFETY: the allocation has the size and alignment of a record.
        unsafe { record.write(HeapLockRecord::new()) };
        Some(Self(record))
    }
}

impl Drop for SpareHeapLock {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: nobody else knows the record.
            unsafe { process_heap_free(self.0.cast()) };
        }
    }
}

/// The records of all locks. The caller holds the lock of the registry.
fn heap_lock_records() -> impl Iterator<Item = *mut HeapLockRecord> {
    let first = core::ptr::addr_of_mut!(HEAP_LOCKS);
    // SAFETY: a record of the chain lives as long as the process.
    core::iter::successors(Some(first), |record| unsafe {
        (!(**record).next.is_null()).then_some((**record).next)
    })
}

pub(crate) unsafe fn reset_process_heap_state_for_new_process() {
    // A mapped ntdll has private writable state in each process. Make that process boundary
    // explicit so a reused image slot can never observe a prior process's heap registry.
    unsafe {
        PROCESS_HEAP_REGISTRY_LOCK = HeapCriticalSection::new();
        // The old list is in the memory of that process: forget it, and do not free it.
        core::ptr::addr_of_mut!(PROCESS_HEAPS).write(HeapRegistry::new());
        HEAP_LOCKS = HeapLockRecord::new();
    }
}

unsafe fn heap_lock_record_locked(
    handle: *mut u8,
    allow_retired: bool,
) -> Option<&'static mut HeapLockRecord> {
    if handle.is_null() {
        return None;
    }
    heap_lock_records()
        .map(|record| unsafe { &mut *record })
        .find(|record| {
            record.handle == handle as u64
                && (record.state == HEAP_LOCK_LIVE
                    || (allow_retired && record.state == HEAP_LOCK_RETIRED))
        })
}

/// Give the heap a lock: a free record, or the spare one. Fails while threads still use the lock of
/// a destroyed heap that had this handle.
unsafe fn register_heap_lock_locked(
    handle: *mut u8,
    serialized: bool,
    custom_lock: u64,
    spare: &mut SpareHeapLock,
) -> bool {
    if unsafe { heap_lock_record_locked(handle, true) }.is_some() {
        return false;
    }
    let free = heap_lock_records().find(|record| unsafe { (**record).state } == HEAP_LOCK_FREE);
    let record = match free {
        Some(record) => record,
        None if spare.0.is_null() => return false,
        None => {
            let record = core::mem::replace(&mut spare.0, core::ptr::null_mut());
            let last = heap_lock_records().last().expect("the first record is static");
            unsafe { (*last).next = record };
            record
        }
    };
    let record = unsafe { &mut *record };
    record.critical_section.reset_preserving_wait_handle();
    record.handle = handle as u64;
    record.serialized = serialized;
    record.custom_lock = custom_lock;
    record.active_users = 0;
    record.state = HEAP_LOCK_LIVE;
    true
}

struct HeapOperationGuard {
    record: *mut HeapLockRecord,
    lock: *mut c_void,
}

unsafe fn reclaim_heap_lock_record_locked(record: &mut HeapLockRecord, lock: *mut c_void) {
    if record.state == HEAP_LOCK_RETIRED
        && record.active_users == 0
        && (!record.serialized
            || record.custom_lock != 0
            || unsafe { critical_section_is_idle(lock) })
    {
        record.state = HEAP_LOCK_FREE;
        record.handle = 0;
        record.custom_lock = 0;
    }
}

impl Drop for HeapOperationGuard {
    fn drop(&mut self) {
        if !self.lock.is_null() {
            let _ = unsafe { exports::rtl_leave_critical_section(self.lock) };
        }
        if self.record.is_null() {
            return;
        }
        let _registry_guard = lock_process_heap();
        let record = unsafe { &mut *self.record };
        debug_assert!(record.active_users != 0);
        record.active_users = record.active_users.saturating_sub(1);
        unsafe { reclaim_heap_lock_record_locked(record, self.lock) };
    }
}

fn lock_heap_operation(
    handle: *mut u8,
    allow_retired: bool,
    bypass_serialization: bool,
) -> Option<HeapOperationGuard> {
    let (record, lock) = {
        let _registry_guard = lock_process_heap();
        let record = unsafe { heap_lock_record_locked(handle, allow_retired) }?;
        record.active_users = record.active_users.checked_add(1)?;
        let lock = if bypass_serialization {
            core::ptr::null_mut()
        } else {
            record.lock_pointer().unwrap_or(core::ptr::null_mut())
        };
        (record as *mut HeapLockRecord, lock)
    };
    if !lock.is_null() {
        let status = unsafe { exports::rtl_enter_critical_section(lock) };
        if (status as i32) < 0 {
            let _registry_guard = lock_process_heap();
            let record = unsafe { &mut *record };
            record.active_users = record.active_users.saturating_sub(1);
            unsafe { reclaim_heap_lock_record_locked(record, lock) };
            return None;
        }
    }
    Some(HeapOperationGuard { record, lock })
}

/// The list of heaps. The caller holds [`PROCESS_HEAP_REGISTRY_LOCK`].
unsafe fn process_heaps_locked() -> &'static mut HeapRegistry {
    unsafe { &mut *core::ptr::addr_of_mut!(PROCESS_HEAPS) }
}

/// Show the list in the PEB. The executive gives a new process a short one, which is replaced when
/// the registry has a list of its own.
unsafe fn publish_process_heaps_locked(registry: &mut HeapRegistry) {
    let peb: *mut u8;
    unsafe {
        core::arch::asm!("mov {}, gs:[0x60]", out(reg) peb, options(nostack, preserves_flags));
    }
    if peb.is_null() {
        return;
    }
    let number = peb.wrapping_add(0xE8).cast::<u32>();
    let maximum = peb.wrapping_add(0xEC).cast::<u32>();
    let list = peb.wrapping_add(0xF0).cast::<*mut *mut u8>();
    unsafe {
        if let Some((handles, room)) = registry.publish() {
            list.write_volatile(handles.as_ptr().cast_mut());
            maximum.write_volatile(room as u32);
            number.write_volatile(handles.len() as u32);
        } else if let (Some(handle), false) = (registry.process_handle(), (*list).is_null()) {
            (*list).write(handle);
            number.write_volatile(1);
        }
    }
}

/// Install the process heap. Returns false if that failed, and then the heap is gone.
pub(crate) fn install_process_heap(heap: ProcessHeap) -> bool {
    let Some(segments) = (unsafe { allocate_heap_segments() }) else {
        unsafe { release_part(heap) };
        return false;
    };
    let heap = RegisteredHeap { primary: heap, segments: Some(segments) };
    let _guard = lock_process_heap();
    // SAFETY: the guard excludes every other user of the list.
    unsafe {
        let registry = process_heaps_locked();
        let refused = match registry.install_process(heap) {
            Ok(handle) => {
                if register_heap_lock_locked(handle, true, 0, &mut SpareHeapLock::NONE) {
                    publish_process_heaps_locked(registry);
                    return true;
                }
                registry.take_unpublished_process(handle)
            }
            Err(heap) => Some(heap),
        };
        if let Some(heap) = refused {
            release_part(release_segments(heap));
        }
        false
    }
}

/// Add a heap that the program created, and return its handle: the base of its memory.
pub(crate) fn install_private_heap(
    heap: ProcessHeap,
    serialized: bool,
    custom_lock: u64,
    growable: bool,
) -> Result<*mut u8, ProcessHeap> {
    let Some(mut spare) = SpareHeapLock::allocate() else {
        return Err(heap);
    };
    let segments = match growable {
        true => match unsafe { allocate_heap_segments() } {
            Some(segments) => Some(segments),
            None => return Err(heap),
        },
        false => None,
    };
    let mut heap = RegisteredHeap { primary: heap, segments };
    loop {
        let inserted = {
            let _guard = lock_process_heap();
            // SAFETY: the guard excludes every other user of the list.
            unsafe {
                let registry = process_heaps_locked();
                let handle = heap.handle();
                if heap_lock_record_locked(handle, true).is_some() {
                    Err(HeapRefusal::Duplicate(heap))
                } else {
                    registry.insert_private(heap).inspect(|_| {
                        let locked =
                            register_heap_lock_locked(handle, serialized, custom_lock, &mut spare);
                        debug_assert!(locked, "no lock has this handle, and there is a spare one");
                        publish_process_heaps_locked(registry);
                    })
                }
            }
        };
        let (back, wanted) = match inserted {
            Ok(handle) => return Ok(handle),
            Err(HeapRefusal::Duplicate(heap)) => return Err(unsafe { release_segments(heap) }),
            Err(HeapRefusal::Full { heap, wanted }) => (heap, wanted),
        };
        let Some(storage) = HeapListStorage::for_heaps(wanted) else {
            return Err(unsafe { release_segments(back) });
        };
        let unused = {
            let _guard = lock_process_heap();
            // SAFETY: as above.
            unsafe {
                let registry = process_heaps_locked();
                let unused = registry.adopt(storage);
                // The PEB must not show the list that is freed next.
                publish_process_heaps_locked(registry);
                unused
            }
        };
        drop(unused);
        heap = back;
    }
}

/// Take a heap off the list. The result has no segments any more.
pub(crate) fn remove_private_heap(handle: *mut u8) -> HeapRemoval {
    let Some(_heap_guard) = lock_heap_operation(handle, false, false) else {
        return HeapRemoval::NotFound;
    };
    let _guard = lock_process_heap();
    unsafe {
        let registry = process_heaps_locked();
        match registry.remove_private(handle) {
            HeapRemoval::Removed(heap) => {
                if let Some(record) = heap_lock_record_locked(handle, false) {
                    record.state = HEAP_LOCK_RETIRED;
                }
                publish_process_heaps_locked(registry);
                let primary = release_segments(heap);
                HeapRemoval::Removed(RegisteredHeap { primary, segments: None })
            }
            kept => kept,
        }
    }
}

/// Free the segments of a heap that nobody uses, and return the rest of it.
unsafe fn release_segments(heap: RegisteredHeap) -> ProcessHeap {
    if let Some(segments) = heap.segments {
        for segment in segments.iter_mut().filter_map(Option::take) {
            unsafe { release_part(segment) };
        }
        unsafe { on_target::nt_release_virtual_memory(segments.as_ptr() as u64) };
    }
    heap.primary
}

/// Call `visit` with each heap until it returns an error, and return that (`RtlEnumProcessHeaps`).
/// No other thread creates or destroys a heap meanwhile.
pub(crate) fn enumerate_process_heaps(mut visit: impl FnMut(*mut u8) -> u32) -> u32 {
    let _guard = lock_process_heap();
    let (mut index, mut status) = (0, 0);
    // SAFETY: the guard excludes other threads, and no reference lives across the visit, which may
    // use heaps itself.
    while let Some(handle) = unsafe { process_heaps_locked().handle(index) } {
        status = visit(handle);
        if (status as i32) < 0 {
            break;
        }
        index += 1;
    }
    status
}

/// Copy registered heap handles, returning the total count even when `output` is shorter.
pub(crate) unsafe fn copy_process_heap_handles(output: &mut [*mut u8]) -> usize {
    let _guard = lock_process_heap();
    unsafe { process_heaps_locked().copy_handles(output) }
}

/// Read-only process-heap view held under the registry lock.
///
/// Every heap mutation also takes `PROCESS_HEAP_LOCK`, after its optional native heap lock, so this
/// guard provides a stable allocation-free snapshot without recursively entering every heap lock.
pub(crate) struct ProcessHeapDebugSnapshot<'a> {
    registry: &'a HeapRegistry,
}

impl ProcessHeapDebugSnapshot<'_> {
    pub(crate) fn handles(&self) -> impl Iterator<Item = *mut u8> + '_ {
        (0..).map_while(|index| self.registry.handle(index))
    }

    pub(crate) fn summary(&self, handle: *mut u8) -> Option<nt_ntdll::heap::HeapDebugSummary> {
        let mut parts = self.registry.find(handle)?.parts();
        let mut summary = parts.next()?.debug_summary()?;
        for part in parts {
            let segment = part.debug_summary()?;
            summary.bytes_committed = summary
                .bytes_committed
                .checked_add(segment.bytes_committed)?;
            summary.bytes_allocated = summary
                .bytes_allocated
                .checked_add(segment.bytes_allocated)?;
            summary.number_of_entries = summary
                .number_of_entries
                .checked_add(segment.number_of_entries)?;
        }
        Some(summary)
    }

    pub(crate) fn flags(&self, handle: *mut u8) -> Option<u32> {
        // SAFETY: the outer registry guard stabilizes the parallel lock-record table.
        let record = unsafe { heap_lock_record_locked(handle, false) }?;
        Some(if record.serialized {
            0
        } else {
            HEAP_NO_SERIALIZE
        })
    }

    pub(crate) fn walk(
        &self,
        handle: *mut u8,
        entry: &mut RtlHeapWalkEntry,
    ) -> Result<HeapWalkOutcome, HeapWalkError> {
        let heap = self.registry.find(handle).ok_or(HeapWalkError::InvalidParameter)?;
        heap_walk_locked(heap, entry)
    }
}

/// Execute one allocation-free query while all registered process heaps remain stable.
pub(crate) fn with_process_heap_debug_snapshot<R>(
    query: impl FnOnce(ProcessHeapDebugSnapshot<'_>) -> R,
) -> R {
    let _guard = lock_process_heap();
    // SAFETY: the registry lock excludes all installation, removal, and heap mutation.
    let registry = unsafe { process_heaps_locked() };
    query(ProcessHeapDebugSnapshot { registry })
}

/// Validate the complete physical chain of every registered process heap.
pub(crate) fn validate_process_heaps() -> bool {
    let _guard = lock_process_heap();
    unsafe { process_heaps_locked() }.validate_all()
}

fn process_heap_handle() -> Option<*mut u8> {
    let _guard = lock_process_heap();
    unsafe { process_heaps_locked().process_handle() }
}

unsafe fn create_heap_segment(size: usize) -> Option<ProcessHeap> {
    let base = unsafe { on_target::nt_allocate_virtual_memory(size) };
    if base == 0 {
        return None;
    }
    let backing = on_target::HeapBacking {
        base: base as *mut u8,
        len: size,
        owned: true,
    };
    let Some(heap) = Heap::create(backing) else {
        unsafe { on_target::nt_release_virtual_memory(base) };
        return None;
    };
    Some(heap)
}

/// Free the memory of a part, unless it is the program's.
unsafe fn release_part(heap: ProcessHeap) {
    let backing = heap.destroy();
    if backing.owned {
        unsafe { on_target::nt_release_virtual_memory(backing.base as u64) };
    }
}

unsafe fn retire_empty_heap_segments(segments: &mut HeapSegments) {
    while let Some(heap) = take_redundant_empty_peer(segments) {
        unsafe { release_part(heap) };
    }
}

fn heap_walk_one(
    heap: &ProcessHeap,
    segment_index: u8,
    entry: &mut RtlHeapWalkEntry,
) -> Result<HeapWalkOutcome, HeapWalkError> {
    let mut local = *entry;
    local.segment_index = 0;
    match heap.walk_next(&mut local)? {
        HeapWalkOutcome::Entry => {
            local.segment_index = segment_index;
            *entry = local;
            Ok(HeapWalkOutcome::Entry)
        }
        HeapWalkOutcome::NoMoreEntries => Ok(HeapWalkOutcome::NoMoreEntries),
    }
}

fn heap_walk_next_segment(
    segments: &[Option<ProcessHeap>],
    start_index: usize,
    entry: &mut RtlHeapWalkEntry,
) -> Result<HeapWalkOutcome, HeapWalkError> {
    for segment_index in start_index..=HEAP_SEGMENT_CAPACITY {
        let Some(heap) = segments.get(segment_index - 1).and_then(Option::as_ref) else {
            continue;
        };
        let mut restart = RtlHeapWalkEntry::restart();
        let index = u8::try_from(segment_index).map_err(|_| HeapWalkError::InvalidParameter)?;
        if let HeapWalkOutcome::Entry = heap_walk_one(heap, index, &mut restart)? {
            *entry = restart;
            return Ok(HeapWalkOutcome::Entry);
        }
    }
    Ok(HeapWalkOutcome::NoMoreEntries)
}

fn heap_walk_locked(
    heap: &RegisteredHeap,
    entry: &mut RtlHeapWalkEntry,
) -> Result<HeapWalkOutcome, HeapWalkError> {
    let segments: &[Option<ProcessHeap>] =
        heap.segments.as_deref().map_or(&[], |segments| segments);
    let heap = &heap.primary;
    if entry.data_address.is_null() {
        return match heap_walk_one(heap, 0, entry)? {
            HeapWalkOutcome::Entry => Ok(HeapWalkOutcome::Entry),
            HeapWalkOutcome::NoMoreEntries => heap_walk_next_segment(segments, 1, entry),
        };
    }

    let segment_index = entry.segment_index as usize;
    if segment_index == 0 {
        return match heap_walk_one(heap, 0, entry)? {
            HeapWalkOutcome::Entry => Ok(HeapWalkOutcome::Entry),
            HeapWalkOutcome::NoMoreEntries => {
                heap_walk_next_segment(segments, 1, entry)
            }
        };
    }

    let segment = segments
        .get(segment_index - 1)
        .and_then(Option::as_ref)
        .ok_or(HeapWalkError::InvalidAddress)?;
    match heap_walk_one(segment, entry.segment_index, entry)? {
        HeapWalkOutcome::Entry => Ok(HeapWalkOutcome::Entry),
        HeapWalkOutcome::NoMoreEntries => {
            heap_walk_next_segment(segments, segment_index + 1, entry)
        }
    }
}

/// Acquire the heap's recursive exclusion and retain it across subsequent heap API calls.
pub(crate) fn lock_registered_heap(handle: *mut u8) -> bool {
    let Some(guard) = lock_heap_operation(handle, false, false) else {
        return false;
    };
    core::mem::forget(guard);
    true
}

/// Release one explicit `RtlLockHeap` depth without disturbing another thread's ownership.
pub(crate) fn unlock_registered_heap(handle: *mut u8) -> bool {
    let (record, lock, serialized) = {
        let _registry_guard = lock_process_heap();
        let Some(record) = (unsafe { heap_lock_record_locked(handle, true) }) else {
            return false;
        };
        let serialized = record.serialized;
        let lock = record.lock_pointer().unwrap_or(core::ptr::null_mut());
        (record as *mut HeapLockRecord, lock, serialized)
    };
    if serialized {
        if !unsafe { critical_section_owned_by(lock, current_thread_id()) } {
            return false;
        }
        let status = unsafe { exports::rtl_leave_critical_section(lock) };
        if (status as i32) < 0 {
            return false;
        }
    }
    let _registry_guard = lock_process_heap();
    let record = unsafe { &mut *record };
    debug_assert!(record.active_users != 0);
    record.active_users = record.active_users.saturating_sub(1);
    unsafe { reclaim_heap_lock_record_locked(record, lock) };
    true
}

/// Read a heap's compatibility information.
pub(crate) fn heap_compatibility(handle: *mut u8) -> Option<u32> {
    let _heap_guard = lock_heap_operation(handle, false, false)?;
    let _guard = lock_process_heap();
    unsafe { process_heaps_locked() }
        .find(handle)
        .map(|heap| heap.primary.compatibility_mode())
}

/// Enable low-fragmentation compatibility mode on one registered heap.
pub(crate) fn heap_enable_low_fragmentation(handle: *mut u8) -> bool {
    with_heap(handle, 0, |heap| heap.primary.enable_low_fragmentation()).is_some()
}

/// Run `operation` on the heap named by `handle`, under its lock unless `flags` leave that to the
/// caller. `None` if there is no such heap.
fn with_heap<R>(
    handle: *mut u8,
    flags: u32,
    operation: impl FnOnce(&mut RegisteredHeap) -> R,
) -> Option<R> {
    let _heap_guard = lock_heap_operation(handle, false, flags & HEAP_NO_SERIALIZE != 0)?;
    let _guard = lock_process_heap();
    // SAFETY: the guard excludes every other user of the list.
    unsafe { process_heaps_locked() }.find_mut(handle).map(operation)
}

/// A new segment for a heap of `heap_size` bytes that has to hold `size` bytes more, and its index
/// in `segments`.
unsafe fn new_segment(
    segments: &HeapSegments,
    size: usize,
    heap_size: usize,
) -> Option<(usize, ProcessHeap)> {
    let index = segments.iter().position(Option::is_none)?;
    let segment = unsafe { create_heap_segment(process_heap_segment_size(size, heap_size)?) }?;
    Some((index, segment))
}

/// Allocate from the heap named by `handle`.
pub(crate) unsafe fn heap_alloc_with_flags(handle: *mut u8, size: usize, flags: u32) -> *mut u8 {
    with_heap(handle, flags, |heap| {
        if let Some(block) = heap
            .parts_mut()
            .find_map(|part| part.allocate_with_flags(size, flags))
        {
            return Some(block);
        }
        let heap_size = heap.size();
        let segments = heap.segments.as_deref_mut()?;
        let (index, mut segment) = unsafe { new_segment(segments, size, heap_size) }?;
        let Some(block) = segment.allocate_with_flags(size, flags) else {
            unsafe { release_part(segment) };
            return None;
        };
        segments[index] = Some(segment);
        Some(block)
    })
    .flatten()
    .unwrap_or(core::ptr::null_mut())
}

/// Free from the exact heap named by `handle`.
pub(crate) unsafe fn heap_free(handle: *mut u8, ptr: *mut u8, flags: u32) -> bool {
    with_heap(handle, flags, |heap| unsafe {
        if heap.primary.free(ptr) {
            return true;
        }
        let Some(segments) = heap.segments.as_deref_mut() else {
            return false;
        };
        let freed = segments.iter_mut().flatten().any(|segment| segment.free(ptr));
        if freed {
            retire_empty_heap_segments(segments);
        }
        freed
    })
    .unwrap_or(false)
}

/// Reallocate within the exact heap named by `handle`.
pub(crate) unsafe fn heap_realloc_with_flags(
    handle: *mut u8,
    ptr: *mut u8,
    new_size: usize,
    flags: u32,
    in_place_only: bool,
) -> *mut u8 {
    with_heap(handle, flags, |heap| unsafe {
        let heap_size = heap.size();
        let RegisteredHeap { primary, segments } = heap;
        let Some(segments) = segments.as_deref_mut() else {
            return primary.reallocate_with_flags(ptr, new_size, flags, in_place_only);
        };
        if let Some(result) = reallocate_in_process_segments(
            primary,
            segments,
            ptr,
            new_size,
            flags,
            in_place_only,
        ) {
            retire_empty_heap_segments(segments);
            return Some(result);
        }
        if in_place_only {
            return None;
        }
        let owner = core::iter::once(primary)
            .chain(segments.iter_mut().flatten())
            .position(|part| part.size_of(ptr).is_some())?;
        let (index, mut segment) = new_segment(segments, new_size, heap_size)?;
        let owner = heap.parts_mut().nth(owner)?;
        let Some(result) = owner.relocate_to(&mut segment, ptr, new_size, flags) else {
            release_part(segment);
            return None;
        };
        let segments = heap.segments.as_deref_mut()?;
        segments[index] = Some(segment);
        retire_empty_heap_segments(segments);
        Some(result)
    })
    .flatten()
    .unwrap_or(core::ptr::null_mut())
}

/// Size a live allocation from the exact heap named by `handle`.
pub(crate) unsafe fn heap_size(handle: *mut u8, ptr: *mut u8, flags: u32) -> Option<usize> {
    with_heap(handle, flags, |heap| heap.parts().find_map(|part| unsafe { part.size_of(ptr) }))?
}

/// Validate the complete physical chain or one exact live block on the named heap.
pub(crate) fn heap_validate(handle: *mut u8, ptr: Option<*const u8>, flags: u32) -> bool {
    with_heap(handle, flags, |heap| match ptr {
        Some(_) => heap.parts().any(|part| part.validate(ptr)),
        None => heap.parts().all(|part| part.validate(None)),
    })
    .unwrap_or(false)
}

/// Compact a registered heap and return its largest free payload extent.
pub(crate) fn heap_compact(handle: *mut u8, flags: u32) -> Option<usize> {
    with_heap(handle, flags, |heap| {
        heap.parts().try_fold(0, |largest: usize, part| Some(largest.max(part.compact()?)))
    })?
}

/// Zero free payload bytes in a registered heap.
pub(crate) fn heap_zero_free_blocks(handle: *mut u8, flags: u32) -> bool {
    with_heap(handle, flags, |heap| {
        heap.parts().all(|part| part.validate(None))
            && heap.parts_mut().all(|part| part.zero_free_blocks())
    })
    .unwrap_or(false)
}

/// Advance a native heap-walk cursor on the exact registered heap.
pub(crate) fn heap_walk(
    handle: *mut u8,
    entry: &mut RtlHeapWalkEntry,
) -> Result<HeapWalkOutcome, HeapWalkError> {
    with_heap(handle, 0, |heap| heap_walk_locked(heap, entry))
        .unwrap_or(Err(HeapWalkError::InvalidParameter))
}

/// Read per-allocation user metadata from the exact heap named by `handle`.
pub(crate) unsafe fn heap_user_info(
    handle: *mut u8,
    ptr: *mut u8,
    flags: u32,
) -> Option<HeapUserInfo> {
    with_heap(handle, flags, |heap| heap.parts().find_map(|part| unsafe { part.user_info(ptr) }))?
}

/// Store a user value on an allocation from the exact heap named by `handle`.
pub(crate) unsafe fn heap_set_user_value(
    handle: *mut u8,
    ptr: *mut u8,
    value: usize,
    flags: u32,
) -> bool {
    with_heap(handle, flags, |heap| {
        heap.parts_mut().any(|part| unsafe { part.set_user_value(ptr, value) })
    })
    .unwrap_or(false)
}

/// Store user flags on an allocation from the exact heap named by `handle`.
pub(crate) unsafe fn heap_set_user_flags(
    handle: *mut u8,
    ptr: *mut u8,
    reset: u32,
    set: u32,
    flags: u32,
) -> bool {
    with_heap(handle, flags, |heap| {
        heap.parts_mut().any(|part| unsafe { part.set_user_flags(ptr, reset, set) })
    })
    .unwrap_or(false)
}

/// `RtlAllocateHeap` core — allocate `size` payload bytes from the installed process heap handle.
/// The primary heap is installed from `Peb->ProcessHeap`; once it is exhausted, the same handle grows
/// with additional VM-backed segments. Returns null on OOM / before the heap is installed.
///
/// # Safety
/// Serialized by the process-heap guard.
pub(crate) unsafe fn process_heap_alloc(size: usize) -> *mut u8 {
    unsafe { process_heap_alloc_with_flags(size, 0) }
}

/// Allocate from the process heap while retaining the native per-allocation user flags.
///
/// # Safety
/// Serialized by the process-heap guard.
pub(crate) unsafe fn process_heap_alloc_with_flags(size: usize, flags: u32) -> *mut u8 {
    let Some(handle) = process_heap_handle() else {
        return core::ptr::null_mut();
    };
    unsafe { heap_alloc_with_flags(handle, size, flags) }
}

/// `RtlFreeHeap` core — free `ptr` (returned by [`process_heap_alloc`]) back to the process heap.
/// Returns `true` if the block was freed. A null `ptr` or a not-live pointer returns `false`.
///
/// # Safety
/// `ptr` must have come from [`process_heap_alloc`] (the real `RtlFreeHeap`
/// trusts the caller's pointer identically). Access is serialized by the process-heap guard.
pub(crate) unsafe fn process_heap_free(ptr: *mut u8) -> bool {
    process_heap_handle().is_some_and(|handle| unsafe { heap_free(handle, ptr, 0) })
}

/// `RtlSizeHeap` core — the payload size of a live block (from [`process_heap_alloc`]). Returns
/// `None` for a null / not-live pointer.
///
/// # Safety
/// `ptr` must have come from [`process_heap_alloc`].
pub(crate) unsafe fn process_heap_size(ptr: *mut u8) -> Option<usize> {
    let handle = process_heap_handle()?;
    unsafe { heap_size(handle, ptr, 0) }
}
