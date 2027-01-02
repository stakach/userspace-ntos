//! The heaps of a process: the process heap, and those that `RtlCreateHeap` makes.
//!
//! A heap itself is [`nt_ntdll::heap::Heap`]. Here are the list of them, the segments a heap grows
//! by, and the lock of each.

use crate::{exports, on_target};
use core::ffi::c_void;
use core::mem::MaybeUninit;
use core::sync::atomic::{AtomicI32, AtomicU64, Ordering};
use nt_ntdll::heap::{
    process_heap_segment_size, reallocate_in_process_segments, take_redundant_empty_peer, Heap,
    HeapPeerRegistry, HeapRegistry, HeapRemoval, HeapUserInfo, HeapWalkError, HeapWalkOutcome,
    RtlHeapWalkEntry,
};

/// The process heap backing type installed at Step 4.B (a real `NtAllocateVirtualMemory` region).
type ProcessHeap = Heap<on_target::HeapBacking>;

/// The executive reserves sixteen PEB heap-list slots: one process heap and fifteen private heaps.
const PRIVATE_HEAP_CAPACITY: usize = 15;

type ProcessHeapRegistry = HeapRegistry<on_target::HeapBacking, PRIVATE_HEAP_CAPACITY>;

/// VM-backed peers belong to one registered heap handle. Walk ordinals are one byte, so each
/// logical heap can expose at most 255 peers in addition to its stable primary segment.
const HEAP_SEGMENT_CAPACITY: usize = u8::MAX as usize;

type RegisteredHeapPeers = HeapPeerRegistry<
    'static,
    on_target::HeapBacking,
    { PRIVATE_HEAP_CAPACITY + 1 },
    HEAP_SEGMENT_CAPACITY,
>;

/// The **real process heap** installed in-process by `LdrpInitialize` (Step 4.B). `None` until
/// initialization; all later access is covered by [`PROCESS_HEAP_REGISTRY_LOCK`] so hosted worker
/// threads cannot alias its mutable state. A global-alloc call before installation returns null.
///
/// NOTE: the heap type is target-gated (`HeapBacking` is target-only), so this cell only exists on
/// x86_64; on the host build the allocator is a no-op abort cell (there is no live allocation off
/// target anyway).
static mut PROCESS_HEAPS: MaybeUninit<ProcessHeapRegistry> = MaybeUninit::uninit();

static mut PROCESS_HEAPS_INITIALIZED: bool = false;

static mut HEAP_PEERS: RegisteredHeapPeers = RegisteredHeapPeers::new();

unsafe fn allocate_heap_peer_slots(
) -> Option<&'static mut [Option<ProcessHeap>; HEAP_SEGMENT_CAPACITY]> {
    let bytes = core::mem::size_of::<[Option<ProcessHeap>; HEAP_SEGMENT_CAPACITY]>();
    let base = unsafe { on_target::nt_allocate_virtual_memory(bytes) };
    if base == 0 {
        return None;
    }
    let slot = base as *mut Option<ProcessHeap>;
    for index in 0..HEAP_SEGMENT_CAPACITY {
        unsafe { slot.add(index).write(None) };
    }
    Some(unsafe { &mut *(base as *mut [Option<ProcessHeap>; HEAP_SEGMENT_CAPACITY]) })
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
const HEAP_LOCK_CAPACITY: usize = PRIVATE_HEAP_CAPACITY + 1;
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

struct HeapLockRecord {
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

static mut HEAP_LOCKS: [HeapLockRecord; HEAP_LOCK_CAPACITY] =
    [const { HeapLockRecord::new() }; HEAP_LOCK_CAPACITY];

pub(crate) unsafe fn reset_process_heap_state_for_new_process() {
    // A mapped ntdll has private writable state in each process. Make that process boundary
    // explicit so a reused image slot can never observe a prior process's heap registry.
    unsafe {
        PROCESS_HEAP_REGISTRY_LOCK = HeapCriticalSection::new();
        PROCESS_HEAPS = MaybeUninit::uninit();
        PROCESS_HEAPS_INITIALIZED = false;
        heap_peers_locked().reset();
        HEAP_LOCKS = [const { HeapLockRecord::new() }; HEAP_LOCK_CAPACITY];
    }
}

unsafe fn heap_lock_record_locked(
    handle: *mut u8,
    allow_retired: bool,
) -> Option<&'static mut HeapLockRecord> {
    if handle.is_null() {
        return None;
    }
    let records = core::ptr::addr_of_mut!(HEAP_LOCKS).cast::<HeapLockRecord>();
    for index in 0..HEAP_LOCK_CAPACITY {
        let record = unsafe { &mut *records.add(index) };
        if record.handle == handle as u64
            && (record.state == HEAP_LOCK_LIVE
                || (allow_retired && record.state == HEAP_LOCK_RETIRED))
        {
            return Some(record);
        }
    }
    None
}

unsafe fn register_heap_lock_locked(handle: *mut u8, serialized: bool, custom_lock: u64) -> bool {
    let records = core::ptr::addr_of_mut!(HEAP_LOCKS).cast::<HeapLockRecord>();
    for index in 0..HEAP_LOCK_CAPACITY {
        let record = unsafe { &*records.add(index) };
        if record.state != HEAP_LOCK_FREE && record.handle == handle as u64 {
            return false;
        }
    }
    for index in 0..HEAP_LOCK_CAPACITY {
        let record = unsafe { &mut *records.add(index) };
        if record.state != HEAP_LOCK_FREE {
            continue;
        }
        record.critical_section.reset_preserving_wait_handle();
        record.handle = handle as u64;
        record.serialized = serialized;
        record.custom_lock = custom_lock;
        record.active_users = 0;
        record.state = HEAP_LOCK_LIVE;
        return true;
    }
    false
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

/// Access the registry while [`PROCESS_HEAP_LOCK`] is held, initializing its allocation-free
/// storage on first use.
unsafe fn process_heaps_locked() -> &'static mut ProcessHeapRegistry {
    let initialized = core::ptr::addr_of_mut!(PROCESS_HEAPS_INITIALIZED);
    let registry = core::ptr::addr_of_mut!(PROCESS_HEAPS);
    if !unsafe { *initialized } {
        unsafe {
            (*registry).write(ProcessHeapRegistry::new());
            *initialized = true;
        }
    }
    unsafe { (*registry).assume_init_mut() }
}

/// Mirror the registry into the fixed PEB process-heap array maintained by the executive.
unsafe fn publish_process_heaps_locked(registry: &ProcessHeapRegistry) {
    let peb: *mut u8;
    unsafe {
        core::arch::asm!("mov {}, gs:[0x60]", out(reg) peb, options(nostack, preserves_flags));
    }
    if peb.is_null() {
        return;
    }
    let maximum = unsafe { core::ptr::read_unaligned(peb.add(0xEC) as *const u32) } as usize;
    let list = unsafe { core::ptr::read_unaligned(peb.add(0xF0) as *const *mut *mut u8) };
    if list.is_null() || maximum == 0 {
        return;
    }
    let output = unsafe { core::slice::from_raw_parts_mut(list, maximum) };
    let total = registry.copy_handles(output);
    unsafe { core::ptr::write_unaligned(peb.add(0xE8) as *mut u32, total as u32) };
}

/// Install the process heap (called once by `LdrpInitialize` after `NtAllocateVirtualMemory`).
///
/// # Safety
/// Called once, single-threaded, during process load before any concurrent allocation.
pub(crate) fn install_process_heap(heap: ProcessHeap) -> bool {
    let _guard = lock_process_heap();
    // SAFETY: the process-heap guard excludes every reader and writer.
    unsafe {
        let Some(slots) = allocate_heap_peer_slots() else {
            release_owned_heap(heap);
            return false;
        };
        let slots_base = slots.as_ptr() as u64;
        let registry = process_heaps_locked();
        let handle = match registry.install_process(heap) {
            Ok(handle) => handle,
            Err(heap) => {
                release_owned_heap(heap);
                let _ = on_target::nt_release_virtual_memory(slots_base);
                return false;
            }
        };
        let peers_registered = heap_peers_locked().register(handle, true, Some(slots));
        let registered = peers_registered && register_heap_lock_locked(handle, true, 0);
        if registered {
            publish_process_heaps_locked(registry);
        } else {
            if peers_registered {
                let _ = heap_peers_locked().unregister(handle);
            }
            let _ = on_target::nt_release_virtual_memory(slots_base);
            if let Some(heap) = registry.take_unpublished_process(handle) {
                release_owned_heap(heap);
            }
        }
        registered
    }
}

/// Register a newly formatted private heap and return its stable backing-base handle.
pub(crate) fn install_private_heap(
    heap: ProcessHeap,
    serialized: bool,
    custom_lock: u64,
    growable: bool,
) -> Result<*mut u8, ProcessHeap> {
    let _guard = lock_process_heap();
    unsafe {
        let registry = process_heaps_locked();
        let slots = if growable {
            let Some(slots) = allocate_heap_peer_slots() else {
                return Err(heap);
            };
            Some(slots)
        } else {
            None
        };
        let slots_base = slots.as_ref().map(|slots| slots.as_ptr() as u64);
        match registry.insert_private(heap) {
            Ok(handle) => {
                let peers_registered = heap_peers_locked().register(handle, growable, slots);
                if peers_registered && register_heap_lock_locked(handle, serialized, custom_lock) {
                    publish_process_heaps_locked(registry);
                    return Ok(handle);
                }
                if peers_registered {
                    let _ = heap_peers_locked().unregister(handle);
                }
                if let Some(base) = slots_base {
                    let _ = on_target::nt_release_virtual_memory(base);
                }
                if let HeapRemoval::Removed(heap) = registry.remove_private(handle) {
                    return Err(heap);
                }
                unreachable!();
            }
            Err(heap) => {
                if let Some(base) = slots_base {
                    let _ = on_target::nt_release_virtual_memory(base);
                }
                Err(heap)
            }
        }
    }
}

/// Unregister a private heap, releasing its owned peers before returning the primary backing.
pub(crate) fn remove_private_heap(handle: *mut u8) -> HeapRemoval<on_target::HeapBacking> {
    let Some(_heap_guard) = lock_heap_operation(handle, false, false) else {
        return HeapRemoval::NotFound;
    };
    let _guard = lock_process_heap();
    unsafe {
        let registry = process_heaps_locked();
        let result = registry.remove_private(handle);
        if matches!(&result, HeapRemoval::Removed(_)) {
            let peers = heap_peers_locked();
            let slots_base = peers.peers(handle).map(|slots| slots.as_ptr() as u64);
            while let Some(peer) = peers.take_owned_peer(handle) {
                release_owned_heap(peer);
            }
            debug_assert!(peers.unregister(handle));
            if let Some(base) = slots_base {
                let _ = on_target::nt_release_virtual_memory(base);
            }
            if let Some(record) = heap_lock_record_locked(handle, false) {
                record.state = HEAP_LOCK_RETIRED;
            }
            publish_process_heaps_locked(registry);
        }
        result
    }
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
    registry: &'a ProcessHeapRegistry,
}

impl ProcessHeapDebugSnapshot<'_> {
    pub(crate) fn copy_handles(&self, output: &mut [*mut u8]) -> usize {
        self.registry.copy_handles(output)
    }

    pub(crate) fn summary(&self, handle: *mut u8) -> Option<nt_ntdll::heap::HeapDebugSummary> {
        let heap = self.registry.find(handle)?;
        let mut summary = heap.debug_summary()?;
        if let Some(segments) = unsafe { heap_segments_view_locked(handle) } {
            for heap in segments.iter().filter_map(Option::as_ref) {
                let segment = heap.debug_summary()?;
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
        heap_walk_locked(self.registry, handle, entry)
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
    unsafe {
        let registry = process_heaps_locked();
        if !registry.validate_all() {
            return false;
        }
        let mut handles = [core::ptr::null_mut(); PRIVATE_HEAP_CAPACITY + 1];
        let count = registry.copy_handles(&mut handles);
        handles[..count].iter().all(|handle| {
            heap_segments_view_locked(*handle).is_none_or(|segments| {
                segments
                    .iter()
                    .filter_map(Option::as_ref)
                    .all(|heap| heap.validate(None))
            })
        })
    }
}

fn process_heap_handle() -> Option<*mut u8> {
    let _guard = lock_process_heap();
    unsafe { process_heaps_locked().process_handle() }
}

unsafe fn heap_peers_locked() -> &'static mut RegisteredHeapPeers {
    unsafe { &mut *core::ptr::addr_of_mut!(HEAP_PEERS) }
}

unsafe fn heap_segments_locked(
    handle: *mut u8,
) -> Option<&'static mut [Option<ProcessHeap>; HEAP_SEGMENT_CAPACITY]> {
    unsafe { heap_peers_locked().peers_mut(handle) }
}

unsafe fn heap_segments_view_locked(
    handle: *mut u8,
) -> Option<&'static [Option<ProcessHeap>; HEAP_SEGMENT_CAPACITY]> {
    unsafe { heap_peers_locked().peers(handle) }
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

unsafe fn release_owned_heap(heap: ProcessHeap) {
    let backing = heap.destroy();
    if backing.owned {
        unsafe { on_target::nt_release_virtual_memory(backing.base as u64) };
    }
}

unsafe fn retire_empty_heap_segments(
    segments: &mut [Option<ProcessHeap>; HEAP_SEGMENT_CAPACITY],
) {
    while let Some(heap) = take_redundant_empty_peer(segments) {
        unsafe { release_owned_heap(heap) };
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
    registry: &ProcessHeapRegistry,
    handle: *mut u8,
    entry: &mut RtlHeapWalkEntry,
) -> Result<HeapWalkOutcome, HeapWalkError> {
    let heap = registry
        .find(handle)
        .ok_or(HeapWalkError::InvalidParameter)?;
    let segments: &[Option<ProcessHeap>] =
        unsafe { heap_segments_view_locked(handle) }.map_or(&[], |segments| segments);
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
    unsafe {
        process_heaps_locked()
            .find(handle)
            .map(Heap::compatibility_mode)
    }
}

/// Enable low-fragmentation compatibility mode on one registered heap.
pub(crate) fn heap_enable_low_fragmentation(handle: *mut u8) -> bool {
    let Some(_heap_guard) = lock_heap_operation(handle, false, false) else {
        return false;
    };
    let _guard = lock_process_heap();
    unsafe {
        process_heaps_locked()
            .find_mut(handle)
            .map(|heap| heap.enable_low_fragmentation())
            .is_some()
    }
}

/// Allocate from the heap named by `handle`.
pub(crate) unsafe fn heap_alloc_with_flags(handle: *mut u8, size: usize, flags: u32) -> *mut u8 {
    let Some(_heap_guard) = lock_heap_operation(handle, false, flags & HEAP_NO_SERIALIZE != 0)
    else {
        return core::ptr::null_mut();
    };
    let _guard = lock_process_heap();
    let registry = unsafe { process_heaps_locked() };
    if let Some(ptr) = registry
        .find_mut(handle)
        .and_then(|heap| heap.allocate_with_flags(size, flags))
    {
        return ptr;
    }
    unsafe {
        let Some(segments) = heap_segments_locked(handle) else {
            return core::ptr::null_mut();
        };
        for heap in segments.iter_mut().filter_map(Option::as_mut) {
            if let Some(ptr) = heap.allocate_with_flags(size, flags) {
                return ptr;
            }
        }
        let Some(slot_index) = segments.iter().position(Option::is_none) else {
            return core::ptr::null_mut();
        };
        let Some(segment_size) = process_heap_segment_size(size) else {
            return core::ptr::null_mut();
        };
        let Some(mut heap) = create_heap_segment(segment_size) else {
            return core::ptr::null_mut();
        };
        let Some(ptr) = heap.allocate_with_flags(size, flags) else {
            release_owned_heap(heap);
            return core::ptr::null_mut();
        };
        segments[slot_index] = Some(heap);
        ptr
    }
}

/// Free from the exact heap named by `handle`.
pub(crate) unsafe fn heap_free(handle: *mut u8, ptr: *mut u8, flags: u32) -> bool {
    let Some(_heap_guard) = lock_heap_operation(handle, false, flags & HEAP_NO_SERIALIZE != 0)
    else {
        return false;
    };
    let _guard = lock_process_heap();
    let registry = unsafe { process_heaps_locked() };
    if unsafe { registry.find_mut(handle).is_some_and(|heap| heap.free(ptr)) } {
        return true;
    }
    unsafe {
        let Some(segments) = heap_segments_locked(handle) else {
            return false;
        };
        for index in 0..segments.len() {
            if segments[index].as_mut().is_some_and(|heap| heap.free(ptr)) {
                retire_empty_heap_segments(segments);
                return true;
            }
        }
        false
    }
}

/// Reallocate within the exact heap named by `handle`.
pub(crate) unsafe fn heap_realloc_with_flags(
    handle: *mut u8,
    ptr: *mut u8,
    new_size: usize,
    flags: u32,
    in_place_only: bool,
) -> *mut u8 {
    let Some(_heap_guard) = lock_heap_operation(handle, false, flags & HEAP_NO_SERIALIZE != 0)
    else {
        return core::ptr::null_mut();
    };
    let _guard = lock_process_heap();
    let registry = unsafe { process_heaps_locked() };
    let Some(base_heap) = registry.find_mut(handle) else {
        return core::ptr::null_mut();
    };
    let Some(segments) = (unsafe { heap_segments_locked(handle) }) else {
        return unsafe { base_heap.reallocate_with_flags(ptr, new_size, flags, in_place_only) }
            .unwrap_or(core::ptr::null_mut());
    };
    unsafe {
        if let Some(result) = reallocate_in_process_segments(
            base_heap,
            segments,
            ptr,
            new_size,
            flags,
            in_place_only,
        ) {
            retire_empty_heap_segments(segments);
            return result;
        }
        if in_place_only
            || (base_heap.size_of(ptr).is_none()
                && !segments
                .iter()
                .filter_map(Option::as_ref)
                .any(|heap| heap.size_of(ptr).is_some()))
        {
            return core::ptr::null_mut();
        }

        let Some(slot_index) = segments.iter().position(Option::is_none) else {
            return core::ptr::null_mut();
        };
        let Some(segment_size) = process_heap_segment_size(new_size) else {
            return core::ptr::null_mut();
        };
        let Some(mut heap) = create_heap_segment(segment_size) else {
            return core::ptr::null_mut();
        };
        let result = if base_heap.size_of(ptr).is_some() {
            base_heap.relocate_to(&mut heap, ptr, new_size, flags)
        } else {
            segments
                .iter_mut()
                .filter_map(Option::as_mut)
                .find_map(|owner| owner.relocate_to(&mut heap, ptr, new_size, flags))
        };
        let Some(result) = result else {
            release_owned_heap(heap);
            return core::ptr::null_mut();
        };
        segments[slot_index] = Some(heap);
        retire_empty_heap_segments(segments);
        result
    }
}

/// Size a live allocation from the exact heap named by `handle`.
pub(crate) unsafe fn heap_size(handle: *mut u8, ptr: *mut u8, flags: u32) -> Option<usize> {
    let _heap_guard = lock_heap_operation(handle, false, flags & HEAP_NO_SERIALIZE != 0)?;
    let _guard = lock_process_heap();
    let registry = unsafe { process_heaps_locked() };
    if let Some(size) = unsafe { registry.find(handle).and_then(|heap| heap.size_of(ptr)) } {
        return Some(size);
    }
    unsafe {
        heap_segments_view_locked(handle)?
            .iter()
            .filter_map(Option::as_ref)
            .find_map(|heap| heap.size_of(ptr))
    }
}

/// Validate the complete physical chain or one exact live block on the named heap.
pub(crate) fn heap_validate(handle: *mut u8, ptr: Option<*const u8>, flags: u32) -> bool {
    let Some(_heap_guard) = lock_heap_operation(handle, false, flags & HEAP_NO_SERIALIZE != 0)
    else {
        return false;
    };
    let _guard = lock_process_heap();
    unsafe {
        let registry = process_heaps_locked();
        if let Some(heap) = registry.find(handle) {
            if ptr.is_some() {
                if heap.validate(ptr) {
                    return true;
                }
            } else if !heap.validate(None) {
                return false;
            }
        } else {
            return false;
        }
        if let Some(ptr) = ptr {
            heap_segments_view_locked(handle).is_some_and(|segments| {
                segments
                    .iter()
                    .filter_map(Option::as_ref)
                    .any(|heap| heap.validate(Some(ptr)))
            })
        } else {
            heap_segments_view_locked(handle).is_none_or(|segments| {
                segments
                    .iter()
                    .filter_map(Option::as_ref)
                    .all(|heap| heap.validate(None))
            })
        }
    }
}

/// Compact a registered heap and return its largest free payload extent.
pub(crate) fn heap_compact(handle: *mut u8, flags: u32) -> Option<usize> {
    let _heap_guard = lock_heap_operation(handle, false, flags & HEAP_NO_SERIALIZE != 0)?;
    let _guard = lock_process_heap();
    unsafe {
        let registry = process_heaps_locked();
        let mut largest = registry.find(handle)?.compact()?;
        if let Some(segments) = heap_segments_view_locked(handle) {
            for heap in segments.iter().filter_map(Option::as_ref) {
                largest = largest.max(heap.compact()?);
            }
        }
        Some(largest)
    }
}

/// Zero free payload bytes in a registered heap.
pub(crate) fn heap_zero_free_blocks(handle: *mut u8, flags: u32) -> bool {
    let Some(_heap_guard) = lock_heap_operation(handle, false, flags & HEAP_NO_SERIALIZE != 0)
    else {
        return false;
    };
    let _guard = lock_process_heap();
    unsafe {
        let registry = process_heaps_locked();
        let Some(heap) = registry.find(handle) else {
            return false;
        };
        if !heap.validate(None) {
            return false;
        }
        if !heap_segments_view_locked(handle).is_none_or(|segments| {
            segments
                .iter()
                .filter_map(Option::as_ref)
                .all(|heap| heap.validate(None))
        }) {
            return false;
        }
        let ok = registry
            .find_mut(handle)
            .is_some_and(|heap| heap.zero_free_blocks());
        ok && heap_segments_locked(handle)
            .map(|segments| {
                segments
                    .iter_mut()
                    .filter_map(Option::as_mut)
                    .all(|heap| heap.zero_free_blocks())
            })
            .unwrap_or(true)
    }
}

/// Advance a native heap-walk cursor on the exact registered heap.
pub(crate) fn heap_walk(
    handle: *mut u8,
    entry: &mut RtlHeapWalkEntry,
) -> Result<HeapWalkOutcome, HeapWalkError> {
    let Some(_heap_guard) = lock_heap_operation(handle, false, false) else {
        return Err(HeapWalkError::InvalidParameter);
    };
    let _guard = lock_process_heap();
    unsafe {
        heap_walk_locked(process_heaps_locked(), handle, entry)
    }
}

/// Read per-allocation user metadata from the exact heap named by `handle`.
pub(crate) unsafe fn heap_user_info(
    handle: *mut u8,
    ptr: *mut u8,
    flags: u32,
) -> Option<HeapUserInfo> {
    let _heap_guard = lock_heap_operation(handle, false, flags & HEAP_NO_SERIALIZE != 0)?;
    let _guard = lock_process_heap();
    unsafe {
        let registry = process_heaps_locked();
        if let Some(info) = registry.find(handle).and_then(|heap| heap.user_info(ptr)) {
            return Some(info);
        }
        heap_segments_view_locked(handle)?
            .iter()
            .filter_map(Option::as_ref)
            .find_map(|heap| heap.user_info(ptr))
    }
}

/// Store a user value on an allocation from the exact heap named by `handle`.
pub(crate) unsafe fn heap_set_user_value(
    handle: *mut u8,
    ptr: *mut u8,
    value: usize,
    flags: u32,
) -> bool {
    let Some(_heap_guard) = lock_heap_operation(handle, false, flags & HEAP_NO_SERIALIZE != 0)
    else {
        return false;
    };
    let _guard = lock_process_heap();
    unsafe {
        let registry = process_heaps_locked();
        if registry
            .find_mut(handle)
            .is_some_and(|heap| heap.set_user_value(ptr, value))
        {
            return true;
        }
        heap_segments_locked(handle)
            .is_some_and(|segments| segments
                .iter_mut()
                .filter_map(Option::as_mut)
                .any(|heap| heap.set_user_value(ptr, value)))
    }
}

/// Store user flags on an allocation from the exact heap named by `handle`.
pub(crate) unsafe fn heap_set_user_flags(
    handle: *mut u8,
    ptr: *mut u8,
    reset: u32,
    set: u32,
    flags: u32,
) -> bool {
    let Some(_heap_guard) = lock_heap_operation(handle, false, flags & HEAP_NO_SERIALIZE != 0)
    else {
        return false;
    };
    let _guard = lock_process_heap();
    unsafe {
        let registry = process_heaps_locked();
        if registry
            .find_mut(handle)
            .is_some_and(|heap| heap.set_user_flags(ptr, reset, set))
        {
            return true;
        }
        heap_segments_locked(handle)
            .is_some_and(|segments| segments
                .iter_mut()
                .filter_map(Option::as_mut)
                .any(|heap| heap.set_user_flags(ptr, reset, set)))
    }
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
/// `ptr` must have come from [`process_heap_alloc`]/[`process_heap_realloc`] (the real `RtlFreeHeap`
/// trusts the caller's pointer identically). Access is serialized by the process-heap guard.
pub(crate) unsafe fn process_heap_free(ptr: *mut u8) -> bool {
    process_heap_handle().is_some_and(|handle| unsafe { heap_free(handle, ptr, 0) })
}

/// `RtlReAllocateHeap` core — grow/shrink `ptr` to `new_size` in the process heap (in-place when
/// possible, else allocate-copy-free, preserving the original on OOM — the Windows contract). Returns
/// the (possibly relocated) pointer, or null on OOM / before the heap is installed.
///
/// # Safety
/// `ptr` must have come from [`process_heap_alloc`]/`process_heap_realloc`.
pub(crate) unsafe fn process_heap_realloc(ptr: *mut u8, new_size: usize) -> *mut u8 {
    unsafe { process_heap_realloc_with_flags(ptr, new_size, 0, false) }
}

/// Reallocate a process-heap block with user metadata and in-place-only semantics.
///
/// # Safety
/// `ptr` must be a live process-heap allocation.
pub(crate) unsafe fn process_heap_realloc_with_flags(
    ptr: *mut u8,
    new_size: usize,
    flags: u32,
    in_place_only: bool,
) -> *mut u8 {
    let Some(handle) = process_heap_handle() else {
        return core::ptr::null_mut();
    };
    unsafe { heap_realloc_with_flags(handle, ptr, new_size, flags, in_place_only) }
}

/// `RtlSizeHeap` core — the payload size of a live block (from [`process_heap_alloc`]). Returns
/// `None` for a null / not-live pointer.
///
/// # Safety
/// `ptr` must have come from [`process_heap_alloc`]/[`process_heap_realloc`].
pub(crate) unsafe fn process_heap_size(ptr: *mut u8) -> Option<usize> {
    let handle = process_heap_handle()?;
    unsafe { heap_size(handle, ptr, 0) }
}

/// Read per-allocation user metadata from a live process-heap block.
///
/// # Safety
/// `ptr` must be a live process-heap allocation or an invalid pointer to reject.
pub(crate) unsafe fn process_heap_user_info(ptr: *mut u8) -> Option<HeapUserInfo> {
    let handle = process_heap_handle()?;
    unsafe { heap_user_info(handle, ptr, 0) }
}

/// Store a process-heap allocation's optional user value.
///
/// # Safety
/// `ptr` must be a live process-heap allocation or an invalid pointer to reject.
pub(crate) unsafe fn process_heap_set_user_value(ptr: *mut u8, value: usize) -> bool {
    process_heap_handle()
        .is_some_and(|handle| unsafe { heap_set_user_value(handle, ptr, value, 0) })
}

/// Update a process-heap allocation's three settable user flags.
///
/// # Safety
/// `ptr` must be a live process-heap allocation or an invalid pointer to reject.
pub(crate) unsafe fn process_heap_set_user_flags(ptr: *mut u8, reset: u32, set: u32) -> bool {
    process_heap_handle()
        .is_some_and(|handle| unsafe { heap_set_user_flags(handle, ptr, reset, set, 0) })
}
