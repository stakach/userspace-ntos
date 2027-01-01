//! # `nt-ntdll-dll` — the PE32+ DLL wrapper (Step 4.0)
//!
//! This crate exists ONLY to EMIT our Rust ntdll as a loadable `ntdll.dll`. It is a thin `cdylib`
//! around the host-tested [`nt_ntdll`] rlib — all the real logic (the generated `Nt*` trap stubs, the
//! `Rtl*`/`Csr*`/`Dbg*`/`Ki*` surface, the loader engine) lives there and stays under `cargo test`.
//!
//! Its job here is three things the rlib can't do on its own:
//! 1. **Force-retain the exports.** The generated naked `Nt*` trap stubs (defined in
//!    [`nt_ntdll::trap_stubs`], exported under their real Windows names via `#[export_name]`) are
//!    unreferenced by anything else, so linker dead-code elimination would drop them. We anchor them
//!    with [`nt_ntdll::trap_stubs::TRAP_STUB_ADDRS`] (a `#[used]` fn-ptr array in the rlib) —
//!    referencing it here keeps the whole set in the DLL export directory.
//! 2. **Export `LdrpInitialize`** at a findable RVA — the entry the executive's spawn trampoline
//!    hands control to (Step 4.B). The body is the real orchestration seam; Step 4.B fleshes out the
//!    live `LoaderHost` on-target. For Step 4.0 it just has to EXIST in the export table.
//! 3. **Provide the no_std runtime bits** a `cdylib` needs with no CRT: a `#[panic_handler]` and
//!    `DllMain` (so there is no CRT `_DllMainCRTStartup` dependency).
//!
//! Built for `x86_64-pc-windows-gnullvm` (LLVM/lld, no mingw). Verified with `llvm-objdump`. NOT
//! wired into the boot — that is Step 4.A+.

#![no_std]
#![allow(internal_features)]
// Strong intrinsic-free CRT exports are provided by this DLL; the build omits
// `compiler-builtins-mem` so no competing symbol can be chosen at link time.

use core::alloc::{GlobalAlloc, Layout};
use core::ffi::c_void;
#[cfg(target_arch = "x86_64")]
use core::mem::MaybeUninit;
#[cfg(target_arch = "x86_64")]
use core::sync::atomic::{AtomicI32, AtomicU64, Ordering};

use nt_ntdll::heap::{
    process_heap_segment_size, reallocate_in_process_segments, take_redundant_empty_peer, Heap,
    HeapPeerRegistry, HeapRegistry, HeapRemoval, HeapUserInfo, HeapWalkError, HeapWalkOutcome,
    RtlHeapWalkEntry,
};

/// Step 4.0b — the `Rtl*` / `Ldr*` / `Dbg*` / CRT PE exports smss.exe imports (completes the export
/// table so smss's FULL ntdll import set resolves against our DLL). See [`exports`].
pub mod exports;

/// BATCH 4 — the raw SID/ACL/SECURITY_DESCRIPTOR ntdll security exports (advapi32's surface).
/// See [`security_exports`].
pub mod security_exports;

/// Private-namespace boundary descriptor construction and SID ownership.
pub mod boundary;

/// Process-local USER client procedure tables registered by the released user32.dll.
pub mod user_pfn;

/// Native performance counter wrappers used by the released kernel32.dll.
pub mod performance;

/// The released kernel32's precise NT system-time query.
pub mod system_time_precise;

/// Shared-data interrupt clock and native dynamic time-zone query.
pub mod time_exports;

/// Named PE export lookup used by the released WOW64 support libraries.
pub mod find_exported_routine;

/// Released loader ABI entries backed by the process module table or explicit failure.
pub mod loader_extra;

/// Writable ntdll loader entry table for released WOW64 bootstrap consumers.
pub mod loader_init_block;

/// Explicit unsupported entries declared as stubs by the reference source spec.
pub mod source_declared_stubs;

/// Bounds-checked CRT string helpers exported by the released DLL.
pub mod safe_strings;

/// Bounded CRT path composition and case conversions.
pub mod crt_path_case;

/// Bounded CRT integer conversions and UTF-16 64-bit integer parsers.
pub mod crt_integer;

/// No-CRT floating-point, formatting, scanning, and nonlocal state exports.
pub mod crt_math;
pub mod crt_printf_safe;
pub mod crt_scan;
pub mod crt_state;

/// Raw-array CRT sorting and binary search, plain and secure.
pub mod crt_sort;

/// Full DOS path names, the SearchPath/exe search strings and the search-path mode.
#[cfg(target_arch = "x86_64")]
pub mod rtl_search_path;

/// Environment blocks and the process's variables.
#[cfg(target_arch = "x86_64")]
pub mod environment_exports;

/// The loader's DLL search plan and the `Ldr*DllDirector*`/`LdrGetDllPath` exports.
#[cfg(target_arch = "x86_64")]
pub mod ldr_dll_search;

/// Intrusive dynamic hash-table ABI with process-heap-owned buckets.
pub mod hash_table;

/// UTF-8, system-time, and security-error compatibility entries.
pub mod misc_rtl_exports;

/// Growable unwind tables and extended x64 context operations.
pub mod context_function_exports;

/// Additional token, SID, and security helpers.
pub mod secure_memory;
#[cfg(target_arch = "x86_64")]
mod private_object_security;
mod security_sid_extra;

/// Remaining registry, heap, locale, and platform export ABI entries.
pub mod remaining_misc_exports;

/// Source-checked ALPC, WNF, CFG, heap flush, and fault-label ABI entries.
pub mod release_tail_exports;

/// Classic ETW: trace providers, sessions and notifications.
pub mod etw_classic_exports;

/// Query whether a process or thread handle names the caller.
pub mod current_process;

/// The intrusive red-black tree exports.
pub mod rtl_rb_tree;

/// Native architecture queries and WOW64 cross-process work-list ABI.
pub mod wow64;
#[cfg(target_arch = "x86_64")]
pub mod wow64_process;

/// The x64 ntdll thread entry used by the released kernel32.dll.
pub mod user_thread_start;

/// Extended processor-state feature query from the mapped NT shared-data page.
pub mod extended_features;

/// Process MUI overrides and the native NLS locale-file mapping used by kernelbase.
pub mod locale_exports;

/// Locale names and LCIDs.
pub mod locale_name_exports;

/// Preferred UI languages.
pub mod ui_language_exports;

/// UTF-16 normalization and IDN ABI entries used by the released kernelbase.
pub mod unicode_normalization;

/// The lock for ntdll's own process-wide state.
mod process_lock;

/// Process-local address waits backed by native thread-alert syscalls.
pub mod barrier;
pub mod srw_lock;
pub mod wait_address;

/// Wine-design thread pool: pools, work and simple callbacks, cleanup groups, instances.
pub mod threadpool;

/// Fail-closed Tp ABI entries awaiting native timer, wait, IO and ALPC ownership.
pub mod threadpool_queues;
pub mod threadpool_unavailable;

/// Windows x64 extended-context ABI over the currently supported legacy context.
pub mod extended_context;

/// Step 4.B — the on-target IN-PROCESS loader drive (real heap + import snap). See [`on_target`].
#[cfg(target_arch = "x86_64")]
pub mod on_target;

/// BATCH 42 — real x64 table-based SEH dispatch (the live raise → dispatch → language-handler →
/// unwind machinery over the pure `nt_ntdll::rtl::exception` core). See [`seh`].
#[cfg(target_arch = "x86_64")]
pub mod seh;
#[cfg(target_arch = "x86_64")]
mod debugger_stop;

/// The process heap backing type installed at Step 4.B (a real `NtAllocateVirtualMemory` region).
#[cfg(target_arch = "x86_64")]
type ProcessHeap = Heap<on_target::HeapBacking>;

/// The executive reserves sixteen PEB heap-list slots: one process heap and fifteen private heaps.
#[cfg(target_arch = "x86_64")]
const PRIVATE_HEAP_CAPACITY: usize = 15;

#[cfg(target_arch = "x86_64")]
type ProcessHeapRegistry = HeapRegistry<on_target::HeapBacking, PRIVATE_HEAP_CAPACITY>;

/// VM-backed peers belong to one registered heap handle. Walk ordinals are one byte, so each
/// logical heap can expose at most 255 peers in addition to its stable primary segment.
#[cfg(target_arch = "x86_64")]
const HEAP_SEGMENT_CAPACITY: usize = u8::MAX as usize;

#[cfg(target_arch = "x86_64")]
type RegisteredHeapPeers = HeapPeerRegistry<
    'static,
    on_target::HeapBacking,
    { PRIVATE_HEAP_CAPACITY + 1 },
    HEAP_SEGMENT_CAPACITY,
>;

/// The **real process heap** installed in-process by [`LdrpInitialize`] (Step 4.B). `None` until
/// initialization; all later access is covered by [`PROCESS_HEAP_REGISTRY_LOCK`] so hosted worker
/// threads cannot alias its mutable state. A global-alloc call before installation returns null.
///
/// NOTE: the heap type is target-gated (`HeapBacking` is target-only), so this cell only exists on
/// x86_64; on the host build the allocator is a no-op abort cell (there is no live allocation off
/// target anyway).
#[cfg(target_arch = "x86_64")]
static mut PROCESS_HEAPS: MaybeUninit<ProcessHeapRegistry> = MaybeUninit::uninit();

#[cfg(target_arch = "x86_64")]
static mut PROCESS_HEAPS_INITIALIZED: bool = false;

#[cfg(target_arch = "x86_64")]
static mut HEAP_PEERS: RegisteredHeapPeers = RegisteredHeapPeers::new();

#[cfg(target_arch = "x86_64")]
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

#[cfg(target_arch = "x86_64")]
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

#[cfg(target_arch = "x86_64")]
unsafe fn critical_section_owned_by(lock: *mut c_void, thread_id: u64) -> bool {
    if lock.is_null() || thread_id == 0 {
        return false;
    }
    let owner = unsafe { &*(lock.byte_add(0x10) as *const AtomicU64) };
    owner.load(Ordering::Acquire) == thread_id
}

#[cfg(target_arch = "x86_64")]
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

#[cfg(target_arch = "x86_64")]
static mut PROCESS_HEAP_REGISTRY_LOCK: HeapCriticalSection = HeapCriticalSection::new();

#[cfg(target_arch = "x86_64")]
struct ProcessHeapLockGuard;

#[cfg(target_arch = "x86_64")]
#[inline]
fn process_heap_registry_lock_ptr() -> *mut c_void {
    core::ptr::addr_of_mut!(PROCESS_HEAP_REGISTRY_LOCK).cast()
}

#[cfg(target_arch = "x86_64")]
impl Drop for ProcessHeapLockGuard {
    fn drop(&mut self) {
        let _ = unsafe { exports::rtl_leave_critical_section(process_heap_registry_lock_ptr()) };
    }
}

#[cfg(target_arch = "x86_64")]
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

#[cfg(target_arch = "x86_64")]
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
#[cfg(target_arch = "x86_64")]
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
#[cfg(target_arch = "x86_64")]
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

/// Install the process heap (called once by [`LdrpInitialize`] after `NtAllocateVirtualMemory`).
///
/// # Safety
/// Called once, single-threaded, during process load before any concurrent allocation.
#[cfg(target_arch = "x86_64")]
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
#[cfg(target_arch = "x86_64")]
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
#[cfg(target_arch = "x86_64")]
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
#[cfg(target_arch = "x86_64")]
pub(crate) unsafe fn copy_process_heap_handles(output: &mut [*mut u8]) -> usize {
    let _guard = lock_process_heap();
    unsafe { process_heaps_locked().copy_handles(output) }
}

/// Read-only process-heap view held under the registry lock.
///
/// Every heap mutation also takes `PROCESS_HEAP_LOCK`, after its optional native heap lock, so this
/// guard provides a stable allocation-free snapshot without recursively entering every heap lock.
#[cfg(target_arch = "x86_64")]
pub(crate) struct ProcessHeapDebugSnapshot<'a> {
    registry: &'a ProcessHeapRegistry,
}

#[cfg(target_arch = "x86_64")]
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
#[cfg(target_arch = "x86_64")]
pub(crate) fn with_process_heap_debug_snapshot<R>(
    query: impl FnOnce(ProcessHeapDebugSnapshot<'_>) -> R,
) -> R {
    let _guard = lock_process_heap();
    // SAFETY: the registry lock excludes all installation, removal, and heap mutation.
    let registry = unsafe { process_heaps_locked() };
    query(ProcessHeapDebugSnapshot { registry })
}

/// Validate the complete physical chain of every registered process heap.
#[cfg(target_arch = "x86_64")]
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

#[cfg(target_arch = "x86_64")]
fn process_heap_handle() -> Option<*mut u8> {
    let _guard = lock_process_heap();
    unsafe { process_heaps_locked().process_handle() }
}

#[cfg(target_arch = "x86_64")]
unsafe fn heap_peers_locked() -> &'static mut RegisteredHeapPeers {
    unsafe { &mut *core::ptr::addr_of_mut!(HEAP_PEERS) }
}

#[cfg(target_arch = "x86_64")]
unsafe fn heap_segments_locked(
    handle: *mut u8,
) -> Option<&'static mut [Option<ProcessHeap>; HEAP_SEGMENT_CAPACITY]> {
    unsafe { heap_peers_locked().peers_mut(handle) }
}

#[cfg(target_arch = "x86_64")]
unsafe fn heap_segments_view_locked(
    handle: *mut u8,
) -> Option<&'static [Option<ProcessHeap>; HEAP_SEGMENT_CAPACITY]> {
    unsafe { heap_peers_locked().peers(handle) }
}

#[cfg(target_arch = "x86_64")]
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

#[cfg(target_arch = "x86_64")]
unsafe fn release_owned_heap(heap: ProcessHeap) {
    let backing = heap.destroy();
    if backing.owned {
        unsafe { on_target::nt_release_virtual_memory(backing.base as u64) };
    }
}

#[cfg(target_arch = "x86_64")]
unsafe fn retire_empty_heap_segments(
    segments: &mut [Option<ProcessHeap>; HEAP_SEGMENT_CAPACITY],
) {
    while let Some(heap) = take_redundant_empty_peer(segments) {
        unsafe { release_owned_heap(heap) };
    }
}

#[cfg(target_arch = "x86_64")]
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

#[cfg(target_arch = "x86_64")]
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

#[cfg(target_arch = "x86_64")]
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
#[cfg(target_arch = "x86_64")]
pub(crate) fn lock_registered_heap(handle: *mut u8) -> bool {
    let Some(guard) = lock_heap_operation(handle, false, false) else {
        return false;
    };
    core::mem::forget(guard);
    true
}

/// Release one explicit `RtlLockHeap` depth without disturbing another thread's ownership.
#[cfg(target_arch = "x86_64")]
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
#[cfg(target_arch = "x86_64")]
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
#[cfg(target_arch = "x86_64")]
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
#[cfg(target_arch = "x86_64")]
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
#[cfg(target_arch = "x86_64")]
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
#[cfg(target_arch = "x86_64")]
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
#[cfg(target_arch = "x86_64")]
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
#[cfg(target_arch = "x86_64")]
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
#[cfg(target_arch = "x86_64")]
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
#[cfg(target_arch = "x86_64")]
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
#[cfg(target_arch = "x86_64")]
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
#[cfg(target_arch = "x86_64")]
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
#[cfg(target_arch = "x86_64")]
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
#[cfg(target_arch = "x86_64")]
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
#[cfg(target_arch = "x86_64")]
pub(crate) unsafe fn process_heap_alloc(size: usize) -> *mut u8 {
    unsafe { process_heap_alloc_with_flags(size, 0) }
}

/// Allocate from the process heap while retaining the native per-allocation user flags.
///
/// # Safety
/// Serialized by the process-heap guard.
#[cfg(target_arch = "x86_64")]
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
#[cfg(target_arch = "x86_64")]
pub(crate) unsafe fn process_heap_free(ptr: *mut u8) -> bool {
    process_heap_handle().is_some_and(|handle| unsafe { heap_free(handle, ptr, 0) })
}

/// `RtlReAllocateHeap` core — grow/shrink `ptr` to `new_size` in the process heap (in-place when
/// possible, else allocate-copy-free, preserving the original on OOM — the Windows contract). Returns
/// the (possibly relocated) pointer, or null on OOM / before the heap is installed.
///
/// # Safety
/// `ptr` must have come from [`process_heap_alloc`]/`process_heap_realloc`.
#[cfg(target_arch = "x86_64")]
pub(crate) unsafe fn process_heap_realloc(ptr: *mut u8, new_size: usize) -> *mut u8 {
    unsafe { process_heap_realloc_with_flags(ptr, new_size, 0, false) }
}

/// Reallocate a process-heap block with user metadata and in-place-only semantics.
///
/// # Safety
/// `ptr` must be a live process-heap allocation.
#[cfg(target_arch = "x86_64")]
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
#[cfg(target_arch = "x86_64")]
pub(crate) unsafe fn process_heap_size(ptr: *mut u8) -> Option<usize> {
    let handle = process_heap_handle()?;
    unsafe { heap_size(handle, ptr, 0) }
}

/// Read per-allocation user metadata from a live process-heap block.
///
/// # Safety
/// `ptr` must be a live process-heap allocation or an invalid pointer to reject.
#[cfg(target_arch = "x86_64")]
pub(crate) unsafe fn process_heap_user_info(ptr: *mut u8) -> Option<HeapUserInfo> {
    let handle = process_heap_handle()?;
    unsafe { heap_user_info(handle, ptr, 0) }
}

/// Store a process-heap allocation's optional user value.
///
/// # Safety
/// `ptr` must be a live process-heap allocation or an invalid pointer to reject.
#[cfg(target_arch = "x86_64")]
pub(crate) unsafe fn process_heap_set_user_value(ptr: *mut u8, value: usize) -> bool {
    process_heap_handle()
        .is_some_and(|handle| unsafe { heap_set_user_value(handle, ptr, value, 0) })
}

/// Update a process-heap allocation's three settable user flags.
///
/// # Safety
/// `ptr` must be a live process-heap allocation or an invalid pointer to reject.
#[cfg(target_arch = "x86_64")]
pub(crate) unsafe fn process_heap_set_user_flags(ptr: *mut u8, reset: u32, set: u32) -> bool {
    process_heap_handle()
        .is_some_and(|handle| unsafe { heap_set_user_flags(handle, ptr, reset, set, 0) })
}

/// The process-heap global allocator. Once [`LdrpInitialize`] installs the real heap, `alloc`/
/// `dealloc` route through it; before that (or if it OOMs) `alloc` returns null (honest failure, the
/// caller's alloc-error path handles it) rather than a fabricated pointer.
struct ProcessHeapAllocator;

// SAFETY: on-target, `alloc` returns either a valid pointer from the installed first-fit heap or
// null; `dealloc` frees a pointer the same heap handed out. Off-target it is a pure null-returning
// stub (no live allocation exists there). No fabricated pointers.
unsafe impl GlobalAlloc for ProcessHeapAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        #[cfg(target_arch = "x86_64")]
        {
            if layout.align() > nt_ntdll::heap::HEAP_ALIGN {
                return core::ptr::null_mut();
            }
            unsafe { process_heap_alloc(layout.size().max(1)) }
        }
        #[cfg(not(target_arch = "x86_64"))]
        {
            let _ = layout;
            core::ptr::null_mut()
        }
    }
    unsafe fn dealloc(&self, ptr: *mut u8, _layout: Layout) {
        #[cfg(target_arch = "x86_64")]
        {
            let _ = unsafe { process_heap_free(ptr) };
        }
        #[cfg(not(target_arch = "x86_64"))]
        {
            let _ = ptr;
        }
    }
}

#[global_allocator]
static ALLOCATOR: ProcessHeapAllocator = ProcessHeapAllocator;

/// Anchor the generated `Nt*` trap stubs so the linker retains them into the DLL export directory.
///
/// `TRAP_STUB_ADDRS` is `#[used]` in the rlib, but a `#[used]` static in a *dependency* rlib is only
/// kept if the dependency itself is pulled in. Taking its address here from the cdylib's root object
/// guarantees the linker walks it (and therefore every stub it points at). Marked `#[used]` again so
/// this reference itself is never optimized away.
#[used]
static KEEP_TRAP_STUBS: &[nt_ntdll::trap_stubs::TrapStubAddress] = nt_ntdll::trap_stubs::TRAP_STUB_ADDRS;

/// Anchor the Step-4.0b `Rtl*`/`Ldr*`/`Dbg*`/CRT exports (defined in [`exports`]) so the linker
/// retains them into the DLL export directory. Analogous to [`KEEP_TRAP_STUBS`]: it references
/// [`exports::EXPORT_ANCHOR_FN`] (a `#[used]` anchor fn that in turn address-of's all 61 exports),
/// so the whole graph survives DCE. Without this the non-`Nt*` exports (which nothing else in the
/// cdylib references) would be dropped.
#[used]
static KEEP_EXPORTS: unsafe extern "C" fn() = exports::EXPORT_ANCHOR_FN;

/// Anchor the BATCH-4 security exports (defined in [`security_exports`]) — same DCE-retention
/// pattern as [`KEEP_EXPORTS`].
#[used]
static KEEP_SECURITY_EXPORTS: unsafe extern "C" fn() = security_exports::SECURITY_EXPORT_ANCHOR_FN;

#[used]
static KEEP_BOUNDARY_EXPORTS: unsafe extern "C" fn() = boundary::BOUNDARY_EXPORT_ANCHOR_FN;

#[used]
static KEEP_USER_PFN_EXPORTS: unsafe extern "C" fn() = user_pfn::USER_PFN_EXPORT_ANCHOR_FN;

#[used]
static KEEP_PERFORMANCE_EXPORTS: unsafe extern "C" fn() = performance::PERFORMANCE_EXPORT_ANCHOR_FN;

#[used]
static KEEP_SRW_LOCK_EXPORTS: unsafe extern "C" fn() = srw_lock::srw_lock_export_anchor;
#[used]
static KEEP_UI_LANGUAGE_EXPORTS: unsafe extern "C" fn() =
    ui_language_exports::ui_language_export_anchor;
#[used]
static KEEP_LOCALE_NAME_EXPORTS: unsafe extern "C" fn() = locale_name_exports::locale_name_export_anchor;
#[used]
static KEEP_SECURE_MEMORY_EXPORTS: unsafe extern "C" fn() = secure_memory::secure_memory_export_anchor;
#[used]
static KEEP_BARRIER_EXPORTS: unsafe extern "C" fn() = barrier::barrier_export_anchor;

#[used]
static KEEP_WAIT_ADDRESS_EXPORTS: unsafe extern "C" fn() = wait_address::WAIT_ADDRESS_EXPORT_ANCHOR_FN;

#[used]
static KEEP_UNICODE_NORMALIZATION_EXPORTS: unsafe extern "C" fn() =
    unicode_normalization::UNICODE_NORMALIZATION_EXPORT_ANCHOR_FN;

#[used]
static KEEP_SYSTEM_TIME_PRECISE_EXPORTS: unsafe extern "C" fn() =
    system_time_precise::SYSTEM_TIME_PRECISE_EXPORT_ANCHOR_FN;

#[used]
static KEEP_TIME_EXPORTS: unsafe extern "C" fn() = time_exports::TIME_EXPORT_ANCHOR_FN;

#[used]
static KEEP_CONTEXT_FUNCTION_EXPORTS: unsafe extern "C" fn() =
    context_function_exports::CONTEXT_FUNCTION_EXPORT_ANCHOR_FN;

#[used]
static KEEP_REMAINING_MISC_EXPORTS: unsafe extern "C" fn() =
    remaining_misc_exports::REMAINING_MISC_EXPORT_ANCHOR_FN;

#[used]
static KEEP_RELEASE_TAIL_EXPORTS: unsafe extern "C" fn() =
    release_tail_exports::RELEASE_TAIL_EXPORT_ANCHOR_FN;

#[used]
static KEEP_FIND_EXPORTED_ROUTINE: unsafe extern "C" fn() =
    find_exported_routine::FIND_EXPORTED_ROUTINE_ANCHOR_FN;

#[used]
static KEEP_LOADER_EXTRA_EXPORTS: unsafe extern "C" fn() =
    loader_extra::LOADER_EXTRA_EXPORT_ANCHOR_FN;

#[used]
static KEEP_SOURCE_DECLARED_STUBS: unsafe extern "C" fn() =
    source_declared_stubs::SOURCE_STUB_EXPORT_ANCHOR_FN;

#[used]
static KEEP_SAFE_STRINGS: unsafe extern "C" fn() = safe_strings::SAFE_STRINGS_EXPORT_ANCHOR_FN;

#[used]
static KEEP_CURRENT_PROCESS: unsafe extern "C" fn() =
    current_process::CURRENT_PROCESS_EXPORT_ANCHOR_FN;

#[used]
static KEEP_RB_TREE_EXPORTS: unsafe extern "C" fn() = rtl_rb_tree::RB_TREE_EXPORT_ANCHOR_FN;

#[used]
static KEEP_USER_THREAD_START_EXPORTS: unsafe extern "C" fn() =
    user_thread_start::USER_THREAD_START_EXPORT_ANCHOR_FN;

#[used]
static KEEP_EXTENDED_FEATURES_EXPORTS: unsafe extern "C" fn() =
    extended_features::EXTENDED_FEATURES_EXPORT_ANCHOR_FN;

#[used]
static KEEP_EXTENDED_CONTEXT_EXPORTS: unsafe extern "C" fn() =
    extended_context::EXTENDED_CONTEXT_EXPORT_ANCHOR_FN;

/// Anchor private on-target entrypoints that are still discovered dynamically from ntdll exports.
#[used]
static KEEP_ON_TARGET_EXPORTS: unsafe extern "C" fn() = on_target::ON_TARGET_EXPORT_ANCHOR_FN;

/// The Step-4.A observable marker bytes, emitted via the `int 0x2d` DebugService (`PRINT`) the
/// kernel forwards to serial as `[dbg] ...` (see `project_smss_sec_image` +
/// `rust-micro/src/arch/x86_64/exceptions.rs`). Seeing this line in the boot log PROVES our Rust
/// ntdll executed IN smss's isolated VSpace and a trap reached the kernel.
///
/// Emit a NUL-free byte marker to the serial log via the `int 0x2d` DebugService (`PRINT`) the
/// kernel forwards (see `project_smss_sec_image`). The buffer MUST live on the STACK (an
/// already-mapped page): the kernel's PRINT handler reads `rcx` DIRECTLY from kernel mode, so a
/// not-yet-faulted `.rdata` page would #PF in the kernel. Pairs `int 0x2d; int3` (the kernel advances
/// RIP by 3 on resume).
///
/// # Safety
/// `msg`/`len` must describe a mapped, readable buffer (a stack local at the call site).
#[cfg(target_arch = "x86_64")]
#[inline(always)]
pub(crate) unsafe fn dbg_print_bytes(msg: *const u8, len: usize) {
    // SAFETY: msg/len describe a mapped stack buffer per the contract.
    unsafe {
        core::arch::asm!(
            "int 0x2d",
            "int3",
            in("eax") 1u32, // BREAKPOINT_PRINT
            in("rcx") msg,
            in("rdx") len,
            options(nostack, preserves_flags),
        );
    }
}

/// Initialize the current process from its PEB, or attach a thread to its existing loader state.
/// SystemArgument2 is reserved; it cannot select or replace the executable image.
///
/// # Safety
/// The current TEB/PEB and startup context must be readable. Fresh process initialization also
/// requires a mapped system-DLL image supplied in SystemArgument1. Issues in-process syscalls.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn LdrpInitialize(
    context: *mut c_void,
    ntdll_base: *mut c_void,
    system_argument2: *mut c_void,
) {
    #[cfg(target_arch = "x86_64")]
    {
        let peb: u64;
        unsafe {
            core::arch::asm!(
                "mov {}, gs:[0x60]",
                out(reg) peb,
                options(nostack, preserves_flags, readonly)
            )
        };
        let (image_base, loader_data) = if peb == 0 {
            (0, 0)
        } else {
            unsafe {
                (
                    core::ptr::read_unaligned((peb + 0x10) as *const u64),
                    core::ptr::read_unaligned((peb + 0x18) as *const u64),
                )
            }
        };
        let entry = nt_ntdll::loader::entry::select_loader_entry(
            peb,
            image_base,
            loader_data,
            ntdll_base as u64,
            system_argument2 as u64,
        );
        let entry = match entry {
            Ok(entry) => entry,
            Err(error) => {
                let status = match error {
                    nt_ntdll::loader::entry::LoaderEntryError::MissingImage => 0xC000_007B,
                    _ => nt_ntdll::STATUS_INVALID_PARAMETER,
                };
                unsafe { exports::rtl_raise_status(status) };
                return;
            }
        };
        let image_base = match entry {
            nt_ntdll::loader::entry::LoaderEntry::InitializeThread => {
                let status = unsafe { on_target::ldr_initialize_thread() };
                if status != 0 {
                    unsafe { exports::rtl_raise_status(status) };
                }
                unsafe { wow64_process::enter(context) };
                return;
            }
            nt_ntdll::loader::entry::LoaderEntry::InitializeProcess { image_base } => image_base,
        };
        loader_init_block::install(ntdll_base as usize);
        unsafe {
            reset_process_heap_state_for_new_process();
            on_target::reset_process_runtime_state_for_new_process();
        }
        // Retain the startup marker while identifying the actual process. Several service
        // children can initialize concurrently, so adjacency to a spawn line is not ownership.
        let process_id: u64;
        unsafe {
            core::arch::asm!(
                "mov {}, gs:[0x40]",
                out(reg) process_id,
                options(nostack, preserves_flags, readonly)
            );
        }
        let loader_start_tick = unsafe { core::arch::x86_64::_rdtsc() };
        let mut marker = [0u8; 128];
        let prefix = b"nt-ntdll: Step 4.B in-process loader drive (LdrpInit) pid=0x";
        marker[..prefix.len()].copy_from_slice(prefix);
        let mut marker_len = write_u64_hex(&mut marker, prefix.len(), process_id);
        marker[marker_len..marker_len + 7].copy_from_slice(b" tsc=0x");
        marker_len = write_u64_hex(&mut marker, marker_len + 7, loader_start_tick);
        // SAFETY: on-target, marker is a mapped stack buffer.
        unsafe { dbg_print_bytes(marker.as_ptr(), marker_len) };

        // Sample after the start marker so serial output is not charged to the loader drive.
        let loader_start_qpc = on_target::loader_phase_qpc_100ns();
        let ntdll = ntdll_base as u64;
        {
            // Initialize the process heap, imports, loader lists and attach notifications.
            // SAFETY: on-target; both are mapped PE images in this VSpace.
            let res = unsafe { on_target::ldrp_drive(image_base, ntdll, context as u64) };
            let loader_end_qpc = on_target::loader_phase_qpc_100ns();

            #[cfg(feature = "rtl_work_item_probe")]
            {
                // The opt-in live probe runs only in smss and only after releasing its loader lock.
                unsafe { on_target::run_rtl_queue_work_item_probe_if_smss() };
            }
            #[cfg(feature = "rtl_timer_probe")]
            {
                // The timer probe uses the same hosted async worker but exercises deadline wakeup.
                unsafe { on_target::run_rtl_timer_probe_if_smss() };
            }
            #[cfg(feature = "rtl_wait_probe")]
            {
                // The wait probe verifies object wake, callback dispatch, and only-once teardown.
                unsafe { on_target::run_rtl_wait_probe_if_smss() };
            }

            // (4) Report the snap result: "snap N/M spot=0x..." (built on the STACK). N=resolved,
            // M=resolved+missing, spot = the first written IAT value (proves it points into our ntdll).
            let mut buf = [0u8; 224];
            let mut n = 0usize;
            let put = |buf: &mut [u8; 224], n: &mut usize, b: &[u8]| {
                for &c in b {
                    if *n < buf.len() {
                        buf[*n] = c;
                        *n += 1;
                    }
                }
            };
            put(&mut buf, &mut n, b"nt-ntdll: snap resolved=");
            n = write_u32_dec(&mut buf, n, res.resolved);
            put(&mut buf, &mut n, b" missing=");
            n = write_u32_dec(&mut buf, n, res.missing);
            put(&mut buf, &mut n, b" spot=0x");
            n = write_u64_hex(&mut buf, n, res.spot_iat_value);
            put(&mut buf, &mut n, b" pid=0x");
            n = write_u64_hex(&mut buf, n, process_id);
            put(&mut buf, &mut n, b" tsc=0x");
            n = write_u64_hex(&mut buf, n, unsafe { core::arch::x86_64::_rdtsc() });
            if let (Some(start), Some(end)) = (loader_start_qpc, loader_end_qpc) {
                put(&mut buf, &mut n, b" qpc-start=0x");
                n = write_u64_hex(&mut buf, n, start);
                put(&mut buf, &mut n, b" qpc-end=0x");
                n = write_u64_hex(&mut buf, n, end);
            } else {
                put(&mut buf, &mut n, b" qpc=unavailable");
            }
            // SAFETY: on-target, buf is a mapped stack buffer.
            unsafe { dbg_print_bytes(buf.as_ptr(), n) };
        }
        if wow64_process::is_wow64() {
            // SAFETY: the first thread, after its 64-bit initialization and without a lock.
            unsafe {
                if let Err(status) = wow64_process::initialize() {
                    exports::rtl_raise_status(status);
                }
                wow64_process::enter(context);
            }
        }
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        let _ = (ntdll_base, system_argument2);
    }
    core::hint::black_box(context);
}

/// Append `v` as decimal into `buf[n..]`; return the new length. Stack-only (no alloc).
#[cfg(target_arch = "x86_64")]
pub(crate) fn write_u32_dec<const N: usize>(buf: &mut [u8; N], mut n: usize, v: u32) -> usize {
    if v == 0 {
        if n < buf.len() {
            buf[n] = b'0';
            n += 1;
        }
        return n;
    }
    let mut digits = [0u8; 10];
    let mut d = 0;
    let mut x = v;
    while x > 0 {
        digits[d] = b'0' + (x % 10) as u8;
        d += 1;
        x /= 10;
    }
    while d > 0 {
        d -= 1;
        if n < buf.len() {
            buf[n] = digits[d];
            n += 1;
        }
    }
    n
}

/// Append `v` as 16-hex-digit into `buf[n..]`; return the new length. Stack-only (no alloc).
#[cfg(target_arch = "x86_64")]
pub(crate) fn write_u64_hex<const N: usize>(buf: &mut [u8; N], mut n: usize, v: u64) -> usize {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for i in (0..16).rev() {
        let nib = ((v >> (i * 4)) & 0xf) as usize;
        if n < buf.len() {
            buf[n] = HEX[nib];
            n += 1;
        }
    }
    n
}

/// `DllMainCRTStartup` — the DLL entry point the PE loader calls. Normally the CRT supplies this
/// (it runs static initializers then calls `DllMain`); with no CRT we provide it ourselves. It just
/// forwards to [`DllMain`]. This is the PE's `AddressOfEntryPoint`.
///
/// # Safety
/// Called by the PE loader with the standard DLL-entry arguments.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn DllMainCRTStartup(
    module: *mut c_void,
    reason: u32,
    reserved: *mut c_void,
) -> i32 {
    // SAFETY: forwarding the loader-supplied arguments to our own no-op DllMain.
    unsafe { DllMain(module, reason, reserved) }
}

/// `DllMain` — publishes the loaded ntdll base and bootstrap entries on process attach.
///
/// # Safety
/// The standard `DllMain` contract; reports success after local data publication.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn DllMain(
    module: *mut c_void,
    reason: u32,
    _reserved: *mut c_void,
) -> i32 {
    if reason == 1 {
        loader_init_block::install(module as usize);
    }
    1 // TRUE
}

// ---------------------------------------------------------------------------------------------
// C-runtime intrinsics normally supplied by mingw's msvcrt. We drop the mingw import libs
// (no CRT), provide strong memory exports above, and supply the `fma`/`fmaf` symbols referenced
// by `libm`'s float traits. The math fallbacks compute the unfused result.
/// `fma` — fused multiply-add fallback (unfused). Linker-required; not on a live path at Step 4.0.
///
/// # Safety
/// A pure math fallback with no memory effects.
#[unsafe(no_mangle)]
pub extern "C" fn fma(x: f64, y: f64, z: f64) -> f64 {
    x * y + z
}

/// `fmaf` — 32-bit fused multiply-add fallback (unfused). Linker-required; not on a live path.
///
/// # Safety
/// A pure math fallback with no memory effects.
#[unsafe(no_mangle)]
pub extern "C" fn fmaf(x: f32, y: f32, z: f32) -> f32 {
    x * y + z
}

/// no_std panic handler (abort). ntdll must never unwind through a `panic!`.
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {
        core::hint::spin_loop();
    }
}
