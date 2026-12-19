//! `win32k_subsystem` — the **Subsystem-class** driver implementation: the REAL ReactOS
//! `win32k.sys` loaded by-path into an isolated seL4 component, plus the genuine subsystem POLICY
//! that has no generic home and stays here (the window-manager Ob object graph, the Ps win32
//! callouts, the NtUser/NtGdi SSDT dispatch, and the `KeUserModeCallback`/framebuffer paint loop).
//!
//! Class relationship: like `npfs.sys` is the first client of the FSD class (`driver_launch`'s
//! `fsd_component_entry` + shared `DriverExportRegistry`), `win32k.sys` is the first client of the
//! GUI syscall server class ([`DriverClass::GuiSyscallServer`](crate::driver_launch::DriverClass)). The RESOLUTION
//! MECHANISM is converged — win32k binds its `ntoskrnl.exe` imports into the SAME driver-agnostic
//! [`DriverExportRegistry`] every hosted `.sys` uses, and the pure byte/string primitives are the
//! SAME [`crate::ntoskrnl_shared`] impls the FSD class calls. What is NOT generic (and by design
//! stays here) is the subsystem-specific policy: win32k's protocol is a large inline demand-fault
//! init loop with paint side-effects, not the FSD IRP-dispatch loop, so its component entry is
//! win32k's own ([`win32k_subsystem_entry`]) rather than the FSD entry.
//!
//! Structural split (scaled to a 2.1 MiB image staged off disk):
//!   * the EXECUTIVE (which owns the heap + the staged image at `WIN32KBUF`) parses the PE,
//!     copies its 8 sections into a run of untyped-backed frames at [`WIN32K_CODE_VA`]
//!     (VIRTUAL layout — not a `PeFile::map()` Vec, which the 128 KiB bump heap can't hold),
//!     applies the 1920 DIR64 relocations in place, and patches the IAT from the complete,
//!     registration-driven kernel/HAL export catalog. An unresolved import rejects the image.
//!     See [`load_into`].
//!   * the COMPONENT (the spawned Subsystem-class component) maps the image W^X (RX code / RW
//!     data), a pool arena, the data-export region, and calls `DriverEntry(DRIVER_OBJECT*,
//!     UNICODE_STRING*)` with its fault endpoint armed. On return it writes a verdict + the
//!     recorded SSDT to the shared page and trips a SENTINEL fault so the executive's fault-recv
//!     loop knows it finished (vs. faulted mid-init). See [`win32k_subsystem_entry`].
//!
//! The trampolines are compiled into the executive's image (mapped RWX-shared into the component),
//! so the component calls them at the same VA.

use alloc::vec::Vec;
#[path = "win32k_irql.rs"]
mod irql;
#[path = "win32k_local_sync.rs"]
mod local_sync;
#[path = "win32k_provider_wait_context.rs"]
mod provider_wait_context;
#[path = "win32k_identity_trace.rs"]
mod identity_trace;
#[path = "win32k_subsystem/resource_wait_trace.rs"]
mod resource_wait_trace;
#[path = "win32k_source_irp.rs"]
mod source_irp;
#[path = "win32k_source_irp_aux.rs"]
mod source_irp_aux;
#[path = "win32k_subsystem/push_lock.rs"]
mod push_lock;
#[path = "win32k_subsystem/large_pool.rs"]
pub(crate) mod large_pool;
#[path = "win32k_subsystem/session_view.rs"]
mod session_view;
#[path = "win32k_source_irp_call.rs"]
mod source_irp_call;
#[path = "win32k_source_pnp_call.rs"]
mod source_pnp_call;
#[path = "win32k_source_fsd.rs"]
mod source_fsd;
#[path = "win32k_source_fsd_call.rs"]
mod source_fsd_call;
#[path = "win32k_source_call_router.rs"]
mod source_call_router;
#[path = "win32k_process_attach.rs"]
mod process_attach;
#[path = "win32k_thread_execution.rs"]
mod thread_execution;
#[path = "provider_ps_lifecycle.rs"]
mod provider_ps_lifecycle;
pub(crate) use source_irp::{SourcePnpDispatchLease, SourceRelationAllocationLease};
pub(crate) use source_fsd::SourceFsdDispatchLease;

pub(crate) unsafe fn admit_source_fsd_dispatch(
    irp: u64,
    device: u64,
    stack_pointer: u64,
    route: Option<nt_component_suspension::peer_registry::PeerRoute>,
) -> Result<SourceFsdDispatchLease, i32> {
    source_fsd::admit(irp, device, stack_pointer, route)
}

pub(crate) unsafe fn release_source_fsd_dispatch(lease: &mut SourceFsdDispatchLease) -> bool {
    source_fsd::release(lease)
}

pub(crate) unsafe fn abort_source_fsd_dispatch(lease: &mut SourceFsdDispatchLease) -> bool {
    source_fsd::abort(lease)
}

pub(crate) unsafe fn admit_source_target_relation_dispatch(
    irp: u64,
    device: u64,
    stack_pointer: u64,
) -> Result<SourcePnpDispatchLease, i32> {
    source_irp::admit_pnp_target_relation(irp, device, stack_pointer)
}

pub(crate) unsafe fn release_source_target_relation_dispatch(
    lease: &mut SourcePnpDispatchLease,
) -> bool {
    source_irp::release_pnp_dispatch(lease)
}

pub(crate) unsafe fn abort_source_target_relation_dispatch(
    lease: &mut SourcePnpDispatchLease,
) -> bool {
    source_irp::abort_pnp_dispatch(lease)
}

pub(crate) unsafe fn allocate_source_target_relation() -> Option<SourceRelationAllocationLease> {
    source_irp::allocate_target_relation()
}

#[path = "win32k_subsystem/provider_input.rs"]
mod provider_input;
#[path = "win32k_subsystem/native_assertion.rs"]
mod native_assertion;
use core::ptr::{read_unaligned, read_volatile, write_unaligned, write_volatile};
use nt_user_host::win32k_threadinfo;
use nt_compat_exports::{
    ssdt::{
        x64_argument_count_from_sspt_byte,
        WIN32K_SERVICE_TABLE_INDEX as NT_WIN32K_SERVICE_TABLE_INDEX,
    },
    DriverExportRegistry, DriverExportRegistryStats, DRIVER_EXPORT_INITIAL_RESERVE,
    WIN32K_HAL_IMPORTS, WIN32K_NTOSKRNL_IMPORTS,
};
use nt_kernel_exec::provider_pool as shared_pool;
use nt_syscall_abi::service_argument_tail::{ServiceArgumentTail, TailSlot};
use nt_io_manager::win32k_virtual_memory_wire::VirtualMemoryRequest;

// Pure, driver-agnostic ntoskrnl byte/string primitives shared with the FSD class.
use crate::ntoskrnl_shared::{
    s_ex_query_depth_slist, s_exp_interlocked_pop_entry_slist, s_exp_interlocked_push_entry_slist,
    s_ke_query_performance_counter, s_memcpy, s_memmove, s_memset, s_rtl_compare_memory,
    s_rtl_integer_to_unicode_string, s_rtl_time_to_time_fields, s_rtl_unicode_string_to_integer,
    s_wcslen,
};

use crate::*;

// --- component VA layout (identical in executive-load + host-run views) ----------------------

/// The relocated/loaded win32k image (VIRTUAL layout), mapped W^X in the host. size_of_image
/// is 0x285000 (645 frames) in the pinned LiberNT release. The image and its SEH support code
/// share a two-page-table window clear of the executive's auxiliary data region.
pub const WIN32K_CODE_VA: u64 = 0x0000_0100_0680_0000;
/// Pinned LiberNT win32k.sys SizeOfImage (0x285000) in 4 KiB frames.
pub const WIN32K_IMAGE_FRAMES: u64 = 0x285;
const WIN32K_IMAGE_BYTES: u64 = WIN32K_IMAGE_FRAMES * 0x1000;
/// Pool arena used by the `ExAllocatePool*` trampolines and component-owned GUI objects. It is
/// pre-mapped because provider pointers must remain directly dereferenceable, but allocation is a
/// headered first-fit free list with eager coalescing and tail trimming. Counter at +0, free-list
/// head at +8, data at +0x1000. Its own 0x0A00_0000 window spans four 2 MiB page tables.
pub const WIN32K_POOL_VADDR: u64 = 0x0000_0100_0A00_0000;
pub const WIN32K_POOL_FRAMES: u64 = 2048; // 8 MiB, pre-mapped
/// Caller alias space for video provider RAM. The preceding 16 MiB band belongs to
/// the assigned display BAR even before its first VideoPortMapMemory request.
pub const WIN32K_VIDEO_POOL_ALIAS_VA: u64 = WIN32K_POOL_VADDR + WIN32K_POOL_FRAMES * 0x1000;
/// Dedicated provider-owned cursor capture pool. Its payload lies above the imported
/// MmUserProbeAddress without changing the user probe contract for client buffers.
pub const WIN32K_CURSOR_ALIAS_VADDR: u64 = 0x0000_7fff_ffff_1000;
pub const WIN32K_CURSOR_ALIAS_FRAMES: u64 = 14;
const WIN32K_CURSOR_ALIAS_BYTES: u64 = WIN32K_CURSOR_ALIAS_FRAMES * 0x1000;
const WIN32K_CURSOR_POOL_TAG: u32 = u32::from_be_bytes(*b"ucsU");
/// The win32k COMPONENT's own stack (32 frames = 128 KiB, own 2 MiB PT). Deliberately NOT at the
/// hosted-process `STACK_BASE` (0x100_105C_0000): win32k must be able to dereference a GUI client's
/// stack-built pointers (e.g. winlogon's NtUserCreateWindowStation OBJECT_ATTRIBUTES) at their
/// IDENTITY VA (STACK_BASE region) via the per-client attach — so that VA MUST be free in win32k's
/// own VSpace (else win32k's own stack shadows it and the client pointer reads win32k's stack garbage).
pub const WIN32K_STACK_VADDR: u64 = 0x0000_0100_0D00_0000;
/// On-demand physical execution lanes share win32k's VSpace but own disjoint stacks and IPC pages.
/// The arena ends before the FSD image at 0x100_0E00_0000.
pub const WIN32K_LANE_ARENA_VADDR: u64 = 0x0000_0100_0D20_0000;
pub const WIN32K_LANE_STRIDE: u64 = 0x0004_0000;
pub const WIN32K_LANE_STACK_FRAMES: u64 = 32;
pub const WIN32K_LANE_IPCBUF_OFFSET: u64 = 0x0002_0000;
/// Dedicated KPCR page outside each worker's stack and IPC buffer.
pub const WIN32K_LANE_KPCR_OFFSET: u64 = 0x0002_1000;
pub const WIN32K_LANE_CAPACITY: usize = 48;
const _: () = assert!(
    WIN32K_LANE_ARENA_VADDR + WIN32K_LANE_CAPACITY as u64 * WIN32K_LANE_STRIDE
        <= crate::driver_launch::FSD_CODE_VA
);
const _: () = assert!(WIN32K_LANE_STACK_FRAMES * 0x1000 <= WIN32K_LANE_IPCBUF_OFFSET);
const _: () = assert!(WIN32K_LANE_IPCBUF_OFFSET + 0x1000 <= WIN32K_LANE_STRIDE);
const _: () = assert!(WIN32K_LANE_KPCR_OFFSET >= WIN32K_LANE_IPCBUF_OFFSET + 0x1000);
const _: () = assert!(WIN32K_LANE_KPCR_OFFSET + 0x1000 <= WIN32K_LANE_STRIDE);

pub const WIN32K_PHYSICAL_KPCR_LAYOUT: nt_kernel_exec::win32k_lane_context::PhysicalKpcrLayout =
    nt_kernel_exec::win32k_lane_context::PhysicalKpcrLayout {
        primary: WIN32K_KPCR_VA,
        worker_arena: WIN32K_LANE_ARENA_VADDR,
        worker_stride: WIN32K_LANE_STRIDE,
        worker_offset: WIN32K_LANE_KPCR_OFFSET,
        worker_capacity: WIN32K_LANE_CAPACITY,
    };
/// The 2 MiB PT window (0x0700_0000..0x0720_0000) that holds the DATA/SHARED/SENTINEL/ARG frames
/// (the pool used to share it; now the pool has its own window above). Both the executive-load view
/// and the host-run view map a page table here for those frames.
pub const WIN32K_AUX_PT_VADDR: u64 = 0x0000_0100_0700_0000;
/// Data-export region: placeholder structs (page 0) + import cells (page 1) + KPCR (page 2) +
/// reserved data (page 3) + win32 compatibility slots/callout table (page 4) + reserved mapped data
/// pages (pages 5-8). Runtime EPROCESS/ETHREAD bodies and per-thread callout TEB mirrors are
/// allocated from win32k-owned arenas instead of fixed cells in this region.
/// 9 frames.
pub const WIN32K_DATA_VADDR: u64 = 0x0000_0100_0710_0000;
pub const WIN32K_DATA_FRAMES: u64 = 9;
pub const WIN32K_SEH_FOREIGN_CALL2_VA: u64 = WIN32K_DATA_VADDR + 0x6000;
pub const WIN32K_SEH_FOREIGN_CALL16_VA: u64 = WIN32K_SEH_FOREIGN_CALL2_VA + 8;
const _: () = assert!(WIN32K_SEH_FOREIGN_CALL16_VA + 8 <= WIN32K_DATA_VADDR + WIN32K_DATA_FRAMES * 0x1000);
/// Per-dispatch primary-token user SID bytes. The shared dispatch page carries a pointer to this
/// data-region buffer so the callback frame can remain at its fixed `0x200` offset.
pub const WIN32K_TOKEN_USER_SID_VADDR: u64 = WIN32K_DATA_VADDR + 0x5000;
/// The component's GS base — a zeroed KPCR placeholder (win32k, a kernel driver, reads `gs:[..]`
/// expecting the Processor Control Region). Page 2 of the DATA region (mapped, RW, zeroed).
pub const WIN32K_KPCR_VA: u64 = WIN32K_DATA_VADDR + 0x2000;
/// The real `SE_EXPORTS` struct (well-known SID pointers + privilege LUIDs) that win32k's `SeExports`
/// data-export cell points at, built by [`nt_security::se_exports::build_se_exports`]. Lives in DATA
/// page 0 (the old zeroed placeholder region, clear of the SeExports/Nls placeholders at +0x1C0/
/// +0x200). win32k reads only `SeAliasAdminsSid` (+0x110), off the interactive boot/paint path
/// (`IntCreateServiceSecurity`, non-interactive service window-station).
const WIN32K_SE_EXPORTS_VA: u64 = WIN32K_DATA_VADDR + 0x800;
/// The SID blob pool the `SE_EXPORTS` pointer members reference (DATA page 0, after the struct).
const WIN32K_SE_SID_POOL_VA: u64 = WIN32K_DATA_VADDR + 0xA00;
const WIN32K_NLS_MB_TAG_VA: u64 = WIN32K_DATA_VADDR + 0x200;
const WIN32K_NLS_STATE_VA: u64 = WIN32K_DATA_VADDR + 0x208;
const WIN32K_NLS_STATE_MAGIC: u32 = u32::from_le_bytes(*b"NLS1");

#[repr(C)]
#[derive(Clone, Copy)]
struct Win32kNlsState {
    magic: u32,
    ansi_size: u32,
    oem_size: u32,
    case_size: u32,
    ansi_code_page: u16,
    oem_code_page: u16,
    ansi_multi_byte_index: u32,
    ansi_wide_byte_offset: u32,
    oem_multi_byte_index: u32,
    upper_case_index: u32,
    upper_case_len: u32,
}
/// Current-process win32 state (page 4): compatibility cells mirroring the selected runtime
/// context + a copy of win32k's callout table (recorded by PsEstablishWin32Callouts).
// The Ps{Set,Get}{Process,Thread}Win32* compatibility cells live with their physical lane's
// current identity. A callout on another lane must not replace a suspended callout's result.
fn current_w32process_slot() -> u64 {
    current_lane_ids().w32process.as_ptr() as u64
}

fn current_w32thread_slot() -> u64 {
    current_lane_ids().w32thread.as_ptr() as u64
}
const WIN32_CALLOUTS: u64 = WIN32K_DATA_VADDR + 0x4100; // recorded WIN32_CALLOUTS_FG table (copy)
/// A synthetic process handle NtUserProcessConnect's ObReferenceObjectByHandle resolves.
pub const FAKE_PROCESS_HANDLE: u64 = 0x0000_0000_5A5A_0100;
/// The win32k provider's private heap arena that lookaside fallbacks and section descriptors
/// allocate from (counter at +0, free-list head at +8, data at +0x1000). Section-backed USER and
/// desktop heaps allocate inside their own reserve-only session views ([`session_view`]), using
/// the same block allocator.
pub const WIN32K_HEAP_VADDR: u64 = 0x0000_0100_0740_0000;
pub const WIN32K_HEAP_FRAMES: u64 = 4096;
const PROVIDER_ARENA_ROOT_HEAP_ID: u64 = 1;
const PROVIDER_ARENA_SHARED_POOL_ID: u64 = 2;
const PROVIDER_ARENA_FTYP_POOL_ID: u64 = 3;
const PROVIDER_ARENA_LARGE_POOL_ID: u64 = 4;
const PROVIDER_ARENA_FIRST_HOSTED_HEAP_ID: u64 = 5;
static PROVIDER_ARENA_NEXT_HOSTED_HEAP_ID: AtomicU64 =
    AtomicU64::new(PROVIDER_ARENA_FIRST_HOSTED_HEAP_ID);
static PROVIDER_METADATA_BUSY: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);
static mut WIN32K_PROVIDER_ALLOCATIONS: Option<nt_provider_wait::ProviderAllocationCatalog> = None;
static mut WIN32K_SOURCE_IRPS: Option<nt_io_manager::provider_source_irp::ProviderSourceIrpLedger> = None;
static mut WIN32K_HOSTED_HEAP_ARENAS: Option<Vec<HostedHeapArena>> = None;
static mut WIN32K_LOCAL_EVENTS: Option<nt_provider_wait::ProviderLocalEventCatalog> = None;
static mut WIN32K_LOCAL_TIMERS: Option<nt_provider_wait::ProviderLocalTimerCatalog> = None;
static mut WIN32K_STACK_EVENT_ACTIVATIONS:
    Option<nt_provider_wait::ProviderStackActivationCatalog> = None;
static mut WIN32K_HOSTED_WAIT_HEADERS: Vec<HostedWaitHeaderRecord> = Vec::new();
static mut WIN32K_CALLOUT_PHASES: Vec<Win32kCalloutPhaseRecord> = Vec::new();
// Provider-local receipts survive a stopped secondary stack without inferring absence from it.
static mut WIN32K_SECONDARY_STACK_PUBLICATIONS:
    [nt_provider_wait::ProviderStackLanePublication; WIN32K_LANE_CAPACITY] =
    [const { nt_provider_wait::ProviderStackLanePublication::new() }; WIN32K_LANE_CAPACITY];
static mut WIN32K_DRIVER_STACK_EVENT_ACTIVATION: Option<ProviderStackEventActivation> = None;
static WIN32K_DRIVER_OBJECT: AtomicU64 = AtomicU64::new(0);
static PROVIDER_LOCAL_EVENT_INITIALIZATIONS: AtomicU64 = AtomicU64::new(0);
// The exact local Event whose retirement first found a live lease. Its signaler may release
// after the waiter has already stopped, so retain the identity for a bounded failure receipt.
static PROVIDER_LOCAL_EVENT_FAILED_RETIREMENT: AtomicU64 = AtomicU64::new(0);
static PROVIDER_WAIT_COMPONENT_TRACE_N: AtomicU64 = AtomicU64::new(0);
static WIN32K_SHUTDOWN_EVENT: AtomicU64 = AtomicU64::new(0);
const WIN32K_STACK_BYTES: u64 = 32 * 0x1000;
pub(crate) const WIN32K_PRIMARY_STACK_LANE_ID: u64 = 1;
const WIN32K_STACK_ACTIVATION_DEPTH: usize = 64;

/// A hosted `RtlCreateHeap` over a reserve-only session view. `bytes` is the heap's reserve;
/// `committed` is the prefix whose Section pages it has committed, and bounds its tail.
#[derive(Clone, Copy)]
struct HostedHeapArena {
    base: u64,
    bytes: u64,
    committed: u64,
    identity: nt_provider_wait::ProviderArenaIdentity,
    section: u64,
    section_generation: u64,
}

/// A provider lane that cannot continue safely stops here for good (#394). It parks in an
/// unreplied labelled Call naming its site, so the root sees a parked lane it owns, walls the
/// pump, and can tear the lane down. A wake only replies: the site is fail-closed and parks
/// again. The lane never spins.
#[track_caller]
fn park() -> ! {
    static PARKS: AtomicU64 = AtomicU64::new(0);
    let site = core::panic::Location::caller();
    if PARKS.fetch_add(1, Ordering::Relaxed) < 16 {
        print_str(b"[win32k-park] lane stopped at ");
        print_str(site.file().as_bytes());
        print_str(b":");
        print_u64(u64::from(site.line()));
        print_str(b"\n");
    }
    // FNV-1a of the file path: a stable site identity without passing a pointer to root.
    let file = site.file().bytes().fold(0xcbf2_9ce4_8422_2325u64, |hash, byte|
        (hash ^ u64::from(byte)).wrapping_mul(0x0100_0000_01b3));
    loop {
        unsafe {
            crate::driver_launch::call_on4_raw(
                nt_kernel_exec::provider_park::PARK_MESSAGE_INFO,
                u64::from(site.line()), file, 0, 0,
            );
        }
    }
}

/// One contended acquire of a provider-internal lock. Its holder is a lane inside a short
/// critical section, so the waiter only gives up the processor until the holder has run. A
/// waiter that is still polling after 2^16 yields names its lock: the holder is then a lane
/// that cannot run, and nothing else in the log would say which lock that is.
struct LockPoll {
    lock: &'static [u8],
    yields: u64,
}

impl LockPoll {
    const fn new(lock: &'static [u8]) -> Self {
        Self { lock, yields: 0 }
    }

    fn yield_once(&mut self) {
        static REPORTS: AtomicU64 = AtomicU64::new(0);
        self.yields += 1;
        if self.yields >= 1 << 16
            && self.yields.is_power_of_two()
            && REPORTS.fetch_add(1, Ordering::Relaxed) < 64
        {
            print_str(b"[win32k-lock-poll] lock=");
            print_str(self.lock);
            print_str(b" yields=");
            print_u64(self.yields);
            print_str(b"\n");
        }
        crate::yield_now();
    }
}

struct ProviderMetadataGuard;

impl ProviderMetadataGuard {
    fn acquire() -> Self {
        let mut poll = LockPoll::new(b"provider-metadata");
        while PROVIDER_METADATA_BUSY
            .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            poll.yield_once();
        }
        Self
    }
}

impl Drop for ProviderMetadataGuard {
    fn drop(&mut self) {
        PROVIDER_METADATA_BUSY.store(false, Ordering::Release);
    }
}

type ProviderStackEventActivation = nt_provider_wait::ProviderStackEventActivation;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Win32kCalloutPhase {
    ProcessInitialize,
    ThreadInitialize,
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Win32kCalloutPhaseRecord {
    activation: ProviderStackEventActivation,
    phase: Win32kCalloutPhase,
    pi: u32,
    pid: u64,
    tid: u64,
    generation: u64,
    eprocess: u64,
    ethread: u64,
}

struct Win32kCalloutPhaseGuard(Win32kCalloutPhaseRecord);

impl Drop for Win32kCalloutPhaseGuard {
    fn drop(&mut self) {
        let _metadata = ProviderMetadataGuard::acquire();
        let phases = unsafe { &mut *core::ptr::addr_of_mut!(WIN32K_CALLOUT_PHASES) };
        if let Some(index) = phases.iter().position(|record| *record == self.0) {
            phases.swap_remove(index);
        } else {
            print_str(b"[win32k-context] callout phase retirement failed\n");
            park();
        }
    }
}

unsafe fn begin_win32k_callout_phase(
    process_index: usize,
    thread_index: usize,
    phase: Win32kCalloutPhase,
) -> Option<Win32kCalloutPhaseGuard> {
    let activation = active_provider_stack_event_activation()?;
    let generation = process_ctx_generation(process_index);
    if generation == 0 || generation != thread_ctx_generation(thread_index)
        || process_ctx_pid(process_index) != thread_ctx_pid(thread_index)
        || process_ctx_pi(process_index) != thread_ctx_pi(thread_index)
    {
        return None;
    }
    let record = Win32kCalloutPhaseRecord {
        activation,
        phase,
        pi: process_ctx_pi(process_index) as u32,
        pid: process_ctx_pid(process_index),
        tid: thread_ctx_tid(thread_index),
        generation,
        eprocess: process_ctx_eprocess(process_index),
        ethread: thread_ctx_ethread(thread_index),
    };
    if record.eprocess == 0 || record.ethread == 0 {
        return None;
    }
    let _metadata = ProviderMetadataGuard::acquire();
    let phases = &mut *core::ptr::addr_of_mut!(WIN32K_CALLOUT_PHASES);
    if phases.iter().any(|current| current.activation == activation)
        || phases.try_reserve(1).is_err()
    {
        return None;
    }
    phases.push(record);
    Some(Win32kCalloutPhaseGuard(record))
}

unsafe fn active_win32k_callout_phase() -> Option<Win32kCalloutPhaseRecord> {
    let activation = active_provider_stack_event_activation()?;
    let _metadata = ProviderMetadataGuard::acquire();
    (&*core::ptr::addr_of!(WIN32K_CALLOUT_PHASES))
        .iter()
        .find(|record| record.activation == activation)
        .copied()
}

#[derive(Clone, Copy)]
struct HostedWaitHeaderRecord {
    activation: ProviderStackEventActivation,
    owner: nt_provider_wait::ProviderWaitOwner,
    header: nt_user_callback::CallbackHeader,
}

fn hosted_wait_header_matches_owner(
    header: &nt_user_callback::CallbackHeader,
    owner: nt_provider_wait::ProviderWaitOwner,
) -> bool {
    let nt_provider_wait::SuspensionCaller::Hosted(client) = owner.caller else {
        return false;
    };
    header.matches_dispatch_identity(
        owner.dispatch_id,
        client.client_pi,
        client.client_tid,
        client.client_badge,
    )
}

unsafe fn retain_hosted_wait_header(
    activation: ProviderStackEventActivation,
    owner: nt_provider_wait::ProviderWaitOwner,
    header: nt_user_callback::CallbackHeader,
) -> bool {
    if !hosted_wait_header_matches_owner(&header, owner) {
        return false;
    }
    let records = &mut *core::ptr::addr_of_mut!(WIN32K_HOSTED_WAIT_HEADERS);
    if records.iter().any(|record| record.activation == activation)
        || records.try_reserve(1).is_err()
    {
        return false;
    }
    records.push(HostedWaitHeaderRecord { activation, owner, header });
    true
}

unsafe fn retained_hosted_wait_header(
    activation: ProviderStackEventActivation,
    owner: nt_provider_wait::ProviderWaitOwner,
) -> Option<nt_user_callback::CallbackHeader> {
    let _metadata = ProviderMetadataGuard::acquire();
    (&*core::ptr::addr_of!(WIN32K_HOSTED_WAIT_HEADERS))
        .iter()
        .find(|record| record.activation == activation && record.owner == owner)
        .map(|record| record.header)
}

unsafe fn refresh_hosted_wait_header(header: nt_user_callback::CallbackHeader) -> bool {
    let Some(activation) = active_provider_stack_event_activation() else {
        return false;
    };
    let Some(owner) = current_provider_wait_owner() else {
        return false;
    };
    if !hosted_wait_header_matches_owner(&header, owner) {
        return false;
    }
    let _metadata = ProviderMetadataGuard::acquire();
    let records = &mut *core::ptr::addr_of_mut!(WIN32K_HOSTED_WAIT_HEADERS);
    let Some(record) = records
        .iter_mut()
        .find(|record| record.activation == activation && record.owner == owner)
    else {
        return false;
    };
    record.header = header;
    true
}

unsafe fn retire_hosted_wait_header(activation: ProviderStackEventActivation) {
    let records = &mut *core::ptr::addr_of_mut!(WIN32K_HOSTED_WAIT_HEADERS);
    if let Some(index) = records.iter().position(|record| record.activation == activation) {
        records.swap_remove(index);
    }
}

struct ProviderStackEventActivationGuard {
    activation: ProviderStackEventActivation,
}

impl Drop for ProviderStackEventActivationGuard {
    fn drop(&mut self) {
        if !unsafe { finish_provider_stack_event_activation(self.activation) } {
            print_str(b"[win32k-event] stack activation retirement failed\n");
            park();
        }
    }
}
const _: () = assert!(WIN32K_HEAP_VADDR + WIN32K_HEAP_FRAMES * 0x1000 <= WIN32K_POOL_VADDR);
const _: () = assert!(WIN32K_POOL_VADDR + WIN32K_POOL_FRAMES * 0x1000 <= WIN32K_STACK_VADDR);
/// Shared handoff page (executive ↔ host). Within the pool's 2 MiB PT window (0x0700..0x0720).
pub const WIN32K_SHARED_VADDR: u64 = 0x0000_0100_0718_0000;

unsafe fn call_win32k_pe(target: u64, args: &[u64]) -> u64 {
    assert!(target != 0 && args.len() <= 16, "invalid win32k PE callback");
    let boundary = read_volatile(WIN32K_SEH_FOREIGN_CALL16_VA as *const u64);
    assert_ne!(boundary, 0, "win32k PE callback lacks its admitted boundary");
    let call: unsafe extern "win64" fn(u64, *const u64, u64) -> u64 =
        core::mem::transmute(boundary as *const ());
    call(target, args.as_ptr(), args.len() as u64)
}
/// A provider wait keeps its own request and result while another physical lane runs. The
/// contiguous bank fits in the unused portion of the existing aux page-table window.
pub const WIN32K_PROVIDER_WAIT_VADDR: u64 = 0x0000_0100_0711_0000;
pub const WIN32K_PROVIDER_WAIT_FRAMES: u64 = (WIN32K_LANE_CAPACITY + 1) as u64;
pub const WIN32K_PROVIDER_WAIT_LAYOUT:
    nt_kernel_exec::win32k_lane_context::PhysicalLanePageLayout =
    nt_kernel_exec::win32k_lane_context::PhysicalLanePageLayout {
        base: WIN32K_PROVIDER_WAIT_VADDR,
        page_bytes: 0x1000,
        worker_capacity: WIN32K_LANE_CAPACITY,
    };
const _: () = assert!(
    core::mem::size_of::<nt_provider_wait::ProviderWaitSharedPage>()
        <= WIN32K_PROVIDER_WAIT_LAYOUT.page_bytes as usize
);
const _: () = assert!(
    WIN32K_DATA_VADDR + WIN32K_DATA_FRAMES * 0x1000 <= WIN32K_PROVIDER_WAIT_VADDR
        && WIN32K_PROVIDER_WAIT_VADDR + WIN32K_PROVIDER_WAIT_FRAMES * 0x1000
            <= WIN32K_SHARED_VADDR
);

/// Record on this lane's own page which wait it issued, for root's census.
unsafe fn stamp_provider_lane(
    page: *mut nt_provider_wait::ProviderWaitSharedPage,
    phase: nt_provider_wait::ProviderLaneStampPhase,
    primitive: nt_provider_wait::ProviderWaitPrimitive,
    wait_id: u64,
) {
    let stamp = core::ptr::addr_of_mut!((*page).stamp);
    write_volatile(stamp, read_volatile(stamp).next(phase, primitive, wait_id));
}

fn provider_wait_page_for_current_lane() -> *mut nt_provider_wait::ProviderWaitSharedPage {
    let ordinal = WIN32K_PHYSICAL_KPCR_LAYOUT.ordinal(current_kpcr_va())
        .expect("provider wait requires a registered physical lane");
    WIN32K_PROVIDER_WAIT_LAYOUT.address(ordinal)
        .expect("registered lane has a provider wait page")
        as *mut nt_provider_wait::ProviderWaitSharedPage
}
/// The cross-address-space ARG-MARSHAL pages: mapped RW in BOTH the executive and the win32k
/// component (within the pool PT window). The executive copies a dispatched syscall's user buffers
/// here (sized per the win32k SSN signature); win32k's handler reads/writes them in its own context;
/// the executive copies out-params back to the caller on reply. Four general marshal pages may
/// be overwritten by one call. Three separate pages retain exact ARG capture leases across parked
/// calls. The final two pages hold independently leased message and paint outputs.
pub const WIN32K_ARG_VADDR: u64 = 0x0000_0100_071A_0000;
pub const WIN32K_ARG_GENERAL_FRAMES: u64 = 4;
pub const WIN32K_ARG_GENERAL_BYTES: u64 = WIN32K_ARG_GENERAL_FRAMES * 0x1000;
pub const WIN32K_ARG_CAPTURE_BASE: u64 = WIN32K_ARG_VADDR + WIN32K_ARG_GENERAL_BYTES;
pub const WIN32K_ARG_CAPTURE_FRAMES: u64 = 3;
pub const WIN32K_ARG_FRAMES: u64 = WIN32K_ARG_GENERAL_FRAMES + WIN32K_ARG_CAPTURE_FRAMES + 2;
pub const WIN32K_MESSAGE_STAGE_BASE: u64 = WIN32K_ARG_CAPTURE_BASE + WIN32K_ARG_CAPTURE_FRAMES * 0x1000;
pub const WIN32K_MESSAGE_STAGE_SLOT_BYTES: u64 = 64;
pub const WIN32K_MESSAGE_STAGE_SLOTS: u64 = 0x1000 / WIN32K_MESSAGE_STAGE_SLOT_BYTES;
pub const WIN32K_MESSAGE_STAGE_OUTPUT_LENGTH_OFFSET: u64 = 56;
pub const WIN32K_PAINT_STAGE_BASE: u64 = WIN32K_MESSAGE_STAGE_BASE + 0x1000;
pub const WIN32K_PAINT_STAGE_SLOT_BYTES: u64 = 128;
pub const WIN32K_PAINT_STAGE_SLOTS: u64 = 0x1000 / WIN32K_PAINT_STAGE_SLOT_BYTES;
pub const WIN32K_PAINT_STAGE_PROBE_BYTES_OFFSET: u64 = 112;
pub const WIN32K_PAINT_STAGE_OUTPUT_LENGTH_OFFSET: u64 = 120;
const _: () = assert!(WIN32K_PAINT_STAGE_PROBE_BYTES_OFFSET >= nt_user_callback::BEGIN_PAINT_OUTPUT_BYTES as u64);
const _: () = assert!(WIN32K_PAINT_STAGE_PROBE_BYTES_OFFSET + 8 == WIN32K_PAINT_STAGE_OUTPUT_LENGTH_OFFSET);
const _: () = assert!(WIN32K_ARG_VADDR + WIN32K_ARG_GENERAL_BYTES == WIN32K_ARG_CAPTURE_BASE);
const _: () = assert!(WIN32K_ARG_CAPTURE_BASE + WIN32K_ARG_CAPTURE_FRAMES * 0x1000 == WIN32K_MESSAGE_STAGE_BASE);
const _: () = assert!(
    WIN32K_SHARED_VADDR + 0x1000 <= WIN32K_ARG_VADDR
);
const _: () = assert!(
    WIN32K_MESSAGE_STAGE_BASE + WIN32K_MESSAGE_STAGE_SLOTS * WIN32K_MESSAGE_STAGE_SLOT_BYTES
        == WIN32K_PAINT_STAGE_BASE
);
const _: () = assert!(WIN32K_PAINT_STAGE_BASE + WIN32K_PAINT_STAGE_SLOTS * WIN32K_PAINT_STAGE_SLOT_BYTES == WIN32K_ARG_VADDR + WIN32K_ARG_FRAMES * 0x1000);
const _: () = assert!(WIN32K_MESSAGE_STAGE_SLOTS <= u64::BITS as u64);
const _: () = assert!(
    WIN32K_MESSAGE_STAGE_OUTPUT_LENGTH_OFFSET
        >= nt_user_callback::DISPATCH_MESSAGE_OUTPUT_BYTES as u64
);
const _: () =
    assert!(WIN32K_MESSAGE_STAGE_OUTPUT_LENGTH_OFFSET + 8 <= WIN32K_MESSAGE_STAGE_SLOT_BYTES);
/// Dedicated cross-address-space LPC request window. Kernel LPC imports execute inside the win32k
/// component, while the isolated LPC broker channel belongs to the executive's CSpace. The
/// component therefore stages one bounded, pointer-free request here and calls the executive pump.
pub const WIN32K_LPC_VADDR: u64 = 0x0000_0100_071C_4000;
pub const WIN32K_LPC_FRAMES: u64 = 1;
pub const WIN32K_LPC_BYTES: usize = (WIN32K_LPC_FRAMES as usize) * 0x1000;
/// Dedicated pointer-free staging for native atom services redirected to a job-private win32k
/// namespace. It cannot share the general argument or LPC windows because either may remain live
/// while a nested hosted syscall is serviced.
pub const WIN32K_JOB_ATOM_VADDR: u64 = WIN32K_LPC_VADDR + WIN32K_LPC_FRAMES * 0x1000;
pub const WIN32K_JOB_ATOM_FRAMES: u64 = 1;
pub const WIN32K_JOB_ATOM_BYTES: usize = (WIN32K_JOB_ATOM_FRAMES as usize) * 0x1000;
pub const WIN32K_JOB_ATOM_PAYLOAD_OFF: u64 = 0x20;
/// Dedicated pointer-free registry staging. Registry imports execute in the win32k component, but
/// the isolated Configuration Manager transport and all CM key leases remain executive-owned.
pub const WIN32K_REGISTRY_VADDR: u64 = WIN32K_JOB_ATOM_VADDR + WIN32K_JOB_ATOM_FRAMES * 0x1000;
pub const WIN32K_REGISTRY_FRAMES: u64 = 16;
pub const WIN32K_REGISTRY_BYTES: usize = (WIN32K_REGISTRY_FRAMES as usize) * 0x1000;
/// Shared, demand-mapped provider arguments. Virtual leases in this band are independent of
/// the fixed bootstrap ARG window and retain their physical pages for the session lifetime.
pub const WIN32K_BULK_ARENA_VADDR: u64 = nt_executive_layout::root::PROVIDER_BULK_ARENA.base;
pub const WIN32K_BULK_ARENA_BYTES: u64 = nt_executive_layout::root::PROVIDER_BULK_ARENA.len;
const _: () = assert!(crate::PRIVATE_VM_LIMIT <= WIN32K_BULK_ARENA_VADDR);
const _: () = assert!(
    WIN32K_BULK_ARENA_VADDR + WIN32K_BULK_ARENA_BYTES <= crate::PE_SCRATCH_VADDR
);
const _: () = assert!(WIN32K_ARG_VADDR + WIN32K_ARG_FRAMES * 0x1000 <= WIN32K_LPC_VADDR);
const _: () =
    assert!(WIN32K_REGISTRY_VADDR + WIN32K_REGISTRY_FRAMES * 0x1000 <= WIN32K_HEAP_VADDR);
/// Kernel-mode KUSER_SHARED_DATA mapping used by win32k's direct `SharedUserData` reads. User
/// processes also see the low 0x7FFE0000 alias; win32k, as a kernel driver, reads the canonical
/// high VA directly (for example TickCount at +0x320).
pub const WIN32K_KUSER_SHARED_DATA_VA: u64 = nt_ntdll_layout::kuser::KERNEL_ALIAS_VA;
/// Executive-only scratch VA, inside the already mapped win32k aux PT, used to initialize the
/// KUSER frame before aliasing it into the win32k component at the canonical high VA.
pub const WIN32K_KUSER_SCRATCH_VA: u64 = WIN32K_AUX_PT_VADDR + 0x1B_0000;

/// The GUI-client-side VA where win32k's session views (the global USER heap, where gpsi, the USER
/// handle table `gHandleTable` and the handle-entry array live, and every desktop heap) are
/// RO-mapped, so the Win32 client stack (user32/gdi32) can read the SHAREDINFO the USERCONNECT's
/// `siClient` pointers name and the desktop objects `ulClientDelta` translates. The window spans
/// the whole session-view band (`win32k_session_views::BYTES`), immediately above the bounded
/// compact DLL arena and below the NLS section (0xA000_0000), inside the shared
/// 0x8000_0000..0xC000_0000 1 GiB PD. Only committed pages are aliased.
pub const CSRSS_W32_SHARED_VA: u64 = 0x0000_0000_9800_0000;

// ★ DIALOG BATCH 3 — CLIENT-GDI HANDLE TABLE. gdi32's client-side validity check indexes
// `GdiSharedHandleTable[handle & 0xffff]` (0x18-byte GDI_TABLE_ENTRY each; ntgdihdl.h). The base
// pointer is `PEB->GdiSharedHandleTable` (PEB+0xf8), copied once by gdi32's `GdiProcessSetup`.
// ReactOS win32k allocates the table from session USER/GDI memory and returns a process-local user
// pointer. Our table is allocated inside the win32k USER heap and exposed through that heap's client
// alias; no separate fixed GDI-table VSpace window is reserved.
/// GDI handle count (ReactOS GDI_HANDLE_COUNT) — the index space of `handle & 0xffff`.
pub const GDI_HANDLE_COUNT: u64 = 0x1_0000;
/// sizeof(GDI_TABLE_ENTRY) on x64 (KernelData 8 + ProcessId/Type union 8 + UserData 8).
pub const GDI_TABLE_ENTRY_SIZE: u64 = 0x18;
/// Maximum accepted mapped section size for the shared GDI table allocation.
pub const GDI_SHARED_TABLE_MAX_BYTES: u64 = 0x0020_0000;
const _: () = assert!(GDI_HANDLE_COUNT * GDI_TABLE_ENTRY_SIZE <= GDI_SHARED_TABLE_MAX_BYTES);

// USERCONNECT / SHAREDINFO x64 field offsets (references/reactos win32ss/include/ntuser.h): a
// USERCONNECT is { ULONG ulVersion; ULONG ulCurrentVersion; DWORD dwDispatchCount; SHAREDINFO
// siClient; } with siClient (8-byte aligned) at +0x10, and SHAREDINFO = { PSERVERINFO psi; PVOID
// aheList; PVOID pDispInfo; ULONG_PTR ulSharedDelta; ... }. NtUserProcessConnect fills these with
// logical client pointers derived from W32Process->HeapMappings; the executive verifies and restates
// those CSRSS_W32_SHARED_VA-relative pointers before copy-out.
pub const UC_SI_PSI: u64 = 0x10; // SHAREDINFO.psi
pub const UC_SI_AHELIST: u64 = 0x18; // SHAREDINFO.aheList
pub const UC_SI_PDISPINFO: u64 = 0x20; // SHAREDINFO.pDispInfo
pub const UC_SI_DELTA: u64 = 0x28; // SHAREDINFO.ulSharedDelta

const POOL_DATA_OFF: u64 = 0x1000;

// shared-page offsets
pub const SH_ENTRY_RVA: u64 = 0x00; // in:  DriverEntry RVA (u64)
pub const SH_VERDICT: u64 = 0x08; // out: verdict bitmask (u32)
pub const SH_DE_STATUS: u64 = 0x10; // out: DriverEntry NTSTATUS (i32)
pub const SH_SSDT_BASE: u64 = 0x18; // out: recorded win32k SSDT base (u64)
pub const SH_SSDT_COUNT: u64 = 0x20; // out: recorded win32k SSDT count (u32)
pub const SH_SSDT_INDEX: u64 = 0x24; // out: recorded SSDT index (u32)
pub const SH_SSDT_ARGUMENT_TABLE: u64 = 0x28; // out: recorded win32k SSPT/KiArgumentTable base (u64)
pub const SH_POOL_USED: u64 = 0x30; // out: pool high-water (u64)
pub const SH_NTUSER_HANDLER: u64 = 0x40; // out: resolved SSDT[0xFA] handler VA (u64)
                                        // Phase 2c dispatch-loop request/reply (executive → win32k, via the shared page). After
                                        // DriverEntry+attach the host enters a persistent loop: it trips the sentinel (ready/done), the
                                        // executive fills these fields + resume-replies, the host resolves the SSN through the registered
                                        // SSDT, invokes the handler in its own context (GS=KPCR/session heap), writes SH_REQ_STATUS, loops.
pub const SH_REQ_SSN: u64 = 0x50; // in:  the win32k SSN (>= 0x1000) to dispatch (u64)
pub const SH_REQ_A0: u64 = 0x58; // in:  handler arg0 (rcx)
pub const SH_REQ_A1: u64 = 0x60; // in:  handler arg1 (rdx)
pub const SH_REQ_A2: u64 = 0x68; // in:  handler arg2 (r8)
pub const SH_REQ_A3: u64 = 0x70; // in:  handler arg3 (r9)
pub const SH_REQ_STATUS: u64 = 0x78; // out: handler return value (u64; low i32 remains NTSTATUS-compatible)
pub const SH_REQ_KIND: u64 = 0x80; // in: request class; SSDT dispatch or executive Ps control
pub const SH_FONT_SIZE: u64 = 0x88; // in:  staged system-font (.ttf) byte size at FONTBUF_VADDR (u32)
                                    // STACK-ARG TAIL for executive-originated win32k SSNs. Real client syscalls pass their caller RSP in
                                    // SH_REQ_CALLER_SP and the component reads the required tail directly from the attached client stack,
                                    // after deriving the exact arity from win32k's registered SSPT/KiArgumentTable.
pub const SH_REQ_A4: u64 = 0x90; // in:  handler arg4 (1st stack arg)
pub const SH_REQ_NARGS: u64 = 0xF0; // in:  total arg count staged in SH_REQ_A4.., or 0 for caller-stack args
pub const SH_EVENT_RECLAIM_PENDING: u64 = 0x100; // executive->provider reclaim work hint
pub const WIN32K_MAX_SERVICE_ARGS: u64 = 16;
pub const WIN32K_STACK_TAIL_ARGS: usize = (WIN32K_MAX_SERVICE_ARGS - 4) as usize;
// Compile-time invariants for the stack-arg-tail region (host-verified at build):
//  - SH_REQ_A4 must sit ABOVE the last register field (SH_FONT_SIZE=0x88) so it never aliases.
//  - The widest SSN is 16 args (SH_REQ_A4 holds args 5..16 = 12 u64 slots = 0x90..0xF0), which must
//    END exactly at SH_REQ_NARGS with no overlap — i.e. NARGS = A4 + 12*8.
const _: () = assert!(SH_REQ_A4 > SH_FONT_SIZE);
const _: () = assert!(SH_REQ_NARGS == SH_REQ_A4 + WIN32K_STACK_TAIL_ARGS as u64 * 8);
const _: () = assert!(
    WIN32K_MAX_SERVICE_ARGS == nt_syscall_abi::service_argument_tail::MAX_SERVICE_ARGUMENTS
);
const _: () = assert!(SH_EVENT_RECLAIM_PENDING + 8 <= SH_SAS_AHELIST);

// The USER handle table (gSharedInfo.aheList) server VA — the executive captures it from the
// USERCONNECT during NtUserProcessConnect and publishes it here so win32k's WM_CREATE callback bridge
// can resolve a HWND → its PWND (handles[(hwnd&0xffff − 0x20)>>1].ptr) to persist WND.dwUserData.
pub const SH_SAS_AHELIST: u64 = 0x110; // in: gSharedInfo.aheList (USER_HANDLE_TABLE) server VA (u64)
                                       // The SAS window's Session pointer (CreateWindowEx lpCreateParams), published by win32k's WM_CREATE
                                       // callback bridge; the executive reads winlogon's `Session->LogonState` (Session+0x118) through it to
                                       // PROVE SASWindowProc → DispatchSAS ran client-side (STATE_INIT→STATE_LOGGED_OFF after the SAS).
pub const SH_SAS_SESSION: u64 = 0x118; // out: winlogon SAS-window Session VA (u64)
                                       // The SAS window's HWND (handle value), published by win32k's WM_CREATE callback bridge. The executive
                                       // uses it to INJECT the 2nd SAS: at STATE_LOGGED_OFF it posts WLX_WM_SAS(WLX_SAS_TYPE_CTRL_ALT_DEL) to
                                       // this HWND via the REAL NtUserPostMessage(0x100e) path (co_IntPostMessage → MsqPostMessage), simulating
                                       // the Ctrl-Alt-Del a headless host can't receive from a keyboard, so winlogon's GetMessage retrieves it →
                                       // client-side SASWindowProc → DispatchSAS → WlxLoggedOutSAS (the msgina logon dialog).
pub const SH_SAS_HWND: u64 = 0x120; // out: winlogon SAS-window HWND (u64)
pub const SH_GDI_TABLE_BASE: u64 = 0x128; // out: coherent hosted GDI handle-table backing (u64)
pub const SH_GDI_TABLE_SIZE: u64 = 0x130; // out: full hosted GDI handle-table byte size (u64)
pub const SH_REQ_PROCESS_ID: u64 = 0x138; // in: routed caller's real Process Manager pid (u64)
pub const SH_REQ_NESTED_CALLBACK: u64 = 0x140; // in: dispatch is nested inside a parked user callback
pub const SH_REQ_CLIENT_PI: u64 = 0x148; // in: executive hosted-process index for this dispatch
pub const SH_REQ_CLIENT_TEB: u64 = 0x150; // in: routed caller's current-thread TEB user VA
pub const SH_REQ_CALLBACK_RETURNED: u64 = 0x158; // in: `callback_resume_flush_word` of the callback this resume returns from, or 0
const _: () = assert!(SH_REQ_CLIENT_TEB + 8 <= SH_REQ_CALLBACK_RETURNED);
const _: () = assert!(SH_REQ_CALLBACK_RETURNED + 8 <= SH_REQ_CALLER_SP);
pub const SH_REQ_CALLER_SP: u64 = 0x160; // in: real syscall-entry RSP when tail args live on the client stack
pub const SH_REQ_THREAD_ID: u64 = 0x168; // in: routed caller's real Process Manager tid (u64)
pub const SH_REQ_EPROCESS: u64 = 0x170; // in: Process Manager's parked EPROCESS body, or 0
pub const SH_REQ_ETHREAD: u64 = 0x178; // in: Process Manager's parked ETHREAD body, or 0
pub const SH_CTX_PROCESS_ID: u64 = 0x180; // out: selected runtime PID
pub const SH_CTX_THREAD_ID: u64 = 0x188; // out: selected runtime TID
pub const SH_CTX_EPROCESS: u64 = 0x190; // out: selected EPROCESS body
pub const SH_CTX_ETHREAD: u64 = 0x198; // out: selected ETHREAD body
pub const SH_CTX_W32PROCESS: u64 = 0x1A0; // out: win32k W32PROCESS parked on EPROCESS, or 0
pub const SH_CTX_W32THREAD: u64 = 0x1A8; // out: win32k W32THREAD parked on ETHREAD, or 0
pub const SH_REQ_PROCESS_ROLE: u64 = 0x1B0; // in: registered hosted-process role code
pub const SH_REQ_TOKEN_AUTH: u64 = 0x1B8; // in: packed primary-token AuthenticationId LUID
pub const SH_REQ_TOKEN_USER_SID_LEN: u64 = 0x1C0; // in: native user SID byte length
pub const SH_REQ_TOKEN_USER_SID_PTR: u64 = 0x1C8; // in: component VA of native user SID bytes
pub const WIN32K_TOKEN_USER_SID_MAX: usize = 68; // SID header + 15 sub-authorities
pub const SH_REQ_GENERATION: u64 = 0x1F8; // in: exact hosted-process identity generation
pub const SH_DISPATCH_RETURN: u64 = 0x1D0; // out: correlated operation provenance, kind committed last
pub const SH_REQ_BATCH_RECORDS: u64 = 0x1F0; // out: packed `GdiBatchFlushReceipt` of this completed dispatch
const _: () = assert!(SH_REQ_TOKEN_USER_SID_PTR + 8 <= SH_DISPATCH_RETURN);
const _: () = assert!(SH_DISPATCH_RETURN + 32 <= SH_REQ_BATCH_RECORDS);
const _: () = assert!(SH_REQ_BATCH_RECORDS + 8 <= SH_REQ_GENERATION);
pub const WIN32K_REQUEST_SSDT: u64 = 0;
pub const WIN32K_REQUEST_PS_PROVIDER: u64 = 1;
pub const WIN32K_REQUEST_SOURCE_PNP_TERMINAL: u64 = 2;
pub const WIN32K_REQUEST_SOURCE_FSD_TERMINAL: u64 = 3;
pub const WIN32K_REQUEST_SOURCE_IOCTL_TERMINAL: u64 = 4;
#[cfg(feature = "source-irp-integration")]
pub const WIN32K_REQUEST_SOURCE_IRP_PROBE: u64 = 5;
/// Ps retirement callouts run under an executive-owned kernel provider activation so a
/// contended provider wait can retain the physical dispatch after its target thread exits.
pub const WIN32K_REQUEST_PS_RETIREMENT: u64 = 6;
/// Executive-authenticated logical user origin. Component admission additionally requires a
/// registered SSDT entry before publishing UserMode to its selected KTHREAD.
pub const WIN32K_REQUEST_USER_ORIGIN: u64 = 1 << 63;
/// The root retained an authenticated hosted logical caller for this Ps provider control.
/// A kernel-origin control has the same request kind but no hosted wait owner.
pub const WIN32K_REQUEST_HOSTED_PS_OWNER: u64 = 1 << 62;
pub const PS_WIN32_PROVIDER_THREAD_EXIT: u64 = 1;
pub const PS_WIN32_PROVIDER_PROCESS_EXIT: u64 = 2;
pub const PS_WIN32_PROVIDER_FINALIZE_PROCESS_OBJECTS: u64 = 3;
pub const PS_WIN32_PROVIDER_PROCESS_CREATE: u64 = 4;
pub const PS_WIN32_PROVIDER_RETAIN_THREAD_CONTEXT: u64 = 1;
const _: () = assert!(SH_SAS_AHELIST > SH_REQ_NARGS);
/// Phase 2A callback rendezvous frame. The fixed, pointer-free ABI occupies the otherwise-unused
/// tail of the existing shared page; both the component stub and executive pump access it here.
pub const SH_USER_CALLBACK: u64 = 0x200;
const _: () = assert!(SH_REQ_TOKEN_USER_SID_PTR + 8 <= SH_USER_CALLBACK);
const _: () = assert!(SH_REQ_GENERATION + 8 <= SH_USER_CALLBACK);
const _: () = assert!(SH_USER_CALLBACK as usize + nt_user_callback::CALLBACK_FRAME_SIZE <= 0x1000);
/// Provider-owned `WIN32_CALLOUTS_FPNS` metadata copied out by `PsEstablishWin32Callouts`. These
/// pointers remain provider VAs and are invoked only by dispatching back into this component.
pub const SH_CALLOUT_TABLE: u64 = 0xFD0;
pub const SH_CALLOUT_PROCESS: u64 = 0xFD8;
pub const SH_CALLOUT_THREAD: u64 = 0xFE0;
pub const SH_CALLOUT_GLOBAL_ATOM: u64 = 0xFE8;
pub const SH_CALLOUT_JOB: u64 = 0xFF0;
pub const SH_CALLOUT_BATCH_FLUSH: u64 = 0xFF8;
const _: () = assert!(
    SH_USER_CALLBACK as usize + nt_user_callback::CALLBACK_FRAME_SIZE <= SH_CALLOUT_TABLE as usize
);
const _: () = assert!(SH_CALLOUT_BATCH_FLUSH + 8 == 0x1000);

pub const HOSTED_PROCESS_ROLE_NONE: u64 = 0;
pub const HOSTED_PROCESS_ROLE_NATIVE_SESSION: u64 = 1;
pub const HOSTED_PROCESS_ROLE_WIN32_SUBSYSTEM: u64 = 2;
pub const HOSTED_PROCESS_ROLE_INTERACTIVE_LOGON: u64 = 3;
pub const HOSTED_PROCESS_ROLE_NONINTERACTIVE_SERVICE: u64 = 4;
pub const HOSTED_PROCESS_ROLE_INTERACTIVE_SHELL_BOOTSTRAP: u64 = 5;
pub const HOSTED_PROCESS_ROLE_INTERACTIVE_SHELL: u64 = 6;
pub const HOSTED_PROCESS_ROLE_SERVICE_CONTROL_MANAGER: u64 = 7;
pub const HOSTED_PROCESS_ROLE_LOCAL_SECURITY_AUTHORITY: u64 = 8;
pub const HOSTED_PROCESS_ROLE_NATIVE_APPLICATION: u64 = 9;
pub const HOSTED_PROCESS_ROLE_APPLICATION: u64 = 10;

/// The registered win32k service metadata published by `KeAddSystemServiceTable`.
///
/// The argument table is a provider VA. The executive may record and log it, but must not dereference
/// it unless that VA is explicitly mapped into the executive. The component-side dispatcher can read
/// it directly in win32k's own VSpace.
pub fn registered_win32k_service_metadata() -> Option<(u64, u32, u64)> {
    unsafe {
        let base = read_volatile((WIN32K_SHARED_VADDR + SH_SSDT_BASE) as *const u64);
        let count = read_volatile((WIN32K_SHARED_VADDR + SH_SSDT_COUNT) as *const u32);
        let index = read_volatile((WIN32K_SHARED_VADDR + SH_SSDT_INDEX) as *const u32);
        let argument_table =
            read_volatile((WIN32K_SHARED_VADDR + SH_SSDT_ARGUMENT_TABLE) as *const u64);
        if base == 0 || count == 0 || argument_table == 0 || index != NT_WIN32K_SERVICE_TABLE_INDEX
        {
            None
        } else {
            Some((base, count, argument_table))
        }
    }
}

fn registered_provider_wait_domain() -> Option<nt_provider_wait::ProviderDomainIdentity> {
    // Static import loading runs in the executive before any Win32k lane has a KPCR. The
    // published control is immutable and identical on every page; only requests/results need
    // a physical-lane selection.
    unsafe {
        read_volatile(
            core::ptr::addr_of!(
                (*(WIN32K_PROVIDER_WAIT_VADDR as *const nt_provider_wait::ProviderWaitSharedPage))
                .control
            ),
        )
        .identity()
    }
}

fn root_heap_arena_identity() -> Option<nt_provider_wait::ProviderArenaIdentity> {
    fixed_provider_arena_identity(PROVIDER_ARENA_ROOT_HEAP_ID)
}

fn fixed_provider_arena_identity(id: u64) -> Option<nt_provider_wait::ProviderArenaIdentity> {
    registered_provider_wait_domain().map(|provider| nt_provider_wait::ProviderArenaIdentity {
        id,
        generation: provider.generation,
    })
}

unsafe fn initialize_provider_allocation_tracking() -> bool {
    let mut guard = ProviderMetadataGuard::acquire();
    if registered_provider_wait_domain().is_none()
        || provider_allocations_unlocked(&mut guard).is_some()
        || (&*core::ptr::addr_of!(WIN32K_SOURCE_IRPS)).is_some()
        || (&*core::ptr::addr_of!(WIN32K_HOSTED_HEAP_ARENAS)).is_some()
    {
        return false;
    }
    *core::ptr::addr_of_mut!(WIN32K_PROVIDER_ALLOCATIONS) =
        Some(nt_provider_wait::ProviderAllocationCatalog::new());
    *core::ptr::addr_of_mut!(WIN32K_SOURCE_IRPS) =
        Some(nt_io_manager::provider_source_irp::ProviderSourceIrpLedger::new());
    *core::ptr::addr_of_mut!(WIN32K_HOSTED_HEAP_ARENAS) = Some(Vec::new());
    if !large_pool::initialize_unlocked(&mut guard) { return false; }
    PROVIDER_ARENA_NEXT_HOSTED_HEAP_ID
        .store(PROVIDER_ARENA_FIRST_HOSTED_HEAP_ID, Ordering::Relaxed);
    true
}

unsafe fn initialize_provider_local_event_tracking() -> bool {
    let Some(provider) = registered_provider_wait_domain() else {
        return false;
    };
    let _metadata = ProviderMetadataGuard::acquire();
    if (&*core::ptr::addr_of!(WIN32K_LOCAL_EVENTS)).is_some()
        || (&*core::ptr::addr_of!(WIN32K_LOCAL_TIMERS)).is_some()
        || (&*core::ptr::addr_of!(WIN32K_STACK_EVENT_ACTIVATIONS)).is_some()
    {
        return false;
    }
    let Ok(events) = nt_provider_wait::ProviderLocalEventCatalog::new(provider) else {
        return false;
    };
    let Ok(timers) = nt_provider_wait::ProviderLocalTimerCatalog::new(provider) else {
        return false;
    };
    let Ok(mut stack_activations) = nt_provider_wait::ProviderStackActivationCatalog::new(
        WIN32K_LANE_CAPACITY + 1,
        WIN32K_STACK_ACTIVATION_DEPTH,
    ) else {
        return false;
    };
    if stack_activations
        .register_lane(
            WIN32K_PRIMARY_STACK_LANE_ID,
            WIN32K_STACK_VADDR,
            WIN32K_STACK_BYTES,
        )
        .is_err()
    {
        return false;
    }
    *core::ptr::addr_of_mut!(WIN32K_LOCAL_EVENTS) = Some(events);
    *core::ptr::addr_of_mut!(WIN32K_LOCAL_TIMERS) = Some(timers);
    if !local_sync::initialize_under_metadata(provider) {
        return false;
    }
    *core::ptr::addr_of_mut!(WIN32K_STACK_EVENT_ACTIVATIONS) = Some(stack_activations);
    (&mut *core::ptr::addr_of_mut!(WIN32K_HOSTED_WAIT_HEADERS)).clear();
    (&mut *core::ptr::addr_of_mut!(WIN32K_CALLOUT_PHASES)).clear();
    *core::ptr::addr_of_mut!(WIN32K_DRIVER_STACK_EVENT_ACTIVATION) = None;
    PROVIDER_LOCAL_EVENT_INITIALIZATIONS.store(0, Ordering::Relaxed);
    PROVIDER_LOCAL_EVENT_FAILED_RETIREMENT.store(0, Ordering::Relaxed);
    true
}

unsafe fn provider_local_events_mut(
) -> Option<&'static mut nt_provider_wait::ProviderLocalEventCatalog> {
    (&mut *core::ptr::addr_of_mut!(WIN32K_LOCAL_EVENTS)).as_mut()
}

unsafe fn provider_local_events(
) -> Option<&'static nt_provider_wait::ProviderLocalEventCatalog> {
    (&*core::ptr::addr_of!(WIN32K_LOCAL_EVENTS)).as_ref()
}

unsafe fn provider_local_timers_mut(
) -> Option<&'static mut nt_provider_wait::ProviderLocalTimerCatalog> {
    (&mut *core::ptr::addr_of_mut!(WIN32K_LOCAL_TIMERS)).as_mut()
}

unsafe fn provider_local_timers(
) -> Option<&'static nt_provider_wait::ProviderLocalTimerCatalog> {
    (&*core::ptr::addr_of!(WIN32K_LOCAL_TIMERS)).as_ref()
}

#[inline(always)]
fn current_stack_pointer() -> u64 {
    let stack_pointer: u64;
    unsafe {
        core::arch::asm!(
            "mov {}, rsp",
            out(reg) stack_pointer,
            options(nomem, nostack, preserves_flags)
        );
    }
    stack_pointer
}

unsafe fn active_provider_stack_event_activation() -> Option<ProviderStackEventActivation> {
    let _metadata = ProviderMetadataGuard::acquire();
    let activations = (&*core::ptr::addr_of!(WIN32K_STACK_EVENT_ACTIVATIONS)).as_ref()?;
    let (binding, _) = activations.resolve(current_stack_pointer(), 1).ok()?;
    activations.active(binding.handle).ok()
}

unsafe fn begin_provider_stack_event_activation(
    dispatch_id: u64,
    owner: Option<nt_provider_wait::ProviderWaitOwner>,
    header: nt_user_callback::CallbackHeader,
) -> Option<ProviderStackEventActivationGuard> {
    let _metadata = ProviderMetadataGuard::acquire();
    let activations = (&mut *core::ptr::addr_of_mut!(WIN32K_STACK_EVENT_ACTIVATIONS)).as_mut()?;
    let activation = if let Some(owner) = owner {
        activations.begin_hosted_for_stack_pointer(current_stack_pointer(), owner)
    } else {
        activations.begin_for_stack_pointer(current_stack_pointer(), dispatch_id)
    }
    .ok()?;
    if let Some(owner) = owner {
        if !retain_hosted_wait_header(activation, owner, header) {
            let _ = activations.finish(activation);
            return None;
        }
    }
    if !crate::win32k_cr8_publication::publish(activation, nt_kernel_exec::PASSIVE_LEVEL) {
        if owner.is_some() { retire_hosted_wait_header(activation); }
        let _ = activations.finish(activation);
        return None;
    }
    Some(ProviderStackEventActivationGuard { activation })
}

unsafe fn hosted_wait_owner_at_dispatch(
    header: nt_user_callback::CallbackHeader,
) -> Result<Option<nt_provider_wait::ProviderWaitOwner>, ()> {
    let sh = WIN32K_SHARED_VADDR;
    let client_pi = read_volatile((sh + SH_REQ_CLIENT_PI) as *const u64);
    let client_tid = read_volatile((sh + SH_REQ_THREAD_ID) as *const u64);
    let generation = read_volatile((sh + SH_REQ_GENERATION) as *const u64);
    if header.magic != nt_user_callback::CALLBACK_MAGIC
        || header.version != nt_user_callback::CALLBACK_VERSION
        || header.kind != nt_user_callback::CALLBACK_KIND_USER_MODE
        || u64::from(header.client_pi) != client_pi
        || header.client_tid != client_tid
    {
        return Err(());
    }
    if generation == 0 && client_tid == 0 && header.client_badge == 0 {
        return Ok(None);
    }
    let provider = registered_provider_wait_domain().ok_or(())?;
    let owner = nt_provider_wait::ProviderWaitOwner {
        provider_domain: provider.domain,
        provider_generation: provider.generation,
        dispatch_id: header.dispatch_id,
        caller: nt_provider_wait::SuspensionCaller::Hosted(
            nt_provider_wait::SuspensionHostedClient {
                client_pi: header.client_pi,
                client_generation: generation,
                client_tid,
                client_badge: header.client_badge,
            },
        ),
    };
    if owner.is_valid() {
        Ok(Some(owner))
    } else {
        Err(())
    }
}

unsafe fn capture_kernel_provider_stack_activation() -> Option<ProviderStackEventActivationGuard> {
    let provider = registered_provider_wait_domain()?;
    // No activation catalog borrow may cross the rendezvous. The root validates its retained
    // caller and physical dispatch before writing the descriptor and replying.
    let (reply_info, status, _, _, _) =
        crate::driver_launch::call_on4_raw(W32_KERNEL_ACTIVATION_LABEL << 12, 0, 0, 0, 0);
    if reply_info != 1 || status != nt_process::STATUS_SUCCESS as u64 {
        return None;
    }
    let page = provider_wait_page_for_current_lane() as *const nt_provider_wait::ProviderWaitSharedPage;
    let descriptor = read_volatile(core::ptr::addr_of!((*page).kernel_activation));
    let _metadata = ProviderMetadataGuard::acquire();
    let activation = (&mut *core::ptr::addr_of_mut!(WIN32K_STACK_EVENT_ACTIVATIONS))
        .as_mut()?
        .begin_kernel_for_stack_pointer(current_stack_pointer(), provider, descriptor)
        .ok()?;
    if !crate::win32k_cr8_publication::publish(activation, nt_kernel_exec::PASSIVE_LEVEL) {
        let _ = (&mut *core::ptr::addr_of_mut!(WIN32K_STACK_EVENT_ACTIVATIONS))
            .as_mut()?.finish(activation);
        return None;
    }
    Some(ProviderStackEventActivationGuard { activation })
}

unsafe fn provider_allocations_unlocked<'a>(
    _guard: &'a mut ProviderMetadataGuard,
) -> Option<&'a mut nt_provider_wait::ProviderAllocationCatalog> {
    (&mut *core::ptr::addr_of_mut!(WIN32K_PROVIDER_ALLOCATIONS)).as_mut()
}

unsafe fn with_provider_allocations<R>(
    f: impl FnOnce(&mut nt_provider_wait::ProviderAllocationCatalog) -> R,
) -> Option<R> {
    let mut guard = ProviderMetadataGuard::acquire();
    Some(f(provider_allocations_unlocked(&mut guard)?))
}

unsafe fn begin_provider_allocation_retirement_locked(
    metadata: &mut ProviderMetadataGuard,
    arena: nt_provider_wait::ProviderArenaIdentity,
    base: u64,
    required: u64,
    native_capacity: Option<u64>,
) -> Option<nt_provider_wait::ProviderAllocationSnapshot> {
    let catalog = provider_allocations_unlocked(metadata)?;
    let allocation = catalog.exact(arena, base).ok()?;
    if allocation.capacity < required
        || native_capacity != Some(allocation.capacity)
        || catalog.validate_retirement(allocation.identity) != Ok(allocation)
        || !validate_provider_allocation_event_retirement(allocation)
        || !validate_provider_allocation_timer_retirement(allocation)
        || !local_sync::validate_backing_retirement(provider_allocation_event_backing(allocation))
    {
        return None;
    }
    (catalog.begin_retirement(allocation.identity) == Ok(allocation)).then_some(allocation)
}

unsafe fn provider_allocation_event_backing(
    allocation: nt_provider_wait::ProviderAllocationSnapshot,
) -> nt_provider_wait::ProviderEventBacking {
    nt_provider_wait::ProviderEventBacking::from_allocation(allocation)
}

unsafe fn provider_allocation_has_local_wait_objects(
    allocation: nt_provider_wait::ProviderAllocationSnapshot,
) -> bool {
    let backing = provider_allocation_event_backing(allocation);
    provider_local_events().is_none_or(|events| events.backing_event_count(backing) != 0)
        || provider_local_timers().is_none_or(|timers| timers.backing_timer_count(backing) != 0)
        || local_sync::backing_count(backing) != 0
}

unsafe fn validate_provider_allocation_event_retirement(
    allocation: nt_provider_wait::ProviderAllocationSnapshot,
) -> bool {
    provider_local_events().is_some_and(|events| {
        events
            .validate_backing_retirement(provider_allocation_event_backing(allocation))
            .is_ok()
    })
}

unsafe fn retire_provider_allocation_events(
    allocation: nt_provider_wait::ProviderAllocationSnapshot,
) -> bool {
    retire_provider_local_events_for_backing(provider_allocation_event_backing(allocation))
}

unsafe fn validate_provider_allocation_timer_retirement(
    allocation: nt_provider_wait::ProviderAllocationSnapshot,
) -> bool {
    provider_local_timers().is_some_and(|timers| {
        timers
            .validate_backing_retirement(provider_allocation_event_backing(allocation))
            .is_ok()
    })
}

unsafe fn retire_provider_allocation_timers(
    allocation: nt_provider_wait::ProviderAllocationSnapshot,
) -> bool {
    retire_provider_local_timers_for_backing(provider_allocation_event_backing(allocation))
}

/// Whether `address..address + length` lies in a provider heap arena: the root heap (paged
/// lookaside fallbacks such as GDI objects, section descriptors) or a section-backed USER or
/// desktop heap. Its blocks are registered in the provider allocation catalog like pool.
unsafe fn provider_heap_arena_contains(address: u64, length: u64) -> bool {
    let Some(end) = address.checked_add(length) else {
        return false;
    };
    let within = |base: u64, bytes: u64| address >= base && end <= base.saturating_add(bytes);
    if within(WIN32K_HEAP_VADDR, WIN32K_HEAP_FRAMES * 0x1000) {
        return true;
    }
    let _metadata = ProviderMetadataGuard::acquire();
    (&*core::ptr::addr_of!(WIN32K_HOSTED_HEAP_ARENAS))
        .as_ref()
        .is_some_and(|arenas| arenas.iter().any(|arena| within(arena.base, arena.bytes)))
}

unsafe fn provider_heap_arena_identity(
    arena_base: u64,
) -> Option<nt_provider_wait::ProviderArenaIdentity> {
    let guard = ProviderMetadataGuard::acquire();
    provider_heap_arena_identity_unlocked(&guard, arena_base)
}

unsafe fn provider_heap_arena_identity_unlocked(
    _guard: &ProviderMetadataGuard,
    arena_base: u64,
) -> Option<nt_provider_wait::ProviderArenaIdentity> {
    if arena_base == WIN32K_HEAP_VADDR {
        return root_heap_arena_identity();
    }
    (&*core::ptr::addr_of!(WIN32K_HOSTED_HEAP_ARENAS))
        .as_ref()?
        .iter()
        .find(|arena| arena.base == arena_base)
        .map(|arena| arena.identity)
}

fn mint_hosted_heap_arena_identity() -> Option<nt_provider_wait::ProviderArenaIdentity> {
    let generation = registered_provider_wait_domain()?.generation;
    loop {
        let id = PROVIDER_ARENA_NEXT_HOSTED_HEAP_ID.load(Ordering::Relaxed);
        let next = id.checked_add(1)?;
        if PROVIDER_ARENA_NEXT_HOSTED_HEAP_ID
            .compare_exchange_weak(id, next, Ordering::Relaxed, Ordering::Relaxed)
            .is_ok()
        {
            return Some(nt_provider_wait::ProviderArenaIdentity { id, generation });
        }
    }
}

/// Register a heap over `[base, base + bytes)` of the Section view `section`, whose first
/// `committed` bytes are committed.
unsafe fn register_hosted_heap_arena_unlocked(
    _guard: &mut ProviderMetadataGuard,
    base: u64,
    bytes: u64,
    committed: u64,
    (section, section_generation): (u64, u64),
) -> bool {
    let Some(arenas) = (&mut *core::ptr::addr_of_mut!(WIN32K_HOSTED_HEAP_ARENAS)).as_mut() else {
        return false;
    };
    if let Some(existing) = arenas.iter().find(|arena| arena.base == base) {
        return existing.bytes == bytes && existing.section == section
            && existing.section_generation == section_generation;
    }
    if arenas.try_reserve(1).is_err() {
        return false;
    }
    let Some(identity) = mint_hosted_heap_arena_identity() else {
        return false;
    };
    arenas.push(HostedHeapArena {
        base,
        bytes,
        committed,
        identity,
        section,
        section_generation,
    });
    true
}

/// The Section that owned these heaps is deleted; its pages are about to be released.
unsafe fn retire_hosted_heap_arenas_of_section(section: u64, section_generation: u64) {
    let _guard = ProviderMetadataGuard::acquire();
    if let Some(arenas) = (&mut *core::ptr::addr_of_mut!(WIN32K_HOSTED_HEAP_ARENAS)).as_mut() {
        arenas.retain(|arena| {
            arena.section != section || arena.section_generation != section_generation
        });
    }
}

pub fn registered_win32k_callouts() -> Option<nt_process::Win32Callouts> {
    unsafe {
        let callouts = nt_process::Win32Callouts {
            table: read_volatile((WIN32K_SHARED_VADDR + SH_CALLOUT_TABLE) as *const u64),
            process_callout: read_volatile(
                (WIN32K_SHARED_VADDR + SH_CALLOUT_PROCESS) as *const u64,
            ),
            thread_callout: read_volatile((WIN32K_SHARED_VADDR + SH_CALLOUT_THREAD) as *const u64),
            global_atom_callout: read_volatile(
                (WIN32K_SHARED_VADDR + SH_CALLOUT_GLOBAL_ATOM) as *const u64,
            ),
            job_callout: read_volatile((WIN32K_SHARED_VADDR + SH_CALLOUT_JOB) as *const u64),
            batch_flush_callout: read_volatile(
                (WIN32K_SHARED_VADDR + SH_CALLOUT_BATCH_FLUSH) as *const u64,
            ),
        };
        if callouts.table == 0
            || callouts.process_callout == 0
            || callouts.thread_callout == 0
            || callouts.job_callout == 0
            || callouts.batch_flush_callout == 0
        {
            None
        } else {
            Some(callouts)
        }
    }
}

/// Component-side lookup of the provider's win32k x64 SSPT/KiArgumentTable arity.
///
/// # Safety
///
/// `argument_table` is the raw pointer win32k registered from its own address space. Call this only
/// while running in the win32k component VSpace, where that pointer is valid.
unsafe fn registered_win32k_provider_argc(ssn: u64) -> Option<u64> {
    let (_base, count, argument_table) = registered_win32k_service_metadata()?;
    let index = ssn.checked_sub(WIN32K_SERVICE_BASE)?;
    if index >= count as u64 {
        return None;
    }
    let argument_byte = read_volatile(argument_table.checked_add(index)? as *const u8);
    Some(u64::from(x64_argument_count_from_sspt_byte(argument_byte)))
}

// verdict bits
pub const V_ENTERED: u32 = 1; // host called into DriverEntry
pub const V_SSDT: u32 = 8; // KeAddSystemServiceTable recorded the win32k table
pub const V_CALLOUT_ENTERED: u32 = 0x80; // invoked win32k's process-create callout
pub const V_CALLOUT_RETURNED: u32 = 0x100; // process-create callout returned (did not fault)
pub const V_NTUSER_RESOLVED: u32 = 0x200; // SSDT resolve(0x10FA) yielded a real win32k handler

/// The win32k NtUser/NtGdi shadow-SSDT base service number (`SSN >= 0x1000` selects the shadow SSDT).
pub const WIN32K_SERVICE_BASE: u64 = 0x1000;
/// `SSN 0x10FA` — the win32k service csrss's user32 client init drives through the connect path
/// (`NtUserProcessConnect`, RVA 0xc2ba0; the marshaled-buffer dispatch). Named for its historical
/// role in the bring-up; NOT `NtUserInitialize` (that is [`SSN_NT_USER_INITIALIZE_REAL`]).
pub const SSN_NT_USER_INITIALIZE: u64 = 0x10FA;
/// `SSN 0x125a` — the real `NtUserInitialize(dwWinVersion, hPowerRequestEvent, hMediaRequestEvent)`
/// (RVA 0xc41a0) winsrv's `UserServerDllInitialization` issues. Its `IntInitWin32PowerManagement`
/// does `ObReferenceObjectByHandle(hPowerRequestEvent, *ExEventObjectType)`; the dispatch loop
/// materializes real typed `Event` objects for the two event-handle args (see `dispatch_loop`).
pub const SSN_NT_USER_INITIALIZE_REAL: u64 = 0x125A;
/// Pinned LiberNT win32u service number used by Explorer during Start-menu dispatch.
pub const SSN_NT_USER_GET_THREAD_DPI_AWARENESS_CONTEXT: u64 = 0x12EE;
/// Pinned LiberNT GDI text extent service with staged client outputs.
pub(crate) const SSN_NT_GDI_GET_TEXT_EXTENT_EX_W: u64 = 0x11D9;

/// A bounded native receipt for the video imports reached by real NtUserInitialize.
/// The shared dispatch identity and attached client distinguish a returned child call
/// from a later, unrelated video request without changing the provider result.
static VIDEO_INIT_IMPORT_TRACES: AtomicU64 = AtomicU64::new(0);
static NTUSER_RETURN_TRACES: AtomicU64 = AtomicU64::new(0);
static DPI_RETURN_TRACES: AtomicU64 = AtomicU64::new(0);

/// Diagnose selected handler returns across nested calls.
/// These identities are observations only; the page and Reply owners remain authoritative.
unsafe fn trace_selected_win32k_return(
    phase: &[u8], ssn: u64, dispatch_id: u64, result: u64,
    owner: Option<nt_user_callback::ProviderPageIdentity>,
    handler_return: bool,
    terminal_page: Option<nt_user_callback::ProviderPageIdentity>,
    published: bool,
) {
    let label = if ssn == SSN_NT_USER_INITIALIZE_REAL {
        // A late physical-page mismatch is the #615 failure being diagnosed. Keep that
        // terminal refusal even after the ordinary successful trace budget is exhausted.
        let failed_terminal = phase == b"terminal" && !published;
        if !failed_terminal
            && NTUSER_RETURN_TRACES.fetch_add(1, Ordering::Relaxed) >= 24
        { return; }
        b"[ntuser-real-return] phase=".as_slice()
    } else if ssn == SSN_NT_USER_GET_THREAD_DPI_AWARENESS_CONTEXT {
        // #612: identify the first lost DPI handler proof before the later
        // observer QueryWindow Busy flood. This is a diagnostic, not authority.
        if DPI_RETURN_TRACES.fetch_add(1, Ordering::Relaxed) >= 24 { return; }
        b"[dpi-awareness-return] phase=".as_slice()
    } else if ssn == SSN_NT_GDI_GET_TEXT_EXTENT_EX_W && phase == b"terminal" {
        static TEXT_EXTENT_PUBLISHED: AtomicU64 = AtomicU64::new(0);
        static TEXT_EXTENT_UNPUBLISHED: AtomicU64 = AtomicU64::new(0);
        let counter = if published { &TEXT_EXTENT_PUBLISHED } else { &TEXT_EXTENT_UNPUBLISHED };
        if counter.fetch_add(1, Ordering::Relaxed) >= 24 {
            return;
        }
        b"[text-extent-return] phase=".as_slice()
    } else {
        return;
    };
    let sh = WIN32K_SHARED_VADDR;
    let frame = (sh + SH_USER_CALLBACK) as *const nt_user_callback::CallbackFrame;
    let current = read_volatile(core::ptr::addr_of!((*frame).header));
    let provider = registered_provider_wait_domain();
    print_str(label); print_str(phase);
    print_str(b" dispatch/ssn/result/owner/handler/terminal/published=");
    for value in [dispatch_id, ssn, result, u64::from(owner.is_some()),
                  u64::from(handler_return), u64::from(terminal_page.is_some()),
                  u64::from(published)] {
        print_str(b"/"); print_win32k_hex64(value);
    }
    print_str(b" original-pi/pid/gen/tid/badge/domain/gen=");
    for value in [owner.map_or(0, |owner| u64::from(owner.client_pi)),
                  owner.map_or(0, |owner| owner.process_id),
                  owner.map_or(0, |owner| owner.process_generation),
                  owner.map_or(0, |owner| owner.thread_id),
                  owner.map_or(0, |owner| owner.client_badge),
                  owner.map_or(0, |owner| owner.provider_domain),
                  owner.map_or(0, |owner| owner.provider_generation)] {
        print_str(b"/"); print_win32k_hex64(value);
    }
    print_str(b" terminal-pi/pid/gen/tid/badge/domain/gen=");
    for value in [terminal_page.map_or(0, |page| u64::from(page.client_pi)),
                  terminal_page.map_or(0, |page| page.process_id),
                  terminal_page.map_or(0, |page| page.process_generation),
                  terminal_page.map_or(0, |page| page.thread_id),
                  terminal_page.map_or(0, |page| page.client_badge),
                  terminal_page.map_or(0, |page| page.provider_domain),
                  terminal_page.map_or(0, |page| page.provider_generation)] {
        print_str(b"/"); print_win32k_hex64(value);
    }
    print_str(b" current-id/ssn/pi/tid/badge/kind/domain/gen=");
    for value in [current.dispatch_id,
                  read_volatile((sh + SH_REQ_SSN) as *const u64),
                  read_volatile((sh + SH_REQ_CLIENT_PI) as *const u64),
                  read_volatile((sh + SH_REQ_THREAD_ID) as *const u64),
                  current.client_badge,
                  read_volatile((sh + SH_REQ_KIND) as *const u64),
                  provider.map_or(0, |provider| provider.domain),
                  provider.map_or(0, |provider| provider.generation)] {
        print_str(b"/"); print_win32k_hex64(value);
    }
    print_str(b"\n");
}
unsafe fn trace_video_init_import(
    phase: &[u8], device: u64, selector: u64, status: u64, information: u64,
) -> bool {
    if read_volatile((WIN32K_SHARED_VADDR + SH_REQ_SSN) as *const u64)
        != SSN_NT_USER_INITIALIZE_REAL
    {
        return false;
    }
    if VIDEO_INIT_IMPORT_TRACES.fetch_add(1, Ordering::Relaxed) >= 256 {
        return false;
    }
    let frame = (WIN32K_SHARED_VADDR + SH_USER_CALLBACK) as *const nt_user_callback::CallbackFrame;
    let dispatch = read_volatile(core::ptr::addr_of!((*frame).header.dispatch_id));
    let ids = current_lane_ids();
    print_str(b"[win32k-init-video] phase="); print_str(phase);
    print_str(b" dispatch/client/pid/tid/device/selector/status/info=");
    for value in [
        dispatch,
        ids.client_pi.load(Ordering::Relaxed),
        ids.process_id.load(Ordering::Relaxed),
        ids.thread_id.load(Ordering::Relaxed),
        device, selector, status, information,
    ] {
        print_str(b"/"); print_hex_u64(value);
    }
    print_str(b"\n");
    true
}
const SSN_GDI_CREATE_COMPATIBLE_BITMAP: u64 = 0x104A;
const SSN_GDI_CREATE_COMPATIBLE_DC: u64 = 0x1054;
const SSN_GDI_CREATE_BITMAP: u64 = 0x106C;
const SSN_GDI_CREATE_DIB_SECTION: u64 = 0x109B;
const SSN_GDI_CREATE_DIBITMAP_INTERNAL: u64 = 0x10A0;
const SSN_GDI_CREATE_PATTERN_BRUSH_INTERNAL: u64 = 0x10B5;
const SSN_GDI_OPEN_DCW: u64 = 0x10DE;
const GDI_HANDLE_TYPE_MASK: u32 = 0x007f_0000;
const GDI_HANDLE_BASETYPE_MASK: u32 = 0x001f_0000;
const GDI_ENTRY_PROCESS_ID_OFF: u64 = 0x08;
const GDI_ENTRY_TYPE_OFF: u64 = 0x0C;
const GDI_ENTRY_USER_DATA_OFF: u64 = 0x10;
const GDI_ENTRY_UPPER_SHIFT: u32 = 16;
const GDI_OBJECT_TYPE_DC: u32 = 0x0001_0000;
const GDI_OBJECT_TYPE_BITMAP: u32 = 0x0005_0000;
const GDI_OBJECT_TYPE_BRUSH: u32 = 0x0010_0000;

/// Fix (B) self-test SSN — a SYNTHETIC dispatch (well outside win32k's real 740-entry SSDT) whose
/// handler deliberately READS an un-demand-paged data page in this component's VSpace. The read
/// FAULTS mid-dispatch; the executive's `win32k_dispatch` fault loop demand-maps the page THROUGH
/// the per-caller reply cap (REPLY_W32 / decode_reply) and resumes us. We then read the (zeroed)
/// page and return [`TEST_FAULT_STATUS`]. A clean round-trip proves the dispatch fault path no
/// longer relies on the single per-TCB `reply_to`, so a nested faulting SSN can't orphan an outer
/// caller's reply.
pub const SSN_TEST_FAULT: u64 = 0x1FFE;
/// Private executive selector for the provider registered in
/// `WIN32_CALLOUTS_FPNS.JobCallout`.
pub const SSN_WIN32_JOB_CALLOUT: u64 = 0x1FFC;
/// Private pointer-free selector for native atom operations against win32k's job-owned namespace.
pub const SSN_WIN32_JOB_ATOM: u64 = 0x1FFB;
/// Private client-context selector for an executive-authorized `UserHandleGrantAccess` request.
/// The public syscall carries an Object Manager job handle which win32k must never interpret.
pub const SSN_WIN32_JOB_USER_HANDLE: u64 = 0x1FFA;
pub const SSN_NT_USER_USER_HANDLE_GRANT_ACCESS: u64 = 0x1293;
pub const SSN_NT_USER_VALIDATE_HANDLE_SECURE: u64 = 0x1294;
pub const WIN32_JOB_ATOM_ADD_NAME: u64 = 0;
pub const WIN32_JOB_ATOM_FIND_NAME: u64 = 1;
pub const WIN32_JOB_ATOM_ADD_INTEGER: u64 = 2;
pub const WIN32_JOB_ATOM_FIND_INTEGER: u64 = 3;
pub const WIN32_JOB_ATOM_DELETE: u64 = 4;
pub const WIN32_JOB_ATOM_QUERY: u64 = 5;
pub const WIN32_JOB_ATOM_LIST: u64 = 6;
/// Un-demand-paged, demand-pageable probe VA: past the win32k image tail (0x06A2_0000, so NOT
/// flagged `in_image`) yet inside the same PD as the image, so the executive maps it with no new
/// page table. Zeroed on first touch.
pub const TEST_FAULT_VA: u64 = 0x0000_0100_06B0_0000;
/// The sentinel NTSTATUS the synthetic handler returns after surviving the fault.
pub const TEST_FAULT_STATUS: i32 = 0x600D_600Du32 as i32;
const WIN32_CALLOUT_BATCH_FLUSH_OFF: u64 = 6 * 8;
const WIN32_CALLOUT_JOB_OFF: u64 = 5 * 8;

/// THREADINFO->ppi offset from the native win32k layout.
const THREADINFO_PPI_OFF: u64 = 0x58;
/// PROCESSINFO->ptiList offset (win32.h: the first PROCESSINFO field after the W32PROCESS prefix).
/// Disasm-confirmed at CreateCallProc RVA 0x4dc92 (`mov r8,[pi+0xd8]` feeding
/// `UserCreateObject(ht, Desktop, pi->ptiList, …)`). Our hosted PROCESSINFO leaves it NULL, so the
/// class call-proc path deref'd a NULL thread (`pti->ppi`, pti+0x58) at RVA 0xfd3fd.
const PROCESSINFO_PTILIST_OFF: u64 = 0xD8;
/// PROCESSINFO->ptiMainThread / ->rpdeskStartup / ->hdeskStartup. These follow `ptiList` in
/// ReactOS' PROCESSINFO layout (`win32ss/user/ntuser/win32.h`). Seeding the startup desktop lets the
/// real IntSetThreadDesktop path skip the debug-only "assign it now" branch that formats
/// `peProcess->ImageFileName` out of our synthetic EPROCESS body.
const PROCESSINFO_PTIMAINTHREAD_OFF: u64 = 0xE0;
const PROCESSINFO_PRPWINSTA_OFF: u64 = 0x220;
const PROCESSINFO_HWINSTA_OFF: u64 = 0x228;
/// `PROCESSINFO.pW32Job`, immediately after `dwLpkEntryPoints` in the NT5/ReactOS layout.
const PROCESSINFO_PW32JOB_OFF: u64 = 0x260;
/// Pinned LiberNT `gAtomTable` cell. `IntAddAtom` loads it through the relocation slot at
/// RVA 0x174390 before calling `RtlAddAtomToAtomTable`. The job namespace wrapper substitutes
/// only for the two global-atom user services and restores it before returning.
const G_ATOM_TABLE_RVA: u64 = 0x23c2a8;
static WIN32K_SESSION_ATOM_TABLE: AtomicU64 = AtomicU64::new(0);
/// The first embedded PROCESSINFO heap entry is the global USER heap. The address of its `Next`
/// chain comes from the pinned LiberNT win32k layout contract in `nt-user-host`.
const W32PROCESS_PEPROCESS_OFF: u64 = 0x00;
const W32PROCESS_FLAGS_OFF: u64 = 0x0C;
const W32PROCESS_W32PID_OFF: u64 = 0x40;
const W32HEAP_MAPPING_NEXT_OFF: u64 = 0x00;
const W32HEAP_MAPPING_KERNEL_OFF: u64 = 0x08;
const W32HEAP_MAPPING_USER_OFF: u64 = 0x10;
const W32HEAP_MAPPING_LIMIT_OFF: u64 = 0x18;
const W32HEAP_MAPPING_COUNT_OFF: u64 = 0x20;
const W32HEAP_MAPPING_SIZE: u64 = 0x28;
const W32PF_CREATEDWINORDC: u32 = 0x0400_0000;
const FIRST_USER_HANDLE: u64 = 0x20;
const LAST_USER_HANDLE: u64 = 0xFFEF;
const USER_HANDLE_ENTRY_SIZE: u64 = 0x18;
const USER_HANDLE_ENTRY_OWNER_OFF: u64 = 0x08;
const USER_HANDLE_ENTRY_TYPE_OFF: u64 = 0x10;
const USER_HANDLE_ENTRY_FLAGS_OFF: u64 = 0x11;
const USER_HANDLE_ENTRY_GENERATION_OFF: u64 = 0x12;
const USER_HANDLE_FLAG_GRANTED: u8 = 0x20;
/// WND->head.pti offset (ntuser.h: THRDESKHEAD at +0).
const WND_HEAD_PTI_OFF: u64 = 0x10;
const WND_EXSTYLE_OFF: u64 = 0x30;
const WND_STYLE_OFF: u64 = 0x34;
const WND_FNID_OFF: u64 = 0x40;
const WND_SPWND_NEXT_OFF: u64 = 0x48;
const WND_SPWND_PREV_OFF: u64 = 0x50;
const WND_SPWND_PARENT_OFF: u64 = 0x58;
const WND_SPWND_CHILD_OFF: u64 = 0x60;
const WND_PCLS_OFF: u64 = 0x98;
const CLS_PDCE_OFF: u64 = 0x18;
const CLS_STYLE_OFF: u64 = 0x54;
const SSN_NT_USER_CALL_ONE_PARAM: u64 = 0x1002;
const SSN_NT_USER_MESSAGE_CALL: u64 = 0x1007;
const SSN_NT_USER_POST_MESSAGE: u64 = 0x100E;
const SSN_NT_USER_UNHOOK_WINDOWS_HOOK_EX: u64 = 0x1070;
const SSN_NT_USER_SET_WINDOWS_HOOK_EX: u64 = 0x108D;
const SSN_NT_USER_SET_WIN_EVENT_HOOK: u64 = 0x1109;
const SSN_NT_USER_UNHOOK_WIN_EVENT: u64 = 0x110A;
const SSN_NT_USER_SET_WINDOW_LONG: u64 = 0x105b;
const SSN_NT_USER_SET_WINDOW_LONG_PTR: u64 = 0x1298;
const SSN_NT_USER_GET_DC: u64 = 0x100a;
const GWLP_WNDPROC_INDEX_U32: u64 = 0xffff_fffc;
const ONEPARAM_ROUTINE_GETKEYBOARDLAYOUT: u64 = 0x28;
const HWND_BROADCAST: u64 = 0xFFFF;
const HWND_TOPMOST: u64 = u64::MAX;
const FNID_MENU: u32 = 0x029C;
const FNID_DESKTOP: u32 = 0x029D;
const FNID_SWITCH: u32 = 0x02A0;
const FNID_SENDMESSAGE: u64 = 0x02B1;
const FNID_SENDMESSAGEFF: u64 = 0x02B2;
const FNID_SENDMESSAGEWTOOPTION: u64 = 0x02B3;
const FNID_BROADCASTSYSTEMMESSAGE: u64 = 0x02B5;
const FNID_SENDNOTIFYMESSAGE: u64 = 0x02B7;
const FNID_SENDMESSAGECALLBACK: u64 = 0x02B8;
const BSM_APPLICATIONS: u32 = 0x0000_0008;
const BSM_ALLDESKTOPS: u32 = 0x0000_0010;
const BSF_QUERY: u32 = 0x0000_0001;
const BSF_IGNORECURRENTTASK: u32 = 0x0000_0002;
const BSF_NOHANG: u32 = 0x0000_0008;
const BSF_POSTMESSAGE: u32 = 0x0000_0010;
const BSF_FORCEIFHUNG: u32 = 0x0000_0020;
const BSF_NOTIMEOUTIFNOTHUNG: u32 = 0x0000_0040;
const SMTO_ABORTIFHUNG: u32 = 0x0000_0002;
const SMTO_NOTIMEOUTIFNOTHUNG: u32 = 0x0000_0008;
const BROADCAST_QUERY_DENY: u64 = 1_112_363_332;
const WM_USER: u32 = 0x0400;
const REGISTERED_MESSAGE_FIRST: u32 = 0xC000;
static WIN32K_EXPLORER_SETWNDPROC_CLIENT_CALLS: AtomicU64 = AtomicU64::new(0);
static WIN32K_WINDOW_EXTRA_PROVIDER_TRACES: AtomicU64 = AtomicU64::new(0);
static WIN32K_GDI_HANDLE_MISMATCH_TRACES: AtomicU64 = AtomicU64::new(0);

/// THREADINFO->rpdesk offset (win32.h: W32THREAD prefix 0x50, then ptl@0x50, ppi@0x58,
/// MessageQueue@0x60, KeyboardLayout@0x68, pcti@0x70, **rpdesk@0x78**, pDeskInfo@0x80). The thread's
/// currently-assigned DESKTOP object — `IntSetThreadDesktop` sets it (desktop.c:3428).
const THREADINFO_RPDESK_OFF: u64 = 0x78;
const THREADINFO_MESSAGE_QUEUE_OFF: u64 = 0x60;
const THREADINFO_KEYBOARD_LAYOUT_OFF: u64 = 0x68;
/// THREADINFO->pDeskInfo offset (win32.h, immediately after rpdesk). The DESKTOPINFO of the thread's
/// assigned desktop — `IntSetThreadDesktop` copies it from `rpdesk->pDeskInfo` (desktop.c:3430).
///
/// CORRECTION (BATCH 43, disasm + subagent verified): the `NtUserGetClassInfo` (0x10bd) fault at
/// executive-RVA 0x4f5e3 is NOT `pti->pDeskInfo`. Resolving the ImageBase offset (objdump VMA =
/// executive-RVA + 0x10000; win32k.sys ImageBase == 0x10000), RVA 0x4f5e3 disassembles to
/// `mov rax,[rsp+0x40]; mov rcx,[rax+0x80]; call RtlAllocateHeap` = the inlined `DesktopHeapAlloc`,
/// where `rax` is a **DESKTOP** (NULL) and `[rax+0x80]` is `DESKTOP.pheapDesktop` (see
/// [`DESKTOP_PHEAP_OFF`]) — the two just happen to collide at +0x80. The real fix is a non-NULL
/// `pti->rpdesk` (a DESKTOP with a non-NULL pheapDesktop), which the class call-proc path
/// (`UserGetCPD`, callproc.c:139) falls back to when the class has `rpdeskParent==NULL`.
const THREADINFO_PDESKINFO_OFF: u64 = 0x80;
/// THREADINFO->pClientInfo offset (win32.h, after pDeskInfo). `IntSetThreadDesktop` also updates the
/// client-side `pci->pDeskInfo` (desktop.c:3434) from this.
const THREADINFO_PCLIENTINFO_OFF: u64 = 0x88;
const THREADINFO_PCTI_OFF: u64 = 0x70;
const CLIENTTHREADINFO_SIZE: u64 = 0x20;
const CLIENTINFO_PDESKINFO_OFF: u64 = 0x20;
const CLIENTINFO_ULCLIENTDELTA_OFF: u64 = 0x28;
const CLIENTINFO_PCLIENTTHREADINFO_OFF: u64 = 0x60;
/// KL layout and CLIENTINFO.{hKL,CodePage}. ReactOS' `tagKL` starts with `HEAD` (16 bytes on x64),
/// then the pklNext/pklPrev ring, flags, hkl, spkf, font sigs/base charset, and CodePage.
const KL_PKL_PREV_OFF: u64 = 0x18;
const KL_FLAGS_OFF: u64 = 0x20;
const KL_HKL_OFF: u64 = 0x28;
const KL_CODEPAGE_OFF: u64 = 0x40;
const KL_UNLOAD: u32 = 0x2000_0000;
const WIN32K_KL_WALK_LIMIT: usize = 64;
const CLIENTINFO_HKL_OFF: u64 = 0x90;
const CLIENTINFO_CODEPAGE_OFF: u64 = 0x98;
/// USER_MESSAGE_QUEUE offsets used by ReactOS `MsqInitializeMessageQueue`.
const USER_MESSAGE_QUEUE_PTI_MOUSE_OFF: u64 = 0x28;
const USER_MESSAGE_QUEUE_PTI_KEYBOARD_OFF: u64 = 0x30;
const USER_MESSAGE_QUEUE_HARDWARE_MESSAGES_OFF: u64 = 0x38;
const USER_MESSAGE_QUEUE_CTHREADS_OFF: u64 = 0xB0;
const SSN_NT_USER_LOAD_KEYBOARD_LAYOUT_EX: u64 = 0x125c;
static WIN32K_DEFAULT_KEYBOARD_LAYOUT: AtomicU64 = AtomicU64::new(0);
static WIN32K_KEYBOARD_LAYOUT_OBSERVES: AtomicU64 = AtomicU64::new(0);
static WIN32K_KEYBOARD_LAYOUT_BINDINGS: AtomicU64 = AtomicU64::new(0);

/// Pinned LiberNT `gpdeskInputDesktop`, stored by `NtUserSwitchDesktop` at VMA 0x63aef.
pub const GPDESK_INPUT_DESKTOP_RVA: u64 = 0x23ae70;

/// Pinned LiberNT `gspklBaseLayout` (`kbdlayout.c:22`), loaded through the relocation slot at
/// RVA 0x17c010 by the native IME keyboard-layout traversal.
pub const GSPKL_BASE_LAYOUT_RVA: u64 = 0x23b9f8;

/// Pinned LiberNT `NrGuiAppsRunning` (guicheck.c:17), the lazy graphics gate. `co_AddGuiApp`
/// updates this cell at VMA 0x6d289 and initializes graphics on the 0-to-1 transition.
pub const NR_GUI_APPS_RUNNING_RVA: u64 = 0x23b8a0;
/// Pinned LiberNT `gpmdev`, the active MDEV pointer. Its address is loaded from the relocation
/// slot at RVA 0x16ae58 by `co_IntInitializeDesktopGraphics` before the native PDEV call.
pub const GPMDEV_RVA: u64 = 0x1b7168;
/// Pinned LiberNT `PDEVOBJ_lChangeDisplaySettings` entry, called by
/// `co_IntInitializeDesktopGraphics` at RVA 0xba8cb to create the real display PDEV.
pub const PDEVOBJ_L_CHANGE_DISPLAY_SETTINGS_RVA: u64 = 0x1b790;

/// SSN NtUserSwitchDesktop — SSDT idx 0x288 (== `WIN32K_SERVICE_BASE + 0x288`).
pub const SSN_NT_USER_SWITCH_DESKTOP: u64 = 0x1288;
/// SSN NtUserSetProcessWindowStation — win32k's real PROCESSINFO/EPROCESS station association.
pub const SSN_NT_USER_SET_PROCESS_WINDOW_STATION: u64 = 0x10ac;

pub const DESKTOP_HSECTION_OFF: u64 = 0x78;
/// DESKTOP.pheapDesktop offset (`desktop.h` `struct _DESKTOP`: dwSessionId@0, pDeskInfo@8,
/// ListEntry@0x10, rpwinstaParent@0x20, ..., hsectionDesktop@0x78, **pheapDesktop@0x80**). The
/// per-desktop USER heap handle `DesktopHeapAlloc → RtlAllocateHeap(pdesk->pheapDesktop, ...)` uses
/// (callproc.c CreateCallProc / object.c AllocDeskProcObject). A NULL here is the REAL cr2=0x80 fault
/// at win32k RVA 0x4f5e3 (`mov rax,[rsp+0x40]=pdesk; mov rcx,[rax+0x80]=pheapDesktop; call
/// RtlAllocateHeap`). Matches `nt_object_manager::win32k_ob::desktop` (pheapDesktop@0x80).
pub const DESKTOP_PHEAP_OFF: u64 = 0x80;

const DESKTOPINFO_MIN_ALLOC: u64 = 0x158;

/// SSN of NtUserCreateDesktop (WIN32K_SERVICE_BASE 0x1000 + SSDT idx 0x22d). When a hosted client
/// (winlogon) drives its own CreateWindowStation→CreateDesktop→SwitchDesktop chain, its
/// naturally-created DESKTOP objects come through the routed `dispatch_ssn` path; Ob creation now
/// populates `pdesk->rpwinstaParent` and the section-backed desktop heap before the handle is returned.
pub const SSN_NT_USER_CREATE_DESKTOP: u64 = 0x122d;

/// The IPC message label the dispatch loop uses when it `seL4_Call`s the executive to signal
/// ready/done. win32k is NOT a hosted TCB (its trampolines issue real seL4 syscalls for serial), so
/// the dispatch loop uses a genuine `seL4_Call` on its fault-endpoint cap ([`crate::CT_FAULT`]) —
/// a normal, resumable IPC (send + block for the reply), not a fault. The executive receives faults
/// AND these Calls on the same endpoint and tells them apart by the message label: fault labels are
/// small (VMFault=6, UnknownSyscall=2, …), so this distinctive value never collides.
pub const W32_DISPATCH_LABEL: u64 = 0x770;
/// A component-side `KeUserModeCallback` request issued while the outer 0x770 dispatch is active.
pub const W32_USER_CALLBACK_LABEL: u64 = 0x772;
/// Plain Send/Recv continuation signal for a component callback trampoline. Unlike the former
/// synchronous callback Call reply, this leaves the sole win32k TCB runnable as a nested-dispatch
/// receiver while the user callback executes.
pub const W32_USER_CALLBACK_RESUME_LABEL: u64 = 0x773;
/// A component-side `ZwSetSystemInformation(SystemLoadGdiDriverInformation)` request. The trampoline
/// cannot do executive-owned filesystem/capability work in win32k's VSpace, so it sends the bounded
/// driver leaf through the shared page and waits while the executive performs the real load.
pub const W32_GDI_LOAD_LABEL: u64 = 0x774;
/// A component-side kernel LPC request. Broker capabilities stay executive-owned; the component
/// passes only an operation, an opaque broker handle, and a bounded native PORT_MESSAGE frame.
pub const W32_LPC_LABEL: u64 = 0x776;
/// A component-side registry request. The component stages bounded ASCII path/value bytes and the
/// executive performs the operation through Configuration Manager using an opaque leased handle.
pub const W32_REGISTRY_LABEL: u64 = 0x777;
/// Pointer-free Event object ownership requests. The component passes only scalar process handles,
/// generation-protected ids, and provider-body projections; the executive owns canonical identity.
pub const W32_EVENT_LABEL: u64 = 0x778;
/// Provider dispatcher wait request. Root may answer immediately or retain the component Call while
/// its native client continuation is parked.
pub const W32_PROVIDER_WAIT_LABEL: u64 = 0x779;
/// Request tag returned on the retained component Call after the exact wait is selected, times out,
/// or is cancelled. The correlated status lives in the dedicated provider-wait result frame.
pub const W32_PROVIDER_WAIT_RESUME_LABEL: u64 = 0x77A;
pub const W32_LPC_WAIT_LABEL: u64 = 0x77B;
pub const W32_LPC_WAIT_RESUME_LABEL: u64 = 0x77C;
/// Scalar Ps state queries and mutations. Stable EPROCESS/ETHREAD projections cross the component
/// boundary; the executive-owned Process Manager remains the sole mutable state owner.
pub const W32_PS_LABEL: u64 = 0x77D;
pub const W32_PS_OP_QUERY_PROCESS: u64 = 1;
pub const W32_PS_OP_QUERY_THREAD: u64 = 2;
pub const W32_PS_OP_SET_THREAD_PRIORITY: u64 = 3;
pub const W32_PS_OP_LOOKUP_PROCESS: u64 = 4;
pub const W32_PS_OP_LOOKUP_THREAD: u64 = 5;
pub const W32_PS_OP_RETAIN_POINTER: u64 = 6;
pub const W32_PS_OP_RELEASE_POINTER: u64 = 7;
pub const W32_PS_OP_YIELD_EXECUTION: u64 = 8;
pub const W32_PS_OP_QUERY_OBJECT_KIND: u64 = 9;
pub const W32_PS_OP_SET_OBJECT_HANDLE_FLAGS: u64 = 10;
pub const W32_PS_OP_QUERY_OBJECT_HANDLE_FLAGS: u64 = 11;
pub const W32_PS_OP_QUERY_WOW64_PROCESS: u64 = 12;
pub const W32_PS_OP_QUERY_PROCESS_JOB: u64 = 13;
pub const W32_PS_OP_QUERY_JOB_UI_RESTRICTIONS: u64 = 14;
pub const W32_PS_OP_QUERY_MITIGATION_FLAGS: u64 = 15;
pub const W32_PS_OP_QUERY_PROCESS_PEB: u64 = 16;
pub const W32_PS_OP_QUERY_PROCESS_PEB32: u64 = 17;
pub const W32_PS_OP_QUERY_PROCESS_SEQUENCE: u64 = 18;
pub const W32_PS_OP_QUERY_PROCESS_PRIORITY_CLASS: u64 = 19;
pub const W32_PS_OP_SET_PROCESS_PRIORITY_CLASS: u64 = 20;
pub const W32_PS_OP_QUERY_PROCESS_SESSION_ID_EX: u64 = 21;
pub const W32_PS_OP_SET_PROCESS_PRIORITY_BY_CLASS: u64 = 22;
pub const W32_PS_OP_WAIT_THREAD_IDENTITY: u64 = 23;
pub const W32_PS_OP_RELEASE_THREAD_WAIT: u64 = 24;
/// Bounded global-atom requests. The executive owns the one native atom table; win32k stages only
/// explicit-length UTF-16 input and receives the resulting 16-bit atom.
pub const W32_ATOM_LABEL: u64 = 0x77E;
pub const W32_ATOM_OP_ADD_NAME: u64 = 1;
pub const W32_ATOM_OP_ADD_INTEGER: u64 = 2;
/// Mm imports acting on the attached client: `ZwAllocateVirtualMemory`, `ZwFreeVirtualMemory`
/// and `MmSecureVirtualMemory` leases. The executive owns the client's VADs and the opaque lease;
/// win32k receives no mutable MM state or raw executive pointer
/// ([`nt_io_manager::win32k_virtual_memory_wire`]).
pub const W32_MM_LABEL: u64 = 0x77F;
pub const W32_MM_QUERY_PAGE_LABEL: u64 = 0x785;
pub const W32_DEVICE_PROPERTY_LABEL: u64 = 0x780;
pub const W32_DEVICE_INTERFACES_LABEL: u64 = 0x784;
pub const W32_DEVICE_POINTER_LABEL: u64 = 0x781;
/// Pointer-free staged Object Manager directory requests.
pub const W32_DIRECTORY_LABEL: u64 = 0x782;
/// Exact-job retained security subject for win32k Object Manager parse work.
pub const W32_SUBJECT_LABEL: u64 = 0x783;
pub const W32_FILE_CLOSE_LABEL: u64 = 0x790;
pub const W32_FILE_CREATE_LABEL: u64 = 0x791;
pub const W32_FILE_QUERY_LABEL: u64 = 0x792;
pub const W32_FILE_OBJECT_LABEL: u64 = 0x793;
pub const W32_FILE_CANCEL_LABEL: u64 = 0x794;
pub const W32_FILE_QUERY_DELIVERED_LABEL: u64 = 0x795;
pub const W32_FILE_READ_LABEL: u64 = 0x796;
pub const W32_FILE_READ_COMPLETION_LABEL: u64 = 0x797;
pub const W32_FILE_READ_RELEASE_LABEL: u64 = 0x798;
pub const W32_FILE_IOCTL_LABEL: u64 = 0x799;
pub const W32_FILE_IOCTL_COMPLETION_LABEL: u64 = 0x79a;
pub const W32_FILE_IOCTL_RELEASE_LABEL: u64 = 0x79b;
pub const W32_SOURCE_IOCTL_LABEL: u64 = 0x7a0;
pub const W32_GUI_CLIENT_INFO_LABEL: u64 = 0x7a3;
pub const W32_PROCESS_ATTACH_LABEL: u64 = 0x7a4;
pub const W32_SOURCE_PNP_LABEL: u64 = 0x7a5;
pub const W32_SOURCE_FSD_LABEL: u64 = 0x7a8;
pub const W32_SOURCE_ARMED_LABEL: u64 = 0x7aa;
/// Win32k's trusted RtlSetActiveConsoleId request to the executive KUSER owner.
pub const W32_ACTIVE_CONSOLE_LABEL: u64 = 0x7ab;
pub const W32_PROCESS_QUERY_LABEL: u64 = 0x7ac;
/// Native frame-chain capture under the exact paused win32k physical lane.
pub const W32_FRAME_CHAIN_LABEL: u64 = 0x7ad;
pub const W32_LARGE_POOL_RETIRE_LABEL: u64 = 0x7ae;
/// Process-owned USER object handles: publish, look up, close, search and the root's ledger
/// of copied and removed handles ([`nt_user_host::user_object_handle_wire`]).
pub const W32_USER_OBJECT_LABEL: u64 = 0x7af;
/// Reserve, commit and release reserve-only session views ([`session_view`]).
pub const W32_SESSION_VIEW_LABEL: u64 = 0x7b0;
/// A routed WDDM bridge slot: `(slot, entry rsp)` -> `(status, provider result)` ([`wddm_bridge`]).
pub const W32_WDDM_BRIDGE_LABEL: u64 = 0x7b1;
pub const W32_ATTACH_PLAIN: u64 = 1;
pub const W32_ATTACH_DETACH: u64 = 2;
pub const W32_ATTACH_STACK: u64 = 3;
pub const W32_ATTACH_UNSTACK: u64 = 4;
pub const W32_GUI_CLIENT_INFO_PACKET_MAGIC: u64 = 0x5743_494e_464f_3031;

/// One synchronous provider-owned copyout. All members are scalar claims; the executive checks
/// them against the retained physical dispatch and canonical Ps identities before TEB writes.
#[repr(C)]
#[derive(Clone, Copy)]
pub(crate) struct Win32kGuiClientInfoPacket {
    pub magic: u64,
    pub dispatch_id: u64,
    pub client_pi: u64,
    pub process_id: u64,
    pub process_generation: u64,
    pub thread_id: u64,
    pub thread_info: u64,
    pub server_base: u64,
    pub client_base: u64,
    pub mapping_bytes: u64,
    pub server_deskinfo: u64,
    pub server_client_thread_info: u64,
    pub mapped_delta: u64,
    pub keyboard_present: u64,
    pub keyboard_hkl: u64,
    pub keyboard_codepage: u64,
}
pub const W32_SECTION_CLOSE_LABEL: u64 = 0x79c;
pub const W32_SECTION_CREATE_LABEL: u64 = 0x79d;
pub const W32_SECTION_MAP_LABEL: u64 = 0x79e;
pub const W32_SECTION_UNMAP_LABEL: u64 = 0x79f;
pub const W32_FILE_OBJECT_REFERENCE_HANDLE: u64 = 1;
pub const W32_FILE_OBJECT_REFERENCE_POINTER: u64 = 2;
pub const W32_FILE_OBJECT_DEREFERENCE_POINTER: u64 = 3;
pub const W32_FILE_OBJECT_RELATED_DEVICE: u64 = 4;
pub const W32_FILE_OBJECT_WAIT_IDENTITY: u64 = 5;
pub const W32_FILE_OBJECT_DEVICE_NAME: u64 = 6;
pub const W32_FILE_OBJECT_RELEASE_WAIT: u64 = 7;
/// Root-authenticated kernel activation handoff before entering provider code.
pub const W32_KERNEL_ACTIVATION_LABEL: u64 = 0x78E;
pub const W32_EVENT_OP_CREATE: u64 = 1;
pub const W32_EVENT_OP_CREATE_NAMED: u64 = 40;
pub const W32_EVENT_OP_REFERENCE: u64 = 2;
pub const W32_EVENT_OP_CLOSE: u64 = 3;
pub const W32_EVENT_OP_DEREFERENCE: u64 = 4;
pub const W32_EVENT_OP_DRAIN_RECLAIM: u64 = 5;
pub const W32_EVENT_OP_ACK_RECLAIM: u64 = 6;
pub const W32_EVENT_OP_RETAIN_POINTER: u64 = 7;
pub const W32_EVENT_OP_SET: u64 = 8;
pub const W32_EVENT_OP_RESET: u64 = 9;
pub const W32_EVENT_OP_CLEAR: u64 = 10;
pub const W32_EVENT_OP_PULSE: u64 = 11;
pub const W32_EVENT_OP_READ: u64 = 12;
pub const W32_EVENT_OP_PUBLISH_LOCAL: u64 = nt_user_host::provider_local_event_request::PUBLISH;
pub const W32_EVENT_OP_RETIRE_LOCAL: u64 = nt_user_host::provider_local_event_request::RETIRE;
pub const W32_EVENT_OP_ACK_LOCAL_RETIREMENT: u64 =
    nt_user_host::provider_local_event_request::ACK_RETIREMENT;
pub const W32_EVENT_OP_SET_LOCAL: u64 = nt_user_host::provider_local_event_request::SET;
pub const W32_EVENT_OP_RESET_LOCAL: u64 = nt_user_host::provider_local_event_request::RESET;
pub const W32_EVENT_OP_CLEAR_LOCAL: u64 = nt_user_host::provider_local_event_request::CLEAR;
pub const W32_EVENT_OP_PULSE_LOCAL: u64 = nt_user_host::provider_local_event_request::PULSE;
pub const W32_EVENT_OP_READ_LOCAL: u64 = nt_user_host::provider_local_event_request::READ;
pub const W32_TIMER_OP_PUBLISH_LOCAL: u64 = 21;
pub const W32_TIMER_OP_RETIRE_LOCAL: u64 = 22;
pub const W32_TIMER_OP_ACK_LOCAL_RETIREMENT: u64 = 23;
pub const W32_TIMER_OP_SET_LOCAL: u64 = 24;
pub const W32_TIMER_OP_CANCEL_LOCAL: u64 = 25;
pub const W32_TIMER_OP_READ_LOCAL: u64 = 26;
pub const W32_SYNC_OP_PUBLISH: u64 = 31;
pub const W32_SYNC_OP_RELEASE_SEMAPHORE: u64 = 32;
pub const W32_SYNC_OP_RELEASE_MUTANT: u64 = 33;
pub const W32_SYNC_OP_RETIRE: u64 = 34;
pub const W32_SYNC_OP_ACK_RETIREMENT: u64 = 35;
pub const W32_SYNC_OP_QUERY: u64 = 36;

static mut WIN32K_EVENT_PROJECTIONS: nt_kernel_exec::ProviderEventProjectionCatalog =
    nt_kernel_exec::ProviderEventProjectionCatalog::new();
static mut WIN32K_LPC_PORT_REFERENCES: nt_object_manager::win32k_ob::ExternalObjectReferenceTable =
    nt_object_manager::win32k_ob::ExternalObjectReferenceTable::new();

fn provider_event_projection_contains(body: u64) -> bool {
    let _metadata = ProviderMetadataGuard::acquire();
    unsafe { (&*core::ptr::addr_of!(WIN32K_EVENT_PROJECTIONS)).contains(body) }
}

unsafe fn provider_event_projection_reserve() -> bool {
    let _metadata = ProviderMetadataGuard::acquire();
    (&mut *core::ptr::addr_of_mut!(WIN32K_EVENT_PROJECTIONS))
        .reserve_one()
        .is_ok()
}

unsafe fn provider_event_projection_register_reserved(body: u64, raw_id: u64) -> bool {
    let _metadata = ProviderMetadataGuard::acquire();
    (&mut *core::ptr::addr_of_mut!(WIN32K_EVENT_PROJECTIONS))
        .register_reserved(
            body,
            nt_kernel_exec::EventObjectId(nt_types::ObjectId(raw_id)),
        )
        .is_ok()
}

unsafe fn provider_event_projection_begin_reclaim(
    body: u64,
    raw_id: u64,
) -> Result<nt_kernel_exec::ProviderEventProjectionReclaim, nt_kernel_exec::ProviderEventProjectionError> {
    let _metadata = ProviderMetadataGuard::acquire();
    (&mut *core::ptr::addr_of_mut!(WIN32K_EVENT_PROJECTIONS))
        .begin_reclaim(body, nt_kernel_exec::EventObjectId(nt_types::ObjectId(raw_id)))
}

const LPC_SERVICE_PORT_HANDLE: u64 = 0x00;
const LPC_SERVICE_OPERATION: u64 = 0x08;
pub(crate) const LPC_SERVICE_STATUS: u64 = 0x0c;
pub(crate) const LPC_SERVICE_MESSAGE_LEN: u64 = 0x10;
const LPC_SERVICE_RESULT: u64 = 0x18;
pub(crate) const LPC_WAIT_REQUEST_GENERATION: u64 = 0x20;
pub(crate) const LPC_WAIT_RESULT_GENERATION: u64 = 0x28;
pub(crate) const LPC_WAIT_CLIENT_PROCESS: u64 = 0x30;
pub(crate) const LPC_WAIT_CLIENT_THREAD: u64 = 0x38;
pub(crate) const LPC_WAIT_MESSAGE_ID: u64 = 0x40;
const LPC_SERVICE_CLIENT_PI: u64 = 0x48;
const LPC_SERVICE_CLIENT_GENERATION: u64 = 0x50;
pub(crate) const LPC_SERVICE_MESSAGE: u64 = 0x100;
const LPC_SERVICE_QUERY_HANDLE: u32 = 1;
const LPC_SERVICE_RETAIN_PORT: u32 = 2;
const LPC_SERVICE_RELEASE_PORT: u32 = 3;
const LPC_SERVICE_RETAINED_REQUEST_PORT: u32 = 4;
const LPC_SERVICE_MESSAGE_CAP: usize = nt_lpc_abi::PORT_MESSAGE_MAX_LEN;
const PORT_MESSAGE_CLIENT_PROCESS_OFFSET: usize = 8;
const PORT_MESSAGE_CLIENT_THREAD_OFFSET: usize = 16;
const _: () = assert!(LPC_SERVICE_MESSAGE as usize + LPC_SERVICE_MESSAGE_CAP <= WIN32K_LPC_BYTES);

// --- pool allocator (host-side; the trampolines run in the component) ------------------------
//
// The main provider arena uses the same checked header/free-list machinery as the hosted RTL heaps
// below. Direct component allocations request explicit zeroing; ExAllocatePool* retains native
// nonzeroing semantics. This distinction prevents stale host object state without turning provider
// pool reuse into an implicit success fallback.

pub type ProviderPoolCensus = shared_pool::PoolCensus;

struct ProviderPoolMemory;

struct CursorAliasMemory;

impl shared_pool::PoolMemory for CursorAliasMemory {
    fn len(&self) -> u64 { WIN32K_CURSOR_ALIAS_BYTES }

    fn read_u64(&self, offset: u64) -> Option<u64> {
        if offset.checked_add(8)? > self.len() || offset & 7 != 0 { return None; }
        Some(unsafe { read_volatile((WIN32K_CURSOR_ALIAS_VADDR + offset) as *const u64) })
    }

    fn write_u64(&mut self, offset: u64, value: u64) -> bool {
        if offset.checked_add(8).is_none_or(|end| end > self.len()) || offset & 7 != 0 { return false; }
        unsafe { write_volatile((WIN32K_CURSOR_ALIAS_VADDR + offset) as *mut u64, value) };
        true
    }

    fn zero(&mut self, offset: u64, len: u64) -> bool {
        if offset.checked_add(len).is_none_or(|end| end > self.len()) { return false; }
        unsafe { core::ptr::write_bytes((WIN32K_CURSOR_ALIAS_VADDR + offset) as *mut u8, 0, len as usize) };
        true
    }
}

fn cursor_alias_window() -> nt_kernel_exec::provider_kernel_alias::KernelAliasWindow {
    nt_kernel_exec::provider_kernel_alias::KernelAliasWindow::new(
        WIN32K_CURSOR_ALIAS_VADDR,
        WIN32K_CURSOR_ALIAS_BYTES,
        nt_compat_exports::memory::MM_USER_PROBE_ADDRESS,
    ).expect("cursor alias VA must be kernel-classified and canonical")
}

pub(crate) fn is_reserved_cursor_alias_page(page: u64) -> bool {
    cursor_alias_window().contains_page(page)
}

struct CursorAliasLockGuard;

impl Drop for CursorAliasLockGuard {
    fn drop(&mut self) {
        unsafe { (&*((WIN32K_CURSOR_ALIAS_VADDR + shared_pool::LOCK_OFFSET) as *const AtomicU64))
            .store(0, Ordering::Release) }
    }
}

unsafe fn cursor_alias_lock() -> Option<CursorAliasLockGuard> {
    let magic = &*((WIN32K_CURSOR_ALIAS_VADDR + shared_pool::MAGIC_OFFSET) as *const AtomicU64);
    if magic.load(Ordering::Acquire) != shared_pool::MAGIC { return None; }
    let lock = &*((WIN32K_CURSOR_ALIAS_VADDR + shared_pool::LOCK_OFFSET) as *const AtomicU64);
    let mut poll = LockPoll::new(b"cursor-alias-pool");
    while lock.compare_exchange_weak(0, 1, Ordering::Acquire, Ordering::Relaxed).is_err() {
        poll.yield_once();
    }
    Some(CursorAliasLockGuard)
}

unsafe fn cursor_alias_alloc(size: u64) -> u64 {
    let Some(_guard) = cursor_alias_lock() else { return 0; };
    cursor_alias_window().allocate(&mut CursorAliasMemory, size).map_or(0, |allocation| allocation.address)
}

unsafe fn cursor_alias_free(address: u64) -> bool {
    let Some(_guard) = cursor_alias_lock() else { return false; };
    cursor_alias_window().free(&mut CursorAliasMemory, address).is_ok()
}

unsafe fn initialize_cursor_alias_pool() -> bool {
    let magic = &*((WIN32K_CURSOR_ALIAS_VADDR + shared_pool::MAGIC_OFFSET) as *const AtomicU64);
    if magic.load(Ordering::Relaxed) != 0 { return false; }
    if cursor_alias_window().initialize(&mut CursorAliasMemory).is_err() { return false; }
    magic.store(shared_pool::MAGIC, Ordering::Release);
    true
}

impl shared_pool::PoolMemory for ProviderPoolMemory {
    fn len(&self) -> u64 {
        WIN32K_POOL_FRAMES * 0x1000
    }

    fn read_u64(&self, offset: u64) -> Option<u64> {
        if offset.checked_add(8)? > self.len() || offset & 7 != 0 {
            return None;
        }
        Some(unsafe { read_volatile((WIN32K_POOL_VADDR + offset) as *const u64) })
    }

    fn write_u64(&mut self, offset: u64, value: u64) -> bool {
        if offset.checked_add(8).is_none_or(|end| end > self.len()) || offset & 7 != 0 {
            return false;
        }
        unsafe { write_volatile((WIN32K_POOL_VADDR + offset) as *mut u64, value) };
        true
    }

    fn zero(&mut self, offset: u64, len: u64) -> bool {
        if offset.checked_add(len).is_none_or(|end| end > self.len()) {
            return false;
        }
        unsafe { core::ptr::write_bytes((WIN32K_POOL_VADDR + offset) as *mut u8, 0, len as usize) };
        true
    }
}

/// The physical word is shared by the component and root. Legacy callers still use word 1
/// until their Busy results have retained owners; new root work uses an explicit tagged claim.
struct ProviderPoolLockGuard(nt_hosted_runtime::HostedPoolLockHolder);

const LEGACY_PROVIDER_POOL_HOLDER: nt_hosted_runtime::HostedPoolLockHolder =
    nt_hosted_runtime::HostedPoolLockHolder::Unknown(1);

impl Drop for ProviderPoolLockGuard {
    fn drop(&mut self) {
        unsafe {
            let lock = &*((WIN32K_POOL_VADDR + shared_pool::LOCK_OFFSET) as *const AtomicU64);
            if let Err(actual) = nt_hosted_runtime::release_hosted_pool_lock(lock, self.0) {
                crate::provider_bugcheck::report(0xc4, [
                    WIN32K_POOL_VADDR, self.0.word(), actual.map_or(0, |owner| owner.word()), 121,
                ]);
            }
        }
    }
}

fn provider_pool_ready() -> bool {
    unsafe {
        (&*((WIN32K_POOL_VADDR + shared_pool::MAGIC_OFFSET) as *const AtomicU64))
            .load(Ordering::Acquire)
            == shared_pool::MAGIC
    }
}

unsafe fn provider_pool_lock() -> Option<ProviderPoolLockGuard> {
    if !provider_pool_ready() {
        return None;
    }
    let lock = &*((WIN32K_POOL_VADDR + shared_pool::LOCK_OFFSET) as *const AtomicU64);
    let mut poll = LockPoll::new(b"provider-pool");
    while nt_hosted_runtime::try_acquire_hosted_pool_lock(lock, LEGACY_PROVIDER_POOL_HOLDER).is_err() {
        poll.yield_once();
    }
    Some(ProviderPoolLockGuard(LEGACY_PROVIDER_POOL_HOLDER))
}

/// Root acquisition is one attempt. A suspended component holder cannot be scheduled by
/// spinning here; callers must keep their exact work when this returns `None`.
unsafe fn try_provider_pool_lock() -> Option<ProviderPoolLockGuard> {
    if !provider_pool_ready() {
        return None;
    }
    let lock = &*((WIN32K_POOL_VADDR + shared_pool::LOCK_OFFSET) as *const AtomicU64);
    nt_hosted_runtime::try_acquire_hosted_pool_lock(
        lock, nt_hosted_runtime::HostedPoolLockHolder::Root,
    ).ok().map(|()| ProviderPoolLockGuard(nt_hosted_runtime::HostedPoolLockHolder::Root))
}

/// Explicit component acquisition for callers that can wait on their own lane. The physical
/// stack value identifies the holder for diagnostics; the exact tag owns the release.
unsafe fn component_provider_pool_lock() -> Option<ProviderPoolLockGuard> {
    if !provider_pool_ready() { return None; }
    let lock = &*((WIN32K_POOL_VADDR + shared_pool::LOCK_OFFSET) as *const AtomicU64);
    let holder = nt_hosted_runtime::HostedPoolLockHolder::Component {
        stack_pointer: current_stack_pointer(),
    };
    while nt_hosted_runtime::try_acquire_hosted_pool_lock(lock, holder).is_err() {
        crate::yield_now();
    }
    Some(ProviderPoolLockGuard(holder))
}

unsafe fn provider_metadata_pool_lock() -> Option<(ProviderMetadataGuard, ProviderPoolLockGuard)> {
    if !provider_pool_ready() {
        return None;
    }
    let lock = &*((WIN32K_POOL_VADDR + shared_pool::LOCK_OFFSET) as *const AtomicU64);
    let mut poll = LockPoll::new(b"provider-pool-under-metadata");
    loop {
        let metadata = ProviderMetadataGuard::acquire();
        if lock
            .compare_exchange_weak(0, 1, Ordering::Acquire, Ordering::Relaxed)
            .is_ok()
        {
            return Some((metadata, ProviderPoolLockGuard(LEGACY_PROVIDER_POOL_HOLDER)));
        }
        drop(metadata);
        poll.yield_once();
    }
}

/// Initialize the already mapped provider arena exactly once, before the component is spawned.
pub unsafe fn initialize_provider_pool() -> bool {
    let magic = &*((WIN32K_POOL_VADDR + shared_pool::MAGIC_OFFSET) as *const AtomicU64);
    if magic.load(Ordering::Relaxed) != 0 {
        return false;
    }
    let mut memory = ProviderPoolMemory;
    if shared_pool::initialize(&mut memory).is_err() {
        return false;
    }
    magic.store(shared_pool::MAGIC, Ordering::Release);
    true
}

pub fn provider_pool_census() -> ProviderPoolCensus {
    unsafe {
        let Some(_guard) = provider_pool_lock() else {
            return ProviderPoolCensus::default();
        };
        shared_pool::census(&ProviderPoolMemory).unwrap_or_default()
    }
}

/// A root diagnostic cannot wait for a component lane holding this physical lock.
/// Missing data is an unavailable sample, never a fabricated zero census.
pub(crate) fn try_provider_pool_census() -> Option<ProviderPoolCensus> {
    unsafe {
        let _guard = try_provider_pool_lock()?;
        shared_pool::census(&ProviderPoolMemory).ok()
    }
}

/// Every 16384th registration, print live provider allocations per arena, so a leaking
/// arena shows as a count that only grows.
fn trace_provider_allocation_census(catalog: &nt_provider_wait::ProviderAllocationCatalog) {
    static REGISTERED: AtomicU64 = AtomicU64::new(0);
    let registered = REGISTERED.fetch_add(1, Ordering::Relaxed) + 1;
    if registered % 16384 != 0 {
        return;
    }
    let mut arenas = [(nt_provider_wait::ProviderArenaIdentity { id: 0, generation: 0 }, 0usize); 16];
    let seen = catalog.live_by_arena(&mut arenas);
    print_str(b"[provider-allocation-census] registered=");
    print_u64(registered);
    print_str(b" live=");
    print_u64(catalog.statistics().live as u64);
    print_str(b" arenas=");
    print_u64(seen as u64);
    for (arena, live) in arenas.iter().take(seen.min(arenas.len())) {
        print_str(b" ");
        print_u64(arena.id);
        print_str(b"/");
        print_u64(arena.generation);
        print_str(b"=");
        print_u64(*live as u64);
    }
    print_str(b"\n");
    if let Some(pool) = fixed_provider_arena_identity(PROVIDER_ARENA_SHARED_POOL_ID) {
        let mut tags = [(0u32, 0usize, 0u64); 96];
        let seen = catalog.live_by_tag(pool, &mut tags).min(tags.len());
        tags[..seen].sort_unstable_by(|a, b| b.1.cmp(&a.1));
        print_str(b"[provider-pool-tags] registered=");
        print_u64(registered);
        print_str(b" tags=");
        print_u64(seen as u64);
        for &(tag, live, bytes) in tags.iter().take(seen.min(24)) {
            print_str(b" ");
            let text = tag.to_le_bytes();
            if tag & 0x8000_0000 == 0 && text.iter().all(|byte| (0x20..0x7f).contains(byte)) {
                print_str(&text);
            } else {
                print_str(b"0x");
                print_hex(tag);
            }
            print_str(b"=");
            print_u64(live as u64);
            print_str(b"/");
            print_u64(bytes);
        }
        print_str(b"\n");
    }
}

fn register_provider_allocation_observed(
    catalog: &mut nt_provider_wait::ProviderAllocationCatalog,
    arena: nt_provider_wait::ProviderArenaIdentity,
    payload: u64,
    capacity: u64,
    tag: u32,
) -> bool {
    match catalog.register_tagged(arena, payload, capacity, tag) {
        Ok(_) => {
            trace_provider_allocation_census(catalog);
            true
        }
        Err(nt_provider_wait::ProviderAllocationError::NoCapacity) => {
            fn print_statistics(statistics: nt_provider_wait::ProviderAllocationStatistics) {
                print_str(b" slots="); print_u64(statistics.slots as u64);
                print_str(b" live="); print_u64(statistics.live as u64);
                print_str(b" retiring="); print_u64(statistics.retiring as u64);
                print_str(b" pins="); print_u64(statistics.pins as u64);
                print_str(b"\n");
            }
            print_str(b"[provider-allocation-pressure] attempted-arena="); print_u64(arena.id);
            print_str(b" generation="); print_u64(arena.generation);
            print_str(b" address="); print_u64(payload);
            print_str(b" capacity="); print_u64(capacity);
            print_statistics(catalog.statistics());
            for (arena, statistics) in catalog.arena_statistics() {
                print_str(b"[provider-allocation-pressure] arena="); print_u64(arena.id);
                print_str(b" generation="); print_u64(arena.generation);
                print_statistics(statistics);
            }
            false
        }
        Err(_) => false,
    }
}

/// Diagnostic tag for a host-internal allocation: high bit set, a 7-bit source-file hash and the
/// line, so the census can name the call site that keeps allocating.
#[track_caller]
fn call_site_pool_tag() -> u32 {
    let location = core::panic::Location::caller();
    let file = location
        .file()
        .bytes()
        .fold(0x811c_9dc5u32, |hash, byte| (hash ^ u32::from(byte)).wrapping_mul(0x0100_0193));
    0x8000_0000 | ((file & 0x7f) << 24) | (location.line() & 0x00ff_ffff)
}

#[track_caller]
unsafe fn provider_pool_alloc(size: u64, zero: bool) -> u64 {
    provider_pool_alloc_tagged(size, zero, call_site_pool_tag())
}

unsafe fn provider_pool_alloc_tagged(size: u64, zero: bool, tag: u32) -> u64 {
    provider_pool_alloc_tagged_with_fallback(size, zero, tag, true)
}

/// Temporary dispatcher objects need a catalogued shared-pool allocation. A large-pool
/// fallback has no provider allocation identity and cannot own a local Event.
unsafe fn provider_pool_alloc_tagged_tracked(size: u64, zero: bool, tag: u32) -> u64 {
    provider_pool_alloc_tagged_with_fallback(size, zero, tag, false)
}

unsafe fn provider_pool_alloc_tagged_with_fallback(
    size: u64,
    zero: bool,
    tag: u32,
    allow_large_fallback: bool,
) -> u64 {
    let Some(arena) = fixed_provider_arena_identity(PROVIDER_ARENA_SHARED_POOL_ID) else {
        return 0;
    };
    enum Failure {
        NotReady,
        Native(shared_pool::PoolError),
        Catalog,
        Rollback,
    }
    let outcome = if let Some((mut metadata, _pool)) = provider_metadata_pool_lock() {
        let mut memory = ProviderPoolMemory;
        match shared_pool::allocate(&mut memory, size, zero) {
            Err(error) => Err(Failure::Native(error)),
            Ok(allocation) => {
                let payload = WIN32K_POOL_VADDR + allocation.payload_offset;
                if shared_pool::validate_private_admission(&memory, allocation.identity).is_ok()
                    && provider_allocations_unlocked(&mut metadata)
                    .is_some_and(|catalog| {
                        let _scope = crate::allocator::enter_scope(b"provider-allocation-register");
                        register_provider_allocation_observed(catalog, arena, payload, allocation.capacity, tag)
                    })
                {
                    Ok(payload)
                } else if shared_pool::allocation_identity(&memory, allocation.payload_offset)
                    == Ok(allocation.identity)
                    && shared_pool::free(&mut memory, allocation.payload_offset).is_ok()
                {
                    Err(Failure::Catalog)
                } else {
                    Err(Failure::Rollback)
                }
            }
        }
    } else {
        Err(Failure::NotReady)
    };
    match outcome {
        Ok(payload) => payload,
        Err(Failure::Native(shared_pool::PoolError::OutOfMemory)) => {
            if allow_large_fallback {
                let payload = large_pool::allocate(size, zero);
                if payload != 0 { return payload; }
            }
            crate::WIN32K_POOL_EXHAUSTIONS.fetch_add(1, Ordering::Relaxed);
            if allow_large_fallback {
                print_str(b"[win32k-host] shared and large pool exhausted size=0x");
            } else {
                print_str(b"[win32k-host] tracked shared pool exhausted size=0x");
            }
            print_hex(size as u32);
            print_str(b"\n");
            0
        }
        Err(failure) => {
            crate::WIN32K_POOL_EXHAUSTIONS.fetch_add(1, Ordering::Relaxed);
            match failure {
                Failure::NotReady => print_str(b"[win32k-host] provider pool is not initialized\n"),
                Failure::Native(reason) => {
                    print_str(b"[win32k-host] provider pool allocation failed reason=");
                    print_u64(reason as u64);
                    print_str(b" size=0x");
                    print_hex(size as u32);
                    print_str(b"\n");
                }
                Failure::Catalog => {}
                Failure::Rollback => {
                    print_str(b"[win32k-host] fatal provider pool allocation rollback failure\n");
                    park();
                }
            }
            0
        }
    }
}

fn provider_pool_contains(p: u64) -> bool {
    p >= WIN32K_POOL_VADDR + shared_pool::DATA_OFFSET + shared_pool::HEADER_SIZE
        && p < WIN32K_POOL_VADDR + WIN32K_POOL_FRAMES * 0x1000
}

unsafe fn provider_pool_allocation_capacity(p: u64) -> Option<u64> {
    if !provider_pool_contains(p) {
        return None;
    }
    let _guard = provider_pool_lock()?;
    shared_pool::allocation_capacity(&ProviderPoolMemory, p - WIN32K_POOL_VADDR).ok()
}

pub(crate) unsafe fn provider_pool_allocation_identity(p: u64) -> Option<shared_pool::AllocationIdentity> {
    if !provider_pool_contains(p) { return None; }
    let _guard = provider_pool_lock()?;
    shared_pool::allocation_identity(&ProviderPoolMemory, p - WIN32K_POOL_VADDR).ok()
}

/// Reacquire the component's exact packet after a synchronous reply. A stale address may now
/// name a different allocation; its generation cannot authorize decoding or freeing it.
pub(crate) unsafe fn pin_component_provider_pool_packet_exact(
    pointer: u64,
    length: usize,
    generation: u64,
) -> Option<SharedPoolPin> {
    if !provider_pool_contains(pointer) || generation == 0 || length == 0 { return None; }
    let provider = registered_provider_wait_domain()?;
    let _guard = component_provider_pool_lock()?;
    let mut memory = ProviderPoolMemory;
    let offset = pointer - WIN32K_POOL_VADDR;
    let identity = shared_pool::allocation_identity(&memory, offset).ok()?;
    if identity.allocation_generation != generation
        || shared_pool::allocation_capacity(&memory, offset).ok()? < length as u64
    {
        return None;
    }
    let native = shared_pool::pin_exclusive(&mut memory, identity).ok()?;
    Some(SharedPoolPin { provider, allocation: identity, native })
}

pub(crate) unsafe fn release_component_provider_pool_packet_exact(pin: SharedPoolPin) -> bool {
    if registered_provider_wait_domain() != Some(pin.provider) { return false; }
    let Some(_guard) = component_provider_pool_lock() else { return false; };
    let mut memory = ProviderPoolMemory;
    shared_pool::release_pin(&mut memory, pin.native).is_ok()
}

#[derive(Clone, Copy)]
pub(crate) struct ProviderPoolPacketLease {
    pointer: u64,
    length: usize,
    provider: nt_provider_wait::ProviderDomainIdentity,
    allocation: shared_pool::AllocationIdentity,
    capacity: u64,
}

impl ProviderPoolPacketLease {
    pub(crate) fn address(self) -> u64 { self.pointer }
    pub(crate) fn native_identity(self) -> shared_pool::AllocationIdentity { self.allocation }
    pub(crate) fn capacity(self) -> u64 { self.capacity }
    pub(crate) fn provider_identity(self) -> nt_provider_wait::ProviderDomainIdentity { self.provider }
}

#[derive(Clone, Copy)]
pub(crate) struct SharedPoolPin {
    provider: nt_provider_wait::ProviderDomainIdentity,
    allocation: shared_pool::AllocationIdentity,
    native: shared_pool::ExclusivePin,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ComponentProviderPacketError {
    NoEffect,
    InvalidIdentity,
    Indeterminate,
}

/// A component may wait for its own pool lock, but no private catalog may see its new
/// packet between allocation and exclusive pinning. The initializer writes only this
/// packet while the same physical lock is held and must not reenter the pool.
pub(crate) unsafe fn allocate_pinned_component_provider_pool_packet_with(
    length: usize,
    initialize: impl FnOnce(ProviderPoolPacketLease),
) -> Result<(ProviderPoolPacketLease, SharedPoolPin), ComponentProviderPacketError> {
    if length == 0 || length as u64 >= WIN32K_POOL_FRAMES * 0x1000 {
        return Err(ComponentProviderPacketError::NoEffect);
    }
    let provider = registered_provider_wait_domain().ok_or(ComponentProviderPacketError::NoEffect)?;
    let _pool = component_provider_pool_lock().ok_or(ComponentProviderPacketError::NoEffect)?;
    if registered_provider_wait_domain() != Some(provider) {
        return Err(ComponentProviderPacketError::NoEffect);
    }
    let mut memory = ProviderPoolMemory;
    let allocation = match shared_pool::allocate(&mut memory, length as u64, true) {
        Ok(allocation) => allocation,
        Err(shared_pool::PoolError::Corrupt) => {
            crate::provider_bugcheck::report(0xc4, [length as u64, 0, 0, 122]);
        }
        Err(_) => return Err(ComponentProviderPacketError::NoEffect),
    };
    let native = match shared_pool::pin_exclusive(&mut memory, allocation.identity) {
        Ok(pin) => pin,
        Err(shared_pool::PoolError::Corrupt) => {
            // A failed header write may have entered. Preserve the allocation rather than
            // freeing or publishing it with uncertain pin ownership.
            crate::provider_bugcheck::report(0xc4, [allocation.payload_offset, length as u64, 0, 123]);
        }
        Err(_) => {
            // A known pin refusal has not installed ownership. Roll back under this lock;
            // failed rollback is uncertain and cannot authorize reuse of the allocation.
            if shared_pool::free(&mut memory, allocation.payload_offset).is_err() {
                crate::provider_bugcheck::report(0xc4, [allocation.payload_offset, length as u64, 0, 124]);
            }
            return Err(ComponentProviderPacketError::NoEffect);
        }
    };
    let packet = ProviderPoolPacketLease {
        pointer: WIN32K_POOL_VADDR + allocation.payload_offset,
        length,
        provider,
        allocation: allocation.identity,
        capacity: allocation.capacity,
    };
    let pin = SharedPoolPin { provider, allocation: allocation.identity, native };
    initialize(packet);
    Ok((packet, pin))
}

/// Retire the exact component packet and its pin as one pool operation.
pub(crate) unsafe fn retire_pinned_component_provider_pool_packet(
    packet: ProviderPoolPacketLease,
    pin: SharedPoolPin,
) -> Result<(), ComponentProviderPacketError> {
    if !provider_pool_contains(packet.pointer)
        || packet.length == 0 || packet.length as u64 > packet.capacity
        || registered_provider_wait_domain() != Some(packet.provider)
        || pin.provider != packet.provider || pin.allocation != packet.allocation
    {
        return Err(ComponentProviderPacketError::InvalidIdentity);
    }
    let _pool = component_provider_pool_lock().ok_or(ComponentProviderPacketError::NoEffect)?;
    if registered_provider_wait_domain() != Some(packet.provider) {
        return Err(ComponentProviderPacketError::InvalidIdentity);
    }
    let memory = ProviderPoolMemory;
    let offset = packet.pointer - WIN32K_POOL_VADDR;
    if shared_pool::allocation_identity(&memory, offset) != Ok(packet.allocation)
        || shared_pool::allocation_capacity(&memory, offset) != Ok(packet.capacity)
    {
        return Err(ComponentProviderPacketError::InvalidIdentity);
    }
    match shared_pool::retire_pinned(&mut ProviderPoolMemory, pin.native) {
        Ok(_) => Ok(()),
        Err(shared_pool::PoolError::Corrupt) => {
            crate::provider_bugcheck::report(0xc4, [packet.pointer, packet.length as u64, 0, 125]);
        }
        Err(_) => Err(ComponentProviderPacketError::Indeterminate),
    }
}

mod root_pool;
pub(crate) use root_pool::{RootProviderPoolAllocation, root_provider_pool_census, RootPoolError,
    try_allocate_root_provider_pool_allocation, try_retire_root_provider_pool_allocation,
    try_allocate_root_provider_pool_allocation_with,
    try_capture_and_pin_root_provider_pool_packet, try_capture_root_provider_pool_packet,
    try_capture_root_provider_pool_packet_by_generation,
    try_publish_root_provider_pool_packet, try_release_root_provider_pool_packet_pin};
pub(crate) use root_pool::try_provider_pool_packet_lease_live;

struct ProviderPoolRetirement {
    pointers: Vec<u64>,
    shared_identities: Vec<shared_pool::AllocationIdentity>,
    allocations: Vec<nt_provider_wait::ProviderAllocationSnapshot>,
}

unsafe fn reserve_provider_pool_owned(objects: &[(u64, u64)]) -> Option<ProviderPoolRetirement> {
    reserve_provider_pool_owned_expected(objects, None)
}

unsafe fn reserve_provider_pool_owned_expected(
    objects: &[(u64, u64)],
    expected_backing: Option<nt_provider_wait::ProviderEventBacking>,
) -> Option<ProviderPoolRetirement> {
    if expected_backing.is_some() && objects.len() != 1 {
        return None;
    }
    let arena = fixed_provider_arena_identity(PROVIDER_ARENA_SHARED_POOL_ID)?;
    let mut retirement = ProviderPoolRetirement {
        pointers: Vec::new(),
        shared_identities: Vec::new(),
        allocations: Vec::new(),
    };
    retirement.pointers.try_reserve(objects.len()).ok()?;
    retirement.shared_identities.try_reserve(objects.len()).ok()?;
    retirement.allocations.try_reserve(objects.len()).ok()?;
    let (mut metadata, _pool) = provider_metadata_pool_lock()?;
    let memory = ProviderPoolMemory;
    let catalog = provider_allocations_unlocked(&mut metadata)?;
    for &(pointer, required) in objects {
        if pointer == 0
            || !provider_pool_contains(pointer)
            || retirement.pointers.contains(&pointer)
        {
            return None;
        }
        let offset = pointer - WIN32K_POOL_VADDR;
        let capacity = shared_pool::allocation_capacity(&memory, offset).ok()?;
        let shared_identity = shared_pool::allocation_identity(&memory, offset).ok()?;
        if capacity < required {
            return None;
        }
        let allocation = catalog.active_exact_capacity(arena, pointer, capacity).ok()?;
        if expected_backing.is_some_and(|expected| {
            nt_provider_wait::ProviderEventBacking::from_allocation(allocation) != expected
        }) {
            return None;
        }
        if !validate_provider_allocation_event_retirement(allocation)
            || !validate_provider_allocation_timer_retirement(allocation)
            || !local_sync::validate_backing_retirement(provider_allocation_event_backing(allocation))
        {
            return None;
        }
        retirement.pointers.push(pointer);
        retirement.shared_identities.push(shared_identity);
        retirement.allocations.push(allocation);
    }
    catalog.begin_retirement_batch(&retirement.allocations).ok()?;
    Some(retirement)
}

unsafe fn provider_pool_release_owned(objects: &[(u64, u64)]) -> bool {
    provider_pool_release_owned_with_projection(objects, None)
}

unsafe fn provider_pool_release_owned_exact(
    pointer: u64,
    required: u64,
    backing: nt_provider_wait::ProviderEventBacking,
) -> bool {
    let Some(retirement) = reserve_provider_pool_owned_expected(&[(pointer, required)], Some(backing)) else {
        return false;
    };
    release_reserved_provider_pool(retirement, None)
}

unsafe fn provider_pool_release_owned_with_projection(
    objects: &[(u64, u64)],
    reclaim: Option<nt_kernel_exec::ProviderEventProjectionReclaim>,
) -> bool {
    let Some(retirement) = reserve_provider_pool_owned(objects) else {
        return false;
    };
    release_reserved_provider_pool(retirement, reclaim)
}

unsafe fn release_reserved_provider_pool(
    retirement: ProviderPoolRetirement,
    reclaim: Option<nt_kernel_exec::ProviderEventProjectionReclaim>,
) -> bool {
    let provider = registered_provider_wait_domain();
    for allocation in retirement.allocations.iter().copied() {
        if !retire_provider_allocation_events(allocation) {
            print_str(b"[win32k-host] fatal provider-pool Event retirement commit failure\n");
            park();
        }
        if !retire_provider_allocation_timers(allocation) {
            print_str(b"[win32k-host] fatal provider-pool Timer retirement commit failure\n");
            park();
        }
        if !local_sync::retire_backing(provider_allocation_event_backing(allocation)) {
            print_str(b"[win32k-host] fatal provider-pool sync retirement commit failure\n");
            park();
        }
    }
    let committed = 'commit: {
        let Some((mut metadata, _pool)) = provider_metadata_pool_lock() else {
            break 'commit false;
        };
        let mut memory = ProviderPoolMemory;
        let Some(catalog) = provider_allocations_unlocked(&mut metadata) else {
            break 'commit false;
        };
        for (index, &pointer) in retirement.pointers.iter().enumerate() {
            let offset = pointer - WIN32K_POOL_VADDR;
            if shared_pool::allocation_identity(&memory, offset)
                != Ok(retirement.shared_identities[index])
                || shared_pool::free(&mut memory, offset).is_err()
                || catalog.retire(retirement.allocations[index].identity)
                    != Ok(retirement.allocations[index])
            {
                break 'commit false;
            }
        }
        if let Some(reclaim) = reclaim {
            if (&mut *core::ptr::addr_of_mut!(WIN32K_EVENT_PROJECTIONS))
                .remove_reclaimed(reclaim)
                .is_err()
            {
                break 'commit false;
            }
        }
        true
    };
    if !committed {
        print_str(b"[win32k-host] fatal provider-pool release commit failure\n");
        park();
    }
    for (index, &pointer) in retirement.pointers.iter().enumerate() {
        record_provider_allocation_free(
            provider, pointer, retirement.shared_identities[index], retirement.allocations[index],
        );
    }
    true
}

fn record_provider_allocation_free(
    provider: Option<nt_provider_wait::ProviderDomainIdentity>,
    address: u64,
    native: shared_pool::AllocationIdentity,
    allocation: nt_provider_wait::ProviderAllocationSnapshot,
) {
    #[cfg(feature = "source-irp-integration")]
    {
        let Some(provider) = provider else { return; };
        print_str(b"[source-receipt] allocation-free provider="); print_u64(provider.domain);
        print_str(b" generation="); print_u64(provider.generation);
        print_str(b" address="); print_u64(address);
        print_str(b" native-id="); print_u64(native.allocation_id);
        print_str(b" native-generation="); print_u64(native.allocation_generation);
        print_str(b" arena="); print_u64(allocation.identity.arena.id);
        print_str(b" arena-generation="); print_u64(allocation.identity.arena.generation);
        print_str(b" catalog-id="); print_u64(allocation.identity.allocation_id);
        print_str(b" catalog-generation="); print_u64(allocation.identity.generation);
        print_str(b"\n");
    }
    #[cfg(not(feature = "source-irp-integration"))]
    let _ = (provider, address, native, allocation);
}

pub(crate) fn record_device_pointer_dereference_ack(address: u64, count: u64) {
    #[cfg(feature = "source-irp-integration")]
    {
        let Some(provider) = registered_provider_wait_domain() else { return; };
        print_str(b"[source-receipt] pdo-dereference-ack provider="); print_u64(provider.domain);
        print_str(b" generation="); print_u64(provider.generation);
        print_str(b" address="); print_u64(address);
        print_str(b" count="); print_u64(count); print_str(b"\n");
    }
    #[cfg(not(feature = "source-irp-integration"))]
    let _ = (address, count);
}

unsafe fn provider_pool_free(p: u64) -> bool {
    if large_pool::contains(p) { return large_pool::free(p); }
    provider_pool_release_owned(&[(p, 1)])
}

pub(crate) unsafe fn property_pool_free(p: u64) {
    if !provider_pool_free(p) {
        panic!("device-property snapshot pool ownership failure");
    }
}

unsafe fn provider_pool_note_invalid_free() {
    if let Some(_guard) = provider_pool_lock() {
        let _ = shared_pool::note_invalid_free(&mut ProviderPoolMemory);
    }
}

#[track_caller]
unsafe fn pool_alloc(size: u64) -> u64 {
    provider_pool_alloc_tagged(size, true, call_site_pool_tag())
}

/// A separate reclaiming arena for allocations with explicit lifetime. FreeType first required it
/// for `EngAllocMem(TAG_FREETYPE)` churn; allocated RTL strings use the same allocator so
/// `RtlFreeUnicodeString` has matching ownership. Counter at +0, address-ordered free-list head at
/// +8, payload starts at +0x1000.
pub const WIN32K_FTYP_VADDR: u64 = 0x0000_0100_0B00_0000;
pub const WIN32K_FTYP_FRAMES: u64 = 512; // 2 MiB (own window, pre-mapped)
const _: () = assert!(WIN32K_FB_VA + 0x0100_0000 <= WIN32K_POOL_VADDR);
const _: () = assert!(WIN32K_VIDEO_POOL_ALIAS_VA < WIN32K_FTYP_VADDR);
/// FreeType's `EngAllocMem` tag ('FTYP', little-endian) — see the ftfd ft_alloc disasm.
pub const FTYP_TAG: u64 = 0x5059_5446;

const FTYP_HDR_SIZE: u64 = 16;
const FTYP_ALLOC_MARKER: u64 = 0xffff_ffff_ffff_fffe;

fn align16(size: u64) -> u64 {
    (size + 15) & !15
}

unsafe fn reclaiming_pool_alloc_raw(size: u64) -> u64 {
    if size == 0 {
        return 0;
    }
    let want = align16(size);
    let head = (WIN32K_FTYP_VADDR + 8) as *mut u64;
    let mut prev = 0u64;
    let mut cur = read_volatile(head);
    let mut scanned = 0usize;
    while cur != 0 && scanned < 4096 {
        let cap = read_volatile(cur as *const u64);
        let next = read_volatile((cur + 8) as *const u64);
        if cap >= want {
            if prev == 0 {
                write_volatile(head, next);
            } else {
                write_volatile((prev + 8) as *mut u64, next);
            }
            if cap >= want + FTYP_HDR_SIZE + 16 {
                let split = cur + FTYP_HDR_SIZE + want;
                write_volatile(split as *mut u64, cap - want - FTYP_HDR_SIZE);
                write_volatile((split + 8) as *mut u64, next);
                if prev == 0 {
                    write_volatile(head, split);
                } else {
                    write_volatile((prev + 8) as *mut u64, split);
                }
                write_volatile(cur as *mut u64, want);
            }
            write_volatile((cur + 8) as *mut u64, FTYP_ALLOC_MARKER);
            return cur + FTYP_HDR_SIZE;
        }
        prev = cur;
        cur = next;
        scanned += 1;
    }
    let ctr = WIN32K_FTYP_VADDR as *mut u64;
    let mut cur = read_volatile(ctr);
    if cur < POOL_DATA_OFF {
        cur = POOL_DATA_OFF;
    }
    let hdr = align16(WIN32K_FTYP_VADDR + cur);
    let cap = WIN32K_FTYP_VADDR + WIN32K_FTYP_FRAMES * 0x1000;
    if hdr + FTYP_HDR_SIZE + want > cap {
        return 0; // OOM → FreeType truncates gracefully (matches the baseline)
    }
    write_volatile(ctr, (hdr + FTYP_HDR_SIZE + want) - WIN32K_FTYP_VADDR);
    write_volatile(hdr as *mut u64, want);
    write_volatile((hdr + 8) as *mut u64, FTYP_ALLOC_MARKER);
    hdr + FTYP_HDR_SIZE
}

unsafe fn reclaiming_pool_capacity(p: u64) -> Option<u64> {
    let arena_start = WIN32K_FTYP_VADDR + POOL_DATA_OFF;
    let arena_end = WIN32K_FTYP_VADDR + WIN32K_FTYP_FRAMES * 0x1000;
    if p < arena_start + FTYP_HDR_SIZE || p >= arena_end || (p & 15) != 0 {
        return None;
    }
    let hdr = p - FTYP_HDR_SIZE;
    let cap = read_volatile(hdr as *const u64);
    let marker = read_volatile((hdr + 8) as *const u64);
    if marker != FTYP_ALLOC_MARKER || cap == 0 || (cap & 15) != 0 {
        return None;
    }
    if hdr < arena_start || hdr + FTYP_HDR_SIZE + cap > arena_end {
        return None;
    }
    Some(cap)
}

unsafe fn reclaiming_pool_alloc(size: u64) -> u64 {
    let Some(arena) = fixed_provider_arena_identity(PROVIDER_ARENA_FTYP_POOL_ID) else {
        return 0;
    };
    let mut metadata = ProviderMetadataGuard::acquire();
    let payload = reclaiming_pool_alloc_raw(size);
    if payload == 0 {
        return 0;
    }
    let Some(capacity) = reclaiming_pool_capacity(payload) else {
        drop(metadata);
        print_str(b"[win32k-host] fatal FTYP allocation header mismatch\n");
        park();
    };
    if provider_allocations_unlocked(&mut metadata)
        .is_some_and(|allocations| {
            let _scope = crate::allocator::enter_scope(b"provider-allocation-register");
            register_provider_allocation_observed(allocations, arena, payload, capacity, 0)
        })
    {
        payload
    } else {
        if !reclaiming_pool_free_raw(payload) {
            drop(metadata);
            print_str(b"[win32k-host] fatal FTYP allocation rollback failure\n");
            park();
        }
        0
    }
}

unsafe fn reclaiming_pool_free_raw(p: u64) -> bool {
    let Some(cap) = reclaiming_pool_capacity(p) else {
        return false;
    };
    let hdr = p - FTYP_HDR_SIZE;

    let head = (WIN32K_FTYP_VADDR + 8) as *mut u64;
    let mut prev = 0u64;
    let mut cur = read_volatile(head);
    let mut scanned = 0usize;
    while cur != 0 && cur < hdr && scanned < 4096 {
        prev = cur;
        cur = read_volatile((cur + 8) as *const u64);
        scanned += 1;
    }
    if scanned >= 4096 {
        return false;
    }

    write_volatile(hdr as *mut u64, cap);
    write_volatile((hdr + 8) as *mut u64, cur);
    if prev == 0 {
        write_volatile(head, hdr);
    } else {
        write_volatile((prev + 8) as *mut u64, hdr);
    }

    let mut block = hdr;
    let mut block_cap = cap;
    if cur != 0 && block + FTYP_HDR_SIZE + block_cap == cur {
        let cur_cap = read_volatile(cur as *const u64);
        let cur_next = read_volatile((cur + 8) as *const u64);
        block_cap += FTYP_HDR_SIZE + cur_cap;
        write_volatile(block as *mut u64, block_cap);
        write_volatile((block + 8) as *mut u64, cur_next);
    }
    if prev != 0 {
        let prev_cap = read_volatile(prev as *const u64);
        if prev + FTYP_HDR_SIZE + prev_cap == block {
            let next = read_volatile((block + 8) as *const u64);
            block = prev;
            block_cap += FTYP_HDR_SIZE + prev_cap;
            write_volatile(block as *mut u64, block_cap);
            write_volatile((block + 8) as *mut u64, next);
        }
    }

    let ctr = WIN32K_FTYP_VADDR as *mut u64;
    let high = WIN32K_FTYP_VADDR + read_volatile(ctr);
    if block + FTYP_HDR_SIZE + block_cap == high {
        let mut list_prev = 0u64;
        let mut list_cur = read_volatile(head);
        let mut scanned = 0usize;
        while list_cur != 0 && list_cur != block && scanned < 4096 {
            list_prev = list_cur;
            list_cur = read_volatile((list_cur + 8) as *const u64);
            scanned += 1;
        }
        if list_cur == block {
            let next = read_volatile((block + 8) as *const u64);
            if list_prev == 0 {
                write_volatile(head, next);
            } else {
                write_volatile((list_prev + 8) as *mut u64, next);
            }
            write_volatile(ctr, block - WIN32K_FTYP_VADDR);
        }
    }
    true
}

unsafe fn reclaiming_pool_free(p: u64) -> bool {
    let Some(arena) = fixed_provider_arena_identity(PROVIDER_ARENA_FTYP_POOL_ID) else {
        return false;
    };
    let allocation = {
        let mut metadata = ProviderMetadataGuard::acquire();
        begin_provider_allocation_retirement_locked(
            &mut metadata,
            arena,
            p,
            1,
            reclaiming_pool_capacity(p),
        )
    };
    let Some(allocation) = allocation else {
        return false;
    };
    if !retire_provider_allocation_events(allocation)
        || !retire_provider_allocation_timers(allocation)
        || !local_sync::retire_backing(provider_allocation_event_backing(allocation))
    {
        return false;
    }
    let mut metadata = ProviderMetadataGuard::acquire();
    if reclaiming_pool_capacity(p) != Some(allocation.capacity)
        || provider_allocations_unlocked(&mut metadata)
            .is_none_or(|catalog| catalog.snapshot(allocation.identity) != Ok(allocation))
        || !reclaiming_pool_free_raw(p)
    {
        return false;
    }
    provider_allocations_unlocked(&mut metadata)
        .is_some_and(|catalog| catalog.retire(allocation.identity) == Ok(allocation))
}

/// A system font (arial.ttf) staged off disk into a buffer mapped into win32k's VSpace (both the
/// executive + win32k map the same frames here). At bring-up the host feeds these bytes to
/// win32k's `IntGdiAddFontMemResource` so the desktop-graphics font realize finds a real font (the
/// registry Fonts key is empty + `\SystemRoot\Fonts` doesn't exist, so no font loads naturally).
/// Own 2 MiB PT window at 0x06E0 (free in both VSpaces: after the win32k image window, before AUX_PT 0x0700).
pub const FONTBUF_VADDR: u64 = 0x0000_0100_06E0_0000;
pub const FONTBUF_FRAMES: u64 = 64; // 256 KiB (arial.ttf = 180,144 B)
/// Pinned LiberNT win32k.sys `IntGdiAddFontMemResource(Buffer, dwSize, pNumAdded)` RVA.
/// Release source revision 8e478a22 and the image's `.symz` identify RVA 0xEBD10; the
/// `NtGdiAddFontMemResourceEx` call at RVA 0xE6E35 also targets it. The previous ReactOS
/// RVA 0x12C840 landed inside LiberNT's EngCopyBits. The callable entry allocates and copies
/// the font, sets FR_PRIVATE | FR_NOT_ENUM, and links the result to the current process.
pub const INT_GDI_ADD_FONT_MEM_RESOURCE_RVA: u64 = 0x0e_bd10;

// --- ntoskrnl trampolines (extern "win64"; win64 args = rcx, rdx, r8, r9, stack) -------------

fn reject_user_probe(error: nt_compat_exports::memory::UserProbeError) -> ! {
    print_str(b"[win32k-probe] invalid user buffer reason=");
    print_u64(match error {
        nt_compat_exports::memory::UserProbeError::InvalidAlignment => 1,
        nt_compat_exports::memory::UserProbeError::DatatypeMisalignment => 2,
        nt_compat_exports::memory::UserProbeError::AccessViolation => 3,
    });
    print_str(b"\n");
    panic!("win32k user-buffer probe failed")
}

/// Return a paint slot descriptor without touching the probed address. The admitted PE probe
/// performs the witness store, so a late write fault remains in its unwindable Win64 frame.
pub(crate) extern "win64" fn s_probe_paint_marker(address: u64, length: u64, alignment: u64) -> u64 {
    nt_user_callback::paint_probe_output_bytes(
        address,
        length,
        alignment,
        WIN32K_PAINT_STAGE_BASE,
        WIN32K_PAINT_STAGE_SLOT_BYTES,
        WIN32K_PAINT_STAGE_SLOTS,
    )
    .map(u64::from)
    .unwrap_or(0)
}

extern "win64" fn s_true() -> u64 {
    1
}
extern "win64" fn s_void() {}

const STATUS_INVALID_PARAMETER_I32: i32 = 0xC000_000Du32 as i32;
const STATUS_NO_TOKEN_I32: i32 = 0xC000_007Cu32 as i32;
const STATUS_ACCESS_VIOLATION_I32: i32 = 0xC000_0005u32 as i32;
const STATUS_INVALID_HANDLE_I32: i32 = 0xC000_0008u32 as i32;
const STATUS_BUFFER_TOO_SMALL_I32: i32 = 0xC000_0023u32 as i32;
const STATUS_NOT_SUPPORTED_I32: i32 = 0xC000_00BBu32 as i32;
const STATUS_INVALID_INFO_CLASS_I32: i32 = 0xC000_0003u32 as i32;
const STATUS_UNKNOWN_REVISION_I32: i32 = 0xC000_0058u32 as i32;
const STATUS_REVISION_MISMATCH_I32: i32 = 0xC000_0059u32 as i32;
const STATUS_INVALID_ACL_I32: i32 = 0xC000_0077u32 as i32;
const STATUS_INVALID_SID_I32: i32 = 0xC000_0078u32 as i32;
const STATUS_INVALID_SECURITY_DESCR_I32: i32 = 0xC000_0079u32 as i32;
const STATUS_ALLOTTED_SPACE_EXCEEDED_I32: i32 = 0xC000_0099u32 as i32;
const STATUS_INSUFFICIENT_RESOURCES_I32: i32 = 0xC000_009Au32 as i32;
const STATUS_BAD_DESCRIPTOR_FORMAT_I32: i32 = 0xC000_00E7u32 as i32;
const STATUS_NOT_IMPLEMENTED_I32: i32 = 0xC000_0002u32 as i32;
const WIN32K_PRIMARY_TOKEN_MAGIC: u64 = 0x544f_4b45_4e4c_5549; // "TOKENLUI"
const WIN32K_PRIMARY_TOKEN_BYTES: u64 = 0x70;
const TOKEN_AUTHENTICATION_ID_OFF: u64 = 0x08;
const TOKEN_EPROCESS_OFF: u64 = 0x10;
const TOKEN_PID_OFF: u64 = 0x18;
const TOKEN_USER_SID_LEN_OFF: u64 = 0x20;
const TOKEN_USER_SID_OFF: u64 = 0x28;
const TOKEN_INFORMATION_CLASS_USER: u64 = 1;
const TOKEN_QUERY_ACCESS: u64 = 0x0008;
const WIN32K_TOKEN_HANDLE_BASE: u64 = 0x0000_0000_5E70_0000;
const WIN32K_TOKEN_HANDLE_INITIAL_CAP: u64 = 8;
const SECURITY_DESCRIPTOR_REVISION_U64: u64 = 1;
const SECURITY_DESCRIPTOR_ABSOLUTE_BYTES: usize = 0x28;
const SECURITY_DESCRIPTOR_RELATIVE_BYTES: usize = 0x14;
const SD_CONTROL_OFF: u64 = 0x02;
const SD_OWNER_OFF: u64 = 0x08;
const SD_GROUP_OFF: u64 = 0x10;
const SD_SACL_OFF: u64 = 0x18;
const SD_DACL_OFF: u64 = 0x20;
const SD_REL_OWNER_OFF: u64 = 0x04;
const SD_REL_GROUP_OFF: u64 = 0x08;
const SD_REL_SACL_OFF: u64 = 0x0C;
const SD_REL_DACL_OFF: u64 = 0x10;
const SE_OWNER_DEFAULTED: u16 = 0x0001;
const SE_GROUP_DEFAULTED: u16 = 0x0002;
const SE_DACL_PRESENT: u16 = 0x0004;
const SE_DACL_DEFAULTED: u16 = 0x0008;
const SE_SACL_PRESENT: u16 = 0x0010;
const SE_SELF_RELATIVE: u16 = 0x8000;
const ACL_HEADER_BYTES: usize = 8;
const ACL_REVISION_MIN: u64 = 2;
const ACL_REVISION_MAX: u64 = 4;
const ACCESS_ALLOWED_ACE_TYPE: u8 = 0;
const KNOWN_ACE_HEADER_BYTES: usize = 8; // ACE_HEADER + ACCESS_MASK; SidStart follows.
const SID_HEADER_BYTES: usize = 8;
const SID_MAX_SUB_AUTHORITIES: usize = 15;
const VALID_INHERIT_FLAGS: u64 = 0x1F;

fn native_sid_len(sid: &[u8], supplied_len: usize) -> Option<usize> {
    if supplied_len < 8 || supplied_len > WIN32K_TOKEN_USER_SID_MAX || supplied_len > sid.len() {
        return None;
    }
    if sid[0] != 1 {
        return None;
    }
    let subauths = sid[1] as usize;
    if subauths > 15 {
        return None;
    }
    let expected = 8usize.checked_add(subauths.checked_mul(4)?)?;
    (expected == supplied_len).then_some(expected)
}

unsafe fn record_process_token_context(
    process_index: usize,
    token_authentication_id: u64,
    token_user_sid: &[u8],
    token_user_sid_len: usize,
) -> bool {
    let token_user_sid_len = native_sid_len(token_user_sid, token_user_sid_len).unwrap_or(0);
    if !process_ctx_index_valid(process_index)
        || token_authentication_id == 0
        || token_user_sid_len == 0
        || token_user_sid_len > WIN32K_TOKEN_USER_SID_MAX
        || token_user_sid_len > token_user_sid.len()
    {
        let n = WIN32K_CLIENT_TOKEN_CONTEXT_FAILURES.fetch_add(1, Ordering::Relaxed);
        if n < 16 {
            let pid = if process_ctx_index_valid(process_index) {
                process_ctx_pid(process_index)
            } else {
                0
            };
            print_str(b"[win32k-token] ERROR: missing primary-token AuthenticationId pid=");
            print_u64(pid);
            print_str(b" process-index=");
            print_u64(process_index as u64);
            print_str(b" sid-len=");
            print_u64(token_user_sid_len as u64);
            print_str(b"\n");
        }
        return false;
    }
    set_process_ctx_token_authentication_id(process_index, token_authentication_id);

    let token = ensure_primary_token_object(process_index);
    if token == 0 {
        return false;
    }
    write_volatile(
        (token + TOKEN_USER_SID_LEN_OFF) as *mut u64,
        token_user_sid_len as u64,
    );
    let sid_base = (token + TOKEN_USER_SID_OFF) as *mut u8;
    let mut i = 0usize;
    while i < WIN32K_TOKEN_USER_SID_MAX {
        let byte = if i < token_user_sid_len {
            token_user_sid[i]
        } else {
            0
        };
        write_volatile(sid_base.add(i), byte);
        i += 1;
    }
    true
}

unsafe fn ensure_primary_token_object(process_index: usize) -> u64 {
    if !process_ctx_index_valid(process_index) {
        return 0;
    }
    let token_authentication_id = process_ctx_token_authentication_id(process_index);
    if token_authentication_id == 0 {
        return 0;
    }
    let existing = process_ctx_primary_token(process_index);
    let token = if existing != 0 {
        existing
    } else {
        let allocated = allocate_kernel_object_body(WIN32K_PRIMARY_TOKEN_BYTES);
        if allocated == 0 {
            return 0;
        }
        write_volatile(allocated as *mut u64, WIN32K_PRIMARY_TOKEN_MAGIC);
        set_process_ctx_primary_token(process_index, allocated);
        WIN32K_CONTEXT_TOKEN_ALLOCATIONS.fetch_add(1, Ordering::Relaxed);
        allocated
    };
    write_volatile(
        (token + TOKEN_AUTHENTICATION_ID_OFF) as *mut u64,
        token_authentication_id,
    );
    write_volatile(
        (token + TOKEN_EPROCESS_OFF) as *mut u64,
        process_ctx_eprocess(process_index),
    );
    write_volatile(
        (token + TOKEN_PID_OFF) as *mut u64,
        process_ctx_pid(process_index),
    );
    token
}

unsafe fn token_context_index(token: u64) -> Option<usize> {
    if token == 0 {
        return None;
    }
    for index in 0..process_ctx_len() {
        if process_ctx_primary_token(index) == token {
            if read_volatile(token as *const u64) != WIN32K_PRIMARY_TOKEN_MAGIC {
                return None;
            }
            return Some(index);
        }
    }
    None
}

unsafe fn retain_primary_token_pointer(process_index: usize) -> Result<u32, i32> {
    let Some(mut references) = process_ctx_token_references(process_index) else {
        return Err(STATUS_INVALID_HANDLE_I32);
    };
    let Some(count) = references.reference() else {
        return Err(STATUS_INSUFFICIENT_RESOURCES_I32);
    };
    let process = process_ctx_eprocess(process_index);
    let (status, _, _, _) = win32k_ps_broker_call(W32_PS_OP_RETAIN_POINTER, process, 0);
    if status != 0 {
        return Err(status);
    }
    set_process_ctx_token_references(process_index, references);
    Ok(count)
}

unsafe fn release_primary_token_pointer(process_index: usize) -> Result<u32, i32> {
    let Some(mut references) = process_ctx_token_references(process_index) else {
        return Err(STATUS_INVALID_HANDLE_I32);
    };
    let Some(count) = references.dereference() else {
        return Err(STATUS_INVALID_PARAMETER_I32);
    };
    let process = process_ctx_eprocess(process_index);
    let (status, _, _, _) = win32k_ps_broker_call(W32_PS_OP_RELEASE_POINTER, process, 0);
    if status != 0 {
        return Err(status);
    }
    set_process_ctx_token_references(process_index, references);
    Ok(count)
}

unsafe fn retain_primary_token_handle(process_index: usize) -> Result<(), i32> {
    let Some(mut references) = process_ctx_token_references(process_index) else {
        return Err(STATUS_INVALID_HANDLE_I32);
    };
    if references.open_handle().is_none() {
        return Err(STATUS_INSUFFICIENT_RESOURCES_I32);
    }
    let process = process_ctx_eprocess(process_index);
    let (status, _, _, _) = win32k_ps_broker_call(W32_PS_OP_RETAIN_POINTER, process, 0);
    if status != 0 {
        return Err(status);
    }
    set_process_ctx_token_references(process_index, references);
    Ok(())
}

unsafe fn release_primary_token_handle(process_index: usize) -> Result<(), i32> {
    let Some(mut references) = process_ctx_token_references(process_index) else {
        return Err(STATUS_INVALID_HANDLE_I32);
    };
    if references.close_handle().is_none() {
        return Err(STATUS_INVALID_PARAMETER_I32);
    }
    let process = process_ctx_eprocess(process_index);
    let (status, _, _, _) = win32k_ps_broker_call(W32_PS_OP_RELEASE_POINTER, process, 0);
    if status != 0 {
        return Err(status);
    }
    set_process_ctx_token_references(process_index, references);
    Ok(())
}

unsafe fn primary_token_authentication_id(token: u64) -> Option<u64> {
    token_context_index(token).and_then(|_| {
        let auth = read_volatile((token + TOKEN_AUTHENTICATION_ID_OFF) as *const u64);
        (auth != 0).then_some(auth)
    })
}

unsafe fn primary_token_user_sid(
    token: u64,
    out: &mut [u8; WIN32K_TOKEN_USER_SID_MAX],
) -> Option<usize> {
    token_context_index(token)?;
    let len = read_volatile((token + TOKEN_USER_SID_LEN_OFF) as *const u64) as usize;
    if len == 0 || len > WIN32K_TOKEN_USER_SID_MAX {
        return None;
    }
    let sid_base = (token + TOKEN_USER_SID_OFF) as *const u8;
    let mut i = 0usize;
    while i < WIN32K_TOKEN_USER_SID_MAX {
        out[i] = if i < len {
            read_volatile(sid_base.add(i))
        } else {
            0
        };
        i += 1;
    }
    Some(len)
}

unsafe fn token_handle_slot_ptr(base: u64, index: u64) -> *mut u64 {
    (base + index * core::mem::size_of::<u64>() as u64) as *mut u64
}

unsafe fn ensure_token_handle_capacity(required: u64) -> bool {
    let cap = WIN32K_TOKEN_HANDLE_CAPACITY.load(Ordering::Relaxed);
    if cap >= required {
        return true;
    }
    let mut new_cap = if cap == 0 {
        WIN32K_TOKEN_HANDLE_INITIAL_CAP
    } else {
        cap.saturating_mul(2)
    };
    while new_cap < required {
        let next = new_cap.saturating_mul(2);
        if next <= new_cap {
            return false;
        }
        new_cap = next;
    }
    let Some(bytes) = (core::mem::size_of::<u64>() as u64).checked_mul(new_cap) else {
        return false;
    };
    let old_base = WIN32K_TOKEN_HANDLE_SLOTS_PTR.load(Ordering::Relaxed);
    let old_bytes = cap.checked_mul(core::mem::size_of::<u64>() as u64).unwrap_or(u64::MAX);
    if old_base != 0 && !provider_allocation_has_capacity(old_base, old_bytes) {
        return false;
    }
    let new_base = pool_alloc(bytes);
    if new_base == 0 {
        return false;
    }
    let len = WIN32K_TOKEN_HANDLE_LEN.load(Ordering::Relaxed);
    if old_base != 0 {
        for index in 0..len {
            let token = read_volatile(token_handle_slot_ptr(old_base, index));
            write_volatile(token_handle_slot_ptr(new_base, index), token);
        }
    }
    WIN32K_TOKEN_HANDLE_SLOTS_PTR.store(new_base, Ordering::Release);
    WIN32K_TOKEN_HANDLE_CAPACITY.store(new_cap, Ordering::Relaxed);
    release_replaced_context_backing(old_base);
    true
}

unsafe fn token_handle_slot(handle: u64) -> Option<u64> {
    let offset = handle.checked_sub(WIN32K_TOKEN_HANDLE_BASE)?;
    if offset % 4 != 0 {
        return None;
    }
    let index = offset / 4;
    (index < WIN32K_TOKEN_HANDLE_LEN.load(Ordering::Relaxed)).then_some(index)
}

unsafe fn register_token_handle(token: u64) -> Result<u64, i32> {
    let Some(process_index) = token_context_index(token) else {
        return Err(STATUS_INVALID_HANDLE_I32);
    };
    let len = WIN32K_TOKEN_HANDLE_LEN.load(Ordering::Relaxed);
    let base = WIN32K_TOKEN_HANDLE_SLOTS_PTR.load(Ordering::Acquire);
    if base != 0 {
        for index in 0..len {
            if read_volatile(token_handle_slot_ptr(base, index)) == 0 {
                let handle = WIN32K_TOKEN_HANDLE_BASE + index * 4;
                retain_primary_token_handle(process_index)?;
                write_volatile(token_handle_slot_ptr(base, index), token);
                return Ok(handle);
            }
        }
    }
    let Some(required) = len.checked_add(1) else {
        return Err(STATUS_INSUFFICIENT_RESOURCES_I32);
    };
    if !ensure_token_handle_capacity(required) {
        return Err(STATUS_INSUFFICIENT_RESOURCES_I32);
    }
    let base = WIN32K_TOKEN_HANDLE_SLOTS_PTR.load(Ordering::Acquire);
    if base == 0 {
        return Err(STATUS_INSUFFICIENT_RESOURCES_I32);
    }
    retain_primary_token_handle(process_index)?;
    write_volatile(token_handle_slot_ptr(base, len), token);
    WIN32K_TOKEN_HANDLE_LEN.store(required, Ordering::Relaxed);
    Ok(WIN32K_TOKEN_HANDLE_BASE + len * 4)
}

unsafe fn token_for_handle(handle: u64) -> Option<u64> {
    let slot = token_handle_slot(handle)?;
    let base = WIN32K_TOKEN_HANDLE_SLOTS_PTR.load(Ordering::Acquire);
    if base == 0 {
        return None;
    }
    let token = read_volatile(token_handle_slot_ptr(base, slot));
    (token_context_index(token).is_some()).then_some(token)
}

unsafe fn close_token_handle(handle: u64) -> Result<bool, i32> {
    let Some(slot) = token_handle_slot(handle) else {
        return Ok(false);
    };
    let base = WIN32K_TOKEN_HANDLE_SLOTS_PTR.load(Ordering::Acquire);
    if base == 0 {
        return Ok(false);
    }
    let ptr = token_handle_slot_ptr(base, slot);
    let token = read_volatile(ptr);
    if token == 0 {
        return Ok(false);
    }
    let Some(process_index) = token_context_index(token) else {
        return Err(STATUS_INVALID_HANDLE_I32);
    };
    release_primary_token_handle(process_index)?;
    write_volatile(ptr, 0);
    let mut new_len = WIN32K_TOKEN_HANDLE_LEN.load(Ordering::Relaxed);
    while new_len != 0 && read_volatile(token_handle_slot_ptr(base, new_len - 1)) == 0 {
        new_len -= 1;
    }
    WIN32K_TOKEN_HANDLE_LEN.store(new_len, Ordering::Release);
    WIN32K_CONTEXT_TOKEN_HANDLE_RELEASES.fetch_add(1, Ordering::Relaxed);
    Ok(true)
}

fn round_up4(value: usize) -> Option<usize> {
    value.checked_add(3).map(|v| v & !3)
}

unsafe fn zero_component_bytes(dst: u64, len: usize) {
    let mut i = 0usize;
    while i < len {
        write_volatile((dst + i as u64) as *mut u8, 0);
        i += 1;
    }
}

unsafe fn copy_component_bytes(dst: u64, src: u64, len: usize) {
    let mut i = 0usize;
    while i < len {
        let byte = read_volatile((src + i as u64) as *const u8);
        write_volatile((dst + i as u64) as *mut u8, byte);
        i += 1;
    }
}

unsafe fn sid_len_from_ptr(sid: u64) -> Option<usize> {
    if sid == 0 {
        return None;
    }
    let revision = read_volatile(sid as *const u8);
    let subauths = read_volatile((sid + 1) as *const u8) as usize;
    if revision != 1 || subauths > SID_MAX_SUB_AUTHORITIES {
        return None;
    }
    SID_HEADER_BYTES.checked_add(subauths.checked_mul(4)?)
}

unsafe fn acl_size_from_ptr(acl: u64) -> Option<usize> {
    if acl == 0 {
        return None;
    }
    let revision = read_volatile(acl as *const u8) as u64;
    let size = read_unaligned((acl + 2) as *const u16) as usize;
    if !(ACL_REVISION_MIN..=ACL_REVISION_MAX).contains(&revision) || size < ACL_HEADER_BYTES {
        return None;
    }
    Some(size)
}

unsafe fn acl_first_free_offset(acl: u64) -> Option<usize> {
    let acl_size = acl_size_from_ptr(acl)?;
    let ace_count = read_unaligned((acl + 4) as *const u16) as usize;
    let mut offset = ACL_HEADER_BYTES;
    let mut index = 0usize;
    while index < ace_count {
        if offset.checked_add(4)? > acl_size {
            return None;
        }
        let ace_size = read_unaligned((acl + offset as u64 + 2) as *const u16) as usize;
        if ace_size < 4 || offset.checked_add(ace_size)? > acl_size {
            return None;
        }
        offset += ace_size;
        index += 1;
    }
    Some(offset)
}

unsafe fn sd_component_len_sid(ptr: u64) -> Option<usize> {
    if ptr == 0 {
        return Some(0);
    }
    round_up4(sid_len_from_ptr(ptr)?)
}

unsafe fn sd_component_len_acl(ptr: u64) -> Option<usize> {
    if ptr == 0 {
        return Some(0);
    }
    round_up4(acl_size_from_ptr(ptr)?)
}

/// `NTSTATUS RtlCreateSecurityDescriptor(PSECURITY_DESCRIPTOR, ULONG)`.
extern "win64" fn s_rtl_create_security_descriptor(sd: u64, revision: u64) -> i32 {
    if sd == 0 {
        return STATUS_ACCESS_VIOLATION_I32;
    }
    if revision != SECURITY_DESCRIPTOR_REVISION_U64 {
        return STATUS_UNKNOWN_REVISION_I32;
    }
    unsafe {
        zero_component_bytes(sd, SECURITY_DESCRIPTOR_ABSOLUTE_BYTES);
        write_volatile(sd as *mut u8, SECURITY_DESCRIPTOR_REVISION_U64 as u8);
    }
    0
}

/// `ULONG RtlLengthSid(PSID)`.
extern "win64" fn s_rtl_length_sid(sid: u64) -> u64 {
    unsafe { sid_len_from_ptr(sid).unwrap_or(0) as u64 }
}

/// `NTSTATUS RtlCreateAcl(PACL, ULONG, ULONG)`.
extern "win64" fn s_rtl_create_acl(acl: u64, acl_size: u64, acl_revision: u64) -> i32 {
    if acl == 0 {
        return STATUS_ACCESS_VIOLATION_I32;
    }
    if acl_size < ACL_HEADER_BYTES as u64 {
        return STATUS_BUFFER_TOO_SMALL_I32;
    }
    if !(ACL_REVISION_MIN..=ACL_REVISION_MAX).contains(&acl_revision) || acl_size > u16::MAX as u64
    {
        return STATUS_INVALID_PARAMETER_I32;
    }
    let Some(rounded_size) = round_up4(acl_size as usize) else {
        return STATUS_INVALID_PARAMETER_I32;
    };
    if rounded_size > u16::MAX as usize {
        return STATUS_INVALID_PARAMETER_I32;
    }
    unsafe {
        write_volatile(acl as *mut u8, acl_revision as u8);
        write_volatile((acl + 1) as *mut u8, 0);
        write_unaligned((acl + 2) as *mut u16, rounded_size as u16);
        write_unaligned((acl + 4) as *mut u16, 0);
        write_unaligned((acl + 6) as *mut u16, 0);
    }
    0
}

/// `NTSTATUS RtlAddAccessAllowedAceEx(PACL, ULONG, ULONG, ACCESS_MASK, PSID)`.
extern "win64" fn s_rtl_add_access_allowed_ace_ex(
    acl: u64,
    revision: u64,
    flags: u64,
    access_mask: u64,
    sid: u64,
) -> i32 {
    if acl == 0 {
        return STATUS_ACCESS_VIOLATION_I32;
    }
    let Some(sid_len) = (unsafe { sid_len_from_ptr(sid) }) else {
        return STATUS_INVALID_SID_I32;
    };
    unsafe {
        let acl_revision = read_volatile(acl as *const u8) as u64;
        if acl_revision > ACL_REVISION_MAX || revision > ACL_REVISION_MAX {
            return STATUS_REVISION_MISMATCH_I32;
        }
        if acl_revision < ACL_REVISION_MIN {
            return STATUS_INVALID_ACL_I32;
        }
        if flags & !VALID_INHERIT_FLAGS != 0 {
            return STATUS_INVALID_PARAMETER_I32;
        }
        let Some(acl_size) = acl_size_from_ptr(acl) else {
            return STATUS_INVALID_ACL_I32;
        };
        let Some(first_free) = acl_first_free_offset(acl) else {
            return STATUS_INVALID_ACL_I32;
        };
        let Some(ace_size) = sid_len.checked_add(KNOWN_ACE_HEADER_BYTES) else {
            return STATUS_ALLOTTED_SPACE_EXCEEDED_I32;
        };
        if first_free.checked_add(ace_size).unwrap_or(usize::MAX) > acl_size {
            return STATUS_ALLOTTED_SPACE_EXCEEDED_I32;
        }
        let ace = acl + first_free as u64;
        write_volatile(ace as *mut u8, ACCESS_ALLOWED_ACE_TYPE);
        write_volatile((ace + 1) as *mut u8, flags as u8);
        write_unaligned((ace + 2) as *mut u16, ace_size as u16);
        write_unaligned((ace + 4) as *mut u32, access_mask as u32);
        copy_component_bytes(ace + KNOWN_ACE_HEADER_BYTES as u64, sid, sid_len);

        let ace_count = read_unaligned((acl + 4) as *const u16);
        write_unaligned((acl + 4) as *mut u16, ace_count.wrapping_add(1));
        if revision > acl_revision {
            write_volatile(acl as *mut u8, revision as u8);
        }
    }
    0
}

/// `NTSTATUS RtlSetDaclSecurityDescriptor(PSECURITY_DESCRIPTOR, BOOLEAN, PACL, BOOLEAN)`.
extern "win64" fn s_rtl_set_dacl_security_descriptor(
    sd: u64,
    dacl_present: u64,
    dacl: u64,
    dacl_defaulted: u64,
) -> i32 {
    if sd == 0 {
        return STATUS_ACCESS_VIOLATION_I32;
    }
    unsafe {
        if read_volatile(sd as *const u8) as u64 != SECURITY_DESCRIPTOR_REVISION_U64 {
            return STATUS_UNKNOWN_REVISION_I32;
        }
        let mut control = read_unaligned((sd + SD_CONTROL_OFF) as *const u16);
        if dacl_present != 0 {
            control |= SE_DACL_PRESENT;
            write_unaligned((sd + SD_DACL_OFF) as *mut u64, dacl);
        } else {
            control &= !SE_DACL_PRESENT;
            write_unaligned((sd + SD_DACL_OFF) as *mut u64, 0);
        }
        if dacl_defaulted != 0 {
            control |= SE_DACL_DEFAULTED;
        } else {
            control &= !SE_DACL_DEFAULTED;
        }
        write_unaligned((sd + SD_CONTROL_OFF) as *mut u16, control);
    }
    0
}

/// `NTSTATUS RtlSetOwnerSecurityDescriptor(PSECURITY_DESCRIPTOR, PSID, BOOLEAN)`.
extern "win64" fn s_rtl_set_owner_security_descriptor(
    sd: u64,
    owner: u64,
    owner_defaulted: u64,
) -> i32 {
    if sd == 0 {
        return STATUS_ACCESS_VIOLATION_I32;
    }
    unsafe {
        if read_volatile(sd as *const u8) as u64 != SECURITY_DESCRIPTOR_REVISION_U64 {
            return STATUS_UNKNOWN_REVISION_I32;
        }
        let mut control = read_unaligned((sd + SD_CONTROL_OFF) as *const u16);
        if owner_defaulted != 0 {
            control |= SE_OWNER_DEFAULTED;
        } else {
            control &= !SE_OWNER_DEFAULTED;
        }
        write_unaligned((sd + SD_OWNER_OFF) as *mut u64, owner);
        write_unaligned((sd + SD_CONTROL_OFF) as *mut u16, control);
    }
    0
}

/// `NTSTATUS RtlSetGroupSecurityDescriptor(PSECURITY_DESCRIPTOR, PSID, BOOLEAN)`.
extern "win64" fn s_rtl_set_group_security_descriptor(
    sd: u64,
    group: u64,
    group_defaulted: u64,
) -> i32 {
    if sd == 0 {
        return STATUS_ACCESS_VIOLATION_I32;
    }
    unsafe {
        if read_volatile(sd as *const u8) as u64 != SECURITY_DESCRIPTOR_REVISION_U64 {
            return STATUS_UNKNOWN_REVISION_I32;
        }
        let mut control = read_unaligned((sd + SD_CONTROL_OFF) as *const u16);
        if group_defaulted != 0 {
            control |= SE_GROUP_DEFAULTED;
        } else {
            control &= !SE_GROUP_DEFAULTED;
        }
        write_unaligned((sd + SD_GROUP_OFF) as *mut u64, group);
        write_unaligned((sd + SD_CONTROL_OFF) as *mut u16, control);
    }
    0
}

/// `NTSTATUS RtlAbsoluteToSelfRelativeSD(PSECURITY_DESCRIPTOR, PSECURITY_DESCRIPTOR, PULONG)`.
extern "win64" fn s_rtl_absolute_to_self_relative_sd(
    absolute_sd: u64,
    self_relative_sd: u64,
    buffer_length: *mut u32,
) -> i32 {
    if absolute_sd == 0 || buffer_length.is_null() {
        return STATUS_ACCESS_VIOLATION_I32;
    }
    unsafe {
        if read_volatile(absolute_sd as *const u8) as u64 != SECURITY_DESCRIPTOR_REVISION_U64 {
            return STATUS_UNKNOWN_REVISION_I32;
        }
        let control = read_unaligned((absolute_sd + SD_CONTROL_OFF) as *const u16);
        if control & SE_SELF_RELATIVE != 0 {
            return STATUS_BAD_DESCRIPTOR_FORMAT_I32;
        }

        let owner = read_unaligned((absolute_sd + SD_OWNER_OFF) as *const u64);
        let group = read_unaligned((absolute_sd + SD_GROUP_OFF) as *const u64);
        let sacl = read_unaligned((absolute_sd + SD_SACL_OFF) as *const u64);
        let dacl = read_unaligned((absolute_sd + SD_DACL_OFF) as *const u64);
        let Some(owner_len) = sd_component_len_sid(owner) else {
            return STATUS_INVALID_SID_I32;
        };
        let Some(group_len) = sd_component_len_sid(group) else {
            return STATUS_INVALID_SID_I32;
        };
        let Some(sacl_len) = sd_component_len_acl(sacl) else {
            return STATUS_INVALID_ACL_I32;
        };
        let Some(dacl_len) = sd_component_len_acl(dacl) else {
            return STATUS_INVALID_ACL_I32;
        };
        let Some(total_len) = SECURITY_DESCRIPTOR_RELATIVE_BYTES
            .checked_add(owner_len)
            .and_then(|v| v.checked_add(group_len))
            .and_then(|v| v.checked_add(sacl_len))
            .and_then(|v| v.checked_add(dacl_len))
        else {
            return STATUS_ALLOTTED_SPACE_EXCEEDED_I32;
        };

        let caller_len = read_unaligned(buffer_length);
        if caller_len < total_len as u32 {
            write_unaligned(buffer_length, total_len as u32);
            return STATUS_BUFFER_TOO_SMALL_I32;
        }
        if self_relative_sd == 0 {
            return STATUS_ACCESS_VIOLATION_I32;
        }

        zero_component_bytes(self_relative_sd, total_len);
        copy_component_bytes(self_relative_sd, absolute_sd, 4);
        let mut current = SECURITY_DESCRIPTOR_RELATIVE_BYTES;
        if sacl_len != 0 {
            copy_component_bytes(self_relative_sd + current as u64, sacl, sacl_len);
            write_unaligned(
                (self_relative_sd + SD_REL_SACL_OFF) as *mut u32,
                current as u32,
            );
            current += sacl_len;
        }
        if dacl_len != 0 {
            copy_component_bytes(self_relative_sd + current as u64, dacl, dacl_len);
            write_unaligned(
                (self_relative_sd + SD_REL_DACL_OFF) as *mut u32,
                current as u32,
            );
            current += dacl_len;
        }
        if owner_len != 0 {
            copy_component_bytes(self_relative_sd + current as u64, owner, owner_len);
            write_unaligned(
                (self_relative_sd + SD_REL_OWNER_OFF) as *mut u32,
                current as u32,
            );
            current += owner_len;
        }
        if group_len != 0 {
            copy_component_bytes(self_relative_sd + current as u64, group, group_len);
            write_unaligned(
                (self_relative_sd + SD_REL_GROUP_OFF) as *mut u32,
                current as u32,
            );
        }
        let rel_control = control | SE_SELF_RELATIVE;
        write_unaligned((self_relative_sd + SD_CONTROL_OFF) as *mut u16, rel_control);
        write_unaligned(buffer_length, total_len as u32);
    }
    0
}

/// `NTSTATUS SeQueryAuthenticationIdToken(PACCESS_TOKEN Token, PLUID AuthenticationId)`.
///
/// win32k's `GetProcessLuid` obtains `Process->Token` through `PsReferencePrimaryToken` and then
/// calls this routine. The executive serializes the selected process's real ProcessManager primary
/// token AuthenticationId into the win32k dispatch request; the component exposes that metadata as a
/// kernel token object and fails visibly for unknown token pointers.
extern "win64" fn s_se_query_authentication_id_token(token: u64, luid_out: *mut u32) -> i32 {
    if luid_out.is_null() {
        return STATUS_INVALID_PARAMETER_I32;
    }
    let Some(auth) = (unsafe { primary_token_authentication_id(token) }) else {
        return STATUS_NO_TOKEN_I32;
    };
    // SAFETY: luid_out is win32k's stack-local &LUID (2 x u32); the component stack is mapped.
    unsafe {
        write_unaligned(luid_out, auth as u32);
        write_unaligned(luid_out.add(1), (auth >> 32) as u32);
    }
    0 // STATUS_SUCCESS
}

/// `void SeCaptureSubjectContext(PSECURITY_SUBJECT_CONTEXT SubjectContext)`. Snapshot the caller's
/// security identity into `SubjectContext` from the currently selected process primary token.
extern "win64" fn s_se_capture_subject_context(ctx: *mut u8) {
    if !ctx.is_null() {
        // SAFETY: ctx is win32k's stack-local SECURITY_SUBJECT_CONTEXT (0x20 bytes); stack is mapped.
        unsafe {
            let primary = current_process_context_index()
                .map(|index| ensure_primary_token_object(index))
                .unwrap_or(0);
            nt_security::se_exports::capture_system_subject_context(ctx, primary);
        }
    }
}

/// `void SeLockSubjectContext` / `SeUnlockSubjectContext` / `SeReleaseSubjectContext`
/// `(PSECURITY_SUBJECT_CONTEXT)`. In real NT these take/release the token reference lock and deref the
/// captured tokens; in this single-threaded, no-token-object host there is nothing to lock or free, so
/// they are genuine no-ops (the captured SYSTEM identity is const data). Kept as a distinct named
/// trampoline (not `s_zero`) so the Se surface is fully bound + auditable.
extern "win64" fn s_se_lock_subject_context(_ctx: u64) {}

/// `BOOLEAN SePrivilegeCheck(PPRIVILEGE_SET RequiredPrivileges, PSECURITY_SUBJECT_CONTEXT
/// SubjectContext, KPROCESSOR_MODE AccessMode)`. The real privilege-check algorithm (via
/// `nt_security::se_exports::se_privilege_check_raw`) over the SYSTEM subject's privileges: KernelMode
/// callers bypass; a UserMode check succeeds because the SYSTEM subject holds the required privilege
/// (e.g. `SeShutdownPrivilege` for win32k's `HasPrivilege` on the shutdown path — legitimately PASS,
/// not a bypass; an unprivileged subject would be DENIED). Off the boot/paint path.
extern "win64" fn s_se_privilege_check(required: *const u8, _ctx: u64, access_mode: u64) -> i32 {
    // KPROCESSOR_MODE: KernelMode == 0 (privilege checks are bypassed for kernel-mode callers).
    if access_mode == 0 || required.is_null() {
        return 1;
    }
    // SAFETY: required is win32k's PRIVILEGE_SET (stack/static); max 8 entries caps any over-read.
    let ok = unsafe {
        nt_security::se_exports::se_privilege_check_raw(
            required,
            nt_security::se_exports::SYSTEM_PRIVILEGE_LUIDS,
            8,
        )
    };
    ok as i32
}

/// `KTHREAD::Win32Thread` — the per-thread win32k state pointer, which real NT stores **in the
/// thread object** (`PsSetThreadWin32Thread` = `InterlockedExchangePointer(&Thread->Tcb.Win32Thread,
/// …)`, `ntoskrnl/ps/thread.c:909`) and which `PsGetCurrentThreadWin32Thread()` reads back.
///
/// win32k also reads the field **without calling the kernel**: `IntSetTimer` takes a window
/// timer's owner from `Window->head.pti->pEThread->Tcb.Win32Thread`, `NtUserPostThreadMessage`
/// reads it from the thread `PsLookupThreadByThreadId` returned, and the caret path inlines
/// `PsGetCurrentThread()->Tcb.Win32Thread`. The slot's offset is therefore the released binary's,
/// owned by the Ps projection layout; a slot kept only in the executive's side cell, or published
/// at another offset, leaves those reads NULL.
const KTHREAD_WIN32THREAD_OFF: u64 = nt_kernel_abi::ps_hosted_x64::KTHREAD_WIN32_THREAD as u64;
const KTHREAD_TEB_OFF: u64 = nt_kernel_abi::ps_hosted_x64::KTHREAD_TEB as u64;
const KTHREAD_PROCESS_OFF: u64 = nt_kernel_abi::ps_hosted_x64::KTHREAD_PROCESS as u64;
const ETHREAD_CID_UNIQUE_PROCESS_OFF: u64 =
    nt_kernel_abi::ps_hosted_x64::ETHREAD_CLIENT_ID_PROCESS as u64;
const ETHREAD_CID_UNIQUE_THREAD_OFF: u64 =
    nt_kernel_abi::ps_hosted_x64::ETHREAD_CLIENT_ID_THREAD as u64;
const TEB_SELF_OFF: u64 = 0x30;
const TEB_CLIENT_ID_PROCESS_OFF: u64 = 0x40;
const TEB_CLIENT_ID_THREAD_OFF: u64 = 0x48;
const TEB_PROCESS_ENVIRONMENT_BLOCK_OFF: u64 = 0x60;
const PS_W32_THREAD_CALLOUT_INITIALIZE: u64 = 0;
const EPROCESS_WIN32PROCESS_OFF: u64 = nt_kernel_abi::ps_hosted_x64::EPROCESS_WIN32_PROCESS as u64;
const EPROCESS_WIN32_WINDOW_STATION_OFF: u64 =
    nt_kernel_abi::ps_hosted_x64::EPROCESS_WIN32_WINDOW_STATION as u64;

/// `PEPROCESS IoGetCurrentProcess()` / `PsGetCurrentProcess()` reads the selected KPCR context,
/// including the initialization caller which has no GUI runtime record.
extern "win64" fn s_current_process() -> u64 {
    unsafe { current_eprocess() }
}
extern "win64" fn s_current_thread() -> u64 {
    unsafe { current_ethread() }
}
/// `BOOLEAN PsIsSystemProcess(PEPROCESS Process)` compares the canonical initial object.
extern "win64" fn s_ps_is_system_process(process: u64) -> u8 {
    u8::from(crate::ps_bootstrap::is_initial_system_process(process))
}

/// `HANDLE PsGetProcessId(PEPROCESS Process)` reads the referenced native object, including
/// processes which have never acquired GUI state.
extern "win64" fn s_ps_get_process_id(process: u64) -> u64 {
    unsafe {
        read_volatile((process + nt_kernel_abi::ps_hosted_x64::EPROCESS_UNIQUE_PROCESS_ID as u64)
            as *const u64)
    }
}

/// `HANDLE PsGetCurrentThreadId()` — the routed client's current TID.
extern "win64" fn s_ps_get_current_thread_id() -> u64 {
    current_lane_ids().thread_id.load(Ordering::Relaxed)
}

/// `BOOLEAN KeIsAttachedProcess()` reads the selected KTHREAD's APC environment.
extern "win64" fn s_ke_is_attached_process() -> u8 {
    unsafe {
        let ethread = current_ethread();
        let tid = current_lane_ids().thread_id.load(Ordering::Relaxed);
        let selected = thread_context_index_for_ethread(ethread)
            .is_some_and(|index| {
                thread_ctx_tid(index) == tid
                    && thread_ctx_generation(index) != 0
                    && process_context_index_for_pid(thread_ctx_pid(index)).is_some_and(
                        |process| {
                            process_ctx_generation(process) == thread_ctx_generation(index)
                        },
                    )
            })
            || crate::ps_bootstrap::initial_system_projection().is_some_and(|system| {
                system.thread_body == ethread && u64::from(system.identity.thread_id()) == tid
            });
        if ethread == 0 || tid == 0 || !selected {
            crate::provider_bugcheck::report(0xc4, [0x4b454941, ethread, tid, 1]);
        }
        let index = read_volatile(
            (ethread + nt_kernel_abi::ps_hosted_x64::KTHREAD_APC_STATE_INDEX as u64) as *const u8,
        );
        if index > 1 {
            crate::provider_bugcheck::report(0xc4, [0x4b454941, ethread, u64::from(index), 2]);
        }
        index
    }
}

/// `HANDLE PsGetThreadId(PETHREAD Thread)` — resolve a thread body back to its selected TID.
extern "win64" fn s_ps_get_thread_id(thread: u64) -> u64 {
    unsafe {
        if let Some(index) = thread_context_index_for_ethread(thread) {
            return thread_ctx_tid(index);
        }
        if thread != 0 {
            read_volatile((thread + ETHREAD_CID_UNIQUE_THREAD_OFF) as *const u64)
        } else {
            0
        }
    }
}

/// `HANDLE PsGetThreadProcessId(PETHREAD Thread)` — resolve a thread body to its owning PID.
extern "win64" fn s_ps_get_thread_process_id(thread: u64) -> u64 {
    unsafe {
        if let Some(index) = thread_context_index_for_ethread(thread) {
            return thread_ctx_pid(index);
        }
        if thread != 0 {
            read_volatile((thread + ETHREAD_CID_UNIQUE_PROCESS_OFF) as *const u64)
        } else {
            0
        }
    }
}

/// `PEPROCESS PsGetThreadProcess(PETHREAD Thread)` reads the referenced native thread's owner.
extern "win64" fn s_ps_get_thread_process(thread: u64) -> u64 {
    unsafe { read_volatile((thread + KTHREAD_PROCESS_OFF) as *const u64) }
}

unsafe fn win32k_ps_broker_call(op: u64, object: u64, value: u64) -> (i32, u64, u64, u64) {
    let (words, status, out1, out2, out3) =
        crate::driver_launch::call_on4_raw((W32_PS_LABEL << 12) | 3, op, object, value, 0);
    if words != 4 {
        crate::provider_bugcheck::report(0xc4, [W32_PS_LABEL, object, words, status]);
    }
    (status as u32 as i32, out1, out2, out3)
}

/// Called only from the naked Win64 frame-capture shim after it has placed its fixed packet on
/// the provider stack. The executive authenticates and reads that packet using the paused lane;
/// this routine treats the reply as a count and never exposes an executive pointer to win32k.
#[unsafe(no_mangle)]
unsafe extern "win64" fn win32k_native_frame_chain_bridge(packet_va: u64) -> u32 {
    let (words, count, _, _, _) = unsafe {
        crate::driver_launch::call_on4_raw(
            (W32_FRAME_CHAIN_LABEL << 12) | 1,
            packet_va,
            0,
            0,
            0,
        )
    };
    if words != 1 || count > nt_unwind::kernel_frame_ingress::FRAME_CHAIN_RESULT_CAPACITY as u64 {
        unsafe {
            crate::provider_bugcheck::report(
                0xc4,
                [W32_FRAME_CHAIN_LABEL, packet_va, words, count],
            )
        }
    }
    count as u32
}

/// The pinned native setter receives a 32-bit session ID and returns void.
/// Root owns every KUSER alias, including aliases created after this call.
extern "win64" fn s_rtl_set_active_console_id(session_id: u32) {
    let (words, status, _, _, _) = unsafe {
        crate::driver_launch::call_on4_raw(
            (W32_ACTIVE_CONSOLE_LABEL << 12) | 1,
            u64::from(session_id), 0, 0, 0,
        )
    };
    if words != 4 || status != 0 {
        unsafe {
            crate::provider_bugcheck::report(
                0xc4,
                [W32_ACTIVE_CONSOLE_LABEL, u64::from(session_id), words, status],
            )
        }
    }
}

unsafe fn win32k_file_object_broker_call(
    operation: u64,
    object: u64,
    access: u64,
    mode: u64,
) -> (i32, u64, u64, u64) {
    let (words, status, out1, out2, out3) = crate::driver_launch::call_on4_raw(
        (W32_FILE_OBJECT_LABEL << 12) | 4,
        operation,
        object,
        access,
        mode,
    );
    if words != 4 {
        crate::provider_bugcheck::report(0xc4, [W32_FILE_OBJECT_LABEL, object, words, status]);
    }
    (status as u32 as i32, out1, out2, out3)
}

unsafe fn win32k_atom_broker_call(operation: u64, value: u64) -> (i32, u64) {
    let (_label, status, atom, _, _) =
        crate::driver_launch::call_on4((W32_ATOM_LABEL << 12) | 2, operation, value, 0, 0);
    (status as u32 as i32, atom)
}

/// One request against the attached client's address space; returns `(status, first, second)`.
unsafe fn win32k_mm_broker_call(request: VirtualMemoryRequest) -> (i32, u64, u64) {
    let [op, first, second, third] = request.encode();
    let (words, status, out1, out2, _) =
        crate::driver_launch::call_on4_raw((W32_MM_LABEL << 12) | 4, op, first, second, third);
    if words != 3 || status != status as u32 as u64 {
        crate::provider_bugcheck::report(0xc4, [W32_MM_LABEL, op, words, status]);
    }
    (status as u32 as i32, out1, out2)
}

extern "win64" fn s_mm_secure_virtual_memory(address: u64, size: u64, protection: u32) -> u64 {
    let (status, handle, _) = unsafe {
        win32k_mm_broker_call(VirtualMemoryRequest::Secure {
            address,
            size,
            protection,
        })
    };
    if status == 0 { handle } else { 0 }
}

extern "win64" fn s_mm_unsecure_virtual_memory(handle: u64) {
    let (status, _, _) = unsafe { win32k_mm_broker_call(VirtualMemoryRequest::Unsecure { handle }) };
    if status != 0 {
        panic!("executive MM broker rejected unsecure: {status:#010x}");
    }
}

#[cold]
fn reject_ps_broker(operation: &'static str, status: i32) -> ! {
    // Boot 44914465319 panicked here after a WM_MOUSEACTIVATE callback, and the serial line
    // carried only `!@file:line`. Name the rejected query before failing fast.
    print_str(b"[ps-broker-reject] op=");
    print_str(operation.as_bytes());
    print_str(b" status=0x");
    print_hex(status as u32);
    print_str(b"\n");
    panic!("executive Ps broker rejected {operation}: {status:#010x}")
}

fn query_kernel_process_state(process: u64) -> (u32, u32, u64) {
    let (status, exit_status, session_id, flags) =
        unsafe { win32k_ps_broker_call(W32_PS_OP_QUERY_PROCESS, process, 0) };
    if status != 0 {
        reject_ps_broker("process query", status);
    }
    (exit_status as u32, session_id as u32, flags)
}

fn query_kernel_thread_state(thread: u64) -> (u32, u32, u64) {
    let (status, exit_status, freeze_count, flags_and_priority) =
        unsafe { win32k_ps_broker_call(W32_PS_OP_QUERY_THREAD, thread, 0) };
    if status != 0 {
        reject_ps_broker("thread query", status);
    }
    (exit_status as u32, freeze_count as u32, flags_and_priority)
}

extern "win64" fn s_ps_get_process_job(process: u64) -> u64 {
    let (status, body, _, _) =
        unsafe { win32k_ps_broker_call(W32_PS_OP_QUERY_PROCESS_JOB, process, 0) };
    if status != 0 {
        reject_ps_broker("process job query", status);
    }
    body
}

extern "win64" fn s_ps_get_job_ui_restrictions_class(job: u64) -> u32 {
    let (status, restrictions, _, _) =
        unsafe { win32k_ps_broker_call(W32_PS_OP_QUERY_JOB_UI_RESTRICTIONS, job, 0) };
    if status != 0 || restrictions > u32::MAX as u64 {
        reject_ps_broker("job UI restrictions query", status);
    }
    restrictions as u32
}

extern "win64" fn s_ps_get_process_exit_status(process: u64) -> i32 {
    query_kernel_process_state(process).0 as i32
}

/// Return a pointer into the exact published Ps body. The process name is
/// projected before that body is aliased into win32k's address space.
extern "win64" fn s_ps_get_process_image_file_name(process: u64) -> u64 {
    let _ = query_kernel_process_state(process);
    process + nt_kernel_abi::ps_hosted_x64::EPROCESS_IMAGE_FILE_NAME as u64
}

/// Query the Process Manager's exact EPROCESS/image admission authority. A native AMD64 image
/// proves a null WOW64_PROCESS pointer; an unadmitted or foreign body is a visible error.
extern "win64" fn s_ps_get_process_wow64_process(process: u64) -> u64 {
    let (status, pointer, _, _) = unsafe {
        win32k_ps_broker_call(W32_PS_OP_QUERY_WOW64_PROCESS, process, 0)
    };
    if status != 0 {
        reject_ps_broker("WOW64 process query", status);
    }
    pointer
}

/// `PsGetProcessMitigationPolicyFlags` consults the exact Process Manager EPROCESS identity.
/// The pinned win32k calls selector 9 (ProcessFontDisablePolicy) and checks bit 0.
extern "win64" fn s_ps_get_process_mitigation_policy_flags(process: u64, selector: u32) -> u32 {
    let (status, flags, _, _) = unsafe {
        win32k_ps_broker_call(W32_PS_OP_QUERY_MITIGATION_FLAGS, process, u64::from(selector))
    };
    if status != 0 {
        reject_ps_broker("mitigation policy query", status);
    }
    if flags > u32::MAX as u64 {
        reject_ps_broker("mitigation policy query width", STATUS_INVALID_PARAMETER_I32);
    }
    flags as u32
}

extern "win64" fn s_ps_get_process_peb(process: u64) -> u64 {
    let (status, peb, _, _) = unsafe { win32k_ps_broker_call(W32_PS_OP_QUERY_PROCESS_PEB, process, 0) };
    if status != 0 {
        reject_ps_broker("process PEB query", status);
    }
    peb
}

extern "win64" fn s_ps_get_process_peb32(process: u64) -> u64 {
    let (status, peb32, _, _) =
        unsafe { win32k_ps_broker_call(W32_PS_OP_QUERY_PROCESS_PEB32, process, 0) };
    if status != 0 {
        reject_ps_broker("process PEB32 query", status);
    }
    peb32
}

extern "win64" fn s_ps_get_process_priority_class(process: u64) -> u32 {
    let (status, priority_class, _, _) = unsafe {
        win32k_ps_broker_call(W32_PS_OP_QUERY_PROCESS_PRIORITY_CLASS, process, 0)
    };
    if status != 0 {
        reject_ps_broker("process priority class query", status);
    }
    if priority_class > u8::MAX as u64 {
        reject_ps_broker("process priority class query width", STATUS_INVALID_PARAMETER_I32);
    }
    priority_class as u32
}

extern "win64" fn s_ps_set_process_priority_class(process: u64, priority_class: u32) {
    let (status, _, _, _) = unsafe {
        win32k_ps_broker_call(
            W32_PS_OP_SET_PROCESS_PRIORITY_CLASS,
            process,
            u64::from(priority_class),
        )
    };
    if status != 0 {
        reject_ps_broker("process priority class update", status);
    }
}

extern "win64" fn s_ps_set_process_priority_by_class(process: u64, mode: u32) {
    let (status, _, _, _) = unsafe {
        win32k_ps_broker_call(W32_PS_OP_SET_PROCESS_PRIORITY_BY_CLASS, process, u64::from(mode))
    };
    if status != 0 {
        reject_ps_broker("process priority by class update", status);
    }
}

extern "win64" fn s_ps_get_process_sequence_number(process: u64) -> u64 {
    let (status, sequence, _, _) =
        unsafe { win32k_ps_broker_call(W32_PS_OP_QUERY_PROCESS_SEQUENCE, process, 0) };
    if status != 0 {
        reject_ps_broker("process sequence query", status);
    }
    sequence
}

extern "win64" fn s_ps_get_current_process_wow64_process() -> u64 {
    s_ps_get_process_wow64_process(s_current_process())
}

extern "win64" fn s_ps_get_process_session_id(process: u64) -> u32 {
    query_kernel_process_state(process).1
}

extern "win64" fn s_ps_get_process_session_id_ex(process: u64) -> u32 {
    let (status, session_id, _, _) = unsafe {
        win32k_ps_broker_call(W32_PS_OP_QUERY_PROCESS_SESSION_ID_EX, process, 0)
    };
    if status != 0 {
        reject_ps_broker("process session ID Ex query", status);
    }
    session_id as u32
}

extern "win64" fn s_ps_get_current_process_session_id() -> u32 {
    query_kernel_process_state(s_current_process()).1
}

extern "win64" fn s_ps_get_process_exit_process_called(process: u64) -> u8 {
    (query_kernel_process_state(process).2 & 1 != 0) as u8
}

extern "win64" fn s_ps_is_thread_terminating(thread: u64) -> u8 {
    (query_kernel_thread_state(thread).2 & 1 != 0) as u8
}

extern "win64" fn s_ps_get_thread_freeze_count(thread: u64) -> u32 {
    query_kernel_thread_state(thread).1
}

extern "win64" fn s_ps_is_system_thread(thread: u64) -> u8 {
    (query_kernel_thread_state(thread).2 & 2 != 0) as u8
}

extern "win64" fn s_ke_set_priority_thread(thread: u64, priority: i32) -> i32 {
    let (status, previous, _, _) = unsafe {
        win32k_ps_broker_call(
            W32_PS_OP_SET_THREAD_PRIORITY,
            thread,
            priority as u32 as u64,
        )
    };
    if status != 0 {
        reject_ps_broker("thread priority update", status);
    }
    previous as u32 as i32
}

extern "win64" fn s_zw_yield_execution() -> i32 {
    let (status, _, _, _) = unsafe {
        win32k_ps_broker_call(W32_PS_OP_YIELD_EXECUTION, s_current_thread(), 0)
    };
    status
}

/// `PACCESS_TOKEN PsReferencePrimaryToken(PEPROCESS Process)` — reference the selected process's
/// primary-token object. The token metadata is owned by the executive ProcessManager and delivered
/// in the win32k dispatch request; missing metadata is a visible NULL result.
extern "win64" fn s_ps_reference_primary_token(process: u64) -> u64 {
    unsafe {
        let Some(index) = process_context_index_for_eprocess(process) else {
            let n = WIN32K_PRIMARY_TOKEN_REFERENCE_FAILURES.fetch_add(1, Ordering::Relaxed);
            if n < 16 {
                print_str(b"[win32k-token] ERROR: PsReferencePrimaryToken unknown EPROCESS=0x");
                print_hex((process >> 32) as u32);
                print_hex(process as u32);
                print_str(b"\n");
            }
            return 0;
        };
        let token = ensure_primary_token_object(index);
        if token == 0 {
            let n = WIN32K_PRIMARY_TOKEN_REFERENCE_FAILURES.fetch_add(1, Ordering::Relaxed);
            if n < 16 {
                print_str(b"[win32k-token] ERROR: PsReferencePrimaryToken missing token pid=");
                print_u64(process_ctx_pid(index));
                print_str(b"\n");
            }
            return 0;
        }
        if let Err(status) = retain_primary_token_pointer(index) {
            let n = WIN32K_PRIMARY_TOKEN_REFERENCE_FAILURES.fetch_add(1, Ordering::Relaxed);
            if n < 16 {
                print_str(b"[win32k-token] ERROR: PsReferencePrimaryToken retain failed pid=");
                print_u64(process_ctx_pid(index));
                print_str(b" status=0x");
                print_hex(status as u32);
                print_str(b"\n");
            }
            return 0;
        }
        token
    }
}

extern "win64" fn s_ps_dereference_primary_token(token: u64) {
    let Some(index) = (unsafe { token_context_index(token) }) else {
        panic!("PsDereferencePrimaryToken rejected unknown token {token:#x}");
    };
    unsafe { release_primary_token_pointer(index) }
        .unwrap_or_else(|status| reject_ps_broker("primary token pointer release", status));
}

/// `PACCESS_TOKEN PsReferenceImpersonationToken(...)` — no hosted win32k caller currently carries a
/// thread impersonation token in the component context, so report the native no-token shape.
extern "win64" fn s_ps_reference_impersonation_token(
    _thread: u64,
    copy_on_open: *mut u8,
    effective_only: *mut u8,
    impersonation_level: *mut u32,
) -> u64 {
    unsafe {
        if !copy_on_open.is_null() {
            write_unaligned(copy_on_open, 0);
        }
        if !effective_only.is_null() {
            write_unaligned(effective_only, 0);
        }
        if !impersonation_level.is_null() {
            write_unaligned(impersonation_level, 0);
        }
    }
    0
}

/// `NTSTATUS ZwOpenThreadToken(HANDLE ThreadHandle, ACCESS_MASK DesiredAccess, BOOLEAN OpenAsSelf,
/// PHANDLE TokenHandle)`. No hosted win32k thread currently carries an impersonation token, so the
/// native result is `STATUS_NO_TOKEN` and the caller can fall back to `ZwOpenProcessToken`.
extern "win64" fn s_zw_open_thread_token(
    _thread_handle: u64,
    _desired_access: u64,
    _open_as_self: u64,
    token_handle: *mut u64,
) -> i32 {
    if token_handle.is_null() {
        return STATUS_ACCESS_VIOLATION_I32;
    }
    unsafe {
        write_unaligned(token_handle, 0);
    }
    STATUS_NO_TOKEN_I32
}

/// `NTSTATUS ZwOpenProcessToken(HANDLE ProcessHandle, ACCESS_MASK DesiredAccess,
/// PHANDLE TokenHandle)`. Open a handle to the selected GUI process's primary token object.
extern "win64" fn s_zw_open_process_token(
    process_handle: u64,
    desired_access: u64,
    token_handle: *mut u64,
) -> i32 {
    if token_handle.is_null() {
        return STATUS_ACCESS_VIOLATION_I32;
    }
    unsafe {
        write_unaligned(token_handle, 0);
        if desired_access & TOKEN_QUERY_ACCESS == 0 {
            return STATUS_INVALID_PARAMETER_I32;
        }
        if process_handle != u64::MAX && process_handle != FAKE_PROCESS_HANDLE {
            return STATUS_INVALID_HANDLE_I32;
        }
        let Some(index) = current_process_context_index() else {
            return STATUS_INVALID_HANDLE_I32;
        };
        let token = ensure_primary_token_object(index);
        if token == 0 {
            return STATUS_NO_TOKEN_I32;
        }
        let handle = match register_token_handle(token) {
            Ok(handle) => handle,
            Err(status) => return status,
        };
        write_unaligned(token_handle, handle);
        0
    }
}

/// `NTSTATUS ZwQueryInformationToken(HANDLE TokenHandle, TOKEN_INFORMATION_CLASS Class,
/// PVOID Buffer, ULONG Length, PULONG ReturnLength)`. The service window-station security path only
/// needs `TokenUser`; return the native `TOKEN_USER` layout from the process primary token.
extern "win64" fn s_zw_query_information_token(
    token_handle: u64,
    token_information_class: u64,
    token_information: u64,
    token_information_length: u64,
    return_length: *mut u32,
) -> i32 {
    if return_length.is_null() {
        return STATUS_ACCESS_VIOLATION_I32;
    }
    if token_information_class != TOKEN_INFORMATION_CLASS_USER {
        return STATUS_INVALID_INFO_CLASS_I32;
    }
    let Some(token) = (unsafe { token_for_handle(token_handle) }) else {
        return STATUS_INVALID_HANDLE_I32;
    };
    let mut sid = [0u8; WIN32K_TOKEN_USER_SID_MAX];
    let Some(sid_len) = (unsafe { primary_token_user_sid(token, &mut sid) }) else {
        return STATUS_NO_TOKEN_I32;
    };
    let needed = 16usize + sid_len;
    unsafe {
        write_unaligned(return_length, needed as u32);
    }
    if token_information_length < needed as u64 {
        return STATUS_BUFFER_TOO_SMALL_I32;
    }
    if token_information == 0 {
        return STATUS_ACCESS_VIOLATION_I32;
    }
    unsafe {
        write_unaligned(token_information as *mut u64, token_information + 16);
        write_unaligned((token_information + 8) as *mut u32, 0);
        write_unaligned((token_information + 12) as *mut u32, 0);
        let sid_out = (token_information + 16) as *mut u8;
        let mut i = 0usize;
        while i < sid_len {
            write_volatile(sid_out.add(i), sid[i]);
            i += 1;
        }
    }
    0
}

/// `NTSTATUS PsLookupProcessByProcessId(HANDLE ProcessId, PEPROCESS *Process)` — resolve a PID to
/// its runtime-owned EPROCESS body. Unknown non-zero PIDs remain visible as failure so callers do not
/// silently attach to the wrong GUI process identity.
extern "win64" fn s_ps_lookup_process_by_id(process_id: u64, process_out: *mut u64) -> i32 {
    if process_out.is_null() {
        return STATUS_ACCESS_VIOLATION_I32;
    }
    unsafe { write_volatile(process_out, 0) };
    let (status, process, _, _) =
        unsafe { win32k_ps_broker_call(W32_PS_OP_LOOKUP_PROCESS, process_id, 0) };
    if status != 0 {
        return status;
    }
    if process == 0 {
        reject_ps_broker("process lookup returned a null object", STATUS_INVALID_HANDLE_I32);
    }
    unsafe { write_volatile(process_out, process) };
    0
}

extern "win64" fn s_ps_lookup_thread_by_id(thread_id: u64, thread_out: *mut u64) -> i32 {
    if thread_out.is_null() {
        return STATUS_ACCESS_VIOLATION_I32;
    }
    unsafe { write_volatile(thread_out, 0) };
    let (status, thread, _, _) =
        unsafe { win32k_ps_broker_call(W32_PS_OP_LOOKUP_THREAD, thread_id, 0) };
    if status != 0 {
        return status;
    }
    if thread == 0 {
        reject_ps_broker("thread lookup returned a null object", STATUS_INVALID_HANDLE_I32);
    }
    unsafe { write_volatile(thread_out, thread) };
    0
}
/// `PVOID PsGetCurrentProcessWin32Process()` — the selected client's process win32 slot.
extern "win64" fn s_get_current_win32process() -> u64 {
    unsafe {
        let process = current_eprocess();
        if process == 0 {
            0
        } else {
            read_volatile((process + EPROCESS_WIN32PROCESS_OFF) as *const u64)
        }
    }
}

/// `PVOID PsGetProcessWin32Process(PEPROCESS)` — the win32 slot attached to the supplied process.
extern "win64" fn s_get_process_win32process(process: u64) -> u64 {
    unsafe {
        if process == 0 {
            0
        } else {
            read_volatile((process + EPROCESS_WIN32PROCESS_OFF) as *const u64)
        }
    }
}

/// `PVOID PsGetCurrentThreadWin32Thread()` — the selected client's thread win32 slot.
extern "win64" fn s_get_current_win32thread() -> u64 {
    unsafe { current_w32thread() }
}

/// `PVOID PsGetThreadWin32Thread(PETHREAD)` — read the slot from a specific thread body.
extern "win64" fn s_get_thread_win32thread(thread: u64) -> u64 {
    unsafe {
        if let Some(index) = thread_context_index_for_ethread(thread) {
            let w32thread = thread_ctx_w32thread(index);
            if w32thread != 0 {
                return w32thread;
            }
        }
        if thread != 0 {
            let field = read_volatile((thread + KTHREAD_WIN32THREAD_OFF) as *const u64);
            if field != 0 {
                return field;
            }
        }
        0
    }
}
/// `VOID PsSetProcessWin32Process(PEPROCESS Process, PVOID W32Process, PVOID OldValue)` — park the
/// W32PROCESS pointer on the process body win32k passed us.
extern "win64" fn s_set_win32process(process: u64, w32process: u64, old: u64) -> i32 {
    unsafe {
        if process == 0 {
            return 0xC000_000Du32 as i32; // STATUS_INVALID_PARAMETER
        }
        let context_index = process_context_index_for_eprocess(process);
        if w32process != 0
            && context_index.is_some_and(|index| process_ctx_terminating(index) != 0)
        {
            return 0xC000_010Au32 as i32; // STATUS_PROCESS_IS_TERMINATING
        }
        let field = (process + EPROCESS_WIN32PROCESS_OFF) as *mut u64;
        let previous = read_volatile(field);
        if w32process != 0 {
            if previous != 0 {
                return 0xC000_010Au32 as i32; // STATUS_PROCESS_IS_TERMINATING
            }
            write_volatile(field, w32process);
        } else if previous == old {
            write_volatile(field, 0);
        } else {
            return 0xC000_0001u32 as i32; // STATUS_UNSUCCESSFUL
        }
        if let Some(index) = context_index {
            set_process_ctx_w32process(index, w32process);
            if index == current_process_context_index().unwrap_or(usize::MAX) {
                write_volatile(current_w32process_slot() as *mut u64, w32process);
            }
            if let Some(thread_index) = current_thread_context_index() {
                publish_selected_context(index, thread_index);
            }
        }
    };
    0
}
/// `PVOID PsSetThreadWin32Thread(PETHREAD Thread, PVOID Win32Thread, PVOID OldWin32Thread)` —
/// `ntoskrnl/ps/thread.c:909`. Stores the pointer in **the thread object** (`Thread->Tcb.Win32Thread`
/// at [`KTHREAD_WIN32THREAD_OFF`]) and returns the previous value; a NULL `Win32Thread` is the RESET
/// form, which only takes effect when the current value matches `OldWin32Thread`.
///
/// The lane-local compatibility cell is kept in lockstep for current-thread imports, but the
/// *thread-object* store is the load-bearing half: win32k inlines
/// `PsGetCurrentThread()->Tcb.Win32Thread` and never goes through the export.
extern "win64" fn s_set_win32thread(thread: u64, w32thread: u64, old: u64) -> u64 {
    unsafe {
        let thread = if thread == 0 {
            current_ethread()
        } else {
            thread
        };
        let context_index = thread_context_index_for_ethread(thread);
        let field = (thread + KTHREAD_WIN32THREAD_OFF) as *mut u64;
        let previous = read_volatile(field);
        if w32thread != 0 || previous == old {
            write_volatile(field, w32thread);
            if let Some(index) = context_index {
                set_thread_ctx_w32thread(index, w32thread);
                if let Some(process_index) = current_process_context_index() {
                    publish_selected_context(process_index, index);
                }
            }
            if thread == current_ethread() {
                write_volatile(current_w32thread_slot() as *mut u64, w32thread);
            }
        }
        previous
    }
}

#[repr(C)]
struct Win32JobCalloutParameters {
    job: u64,
    callout_type: u32,
    _padding: u32,
    data: u64,
}

pub const PS_W32_JOB_CALLOUT_SET_INFORMATION: u32 = 0;
pub const PS_W32_JOB_CALLOUT_ADD_PROCESS: u32 = 1;
pub const PS_W32_JOB_CALLOUT_TERMINATE: u32 = 2;
/// Component-private inverse of `AddProcess`, used only if Ps publication rolls back or a real
/// W32PROCESS is deleted before its EJOB.
pub const PS_W32_JOB_CONTROL_REMOVE_PROCESS: u32 = 3;

static mut WIN32_JOB_UI_POLICY: core::mem::MaybeUninit<nt_win32k_job::JobUiPolicyStore> =
    core::mem::MaybeUninit::uninit();
static mut WIN32_JOB_UI_POLICY_INITIALIZED: bool = false;

unsafe fn win32_job_ui_policy() -> &'static mut nt_win32k_job::JobUiPolicyStore {
    if !WIN32_JOB_UI_POLICY_INITIALIZED {
        core::ptr::addr_of_mut!(WIN32_JOB_UI_POLICY).write(core::mem::MaybeUninit::new(
            nt_win32k_job::JobUiPolicyStore::new(),
        ));
        WIN32_JOB_UI_POLICY_INITIALIZED = true;
    }
    (&mut *core::ptr::addr_of_mut!(WIN32_JOB_UI_POLICY)).assume_init_mut()
}

unsafe fn set_win32_job_information(job: u64, restrictions: u32) -> u32 {
    let policy = win32_job_ui_policy();
    let token = match policy.job_token(job) {
        Some(token) => token,
        None => {
            let token = reclaiming_pool_alloc(16);
            if token == 0 {
                return nt_win32k_job::STATUS_INSUFFICIENT_RESOURCES;
            }
            write_volatile(token as *mut u64, job);
            write_volatile((token + 8) as *mut u32, restrictions);
            if let Err(status) = policy.register_job(job, token, restrictions) {
                reclaiming_pool_free(token);
                return status;
            }
            return nt_win32k_job::STATUS_SUCCESS;
        }
    };
    let members = match policy.members(job) {
        Ok(members) => members,
        Err(status) => return status,
    };
    for &process in members {
        let current = read_volatile((process + PROCESSINFO_PW32JOB_OFF) as *const u64);
        if current != 0 && current != token {
            return nt_win32k_job::STATUS_INVALID_PARAMETER;
        }
    }
    match policy.set_restrictions(job, restrictions) {
        Ok(()) => {
            write_volatile((token + 8) as *mut u32, restrictions);
            for &process in policy
                .members(job)
                .expect("registered win32k job remains live during its callout")
            {
                write_volatile(
                    (process + PROCESSINFO_PW32JOB_OFF) as *mut u64,
                    nt_win32k_job::process_job_token(restrictions, token),
                );
            }
            nt_win32k_job::STATUS_SUCCESS
        }
        Err(status) => status,
    }
}

unsafe fn add_process_to_win32_job(job: u64, process: u64) -> u32 {
    let policy = win32_job_ui_policy();
    let Some(token) = policy.job_token(job) else {
        return nt_win32k_job::STATUS_INVALID_HANDLE;
    };
    let slot = (process + PROCESSINFO_PW32JOB_OFF) as *mut u64;
    let current = read_volatile(slot);
    if current != 0 && current != token {
        return nt_win32k_job::STATUS_ACCESS_DENIED;
    }
    match policy.add_process(job, process) {
        Ok(token) => {
            let restrictions = match policy.restrictions(job) {
                Ok(restrictions) => restrictions,
                Err(status) => return status,
            };
            write_volatile(slot, nt_win32k_job::process_job_token(restrictions, token));
            nt_win32k_job::STATUS_SUCCESS
        }
        Err(status) => status,
    }
}

unsafe fn remove_process_from_win32_job(job: u64, process: u64) -> u32 {
    let policy = win32_job_ui_policy();
    let Some(token) = policy.job_token(job) else {
        return nt_win32k_job::STATUS_SUCCESS;
    };
    if !policy.process_in_job(job, process) {
        return nt_win32k_job::STATUS_SUCCESS;
    }
    let slot = (process + PROCESSINFO_PW32JOB_OFF) as *mut u64;
    let current = read_volatile(slot);
    if current != 0 && current != token {
        return nt_win32k_job::STATUS_INVALID_PARAMETER;
    }
    match policy.remove_process(job, process) {
        Ok(_) => {
            write_volatile(slot, 0);
            nt_win32k_job::STATUS_SUCCESS
        }
        Err(status) => status,
    }
}

unsafe fn terminate_win32_job(job: u64) -> u32 {
    let policy = win32_job_ui_policy();
    if !policy.contains_job(job) {
        return nt_win32k_job::STATUS_SUCCESS;
    }
    let removed = match policy.take_job(job) {
        Ok(removed) => removed,
        Err(status) => return status,
    };
    for process in removed.members {
        let slot = (process + PROCESSINFO_PW32JOB_OFF) as *mut u64;
        if read_volatile(slot) == removed.token {
            write_volatile(slot, 0);
        }
    }
    reclaiming_pool_free(removed.token);
    nt_win32k_job::STATUS_SUCCESS
}

extern "win64" fn s_win32_job_callout(parameters: u64) -> i32 {
    if parameters == 0 {
        return nt_win32k_job::STATUS_INVALID_PARAMETER as i32;
    }
    unsafe {
        let parameters = &*(parameters as *const Win32JobCalloutParameters);
        let status = match parameters.callout_type {
            PS_W32_JOB_CALLOUT_SET_INFORMATION => {
                set_win32_job_information(parameters.job, parameters.data as u32)
            }
            PS_W32_JOB_CALLOUT_ADD_PROCESS => {
                add_process_to_win32_job(parameters.job, parameters.data)
            }
            PS_W32_JOB_CALLOUT_TERMINATE => terminate_win32_job(parameters.job),
            _ => nt_win32k_job::STATUS_INVALID_PARAMETER,
        };
        status as i32
    }
}

/// `PsEstablishWin32Callouts(PWIN32_CALLOUTS_FG CalloutData)` — compose and publish win32k's
/// callout table. ReactOS leaves `JobCallout` empty; this component supplies that missing provider
/// as part of its win32k personality rather than teaching the executive GUI policy.
extern "win64" fn s_establish_win32_callouts(callout_data: u64) -> i32 {
    if callout_data != 0 {
        unsafe {
            let _ = win32_job_ui_policy();
            // NT5/ReactOS WIN32_CALLOUTS_FPNS contains sixteen pointers on x64.
            for i in 0..(0x80u64 / 8) {
                let v = read_volatile((callout_data + i * 8) as *const u64);
                write_volatile((WIN32_CALLOUTS + i * 8) as *mut u64, v);
            }
            let job_callout = s_win32_job_callout as *const () as usize as u64;
            write_volatile(
                (WIN32_CALLOUTS + WIN32_CALLOUT_JOB_OFF) as *mut u64,
                job_callout,
            );
            let sh = WIN32K_SHARED_VADDR;
            write_volatile((sh + SH_CALLOUT_TABLE) as *mut u64, WIN32_CALLOUTS);
            write_volatile(
                (sh + SH_CALLOUT_PROCESS) as *mut u64,
                read_volatile(WIN32_CALLOUTS as *const u64),
            );
            write_volatile(
                (sh + SH_CALLOUT_THREAD) as *mut u64,
                read_volatile((WIN32_CALLOUTS + 8) as *const u64),
            );
            write_volatile(
                (sh + SH_CALLOUT_GLOBAL_ATOM) as *mut u64,
                read_volatile((WIN32_CALLOUTS + 2 * 8) as *const u64),
            );
            write_volatile((sh + SH_CALLOUT_JOB) as *mut u64, job_callout);
            write_volatile(
                (sh + SH_CALLOUT_BATCH_FLUSH) as *mut u64,
                read_volatile((WIN32_CALLOUTS + WIN32_CALLOUT_BATCH_FLUSH_OFF) as *const u64),
            );
        }
    }
    0
}

// --- win32k Ob object layer (DESKTOP + WINDOWSTATION) ----------------------------------------
//
// win32k creates/opens real DESKTOP and WINDOWSTATION_OBJECT bodies through the ntoskrnl Ob* API
// (ObOpenObjectByName / ObCreateObject / ObInsertObject / ObReferenceObjectByHandle). Previously
// these all fell to `s_zero` (returned STATUS_SUCCESS but wrote no handle/object) so
// IntCreateDesktop got Context==FALSE and returned early WITHOUT building the desktop window graph.
// Backed by REAL object bodies (allocated from the win32k pool) + the handle→(type, body) registry
// that lives in `nt_object_manager::win32k_ob` (a raw-pointer, alloc-free, host-tested primitive),
// IntCreateDesktop advances past the Ob early-return into the window-manager graph
// (IntGetAndReferenceClass(WC_DESKTOP) etc.).
//
// The trampolines below are thin win64-ABI shims: they classify the type-object pointer win32k
// passes into an `ObKind`, allocate bodies from the win32k pool and keep them in `OBJ_TABLE`
// (bodies, counts, names, security). Handles live in each caller's ProcessManager table and are
// published, resolved and closed through the root broker (`user_object_handle`).
use nt_object_manager::win32k_ob::{ObKind, DESKTOP_BODY_SIZE};
use nt_object_manager::win32k_user_objects::{
    UserObjectError, UserObjectName, UserObjectRelease, UserObjectStore,
};

/// The provider's USER object bodies. Win32k serializes access; no borrow spans a callout.
static mut OBJ_TABLE: UserObjectStore = UserObjectStore::new();

pub(crate) mod object_security;
pub(crate) mod directory_object;
pub(crate) mod named_event;
mod file_close;
mod file_open;
pub(crate) mod font_path_receipt;
mod font_path_receipt_fields;
mod section_create;
mod mm_section;
mod section_map;
mod section_unmap;
mod file_query;
mod file_cancel;
mod file_read;
mod file_ioctl;
pub(crate) mod file_ioctl_target;
mod file_object_query;
mod object_handle_flags;
mod user_object_handle;
#[path = "win32k_subsystem/process_information_query.rs"]
mod process_information_query;
pub(crate) use object_security::census as object_security_census;
pub(crate) use object_security::print_assignment_stats as print_object_security_assignment_stats;

/// The stored descriptor of exactly one USER body generation, for root NtQuerySecurityObject.
/// The root reads the provider's store directly here: a synchronous root syscall has no channel
/// into the provider.
pub(crate) unsafe fn user_object_security_descriptor_for(
    target: nt_process::user_object_handle::UserObjectTarget,
) -> Option<Option<&'static [u8]>> {
    (*core::ptr::addr_of!(OBJ_TABLE)).security_descriptor_for(target.body, target.generation)
}

/// Replace the descriptor of exactly one USER body generation (root NtSetSecurityObject).
pub(crate) unsafe fn set_user_object_security_descriptor_for(
    target: nt_process::user_object_handle::UserObjectTarget,
    descriptor: &[u8],
) -> bool {
    (&mut *core::ptr::addr_of_mut!(OBJ_TABLE))
        .set_security_descriptor_for(target.body, target.generation, descriptor)
}

/// Classify the `OBJECT_TYPE` pointer win32k passed into an [`ObKind`] (`None` = an unrecognized
/// type). The pointer is the value held in win32k's imported `ExDesktopObjectType` /
/// `ExWindowStationObjectType` data cell — now the address of a **real** `OBJECT_TYPE` static (see
/// [`object_type_cell_value`] / [`nt_object_manager::object_type`]). Discrimination is delegated to
/// the host-tested crate, which compares against those static addresses.
fn classify_type(obj_type: u64) -> Option<ObKind> {
    nt_object_manager::win32k_ob::classify(obj_type)
}

/// `ObGetObjectType` receives an object body, not a handle. The USER ledger owns both
/// published window stations/desktops and provisional bodies before `ObInsertObject`.
/// An unknown or untyped body has no authoritative `OBJECT_TYPE` pointer.
extern "win64" fn s_ob_get_object_type(object: u64) -> u64 {
    unsafe { (&*core::ptr::addr_of!(OBJ_TABLE)).object_type_addr_by_body(object) }.unwrap_or(0)
}

unsafe fn ps_projection_object_type(object: u64) -> Option<u64> {
    let (status, kind, _, _) = win32k_ps_broker_call(W32_PS_OP_QUERY_OBJECT_KIND, object, 0);
    if status != 0 {
        crate::provider_bugcheck::report(
            0xc4,
            [W32_PS_LABEL, object, status as u32 as u64, kind],
        );
    }
    match kind {
        0 => None,
        1 => Some(nt_object_manager::object_type::process_object_type_addr()),
        2 => Some(nt_object_manager::object_type::thread_object_type_addr()),
        _ => crate::provider_bugcheck::report(0xc4, [W32_PS_LABEL, object, 0, kind]),
    }
}

extern "win64" fn s_ob_reference_object_by_pointer(
    object: u64,
    desired_access: u32,
    object_type: u64,
    access_mode: u8,
) -> i32 {
    // `ObReferenceObjectByPointer` performs no access check: `DesiredAccess` is unused and only
    // the object type is validated (`ntoskrnl/ob/obref.c`).
    let _ = desired_access;
    if object == 0 {
        return STATUS_INVALID_HANDLE_I32;
    }
    if access_mode > 1 {
        return STATUS_INVALID_PARAMETER_I32;
    }

    let table = user_object_handle::store();
    if let Some(kind) = table.kind_by_body(object) {
        if kind == ObKind::Other {
            return STATUS_OBJECT_TYPE_MISMATCH;
        }
        if !nt_object_manager::win32k_ob::object_type_matches(kind, object_type) {
            return STATUS_OBJECT_TYPE_MISMATCH;
        }
        return table
            .reference(object)
            .map(|_| 0)
            .unwrap_or(STATUS_INSUFFICIENT_RESOURCES_I32);
    }

    let expected_type = if let Some(kind) = unsafe { ps_projection_object_type(object) } {
        kind
    } else if unsafe { provider_event_projection_contains(object) } {
        nt_object_manager::object_type::event_object_type_addr()
    } else if unsafe { (&*core::ptr::addr_of!(WIN32K_LPC_PORT_REFERENCES)).contains(object) } {
        nt_object_manager::object_type::port_object_type_addr()
    } else {
        0
    };
    if expected_type != 0 {
        if object_type != 0 && object_type != expected_type {
            return STATUS_OBJECT_TYPE_MISMATCH;
        }
        s_ob_reference_object(object);
        return 0;
    }
    if unsafe { token_context_index(object).is_some() } || provider_pool_contains(object) {
        if object_type != 0 {
            return STATUS_OBJECT_TYPE_MISMATCH;
        }
        s_ob_reference_object(object);
        return 0;
    }
    if object_type != 0 && object_type != nt_object_manager::object_type::device_object_type_addr() {
        return STATUS_OBJECT_TYPE_MISMATCH;
    }
    unsafe { crate::driver_launch::win32k_device_pointers::reference(object) }
        .map(|_| 0).unwrap_or_else(|status| status)
}

extern "win64" fn s_ob_reference_object(object: u64) -> u64 {
    match user_object_handle::store().reference(object) {
        Ok(count) => return count as u64,
        Err(UserObjectError::Unknown) => {}
        Err(error) => panic!("USER object pointer reference failed: {error:?}"),
    }
    if unsafe { (&*core::ptr::addr_of!(WIN32K_LPC_PORT_REFERENCES)).contains(object) } {
        return unsafe {
            (&mut *core::ptr::addr_of_mut!(WIN32K_LPC_PORT_REFERENCES))
                .reference(object)
                .expect("retained LPC object disappeared during reference") as u64
        };
    }
    if unsafe { ps_projection_object_type(object).is_some() } {
        let (status, references, _, _) =
            unsafe { win32k_ps_broker_call(W32_PS_OP_RETAIN_POINTER, object, 0) };
        if status != 0 {
            reject_ps_broker("object pointer retain", status);
        }
        return references;
    }
    if let Some(index) = unsafe { token_context_index(object) } {
        return unsafe { retain_primary_token_pointer(index) }
            .unwrap_or_else(|status| reject_ps_broker("token pointer retain", status))
            as u64;
    }
    if provider_pool_contains(object) {
        unsafe {
            let _guard = lock_section_descriptors().expect("session Section list lock unavailable");
            if registered_section_descriptor(object) {
                return retain_section(object as *mut u8)
                    .unwrap_or_else(|| panic!("retired session Section pointer retained"));
            }
        }
        match unsafe { mm_section::reference(object, false) } {
            Ok(count) => return count,
            Err(STATUS_INVALID_HANDLE_I32) => {},
            Err(status) => panic!("Section pointer retain failed: {status:#010x}"),
        }
        let (file_status, file_count, _, _) = unsafe {
            win32k_file_object_broker_call(W32_FILE_OBJECT_REFERENCE_POINTER, object, 0, 0)
        };
        if file_status == 0 {
            return file_count;
        }
        if file_status != STATUS_INVALID_HANDLE_I32 {
            panic!("File projection retain failed: {file_status:#010x}");
        }
    }
    if !provider_event_projection_contains(object) {
        return unsafe { crate::driver_launch::win32k_device_pointers::reference(object) }
            .unwrap_or_else(|status| panic!("Device pointer reference failed: {status:#010x}"));
    }
    let (status, count, _, _) =
        unsafe { win32k_event_broker_call(W32_EVENT_OP_RETAIN_POINTER, object, 0, 0) };
    assert_eq!(status, 0, "projected Event reference failed");
    count
}

unsafe fn trace_user_object_reference_underflow(
    object: u64,
    kind: Option<ObKind>,
    counts: (u32, u32),
) {
    let eprocess = current_eprocess();
    let ethread = current_ethread();
    let process = process_context_index_for_eprocess(eprocess).map(|index| {
        (
            process_ctx_pi(index),
            process_ctx_pid(index),
            process_ctx_generation(index),
        )
    });
    let thread = thread_context_index_for_ethread(ethread).map(|index| {
        (
            thread_ctx_tid(index),
            thread_ctx_pid(index),
            thread_ctx_generation(index),
        )
    });

    print_str(b"[win32k-ob-underflow] body=0x");
    print_win32k_hex64(object);
    print_str(b" kind=");
    print_str(match kind {
        Some(ObKind::Desktop) => b"Desktop",
        Some(ObKind::WindowStation) => b"WindowStation",
        Some(ObKind::Other) => b"Other",
        None => b"unknown",
    });
    print_str(b" pointers=");
    print_u64(counts.0 as u64);
    print_str(b" handles=");
    print_u64(counts.1 as u64);
    print_str(b" eprocess=0x");
    print_win32k_hex64(eprocess);
    if let Some((pi, pid, generation)) = process {
        print_str(b" pi=");
        print_u64(pi);
        print_str(b" pid=");
        print_u64(pid);
        print_str(b" process-generation=");
        print_u64(generation);
    } else {
        print_str(b" process-context=absent");
    }
    print_str(b" ethread=0x");
    print_win32k_hex64(ethread);
    if let Some((tid, pid, generation)) = thread {
        print_str(b" tid=");
        print_u64(tid);
        print_str(b" thread-pid=");
        print_u64(pid);
        print_str(b" thread-process-generation=");
        print_u64(generation);
    } else {
        print_str(b" thread-context=absent");
    }
    print_str(b"\n");
}

extern "win64" fn s_ob_dereference_object(object: u64) -> u64 {
    let counts = user_object_handle::store()
        .counts(object)
        .map(|counts| (user_object_handle::store().kind_by_body(object), counts));
    match user_object_handle::store().dereference(object) {
        Ok(UserObjectRelease::Retained { pointers, .. }) => return pointers as u64,
        Ok(UserObjectRelease::Final(identity)) => {
            unsafe { user_object_handle::finalize(identity) };
            return 0;
        }
        Err(UserObjectError::Unknown) => {}
        Err(_) => {
            let (kind, counts) = counts.expect("a refused USER release names a live body");
            unsafe { trace_user_object_reference_underflow(object, kind, counts) };
            panic!("USER object pointer reference underflow");
        }
    }
    if unsafe { (&*core::ptr::addr_of!(WIN32K_LPC_PORT_REFERENCES)).contains(object) } {
        let remaining = unsafe {
            (&mut *core::ptr::addr_of_mut!(WIN32K_LPC_PORT_REFERENCES))
                .dereference_nonfinal(object)
                .expect("retained LPC object disappeared during dereference")
        };
        if let Some(remaining) = remaining {
            return remaining as u64;
        }
        let (status, _) = unsafe { request_lpc_service(LPC_SERVICE_RELEASE_PORT, object, &[]) };
        assert_eq!(status, 0, "retained LPC object release failed");
        assert!(unsafe {
            (&mut *core::ptr::addr_of_mut!(WIN32K_LPC_PORT_REFERENCES))
                .complete_final_release(object)
        });
        return 0;
    }
    if unsafe { ps_projection_object_type(object).is_some() } {
        let (status, references, _, _) =
            unsafe { win32k_ps_broker_call(W32_PS_OP_RELEASE_POINTER, object, 0) };
        if status != 0 {
            reject_ps_broker("object pointer release", status);
        }
        return references;
    }
    if let Some(index) = unsafe { token_context_index(object) } {
        return unsafe { release_primary_token_pointer(index) }
            .unwrap_or_else(|status| reject_ps_broker("token pointer release", status))
            as u64;
    }
    if provider_pool_contains(object) {
        unsafe {
            let released = {
                let _guard = lock_section_descriptors().expect("session Section list lock unavailable");
                registered_section_descriptor(object).then(|| {
                    let remaining = release_section(object as *mut u8)
                        .unwrap_or_else(|| panic!("session Section pointer reference underflow"));
                    let retire = section_may_retire(object as *const u8);
                    if retire {
                        assert!(unlink_section_descriptor(object));
                    }
                    (remaining, retire)
                })
            };
            if let Some((remaining, retire)) = released {
                if retire {
                    finish_session_section_retirement(object);
                }
                return remaining;
            }
        }
        match unsafe { mm_section::reference(object, true) } {
            Ok(count) => return count,
            Err(STATUS_INVALID_HANDLE_I32) => {},
            Err(status) => panic!("Section pointer release failed: {status:#010x}"),
        }
        print_str(b"[win32k-deref-file-enter] object=");
        print_hex_u64(object);
        print_str(b"\n");
        let deref_started_tsc = crate::driver_launch::read_ordered_tsc();
        let (file_status, file_count, _, _) = unsafe {
            win32k_file_object_broker_call(W32_FILE_OBJECT_DEREFERENCE_POINTER, object, 0, 0)
        };
        let deref_finished_tsc = crate::driver_launch::read_ordered_tsc();
        let font_ordinal = (file_status == 0)
            .then(crate::driver_launch::arm_next_font_broker_trace);
        print_str(b"[win32k-deref-file-result] object=");
        print_hex_u64(object);
        print_str(b" status=");
        print_hex_u64(u64::from(file_status as u32));
        print_str(b" start-tsc=");
        print_u64(deref_started_tsc);
        print_str(b" end-tsc=");
        print_u64(deref_finished_tsc);
        if let Some(ordinal) = font_ordinal {
            print_str(b" next-ordinal=");
            print_u64(ordinal);
        }
        print_str(b"\n");
        if file_status == 0 {
            return file_count;
        }
        if file_status != STATUS_INVALID_HANDLE_I32 {
            panic!("File projection release failed: {file_status:#010x}");
        }
    }
    print_str(b"[win32k-deref-event-lookup-enter] object=");
    print_hex_u64(object);
    print_str(b"\n");
    let is_event = provider_event_projection_contains(object);
    print_str(b"[win32k-deref-event-lookup-result] object=");
    print_hex_u64(object);
    print_str(b" event=");
    print_u64(u64::from(is_event));
    print_str(b"\n");
    if !is_event {
        print_str(b"[win32k-deref-device-enter] object=");
        print_hex_u64(object);
        print_str(b"\n");
        return unsafe { crate::driver_launch::win32k_device_pointers::dereference(object) }
            .unwrap_or_else(|status| {
                print_str(b"[win32k-device-dereference-rejected] object=");
                print_hex_u64(object);
                print_str(b" status=");
                print_hex_u64(u64::from(status as u32));
                print_str(b"\n");
                panic!("Device pointer dereference failed: {status:#010x}")
            });
    }
    print_str(b"[win32k-deref-event-broker-enter] object=");
    print_hex_u64(object);
    print_str(b"\n");
    let (status, count, _, _) =
        unsafe { win32k_event_broker_call(W32_EVENT_OP_DEREFERENCE, object, 0, 0) };
    print_str(b"[win32k-deref-event-broker-result] object=");
    print_hex_u64(object);
    print_str(b" status=");
    print_hex_u64(u64::from(status as u32));
    print_str(b"\n");
    assert_eq!(status, 0, "projected Event dereference failed");
    print_str(b"[win32k-deref-event-drain-enter] object=");
    print_hex_u64(object);
    print_str(b"\n");
    assert!(unsafe { drain_retired_event_provider_bodies() });
    print_str(b"[win32k-deref-event-drain-result] object=");
    print_hex_u64(object);
    print_str(b"\n");
    count
}

extern "win64" fn s_zw_create_event(
    handle_out: *mut u64,
    desired_access: u64,
    object_attributes: u64,
    event_type: u64,
    initial_state: u64,
) -> i32 {
    if handle_out.is_null() {
        return 0xC000_0005u32 as i32; // STATUS_ACCESS_VIOLATION
    }
    if event_type > 1 {
        return 0xC000_000Du32 as i32; // STATUS_INVALID_PARAMETER
    }
    if object_attributes != 0 {
        return named_event::create_named_event(handle_out, desired_access as u32,
            object_attributes, event_type as u32, initial_state != 0);
    }
    unsafe {
        write_unaligned(handle_out, 0);
        let (status, handle, _, _) = win32k_event_broker_call(
            W32_EVENT_OP_CREATE,
            desired_access,
            event_type,
            initial_state,
        );
        if status != 0 {
            return status;
        }
        if handle == 0 {
            return STATUS_NO_MEMORY;
        }
        write_unaligned(handle_out, handle);
        if !drain_retired_event_provider_bodies() {
            let (close_status, _, _, _) =
                win32k_event_broker_call(W32_EVENT_OP_CLOSE, handle, 0, 0);
            assert_eq!(close_status, 0, "provider Event create rollback failed");
            write_unaligned(handle_out, 0);
            return 0xC000_0001u32 as i32;
        }
    }
    0
}

extern "win64" fn s_zw_close(handle: u64) -> i32 {
    if is_win32k_reg_handle(handle) {
        let (status, _, _) =
            unsafe { win32k_registry_broker_call(WIN32K_REGISTRY_OP_CLOSE, handle) };
        return status;
    }
    let section_status = unsafe { section_close(handle, false) };
    if !matches!(section_status as u32, 0xC000_0008 | 0xC000_0024) {
        return section_status;
    }
    let file_status = unsafe { file_close::close(handle) };
    if !matches!(file_status as u32, 0xC000_0008 | 0xC000_0024) {
        return file_status;
    }
    let directory_status = unsafe { directory_object::close(handle) };
    if !matches!(directory_status as u32, 0xC000_0008 | 0xC000_0024) {
        return directory_status;
    }
    s_ob_close_handle(handle, 0)
}

extern "win64" fn s_nt_close(handle: u64) -> i32 {
    let (status, mode, _) = unsafe { win32k_registry_broker_call(WIN32K_REGISTRY_OP_CLOSE | WIN32K_REGISTRY_USE_PREVIOUS_MODE, handle) };
    if status as u32 != 0xc000_0024 {
        return status;
    }
    let section_status = unsafe { section_close(handle, mode != 0) };
    if !matches!(section_status as u32, 0xC000_0008 | 0xC000_0024) {
        return section_status;
    }
    s_ob_close_handle(handle, mode)
}

unsafe fn section_close(handle: u64, previous_mode: bool) -> i32 {
    let (words, raw, _, _, _) = crate::driver_launch::call_on4_raw(
        (W32_SECTION_CLOSE_LABEL << 12) | 4,
        handle,
        u64::from(previous_mode),
        0,
        0,
    );
    let canonical_status = raw == raw as u32 as u64 || raw == raw as u32 as i32 as i64 as u64;
    if words != 1 || !canonical_status {
        crate::provider_bugcheck::report(0xc4, [W32_SECTION_CLOSE_LABEL, handle, words, raw]);
    }
    raw as u32 as i32
}

unsafe fn retire_provider_local_event(
    retirement: nt_provider_wait::ProviderLocalEventRetirement,
) -> bool {
    let (status, object_id, object_generation, _) = win32k_event_broker_call(
        W32_EVENT_OP_RETIRE_LOCAL,
        retirement.id().raw(),
        0,
        0,
    );
    if status != 0
        || object_id != retirement.canonical().object_id
        || object_generation != retirement.canonical().object_generation
    {
        print_str(b"[win32k-event] local retirement rejected status=0x");
        print_hex(status as u32);
        print_str(b" local=0x");
        print_hex((retirement.id().raw() >> 32) as u32);
        print_hex(retirement.id().raw() as u32);
        print_str(b"\n");
        return false;
    }
    let (status, _, _, _) = win32k_event_broker_call(
        W32_EVENT_OP_ACK_LOCAL_RETIREMENT,
        retirement.id().raw(),
        object_id,
        object_generation,
    );
    if status != 0 {
        print_str(b"[win32k-event] local retirement acknowledgement rejected status=0x");
        print_hex(status as u32);
        print_str(b"\n");
        return false;
    }
    let local_ack = {
        let _metadata = ProviderMetadataGuard::acquire();
        provider_local_events_mut()
            .is_some_and(|events| events.ack_retirement(retirement).is_ok())
    };
    if !local_ack {
        print_str(b"[win32k-event] fatal local retirement commit mismatch\n");
        park();
    }
    true
}

unsafe fn rollback_provider_local_event_publication(
    id: nt_provider_wait::ProviderLocalEventId,
    executive_published: bool,
) -> bool {
    if executive_published {
        let (status, object_id, object_generation, _) =
            win32k_event_broker_call(W32_EVENT_OP_RETIRE_LOCAL, id.raw(), 0, 0);
        if status != 0 || object_id == 0 || object_generation == 0 {
            return false;
        }
        let (status, _, _, _) = win32k_event_broker_call(
            W32_EVENT_OP_ACK_LOCAL_RETIREMENT,
            id.raw(),
            object_id,
            object_generation,
        );
        if status != 0 {
            return false;
        }
    }
    let rolled_back = {
        let _metadata = ProviderMetadataGuard::acquire();
        provider_local_events_mut()
            .is_some_and(|events| events.rollback_unpublished(id).is_ok())
    };
    if !rolled_back {
        print_str(b"[win32k-event] fatal publication rollback commit mismatch\n");
        park();
    }
    true
}

unsafe fn retire_provider_local_events_for_backing(
    backing: nt_provider_wait::ProviderEventBacking,
) -> bool {
    let retirements = {
        let _metadata = ProviderMetadataGuard::acquire();
        let Some(events) = provider_local_events_mut() else {
            return false;
        };
        if events.backing_event_count(backing) == 0 {
            return true;
        }
        match events.begin_retire_backing(backing) {
            Ok(retirements) => retirements,
            Err(_) => return false,
        }
    };
    for retirement in retirements {
        if !retire_provider_local_event(retirement) {
            return false;
        }
    }
    true
}

unsafe fn finish_provider_stack_event_activation(
    activation: ProviderStackEventActivation,
) -> bool {
    let passive = {
        let _metadata = ProviderMetadataGuard::acquire();
        (&*core::ptr::addr_of!(WIN32K_STACK_EVENT_ACTIVATIONS))
            .as_ref()
            .is_some_and(|activations| {
                activations.current_irql(activation) == Ok(nt_kernel_exec::PASSIVE_LEVEL)
            })
    };
    if !passive {
        return false;
    }
    file_read::release_completed_for_activation(activation);
    file_ioctl::release_completed_for_activation(activation);
    // Event retirement may broker IPC. Keep no catalog borrow across reentrant execution.
    if !retire_provider_local_events_for_backing(activation.backing()) {
        return false;
    }
    if !retire_provider_local_timers_for_backing(activation.backing()) {
        return false;
    }
    if !local_sync::retire_backing(activation.backing()) {
        return false;
    }
    let _metadata = ProviderMetadataGuard::acquire();
    let (finished, parent) = (&mut *core::ptr::addr_of_mut!(WIN32K_STACK_EVENT_ACTIVATIONS))
        .as_mut()
        .map(|activations| {
            let finished = activations.finish(activation).is_ok();
            let parent = if finished {
                activations.active(activation.lane).ok().and_then(|parent| {
                    activations.current_irql(parent).ok().map(|irql| (parent, irql))
                })
            } else { None };
            (finished, parent)
        })
        .unwrap_or((false, None));
    if finished {
        retire_hosted_wait_header(activation);
    }
    finished && crate::win32k_cr8_publication::retire(activation, parent)
}

unsafe fn retire_existing_provider_local_event(body: u64) -> bool {
    let existing = {
        let _metadata = ProviderMetadataGuard::acquire();
        match provider_local_events()
            .expect("local Event catalog is not initialized")
            .snapshot_for_body(body)
        {
            Ok(existing) => existing,
            Err(nt_provider_wait::ProviderLocalEventError::NotFound) => return true,
            Err(_) => return false,
        }
    };
    let trace = PROVIDER_LOCAL_EVENT_INITIALIZATIONS.load(Ordering::Relaxed) <= 16;
    if trace {
        print_str(b"[win32k-event] reinitialize body=0x");
        print_hex((body >> 32) as u32);
        print_hex(body as u32);
        print_str(b" local=0x");
        print_hex((existing.id.raw() >> 32) as u32);
        print_hex(existing.id.raw() as u32);
        print_str(b" canonical=");
        print_u64(u64::from(existing.canonical.is_some()));
        print_str(b" leases=");
        print_u64(u64::from(existing.wait_leases) + u64::from(existing.signal_leases));
        print_str(b"\n");
    }
    if existing.canonical.is_none() {
        return false;
    }
    let retirement = {
        let _metadata = ProviderMetadataGuard::acquire();
        provider_local_events_mut()
            .expect("local Event catalog disappeared")
            .begin_retire_event(existing.id)
    };
    let retirement = match retirement {
        Ok(retirement) => retirement,
        Err(error) => {
            PROVIDER_LOCAL_EVENT_FAILED_RETIREMENT.store(existing.id.raw(), Ordering::Release);
            print_str(b"[win32k-event] local reinitialization retirement rejected reason=");
            print_u64(error as u64);
            print_str(b" body=");
            print_win32k_hex64(body);
            print_str(b" id=");
            print_win32k_hex64(existing.id.raw());
            print_str(b" wait/signal=");
            print_u64(existing.wait_leases as u64);
            print_str(b"/");
            print_u64(existing.signal_leases as u64);
            print_str(b"\n");
            return false;
        }
    };
    retire_provider_local_event(retirement)
}

const STATUS_INVALID_PARAMETER_U32: u32 = 0xC000_000D;
const STATUS_INTERNAL_ERROR_U32: u32 = 0xC000_00E5;

/// Publish the KEVENT at `event` as a provider-local Event. A refusal by the executive is
/// returned as its NT status; a local catalog or protocol inconsistency is
/// STATUS_INTERNAL_ERROR, and storage this provider does not own is STATUS_INVALID_PARAMETER.
unsafe fn initialize_provider_local_event(
    event: u64,
    kind: nt_provider_wait::ProviderEventKind,
    initial_state: bool,
) -> Result<(), u32> {
    let initialization = PROVIDER_LOCAL_EVENT_INITIALIZATIONS.fetch_add(1, Ordering::Relaxed) + 1;
    if initialization <= 16 {
        let local_catalog_present = {
            let _metadata = ProviderMetadataGuard::acquire();
            (&*core::ptr::addr_of!(WIN32K_LOCAL_EVENTS)).is_some()
        };
        print_str(b"[win32k-event] initialize #");
        print_u64(initialization);
        print_str(b" body=0x");
        print_hex((event >> 32) as u32);
        print_hex(event as u32);
        print_str(b" kind=");
        print_u64(u64::from(matches!(
            kind,
            nt_provider_wait::ProviderEventKind::Synchronization
        )));
        print_str(b" allocation-catalog=");
        print_u64(u64::from(with_provider_allocations(|_| ()).is_some()));
        print_str(b" local-catalog=");
        print_u64(u64::from(local_catalog_present));
        print_str(b"\n");
    }
    if !retire_existing_provider_local_event(event) {
        return Err(STATUS_INTERNAL_ERROR_U32);
    }
    let event_bytes = nt_kernel_exec::kevent::kevent_layout::SIZE_OF as u64;
    let allocation_admission = with_provider_allocations(|allocations| {
        match allocations.containing(event, event_bytes) {
            Ok(allocation) => Ok((allocation, provider_local_events_mut().and_then(|events| {
                events
                    .initialize_in_allocation(
                        allocations,
                        allocation.identity,
                        event,
                        event_bytes,
                        kind,
                        initial_state,
                    )
                    .ok()
            }))),
            Err(error) => Err(error),
        }
    });
    let id = match allocation_admission {
        Some(Ok((_, Some(id)))) => Some(id),
        Some(Ok((allocation, None))) => {
            print_str(b"[win32k-event] allocation-backed local identity rejected body=0x");
            print_hex((event >> 32) as u32);
            print_hex(event as u32);
            print_str(b" allocation=0x");
            print_hex(allocation.identity.allocation_id as u32);
            print_str(b"\n");
            None
        }
        Some(Err(error)) => {
            if provider_pool_contains(event) {
                print_str(b"[win32k-event] provider-pool allocation lookup rejected reason=");
                print_u64(error as u64);
                print_str(b" body=0x");
                print_hex((event >> 32) as u32);
                print_hex(event as u32);
                print_str(b" native-cap=0x");
                print_hex(provider_pool_allocation_capacity(event).unwrap_or(0) as u32);
                print_str(b"\n");
            }
            None
        }
        None => {
            print_str(b"[win32k-event] provider allocation catalog missing during initialization\n");
            None
        }
    }
    .or_else(|| {
        let _metadata = ProviderMetadataGuard::acquire();
        let (activation, offset) =
            (&*core::ptr::addr_of!(WIN32K_STACK_EVENT_ACTIVATIONS))
                .as_ref()?
                .classify_event_storage(current_stack_pointer(), event, event_bytes)
                .ok()?;
        provider_local_events_mut()?
            .initialize_stack(
                event,
                activation.lane_id,
                u64::from(activation.lane.generation()),
                activation.dispatch_id,
                activation.generation,
                offset,
                kind,
                initial_state,
            )
            .ok()
    })
    .or_else(|| {
        let _metadata = ProviderMetadataGuard::acquire();
        let end = event.checked_add(event_bytes)?;
        if event >= WIN32K_CODE_VA && end <= WIN32K_CODE_VA + WIN32K_IMAGE_BYTES {
            return provider_local_events_mut()?.initialize_static(
                event,
                event - WIN32K_CODE_VA,
                kind,
                initial_state,
            ).ok();
        }
        None
    });
    let Some(id) = id else {
        print_str(b"[win32k-event] no owned storage classification body=0x");
        print_hex((event >> 32) as u32);
        print_hex(event as u32);
        print_str(b" provider-pool=");
        print_u64(u64::from(provider_pool_contains(event)));
        print_str(b" stack-activation=");
        print_u64(u64::from(active_provider_stack_event_activation().is_some()));
        print_str(b"\n");
        return Err(STATUS_INVALID_PARAMETER_U32);
    };
    let event_type = u64::from(matches!(
        kind,
        nt_provider_wait::ProviderEventKind::Synchronization
    ));
    let (status, object_id, object_generation, metadata) = win32k_event_broker_call(
        W32_EVENT_OP_PUBLISH_LOCAL,
        id.raw(),
        event_type,
        u64::from(initial_state),
    );
    let expected_metadata = event_type | (u64::from(initial_state) << 1);
    if status != 0 || object_id == 0 || object_generation == 0 || metadata != expected_metadata {
        print_str(b"[win32k-event] local publication rejected status=0x");
        print_hex(status as u32);
        print_str(b" id=0x");
        print_hex(object_id as u32);
        print_str(b" generation=0x");
        print_hex(object_generation as u32);
        print_str(b" metadata=0x");
        print_hex(metadata as u32);
        print_str(b" expected=0x");
        print_hex(expected_metadata as u32);
        print_str(b"\n");
        if !rollback_provider_local_event_publication(id, status == 0) {
            print_str(b"[win32k-event] canonical publication rollback incomplete\n");
        }
        return Err(if status != 0 { status as u32 } else { STATUS_INTERNAL_ERROR_U32 });
    }
    let canonical = nt_provider_wait::ProviderWaitObject::new(
        nt_provider_wait::ProviderWaitObjectType::Event,
        object_id,
        object_generation,
    );
    let kernel_kind = match kind {
        nt_provider_wait::ProviderEventKind::Notification => {
            nt_kernel_exec::kevent::EventKind::Notification
        }
        nt_provider_wait::ProviderEventKind::Synchronization => {
            nt_kernel_exec::kevent::EventKind::Synchronization
        }
    };
    let bind_result = {
        let _metadata = ProviderMetadataGuard::acquire();
        let result = provider_local_events_mut()
            .expect("local Event catalog disappeared")
            .bind_canonical(id, canonical);
        if result.is_ok() {
            nt_kernel_exec::kevent::init_kevent(event as *mut u8, kernel_kind, initial_state);
        }
        result
    };
    if let Err(error) = bind_result {
        print_str(b"[win32k-event] canonical bind rejected reason=");
        print_u64(error as u64);
        print_str(b" local=0x");
        print_hex((id.raw() >> 32) as u32);
        print_hex(id.raw() as u32);
        print_str(b" canonical=");
        print_u64(object_id);
        print_str(b"/");
        print_u64(object_generation);
        print_str(b"\n");
        if !rollback_provider_local_event_publication(id, true) {
            print_str(b"[win32k-event] canonical bind rollback incomplete\n");
        }
        return Err(STATUS_INTERNAL_ERROR_U32);
    }
    if initialization <= 16 {
        print_str(b"[win32k-event] published #");
        print_u64(initialization);
        print_str(b" local=0x");
        print_hex((id.raw() >> 32) as u32);
        print_hex(id.raw() as u32);
        print_str(b" canonical=");
        print_u64(object_id);
        print_str(b"/");
        print_u64(object_generation);
        print_str(b"\n");
    }
    Ok(())
}

unsafe fn provider_local_event_signal_lease_or_park(
    event: u64,
) -> nt_provider_wait::ProviderLocalEventLease {
    let lease = {
        let mut metadata = ProviderMetadataGuard::acquire();
        provider_local_events_mut().and_then(|events| {
            let snapshot = events.resolve_body(event).ok()?;
            if matches!(
                snapshot.storage.backing,
                nt_provider_wait::ProviderEventBacking::Allocation { .. }
            ) {
                let allocations = provider_allocations_unlocked(&mut metadata)?;
                let allocation = allocations
                    .containing(event, nt_kernel_exec::kevent::kevent_layout::SIZE_OF as u64)
                    .ok()?;
                if allocations.snapshot_active(allocation.identity).is_err()
                    || nt_provider_wait::ProviderEventBacking::from_allocation(allocation)
                        != snapshot.storage.backing
                {
                    return None;
                }
            }
            events
                .acquire_lease(snapshot.id, nt_provider_wait::ProviderLocalEventLeaseKind::Signal)
                .ok()
        })
    };
    match lease {
        Some(lease) => lease,
        None => {
            print_str(b"[win32k-event] unowned local Event body=0x");
            print_hex((event >> 32) as u32);
            print_hex(event as u32);
            print_str(b"\n");
            park();
        }
    }
}

unsafe fn provider_local_event_call(event: u64, op: u64) -> (u64, u64) {
    let lease = provider_local_event_signal_lease_or_park(event);
    let (status, out1, out2, sequence) = win32k_event_broker_call(op, lease.id.raw(), 0, 0);
    if status != 0 {
        print_str(b"[win32k-event] canonical local Event operation failed status=0x");
        print_hex(status as u32);
        print_str(b"\n");
        // The Ke*Event exports have no failure result.
        crate::provider_bugcheck::raise_unhandled_status(
            status as u32,
            provider_local_event_call as usize as u64,
        );
    }
    let signaled = match op {
        W32_EVENT_OP_SET_LOCAL => out2 != 0,
        W32_EVENT_OP_READ_LOCAL => out1 != 0,
        W32_EVENT_OP_RESET_LOCAL | W32_EVENT_OP_CLEAR_LOCAL | W32_EVENT_OP_PULSE_LOCAL => false,
        _ => park(),
    };
    let retirement = {
        let _metadata = ProviderMetadataGuard::acquire();
        let apply = provider_local_events_mut().expect("local Event catalog disappeared")
            .observe_state(lease, sequence, signaled).unwrap_or_else(|_| {
                crate::provider_bugcheck::report(0xc4, [W32_EVENT_LABEL, lease.id.raw(), sequence, 96])
            });
        if apply { mirror_projected_event_state(event, signaled); }
        provider_local_events_mut()
            .expect("local Event catalog disappeared")
            .release_lease_for_retirement(lease)
    };
    let retirement = match retirement {
        Ok(retirement) => retirement,
        Err(_) => {
            print_str(b"[win32k-event] canonical local Event operation failed\n");
            park();
        }
    };
    if let Some(retirement) = retirement {
        if !finish_temporary_wait_event_retirement(retirement) {
            print_str(b"[win32k-event] deferred local Event finalization retained\n");
            park();
        }
    }
    if PROVIDER_LOCAL_EVENT_FAILED_RETIREMENT.load(Ordering::Acquire) == lease.id.raw() {
        print_str(b"[win32k-event] failed-retirement Signal lease released id=");
        print_win32k_hex64(lease.id.raw());
        print_str(b" body=");
        print_win32k_hex64(event);
        print_str(b"\n");
    }
    trace_process_init_local_event_operation(event, op, out1, out2);
    (out1, out2)
}

extern "win64" fn s_ke_initialize_event(event: u64, event_type: u64, initial_state: u64) {
    if event == 0 {
        return;
    }
    let kind = if event_type == 1 {
        nt_provider_wait::ProviderEventKind::Synchronization
    } else {
        nt_provider_wait::ProviderEventKind::Notification
    };
    if let Err(status) = unsafe { initialize_provider_local_event(event, kind, initial_state != 0) } {
        print_str(b"[win32k-event] KeInitializeEvent failed status=0x");
        print_hex(status);
        print_str(b" body=0x");
        print_hex((event >> 32) as u32);
        print_hex(event as u32);
        print_str(b"\n");
        // KeInitializeEvent has no failure result, so the request cannot be failed.
        unsafe {
            crate::provider_bugcheck::raise_unhandled_status(
                status,
                s_ke_initialize_event as usize as u64,
            )
        }
    }
}

/// A contended executive wait transfers its Event lifetime to the local catalog when the
/// canonical signal is still in flight. Only the final exact Signal lease may free this pool
/// allocation, after the executive has acknowledged the Event retirement.
#[must_use = "retire or transfer the temporary Event after its wait ticket settles"]
struct TemporaryWaitEvent {
    body: u64,
    id: nt_provider_wait::ProviderLocalEventId,
    storage: nt_provider_wait::ProviderEventStorage,
}

impl TemporaryWaitEvent {
    unsafe fn publish() -> Self {
        let bytes = nt_kernel_exec::kevent::kevent_layout::SIZE_OF as u64;
        let body = provider_pool_alloc_tagged_tracked(bytes, true, u32::from_le_bytes(*b"EvWt"));
        if body == 0 {
            crate::provider_bugcheck::raise_unhandled_status(
                STATUS_INSUFFICIENT_RESOURCES_I32 as u32,
                Self::publish as usize as u64,
            );
        }
        // Pool allocation and its catalog identity are recorded before publication. A failed
        // or uncertain broker call keeps that owner; this path never frees it speculatively.
        s_ke_initialize_event(body, 1, 0);
        let snapshot = {
            let mut metadata = ProviderMetadataGuard::acquire();
            let allocation = provider_allocations_unlocked(&mut metadata)
                .and_then(|allocations| allocations.containing(body, bytes).ok());
            let event = provider_local_events()
                .and_then(|events| events.snapshot_for_body(body).ok());
            match (allocation, event) {
                (Some(allocation), Some(event))
                    if event.body == body
                        && event.canonical.is_some()
                        && event.storage.offset == 0
                        && event.storage.backing
                            == nt_provider_wait::ProviderEventBacking::from_allocation(allocation) =>
                {
                    Some(event)
                }
                _ => None,
            }
        };
        let Some(snapshot) = snapshot else {
            print_str(b"[win32k-event] temporary Event lost exact allocation identity\n");
            park();
        };
        Self { body, id: snapshot.id, storage: snapshot.storage }
    }

    unsafe fn retire(self) -> bool {
        let decision = {
            let _metadata = ProviderMetadataGuard::acquire();
            provider_local_events_mut().and_then(|events| {
                events.request_retire_after_leases(self.id, self.storage).ok()
            })
        };
        match decision {
            Some(nt_provider_wait::ProviderLocalEventRetireDecision::Ready(retirement)) => {
                finish_temporary_wait_event_retirement(retirement)
            }
            Some(nt_provider_wait::ProviderLocalEventRetireDecision::Draining) => true,
            None => {
                print_str(b"[win32k-event] temporary Event retirement ownership rejected\n");
                false
            }
        }
    }
}

unsafe fn finish_temporary_wait_event_retirement(
    retirement: nt_provider_wait::ProviderLocalEventRetirement,
) -> bool {
    let body = retirement.body();
    let storage = retirement.storage();
    if storage.offset != 0
        || !matches!(storage.backing, nt_provider_wait::ProviderEventBacking::Allocation { .. })
    {
        return false;
    }
    // No metadata lock crosses the broker calls. The delete-pending Event and allocation keep
    // the exact storage owned if either canonical effect is uncertain.
    if !retire_provider_local_event(retirement) {
        return false;
    }
    provider_pool_release_owned_exact(
        body,
        nt_kernel_exec::kevent::kevent_layout::SIZE_OF as u64,
        storage.backing,
    )
}

unsafe fn retire_existing_provider_local_timer(timer: u64) -> bool {
    let retirement = {
        let _metadata = ProviderMetadataGuard::acquire();
        let existing = match provider_local_timers()
            .expect("local Timer catalog is not initialized")
            .snapshot_for_body(timer)
        {
            Ok(existing) => existing,
            Err(nt_provider_wait::ProviderTimerError::NotFound) => return true,
            Err(_) => return false,
        };
        if existing.canonical.is_none() {
            return false;
        }
        match provider_local_timers_mut()
            .expect("local Timer catalog disappeared")
            .begin_retire(existing.id)
        {
            Ok(retirement) => retirement,
            Err(_) => return false,
        }
    };
    retire_provider_local_timer(retirement)
}

unsafe fn retire_provider_local_timer(
    retirement: nt_provider_wait::ProviderLocalTimerRetirement,
) -> bool {
    let (status, object_id, object_generation, _) = win32k_event_broker_call(
        W32_TIMER_OP_RETIRE_LOCAL,
        retirement.id.raw(),
        0,
        0,
    );
    if status != 0 || object_id == 0 || object_generation == 0 {
        return false;
    }
    if retirement.canonical.object_id != object_id
        || retirement.canonical.object_generation != object_generation
    {
        return false;
    }
    let (status, _, _, _) = win32k_event_broker_call(
        W32_TIMER_OP_ACK_LOCAL_RETIREMENT,
        retirement.id.raw(),
        object_id,
        object_generation,
    );
    if status != 0 {
        return false;
    }
    let acknowledged = {
        let _metadata = ProviderMetadataGuard::acquire();
        provider_local_timers_mut()
            .is_some_and(|timers| timers.ack_retirement(retirement).is_ok())
    };
    if !acknowledged {
        print_str(b"[win32k-timer] fatal local retirement commit mismatch\n");
        park();
    }
    true
}

unsafe fn retire_provider_local_timers_for_backing(
    backing: nt_provider_wait::ProviderEventBacking,
) -> bool {
    let retirements = {
        let _metadata = ProviderMetadataGuard::acquire();
        let Some(timers) = provider_local_timers_mut() else {
            return false;
        };
        if timers.backing_timer_count(backing) == 0 {
            return true;
        }
        match timers.begin_retire_backing(backing) {
            Ok(retirements) => retirements,
            Err(_) => return false,
        }
    };
    for retirement in retirements {
        if !retire_provider_local_timer(retirement) {
            return false;
        }
    }
    true
}

/// Publish the KTIMER at `timer` as a provider-local Timer. Failures are reported as for
/// [`initialize_provider_local_event`].
unsafe fn initialize_provider_local_timer(
    timer: u64,
    kind: nt_provider_wait::ProviderTimerKind,
) -> Result<(), u32> {
    if !retire_existing_provider_local_timer(timer) {
        return Err(STATUS_INTERNAL_ERROR_U32);
    }
    const KTIMER_BYTES: u64 = 0x40;
    let id = {
        let mut metadata = ProviderMetadataGuard::acquire();
        provider_allocations_unlocked(&mut metadata)
            .and_then(|allocations| {
                allocations
                    .containing(timer, KTIMER_BYTES)
                    .ok()
                    .and_then(|allocation| {
                        provider_local_timers_mut()?
                            .initialize_in_allocation(
                                allocations,
                                allocation.identity,
                                timer,
                                KTIMER_BYTES,
                                kind,
                            )
                            .ok()
                    })
            })
            .or_else(|| {
                let (activation, offset) = (&*core::ptr::addr_of!(WIN32K_STACK_EVENT_ACTIVATIONS))
                    .as_ref()?
                    .classify_event_storage(current_stack_pointer(), timer, KTIMER_BYTES)
                    .ok()?;
                provider_local_timers_mut()?
                    .initialize_stack(
                        timer,
                        activation.lane_id,
                        u64::from(activation.lane.generation()),
                        activation.dispatch_id,
                        activation.generation,
                        offset,
                        kind,
                    )
                    .ok()
            })
            .or_else(|| {
                let end = timer.checked_add(KTIMER_BYTES)?;
                if timer >= WIN32K_CODE_VA && end <= WIN32K_CODE_VA + WIN32K_IMAGE_BYTES {
                    return provider_local_timers_mut()?
                        .initialize_static(timer, timer - WIN32K_CODE_VA, kind)
                        .ok();
                }
                None
            })
    };
    let Some(id) = id else {
        return Err(STATUS_INVALID_PARAMETER_U32);
    };
    let timer_type = u64::from(matches!(
        kind,
        nt_provider_wait::ProviderTimerKind::Synchronization
    ));
    let (status, object_id, object_generation, metadata) = win32k_event_broker_call(
        W32_TIMER_OP_PUBLISH_LOCAL,
        id.raw(),
        timer_type,
        0,
    );
    if status != 0 || object_id == 0 || object_generation == 0 || metadata != timer_type {
        let _metadata = ProviderMetadataGuard::acquire();
        let _ = provider_local_timers_mut()
            .expect("local Timer catalog disappeared")
            .rollback_unpublished(id);
        return Err(if status != 0 { status as u32 } else { STATUS_INTERNAL_ERROR_U32 });
    }
    let canonical = nt_provider_wait::ProviderWaitObject::new(
        nt_provider_wait::ProviderWaitObjectType::Timer,
        object_id,
        object_generation,
    );
    let published = {
        let _metadata = ProviderMetadataGuard::acquire();
        let bound = provider_local_timers_mut()
            .expect("local Timer catalog disappeared")
            .bind_canonical(id, canonical)
            .is_ok();
        if bound {
            core::ptr::write_bytes(timer as *mut u8, 0, KTIMER_BYTES as usize);
            write_unaligned(
                timer as *mut u8,
                if timer_type == 0 { 8u8 } else { 9u8 },
            );
            write_unaligned((timer + 2) as *mut u8, 0x0A);
        }
        bound
    };
    if !published {
        let (retire_status, retired_id, retired_generation, _) = win32k_event_broker_call(
            W32_TIMER_OP_RETIRE_LOCAL,
            id.raw(),
            0,
            0,
        );
        if retire_status == 0
            && retired_id == canonical.object_id
            && retired_generation == canonical.object_generation
        {
            let _ = win32k_event_broker_call(
                W32_TIMER_OP_ACK_LOCAL_RETIREMENT,
                id.raw(),
                canonical.object_id,
                canonical.object_generation,
            );
        }
        let _metadata = ProviderMetadataGuard::acquire();
        let _ = provider_local_timers_mut()
            .expect("local Timer catalog disappeared")
            .rollback_unpublished(id);
        return Err(STATUS_INTERNAL_ERROR_U32);
    }
    Ok(())
}

extern "win64" fn s_ke_initialize_timer_ex(timer: u64, timer_type: u32) {
    if timer == 0 || timer_type > 1 {
        park();
    }
    let kind = if timer_type == 0 {
        nt_provider_wait::ProviderTimerKind::Notification
    } else {
        nt_provider_wait::ProviderTimerKind::Synchronization
    };
    if let Err(status) = unsafe { initialize_provider_local_timer(timer, kind) } {
        print_str(b"[win32k-timer] KeInitializeTimer failed status=0x");
        print_hex(status);
        print_str(b"\n");
        // KeInitializeTimerEx has no failure result, so the request cannot be failed.
        unsafe {
            crate::provider_bugcheck::raise_unhandled_status(
                status,
                s_ke_initialize_timer_ex as usize as u64,
            )
        }
    }
}

extern "win64" fn s_ke_initialize_timer(timer: u64) {
    s_ke_initialize_timer_ex(timer, 0);
}

unsafe fn provider_local_timer_operation_or_park(
    timer: u64,
) -> nt_provider_wait::ProviderLocalTimerOperationLease {
    let lease = {
        let mut metadata = ProviderMetadataGuard::acquire();
        provider_local_timers_mut().and_then(|timers| {
            let snapshot = timers.resolve_body(timer).ok()?;
            if matches!(
                snapshot.storage.backing,
                nt_provider_wait::ProviderEventBacking::Allocation { .. }
            ) {
                let allocations = provider_allocations_unlocked(&mut metadata)?;
                let allocation = allocations.containing(timer, 0x40).ok()?;
                if allocations.snapshot_active(allocation.identity).is_err()
                    || nt_provider_wait::ProviderEventBacking::from_allocation(allocation)
                        != snapshot.storage.backing
                {
                    return None;
                }
            }
            timers.acquire_operation(snapshot.id).ok()
        })
    };
    match lease {
        Some(lease) => lease,
        None => {
            print_str(b"[win32k-timer] unowned local Timer\n");
            park();
        }
    }
}

unsafe fn release_provider_local_timer_operation(
    lease: nt_provider_wait::ProviderLocalTimerOperationLease,
) {
    let released = {
        let _metadata = ProviderMetadataGuard::acquire();
        provider_local_timers_mut()
            .is_some_and(|timers| timers.release_operation(lease).is_ok())
    };
    if !released {
        print_str(b"[win32k-timer] fatal local Timer lease release mismatch\n");
        park();
    }
}

extern "win64" fn s_ke_set_timer(timer: u64, due_time: i64, dpc: u64) -> u8 {
    if timer == 0 || dpc != 0 {
        print_str(b"[win32k-timer] invalid Timer or unsupported Timer DPC\n");
        park();
    }
    let lease = unsafe { provider_local_timer_operation_or_park(timer) };
    let (status, active, _, _) = unsafe {
        win32k_event_broker_call(
            W32_TIMER_OP_SET_LOCAL,
            lease.id.raw(),
            due_time as u64,
            0,
        )
    };
    if status != 0 {
        print_str(b"[win32k-timer] KeSetTimer broker failure status=0x");
        print_hex(status as u32);
        print_str(b"\n");
        // KeSetTimer has no failure result.
        unsafe {
            crate::provider_bugcheck::raise_unhandled_status(
                status as u32,
                s_ke_set_timer as usize as u64,
            )
        }
    }
    unsafe { write_unaligned((timer + 4) as *mut i32, 0) };
    unsafe { release_provider_local_timer_operation(lease) };
    active as u8
}

extern "win64" fn s_ke_cancel_timer(timer: u64) -> u8 {
    let lease = unsafe { provider_local_timer_operation_or_park(timer) };
    let (status, active, _, _) = unsafe {
        win32k_event_broker_call(W32_TIMER_OP_CANCEL_LOCAL, lease.id.raw(), 0, 0)
    };
    if status != 0 {
        print_str(b"[win32k-timer] KeCancelTimer broker failure status=0x");
        print_hex(status as u32);
        print_str(b"\n");
        // KeCancelTimer has no failure result.
        unsafe {
            crate::provider_bugcheck::raise_unhandled_status(
                status as u32,
                s_ke_cancel_timer as usize as u64,
            )
        }
    }
    unsafe { release_provider_local_timer_operation(lease) };
    active as u8
}

extern "win64" fn s_ke_read_state_timer(timer: u64) -> i32 {
    let lease = unsafe { provider_local_timer_operation_or_park(timer) };
    let (status, signaled, _, _) = unsafe {
        win32k_event_broker_call(W32_TIMER_OP_READ_LOCAL, lease.id.raw(), 0, 0)
    };
    if status != 0 {
        print_str(b"[win32k-timer] KeReadStateTimer broker failure status=0x");
        print_hex(status as u32);
        print_str(b"\n");
        // KeReadStateTimer has no failure result.
        unsafe {
            crate::provider_bugcheck::raise_unhandled_status(
                status as u32,
                s_ke_read_state_timer as usize as u64,
            )
        }
    }
    unsafe { release_provider_local_timer_operation(lease) };
    signaled as i32
}

extern "win64" fn s_po_request_shutdown_event(event_out: *mut u64) -> i32 {
    if event_out.is_null() {
        return 0xC000_0005u32 as i32;
    }
    let mut event = WIN32K_SHUTDOWN_EVENT.load(Ordering::Acquire);
    if event == 0 {
        let allocated = unsafe { pool_alloc(nt_kernel_exec::kevent::kevent_layout::SIZE_OF as u64) };
        if allocated == 0
            || unsafe {
                initialize_provider_local_event(
                    allocated,
                    nt_provider_wait::ProviderEventKind::Notification,
                    false,
                )
            }
            .is_err()
        {
            return STATUS_NO_MEMORY;
        }
        match WIN32K_SHUTDOWN_EVENT.compare_exchange(
            0,
            allocated,
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => event = allocated,
            Err(existing) => event = existing,
        }
    }
    unsafe { write_unaligned(event_out, event) };
    0
}

unsafe fn mirror_projected_event_state(event: u64, signaled: bool) {
    if signaled {
        nt_kernel_exec::kevent::kevent_set(event as *mut u8);
    } else {
        nt_kernel_exec::kevent::kevent_reset(event as *mut u8);
    }
}

extern "win64" fn s_ke_set_event(event: u64, _increment: u64, _wait: u64) -> i32 {
    if event == 0 {
        return 0;
    }
    assert_eq!(_wait, 0, "KeSetEvent(Wait=TRUE) requires atomic signal-and-wait");
    if !provider_event_projection_contains(event) {
        let (previous, _) = unsafe { provider_local_event_call(event, W32_EVENT_OP_SET_LOCAL) };
        return previous as i32;
    }
    let (status, previous, current, _) =
        unsafe { win32k_event_broker_call(W32_EVENT_OP_SET, event, _increment, _wait) };
    assert_eq!(status, 0, "projected KeSetEvent broker failed");
    unsafe { mirror_projected_event_state(event, current != 0) };
    previous as i32
}

extern "win64" fn s_ke_reset_event(event: u64) -> i32 {
    if event == 0 {
        return 0;
    }
    if !provider_event_projection_contains(event) {
        let (previous, _) = unsafe { provider_local_event_call(event, W32_EVENT_OP_RESET_LOCAL) };
        return previous as i32;
    }
    let (status, previous, _, _) =
        unsafe { win32k_event_broker_call(W32_EVENT_OP_RESET, event, 0, 0) };
    assert_eq!(status, 0, "projected KeResetEvent broker failed");
    unsafe { mirror_projected_event_state(event, false) };
    previous as i32
}

extern "win64" fn s_ke_clear_event(event: u64) {
    if event == 0 {
        return;
    }
    if !provider_event_projection_contains(event) {
        unsafe {
            provider_local_event_call(event, W32_EVENT_OP_CLEAR_LOCAL);
        }
        return;
    }
    let (status, _, _, _) = unsafe { win32k_event_broker_call(W32_EVENT_OP_CLEAR, event, 0, 0) };
    assert_eq!(status, 0, "projected KeClearEvent broker failed");
    unsafe { mirror_projected_event_state(event, false) };
}

extern "win64" fn s_ke_pulse_event(event: u64, _increment: u64, _wait: u64) -> i32 {
    if event == 0 {
        return 0;
    }
    assert_eq!(
        _wait, 0,
        "KePulseEvent(Wait=TRUE) requires atomic signal-and-wait"
    );
    if !provider_event_projection_contains(event) {
        let (previous, _) = unsafe { provider_local_event_call(event, W32_EVENT_OP_PULSE_LOCAL) };
        return previous as i32;
    }
    let (status, previous, _, _) =
        unsafe { win32k_event_broker_call(W32_EVENT_OP_PULSE, event, _increment, _wait) };
    assert_eq!(status, 0, "projected KePulseEvent broker failed");
    unsafe { mirror_projected_event_state(event, false) };
    previous as i32
}

extern "win64" fn s_ke_read_state_event(event: u64) -> i32 {
    if event == 0 {
        return 0;
    }
    if !provider_event_projection_contains(event) {
        let (signaled, _) = unsafe { provider_local_event_call(event, W32_EVENT_OP_READ_LOCAL) };
        return signaled as i32;
    }
    let (status, signaled, _, _) =
        unsafe { win32k_event_broker_call(W32_EVENT_OP_READ, event, 0, 0) };
    assert_eq!(status, 0, "projected KeReadStateEvent broker failed");
    unsafe { mirror_projected_event_state(event, signaled != 0) };
    signaled as i32
}

extern "win64" fn s_ke_wait_for_single_object(
    event: u64,
    _wait_reason: u32,
    wait_mode: i8,
    alertable: u8,
    timeout: u64,
) -> i32 {
    unsafe {
        provider_wait_rendezvous(
            nt_provider_wait::ProviderWaitPrimitive::WaitForSingleObject,
            core::slice::from_ref(&event),
            nt_provider_wait::ProviderWaitType::Any,
            wait_mode,
            alertable,
            timeout,
            None,
        )
    }
}

static PROVIDER_WAIT_NEXT_ID: AtomicU64 = AtomicU64::new(1);
static USERCRIT_HELD_WAIT_TRACES: AtomicU64 = AtomicU64::new(0);
static PROVIDER_WAIT_INVALID_TRACE_N: AtomicU64 = AtomicU64::new(0);
static PROVIDER_WAIT_RESOLVE_TRACE_N: AtomicU64 = AtomicU64::new(0);
static PROCESS_INIT_EVENT_WAIT_TRACE_N: AtomicU64 = AtomicU64::new(0);
static PROCESS_INIT_EVENT_OPERATION_TRACE_N: AtomicU64 = AtomicU64::new(0);
static PROCESS_INIT_WAIT_EVENT_BODIES: [AtomicU64; 32] = [const { AtomicU64::new(0) }; 32];
static LPC_WAIT_NEXT_GENERATION: AtomicU64 = AtomicU64::new(1);

fn trace_process_init_local_event_wait(
    phase: Win32kCalloutPhaseRecord,
    primitive: nt_provider_wait::ProviderWaitPrimitive,
    snapshot: nt_provider_wait::ProviderLocalEventSnapshot,
    allocation: Option<nt_provider_wait::ProviderAllocationSnapshot>,
) {
    if PROCESS_INIT_WAIT_EVENT_BODIES
        .iter()
        .any(|body| body.load(Ordering::Relaxed) == snapshot.body)
    {
        return;
    }
    let ordinal = PROCESS_INIT_EVENT_WAIT_TRACE_N.fetch_add(1, Ordering::Relaxed);
    PROCESS_INIT_WAIT_EVENT_BODIES[ordinal as usize % PROCESS_INIT_WAIT_EVENT_BODIES.len()]
        .store(snapshot.body, Ordering::Relaxed);
    if ordinal >= 64 {
        return;
    }
    print_str(b"[win32k-init-event-wait] pi/pid/tid=");
    print_u64(phase.pi as u64);
    print_str(b"/");
    print_u64(phase.pid);
    print_str(b"/");
    print_u64(phase.tid);
    print_str(b" primitive=");
    print_u64(primitive as u64);
    print_str(b" local=");
    print_win32k_hex64(snapshot.id.raw());
    print_str(b" canonical=");
    if let Some(canonical) = snapshot.canonical {
        print_u64(canonical.object_id);
        print_str(b"/");
        print_u64(canonical.object_generation);
    } else {
        print_str(b"unknown");
    }
    print_str(b" body=");
    print_win32k_hex64(snapshot.body);
    print_str(b" storage=");
    match snapshot.storage.backing {
        nt_provider_wait::ProviderEventBacking::Static { .. } => print_str(b"static"),
        nt_provider_wait::ProviderEventBacking::Allocation { .. } => print_str(b"allocation"),
        nt_provider_wait::ProviderEventBacking::Stack { .. } => print_str(b"stack"),
    }
    print_str(b" offset=");
    print_win32k_hex64(snapshot.storage.offset);
    print_str(b" allocation-tag/capacity=");
    if let Some(allocation) = allocation {
        print_hex(allocation.tag);
        print_str(b"/");
        print_u64(allocation.capacity);
    } else {
        print_str(b"unknown");
    }
    print_str(b"\n");
}

fn trace_process_init_local_event_operation(event: u64, op: u64, out1: u64, out2: u64) {
    if !PROCESS_INIT_WAIT_EVENT_BODIES
        .iter()
        .any(|body| body.load(Ordering::Relaxed) == event)
    {
        return;
    }
    if PROCESS_INIT_EVENT_OPERATION_TRACE_N.fetch_add(1, Ordering::Relaxed) >= 128 {
        return;
    }
    print_str(b"[win32k-init-event-operation] body=");
    print_win32k_hex64(event);
    print_str(b" op/out1/out2=");
    print_u64(op);
    print_str(b"/");
    print_u64(out1);
    print_str(b"/");
    print_u64(out2);
    print_str(b" pi/tid=");
    if let Some(thread) = unsafe { current_thread_context_index() } {
        print_u64(unsafe { thread_ctx_pi(thread) });
        print_str(b"/");
        print_u64(unsafe { thread_ctx_tid(thread) });
    } else {
        print_str(b"unknown");
    }
    print_str(b"\n");
}

fn trace_provider_wait_component(stage: &[u8], value0: u64, value1: u64, value2: u64) {
    let n = PROVIDER_WAIT_COMPONENT_TRACE_N.fetch_add(1, Ordering::Relaxed);
    if n >= 32 {
        return;
    }
    print_str(b"[win32k-provider-wait] #");
    print_u64(n + 1);
    print_str(b" stage=");
    print_str(stage);
    print_str(b" v0=0x");
    print_hex((value0 >> 32) as u32);
    print_hex(value0 as u32);
    print_str(b" v1=0x");
    print_hex((value1 >> 32) as u32);
    print_hex(value1 as u32);
    print_str(b" v2=0x");
    print_hex((value2 >> 32) as u32);
    print_hex(value2 as u32);
    print_str(b"\n");
}

fn trace_invalid_provider_wait_request(
    wait_id: u64,
    error: nt_provider_wait::ProviderWaitAbiError,
    objects: &[nt_provider_wait::ProviderWaitObject],
) {
    let n = PROVIDER_WAIT_INVALID_TRACE_N.fetch_add(1, Ordering::Relaxed);
    if n >= 8 {
        return;
    }
    let error_name: &[u8] = match error {
        nt_provider_wait::ProviderWaitAbiError::InvalidHeader => b"invalid-header",
        nt_provider_wait::ProviderWaitAbiError::InvalidIdentity => b"invalid-identity",
        nt_provider_wait::ProviderWaitAbiError::InvalidObjectCount => b"invalid-object-count",
        nt_provider_wait::ProviderWaitAbiError::InvalidWaitType => b"invalid-wait-type",
        nt_provider_wait::ProviderWaitAbiError::InvalidWaitMode => b"invalid-wait-mode",
        nt_provider_wait::ProviderWaitAbiError::InvalidAlertable => b"invalid-alertable",
        nt_provider_wait::ProviderWaitAbiError::InvalidTimeout => b"invalid-timeout",
        nt_provider_wait::ProviderWaitAbiError::InvalidObject => b"invalid-object",
        nt_provider_wait::ProviderWaitAbiError::DuplicateObject => b"duplicate-object",
        nt_provider_wait::ProviderWaitAbiError::DirtyTail => b"dirty-tail",
    };
    print_str(b"[win32k-provider-wait-invalid] #");
    print_u64(n + 1);
    print_str(b" wait=");
    print_u64(wait_id);
    print_str(b" error=");
    print_str(error_name);
    print_str(b" count=");
    print_u64(objects.len() as u64);
    for (index, object) in objects.iter().take(4).enumerate() {
        print_str(b" object[");
        print_u64(index as u64);
        print_str(b"]={type:");
        print_u64(object.object_type as u64);
        print_str(b",id:");
        print_u64(object.object_id);
        print_str(b",generation:");
        print_u64(object.object_generation);
        print_str(b",flags:");
        print_u64(object.flags as u64);
        print_str(b"}");
    }
    print_str(b"\n");
}

fn next_provider_wait_id() -> Option<u64> {
    PROVIDER_WAIT_NEXT_ID
        .try_update(Ordering::Relaxed, Ordering::Relaxed, |current| {
            current.checked_add(1)
        })
        .ok()
        .filter(|id| *id != 0)
}

#[derive(Clone, Copy)]
enum ProviderWaitLease {
    Event(nt_provider_wait::ProviderLocalEventLease),
    Timer(nt_provider_wait::ProviderLocalTimerOperationLease),
    ProjectedEvent(nt_kernel_exec::ProviderEventProjectionWaitLease),
    File(u64),
    Thread(u64),
    Sync(nt_provider_wait::ProviderLocalSyncLease),
}

struct ProviderWaitAdmission {
    objects: [nt_provider_wait::ProviderWaitObject; nt_provider_wait::PROVIDER_WAIT_MAX_OBJECTS],
    leases: [Option<ProviderWaitLease>; nt_provider_wait::PROVIDER_WAIT_MAX_OBJECTS],
    count: usize,
}

struct ProviderWaitResolutionFailure {
    kind: &'static [u8],
    status: i32,
}

fn trace_provider_wait_resolution_reject(
    dispatch_id: u64,
    index: usize,
    body: u64,
    failure: ProviderWaitResolutionFailure,
) {
    if PROVIDER_WAIT_RESOLVE_TRACE_N.fetch_add(1, Ordering::Relaxed) >= 8 {
        return;
    }
    print_str(b"[win32k-provider-wait-resolution] dispatch=");
    print_u64(dispatch_id);
    print_str(b" index=");
    print_u64(index as u64);
    print_str(b" body=");
    print_win32k_hex64(body);
    print_str(b" type=");
    print_str(failure.kind);
    print_str(b" status=");
    print_hex(failure.status as u32);
    print_str(b"\n");
}

impl ProviderWaitAdmission {
    unsafe fn resolve(
        bodies: &[u64],
        dispatch_id: u64,
        primitive: nt_provider_wait::ProviderWaitPrimitive,
    ) -> Option<Self> {
        let mut admission = Self {
            objects: [nt_provider_wait::ProviderWaitObject::EMPTY; nt_provider_wait::PROVIDER_WAIT_MAX_OBJECTS],
            leases: [None; nt_provider_wait::PROVIDER_WAIT_MAX_OBJECTS],
            count: 0,
        };
        if bodies.is_empty() || bodies.len() > nt_provider_wait::PROVIDER_WAIT_MAX_OBJECTS {
            return None;
        }
        for (index, &body) in bodies.iter().enumerate() {
            let (object, lease) = match provider_wait_object_for_dispatcher(body, primitive) {
                Ok(object) => object,
                Err(failure) => {
                    trace_provider_wait_resolution_reject(dispatch_id, index, body, failure);
                    if !admission.release() {
                        park();
                    }
                    return None;
                }
            };
            admission.objects[admission.count] = object;
            admission.leases[admission.count] = lease;
            admission.count += 1;
        }
        Some(admission)
    }

    unsafe fn release(&mut self) -> bool {
        let mut projected_released = false;
        {
            let _metadata = ProviderMetadataGuard::acquire();
            for index in 0..self.count {
                let released = match self.leases[index] {
                    None => true,
                    Some(ProviderWaitLease::Event(lease)) => provider_local_events_mut()
                        .is_some_and(|events| events.release_lease(lease).is_ok()),
                    Some(ProviderWaitLease::Timer(lease)) => provider_local_timers_mut()
                        .is_some_and(|timers| timers.release_operation(lease).is_ok()),
                    Some(ProviderWaitLease::ProjectedEvent(lease)) => {
                        projected_released = true;
                        (&mut *core::ptr::addr_of_mut!(WIN32K_EVENT_PROJECTIONS))
                            .release_wait(lease)
                            .is_ok()
                    }
                    Some(ProviderWaitLease::File(_) | ProviderWaitLease::Thread(_)) => continue,
                    Some(ProviderWaitLease::Sync(lease)) => local_sync::release_wait_under_metadata(lease),
                };
                if !released {
                    return false;
                }
                self.leases[index] = None;
            }
        }
        for index in 0..self.count {
            let Some(ProviderWaitLease::File(token)) = self.leases[index] else {
                continue;
            };
            let (status, _, _, _) = win32k_file_object_broker_call(
                W32_FILE_OBJECT_RELEASE_WAIT,
                token,
                0,
                0,
            );
            if status != 0 {
                return false;
            }
            self.leases[index] = None;
        }
        for index in 0..self.count {
            let Some(ProviderWaitLease::Thread(token)) = self.leases[index] else { continue };
            let (status, _, _, _) = win32k_ps_broker_call(W32_PS_OP_RELEASE_THREAD_WAIT, token, 0);
            if status != 0 { return false; }
            self.leases[index] = None;
        }
        !projected_released
            || event_reclaim_pending_marker().load(Ordering::Acquire) == 0
            || drain_retired_event_provider_bodies()
    }
}

/// Diagnose a provider wait entered while this lane owns the pinned image's
/// USER critical section. This is read-only and never grants wait or lock
/// authority. The image-map check keeps the pinned RVA out of an absent map.
unsafe fn trace_usercrit_held_wait(
    wait_id: u64,
    owner: nt_provider_wait::ProviderWaitOwner,
    primitive: nt_provider_wait::ProviderWaitPrimitive,
    bodies: &[u64],
    admission: &ProviderWaitAdmission,
    timeout_kind: nt_provider_wait::ProviderWaitTimeoutKind,
    timeout_100ns: i64,
) {
    let image_owner = WIN32K_ROOT_IMAGE_MAP_OWNER.load(Ordering::Acquire);
    let ethread = current_ethread();
    if image_owner == 0 || ethread == 0 {
        return;
    }
    const USER_CRIT_RVA: u64 = 0x23c120;
    let lock = WIN32K_CODE_VA + USER_CRIT_RVA;
    let current_owner = core::ptr::read_volatile((lock + 8) as *const u64);
    let recursion = core::ptr::read_volatile((lock + 16) as *const u32);
    if WIN32K_ROOT_IMAGE_MAP_OWNER.load(Ordering::Acquire) != image_owner
        || current_owner != ethread || recursion == 0
    {
        return;
    }
    let ordinal = USERCRIT_HELD_WAIT_TRACES.fetch_add(1, Ordering::Relaxed);
    if ordinal >= 2048 {
        return;
    }
    print_str(b"[usercrit-held-wait] n/wait/dispatch/ethread/recursion/primitive/count/timeout-kind/timeout-100ns=");
    for (index, value) in [
        ordinal + 1,
        wait_id,
        owner.dispatch_id,
        ethread,
        u64::from(recursion),
        primitive as u64,
        admission.count as u64,
        timeout_kind as u64,
        timeout_100ns as u64,
    ].into_iter().enumerate() {
        if index != 0 { print_str(b"/"); }
        print_u64(value);
    }
    for index in 0..admission.count {
        let object = admission.objects[index];
        print_str(b" object/body/type/id/gen=");
        for value in [
            bodies[index],
            u64::from(object.object_type),
            object.object_id,
            object.object_generation,
        ] {
            print_str(b"/");
            print_hex_u64(value);
        }
    }
    print_str(b"\n");
}

unsafe fn provider_wait_backing_active(
    metadata: &mut ProviderMetadataGuard,
    body: u64,
    bytes: u64,
    backing: nt_provider_wait::ProviderEventBacking,
) -> bool {
    if !matches!(backing, nt_provider_wait::ProviderEventBacking::Allocation { .. }) {
        return true;
    }
    let Some(allocations) = provider_allocations_unlocked(metadata) else {
        return false;
    };
    let Ok(allocation) = allocations.containing(body, bytes) else {
        return false;
    };
    allocations.snapshot_active(allocation.identity).is_ok()
        && nt_provider_wait::ProviderEventBacking::from_allocation(allocation) == backing
}

unsafe fn provider_wait_object_for_dispatcher(
    object_body: u64,
    primitive: nt_provider_wait::ProviderWaitPrimitive,
) -> Result<(nt_provider_wait::ProviderWaitObject, Option<ProviderWaitLease>), ProviderWaitResolutionFailure> {
    let process_init_phase = active_win32k_callout_phase()
        .filter(|phase| phase.phase == Win32kCalloutPhase::ProcessInitialize);
    {
        let _metadata = ProviderMetadataGuard::acquire();
        match (&mut *core::ptr::addr_of_mut!(WIN32K_EVENT_PROJECTIONS))
            .acquire_wait(object_body)
        {
            Ok(Some((id, lease))) => {
                let Some(slot) = id.0.slot().checked_add(1) else {
                    park();
                };
                let canonical = nt_provider_wait::ProviderWaitObject::new(
                    nt_provider_wait::ProviderWaitObjectType::Event,
                    slot,
                    u64::from(id.0.generation().0),
                );
                return Ok((canonical, Some(ProviderWaitLease::ProjectedEvent(lease))));
            }
            Ok(None) => {}
            Err(_) => return Err(ProviderWaitResolutionFailure { kind: b"projected-event", status: STATUS_INVALID_HANDLE_I32 }),
        }
    }
    {
        let mut metadata = ProviderMetadataGuard::acquire();
        if let Some(events) = provider_local_events_mut() {
            if let Ok(snapshot) = events.snapshot_for_body(object_body) {
                if snapshot.delete_pending
                    || !provider_wait_backing_active(
                        &mut metadata,
                        object_body,
                        nt_kernel_exec::kevent::kevent_layout::SIZE_OF as u64,
                        snapshot.storage.backing,
                    )
                {
                    return Err(ProviderWaitResolutionFailure { kind: b"local-event-backing", status: STATUS_INVALID_HANDLE_I32 });
                }
                let lease = events
                    .acquire_lease(snapshot.id, nt_provider_wait::ProviderLocalEventLeaseKind::Wait)
                    .map_err(|_| ProviderWaitResolutionFailure { kind: b"local-event-lease", status: STATUS_INVALID_HANDLE_I32 })?;
                if let Some(phase) = process_init_phase {
                    let allocation = provider_allocations_unlocked(&mut metadata)
                        .and_then(|allocations| allocations.containing(object_body,
                            nt_kernel_exec::kevent::kevent_layout::SIZE_OF as u64).ok());
                    trace_process_init_local_event_wait(phase, primitive, snapshot, allocation);
                }
                return Ok((lease.canonical, Some(ProviderWaitLease::Event(lease))));
            }
        }
        if let Some(timers) = provider_local_timers_mut() {
            if let Ok(snapshot) = timers.snapshot_for_body(object_body) {
                if snapshot.delete_pending
                    || !provider_wait_backing_active(
                        &mut metadata,
                        object_body,
                        0x40,
                        snapshot.storage.backing,
                    )
                {
                    return Err(ProviderWaitResolutionFailure { kind: b"local-timer-backing", status: STATUS_INVALID_HANDLE_I32 });
                }
                let lease = timers.acquire_operation(snapshot.id)
                    .map_err(|_| ProviderWaitResolutionFailure { kind: b"local-timer-lease", status: STATUS_INVALID_HANDLE_I32 })?;
                return Ok((lease.canonical, Some(ProviderWaitLease::Timer(lease))));
            }
        }
    }
    if let Some((canonical, lease)) = local_sync::wait_object(object_body) {
        return Ok((canonical, Some(ProviderWaitLease::Sync(lease))));
    }
    if (crate::ps_object_paging::PS_OBJECT_ARENA_BASE..crate::ps_object_paging::PS_OBJECT_ARENA_LIMIT).contains(&object_body) {
        let (status, tid, generation, token) = win32k_ps_broker_call(
            W32_PS_OP_WAIT_THREAD_IDENTITY, object_body, 0,
        );
        if status != 0 {
            if token != 0 { park(); }
            return Err(ProviderWaitResolutionFailure { kind: b"ps-thread", status });
        }
        if tid == 0 || generation == 0 || token == 0 { park(); }
        let canonical = nt_provider_wait::ProviderWaitObject::new(
            nt_provider_wait::ProviderWaitObjectType::Thread, tid, generation,
        );
        print_str(b"[win32k-ps-thread-wait] body=");
        print_win32k_hex64(object_body);
        print_str(b" tid=");
        print_u64(tid);
        print_str(b" generation=");
        print_u64(generation);
        print_str(b" caller-pi/tid=");
        print_u64(current_lane_ids().client_pi.load(Ordering::Relaxed));
        print_str(b"/");
        print_u64(current_lane_ids().thread_id.load(Ordering::Relaxed));
        print_str(b"\n");
        return Ok((canonical, Some(ProviderWaitLease::Thread(token))));
    }
    if !provider_pool_contains(object_body) {
        return Err(ProviderWaitResolutionFailure { kind: b"outside-provider-pool", status: STATUS_INVALID_HANDLE_I32 });
    }
    let (status, file_id, generation, token) = win32k_file_object_broker_call(
        W32_FILE_OBJECT_WAIT_IDENTITY,
        object_body,
        0,
        0,
    );
    if status != 0 {
        if token != 0 {
            park();
        }
        return Err(ProviderWaitResolutionFailure { kind: b"file-event", status });
    }
    if file_id == 0 || generation == 0 || token == 0 {
        park();
    }
    let canonical = nt_provider_wait::ProviderWaitObject::new(
        nt_provider_wait::ProviderWaitObjectType::File,
        file_id,
        generation,
    );
    Ok((canonical, Some(ProviderWaitLease::File(token))))
}

fn trace_sync_refresh_failure(wait_id: u64, body: u64, failure: local_sync::RefreshFailure) {
    print_str(b"[win32k-sync-refresh] stage=wait-resume reason=");
    print_str(failure.name());
    print_str(b" wait-id=");
    print_win32k_hex64(wait_id);
    print_str(b" body=");
    print_win32k_hex64(body);
    print_str(b" status=0x");
    print_hex(failure.status() as u32);
    print_str(b" pi/tid=");
    print_u64(current_lane_ids().client_pi.load(Ordering::Relaxed));
    print_str(b"/");
    print_u64(current_lane_ids().thread_id.load(Ordering::Relaxed));
    print_str(b"\n");
}

unsafe fn current_provider_wait_owner() -> Option<nt_provider_wait::ProviderWaitOwner> {
    let activation = match active_provider_stack_event_activation() {
        Some(activation) => activation,
        None => {
            print_str(b"[win32k-provider-wait-owner] no active stack activation rsp=");
            print_win32k_hex64(current_stack_pointer());
            print_str(b"\n");
            return None;
        }
    };
    let _metadata = ProviderMetadataGuard::acquire();
    let owner = (&*core::ptr::addr_of!(WIN32K_STACK_EVENT_ACTIVATIONS))
        .as_ref()?
        .owner(activation)
        .ok()?;
    if owner.is_none() {
        let sh = WIN32K_SHARED_VADDR;
        let frame = (sh + SH_USER_CALLBACK) as *const nt_user_callback::CallbackFrame;
        let header = read_volatile(core::ptr::addr_of!((*frame).header));
        print_str(b"[win32k-provider-wait-owner] unbound activation dispatch=");
        print_u64(activation.dispatch_id);
        print_str(b" header-dispatch/pi/tid=");
        print_u64(header.dispatch_id);
        print_str(b"/");
        print_u64(header.client_pi as u64);
        print_str(b"/");
        print_u64(header.client_tid);
        print_str(b" kind/ssn=");
        print_u64(read_volatile((sh + SH_REQ_KIND) as *const u64));
        print_str(b"/");
        print_u64(read_volatile((sh + SH_REQ_SSN) as *const u64));
        print_str(b"\n");
    }
    owner
}

unsafe fn provider_wait_timeout(
    timeout: u64,
) -> Option<(nt_provider_wait::ProviderWaitTimeoutKind, i64)> {
    if timeout == 0 {
        return Some((nt_provider_wait::ProviderWaitTimeoutKind::Infinite, 0));
    }
    let interval = read_unaligned(timeout as *const i64);
    let kind = if interval == 0 {
        nt_provider_wait::ProviderWaitTimeoutKind::Poll
    } else if interval < 0 {
        nt_provider_wait::ProviderWaitTimeoutKind::Relative
    } else {
        nt_provider_wait::ProviderWaitTimeoutKind::Absolute
    };
    Some((kind, interval))
}

unsafe fn provider_wait_rendezvous(
    primitive: nt_provider_wait::ProviderWaitPrimitive,
    bodies: &[u64],
    wait_type: nt_provider_wait::ProviderWaitType,
    wait_mode: i8,
    alertable: u8,
    timeout: u64,
    resource_observation: Option<&resource_wait_trace::Observation>,
) -> i32 {
    let Some((timeout_kind, timeout_100ns)) = provider_wait_timeout(timeout) else {
        print_str(b"[win32k-provider-wait-reject] timeout\n");
        return 0xC000_000Du32 as i32;
    };
    irql::require_wait(timeout_kind);
    let Some(owner) = current_provider_wait_owner() else {
        print_str(b"[win32k-provider-wait-reject] owner\n");
        return 0xC000_000Du32 as i32;
    };
    let Some(wait_id) = next_provider_wait_id() else {
        return 0xC000_009Au32 as i32;
    };
    let wait_mode = match wait_mode {
        0 => nt_provider_wait::ProviderWaitMode::Kernel,
        1 => nt_provider_wait::ProviderWaitMode::User,
        _ => {
            print_str(b"[win32k-provider-wait-reject] mode\n");
            return 0xC000_000Du32 as i32;
        }
    };
    let alertable = match alertable {
        0 => false,
        1 => true,
        _ => {
            print_str(b"[win32k-provider-wait-reject] alertable\n");
            return 0xC000_000Du32 as i32;
        }
    };
    let Some(mut admission) = ProviderWaitAdmission::resolve(bodies, owner.dispatch_id, primitive) else {
        print_str(b"[win32k-provider-wait-reject] resolve\n");
        return 0xC000_000Du32 as i32;
    };
    trace_usercrit_held_wait(
        wait_id, owner, primitive, bodies, &admission, timeout_kind, timeout_100ns,
    );
    let page = provider_wait_page_for_current_lane();
    let mut request = nt_provider_wait::ProviderWaitRequest::empty();
    if let Err(error) = request
        .begin(
            nt_provider_wait::ProviderWaitRequestMetadata {
                wait_id,
                owner,
                wait_type,
                wait_mode,
                alertable,
                timeout_kind,
                timeout_100ns,
            },
            &admission.objects[..admission.count],
    )
    {
        trace_invalid_provider_wait_request(
            wait_id,
            error,
            &admission.objects[..admission.count],
        );
        if !admission.release() {
            park();
        }
        trace_provider_wait_component(b"invalid-request", wait_id, bodies.len() as u64, timeout);
        return 0xC000_000Du32 as i32;
    }
    let wait_context = match provider_wait_context::ProviderWaitContext::capture(&request) {
        Ok(context) => context,
        Err(status) => {
            if !admission.release() {
                park();
            }
            return status as i32;
        }
    };
    write_volatile(core::ptr::addr_of_mut!((*page).request), request);
    write_volatile(
        core::ptr::addr_of_mut!((*page).result),
        nt_provider_wait::ProviderWaitResult::EMPTY,
    );

    if let Some(observation) = resource_observation {
        observation.submitted(wait_id, owner);
    }
    trace_provider_wait_component(
        b"submit",
        wait_id,
        owner.dispatch_id,
        bodies.len() as u64,
    );
    stamp_provider_lane(
        page, nt_provider_wait::ProviderLaneStampPhase::Submitted, primitive, wait_id);
    let mut outgoing = W32_PROVIDER_WAIT_LABEL << 12;
    loop {
        let (reply_info, tag, _, _, _) =
            crate::driver_launch::call_on4_raw(outgoing, 0, 0, 0, 0);
        if reply_info != 1 {
            trace_provider_wait_component(b"uncertain-reply", wait_id, reply_info, outgoing);
            park();
        }
        match tag {
            W32_PROVIDER_WAIT_RESUME_LABEL => {
                let result = read_volatile(core::ptr::addr_of!((*page).result));
                let Some(status) = result.validate(wait_id) else {
                    trace_provider_wait_component(b"invalid-result", wait_id, result.wait_id, tag);
                    park();
                };
                stamp_provider_lane(
                    page, nt_provider_wait::ProviderLaneStampPhase::Resumed, primitive, wait_id);
                if !wait_context.restore() {
                    park();
                }
                identity_trace::trace_identity_switch(
                    b"provider-wait-resume", owner.dispatch_id, wait_context.expected_tid());
                // A satisfied wait publishes each sync object's root-selected header. If one
                // cannot be made coherent, the wait completes with that failure; this lane may
                // hold root's running token, so it never stops here.
                let mut completion = status;
                if status >= 0 && status < admission.count as i32 {
                    for index in 0..admission.count {
                        if let Some(ProviderWaitLease::Sync(lease)) = admission.leases[index] {
                            if let Err(failure) = local_sync::refresh_wait_header(bodies[index], lease) {
                                trace_sync_refresh_failure(wait_id, bodies[index], failure);
                                completion = failure.status();
                                break;
                            }
                        }
                    }
                }
                if !admission.release() {
                    park();
                }
                return completion;
            }
            W32_DISPATCH_LABEL => {
                if timeout_kind == nt_provider_wait::ProviderWaitTimeoutKind::Poll {
                    irql::protocol_fault(b"nested dispatch during synchronous poll");
                }
                let (status, info) = win32k_dispatch(&crate::spawn_hosts::DispatchReq {
                    sel: read_volatile((WIN32K_SHARED_VADDR + SH_REQ_SSN) as *const u64),
                    drv: 0,
                });
                if !wait_context.restore() {
                    park();
                }
                identity_trace::trace_identity_switch(
                    b"provider-wait-nested-return", owner.dispatch_id, wait_context.expected_tid());
                write_volatile((WIN32K_SHARED_VADDR + SH_REQ_STATUS) as *mut u64, info);
                write_volatile((WIN32K_SHARED_VADDR + SH_REQ_STATUS) as *mut i32, status);
                // The nested dispatch may have waited itself; this lane parks in its own again.
                stamp_provider_lane(
                    page, nt_provider_wait::ProviderLaneStampPhase::Submitted, primitive, wait_id);
                outgoing = W32_DISPATCH_LABEL << 12;
            }
            _ => {
                trace_provider_wait_component(b"unexpected-tag", wait_id, tag, outgoing);
                park();
            }
        }
    }
}

extern "win64" fn s_ke_wait_for_multiple_objects(
    count: u32,
    object_array: u64,
    wait_type: u32,
    _wait_reason: u32,
    wait_mode: i8,
    alertable: u8,
    timeout: u64,
    _wait_blocks: u64,
) -> i32 {
    if count == 0 || count as usize > nt_provider_wait::PROVIDER_WAIT_MAX_OBJECTS || object_array == 0
    {
        return 0xC000_000Du32 as i32;
    }
    let wait_type = match wait_type {
        0 => nt_provider_wait::ProviderWaitType::All,
        1 => nt_provider_wait::ProviderWaitType::Any,
        _ => return 0xC000_000Du32 as i32,
    };
    let mut bodies = [0u64; nt_provider_wait::PROVIDER_WAIT_MAX_OBJECTS];
    for index in 0..count as usize {
        bodies[index] = unsafe { read_unaligned((object_array + index as u64 * 8) as *const u64) };
    }
    let status = unsafe {
        provider_wait_rendezvous(
            nt_provider_wait::ProviderWaitPrimitive::WaitForMultipleObjects,
            &bodies[..count as usize],
            wait_type,
            wait_mode,
            alertable,
            timeout,
            None,
        )
    };
    status
}

extern "win64" fn s_eng_get_tick_count() -> u32 {
    WIN32K_TICK_COUNT.fetch_add(1, Ordering::Relaxed) as u32
}

extern "win64" fn s_rtl_get_exp_winver(_base: u64) -> u32 {
    0x0501 // MAKEWORD(1, 5): Windows XP/Server 2003-compatible subsystem version.
}

extern "win64" fn s_rtl_get_version(version_information: u64) -> i32 {
    if version_information == 0 {
        return 0xC000_000Du32 as i32;
    }
    let version = nt_compat_exports::rtl::NT_VERSION;
    unsafe {
        let size = read_unaligned(version_information as *const u32);
        write_unaligned((version_information + 0x04) as *mut u32, version.major);
        write_unaligned((version_information + 0x08) as *mut u32, version.minor);
        write_unaligned((version_information + 0x0c) as *mut u32, version.build);
        write_unaligned((version_information + 0x10) as *mut u32, version.platform_id);
        write_unaligned((version_information + 0x14) as *mut u16, 0);
        if size == 0x11c {
            write_unaligned((version_information + 0x114) as *mut u16, 0);
            write_unaligned((version_information + 0x116) as *mut u16, 0);
            write_unaligned((version_information + 0x118) as *mut u16, 0);
            write_volatile((version_information + 0x11a) as *mut u8, 1);
            write_volatile((version_information + 0x11b) as *mut u8, 0);
        }
    }
    0
}

extern "win64" fn s_rtl_are_all_accesses_granted(granted: u32, desired: u32) -> u8 {
    nt_compat_exports::rtl::are_all_accesses_granted(granted, desired) as u8
}

extern "win64" fn s_rtl_nt_status_to_dos_error(status: u32) -> u32 {
    nt_compat_exports::rtl::nt_status_to_dos_error(status)
}

/// Whether this lane can issue a blocking dispatcher wait right now: it executes in an
/// activation that has a wait owner and whose IRQL admits the wait. Read-only.
unsafe fn provider_timed_wait_available() -> bool {
    let Some(activation) = active_provider_stack_event_activation() else {
        return false;
    };
    let _metadata = ProviderMetadataGuard::acquire();
    (&*core::ptr::addr_of!(WIN32K_STACK_EVENT_ACTIVATIONS))
        .as_ref()
        .is_some_and(|catalog| {
            matches!(catalog.owner(activation), Ok(Some(_)))
                && matches!(
                    catalog.can_wait(
                        activation, nt_provider_wait::ProviderWaitTimeoutKind::Relative),
                    Ok(true)
                )
        })
}

/// Wait for `interval` on no object through this lane's wait rendezvous. The rendezvous
/// needs a dispatcher body, so the delay owns one on its stack that nothing can signal: only
/// the interval, an alert or a user APC ends the wait.
unsafe fn provider_delay_wait(wait_mode: i8, alertable: u8, interval: i64) -> i32 {
    let mut event = [0u64; 3];
    let body = event.as_mut_ptr() as u64;
    // Unlike KeInitializeEvent, a delay has a status: a refused publication is returned.
    if let Err(status) = initialize_provider_local_event(
        body, nt_provider_wait::ProviderEventKind::Synchronization, false,
    ) {
        return status as i32;
    }
    let status = provider_wait_rendezvous(
        nt_provider_wait::ProviderWaitPrimitive::DelayExecutionThread,
        core::slice::from_ref(&body),
        nt_provider_wait::ProviderWaitType::Any,
        wait_mode,
        alertable,
        // The interval the delay was planned for, not a second read of the caller's cell.
        core::ptr::addr_of!(interval) as u64,
        None,
    );
    if !retire_existing_provider_local_event(body) {
        park();
    }
    if status < 0 {
        // The rendezvous was available and still refused the wait. The caller gets the real
        // status, not an interval that never elapsed.
        static REFUSALS: AtomicU64 = AtomicU64::new(0);
        if REFUSALS.fetch_add(1, Ordering::Relaxed) < 8 {
            print_str(b"[win32k-delay] timed wait refused status=0x");
            print_hex(status as u32);
            print_str(b"\n");
        }
    }
    status
}

/// The delay of a lane with no wait rendezvous, which has nobody to hand the interval to.
fn provider_delay_without_rendezvous(interval: i64) -> i32 {
    if interval < 0 {
        // The win32k provider can wait while the executive's HPET clock and
        // dispatch timer are serviced in a different lane. Its calibrated TSC
        // is an independent monotonic source for a finite relative delay.
        return match nt_kernel_exec::stall::wait_relative_100ns(
            interval,
            crate::platform_tsc_frequency_hz(),
            crate::driver_launch::read_ordered_tsc,
            crate::yield_now,
        ) {
            Some(()) => 0,
            None => STATUS_NOT_SUPPORTED_I32,
        };
    }
    let deadline = nt_delay_execution::Deadline::from_nt_timeout(Some(interval), crate::nt_time_snapshot());
    while !deadline.is_due(crate::nt_time_snapshot()) {
        crate::yield_now();
    }
    0 // STATUS_SUCCESS after the full relative or absolute deadline elapsed.
}

/// `NTSTATUS KeDelayExecutionThread(KPROCESSOR_MODE WaitMode, BOOLEAN Alertable,
/// PLARGE_INTEGER Interval)`. A delay is a dispatcher wait with no object: the lane leaves
/// the processor in one captured timed wait, so root is told what it waits for and every
/// other owner can run until the interval expires.
extern "win64" fn s_ke_delay_execution_thread(wait_mode: u32, alertable: u8, interval: *const i64) -> i32 {
    assert!(!interval.is_null(), "KeDelayExecutionThread null interval");
    let requested = unsafe { read_unaligned(interval) };
    let timed_wait = (requested != 0 && unsafe { provider_timed_wait_available() }).then_some(
        |interval| unsafe {
            provider_delay_wait(wait_mode as i8, u8::from(alertable != 0), interval)
        },
    );
    nt_kernel_exec::delay_execution::delay_execution_thread(
        requested,
        timed_wait,
        crate::yield_now,
        provider_delay_without_rendezvous,
    )
}

/// win32k sleeps between rundown release observations through its provider timed wait.
pub(crate) struct Win32kRundownDelay;

impl crate::ex_rundown_exports::RundownWaitDelay for Win32kRundownDelay {
    fn delay() {
        let interval = -crate::ex_rundown_exports::RUNDOWN_WAIT_POLL_100NS;
        let _ = s_ke_delay_execution_thread(0, 0, &interval);
    }
}

extern "win64" fn s_rtl_unicode_to_multibyte_n(
    destination: *mut u8,
    capacity: u32,
    written: *mut u32,
    source: *const u16,
    source_bytes: u32,
) -> i32 {
    if source_bytes & 1 != 0 {
        return STATUS_INVALID_PARAMETER_2;
    }
    let units = source_bytes as usize / 2;
    let count = units.min(capacity as usize);
    if (units != 0 && source.is_null()) || (count != 0 && destination.is_null()) {
        return STATUS_ACCESS_VIOLATION_I32;
    }
    unsafe {
        let state = win32k_nls_state();
        let table = nls_unicode_to_byte_table(NLS_ANSI_VADDR, state.ansi_wide_byte_offset);
        let input = if units == 0 { &[] } else { core::slice::from_raw_parts(source, units) };
        let output = if count == 0 { &mut [] } else { core::slice::from_raw_parts_mut(destination, count) };
        let Some(converted) = nt_nls::unicode_to_custom_cp_into(table, count, input, false, output) else {
            nls_contract_trap();
        };
        if !written.is_null() { write_unaligned(written, converted as u32); }
    }
    0
}

extern "win64" fn s_rtl_prefix_unicode_string(
    prefix: *const u8,
    string: *const u8,
    case_insensitive: u8,
) -> u8 {
    unsafe {
        unsafe fn counted_unicode<'a>(descriptor: *const u8) -> Option<&'a [u16]> {
            if descriptor.is_null() { return None; }
            let length = unsafe { read_unaligned(descriptor as *const u16) } as usize;
            let maximum = unsafe { read_unaligned(descriptor.add(2) as *const u16) } as usize;
            let buffer = unsafe { read_unaligned(descriptor.add(8) as *const u64) } as *const u16;
            if length > maximum || length & 1 != 0 || (length != 0 && buffer.is_null()) {
                return None;
            }
            Some(if length == 0 { &[] } else { unsafe { core::slice::from_raw_parts(buffer, length / 2) } })
        }
        let first = counted_unicode(prefix).expect("RtlPrefixUnicodeString invalid prefix");
        let second = counted_unicode(string).expect("RtlPrefixUnicodeString invalid string");
        nt_compat_exports::rtl::prefix_unicode(first, second, case_insensitive != 0) as u8
    }
}

extern "win64" fn s_rtl_set_sacl_security_descriptor(
    descriptor: *mut u8,
    present: u8,
    sacl: u64,
    defaulted: u8,
) -> i32 {
    if descriptor.is_null() { return STATUS_ACCESS_VIOLATION_I32; }
    let storage = unsafe { core::slice::from_raw_parts_mut(descriptor, 0x28) };
    nt_security::raw_rtl::set_absolute_sacl(storage, present != 0, sacl, defaulted != 0)
        .map(|()| 0)
        .unwrap_or_else(|status| status as i32)
}

extern "win64" fn s_rtl_sub_authority_sid(sid: u64, index: u32) -> u64 {
    let Some(offset) = nt_security::raw_rtl::sub_authority_offset(index) else {
        panic!("RtlSubAuthoritySid index exceeds NT SID limit");
    };
    let Some(length) = (unsafe { sid_len_from_ptr(sid) }) else {
        panic!("RtlSubAuthoritySid invalid SID");
    };
    assert!(offset + 4 <= length, "RtlSubAuthoritySid index exceeds SID authority count");
    sid + offset as u64
}

extern "win64" fn s_rtl_multibyte_to_unicode_size(
    output_bytes: *mut u32,
    source: *const u8,
    source_bytes: u32,
) -> i32 {
    if output_bytes.is_null() || (source_bytes != 0 && source.is_null()) {
        return STATUS_ACCESS_VIOLATION_I32;
    }
    unsafe {
        let _ = win32k_nls_state(); // The published ANSI page is validated SBCS CP1252.
        let input = if source_bytes == 0 { &[] } else { core::slice::from_raw_parts(source, source_bytes as usize) };
        let Some(size) = nt_nls::multibyte_to_unicode_size(input, None) else {
            return STATUS_INVALID_PARAMETER_I32;
        };
        write_unaligned(output_bytes, size);
    }
    0
}

const WIN32K_EX_WORK_CAPACITY: usize = 64;
static WIN32K_EX_WORK_BUSY: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
static mut WIN32K_EX_WORK_QUEUE: nt_kernel_exec::ExWorkQueue<WIN32K_EX_WORK_CAPACITY> =
    nt_kernel_exec::ExWorkQueue::new();

struct Win32kExWorkGuard;

impl Win32kExWorkGuard {
    fn acquire() -> Self {
        while WIN32K_EX_WORK_BUSY
            .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            core::hint::spin_loop();
        }
        Self
    }
}

impl Drop for Win32kExWorkGuard {
    fn drop(&mut self) {
        WIN32K_EX_WORK_BUSY.store(false, Ordering::Release);
    }
}

extern "win64" fn s_ex_queue_work_item(work_item: u64, queue_type: u32) {
    assert_ne!(work_item, 0, "ExQueueWorkItem null item");
    let routine = unsafe { read_unaligned((work_item + 0x10) as *const u64) };
    let parameter = unsafe { read_unaligned((work_item + 0x18) as *const u64) };
    let _guard = Win32kExWorkGuard::acquire();
    unsafe { (&mut *core::ptr::addr_of_mut!(WIN32K_EX_WORK_QUEUE)).enqueue(work_item, routine, parameter, queue_type) }
        .unwrap_or_else(|error| panic!("ExQueueWorkItem admission failed: {error:?}"));
}

/// Run queued work outside the admission lock, at PASSIVE_LEVEL and with the System projection.
/// A bounded drain prevents a callback that repeatedly requeues itself from starving dispatch.
unsafe fn drain_win32k_ex_work() {
    if irql::get_current() != nt_kernel_exec::PASSIVE_LEVEL {
        return;
    }
    for _ in 0..WIN32K_EX_WORK_CAPACITY {
        let work = {
            let _guard = Win32kExWorkGuard::acquire();
            (&mut *core::ptr::addr_of_mut!(WIN32K_EX_WORK_QUEUE)).take_ready()
        };
        let Some(work) = work else { break; };
        let routine: extern "win64" fn(u64) = core::mem::transmute(work.routine as *const ());
        routine(work.parameter);
    }
}

extern "win64" fn s_ex_system_time_to_local_time(system_time: u64, local_time: u64) {
    if system_time == 0 || local_time == 0 {
        return;
    }
    unsafe {
        let system = read_unaligned(system_time as *const i64);
        let bias = SYSTEM_TIME_ZONE_BIAS_100NS.load(Ordering::Relaxed) as i64;
        write_unaligned(
            local_time as *mut i64,
            nt_kernel_exec::rtl_time::system_time_to_local_time(system, bias),
        );
    }
}

extern "win64" fn s_io_get_stack_limits(low_limit: *mut u64, high_limit: *mut u64) {
    if low_limit.is_null() || high_limit.is_null() {
        reject_user_probe(nt_compat_exports::memory::UserProbeError::AccessViolation);
    }
    let marker = 0u8;
    let address = core::ptr::addr_of!(marker) as u64;
    let Some((low, high)) = nt_compat_exports::memory::component_stack_limits(
        address,
        WIN32K_STACK_VADDR,
        WIN32K_STACK_BYTES,
        WIN32K_LANE_ARENA_VADDR,
        WIN32K_LANE_STRIDE,
        WIN32K_LANE_STACK_FRAMES * 0x1000,
        WIN32K_LANE_CAPACITY,
    ) else {
        panic!("win32k execution escaped its registered component stack")
    };
    unsafe {
        write_unaligned(low_limit, low);
        write_unaligned(high_limit, high);
    }
}

extern "win64" fn s_zw_query_default_locale(user_profile: u8, locale_id: *mut u32) -> i32 {
    if locale_id.is_null() {
        return STATUS_ACCESS_VIOLATION_I32;
    }
    unsafe {
        write_unaligned(
            locale_id,
            crate::exec_handler::default_locale_id(user_profile != 0),
        );
    }
    0
}

/// `NTSTATUS NtAddAtom(PWSTR AtomName, ULONG Length, PRTL_ATOM Atom)`.
extern "win64" fn s_nt_add_atom(name: u64, byte_length: u32, atom_out: *mut u16) -> i32 {
    let byte_length = byte_length as usize;
    if byte_length > nt_kernel_exec::rtl_atom::NAME_CAP * 2 || byte_length & 1 != 0 {
        return STATUS_INVALID_PARAMETER_I32;
    }
    let (operation, value) = if name <= 0xFFFF {
        (W32_ATOM_OP_ADD_INTEGER, name)
    } else {
        if name == 0 {
            return STATUS_ACCESS_VIOLATION_I32;
        }
        unsafe {
            let payload = WIN32K_JOB_ATOM_VADDR + WIN32K_JOB_ATOM_PAYLOAD_OFF;
            core::ptr::copy_nonoverlapping(name as *const u8, payload as *mut u8, byte_length);
        }
        (W32_ATOM_OP_ADD_NAME, byte_length as u64)
    };
    let (status, atom) = unsafe { win32k_atom_broker_call(operation, value) };
    if status == 0 && !atom_out.is_null() {
        unsafe { write_unaligned(atom_out, atom as u16) };
    }
    status
}

unsafe fn registered_kernel_image_bytes(base: u64) -> Option<&'static [u8]> {
    registered_kernel_image_containing(base)
        .filter(|(registered_base, _)| *registered_base == base)
        .map(|(_, image)| image)
}

unsafe fn registered_kernel_image_containing(address: u64) -> Option<(u64, &'static [u8])> {
    let (base, length) = if (WIN32K_CODE_VA..WIN32K_CODE_VA + WIN32K_IMAGE_BYTES).contains(&address)
    {
        (WIN32K_CODE_VA, WIN32K_IMAGE_BYTES as usize)
    } else {
        gdi_images::image_containing(address).unwrap_or((0, 0))
    };
    if length == 0 {
        None
    } else {
        Some((
            base,
            core::slice::from_raw_parts(base as *const u8, length),
        ))
    }
}

extern "win64" fn s_mm_page_entire_driver(address_within_section: u64) -> u64 {
    unsafe {
        registered_kernel_image_containing(address_within_section)
            .map(|(base, _)| base)
            .unwrap_or(0)
    }
}

extern "win64" fn s_rtl_image_nt_header(base: u64) -> u64 {
    unsafe {
        let Some(image) = registered_kernel_image_bytes(base) else {
            return 0;
        };
        nt_pe_loader::image_nt_header_offset(image)
            .ok()
            .and_then(|offset| base.checked_add(offset as u64))
            .unwrap_or(0)
    }
}

extern "win64" fn s_rtl_image_directory_entry_to_data(
    tagged_base: u64,
    mapped_as_image: u8,
    directory: u32,
    size: *mut u32,
) -> u64 {
    if size.is_null() {
        reject_user_probe(nt_compat_exports::memory::UserProbeError::AccessViolation);
    }
    let base = tagged_base & !1;
    let mapped_as_image = mapped_as_image != 0 && tagged_base & 1 == 0;
    if !mapped_as_image {
        return 0;
    }
    unsafe {
        let Some(image) = registered_kernel_image_bytes(base) else {
            return 0;
        };
        let Ok(Some((offset, length))) =
            nt_pe_loader::image_directory_entry(image, true, directory as usize)
        else {
            return 0;
        };
        let Some(address) = base.checked_add(offset as u64) else {
            return 0;
        };
        write_unaligned(size, length);
        address
    }
}

unsafe fn object_attributes_unicode_buffer(object_attributes: u64) -> Option<(u64, usize)> {
    if object_attributes == 0 {
        return None;
    }
    let ustr = read_unaligned((object_attributes + 0x10) as *const u64);
    if ustr == 0 {
        return None;
    }
    let length = read_unaligned(ustr as *const u16) as usize;
    let buffer = read_unaligned((ustr + 8) as *const u64);
    if length == 0 || length & 1 != 0 || buffer == 0 {
        return None;
    }
    let units = length / 2;
    (units <= 512).then_some((buffer, units))
}

fn ascii_u16_eq_ignore_case(unit: u16, ascii: u8) -> bool {
    let lower = if unit >= b'A' as u16 && unit <= b'Z' as u16 {
        unit + 0x20
    } else {
        unit
    };
    lower == ascii.to_ascii_lowercase() as u16
}

unsafe fn object_attributes_name_contains_ascii(object_attributes: u64, needle: &[u8]) -> bool {
    if needle.is_empty() {
        return true;
    }
    let Some((buffer, units)) = object_attributes_unicode_buffer(object_attributes) else {
        return false;
    };
    if units < needle.len() {
        return false;
    }
    let mut index = 0usize;
    while index + needle.len() <= units {
        let mut matched = true;
        let mut offset = 0usize;
        while offset < needle.len() {
            let unit = read_unaligned((buffer + ((index + offset) * 2) as u64) as *const u16);
            if !ascii_u16_eq_ignore_case(unit, needle[offset]) {
                matched = false;
                break;
            }
            offset += 1;
        }
        if matched {
            return true;
        }
        index += 1;
    }
    false
}

unsafe fn object_attributes_name_leaf_eq_ascii(object_attributes: u64, leaf: &[u8]) -> bool {
    let Some((buffer, units)) = object_attributes_unicode_buffer(object_attributes) else {
        return false;
    };
    let mut start = 0usize;
    let mut index = 0usize;
    while index < units {
        let unit = read_unaligned((buffer + (index * 2) as u64) as *const u16);
        if unit == b'\\' as u16 || unit == b'/' as u16 {
            start = index + 1;
        }
        index += 1;
    }
    if units - start != leaf.len() {
        return false;
    }
    let mut offset = 0usize;
    while offset < leaf.len() {
        let unit = read_unaligned((buffer + ((start + offset) * 2) as u64) as *const u16);
        if !ascii_u16_eq_ignore_case(unit, leaf[offset]) {
            return false;
        }
        offset += 1;
    }
    true
}

/// The WindowStation body an exact caller-table handle names.
unsafe fn desktop_root_from_handle(handle: u64) -> Option<(u64, u64)> {
    let window_station = nt_object_manager::object_type::window_station_object_type_addr();
    user_object_handle::body_for_handle(handle, window_station).map(|body| (handle, body))
}

unsafe fn effective_desktop_root(requested_root: u64) -> Option<(u64, u64)> {
    if requested_root != 0 {
        return desktop_root_from_handle(requested_root);
    }

    let ppi = current_w32process();
    if ppi != 0 {
        let h = read_volatile((ppi + PROCESSINFO_HWINSTA_OFF) as *const u64);
        let body = read_volatile((ppi + PROCESSINFO_PRPWINSTA_OFF) as *const u64);
        if h != 0 && body != 0 {
            if let Some((_, table_body)) = desktop_root_from_handle(h) {
                if table_body == body {
                    return Some((h, body));
                }
            }
        }
    }

    let h = s_ps_get_process_winsta(current_eprocess());
    if h != 0 {
        return desktop_root_from_handle(h);
    }
    None
}

struct CapturedUserObjectSecurityDescriptor {
    len: usize,
    bytes: [u8; nt_object_manager::win32k_user_objects::OB_SECURITY_DESCRIPTOR_MAX],
}

impl CapturedUserObjectSecurityDescriptor {
    fn empty() -> Self {
        Self {
            len: 0,
            bytes: [0; nt_object_manager::win32k_user_objects::OB_SECURITY_DESCRIPTOR_MAX],
        }
    }

    fn as_slice(&self) -> &[u8] {
        &self.bytes[..self.len]
    }
}

unsafe fn copy_component_bytes_to_slice(dst: &mut [u8], offset: usize, src: u64, len: usize) {
    let mut i = 0usize;
    while i < len {
        dst[offset + i] = read_volatile((src + i as u64) as *const u8);
        i += 1;
    }
}

fn write_slice_u16(dst: &mut [u8], offset: usize, value: u16) {
    let bytes = value.to_le_bytes();
    dst[offset] = bytes[0];
    dst[offset + 1] = bytes[1];
}

fn write_slice_u32(dst: &mut [u8], offset: usize, value: u32) {
    let bytes = value.to_le_bytes();
    dst[offset] = bytes[0];
    dst[offset + 1] = bytes[1];
    dst[offset + 2] = bytes[2];
    dst[offset + 3] = bytes[3];
}

fn checked_self_relative_component_end(offset: u32, len: usize) -> Option<usize> {
    if offset == 0 {
        return Some(SECURITY_DESCRIPTOR_RELATIVE_BYTES);
    }
    let offset = offset as usize;
    if offset < SECURITY_DESCRIPTOR_RELATIVE_BYTES {
        return None;
    }
    offset.checked_add(len)
}

unsafe fn self_relative_security_descriptor_len(sd: u64, control: u16) -> Result<usize, i32> {
    let mut total = SECURITY_DESCRIPTOR_RELATIVE_BYTES;
    for offset in [
        read_unaligned((sd + SD_REL_OWNER_OFF) as *const u32),
        read_unaligned((sd + SD_REL_GROUP_OFF) as *const u32),
    ] {
        if offset != 0 {
            let component = sd
                .checked_add(offset as u64)
                .ok_or(STATUS_INVALID_SECURITY_DESCR_I32)?;
            let Some(len) = sid_len_from_ptr(component) else {
                return Err(STATUS_INVALID_SID_I32);
            };
            let Some(end) = checked_self_relative_component_end(offset, len) else {
                return Err(STATUS_INVALID_SECURITY_DESCR_I32);
            };
            total = total.max(end);
        }
    }

    for (present, offset) in [
        (
            control & SE_SACL_PRESENT != 0,
            read_unaligned((sd + SD_REL_SACL_OFF) as *const u32),
        ),
        (
            control & SE_DACL_PRESENT != 0,
            read_unaligned((sd + SD_REL_DACL_OFF) as *const u32),
        ),
    ] {
        if !present {
            if offset != 0 {
                return Err(STATUS_INVALID_SECURITY_DESCR_I32);
            }
            continue;
        }
        if offset == 0 {
            continue;
        }
        let component = sd
            .checked_add(offset as u64)
            .ok_or(STATUS_INVALID_SECURITY_DESCR_I32)?;
        let Some(len) = acl_size_from_ptr(component) else {
            return Err(STATUS_INVALID_ACL_I32);
        };
        let Some(end) = checked_self_relative_component_end(offset, len) else {
            return Err(STATUS_INVALID_SECURITY_DESCR_I32);
        };
        total = total.max(end);
    }

    Ok(total)
}

unsafe fn capture_user_object_security_descriptor(
    sd: u64,
) -> Result<CapturedUserObjectSecurityDescriptor, i32> {
    if sd == 0 {
        return Err(STATUS_ACCESS_VIOLATION_I32);
    }
    if read_volatile(sd as *const u8) as u64 != SECURITY_DESCRIPTOR_REVISION_U64 {
        return Err(STATUS_UNKNOWN_REVISION_I32);
    }

    let control = read_unaligned((sd + SD_CONTROL_OFF) as *const u16);
    let mut captured = CapturedUserObjectSecurityDescriptor::empty();

    if control & SE_SELF_RELATIVE != 0 {
        let len = self_relative_security_descriptor_len(sd, control)?;
        if len > captured.bytes.len() {
            return Err(STATUS_INSUFFICIENT_RESOURCES_I32);
        }
        copy_component_bytes_to_slice(&mut captured.bytes, 0, sd, len);
        captured.len = len;
        return Ok(captured);
    }

    let owner = read_unaligned((sd + SD_OWNER_OFF) as *const u64);
    let group = read_unaligned((sd + SD_GROUP_OFF) as *const u64);
    let sacl = if control & SE_SACL_PRESENT != 0 {
        read_unaligned((sd + SD_SACL_OFF) as *const u64)
    } else {
        0
    };
    let dacl = if control & SE_DACL_PRESENT != 0 {
        read_unaligned((sd + SD_DACL_OFF) as *const u64)
    } else {
        0
    };
    let Some(owner_len) = sd_component_len_sid(owner) else {
        return Err(STATUS_INVALID_SID_I32);
    };
    let Some(group_len) = sd_component_len_sid(group) else {
        return Err(STATUS_INVALID_SID_I32);
    };
    let Some(sacl_len) = sd_component_len_acl(sacl) else {
        return Err(STATUS_INVALID_ACL_I32);
    };
    let Some(dacl_len) = sd_component_len_acl(dacl) else {
        return Err(STATUS_INVALID_ACL_I32);
    };
    let Some(total_len) = SECURITY_DESCRIPTOR_RELATIVE_BYTES
        .checked_add(owner_len)
        .and_then(|v| v.checked_add(group_len))
        .and_then(|v| v.checked_add(sacl_len))
        .and_then(|v| v.checked_add(dacl_len))
    else {
        return Err(STATUS_ALLOTTED_SPACE_EXCEEDED_I32);
    };
    if total_len > captured.bytes.len() {
        return Err(STATUS_INSUFFICIENT_RESOURCES_I32);
    }

    captured.bytes[0] = read_volatile(sd as *const u8);
    captured.bytes[1] = read_volatile((sd + 1) as *const u8);
    write_slice_u16(
        &mut captured.bytes,
        SD_CONTROL_OFF as usize,
        control | SE_SELF_RELATIVE,
    );
    let mut current = SECURITY_DESCRIPTOR_RELATIVE_BYTES;
    if sacl_len != 0 {
        copy_component_bytes_to_slice(&mut captured.bytes, current, sacl, sacl_len);
        write_slice_u32(
            &mut captured.bytes,
            SD_REL_SACL_OFF as usize,
            current as u32,
        );
        current += sacl_len;
    }
    if dacl_len != 0 {
        copy_component_bytes_to_slice(&mut captured.bytes, current, dacl, dacl_len);
        write_slice_u32(
            &mut captured.bytes,
            SD_REL_DACL_OFF as usize,
            current as u32,
        );
        current += dacl_len;
    }
    if owner_len != 0 {
        copy_component_bytes_to_slice(&mut captured.bytes, current, owner, owner_len);
        write_slice_u32(
            &mut captured.bytes,
            SD_REL_OWNER_OFF as usize,
            current as u32,
        );
        current += owner_len;
    }
    if group_len != 0 {
        copy_component_bytes_to_slice(&mut captured.bytes, current, group, group_len);
        write_slice_u32(
            &mut captured.bytes,
            SD_REL_GROUP_OFF as usize,
            current as u32,
        );
    }
    captured.len = total_len;
    Ok(captured)
}

unsafe fn object_attributes_security_descriptor(
    object_attributes: u64,
) -> Result<Option<CapturedUserObjectSecurityDescriptor>, i32> {
    if object_attributes == 0 {
        return Ok(None);
    }
    let sd = read_unaligned((object_attributes + 0x20) as *const u64);
    if sd == 0 {
        return Ok(None);
    }
    capture_user_object_security_descriptor(sd).map(Some)
}

unsafe fn current_token_authentication_id() -> u64 {
    current_process_context_index()
        .map(|index| process_ctx_token_authentication_id(index))
        .unwrap_or(0)
}

/// The name a created WindowStation resolves by: one noninteractive station per logon session,
/// otherwise the interactive station.
unsafe fn window_station_name(object_attributes: u64) -> UserObjectName {
    if object_attributes_name_contains_ascii(object_attributes, b"service-") {
        UserObjectName::ServiceWindowStation {
            authentication_id: current_token_authentication_id(),
        }
    } else {
        UserObjectName::InteractiveWindowStation
    }
}

/// OBJECT_ATTRIBUTES.Attributes bits a handle carries (OBJ_INHERIT, OBJ_KERNEL_HANDLE).
unsafe fn object_attributes_handle_attributes(object_attributes: u64) -> u32 {
    if object_attributes == 0 {
        return 0;
    }
    read_unaligned((object_attributes + 0x18) as *const u32)
        & nt_user_host::user_object_handle_wire::PUBLISH_ATTRIBUTES
}

/// `NTSTATUS ObOpenObjectByName(POBJECT_ATTRIBUTES, POBJECT_TYPE, KPROCESSOR_MODE, PACCESS_STATE,
/// ACCESS_MASK DesiredAccess, PVOID ParseContext, PHANDLE Handle)`.
/// - DESKTOP (ParseContext != NULL = a create-open): allocate a real DESKTOP, write *Handle, set
///   *ParseContext = TRUE (Context — "the object was created"), return SUCCESS. This is what makes
///   IntCreateDesktop proceed past its `if (Context == FALSE) goto Quit` early-return.
/// - WINDOWSTATION (IntCreateWindowStation's "try open existing", ParseContext == NULL): if we have
///   already created the input winsta, OPEN it (write its handle, SUCCESS); otherwise report
///   STATUS_OBJECT_NAME_NOT_FOUND so IntCreateWindowStation falls through to ObCreateObject/Insert.
struct DesktopOpenSubjectLease(u64);

impl DesktopOpenSubjectLease {
    unsafe fn begin() -> Result<Self, i32> {
        let (words, raw, id, spare, reserved) = crate::driver_launch::call_on4_raw(
            (W32_SUBJECT_LABEL << 12) | 4,
            1,
            0,
            0,
            0,
        );
        let canonical = raw == raw as u32 as u64 || raw == raw as u32 as i32 as i64 as u64;
        if words != 4 || !canonical || spare != 0 || reserved != 0 || (raw != 0 && id != 0) {
            crate::provider_bugcheck::report(0xc4, [W32_SUBJECT_LABEL, 1, words, raw]);
        }
        if raw != 0 {
            return Err(raw as u32 as i32);
        }
        if id == 0 {
            crate::provider_bugcheck::report(0xc4, [W32_SUBJECT_LABEL, 1, words, id]);
        }
        Ok(Self(id))
    }
}

impl Drop for DesktopOpenSubjectLease {
    fn drop(&mut self) {
        let (words, raw, first, second, third) = unsafe {
            crate::driver_launch::call_on4_raw(
                (W32_SUBJECT_LABEL << 12) | 4,
                2,
                self.0,
                0,
                0,
            )
        };
        if words != 4 || raw != 0 || first != 0 || second != 0 || third != 0 {
            unsafe { crate::provider_bugcheck::report(0xc4, [W32_SUBJECT_LABEL, 2, words, raw]) };
        }
    }
}

extern "win64" fn s_ob_open_object_by_name(
    object_attributes: u64,
    obj_type: u64,
    access_mode: u64,
    access_state: u64,
    desired_access: u64,
    parse_context: u64,
    handle: *mut u64,
) -> i32 {
    let lease = if classify_type(obj_type) == Some(ObKind::Desktop) && parse_context != 0 {
        match unsafe { DesktopOpenSubjectLease::begin() } {
            Ok(lease) => Some(lease),
            Err(status) => return status,
        }
    } else {
        None
    };
    let status = ob_open_object_by_name_existing(
        object_attributes,
        obj_type,
        access_mode,
        access_state,
        desired_access,
        parse_context,
        handle,
    );
    drop(lease);
    status
}

fn ob_open_object_by_name_existing(
    object_attributes: u64,
    obj_type: u64,
    access_mode: u64,
    access_state: u64,
    desired_access: u64,
    parse_context: u64,
    handle: *mut u64,
) -> i32 {
    unsafe {
        match classify_type(obj_type) {
            Some(ObKind::Desktop) => desktop_parse::open(
                object_attributes,
                obj_type,
                access_mode,
                access_state,
                desired_access,
                parse_context,
                handle,
            ),
            Some(ObKind::WindowStation) => {
                let name = if object_attributes_name_contains_ascii(object_attributes, b"service-") {
                    window_station_name(object_attributes)
                } else if object_attributes == 0
                    || object_attributes_name_leaf_eq_ascii(object_attributes, b"winsta0")
                {
                    UserObjectName::InteractiveWindowStation
                } else {
                    // No matching winsta exists → IntCreateWindowStation's create path.
                    return STATUS_OBJECT_NAME_NOT_FOUND;
                };
                user_object_handle::drain();
                let Some(identity) = user_object_handle::store().named(name) else {
                    return STATUS_OBJECT_NAME_NOT_FOUND;
                };
                if handle.is_null() {
                    return STATUS_ACCESS_VIOLATION_I32;
                }
                let granted = user_object_granted_access(
                    identity.kind,
                    identity.object_type,
                    desired_access as u32,
                );
                match user_object_handle::open(
                    identity,
                    object_attributes_handle_attributes(object_attributes),
                    granted,
                    user_object_handle::access_mode(access_mode),
                ) {
                    Ok(opened) => {
                        write_unaligned(handle, opened);
                        if parse_context != 0 {
                            write_volatile(parse_context as *mut u8, 0); // opened, not created
                        }
                        0
                    }
                    Err(status) => status,
                }
            }
            // Unknown object type: fail visibly; object-manager imports must be modeled by type.
            _ => STATUS_OBJECT_NAME_NOT_FOUND,
        }
    }
}

/// `NTSTATUS ObOpenObjectByPointer(PVOID Object, ULONG HandleAttributes, PACCESS_STATE,
/// ACCESS_MASK DesiredAccess, POBJECT_TYPE ObjectType, KPROCESSOR_MODE AccessMode, PHANDLE Handle)`.
extern "win64" fn s_ob_open_object_by_pointer(
    object: u64,
    handle_attributes: u64,
    _access_state: u64,
    desired_access: u64,
    obj_type: u64,
    access_mode: u64,
    handle: *mut u64,
) -> i32 {
    if handle.is_null() {
        return 0xC000_0005u32 as i32; // STATUS_ACCESS_VIOLATION
    }
    unsafe {
        write_unaligned(handle, 0);
        let process_ty = nt_object_manager::object_type::process_object_type_addr();
        if obj_type == process_ty && process_context_index_for_eprocess(object).is_some() {
            write_unaligned(handle, FAKE_PROCESS_HANDLE);
            return 0;
        }
        let Some(kind) = classify_type(obj_type) else {
            return STATUS_OBJECT_TYPE_MISMATCH;
        };
        user_object_handle::drain();
        let Some(identity) = user_object_handle::store()
            .identity(object)
            .filter(|identity| identity.kind == kind)
        else {
            return STATUS_INVALID_HANDLE_I32;
        };
        let granted = user_object_granted_access(kind, obj_type, desired_access as u32);
        match user_object_handle::open(
            identity,
            handle_attributes as u32,
            granted,
            user_object_handle::access_mode(access_mode),
        ) {
            Ok(opened) => {
                write_unaligned(handle, opened);
                0
            }
            Err(status) => status,
        }
    }
}

/// `BOOLEAN ObFindHandleForObject(PEPROCESS Process, PVOID Object OPTIONAL, POBJECT_TYPE
/// ObjectType OPTIONAL, POBJECT_HANDLE_INFORMATION MatchCriteria OPTIONAL, PHANDLE Handle)`:
/// search the explicit target process's published handles. A NULL Object or ObjectType is a
/// wildcard, MatchCriteria is an exact input filter, and only *Handle is written. No reference
/// is taken (`ntoskrnl/ob/obhandle.c`).
extern "win64" fn s_ob_find_handle_for_object(
    process: u64,
    object: u64,
    obj_type: u64,
    handle_info: *mut u8,
    handle: *mut u64,
) -> u8 {
    unsafe {
        let information = (!handle_info.is_null()).then(|| {
            (
                read_unaligned(handle_info as *const u32),
                read_unaligned(handle_info.add(4) as *const u32),
            )
        });
        let Some(found) = user_object_handle::find(process, object, obj_type, information) else {
            return 0;
        };
        if !handle.is_null() {
            write_unaligned(handle, found);
        }
        1
    }
}

/// `NTSTATUS ObCreateObject(KPROCESSOR_MODE ProbeMode, POBJECT_TYPE ObjectType, POBJECT_ATTRIBUTES,
/// KPROCESSOR_MODE OwnerMode, PVOID ParseContext, ULONG ObjectBodySize, ULONG PagedCharge,
/// ULONG NonPagedCharge, PVOID *Object)` — allocate a zeroed body of ObjectBodySize from the
/// win32k pool and hold it with one creator reference until ObInsertObject.
extern "win64" fn s_ob_create_object(
    probe_mode: u64,
    obj_type: u64,
    object_attributes: u64,
    _owner_mode: u64,
    _parse_context: u64,
    body_size: u64,
    _paged: u64,
    _nonpaged: u64,
    object_out: *mut u64,
) -> i32 {
    unsafe {
        let size = (body_size as u32 as u64).max(0x40);
        let body = pool_alloc(size);
        if body == 0 {
            return STATUS_INSUFFICIENT_RESOURCES_I32;
        }
        let kind = classify_type(obj_type).unwrap_or(ObKind::Other);
        let security = if matches!(kind, ObKind::Desktop | ObKind::WindowStation) {
            match object_attributes_security_descriptor(object_attributes) {
                Ok(security) => security,
                Err(status) => {
                    assert!(provider_pool_free(body), "failed USER object capture leaked its body");
                    return status;
                }
            }
        } else {
            None
        };
        let name = if kind == ObKind::WindowStation {
            window_station_name(object_attributes)
        } else {
            UserObjectName::Unnamed
        };
        // A user-mode creator cannot request a kernel handle.
        let mut attributes = object_attributes_handle_attributes(object_attributes);
        if user_object_handle::access_mode(probe_mode) == nt_types::AccessMode::UserMode {
            attributes &= !0x200;
        }
        let descriptor = security
            .as_ref()
            .map(CapturedUserObjectSecurityDescriptor::as_slice);
        // ObpCaptureObjectCreateInformation keeps (RootDirectory, ObjectName) for
        // ObInsertObject's parent lookup. Only a WindowStation is inserted here; win32k's
        // Desktop parse procedure creates its handle without ObInsertObject.
        let create_name = if kind == ObKind::WindowStation {
            match object_attributes_create_name(object_attributes) {
                Ok(create_name) => create_name,
                Err(status) => {
                    assert!(
                        provider_pool_free(body),
                        "failed USER object capture leaked its body"
                    );
                    return status;
                }
            }
        } else {
            None
        };
        let Ok(generation) =
            user_object_handle::store().create(kind, obj_type, body, descriptor, name, attributes)
        else {
            assert!(
                provider_pool_free(body),
                "failed USER object create leaked its body"
            );
            return STATUS_INSUFFICIENT_RESOURCES_I32;
        };
        if let Some(create_name) = create_name {
            user_object_handle::store()
                .retain_create_name(body, generation, create_name)
                .expect("a just-created USER body retains its create name");
        }
        if !object_out.is_null() {
            write_unaligned(object_out, body);
        }
        0
    }
}

/// The ObjectAttributes `(RootDirectory, ObjectName)` an `ObCreateObject` captures; `None` for an
/// unnamed object.
unsafe fn object_attributes_create_name(
    object_attributes: u64,
) -> Result<Option<nt_object_manager::win32k_user_objects::UserObjectCreateName>, i32> {
    use nt_object_manager::win32k_user_objects::{UserObjectCreateName, USER_OBJECT_CREATE_NAME_MAX};
    use nt_user_host::win32k_object_security::{classify_object_name_header, ObjectNameHeader};
    let root = if object_attributes == 0 {
        0
    } else {
        read_unaligned((object_attributes + 8) as *const u64)
    };
    let header = if object_attributes == 0 {
        None
    } else {
        let object_name = read_unaligned((object_attributes + 0x10) as *const u64);
        (object_name != 0).then(|| ObjectNameHeader {
            length: read_unaligned(object_name as *const u16),
            buffer: read_unaligned((object_name + 8) as *const u64),
        })
    };
    let Some((buffer, count)) =
        classify_object_name_header(root, header).map_err(|status| status as i32)?
    else {
        return Ok(None);
    };
    let mut units = [0u16; USER_OBJECT_CREATE_NAME_MAX];
    for (index, unit) in units[..count].iter_mut().enumerate() {
        *unit = read_unaligned((buffer + (index * 2) as u64) as *const u16);
    }
    UserObjectCreateName::new(root, &units[..count])
        .map(Some)
        .map_err(|_| STATUS_INSUFFICIENT_RESOURCES_I32)
}

/// `NTSTATUS ObInsertObject(PVOID Object, PACCESS_STATE, ACCESS_MASK, ULONG ObjectPointerBias,
/// PVOID *NewObject, PHANDLE Handle)` — the creator reference becomes the first handle's
/// reference, published in the caller's table. A refused publication consumes the creator
/// reference, as ObInsertObject does.
extern "win64" fn s_ob_insert_object(
    object: u64,
    _access_state: u64,
    desired_access: u64,
    _bias: u64,
    new_object: *mut u64,
    handle: *mut u64,
) -> i32 {
    unsafe {
        if handle.is_null() {
            // This host inserts USER objects only with a handle; the creator reference is consumed.
            s_ob_dereference_object(object);
            return STATUS_INVALID_PARAMETER_I32;
        }
        user_object_handle::drain();
        // A SecurityRequired USER type gets its descriptor before its first handle; a refused
        // assignment consumes the creator reference (`ob/obhandle.c:3180-3240`).
        if user_object_handle::store()
            .pending_create_info(object)
            .is_some_and(|pending| pending.identity.kind != ObKind::Other)
        {
            let status = object_security::assign_on_insert(object);
            if status != 0 {
                s_ob_dereference_object(object);
                return status;
            }
        }
        let (identity, attributes) = match user_object_handle::store().insert(object) {
            Ok(inserted) => inserted,
            Err(UserObjectError::Unknown) => return STATUS_INVALID_HANDLE_I32,
            Err(_) => {
                // A created-but-uninsertable body still owns its creator reference.
                if user_object_handle::store().counts(object).is_some_and(|(_, handles)| handles == 0) {
                    s_ob_dereference_object(object);
                    return STATUS_INSUFFICIENT_RESOURCES_I32;
                }
                return STATUS_INVALID_HANDLE_I32;
            }
        };
        let granted =
            user_object_granted_access(identity.kind, identity.object_type, desired_access as u32);
        let h = match user_object_handle::publish_counted(
            identity,
            attributes,
            granted,
            nt_types::AccessMode::KernelMode,
        ) {
            Ok(h) => h,
            Err(status) => return status,
        };
        if !handle.is_null() {
            write_unaligned(handle, h);
        }
        if !new_object.is_null() {
            write_unaligned(new_object, object);
        }
        0
    }
}

/// `STATUS_OBJECT_TYPE_MISMATCH` — `ObReferenceObjectByHandle` ExpectedType check failed.
const STATUS_OBJECT_TYPE_MISMATCH: i32 = 0xC000_0024u32 as i32;

/// `NTSTATUS ObReferenceObjectByHandle(HANDLE, ACCESS_MASK, POBJECT_TYPE ObjectType, KPROCESSOR_MODE,
/// PVOID *Object, ...)` — resolve a handle to its object, **enforcing `ObjectType`** (real NT
/// semantics, `references/nt5/base/ntos/ob/obref.c`): a non-NULL `ObjectType` that does not match the
/// referenced object's type fails with `STATUS_OBJECT_TYPE_MISMATCH` and hands back no object; a NULL
/// `ObjectType` is polymorphic (any type — e.g. `NtClose`/`NtQueryObject`).
///
/// A registered win32k object handle → its real body, checked against its [`ObKind`] via
/// [`nt_object_manager::win32k_ob::object_type_matches`]:
///  - `DESKTOP` / `WINDOWSTATION` (from the `Ob*` create path);
///  - `Event` (`ExEventObjectType`) — winsrv's power/media request events, modeled as real `KEVENT`
///    objects when `NtUserInitialize` receives their handles (see [`register_event_object`]).
///
/// Unregistered handles include typed routed Files, win32k's process-connect handle, NT's
/// current-process/current-thread pseudo handles, and broker-owned LPC port handles. A File
/// reference is validated by the isolated owner and returns a per-open consumer projection;
/// process/thread identities resolve to the live dispatch context. LPC retains its broker handle
/// as the opaque port body rather than manufacturing a parallel object identity.
extern "win64" fn s_ob_reference_object_by_handle(
    handle: u64,
    access: u64,
    obj_type: u64,
    mode: u64,
    object_out: *mut u64,
    handle_info: *mut u8,
) -> i32 {
    if object_out.is_null() {
        return STATUS_ACCESS_VIOLATION_I32;
    }
    unsafe { write_unaligned(object_out, 0) };
    if let Some(token) = unsafe { token_for_handle(handle) } {
        if obj_type != 0 {
            ob_type_mismatch_trace(handle, obj_type, b"primary-token");
            return STATUS_OBJECT_TYPE_MISMATCH;
        }
        let Some(index) = (unsafe { token_context_index(token) }) else {
            return STATUS_INVALID_HANDLE_I32;
        };
        if let Err(status) = unsafe { retain_primary_token_pointer(index) } {
            return status;
        }
        unsafe { write_unaligned(object_out, token) };
        if !handle_info.is_null() {
            unsafe {
                write_unaligned(handle_info as *mut u32, 0);
                write_unaligned(handle_info.add(4) as *mut u32, TOKEN_QUERY_ACCESS as u32);
            }
        }
        return 0;
    }
    if obj_type == nt_object_manager::object_type::event_object_type_addr() {
        if !unsafe { provider_event_projection_reserve() } {
            return STATUS_NO_MEMORY;
        }
        let size = nt_kernel_exec::kevent::kevent_layout::SIZE_OF as u64;
        let proposed = unsafe { pool_alloc(size) };
        if proposed == 0 {
            return STATUS_NO_MEMORY;
        }
        let (status, body, raw_id, metadata_and_access) = unsafe {
            win32k_event_broker_call(W32_EVENT_OP_REFERENCE, handle, proposed, access)
        };
        if status != 0 || body == 0 || raw_id == 0 {
            if !unsafe { provider_pool_release_owned(&[(proposed, size)]) } {
                return 0xC000_0001u32 as i32;
            }
            return if status != 0 { status } else { STATUS_NO_MEMORY };
        }
        let metadata = metadata_and_access >> 32;
        let granted_access = metadata_and_access as u32;
        if body == proposed {
            let kind = if metadata & 1 != 0 {
                nt_kernel_exec::kevent::EventKind::Synchronization
            } else {
                nt_kernel_exec::kevent::EventKind::Notification
            };
            unsafe {
                nt_kernel_exec::kevent::init_kevent(body as *mut u8, kind, metadata & 2 != 0)
            };
        } else if !unsafe { provider_pool_release_owned(&[(proposed, size)]) } {
            let (release_status, _, _, _) = unsafe {
                win32k_event_broker_call(W32_EVENT_OP_DEREFERENCE, body, 0, 0)
            };
            assert_eq!(release_status, 0, "provider Event reference rollback failed");
            return 0xC000_0001u32 as i32;
        }
        assert!(unsafe { provider_event_projection_register_reserved(body, raw_id) });
        unsafe { write_unaligned(object_out, body) };
        if !handle_info.is_null() {
            unsafe {
                write_unaligned(handle_info as *mut u32, 0);
                write_unaligned(handle_info.add(4) as *mut u32, granted_access as u32);
            }
        }
        if !unsafe { drain_retired_event_provider_bodies() } {
            let (release_status, _, _, _) = unsafe {
                win32k_event_broker_call(W32_EVENT_OP_DEREFERENCE, body, 0, 0)
            };
            assert_eq!(release_status, 0, "provider Event publication rollback failed");
            unsafe { write_unaligned(object_out, 0) };
            return 0xC000_0001u32 as i32;
        }
        return 0;
    }
    // A USER handle is an entry in the caller's own table; a polymorphic (NULL type) reference
    // falls through to the other owners when the entry is not a USER object.
    let user_type = obj_type == 0 || classify_type(obj_type).is_some();
    let user = if user_type {
        match unsafe {
            user_object_handle::lookup(
                handle,
                access as u32,
                obj_type,
                user_object_handle::access_mode(mode),
            )
        } {
            Ok(found) => Some(found),
            Err(status)
                if obj_type == 0
                    && matches!(status as u32, 0xC000_0008 | 0xC000_0024) =>
            {
                None
            }
            Err(status) => {
                if status == STATUS_OBJECT_TYPE_MISMATCH {
                    ob_type_mismatch_trace(handle, obj_type, b"win32k-obj");
                }
                return status;
            }
        }
    } else {
        None
    };
    let mut handle_attributes = 0;
    let (obj, granted_access) = match user {
        Some((identity, resolved)) => {
            if user_object_handle::store().reference(identity.body).is_err() {
                return STATUS_INSUFFICIENT_RESOURCES_I32;
            }
            handle_attributes = resolved.attributes;
            (identity.body, resolved.granted_access)
        }
        None => {
            let process_ty = nt_object_manager::object_type::process_object_type_addr();
            let thread_ty = nt_object_manager::object_type::thread_object_type_addr();
            let port_ty = nt_object_manager::object_type::port_object_type_addr();
            if obj_type == 0 {
                let (status, pointer, granted, attributes) = unsafe {
                    win32k_file_object_broker_call(
                        W32_FILE_OBJECT_REFERENCE_HANDLE,
                        handle,
                        access,
                        mode,
                    )
                };
                if status == 0 {
                    unsafe { write_unaligned(object_out, pointer) };
                    if !handle_info.is_null() {
                        unsafe {
                            write_unaligned(handle_info as *mut u32, attributes as u32);
                            write_unaligned(handle_info.add(4) as *mut u32, granted as u32);
                        }
                    }
                    return 0;
                }
                if status != STATUS_INVALID_HANDLE_I32 && status != STATUS_OBJECT_TYPE_MISMATCH {
                    return status;
                }
            }
            if handle == FAKE_PROCESS_HANDLE {
                // win32k's process-connect handle → the current EPROCESS; enforce a specific
                // ExpectedType against PsProcessType (NULL is polymorphic).
                if obj_type != 0 && obj_type != process_ty {
                    ob_type_mismatch_trace(handle, obj_type, b"process-connect");
                    return STATUS_OBJECT_TYPE_MISMATCH;
                }
                let Some(index) = (unsafe { current_process_context_index() }) else {
                    return STATUS_INVALID_HANDLE_I32;
                };
                (unsafe { process_ctx_eprocess(index) }, u32::MAX)
            } else if handle == 0xFFFF_FFFF_FFFF_FFFF && (obj_type == 0 || obj_type == process_ty) {
                // NtCurrentProcess() pseudo handle → selected dispatch EPROCESS.
                (unsafe { current_eprocess() }, u32::MAX)
            } else if handle == 0xFFFF_FFFF_FFFF_FFFE && (obj_type == 0 || obj_type == thread_ty) {
                // NtCurrentThread() pseudo handle → selected dispatch ETHREAD.
                (unsafe { current_ethread() }, u32::MAX)
            } else if obj_type == port_ty {
                if object_out.is_null() {
                    return STATUS_ACCESS_VIOLATION_I32;
                }
                if !unsafe {
                    (&mut *core::ptr::addr_of_mut!(WIN32K_LPC_PORT_REFERENCES)).reserve()
                } {
                    return STATUS_NO_MEMORY;
                }
                let (status, endpoint) =
                    unsafe { request_lpc_service(LPC_SERVICE_RETAIN_PORT, handle, &[]) };
                if status == 0 && endpoint != 0 {
                    if !unsafe {
                        (&mut *core::ptr::addr_of_mut!(WIN32K_LPC_PORT_REFERENCES))
                            .insert_reserved(endpoint)
                    } {
                        let (release_status, _) = unsafe {
                            request_lpc_service(LPC_SERVICE_RELEASE_PORT, endpoint, &[])
                        };
                        assert_eq!(release_status, 0, "LPC reference rollback failed");
                        return STATUS_NO_MEMORY;
                    }
                    (endpoint, u32::MAX)
                } else {
                    ob_type_mismatch_trace(handle, obj_type, b"invalid-lpc-handle");
                    return if status != 0 {
                        status
                    } else {
                        STATUS_INVALID_HANDLE_I32
                    };
                }
            } else {
                // Every modeled typed object resolves above; reaching here is a real object-manager
                // requirement we do not model, so fail visibly.
                ob_type_mismatch_trace(handle, obj_type, b"unmodeled");
                return STATUS_OBJECT_TYPE_MISMATCH;
            }
        }
    };
    if unsafe { ps_projection_object_type(obj).is_some() } {
        let (status, _, _, _) =
            unsafe { win32k_ps_broker_call(W32_PS_OP_RETAIN_POINTER, obj, 0) };
        if status != 0 {
            return status;
        }
    }
    unsafe { write_unaligned(object_out, obj) };
    if !handle_info.is_null() {
        unsafe {
            // OBJECT_HANDLE_INFORMATION { ULONG HandleAttributes; ACCESS_MASK GrantedAccess; }
            write_unaligned(handle_info as *mut u32, handle_attributes);
            write_unaligned(handle_info.add(4) as *mut u32, granted_access);
        }
    }
    0
}

/// `NTSTATUS LpcRequestPort(PVOID PortObject, PPORT_MESSAGE Message)`.
///
/// The Object Manager hands win32k the broker handle itself as the opaque port body. Capture the
/// exact native frame, apply the kernel-owned type and ClientId fields, then enqueue it through the
/// isolated LPC service. Type zero is the documented datagram form; explicitly typed kernel
/// notifications retain their type after validation.
extern "win64" fn s_lpc_request_port(port_object: u64, message: *const u8) -> i32 {
    if port_object == 0
        || !unsafe { (&*core::ptr::addr_of!(WIN32K_LPC_PORT_REFERENCES)).contains(port_object) }
    {
        return STATUS_INVALID_HANDLE_I32;
    }
    if message.is_null() {
        return STATUS_ACCESS_VIOLATION_I32;
    }

    let mut frame = [0u8; nt_lpc_abi::PORT_MESSAGE_MAX_LEN];
    let header = unsafe { read_unaligned(message as *const u32) }.to_le_bytes();
    let Some(total) = nt_lpc_abi::port_message_total_length(header) else {
        return STATUS_INVALID_PARAMETER_I32;
    };
    unsafe { core::ptr::copy_nonoverlapping(message, frame.as_mut_ptr(), total) };
    if u16::from_le_bytes(frame[6..8].try_into().unwrap()) != 0 {
        return STATUS_INVALID_PARAMETER_I32;
    }
    let raw_type = u16::from_le_bytes(frame[4..6].try_into().unwrap());
    let message_type = if raw_type == 0 {
        nt_lpc_abi::msg_type::LPC_DATAGRAM
    } else if (nt_lpc_abi::msg_type::LPC_DATAGRAM..=nt_lpc_abi::msg_type::LPC_CLIENT_DIED)
        .contains(&raw_type)
    {
        raw_type
    } else {
        return STATUS_INVALID_PARAMETER_I32;
    };
    frame[4..6].copy_from_slice(&message_type.to_le_bytes());
    frame[8..16].copy_from_slice(
        &current_lane_ids().process_id
            .load(Ordering::Relaxed)
            .to_le_bytes(),
    );
    frame[16..24].copy_from_slice(
        &current_lane_ids().thread_id
            .load(Ordering::Relaxed)
            .to_le_bytes(),
    );

    unsafe {
        request_lpc_service(
            LPC_SERVICE_RETAINED_REQUEST_PORT,
            port_object,
            &frame[..total],
        )
        .0
    }
}

/// Invoke an executive-owned LPC operation from the win32k component. The shared window contains
/// no pointers and the component cannot access the broker channel directly because its capabilities
/// are meaningful only in the executive's CSpace.
#[inline(never)]
unsafe fn request_lpc_service(operation: u32, port_handle: u64, message: &[u8]) -> (i32, u64) {
    if message.len() > LPC_SERVICE_MESSAGE_CAP {
        return (STATUS_INVALID_PARAMETER_I32, 0);
    }
    let sh = WIN32K_LPC_VADDR;
    write_volatile((sh + LPC_SERVICE_PORT_HANDLE) as *mut u64, port_handle);
    write_volatile((sh + LPC_SERVICE_OPERATION) as *mut u32, operation);
    write_volatile((sh + LPC_SERVICE_STATUS) as *mut i32, 0xC000_0001u32 as i32);
    write_volatile((sh + LPC_SERVICE_RESULT) as *mut u64, 0);
    let ids = current_lane_ids();
    let pi = ids.client_pi.load(Ordering::Relaxed);
    let pid = ids.process_id.load(Ordering::Relaxed);
    let tid = ids.thread_id.load(Ordering::Relaxed);
    let generation = current_process_context_index()
        .filter(|&index| process_ctx_pi(index) == pi && process_ctx_pid(index) == pid)
        .map(|index| process_ctx_generation(index))
        .unwrap_or(0);
    write_volatile((sh + LPC_WAIT_CLIENT_PROCESS) as *mut u64, pid);
    write_volatile((sh + LPC_WAIT_CLIENT_THREAD) as *mut u64, tid);
    write_volatile((sh + LPC_SERVICE_CLIENT_PI) as *mut u64, pi);
    write_volatile((sh + LPC_SERVICE_CLIENT_GENERATION) as *mut u64, generation);
    write_volatile(
        (sh + LPC_SERVICE_MESSAGE_LEN) as *mut u32,
        message.len() as u32,
    );
    for (index, byte) in message.iter().enumerate() {
        write_volatile((sh + LPC_SERVICE_MESSAGE + index as u64) as *mut u8, *byte);
    }
    let _ = crate::driver_launch::call_on(W32_LPC_LABEL << 12);
    (
        read_volatile((sh + LPC_SERVICE_STATUS) as *const i32),
        read_volatile((sh + LPC_SERVICE_RESULT) as *const u64),
    )
}

/// The component sends a process-local handle. Resolve it through the live
/// process table before the broker sees it; a numeric collision with another
/// object type must not be interpreted as a raw LPC service handle.
unsafe fn resolve_win32k_user_port_service_handle(sh: u64, value: u64) -> Result<u64, u32> {
    let invalid = nt_process::STATUS_INVALID_HANDLE;
    let pi = read_volatile((sh + LPC_SERVICE_CLIENT_PI) as *const u64);
    let pid = read_volatile((sh + LPC_WAIT_CLIENT_PROCESS) as *const u64);
    let tid = read_volatile((sh + LPC_WAIT_CLIENT_THREAD) as *const u64);
    let generation = read_volatile((sh + LPC_SERVICE_CLIENT_GENERATION) as *const u64);
    let pi = checked_client_index(pi).ok_or(invalid)?;
    let pid = u32::try_from(pid).map_err(|_| invalid)?;
    let tid = u32::try_from(tid).map_err(|_| invalid)?;
    if pid == 0 || tid == 0 || generation == 0 {
        return Err(invalid);
    }
    let handler = crate::service_sec_image::registry_live_handler_pointer().map_err(|_| invalid)?;
    let handler = &*handler;
    if handler.pm_pid_for_pi(pi) != Some(pid)
        || handler.hosted_process_generation(pi) != Some(generation)
    {
        return Err(invalid);
    }
    handler.pm.resolve_win32k_user_port_service_handle(pid, tid, value, generation)
}

/// Execute a bounded request against the isolated LPC broker from the executive component pump.
/// This is the sole half of the win32k LPC bridge that touches [`lpc_client`], so broker channel
/// capabilities never cross into the win32k CSpace.
#[inline(never)]
pub(crate) unsafe fn service_lpc_request() -> i32 {
    let sh = WIN32K_LPC_VADDR;
    let operation = read_volatile((sh + LPC_SERVICE_OPERATION) as *const u32);
    let port_handle = read_volatile((sh + LPC_SERVICE_PORT_HANDLE) as *const u64);
    let message_len = read_volatile((sh + LPC_SERVICE_MESSAGE_LEN) as *const u32) as usize;
    let mut result = 0;

    let status = match operation {
        LPC_SERVICE_QUERY_HANDLE if message_len == 0 => match lpc_client() {
            Some(lpc) => lpc
                .query_handle(port_handle)
                .map(|_| 0)
                .unwrap_or_else(|s| s.raw()),
            None => 0xC000_0001u32 as i32,
        },
        LPC_SERVICE_RETAIN_PORT if message_len == 0 => {
            match resolve_win32k_user_port_service_handle(sh, port_handle) {
                Ok(service_handle) => match lpc_client() {
                    Some(lpc) => match lpc.retain_port_object(service_handle) {
                        Ok(endpoint) => {
                            result = endpoint;
                            0
                        }
                        Err(status) => status.raw(),
                    },
                    None => 0xC000_0001u32 as i32,
                },
                Err(status) => status as i32,
            }
        },
        LPC_SERVICE_RELEASE_PORT if message_len == 0 => match lpc_client() {
            Some(lpc) => lpc
                .release_port_object_with_lifetime(port_handle)
                .map(|receipt| {
                    if receipt.is_some_and(|receipt| receipt.is_deleted()) {
                        crate::exec_handler::lpc_connection_views::note_reference_release();
                    }
                    0
                })
                .unwrap_or_else(|status| status.raw()),
            None => 0xC000_0001u32 as i32,
        },
        LPC_SERVICE_RETAINED_REQUEST_PORT if message_len <= LPC_SERVICE_MESSAGE_CAP => {
            let bytes =
                core::slice::from_raw_parts((sh + LPC_SERVICE_MESSAGE) as *const u8, message_len);
            let header = bytes.get(..4).and_then(|header| header.try_into().ok());
            let process = bytes
                .get(PORT_MESSAGE_CLIENT_PROCESS_OFFSET..PORT_MESSAGE_CLIENT_PROCESS_OFFSET + 8)
                .and_then(|value| value.try_into().ok())
                .map(u64::from_le_bytes);
            let thread = bytes
                .get(PORT_MESSAGE_CLIENT_THREAD_OFFSET..PORT_MESSAGE_CLIENT_THREAD_OFFSET + 8)
                .and_then(|value| value.try_into().ok())
                .map(u64::from_le_bytes);
            let valid = header
                .and_then(nt_lpc_abi::port_message_total_length)
                .is_some_and(|total| total == message_len)
                && process.is_some_and(|value| value != 0)
                && thread.is_some_and(|value| value != 0);
            if !valid {
                STATUS_INVALID_PARAMETER_I32
            } else {
                match lpc_client() {
                    Some(lpc) => match lpc.query_handle(port_handle) {
                        Ok(identity) => match lpc.retained_request_port(
                            port_handle,
                            bytes,
                            process.unwrap(),
                            thread.unwrap(),
                        ) {
                            Ok(()) => {
                                if lpc_name_is(&identity.name, b"\\windows\\apiport") {
                                    CSR_KERNEL_MESSAGES_PENDING.fetch_add(1, Ordering::Relaxed);
                                }
                                0
                            }
                            Err(status) => status.raw(),
                        },
                        Err(status) => status.raw(),
                    },
                    None => 0xC000_0001u32 as i32,
                }
            }
        }
        _ => STATUS_INVALID_PARAMETER_I32,
    };
    write_volatile((sh + LPC_SERVICE_STATUS) as *mut i32, status);
    write_volatile((sh + LPC_SERVICE_RESULT) as *mut u64, result);
    status
}

#[derive(Clone, Copy)]
pub(crate) struct Win32kLpcWaitRequest {
    pub generation: u64,
    pub port_handle: u64,
    pub client_process: u64,
    pub client_thread: u64,
    pub message_len: u32,
    pub message: [u8; nt_lpc_abi::PORT_MESSAGE_MAX_LEN],
}

impl Win32kLpcWaitRequest {
    pub(crate) fn validate(&self) -> bool {
        let len = self.message_len as usize;
        self.generation != 0
            && self.port_handle != 0
            && self.client_process != 0
            && self.client_thread != 0
            && len >= nt_lpc_abi::PORT_MESSAGE_HEADER_LEN
            && len <= self.message.len()
            && nt_lpc_abi::port_message_total_length(self.message[..4].try_into().unwrap())
                == Some(len)
    }

    pub(crate) fn message(&self) -> &[u8] {
        &self.message[..self.message_len as usize]
    }
}

pub(crate) unsafe fn capture_lpc_wait_request() -> Option<Win32kLpcWaitRequest> {
    let sh = WIN32K_LPC_VADDR;
    let message_len = read_volatile((sh + LPC_SERVICE_MESSAGE_LEN) as *const u32);
    let mut request = Win32kLpcWaitRequest {
        generation: read_volatile((sh + LPC_WAIT_REQUEST_GENERATION) as *const u64),
        port_handle: read_volatile((sh + LPC_SERVICE_PORT_HANDLE) as *const u64),
        client_process: read_volatile((sh + LPC_WAIT_CLIENT_PROCESS) as *const u64),
        client_thread: read_volatile((sh + LPC_WAIT_CLIENT_THREAD) as *const u64),
        message_len,
        message: [0; nt_lpc_abi::PORT_MESSAGE_MAX_LEN],
    };
    let len = message_len as usize;
    if len > request.message.len() {
        return None;
    }
    core::ptr::copy_nonoverlapping(
        (sh + LPC_SERVICE_MESSAGE) as *const u8,
        request.message.as_mut_ptr(),
        len,
    );
    request.validate().then_some(request)
}

/// Park the physical win32k dispatch while the retained CSR port's user-mode server processes
/// the request. Nested dispatches run on this component stack until the exact generation resumes.
fn lpc_request_wait_reply_retained(
    port_object: u64,
    request: *const u8,
    reply: *mut u8,
    receive_capacity: usize,
    actual_receive_length: Option<*mut usize>,
) -> i32 {
    irql::require_wait(nt_provider_wait::ProviderWaitTimeoutKind::Infinite);
    if port_object == 0
        || !unsafe { (&*core::ptr::addr_of!(WIN32K_LPC_PORT_REFERENCES)).contains(port_object) }
    {
        return STATUS_INVALID_HANDLE_I32;
    }
    if request.is_null() || reply.is_null() {
        return STATUS_ACCESS_VIOLATION_I32;
    }
    let header = unsafe { read_unaligned(request as *const u32) }.to_le_bytes();
    let Some(total) = nt_lpc_abi::port_message_total_length(header) else {
        return STATUS_INVALID_PARAMETER_I32;
    };
    let generation = LPC_WAIT_NEXT_GENERATION
        .try_update(Ordering::Relaxed, Ordering::Relaxed, |current| {
            current.checked_add(1)
        })
        .ok()
        .filter(|generation| *generation != 0);
    let Some(generation) = generation else {
        return STATUS_INSUFFICIENT_RESOURCES_I32;
    };
    let sh = WIN32K_LPC_VADDR;
    unsafe {
        write_volatile((sh + LPC_SERVICE_PORT_HANDLE) as *mut u64, port_object);
        write_volatile((sh + LPC_SERVICE_STATUS) as *mut i32, nt_user_callback::STATUS_PENDING);
        write_volatile((sh + LPC_SERVICE_MESSAGE_LEN) as *mut u32, total as u32);
        write_volatile((sh + LPC_SERVICE_RESULT) as *mut u64, 0);
        write_volatile((sh + LPC_WAIT_REQUEST_GENERATION) as *mut u64, 0);
        write_volatile((sh + LPC_WAIT_RESULT_GENERATION) as *mut u64, 0);
        write_volatile(
            (sh + LPC_WAIT_CLIENT_PROCESS) as *mut u64,
            current_lane_ids().process_id.load(Ordering::Relaxed),
        );
        write_volatile(
            (sh + LPC_WAIT_CLIENT_THREAD) as *mut u64,
            current_lane_ids().thread_id.load(Ordering::Relaxed),
        );
        write_volatile((sh + LPC_WAIT_MESSAGE_ID) as *mut u32, 0);
        core::ptr::copy_nonoverlapping(
            request,
            (sh + LPC_SERVICE_MESSAGE) as *mut u8,
            total,
        );
        core::sync::atomic::compiler_fence(Ordering::Release);
        write_volatile((sh + LPC_WAIT_REQUEST_GENERATION) as *mut u64, generation);

        let callback_frame =
            (WIN32K_SHARED_VADDR + SH_USER_CALLBACK) as *const nt_user_callback::CallbackFrame;
        let owner_header = read_volatile(core::ptr::addr_of!((*callback_frame).header));
        let Some(wait_context) = callback_request_context_for_request(&owner_header) else {
            return STATUS_INVALID_PARAMETER_I32;
        };
        let mut outgoing = W32_LPC_WAIT_LABEL << 12;
        loop {
            let (_label, tag, _, _, _) = crate::driver_launch::call_on(outgoing);
            match tag {
                W32_LPC_WAIT_RESUME_LABEL => {
                    let result_generation =
                        read_volatile((sh + LPC_WAIT_RESULT_GENERATION) as *const u64);
                    core::sync::atomic::compiler_fence(Ordering::Acquire);
                    let mut status = if result_generation == generation {
                        read_volatile((sh + LPC_SERVICE_STATUS) as *const i32)
                    } else {
                        0xC000_0001u32 as i32
                    };
                    if status == 0 {
                        let reply_len =
                            read_volatile((sh + LPC_SERVICE_MESSAGE_LEN) as *const u32) as usize;
                        if reply_len > nt_lpc_abi::PORT_MESSAGE_MAX_LEN {
                            status = STATUS_INVALID_PARAMETER_I32;
                        } else {
                            let reply_bytes = core::slice::from_raw_parts(
                                (sh + LPC_SERVICE_MESSAGE) as *const u8,
                                reply_len,
                            );
                            match nt_lpc_abi::kernel_sync_reply_length(reply_bytes, receive_capacity) {
                                Ok(_) => {
                                    core::ptr::copy_nonoverlapping(
                                        (sh + LPC_SERVICE_MESSAGE) as *const u8,
                                        reply,
                                        reply_len,
                                    );
                                    if let Some(length) = actual_receive_length {
                                        write_unaligned(length, reply_len);
                                    }
                                }
                                Err(nt_lpc_abi::KernelSyncError::BufferTooSmall) => {
                                    if let Some(length) = actual_receive_length {
                                        write_unaligned(length, reply_len);
                                    }
                                    status = STATUS_BUFFER_TOO_SMALL_I32;
                                }
                                Err(_) => status = STATUS_INVALID_PARAMETER_I32,
                            }
                        }
                    }
                    if !restore_user_callback_request_context(wait_context) {
                        return STATUS_INVALID_PARAMETER_I32;
                    }
                    identity_trace::trace_identity_switch(b"lpc-wait-resume",
                        wait_context.request_header.dispatch_id, wait_context.tid);
                    return status;
                }
                W32_DISPATCH_LABEL => {
                    let (status, info) = win32k_dispatch(&crate::spawn_hosts::DispatchReq {
                        sel: read_volatile((WIN32K_SHARED_VADDR + SH_REQ_SSN) as *const u64),
                        drv: 0,
                    });
                    if !restore_user_callback_request_context(wait_context) {
                        return STATUS_INVALID_PARAMETER_I32;
                    }
                    identity_trace::trace_identity_switch(b"lpc-wait-nested-return",
                        wait_context.request_header.dispatch_id, wait_context.tid);
                    write_volatile((WIN32K_SHARED_VADDR + SH_REQ_STATUS) as *mut u64, info);
                    write_volatile((WIN32K_SHARED_VADDR + SH_REQ_STATUS) as *mut i32, status);
                    outgoing = W32_DISPATCH_LABEL << 12;
                }
                _ => {
                    let _ = restore_user_callback_request_context(wait_context);
                    return 0xC000_0001u32 as i32;
                }
            }
        }
    }
}

extern "win64" fn s_lpc_request_wait_reply_port(
    port_object: u64,
    request: *const u8,
    reply: *mut u8,
) -> i32 {
    lpc_request_wait_reply_retained(
        port_object,
        request,
        reply,
        nt_lpc_abi::PORT_MESSAGE_MAX_LEN,
        None,
    )
}

/// Pinned LiberNT NDK contract: `(Port, Flags, Send, Receive, BufferLength, Timeout)`.
/// Only the synchronous retained-port request is admitted by this bridge. Its receive bound is
/// preserved across the physical wait, and the actual length is published only from the reply.
extern "win64" fn s_lpc_send_wait_receive_port(
    port_object: u64,
    flags: u32,
    send: *const u8,
    receive: *mut u8,
    buffer_length: *mut usize,
    timeout: *const i64,
) -> i32 {
    if port_object == 0
        || !unsafe { (&*core::ptr::addr_of!(WIN32K_LPC_PORT_REFERENCES)).contains(port_object) }
    {
        return STATUS_INVALID_HANDLE_I32;
    }
    if send.is_null() || receive.is_null() || buffer_length.is_null() {
        return STATUS_ACCESS_VIOLATION_I32;
    }
    let header = unsafe { read_unaligned(send as *const u32) }.to_le_bytes();
    let Some(send_length) = nt_lpc_abi::port_message_total_length(header) else {
        return STATUS_INVALID_PARAMETER_I32;
    };
    let receive_capacity = unsafe { read_unaligned(buffer_length) };
    let request = unsafe { core::slice::from_raw_parts(send, send_length) };
    match nt_lpc_abi::kernel_sync_send_length(
        flags,
        request,
        receive_capacity,
        !timeout.is_null(),
    ) {
        Ok(_) => {}
        Err(nt_lpc_abi::KernelSyncError::UnsupportedFlags)
        | Err(nt_lpc_abi::KernelSyncError::UnsupportedTimeout) => return STATUS_NOT_SUPPORTED_I32,
        Err(nt_lpc_abi::KernelSyncError::BufferTooSmall) => return STATUS_BUFFER_TOO_SMALL_I32,
        Err(_) => return STATUS_INVALID_PARAMETER_I32,
    }
    lpc_request_wait_reply_retained(
        port_object,
        send,
        receive,
        receive_capacity,
        Some(buffer_length),
    )
}

extern "win64" fn s_ps_get_process_winsta(process: u64) -> u64 {
    if process == 0 {
        0
    } else {
        unsafe { read_volatile((process + EPROCESS_WIN32_WINDOW_STATION_OFF) as *const u64) }
    }
}

extern "win64" fn s_ps_set_process_winsta(process: u64, handle: u64) {
    if process != 0 {
        unsafe {
            write_volatile(
                (process + EPROCESS_WIN32_WINDOW_STATION_OFF) as *mut u64,
                handle,
            );
        }
    }
}

/// `RtlMapGenericMask` with the type's registered mapping, as `SeCreateAccessState`.
unsafe fn map_generic(object_type: u64, access: u32) -> u32 {
    let object_type = object_type as *const nt_object_manager::object_type::ObjectType;
    let native = &(*object_type).type_info.generic_mapping;
    let mut mapped = access & !0xF000_0000;
    for (bit, field) in [
        (0x8000_0000u32, core::ptr::addr_of!(native.generic_read)),
        (0x4000_0000, core::ptr::addr_of!(native.generic_write)),
        (0x2000_0000, core::ptr::addr_of!(native.generic_execute)),
        (0x1000_0000, core::ptr::addr_of!(native.generic_all)),
    ] {
        if access & bit != 0 {
            mapped |= read_volatile(field);
        }
    }
    mapped
}

/// The access a new USER handle is granted: the request mapped through the type's registered
/// generic mapping, MAXIMUM_ALLOWED as GENERIC_ALL. The descriptor is not access-checked here.
/// An unrecognized type has no mapping to apply.
unsafe fn user_object_granted_access(kind: ObKind, object_type: u64, desired: u32) -> u32 {
    const MAXIMUM_ALLOWED: u32 = 0x0200_0000;
    const GENERIC_ALL: u32 = 0x1000_0000;
    if kind == ObKind::Other {
        return desired;
    }
    let requested = if desired & MAXIMUM_ALLOWED != 0 {
        (desired & !MAXIMUM_ALLOWED) | GENERIC_ALL
    } else {
        desired
    };
    map_generic(object_type, requested)
}

/// `ZwDuplicateObject` of a USER handle within the current process. The copy is a new
/// ProcessManager handle that owns its own body reference.
extern "win64" fn s_zw_duplicate_object(
    source_process: u64,
    source_handle: u64,
    target_process: u64,
    target_handle: *mut u64,
    desired_access: u64,
    handle_attributes: u64,
    options: u64,
) -> i32 {
    const DUPLICATE_CLOSE_SOURCE: u32 = 1;
    const DUPLICATE_SAME_ACCESS: u32 = 2;
    const DUPLICATE_SAME_ATTRIBUTES: u32 = 4;
    const STATUS_NOT_IMPLEMENTED: i32 = 0xC000_0002u32 as i32;
    if target_handle.is_null() {
        return STATUS_INVALID_PARAMETER_I32;
    }
    unsafe { write_unaligned(target_handle, 0) };
    // Cross-process duplication needs the root's process-handle resolution; win32k's callers
    // fall back to a default object when it is refused.
    if source_process != u64::MAX || target_process != u64::MAX {
        return STATUS_NOT_IMPLEMENTED;
    }
    let options = options as u32;
    let mode = nt_types::AccessMode::KernelMode;
    unsafe {
        let (identity, resolved) = match user_object_handle::lookup(source_handle, 0, 0, mode) {
            Ok(found) => found,
            Err(status) => return status,
        };
        let granted = if options & DUPLICATE_SAME_ACCESS != 0 {
            resolved.granted_access
        } else {
            user_object_granted_access(identity.kind, identity.object_type, desired_access as u32)
        };
        let attributes = if options & DUPLICATE_SAME_ATTRIBUTES != 0 {
            resolved.attributes & 2
        } else {
            handle_attributes as u32
        };
        let handle = match user_object_handle::open(identity, attributes, granted, mode) {
            Ok(handle) => handle,
            Err(status) => return status,
        };
        write_unaligned(target_handle, handle);
        if options & DUPLICATE_CLOSE_SOURCE != 0 {
            let status = user_object_handle::close(source_handle, mode);
            if status != 0 {
                return status;
            }
        }
    }
    0
}

/// `ObCloseHandle`: close the exact caller-table handle; the provider releases the body
/// reference it owned when the root's change is drained.
extern "win64" fn s_ob_close_handle(handle: u64, mode: u64) -> i32 {
    if handle == FAKE_PROCESS_HANDLE {
        return 0;
    }
    match unsafe { close_token_handle(handle) } {
        Ok(true) => return 0,
        Ok(false) => {}
        Err(status) => return status,
    }
    let (event_status, _, _, _) =
        unsafe { win32k_event_broker_call(W32_EVENT_OP_CLOSE, handle, 0, 0) };
    if event_status == 0 {
        return if unsafe { drain_retired_event_provider_bodies() } {
            0
        } else {
            0xC000_0001u32 as i32
        };
    }
    match unsafe { user_object_handle::close(handle, user_object_handle::access_mode(mode)) } {
        status if status as u32 == 0xC000_0024 => STATUS_INVALID_HANDLE_I32,
        status => status,
    }
}

/// Diagnostic for an `ObReferenceObjectByHandle` ExpectedType mismatch — prints the handle, the
/// (unexpected) `ObjectType` pointer, and which known type statics it is/ isn't, so a gate mismatch
/// can be classified (polymorphic call site that should pass NULL vs a genuine type confusion).
fn ob_type_mismatch_trace(handle: u64, obj_type: u64, which: &[u8]) {
    use nt_object_manager::object_type as ot;
    print_str(b"[win32k-host] ObRefByHandle TYPE_MISMATCH on ");
    print_str(which);
    print_str(b" handle=0x");
    print_hex(handle as u32);
    print_str(b" expected_type=0x");
    print_hex((obj_type >> 32) as u32);
    print_hex(obj_type as u32);
    let tag: &[u8] = if obj_type == ot::desktop_object_type_addr() {
        b" (=Desktop)"
    } else if obj_type == ot::window_station_object_type_addr() {
        b" (=WindowStation)"
    } else if obj_type == ot::process_object_type_addr() {
        b" (=Process)"
    } else if obj_type == ot::thread_object_type_addr() {
        b" (=Thread)"
    } else if obj_type == ot::event_object_type_addr() {
        b" (=Event)"
    } else if obj_type == ot::port_object_type_addr() {
        b" (=Port)"
    } else {
        b" (=unknown)"
    };
    print_str(tag);
    print_str(b"\n");
}

const HEAP_HDR_SIZE: u64 = nt_kernel_exec::arena_heap::HEADER_SIZE;
const _: () = assert!(POOL_DATA_OFF == nt_kernel_exec::arena_heap::DATA_OFFSET);
const _: () = assert!(HEAP_HANDLE_SIZE_OFF + 8 <= 0x20, "nested heap handle words precede the allocator header");
const HEAP_HANDLE_MAGIC: u64 = 0x4845_4150_5355_4253; // "HEAPSUBS"
const HEAP_HANDLE_MAGIC_OFF: u64 = 0x10;
const HEAP_HANDLE_SIZE_OFF: u64 = 0x18;
const HEAP_ZERO_MEMORY: u64 = 0x0000_0008;
const HEAP_REALLOC_IN_PLACE_ONLY: u64 = 0x0000_0010;

/// Allocate from a hosted heap arena (see [`nt_kernel_exec::arena_heap`]).
unsafe fn heap_alloc_in_raw(
    arena_base: u64,
    arena_bytes: u64,
    size: u64,
    zero: bool,
) -> u64 {
    nt_kernel_exec::arena_heap::alloc(arena_base, arena_bytes, size, zero)
}

unsafe fn heap_alloc_in(
    arena_base: u64,
    arena_bytes: u64,
    size: u64,
    zero: bool,
    label: &[u8],
) -> u64 {
    let mut metadata = ProviderMetadataGuard::acquire();
    let Some(arena) = provider_heap_arena_identity_unlocked(&metadata, arena_base) else {
        return 0;
    };
    let payload = heap_alloc_in_raw(arena_base, arena_bytes, size, zero);
    if payload == 0 {
        let used = read_volatile(arena_base as *const u64);
        drop(metadata);
        if size != 0 {
            print_str(b"[win32k-host] ");
            print_str(label);
            print_str(b" EXHAUSTED size=0x");
            print_hex(size as u32);
            print_str(b" used=0x");
            print_hex(used as u32);
            print_str(b"\n");
        }
        return 0;
    }
    let Some(capacity) = heap_block_capacity_in(arena_base, arena_bytes, payload) else {
        drop(metadata);
        print_str(b"[win32k-host] fatal heap allocation header mismatch\n");
        park();
    };
    let registered = provider_allocations_unlocked(&mut metadata)
        .is_some_and(|allocations| {
            let _scope = crate::allocator::enter_scope(b"provider-allocation-register");
            register_provider_allocation_observed(allocations, arena, payload, capacity, 0)
        });
    if registered {
        payload
    } else {
        if !heap_free_in_raw(arena_base, arena_bytes, payload) {
            drop(metadata);
            print_str(b"[win32k-host] fatal heap allocation rollback failure\n");
            park();
        }
        0
    }
}

unsafe fn heap_block_capacity_in(arena_base: u64, arena_bytes: u64, p: u64) -> Option<u64> {
    nt_kernel_exec::arena_heap::capacity(arena_base, arena_bytes, p)
}

unsafe fn heap_free_in_raw(arena_base: u64, arena_bytes: u64, p: u64) -> bool {
    nt_kernel_exec::arena_heap::free(arena_base, arena_bytes, p)
}

unsafe fn heap_free_in(arena_base: u64, arena_bytes: u64, p: u64) -> bool {
    let allocation = {
        let mut metadata = ProviderMetadataGuard::acquire();
        let Some(arena) = provider_heap_arena_identity_unlocked(&metadata, arena_base) else {
            return false;
        };
        begin_provider_allocation_retirement_locked(
            &mut metadata,
            arena,
            p,
            1,
            heap_block_capacity_in(arena_base, arena_bytes, p),
        )
    };
    let Some(allocation) = allocation else {
        return false;
    };
    heap_free_in_reserved(arena_base, arena_bytes, p, allocation)
}

unsafe fn heap_free_in_reserved(
    arena_base: u64,
    arena_bytes: u64,
    p: u64,
    allocation: nt_provider_wait::ProviderAllocationSnapshot,
) -> bool {
    if !retire_provider_allocation_events(allocation)
        || !retire_provider_allocation_timers(allocation)
        || !local_sync::retire_backing(provider_allocation_event_backing(allocation))
    {
        return false;
    }
    let mut metadata = ProviderMetadataGuard::acquire();
    if heap_block_capacity_in(arena_base, arena_bytes, p) != Some(allocation.capacity)
        || provider_allocations_unlocked(&mut metadata)
            .is_none_or(|catalog| catalog.snapshot(allocation.identity) != Ok(allocation))
        || !heap_free_in_raw(arena_base, arena_bytes, p)
    {
        return false;
    }
    if provider_allocations_unlocked(&mut metadata)
        .is_none_or(|catalog| catalog.retire(allocation.identity) != Ok(allocation))
    {
        return false;
    }
    true
}

unsafe fn release_provider_allocation_pin_or_park(pin: nt_provider_wait::ProviderAllocationPin) {
    if with_provider_allocations(|catalog| catalog.release_pin(pin).is_ok()) != Some(true) {
        print_str(b"[win32k-host] fatal provider allocation pin release failure\n");
        park();
    }
}

unsafe fn heap_realloc_in(
    arena_base: u64,
    arena_bytes: u64,
    flags: u64,
    p: u64,
    size: u64,
    label: &[u8],
) -> u64 {
    if p == 0 {
        return heap_alloc_in(
            arena_base,
            arena_bytes,
            size,
            flags & HEAP_ZERO_MEMORY != 0,
            label,
        );
    }
    if size == 0 {
        if !heap_free_in(arena_base, arena_bytes, p) {
            print_str(b"[win32k-host] fatal zero-size heap realloc release failure\n");
            park();
        }
        return 0;
    }
    let Some(want) = size.checked_add(15).map(|size| size & !15) else {
        return 0;
    };
    let (allocation, pin) = {
        let mut metadata = ProviderMetadataGuard::acquire();
        let Some(arena) = provider_heap_arena_identity_unlocked(&metadata, arena_base) else {
            return 0;
        };
        let Some(old_cap) = heap_block_capacity_in(arena_base, arena_bytes, p) else {
            return 0;
        };
        let Some(catalog) = provider_allocations_unlocked(&mut metadata) else {
            return 0;
        };
        let Ok(allocation) = catalog.active_exact_capacity(arena, p, old_cap) else {
            return 0;
        };
        let Ok((pinned, pin)) = catalog.pin_containing(p, old_cap) else {
            return 0;
        };
        if pinned != allocation
            || (want > old_cap && provider_allocation_has_local_wait_objects(allocation))
        {
            if catalog.release_pin(pin).is_err() {
                park();
            }
            return 0;
        }
        (allocation, pin)
    };
    let old_cap = allocation.capacity;
    if want <= old_cap {
        release_provider_allocation_pin_or_park(pin);
        return p;
    }
    if flags & HEAP_REALLOC_IN_PLACE_ONLY != 0 {
        release_provider_allocation_pin_or_park(pin);
        return 0;
    }
    let newp = heap_alloc_in(
        arena_base,
        arena_bytes,
        size,
        flags & HEAP_ZERO_MEMORY != 0,
        label,
    );
    if newp == 0 {
        release_provider_allocation_pin_or_park(pin);
        return 0;
    }
    core::ptr::copy_nonoverlapping(
        p as *const u8,
        newp as *mut u8,
        core::cmp::min(old_cap, size) as usize,
    );
    // The pin prevents free/reuse during copy; exchange it for a retirement reservation
    // before dropping the metadata lock, so no other lane can claim the old generation.
    let reserved = {
        let mut metadata = ProviderMetadataGuard::acquire();
        heap_block_capacity_in(arena_base, arena_bytes, p) == Some(old_cap)
            && !provider_allocation_has_local_wait_objects(allocation)
            && provider_allocations_unlocked(&mut metadata).is_some_and(|catalog| {
                catalog.snapshot_active(allocation.identity) == Ok(allocation)
                    && catalog.begin_retirement_from_pin(pin) == Ok(allocation)
            })
    };
    if !reserved {
        release_provider_allocation_pin_or_park(pin);
        if !heap_free_in(arena_base, arena_bytes, newp) {
            print_str(b"[win32k-host] fatal heap realloc rollback failure\n");
            park();
        }
        return 0;
    }
    if !heap_free_in_reserved(arena_base, arena_bytes, p, allocation) {
        print_str(b"[win32k-host] fatal heap realloc retirement failure\n");
        park();
    }
    newp
}

unsafe fn heap_alloc(size: u64, zero: bool) -> u64 {
    heap_alloc_in(
        WIN32K_HEAP_VADDR,
        WIN32K_HEAP_FRAMES * 0x1000,
        size,
        zero,
        b"HEAP",
    )
}

unsafe fn heap_free(p: u64) -> bool {
    heap_free_in(WIN32K_HEAP_VADDR, WIN32K_HEAP_FRAMES * 0x1000, p)
}

/// `RtlCreateHeap(HeapBase)` over a reserve-only Section view. The heap header occupies the first
/// page, which IntUserHeapCreate commits before creating the heap; the heap commits further Section
/// pages only as its tail grows into them ([`hosted_heap_commit_for`]).
unsafe fn hosted_heap_init(base: u64, reserve_size: u64) -> u64 {
    let reserve_size = (reserve_size + 0xFFF) & !0xFFF;
    if base & 0xfff != 0 || reserve_size < POOL_DATA_OFF + HEAP_HDR_SIZE {
        return 0;
    }
    let Some(section) = session_section_for_view(base, reserve_size) else {
        return 0;
    };
    // MEM_COMMIT is idempotent: this is the heap's InitialCommit.
    let Ok((_, committed)) = session_view::commit(base, POOL_DATA_OFF) else {
        return 0;
    };
    let mut metadata = ProviderMetadataGuard::acquire();
    if !register_hosted_heap_arena_unlocked(&mut metadata, base, reserve_size, committed, section) {
        return 0;
    }
    nt_kernel_exec::arena_heap::init(base);
    write_volatile(
        (base + HEAP_HANDLE_MAGIC_OFF) as *mut u64,
        HEAP_HANDLE_MAGIC,
    );
    write_volatile((base + HEAP_HANDLE_SIZE_OFF) as *mut u64, reserve_size);
    base
}

/// The committed prefix of a hosted heap, after committing enough Section pages for its tail to
/// serve `size`. Pages already committed are kept; a heap never commits past its reserve.
unsafe fn hosted_heap_commit_for(heap: u64, size: u64) -> Option<u64> {
    let (base, reserve, committed) = {
        let metadata = ProviderMetadataGuard::acquire();
        let (base, reserve) = hosted_heap_bounds_unlocked(&metadata, heap)?;
        let arena = (&*core::ptr::addr_of!(WIN32K_HOSTED_HEAP_ARENAS)).as_ref()?
            .iter().find(|arena| arena.base == base)?;
        (base, reserve, arena.committed)
    };
    let needed = nt_kernel_exec::arena_heap::tail_end(base, size)?
        .checked_add(0xfff)? & !0xfff;
    if needed <= committed {
        return Some(committed);
    }
    let needed = needed.min(reserve);
    let (page, bytes) = session_view::commit(base + committed, needed - committed).ok()?;
    let grown = page.checked_add(bytes)?.checked_sub(base)?;
    let _metadata = ProviderMetadataGuard::acquire();
    let arena = (&mut *core::ptr::addr_of_mut!(WIN32K_HOSTED_HEAP_ARENAS)).as_mut()?
        .iter_mut().find(|arena| arena.base == base)?;
    arena.committed = arena.committed.max(grown.min(reserve));
    Some(arena.committed)
}

/// Bounds of a hosted heap from its own header, for callers outside provider context. The heap
/// lies inside the session-view band and its header page is committed while the heap exists.
unsafe fn shared_hosted_heap_bounds(heap: u64) -> Option<(u64, u64)> {
    if !session_view::contains(heap)
        || !session_view::contains(heap.checked_add(HEAP_HANDLE_SIZE_OFF + 8)? - 1)
    {
        return None;
    }
    if read_volatile((heap + HEAP_HANDLE_MAGIC_OFF) as *const u64) != HEAP_HANDLE_MAGIC {
        return None;
    }
    let size = read_volatile((heap + HEAP_HANDLE_SIZE_OFF) as *const u64);
    if size < POOL_DATA_OFF + HEAP_HDR_SIZE
        || heap.checked_add(size).is_none_or(|end| !session_view::contains(end - 1))
    {
        return None;
    }
    Some((heap, size))
}

/// Validate a provider heap in the provider address space. The arena and allocation catalogs use
/// provider-private `Vec` storage and must never be dereferenced by the executive copy of this
/// module; callers that only consume already-published scalar mapping facts use
/// [`shared_hosted_heap_bounds`] instead.
unsafe fn hosted_heap_bounds(heap: u64) -> Option<(u64, u64)> {
    let metadata = ProviderMetadataGuard::acquire();
    hosted_heap_bounds_unlocked(&metadata, heap)
}

unsafe fn hosted_heap_bounds_unlocked(
    _metadata: &ProviderMetadataGuard,
    heap: u64,
) -> Option<(u64, u64)> {
    let bounds = shared_hosted_heap_bounds(heap)?;
    let arenas = (&*core::ptr::addr_of!(WIN32K_HOSTED_HEAP_ARENAS)).as_ref()?;
    arenas
        .iter()
        .any(|arena| arena.base == heap && arena.bytes == bounds.1)
        .then_some(bounds)
}

/// Server address minus client address for every session view (the USER and desktop heaps).
pub(crate) fn win32k_user_heap_delta() -> u64 {
    session_view::BASE - CSRSS_W32_SHARED_VA
}

pub(crate) fn win32k_heap_server_to_client(addr: u64) -> Option<u64> {
    session_view::contains(addr).then(|| addr - win32k_user_heap_delta())
}

fn win32k_heap_client_to_server(addr: u64) -> Option<u64> {
    let server = addr.checked_add(win32k_user_heap_delta())?;
    (addr >= CSRSS_W32_SHARED_VA && session_view::contains(server)).then_some(server)
}

unsafe fn desktop_heap_client_mapping(desk_body: u64) -> Option<(u64, u64, u64)> {
    if desk_body == 0 {
        return None;
    }
    let pheap = read_volatile((desk_body + DESKTOP_PHEAP_OFF) as *const u64);
    let (kernel_base, limit) = hosted_heap_bounds(pheap)?;
    let user_base = win32k_heap_server_to_client(kernel_base)?;
    Some((kernel_base, user_base, limit))
}

fn desktop_heap_client_address(
    server_addr: u64,
    kernel_base: u64,
    user_base: u64,
    limit: u64,
) -> Option<u64> {
    if server_addr >= kernel_base && server_addr < kernel_base + limit {
        Some(server_addr - kernel_base + user_base)
    } else {
        None
    }
}

unsafe fn ensure_process_desktop_heap_mapping(ppi: u64, desk_body: u64) -> Option<(u64, u64, u64)> {
    if ppi == 0 {
        return None;
    }
    let (kernel_base, user_base, limit) = desktop_heap_client_mapping(desk_body)?;
    let head = nt_user_host::win32k_process_heap::heap_mappings_head(ppi)?;
    let mut prev_next = head + W32HEAP_MAPPING_NEXT_OFF;
    let mut mapping = read_volatile(prev_next as *const u64);
    let mut scanned = 0usize;
    while mapping != 0 && scanned < 64 {
        let kernel = read_volatile((mapping + W32HEAP_MAPPING_KERNEL_OFF) as *const u64);
        if kernel == kernel_base {
            write_volatile((mapping + W32HEAP_MAPPING_USER_OFF) as *mut u64, user_base);
            write_volatile((mapping + W32HEAP_MAPPING_LIMIT_OFF) as *mut u64, limit);
            if read_volatile((mapping + W32HEAP_MAPPING_COUNT_OFF) as *const u32) == 0 {
                let section = read_volatile((desk_body + DESKTOP_HSECTION_OFF) as *const u64);
                let (mapped_base, mapped_size) = section_view(section, limit);
                if mapped_base != kernel_base || mapped_size < limit {
                    if mapped_base != 0 {
                        let _ = unmap_section_view_addr(mapped_base);
                    }
                    return None;
                }
                write_volatile((mapping + W32HEAP_MAPPING_COUNT_OFF) as *mut u32, 1);
            }
            return Some((kernel_base, user_base, limit));
        }
        prev_next = mapping + W32HEAP_MAPPING_NEXT_OFF;
        mapping = read_volatile(prev_next as *const u64);
        scanned += 1;
    }
    if scanned >= 64 {
        return None;
    }

    // A W32HEAP mapping row is a real client-view lease. Acquire the matching section view before
    // publishing Count=1 so IntUnmapDesktopView cannot consume the permanent session mapping.
    let section = read_volatile((desk_body + DESKTOP_HSECTION_OFF) as *const u64);
    let (mapped_base, mapped_size) = section_view(section, limit);
    if mapped_base != kernel_base || mapped_size < limit {
        if mapped_base != 0 {
            let _ = unmap_section_view_addr(mapped_base);
        }
        return None;
    }
    let user_heap = read_volatile((head + W32HEAP_MAPPING_KERNEL_OFF) as *const u64);
    let mapping = s_rtl_allocate_heap(user_heap, HEAP_ZERO_MEMORY, W32HEAP_MAPPING_SIZE);
    if mapping == 0 {
        let _ = unmap_section_view_addr(mapped_base);
        return None;
    }
    write_volatile((mapping + W32HEAP_MAPPING_NEXT_OFF) as *mut u64, 0);
    write_volatile(
        (mapping + W32HEAP_MAPPING_KERNEL_OFF) as *mut u64,
        kernel_base,
    );
    write_volatile((mapping + W32HEAP_MAPPING_USER_OFF) as *mut u64, user_base);
    write_volatile((mapping + W32HEAP_MAPPING_LIMIT_OFF) as *mut u64, limit);
    write_volatile((mapping + W32HEAP_MAPPING_COUNT_OFF) as *mut u32, 1);
    write_volatile(prev_next as *mut u64, mapping);
    Some((kernel_base, user_base, limit))
}

unsafe fn ensure_thread_desktop_pcti(pti: u64, desk_body: u64) -> u64 {
    if pti == 0 || desk_body == 0 {
        return 0;
    }
    let pheap = read_volatile((desk_body + DESKTOP_PHEAP_OFF) as *const u64);
    let Some((kernel_base, limit)) = hosted_heap_bounds(pheap) else {
        return 0;
    };
    let pcti = read_volatile((pti + THREADINFO_PCTI_OFF) as *const u64);
    if heap_block_capacity_in(kernel_base, limit, pcti)
        .is_some_and(|capacity| capacity >= CLIENTTHREADINFO_SIZE)
    {
        return pcti;
    }
    let pcti = s_rtl_allocate_heap(pheap, HEAP_ZERO_MEMORY, CLIENTTHREADINFO_SIZE);
    if pcti != 0 {
        write_volatile((pti + THREADINFO_PCTI_OFF) as *mut u64, pcti);
    }
    pcti
}

unsafe fn write_thread_client_desktop_info(
    pti: u64,
    desk_body: u64,
    pdeskinfo: u64,
) -> Option<(u64, u64, u64)> {
    let mut ppi = read_u64_field_if_present(pti, THREADINFO_PPI_OFF);
    if ppi == 0 {
        ppi = current_w32process();
    }
    let (kernel_base, user_base, limit) = ensure_process_desktop_heap_mapping(ppi, desk_body)?;
    let delta = kernel_base - user_base;
    let client_deskinfo = desktop_heap_client_address(pdeskinfo, kernel_base, user_base, limit)?;
    let pcti = ensure_thread_desktop_pcti(pti, desk_body);
    let client_pcti = desktop_heap_client_address(pcti, kernel_base, user_base, limit).unwrap_or(0);
    let pci = read_volatile((pti + THREADINFO_PCLIENTINFO_OFF) as *const u64);
    if pci != 0 {
        write_volatile(
            (pci + CLIENTINFO_PDESKINFO_OFF) as *mut u64,
            client_deskinfo,
        );
        write_volatile((pci + CLIENTINFO_ULCLIENTDELTA_OFF) as *mut u64, delta);
        write_volatile(
            (pci + CLIENTINFO_PCLIENTTHREADINFO_OFF) as *mut u64,
            client_pcti,
        );
    }
    Some((client_deskinfo, delta, client_pcti))
}

unsafe fn prepare_thread_desktop_client_info(pti: u64) -> Option<()> {
    if pti == 0 {
        return None;
    }
    let desk_body = read_volatile((pti + THREADINFO_RPDESK_OFF) as *const u64);
    let server_deskinfo = ensure_desktop_runtime_fields(desk_body)?;
    if read_volatile((pti + THREADINFO_PDESKINFO_OFF) as *const u64) != server_deskinfo {
        write_volatile(
            (pti + THREADINFO_PDESKINFO_OFF) as *mut u64,
            server_deskinfo,
        );
    }
    write_thread_client_desktop_info(pti, desk_body, server_deskinfo)?;
    Some(())
}

unsafe fn prepared_process_desktop_mapping(
    ppi: u64,
    kernel_base: u64,
    user_base: u64,
    limit: u64,
) -> bool {
    if ppi == 0 {
        return false;
    }
    let Some(head) = nt_user_host::win32k_process_heap::heap_mappings_head(ppi) else {
        return false;
    };
    let mut mapping = read_volatile((head + W32HEAP_MAPPING_NEXT_OFF) as *const u64);
    let mut scanned = 0usize;
    while mapping != 0 && scanned < 64 {
        if read_volatile((mapping + W32HEAP_MAPPING_KERNEL_OFF) as *const u64) == kernel_base {
            return read_volatile((mapping + W32HEAP_MAPPING_USER_OFF) as *const u64) == user_base
                && read_volatile((mapping + W32HEAP_MAPPING_LIMIT_OFF) as *const u64) == limit
                && read_volatile((mapping + W32HEAP_MAPPING_COUNT_OFF) as *const u32) != 0;
        }
        mapping = read_volatile((mapping + W32HEAP_MAPPING_NEXT_OFF) as *const u64);
        scanned += 1;
    }
    false
}

unsafe fn desktop_client_mapping_for_w32thread(
    pti: u64,
) -> Option<nt_user_host::gui_client_info_snapshot::DesktopClientMapping> {
    if pti == 0 {
        return None;
    }
    let desk_body = read_volatile((pti + THREADINFO_RPDESK_OFF) as *const u64);
    if desk_body == 0 {
        return None;
    }
    let hsection = read_volatile((desk_body + DESKTOP_HSECTION_OFF) as *const u64);
    if !is_section(hsection as *const u8) {
        return None;
    }
    let pheap = read_volatile((desk_body + DESKTOP_PHEAP_OFF) as *const u64);
    let (kernel_base, limit) = shared_hosted_heap_bounds(pheap)?;
    let server_deskinfo = read_volatile((pti + THREADINFO_PDESKINFO_OFF) as *const u64);
    if server_deskinfo == 0
        || server_deskinfo != read_volatile((desk_body + 0x08) as *const u64)
        || heap_block_capacity_in(kernel_base, limit, server_deskinfo)
            .is_none_or(|capacity| capacity < DESKTOPINFO_MIN_ALLOC)
        || read_volatile(server_deskinfo as *const u64) != kernel_base
        || read_volatile((server_deskinfo + 0x08) as *const u64) != kernel_base + limit
    {
        return None;
    }
    let user_base = win32k_heap_server_to_client(kernel_base)?;
    let ppi = read_u64_field_if_present(pti, THREADINFO_PPI_OFF);
    if !prepared_process_desktop_mapping(ppi, kernel_base, user_base, limit) {
        return None;
    }
    let delta = kernel_base - user_base;
    let client_deskinfo = desktop_heap_client_address(
        server_deskinfo,
        kernel_base,
        user_base,
        limit,
    )?;
    let pcti = read_volatile((pti + THREADINFO_PCTI_OFF) as *const u64);
    if heap_block_capacity_in(kernel_base, limit, pcti)
        .is_none_or(|capacity| capacity < CLIENTTHREADINFO_SIZE)
    {
        return None;
    }
    let client_pcti = desktop_heap_client_address(pcti, kernel_base, user_base, limit)?;
    let pci = read_volatile((pti + THREADINFO_PCLIENTINFO_OFF) as *const u64);
    if pci == 0
        || read_volatile((pci + CLIENTINFO_PDESKINFO_OFF) as *const u64) != client_deskinfo
        || read_volatile((pci + CLIENTINFO_ULCLIENTDELTA_OFF) as *const u64) != delta
        || read_volatile((pci + CLIENTINFO_PCLIENTTHREADINFO_OFF) as *const u64) != client_pcti
    {
        return None;
    }
    Some(nt_user_host::gui_client_info_snapshot::DesktopClientMapping {
        server_base: kernel_base,
        client_base: user_base,
        bytes: limit,
        server_deskinfo,
        server_client_thread_info: pcti,
        mapped_delta: delta,
    })
}

unsafe fn default_keyboard_layout_from_ring() -> u64 {
    let first = read_volatile((WIN32K_CODE_VA + GSPKL_BASE_LAYOUT_RVA) as *const u64);
    if first == 0 {
        return 0;
    }

    let mut kl = first;
    for _ in 0..WIN32K_KL_WALK_LIMIT {
        let flags = read_volatile((kl + KL_FLAGS_OFF) as *const u32);
        if flags & KL_UNLOAD == 0 {
            return kl;
        }

        let prev = read_volatile((kl + KL_PKL_PREV_OFF) as *const u64);
        if prev == 0 {
            return 0;
        }
        kl = prev;
        if kl == first {
            return 0;
        }
    }
    0
}

unsafe fn refresh_default_keyboard_layout() -> u64 {
    let kl = default_keyboard_layout_from_ring();
    let current = WIN32K_DEFAULT_KEYBOARD_LAYOUT.load(Ordering::Relaxed);
    if kl == 0 || kl == current {
        return kl;
    }

    WIN32K_DEFAULT_KEYBOARD_LAYOUT.store(kl, Ordering::Relaxed);
    let n = WIN32K_KEYBOARD_LAYOUT_OBSERVES.fetch_add(1, Ordering::Relaxed);
    if n < 8 {
        let hkl = read_volatile((kl + KL_HKL_OFF) as *const u64);
        let codepage = read_volatile((kl + KL_CODEPAGE_OFF) as *const u16);
        print_str(b"[win32k-kbd] default KL observed from gspklBaseLayout hkl=0x");
        print_hex((hkl >> 32) as u32);
        print_hex(hkl as u32);
        print_str(b" kl=0x");
        print_hex((kl >> 32) as u32);
        print_hex(kl as u32);
        print_str(b" codepage=");
        print_u64(codepage as u64);
        print_str(b"\n");
    }
    kl
}

unsafe fn keyboard_layout_client_values(kl: u64) -> Option<(u64, u16)> {
    if kl == 0 {
        return None;
    }
    let hkl = read_volatile((kl + KL_HKL_OFF) as *const u64);
    if hkl == 0 {
        return None;
    }
    let codepage = read_volatile((kl + KL_CODEPAGE_OFF) as *const u16);
    Some((hkl, codepage))
}

unsafe fn bind_default_keyboard_layout_to_thread(pti: u64) -> Option<(u64, u64, u16)> {
    if pti == 0 {
        return None;
    }

    let mut kl = read_volatile((pti + THREADINFO_KEYBOARD_LAYOUT_OFF) as *const u64);
    let bound_new = if kl == 0 {
        kl = refresh_default_keyboard_layout();
        if kl == 0 {
            return None;
        }
        write_volatile((pti + THREADINFO_KEYBOARD_LAYOUT_OFF) as *mut u64, kl);
        true
    } else {
        false
    };

    let (hkl, codepage) = keyboard_layout_client_values(kl)?;
    let pci = read_volatile((pti + THREADINFO_PCLIENTINFO_OFF) as *const u64);
    if pci != 0 {
        write_volatile((pci + CLIENTINFO_HKL_OFF) as *mut u64, hkl);
        write_volatile((pci + CLIENTINFO_CODEPAGE_OFF) as *mut u16, codepage);
    }

    if bound_new {
        let n = WIN32K_KEYBOARD_LAYOUT_BINDINGS.fetch_add(1, Ordering::Relaxed);
        if n < 16 {
            print_str(b"[win32k-kbd] bound default KL to pti=0x");
            print_hex((pti >> 32) as u32);
            print_hex(pti as u32);
            print_str(b" hkl=0x");
            print_hex((hkl >> 32) as u32);
            print_hex(hkl as u32);
            print_str(b" kl=0x");
            print_hex((kl >> 32) as u32);
            print_hex(kl as u32);
            print_str(b"\n");
        }
    }
    Some((kl, hkl, codepage))
}

pub(crate) unsafe fn keyboard_layout_client_info_for_w32thread(
    pti: u64,
) -> Option<(u64, u64, u16)> {
    bind_default_keyboard_layout_to_thread(pti)
}

unsafe fn publish_gui_client_info_for_dispatch(
    pti: u64,
    dispatch_id: u64,
    client_pi: u64,
    process_id: u64,
    process_generation: u64,
    thread_id: u64,
) {
    // Keep the exact provider allocation generations and parent DESKTOP alive while the
    // component is parked in the root copyout call. No metadata lock crosses IPC.
    let thread_pin = with_provider_allocations(|catalog| catalog.pin_containing(pti, THREADINFO_PCLIENTINFO_OFF + 8))
        .and_then(Result::ok)
        .map(|(_, pin)| pin)
        .unwrap_or_else(|| crate::provider_bugcheck::report(0xc4, [W32_GUI_CLIENT_INFO_LABEL, pti, 0, 0]));
    let desk_body = read_volatile((pti + THREADINFO_RPDESK_OFF) as *const u64);
    if desk_body == 0 {
        release_provider_allocation_pin_or_park(thread_pin);
        return;
    }
    let desktop_type = nt_object_manager::object_type::desktop_object_type_addr();
    if s_ob_reference_object_by_pointer(desk_body, 0, desktop_type, 0) != 0 {
        crate::provider_bugcheck::report(0xc4, [W32_GUI_CLIENT_INFO_LABEL, desk_body, 1, 0]);
    }
    let Some(mapping) = desktop_client_mapping_for_w32thread(pti) else {
        crate::provider_bugcheck::report(0xc4, [W32_GUI_CLIENT_INFO_LABEL, desk_body, 2, 0]);
    };
    if read_volatile((pti + THREADINFO_RPDESK_OFF) as *const u64) != desk_body {
        crate::provider_bugcheck::report(0xc4, [W32_GUI_CLIENT_INFO_LABEL, desk_body, 3, 0]);
    }
    let deskinfo_pin = with_provider_allocations(|catalog| catalog.pin_containing(mapping.server_deskinfo, DESKTOPINFO_MIN_ALLOC))
        .and_then(Result::ok)
        .map(|(_, pin)| pin)
        .unwrap_or_else(|| crate::provider_bugcheck::report(0xc4, [W32_GUI_CLIENT_INFO_LABEL, mapping.server_deskinfo, 4, 0]));
    let pcti_pin = with_provider_allocations(|catalog| catalog.pin_containing(mapping.server_client_thread_info, CLIENTTHREADINFO_SIZE))
        .and_then(Result::ok)
        .map(|(_, pin)| pin)
        .unwrap_or_else(|| crate::provider_bugcheck::report(0xc4, [W32_GUI_CLIENT_INFO_LABEL, mapping.server_client_thread_info, 5, 0]));
    let keyboard = keyboard_layout_client_info_for_w32thread(pti);
    let packet = Win32kGuiClientInfoPacket {
        magic: W32_GUI_CLIENT_INFO_PACKET_MAGIC,
        dispatch_id,
        client_pi,
        process_id,
        process_generation,
        thread_id,
        thread_info: pti,
        server_base: mapping.server_base,
        client_base: mapping.client_base,
        mapping_bytes: mapping.bytes,
        server_deskinfo: mapping.server_deskinfo,
        server_client_thread_info: mapping.server_client_thread_info,
        mapped_delta: mapping.mapped_delta,
        keyboard_present: u64::from(keyboard.is_some()),
        keyboard_hkl: keyboard.map_or(0, |(_, hkl, _)| hkl),
        keyboard_codepage: keyboard.map_or(0, |(_, _, codepage)| u64::from(codepage)),
    };
    let bytes = core::mem::size_of::<Win32kGuiClientInfoPacket>() as u64;
    let address = provider_pool_alloc(bytes, false);
    if address == 0 {
        crate::provider_bugcheck::report(0xc4, [W32_GUI_CLIENT_INFO_LABEL, pti, bytes, 0]);
    }
    let packet_pin = with_provider_allocations(|catalog| catalog.pin_containing(address, bytes))
        .and_then(Result::ok)
        .map(|(_, pin)| pin)
        .unwrap_or_else(|| crate::provider_bugcheck::report(0xc4, [W32_GUI_CLIENT_INFO_LABEL, address, 6, 0]));
    let packet_generation = provider_pool_allocation_identity(address)
        .map(|identity| identity.allocation_generation)
        .filter(|generation| *generation != 0)
        .unwrap_or_else(|| crate::provider_bugcheck::report(0xc4, [W32_GUI_CLIENT_INFO_LABEL, address, 7, 0]));
    write_volatile(address as *mut Win32kGuiClientInfoPacket, packet);
    let (words, raw, _, _, _) = crate::driver_launch::call_on4_raw(
        (W32_GUI_CLIENT_INFO_LABEL << 12) | 4,
        address,
        bytes,
        packet_generation,
        0,
    );
    if words != 1 || raw != 0 {
        crate::provider_bugcheck::report(0xc4, [W32_GUI_CLIENT_INFO_LABEL, address, words, raw]);
    }
    release_provider_allocation_pin_or_park(packet_pin);
    if !provider_pool_free(address) {
        crate::provider_bugcheck::report(0xc4, [W32_GUI_CLIENT_INFO_LABEL, address, bytes, 1]);
    }
    release_provider_allocation_pin_or_park(pcti_pin);
    release_provider_allocation_pin_or_park(deskinfo_pin);
    s_ob_dereference_object(desk_body);
    release_provider_allocation_pin_or_park(thread_pin);
}

/// A GENERAL_LOOKASIDE's default Allocate `PVOID(POOL_TYPE, SIZE_T, ULONG Tag)` — bump the heap
/// arena (the lookaside is a per-type object cache; slow-path allocation on an empty free-list).
extern "win64" fn s_lookaside_alloc(_pool_type: u64, size: u64, _tag: u64) -> u64 {
    unsafe { heap_alloc(size, false) }
}
/// A GENERAL_LOOKASIDE's default Free `VOID(PVOID)`.
extern "win64" fn s_lookaside_free(buf: u64) {
    unsafe {
        heap_free(buf);
    }
}

/// Initialize a GENERAL_LOOKASIDE via the real [`nt_kernel_exec::init_general_lookaside`] primitive
/// (host-tested x64 layout), defaulting the Allocate/Free callbacks to this host's pool trampolines
/// when the caller passed null. `ExInitialize{,N}PagedLookasideList` — a no-op stub left
/// Allocate(+0x30) null, so win32k's slow-path `call [desc+0x30]` jumped to null (RVA 0xb3e88).
unsafe fn init_lookaside(
    la: u64,
    allocate: u64,
    free: u64,
    size: u64,
    tag: u64,
    depth: u64,
    pool_type: u32,
) {
    if la == 0 {
        return;
    }
    let alloc_fn = if allocate != 0 {
        allocate
    } else {
        s_lookaside_alloc as *const () as usize as u64
    };
    let free_fn = if free != 0 {
        free
    } else {
        s_lookaside_free as *const () as usize as u64
    };
    nt_kernel_exec::init_general_lookaside(
        la as *mut u8,
        la, // same-AS: the ListEntry self-link VA is the descriptor pointer
        alloc_fn,
        free_fn,
        size as u32,
        tag as u32,
        depth as u16,
        pool_type,
    );
}

/// `ExInitializePagedLookasideList(Lookaside, Allocate, Free, Flags, Size, Tag, Depth)`.
extern "win64" fn s_ex_init_paged_lookaside(
    la: u64,
    allocate: u64,
    free: u64,
    _flags: u64,
    size: u64,
    tag: u64,
    depth: u64,
) {
    unsafe {
        init_lookaside(
            la,
            allocate,
            free,
            size,
            tag,
            depth,
            nt_kernel_exec::POOL_TYPE_PAGED,
        )
    }
}
/// `ExInitializeNPagedLookasideList(...)` — same layout, NonPagedPool type.
extern "win64" fn s_ex_init_npaged_lookaside(
    la: u64,
    allocate: u64,
    free: u64,
    _flags: u64,
    size: u64,
    tag: u64,
    depth: u64,
) {
    unsafe {
        init_lookaside(
            la, allocate, free, size, tag, depth, 0, /* NonPagedPool */
        )
    }
}

/// `PVOID RtlCreateHeap(Flags, HeapBase, ReserveSize, CommitSize, Lock, Parameters)`. win32k creates
/// the global USER heap and every desktop heap over a reserve-only Section view; return that view
/// as the heap handle. The heap commits the view's Section pages as it grows, which is what
/// `Parameters->CommitRoutine` (IntUserHeapCommitRoutine) does through the caller's own view.
extern "win64" fn s_rtl_create_heap(
    _flags: u64,
    heap_base: u64,
    reserve_size: u64,
    _commit_size: u64,
    _lock: u64,
    _parameters: u64,
) -> u64 {
    unsafe {
        if heap_base != 0 {
            return hosted_heap_init(heap_base, reserve_size);
        }
    }
    0
}
/// `PVOID RtlAllocateHeap(HeapHandle, Flags, Size)`.
extern "win64" fn s_rtl_allocate_heap(heap: u64, flags: u64, size: u64) -> u64 {
    unsafe {
        let Some(committed) = hosted_heap_commit_for(heap, size) else {
            return 0;
        };
        heap_alloc_in(
            heap,
            committed,
            size,
            flags & HEAP_ZERO_MEMORY != 0,
            b"RTL_HEAP",
        )
    }
}
/// `BOOLEAN RtlFreeHeap(HeapHandle, Flags, Base)`.
extern "win64" fn s_rtl_free_heap(heap: u64, _flags: u64, base: u64) -> u64 {
    if base == 0 {
        return 1;
    }
    unsafe {
        let Some((arena_base, arena_bytes)) = hosted_heap_bounds(heap) else {
            trace_rtl_free_heap_refused(heap, base, b"heap");
            return 0;
        };
        let freed = heap_free_in(arena_base, arena_bytes, base);
        if !freed {
            trace_rtl_free_heap_refused(heap, base, b"block");
        }
        freed as u64
    }
}

/// RtlFreeHeap returning FALSE leaves the block allocated; name every refusal.
fn trace_rtl_free_heap_refused(heap: u64, base: u64, reason: &[u8]) {
    static REFUSALS: AtomicU64 = AtomicU64::new(0);
    let refusal = REFUSALS.fetch_add(1, Ordering::Relaxed) + 1;
    if refusal > 16 && !refusal.is_power_of_two() {
        return;
    }
    print_str(b"[win32k-heap] RtlFreeHeap refused reason=");
    print_str(reason);
    print_str(b" heap=");
    print_win32k_hex64(heap);
    print_str(b" block=");
    print_win32k_hex64(base);
    print_str(b" refusals=");
    print_u64(refusal);
    print_str(b"\n");
}
/// `SIZE_T RtlSizeHeap(HeapHandle, Flags, Base)`.
extern "win64" fn s_rtl_size_heap(heap: u64, _flags: u64, base: u64) -> u64 {
    unsafe {
        let mut metadata = ProviderMetadataGuard::acquire();
        let Some((arena_base, arena_bytes)) = hosted_heap_bounds_unlocked(&metadata, heap) else {
            return u64::MAX;
        };
        let Some(arena) = provider_heap_arena_identity_unlocked(&metadata, arena_base) else {
            return u64::MAX;
        };
        let Some(capacity) = heap_block_capacity_in(arena_base, arena_bytes, base) else {
            return u64::MAX;
        };
        if provider_allocations_unlocked(&mut metadata)
            .is_some_and(|catalog| catalog.active_exact_capacity(arena, base, capacity).is_ok())
        {
            capacity
        } else {
            u64::MAX
        }
    }
}
/// `PVOID RtlReAllocateHeap(HeapHandle, Flags, Base, Size)`.
extern "win64" fn s_rtl_reallocate_heap(heap: u64, flags: u64, base: u64, size: u64) -> u64 {
    unsafe {
        let Some(committed) = hosted_heap_commit_for(heap, size) else {
            return 0;
        };
        heap_realloc_in(heap, committed, flags, base, size, b"RTL_HEAP")
    }
}

use nt_kernel_exec::session_section::{
    bind_section_allocation_generation, bind_section_backing, init_section, is_section,
    map_section, release_section, retain_section, section_allocation_generation, section_base,
    section_backing_generation, section_contains_addr, section_may_retire, section_next,
    section_object, section_reference_count, section_size, set_section_next, unmap_section,
};

const STATUS_NO_MEMORY: i32 = 0xC000_0017u32 as i32;
static WIN32K_SECTION_LIST_HEAD: AtomicU64 = AtomicU64::new(0);
static WIN32K_SECTION_LIST_BUSY: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);

struct SectionListGuard;

impl Drop for SectionListGuard {
    fn drop(&mut self) {
        WIN32K_SECTION_LIST_BUSY.store(false, Ordering::Release);
    }
}

fn lock_section_descriptors() -> Option<SectionListGuard> {
    for _ in 0..1_000_000 {
        if WIN32K_SECTION_LIST_BUSY
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_ok()
        {
            return Some(SectionListGuard);
        }
        core::hint::spin_loop();
    }
    None
}

/// Caller holds `SectionListGuard`. Membership and exact pool generation are both required;
/// a copied magic field or recycled allocation cannot authorize an object pointer.
unsafe fn registered_section_descriptor(desc: u64) -> bool {
    if desc == 0 { return false; }
    let mut cur = WIN32K_SECTION_LIST_HEAD.load(Ordering::Acquire);
    let mut scanned = 0usize;
    while cur != 0 && scanned < 4096 {
        if cur == desc {
            return provider_pool_allocation_identity(cur).is_some_and(|native| {
                native.allocation_generation != 0
                    && is_section(cur as *const u8)
                    && section_allocation_generation(cur as *const u8)
                        == native.allocation_generation
            });
        }
        cur = section_next(cur as *const u8);
        scanned += 1;
    }
    false
}

/// Caller holds `SectionListGuard`; the descriptor is freed only after unlinking.
unsafe fn unlink_section_descriptor(desc: u64) -> bool {
    let mut previous = 0u64;
    let mut current = WIN32K_SECTION_LIST_HEAD.load(Ordering::Acquire);
    let mut scanned = 0usize;
    while current != 0 && scanned < 4096 {
        let next = section_next(current as *const u8);
        if current == desc {
            if previous == 0 {
                WIN32K_SECTION_LIST_HEAD.store(next, Ordering::Release);
            } else {
                set_section_next(previous as *mut u8, next);
            }
            set_section_next(desc as *mut u8, 0);
            return true;
        }
        previous = current;
        current = next;
        scanned += 1;
    }
    false
}

unsafe fn register_section_descriptor(desc: u64) {
    let _guard = lock_section_descriptors().expect("session Section list lock unavailable");
    let identity = provider_pool_allocation_identity(desc)
        .expect("session Section descriptor lacks exact pool allocation");
    assert!(bind_section_allocation_generation(desc as *mut u8, identity.allocation_generation));
    let head = WIN32K_SECTION_LIST_HEAD.load(Ordering::Relaxed);
    set_section_next(desc as *mut u8, head);
    WIN32K_SECTION_LIST_HEAD.store(desc, Ordering::Release);
}

/// An absent result belongs to the other Mm section broker. The registry lock covers lookup,
/// unmap, and final unlink so the selected descriptor cannot retire between those steps.
unsafe fn try_unmap_section_view_addr(addr: u64) -> Option<i32> {
    if addr == 0 {
        return Some(STATUS_INVALID_PARAMETER_I32);
    }
    let backing_addr = win32k_heap_client_to_server(addr).unwrap_or(addr);
    let retired = {
        let _guard = lock_section_descriptors().expect("session Section list lock unavailable");
        let mut section = WIN32K_SECTION_LIST_HEAD.load(Ordering::Acquire);
        let mut scanned = 0usize;
        while section != 0 && scanned < 4096 {
            if registered_section_descriptor(section)
                && section_contains_addr(section as *const u8, backing_addr)
            {
                break;
            }
            section = section_next(section as *const u8);
            scanned += 1;
        }
        if section == 0 || scanned >= 4096 {
            return None;
        }
        if !unmap_section(section as *mut u8, backing_addr) {
            return Some(STATUS_INVALID_PARAMETER_I32);
        }
        if section_may_retire(section as *const u8) {
            assert!(unlink_section_descriptor(section));
            Some(section)
        } else {
            None
        }
    };
    if let Some(section) = retired {
        finish_session_section_retirement(section);
    }
    Some(0)
}

/// Delete an unlinked SEC_RESERVE Section: its heaps go first, then the root releases every
/// committed page and the view's addresses, and finally the descriptor itself. Runs without
/// the descriptor lock, since the release is a synchronous root request.
unsafe fn finish_session_section_retirement(section: u64) {
    let base = section_base(section as *const u8);
    let generation = section_backing_generation(section as *const u8);
    if base != 0 {
        retire_hosted_heap_arenas_of_section(section, generation);
        let status = session_view::release(base, generation);
        if status != 0 {
            print_str(b"[win32k-host] session view release failed base=0x");
            crate::print_hex_u64(base);
            print_str(b" status=0x");
            print_hex(status as u32);
            print_str(b"\n");
            // The view stays quarantined in the root; this descriptor must never be reused.
            return;
        }
    }
    assert!(provider_pool_free(section), "session Section descriptor retirement failed");
}

unsafe fn unmap_section_view_addr(addr: u64) -> i32 {
    try_unmap_section_view_addr(addr).unwrap_or(STATUS_INVALID_PARAMETER_I32)
}

/// The registered Section whose reserved view holds `[base, base + bytes)`: `(descriptor,
/// backing generation)`.
unsafe fn session_section_for_view(base: u64, bytes: u64) -> Option<(u64, u64)> {
    let end = base.checked_add(bytes)?;
    let _guard = lock_section_descriptors().expect("session Section list lock unavailable");
    let mut section = WIN32K_SECTION_LIST_HEAD.load(Ordering::Acquire);
    let mut scanned = 0usize;
    while section != 0 && scanned < 4096 {
        let view = section_base(section as *const u8);
        if registered_section_descriptor(section) && view != 0 && view <= base
            && view.checked_add(section_size(section as *const u8)).is_some_and(|limit| end <= limit)
        {
            return Some((section, section_backing_generation(section as *const u8)));
        }
        section = section_next(section as *const u8);
        scanned += 1;
    }
    None
}

/// Map a view of one of our [`init_section`] descriptors: the Section's one coherent base, so the
/// kernel session view and every per-process view share it. The first map reserves the view in
/// the session-view band; reserving consumes addresses only. Unknown Section pointers fail
/// instead of receiving a synthetic private mapping.
unsafe fn try_section_view(section: u64) -> Option<(u64, u64)> {
    let size = {
        let _guard = lock_section_descriptors().expect("session Section list lock unavailable");
        if !registered_section_descriptor(section)
            || section_reference_count(section as *const u8) == 0
        {
            return None;
        }
        let size = section_size(section as *const u8);
        if section_base(section as *const u8) != 0 {
            return Some((map_section(section as *mut u8), size));
        }
        size
    };
    // A null view result is still ours: it is STATUS_NO_MEMORY, never another broker's Section.
    let Some((base, generation)) = session_view::reserve(size) else {
        return Some((0, size));
    };
    let _guard = lock_section_descriptors().expect("session Section list lock unavailable");
    if registered_section_descriptor(section)
        && section_reference_count(section as *const u8) != 0
        && bind_section_backing(section as *mut u8, base, generation)
    {
        return Some((map_section(section as *mut u8), size));
    }
    drop(_guard);
    // Another lane backed the Section first, or it retired meanwhile: return this reservation.
    if session_view::release(base, generation) != 0 {
        print_str(b"[win32k-host] fatal unused session view release failure\n");
        park();
    }
    try_section_view(section)
}

unsafe fn section_view(section: u64, _size_hint: u64) -> (u64, u64) {
    try_section_view(section).unwrap_or((0, 0))
}

/// Kernel Section creation preserves FileObject authority and real file backing. Committed
/// anonymous Sections use canonical Mm backing; reserved USER/desktop heaps keep their coherent
/// server/client aliases in the shared USER heap arena.
extern "win64" fn s_mm_create_section(
    section_out: *mut u64,
    access: u32,
    obj_attr: u64,
    max_size: *const i64,
    protection: u32,
    allocation_attributes: u32,
    file_handle: u64,
    file_object: u64,
) -> i32 {
    unsafe {
        if section_out.is_null() { return STATUS_ACCESS_VIOLATION_I32; }
        // Mm's legacy internal flag is consumed before the Section creation policy.
        let allocation_attributes = allocation_attributes & !1;
        if file_handle != 0 || file_object != 0
            || allocation_attributes & nt_memory_manager::SECTION_ATTR_SEC_COMMIT != 0
        {
            return mm_section::create(section_out, access, obj_attr, max_size as u64,
                protection, allocation_attributes, file_handle, file_object);
        }
        if max_size.is_null() { return 0xc000_00f2u32 as i32; }
        let size = read_unaligned(max_size);
        if size <= 0 || (size as u64).checked_add(0xfff).is_none() {
            return 0xc000_00f2u32 as i32;
        }
        if obj_attr != 0 || protection != nt_address_space::PAGE_READWRITE
            || !matches!(allocation_attributes, 0x0400_0000 | 0x0800_0000)
        { return STATUS_NOT_SUPPORTED_I32; }
        let desc = pool_alloc(section_object::SIZE_OF as u64);
        if desc == 0 {
            return STATUS_NO_MEMORY;
        }
        init_section(desc as *mut u8, size as u64);
        register_section_descriptor(desc);
        if !section_out.is_null() {
            write_unaligned(section_out, desc);
        }
    }
    0
}

/// The size of a session view whose caller asked for `requested` bytes (0 = the whole Section).
/// A view maps the requested page-rounded prefix: IntUserHeapCreate maps and commits exactly the
/// heap's first page. A request beyond the Section unmaps the view it just took.
unsafe fn session_view_size(base: u64, size: u64, requested: u64) -> Result<u64, i32> {
    if base == 0 || requested == 0 {
        return Ok(size);
    }
    let rounded = requested.checked_add(0xfff).map(|end| end & !0xfff);
    match rounded {
        Some(rounded) if rounded <= size => Ok(rounded),
        _ => {
            let _ = unmap_section_view_addr(base);
            Err(0xC000_001Fu32 as i32)
        }
    }
}

/// `NTSTATUS MmUnmapViewOfSection(PEPROCESS Process, PVOID BaseAddress)`. Reserved USER/desktop
/// heaps use logical aliases; committed Sections retire an exact process view and its page caps.
extern "win64" fn s_mm_unmap_view_of_section(process: u64, base: u64) -> i32 {
    unsafe {
        try_unmap_section_view_addr(base)
            .unwrap_or_else(|| mm_section::unmap_client(process, base))
    }
}

/// `NTSTATUS MmUnmapViewInSessionSpace(PVOID MappedBase)` / `MmUnmapViewInSystemSpace`.
extern "win64" fn s_mm_unmap_view_in_space(base: u64) -> i32 {
    unsafe {
        try_unmap_section_view_addr(base).unwrap_or_else(|| mm_section::unmap(base))
    }
}

/// `MmMapViewInSessionSpace/MmMapViewInSystemSpace(Section, PVOID *MappedBase, PSIZE_T ViewSize)`
/// — win32k maps a section into session/system space and then USES the mapped view (memsets it,
/// builds shared structures). Back it with the section's coherent region, populating `*MappedBase`
/// + `*ViewSize` (a no-op stub left `*MappedBase` null → memset(null)).
extern "win64" fn s_mm_map_view(section: u64, base_out: *mut u64, size_io: *mut u64) -> i32 {
    unsafe {
        if base_out.is_null() || size_io.is_null() { return STATUS_ACCESS_VIOLATION_I32; }
        let hint = if size_io.is_null() {
            0
        } else {
            read_volatile(size_io)
        };
        let local_view = try_section_view(section);
        let (base, size) = if let Some((base, size)) = local_view {
            match session_view_size(base, size, hint) {
                Ok(view_size) => (base, view_size),
                Err(status) => return status,
            }
        } else {
            match mm_section::map(section, hint) {
                Ok(view) => view,
                Err(status) => return status,
            }
        };
        if base == 0 {
            return STATUS_NO_MEMORY;
        }
        if !base_out.is_null() {
            write_volatile(base_out, base);
        }
        if !size_io.is_null() {
            write_volatile(size_io, size);
        }
    }
    0
}

/// `NTSTATUS MmMapViewOfSection(PVOID Section, PEPROCESS Process, PVOID *BaseAddress, ULONG_PTR
/// ZeroBits, SIZE_T CommitSize, PLARGE_INTEGER SectionOffset, PSIZE_T ViewSize, SECTION_INHERIT,
/// ULONG AllocationType, ULONG Win32Protect)` — `MapGlobalUserHeap` and `IntMapDesktopView` project
/// USER/desktop heap sections into GUI client processes. Those heaps retain their shared-arena
/// delta; committed Sections return the exact process VAD containing canonical backing pages.
extern "win64" fn s_mm_map_view_of_section(
    section: u64,
    process: u64,
    base_out: *mut u64,
    zero_bits: u64,
    commit: u64,
    offset: *const i64,
    size_io: *mut u64,
    inherit: u32,
    allocation_type: u32,
    protection: u32,
) -> i32 {
    unsafe {
        let hint = if size_io.is_null() {
            0
        } else {
            read_volatile(size_io)
        };
        // A client projection currently owns one complete canonical Section view. Reject
        // unsupported placement/partial semantics before any provider page-map effect.
        if base_out.is_null() || zero_bits != 0 || (!offset.is_null() && read_volatile(offset) != 0)
            || (commit != 0 && commit != hint) || inherit != 2
            || (protection != 0x02 && protection != 0x04)
            || (allocation_type != 0 && allocation_type != 0x0040_0000)
        {
            return STATUS_INVALID_PARAMETER_I32;
        }
        if read_volatile(base_out) != 0 { return STATUS_INVALID_PARAMETER_I32; }
        let (base, size, local_heap_view) = if let Some((base, size)) = try_section_view(section) {
            match session_view_size(base, size, hint) {
                Ok(view_size) => (base, view_size, true),
                Err(status) => return status,
            }
        } else {
            match mm_section::map_client(section, process, hint, protection) {
                Ok((base, size)) => (base, size, false),
                Err(status) => return status,
            }
        };
        if base == 0 {
            return STATUS_NO_MEMORY;
        }
        let view_base = if local_heap_view {
            win32k_heap_server_to_client(base).unwrap_or(base)
        } else { base };
        if !base_out.is_null() {
            write_volatile(base_out, view_base);
        }
        if !size_io.is_null() {
            write_volatile(size_io, size);
        }
    }
    0
}

/// `PVOID ExAllocatePoolWithTag(POOL_TYPE, SIZE_T NumberOfBytes, ULONG Tag)`. FreeType's `'FTYP'`-
/// tagged allocations (unbounded) go to a separate arena so they can't starve the main pool.
extern "win64" fn s_ex_alloc_pool_with_tag(_pool: u64, size: u64, tag: u64) -> u64 {
    unsafe {
        if tag as u32 == WIN32K_CURSOR_POOL_TAG {
            cursor_alias_alloc(size)
        } else if (tag as u32) as u64 == FTYP_TAG {
            reclaiming_pool_alloc(size)
        } else {
            provider_pool_alloc_tagged(size, false, tag as u32)
        }
    }
}
/// `PVOID ExAllocatePool(POOL_TYPE, SIZE_T NumberOfBytes)`; NT tags these 'None'.
extern "win64" fn s_ex_alloc_pool(_pool: u64, size: u64) -> u64 {
    unsafe { provider_pool_alloc_tagged(size, false, u32::from_le_bytes(*b"None")) }
}
/// `PVOID ExAllocatePoolWithQuotaTag(POOL_TYPE, SIZE_T, ULONG Tag)`.
extern "win64" fn s_ex_alloc_pool_quota(_pool: u64, size: u64, tag: u64) -> u64 {
    unsafe { provider_pool_alloc_tagged(size, false, tag as u32) }
}

/// `VOID RtlInitUnicodeString(PUNICODE_STRING Dest, PCWSTR Source)`.
extern "win64" fn s_rtl_init_unicode_string(dest: *mut u8, source: *const u16) {
    if dest.is_null() {
        return;
    }
    let mut n = 0usize;
    if !source.is_null() {
        unsafe {
            while *source.add(n) != 0 && n < 32768 {
                n += 1;
            }
        }
    }
    let bytes = (n * 2) as u16;
    unsafe {
        core::ptr::write_unaligned(dest as *mut u16, bytes);
        core::ptr::write_unaligned((dest as *mut u16).add(1), bytes.wrapping_add(2));
        core::ptr::write_unaligned(dest.add(8) as *mut u64, source as u64);
    }
}

/// `VOID RtlInitAnsiString(PANSI_STRING Dest, PCSZ Source)`.
extern "win64" fn s_rtl_init_ansi_string(dest: *mut u8, source: *const u8) {
    if dest.is_null() {
        return;
    }
    let mut n = 0usize;
    if !source.is_null() {
        unsafe {
            while *source.add(n) != 0 && n < 32768 {
                n += 1;
            }
        }
    }
    let bytes = n as u16;
    unsafe {
        core::ptr::write_unaligned(dest as *mut u16, bytes);
        core::ptr::write_unaligned((dest as *mut u16).add(1), bytes.wrapping_add(1));
        core::ptr::write_unaligned(dest.add(8) as *mut u64, source as u64);
    }
}

/// `KeAddSystemServiceTable(Base, Count, Limit, Number, Index)` — win32k registers its
/// NtUser/NtGdi table at shadow index 1. Record it into the shared page for the executive.
extern "win64" fn s_ke_add_system_service_table(
    base: u64,
    _count_ptr: u64,
    limit: u64,
    argument_table: u64,
    index: u64,
) -> u64 {
    unsafe {
        write_volatile((WIN32K_SHARED_VADDR + SH_SSDT_BASE) as *mut u64, base);
        write_volatile(
            (WIN32K_SHARED_VADDR + SH_SSDT_COUNT) as *mut u32,
            limit as u32,
        );
        write_volatile(
            (WIN32K_SHARED_VADDR + SH_SSDT_INDEX) as *mut u32,
            index as u32,
        );
        write_volatile(
            (WIN32K_SHARED_VADDR + SH_SSDT_ARGUMENT_TABLE) as *mut u64,
            argument_table,
        );
        let v = read_volatile((WIN32K_SHARED_VADDR + SH_VERDICT) as *const u32);
        write_volatile((WIN32K_SHARED_VADDR + SH_VERDICT) as *mut u32, v | V_SSDT);
    }
    1
}

// --- CRT + misc ntoskrnl trampolines dxg.sys imports -----------------------------------------

/// `void* memcpy(void* dst, const void* src, size_t n)`.
// memcpy / memmove / memset are the pure, driver-agnostic byte-loop primitives —
// shared with the FSD class in [`crate::ntoskrnl_shared`] (registered by name below).

/// `VOID ExFreePoolWithTag(PVOID, ULONG)`. Resolve the allocation by exact arena membership and
/// live-header validation. Foreign and duplicate frees remain visible instead of being accepted.
pub(crate) const VIDEO_MONITOR_ARRAY_PROJECTION_MAGIC: u64 = 0x564d_4f4e_4152_5231;

/// The root pins this typed array until it observes the dependent's exact free. The final word is
/// a one-way release witness; only root retires either physical allocation after terminal ACK.
unsafe fn release_monitor_array_projection(p: u64) -> Option<bool> {
    source_irp_call::claim_monitor_array_projection_free(p)
}

extern "win64" fn s_ex_free_pool_with_tag(p: u64, _tag: u64) {
    unsafe {
        if (WIN32K_CURSOR_ALIAS_VADDR..WIN32K_CURSOR_ALIAS_VADDR + WIN32K_CURSOR_ALIAS_BYTES).contains(&p) {
            if cursor_alias_free(p) { return; }
            print_str(b"[win32k-host] invalid cursor alias pool free\n");
            park();
        }
        let in_provider_pool = provider_pool_contains(p);
        if in_provider_pool && source_irp::is_source_irp(p) {
            print_str(b"[win32k-host] source IRP requires exact retirement, not ExFreePool\n");
            park();
        }
        if let Some(released) = release_monitor_array_projection(p) {
            if released { return; }
            print_str(b"[win32k-host] duplicate monitor array projection free\n");
            park();
        }
        let in_ftyp_pool = p >= WIN32K_FTYP_VADDR + POOL_DATA_OFF + FTYP_HDR_SIZE
            && p < WIN32K_FTYP_VADDR + WIN32K_FTYP_FRAMES * 0x1000;
        let freed = if in_provider_pool {
            provider_pool_free(p)
        } else if large_pool::contains(p) {
            large_pool::free(p)
        } else if in_ftyp_pool {
            reclaiming_pool_free(p)
        } else {
            provider_pool_note_invalid_free();
            false
        };
        if freed {
            return;
        }
        if in_ftyp_pool {
            provider_pool_note_invalid_free();
        }
        let invalid = provider_pool_census().invalid_frees;
        if invalid <= 8 || invalid.is_power_of_two() {
            print_str(b"[win32k-host] invalid ExFreePool pointer=0x");
            print_hex((p >> 32) as u32);
            print_hex(p as u32);
            print_str(b" count=");
            print_u64(invalid);
            print_str(b"\n");
        }
        park();
    }
}

extern "win64" fn s_ex_free_pool(p: u64) {
    s_ex_free_pool_with_tag(p, 0);
}

// --- ZwAllocateVirtualMemory + RTL_BITMAP (GDI DC_ATTR / RGN_ATTR pool) -----------------------

const MEM_COMMIT: u32 = 0x1000;
/// `NtCurrentProcess()`: the client win32k is attached to.
const NT_CURRENT_PROCESS: u64 = u64::MAX;

/// `NTSTATUS ZwAllocateVirtualMemory(HANDLE, PVOID* BaseAddress, ULONG_PTR ZeroBits, PSIZE_T
/// RegionSize, ULONG AllocationType, ULONG Protect)`. win32k allocates user-mode memory in the
/// client it is attached to: GDI attribute pool sections (`GdiPoolAllocateSection`), bitmap bits
/// (`EngAllocUserMem`) and window-station, desktop and security buffers. The executive performs
/// the native private-VAD allocation in that client, so the memory is the client's own and can be
/// secured. `IntUserHeapCommitRoutine` commits inside a client view of a USER heap Section
/// instead: as in NT, `MEM_COMMIT` there commits the Section's pages, for every view of it.
extern "win64" fn s_zw_allocate_virtual_memory(
    process: u64,
    base_io: *mut u64,
    zero_bits: u64,
    size_io: *mut u64,
    alloc_type: u32,
    protect: u32,
) -> i32 {
    if base_io.is_null() || size_io.is_null() {
        return STATUS_ACCESS_VIOLATION_I32;
    }
    if process != NT_CURRENT_PROCESS {
        return STATUS_INVALID_HANDLE_I32;
    }
    if zero_bits != 0 {
        return STATUS_NOT_SUPPORTED_I32;
    }
    unsafe {
        let base = read_unaligned(base_io);
        let size = read_unaligned(size_io);
        if alloc_type == MEM_COMMIT {
            if let Some(server) = win32k_heap_client_to_server(base) {
                return match session_view::commit(server, size) {
                    Ok((page, bytes)) => {
                        write_unaligned(base_io, page - win32k_user_heap_delta());
                        write_unaligned(size_io, bytes);
                        0
                    }
                    Err(status) => status,
                };
            }
        }
        let (status, base, size) = win32k_mm_broker_call(VirtualMemoryRequest::Allocate {
            base,
            size,
            allocation_type: alloc_type,
            protection: protect,
        });
        if status >= 0 {
            write_unaligned(base_io, base);
            write_unaligned(size_io, size);
        }
        status
    }
}

/// `NTSTATUS ZwFreeVirtualMemory(HANDLE, PVOID* BaseAddress, PSIZE_T RegionSize, ULONG FreeType)`
/// against the attached client, with the native release/decommit and secure-lease policy.
extern "win64" fn s_zw_free_virtual_memory(
    process: u64,
    base_io: *mut u64,
    size_io: *mut u64,
    free_type: u32,
) -> i32 {
    if base_io.is_null() || size_io.is_null() {
        return STATUS_ACCESS_VIOLATION_I32;
    }
    if process != NT_CURRENT_PROCESS {
        return STATUS_INVALID_HANDLE_I32;
    }
    unsafe {
        let (status, base, size) = win32k_mm_broker_call(VirtualMemoryRequest::Free {
            base: read_unaligned(base_io),
            size: read_unaligned(size_io),
            free_type,
        });
        if status >= 0 {
            write_unaligned(base_io, base);
            write_unaligned(size_io, size);
        }
        status
    }
}

use nt_kernel_exec::rtl_bitmap;

/// `VOID RtlInitializeBitMap(PRTL_BITMAP, PULONG Buffer, ULONG SizeOfBitMap)`.
extern "win64" fn s_rtl_initialize_bitmap(bm: u64, buffer: u64, size: u32) {
    if bm != 0 {
        unsafe { rtl_bitmap::initialize(bm as *mut u8, buffer, size) };
    }
}
/// `VOID RtlClearAllBits(PRTL_BITMAP)`.
extern "win64" fn s_rtl_clear_all_bits(bm: u64) {
    if bm != 0 {
        unsafe { rtl_bitmap::clear_all(bm as *mut u8) };
    }
}
/// `VOID RtlSetAllBits(PRTL_BITMAP)`.
extern "win64" fn s_rtl_set_all_bits(bm: u64) {
    if bm != 0 {
        unsafe { rtl_bitmap::set_all(bm as *mut u8) };
    }
}
/// `ULONG RtlFindClearBitsAndSet(PRTL_BITMAP, ULONG NumberToFind, ULONG HintIndex)`.
extern "win64" fn s_rtl_find_clear_bits_and_set(bm: u64, count: u32, hint: u32) -> u32 {
    if bm == 0 {
        return rtl_bitmap::BITMAP_NONE;
    }
    unsafe { rtl_bitmap::find_clear_bits_and_set(bm as *mut u8, count, hint) }
}
/// `ULONG RtlNumberOfSetBits(PRTL_BITMAP)`.
extern "win64" fn s_rtl_number_of_set_bits(bm: u64) -> u32 {
    if bm == 0 {
        return 0;
    }
    unsafe { rtl_bitmap::number_of_set_bits(bm as *const u8) }
}
/// `BOOLEAN RtlTestBit(PRTL_BITMAP, ULONG)`.
extern "win64" fn s_rtl_test_bit(bm: u64, i: u32) -> u8 {
    if bm != 0 && unsafe { rtl_bitmap::test_bit(bm as *const u8, i) } {
        1
    } else {
        0
    }
}
/// `VOID RtlSetBit(PRTL_BITMAP, ULONG)`.
extern "win64" fn s_rtl_set_bit(bm: u64, i: u32) {
    if bm != 0 {
        unsafe { rtl_bitmap::set_bit(bm as *mut u8, i) };
    }
}
/// `VOID RtlClearBit(PRTL_BITMAP, ULONG)`.
extern "win64" fn s_rtl_clear_bit(bm: u64, i: u32) {
    if bm != 0 {
        unsafe { rtl_bitmap::clear_bit(bm as *mut u8, i) };
    }
}
/// `VOID RtlSetBits(PRTL_BITMAP, ULONG StartingIndex, ULONG NumberToSet)`.
extern "win64" fn s_rtl_set_bits(bm: u64, start: u32, count: u32) {
    if bm != 0 {
        unsafe { rtl_bitmap::set_bits(bm as *mut u8, start, count) };
    }
}
/// `VOID RtlClearBits(PRTL_BITMAP, ULONG StartingIndex, ULONG NumberToClear)`.
extern "win64" fn s_rtl_clear_bits(bm: u64, start: u32, count: u32) {
    if bm != 0 {
        unsafe { rtl_bitmap::clear_bits(bm as *mut u8, start, count) };
    }
}
/// `BOOLEAN RtlAreBitsClear(PRTL_BITMAP, ULONG StartingIndex, ULONG Length)`.
extern "win64" fn s_rtl_are_bits_clear(bm: u64, start: u32, count: u32) -> u8 {
    if bm != 0 && unsafe { rtl_bitmap::are_bits_clear(bm as *const u8, start, count) } {
        1
    } else {
        0
    }
}

use nt_kernel_exec::rtl_atom;

/// Atom tables this component hands out (`gAtomTable` and per-window-station tables). Each is a
/// boxed [`rtl_atom::OwnedAtomTable`] whose box address is the opaque `PRTL_ATOM_TABLE`; the
/// table grows on demand up to the NT dynamic-atom limit (0xC000..=0xFFFF) while that handle
/// stays stable. A job's private table (JOB_OBJECT_UILIMIT_GLOBALATOMS) is owned by the job
/// policy store and resolved through it.
static mut ATOM_TABLES: Vec<u64> = Vec::new();
/// Initial slots per table; it grows when full.
const ATOM_TABLE_INITIAL_CAPACITY: usize = 256;

unsafe fn atom_table(handle: u64) -> Option<&'static mut rtl_atom::OwnedAtomTable> {
    if handle == 0 {
        return None;
    }
    if (&*core::ptr::addr_of!(ATOM_TABLES)).contains(&handle) {
        return Some(&mut *(handle as *mut rtl_atom::OwnedAtomTable));
    }
    win32_job_ui_policy().atom_table_for_handle(handle)
        .map(|table| &mut *(table as *mut rtl_atom::OwnedAtomTable))
}

fn trace_atom_add_refused(handle: u64, name: u64, status: u32) {
    static REFUSALS: AtomicU64 = AtomicU64::new(0);
    let refusal = REFUSALS.fetch_add(1, Ordering::Relaxed);
    if refusal >= 32 && !refusal.is_power_of_two() {
        return;
    }
    print_str(b"[win32k-atom] add refused status=0x");
    print_hex(status);
    print_str(b" table=");
    print_win32k_hex64(handle);
    if let Some(table) = unsafe { atom_table(handle) } {
        print_str(b" live/capacity=");
        print_u64(table.len() as u64);
        print_str(b"/");
        print_u64(table.capacity() as u64);
    }
    print_str(b" name-chars=");
    let chars = if name > 0xFFFF {
        unsafe { (0..=rtl_atom::NAME_CAP as u64).take_while(|k|
            read_unaligned((name + k * 2) as *const u16) != 0).count() as u64 }
    } else {
        0
    };
    print_u64(chars);
    print_str(b" refusals=");
    print_u64(refusal + 1);
    print_str(b"\n");
}

/// `NTSTATUS RtlCreateAtomTable(ULONG TableSize, PRTL_ATOM_TABLE* AtomTable)`. Allocate a
/// growable table and write its handle to `*AtomTable`. Idempotent if `*AtomTable` is already
/// set (matches ReactOS sdk/lib/rtl/atom.c). This populates win32k's `gAtomTable`
/// (session.c:20 `InitSessionImpl`).
extern "win64" fn s_rtl_create_atom_table(_size: u32, out_table: *mut u64) -> i32 {
    if out_table.is_null() {
        return rtl_atom::status::INVALID_PARAMETER as i32;
    }
    unsafe {
        if read_unaligned(out_table) != 0 {
            return rtl_atom::status::SUCCESS as i32; // already created
        }
        let tables = &mut *core::ptr::addr_of_mut!(ATOM_TABLES);
        if tables.try_reserve(1).is_err() {
            return rtl_atom::status::NO_MEMORY as i32;
        }
        let Some(table) = rtl_atom::OwnedAtomTable::with_capacity(ATOM_TABLE_INITIAL_CAPACITY) else {
            return rtl_atom::status::NO_MEMORY as i32;
        };
        let handle = alloc::boxed::Box::into_raw(alloc::boxed::Box::new(table)) as u64;
        tables.push(handle);
        write_unaligned(out_table, handle);
    }
    rtl_atom::status::SUCCESS as i32
}
/// `NTSTATUS RtlAddAtomToAtomTable(PRTL_ATOM_TABLE, PWSTR AtomName, PRTL_ATOM* Atom)`.
extern "win64" fn s_rtl_add_atom_to_atom_table(table: u64, name: u64, out: *mut u16) -> i32 {
    let status = unsafe {
        match atom_table(table) {
            Some(owned) => owned.add_raw(name as *const u16, out),
            // Integer atoms never touch a table; anything else needs a live one.
            None => rtl_atom::add(core::ptr::null_mut(), name as *const u16, out),
        }
    };
    if status != rtl_atom::status::SUCCESS {
        trace_atom_add_refused(table, name, status);
    }
    status as i32
}
/// `NTSTATUS RtlLookupAtomInAtomTable(PRTL_ATOM_TABLE, PWSTR AtomName, PRTL_ATOM* Atom)`.
extern "win64" fn s_rtl_lookup_atom_in_atom_table(table: u64, name: u64, out: *mut u16) -> i32 {
    unsafe {
        match atom_table(table) {
            Some(owned) => owned.lookup_raw(name as *const u16, out) as i32,
            None => rtl_atom::lookup(core::ptr::null(), name as *const u16, out) as i32,
        }
    }
}
/// `NTSTATUS RtlDeleteAtomFromAtomTable(PRTL_ATOM_TABLE, RTL_ATOM Atom)`.
extern "win64" fn s_rtl_delete_atom_from_atom_table(table: u64, atom: u32) -> i32 {
    unsafe {
        match atom_table(table) {
            Some(owned) => owned.delete(atom as u16) as i32,
            None => rtl_atom::delete(core::ptr::null_mut(), atom as u16) as i32,
        }
    }
}
/// `NTSTATUS RtlPinAtomInAtomTable(PRTL_ATOM_TABLE, RTL_ATOM Atom)`.
extern "win64" fn s_rtl_pin_atom_in_atom_table(table: u64, atom: u32) -> i32 {
    unsafe {
        match atom_table(table) {
            Some(owned) => owned.pin(atom as u16) as i32,
            None => rtl_atom::pin(core::ptr::null_mut(), atom as u16) as i32,
        }
    }
}
/// `NTSTATUS RtlQueryAtomInAtomTable(PRTL_ATOM_TABLE, RTL_ATOM, PULONG RefCount, PULONG PinCount,
/// PWSTR AtomName, PULONG NameLength)`.
extern "win64" fn s_rtl_query_atom_in_atom_table(
    table: u64,
    atom: u32,
    ref_count: *mut u32,
    pin_count: *mut u32,
    name: u64,
    name_len: *mut u32,
) -> i32 {
    unsafe {
        match atom_table(table) {
            Some(owned) => owned.query_raw(atom as u16, ref_count, pin_count,
                name as *mut u16, name_len) as i32,
            None => rtl_atom::query(core::ptr::null(), atom as u16, ref_count, pin_count,
                name as *mut u16, name_len) as i32,
        }
    }
}
/// `NTSTATUS RtlDestroyAtomTable(PRTL_ATOM_TABLE)`. Free a table this component created.
extern "win64" fn s_rtl_destroy_atom_table(table: u64) -> i32 {
    unsafe {
        let tables = &mut *core::ptr::addr_of_mut!(ATOM_TABLES);
        let Some(index) = tables.iter().position(|handle| *handle == table && table != 0) else {
            return rtl_atom::status::INVALID_PARAMETER as i32;
        };
        tables.swap_remove(index);
        drop(alloc::boxed::Box::from_raw(table as *mut rtl_atom::OwnedAtomTable));
    }
    rtl_atom::status::SUCCESS as i32
}

use nt_kernel_exec::win32k_lane_context::LaneCurrentIds;

static WIN32K_LANE_CURRENT_IDS: [LaneCurrentIds; WIN32K_LANE_CAPACITY + 1] =
    [const { LaneCurrentIds::new(MAX_PI as u64) }; WIN32K_LANE_CAPACITY + 1];

static WIN32K_LANE_CALLBACK_FLUSHES:
    [nt_user_callback::CallbackFlushLedger; WIN32K_LANE_CAPACITY + 1] =
    [const { nt_user_callback::CallbackFlushLedger::new() }; WIN32K_LANE_CAPACITY + 1];

fn current_lane_callback_flushes() -> &'static nt_user_callback::CallbackFlushLedger {
    let ordinal = WIN32K_PHYSICAL_KPCR_LAYOUT.ordinal(current_kpcr_va())
        .expect("current physical win32k KPCR must be registered");
    &WIN32K_LANE_CALLBACK_FLUSHES[ordinal]
}

fn current_lane_ids() -> &'static LaneCurrentIds {
    let kpcr = current_kpcr_va();
    let ordinal = WIN32K_PHYSICAL_KPCR_LAYOUT.ordinal(kpcr)
        .expect("current physical win32k KPCR must be registered");
    &WIN32K_LANE_CURRENT_IDS[ordinal]
}
const WIN32K_PROCESS_CTX_INITIAL_CAP: u64 = 8;
const WIN32K_THREAD_CTX_INITIAL_CAP: u64 = 64;
#[derive(Clone, Copy)]
struct Win32kProcessContextRecord {
    pid: u64,
    pi: u64,
    generation: u64,
    eprocess: u64,
    w32process: u64,
    terminating: u64,
    token_authentication_id: u64,
    primary_token: u64,
    token_references: nt_object_manager::win32k_ob::OwnedObjectReferenceCounts,
}

#[derive(Clone, Copy)]
struct Win32kThreadContextRecord {
    tid: u64,
    pid: u64,
    pi: u64,
    generation: u64,
    teb: u64,
    callout_teb: u64,
    ethread: u64,
    w32thread: u64,
}

static WIN32K_PROCESS_CTX_PTR: AtomicU64 = AtomicU64::new(0);
static WIN32K_PROCESS_CTX_LEN: AtomicU64 = AtomicU64::new(0);
static WIN32K_PROCESS_CTX_CAP: AtomicU64 = AtomicU64::new(0);
static WIN32K_PROCESS_CTX_GROWTHS: AtomicU64 = AtomicU64::new(0);
static WIN32K_PROCESS_CTX_ALLOC_FAILURES: AtomicU64 = AtomicU64::new(0);
static WIN32K_THREAD_CTX_PTR: AtomicU64 = AtomicU64::new(0);
static WIN32K_THREAD_CTX_LEN: AtomicU64 = AtomicU64::new(0);
static WIN32K_THREAD_CTX_CAP: AtomicU64 = AtomicU64::new(0);
static WIN32K_THREAD_CTX_GROWTHS: AtomicU64 = AtomicU64::new(0);
static WIN32K_THREAD_CTX_ALLOC_FAILURES: AtomicU64 = AtomicU64::new(0);
// Context dispatch and callback resume are continuation-serialized through the single win32k
// component. Release publication therefore forms the quiescent boundary for replacing table
// backing. A future multi-worker provider must add an explicit read-side lifetime protocol.
static WIN32K_CONTEXT_TOKEN_ALLOCATIONS: AtomicU64 = AtomicU64::new(0);
static WIN32K_CONTEXT_TOKEN_FREES: AtomicU64 = AtomicU64::new(0);
static WIN32K_CONTEXT_CALLOUT_TEB_ALLOCATIONS: AtomicU64 = AtomicU64::new(0);
static WIN32K_CONTEXT_CALLOUT_TEB_FREES: AtomicU64 = AtomicU64::new(0);
static WIN32K_CONTEXT_BACKING_FREES: AtomicU64 = AtomicU64::new(0);
static WIN32K_CONTEXT_TOKEN_HANDLE_RELEASES: AtomicU64 = AtomicU64::new(0);
static WIN32K_CONTEXT_RETIREMENT_FAILURES: AtomicU64 = AtomicU64::new(0);
static WIN32K_TOKEN_HANDLE_SLOTS_PTR: AtomicU64 = AtomicU64::new(0);
static WIN32K_TOKEN_HANDLE_LEN: AtomicU64 = AtomicU64::new(0);
static WIN32K_TOKEN_HANDLE_CAPACITY: AtomicU64 = AtomicU64::new(0);
static WIN32K_CLIENT_PROCESS_CALLOUTS: AtomicU64 = AtomicU64::new(0);
static WIN32K_CLIENT_THREAD_CALLOUTS: AtomicU64 = AtomicU64::new(0);
static WIN32K_CLIENT_CONTEXT_TRACES: AtomicU64 = AtomicU64::new(0);
static WIN32K_PS_TEB_SELECTION_TRACES: AtomicU64 = AtomicU64::new(0);
static WIN32K_CALLBACK_RESUME_CONTEXT_RESTORES: AtomicU64 = AtomicU64::new(0);
static WIN32K_CALLBACK_RESUME_CONTEXT_FAILURES: AtomicU64 = AtomicU64::new(0);
static WIN32K_WINDOW_DESTROY_CONTEXT_TRACES: AtomicU64 = AtomicU64::new(0);
static WIN32K_CLIENT_TOKEN_CONTEXT_FAILURES: AtomicU64 = AtomicU64::new(0);
static WIN32K_PRIMARY_TOKEN_REFERENCE_FAILURES: AtomicU64 = AtomicU64::new(0);
static WIN32K_CLIENT_SYSTEM_FONT_SEEDS: AtomicU64 = AtomicU64::new(0);
static WIN32K_CLIENT_SYSTEM_FONT_SUCCESSES: AtomicU64 = AtomicU64::new(0);
static WIN32K_CLIENT_SYSTEM_FONT_FAILURES: AtomicU64 = AtomicU64::new(0);
static WIN32K_TICK_COUNT: AtomicU64 = AtomicU64::new(1);

/// Current process identity for the explicitly selected initialization or hosted caller.
extern "win64" fn s_current_process_id() -> u64 {
    current_lane_ids().process_id.load(Ordering::Relaxed)
}

/// Thread ownership does not change when its APC environment attaches to another process.
extern "win64" fn s_current_thread_process_id() -> u64 {
    unsafe {
        let thread = current_ethread();
        if thread == 0 {
            crate::provider_bugcheck::report(0xc4, [0x5053434944, thread, 0, 1]);
        }
        read_volatile((thread + nt_kernel_abi::ps_hosted_x64::ETHREAD_CLIENT_ID_PROCESS as u64)
            as *const u64)
    }
}

unsafe fn zero_region(base: u64, size: u64) {
    let mut offset = 0u64;
    while offset < size {
        write_volatile((base + offset) as *mut u64, 0);
        offset += 8;
    }
}

unsafe fn current_client_index() -> usize {
    let pi = current_lane_ids().client_pi.load(Ordering::Relaxed) as usize;
    assert!(pi < MAX_PI, "a hosted client is required for this win32k operation");
    pi
}

unsafe fn checked_client_index(pi: u64) -> Option<usize> {
    let pi = pi as usize;
    (pi < MAX_PI).then_some(pi)
}

unsafe fn allocate_kernel_object_body(size: u64) -> u64 {
    let body = pool_alloc(size);
    if body != 0 {
        zero_region(body, size);
    }
    body
}

unsafe fn process_ctx_record_ptr(base: u64, index: usize) -> *mut Win32kProcessContextRecord {
    (base + index as u64 * core::mem::size_of::<Win32kProcessContextRecord>() as u64)
        as *mut Win32kProcessContextRecord
}

unsafe fn thread_ctx_record_ptr(base: u64, index: usize) -> *mut Win32kThreadContextRecord {
    (base + index as u64 * core::mem::size_of::<Win32kThreadContextRecord>() as u64)
        as *mut Win32kThreadContextRecord
}

unsafe fn process_ctx_len() -> usize {
    WIN32K_PROCESS_CTX_LEN.load(Ordering::Acquire) as usize
}

unsafe fn thread_ctx_len() -> usize {
    WIN32K_THREAD_CTX_LEN.load(Ordering::Acquire) as usize
}

unsafe fn process_ctx_index_valid(index: usize) -> bool {
    index < process_ctx_len()
}

unsafe fn thread_ctx_index_valid(index: usize) -> bool {
    index < thread_ctx_len()
}

unsafe fn process_ctx_ptr(index: usize) -> Option<*mut Win32kProcessContextRecord> {
    if !process_ctx_index_valid(index) {
        return None;
    }
    let base = WIN32K_PROCESS_CTX_PTR.load(Ordering::Acquire);
    (base != 0).then_some(process_ctx_record_ptr(base, index))
}

unsafe fn process_ctx_token_references(
    index: usize,
) -> Option<nt_object_manager::win32k_ob::OwnedObjectReferenceCounts> {
    process_ctx_ptr(index)
        .map(|ptr| read_volatile(core::ptr::addr_of!((*ptr).token_references)))
}

unsafe fn set_process_ctx_token_references(
    index: usize,
    references: nt_object_manager::win32k_ob::OwnedObjectReferenceCounts,
) {
    if let Some(ptr) = process_ctx_ptr(index) {
        write_volatile(
            core::ptr::addr_of_mut!((*ptr).token_references),
            references,
        );
    }
}

unsafe fn thread_ctx_ptr(index: usize) -> Option<*mut Win32kThreadContextRecord> {
    if !thread_ctx_index_valid(index) {
        return None;
    }
    let base = WIN32K_THREAD_CTX_PTR.load(Ordering::Acquire);
    (base != 0).then_some(thread_ctx_record_ptr(base, index))
}

macro_rules! process_ctx_getter {
    ($name:ident, $field:ident) => {
        unsafe fn $name(index: usize) -> u64 {
            process_ctx_ptr(index)
                .map(|ptr| read_volatile(core::ptr::addr_of!((*ptr).$field)))
                .unwrap_or(0)
        }
    };
}

macro_rules! process_ctx_setter {
    ($name:ident, $field:ident) => {
        unsafe fn $name(index: usize, value: u64) {
            if let Some(ptr) = process_ctx_ptr(index) {
                write_volatile(core::ptr::addr_of_mut!((*ptr).$field), value);
            }
        }
    };
}

macro_rules! thread_ctx_getter {
    ($name:ident, $field:ident) => {
        unsafe fn $name(index: usize) -> u64 {
            thread_ctx_ptr(index)
                .map(|ptr| read_volatile(core::ptr::addr_of!((*ptr).$field)))
                .unwrap_or(0)
        }
    };
}

macro_rules! thread_ctx_setter {
    ($name:ident, $field:ident) => {
        unsafe fn $name(index: usize, value: u64) {
            if let Some(ptr) = thread_ctx_ptr(index) {
                write_volatile(core::ptr::addr_of_mut!((*ptr).$field), value);
            }
        }
    };
}

process_ctx_getter!(process_ctx_pid, pid);
process_ctx_getter!(process_ctx_pi, pi);
process_ctx_getter!(process_ctx_generation, generation);
process_ctx_getter!(process_ctx_eprocess, eprocess);
process_ctx_getter!(process_ctx_w32process, w32process);
process_ctx_getter!(process_ctx_terminating, terminating);
process_ctx_getter!(process_ctx_token_authentication_id, token_authentication_id);
process_ctx_getter!(process_ctx_primary_token, primary_token);
process_ctx_setter!(set_process_ctx_pid, pid);
process_ctx_setter!(set_process_ctx_pi, pi);
process_ctx_setter!(set_process_ctx_generation, generation);
process_ctx_setter!(set_process_ctx_eprocess, eprocess);
process_ctx_setter!(set_process_ctx_w32process, w32process);
process_ctx_setter!(set_process_ctx_terminating, terminating);
process_ctx_setter!(
    set_process_ctx_token_authentication_id,
    token_authentication_id
);
process_ctx_setter!(set_process_ctx_primary_token, primary_token);

thread_ctx_getter!(thread_ctx_tid, tid);
thread_ctx_getter!(thread_ctx_pid, pid);
thread_ctx_getter!(thread_ctx_pi, pi);
thread_ctx_getter!(thread_ctx_generation, generation);
thread_ctx_getter!(thread_ctx_teb, teb);
thread_ctx_getter!(thread_ctx_callout_teb, callout_teb);
thread_ctx_getter!(thread_ctx_ethread, ethread);
thread_ctx_getter!(thread_ctx_w32thread, w32thread);
thread_ctx_setter!(set_thread_ctx_pid, pid);
thread_ctx_setter!(set_thread_ctx_pi, pi);
thread_ctx_setter!(set_thread_ctx_generation, generation);
thread_ctx_setter!(set_thread_ctx_teb, teb);
thread_ctx_setter!(set_thread_ctx_callout_teb, callout_teb);
thread_ctx_setter!(set_thread_ctx_ethread, ethread);
thread_ctx_setter!(set_thread_ctx_w32thread, w32thread);

unsafe fn provider_allocation_has_capacity(pointer: u64, required: u64) -> bool {
    pointer != 0
        && provider_pool_allocation_capacity(pointer).is_some_and(|capacity| capacity >= required)
}

/// Return whether `pointer` is provider-owned storage. Pointers outside the provider arena are
/// borrowed native objects; pointers inside it must name an exact live allocation of sufficient
/// size, otherwise the ownership boundary is corrupt and finalization must fail closed.
unsafe fn provider_storage_owned(pointer: u64, required: u64) -> Result<bool, ()> {
    if !provider_pool_contains(pointer) {
        return Ok(false);
    }
    provider_pool_allocation_capacity(pointer)
        .filter(|&capacity| capacity >= required)
        .map(|_| true)
        .ok_or(())
}

unsafe fn release_replaced_context_backing(pointer: u64) {
    if pointer == 0 {
        return;
    }
    if provider_pool_free(pointer) {
        WIN32K_CONTEXT_BACKING_FREES.fetch_add(1, Ordering::Relaxed);
    } else {
        WIN32K_CONTEXT_RETIREMENT_FAILURES.fetch_add(1, Ordering::Relaxed);
        print_str(b"[win32k-context] ERROR: replacement backing release failed pointer=0x");
        print_win32k_hex64(pointer);
        print_str(b"\n");
    }
}

unsafe fn ensure_process_ctx_capacity(required: u64) -> bool {
    let cap = WIN32K_PROCESS_CTX_CAP.load(Ordering::Relaxed);
    if cap >= required {
        return true;
    }
    let mut new_cap = if cap == 0 {
        WIN32K_PROCESS_CTX_INITIAL_CAP
    } else {
        cap.saturating_mul(2)
    };
    while new_cap < required {
        let next = new_cap.saturating_mul(2);
        if next <= new_cap {
            return false;
        }
        new_cap = next;
    }
    let Some(bytes) =
        (core::mem::size_of::<Win32kProcessContextRecord>() as u64).checked_mul(new_cap)
    else {
        return false;
    };
    let old_base = WIN32K_PROCESS_CTX_PTR.load(Ordering::Relaxed);
    let old_bytes = (core::mem::size_of::<Win32kProcessContextRecord>() as u64)
        .checked_mul(cap)
        .unwrap_or(u64::MAX);
    if old_base != 0 && !provider_allocation_has_capacity(old_base, old_bytes) {
        return false;
    }
    let new_base = pool_alloc(bytes);
    if new_base == 0 {
        return false;
    }
    let len = WIN32K_PROCESS_CTX_LEN.load(Ordering::Relaxed) as usize;
    if old_base != 0 {
        for index in 0..len {
            let record = read_volatile(process_ctx_record_ptr(old_base, index));
            write_volatile(process_ctx_record_ptr(new_base, index), record);
        }
    }
    WIN32K_PROCESS_CTX_PTR.store(new_base, Ordering::Release);
    WIN32K_PROCESS_CTX_CAP.store(new_cap, Ordering::Relaxed);
    WIN32K_PROCESS_CTX_GROWTHS.fetch_add(1, Ordering::Relaxed);
    release_replaced_context_backing(old_base);
    true
}

unsafe fn ensure_thread_ctx_capacity(required: u64) -> bool {
    let cap = WIN32K_THREAD_CTX_CAP.load(Ordering::Relaxed);
    if cap >= required {
        return true;
    }
    let mut new_cap = if cap == 0 {
        WIN32K_THREAD_CTX_INITIAL_CAP
    } else {
        cap.saturating_mul(2)
    };
    while new_cap < required {
        let next = new_cap.saturating_mul(2);
        if next <= new_cap {
            return false;
        }
        new_cap = next;
    }
    let Some(bytes) =
        (core::mem::size_of::<Win32kThreadContextRecord>() as u64).checked_mul(new_cap)
    else {
        return false;
    };
    let old_base = WIN32K_THREAD_CTX_PTR.load(Ordering::Relaxed);
    let old_bytes = (core::mem::size_of::<Win32kThreadContextRecord>() as u64)
        .checked_mul(cap)
        .unwrap_or(u64::MAX);
    if old_base != 0 && !provider_allocation_has_capacity(old_base, old_bytes) {
        return false;
    }
    let new_base = pool_alloc(bytes);
    if new_base == 0 {
        return false;
    }
    let len = WIN32K_THREAD_CTX_LEN.load(Ordering::Relaxed) as usize;
    if old_base != 0 {
        for index in 0..len {
            let record = read_volatile(thread_ctx_record_ptr(old_base, index));
            write_volatile(thread_ctx_record_ptr(new_base, index), record);
        }
    }
    WIN32K_THREAD_CTX_PTR.store(new_base, Ordering::Release);
    WIN32K_THREAD_CTX_CAP.store(new_cap, Ordering::Relaxed);
    WIN32K_THREAD_CTX_GROWTHS.fetch_add(1, Ordering::Relaxed);
    release_replaced_context_backing(old_base);
    true
}

unsafe fn reserve_process_ctx_record() -> Option<usize> {
    for index in 0..process_ctx_len() {
        if process_ctx_pid(index) == 0 {
            return Some(index);
        }
    }
    let len = WIN32K_PROCESS_CTX_LEN.load(Ordering::Relaxed);
    let required = len.checked_add(1)?;
    if !ensure_process_ctx_capacity(required) {
        let n = WIN32K_PROCESS_CTX_ALLOC_FAILURES.fetch_add(1, Ordering::Relaxed);
        if n < 16 {
            print_str(b"[win32k-context] ERROR: process context table allocation failed required=");
            print_u64(required);
            print_str(b"\n");
        }
        return None;
    }
    let base = WIN32K_PROCESS_CTX_PTR.load(Ordering::Relaxed);
    if base == 0 {
        return None;
    }
    Some(len as usize)
}

unsafe fn commit_process_ctx_record(index: usize, record: Win32kProcessContextRecord) {
    let base = WIN32K_PROCESS_CTX_PTR.load(Ordering::Relaxed);
    if base == 0 {
        return;
    }
    write_volatile(process_ctx_record_ptr(base, index), record);
    let len = WIN32K_PROCESS_CTX_LEN.load(Ordering::Relaxed);
    if index as u64 == len {
        WIN32K_PROCESS_CTX_LEN.store(len + 1, Ordering::Release);
    }
}

unsafe fn reserve_thread_ctx_record() -> Option<usize> {
    for index in 0..thread_ctx_len() {
        if thread_ctx_tid(index) == 0 {
            return Some(index);
        }
    }
    let len = WIN32K_THREAD_CTX_LEN.load(Ordering::Relaxed);
    let required = len.checked_add(1)?;
    if !ensure_thread_ctx_capacity(required) {
        let n = WIN32K_THREAD_CTX_ALLOC_FAILURES.fetch_add(1, Ordering::Relaxed);
        if n < 16 {
            print_str(b"[win32k-context] ERROR: thread context table allocation failed required=");
            print_u64(required);
            print_str(b"\n");
        }
        return None;
    }
    let base = WIN32K_THREAD_CTX_PTR.load(Ordering::Relaxed);
    if base == 0 {
        return None;
    }
    Some(len as usize)
}

unsafe fn commit_thread_ctx_record(index: usize, record: Win32kThreadContextRecord) {
    let base = WIN32K_THREAD_CTX_PTR.load(Ordering::Relaxed);
    if base == 0 {
        return;
    }
    write_volatile(thread_ctx_record_ptr(base, index), record);
    let len = WIN32K_THREAD_CTX_LEN.load(Ordering::Relaxed);
    if index as u64 == len {
        WIN32K_THREAD_CTX_LEN.store(len + 1, Ordering::Release);
    }
}

unsafe fn note_context_retirement_failure(kind: &[u8], identity: u64) -> bool {
    let count = WIN32K_CONTEXT_RETIREMENT_FAILURES.fetch_add(1, Ordering::Relaxed);
    if count < 16 {
        print_str(b"[win32k-context] ERROR: ");
        print_str(kind);
        print_str(b" retirement rejected identity=");
        print_u64(identity);
        print_str(b"\n");
    }
    false
}

unsafe fn finalize_thread_ctx_record(index: usize) -> bool {
    let Some(ptr) = thread_ctx_ptr(index) else {
        return note_context_retirement_failure(b"thread", index as u64);
    };
    let record = read_volatile(ptr);
    if record.tid == 0 {
        return true;
    }
    if record.ethread == 0
        || record.w32thread != 0
        || read_volatile((record.ethread + KTHREAD_WIN32THREAD_OFF) as *const u64) != 0
    {
        return note_context_retirement_failure(b"thread", record.tid);
    }

    let owns_callout_teb = if record.callout_teb == 0 {
        false
    } else {
        match provider_storage_owned(record.callout_teb, 0x1000) {
            Ok(true) => true,
            Ok(false) | Err(()) => {
                return note_context_retirement_failure(b"thread-teb-storage", record.tid)
            }
        }
    };

    let mut owned = [(0u64, 0u64); 1];
    let mut owned_len = 0usize;
    if owns_callout_teb {
        owned[owned_len] = (record.callout_teb, 0x1000);
        owned_len += 1;
    }
    let retirement = if owned_len == 0 {
        None
    } else {
        let Some(retirement) = reserve_provider_pool_owned(&owned[..owned_len]) else {
            return note_context_retirement_failure(b"thread-owned-storage", record.tid);
        };
        Some(retirement)
    };

    if read_volatile((current_kpcr_va() + 0x30) as *const u64) == record.callout_teb
        || read_volatile((current_kpcr_va() + 0x30) as *const u64) == record.teb
    {
        write_volatile((current_kpcr_va() + 0x30) as *mut u64, current_kpcr_va());
    }
    if read_volatile((current_kpcr_va() + 0x188) as *const u64) == record.ethread {
        write_volatile((current_kpcr_va() + 0x188) as *mut u64, 0);
    }
    if current_lane_ids().client_pi.load(Ordering::Relaxed) == record.pi
        && current_lane_ids().thread_id.load(Ordering::Relaxed) == record.tid
    {
        current_lane_ids().thread_id.store(0, Ordering::Relaxed);
        write_volatile(current_w32thread_slot() as *mut u64, 0);
    }
    let shared = WIN32K_SHARED_VADDR;
    if read_volatile((shared + SH_CTX_ETHREAD) as *const u64) == record.ethread {
        write_volatile((shared + SH_CTX_THREAD_ID) as *mut u64, 0);
        write_volatile((shared + SH_CTX_ETHREAD) as *mut u64, 0);
        write_volatile((shared + SH_CTX_W32THREAD) as *mut u64, 0);
    }

    if let Some(retirement) = retirement {
        if !release_reserved_provider_pool(retirement, None) {
            return note_context_retirement_failure(b"thread-owned-storage-free", record.tid);
        }
    }
    if owns_callout_teb {
        WIN32K_CONTEXT_CALLOUT_TEB_FREES.fetch_add(1, Ordering::Relaxed);
    }
    write_volatile(
        ptr,
        Win32kThreadContextRecord {
            tid: 0,
            pid: 0,
            pi: 0,
            generation: 0,
            teb: 0,
            callout_teb: 0,
            ethread: 0,
            w32thread: 0,
        },
    );
    true
}

unsafe fn finalize_process_ctx_record(index: usize) -> bool {
    let Some(ptr) = process_ctx_ptr(index) else {
        return note_context_retirement_failure(b"process", index as u64);
    };
    let record = read_volatile(ptr);
    if record.pid == 0 {
        return true;
    }
    if record.eprocess == 0
        || record.w32process != 0
        || read_volatile((record.eprocess + EPROCESS_WIN32PROCESS_OFF) as *const u64) != 0
        || (0..thread_ctx_len()).any(|thread| thread_ctx_pid(thread) == record.pid)
        || !record.token_references.can_finalize()
    {
        return note_context_retirement_failure(b"process", record.pid);
    }

    let owns_primary_token = if record.primary_token == 0 {
        false
    } else {
        match provider_storage_owned(record.primary_token, WIN32K_PRIMARY_TOKEN_BYTES) {
            Ok(true) => true,
            Ok(false) | Err(()) => {
                return note_context_retirement_failure(b"process-token-storage", record.pid)
            }
        }
    };

    let mut owned = [(0u64, 0u64); 1];
    let mut owned_len = 0usize;
    if owns_primary_token {
        owned[owned_len] = (record.primary_token, WIN32K_PRIMARY_TOKEN_BYTES);
        owned_len += 1;
    }
    let retirement = if owned_len == 0 {
        None
    } else {
        let Some(retirement) = reserve_provider_pool_owned(&owned[..owned_len]) else {
            return note_context_retirement_failure(b"process-owned-storage", record.pid);
        };
        Some(retirement)
    };

    if read_volatile((current_kpcr_va() + 0x60) as *const u64) == record.eprocess {
        write_volatile((current_kpcr_va() + 0x60) as *mut u64, 0);
    }
    if current_lane_ids().client_pi.load(Ordering::Relaxed) == record.pi
        && current_lane_ids().process_id.load(Ordering::Relaxed) == record.pid
    {
        current_lane_ids().client_pi.store(MAX_PI as u64, Ordering::Relaxed);
        current_lane_ids().process_id.store(0, Ordering::Relaxed);
        current_lane_ids().thread_id.store(0, Ordering::Relaxed);
        write_volatile(current_w32process_slot() as *mut u64, 0);
        write_volatile(current_w32thread_slot() as *mut u64, 0);
    }
    let shared = WIN32K_SHARED_VADDR;
    if read_volatile((shared + SH_CTX_EPROCESS) as *const u64) == record.eprocess {
        write_volatile((shared + SH_CTX_PROCESS_ID) as *mut u64, 0);
        write_volatile((shared + SH_CTX_THREAD_ID) as *mut u64, 0);
        write_volatile((shared + SH_CTX_EPROCESS) as *mut u64, 0);
        write_volatile((shared + SH_CTX_ETHREAD) as *mut u64, 0);
        write_volatile((shared + SH_CTX_W32PROCESS) as *mut u64, 0);
        write_volatile((shared + SH_CTX_W32THREAD) as *mut u64, 0);
    }

    if let Some(retirement) = retirement {
        if !release_reserved_provider_pool(retirement, None) {
            return note_context_retirement_failure(b"process-owned-storage-free", record.pid);
        }
    }
    if owns_primary_token {
        WIN32K_CONTEXT_TOKEN_FREES.fetch_add(1, Ordering::Relaxed);
    }
    write_volatile(
        ptr,
        Win32kProcessContextRecord {
            pid: 0,
            pi: 0,
            generation: 0,
            eprocess: 0,
            w32process: 0,
            terminating: 0,
            token_authentication_id: 0,
            primary_token: 0,
            token_references:
                nt_object_manager::win32k_ob::OwnedObjectReferenceCounts::new(),
        },
    );
    true
}

unsafe fn process_context_object_matches_or_empty(index: usize, supplied: u64) -> bool {
    let existing = process_ctx_eprocess(index);
    supplied != 0 && (existing == 0 || existing == supplied)
}

unsafe fn thread_context_object_matches_or_empty(index: usize, supplied: u64) -> bool {
    let existing = thread_ctx_ethread(index);
    supplied != 0 && (existing == 0 || existing == supplied)
}

pub(crate) fn win32k_context_store_stats() -> (u64, u64, u64, u64, u64, u64, u64, u64) {
    (
        WIN32K_PROCESS_CTX_LEN.load(Ordering::Relaxed),
        WIN32K_PROCESS_CTX_CAP.load(Ordering::Relaxed),
        WIN32K_PROCESS_CTX_GROWTHS.load(Ordering::Relaxed),
        WIN32K_PROCESS_CTX_ALLOC_FAILURES.load(Ordering::Relaxed),
        WIN32K_THREAD_CTX_LEN.load(Ordering::Relaxed),
        WIN32K_THREAD_CTX_CAP.load(Ordering::Relaxed),
        WIN32K_THREAD_CTX_GROWTHS.load(Ordering::Relaxed),
        WIN32K_THREAD_CTX_ALLOC_FAILURES.load(Ordering::Relaxed),
    )
}

#[derive(Clone, Copy, Default)]
pub(crate) struct Win32kContextLifetimeCensus {
    pub process_rows_live: u64,
    pub thread_rows_live: u64,
    pub token_allocations: u64,
    pub token_frees: u64,
    pub token_pointer_references: u64,
    pub token_handle_references: u64,
    pub callout_teb_allocations: u64,
    pub callout_teb_frees: u64,
    pub backing_frees: u64,
    pub token_handle_releases: u64,
    pub retirement_failures: u64,
}

pub(crate) fn win32k_context_lifetime_census() -> Win32kContextLifetimeCensus {
    unsafe {
        let process_rows_live = (0..process_ctx_len())
            .filter(|&index| process_ctx_pid(index) != 0)
            .count() as u64;
        let thread_rows_live = (0..thread_ctx_len())
            .filter(|&index| thread_ctx_tid(index) != 0)
            .count() as u64;
        let (token_pointer_references, token_handle_references) = (0..process_ctx_len())
            .filter_map(|index| process_ctx_token_references(index))
            .fold((0u64, 0u64), |(pointers, handles), references| {
                (
                    pointers.saturating_add(u64::from(
                        references.pointer_count().saturating_sub(1),
                    )),
                    handles.saturating_add(u64::from(references.handle_count())),
                )
            });
        Win32kContextLifetimeCensus {
            process_rows_live,
            thread_rows_live,
            token_allocations: WIN32K_CONTEXT_TOKEN_ALLOCATIONS.load(Ordering::Relaxed),
            token_frees: WIN32K_CONTEXT_TOKEN_FREES.load(Ordering::Relaxed),
            token_pointer_references,
            token_handle_references,
            callout_teb_allocations: WIN32K_CONTEXT_CALLOUT_TEB_ALLOCATIONS.load(Ordering::Relaxed),
            callout_teb_frees: WIN32K_CONTEXT_CALLOUT_TEB_FREES.load(Ordering::Relaxed),
            backing_frees: WIN32K_CONTEXT_BACKING_FREES.load(Ordering::Relaxed),
            token_handle_releases: WIN32K_CONTEXT_TOKEN_HANDLE_RELEASES.load(Ordering::Relaxed),
            retirement_failures: WIN32K_CONTEXT_RETIREMENT_FAILURES.load(Ordering::Relaxed),
        }
    }
}

unsafe fn process_context_index_for_pid(pid: u64) -> Option<usize> {
    if pid == 0 {
        return None;
    }
    for index in 0..process_ctx_len() {
        if process_ctx_pid(index) == pid {
            return Some(index);
        }
    }
    None
}

unsafe fn process_context_index_for_eprocess(process: u64) -> Option<usize> {
    if process == 0 {
        return None;
    }
    for index in 0..process_ctx_len() {
        if process_ctx_eprocess(index) == process {
            return Some(index);
        }
    }
    None
}

unsafe fn current_process_context_index() -> Option<usize> {
    process_context_index_for_pid(current_lane_ids().process_id.load(Ordering::Relaxed))
}

unsafe fn thread_context_index_for_tid(tid: u64) -> Option<usize> {
    if tid == 0 {
        return None;
    }
    for index in 0..thread_ctx_len() {
        if thread_ctx_tid(index) == tid {
            return Some(index);
        }
    }
    None
}

unsafe fn thread_context_index_for_ethread(thread: u64) -> Option<usize> {
    if thread == 0 {
        return None;
    }
    for index in 0..thread_ctx_len() {
        if thread_ctx_ethread(index) == thread {
            return Some(index);
        }
    }
    None
}

unsafe fn thread_context_index_for_w32thread(thread: u64) -> Option<usize> {
    if thread == 0 {
        return None;
    }
    for index in 0..thread_ctx_len() {
        if thread_ctx_w32thread(index) == thread {
            return Some(index);
        }
    }
    None
}

unsafe fn current_thread_context_index() -> Option<usize> {
    thread_context_index_for_tid(current_lane_ids().thread_id.load(Ordering::Relaxed))
}

unsafe fn current_eprocess() -> u64 {
    read_volatile((current_kpcr_va() + 0x60) as *const u64)
}

unsafe fn current_ethread() -> u64 {
    read_volatile((current_kpcr_va() + 0x188) as *const u64)
}

/// `KPCR.Self` is selected by this physical lane's GS base. The primary lane and every worker
/// initialize this field before entering native win32k; reading it avoids a shared current-thread
/// cell when two provider lanes execute in the same VSpace.
#[inline]
fn current_kpcr_va() -> u64 {
    let base: u64;
    unsafe {
        core::arch::asm!("mov {}, gs:[0x18]", out(reg) base, options(nostack, preserves_flags));
    }
    assert!(WIN32K_PHYSICAL_KPCR_LAYOUT.ordinal(base).is_some());
    base
}

unsafe fn current_w32process() -> u64 {
    let eprocess = current_eprocess();
    if eprocess == 0 {
        return 0;
    }
    let field = read_volatile((eprocess + EPROCESS_WIN32PROCESS_OFF) as *const u64);
    if let Some(index) = process_context_index_for_eprocess(eprocess) {
        if field != 0 {
            if process_ctx_w32process(index) == 0 {
                set_process_ctx_w32process(index, field);
            }
            return field;
        }
        return process_ctx_w32process(index);
    }
    field
}

unsafe fn current_w32thread() -> u64 {
    current_thread_context_index()
        .map(|index| thread_ctx_w32thread(index))
        .unwrap_or(0)
}

static mut WIN32K_EXECUTIVE_RESOURCES: Option<
    nt_kernel_exec::executive_sync::ExecutiveResourceStore,
> = None;

fn executive_resources_mut() -> &'static mut nt_kernel_exec::executive_sync::ExecutiveResourceStore
{
    unsafe {
        let slot = &mut *core::ptr::addr_of_mut!(WIN32K_EXECUTIVE_RESOURCES);
        if slot.is_none() {
            *slot = Some(nt_kernel_exec::executive_sync::ExecutiveResourceStore::new());
        }
        slot.as_mut().expect("initialized above")
    }
}

#[cold]
fn reject_executive_sync(
    operation: &'static [u8],
    error: nt_kernel_exec::executive_sync::ExecutiveSyncError,
) -> ! {
    print_str(b"[win32k-sync] ERROR: ");
    print_str(operation);
    print_str(b" rejected, reason=0x");
    print_hex(error as u32);
    print_str(b"\n");
    panic!("win32k executive synchronization contract violated")
}

#[cold]
fn reject_resource_sync(
    operation: &'static [u8],
    error: nt_kernel_exec::executive_sync::ExecutiveSyncError,
    resource: u64,
    thread: u64,
) -> ! {
    print_str(b"[win32k-sync] resource=0x");
    print_win32k_hex64(resource);
    print_str(b" current-thread=0x");
    print_win32k_hex64(thread);
    if let Some(snapshot) = executive_resources_mut().ownership_snapshot(resource) {
        print_str(b" store-mode=");
        print_str(if snapshot.exclusive {
            b"exclusive" as &[u8]
        } else {
            b"shared"
        });
        print_str(b" store-owners=");
        print_u64(snapshot.owner_count as u64);
        for (owner, recursion) in snapshot.owners.iter().take(snapshot.owner_count.min(4)) {
            print_str(b" [");
            print_win32k_hex64(*owner);
            print_str(b"/");
            print_u64(*recursion as u64);
            print_str(b"]");
        }
    } else {
        print_str(b" store=unregistered");
    }
    if resource != 0 && resource & 7 == 0 {
        unsafe {
            let active_count = read_unaligned(
                (resource + nt_kernel_exec::executive_sync::eresource_layout::ACTIVE_COUNT as u64)
                    as *const i16,
            );
            let flags = read_unaligned(
                (resource + nt_kernel_exec::executive_sync::eresource_layout::FLAG as u64)
                    as *const u16,
            );
            let owner = read_unaligned(
                (resource + nt_kernel_exec::executive_sync::eresource_layout::OWNER_ENTRY as u64)
                    as *const u64,
            );
            let recursion = read_unaligned(
                (resource
                    + nt_kernel_exec::executive_sync::eresource_layout::OWNER_ENTRY as u64
                    + nt_kernel_exec::executive_sync::owner_entry_layout::OWNER_COUNT_OR_TABLE_SIZE
                        as u64) as *const u32,
            );
            let active_entries = read_unaligned(
                (resource + nt_kernel_exec::executive_sync::eresource_layout::ACTIVE_ENTRIES as u64)
                    as *const u32,
            );
            print_str(b" native-owner=0x");
            print_win32k_hex64(owner);
            print_str(b" recursion=");
            print_u64(recursion as u64);
            print_str(b" active=");
            print_u64(active_count as u16 as u64);
            print_str(b" entries=");
            print_u64(active_entries as u64);
            print_str(b" flags=0x");
            print_hex(flags as u32);
        }
    }
    print_str(b"\n");
    reject_executive_sync(operation, error)
}

#[cold]
fn reject_fast_mutex_sync(
    operation: &'static [u8],
    error: nt_kernel_exec::executive_sync::ExecutiveSyncError,
    mutex: u64,
    thread: u64,
) -> ! {
    print_str(b"[win32k-sync] fast-mutex=0x");
    print_win32k_hex64(mutex);
    print_str(b" current-thread=0x");
    print_win32k_hex64(thread);
    if mutex != 0 && mutex & 7 == 0 {
        unsafe {
            let count = read_unaligned(
                (mutex + nt_kernel_exec::executive_sync::fast_mutex_layout::COUNT as u64)
                    as *const i32,
            );
            let owner = read_unaligned(
                (mutex + nt_kernel_exec::executive_sync::fast_mutex_layout::OWNER as u64)
                    as *const u64,
            );
            let contention = read_unaligned(
                (mutex + nt_kernel_exec::executive_sync::fast_mutex_layout::CONTENTION as u64)
                    as *const u32,
            );
            print_str(b" native-owner=0x");
            print_win32k_hex64(owner);
            print_str(b" count=");
            print_u64(count as u32 as u64);
            print_str(b" contention=");
            print_u64(contention as u64);
        }
    }
    print_str(b"\n");
    reject_executive_sync(operation, error)
}

/// `NTSTATUS ExInitializeResourceLite(PERESOURCE Resource)`.
extern "win64" fn s_ex_initialize_resource_lite(resource: u64) -> i32 {
    match unsafe { executive_resources_mut().initialize(resource as *mut u8) } {
        Ok(()) => 0,
        Err(nt_kernel_exec::executive_sync::ExecutiveSyncError::AllocationFailed) => {
            STATUS_INSUFFICIENT_RESOURCES_I32
        }
        Err(_) => STATUS_INVALID_PARAMETER_I32,
    }
}

/// `NTSTATUS ExDeleteResourceLite(PERESOURCE Resource)`.
extern "win64" fn s_ex_delete_resource_lite(resource: u64) -> i32 {
    match unsafe { executive_resources_mut().delete(resource as *mut u8) } {
        Ok(()) => 0,
        Err(error) => reject_executive_sync(b"ExDeleteResourceLite", error),
    }
}

fn acquire_resource_lite(
    resource: u64,
    wait: bool,
    mode: nt_kernel_exec::executive_sync::ResourceMode,
    operation: &'static [u8],
) -> u8 {
    let thread = unsafe { current_ethread() };
    match unsafe { executive_resources_mut().acquire(resource as *mut u8, thread, mode) } {
        Ok(nt_kernel_exec::executive_sync::AcquireResult::Acquired) => 1,
        Ok(nt_kernel_exec::executive_sync::AcquireResult::WouldBlock) if !wait => 0,
        Ok(nt_kernel_exec::executive_sync::AcquireResult::WouldBlock) => {
            // Publication can enter a nested dispatch. Recheck the resource atomically with
            // ticket insertion only after the owned Event has been published.
            let event = unsafe { TemporaryWaitEvent::publish() };
            let event_body = event.body;
            let admission = unsafe {
                executive_resources_mut().begin_wait(resource as *mut u8, thread, mode, event_body)
            };
            use nt_kernel_exec::executive_sync::ResourceWaitAdmission;
            match admission {
                Ok(ResourceWaitAdmission::Acquired) => {}
                Ok(ResourceWaitAdmission::Queued(ticket)) => {
                    print_str(b"[win32k-resource-wait] queued resource=");
                    print_win32k_hex64(resource);
                    print_str(b" thread=");
                    print_win32k_hex64(thread);
                    print_str(b" event=");
                    print_win32k_hex64(event_body);
                    print_str(b"\n");
                    let observation = unsafe {
                        resource_wait_trace::Observation::queued(resource, thread, mode, &event, ticket)
                    };
                    let status = unsafe {
                        provider_wait_rendezvous(
                            nt_provider_wait::ProviderWaitPrimitive::AcquireResource,
                            &[event_body], nt_provider_wait::ProviderWaitType::Any, 0, 0, 0,
                            observation.as_ref(),
                        )
                    };
                    print_str(b"[win32k-resource-wait] resumed status=");
                    print_hex(status as u32);
                    print_str(b" thread=");
                    print_win32k_hex64(thread);
                    print_str(b"\n");
                    if status != 0 {
                        let wake = unsafe { executive_resources_mut().cancel_wait(resource as *mut u8, thread, ticket) };
                        let Ok(wake) = wake else { park(); };
                        if let Some(observation) = observation {
                            observation.settled(status);
                        }
                        if let Some(next_event) = wake { s_ke_set_event(next_event, 0, 0); }
                        if !unsafe { event.retire() } { park(); }
                        reject_resource_sync(operation,
                            nt_kernel_exec::executive_sync::ExecutiveSyncError::BlockingWaitRequired,
                            resource, thread);
                    }
                    if executive_resources_mut().complete_wait(resource as *mut u8, thread, ticket).is_err() {
                        park();
                    }
                    if let Some(observation) = observation {
                        observation.settled(status);
                    }
                }
                Err(error) => {
                    if !unsafe { event.retire() } { park(); }
                    reject_resource_sync(operation, error, resource, thread);
                }
            }
            if !unsafe { event.retire() } { park(); }
            1
        }
        Err(error) => reject_resource_sync(operation, error, resource, thread),
    }
}

/// `BOOLEAN ExAcquireResourceExclusiveLite(PERESOURCE Resource, BOOLEAN Wait)`.
extern "win64" fn s_ex_acquire_resource_exclusive_lite(resource: u64, wait: u8) -> u8 {
    acquire_resource_lite(
        resource,
        wait != 0,
        nt_kernel_exec::executive_sync::ResourceMode::Exclusive,
        b"ExAcquireResourceExclusiveLite",
    )
}

/// `BOOLEAN ExAcquireResourceSharedLite(PERESOURCE Resource, BOOLEAN Wait)`.
extern "win64" fn s_ex_acquire_resource_shared_lite(resource: u64, wait: u8) -> u8 {
    let acquired = acquire_resource_lite(
        resource,
        wait != 0,
        nt_kernel_exec::executive_sync::ResourceMode::Shared,
        b"ExAcquireResourceSharedLite",
    );
    if acquired != 0 {
        unsafe {
            identity_trace::trace_shared_resource(b"acquire-shared", resource, current_ethread());
        }
    }
    acquired
}

/// `VOID ExReleaseResourceLite(PERESOURCE Resource)`.
extern "win64" fn s_ex_release_resource_lite(resource: u64) {
    let thread = unsafe { current_ethread() };
    if executive_resources_mut()
        .ownership_snapshot(resource)
        .is_some_and(|snapshot| !snapshot.exclusive)
    {
        unsafe { identity_trace::trace_shared_resource(b"release-shared", resource, thread) };
    }
    let wake = match unsafe { executive_resources_mut().release_with_handoff(resource as *mut u8, thread) } {
        Ok(wake) => wake,
        Err(error) => reject_resource_sync(b"ExReleaseResourceLite", error, resource, thread),
    };
    if let Some(event) = wake {
        print_str(b"[win32k-resource-wait] grant resource=");
        print_win32k_hex64(resource);
        print_str(b" releaser=");
        print_win32k_hex64(thread);
        print_str(b" event=");
        print_win32k_hex64(event);
        print_str(b"\n");
        s_ke_set_event(event, 0, 0);
    }
}

/// `BOOLEAN ExIsResourceAcquiredExclusiveLite(PERESOURCE Resource)`.
extern "win64" fn s_ex_is_resource_acquired_exclusive_lite(resource: u64) -> u8 {
    let thread = unsafe { current_ethread() };
    match executive_resources_mut().is_acquired_exclusive(resource, thread) {
        Ok(acquired) => acquired as u8,
        Err(error) => reject_resource_sync(
            b"ExIsResourceAcquiredExclusiveLite",
            error,
            resource,
            thread,
        ),
    }
}

/// `ULONG ExIsResourceAcquiredSharedLite(PERESOURCE Resource)`.
extern "win64" fn s_ex_is_resource_acquired_shared_lite(resource: u64) -> u32 {
    let thread = unsafe { current_ethread() };
    match executive_resources_mut().acquired_count(resource, thread) {
        Ok(count) => count,
        Err(error) => {
            reject_resource_sync(b"ExIsResourceAcquiredSharedLite", error, resource, thread)
        }
    }
}

/// `VOID KeEnterCriticalRegion(VOID)`.
extern "win64" fn s_ke_enter_critical_region() {
    let thread = unsafe { current_ethread() };
    if let Err(error) =
        unsafe { nt_kernel_exec::executive_sync::enter_critical_region(thread as *mut u8) }
    {
        reject_executive_sync(b"KeEnterCriticalRegion", error);
    }
}

/// `VOID KeLeaveCriticalRegion(VOID)`.
extern "win64" fn s_ke_leave_critical_region() {
    let thread = unsafe { current_ethread() };
    if let Err(error) =
        unsafe { nt_kernel_exec::executive_sync::leave_critical_region(thread as *mut u8) }
    {
        reject_executive_sync(b"KeLeaveCriticalRegion", error);
    }
}

/// `VOID KeEnterGuardedRegion(VOID)`.
extern "win64" fn s_ke_enter_guarded_region() {
    let thread = unsafe { current_ethread() };
    if let Err(error) =
        unsafe { nt_kernel_exec::executive_sync::enter_guarded_region(thread as *mut u8) }
    {
        reject_executive_sync(b"KeEnterGuardedRegion", error);
    }
}

/// `VOID KeLeaveGuardedRegion(VOID)`.
extern "win64" fn s_ke_leave_guarded_region() {
    let thread = unsafe { current_ethread() };
    if let Err(error) =
        unsafe { nt_kernel_exec::executive_sync::leave_guarded_region(thread as *mut u8) }
    {
        reject_executive_sync(b"KeLeaveGuardedRegion", error);
    }
}

/// `PVOID ExEnterCriticalRegionAndAcquireResourceShared(PERESOURCE Resource)`.
extern "win64" fn s_ex_enter_critical_region_and_acquire_resource_shared(resource: u64) -> u64 {
    s_ke_enter_critical_region();
    let _ = s_ex_acquire_resource_shared_lite(resource, 1);
    unsafe { current_w32thread() }
}

/// `PVOID ExEnterCriticalRegionAndAcquireResourceExclusive(PERESOURCE Resource)`.
extern "win64" fn s_ex_enter_critical_region_and_acquire_resource_exclusive(resource: u64) -> u64 {
    s_ke_enter_critical_region();
    let _ = s_ex_acquire_resource_exclusive_lite(resource, 1);
    unsafe { current_w32thread() }
}

/// `VOID ExReleaseResourceAndLeaveCriticalRegion(PERESOURCE Resource)`.
extern "win64" fn s_ex_release_resource_and_leave_critical_region(resource: u64) {
    s_ex_release_resource_lite(resource);
    s_ke_leave_critical_region();
}

static mut WIN32K_FAST_MUTEX_WAITS: nt_kernel_exec::executive_sync::FastMutexWaitStore =
    nt_kernel_exec::executive_sync::FastMutexWaitStore::new();

fn fast_mutex_waits_mut() -> &'static mut nt_kernel_exec::executive_sync::FastMutexWaitStore {
    // Same discipline as the ERESOURCE store: no borrow crosses a provider call.
    unsafe { &mut *core::ptr::addr_of_mut!(WIN32K_FAST_MUTEX_WAITS) }
}

/// `VOID ExAcquireFastMutexUnsafe(PFAST_MUTEX FastMutex)`. A mutex another thread holds
/// (it may have yielded into a callback or wait while holding it) is waited for, as
/// `KeWaitForSingleObject` on the mutex gate would: the release grants it to this thread.
extern "win64" fn s_ex_acquire_fast_mutex_unsafe(mutex: u64) {
    use nt_kernel_exec::executive_sync::{ExecutiveSyncError, FastMutexWaitAdmission};
    let thread = unsafe { current_ethread() };
    let operation = b"ExAcquireFastMutexUnsafe";
    match unsafe { nt_kernel_exec::executive_sync::acquire_fast_mutex_unsafe(mutex as *mut u8, thread) } {
        Ok(nt_kernel_exec::executive_sync::AcquireResult::Acquired) => return,
        Ok(nt_kernel_exec::executive_sync::AcquireResult::WouldBlock) => {}
        Err(error) => reject_fast_mutex_sync(operation, error, mutex, thread),
    }
    // Contended. Publish the Event, then recheck and enqueue in one step.
    let event = unsafe { TemporaryWaitEvent::publish() };
    let event_body = event.body;
    let admission = unsafe { fast_mutex_waits_mut().begin_wait(mutex as *mut u8, thread, event_body) };
    match admission {
        Ok(FastMutexWaitAdmission::Acquired) => {}
        Ok(FastMutexWaitAdmission::Queued(ticket)) => {
            print_str(b"[win32k-fast-mutex-wait] queued mutex=");
            print_win32k_hex64(mutex);
            print_str(b" thread=");
            print_win32k_hex64(thread);
            print_str(b"\n");
            let status = unsafe {
                provider_wait_rendezvous(
                    nt_provider_wait::ProviderWaitPrimitive::AcquireFastMutex,
                    &[event_body], nt_provider_wait::ProviderWaitType::Any, 0, 0, 0,
                    None,
                )
            };
            if status != 0 {
                let wake = unsafe { fast_mutex_waits_mut().cancel_wait(mutex as *mut u8, thread, ticket) };
                let Ok(wake) = wake else { park(); };
                if let Some(next_event) = wake { s_ke_set_event(next_event, 0, 0); }
                if !unsafe { event.retire() } { park(); }
                reject_fast_mutex_sync(operation, ExecutiveSyncError::BlockingWaitRequired, mutex, thread);
            }
            if unsafe { fast_mutex_waits_mut().complete_wait(mutex as *mut u8, thread, ticket) }.is_err() {
                park();
            }
        }
        Err(error) => {
            if !unsafe { event.retire() } { park(); }
            reject_fast_mutex_sync(operation, error, mutex, thread);
        }
    }
    if !unsafe { event.retire() } { park(); }
}

/// `VOID ExReleaseFastMutexUnsafe(PFAST_MUTEX FastMutex)`. The oldest waiter becomes the
/// owner before its Event is signalled.
extern "win64" fn s_ex_release_fast_mutex_unsafe(mutex: u64) {
    let thread = unsafe { current_ethread() };
    let wake = match unsafe { fast_mutex_waits_mut().release(mutex as *mut u8, thread) } {
        Ok(wake) => wake,
        Err(error) => reject_fast_mutex_sync(b"ExReleaseFastMutexUnsafe", error, mutex, thread),
    };
    if let Some(event) = wake {
        print_str(b"[win32k-fast-mutex-wait] grant mutex=");
        print_win32k_hex64(mutex);
        print_str(b" releaser=");
        print_win32k_hex64(thread);
        print_str(b"\n");
        s_ke_set_event(event, 0, 0);
    }
}

/// `VOID ExEnterCriticalRegionAndAcquireFastMutexUnsafe(PFAST_MUTEX FastMutex)`.
extern "win64" fn s_ex_enter_critical_region_and_acquire_fast_mutex_unsafe(mutex: u64) {
    s_ke_enter_critical_region();
    s_ex_acquire_fast_mutex_unsafe(mutex);
}

/// `VOID ExReleaseFastMutexUnsafeAndLeaveCriticalRegion(PFAST_MUTEX FastMutex)`.
extern "win64" fn s_ex_release_fast_mutex_unsafe_and_leave_critical_region(mutex: u64) {
    s_ex_release_fast_mutex_unsafe(mutex);
    s_ke_leave_critical_region();
}

fn print_win32k_hex64(value: u64) {
    print_hex((value >> 32) as u32);
    print_hex(value as u32);
}

unsafe fn read_u64_field_if_present(base: u64, offset: u64) -> u64 {
    if base == 0 {
        0
    } else {
        read_volatile((base + offset) as *const u64)
    }
}

#[derive(Clone, Copy)]
struct UserHandleEntry {
    address: u64,
    object: u64,
    owner: u64,
    object_type: u8,
    canonical: u64,
}

/// Resolve one live entry exactly as ReactOS `handle_to_entry` does. The canonical value always
/// contains the current generation, including when USER accepts the legacy zero/FFFF generation.
unsafe fn resolve_user_handle_entry(handle: u64) -> Option<UserHandleEntry> {
    if handle > u32::MAX as u64 {
        return None;
    }
    let low = handle & 0xFFFF;
    if !(FIRST_USER_HANDLE..=LAST_USER_HANDLE).contains(&low) || (low - FIRST_USER_HANDLE) & 1 != 0
    {
        return None;
    }
    let table = read_volatile((WIN32K_SHARED_VADDR + SH_SAS_AHELIST) as *const u64);
    if table == 0 {
        return None;
    }
    let entries = read_volatile(table as *const u64);
    let count = read_volatile((table + 0x10) as *const u32) as u64;
    let index = (low - FIRST_USER_HANDLE) >> 1;
    if entries == 0 || index >= count {
        return None;
    }
    let entry = entries + index * USER_HANDLE_ENTRY_SIZE;
    let object_type = read_volatile((entry + USER_HANDLE_ENTRY_TYPE_OFF) as *const u8);
    if object_type == 0 {
        return None;
    }
    let actual_generation = read_volatile((entry + USER_HANDLE_ENTRY_GENERATION_OFF) as *const u16);
    let supplied_generation = ((handle >> 16) & 0xFFFF) as u16;
    if supplied_generation != 0
        && supplied_generation != u16::MAX
        && supplied_generation != actual_generation
    {
        return None;
    }
    Some(UserHandleEntry {
        address: entry,
        object: read_volatile(entry as *const u64),
        owner: read_volatile((entry + USER_HANDLE_ENTRY_OWNER_OFF) as *const u64),
        object_type,
        canonical: low | u64::from(actual_generation) << 16,
    })
}

unsafe fn user_handle_owner_process(entry: UserHandleEntry) -> Option<u64> {
    match entry.object_type {
        // Window, hook, WinEvent hook, and input-context entries are THREADINFO-owned.
        1 | 5 | 15 | 17 if entry.owner != 0 => {
            let process = read_volatile((entry.owner + THREADINFO_PPI_OFF) as *const u64);
            (process != 0).then_some(process)
        }
        // Menu, cursor, call-proc, and accelerator entries are PROCESSINFO-owned.
        2 | 3 | 7 | 8 if entry.owner != 0 => Some(entry.owner),
        _ => None,
    }
}

unsafe fn resolve_window_handle(hwnd: u64) -> u64 {
    resolve_user_handle_entry(hwnd)
        .filter(|entry| entry.object_type == 1)
        .map_or(0, |entry| entry.object)
}

unsafe fn eprocess_for_pid(process_id: u64) -> u64 {
    if process_id == 0 {
        return current_eprocess();
    }
    process_context_index_for_pid(process_id)
        .map(|index| process_ctx_eprocess(index))
        .unwrap_or(0)
}

unsafe fn seed_win32k_callout_teb(thread_index: usize) -> Option<u64> {
    let pid = thread_ctx_pid(thread_index);
    let tid = thread_ctx_tid(thread_index);
    if pid == 0 || tid == 0 {
        return None;
    }
    let process_index = process_context_index_for_pid(pid)?;
    if process_ctx_pi(process_index) != thread_ctx_pi(thread_index)
        || process_ctx_generation(process_index) != thread_ctx_generation(thread_index)
    {
        return None;
    }
    let eprocess = process_ctx_eprocess(process_index);
    if eprocess == 0 || thread_ctx_teb(thread_index) == 0 {
        return None;
    }
    // The provider's TEB keeps its own CLIENTINFO, which native THREADINFO points into.
    // Process parameters belong to the actual process PEB published by Ps, including the
    // caller's DesktopInfo. The exact client attachment pages that PEB into this VSpace.
    let peb = read_volatile(
        (eprocess + nt_kernel_abi::ps_hosted_x64::EPROCESS_PEB as u64) as *const u64,
    );
    if peb == 0 {
        return None;
    }
    let existing = thread_ctx_callout_teb(thread_index);
    let teb = if existing != 0 {
        existing
    } else {
        let allocated = pool_alloc(0x1000);
        if allocated != 0 {
            set_thread_ctx_callout_teb(thread_index, allocated);
            WIN32K_CONTEXT_CALLOUT_TEB_ALLOCATIONS.fetch_add(1, Ordering::Relaxed);
            allocated
        } else {
            return None;
        }
    };

    write_volatile((teb + TEB_SELF_OFF) as *mut u64, teb);
    write_volatile((teb + TEB_CLIENT_ID_PROCESS_OFF) as *mut u64, pid);
    write_volatile((teb + TEB_CLIENT_ID_THREAD_OFF) as *mut u64, tid);
    write_volatile((teb + TEB_PROCESS_ENVIRONMENT_BLOCK_OFF) as *mut u64, peb);
    Some(teb)
}

unsafe fn prepare_ethread_for_win32k_callout(thread_index: usize, teb: u64) {
    let pid = thread_ctx_pid(thread_index);
    let eprocess = eprocess_for_pid(pid);
    let ethread = thread_ctx_ethread(thread_index);
    if eprocess == 0 || ethread == 0 {
        return;
    }

    let process_id = pid;
    let tid = thread_ctx_tid(thread_index);
    assert!(process_id != 0 && tid != 0, "thread callout requires a real client identity");

    write_volatile((ethread + KTHREAD_TEB_OFF) as *mut u64, teb);
    write_volatile((ethread + KTHREAD_PROCESS_OFF) as *mut u64, eprocess);
    write_volatile(
        (ethread + ETHREAD_CID_UNIQUE_PROCESS_OFF) as *mut u64,
        process_id,
    );
    write_volatile((ethread + ETHREAD_CID_UNIQUE_THREAD_OFF) as *mut u64, tid);
}

unsafe fn publish_selected_context(process_index: usize, thread_index: usize) {
    let pid = process_ctx_pid(process_index);
    let tid = thread_ctx_tid(thread_index);
    let eprocess = process_ctx_eprocess(process_index);
    let ethread = thread_ctx_ethread(thread_index);
    let w32process = process_ctx_w32process(process_index);
    let w32thread = thread_ctx_w32thread(thread_index);
    write_volatile((WIN32K_SHARED_VADDR + SH_CTX_PROCESS_ID) as *mut u64, pid);
    write_volatile((WIN32K_SHARED_VADDR + SH_CTX_THREAD_ID) as *mut u64, tid);
    write_volatile(
        (WIN32K_SHARED_VADDR + SH_CTX_EPROCESS) as *mut u64,
        eprocess,
    );
    write_volatile((WIN32K_SHARED_VADDR + SH_CTX_ETHREAD) as *mut u64, ethread);
    write_volatile(
        (WIN32K_SHARED_VADDR + SH_CTX_W32PROCESS) as *mut u64,
        w32process,
    );
    write_volatile(
        (WIN32K_SHARED_VADDR + SH_CTX_W32THREAD) as *mut u64,
        w32thread,
    );
}

#[derive(Clone, Copy)]
struct Win32kCallbackRequestContext {
    request_header: nt_user_callback::CallbackHeader,
    pi: u32,
    pid: u64,
    tid: u64,
    generation: u64,
    client_teb: u64,
    supplied_eprocess: u64,
    supplied_ethread: u64,
    callout_phase: Option<Win32kCalloutPhaseRecord>,
}

unsafe fn callback_request_context_for_request(
    request: &nt_user_callback::CallbackHeader,
) -> Option<Win32kCallbackRequestContext> {
    if request.client_pi == 0 || request.client_tid == 0 {
        return None;
    }
    let thread_index = thread_context_index_for_tid(request.client_tid)?;
    let pid = thread_ctx_pid(thread_index);
    if pid == 0 {
        return None;
    }
    let process_index = process_context_index_for_pid(pid)?;
    if process_ctx_pi(process_index) != request.client_pi as u64
        || thread_ctx_pi(thread_index) != request.client_pi as u64
        || thread_ctx_generation(thread_index) == 0
        || process_ctx_generation(process_index) != thread_ctx_generation(thread_index)
    {
        return None;
    }

    let sh = WIN32K_SHARED_VADDR;
    let sh_pi = read_volatile((sh + SH_REQ_CLIENT_PI) as *const u64);
    let sh_pid = read_volatile((sh + SH_REQ_PROCESS_ID) as *const u64);
    let sh_tid = read_volatile((sh + SH_REQ_THREAD_ID) as *const u64);
    let sh_matches_request =
        sh_pi == request.client_pi as u64 && sh_pid == pid && sh_tid == request.client_tid;
    let table_teb = thread_ctx_teb(thread_index);
    let supplied_eprocess = process_ctx_eprocess(process_index);
    let supplied_ethread = thread_ctx_ethread(thread_index);
    let callout_phase = active_win32k_callout_phase();
    if callout_phase.is_some_and(|phase| {
        phase.pi != request.client_pi
            || phase.pid != pid
            || phase.tid != request.client_tid
            || phase.generation != process_ctx_generation(process_index)
            || phase.eprocess != supplied_eprocess
            || phase.ethread != supplied_ethread
    }) {
        return None;
    }
    if request.client_pi >= 12 && supplied_ethread != 0
        && crate::steady_trace::admit(crate::steady_trace::Stream::Win32kInitPhase, &[
            &(request.client_pi as u64).to_le_bytes(), &request.client_tid.to_le_bytes(),
            &thread_ctx_w32thread(thread_index).to_le_bytes(),
        ])
    {
        print_str(b"[win32k-init-phase] callback pi/tid/pti=");
        print_u64(request.client_pi as u64);
        print_str(b"/");
        print_u64(request.client_tid);
        print_str(b"/");
        print_win32k_hex64(thread_ctx_w32thread(thread_index));
        print_str(b"\n");
    }

    Some(Win32kCallbackRequestContext {
        request_header: *request,
        pi: request.client_pi,
        pid,
        tid: request.client_tid,
        generation: process_ctx_generation(process_index),
        client_teb: if sh_matches_request {
            let sh_teb = read_volatile((sh + SH_REQ_CLIENT_TEB) as *const u64);
            if sh_teb != 0 {
                sh_teb
            } else {
                table_teb
            }
        } else {
            table_teb
        },
        supplied_eprocess,
        supplied_ethread,
        callout_phase,
    })
}

unsafe fn restore_user_callback_request_context(context: Win32kCallbackRequestContext) -> bool {
    if !restore_user_callback_execution_context(context, false) {
        return false;
    }
    let callback_frame =
        (WIN32K_SHARED_VADDR + SH_USER_CALLBACK) as *mut nt_user_callback::CallbackFrame;
    write_volatile(
        core::ptr::addr_of_mut!((*callback_frame).header),
        context.request_header,
    );
    true
}

unsafe fn restore_user_callback_execution_context(
    context: Win32kCallbackRequestContext,
    trace_resume: bool,
) -> bool {
    restore_current_context_for_user_callback_resume_inner(
        context,
        true,
        trace_resume,
    )
}

unsafe fn restore_current_context_for_user_callback_resume_inner(
    context: Win32kCallbackRequestContext,
    publish_context: bool,
    trace_resume: bool,
) -> bool {
    let Win32kCallbackRequestContext {
        pi, pid, tid, client_teb, supplied_eprocess, supplied_ethread, ..
    } = context;
    if pid == 0 || tid == 0 {
        let n = WIN32K_CALLBACK_RESUME_CONTEXT_FAILURES.fetch_add(1, Ordering::Relaxed);
        if n < 16 {
            print_str(b"[win32k-context] ERROR: callback resume missing pid/tid pi=");
            print_u64(pi as u64);
            print_str(b" pid=");
            print_u64(pid);
            print_str(b" tid=");
            print_u64(tid);
            print_str(b"\n");
        }
        return false;
    }
    let Some(process_index) = process_context_index_for_pid(pid) else {
        let n = WIN32K_CALLBACK_RESUME_CONTEXT_FAILURES.fetch_add(1, Ordering::Relaxed);
        if n < 16 {
            print_str(b"[win32k-context] ERROR: callback resume unknown pid=");
            print_u64(pid);
            print_str(b" pi=");
            print_u64(pi as u64);
            print_str(b"\n");
        }
        return false;
    };
    let Some(thread_index) = thread_context_index_for_tid(tid) else {
        let n = WIN32K_CALLBACK_RESUME_CONTEXT_FAILURES.fetch_add(1, Ordering::Relaxed);
        if n < 16 {
            print_str(b"[win32k-context] ERROR: callback resume unknown tid=");
            print_u64(tid);
            print_str(b" pi=");
            print_u64(pi as u64);
            print_str(b"\n");
        }
        return false;
    };
    if process_ctx_pi(process_index) != pi as u64 || thread_ctx_pi(thread_index) != pi as u64
        || process_ctx_generation(process_index) != context.generation
        || thread_ctx_generation(thread_index) != context.generation
        || thread_ctx_pid(thread_index) != pid
    {
        let n = WIN32K_CALLBACK_RESUME_CONTEXT_FAILURES.fetch_add(1, Ordering::Relaxed);
        if n < 16 {
            print_str(b"[win32k-context] ERROR: callback resume pi mismatch pi=");
            print_u64(pi as u64);
            print_str(b" pid=");
            print_u64(pid);
            print_str(b" tid=");
            print_u64(tid);
            print_str(b"\n");
        }
        return false;
    }
    let eprocess = process_ctx_eprocess(process_index);
    let ethread = thread_ctx_ethread(thread_index);
    let w32process = process_ctx_w32process(process_index);
    let w32thread = thread_ctx_w32thread(thread_index);
    let valid_callout_phase = match context.callout_phase {
        Some(phase) => {
            active_provider_stack_event_activation() == Some(phase.activation)
                && active_win32k_callout_phase() == Some(phase)
                && phase.pi == pi && phase.pid == pid && phase.tid == tid
                && phase.generation == context.generation
                && phase.eprocess == eprocess && phase.ethread == ethread
                && match phase.phase {
                    Win32kCalloutPhase::ProcessInitialize => w32thread == 0,
                    // PsSetThreadWin32Thread can publish the real THREADINFO before
                    // the initialization callout returns and its callback resumes.
                    Win32kCalloutPhase::ThreadInitialize => w32process != 0,
                }
        }
        None => w32process != 0 && w32thread != 0,
    };
    if eprocess == 0
        || ethread == 0
        || !valid_callout_phase
        || (supplied_eprocess != 0 && supplied_eprocess != eprocess)
        || (supplied_ethread != 0 && supplied_ethread != ethread)
    {
        let n = WIN32K_CALLBACK_RESUME_CONTEXT_FAILURES.fetch_add(1, Ordering::Relaxed);
        if n < 16 {
            print_str(b"[win32k-context] ERROR: callback resume object mismatch pi=");
            print_u64(pi as u64);
            print_str(b" pid=");
            print_u64(pid);
            print_str(b" tid=");
            print_u64(tid);
            print_str(b" eprocess=0x");
            print_hex((eprocess >> 32) as u32);
            print_hex(eprocess as u32);
            print_str(b" ethread=0x");
            print_hex((ethread >> 32) as u32);
            print_hex(ethread as u32);
            print_str(b" pti=0x");
            print_hex((w32thread >> 32) as u32);
            print_hex(w32thread as u32);
            let published_field = if ethread == 0 {
                0
            } else {
                read_volatile((ethread + KTHREAD_WIN32THREAD_OFF) as *const u64)
            };
            let lane_slot = current_w32thread();
            print_str(b" ethread-field=0x");
            print_hex((published_field >> 32) as u32);
            print_hex(published_field as u32);
            print_str(b" lane-slot=0x");
            print_hex((lane_slot >> 32) as u32);
            print_hex(lane_slot as u32);
            print_str(b"\n");
        }
        return false;
    }
    if client_teb != 0 {
        set_thread_ctx_teb(thread_index, client_teb);
    }
    let Some(teb) = seed_win32k_callout_teb(thread_index) else {
        let n = WIN32K_CALLBACK_RESUME_CONTEXT_FAILURES.fetch_add(1, Ordering::Relaxed);
        if n < 16 {
            print_str(b"[win32k-context] ERROR: callback resume could not select TEB pi=");
            print_u64(pi as u64);
            print_str(b" pid=");
            print_u64(pid);
            print_str(b" tid=");
            print_u64(tid);
            print_str(b"\n");
        }
        return false;
    };

    current_lane_ids().client_pi.store(pi as u64, Ordering::Relaxed);
    current_lane_ids().process_id.store(pid, Ordering::Relaxed);
    current_lane_ids().thread_id.store(tid, Ordering::Relaxed);
    prepare_ethread_for_win32k_callout(thread_index, teb);
    write_volatile((current_kpcr_va() + 0x30) as *mut u64, teb);
    write_volatile(
        (current_kpcr_va() + 0x60) as *mut u64,
        process_attach::selected_process(ethread, eprocess),
    );
    write_volatile((current_kpcr_va() + 0x188) as *mut u64, ethread);
    write_volatile(
        current_w32process_slot() as *mut u64,
        process_attach::selected_win32process(ethread, eprocess, w32process),
    );
    write_volatile(current_w32thread_slot() as *mut u64, w32thread);
    write_volatile((ethread + KTHREAD_WIN32THREAD_OFF) as *mut u64, w32thread);
    if w32thread != 0 {
        write_volatile(w32thread as *mut u64, ethread);
        sync_threadinfo_process(w32thread);
    }
    if publish_context {
        publish_selected_context(process_index, thread_index);
    }

    if trace_resume && w32thread != 0 {
        let n = WIN32K_CALLBACK_RESUME_CONTEXT_RESTORES.fetch_add(1, Ordering::Relaxed);
        if n < 24 {
            let refs = read_volatile((w32thread + 0x2f8) as *const u64);
            let locks = read_volatile((w32thread + 0x344) as *const u32);
            print_str(b"[win32k-context] callback resume selected pi=");
            print_u64(pi as u64);
            print_str(b" pid=");
            print_u64(pid);
            print_str(b" tid=");
            print_u64(tid);
            print_str(b" pti=0x");
            print_hex((w32thread >> 32) as u32);
            print_hex(w32thread as u32);
            print_str(b" teb=0x");
            print_hex((teb >> 32) as u32);
            print_hex(teb as u32);
            print_str(b" refs=0x");
            print_hex((refs >> 32) as u32);
            print_hex(refs as u32);
            print_str(b" locks=");
            print_u64(locks as u64);
            print_str(b"\n");
        }
    }
    true
}

// Root validates and maps the exact published Ps pair before dispatch. These records retain
// those supplied identities; their storage never owns or initializes the Ps bodies.
unsafe fn ensure_process_context(
    pi: usize,
    pid: u64,
    generation: u64,
    supplied_eprocess: u64,
) -> Option<usize> {
    if pid == 0 || supplied_eprocess == 0 {
        return None;
    }
    if let Some(index) = process_context_index_for_pid(pid) {
        let recorded_generation = process_ctx_generation(index);
        if generation != 0 && recorded_generation != 0 && generation != recorded_generation {
            return None;
        }
        if !process_context_object_matches_or_empty(index, supplied_eprocess) {
            print_str(b"[win32k-context] ERROR: supplied EPROCESS mismatch for pid=");
            print_u64(pid);
            print_str(b"\n");
            return None;
        }
        set_process_ctx_pi(index, pi as u64);
        if recorded_generation == 0 {
            set_process_ctx_generation(index, generation);
        }
        set_process_ctx_eprocess(index, supplied_eprocess);
        return Some(index);
    }
    let index = reserve_process_ctx_record()?;
    commit_process_ctx_record(
        index,
        Win32kProcessContextRecord {
            pid,
            pi: pi as u64,
            generation,
            eprocess: supplied_eprocess,
            w32process: 0,
            terminating: 0,
            token_authentication_id: 0,
            primary_token: 0,
            token_references:
                nt_object_manager::win32k_ob::OwnedObjectReferenceCounts::new(),
        },
    );
    Some(index)
}

unsafe fn ensure_thread_context(
    pi: usize,
    pid: u64,
    tid: u64,
    generation: u64,
    teb: u64,
    supplied_ethread: u64,
) -> Option<usize> {
    if pid == 0 || tid == 0 || supplied_ethread == 0 {
        return None;
    }
    if let Some(index) = thread_context_index_for_tid(tid) {
        if thread_ctx_pid(index) != pid {
            return None;
        }
        let recorded_generation = thread_ctx_generation(index);
        if generation != 0 && recorded_generation != 0 && generation != recorded_generation {
            return None;
        }
        if !thread_context_object_matches_or_empty(index, supplied_ethread) {
            print_str(b"[win32k-context] ERROR: supplied ETHREAD mismatch for tid=");
            print_u64(tid);
            print_str(b"\n");
            return None;
        }
        set_thread_ctx_pi(index, pi as u64);
        if recorded_generation == 0 {
            set_thread_ctx_generation(index, generation);
        }
        if teb != 0 {
            set_thread_ctx_teb(index, teb);
        }
        set_thread_ctx_ethread(index, supplied_ethread);
        return Some(index);
    }
    let index = reserve_thread_ctx_record()?;
    commit_thread_ctx_record(
        index,
        Win32kThreadContextRecord {
            tid,
            pid,
            pi: pi as u64,
            generation,
            teb,
            callout_teb: 0,
            ethread: supplied_ethread,
            w32thread: 0,
        },
    );
    Some(index)
}

unsafe fn select_win32k_client_context(
    pi: u64,
    process_id: u64,
    thread_id: u64,
    generation: u64,
    client_teb: u64,
    supplied_eprocess: u64,
    supplied_ethread: u64,
    token_authentication_id: u64,
    token_user_sid: &[u8],
    token_user_sid_len: usize,
) -> Option<(usize, usize)> {
    let pi = checked_client_index(pi)?;
    if process_id == 0 || thread_id == 0 || generation == 0
        || supplied_eprocess == 0 || supplied_ethread == 0
    {
        return None;
    }
    if crate::ps_bootstrap::initial_system_projection().is_some_and(|system| {
        process_id == u64::from(system.identity.process_id())
            || thread_id == u64::from(system.identity.thread_id())
            || supplied_eprocess == system.process_body
            || supplied_ethread == system.thread_body
    }) {
        return None;
    }
    let (pid, tid) = (process_id, thread_id);
    let process_index = ensure_process_context(pi, pid, generation, supplied_eprocess)?;
    if !record_process_token_context(
        process_index,
        token_authentication_id,
        token_user_sid,
        token_user_sid_len,
    ) {
        return None;
    }
    let thread_index =
        ensure_thread_context(pi, pid, tid, generation, client_teb, supplied_ethread)?;
    let eprocess = process_ctx_eprocess(process_index);
    let ethread = thread_ctx_ethread(thread_index);
    current_lane_ids().client_pi.store(pi as u64, Ordering::Relaxed);
    current_lane_ids().process_id.store(pid, Ordering::Relaxed);
    current_lane_ids().thread_id.store(tid, Ordering::Relaxed);
    write_volatile(
        (current_kpcr_va() + 0x60) as *mut u64,
        process_attach::selected_process(ethread, eprocess),
    );
    write_volatile((current_kpcr_va() + 0x188) as *mut u64, ethread);
    write_volatile(
        current_w32process_slot() as *mut u64,
        process_attach::selected_win32process(
            ethread,
            eprocess,
            process_ctx_w32process(process_index),
        ),
    );
    write_volatile(
        current_w32thread_slot() as *mut u64,
        thread_ctx_w32thread(thread_index),
    );
    publish_selected_context(process_index, thread_index);
    Some((process_index, thread_index))
}

unsafe fn ensure_win32k_process_attached(process_index: usize) -> bool {
    if !process_ctx_index_valid(process_index) {
        return false;
    }
    if process_ctx_terminating(process_index) != 0 {
        return false;
    }
    if process_ctx_w32process(process_index) == 0 {
        let callout = read_volatile(WIN32_CALLOUTS as *const u64);
        if callout != 0 {
            let process = process_ctx_eprocess(process_index);
            if process_ctx_pi(process_index) >= 12 {
                print_str(b"[win32k-init-phase] process-begin pi/pid/tid=");
                print_u64(process_ctx_pi(process_index));
                print_str(b"/");
                print_u64(process_ctx_pid(process_index));
                print_str(b"/");
                print_u64(current_lane_ids().thread_id.load(Ordering::Relaxed));
                print_str(b"\n");
            }
            let verdict = read_volatile((WIN32K_SHARED_VADDR + SH_VERDICT) as *const u32);
            write_volatile(
                (WIN32K_SHARED_VADDR + SH_VERDICT) as *mut u32,
                verdict | V_CALLOUT_ENTERED,
            );
            let status = {
                let Some(thread_index) = current_thread_context_index() else {
                    return false;
                };
                let Some(_phase) = begin_win32k_callout_phase(
                    process_index,
                    thread_index,
                    Win32kCalloutPhase::ProcessInitialize,
                ) else {
                    return false;
                };
                call_win32k_pe(callout, &[process, 1]) as i32
            };
            if process_ctx_pi(process_index) >= 12 {
                print_str(b"[win32k-init-phase] process-end pi/pid=");
                print_u64(process_ctx_pi(process_index));
                print_str(b"/");
                print_u64(process_ctx_pid(process_index));
                print_str(b"\n");
            }
            let verdict = read_volatile((WIN32K_SHARED_VADDR + SH_VERDICT) as *const u32);
            write_volatile(
                (WIN32K_SHARED_VADDR + SH_VERDICT) as *mut u32,
                verdict | V_CALLOUT_RETURNED,
            );
            let slot_value = read_volatile(current_w32process_slot() as *const u64);
            if slot_value != 0 {
                set_process_ctx_w32process(process_index, slot_value);
            } else if process != 0 {
                let field = read_volatile((process + EPROCESS_WIN32PROCESS_OFF) as *const u64);
                if field != 0 {
                    set_process_ctx_w32process(process_index, field);
                    write_volatile(current_w32process_slot() as *mut u64, field);
                }
            }
            if let Some(thread_index) = current_thread_context_index() {
                publish_selected_context(process_index, thread_index);
            }
            let n = WIN32K_CLIENT_PROCESS_CALLOUTS.fetch_add(1, Ordering::Relaxed);
            if n < 16 {
                let pi = process_ctx_pi(process_index);
                let pid = process_ctx_pid(process_index);
                print_str(b"[win32k-context] process callout pid=");
                print_u64(pid);
                print_str(b" pi=");
                print_u64(pi);
                print_str(b" status=0x");
                print_hex(status as u32);
                print_str(b" ppi=0x");
                let ppi = process_ctx_w32process(process_index);
                print_hex((ppi >> 32) as u32);
                print_hex(ppi as u32);
                print_str(b"\n");
            }
        }
    }
    if process_ctx_w32process(process_index) == 0 {
        let pid = process_ctx_pid(process_index);
        print_str(b"[win32k-context] ERROR: process callout did not publish W32PROCESS for pid=");
        print_u64(pid);
        print_str(b"\n");
        return false;
    }
    write_volatile(
        current_w32process_slot() as *mut u64,
        process_ctx_w32process(process_index),
    );
    link_processinfo_to_eprocess(process_index);
    true
}

unsafe fn link_processinfo_to_eprocess(process_index: usize) {
    let process = process_ctx_eprocess(process_index);
    let ppi = process_ctx_w32process(process_index);
    if process == 0 || ppi == 0 {
        return;
    }
    let eprocess_win32 = (process + EPROCESS_WIN32PROCESS_OFF) as *mut u64;
    if read_volatile(eprocess_win32) == 0 {
        write_volatile(eprocess_win32, ppi);
    }
    if read_volatile((ppi + W32PROCESS_PEPROCESS_OFF) as *const u64) == 0 {
        write_volatile((ppi + W32PROCESS_PEPROCESS_OFF) as *mut u64, process);
    }
}

unsafe fn ensure_desktop_runtime_fields(desk_body: u64) -> Option<u64> {
    if desk_body == 0 {
        return None;
    }
    let hsection = read_volatile((desk_body + DESKTOP_HSECTION_OFF) as *const u64);
    if !is_section(hsection as *const u8) {
        return None;
    }
    let pheap = read_volatile((desk_body + DESKTOP_PHEAP_OFF) as *const u64);
    let (heap_base, heap_size) = hosted_heap_bounds(pheap)?;
    let pdeskinfo = read_volatile((desk_body + 0x08) as *const u64);
    if !heap_block_capacity_in(heap_base, heap_size, pdeskinfo)
        .is_some_and(|capacity| capacity >= DESKTOPINFO_MIN_ALLOC)
    {
        return None;
    }
    let desktop_base = read_volatile(pdeskinfo as *const u64);
    let desktop_limit = read_volatile((pdeskinfo + 0x08) as *const u64);
    if desktop_base != heap_base || desktop_limit != heap_base.checked_add(heap_size)? {
        return None;
    }
    Some(pdeskinfo)
}

unsafe fn ensure_win32k_threadinfo(thread_index: usize, client_teb: u64) -> bool {
    if !thread_ctx_index_valid(thread_index) {
        return false;
    }
    if thread_ctx_w32thread(thread_index) == 0 {
        if client_teb != 0 {
            set_thread_ctx_teb(thread_index, client_teb);
        }
        let Some(teb) = seed_win32k_callout_teb(thread_index) else {
            let tid = thread_ctx_tid(thread_index);
            print_str(b"[win32k-context] ERROR: could not allocate thread callout TEB for tid=");
            print_u64(tid);
            print_str(b"\n");
            return false;
        };
        prepare_ethread_for_win32k_callout(thread_index, teb);
        write_volatile((current_kpcr_va() + 0x30) as *mut u64, teb);
        write_volatile(current_w32thread_slot() as *mut u64, 0);

        let callout = read_volatile((WIN32_CALLOUTS + 8) as *const u64);
        if callout != 0 {
            let ethread = thread_ctx_ethread(thread_index);
            if thread_ctx_pi(thread_index) >= 12 {
                print_str(b"[win32k-init-phase] thread-begin pi/tid=");
                print_u64(thread_ctx_pi(thread_index));
                print_str(b"/");
                print_u64(thread_ctx_tid(thread_index));
                print_str(b"\n");
            }
            let status = {
                let Some(process_index) = current_process_context_index() else {
                    return false;
                };
                let Some(_phase) = begin_win32k_callout_phase(
                    process_index,
                    thread_index,
                    Win32kCalloutPhase::ThreadInitialize,
                ) else {
                    return false;
                };
                call_win32k_pe(
                    callout,
                    &[ethread, PS_W32_THREAD_CALLOUT_INITIALIZE],
                ) as i32
            };
            if thread_ctx_pi(thread_index) >= 12 {
                print_str(b"[win32k-init-phase] thread-end pi/tid=");
                print_u64(thread_ctx_pi(thread_index));
                print_str(b"/");
                print_u64(thread_ctx_tid(thread_index));
                print_str(b"\n");
            }
            let slot_value = read_volatile(current_w32thread_slot() as *const u64);
            if slot_value != 0 {
                set_thread_ctx_w32thread(thread_index, slot_value);
            } else {
                let field = read_volatile((ethread + KTHREAD_WIN32THREAD_OFF) as *const u64);
                if field != 0 {
                    set_thread_ctx_w32thread(thread_index, field);
                    write_volatile(current_w32thread_slot() as *mut u64, field);
                }
            }
            if let Some(process_index) = current_process_context_index() {
                publish_selected_context(process_index, thread_index);
            }
            let n = WIN32K_CLIENT_THREAD_CALLOUTS.fetch_add(1, Ordering::Relaxed);
            if n < 16 {
                let pi = thread_ctx_pi(thread_index);
                let tid = thread_ctx_tid(thread_index);
                print_str(b"[win32k-context] thread callout tid=");
                print_u64(tid);
                print_str(b" pi=");
                print_u64(pi);
                print_str(b" status=0x");
                print_hex(status as u32);
                print_str(b" pti=0x");
                let pti = thread_ctx_w32thread(thread_index);
                print_hex((pti >> 32) as u32);
                print_hex(pti as u32);
                print_str(b" teb=0x");
                print_hex((teb >> 32) as u32);
                print_hex(teb as u32);
                print_str(b"\n");
            }
        }
    }
    if thread_ctx_w32thread(thread_index) == 0 {
        let tid = thread_ctx_tid(thread_index);
        print_str(b"[win32k-context] ERROR: thread callout did not publish W32THREAD for tid=");
        print_u64(tid);
        print_str(b"\n");
        return false;
    }
    let thread = thread_ctx_w32thread(thread_index);
    write_volatile(current_w32thread_slot() as *mut u64, thread);
    init_threadinfo_placeholder(thread);
    let ethread = thread_ctx_ethread(thread_index);
    if ethread != 0 {
        write_volatile((ethread + KTHREAD_WIN32THREAD_OFF) as *mut u64, thread);
        if read_volatile(thread as *const u64) == 0 {
            write_volatile(thread as *mut u64, ethread);
        }
    }
    true
}

pub(crate) unsafe fn win32k_window_owner_pi(hwnd: u64) -> Option<u32> {
    let pwnd = resolve_window_handle(hwnd);
    if pwnd == 0 {
        return None;
    }
    let pti = read_volatile((pwnd + WND_HEAD_PTI_OFF) as *const u64);
    if pti == 0 {
        return None;
    }
    let thread_index = thread_context_index_for_w32thread(pti)?;
    let pid = thread_ctx_pid(thread_index);
    let process_index = process_context_index_for_pid(pid)?;
    Some(process_ctx_pi(process_index) as u32)
}

/// `VOID RtlInitEmptyUnicodeString(PUNICODE_STRING, PWSTR Buffer, USHORT MaximumLength)`.
extern "win64" fn s_rtl_init_empty_unicode_string(dest: *mut u8, buffer: u64, max_len: u64) {
    if dest.is_null() {
        return;
    }
    unsafe {
        write_unaligned(dest as *mut u16, 0); // Length
        write_unaligned((dest as *mut u16).add(1), max_len as u16); // MaximumLength
        write_unaligned(dest.add(8) as *mut u64, buffer); // Buffer
    }
}
/// `VOID RtlCopyUnicodeString(PUNICODE_STRING Dest, PCUNICODE_STRING Src)`.
extern "win64" fn s_rtl_copy_unicode_string(dest: *mut u8, src: *const u8) {
    unsafe { nt_compat_exports::rtl::copy_unicode_string_native(dest, src) }
}

/// Borrow the used UTF-16 units from a native `UNICODE_STRING` descriptor.
///
/// The descriptor is laid out as `{ USHORT Length, USHORT MaximumLength, padding, PWSTR Buffer }`
/// on x64. `Length` is a byte count and the string need not be NUL terminated.
unsafe fn rtl_unicode_slice<'a>(string: *const u8) -> &'a [u16] {
    if string.is_null() {
        return &[];
    }
    let length = read_unaligned(string as *const u16) as usize;
    let buffer = read_unaligned(string.add(8) as *const u64) as *const u16;
    if buffer.is_null() || length < 2 {
        return &[];
    }
    core::slice::from_raw_parts(buffer, length / 2)
}

/// `LONG RtlCompareUnicodeString(PCUNICODE_STRING, PCUNICODE_STRING, BOOLEAN)`.
extern "win64" fn s_rtl_compare_unicode_string(
    a: *const u8,
    b: *const u8,
    case_insensitive: u8,
) -> i32 {
    let (a, b) = unsafe { (rtl_unicode_slice(a), rtl_unicode_slice(b)) };
    match nt_compat_exports::rtl::compare_unicode(a, b, case_insensitive != 0) {
        core::cmp::Ordering::Less => -1,
        core::cmp::Ordering::Equal => 0,
        core::cmp::Ordering::Greater => 1,
    }
}

/// `BOOLEAN RtlEqualUnicodeString(PCUNICODE_STRING, PCUNICODE_STRING, BOOLEAN)`.
extern "win64" fn s_rtl_equal_unicode_string(
    a: *const u8,
    b: *const u8,
    case_insensitive: u8,
) -> u8 {
    let (a, b) = unsafe { (rtl_unicode_slice(a), rtl_unicode_slice(b)) };
    nt_compat_exports::rtl::equal_unicode(a, b, case_insensitive != 0) as u8
}

// wcslen is a pure primitive — shared in [`crate::ntoskrnl_shared`] (bound by name below).

/// `NTSTATUS RtlAppendUnicodeToString(PUNICODE_STRING Dest, PCWSTR Src)` — append a wide string.
extern "win64" fn s_rtl_append_unicode_to_string(dest: *mut u8, src: u64) -> i32 {
    if dest.is_null() {
        return STATUS_INVALID_PARAMETER_I32;
    }
    if src == 0 {
        return 0;
    }
    unsafe {
        let max = read_unaligned((dest as *const u16).add(1)) as u64; // MaximumLength (bytes)
        let buf = read_unaligned(dest.add(8) as *const u64);
        let current = read_unaligned(dest as *const u16) as u64;
        let source_bytes = s_wcslen(src).saturating_mul(2);
        if source_bytes > max.saturating_sub(current) {
            return STATUS_BUFFER_TOO_SMALL_I32;
        }
        if source_bytes != 0 && buf == 0 {
            return STATUS_ACCESS_VIOLATION_I32;
        }
        let mut offset = 0u64;
        while offset < source_bytes {
            write_unaligned(
                (buf + current + offset) as *mut u16,
                read_unaligned((src + offset) as *const u16),
            );
            offset += 2;
        }
        let length = current + source_bytes;
        write_unaligned(dest as *mut u16, length as u16);
        if max > length {
            write_unaligned((buf + length) as *mut u16, 0);
        }
    }
    0
}

/// `NTSTATUS RtlAppendUnicodeStringToString(PUNICODE_STRING, PCUNICODE_STRING)`.
extern "win64" fn s_rtl_append_unicode_string_to_string(dest: *mut u8, src: *const u8) -> i32 {
    if dest.is_null() || src.is_null() {
        return STATUS_INVALID_PARAMETER_I32;
    }
    unsafe {
        let source_length = read_unaligned(src as *const u16) as u64;
        let source_buffer = read_unaligned(src.add(8) as *const u64);
        let length = read_unaligned(dest as *const u16) as u64;
        let maximum = read_unaligned((dest as *const u16).add(1)) as u64;
        let buffer = read_unaligned(dest.add(8) as *const u64);
        if source_length > maximum.saturating_sub(length) {
            return STATUS_BUFFER_TOO_SMALL_I32;
        }
        if source_length != 0 && (source_buffer == 0 || buffer == 0) {
            return STATUS_ACCESS_VIOLATION_I32;
        }
        let mut offset = 0u64;
        while offset < source_length {
            write_volatile(
                (buffer + length + offset) as *mut u8,
                read_volatile((source_buffer + offset) as *const u8),
            );
            offset += 1;
        }
        let new_length = length + source_length;
        write_unaligned(dest as *mut u16, new_length as u16);
        if maximum > new_length {
            write_unaligned((buffer + new_length) as *mut u16, 0);
        }
    }
    0
}

/// `NTSTATUS RtlFormatCurrentUserKeyPath(PUNICODE_STRING)`.
extern "win64" fn s_rtl_format_current_user_key_path(key_path: *mut u8) -> i32 {
    const PREFIX: &[u8] = b"\\Registry\\User\\";
    if key_path.is_null() {
        return STATUS_INVALID_PARAMETER_I32;
    }
    unsafe {
        write_unaligned(key_path as *mut u16, 0);
        write_unaligned((key_path as *mut u16).add(1), 0);
        write_unaligned(key_path.add(8) as *mut u64, 0);

        let Some(process_index) = current_process_context_index() else {
            return STATUS_NO_TOKEN_I32;
        };
        let token = ensure_primary_token_object(process_index);
        if token == 0 {
            return STATUS_NO_TOKEN_I32;
        }
        let mut native_sid = [0u8; WIN32K_TOKEN_USER_SID_MAX];
        let Some(native_sid_len) = primary_token_user_sid(token, &mut native_sid) else {
            return STATUS_NO_TOKEN_I32;
        };

        let mut path = [0u16; 208];
        for (unit, byte) in path.iter_mut().zip(PREFIX) {
            *unit = *byte as u16;
        }
        let sid_units = match nt_security::write_native_sid_sddl_utf16(
            &native_sid[..native_sid_len],
            &mut path[PREFIX.len()..],
        ) {
            Ok(units) => units,
            Err(status) => return status as i32,
        };
        let units = PREFIX.len() + sid_units;
        let bytes = units * 2;
        let allocation_bytes = bytes + 2;
        let buffer = reclaiming_pool_alloc(allocation_bytes as u64);
        if buffer == 0 {
            return STATUS_NO_MEMORY;
        }
        for (index, unit) in path[..units].iter().enumerate() {
            write_unaligned((buffer + index as u64 * 2) as *mut u16, *unit);
        }
        write_unaligned((buffer + bytes as u64) as *mut u16, 0);
        write_unaligned(key_path as *mut u16, bytes as u16);
        write_unaligned((key_path as *mut u16).add(1), allocation_bytes as u16);
        write_unaligned(key_path.add(8) as *mut u64, buffer);
    }
    0
}

/// `VOID RtlFreeUnicodeString(PUNICODE_STRING)`.
extern "win64" fn s_rtl_free_unicode_string(string: *mut u8) {
    if string.is_null() {
        return;
    }
    unsafe {
        let buffer = read_unaligned(string.add(8) as *const u64);
        if buffer != 0 {
            // ntoskrnl RtlFreeUnicodeString is ExFreePoolWithTag(Buffer, TAG_USTR): win32k frees
            // strings it allocated itself with TAG_USTR this way, not only RtlCreateUnicodeString
            // copies. Route through the single strict pool-ownership free (boot 44538507382:
            // ~58k USTR buffers leaked while this freed only the reclaiming arena and ignored
            // its refusal).
            s_ex_free_pool_with_tag(buffer, u64::from(u32::from_le_bytes(*b"USTR")));
            write_unaligned(string as *mut u16, 0);
            write_unaligned((string as *mut u16).add(1), 0);
            write_unaligned(string.add(8) as *mut u64, 0);
        }
    }
}

/// `BOOLEAN RtlCreateUnicodeString(PUNICODE_STRING Dest, PCWSTR Src)` — allocate a NUL-terminated
/// copy of `Src` from the reclaiming win32k pool and point `Dest` at it. Returns TRUE on success.
extern "win64" fn s_rtl_create_unicode_string(dest: *mut u8, src: u64) -> u32 {
    if dest.is_null() {
        return 0;
    }
    unsafe {
        // Observe only units read by the original scan, including its terminator.
        let mut capture = None;
        let mut nul_seen = false;
        let mut n = 0u64;
        if src != 0 {
            loop {
                let unit = read_unaligned((src + n * 2) as *const u16);
                if unit == 0 {
                    nul_seen = true;
                    break;
                }
                if n >= 32768 {
                    break;
                }
                if n == 0 && unit == u16::from(b'\\') {
                    capture = font_path_receipt::CreateCapture::new();
                }
                if let Some(sample) = capture.as_mut() {
                    sample.scan_unit(unit);
                }
                n += 1;
            }
        }
        if !capture.as_mut().is_some_and(|sample| sample.select()) {
            capture = None;
        }
        let bytes = n * 2;
        let buf = reclaiming_pool_alloc(bytes + 2); // + NUL wchar
        if buf == 0 {
            font_path_receipt::trace_create(capture.as_ref(), n, nul_seen, None);
            return 0;
        }
        let mut i = 0u64;
        while i < bytes {
            let byte = read_volatile((src + i) as *const u8);
            write_volatile((buf + i) as *mut u8, byte);
            if let Some(sample) = capture.as_mut() {
                sample.copy_byte(byte);
            }
            i += 1;
        }
        write_unaligned((buf + bytes) as *mut u16, 0);
        write_unaligned(dest as *mut u16, bytes as u16); // Length
        write_unaligned((dest as *mut u16).add(1), (bytes + 2) as u16); // MaximumLength
        write_unaligned(dest.add(8) as *mut u64, buf); // Buffer
        font_path_receipt::trace_create(
            capture.as_ref(), n, nul_seen, Some((bytes as u16, (bytes + 2) as u16)),
        );
    }
    1
}

#[cold]
fn nls_contract_trap() -> ! {
    unsafe {
        print_str(b"[win32k-nls] validated runtime state is unavailable\n");
        core::arch::asm!("ud2", options(noreturn));
    }
}

unsafe fn win32k_nls_state() -> Win32kNlsState {
    let state = read_unaligned(WIN32K_NLS_STATE_VA as *const Win32kNlsState);
    let ansi_mb_end = (state.ansi_multi_byte_index as usize)
        .checked_mul(2)
        .and_then(|offset| offset.checked_add(256 * 2));
    let ansi_wide_end = (state.ansi_wide_byte_offset as usize).checked_add(0x1_0000);
    let oem_mb_end = (state.oem_multi_byte_index as usize)
        .checked_mul(2)
        .and_then(|offset| offset.checked_add(256 * 2));
    let upper_end = (state.upper_case_index as usize)
        .checked_add(state.upper_case_len as usize)
        .and_then(|words| words.checked_mul(2));
    if state.magic != WIN32K_NLS_STATE_MAGIC
        || state.ansi_code_page != 1252
        || state.oem_code_page != 437
        || state.ansi_size as u64 > NLS_ANSI_FRAMES * 0x1000
        || state.oem_size as u64 > NLS_OEM_FRAMES * 0x1000
        || state.case_size as u64 > NLS_CASE_FRAMES * 0x1000
        || ansi_mb_end.map_or(true, |end| end > state.ansi_size as usize)
        || ansi_wide_end.map_or(true, |end| end > state.ansi_size as usize)
        || oem_mb_end.map_or(true, |end| end > state.oem_size as usize)
        || upper_end.map_or(true, |end| end > state.case_size as usize)
    {
        nls_contract_trap();
    }
    state
}

unsafe fn nls_byte_to_unicode_table(base: u64, index: u32) -> &'static [u16] {
    core::slice::from_raw_parts((base + index as u64 * 2) as *const u16, 256)
}

unsafe fn nls_unicode_to_byte_table(base: u64, byte_offset: u32) -> &'static [u8] {
    core::slice::from_raw_parts((base + byte_offset as u64) as *const u8, 0x1_0000)
}

unsafe fn nls_upper_case_table(state: Win32kNlsState) -> &'static [u16] {
    core::slice::from_raw_parts(
        (NLS_CASE_VADDR + state.upper_case_index as u64 * 2) as *const u16,
        state.upper_case_len as usize,
    )
}

const STATUS_INVALID_PARAMETER_2: i32 = 0xC000_00F0u32 as i32;

unsafe fn sbcs_to_unicode_n(
    table: &[u16],
    unicode: *mut u16,
    max_bytes: u32,
    bytes_out: *mut u32,
    source: *const u8,
    source_bytes: u32,
) -> i32 {
    let capacity = (max_bytes / 2) as usize;
    let input_len = source_bytes as usize;
    if (capacity != 0 && unicode.is_null()) || (input_len != 0 && source.is_null()) {
        return STATUS_ACCESS_VIOLATION_I32;
    }
    let output: &mut [u16] = if capacity == 0 {
        &mut []
    } else {
        core::slice::from_raw_parts_mut(unicode, capacity)
    };
    let input: &[u8] = if input_len == 0 {
        &[]
    } else {
        core::slice::from_raw_parts(source, input_len)
    };
    let Some(written) = nt_nls::custom_cp_to_unicode_into(table, max_bytes as usize, input, output)
    else {
        nls_contract_trap();
    };
    if !bytes_out.is_null() {
        write_unaligned(bytes_out, (written * 2) as u32);
    }
    0
}

/// `VOID RtlGetDefaultCodePage(PUSHORT Ansi, PUSHORT Oem)`.
extern "win64" fn s_rtl_get_default_code_page(ansi: *mut u16, oem: *mut u16) {
    unsafe {
        let state = win32k_nls_state();
        if ansi.is_null() || oem.is_null() {
            nls_contract_trap();
        }
        write_unaligned(ansi, state.ansi_code_page);
        write_unaligned(oem, state.oem_code_page);
    }
}

/// `NTSTATUS RtlMultiByteToUnicodeN(...)`, backed by the validated CP1252 table.
extern "win64" fn s_rtl_multibyte_to_unicode_n(
    unicode: *mut u16,
    max_bytes: u32,
    bytes_out: *mut u32,
    mb: *const u8,
    mb_bytes: u32,
) -> i32 {
    unsafe {
        let state = win32k_nls_state();
        let table = nls_byte_to_unicode_table(NLS_ANSI_VADDR, state.ansi_multi_byte_index);
        sbcs_to_unicode_n(table, unicode, max_bytes, bytes_out, mb, mb_bytes)
    }
}

/// `NTSTATUS RtlOemToUnicodeN(...)`, backed by the validated CP437 table.
extern "win64" fn s_rtl_oem_to_unicode_n(
    unicode: *mut u16,
    max_bytes: u32,
    bytes_out: *mut u32,
    oem: *const u8,
    oem_bytes: u32,
) -> i32 {
    unsafe {
        let state = win32k_nls_state();
        let table = nls_byte_to_unicode_table(NLS_OEM_VADDR, state.oem_multi_byte_index);
        sbcs_to_unicode_n(table, unicode, max_bytes, bytes_out, oem, oem_bytes)
    }
}

/// `WCHAR RtlAnsiCharToUnicodeChar(PUCHAR *SourceCharacter)`.
extern "win64" fn s_rtl_ansi_char_to_unicode_char(source_character: *mut u64) -> u16 {
    unsafe {
        if source_character.is_null() {
            nls_contract_trap();
        }
        let source = read_unaligned(source_character);
        if source == 0 {
            nls_contract_trap();
        }
        let state = win32k_nls_state();
        let table = nls_byte_to_unicode_table(NLS_ANSI_VADDR, state.ansi_multi_byte_index);
        let result = table[read_volatile(source as *const u8) as usize];
        write_unaligned(source_character, source + 1);
        result
    }
}

/// `WCHAR RtlUpcaseUnicodeChar(WCHAR Source)`.
extern "win64" fn s_rtl_upcase_unicode_char(source: u16) -> u16 {
    unsafe {
        if source < b'a' as u16 {
            return source;
        }
        if source <= b'z' as u16 {
            return source - (b'a' - b'A') as u16;
        }
        let state = win32k_nls_state();
        let table = nls_upper_case_table(state);
        let Some(mapped) = nt_nls::nls_case_map(table, source) else {
            nls_contract_trap();
        };
        mapped
    }
}

/// `NTSTATUS RtlAnsiStringToUnicodeString(PUNICODE_STRING, PANSI_STRING, BOOLEAN)`.
extern "win64" fn s_rtl_ansi_string_to_unicode_string(
    destination: *mut u8,
    source: *const u8,
    allocate_destination: u8,
) -> i32 {
    unsafe {
        if destination.is_null() || source.is_null() {
            return STATUS_ACCESS_VIOLATION_I32;
        }
        let source_len = read_unaligned(source as *const u16) as usize;
        let source_buffer = read_unaligned(source.add(8) as *const u64);
        if source_len != 0 && source_buffer == 0 {
            return STATUS_ACCESS_VIOLATION_I32;
        }
        let Some(required) = source_len
            .checked_add(1)
            .and_then(|units| units.checked_mul(2))
        else {
            return STATUS_INVALID_PARAMETER_2;
        };
        if required > u16::MAX as usize {
            return STATUS_INVALID_PARAMETER_2;
        }
        let output_len = required - 2;
        write_unaligned(destination as *mut u16, output_len as u16);

        let output_buffer = if allocate_destination != 0 {
            write_unaligned((destination as *mut u16).add(1), required as u16);
            write_unaligned(destination.add(8) as *mut u64, 0);
            let buffer = reclaiming_pool_alloc(required as u64);
            if buffer == 0 {
                return STATUS_NO_MEMORY;
            }
            write_unaligned(destination.add(8) as *mut u64, buffer);
            buffer
        } else {
            let maximum = read_unaligned((destination as *const u16).add(1)) as usize;
            if output_len >= maximum {
                return STATUS_BUFFER_OVERFLOW;
            }
            read_unaligned(destination.add(8) as *const u64)
        };
        if output_buffer == 0 {
            return STATUS_ACCESS_VIOLATION_I32;
        }

        let mut written = 0u32;
        let status = s_rtl_multibyte_to_unicode_n(
            output_buffer as *mut u16,
            output_len as u32,
            &mut written,
            source_buffer as *const u8,
            source_len as u32,
        );
        if status != 0 {
            if allocate_destination != 0 {
                assert!(reclaiming_pool_free(output_buffer), "unicode conversion buffer lost its owner");
                write_unaligned(destination.add(8) as *mut u64, 0);
            }
            return status;
        }
        write_unaligned((output_buffer + written as u64) as *mut u16, 0);
        0
    }
}

/// `NTSTATUS RtlUnicodeToMultiByteSize(PULONG, PCWCH, ULONG)` for the validated SBCS ANSI page.
extern "win64" fn s_rtl_unicode_to_multibyte_size(
    multibyte_size: *mut u32,
    _unicode: *const u16,
    unicode_bytes: u32,
) -> i32 {
    unsafe {
        let _ = win32k_nls_state();
        if multibyte_size.is_null() {
            return STATUS_ACCESS_VIOLATION_I32;
        }
        write_unaligned(multibyte_size, unicode_bytes / 2);
    }
    0
}

/// `ULONG RtlxUnicodeStringToAnsiSize(PCUNICODE_STRING)`, including the terminator.
extern "win64" fn s_rtlx_unicode_string_to_ansi_size(source: *const u8) -> u32 {
    unsafe {
        let _ = win32k_nls_state();
        if source.is_null() {
            nls_contract_trap();
        }
        read_unaligned(source as *const u16) as u32 / 2 + 1
    }
}

/// `NTSTATUS RtlUnicodeStringToAnsiString(PANSI_STRING, PCUNICODE_STRING, BOOLEAN)`.
extern "win64" fn s_rtl_unicode_string_to_ansi_string(
    destination: *mut u8,
    source: *const u8,
    allocate_destination: u8,
) -> i32 {
    unsafe {
        if destination.is_null() || source.is_null() {
            return STATUS_ACCESS_VIOLATION_I32;
        }
        let source_bytes = read_unaligned(source as *const u16) as usize;
        if source_bytes & 1 != 0 {
            return STATUS_INVALID_PARAMETER_2;
        }
        let source_units = source_bytes / 2;
        let source_buffer = read_unaligned(source.add(8) as *const u64);
        if source_units != 0 && source_buffer == 0 {
            return STATUS_ACCESS_VIOLATION_I32;
        }
        let required = source_units + 1;
        if required > u16::MAX as usize {
            return STATUS_INVALID_PARAMETER_2;
        }
        write_unaligned(destination as *mut u16, source_units as u16);
        let (output_buffer, output_len, status) = if allocate_destination != 0 {
            write_unaligned((destination as *mut u16).add(1), required as u16);
            write_unaligned(destination.add(8) as *mut u64, 0);
            let buffer = reclaiming_pool_alloc(required as u64);
            if buffer == 0 {
                return STATUS_NO_MEMORY;
            }
            write_unaligned(destination.add(8) as *mut u64, buffer);
            (buffer, source_units, 0)
        } else {
            let maximum = read_unaligned((destination as *const u16).add(1)) as usize;
            if maximum == 0 {
                return STATUS_BUFFER_OVERFLOW;
            }
            let output_len = source_units.min(maximum - 1);
            let status = if output_len != source_units {
                write_unaligned(destination as *mut u16, output_len as u16);
                STATUS_BUFFER_OVERFLOW
            } else {
                0
            };
            (
                read_unaligned(destination.add(8) as *const u64),
                output_len,
                status,
            )
        };
        if output_buffer == 0 {
            return STATUS_ACCESS_VIOLATION_I32;
        }
        let state = win32k_nls_state();
        let wide_table = nls_unicode_to_byte_table(NLS_ANSI_VADDR, state.ansi_wide_byte_offset);
        let input: &[u16] = if source_units == 0 {
            &[]
        } else {
            core::slice::from_raw_parts(source_buffer as *const u16, source_units)
        };
        let output: &mut [u8] = if output_len == 0 {
            &mut []
        } else {
            core::slice::from_raw_parts_mut(output_buffer as *mut u8, output_len)
        };
        if nt_nls::unicode_to_custom_cp_into(wide_table, output_len, input, false, output).is_none()
        {
            nls_contract_trap();
        }
        write_volatile((output_buffer + output_len as u64) as *mut u8, 0);
        status
    }
}
/// `int _wcsnicmp(PCWSTR, PCWSTR, size_t)` — case-insensitive wide compare (0 = equal).
extern "win64" fn s_wcsnicmp(a: u64, b: u64, n: u64) -> i32 {
    unsafe {
        let mut i = 0u64;
        while i < n {
            let ca = read_unaligned((a + i * 2) as *const u16);
            let cb = read_unaligned((b + i * 2) as *const u16);
            let la = if (b'A' as u16..=b'Z' as u16).contains(&ca) {
                ca + 32
            } else {
                ca
            };
            let lb = if (b'A' as u16..=b'Z' as u16).contains(&cb) {
                cb + 32
            } else {
                cb
            };
            if la != lb {
                return if la < lb { -1 } else { 1 };
            }
            if ca == 0 {
                return 0;
            }
            i += 1;
        }
    }
    0
}


#[path = "win32k_subsystem/gdi_images.rs"]
mod gdi_images;
use gdi_images::*;
pub(crate) use gdi_images::{register_gdi_driver_image, gdi_driver_registered};

unsafe fn gdi_driver_leaf_from_wname(
    name_buf: u64,
    name_len: usize,
    out: &mut [u8],
) -> Option<usize> {
    if name_len == 0 || name_len % 2 != 0 || name_buf == 0 {
        return None;
    }
    let chars = name_len / 2;
    let mut start = 0usize;
    for i in 0..chars {
        let unit = read_unaligned((name_buf + (i * 2) as u64) as *const u16);
        if unit == b'\\' as u16 || unit == b'/' as u16 {
            start = i + 1;
        }
    }
    let leaf_chars = chars.checked_sub(start)?;
    if leaf_chars == 0 || leaf_chars > out.len() {
        return None;
    }
    for i in 0..leaf_chars {
        let unit = read_unaligned((name_buf + ((start + i) * 2) as u64) as *const u16);
        if unit > 0x7f {
            return None;
        }
        out[i] = (unit as u8).to_ascii_lowercase();
    }
    Some(leaf_chars)
}

#[path = "win32k_subsystem/gdi_image_call.rs"]
mod gdi_image_call;

extern "win64" fn s_zw_set_system_information(class: u64, buf: u64, len: u64) -> i32 {
    let _mode = unsafe { thread_execution::PreviousModeScope::enter(nt_kernel_abi::ps_hosted_x64::ThreadPreviousMode::KernelMode) };
    unsafe { gdi_image_call::set_information(class, buf, len) }
}

extern "win64" fn s_nt_set_system_information(class: u64, buf: u64, len: u64) -> i32 {
    let expected = match class { 26 => 0x38, 27 => 8, _ => return 0xc000_0003u32 as i32 };
    if len != expected { return 0xc000_0004u32 as i32; }
    if thread_execution::previous_mode() != 0 { return 0xc000_0061u32 as i32; }
    unsafe { gdi_image_call::set_information(class, buf, len) }
}
// --- video-device registry import + display miniport IOCTL intercept --------------------------
//
// win32k's EngpUpdateGraphicsDeviceList / InitDisplayDriver (ReactOS win32ss/gdi/eng/device.c +
// win32ss/user/ntuser/display.c) open registry keys through ntoskrnl imports. These trampolines now
// resolve those imports against the isolated Configuration Manager's mounted SYSTEM hive for
// service and keyboard-layout keys, plus the runtime video DeviceMap key published when the selected
// display route is registered. Each SYSTEM handle owns one CM lease and its resolved physical path;
// ZwQueryValueKey reads through that lease and ZwClose releases it exactly once.
// The video route's projected IO object identities and framebuffer IOCTL state are owned by `video_device`;
// win32k only carries opaque registry handles to the registry authority.

const STATUS_OBJECT_NAME_NOT_FOUND: i32 = 0xC000_0034u32 as i32;
const STATUS_BUFFER_OVERFLOW: i32 = 0x8000_0005u32 as i32;
const RTL_REGISTRY_HANDLE: u32 = 0x4000_0000;
const RTL_QUERY_REGISTRY_SUBKEY: u32 = 0x0000_0001;
const RTL_QUERY_REGISTRY_REQUIRED: u32 = 0x0000_0004;
const RTL_QUERY_REGISTRY_NOVALUE: u32 = 0x0000_0008;
const RTL_QUERY_REGISTRY_DIRECT: u32 = 0x0000_0020;
const RTL_QUERY_REGISTRY_TABLE_SIZE: u64 = 56;
const REG_NONE: u32 = 0;
const REG_DWORD: u32 = 4;
const WIN32K_REGISTRY_PATH_MAX: usize = 384;
const WIN32K_REGISTRY_KEY_LEN: u64 = 0;
const WIN32K_REGISTRY_VALUE_LEN: u64 = 4;
const WIN32K_REGISTRY_VALUE_TYPE: u64 = 8;
const WIN32K_REGISTRY_DATA_LEN: u64 = 12;
const WIN32K_REGISTRY_DESIRED_ACCESS: u64 = 16;
const WIN32K_REGISTRY_ATTRIBUTES: u64 = 20;
const WIN32K_REGISTRY_SECURITY_LEN: u64 = 24;
const WIN32K_REGISTRY_PREVIOUS_MODE: u64 = 28;
const WIN32K_REGISTRY_KEY_OFF: u64 = 32;
const WIN32K_REGISTRY_VALUE_OFF: u64 = WIN32K_REGISTRY_KEY_OFF + WIN32K_REGISTRY_PATH_MAX as u64;
const WIN32K_REGISTRY_DATA_OFF: u64 = WIN32K_REGISTRY_VALUE_OFF + WIN32K_REGISTRY_PATH_MAX as u64;
const WIN32K_REGISTRY_VALUE_CAP: usize = WIN32K_REGISTRY_BYTES - WIN32K_REGISTRY_DATA_OFF as usize;
const WIN32K_REGISTRY_OP_OPEN: u64 = 1;
const WIN32K_REGISTRY_OP_CLOSE: u64 = 2;
const WIN32K_REGISTRY_OP_QUERY_VALUE: u64 = 3;
const WIN32K_REGISTRY_OP_QUERY_KEY: u64 = 4;
const WIN32K_REGISTRY_OP_ENUMERATE_VALUE: u64 = 5;
const WIN32K_REGISTRY_OP_BEGIN_SET_VALUE: u64 = 6;
const WIN32K_REGISTRY_OP_APPEND_SET_VALUE: u64 = 7;
const WIN32K_REGISTRY_OP_COMMIT_SET_VALUE: u64 = 8;
const WIN32K_REGISTRY_OP_ABORT_SET_VALUE: u64 = 9;
const WIN32K_REGISTRY_OP_DELETE_VALUE: u64 = 10;
const WIN32K_REGISTRY_OP_CREATE_KEY: u64 = 11;
const WIN32K_REGISTRY_OP_PUBLISH: u64 = 12;
const WIN32K_REGISTRY_OP_ABORT: u64 = 13;
const WIN32K_REGISTRY_OP_IS_KEY: u64 = 14;
pub(crate) const WIN32K_REGISTRY_OP_OPEN_DEVICE_KEY: u64 = 15;
pub(crate) const WIN32K_REGISTRY_OP_SYNC_INVALIDATE_RELATIONS: u64 = 16;
const WIN32K_REGISTRY_USE_PREVIOUS_MODE: u64 = 1 << 63;
#[path = "win32k_subsystem/device_registry.rs"]
mod device_registry;
pub(crate) mod wddm_bridge;
mod desktop_parse;
#[path = "win32k_subsystem/device_relations.rs"]
mod device_relations;
#[path = "win32k_registry_deferred_value.rs"]
mod win32k_registry_deferred_value;
const REG_OPTION_VOLATILE: u32 = 0x0000_0001;
const REG_OPTION_CREATE_LINK: u32 = 0x0000_0002;
const REG_OPTION_BACKUP_RESTORE: u32 = 0x0000_0004;
const REG_OPTION_OPEN_LINK: u32 = 0x0000_0008;
const REG_OPTION_VALID_MASK: u32 = REG_OPTION_VOLATILE
    | REG_OPTION_CREATE_LINK
    | REG_OPTION_BACKUP_RESTORE
    | REG_OPTION_OPEN_LINK;
const _: () = assert!(
    WIN32K_REGISTRY_DATA_OFF + WIN32K_REGISTRY_VALUE_CAP as u64 <= WIN32K_REGISTRY_BYTES as u64
);


struct Win32kRegistrySubject(Option<nt_user_host::registry_subject::RegistrySubject>);

impl Drop for Win32kRegistrySubject {
    fn drop(&mut self) {
        if let Some(subject) = self.0.as_mut() {
            unsafe { crate::with_provider_security_managers(|_, tokens| subject.release(tokens)) }
                .expect("captured Win32k registry subject owns its original tokens");
        }
    }
}

struct Win32kRegistryDescriptorMemory;

impl nt_security::ClientMemory for Win32kRegistryDescriptorMemory {
    fn read(&self, address: u64, output: &mut [u8]) -> bool {
        if address == 0 || address.checked_add(output.len() as u64).is_none() { return false; }
        unsafe { core::ptr::copy_nonoverlapping(address as *const u8, output.as_mut_ptr(), output.len()); }
        true
    }
}

unsafe fn stage_win32k_registry_metadata(desired: u64, attributes: u64, previous_mode: bool) -> Result<(), i32> {
    if desired > u32::MAX as u64 || attributes == 0 || read_unaligned(attributes as *const u32) != 48 {
        return Err(STATUS_INVALID_PARAMETER_I32);
    }
    let descriptor = read_unaligned((attributes + 32) as *const u64);
    let bytes = if descriptor == 0 { Vec::new() } else {
        nt_security::capture_security_descriptor_bytes(&Win32kRegistryDescriptorMemory, descriptor).map_err(|status| status as i32)?
    };
    if bytes.len() > WIN32K_REGISTRY_VALUE_CAP { return Err(STATUS_BUFFER_TOO_SMALL_I32); }
    core::ptr::copy_nonoverlapping(bytes.as_ptr(), (WIN32K_REGISTRY_VADDR + WIN32K_REGISTRY_DATA_OFF) as *mut u8, bytes.len());
    write_volatile((WIN32K_REGISTRY_VADDR + WIN32K_REGISTRY_SECURITY_LEN) as *mut u32, bytes.len() as u32);
    write_volatile((WIN32K_REGISTRY_VADDR + WIN32K_REGISTRY_DESIRED_ACCESS) as *mut u32, desired as u32);
    write_volatile((WIN32K_REGISTRY_VADDR + WIN32K_REGISTRY_ATTRIBUTES) as *mut u32, read_unaligned((attributes + 24) as *const u32));
    write_volatile((WIN32K_REGISTRY_VADDR + WIN32K_REGISTRY_PREVIOUS_MODE) as *mut u32, u32::from(previous_mode));
    Ok(())
}

pub(crate) struct DisplayRegistrySpec<'a> {
    pub(crate) display_driver_leaf: &'a [u8],
    pub(crate) device_description: &'a [u8],
    pub(crate) framebuffer_size: u64,
    pub(crate) mode: DisplayModeSpec,
}

#[derive(Clone, Copy)]
pub(crate) struct DisplayModeSpec {
    pub(crate) width: u32,
    pub(crate) height: u32,
    pub(crate) stride: u32,
}

fn is_win32k_reg_handle(handle: u64) -> bool {
    unsafe { win32k_registry_broker_call(WIN32K_REGISTRY_OP_IS_KEY, handle).0 == 0 }
}

fn win32k_reg_path_is_absolute(path: &[u8]) -> bool {
    path.first() == Some(&b'\\')
}

unsafe fn read_unicode_string_ascii_lower(ustr: u64) -> Option<Vec<u8>> {
    if ustr == 0 {
        return None;
    }
    let len = read_unaligned(ustr as *const u16) as usize;
    if len % 2 != 0 {
        return None;
    }
    let chars = len / 2;
    let buf = read_unaligned((ustr + 8) as *const u64);
    if chars != 0 && buf == 0 {
        return None;
    }
    let mut out = Vec::new();
    out.try_reserve_exact(chars).ok()?;
    for i in 0..chars {
        let unit = read_unaligned((buf + (i * 2) as u64) as *const u16);
        if unit > 0x7f {
            return None;
        }
        out.push((unit as u8).to_ascii_lowercase());
    }
    Some(out)
}

unsafe fn read_unicode_string_utf8(ustr: u64, trim_trailing_nuls: bool) -> Result<Vec<u8>, i32> {
    if ustr == 0 {
        return Err(STATUS_ACCESS_VIOLATION_I32);
    }
    let len = read_unaligned(ustr as *const u16) as usize;
    if len > 32_767 || len & 1 != 0 {
        return Err(STATUS_INVALID_PARAMETER_I32);
    }
    let chars = len / 2;
    let buf = read_unaligned((ustr + 8) as *const u64);
    if chars != 0 && buf == 0 {
        return Err(STATUS_ACCESS_VIOLATION_I32);
    }
    let mut units = Vec::new();
    units
        .try_reserve_exact(chars)
        .map_err(|_| STATUS_INSUFFICIENT_RESOURCES_I32)?;
    for index in 0..chars {
        units.push(read_unaligned((buf + index as u64 * 2) as *const u16));
    }
    if trim_trailing_nuls {
        while units.last() == Some(&0) {
            units.pop();
        }
    }
    if units.contains(&0) {
        return Err(STATUS_INVALID_PARAMETER_I32);
    }
    let capacity = chars
        .checked_mul(3)
        .ok_or(STATUS_INSUFFICIENT_RESOURCES_I32)?;
    let mut value = alloc::string::String::new();
    value
        .try_reserve_exact(capacity)
        .map_err(|_| STATUS_INSUFFICIENT_RESOURCES_I32)?;
    for decoded in core::char::decode_utf16(units.into_iter()) {
        value.push(decoded.map_err(|_| STATUS_INVALID_PARAMETER_I32)?);
    }
    Ok(value.into_bytes())
}

unsafe fn read_wide_cstr_ascii_lower(ptr: u64) -> Option<Vec<u8>> {
    if ptr == 0 {
        return None;
    }
    let mut out = Vec::new();
    out.try_reserve_exact(64).ok()?;
    for index in 0..256usize {
        let unit = read_unaligned((ptr + index as u64 * 2) as *const u16);
        if unit == 0 {
            return Some(out);
        }
        if unit > 0x7f {
            return None;
        }
        out.push((unit as u8).to_ascii_lowercase());
    }
    None
}

unsafe fn write_win32k_registry_ascii(len_off: u64, data_off: u64, value: &[u8]) -> bool {
    if value.len() > WIN32K_REGISTRY_PATH_MAX || value.iter().any(|byte| *byte == 0 || *byte > 0x7f)
    {
        return false;
    }
    write_volatile(
        (WIN32K_REGISTRY_VADDR + len_off) as *mut u32,
        value.len() as u32,
    );
    for (index, byte) in value.iter().copied().enumerate() {
        write_volatile(
            (WIN32K_REGISTRY_VADDR + data_off + index as u64) as *mut u8,
            byte,
        );
    }
    true
}

unsafe fn write_win32k_registry_bytes(
    len_off: u64,
    data_off: u64,
    value: &[u8],
) -> bool {
    if value.len() > u32::MAX as usize
        || data_off
            .checked_add(value.len() as u64)
            .is_none_or(|end| end > WIN32K_REGISTRY_BYTES as u64)
    {
        return false;
    }
    write_volatile(
        (WIN32K_REGISTRY_VADDR + len_off) as *mut u32,
        value.len() as u32,
    );
    for (index, byte) in value.iter().copied().enumerate() {
        write_volatile(
            (WIN32K_REGISTRY_VADDR + data_off + index as u64) as *mut u8,
            byte,
        );
    }
    true
}

unsafe fn read_win32k_registry_ascii(len_off: u64, data_off: u64) -> Option<Vec<u8>> {
    let len = read_volatile((WIN32K_REGISTRY_VADDR + len_off) as *const u32) as usize;
    if len > WIN32K_REGISTRY_PATH_MAX {
        return None;
    }
    let mut value = Vec::new();
    value.try_reserve_exact(len).ok()?;
    for index in 0..len {
        let byte = read_volatile((WIN32K_REGISTRY_VADDR + data_off + index as u64) as *const u8);
        if byte == 0 || byte > 0x7f {
            return None;
        }
        value.push(byte);
    }
    Some(value)
}

unsafe fn read_win32k_registry_bytes(len_off: u64, data_off: u64) -> Option<Vec<u8>> {
    let len = read_volatile((WIN32K_REGISTRY_VADDR + len_off) as *const u32) as usize;
    if data_off
        .checked_add(len as u64)
        .is_none_or(|end| end > WIN32K_REGISTRY_BYTES as u64)
    {
        return None;
    }
    let mut value = Vec::new();
    value.try_reserve_exact(len).ok()?;
    for index in 0..len {
        value.push(read_volatile(
            (WIN32K_REGISTRY_VADDR + data_off + index as u64) as *const u8,
        ));
    }
    Some(value)
}

unsafe fn win32k_registry_broker_call(op: u64, arg: u64) -> (i32, u64, u64) {
    let (_label, status, out1, out2, _) =
        crate::driver_launch::call_on4((W32_REGISTRY_LABEL << 12) | 2, op, arg, 0, 0);
    (status as u32 as i32, out1, out2)
}

unsafe fn acknowledge_win32k_registry_output(handle: u64, previous_mode: bool) -> i32 {
    let mode = if previous_mode { WIN32K_REGISTRY_USE_PREVIOUS_MODE } else { 0 };
    let (info, raw, first, second, reserved) = crate::driver_launch::call_on4_raw(
        (W32_REGISTRY_LABEL << 12) | 4, WIN32K_REGISTRY_OP_PUBLISH | mode, handle, 0, 0);
    if info != 4 || first != 0 || second != 0 || reserved != 0
        || (raw != raw as u32 as u64 && raw != raw as u32 as i32 as i64 as u64)
    {
        crate::provider_bugcheck::report(0xc4, [W32_REGISTRY_LABEL, WIN32K_REGISTRY_OP_PUBLISH, info, raw]);
    }
    let status = raw as u32 as i32;
    if status != 0 {
        let (info, raw, first, second, reserved) = crate::driver_launch::call_on4_raw(
            (W32_REGISTRY_LABEL << 12) | 4, WIN32K_REGISTRY_OP_ABORT | mode, handle, 0, 0);
        if info != 4 || raw != 0 || first != 0 || second != 0 || reserved != 0 {
            crate::provider_bugcheck::report(0xc4, [W32_REGISTRY_LABEL, WIN32K_REGISTRY_OP_ABORT, info, raw]);
        }
    }
    status
}

unsafe fn win32k_registry_broker_call_with_param(
    op: u64,
    arg: u64,
    param: u64,
) -> (i32, u64, u64) {
    let (_label, status, out1, out2, _) =
        crate::driver_launch::call_on4((W32_REGISTRY_LABEL << 12) | 3, op, arg, param, 0);
    (status as u32 as i32, out1, out2)
}

unsafe fn win32k_registry_broker_call_with_params(
    op: u64,
    arg: u64,
    param1: u64,
    param2: u64,
) -> (i32, u64, u64) {
    let (_label, status, out1, out2, _) = crate::driver_launch::call_on4(
        (W32_REGISTRY_LABEL << 12) | 4,
        op,
        arg,
        param1,
        param2,
    );
    (status as u32 as i32, out1, out2)
}

unsafe fn win32k_event_broker_call(
    op: u64,
    arg1: u64,
    arg2: u64,
    arg3: u64,
) -> (i32, u64, u64, u64) {
    let (_label, status, out1, out2, out3) =
        crate::driver_launch::call_on4((W32_EVENT_LABEL << 12) | 4, op, arg1, arg2, arg3);
    (status as u32 as i32, out1, out2, out3)
}

static WIN32K_EVENT_RECLAIM_ACK_ID: AtomicU64 = AtomicU64::new(0);
static WIN32K_EVENT_RECLAIM_ACK_BODY: AtomicU64 = AtomicU64::new(0);
static WIN32K_EVENT_RECLAIM_EPOCH: AtomicU64 = AtomicU64::new(0);
static WIN32K_EVENT_RECLAIM_REDRIVE: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);
static WIN32K_EVENT_RECLAIM_DRAIN_ACTIVE: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);

unsafe fn event_reclaim_pending_marker() -> &'static AtomicU64 {
    &*((WIN32K_SHARED_VADDR + SH_EVENT_RECLAIM_PENDING) as *const AtomicU64)
}

struct EventReclaimDrainGuard;

impl EventReclaimDrainGuard {
    fn try_acquire() -> Option<Self> {
        WIN32K_EVENT_RECLAIM_DRAIN_ACTIVE
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .ok()
            .map(|_| Self)
    }
}

impl Drop for EventReclaimDrainGuard {
    fn drop(&mut self) {
        WIN32K_EVENT_RECLAIM_DRAIN_ACTIVE.store(false, Ordering::Release);
    }
}

pub(crate) unsafe fn mark_event_provider_reclaim_pending() {
    if WIN32K_EVENT_RECLAIM_EPOCH
        .try_update(Ordering::AcqRel, Ordering::Acquire, |epoch| epoch.checked_add(1))
        .is_err()
    {
        park();
    }
    event_reclaim_pending_marker().store(1, Ordering::Release);
}

unsafe fn drain_retired_event_provider_bodies() -> bool {
    loop {
        let Some(drain) = EventReclaimDrainGuard::try_acquire() else {
            WIN32K_EVENT_RECLAIM_REDRIVE.store(true, Ordering::Release);
            if WIN32K_EVENT_RECLAIM_DRAIN_ACTIVE.load(Ordering::Acquire) {
                return true;
            }
            continue;
        };
        let result = drain_retired_event_provider_bodies_owned();
        drop(drain);
        if !result {
            return false;
        }
        if !WIN32K_EVENT_RECLAIM_REDRIVE.swap(false, Ordering::AcqRel) {
            return true;
        }
    }
}

unsafe fn drain_retired_event_provider_bodies_owned() -> bool {
    loop {
        let pending_id = WIN32K_EVENT_RECLAIM_ACK_ID.load(Ordering::Acquire);
        let pending_body = WIN32K_EVENT_RECLAIM_ACK_BODY.load(Ordering::Acquire);
        if pending_id != 0 || pending_body != 0 {
            if pending_id == 0 || pending_body == 0 {
                return false;
            }
            let (status, _, _, _) = win32k_event_broker_call(
                W32_EVENT_OP_ACK_RECLAIM,
                pending_id,
                pending_body,
                0,
            );
            if status != 0 {
                return false;
            }
            WIN32K_EVENT_RECLAIM_ACK_BODY.store(0, Ordering::Release);
            WIN32K_EVENT_RECLAIM_ACK_ID.store(0, Ordering::Release);
            continue;
        }
        let epoch = WIN32K_EVENT_RECLAIM_EPOCH.load(Ordering::Acquire);
        let (status, id, body, _) =
            win32k_event_broker_call(W32_EVENT_OP_DRAIN_RECLAIM, 0, 0, 0);
        if status != 0 {
            return false;
        }
        if id == 0 && body == 0 {
            if WIN32K_EVENT_RECLAIM_EPOCH.load(Ordering::Acquire) != epoch {
                continue;
            }
            event_reclaim_pending_marker().store(0, Ordering::Release);
            if WIN32K_EVENT_RECLAIM_EPOCH.load(Ordering::Acquire) != epoch {
                event_reclaim_pending_marker().store(1, Ordering::Release);
                continue;
            }
            return true;
        }
        if id == 0 || body == 0 {
            return false;
        }
        let reclaim = match provider_event_projection_begin_reclaim(body, id) {
            Ok(reclaim) => reclaim,
            Err(nt_kernel_exec::ProviderEventProjectionError::ActiveLeases) => return true,
            Err(_) => return false,
        };
        if !provider_pool_release_owned_with_projection(&[(
            body,
            nt_kernel_exec::kevent::kevent_layout::SIZE_OF as u64,
        )], Some(reclaim))
        {
            print_str(b"[win32k-event] fatal projected Event reclaim failure\n");
            park();
        }
        WIN32K_EVENT_RECLAIM_ACK_ID.store(id, Ordering::Release);
        WIN32K_EVENT_RECLAIM_ACK_BODY.store(body, Ordering::Release);
    }
}

unsafe fn service_win32k_registry_begin_set(
    caller: nt_process::native_handle::NativeHandleCaller,
    handle: u64,
    value_type: u64,
    total_len: u64,
) -> Result<u64, i32> {
    if value_type > u32::MAX as u64 || total_len > 0x8000_0000 {
        return Err(STATUS_INVALID_PARAMETER_I32);
    }
    let name = read_win32k_registry_bytes(WIN32K_REGISTRY_VALUE_LEN, WIN32K_REGISTRY_VALUE_OFF)
        .ok_or(STATUS_INVALID_PARAMETER_I32)?;
    let name = alloc::string::String::from_utf8(name).map_err(|_| STATUS_INVALID_PARAMETER_I32)?;
    let target = crate::driver_launch::driver_registry_handles::driver_registry_handle_slot(caller, handle, 2)?.target;
    let total_len = usize::try_from(total_len).map_err(|_| STATUS_INVALID_PARAMETER_I32)?;
    crate::driver_launch::driver_registry_value_transfers::begin(caller, handle, target, &name, value_type as u32, total_len)
}

unsafe fn service_win32k_registry_append_set(
    caller: nt_process::native_handle::NativeHandleCaller,
    handle: u64,
    token: u64,
    transfer_position: u64,
    staged_data_len: usize,
) -> Result<(), i32> {
    let total_len = (transfer_position >> 32) as u32 as usize;
    let offset = transfer_position as u32 as usize;
    if staged_data_len == 0
        || staged_data_len > WIN32K_REGISTRY_VALUE_CAP
        || offset
            .checked_add(staged_data_len)
            .is_none_or(|end| end > total_len)
    {
        return Err(STATUS_INVALID_PARAMETER_I32);
    }
    let data = core::slice::from_raw_parts(
        (WIN32K_REGISTRY_VADDR + WIN32K_REGISTRY_DATA_OFF) as *const u8,
        staged_data_len,
    );
    crate::driver_launch::driver_registry_value_transfers::append(caller, handle, token, total_len, offset, data)
}

unsafe fn service_win32k_registry_abort_set(
    caller: nt_process::native_handle::NativeHandleCaller,
    handle: u64,
    token: u64,
    total_len: u64,
) -> Result<(), i32> {
    crate::driver_launch::driver_registry_value_transfers::abort(caller, handle, token, usize::try_from(total_len).map_err(|_| STATUS_INVALID_PARAMETER_I32)?)
}

unsafe fn service_win32k_registry_commit_set(
    caller: nt_process::native_handle::NativeHandleCaller,
    handle: u64,
    token: u64,
    total_len: u64,
) -> Result<(), i32> {
    crate::driver_launch::driver_registry_value_transfers::commit(caller, handle, token, usize::try_from(total_len).map_err(|_| STATUS_INVALID_PARAMETER_I32)?)
}

unsafe fn service_win32k_registry_delete_value(caller: nt_process::native_handle::NativeHandleCaller, handle: u64) -> Result<(), i32> {
    let name = read_win32k_registry_bytes(WIN32K_REGISTRY_VALUE_LEN, WIN32K_REGISTRY_VALUE_OFF)
        .ok_or(STATUS_INVALID_PARAMETER_I32)?;
    let name = alloc::string::String::from_utf8(name).map_err(|_| STATUS_INVALID_PARAMETER_I32)?;
    let target = crate::driver_launch::driver_registry_handles::driver_registry_handle_slot(caller, handle, 2)?.target;
    crate::driver_launch::driver_registry_operations::delete_value(target, &name)
}

unsafe fn service_win32k_registry_create(
    caller: nt_process::native_handle::NativeHandleCaller,
    metadata: &mut crate::driver_launch::DriverRegistryOpenMetadata,
    subject: &nt_user_host::registry_subject::RegistrySubject,
    root: u64,
    create_options: u64,
    class_present: u64,
) -> Result<crate::driver_launch::DriverRegistryCreateResult, i32> {
    if create_options > u32::MAX as u64 || class_present > 1 {
        return Err(STATUS_INVALID_PARAMETER_I32);
    }
    let create_options = create_options as u32;
    if create_options & !REG_OPTION_VALID_MASK != 0 {
        return Err(STATUS_INVALID_PARAMETER_I32);
    }
    let path_len = read_volatile(
        (WIN32K_REGISTRY_VADDR + WIN32K_REGISTRY_KEY_LEN) as *const u32,
    ) as usize;
    let class_len = read_volatile(
        (WIN32K_REGISTRY_VADDR + WIN32K_REGISTRY_VALUE_LEN) as *const u32,
    ) as usize;
    if path_len == 0
        || (class_present == 0 && class_len != 0)
        || WIN32K_REGISTRY_KEY_OFF
            .checked_add(path_len as u64)
            .and_then(|offset| offset.checked_add(class_len as u64))
            .is_none_or(|end| end > WIN32K_REGISTRY_DATA_OFF)
    {
        return Err(STATUS_INVALID_PARAMETER_I32);
    }
    let path = read_win32k_registry_bytes(WIN32K_REGISTRY_KEY_LEN, WIN32K_REGISTRY_KEY_OFF)
        .ok_or(STATUS_INVALID_PARAMETER_I32)?;
    let class = if class_present != 0 {
        let bytes = read_win32k_registry_bytes(
            WIN32K_REGISTRY_VALUE_LEN,
            WIN32K_REGISTRY_KEY_OFF + path_len as u64,
        )
        .ok_or(STATUS_INVALID_PARAMETER_I32)?;
        Some(
            alloc::string::String::from_utf8(bytes)
                .map_err(|_| STATUS_INVALID_PARAMETER_I32)?,
        )
    } else {
        None
    };
    if !win32k_reg_path_is_absolute(&path) {
        if root == 0 { return Err(0xc000_003au32 as i32); }
        metadata.root_handle = Some(root);
    }
    let name = core::str::from_utf8(&path).map_err(|_| STATUS_INVALID_PARAMETER_I32)?;
    if name.contains('\0') { return Err(STATUS_INVALID_PARAMETER_I32); }

    Ok(crate::driver_launch::service_hosted_driver_create_registry_path(
        caller, name, create_options, metadata, subject, class.as_deref(),
    ))
}

unsafe fn service_win32k_registry_open(caller: nt_process::native_handle::NativeHandleCaller,
    metadata: &mut crate::driver_launch::DriverRegistryOpenMetadata,
    subject: &nt_user_host::registry_subject::RegistrySubject,
    root: u64, path: &[u8]) -> Result<u64, i32> {
    if !win32k_reg_path_is_absolute(path) {
        if root == 0 { return Err(0xc000_003au32 as i32); }
        metadata.root_handle = Some(root);
    }
    let name = core::str::from_utf8(path).map_err(|_| STATUS_INVALID_PARAMETER_I32)?;
    if name.contains('\0') { return Err(STATUS_INVALID_PARAMETER_I32); }
    let (status, handle, _) = crate::driver_launch::service_hosted_driver_open_registry_path(caller, name, metadata, subject);
    if status == 0 { Ok(handle) } else { Err(status) }
}

unsafe fn service_win32k_registry_query(
    caller: nt_process::native_handle::NativeHandleCaller,
    dispatch: crate::driver_launch::driver_registry_handles::RegistryPublicationDispatch,
    handle: u64,
    name: &[u8],
) -> Result<(u32, Vec<u8>), i32> {
    let slot = crate::driver_launch::driver_registry_handles::driver_registry_handle_slot(caller, handle, 1)?;
    let name = core::str::from_utf8(name).map_err(|_| STATUS_OBJECT_NAME_NOT_FOUND)?;
    let result = crate::driver_launch::driver_registry_operations::query_value(slot.target, name);
    font_path_receipt::root_query(dispatch, &slot, name, &result);
    result
}

/// Service one pointer-free registry request from the win32k component. This is called only by the
/// executive-side component pump, which owns the Configuration Manager transport and handle table.
pub(crate) unsafe fn service_registry_request(
    channel: &crate::spawn_hosts::PumpChannel,
    reply_cap: u64,
    mi: u64,
    op: u64,
    arg: u64,
    param1: u64,
    param2: u64,
) -> crate::registry_mutation_work::ProviderRegistryResult {
    use crate::registry_mutation_work::ProviderRegistryResult;
    if op == WIN32K_REGISTRY_OP_OPEN_DEVICE_KEY {
        return ProviderRegistryResult::Ready(device_registry::service(
            channel, reply_cap, mi, arg, param1, param2,
        ));
    }
    if op == WIN32K_REGISTRY_OP_SYNC_INVALIDATE_RELATIONS {
        return match crate::driver_launch::hosted_sync_relations::submit(
            channel, reply_cap, mi, arg, param1, param2,
        ) {
            Some(status) => ProviderRegistryResult::Ready((status, 0, 0)),
            None => ProviderRegistryResult::Deferred,
        };
    }
    if let Some(result) = win32k_registry_deferred_value::route(
        channel, op, arg, param1, param2,
    ) {
        return result;
    }
    if op & !WIN32K_REGISTRY_USE_PREVIOUS_MODE != WIN32K_REGISTRY_OP_CREATE_KEY {
        return ProviderRegistryResult::Ready(service_registry_request_sync(
            channel, op, arg, param1, param2,
        ));
    }
    let caller = match crate::provider_registry_caller::resolve(channel) {
        Ok(caller) => caller,
        Err(status) => return ProviderRegistryResult::Ready((status as i32, 0, 0)),
    };
    let previous_mode = op & WIN32K_REGISTRY_USE_PREVIOUS_MODE != 0
        || read_volatile((WIN32K_REGISTRY_VADDR + WIN32K_REGISTRY_PREVIOUS_MODE) as *const u32) != 0;
    let caller = if previous_mode && channel.logical_caller.is_some() {
        match crate::with_provider_process_manager(|pm| {
            pm.capture_native_handle_caller(caller.original_thread(), nt_types::AccessMode::UserMode)
        }) {
            Ok(caller) => caller,
            Err(status) => return ProviderRegistryResult::Ready((status as i32, 0, 0)),
        }
    } else {
        caller
    };
    let dispatch = match crate::driver_launch::driver_registry_handles::RegistryPublicationDispatch::capture(channel) {
        Ok(dispatch) => dispatch,
        Err(status) => return ProviderRegistryResult::Ready((status as i32, 0, 0)),
    };
    let length = read_volatile((WIN32K_REGISTRY_VADDR + WIN32K_REGISTRY_SECURITY_LEN) as *const u32) as usize;
    if length > WIN32K_REGISTRY_VALUE_CAP {
        return ProviderRegistryResult::Ready((STATUS_INVALID_PARAMETER_I32, 0, 0));
    }
    let attributes = read_volatile((WIN32K_REGISTRY_VADDR + WIN32K_REGISTRY_ATTRIBUTES) as *const u32);
    if attributes & !0x6c2 != 0 {
        return ProviderRegistryResult::Ready((STATUS_INVALID_PARAMETER_I32, 0, 0));
    }
    let mut metadata = crate::driver_launch::DriverRegistryOpenMetadata {
        dispatch,
        root_handle: None,
        desired_access: read_volatile((WIN32K_REGISTRY_VADDR + WIN32K_REGISTRY_DESIRED_ACCESS) as *const u32),
        attributes,
        security_descriptor: (length != 0).then(|| {
            core::slice::from_raw_parts((WIN32K_REGISTRY_VADDR + WIN32K_REGISTRY_DATA_OFF) as *const u8, length).to_vec()
        }),
    };
    let mut subject = match crate::with_provider_security_managers(|pm, tokens| {
        nt_user_host::registry_subject::RegistrySubject::capture(pm, tokens, caller)
    }) {
        Ok(subject) => Win32kRegistrySubject(Some(subject)),
        Err(status) => return ProviderRegistryResult::Ready((status as i32, 0, 0)),
    };
    write_volatile((WIN32K_REGISTRY_VADDR + WIN32K_REGISTRY_VALUE_TYPE) as *mut u32, 0);
    write_volatile((WIN32K_REGISTRY_VADDR + WIN32K_REGISTRY_DATA_LEN) as *mut u32, 0);
    match service_win32k_registry_create(
        caller, &mut metadata, subject.0.as_ref().unwrap(), arg, param1, param2,
    ) {
        Ok(crate::driver_launch::DriverRegistryCreateResult::Ready(result)) => ProviderRegistryResult::Ready(result),
        Ok(crate::driver_launch::DriverRegistryCreateResult::Deferred(admission)) =>
            crate::registry_mutation_work::submit_provider(channel, admission, subject.0.take().unwrap()),
        Err(status) => ProviderRegistryResult::Ready((status, 0, 0)),
    }
}

unsafe fn service_registry_request_sync(
    channel: &crate::spawn_hosts::PumpChannel,
    op: u64,
    arg: u64,
    param1: u64,
    param2: u64,
) -> (i32, u64, u64) {
    let use_previous_mode = op & WIN32K_REGISTRY_USE_PREVIOUS_MODE != 0;
    let op = op & !WIN32K_REGISTRY_USE_PREVIOUS_MODE;
    let caller = match crate::provider_registry_caller::resolve(channel) {
        Ok(caller) => caller,
        Err(status) => return (status as i32, 0, 0),
    };
    // Publication controls carry their mode explicitly; nested work may have replaced metadata.
    let caller = if (use_previous_mode || (matches!(op, WIN32K_REGISTRY_OP_OPEN | WIN32K_REGISTRY_OP_CREATE_KEY)
        && read_volatile((WIN32K_REGISTRY_VADDR + WIN32K_REGISTRY_PREVIOUS_MODE) as *const u32) != 0))
        && channel.logical_caller.is_some()
    {
        match crate::with_provider_process_manager(|pm| pm.capture_native_handle_caller(caller.original_thread(), nt_types::AccessMode::UserMode)) {
            Ok(caller) => caller,
            Err(status) => return (status as i32, 0, 0),
        }
    } else { caller };
    let dispatch = match crate::driver_launch::driver_registry_handles::RegistryPublicationDispatch::capture(channel) {
        Ok(dispatch) => dispatch,
        Err(status) => return (status as i32, 0, 0),
    };
    let mut metadata = if matches!(op, WIN32K_REGISTRY_OP_OPEN | WIN32K_REGISTRY_OP_CREATE_KEY) {
        let length = read_volatile((WIN32K_REGISTRY_VADDR + WIN32K_REGISTRY_SECURITY_LEN) as *const u32) as usize;
        if length > WIN32K_REGISTRY_VALUE_CAP { return (STATUS_INVALID_PARAMETER_I32, 0, 0); }
        let attributes = read_volatile((WIN32K_REGISTRY_VADDR + WIN32K_REGISTRY_ATTRIBUTES) as *const u32);
        if attributes & !0x6c2 != 0 { return (STATUS_INVALID_PARAMETER_I32, 0, 0); }
        Some(crate::driver_launch::DriverRegistryOpenMetadata {
            dispatch,
            root_handle: None,
            desired_access: read_volatile((WIN32K_REGISTRY_VADDR + WIN32K_REGISTRY_DESIRED_ACCESS) as *const u32),
            attributes,
            security_descriptor: (length != 0).then(|| core::slice::from_raw_parts((WIN32K_REGISTRY_VADDR + WIN32K_REGISTRY_DATA_OFF) as *const u8, length).to_vec()),
        })
    } else { None };
    let subject = if metadata.is_some() {
        match crate::with_provider_security_managers(|pm, tokens| nt_user_host::registry_subject::RegistrySubject::capture(pm, tokens, caller)) {
            Ok(subject) => Some(Win32kRegistrySubject(Some(subject))),
            Err(status) => return (status as i32, 0, 0),
        }
    } else { None };
    let staged_data_len =
        read_volatile((WIN32K_REGISTRY_VADDR + WIN32K_REGISTRY_DATA_LEN) as *const u32) as usize;
    write_volatile(
        (WIN32K_REGISTRY_VADDR + WIN32K_REGISTRY_VALUE_TYPE) as *mut u32,
        0,
    );
    write_volatile(
        (WIN32K_REGISTRY_VADDR + WIN32K_REGISTRY_DATA_LEN) as *mut u32,
        0,
    );
    match op {
        WIN32K_REGISTRY_OP_OPEN => {
            if read_volatile((WIN32K_REGISTRY_VADDR + WIN32K_REGISTRY_KEY_LEN) as *const u32)
                as usize > WIN32K_REGISTRY_PATH_MAX
            {
                return (STATUS_INVALID_PARAMETER_I32, 0, 0);
            }
            let Some(path) =
                read_win32k_registry_bytes(WIN32K_REGISTRY_KEY_LEN, WIN32K_REGISTRY_KEY_OFF)
            else {
                return (STATUS_INVALID_PARAMETER_I32, 0, 0);
            };
            match service_win32k_registry_open(caller, metadata.as_mut().unwrap(), subject.as_ref().unwrap().0.as_ref().unwrap(), arg, &path) {
                Ok(handle) => (0, handle, 0),
                Err(status) => (status, 0, 0),
            }
        }
        WIN32K_REGISTRY_OP_CLOSE => {
            let result = crate::driver_launch::driver_registry_handles::close_driver_registry_handle(caller, arg);
            let (status, _, _) = crate::driver_launch::finish_driver_registry_close(channel, result);
            (status, u64::from(caller.mode() == nt_types::AccessMode::UserMode), 0)
        }
        WIN32K_REGISTRY_OP_IS_KEY => (crate::driver_launch::driver_registry_handles::driver_registry_handle_slot(caller, arg, 0).err().unwrap_or(0), 0, 0),
        WIN32K_REGISTRY_OP_PUBLISH => (crate::driver_launch::driver_registry_handles::publish_driver_registry_handle(dispatch, caller, arg).err().unwrap_or(0), 0, 0),
        WIN32K_REGISTRY_OP_ABORT => (crate::driver_launch::driver_registry_handles::abort_driver_registry_publication(dispatch, caller, arg).err().unwrap_or(0), 0, 0),
        WIN32K_REGISTRY_OP_QUERY_VALUE => {
            let Some(name) =
                read_win32k_registry_ascii(WIN32K_REGISTRY_VALUE_LEN, WIN32K_REGISTRY_VALUE_OFF)
            else {
                return (STATUS_INVALID_PARAMETER_I32, 0, 0);
            };
            match service_win32k_registry_query(caller, dispatch, arg, &name) {
                Ok((value_type, data)) => {
                    write_volatile(
                        (WIN32K_REGISTRY_VADDR + WIN32K_REGISTRY_VALUE_TYPE) as *mut u32,
                        value_type,
                    );
                    write_volatile(
                        (WIN32K_REGISTRY_VADDR + WIN32K_REGISTRY_DATA_LEN) as *mut u32,
                        data.len().min(u32::MAX as usize) as u32,
                    );
                    if data.len() > WIN32K_REGISTRY_VALUE_CAP {
                        return (
                            STATUS_BUFFER_TOO_SMALL_I32,
                            value_type as u64,
                            data.len() as u64,
                        );
                    }
                    for (index, byte) in data.iter().copied().enumerate() {
                        write_volatile(
                            (WIN32K_REGISTRY_VADDR + WIN32K_REGISTRY_DATA_OFF + index as u64)
                                as *mut u8,
                            byte,
                        );
                    }
                    (0, value_type as u64, data.len() as u64)
                }
                Err(status) => (status, 0, 0),
            }
        }
        WIN32K_REGISTRY_OP_QUERY_KEY => {
            let slot = match crate::driver_launch::driver_registry_handles::driver_registry_handle_slot(caller, arg, 1) {
                Ok(slot) => slot,
                Err(status) => return (status, 0, 0),
            };
            let info_class = match u32::try_from(param1) {
                Ok(info_class) => info_class,
                Err(_) => return (STATUS_INVALID_PARAMETER_I32, 0, 0),
            };
            let (bytes, minimum_length) =
                match crate::driver_launch::driver_registry_operations::query_key(slot.target, info_class) {
                    Ok(result) => result,
                    Err(status) => return (status as i32, 0, 0),
                };
            if bytes.len() > WIN32K_REGISTRY_VALUE_CAP {
                return (STATUS_BUFFER_TOO_SMALL_I32, bytes.len() as u64, minimum_length as u64);
            }
            write_volatile(
                (WIN32K_REGISTRY_VADDR + WIN32K_REGISTRY_DATA_LEN) as *mut u32,
                bytes.len() as u32,
            );
            for (index, byte) in bytes.iter().copied().enumerate() {
                write_volatile(
                    (WIN32K_REGISTRY_VADDR + WIN32K_REGISTRY_DATA_OFF + index as u64) as *mut u8,
                    byte,
                );
            }
            (0, bytes.len() as u64, minimum_length as u64)
        }
        WIN32K_REGISTRY_OP_ENUMERATE_VALUE => {
            let slot = match crate::driver_launch::driver_registry_handles::driver_registry_handle_slot(caller, arg, 1) {
                Ok(slot) => slot,
                Err(status) => return (status, 0, 0),
            };
            let index = match u32::try_from(param1) {
                Ok(index) => index,
                Err(_) => return (STATUS_INVALID_PARAMETER_I32, 0, 0),
            };
            let result = crate::driver_launch::driver_registry_operations::enumerate_value(
                slot.target, index, param2,
            );
            font_path_receipt::root_enum(dispatch, &slot, index, param2, &result);
            let (bytes, minimum_length) = match result {
                Ok(result) => result,
                Err(status) => return (status as i32, 0, 0),
            };
            if bytes.len() > WIN32K_REGISTRY_VALUE_CAP {
                return (STATUS_BUFFER_TOO_SMALL_I32, bytes.len() as u64, minimum_length as u64);
            }
            write_volatile(
                (WIN32K_REGISTRY_VADDR + WIN32K_REGISTRY_DATA_LEN) as *mut u32,
                bytes.len() as u32,
            );
            for (offset, byte) in bytes.iter().copied().enumerate() {
                write_volatile(
                    (WIN32K_REGISTRY_VADDR + WIN32K_REGISTRY_DATA_OFF + offset as u64) as *mut u8,
                    byte,
                );
            }
            (0, bytes.len() as u64, minimum_length as u64)
        }
        WIN32K_REGISTRY_OP_BEGIN_SET_VALUE => {
            match service_win32k_registry_begin_set(caller, arg, param1, param2) {
                Ok(token) => (0, token, 0),
                Err(status) => (status, 0, 0),
            }
        }
        WIN32K_REGISTRY_OP_APPEND_SET_VALUE => {
            match service_win32k_registry_append_set(caller, arg, param1, param2, staged_data_len) {
                Ok(()) => (0, 0, 0),
                Err(status) => (status, 0, 0),
            }
        }
        WIN32K_REGISTRY_OP_COMMIT_SET_VALUE => {
            match service_win32k_registry_commit_set(caller, arg, param1, param2) {
                Ok(()) => (0, 0, 0),
                Err(status) => (status, 0, 0),
            }
        }
        WIN32K_REGISTRY_OP_ABORT_SET_VALUE => {
            match service_win32k_registry_abort_set(caller, arg, param1, param2) {
                Ok(()) => (0, 0, 0),
                Err(status) => (status, 0, 0),
            }
        }
        WIN32K_REGISTRY_OP_DELETE_VALUE => match service_win32k_registry_delete_value(caller, arg) {
            Ok(()) => (0, 0, 0),
            Err(status) => (status, 0, 0),
        },
        WIN32K_REGISTRY_OP_CREATE_KEY => (STATUS_INVALID_PARAMETER_I32, 0, 0),
        _ => (STATUS_INVALID_PARAMETER_I32, 0, 0),
    }
}

/// `NTSTATUS ZwOpenKey(PHANDLE KeyHandle, ACCESS_MASK, POBJECT_ATTRIBUTES)`. OBJECT_ATTRIBUTES x64:
/// ObjectName (PUNICODE_STRING) at +0x10. Resolve win32k's registry imports to live registry/device
/// targets; optional keys not present in CM's mounted hive fail with CM's exact status.
extern "win64" fn s_zw_open_key(handle_out: *mut u64, desired_access: u64, obj_attr: u64) -> i32 {
    win32k_open_key(handle_out, desired_access, obj_attr, false)
}

extern "win64" fn s_nt_open_key(handle_out: *mut u64, desired_access: u64, obj_attr: u64) -> i32 {
    win32k_open_key(handle_out, desired_access, obj_attr, true)
}

fn win32k_open_key(handle_out: *mut u64, desired_access: u64, obj_attr: u64, previous_mode: bool) -> i32 {
    if handle_out.is_null() {
        return STATUS_ACCESS_VIOLATION_I32;
    }
    if obj_attr == 0 {
        return STATUS_OBJECT_NAME_NOT_FOUND;
    }
    unsafe {
        if let Err(status) = stage_win32k_registry_metadata(desired_access, obj_attr, previous_mode) { return status; }
        let object_name = read_unaligned((obj_attr + 0x10) as *const u64);
        let path = match read_unicode_string_utf8(object_name, false) {
            Ok(path) if !path.is_empty() => path,
            Ok(_) => return STATUS_OBJECT_NAME_NOT_FOUND,
            Err(status) => return status,
        };
        let root_dir = read_unaligned((obj_attr + 0x8) as *const u64);
        if path.len() > WIN32K_REGISTRY_PATH_MAX
            || !write_win32k_registry_bytes(WIN32K_REGISTRY_KEY_LEN, WIN32K_REGISTRY_KEY_OFF, &path)
        {
            return STATUS_INVALID_PARAMETER_I32;
        }
        let (status, hkey, _) = win32k_registry_broker_call(WIN32K_REGISTRY_OP_OPEN, root_dir);
        if status != 0 {
            return status;
        }
        write_unaligned(handle_out, hkey);
        let status = acknowledge_win32k_registry_output(hkey, previous_mode);
        if status != 0 {
            write_unaligned(handle_out, 0);
            return status;
        }
    }
    0
}

/// `NTSTATUS ZwCreateKey(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, ULONG, PUNICODE_STRING,
/// ULONG, PULONG)`. CM resolves the final physical SYSTEM path; the broker validates its parent and
/// durably creates only that final child before returning a newly leased provider handle.
extern "win64" fn s_zw_create_key(
    handle_out: *mut u64,
    desired_access: u64,
    object_attributes: u64,
    _title_index: u64,
    class: u64,
    create_options: u64,
    disposition: *mut u32,
) -> i32 {
    if handle_out.is_null() || object_attributes == 0 {
        return STATUS_ACCESS_VIOLATION_I32;
    }
    if create_options > u32::MAX as u64
        || create_options as u32 & !REG_OPTION_VALID_MASK != 0
    {
        return STATUS_INVALID_PARAMETER_I32;
    }
    unsafe {
        if let Err(status) = stage_win32k_registry_metadata(desired_access, object_attributes, false) { return status; }
        if read_unaligned(object_attributes as *const u32) < 48 {
            return STATUS_INVALID_PARAMETER_I32;
        }
        let object_name = read_unaligned((object_attributes + 0x10) as *const u64);
        let path = match read_unicode_string_utf8(object_name, false) {
            Ok(path) if !path.is_empty() => path,
            Ok(_) => return STATUS_INVALID_PARAMETER_I32,
            Err(status) => return status,
        };
        let class = if class == 0 {
            None
        } else {
            match read_unicode_string_utf8(class, false) {
                Ok(class) => Some(class),
                Err(status) => return status,
            }
        };
        let class_len = class.as_ref().map_or(0, Vec::len);
        if WIN32K_REGISTRY_KEY_OFF
            .checked_add(path.len() as u64)
            .and_then(|offset| offset.checked_add(class_len as u64))
            .is_none_or(|end| end > WIN32K_REGISTRY_DATA_OFF)
        {
            return STATUS_INVALID_PARAMETER_I32;
        }
        if !write_win32k_registry_bytes(
            WIN32K_REGISTRY_KEY_LEN,
            WIN32K_REGISTRY_KEY_OFF,
            &path,
        ) {
            return STATUS_INVALID_PARAMETER_I32;
        }
        if !write_win32k_registry_bytes(
            WIN32K_REGISTRY_VALUE_LEN,
            WIN32K_REGISTRY_KEY_OFF + path.len() as u64,
            class.as_deref().unwrap_or(&[]),
        ) {
            return STATUS_INVALID_PARAMETER_I32;
        }
        let root = read_unaligned((object_attributes + 8) as *const u64);
        let (status, handle, create_disposition) = win32k_registry_broker_call_with_params(
            WIN32K_REGISTRY_OP_CREATE_KEY,
            root,
            create_options,
            u64::from(class.is_some()),
        );
        if status != 0 {
            return status;
        }
        write_unaligned(handle_out, handle);
        if !disposition.is_null() {
            write_unaligned(disposition, create_disposition as u32);
        }
        let status = acknowledge_win32k_registry_output(handle, false);
        if status != 0 {
            write_unaligned(handle_out, 0);
            return status;
        }
    }
    0
}

/// `NTSTATUS ZwSetValueKey(HANDLE, PUNICODE_STRING, ULONG, ULONG, PVOID, ULONG)`.
/// The value name is captured before any mutation begins; value bytes then cross the pointer-free
/// registry window in order and become visible only after CM has durably published one generation.
extern "win64" fn s_zw_set_value_key(
    hkey: u64,
    value_name: u64,
    _title_index: u64,
    value_type: u64,
    data: u64,
    data_size: u64,
) -> i32 {
    if value_type > u32::MAX as u64 || data_size > 0x8000_0000 {
        return STATUS_INVALID_PARAMETER_I32;
    }
    if data_size != 0 && data == 0 {
        return STATUS_ACCESS_VIOLATION_I32;
    }
    unsafe {
        let name = match read_unicode_string_utf8(value_name, true) {
            Ok(name) => name,
            Err(status) => return status,
        };
        // Observe the actual terminal status for this captured name, including
        // failures before the completed upload reaches its mutation owner.
        let status = (|| {
            if !write_win32k_registry_bytes(
                WIN32K_REGISTRY_VALUE_LEN,
                WIN32K_REGISTRY_VALUE_OFF,
                &name,
            ) {
                return STATUS_INVALID_PARAMETER_I32;
            }
            let (status, token, _) = win32k_registry_broker_call_with_params(
                WIN32K_REGISTRY_OP_BEGIN_SET_VALUE,
                hkey,
                value_type,
                data_size,
            );
            if status != 0 {
                return status;
            }
            if token == 0 {
                return STATUS_INVALID_PARAMETER_I32;
            }

            let mut offset = 0u64;
            while offset < data_size {
                let chunk_len = core::cmp::min(
                    data_size - offset,
                    WIN32K_REGISTRY_VALUE_CAP as u64,
                ) as usize;
                write_volatile(
                    (WIN32K_REGISTRY_VADDR + WIN32K_REGISTRY_DATA_LEN) as *mut u32,
                    chunk_len as u32,
                );
                for index in 0..chunk_len {
                    write_volatile(
                        (WIN32K_REGISTRY_VADDR + WIN32K_REGISTRY_DATA_OFF + index as u64) as *mut u8,
                        read_volatile((data + offset + index as u64) as *const u8),
                    );
                }
                let transfer_position = (data_size << 32) | offset;
                let (status, _, _) = win32k_registry_broker_call_with_params(
                    WIN32K_REGISTRY_OP_APPEND_SET_VALUE,
                    hkey,
                    token,
                    transfer_position,
                );
                if status != 0 {
                    let _ = win32k_registry_broker_call_with_params(
                        WIN32K_REGISTRY_OP_ABORT_SET_VALUE,
                        hkey,
                        token,
                        data_size,
                    );
                    return status;
                }
                offset += chunk_len as u64;
            }
            let (status, _, _) = win32k_registry_broker_call_with_params(
                WIN32K_REGISTRY_OP_COMMIT_SET_VALUE,
                hkey,
                token,
                data_size,
            );
            if status != 0 {
                let _ = win32k_registry_broker_call_with_params(
                    WIN32K_REGISTRY_OP_ABORT_SET_VALUE,
                    hkey,
                    token,
                    data_size,
                );
            }
            status
        })();
        font_path_receipt::local_set_result(&name, value_type, data_size, status);
        status
    }
}

/// `NTSTATUS ZwDeleteValueKey(HANDLE, PUNICODE_STRING)` against the exact leased SYSTEM key.
extern "win64" fn s_zw_delete_value_key(hkey: u64, value_name: u64) -> i32 {
    unsafe {
        let name = match read_unicode_string_utf8(value_name, false) {
            Ok(name) => name,
            Err(status) => return status,
        };
        if !write_win32k_registry_bytes(
            WIN32K_REGISTRY_VALUE_LEN,
            WIN32K_REGISTRY_VALUE_OFF,
            &name,
        ) {
            return STATUS_INVALID_PARAMETER_I32;
        }
        let (status, _, _) = win32k_registry_broker_call(WIN32K_REGISTRY_OP_DELETE_VALUE, hkey);
        status
    }
}

unsafe fn copy_registry_information(
    bytes: &[u8],
    minimum_length: usize,
    information: u64,
    length: u64,
    result_length: *mut u32,
) -> i32 {
    if result_length.is_null() {
        return STATUS_ACCESS_VIOLATION_I32;
    }
    let Ok(length) = usize::try_from(length) else {
        return STATUS_INVALID_PARAMETER_I32;
    };
    let Ok(required) = u32::try_from(bytes.len()) else {
        return STATUS_INSUFFICIENT_RESOURCES_I32;
    };
    write_unaligned(result_length, required);
    if length < minimum_length {
        return STATUS_BUFFER_TOO_SMALL_I32;
    }
    let copy_len = length.min(bytes.len());
    if copy_len != 0 {
        if information == 0 {
            return STATUS_ACCESS_VIOLATION_I32;
        }
        core::ptr::copy_nonoverlapping(bytes.as_ptr(), information as *mut u8, copy_len);
    }
    if length < bytes.len() {
        STATUS_BUFFER_OVERFLOW
    } else {
        0
    }
}

unsafe fn query_win32k_registry_value(
    previous_mode: bool,
    handle: u64,
    name: &[u8],
    info_class: u64,
    kvi: u64,
    length: u64,
    result_len: *mut u32,
) -> i32 {
    if result_len.is_null() {
        return STATUS_ACCESS_VIOLATION_I32;
    }
    let Ok(name) = core::str::from_utf8(name) else {
        return STATUS_INVALID_PARAMETER_I32;
    };
    if crate::exec_handler::registry_value_query_information_size(info_class, name, 0).is_err() {
        return STATUS_INVALID_PARAMETER_I32;
    }
    if !write_win32k_registry_ascii(
        WIN32K_REGISTRY_VALUE_LEN,
        WIN32K_REGISTRY_VALUE_OFF,
        name.as_bytes(),
    ) {
        return STATUS_INVALID_PARAMETER_I32;
    }
    let (status, value_type, data_len) =
        win32k_registry_broker_call(WIN32K_REGISTRY_OP_QUERY_VALUE | if previous_mode { WIN32K_REGISTRY_USE_PREVIOUS_MODE } else { 0 }, handle);
    if status != 0 {
        if status == STATUS_BUFFER_TOO_SMALL_I32 {
            if let Ok((required, _)) = crate::exec_handler::registry_value_query_information_size(
                info_class,
                name,
                data_len as usize,
            ) {
                if let Ok(required) = u32::try_from(required) {
                    write_unaligned(result_len, required);
                }
            }
        }
        return status;
    }
    let data = core::slice::from_raw_parts(
        (WIN32K_REGISTRY_VADDR + WIN32K_REGISTRY_DATA_OFF) as *const u8,
        data_len as usize,
    );
    let (information, minimum_length) =
        match crate::exec_handler::build_registry_value_query_info(
            info_class,
            name,
            value_type as u32,
            data,
        ) {
            Ok(result) => result,
            Err(status) => return status as i32,
        };
    let status = copy_registry_information(&information, minimum_length, kvi, length, result_len);
    font_path_receipt::local_copyout(true, info_class, &information, length, status);
    status
}

/// `NTSTATUS ZwQueryValueKey(HANDLE, PUNICODE_STRING ValueName, KEY_VALUE_INFORMATION_CLASS, PVOID
/// KeyValueInformation, ULONG Length, PULONG ResultLength)`.
extern "win64" fn s_zw_query_value_key(
    hkey: u64,
    value_name: u64,
    info_class: u64,
    kvi: u64,
    length: u64,
    result_len: *mut u32,
) -> i32 {
    win32k_query_value_key(false, hkey, value_name, info_class, kvi, length, result_len)
}

extern "win64" fn s_nt_query_value_key(hkey: u64, value_name: u64, info_class: u64, kvi: u64, length: u64, result_len: *mut u32) -> i32 {
    win32k_query_value_key(true, hkey, value_name, info_class, kvi, length, result_len)
}

fn win32k_query_value_key(previous_mode: bool, hkey: u64, value_name: u64, info_class: u64, kvi: u64, length: u64, result_len: *mut u32) -> i32 {
    if value_name == 0 {
        return STATUS_OBJECT_NAME_NOT_FOUND;
    }
    unsafe {
        let Some(name) = read_unicode_string_ascii_lower(value_name) else {
            return STATUS_OBJECT_NAME_NOT_FOUND;
        };
        query_win32k_registry_value(previous_mode, hkey, &name, info_class, kvi, length, result_len)
    }
}

/// `NTSTATUS ZwQueryKey(HANDLE, KEY_INFORMATION_CLASS, PVOID, ULONG, PULONG)`.
extern "win64" fn s_zw_query_key(
    hkey: u64,
    info_class: u64,
    information: u64,
    length: u64,
    result_length: *mut u32,
) -> i32 {
    let (status, required, minimum) = unsafe {
        win32k_registry_broker_call_with_param(WIN32K_REGISTRY_OP_QUERY_KEY, hkey, info_class)
    };
    if status != 0 {
        if !result_length.is_null() && required <= u32::MAX as u64 {
            unsafe { write_unaligned(result_length, required as u32) };
        }
        return status;
    }
    if required > WIN32K_REGISTRY_VALUE_CAP as u64
        || required > u32::MAX as u64
        || minimum > required
    {
        return STATUS_INVALID_PARAMETER_I32;
    }
    let bytes = unsafe {
        core::slice::from_raw_parts(
            (WIN32K_REGISTRY_VADDR + WIN32K_REGISTRY_DATA_OFF) as *const u8,
            required as usize,
        )
    };
    unsafe { copy_registry_information(bytes, minimum as usize, information, length, result_length) }
}

/// `NTSTATUS ZwEnumerateValueKey(HANDLE, ULONG, KEY_VALUE_INFORMATION_CLASS, PVOID, ULONG,
/// PULONG)` over the exact CM-owned value order for the leased SYSTEM key.
extern "win64" fn s_zw_enumerate_value_key(
    hkey: u64,
    index: u64,
    info_class: u64,
    information: u64,
    length: u64,
    result_length: *mut u32,
) -> i32 {
    let (status, required, minimum) = unsafe {
        win32k_registry_broker_call_with_params(
            WIN32K_REGISTRY_OP_ENUMERATE_VALUE,
            hkey,
            index,
            info_class,
        )
    };
    if status != 0 {
        if !result_length.is_null() && required <= u32::MAX as u64 {
            unsafe { write_unaligned(result_length, required as u32) };
        }
        return status;
    }
    if required > WIN32K_REGISTRY_VALUE_CAP as u64
        || required > u32::MAX as u64
        || minimum > required
    {
        return STATUS_INVALID_PARAMETER_I32;
    }
    let bytes = unsafe {
        core::slice::from_raw_parts(
            (WIN32K_REGISTRY_VADDR + WIN32K_REGISTRY_DATA_OFF) as *const u8,
            required as usize,
        )
    };
    let status = unsafe { copy_registry_information(bytes, minimum as usize, information, length, result_length) };
    font_path_receipt::local_copyout(false, info_class, bytes, length, status);
    status
}

fn win32k_registry_value_owned(handle: u64, name: &[u8]) -> Result<Option<(u32, Vec<u8>)>, i32> {
    unsafe {
        if !write_win32k_registry_ascii(WIN32K_REGISTRY_VALUE_LEN, WIN32K_REGISTRY_VALUE_OFF, name)
        {
            return Err(STATUS_INVALID_PARAMETER_I32);
        }
        let (status, value_type, data_len) =
            win32k_registry_broker_call(WIN32K_REGISTRY_OP_QUERY_VALUE, handle);
        if status == STATUS_OBJECT_NAME_NOT_FOUND {
            return Ok(None);
        }
        if status != 0 {
            return Err(status);
        }
        if data_len > WIN32K_REGISTRY_VALUE_CAP as u64 {
            return Err(STATUS_BUFFER_TOO_SMALL_I32);
        }
        let mut data = Vec::new();
        data.try_reserve_exact(data_len as usize)
            .map_err(|_| STATUS_NO_MEMORY)?;
        for index in 0..data_len as usize {
            data.push(read_volatile(
                (WIN32K_REGISTRY_VADDR + WIN32K_REGISTRY_DATA_OFF + index as u64) as *const u8,
            ));
        }
        Ok(Some((value_type as u32, data)))
    }
}

unsafe fn rtl_query_registry_dispatch(
    flags: u32,
    query_routine: u64,
    name_ptr: u64,
    entry_context: u64,
    value_type: u32,
    data: &[u8],
    context: u64,
) -> i32 {
    if flags & RTL_QUERY_REGISTRY_DIRECT != 0 {
        if entry_context == 0 {
            return STATUS_ACCESS_VIOLATION_I32;
        }
        return match value_type {
            REG_DWORD if data.len() == 4 => {
                write_unaligned(
                    entry_context as *mut u32,
                    u32::from_le_bytes([data[0], data[1], data[2], data[3]]),
                );
                0
            }
            _ => STATUS_INVALID_PARAMETER_I32,
        };
    }
    if query_routine == 0 {
        return 0;
    }
    call_win32k_pe(
        query_routine,
        &[
            name_ptr,
            value_type as u64,
            data.as_ptr() as u64,
            data.len() as u32 as u64,
            context,
            entry_context,
        ],
    ) as i32
}

/// `NTSTATUS RtlQueryRegistryValues(...)` over the same live registry targets as ZwOpenKey and
/// ZwQueryValueKey. win32k uses HANDLE + DIRECT tables for display configuration; callback entries
/// are also dispatched against the live value bytes. Unsupported traversal flags fail explicitly.
extern "win64" fn s_rtl_query_registry_values(
    relative_to: u32,
    path: u64,
    query_table: u64,
    context: u64,
    _environment: u64,
) -> i32 {
    if query_table == 0 {
        return STATUS_INVALID_PARAMETER_I32;
    }
    if relative_to & RTL_REGISTRY_HANDLE == 0 {
        return STATUS_OBJECT_NAME_NOT_FOUND;
    }
    if !is_win32k_reg_handle(path) {
        return STATUS_OBJECT_NAME_NOT_FOUND;
    }

    unsafe {
        for index in 0..64u64 {
            let entry = query_table + index * RTL_QUERY_REGISTRY_TABLE_SIZE;
            let query_routine = read_unaligned(entry as *const u64);
            let flags = read_unaligned((entry + 8) as *const u32);
            let name_ptr = read_unaligned((entry + 16) as *const u64);
            let entry_context = read_unaligned((entry + 24) as *const u64);
            let default_type = read_unaligned((entry + 32) as *const u32);
            let default_data = read_unaligned((entry + 40) as *const u64);
            let default_length = read_unaligned((entry + 48) as *const u32);

            if query_routine == 0
                && flags & (RTL_QUERY_REGISTRY_SUBKEY | RTL_QUERY_REGISTRY_DIRECT) == 0
            {
                return 0;
            }
            if flags & RTL_QUERY_REGISTRY_SUBKEY != 0
                || (flags & RTL_QUERY_REGISTRY_DIRECT != 0 && (name_ptr == 0 || query_routine != 0))
            {
                return STATUS_INVALID_PARAMETER_I32;
            }
            if flags & RTL_QUERY_REGISTRY_NOVALUE != 0 {
                let status = rtl_query_registry_dispatch(
                    flags,
                    query_routine,
                    0,
                    entry_context,
                    REG_NONE,
                    &[],
                    context,
                );
                if status < 0 {
                    return status;
                }
                continue;
            }
            let Some(name) = read_wide_cstr_ascii_lower(name_ptr) else {
                return STATUS_INVALID_PARAMETER_I32;
            };
            let value = match win32k_registry_value_owned(path, &name) {
                Ok(value) => value,
                Err(status) => return status,
            };
            let status = if let Some((value_type, data)) = value {
                rtl_query_registry_dispatch(
                    flags,
                    query_routine,
                    name_ptr,
                    entry_context,
                    value_type,
                    &data,
                    context,
                )
            } else if default_type != REG_NONE && default_data != 0 && default_length != 0 {
                let data =
                    core::slice::from_raw_parts(default_data as *const u8, default_length as usize);
                rtl_query_registry_dispatch(
                    flags,
                    query_routine,
                    name_ptr,
                    entry_context,
                    default_type,
                    data,
                    context,
                )
            } else if flags & RTL_QUERY_REGISTRY_REQUIRED != 0 {
                STATUS_OBJECT_NAME_NOT_FOUND
            } else {
                0
            };
            if status < 0 {
                return status;
            }
        }
    }
    STATUS_INVALID_PARAMETER_I32
}

/// `NTSTATUS IoGetDeviceObjectPointer(PUNICODE_STRING, ACCESS_MASK, PFILE_OBJECT*, PDEVICE_OBJECT*)`.
extern "win64" fn s_io_get_device_object_pointer(
    name: u64,
    access: u64,
    fileobj_out: *mut u64,
    devobj_out: *mut u64,
) -> i32 {
    unsafe {
        if fileobj_out.is_null() || devobj_out.is_null() || name == 0 {
            return STATUS_ACCESS_VIOLATION_I32;
        }
        core::ptr::write_unaligned(fileobj_out, 0);
        core::ptr::write_unaligned(devobj_out, 0);
        if access > u32::MAX as u64 {
            return STATUS_INVALID_PARAMETER_I32;
        }
        let length = core::ptr::read_unaligned(name as *const u16) as usize;
        let maximum = core::ptr::read_unaligned((name + 2) as *const u16) as usize;
        let buffer = core::ptr::read_unaligned((name + 8) as *const u64);
        if length == 0 {
            return STATUS_OBJECT_NAME_NOT_FOUND;
        }
        if length > maximum || length & 1 != 0 || buffer == 0 {
            return STATUS_INVALID_PARAMETER_I32;
        }
        // Use the same typed native File handle and per-open consumer projection as every
        // other win32k File reference. The named Device's actual driver (including dxgkrnl)
        // owns CREATE; no VideoPort-only projection or synthetic device is involved.
        #[repr(C)]
        struct ObjectAttributes {
            length: u32,
            _padding: u32,
            root_directory: u64,
            object_name: u64,
            attributes: u32,
            _padding2: u32,
            security_descriptor: u64,
            security_qos: u64,
        }
        let attributes = ObjectAttributes {
            length: core::mem::size_of::<ObjectAttributes>() as u32,
            _padding: 0,
            root_directory: 0,
            object_name: name,
            attributes: 0x200, // OBJ_KERNEL_HANDLE
            _padding2: 0,
            security_descriptor: 0,
            security_qos: 0,
        };
        let mut handle = 0u64;
        let mut iosb = nt_kernel_abi::IoStatusBlock::default();
        let status = file_open::open(
            &mut handle as *mut u64 as u64,
            access as u32,
            &attributes as *const ObjectAttributes as u64,
            &mut iosb as *mut nt_kernel_abi::IoStatusBlock as u64,
            0,
            0x40, // FILE_NON_DIRECTORY_FILE
        );
        if status != 0 {
            return status;
        }
        if handle == 0 {
            return STATUS_INVALID_HANDLE_I32;
        }
        let mut file = 0u64;
        let reference_status = s_ob_reference_object_by_handle(
            handle,
            0,
            0,
            0, // KernelMode
            &mut file as *mut u64,
            core::ptr::null_mut(),
        );
        let close_status = s_zw_close(handle);
        assert_eq!(close_status, 0, "temporary device File close remained uncertain");
        if reference_status != 0 {
            return reference_status;
        }
        if file == 0 {
            return STATUS_INVALID_HANDLE_I32;
        }
        let (related_status, device, _, _) = win32k_file_object_broker_call(
            W32_FILE_OBJECT_RELATED_DEVICE,
            file,
            0,
            0,
        );
        if related_status != 0 || device == 0 {
            s_ob_dereference_object(file);
            return if related_status != 0 { related_status } else { STATUS_INVALID_HANDLE_I32 };
        }
        core::ptr::write_unaligned(fileobj_out, file);
        core::ptr::write_unaligned(devobj_out, device);
        0
    }
}

/// `PDEVICE_OBJECT IoGetRelatedDeviceObject(PFILE_OBJECT)`.
extern "win64" fn s_io_get_related_device_object(file_object: u64) -> u64 {
    unsafe {
        let (status, device, _, _) = win32k_file_object_broker_call(
            W32_FILE_OBJECT_RELATED_DEVICE,
            file_object,
            0,
            0,
        );
        if status != 0 {
            panic!("IoGetRelatedDeviceObject rejected File projection: {status:#010x}");
        }
        device
    }
}


// --- win32k -> client user-mode callback bridge (KeUserModeCallback) --------------------------
//
// `NTSTATUS KeUserModeCallback(ULONG ApiNumber, PVOID InputBuffer, ULONG InputLength,
//                              PVOID *OutputBuffer, PULONG OutputLength)`
//
// win32k's desktop-init tail (co_IntInitializeDesktopGraphics, winsta.c:329-335) calls back into the
// user32 CLIENT via this ntoskrnl export for cursor/icon/menu resource setup:
//   ApiNumber 3  USER32_CALLBACK_LOADDEFAULTCURSORS (co_IntLoadDefaultCursors) → *Out = &HCURSOR
//   ApiNumber 11 USER32_CALLBACK_SETWNDICONS        (co_IntSetWndIcons)        → *Out = SETWNDICONS_CALLBACK_ARGUMENTS
//   ApiNumber 15 USER32_CALLBACK_SETOBM             (co_IntSetupOBM/MenuInit)  → *Out = SETOBM_CALLBACK_ARGUMENTS
// Phase 2A: because this is a directly-bound component import (not an executive syscall), the stub
// copies the bounded input into the pointer-free shared ABI and Sends W32_USER_CALLBACK_LABEL. It
// then receives either W32_USER_CALLBACK_RESUME_LABEL or a nested W32_DISPATCH_LABEL. This explicit
// receive loop is the Phase-3 re-entrancy seam: the sole component TCB remains able to run a nested
// USER/GDI dispatch while the outer window-proc callback executes. No direct component pointer
// crosses the ABI.
#[cfg(any())]
const USER32_CB_LOADDEFAULTCURSORS: u32 = 3;
// USER32_CALLBACK_WINDOWPROC (u32cb.h:9) — the CLIENT window-proc dispatch (WM_NCCREATE / WM_CREATE /
// WM_NCCALCSIZE etc.). co_IntCallWindowProc (callback.c:351,373) RtlMoveMemory's the OUTPUT buffer back
// over the input Arguments then reads the window-proc LRESULT from `Arguments->Result`. Zeroing the
// output (the init-callback path) yields Result=0 → WM_NCCREATE returns FALSE → co_UserCreateWindowEx
// "NCCREATE message failed" → NULL HWND. So for the WINDOWPROC api we PRESERVE the input Arguments
// (copy input→output, incl. the trailing lParam/CREATESTRUCT buffer) and write the correct DefWindowProc
// LRESULT at Result (offset 0x38). See WINDOWPROC_CALLBACK_ARGUMENTS (callback.h:21): x64 layout is
// Proc@0 IsAnsiProc@8 Wnd@0x10 Msg@0x18 wParam@0x20 lParam@0x28 lParamBufferSize@0x30 Result@0x38.
const USER32_CB_WINDOWPROC: u32 = 0;
#[cfg(any())]
const WPCA_MSG: u64 = 0x18; // UINT Msg
const WPCA_RESULT: u64 = 0x38; // LRESULT Result
                               // WINDOWPROC_CALLBACK_ARGUMENTS x64 layout invariant (callback.h:21): Proc@0 IsAnsiProc@8 Wnd@0x10
                               // Msg@0x18 wParam@0x20 lParam@0x28 lParamBufferSize@0x30 Result@0x38. Result is the 8th 8-byte slot.
const _: () = assert!(WPCA_RESULT == 7 * 8);
extern "win64" fn s_ke_user_mode_callback_rendezvous(
    api: u32,
    input: u64,
    input_len: u32,
    out_buf: *mut u64,
    out_len: *mut u32,
) -> i32 {
    irql::require_passive(b"KeUserModeCallback");
    unsafe {
        let Some(contract) = nt_user_callback::UserCallbackContract::for_api(api) else {
            return 0xC000_00BBu32 as i32;
        };
        let Some(minimum_result_capacity) = contract.minimum_result_capacity(input_len) else {
            return 0xC000_0004u32 as i32;
        };
        let mut output_capacity = input_len.max(minimum_result_capacity).max(8) as usize;
        output_capacity = match output_capacity.checked_add(15) {
            Some(value) => value & !15,
            None => return 0xC000_000Du32 as i32,
        };
        if input_len != 0 && input == 0 {
            return 0xC000_000Du32 as i32;
        }
        if input_len as usize > nt_user_callback::CALLBACK_PAYLOAD_MAX
            || output_capacity > nt_user_callback::CALLBACK_PAYLOAD_MAX
        {
            return 0xC000_0023u32 as i32;
        }

        let frame =
            (WIN32K_SHARED_VADDR + SH_USER_CALLBACK) as *mut nt_user_callback::CallbackFrame;
        let mut header = read_volatile(core::ptr::addr_of!((*frame).header));
        if header
            .begin_request(api, input_len as usize, output_capacity)
            .is_err()
        {
            return 0xC000_000Du32 as i32;
        }
        for offset in 0..input_len as usize {
            write_volatile(
                core::ptr::addr_of_mut!((*frame).payload[offset]),
                read_volatile((input + offset as u64) as *const u8),
            );
        }
        if api == USER32_CB_WINDOWPROC && input_len >= 0x20 {
            let payload = core::ptr::addr_of!((*frame).payload) as *const u8;
            let msg = read_unaligned(payload.add(0x18) as *const u32);
            if msg == 2 && WIN32K_WINDOW_DESTROY_CONTEXT_TRACES.fetch_add(1, Ordering::Relaxed) < 8 {
                let hwnd = read_unaligned(payload.add(0x10) as *const u64);
                let pwnd = resolve_window_handle(hwnd);
                let window_pti = if pwnd == 0 { 0 } else {
                    read_volatile((pwnd + WND_HEAD_PTI_OFF) as *const u64)
                };
                let ids = current_lane_ids();
                print_str(b"[win32k-callback-context] destroy hwnd=");
                print_hex_u64(hwnd);
                print_str(b" header-pi/tid/dispatch=");
                print_u64(header.client_pi as u64);
                print_str(b"/");
                print_u64(header.client_tid);
                print_str(b"/");
                print_u64(header.dispatch_id);
                print_str(b" lane-pi/pid/tid=");
                print_u64(ids.client_pi.load(Ordering::Relaxed));
                print_str(b"/");
                print_u64(ids.process_id.load(Ordering::Relaxed));
                print_str(b"/");
                print_u64(ids.thread_id.load(Ordering::Relaxed));
                print_str(b" physical-ordinal=");
                print_u64(WIN32K_PHYSICAL_KPCR_LAYOUT.ordinal(current_kpcr_va()).unwrap_or(usize::MAX) as u64);
                print_str(b" current/window-pti=");
                print_hex_u64(current_w32thread());
                print_str(b"/");
                print_hex_u64(window_pti);
                print_str(b" kpcr-ethread=");
                print_hex_u64(current_ethread());
                print_str(b" shared-tid=");
                print_u64(read_volatile((WIN32K_SHARED_VADDR + SH_CTX_THREAD_ID) as *const u64));
                print_str(b"\n");
            }
        }
        if api == USER32_CB_WINDOWPROC {
            let payload = core::slice::from_raw_parts(
                core::ptr::addr_of!((*frame).payload) as *const u8,
                input_len as usize,
            );
            let span = match nt_user_callback::windowproc_lparam_span(payload) {
                Ok(span) => span,
                Err(_) => return 0xC000_0004u32 as i32,
            };
            header.payload_reference_offset = span.as_ref().map_or(
                nt_user_callback::NO_PAYLOAD_REFERENCE,
                |span| span.start as u32,
            );
            if span.is_some() {
                for offset in 0x28..0x30 {
                    write_volatile(core::ptr::addr_of_mut!((*frame).payload[offset]), 0);
                }
            }
        }
        for offset in input_len as usize..output_capacity {
            write_volatile(core::ptr::addr_of_mut!((*frame).payload[offset]), 0);
        }
        write_volatile(core::ptr::addr_of_mut!((*frame).header), header);
        let request = header;
        let Some(callback_request_context) = callback_request_context_for_request(&request) else {
            return 0xC000_000Du32 as i32;
        };

        // ★ THE NESTING SEAM, on the `Call` transport (`docs/transport-migration.md` §3.4).
        //
        // The FIRST Call raises the callback as an EVENT: it is not the completion of a request, and
        // the executive answers it in place (RESUME) or SUSPENDS this dispatch by simply not
        // replying — which leaves the executive's reply object bound to THIS Call for the whole
        // callback excursion. That kernel binding is the entirety of the "suspended outer dispatch"
        // state; there is no token, no stack, and no depth bookkeeping on either side.
        //
        // While this outer dispatch is parked here, the client's redirected `WndProc` can issue
        // further `NtUser*`/`NtGdi*` syscalls, each arriving as a NESTED dispatch — replied onto the
        // SAME reply object, because this component has one TCB and is blocked in exactly one Call.
        // Each nested completion and the next receive are the SAME syscall, so no level can publish
        // a completion the executive has not asked for: the phase slip is UNREPRESENTABLE, at any
        // depth. Nesting is bounded only by this component's own C stack.
        let mut out = W32_USER_CALLBACK_LABEL << 12;
        let client_returned;
        loop {
            // The reply's message label is always 0 (`spawn_hosts::REQUEST_TAG_LEN`); the request
            // TAG rides in MR0.
            let (_label, tag, _, _, _) = crate::driver_launch::call_on(out);
            match tag {
                W32_USER_CALLBACK_RESUME_LABEL => {
                    // Consume the word with this resume: it names one returned callback.
                    let returned_word = (WIN32K_SHARED_VADDR + SH_REQ_CALLBACK_RETURNED) as *mut u64;
                    let returned = read_volatile(returned_word);
                    write_volatile(returned_word, 0);
                    client_returned = returned != 0
                        && returned == nt_user_host::component_pump::callback_resume_flush_word(
                            nt_user_host::component_pump::CallbackResumeOrigin::Return {
                                enclosing_callback: false,
                            },
                            request.dispatch_id, request.callback_id,
                        );
                    if !restore_user_callback_execution_context(callback_request_context, true) {
                        return 0xC000_000Du32 as i32;
                    }
                    identity_trace::trace_identity_switch(b"callback-resume",
                        request.dispatch_id, callback_request_context.tid);
                    break;
                }
                W32_DISPATCH_LABEL => {
                    let (status, info) = win32k_dispatch(&crate::spawn_hosts::DispatchReq {
                        sel: read_volatile((WIN32K_SHARED_VADDR + SH_REQ_SSN) as *const u64),
                        drv: 0,
                    });
                    if !restore_user_callback_request_context(callback_request_context) {
                        return 0xC000_000Du32 as i32;
                    }
                    identity_trace::trace_identity_switch(b"callback-nested-return",
                        request.dispatch_id, callback_request_context.tid);
                    write_volatile((WIN32K_SHARED_VADDR + SH_REQ_STATUS) as *mut u64, info);
                    write_volatile((WIN32K_SHARED_VADDR + SH_REQ_STATUS) as *mut i32, status);
                    // The nested completion IS the next receive.
                    out = W32_DISPATCH_LABEL << 12;
                }
                _ => return 0xC000_0001u32 as i32,
            }
        }
        let reply = read_volatile(core::ptr::addr_of!((*frame).header));
        if nt_user_callback::validate_reply(&request, &reply).is_err() {
            return 0xC000_0001u32 as i32;
        }
        if current_provider_wait_owner().is_some_and(|owner| {
            matches!(owner.caller, nt_provider_wait::SuspensionCaller::Hosted(_))
        }) && !refresh_hosted_wait_header(reply) {
            return 0xC000_000Du32 as i32;
        }
        // The validated Reply header is the legal predecessor of the next callback request.
        // Restore the caller's execution context without replacing that header with this
        // callback's earlier Request state.
        if !restore_user_callback_execution_context(callback_request_context, false) {
            return 0xC000_000Du32 as i32;
        }
        if client_returned
            && !flush_returned_callback_gdi_batch(callback_request_context, frame, request, reply)
        {
            return 0xC000_000Du32 as i32;
        }

        let buf = core::ptr::addr_of!((*frame).payload) as u64;
        if !out_buf.is_null() {
            write_volatile(out_buf, buf);
        }
        if !out_len.is_null() {
            write_volatile(out_len, reply.output_length);
        }
        reply.status
    }
}

static WIN32K_CALLBACK_FLUSH_FAILURE_TRACES: AtomicU64 = AtomicU64::new(0);

/// `KeUserModeCallback` flushes the returning thread's GDI batch before its caller continues
/// (`KeGdiFlushUserBatch` after `KiCallUserMode`). The flush runs here, in the continuation
/// that issued the callback and on its lane, so a wait it issues is a wait of this dispatch.
///
/// The callback's reply lives in the shared frame that every wait and nested dispatch on this
/// lane reuses, and win32k reads it only after this returns. The reply is therefore kept
/// across the flush and put back before the caller sees it.
unsafe fn flush_returned_callback_gdi_batch(
    context: Win32kCallbackRequestContext,
    frame: *mut nt_user_callback::CallbackFrame,
    request: nt_user_callback::CallbackHeader,
    reply: nt_user_callback::CallbackHeader,
) -> bool {
    let client_teb = context.client_teb;
    if !crate::GDI_USER_BATCH_FLUSH || client_teb == 0 {
        return true;
    }
    let count_field = (client_teb + nt_user_callback::TEB_GDI_BATCH_COUNT) as *const u32;
    let count = read_volatile(count_field);
    if count == 0 {
        return true;
    }
    let retained = (request.output_capacity as usize).min(nt_user_callback::CALLBACK_PAYLOAD_MAX);
    let mut payload = [0u8; nt_user_callback::CALLBACK_PAYLOAD_MAX];
    let shared_payload = core::ptr::addr_of_mut!((*frame).payload) as *mut u8;
    core::ptr::copy_nonoverlapping(shared_payload, payload.as_mut_ptr(), retained);

    let status = {
        let _kernel_mode = thread_execution::PreviousModeScope::enter(
            nt_kernel_abi::ps_hosted_x64::ThreadPreviousMode::KernelMode,
        );
        // The flush routine reads the batch through the current thread's TEB.
        write_volatile((current_kpcr_va() + 0x30) as *mut u64, client_teb);
        dispatch_gdi_batch_flush_callout(u64::from(context.pi), client_teb)
    };
    // Reselect the caller's execution context, including the TEB the dispatch runs under.
    if !restore_user_callback_execution_context(context, false) {
        return false;
    }
    core::ptr::copy_nonoverlapping(payload.as_ptr(), shared_payload, retained);
    write_volatile(core::ptr::addr_of_mut!((*frame).header), reply);

    let remaining = read_volatile(count_field);
    let offset = read_volatile(
        (client_teb + nt_user_callback::TEB_GDI_TEB_BATCH_OFFSET) as *const u32,
    );
    let consumed = status == 0 && remaining == 0 && offset == 0;
    current_lane_callback_flushes().credit(count, consumed);
    if !consumed && WIN32K_CALLBACK_FLUSH_FAILURE_TRACES.fetch_add(1, Ordering::Relaxed) < 8 {
        print_str(b"[gdi-batch] callback-return flush failed pi/tid=");
        print_u64(u64::from(context.pi));
        print_str(b"/");
        print_u64(context.tid);
        print_str(b" status=0x");
        print_hex(status as u32);
        print_str(b" records/remaining/offset=");
        print_u64(u64::from(count));
        print_str(b"/");
        print_u64(u64::from(remaining));
        print_str(b"/");
        print_u64(u64::from(offset));
        print_str(b"\n");
    }
    true
}

// Historical pre-Phase-2A shortcut retained outside every build only as nearby bring-up context.
#[cfg(any())]
extern "win64" fn removed_s_ke_user_mode_callback_synthetic_baseline(
    api: u32,
    _input: u64,
    input_len: u32,
    out_buf: *mut u64,
    out_len: *mut u32,
) -> i32 {
    unsafe {
        let want = if out_len.is_null() {
            0
        } else {
            read_volatile(out_len)
        };
        let mut size = want as u64;
        if (input_len as u64) > size {
            size = input_len as u64;
        }
        if size < 8 {
            size = 8;
        }
        // Round up for safety headroom (some client dispatchers over-copy).
        size = (size + 15) & !15;
        let buf = pool_alloc(size);
        print_str(b"[win32k-host] KeUserModeCallback api=");
        print_hex(api);
        print_str(b" inlen=0x");
        print_hex(input_len);
        print_str(b" outlen=0x");
        print_hex(want);
        print_str(b" -> buf=0x");
        print_hex(buf as u32);
        print_str(b"\n");
        if buf == 0 {
            return 0xC000_009Au32 as i32; // STATUS_INSUFFICIENT_RESOURCES
        }
        // Zero the buffer (all-NULL handles: gDesktopCursor=NULL, icons=NULL, oembmi=0 — safe).
        let mut i = 0u64;
        while i < size {
            write_volatile((buf + i) as *mut u64, 0);
            i += 8;
        }
        // LOADDEFAULTCURSORS: *ResultPointer must be an HCURSOR* → first 8 bytes = the HCURSOR (NULL).
        // (Already zeroed; the buffer itself is the &HCURSOR win32k reads via `mov rax,[rax]`.)
        let _ = api == USER32_CB_LOADDEFAULTCURSORS;
        if api == USER32_CB_WINDOWPROC && _input != 0 && input_len as u64 >= WPCA_RESULT + 8 {
            // WINDOWPROC dispatch: PRESERVE the input Arguments (Proc/Wnd/Msg/lParam + trailing
            // CREATESTRUCT so co_IntCallWindowProc's RtlMoveMemory write-back to lParam is valid) and
            // stamp the correct DefWindowProc LRESULT. Copy the whole input over the zeroed output.
            let n = (input_len as u64).min(size);
            let mut j = 0u64;
            while j + 8 <= n {
                write_volatile(
                    (buf + j) as *mut u64,
                    read_volatile((_input + j) as *const u64),
                );
                j += 8;
            }
            while j < n {
                write_volatile(
                    (buf + j) as *mut u8,
                    read_volatile((_input + j) as *const u8),
                );
                j += 1;
            }
            // DefWindowProc LRESULT: TRUE(1) for the window-create messages (WM_NCCREATE=0x81 /
            // WM_CREATE=0x01 return TRUE to CONTINUE creation); WM_NCCALCSIZE=0x83 returns 0. Default to
            // TRUE so an unmodelled create-message doesn't abort the window. This is the invisible 0x0
            // WS_POPUP SAS window's create path — DefWindowProc's real result.
            let msg = read_volatile((_input + WPCA_MSG) as *const u32);
            // ★ DESKTOP-HEAP CLIENT-WINDOW MAPPING — WM_CREATE persists the Session into WND.dwUserData.
            // In real Windows the window-creation WM_CREATE runs the CLIENT's real window proc (e.g.
            // winlogon's SASWindowProc), whose WM_CREATE does `SetWindowLongPtr(hwnd, GWLP_USERDATA,
            // ((CREATESTRUCT*)lParam)->lpCreateParams)` (sas.c:1572-1575) — the Session pointer. Our host
            // SYNTHESIZES this callback (it doesn't RIP-redirect into the client proc), so that store
            // never happens → later, when the SAS window's real SASWindowProc runs CLIENT-SIDE for
            // WLX_WM_SAS, `GetWindowLongPtr(GWLP_USERDATA)` (= client-side ValidateHwnd(hwnd)->dwUserData)
            // returns 0 → DispatchSAS(NULL) → null-deref. Reproduce the authentic WM_CREATE effect here:
            // WINDOWPROC_CALLBACK_ARGUMENTS { … Wnd@0x10, wParam@0x20, lParam@0x28 }; for WM_CREATE
            // lParam → CREATESTRUCT, whose lpCreateParams@0x00 = the Session. Store it into the kernel
            // PWND's dwUserData (WND+0x110, x64: after head(0x28)+state..fnid(0x20)+5*spwnd(0x28)+
            // rcWindow/rcClient(0x20)+lpfnWndProc/pcls/hrgnUpdate(0x18)+PropListHead/Items(0x18)+
            // pSBInfo/SystemMenu/IDMenu/hrgnClip/hrgnNewFrame(0x28)+strName(0x10)+cbwndExtra(0x8)+
            // spwndLastActive/hImc(0x10) = 0x110). win32k owns the heap RW, so the write takes; winlogon
            // sees it in its RO client mapping → GetWindowLongPtr returns the real Session.
            const WPCA_WND: u64 = 0x10; // HWND (a handle value, NOT a PWND)
            const WPCA_LPARAM: u64 = 0x28;
            const WND_DWUSERDATA_OFF: u64 = 0x110;
            if msg == 0x0001 {
                let hwnd = read_volatile((_input + WPCA_WND) as *const u64);
                let lparam = read_volatile((_input + WPCA_LPARAM) as *const u64);
                let pwnd = resolve_window_handle(hwnd);
                if pwnd != 0 && lparam != 0 {
                    // CREATESTRUCT.lpCreateParams @ +0x00 = the Session pointer.
                    let create_params = read_volatile(lparam as *const u64);
                    if create_params != 0 {
                        write_volatile((pwnd + WND_DWUSERDATA_OFF) as *mut u64, create_params);
                        // Publish the Session VA so the executive can read LogonState (proof of the
                        // client-side SASWindowProc→DispatchSAS run).
                        write_volatile(
                            (WIN32K_SHARED_VADDR + SH_SAS_SESSION) as *mut u64,
                            create_params,
                        );
                        // Publish the SAS window HWND so the executive can INJECT the 2nd SAS to it via
                        // the real NtUserPostMessage path (the keyboard Ctrl-Alt-Del a headless host lacks).
                        write_volatile((WIN32K_SHARED_VADDR + SH_SAS_HWND) as *mut u64, hwnd);
                        print_str(b"[win32k-host] WM_CREATE stored Session 0x");
                        print_hex((create_params >> 32) as u32);
                        print_hex(create_params as u32);
                        print_str(b" into WND+0x110 (dwUserData) hwnd=0x");
                        print_hex(hwnd as u32);
                        print_str(b" pwnd=0x");
                        print_hex(pwnd as u32);
                        print_str(b"\n");
                    }
                }
            }
            let result: u64 = match msg {
                0x0083 => 0, // WM_NCCALCSIZE -> 0
                _ => 1,      // WM_NCCREATE / WM_CREATE / etc. -> TRUE (continue creation)
            };
            write_volatile((buf + WPCA_RESULT) as *mut u64, result);
            print_str(b"[win32k-host] WINDOWPROC cb msg=0x");
            print_hex(msg);
            print_str(b" -> Result=");
            print_u64(result);
            print_str(b"\n");
        }
        if !out_buf.is_null() {
            write_volatile(out_buf, buf);
        }
        if !out_len.is_null() {
            write_volatile(out_len, size as u32);
        }
        0 // STATUS_SUCCESS
    }
}

/// Registration-driven export resolution. The executive binds its machine-code trampoline VAs by
/// import name into the SHARED, driver-agnostic `nt-compat-exports` [`DriverExportRegistry`] — the
/// SAME registry mechanism every hosted `.sys` (FSD/KMDF/Subsystem) resolves its IAT through; the
/// loader resolves win32k's IAT via [`export_addr`]. The win32k-specific data (which imports, the
/// data-cell exports) stays in `nt-compat-exports::win32k_resolve`; only the resolution MECHANISM
/// is now unified onto the one registry (the parallel `Win32kExportRegistry` struct was retired).
static mut WIN32K_EXPORTS: DriverExportRegistry = DriverExportRegistry::new();
static mut WIN32K_EXPORTS_READY: bool = false;

/// Bind the complete win32k kernel/HAL import surface into [`WIN32K_EXPORTS`] after the admitted
/// SEH support image has published its native entry points. `bind` is idempotent for later GDI
/// loaders; readiness is published only after every declared import has a nonzero binding.
fn register_trampolines() -> bool {
    let Some(seh) = crate::win32k_seh_image::admitted_imports() else {
        return false;
    };
    // SAFETY: single-threaded executive; the registry is only ever touched here + in export_addr.
    let reg = unsafe { &mut *core::ptr::addr_of_mut!(WIN32K_EXPORTS) };
    if !reg.reserve_initial(DRIVER_EXPORT_INITIAL_RESERVE) {
        return false;
    }
    crate::driver_launch::bind_kd_debug_export(reg);
    reg.bind("ExQueueWorkItem", s_ex_queue_work_item as *const () as usize as u64);
    reg.bind(
        "DbgBreakPoint",
        crate::debug_traps::DbgBreakPoint as *const () as usize as u64,
    );
    reg.bind(
        "DbgBreakPointWithStatus",
        crate::debug_traps::DbgBreakPointWithStatus as *const () as usize as u64,
    );
    // pool (Driver Host arena)
    reg.bind(
        "ExAllocatePoolWithTag",
        s_ex_alloc_pool_with_tag as *const () as usize as u64,
    );
    reg.bind("ExAllocatePool", s_ex_alloc_pool as *const () as usize as u64);
    reg.bind(
        "ExAllocatePoolWithQuotaTag",
        s_ex_alloc_pool_quota as *const () as usize as u64,
    );
    reg.bind("ExFreePoolWithTag", s_ex_free_pool_with_tag as *const () as usize as u64);
    reg.bind("ExFreePool", s_ex_free_pool as *const () as usize as u64);
    reg.bind(
        "KeBugCheck",
        crate::provider_bugcheck::ke_bug_check as *const () as usize as u64,
    );
    reg.bind(
        "KeBugCheckEx",
        crate::provider_bugcheck::ke_bug_check_ex as *const () as usize as u64,
    );
    reg.bind("ProbeForRead", seh.probe_for_read_va);
    reg.bind("ProbeForWrite", seh.probe_for_write_va);
    reg.bind("RtlGetVersion", s_rtl_get_version as *const () as usize as u64);
    reg.bind("RtlSetActiveConsoleId", s_rtl_set_active_console_id as *const () as usize as u64);
    reg.bind("KeDelayExecutionThread", s_ke_delay_execution_thread as *const () as usize as u64);
    reg.bind("KeQueryTimeIncrement", crate::driver_launch::s_ke_query_time_increment as *const () as usize as u64);
    reg.bind("RtlUnicodeToMultiByteN", s_rtl_unicode_to_multibyte_n as *const () as usize as u64);
    crate::rtl_avl_exports::bind_rtl_avl_exports(reg);
    reg.bind("RtlPrefixUnicodeString", s_rtl_prefix_unicode_string as *const () as usize as u64);
    reg.bind("RtlSetSaclSecurityDescriptor", s_rtl_set_sacl_security_descriptor as *const () as usize as u64);
    reg.bind("RtlSubAuthoritySid", s_rtl_sub_authority_sid as *const () as usize as u64);
    reg.bind("RtlMultiByteToUnicodeSize", s_rtl_multibyte_to_unicode_size as *const () as usize as u64);
    reg.bind("ExRaiseAccessViolation", seh.access_violation_va);
    reg.bind("ExRaiseStatus", seh.raise_va);
    crate::ex_rundown_exports::bind_ex_rundown_exports::<Win32kRundownDelay>(reg);
    reg.bind("RtlUnwindEx", seh.unwind_entry_va);
    reg.bind("RtlUnwind", seh.legacy_unwind_va);
    reg.bind("PsDereferencePrimaryToken", s_ps_dereference_primary_token as *const () as usize as u64);
    reg.bind(
        "RtlAreAllAccessesGranted",
        s_rtl_are_all_accesses_granted as *const () as usize as u64,
    );
    reg.bind(
        "RtlNtStatusToDosError",
        s_rtl_nt_status_to_dos_error as *const () as usize as u64,
    );
    reg.bind(
        "ExSystemTimeToLocalTime",
        s_ex_system_time_to_local_time as *const () as usize as u64,
    );
    reg.bind("IoGetStackLimits", s_io_get_stack_limits as *const () as usize as u64);
    reg.bind(
        "ZwQueryDefaultLocale",
        s_zw_query_default_locale as *const () as usize as u64,
    );
    reg.bind(
        "ZwQuerySystemInformation",
        crate::ntoskrnl_shared::s_query_system_information as *const () as usize as u64,
    );
    reg.bind(
        "NtQuerySystemInformation",
        crate::ntoskrnl_shared::s_query_system_information as *const () as usize as u64,
    );
    reg.bind("NtAddAtom", s_nt_add_atom as *const () as usize as u64);
    reg.bind("RtlImageNtHeader", s_rtl_image_nt_header as *const () as usize as u64);
    reg.bind(
        "RtlImageDirectoryEntryToData",
        s_rtl_image_directory_entry_to_data as *const () as usize as u64,
    );
    reg.bind(
        "MmPageEntireDriver",
        s_mm_page_entire_driver as *const () as usize as u64,
    );
    reg.bind("ZwYieldExecution", s_zw_yield_execution as *const () as usize as u64);
    // RTL atom table (nt_kernel_exec::rtl_atom)
    reg.bind(
        "RtlCreateAtomTable",
        s_rtl_create_atom_table as *const () as usize as u64,
    );
    reg.bind(
        "RtlAddAtomToAtomTable",
        s_rtl_add_atom_to_atom_table as *const () as usize as u64,
    );
    reg.bind(
        "RtlLookupAtomInAtomTable",
        s_rtl_lookup_atom_in_atom_table as *const () as usize as u64,
    );
    reg.bind(
        "RtlDeleteAtomFromAtomTable",
        s_rtl_delete_atom_from_atom_table as *const () as usize as u64,
    );
    reg.bind(
        "RtlPinAtomInAtomTable",
        s_rtl_pin_atom_in_atom_table as *const () as usize as u64,
    );
    reg.bind(
        "RtlQueryAtomInAtomTable",
        s_rtl_query_atom_in_atom_table as *const () as usize as u64,
    );
    reg.bind(
        "RtlDestroyAtomTable",
        s_rtl_destroy_atom_table as *const () as usize as u64,
    );
    // Ob object layer (nt-object-manager)
    reg.bind(
        "ObReferenceObjectByHandle",
        s_ob_reference_object_by_handle as *const () as usize as u64,
    );
    reg.bind(
        "ObReferenceObjectByPointer",
        s_ob_reference_object_by_pointer as *const () as usize as u64,
    );
    reg.bind(
        "ObOpenObjectByName",
        s_ob_open_object_by_name as *const () as usize as u64,
    );
    reg.bind(
        "ObOpenObjectByPointer",
        s_ob_open_object_by_pointer as *const () as usize as u64,
    );
    reg.bind(
        "ObFindHandleForObject",
        s_ob_find_handle_for_object as *const () as usize as u64,
    );
    reg.bind("ObCreateObject", s_ob_create_object as *const () as usize as u64);
    reg.bind("ObInsertObject", s_ob_insert_object as *const () as usize as u64);
    reg.bind(
        "ObGetObjectSecurity",
        object_security::get as *const () as usize as u64,
    );
    reg.bind(
        "ObReleaseObjectSecurity",
        object_security::release as *const () as usize as u64,
    );
    reg.bind(
        "ObAssignSecurity",
        object_security::assign_export as *const () as usize as u64,
    );
    reg.bind("ObCloseHandle", s_ob_close_handle as *const () as usize as u64);
    reg.bind("ObGetObjectType", s_ob_get_object_type as *const () as usize as u64);
    reg.bind(
        "ObSetHandleAttributes",
        object_handle_flags::set_handle_attributes as *const () as usize as u64,
    );
    reg.bind("ObReferenceObject", s_ob_reference_object as *const () as usize as u64);
    reg.bind("ObDereferenceObject", s_ob_dereference_object as *const () as usize as u64);
    reg.bind("ObfReferenceObject", s_ob_reference_object as *const () as usize as u64);
    reg.bind(
        "ObfDereferenceObject",
        s_ob_dereference_object as *const () as usize as u64,
    );
    reg.bind("ZwDuplicateObject", s_zw_duplicate_object as *const () as usize as u64);
    reg.bind("NtDuplicateObject", s_zw_duplicate_object as *const () as usize as u64);
    reg.bind("ZwClose", s_zw_close as *const () as usize as u64);
    reg.bind("NtClose", s_nt_close as *const () as usize as u64);
    reg.bind(
        "ZwCreateDirectoryObject",
        directory_object::create as *const () as usize as u64,
    );
    reg.bind(
        "ZwOpenDirectoryObject",
        directory_object::open as *const () as usize as u64,
    );
    reg.bind(
        "ZwQueryDirectoryObject",
        directory_object::query as *const () as usize as u64,
    );
    reg.bind(
        "LpcRequestPort",
        s_lpc_request_port as *const () as usize as u64,
    );
    reg.bind(
        "LpcRequestWaitReplyPort",
        s_lpc_request_wait_reply_port as *const () as usize as u64,
    );
    reg.bind(
        "LpcSendWaitReceivePort",
        s_lpc_send_wait_receive_port as *const () as usize as u64,
    );
    reg.bind("ZwCreateEvent", s_zw_create_event as *const () as usize as u64);
    reg.bind("NtCreateEvent", s_zw_create_event as *const () as usize as u64);
    reg.bind("KeInitializeEvent", s_ke_initialize_event as *const () as usize as u64);
    reg.bind("KeInitializeMutex", local_sync::ke_initialize_mutant as *const () as usize as u64);
    reg.bind("KeReleaseMutex", local_sync::ke_release_mutant as *const () as usize as u64);
    reg.bind("KeInitializeSemaphore", local_sync::ke_initialize_semaphore as *const () as usize as u64);
    reg.bind("KeReleaseSemaphore", local_sync::ke_release_semaphore as *const () as usize as u64);
    reg.bind("KeGetCurrentIrql", irql::get_current as *const () as u64);
    reg.bind("KfRaiseIrql", irql::raise as *const () as u64);
    reg.bind("KeLowerIrql", irql::lower as *const () as u64);
    reg.bind("KeRaiseIrqlToDpcLevel", irql::raise_to_dpc as *const () as u64);
    reg.bind("KeInitializeTimer", s_ke_initialize_timer as *const () as usize as u64);
    reg.bind(
        "KeInitializeTimerEx",
        s_ke_initialize_timer_ex as *const () as usize as u64,
    );
    reg.bind("KeSetTimer", s_ke_set_timer as *const () as usize as u64);
    reg.bind("KeCancelTimer", s_ke_cancel_timer as *const () as usize as u64);
    reg.bind("KeReadStateTimer", s_ke_read_state_timer as *const () as usize as u64);
    reg.bind(
        "PoRequestShutdownEvent",
        s_po_request_shutdown_event as *const () as usize as u64,
    );
    reg.bind("KeSetEvent", s_ke_set_event as *const () as usize as u64);
    reg.bind("KeResetEvent", s_ke_reset_event as *const () as usize as u64);
    reg.bind("KeClearEvent", s_ke_clear_event as *const () as usize as u64);
    reg.bind("KePulseEvent", s_ke_pulse_event as *const () as usize as u64);
    reg.bind("KeReadStateEvent", s_ke_read_state_event as *const () as usize as u64);
    reg.bind(
        "KeWaitForSingleObject",
        s_ke_wait_for_single_object as *const () as usize as u64,
    );
    reg.bind(
        "KeWaitForMultipleObjects",
        s_ke_wait_for_multiple_objects as *const () as usize as u64,
    );
    reg.bind(
        "KeEnterCriticalRegion",
        s_ke_enter_critical_region as *const () as usize as u64,
    );
    reg.bind(
        "KeLeaveCriticalRegion",
        s_ke_leave_critical_region as *const () as usize as u64,
    );
    reg.bind(
        "KeEnterGuardedRegion",
        s_ke_enter_guarded_region as *const () as usize as u64,
    );
    reg.bind(
        "KeLeaveGuardedRegion",
        s_ke_leave_guarded_region as *const () as usize as u64,
    );
    reg.bind("EngGetTickCount", s_eng_get_tick_count as *const () as usize as u64);
    reg.bind("EngGetTickCount32", s_eng_get_tick_count as *const () as usize as u64);
    reg.bind("RtlGetExpWinVer", s_rtl_get_exp_winver as *const () as usize as u64);
    // --- batch 2: RTL heap (win32k session heap) ---
    reg.bind("RtlCreateHeap", s_rtl_create_heap as *const () as usize as u64);
    reg.bind("RtlAllocateHeap", s_rtl_allocate_heap as *const () as usize as u64);
    reg.bind("RtlFreeHeap", s_rtl_free_heap as *const () as usize as u64);
    reg.bind("RtlSizeHeap", s_rtl_size_heap as *const () as usize as u64);
    reg.bind("RtlReAllocateHeap", s_rtl_reallocate_heap as *const () as usize as u64);
    // --- batch 2: RTL_BITMAP (GDI pool slot allocator) ---
    reg.bind(
        "RtlInitializeBitMap",
        s_rtl_initialize_bitmap as *const () as usize as u64,
    );
    reg.bind("RtlClearAllBits", s_rtl_clear_all_bits as *const () as usize as u64);
    reg.bind("RtlSetAllBits", s_rtl_set_all_bits as *const () as usize as u64);
    reg.bind(
        "RtlFindClearBitsAndSet",
        s_rtl_find_clear_bits_and_set as *const () as usize as u64,
    );
    reg.bind(
        "RtlNumberOfSetBits",
        s_rtl_number_of_set_bits as *const () as usize as u64,
    );
    reg.bind("RtlTestBit", s_rtl_test_bit as *const () as usize as u64);
    reg.bind("RtlSetBit", s_rtl_set_bit as *const () as usize as u64);
    reg.bind("RtlClearBit", s_rtl_clear_bit as *const () as usize as u64);
    reg.bind("RtlSetBits", s_rtl_set_bits as *const () as usize as u64);
    reg.bind("RtlClearBits", s_rtl_clear_bits as *const () as usize as u64);
    reg.bind("RtlAreBitsClear", s_rtl_are_bits_clear as *const () as usize as u64);
    // --- batch 2: RTL string init ---
    reg.bind(
        "RtlInitUnicodeString",
        s_rtl_init_unicode_string as *const () as usize as u64,
    );
    reg.bind("RtlInitAnsiString", s_rtl_init_ansi_string as *const () as usize as u64);
    reg.bind(
        "RtlInitEmptyUnicodeString",
        s_rtl_init_empty_unicode_string as *const () as usize as u64,
    );
    reg.bind(
        "RtlCopyUnicodeString",
        s_rtl_copy_unicode_string as *const () as usize as u64,
    );
    reg.bind(
        "RtlCompareUnicodeString",
        s_rtl_compare_unicode_string as *const () as usize as u64,
    );
    reg.bind(
        "RtlEqualUnicodeString",
        s_rtl_equal_unicode_string as *const () as usize as u64,
    );
    reg.bind(
        "RtlAppendUnicodeToString",
        s_rtl_append_unicode_to_string as *const () as usize as u64,
    );
    reg.bind(
        "RtlAppendUnicodeStringToString",
        s_rtl_append_unicode_string_to_string as *const () as usize as u64,
    );
    reg.bind(
        "RtlFormatCurrentUserKeyPath",
        s_rtl_format_current_user_key_path as *const () as usize as u64,
    );
    reg.bind(
        "RtlFreeUnicodeString",
        s_rtl_free_unicode_string as *const () as usize as u64,
    );
    reg.bind(
        "RtlCreateUnicodeString",
        s_rtl_create_unicode_string as *const () as usize as u64,
    );
    reg.bind(
        "RtlMultiByteToUnicodeN",
        s_rtl_multibyte_to_unicode_n as *const () as usize as u64,
    );
    reg.bind(
        "RtlGetDefaultCodePage",
        s_rtl_get_default_code_page as *const () as usize as u64,
    );
    reg.bind(
        "RtlAnsiStringToUnicodeString",
        s_rtl_ansi_string_to_unicode_string as *const () as usize as u64,
    );
    reg.bind(
        "RtlUnicodeStringToAnsiString",
        s_rtl_unicode_string_to_ansi_string as *const () as usize as u64,
    );
    reg.bind(
        "RtlxUnicodeStringToAnsiSize",
        s_rtlx_unicode_string_to_ansi_size as *const () as usize as u64,
    );
    reg.bind(
        "RtlUnicodeToMultiByteSize",
        s_rtl_unicode_to_multibyte_size as *const () as usize as u64,
    );
    reg.bind("RtlOemToUnicodeN", s_rtl_oem_to_unicode_n as *const () as usize as u64);
    reg.bind(
        "RtlUpcaseUnicodeChar",
        s_rtl_upcase_unicode_char as *const () as usize as u64,
    );
    reg.bind(
        "RtlAnsiCharToUnicodeChar",
        s_rtl_ansi_char_to_unicode_char as *const () as usize as u64,
    );
    reg.bind("wcslen", s_wcslen as *const () as usize as u64);
    reg.bind("_wcsnicmp", s_wcsnicmp as *const () as usize as u64);
    reg.bind("wcsnicmp", s_wcsnicmp as *const () as usize as u64);
    reg.bind("RtlCompareMemory", s_rtl_compare_memory as *const () as usize as u64);
    reg.bind(
        "RtlIntegerToUnicodeString",
        s_rtl_integer_to_unicode_string as *const () as usize as u64,
    );
    reg.bind(
        "RtlUnicodeStringToInteger",
        s_rtl_unicode_string_to_integer as *const () as usize as u64,
    );
    reg.bind(
        "RtlTimeToTimeFields",
        s_rtl_time_to_time_fields as *const () as usize as u64,
    );
    crate::driver_launch::bind_debug_exports(reg);
    // --- batch 3: section objects (nt-kernel-exec session_section) ---
    reg.bind("MmCreateSection", s_mm_create_section as *const () as usize as u64);
    reg.bind("MmMapViewInSessionSpace", s_mm_map_view as *const () as usize as u64);
    reg.bind("MmMapViewInSystemSpace", s_mm_map_view as *const () as usize as u64);
    reg.bind(
        "MmMapViewOfSection",
        s_mm_map_view_of_section as *const () as usize as u64,
    );
    reg.bind(
        "MmUnmapViewInSessionSpace",
        s_mm_unmap_view_in_space as *const () as usize as u64,
    );
    reg.bind(
        "MmUnmapViewInSystemSpace",
        s_mm_unmap_view_in_space as *const () as usize as u64,
    );
    reg.bind(
        "MmUnmapViewOfSection",
        s_mm_unmap_view_of_section as *const () as usize as u64,
    );
    reg.bind(
        "MmSecureVirtualMemory",
        s_mm_secure_virtual_memory as *const () as usize as u64,
    );
    reg.bind(
        "MmUnsecureVirtualMemory",
        s_mm_unsecure_virtual_memory as *const () as usize as u64,
    );
    // --- batch 3: lookaside-list init (nt_kernel_exec::init_general_lookaside) ---
    reg.bind(
        "ExInitializePagedLookasideList",
        s_ex_init_paged_lookaside as *const () as usize as u64,
    );
    reg.bind(
        "ExInitializeNPagedLookasideList",
        s_ex_init_npaged_lookaside as *const () as usize as u64,
    );
    reg.bind(
        "ExpInterlockedPushEntrySList",
        s_exp_interlocked_push_entry_slist as *const () as usize as u64,
    );
    reg.bind(
        "ExpInterlockedPopEntrySList",
        s_exp_interlocked_pop_entry_slist as *const () as usize as u64,
    );
    reg.bind("ExQueryDepthSList", s_ex_query_depth_slist as *const () as usize as u64);
    // --- batch 3: Zw virtual-memory / registry / file (canned; see backlog) ---
    reg.bind(
        "ZwAllocateVirtualMemory",
        s_zw_allocate_virtual_memory as *const () as usize as u64,
    );
    reg.bind(
        "NtAllocateVirtualMemory",
        s_zw_allocate_virtual_memory as *const () as usize as u64,
    );
    reg.bind(
        "ZwFreeVirtualMemory",
        s_zw_free_virtual_memory as *const () as usize as u64,
    );
    reg.bind(
        "NtFreeVirtualMemory",
        s_zw_free_virtual_memory as *const () as usize as u64,
    );
    reg.bind(
        "ZwSetSystemInformation",
        s_zw_set_system_information as *const () as usize as u64,
    );
    reg.bind(
        "NtSetSystemInformation",
        s_nt_set_system_information as *const () as usize as u64,
    );
    reg.bind("ZwOpenFile", file_open::open as *const () as usize as u64);
    reg.bind("ZwCreateFile", file_open::create as *const () as usize as u64);
    reg.bind(
        "IoOpenDeviceRegistryKey",
        device_registry::open_device_registry_key as *const () as usize as u64,
    );
    reg.bind(
        "IoSynchronousInvalidateDeviceRelations",
        device_relations::synchronous_invalidate as *const () as usize as u64,
    );
    reg.bind("ZwCreateSection", section_create::create as *const () as usize as u64);
    reg.bind("ZwMapViewOfSection", section_map::map as *const () as usize as u64);
    reg.bind("ZwUnmapViewOfSection", section_unmap::unmap as *const () as usize as u64);
    reg.bind("ZwQueryInformationFile", file_query::query_information as *const () as usize as u64);
    reg.bind("ZwQueryDirectoryFile", file_query::query_directory as *const () as usize as u64);
    reg.bind("ZwCancelIoFile", file_cancel::cancel_io_file as *const () as usize as u64);
    reg.bind("ZwReadFile", file_read::read as *const () as usize as u64);
    reg.bind("ZwDeviceIoControlFile", file_ioctl::device_io_control_file as *const () as usize as u64);
    reg.bind("ZwQueryObject", file_object_query::query_object as *const () as usize as u64);
    reg.bind("ZwSetInformationObject", object_handle_flags::set_information_object as *const () as usize as u64);
    reg.bind("ZwOpenKey", s_zw_open_key as *const () as usize as u64);
    reg.bind("NtOpenKey", s_nt_open_key as *const () as usize as u64);
    reg.bind(
        "ZwCreateKey",
        s_zw_create_key as *const () as usize as u64,
    );
    reg.bind(
        "ZwSetValueKey",
        s_zw_set_value_key as *const () as usize as u64,
    );
    reg.bind(
        "ZwDeleteValueKey",
        s_zw_delete_value_key as *const () as usize as u64,
    );
    reg.bind("ZwQueryValueKey", s_zw_query_value_key as *const () as usize as u64);
    reg.bind("NtQueryValueKey", s_nt_query_value_key as *const () as usize as u64);
    reg.bind("ZwQueryKey", s_zw_query_key as *const () as usize as u64);
    reg.bind("ZwQueryInformationProcess", process_information_query::query_information_process as *const () as usize as u64);
    reg.bind(
        "ZwEnumerateValueKey",
        s_zw_enumerate_value_key as *const () as usize as u64,
    );
    reg.bind(
        "RtlQueryRegistryValues",
        s_rtl_query_registry_values as *const () as usize as u64,
    );
    reg.bind("ZwOpenThreadToken", s_zw_open_thread_token as *const () as usize as u64);
    reg.bind("NtOpenThreadToken", s_zw_open_thread_token as *const () as usize as u64);
    reg.bind(
        "ZwOpenProcessToken",
        s_zw_open_process_token as *const () as usize as u64,
    );
    reg.bind(
        "NtOpenProcessToken",
        s_zw_open_process_token as *const () as usize as u64,
    );
    reg.bind(
        "ZwQueryInformationToken",
        s_zw_query_information_token as *const () as usize as u64,
    );
    reg.bind(
        "NtQueryInformationToken",
        s_zw_query_information_token as *const () as usize as u64,
    );
    // --- batch 3: CRT mem intrinsics (dxg.sys imports) ---
    reg.bind("memcpy", s_memcpy as *const () as usize as u64);
    reg.bind("RtlCopyMemory", s_memcpy as *const () as usize as u64);
    reg.bind("memmove", s_memmove as *const () as usize as u64);
    reg.bind("RtlMoveMemory", s_memmove as *const () as usize as u64);
    reg.bind("memset", s_memset as *const () as usize as u64);
    reg.bind("RtlFillMemory", s_memset as *const () as usize as u64);
    reg.bind("RtlAssert", native_assertion::rtl_assert as *const () as usize as u64);
    reg.bind(
        "RtlWalkFrameChain",
        crate::win32k_frame_capture::rtl_walk_frame_chain as *const () as usize as u64,
    );
    crate::rtl_avl_exports::bind_rtl_avl_exports(reg);
    // --- batch 4: Ps identity + per-process win32-slots (set by win32k's process callout) ---
    reg.bind(
        "PsGetCurrentProcessId",
        s_current_process_id as *const () as usize as u64,
    );
    reg.bind(
        "PsGetCurrentThreadProcessId",
        s_current_thread_process_id as *const () as usize as u64,
    );
    reg.bind("PsGetProcessId", s_ps_get_process_id as *const () as usize as u64);
    reg.bind("PsGetProcessJob", s_ps_get_process_job as *const () as usize as u64);
    reg.bind(
        "PsGetJobUIRestrictionsClass",
        s_ps_get_job_ui_restrictions_class as *const () as usize as u64,
    );
    reg.bind("PsGetProcessImageFileName", s_ps_get_process_image_file_name as *const () as usize as u64);
    reg.bind("PsGetProcessWow64Process", s_ps_get_process_wow64_process as *const () as usize as u64);
    reg.bind("PsGetProcessPeb", s_ps_get_process_peb as *const () as usize as u64);
    reg.bind("PsGetProcessPeb32", s_ps_get_process_peb32 as *const () as usize as u64);
    reg.bind(
        "PsGetProcessPriorityClass",
        s_ps_get_process_priority_class as *const () as usize as u64,
    );
    reg.bind(
        "PsSetProcessPriorityClass",
        s_ps_set_process_priority_class as *const () as usize as u64,
    );
    reg.bind(
        "PsSetProcessPriorityByClass",
        s_ps_set_process_priority_by_class as *const () as usize as u64,
    );
    reg.bind(
        "PsGetProcessSequenceNumber",
        s_ps_get_process_sequence_number as *const () as usize as u64,
    );
    reg.bind(
        "PsGetProcessMitigationPolicyFlags",
        s_ps_get_process_mitigation_policy_flags as *const () as usize as u64,
    );
    reg.bind(
        "PsGetCurrentProcessWow64Process",
        s_ps_get_current_process_wow64_process as *const () as usize as u64,
    );
    reg.bind("PsGetProcessSessionId", s_ps_get_process_session_id as *const () as usize as u64);
    reg.bind(
        "PsGetProcessSessionIdEx",
        s_ps_get_process_session_id_ex as *const () as usize as u64,
    );
    reg.bind("PsIsSystemProcess", s_ps_is_system_process as *const () as usize as u64);
    reg.bind(
        "PsGetCurrentThreadId",
        s_ps_get_current_thread_id as *const () as usize as u64,
    );
    reg.bind("PsGetThreadId", s_ps_get_thread_id as *const () as usize as u64);
    reg.bind("KeIsAttachedProcess", s_ke_is_attached_process as *const () as usize as u64);
    reg.bind("KeAttachProcess", process_attach::ke_attach_process as *const () as usize as u64);
    reg.bind("KeDetachProcess", process_attach::ke_detach_process as *const () as usize as u64);
    reg.bind(
        "KeStackAttachProcess",
        process_attach::ke_stack_attach_process as *const () as usize as u64,
    );
    reg.bind(
        "KeUnstackDetachProcess",
        process_attach::ke_unstack_detach_process as *const () as usize as u64,
    );
    reg.bind(
        "PsGetThreadProcessId",
        s_ps_get_thread_process_id as *const () as usize as u64,
    );
    reg.bind("IoGetCurrentProcess", s_current_process as *const () as usize as u64);
    reg.bind("PsGetCurrentProcess", s_current_process as *const () as usize as u64);
    reg.bind("PsGetCurrentThread", s_current_thread as *const () as usize as u64);
    reg.bind(
        "PsGetThreadProcess",
        s_ps_get_thread_process as *const () as usize as u64,
    );
    reg.bind(
        "PsLookupProcessByProcessId",
        s_ps_lookup_process_by_id as *const () as usize as u64,
    );
    reg.bind(
        "PsLookupThreadByThreadId",
        s_ps_lookup_thread_by_id as *const () as usize as u64,
    );
    reg.bind(
        "PsGetProcessExitStatus",
        s_ps_get_process_exit_status as *const () as usize as u64,
    );
    reg.bind(
        "PsGetCurrentProcessSessionId",
        s_ps_get_current_process_session_id as *const () as usize as u64,
    );
    reg.bind(
        "PsGetProcessExitProcessCalled",
        s_ps_get_process_exit_process_called as *const () as usize as u64,
    );
    reg.bind(
        "PsIsThreadTerminating",
        s_ps_is_thread_terminating as *const () as usize as u64,
    );
    reg.bind(
        "PsGetThreadFreezeCount",
        s_ps_get_thread_freeze_count as *const () as usize as u64,
    );
    reg.bind(
        "PsIsSystemThread",
        s_ps_is_system_thread as *const () as usize as u64,
    );
    reg.bind(
        "KeSetPriorityThread",
        s_ke_set_priority_thread as *const () as usize as u64,
    );
    reg.bind("KeGetCurrentThread", s_current_thread as *const () as usize as u64);
    reg.bind(
        "PsGetCurrentProcessWin32Process",
        s_get_current_win32process as *const () as usize as u64,
    );
    reg.bind(
        "PsGetProcessWin32Process",
        s_get_process_win32process as *const () as usize as u64,
    );
    reg.bind(
        "PsGetCurrentThreadWin32Thread",
        s_get_current_win32thread as *const () as usize as u64,
    );
    reg.bind(
        "PsGetThreadWin32Thread",
        s_get_thread_win32thread as *const () as usize as u64,
    );
    reg.bind(
        "PsSetProcessWin32Process",
        s_set_win32process as *const () as usize as u64,
    );
    reg.bind("PsSetThreadWin32Thread", s_set_win32thread as *const () as usize as u64);
    reg.bind(
        "PsGetProcessWin32WindowStation",
        s_ps_get_process_winsta as *const () as usize as u64,
    );
    reg.bind(
        "PsSetProcessWindowStation",
        s_ps_set_process_winsta as *const () as usize as u64,
    );
    reg.bind(
        "PsEstablishWin32Callouts",
        s_establish_win32_callouts as *const () as usize as u64,
    );
    reg.bind(
        "PsReferencePrimaryToken",
        s_ps_reference_primary_token as *const () as usize as u64,
    );
    reg.bind(
        "PsReferenceImpersonationToken",
        s_ps_reference_impersonation_token as *const () as usize as u64,
    );
    // --- batch 4: misc scalars ---
    reg.bind(
        "IoGetDeviceObjectPointer",
        s_io_get_device_object_pointer as *const () as usize as u64,
    );
    reg.bind(
        "IoGetRelatedDeviceObject",
        s_io_get_related_device_object as *const () as usize as u64,
    );
    reg.bind(
        "IoGetDeviceProperty",
        crate::driver_launch::win32k_device_properties::io_get_device_property as *const () as u64,
    );
    reg.bind(
        "IoGetDeviceInterfaces",
        crate::driver_launch::win32k_device_interfaces::io_get_device_interfaces as *const () as u64,
    );
    reg.bind(
        "MmIsAddressValid",
        crate::driver_launch::win32k_address_validity::mm_is_address_valid as *const () as u64,
    );
    reg.bind(
        "IoBuildDeviceIoControlRequest",
        source_irp::build_device_io_control_request as *const () as u64,
    );
    reg.bind(
        "IoBuildSynchronousFsdRequest",
        source_irp::build_synchronous_fsd_request as *const () as u64,
    );
    reg.bind(
        "IofCallDriver",
        source_call_router::iof_call_driver as *const () as u64,
    );
    reg.bind(
        "IoCallDriver",
        source_call_router::iof_call_driver as *const () as u64,
    );
    reg.bind(
        "KeUserModeCallback",
        s_ke_user_mode_callback_rendezvous as *const () as usize as u64,
    );
    reg.bind(
        "KeAddSystemServiceTable",
        s_ke_add_system_service_table as *const () as usize as u64,
    );
    reg.bind(
        "KeQueryPerformanceCounter",
        s_ke_query_performance_counter as *const () as usize as u64,
    );
    // --- batch 4: native executive resources / critical regions / fast mutexes ---
    reg.bind(
        "ExInitializeResourceLite",
        s_ex_initialize_resource_lite as *const () as usize as u64,
    );
    reg.bind(
        "ExDeleteResourceLite",
        s_ex_delete_resource_lite as *const () as usize as u64,
    );
    reg.bind(
        "ExAcquireResourceExclusiveLite",
        s_ex_acquire_resource_exclusive_lite as *const () as usize as u64,
    );
    reg.bind(
        "ExAcquireResourceSharedLite",
        s_ex_acquire_resource_shared_lite as *const () as usize as u64,
    );
    reg.bind(
        "ExReleaseResourceLite",
        s_ex_release_resource_lite as *const () as usize as u64,
    );
    reg.bind(
        "ExIsResourceAcquiredExclusiveLite",
        s_ex_is_resource_acquired_exclusive_lite as *const () as usize as u64,
    );
    reg.bind(
        "ExIsResourceAcquiredSharedLite",
        s_ex_is_resource_acquired_shared_lite as *const () as usize as u64,
    );
    reg.bind(
        "ExEnterCriticalRegionAndAcquireResourceShared",
        s_ex_enter_critical_region_and_acquire_resource_shared as *const () as usize as u64,
    );
    reg.bind(
        "ExEnterCriticalRegionAndAcquireResourceExclusive",
        s_ex_enter_critical_region_and_acquire_resource_exclusive as *const () as usize as u64,
    );
    reg.bind(
        "ExReleaseResourceAndLeaveCriticalRegion",
        s_ex_release_resource_and_leave_critical_region as *const () as usize as u64,
    );
    reg.bind(
        "ExAcquireFastMutexUnsafe",
        s_ex_acquire_fast_mutex_unsafe as *const () as usize as u64,
    );
    reg.bind(
        "ExReleaseFastMutexUnsafe",
        s_ex_release_fast_mutex_unsafe as *const () as usize as u64,
    );
    reg.bind(
        "ExEnterCriticalRegionAndAcquireFastMutexUnsafe",
        s_ex_enter_critical_region_and_acquire_fast_mutex_unsafe as *const () as usize as u64,
    );
    reg.bind(
        "ExReleaseFastMutexUnsafeAndLeaveCriticalRegion",
        s_ex_release_fast_mutex_unsafe_and_leave_critical_region as *const () as usize as u64,
    );
    reg.bind("ExfAcquirePushLockExclusive", push_lock::acquire_exclusive as *const () as u64);
    reg.bind("ExfAcquirePushLockShared", push_lock::acquire_shared as *const () as u64);
    reg.bind("ExfReleasePushLockExclusive", push_lock::release_exclusive as *const () as u64);
    reg.bind("ExfReleasePushLockShared", push_lock::release_shared as *const () as u64);
    reg.bind("ExfReleasePushLock", push_lock::release_generic as *const () as u64);
    reg.bind("ExfTryToWakePushLock", push_lock::try_to_wake as *const () as u64);
    reg.bind("KeSetKernelStackSwapEnable", thread_execution::set_stack_swap_enable as *const () as usize as u64);
    reg.bind("ExGetPreviousMode", thread_execution::previous_mode as *const () as usize as u64);
    // --- batch 5: RTL security descriptors / ACLs / SIDs ---
    reg.bind(
        "RtlCreateSecurityDescriptor",
        s_rtl_create_security_descriptor as *const () as usize as u64,
    );
    reg.bind(
        "RtlSetDaclSecurityDescriptor",
        s_rtl_set_dacl_security_descriptor as *const () as usize as u64,
    );
    reg.bind("RtlLengthSid", s_rtl_length_sid as *const () as usize as u64);
    reg.bind("RtlCreateAcl", s_rtl_create_acl as *const () as usize as u64);
    reg.bind(
        "RtlAddAccessAllowedAceEx",
        s_rtl_add_access_allowed_ace_ex as *const () as usize as u64,
    );
    reg.bind(
        "RtlSetOwnerSecurityDescriptor",
        s_rtl_set_owner_security_descriptor as *const () as usize as u64,
    );
    reg.bind(
        "RtlSetGroupSecurityDescriptor",
        s_rtl_set_group_security_descriptor as *const () as usize as u64,
    );
    reg.bind(
        "RtlAbsoluteToSelfRelativeSD",
        s_rtl_absolute_to_self_relative_sd as *const () as usize as u64,
    );
    // --- batch 5: Se → nt-security (backlog item 3, COMPLETE — all 7 Se imports real) ---
    // SeQueryAuthenticationIdToken is the only Se* on the boot/connect path (win32k GetProcessLuid);
    // return the SYSTEM auth LUID + SUCCESS. The SeExports DATA cell resolves to a real SE_EXPORTS
    // (built in load_into). The subject-context/privilege group (SeCaptureSubjectContext / Se{Lock,
    // Unlock,Release}SubjectContext / SePrivilegeCheck) is win32k shutdown-path only (HasPrivilege →
    // UserInitiateShutdown, off the boot/paint path): capture models the SYSTEM subject, lock/unlock/
    // release are no-ops (single-threaded, no token objects), and SePrivilegeCheck runs the REAL
    // privilege-check algorithm over the SYSTEM privilege set → legitimately PASSES for SeShutdown.
    reg.bind(
        "SeQueryAuthenticationIdToken",
        s_se_query_authentication_id_token as *const () as usize as u64,
    );
    reg.bind(
        "SeCaptureSubjectContext",
        s_se_capture_subject_context as *const () as usize as u64,
    );
    reg.bind(
        "SeLockSubjectContext",
        s_se_lock_subject_context as *const () as usize as u64,
    );
    reg.bind(
        "SeUnlockSubjectContext",
        s_se_lock_subject_context as *const () as usize as u64,
    );
    reg.bind(
        "SeReleaseSubjectContext",
        s_se_lock_subject_context as *const () as usize as u64,
    );
    reg.bind("SePrivilegeCheck", s_se_privilege_check as *const () as usize as u64);
    // --- batch 4: DATA EXPORTS folded in as data-cell resolutions. The IAT slot points at the
    // cell (WIN32K_DATA_VADDR page 1); load_into writes each cell's VALUE from DATA_EXPORTS. The
    // object-type cells hold canonical OBJECT_TYPE pointers; KUSER holds its checked writable
    // component alias, and the 3 Mm boundaries hold architectural x64 constants. Declared in
    // nt_compat_exports::win32k_resolve::WIN32K_DATA_EXPORTS.
    let mut di = 0usize;
    while di < DATA_EXPORTS.len() {
        reg.bind(
            DATA_EXPORTS[di].0,
            WIN32K_DATA_VADDR + 0x1000 + di as u64 * 8,
        );
        di += 1;
    }
    reg.check_required(
        WIN32K_NTOSKRNL_IMPORTS.iter().chain(WIN32K_HAL_IMPORTS.iter()).copied(),
        |name| unsafe { log_unresolved_win32k_import(name.as_bytes()) },
    )
}

/// Admit the complete required catalog before resolving individual image imports. Failure is a
/// catalog rejection, not evidence that an already-bound IAT name is itself unresolved.
pub(crate) fn initialize_export_registry() -> bool {
    unsafe {
        if !WIN32K_EXPORTS_READY {
            if !register_trampolines() {
                return false;
            }
            WIN32K_EXPORTS_READY = true;
        }
        true
    }
}

pub(crate) fn export_registry_stats() -> DriverExportRegistryStats {
    unsafe { (&*core::ptr::addr_of!(WIN32K_EXPORTS)).stats() }
}

pub fn export_addr(name: &str) -> u64 {
    if !initialize_export_registry() {
        return 0;
    }
    unsafe { (*core::ptr::addr_of!(WIN32K_EXPORTS)).lookup(name).unwrap_or(0) }
}

pub(crate) fn export_addr_for_module(module: &str, name: &str) -> u64 {
    if !initialize_export_registry() { return 0; }
    unsafe { (&*core::ptr::addr_of!(WIN32K_EXPORTS)).lookup_module(module, name).unwrap_or(0) }
}

/// (name, cell value). The **object-type** cells
/// now resolve at runtime to the address of a **real** `nt_object_manager::object_type` `OBJECT_TYPE`
/// static (see [`object_type_cell_value`]) — their `0` here is a placeholder overridden in
/// `load_into`. `SeExports` now points at a **real** `nt_security::se_exports` `SE_EXPORTS` struct
/// ([`WIN32K_SE_EXPORTS_VA`], well-known SIDs + privilege LUIDs) built in `load_into` (backlog item 3,
/// Se→nt-security); `NlsMbCodePageTag` points at the validated ANSI table's published DBCS flag;
/// the Mm boundary constants hold their x64 values directly.
const DATA_EXPORTS: &[(&str, u64)] = &[
    ("PsProcessType", 0),
    ("PsThreadType", 0),
    ("ExDesktopObjectType", 0),
    ("ExWindowStationObjectType", 0),
    ("ExEventObjectType", 0),
    ("LpcPortObjectType", 0),
    ("SeExports", WIN32K_SE_EXPORTS_VA),
    ("NlsMbCodePageTag", WIN32K_NLS_MB_TAG_VA),
    ("MmSystemRangeStart", 0xFFFF_0800_0000_0000),
    ("MmUserProbeAddress", 0x0000_7FFF_FFFF_0000),
    ("MmHighestUserAddress", 0x0000_7FFF_FFFF_EFFF),
    ("MmSectionObjectType", 0),
    ("PsJobType", 0),
    ("MmWriteableSharedUserData", WIN32K_KUSER_SHARED_DATA_VA),
];

/// Resolve an object-type data-export name to the address of its **real** `OBJECT_TYPE` static, or
/// [`None`] for a non-object-type export (Se/NLS state or Mm constant). win32k reads this value
/// out of the import cell as its `POBJECT_TYPE` type identity and, for the desktop / window-station
/// types, writes its `->TypeInfo.{GenericMapping,ValidAccessMask,DefaultNonPagedPoolCharge}` fields
/// into the struct (offsets +0xB0/+0xC0/+0xD0) — the `OBJECT_TYPE` static is sized and writable to
/// absorb those writes. `classify_type` compares against the same addresses.
fn object_type_cell_value(name: &str) -> Option<u64> {
    use nt_object_manager::object_type as ot;
    Some(match name {
        "PsProcessType" => ot::process_object_type_addr(),
        "PsThreadType" => ot::thread_object_type_addr(),
        "ExDesktopObjectType" => ot::desktop_object_type_addr(),
        "ExWindowStationObjectType" => ot::window_station_object_type_addr(),
        "ExEventObjectType" => ot::event_object_type_addr(),
        "LpcPortObjectType" => ot::port_object_type_addr(),
        "MmSectionObjectType" => ot::section_object_type_addr(),
        "PsJobType" => ot::job_object_type_addr(),
        _ => return None,
    })
}

// --- executive-side loader (fully manual, HEAP-FREE) -----------------------------------------
//
// By the time the win32k-service section runs (after smss/csrss), the executive's 128 KiB bump
// heap is exhausted — so this loader must not allocate. It parses win32k.sys's headers directly
// out of WIN32KBUF, copies sections into the (retype-zeroed) CODE_VA frames, applies relocs, and
// walks the import table in place — no `PeFile`/`Vec` anywhere.

/// Per-frame W^X rights for the loaded image (2 = RX code / RW_NX = RW data). A `static` (not a
/// stack array or heap Vec): the rootserver stack is bounded and the heap is spent.
static mut CODE_RIGHTS: [u64; WIN32K_IMAGE_FRAMES as usize] = [RO_NX; WIN32K_IMAGE_FRAMES as usize];

/// The per-frame rights `load_into` computed (for `spawn_win32k_host`'s W^X mapping).
pub fn code_rights() -> &'static [u64] {
    // SAFETY: single-threaded; written once by load_into before this is read.
    unsafe { &*core::ptr::addr_of!(CODE_RIGHTS) }
}

unsafe fn copy_bytes(dst: u64, src: u64, n: u64) {
    let mut i = 0u64;
    while i + 8 <= n {
        write_unaligned(
            (dst + i) as *mut u64,
            read_unaligned((src + i) as *const u64),
        );
        i += 8;
    }
    while i < n {
        write_volatile((dst + i) as *mut u8, read_volatile((src + i) as *const u8));
        i += 1;
    }
}

fn image_rva_span_ok(rva: u64, len: u64, image_bytes: u64) -> bool {
    len != 0 && rva < image_bytes && len <= image_bytes - rva
}

unsafe fn image_c_string_len(base: u64, rva: u64, image_bytes: u64, limit: usize) -> Option<usize> {
    if rva >= image_bytes {
        return None;
    }
    let mut n = 0usize;
    while n < limit && (n as u64) < image_bytes - rva {
        if read_volatile((base + rva + n as u64) as *const u8) == 0 {
            return Some(n);
        }
        n += 1;
    }
    None
}

unsafe fn image_c_string_has_prefix_ignore_case(
    base: u64,
    rva: u64,
    image_bytes: u64,
    limit: usize,
    prefix: &[u8],
) -> bool {
    let Some(len) = image_c_string_len(base, rva, image_bytes, limit) else {
        return false;
    };
    if len < prefix.len() {
        return false;
    }
    let mut i = 0usize;
    while i < prefix.len() {
        if read_volatile((base + rva + i as u64) as *const u8).to_ascii_lowercase() != prefix[i] {
            return false;
        }
        i += 1;
    }
    true
}

unsafe fn image_c_string_eq_ignore_case(
    base: u64,
    rva: u64,
    image_bytes: u64,
    limit: usize,
    expected: &[u8],
) -> bool {
    let Some(len) = image_c_string_len(base, rva, image_bytes, limit) else {
        return false;
    };
    if len != expected.len() {
        return false;
    }
    let mut i = 0usize;
    while i < expected.len() {
        if read_volatile((base + rva + i as u64) as *const u8).to_ascii_lowercase() != expected[i] {
            return false;
        }
        i += 1;
    }
    true
}

unsafe fn image_c_string_is_safe(base: u64, rva: u64, len: usize) -> bool {
    if len == 0 || len > 31 {
        return false;
    }
    let mut i = 0usize;
    while i < len {
        let b = read_volatile((base + rva + i as u64) as *const u8).to_ascii_lowercase();
        let ok =
            b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-' || b == b'.';
        if !ok {
            return false;
        }
        if i > 0 {
            let prev = read_volatile((base + rva + (i - 1) as u64) as *const u8);
            if prev == b'.' && b == b'.' {
                return false;
            }
        }
        i += 1;
    }
    true
}

fn import_dll_name_is_safe(dll: &[u8]) -> bool {
    !dll.is_empty()
        && dll.len() <= 31
        && dll.iter().copied().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-' || b == b'.'
        })
        && !dll.windows(2).any(|w| w == b"..")
}

unsafe fn image_c_string_is_native_import(base: u64, rva: u64, len: usize) -> bool {
    if len >= 9 {
        let mut ntos = true;
        let mut i = 0usize;
        while i < 9 {
            if read_volatile((base + rva + i as u64) as *const u8).to_ascii_lowercase()
                != b"ntoskrnl."[i]
            {
                ntos = false;
                break;
            }
            i += 1;
        }
        if ntos {
            return true;
        }
    }
    if len >= 4 {
        let mut hal = true;
        let mut i = 0usize;
        while i < 4 {
            if read_volatile((base + rva + i as u64) as *const u8).to_ascii_lowercase()
                != b"hal."[i]
            {
                hal = false;
                break;
            }
            i += 1;
        }
        if hal {
            return true;
        }
    }
    false
}

unsafe fn pe_c_string_eq_slice(ptr: u64, expected: &[u8]) -> bool {
    let mut k = 0usize;
    loop {
        let c = read_volatile((ptr + k as u64) as *const u8);
        let want = if k < expected.len() { expected[k] } else { 0 };
        if c != want {
            return false;
        }
        if c == 0 {
            return true;
        }
        k += 1;
    }
}

fn import_name_eq(import_name: &[u8], expected: &[u8]) -> bool {
    import_name.len() == expected.len()
        && import_name
            .iter()
            .zip(expected.iter())
            .all(|(&actual, &expected)| actual == expected)
}


unsafe fn log_unresolved_win32k_import(import_name: &[u8]) {
    print_str(b"[win32k-import] unresolved ");
    print_str(import_name);
    print_str(b"\n");
}

unsafe fn reject_win32k_nls(reason: &[u8]) -> bool {
    print_str(b"[win32k-nls] reject image: ");
    print_str(reason);
    print_str(b"\n");
    false
}

unsafe fn validate_and_publish_win32k_nls(nls_sizes: [usize; 3]) -> bool {
    let [ansi_size, oem_size, case_size] = nls_sizes;
    if ansi_size == 0 || ansi_size & 1 != 0 || ansi_size as u64 > NLS_ANSI_FRAMES * 0x1000 {
        return reject_win32k_nls(b"invalid c_1252.nls size");
    }
    if oem_size == 0 || oem_size & 1 != 0 || oem_size as u64 > NLS_OEM_FRAMES * 0x1000 {
        return reject_win32k_nls(b"invalid c_437.nls size");
    }
    if case_size == 0 || case_size & 1 != 0 || case_size as u64 > NLS_CASE_FRAMES * 0x1000 {
        return reject_win32k_nls(b"invalid l_intl.nls size");
    }

    let ansi = core::slice::from_raw_parts(NLS_ANSI_VADDR as *const u16, ansi_size / 2);
    let oem = core::slice::from_raw_parts(NLS_OEM_VADDR as *const u16, oem_size / 2);
    let case = core::slice::from_raw_parts(NLS_CASE_VADDR as *const u16, case_size / 2);
    let Some(ansi_layout) = nt_nls::validate_sbcs_code_page(ansi, 1252) else {
        return reject_win32k_nls(b"c_1252.nls is not a complete SBCS CP1252 table");
    };
    let Some(oem_layout) = nt_nls::validate_sbcs_code_page(oem, 437) else {
        return reject_win32k_nls(b"c_437.nls is not a complete SBCS CP437 table");
    };
    let Some(case_layout) = nt_nls::validate_case_table(case) else {
        return reject_win32k_nls(b"l_intl.nls contains an invalid case-map offset");
    };

    let ansi_bytes = core::slice::from_raw_parts(NLS_ANSI_VADDR as *const u8, ansi_size);
    let ansi_wide_offset = ansi_layout.wide_char_index * 2;
    if ansi[ansi_layout.multi_byte_index + 0x80] != 0x20ac
        || ansi_bytes[ansi_wide_offset + 0x20ac] != 0x80
    {
        return reject_win32k_nls(b"c_1252.nls conversion tables disagree");
    }
    if oem[oem_layout.multi_byte_index + 0x80] != 0x00c7 {
        return reject_win32k_nls(b"c_437.nls byte table has the wrong identity");
    }
    let upper = &case[case_layout.upper_index..case_layout.upper_index + case_layout.upper_len];
    if nt_nls::wide_upcase_with_table(0x00e9, upper) != 0x00c9 {
        return reject_win32k_nls(b"l_intl.nls uppercase table has the wrong identity");
    }

    let (Ok(ansi_size), Ok(oem_size), Ok(case_size)) = (
        u32::try_from(ansi_size),
        u32::try_from(oem_size),
        u32::try_from(case_size),
    ) else {
        return reject_win32k_nls(b"NLS file size cannot be published");
    };
    let state = Win32kNlsState {
        magic: WIN32K_NLS_STATE_MAGIC,
        ansi_size,
        oem_size,
        case_size,
        ansi_code_page: ansi_layout.code_page,
        oem_code_page: oem_layout.code_page,
        ansi_multi_byte_index: ansi_layout.multi_byte_index as u32,
        ansi_wide_byte_offset: ansi_wide_offset as u32,
        oem_multi_byte_index: oem_layout.multi_byte_index as u32,
        upper_case_index: case_layout.upper_index as u32,
        upper_case_len: case_layout.upper_len as u32,
    };
    write_volatile(
        WIN32K_NLS_MB_TAG_VA as *mut u8,
        ansi_layout.dbcs_code_page as u8,
    );
    write_unaligned(WIN32K_NLS_STATE_VA as *mut Win32kNlsState, state);
    print_str(b"[win32k-nls] validated CP1252/CP437/l_intl tables\n");
    true
}

/// Runs in the EXECUTIVE. `src_va`/`src_size` name the raw win32k.sys staged in WIN32KBUF; the
/// image frames are mapped RW at [`WIN32K_CODE_VA`] and the DATA region at [`WIN32K_DATA_VADDR`].
/// Copy the sections into their virtual offsets, apply DIR64 relocs, initialise the data-export
/// cells, validate and publish the mapped NLS tables, then patch the IAT. Fills [`CODE_RIGHTS`].
/// Returns the DriverEntry RVA.
pub unsafe fn load_into(src_va: u64, _src_size: usize, nls_sizes: [usize; 3]) -> Option<u32> {
    if !validate_and_publish_win32k_nls(nls_sizes) {
        return None;
    }
    if !initialize_export_registry() {
        print_str(b"[win32k-import] reject image: incomplete kernel export registry\n");
        return None;
    }
    let e = read_unaligned((src_va + 0x3c) as *const u32) as u64; // e_lfanew
    let nt = src_va + e; // "PE\0\0"
    if read_unaligned(nt as *const u32) != 0x0000_4550 {
        return None;
    }
    let file_hdr = nt + 4;
    let num_sections = read_unaligned((file_hdr + 2) as *const u16) as u64;
    let size_opt_hdr = read_unaligned((file_hdr + 16) as *const u16) as u64;
    let opt = file_hdr + 20; // OptionalHeader64
    let entry_rva = read_unaligned((opt + 16) as *const u32);
    let image_base = read_unaligned((opt + 24) as *const u64);
    let size_of_headers = read_unaligned((opt + 60) as *const u32) as u64;
    let sec_table = opt + size_opt_hdr;
    let code_va = WIN32K_CODE_VA;

    // Copy the PE headers (CODE frames are retype-zeroed, so gaps/BSS stay 0).
    copy_bytes(code_va, src_va, size_of_headers);

    // Copy each section into its virtual address; compute per-frame rights.
    let rights = &mut *core::ptr::addr_of_mut!(CODE_RIGHTS);
    rights.fill(RO_NX);
    for s in 0..num_sections {
        let sh = sec_table + s * 40;
        let va = read_unaligned((sh + 12) as *const u32) as u64;
        let raw_size = read_unaligned((sh + 16) as *const u32) as u64;
        let raw_ptr = read_unaligned((sh + 20) as *const u32) as u64;
        let vsize = read_unaligned((sh + 8) as *const u32) as u64;
        let chars = read_unaligned((sh + 36) as *const u32);
        let n = raw_size.min(WIN32K_IMAGE_FRAMES * 0x1000 - va);
        copy_bytes(code_va + va, src_va + raw_ptr, n);
        let r = match nt_pe_loader::Protection::from_section_characteristics(chars) {
            nt_pe_loader::Protection::ReadExecute => 2,
            nt_pe_loader::Protection::ReadWrite => RW_NX,
            nt_pe_loader::Protection::ReadOnly => RO_NX,
        };
        let span = va + vsize.max(raw_size);
        let mut p = va & !0xFFF;
        while p < span {
            let idx = (p / 0x1000) as usize;
            if idx < rights.len() {
                rights[idx] = r;
            }
            p += 0x1000;
        }
    }

    // Relocate the virtual image for its load at CODE_VA (DIR64 only).
    let delta = code_va.wrapping_sub(image_base);
    if delta != 0 {
        let reloc_rva = read_unaligned((opt + 112 + 5 * 8) as *const u32) as u64;
        let reloc_size = read_unaligned((opt + 112 + 5 * 8 + 4) as *const u32) as u64;
        let mut off = 0u64;
        while reloc_rva != 0 && off + 8 <= reloc_size {
            let page_rva = read_unaligned((code_va + reloc_rva + off) as *const u32) as u64;
            let block = read_unaligned((code_va + reloc_rva + off + 4) as *const u32) as u64;
            if block < 8 {
                break;
            }
            let cnt = (block - 8) / 2;
            for i in 0..cnt {
                let ent = read_unaligned((code_va + reloc_rva + off + 8 + i * 2) as *const u16);
                if (ent >> 12) == 10 {
                    let t = page_rva + (ent & 0xFFF) as u64;
                    let v = read_unaligned((code_va + t) as *const u64);
                    write_unaligned((code_va + t) as *mut u64, v.wrapping_add(delta));
                }
            }
            off += block;
        }
    }

    // Initialise the data-export cells (page 1). Object-type cells resolve to their real
    // `OBJECT_TYPE` statics (win32k writes/uses them as typed identities); the rest hold their
    // Se/Nls placeholder addresses or Mm constants. The page-0 placeholder region is now only used
    // by the Se/Nls cells.
    for (idx, (name, value)) in DATA_EXPORTS.iter().enumerate() {
        let cell_value = object_type_cell_value(name).unwrap_or(*value);
        write_volatile(
            (WIN32K_DATA_VADDR + 0x1000 + idx as u64 * 8) as *mut u64,
            cell_value,
        );
    }

    // SeExports (backlog item 3, Se→nt-security): build a REAL SE_EXPORTS in DATA page 0 so
    // win32k's `SeExports->SeAliasAdminsSid` deref (IntCreateServiceSecurity, the non-interactive
    // service-window-station SD path — off the interactive boot/paint path) reads a genuine SID
    // instead of NULL. The DATA frames are retype-zeroed, so the SID-pointer members win32k never
    // reads stay NULL (matching NT, which only populates what a driver asks for at this stage).
    nt_security::se_exports::build_se_exports(
        WIN32K_SE_EXPORTS_VA as *mut u8,
        WIN32K_SE_SID_POOL_VA as *mut u8,
        WIN32K_SE_SID_POOL_VA,
    );

    // Bind only native imports here. Static driver dependencies are loaded into this VSpace and
    // resolved from their own PE export tables before win32k calls through those IAT slots.
    let imp_rva = read_unaligned((opt + 112 + 8) as *const u32) as u64;
    if imp_rva != 0 {
        let imp_size = read_unaligned((opt + 112 + 8 + 4) as *const u32) as u64;
        if !image_rva_span_ok(imp_rva, imp_size, WIN32K_IMAGE_BYTES) {
            return None;
        }
        let mut desc_rva = imp_rva;
        while desc_rva + 20 <= imp_rva + imp_size {
            let desc = code_va + desc_rva;
            let ilt = read_unaligned(desc as *const u32) as u64; // OriginalFirstThunk
            let iat = read_unaligned((desc + 16) as *const u32) as u64; // FirstThunk
            if ilt == 0 && iat == 0 {
                break;
            }
            let dll_rva = read_unaligned((desc + 12) as *const u32) as u64;
            let Some(dll_len) = image_c_string_len(code_va, dll_rva, WIN32K_IMAGE_BYTES, 31)
            else {
                return None;
            };
            if !image_c_string_is_safe(code_va, dll_rva, dll_len) {
                return None;
            }
            if !image_c_string_is_native_import(code_va, dll_rva, dll_len) {
                desc_rva += 20;
                continue;
            }
            let names = code_va + if ilt != 0 { ilt } else { iat };
            let slots = code_va + iat;
            let mut k = 0u64;
            loop {
                let thunk = read_unaligned((names + k * 8) as *const u64);
                if thunk == 0 {
                    break;
                }
                if thunk & 0x8000_0000_0000_0000 == 0 {
                    // import by name: RVA → IMAGE_IMPORT_BY_NAME { Hint u16, Name[] }.
                    let name_ptr = code_va + (thunk & 0x7FFF_FFFF) + 2;
                    let mut buf = [0u8; 96];
                    let mut n = 0usize;
                    while n < 95 {
                        let c = read_volatile((name_ptr + n as u64) as *const u8);
                        if c == 0 {
                            break;
                        }
                        buf[n] = c;
                        n += 1;
                    }
                    let name = core::str::from_utf8_unchecked(&buf[..n]);
                    // Pure registry resolve: code trampoline VAs AND the 11 data-cell addresses
                    // both come from export_addr now (data cells folded into the registry).
                    let addr = export_addr(name);
                    if addr == 0 {
                        log_unresolved_win32k_import(name.as_bytes());
                        return None;
                    }
                    write_unaligned((slots + k * 8) as *mut u64, addr);
                }
                k += 1;
            }
            desc_rva += 20;
        }
    }

    // NOTE: the FIRST-LIGHT binary patch (`patch_skip_cursor_tail`) that made
    // co_IntInitializeDesktopGraphics return early — skipping the cursor/icon/menu/show-desktop tail —
    // is REMOVED. The real `KeUserModeCallback` bridge (`s_ke_user_mode_callback`) now services the
    // cursor/icon/menu client callbacks, so the tail runs its FULL natural flow through
    // co_IntShowDesktop / IntPaintDesktop (the authentic desktop-background paint).

    Some(entry_rva)
}

// --- host-side entry -------------------------------------------------------------------------

/// The win32k host component entry. Reads the DriverEntry RVA from the shared page, builds a
/// minimal DRIVER_OBJECT + RegistryPath from the pool, calls `DriverEntry`, writes the verdict,
/// then trips the SENTINEL fault so the executive knows init finished.
/// win32k's pool allocator exposed as a fn pointer for the shared [`crate::spawn_hosts::component_main`]
/// DriverEntry preamble (which must build the DRIVER_OBJECT / ext / RegistryPath from win32k's OWN
/// reclaiming arena over `WIN32K_POOL_VADDR`, so DriverEntry and executive bridge allocations share
/// one serialized ownership domain.
pub(crate) unsafe fn pool_alloc_export(size: u64) -> u64 {
    pool_alloc(size)
}

#[no_mangle]
#[link_section = ".text.win32k_subsystem_entry"]
pub unsafe extern "C" fn win32k_subsystem_entry(heap_frames: u64) -> ! {
    write_volatile((WIN32K_KPCR_VA + 0x18) as *mut u64, WIN32K_KPCR_VA);
    if !unsafe { allocator::initialize_reserved_heap(heap_frames) } {
        park();
    }
    if !provider_pool_ready() {
        print_str(b"[win32k-host] ERROR: provider pool metadata is not initialized\n");
        park();
    }
    if !initialize_cursor_alias_pool() {
        print_str(b"[win32k-host] ERROR: cursor alias pool initialization failed\n");
        park();
    }
    if registered_provider_wait_domain().is_none() {
        print_str(b"[win32k-host] ERROR: provider wait domain is not published\n");
        park();
    }
    if !initialize_provider_allocation_tracking() {
        print_str(b"[win32k-host] ERROR: provider allocation tracking initialization failed\n");
        park();
    }
    if !initialize_provider_local_event_tracking() {
        print_str(b"[win32k-host] ERROR: provider local Event tracking initialization failed\n");
        park();
    }
    let Some(driver_activation) = capture_kernel_provider_stack_activation() else {
        print_str(b"[win32k-host] ERROR: DriverEntry stack activation failed\n");
        park();
    };
    core::ptr::write(
        core::ptr::addr_of_mut!(WIN32K_DRIVER_STACK_EVENT_ACTIVATION),
        Some(driver_activation.activation),
    );
    core::mem::forget(driver_activation);
    // NOW RUNS ON THE SHARED HARNESS (Phase B, Step 4b). The DriverEntry preamble (build DRIVER_OBJECT
    // + RegistryPath from win32k's OWN pool, mark V_ENTERED, call DriverEntry, record verdict/status),
    // the `post_driver_entry` hook, and the persistent send_done→recv_req→dispatch→writeback loop are
    // all delegated to [`crate::spawn_hosts::component_main`]. win32k's irreducible specifics stay
    // win32k-side: the SSN router + per-dispatch pre/post work is [`win32k_dispatch`] (the `dispatch`
    // closure). The post-entry hook records driver and service-table publication only; GUI
    // callouts run later for genuine hosted process/thread identities.
    let entry_rva = read_volatile((WIN32K_SHARED_VADDR + SH_ENTRY_RVA) as *const u64) as u32;
    print_str(b"[win32k-host] START DriverEntry rva=0x");
    print_hex(entry_rva);
    print_str(b"\n");
    // DriverEntry runs for the real initial System caller. System has no user PEB/TEB and must
    // never be converted into a GUI process or re-keyed to the later CSRSS caller.
    assert!(select_initial_system_context(), "initial System projection must precede win32k DriverEntry");
    // Mark "entered" BEFORE component_main calls DriverEntry so a fault mid-init is still attributable.
    // (component_main also sets V_ENTERED, but win32k's DriverEntry may fault before that write; keep
    // the early mark to match the old entry's ordering exactly.)
    write_volatile((WIN32K_SHARED_VADDR + SH_VERDICT) as *mut u32, V_ENTERED);
    crate::spawn_hosts::component_main(
        WIN32K_SHARED_VADDR,
        WIN32K_CODE_VA,
        // Allocate 0x200 but stamp Size=336 (0x150), exactly as the old bespoke entry; ext ptr @48
        // (0x30), ext block 0x40; win32k has NO MajorFunction table — mj @0x100 (a zeroed drv slot,
        // so no spurious V_MJ) and mj_table_off=MAX (do NOT record: 0x18 is win32k's SH_SSDT_BASE).
        crate::spawn_hosts::DriverObjectSpec {
            size: 0x200,
            size_field: 336,
            driver_object_off: u64::MAX,
            ext_size: 0x40,
            mj: 0x100,
            mj_table_off: u64::MAX,
            pool: pool_alloc_export,
            pre_driver_entry: None,
            foreign_call2_va: read_volatile(WIN32K_SEH_FOREIGN_CALL2_VA as *const u64),
            support_entry_rva_off: u64::MAX,
            support_count_off: u64::MAX,
            support_records_off: u64::MAX,
            support_record_capacity: 0,
            support_record_size: 0,
            support_status_off: u64::MAX,
            support_verdict_off: u64::MAX,
            default_major_function: 0,
        },
        SH_REQ_STATUS,      // win32k status offset (0x78)
        W32_DISPATCH_LABEL, // 0x770
        win32k_dispatch,    // ssn → per-dispatch pre/post + dispatch_ssn
        win32k_post_driver_entry,
    )
}

/// Secondary win32k execution-lane entry.
///
/// The primary lane has already initialized the shared allocator, provider state, driver image,
/// and `DRIVER_OBJECT`. A secondary lane owns a different physical TCB stack and IPC channel in the
/// same VSpace, so it enters only the persistent dispatch loop.
#[no_mangle]
#[link_section = ".text.win32k_dispatch_lane_entry"]
pub unsafe extern "C" fn win32k_dispatch_lane_entry(lane_ordinal: u64) -> ! {
    let Some(kpcr_va) = WIN32K_PHYSICAL_KPCR_LAYOUT.address(lane_ordinal as usize) else {
        park();
    };
    write_volatile((kpcr_va + 0x18) as *mut u64, kpcr_va);
    let drv = WIN32K_DRIVER_OBJECT.load(Ordering::Acquire);
    if drv == 0 {
        print_str(b"[win32k-host] ERROR: secondary lane started before DriverEntry completed\n");
        park();
    }
    let Some(worker_index) = lane_ordinal.checked_sub(1) else {
        print_str(b"[win32k-host] ERROR: secondary lane ordinal is zero\n");
        park();
    };
    if worker_index >= WIN32K_LANE_CAPACITY as u64 {
        print_str(b"[win32k-host] ERROR: secondary lane ordinal exceeds capacity\n");
        park();
    }
    let Some(stack_base) = worker_index
        .checked_mul(WIN32K_LANE_STRIDE)
        .and_then(|offset| WIN32K_LANE_ARENA_VADDR.checked_add(offset))
    else {
        print_str(b"[win32k-host] ERROR: secondary lane stack range overflow\n");
        park();
    };
    let binding = {
        let _metadata = ProviderMetadataGuard::acquire();
        let publications = &mut *core::ptr::addr_of_mut!(WIN32K_SECONDARY_STACK_PUBLICATIONS);
        (&mut *core::ptr::addr_of_mut!(WIN32K_STACK_EVENT_ACTIVATIONS))
            .as_mut()
            .and_then(|activations| {
                publications[worker_index as usize]
                    .register(
                        activations,
                        WIN32K_PRIMARY_STACK_LANE_ID + lane_ordinal,
                        stack_base,
                        WIN32K_LANE_STACK_FRAMES * 0x1000,
                    )
                    .ok()?;
                publications[worker_index as usize].binding(activations).ok()
            })
    };
    let Some(binding) = binding else {
        print_str(b"[win32k-host] ERROR: secondary stack lane registration failed\n");
        park();
    };
    crate::spawn_hosts::component_dispatch_loop_with_ready(
        WIN32K_SHARED_VADDR,
        drv,
        SH_REQ_STATUS,
        W32_DISPATCH_LABEL,
        win32k_dispatch,
        Some(nt_provider_wait::ProviderStackReadyReceipt::from_binding(binding).words()),
    )
}

/// win32k `post_driver_entry` (runs between DriverEntry and the FIRST `send_done`, exactly as the old
/// inline entry): emit the DriverEntry-returned diagnostic, record the pool high-water, then
/// record registered service-table routing. GUI process/thread callouts belong to subsequent
/// authenticated client dispatches, not provider initialization.
unsafe fn win32k_post_driver_entry(status: i32, drv: u64) {
    if status >= 0 {
        WIN32K_DRIVER_OBJECT.store(drv, Ordering::Release);
    }
    let driver_activation =
        core::ptr::read(core::ptr::addr_of!(WIN32K_DRIVER_STACK_EVENT_ACTIVATION));
    core::ptr::write(
        core::ptr::addr_of_mut!(WIN32K_DRIVER_STACK_EVENT_ACTIVATION),
        None,
    );
    let Some(driver_activation) = driver_activation else {
        print_str(b"[win32k-event] DriverEntry stack activation identity missing\n");
        park();
    };
    if status >= 0 {
        drain_win32k_ex_work();
    }
    if !finish_provider_stack_event_activation(driver_activation) {
        print_str(b"[win32k-event] DriverEntry stack Event retirement failed\n");
        park();
    }
    let v = read_volatile((WIN32K_SHARED_VADDR + SH_VERDICT) as *const u32);
    let pool_used = provider_pool_census().arena_high_water;
    write_volatile((WIN32K_SHARED_VADDR + SH_POOL_USED) as *mut u64, pool_used);
    print_str(b"[win32k-host] DriverEntry returned status=0x");
    print_hex(status as u32);
    print_str(b" verdict=0x");
    print_hex(v);
    print_str(b"\n");

    if status >= 0 {
        record_registered_ntuser_handler();
    }
}

unsafe fn select_existing_ps_provider_context(
    require_thread: bool,
    expected: u64,
) -> Result<(usize, Option<usize>), u32> {
    const STATUS_INVALID_PARAMETER: u32 = 0xC000_000D;
    const STATUS_INVALID_CID: u32 = 0xC000_000B;
    let sh = WIN32K_SHARED_VADDR;
    let pi = read_volatile((sh + SH_REQ_CLIENT_PI) as *const u64);
    let pid = read_volatile((sh + SH_REQ_PROCESS_ID) as *const u64);
    let tid = read_volatile((sh + SH_REQ_THREAD_ID) as *const u64);
    let generation = read_volatile((sh + SH_REQ_GENERATION) as *const u64);
    let supplied_eprocess = read_volatile((sh + SH_REQ_EPROCESS) as *const u64);
    let supplied_ethread = read_volatile((sh + SH_REQ_ETHREAD) as *const u64);
    if checked_client_index(pi).is_none()
        || pid == 0
        || generation == 0
        || supplied_eprocess == 0
    {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let process_index = process_context_index_for_pid(pid).ok_or(STATUS_INVALID_CID)?;
    if process_ctx_pi(process_index) != pi
        || process_ctx_generation(process_index) != generation
        || process_ctx_eprocess(process_index) != supplied_eprocess
    {
        return Err(STATUS_INVALID_CID);
    }

    provider_ps_lifecycle::validate_ps_provider_execution_thread(
        pid, tid, supplied_eprocess, supplied_ethread,
    )?;
    let thread_index = thread_context_index_for_tid(tid);
    if let Some(index) = thread_index {
        if thread_ctx_pid(index) != pid
            || thread_ctx_pi(index) != pi
            || thread_ctx_generation(index) != generation
            || thread_ctx_ethread(index) != supplied_ethread
        {
            return Err(STATUS_INVALID_CID);
        }
    } else if require_thread {
        return Err(STATUS_INVALID_CID);
    }

    let selected_teb = if let Some(thread_index) = thread_index {
        let recorded_teb = thread_ctx_teb(thread_index);
        let supplied_teb = read_volatile((sh + SH_REQ_CLIENT_TEB) as *const u64);
        let w32thread = thread_ctx_w32thread(thread_index);
        let ethread_w32thread = read_volatile((supplied_ethread + KTHREAD_WIN32THREAD_OFF) as *const u64);
        let thread_client_info = provider_ps_lifecycle::ps_retirement_client_info(
            require_thread, expected, w32thread, ethread_w32thread, |w32thread| {
                let field = w32thread.checked_add(THREADINFO_PCLIENTINFO_OFF)?;
                let (_, pin) = with_provider_allocations(|catalog| {
                    catalog.pin_containing(w32thread, THREADINFO_PCLIENTINFO_OFF + 8)
                })?.ok()?;
                let client_info = read_volatile(field as *const u64);
                // ExitThreadCallback frees THREADINFO, so keep this receipt only for the read.
                release_provider_allocation_pin_or_park(pin);
                Some(client_info)
            },
        )?;
        let callout_teb = thread_ctx_callout_teb(thread_index);
        let teb = provider_ps_lifecycle::select_ps_provider_teb(
            supplied_teb,
            recorded_teb,
            callout_teb,
            thread_client_info,
        )?;
        let guest_teb = if supplied_teb != 0 { supplied_teb } else { recorded_teb };
        if let Some(client_info) = thread_client_info {
            if teb != guest_teb
                && WIN32K_PS_TEB_SELECTION_TRACES.fetch_add(1, Ordering::Relaxed) < 256
            {
                print_str(b"[win32k-ps-teb] pi=");
                print_u64(pi);
                print_str(b" pid=");
                print_u64(pid);
                print_str(b" tid=");
                print_u64(tid);
                print_str(b" generation=");
                print_u64(generation);
                print_str(b" w32thread=");
                print_u64(w32thread);
                print_str(b" guest-teb=");
                print_u64(guest_teb);
                print_str(b" callout-teb=");
                print_u64(callout_teb);
                print_str(b" client-info=");
                print_u64(client_info);
                print_str(b" selected-teb=");
                print_u64(teb);
                print_str(b"\n");
            }
        }
        teb
    } else {
        provider_ps_lifecycle::read_ps_provider_execution_teb(
            supplied_ethread,
            read_volatile((sh + SH_REQ_CLIENT_TEB) as *const u64),
        )?
    };

    // Publish the entire selection only after validating every requested thread field.
    current_lane_ids().client_pi.store(pi, Ordering::Relaxed);
    current_lane_ids().process_id.store(pid, Ordering::Relaxed);
    current_lane_ids().thread_id.store(tid, Ordering::Relaxed);
    write_volatile(
        (current_kpcr_va() + 0x60) as *mut u64,
        process_attach::selected_process(supplied_ethread, supplied_eprocess),
    );
    write_volatile(
        current_w32process_slot() as *mut u64,
        process_attach::selected_win32process(
            supplied_ethread,
            supplied_eprocess,
            process_ctx_w32process(process_index),
        ),
    );
    write_volatile((current_kpcr_va() + 0x30) as *mut u64, selected_teb);
    write_volatile((current_kpcr_va() + 0x188) as *mut u64, supplied_ethread);
    if let Some(thread_index) = thread_index {
        write_volatile(
            current_w32thread_slot() as *mut u64,
            thread_ctx_w32thread(thread_index),
        );
        publish_selected_context(process_index, thread_index);
    } else {
        write_volatile(current_w32thread_slot() as *mut u64, 0);
        write_volatile((sh + SH_CTX_PROCESS_ID) as *mut u64, pid);
        write_volatile((sh + SH_CTX_THREAD_ID) as *mut u64, tid);
        write_volatile((sh + SH_CTX_EPROCESS) as *mut u64, supplied_eprocess);
        write_volatile((sh + SH_CTX_ETHREAD) as *mut u64, supplied_ethread);
        write_volatile(
            (sh + SH_CTX_W32PROCESS) as *mut u64,
            process_ctx_w32process(process_index),
        );
        write_volatile((sh + SH_CTX_W32THREAD) as *mut u64, 0);
    }
    Ok((process_index, thread_index))
}

/// Select a newly published Ps pair for both early process creation and ordinary GUI dispatch.
/// The root has granted the exact process/thread bodies before this request enters the provider.
unsafe fn select_request_client_context() -> Option<(usize, usize, u64, u64, u64, u64, u64)> {
    let sh = WIN32K_SHARED_VADDR;
    let process_id = read_volatile((sh + SH_REQ_PROCESS_ID) as *const u64);
    let client_pi = read_volatile((sh + SH_REQ_CLIENT_PI) as *const u64);
    let client_teb = read_volatile((sh + SH_REQ_CLIENT_TEB) as *const u64);
    let thread_id = read_volatile((sh + SH_REQ_THREAD_ID) as *const u64);
    let generation = read_volatile((sh + SH_REQ_GENERATION) as *const u64);
    let supplied_eprocess = read_volatile((sh + SH_REQ_EPROCESS) as *const u64);
    let supplied_ethread = read_volatile((sh + SH_REQ_ETHREAD) as *const u64);
    let token_authentication_id = read_volatile((sh + SH_REQ_TOKEN_AUTH) as *const u64);
    let token_user_sid_len = read_volatile((sh + SH_REQ_TOKEN_USER_SID_LEN) as *const u64) as usize;
    let token_user_sid_ptr = read_volatile((sh + SH_REQ_TOKEN_USER_SID_PTR) as *const u64);
    let mut token_user_sid = [0u8; WIN32K_TOKEN_USER_SID_MAX];
    if token_user_sid_ptr != 0 && token_user_sid_len <= WIN32K_TOKEN_USER_SID_MAX {
        for (index, byte) in token_user_sid.iter_mut().enumerate() {
            *byte = read_volatile((token_user_sid_ptr + index as u64) as *const u8);
        }
    }
    let (process_index, thread_index) = select_win32k_client_context(
        client_pi, process_id, thread_id, generation, client_teb, supplied_eprocess,
        supplied_ethread, token_authentication_id, &token_user_sid, token_user_sid_len,
    )?;
    Some((process_index, thread_index, client_pi, client_teb,
        process_id, thread_id, generation))
}

unsafe fn dispatch_ps_provider_command(command: u64, expected: u64, flags: u64) -> u64 {
    const STATUS_SUCCESS: u64 = 0;
    const STATUS_UNSUCCESSFUL: u64 = 0xC000_0001u32 as u64;
    const STATUS_INVALID_PARAMETER: u64 = 0xC000_000Du32 as u64;
    const STATUS_DEVICE_NOT_READY: u64 = 0xC000_00A3u32 as u64;
    if command == PS_WIN32_PROVIDER_PROCESS_CREATE {
        if expected != 0 || flags != 0 { return STATUS_INVALID_PARAMETER; }
        let Some((process_index, _, _, _, _, _, _)) = select_request_client_context() else {
            return STATUS_INVALID_PARAMETER;
        };
        let _previous_mode = thread_execution::PreviousModeScope::enter(
            nt_kernel_abi::ps_hosted_x64::ThreadPreviousMode::KernelMode,
        );
        return if ensure_win32k_process_attached(process_index) {
            STATUS_SUCCESS
        } else {
            STATUS_UNSUCCESSFUL
        };
    }
    if command == PS_WIN32_PROVIDER_FINALIZE_PROCESS_OBJECTS {
        if expected != 0 || flags != 0 {
            return STATUS_INVALID_PARAMETER;
        }
        let sh = WIN32K_SHARED_VADDR;
        let pi = read_volatile((sh + SH_REQ_CLIENT_PI) as *const u64);
        let pid = read_volatile((sh + SH_REQ_PROCESS_ID) as *const u64);
        let generation = read_volatile((sh + SH_REQ_GENERATION) as *const u64);
        if checked_client_index(pi).is_none() || pid == 0 || generation == 0 {
            return STATUS_INVALID_PARAMETER;
        }
        let Some(process_index) = process_context_index_for_pid(pid) else {
            return if (0..thread_ctx_len()).any(|index| thread_ctx_pid(index) == pid) {
                STATUS_UNSUCCESSFUL
            } else {
                STATUS_SUCCESS
            };
        };
        if process_ctx_pi(process_index) != pi
            || process_ctx_generation(process_index) != generation
            || process_ctx_w32process(process_index) != 0
        {
            return STATUS_INVALID_PARAMETER;
        }
        let eprocess = process_ctx_eprocess(process_index);
        if eprocess == 0
            || read_volatile((eprocess + EPROCESS_WIN32PROCESS_OFF) as *const u64) != 0
        {
            return STATUS_INVALID_PARAMETER;
        }
        for index in 0..thread_ctx_len() {
            if thread_ctx_pid(index) != pid {
                continue;
            }
            let ethread = thread_ctx_ethread(index);
            if thread_ctx_pi(index) != pi
                || thread_ctx_generation(index) != generation
                || thread_ctx_w32thread(index) != 0
                || ethread == 0
                || read_volatile((ethread + KTHREAD_WIN32THREAD_OFF) as *const u64) != 0
            {
                return STATUS_INVALID_PARAMETER;
            }
        }
        for index in 0..thread_ctx_len() {
            if thread_ctx_pid(index) == pid && !finalize_thread_ctx_record(index) {
                return STATUS_UNSUCCESSFUL;
            }
        }
        return if finalize_process_ctx_record(process_index) {
            STATUS_SUCCESS
        } else {
            STATUS_UNSUCCESSFUL
        };
    }

    let require_thread = command == PS_WIN32_PROVIDER_THREAD_EXIT;
    let (process_index, thread_index) =
        match select_existing_ps_provider_context(require_thread, expected) {
            Ok(selected) => selected,
            Err(status) => return status as u64,
        };
    let _previous_mode = thread_execution::PreviousModeScope::enter(
        nt_kernel_abi::ps_hosted_x64::ThreadPreviousMode::KernelMode,
    );
    let pid = process_ctx_pid(process_index);

    match command {
        PS_WIN32_PROVIDER_THREAD_EXIT => {
            let Some(thread_index) = thread_index else {
                return STATUS_INVALID_PARAMETER;
            };
            let ethread = thread_ctx_ethread(thread_index);
            if expected == 0
                || flags & !PS_WIN32_PROVIDER_RETAIN_THREAD_CONTEXT != 0
                || thread_ctx_w32thread(thread_index) != expected
                || read_volatile((ethread + KTHREAD_WIN32THREAD_OFF) as *const u64) != expected
            {
                return STATUS_INVALID_PARAMETER;
            }
            if flags & PS_WIN32_PROVIDER_RETAIN_THREAD_CONTEXT != 0 {
                set_process_ctx_terminating(process_index, 1);
            }
            let routine = read_volatile((WIN32_CALLOUTS + 8) as *const u64);
            if routine == 0 {
                return STATUS_DEVICE_NOT_READY;
            }
            let status = call_win32k_pe(routine, &[ethread, 1]) as i32;
            if status < 0 {
                return status as u32 as u64;
            }
            if thread_ctx_w32thread(thread_index) != 0
                || read_volatile((ethread + KTHREAD_WIN32THREAD_OFF) as *const u64) != 0
                || read_volatile(current_w32thread_slot() as *const u64) != 0
            {
                return STATUS_UNSUCCESSFUL;
            }
            publish_selected_context(process_index, thread_index);
            STATUS_SUCCESS
        }
        PS_WIN32_PROVIDER_PROCESS_EXIT => {
            let eprocess = process_ctx_eprocess(process_index);
            if expected == 0
                || flags != 0
                || process_ctx_w32process(process_index) != expected
                || read_volatile((eprocess + EPROCESS_WIN32PROCESS_OFF) as *const u64) != expected
            {
                return STATUS_INVALID_PARAMETER;
            }
            for index in 0..thread_ctx_len() {
                if thread_ctx_pid(index) == pid && thread_ctx_w32thread(index) != 0 {
                    return STATUS_INVALID_PARAMETER;
                }
            }
            set_process_ctx_terminating(process_index, 1);
            let routine = read_volatile(WIN32_CALLOUTS as *const u64);
            if routine == 0 {
                return STATUS_DEVICE_NOT_READY;
            }
            let status = call_win32k_pe(routine, &[eprocess, 0]) as i32;
            if status < 0 {
                return status as u32 as u64;
            }
            if process_ctx_w32process(process_index) != 0
                || read_volatile((eprocess + EPROCESS_WIN32PROCESS_OFF) as *const u64) != 0
                || read_volatile(current_w32process_slot() as *const u64) != 0
            {
                return STATUS_UNSUCCESSFUL;
            }
            if let Some(thread_index) = thread_index {
                publish_selected_context(process_index, thread_index);
            } else {
                write_volatile(
                    (WIN32K_SHARED_VADDR + SH_CTX_W32PROCESS) as *mut u64,
                    process_ctx_w32process(process_index),
                );
            }
            STATUS_SUCCESS
        }
        _ => STATUS_INVALID_PARAMETER,
    }
}

/// The win32k `dispatch` closure plugged into [`crate::spawn_hosts::component_main`]. This is the EXACT
/// per-request body the retired inline `dispatch_loop` ran (minus the send_done/recv_req/status-writeback,
/// which the harness owns): the SetThreadDesktop WindowListHead compatibility reset + BATCH-43
/// thread↔desktop re-assert,
/// the SSN_TEST_FAULT self-test, NtUserInitialize event registration + the post-init font/winsta seed,
/// and the SSDT dispatch via `dispatch_ssn` (which retains the exact-arity wide-arg transmute). Returns
/// `(low32, full_result)` — win32k uses pointer-width syscall returns, with the low 32 bits kept as
/// status-compatible data for legacy harness readers.
unsafe fn win32k_dispatch(_req: &crate::spawn_hosts::DispatchReq) -> (i32, u64) {
    object_security::retry_retirements();
    let callback_frame =
        (WIN32K_SHARED_VADDR + SH_USER_CALLBACK) as *const nt_user_callback::CallbackFrame;
    let header = read_volatile(core::ptr::addr_of!((*callback_frame).header));
    let request = read_volatile((WIN32K_SHARED_VADDR + SH_REQ_KIND) as *const u64);
    let request_kind = request & !(WIN32K_REQUEST_USER_ORIGIN | WIN32K_REQUEST_HOSTED_PS_OWNER);
    let user_origin = request & WIN32K_REQUEST_USER_ORIGIN != 0;
    let hosted_ps_owner = request & WIN32K_REQUEST_HOSTED_PS_OWNER != 0;
    if user_origin && request_kind != WIN32K_REQUEST_SSDT {
        return (STATUS_INVALID_PARAMETER_I32, STATUS_INVALID_PARAMETER_I32 as u32 as u64);
    }
    if hosted_ps_owner && request_kind != WIN32K_REQUEST_PS_PROVIDER {
        return (STATUS_INVALID_PARAMETER_I32, STATUS_INVALID_PARAMETER_I32 as u32 as u64);
    }
    #[cfg(feature = "source-irp-integration")]
    if request_kind == WIN32K_REQUEST_SOURCE_IRP_PROBE {
        let Some(_kernel_activation) = capture_kernel_provider_stack_activation() else {
            let status = 0xC000_0008u32;
            return (status as i32, status as u64);
        };
        if event_reclaim_pending_marker().load(Ordering::Acquire) != 0
            && !drain_retired_event_provider_bodies()
        {
            let status = 0xC000_0001u32;
            return (status as i32, status as u64);
        }
        let a0 = read_volatile((WIN32K_SHARED_VADDR + SH_REQ_A0) as *const u64);
        let a1 = read_volatile((WIN32K_SHARED_VADDR + SH_REQ_A1) as *const u64);
        let a2 = read_volatile((WIN32K_SHARED_VADDR + SH_REQ_A2) as *const u64);
        let result = crate::win32k_glue::source_irp_integration::component_probe(a0, a1, a2);
        return (result, result as u32 as u64);
    }
    let hosted_owner = if request_kind == WIN32K_REQUEST_SSDT || hosted_ps_owner {
        match hosted_wait_owner_at_dispatch(header) {
            Ok(owner) => owner,
            Err(()) => {
                return (
                    STATUS_INVALID_PARAMETER_I32,
                    STATUS_INVALID_PARAMETER_I32 as u32 as u64,
                )
            }
        }
    } else {
        None
    };
    // #680: a dispatch already active on this lane is parked below this nested one.
    let parked_dispatch = active_provider_stack_event_activation()
        .map_or(0, |activation| activation.dispatch_id);
    let activation = if request_kind == WIN32K_REQUEST_PS_RETIREMENT {
        capture_kernel_provider_stack_activation()
    } else {
        begin_provider_stack_event_activation(header.dispatch_id, hosted_owner, header)
    };
    let Some(_stack_event_activation) = activation else {
        let status = if request_kind == WIN32K_REQUEST_PS_RETIREMENT {
            0xC000_0008u32
        } else {
            0xC000_009Au32
        };
        return (status as i32, status as u64);
    };
    assert!(select_initial_system_context(), "work callbacks require System projection");
    drain_win32k_ex_work();
    if event_reclaim_pending_marker().load(Ordering::Acquire) != 0
        && !drain_retired_event_provider_bodies()
    {
        let status = 0xC000_0001u32;
        return (status as i32, status as u64);
    }
    let ssn = read_volatile((WIN32K_SHARED_VADDR + SH_REQ_SSN) as *const u64);
    let a0 = read_volatile((WIN32K_SHARED_VADDR + SH_REQ_A0) as *const u64);
    let a1 = read_volatile((WIN32K_SHARED_VADDR + SH_REQ_A1) as *const u64);
    let a2 = read_volatile((WIN32K_SHARED_VADDR + SH_REQ_A2) as *const u64);
    let a3 = read_volatile((WIN32K_SHARED_VADDR + SH_REQ_A3) as *const u64);
    let tail = capture_request_argument_tail();
    if request_kind == WIN32K_REQUEST_PS_PROVIDER {
        let result = dispatch_ps_provider_command(a0, a1, a2);
        return (result as u32 as i32, result);
    }
    if request_kind == WIN32K_REQUEST_PS_RETIREMENT {
        if a0 != PS_WIN32_PROVIDER_THREAD_EXIT && a0 != PS_WIN32_PROVIDER_PROCESS_EXIT {
            return (STATUS_INVALID_PARAMETER_I32, STATUS_INVALID_PARAMETER_I32 as u32 as u64);
        }
        let result = dispatch_ps_provider_command(a0, a1, a2);
        return (result as u32 as i32, result);
    }
    if request_kind == WIN32K_REQUEST_SOURCE_PNP_TERMINAL {
        let result = source_pnp_call::complete_terminal(a0, a1);
        return (result, result as u32 as u64);
    }
    if request_kind == WIN32K_REQUEST_SOURCE_FSD_TERMINAL {
        let result = source_fsd_call::complete_terminal(a0, a1);
        return (result, result as u32 as u64);
    }
    if request_kind == WIN32K_REQUEST_SOURCE_IOCTL_TERMINAL {
        let result = source_irp_call::complete_terminal(a0, a1);
        return (result, result as u32 as u64);
    }
    if request_kind != WIN32K_REQUEST_SSDT {
        return (0xC000_000Du32 as i32, 0xC000_000Du32 as u64);
    }
    if ssn == SSN_TEST_FAULT {
        // Transport selftest: touch an un-demand-paged provider page without manufacturing a GUI
        // client. The executive resolves the fault through the dedicated win32k reply object.
        let probe = read_volatile(TEST_FAULT_VA as *const u64);
        write_volatile((WIN32K_SHARED_VADDR + SH_REQ_A0) as *mut u64, probe);
        return (TEST_FAULT_STATUS as u32 as i32, TEST_FAULT_STATUS as u32 as u64);
    }
    // Ps invokes the registered JobCallout as an executive-to-provider operation. It owns no
    // calling GUI thread and must not inherit or manufacture a client win32 context merely to
    // update win32k-owned job policy.
    if ssn == SSN_WIN32_JOB_CALLOUT {
        let result = dispatch_win32_job_callout(a0, a1 as u32, a2);
        return (result as u32 as i32, result);
    }
    if ssn == SSN_WIN32_JOB_ATOM {
        let result = dispatch_win32_job_atom(a0, a1, a2, a3);
        return (result as u32 as i32, result);
    }
    let output_stage_valid = a0 >= WIN32K_MESSAGE_STAGE_BASE
        && a0 < WIN32K_MESSAGE_STAGE_BASE + 0x1000
        && (a0 - WIN32K_MESSAGE_STAGE_BASE) % WIN32K_MESSAGE_STAGE_SLOT_BYTES == 0;
    if output_stage_valid {
        write_volatile(
            (a0 + WIN32K_MESSAGE_STAGE_OUTPUT_LENGTH_OFFSET) as *mut u64,
            u64::MAX,
        );
    }
    let paint_stage_valid = matches!(
        ssn,
        nt_user_callback::NTUSER_BEGIN_PAINT_SSN
            | nt_user_callback::NTUSER_GET_UPDATE_RECT_SSN
    )
        && a1 >= WIN32K_PAINT_STAGE_BASE
        && a1 < WIN32K_PAINT_STAGE_BASE + 0x1000
        && (a1 - WIN32K_PAINT_STAGE_BASE) % WIN32K_PAINT_STAGE_SLOT_BYTES == 0;
    if paint_stage_valid {
        write_volatile(
            (a1 + WIN32K_PAINT_STAGE_PROBE_BYTES_OFFSET) as *mut u64,
            0,
        );
        write_volatile(
            (a1 + WIN32K_PAINT_STAGE_OUTPUT_LENGTH_OFFSET) as *mut u64,
            u64::MAX,
        );
    }
    let Some((process_index, thread_index, client_pi, client_teb,
        process_id, thread_id, generation)) =
        select_request_client_context() else {
        return (0xC000_009Au32 as i32, 0xC000_009Au32 as u64);
    };
    if parked_dispatch != 0 {
        // A nested dispatch must run as its own caller, never the parked dispatch's thread.
        identity_trace::trace_identity_switch(b"nested-install", parked_dispatch, thread_id);
    }
    let mode = if user_origin && registered_win32k_provider_argc(ssn).is_some() {
        nt_kernel_abi::ps_hosted_x64::ThreadPreviousMode::UserMode
    } else {
        nt_kernel_abi::ps_hosted_x64::ThreadPreviousMode::KernelMode
    };
    let _previous_mode = thread_execution::PreviousModeScope::enter(mode);
    let process_attached = ensure_win32k_process_attached(process_index);
    let threadinfo_ready = process_attached && ensure_win32k_threadinfo(thread_index, client_teb);
    if !process_attached || !threadinfo_ready {
        return (0xC000_009Au32 as i32, 0xC000_009Au32 as u64);
    }
    if matches!(client_pi, 2 | 5 | 6) {
        load_system_font_for_client(client_pi as usize);
    }
    let trace = WIN32K_CLIENT_CONTEXT_TRACES.fetch_add(1, Ordering::Relaxed);
    if trace < 32 {
        let eprocess = current_eprocess();
        let ethread = current_ethread();
        let ppi = current_w32process();
        let pti = current_w32thread();
        print_str(b"[win32k-context] dispatch pi=");
        print_u64(client_pi);
        print_str(b" pid=0x");
        print_hex(process_id as u32);
        print_str(b" tid=0x");
        print_hex(thread_id as u32);
        print_str(b" eprocess=0x");
        print_hex((eprocess >> 32) as u32);
        print_hex(eprocess as u32);
        print_str(b" ethread=0x");
        print_hex((ethread >> 32) as u32);
        print_hex(ethread as u32);
        print_str(b" ppi=0x");
        print_hex((ppi >> 32) as u32);
        print_hex(ppi as u32);
        print_str(b" pti=0x");
        print_hex((pti >> 32) as u32);
        print_hex(pti as u32);
        print_str(b"\n");
    }
    let teb_purpose = nt_user_host::win32k_teb::purpose_for_win32k_syscall(ssn);
    let callout_teb = thread_ctx_callout_teb(thread_index);
    let thread_client_info = read_volatile(
        (current_w32thread() + THREADINFO_PCLIENTINFO_OFF) as *const u64,
    );
    let teb_context = match nt_user_host::win32k_teb::select_dispatch_teb(
        teb_purpose,
        nt_user_host::win32k_teb::DispatchTebCandidates {
            callout_teb,
            client_teb,
            thread_client_info,
        },
    ) {
        Ok(teb) => teb,
        Err(_) => return (0xC000_000Bu32 as i32, 0xC000_000B),
    };
    write_volatile((current_kpcr_va() + 0x30) as *mut u64, teb_context);
    // win32k's EngSetLastError writes the TEB selected above. When that is the THREADINFO-bound
    // TEB view rather than the caller's, start it from the caller's value and publish what
    // win32k set when the dispatch returns.
    let last_error_view = (teb_context != client_teb && client_teb != 0).then(|| {
        let seeded = read_volatile(
            (client_teb + nt_user_host::win32k_teb::TEB_LAST_ERROR_VALUE) as *const u32,
        );
        write_volatile(
            (teb_context + nt_user_host::win32k_teb::TEB_LAST_ERROR_VALUE) as *mut u32,
            seeded,
        );
        seeded
    });
    let t = current_w32thread();
    sync_threadinfo_process(t);
    // ★ Publish the dispatch THREADINFO into the CURRENT-THREAD OBJECT (`Thread->Tcb.Win32Thread`).
    // `PsGetCurrentThreadWin32Thread()` is an EXPORT we bind, but win32k also inlines it as
    // `PsGetCurrentThread()->Tcb.Win32Thread` — and that inline read is the one
    // `NtUserCallNoParam(NOPARAM_ROUTINE_DESTROY_CARET)` uses. Every dispatch (top-level AND nested,
    // which is where the logon-dialog teardown reaches it) must therefore see the same `t` through
    // the thread object as through the slot. Idempotent, and the only writer of this field.
    let ethread = current_ethread();
    write_volatile((ethread + KTHREAD_WIN32THREAD_OFF) as *mut u64, t);
    // ★ THE OTHER HALF OF THE SAME BINDING: `THREADINFO.pEThread` (offset 0 — `W32THREAD`'s first
    // member, `win32ss/user/ntuser/win32.h:59`). Real win32k sets it in `InitThreadCallback`
    // (`pti->pEThread = PsGetCurrentThread()`), and handlers walk BACK through it to the thread
    // object: `IntSetTimer` does `pTmr->pti = Window->head.pti->pEThread->Tcb.Win32Thread`
    // (`win32ss/user/ntuser/timer.c:251`). With `pEThread` NULL that is a read through a NULL
    // thread object — measured on winlogon's post-logon `SetTimer` (SSN 0x1017) as a `#PF` that
    // WALLED and RETIRED the whole hosted win32k. Bind it to the same ETHREAD `PsGetCurrentThread` returns, so
    // the round trip pti → pEThread → Tcb.Win32Thread closes back onto `t`. Only ever fills a NULL:
    // a `pEThread` win32k set itself is left alone.
    if read_volatile(t as *const u64) == 0 {
        write_volatile(t as *mut u64, ethread);
    }
    // Re-audit the shared page on each observation. The batch callout can nest;
    // the entry header alone cannot prove the current request still belongs to it.
    let authenticated_page_owner = || registered_provider_wait_domain().and_then(|provider| {
        if !header.matches_dispatch_identity(
            header.dispatch_id, header.client_pi, thread_id, header.client_badge,
        ) || u64::from(header.client_pi) != client_pi
            || !hosted_owner.is_none_or(|owner| {
                let nt_provider_wait::SuspensionCaller::Hosted(caller) = owner.caller else {
                    return false;
                };
                owner.dispatch_id == header.dispatch_id
                    && owner.provider_domain == provider.domain
                    && owner.provider_generation == provider.generation
                    && caller.client_pi == header.client_pi
                    && caller.client_generation == generation
                    && caller.client_tid == thread_id
                    && caller.client_badge == header.client_badge
            })
        {
            return None;
        }
        let expected = nt_user_callback::ProviderPageIdentity {
            dispatch_id: header.dispatch_id,
            ssn,
            client_pi: header.client_pi,
            process_id,
            process_generation: generation,
            thread_id,
            client_badge: header.client_badge,
            provider_domain: provider.domain,
            provider_generation: provider.generation,
        };
        let current = current_provider_page_identity(expected, request)?;
        if current != expected || read_volatile(
            (WIN32K_SHARED_VADDR + SH_REQ_CLIENT_TEB) as *const u64) != client_teb
        {
            return None;
        }
        Some(current)
    });
    // KiSystemCallHandler flushes the current user's GDI batch before calling the requested
    // win32k SSDT entry. Both effects belong to one physical dispatch so a callback, fault, or
    // service wait retains the original syscall and Reply rather than an independent flush call.
    let mut flushed_records = 0u32;
    if user_origin && crate::GDI_USER_BATCH_FLUSH {
        let count = read_volatile(
            (client_teb + nt_user_callback::TEB_GDI_BATCH_COUNT) as *const u32,
        );
        if count != 0 {
            let status = {
                let _kernel_mode = thread_execution::PreviousModeScope::enter(
                    nt_kernel_abi::ps_hosted_x64::ThreadPreviousMode::KernelMode,
                );
                write_volatile((current_kpcr_va() + 0x30) as *mut u64, client_teb);
                let pre_page = crate::explorer_text_paint_trace::batch_witness_provider_pre(
                    authenticated_page_owner(), client_teb, count);
                let status = dispatch_gdi_batch_flush_callout(client_pi, client_teb);
                if status == 0 {
                    if let Some(pre_page) = pre_page {
                        let teb_unchanged = read_volatile(
                            (current_kpcr_va() + 0x30) as *const u64) == client_teb;
                        crate::explorer_text_paint_trace::batch_witness_provider_post(
                            pre_page, authenticated_page_owner(), client_teb, teb_unchanged);
                    }
                }
                write_volatile((current_kpcr_va() + 0x30) as *mut u64, teb_context);
                status
            };
            if status != 0 {
                return (status as u32 as i32, status);
            }
            let remaining = read_volatile(
                (client_teb + nt_user_callback::TEB_GDI_BATCH_COUNT) as *const u32,
            );
            let offset = read_volatile(
                (client_teb + nt_user_callback::TEB_GDI_TEB_BATCH_OFFSET) as *const u32,
            );
            if remaining != 0 || offset != 0 {
                let status = 0xC000_0206u32 as u64;
                return (status as u32 as i32, status);
            }
            flushed_records = count;
        }
    }
    // Callbacks this dispatch issues flush the client's batch as they return; those flushes
    // are reported with this dispatch, not with a dispatch nested inside one of them.
    let callback_flushes = current_lane_callback_flushes().enter_dispatch();
    let paint_window_valid = paint_stage_valid && resolve_window_handle(a0) != 0;
    let handler_owner = authenticated_page_owner();
    if user_origin && ssn == 0x1018 && flushed_records != 0 {
        if let Some(permit) = crate::explorer_text_paint_trace::transform_probe_hdc(
            header.dispatch_id, a0, handler_owner,
        ) {
            let transform = probe_gdi_world_to_device_transform(permit.hdc, teb_context);
            let clip = probe_gdi_get_app_clip_box(permit.hdc, teb_context);
            crate::explorer_text_paint_trace::transform_probe_result(header.dispatch_id, transform);
            crate::explorer_text_paint_trace::clip_probe_result(header.dispatch_id, clip);
            if let Some(points) = permit.points {
                let identity_transform = matches!(transform,
                    Ok([0x3f80_0000, 0, 0, 0x3f80_0000, 0, 0]));
                // A complex region's bounding box can contain holes.
                let samples_in_clip = matches!(clip, Ok((2, rect)) if
                    points.iter().all(|point| point.logical_x >= rect[0]
                        && point.logical_x < rect[2] && point.logical_y >= rect[1]
                        && point.logical_y < rect[3]));
                if !identity_transform || !samples_in_clip {
                    crate::explorer_text_paint_trace::surface_probe_refusal(
                        header.dispatch_id, "dc-transform-or-clip");
                } else {
                    match probe_gdi_dc_origin(permit.hdc, teb_context) {
                        Ok(origin) if origin == permit.expected_origin => {
                            let mut colors =
                                [None; nt_video_miniport::scanout_roi::SURFACE_SAMPLE_COUNT];
                            for (index, point) in points.iter().enumerate() {
                                match probe_gdi_get_pixel(
                                    permit.hdc, point.logical_x, point.logical_y, teb_context,
                                ) {
                                    Ok(color) => colors[index] = Some(color),
                                    Err(reason) => {
                                        crate::explorer_text_paint_trace::surface_probe_refusal(
                                            header.dispatch_id, reason);
                                        break;
                                    }
                                }
                            }
                            crate::explorer_text_paint_trace::submit_surface_readback(permit, colors);
                        }
                        Ok(_) => crate::explorer_text_paint_trace::surface_probe_refusal(
                            header.dispatch_id, "dc-origin-mismatch"),
                        Err(reason) => crate::explorer_text_paint_trace::surface_probe_refusal(
                            header.dispatch_id, reason),
                    }
                }
            }
        }
    }
    trace_selected_win32k_return(b"owner", ssn, header.dispatch_id, 0,
                             handler_owner, false, None, false);
    let mut handler_return = None;
    let result = if ssn == SSN_WIN32_JOB_USER_HANDLE {
        dispatch_win32_job_user_handle(
            a0,
            a1,
            nt_kernel_exec::service_arg::bool32(a2),
            a3 as u32,
        )
    } else if ssn == SSN_NT_USER_VALIDATE_HANDLE_SECURE {
        dispatch_validate_user_handle_secure(a0)
    } else if let Some(result) = dispatch_job_scoped_broadcast(ssn, a0, a1, a2, a3, &tail) {
        result
    } else if let Some(result) = enforce_job_handle_target_policy(ssn, a0, a2, &tail) {
        result
    } else if let Some(denied_result) = enforce_win32_job_ui_policy(ssn, a0, a1) {
        denied_result
    } else if matches!(ssn, 0x1036 | 0x10AD) {
        let outcome = dispatch_ssn_with_job_atom_namespace(
            process_index, ssn, a0, a1, a2, a3, &tail, handler_owner,
        );
        handler_return = outcome.handler_return;
        outcome.result
    } else {
        let outcome = dispatch_ssn(ssn, a0, a1, a2, a3, &tail, handler_owner);
        handler_return = outcome.handler_return;
        outcome.result
    };
    if let Some(seeded) = last_error_view {
        let after = read_volatile(
            (teb_context + nt_user_host::win32k_teb::TEB_LAST_ERROR_VALUE) as *const u32,
        );
        if let Some(error) =
            nt_user_host::win32k_teb::caller_last_error_after_dispatch(seeded, after)
        {
            write_volatile(
                (client_teb + nt_user_host::win32k_teb::TEB_LAST_ERROR_VALUE) as *mut u32,
                error,
            );
        }
    }
    if ssn == SSN_NT_USER_LOAD_KEYBOARD_LAYOUT_EX && result != 0 {
        let _ = refresh_default_keyboard_layout();
        let _ = bind_default_keyboard_layout_to_thread(t);
    }
    // Post-NtUserInitialize (0x125a) display prerequisites (once). InitializeGreCSRSS and
    // InitFontSupport have completed, so this is the earliest valid point to load the system font
    // and create the PDEV before user32's resource-backed cursor/class initialization starts issuing
    // NtGdiOpenDCW. WinSta0 and its desktops are deliberately not created here: winlogon owns that
    // lifecycle, after CSRSS has created the API workers that service UserCreateSystemThread.
    if ssn == SSN_NT_USER_INITIALIZE_REAL && result as u32 == 0 && !DESKTOP_GFX_SEEDED {
        DESKTOP_GFX_SEEDED = true;
        load_system_font_for_client(current_client_index());
        print_str(b"[win32k-gfx] creating display PDEV before user32 resources...\n");
        let gpmdev = (WIN32K_CODE_VA + GPMDEV_RVA) as *mut u64;
        let display_status = call_win32k_pe(
            WIN32K_CODE_VA + PDEVOBJ_L_CHANGE_DISPLAY_SETTINGS_RVA,
            &[0, 0, 0, gpmdev as u64, 1],
        ) as i32;
        print_str(b"[win32k-gfx] PDEVOBJ_lChangeDisplaySettings status=0x");
        print_hex(display_status as u32);
        print_str(b" gpmdev=0x");
        let mdev = read_volatile(gpmdev);
        print_hex((mdev >> 32) as u32);
        print_hex(mdev as u32);
        print_str(b"\n");
    }
    // Desktop-heap mutation belongs to the win32k provider. Prepare the selected thread's client
    // mapping while the provider-private allocation and Event catalogs are addressable; the
    // executive consumes only the resulting scalar pointers after this dispatch completes.
    if hosted_owner.is_some() && prepare_thread_desktop_client_info(t).is_some() {
        publish_gui_client_info_for_dispatch(
            t, header.dispatch_id, client_pi, process_id, generation, thread_id,
        );
    }
    if output_stage_valid {
        let staged_message = read_volatile((a0 + 8) as *const u32);
        let output_length =
            nt_user_callback::message_dispatch_output_length(ssn, result, staged_message);
        write_volatile(
            (a0 + WIN32K_MESSAGE_STAGE_OUTPUT_LENGTH_OFFSET) as *mut u64,
            u64::from(output_length),
        );
    }
    if paint_stage_valid {
        let probed_bytes = read_volatile(
            (a1 + WIN32K_PAINT_STAGE_PROBE_BYTES_OFFSET) as *const u64,
        );
        let output_length = nt_user_callback::paint_dispatch_output_length(
            ssn,
            result,
            true,
            paint_window_valid,
            probed_bytes,
        ).map(u64::from).unwrap_or(u64::MAX);
        write_volatile(
            (a1 + WIN32K_PAINT_STAGE_OUTPUT_LENGTH_OFFSET) as *mut u64,
            output_length,
        );
        if ssn == nt_user_callback::NTUSER_BEGIN_PAINT_SSN
            && result != 0
            && output_length == u64::from(nt_user_callback::BEGIN_PAINT_OUTPUT_BYTES)
            && crate::win32k_glue::win32k_paint_stage_is_leased(a1)
        {
            let mut stage = [0u8; nt_user_callback::BEGIN_PAINT_OUTPUT_BYTES as usize];
            for (offset, byte) in stage.iter_mut().enumerate() {
                *byte = read_volatile((a1 + offset as u64) as *const u8);
            }
            if let (Some(paint_rect), Some(entry)) = (
                nt_user_callback::begin_paint_rect(&stage, result),
                resolve_user_handle_entry(a0).filter(|entry| {
                    entry.object_type == 1 && entry.object != 0 && entry.canonical == a0
                        && entry.owner == current_w32thread()
                        && user_handle_owner_process(*entry) == Some(current_w32process())
                }),
            ) {
                let mut client_rect = [0i32; 4];
                for (index, coordinate) in client_rect.iter_mut().enumerate() {
                    *coordinate = read_volatile((entry.object + 0x80 + index as u64 * 4) as *const i32);
                }
                crate::explorer_text_paint_trace::publish_begin_paint(
                    crate::explorer_text_paint_trace::BeginPaintWitness {
                        dispatch: header.dispatch_id,
                        pi: client_pi as u32,
                        generation,
                        tid: thread_id,
                        hwnd: entry.canonical,
                        hdc: result,
                        client_rect,
                        paint_rect,
                    },
                );
            }
        }
    }
    // A nested root call can restore an older page after the foreign handler returned. Carry
    // that handler's one-shot proof on this stack until the original page is current again.
    let terminal_page = if handler_return.is_some() {
        handler_owner.and_then(|owner| current_provider_page_identity(owner, request))
    } else {
        None
    };
    let had_handler_return = handler_return.is_some();
    let publication = if let (Some(mut returned), Some(current)) = (handler_return, terminal_page) {
        returned.take_for_terminal_page(current)
    } else {
        None
    };
    if let Some(receipt) = publication {
        publish_win32k_handler_return(receipt);
    }
    trace_selected_win32k_return(b"terminal", ssn, header.dispatch_id, result,
                             handler_owner, had_handler_return, terminal_page,
                             publication.is_some());
    // Publish only after the original SSN returns. A nested dispatch may use the same shared
    // slot while this stack is suspended; this final write restores the exact parent's batch.
    write_volatile(
        (WIN32K_SHARED_VADDR + SH_REQ_BATCH_RECORDS) as *mut u64,
        nt_user_callback::GdiBatchFlushReceipt { records: flushed_records, failed_flushes: 0 }
            .merged(callback_flushes.receipt())
            .pack(),
    );
    (result as u32 as i32, result)
}

/// Invoke win32k's real `WIN32_CALLOUTS_FPNS.BatchFlushRoutine` for the selected client thread.
/// The caller's TEB is exposed through KPCR.PrcbData.CurrentThread.Teb by `win32k_dispatch` above.
unsafe fn dispatch_gdi_batch_flush_callout(client_pi: u64, client_teb: u64) -> u64 {
    const STATUS_INVALID_PARAMETER: u64 = 0xC000_000Du32 as u64;
    const STATUS_DEVICE_NOT_READY: u64 = 0xC000_00A3u32 as u64;

    if client_pi == 0 || client_teb == 0 {
        return STATUS_INVALID_PARAMETER;
    }
    let routine = read_volatile((WIN32_CALLOUTS + WIN32_CALLOUT_BATCH_FLUSH_OFF) as *const u64);
    if routine == 0 {
        return STATUS_DEVICE_NOT_READY;
    }

    call_win32k_pe(routine, &[]) as u32 as u64
}

/// Resolve a diagnostic GDI service only through the provider's live table.
/// The named slot is a candidate; bounds, arity and executable range decide it.
unsafe fn checked_registered_gdi_probe_handler(
    ssn: u64, argc: u64,
) -> Result<u64, &'static str> {
    let Some((base, count, _)) = registered_win32k_service_metadata() else {
        return Err("service-table-unavailable");
    };
    let Some(index) = ssn.checked_sub(WIN32K_SERVICE_BASE) else {
        return Err("service-index");
    };
    if index >= u64::from(count)
        || registered_win32k_provider_argc(ssn) != Some(argc) {
        return Err("service-arity-or-bounds");
    }
    let Some(entry) = index.checked_mul(8).and_then(|offset| base.checked_add(offset)) else {
        return Err("service-table-overflow");
    };
    let handler = read_volatile(entry as *const u64);
    if handler == 0 || !(WIN32K_CODE_VA..WIN32K_CODE_VA + WIN32K_IMAGE_BYTES).contains(&handler)
        || read_volatile(WIN32K_SEH_FOREIGN_CALL16_VA as *const u64) == 0 {
        return Err("service-handler-unavailable");
    }
    Ok(handler)
}

/// Read the exact paint DC's world-to-device matrix through LiberNT's registered
/// NtGdiGetTransform service. This is a bounded diagnostic, never a draw receipt.
unsafe fn probe_gdi_world_to_device_transform(
    hdc: u64, teb_context: u64,
) -> Result<[u32; 6], &'static str> {
    const SSN_NT_GDI_GET_TRANSFORM: u64 = 0x10e0;
    const GDI_WORLD_SPACE_TO_DEVICE_SPACE: u64 = 0x204;
    if hdc == 0 || teb_context == 0 {
        return Err("invalid-context");
    }
    let handler = checked_registered_gdi_probe_handler(SSN_NT_GDI_GET_TRANSFORM, 3)?;
    let teb_slot = (current_kpcr_va() + 0x30) as *mut u64;
    let saved_teb = read_volatile(teb_slot);
    if saved_teb != teb_context {
        return Err("teb-context-changed");
    }
    let last_error_slot = (teb_context + nt_user_host::win32k_teb::TEB_LAST_ERROR_VALUE) as *mut u32;
    let saved_last_error = read_volatile(last_error_slot);
    let mut bits = [0u32; 6];
    let result = {
        let _kernel_mode = thread_execution::PreviousModeScope::enter(
            nt_kernel_abi::ps_hosted_x64::ThreadPreviousMode::KernelMode,
        );
        call_win32k_pe(handler, &[
            hdc, GDI_WORLD_SPACE_TO_DEVICE_SPACE, bits.as_mut_ptr() as u64,
        ])
    };
    let teb_unchanged = read_volatile(teb_slot) == saved_teb;
    write_volatile(teb_slot, saved_teb);
    write_volatile(last_error_slot, saved_last_error);
    if !teb_unchanged || result == 0 {
        return Err("native-query-failed");
    }
    if !bits.iter().all(|bit| bit & 0x7f80_0000 != 0x7f80_0000) {
        return Err("nonfinite-transform");
    }
    Ok(bits)
}

/// Inspect the selected paint DC's post-batch clip before EndPaint can release
/// it. The four signed coordinates are a local RECT, never a drawing receipt.
unsafe fn probe_gdi_get_app_clip_box(
    hdc: u64, teb_context: u64,
) -> Result<(u32, [i32; 4]), &'static str> {
    // Pinned LiberNT amd64 service list: GdiGetAppClipBox(HDC, LPRECT).
    const SSN_NT_GDI_GET_APP_CLIP_BOX: u64 = 0x1042;
    if hdc == 0 || teb_context == 0 {
        return Err("invalid-context");
    }
    let handler = checked_registered_gdi_probe_handler(SSN_NT_GDI_GET_APP_CLIP_BOX, 2)?;
    let teb_slot = (current_kpcr_va() + 0x30) as *mut u64;
    let saved_teb = read_volatile(teb_slot);
    if saved_teb != teb_context {
        return Err("teb-context-changed");
    }
    let last_error_slot = (teb_context + nt_user_host::win32k_teb::TEB_LAST_ERROR_VALUE) as *mut u32;
    let saved_last_error = read_volatile(last_error_slot);
    let mut rect: [i32; 4] = [0; 4];
    let result = {
        let _kernel_mode = thread_execution::PreviousModeScope::enter(
            nt_kernel_abi::ps_hosted_x64::ThreadPreviousMode::KernelMode,
        );
        call_win32k_pe(handler, &[hdc, rect.as_mut_ptr() as u64])
    };
    let teb_unchanged = read_volatile(teb_slot) == saved_teb;
    write_volatile(teb_slot, saved_teb);
    write_volatile(last_error_slot, saved_last_error);
    if !teb_unchanged {
        return Err("teb-context-changed");
    }
    let complexity = u32::try_from(result).map_err(|_| "native-query-failed")?;
    // A right-to-left DC can return reversed logical edges; preserve the
    // provider's RECT and classify only the documented region complexity.
    if !(1..=3).contains(&complexity) {
        return Err("native-query-failed");
    }
    Ok((complexity, rect))
}

/// Certify that logical (0, 0) of this exact paint DC is the authenticated
/// client rectangle's screen origin before comparing any surface pixel.
unsafe fn probe_gdi_dc_origin(
    hdc: u64, teb_context: u64,
) -> Result<[i32; 2], &'static str> {
    // Pinned LiberNT amd64 service list: GdiGetDCPoint(HDC, UINT, PPOINTL).
    const SSN_NT_GDI_GET_DC_POINT: u64 = 0x1073;
    const GDI_GET_DC_ORG: u64 = 6;
    if hdc == 0 || teb_context == 0 {
        return Err("invalid-context");
    }
    let handler = checked_registered_gdi_probe_handler(SSN_NT_GDI_GET_DC_POINT, 3)?;
    let teb_slot = (current_kpcr_va() + 0x30) as *mut u64;
    let saved_teb = read_volatile(teb_slot);
    if saved_teb != teb_context {
        return Err("teb-context-changed");
    }
    let last_error_slot = (teb_context + nt_user_host::win32k_teb::TEB_LAST_ERROR_VALUE) as *mut u32;
    let saved_last_error = read_volatile(last_error_slot);
    let mut origin = [0i32; 2];
    let result = {
        let _kernel_mode = thread_execution::PreviousModeScope::enter(
            nt_kernel_abi::ps_hosted_x64::ThreadPreviousMode::KernelMode,
        );
        call_win32k_pe(handler, &[hdc, GDI_GET_DC_ORG, origin.as_mut_ptr() as u64])
    };
    let teb_unchanged = read_volatile(teb_slot) == saved_teb;
    write_volatile(teb_slot, saved_teb);
    write_volatile(last_error_slot, saved_last_error);
    if !teb_unchanged || result == 0 {
        return Err("native-query-failed");
    }
    Ok(origin)
}

/// Read a handful of points from the exact paint DC after its GDI batch was
/// consumed. GetPixel allocates a temporary 1x1 surface, so the caller bounds
/// the count and never retries an uncertain query. No framebuffer mapping is
/// accessed from this provider lane.
unsafe fn probe_gdi_get_pixel(
    hdc: u64, x: i32, y: i32, teb_context: u64,
) -> Result<u32, &'static str> {
    // Pinned LiberNT amd64 service list: GdiGetPixel(HDC, INT, INT).
    const SSN_NT_GDI_GET_PIXEL: u64 = 0x10c3;
    if hdc == 0 || x < 0 || y < 0 || teb_context == 0 {
        return Err("invalid-context");
    }
    let handler = checked_registered_gdi_probe_handler(SSN_NT_GDI_GET_PIXEL, 3)?;
    let teb_slot = (current_kpcr_va() + 0x30) as *mut u64;
    let saved_teb = read_volatile(teb_slot);
    if saved_teb != teb_context {
        return Err("teb-context-changed");
    }
    let last_error_slot = (teb_context + nt_user_host::win32k_teb::TEB_LAST_ERROR_VALUE) as *mut u32;
    let saved_last_error = read_volatile(last_error_slot);
    let result = {
        let _kernel_mode = thread_execution::PreviousModeScope::enter(
            nt_kernel_abi::ps_hosted_x64::ThreadPreviousMode::KernelMode,
        );
        call_win32k_pe(handler, &[hdc, x as u32 as u64, y as u32 as u64])
    };
    let teb_unchanged = read_volatile(teb_slot) == saved_teb;
    write_volatile(teb_slot, saved_teb);
    write_volatile(last_error_slot, saved_last_error);
    if !teb_unchanged {
        return Err("teb-context-changed");
    }
    let color = result as u32;
    if color == u32::MAX {
        return Err("native-query-failed");
    }
    Ok(color)
}

unsafe fn dispatch_win32_job_callout(job: u64, callout_type: u32, data: u64) -> u64 {
    let _previous_mode = (current_ethread() != 0).then(|| {
        thread_execution::PreviousModeScope::enter(
            nt_kernel_abi::ps_hosted_x64::ThreadPreviousMode::KernelMode,
        )
    });
    if callout_type == PS_W32_JOB_CONTROL_REMOVE_PROCESS {
        return remove_process_from_win32_job(job, data) as u64;
    }
    let routine = read_volatile((WIN32_CALLOUTS + WIN32_CALLOUT_JOB_OFF) as *const u64);
    if routine == 0 {
        return 0xC000_00A3u32 as u64;
    }
    let parameters = Win32JobCalloutParameters {
        job,
        callout_type,
        _padding: 0,
        data,
    };
    let callout: extern "win64" fn(u64) -> i32 = core::mem::transmute(routine as *const ());
    callout(core::ptr::addr_of!(parameters) as u64) as u32 as u64
}

fn restricted_ui_operation(ssn: u64, a0: u64, a1: u64) -> Option<nt_win32k_job::UiOperation> {
    use nt_win32k_job::UiOperation;

    match ssn {
        // Clipboard data and observable clipboard state.
        0x102E | 0x1055 | 0x10CD | 0x10DC | 0x10ED | 0x10FD | 0x1115 | 0x1241 | 0x124F => {
            Some(UiOperation::ReadClipboard)
        }
        // Clipboard mutations. Open/CloseClipboard remain available so a process restricted in
        // only one direction can still use the permitted direction.
        0x10D5 | 0x10FC | 0x111F | 0x1121 => Some(UiOperation::WriteClipboard),
        // NtUserSystemParametersInfo: queries remain legal; only the NT5 SPI_SET surface is denied.
        0x1041 if nt_win32k_job::is_system_parameter_write(a0 as u32) => {
            Some(UiOperation::ChangeSystemParameters)
        }
        0x122A => Some(UiOperation::ChangeDisplaySettings),
        // The NT contract restricts desktop creation and switching, not ordinary open/query use.
        SSN_NT_USER_CREATE_DESKTOP | SSN_NT_USER_SWITCH_DESKTOP => {
            Some(UiOperation::CreateOrSwitchDesktop)
        }
        // NtUserSetInformationThread(Thread, UserThreadInitiateShutdown, ...).
        0x10E5 if a1 as u32 == 5 => Some(UiOperation::ExitWindows),
        _ => None,
    }
}

unsafe fn dispatch_win32_job_atom(job: u64, operation: u64, value: u64, capacity: u64) -> u64 {
    let stage = WIN32K_JOB_ATOM_VADDR;
    let payload = stage + WIN32K_JOB_ATOM_PAYLOAD_OFF;
    let policy = win32_job_ui_policy();
    match operation {
        WIN32_JOB_ATOM_ADD_NAME | WIN32_JOB_ATOM_FIND_NAME => {
            let byte_len = value as usize;
            if byte_len > nt_kernel_exec::rtl_atom::NAME_CAP * 2 || byte_len & 1 != 0 {
                return nt_win32k_job::STATUS_INVALID_PARAMETER as u64;
            }
            let name = core::slice::from_raw_parts(payload as *const u16, byte_len / 2);
            let result = if operation == WIN32_JOB_ATOM_ADD_NAME {
                policy.add_atom_name(job, name)
            } else {
                policy.find_atom_name(job, name)
            };
            match result {
                Ok(atom) => {
                    write_volatile(stage as *mut u16, atom);
                    nt_win32k_job::STATUS_SUCCESS as u64
                }
                Err(status) => status as u64,
            }
        }
        WIN32_JOB_ATOM_ADD_INTEGER | WIN32_JOB_ATOM_FIND_INTEGER => {
            let result = if operation == WIN32_JOB_ATOM_ADD_INTEGER {
                policy.add_integer_atom(job, value as u16)
            } else {
                policy.find_integer_atom(job, value as u16)
            };
            match result {
                Ok(atom) => {
                    write_volatile(stage as *mut u16, atom);
                    nt_win32k_job::STATUS_SUCCESS as u64
                }
                Err(status) => status as u64,
            }
        }
        WIN32_JOB_ATOM_DELETE => policy.delete_atom(job, value as u16) as u64,
        WIN32_JOB_ATOM_QUERY => {
            let name_capacity = (capacity as u32)
                .min(((WIN32K_JOB_ATOM_BYTES as u64 - WIN32K_JOB_ATOM_PAYLOAD_OFF) / 2 * 2) as u32);
            let mut name = [0u16; nt_kernel_exec::rtl_atom::NAME_CAP + 1];
            let result = policy.query_atom(job, value as u16, &mut name, name_capacity);
            write_volatile((stage + 4) as *mut u32, result.reference_count);
            write_volatile((stage + 8) as *mut u32, result.pin_count);
            write_volatile((stage + 12) as *mut u32, result.name_length);
            if result.status == nt_kernel_exec::rtl_atom::status::SUCCESS {
                let bytes = (result.name_length as usize).min(name.len() * 2);
                core::ptr::copy_nonoverlapping(
                    name.as_ptr() as *const u8,
                    payload as *mut u8,
                    bytes,
                );
            }
            result.status as u64
        }
        WIN32_JOB_ATOM_LIST => {
            let slots = (capacity as usize)
                .min((WIN32K_JOB_ATOM_BYTES - WIN32K_JOB_ATOM_PAYLOAD_OFF as usize) / 2);
            let atoms = core::slice::from_raw_parts_mut(payload as *mut u16, slots);
            let result = policy.list_atoms(job, atoms);
            write_volatile((stage + 16) as *mut u32, result.count as u32);
            result.status as u64
        }
        _ => nt_win32k_job::STATUS_INVALID_PARAMETER as u64,
    }
}

struct ResolvedUserHandle {
    entry_address: u64,
    canonical: u64,
    owner_process: Option<u64>,
}

/// Resolve a live ReactOS USER handle through the provider-owned handle table and recover its
/// W32PROCESS owner using the allocation class of the entry type. Legacy generation-less handles
/// are accepted by USER, but the grant store always receives the full current generation so a
/// recycled slot cannot inherit an old exception.
unsafe fn resolve_user_handle(handle: u64) -> Option<ResolvedUserHandle> {
    let entry = resolve_user_handle_entry(handle)?;
    Some(ResolvedUserHandle {
        entry_address: entry.address,
        canonical: entry.canonical,
        owner_process: user_handle_owner_process(entry),
    })
}

unsafe fn set_current_client_last_error(error: u32) {
    let teb = read_volatile((WIN32K_SHARED_VADDR + SH_REQ_CLIENT_TEB) as *const u64);
    if teb != 0 {
        write_volatile((teb + 0x68) as *mut u32, error);
    }
}

fn user_handle_status_to_error(status: u32) -> u32 {
    match status {
        nt_win32k_job::STATUS_ACCESS_DENIED => 5,
        nt_win32k_job::STATUS_INSUFFICIENT_RESOURCES => 8,
        nt_win32k_job::STATUS_INVALID_HANDLE => 6,
        _ => 87,
    }
}

/// Complete the provider half of `NtUserUserHandleGrantAccess`. `job` is an exact Ps JobId, never
/// the caller's Object Manager handle. A nonzero `executive_error` means Ps rejected the handle or
/// caller before win32k state was touched.
unsafe fn dispatch_win32_job_user_handle(
    user_handle: u64,
    job: u64,
    grant: bool,
    executive_error: u32,
) -> u64 {
    if executive_error != 0 {
        set_current_client_last_error(executive_error);
        return 0;
    }
    let caller_process = current_w32process();
    let Some(resolved) = resolve_user_handle(user_handle) else {
        set_current_client_last_error(87);
        return 0;
    };
    let result = win32_job_ui_policy().grant_user_handle(
        job,
        caller_process,
        resolved.canonical,
        resolved.owner_process,
        grant,
    );
    match result {
        Ok(()) => {
            let flags = (resolved.entry_address + USER_HANDLE_ENTRY_FLAGS_OFF) as *mut u8;
            write_volatile(flags, read_volatile(flags) | USER_HANDLE_FLAG_GRANTED);
            1
        }
        Err(status) => {
            set_current_client_last_error(user_handle_status_to_error(status));
            0
        }
    }
}

unsafe fn dispatch_validate_user_handle_secure(user_handle: u64) -> u64 {
    let Some(resolved) = resolve_user_handle(user_handle) else {
        set_current_client_last_error(6);
        return 0;
    };
    u64::from(win32_job_ui_policy().user_handle_allowed(
        current_w32process(),
        resolved.canonical,
        resolved.owner_process,
    ))
}

#[derive(Clone, Copy)]
struct BroadcastTarget {
    hwnd: u64,
    desktop: u64,
}

#[repr(C)]
struct DoSendMessage {
    flags: u32,
    timeout: u32,
    result: u64,
}

#[derive(Clone, Copy)]
#[repr(C)]
struct BroadcastParm {
    flags: u32,
    recipients: u32,
    desktop: u64,
    window: u64,
    luid: u64,
}

unsafe fn current_process_has_handle_restriction() -> bool {
    let process = current_w32process();
    process != 0
        && win32_job_ui_policy().restrictions_for_process(process)
            & nt_win32k_job::JOB_OBJECT_UILIMIT_HANDLES
            != 0
}

/// Fix the request's stack arguments when it is accepted, with its register arguments.
/// Pre-handler work can suspend the dispatch, and another dispatch may then publish on
/// this page; the resume snapshot keeps such non-identity words exactly as it finds them.
unsafe fn capture_request_argument_tail() -> ServiceArgumentTail {
    let sh = WIN32K_SHARED_VADDR;
    let mut staged = [0u64; WIN32K_STACK_TAIL_ARGS];
    for (index, value) in staged.iter_mut().enumerate() {
        *value = read_volatile((sh + SH_REQ_A4 + index as u64 * 8) as *const u64);
    }
    ServiceArgumentTail::capture(
        read_volatile((sh + SH_REQ_CALLER_SP) as *const u64),
        read_volatile((sh + SH_REQ_NARGS) as *const u64),
        staged,
    )
}

/// Stack argument `index` of the captured request, read from the caller's stack if it
/// lives there.
unsafe fn request_argument(tail: &ServiceArgumentTail, index: u64) -> Option<u64> {
    Some(match tail.slot(index)? {
        TailSlot::UserAddress(address) => read_volatile(address as *const u64),
        TailSlot::Value(value) => value,
    })
}

/// Call the registered seven-argument `NtUserMessageCall` handler with an explicit tail. This is
/// used only after a restricted broadcast has been expanded into its permitted real HWND targets.
unsafe fn dispatch_message_call_direct(
    hwnd: u64,
    message: u64,
    wparam: u64,
    lparam: u64,
    result_info: u64,
    fnid: u64,
    ansi: u64,
) -> u64 {
    let base = read_volatile((WIN32K_SHARED_VADDR + SH_SSDT_BASE) as *const u64);
    let count = read_volatile((WIN32K_SHARED_VADDR + SH_SSDT_COUNT) as *const u32) as u64;
    let index = SSN_NT_USER_MESSAGE_CALL - WIN32K_SERVICE_BASE;
    if base == 0
        || (count != 0 && index >= count)
        || registered_win32k_provider_argc(SSN_NT_USER_MESSAGE_CALL) != Some(7)
    {
        return 0;
    }
    let handler = read_volatile((base + index * 8) as *const u64);
    if handler == 0 {
        return 0;
    }
    call_win32k_pe(handler, &[hwnd, message, wparam, lparam, result_info, fnid, ansi])
}

/// Snapshot the real top-level windows visible to a handle-restricted job. Explicit handle grants
/// do not widen broadcasts: the documented broadcast and hook rules are same-job only.
unsafe fn collect_job_broadcast_targets(
    all_desktops: bool,
    ignore_current_thread: bool,
) -> Result<Vec<BroadcastTarget>, u32> {
    let caller_process = current_w32process();
    let caller_thread = current_w32thread();
    let current_desktop = if all_desktops || caller_thread == 0 {
        0
    } else {
        let info = read_volatile((caller_thread + THREADINFO_PDESKINFO_OFF) as *const u64);
        if info == 0 {
            0
        } else {
            read_volatile((info + 0x10) as *const u64)
        }
    };

    let table = read_volatile((WIN32K_SHARED_VADDR + SH_SAS_AHELIST) as *const u64);
    if table == 0 {
        return Err(nt_win32k_job::STATUS_INSUFFICIENT_RESOURCES);
    }
    let entries = read_volatile(table as *const u64);
    let maximum = (LAST_USER_HANDLE - FIRST_USER_HANDLE + 1) >> 1;
    let count = (read_volatile((table + 0x10) as *const u32) as u64).min(maximum);
    if entries == 0 {
        return Err(nt_win32k_job::STATUS_INSUFFICIENT_RESOURCES);
    }

    let mut targets = Vec::new();
    for index in 0..count {
        let address = entries + index * USER_HANDLE_ENTRY_SIZE;
        if read_volatile((address + USER_HANDLE_ENTRY_TYPE_OFF) as *const u8) != 1 {
            continue;
        }
        let window = read_volatile(address as *const u64);
        let owner = read_volatile((address + USER_HANDLE_ENTRY_OWNER_OFF) as *const u64);
        if window == 0 || owner == 0 || (ignore_current_thread && owner == caller_thread) {
            continue;
        }
        let parent = read_volatile((window + WND_SPWND_PARENT_OFF) as *const u64);
        if parent == 0
            || read_volatile((parent + WND_FNID_OFF) as *const u32) != FNID_DESKTOP
            || (!all_desktops && parent != current_desktop)
        {
            continue;
        }
        let fnid = read_volatile((window + WND_FNID_OFF) as *const u32);
        if matches!(fnid, FNID_MENU | FNID_SWITCH) {
            continue;
        }
        let owner_process = read_volatile((owner + THREADINFO_PPI_OFF) as *const u64);
        if !win32_job_ui_policy().same_job_target_allowed(
            caller_process,
            (owner_process != 0).then_some(owner_process),
        ) {
            continue;
        }
        targets
            .try_reserve(1)
            .map_err(|_| nt_win32k_job::STATUS_INSUFFICIENT_RESOURCES)?;
        let generation = read_volatile((address + USER_HANDLE_ENTRY_GENERATION_OFF) as *const u16);
        targets.push(BroadcastTarget {
            hwnd: FIRST_USER_HANDLE + index * 2 + (u64::from(generation) << 16),
            desktop: read_volatile(parent as *const u64),
        });
    }
    Ok(targets)
}

unsafe fn dispatch_broadcast_system_message(
    message: u64,
    wparam: u64,
    lparam: u64,
    result_info: u64,
    ansi: u64,
) -> u64 {
    if !user_pointer_range_valid(result_info, core::mem::size_of::<BroadcastParm>() as u64) {
        set_current_client_last_error(998);
        return 0;
    }
    let parameters = read_unaligned(result_info as *const BroadcastParm);
    let flags = parameters.flags;
    let recipients = parameters.recipients;
    let all_desktops = recipients == 0 || recipients & BSM_ALLDESKTOPS != 0;
    if !all_desktops && recipients & BSM_APPLICATIONS == 0 {
        return 0;
    }
    let targets =
        match collect_job_broadcast_targets(all_desktops, flags & BSF_IGNORECURRENTTASK != 0) {
            Ok(targets) => targets,
            Err(status) => {
                set_current_client_last_error(user_handle_status_to_error(status));
                return 0;
            }
        };

    if flags & BSF_QUERY != 0 {
        write_unaligned((result_info + 8) as *mut u64, 0);
        write_unaligned((result_info + 16) as *mut u64, 0);
        let timeout_flags = if flags & (BSF_FORCEIFHUNG | BSF_NOHANG) != 0 {
            SMTO_ABORTIFHUNG
        } else if flags & BSF_NOTIMEOUTIFNOTHUNG != 0 {
            SMTO_NOTIMEOUTIFNOTHUNG
        } else {
            0
        };
        let mut accepted = true;
        for target in targets {
            let mut send = DoSendMessage {
                flags: timeout_flags,
                timeout: 2_000,
                result: 0,
            };
            let sent = dispatch_message_call_direct(
                target.hwnd,
                message,
                wparam,
                lparam,
                core::ptr::addr_of_mut!(send) as u64,
                FNID_SENDMESSAGEWTOOPTION,
                ansi,
            );
            if sent == 0 && flags & BSF_FORCEIFHUNG == 0 {
                accepted = false;
            }
            if send.result == BROADCAST_QUERY_DENY {
                write_unaligned((result_info + 8) as *mut u64, target.desktop);
                write_unaligned((result_info + 16) as *mut u64, target.hwnd);
                return 0;
            }
        }
        return u64::from(accepted);
    }

    for target in &targets {
        if flags & BSF_POSTMESSAGE != 0 {
            let _ = dispatch_ssn(
                SSN_NT_USER_POST_MESSAGE,
                target.hwnd,
                message,
                wparam,
                lparam,
                &ServiceArgumentTail::REGISTERS_ONLY,
                None,
            );
        } else {
            let _ = dispatch_message_call_direct(
                target.hwnd,
                message,
                wparam,
                lparam,
                0,
                FNID_SENDNOTIFYMESSAGE,
                ansi,
            );
        }
    }
    if flags & BSF_POSTMESSAGE == 0
        && wparam == 0
        && unicode_string_equals_ignore_ascii_case(lparam, b"Environment")
    {
        for target in targets {
            let _ = dispatch_message_call_direct(
                target.hwnd,
                message,
                wparam,
                lparam,
                0,
                FNID_SENDMESSAGE,
                ansi,
            );
        }
    }
    1
}

unsafe fn unicode_string_equals_ignore_ascii_case(address: u64, expected: &[u8]) -> bool {
    let Some(bytes) = expected
        .len()
        .checked_mul(2)
        .and_then(|bytes| bytes.checked_add(2))
    else {
        return false;
    };
    if !user_pointer_range_valid(address, bytes as u64) {
        return false;
    }
    for (index, expected) in expected.iter().enumerate() {
        let unit = read_volatile((address + index as u64 * 2) as *const u16);
        if unit > u8::MAX as u16
            || (unit as u8).to_ascii_lowercase() != expected.to_ascii_lowercase()
        {
            return false;
        }
    }
    read_volatile((address + expected.len() as u64 * 2) as *const u16) == 0
}

const fn user_pointer_range_valid(address: u64, bytes: u64) -> bool {
    const USER_PROBE_ADDRESS: u64 = 0x0000_7FFF_FFFF_0000;
    address != 0 && address < USER_PROBE_ADDRESS && bytes <= USER_PROBE_ADDRESS - address
}

const fn message_is_broadcastable(message: u64) -> bool {
    let message = message as u32;
    message < WM_USER || message >= REGISTERED_MESSAGE_FIRST
}

unsafe fn dispatch_job_scoped_broadcast(
    ssn: u64,
    a0: u64,
    a1: u64,
    a2: u64,
    a3: u64,
    tail: &ServiceArgumentTail,
) -> Option<u64> {
    if !current_process_has_handle_restriction() {
        return None;
    }

    if ssn == SSN_NT_USER_POST_MESSAGE && matches!(a0, HWND_BROADCAST | HWND_TOPMOST) {
        if !message_is_broadcastable(a1) {
            return Some(1);
        }
        let targets = match collect_job_broadcast_targets(false, false) {
            Ok(targets) => targets,
            Err(status) => {
                set_current_client_last_error(user_handle_status_to_error(status));
                return Some(0);
            }
        };
        for target in targets {
            let _ = dispatch_ssn(
                SSN_NT_USER_POST_MESSAGE, target.hwnd, a1, a2, a3,
                &ServiceArgumentTail::REGISTERS_ONLY, None,
            );
        }
        return Some(1);
    }
    if ssn != SSN_NT_USER_MESSAGE_CALL {
        return None;
    }

    let result_info = request_argument(tail, 4)?;
    // `DWORD dwType`.
    let fnid = u64::from(nt_kernel_exec::service_arg::ulong(request_argument(tail, 5)?));
    let ansi = request_argument(tail, 6)?;
    if fnid == FNID_BROADCASTSYSTEMMESSAGE {
        return Some(dispatch_broadcast_system_message(
            a1,
            a2,
            a3,
            result_info,
            ansi,
        ));
    }
    let broadcast_handle = a0 == HWND_BROADCAST
        || (a0 == HWND_TOPMOST
            && matches!(
                fnid,
                FNID_SENDMESSAGE | FNID_SENDMESSAGEFF | FNID_SENDMESSAGEWTOOPTION
            ));
    if !broadcast_handle
        || !matches!(
            fnid,
            FNID_SENDMESSAGE
                | FNID_SENDMESSAGEFF
                | FNID_SENDMESSAGEWTOOPTION
                | FNID_SENDNOTIFYMESSAGE
                | FNID_SENDMESSAGECALLBACK
        )
    {
        return None;
    }
    if !message_is_broadcastable(a1) {
        return Some(1);
    }
    let targets = match collect_job_broadcast_targets(false, false) {
        Ok(targets) => targets,
        Err(status) => {
            set_current_client_last_error(user_handle_status_to_error(status));
            return Some(0);
        }
    };
    let mut delivered = true;
    for target in targets {
        delivered &=
            dispatch_message_call_direct(target.hwnd, a1, a2, a3, result_info, fnid, ansi) != 0;
    }
    Some(u64::from(delivered))
}

unsafe fn enforce_job_user_handle_access(handle: u64) -> bool {
    let Some(resolved) = resolve_user_handle(handle) else {
        set_current_client_last_error(6);
        return false;
    };
    let allowed = win32_job_ui_policy().user_handle_allowed(
        current_w32process(),
        resolved.canonical,
        resolved.owner_process,
    );
    if !allowed {
        set_current_client_last_error(5);
    }
    allowed
}

unsafe fn enforce_job_handle_target_policy(
    ssn: u64, a0: u64, a2: u64, tail: &ServiceArgumentTail,
) -> Option<u64> {
    if !current_process_has_handle_restriction() {
        return None;
    }
    if ssn == SSN_NT_USER_SET_WINDOWS_HOOK_EX {
        // `DWORD ThreadId`.
        let thread_id = u64::from(nt_kernel_exec::service_arg::ulong(a2));
        let target_process = if thread_id == 0 {
            None
        } else {
            thread_context_index_for_tid(thread_id).and_then(|index| {
                let process_index = usize::try_from(thread_ctx_pi(index)).ok()?;
                let process = process_ctx_w32process(process_index);
                (process != 0).then_some(process)
            })
        };
        if !win32_job_ui_policy().same_job_target_allowed(current_w32process(), target_process) {
            set_current_client_last_error(5);
            return Some(0);
        }
        return None;
    }
    if ssn == SSN_NT_USER_SET_WIN_EVENT_HOOK {
        // `DWORD idProcess, DWORD idThread`.
        let target_pid =
            u64::from(nt_kernel_exec::service_arg::ulong(request_argument(tail, 5).unwrap_or(0)));
        let target_tid =
            u64::from(nt_kernel_exec::service_arg::ulong(request_argument(tail, 6).unwrap_or(0)));
        let target_from_pid = (target_pid != 0).then(|| {
            process_context_index_for_pid(target_pid)
                .map(|index| process_ctx_w32process(index))
                .filter(|process| *process != 0)
        });
        let target_from_tid = (target_tid != 0).then(|| {
            thread_context_index_for_tid(target_tid).and_then(|index| {
                let process_index = usize::try_from(thread_ctx_pi(index)).ok()?;
                let process = process_ctx_w32process(process_index);
                (process != 0).then_some(process)
            })
        });
        let policy = win32_job_ui_policy();
        let caller = current_w32process();
        let allowed = target_from_pid
            .into_iter()
            .chain(target_from_tid)
            .all(|target| policy.same_job_target_allowed(caller, target))
            && (target_pid != 0 || target_tid != 0);
        if !allowed {
            set_current_client_last_error(5);
            return Some(0);
        }
        return None;
    }

    let user_handle = match ssn {
        SSN_NT_USER_MESSAGE_CALL | SSN_NT_USER_POST_MESSAGE
            if a0 != 0 && !matches!(a0, HWND_BROADCAST | HWND_TOPMOST) =>
        {
            Some(a0)
        }
        SSN_NT_USER_UNHOOK_WINDOWS_HOOK_EX | SSN_NT_USER_UNHOOK_WIN_EVENT => Some(a0),
        _ => None,
    }?;
    (!enforce_job_user_handle_access(user_handle)).then_some(0)
}

unsafe fn dispatch_ssn_with_job_atom_namespace(
    process_index: usize,
    ssn: u64,
    a0: u64,
    a1: u64,
    a2: u64,
    a3: u64,
    tail: &ServiceArgumentTail,
    owner: Option<nt_user_callback::ProviderPageIdentity>,
) -> Win32kSsnOutcome {
    let process = process_ctx_w32process(process_index);
    let cell = (WIN32K_CODE_VA + G_ATOM_TABLE_RVA) as *mut u64;
    let previous = read_volatile(cell);
    let mut session = WIN32K_SESSION_ATOM_TABLE.load(Ordering::Acquire);
    if session == 0 && previous != 0 {
        let _ = WIN32K_SESSION_ATOM_TABLE.compare_exchange(
            0,
            previous,
            Ordering::AcqRel,
            Ordering::Acquire,
        );
        session = WIN32K_SESSION_ATOM_TABLE.load(Ordering::Acquire);
    }
    if session == 0 {
        return Win32kSsnOutcome::not_entered(nt_win32k_job::STATUS_INSUFFICIENT_RESOURCES, owner);
    }

    let policy = win32_job_ui_policy();
    let restrictions = policy.restrictions_for_process(process);
    let selected = if restrictions & nt_win32k_job::JOB_OBJECT_UILIMIT_GLOBALATOMS != 0 {
        let Some(table) = policy.private_atom_table_for_process(process) else {
            return Win32kSsnOutcome::not_entered(nt_win32k_job::STATUS_INSUFFICIENT_RESOURCES, owner);
        };
        table
    } else {
        session
    };
    write_volatile(cell, selected);
    let result = dispatch_ssn(ssn, a0, a1, a2, a3, tail, owner);
    write_volatile(cell, previous);
    result
}

/// Return the API-appropriate failure value when the current W32PROCESS is denied by its job.
unsafe fn enforce_win32_job_ui_policy(ssn: u64, a0: u64, a1: u64) -> Option<u64> {
    let operation = restricted_ui_operation(ssn, a0, a1)?;
    let process = current_w32process();
    if process == 0 || win32_job_ui_policy().operation_allowed(process, operation) {
        return None;
    }
    Some(match operation {
        nt_win32k_job::UiOperation::ChangeDisplaySettings => u32::MAX as u64,
        nt_win32k_job::UiOperation::ExitWindows => nt_win32k_job::STATUS_ACCESS_DENIED as u64,
        _ => 0,
    })
}

fn expected_gdi_return_type(ssn: u64) -> Option<u32> {
    match ssn {
        SSN_GDI_OPEN_DCW | SSN_GDI_CREATE_COMPATIBLE_DC => Some(GDI_OBJECT_TYPE_DC),
        SSN_GDI_CREATE_COMPATIBLE_BITMAP
        | SSN_GDI_CREATE_BITMAP
        | SSN_GDI_CREATE_DIB_SECTION
        | SSN_GDI_CREATE_DIBITMAP_INTERNAL => Some(GDI_OBJECT_TYPE_BITMAP),
        SSN_GDI_CREATE_PATTERN_BRUSH_INTERNAL => Some(GDI_OBJECT_TYPE_BRUSH),
        _ => None,
    }
}

unsafe fn observe_gdi_handle_return(ssn: u64, handle: u64) {
    let Some(expected_type) = expected_gdi_return_type(ssn) else {
        return;
    };
    if handle == 0 {
        return;
    }

    let table_base = read_volatile((WIN32K_SHARED_VADDR + SH_GDI_TABLE_BASE) as *const u64);
    let table_size = read_volatile((WIN32K_SHARED_VADDR + SH_GDI_TABLE_SIZE) as *const u64);
    let index = handle & (GDI_HANDLE_COUNT - 1);
    let offset = index * GDI_TABLE_ENTRY_SIZE;
    if table_base == 0 || offset + GDI_TABLE_ENTRY_SIZE > table_size {
        return;
    }

    let entry = table_base + offset;
    let entry_pid = read_volatile((entry + GDI_ENTRY_PROCESS_ID_OFF) as *const u32);
    let entry_type = read_volatile((entry + GDI_ENTRY_TYPE_OFF) as *const u32);
    let user_data = read_volatile((entry + GDI_ENTRY_USER_DATA_OFF) as *const u64);
    let handle_type = (handle as u32) & GDI_HANDLE_TYPE_MASK;
    let gdi32_entry_type = entry_type.wrapping_shl(GDI_ENTRY_UPPER_SHIFT) & GDI_HANDLE_TYPE_MASK;
    let current_pid = current_lane_ids().process_id.load(Ordering::Relaxed) as u32;
    let owner_pid = entry_pid & !1;
    let type_ok = handle_type == expected_type
        && gdi32_entry_type == expected_type
        && (entry_type & GDI_HANDLE_BASETYPE_MASK) == (expected_type & GDI_HANDLE_BASETYPE_MASK);
    let owner_ok = owner_pid == current_pid;
    let user_data_required =
        expected_type == GDI_OBJECT_TYPE_DC || expected_type == GDI_OBJECT_TYPE_BRUSH;
    let user_data_ok = !user_data_required || user_data != 0;
    let mismatch = !type_ok || !owner_ok || !user_data_ok;
    if !mismatch {
        return;
    }

    let pi = current_client_index();
    let mismatch_trace = WIN32K_GDI_HANDLE_MISMATCH_TRACES.fetch_add(1, Ordering::Relaxed);
    if mismatch_trace >= 64 {
        return;
    }

    print_str(b"[gdi-entry] ssn=0x");
    print_hex(ssn as u32);
    print_str(b" pi=");
    print_u64(pi as u64);
    print_str(b" pid=0x");
    print_hex(current_pid);
    print_str(b" h=0x");
    print_hex(handle as u32);
    print_str(b" idx=0x");
    print_hex(index as u32);
    print_str(b" htype=0x");
    print_hex(handle_type);
    print_str(b" etype=0x");
    print_hex(entry_type);
    print_str(b" gdi32-type=0x");
    print_hex(gdi32_entry_type);
    print_str(b" owner=0x");
    print_hex(entry_pid);
    print_str(b" user=0x");
    print_hex((user_data >> 32) as u32);
    print_hex(user_data as u32);
    print_str(b" BAD\n");
}

/// One SSDT attempt. Only the foreign-call return path can carry handler provenance.
struct Win32kSsnOutcome {
    result: u64,
    handler_return: Option<nt_user_callback::RetainedHandlerReturn>,
}

impl Win32kSsnOutcome {
    /// The service was refused before its handler was entered. The refusal is published for
    /// the exact page like a handler return, so the executive can settle the call with this
    /// status instead of treating its missing handler value as an uncertain effect.
    fn not_entered(status: u32, owner: Option<nt_user_callback::ProviderPageIdentity>) -> Self {
        Self {
            result: u64::from(status),
            handler_return: owner.and_then(|owner|
                nt_user_callback::RetainedHandlerReturn::not_entered(owner, status).ok()),
        }
    }

    fn from_foreign_handler(
        result: u64,
        owner: Option<nt_user_callback::ProviderPageIdentity>,
    ) -> Self {
        let handler_return = owner.and_then(|owner| {
            let receipt = nt_user_callback::DispatchReturnReceipt::handler_returned(
                owner.dispatch_id, owner.ssn, result,
            );
            nt_user_callback::RetainedHandlerReturn::from_handler_return(
                owner, receipt, result,
            ).ok()
        });
        Self { result, handler_return }
    }
}

/// Read the current physical request page against the stack-local owner. The
/// caller decides whether a matching page authorizes a diagnostic or a receipt.
unsafe fn current_provider_page_identity(
    owner: nt_user_callback::ProviderPageIdentity,
    request: u64,
) -> Option<nt_user_callback::ProviderPageIdentity> {
    let sh = WIN32K_SHARED_VADDR;
    let frame = (sh + SH_USER_CALLBACK) as *const nt_user_callback::CallbackFrame;
    let header = read_volatile(core::ptr::addr_of!((*frame).header));
    if !header.matches_dispatch_identity(
        owner.dispatch_id, owner.client_pi, owner.thread_id, owner.client_badge,
    ) || read_volatile((sh + SH_REQ_KIND) as *const u64) != request
        || request & !(WIN32K_REQUEST_USER_ORIGIN | WIN32K_REQUEST_HOSTED_PS_OWNER)
            != WIN32K_REQUEST_SSDT
    {
        return None;
    }
    let provider = registered_provider_wait_domain()?;
    Some(nt_user_callback::ProviderPageIdentity {
        dispatch_id: header.dispatch_id,
        ssn: read_volatile((sh + SH_REQ_SSN) as *const u64),
        client_pi: read_volatile((sh + SH_REQ_CLIENT_PI) as *const u64).try_into().ok()?,
        process_id: read_volatile((sh + SH_REQ_PROCESS_ID) as *const u64),
        process_generation: read_volatile((sh + SH_REQ_GENERATION) as *const u64),
        thread_id: read_volatile((sh + SH_REQ_THREAD_ID) as *const u64),
        client_badge: header.client_badge,
        provider_domain: provider.domain,
        provider_generation: provider.generation,
    })
}

/// Commit an authenticated handler return only after nested copyout has restored its page.
unsafe fn publish_win32k_handler_return(receipt: nt_user_callback::DispatchReturnReceipt) {
    let words = receipt.words();
    let address = WIN32K_SHARED_VADDR + SH_DISPATCH_RETURN;
    write_volatile((address + 16) as *mut u64, 0);
    write_volatile(address as *mut u64, words[0]);
    write_volatile((address + 8) as *mut u64, words[1]);
    write_volatile((address + 24) as *mut u64, words[3]);
    write_volatile((address + 16) as *mut u64, words[2]);
}

/// Resolve a win32k SSN (>= [`WIN32K_SERVICE_BASE`]) through the registered NtUser/NtGdi SSDT and
/// invoke its handler with the correct win64 register/stack args. Returns the pointer-width handler
/// result (or `STATUS_INVALID_SYSTEM_SERVICE` in the low 32 bits if the SSN is invalid).
unsafe fn dispatch_ssn(
    ssn: u64, a0: u64, a1: u64, a2: u64, a3: u64, tail: &ServiceArgumentTail,
    owner: Option<nt_user_callback::ProviderPageIdentity>,
) -> Win32kSsnOutcome {
    let frame = (WIN32K_SHARED_VADDR + SH_USER_CALLBACK) as *const nt_user_callback::CallbackFrame;
    let dispatch_id = read_volatile(core::ptr::addr_of!((*frame).header.dispatch_id));
    const STATUS_INVALID_SYSTEM_SERVICE: u64 = 0xC000_001Cu32 as u64;
    const STATUS_INVALID_PARAMETER: u64 = 0xC000_000Du32 as u64;
    let base = read_volatile((WIN32K_SHARED_VADDR + SH_SSDT_BASE) as *const u64);
    let count = read_volatile((WIN32K_SHARED_VADDR + SH_SSDT_COUNT) as *const u32) as u64;
    if base == 0 || ssn < WIN32K_SERVICE_BASE {
        return Win32kSsnOutcome::not_entered(STATUS_INVALID_SYSTEM_SERVICE as u32, owner);
    }
    let idx = ssn - WIN32K_SERVICE_BASE;
    if count != 0 && idx >= count {
        return Win32kSsnOutcome::not_entered(STATUS_INVALID_SYSTEM_SERVICE as u32, owner);
    }
    let handler = read_volatile((base + idx * 8) as *const u64);
    if handler == 0 {
        return Win32kSsnOutcome::not_entered(STATUS_INVALID_SYSTEM_SERVICE as u32, owner);
    }
    // Reconstruct a genuine N-arg win64 call using the arity win32k registered through
    // KeAddSystemServiceTable's SSPT/KiArgumentTable. Real client syscalls read stack args from the
    // attached caller stack; executive-originated calls must stage enough explicit args up front.
    let Some(nargs) = registered_win32k_provider_argc(ssn) else {
        return Win32kSsnOutcome::not_entered(STATUS_INVALID_SYSTEM_SERVICE as u32, owner);
    };
    if nargs > WIN32K_MAX_SERVICE_ARGS {
        return Win32kSsnOutcome::not_entered(STATUS_INVALID_SYSTEM_SERVICE as u32, owner);
    }
    let sh = WIN32K_SHARED_VADDR;
    let request_client_pi = read_volatile((sh + SH_REQ_CLIENT_PI) as *const u64);
    // Fail the caller exactly as NT's service entry does when its stack tail is not user
    // memory or was not staged, rather than letting this component fault on its behalf.
    if let Err(status) = tail.admit(nargs) {
        return Win32kSsnOutcome::not_entered(status as u32, owner);
    }
       // ★ BATCH 46 diagnose — winlogon's SwitchDesktop paint short-circuit. Read the two gates BEFORE the
       // handler runs: (1) gpdeskInputDesktop (if it already == the target desktop, win32k's SwitchDesktop
       // returns TRUE with ZERO paint work — desktop.c:2996); (2) NrGuiAppsRunning (if != 0, co_AddGuiApp's
       // lazy co_IntInitializeDesktopGraphics won't run on the 0→1 transition → SM_CXSCREEN stays 0 → blit
       // no-ops). a0 (the HDESK) is the switch target.
    if ssn == SSN_NT_USER_SWITCH_DESKTOP {
        let gpdesk = read_volatile((WIN32K_CODE_VA + GPDESK_INPUT_DESKTOP_RVA) as *const u64);
        let target_body = user_object_handle::body_for_handle(a0, nt_object_manager::object_type::desktop_object_type_addr()).unwrap_or(0);
        let ngui = read_volatile((WIN32K_CODE_VA + NR_GUI_APPS_RUNNING_RVA) as *const u32);
        print_str(b"[win32k-paint] PRE-SwitchDesktop hDesk=0x");
        print_hex(a0 as u32);
        print_str(b" target_body=0x");
        print_hex((target_body >> 32) as u32);
        print_hex(target_body as u32);
        print_str(b" gpdeskInputDesktop=0x");
        print_hex((gpdesk >> 32) as u32);
        print_hex(gpdesk as u32);
        print_str(b" NrGuiAppsRunning=0x");
        print_hex(ngui);
        print_str(if gpdesk != 0 && gpdesk == target_body {
            b" [ALREADY-CURRENT!]\n"
        } else {
            b"\n"
        });
    }
    let explorer_setwndproc = (ssn == SSN_NT_USER_SET_WINDOW_LONG
        || ssn == SSN_NT_USER_SET_WINDOW_LONG_PTR)
        && (a1 as u32) as u64 == GWLP_WNDPROC_INDEX_U32
        && request_client_pi == 6;
    if explorer_setwndproc {
        WIN32K_EXPLORER_SETWNDPROC_CLIENT_CALLS.fetch_add(1, Ordering::Relaxed);
    }
    if nargs > 16 {
        return Win32kSsnOutcome::not_entered(STATUS_INVALID_SYSTEM_SERVICE as u32, owner);
    }
    let boundary = read_volatile(WIN32K_SEH_FOREIGN_CALL16_VA as *const u64);
    if boundary == 0 {
        return Win32kSsnOutcome::not_entered(STATUS_INVALID_SYSTEM_SERVICE as u32, owner);
    }
    let mut args = [0u64; 16];
    args[..4].copy_from_slice(&[a0, a1, a2, a3]);
    for index in 4..nargs {
        let Some(value) = request_argument(tail, index) else {
            return Win32kSsnOutcome::not_entered(STATUS_INVALID_PARAMETER as u32, owner);
        };
        args[index as usize] = value;
    }
    let call: unsafe extern "win64" fn(u64, *const u64, u64) -> u64 =
        core::mem::transmute(boundary as *const ());
    let paint_trace = matches!(ssn, 0x1004 | 0x1012 | 0x1016 | 0x1018 | 0x1020 | 0x1023);
    if paint_trace {
        print_str(b"[win32k-paint-call] enter pi/tid/dispatch/ssn/a0/a1/a2/a3=");
        print_u64(request_client_pi);
        print_str(b"/");
        print_u64(read_volatile((sh + SH_REQ_THREAD_ID) as *const u64));
        print_str(b"/");
        print_u64(dispatch_id);
        for value in [ssn, a0, a1, a2, a3] {
            print_str(b"/");
            print_win32k_hex64(value);
        }
        print_str(b"\n");
    }
    let ret = call(handler, args.as_ptr(), nargs);
    if ssn == SSN_NT_USER_SET_WINDOW_LONG_PTR
        && nt_kernel_exec::service_arg::ulong(a1) < 64
        && WIN32K_WINDOW_EXTRA_PROVIDER_TRACES.fetch_add(1, Ordering::Relaxed) < 256
    {
        print_str(b"[win32k-window-extra] provider pi/dispatch/hwnd/index/value/previous=");
        for value in [request_client_pi, dispatch_id, a0, a1, a2, ret] {
            print_str(b"/");
            print_win32k_hex64(value);
        }
        print_str(b"\n");
    }
    if ssn == SSN_NT_USER_SWITCH_DESKTOP {
        let target = user_object_handle::body_for_handle(a0, nt_object_manager::object_type::desktop_object_type_addr()).unwrap_or(0);
        let info = if target != 0 { read_volatile((target + 8) as *const u64) } else { 0 };
        let wnd = if info != 0 { read_volatile((info + 0x10) as *const u64) } else { 0 };
        let hwnd = if wnd != 0 { read_volatile(wnd as *const u64) } else { 0 };
        let style = if wnd != 0 { read_volatile((wnd + 0x34) as *const u32) as u64 } else { 0 };
        let resolved = if hwnd != 0 { resolve_window_handle(hwnd) } else { 0 };
        let active = read_volatile((WIN32K_CODE_VA + GPDESK_INPUT_DESKTOP_RVA) as *const u64);
        print_str(b"[win32k-desktop-switch] pi/ret/target/active/info/wnd/hwnd/style/resolved=");
        for value in [request_client_pi, ret, target, active, info, wnd, hwnd, style, resolved] {
            print_str(b"/");
            print_win32k_hex64(value);
        }
        print_str(b"\n");
        if ret != 0 && active == target && wnd != 0 && style & 0x1000_0000 == 0 {
            print_str(b"  FAIL exec_switch_desktop_visible\n");
        }
    }
    if paint_trace {
        print_str(b"[win32k-paint-call] return dispatch/ssn/ret=");
        print_u64(dispatch_id);
        print_str(b"/");
        print_win32k_hex64(ssn);
        print_str(b"/");
        print_win32k_hex64(ret);
        print_str(b"\n");
    }
    if matches!(ssn, 0x1004 | 0x1023) {
        let wnd = resolve_window_handle(a0);
        if wnd != 0 {
            let parent = read_volatile((wnd + 0x58) as *const u64);
            print_str(b"[win32k-paint-wnd] pi/hwnd/wnd/style/rc-window/rc-client/hrgn/parent/style=");
            for value in [
                request_client_pi,
                a0,
                wnd,
                read_volatile((wnd + 0x34) as *const u32) as u64,
                read_volatile((wnd + 0x70) as *const u64),
                read_volatile((wnd + 0x78) as *const u64),
                read_volatile((wnd + 0x80) as *const u64),
                read_volatile((wnd + 0x88) as *const u64),
                read_volatile((wnd + 0xa0) as *const u64),
                parent,
                if parent != 0 { read_volatile((parent + 0x34) as *const u32) as u64 } else { 0 },
            ] {
                print_str(b"/");
                print_win32k_hex64(value);
            }
            print_str(b"\n");
        }
    }
    observe_gdi_handle_return(ssn, ret);

    // The shared page may belong to a nested dispatch until this handler's enclosing
    // win32k_dispatch has finished its own root copyout. Keep the real return on this stack.
    let foreign_owner = owner.filter(|owner| owner.dispatch_id == dispatch_id && owner.ssn == ssn);
    let outcome = Win32kSsnOutcome::from_foreign_handler(ret, foreign_owner);
    trace_selected_win32k_return(b"foreign", ssn, dispatch_id, ret,
                             foreign_owner, outcome.handler_return.is_some(), None, false);
    outcome
}

/// Select the executive's explicitly retained initialization caller without creating GUI state.
unsafe fn select_initial_system_context() -> bool {
    let Some(system) = crate::ps_bootstrap::initial_system_projection() else {
        return false;
    };
    let pid = u64::from(system.identity.process_id());
    let tid = u64::from(system.identity.thread_id());
    if pid == 0 || tid == 0 || system.process_body == 0 || system.thread_body == 0 {
        return false;
    }
    current_lane_ids().client_pi.store(MAX_PI as u64, Ordering::Relaxed);
    current_lane_ids().process_id.store(pid, Ordering::Relaxed);
    current_lane_ids().thread_id.store(tid, Ordering::Relaxed);
    write_volatile((current_kpcr_va() + 0x30) as *mut u64, current_kpcr_va());
    write_volatile((current_kpcr_va() + 0x60) as *mut u64, system.process_body);
    write_volatile((current_kpcr_va() + 0x188) as *mut u64, system.thread_body);
    write_volatile(current_w32process_slot() as *mut u64, 0);
    write_volatile(current_w32thread_slot() as *mut u64, 0);
    for offset in [
        SH_CTX_PROCESS_ID, SH_CTX_THREAD_ID, SH_CTX_EPROCESS, SH_CTX_ETHREAD,
        SH_CTX_W32PROCESS, SH_CTX_W32THREAD,
    ] {
        write_volatile((WIN32K_SHARED_VADDR + offset) as *mut u64, 0);
    }
    true
}

/// Initialize the thread-list heads + `pClientInfo` a win32k THREADINFO needs before it can host
/// window/callback linking. Both the dispatch thread and the desktop thread (`gptiDesktopThread`) run
/// through window-manager code that operates on these fields; our zeroed placeholders leave them NULL.
/// The list-head offsets are the pinned layout in `nt_user_host::win32k_threadinfo`; +0x88
/// pClientInfo is read by IntCreateDesktop (`pti->pClientInfo->dwTIFlags = …`).
/// Real win32k `InitializeListHead`s the lists in CreateThreadInfo (main.c) and points pClientInfo at
/// the thread's CLIENTINFO. This also runs on every client THREADINFO, so it writes only fields that
/// are still NULL (#348: heads seeded inside `nCntsQBits[]` left the queue bits set forever).
unsafe fn init_threadinfo_placeholder(w32thread: u64) {
    sync_threadinfo_process(w32thread);
    win32k_threadinfo::seed_list_heads(&mut LiveThreadInfoMemory, w32thread);
    if read_volatile((w32thread + 0x88) as *const u64) == 0 {
        let ci = pool_alloc(0x100);
        if ci != 0 {
            write_volatile((w32thread + 0x88) as *mut u64, ci);
        }
    }
    let _ = bind_default_keyboard_layout_to_thread(w32thread);
    // MessageQueue (THREADINFO+0x60): the paint/window-position path references the window's thread
    // and reads `pti->MessageQueue->QF_flags` (USER_MESSAGE_QUEUE+0xAC) — a NULL queue null-derefs in
    // painting.c (RVA 0xb6a55). Real win32k creates this in CreateThreadInfo -> MsqCreateMessageQueue
    // and then MsqInitializeMessageQueue seeds the hardware-message list, ptiMouse/ptiKeyboard, and
    // cThreads. Hosted THREADINFO placeholders need the same fields because later queue wake/paint
    // paths are shared with normal win32k execution.
    let mut mq = read_volatile((w32thread + 0x60) as *const u64);
    if mq == 0 {
        let mq = pool_alloc(0x200); // USER_MESSAGE_QUEUE (~0xC0 + CaretInfo), zeroed
        if mq != 0 {
            write_volatile(mq as *mut u32, 1); // References = 1
            write_volatile((w32thread + 0x60) as *mut u64, mq);
        }
    }
    mq = read_volatile((w32thread + 0x60) as *const u64);
    if mq != 0 {
        if read_volatile(mq as *const u32) == 0 {
            write_volatile(mq as *mut u32, 1);
        }
        let hw = mq + USER_MESSAGE_QUEUE_HARDWARE_MESSAGES_OFF;
        ensure_list_head_initialized(hw);
        if read_volatile((mq + USER_MESSAGE_QUEUE_PTI_MOUSE_OFF) as *const u64) == 0 {
            write_volatile(
                (mq + USER_MESSAGE_QUEUE_PTI_MOUSE_OFF) as *mut u64,
                w32thread,
            );
        }
        if read_volatile((mq + USER_MESSAGE_QUEUE_PTI_KEYBOARD_OFF) as *const u64) == 0 {
            write_volatile(
                (mq + USER_MESSAGE_QUEUE_PTI_KEYBOARD_OFF) as *mut u64,
                w32thread,
            );
        }
        if read_volatile((mq + USER_MESSAGE_QUEUE_CTHREADS_OFF) as *const u32) == 0 {
            write_volatile((mq + USER_MESSAGE_QUEUE_CTHREADS_OFF) as *mut u32, 1);
        }
    }
    // pcti (THREADINFO+0x70): the paint path sets the thread's wake bits via
    // `pti->pcti->fsWakeBits |= …` (CLIENTTHREADINFO+0x6) — a NULL pcti null-derefs in painting.c
    // (RVA 0xb6acc). Provision a zeroed CLIENTTHREADINFO (CTI_flags@0, fsChangeBits@4, fsWakeBits@6,
    // fsWakeMask@0xA, timeLastRead@0xC). Real win32k points pcti at the desktop-heap CLIENTTHREADINFO
    // (or the embedded pti->cti when there is no desktop).
    if read_volatile((w32thread + 0x70) as *const u64) == 0 {
        write_volatile(
            (w32thread + THREADINFO_PCTI_OFF) as *mut u64,
            w32thread + win32k_threadinfo::EMBEDDED_CLIENT_THREAD_INFO,
        );
    }
    // hEventQueueClient / pEventQueueServer: user32's MsgWaitForMultipleObjectsEx asks win32k for
    // this handle via NtUserxMsqSetWakeMask, and ReactOS signals the server KEVENT when queue bits
    // change. A hosted THREADINFO without these fields can still survive direct PeekMessage calls, but
    // it cannot participate in the real wait/wake path explorer uses while bringing up the desktop.
}

/// Server memory as the hosted win32k sees it: THREADINFO and queue fields are plain session
/// pool addresses in the executive's VSpace.
struct LiveThreadInfoMemory;

impl win32k_threadinfo::ThreadInfoMemory for LiveThreadInfoMemory {
    fn read_u64(&self, address: u64) -> u64 {
        unsafe { read_volatile(address as *const u64) }
    }

    fn write_u64(&mut self, address: u64, value: u64) {
        unsafe { write_volatile(address as *mut u64, value) }
    }
}

unsafe fn ensure_list_head_initialized(head: u64) {
    win32k_threadinfo::ensure_list_head(&mut LiveThreadInfoMemory, head);
}

unsafe fn sync_threadinfo_process(w32thread: u64) {
    if w32thread == 0 {
        return;
    }
    let ppi = read_volatile(current_w32process_slot() as *const u64);
    if ppi == 0 {
        return;
    }
    let slot = (w32thread + THREADINFO_PPI_OFF) as *mut u64;
    if read_volatile(slot) != ppi {
        write_volatile(slot, ppi);
    }
    let pti_list = (ppi + PROCESSINFO_PTILIST_OFF) as *mut u64;
    if read_volatile(pti_list) == 0 {
        write_volatile(pti_list, w32thread);
    }
    let pti_main = (ppi + PROCESSINFO_PTIMAINTHREAD_OFF) as *mut u64;
    if read_volatile(pti_main) == 0 {
        write_volatile(pti_main, w32thread);
    }
}

/// Load the staged system font (arial.ttf at [`FONTBUF_VADDR`]) into win32k via
/// `IntGdiAddFontMemResource`, so the desktop-graphics font realize (TextIntRealizeFont) finds a
/// real font instead of null-derefing at RVA 0x4d7eb ("no fonts loaded at all"). Runs once, after
/// the dispatch context is established (win32k's font code reads gs:/current-process).
///
/// The FTYP arena has its own free list, so the per-client FreeType probe churn should leave room
/// for `FT_New_Memory_Face` to parse the staged system font instead of hitting arena OOM.
unsafe fn load_system_font_for_client(pi: usize) {
    if pi >= 64 {
        return;
    }
    let bit = 1u64 << pi;
    if WIN32K_CLIENT_SYSTEM_FONT_SEEDS.fetch_or(bit, Ordering::Relaxed) & bit != 0 {
        return;
    }
    print_str(b"[win32k-host] seeding private system font for pi=");
    print_u64(pi as u64);
    print_str(b"\n");
    if load_system_font() {
        WIN32K_CLIENT_SYSTEM_FONT_SUCCESSES.fetch_or(bit, Ordering::Relaxed);
    } else {
        WIN32K_CLIENT_SYSTEM_FONT_FAILURES.fetch_or(bit, Ordering::Relaxed);
    }
}

unsafe fn load_system_font() -> bool {
    let size = read_volatile((WIN32K_SHARED_VADDR + SH_FONT_SIZE) as *const u32) as u64;
    if size == 0 {
        print_str(b"[win32k-host] no system font staged - font realize will fail\n");
        return false;
    }
    let ftyp_hw = read_volatile(WIN32K_FTYP_VADDR as *const u64);
    print_str(b"[win32k-host] FTYP arena high-water=0x");
    print_hex(ftyp_hw as u32);
    print_str(b" (cap=0x");
    print_hex((WIN32K_FTYP_FRAMES * 0x1000) as u32);
    print_str(b")\n");
    print_str(b"[win32k-host] loading system font (");
    print_hex(size as u32);
    print_str(b" B) via IntGdiAddFontMemResource\n");
    let mut num_added: u32 = 0;
    let fptr = WIN32K_CODE_VA + INT_GDI_ADD_FONT_MEM_RESOURCE_RVA;
    // Call through an asm shim that FORCES 16-byte stack alignment (`and rsp,-16` + shadow space):
    // ftfd (FreeType) saves xmm6-15 with `movdqa`, which #GPs (exc 13) on a stack slot that isn't
    // 16-aligned. Guarantee the win64 ABI alignment invariant across the Rust→MSVC→ftfd boundary.
    let handle: u64;
    core::arch::asm!(
        "mov r14, rsp",
        "and rsp, -16",
        "sub rsp, 32",          // shadow space (keeps rsp % 16 == 0 before the call)
        "call r11",
        "mov rsp, r14",
        in("r11") fptr,
        in("rcx") FONTBUF_VADDR,
        in("edx") size as u32,
        in("r8") &mut num_added as *mut u32,
        out("rax") handle,
        out("r14") _,
        clobber_abi("win64"),
    );
    print_str(b"[win32k-host] IntGdiAddFontMemResource -> handle=0x");
    print_hex((handle >> 32) as u32);
    print_hex(handle as u32);
    print_str(b" numAdded=");
    print_hex(num_added);
    print_str(b"\n");
    handle != 0 && num_added != 0
}

pub(crate) fn client_system_font_proofs() -> (u64, u64, u64) {
    (
        WIN32K_CLIENT_SYSTEM_FONT_SEEDS.load(Ordering::Relaxed),
        WIN32K_CLIENT_SYSTEM_FONT_SUCCESSES.load(Ordering::Relaxed),
        WIN32K_CLIENT_SYSTEM_FONT_FAILURES.load(Ordering::Relaxed),
    )
}

pub(crate) fn explorer_setwndproc_proofs() -> u64 {
    WIN32K_EXPLORER_SETWNDPROC_CLIENT_CALLS.load(Ordering::Relaxed)
}

/// The post-NtUserInitialize graphics prerequisite initialization runs once.
static mut DESKTOP_GFX_SEEDED: bool = false;

/// Record a routing proof from win32k's registered service table without creating any GUI object.
unsafe fn record_registered_ntuser_handler() {
    let ssdt_base = read_volatile((WIN32K_SHARED_VADDR + SH_SSDT_BASE) as *const u64);
    let ssdt_count = read_volatile((WIN32K_SHARED_VADDR + SH_SSDT_COUNT) as *const u32) as u64;
    let index = SSN_NT_USER_INITIALIZE - WIN32K_SERVICE_BASE;
    if ssdt_base == 0 || index >= ssdt_count {
        return;
    }
    let handler = read_volatile((ssdt_base + index * 8) as *const u64);
    write_volatile((WIN32K_SHARED_VADDR + SH_NTUSER_HANDLER) as *mut u64, handler);
    print_str(b"[win32k-host] SSDT resolve(0x10FA) -> handler=0x");
    print_hex((handler >> 32) as u32);
    print_hex(handler as u32);
    print_str(b"\n");
    if handler != 0 {
        let verdict = read_volatile((WIN32K_SHARED_VADDR + SH_VERDICT) as *const u32);
        write_volatile(
            (WIN32K_SHARED_VADDR + SH_VERDICT) as *mut u32,
            verdict | V_NTUSER_RESOLVED,
        );
    }
}

// --- win32k-adjacent driver hosting -----------------------------------------------------------
//
// win32k's InitializeGreCSRSS -> DxDdStartupDxGraphics loads dxg.sys via EngLoadImage ->
// LDEVOBJ_bLoadImage -> ZwSetSystemInformation(SystemLoadGdiDriverInformation). The executive
// (privileged) reads requested GDI/display/keyboard images by path into pool memory, maps them into
// win32k's VSpace, then the ZwSetSystemInformation trampoline reports the registered image to
// win32k. The same loader also resolves static win32k import DLLs discovered from win32k's own PE
// import table.

/// Reserved caller aperture for the assigned display resource grant. Actual visibility belongs
/// to the video-memory mapping transaction, never to loading a particular display image.
pub const WIN32K_FB_VA: u64 = 0x0000_0100_0900_0000;

/// Reservation geometry is not mapping authority. Only the exact resource or pinned RAM
/// transaction may populate its band; an unbacked fault must not acquire private memory.
pub(crate) const fn is_reserved_win32k_video_aperture(address: u64) -> bool {
    (address >= WIN32K_FB_VA && address < WIN32K_POOL_VADDR)
        || (address >= WIN32K_VIDEO_POOL_ALIAS_VA && address < WIN32K_FTYP_VADDR)
}


/// Walk an already-mapped image's export table (data-dir 0) at `base`; return the VA of the export
/// named `name` (nul-terminated), or 0. Handles FORWARDER exports: dxgthk's Eng* exports forward to
/// "win32k.Eng*" (the func RVA points into the export section, and the data there is a "Dll.Func"
/// string) — resolve the func part against win32k's own export table ([`WIN32K_CODE_VA`]).
unsafe fn pe_export_lookup(base: u64, name: &[u8]) -> u64 {
    let e = read_unaligned((base + 0x3c) as *const u32) as u64;
    let opt = base + e + 4 + 20;
    let exp_rva = read_unaligned((opt + 112) as *const u32) as u64;
    let exp_sz = read_unaligned((opt + 116) as *const u32) as u64;
    if exp_rva == 0 {
        return 0;
    }
    let ed = base + exp_rva;
    let nnames = read_unaligned((ed + 24) as *const u32) as u64;
    let funcs = base + read_unaligned((ed + 28) as *const u32) as u64;
    let names = base + read_unaligned((ed + 32) as *const u32) as u64;
    let ords = base + read_unaligned((ed + 36) as *const u32) as u64;
    for i in 0..nnames {
        let nr = read_unaligned((names + i * 4) as *const u32) as u64;
        let np = base + nr;
        if pe_c_string_eq_slice(np, name) {
            let ord = read_unaligned((ords + i * 2) as *const u16) as u64;
            let far = read_unaligned((funcs + ord * 4) as *const u32) as u64;
            if far >= exp_rva && far < exp_rva + exp_sz {
                // FORWARDER: the string at base+far is "Dll.Func". Route by target DLL:
                //   win32k.*   -> resolve Func against win32k's own exports (dxgthk/ftfd Eng* thunks)
                //   NTOSKRNL.* / HAL.* -> resolve Func via export_addr trampolines (win32k's own Eng*
                //                         exports that forward to ntoskrnl, e.g. EngMultiByteToUnicodeN
                //                         -> RtlMultiByteToUnicodeN, EngBugCheckEx -> KeBugCheckEx).
                let s = base + far;
                let forwarder_cap = exp_sz - (far - exp_rva);
                let mut dot = 0usize;
                let mut has_dot = false;
                while dot < forwarder_cap as usize {
                    let c = read_volatile((s + dot as u64) as *const u8);
                    if c == 0 {
                        break;
                    }
                    if c == b'.' {
                        has_dot = true;
                        break;
                    }
                    dot += 1;
                }
                if !has_dot || dot + 1 >= forwarder_cap as usize {
                    return 0;
                }
                let func_ptr = s + dot as u64 + 1;
                let mut fl = 0usize;
                while dot + 1 + fl < forwarder_cap as usize {
                    let c = read_volatile((func_ptr + fl as u64) as *const u8);
                    if c == 0 {
                        break;
                    }
                    fl += 1;
                }
                if fl == 0 || dot + 1 + fl >= forwarder_cap as usize {
                    return 0;
                }
                let func = core::slice::from_raw_parts(func_ptr as *const u8, fl);
                let Ok(module) = core::str::from_utf8(core::slice::from_raw_parts(s as *const u8, dot)) else { return 0; };
                if module.eq_ignore_ascii_case("win32k") {
                    return pe_export_lookup(WIN32K_CODE_VA, func);
                }
                let names = if module.eq_ignore_ascii_case("ntoskrnl") {
                    WIN32K_NTOSKRNL_IMPORTS
                } else if module.eq_ignore_ascii_case("hal") { WIN32K_HAL_IMPORTS }
                else { return 0; };
                let Ok(name) = core::str::from_utf8(func) else { return 0; };
                if !names.contains(&name) { return 0; }
                return export_addr(name);
            }
            return base + far;
        }
    }
    0
}


/// Return the Nth non-native static dependency imported by win32k. Native imports (`ntoskrnl.*` and
/// `hal.*`) are bound by the normal trampoline registry during `load_into`; every other DLL must be
/// backed by a real System32 image before win32k can call it.
pub unsafe fn win32k_static_import_dependency(index: usize, out: &mut [u8]) -> Option<usize> {
    let code_va = WIN32K_CODE_VA;
    let e = read_unaligned((code_va + 0x3c) as *const u32) as u64;
    let opt = code_va + e + 4 + 20;
    let imp_rva = read_unaligned((opt + 112 + 8) as *const u32) as u64;
    if imp_rva == 0 {
        return None;
    }
    let imp_size = read_unaligned((opt + 112 + 8 + 4) as *const u32) as u64;
    if !image_rva_span_ok(imp_rva, imp_size, WIN32K_IMAGE_BYTES) {
        return None;
    }
    let imp_end = imp_rva + imp_size;
    let mut seen = 0usize;
    let mut desc_rva = imp_rva;
    while desc_rva + 20 <= imp_end {
        let desc = code_va + desc_rva;
        let ilt = read_unaligned(desc as *const u32) as u64;
        let iat = read_unaligned((desc + 16) as *const u32) as u64;
        if ilt == 0 && iat == 0 {
            break;
        }
        let dll_name_rva = read_unaligned((desc + 12) as *const u32) as u64;
        if dll_name_rva != 0 {
            if let Some(dn) = image_c_string_len(code_va, dll_name_rva, WIN32K_IMAGE_BYTES, 31) {
                if image_c_string_is_safe(code_va, dll_name_rva, dn)
                    && !image_c_string_is_native_import(code_va, dll_name_rva, dn)
                {
                    if seen == index {
                        if dn > out.len() {
                            return None;
                        }
                        let mut n = 0usize;
                        while n < dn {
                            out[n] =
                                read_volatile((code_va + dll_name_rva + n as u64) as *const u8)
                                    .to_ascii_lowercase();
                            n += 1;
                        }
                        return Some(dn);
                    }
                    seen += 1;
                }
            }
        }
        desc_rva += 20;
    }
    None
}

/// Patch win32k's OWN IAT for a loaded static import DLL. Runs in the EXECUTIVE while win32k's
/// frames are still mapped writable at [`WIN32K_CODE_VA`]. `load_into` leaves non-native IAT slots
/// untouched until the dependency image is available. Returns the number of slots patched.
pub unsafe fn patch_win32k_static_import(dll_name: &[u8], dll_base: u64) -> u32 {
    if !import_dll_name_is_safe(dll_name) || dll_base == 0 {
        return 0;
    }
    let code_va = WIN32K_CODE_VA;
    let e = read_unaligned((code_va + 0x3c) as *const u32) as u64;
    let opt = code_va + e + 4 + 20;
    let imp_rva = read_unaligned((opt + 112 + 8) as *const u32) as u64;
    if imp_rva == 0 {
        return 0;
    }
    let imp_size = read_unaligned((opt + 112 + 8 + 4) as *const u32) as u64;
    if !image_rva_span_ok(imp_rva, imp_size, WIN32K_IMAGE_BYTES) {
        return 0;
    }
    let imp_end = imp_rva + imp_size;
    let mut patched = 0u32;
    let mut desc_rva = imp_rva;
    while desc_rva + 20 <= imp_end {
        let desc = code_va + desc_rva;
        let ilt = read_unaligned(desc as *const u32) as u64;
        let iat = read_unaligned((desc + 16) as *const u32) as u64;
        let dll_name_rva = read_unaligned((desc + 12) as *const u32) as u64;
        if ilt == 0 && iat == 0 {
            break;
        }
        if dll_name_rva != 0
            && image_c_string_eq_ignore_case(
                code_va,
                dll_name_rva,
                WIN32K_IMAGE_BYTES,
                31,
                dll_name,
            )
        {
            let thunk_rva = if ilt != 0 { ilt } else { iat };
            if !image_rva_span_ok(thunk_rva, 8, WIN32K_IMAGE_BYTES)
                || !image_rva_span_ok(iat, 8, WIN32K_IMAGE_BYTES)
            {
                return 0;
            }
            let names = code_va + thunk_rva;
            let slots = code_va + iat;
            let mut k = 0u64;
            let mut terminated = false;
            let thunk_cap =
                ((WIN32K_IMAGE_BYTES - thunk_rva) / 8).min((WIN32K_IMAGE_BYTES - iat) / 8);
            while k < thunk_cap {
                let thunk = read_unaligned((names + k * 8) as *const u64);
                if thunk == 0 {
                    terminated = true;
                    break;
                }
                if thunk & 0x8000_0000_0000_0000 == 0 {
                    let name_rva = thunk & 0x7FFF_FFFF;
                    if !image_rva_span_ok(name_rva, 2, WIN32K_IMAGE_BYTES) {
                        return 0;
                    }
                    let name_ptr = code_va + name_rva + 2;
                    let Some(cstr_len) =
                        image_c_string_len(code_va, name_rva + 2, WIN32K_IMAGE_BYTES, 63)
                    else {
                        return 0;
                    };
                    let import_name = core::slice::from_raw_parts(name_ptr as *const u8, cstr_len);
                    let addr = pe_export_lookup(dll_base, import_name);
                    if addr == 0 {
                        log_unresolved_win32k_import(import_name);
                        return 0;
                    }
                    write_unaligned((slots + k * 8) as *mut u64, addr);
                    patched += 1;
                } else {
                    return 0;
                }
                k += 1;
            }
            if !terminated {
                return 0;
            }
            break;
        }
        desc_rva += 20;
    }
    patched
}
