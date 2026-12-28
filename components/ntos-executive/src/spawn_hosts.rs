//! `spawn_hosts` — spawners for the isolated hosts (ISR / WDM driver-host / KMDF
//! host / win32k host / storage host), each a least-privilege seL4 component.
//!
//! All five now share ONE generic MECHANISM engine — [`spawn_component`] — which
//! consumes a declarative [`ComponentDescriptor`] (data-only POLICY: which frames /
//! VAs / rights / caps the isolated component is granted). Each `spawn_*` below is a
//! thin descriptor-builder. This is effort-1 of the driver model (see
//! `project_driver_model.md`): the descriptor shape is the CONTRACT a future `nt-pnp`
//! will populate for device drivers (its device-cap section = PnP-minted MMIO/IRQ/DMA
//! caps). Behaviour is byte-identical to the old bespoke spawners.
#![allow(clippy::all)]
use crate::*;
use core::sync::atomic::{AtomicBool, AtomicU16, AtomicU64, Ordering};
use nt_io_manager::{write_wdm_driver_object, WdmDriverObjectInit};

#[path = "component_reply_binding.rs"]
mod reply_binding;
pub(crate) use reply_binding::query as query_component_reply_binding;

#[path = "component_shared_ingress.rs"]
pub(crate) mod shared_ingress;

#[path = "driver_client_fault.rs"]
pub(crate) mod driver_client_fault;
#[path = "component_shared_pump.rs"]
mod shared_pump;
pub(crate) use shared_pump::{
    autonomous_continuation_next_deadline, autonomous_continuation_wake_due,
    autonomous_continuation_due, autonomous_continuation_parent_current,
    autonomous_continuation_parent_due, autonomous_continuation_parent_turn,
    autonomous_continuation_parent_fenced, autonomous_root_chain_fenced,
    autonomous_root_chain_waits,
    redrive_autonomous_continuation, redrive_autonomous_roots,
};
#[path = "hosted_file_pump_diagnostic.rs"]
mod file_pump_diagnostic;
#[path = "nested_root_progress.rs"]
mod nested_root_progress;
#[path = "hosted_seh_pump.rs"]
mod hosted_seh_pump;

const SEL4_RETYPE_FAN_OUT_LIMIT: u64 = 256;

/// Where a region's frame caps come from.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum FrameSource {
    /// Fresh retype-zeroed 4K pages (private to this component; e.g. stack, heap, IPC buf).
    FreshZeroed,
    /// Private zeroed pages committed on authenticated faults within the reserved region count.
    DemandZeroed { initial_frames: u64 },
    /// `copy_cap`-aliased frames starting at this cap slot — the SAME physical frames are
    /// (or stay) mapped in the executive too (device BARs, DMA, staging buffers, shared pages).
    Alias(u64),
    /// `copy_cap`-aliased frames from an explicit cap list.
    ///
    /// Hosted driver images normally use a contiguous fresh cap range, but shared provider images
    /// such as a future singleton `ndis.sys` need to mix provider-owned frames with dependent-owned
    /// primary-driver frames in one component VA image window.
    AliasList(&'static [u64]),
}

/// Per-frame rights for a region.
#[derive(Clone, Copy)]
pub(crate) enum Rights {
    /// One uniform rights value for every frame (2=RO, 3=RWX, `RW_NX`, …).
    Uniform(u64),
    /// A per-frame rights slice (the W^X case: RX code / RW data). Frames past the slice
    /// fall back to `RW_NX`.
    PerFrame(&'static [u64]),
}

/// A contiguous VA region to map into the component's VSpace: `count` frames from `source`
/// at `base_va`, with `rights`. `pts` = how many dedicated page-tables to retype+map first,
/// one per 2 MiB starting at `base_va` (0 = none; the VAs are already covered by the image
/// skeleton or a prior region's PT window). A region may declare `pts` with `count: 0` to build
/// a PT window that LATER regions map frames into (the win32k aux window).
#[derive(Clone, Copy)]
pub(crate) struct Region {
    pub source: FrameSource,
    pub base_va: u64,
    pub count: u64,
    pub rights: Rights,
    pub pts: u64,
}

/// Helper: `pts` value that gives one PT per 2 MiB spanning `count` frames.
#[inline]
pub(crate) const fn pts_for(count: u64) -> u64 {
    (count + 511) / 512
}

/// Which shared caps to copy into the component's CNode (PML4 is always copied). Each is an
/// `Option<cap>`; `None` = not granted. This is the declarative least-privilege cap POLICY.
#[derive(Clone, Copy, Default)]
pub(crate) struct GrantedCaps {
    pub result_ntfn: Option<u64>,
    pub fault_ep: Option<u64>,
}

// =============================================================================================
// Component-runtime harness ABI scaffolding (Phase B, Step 0).
//
// The two Family-A persistent dispatch servers (the npfs FSD + win32k) run near-identical
// recv→dispatch→reply loops on the component side and near-identical ep_send+demand-map fault
// pumps on the executive side. This block introduces the SHARED abstractions the two families
// converge onto: a KIND-tagged request header, a [`HostCaps`] capability set on
// [`ComponentDescriptor`] gating win32k's irreducible specifics, and the shared
// [`component_pump`] (executive-side) + [`component_main`] (component-side) run loops.
//
// STEP 0 is PURELY ADDITIVE: these types + fns are defined but WIRED TO NOTHING. Every existing
// descriptor keeps `caps: HostCaps::default()` (all-false) so the boot is byte-identical. The FSD
// migrates onto `component_pump`/`component_main` in Steps 1/2; win32k migrates LAST (Step 4).
// See `docs/component-harness.md` §2.
// =============================================================================================

/// The KIND a Family-A dispatch server speaks over its shared frame. `Irp` = the FSD IRP protocol
/// (reads `SH_REQ_MAJOR/MINOR/FSCTL/INLEN/OUTLEN/FILEID`, writes status@0x70 + info@0x78);
/// `Syscall` = win32k's SSN protocol (reads `SH_REQ_SSN/A0..`, writes status@0x78). Constant per
/// component (no component serves both today), so it is set once by the descriptor builder.
#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u64)]
pub(crate) enum ReqKind {
    Irp = 0,
    Syscall = 1,
}

impl Default for ReqKind {
    #[inline]
    fn default() -> Self {
        ReqKind::Irp
    }
}

/// Out: NTSTATUS offset — DIFFERS by KIND (FSD writes 0x70, win32k 0x78). The pump reads the offset
/// appropriate to `caps.kind`; these do NOT unify (design §2.2 status-offset note).
pub(crate) const SH_REQ_STATUS_IRP: u64 = 0x70;
pub(crate) const SH_REQ_STATUS_SYSCALL: u64 = 0x78;

/// Capability flags on a component descriptor. ALL DEFAULT FALSE → a component with
/// `HostCaps::default()` is byte-identical to today (Family B + the FSD). The flags are consumed on
/// the EXECUTIVE side ([`component_pump`]) to gate win32k's irreducible specifics; the win32k
/// component-side specifics (usermode-callback registration, exact-arity transmute) stay keyed off
/// the SSN, not a runtime flag. See `docs/component-harness.md` §2.3.
#[derive(Clone, Copy, Default)]
pub(crate) struct HostCaps {
    /// Component runs a persistent recv→dispatch→reply server loop (Family A).
    /// false => one-shot run_once (Family B).
    pub dispatch_server: bool,
    /// Dispatch KIND the server speaks (only meaningful when `dispatch_server`).
    pub kind: ReqKind,
    /// win32k: attach the calling client's user memory (`w32_client_attach`) before each dispatch,
    /// and share foreign client frames on demand-fault instead of zero-filling.
    pub client_attach: bool,
    /// win32k: service the nested callback rendezvous label while an outer dispatch is active.
    pub usermode_callback: bool,
    /// win32k: retain a provider dispatch whose kernel-mode wait is owned by the executive.
    pub provider_wait: bool,
    /// The caller owns a scheduler scope and an authenticated receive-only IRQ continuation.
    /// Set only by the kernel bootstrap adapter after claiming its retained pump attempt.
    pub kernel_irq_yield: bool,
    /// The initial hosted GUI dispatch permits an authenticated child-fault receive boundary.
    pub hosted_receive_yield: bool,
    /// A nested GUI SSDT may yield only its exact parked service wait to root ingress.
    pub nested_service_wait_yield: bool,
    /// An ordinary IRP dispatch entered at root level whose File owner keeps its continuation:
    /// a service wait it parks on its own lane yields to the root loop (#420, #427 A).
    pub parked_dispatch_yield: bool,
    /// A File owner retained this nested IRP invocation and its enclosing parent. An ACKed
    /// service wait may hand its receive half to that owner until the outer lane parks.
    pub nested_acknowledged_wait_yield: bool,
    /// Exact detached File entry-parent witness; descriptor and non-File channels have none.
    pub entry_file_wait: Option<crate::driver_launch::EntryFileWait>,
    /// win32k: carry wide (>4) stack args through caller RSP or explicit `SH_REQ_A4..` staging.
    // Capability-surface documentation (§2.3) — see `usermode_callback`; not read by the pump.
    #[allow(dead_code)]
    pub wide_arg_marshal: bool,
    /// win32k: skip checked-build int-0x2c NT_ASSERTs (resume IP+2) on a label-3 UserException.
    pub assert_skip: bool,
    /// The component's VSpace is SPARSE: a demand fault may need the whole PDPT→PD→PT walk built,
    /// not just a leaf page table. win32k's windows (image / pool / FreeType / user-VM / session
    /// heap / staged font) straddle several 512 GiB + 1 GiB regions that were never pre-created, so
    /// its faults resolve through `ensure_w32_client_paging`; the FSD's windows are pre-built and
    /// only ever need the 2 MiB PT (`driver_launch::ensure_paging`). This is orthogonal to
    /// [`Self::client_attach`] (which is about SHARING A CLIENT'S FRAMES, not about page tables) —
    /// win32k's DriverEntry-init pump needs the paging discipline WITHOUT the client sharing.
    pub sparse_vspace: bool,
    /// Hosted hardware drivers: service x86 #GP faults caused by inline I/O-port writes when the
    /// driver has a PnP-granted I/O-port cap in its shared resource projection.
    pub io_port_faults: bool,
}

/// Fully declarative description of an isolated component to spawn. DATA only — the POLICY
/// (which frames/VAs/rights/caps). [`spawn_component`] turns it into the seL4 MECHANISM.
pub(crate) struct ComponentDescriptor<'a> {
    /// The component's entry point (a raw executive fn — the hosted-PE trampolines live in the image).
    pub entry: unsafe extern "C" fn(u64) -> !,
    /// The executive image mapping (base = `IMAGE_BASE`, count = `IMAGE_FRAMES_COUNT`); its rights
    /// differ per host (RO / RWX / W^X). The image skeleton (pdpt/pd/image PTs/cluster PT) is
    /// always built.
    pub image_rights: Rights,
    /// Defer mapping the shared executive/runtime image until the component faults it in.
    ///
    /// This is only valid for components whose fault endpoint is actively driven by
    /// [`component_pump`] from startup onward. Notification-only components such as storage and
    /// faultless ISR helpers keep the eager path.
    pub lazy_image: bool,
    /// Map the heap PT (`HEAP_BASE`) as part of the skeleton (kmdf/win32k need it before regions).
    pub map_heap_pt: bool,
    /// Stack: base VA, frame count, and whether it needs its OWN dedicated PT (win32k's stack is
    /// at a private VA outside the image skeleton).
    pub stack_base: u64,
    pub stack_frames: u64,
    pub stack_dedicated_pt: bool,
    /// Additional regions (heap, MMIO BARs, DMA, staging buffers, arenas, shared pages, …), in
    /// map order. Mapped after the image + stack + IPC buffer.
    pub regions: &'a [Region],
    /// Caps copied into the component's CNode (PML4 always; these are optional).
    pub granted: GrantedCaps,
    /// Priority.
    pub prio: u64,
    /// Optional GS base (win32k's KPCR placeholder). `None` = leave GS unset.
    pub gs_base: Option<u64>,
    /// Component-runtime capability flags (Phase B harness). `HostCaps::default()` (all-false) is
    /// byte-identical to a pre-harness component — consumed only by [`component_pump`].
    // Future-wiring seam (Step-0 additive ABI): the pump reads `PumpChannel.caps`, built independently
    // by the win32k/FSD callers, so `spawn_component` never reads this descriptor field yet. Kept as
    // the documented descriptor→spawn_component caps path for when that wiring lands.
    #[allow(dead_code)]
    pub caps: HostCaps,
}

/// What a spawned component hands back (the caps the caller may still need).
pub(crate) struct SpawnedComponent {
    pub pml4: u64,
    pub tcb: u64,
    // Documentation-of-record: the component's CNode cap. Callers use `pml4`/`tcb`/`stack_frame_base`;
    // the CNode is returned for a future teardown/revoke path (cap reclaim on component exit).
    #[allow(dead_code)]
    pub cnode: u64,
    pub raw_cnode: u64,
    pub sched_context: u64,
    /// Shared owner-tagged bank that owns this component's mapped frame and paging caps.
    pub map_cap_bank: ComponentMapCapBank,
    /// The cap slot of the first stack frame (win32k stashes this for later remaps). Only
    /// meaningful when the stack uses `FreshZeroed`.
    pub stack_frame_base: u64,
    pub stack_frame_count: u64,
    /// Fresh IPC-buffer frame retained by the root CSpace for address-translation publication.
    pub ipc_buffer_frame: u64,
}

/// Resources for one additional TCB in an already initialized component VSpace.
pub(crate) struct SharedVspaceWorkerDescriptor {
    pub entry: unsafe extern "C" fn(u64) -> !,
    pub entry_arg: u64,
    pub pml4: u64,
    pub stack_base: u64,
    pub stack_frames: u64,
    pub ipc_buffer_va: u64,
    pub prio: u64,
    pub gs_base: Option<u64>,
    pub ensure_paging: unsafe fn(u64, u64) -> bool,
}

/// Root-owned capabilities which keep one shared-VSpace component worker alive.
#[allow(dead_code)] // All fields become active when lane teardown lands with the routing cutover.
pub(crate) struct SpawnedComponentWorker {
    /// Borrowed from the shared ingress owner, never released by physical worker teardown.
    pub endpoint: u64,
    /// Borrowed component VSpace; the worker does not own its lifetime or page tables.
    pub pml4: u64,
    pub reply_cap: u64,
    pub tcb: u64,
    pub cnode: u64,
    pub raw_cnode: u64,
    pub sched_context: u64,
    pub stack_frame_base: u64,
    pub stack_frame_count: u64,
    pub ipc_buffer_frame: u64,
    pub stack_base: u64,
    pub ipc_buffer_va: u64,
}

static COMPONENT_HANDOFF_TRACE_COUNT: AtomicU64 = AtomicU64::new(0);
const COMPONENT_HANDOFF_TRACE_CAP: u64 = 48;
static ROOT_STACK_PHYSICAL_TRACE_COUNT: AtomicU64 = AtomicU64::new(0);
static ROOT_STACK_DXG_TRACE_COUNT: AtomicU64 = AtomicU64::new(0);
static ROOT_STACK_PUMP_TRACE_COUNT: AtomicU64 = AtomicU64::new(0);
static ROOT_STACK_DXG_ARMED: AtomicBool = AtomicBool::new(false);
static MEMBER_PUMP_STACK_TRACE_COUNT: AtomicU64 = AtomicU64::new(0);

pub(crate) enum RootStackProbe {
    IngressPhysical,
    DxgWorkerChannel,
    PumpRecvFirst,
}

// Temporary bounded stack-depth evidence at nested provider handoff boundaries.
// Capture RSP at the call site so the printing frame does not hide the caller's depth.
#[inline(always)]
pub(crate) unsafe fn trace_root_stack_rsp(probe: RootStackProbe) {
    let rsp: u64;
    core::arch::asm!("mov {}, rsp", out(reg) rsp, options(nostack, nomem, preserves_flags));
    trace_root_stack_rsp_value(probe, rsp);
}

#[inline(never)]
unsafe fn trace_root_stack_rsp_value(probe: RootStackProbe, rsp: u64) {
    if matches!(probe, RootStackProbe::IngressPhysical)
        && !ROOT_STACK_DXG_ARMED.load(Ordering::Relaxed)
    {
        return;
    }
    if matches!(probe, RootStackProbe::DxgWorkerChannel) {
        ROOT_STACK_DXG_ARMED.store(true, Ordering::Relaxed);
    }
    let (stage, counter, cap): (&[u8], &AtomicU64, u64) = match probe {
        RootStackProbe::IngressPhysical =>
            (b"ingress-physical-enter", &ROOT_STACK_PHYSICAL_TRACE_COUNT, 32),
        RootStackProbe::DxgWorkerChannel =>
            (b"dxg-worker-channel", &ROOT_STACK_DXG_TRACE_COUNT, 16),
        RootStackProbe::PumpRecvFirst =>
            (b"pump-recvfirst-enter", &ROOT_STACK_PUMP_TRACE_COUNT, 256),
    };
    if counter.fetch_add(1, Ordering::Relaxed) >= cap {
        return;
    }
    crate::print_str(b"[root-stack] stage=");
    crate::print_str(stage);
    crate::print_str(b" rsp=");
    crate::print_u64(rsp);
    crate::print_str(b"\n");
}

// Capture the caller's stack pointer before the large pump frame is allocated. A member
// guard fault cannot report its caller chain, so this bounded receipt distinguishes a
// deep retained entry from repeated flat receives without changing pump ownership.
#[inline(always)]
unsafe fn trace_member_pump_rsp(site: &[u8]) {
    if !crate::executor::on_turn_member() {
        return;
    }
    let rsp: u64;
    core::arch::asm!("mov {}, rsp", out(reg) rsp, options(nostack, nomem, preserves_flags));
    trace_member_pump_rsp_value(site, rsp);
}

#[inline(never)]
unsafe fn trace_member_pump_rsp_value(site: &[u8], rsp: u64) {
    if MEMBER_PUMP_STACK_TRACE_COUNT.fetch_add(1, Ordering::Relaxed) >= 256 {
        return;
    }
    crate::print_str(b"[member-pump-stack] site/rsp=");
    crate::print_str(site);
    crate::print_str(b"/");
    crate::print_u64(rsp);
    crate::print_str(b"\n");
}
static COMPONENT_SPAWN_TRACE_COUNT: AtomicU64 = AtomicU64::new(0);
const COMPONENT_SPAWN_TRACE_CAP: u64 = 256;
static COMPONENT_ROOT_IMAGE_DEMAND_TRACE_COUNT: AtomicU64 = AtomicU64::new(0);
const COMPONENT_ROOT_IMAGE_DEMAND_TRACE_CAP: u64 = 64;

#[inline(never)]
unsafe fn trace_component_spawn_stage(stage: &[u8], a: u64, b: u64) {
    let trace = COMPONENT_SPAWN_TRACE_COUNT.fetch_add(1, Ordering::Relaxed);
    if trace >= COMPONENT_SPAWN_TRACE_CAP {
        return;
    }
    crate::print_str(b"[component-spawn] stage=");
    crate::print_str(stage);
    crate::print_str(b" a=0x");
    crate::print_hex(a as u32);
    crate::print_str(b" b=0x");
    crate::print_hex(b as u32);
    crate::print_str(b"\n");
}

#[inline(never)]
unsafe fn trace_component_handoff(stage: &[u8], tcb: u64, reply_cap: u64, detail: u64) {
    let trace = COMPONENT_HANDOFF_TRACE_COUNT.fetch_add(1, Ordering::Relaxed);
    if trace >= COMPONENT_HANDOFF_TRACE_CAP {
        return;
    }
    crate::print_str(b"[component-handoff] stage=");
    crate::print_str(stage);
    crate::print_str(b" tcb=0x");
    crate::print_hex(tcb as u32);
    crate::print_str(b" reply=0x");
    crate::print_hex(reply_cap as u32);
    crate::print_str(b" detail=");
    crate::print_u64(detail);
    crate::print_str(b"\n");
    crate::win32k_glue::trace_hosted_tcb_debug_state(stage, tcb, reply_cap);
}

#[derive(Clone, Copy, Default)]
pub(crate) struct ComponentMapCapBank {
    pub owner: u16,
    pub count: u64,
}

#[derive(Clone, Copy, Default)]
pub(crate) struct ComponentMapCapBankRelease {
    pub caps: u64,
    pub failures: u64,
}

const COMPONENT_MAP_CAP_BANK_RESERVED_SLOTS: u64 = 64;
static COMPONENT_MAP_CAP_BANK_OWNER_NEXT: AtomicU64 = AtomicU64::new(1);
static COMPONENT_MAP_CAP_ROOT_OWNER: [AtomicU16; ROOT_SLOT_TRACK_CAP] =
    [const { AtomicU16::new(0) }; ROOT_SLOT_TRACK_CAP];
static COMPONENT_MAP_RELEASE_DENIAL_TRACES: AtomicU64 = AtomicU64::new(0);
const COMPONENT_MAP_RELEASE_DENIAL_TRACE_LIMIT: u64 = 8;

#[inline]
fn component_heap_pt_count(frames: u64) -> u64 {
    frames.div_ceil(512).max(1)
}

fn component_allocator_heap_frames(d: &ComponentDescriptor) -> u64 {
    let mut frames = 0u64;
    for region in d.regions {
        if region.base_va != allocator::HEAP_BASE as u64 || region.count == 0 {
            continue;
        }
        assert_eq!(
            frames, 0,
            "component declares multiple allocator heap regions"
        );
        frames = region.count;
    }
    assert!(frames <= allocator::COMPONENT_HEAP_MAX_FRAMES);
    assert_eq!(d.map_heap_pt, frames != 0);
    frames
}

#[inline]
fn component_descriptor_map_cap_count(d: &ComponentDescriptor, img_count: u64) -> u64 {
    let image_skeleton_caps = 2 + component_heap_pt_count(img_count) + 1;
    let heap_frames = component_allocator_heap_frames(d);
    let heap_caps = if heap_frames != 0 {
        component_heap_pt_count(heap_frames)
    } else {
        0
    };
    let stack_pt_caps = u64::from(d.stack_dedicated_pt);
    let region_caps = d.regions.iter().fold(0u64, |acc, r| {
        acc.saturating_add(r.pts).saturating_add(r.count)
    });
    image_skeleton_caps
        .saturating_add(img_count)
        .saturating_add(heap_caps)
        .saturating_add(stack_pt_caps)
        .saturating_add(1)
        .saturating_add(region_caps)
        .saturating_add(COMPONENT_MAP_CAP_BANK_RESERVED_SLOTS)
}

#[inline(never)]
unsafe fn component_spawn_fail(stage: &[u8], subject: u64, error: u64) -> ! {
    print_str(b"[component-spawn] ");
    print_str(stage);
    print_str(b" failed subject=0x");
    print_hex((subject >> 32) as u32);
    print_hex(subject as u32);
    print_str(b" error=");
    print_u64(error);
    print_str(b"\n");
    park()
}

#[inline(always)]
unsafe fn component_expect(stage: &[u8], subject: u64, error: u64) {
    if error != 0 {
        component_spawn_fail(stage, subject, error);
    }
}

#[inline(always)]
unsafe fn component_alloc_slot(stage: &[u8]) -> u64 {
    match try_alloc_slot() {
        Some(slot) => slot,
        None => component_spawn_fail(stage, 0, 4),
    }
}

#[inline(always)]
unsafe fn component_retype(stage: &[u8], obj: u64, bits: u32, dest: u64) {
    let error = untyped_retype_r(CAP_INIT_UNTYPED, obj, bits, 1, dest);
    component_expect(stage, dest, error);
}

#[inline(always)]
unsafe fn component_copy(stage: &[u8], source: u64) -> u64 {
    let (cap, error) = copy_cap_r(source);
    if error != 0 {
        component_spawn_fail(stage, source, error);
    }
    cap
}

unsafe fn component_alloc_frame_run(stage: &[u8], count: u64) -> u64 {
    let Some(base) = try_alloc_slot_run(count) else {
        component_spawn_fail(stage, count, 4);
    };
    let mut done = 0u64;
    while done < count {
        let remaining = count - done;
        let batch = remaining.min(SEL4_RETYPE_FAN_OUT_LIMIT);
        let slot = base + done;
        let error = untyped_retype_r(
            CAP_INIT_UNTYPED,
            OBJ_X86_4K_PAGE,
            PAGING_BITS,
            batch as u32,
            slot,
        );
        if error != 0 {
            let mut j = 0u64;
            while j < done {
                let _ = cnode_delete_recycle_r(base + j);
                j += 1;
            }
            while j < count {
                recycle_deleted_root_slot(base + j);
                j += 1;
            }
            component_spawn_fail(stage, slot, error);
        }
        done += batch;
    }
    base
}

unsafe fn component_map_cap_bank_create(count: u64) -> ComponentMapCapBank {
    if count > ROOT_SLOT_TRACK_CAP as u64 {
        component_spawn_fail(b"component-bank-capacity", count, 4);
    }
    let owner = COMPONENT_MAP_CAP_BANK_OWNER_NEXT.fetch_add(1, Ordering::Relaxed);
    if owner == 0 || owner > u16::MAX as u64 {
        component_spawn_fail(b"component-bank-owner", count, owner);
    }
    ComponentMapCapBank {
        owner: owner as u16,
        count: 0,
    }
}

pub(crate) unsafe fn component_map_cap_bank_store(bank: &mut ComponentMapCapBank, root_cap: u64) {
    if bank.owner == 0 {
        component_spawn_fail(b"component-bank-owner", root_cap, 0);
    }
    let Some(owner_slot) = root_slot_index(root_cap) else {
        component_spawn_fail(b"component-bank-root-slot", root_cap, bank.count);
    };
    if COMPONENT_MAP_CAP_ROOT_OWNER[owner_slot].swap(bank.owner, Ordering::Relaxed) != 0 {
        component_spawn_fail(b"component-bank-owner-slot", root_cap, owner_slot as u64);
    }
    bank.count += 1;
}

pub(crate) unsafe fn component_map_cap_bank_tag(owner: u16, root_cap: u64) -> bool {
    if owner == 0 {
        return false;
    }
    let Some(owner_slot) = root_slot_index(root_cap) else {
        return false;
    };
    COMPONENT_MAP_CAP_ROOT_OWNER[owner_slot].swap(owner, Ordering::Relaxed) == 0
}

/// Retire one demand-mapped leaf without leaving its owner tag on a recycled root slot.
/// A failed unmap or delete leaves the cap tagged for bank teardown and must quarantine its VA.
unsafe fn trace_component_page_release_denial(stage: u64, root_cap: u64,
    owner: u16, observed: u16, error: u64)
{
    if COMPONENT_MAP_RELEASE_DENIAL_TRACES.fetch_add(1, Ordering::Relaxed)
        >= COMPONENT_MAP_RELEASE_DENIAL_TRACE_LIMIT
    { return; }
    print_str(b"[component-bank] page release denied stage="); print_u64(stage);
    print_str(b" cap="); crate::print_hex_u64(root_cap);
    print_str(b" owner="); print_u64(owner as u64);
    print_str(b" observed="); print_u64(observed as u64);
    print_str(b" error="); print_u64(error);
    print_str(b"\n");
}

pub(crate) unsafe fn component_map_cap_bank_release_page(owner: u16, root_cap: u64) -> bool {
    let Some(owner_slot) = root_slot_index(root_cap) else {
        trace_component_page_release_denial(1, root_cap, owner, 0, 0);
        return false;
    };
    let observed = COMPONENT_MAP_CAP_ROOT_OWNER[owner_slot].load(Ordering::Acquire);
    if owner == 0 || observed != owner {
        trace_component_page_release_denial(2, root_cap, owner, observed, 0);
        return false;
    }
    let error = crate::page_unmap_r(root_cap);
    if error != 0 {
        trace_component_page_release_denial(3, root_cap, owner, observed, error);
        return false;
    }
    let error = crate::cnode_delete_r(root_cap);
    if error != 0 {
        trace_component_page_release_denial(4, root_cap, owner, observed, error);
        return false;
    }
    if COMPONENT_MAP_CAP_ROOT_OWNER[owner_slot]
        .compare_exchange(owner, 0, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        // The deleted slot is deliberately retained, never recycled under a foreign owner tag.
        trace_component_page_release_denial(5, root_cap, owner,
            COMPONENT_MAP_CAP_ROOT_OWNER[owner_slot].load(Ordering::Acquire), 0);
        return false;
    }
    crate::recycle_deleted_root_slot(root_cap);
    true
}

pub(crate) unsafe fn release_component_map_cap_bank(
    bank: ComponentMapCapBank,
) -> ComponentMapCapBankRelease {
    if !crate::component_heap::release_bank(bank.owner) {
        return ComponentMapCapBankRelease { caps: 0, failures: 1 };
    }
    if bank.owner == 0 || bank.count == 0 {
        return ComponentMapCapBankRelease::default();
    }
    let mut released = 0u64;
    let mut failures = 0u64;
    let start = ROOT_CSPACE_START.load(Ordering::Relaxed);
    let scan_limit = NEXT_SLOT
        .load(Ordering::Relaxed)
        .saturating_sub(start)
        .min(ROOT_SLOT_TRACK_CAP as u64);
    let mut owner_slot = 0usize;
    while owner_slot < scan_limit as usize {
        if COMPONENT_MAP_CAP_ROOT_OWNER[owner_slot].load(Ordering::Relaxed) == bank.owner {
            let root_cap = start + owner_slot as u64;
            if cnode_delete_recycle_r(root_cap) == 0 {
                COMPONENT_MAP_CAP_ROOT_OWNER[owner_slot].store(0, Ordering::Relaxed);
                released += 1;
            } else {
                failures += 1;
            }
        }
        owner_slot += 1;
    }
    if released != bank.count {
        failures = failures.saturating_add(bank.count.saturating_sub(released));
    }
    if failures == 0 { crate::component_heap::bank_released(bank.owner); }
    ComponentMapCapBankRelease {
        caps: released,
        failures,
    }
}

unsafe fn component_map_paging_cap(
    bank: &mut ComponentMapCapBank,
    stage: &[u8],
    object_type: u64,
    map_label: u64,
    va: u64,
    pml4: u64,
) {
    let cap = component_alloc_slot(stage);
    component_retype(stage, object_type, PAGING_BITS, cap);
    let error = paging_struct_map_r(cap, map_label, va, pml4);
    component_expect(stage, va, error);
    component_map_cap_bank_store(bank, cap);
}

unsafe fn component_map_cluster_pt(pml4: u64, bank: &mut ComponentMapCapBank) {
    component_map_paging_cap(
        bank,
        b"cluster-pt-map",
        OBJ_X86_PAGE_TABLE,
        LBL_X86_PAGE_TABLE_MAP,
        WORK_CLUSTER_BASE,
        pml4,
    );
}

unsafe fn component_map_heap_pts(pml4: u64, frames: u64, bank: &mut ComponentMapCapBank) {
    let windows = component_heap_pt_count(frames);
    let mut window = 0u64;
    while window < windows {
        component_map_paging_cap(
            bank,
            b"heap-pt-map",
            OBJ_X86_PAGE_TABLE,
            LBL_X86_PAGE_TABLE_MAP,
            allocator::HEAP_BASE as u64 + window * 0x20_0000,
            pml4,
        );
        window += 1;
    }
}

unsafe fn component_map_image_skeleton(pml4: u64, img_count: u64, bank: &mut ComponentMapCapBank) {
    component_map_paging_cap(
        bank,
        b"image-pdpt-map",
        OBJ_X86_PDPT,
        LBL_X86_PDPT_MAP,
        IMAGE_BASE,
        pml4,
    );
    component_map_paging_cap(
        bank,
        b"image-pd-map",
        OBJ_X86_PAGE_DIRECTORY,
        LBL_X86_PAGE_DIRECTORY_MAP,
        IMAGE_BASE,
        pml4,
    );
    let npt = component_heap_pt_count(img_count);
    let mut k = 0u64;
    while k < npt {
        component_map_paging_cap(
            bank,
            b"image-pt-map",
            OBJ_X86_PAGE_TABLE,
            LBL_X86_PAGE_TABLE_MAP,
            IMAGE_BASE + k * 0x20_0000,
            pml4,
        );
        k += 1;
    }
    component_map_cluster_pt(pml4, bank);
}

/// THE generic mechanism: build a fresh VSpace + CSpace + TCB for an isolated component from a
/// declarative [`ComponentDescriptor`], granting exactly the frames/VAs/rights/caps it names, and
/// resume it. This is the seL4 dance written ONCE; every `spawn_*` below is a descriptor-builder.
pub(crate) unsafe fn spawn_component(d: &ComponentDescriptor) -> SpawnedComponent {
    spawn_component_inner(d, true)
}

/// Build a component completely but leave its TCB suspended so the owner can publish derived
/// mapping metadata before any component instruction executes.
pub(crate) unsafe fn spawn_component_suspended(d: &ComponentDescriptor) -> SpawnedComponent {
    spawn_component_inner(d, false)
}

pub(crate) unsafe fn resume_spawned_component(component: &SpawnedComponent) -> u64 {
    trace_component_spawn_stage(b"resume-begin", component.tcb, component.sched_context);
    let error = tcb_resume_r(component.tcb);
    trace_component_spawn_stage(b"resume-end", component.tcb, error);
    trace_component_handoff(b"component-resume", component.tcb, 0, error);
    error
}

pub(crate) unsafe fn resume_spawned_component_worker(tcb: u64, sched_context: u64) -> u64 {
    trace_component_spawn_stage(b"worker-resume-begin", tcb, sched_context);
    let error = tcb_resume_r(tcb);
    trace_component_spawn_stage(b"worker-resume-end", tcb, error);
    error
}

/// Prepare a stopped worker with an empty CT_FAULT slot and a null TCB fault handler.
/// The ingress owner must outlive the worker. Export the exact badged child cap and acknowledge
/// a subsequent TCBSetSpace before startup; copying CT_FAULT alone does not arm fault delivery.
pub(crate) unsafe fn spawn_shared_component_worker_suspended(
    d: &SharedVspaceWorkerDescriptor,
    endpoint: u64,
) -> SpawnedComponentWorker {
    if endpoint == 0 {
        component_spawn_fail(b"worker-shared-endpoint", endpoint, 1);
    }
    if d.pml4 == 0 || d.stack_frames == 0 || d.stack_base == 0 || d.ipc_buffer_va == 0 {
        print_str(b"[component-spawn] invalid shared-VSpace worker descriptor\n");
        park();
    }

    let stack_frame_base = component_alloc_frame_run(b"worker-stack-frame-run", d.stack_frames);
    let mut index = 0u64;
    while index < d.stack_frames {
        let va = d.stack_base + index * 0x1000;
        if !(d.ensure_paging)(va, d.pml4) {
            print_str(b"[component-spawn] worker stack paging failed\n");
            park();
        }
        let error = page_map_r(stack_frame_base + index, va, RW_NX, d.pml4);
        component_expect(b"worker-stack-map", va, error);
        index += 1;
    }

    if !(d.ensure_paging)(d.ipc_buffer_va, d.pml4) {
        print_str(b"[component-spawn] worker IPC paging failed\n");
        park();
    }
    let ipc_buffer_frame = component_alloc_slot(b"worker-ipc-slot");
    component_retype(
        b"worker-ipc-retype",
        OBJ_X86_4K_PAGE,
        PAGING_BITS,
        ipc_buffer_frame,
    );
    component_expect(
        b"worker-ipc-map",
        d.ipc_buffer_va,
        page_map_r(ipc_buffer_frame, d.ipc_buffer_va, RW_NX, d.pml4),
    );

    let raw_cnode = component_alloc_slot(b"worker-cnode-raw-slot");
    component_retype(b"worker-cnode-raw-retype", OBJ_CNODE, CN_RADIX, raw_cnode);
    let cnode = component_alloc_slot(b"worker-cnode-slot");
    component_expect(
        b"worker-cnode-mint",
        raw_cnode,
        cnode_mint_r(CAP_INIT_THREAD_CNODE, cnode, raw_cnode, CN_GUARD_BADGE),
    );
    component_expect(
        b"worker-cnode-pml4-copy",
        d.pml4,
        cnode_copy_at_r(cnode, CT_PML4, d.pml4),
    );
    let tcb = component_alloc_slot(b"worker-tcb-slot");
    component_retype(b"worker-tcb-retype", OBJ_TCB, 0, tcb);
    component_expect(
        b"worker-tcb-set-space",
        tcb,
        tcb_set_space_r(
            tcb,
            0,
            cnode,
            d.pml4,
        ),
    );
    component_expect(
        b"worker-tcb-set-ipcbuf",
        tcb,
        tcb_set_ipc_buffer_r(tcb, d.ipc_buffer_va, ipc_buffer_frame),
    );
    // A resumed TCB jumps to a function entry without a CALL. Supply the absent return slot so
    // its SysV/Win64 prologue sees the required entry RSP mod 16 == 8.
    let stack_top = d.stack_base + d.stack_frames * 0x1000 - 8;
    component_expect(
        b"worker-tcb-write-registers",
        tcb,
        tcb_write_registers_r(tcb, d.entry as u64, stack_top, d.entry_arg),
    );
    component_expect(b"worker-tcb-set-priority", tcb, tcb_set_priority_r(tcb, d.prio));
    if let Some(gs_base) = d.gs_base {
        component_expect(b"worker-tcb-set-gs-base", tcb, tcb_set_gs_base_r(tcb, gs_base));
    }
    let sched_context = match attach_sched_context(tcb) {
        Ok(sched_context) => sched_context,
        Err(error) => {
            print_str(b"[component-spawn] worker scheduling-context attach failed error=");
            print_u64(error);
            print_str(b"\n");
            park();
        }
    };

    let reply_cap = shared_ingress::owner::runtime::allocate_reply(tcb)
        .expect("worker initial Reply must remain owned by shared ingress");
    SpawnedComponentWorker {
        endpoint,
        pml4: d.pml4,
        reply_cap,
        tcb,
        cnode,
        raw_cnode,
        sched_context,
        stack_frame_base,
        stack_frame_count: d.stack_frames,
        ipc_buffer_frame,
        stack_base: d.stack_base,
        ipc_buffer_va: d.ipc_buffer_va,
    }
}

unsafe fn spawn_component_inner(d: &ComponentDescriptor, resume: bool) -> SpawnedComponent {
    for (index, region) in d.regions.iter().enumerate() {
        if let FrameSource::DemandZeroed { initial_frames } = region.source {
            assert_eq!(region.base_va, allocator::HEAP_BASE as u64);
            assert!(initial_frames != 0 && initial_frames <= region.count && region.count <= allocator::COMPONENT_HEAP_MAX_FRAMES);
            assert_eq!(region.pts, 0, "heap page tables belong to the generic skeleton");
            assert!(matches!(region.rights, Rights::Uniform(rights) if rights == RW_NX));
            let end = region.base_va.checked_add(region.count.checked_mul(0x1000).expect("heap extent")).expect("heap end");
            for (other_index, other) in d.regions.iter().enumerate() {
                if other_index == index { continue; }
                let frames = other.count.max(other.pts.checked_mul(512).expect("region page tables"));
                if frames == 0 { continue; }
                let other_end = other.base_va.checked_add(frames.checked_mul(0x1000).expect("region extent")).expect("region end");
                assert!(other_end <= region.base_va || other.base_va >= end, "component heap overlaps another region");
            }
        }
    }
    let img_start = IMAGE_FRAMES_START.load(Ordering::Relaxed);
    let img_count = IMAGE_FRAMES_COUNT.load(Ordering::Relaxed);
    let heap_frames = component_allocator_heap_frames(d);
    trace_component_spawn_stage(b"enter", d.entry as u64, img_count);
    let mut map_cap_bank =
        component_map_cap_bank_create(component_descriptor_map_cap_count(d, img_count));
    let pml4 = component_alloc_slot(b"pml4-slot");
    component_retype(b"pml4-retype", OBJ_X86_PML4, PAGING_BITS, pml4);
    require_vspace_asid(pml4, b"isolated-component");
    component_map_image_skeleton(pml4, img_count, &mut map_cap_bank);
    if heap_frames != 0 {
        component_map_heap_pts(pml4, heap_frames, &mut map_cap_bank);
    }
    trace_component_spawn_stage(b"vspace-ready", pml4, map_cap_bank.count);
    if d.lazy_image {
        trace_component_spawn_stage(b"image-lazy", img_count, map_cap_bank.count);
    } else {
        // Executive image frames.
        for i in 0..img_count {
            if i < 16 || (i & 0x3f) == 0 {
                trace_component_spawn_stage(b"image-loop", i, map_cap_bank.count);
            }
            let va = IMAGE_BASE + i * 0x1000;
            let cp = component_copy(b"image-copy", img_start + i);
            let error = page_map_r(cp, va, rights_at(d.image_rights, i), pml4);
            component_expect(b"image-map", va, error);
            component_map_cap_bank_store(&mut map_cap_bank, cp);
            if i < 16 || (i & 0x3f) == 0 {
                trace_component_spawn_stage(b"image-step", i, map_cap_bank.count);
            }
        }
        trace_component_spawn_stage(b"image-mapped", img_count, map_cap_bank.count);
    }
    // Stack.
    if d.stack_dedicated_pt {
        component_map_paging_cap(
            &mut map_cap_bank,
            b"stack-pt-map",
            OBJ_X86_PAGE_TABLE,
            LBL_X86_PAGE_TABLE_MAP,
            d.stack_base,
            pml4,
        );
    }
    let stack_frame_base = if d.stack_frames == 0 {
        0
    } else {
        component_alloc_frame_run(b"stack-frame-run", d.stack_frames)
    };
    for i in 0..d.stack_frames {
        let f = stack_frame_base + i;
        let va = d.stack_base + i * 0x1000;
        let error = page_map_r(f, va, RW_NX, pml4);
        component_expect(b"stack-frame-map", va, error);
    }
    trace_component_spawn_stage(b"stack-mapped", stack_frame_base, d.stack_frames);
    // IPC buffer (always a fresh page at IPCBUF_VADDR).
    let ipcbuf = component_alloc_slot(b"ipcbuf-slot");
    component_retype(b"ipcbuf-retype", OBJ_X86_4K_PAGE, PAGING_BITS, ipcbuf);
    let error = page_map_r(ipcbuf, IPCBUF_VADDR, RW_NX, pml4);
    component_expect(b"ipcbuf-map", IPCBUF_VADDR, error);
    trace_component_spawn_stage(b"ipcbuf-mapped", ipcbuf, IPCBUF_VADDR);
    // Additional regions.
    trace_component_spawn_stage(b"regions-begin", d.regions.len() as u64, map_cap_bank.count);
    for r in d.regions {
        map_region(pml4, r, &mut map_cap_bank);
    }
    trace_component_spawn_stage(b"regions-end", d.regions.len() as u64, map_cap_bank.count);
    // CSpace: a guarded CNode holding PML4 + the granted caps.
    let raw = component_alloc_slot(b"cnode-raw-slot");
    component_retype(b"cnode-raw-retype", OBJ_CNODE, CN_RADIX, raw);
    let cnode = component_alloc_slot(b"cnode-slot");
    let error = cnode_mint_r(CAP_INIT_THREAD_CNODE, cnode, raw, CN_GUARD_BADGE);
    component_expect(b"cnode-mint", raw, error);
    let error = cnode_copy_at_r(cnode, CT_PML4, pml4);
    component_expect(b"cnode-pml4-copy", pml4, error);
    if let Some(c) = d.granted.result_ntfn {
        let error = cnode_copy_at_r(cnode, CT_RESULT_NTFN, c);
        component_expect(b"cnode-result-copy", c, error);
    }
    if let Some(c) = d.granted.fault_ep {
        let error = cnode_copy_at_r(cnode, CT_FAULT, c);
        component_expect(b"cnode-fault-copy", c, error);
    }
    trace_component_spawn_stage(b"cspace-ready", cnode, raw);
    // TCB.
    let tcb = component_alloc_slot(b"tcb-slot");
    component_retype(b"tcb-retype", OBJ_TCB, 0, tcb);
    // The fault-handler cap slot in the new CSpace is CT_FAULT when a fault EP was granted, else 0.
    let fault_slot = if d.granted.fault_ep.is_some() {
        CT_FAULT
    } else {
        0
    };
    let error = tcb_set_space_r(tcb, fault_slot, cnode, pml4);
    component_expect(b"tcb-set-space", tcb, error);
    let error = tcb_set_ipc_buffer_r(tcb, IPCBUF_VADDR, ipcbuf);
    component_expect(b"tcb-set-ipcbuf", tcb, error);
    component_map_cap_bank_store(&mut map_cap_bank, ipcbuf);
    let stack_top = d.stack_base + d.stack_frames * 0x1000 - 8;
    for region in d.regions {
        crate::component_heap::stage(tcb, pml4, map_cap_bank.owner, region);
    }
    let error = tcb_write_registers_r(tcb, d.entry as u64, stack_top, heap_frames);
    component_expect(b"tcb-write-registers", tcb, error);
    component_expect(b"tcb-set-priority", tcb, tcb_set_priority_r(tcb, d.prio));
    if let Some(gs) = d.gs_base {
        component_expect(b"tcb-set-gs-base", tcb, tcb_set_gs_base_r(tcb, gs));
    }
    trace_component_spawn_stage(b"tcb-ready", tcb, d.prio);
    let sched_context = match attach_sched_context(tcb) {
        Ok(sc) => sc,
        Err(e_sc) => {
            print_str(b"[thread-life] component SC attach failed tcb=0x");
            print_hex(tcb as u32);
            print_str(b" error=");
            print_u64(e_sc);
            print_str(b"\n");
            park();
        }
    };
    trace_component_spawn_stage(b"sc-attached", tcb, sched_context);
    let component = SpawnedComponent {
        pml4,
        tcb,
        cnode,
        raw_cnode: raw,
        sched_context,
        map_cap_bank,
        stack_frame_base,
        stack_frame_count: d.stack_frames,
        ipc_buffer_frame: ipcbuf,
    };
    if resume {
        let error = resume_spawned_component(&component);
        component_expect(b"tcb-resume", tcb, error);
    }
    component
}

/// Resolve the rights for frame `i` of a region/image.
#[inline]
fn rights_at(r: Rights, i: u64) -> u64 {
    match r {
        Rights::Uniform(v) => v,
        Rights::PerFrame(s) => s.get(i as usize).copied().unwrap_or(RW_NX),
    }
}

/// Map one [`Region`] into `pml4`: optionally build dedicated PTs (one per 2 MiB), then map each
/// frame from its source with its rights.
unsafe fn map_region(pml4: u64, r: &Region, bank: &mut ComponentMapCapBank) {
    for p in 0..r.pts {
        let va = r.base_va + p * 0x20_0000;
        component_map_paging_cap(
            bank,
            b"region-pt-map",
            OBJ_X86_PAGE_TABLE,
            LBL_X86_PAGE_TABLE_MAP,
            va,
            pml4,
        );
    }
    let mapped_count = match r.source {
        FrameSource::DemandZeroed { initial_frames } => {
            assert!(initial_frames != 0 && initial_frames <= r.count);
            initial_frames
        }
        _ => r.count,
    };
    let fresh_base = if matches!(r.source, FrameSource::FreshZeroed | FrameSource::DemandZeroed { .. }) && mapped_count != 0 {
        component_alloc_frame_run(b"region-frame-run", mapped_count)
    } else {
        0
    };
    for i in 0..mapped_count {
        let cap = match r.source {
            FrameSource::FreshZeroed | FrameSource::DemandZeroed { .. } => fresh_base + i,
            FrameSource::Alias(base) => component_copy(b"region-alias-copy", base + i),
            FrameSource::AliasList(frames) => match frames.get(i as usize).copied() {
                Some(frame) => component_copy(b"region-list-copy", frame),
                None => {
                    print_str(b"[component-spawn] image cap list too short have=");
                    print_u64(frames.len() as u64);
                    print_str(b" need=");
                    print_u64(r.count);
                    print_str(b"\n");
                    park();
                }
            },
        };
        let va = r.base_va + i * 0x1000;
        let error = page_map_r(cap, va, rights_at(r.rights, i), pml4);
        component_expect(b"region-map", va, error);
        component_map_cap_bank_store(bank, cap);
    }
}

/// Spawn an isolated **storage** host: an RO-image component granted ONLY the AHCI BAR + a
/// DMA frame + a small shared metadata/data run, so it drives the disk entirely from its own VSpace. The
/// executive (Tier-1 broker) has already enabled Bus Master; the host gets no PCI-config
/// access. `shared` carries `dma_paddr` in (@0), the storage verdict out, and the generated
/// hive on page 1.
pub(crate) unsafe fn spawn_storage_host(
    entry: unsafe extern "C" fn(u64) -> !,
    result_cap: u64,
    fault_ep: u64,
    prio: u64,
    ahci_bar_frame: u64,
    dma_frame: u64,
    shared_start: u64,
    filebuf_start: u64,
    srvbuf_start: u64,
    win32buf_start: u64,
    nls_ansi_start: u64,
    nls_oem_start: u64,
    nls_case_start: u64,
    hivebuf_start: u64,
    win32kbuf_start: u64,
    winlogonbuf_start: u64,
) -> SpawnedComponent {
    // Granted device resources + staging buffers, in the EXACT map order of the old spawner.
    // Component heap, then device resources (cluster PT window, no dedicated PT): AHCI BAR, DMA
    // frame, shared run. Then the staging buffers, each with its own dedicated PT(s). NLS +
    // SYSTEM-hive share one input page table with each other.
    let mut regions: [Region; 32] = [Region {
        source: FrameSource::Alias(0),
        base_va: 0,
        count: 0,
        rights: Rights::Uniform(RW_NX),
        pts: 0,
    }; 32];
    let mut n = 0usize;
    regions[n] = Region {
        source: FrameSource::FreshZeroed,
        base_va: allocator::HEAP_BASE as u64,
        count: allocator::DEFAULT_SERVICE_HEAP_FRAMES,
        rights: Rights::Uniform(RW_NX),
        pts: 0,
    };
    n += 1;
    regions[n] = Region {
        source: FrameSource::Alias(ahci_bar_frame),
        base_va: AHCI_VADDR,
        count: 1,
        rights: Rights::Uniform(RW_NX),
        pts: 0,
    };
    n += 1;
    regions[n] = Region {
        source: FrameSource::Alias(dma_frame),
        base_va: AHCI_DMA_VADDR,
        count: AHCI_BOOT_DMA_PAGES,
        rights: Rights::Uniform(RW_NX),
        pts: 0,
    };
    n += 1;
    regions[n] = Region {
        source: FrameSource::Alias(shared_start),
        base_va: STORAGE_SHARED_VADDR,
        count: STORAGE_SHARED_FRAMES,
        rights: Rights::Uniform(RW_NX),
        pts: 0,
    };
    n += 1;
    // FILEBUF (own PT), SRVBUF (own PT).
    regions[n] = Region {
        source: FrameSource::Alias(filebuf_start),
        base_va: FILEBUF_VADDR,
        count: FILEBUF_FRAMES,
        rights: Rights::Uniform(RW_NX),
        pts: 1,
    };
    n += 1;
    regions[n] = Region {
        source: FrameSource::Alias(srvbuf_start),
        base_va: SRVBUF_VADDR,
        count: SRVBUF_FRAMES,
        rights: Rights::Uniform(RW_NX),
        pts: 1,
    };
    n += 1;
    // WIN32BUF (4 PTs), WIN32KBUF (2 PTs).
    regions[n] = Region {
        source: FrameSource::Alias(win32buf_start),
        base_va: WIN32BUF_VADDR,
        count: WIN32BUF_FRAMES,
        rights: Rights::Uniform(RW_NX),
        pts: 4,
    };
    n += 1;
    regions[n] = Region {
        source: FrameSource::Alias(win32kbuf_start),
        base_va: WIN32KBUF_VADDR,
        count: WIN32KBUF_FRAMES,
        rights: Rights::Uniform(RW_NX),
        pts: 2,
    };
    n += 1;
    // WINLOGONBUF (own PT).
    regions[n] = Region {
        source: FrameSource::Alias(winlogonbuf_start),
        base_va: WINLOGONBUF_VADDR,
        count: WINLOGONBUF_FRAMES,
        rights: Rights::Uniform(RW_NX),
        pts: 1,
    };
    n += 1;
    // Font staging buffer (one PT).
    for (start, vaddr, frames) in [(
        FONTBUF_START.load(Ordering::Relaxed),
        win32k_subsystem::FONTBUF_VADDR,
        win32k_subsystem::FONTBUF_FRAMES,
    )] {
        regions[n] = Region {
            source: FrameSource::Alias(start),
            base_va: vaddr,
            count: frames,
            rights: Rights::Uniform(RW_NX),
            pts: 1,
        };
        n += 1;
    }
    // NLS and the small hives share one page table; the first descriptor creates it.
    for (index, (start, vaddr, frames)) in [
        (nls_ansi_start, NLS_ANSI_VADDR, NLS_ANSI_FRAMES),
        (nls_oem_start, NLS_OEM_VADDR, NLS_OEM_FRAMES),
        (nls_case_start, NLS_CASE_VADDR, NLS_CASE_FRAMES),
        (
            SECHIVEBUF_START.load(Ordering::Relaxed),
            SECHIVEBUF_VADDR,
            SECHIVEBUF_FRAMES,
        ),
        (
            SAMHIVEBUF_START.load(Ordering::Relaxed),
            SAMHIVEBUF_VADDR,
            SAMHIVEBUF_FRAMES,
        ),
        (
            DEFHIVEBUF_START.load(Ordering::Relaxed),
            DEFHIVEBUF_VADDR,
            DEFHIVEBUF_FRAMES,
        ),
    ]
    .into_iter()
    .enumerate()
    {
        regions[n] = Region {
            source: FrameSource::Alias(start),
            base_va: vaddr,
            count: frames,
            rights: Rights::Uniform(RW_NX),
            pts: u64::from(index == 0),
        };
        n += 1;
    }
    regions[n] = Region {
        source: FrameSource::Alias(hivebuf_start),
        base_va: HIVEBUF_VADDR,
        count: HIVEBUF_FRAMES,
        rights: Rights::Uniform(RW_NX),
        pts: 1,
    };
    n += 1;
    // The SOFTWARE hive buffer (471040 B) — its own 2 MiB window + dedicated PT, mirroring the
    // executive-side mapping (it does not fit in the shared 0xA0-0xC0 input page table).
    regions[n] = Region {
        source: FrameSource::Alias(SWHIVEBUF_START.load(Ordering::Relaxed)),
        base_va: SWHIVEBUF_VADDR,
        count: SWHIVEBUF_FRAMES,
        rights: Rights::Uniform(RW_NX),
        pts: 1,
    };
    n += 1;
    let d = ComponentDescriptor {
        entry,
        image_rights: Rights::Uniform(2), // RO — the storage path writes no statics
        lazy_image: false,
        map_heap_pt: true,
        stack_base: STACK_BASE,
        stack_frames: STACK_FRAMES,
        stack_dedicated_pt: false,
        regions: &regions[..n],
        granted: GrantedCaps {
            result_ntfn: Some(result_cap),
            fault_ep: Some(fault_ep),
        },
        prio,
        gs_base: None,
        caps: HostCaps::default(),
    };
    spawn_component(&d)
}

// =============================================================================================
// The unified component-runtime harness (Phase B): `component_pump` (executive-side) +
// `component_main` (component-side). STEP 0 defines them; they are wired to nothing yet. The FSD
// migrates onto them in Steps 1/2; win32k (which adds the flag-gated branches marked below) LAST.
// See `docs/component-harness.md` §2.4-2.5.
// =============================================================================================

/// ★ What a pump does FIRST — the `Call`-transport successor of the deleted `wake_first` flag
/// (`docs/transport-migration.md` §3.3).
///
/// `wake_first` had to encode "is the component parked at a recv, or is it a blocked sender?" — a
/// question that only exists because the hand-rolled transport is an unpaired Send/Recv. Under the
/// `Call` transport the question becomes a statement about the reply object:
///
/// * [`InitialAction::ReplyRequest`] — the component is blocked in a `Call` bound to this channel's
///   reply object, so the pump acknowledges that Call before receiving the next component message.
/// * [`InitialAction::RecvFirst`] — the component is not yet blocked in a dispatch `Call` (it is
///   mid-DriverEntry: either blocked in a fault Call or about to issue its ready Call), so the pump
///   starts by RECEIVING.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum InitialAction {
    ReplyRequest,
    RecvFirst,
}

/// The executive-side channel to one Family-A dispatch server. Carries the fault/dispatch EP, the
/// component VSpace (for demand-map), the in-image wall bounds, the shared frame base, the DONE
/// label, the component's MCS reply object and the per-server demand budget. `client_pi`/`caps`
/// gate win32k's specifics; for the FSD they are 0/all-false and the pump degenerates to today's
/// `npfs_dispatch_irp`/`load_driver` inner loop EXACTLY.
#[derive(Clone, Copy)]
pub(crate) struct PumpChannel {
    /// Exact generational ingress authority captured from the retained physical owner.
    pub ingress_route: Option<nt_component_suspension::peer_registry::PeerRoute>,
    /// Captured physical address-space lifetime. Driver broker routing requires this exact domain;
    /// logical dependent-driver attribution never substitutes for it. Win32k uses its lane owner.
    pub physical_domain: Option<nt_io_manager::HostedDomainIdentity>,
    /// Dispatch + fault channel (the `CT_FAULT` peer cap for this component).
    pub fault_ep: u64,
    /// Component VSpace root, for demand-mapping its page faults.
    pub pml4: u64,
    /// In-image wall bounds: a fault whose address lands inside `[code_va, code_va+image_frames*0x1000)`
    /// is a real code-page fault (a wall), not a benign demand page. `image_frames == 0` disables the
    /// in-image wall (the per-IRP loop shape, which only walls on the low-address guard).
    pub code_va: u64,
    pub image_frames: u64,
    /// Executive-side alias for the component image bytes. This differs from [`Self::code_va`] for
    /// multi-instance hosted drivers, because every component runs at `FSD_CODE_VA` in its own VSpace
    /// while the executive maps each loaded image at a unique alias.
    pub exec_code_va: u64,
    /// Rights used when demand-mapping the shared executive/runtime image at [`crate::IMAGE_BASE`].
    pub root_image_rights: u64,
    /// Component map-cap bank owner used to tag root-image demand-map caps for teardown.
    pub root_image_map_owner: u16,
    /// The `SH_*` shared-frame base for this component.
    pub shared_va: u64,
    /// The DONE / ready label the server Sends when it re-parks (0x771 FSD / 0x770 win32k).
    pub dispatch_label: u64,
    /// Max benign demand-pages to satisfy before walling (FSD init-loop = 512, per-IRP loop = 256).
    pub demand_cap: u64,
    /// Emit `[svc] fault #N ...` trace lines for the first 40 faults (init-loop observability).
    pub trace_faults: bool,
    /// What the pump does FIRST (see [`InitialAction`]): ANSWER the component's outstanding dispatch
    /// `Call` with the request, or (mid-DriverEntry) start by RECEIVING.
    pub initial: InitialAction,
    /// Exact live physical TCB authenticated by the retained ingress route.
    pub tcb: u64,
    /// Snapshot of the shared owner's canonical Reply; admission/adoption refreshes this value.
    /// A parked service retains its exact Reply through the shared owner, never a private pool.
    pub reply_cap: u64,
    /// Only the typed File continuation may request an intentional child-work handoff. All
    /// constructed channels begin false; the scheduler sets this on its private working copy.
    pub(crate) child_work_capable: bool,
    /// win32k only (0 for the FSD): the exact client identity captured when this dispatch was routed.
    /// Event-object broker calls consume both fields from this scoped channel rather than consulting
    /// ambient last-writer state, so a nested GUI dispatch cannot change the outer caller's owner.
    pub client_pi: u64,
    pub client_generation: u64,
    /// Retained logical caller, independent of this channel's physical provider executor.
    /// None explicitly carries no hosted security authority (startup/provider-only work).
    pub logical_caller: Option<nt_user_host::provider_logical_caller::ProviderLogicalCaller>,
    /// Root-issued kernel activation metadata backed by retained canonical requestor references.
    /// Each use revalidates the exact provider, lane and dispatch. Missing hosted identity never
    /// implies System, and copying this channel does not acquire or extend caller authority.
    pub kernel_caller: Option<nt_user_host::provider_kernel_activation::KernelProviderCaller>,
    /// The win32k capability gates (all-false for the FSD).
    pub caps: HostCaps,
}

#[derive(Clone, Copy)]
pub(crate) struct UserCallbackClient {
    pub logical_caller: Option<nt_user_host::provider_logical_caller::ProviderLogicalCaller>,
    pub pi: u32,
    /// Process-manager generation paired with `pi`; callback nesting must retain the exact lifetime.
    pub generation: u64,
    pub pid: u64,
    pub badge: u64,
    pub tid: u64,
    pub tcb: u64,
    pub teb: u64,
    pub eprocess: u64,
    pub ethread: u64,
    pub role: Option<HostedThreadRole>,
    pub process_role: Option<nt_exe_image::HostedProcessRole>,
    pub top_badge: u64,
    /// Executive alias of this process's PEB page, or zero when the dispatch has no user client.
    pub peb_mirror: u64,
    /// Executive scratch mapping used to access this process's demand-paged user buffers.
    pub scratch_base: u64,
    /// Packed primary-token AuthenticationId LUID (`HighPart << 32 | LowPart`) for this caller.
    pub token_authentication_id: u64,
    /// Native TOKEN_USER SID bytes for the caller's primary token.
    pub token_user_sid: [u8; win32k_subsystem::WIN32K_TOKEN_USER_SID_MAX],
    /// Valid byte length in `token_user_sid`.
    pub token_user_sid_len: u32,
}

/// win32k demand-fault verbosity budget: print the first 60 demand faults per dispatch (matches the
/// bespoke `win32k_dispatch_wide` `if demand < 60` gate exactly).
const W32_FAULT_LOG_LIMIT: u64 = 60;
/// win32k int-0x2c assert-skip per-dispatch bound (a looping assert still walls after this many).
const W32_ASSERT_SKIP_BOUND: u64 = 4000;

/// win32k WALL diagnostic (relocated VERBATIM from `win32k_dispatch_wide`'s tail): label + fault
/// IP/addr, RVA relative to the win32k image, and the UserException number/flags.
#[inline(never)]
unsafe fn win32k_wall_diag(ch: &PumpChannel, label: u64, m0: u64, m1: u64, m2: u64, m3: u64) {
    crate::print_str(b"[w32disp] WALL label=");
    crate::print_u64(label);
    crate::print_str(b" m0=0x");
    crate::print_hex((m0 >> 32) as u32);
    crate::print_hex(m0 as u32);
    crate::print_str(b" RVA=0x");
    crate::print_hex(m0.wrapping_sub(ch.code_va) as u32);
    crate::print_str(b" m1=0x");
    crate::print_hex((m1 >> 32) as u32);
    crate::print_hex(m1 as u32);
    crate::print_str(b" exc#=");
    crate::print_u64(m3);
    crate::print_str(b" flags=0x");
    crate::print_hex(m2 as u32);
    crate::print_str(b"\n");
}

#[inline(always)]
fn pump_print_hex64(value: u64) {
    crate::print_hex((value >> 32) as u32);
    crate::print_hex(value as u32);
}

#[inline(never)]
unsafe fn pump_wall_state_diag(ch: &PumpChannel, outcome: PumpLoopOutcome) {
    if ch.tcb == 0
        || PUMP_WALL_STATE_TRACES.fetch_add(1, Ordering::Relaxed) >= PUMP_WALL_STATE_TRACE_CAP
    {
        return;
    }

    let mut regs = [0u64; 20];
    crate::win32k_glue::tcb_read_regs20(ch.tcb, &mut regs);
    crate::print_str(b"[pump-wall-regs] label=");
    crate::print_u64(outcome.wall_label);
    crate::print_str(b" rip=0x");
    pump_print_hex64(regs[nt_user_callback::USER_CONTEXT_RIP]);
    crate::print_str(b" rsp=0x");
    pump_print_hex64(regs[nt_user_callback::USER_CONTEXT_RSP]);
    crate::print_str(b" rflags=0x");
    pump_print_hex64(regs[nt_user_callback::USER_CONTEXT_RFLAGS]);
    crate::print_str(b" rax=0x");
    pump_print_hex64(regs[nt_user_callback::USER_CONTEXT_RAX]);
    crate::print_str(b" rbx=0x");
    pump_print_hex64(regs[nt_user_callback::USER_CONTEXT_RBX]);
    crate::print_str(b" rcx=0x");
    pump_print_hex64(regs[nt_user_callback::USER_CONTEXT_RCX]);
    crate::print_str(b" rdx=0x");
    pump_print_hex64(regs[nt_user_callback::USER_CONTEXT_RDX]);
    crate::print_str(b" rsi=0x");
    pump_print_hex64(regs[nt_user_callback::USER_CONTEXT_RSI]);
    crate::print_str(b" rdi=0x");
    pump_print_hex64(regs[nt_user_callback::USER_CONTEXT_RDI]);
    crate::print_str(b" rbp=0x");
    pump_print_hex64(regs[nt_user_callback::USER_CONTEXT_RBP]);
    crate::print_str(b" r8=0x");
    pump_print_hex64(regs[nt_user_callback::USER_CONTEXT_R8]);
    crate::print_str(b" r9=0x");
    pump_print_hex64(regs[nt_user_callback::USER_CONTEXT_R9]);
    crate::print_str(b" r10=0x");
    pump_print_hex64(regs[nt_user_callback::USER_CONTEXT_R10]);
    crate::print_str(b" r11=0x");
    pump_print_hex64(regs[nt_user_callback::USER_CONTEXT_R11]);
    crate::print_str(b" r12=0x");
    pump_print_hex64(regs[nt_user_callback::USER_CONTEXT_R12]);
    crate::print_str(b" r13=0x");
    pump_print_hex64(regs[nt_user_callback::USER_CONTEXT_R13]);
    crate::print_str(b" r14=0x");
    pump_print_hex64(regs[nt_user_callback::USER_CONTEXT_R14]);
    crate::print_str(b" r15=0x");
    pump_print_hex64(regs[nt_user_callback::USER_CONTEXT_R15]);
    crate::print_str(b"\n");

    let rsp = regs[nt_user_callback::USER_CONTEXT_RSP];
    crate::print_str(b"[pump-wall-stack] shared=0x");
    pump_print_hex64(ch.shared_va);
    crate::print_str(b" rsp=0x");
    pump_print_hex64(rsp);
    crate::print_str(b" top:");
    let mut i = 0u64;
    while i < 8 {
        crate::print_str(b" +");
        crate::print_u64(i * 8);
        crate::print_str(b"=0x");
        // Hosted-driver stacks have an executive alias per instance; win32k lanes are read
        // through their retained physical lane's stack alias.
        let value = crate::driver_launch::hosted_component_stack_qword(ch.shared_va, rsp, i)
            .or_else(|| {
                let route = ch.ingress_route?;
                let address = rsp.checked_add(i * 8)?;
                let alias = crate::win32k_glue::win32k_stack_alias_for_route(route, address, 8)?;
                Some(core::ptr::read_volatile(alias as *const u64))
            });
        if let Some(value) = value {
            pump_print_hex64(value);
        } else {
            crate::print_str(b"?");
        }
        i += 1;
    }
    crate::print_str(b"\n");
}

/// One bounded receipt for an executive export fault reached through a win32k physical lane.
/// These copied selectors diagnose admission only; the fault Reply and lane stay with the pump.
pub(crate) fn trace_win32k_root_probe_fault(
    ch: &PumpChannel,
    reply: u64,
    badge: u64,
    rip: u64,
    address: u64,
    stage: &[u8],
    detail: u64,
) {
    static REFUSALS: AtomicU64 = AtomicU64::new(0);
    if ch.caps.kind != ReqKind::Syscall || address != 0 || !pump_addr_in_root_image(rip)
        || REFUSALS.fetch_add(1, Ordering::Relaxed) >= 8
    {
        return;
    }
    let lane = ch.ingress_route.map(|route| route.identity().lane);
    crate::print_str(b"[win32k-root-fault] stage=");
    crate::print_str(stage);
    crate::print_str(b" tcb=");
    crate::print_u64(ch.tcb);
    crate::print_str(b" reply=");
    crate::print_u64(reply);
    crate::print_str(b" badge=");
    crate::print_u64(badge);
    crate::print_str(b" lane/gen=");
    crate::print_u64(lane.map_or(0, |lane| lane.index as u64));
    crate::print_str(b"/");
    crate::print_u64(lane.map_or(0, |lane| lane.generation));
    crate::print_str(b" rip=");
    pump_print_hex64(rip);
    crate::print_str(b" detail=");
    crate::print_u64(detail);
    crate::print_str(b"\n");
}

/// PROOF-OF-WIRING counters: `component_pump` increments these per SERVICED dispatch, tagged by
/// `ReqKind`. They are the durable evidence that a component's live traffic actually flows through
/// the SHARED harness pump (not the retired bespoke inline loop). The `exec_fsd_on_shared_harness`
/// gate spec asserts `HARNESS_IRP_DISPATCHES >= N` for real device-bound named-pipe traffic. If FSD
/// dispatch were not routed through `component_pump`, this counter would stay 0 and the spec FAILS.
pub(crate) static HARNESS_IRP_DISPATCHES: core::sync::atomic::AtomicU64 =
    core::sync::atomic::AtomicU64::new(0);
pub(crate) static HARNESS_SYSCALL_DISPATCHES: core::sync::atomic::AtomicU64 =
    core::sync::atomic::AtomicU64::new(0);

/// Total dispatches serviced by [`component_pump`] for the given `kind`.
pub(crate) fn harness_dispatches(kind: ReqKind) -> u64 {
    match kind {
        ReqKind::Irp => HARNESS_IRP_DISPATCHES.load(Ordering::Relaxed),
        ReqKind::Syscall => HARNESS_SYSCALL_DISPATCHES.load(Ordering::Relaxed),
    }
}

// =============================================================================================
// ★ THE `Call` ⇄ MCS REPLY-OBJECT TRANSPORT (the IRP substrate; `docs/transport-migration.md`).
//
// The component is always the CALLER, the executive always the SERVER. The component's ONE
// `call_on` publishes its completion AND returns the next request; the executive answers with the
// reply half of `SysNBSendRecv`, then receives the component's next Call in the same kernel entry.
//
// This is not a correlation *mechanism* we maintain; it is a correlation *fact the kernel keeps*:
//
//   * a recv registering reply object `R` (`recv_full_r12`) makes the kernel bind `R` to whichever
//     thread's Call pairs with it — `endpoint.rs::finish_call` → `replies[i].bound_tcb = sender`;
//   * sending on `R` (`invocation.rs::decode_reply`) resumes exactly `bound_tcb` and CLEARS the
//     binding, or fails with `seL4_InvalidCapability` if there is none;
//   * a thread blocked in `Call` is `BlockedOnReply` and cannot race ahead to publish a second
//     completion.
//
// Therefore a stale or misdirected completion is UNREPRESENTABLE: the component cannot speak again
// until we reply, and our reply cannot reach anyone but the thread the kernel bound. The
// `SH_REQ_SEQ` sequence handshake and the per-dispatch token stack that used to reconstruct this
// property in userspace are deleted.
// =============================================================================================

/// Requests answered on a component's reply object, BY KIND. Reply acknowledgement and the next
/// receive are separate boundaries; an uncertain reply stops the pump before another receive.
static PUMP_CALL_REQUESTS: [AtomicU64; 2] = [AtomicU64::new(0), AtomicU64::new(0)];
/// Dispatches whose completion arrived as the return value of the COMPONENT'S OWN `Call` on the
/// bound reply object, BY KIND. Must equal [`HARNESS_IRP_DISPATCHES`] /
/// [`HARNESS_SYSCALL_DISPATCHES`] — every substrate is on the `Call` transport.
static PUMP_CALL_DISPATCHES: [AtomicU64; 2] = [AtomicU64::new(0), AtomicU64::new(0)];

/// Requests handed over as a reply on a bound reply object, for `kind`.
pub(crate) fn pump_call_requests(kind: ReqKind) -> u64 {
    PUMP_CALL_REQUESTS[kind as usize].load(Ordering::Relaxed)
}
/// Dispatches completed as the return value of the component's own `Call`, for `kind`.
pub(crate) fn pump_call_dispatches(kind: ReqKind) -> u64 {
    PUMP_CALL_DISPATCHES[kind as usize].load(Ordering::Relaxed)
}
/// Shared component service Reply refusals and non-ACK outcomes, including parked wait wakes.
pub(crate) static PUMP_REPLY_ERRORS: AtomicU64 = AtomicU64::new(0);
/// Components suspended (`TCB_Suspend`) because their pump WALLED — see risk R2 at the wall tail.
pub(crate) static PUMP_WALL_SUSPENDS: AtomicU64 = AtomicU64::new(0);
static PUMP_WALL_STATE_TRACES: AtomicU64 = AtomicU64::new(0);
const PUMP_WALL_STATE_TRACE_CAP: u64 = 16;
/// Hosted hardware-driver inline `out dx,eax` faults serviced through a PnP-granted IOPort cap.
pub(crate) static HOSTED_IO_PORT_OUT32_FAULTS: AtomicU64 = AtomicU64::new(0);
static HOSTED_IO_PORT_UNHANDLED_GPS: AtomicU64 = AtomicU64::new(0);

// ── ★ NESTING OBSERVABILITY (Phase 2). These counters are NOT correlation state — nothing reads
// them to decide where a message goes. That is the whole point: the 32-deep `DISPATCH_TOKEN_STACK`
// they replace WAS load-bearing, and now the kernel's `bound_tcb` is the only binding there is.
// They exist so `exec_win32k_transport_call_nested` can SAY at what depth the property was proven.
/// Outstanding win32k dispatch levels (a level is outstanding from the moment its request is replied
/// until its completion Call arrives; a level suspended inside a usermode callback stays counted).
static PUMP_DISPATCH_DEPTH: AtomicU64 = AtomicU64::new(0);
/// High-water of [`PUMP_DISPATCH_DEPTH`] over the boot. >= 2 means a nested dispatch really ran with
/// an outer dispatch still outstanding on the SAME single reply object.
pub(crate) static PUMP_MAX_DISPATCH_DEPTH: AtomicU64 = AtomicU64::new(0);
/// Dispatches currently suspended behind a typed user callback, provider wait, or LPC wait. The
/// component's `Call` remains bound to its reply object until the exact continuation resumes. At
/// quiescence this gauge must equal the coordinator's live typed waits plus active callback frames;
/// an unmatched value is a component wedged while holding its reply object.
pub(crate) static SUSPENDED_COMPONENT_OUTSTANDING: AtomicU64 = AtomicU64::new(0);

/// Current outstanding win32k dispatch nesting depth (0 = win32k holds no outstanding dispatch).
pub(crate) fn dispatch_depth() -> u64 {
    PUMP_DISPATCH_DEPTH.load(Ordering::Relaxed)
}

fn dispatch_depth_enter() {
    let depth = PUMP_DISPATCH_DEPTH.fetch_add(1, Ordering::Relaxed) + 1;
    if depth > PUMP_MAX_DISPATCH_DEPTH.load(Ordering::Relaxed) {
        PUMP_MAX_DISPATCH_DEPTH.store(depth, Ordering::Relaxed);
    }
}

fn dispatch_depth_leave() {
    let _ = PUMP_DISPATCH_DEPTH.try_update(Ordering::Relaxed, Ordering::Relaxed, |d| {
        Some(d.saturating_sub(1))
    });
}

/// ★ PLAN CORRECTION (`docs/transport-migration.md` §2.3 got this half-right and half-wrong),
/// and its consequence, now RESOLVED by Phase 3.
///
/// The plan said "a Call consumes the executive's single `reply_to` slot" is WRONG because
/// `endpoint.rs::finish_call` writes the **receiver's** slot, not the sender's. That is true — and
/// it is exactly why making the COMPONENT the caller reintroduced the hazard from the other side:
/// the executive is the RECEIVER, so every component `Call` it takes writes
/// `executive.reply_to = component`, and a DISPATCH COMPLETION leaves the component deliberately
/// blocked there — so `reply_to` keeps naming it long after the pump returns.
///
/// Phase 1 dodged that with a `COMPONENT_CALL_CLOBBERED_REPLY_TO` flag: the main service loop asked
/// "did a component speak while I serviced this syscall?" and, if so, replied through the caller's
/// BOUND reply object instead of the legacy slot. **Phase 3 deleted both the flag and the question.**
/// The main loop never replies through `reply_to` any more (`main.rs::reply_recv_badge` is now
/// `client_reply_on` + `recv_full_r12`), so a clobbered `reply_to` cannot mis-address anything: the
/// executive simply has no consumer for it left. Nothing here needs to announce the clobber.

/// The component protocol carries the request tag in MR0 to distinguish nested dispatch from
/// callback resume. Reply-cap message labels are payload, not kernel invocation selectors.
const REQUEST_TAG_LEN: u64 = 1;
static PUMP_DEADMAN_UNWINDS: AtomicU64 = AtomicU64::new(0);

/// Active receive scopes and the request kind/SEH state at delivered IRQ notifications.
pub(crate) fn pump_receive_census() -> (u64, u64, u64, u64, u64, u64) {
    shared_pump::receive_census()
}

pub(crate) fn print_active_irp_receive_census() {
    shared_pump::print_active_irp_receive_census();
}

pub(crate) fn active_pnp_start_receive() -> bool {
    shared_pump::active_pnp_start_receive()
}

pub(crate) fn print_active_syscall_receive_census() {
    shared_pump::print_active_syscall_receive_census();
}

pub(crate) fn file_receive_census() -> [u64; 9] {
    shared_pump::file_receive_census()
}

pub(crate) fn print_file_pump_census() {
    file_pump_diagnostic::print_census();
}

pub(crate) fn ps_create_parent_progress() -> (u64, u64, u64) {
    shared_pump::ps_create_parent_progress()
}

pub(crate) unsafe fn pump_handle_executive_event_badge(badge: u64) -> (bool, bool, bool) {
    let timer = crate::badge_has_delay_timer(badge);
    let irq_lines = crate::driver_launch::latch_hosted_irq_badge(badge);
    let irq = irq_lines != 0;
    let event = timer || irq;
    if crate::EXEC_DEADMAN_WATCHDOG {
        if timer {
            crate::watchdog_on_tick();
        } else if !event {
            crate::WATCHDOG_MSGS.fetch_add(1, Ordering::Relaxed);
        }
    }
    if timer {
        crate::DELAY_TIMER_TICKS_PENDING.fetch_add(1, Ordering::Relaxed);
        if !crate::drain_nested_pump_timer_delivery() {
            crate::delay_timer_nested_ack();
        }
    }
    (event, timer, irq)
}

unsafe fn pump_scheduler_work_bits(ch: &PumpChannel, irq: bool) -> u64 {
    if ch.caps.kind != ReqKind::Irp && !ch.caps.kernel_irq_yield { return 0; }
    u64::from(irq)
        | (u64::from(crate::driver_launch::hosted_irq_work_due()) << 1)
        | (u64::from(crate::driver_launch::hosted_driver_dpc_activation_pending()) << 2)
        | (u64::from(crate::driver_launch::mounted_native_block_nested_ready()) << 3)
        | (u64::from(crate::dispatcher_bootstrap::timer_work_pending()) << 4)
}



/// An intentional child-work handoff. The physical parent, if any, remains in the nested
/// ingress owner; this copyable selector is never authority to restore its Reply.
#[derive(Clone, Copy)]
pub(crate) struct NestedChildWorkYield {
    pub parent: Option<shared_ingress::owner::runtime::nested::NestedRestoreTicket>,
}

/// One intentional handoff has one state. A failed SEH settlement fences the same exact
/// selector; it cannot also remain ready for child dispatch.
#[derive(Clone, Copy)]
pub(crate) enum NestedChildWorkState {
    Ready(NestedChildWorkYield),
    Quarantined(NestedChildWorkYield),
}

struct PumpMessage {
    /// Final physical receive admission refused because another lane was executing. Only a
    /// retained receive-only continuation may observe this; no Reply or Call was consumed.
    receive_owner_busy: bool,
    shared_reply: Option<u64>,
    service_finished: bool,
    received: Option<nt_component_suspension::ReceivedMessage>,
    badge: u64,
    mi: u64,
    m0: u64,
    m1: u64,
    m2: u64,
    m3: u64,
    m4: u64,
    scheduler_yield: bool,
    /// The receive half yields one physical handoff at a time: one retained Receive owner.
    receive_yielded: Option<crate::win32k_glue::ReceiveYield>,
    service_wait_yield: Option<crate::win32k_glue::ServiceWaitYield>,
    nested_acknowledged_wait_yield: bool,
    maintenance_yield: Option<crate::win32k_glue::RootMaintenanceYield>,
    nested_restore_yield: Option<shared_ingress::owner::runtime::nested::NestedRestoreTicket>,
    nested_child_work: Option<NestedChildWorkState>,
    nested_restore_quarantined: Option<shared_ingress::owner::runtime::nested::NestedRestoreTicket>,
}

impl PumpMessage {
    fn receive_yield(&self) -> Option<crate::win32k_glue::ReceiveYield> {
        self.receive_yielded
    }

    fn from_received(received: nt_component_suspension::ReceivedMessage) -> Self {
        assert!(
            received.message_len().is_some(),
            "malformed component Call length"
        );
        let [m0, m1, m2, m3] = received.registers();
        Self {
            receive_owner_busy: false,
            shared_reply: None,
            service_finished: false,
            badge: received.badge(),
            mi: received.info(),
            m0,
            m1,
            m2,
            m3,
            m4: received.word(4).unwrap_or(0),
            received: Some(received),
            scheduler_yield: false,
            receive_yielded: None,
            service_wait_yield: None, nested_acknowledged_wait_yield: false,
            maintenance_yield: None,
            nested_restore_yield: None,
            nested_child_work: None,
            nested_restore_quarantined: None,
        }
    }

    unsafe fn restore_received(&self) {
        // Legacy wide-message service decoders read the root IPC bank during this dispatch.
        if let Some(received) = &self.received {
            crate::ipc_message::restore_received(received);
        }
    }

    #[inline]
    fn label(&self) -> u64 {
        self.mi >> 12
    }

    #[inline]
    const fn deadman_wall() -> Self {
        Self {
            receive_owner_busy: false,
            shared_reply: None,
            service_finished: false,
            received: None,
            badge: 0,
            mi: 0,
            m0: 0,
            m1: 0,
            m2: 0,
            m3: 0,
            m4: 0,
            scheduler_yield: false,
            receive_yielded: None,
            service_wait_yield: None, nested_acknowledged_wait_yield: false,
            maintenance_yield: None,
            nested_restore_yield: None,
            nested_child_work: None,
            nested_restore_quarantined: None,
        }
    }

    #[inline]
    const fn transport_wall() -> Self {
        Self {
            receive_owner_busy: false,
            shared_reply: None,
            service_finished: false,
            received: None,
            badge: 0,
            mi: 0xfff << 12,
            m0: 0,
            m1: 0,
            m2: 0,
            m3: 0,
            m4: 0,
            scheduler_yield: false,
            receive_yielded: None,
            service_wait_yield: None, nested_acknowledged_wait_yield: false,
            maintenance_yield: None,
            nested_restore_yield: None,
            nested_child_work: None,
            nested_restore_quarantined: None,
        }
    }

    #[inline]
    const fn receive_owner_busy() -> Self {
        let mut message = Self::transport_wall();
        message.receive_owner_busy = true;
        message
    }

    #[inline]
    const fn scheduler_yield() -> Self {
        Self {
            receive_owner_busy: false,
            shared_reply: None,
            service_finished: false,
            received: None,
            badge: 0,
            mi: 0,
            m0: 0,
            m1: 0,
            m2: 0,
            m3: 0,
            m4: 0,
            scheduler_yield: true,
            receive_yielded: None,
            service_wait_yield: None, nested_acknowledged_wait_yield: false,
            maintenance_yield: None,
            nested_restore_yield: None,
            nested_child_work: None,
            nested_restore_quarantined: None,
        }
    }

    fn hosted_receive_yield(yielded: crate::win32k_glue::ReceiveYield) -> Self {
        Self {
            receive_owner_busy: false,
            shared_reply: None, service_finished: false, received: None,
            badge: 0, mi: 0, m0: 0, m1: 0, m2: 0, m3: 0, m4: 0,
            scheduler_yield: false, receive_yielded: Some(yielded),
            service_wait_yield: None, nested_acknowledged_wait_yield: false,
            maintenance_yield: None,
            nested_restore_yield: None,
            nested_child_work: None,
            nested_restore_quarantined: None,
        }
    }

    fn hosted_service_wait_yield(yielded: crate::win32k_glue::ServiceWaitYield) -> Self {
        Self {
            receive_owner_busy: false,
            shared_reply: None, service_finished: false, received: None,
            badge: 0, mi: 0, m0: 0, m1: 0, m2: 0, m3: 0, m4: 0,
            scheduler_yield: false, receive_yielded: None,
            service_wait_yield: Some(yielded),
            nested_acknowledged_wait_yield: false,
            maintenance_yield: None,
            nested_restore_yield: None,
            nested_child_work: None,
            nested_restore_quarantined: None,
        }
    }

    fn hosted_nested_acknowledged_wait_yield(
        yielded: crate::win32k_glue::ServiceWaitYield,
    ) -> Self {
        let mut message = Self::hosted_service_wait_yield(yielded);
        message.nested_acknowledged_wait_yield = true;
        // The ingress ledger authenticated this as the canonical Reply. Refresh the pump's
        // result snapshot even if its entry channel predates an intervening shared Call.
        message.shared_reply = Some(yielded.reply);
        message
    }

    fn hosted_root_maintenance_yield(yielded: crate::win32k_glue::RootMaintenanceYield) -> Self {
        Self {
            receive_owner_busy: false,
            shared_reply: None, service_finished: false, received: None,
            badge: 0, mi: 0, m0: 0, m1: 0, m2: 0, m3: 0, m4: 0,
            scheduler_yield: false, receive_yielded: None,
            service_wait_yield: None, nested_acknowledged_wait_yield: false, maintenance_yield: Some(yielded),
            nested_restore_yield: None,
            nested_child_work: None,
            nested_restore_quarantined: None,
        }
    }

    fn nested_restore_yield(ticket: shared_ingress::owner::runtime::nested::NestedRestoreTicket) -> Self {
        let mut message = Self::transport_wall();
        message.mi = 0;
        message.nested_restore_yield = Some(ticket);
        message
    }

    fn nested_child_work_yield(parent: Option<shared_ingress::owner::runtime::nested::NestedRestoreTicket>) -> Self {
        let mut message = Self::transport_wall();
        message.mi = 0;
        message.nested_child_work = Some(NestedChildWorkState::Ready(NestedChildWorkYield { parent }));
        message
    }

    fn nested_child_work_quarantined() -> Self {
        let mut message = Self::transport_wall();
        message.mi = 0;
        message.nested_child_work = Some(NestedChildWorkState::Quarantined(NestedChildWorkYield { parent: None }));
        message
    }

    fn nested_restore_quarantined(ticket: shared_ingress::owner::runtime::nested::NestedRestoreTicket) -> Self {
        let mut message = Self::transport_wall();
        message.mi = 0;
        message.nested_restore_quarantined = Some(ticket);
        message
    }
}

#[inline]
fn pump_deadman_tripped() -> bool {
    if crate::WATCHDOG_TRIPPED.load(Ordering::Relaxed) == 0 {
        return false;
    }
    if unsafe { crate::watchdog_defer_if_hosted_work_can_run(b"component-pump") } {
        return false;
    }
    unsafe {
        crate::watchdog_confirm_trip();
    }
    let n = PUMP_DEADMAN_UNWINDS.fetch_add(1, Ordering::Relaxed);
    if n < 8 {
        crate::print_str(b"[pump] deadman confirmed during nested receive -> unwind to gate\n");
    }
    true
}

macro_rules! pump_reply_recv_into {
    ($ch:expr, $reply_cap:expr, $msg:ident, $len:expr, $r0:expr) => {{
        $msg = pump_reply_recv($ch, $reply_cap, $len as u64, $r0 as u64);
    }};
}

macro_rules! pump_reply_recv4_into {
    ($ch:expr, $reply_cap:expr, $msg:ident, $len:expr, $r0:expr, $r1:expr, $r2:expr, $r3:expr) => {{
        $msg = pump_reply_recv4(
            $ch,
            $reply_cap,
            $len as u64,
            $r0 as u64,
            $r1 as u64,
            $r2 as u64,
            $r3 as u64,
        );
    }};
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ProviderWaitCaptureRefusalReason {
    BadBadge,
    MissingLanePage,
}

/// An observed provider-wait Call that could not be admitted. Its Reply stays bound to the
/// physical channel; the returned pump owner must quarantine this exact observation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct ProviderWaitCaptureRefusal {
    pub reason: ProviderWaitCaptureRefusalReason,
    pub observed_badge: u64,
    pub message_info: u64,
    pub label: u64,
    pub tcb: u64,
    pub fault_ep: u64,
    pub reply_cap: u64,
}

impl ProviderWaitCaptureRefusal {
    fn observed(
        reason: ProviderWaitCaptureRefusalReason,
        ch: &PumpChannel,
        msg: &PumpMessage,
        reply_cap: u64,
    ) -> Self {
        Self {
            reason,
            observed_badge: msg.badge,
            message_info: msg.mi,
            label: msg.label(),
            tcb: ch.tcb,
            fault_ep: ch.fault_ep,
            reply_cap,
        }
    }
}

type PumpExclusivePayload = nt_user_host::pump_exclusive_stop::PumpExclusiveStop<
    crate::win32k_glue::ReceiveYield,
    nt_provider_wait::ProviderWaitRequest,
>;

#[derive(Clone, Copy)]
struct PumpLoopOutcome {
    completed: bool,
    startup_stack_receipt: Option<[u64; 5]>,
    callback_suspended: bool,
    provider_wait_suspended: bool,
    exclusive_stop: PumpExclusivePayload,
    provider_wait_capture_refusal: Option<ProviderWaitCaptureRefusal>,
    lpc_wait_suspended: bool,
    scheduler_yielded: bool,
    service_wait_yield: Option<crate::win32k_glue::ServiceWaitYield>,
    nested_acknowledged_wait_yield: bool,
    maintenance_yield: Option<crate::win32k_glue::RootMaintenanceYield>,
    nested_restore_yield: Option<shared_ingress::owner::runtime::nested::NestedRestoreTicket>,
    nested_child_work: Option<NestedChildWorkState>,
    nested_restore_quarantined: Option<shared_ingress::owner::runtime::nested::NestedRestoreTicket>,
    nested_restore_seh_retained: bool,
    gui_copyout_reply: Option<GuiCopyoutReply>,
    gui_copyout_pending: Option<GuiCopyoutPending>,
    wall_ip: u64,
    wall_addr: u64,
    wall_label: u64,
    wall_flags: u64,
    wall_exception: u64,
    wall_code: u64,
    /// Messages from the component that this loop handled.
    provider_messages: u64,
    accounting: nt_user_host::component_pump::ComponentPumpAccounting,
}

impl PumpLoopOutcome {
    fn receive_yield(&self) -> Option<crate::win32k_glue::ReceiveYield> {
        self.exclusive_stop.receive()
    }

    fn provider_wait_request(&self) -> Option<nt_provider_wait::ProviderWaitRequest> {
        self.exclusive_stop.provider_wait()
    }

    #[inline]
    const fn new() -> Self {
        Self {
            completed: false,
            startup_stack_receipt: None,
            callback_suspended: false,
            provider_wait_suspended: false,
            exclusive_stop: PumpExclusivePayload::None,
            provider_wait_capture_refusal: None,
            lpc_wait_suspended: false,
            scheduler_yielded: false,
            service_wait_yield: None, nested_acknowledged_wait_yield: false,
            maintenance_yield: None,
            nested_restore_yield: None,
            nested_child_work: None,
            nested_restore_quarantined: None,
            nested_restore_seh_retained: false,
            gui_copyout_reply: None,
            gui_copyout_pending: None,
            wall_ip: 0,
            wall_addr: 0,
            wall_label: 0,
            wall_flags: 0,
            wall_exception: 0,
            wall_code: 0,
            provider_messages: 0,
            accounting: nt_user_host::component_pump::ComponentPumpAccounting::new(false),
        }
    }

    #[inline]
    fn wall(&mut self, msg: PumpMessage) {
        self.wall_ip = msg.m0;
        self.wall_addr = msg.m1;
        self.wall_label = msg.label();
        self.wall_flags = msg.m2;
        self.wall_exception = msg.m3;
        self.wall_code = msg.m4;
    }
}

/// Receive only through the shared, retained ingress owner.
#[inline(never)]
#[track_caller]
unsafe fn pump_recv(ch: &PumpChannel, _reply_cap: u64) -> PumpMessage {
    pump_recv_with_scheduler_checkpoint(ch, false, false)
}

/// Scheduler work has already run for this retained receive half. A blocking receive gives
/// lower-priority component workers a chance to publish READY even if timer demand renews.
#[track_caller]
unsafe fn pump_recv_with_scheduler_checkpoint(
    ch: &PumpChannel, serviced_scheduler_yield: bool, retain_busy: bool,
) -> PumpMessage {
    let caller_line = core::panic::Location::caller().line() as u64;
    trace_connect_pump_receive(0, caller_line, ch, 0);
    let started = file_pump_diagnostic::start(ch);
    let result = match shared_ingress::owner::runtime::channel_route(ch) {
        Ok(Some(route)) => shared_pump::receive(ch, route, false, serviced_scheduler_yield, retain_busy),
        Err(_) | Ok(None) => {
            crate::print_str(b"[pump-ingress] channel route unavailable\n");
            PumpMessage::transport_wall()
        }
    };
    file_pump_diagnostic::record_receive(started);
    trace_connect_pump_receive(1, caller_line, ch, result.label());
    result
}

fn trace_connect_pump_receive(stage: u64, caller_line: u64, ch: &PumpChannel, label: u64) {
    static COUNT: AtomicU64 = AtomicU64::new(0);
    if !crate::driver_launch::hosted_connect_pending_reply_published()
        || COUNT.fetch_add(1, Ordering::Relaxed) >= 96 { return; }
    crate::print_str(b"[connect-pump-receive] stage/caller/tcb/reply/label=");
    crate::print_u64(stage); crate::print_str(b"/");
    crate::print_u64(caller_line); crate::print_str(b"/");
    crate::print_u64(ch.tcb); crate::print_str(b"/");
    crate::print_u64(ch.reply_cap); crate::print_str(b"/");
    crate::print_u64(label); crate::print_str(b"\n");
}

/// A handler exchange cannot shed its one-shot walk or its parent IRP at a scheduler checkpoint.
/// Continue receiving on the exact route until that exchange reaches a restore or a fault wall.
unsafe fn pump_recv_retained_seh(ch: &PumpChannel) -> PumpMessage {
    match shared_ingress::owner::runtime::channel_route(ch) {
        Ok(Some(route)) => shared_pump::receive(ch, route, true, false, false),
        Err(_) | Ok(None) => {
            crate::print_str(b"[pump-ingress] retained SEH route unavailable\n");
            PumpMessage::transport_wall()
        }
    }
}

unsafe fn pump_reply_recv_retained_seh(
    ch: &PumpChannel,
    reply_cap: u64,
    reply_msginfo: u64,
    words: [u64; 4],
) -> PumpMessage {
    if !shared_pump::reply_seh(ch, reply_cap, reply_msginfo, words) {
        return PumpMessage::transport_wall();
    }
    pump_recv_retained_seh(ch)
}

unsafe fn pump_reply_recv_retained_cpu_fault(ch: &PumpChannel, reply_cap: u64) -> PumpMessage {
    // Selected registers were installed without restart. Only this Reply consumes the original
    // pending fault; an uncertain result never permits another receive or retransmission.
    if !shared_pump::reply(ch, reply_cap, 0, [0; 4]) {
        return PumpMessage::transport_wall();
    }
    pump_recv_retained_seh(ch)
}

/// Acknowledge the component's outstanding Call before entering the receive-only path.
/// An uncertain reply never permits another receive or retransmission of this request.
#[inline(never)]
unsafe fn pump_reply_recv(
    ch: &PumpChannel,
    reply_cap: u64,
    reply_msginfo: u64,
    reply_r0: u64,
) -> PumpMessage {
    pump_reply_recv4(ch, reply_cap, reply_msginfo, reply_r0, 0, 0, 0)
}

unsafe fn pump_reply_recv4(
    ch: &PumpChannel,
    reply_cap: u64,
    reply_msginfo: u64,
    reply_r0: u64,
    reply_r1: u64,
    reply_r2: u64,
    reply_r3: u64,
) -> PumpMessage {
    pump_reply_recv4_traced(ch, reply_cap, reply_msginfo, reply_r0, reply_r1, reply_r2, reply_r3, None, false, None, None)
}

/// A reply owed to a lane whose parent restore was refused while its service ran (#333). The
/// service has finished, but the lane is still held: replying and then receiving would block
/// the root on it. The reply is kept, the pump yields the parent's restore to its owner, and
/// the nested-restore receive continuation sends this exact reply first.
#[derive(Clone, Copy)]
pub(crate) struct DeferredReply {
    reply_cap: u64,
    info: u64,
    words: [u64; 4],
    dpc_reply: Option<(u64, u64)>,
}

/// A provider service has finished, but its physical Call is still bound to this Reply.
/// This value crosses the isolated pump boundary without consulting root-owned rows or locks.
#[derive(Clone, Copy)]
pub(crate) struct GuiCopyoutReply {
    route: Option<nt_component_suspension::peer_registry::PeerRoute>,
    tcb: u64,
    client_pi: u64,
    client_generation: u64,
    reply_cap: u64,
    status: i32,
}

/// A provider service retained its physical Call and Reply. Only BusyNoEffect permits retry
/// of the same allocation generation; Indeterminate fences the original owner in place.
#[derive(Clone, Copy, Eq, PartialEq)]
pub(crate) enum GuiCopyoutCaptureState {
    BusyNoEffect,
    Stale,
    Indeterminate,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub(crate) enum GuiCopyoutPendingKind {
    GuiClientInfo,
    FileDeliveryAck { handle: u64 },
}

#[derive(Clone, Copy)]
pub(crate) struct GuiCopyoutPending {
    pub route: nt_component_suspension::peer_registry::PeerRoute,
    pub dispatch: nt_component_suspension::LaneDispatchIdentity,
    pub reply_cap: u64,
    pub tcb: u64,
    pub client_pi: u64,
    pub client_generation: u64,
    pub badge: u64,
    pub mi: u64,
    pub packet: u64,
    pub bytes: u64,
    pub generation: u64,
    pub physical_source: shared_ingress::owner::runtime::PhysicalSource,
    pub capture_state: GuiCopyoutCaptureState,
    pub kind: GuiCopyoutPendingKind,
}

impl GuiCopyoutPending {
    pub(crate) fn matches_channel(self, channel: &PumpChannel) -> bool {
        channel.ingress_route == Some(self.route)
            && channel.tcb == self.tcb
            && channel.client_pi == self.client_pi
            && channel.client_generation == self.client_generation
            && channel.pml4 == self.physical_source.pml4
            && channel.tcb == self.physical_source.tcb
            && self.reply_cap != 0 && self.generation != 0
    }

    /// The captured packet's Reply belongs to the newly received Call, not the immutable
    /// parent Reply that resumed this lane. Recheck its exact physical source and active
    /// dispatch before retaining a certified no-effect copyout refusal.
    pub(crate) unsafe fn matches_current(
        self, channel: &PumpChannel,
        route: nt_component_suspension::peer_registry::PeerRoute,
        dispatch: nt_component_suspension::LaneDispatchIdentity,
    ) -> bool {
        use shared_ingress::owner::runtime;
        self.matches_channel(channel)
            && self.route == route
            && self.dispatch == dispatch
            && runtime::channel_route(channel).ok().flatten() == Some(route)
            && runtime::physical_source(route).ok() == Some(self.physical_source)
            && runtime::dispatch(route).ok() == Some(dispatch)
            && runtime::current_reply(route).ok() == Some(self.reply_cap)
    }
}

/// Retry only a certified no-effect provider service. A ready status is stored on the same
/// PumpResult; its owner must restore and validate the physical GUI page before Reply.
pub(crate) unsafe fn resume_gui_copyout_capture(
    channel: &PumpChannel,
    pump: &mut PumpResult,
    effect_entered: &mut bool,
) -> Result<bool, u32> {
    use shared_ingress::owner::runtime;
    let pending = pump.gui_copyout_pending.ok_or(nt_process::STATUS_INVALID_PARAMETER)?;
    if *effect_entered || pending.capture_state != GuiCopyoutCaptureState::BusyNoEffect
        || !pending.matches_channel(channel)
        || pump.reply_cap != pending.reply_cap
        || runtime::channel_route(channel).ok().flatten() != Some(pending.route)
        || runtime::dispatch(pending.route).ok() != Some(pending.dispatch)
        || runtime::current_reply(pending.route).ok() != Some(pending.reply_cap)
        || crate::provider_service_ingress::physical_win32k_provider(
            channel, pending.route, pending.dispatch,
        ).ok() != Some(pending.physical_source)
        || pump.gui_copyout_reply.is_some()
    {
        return Err(nt_process::STATUS_INVALID_PARAMETER);
    }
    let result = match pending.kind {
        GuiCopyoutPendingKind::GuiClientInfo =>
            crate::service_sec_image::service_win32k_gui_client_info(
                channel, pending.reply_cap, pending.badge, pending.mi,
                pending.packet, pending.bytes, pending.generation, 0, effect_entered,
            ),
        GuiCopyoutPendingKind::FileDeliveryAck { handle } =>
            crate::service_sec_image::service_win32k_file_query_delivered(
                channel, pending.reply_cap, pending.badge, pending.mi,
                pending.packet, handle, Some(pending), [0; 2], effect_entered,
            ),
    };
    match result {
        Err(retry) => {
            if *effect_entered || retry.capture_state != GuiCopyoutCaptureState::BusyNoEffect
                || retry.physical_source != pending.physical_source
                || retry.route != pending.route
                || retry.dispatch != pending.dispatch || retry.reply_cap != pending.reply_cap
                || retry.packet != pending.packet || retry.bytes != pending.bytes
                || retry.generation != pending.generation
                || retry.tcb != pending.tcb || retry.client_pi != pending.client_pi
                || retry.client_generation != pending.client_generation
                || retry.badge != pending.badge || retry.mi != pending.mi
                || retry.kind != pending.kind
            {
                return Err(nt_process::STATUS_INVALID_PARAMETER);
            }
            Ok(false)
        }
        Ok(status) => {
            pump.gui_copyout_pending = None;
            pump.gui_copyout_reply = Some(GuiCopyoutReply {
                route: Some(pending.route), tcb: pending.tcb,
                client_pi: pending.client_pi,
                client_generation: pending.client_generation,
                reply_cap: pending.reply_cap, status,
            });
            Ok(true)
        }
    }
}

impl GuiCopyoutReply {
    pub(crate) fn matches_channel(self, channel: &PumpChannel) -> bool {
        self.route.is_some() && self.route == channel.ingress_route
            && self.tcb != 0 && self.tcb == channel.tcb
            && self.client_pi == channel.client_pi
            && self.client_generation != 0
            && self.client_generation == channel.client_generation
            && self.reply_cap != 0
    }

    pub(crate) fn route(self) -> Option<nt_component_suspension::peer_registry::PeerRoute> {
        self.route
    }

    pub(crate) fn reply_cap(self) -> u64 { self.reply_cap }
}

impl DeferredReply {
    /// The same Reply and transport shape carrying a service's true result (#420).
    pub(crate) fn with_words(self, info: Option<u64>, words: [u64; 4]) -> Self {
        Self { info: info.unwrap_or(self.info), words, ..self }
    }
}

/// Deferred parents and the replies they intercepted; the policy is crate-tested.
static mut DEFERRED: nt_component_suspension::DeferredReplies<
    shared_ingress::owner::runtime::nested::NestedRestoreTicket, DeferredReply,
> = nt_component_suspension::DeferredReplies::new();

/// A service that parked the running lane could not restore it. The lane's pump owns that
/// restore: its next reply is deferred until the exact parent is restored.
pub(crate) unsafe fn defer_reply_until_restored(
    parent: shared_ingress::owner::runtime::nested::ParkedParentHandle,
) {
    if (&mut *core::ptr::addr_of_mut!(DEFERRED)).defer(parent.ticket()).is_err() {
        // No deferral can own it: the dropped handle makes the root its owner.
        print_str(b"[deferred-reply] no capacity; parent is root-owned\n");
        return;
    }
    let _ = parent.into_ticket();
    print_str(b"[deferred-reply] reply waits for its parent restore\n");
}

/// The same deferral for a restore already refused and claimed as a ticket.
pub(crate) unsafe fn defer_reply_until_ticket_restored(
    ticket: shared_ingress::owner::runtime::nested::NestedRestoreTicket,
) {
    if (&mut *core::ptr::addr_of_mut!(DEFERRED)).defer(ticket).is_err() {
        // The row keeps the refused restore; without a deferral its lane's reply is unsafe.
        print_str(b"[deferred-reply] no capacity for a held parent\n");
        return;
    }
    print_str(b"[deferred-reply] reply waits for its parent restore\n");
}

/// Only an exact prepared generation authorizes the create Reply. A known failure may
/// leave the pump only after its invisible bound owner has actually been withdrawn.
fn system_thread_create_reply_ready(
    status: i32, handle: u64, selector: u64, origin_epoch: u64, client_id_request: u64,
    prepared: Result<Option<[u64; 4]>, ()>,
) -> Option<u64> {
    // Failures are zero-extended NTSTATUS. Only the prepared owner may supply
    // the success word, either zero or the requested pair of canonical IDs.
    match prepared.ok()? {
        Some([word, value, key, epoch]) if status == 0 && handle != 0 && selector != 0
            && origin_epoch != 0 && [value, key, epoch] == [handle, selector, origin_epoch]
            && u64::from(word != 0) == client_id_request => Some(word),
        None if status < 0 && [handle, selector, origin_epoch] == [0; 3] => Some(status as u32 as u64),
        _ => None,
    }
}

unsafe fn pump_reply_recv4_traced(
    ch: &PumpChannel,
    reply_cap: u64,
    reply_msginfo: u64,
    reply_r0: u64,
    reply_r1: u64,
    reply_r2: u64,
    reply_r3: u64,
    power_report_badge: Option<u64>,
    trace_system_thread_reply: bool,
    dpc_reply: Option<(u64, u64)>,
    service_reply_sample: Option<u64>,
) -> PumpMessage {
    let deferred = &mut *core::ptr::addr_of_mut!(DEFERRED);
    if !deferred.is_empty() {
        if let Ok(Some(route)) = shared_ingress::owner::runtime::channel_route(ch) {
            let reply = DeferredReply {
                reply_cap, info: reply_msginfo,
                words: [reply_r0, reply_r1, reply_r2, reply_r3], dpc_reply,
            };
            if let Ok(ticket) = deferred.intercept(|ticket| ticket.identity().route() == route, reply) {
                trace_nested_service_reply_path(service_reply_sample, b"deferred-intercept", reply_cap);
                return shared_pump::nested_restore_refusal(Some(ticket));
            }
        }
    }
    // A service this lane called is kept as a continuation: its result does not exist yet, so
    // nothing is sent. The lane's owner awaits its parent, whose restore sends the true reply.
    let envelope = DeferredReply {
        reply_cap, info: reply_msginfo, words: [reply_r0, reply_r1, reply_r2, reply_r3], dpc_reply,
    };
    if let Some(ticket) = crate::driver_launch::intercept_service_reply(ch, envelope) {
        trace_nested_service_reply_path(service_reply_sample, b"service-intercept", reply_cap);
        return shared_pump::nested_restore_refusal(Some(ticket));
    }
    if let Some((dpc, generation)) = dpc_reply {
        crate::driver_launch::hosted_dpc_transition_trace::record(
            1, None, dpc, generation, reply_r1, reply_r0 as u32 as i32, ch.tcb, reply_cap);
    }
    if let Some(badge) = power_report_badge {
        crate::driver_launch::trace_report_rpc(b"reply-send", reply_cap, badge, reply_r0 as u32 as i32, reply_r1);
    }
    crate::driver_launch::trace_port_connect_pump_boundary(1, ch, reply_cap, reply_r0);
    if trace_system_thread_reply {
        shared_pump::begin_ps_create_receive_trace();
        crate::print_str(b"[driver-thread-reply] enter tcb=");
        crate::print_u64(ch.tcb);
        crate::print_str(b" reply=");
        crate::print_u64(reply_cap);
        crate::print_str(b" status=0x");
        crate::print_hex(if reply_r0 > u64::from(u32::MAX) { 0 } else { reply_r0 as u32 });
        crate::print_str(b"\n");
    }
    let reply_started = file_pump_diagnostic::start(ch);
    crate::driver_launch::trace_port_connect_handoff_probe(30, ch, reply_cap);
    let sent = shared_pump::reply(ch, reply_cap, reply_msginfo, [reply_r0, reply_r1, reply_r2, reply_r3]);
    trace_nested_service_reply_path(service_reply_sample,
        if sent { &b"reply-accepted"[..] } else { &b"reply-refused"[..] }, reply_cap);
    crate::driver_launch::trace_port_connect_handoff_probe(31, ch, u64::from(sent));
    file_pump_diagnostic::record_reply(reply_started);
    if trace_system_thread_reply {
        crate::print_str(b"[driver-thread-reply] sent=");
        crate::print_u64(u64::from(sent));
        crate::print_str(b"\n");
    }
    crate::driver_launch::trace_port_connect_pump_boundary(2, ch, reply_cap, u64::from(sent));
    if let Some(badge) = power_report_badge {
        crate::driver_launch::trace_report_rpc(
            if sent { &b"reply-accepted"[..] } else { &b"reply-refused"[..] },
            reply_cap, badge, reply_r0 as u32 as i32, reply_r1,
        );
    }
    if !sent {
        return PumpMessage::transport_wall();
    }
    if let Some((dpc, generation)) = dpc_reply {
        crate::driver_launch::hosted_dpc_transition_trace::record(
            2, None, dpc, generation, u64::from(sent), reply_r0 as u32 as i32,
            ch.tcb, reply_cap);
    }
    if shared_pump::autonomous(ch) {
        trace_nested_service_reply_path(service_reply_sample, b"autonomous", reply_cap);
        let route = shared_ingress::owner::runtime::channel_route(ch).ok().flatten()
            .expect("authenticated autonomous source");
        if shared_ingress::owner::runtime::finish_autonomous(route).is_err() { return PumpMessage::transport_wall(); }
        let mut message = PumpMessage::deadman_wall();
        message.service_finished = true;
        return message;
    }
    let timer_checkpoint = (ch.caps.kind == ReqKind::Irp || ch.caps.kernel_irq_yield)
        && crate::dispatcher_bootstrap::request_receive_checkpoint()
        && crate::dispatcher_bootstrap::timer_work_pending();
    let receive_demand = nt_user_host::component_pump::PostReplyReceiveDemand {
        timer_checkpoint_ready: timer_checkpoint,
        queued_dpc: dpc_reply.is_some()
            && reply_r0 as u32 == nt_process::STATUS_SUCCESS
            && crate::driver_launch::hosted_driver_dpc_activation_pending(),
    };
    if receive_demand.scheduler_yield() {
        trace_nested_service_reply_path(service_reply_sample, b"scheduler-yield", reply_cap);
        if let Some((dpc, generation)) = dpc_reply {
            crate::driver_launch::hosted_dpc_transition_trace::record(
                3, None, dpc, generation, 1, reply_r0 as u32 as i32,
                ch.tcb, reply_cap);
        }
        if trace_system_thread_reply {
            crate::print_str(b"[driver-thread-reply] scheduler-checkpoint\n");
        }
        return PumpMessage::scheduler_yield();
    }
    if trace_system_thread_reply {
        crate::print_str(b"[driver-thread-reply] receive-next\n");
    }
    if let Some((dpc, generation)) = dpc_reply {
        crate::driver_launch::hosted_dpc_transition_trace::record(
            4, None, dpc, generation, 0, reply_r0 as u32 as i32,
            ch.tcb, reply_cap);
    }
    crate::driver_launch::trace_port_connect_handoff_probe(32, ch, reply_cap);
    trace_nested_service_reply_path(service_reply_sample, b"receive-next", reply_cap);
    let received = pump_recv(ch, reply_cap);
    crate::driver_launch::trace_port_connect_handoff_probe(33, ch, reply_cap);
    received
}

/// Correlate one deferred service Reply with its physical send and receive branch. The
/// sample is assigned at the nested owner, so other hot Reply paths do not exhaust this log.
fn trace_nested_service_reply_path(sample: Option<u64>, stage: &[u8], reply: u64) {
    let Some(sample) = sample else { return; };
    crate::print_str(b"[nested-service-reply-path] sample/stage/reply=");
    crate::print_u64(sample);
    crate::print_str(b"/");
    crate::print_str(stage);
    crate::print_str(b"/");
    crate::print_u64(reply);
    crate::print_str(b"\n");
}

/// The outcome of one pump: `(status, completed)`. `completed=true` iff the server re-parked at its
/// dispatch loop (sent `dispatch_label`); `false` = it hit a wall (fault we won't demand-map).
#[derive(Clone, Copy)]
pub(crate) struct PumpResult {
    pub dispatch_return_receipt: Option<nt_user_callback::DispatchReturnReceipt>,
    pub dispatch_return: Option<nt_user_callback::DispatchReturn>,
    pub status: i32,
    /// Pointer-width dispatch return. For IRP components this mirrors `status`; for win32k it is
    /// the full handler RAX, needed by NtUser/NtGdi APIs that return handles or LONG_PTR values.
    pub result: u64,
    /// Canonical Reply snapshot after the last shared Call adoption; callers retain this snapshot
    /// while the shared ingress owner retains capability and parked-wait ownership.
    pub reply_cap: u64,
    pub completed: bool,
    /// Authenticated secondary-startup publication words; the startup owner validates the receipt.
    pub startup_stack_receipt: Option<[u64; 5]>,
    pub callback_suspended: bool,
    /// The component is blocked in its provider-wait rendezvous and its reply object remains bound.
    /// Exact bytes captured when the provider's labelled Call reached this pump. A provider
    /// wait and receive handoff are mutually exclusive exits from one segment.
    exclusive_stop: PumpExclusivePayload,
    /// A labelled Call whose physical identity or lane page was refused. This is retained
    /// independently of an admitted provider-wait request or deferred service work.
    pub provider_wait_capture_refusal: Option<ProviderWaitCaptureRefusal>,
    /// Other component services can suspend without issuing a provider wait request.
    service_deferred: bool,
    /// The component is blocked in an ordinary retained LPC request/reply rendezvous.
    pub lpc_wait_suspended: bool,
    /// The request remains live while IRQ scheduler work runs. Continue its receive half on this
    /// reply object with the same accounting; do not replay an initial request or callback resume.
    pub scheduler_yielded: bool,
    pub service_wait_yield: Option<crate::win32k_glue::ServiceWaitYield>,
    pub nested_acknowledged_wait_yield: bool,
    pub maintenance_yield: Option<crate::win32k_glue::RootMaintenanceYield>,
    /// Exact parked-parent selector; the physical owner retains the Reply and restoration state.
    pub nested_restore_yield: Option<shared_ingress::owner::runtime::nested::NestedRestoreTicket>,
    /// Intentional child work is selected outside this pump's stack. A ticket only locates the
    /// parked parent; the native owner must authenticate its physical identity before restore.
    pub nested_child_work: Option<NestedChildWorkState>,
    /// An uncertain restore is fenced by its owner and must never be retried or redispatched.
    pub nested_restore_quarantined: Option<shared_ingress::owner::runtime::nested::NestedRestoreTicket>,
    /// The exact exception walk lease is retained with this receive half across parent restore.
    pub nested_restore_seh_retained: bool,
    /// The true service result and still-bound physical Reply. A nested parent owner decides
    /// whether its exact page is active before this Reply may be sent.
    pub gui_copyout_reply: Option<GuiCopyoutReply>,
    /// Exact provider request and still-bound Reply after a no-effect pool lock refusal.
    pub gui_copyout_pending: Option<GuiCopyoutPending>,
    /// The adapter refused this dispatch before the component was entered: no request was
    /// delivered, so the target keeps its retained Call and remains dispatchable.
    pub refused_before_entry: bool,
    /// Wall diagnostics (only meaningful when `!completed`).
    pub wall_ip: u64,
    pub wall_addr: u64,
    pub wall_label: u64,
    pub wall_flags: u64,
    pub wall_exception: u64,
    pub wall_code: u64,
    pub faults: u64,
    pub demand: u64,
    /// Messages from the component (service Calls and faults) handled by the pump segment that
    /// produced this result. A scheduler yield with none is a provider that ran without
    /// reaching root at all.
    pub provider_messages: u64,
    accounting: nt_user_host::component_pump::ComponentPumpAccounting,
}


impl PumpResult {
    pub(crate) fn provider_wait_request(&self) -> Option<nt_provider_wait::ProviderWaitRequest> {
        self.exclusive_stop.provider_wait()
    }

    /// The single stop this pump result represents (#671). Every Win32k pump path matches on
    /// this one classification instead of testing the stop flags in its own order.
    pub(crate) fn pause(&self) -> nt_user_host::pump_pause::PumpPause {
        nt_user_host::pump_pause::PumpPause::classify(nt_user_host::pump_pause::PumpStops {
            completed: self.completed,
            capture_refused: self.provider_wait_capture_refusal.is_some(),
            receive: self.receive_yield().is_some(),
            service_wait: self.service_wait_yield.is_some(),
            root_maintenance: self.maintenance_yield.is_some(),
            nested_restore: self.nested_restore_yield.is_some(),
            nested_child_ready: matches!(self.nested_child_work,
                Some(NestedChildWorkState::Ready(_))),
            nested_child_quarantined: matches!(self.nested_child_work,
                Some(NestedChildWorkState::Quarantined(_))),
            nested_restore_quarantined: self.nested_restore_quarantined.is_some(),
            scheduler: self.scheduler_yielded,
            callback: self.callback_suspended,
            provider_wait_request: self.provider_wait_request().is_some(),
            service_deferred: self.service_deferred && self.provider_wait_request().is_none(),
            lpc_wait: self.lpc_wait_suspended,
            gui_copyout_reply: self.gui_copyout_reply.is_some(),
            gui_copyout_pending: self.gui_copyout_pending.is_some(),
        })
    }

    pub(crate) fn provider_wait_suspended(&self) -> bool {
        self.provider_wait_request().is_some() || self.service_deferred
    }

    /// A semantic service parked this dispatch's own Call before the shared receive saw a wait.
    pub(crate) fn service_wait_deferred(&self) -> bool {
        self.service_deferred && self.provider_wait_request().is_none()
    }

    /// An entered hosted File service may stop on its own retained Call before the shared
    /// receive observes the wait. Promote that stop only after the ingress owner proves the
    /// exact parked route, dispatch, Reply and token. The resulting receive continuation never
    /// resends the original request or service Reply.
    pub(crate) fn promote_deferred_service_wait(
        &mut self,
        wait: crate::win32k_glue::ServiceWaitYield,
    ) -> bool {
        if !self.service_wait_deferred()
            || self.service_wait_yield.is_some()
            || self.refused_before_entry || self.wall_label != 0 || self.wall_exception != 0
            || self.reply_cap == 0 || self.reply_cap != wait.reply || wait.token == 0
            || wait.route.identity().lane != wait.dispatch.lane()
        {
            return false;
        }
        let mut converted = *self;
        converted.service_deferred = false;
        converted.service_wait_yield = Some(wait);
        if !converted.is_service_wait_yield() {
            return false;
        }
        *self = converted;
        true
    }

    pub(crate) fn receive_yield(&self) -> Option<crate::win32k_glue::ReceiveYield> {
        self.exclusive_stop.receive()
    }

    /// The dispatch suspended with its publication still on the shared page: some pending
    /// owner (callback frame, wait, yield or nested row) will resume it.
    pub(crate) fn page_yielded(&self) -> bool {
        self.callback_suspended || self.provider_wait_suspended() || self.lpc_wait_suspended
            || self.receive_yield().is_some() || self.service_wait_yield.is_some()
            || self.maintenance_yield.is_some() || self.nested_restore_yield.is_some()
            || self.nested_restore_quarantined.is_some()
            || self.gui_copyout_reply.is_some() || self.gui_copyout_pending.is_some()
    }

    /// An adapter's genuine admission failure, never a provider completion or resumable yield.
    pub(crate) fn refused(status: i32, reply_cap: u64) -> Self {
        Self {
            dispatch_return_receipt: None,
            dispatch_return: None,
            status,
            result: status as u32 as u64,
            reply_cap,
            completed: false,
            startup_stack_receipt: None,
            callback_suspended: false,
            exclusive_stop: PumpExclusivePayload::None,
            provider_wait_capture_refusal: None,
            service_deferred: false,
            lpc_wait_suspended: false,
            scheduler_yielded: false,
            service_wait_yield: None, nested_acknowledged_wait_yield: false,
            maintenance_yield: None,
            nested_restore_yield: None,
            nested_child_work: None,
            nested_restore_quarantined: None,
            nested_restore_seh_retained: false,
            gui_copyout_reply: None,
            gui_copyout_pending: None,
            refused_before_entry: true,
            wall_ip: 0,
            wall_addr: 0,
            wall_label: 0,
            wall_flags: 0,
            wall_exception: 0,
            wall_code: 0,
            faults: 0,
            demand: 0,
            provider_messages: 0,
            accounting: nt_user_host::component_pump::ComponentPumpAccounting::new(false),
        }
    }

    fn is_receive_yield(&self) -> bool {
        self.reply_cap != 0
            && (self.scheduler_yielded || self.receive_yield().is_some())
            && self.service_wait_yield.is_none()
            && self.maintenance_yield.is_none()
            && self.nested_restore_yield.is_none()
            && self.nested_child_work.is_none()
            && self.nested_restore_quarantined.is_none()
            && !self.completed
            && !self.callback_suspended
            && !self.provider_wait_suspended()
            && !self.lpc_wait_suspended
    }

    pub(crate) fn is_service_wait_yield(&self) -> bool {
        self.reply_cap != 0
            && self.service_wait_yield.is_some()
            && !self.nested_acknowledged_wait_yield
            && self.receive_yield().is_none()
            && self.maintenance_yield.is_none()
            && self.nested_restore_yield.is_none()
            && self.nested_child_work.is_none()
            && self.nested_restore_quarantined.is_none()
            && !self.scheduler_yielded
            && !self.completed
            && !self.callback_suspended
            && !self.provider_wait_suspended()
            && !self.lpc_wait_suspended
    }

    pub(crate) fn is_nested_acknowledged_wait_yield(&self) -> bool {
        let mut ordinary = *self;
        ordinary.nested_acknowledged_wait_yield = false;
        self.nested_acknowledged_wait_yield && ordinary.is_service_wait_yield()
    }
}

/// One operation on a dedicated hosted-interrupt lane. The component remains blocked in its
/// completion `Call` between commands, so bootstrapping starts with a receive and every later
/// command replies to that exact parked call before receiving its completion.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum HostedIrqExchangeAction {
    ReplyToken {
        identity: nt_hosted_runtime::HostedIrqLaneIdentity,
        token: nt_hosted_runtime::HostedIrqArenaToken,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum HostedIrqExchangeMessage {
    Ready,
    Token(nt_hosted_runtime::HostedIrqArenaToken),
    Wall,
}

/// Raw IRQ-lane transport result. Unlike [`PumpResult`], this never reads a component request bank
/// or updates the ordinary IRP/syscall dispatch counters.
#[derive(Clone, Copy)]
pub(crate) struct HostedIrqExchangeResult {
    pub reply_cap: u64,
    pub message: HostedIrqExchangeMessage,
    pub wall_ip: u64,
    pub wall_addr: u64,
    pub wall_label: u64,
    pub wall_flags: u64,
    pub wall_exception: u64,
    pub wall_code: u64,
    pub faults: u64,
    pub demand: u64,
    pub parent: IrqExchangeParent,
    /// Present when an entered root exchange walled. The broker owns the arena and its leases.
    pub wall: Option<IrqExchangeWall>,
}

#[derive(Clone, Copy)]
pub(crate) struct IrqExchangeWall {
    pub route: nt_component_suspension::peer_registry::PeerRoute,
    pub dispatch: nt_component_suspension::LaneDispatchIdentity,
    pub execution_stopped: bool,
}

/// What became of the invocation the IRQ exchange parked (#333). A refused restore is never a
/// panic: the dropped handle hands the exact row to the root, which retries it before admitting
/// new work while the refusal is proven free of native effects.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum IrqExchangeParent {
    /// No lane was running, or the parked parent was restored.
    Restored,
    /// The restore was refused; the root owns the parked row.
    RootQueued,
}

/// The exchange could not park the current invocation; nothing was sent to the IRQ lane.
#[derive(Clone, Copy, Debug)]
pub(crate) struct IrqExchangeParkRefused;

/// Screen a bound executive notification without running ordinary scheduler work recursively from
/// an interrupt lane. Hardware IRQs remain latched for the outer service loop. A timer tick is
/// recorded and acknowledged only far enough to prevent its level-triggered source from starving
/// the lane endpoint; wait queues and timer callbacks remain deferred.
#[inline]
unsafe fn hosted_irq_exchange_event(badge: u64) -> bool {
    let timer = crate::badge_has_delay_timer(badge);
    let irq_lines = crate::driver_launch::latch_hosted_irq_badge(badge);
    if !timer && irq_lines == 0 {
        return false;
    }
    if timer {
        crate::DELAY_TIMER_TICKS_PENDING.fetch_add(1, Ordering::Relaxed);
        crate::PUMP_TIMER_TICKS_ABSORBED.fetch_add(1, Ordering::Relaxed);
        crate::delay_timer_nested_ack();
    }
    true
}

#[inline(never)]
unsafe fn hosted_irq_recv(
    ch: &PumpChannel,
    identity: nt_hosted_runtime::HostedIrqLaneIdentity,
    expected_badge: u64,
) -> PumpMessage {
    use shared_ingress::owner::runtime;
    let Ok(Some(route)) = runtime::channel_route(ch) else { return PumpMessage::transport_wall(); };
    if route.badge() != expected_badge
        || !matches!(runtime::physical_source(route), Ok(source)
            if source.kind == runtime::PhysicalSourceKind::Interrupt(identity))
    { return PumpMessage::transport_wall(); }
    loop {
        match runtime::next_message(route) {
            Ok(Some((reply, message))) => {
                let completion = message.info() >> 12 == ch.dispatch_label;
                if !completion && runtime::adopt(route, reply).is_err() {
                    return PumpMessage::transport_wall();
                }
                let mut message = PumpMessage::from_received(message);
                if !completion { message.shared_reply = Some(reply); }
                return message;
            }
            Ok(None) => {}
            Err(_) => return PumpMessage::transport_wall(),
        }
        let Ok(dispatch) = runtime::dispatch(route) else { return PumpMessage::transport_wall(); };
        match runtime::receive(nt_component_suspension::IngressExecutionOwner::Dispatch(dispatch), ch.tcb, true, false) {
            Ok(runtime::Arrival::Hosted) => {}
            Ok(runtime::Arrival::Call { .. }) => {}
            Ok(runtime::Arrival::Notification(message)) => {
                hosted_irq_exchange_event(message.badge());
                if pump_deadman_tripped() { return PumpMessage::deadman_wall(); }
            }
            Err(_) => return PumpMessage::transport_wall(),
        }
    }
}

#[inline(never)]
unsafe fn hosted_irq_reply_recv(
    ch: &PumpChannel,
    reply_cap: u64,
    reply_len: u64,
    reply: [u64; 4],
    identity: nt_hosted_runtime::HostedIrqLaneIdentity,
    expected_badge: u64,
) -> PumpMessage {
    if !shared_pump::reply(ch, reply_cap, reply_len, reply) {
        return PumpMessage::transport_wall();
    }
    // This path only latches notifications; it must not run ordinary provider request handlers.
    hosted_irq_recv(ch, identity, expected_badge)
}

/// Exchange one command with an enrolled hosted-interrupt lane. This protocol deliberately has a
/// much smaller service surface than the normal component pump: completion, demand faults,
/// authenticated inline CR8 reads, and explicitly granted I/O faults. An ordinary
/// `FSD_SERVICE_*` request is a fatal protocol wall because servicing it could touch the parked
/// component's fixed request bank.
pub(crate) unsafe fn component_hosted_irq_exchange(
    ch: &PumpChannel,
    action: HostedIrqExchangeAction,
    expected_badge: u64,
    completion_label: u64,
    root_owned: bool,
) -> Result<HostedIrqExchangeResult, IrqExchangeParkRefused> {
    use shared_ingress::owner::runtime;
    let mut parent = runtime::nested::park_current().map_err(|_| IrqExchangeParkRefused)?;
    let route = runtime::channel_route(ch).expect("IRQ physical source").expect("enrolled IRQ source");
    let dispatch = runtime::admit(route).expect("admit retained IRQ completion Call");
    let mut channel = *ch;
    channel.reply_cap = runtime::current_reply(route).expect("IRQ canonical Reply");
    let ch = &mut channel;
    let (identity, replying_to) = match action {
        HostedIrqExchangeAction::ReplyToken { identity, token } => (identity, Some(token)),
    };
    let mut msg = match action {
        HostedIrqExchangeAction::ReplyToken { token, .. } => {
            hosted_irq_reply_recv(
                ch, ch.reply_cap, 4, token.transport_words(), identity, expected_badge,
            )
        }
    };
    let mut outcome = PumpLoopOutcome::new();
    let mut message = HostedIrqExchangeMessage::Wall;
    loop {
        if let Some(reply) = msg.shared_reply { ch.reply_cap = reply; }
        msg.restore_received();
        let label = msg.label();
        let length = msg.mi & 0x7f;
        if msg.badge != expected_badge {
            outcome.wall(msg);
            break;
        }
        if label == completion_label {
            if msg.mi & 0xfff == 4 && length == 4 {
                message = match nt_hosted_runtime::decode_hosted_irq_transport_message(
                    identity,
                    replying_to,
                    [msg.m0, msg.m1, msg.m2, msg.m3],
                ) {
                    Some(nt_hosted_runtime::HostedIrqTransportMessage::Ready) => {
                        HostedIrqExchangeMessage::Ready
                    }
                    Some(nt_hosted_runtime::HostedIrqTransportMessage::Token(token)) => {
                        HostedIrqExchangeMessage::Token(token)
                    }
                    None => HostedIrqExchangeMessage::Wall,
                };
            }
            if message == HostedIrqExchangeMessage::Wall {
                outcome.wall(msg);
            } else {
                outcome.completed = true;
            }
            break;
        }
        if label == 6 {
            outcome.accounting.record_fault();
            if !pump_service_vm_fault(
                ch,
                label,
                msg.m0,
                msg.m1,
                msg.m3,
                outcome.accounting.faults(),
                outcome.accounting.demand(),
            ) {
                outcome.wall(msg);
                break;
            }
            outcome.accounting.record_demand();
            msg = hosted_irq_reply_recv(ch, ch.reply_cap, 0, [0; 4], identity, expected_badge);
            continue;
        }
        if label == 3 {
            let irq_shared = crate::driver_launch::hosted_irq_port_fault_shared_va(
                ch, ch.reply_cap, identity, expected_badge,
            );
            if let Some(next_ip) = irq_shared.and_then(|shared_va| {
                pump_service_io_port_fault(ch, shared_va, ch.reply_cap, msg.m0, msg.m3)
            }) {
                msg = hosted_irq_reply_recv(
                    ch, ch.reply_cap, 1, [next_ip, 0, 0, 0], identity, expected_badge,
                );
                continue;
            }
            match crate::driver_launch::hosted_driver_cr8_fault::service(
                ch, ch.reply_cap, msg.badge, label, [msg.m0, msg.m1, msg.m2, msg.m3, msg.m4],
            ) {
                crate::driver_launch::hosted_driver_cr8_fault::Cr8FaultOutcome::Applied => {
                    msg = hosted_irq_reply_recv(
                        ch, ch.reply_cap, 0, [0; 4], identity, expected_badge,
                    );
                    continue;
                }
                crate::driver_launch::hosted_driver_cr8_fault::Cr8FaultOutcome::Rejected => {
                    outcome.wall(msg);
                    break;
                }
                crate::driver_launch::hosted_driver_cr8_fault::Cr8FaultOutcome::Unrelated => {}
            }
        }
        outcome.wall(msg);
        break;
    }
    if let HostedIrqExchangeMessage::Token(token) = message {
        runtime::complete_protocol(route, dispatch, ch.reply_cap, completion_label, &token.transport_words())
            .expect("authenticate IRQ arena-token completion");
    }
    let wall = if message == HostedIrqExchangeMessage::Wall {
        // Nested exchange services can still own a live marshalling tail or a parked physical
        // parent. Until those owners support a retained exit, preserve their existing fence.
        if !root_owned || parent.is_some() {
            pump_suspend_walled_component(ch, outcome);
            unreachable!("nested IRQ wall returned without settling its owners");
        }
        let source = trace_pump_wall(ch, outcome, route);
        let exact_irq = route.badge() == expected_badge
            && source.is_ok_and(|source| {
                source.kind == runtime::PhysicalSourceKind::Interrupt(identity)
            });
        let execution_stopped = exact_irq
            && runtime::quarantine_wall_dispatch(route, dispatch, ch.reply_cap).is_ok();
        crate::print_str(if execution_stopped {
            b" -> IRQ execution stopped; arena remains owned\n"
        } else {
            b" -> IRQ execution uncertain; arena remains owned\n"
        });
        Some(IrqExchangeWall { route, dispatch, execution_stopped })
    } else {
        None
    };
    let parent = if wall.is_some() || runtime::nested::restore(&mut parent).is_ok() {
        IrqExchangeParent::Restored
    } else {
        IrqExchangeParent::RootQueued
    };
    Ok(HostedIrqExchangeResult {
        reply_cap: ch.reply_cap,
        message,
        wall_ip: outcome.wall_ip,
        wall_addr: outcome.wall_addr,
        wall_label: outcome.wall_label,
        wall_flags: outcome.wall_flags,
        wall_exception: outcome.wall_exception,
        wall_code: outcome.wall_code,
        faults: outcome.accounting.faults(),
        demand: outcome.accounting.demand(),
        parent,
        wall,
    })
}

/// Drive ONE request to a Family-A dispatch server: wake the parked server with `dispatch_label`,
/// demand-map its page faults against `pml4`, and return when it re-parks (completed) or walls.
///
/// The caller MUST have already filled the shared-frame request fields (the IRP struct build for
/// the FSD / the SSN+args for win32k) — the pump owns only the IPC + fault engine, not the KIND-
/// specific marshal. On completion the pump reads `SH_REQ_STATUS` at the offset appropriate to
/// `caps.kind` (0x70 Irp / 0x78 Syscall). This is the ONE loop `npfs_dispatch_irp` (Step 1) and
/// `load_driver`'s init loop (Step 1) and `win32k_dispatch_wide` (Step 4) converge onto.
///
/// On a COMPLETED dispatch (server re-parked) the pump bumps [`HARNESS_IRP_DISPATCHES`] /
/// [`HARNESS_SYSCALL_DISPATCHES`] per `caps.kind` — the durable proof the traffic is on the harness.
pub(crate) unsafe fn component_pump(ch: &PumpChannel) -> PumpResult {
    if ch.caps.kind == ReqKind::Irp || ch.caps.kernel_irq_yield {
        crate::dispatcher_bootstrap::request_receive_checkpoint();
    }
    component_pump_inner(ch, PumpResume::None)
}

/// Continue the receive half of an entered pump. IRQ yield may follow an already transmitted
/// reply: neither the request tag nor any reply half may be sent again. The caller retains the
/// invocation's channel/authority and scheduler scope across this operation.
pub(crate) unsafe fn component_pump_continue_receive(
    ch: &PumpChannel,
    previous: &PumpResult,
) -> Result<PumpResult, u32> {
    if !receive_continuation_authorized(ch, previous) {
        return Err(nt_process::STATUS_INVALID_PARAMETER);
    }
    component_pump_continue_receive_half(ch, previous, false, false)
}

/// Root's own share of the root-global work while a parked queued callback holds it (#382
/// C'): the work a driver-turn member never runs and a pump receive ran inline before T3. The
/// timer, IRQ and DPC service, the nested root progress pass (each step bracketed as in a
/// pump; with no running lane it parks nothing), and an autonomous system-thread Call unless
/// the registry journal owns the volume.
///
/// No acknowledged retained service is resumed here: that leaves its lane Running, and only
/// the pump that then receives on it (or `root_progress_pass`'s outer run) drives it. This
/// park drives no lane, so root's next receive would meet it undriven. A member's pump still
/// resumes its own route; a foreign due wait waits for the callback to settle.
///
/// The receipt separates a completed empty scheduler service from work reported by the other
/// passes. An autonomous transport refusal keeps its owner's entered state: `Err`.
pub(crate) struct ParkedCallbackRootService {
    /// The owed timer/IRQ/DPC service returned with its parent restored, even if it was empty.
    pub(crate) scheduler_completed: bool,
    /// The service or subsequent root progress had work to report.
    pub(crate) worked: bool,
}

/// Keep the callback's scheduler service and later exact-owner wait scan visible as separate
/// observations. A refused parent restore is reported distinctly from a completed empty
/// service; neither receipt changes the retained parent.
fn trace_parked_callback_root_service(
    selector: crate::driver_launch::QueuedCallbackSelector,
    // 1: completed, 2: park refused before work, 3: parent restore retained after work.
    scheduler_end: u64, timer_work: u64, irq_lines: u64, dpcs: u64,
    owned_wait: u64, progress: bool, autonomous: Result<bool, ()>,
) {
    static SAMPLES: AtomicU64 = AtomicU64::new(0);
    static INTERESTING: AtomicU64 = AtomicU64::new(0);
    let n = SAMPLES.fetch_add(1, Ordering::Relaxed) + 1;
    let interesting = scheduler_end != 1 || timer_work != 0 || owned_wait != 0;
    let significant = interesting.then(|| INTERESTING.fetch_add(1, Ordering::Relaxed) + 1);
    if n > 64 && !n.is_power_of_two()
        && !significant.is_some_and(|event| event <= 32 || event.is_power_of_two())
    { return; }
    let identity = selector.diagnostic_identity();
    print_str(b"[queued-root-service] n/index/sequence/reply/lane/lane-gen/dispatch-epoch/end/timer/irq/dpc/owned-wait/progress/autonomous/autonomous-error=");
    for value in [n, identity[0], identity[1], identity[9], identity[6], identity[7],
        identity[8], scheduler_end, timer_work, irq_lines, dpcs, owned_wait,
        u64::from(progress), u64::from(autonomous.unwrap_or(false)),
        u64::from(autonomous.is_err())] {
        print_str(b"/"); print_u64(value);
    }
    print_str(b"\n");
}

pub(crate) unsafe fn service_root_for_parked_callback(
    selector: crate::driver_launch::QueuedCallbackSelector,
    action: crate::driver_launch::QueuedCallbackRootAction,
) -> Result<ParkedCallbackRootService, ()> {
    let ((scheduler_end, timer_work, irq_lines, dpcs), scheduler) = {
        let scope = crate::driver_launch::ComponentSchedulerScope::enter();
        // As in `root_progress_pass`: a parent this service could not restore is root's.
        let result = scope.service_irq_yield(0);
        let observation = match &result {
            Ok(sample) => {
                let (timer, irq, dpc) = sample.work_counts();
                (1, timer, irq, dpc)
            }
            Err(crate::driver_launch::SchedulerServiceRefusal::Park) => (2, 0, 0, 0),
            Err(crate::driver_launch::SchedulerServiceRefusal::ParentRetained(_)) =>
                (3, 0, 0, 0),
        };
        // Drop a refused restore before leaving this scheduler scope, as before the receipt.
        (observation, result.ok())
    };
    // The bootstrap timer scan is absent after the live handler takes ownership. Only a
    // waiter bound to this callback's exact parked physical route may be acknowledged here;
    // its member pump will drive that route, while foreign waits remain for the outer loop.
    let owned_wait = if scheduler.is_some() {
        crate::driver_launch::service_queued_callback_owner_due_wait(selector, action)
    } else { 0 };
    let passed = service_parked_provider_progress();
    let autonomous = if crate::writable_fs::volume_owner::owns_volume() {
        Ok(false)
    } else {
        service_threads_beside_callback()
    };
    trace_parked_callback_root_service(selector, scheduler_end, timer_work, irq_lines, dpcs,
        owned_wait, passed, autonomous);
    let autonomous = autonomous?;
    Ok(ParkedCallbackRootService {
        scheduler_completed: scheduler.is_some(),
        worked: scheduler.is_some_and(|sample| !sample.is_empty())
            || owned_wait != 0 || passed || autonomous,
    })
}

/// Give the drivers' own threads a turn beside a parked callback. A callback that yielded has
/// its lane running, perhaps until such a thread lets go of the driver's pool, and root does not
/// receive while a lane runs. Its lane is parked here meanwhile: a thread that has to wait for a
/// service then waits at the root, not with the callback as its enclosing parent.
unsafe fn service_threads_beside_callback() -> Result<bool, ()> {
    use crate::executive_ingress::AutonomousServiceProgress as Progress;
    use shared_ingress::owner::runtime::{self, nested};
    let waits = autonomous_root_chain_waits();
    if !waits && !autonomous_root_chain_fenced() && matches!(runtime::next_autonomous(), Ok(None)) {
        return Ok(false);
    }
    let mut callback = match nested::park_current_service() {
        nested::ServiceParkOutcome::NoRunningLane => None,
        nested::ServiceParkOutcome::Parked(parent) => Some(parent),
        nested::ServiceParkOutcome::RefusedNoEffect(_) => return Ok(false),
        nested::ServiceParkOutcome::Retained(_) => return Err(()),
    };
    if let Some(parent) = callback.as_ref() {
        // The callback's frames left the root stack when it yielded, so an older thread's
        // restore need not wait for it. A refusal only leaves that thread for a later turn.
        let _ = nested::leave_restore_order(parent.ticket());
    }
    let resumed = waits
        && (crate::driver_launch::drive_kept_pumps() != 0) | (redrive_autonomous_roots() != 0);
    let progress = runtime::service_autonomous();
    // As after the scheduler service: root owns the restore of a parent it could not restore here.
    let _ = nested::restore(&mut callback);
    drop(callback);
    match progress {
        Ok(Progress::Progressed | Progress::RootRetained) => Ok(true),
        Ok(Progress::Idle) => Ok(resumed),
        _ => Err(()),
    }
}

/// Drive the shared root storage pass for a parked provider. Its member owns only
/// the next receive, so root must progress registry and WAL work before that retry.
pub(crate) unsafe fn service_parked_provider_progress() -> bool {
    match nested_root_progress::nested_root_progress_pass(
        &nested_root_progress::NestedProgressHost::root(),
    ) {
        nested_root_progress::NestedRootProgress::Progressed => true,
        nested_root_progress::NestedRootProgress::Idle => false,
        nested_root_progress::NestedRootProgress::Stopped(stop) => {
            trace_root_progress_stop(&stop);
            false
        }
    }
}

/// A parked RetryParent can retain an independent reserve holder without owing the member
/// scheduler service. Use the same exact bracket and report only actual holder progress.
pub(crate) unsafe fn service_parked_background_holder(
    scope: crate::outer_native_io::BackgroundHolderScope,
) -> bool {
    // A running lane has its own exact continuation, including ownership of a
    // refused nested restore. The running-lane gate drives it before Receive.
    // With no lane running, the common bracket has no parent ticket to transfer.
    if shared_ingress::owner::runtime::running_lane().is_some() {
        return false;
    }
    match nested_root_progress::nested_background_holder_pass(
        &nested_root_progress::NestedProgressHost::root(), scope,
    ) {
        nested_root_progress::NestedRootProgress::Progressed => true,
        nested_root_progress::NestedRootProgress::Idle => false,
        nested_root_progress::NestedRootProgress::Stopped(stop) => {
            trace_root_progress_stop(&stop);
            false
        }
    }
}

/// Bounded evidence that a driver-turn member's pump reached an idle receive with no yield of
/// its own to return the receive to its owner (#382 T3 C'): its park refused it before any
/// post or Reply. The first eight, then powers of two.
pub(crate) fn trace_member_idle_park_refused(
    kind: ReqKind, child_work: bool, route: nt_component_suspension::peer_registry::PeerRoute,
) {
    static REFUSED: AtomicU64 = AtomicU64::new(0);
    let n = REFUSED.fetch_add(1, Ordering::Relaxed) + 1;
    if n > 8 && !n.is_power_of_two() { return; }
    crate::print_str(b"[executor-turn] idle-park-refused kind=");
    crate::print_str(match kind {
        ReqKind::Irp => b"irp",
        ReqKind::Syscall => b"syscall",
    });
    crate::print_str(b" child-work=");
    crate::print_u64(u64::from(child_work));
    crate::print_str(b" route=");
    crate::print_u64(route.badge());
    crate::print_str(b"\n");
}

/// Bounded evidence that root's own progress pass stopped at a step; the step's work stays
/// pending for its next pass.
fn trace_root_progress_stop(stop: &nested_root_progress::NestedRootStop) {
    static STOPS: AtomicU64 = AtomicU64::new(0);
    let n = STOPS.fetch_add(1, Ordering::Relaxed) + 1;
    if n > 8 && !n.is_power_of_two() { return; }
    crate::print_str(match stop {
        nested_root_progress::NestedRootStop::Wall => b"[root-progress-pass] stopped=wall n=",
        nested_root_progress::NestedRootStop::RestoreRefused(_) =>
            b"[root-progress-pass] stopped=restore-refused n=",
    });
    crate::print_u64(n);
    crate::print_str(b"\n");
}

/// Continue only the receive half after this invocation's scheduler has serviced IRQ/timer
/// demand. The service pass retains the physical Call and Reply; no request is sent again.
pub(crate) unsafe fn component_pump_continue_receive_after_scheduler_service(
    ch: &PumpChannel,
    previous: &PumpResult,
) -> Result<PumpResult, u32> {
    if !previous.scheduler_yielded || !receive_continuation_authorized(ch, previous) {
        return Err(nt_process::STATUS_INVALID_PARAMETER);
    }
    component_pump_continue_receive_half(ch, previous, true, false)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ReceiveContinueError {
    BusyNoEffect,
    Refused(u32),
}

impl ReceiveContinueError {
    const fn status(self) -> u32 {
        match self {
            Self::BusyNoEffect => nt_process::STATUS_INSUFFICIENT_RESOURCES,
            Self::Refused(status) => status,
        }
    }
}

/// Only the retained child owner can retry a final physical-admission Busy. The scheduler
/// service is already consumed, so this entry continues its receive without replaying service.
pub(crate) unsafe fn component_pump_continue_retained_scheduler_receive(
    ch: &PumpChannel, previous: &PumpResult,
) -> Result<PumpResult, ReceiveContinueError> {
    if !previous.scheduler_yielded || !receive_continuation_authorized(ch, previous) {
        return Err(ReceiveContinueError::Refused(nt_process::STATUS_INVALID_PARAMETER));
    }
    component_pump_continue_receive_half_scoped(
        ch, previous, true, false, true, None, false, None, true, false,
    )
}

unsafe fn receive_continuation_authorized(ch: &PumpChannel, previous: &PumpResult) -> bool {
    previous.is_receive_yield()
        && (ch.caps.kind == ReqKind::Irp || ch.caps.kernel_irq_yield
            || previous.receive_yield().is_some_and(|yielded|
                crate::win32k_glue::receive_continuation_is_current(ch, yielded)))
        && (!ch.caps.kernel_irq_yield || previous.reply_cap == ch.reply_cap)
}

/// Authenticate a parked service-wait continuation before anything is sent to the provider.
/// A refusal here is proven pre-effect: no Reply, request or shared-page write has occurred.
pub(crate) unsafe fn service_wait_continuation_authority(
    ch: &PumpChannel,
    previous: &PumpResult,
) -> Result<(), u32> {
    let yielded = previous.is_service_wait_yield();
    let reply_matches = previous.service_wait_yield.is_some_and(|wait| previous.reply_cap == wait.reply);
    let stale = previous.service_wait_yield.map(|wait|
        crate::win32k_glue::service_wait_continuation_is_current(ch, wait).err().map(|stale| {
            crate::win32k_glue::trace_service_wait_stale(ch, wait, stale);
            stale
        }));
    let current = matches!(stale, Some(None));
    if !yielded || !reply_matches || !current {
        static SERVICE_WAIT_REJECTIONS: AtomicU64 = AtomicU64::new(0);
        if SERVICE_WAIT_REJECTIONS.fetch_add(1, Ordering::Relaxed) < 8 {
            print_str(b"[service-wait-resume] stage=authority yield/reply/current/channel-reply=");
            print_u64(yielded as u64); print_str(b"/"); print_u64(reply_matches as u64);
            print_str(b"/"); print_u64(current as u64);
            print_str(b"/"); print_u64(ch.reply_cap);
            print_str(b"\n");
        }
        return Err(nt_process::STATUS_INVALID_PARAMETER);
    }
    Ok(())
}

/// Resume only the receive half after the exact external service wait has been ACKed and
/// retired by the root owner. Its prior request and service Reply must never be sent again.
pub(crate) unsafe fn component_pump_continue_service_wait(
    ch: &PumpChannel,
    previous: &PumpResult,
) -> Result<PumpResult, u32> {
    service_wait_continuation_authority(ch, previous)?;
    component_pump_continue_receive_half(ch, previous, false, false)
}

/// Continue only the receive half of an ordinary File dispatch whose own wait was parked
/// (#420, #427 A). The wake already replied the parked Call; the shared receive collects the
/// provider's next Call. A refusal here is proven pre-effect.
pub(crate) unsafe fn component_pump_continue_dispatch_wait(
    ch: &PumpChannel,
    previous: &PumpResult,
) -> Result<PumpResult, u32> {
    use shared_ingress::owner::runtime;
    let current = previous.service_wait_yield.is_some_and(|wait| {
        previous.reply_cap == wait.reply
            && ch.reply_cap == wait.reply
            && wait.route.identity().lane == wait.dispatch.lane()
            && runtime::channel_route(ch).ok().flatten() == Some(wait.route)
            && runtime::dispatch(wait.route).ok() == Some(wait.dispatch)
            && runtime::current_reply(wait.route).ok() == Some(wait.reply)
    });
    if !previous.is_service_wait_yield() || ch.kernel_caller.is_some()
        || ch.caps.kind != ReqKind::Irp || !ch.caps.parked_dispatch_yield || !current
    {
        return Err(nt_process::STATUS_INVALID_PARAMETER);
    }
    component_pump_continue_receive_half(ch, previous, false, false)
}

/// Continue a nested File owner's ACKed service wait after its enclosing parent has parked.
/// The saved Call was already replied; this entry performs only the receive half. This is a
/// different authority from a root File's parked-dispatch yield.
pub(crate) unsafe fn component_pump_continue_nested_acknowledged_wait(
    ch: &PumpChannel,
    previous: &PumpResult,
) -> Result<PumpResult, u32> {
    use shared_ingress::owner::runtime;
    let current = previous.service_wait_yield.is_some_and(|wait| {
        previous.reply_cap == wait.reply
            && ch.reply_cap == wait.reply
            && wait.route.identity().lane == wait.dispatch.lane()
            && runtime::channel_route(ch).ok().flatten() == Some(wait.route)
            && runtime::dispatch(wait.route).ok() == Some(wait.dispatch)
            && runtime::current_reply(wait.route).ok() == Some(wait.reply)
            && runtime::service_wait_resumed_for_receive_exact(
                wait.route, wait.dispatch, wait.reply, wait.token,
            ).ok() == Some(true)
    });
    if !previous.is_nested_acknowledged_wait_yield()
        || !ch.caps.nested_acknowledged_wait_yield
        || ch.kernel_caller.is_some()
        || ch.caps.kind != ReqKind::Irp || !current
    {
        return Err(nt_process::STATUS_INVALID_PARAMETER);
    }
    component_pump_continue_receive_half(ch, previous, false, false)
}

/// Continue only the receive half of a kernel job whose own service Call was parked on an
/// inline source terminal. Its retained activation has already claimed this one entry after
/// that terminal's acknowledgement; neither the request nor the service Reply is sent again.
pub(crate) unsafe fn component_pump_continue_kernel_source_work(
    ch: &PumpChannel,
    previous: &PumpResult,
) -> Result<PumpResult, u32> {
    let current = previous.service_wait_yield.is_some_and(|wait| {
        use shared_ingress::owner::runtime;
        previous.reply_cap == wait.reply
            && ch.reply_cap == wait.reply
            && wait.route.identity().lane == wait.dispatch.lane()
            && runtime::channel_route(ch).ok().flatten() == Some(wait.route)
            && runtime::dispatch(wait.route).ok() == Some(wait.dispatch)
            && runtime::current_reply(wait.route).ok() == Some(wait.reply)
    });
    if !previous.is_service_wait_yield() || ch.kernel_caller.is_none()
        || ch.caps.kind != ReqKind::Syscall || !current
    {
        return Err(nt_process::STATUS_INVALID_PARAMETER);
    }
    component_pump_continue_receive_half(ch, previous, false, false)
}

/// Continue only the receive half of the exact maintenance-parked syscall. The root owns its
/// original Reply and physical hold until its typed lane and shared snapshot are restored.
pub(crate) unsafe fn component_pump_continue_root_maintenance(
    ch: &PumpChannel,
    previous: &PumpResult,
) -> Result<PumpResult, u32> {
    let current = previous.maintenance_yield.is_some_and(|yielded| {
        previous.reply_cap == yielded.reply
            && crate::win32k_glue::root_maintenance_continuation_is_current(ch, yielded)
    });
    if !current || previous.completed || previous.callback_suspended
        || previous.provider_wait_suspended() || previous.lpc_wait_suspended
        || previous.receive_yield().is_some()
        || previous.service_wait_yield.is_some()
        || previous.nested_restore_yield.is_some()
        || previous.nested_child_work.is_some()
        || previous.nested_restore_quarantined.is_some()
        || previous.scheduler_yielded
    {
        return Err(nt_process::STATUS_INVALID_PARAMETER);
    }
    component_pump_continue_receive_half(ch, previous, false, false)
}

/// The parent restore and receive continuation are separate acknowledged effects. A refused
/// receive preflight must never cause another physical release attempt.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum NestedParentRestoreOutcome {
    Restored,
    Retryable,
    Quarantined,
}

/// Retry only an exact retained parent restoration. This stage performs no receive and never
/// redelivers the original dispatch Call.
pub(crate) unsafe fn component_pump_restore_nested_parent(
    ch: &PumpChannel,
    previous: &PumpResult,
) -> Result<NestedParentRestoreOutcome, u32> {
    use shared_ingress::owner::runtime;
    let Some(ticket) = previous.nested_restore_yield else {
        return Err(nt_process::STATUS_INVALID_PARAMETER);
    };
    let route = runtime::channel_route(ch)
        .map_err(|_| nt_process::STATUS_INVALID_PARAMETER)?
        .ok_or(nt_process::STATUS_INVALID_PARAMETER)?;
    if previous.reply_cap == 0 || previous.completed || previous.callback_suspended
        || previous.provider_wait_suspended() || previous.lpc_wait_suspended
        || previous.scheduler_yielded || previous.receive_yield().is_some()
        || previous.service_wait_yield.is_some() || previous.maintenance_yield.is_some()
        || previous.nested_child_work.is_some()
        || previous.nested_restore_quarantined.is_some()
        || !runtime::nested::ticket_matches_channel(ticket, route, previous.reply_cap)
    {
        return Err(nt_process::STATUS_INVALID_PARAMETER);
    }
    if autonomous_continuation_parent_fenced(ticket) { return Ok(NestedParentRestoreOutcome::Quarantined); }
    if autonomous_continuation_parent_current(ticket) {
        if autonomous_continuation_parent_due(ticket) {
            let _ = redrive_autonomous_continuation(Some(ticket));
        }
        if autonomous_continuation_parent_fenced(ticket) { return Ok(NestedParentRestoreOutcome::Quarantined); }
        if !runtime::nested::restore_ready_ticket(ticket) {
            return Ok(if runtime::nested::pending_ticket(ticket) {
                NestedParentRestoreOutcome::Retryable
            } else { NestedParentRestoreOutcome::Quarantined });
        }
    }
    if runtime::nested::restore_pending_ticket(ticket).is_err() {
        if runtime::nested::pending_ticket(ticket) {
            // Pure preflight refusal: the same owner row still has exact retry authority.
            return Ok(NestedParentRestoreOutcome::Retryable);
        }
        return Ok(NestedParentRestoreOutcome::Quarantined);
    }
    Ok(NestedParentRestoreOutcome::Restored)
}

/// The outer owner calls this only after it recorded the acknowledged parent restore. A refused
/// SEH lease claim returns before receiving; any returned PumpResult owns the entered receive.
pub(crate) unsafe fn component_pump_continue_nested_restore_receive(
    ch: &PumpChannel,
    previous: &PumpResult,
) -> Result<PumpResult, u32> {
    use shared_ingress::owner::runtime;
    let Some(ticket) = previous.nested_restore_yield else {
        return Err(nt_process::STATUS_INVALID_PARAMETER);
    };
    let route = runtime::channel_route(ch)
        .map_err(|_| nt_process::STATUS_INVALID_PARAMETER)?
        .ok_or(nt_process::STATUS_INVALID_PARAMETER)?;
    if route != ticket.identity().route()
        || runtime::dispatch(route).ok() != Some(ticket.identity().dispatch())
        || runtime::current_reply(route).ok() != Some(previous.reply_cap)
    {
        return Err(nt_process::STATUS_INVALID_PARAMETER);
    }
    component_pump_continue_receive_half_scoped(
        ch, previous, false, previous.nested_restore_seh_retained, true, None, true, None, false, false,
    ).map_err(ReceiveContinueError::status)
}

/// Autonomous owners retain their own terminal retirement. Continue the exact restored
/// receive half through the existing deferred-Reply and SEH machinery without the common
/// dispatch wall finalizer (which would retire the same worker before its owner sees it).
unsafe fn component_pump_continue_autonomous_restore_receive(
    ch: &PumpChannel, previous: &PumpResult,
) -> Result<PumpResult, ReceiveContinueError> {
    use shared_ingress::owner::runtime;
    let invalid = ReceiveContinueError::Refused(nt_process::STATUS_INVALID_PARAMETER);
    let ticket = previous.nested_restore_yield.ok_or(invalid)?;
    let route = runtime::channel_route(ch).ok().flatten().ok_or(invalid)?;
    if route != ticket.identity().route()
        || runtime::dispatch(route).ok() != Some(ticket.identity().dispatch())
        || runtime::current_reply(route).ok() != Some(previous.reply_cap)
        || runtime::running_lane() != Some(route.identity().lane)
    { return Err(invalid); }
    component_pump_continue_receive_half_scoped(
        ch, previous, false, previous.nested_restore_seh_retained, true, None, false,
        None, false, true,
    )
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum GuiCopyoutClaimError {
    BusyNoEffect,
    InvalidIdentity,
}

impl GuiCopyoutClaimError {
    pub(crate) const fn status(self) -> u32 {
        match self {
            Self::BusyNoEffect => nt_process::STATUS_INSUFFICIENT_RESOURCES,
            Self::InvalidIdentity => nt_process::STATUS_INVALID_PARAMETER,
        }
    }
}

/// A live SEH slot is reserved before the outer owner marks the physical Reply entered.
/// Dropping an unused claim retires that no-effect reservation without sending the Reply.
pub(crate) struct GuiCopyoutReplyClaim {
    channel: PumpChannel,
    dispatch: nt_component_suspension::LaneDispatchIdentity,
    reply_cap: u64,
    seh: Option<hosted_seh_pump::SehLease>,
}

impl GuiCopyoutReplyClaim {
    /// The Reply certified by this pre-effect physical claim. A nested owner may compare it
    /// with its returned GUI packet without treating the old parent Reply as current.
    pub(crate) const fn reply_cap(&self) -> u64 { self.reply_cap }
}

impl Drop for GuiCopyoutReplyClaim {
    fn drop(&mut self) {
        if let Some(mut seh) = self.seh.take() {
            if !seh.finish(&self.channel, self.reply_cap, false) {
                unsafe {
                    crate::provider_bugcheck::report(0xc4, [self.reply_cap, self.channel.tcb, 0x583, 1]);
                }
            }
        }
    }
}

unsafe fn exact_gui_copyout_reply(ch: &PumpChannel, previous: &PumpResult) -> Option<GuiCopyoutReply> {
    use shared_ingress::owner::runtime;
    let reply = previous.gui_copyout_reply?;
    let route = reply.route()?;
    if !reply.matches_channel(ch) || previous.reply_cap != reply.reply_cap()
        || previous.completed || previous.callback_suspended
        || previous.provider_wait_suspended() || previous.lpc_wait_suspended
        || previous.scheduler_yielded || previous.receive_yield().is_some()
        || previous.service_wait_yield.is_some() || previous.maintenance_yield.is_some()
        || previous.nested_restore_yield.is_some()
        || previous.nested_child_work.is_some()
        || previous.gui_copyout_pending.is_some()
        || previous.nested_restore_quarantined.is_some()
        || runtime::channel_route(ch).ok().flatten() != Some(route)
        || runtime::current_reply(route).ok() != Some(reply.reply_cap())
    {
        return None;
    }
    Some(reply)
}

/// This is the sole retryable pre-entry refusal for an ordinary ready GUI Reply. A failed
/// SehLease claim does not mutate its slot or enter the physical Reply.
pub(crate) unsafe fn claim_gui_copyout_reply(
    ch: &PumpChannel,
    previous: &PumpResult,
    expected_dispatch: nt_component_suspension::LaneDispatchIdentity,
) -> Result<GuiCopyoutReplyClaim, GuiCopyoutClaimError> {
    use shared_ingress::owner::runtime;
    let reply = exact_gui_copyout_reply(ch, previous)
        .ok_or(GuiCopyoutClaimError::InvalidIdentity)?;
    let route = reply.route().ok_or(GuiCopyoutClaimError::InvalidIdentity)?;
    if runtime::dispatch(route).ok() != Some(expected_dispatch) {
        return Err(GuiCopyoutClaimError::InvalidIdentity);
    }
    let Some(seh) = hosted_seh_pump::SehLease::claim(ch, reply.reply_cap(), false) else {
        return Err(if exact_gui_copyout_reply(ch, previous).is_some()
            && runtime::dispatch(route).ok() == Some(expected_dispatch) {
            GuiCopyoutClaimError::BusyNoEffect
        } else {
            GuiCopyoutClaimError::InvalidIdentity
        });
    };
    let claim = GuiCopyoutReplyClaim {
        channel: *ch, dispatch: expected_dispatch,
        reply_cap: reply.reply_cap(), seh: Some(seh),
    };
    if runtime::dispatch(route).ok() != Some(expected_dispatch) {
        return Err(GuiCopyoutClaimError::InvalidIdentity);
    }
    Ok(claim)
}

/// Called only after the durable owner has marked its one-use Reply gate entered. Any error
/// here is fenced as uncertain; the pre-entry SEH refusal was resolved by the claim phase.
pub(crate) unsafe fn component_pump_continue_claimed_gui_copyout_reply(
    ch: &PumpChannel,
    previous: &PumpResult,
    mut claim: GuiCopyoutReplyClaim,
    retain_for_nested_parent: bool,
) -> Result<PumpResult, u32> {
    use shared_ingress::owner::runtime;
    let reply = exact_gui_copyout_reply(ch, previous)
        .ok_or(nt_process::STATUS_INVALID_PARAMETER)?;
    let route = reply.route().ok_or(nt_process::STATUS_INVALID_PARAMETER)?;
    if claim.reply_cap != reply.reply_cap()
        || claim.channel.ingress_route != ch.ingress_route
        || claim.channel.tcb != ch.tcb || claim.channel.pml4 != ch.pml4
        || runtime::dispatch(route).ok() != Some(claim.dispatch)
    {
        return Err(nt_process::STATUS_INVALID_PARAMETER);
    }
    let seh = claim.seh.take().ok_or(nt_process::STATUS_INVALID_PARAMETER)?;
    component_pump_continue_receive_half_scoped(
        ch, previous, false, false, true, Some(reply), retain_for_nested_parent, Some(seh), false, false,
    ).map_err(ReceiveContinueError::status)
}

/// Value-only check shared by the scheduler's pre-entry gate and the receive half's final
/// revalidation. The inner parent is authenticated by its exact ticket/receipt, independently of
/// the outer channel's route. This check neither sends a Reply nor receives a Call.
pub(crate) unsafe fn nested_child_receive_preflight_bits(
    expected_route: nt_component_suspension::peer_registry::PeerRoute,
    expected_dispatch: nt_component_suspension::LaneDispatchIdentity,
    ch: &PumpChannel,
    previous: &PumpResult,
    restored: Option<&shared_ingress::owner::runtime::nested::ChildWorkParentRestored>,
) -> Option<u64> {
    use shared_ingress::owner::runtime;
    let Some(NestedChildWorkState::Ready(yielded)) = previous.nested_child_work else { return None };
    let observed_route = runtime::channel_route(ch).ok().flatten();
    let observed_dispatch = observed_route.and_then(|route| runtime::dispatch(route).ok());
    // A refused receive has no replay authority. Keep each preflight fact distinct so a
    // retained child can be diagnosed without guessing from its later Reply ACK.
    Some(nt_component_suspension::nested_child_receive_refusal_bits(
        nt_component_suspension::NestedChildReceiveObservation {
            parent: yielded.parent,
            restored: restored.map(|receipt| receipt.ticket()),
            expected_outer_route: expected_route,
            observed_outer_route: observed_route,
            expected_outer_dispatch: expected_dispatch,
            observed_outer_dispatch: observed_dispatch,
            previous_reply: previous.reply_cap, channel_reply: ch.reply_cap,
            current_reply: runtime::current_reply(expected_route).ok(),
            flags: nt_component_suspension::NestedChildReceiveFlags {
                completed: previous.completed,
                callback_suspended: previous.callback_suspended,
                provider_wait_suspended: previous.provider_wait_suspended(),
                lpc_wait_suspended: previous.lpc_wait_suspended,
                scheduler_yielded: previous.scheduler_yielded,
                receive_yielded: previous.receive_yield().is_some(),
                service_wait_yielded: previous.service_wait_yield.is_some(),
                maintenance_yielded: previous.maintenance_yield.is_some(),
                nested_restore_yielded: previous.nested_restore_yield.is_some(),
                nested_restore_quarantined: previous.nested_restore_quarantined.is_some(),
            },
        },
    ))
}

/// Continue only the receive half of an intentional child-work handoff. The outer owner must
/// first run one child and physically restore the exact inner parent. A refusal returns the
/// positive restore receipt to that owner, so it can retry without replaying ReplyRequest.
pub(crate) unsafe fn component_pump_continue_nested_child_work_receive(
    expected_route: nt_component_suspension::peer_registry::PeerRoute,
    expected_dispatch: nt_component_suspension::LaneDispatchIdentity,
    ch: &PumpChannel,
    previous: &PumpResult,
    restored: Option<shared_ingress::owner::runtime::nested::ChildWorkParentRestored>,
) -> Result<PumpResult, (ReceiveContinueError, Option<shared_ingress::owner::runtime::nested::ChildWorkParentRestored>)> {
    use shared_ingress::owner::runtime;
    let Some(NestedChildWorkState::Ready(yielded)) = previous.nested_child_work else {
        return Err((ReceiveContinueError::Refused(nt_process::STATUS_INVALID_PARAMETER), restored));
    };
    let refusal_bits = match nested_child_receive_preflight_bits(
        expected_route, expected_dispatch, ch, previous, restored.as_ref(),
    ) {
        Some(bits) => bits,
        None => return Err((ReceiveContinueError::Refused(nt_process::STATUS_INVALID_PARAMETER), restored)),
    };
    if refusal_bits != 0 {
        static REFUSALS: AtomicU64 = AtomicU64::new(0);
        if REFUSALS.fetch_add(1, Ordering::Relaxed) < 32 {
            let route = expected_route;
            crate::print_str(b"[nested-child-receive-refusal] route/dispatch/lane/gen/reply/channel-reply/bits/parent-ticket/receipt-ticket=");
            for value in [route.badge(),
                runtime::dispatch(route).ok().map_or(0, |dispatch| dispatch.epoch()),
                u64::from(route.identity().lane.index), route.identity().lane.generation,
                previous.reply_cap, ch.reply_cap, refusal_bits,
                yielded.parent.map_or(0, |ticket| ticket.trace_selector().0 as u64),
                restored.as_ref().map_or(0, |receipt| receipt.ticket().trace_selector().0 as u64)] {
                crate::print_u64(value);
                crate::print_str(b"/");
            }
            crate::print_str(b"\n");
        }
        return Err((ReceiveContinueError::Refused(nt_process::STATUS_INVALID_PARAMETER), restored));
    }
    component_pump_continue_receive_half_scoped(
        ch, previous, false, previous.nested_restore_seh_retained, true,
        None, false, None, true, false,
    ).map_err(|status| (status, restored))
}

unsafe fn component_pump_continue_receive_half(
    ch: &PumpChannel,
    previous: &PumpResult,
    serviced_scheduler_yield: bool,
    resume_retained_seh: bool,
) -> Result<PumpResult, u32> {
    component_pump_continue_receive_half_scoped(
        ch, previous, serviced_scheduler_yield, resume_retained_seh,
        false, None, false, None, false, false,
    ).map_err(ReceiveContinueError::status)
}

static NESTED_SERVICE_REPLY_SAMPLES: AtomicU64 = AtomicU64::new(0);

/// Receipt only: the service row has been taken, but no physical Reply has been sent yet.
/// Keep the sample paired with the actual send/receive branch and returned message.
unsafe fn trace_nested_service_reply_before(
    ch: &PumpChannel, previous: &PumpResult, reply: u64, service_tail: bool,
) -> Option<u64> {
    let sample = NESTED_SERVICE_REPLY_SAMPLES.fetch_add(1, Ordering::Relaxed) + 1;
    if sample > 32 { return None; }
    let runtime = shared_ingress::owner::runtime::hold_snapshot();
    let route = shared_ingress::owner::runtime::channel_route(ch).ok().flatten();
    let current = route.and_then(|route|
        shared_ingress::owner::runtime::current_reply(route).ok()).unwrap_or(0);
    let ticket = previous.nested_restore_yield;
    crate::print_str(b"[nested-service-reply] before sample/service-tail/route/ticket-route/ticket-epoch/ch-tcb/ch-reply/previous-reply/service-reply/current-reply/running-lane/running-gen/lane-receives=");
    for value in [sample, u64::from(service_tail), route.map_or(0, |route| route.badge()),
        ticket.map_or(0, |ticket| ticket.identity().route().badge()),
        ticket.map_or(0, |ticket| ticket.identity().dispatch().epoch()),
        ch.tcb, ch.reply_cap, previous.reply_cap, reply, current,
        runtime.running.map_or(0, |running| running.lane.index as u64),
        runtime.running.map_or(0, |running| running.lane.generation),
        shared_ingress::owner::runtime::lane_receives()] {
        crate::print_u64(value);
        crate::print_str(b"/");
    }
    crate::print_str(b"\n");
    Some(sample)
}

unsafe fn trace_nested_service_reply_after(
    sample: Option<u64>, ch: &PumpChannel, first: &PumpMessage,
) {
    let Some(sample) = sample else { return; };
    let runtime = shared_ingress::owner::runtime::hold_snapshot();
    let current = shared_ingress::owner::runtime::channel_route(ch).ok().flatten()
        .and_then(|route| shared_ingress::owner::runtime::current_reply(route).ok())
        .unwrap_or(0);
    let ingress = u64::from(first.receive_yielded.is_some());
    crate::print_str(b"[nested-service-reply] after sample/label/badge/mi/m0/received/shared-reply/scheduler/ingress(1=receive)/service-wait/maintenance/nested/child/quarantined/finished/current-reply/running-lane/running-gen/lane-receives=");
    for value in [sample, first.label(), first.badge, first.mi, first.m0,
        u64::from(first.received.is_some()), first.shared_reply.unwrap_or(0),
        u64::from(first.scheduler_yield), ingress,
        u64::from(first.service_wait_yield.is_some()),
        u64::from(first.maintenance_yield.is_some()),
        u64::from(first.nested_restore_yield.is_some()),
        u64::from(first.nested_child_work.is_some()),
        u64::from(first.nested_restore_quarantined.is_some()),
        u64::from(first.service_finished), current,
        runtime.running.map_or(0, |running| running.lane.index as u64),
        runtime.running.map_or(0, |running| running.lane.generation),
        shared_ingress::owner::runtime::lane_receives()] {
        crate::print_u64(value);
        crate::print_str(b"/");
    }
    crate::print_str(b"\n");
}

unsafe fn component_pump_continue_receive_half_scoped(
    ch: &PumpChannel,
    previous: &PumpResult,
    serviced_scheduler_yield: bool,
    resume_retained_seh: bool,
    return_on_seh_refusal: bool,
    gui_reply: Option<GuiCopyoutReply>,
    retain_gui_copyout_for_nested_parent: bool,
    claimed_seh: Option<hosted_seh_pump::SehLease>,
    retain_busy: bool,
    autonomous_owner: bool,
) -> Result<PumpResult, ReceiveContinueError> {
    trace_member_pump_rsp(b"receive-half");
    if let Some(yielded) = previous.receive_yield() {
        crate::win32k_glue::trace_receive_phase(
            b"resume-enter", yielded.parent, yielded.child, yielded.owner,
        );
    }
    crate::provider_bugcheck::stop_if_pending();
    let mut reply_cap = previous.reply_cap;
    let Some(mut seh) = claimed_seh.or_else(||
        hosted_seh_pump::SehLease::claim(ch, reply_cap, resume_retained_seh)) else {
        if autonomous_owner { return Err(ReceiveContinueError::BusyNoEffect); }
        if return_on_seh_refusal {
            return Err(ReceiveContinueError::Refused(nt_process::STATUS_INSUFFICIENT_RESOURCES));
        }
        let mut outcome = PumpLoopOutcome::new();
        outcome.accounting = previous.accounting;
        outcome.wall_label = nt_unwind::seh_transport::RAISE_LABEL;
        return Ok(pump_finish_slice(ch, outcome, reply_cap));
    };
    if let Some(yielded) = previous.receive_yield() {
        crate::win32k_glue::trace_receive_phase(
            b"resume-before-recv", yielded.parent, yielded.child, yielded.owner,
        );
    }
    if retain_busy && (gui_reply.is_some() || previous.nested_restore_yield.is_some()) {
        let _ = seh.finish(ch, reply_cap, true);
        return Err(ReceiveContinueError::Refused(nt_process::STATUS_INVALID_PARAMETER));
    }
    driver_client_fault::enter(ch);
    // A reply deferred behind this restore is sent first; it is the receive's own request.
    use crate::driver_launch::ServiceDelivery;
    let deferred = previous.nested_restore_yield.and_then(|ticket|
        (&mut *core::ptr::addr_of_mut!(DEFERRED)).release(ticket)
            .map(|reply| (ServiceDelivery::Reply(reply), false))
            .or_else(|| crate::driver_launch::take_service_reply(ticket)
                .map(|delivery| (delivery, true))));
    let first = if let Some(reply) = gui_reply {
        Some(pump_reply_recv(ch, reply.reply_cap, 1, reply.status as u32 as u64))
    } else { match deferred {
        Some((ServiceDelivery::Reply(reply), service_tail)) => {
            let sample = trace_nested_service_reply_before(
                ch, previous, reply.reply_cap, service_tail);
            let first = pump_reply_recv4_traced(
                ch, reply.reply_cap, reply.info, reply.words[0], reply.words[1], reply.words[2],
                reply.words[3], None, false, reply.dpc_reply, sample);
            trace_nested_service_reply_after(sample, ch, &first);
            Some(first)
        },
        // A kept CONNECT submit whose stages all returned parks the lane's Call now that the
        // lane runs again, exactly as its service would have before replying (#420).
        Some((ServiceDelivery::ParkConnect(envelope, parked), _)) => match parked.park() {
            Some((status, accepted)) => Some(pump_reply_recv4_traced(
                ch, envelope.reply_cap, envelope.info, status as u32 as u64, u64::from(accepted),
                0, 0, None, false, envelope.dpc_reply, None)),
            None if shared_pump::service_wait_yields(ch) => None,
            None => Some(pump_recv(ch, reply_cap)),
        },
        None => Some(pump_recv_with_scheduler_checkpoint(ch, serviced_scheduler_yield, retain_busy)),
    }};
    if first.as_ref().is_some_and(|message| message.receive_owner_busy) {
        // The physical receive has not run. Release only this local SEH lease; the exact
        // PumpResult, Reply and scheduler-service phase remain with the caller.
        if !seh.finish(ch, reply_cap, true) {
            return Err(ReceiveContinueError::Refused(nt_process::STATUS_INVALID_PARAMETER));
        }
        return Err(ReceiveContinueError::BusyNoEffect);
    }
    if let Some(yielded) = previous.receive_yield() {
        crate::win32k_glue::trace_receive_phase(
            b"resume-after-recv", yielded.parent, yielded.child, yielded.owner,
        );
    }
    let mut outcome = match first {
        Some(first) =>
            component_pump_loop(
                ch, first, &mut reply_cap, previous.accounting, &mut seh.pump,
                retain_gui_copyout_for_nested_parent,
            ),
        // The parked Call is now a provider wait, as in the service arm's own yield.
        None => {
            let mut outcome = PumpLoopOutcome::new();
            outcome.accounting = previous.accounting;
            outcome.provider_wait_suspended = true;
            outcome
        }
    };
    driver_client_fault::leave(ch);
    let suspended = outcome.callback_suspended || outcome.provider_wait_suspended
        || outcome.provider_wait_capture_refusal.is_some() || outcome.lpc_wait_suspended;
    if !seh.finish(ch, reply_cap, suspended) {
        if autonomous_owner {
            // The receive has already entered. Preserve its exact fields and fence this
            // owner's result even when an exception lease could not be acknowledged.
            if let Some(ticket) = outcome.nested_restore_yield.take() {
                outcome.nested_restore_quarantined = Some(ticket);
                outcome.nested_restore_seh_retained = false;
            } else if outcome.nested_restore_quarantined.is_none() {
                let parent = match outcome.nested_child_work {
                    Some(NestedChildWorkState::Ready(yielded) | NestedChildWorkState::Quarantined(yielded)) => yielded.parent,
                    None => None,
                };
                outcome.nested_child_work = Some(NestedChildWorkState::Quarantined(NestedChildWorkYield { parent }));
            }
            return Ok(pump_result_from_outcome_scoped(ch, outcome, reply_cap, true));
        }
        assert!(outcome.receive_yield().is_none()
            && outcome.service_wait_yield.is_none()
            && outcome.maintenance_yield.is_none(),
            "receive yield retained with failed SEH retirement");
        if let Some(ticket) = outcome.nested_restore_yield.take() {
            outcome.nested_restore_quarantined = Some(ticket);
            outcome.nested_restore_seh_retained = false;
        }
        if let Some(NestedChildWorkState::Ready(yielded)) = outcome.nested_child_work {
            outcome.nested_child_work = Some(NestedChildWorkState::Quarantined(yielded));
            outcome.nested_restore_seh_retained = false;
        }
        outcome.callback_suspended = false;
        outcome.provider_wait_suspended = false;
        outcome.exclusive_stop = outcome.exclusive_stop.clear_provider_wait();
        outcome.lpc_wait_suspended = false;
        outcome.wall_label = nt_unwind::seh_transport::RAISE_LABEL;
    }
    Ok(if autonomous_owner {
        pump_result_from_outcome_scoped(ch, outcome, reply_cap, true)
    } else { pump_finish_slice(ch, outcome, reply_cap) })
}

pub(crate) unsafe fn component_pump_resume_user_callback(ch: &PumpChannel) -> PumpResult {
    component_pump_inner(ch, PumpResume::UserCallback)
}

pub(crate) unsafe fn component_pump_resume_provider_wait(ch: &PumpChannel) -> PumpResult {
    component_pump_inner(ch, PumpResume::ProviderWait)
}

/// Resume an authenticated kernel wait without inventing hosted dispatch depth or resetting
/// its fault budget. The native caller must hold the unique canonical resume ticket; this
/// physical snapshot validates transport shape, not independent execution authority.
pub(crate) unsafe fn component_pump_resume_kernel_provider_wait(
    ch: &PumpChannel,
    previous: &PumpResult,
) -> Result<PumpResult, u32> {
    let caller = ch.kernel_caller.ok_or(nt_process::STATUS_INVALID_HANDLE)?;
    let binding = crate::service_sec_image::kernel_provider_current_binding(caller)?;
    if ch.logical_caller.is_some()
        || crate::service_sec_image::kernel_provider_activation::authenticated_channel_caller(ch)
            != Ok(caller)
        || ch.caps.kind != ReqKind::Syscall
        || !ch.caps.kernel_irq_yield
        || ch.initial != InitialAction::ReplyRequest
        || binding.executor_id != ch.tcb
        || binding.receive_endpoint != ch.fault_ep
        || binding.reply_object != ch.reply_cap
        || ch.reply_cap == 0
        || previous.reply_cap != ch.reply_cap
        || !previous.provider_wait_suspended()
        || previous.completed
        || previous.callback_suspended
        || previous.lpc_wait_suspended
        || previous.scheduler_yielded
    {
        return Err(nt_process::STATUS_INVALID_PARAMETER);
    }
    let mut accounting = previous.accounting;
    let transferred_depth = accounting
        .resume_suspended()
        .ok_or(nt_process::STATUS_INVALID_PARAMETER)?;
    crate::provider_bugcheck::stop_if_pending();
    if transferred_depth {
        SUSPENDED_COMPONENT_OUTSTANDING.fetch_sub(1, Ordering::Relaxed);
    }
    Ok(component_pump_enter(ch, PumpResume::ProviderWait, accounting))
}

pub(crate) unsafe fn component_pump_resume_lpc_wait(ch: &PumpChannel) -> PumpResult {
    component_pump_inner(ch, PumpResume::LpcWait)
}

/// The caller owns the exact entered command and has resumed its acknowledged external service.
/// Continue only the receive half: the service Reply already delivered its native result.
pub(crate) unsafe fn component_pump_resume_hosted_wait(
    ch: &PumpChannel,
    previous: &PumpResult,
) -> Result<PumpResult, u32> {
    use shared_ingress::owner::runtime;
    let route = runtime::channel_route(ch).map_err(|_| nt_process::STATUS_INVALID_HANDLE)?
        .ok_or(nt_process::STATUS_INVALID_HANDLE)?;
    let source = runtime::physical_source(route).map_err(|_| nt_process::STATUS_INVALID_HANDLE)?;
    if !matches!(source.domain, runtime::PhysicalDomain::Hosted(_))
        || !matches!(source.kind, runtime::PhysicalSourceKind::DispatchWorker { .. })
        || ch.caps.kind != ReqKind::Irp || ch.initial != InitialAction::RecvFirst
        || previous.completed || previous.callback_suspended || previous.scheduler_yielded
        || previous.provider_wait_suspended() == previous.lpc_wait_suspended
        || previous.reply_cap != ch.reply_cap
    {
        return Err(nt_process::STATUS_INVALID_PARAMETER);
    }
    let mut accounting = previous.accounting;
    let transferred_depth = accounting.resume_suspended()
        .ok_or(nt_process::STATUS_INVALID_PARAMETER)?;
    if transferred_depth {
        SUSPENDED_COMPONENT_OUTSTANDING.fetch_sub(1, Ordering::Relaxed);
    }
    let resume = if previous.provider_wait_suspended() {
        PumpResume::ProviderWait
    } else { PumpResume::LpcWait };
    Ok(component_pump_enter(ch, resume, accounting))
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum PumpResume {
    None,
    UserCallback,
    ProviderWait,
    LpcWait,
}

#[inline(never)]
unsafe fn component_pump_inner(ch: &PumpChannel, resume: PumpResume) -> PumpResult {
    trace_member_pump_rsp(b"enter");
    crate::provider_bugcheck::stop_if_pending();
    let owns_depth = pump_enter_depth(ch, resume);
    component_pump_enter(
        ch,
        resume,
        nt_user_host::component_pump::ComponentPumpAccounting::new(owns_depth),
    )
}

#[inline(never)]
unsafe fn component_pump_enter(
    ch: &PumpChannel,
    resume: PumpResume,
    accounting: nt_user_host::component_pump::ComponentPumpAccounting,
) -> PumpResult {
    // (Step 4, win32k) The request fill - exact-owner client attach, SSN/args write, and the
    // wide-arg source selection — caller RSP for real syscalls or explicit SH_REQ_A4.. staging for
    // executive-originated calls — is done by the win32k caller wrapper `win32k_dispatch_wide`
    // BEFORE this pump runs (exactly as the FSD `dispatch_irp` fills the IRP fields before the pump).
    // `caps.client_attach` here gates only the DEMAND-FAULT foreign-frame sharing (pump step 4); the
    // initial attach is the caller's, matching the design's caller-owns-fill split.

    // ★ THE `Call` TRANSPORT — now the ONLY one. The component is blocked in a `Call` bound to
    // `reply_cap`; we ANSWER it with the request (`InitialAction::ReplyRequest`) or, mid-DriverEntry,
    // start by RECEIVING its ready/fault Call (`RecvFirst`). Receive requires a free Reply, and
    // the returned binding authenticates the physical caller before dispatch. The shared owner
    // retains parked Calls and supplies the receiver's checked-free replacement Replies.
    //
    // The request TAG rides in MR0, NOT in the message label. A fresh dispatch hands over
    // `dispatch_label`; the callback-RESUME pump hands over `W32_USER_CALLBACK_RESUME_LABEL` on the
    // SAME outstanding Call — which is the whole of what used to be a bespoke resume preamble.
    let request_tag = pump_request_tag(ch, resume);
    let mut reply_cap = ch.reply_cap;
    let Some(mut seh) = hosted_seh_pump::SehLease::claim(ch, reply_cap, resume != PumpResume::None) else {
        let mut outcome = PumpLoopOutcome::new();
        outcome.accounting = accounting;
        outcome.wall_label = nt_unwind::seh_transport::RAISE_LABEL;
        return pump_finish_slice(ch, outcome, reply_cap);
    };
    if ch.initial == InitialAction::RecvFirst {
        trace_component_handoff(b"pump-recvfirst-enter", ch.tcb, reply_cap, request_tag);
        trace_root_stack_rsp(RootStackProbe::PumpRecvFirst);
    }
    driver_client_fault::enter(ch);
    let first = if let Some(msg) = pump_deliver_initial_request(ch, reply_cap, request_tag) {
        msg
    } else {
        pump_recv(ch, reply_cap)
    };
    let mut outcome = component_pump_loop(ch, first, &mut reply_cap, accounting, &mut seh.pump, false);
    driver_client_fault::leave(ch);
    let suspended = outcome.callback_suspended || outcome.provider_wait_suspended
        || outcome.provider_wait_capture_refusal.is_some() || outcome.lpc_wait_suspended;
    if !seh.finish(ch, reply_cap, suspended) {
        assert!(outcome.receive_yield().is_none()
            && outcome.service_wait_yield.is_none()
            && outcome.maintenance_yield.is_none(),
            "receive yield retained with failed SEH retirement");
        if let Some(ticket) = outcome.nested_restore_yield.take() {
            outcome.nested_restore_quarantined = Some(ticket);
            outcome.nested_restore_seh_retained = false;
        }
        if let Some(NestedChildWorkState::Ready(yielded)) = outcome.nested_child_work {
            outcome.nested_child_work = Some(NestedChildWorkState::Quarantined(yielded));
            outcome.nested_restore_seh_retained = false;
        }
        outcome.callback_suspended = false;
        outcome.provider_wait_suspended = false;
        outcome.exclusive_stop = outcome.exclusive_stop.clear_provider_wait();
        outcome.lpc_wait_suspended = false;
        outcome.wall_label = nt_unwind::seh_transport::RAISE_LABEL;
    }
    if ch.initial == InitialAction::RecvFirst {
        let detail = if outcome.completed {
            ch.dispatch_label
        } else {
            outcome.wall_label
        };
        trace_component_handoff(b"pump-recvfirst-exit", ch.tcb, reply_cap, detail);
    }
    pump_finish_slice(ch, outcome, reply_cap)
}

#[inline(never)]
fn pump_request_tag(ch: &PumpChannel, resume: PumpResume) -> u64 {
    match resume {
        PumpResume::None => ch.dispatch_label,
        PumpResume::UserCallback => crate::win32k_subsystem::W32_USER_CALLBACK_RESUME_LABEL,
        PumpResume::ProviderWait => crate::win32k_subsystem::W32_PROVIDER_WAIT_RESUME_LABEL,
        PumpResume::LpcWait => crate::win32k_subsystem::W32_LPC_WAIT_RESUME_LABEL,
    }
}

#[inline(never)]
fn pump_enter_depth(ch: &PumpChannel, resume: PumpResume) -> bool {
    // Nesting OBSERVABILITY only (no correlation depends on it): a pump that hands over a request
    // owns one outstanding dispatch level; a RESUME pump inherits the level its suspension left
    // outstanding. The `RecvFirst` DriverEntry-init shape owns none (the component's ready Call is a
    // completion that answers no request).
    let resumes_suspended = resume != PumpResume::None;
    let owns_depth = (ch.caps.usermode_callback || ch.caps.provider_wait)
        && (resumes_suspended || ch.initial == InitialAction::ReplyRequest);
    if resumes_suspended {
        SUSPENDED_COMPONENT_OUTSTANDING.fetch_sub(1, Ordering::Relaxed);
    } else if owns_depth {
        dispatch_depth_enter();
    }
    owns_depth
}

#[inline(never)]
unsafe fn pump_deliver_initial_request(
    ch: &PumpChannel,
    reply_cap: u64,
    request_tag: u64,
) -> Option<PumpMessage> {
    // The reply is acknowledged before receive. `RecvFirst` means the component has not
    // yet issued the Call we would be answering (mid-DriverEntry), so the caller performs a plain
    // receive instead.
    if ch.initial != InitialAction::ReplyRequest {
        return None;
    }
    PUMP_CALL_REQUESTS[ch.caps.kind as usize].fetch_add(1, Ordering::Relaxed);
    Some(pump_reply_recv(ch, reply_cap, REQUEST_TAG_LEN, request_tag))
}

// This trace runs inside the provider pump before its Reply. Read only the copied channel,
// received message and result: root row/authority lookups can fault this isolated path.
static GUI_COPYOUT_LIVE_TRACES: AtomicU64 = AtomicU64::new(0);
static GUI_COPYOUT_OTHER_TRACES: AtomicU64 = AtomicU64::new(0);

fn trace_gui_copyout_reply_boundary(
    channel: &PumpChannel, message: &PumpMessage, reply: u64, status: i32,
) {
    let live = status == 0;
    let sample = if live {
        GUI_COPYOUT_LIVE_TRACES.fetch_add(1, Ordering::Relaxed)
    } else {
        GUI_COPYOUT_OTHER_TRACES.fetch_add(1, Ordering::Relaxed)
    };
    if sample >= if live { 16 } else { 4 } { return; }
    let route = channel.ingress_route;
    print_str(b"[gui-copyout-reply-diag] sample/live/status/tcb/reply/badge/mi/packet/bytes/client-pi/client-generation/route-domain/route-domain-generation/route-lane-generation/route-badge=");
    for value in [sample + 1, u64::from(live), status as u32 as u64,
        channel.tcb, reply, message.badge, message.mi, message.m0, message.m1,
        channel.client_pi, channel.client_generation,
        route.map_or(0, |route| route.identity().domain),
        route.map_or(0, |route| route.identity().domain_generation),
        route.map_or(0, |route| route.identity().lane.generation),
        route.map_or(0, |route| route.badge())] {
        print_hex_u64(value); print_str(b"/");
    }
    print_str(b"\n");
}

/// Complete an ordinary child GUI copyout on its own physical channel, or return a parent
/// service's true result without sending. The isolated pump reads only its copied channel and
/// message; the nested parent row checks physical page authority after this value reaches root.
enum ProviderServiceReply {
    Replied(PumpMessage),
    Retained(GuiCopyoutReply),
}

unsafe fn reply_to_provider_service(
    channel: &PumpChannel, message: &PumpMessage, reply_cap: u64, status: i32,
    retain_for_nested_parent: bool, trace_gui_copyout: bool,
) -> ProviderServiceReply {
    if trace_gui_copyout {
        trace_gui_copyout_reply_boundary(channel, message, reply_cap, status);
    }
    if retain_for_nested_parent {
        return ProviderServiceReply::Retained(GuiCopyoutReply {
            route: channel.ingress_route,
            tcb: channel.tcb,
            client_pi: channel.client_pi,
            client_generation: channel.client_generation,
            reply_cap,
            status,
        });
    }
    ProviderServiceReply::Replied(pump_reply_recv(channel, reply_cap, 1, status as u32 as u64))
}

#[inline(never)]
unsafe fn component_pump_loop(
    ch: &PumpChannel,
    first: PumpMessage,
    reply_cap: &mut u64,
    accounting: nt_user_host::component_pump::ComponentPumpAccounting,
    seh: &mut hosted_seh_pump::SehPump,
    retain_gui_copyout_for_nested_parent: bool,
) -> PumpLoopOutcome {
    let mut channel = *ch;
    let ch = &mut channel;
    let mut msg = first;
    let mut outcome = PumpLoopOutcome::new();
    outcome.accounting = accounting;
    loop {
        if let Some(reply) = msg.shared_reply {
            *reply_cap = reply;
            ch.reply_cap = reply;
        }
        if msg.service_finished {
            outcome.completed = true;
            break;
        }
        msg.restore_received();
        if let Some(yielded) = msg.receive_yield() {
            assert!(!seh.retained(), "retained exception cannot yield its receive ownership");
            outcome.exclusive_stop = PumpExclusivePayload::Receive(yielded);
            break;
        }
        if let Some(yielded) = msg.service_wait_yield {
            assert!(!seh.retained(), "retained exception cannot yield a service wait");
            outcome.service_wait_yield = Some(yielded);
            outcome.nested_acknowledged_wait_yield = msg.nested_acknowledged_wait_yield;
            break;
        }
        if let Some(yielded) = msg.maintenance_yield {
            assert!(!seh.retained(), "retained exception cannot yield root maintenance");
            outcome.maintenance_yield = Some(yielded);
            break;
        }
        if let Some(ticket) = msg.nested_restore_yield {
            outcome.nested_restore_yield = Some(ticket);
            outcome.nested_restore_seh_retained = seh.retained();
            break;
        }
        if let Some(child_work) = msg.nested_child_work {
            outcome.nested_child_work = Some(child_work);
            if matches!(child_work, NestedChildWorkState::Ready(_)) {
                outcome.nested_restore_seh_retained = seh.retained();
            }
            break;
        }
        if let Some(ticket) = msg.nested_restore_quarantined {
            outcome.nested_restore_quarantined = Some(ticket);
            break;
        }
        if msg.scheduler_yield {
            if seh.retained() {
                msg = pump_recv_retained_seh(ch);
                continue;
            }
            outcome.scheduler_yielded = true;
            break;
        }
        outcome.provider_messages += 1;
        let label = msg.label();
        let _file_cycle = file_pump_diagnostic::MessageCycle::enter(ch, label);
        let _label_cycle = crate::component_pump_label_census::LabelCycle::enter(label);
        crate::driver_launch::trace_port_connect_worker_message(
            ch.tcb, *reply_cap, msg.mi, msg.badge,
            [msg.m0, msg.m1, msg.m2, msg.m3, msg.m4], seh.retained(),
        );
        // The current PDO may have no port resource while a live sibling PDO
        // in the same driver instance owns the controller port. The decoder
        // and exact hosted grant selector decide whether this GP is I/O.
        if label == 3 {
            if let Some(next_ip) = pump_service_io_port_fault(ch, ch.shared_va, *reply_cap, msg.m0, msg.m3) {
                pump_reply_recv_into!(ch, *reply_cap, msg, 1, next_ip);
                continue;
            }
        }
        // A #GP at a privileged instruction, or the next step of a lane between `cli` and `sti`.
        if label == 3 || label == 4 {
            match crate::driver_launch::hosted_driver_cr8_fault::service(
                ch, *reply_cap, msg.badge, label, [msg.m0, msg.m1, msg.m2, msg.m3, msg.m4],
            ) {
                crate::driver_launch::hosted_driver_cr8_fault::Cr8FaultOutcome::Applied => {
                    pump_reply_recv_into!(ch, *reply_cap, msg, 0, 0);
                    continue;
                }
                crate::driver_launch::hosted_driver_cr8_fault::Cr8FaultOutcome::Rejected => {
                    outcome.wall(msg);
                    break;
                }
                crate::driver_launch::hosted_driver_cr8_fault::Cr8FaultOutcome::Unrelated => {}
            }
        }
        if label == 3 {
            // This also covers win32k DriverEntry: it owns a root-issued kernel activation but
            // deliberately does not enable the later checked-build assert-skip capability.
            match crate::hosted_win32k_cr8_fault::service(
                ch, *reply_cap, msg.badge, [msg.m0, msg.m1, msg.m2, msg.m3, msg.m4],
            ) {
                crate::hosted_win32k_cr8_fault::Cr8FaultOutcome::Applied => {
                    pump_reply_recv_into!(ch, *reply_cap, msg, 0, 0);
                    continue;
                }
                crate::hosted_win32k_cr8_fault::Cr8FaultOutcome::Rejected => {
                    outcome.wall(msg);
                    break;
                }
                crate::hosted_win32k_cr8_fault::Cr8FaultOutcome::Unrelated => {}
            }
        }
        if label == nt_kernel_exec::provider_park::PARK_LABEL {
            // A provider lane parked at a fail-closed site (#394). Its Call stays unreplied and
            // owned by the root's parked-lane table; the pump stops here instead of waiting.
            crate::provider_park::accept(ch, *reply_cap, msg.badge, msg.mi, [msg.m0, msg.m1]);
            outcome.wall(msg);
            break;
        }
        if label == crate::provider_bugcheck::BUGCHECK_LABEL {
            match crate::provider_bugcheck::accept(
                ch,
                *reply_cap,
                msg.badge,
                msg.mi,
                [msg.m0, msg.m1, msg.m2, msg.m3, msg.m4],
            ) {
                Ok(report) => crate::provider_bugcheck::stop(report),
                Err(_) => {
                    crate::print_str(b"[provider-bugcheck] rejected malformed or unauthorized report\n");
                    outcome.wall(msg);
                    break;
                }
            }
        } else if label == ch.dispatch_label {
            if seh.retained() {
                outcome.wall(msg);
                break;
            }
            let hosted_starting =
                crate::driver_launch::hosted_source_completion_lane::startup_expected(ch).is_some();
            let class_starting =
                crate::driver_launch::hosted_class_irp_lane::startup_expected(ch).is_some();
            let provider_starting =
                crate::driver_launch::hosted_provider_export_lane::startup_expected(ch).is_some();
            if hosted_starting
                && !crate::driver_launch::hosted_source_completion_lane::validate_startup_ready(
                    ch,
                    [msg.m0, msg.m1, msg.m2, msg.m3, msg.m4],
                )
            {
                outcome.wall(msg);
                break;
            }
            if class_starting
                && !crate::driver_launch::hosted_class_irp_lane::validate_startup_ready(
                    ch, [msg.m0, msg.m1, msg.m2, msg.m3, msg.m4],
                )
            {
                outcome.wall(msg);
                break;
            }
            if provider_starting
                && !crate::driver_launch::hosted_provider_export_lane::validate_startup_ready(
                    ch, [msg.m0, msg.m1, msg.m2, msg.m3, msg.m4],
                )
            {
                outcome.wall(msg);
                break;
            }
            let starting = hosted_starting || class_starting || provider_starting
                || (ch.caps.kind == ReqKind::Syscall
                    && ch.initial == InitialAction::RecvFirst
                    && crate::win32k_glue::win32k_physical_lane_for_channel(
                        ch.tcb, ch.fault_ep, ch.reply_cap,
                    )
                    .is_some_and(|lane| {
                        crate::service_sec_image::component_execution_lane_is_starting(lane)
                    }));
            // Only an authenticated secondary startup carries publication words. Ordinary
            // completions retain the exact zero-word, no-capability protocol shape.
            let expected_info = (ch.dispatch_label << 12) | if starting { 5 } else { 0 };
            if msg.mi != expected_info {
                outcome.wall(msg);
                break;
            }
            if starting {
                outcome.startup_stack_receipt = Some([msg.m0, msg.m1, msg.m2, msg.m3, msg.m4]);
            }
            PUMP_CALL_DISPATCHES[ch.caps.kind as usize].fetch_add(1, Ordering::Relaxed);
            outcome.completed = true;
            break;
        } else if label == crate::win32k_subsystem::W32_USER_CALLBACK_LABEL
            && ch.caps.usermode_callback
        {
            let disposition = pump_service_user_callback(ch);
            let Some(disposition) = disposition else {
                outcome.wall(msg);
                break;
            };
            if disposition == crate::win32k_glue::UserCallbackDisposition::SuspendComponent {
                // ★ THE SUSPENSION IS A NON-REPLY. We simply RETURN without answering, so `R` stays
                // BOUND to the component's callback `Call` for the whole callback excursion (client
                // redirect → arbitrarily deep nested dispatches → `NtCallbackReturn`). That kernel
                // binding IS the "suspended outer dispatch" state; we keep none of our own.
                outcome.callback_suspended = true;
                break;
            }
            // Answer the callback in place: the RESUME tag on the component's outstanding Call.
            pump_reply_recv_into!(
                ch,
                *reply_cap,
                msg,
                REQUEST_TAG_LEN,
                crate::win32k_subsystem::W32_USER_CALLBACK_RESUME_LABEL
            );
            continue;
        } else if label == crate::win32k_subsystem::W32_PROVIDER_WAIT_LABEL
            && (ch.caps.provider_wait || ch.kernel_caller.is_some())
            && ch.caps.kind == ReqKind::Syscall
        {
            // This Call owns the current Reply. A route mismatch cannot be returned as an
            // ordinary pump result, because that would permit the lane to be reused while
            // the component still waits for this Reply.
            if !shared_pump::authenticated_badge(ch, msg.badge) {
                crate::print_str(b"[provider-wait-capture] physical route badge refused\n");
                outcome.provider_wait_capture_refusal = Some(ProviderWaitCaptureRefusal::observed(
                    ProviderWaitCaptureRefusalReason::BadBadge, ch, &msg, *reply_cap,
                ));
                break;
            }
            if crate::service_sec_image::service_provider_wait_poll(
                ch,
                nt_user_host::provider_kernel_activation::KernelProviderServiceEnvelope {
                    badge: msg.badge,
                    message_info: msg.mi,
                    reply_cap: *reply_cap,
                },
            ) {
                pump_reply_recv_into!(
                    ch,
                    *reply_cap,
                    msg,
                    REQUEST_TAG_LEN,
                    crate::win32k_subsystem::W32_PROVIDER_WAIT_RESUME_LABEL
                );
                continue;
            }
            // The executive validates and admits the copied shared-page request only after the
            // exact hosted or kernel continuation storage is reserved. Keep this Call bound.
            let Some(page) = crate::win32k_glue::provider_wait_page_for_channel(ch) else {
                crate::print_str(b"[provider-wait-capture] physical lane page unavailable\n");
                outcome.provider_wait_capture_refusal = Some(ProviderWaitCaptureRefusal::observed(
                    ProviderWaitCaptureRefusalReason::MissingLanePage, ch, &msg, *reply_cap,
                ));
                break;
            };
            let request: nt_provider_wait::ProviderWaitRequest =
                core::ptr::read_volatile(core::ptr::addr_of!((*page).request));
            // A malformed request still owns this exact Call. Keep its complete bytes for
            // admission refusal instead of reconstructing identity from a reused bank.
            if request.validate().is_err() {
                crate::print_str(b"[provider-wait-capture] invalid labelled request retained\n");
            }
            outcome.exclusive_stop = PumpExclusivePayload::ProviderWait(request);
            outcome.provider_wait_suspended = true;
            break;
        } else if label == crate::win32k_subsystem::W32_LPC_WAIT_LABEL
            && ch.caps.kind == ReqKind::Syscall
        {
            outcome.lpc_wait_suspended = true;
            break;
        } else if label == crate::win32k_subsystem::W32_GDI_LOAD_LABEL
            && ch.caps.kind == ReqKind::Syscall
        {
            let result = if shared_pump::authenticated_badge(ch, msg.badge) {
                crate::service_sec_image::service_win32k_gdi_image_request(
                    ch, *reply_cap, msg.badge, msg.mi, msg.m0, msg.m1, [msg.m2, msg.m3],
                )
            } else {
                crate::gdi_routed_image_work::SubmitResult::Ready(
                    (nt_process::STATUS_INVALID_PARAMETER as i32, 0),
                )
            };
            match result {
                crate::gdi_routed_image_work::SubmitResult::Ready((status, module)) => {
                    pump_reply_recv4_into!(ch, *reply_cap, msg, 2,
                        status as u32 as u64, module, 0, 0);
                }
                crate::gdi_routed_image_work::SubmitResult::Deferred => {
                    if shared_pump::service_wait_yields(ch) {
                        outcome.provider_wait_suspended = true;
                        break;
                    }
                    msg = pump_recv(ch, *reply_cap);
                }
            }
            continue;
        } else if label == crate::win32k_subsystem::W32_LPC_LABEL
            && ch.caps.kind == ReqKind::Syscall
        {
            let status = if shared_pump::authenticated_badge(ch, msg.badge)
                && crate::win32k_glue::win32k_physical_lane_for_channel(
                    ch.tcb, ch.fault_ep, ch.reply_cap,
                ).is_some()
            {
                pump_service_lpc_request()
            } else {
                nt_process::STATUS_INVALID_HANDLE as i32
            };
            pump_reply_recv_into!(ch, *reply_cap, msg, REQUEST_TAG_LEN, status as u32 as u64);
            continue;
        } else if label == crate::win32k_subsystem::W32_REGISTRY_LABEL
            && ch.caps.kind == ReqKind::Syscall
        {
            if matches!(
                msg.m0,
                crate::win32k_subsystem::WIN32K_REGISTRY_OP_OPEN_DEVICE_KEY
                    | crate::win32k_subsystem::WIN32K_REGISTRY_OP_SYNC_INVALIDATE_RELATIONS
            )
                && !shared_pump::authenticated_badge(ch, msg.badge)
            {
                pump_reply_recv4_into!(
                    ch, *reply_cap, msg, 4,
                    nt_process::STATUS_INVALID_HANDLE as u64, 0, 0, 0
                );
                continue;
            }
            match crate::win32k_subsystem::service_registry_request(ch, *reply_cap, msg.mi, msg.m0, msg.m1, msg.m2, msg.m3) {
                crate::registry_mutation_work::ProviderRegistryResult::Ready((status, out1, out2)) => {
                    pump_reply_recv4_into!(ch, *reply_cap, msg, 4, status as u32 as u64, out1, out2, 0);
                }
                crate::registry_mutation_work::ProviderRegistryResult::Deferred => {
                    if shared_pump::service_wait_yields(ch) {
                        outcome.provider_wait_suspended = true;
                        break;
                    }
                    msg = pump_recv(ch, *reply_cap);
                }
            }
            continue;
        } else if label == crate::win32k_subsystem::W32_FILE_CREATE_LABEL
            && ch.caps.kind == ReqKind::Syscall
        {
            let reply = if shared_pump::authenticated_badge(ch, msg.badge) {
                crate::service_sec_image::service_win32k_file_create_request(
                    ch, *reply_cap, msg.badge, msg.mi, msg.m0, msg.m1, [msg.m2, msg.m3],
                )
            } else {
                Some(nt_io_manager::io_create_file_reply::IoCreateFileReply::Rejected {
                    status: nt_process::STATUS_INVALID_PARAMETER,
                })
            };
            if let Some(reply) = reply {
                let [status, iosb_status, information, handle] = reply.words()
                    .expect("win32k CREATE reply");
                pump_reply_recv4_into!(ch, *reply_cap, msg, 4,
                    status, iosb_status, information, handle);
            } else if shared_pump::service_wait_yields(ch) {
                outcome.provider_wait_suspended = true;
                break;
            } else {
                msg = pump_recv(ch, *reply_cap);
            }
            continue;
        } else if label == crate::win32k_subsystem::W32_SECTION_CLOSE_LABEL
            && ch.caps.kind == ReqKind::Syscall
        {
            let status = if shared_pump::authenticated_badge(ch, msg.badge) {
                crate::service_sec_image::service_win32k_section_close_request(
                    ch, *reply_cap, msg.badge, msg.mi, msg.m0, msg.m1, [msg.m2, msg.m3],
                )
            } else {
                nt_process::STATUS_INVALID_PARAMETER as i32
            };
            pump_reply_recv_into!(ch, *reply_cap, msg, 1, status as u32 as u64);
            continue;
        } else if label == crate::win32k_subsystem::W32_FILE_CLOSE_LABEL
            && ch.caps.kind == ReqKind::Syscall
        {
            let result = if shared_pump::authenticated_badge(ch, msg.badge) {
                crate::service_sec_image::service_win32k_file_close_request(
                    ch, *reply_cap, msg.badge, msg.mi, msg.m0, [msg.m1, msg.m2, msg.m3],
                )
            } else {
                crate::hosted_routed_file_close_work::SubmitResult::Ready(
                    nt_process::STATUS_INVALID_PARAMETER as i32,
                )
            };
            match result {
                crate::hosted_routed_file_close_work::SubmitResult::Ready(status) => {
                    pump_reply_recv_into!(ch, *reply_cap, msg, 1, status as u32 as u64);
                }
                crate::hosted_routed_file_close_work::SubmitResult::Deferred => {
                    if shared_pump::service_wait_yields(ch) {
                        outcome.provider_wait_suspended = true;
                        break;
                    }
                    msg = pump_recv(ch, *reply_cap);
                }
            }
            continue;
        } else if label == crate::win32k_subsystem::W32_FILE_QUERY_LABEL
            && ch.caps.kind == ReqKind::Syscall
        {
            let result = if shared_pump::authenticated_badge(ch, msg.badge) {
                crate::service_sec_image::service_win32k_file_query_request(
                    ch, *reply_cap, msg.badge, msg.mi, msg.m0, msg.m1, msg.m2, msg.m3, msg.m4,
                )
            } else {
                Some(nt_process::STATUS_INVALID_PARAMETER as i32)
            };
            if let Some(status) = result {
                pump_reply_recv_into!(ch, *reply_cap, msg, 1, status as u32 as u64);
            } else if shared_pump::service_wait_yields(ch) {
                outcome.provider_wait_suspended = true;
                break;
            } else {
                msg = pump_recv(ch, *reply_cap);
            }
            continue;
        } else if label == crate::win32k_subsystem::W32_FILE_READ_LABEL
            && ch.caps.kind == ReqKind::Syscall
        {
            let result = if shared_pump::authenticated_badge(ch, msg.badge) {
                crate::service_sec_image::service_win32k_file_read_request(
                    ch, *reply_cap, msg.badge, msg.mi, msg.m0, msg.m1, msg.m2, msg.m3, msg.m4,
                )
            } else {
                Some(nt_process::STATUS_INVALID_PARAMETER as i32)
            };
            if let Some(status) = result {
                pump_reply_recv_into!(ch, *reply_cap, msg, 1, status as u32 as u64);
            } else if shared_pump::service_wait_yields(ch) {
                outcome.provider_wait_suspended = true;
                break;
            } else {
                msg = pump_recv(ch, *reply_cap);
            }
            continue;
        } else if label == crate::win32k_subsystem::W32_FILE_READ_COMPLETION_LABEL
            && ch.caps.kind == ReqKind::Syscall
        {
            let status = if shared_pump::authenticated_badge(ch, msg.badge) {
                crate::service_sec_image::service_win32k_file_read_completion(
                    ch, *reply_cap, msg.badge, msg.mi, msg.m0, msg.m1, msg.m2, msg.m3,
                )
            } else {
                nt_process::STATUS_INVALID_PARAMETER as i32
            };
            pump_reply_recv_into!(ch, *reply_cap, msg, 1, status as u32 as u64);
            continue;
        } else if label == crate::win32k_subsystem::W32_FILE_READ_RELEASE_LABEL
            && ch.caps.kind == ReqKind::Syscall
        {
            let status = if shared_pump::authenticated_badge(ch, msg.badge) {
                crate::service_sec_image::service_win32k_file_read_release(
                    ch, *reply_cap, msg.badge, msg.mi, msg.m0, msg.m1, msg.m2, msg.m3,
                )
            } else {
                nt_process::STATUS_INVALID_PARAMETER as i32
            };
            pump_reply_recv_into!(ch, *reply_cap, msg, 1, status as u32 as u64);
            continue;
        } else if label == crate::win32k_subsystem::W32_FILE_IOCTL_LABEL
            && ch.caps.kind == ReqKind::Syscall
        {
            let result = if shared_pump::authenticated_badge(ch, msg.badge) {
                crate::service_sec_image::service_win32k_file_ioctl_request(
                    ch, *reply_cap, msg.badge, msg.mi, msg.m0, msg.m1, msg.m2, msg.m3, msg.m4,
                )
            } else {
                Some(nt_process::STATUS_INVALID_PARAMETER as i32)
            };
            if let Some(status) = result {
                pump_reply_recv_into!(ch, *reply_cap, msg, 1, status as u32 as u64);
            } else if shared_pump::service_wait_yields(ch) {
                outcome.provider_wait_suspended = true;
                break;
            } else {
                msg = pump_recv(ch, *reply_cap);
            }
            continue;
        } else if label == crate::win32k_subsystem::W32_FILE_IOCTL_COMPLETION_LABEL
            && ch.caps.kind == ReqKind::Syscall
        {
            let status = if shared_pump::authenticated_badge(ch, msg.badge) {
                crate::service_sec_image::service_win32k_file_ioctl_completion(
                    ch, *reply_cap, msg.badge, msg.mi, msg.m0, msg.m1, msg.m2, msg.m3,
                )
            } else {
                nt_process::STATUS_INVALID_PARAMETER as i32
            };
            pump_reply_recv_into!(ch, *reply_cap, msg, 1, status as u32 as u64);
            continue;
        } else if label == crate::win32k_subsystem::W32_FILE_IOCTL_RELEASE_LABEL
            && ch.caps.kind == ReqKind::Syscall
        {
            let status = if shared_pump::authenticated_badge(ch, msg.badge) {
                crate::service_sec_image::service_win32k_file_ioctl_release(
                    ch, *reply_cap, msg.badge, msg.mi, msg.m0, msg.m1, msg.m2, msg.m3,
                )
            } else {
                nt_process::STATUS_INVALID_PARAMETER as i32
            };
            pump_reply_recv_into!(ch, *reply_cap, msg, 1, status as u32 as u64);
            continue;
        } else if label == crate::win32k_subsystem::W32_SOURCE_IOCTL_LABEL
            && ch.caps.kind == ReqKind::Syscall
        {
            let result = if shared_pump::authenticated_badge(ch, msg.badge) {
                crate::service_sec_image::service_win32k_source_ioctl_request(
                    ch, *reply_cap, msg.badge, msg.mi, msg.m0, msg.m1, msg.m2, msg.m3, msg.m4,
                )
            } else {
                Some(nt_process::STATUS_INVALID_PARAMETER as i32)
            };
            if let Some(status) = result {
                pump_reply_recv_into!(ch, *reply_cap, msg, 1, status as u32 as u64);
            } else if shared_pump::service_wait_yields(ch) {
                outcome.provider_wait_suspended = true;
                break;
            } else {
                msg = pump_recv(ch, *reply_cap);
            }
            continue;
        } else if label == crate::win32k_subsystem::W32_SOURCE_PNP_LABEL
            && ch.caps.kind == ReqKind::Syscall
        {
            let result = if shared_pump::authenticated_badge(ch, msg.badge) {
                crate::service_sec_image::service_win32k_source_pnp_request(
                    ch, *reply_cap, msg.badge, msg.mi, msg.m0, msg.m1, msg.m2, msg.m3, msg.m4,
                )
            } else {
                Some(nt_process::STATUS_INVALID_PARAMETER as i32)
            };
            if let Some(status) = result {
                pump_reply_recv_into!(ch, *reply_cap, msg, 1, status as u32 as u64);
            } else if shared_pump::service_wait_yields(ch) {
                outcome.provider_wait_suspended = true;
                break;
            } else {
                msg = pump_recv(ch, *reply_cap);
            }
            continue;
        } else if label == crate::win32k_subsystem::W32_SOURCE_FSD_LABEL
            && ch.caps.kind == ReqKind::Syscall
        {
            let result = if shared_pump::authenticated_badge(ch, msg.badge) {
                crate::service_sec_image::service_win32k_source_fsd_request(
                    ch, *reply_cap, msg.badge, msg.mi, msg.m0, msg.m1, msg.m2, msg.m3,
                )
            } else {
                Some(nt_process::STATUS_INVALID_PARAMETER as i32)
            };
            if let Some(status) = result {
                pump_reply_recv_into!(ch, *reply_cap, msg, 1, status as u32 as u64);
            } else if shared_pump::service_wait_yields(ch) {
                outcome.provider_wait_suspended = true;
                break;
            } else {
                msg = pump_recv(ch, *reply_cap);
            }
            continue;
        } else if label == crate::win32k_subsystem::W32_SOURCE_ARMED_LABEL
            && ch.caps.kind == ReqKind::Syscall
        {
            let result = if shared_pump::authenticated_badge(ch, msg.badge) {
                crate::service_sec_image::service_win32k_source_armed_request(
                    ch, *reply_cap, msg.badge, msg.mi, msg.m0, msg.m1, [msg.m2, msg.m3],
                )
            } else {
                Some(nt_process::STATUS_INVALID_PARAMETER as i32)
            };
            if let Some(status) = result {
                pump_reply_recv_into!(ch, *reply_cap, msg, 1, status as u32 as u64);
            } else if shared_pump::service_wait_yields(ch) {
                outcome.provider_wait_suspended = true;
                break;
            } else {
                msg = pump_recv(ch, *reply_cap);
            }
            continue;
        } else if label == crate::win32k_subsystem::W32_GUI_CLIENT_INFO_LABEL
            && ch.caps.kind == ReqKind::Syscall
        {
            let mut effect_entered = false;
            let result = if shared_pump::authenticated_badge(ch, msg.badge) {
                crate::service_sec_image::service_win32k_gui_client_info(
                    ch, *reply_cap, msg.badge, msg.mi, msg.m0, msg.m1, msg.m2, msg.m3,
                    &mut effect_entered,
                )
            } else {
                Ok(nt_process::STATUS_INVALID_PARAMETER as i32)
            };
            let status = match result {
                Ok(status) => status,
                Err(pending) => {
                    assert!(pending.capture_state != GuiCopyoutCaptureState::BusyNoEffect
                        || !effect_entered, "GUI pool Busy followed a copyout effect");
                    outcome.gui_copyout_pending = Some(pending);
                    break;
                }
            };
            match reply_to_provider_service(
                ch, &msg, *reply_cap, status, retain_gui_copyout_for_nested_parent, true,
            ) {
                ProviderServiceReply::Replied(received) => {
                    msg = received;
                    continue;
                }
                ProviderServiceReply::Retained(reply) => {
                    outcome.gui_copyout_reply = Some(reply);
                    break;
                }
            }
        } else if label == crate::win32k_subsystem::W32_FILE_QUERY_DELIVERED_LABEL
            && ch.caps.kind == ReqKind::Syscall
        {
            let mut effect_entered = false;
            let result = if shared_pump::authenticated_badge(ch, msg.badge) {
                crate::service_sec_image::service_win32k_file_query_delivered(
                    ch, *reply_cap, msg.badge, msg.mi, msg.m0, msg.m1, None, [msg.m2, msg.m3],
                    &mut effect_entered,
                )
            } else {
                Ok(nt_process::STATUS_INVALID_PARAMETER as i32)
            };
            let status = match result {
                Ok(status) => status,
                Err(pending) => {
                    assert!(pending.capture_state != GuiCopyoutCaptureState::BusyNoEffect
                        || !effect_entered, "File ACK pool Busy followed a signal effect");
                    outcome.gui_copyout_pending = Some(pending);
                    break;
                }
            };
            match reply_to_provider_service(
                ch, &msg, *reply_cap, status, retain_gui_copyout_for_nested_parent, false,
            ) {
                ProviderServiceReply::Replied(received) => {
                    msg = received;
                    continue;
                }
                ProviderServiceReply::Retained(reply) => {
                    outcome.gui_copyout_reply = Some(reply);
                    break;
                }
            }
        } else if label == crate::win32k_subsystem::W32_FILE_CANCEL_LABEL
            && ch.caps.kind == ReqKind::Syscall
        {
            let result = if shared_pump::authenticated_badge(ch, msg.badge) {
                crate::service_sec_image::service_win32k_file_cancel_request(
                    ch, *reply_cap, msg.badge, msg.mi, msg.m0, msg.m1, msg.m2, msg.m3,
                )
            } else {
                Some(nt_process::STATUS_INVALID_PARAMETER as i32)
            };
            if let Some(status) = result {
                pump_reply_recv_into!(ch, *reply_cap, msg, 1, status as u32 as u64);
            } else if shared_pump::service_wait_yields(ch) {
                outcome.provider_wait_suspended = true;
                break;
            } else {
                msg = pump_recv(ch, *reply_cap);
            }
            continue;
        } else if label == crate::win32k_subsystem::W32_FILE_OBJECT_LABEL
            && ch.caps.kind == ReqKind::Syscall
        {
            let result = if shared_pump::authenticated_badge(ch, msg.badge) {
                crate::service_sec_image::service_win32k_file_object_request(
                    ch, *reply_cap, msg.badge, msg.mi, msg.m0, msg.m1, msg.m2, msg.m3, msg.m4,
                )
            } else {
                Some((nt_process::STATUS_INVALID_PARAMETER as i32, 0, 0, 0))
            };
            if let Some((status, out1, out2, out3)) = result {
                pump_reply_recv4_into!(ch, *reply_cap, msg, 4,
                    status as u32 as u64, out1, out2, out3);
            } else if shared_pump::service_wait_yields(ch) {
                outcome.provider_wait_suspended = true;
                break;
            } else {
                msg = pump_recv(ch, *reply_cap);
            }
            continue;
        } else if label == crate::win32k_subsystem::W32_DIRECTORY_LABEL
            && ch.caps.kind == ReqKind::Syscall
        {
            let admitted = shared_pump::authenticated_badge(ch, msg.badge)
                && msg.mi == ((crate::win32k_subsystem::W32_DIRECTORY_LABEL << 12) | 4)
                && *reply_cap == ch.reply_cap
                && matches!(
                    shared_ingress::owner::runtime::channel_route(ch),
                    Ok(Some(route))
                        if matches!(
                            shared_ingress::owner::runtime::current_reply(route),
                            Ok(reply) if reply == *reply_cap
                        )
                            && shared_ingress::owner::runtime::dispatch(route).is_ok()
                );
            let result = if admitted {
                crate::service_sec_image::service_win32k_directory_request(
                    ch,
                    *reply_cap,
                    msg.badge,
                    msg.mi,
                    msg.m0,
                    msg.m1,
                    msg.m2,
                    msg.m3,
                )
            } else {
                crate::provider_directory_broker::SubmitResult::Ready((
                    nt_process::STATUS_INVALID_PARAMETER as i32, 0, 0, 0,
                ))
            };
            match result {
                crate::provider_directory_broker::SubmitResult::Ready((status, out1, out2, out3)) => {
                    pump_reply_recv4_into!(ch, *reply_cap, msg, 4,
                        status as u32 as u64, out1, out2, out3);
                }
                crate::provider_directory_broker::SubmitResult::Deferred => {
                    if shared_pump::service_wait_yields(ch) {
                        outcome.provider_wait_suspended = true;
                        break;
                    }
                    msg = pump_recv(ch, *reply_cap);
                }
            }
            continue;
        } else if label == crate::win32k_subsystem::W32_SECTION_CREATE_LABEL
            && ch.caps.kind == ReqKind::Syscall
        {
            let result = unsafe {
                crate::service_sec_image::service_win32k_section_create_request(
                    ch, *reply_cap, msg.badge, msg.mi, msg.m0, msg.m1, msg.m2, msg.m3, msg.m4,
                )
            };
            match result {
                crate::provider_section_broker::SubmitResult::Ready((status, out1, out2, out3)) => {
                    pump_reply_recv4_into!(
                        ch, *reply_cap, msg, 4, status as u32 as u64, out1, out2, out3
                    );
                }
                crate::provider_section_broker::SubmitResult::Deferred
                | crate::provider_section_broker::SubmitResult::EffectUncertain => {
                    if shared_pump::service_wait_yields(ch) {
                        outcome.provider_wait_suspended = true;
                        break;
                    }
                    msg = pump_recv(ch, *reply_cap);
                }
            }
            continue;
        } else if label == crate::win32k_subsystem::W32_SECTION_MAP_LABEL
            && ch.caps.kind == ReqKind::Syscall
        {
            let result = unsafe {
                crate::service_sec_image::service_win32k_section_map_request(
                    ch, *reply_cap, msg.badge, msg.mi, msg.m0, msg.m1, msg.m2, msg.m3, msg.m4,
                )
            };
            if let Some((status, out1, out2, out3)) = result {
                pump_reply_recv4_into!(
                    ch, *reply_cap, msg, 4, status as u32 as u64, out1, out2, out3
                );
            } else if shared_pump::service_wait_yields(ch) {
                outcome.provider_wait_suspended = true;
                break;
            } else {
                msg = pump_recv(ch, *reply_cap);
            }
            continue;
        } else if label == crate::win32k_subsystem::W32_SECTION_UNMAP_LABEL
            && ch.caps.kind == ReqKind::Syscall
        {
            let (status, out1, out2, out3) = unsafe {
                crate::service_sec_image::service_win32k_section_unmap_request(
                    ch, *reply_cap, msg.badge, msg.mi, msg.m0, msg.m1, msg.m2, msg.m3,
                )
            };
            pump_reply_recv4_into!(
                ch,
                *reply_cap,
                msg,
                4,
                status as u32 as u64,
                out1,
                out2,
                out3
            );
            continue;
        } else if label == crate::win32k_subsystem::W32_SUBJECT_LABEL
            && ch.caps.kind == ReqKind::Syscall
        {
            let result = unsafe {
                crate::service_sec_image::service_win32k_subject_request(
                    ch,
                    *reply_cap,
                    msg.badge,
                    msg.mi,
                    msg.m0,
                    msg.m1,
                    msg.m2,
                    msg.m3,
                    msg.m4,
                )
            };
            if let Some((status, out1, out2, out3)) = result {
                pump_reply_recv4_into!(
                    ch, *reply_cap, msg, 4,
                    status as u32 as u64, out1, out2, out3
                );
            } else if shared_pump::service_wait_yields(ch) {
                outcome.provider_wait_suspended = true;
                break;
            } else {
                msg = pump_recv(ch, *reply_cap);
            }
            continue;
        } else if label == crate::win32k_subsystem::W32_EVENT_LABEL
            && ch.caps.kind == ReqKind::Syscall
        {
            let (status, out1, out2, out3) = unsafe {
                crate::service_sec_image::service_win32k_event_request(
                    ch,
                    *reply_cap,
                    msg.badge,
                    msg.mi,
                    msg.m0,
                    msg.m1,
                    msg.m2,
                    msg.m3,
                )
            };
            pump_reply_recv4_into!(
                ch,
                *reply_cap,
                msg,
                4,
                status as u32 as u64,
                out1,
                out2,
                out3
            );
            continue;
        } else if label == crate::win32k_subsystem::W32_KERNEL_ACTIVATION_LABEL
            && ch.caps.kind == ReqKind::Syscall
        {
            let status = if shared_pump::authenticated_badge(ch, msg.badge)
                && *reply_cap == ch.reply_cap
                && msg.mi == crate::win32k_subsystem::W32_KERNEL_ACTIVATION_LABEL << 12
            {
                crate::service_sec_image::kernel_provider_activation::publish(ch)
            } else {
                nt_process::STATUS_INVALID_PARAMETER
            };
            pump_reply_recv_into!(ch, *reply_cap, msg, REQUEST_TAG_LEN, status as u64);
            continue;
        } else if label == crate::win32k_subsystem::W32_PROCESS_ATTACH_LABEL
            && ch.caps.kind == ReqKind::Syscall
        {
            let (status, current, saved, attached) = if shared_pump::authenticated_badge(ch, msg.badge)
                && *reply_cap == ch.reply_cap
            {
                crate::win32k_glue::service_process_attach(
                    ch,
                    nt_user_host::provider_kernel_activation::KernelProviderServiceEnvelope {
                        badge: msg.badge,
                        message_info: msg.mi,
                        reply_cap: *reply_cap,
                    },
                    msg.m0, msg.m1, msg.m2, msg.m3,
                )
            } else {
                (nt_process::STATUS_INVALID_PARAMETER as i32, 0, 0, 0)
            };
            pump_reply_recv4_into!(ch, *reply_cap, msg, 4, status as u32 as u64, current, saved, attached);
            continue;
        } else if label == crate::win32k_subsystem::W32_LARGE_POOL_RETIRE_LABEL
            && ch.caps.kind == ReqKind::Syscall
        {
            let acknowledgement = if shared_pump::authenticated_badge(ch, msg.badge)
                && msg.mi == ((crate::win32k_subsystem::W32_LARGE_POOL_RETIRE_LABEL << 12) | 4)
                && *reply_cap == ch.reply_cap
            {
                crate::win32k_subsystem::large_pool::service_retirement(
                    ch, msg.m0, msg.m1, msg.m2, msg.m3,
                )
            } else {
                [0; 4]
            };
            pump_reply_recv4_into!(ch, *reply_cap, msg, 4,
                acknowledgement[0], acknowledgement[1], acknowledgement[2], acknowledgement[3]);
            continue;
        } else if label == crate::win32k_subsystem::W32_SESSION_VIEW_LABEL
            && ch.caps.kind == ReqKind::Syscall
        {
            let (status, out1, out2, out3) = unsafe {
                crate::win32k_session_views::service(
                    ch, *reply_cap, msg.badge, msg.mi, [msg.m0, msg.m1, msg.m2, msg.m3],
                )
            };
            pump_reply_recv4_into!(ch, *reply_cap, msg, 4,
                status as u32 as u64, out1, out2, out3);
            continue;
        } else if label == crate::win32k_subsystem::W32_WDDM_BRIDGE_LABEL
            && ch.caps.kind == ReqKind::Syscall
        {
            // A routed WDDM bridge slot runs the provider synchronously, like a hosted
            // provider export: the win32k Call stays held until the provider returns.
            let reply = if shared_pump::authenticated_badge(ch, msg.badge) {
                unsafe {
                    crate::driver_launch::service_win32k_wddm_bridge_call(
                        ch, *reply_cap, msg.badge, msg.mi, [msg.m0, msg.m1, msg.m2, msg.m3],
                    )
                }
            } else {
                Some((nt_process::STATUS_INVALID_PARAMETER as i32, 0))
            };
            if let Some((status, result)) = reply {
                pump_reply_recv4_into!(ch, *reply_cap, msg, 4,
                    status as u32 as u64, result, 0, 0);
            } else if shared_pump::service_wait_yields(ch) {
                outcome.provider_wait_suspended = true;
                break;
            } else {
                msg = pump_recv(ch, *reply_cap);
            }
            continue;
        } else if label == crate::win32k_subsystem::W32_USER_OBJECT_LABEL
            && ch.caps.kind == ReqKind::Syscall
        {
            let (status, out1, out2, out3) = if shared_pump::authenticated_badge(ch, msg.badge) {
                crate::provider_user_object_broker::service(
                    ch,
                    *reply_cap,
                    msg.badge,
                    msg.mi,
                    [msg.m0, msg.m1, msg.m2, msg.m3],
                )
            } else {
                (nt_process::STATUS_INVALID_PARAMETER as i32, 0, 0, 0)
            };
            pump_reply_recv4_into!(ch, *reply_cap, msg, 4,
                status as u32 as u64, out1, out2, out3);
            continue;
        } else if label == crate::win32k_subsystem::W32_PS_LABEL
            && ch.caps.kind == ReqKind::Syscall
        {
            let (status, out1, out2, out3) = if shared_pump::authenticated_badge(ch, msg.badge)
                && msg.mi == ((crate::win32k_subsystem::W32_PS_LABEL << 12) | 3)
                && *reply_cap == ch.reply_cap
            {
                crate::service_sec_image::service_win32k_ps_request(
                    ch,
                    msg.m0,
                    msg.m1,
                    msg.m2,
                )
            } else {
                (nt_process::STATUS_INVALID_PARAMETER as i32, 0, 0, 0)
            };
            pump_reply_recv4_into!(
                ch,
                *reply_cap,
                msg,
                4,
                status as u32 as u64,
                out1,
                out2,
                out3
            );
            continue;
        } else if label == crate::driver_launch::FSD_SERVICE_FRAME_CHAIN_LABEL
            && ch.caps.kind == ReqKind::Irp
        {
            if !shared_pump::authenticated_badge(ch, msg.badge)
                || msg.mi != ((crate::driver_launch::FSD_SERVICE_FRAME_CHAIN_LABEL << 12) | 1)
                || *reply_cap != ch.reply_cap
            {
                outcome.wall(msg);
                break;
            }
            use crate::driver_launch::hosted_exception_stack::FrameChainBrokerError;
            match crate::driver_launch::hosted_exception_stack::capture_hosted_driver_frame_chain(
                ch, *reply_cap, msg.badge, msg.m0,
            ) {
                Ok(count) => {
                    pump_reply_recv_into!(ch, *reply_cap, msg, 1, u64::from(count));
                    continue;
                }
                Err(FrameChainBrokerError::Refused) => {
                    pump_reply_recv_into!(ch, *reply_cap, msg, 1, 0);
                    continue;
                }
                Err(FrameChainBrokerError::UnsupportedUserSource) => {
                    crate::print_str(b"[driver-frame] unsupported user frame source; wall lane\n");
                    outcome.wall(msg);
                    break;
                }
                Err(FrameChainBrokerError::Uncertain) => {
                    crate::print_str(b"[driver-frame] uncertain result publication; wall lane\n");
                    outcome.wall(msg);
                    break;
                }
            }
        } else if label == crate::win32k_subsystem::W32_FRAME_CHAIN_LABEL
            && ch.caps.kind == ReqKind::Syscall
        {
            if !shared_pump::authenticated_badge(ch, msg.badge)
                || msg.mi != ((crate::win32k_subsystem::W32_FRAME_CHAIN_LABEL << 12) | 1)
                || *reply_cap != ch.reply_cap
            {
                outcome.wall(msg);
                break;
            }
            use crate::driver_launch::hosted_exception_stack::FrameChainBrokerError;
            match crate::driver_launch::hosted_exception_stack::capture_win32k_frame_chain(
                ch,
                *reply_cap,
                msg.badge,
                msg.m0,
            ) {
                Ok(count) => {
                    pump_reply_recv_into!(ch, *reply_cap, msg, 1, u64::from(count));
                    continue;
                }
                Err(FrameChainBrokerError::Refused) => {
                    pump_reply_recv_into!(ch, *reply_cap, msg, 1, 0);
                    continue;
                }
                Err(FrameChainBrokerError::UnsupportedUserSource) => {
                    crate::print_str(b"[win32k-frame] unsupported user frame source; wall lane\n");
                    outcome.wall(msg);
                    break;
                }
                Err(FrameChainBrokerError::Uncertain) => {
                    crate::print_str(b"[win32k-frame] uncertain result publication; wall lane\n");
                    outcome.wall(msg);
                    break;
                }
            }
        } else if label == crate::win32k_subsystem::W32_PROCESS_QUERY_LABEL
            && ch.caps.kind == ReqKind::Syscall
        {
            let result = if shared_pump::authenticated_badge(ch, msg.badge) {
                crate::service_sec_image::service_win32k_process_query_request(
                    ch, *reply_cap, msg.badge, msg.mi,
                    msg.m0, msg.m1, msg.m2, msg.m3,
                )
            } else {
                crate::service_sec_image::ProcessQuerySubmit::Ready(
                    nt_process::STATUS_INVALID_PARAMETER as i32,
                )
            };
            match result {
                crate::service_sec_image::ProcessQuerySubmit::Ready(status) => {
                    pump_reply_recv_into!(ch, *reply_cap, msg, 1, status as u32 as u64);
                }
                crate::service_sec_image::ProcessQuerySubmit::Deferred => {
                    if shared_pump::service_wait_yields(ch) {
                        outcome.provider_wait_suspended = true;
                        break;
                    }
                    msg = pump_recv(ch, *reply_cap);
                }
            }
            continue;
        } else if label == crate::win32k_subsystem::W32_ACTIVE_CONSOLE_LABEL
            && ch.caps.kind == ReqKind::Syscall
        {
            let status = if shared_pump::authenticated_badge(ch, msg.badge)
                && msg.mi == ((crate::win32k_subsystem::W32_ACTIVE_CONSOLE_LABEL << 12) | 1)
                && *reply_cap == ch.reply_cap
            {
                unsafe { crate::kuser_active_console::service(ch, msg.m0) }
            } else {
                nt_process::STATUS_INVALID_PARAMETER
            };
            pump_reply_recv4_into!(ch, *reply_cap, msg, 4, status as u64, 0, 0, 0);
            continue;
        } else if label == crate::win32k_subsystem::W32_ATOM_LABEL
            && ch.caps.kind == ReqKind::Syscall
        {
            let (status, atom) = unsafe {
                crate::service_sec_image::service_win32k_atom_request(
                    ch,
                    *reply_cap,
                    msg.badge,
                    msg.mi,
                    msg.m0,
                    msg.m1,
                )
            };
            pump_reply_recv4_into!(
                ch,
                *reply_cap,
                msg,
                2,
                status as u32 as u64,
                atom,
                0,
                0
            );
            continue;
        } else if label == crate::win32k_subsystem::W32_MM_LABEL
            && ch.caps.kind == ReqKind::Syscall
        {
            let (status, first, second) = unsafe {
                crate::service_sec_image::service_win32k_mm_request(
                    ch.client_pi,
                    ch.client_generation,
                    [msg.m0, msg.m1, msg.m2, msg.m3],
                )
            };
            pump_reply_recv4_into!(
                ch,
                *reply_cap,
                msg,
                3,
                status as u32 as u64,
                first,
                second,
                0
            );
            continue;
        } else if label == crate::driver_launch::HOSTED_MM_QUERY_PAGE_LABEL
            && ch.caps.kind == ReqKind::Irp
        {
            let (status, present) = if !shared_pump::authenticated_badge(ch, msg.badge)
                || msg.mi != ((crate::driver_launch::HOSTED_MM_QUERY_PAGE_LABEL << 12) | 1)
            {
                (0xc000_000du32 as i32, false)
            } else {
                match crate::driver_launch::query_hosted_driver_page(ch, *reply_cap, msg.m0) {
                    Ok(present) => (0, present),
                    Err(status) => (status, false),
                }
            };
            pump_reply_recv4_into!(
                ch,
                *reply_cap,
                msg,
                2,
                status as u32 as u64,
                present as u64,
                0,
                0
            );
            continue;
        } else if label == crate::win32k_subsystem::W32_MM_QUERY_PAGE_LABEL
            && ch.caps.kind == ReqKind::Syscall
        {
            let (status, present) = if !shared_pump::authenticated_badge(ch, msg.badge)
                || msg.mi != ((crate::win32k_subsystem::W32_MM_QUERY_PAGE_LABEL << 12) | 1)
            {
                (0xc000_000du32 as i32, false)
            } else {
                match crate::driver_launch::win32k_address_validity::service(ch, *reply_cap, msg.m0) {
                    Ok(present) => (0, present),
                    Err(status) => (status, false),
                }
            };
            pump_reply_recv4_into!(
                ch,
                *reply_cap,
                msg,
                2,
                status as u32 as u64,
                present as u64,
                0,
                0
            );
            continue;
        } else if label == crate::driver_launch::FSD_SERVICE_PS_CREATE_SYSTEM_THREAD_LABEL
            && ch.caps.kind == ReqKind::Irp
        {
            let desired_access = msg.received.as_ref()
                .filter(|received| {
                    received.info() == msg.mi
                        && received.badge() == msg.badge
                        && msg.mi == ((crate::driver_launch::FSD_SERVICE_PS_CREATE_SYSTEM_THREAD_LABEL << 12) | 6)
                        && received.message_len() == Some(6)
                })
                .and_then(|received| received.word(5))
                .and_then(|access| u32::try_from(access).ok());
            let (status, handle, selector, origin_epoch) = match desired_access {
                Some(access) => crate::driver_launch::service_hosted_driver_ps_create_system_thread(
                    ch, msg.m0, msg.m1, msg.m2, msg.m3, msg.m4, access, msg.badge, *reply_cap,
                ),
                None => (nt_status::NtStatus::INVALID_PARAMETER.raw(), 0, 0, 0),
            };
            let Some(result_word) = system_thread_create_reply_ready(
                status, handle, selector, origin_epoch, msg.m4,
                crate::driver_launch::prepared_system_thread_reply_at(ch, *reply_cap),
            ) else {
                outcome.wall(msg);
                break;
            };
            msg = pump_reply_recv4_traced(
                ch, *reply_cap, 4, result_word, handle, selector, origin_epoch,
                None, true, None, None,
            );
            continue;
        } else if label == crate::driver_launch::FSD_SERVICE_PS_CREATE_SYSTEM_THREAD_PUBLISH_LABEL
            && ch.caps.kind == ReqKind::Irp
        {
            let valid = msg.received.as_ref().is_some_and(|received|
                received.info() == msg.mi && received.badge() == msg.badge
                    && msg.mi == ((label << 12) | 4) && received.message_len() == Some(4));
            let publication = if valid {
                crate::driver_launch::service_hosted_driver_ps_publish_system_thread_handle(
                    ch, msg.m0, msg.m1, msg.m2, msg.m3, msg.badge, *reply_cap,
                )
            } else { None };
            let Some((status, r1, r2, r3)) = publication else {
                // The exact publication owner is retained. No canonical success or failure
                // may be fabricated for a malformed/uncertain acknowledgement.
                outcome.wall(msg);
                break;
            };
            msg = pump_reply_recv4_traced(
                ch, *reply_cap, 4, status as u32 as u64, r1, r2, r3, None, false, None, None,
            );
            continue;
        } else if label == crate::driver_launch::FSD_SERVICE_PS_GET_CURRENT_THREAD_ID_LABEL
            && ch.caps.kind == ReqKind::Irp
        {
            let (status, thread_id) =
                crate::driver_launch::service_hosted_driver_ps_get_current_thread_id(
                    ch, msg.m0, msg.badge, *reply_cap,
                );
            pump_reply_recv4_into!(
                ch,
                *reply_cap,
                msg,
                2,
                status as u32 as u64,
                thread_id,
                0,
                0
            );
            continue;
        } else if label == crate::driver_launch::FSD_SERVICE_KE_SET_PRIORITY_THREAD_LABEL
            && ch.caps.kind == ReqKind::Irp
        {
            let (status, previous) = if msg.mi
                == ((crate::driver_launch::FSD_SERVICE_KE_SET_PRIORITY_THREAD_LABEL << 12) | 2)
            {
                crate::driver_launch::hosted_driver_thread_priority::service(
                    ch, msg.m0, msg.m1 as u32 as i32, msg.badge, *reply_cap,
                )
            } else {
                (STATUS_INVALID_PARAMETER_I32, 0)
            };
            pump_reply_recv4_into!(
                ch, *reply_cap, msg, 2,
                status as u32 as u64, previous, 0, 0
            );
            continue;
        } else if label == crate::driver_launch::FSD_SERVICE_THREAD_TEB_LABEL
            && ch.caps.kind == ReqKind::Irp
        {
            let (status, length) = if msg.mi
                == ((crate::driver_launch::FSD_SERVICE_THREAD_TEB_LABEL << 12) | 1)
            {
                unsafe {
                    crate::driver_launch::hosted_driver_thread_teb::service(
                        ch, *reply_cap, msg.badge, msg.m0,
                    )
                }
            } else {
                (STATUS_INVALID_PARAMETER_I32, 0)
            };
            pump_reply_recv4_into!(
                ch, *reply_cap, msg, 2,
                status as u32 as u64, length, 0, 0
            );
            continue;
        } else if label == crate::driver_launch::FSD_SERVICE_AFFINITY_LABEL
            && ch.caps.kind == ReqKind::Irp
        {
            let (status, previous) = if msg.mi
                == ((crate::driver_launch::FSD_SERVICE_AFFINITY_LABEL << 12) | 1)
            {
                crate::driver_launch::hosted_driver_affinity::service(
                    ch, msg.m0, msg.badge, *reply_cap,
                )
            } else {
                (STATUS_INVALID_PARAMETER_I32, 0)
            };
            pump_reply_recv4_into!(
                ch, *reply_cap, msg, 2,
                status as u32 as u64, previous, 0, 0
            );
            continue;
        } else if label == crate::driver_launch::FSD_SERVICE_POWER_INFORMATION_LABEL
            && ch.caps.kind == ReqKind::Irp
        {
            let (status, record) = if msg.mi
                == ((crate::driver_launch::FSD_SERVICE_POWER_INFORMATION_LABEL << 12) | 2)
            {
                crate::driver_launch::hosted_driver_power_information::service(msg.m0, msg.m1)
            } else {
                (STATUS_INVALID_PARAMETER_I32, [0; 3])
            };
            pump_reply_recv4_into!(
                ch, *reply_cap, msg, 4,
                status as u32 as u64, record[0], record[1], record[2]
            );
            continue;
        } else if label == crate::driver_launch::FSD_SERVICE_KE_STACK_ATTACH_LABEL
            && ch.caps.kind == ReqKind::Irp
        {
            let (status, marker) = if msg.mi
                == ((crate::driver_launch::FSD_SERVICE_KE_STACK_ATTACH_LABEL << 12) | 3)
            {
                crate::driver_launch::hosted_driver_process_attach::service(
                    ch, msg.m0, msg.m1, msg.m2, msg.badge, *reply_cap,
                )
            } else {
                (STATUS_INVALID_PARAMETER_I32, 0)
            };
            pump_reply_recv4_into!(
                ch, *reply_cap, msg, 2,
                status as u32 as u64, marker, 0, 0
            );
            continue;
        } else if label == crate::driver_launch::FSD_SERVICE_PS_IDENTITY_LABEL
            && ch.caps.kind == ReqKind::Irp
        {
            let (status, result) = if msg.mi
                == ((crate::driver_launch::FSD_SERVICE_PS_IDENTITY_LABEL << 12) | 4)
                && shared_pump::authenticated_badge(ch, msg.badge)
                && *reply_cap == ch.reply_cap
                && msg.m2 == 0 && msg.m3 == 0
            {
                crate::driver_launch::hosted_driver_process_identity::service(
                    ch, msg.m0, msg.m1, *reply_cap,
                )
            } else {
                (STATUS_INVALID_PARAMETER_I32, 0)
            };
            pump_reply_recv4_into!(
                ch, *reply_cap, msg, 4,
                status as u32 as u64, result, 0, 0
            );
            continue;
        } else if label == crate::driver_launch::FSD_SERVICE_PS_IMAGE_NAME_LABEL
            && ch.caps.kind == ReqKind::Irp
        {
            let (status, units, words) = if msg.mi
                == ((crate::driver_launch::FSD_SERVICE_PS_IMAGE_NAME_LABEL << 12) | 4)
                && shared_pump::authenticated_badge(ch, msg.badge)
                && *reply_cap == ch.reply_cap
                && msg.m2 == 0 && msg.m3 == 0
            {
                crate::driver_launch::hosted_driver_process_image_name::service(
                    ch, msg.m0, msg.m1, *reply_cap,
                )
            } else {
                (STATUS_INVALID_PARAMETER_I32, 0, [0; 2])
            };
            pump_reply_recv4_into!(
                ch, *reply_cap, msg, 4,
                status as u32 as u64, units, words[0], words[1]
            );
            continue;
        } else if label == crate::driver_launch::FSD_SERVICE_PCI_ROOT_LABEL
            && ch.caps.kind == ReqKind::Irp
        {
            let status = if msg.mi
                == ((crate::driver_launch::FSD_SERVICE_PCI_ROOT_LABEL << 12) | 4)
                && shared_pump::authenticated_badge(ch, msg.badge)
                && *reply_cap == ch.reply_cap
                && msg.m0 == 0 && msg.m1 == 0 && msg.m2 == 0 && msg.m3 == 0
            {
                crate::driver_launch::hosted_driver_pci_root::service(ch, msg.badge, *reply_cap)
            } else {
                STATUS_INVALID_PARAMETER_I32
            };
            pump_reply_recv4_into!(
                ch, *reply_cap, msg, 4,
                status as u32 as u64, 0, 0, 0
            );
            continue;
        } else if label == crate::driver_launch::FSD_SERVICE_PCI_ROUTE_QUERY_LABEL
            && ch.caps.kind == ReqKind::Irp
        {
            let status = if msg.mi
                == ((crate::driver_launch::FSD_SERVICE_PCI_ROUTE_QUERY_LABEL << 12) | 4)
                && shared_pump::authenticated_badge(ch, msg.badge)
                && *reply_cap == ch.reply_cap
                && msg.m1 == 0 && msg.m2 == 0 && msg.m3 == 0
            {
                crate::driver_launch::hosted_driver_pci_route_query::service(
                    ch, msg.m0, msg.badge, *reply_cap,
                )
            } else {
                STATUS_INVALID_PARAMETER_I32
            };
            pump_reply_recv4_into!(ch, *reply_cap, msg, 4, status as u32 as u64, 0, 0, 0);
            continue;
        } else if label == crate::driver_launch::FSD_SERVICE_PCI_IPI_PREFLIGHT_LABEL
            && ch.caps.kind == ReqKind::Irp
        {
            let (status, base, len, count) = if msg.mi
                == ((crate::driver_launch::FSD_SERVICE_PCI_IPI_PREFLIGHT_LABEL << 12) | 4)
                && shared_pump::authenticated_badge(ch, msg.badge)
                && *reply_cap == ch.reply_cap
                && msg.m1 == 0 && msg.m2 == 0 && msg.m3 == 0
            {
                crate::driver_launch::hosted_driver_pci_kernel::ipi_preflight(
                    ch, msg.m0, msg.badge, *reply_cap,
                )
            } else {
                (STATUS_INVALID_PARAMETER_I32, 0, 0, 0)
            };
            pump_reply_recv4_into!(ch, *reply_cap, msg, 4,
                status as u32 as u64, base, len, count);
            continue;
        } else if label == crate::driver_launch::FSD_SERVICE_HAL_PCI_ROUTED_INTERRUPT_LABEL
            && ch.caps.kind == ReqKind::Irp
        {
            let (found, gsi) = if msg.mi
                == ((crate::driver_launch::FSD_SERVICE_HAL_PCI_ROUTED_INTERRUPT_LABEL << 12) | 4)
                && shared_pump::authenticated_badge(ch, msg.badge)
                && *reply_cap == ch.reply_cap
            {
                crate::driver_launch::hosted_driver_hal_pci::service_routed_interrupt(
                    ch, msg.m0, msg.m1, msg.m2, msg.m3, msg.badge, *reply_cap,
                )
            } else {
                (0, 0)
            };
            pump_reply_recv4_into!(ch, *reply_cap, msg, 4, found, gsi, 0, 0);
            continue;
        } else if label == crate::driver_launch::FSD_SERVICE_DIRECTORY_OBJECT_LABEL
            && ch.caps.kind == ReqKind::Irp
        {
            crate::print_str(b"[hosted-directory-request] op=");
            crate::print_u64(msg.m0);
            crate::print_str(b" reply=");
            crate::print_u64(*reply_cap);
            crate::print_str(b"\n");
            let result = if msg.mi
                == ((crate::driver_launch::FSD_SERVICE_DIRECTORY_OBJECT_LABEL << 12) | 4)
                && shared_pump::authenticated_badge(ch, msg.badge)
                && *reply_cap == ch.reply_cap
            {
                crate::driver_launch::hosted_driver_directory_object::service(
                    ch, *reply_cap, msg.m0, msg.m1, msg.m2, msg.m3,
                )
            } else {
                crate::provider_directory_broker::SubmitResult::Ready((
                    STATUS_INVALID_PARAMETER_I32, 0, 0, 0,
                ))
            };
            match result {
                crate::provider_directory_broker::SubmitResult::Ready((status, out1, out2, out3)) => {
                    crate::print_str(b"[hosted-directory-result] ready status=");
                    crate::print_u64(status as u32 as u64);
                    crate::print_str(b"\n");
                    pump_reply_recv4_into!(ch, *reply_cap, msg, 4,
                        status as u32 as u64, out1, out2, out3);
                }
                crate::provider_directory_broker::SubmitResult::Deferred => {
                    crate::print_str(b"[hosted-directory-result] deferred\n");
                    let yields = shared_pump::service_wait_yields(ch);
                    crate::print_str(b"[hosted-directory-wait] yields=");
                    crate::print_u64(u64::from(yields));
                    crate::print_str(b" tcb=");
                    crate::print_u64(ch.tcb);
                    crate::print_str(b"\n");
                    if yields {
                        outcome.provider_wait_suspended = true;
                        break;
                    }
                    msg = pump_recv(ch, *reply_cap);
                }
            }
            continue;
        } else if label == crate::driver_launch::FSD_SERVICE_CREATE_EVENT_LABEL
            && ch.caps.kind == ReqKind::Irp
        {
            let (status, handle) = if msg.mi
                == ((crate::driver_launch::FSD_SERVICE_CREATE_EVENT_LABEL << 12) | 4)
                && shared_pump::authenticated_badge(ch, msg.badge)
                && *reply_cap == ch.reply_cap
                && msg.m3 == 0
            {
                crate::driver_launch::hosted_driver_create_event::service(
                    ch, msg.m0, msg.m1, msg.m2, *reply_cap,
                )
            } else {
                (STATUS_INVALID_PARAMETER_I32, 0)
            };
            pump_reply_recv4_into!(
                ch, *reply_cap, msg, 4,
                status as u32 as u64, handle, 0, 0
            );
            continue;
        } else if label == crate::driver_launch::FSD_SERVICE_NAMED_OBJECT_LABEL
            && ch.caps.kind == ReqKind::Irp
        {
            let (status, value) = if msg.mi
                == ((crate::driver_launch::FSD_SERVICE_NAMED_OBJECT_LABEL << 12) | 4)
                && shared_pump::authenticated_badge(ch, msg.badge)
                && *reply_cap == ch.reply_cap
            {
                crate::driver_launch::hosted_driver_named_objects::service(
                    ch, *reply_cap, [msg.m0, msg.m1, msg.m2, msg.m3],
                )
            } else {
                (STATUS_INVALID_PARAMETER_I32, 0)
            };
            pump_reply_recv4_into!(
                ch, *reply_cap, msg, 4,
                status as u32 as u64, value, 0, 0
            );
            continue;
        } else if label == crate::driver_launch::FSD_SERVICE_EVENT_REFERENCE_LABEL
            && ch.caps.kind == ReqKind::Irp
        {
            let (status, out1, out2, out3) = if msg.mi
                == ((crate::driver_launch::FSD_SERVICE_EVENT_REFERENCE_LABEL << 12) | 4)
                && shared_pump::authenticated_badge(ch, msg.badge)
                && *reply_cap == ch.reply_cap
            {
                crate::driver_launch::hosted_driver_event_reference::service(
                    ch, msg.m0, msg.m1, msg.m2, msg.m3, msg.badge, *reply_cap,
                )
            } else {
                (STATUS_INVALID_PARAMETER_I32, 0, 0, 0)
            };
            pump_reply_recv4_into!(
                ch, *reply_cap, msg, 4,
                status as u32 as u64, out1, out2, out3
            );
            continue;
        } else if label == crate::driver_launch::hosted_driver_process_notify::LABEL
            && ch.caps.kind == ReqKind::Irp
        {
            let status = if msg.mi
                == ((crate::driver_launch::FSD_SERVICE_PROCESS_NOTIFY_LABEL << 12) | 4)
                && shared_pump::authenticated_badge(ch, msg.badge)
                && *reply_cap == ch.reply_cap
                && msg.m2 == 0 && msg.m3 == 0
            {
                crate::driver_launch::hosted_driver_process_notify::service(
                    ch, msg.m0, msg.m1, msg.badge, *reply_cap,
                )
            } else {
                STATUS_INVALID_PARAMETER_I32
            };
            pump_reply_recv4_into!(
                ch, *reply_cap, msg, 4,
                status as u32 as u64, 0, 0, 0
            );
            continue;
        } else if label == crate::driver_launch::FSD_SERVICE_DYNAMIC_TYPE_LABEL
            && ch.caps.kind == ReqKind::Irp
        {
            let (status, index) = if msg.mi
                == ((crate::driver_launch::FSD_SERVICE_DYNAMIC_TYPE_LABEL << 12) | 4)
                && shared_pump::authenticated_badge(ch, msg.badge)
                && *reply_cap == ch.reply_cap
            {
                crate::driver_launch::hosted_driver_dynamic_type::service(
                    ch, msg.m0, msg.m1, msg.m2, msg.m3, msg.badge, *reply_cap,
                )
            } else {
                (STATUS_INVALID_PARAMETER_I32, 0)
            };
            pump_reply_recv4_into!(
                ch, *reply_cap, msg, 4,
                status as u32 as u64, index, 0, 0
            );
            continue;
        } else if label == crate::driver_launch::FSD_SERVICE_DYNAMIC_OBJECT_LABEL
            && ch.caps.kind == ReqKind::Irp
        {
            let status = if msg.mi
                == ((crate::driver_launch::FSD_SERVICE_DYNAMIC_OBJECT_LABEL << 12) | 4)
                && shared_pump::authenticated_badge(ch, msg.badge)
                && *reply_cap == ch.reply_cap
            {
                crate::driver_launch::hosted_driver_dynamic_object::service(
                    ch, msg.m0, msg.m1, msg.m2, msg.m3, msg.badge, *reply_cap,
                )
            } else {
                STATUS_INVALID_PARAMETER_I32
            };
            pump_reply_recv4_into!(
                ch, *reply_cap, msg, 4,
                status as u32 as u64, 0, 0, 0
            );
            continue;
        } else if label == crate::driver_launch::FSD_SERVICE_DYNAMIC_OBJECT_INSERT_LABEL
            && ch.caps.kind == ReqKind::Irp
        {
            let (status, handle) = if msg.mi
                == ((crate::driver_launch::FSD_SERVICE_DYNAMIC_OBJECT_INSERT_LABEL << 12) | 4)
                && shared_pump::authenticated_badge(ch, msg.badge)
                && *reply_cap == ch.reply_cap
            {
                crate::driver_launch::hosted_driver_dynamic_object::insert_service(
                    ch, msg.m0, msg.m1, msg.m2, msg.m3, msg.badge, *reply_cap,
                )
            } else {
                (STATUS_INVALID_PARAMETER_I32, 0)
            };
            pump_reply_recv4_into!(
                ch, *reply_cap, msg, 4,
                status as u32 as u64, handle, 0, 0
            );
            continue;
        } else if label == crate::driver_launch::FSD_SERVICE_DYNAMIC_OBJECT_REFERENCE_LABEL
            && ch.caps.kind == ReqKind::Irp
        {
            let (status, body, access, attributes) = if msg.mi
                == ((crate::driver_launch::FSD_SERVICE_DYNAMIC_OBJECT_REFERENCE_LABEL << 12) | 4)
                && shared_pump::authenticated_badge(ch, msg.badge)
                && *reply_cap == ch.reply_cap
            {
                crate::driver_launch::hosted_driver_dynamic_object::reference_service(
                    ch, msg.m0, msg.m1, msg.m2, msg.m3, msg.badge, *reply_cap,
                )
            } else {
                (STATUS_INVALID_PARAMETER_I32, 0, 0, 0)
            };
            pump_reply_recv4_into!(
                ch, *reply_cap, msg, 4,
                status as u32 as u64, body, access, attributes
            );
            continue;
        } else if label == crate::driver_launch::FSD_SERVICE_DYNAMIC_OBJECT_DEREFERENCE_LABEL
            && ch.caps.kind == ReqKind::Irp
        {
            let (status, references) = if msg.mi
                == ((crate::driver_launch::FSD_SERVICE_DYNAMIC_OBJECT_DEREFERENCE_LABEL << 12) | 4)
                && shared_pump::authenticated_badge(ch, msg.badge)
                && *reply_cap == ch.reply_cap
            {
                crate::driver_launch::hosted_driver_dynamic_delete::release_reference_service(
                    ch, msg.m0, msg.m1, msg.m2, msg.m3, msg.badge, *reply_cap,
                )
            } else {
                (STATUS_INVALID_PARAMETER_I32, 0)
            };
            pump_reply_recv4_into!(
                ch, *reply_cap, msg, 4,
                status as u32 as u64, references, 0, 0
            );
            continue;
        } else if label == crate::driver_launch::FSD_SERVICE_PS_HANDLE_REFERENCE_LABEL
            && ch.caps.kind == ReqKind::Irp
        {
            let (status, body, attributes, access) = if msg.mi
                == ((crate::driver_launch::FSD_SERVICE_PS_HANDLE_REFERENCE_LABEL << 12) | 4)
                && shared_pump::authenticated_badge(ch, msg.badge)
                && *reply_cap == ch.reply_cap
            {
                crate::driver_launch::hosted_driver_ps_handle_reference::service(
                    ch, msg.m0, msg.m1, msg.m2, msg.m3, *reply_cap,
                )
            } else {
                (STATUS_INVALID_PARAMETER_I32, 0, 0, 0)
            };
            pump_reply_recv4_into!(
                ch, *reply_cap, msg, 4,
                status as u32 as u64, body, attributes, access
            );
            continue;
        } else if label == crate::driver_launch::FSD_SERVICE_UUID_CREATE_LABEL
            && ch.caps.kind == ReqKind::Irp
        {
            let (status, low, high) = if msg.mi == (crate::driver_launch::FSD_SERVICE_UUID_CREATE_LABEL << 12) {
                crate::driver_launch::service_hosted_driver_uuid_create(
                    ch, msg.badge, *reply_cap,
                )
            } else {
                (STATUS_INVALID_PARAMETER_I32, 0, 0)
            };
            pump_reply_recv4_into!(
                ch,
                *reply_cap,
                msg,
                3,
                status as u32 as u64,
                low,
                high,
                0
            );
            continue;
        } else if label == crate::driver_launch::FSD_SERVICE_GOP_QUERY_LABEL
            && ch.caps.kind == ReqKind::Irp
        {
            let result = if msg.mi == (crate::driver_launch::FSD_SERVICE_GOP_QUERY_LABEL << 12) {
                crate::driver_launch::service_hosted_driver_gop_query(ch, msg.badge, *reply_cap)
            } else {
                0
            };
            pump_reply_recv4_into!(ch, *reply_cap, msg, 1, result, 0, 0, 0);
            continue;
        } else if label == crate::driver_launch::FSD_SERVICE_MMIO_REQUEST_LABEL
            && ch.caps.kind == ReqKind::Irp
        {
            let (status, value) = if msg.mi
                == ((crate::driver_launch::FSD_SERVICE_MMIO_REQUEST_LABEL << 12) | 4)
            {
                crate::driver_launch::service_hosted_driver_mmio_request(
                    ch, msg.badge, *reply_cap, msg.m0, msg.m1, msg.m2, msg.m3,
                )
            } else {
                (STATUS_INVALID_PARAMETER_I32, 0)
            };
            pump_reply_recv4_into!(ch, *reply_cap, msg, 2, status as u32 as u64, value, 0, 0);
            continue;
        } else if label == crate::driver_launch::FSD_SERVICE_DISPLAY_OWNERSHIP_LABEL
            && ch.caps.kind == ReqKind::Irp
        {
            let status = if msg.mi == ((crate::driver_launch::FSD_SERVICE_DISPLAY_OWNERSHIP_LABEL << 12) | 1) {
                crate::driver_launch::service_hosted_driver_display_ownership_lost(
                    ch, msg.m0, msg.badge, *reply_cap,
                )
            } else {
                STATUS_INVALID_PARAMETER_I32
            };
            pump_reply_recv4_into!(ch, *reply_cap, msg, 1, status as u32 as u64, 0, 0, 0);
            continue;
        } else if label == crate::driver_launch::FSD_SERVICE_PNP_NOTIFICATION_LABEL
            && ch.caps.kind == ReqKind::Irp
        {
            let (status, cookie) = if msg.mi == ((crate::driver_launch::FSD_SERVICE_PNP_NOTIFICATION_LABEL << 12) | 4) {
                crate::driver_launch::service_hosted_driver_pnp_notification(
                    ch, msg.m0, msg.m1, msg.m2, msg.m3, msg.badge, *reply_cap,
                )
            } else {
                (STATUS_INVALID_PARAMETER_I32, 0)
            };
            pump_reply_recv4_into!(ch, *reply_cap, msg, 2, status as u32 as u64, cookie, 0, 0);
            continue;
        } else if label == crate::driver_launch::FSD_SERVICE_FS_CHANGE_LABEL
            && ch.caps.kind == ReqKind::Irp
        {
            let (status, value) = if msg.mi == ((crate::driver_launch::FSD_SERVICE_FS_CHANGE_LABEL << 12) | 4) {
                crate::driver_launch::service_hosted_driver_fs_change(
                    ch, *reply_cap, msg.badge, [msg.m0, msg.m1, msg.m2, msg.m3],
                )
            } else {
                (STATUS_INVALID_PARAMETER_I32, 0)
            };
            pump_reply_recv4_into!(ch, *reply_cap, msg, 2, status as u32 as u64, value, 0, 0);
            continue;
        } else if label == crate::driver_launch::FSD_SERVICE_VOLUME_MOUNT_LABEL
            && ch.caps.kind == ReqKind::Irp
        {
            let (status, value) = if msg.mi == ((crate::driver_launch::FSD_SERVICE_VOLUME_MOUNT_LABEL << 12) | 4) {
                crate::driver_launch::service_hosted_volume_mount(
                    ch, *reply_cap, msg.badge, [msg.m0, msg.m1, msg.m2, msg.m3],
                )
            } else {
                (STATUS_INVALID_PARAMETER_I32, 0)
            };
            pump_reply_recv4_into!(ch, *reply_cap, msg, 2, status as u32 as u64, value, 0, 0);
            continue;
        } else if label == crate::driver_launch::FSD_SERVICE_WORK_ITEM_LABEL
            && ch.caps.kind == ReqKind::Irp
        {
            let (status, words) = if msg.mi == ((crate::driver_launch::FSD_SERVICE_WORK_ITEM_LABEL << 12) | 4) {
                crate::driver_launch::service_hosted_work_item(ch, *reply_cap, msg.badge, msg.m0)
            } else {
                (STATUS_INVALID_PARAMETER_I32, [0; 3])
            };
            pump_reply_recv4_into!(
                ch, *reply_cap, msg, 4, status as u32 as u64, words[0], words[1], words[2]
            );
            continue;
        } else if label == crate::driver_launch::FSD_SERVICE_POFX_LABEL
            && ch.caps.kind == ReqKind::Irp
        {
            let (status, value) = if msg.mi == ((crate::driver_launch::FSD_SERVICE_POFX_LABEL << 12) | 4) {
                crate::driver_launch::service_hosted_driver_pofx(
                    ch, msg.m0, msg.m1, msg.m2, msg.m3, msg.badge, *reply_cap,
                )
            } else {
                (STATUS_INVALID_PARAMETER_I32, 0)
            };
            pump_reply_recv4_into!(ch, *reply_cap, msg, 2, status as u32 as u64, value, 0, 0);
            continue;
        } else if label == crate::driver_launch::FSD_SERVICE_POWER_SETTING_LABEL
            && ch.caps.kind == ReqKind::Irp
        {
            let (status, value) = if msg.mi == ((crate::driver_launch::FSD_SERVICE_POWER_SETTING_LABEL << 12) | 4) {
                crate::driver_launch::service_hosted_driver_power_setting(
                    ch, msg.m0, msg.m1, msg.m2, msg.m3, msg.badge, *reply_cap,
                )
            } else {
                (STATUS_INVALID_PARAMETER_I32, 0)
            };
            pump_reply_recv4_into!(ch, *reply_cap, msg, 2, status as u32 as u64, value, 0, 0);
            continue;
        } else if label == crate::driver_launch::FSD_SERVICE_LUID_LABEL
            && ch.caps.kind == ReqKind::Irp
        {
            let (status, value) = if msg.mi == (crate::driver_launch::FSD_SERVICE_LUID_LABEL << 12) {
                crate::driver_launch::service_hosted_driver_luid(ch, msg.badge, *reply_cap)
            } else {
                (STATUS_INVALID_PARAMETER_I32, 0)
            };
            pump_reply_recv4_into!(ch, *reply_cap, msg, 2, status as u32 as u64, value, 0, 0);
        } else if label == crate::driver_launch::FSD_SERVICE_RTL_CREATE_USER_THREAD_LABEL
            && ch.caps.kind == ReqKind::Irp
        {
            let (status, handle, pid, tid) = if msg.mi
                == ((crate::driver_launch::FSD_SERVICE_RTL_CREATE_USER_THREAD_LABEL << 12) | 4)
                && shared_pump::authenticated_badge(ch, msg.badge)
                && *reply_cap == ch.reply_cap
            {
                crate::driver_launch::service_hosted_driver_rtl_create_user_thread(
                    ch, msg.m0, msg.m1, msg.m2, msg.m3, *reply_cap,
                )
            } else {
                (STATUS_INVALID_PARAMETER_I32, 0, 0, 0)
            };
            pump_reply_recv4_into!(ch, *reply_cap, msg, 4, status as u32 as u64, handle, pid, tid);
            continue;
        } else if label == crate::driver_launch::FSD_SERVICE_ZW_TERMINATE_PROCESS_LABEL
            && ch.caps.kind == ReqKind::Irp
        {
            let status = if msg.mi
                == ((crate::driver_launch::FSD_SERVICE_ZW_TERMINATE_PROCESS_LABEL << 12) | 2)
                && shared_pump::authenticated_badge(ch, msg.badge)
                && *reply_cap == ch.reply_cap
            {
                crate::driver_launch::service_hosted_driver_zw_terminate_process(
                    ch, msg.m0, msg.m1, *reply_cap,
                )
            } else {
                STATUS_INVALID_PARAMETER_I32
            };
            pump_reply_recv4_into!(ch, *reply_cap, msg, 4, status as u32 as u64, 0, 0, 0);
            continue;
        } else if label == crate::driver_launch::FSD_SERVICE_HAL_BEEP_LABEL
            && ch.caps.kind == ReqKind::Irp
        {
            let (status, beeping) =
                if msg.mi == ((crate::driver_launch::FSD_SERVICE_HAL_BEEP_LABEL << 12) | 1) {
                    crate::driver_launch::service_hosted_driver_hal_beep(
                        ch, msg.m0, msg.badge, *reply_cap,
                    )
                } else {
                    (STATUS_INVALID_PARAMETER_I32, 0)
                };
            pump_reply_recv4_into!(ch, *reply_cap, msg, 2, status as u32 as u64, beeping, 0, 0);
            continue;
        } else if label == crate::driver_launch::FSD_SERVICE_WMI_LABEL
            && ch.caps.kind == ReqKind::Irp
        {
            let (status, provider_id) = if msg.mi == ((crate::driver_launch::FSD_SERVICE_WMI_LABEL << 12) | 4) {
                crate::driver_launch::service_hosted_driver_wmi(
                    ch, msg.m0, msg.m1, msg.m2, msg.m3, msg.badge, *reply_cap,
                )
            } else {
                (STATUS_INVALID_PARAMETER_I32, 0)
            };
            pump_reply_recv4_into!(ch, *reply_cap, msg, 2, status as u32 as u64, provider_id, 0, 0);
            continue;
            continue;
        } else if label == crate::driver_launch::FSD_SERVICE_KMUTEX_LABEL
            && ch.caps.kind == ReqKind::Irp
        {
            let (status, value) = if msg.mi == ((crate::driver_launch::FSD_SERVICE_KMUTEX_LABEL << 12) | 2)
                || msg.mi == ((crate::driver_launch::FSD_SERVICE_KMUTEX_LABEL << 12) | 3)
            {
                crate::driver_launch::service_hosted_driver_kmutex(
                    ch, msg.m0, msg.m1, msg.m2, msg.badge, *reply_cap,
                )
            } else { (STATUS_INVALID_PARAMETER_I32, 0) };
            pump_reply_recv4_into!(ch, *reply_cap, msg, 2, status as u32 as u64, value, 0, 0);
            continue;
        } else if label == crate::driver_launch::FSD_SERVICE_PROPERTY_WRITE_LABEL
            && ch.caps.kind == ReqKind::Irp
        {
            let status = if msg.mi == ((crate::driver_launch::FSD_SERVICE_PROPERTY_WRITE_LABEL << 12) | 4) {
                crate::driver_launch::service_hosted_driver_device_property_write(
                    ch, msg.m0, msg.m1, msg.m2, msg.m3, msg.badge, *reply_cap,
                )
            } else { STATUS_INVALID_PARAMETER_I32 };
            pump_reply_recv4_into!(ch, *reply_cap, msg, 1, status as u32 as u64, 0, 0, 0);
            continue;
        } else if label == crate::driver_launch::FSD_SERVICE_CREATE_DRIVER_LABEL
            && ch.caps.kind == ReqKind::Irp
        {
            let status = if msg.mi == ((crate::driver_launch::FSD_SERVICE_CREATE_DRIVER_LABEL << 12) | 1) {
                crate::driver_launch::service_hosted_driver_create_driver(
                    ch, msg.m0, msg.badge, *reply_cap,
                )
            } else { STATUS_INVALID_PARAMETER_I32 };
            pump_reply_recv4_into!(ch, *reply_cap, msg, 1, status as u32 as u64, 0, 0, 0);
            continue;
        } else if label == crate::driver_launch::FSD_SERVICE_PCI_CONFIG_LABEL
            && ch.caps.kind == ReqKind::Irp
        {
            let (status, transferred) = crate::driver_launch::service_hosted_driver_pci_config(
                ch, msg.m0, msg.m1, msg.m2, msg.m3, msg.badge, *reply_cap,
            );
            pump_reply_recv4_into!(
                ch,
                *reply_cap,
                msg,
                2,
                status as u32 as u64,
                transferred,
                0,
                0
            );
            continue;
        } else if label == crate::driver_launch::FSD_SERVICE_DMA_ADAPTER_LABEL
            && ch.caps.kind == ReqKind::Irp
        {
            let (status, adapter_id, map_registers, lease_id) =
                crate::driver_launch::service_hosted_driver_dma_adapter(
                    ch,
                    msg.m0,
                    [msg.m1, msg.m2, msg.m3, msg.m4],
                    *reply_cap,
                );
            pump_reply_recv4_into!(
                ch,
                *reply_cap,
                msg,
                4,
                status as u32 as u64,
                adapter_id,
                map_registers,
                lease_id
            );
            continue;
        } else if label == crate::driver_launch::FSD_SERVICE_MDL_LABEL
            && ch.caps.kind == ReqKind::Irp
        {
            let status = crate::driver_launch::service_hosted_driver_mdl(
                ch, msg.m0, msg.m1, msg.m2, msg.m3, msg.badge, *reply_cap,
            );
            pump_reply_recv_into!(ch, *reply_cap, msg, 1, status as u32 as u64);
            continue;
        } else if label == crate::driver_launch::FSD_SERVICE_HAL_ACPI_INTERRUPT_MODEL_LABEL
            && ch.caps.kind == ReqKind::Irp
        {
            let (status, interrupt_model) =
                crate::driver_launch::service_hosted_hal_acpi_interrupt_model(ch, *reply_cap);
            pump_reply_recv4_into!(
                ch,
                *reply_cap,
                msg,
                2,
                status as u32 as u64,
                interrupt_model,
                0,
                0
            );
            continue;
        } else if label == crate::driver_launch::FSD_SERVICE_INTERRUPT_LABEL
            && ch.caps.kind == ReqKind::Irp
        {
            match crate::driver_launch::service_hosted_driver_interrupt(
                ch, msg.m0, msg.m1, msg.m2, msg.badge, *reply_cap,
            ) {
                crate::driver_launch::HostedDriverInterruptServiceResult::Reply {
                    status,
                    interrupt_id,
                    grant_generation,
                } => {
                    pump_reply_recv4_into!(
                        ch,
                        *reply_cap,
                        msg,
                        3,
                        status as u32 as u64,
                        interrupt_id,
                        grant_generation,
                        0
                    );
                }
                crate::driver_launch::HostedDriverInterruptServiceResult::SharedParked {
                    ..
                } => {
                    if shared_pump::service_wait_yields(ch) {
                        outcome.provider_wait_suspended = true;
                        break;
                    }
                    msg = pump_recv(ch, *reply_cap);
                }
            }
            continue;
        } else if label == crate::driver_launch::FSD_SERVICE_PS_TERMINATE_SYSTEM_THREAD_LABEL
            && ch.caps.kind == ReqKind::Irp
        {
            match crate::driver_launch::service_hosted_driver_ps_terminate_system_thread(
                ch,
                msg.m0 as u32 as i32,
                msg.badge,
                *reply_cap,
            ) {
                crate::driver_launch::HostedDriverThreadTerminateServiceResult::Reply(status) => {
                    pump_reply_recv_into!(ch, *reply_cap, msg, 1, status as u32 as u64);
                }
                crate::driver_launch::HostedDriverThreadTerminateServiceResult::SharedTerminated { route } => {
                    shared_ingress::owner::runtime::retire(route)
                        .expect("terminated system thread retains transport until stopped drain");
                    outcome.provider_wait_suspended = true;
                    break;
                }
            }
            continue;
        } else if label == crate::driver_launch::FSD_SERVICE_KE_SET_EVENT_LABEL
            && ch.caps.kind == ReqKind::Irp
        {
            let previous = crate::driver_launch::service_hosted_driver_ke_set_event(
                ch, msg.m0, *reply_cap, msg.badge,
            );
            pump_reply_recv_into!(ch, *reply_cap, msg, 1, previous as u32 as u64);
            continue;
        } else if label == crate::driver_launch::FSD_SERVICE_KE_SET_TIMER_LABEL
            && ch.caps.kind == ReqKind::Irp
        {
            let previous = crate::driver_launch::service_hosted_driver_ke_set_timer(
                ch,
                msg.m0,
                msg.m1 as i64,
                msg.m2 as u32,
                msg.m3,
                *reply_cap,
                msg.badge,
            );
            pump_reply_recv_into!(ch, *reply_cap, msg, 1, previous as u64);
            continue;
        } else if label == crate::driver_launch::FSD_SERVICE_KE_CANCEL_TIMER_LABEL
            && ch.caps.kind == ReqKind::Irp
        {
            let previous = crate::driver_launch::service_hosted_driver_ke_cancel_timer(
                ch, msg.m0, *reply_cap, msg.badge,
            );
            pump_reply_recv_into!(ch, *reply_cap, msg, 1, previous as u64);
            continue;
        } else if label == crate::driver_launch::FSD_SERVICE_QUEUE_DPC_LABEL
            && ch.caps.kind == ReqKind::Irp
        {
            let (status, inserted, generation) =
                crate::driver_launch::service_hosted_driver_queue_dpc(
                    ch, msg.m0, msg.m1, msg.m2, msg.m3, msg.m4, *reply_cap,
                );
            msg = pump_reply_recv4_traced(
                ch, *reply_cap, 3, status as u32 as u64,
                inserted, generation, 0, None, false, Some((msg.m0, generation)), None,
            );
            continue;
        } else if label == crate::driver_launch::FSD_SERVICE_REMOVE_DPC_LABEL
            && ch.caps.kind == ReqKind::Irp
        {
            let (status, removed) = crate::driver_launch::service_hosted_driver_remove_dpc(
                ch, msg.m0, *reply_cap, msg.badge,
            );
            pump_reply_recv4_into!(ch, *reply_cap, msg, 2, status as u32 as u64, removed, 0, 0);
            continue;
        } else if label == crate::driver_launch::FSD_SERVICE_FLUSH_DPCS_LABEL
            && ch.caps.kind == ReqKind::Irp
        {
            let status = crate::driver_launch::service_hosted_driver_flush_dpcs(ch, *reply_cap);
            pump_reply_recv_into!(ch, *reply_cap, msg, 1, status as u32 as u64);
            continue;
        } else if label == crate::driver_launch::FSD_SERVICE_PULL_IRP_INPUT_LABEL
            && ch.caps.kind == ReqKind::Irp
        {
            let status = crate::driver_launch::service_hosted_irp_input_pull(
                ch, msg.m0, msg.m1, msg.m2, *reply_cap,
            );
            pump_reply_recv_into!(ch, *reply_cap, msg, 1, status as u32 as u64);
            continue;
        } else if label == crate::driver_launch::FSD_SERVICE_PULL_IRP_OUTPUT_LABEL
            && ch.caps.kind == ReqKind::Irp
        {
            let status = crate::driver_launch::service_hosted_irp_output_pull(
                ch, msg.m0, msg.m1, msg.m2, *reply_cap,
            );
            pump_reply_recv_into!(ch, *reply_cap, msg, 1, status as u32 as u64);
            continue;
        } else if label == crate::driver_launch::FSD_SERVICE_PUSH_IRP_OUTPUT_LABEL
            && ch.caps.kind == ReqKind::Irp
        {
            let status = crate::driver_launch::service_hosted_irp_output_push(
                ch, msg.m0, msg.m1, msg.m2, *reply_cap,
            );
            pump_reply_recv_into!(ch, *reply_cap, msg, 1, status as u32 as u64);
            continue;
        } else if label == crate::driver_launch::FSD_SERVICE_ROOT_PDO_PNP_LABEL
            && ch.caps.kind == ReqKind::Irp
        {
            let (status, kind) = crate::driver_launch::service_hosted_root_pdo_pnp(
                ch,
                msg.m0,
                msg.m1 as u8,
                *reply_cap,
            )
            .to_words();
            pump_reply_recv4_into!(
                ch,
                *reply_cap,
                msg,
                2,
                status,
                kind,
                0,
                0
            );
            continue;
        } else if label == crate::driver_launch::FSD_SERVICE_BUS_INTERFACE_LABEL
            && ch.caps.kind == ReqKind::Irp
        {
            let (status, value1, value2) = if msg.mi
                == ((crate::driver_launch::FSD_SERVICE_BUS_INTERFACE_LABEL << 12) | 4)
            {
                crate::driver_launch::hosted_bus_interface::service(
                    ch, *reply_cap, msg.badge, msg.m0, msg.m1, msg.m2, msg.m3,
                )
            } else {
                (STATUS_INVALID_PARAMETER_I32, 0, 0)
            };
            pump_reply_recv4_into!(ch, *reply_cap, msg, 3,
                status as u32 as u64, value1, value2, 0);
            continue;
        } else if label == crate::win32k_subsystem::W32_DEVICE_POINTER_LABEL
            && ch.caps.kind == ReqKind::Syscall
        {
            let (status, count) = if !shared_pump::authenticated_badge(ch, msg.badge)
                || msg.mi != ((crate::win32k_subsystem::W32_DEVICE_POINTER_LABEL << 12) | 2)
            {
                (0xc000_000du32 as i32, 0)
            } else {
                crate::driver_launch::win32k_device_pointers::service(ch, *reply_cap, msg.m0, msg.m1)
            };
            pump_reply_recv4_into!(ch, *reply_cap, msg, 2, status as u32 as u64, count, 0, 0);
            continue;
        } else if label == crate::win32k_subsystem::W32_DEVICE_PROPERTY_LABEL
            && ch.caps.kind == ReqKind::Syscall
        {
            let mut bytes = [0u8; crate::driver_launch::device_property::PROPERTY_CHUNK_BYTES];
            let (status, total, token, chunk) = if !shared_pump::authenticated_badge(ch, msg.badge)
                || msg.mi != ((crate::win32k_subsystem::W32_DEVICE_PROPERTY_LABEL << 12) | 4)
            {
                (0xc000_000du32 as i32, 0, 0, 0)
            } else {
                crate::driver_launch::win32k_device_properties::service(
                    ch, *reply_cap, msg.m0, msg.m1, msg.m2, msg.m3, &mut bytes,
                )
            };
            let words = (chunk as usize + 7) / 8;
            for word in 0..words {
                let mut value = [0u8; 8];
                let start = word * 8;
                let end = core::cmp::min(start + 8, chunk as usize);
                value[..end - start].copy_from_slice(&bytes[start..end]);
                core::ptr::write_volatile(
                    (crate::IPCBUF_VADDR + 8 + (4 + word as u64) * 8) as *mut u64,
                    u64::from_le_bytes(value),
                );
            }
            pump_reply_recv4_into!(
                ch, *reply_cap, msg, 4 + words,
                status as u32 as u64, total, token, chunk
            );
            continue;
        } else if label == crate::win32k_subsystem::W32_DEVICE_INTERFACES_LABEL
            && ch.caps.kind == ReqKind::Syscall
        {
            let mut bytes = [0u8; crate::driver_launch::device_property::PROPERTY_CHUNK_BYTES];
            let (status, total, token, chunk) = if !shared_pump::authenticated_badge(ch, msg.badge)
                || msg.mi != ((crate::win32k_subsystem::W32_DEVICE_INTERFACES_LABEL << 12) | 5)
            {
                (0xc000_000du32 as i32, 0, 0, 0)
            } else {
                let fifth = core::ptr::read_volatile(
                    (crate::IPCBUF_VADDR + 8 + 4 * 8) as *const u64,
                );
                crate::driver_launch::win32k_device_interfaces::service(
                    ch, *reply_cap, msg.m0, msg.m1, msg.m2, msg.m3, fifth, &mut bytes,
                )
            };
            let words = (chunk as usize + 7) / 8;
            for word in 0..words {
                let mut value = [0u8; 8];
                let start = word * 8;
                let end = core::cmp::min(start + 8, chunk as usize);
                value[..end - start].copy_from_slice(&bytes[start..end]);
                core::ptr::write_volatile(
                    (crate::IPCBUF_VADDR + 8 + (4 + word as u64) * 8) as *mut u64,
                    u64::from_le_bytes(value),
                );
            }
            pump_reply_recv4_into!(
                ch, *reply_cap, msg, 4 + words,
                status as u32 as u64, total, token, chunk
            );
            continue;
        } else if label == crate::driver_launch::FSD_SERVICE_FILE_LABEL
            && ch.caps.kind == ReqKind::Irp
        {
            let (status, value, granted_access, attributes) =
                if msg.mi != ((crate::driver_launch::FSD_SERVICE_FILE_LABEL << 12) | 4) {
                    (0xc000_000du32 as i32, 0, 0, 0)
                } else {
                    crate::driver_launch::service_hosted_file(
                        ch, msg.m0, msg.m1, msg.m2, msg.m3, *reply_cap,
                    )
                };
            pump_reply_recv4_into!(
                ch, *reply_cap, msg, 4, status as u32 as u64, value, granted_access, attributes
            );
            continue;
        } else if label == crate::driver_launch::FSD_SERVICE_DEVICE_LABEL
            && ch.caps.kind == ReqKind::Irp
        {
            static DEVICE_DEREFERENCE_TRACE: AtomicU64 = AtomicU64::new(0);
            let trace = msg.m0 == crate::driver_launch::HOSTED_DEVICE_OP_DEREFERENCE_POINTER
                && DEVICE_DEREFERENCE_TRACE.fetch_add(1, Ordering::Relaxed) < 16;
            if trace {
                crate::print_str(b"[device-dereference-request] reply="); crate::print_u64(*reply_cap);
                crate::print_str(b" info=0x"); crate::print_hex_u64(msg.mi);
                crate::print_str(b" object=0x"); crate::print_hex_u64(msg.m1);
                crate::print_str(b" arg2=0x"); crate::print_hex_u64(msg.m2);
                crate::print_str(b" arg3=0x"); crate::print_hex_u64(msg.m3);
                crate::print_str(b"\n");
            }
            let (status, required_len, transfer_token, chunk_len) =
                if msg.mi != ((crate::driver_launch::FSD_SERVICE_DEVICE_LABEL << 12) | 4) {
                    (0xc000_000du32 as i32, 0, 0, 0)
                } else {
                    crate::driver_launch::service_hosted_device(
                        ch, msg.m0, msg.m1, msg.m2, msg.m3, *reply_cap, msg.badge,
                    )
                };
            if msg.m0 == crate::driver_launch::HOSTED_DEVICE_OP_DEREFERENCE_POINTER
                && (trace || status != 0)
            {
                crate::print_str(b"[device-dereference-decision] reply="); crate::print_u64(*reply_cap);
                crate::print_str(b" info=0x"); crate::print_hex_u64(msg.mi);
                crate::print_str(b" object=0x"); crate::print_hex_u64(msg.m1);
                crate::print_str(b" arg2=0x"); crate::print_hex_u64(msg.m2);
                crate::print_str(b" arg3=0x"); crate::print_hex_u64(msg.m3);
                crate::print_str(b" status=0x"); crate::print_hex_u64(status as u32 as u64);
                crate::print_str(b" count=0x"); crate::print_hex_u64(required_len);
                crate::print_str(b" spare=0x"); crate::print_hex_u64(transfer_token);
                crate::print_str(b"/0x"); crate::print_hex_u64(chunk_len);
                crate::print_str(b" reply-info=0x4\n");
            }
            if msg.m0 == crate::driver_launch::HOSTED_DEVICE_OP_REPORT_POWER_STATE {
                crate::driver_launch::trace_report_rpc(
                    b"service-return", *reply_cap, msg.badge, status, required_len,
                );
                msg = pump_reply_recv4_traced(
                    ch, *reply_cap, 4, status as u32 as u64,
                    required_len, transfer_token, chunk_len, Some(msg.badge), false, None, None,
                );
            } else {
                pump_reply_recv4_into!(
                    ch, *reply_cap, msg, 4, status as u32 as u64,
                    required_len, transfer_token, chunk_len
                );
            }
            continue;
        } else if label == crate::driver_launch::FSD_SERVICE_KE_PULSE_EVENT_LABEL
            && ch.caps.kind == ReqKind::Irp
        {
            let previous = crate::driver_launch::service_hosted_driver_ke_pulse_event(
                ch, msg.m0, *reply_cap, msg.badge,
            );
            pump_reply_recv_into!(ch, *reply_cap, msg, 1, previous as u32 as u64);
            continue;
        } else if label == crate::driver_launch::FSD_SERVICE_KE_RELEASE_SEMAPHORE_LABEL
            && ch.caps.kind == ReqKind::Irp
        {
            let previous = crate::driver_launch::service_hosted_driver_ke_release_semaphore(
                ch,
                msg.m0,
                msg.m1 as u32 as i32,
                *reply_cap,
                msg.badge,
            );
            pump_reply_recv_into!(ch, *reply_cap, msg, 1, previous as u32 as u64);
            continue;
        } else if label == crate::driver_launch::FSD_SERVICE_KE_WAIT_SINGLE_LABEL
            && ch.caps.kind == ReqKind::Irp
        {
            match crate::driver_launch::service_hosted_driver_ke_wait_single(
                ch, msg.m0, msg.m1, msg.m2, msg.m3, msg.badge, *reply_cap,
            ) {
                crate::driver_launch::HostedDriverWaitServiceResult::Reply(status) => {
                    pump_reply_recv_into!(ch, *reply_cap, msg, 1, status as u32 as u64);
                }
                crate::driver_launch::HostedDriverWaitServiceResult::SharedParked { .. } => {
                    if shared_pump::service_wait_yields(ch) {
                        outcome.provider_wait_suspended = true;
                        break;
                    }
                    msg = pump_recv(ch, *reply_cap);
                }
            }
            continue;
        } else if label == crate::driver_launch::FSD_SERVICE_SPIN_WAIT_LABEL
            && ch.caps.kind == ReqKind::Irp
        {
            let result = if (1..=3).contains(&msg.m0)
                && msg.mi == ((crate::driver_launch::FSD_SERVICE_SPIN_WAIT_LABEL << 12) | 3)
            {
                crate::driver_launch::service_hosted_driver_spin_wait(
                    ch, msg.m0, msg.m1, msg.m2, msg.badge, *reply_cap,
                )
            } else {
                crate::driver_launch::HostedDriverWaitServiceResult::Reply(STATUS_INVALID_PARAMETER_I32)
            };
            match result {
                crate::driver_launch::HostedDriverWaitServiceResult::Reply(status) => {
                    pump_reply_recv_into!(ch, *reply_cap, msg, 1, status as u32 as u64);
                }
                crate::driver_launch::HostedDriverWaitServiceResult::SharedParked { .. } => {
                    if shared_pump::service_wait_yields(ch) {
                        outcome.provider_wait_suspended = true;
                        break;
                    }
                    msg = pump_recv(ch, *reply_cap);
                }
            }
            continue;
        } else if label == crate::driver_launch::FSD_SERVICE_GUARDED_MUTEX_LABEL
            && ch.caps.kind == ReqKind::Irp
        {
            let operation = msg.m0;
            let valid = (1..=3).contains(&operation)
                && msg.mi == ((crate::driver_launch::FSD_SERVICE_GUARDED_MUTEX_LABEL << 12) | 2);
            let result = if valid {
                crate::driver_launch::service_hosted_driver_guarded_mutex(
                    ch, operation, msg.m1, msg.badge, *reply_cap,
                )
            } else {
                crate::driver_launch::HostedDriverWaitServiceResult::Reply(STATUS_INVALID_PARAMETER_I32)
            };
            match result {
                crate::driver_launch::HostedDriverWaitServiceResult::Reply(status) => {
                    pump_reply_recv_into!(ch, *reply_cap, msg, 1, status as u32 as u64);
                }
                crate::driver_launch::HostedDriverWaitServiceResult::SharedParked { .. } => {
                    if shared_pump::service_wait_yields(ch) {
                        outcome.provider_wait_suspended = true;
                        break;
                    }
                    msg = pump_recv(ch, *reply_cap);
                }
            }
            continue;
        } else if label == crate::driver_launch::FSD_SERVICE_KE_WAIT_MULTIPLE_LABEL
            && ch.caps.kind == ReqKind::Irp
        {
            match crate::driver_launch::service_hosted_driver_ke_wait_multiple(
                ch,
                msg.m0,
                msg.m1 as u32,
                msg.m2,
                msg.m3,
                msg.badge,
                *reply_cap,
            ) {
                crate::driver_launch::HostedDriverWaitServiceResult::Reply(status) => {
                    pump_reply_recv_into!(ch, *reply_cap, msg, 1, status as u32 as u64);
                }
                crate::driver_launch::HostedDriverWaitServiceResult::SharedParked { .. } => {
                    if shared_pump::service_wait_yields(ch) {
                        outcome.provider_wait_suspended = true;
                        break;
                    }
                    msg = pump_recv(ch, *reply_cap);
                }
            }
            continue;
        } else if matches!(
            label,
            nt_unwind::seh_transport::RAISE_LABEL
                | nt_unwind::seh_transport::PREPARE_LABEL
                | nt_unwind::seh_transport::HANDLER_RESULT_LABEL
                | nt_unwind::seh_transport::UNWIND_REQUEST_LABEL
                | nt_unwind::seh_transport::BEGIN_UNWIND_LABEL
                | nt_unwind::seh_transport::FAULT_BEGIN_LABEL
        )
            && (ch.caps.kind == ReqKind::Irp
                || (ch.caps.kind == ReqKind::Syscall
                    && crate::win32k_seh_image::linkage(ch, *reply_cap).is_some()))
        {
            let call = nt_unwind::seh_transport::SehCall::parse(
                msg.mi,
                [msg.m0, msg.m1, msg.m2, msg.m3],
            );
            let Some(command) = call.and_then(|call| seh.call(ch, *reply_cap, msg.badge, call))
            else {
                crate::print_str(b"[fsd-seh] physical handler exchange refused\n");
                outcome.wall(msg);
                break;
            };
            let (info, words) = command.encode();
            msg = pump_reply_recv_retained_seh(ch, *reply_cap, info, words);
            continue;
        } else if label == crate::driver_launch::FSD_SERVICE_CREATE_SUBJECT_LABEL
            && ch.caps.kind == ReqKind::Irp
        {
            let (status, ticket, generation) = if msg.mi
                == ((crate::driver_launch::FSD_SERVICE_CREATE_SUBJECT_LABEL << 12) | 2)
                && msg.m2 == 0
                && msg.m3 == 0
            {
                unsafe {
                    crate::driver_launch::service_hosted_create_subject_registration(
                        ch, *reply_cap, msg.badge, msg.m0, msg.m1,
                    )
                }
            } else {
                (STATUS_INVALID_PARAMETER_I32, 0, 0)
            };
            pump_reply_recv4_into!(ch, *reply_cap, msg, 3,
                status as u32 as u64, ticket, generation, 0);
            continue;
        } else if label == crate::driver_launch::FSD_SERVICE_PRIMARY_TOKEN_LABEL
            && ch.caps.kind == ReqKind::Irp
        {
            let (status, value) = if msg.mi
                == ((crate::driver_launch::FSD_SERVICE_PRIMARY_TOKEN_LABEL << 12) | 2)
                && msg.m2 == 0
                && msg.m3 == 0
            {
                crate::driver_launch::service_hosted_primary_token(
                    ch, *reply_cap, msg.badge, msg.m0, msg.m1,
                )
            } else {
                (STATUS_INVALID_PARAMETER_I32, 0)
            };
            pump_reply_recv4_into!(ch, *reply_cap, msg, 2,
                status as u32 as u64, value, 0, 0);
            continue;
        } else if label == crate::driver_launch::FSD_SERVICE_OBJECT_SECURITY_LABEL
            && ch.caps.kind == ReqKind::Irp
        {
            let (status, granted, length) = if msg.mi
                == ((crate::driver_launch::FSD_SERVICE_OBJECT_SECURITY_LABEL << 12) | 2)
                && msg.m2 == 0
                && msg.m3 == 0
            {
                unsafe {
                    crate::driver_launch::service_hosted_object_security(
                        ch, *reply_cap, msg.badge, msg.m0, msg.m1,
                    )
                }
            } else {
                (STATUS_INVALID_PARAMETER_I32, 0, 0)
            };
            pump_reply_recv4_into!(ch, *reply_cap, msg, 4,
                status as u32 as u64, u64::from(granted), length, 0);
            continue;
        } else if label == crate::driver_launch::FSD_SERVICE_CLIENT_SECURITY_LABEL
            && ch.caps.kind == ReqKind::Irp
        {
            let (status, result, detail) = if msg.mi
                == ((crate::driver_launch::FSD_SERVICE_CLIENT_SECURITY_LABEL << 12) | 4)
                && msg.m3 == 0
            {
                crate::driver_launch::service_hosted_client_security(
                    ch, *reply_cap, msg.badge, msg.m0, msg.m1, msg.m2,
                )
            } else {
                (STATUS_INVALID_PARAMETER_I32, 0, 0)
            };
            pump_reply_recv4_into!(ch, *reply_cap, msg, 4,
                status as u32 as u64, result, detail, 0);
            continue;
        } else if label == crate::driver_launch::FSD_SERVICE_TOKEN_QUERY_LABEL
            && ch.caps.kind == ReqKind::Irp
        {
            let (status, value) = if msg.mi
                == ((crate::driver_launch::FSD_SERVICE_TOKEN_QUERY_LABEL << 12) | 2)
                && msg.m2 == 0
                && msg.m3 == 0
            {
                crate::driver_launch::service_hosted_token_query(
                    ch, *reply_cap, msg.badge, msg.m0, msg.m1,
                )
            } else {
                (STATUS_INVALID_PARAMETER_I32, 0)
            };
            pump_reply_recv4_into!(ch, *reply_cap, msg, 2,
                status as u32 as u64, value, 0, 0);
            continue;
        } else if label == crate::driver_launch::FSD_SERVICE_SOURCE_IRP_LABEL
            && ch.caps.kind == ReqKind::Irp
        {
            let (status, ticket, generation) = if msg.mi
                == ((crate::driver_launch::FSD_SERVICE_SOURCE_IRP_LABEL << 12) | 4)
            {
                unsafe {
                    crate::driver_launch::service_hosted_source_irp_lifetime(
                        ch, msg.m0, msg.m1, msg.m2, msg.m3, msg.badge, *reply_cap,
                    )
                }
            } else {
                (STATUS_INVALID_PARAMETER_I32, 0, 0)
            };
            pump_reply_recv4_into!(ch, *reply_cap, msg, 3,
                status as u32 as u64, ticket, generation, 0);
            continue;
        } else if label == crate::driver_launch::FSD_SERVICE_IO_CREATE_FILE_LABEL
            && ch.caps.kind == ReqKind::Irp
        {
            let reply = if msg.m2 == 0 && msg.m3 == 0 {
                crate::driver_launch::service_hosted_driver_io_create_file(
                    ch, msg.m0, msg.m1, *reply_cap,
                )
            } else {
                Some(nt_io_manager::io_create_file_reply::IoCreateFileReply::Rejected {
                    status: STATUS_INVALID_PARAMETER_I32 as u32,
                })
            };
            if let Some(reply) = reply {
                let [status, iosb_status, information, handle] = reply.words()
                    .expect("provider CREATE service reply");
                pump_reply_recv4_into!(ch, *reply_cap, msg, 4,
                    status, iosb_status, information, handle);
            } else if shared_pump::service_wait_yields(ch) {
                outcome.provider_wait_suspended = true;
                break;
            } else {
                msg = pump_recv(ch, *reply_cap);
            }
            continue;
        } else if (label == crate::driver_launch::FSD_SERVICE_QUERY_PATH_FORWARD_LABEL
            || label == crate::driver_launch::FSD_SERVICE_BUFFERED_CONTROL_FORWARD_LABEL
            || label == crate::driver_launch::FSD_SERVICE_DEVICE_READ_FORWARD_LABEL
            || label == crate::driver_launch::FSD_SERVICE_INTERNAL_CONTROL_FORWARD_LABEL
            || label == crate::driver_launch::FSD_SERVICE_SCSI_FORWARD_LABEL
            || label == crate::driver_launch::FSD_SERVICE_WRITE_FORWARD_LABEL
            || label == crate::driver_launch::FSD_SERVICE_READ_FORWARD_LABEL
            || label == crate::driver_launch::FSD_SERVICE_FLUSH_FORWARD_LABEL
            || label == crate::driver_launch::FSD_SERVICE_TDI_FORWARD_LABEL
            || label == crate::driver_launch::FSD_SERVICE_QUERY_INFORMATION_FORWARD_LABEL
            || label == crate::driver_launch::FSD_SERVICE_LOWER_PNP_FORWARD_LABEL
            || label == crate::driver_launch::FSD_SERVICE_LOWER_CONTROL_FORWARD_LABEL
            || label == crate::driver_launch::FSD_SERVICE_LOWER_FILE_FORWARD_LABEL
            || label == crate::driver_launch::FSD_SERVICE_CONNECT_FORWARD_LABEL
            || label == crate::driver_launch::FSD_SERVICE_HOOK_FORWARD_LABEL)
            && ch.caps.kind == ReqKind::Irp
        {
            let reply = if msg.mi
                == ((label << 12) | 4)
                && (msg.m3 == 0
                    || label == crate::driver_launch::FSD_SERVICE_LOWER_CONTROL_FORWARD_LABEL)
            {
                unsafe {
                    if label == crate::driver_launch::FSD_SERVICE_QUERY_PATH_FORWARD_LABEL {
                        crate::driver_launch::service_hosted_query_path_forward(
                            ch, *reply_cap, msg.badge, msg.m0, msg.m1, msg.m2,
                        )
                    } else if label == crate::driver_launch::FSD_SERVICE_BUFFERED_CONTROL_FORWARD_LABEL {
                        crate::driver_launch::service_hosted_buffered_control_forward(
                            ch, *reply_cap, msg.badge, msg.m0, msg.m1, msg.m2,
                        )
                    } else if label == crate::driver_launch::FSD_SERVICE_DEVICE_READ_FORWARD_LABEL {
                        crate::driver_launch::service_hosted_device_read_forward(
                            ch, *reply_cap, msg.badge, msg.m0, msg.m1, msg.m2,
                        )
                    } else if label == crate::driver_launch::FSD_SERVICE_INTERNAL_CONTROL_FORWARD_LABEL {
                        crate::driver_launch::service_hosted_internal_control_forward(
                            ch, *reply_cap, msg.badge, msg.m0, msg.m1, msg.m2,
                        )
                    } else if label == crate::driver_launch::FSD_SERVICE_SCSI_FORWARD_LABEL {
                        crate::driver_launch::service_hosted_scsi_forward(
                            ch, *reply_cap, msg.badge, msg.m0, msg.m1, msg.m2,
                        )
                    } else if label == crate::driver_launch::FSD_SERVICE_WRITE_FORWARD_LABEL {
                        crate::driver_launch::service_hosted_write_forward(
                            ch, *reply_cap, msg.badge, msg.m0, msg.m1, msg.m2,
                        )
                    } else if label == crate::driver_launch::FSD_SERVICE_TDI_FORWARD_LABEL {
                        crate::driver_launch::service_hosted_tdi_forward(
                            ch, *reply_cap, msg.badge, msg.m0, msg.m1, msg.m2,
                        )
                    } else if label == crate::driver_launch::FSD_SERVICE_FLUSH_FORWARD_LABEL {
                        crate::driver_launch::service_hosted_flush_forward(
                            ch, *reply_cap, msg.badge, msg.m0, msg.m1, msg.m2,
                        )
                    } else if label == crate::driver_launch::FSD_SERVICE_QUERY_INFORMATION_FORWARD_LABEL {
                        crate::driver_launch::service_hosted_query_information_forward(
                            ch, *reply_cap, msg.badge, msg.m0, msg.m1, msg.m2,
                        )
                    } else if label == crate::driver_launch::FSD_SERVICE_LOWER_PNP_FORWARD_LABEL {
                        crate::driver_launch::service_hosted_lower_pnp_forward(
                            ch, *reply_cap, msg.badge, msg.m0, msg.m1, msg.m2,
                        )
                    } else if label == crate::driver_launch::FSD_SERVICE_LOWER_CONTROL_FORWARD_LABEL {
                        crate::driver_launch::service_hosted_lower_control_forward(
                            ch, *reply_cap, msg.badge, msg.m0, msg.m1, msg.m2, msg.m3,
                        )
                    } else if label == crate::driver_launch::FSD_SERVICE_LOWER_FILE_FORWARD_LABEL {
                        crate::driver_launch::service_hosted_lower_file_forward(
                            ch, *reply_cap, msg.badge, msg.m0, msg.m1, msg.m2,
                        )
                    } else if label == crate::driver_launch::FSD_SERVICE_CONNECT_FORWARD_LABEL {
                        crate::driver_launch::service_hosted_connect_forward(
                            ch, *reply_cap, msg.badge, msg.m0, msg.m1, msg.m2,
                        )
                    } else if label == crate::driver_launch::FSD_SERVICE_HOOK_FORWARD_LABEL {
                        crate::driver_launch::service_hosted_hook_forward(
                            ch, *reply_cap, msg.badge, msg.m0, msg.m1, msg.m2,
                        )
                    } else {
                        crate::driver_launch::service_hosted_read_forward(
                            ch, *reply_cap, msg.badge, msg.m0, msg.m1, msg.m2,
                        )
                    }
                }
            } else {
                Some((STATUS_INVALID_PARAMETER_I32, false))
            };
            if let Some((status, accepted)) = reply {
                if label == crate::driver_launch::FSD_SERVICE_LOWER_PNP_FORWARD_LABEL
                    && msg.m0 == 3
                {
                    // The native FILTER caller reads m2 as its ACK token. An
                    // inline accepted-PDO proof has no token; overwrite m2 rather
                    // than preserving the incoming raw IRP argument.
                    pump_reply_recv4_into!(ch, *reply_cap, msg, 3,
                        status as u32 as u64, u64::from(accepted), 0, 0);
                } else {
                    pump_reply_recv4_into!(ch, *reply_cap, msg, 2,
                        status as u32 as u64, u64::from(accepted), 0, 0);
                }
            } else {
                let yields = shared_pump::service_wait_yields(ch);
                if yields {
                    outcome.provider_wait_suspended = true;
                    break;
                }
                msg = pump_recv(ch, *reply_cap);
            }
            continue;
        } else if label == crate::driver_launch::FSD_SERVICE_ZW_FS_CONTROL_FILE_LABEL
            && ch.caps.kind == ReqKind::Irp
        {
            let status = if msg.mi
                == ((crate::driver_launch::FSD_SERVICE_ZW_FS_CONTROL_FILE_LABEL << 12) | 4)
                && msg.m3 == 0
            {
                unsafe {
                    crate::driver_launch::service_hosted_driver_zw_fs_control_file(
                        ch, msg.m0, msg.m1, msg.m2, *reply_cap,
                    )
                }
            } else {
                Some(STATUS_INVALID_PARAMETER_I32)
            };
            if let Some(status) = status {
                pump_reply_recv4_into!(ch, *reply_cap, msg, 1,
                    status as u32 as u64, 0, 0, 0);
            } else if shared_pump::service_wait_yields(ch) {
                outcome.provider_wait_suspended = true;
                break;
            } else {
                msg = pump_recv(ch, *reply_cap);
            }
            continue;
        } else if label == crate::driver_launch::FSD_SERVICE_ZW_WRITE_FILE_LABEL
            && ch.caps.kind == ReqKind::Irp
        {
            let status = if msg.mi
                == ((crate::driver_launch::FSD_SERVICE_ZW_WRITE_FILE_LABEL << 12) | 4)
                && msg.m3 == 0
            {
                unsafe {
                    crate::driver_launch::service_hosted_driver_zw_write_file(
                        ch, msg.m0, msg.m1, msg.m2, *reply_cap,
                    )
                }
            } else {
                Some(STATUS_INVALID_PARAMETER_I32)
            };
            if let Some(status) = status {
                pump_reply_recv4_into!(ch, *reply_cap, msg, 1,
                    status as u32 as u64, 0, 0, 0);
            } else if shared_pump::service_wait_yields(ch) {
                outcome.provider_wait_suspended = true;
                break;
            } else {
                msg = pump_recv(ch, *reply_cap);
            }
            continue;
        } else if label == crate::driver_launch::FSD_SERVICE_ZW_READ_QUERY_FILE_LABEL
            && ch.caps.kind == ReqKind::Irp
        {
            let status = if msg.mi
                == ((crate::driver_launch::FSD_SERVICE_ZW_READ_QUERY_FILE_LABEL << 12) | 4)
                && msg.m3 == 0
            {
                unsafe {
                    crate::driver_launch::service_hosted_driver_zw_read_query_file(
                        ch, msg.m0, msg.m1, msg.m2, *reply_cap,
                    )
                }
            } else {
                Some(STATUS_INVALID_PARAMETER_I32)
            };
            if let Some(status) = status {
                pump_reply_recv4_into!(ch, *reply_cap, msg, 1,
                    status as u32 as u64, 0, 0, 0);
            } else if shared_pump::service_wait_yields(ch) {
                outcome.provider_wait_suspended = true;
                break;
            } else {
                msg = pump_recv(ch, *reply_cap);
            }
            continue;
        } else if label == crate::driver_launch::FSD_SERVICE_ZW_WAIT_FILE_LABEL
            && ch.caps.kind == ReqKind::Irp
        {
            let status = if msg.mi
                == ((crate::driver_launch::FSD_SERVICE_ZW_WAIT_FILE_LABEL << 12) | 4)
                && msg.m3 == 0
            {
                unsafe {
                    crate::driver_launch::service_hosted_driver_zw_wait_file(
                        ch, msg.m0, msg.m1, msg.m2, *reply_cap,
                    )
                }
            } else {
                Some(STATUS_INVALID_PARAMETER_I32)
            };
            if let Some(status) = status {
                pump_reply_recv4_into!(ch, *reply_cap, msg, 1,
                    status as u32 as u64, 0, 0, 0);
            } else if shared_pump::service_wait_yields(ch) {
                outcome.provider_wait_suspended = true;
                break;
            } else {
                msg = pump_recv(ch, *reply_cap);
            }
            continue;
        } else if label == crate::driver_launch::FSD_SERVICE_ZW_LOAD_DRIVER_LABEL
            && ch.caps.kind == ReqKind::Irp
        {
            let status = if msg.mi
                == ((crate::driver_launch::FSD_SERVICE_ZW_LOAD_DRIVER_LABEL << 12) | 1)
            {
                unsafe {
                    crate::driver_launch::service_hosted_driver_zw_load_driver(
                        ch, msg.m0, msg.badge, *reply_cap,
                    )
                }
            } else {
                Some(STATUS_INVALID_PARAMETER_I32)
            };
            let Some(status) = status else {
                outcome.provider_wait_suspended = true;
                break;
            };
            pump_reply_recv4_into!(ch, *reply_cap, msg, 1, status as u32 as u64, 0, 0, 0);
            continue;
        } else if label == crate::driver_launch::FSD_SERVICE_ZW_UNLOAD_DRIVER_LABEL
            && ch.caps.kind == ReqKind::Irp
        {
            let status = if msg.mi
                == ((crate::driver_launch::FSD_SERVICE_ZW_UNLOAD_DRIVER_LABEL << 12) | 1)
            {
                unsafe {
                    crate::driver_launch::service_hosted_driver_zw_unload_driver(
                        ch, msg.m0, msg.badge, *reply_cap,
                    )
                }
            } else {
                Some(STATUS_INVALID_PARAMETER_I32)
            };
            let Some(status) = status else {
                outcome.provider_wait_suspended = true;
                break;
            };
            pump_reply_recv4_into!(ch, *reply_cap, msg, 1, status as u32 as u64, 0, 0, 0);
            continue;
        } else if label == crate::driver_launch::FSD_SERVICE_REGISTRY_LABEL
            && ch.caps.kind == ReqKind::Irp
        {
            let registry = crate::driver_launch::service_hosted_driver_registry(
                ch, msg.m0, msg.m1, msg.m2, msg.m3, msg.badge, *reply_cap,
            );
            match registry {
                crate::registry_mutation_work::ProviderRegistryResult::Ready((status, out1, out2)) => {
                    pump_reply_recv4_into!(ch, *reply_cap, msg, 4, status as u32 as u64, out1, out2, 0);
                }
                crate::registry_mutation_work::ProviderRegistryResult::Deferred => {
                    if shared_pump::service_wait_yields(ch) {
                        outcome.provider_wait_suspended = true;
                        break;
                    }
                    msg = pump_recv(ch, *reply_cap);
                }
            }
            continue;
        } else if label == crate::driver_launch::FSD_SERVICE_PROVIDER_EXPORT_LABEL
            && ch.caps.kind == ReqKind::Irp
        {
            let result = crate::driver_launch::service_hosted_provider_export(
                ch, msg.m0, msg.m1, msg.m2,
            );
            if let Some(result) = result {
                pump_reply_recv_into!(ch, *reply_cap, msg, 1, result);
            } else {
                // A physical park or tail registration retained the exact Reply. Sending a
                // synthetic PENDING or receiving on this held lane would lose that owner.
                outcome.provider_wait_suspended = true;
                break;
            }
            continue;
        } else if label == crate::driver_launch::FSD_SERVICE_PROVIDER_CALLBACK_LABEL
            && ch.caps.kind == ReqKind::Irp
        {
            let result = crate::driver_launch::service_hosted_provider_callback(
                ch, *reply_cap, msg.m0, msg.m1,
            );
            let Some(result) = result else {
                outcome.provider_wait_suspended = true;
                break;
            };
            pump_reply_recv_into!(ch, *reply_cap, msg, 1, result);
            continue;
        } else if label == 6 {
            outcome.accounting.record_fault();
            let win32k_seh_linked = ch.caps.kind == ReqKind::Syscall
                && crate::win32k_seh_image::linkage(ch, *reply_cap).is_some();
            if ch.caps.kind == ReqKind::Syscall && !win32k_seh_linked {
                trace_win32k_root_probe_fault(
                    ch, *reply_cap, msg.badge, msg.m0, msg.m1, b"linkage-refused", 0,
                );
            }
            if win32k_seh_linked
                && ch.caps.client_attach
                && pump_client_view_write(ch, msg.m1, msg.m3)
            {
                outcome.accounting.record_demand();
                pump_reply_recv_into!(ch, *reply_cap, msg, 0, 0);
                continue;
            }
            let driver_access = driver_client_fault::service(ch, msg.m1, msg.m3);
            if driver_access == Some(Ok(())) {
                pump_reply_recv_into!(ch, *reply_cap, msg, 0, 0);
                continue;
            }
            let native_fault = (ch.caps.kind == ReqKind::Irp
                || win32k_seh_linked)
                && (msg.m3 & 1 != 0
                    || msg.m1 < 0x10000
                    || msg.m1 >= 0x0000_8000_0000_0000
                    || (ch.image_frames != 0
                        && msg.m1 >= ch.code_va
                        && msg.m1 < ch.code_va + ch.image_frames * 0x1000)
                    || (msg.m1 >= crate::win32k_seh_image::IMAGE_VA
                        && msg.m1 < crate::win32k_seh_image::IMAGE_VA
                            + crate::win32k_seh_image::MAX_FRAMES as u64 * 0x1000));
            let cpu_fault = if let Some(Err(fault)) = driver_access {
                Some(fault)
            } else if native_fault {
                Some(hosted_seh_pump::CpuFault::Exception)
            } else if win32k_seh_linked && ch.caps.client_attach {
                match crate::service_sec_image::pagefile_work::provider_fault(
                    ch.client_pi, ch.client_generation, msg.m1 & !0xfff,
                ) {
                    None => None,
                    Some(Ok(())) => Some(hosted_seh_pump::CpuFault::PageAway),
                    Some(Err(status)) => Some(hosted_seh_pump::CpuFault::PageFailed(status)),
                }
            } else {
                None
            };
            if let Some(fault) = cpu_fault {
                if !seh.begin_cpu_fault(
                    ch, *reply_cap, msg.badge, label,
                    [msg.m0, msg.m1, msg.m2, msg.m3, msg.m4],
                    fault,
                ) {
                    outcome.wall(msg);
                    break;
                }
                msg = pump_reply_recv_retained_cpu_fault(ch, *reply_cap);
                continue;
            }
            if !pump_service_vm_fault(
                ch,
                label,
                msg.m0,
                msg.m1,
                msg.m3,
                outcome.accounting.faults(),
                outcome.accounting.demand(),
            ) {
                let refusal = if win32k_seh_linked && ch.caps.client_attach {
                    pump_client_view_refusal(ch, msg.m1, msg.m3)
                } else {
                    None
                };
                if refusal != Some(Ok(())) {
                    if refusal.and_then(Result::err).is_some_and(|fault| {
                        seh.begin_cpu_fault(
                            ch, *reply_cap, msg.badge, label,
                            [msg.m0, msg.m1, msg.m2, msg.m3, msg.m4],
                            fault,
                        )
                    }) {
                        msg = pump_reply_recv_retained_cpu_fault(ch, *reply_cap);
                        continue;
                    }
                    outcome.wall(msg);
                    break;
                }
            }
            outcome.accounting.record_demand();
            // Acknowledge the serviced fault before receiving again. The outer client's Reply
            // remains untouched; an uncertain fault reply stops this pump without another receive.
            pump_reply_recv_into!(ch, *reply_cap, msg, 0, 0);
            continue;
        } else if label == 3 && ch.caps.io_port_faults {
            if (ch.caps.kind == ReqKind::Irp
                || (ch.caps.kind == ReqKind::Syscall
                    && crate::win32k_seh_image::linkage(ch, *reply_cap).is_some()))
                && seh.begin_cpu_fault(
                    ch, *reply_cap, msg.badge, label,
                    [msg.m0, msg.m1, msg.m2, msg.m3, msg.m4],
                    hosted_seh_pump::CpuFault::Exception,
                )
            {
                msg = pump_reply_recv_retained_cpu_fault(ch, *reply_cap);
                continue;
            }
            outcome.wall(msg);
            break;
        } else if label == 3 && ch.caps.kind == ReqKind::Irp {
            if seh.begin_cpu_fault(
                ch, *reply_cap, msg.badge, label,
                [msg.m0, msg.m1, msg.m2, msg.m3, msg.m4],
                hosted_seh_pump::CpuFault::Exception,
            ) {
                msg = pump_reply_recv_retained_cpu_fault(ch, *reply_cap);
                continue;
            }
            outcome.wall(msg);
            break;
        } else if label == 3 && ch.caps.assert_skip {
            // ── win32k checked-build int-0x2c ASSERT-SKIP (relocated VERBATIM). Verify CD 2C via the
            // executive's RW view of win32k's image at the same VA, then resume at IP+2 (release-build
            // semantics). Bounded by W32_ASSERT_SKIP_BOUND (a looping assert still walls).
            // Gated on `caps.assert_skip` (win32k only) — NOT on `reply_cap != 0`, which is now
            // mandatory on every channel and would silently widen this arm to the FSD (risk R10).
            let code_va = core::ptr::read_volatile(core::ptr::addr_of!(ch.code_va));
            let image_frames = core::ptr::read_volatile(core::ptr::addr_of!(ch.image_frames));
            let in_win32k = msg.m0 >= code_va && msg.m0 < code_va + image_frames * 0x1000;
            let is_int2c = in_win32k
                && core::ptr::read_volatile(msg.m0 as *const u8) == 0xCD
                && core::ptr::read_volatile((msg.m0 + 1) as *const u8) == 0x2C;
            if is_int2c && outcome.accounting.assert_skips() < W32_ASSERT_SKIP_BOUND {
                if crate::DEBUG_TRACE && crate::W32_ASSERT_LOG.fetch_add(1, Ordering::Relaxed) < 40
                {
                    crate::print_str(b"[w32disp] skip int 0x2c assert @ RVA 0x");
                    crate::print_hex(msg.m0.wrapping_sub(code_va) as u32);
                    crate::print_str(b"\n");
                }
                outcome.accounting.record_assert_skip();
                // UserException(3) reply: len 1, MR0 = the resume FaultIP (past `CD 2C`). This is
                // the ONLY non-zero-length reply the component pump ever emits (risk R4).
                pump_reply_recv_into!(ch, *reply_cap, msg, 1, msg.m0 + 2);
                continue;
            }
            // An actual win32k kernel exception takes the same retained SEH transport as hosted
            // IRP drivers; the checked-build assertion above is the only instruction skip.
            if crate::win32k_seh_image::linkage(ch, *reply_cap).is_some()
                && seh.begin_cpu_fault(
                    ch, *reply_cap, msg.badge, label,
                    [msg.m0, msg.m1, msg.m2, msg.m3, msg.m4],
                    hosted_seh_pump::CpuFault::Exception,
                )
            {
                msg = pump_reply_recv_retained_cpu_fault(ch, *reply_cap);
                continue;
            }
            if ch.caps.client_attach {
                win32k_wall_diag(ch, label, msg.m0, msg.m1, msg.m2, msg.m3);
                crate::win32k_glue::win32k_dispatch_backtrace();
            }
            outcome.wall(msg);
            break;
        } else {
            // Any other fault — a real wall inside the handler.
            if ch.caps.client_attach {
                win32k_wall_diag(ch, label, msg.m0, msg.m1, msg.m2, msg.m3);
                crate::win32k_glue::win32k_dispatch_backtrace();
            }
            outcome.wall(msg);
            break;
        }
    }
    outcome
}

#[inline(never)]
unsafe fn pump_service_user_callback(
    ch: &PumpChannel,
) -> Option<crate::win32k_glue::UserCallbackDisposition> {
    if crate::steady_trace::admit(crate::steady_trace::Stream::CallbackPumpStage, &[b"enter"]) {
        print_str(b"[callback-pump-stage] enter\n");
    }
    let lane =
        crate::win32k_glue::win32k_physical_lane_for_channel(ch.tcb, ch.fault_ep, ch.reply_cap)?;
    let outcome = crate::win32k_glue::service_user_callback(lane);
    let disposition: u64 = match outcome {
        Some(crate::win32k_glue::UserCallbackDisposition::SuspendComponent) => 1,
        Some(crate::win32k_glue::UserCallbackDisposition::ReplyImmediately) => 2,
        None => 0,
    };
    // No disposition is a failure and always prints.
    if disposition == 0
        || crate::steady_trace::admit(crate::steady_trace::Stream::CallbackPumpStage, &[b"return", &disposition.to_le_bytes()])
    {
        print_str(b"[callback-pump-stage] return disposition=");
        print_u64(disposition);
        print_str(b"\n");
    }
    outcome
}

#[inline(never)]
unsafe fn pump_service_lpc_request() -> i32 {
    crate::win32k_subsystem::service_lpc_request()
}

#[inline(never)]
pub(crate) unsafe fn pump_service_vm_fault(
    ch: &PumpChannel,
    label: u64,
    ip: u64,
    addr: u64,
    fsr: u64,
    faults: u64,
    demand: u64,
) -> bool {
    if let Some(mapped) = crate::driver_launch::hosted_component_mmio_fault::service_fault(ch, addr, fsr) {
        return mapped;
    }
    if let Some(mapped) = crate::component_heap::service_fault(ch, addr, fsr) { return mapped; }
    if let Some(mapped) = crate::win32k_subsystem::large_pool::service_fault(ch, addr, fsr) {
        return mapped;
    }
    if let Some(mapped) = crate::win32k_session_views::service_fault(addr, fsr) {
        return mapped;
    }
    if crate::win32k_subsystem::is_reserved_win32k_video_aperture(addr) { return false; }
    // Ps storage is never generic demand-zero memory or an attached-client mapping. The
    // canonical owner must authenticate an exact provider alias before this branch can map it.
    if crate::ps_object_backing::contains_address(addr) {
        return false;
    }
    if pump_addr_in_root_image(addr) {
        return pump_map_root_image_page(ch, ip, addr, fsr, demand);
    }
    let in_image =
        ch.image_frames != 0 && addr >= ch.code_va && addr < ch.code_va + ch.image_frames * 0x1000;
    if ch.caps.client_attach {
        pump_service_win32k_fault(ch, ip, addr, fsr, in_image, demand)
    } else {
        pump_service_generic_fault(ch, label, ip, addr, in_image, faults, demand)
    }
}

#[inline]
fn pump_addr_in_root_image(addr: u64) -> bool {
    let image_frames = crate::IMAGE_FRAMES_COUNT.load(Ordering::Relaxed);
    image_frames != 0
        && addr >= crate::IMAGE_BASE
        && addr < crate::IMAGE_BASE + image_frames * 0x1000
}

#[inline(never)]
unsafe fn pump_map_root_image_page(
    ch: &PumpChannel,
    ip: u64,
    addr: u64,
    fsr: u64,
    demand: u64,
) -> bool {
    let page = addr & !0xFFF;
    let image_start = crate::IMAGE_FRAMES_START.load(Ordering::Relaxed);
    let image_frames = crate::IMAGE_FRAMES_COUNT.load(Ordering::Relaxed);
    if image_start == 0 || image_frames == 0 || page < crate::IMAGE_BASE {
        return false;
    }
    let index = (page - crate::IMAGE_BASE) / 0x1000;
    if index >= image_frames || ch.root_image_map_owner == 0 {
        return false;
    }
    let rights = if ch.root_image_rights == 0 {
        crate::RO_NX
    } else {
        ch.root_image_rights
    };
    let (cap, copy_error) = crate::copy_cap_r(image_start + index);
    if copy_error != 0 {
        crate::print_str(b"[component-image-fault] copy failed index=");
        crate::print_u64(index);
        crate::print_str(b" source=0x");
        crate::print_hex((image_start + index) as u32);
        crate::print_str(b" error=");
        crate::print_u64(copy_error);
        crate::print_str(b"\n");
        return false;
    }
    if !component_map_cap_bank_tag(ch.root_image_map_owner, cap) {
        crate::print_str(b"[component-image-fault] owner tag failed cap=0x");
        crate::print_hex(cap as u32);
        crate::print_str(b" owner=");
        crate::print_u64(ch.root_image_map_owner as u64);
        crate::print_str(b"\n");
        // An unowned cap is not safe to map or recycle after an uncertain copy result.
        crate::park();
    }
    let map = crate::page_map_r(cap, page, rights, ch.pml4);
    if map == 0 {
        let trace = COMPONENT_ROOT_IMAGE_DEMAND_TRACE_COUNT.fetch_add(1, Ordering::Relaxed);
        if trace < COMPONENT_ROOT_IMAGE_DEMAND_TRACE_CAP {
            crate::print_str(b"[component-image-fault] mapped index=");
            crate::print_u64(index);
            crate::print_str(b" page=0x");
            crate::print_hex((page >> 32) as u32);
            crate::print_hex(page as u32);
            crate::print_str(b" ip=0x");
            crate::print_hex((ip >> 32) as u32);
            crate::print_hex(ip as u32);
            crate::print_str(b" fsr=0x");
            crate::print_hex(fsr as u32);
            crate::print_str(b" demand=");
            crate::print_u64(demand);
            crate::print_str(b"\n");
        }
        return true;
    }
    crate::print_str(b"[component-image-fault] map failed index=");
    crate::print_u64(index);
    crate::print_str(b" page=0x");
    crate::print_hex((page >> 32) as u32);
    crate::print_hex(page as u32);
    crate::print_str(b" error=");
    crate::print_u64(map);
    crate::print_str(b"\n");
    // The map result may be uncertain. The tagged cap remains owned for retirement, and this
    // executive cannot redrive a fault against the same page without resolving that effect.
    crate::park();
}

#[inline(never)]
unsafe fn pump_service_win32k_fault(
    ch: &PumpChannel,
    ip: u64,
    addr: u64,
    fsr: u64,
    in_image: bool,
    demand: u64,
) -> bool {
    let page = addr & !0xFFF;
    if crate::DEBUG_TRACE && demand < W32_FAULT_LOG_LIMIT {
        crate::print_str(b"[w32disp] fault #");
        crate::print_u64(demand);
        crate::print_str(b" ip=0x");
        crate::print_hex((ip >> 32) as u32);
        crate::print_hex(ip as u32);
        crate::print_str(b" RVA=0x");
        crate::print_hex(ip.wrapping_sub(ch.code_va) as u32);
        crate::print_str(b" addr=0x");
        crate::print_hex((addr >> 32) as u32);
        crate::print_hex(addr as u32);
        crate::print_str(b"\n");
    }
    // Hard walls: a genuine null/low deref, a W^X write into the RX image, or the demand cap.
    if addr < 0x10000 || in_image || demand >= ch.demand_cap {
        crate::win32k_glue::win32k_dispatch_backtrace();
        return false;
    }
    if addr < crate::USER_ADDRESS_LIMIT {
        // The client's page or nobody's, never a page of win32k's own (#1049). Client execution
        // belongs to the user callback dispatcher, never an NX data attachment.
        return fsr & 0x10 == 0
            && matches!(
                crate::win32k_glue::map_csrss_page_into_win32k(
                    page, ch.client_pi, ch.client_generation, ch.pml4, fsr & 2 != 0,
                ),
                Ok(true)
            );
    }
    trace_own_page(ch, ip, addr, fsr);
    pump_map_win32k_private_page(ch, page)
}

/// Whether win32k's bad access is at an address its client could have named: not its client's
/// page, and not in the executive's own bands, where a hole is a defect of ours.
unsafe fn pump_unmapped_client_address(ch: &PumpChannel, addr: u64) -> bool {
    use nt_executive_layout::root::{DISPLAY_WINDOW, FIXED_LOW};
    (0x10000..crate::USER_ADDRESS_LIMIT).contains(&addr)
        && !(FIXED_LOW.base..DISPLAY_WINDOW.base).contains(&addr)
        && !crate::win32k_glue::is_client_page(ch.client_pi, addr & !0xFFF)
}

/// win32k gets a page of its own above the client's addresses, where NT has none. Shown to learn
/// whether anything depends on it (#1049).
#[cold]
fn trace_own_page(ch: &PumpChannel, ip: u64, addr: u64, fsr: u64) {
    static COUNT: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
    let count = COUNT.fetch_add(1, core::sync::atomic::Ordering::Relaxed) + 1;
    if count > 64 && !count.is_power_of_two() {
        return;
    }
    crate::print_str(b"[w32-own-page] #");
    crate::print_u64(count);
    crate::print_str(b" pi=");
    crate::print_u64(ch.client_pi);
    crate::print_str(b" addr=");
    crate::print_hex_u64(addr);
    crate::print_str(b" rva=");
    crate::print_hex_u64(ip.wrapping_sub(ch.code_va));
    crate::print_str(b" error=");
    crate::print_hex_u64(fsr);
    crate::print_str(b"\n");
}

/// A first read maps a page of the client's view read-only, so win32k's first write faults on a
/// present page. Ask the client's rules for write access before that is an exception.
#[inline(never)]
unsafe fn pump_client_view_write(ch: &PumpChannel, addr: u64, fsr: u64) -> bool {
    let page = addr & !0xFFF;
    fsr & 0x13 == 3
        && crate::win32k_glue::w32_attach_mapped(page)
        && crate::win32k_glue::client_view_access(
            page, ch.client_pi, ch.client_generation, ch.pml4, true,
        ) == Some(Ok(()))
}

/// What win32k's fault becomes when the client's rules refuse its access: an exception, as for
/// the client's own access, or a wait for the driver that has to read the page. `Ok` when the
/// access was served after all and the instruction repeats.
#[inline(never)]
unsafe fn pump_client_view_refusal(
    ch: &PumpChannel,
    addr: u64,
    fsr: u64,
) -> Option<Result<(), hosted_seh_pump::CpuFault>> {
    if fsr & 0x10 != 0 {
        return None;
    }
    let Some(access) = crate::win32k_glue::client_view_access(
        addr & !0xFFF, ch.client_pi, ch.client_generation, ch.pml4, fsr & 2 != 0,
    ) else {
        return pump_unmapped_client_address(ch, addr)
            .then_some(Err(hosted_seh_pump::CpuFault::Exception));
    };
    match access {
        Err(status) => client_refusal(
            ch.logical_caller, ch.client_pi, addr & !0xFFF, fsr & 2 != 0, status,
        ),
        Ok(()) => None,
    }
}

/// What a provider's access to `page` of its client becomes when the client's rules refuse it
/// with `status`. `None` for a status that says nothing about the client's page.
unsafe fn client_refusal(
    caller: Option<nt_user_host::provider_logical_caller::ProviderLogicalCaller>,
    client_pi: u64,
    page: u64,
    write: bool,
    status: u32,
) -> Option<Result<(), hosted_seh_pump::CpuFault>> {
    match status {
        // MiAccessCheck decides for the calling thread, not for the process the executive is
        // serving, and takes the guard off a guard page.
        nt_address_space::STATUS_ACCESS_VIOLATION
        | nt_address_space::copy::STATUS_GUARD_PAGE_VIOLATION => Some(
            match crate::service_sec_image::provider_view_pagein::access(
                caller, client_pi, page, write,
            ) {
                Ok(()) => Ok(()),
                Err(nt_address_space::STATUS_ACCESS_VIOLATION) => {
                    Err(hosted_seh_pump::CpuFault::Exception)
                }
                Err(status) => Err(hosted_seh_pump::CpuFault::Raised(status)),
            },
        ),
        // STATUS_IN_PAGE_ERROR
        0xC000_0006 => Some(
            match crate::service_sec_image::provider_view_pagein::fault(
                caller, client_pi, page, write,
            ) {
                Ok(()) => Err(hosted_seh_pump::CpuFault::PageAway),
                Err(status) => Err(hosted_seh_pump::CpuFault::PageFailed(status)),
            },
        ),
        _ => None,
    }
}

#[inline(never)]
unsafe fn pump_map_win32k_private_page(ch: &PumpChannel, page: u64) -> bool {
    if !crate::win32k_glue::ensure_w32_client_paging(page, ch.pml4) {
        crate::win32k_glue::win32k_dispatch_backtrace();
        return false;
    }
    let f = crate::alloc_frame();
    let map = crate::page_map_r(f, page, crate::RW_NX, ch.pml4);
    if map == 0 {
        return true;
    }
    crate::print_str(b"[w32disp] private map failed page=0x");
    crate::print_hex((page >> 32) as u32);
    crate::print_hex(page as u32);
    crate::print_str(b" error=");
    crate::print_u64(map);
    crate::print_str(b"\n");
    let _ = crate::cnode_delete_recycle_r(f);
    crate::win32k_glue::win32k_dispatch_backtrace();
    false
}

#[inline(never)]
unsafe fn pump_service_generic_fault(
    ch: &PumpChannel,
    _label: u64,
    ip: u64,
    addr: u64,
    in_image: bool,
    faults: u64,
    demand: u64,
) -> bool {
    // FSD / generic demand-map (byte-identical to the old inline loop).
    if crate::DEBUG_TRACE && ch.trace_faults && faults <= 40 {
        crate::print_str(b"[svc] fault #");
        crate::print_u64(faults);
        crate::print_str(b" ip=0x");
        crate::print_hex(ip as u32);
        crate::print_str(b" RVA=0x");
        crate::print_hex(ip.wrapping_sub(ch.code_va) as u32);
        crate::print_str(b" addr=0x");
        crate::print_hex((addr >> 32) as u32);
        crate::print_hex(addr as u32);
        crate::print_str(b"\n");
    }
    if let Some(offset) = nt_ntdll_layout::kuser::kernel_alias_offset(addr) {
        crate::print_str(b"[svc] missing kernel shared-data alias offset=0x");
        crate::print_hex(offset as u32);
        crate::print_str(b" pml4=0x");
        crate::print_hex(ch.pml4 as u32);
        crate::print_str(b"\n");
        return false;
    }
    if addr >= 0x0000_8000_0000_0000 {
        crate::print_str(b"[svc] refusing private page outside user VSpace addr=0x");
        crate::print_hex((addr >> 32) as u32);
        crate::print_hex(addr as u32);
        crate::print_str(b"\n");
        return false;
    }
    if addr < 0x10000 || in_image || demand >= ch.demand_cap {
        return false;
    }
    if crate::driver_launch::hosted_published_dma_aperture_contains(ch.pml4, addr) {
        crate::print_str(b"[svc] refusing private page in published DMA aperture addr=0x");
        crate::print_hex((addr >> 32) as u32);
        crate::print_hex(addr as u32);
        crate::print_str(b" pml4=0x");
        crate::print_hex(ch.pml4 as u32);
        crate::print_str(b"\n");
        return false;
    }
    let page = addr & !0xFFF;
    if ch.caps.sparse_vspace {
        if !crate::win32k_glue::ensure_w32_client_paging(page, ch.pml4) {
            return false;
        }
    } else {
        let Some(domain) = crate::driver_launch::hosted_domain_identity_for_pml4(ch.pml4) else {
            return false;
        };
        if !crate::driver_launch::ensure_paging(page, ch.pml4, domain) {
            return false;
        }
    }
    let f = crate::alloc_frame();
    let map = crate::page_map_r(f, page, crate::RW_NX, ch.pml4);
    if map == 0 {
        return true;
    }
    crate::print_str(b"[svc] private map failed page=0x");
    crate::print_hex((page >> 32) as u32);
    crate::print_hex(page as u32);
    crate::print_str(b" error=");
    crate::print_u64(map);
    crate::print_str(b"\n");
    let _ = crate::cnode_delete_recycle_r(f);
    false
}

#[inline(never)]
unsafe fn pump_service_io_port_fault(
    ch: &PumpChannel,
    shared_va: u64,
    active_reply_cap: u64,
    fault_ip: u64,
    exception_number: u64,
) -> Option<u64> {
    const X86_GP_EXCEPTION: u64 = 13;

    if exception_number != X86_GP_EXCEPTION || ch.tcb == 0 {
        return None;
    }

    let sh = shared_va;
    let (component_code_va, image_frames) = if ch.code_va != 0 && ch.image_frames != 0 {
        (ch.code_va, ch.image_frames)
    } else if ch.caps.kind == ReqKind::Irp {
        (
            crate::driver_launch::FSD_CODE_VA,
            crate::driver_launch::FSD_IMAGE_FRAMES,
        )
    } else {
        return None;
    };
    let image_len = image_frames.checked_mul(0x1000)?;
    let (exec_ip, exec_limit) =
        if fault_ip >= component_code_va && fault_ip < component_code_va.checked_add(image_len)? {
            if ch.exec_code_va == 0 {
                return None;
            }
            let offset = fault_ip - component_code_va;
            (
                ch.exec_code_va.checked_add(offset)?,
                ch.exec_code_va.checked_add(image_len)?,
            )
        } else {
            let executive_len = crate::IMAGE_FRAMES_COUNT
                .load(Ordering::Relaxed)
                .checked_mul(0x1000)?;
            if fault_ip < crate::IMAGE_BASE
                || fault_ip >= crate::IMAGE_BASE.checked_add(executive_len)?
            {
                return None;
            }
            (fault_ip, crate::IMAGE_BASE.checked_add(executive_len)?)
        };
    let available = usize::try_from(exec_limit.checked_sub(exec_ip)?)
        .ok()?
        .min(4);
    let mut instruction_bytes = [0u8; 4];
    for (index, byte) in instruction_bytes[..available].iter_mut().enumerate() {
        *byte = core::ptr::read_volatile((exec_ip + index as u64) as *const u8);
    }
    let Some(instruction) =
        nt_kernel_exec::x86_io::decode_port_io_instruction(&instruction_bytes[..available])
    else {
        let count = HOSTED_IO_PORT_UNHANDLED_GPS.fetch_add(1, Ordering::Relaxed);
        if count < 8 {
            crate::print_str(b"[pump] unhandled IOPort GP ip=0x");
            crate::print_hex((fault_ip >> 32) as u32);
            crate::print_hex(fault_ip as u32);
            crate::print_str(b" exec=0x");
            crate::print_hex((exec_ip >> 32) as u32);
            crate::print_hex(exec_ip as u32);
            crate::print_str(b" bytes=0x");
            crate::print_hex(
                ((instruction_bytes[0] as u32) << 24)
                    | ((instruction_bytes[1] as u32) << 16)
                    | ((instruction_bytes[2] as u32) << 8)
                    | instruction_bytes[3] as u32,
            );
            crate::print_str(b"\n");
        }
        return None;
    };
    let is_in = instruction.direction == nt_kernel_exec::x86_io::PortIoDirection::Read;
    let bits = instruction.width_bits;
    let insn_len = instruction.len as u64;

    let mut regs = [0u64; 20];
    crate::win32k_glue::tcb_read_regs20(ch.tcb, &mut regs);
    let port = match instruction.port {
        nt_kernel_exec::x86_io::PortIoPort::Dx => (regs[6] & 0xFFFF) as u16,
        nt_kernel_exec::x86_io::PortIoPort::Immediate(port) => port as u16,
    };
    let grant = crate::driver_launch::hosted_io_port_fault_grant(
        ch, active_reply_cap, shared_va, port,
    ).or_else(|| {
        crate::driver_launch::hosted_legacy_vga_port_fault_grant(
            ch, active_reply_cap, port, is_in, bits,
        )
    })?;
    let port_cap = grant.cap;
    let port_base = grant.base;
    let port_len = grant.len;
    let port_u64 = port as u64;
    let width = u64::from(bits) / 8;
    let grant_end = port_base.checked_add(port_len)?;
    let Some(access_end) = port_u64.checked_add(width) else {
        return None;
    };
    if width == 0 || port_u64 < port_base || access_end > grant_end {
        if bits == 16 {
            let offset = if is_in {
                crate::driver_launch::SH_RESOURCE_IO_PORT_IN16_DENIED
            } else {
                crate::driver_launch::SH_RESOURCE_IO_PORT_OUT16_DENIED
            };
            let local = core::ptr::read_volatile((sh + offset) as *const u64);
            core::ptr::write_volatile((sh + offset) as *mut u64, local.saturating_add(1));
        }
        return None;
    }

    if bits == 8 {
        if is_in {
            let (value, io) = crate::io_in8_r(port_cap, port);
            if io != 0 {
                crate::print_str(b"[pump] IOPortIn8 failed label=");
                crate::print_u64(io);
                crate::print_str(b" port=0x");
                crate::print_hex(port as u32);
                crate::print_str(b"\n");
                return None;
            }
            regs[3] = (regs[3] & !0xFF) | value as u64;
            if crate::win32k_glue::tcb_write_regs20(ch.tcb, &regs, false) != 0 {
                return None;
            }
        } else {
            let value = regs[3] as u8;
            let io = crate::io_out8(port_cap, port, value);
            if io != 0 {
                crate::print_str(b"[pump] IOPortOut8 failed label=");
                crate::print_u64(io);
                crate::print_str(b" port=0x");
                crate::print_hex(port as u32);
                crate::print_str(b" value=0x");
                crate::print_hex(value as u32);
                crate::print_str(b"\n");
                return None;
            }
        }
    } else if bits == 16 {
        let call_offset = if is_in {
            crate::driver_launch::SH_RESOURCE_IO_PORT_IN16_CALLS
        } else {
            crate::driver_launch::SH_RESOURCE_IO_PORT_OUT16_CALLS
        };
        let calls = core::ptr::read_volatile((sh + call_offset) as *const u64);
        core::ptr::write_volatile((sh + call_offset) as *mut u64, calls.saturating_add(1));
        if is_in {
            core::ptr::write_volatile(
                (sh + crate::driver_launch::SH_RESOURCE_IO_PORT_LAST_IN16_PORT) as *mut u64,
                port as u64,
            );
            let (value, io) = crate::io_in16_r(port_cap, port);
            core::ptr::write_volatile(
                (sh + crate::driver_launch::SH_RESOURCE_IO_PORT_LAST_IN16_STATUS) as *mut u64,
                io,
            );
            core::ptr::write_volatile(
                (sh + crate::driver_launch::SH_RESOURCE_IO_PORT_LAST_IN16_VALUE) as *mut u64,
                value as u64,
            );
            if io != 0 {
                let failures = core::ptr::read_volatile(
                    (sh + crate::driver_launch::SH_RESOURCE_IO_PORT_IN16_FAILURES) as *const u64,
                )
                .saturating_add(1);
                core::ptr::write_volatile(
                    (sh + crate::driver_launch::SH_RESOURCE_IO_PORT_IN16_FAILURES) as *mut u64,
                    failures,
                );
                crate::print_str(b"[pump] IOPortIn16 failed label=");
                crate::print_u64(io);
                crate::print_str(b" port=0x");
                crate::print_hex(port as u32);
                crate::print_str(b"\n");
                return None;
            }
            regs[3] = (regs[3] & !0xFFFF) | value as u64;
            if crate::win32k_glue::tcb_write_regs20(ch.tcb, &regs, false) != 0 {
                return None;
            }
        } else {
            let value = regs[3] as u16;
            core::ptr::write_volatile(
                (sh + crate::driver_launch::SH_RESOURCE_IO_PORT_LAST_OUT16_PORT) as *mut u64,
                port as u64,
            );
            core::ptr::write_volatile(
                (sh + crate::driver_launch::SH_RESOURCE_IO_PORT_LAST_OUT16_VALUE) as *mut u64,
                value as u64,
            );
            let io = crate::io_out16(port_cap, port, value);
            core::ptr::write_volatile(
                (sh + crate::driver_launch::SH_RESOURCE_IO_PORT_LAST_OUT16_STATUS) as *mut u64,
                io,
            );
            if io != 0 {
                let failures = core::ptr::read_volatile(
                    (sh + crate::driver_launch::SH_RESOURCE_IO_PORT_OUT16_FAILURES) as *const u64,
                )
                .saturating_add(1);
                core::ptr::write_volatile(
                    (sh + crate::driver_launch::SH_RESOURCE_IO_PORT_OUT16_FAILURES) as *mut u64,
                    failures,
                );
                crate::print_str(b"[pump] IOPortOut16 failed label=");
                crate::print_u64(io);
                crate::print_str(b" port=0x");
                crate::print_hex(port as u32);
                crate::print_str(b" value=0x");
                crate::print_hex(value as u32);
                crate::print_str(b"\n");
                return None;
            }
        }
    } else if is_in {
        let (raw_value, io) = crate::io_in32_r(port_cap, port);
        if io != 0 {
            crate::print_str(b"[pump] IOPortIn32 failed label=");
            crate::print_u64(io);
            crate::print_str(b" port=0x");
            crate::print_hex(port as u32);
            crate::print_str(b"\n");
            return None;
        }
        regs[3] = (regs[3] & !0xFFFF_FFFFu64) | raw_value as u64;
        if crate::win32k_glue::tcb_write_regs20(ch.tcb, &regs, false) != 0 {
            return None;
        }
    } else {
        let value = regs[3] as u32;
        let io = crate::io_out32(port_cap, port, value);
        if io != 0 {
            crate::print_str(b"[pump] IOPortOut32 failed label=");
            crate::print_u64(io);
            crate::print_str(b" port=0x");
            crate::print_hex(port as u32);
            crate::print_str(b"\n");
            return None;
        }
        let local = core::ptr::read_volatile(
            (sh + crate::driver_launch::SH_RESOURCE_IO_PORT_OUT32_FAULTS) as *const u64,
        );
        core::ptr::write_volatile(
            (sh + crate::driver_launch::SH_RESOURCE_IO_PORT_OUT32_FAULTS) as *mut u64,
            local.saturating_add(1),
        );
        let global = HOSTED_IO_PORT_OUT32_FAULTS.fetch_add(1, Ordering::Relaxed);
        if crate::DEBUG_TRACE && global < 16 {
            crate::print_str(b"[pump] serviced IOPortOut32 port=0x");
            crate::print_hex(port as u32);
            crate::print_str(b" value=0x");
            crate::print_hex(value);
            crate::print_str(b" ip=0x");
            crate::print_hex(fault_ip as u32);
            crate::print_str(b"\n");
        }
    }
    crate::driver_launch::refresh_hosted_resource_state_for_shared(sh);
    Some(fault_ip + insn_len)
}

#[inline(never)]
unsafe fn pump_finish_slice(
    ch: &PumpChannel,
    mut outcome: PumpLoopOutcome,
    reply_cap: u64,
) -> PumpResult {
    use nt_user_host::component_pump::PumpDepthDisposition;
    match outcome.accounting.after_slice(
        // A wall leaves the semantic dispatch owned even after the physical Stop ACK.
        // Do not release its depth before that owner can retain the stopped result.
        (!outcome.completed && outcome.wall_label != 0)
            || outcome.scheduler_yielded || outcome.receive_yield().is_some()
            || outcome.service_wait_yield.is_some() || outcome.maintenance_yield.is_some()
            || outcome.nested_restore_yield.is_some()
            || outcome.nested_child_work.is_some()
            || outcome.nested_restore_quarantined.is_some()
            || outcome.gui_copyout_reply.is_some() || outcome.gui_copyout_pending.is_some(),
        outcome.callback_suspended || outcome.provider_wait_suspended
            || outcome.provider_wait_capture_refusal.is_some() || outcome.lpc_wait_suspended,
    ) {
        PumpDepthDisposition::None | PumpDepthDisposition::Retained => {}
        PumpDepthDisposition::Suspended => {
            SUSPENDED_COMPONENT_OUTSTANDING.fetch_add(1, Ordering::Relaxed);
        }
        PumpDepthDisposition::Released => {
            dispatch_depth_leave();
        }
    }
    pump_suspend_walled_component(ch, outcome);
    pump_result_from_outcome(ch, outcome, reply_cap)
}

#[inline(never)]
unsafe fn pump_suspend_walled_component(ch: &PumpChannel, outcome: PumpLoopOutcome) {
    // A fault/uncertain Reply cannot be resumed by answering its retained Call as a new request.
    // Only the shared installation owns Stop, including startup and repeated wall observations.
    if !outcome.completed
        && !outcome.callback_suspended
        && !outcome.provider_wait_suspended
        && outcome.provider_wait_capture_refusal.is_none()
        && !outcome.lpc_wait_suspended
        && !outcome.scheduler_yielded
        && outcome.receive_yield().is_none()
        && outcome.service_wait_yield.is_none()
        && outcome.maintenance_yield.is_none()
        && outcome.nested_restore_yield.is_none()
        && outcome.nested_child_work.is_none()
        && outcome.nested_restore_quarantined.is_none()
        && outcome.gui_copyout_reply.is_none()
        && outcome.gui_copyout_pending.is_none()
    {
        use shared_ingress::owner::runtime;
        let route = runtime::channel_route(ch)
            .expect("wall retains an invalid physical source without invoking Stop")
            .expect("wall requires its exact retained ingress route");
        let source = trace_pump_wall(ch, outcome, route);
        if matches!(source, Ok(source)
            if matches!(source.kind, runtime::PhysicalSourceKind::SystemThread { .. }))
        {
            let retired = crate::driver_launch::terminate_failed_autonomous_service(route);
            crate::print_str(if retired {
                b" -> exact system thread shared transport retired; semantic cleanup may remain\n"
            } else {
                b" -> system thread retirement unresolved; exact source and parent retained\n"
            });
            return;
        }
        let stopped = runtime::quarantine(route).is_ok();
        crate::print_str(if stopped {
            b" -> Stop acknowledged; semantic owners and parent retained\n"
        } else {
            b" -> Stop unresolved; semantic owners and parent retained\n"
        });
        // Provider dispatches, primary driver requests and IRQ arena transactions have semantic
        // owners outside this pump. Stop ACK is not their cancellation receipt. The scheduler
        // retains the entered result and its parent for those owners; no completion or Reply
        // follows from the physical Stop.
    }
}

#[cold]
#[inline(never)]
unsafe fn trace_pump_wall(
    ch: &PumpChannel,
    outcome: PumpLoopOutcome,
    route: nt_component_suspension::peer_registry::PeerRoute,
) -> Result<shared_ingress::owner::runtime::PhysicalSource, shared_ingress::owner::runtime::Error> {
    use shared_ingress::owner::runtime;
    pump_wall_state_diag(ch, outcome);
    crate::print_str(b"[pump] WALL label=");
    crate::print_u64(outcome.wall_label);
    crate::print_str(b" ip=0x");
    crate::print_hex((outcome.wall_ip >> 32) as u32);
    crate::print_hex(outcome.wall_ip as u32);
    crate::print_str(b" addr=0x");
    crate::print_hex((outcome.wall_addr >> 32) as u32);
    crate::print_hex(outcome.wall_addr as u32);
    if outcome.wall_label == 3 {
        crate::print_str(b" exc#=");
        crate::print_u64(outcome.wall_exception);
        crate::print_str(b" code=0x");
        crate::print_hex((outcome.wall_code >> 32) as u32);
        crate::print_hex(outcome.wall_code as u32);
        crate::print_str(b" flags=0x");
        crate::print_hex(outcome.wall_flags as u32);
    }
    crate::print_str(b" badge=");
    crate::print_u64(route.badge());
    crate::print_str(b" tcb=");
    crate::print_u64(route.identity().executor);
    let source = runtime::physical_source(route);
    crate::print_str(b" source=");
    match source.as_ref().map(|source| source.kind) {
        Ok(runtime::PhysicalSourceKind::Primary) => crate::print_str(b"primary"),
        Ok(runtime::PhysicalSourceKind::DispatchWorker { ordinal }) => {
            crate::print_str(b"dispatch-worker/");
            crate::print_u64(ordinal);
        }
        Ok(runtime::PhysicalSourceKind::SystemThread { handle }) => {
            crate::print_str(b"system-thread/");
            crate::print_u64(handle);
        }
        Ok(runtime::PhysicalSourceKind::Interrupt(irq)) => {
            crate::print_str(b"interrupt/");
            crate::print_u64(irq.domain_id);
            crate::print_str(b"/");
            crate::print_u64(irq.domain_cookie);
            crate::print_str(b"/");
            crate::print_u64(irq.lane_generation);
        }
        Err(_) => crate::print_str(b"unresolved"),
    }
    if let Ok(source) = source.as_ref() {
        crate::print_str(b" domain=");
        match source.domain {
            runtime::PhysicalDomain::Provider { domain, .. } => {
                crate::print_str(b"provider/");
                crate::print_u64(domain.domain);
                crate::print_str(b"/");
                crate::print_u64(domain.generation);
            }
            runtime::PhysicalDomain::Hosted(domain) => {
                crate::print_str(b"hosted/");
                crate::print_u64(domain.domain_id.raw());
                crate::print_str(b"/");
                crate::print_u64(domain.cookie);
            }
        }
        crate::print_str(b" pml4=");
        crate::print_u64(source.pml4);
    }
    if let Ok(dispatch) = runtime::dispatch(route) {
        crate::print_str(b" dispatch-lane/gen/epoch=");
        crate::print_u64(dispatch.lane().index as u64);
        crate::print_str(b"/");
        crate::print_u64(dispatch.lane().generation);
        crate::print_str(b"/");
        crate::print_u64(dispatch.epoch());
    } else {
        crate::print_str(b" dispatch=unavailable");
    }
    if let Ok(reply) = runtime::current_reply(route) {
        crate::print_str(b" reply=");
        crate::print_u64(reply);
    } else {
        crate::print_str(b" reply=unavailable");
    }
    PUMP_WALL_SUSPENDS.fetch_add(1, Ordering::Relaxed);
    source
}

#[inline(never)]
unsafe fn pump_result_from_outcome(
    ch: &PumpChannel,
    outcome: PumpLoopOutcome,
    reply_cap: u64,
) -> PumpResult {
    pump_result_from_outcome_scoped(ch, outcome, reply_cap, false)
}

#[inline(never)]
unsafe fn pump_result_from_outcome_scoped(
    ch: &PumpChannel, outcome: PumpLoopOutcome, reply_cap: u64, autonomous_owner: bool,
) -> PumpResult {
    let (status, result) = if outcome.completed && autonomous_owner {
        (0, 0)
    } else if outcome.completed {
        // Proof-of-wiring: count each serviced dispatch by kind.
        match ch.caps.kind {
            ReqKind::Irp => HARNESS_IRP_DISPATCHES.fetch_add(1, Ordering::Relaxed),
            ReqKind::Syscall => HARNESS_SYSCALL_DISPATCHES.fetch_add(1, Ordering::Relaxed),
        };
        match ch.caps.kind {
            ReqKind::Irp => {
                let status =
                    core::ptr::read_volatile((ch.shared_va + SH_REQ_STATUS_IRP) as *const i32);
                (status, status as u32 as u64)
            }
            ReqKind::Syscall => {
                let result =
                    core::ptr::read_volatile((ch.shared_va + SH_REQ_STATUS_SYSCALL) as *const u64);
                (result as u32 as i32, result)
            }
        }
    } else if outcome.callback_suspended
        || outcome.provider_wait_suspended
        || outcome.provider_wait_capture_refusal.is_some()
        || outcome.lpc_wait_suspended
        || outcome.scheduler_yielded
        || outcome.receive_yield().is_some()
        || outcome.service_wait_yield.is_some()
        || outcome.maintenance_yield.is_some()
        || outcome.nested_restore_yield.is_some()
        || matches!(outcome.nested_child_work, Some(NestedChildWorkState::Ready(_)))
        || outcome.gui_copyout_reply.is_some() || outcome.gui_copyout_pending.is_some()
    {
        let status = nt_user_callback::STATUS_PENDING;
        (status, status as u32 as u64)
    } else {
        let status = 0xC000_0001u32 as i32; // STATUS_UNSUCCESSFUL
        (status, status as u32 as u64)
    };
    PumpResult {
        dispatch_return: None,
        dispatch_return_receipt: if outcome.completed && !autonomous_owner && ch.caps.kind == ReqKind::Syscall {
            let address = ch.shared_va + crate::win32k_subsystem::SH_DISPATCH_RETURN;
            Some(nt_user_callback::DispatchReturnReceipt::from_words([
                core::ptr::read_volatile(address as *const u64),
                core::ptr::read_volatile((address + 8) as *const u64),
                core::ptr::read_volatile((address + 16) as *const u64),
                core::ptr::read_volatile((address + 24) as *const u64),
            ]))
        } else { None },
        status,
        result,
        reply_cap,
        completed: outcome.completed,
        startup_stack_receipt: outcome.startup_stack_receipt,
        callback_suspended: outcome.callback_suspended,
        exclusive_stop: outcome.exclusive_stop,
        provider_wait_capture_refusal: outcome.provider_wait_capture_refusal,
        service_deferred: outcome.provider_wait_suspended
            && outcome.provider_wait_request().is_none()
            && (ch.caps.kind == ReqKind::Irp || shared_pump::autonomous(ch)),
        lpc_wait_suspended: outcome.lpc_wait_suspended,
        scheduler_yielded: outcome.scheduler_yielded,
        service_wait_yield: outcome.service_wait_yield,
        nested_acknowledged_wait_yield: outcome.nested_acknowledged_wait_yield,
        maintenance_yield: outcome.maintenance_yield,
        nested_restore_yield: outcome.nested_restore_yield,
        nested_child_work: outcome.nested_child_work,
        nested_restore_quarantined: outcome.nested_restore_quarantined,
        nested_restore_seh_retained: outcome.nested_restore_seh_retained,
        gui_copyout_reply: outcome.gui_copyout_reply,
        gui_copyout_pending: outcome.gui_copyout_pending,
        refused_before_entry: false,
        wall_ip: outcome.wall_ip,
        wall_addr: outcome.wall_addr,
        wall_label: outcome.wall_label,
        wall_flags: outcome.wall_flags,
        wall_exception: outcome.wall_exception,
        wall_code: outcome.wall_code,
        faults: outcome.accounting.faults(),
        demand: outcome.accounting.demand(),
        provider_messages: outcome.provider_messages,
        accounting: outcome.accounting,
    }
}

/// The DRIVER_OBJECT byte layout a component's `DriverEntry` expects. `component_main` builds a
/// zeroed DRIVER_OBJECT of `size` with Type=4 @0, Size @2, a DriverExtension pointer at the NT x64
/// offset, a zero DriverUnload slot, and MajorFunction @`mj`. WDM hosts may also seed every major
/// function slot with the I/O manager's default invalid-device-request dispatch before DriverEntry.
#[derive(Clone, Copy)]
pub(crate) struct DriverObjectSpec {
    /// The DRIVER_OBJECT allocation size (bytes reserved from `pool`).
    pub size: u64,
    /// The value written into the DRIVER_OBJECT `Size` field @2. USUALLY == `size` (FSD), but win32k
    /// allocates 0x200 yet stamps Size=336 (0x150) — so this is a distinct field to preserve that.
    pub size_field: u16,
    /// Shared-frame field that publishes the component-local DRIVER_OBJECT before DriverEntry.
    /// Use `u64::MAX` when the hosted personality does not expose that identity in its frame.
    pub driver_object_off: u64,
    pub ext_size: u64,
    pub mj: u64,
    /// Shared-frame offset to record `drv + mj` (the MajorFunction[] base) into, for the executive to
    /// read back. FSD = 0x18 (`SH_MJ_TABLE`). `u64::MAX` = DO NOT record — win32k does not use an
    /// MJ-table field and 0x18 in ITS frame is `SH_SSDT_BASE` (which DriverEntry populates); writing
    /// there would clobber the SSDT base → dispatch fails. So win32k passes `u64::MAX`.
    pub mj_table_off: u64,
    /// The component's pool allocator (FSD's free-list `driver_launch::pool_alloc`, or win32k's own
    /// bump allocator over `WIN32K_POOL_VADDR`). `component_main` builds the DRIVER_OBJECT / ext /
    /// RegistryPath from THIS pool — win32k's DriverEntry + `SH_POOL_USED` readback need its own pool.
    pub pool: unsafe fn(u64) -> u64,
    /// Root-owned prepublication claim, before any foreign DriverEntry code can run.
    /// A failed claim prevents both dependency and primary image execution.
    pub pre_driver_entry: Option<unsafe fn(u64, u64) -> i32>,
    /// Admitted PE boundary used for DriverEntry calls in this component.
    pub foreign_call2_va: u64,
    /// Call `DllInitialize` in the DLLs this image brought with it. A failure stops the load.
    pub initialize_dependencies: Option<unsafe fn(shared_va: u64) -> i32>,
    /// Component-local WDM default dispatch pointer for unclaimed MajorFunction slots. `0` leaves the
    /// table zeroed for hosts that do not expose WDM majors, such as win32k's syscall server.
    pub default_major_function: u64,
}

/// One dispatched request handed to the component-side `dispatch` callback. For the FSD, `sel` is
/// the IRP major function; the router does `major → MajorFunction[major] → run_irp`.
#[derive(Clone, Copy)]
pub(crate) struct DispatchReq {
    /// The dispatch selector: IRP major (Irp) or SSN (Syscall).
    pub sel: u64,
    pub drv: u64,
}

const STATUS_INVALID_PARAMETER_I32: i32 = 0xC000_000D_u32 as i32;

/// The component-side shared entry (Family A): read the DriverEntry RVA from the shared frame, build
/// a `DriverObjectSpec`-shaped DRIVER_OBJECT + a zero-length RegistryPath from the pool, optionally
/// initialize its dependencies first, call the primary `DriverEntry`, record the verdict/status, run
/// `post_driver_entry` (win32k: establish-client; FSD: no-op — MUST run between DriverEntry and the
/// FIRST completion `Call`), then loop `call_on(completion) → dispatch(request) → write
/// SH_REQ_STATUS`.
///
/// `code_va` is the loaded image base (DriverEntry = code_va + entry_rva). `dispatch` is the KIND
/// router (FSD: major→run_irp; win32k: ssn→dispatch_ssn). This is the shape both
/// `fsd_component_entry` (Step 2) and `win32k_subsystem_entry` (Step 4) collapse onto.
pub(crate) unsafe fn component_main(
    shared_va: u64,
    code_va: u64,
    spec: DriverObjectSpec,
    status_off: u64,
    dispatch_label: u64,
    dispatch: unsafe fn(&DispatchReq) -> (i32, u64),
    post_driver_entry: unsafe fn(status: i32, drv: u64),
) -> ! {
    let entry_rva = core::ptr::read_volatile((shared_va + SH_ENTRY_RVA_H) as *const u64) as u32;

    let (drv, reg_path) = component_driver_entry_context(spec);
    if spec.driver_object_off != u64::MAX {
        core::ptr::write_volatile((shared_va + spec.driver_object_off) as *mut u64, drv);
    }

    let mut status = match spec.pre_driver_entry {
        Some(claim) => claim(shared_va, drv),
        None => 0,
    };
    if status == 0 {
        if let Some(initialize) = spec.initialize_dependencies {
            status = initialize(shared_va);
        }
    }

    let mut primary_ran = false;
    if status == 0 {
        core::ptr::write_volatile(
            (shared_va + SH_VERDICT_H) as *mut u32,
            crate::driver_launch::V_ENTERED,
        );
        let entry = code_va + entry_rva as u64;
        let foreign_call2 = spec.foreign_call2_va;
        if foreign_call2 == 0 {
            status = STATUS_INVALID_PARAMETER_I32;
        } else {
            let de: unsafe extern "win64" fn(u64, u64, u64) -> i32 =
                core::mem::transmute(foreign_call2 as *const ());
            primary_ran = true;
            status = de(entry, drv, reg_path);
        }
    }

    let mj_base = drv + spec.mj;
    let mj_create = core::ptr::read_unaligned(mj_base as *const u64);
    let mut v = core::ptr::read_volatile((shared_va + SH_VERDICT_H) as *const u32);
    if primary_ran {
        v |= crate::driver_launch::V_RETURNED;
        if status == 0 {
            v |= crate::driver_launch::V_SUCCESS;
        }
        if mj_create != 0
            && (spec.default_major_function == 0 || mj_create != spec.default_major_function)
        {
            v |= crate::driver_launch::V_MJ;
        }
    }
    core::ptr::write_volatile((shared_va + SH_VERDICT_H) as *mut u32, v);
    core::ptr::write_volatile((shared_va + SH_DE_STATUS_H) as *mut i32, status);
    // Record the MajorFunction[] base ONLY when the spec names a field for it (FSD 0x18). win32k
    // passes u64::MAX (its 0x18 is SH_SSDT_BASE, populated by DriverEntry — must not be clobbered).
    if spec.mj_table_off != u64::MAX {
        core::ptr::write_volatile((shared_va + spec.mj_table_off) as *mut u64, mj_base);
    }

    post_driver_entry(status, drv);

    component_dispatch_loop(shared_va, drv, status_off, dispatch_label, dispatch)
}

/// Enter the persistent request loop for an already initialized component image.
///
/// Secondary execution lanes use this entry after receiving their own TCB, stack, IPC buffer,
/// endpoint, and reply object. They share the primary lane's VSpace and initialized driver object,
/// so they must not repeat allocator setup, dependency initialization, or `DriverEntry`.
pub(crate) unsafe fn component_dispatch_loop(
    shared_va: u64,
    drv: u64,
    status_off: u64,
    dispatch_label: u64,
    dispatch: unsafe fn(&DispatchReq) -> (i32, u64),
) -> ! {
    component_dispatch_loop_with_ready(shared_va, drv, status_off, dispatch_label, dispatch, None)
}

/// The first Call may carry a lane-private startup receipt; subsequent completions are empty.
pub(crate) unsafe fn component_dispatch_loop_with_ready(
    shared_va: u64,
    drv: u64,
    status_off: u64,
    dispatch_label: u64,
    dispatch: unsafe fn(&DispatchReq) -> (i32, u64),
    mut ready: Option<[u64; 5]>,
) -> ! {
    // ★ THE PERSISTENT DISPATCH LOOP — ONE syscall.
    //
    // `call_on` publishes this dispatch's completion (the status/info are already in the shared
    // frame) AND returns the next request as its reply value. The very first Call is the
    // post-DriverEntry READY signal — no request has been received yet, which is exactly why the
    // executive's init pump starts with `RecvFirst`.
    //
    // Everything the hand-rolled loop needed to reconstruct the request↔completion binding in
    // userspace — the correlation token, the `SH_REQ_SEQ` counter, the slip injectors — is GONE: the
    // component is `BlockedOnReply` between the Call and the executive's reply, so it cannot publish
    // a second completion, and the executive's reply cannot reach any thread but this one.
    //
    // The reply's message LABEL is always 0 (`REQUEST_TAG_LEN`); the request tag is in MR0. This
    // OUTER loop only ever receives `dispatch_label` — the callback-RESUME tag is answered to the
    // rendezvous loop's own Call, deeper in this same component's C stack.
    loop {
        let (_label, _tag, _, _, _) = if let Some(words) = ready.take() {
            crate::driver_launch::call_on5(
                (dispatch_label << 12) | 5,
                words[0], words[1], words[2], words[3], words[4],
            )
        } else {
            crate::driver_launch::call_on(dispatch_label << 12)
        };
        let sel = core::ptr::read_volatile((shared_va + SH_REQ_SEL_H) as *const u64);
        let (st, info) = dispatch(&DispatchReq { sel, drv });
        // Write info/result FIRST, then status LAST. The FSD has distinct offsets
        // (status@0x70, info@0x78). win32k's status@0x78 ALIASES info@0x78, so the first write
        // preserves the high 32 bits of a pointer-width return and the second write commits the
        // low 32 bits last, matching the existing NTSTATUS ordering.
        core::ptr::write_volatile((shared_va + SH_REQ_INFO_H) as *mut u64, info);
        core::ptr::write_volatile((shared_va + status_off) as *mut i32, st);
        let _ = CM_TRACE;
    }
}

static mut CM_TRACE: u32 = 0;
// Header-prefix offsets shared by both Family-A frames (design §1.2 "the header prefix (0x00-0x30)
// is the same shape"). These name the SAME bytes the FSD/win32k modules already use under their own
// const names; `component_main` uses these generic names.
const SH_ENTRY_RVA_H: u64 = 0x00;
const SH_VERDICT_H: u64 = 0x08;
const SH_DE_STATUS_H: u64 = 0x10;
// (SH_MJ_TABLE is now parameterised per-spec via `DriverObjectSpec::mj_table_off` — FSD 0x18, win32k
//  MAX/none — since 0x18 is SH_SSDT_BASE in win32k's frame and must not be clobbered.)
/// The dispatch selector (IRP major @0x40 for the FSD; the caller writes it before the pump). NOTE:
/// win32k's SSN lives at 0x50, so Step 4 passes a KIND-appropriate selector offset — for the FSD
/// (Step 2) the selector is `SH_REQ_MAJOR=0x40`.
const SH_REQ_SEL_H: u64 = 0x40;
/// IoStatus.Information out (FSD @0x78). win32k does not use this field.
const SH_REQ_INFO_H: u64 = 0x78;

unsafe fn component_driver_entry_context(spec: DriverObjectSpec) -> (u64, u64) {
    // DRIVER_OBJECT (Type@0=4, Size@2, DriverExtension at the NT x64 offset, DriverUnload=0,
    // MajorFunction@spec.mj).
    let drv = (spec.pool)(spec.size);
    let ext = (spec.pool)(spec.ext_size);
    let mut j = 0u64;
    while j < spec.ext_size {
        core::ptr::write_unaligned((ext + j) as *mut u64, 0);
        j += 8;
    }
    let driver_bytes = core::slice::from_raw_parts_mut(drv as *mut u8, spec.size as usize);
    if write_wdm_driver_object(
        driver_bytes,
        WdmDriverObjectInit {
            size_field: spec.size_field,
            device_object: 0,
            driver_extension: ext,
            driver_unload: 0,
        },
    )
    .is_err()
    {
        panic!("invalid DriverObjectSpec");
    }
    if spec.default_major_function != 0 {
        let mut off = spec.mj;
        while off + 8 <= spec.size {
            core::ptr::write_unaligned((drv + off) as *mut u64, spec.default_major_function);
            off += 8;
        }
    }

    // RegistryPath UNICODE_STRING { Length=0, MaximumLength=2, Buffer=&NUL }.
    let reg_path = (spec.pool)(0x18);
    let reg_buf = (spec.pool)(0x10);
    core::ptr::write_unaligned(reg_buf as *mut u16, 0);
    core::ptr::write_unaligned(reg_path as *mut u16, 0);
    core::ptr::write_unaligned((reg_path + 2) as *mut u16, 2);
    core::ptr::write_unaligned((reg_path + 8) as *mut u64, reg_buf);
    (drv, reg_path)
}

/// Family-B one-shot epilogue: run `body` to a verdict, store it at `verdict_va`, signal
/// `CT_RESULT_NTFN` once, and park. STEP 0 skeleton (Family B folds onto this in the OPTIONAL
/// Step 3); wired to nothing yet.
#[allow(dead_code)]
pub(crate) unsafe fn run_once(body: unsafe fn() -> u32, verdict_va: u64) -> ! {
    let verdict = body();
    core::ptr::write_volatile(verdict_va as *mut u32, verdict);
    // Signal the executive once (the Family-B result notification), exactly as driver_host/kmdf do.
    let _ = crate::syscall5(crate::SYS_SEND, crate::CT_RESULT_NTFN, 0, 0, 0, 0);
    loop {
        crate::yield_now();
    }
}
