//! Diagnostic-only WM_CHAR -> same-caller text draw correlation. An HDC is not an HWND;
//! these bounded records are candidates, never visible-pixel or provider-completion proof.

use core::{cell::UnsafeCell, fmt::{self, Write}, sync::atomic::{AtomicBool, AtomicU64, Ordering}};
use nt_user_callback::{GdiBatchFlushReceipt, GdiTextPaintMetadata, PublishedCharMessage,
    TextPaintTrace, TextTraceCaller, TextTraceCandidate, GdiDcTablePreflight,
    GdiBatchSnapshot, GdiBatchSnapshotComparison, GdiBatchPostFlushComparison,
    ProviderPageIdentity,
    GDI_DC_TABLE_ENTRY_BYTES};
use nt_user_host::provider_logical_caller::ProviderLogicalCaller;

use crate::{monotonic_time_100ns, print_str, win32k_glue::Win32kClientContext,
    ExecNtHandler};

const MAX_SERIAL_BYTES: u64 = 32 * 1024;
const SUMMARY_RESERVE: u64 = 256;

struct TraceState {
    busy: AtomicBool,
    trace: UnsafeCell<TextPaintTrace>,
}
// Only the successful try-lock holder may access the cell; a busy diagnostic is dropped.
unsafe impl Sync for TraceState {}
static TRACE: TraceState = TraceState {
    busy: AtomicBool::new(false), trace: UnsafeCell::new(TextPaintTrace::new()),
};
static SERIAL_BYTES: AtomicU64 = AtomicU64::new(0);
static DROPPED_PRINTED: AtomicBool = AtomicBool::new(false);
// A missed WM_CHAR arm leaves unknown sequence content. Refuse fidelity for the
// rest of this bounded diagnostic run rather than join chars across a lost arm.
static FIDELITY_POISONED: AtomicBool = AtomicBool::new(false);

/// One physical-image slot. The win32k provider writes it without waiting for root; readers
/// decline a contended or replaced witness. No provider-private WND pointer crosses the boundary.
#[derive(Clone, Copy, Eq, PartialEq)]
pub(crate) struct BeginPaintWitness {
    pub dispatch: u64,
    pub pi: u32,
    pub generation: u64,
    pub tid: u64,
    pub hwnd: u64,
    pub hdc: u64,
    pub client_rect: [i32; 4],
    pub paint_rect: [i32; 4],
}

struct WitnessSlot {
    busy: AtomicBool,
    value: UnsafeCell<Option<BeginPaintWitness>>,
}
unsafe impl Sync for WitnessSlot {}
static BEGIN_PAINT: WitnessSlot = WitnessSlot {
    busy: AtomicBool::new(false), value: UnsafeCell::new(None),
};

/// One copied, value-only batch image. A nested dispatch may replace it; the
/// provider then refuses an identity mismatch rather than joining two paints.
struct BatchWitnessSlot {
    busy: AtomicBool,
    value: UnsafeCell<Option<GdiBatchSnapshot>>,
}
unsafe impl Sync for BatchWitnessSlot {}
static BATCH_WITNESS: BatchWitnessSlot = BatchWitnessSlot {
    busy: AtomicBool::new(false), value: UnsafeCell::new(None),
};

pub(crate) fn batch_witness_pre(
    client: Win32kClientContext, dispatch: u64, hdc: u64,
    count: u32, offset: u32, bytes: &[u8],
) {
    let Some(owner) = client_key(client) else { return; };
    let Some(snapshot) = GdiBatchSnapshot::capture_with_teb(
        owner, dispatch, client.teb, hdc, count, offset, bytes)
    else {
        emit(format_args!("[explorer-text-paint] phase=batch-root-refused dispatch={} reason=bounds-or-owner", dispatch));
        return;
    };
    if BATCH_WITNESS.busy.compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed).is_err() {
        emit(format_args!("[explorer-text-paint] phase=batch-root-refused dispatch={} reason=busy", dispatch));
        return;
    }
    unsafe { *BATCH_WITNESS.value.get() = Some(snapshot); }
    BATCH_WITNESS.busy.store(false, Ordering::Release);
    nt_user_callback::walk_gdi_batch(bytes, offset, count, |record| {
        emit(format_args!("[explorer-text-paint] phase=batch-root-record dispatch={} offset={} size={} command={}",
            dispatch, record.offset, record.size, record.command));
    });
}

/// Read the same client's TEB immediately before LiberNT's registered batch
/// routine consumes it. No raw text, pointer, or digest crosses into serial.
pub(crate) unsafe fn batch_witness_provider_pre(
    owner: Option<ProviderPageIdentity>, client_teb: u64, count: u32,
) -> Option<ProviderPageIdentity> {
    let Some(owner) = owner.filter(|owner| owner.ssn == 0x1018) else { return None; };
    if BATCH_WITNESS.busy.compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed).is_err() {
        emit(format_args!("[explorer-text-paint] phase=batch-provider-refused dispatch={} reason=busy", owner.dispatch_id));
        return None;
    }
    let snapshot = unsafe { *BATCH_WITNESS.value.get() };
    BATCH_WITNESS.busy.store(false, Ordering::Release);
    let Some(snapshot) = snapshot else { return None; };
    if snapshot.dispatch_id() != owner.dispatch_id { return None; }
    if client_teb == 0 || count == 0 {
        emit(format_args!("[explorer-text-paint] phase=batch-provider-refused dispatch={} reason=teb-or-count", owner.dispatch_id));
        return None;
    }
    let offset = core::ptr::read_volatile(
        (client_teb + nt_user_callback::TEB_GDI_TEB_BATCH_OFFSET) as *const u32);
    let hdc = core::ptr::read_volatile(
        (client_teb + nt_user_callback::TEB_GDI_TEB_BATCH_HDC) as *const u64);
    if offset > nt_user_callback::GDI_BATCH_BUF_SIZE {
        emit(format_args!("[explorer-text-paint] phase=batch-provider-refused dispatch={} reason=offset", owner.dispatch_id));
        return None;
    }
    let mut bytes = [0; nt_user_callback::GDI_BATCH_BUF_SIZE as usize];
    let source = (client_teb + nt_user_callback::TEB_GDI_TEB_BATCH_BUFFER) as *const u8;
    for (index, byte) in bytes.iter_mut().take(offset as usize).enumerate() {
        *byte = core::ptr::read_volatile(source.add(index));
    }
    let result = snapshot.compare_provider(owner, hdc, count, offset, &bytes);
    emit(format_args!("[explorer-text-paint] phase=batch-provider-input dispatch={} result={}",
        owner.dispatch_id, match result {
            GdiBatchSnapshotComparison::Same => "same",
            GdiBatchSnapshotComparison::Different => "different",
            GdiBatchSnapshotComparison::Refused => "refused",
        }));
    if result != GdiBatchSnapshotComparison::Refused {
        nt_user_callback::walk_gdi_batch(&bytes, offset, count, |record| {
            emit(format_args!("[explorer-text-paint] phase=batch-provider-record dispatch={} offset={} size={} command={}",
                owner.dispatch_id, record.offset, record.size, record.command));
        });
    }
    (result == GdiBatchSnapshotComparison::Same).then_some(owner)
}

/// Compare only the captured span while the same provider page and client TEB
/// remain active. The guest callout has already completed; this observes no new
/// guest effect and never treats a byte comparison as rendering proof.
pub(crate) unsafe fn batch_witness_provider_post(
    pre_page: ProviderPageIdentity,
    post_owner: Option<ProviderPageIdentity>,
    client_teb: u64,
    teb_unchanged: bool,
) {
    if !teb_unchanged {
        emit(format_args!("[explorer-text-paint] phase=batch-provider-post dispatch={} result=refused reason=teb-context-changed",
            pre_page.dispatch_id));
        return;
    }
    if post_owner != Some(pre_page) {
        emit(format_args!("[explorer-text-paint] phase=batch-provider-post dispatch={} result=refused reason=page-changed",
            pre_page.dispatch_id));
        return;
    }
    if BATCH_WITNESS.busy.compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed).is_err() {
        emit(format_args!("[explorer-text-paint] phase=batch-provider-post dispatch={} result=refused reason=busy",
            pre_page.dispatch_id));
        return;
    }
    let snapshot = unsafe { *BATCH_WITNESS.value.get() };
    BATCH_WITNESS.busy.store(false, Ordering::Release);
    let Some(snapshot) = snapshot else {
        emit(format_args!("[explorer-text-paint] phase=batch-provider-post dispatch={} result=refused reason=no-snapshot",
            pre_page.dispatch_id));
        return;
    };
    if snapshot.dispatch_id() != pre_page.dispatch_id {
        emit(format_args!("[explorer-text-paint] phase=batch-provider-post dispatch={} result=refused reason=snapshot-replaced",
            pre_page.dispatch_id));
        return;
    }
    let offset = snapshot.original_offset();
    let mut bytes = [0; nt_user_callback::GDI_BATCH_BUF_SIZE as usize];
    let source = (client_teb + nt_user_callback::TEB_GDI_TEB_BATCH_BUFFER) as *const u8;
    for (index, byte) in bytes.iter_mut().take(offset as usize).enumerate() {
        *byte = core::ptr::read_volatile(source.add(index));
    }
    let hdc = core::ptr::read_volatile(
        (client_teb + nt_user_callback::TEB_GDI_TEB_BATCH_HDC) as *const u64);
    let count = core::ptr::read_volatile(
        (client_teb + nt_user_callback::TEB_GDI_BATCH_COUNT) as *const u32);
    let live_offset = core::ptr::read_volatile(
        (client_teb + nt_user_callback::TEB_GDI_TEB_BATCH_OFFSET) as *const u32);
    let result = snapshot.compare_post_flush(pre_page, client_teb, hdc, count, live_offset, &bytes);
    emit(format_args!("[explorer-text-paint] phase=batch-provider-post dispatch={} result={}",
        pre_page.dispatch_id, match result {
            GdiBatchPostFlushComparison::Normalized => "normalized",
            GdiBatchPostFlushComparison::NorectUncleared => "norect-uncleared",
            GdiBatchPostFlushComparison::PdyLost => "pdy-lost",
            GdiBatchPostFlushComparison::PayloadChanged => "payload-changed",
            GdiBatchPostFlushComparison::Refused => "refused",
        }));
}

pub(crate) fn publish_begin_paint(witness: BeginPaintWitness) {
    if BEGIN_PAINT.busy.compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed).is_err() {
        return;
    }
    unsafe { *BEGIN_PAINT.value.get() = Some(witness); }
    BEGIN_PAINT.busy.store(false, Ordering::Release);
}

fn begin_paint_witness() -> Option<BeginPaintWitness> {
    BEGIN_PAINT.busy.compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed).ok()?;
    let value = unsafe { *BEGIN_PAINT.value.get() };
    BEGIN_PAINT.busy.store(false, Ordering::Release);
    value
}

const MAX_SCANOUT_PIXELS: usize = (nt_video_miniport::scanout_roi::MAX_ROI_WIDTH
    * nt_video_miniport::scanout_roi::MAX_ROI_HEIGHT) as usize;

#[derive(Clone, Copy)]
struct ProbeIdentity {
    caller: TextTraceCaller,
    dispatch: u64,
    witness: BeginPaintWitness,
    roi: nt_video_miniport::scanout_roi::ScanoutRoi,
    geometry: (u64, u64, u64, u64),
    scanout: u64,
    surface_points: Option<[nt_video_miniport::scanout_roi::SurfaceProbePoint;
        nt_video_miniport::scanout_roi::SURFACE_SAMPLE_COUNT]>,
}

#[derive(Clone, Copy)]
pub(crate) struct PaintProbePermit {
    pub(crate) hdc: u64,
    pub(crate) dispatch: u64,
    pub(crate) expected_origin: [i32; 2],
    pub(crate) points: Option<[nt_video_miniport::scanout_roi::SurfaceProbePoint;
        nt_video_miniport::scanout_roi::SURFACE_SAMPLE_COUNT]>,
}

#[derive(Clone, Copy)]
struct SurfaceReadback {
    dispatch: u64,
    hdc: u64,
    colors: [Option<u32>; nt_video_miniport::scanout_roi::SURFACE_SAMPLE_COUNT],
}

struct ProbeMemory {
    identity: Option<ProbeIdentity>,
    before: [u32; MAX_SCANOUT_PIXELS],
    after: [u32; MAX_SCANOUT_PIXELS],
    surface: Option<SurfaceReadback>,
}

struct ProbeSlot {
    busy: AtomicBool,
    attempted: AtomicBool,
    transform_attempted: AtomicBool,
    memory: UnsafeCell<ProbeMemory>,
}
unsafe impl Sync for ProbeSlot {}
static SCANOUT_PROBE: ProbeSlot = ProbeSlot {
    busy: AtomicBool::new(false), attempted: AtomicBool::new(false),
    transform_attempted: AtomicBool::new(false),
    memory: UnsafeCell::new(ProbeMemory {
        identity: None, before: [0; MAX_SCANOUT_PIXELS], after: [0; MAX_SCANOUT_PIXELS],
        surface: None,
    }),
};

/// Only the root-authenticated, same-text, owned-HDC scanout slot may authorize a
/// provider-local paint read. The provider independently certifies the physical
/// request owner; the two identities must agree before the HDC crosses this boundary.
pub(crate) fn transform_probe_hdc(
    dispatch: u64, hwnd: u64, owner: Option<nt_user_callback::ProviderPageIdentity>,
) -> Option<PaintProbePermit> {
    SCANOUT_PROBE.busy.compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed).ok()?;
    let probe = unsafe { (*SCANOUT_PROBE.memory.get()).identity };
    let Some(probe) = probe.filter(|probe| probe.dispatch == dispatch) else {
        SCANOUT_PROBE.busy.store(false, Ordering::Release);
        return None;
    };
    let first = !SCANOUT_PROBE.transform_attempted.swap(true, Ordering::AcqRel);
    let witness = begin_paint_witness();
    let valid = first && owner.is_some_and(|owner| {
        owner.ssn == 0x1018 && owner.dispatch_id == dispatch
            && owner.provider_domain != 0 && owner.provider_generation != 0
            && owner.client_pi == probe.caller.pi
            && u32::try_from(owner.process_id).ok() == Some(probe.caller.pid)
            && owner.process_generation == probe.caller.process_generation
            && owner.thread_id == probe.caller.tid
            && owner.client_badge == probe.caller.badge
            && probe.witness.pi == owner.client_pi
            && probe.witness.generation == owner.process_generation
            && probe.witness.tid == owner.thread_id
            && probe.witness.hwnd == hwnd && probe.witness.hdc != 0
            && probe.witness.dispatch < dispatch
            && witness == Some(probe.witness)
    });
    SCANOUT_PROBE.busy.store(false, Ordering::Release);
    if !valid {
        if first {
            emit(format_args!("[explorer-text-paint] phase=transform-refused dispatch={} reason=identity-or-witness", dispatch));
        }
        return None;
    }
    Some(PaintProbePermit {
        hdc: probe.witness.hdc, dispatch,
        expected_origin: [probe.witness.client_rect[0], probe.witness.client_rect[1]],
        points: probe.surface_points,
    })
}

/// The provider writes only value results to the shared diagnostic slot. The
/// root later compares them with its own framebuffer mapping at settlement.
pub(crate) fn submit_surface_readback(
    permit: PaintProbePermit,
    colors: [Option<u32>; nt_video_miniport::scanout_roi::SURFACE_SAMPLE_COUNT],
) {
    if SCANOUT_PROBE.busy.compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed).is_err() {
        return;
    }
    let memory = unsafe { &mut *SCANOUT_PROBE.memory.get() };
    if memory.identity.is_some_and(|probe| probe.dispatch == permit.dispatch
        && probe.witness.hdc == permit.hdc && probe.surface_points == permit.points)
        && memory.surface.is_none() {
        memory.surface = Some(SurfaceReadback {
            dispatch: permit.dispatch, hdc: permit.hdc, colors,
        });
    }
    SCANOUT_PROBE.busy.store(false, Ordering::Release);
}

pub(crate) fn surface_probe_refusal(dispatch: u64, reason: &'static str) {
    emit(format_args!("[explorer-text-paint] phase=surface-probe-refused dispatch={} reason={}",
        dispatch, reason));
}

pub(crate) fn transform_probe_result(dispatch: u64, result: Result<[u32; 6], &'static str>) {
    match result {
        Ok(bits) => emit(format_args!("[explorer-text-paint] phase=transform dispatch={} m11={:#x} m12={:#x} m21={:#x} m22={:#x} dx={:#x} dy={:#x}",
            dispatch, bits[0], bits[1], bits[2], bits[3], bits[4], bits[5])),
        Err(reason) => emit(format_args!("[explorer-text-paint] phase=transform-refused dispatch={} reason={}", dispatch, reason)),
    }
}

pub(crate) fn clip_probe_result(
    dispatch: u64, result: Result<(u32, [i32; 4]), &'static str>,
) {
    match result {
        Ok((complexity, rect)) => emit(format_args!(
            "[explorer-text-paint] phase=clip-box dispatch={} complexity={} rect=[{},{},{},{}]",
            dispatch, complexity, rect[0], rect[1], rect[2], rect[3],
        )),
        Err(reason) => emit(format_args!(
            "[explorer-text-paint] phase=clip-box-refused dispatch={} reason={}", dispatch, reason,
        )),
    }
}

fn scanout_geometry() -> Option<((u64, u64, u64, u64), u64)> {
    let geometry = crate::active_framebuffer_geometry()?;
    let mapped = crate::FB_BAR_FRAME_COUNT.load(Ordering::Acquire).checked_mul(0x1000)?;
    let offset = crate::FB_SCANOUT_BAR_OFFSET.load(Ordering::Acquire);
    if crate::FB_BAR_FRAME_BASE.load(Ordering::Acquire) == 0
        || crate::FB_BAR_PADDR.load(Ordering::Acquire) == 0
        || offset % 4 != 0 || offset >= mapped || geometry.3 > mapped - offset { return None; }
    let scanout = crate::FB_VADDR.checked_add(offset)?;
    scanout.checked_add(geometry.3)?;
    Some((geometry, scanout))
}

fn scanout_probe_pre(key: TextTraceCaller, dispatch: u64,
                     candidate: TextTraceCandidate, hdc: u64,
                     paint: GdiTextPaintMetadata) {
    if SCANOUT_PROBE.attempted.swap(true, Ordering::AcqRel) { return; }
    let Some(witness) = begin_paint_witness() else {
        emit(format_args!("[explorer-text-paint] phase=scanout-refused dispatch={} reason=witness-unavailable", dispatch));
        return;
    };
    if witness.pi != key.pi || witness.generation != key.process_generation
        || witness.tid != key.tid || witness.hwnd != candidate.hwnd
        || witness.hdc != hdc || witness.dispatch >= dispatch {
        emit(format_args!("[explorer-text-paint] phase=scanout-refused dispatch={} reason=witness-mismatch", dispatch));
        return;
    }
    let Some((geometry, scanout)) = scanout_geometry() else {
        emit(format_args!("[explorer-text-paint] phase=scanout-refused dispatch={} reason=scanout-unavailable", dispatch));
        return;
    };
    let Some(roi) = nt_video_miniport::scanout_roi::checked_scanout_roi(
        witness.client_rect, geometry.0, geometry.1, geometry.2, geometry.3,
    ) else {
        emit(format_args!("[explorer-text-paint] phase=scanout-refused dispatch={} reason=client-rect-bounds", dispatch));
        return;
    };
    if SCANOUT_PROBE.busy.compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed).is_err() {
        emit(format_args!("[explorer-text-paint] phase=scanout-refused dispatch={} reason=probe-busy", dispatch));
        return;
    }
    let memory = unsafe { &mut *SCANOUT_PROBE.memory.get() };
    let (width, height) = roi.dimensions();
    for y in 0..height {
        for x in 0..width {
            let index = (y * width + x) as usize;
            let Some(pixel) = roi.pixel_offset(x, y) else { continue; };
            memory.before[index] = unsafe { core::ptr::read_volatile((scanout as *const u32).add(pixel)) };
        }
    }
    let mut unstable = false;
    for y in 0..height {
        for x in 0..width {
            let index = (y * width + x) as usize;
            let Some(pixel) = roi.pixel_offset(x, y) else { continue; };
            unstable |= memory.before[index]
                != unsafe { core::ptr::read_volatile((scanout as *const u32).add(pixel)) };
        }
    }
    if unstable {
        memory.before.fill(0);
        SCANOUT_PROBE.busy.store(false, Ordering::Release);
        emit(format_args!("[explorer-text-paint] phase=scanout-refused dispatch={} reason=unstable-pre", dispatch));
        return;
    }
    let surface_points = match paint.pdy_advances {
        nt_user_callback::GdiPdyAdvances::Valid { count, pairs }
            if u32::from(count) == paint.chars && paint.x >= 0
                && paint.y == 0 && paint.viewport_origin == [0, 0]
                && pairs.iter().take(count as usize).all(|pair| pair[0] > 0 && pair[1] == 0) => {
            let width = pairs.iter().take(count as usize)
                .try_fold(0u64, |sum, pair| sum.checked_add(pair[0] as u64));
            width.and_then(|width| nt_video_miniport::scanout_roi::checked_surface_probe_points(
                roi, paint.x as u64, width))
        }
        _ => None,
    };
    memory.identity = Some(ProbeIdentity {
        caller: key, dispatch, witness, roi, geometry, scanout, surface_points,
    });
    memory.surface = None;
    SCANOUT_PROBE.busy.store(false, Ordering::Release);
    emit(format_args!("[explorer-text-paint] phase=scanout-pre dispatch={} client-rect={:?} paint-rect={:?} pixels={}",
        dispatch, witness.client_rect, witness.paint_rect, width * height));
}

fn scanout_probe_settle(key: TextTraceCaller, dispatch: u64, ssn: u64,
                        receipt: GdiBatchFlushReceipt, status: u64) {
    if SCANOUT_PROBE.busy.compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed).is_err() {
        return;
    }
    let memory = unsafe { &mut *SCANOUT_PROBE.memory.get() };
    let Some(probe) = memory.identity.take() else {
        SCANOUT_PROBE.busy.store(false, Ordering::Release);
        return;
    };
    let surface = memory.surface.take();
    if probe.caller != key || probe.dispatch != dispatch || ssn != 0x1018
        || status != 1 || receipt.failed_flushes != 0 || receipt.records == 0 {
        if probe.dispatch != dispatch {
            memory.identity = Some(probe);
            memory.surface = surface;
        } else {
            memory.before.fill(0);
        }
        SCANOUT_PROBE.busy.store(false, Ordering::Release);
        if probe.dispatch == dispatch {
            emit(format_args!("[explorer-text-paint] phase=scanout-refused dispatch={} reason=settlement-mismatch", dispatch));
        }
        return;
    }
    let witness = begin_paint_witness();
    let current = scanout_geometry();
    if witness.is_none_or(|w| w.dispatch != probe.witness.dispatch || w.pi != probe.witness.pi
        || w.generation != probe.witness.generation || w.tid != probe.witness.tid
        || w.hwnd != probe.witness.hwnd || w.hdc != probe.witness.hdc
        || w.client_rect != probe.witness.client_rect
        || w.paint_rect != probe.witness.paint_rect)
        || current != Some((probe.geometry, probe.scanout)) {
        memory.before.fill(0);
        SCANOUT_PROBE.busy.store(false, Ordering::Release);
        emit(format_args!("[explorer-text-paint] phase=scanout-refused dispatch={} reason=slot-or-mode-changed", dispatch));
        return;
    }
    let (width, height) = probe.roi.dimensions();
    let (left, top) = probe.roi.origin();
    let mut changes = 0u64;
    let mut extent = [u64::MAX, u64::MAX, 0, 0];
    for y in 0..height {
        for x in 0..width {
            let index = (y * width + x) as usize;
            let Some(pixel) = probe.roi.pixel_offset(x, y) else { continue; };
            let after = unsafe { core::ptr::read_volatile((probe.scanout as *const u32).add(pixel)) };
            memory.after[index] = after;
            if memory.before[index] != after {
                changes += 1;
                extent[0] = extent[0].min(left + x);
                extent[1] = extent[1].min(top + y);
                extent[2] = extent[2].max(left + x + 1);
                extent[3] = extent[3].max(top + y + 1);
            }
        }
    }
    let mut unstable = false;
    for y in 0..height {
        for x in 0..width {
            let index = (y * width + x) as usize;
            let Some(pixel) = probe.roi.pixel_offset(x, y) else { continue; };
            unstable |= memory.after[index]
                != unsafe { core::ptr::read_volatile((probe.scanout as *const u32).add(pixel)) };
        }
    }
    let surface_counts = surface.and_then(|surface| {
        let points = probe.surface_points?;
        if surface.dispatch != dispatch || surface.hdc != probe.witness.hdc {
            return None;
        }
        let mut matched = 0u64;
        let mut different = 0u64;
        let mut unknown = 0u64;
        for (point, color) in points.iter().zip(surface.colors) {
            match color {
                Some(color) if nt_video_miniport::scanout_roi::colorref_matches_xrgb(
                    color, memory.after[point.roi_index]) => matched += 1,
                Some(_) => different += 1,
                None => unknown += 1,
            }
        }
        Some((matched, different, unknown))
    });
    memory.before.fill(0);
    memory.after.fill(0);
    SCANOUT_PROBE.busy.store(false, Ordering::Release);
    if unstable {
        emit(format_args!("[explorer-text-paint] phase=scanout-refused dispatch={} reason=unstable-settle", dispatch));
    } else {
        emit(format_args!("[explorer-text-paint] phase=scanout-settled dispatch={} changed={} extent={:?}",
            dispatch, changes, if changes == 0 { None } else { Some(extent) }));
        if let Some((matched, different, unknown)) = surface_counts {
            emit(format_args!("[explorer-text-paint] phase=surface-scanout dispatch={} sampled={} matched={} different={} unknown={}",
                dispatch, nt_video_miniport::scanout_roi::SURFACE_SAMPLE_COUNT,
                matched, different, unknown));
        } else {
            emit(format_args!("[explorer-text-paint] phase=surface-scanout-refused dispatch={} reason=no-exact-readback", dispatch));
        }
    }
}

fn with_trace<R>(work: impl FnOnce(&mut TextPaintTrace) -> R) -> Option<R> {
    TRACE.busy.compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed).ok()?;
    let result = work(unsafe { &mut *TRACE.trace.get() });
    TRACE.busy.store(false, Ordering::Release);
    Some(result)
}

struct Line { bytes: [u8; 512], len: usize }
impl Line { const fn new() -> Self { Self { bytes: [0; 512], len: 0 } } }
impl Write for Line {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        let end = self.len.checked_add(text.len()).ok_or(fmt::Error)?;
        if end > self.bytes.len() { return Err(fmt::Error); }
        self.bytes[self.len..end].copy_from_slice(text.as_bytes());
        self.len = end;
        Ok(())
    }
}

fn emit(args: fmt::Arguments<'_>) {
    let mut line = Line::new();
    if line.write_fmt(args).is_err() || line.write_str("\n").is_err() { return; }
    let len = line.len as u64;
    let mut used = SERIAL_BYTES.load(Ordering::Relaxed);
    loop {
        if used.saturating_add(len) > MAX_SERIAL_BYTES - SUMMARY_RESERVE {
            if !DROPPED_PRINTED.swap(true, Ordering::Relaxed) {
                print_str(b"[explorer-text-paint] phase=dropped serial-budget\n");
            }
            return;
        }
        match SERIAL_BYTES.compare_exchange_weak(
            used, used + len, Ordering::AcqRel, Ordering::Relaxed,
        ) {
            Ok(_) => break,
            Err(next) => used = next,
        }
    }
    print_str(&line.bytes[..line.len]);
}

fn key(caller: ProviderLogicalCaller) -> Option<TextTraceCaller> {
    let process = caller.process();
    let nt_types::ProcessGeneration::Hosted(process_generation) = process.generation else {
        return None;
    };
    let thread = caller.thread();
    Some(TextTraceCaller { pi: caller.pi().try_into().ok()?, pid: process.pid,
        process_generation, tid: u64::from(thread.thread_id()),
        thread_generation: thread.generation(), badge: caller.badge(), tcb: caller.tcb() })
}

fn client_key(client: Win32kClientContext) -> Option<TextTraceCaller> {
    if client.process_role != Some(nt_exe_image::HostedProcessRole::InteractiveShell) {
        return None;
    }
    let caller = client.logical_caller?;
    let key = key(caller)?;
    (client.pi == key.pi && client.pid == u64::from(key.pid)
        && client.generation == key.process_generation && client.tid == key.tid
        && client.badge == key.badge && client.tcb == key.tcb).then_some(key)
}

fn capture(key: TextTraceCaller, dispatch: u64, now: u64) -> Option<TextTraceCandidate> {
    let (candidate, dropped) = with_trace(|trace| {
        let before = trace.dropped_candidates();
        let candidate = trace.capture(key, dispatch, now);
        (candidate, (trace.dropped_candidates() != before)
            .then_some(trace.dropped_candidates()))
    })?;
    if let Some(dropped) = dropped {
        if dropped.is_power_of_two() {
            emit(format_args!("[explorer-text-paint] phase=dropped reason=candidate-capacity total={}", dropped));
        }
    }
    candidate
}

fn arm_trace(key: TextTraceCaller, message: PublishedCharMessage,
             unit: Option<u16>, now: u64) -> Option<nt_user_callback::TextTraceArm> {
    let result = with_trace(|trace| {
        if FIDELITY_POISONED.load(Ordering::Acquire) {
            trace.break_content_continuity();
            trace.arm(key, message, now)
        } else {
            match unit {
                Some(unit) => trace.arm_with_code_unit(key, message, unit, now),
                None => trace.arm(key, message, now),
            }
        }
    });
    if result.is_none() { FIDELITY_POISONED.store(true, Ordering::Release); }
    result.flatten()
}

/// Two matching shared-table reads for this exact caller's live Section alias.
/// This never acquires win32k's private object reference or the DC lock.
unsafe fn preflight_candidate_dc(
    handler: Option<*const ExecNtHandler>, client: Win32kClientContext, hdc: u64,
) -> GdiDcTablePreflight {
    let Some(handler) = handler else { return GdiDcTablePreflight::Unavailable; };
    let Some(runtime) = crate::hosted_process_runtime_for_exact(
        client.pi as usize, client.generation) else {
        return GdiDcTablePreflight::Unavailable;
    };
    if runtime.env_scratch_va.checked_add(0x1000) != Some(client.peb_mirror)
        || runtime.scratch_base != client.scratch_base || client.scratch_base == 0
    {
        return GdiDcTablePreflight::Unavailable;
    }
    let Some(peb_field) = client.peb_mirror.checked_add(0xf8) else {
        return GdiDcTablePreflight::Unavailable;
    };
    if client.peb_mirror == 0 { return GdiDcTablePreflight::Unavailable; }
    let client_base = core::ptr::read_volatile(peb_field as *const u64);
    let Some((server_base, size)) =
        crate::provider_mm_section_objects::server_view_for_client_alias(
            handler, client.pi as usize, client_base)
    else { return GdiDcTablePreflight::Unavailable; };
    let Some(offset) = nt_user_callback::gdi_dc_table_entry_offset(hdc, size) else {
        return GdiDcTablePreflight::Unavailable;
    };
    let Some(end) = offset.checked_add(GDI_DC_TABLE_ENTRY_BYTES as u64) else {
        return GdiDcTablePreflight::Unavailable;
    };
    if server_base == 0 || server_base & 7 != 0 {
        return GdiDcTablePreflight::Unavailable;
    }
    let Some(_client_entry) = client_base.checked_add(end) else {
        return GdiDcTablePreflight::Unavailable;
    };
    let mut first = [0u8; GDI_DC_TABLE_ENTRY_BYTES];
    let mut second = [0u8; GDI_DC_TABLE_ENTRY_BYTES];
    if crate::provider_mm_section_objects::copy_published_client_alias_bytes(
        handler, client.pi as usize, client_base, offset, &mut first, client.scratch_base)
        != Some(size)
        || crate::provider_mm_section_objects::copy_published_client_alias_bytes(
            handler, client.pi as usize, client_base, offset, &mut second, client.scratch_base)
            != Some(size)
    { return GdiDcTablePreflight::Unavailable; }
    if crate::provider_mm_section_objects::server_view_for_client_alias(
        handler, client.pi as usize, client_base) != Some((server_base, size))
        || core::ptr::read_volatile(peb_field as *const u64) != client_base
    { return GdiDcTablePreflight::Changed; }
    let Some(pid) = u32::try_from(client.pid).ok() else {
        return GdiDcTablePreflight::Unavailable;
    };
    nt_user_callback::preflight_gdi_dc_table_entry(hdc, pid, size, Some(first), Some(second))
}

pub(crate) fn arm(
    handler: &ExecNtHandler, client: Win32kClientContext,
    message: PublishedCharMessage, unit: Option<u16>, dispatch: u64,
) {
    let shell = Some(nt_exe_image::HostedProcessRole::InteractiveShell);
    let Some(caller) = client.logical_caller else {
        if client.process_role == shell { FIDELITY_POISONED.store(true, Ordering::Release); }
        return;
    };
    let live_shell = handler.live_execution_role(caller.pi()) == shell;
    if !handler.validate_provider_logical_caller(caller) || !live_shell {
        if live_shell || client.process_role == shell {
            FIDELITY_POISONED.store(true, Ordering::Release);
        }
        return;
    }
    let Some(key) = client_key(client) else {
        FIDELITY_POISONED.store(true, Ordering::Release);
        return;
    };
    let now = monotonic_time_100ns();
    let Some(arm) = arm_trace(key, message, unit, now) else { return; };
    emit(format_args!("[explorer-text-paint] phase=char-published epoch={} pi={} pid={} pgen={} tid={} tgen={} badge={:#x} tcb={:#x} hwnd={:#x} time={} dispatch={} now={}",
        arm.epoch, key.pi, key.pid, key.process_generation, key.tid,
        key.thread_generation, key.badge, key.tcb, arm.hwnd,
        arm.message_time, dispatch, now));
}

pub(crate) fn arm_retained(
    handler: &ExecNtHandler, caller: ProviderLogicalCaller,
    message: PublishedCharMessage, unit: Option<u16>, dispatch: u64,
) {
    let live_shell = handler.live_execution_role(caller.pi())
        == Some(nt_exe_image::HostedProcessRole::InteractiveShell);
    if !handler.validate_provider_logical_caller(caller) || !live_shell {
        if live_shell { FIDELITY_POISONED.store(true, Ordering::Release); }
        return;
    }
    let Some(key) = key(caller) else {
        FIDELITY_POISONED.store(true, Ordering::Release);
        return;
    };
    let now = monotonic_time_100ns();
    let Some(arm) = arm_trace(key, message, unit, now) else { return; };
    emit(format_args!("[explorer-text-paint] phase=char-published route=parked epoch={} pi={} pid={} pgen={} tid={} tgen={} badge={:#x} tcb={:#x} hwnd={:#x} time={} dispatch={} now={}",
        arm.epoch, key.pi, key.pid, key.process_generation, key.tid,
        key.thread_generation, key.badge, key.tcb, arm.hwnd,
        arm.message_time, dispatch, now));
}

pub(crate) fn batch_pre(
    client: Win32kClientContext, handler: Option<*const ExecNtHandler>, dispatch: u64, ssn: u64, hdc: u64,
    paint: GdiTextPaintMetadata, text: Option<&[u8]>, source: &'static str,
) -> bool {
    let Some(key) = client_key(client) else { return false; };
    let now = monotonic_time_100ns();
    let Some(candidate) = capture(key, dispatch, now) else {
        return false;
    };
    emit(format_args!("[explorer-text-paint] phase=pre-dispatch kind=batch source={} epoch={} ordinal={} pi={} tid={} dispatch={} hwnd-candidate={:#x} hdc={:#x} count={} x={} y={} options={:#x} rect={:?} dx-bytes={} now={}",
        source, candidate.epoch, candidate.ordinal, key.pi, key.tid,
        dispatch, candidate.hwnd, hdc, paint.chars, paint.x, paint.y,
        paint.options, paint.rect, paint.dx_bytes, now));
    emit(format_args!("[explorer-text-paint] phase=pre-dispatch-geometry epoch={} ordinal={} dispatch={} viewport-origin={:?} pdy={:?}",
        candidate.epoch, candidate.ordinal, dispatch, paint.viewport_origin,
        paint.pdy_advances));
    let mut fidelity = if FIDELITY_POISONED.load(Ordering::Acquire) {
        nt_user_callback::TextTraceFidelity::Unavailable
    } else {
        text.and_then(|text| with_trace(|trace|
            trace.compare_candidate_text(key, candidate, text, paint.options, now)))
            .unwrap_or(nt_user_callback::TextTraceFidelity::Unavailable)
    };
    if FIDELITY_POISONED.load(Ordering::Acquire) {
        fidelity = nt_user_callback::TextTraceFidelity::Unavailable;
    }
    emit(format_args!("[explorer-text-paint] phase=pre-dispatch-fidelity scope=same-caller-candidate epoch={} ordinal={} dispatch={} result={}",
        candidate.epoch, candidate.ordinal, dispatch, fidelity.as_str()));
    if fidelity == nt_user_callback::TextTraceFidelity::Same {
        let preflight = unsafe { preflight_candidate_dc(handler, client, hdc) };
        emit(format_args!("[explorer-text-paint] phase=pre-dispatch-dc-preflight scope=shared-table epoch={} ordinal={} dispatch={} hdc={:#x} result={}",
            candidate.epoch, candidate.ordinal, dispatch, hdc, preflight.as_str()));
        if ssn == 0x1018 && preflight == GdiDcTablePreflight::Owned {
            scanout_probe_pre(key, dispatch, candidate, hdc, paint);
            return true;
        }
    }
    false
}

pub(crate) fn direct_pre(
    client: Win32kClientContext, dispatch: u64, hdc: u64,
    count: u32, x: i32, y: i32, options: u32,
    rect: Option<[i32; 4]>, dx_bytes: u64,
) {
    let Some(key) = client_key(client) else { return; };
    let now = monotonic_time_100ns();
    let Some(candidate) = capture(key, dispatch, now) else {
        return;
    };
    emit(format_args!("[explorer-text-paint] phase=pre-dispatch kind=direct epoch={} ordinal={} pi={} tid={} dispatch={} hwnd-candidate={:#x} hdc={:#x} count={} x={} y={} options={:#x} rect={:?} dx-bytes={} now={}",
        candidate.epoch, candidate.ordinal, key.pi, key.tid, dispatch,
        candidate.hwnd, hdc, count, x, y, options, rect, dx_bytes, now));
}

pub(crate) fn settle(
    handler: &ExecNtHandler, caller: Option<ProviderLogicalCaller>,
    dispatch: u64, ssn: u64, receipt: GdiBatchFlushReceipt, status: u64,
) {
    let Some(caller) = caller else { return; };
    if !handler.validate_provider_logical_caller(caller)
        || handler.live_execution_role(caller.pi())
            != Some(nt_exe_image::HostedProcessRole::InteractiveShell) { return; }
    let Some(key) = key(caller) else { return; };
    let now = monotonic_time_100ns();
    scanout_probe_settle(key, dispatch, ssn, receipt, status);
    let Some(Some(settled)) = with_trace(|trace| trace.settle(key, dispatch, now, receipt)) else {
        return;
    };
    emit(format_args!("[explorer-text-paint] phase=settled-result epoch={} pi={} tid={} dispatch={} candidates={} batch-records={} failed-flushes={} status={:#x} now={}",
        settled.epoch, key.pi, key.tid, dispatch, settled.candidates,
        receipt.records, receipt.failed_flushes, status, now));
}
