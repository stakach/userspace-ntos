//! One top-level native block continuation for mounted FAT and snapshot I/O.
//!
//! Mounted backends and snapshot journals own their logical cursors. This owner retains a
//! single physical block ticket and canonical SCSI packet until the provider's exact terminal
//! and acknowledgement. It never enters a completion pump from backend dispatch.

use super::*;
use crate::outer_native_io::BackgroundHolderScope;
use crate::writable_fs::system_wal_batch_native as batch;
use nt_io_manager::{
    detached_file_irp::{ExternalFileIrpDispatchPolicy, ExternalFileIrpRequest},
    scsi_block_command::ScsiBlockCommand,
    scsi_srb_transport::ScsiParameters,
    scsi_srb_wire::decode_scsi_completion,
    IoParameters, StackFlags,
};
use nt_hosted_runtime::{
    drain_cached_claims, CacheClaimStep, NativeBlockStageObservation, NativeBlockStageOwner,
    NativeBlockStageSampler,
};

const CACHE_CLAIMS_PER_TURN: usize = 32;
/// How long a turn that made no progress waits before the next. New work is due at once.
const MOUNTED_RETRY_DELAY_100NS: u64 = 100_000;
static WAKE: nt_time::CoalescedRetryWake = nt_time::CoalescedRetryWake::new();
static WAKE_LATENCY: nt_time::RetainedWakeLatency = nt_time::RetainedWakeLatency::new();
static WAKE_UNSAMPLED: AtomicU64 = AtomicU64::new(0);

// Native mounted SCSI traffic is distinct from the direct boot AHCI census. Completion is
// counted only after the exact IRP terminal (and, for pending IRPs, acknowledgement).
static NATIVE_FAT_CENSUS: nt_ahci::CommandCensus = nt_ahci::CommandCensus::new();
static NATIVE_SNAPSHOT_CENSUS: nt_ahci::CommandCensus = nt_ahci::CommandCensus::new();
/// The snapshot source split by the owner kind that claimed each command.
static NATIVE_SNAPSHOT_OWNER_CENSUS: [nt_ahci::CommandCensus;
    crate::writable_fs::native_snapshot_io::OWNER_KINDS.len()] =
    [const { nt_ahci::CommandCensus::new() };
        crate::writable_fs::native_snapshot_io::OWNER_KINDS.len()];
// Count only installed-file READ claims accepted by the physical route. Metadata and snapshot
// commands are excluded, so this shows whether the mounted READ sector ceiling binds in vivo.
struct InstalledReadShapeCensus {
    zero: AtomicU64,
    one: AtomicU64,
    two: AtomicU64,
    three: AtomicU64,
    four: AtomicU64,
    more: AtomicU64,
}

impl InstalledReadShapeCensus {
    const fn new() -> Self {
        Self { zero: AtomicU64::new(0), one: AtomicU64::new(0), two: AtomicU64::new(0),
            three: AtomicU64::new(0), four: AtomicU64::new(0),
            more: AtomicU64::new(0) }
    }

    fn record(&self, sectors: u32) {
        let bucket = match sectors {
            0 => &self.zero,
            1 => &self.one,
            2 => &self.two,
            3 => &self.three,
            4 => &self.four,
            _ => &self.more,
        };
        bucket.fetch_add(1, Ordering::Relaxed);
    }

    fn print(&self) {
        print_str(b"[census] native-installed-read entered-sectors-0/1/2/3/4/gt4=");
        for (index, bucket) in [&self.zero, &self.one, &self.two, &self.three, &self.four, &self.more]
            .iter().enumerate()
        {
            if index != 0 { print_str(b"/"); }
            print_u64(bucket.load(Ordering::Relaxed));
        }
        print_str(b"\n");
    }
}

static NATIVE_INSTALLED_READ_SHAPE: InstalledReadShapeCensus = InstalledReadShapeCensus::new();
// The census can run inside a nested completion pump, so it observes only atomics and never
// borrows the mutable retained Pending owner.
static NATIVE_PENDING_IRP: AtomicU64 = AtomicU64::new(0);
static NATIVE_PENDING_STARTED: AtomicU64 = AtomicU64::new(0);
static NATIVE_PENDING_BYTES: AtomicU64 = AtomicU64::new(0);
static NATIVE_PENDING_SOURCE: AtomicU64 = AtomicU64::new(0);

// The single physical slot and NativeServiceGuard serialize this diagnostic owner. Samples
// describe the first exact terminal observed after the completion pump, not IRQ arrival.
static mut NATIVE_BLOCK_STAGE_SAMPLER: NativeBlockStageSampler = NativeBlockStageSampler::new();

struct NativeBlockStagePending {
    class: u8,
    owner: NativeBlockStageOwner,
    irp: u64,
    ticket: u64,
    claimed_at_100ns: u64,
    dispatch_started_at_100ns: u64,
    dispatch_returned_at_100ns: u64,
    terminal_at: Option<u64>,
}

impl NativeBlockStagePending {
    fn complete(self, acknowledged_at_100ns: Option<u64>, completed_at_100ns: Option<u64>)
        -> Option<NativeBlockStageObservation>
    {
        Some(NativeBlockStageObservation {
            class: self.class,
            owner: self.owner,
            irp: self.irp,
            ticket: self.ticket,
            claimed_at_100ns: self.claimed_at_100ns,
            dispatch_started_at_100ns: self.dispatch_started_at_100ns,
            dispatch_returned_at_100ns: self.dispatch_returned_at_100ns,
            terminal_seen_at_100ns: self.terminal_at?,
            acknowledged_at_100ns: acknowledged_at_100ns?,
            completed_at_100ns: completed_at_100ns?,
        })
    }
}

fn observe_native_block_stage(observation: NativeBlockStageObservation) {
    let sampler = unsafe { &mut *core::ptr::addr_of_mut!(NATIVE_BLOCK_STAGE_SAMPLER) };
    let Some(sample) = sampler.observe(observation) else { return; };
    print_str(b"[native-block-stage] seq/class/owner/irp/ticket=");
    print_u64(u64::from(sample.sequence)); print_str(b"/");
    print_u64(u64::from(observation.class)); print_str(b"/");
    print_str(observation.owner.label()); print_str(b"/");
    print_hex64(observation.irp); print_str(b"/");
    print_u64(observation.ticket);
    print_str(b" claim/dispatch/return/terminal-observed/ack/owner-complete-100ns=");
    for (index, stamp) in [observation.claimed_at_100ns,
        observation.dispatch_started_at_100ns, observation.dispatch_returned_at_100ns,
        observation.terminal_seen_at_100ns, observation.acknowledged_at_100ns,
        observation.completed_at_100ns].into_iter().enumerate()
    {
        if index != 0 { print_str(b"/"); }
        print_u64(stamp);
    }
    print_str(b"\n");
}

// Sectors of the installed volume that say where files are, copied after terminal/ACK. A repeat
// look-up takes the copy while METADATA_FENCE proves that nothing can have written to the volume.
type MetadataKey = (u64, nt_pnp_context::native_storage_handoff::StorageHandoffKey);
type MetadataDisk = (HostedDomainIdentity, nt_io_manager::DeviceId, u64);
static mut METADATA_SHADOW: nt_fs::InstalledMetadataSectorCache<MetadataKey, 512> =
    nt_fs::InstalledMetadataSectorCache::new();
static mut METADATA_SHADOW_ROUTE: Option<MetadataKey> = None;
/// 1 MiB of file data around recent small reads, under the metadata route and fence.
static mut DATA_BLOCKS: nt_fs::InstalledDataBlocks<MetadataKey> = nt_fs::InstalledDataBlocks::new(256);
static DATA_BLOCK_HITS: AtomicU64 = AtomicU64::new(0);
static DATA_BLOCK_MISSES: AtomicU64 = AtomicU64::new(0);
static DATA_BLOCK_EVICTIONS: AtomicU64 = AtomicU64::new(0);
// The first accepted native route owns this for the rest of its mount. A relation refresh may
// invalidate the shadow, but cannot erase an earlier possible write or uncertain effect.
static mut METADATA_FENCE: Option<nt_fs::InstalledMetadataReadThroughFence<MetadataDisk, MetadataKey>> = None;
static METADATA_FENCE_INITIALIZED: AtomicBool = AtomicBool::new(false);
static METADATA_FENCE_POISONS: AtomicU64 = AtomicU64::new(0);
static METADATA_READ_THROUGH_HITS: AtomicU64 = AtomicU64::new(0);
static METADATA_EXTRA_HITS_IN_TURN: AtomicU64 = AtomicU64::new(0);
// Observation only: sample the first two unclassified shapes per opcode even after the
// irreversible fence has poisoned. This may expose later read-only classification gaps.
static UNCLASSIFIED_CONTROL_TRACES: AtomicU64 = AtomicU64::new(0);
static UNCLASSIFIED_SRB_TRACES: [AtomicU64; 256] =
    [const { AtomicU64::new(0) }; 256];

struct MetadataShadowCensus {
    hits: AtomicU64,
    misses: AtomicU64,
    evictions: AtomicU64,
}

impl MetadataShadowCensus {
    const fn new() -> Self {
        Self { hits: AtomicU64::new(0), misses: AtomicU64::new(0),
            evictions: AtomicU64::new(0) }
    }

    fn print(&self, kind: &[u8]) {
        print_str(b"[census] native-metadata-shadow kind=");
        print_str(kind);
        print_str(b" hits/misses/evictions=");
        print_u64(self.hits.load(Ordering::Relaxed));
        print_str(b"/");
        print_u64(self.misses.load(Ordering::Relaxed));
        print_str(b"/");
        print_u64(self.evictions.load(Ordering::Relaxed));
        print_str(b"\n");
    }
}

static METADATA_CREATE_SHADOW: MetadataShadowCensus = MetadataShadowCensus::new();
static METADATA_DIRECTORY_SHADOW: MetadataShadowCensus = MetadataShadowCensus::new();
static METADATA_READ_SHADOW: MetadataShadowCensus = MetadataShadowCensus::new();

/// Diagnostic timings only. These atomics can be sampled from a nested completion pump without
/// borrowing the retained physical command or changing its admission and ACK ownership.
struct PhaseCensus {
    commands: AtomicU64,
    ticks: AtomicU64,
    max_ticks: AtomicU64,
}

impl PhaseCensus {
    const fn new() -> Self {
        Self { commands: AtomicU64::new(0), ticks: AtomicU64::new(0),
            max_ticks: AtomicU64::new(0) }
    }

    fn record(&self, started: u64, finished: u64) {
        let elapsed = finished.wrapping_sub(started);
        self.commands.fetch_add(1, Ordering::Relaxed);
        self.ticks.fetch_add(elapsed, Ordering::Relaxed);
        self.max_ticks.fetch_max(elapsed, Ordering::Relaxed);
    }

    fn print(&self, phase: &[u8]) {
        print_str(b"[census] native-block-phase ");
        print_str(phase);
        print_str(b"=");
        print_u64(self.commands.load(Ordering::Relaxed));
        print_str(b"cmd/");
        print_u64(self.ticks.load(Ordering::Relaxed) / 1_000_000);
        print_str(b"total-Mtick/");
        print_u64(self.max_ticks.load(Ordering::Relaxed) / 1_000_000);
        print_str(b"max-Mtick\n");
    }
}

static NATIVE_PREP_PHASE: PhaseCensus = PhaseCensus::new();
static NATIVE_DISPATCH_TERMINAL_PHASE: PhaseCensus = PhaseCensus::new();
static NATIVE_DISPATCH_CALL_PHASE: PhaseCensus = PhaseCensus::new();
static NATIVE_DISPATCH_RETURN_TERMINAL_PHASE: PhaseCensus = PhaseCensus::new();
static NATIVE_TERMINAL_SETTLE_PHASE: PhaseCensus = PhaseCensus::new();
static NATIVE_CLAIM_SEARCH_PHASE: PhaseCensus = PhaseCensus::new();
// This is an upper bound on idle time: there may be no claimable work between two commands.
static NATIVE_INTER_COMMAND_PHASE: PhaseCensus = PhaseCensus::new();
static NATIVE_LAST_SETTLED_TICKS: AtomicU64 = AtomicU64::new(0);

// Counts service admission without conflating an empty backend queue with physical latency.
static NATIVE_SERVICE_GUARD_BUSY: AtomicU64 = AtomicU64::new(0);
static NATIVE_SERVICE_PENDING_WAIT: AtomicU64 = AtomicU64::new(0);
static NATIVE_SERVICE_CLAIM_HIT_FRESH: AtomicU64 = AtomicU64::new(0);
static NATIVE_SERVICE_CLAIM_HIT_AFTER_SETTLE: AtomicU64 = AtomicU64::new(0);
static NATIVE_SERVICE_CLAIM_MISS_FRESH: AtomicU64 = AtomicU64::new(0);
static NATIVE_SERVICE_CLAIM_MISS_AFTER_SETTLE: AtomicU64 = AtomicU64::new(0);

const NATIVE_SECTOR_KIND_NAMES: [&[u8]; 4] = [b"create", b"overlay", b"read", b"directory"];
const NATIVE_DISK_FILE_KIND: usize =
    NATIVE_SECTOR_KIND_NAMES.len() + crate::writable_fs::native_snapshot_io::OWNER_KINDS.len();
const NATIVE_CLAIM_KIND_COUNT: usize = NATIVE_DISK_FILE_KIND + 1;
const NATIVE_RELEASE_REASON_NAMES: [&[u8]; 6] = [
    b"route", b"packet-capacity", b"output-allocation", b"input-allocation",
    b"scoped-authority", b"provider-busy",
];
#[repr(usize)]
enum NativeReleaseReason {
    Route,
    PacketCapacity,
    OutputAllocation,
    InputAllocation,
    ScopedAuthority,
    ProviderBusy,
}
static NATIVE_CLAIM_SELECTED: [AtomicU64; NATIVE_CLAIM_KIND_COUNT] =
    [const { AtomicU64::new(0) }; NATIVE_CLAIM_KIND_COUNT];
static NATIVE_RELEASE_UNENTERED:
    [AtomicU64; NATIVE_RELEASE_REASON_NAMES.len() * NATIVE_CLAIM_KIND_COUNT] =
    [const { AtomicU64::new(0) }; NATIVE_RELEASE_REASON_NAMES.len() * NATIVE_CLAIM_KIND_COUNT];
// The enum value and NTSTATUS supplement the bounded per-owner refusal counts.
static NATIVE_LAST_ROUTE_ERROR: AtomicU64 = AtomicU64::new(0);
static NATIVE_LAST_PROVIDER_STATUS: AtomicU64 = AtomicU64::new(0);

fn native_claim_kind_name(index: usize) -> &'static [u8] {
    if index < NATIVE_SECTOR_KIND_NAMES.len() {
        NATIVE_SECTOR_KIND_NAMES[index]
    } else if index == NATIVE_DISK_FILE_KIND {
        b"disk-file"
    } else {
        crate::writable_fs::native_snapshot_io::OWNER_KINDS[index - NATIVE_SECTOR_KIND_NAMES.len()]
    }
}

fn record_inter_command_gap(claim_started_ticks: u64) {
    let last_settled = NATIVE_LAST_SETTLED_TICKS.swap(0, Ordering::Relaxed);
    if last_settled != 0 {
        NATIVE_INTER_COMMAND_PHASE.record(last_settled, claim_started_ticks);
    }
}

pub(super) fn print_census() {
    let w = WAKE_LATENCY.snapshot();
    print_str(b"[census] mounted-wake samples/empty/nested/unknown/unsampled=");
    for (i, n) in [w.samples, w.empty_epochs, w.coalesced_publications,
        w.unknown_epochs, WAKE_UNSAMPLED.load(Ordering::Relaxed)].iter().enumerate() {
        if i != 0 { print_str(b"/"); } print_u64(*n);
    }
    print_str(b" pub/follow/due/service-total-ms=");
    for (i, n) in [w.published_total_100ns, w.follow_on_total_100ns,
        w.due_total_100ns, w.service_total_100ns].iter().enumerate() {
        if i != 0 { print_str(b"/"); } print_u64(*n / 10_000);
    }
    print_str(b" pub/follow-n="); print_u64(w.samples - w.follow_on_samples);
    print_str(b"/"); print_u64(w.follow_on_samples);
    for (name, bins, count) in [(b" pub".as_slice(), &w.published_buckets,
        w.samples - w.follow_on_samples), (b" follow".as_slice(), &w.follow_on_buckets,
        w.follow_on_samples)] {
        print_str(name); print_str(b"-p50/p95-bucket-upper-ms=");
        for p in [50, 95] {
            if p == 95 { print_str(b"/"); }
            match nt_time::WakeLatencySnapshot::percentile_bound(bins, count, p) {
                Some(u64::MAX) => print_str(b"50+"),
                Some(bound) => print_u64(bound / 10_000),
                None => print_str(b"none"),
            }
        }
    }
    print_str(b"\n");
    crate::mounted_volume::print_mounted_create_census();
    // Census can run in a nested completion pump: only observe atomics here.
    METADATA_CREATE_SHADOW.print(b"create");
    METADATA_DIRECTORY_SHADOW.print(b"directory");
    METADATA_READ_SHADOW.print(b"read");
    print_str(b"[census] native-data-blocks hits/misses/evictions=");
    print_u64(DATA_BLOCK_HITS.load(Ordering::Relaxed));
    print_str(b"/");
    print_u64(DATA_BLOCK_MISSES.load(Ordering::Relaxed));
    print_str(b"/");
    print_u64(DATA_BLOCK_EVICTIONS.load(Ordering::Relaxed));
    print_str(b"\n");
    print_str(b"[census] native-metadata-fence initialized/poisoned=");
    print_u64(u64::from(METADATA_FENCE_INITIALIZED.load(Ordering::Acquire)));
    print_str(b"/");
    print_u64(METADATA_FENCE_POISONS.load(Ordering::Relaxed));
    print_str(b"\n");
    print_str(b"[census] native-metadata-read-through hits=");
    print_u64(METADATA_READ_THROUGH_HITS.load(Ordering::Relaxed));
    print_str(b"\n");
    print_str(b"[census] native-metadata-cache-drain extra-hits=");
    print_u64(METADATA_EXTRA_HITS_IN_TURN.load(Ordering::Relaxed));
    print_str(b"\n");
    let published = native_disk_relation::native_storage_route();
    let retained = native_disk_relation::retained_native_storage_recheck_route();
    print_str(b"[mounted-route-census] phase=");
    print_str(if published.is_some() { b"published".as_slice() }
        else if retained.is_some() { b"retained-recheck-only".as_slice() }
        else { b"absent".as_slice() });
    if let Some(route) = published.or(retained) {
        print_str(b" mount=");
        print_u64(route.mount.value());
        print_str(b" driver=");
        print_u64(route.driver_id.raw());
        print_str(b" generation=");
        print_u64(route.key.relation.generation);
    }
    print_str(b" recheck-id=");
    print_u64(unsafe { crate::driver_launch::native_storage_relation_recheck_id() }.unwrap_or(0));
    print_str(b"\n");
    let owners = crate::writable_fs::native_snapshot_io::OWNER_KINDS.iter()
        .zip(&NATIVE_SNAPSHOT_OWNER_CENSUS)
        .map(|(owner, census)| (b"snapshot owner=".as_slice(), *owner, census));
    for (source, owner, census) in [
        (b"fat".as_slice(), b"".as_slice(), &NATIVE_FAT_CENSUS),
        (b"snapshot".as_slice(), b"".as_slice(), &NATIVE_SNAPSHOT_CENSUS),
    ].into_iter().chain(owners) {
        if !owner.is_empty() && [nt_ahci::IoOperation::Read, nt_ahci::IoOperation::Write,
            nt_ahci::IoOperation::Barrier].iter().all(|op| census.snapshot(*op).commands == 0)
        {
            continue;
        }
        print_str(b"[census] native-block source=");
        print_str(source);
        print_str(owner);
        for (label, operation) in [
            (b" read=".as_slice(), nt_ahci::IoOperation::Read),
            (b" write=".as_slice(), nt_ahci::IoOperation::Write),
            (b" flush=".as_slice(), nt_ahci::IoOperation::Barrier),
        ] {
            let sample = census.snapshot(operation);
            print_str(label);
            print_u64(sample.commands);
            print_str(b"settled/");
            print_u64(sample.sectors);
            print_str(b"requested-sec/");
            print_u64(sample.ticks / 1_000_000);
            print_str(b"Mtick/");
            print_u64(sample.failures);
            print_str(b"fail");
        }
        print_str(b"\n");
    }
    NATIVE_INSTALLED_READ_SHAPE.print();
    NATIVE_PREP_PHASE.print(b"claim-to-dispatch");
    NATIVE_DISPATCH_TERMINAL_PHASE.print(b"dispatch-to-terminal");
    NATIVE_DISPATCH_CALL_PHASE.print(b"dispatch-call");
    NATIVE_DISPATCH_RETURN_TERMINAL_PHASE.print(b"dispatch-return-to-terminal");
    NATIVE_TERMINAL_SETTLE_PHASE.print(b"terminal-to-settle");
    print_str(b"[census] native-block-phase published-claim-search=");
    print_u64(NATIVE_CLAIM_SEARCH_PHASE.commands.load(Ordering::Relaxed));
    print_str(b"attempt/");
    print_u64(NATIVE_CLAIM_SEARCH_PHASE.ticks.load(Ordering::Relaxed) / 1_000_000);
    print_str(b"total-Mtick/");
    print_u64(NATIVE_CLAIM_SEARCH_PHASE.max_ticks.load(Ordering::Relaxed) / 1_000_000);
    print_str(b"max-Mtick\n");
    NATIVE_INTER_COMMAND_PHASE.print(b"between-commands-upper-bound");
    print_str(b"[census] native-block-service guard-busy/pending-wait/");
    print_str(b"claim-hit-fresh/claim-hit-after-settle/claim-miss-fresh/claim-miss-after-settle=");
    for (index, count) in [&NATIVE_SERVICE_GUARD_BUSY, &NATIVE_SERVICE_PENDING_WAIT,
        &NATIVE_SERVICE_CLAIM_HIT_FRESH, &NATIVE_SERVICE_CLAIM_HIT_AFTER_SETTLE,
        &NATIVE_SERVICE_CLAIM_MISS_FRESH, &NATIVE_SERVICE_CLAIM_MISS_AFTER_SETTLE]
        .iter().enumerate() {
        if index != 0 { print_str(b"/"); }
        print_u64(count.load(Ordering::Relaxed));
    }
    print_str(b"\n");
    for kind in 0..NATIVE_CLAIM_KIND_COUNT {
        let selected = NATIVE_CLAIM_SELECTED[kind].load(Ordering::Relaxed);
        if selected == 0 { continue; }
        print_str(b"[census] native-block-claim kind=");
        print_str(native_claim_kind_name(kind));
        print_str(b" selected=");
        print_u64(selected);
        print_str(b"\n");
    }
    for (reason, label) in NATIVE_RELEASE_REASON_NAMES.iter().enumerate() {
        for kind in 0..NATIVE_CLAIM_KIND_COUNT {
            let count = NATIVE_RELEASE_UNENTERED[reason * NATIVE_CLAIM_KIND_COUNT + kind]
                .load(Ordering::Relaxed);
            if count == 0 { continue; }
            print_str(b"[census] native-block-release-unentered reason=");
            print_str(label);
            print_str(b" kind=");
            print_str(native_claim_kind_name(kind));
            print_str(b" count=");
            print_u64(count);
            print_str(b"\n");
        }
    }
    print_str(b"[census] native-block-release-detail route-error-ordinal/provider-status=");
    print_u64(NATIVE_LAST_ROUTE_ERROR.load(Ordering::Relaxed));
    print_str(b"/0x");
    print_hex64(NATIVE_LAST_PROVIDER_STATUS.load(Ordering::Relaxed));
    print_str(b"\n");
    let pending_irp = NATIVE_PENDING_IRP.load(Ordering::Acquire);
    if pending_irp != 0 {
        print_str(b"[census] native-block pending irp=");
        print_u64(pending_irp);
        print_str(b" source=");
        print_str(if NATIVE_PENDING_SOURCE.load(Ordering::Relaxed) == 0 {
            b"fat".as_slice()
        } else {
            b"snapshot".as_slice()
        });
        print_str(b" bytes=");
        print_u64(NATIVE_PENDING_BYTES.load(Ordering::Relaxed));
        print_str(b" outstanding-Mtick=");
        print_u64(crate::disk_census_ticks().wrapping_sub(
            NATIVE_PENDING_STARTED.load(Ordering::Relaxed)) / 1_000_000);
        print_str(b"\n");
    }
}

#[derive(Clone, Copy)]
enum SectorClaim {
    Create(crate::mounted_volume_backend::mounted_create_lookup::CreateSectorClaim),
    Overlay(nt_fs::OverlaySectorClaim),
    Read(crate::mounted_volume_backend::mounted_installed_read::ReadSectorClaim),
    Directory(crate::mounted_volume_backend::mounted_directory_lookup::DirectorySectorClaim),
}

impl SectorClaim {
    fn mount(self) -> u64 {
        match self {
            Self::Create(c) => c.mount,
            Self::Overlay(c) => c.mount,
            Self::Read(c) => c.mount,
            Self::Directory(c) => c.mount,
        }
    }

    fn sector(self) -> u32 {
        match self {
            Self::Create(c) => c.request.sector,
            Self::Overlay(c) => match c.request {
                nt_fs::OverlaySectorRequest::Parent(request) => request.sector,
                nt_fs::OverlaySectorRequest::Contents(request) => request.sector,
            },
            Self::Read(c) => c.request.sector,
            Self::Directory(c) => c.request.sector,
        }
    }

    fn release_unentered(self) {
        match self {
            Self::Create(c) => crate::mounted_volume::release_unentered_mounted_create_sector(c)
                .expect("unentered CREATE sector claim lost"),
            Self::Overlay(c) => crate::mounted_volume::release_unentered_mounted_overlay_sector(c)
                .expect("unentered overlay sector claim lost"),
            Self::Read(c) => crate::mounted_volume::release_unentered_mounted_read_sector(c)
                .expect("unentered READ sector claim lost"),
            Self::Directory(c) => crate::mounted_volume::release_unentered_mounted_directory_sector(c)
                .expect("unentered DIRECTORY sector claim lost"),
        }
    }

    fn complete(self, bytes: Result<&[u8], nt_fs::MountedSectorError>) {
        match self {
            Self::Create(c) => {
                let sector = bytes.and_then(|bytes| <&[u8; 512]>::try_from(bytes)
                    .map_err(|_| nt_fs::MountedSectorError::Fat(nt_fs::FatPathError::Corrupt)));
                let _lookup_result = crate::mounted_volume::complete_mounted_create_sector(c, sector)
                    .expect("entered CREATE sector claim lost");
            }
            Self::Overlay(c) => {
                let sector = bytes.and_then(|bytes| <&[u8; 512]>::try_from(bytes)
                    .map_err(|_| nt_fs::MountedSectorError::Fat(nt_fs::FatPathError::Corrupt)));
                crate::mounted_volume::complete_mounted_overlay_sector(c, sector)
                    .expect("entered overlay sector claim lost");
            }
            Self::Read(c) => {
                crate::mounted_volume::complete_mounted_read_sectors(c, bytes)
                    .expect("entered READ sector claim lost");
            }
            Self::Directory(c) => {
                let sector = bytes.and_then(|bytes| <&[u8; 512]>::try_from(bytes)
                    .map_err(|_| nt_fs::MountedSectorError::Fat(nt_fs::FatPathError::Corrupt)));
                crate::mounted_volume::complete_mounted_directory_sector(c, sector)
                    .expect("entered DIRECTORY sector claim lost");
            }
        }
    }

    fn complete_physical(self, bytes: Result<&[u8], nt_fs::MountedSectorError>) {
        match self {
            Self::Create(c) => {
                let sector = bytes.and_then(|bytes| <&[u8; 512]>::try_from(bytes)
                    .map_err(|_| nt_fs::MountedSectorError::Fat(nt_fs::FatPathError::Corrupt)));
                // The inner FAT error is retained for File IRP delivery; only an invalid
                // claim is an ownership violation here.
                let _lookup_result = crate::mounted_volume::complete_physical_mounted_create_sector(c, sector)
                    .expect("settled physical CREATE sector claim lost");
            }
            Self::Directory(c) => {
                Self::Directory(c).complete(bytes);
                crate::service_sec_image::mounted_installer_file_trace::sector(c.irp, c.mount, false);
            }
            claim => claim.complete(bytes),
        }
    }
}

enum WorkClaim {
    Sector(SectorClaim),
    Snapshot(crate::writable_fs::native_snapshot_io::SnapshotClaim),
    /// Pages of a paging file, or the FAT sectors that show where one fits.
    DiskFile { mount: u64, claim: nt_fs::DiskFileClaim, input: Vec<u8> },
}

fn record_entered_installed_read(claim: &WorkClaim) {
    if let WorkClaim::Sector(SectorClaim::Read(read)) = claim {
        NATIVE_INSTALLED_READ_SHAPE.record(read.sectors);
    }
}

impl WorkClaim {
    fn stage_owner(&self) -> Option<(u8, NativeBlockStageOwner)> {
        match self {
            // Classes 1–4 retain the sector kind's census order; 13 denotes snapshots.
            Self::Sector(_) => Some((u8::try_from(self.census_kind() + 1).ok()?,
                NativeBlockStageOwner::Sector)),
            Self::Snapshot(claim) => Some((13, match claim.owner_index() {
                0 => NativeBlockStageOwner::Mutation,
                1 => NativeBlockStageOwner::Relation,
                2 => NativeBlockStageOwner::Hive,
                3 => NativeBlockStageOwner::Storage,
                4 => NativeBlockStageOwner::Checkpoint,
                5 => NativeBlockStageOwner::Fold,
                6 => NativeBlockStageOwner::SystemBatch,
                _ => return None,
            })),
            Self::DiskFile { .. } => None,
        }
    }

    fn census_kind(&self) -> usize {
        match self {
            Self::Sector(SectorClaim::Create(_)) => 0,
            Self::Sector(SectorClaim::Overlay(_)) => 1,
            Self::Sector(SectorClaim::Read(_)) => 2,
            Self::Sector(SectorClaim::Directory(_)) => 3,
            Self::Snapshot(claim) => 4 + claim.owner_index(),
            Self::DiskFile { .. } => NATIVE_DISK_FILE_KIND,
        }
    }

    fn mount(&self) -> u64 {
        match self {
            Self::Sector(claim) => claim.mount(),
            Self::Snapshot(claim) => claim.mount.value(),
            Self::DiskFile { mount, .. } => *mount,
        }
    }

    fn source(&self) -> nt_fs::BlockSource {
        match self {
            Self::Sector(_) | Self::DiskFile { .. } => nt_fs::BlockSource::Fat,
            Self::Snapshot(_) => nt_fs::BlockSource::Snapshot,
        }
    }

    fn operation(&self) -> Option<nt_fs::BlockOperation> {
        match self {
            Self::Sector(SectorClaim::Read(claim)) => {
                let fs = unsafe { crate::fs_loader::exec_fs()? };
                claim.block_read_operation(fs.volume_start_lba)
            }
            Self::Sector(claim) => {
                let fs = unsafe { crate::fs_loader::exec_fs()? };
                let lba = nt_fs::checked_partition_lba(fs.volume_start_lba, claim.sector())?;
                Some(nt_fs::BlockOperation::Read { lba, sectors: 1 })
            }
            Self::Snapshot(claim) => Some(claim.operation),
            Self::DiskFile { claim, .. } => {
                let fs = unsafe { crate::fs_loader::exec_fs()? };
                let nt_fs::SectorRun { first, sectors } = claim.run;
                nt_fs::checked_partition_lba(fs.volume_start_lba, first.checked_add(sectors)?)?;
                let lba = nt_fs::checked_partition_lba(fs.volume_start_lba, first)?;
                Some(if claim.write {
                    nt_fs::BlockOperation::Write { lba, sectors }
                } else {
                    nt_fs::BlockOperation::Read { lba, sectors }
                })
            }
        }
    }

    fn mark_entered(&self) {
        if let Self::Snapshot(claim) = self {
            unsafe { crate::writable_fs::native_snapshot_io::mark_entered_native_snapshot_io(claim) }
                .expect("entered snapshot claim lost");
        }
    }

    fn release_unentered(self) {
        match self {
            Self::Sector(claim) => claim.release_unentered(),
            Self::Snapshot(claim) => unsafe {
                crate::writable_fs::native_snapshot_io::release_unentered_native_snapshot_io(claim)
            }.expect("unentered snapshot claim lost"),
            Self::DiskFile { claim, .. } =>
                crate::mounted_volume::release_unentered_disk_file_transfer(claim),
        }
    }

    fn refuse_unentered(self, status: nt_status::NtStatus) {
        match self {
            Self::Sector(claim) => claim.complete(Err(nt_fs::MountedSectorError::Provider(status))),
            Self::Snapshot(claim) => unsafe {
                crate::writable_fs::native_snapshot_io::refuse_unentered_native_snapshot_io(claim, status)
            }.expect("refused unentered snapshot claim lost"),
            Self::DiskFile { claim, .. } => crate::mounted_volume::complete_disk_file_transfer(
                claim, Err(status.raw() as u32)),
        }
    }

    fn complete(self, result: Result<&[u8], nt_status::NtStatus>) {
        match self {
            Self::Sector(claim) => claim.complete(result.map_err(nt_fs::MountedSectorError::Provider)),
            Self::DiskFile { claim, .. } => crate::mounted_volume::complete_disk_file_transfer(
                claim, result.map_err(|status| status.raw() as u32)),
            Self::Snapshot(claim) => {
                use crate::writable_fs::native_snapshot_io::SnapshotCompletion;
                let owner_kind = claim.owner_kind();
                let terminal_status = result.err().map(|status| status.raw() as u32);
                match unsafe {
                    crate::writable_fs::native_snapshot_io::complete_native_snapshot_io(claim, result)
                } {
                    Ok(SnapshotCompletion::Settled) => {},
                    Ok(SnapshotCompletion::Failed(status)) => {
                        print_str(b"[native-snapshot-terminal] owner=");
                        print_str(owner_kind);
                        print_str(b" terminal-status=0x");
                        print_hex64(terminal_status.unwrap_or(0) as u64);
                        print_str(b" owner-status=0x");
                        print_hex64(status as u64);
                        print_str(b"\n");
                    }
                    Err(_) => panic!("acknowledged snapshot owner identity lost"),
                }
            }
        }
    }

    fn complete_physical(self, result: Result<&[u8], nt_fs::MountedSectorError>) {
        match self {
            Self::Sector(claim) => claim.complete_physical(result),
            claim => claim.complete(result.map_err(nt_fs::MountedSectorError::status)),
        }
    }

    fn complete_cached(self, bytes: &[u8; 512]) {
        match self {
            Self::Sector(SectorClaim::Create(claim)) => {
                let _lookup_result = crate::mounted_volume::complete_cached_mounted_create_sector(claim, bytes)
                    .expect("copied exact CREATE sector claim lost");
            }
            Self::Sector(SectorClaim::Directory(claim)) => {
                crate::mounted_volume::complete_mounted_directory_sector(claim, Ok(bytes))
                    .expect("copied exact DIRECTORY sector claim lost");
                crate::service_sec_image::mounted_installer_file_trace::sector(claim.irp, claim.mount, true);
            }
            Self::Sector(SectorClaim::Read(claim)) => {
                crate::mounted_volume::complete_mounted_read_sectors(claim, Ok(bytes))
                    .expect("copied exact READ sector claim lost");
            }
            Self::Sector(SectorClaim::Overlay(_)) | Self::Snapshot(_) | Self::DiskFile { .. } => unreachable!("only metadata claims can use copied sectors"),
        }
    }

    fn write_input(&self) -> Option<&[u8]> {
        match self {
            Self::Snapshot(claim) => Some(&claim.input),
            Self::DiskFile { claim, input, .. } => claim.write.then_some(input.as_slice()),
            Self::Sector(_) => None,
        }
    }
}

fn observe_unentered_release(reason: NativeReleaseReason, claim: &WorkClaim) {
    let index = reason as usize * NATIVE_CLAIM_KIND_COUNT + claim.census_kind();
    NATIVE_RELEASE_UNENTERED[index].fetch_add(1, Ordering::Relaxed);
}

fn metadata_sector(claim: &WorkClaim) -> Option<(u32, &'static MetadataShadowCensus)> {
    match claim {
        WorkClaim::Sector(SectorClaim::Create(claim)) =>
            Some((claim.request.sector, &METADATA_CREATE_SHADOW)),
        WorkClaim::Sector(SectorClaim::Directory(claim)) =>
            Some((claim.request.sector, &METADATA_DIRECTORY_SHADOW)),
        WorkClaim::Sector(SectorClaim::Read(claim)) =>
            claim.installed_fat_metadata_sector().map(|sector| (sector, &METADATA_READ_SHADOW)),
        WorkClaim::Sector(SectorClaim::Overlay(_))
        | WorkClaim::Snapshot(_) | WorkClaim::DiskFile { .. } => None,
    }
}

unsafe fn metadata_shadow_for(route: native_disk_relation::NativeStorageRoute)
    -> &'static mut nt_fs::InstalledMetadataSectorCache<MetadataKey, 512>
{
    let key = (route.mount.value(), route.key);
    let cache = &mut *core::ptr::addr_of_mut!(METADATA_SHADOW);
    let active = &mut *core::ptr::addr_of_mut!(METADATA_SHADOW_ROUTE);
    if *active != Some(key) {
        cache.invalidate();
        (&mut *core::ptr::addr_of_mut!(DATA_BLOCKS)).invalidate();
        *active = Some(key);
    }
    cache
}

fn metadata_disk(route: nt_io_manager::scsi_srb_transport::ScsiSrbRoute) -> MetadataDisk {
    (route.provider, route.pdo, route.provider_pdo)
}

unsafe fn metadata_fence_for(route: native_disk_relation::NativeStorageRoute)
    -> Option<&'static nt_fs::InstalledMetadataReadThroughFence<MetadataDisk, MetadataKey>>
{
    let slot = &mut *core::ptr::addr_of_mut!(METADATA_FENCE);
    if slot.is_none() {
        if crate::fs_loader::exec_fs_mount_identity() != Some(route.mount) { return None; }
        let fat = crate::fs_loader::exec_fs()?;
        let installed = nt_fs::PhysicalSectorRange::new(
            fat.volume_start_lba, u64::from(fat.total_sectors))?;
        let reserve = crate::writable_fs::snapshot_storage::published_physical_range(route.mount)
            .and_then(|(start, sectors)| nt_fs::PhysicalSectorRange::new(start, sectors));
        *slot = nt_fs::InstalledMetadataReadThroughFence::new(
            metadata_disk(route.scsi), (route.mount.value(), route.key), installed, reserve);
        METADATA_FENCE_INITIALIZED.store(slot.is_some(), Ordering::Release);
    }
    slot.as_ref()
}

fn print_srb_effect_shape(srb: &[u8]) {
    print_str(b" srb cdb-len/flags/transfer/cdb1/cdb2/cdb3/cdb4/cdb5=");
    print_u64(u64::from(srb.get(0x0a).copied().unwrap_or(0)));
    print_str(b"/");
    print_u64(srb.get(0x0c..0x10)
        .and_then(|bytes| <[u8; 4]>::try_from(bytes).ok())
        .map(u32::from_le_bytes).unwrap_or(0) as u64);
    print_str(b"/");
    print_u64(srb.get(0x10..0x14)
        .and_then(|bytes| <[u8; 4]>::try_from(bytes).ok())
        .map(u32::from_le_bytes).unwrap_or(0) as u64);
    for offset in 0x49..=0x4d {
        print_str(b"/");
        print_u64(u64::from(srb.get(offset).copied().unwrap_or(0)));
    }
}

/// Called after the canonical File IRP has captured its physical stack, before provider entry.
/// The irreversible poison prevents a read from refilling the shadow while a write remains
/// pending or uncertain. This runs in Executive memory, where the metadata bytes are owned.
pub(super) unsafe fn before_external_scsi_effect(
    prepared: &nt_io_manager::detached_file_irp::PreparedExternalFileIrp,
    stack: &[(nt_io_manager::DeviceId, nt_io_manager::DriverId)],
) {
    let Some(route) = native_disk_relation::native_storage_route()
        .or_else(|| native_disk_relation::retained_native_storage_recheck_route()) else { return; };
    let targets_disk = stack.iter().any(|(device, _)| *device == route.scsi.pdo);
    let projection = prepared.projection();
    let effect = match &projection.parameters {
        IoParameters::Scsi(parameters) if metadata_disk(parameters.route) == metadata_disk(route.scsi) =>
            nt_fs::PossibleScsiEffect::from_legacy_srb(&parameters.srb),
        // The commands that an open or a close makes the disk's drivers send come here as SRBs.
        IoParameters::Create(_) | IoParameters::Cleanup | IoParameters::Close | IoParameters::Read(_)
            if targets_disk => nt_fs::PossibleScsiEffect::ProvenReadOnly,
        IoParameters::DeviceControl(parameters) if targets_disk =>
            nt_fs::PossibleScsiEffect::from_disk_device_control(
                parameters.ioctl_code, parameters.input_len, parameters.output_len),
        _ if targets_disk => nt_fs::PossibleScsiEffect::PossiblyMutating,
        _ => return,
    };
    if matches!(effect, nt_fs::PossibleScsiEffect::Write { lba, sectors }
        if crate::mounted_volume::is_disk_file_write(lba, sectors))
    {
        return;
    }
    if matches!(effect, nt_fs::PossibleScsiEffect::PossiblyMutating) {
        if let IoParameters::DeviceControl(parameters) = &projection.parameters {
            if UNCLASSIFIED_CONTROL_TRACES.fetch_add(1, Ordering::Relaxed) < 32 {
                print_str(b"[native-metadata-unclassified-control] code/input/output=");
                print_hex(parameters.ioctl_code);
                print_str(b"/"); print_u64(u64::from(parameters.input_len));
                print_str(b"/"); print_u64(u64::from(parameters.output_len));
                print_str(b"\n");
            }
        }
        if let IoParameters::Scsi(parameters) = &projection.parameters {
            if metadata_disk(parameters.route) == metadata_disk(route.scsi) {
                let opcode = parameters.srb.get(0x48).copied().unwrap_or(0);
                let occurrence = UNCLASSIFIED_SRB_TRACES[usize::from(opcode)]
                    .fetch_add(1, Ordering::Relaxed);
                if occurrence < 2 {
                    print_str(b"[native-metadata-unclassified-srb] occurrence/opcode/irp=");
                    print_u64(occurrence + 1);
                    print_str(b"/");
                    print_u64(u64::from(opcode));
                    print_str(b"/");
                    print_u64(prepared.irp_id().raw());
                    print_srb_effect_shape(&parameters.srb);
                    print_str(b"\n");
                }
            }
        }
    }
    let Some(fence) = metadata_fence_for(route) else { return; };
    let was_poisoned = fence.poisoned();
    fence.before_effect(&metadata_disk(route.scsi), effect);
    if !was_poisoned && fence.poisoned() {
        (&mut *core::ptr::addr_of_mut!(METADATA_SHADOW)).invalidate();
        (&mut *core::ptr::addr_of_mut!(DATA_BLOCKS)).invalidate();
        METADATA_FENCE_POISONS.fetch_add(1, Ordering::Relaxed);
        print_str(b"[native-metadata-fence] poisoned before irp/major/code/input/output=");
        print_u64(prepared.irp_id().raw());
        print_str(b"/");
        print_u64(u64::from(projection.major));
        print_str(b"/");
        print_u64(match &projection.parameters {
            IoParameters::Scsi(parameters) => u64::from(parameters.srb.get(0x48).copied().unwrap_or(0)),
            IoParameters::DeviceControl(parameters)
            | IoParameters::InternalDeviceControl(parameters) => u64::from(parameters.ioctl_code),
            _ => 0,
        });
        print_str(b"/");
        print_u64(match &projection.parameters {
            IoParameters::DeviceControl(parameters)
            | IoParameters::InternalDeviceControl(parameters) => u64::from(parameters.input_len),
            _ => 0,
        });
        print_str(b"/");
        print_u64(match &projection.parameters {
            IoParameters::DeviceControl(parameters)
            | IoParameters::InternalDeviceControl(parameters) => u64::from(parameters.output_len),
            _ => 0,
        });
        if let IoParameters::Scsi(parameters) = &projection.parameters {
            print_srb_effect_shape(&parameters.srb);
        }
        print_str(b"\n");
    }
}

unsafe fn observe_metadata_shadow(
    route: native_disk_relation::NativeStorageRoute, claim: &WorkClaim,
) {
    let Some((sector, census)) = metadata_sector(claim) else { return; };
    let key = (route.mount.value(), route.key);
    let hit = metadata_shadow_for(route).lookup(key, sector).is_some();
    if hit { census.hits.fetch_add(1, Ordering::Relaxed); }
    else { census.misses.fetch_add(1, Ordering::Relaxed); }
}

/// A sector of the installed volume that an earlier authenticated read left here. The route and
/// the write fence are checked for each sector, as for a queued claim.
pub(crate) fn held_installed_sector(mount: u64, request: nt_fs::FatRangeRequest) -> Option<[u8; 512]> {
    let route = native_disk_relation::native_storage_route()
        .filter(|route| route.mount.value() == mount)?;
    let key = (mount, route.key);
    unsafe {
        if !metadata_fence_for(route)?.eligible(&metadata_disk(route.scsi), &key) { return None; }
        let metadata = metadata_shadow_for(route);
        match request.kind {
            nt_fs::FatRangeRequestKind::Fat => {
                let held = metadata.lookup(key, request.sector).copied();
                if held.is_some() { METADATA_READ_SHADOW.hits.fetch_add(1, Ordering::Relaxed); }
                held
            }
            nt_fs::FatRangeRequestKind::Data => {
                let held = (&mut *core::ptr::addr_of_mut!(DATA_BLOCKS)).lookup(key, request.sector);
                let count = if held.is_some() { &DATA_BLOCK_HITS } else { &DATA_BLOCK_MISSES };
                count.fetch_add(1, Ordering::Relaxed);
                held
            }
        }
    }
}

unsafe fn publish_data_blocks(
    route: native_disk_relation::NativeStorageRoute, claim: &WorkClaim, bytes: &[u8],
) {
    let WorkClaim::Sector(SectorClaim::Read(read)) = claim else { return; };
    let Some((first, block)) = read.shared_data_block() else { return; };
    let key = (route.mount.value(), route.key);
    metadata_shadow_for(route); // Drops the blocks of another route.
    let dropped = (&mut *core::ptr::addr_of_mut!(DATA_BLOCKS)).publish(key, first, block, bytes);
    DATA_BLOCK_EVICTIONS.fetch_add(dropped as u64, Ordering::Relaxed);
}

unsafe fn publish_metadata_shadow(
    route: native_disk_relation::NativeStorageRoute, claim: &WorkClaim, bytes: &[u8],
) {
    let Some((sector, census)) = metadata_sector(claim) else { return; };
    let Ok(bytes) = <&[u8; 512]>::try_from(bytes) else { return; };
    let key = (route.mount.value(), route.key);
    if metadata_shadow_for(route).publish(key, sector, bytes) {
        census.evictions.fetch_add(1, Ordering::Relaxed);
    }
}

struct Terminal {
    status: nt_status::NtStatus,
    packet: Vec<u8>,
}

struct Pending {
    claim: WorkClaim,
    ticket: nt_fs::NativeBlockTicket,
    route: native_disk_relation::NativeStorageRoute,
    command: ScsiBlockCommand,
    irp: IrpId,
    requestor_tid: u64,
    terminal: Option<Terminal>,
    started_ticks: u64,
    dispatch_returned_ticks: u64,
    terminal_ticks: u64,
    stage: Option<NativeBlockStagePending>,
}

static mut PENDING: Option<Pending> = None;
static mut SNAPSHOT_FIRST: bool = false;

pub(super) fn pending_physical_irp() -> bool {
    unsafe { (&*core::ptr::addr_of!(PENDING)).as_ref()
        .is_some_and(|pending| pending.irp.raw() != 0) }
}

/// Atomic observation only: the receive boundary may run inside a completion pump.
pub(super) fn pending_physical_irp_id() -> u64 {
    NATIVE_PENDING_IRP.load(Ordering::Acquire)
}

pub(super) fn print_quiesce_snapshot() {
    print_str(b"[quiesce-native-block] mounted-create-outstanding=");
    print_u64(crate::mounted_volume::mounted_create_outstanding() as u64);
    print_str(b" mounted-read-outstanding=");
    print_u64(crate::mounted_volume::mounted_read_outstanding() as u64);
    print_str(b" physical-pending-irp=");
    let pending_irp = NATIVE_PENDING_IRP.load(Ordering::Acquire);
    print_u64(pending_irp);
    if pending_irp != 0 {
        print_str(b" source=");
        print_str(if NATIVE_PENDING_SOURCE.load(Ordering::Relaxed) == 0 {
            b"fat".as_slice()
        } else { b"snapshot".as_slice() });
        print_str(b" bytes=");
        print_u64(NATIVE_PENDING_BYTES.load(Ordering::Relaxed));
        print_str(b" outstanding-Mtick=");
        print_u64(crate::disk_census_ticks().wrapping_sub(
            NATIVE_PENDING_STARTED.load(Ordering::Relaxed)) / 1_000_000);
    }
    print_str(b"\n");
}

fn next_sector_claim() -> Option<WorkClaim> {
    crate::mounted_volume::claim_mounted_create_sector()
        .map(SectorClaim::Create)
        .or_else(|| crate::mounted_volume::claim_mounted_overlay_sector().map(SectorClaim::Overlay))
        .or_else(|| crate::mounted_volume::claim_mounted_read_sectors().map(SectorClaim::Read))
        .or_else(|| crate::mounted_volume::claim_mounted_directory_sector().map(SectorClaim::Directory))
        .map(WorkClaim::Sector)
}

/// Queued outer-only work sharing the mounted retry wake. The SYSTEM batch has its own
/// wake but still shares the physical slot and the outer holder/claim policy.
fn queued_timer_work() -> bool {
    native_disk_relation::native_storage_route().is_some()
        && crate::outer_native_io::OuterNativeIo {
            sector: crate::mounted_volume::mounted_sector_claimable() == Some(true),
            background_snapshot: unsafe {
                crate::writable_fs::native_snapshot_io::background_non_batch_io_queued()
            },
        }
        .queued()
}

fn claimable_timer_work() -> bool {
    (unsafe { (&*core::ptr::addr_of!(PENDING)).is_none() }) && queued_timer_work()
}

/// Called just before a newly admitted nonbatch background owner publishes its Work row.
/// Only a conclusive empty shared backlog permits replacing the old coalesced wake.
/// An unknown sector borrow, an existing owner or an already-notified live demand keeps
/// its publication. The physical slot does not determine whether queued work is new.
pub(super) fn background_needs_new_wake() -> bool {
    crate::mounted_volume::mounted_sector_claimable() == Some(false)
        && !unsafe { crate::writable_fs::native_snapshot_io::background_non_batch_io_queued() }
}

fn batch_timer_slot_available() -> bool {
    (unsafe { (&*core::ptr::addr_of!(PENDING)).is_none() })
        && native_disk_relation::native_storage_route().is_some()
}

fn batch_timer_available() -> bool {
    !SERVICE_ACTIVE.load(Ordering::Acquire) && batch_timer_slot_available()
}

pub(super) fn publish_wake(now_100ns: u64) {
    // Publishing demand is legal during an entered service, but its slot may be borrowed.
    if !SERVICE_ACTIVE.load(Ordering::Acquire) && claimable_timer_work() {
        WAKE_LATENCY.publish(now_100ns, now_100ns);
    } else {
        WAKE_UNSAMPLED.fetch_add(1, Ordering::Relaxed);
    }
    WAKE.publish(now_100ns);
}

pub(super) fn wake_due(now_100ns: u64) -> u64 {
    let epoch = WAKE_LATENCY.current_epoch();
    let due = WAKE.wake_due(now_100ns, claimable_timer_work());
    if due { if let Some(epoch) = epoch { WAKE_LATENCY.due(epoch, now_100ns); } }
    let batch_due = batch_timer_available() && batch::timer_wake_due(now_100ns);
    u64::from(due || batch_due)
}

/// A nested timer may have marked the queued sector notified while the physical caller keeps
/// the root loop unavailable. Only the outer service owner can claim the sector; yielding the
/// exact nested frame lets that owner resume without sending another timer notification.
pub(super) fn nested_ready() -> bool {
    if NATIVE_PENDING_IRP.load(Ordering::Acquire) != 0 {
        return false;
    }
    let shared = queued_timer_work();
    let batch_ready = batch_timer_slot_available() && unsafe { batch::outer_io_queued() };
    if !shared && !batch_ready {
        return false;
    }
    let now = monotonic_time_100ns();
    (shared && WAKE.due_for_outer(now, true))
        || (batch_ready && batch::timer_due_for_outer(now))
}

pub(super) fn shared_timer_deadline(_now_100ns: u64) -> Option<u64> {
    let claimable = claimable_timer_work();
    if !claimable && crate::mounted_volume::mounted_sector_claimable() == Some(false) {
        if let Some(epoch) = WAKE_LATENCY.current_epoch() { WAKE_LATENCY.empty(epoch); }
    }
    WAKE.next_deadline(claimable)
}

pub(super) fn batch_timer_deadline(_now_100ns: u64) -> Option<u64> {
    if batch_timer_available() { batch::timer_next_deadline() } else { None }
}

pub(super) fn batch_timer_publication(now_100ns: u64) -> Option<u64> {
    if batch_timer_available() { batch::timer_due_publication(now_100ns) } else { None }
}

// Other consumers use the earliest mounted deadline. Root-polled owners must keep
// both rows so a parked guard cannot hide new batch demand behind an old due sector.
pub(super) fn next_deadline(now_100ns: u64) -> Option<u64> {
    match (shared_timer_deadline(now_100ns), batch_timer_deadline(now_100ns)) {
        (Some(shared), Some(batch)) => Some(shared.min(batch)),
        (Some(deadline), None) | (None, Some(deadline)) => Some(deadline),
        (None, None) => None,
    }
}

/// Paging I/O goes ahead of other File work, which may be waiting for the memory it frees.
fn next_volume_claim() -> Option<WorkClaim> {
    unsafe { crate::fs_loader::exec_fs_mount_identity() }
        .and_then(|mount| crate::mounted_volume::claim_disk_file_transfer()
            .map(|(claim, input)| WorkClaim::DiskFile { mount: mount.value(), claim, input }))
        .or_else(next_sector_claim)
}

unsafe fn next_claim() -> Option<WorkClaim> {
    let snapshot = || crate::writable_fs::native_snapshot_io::claim_next_native_snapshot_io()
        .map(WorkClaim::Snapshot);
    let claim = if *core::ptr::addr_of!(SNAPSHOT_FIRST) {
        snapshot().or_else(next_volume_claim)
    } else {
        next_volume_claim().or_else(snapshot)
    };
    if let Some(claim) = claim.as_ref() {
        NATIVE_CLAIM_SELECTED[claim.census_kind()].fetch_add(1, Ordering::Relaxed);
        *core::ptr::addr_of_mut!(SNAPSHOT_FIRST) = !*core::ptr::addr_of!(SNAPSHOT_FIRST);
    }
    claim
}

fn packet_capacity(command: &ScsiBlockCommand) -> Option<usize> {
    64usize.checked_add(nt_io_manager::scsi_srb_transport::WDM_X64_LEGACY_SRB_SIZE)?
        .checked_add(command.data_len() as usize)?
        .checked_add(command.sense_len() as usize)
}

fn terminal_data<'a>(
    command: &ScsiBlockCommand,
    route: nt_io_manager::scsi_srb_transport::ScsiSrbRoute,
    irp: IrpId,
    terminal: &'a Terminal,
) -> Result<&'a [u8], nt_fs::MountedSectorError> {
    if !terminal.status.is_success() {
        return Err(nt_fs::MountedSectorError::Provider(terminal.status));
    }
    let packet = decode_scsi_completion(&terminal.packet, route, irp)
        .map_err(|_| nt_fs::MountedSectorError::Transport)?;
    command.verify_completion(packet.srb, packet.data.len())
        .map_err(|_| nt_fs::MountedSectorError::Transport)?;
    match command.kind() {
        nt_io_manager::scsi_block_command::BlockCommandKind::Read => Ok(packet.data),
        nt_io_manager::scsi_block_command::BlockCommandKind::Write
        | nt_io_manager::scsi_block_command::BlockCommandKind::Flush => Ok(&[]),
        nt_io_manager::scsi_block_command::BlockCommandKind::Capacity =>
            Err(nt_fs::MountedSectorError::Transport),
    }
}

fn settle(pending: Pending, terminal: Terminal) {
    let result = terminal_data(&pending.command, pending.route.scsi, pending.irp, &terminal);
    let operation = match pending.command.kind() {
        nt_io_manager::scsi_block_command::BlockCommandKind::Read => nt_ahci::IoOperation::Read,
        nt_io_manager::scsi_block_command::BlockCommandKind::Write => nt_ahci::IoOperation::Write,
        nt_io_manager::scsi_block_command::BlockCommandKind::Flush => nt_ahci::IoOperation::Barrier,
        nt_io_manager::scsi_block_command::BlockCommandKind::Capacity => unreachable!("mounted block capacity request"),
    };
    let census = match pending.claim.source() {
        nt_fs::BlockSource::Fat => &NATIVE_FAT_CENSUS,
        nt_fs::BlockSource::Snapshot => &NATIVE_SNAPSHOT_CENSUS,
    };
    let settled_ticks = crate::disk_census_ticks();
    let sectors = (pending.command.data_len() / 512) as u64;
    census.record(operation, pending.started_ticks, settled_ticks, sectors, result.is_err());
    if let WorkClaim::Snapshot(claim) = &pending.claim {
        NATIVE_SNAPSHOT_OWNER_CENSUS[claim.owner_index()].record(
            operation, pending.started_ticks, settled_ticks, sectors, result.is_err());
    }
    if result.is_ok() {
        crate::fs_loader::complete_exec_native_block(pending.ticket, pending.command.data_len() as u64)
            .expect("exact native block ticket lost");
    } else {
        crate::fs_loader::complete_exec_native_block_failure(pending.ticket)
            .expect("exact failed native block ticket lost");
    }
    // Returned commands are terminal inline; pending commands reach settle only after the
    // authenticated completion and strict ACK in poll_pending. Never publish a refused or
    // malformed packet, and never shadow writable overlay or snapshot sectors.
    if let Ok(bytes) = &result {
        unsafe {
            publish_metadata_shadow(pending.route, &pending.claim, bytes);
            publish_data_blocks(pending.route, &pending.claim, bytes);
        }
    }
    pending.claim.complete_physical(result);
    let finished = crate::disk_census_ticks();
    NATIVE_TERMINAL_SETTLE_PHASE.record(pending.terminal_ticks, finished);
    NATIVE_LAST_SETTLED_TICKS.store(finished, Ordering::Relaxed);
}

unsafe fn poll_pending() -> usize {
    let slot = &mut *core::ptr::addr_of_mut!(PENDING);
    let Some(pending) = slot.as_mut() else { return 0; };
    if pending.terminal.is_none() {
        let Some(completion) = completed_device_control_irp_exact(pending.irp.raw()) else {
            return 0;
        };
        if completion.client_id != IO_MANAGER_COMPONENT_ID
            || completion.driver_id != pending.route.driver_id.raw()
            || completion.completion_driver_id != pending.route.driver_id.raw()
            || completion.device_id != pending.route.scsi.pdo.raw()
            || completion.completion_device_id != pending.route.scsi.pdo.raw()
            || completion.requestor_tid != pending.requestor_tid
            || completion.major != major::IRP_MJ_INTERNAL_DEVICE_CONTROL
        {
            // Identity uncertainty retains the ticket and packet; a numeric IRP is not proof.
            return 0;
        }
        if let Some(stage) = pending.stage.as_mut() {
            if stage.terminal_at.is_none() {
                stage.terminal_at = crate::diagnostic_time_100ns();
            }
        }
        let status = nt_status::NtStatus(completion.status as i32);
        let mut packet = Vec::new();
        if status.is_success() {
            let Some(capacity) = packet_capacity(&pending.command) else { return 0; };
            if packet.try_reserve_exact(capacity).is_err() { return 0; }
            packet.resize(capacity, 0);
            if crate::completion_retry::retried(copy_completed_irp_output_exact(pending.irp.raw(), 0, &mut packet)) != Ok(capacity) {
                return 0;
            }
        }
        pending.terminal = Some(Terminal { status, packet });
        pending.terminal_ticks = crate::disk_census_ticks();
        NATIVE_DISPATCH_TERMINAL_PHASE.record(pending.started_ticks, pending.terminal_ticks);
        NATIVE_DISPATCH_RETURN_TERMINAL_PHASE.record(
            pending.dispatch_returned_ticks, pending.terminal_ticks,
        );
    }
    if crate::completion_retry::retried(acknowledge_completed_irp_strict(pending.irp.raw())).is_err() {
        return 0;
    }
    let acknowledged_at_100ns = crate::diagnostic_time_100ns();
    let mut pending = slot.take().expect("acknowledged native sector owner disappeared");
    NATIVE_PENDING_IRP.store(0, Ordering::Release);
    let stage = pending.stage.take();
    let terminal = pending.terminal.take().unwrap();
    settle(pending, terminal);
    if let Some(observation) = stage.and_then(|stage| {
        stage.complete(acknowledged_at_100ns, crate::diagnostic_time_100ns())
    }) {
        observe_native_block_stage(observation);
    }
    1
}

// Native dispatch may enter a hosted component pump before its IRP is returned. A nested
// receive may then service a retained header recheck, but must not reenter this executor while
// the first command still owns its unreturned dispatch and physical ticket.
static SERVICE_ACTIVE: AtomicBool = AtomicBool::new(false);

struct NativeServiceGuard {
    wake_attempt: Option<nt_time::RetryWakeAttempt<'static>>,
    batch_attempt: Option<nt_time::RetryWakeAttempt<'static>>,
    /// This turn settled or entered a command, so work it left is a next step, not a retry.
    progressed: bool,
}

impl NativeServiceGuard {
    fn enter() -> Option<Self> {
        SERVICE_ACTIVE.compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .ok().map(|_| {
                if claimable_timer_work() {
                    if let Some(epoch) = WAKE_LATENCY.current_epoch() {
                        WAKE_LATENCY.service(epoch, monotonic_time_100ns());
                    }
                }
                Self {
                    // Snapshot the published retry even while a physical command is pending.
                    // Settling it may expose another already-queued sector without a new publish.
                    wake_attempt: WAKE.begin_redrive(monotonic_time_100ns(), queued_timer_work()),
                    batch_attempt: if native_disk_relation::native_storage_route().is_some() {
                        batch::begin_timer_redrive(monotonic_time_100ns())
                    } else {
                        None
                    },
                    progressed: false,
                }
            })
    }
}

impl Drop for NativeServiceGuard {
    fn drop(&mut self) {
        if let Some(attempt) = self.wake_attempt.take() {
            let now = monotonic_time_100ns();
            let delay = if self.progressed { 0 } else { MOUNTED_RETRY_DELAY_100NS };
            let deadline = now.saturating_add(delay);
            if claimable_timer_work() && attempt.retry_at(deadline) {
                if let Some(epoch) = WAKE_LATENCY.current_epoch() {
                    WAKE_LATENCY.reschedule(epoch, deadline);
                } else { WAKE_LATENCY.follow_on(now, deadline); }
                crate::service_sec_image::request_mounted_native_timer_rearm_after_service();
            }
        }
        if let Some(attempt) = self.batch_attempt.take() {
            // An unchanged, due owner may need another attempt. A terminal ACK or a
            // certified new refusal publishes its own wake and defeats the old attempt.
            if batch_timer_slot_available() && unsafe { batch::outer_io_queued() }
                && attempt.retry_at(monotonic_time_100ns().saturating_add(MOUNTED_RETRY_DELAY_100NS))
            {
                crate::service_sec_image::request_mounted_native_timer_rearm_after_service();
            }
        }
        if crate::mounted_volume::mounted_sector_claimable() == Some(false) {
            if let Some(epoch) = WAKE_LATENCY.current_epoch() { WAKE_LATENCY.empty(epoch); }
        }
        SERVICE_ACTIVE.store(false, Ordering::Release);
    }
}

/// Complete bounded cached claims and drive at most one physical command per service turn.
/// Backends only publish claims.
pub(super) unsafe fn service() -> usize {
    let Some(mut guard) = NativeServiceGuard::enter() else {
        NATIVE_SERVICE_GUARD_BUSY.fetch_add(1, Ordering::Relaxed);
        return 0;
    };
    let progress = service_entered();
    guard.progressed = progress != 0;
    progress
}

unsafe fn service_entered() -> usize {
    let settled = if (&*core::ptr::addr_of!(PENDING)).is_some() {
        let settled = poll_pending();
        if settled == 0 {
            NATIVE_SERVICE_PENDING_WAIT.fetch_add(1, Ordering::Relaxed);
            return 0;
        }
        settled
    } else { 0 };
    // The adapter's transfer limit is asked once per published route, between commands.
    let settled = match native_disk_relation::native_storage_route() {
        Some(route) => settled.saturating_add(super::native_storage_transfer_limit::service(route)),
        None => settled,
    };
    if native_disk_relation::native_storage_route().is_some() {
        let mut first_claim = true;
        let mut cached_in_turn = 0usize;
        // Each cached completion may synchronously publish another FAT lookup sector.
        // Reacquire the published physical route before each claim; the first non-cache
        // result ends this turn even if its provider returned inline or refused entry.
        let driven = drain_cached_claims(CACHE_CLAIMS_PER_TURN,
            || {
                let route = native_disk_relation::native_storage_route()?;
                let search_started = crate::disk_census_ticks();
                let epoch = WAKE_LATENCY.current_epoch();
                let claim = next_claim();
                if matches!(claim.as_ref(), Some(WorkClaim::Sector(_))) {
                    if let Some(epoch) = epoch { WAKE_LATENCY.claim_sector(epoch, monotonic_time_100ns()); }
                }
                NATIVE_CLAIM_SEARCH_PHASE.record(search_started, crate::disk_census_ticks());
                if first_claim {
                    if claim.is_some() {
                        if settled == 0 {
                            NATIVE_SERVICE_CLAIM_HIT_FRESH.fetch_add(1, Ordering::Relaxed);
                        } else {
                            NATIVE_SERVICE_CLAIM_HIT_AFTER_SETTLE.fetch_add(1, Ordering::Relaxed);
                        }
                    } else if settled == 0 {
                        NATIVE_SERVICE_CLAIM_MISS_FRESH.fetch_add(1, Ordering::Relaxed);
                    } else {
                        NATIVE_SERVICE_CLAIM_MISS_AFTER_SETTLE.fetch_add(1, Ordering::Relaxed);
                    }
                    first_claim = false;
                }
                claim.map(|claim| (route, claim))
            },
            |(route, claim)| {
                let result = dispatch_claim(route, claim, None);
                if result == CacheClaimStep::Cached { cached_in_turn += 1; }
                result
            });
        METADATA_EXTRA_HITS_IN_TURN.fetch_add(
            cached_in_turn.saturating_sub(1) as u64, Ordering::Relaxed);
        return settled.saturating_add(driven);
    }
    let Some(route) = native_disk_relation::retained_native_storage_recheck_route() else {
        return settled;
    };
    let Some(wal_authority) = retained_native_storage_wal_scsi_authority(route) else {
        return settled;
    };
    let claim = crate::driver_launch::native_storage_relation_recheck_id()
        .and_then(|id| crate::writable_fs::native_snapshot_io::claim_relation_header_recheck(id))
        .or_else(|| crate::writable_fs::native_snapshot_io::claim_retained_relation_wal_io())
        // The relation waits for the registry owner ahead of it, whose storage is served here.
        .or_else(|| storage_relation_waits_for_registry()
            .then(|| crate::writable_fs::native_snapshot_io::claim_next_native_snapshot_io())
            .flatten());
    let Some(claim) = claim.map(WorkClaim::Snapshot) else { return settled; };
    settled.saturating_add(dispatch_claim(route, claim, wal_authority).progress())
}

/// Under a parked Receive parent, drain an already-entered physical command through its exact
/// completion/ACK. When that single slot is vacant, admit only the selected registry owner's
/// command under the published native route, or the one its waiting relation lends.
unsafe fn service_registry_exact(
    id: u64,
    selected: fn() -> Option<u64>,
    claim: unsafe fn(u64) -> Option<crate::writable_fs::native_snapshot_io::SnapshotClaim>,
) -> usize {
    if id == 0 || selected() != Some(id) {
        return 0;
    }
    let Some(_guard) = NativeServiceGuard::enter() else { return 0; };
    if (&*core::ptr::addr_of!(PENDING)).is_some() {
        return poll_pending();
    }
    let Some((route, authority)) = registry_storage_route() else { return 0; };
    let Some(claim) = claim(id) else { return 0; };
    dispatch_claim(route, WorkClaim::Snapshot(claim), authority).progress()
}

/// A parked reserve holder may free the occupied slot through its existing physical owner.
/// Background commands may be polled while pending. A foreground command needs its retained
/// terminal or an exact, non-consuming READY hint before this pass may poll it. The hint alone
/// authorizes no copy, ACK or reclamation: `poll_pending` authenticates the actual completion.
unsafe fn pending_settleable_for_holder() -> bool {
    (&*core::ptr::addr_of!(PENDING)).as_ref().is_some_and(|pending| {
        matches!(&pending.claim, WorkClaim::Snapshot(claim) if claim.is_background())
            || pending.terminal.is_some()
            || nested_device_control_completion_ready_exact(pending.irp.raw())
    })
}

/// A mounted sector the outer owner would serve before the background holder. None can be
/// served while the route is hidden, so a queued one does not hold the holder back. Nor does it
/// while a driver's registry write waits for the holder's reserve: the frame with that write can
/// be the one that keeps the outer owner out, as a DriverEntry does, and all three would wait for
/// good (#494).
fn sector_ahead_of_holder() -> Option<bool> {
    if native_disk_relation::native_storage_route().is_none() { return Some(false); }
    crate::mounted_volume::mounted_sector_claimable()
        .map(|queued| queued && !crate::registry_mutation_work::provider_write_awaits_reserve())
}

/// What a nested frame may do for the background snapshot owner that holds the reserve.
/// Foreground admission keeps priority over the single physical slot. A terminal foreground
/// command occupying it can be settled by its exact physical owner without claiming new work.
/// Once vacant, a queued mounted sector keeps priority while the outer owner can run.
/// The exclusive parked AddDevice turn instead lets its reserve dependency progress.
pub(super) unsafe fn background_holder_ready(scope: BackgroundHolderScope) -> bool {
    // A nested registry wait can run inside native dispatch or completion IPC.
    // That service guard already owns its slot; do not borrow PENDING across it.
    if SERVICE_ACTIVE.load(Ordering::Acquire)
        || (scope == BackgroundHolderScope::ParkedTurn
            && crate::spawn_hosts::shared_ingress::owner::runtime::running_lane().is_some())
        || registry_storage_route().is_none()
        || !crate::writable_fs::native_snapshot_io::background_owner_holds_reserve()
    {
        return false;
    }
    scope.step(
        (&*core::ptr::addr_of!(PENDING)).is_some(),
        pending_settleable_for_holder(),
        sector_ahead_of_holder(),
        crate::writable_fs::native_snapshot_io::background_outer_io_queued(),
    ) != crate::outer_native_io::BackgroundHolderStep::None
}

/// Under a parked nested parent, advance the background snapshot owner that holds the reserve:
/// settle the existing physical command through its exact completion/ACK, or enter the holder's
/// next command in the vacant slot. Foreground work waiting on that reserve can then be admitted.
/// Background-holder settle polls (#348): how many found the pending command's completion
/// already recorded before their own I/O-manager pump, and how many followed another pump
/// pass since the previous poll. Decides whether a pump-owned edge can gate the poll.
static HOLDER_SETTLE_POLLS: AtomicU64 = AtomicU64::new(0);
static HOLDER_SETTLE_PROGRESS: AtomicU64 = AtomicU64::new(0);
static HOLDER_VISIBLE_BEFORE_PUMP: AtomicU64 = AtomicU64::new(0);
static HOLDER_OTHER_PUMP_BETWEEN: AtomicU64 = AtomicU64::new(0);
static HOLDER_LAST_PUMP: AtomicU64 = AtomicU64::new(0);
static HOLDER_GUARD_BUSY: AtomicU64 = AtomicU64::new(0);
static HOLDER_STEP_NONE: AtomicU64 = AtomicU64::new(0);
static HOLDER_CLAIM_MISS: AtomicU64 = AtomicU64::new(0);
static HOLDER_DISPATCH_ZERO: AtomicU64 = AtomicU64::new(0);
static HOLDER_FOREGROUND_SETTLED_TRACE_N: AtomicU64 = AtomicU64::new(0);

#[cold]
#[inline(never)]
fn trace_holder_foreground_settled(irp: u64, ticket: u64, kind: usize, progress: usize) {
    if HOLDER_FOREGROUND_SETTLED_TRACE_N.fetch_add(1, Ordering::Relaxed) < 8 {
        crate::serial_records::print_exact_line(format_args!(
            "[native-holder-foreground-settled] irp={} ticket={} kind={} progress={}",
            irp, ticket, kind, progress));
    }
}

#[cold]
#[inline(never)]
fn trace_holder_parked_retry_parent(progress: usize) {
    static SAMPLES: AtomicU64 = AtomicU64::new(0);
    if SAMPLES.fetch_add(1, Ordering::Relaxed) < 8 {
        crate::serial_records::print_exact_line(format_args!(
            "[native-holder-parked-retry-parent] queued-sector=1 progress={}", progress));
    }
}

unsafe fn observe_holder_settle() {
    let pumps = IO_MANAGER_PUMPS.load(Ordering::Relaxed);
    HOLDER_SETTLE_POLLS.fetch_add(1, Ordering::Relaxed);
    if HOLDER_LAST_PUMP.load(Ordering::Relaxed) != pumps {
        HOLDER_OTHER_PUMP_BETWEEN.fetch_add(1, Ordering::Relaxed);
    }
    let visible = (&*core::ptr::addr_of!(PENDING)).as_ref().is_some_and(|pending| {
        pending.terminal.is_some() || io_manager_mut().completed_irp(pending.irp).is_some()
    });
    if visible { HOLDER_VISIBLE_BEFORE_PUMP.fetch_add(1, Ordering::Relaxed); }
}

pub(super) fn print_background_holder_census() {
    print_str(b"[census] background-holder settle-polls/progressed/visible-before-pump/other-pump-between=");
    for (index, counter) in [&HOLDER_SETTLE_POLLS, &HOLDER_SETTLE_PROGRESS,
        &HOLDER_VISIBLE_BEFORE_PUMP, &HOLDER_OTHER_PUMP_BETWEEN].into_iter().enumerate() {
        if index != 0 { print_str(b"/"); }
        print_u64(counter.load(Ordering::Relaxed));
    }
    print_str(b"\n");
    print_str(b"[census] background-holder refusal guard-busy/step-none/claim-miss/dispatch-zero=");
    for (index, counter) in [&HOLDER_GUARD_BUSY, &HOLDER_STEP_NONE,
        &HOLDER_CLAIM_MISS, &HOLDER_DISPATCH_ZERO].into_iter().enumerate() {
        if index != 0 { print_str(b"/"); }
        print_u64(counter.load(Ordering::Relaxed));
    }
    print_str(b"\n");
}

/// Read-only sampled refusal evidence. When the native service is executing, its own
/// stack may hold the physical slot mutably; only the existing atomic receipt is safe.
#[cold]
#[inline(never)]
pub(super) unsafe fn print_batch_holder_gate(work_id: u64) {
    use crate::outer_native_io::{background_holder_step, BackgroundHolderStep};
    let active = SERVICE_ACTIVE.load(Ordering::Acquire);
    let irp = NATIVE_PENDING_IRP.load(Ordering::Acquire);
    let route = native_disk_relation::native_storage_route();
    let sector = crate::mounted_volume::mounted_sector_claimable();
    let sector_label = match sector { Some(true) => "yes", Some(false) => "no", None => "unknown" };
    let (present, kind, ticket, terminal) = if !active {
        let pending = (&*core::ptr::addr_of!(PENDING)).as_ref();
        (pending.is_some(), pending.map_or(u64::MAX, |row| row.claim.census_kind() as u64),
            pending.map_or(0, |row| row.ticket.sequence),
            pending.is_some_and(|row| row.terminal.is_some()))
    } else {
        (irp != 0, u64::MAX, 0, false)
    };
    let step = if active { "guard-active" }
        else if route.is_none() || !crate::writable_fs::native_snapshot_io::background_owner_holds_reserve() { "unavailable" }
        else { match background_holder_step(present, pending_settleable_for_holder(), sector == Some(true),
            crate::writable_fs::native_snapshot_io::background_outer_io_queued()) {
                BackgroundHolderStep::None => "none",
                BackgroundHolderStep::Settle => "settle",
                BackgroundHolderStep::Enter => "enter",
            }
        };
    crate::serial_records::print_exact_line(format_args!(
        "[registry-batch-holder] id={} guard={} route/mount/pdo/gen={}/{}/{}/{} sector={} pending-known/irp/source/kind/ticket/terminal={}/{}/{}/{}/{}/{} step={} guard-busy/step-none/claim-miss/dispatch-zero={}/{}/{}/{}",
        work_id, u64::from(active), u64::from(route.is_some()),
        route.map_or(0, |row| row.mount.value()), route.map_or(0, |row| row.scsi.pdo.raw()),
        route.map_or(0, |row| row.scsi.relation_generation), sector_label,
        u64::from(!active), irp, NATIVE_PENDING_SOURCE.load(Ordering::Relaxed), kind, ticket,
        u64::from(terminal), step, HOLDER_GUARD_BUSY.load(Ordering::Relaxed),
        HOLDER_STEP_NONE.load(Ordering::Relaxed), HOLDER_CLAIM_MISS.load(Ordering::Relaxed),
        HOLDER_DISPATCH_ZERO.load(Ordering::Relaxed)));
}

pub(super) unsafe fn service_background_holder(scope: BackgroundHolderScope) -> usize {
    use crate::outer_native_io::BackgroundHolderStep;
    let Some(_guard) = NativeServiceGuard::enter() else {
        HOLDER_GUARD_BUSY.fetch_add(1, Ordering::Relaxed);
        return 0;
    };
    // Revalidate the independent holder and root scope before borrowing its slot.
    if (scope == BackgroundHolderScope::ParkedTurn
            && crate::spawn_hosts::shared_ingress::owner::runtime::running_lane().is_some())
        || registry_storage_route().is_none()
        || !crate::writable_fs::native_snapshot_io::background_owner_holds_reserve()
    {
        return 0;
    }
    let sector = sector_ahead_of_holder();
    match scope.step(
        (&*core::ptr::addr_of!(PENDING)).is_some(),
        pending_settleable_for_holder(),
        sector,
        crate::writable_fs::native_snapshot_io::background_outer_io_queued(),
    ) {
        BackgroundHolderStep::None => {
            HOLDER_STEP_NONE.fetch_add(1, Ordering::Relaxed);
            0
        }
        BackgroundHolderStep::Settle => {
            // Keep only the exact entered foreground identifiers across the common settlement.
            let foreground = (&*core::ptr::addr_of!(PENDING)).as_ref().and_then(|pending| {
                if matches!(&pending.claim, WorkClaim::Snapshot(claim) if claim.is_background()) {
                    None
                } else {
                    Some((pending.irp.raw(), pending.ticket.sequence, pending.claim.census_kind()))
                }
            });
            observe_holder_settle();
            let progress = poll_pending();
            HOLDER_LAST_PUMP.store(IO_MANAGER_PUMPS.load(Ordering::Relaxed), Ordering::Relaxed);
            if progress != 0 {
                HOLDER_SETTLE_PROGRESS.fetch_add(1, Ordering::Relaxed);
                if let Some((irp, ticket, kind)) = foreground {
                    trace_holder_foreground_settled(irp, ticket, kind, progress);
                }
            }
            progress
        }
        BackgroundHolderStep::Enter => {
            let Some((route, authority)) = registry_storage_route() else { return 0; };
            let Some(claim) = crate::writable_fs::native_snapshot_io::claim_background_snapshot_io()
            else {
                HOLDER_CLAIM_MISS.fetch_add(1, Ordering::Relaxed);
                return 0;
            };
            let progress = dispatch_claim(route, WorkClaim::Snapshot(claim), authority).progress();
            if progress == 0 { HOLDER_DISPATCH_ZERO.fetch_add(1, Ordering::Relaxed); }
            if progress != 0 && scope == BackgroundHolderScope::ParkedTurn
                && sector == Some(true)
            {
                trace_holder_parked_retry_parent(progress);
            }
            progress
        }
    }
}

pub(super) unsafe fn service_registry_recheck(id: u64) -> usize {
    service_registry_exact(id,
        crate::registry_mutation_work::pending_header_recheck,
        crate::writable_fs::native_snapshot_io::claim_registry_header_recheck)
}

pub(super) unsafe fn service_registry_wal(id: u64) -> usize {
    service_registry_exact(id,
        crate::registry_mutation_work::pending_native_wal_io,
        crate::writable_fs::native_snapshot_io::claim_registry_wal_for)
}

pub(super) unsafe fn service_mutable_hive_wal(id: u64) -> usize {
    service_registry_exact(id,
        crate::mutable_hive_mutation_work::pending_nested_hive_wal_io,
        crate::writable_fs::native_snapshot_io::claim_mutable_hive_wal_for)
}

unsafe fn dispatch_claim(
    route: native_disk_relation::NativeStorageRoute,
    claim: WorkClaim,
    wal_authority: Option<PendingScsiProofAuthority>,
) -> CacheClaimStep {
    let claim_started_ticks = crate::disk_census_ticks();
    let claimed_at_100ns = crate::diagnostic_time_100ns();
    if claim.mount() != route.mount.value() {
        claim.refuse_unentered(nt_status::NtStatus::INVALID_DEVICE_REQUEST);
        return CacheClaimStep::Stop(1);
    }
    let Some(operation) = claim.operation() else {
        claim.refuse_unentered(nt_status::NtStatus(nt_fs::STATUS_DATA_ERROR as i32));
        return CacheClaimStep::Stop(1);
    };
    // Never send the adapter more than it reported it can move in one command.
    if let nt_fs::BlockOperation::Read { sectors, .. } | nt_fs::BlockOperation::Write { sectors, .. }
        = operation
    {
        if super::native_storage_transfer_limit::reported_transfer_sectors(route)
            .is_some_and(|limit| sectors > limit)
        {
            claim.refuse_unentered(nt_status::NtStatus::INVALID_DEVICE_REQUEST);
            return CacheClaimStep::Stop(1);
        }
    }
    // A hit is an exact copied sector from an earlier authenticated terminal/ACK under this
    // physical mount and provider generation. The Executive-owned poison linearizes before any
    // possible same-disk write enters its provider. Complete only the retained logical claim;
    // no physical ticket or fabricated provider terminal is created.
    if let Some((sector, census)) = metadata_sector(&claim) {
        if let Some(fence) = metadata_fence_for(route) {
            let key = (route.mount.value(), route.key);
            if fence.eligible(&metadata_disk(route.scsi), &key) {
                if let Some(bytes) = metadata_shadow_for(route).lookup(key, sector) {
                    let bytes = *bytes;
                    census.hits.fetch_add(1, Ordering::Relaxed);
                    METADATA_READ_THROUGH_HITS.fetch_add(1, Ordering::Relaxed);
                    claim.complete_cached(&bytes);
                    return CacheClaimStep::Cached;
                }
            }
        }
    }
    let ticket = match crate::fs_loader::enter_exec_native_block(
        route.mount, claim.source(), operation,
    ) {
        Ok(ticket) => ticket,
        Err(error) => {
            NATIVE_LAST_ROUTE_ERROR.store(error as u64 + 1, Ordering::Relaxed);
            observe_unentered_release(NativeReleaseReason::Route, &claim);
            claim.release_unentered();
            return CacheClaimStep::Stop(0);
        }
    };
    let command = match operation {
        nt_fs::BlockOperation::Read { lba, sectors } => ScsiBlockCommand::read(lba, sectors),
        nt_fs::BlockOperation::Write { lba, sectors } => ScsiBlockCommand::write(lba, sectors),
        nt_fs::BlockOperation::Flush => Ok(ScsiBlockCommand::flush()),
    };
    let Ok(command) = command else {
        crate::fs_loader::cancel_unentered_exec_native_block(ticket)
            .expect("unentered invalid native command ticket lost");
        claim.refuse_unentered(nt_status::NtStatus::INVALID_DEVICE_REQUEST);
        return CacheClaimStep::Stop(1);
    };
    let Some(capacity) = packet_capacity(&command) else {
        crate::fs_loader::cancel_unentered_exec_native_block(ticket)
            .expect("unentered native packet ticket lost");
        observe_unentered_release(NativeReleaseReason::PacketCapacity, &claim);
        claim.release_unentered();
        return CacheClaimStep::Stop(0);
    };
    let mut output = Vec::new();
    if output.try_reserve_exact(capacity).is_err() {
        crate::fs_loader::cancel_unentered_exec_native_block(ticket)
            .expect("unentered native packet ticket lost");
        observe_unentered_release(NativeReleaseReason::OutputAllocation, &claim);
        claim.release_unentered();
        return CacheClaimStep::Stop(0);
    }
    output.resize(capacity, 0);
    let Ok(parameters) = ScsiParameters::from_wire(
        route.scsi, *command.srb(), command.data_len(), command.sense_len(),
    ) else {
        crate::fs_loader::cancel_unentered_exec_native_block(ticket)
            .expect("unentered native SCSI parameters ticket lost");
        claim.refuse_unentered(nt_status::NtStatus::INVALID_DEVICE_REQUEST);
        return CacheClaimStep::Stop(1);
    };
    let mut read_input = Vec::new();
    let input = if matches!(operation, nt_fs::BlockOperation::Write { .. }) {
        let Some(bytes) = claim.write_input() else {
            crate::fs_loader::cancel_unentered_exec_native_block(ticket)
                .expect("unentered native write ticket lost");
            claim.refuse_unentered(nt_status::NtStatus::INVALID_DEVICE_REQUEST);
            return CacheClaimStep::Stop(1);
        };
        if bytes.len() != command.data_len() as usize {
            crate::fs_loader::cancel_unentered_exec_native_block(ticket)
                .expect("unentered native write length ticket lost");
            claim.refuse_unentered(nt_status::NtStatus::INVALID_DEVICE_REQUEST);
            return CacheClaimStep::Stop(1);
        }
        bytes
    } else {
        if read_input.try_reserve_exact(command.data_len() as usize).is_err() {
            crate::fs_loader::cancel_unentered_exec_native_block(ticket)
                .expect("unentered native input ticket lost");
            observe_unentered_release(NativeReleaseReason::InputAllocation, &claim);
            claim.release_unentered();
            return CacheClaimStep::Stop(0);
        }
        read_input.resize(command.data_len() as usize, 0);
        read_input.as_slice()
    };
    let caller = crate::initial_system_driver_caller();
    let requestor_tid = u64::from(caller.original_thread().thread_id());
    let request = ExternalFileIrpRequest {
        client: ClientId(IO_MANAGER_COMPONENT_ID),
        device_id: route.scsi.pdo,
        file_id: None,
        user_data: 0,
        requestor_tid,
        major: major::IRP_MJ_INTERNAL_DEVICE_CONTROL,
        parameters: IoParameters::Scsi(parameters),
        stack_flags: StackFlags::empty(),
        request_flags: nt_io_manager::irp_request_flags::IrpRequestFlags::NONE,
        initial_information: 0,
    };
    let _authority_guard = if let Some(authority) = wal_authority {
        match activate_pending_scsi_proof_authority(authority) {
            Ok(guard) => Some(guard),
            Err(_) => {
                crate::fs_loader::cancel_unentered_exec_native_block(ticket)
                    .expect("unentered WAL authority ticket lost");
                observe_unentered_release(NativeReleaseReason::ScopedAuthority, &claim);
                claim.release_unentered();
                return CacheClaimStep::Stop(0);
            }
        }
    } else { None };
    let started_ticks = crate::disk_census_ticks();
    let dispatch_started_at_100ns = crate::diagnostic_time_100ns();
    let dispatch = hosted_file_owners::dispatch_deferring(
        caller, request, input, &output, ExternalFileIrpDispatchPolicy::ScsiAtDevice,
    );
    let dispatch_returned_ticks = crate::disk_census_ticks();
    let dispatch_returned_at_100ns = crate::diagnostic_time_100ns();
    drop(_authority_guard);
    match dispatch {
        Ok(hosted_file_owners::DispatchResult::Returned { irp_id, status, buffers, .. }) => {
            NATIVE_DISPATCH_CALL_PHASE.record(started_ticks, dispatch_returned_ticks);
            NATIVE_PREP_PHASE.record(claim_started_ticks, started_ticks);
            record_inter_command_gap(claim_started_ticks);
            let terminal_ticks = crate::disk_census_ticks();
            NATIVE_DISPATCH_TERMINAL_PHASE.record(started_ticks, terminal_ticks);
            record_entered_installed_read(&claim);
            claim.mark_entered();
            crate::fs_loader::mark_entered_exec_native_block(ticket)
                .expect("returned native block ticket lost");
            observe_metadata_shadow(route, &claim);
            let (_, packet) = buffers.into_parts();
            settle(Pending { claim, ticket, route, command, irp: irp_id,
                requestor_tid, terminal: None, started_ticks, dispatch_returned_ticks,
                terminal_ticks, stage: None },
                Terminal { status, packet });
            CacheClaimStep::Stop(1)
        }
        Ok(hosted_file_owners::DispatchResult::Outstanding { irp_id }) => {
            NATIVE_DISPATCH_CALL_PHASE.record(started_ticks, dispatch_returned_ticks);
            NATIVE_PREP_PHASE.record(claim_started_ticks, started_ticks);
            record_inter_command_gap(claim_started_ticks);
            record_entered_installed_read(&claim);
            claim.mark_entered();
            crate::fs_loader::mark_entered_exec_native_block(ticket)
                .expect("pending native block ticket lost");
            observe_metadata_shadow(route, &claim);
            let source = claim.source();
            let bytes = command.data_len();
            let stage = match (claim.stage_owner(), claimed_at_100ns,
                dispatch_started_at_100ns, dispatch_returned_at_100ns)
            {
                (Some((class, owner)), Some(claimed), Some(started), Some(returned)) =>
                    Some(NativeBlockStagePending { class, owner, irp: irp_id.raw(),
                        ticket: ticket.sequence, claimed_at_100ns: claimed,
                        dispatch_started_at_100ns: started,
                        dispatch_returned_at_100ns: returned, terminal_at: None }),
                _ => None,
            };
            *core::ptr::addr_of_mut!(PENDING) = Some(Pending {
                claim, ticket, route, command, irp: irp_id, requestor_tid, terminal: None,
                started_ticks, dispatch_returned_ticks, terminal_ticks: 0, stage,
            });
            NATIVE_PENDING_STARTED.store(started_ticks, Ordering::Relaxed);
            NATIVE_PENDING_BYTES.store(bytes as u64, Ordering::Relaxed);
            NATIVE_PENDING_SOURCE.store(u64::from(source == nt_fs::BlockSource::Snapshot), Ordering::Relaxed);
            NATIVE_PENDING_IRP.store(irp_id.raw(), Ordering::Release);
            // The nested dispatch pump may already have drained this command's IRQ/DPC.
            // Probe once now that its exact physical owner is installed; an unproven
            // terminal or uncertain ACK leaves the slot occupied for a later wakeup.
            CacheClaimStep::Stop(1 + poll_pending())
        }
        Err(status) => {
            crate::fs_loader::cancel_unentered_exec_native_block(ticket)
                .expect("refused native block ticket lost");
            if status == nt_status::NtStatus::DEVICE_BUSY
                || status == nt_status::NtStatus::INSUFFICIENT_RESOURCES {
                NATIVE_LAST_PROVIDER_STATUS.store(status.raw() as u32 as u64, Ordering::Relaxed);
                observe_unentered_release(NativeReleaseReason::ProviderBusy, &claim);
                claim.release_unentered();
                CacheClaimStep::Stop(0)
            } else {
                claim.refuse_unentered(status);
                CacheClaimStep::Stop(1)
            }
        }
    }
}
