//! Independent ordinary worker for a provider export called while its primary dispatch is parked,
//! and for the calls of a library back into a driver whose own lane is parked (#1269). A row's
//! `provider` is the driver whose code its worker runs. A pair has several workers when its calls
//! nest or overlap.
//! The worker has its own TCB, Reply, admitted route, request bank, and guarded-call jump buffer.

use super::*;
use crate::spawn_hosts::shared_ingress::owner::runtime;
use nt_component_suspension::peer_registry::PeerRoute;
use nt_component_suspension::{
    next_ready_pending_lane, NestedRestoreChain, NestedRestoreResultKey,
    PendingLaneReadiness,
};
use nt_hosted_runtime::{ProviderWorkerChoice, ProviderWorkerUse};
use nt_time::CoalescedRetryWake;
use core::sync::atomic::{AtomicUsize, Ordering};

// This lane's completion must use the ordinary dispatch label: the nested export may call
// GOP and display-ownership services before it returns.
const LABEL: u64 = FSD_DISPATCH_LABEL;
const _: () = assert!(LABEL == FSD_DISPATCH_LABEL);
const _: () = assert!(LABEL != FSD_SERVICE_GOP_QUERY_LABEL);
const _: () = assert!(LABEL != FSD_SERVICE_DISPLAY_OWNERSHIP_LABEL);
const BANK_OFFSET: u64 = FSD_WORKER_KPCR_OFFSET + 0x6000;
const ARG_OFFSET: u64 = BANK_OFFSET + FSD_SHARED_FRAMES * 0x1000;
const JUMP_OFFSET: u64 = 0x900;
const SCRATCH_BANK_OFFSET: u64 = 0xff0;
const ORDINAL_BIT: u64 = 1 << 62;
const _: () = assert!(BANK_OFFSET + FSD_SHARED_FRAMES * 0x1000 <= FSD_WORKER_STRIDE);
const _: () = assert!(ARG_OFFSET + FSD_ARG_FRAMES * 0x1000 <= FSD_WORKER_STRIDE);
const _: () = assert!(JUMP_OFFSET + 3 * 8 <= 0x1000);

#[derive(Clone, Copy, Eq, PartialEq)]
enum Phase { Queued, RefusedNoEffect(u32), Preparing, StartupRestore, StartupRestoreAttempt,
    Ready, Entered, Uncertain,
    Retiring, Retired }

/// Admission of an exact worker row. Pending and Fenced keep the dependent's service tail;
/// neither authorizes a terminal Reply or a second startup effect.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum PrepareState { Ready, Pending, Fenced }

/// A startup slice's state: started, or still owed its scheduler yield in `startup_yield`.
#[derive(Clone, Copy, Eq, PartialEq)]
enum Startup { Ready, Pending }

enum StartupRestorePayload {
    Chain { key: NestedRestoreResultKey, chain: NestedRestoreChain<Result<Startup, u32>> },
    Quarantined(Result<Startup, u32>),
}

struct PendingStartupRestore {
    ticket: runtime::nested::NestedRestoreTicket,
    payload: StartupRestorePayload,
    retryable: bool,
}

/// The domain whose call the worker serves. The owner pair names both domains; the kind keeps
/// a hosted dependent and a win32k dependent with equal numeric identities apart, and the two
/// directions between a library and a driver.
#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) enum Caller {
    Hosted(usize),
    Win32k(nt_provider_wait::ProviderDomainIdentity),
    /// The library that calls the worker's driver back.
    Library(usize),
}

impl Caller {
    /// The library of the pair that the publication belongs to.
    fn library(self, provider: usize) -> usize {
        match self {
            Self::Library(library) => library,
            Self::Hosted(_) | Self::Win32k(_) => provider,
        }
    }

    unsafe fn owns(self, owner: HostedProviderObjectOwner, provider: usize) -> bool {
        match self {
            Self::Hosted(dependent) => hosted_provider_object_owner_is_live(owner, provider, dependent),
            Self::Win32k(identity) => {
                instance(provider).and_then(instance_domain_identity).is_some_and(|domain|
                    owner.provider_matches(domain.domain_id.raw(), domain.cookie))
                    && owner.dependent_matches(identity.domain, identity.generation)
                    && crate::current_win32k_provider_domain() == Some(identity)
            }
            Self::Library(library) => hosted_provider_object_owner_is_live(owner, library, provider),
        }
    }
}

struct Lane {
    provider: usize,
    domain: HostedDomainIdentity,
    pml4: u64,
    caller: Caller,
    owner: HostedProviderObjectOwner,
    publication: u64,
    ordinal: u64,
    handle: u64,
    route: Option<PeerRoute>,
    component_shared: u64,
    executive_shared: u64,
    phase: Phase,
    startup_dispatch: Option<nt_component_suspension::LaneDispatchIdentity>,
    startup_restore: Option<PendingStartupRestore>,
    /// The startup pump, retained mid scheduler-yield while the lane is still `Preparing`.
    startup_yield: Option<component_scheduler::PendingSchedulerYield>,
}

static mut LANES: Vec<Lane> = Vec::new();
static LAST_QUEUED_STARTUP: AtomicUsize = AtomicUsize::new(usize::MAX);
static QUEUED_STARTUP_WAKE: CoalescedRetryWake = CoalescedRetryWake::new();
static LAST_STARTUP_RESTORE: AtomicUsize = AtomicUsize::new(usize::MAX);
const STARTUP_RESTORE_RETRY_100NS: u64 = 1_600_000;
static STARTUP_RESTORE_WAKE: CoalescedRetryWake = CoalescedRetryWake::new();

#[derive(Clone, Copy)]
pub(super) struct Selection {
    index: usize,
    route: PeerRoute,
    pub component_shared: u64,
    pub executive_shared: u64,
    pub provider: usize,
    pub cnode: u64,
    pub owner: HostedProviderObjectOwner,
    pub publication: u64,
}

/// How many calls of one pair can nest or overlap beside the provider's own lane.
const WORKERS_OF_A_PAIR: usize = 4;

impl Caller {
    /// `dxgkrnl` enters a display driver one call at a time.
    fn workers(self) -> usize {
        match self { Self::Win32k(_) => 1, Self::Hosted(_) | Self::Library(_) => WORKERS_OF_A_PAIR }
    }
}

unsafe fn worker_use(row: &Lane) -> ProviderWorkerUse {
    match row.phase {
        Phase::Ready => match row.route.map(|route| runtime::ready_for_admission(route)) {
            Some(Ok(true)) => ProviderWorkerUse::Free,
            Some(Ok(false)) => ProviderWorkerUse::Settling,
            _ => ProviderWorkerUse::Unusable,
        },
        Phase::Queued | Phase::Preparing | Phase::StartupRestoreAttempt => ProviderWorkerUse::Starting,
        Phase::StartupRestore if row.startup_restore.as_ref()
            .is_some_and(|pending| pending.retryable) => ProviderWorkerUse::Starting,
        Phase::Entered => ProviderWorkerUse::InUse,
        Phase::StartupRestore | Phase::RefusedNoEffect(_) | Phase::Uncertain | Phase::Retiring
            | Phase::Retired => ProviderWorkerUse::Unusable,
    }
}

/// The row that takes a call of this pair now, or `None` when it needs a new one.
unsafe fn chosen(provider: usize, caller: Caller, owner: HostedProviderObjectOwner,
    publication: u64) -> Option<usize> {
    let rows = (&*core::ptr::addr_of!(LANES)).iter().enumerate().filter(|(_, row)| {
        row.provider == provider && row.caller == caller && row.owner == owner
            && row.publication == publication && row.phase != Phase::Retired
    });
    match nt_hosted_runtime::choose_provider_worker(
        rows.map(|(index, row)| (index, worker_use(row))), caller.workers())
    {
        ProviderWorkerChoice::Worker(index) => Some(index),
        ProviderWorkerChoice::New => None,
    }
}

/// Whether the row belongs to the provider as it is loaded now.
unsafe fn is_current(index: usize) -> bool {
    let row = &(&*core::ptr::addr_of!(LANES))[index];
    row.phase != Phase::Retired && instance(row.provider).is_some_and(|inst|
        instance_domain_identity(inst) == Some(row.domain) && inst.pml4 == row.pml4)
}

pub(super) unsafe fn worker(provider: usize, ordinal: u64) -> Option<HostedDriverThreadRuntime> {
    let row = (&*core::ptr::addr_of!(LANES)).iter().find(|row| {
        row.provider == provider && row.ordinal == ordinal && row.phase != Phase::Retired
    })?;
    let inst = instance(provider)?;
    if instance_domain_identity(inst) != Some(row.domain) || inst.pml4 != row.pml4 { return None; }
    (&*core::ptr::addr_of!(HOSTED_DRIVER_THREAD_RUNTIMES)).as_ref()?.iter().copied().find(|runtime| {
        runtime.instance == provider && runtime.domain == row.domain && runtime.pml4 == row.pml4
            && runtime.handle == row.handle
    })
}

pub(super) unsafe fn instance_for_shared(shared: u64) -> Option<(usize, DriverInstance)> {
    let row = (&*core::ptr::addr_of!(LANES)).iter().find(|row| {
        row.executive_shared == shared && row.phase != Phase::Retired
    })?;
    let inst = instance(row.provider)?;
    (instance_domain_identity(inst) == Some(row.domain) && inst.pml4 == row.pml4)
        .then_some((row.provider, inst))
}

pub(super) unsafe fn matches_channel(
    provider: usize, inst: DriverInstance, ch: &crate::spawn_hosts::PumpChannel,
) -> bool {
    let Some(domain) = instance_domain_identity(inst) else { return false; };
    let Some(row) = (&*core::ptr::addr_of!(LANES)).iter().find(|row| {
        row.provider == provider && row.domain == domain && row.pml4 == inst.pml4
            && row.executive_shared == ch.shared_va && row.route == ch.ingress_route
    }) else { return false; };
    let Some(worker) = worker(provider, row.ordinal) else { return false; };
    row.phase != Phase::Retired && ch.physical_domain == Some(domain)
        && ch.pml4 == row.pml4 && ch.tcb == worker.tcb
        && ch.shared_va == row.executive_shared && ch.ingress_route == row.route
        && row.route.is_some_and(|route| ch.fault_ep == route.endpoint())
}

pub(crate) unsafe fn is_channel(ch: &crate::spawn_hosts::PumpChannel) -> bool {
    instance_for_shared(ch.shared_va)
        .is_some_and(|(index, inst)| matches_channel(index, inst, ch))
}

pub(super) unsafe fn prepare(
    provider: usize, caller: Caller, owner: HostedProviderObjectOwner, publication: u64,
) -> Result<PrepareState, nt_status::NtStatus> {
    if publication == 0 {
        return Err(nt_status::NtStatus::DEVICE_NOT_CONNECTED);
    }
    // Check the retained row before live-owner validation. A replaced provider cannot turn an
    // already entered startup into a terminal error for one of its still parked dependents.
    if let Some(index) = chosen(provider, caller, owner, publication) {
        if let Phase::RefusedNoEffect(status) = (&*core::ptr::addr_of!(LANES))[index].phase {
            return Err(nt_status::NtStatus(status as i32));
        }
        if !is_current(index) || !caller.owns(owner, provider) {
            if (&*core::ptr::addr_of!(LANES))[index].phase == Phase::Queued {
                (&mut *core::ptr::addr_of_mut!(LANES))[index].phase =
                    Phase::RefusedNoEffect(nt_status::NtStatus::DEVICE_NOT_CONNECTED.0 as u32);
                return Err(nt_status::NtStatus::DEVICE_NOT_CONNECTED);
            }
            return Ok(PrepareState::Fenced);
        }
        return Ok(match worker_use(&(&*core::ptr::addr_of!(LANES))[index]) {
            ProviderWorkerUse::Free => PrepareState::Ready,
            ProviderWorkerUse::Settling | ProviderWorkerUse::Starting | ProviderWorkerUse::InUse =>
                PrepareState::Pending,
            ProviderWorkerUse::Unusable => PrepareState::Fenced,
        });
    }
    if !caller.owns(owner, provider) {
        return Err(nt_status::NtStatus::DEVICE_NOT_CONNECTED);
    }
    let inst = instance(provider).ok_or(nt_status::NtStatus::DEVICE_NOT_CONNECTED)?;
    // Readiness gates device dispatch; a provider library (ndis.sys) is never device-ready but
    // serves exports while its singleton is published and its primary lane is live.
    if !nt_hosted_runtime::hosted_provider_worker_admissible(
        inst.faulted,
        find_hosted_provider_singleton_by_cookie(publication)
            .is_some_and(|(_, singleton)| singleton.instance == caller.library(provider)),
        hosted_ingress_sources::primary_route(provider).is_some(),
    ) {
        print_str(b"[dxg-worker] prepare reject=provider faulted=");
        print_u64(u64::from(inst.faulted));
        print_str(b" ready=");
        print_u64(u64::from(inst.ready));
        print_str(b"\n");
        return Err(nt_status::NtStatus::DEVICE_NOT_CONNECTED);
    }
    let domain = instance_domain_identity(inst).ok_or(nt_status::NtStatus::INVALID_HANDLE)?;
    let _durable = crate::allocator::enter_durable();
    {
        let rows = &mut *core::ptr::addr_of_mut!(LANES);
        rows.try_reserve(1).map_err(|_| nt_status::NtStatus::INSUFFICIENT_RESOURCES)?;
        let ordinal = ORDINAL_BIT | (rows.len() as u64).checked_add(1)
            .ok_or(nt_status::NtStatus::INSUFFICIENT_RESOURCES)?;
        rows.push(Lane { provider, domain, pml4: inst.pml4, caller, owner, publication, ordinal,
            handle: 0, route: None, component_shared: 0, executive_shared: 0,
            phase: Phase::Queued, startup_dispatch: None, startup_restore: None,
            startup_yield: None });
    }
    QUEUED_STARTUP_WAKE.publish(0);
    Ok(PrepareState::Pending)
}

/// Only the outer executor maintenance turn enters a queued worker or resumes its retained
/// startup yield. The dependent's Reply and parent live in its separate service tail.
pub(crate) unsafe fn drain_queued_startups() -> usize {
    let Some((attempt, now)) = QUEUED_STARTUP_WAKE.begin_redrive_with_clock(
        has_pending_queued_startup(), crate::monotonic_time_100ns,
    ) else { return 0; };
    // Publish the retry before a nested startup can queue another worker.
    let _ = attempt.retry_at(now.saturating_add(STARTUP_RESTORE_RETRY_100NS));
    let index = {
        let rows = &*core::ptr::addr_of!(LANES);
        let last = LAST_QUEUED_STARTUP.load(Ordering::Relaxed);
        let after = (last != usize::MAX).then_some(last);
        next_ready_pending_lane(rows.len(), after, |index| {
            let row = &rows[index];
            match row.phase {
                Phase::Queued => PendingLaneReadiness::Ready,
                Phase::Preparing if row.startup_yield.as_ref()
                    .is_some_and(component_scheduler::PendingSchedulerYield::retryable) =>
                    PendingLaneReadiness::Ready,
                _ => PendingLaneReadiness::Absent,
            }
        })
    };
    let Some(index) = index else { return 0; };
    LAST_QUEUED_STARTUP.store(index, Ordering::Relaxed);
    let (provider, caller, owner, publication) = {
        let row = &(&*core::ptr::addr_of!(LANES))[index];
        (row.provider, row.caller, row.owner, row.publication)
    };
    let Some(inst) = instance(provider) else {
        let row = &mut (&mut *core::ptr::addr_of_mut!(LANES))[index];
        row.phase = if row.phase == Phase::Queued {
            Phase::RefusedNoEffect(nt_status::NtStatus::DEVICE_NOT_CONNECTED.0 as u32)
        } else {
            Phase::Uncertain
        };
        return 0;
    };
    // An unentered queued row may lose its physical owner before this turn. Never create a
    // worker for a replaced provider or dependent, or replay a started row with stale identity.
    if !is_current(index)
        || !caller.owns(owner, provider)
        || !nt_hosted_runtime::hosted_provider_worker_admissible(
            inst.faulted,
            find_hosted_provider_singleton_by_cookie(publication)
                .is_some_and(|(_, singleton)| singleton.instance == caller.library(provider)),
            hosted_ingress_sources::primary_route(provider).is_some(),
        )
    {
        let row = &mut (&mut *core::ptr::addr_of_mut!(LANES))[index];
        row.phase = if row.phase == Phase::Queued {
            Phase::RefusedNoEffect(nt_status::NtStatus::DEVICE_NOT_CONNECTED.0 as u32)
        } else {
            Phase::Uncertain
        };
        return 0;
    }
    let result = if (&*core::ptr::addr_of!(LANES))[index].phase == Phase::Queued {
        // The runtime vector's reservation is the last step before any worker resource can be
        // acquired. A failure here is a terminal no-effect refusal for this exact row.
        if hosted_driver_thread_runtimes_mut().try_reserve(1).is_err() {
            (&mut *core::ptr::addr_of_mut!(LANES))[index].phase =
                Phase::RefusedNoEffect(STATUS_INSUFFICIENT_RESOURCES as u32);
            return 1;
        }
        (&mut *core::ptr::addr_of_mut!(LANES))[index].phase = Phase::Preparing;
        construct(index, inst)
    } else {
        let Some(pending) = (&mut *core::ptr::addr_of_mut!(LANES))[index].startup_yield.take()
        else {
            (&mut *core::ptr::addr_of_mut!(LANES))[index].phase = Phase::Uncertain;
            return 0;
        };
        run_startup(index, || settle_startup(index,
            component_scheduler::resume_scheduler_yield(pending)))
    };
    let _ = finish_startup(index, result);
    1
}

unsafe fn finish_startup(
    index: usize, result: Result<Startup, u32>,
) -> Result<(), nt_status::NtStatus> {
    let row = &mut (&mut *core::ptr::addr_of_mut!(LANES))[index];
    if row.phase != Phase::Preparing {
        // Another owner holds the row (a refused parent restore keeps the result in its
        // StartupRestore row); this slice reports only what it observed.
        return match result {
            Ok(Startup::Ready) => Ok(()),
            Ok(Startup::Pending) => Err(nt_status::NtStatus::DEVICE_BUSY),
            Err(status) => Err(nt_status::NtStatus(status as i32)),
        };
    }
    match result {
        Ok(Startup::Ready) => { row.phase = Phase::Ready; Ok(()) }
        Ok(Startup::Pending) => {
            if !row.startup_yield.as_ref()
                .is_some_and(component_scheduler::PendingSchedulerYield::retryable)
            {
                row.phase = Phase::Uncertain;
            }
            Err(nt_status::NtStatus::DEVICE_BUSY)
        }
        Err(status) => { row.phase = Phase::Uncertain; Err(nt_status::NtStatus(status as i32)) }
    }
}

/// Own the startup pump's outcome: a finished pump must carry the exact startup receipt, and a
/// pump retained mid scheduler-yield stays with the `Preparing` row for the next `prepare`.
unsafe fn settle_startup(
    index: usize, pump: component_scheduler::HostedPumpRestore,
) -> Result<Startup, u32> {
    let pump = match pump {
        component_scheduler::HostedPumpRestore::Restored(pump) => pump,
        component_scheduler::HostedPumpRestore::SchedulerYieldRetained(pending) => {
            print_str(b"[dxg-worker] startup-yield retained\n");
            (&mut *core::ptr::addr_of_mut!(LANES))[index].startup_yield = Some(pending);
            return Ok(Startup::Pending);
        }
        // A RecvFirst startup parks no outer parent and runs no child work: anything else is
        // an uncertain entered startup, fenced with the lane.
        _ => return Err(STATUS_INVALID_HANDLE as u32),
    };
    let row = &(&*core::ptr::addr_of!(LANES))[index];
    if !pump.completed || pump.status != STATUS_SUCCESS
        || pump.startup_stack_receipt != Some([row.ordinal, row.domain.domain_id.raw(),
            row.domain.cookie, row.component_shared, row.handle]) {
        print_str(b"[dxg-worker] startup-reject completed=");
        print_u64(u64::from(pump.completed));
        print_str(b" status=0x");
        print_hex(pump.status as u32);
        print_str(b" receipt=");
        print_u64(u64::from(pump.startup_stack_receipt.is_some()));
        print_str(b"\n");
        return Err(STATUS_INVALID_HANDLE as u32);
    }
    Ok(Startup::Ready)
}

/// Bootstrap, like ordinary nested dispatch, needs exclusive control of the scheduler's
/// running lane. Retain the dependent's live Call and physical hold around one startup slice,
/// then restore that exact parent even if startup has an uncertain result.
unsafe fn run_startup(
    index: usize, slice: impl FnOnce() -> Result<Startup, u32>,
) -> Result<Startup, u32> {
    let mut parent = runtime::nested::park_current().map_err(|_| STATUS_INVALID_HANDLE as u32)?;
    let startup_result = slice();
    let Some(handle) = parent.as_ref() else { return startup_result; };
    let ticket = handle.ticket();
    let key = runtime::nested::result_key(handle);
    if runtime::nested::restore_or_retain(&mut parent).is_ok() {
        return startup_result;
    }
    // The startup row keeps the exact ticket; take ownership from the handle.
    let _owned = runtime::nested::claim_refused(&mut parent);
    retain_startup_restore(index, ticket, key, startup_result);
    Err(STATUS_INVALID_HANDLE as u32)
}

unsafe fn construct(index: usize, inst: DriverInstance) -> Result<Startup, u32> {
    let target = hosted_thread_resources::internal_system_target()?;
    print_str(b"[dxg-worker] construct\n");
    let (provider, domain, ordinal) = {
        let row = &(&*core::ptr::addr_of!(LANES))[index];
        (row.provider, row.domain, row.ordinal)
    };
    let slot = allocate_hosted_driver_component_slot(provider)
        .ok_or(STATUS_INSUFFICIENT_RESOURCES as u32)?;
    print_str(b"[dxg-worker] slot\n");
    let shared = hosted_worker_component_base_for_slot(slot)
        .and_then(|base| base.checked_add(BANK_OFFSET))
        .ok_or(STATUS_INSUFFICIENT_RESOURCES as u32)?;
    let handle = hosted_driver_thread_table_mut(provider)
        .ok_or(STATUS_INSUFFICIENT_RESOURCES as u32)?
        .create(entry as *const () as u64, shared)
        .map_err(|error| hosted_driver_thread_error_status(error) as u32)?;
    print_str(b"[dxg-worker] handle\n");
    (&mut *core::ptr::addr_of_mut!(LANES))[index].handle = handle;
    let spawn = spawn_hosted_driver_worker_thread_with_shared_bank(
        provider, inst, handle, slot, entry as *const () as u64, shared,
        target, Some(HostedWorkerSharedBankSpec { offset: BANK_OFFSET, frames: FSD_SHARED_FRAMES,
            arg_offset: Some(ARG_OFFSET) }),
    ).ok_or(STATUS_INSUFFICIENT_RESOURCES as u32)?;
    print_str(b"[dxg-worker] spawn\n");
    let bank = spawn.shared_bank.ok_or(STATUS_INVALID_HANDLE as u32)?;
    if bank.component != shared || bank.arg_component
        != hosted_worker_component_base_for_slot(slot).and_then(|base| base.checked_add(ARG_OFFSET))
        || bank.arg_executive.is_none() { return Err(STATUS_INVALID_HANDLE as u32); }
    print_str(b"[dxg-worker] bank\n");
    hosted_driver_thread_table_mut(provider)
        .ok_or(STATUS_INVALID_HANDLE as u32)?
        .attach_tcb(handle, spawn.tcb)
        .map_err(|error| hosted_driver_thread_error_status(error) as u32)?;
    print_str(b"[dxg-worker] attach\n");
    let worker = HostedDriverThreadRuntime {
        instance: provider, domain, handle, tcb: spawn.tcb, pml4: inst.pml4,
        reply_cap: spawn.reply_cap, ingress_route: None, construction: spawn.construction,
        component_slot: spawn.component_slot, exec_alias_slot: spawn.exec_alias_slot,
        component_scratch_va: spawn.component_scratch_va, exec_scratch_va: spawn.exec_scratch_va,
        shared_bank: spawn.shared_bank,
        raw_cnode: spawn.raw_cnode, cnode: spawn.cnode, sched_context: spawn.sched_context,
    };
    hosted_driver_thread_runtimes_mut().push(worker);
    {
        let row = &mut (&mut *core::ptr::addr_of_mut!(LANES))[index];
        row.component_shared = shared;
        row.executive_shared = bank.executive;
    }
    hosted_thread_resources::enter_shared(spawn.construction, spawn.reply_cap);
    let route = hosted_ingress_sources::enroll_completion(provider, ordinal, spawn.reply_cap)
        .map_err(|_| STATUS_INVALID_HANDLE as u32)?;
    print_str(b"[dxg-worker] enroll\n");
    (&mut *core::ptr::addr_of_mut!(LANES))[index].route = Some(route);
    hosted_driver_thread_runtimes_mut().iter_mut()
        .find(|runtime| runtime.instance == provider && runtime.handle == handle)
        .unwrap().ingress_route = Some(route);
    write_volatile((spawn.exec_scratch_va + SCRATCH_BANK_OFFSET) as *mut u64, shared);
    for (offset, value) in [(0x80, ordinal), (0x88, domain.domain_id.raw()),
        (0x90, domain.cookie), (0x98, handle)] {
        write_volatile((bank.executive + offset) as *mut u64, value);
    }
    for offset in [SH_SEH_FOREIGN_CALL2_VA, SH_SEH_FOREIGN_CALL16_VA] {
        write_volatile((bank.executive + offset) as *mut u64,
            read_volatile((inst.exec_shared_va + offset) as *const u64));
    }
    let initial_irql = read_volatile((inst.exec_shared_va + SH_HOSTED_CURRENT_IRQL) as *const u8);
    if initial_irql > 15 { return Err(STATUS_INVALID_HANDLE as u32); }
    write_volatile((bank.executive + SH_HOSTED_CURRENT_IRQL) as *mut u8, initial_irql);
    run_startup(index, || {
        let startup = runtime::start_bootstrap(route, spawn.cnode, spawn.sched_context)
            .map_err(|_| STATUS_INVALID_HANDLE as u32)?;
        print_str(b"[dxg-worker] bootstrap\n");
        (&mut *core::ptr::addr_of_mut!(LANES))[index].startup_dispatch = Some(startup);
        let caller = hosted_thread_resources::registry_caller(worker)?;
        print_str(b"[dxg-worker] caller\n");
        let ch = channel(index, worker, crate::spawn_hosts::InitialAction::RecvFirst)?;
        print_str(b"[dxg-worker] channel\n");
        crate::spawn_hosts::trace_root_stack_rsp(
            crate::spawn_hosts::RootStackProbe::DxgWorkerChannel);
        let pump = component_scheduler::hosted_component_pump_with_caller_retained(&ch, caller);
        print_str(b"[dxg-worker] startup-pump\n");
        settle_startup(index, pump)
    })
}

/// The exact parent and startup result survive a refused physical restore. A failed startup
/// pump is never entered again; only its already retained parent can be retried.
unsafe fn retain_startup_restore(
    index: usize,
    ticket: runtime::nested::NestedRestoreTicket,
    key: Option<NestedRestoreResultKey>,
    result: Result<Startup, u32>,
) {
    let retryable = runtime::nested::pending_ticket(ticket);
    let payload = match key.and_then(|key| {
        let mut chain = NestedRestoreChain::retain(key, None, result).ok()?;
        chain.begin_inner(key).ok()?;
        let settled = if retryable {
            chain.refuse_inner_no_effects(key)
        } else {
            chain.quarantine_inner(key)
        };
        settled.ok()?;
        Some(StartupRestorePayload::Chain { key, chain })
    }) {
        Some(payload) => payload,
        None => StartupRestorePayload::Quarantined(result),
    };
    let retryable = retryable && matches!(&payload, StartupRestorePayload::Chain { .. });
    let row = &mut (&mut *core::ptr::addr_of_mut!(LANES))[index];
    row.startup_restore = Some(PendingStartupRestore { ticket, payload, retryable });
    row.phase = Phase::StartupRestore;
    if retryable {
        STARTUP_RESTORE_WAKE.publish(
            crate::monotonic_time_100ns().saturating_add(STARTUP_RESTORE_RETRY_100NS),
        );
    }
}

unsafe fn retry_startup_restore(index: usize) -> bool {
    let (ticket, key) = {
        let row = &mut (&mut *core::ptr::addr_of_mut!(LANES))[index];
        if row.phase != Phase::StartupRestore { return false; }
        let Some(pending) = row.startup_restore.as_mut() else {
            row.phase = Phase::Uncertain;
            return false;
        };
        if !pending.retryable { return false; }
        let StartupRestorePayload::Chain { key, chain } = &mut pending.payload else {
            pending.retryable = false;
            return false;
        };
        let key = *key;
        let ticket = pending.ticket;
        if !runtime::nested::ticket_matches_channel(ticket, key.scope().route(),
            key.parent_reply()) {
            return false;
        }
        if chain.begin_inner(key).is_err() {
            pending.retryable = false;
            row.phase = Phase::Uncertain;
            return false;
        }
        // A restore can enter nested component work. Fence a second retry before it does.
        row.phase = Phase::StartupRestoreAttempt;
        (ticket, key)
    };
    let restored = runtime::nested::restore_pending_ticket(ticket);
    let row = &mut (&mut *core::ptr::addr_of_mut!(LANES))[index];
    let Some(pending) = row.startup_restore.as_mut() else {
        row.phase = Phase::Uncertain;
        return false;
    };
    let StartupRestorePayload::Chain { chain, .. } = &mut pending.payload else {
        pending.retryable = false;
        row.phase = Phase::Uncertain;
        return false;
    };
    if restored.is_err() {
        if runtime::nested::pending_ticket(ticket)
            && chain.refuse_inner_no_effects(key).is_ok()
        {
            row.phase = Phase::StartupRestore;
            return false;
        }
        let _ = chain.quarantine_inner(key);
        pending.retryable = false;
        row.phase = Phase::Uncertain;
        return false;
    }
    if chain.acknowledge_inner(key).is_err() {
        pending.retryable = false;
        row.phase = Phase::Uncertain;
        return false;
    }
    let Ok(result) = chain.take(key, None) else {
        pending.retryable = false;
        row.phase = Phase::Uncertain;
        return false;
    };
    row.startup_restore = None;
    row.phase = match result {
        Ok(Startup::Ready) => Phase::Ready,
        // The startup is still owed its scheduler yield; the next prepare continues it.
        Ok(Startup::Pending) if row.startup_yield.as_ref()
            .is_some_and(component_scheduler::PendingSchedulerYield::retryable) => Phase::Preparing,
        Ok(Startup::Pending) | Err(_) => Phase::Uncertain,
    };
    result == Ok(Startup::Ready)
}

unsafe fn has_pending_startup_restore() -> bool {
    (&*core::ptr::addr_of!(LANES)).iter().any(|row| {
        row.phase == Phase::StartupRestore && row.startup_restore.as_ref()
            .is_some_and(|pending| pending.retryable)
    })
}

unsafe fn has_pending_queued_startup() -> bool {
    (&*core::ptr::addr_of!(LANES)).iter().any(|row| {
        row.phase == Phase::Queued
            || (row.phase == Phase::Preparing && row.startup_yield.as_ref()
                .is_some_and(component_scheduler::PendingSchedulerYield::retryable))
    })
}

pub(crate) unsafe fn next_deadline() -> Option<u64> {
    let restore = STARTUP_RESTORE_WAKE.next_deadline(has_pending_startup_restore());
    let queued = QUEUED_STARTUP_WAKE.next_deadline(has_pending_queued_startup());
    match (restore, queued) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (Some(deadline), None) | (None, Some(deadline)) => Some(deadline),
        (None, None) => None,
    }
}

pub(crate) unsafe fn wake_due(now_100ns: u64) -> u64 {
    u64::from(STARTUP_RESTORE_WAKE.wake_due(now_100ns, has_pending_startup_restore()))
        + u64::from(QUEUED_STARTUP_WAKE.wake_due(now_100ns, has_pending_queued_startup()))
}

/// Called at the outer service boundary, never from within the startup worker pump.
pub(crate) unsafe fn drain() -> usize {
    let Some((attempt, now)) = STARTUP_RESTORE_WAKE.begin_redrive_with_clock(
        has_pending_startup_restore(),
        crate::monotonic_time_100ns,
    )
    else { return 0; };
    // Publish the next cadence before a retry can enter another service turn.
    let _ = attempt.retry_at(now.saturating_add(STARTUP_RESTORE_RETRY_100NS));
    let index = {
        let rows = &*core::ptr::addr_of!(LANES);
        let last = LAST_STARTUP_RESTORE.load(Ordering::Relaxed);
        let after = (last != usize::MAX).then_some(last);
        next_ready_pending_lane(rows.len(), after, |index| {
            let row = &rows[index];
            if row.phase != Phase::StartupRestore || !is_current(index) {
                return PendingLaneReadiness::Absent;
            }
            let Some(pending) = row.startup_restore.as_ref().filter(|pending| pending.retryable)
            else { return PendingLaneReadiness::Absent; };
            let StartupRestorePayload::Chain { key, .. } = &pending.payload else {
                return PendingLaneReadiness::Absent;
            };
            if runtime::nested::ticket_matches_channel(pending.ticket, key.scope().route(),
                key.parent_reply()) {
                PendingLaneReadiness::Ready
            } else {
                PendingLaneReadiness::Blocked
            }
        })
    };
    let Some(index) = index else { return 0; };
    LAST_STARTUP_RESTORE.store(index, Ordering::Relaxed);
    usize::from(retry_startup_restore(index))
}

unsafe fn channel(index: usize, worker: HostedDriverThreadRuntime,
    initial: crate::spawn_hosts::InitialAction) -> Result<crate::spawn_hosts::PumpChannel, u32> {
    let row = &(&*core::ptr::addr_of!(LANES))[index];
    let route = row.route.ok_or(STATUS_INVALID_HANDLE as u32)?;
    let inst = instance(row.provider).ok_or(STATUS_INVALID_HANDLE as u32)?;
    let window = ExecVaWindow::try_for_instance(row.provider).ok_or(STATUS_INVALID_HANDLE as u32)?;
    Ok(crate::spawn_hosts::PumpChannel {
        fault_ep: route.endpoint(), pml4: row.pml4, physical_domain: Some(row.domain),
        ingress_route: Some(route), code_va: 0, image_frames: 0, exec_code_va: window.code_va,
        root_image_rights: 3, root_image_map_owner: inst.map_cap_bank.owner,
        shared_va: row.executive_shared, dispatch_label: LABEL, demand_cap: 256,
        trace_faults: false, initial, tcb: worker.tcb,
        reply_cap: runtime::current_reply(route).map_err(|_| STATUS_INVALID_HANDLE as u32)?,
        child_work_capable: false,
        client_pi: 0, client_generation: 0, logical_caller: None, kernel_caller: None,
        caps: crate::spawn_hosts::HostCaps { dispatch_server: true,
            kind: crate::spawn_hosts::ReqKind::Irp, ..crate::spawn_hosts::HostCaps::default() },
    })
}

pub(crate) unsafe fn startup_expected(ch: &crate::spawn_hosts::PumpChannel) -> Option<[u64; 5]> {
    if ch.initial != crate::spawn_hosts::InitialAction::RecvFirst
        || ch.caps.kind != crate::spawn_hosts::ReqKind::Irp || ch.dispatch_label != LABEL { return None; }
    let route = runtime::channel_route(ch).ok()??;
    let source = runtime::physical_source(route).ok()?;
    let runtime::PhysicalSourceKind::DispatchWorker { ordinal } = source.kind else { return None; };
    let runtime::PhysicalDomain::Hosted(domain) = source.domain else { return None; };
    let row = (&*core::ptr::addr_of!(LANES)).iter().find(|row| {
        row.phase == Phase::Preparing && row.route == Some(route) && row.domain == domain
            && row.pml4 == source.pml4 && row.ordinal == ordinal
            && row.executive_shared == ch.shared_va
    })?;
    let worker = worker(row.provider, ordinal)?;
    let enrollment = hosted_ingress_sources::enrollment(source)?;
    if worker.tcb != ch.tcb || source.tcb != ch.tcb || ch.physical_domain != Some(domain)
        || worker.handle != row.handle || enrollment.cnode != worker.cnode
        || enrollment.route != Some(route)
        || !matches!(runtime::dispatch(route), Ok(current) if Some(current) == row.startup_dispatch)
    { return None; }
    Some([ordinal, domain.domain_id.raw(), domain.cookie, row.component_shared, row.handle])
}

pub(crate) unsafe fn validate_startup_ready(ch: &crate::spawn_hosts::PumpChannel,
    words: [u64; 5]) -> bool {
    if startup_expected(ch) != Some(words) { return false; }
    let Ok(Some(route)) = runtime::channel_route(ch) else { return false; };
    let Ok(current) = runtime::current_reply(route) else { return false; };
    let Ok(Some((incoming, message))) = runtime::next_message(route) else { return false; };
    current != 0 && incoming != 0 && current != incoming && message.badge() == route.badge()
        && message.info() == (LABEL << 12) | 5
        && words.iter().enumerate().all(|(index, word)| message.word(index) == Some(*word))
        && matches!(crate::spawn_hosts::query_component_reply_binding(ch.tcb, current),
            Ok(nt_component_suspension::ReplyBindingObservation::Free))
        && matches!(crate::spawn_hosts::query_component_reply_binding(ch.tcb, incoming),
            Ok(nt_component_suspension::ReplyBindingObservation::BoundToTarget))
}

pub(super) unsafe fn select(provider: usize, caller: Caller,
    owner: HostedProviderObjectOwner, publication: u64) -> Option<Selection> {
    let Some(index) = chosen(provider, caller, owner, publication).filter(|index| is_current(*index))
    else {
        print_str(b"[dxg-worker] select reject=index\n");
        return None;
    };
    let row = &(&*core::ptr::addr_of!(LANES))[index];
    if row.phase != Phase::Ready {
        print_str(b"[dxg-worker] select reject=phase\n");
        return None;
    }
    let Some(route) = row.route else { print_str(b"[dxg-worker] select reject=route\n"); return None; };
    if !matches!(runtime::ready_for_admission(route), Ok(true)) {
        print_str(b"[dxg-worker] select reject=admission\n");
        return None;
    }
    let Some(worker) = worker(provider, row.ordinal) else {
        print_str(b"[dxg-worker] select reject=worker\n");
        return None;
    };
    let Some(primary_route) = hosted_ingress_sources::primary_route(provider) else {
        print_str(b"[dxg-worker] select reject=primary-route\n");
        return None;
    };
    let primary = nt_hosted_runtime::HostedProviderWorkerIdentity::new(
        instance(provider)?.tcb, instance(provider)?.cnode, instance(provider)?.reply_cap,
        instance(provider)?.exec_shared_va, primary_route.endpoint(), primary_route.badge(),
        primary_route.identity().lane.generation)?;
    let candidate = nt_hosted_runtime::HostedProviderWorkerIdentity::new(
        worker.tcb, worker.cnode, worker.reply_cap, row.executive_shared, route.endpoint(), route.badge(),
        route.identity().lane.generation)?;
    if nt_hosted_runtime::select_hosted_provider_export_worker(
        owner, publication, row.owner, row.publication, primary, candidate, true).is_none() {
        print_str(b"[dxg-worker] select reject=physical primary-route-badge=");
        print_u64(primary.route_badge);
        print_str(b" worker-route-badge=");
        print_u64(candidate.route_badge);
        print_str(b" primary-route-gen=");
        print_u64(primary.route_generation);
        print_str(b" worker-route-gen=");
        print_u64(candidate.route_generation);
        print_str(b"\n");
        return None;
    }
    Some(Selection { index, route, component_shared: row.component_shared,
        executive_shared: row.executive_shared, provider, cnode: worker.cnode, owner, publication })
}

pub(super) unsafe fn dispatch(selection: Selection, export_rva: u64,
    args: &[u64; HOSTED_PROVIDER_EXPORT_ARG_CAP], caller_rsp: u64,
    caller: nt_process::native_handle::NativeHandleCaller) -> ExportDispatch {
    let row = &mut (&mut *core::ptr::addr_of_mut!(LANES))[selection.index];
    if row.phase != Phase::Ready || row.route != Some(selection.route)
        || row.owner != selection.owner || row.publication != selection.publication
        || row.executive_shared != selection.executive_shared {
        return ExportDispatch::Refused(STATUS_INVALID_HANDLE);
    }
    let Some(worker) = worker(selection.provider, row.ordinal) else {
        return ExportDispatch::Refused(STATUS_INVALID_HANDLE);
    };
    let ch = match channel(selection.index, worker, crate::spawn_hosts::InitialAction::ReplyRequest) {
        Ok(ch) => ch,
        Err(status) => return ExportDispatch::Refused(status as i32),
    };
    let shared = selection.executive_shared;
    write_volatile((shared + SH_REQ_MAJOR) as *mut u64, FSD_DISPATCH_PROVIDER_EXPORT);
    write_volatile((shared + SH_REQ_MINOR) as *mut u64, export_rva);
    for (offset, value) in [(SH_REQ_FSCTL, args[0]), (SH_REQ_INLEN, args[1]),
        (SH_REQ_OUTLEN, args[2]), (SH_REQ_FILEID, args[3]),
        (SH_PROVIDER_EXPORT_CALLER_RSP, caller_rsp)] {
        write_volatile((shared + offset) as *mut u64, value);
    }
    for index in 0..SH_PROVIDER_EXPORT_STACK_QWORDS {
        write_volatile((shared + SH_PROVIDER_EXPORT_STACK_BASE + index * 8) as *mut u64,
            args[4 + index as usize]);
    }
    for offset in [SH_ACTIVE_IRP, SH_ACTIVE_IOSL, SH_ACTIVE_DATA, SH_ACTIVE_DATA_CAP,
        SH_ACTIVE_FILE_OBJECT] {
        write_volatile((shared + offset) as *mut u64, 0);
    }
    write_volatile((shared + SH_REQ_STATUS) as *mut i32, 0);
    write_volatile((shared + SH_REQ_INFO) as *mut u64, 0);
    row.phase = Phase::Entered;
    let finish = WorkerExportFinish { index: selection.index, route: selection.route, shared };
    export_dispatch(ExportFinish::Worker(finish),
        component_scheduler::hosted_component_pump_with_caller_retained(&ch, caller))
}

/// What a worker export needs once its pump really returns.
#[derive(Clone, Copy)]
pub(super) struct WorkerExportFinish {
    index: usize,
    route: PeerRoute,
    shared: u64,
}

impl WorkerExportFinish {
    /// Classify the returned receipt and release, or fence, the `Entered` row. A kept export
    /// never reaches here before its pump finishes, so its row stays `Entered` meanwhile.
    pub(super) unsafe fn finish(self, pump: crate::spawn_hosts::PumpResult) -> Result<u64, i32> {
        use nt_hosted_runtime::{HostedProviderExportPumpEnd as End,
            HostedProviderExportWorkerPhase as WorkerPhase};
        let row = &mut (&mut *core::ptr::addr_of_mut!(LANES))[self.index];
        let end = End::Returned { completed: pump.completed, status: pump.status };
        if row.phase == Phase::Entered && row.route == Some(self.route) {
            row.phase = match nt_hosted_runtime::hosted_provider_export_worker_phase(end) {
                WorkerPhase::Ready => Phase::Ready,
                WorkerPhase::Entered => Phase::Entered,
                WorkerPhase::Uncertain => Phase::Uncertain,
            };
        }
        match nt_hosted_runtime::classify_hosted_provider_export_completion(
            pump.completed, pump.status)
        {
            nt_hosted_runtime::HostedProviderExportCompletion::Reusable =>
                Ok(read_volatile((self.shared + SH_REQ_INFO) as *const u64)),
            nt_hosted_runtime::HostedProviderExportCompletion::Retain(status) => Err(status),
        }
    }
}

/// Enter the ready worker behind `shared` for a call that its driver's library makes. The
/// request itself is still to be written there.
pub(super) unsafe fn enter_callback(
    driver: usize, shared: u64,
) -> Option<crate::spawn_hosts::PumpChannel> {
    let index = (&*core::ptr::addr_of!(LANES)).iter().position(|row| {
        row.provider == driver && row.executive_shared == shared && row.phase == Phase::Ready
            && matches!(row.caller, Caller::Library(_))
    })?;
    let worker = worker(driver, (&*core::ptr::addr_of!(LANES))[index].ordinal)?;
    let mut ch = channel(index, worker, crate::spawn_hosts::InitialAction::ReplyRequest).ok()?;
    // A miniport's handler works with the ports of the device in the worker's bank.
    ch.caps.io_port_faults = shared_has_port_resources(shared);
    (&mut *core::ptr::addr_of_mut!(LANES))[index].phase = Phase::Entered;
    Some(ch)
}

/// The call returned, or never started. An unfinished one fences the worker.
pub(super) unsafe fn finish_callback(shared: u64, pump: &crate::spawn_hosts::PumpResult) {
    use nt_hosted_runtime::{HostedProviderExportPumpEnd as End,
        HostedProviderExportWorkerPhase as WorkerPhase};
    let Some(row) = (&mut *core::ptr::addr_of_mut!(LANES)).iter_mut().find(|row| {
        row.executive_shared == shared && row.phase == Phase::Entered
            && matches!(row.caller, Caller::Library(_))
    }) else { return; };
    let end = End::Returned { completed: pump.completed, status: pump.status };
    row.phase = if pump.refused_before_entry
        || nt_hosted_runtime::hosted_provider_export_worker_phase(end) == WorkerPhase::Ready
    {
        Phase::Ready
    } else {
        Phase::Uncertain
    };
}

pub(super) unsafe fn begin_worker_retirement(provider: usize, handle: u64) -> bool {
    let Some(row) = (&mut *core::ptr::addr_of_mut!(LANES)).iter_mut()
        .find(|row| row.provider == provider && row.handle == handle) else { return true; };
    if !matches!(row.phase, Phase::Ready | Phase::Retiring) { return false; }
    row.phase = Phase::Retiring;
    true
}

pub(super) unsafe fn finish_worker_retirement(provider: usize, handle: u64) {
    if let Some(row) = (&mut *core::ptr::addr_of_mut!(LANES)).iter_mut()
        .find(|row| row.provider == provider && row.handle == handle) {
        if row.phase == Phase::Retiring { row.phase = Phase::Retired; }
    }
}

pub(super) fn current_component_bank() -> Option<u64> {
    current_worker_lane_bank(SCRATCH_BANK_OFFSET, BANK_OFFSET)
}

pub(super) fn current_jump_buffer() -> Option<*mut u64> {
    current_component_bank().map(|shared| (shared + JUMP_OFFSET) as *mut u64)
}

pub(super) fn current_component_arg() -> Option<u64> {
    current_component_bank().map(|shared| shared + (ARG_OFFSET - BANK_OFFSET))
}

pub(super) unsafe fn executive_arg_for_shared(shared: u64) -> Option<u64> {
    (&*core::ptr::addr_of!(LANES)).iter().find(|row| {
        row.executive_shared == shared && row.phase != Phase::Retired
    }).map(|row| row.executive_shared + (ARG_OFFSET - BANK_OFFSET))
}

/// Authority for a nested provider import while its independent export worker is executing.
/// The caller separately authenticates the pump's current Reply and badge before using this.
pub(super) unsafe fn authority_for_channel(
    channel: &crate::spawn_hosts::PumpChannel,
) -> Option<(usize, HostedProviderObjectOwner, u64)> {
    let row = (&*core::ptr::addr_of!(LANES)).iter().find(|row| {
        row.executive_shared == channel.shared_va && row.phase == Phase::Entered
            && channel.physical_domain == Some(row.domain)
            && instance(row.provider).is_some_and(|inst| inst.pml4 == row.pml4)
    })?;
    let route = runtime::channel_route(channel).ok()??;
    let source = runtime::physical_source(route).ok()?;
    let worker = worker(row.provider, row.ordinal)?;
    let enrollment = hosted_ingress_sources::enrollment(source)?;
    if row.route != Some(route) || worker.tcb != channel.tcb
        || enrollment.route != Some(route) || source.tcb != worker.tcb
        || source.pml4 != row.pml4
        || !matches!(source.kind, runtime::PhysicalSourceKind::DispatchWorker { ordinal }
            if ordinal == row.ordinal)
        || !row.owner.provider_matches(row.domain.domain_id.raw(), row.domain.cookie)
    { return None; }
    Some((row.provider, row.owner, row.publication))
}

unsafe extern "win64" fn entry(shared: u64) {
    let ready = [read_volatile((shared + 0x80) as *const u64),
        read_volatile((shared + 0x88) as *const u64),
        read_volatile((shared + 0x90) as *const u64), shared,
        read_volatile((shared + 0x98) as *const u64)];
    crate::spawn_hosts::component_dispatch_loop_with_ready(
        shared, shared, SH_REQ_STATUS, LABEL, execute, Some(ready))
}

unsafe fn execute(request: &crate::spawn_hosts::DispatchReq) -> (i32, u64) {
    let shared = request.drv;
    if current_component_bank() != Some(shared) { return (STATUS_INVALID_PARAMETER, 0); }
    let Some(jb) = current_jump_buffer() else { return (STATUS_INVALID_HANDLE, 0); };
    match request.sel {
        FSD_DISPATCH_PROVIDER_EXPORT => component_dispatch_provider_export_with_bank(shared, jb),
        FSD_DISPATCH_PROVIDER_CALLBACK => component_dispatch_provider_callback_with_bank(shared, jb),
        _ => (STATUS_INVALID_PARAMETER, 0),
    }
}
