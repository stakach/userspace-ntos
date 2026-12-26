//! Retained `IoRegisterDriverReinitialization` callbacks for isolated hosted drivers.

use super::*;
use super::component_scheduler::service_continuation::RootRow;
use nt_io_manager::driver_reinitialization::{
    DriverReinitializationError, DriverReinitializationIdentity,
    DriverReinitializationQueue,
};

static mut QUEUE: DriverReinitializationQueue = DriverReinitializationQueue::new();
static ORDINARY_DRAIN_ACTIVE: AtomicBool = AtomicBool::new(false);

struct OrdinaryDrainGuard;
impl Drop for OrdinaryDrainGuard {
    fn drop(&mut self) { ORDINARY_DRAIN_ACTIVE.store(false, Ordering::Release); }
}

pub(super) fn queue() -> &'static mut DriverReinitializationQueue {
    unsafe { &mut *core::ptr::addr_of_mut!(QUEUE) }
}

/// Component-side void import. The root records ownership before returning; malformed transport
/// acknowledgements enter the existing provider fault path instead of permitting a replay.
pub(super) extern "win64" fn register(driver_object: u64, routine: u64, context: u64) {
    register_with_op(driver_object, routine, context,
        HOSTED_DEVICE_OP_REGISTER_DRIVER_REINIT, 8);
}

pub(super) fn register_with_op(driver_object: u64, routine: u64, context: u64,
    op: u64, flag: u32,
) {
    let (info, raw, first, second, reserved) = unsafe {
        call_on4_raw(
            (FSD_SERVICE_DEVICE_LABEL << 12) | 4,
            op,
            driver_object,
            routine,
            context,
        )
    };
    if info != 4 || first != 0 || second != 0 || reserved != 0
        || (raw != raw as u32 as u64 && raw != raw as u32 as i32 as i64 as u64)
        || raw as u32 as i32 != STATUS_SUCCESS
    {
        unsafe { crate::provider_bugcheck::report(
            0xc4,
            [FSD_SERVICE_DEVICE_LABEL, op, info, raw],
        ); }
    }
    unsafe {
        let flags = read_unaligned((driver_object + 4) as *const u32);
        write_unaligned((driver_object + 4) as *mut u32, flags | flag);
    }
}

/// Called by the authenticated hosted DEVICE service during DriverEntry.
pub(super) fn service_register(
    ch: &crate::spawn_hosts::PumpChannel,
    driver_object: u64,
    routine: u64,
    context: u64,
    active_reply_cap: u64,
) -> i32 {
    let identity = match validated_registration(ch, driver_object, routine, context,
        active_reply_cap) {
        Ok(identity) => identity,
        Err(status) => return status,
    };
    match queue().register(identity) {
        Ok(_) => STATUS_SUCCESS,
        Err(DriverReinitializationError::Exhausted) => STATUS_INSUFFICIENT_RESOURCES,
        Err(_) => STATUS_INVALID_PARAMETER,
    }
}

pub(super) fn validated_registration(
    ch: &crate::spawn_hosts::PumpChannel,
    driver_object: u64,
    routine: u64,
    context: u64,
    active_reply_cap: u64,
) -> Result<DriverReinitializationIdentity, i32> {
    let Some((instance_index, inst)) = instance_for_pump_channel(ch, active_reply_cap) else {
        return Err(STATUS_ACCESS_DENIED);
    };
    let Some(domain) = instance_domain_identity(inst) else {
        return Err(STATUS_ACCESS_DENIED);
    };
    let Some(image_end) = inst.image_frames.checked_mul(0x1000)
        .and_then(|bytes| FSD_CODE_VA.checked_add(bytes))
    else {
        return Err(STATUS_INVALID_PARAMETER);
    };
    if inst.driver_id == 0
        || hosted_driver_object_claim::running_identity(inst) != Some(driver_object)
        || routine < FSD_CODE_VA || routine >= image_end
        || ch.physical_domain != Some(domain)
        || instance(instance_index).is_none()
        || unsafe { read_volatile((ch.shared_va + SH_DRVOBJ) as *const u64) } != driver_object
    {
        return Err(STATUS_ACCESS_DENIED);
    }
    let valid_driver = unsafe {
        hosted_pool_allocation_exec_range(inst.exec_pool_va, driver_object)
            .is_some_and(|(exec, capacity)| {
                capacity >= WDM_X64_DRIVER_OBJECT_SIZE as u64
                    && hosted_instance_pool_allocation_is_free_unlocked(inst, driver_object) == Some(false)
                    && read_unaligned(exec as *const i16) == WDM_X64_IO_TYPE_DRIVER
                    && read_unaligned((exec + 2) as *const u16) == WDM_X64_DRIVER_OBJECT_SIZE as u16
            })
    };
    if !valid_driver {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let identity = DriverReinitializationIdentity {
        driver_id: inst.driver_id,
        domain_id: domain.domain_id.raw(),
        domain_cookie: domain.cookie,
        driver_object,
        routine,
        context,
    };
    Ok(identity)
}

/// Component-side reinit dispatch. The local driver extension owns Count and Flags, and the
/// guarded callback boundary contains faults before the root can acknowledge the queue ticket.
pub(super) unsafe fn component_dispatch() -> (i32, u64) {
    component_dispatch_with_flag(8)
}

pub(super) unsafe fn component_dispatch_with_flag(flag: u32) -> (i32, u64) {
    let driver_object = read_volatile((FSD_SHARED_VADDR + SH_DRVOBJ) as *const u64);
    let routine = read_volatile((FSD_SHARED_VADDR + SH_REQ_FILEID) as *const u64);
    let context = read_volatile((FSD_SHARED_VADDR + SH_REQ_FSCTL) as *const u64);
    if driver_object == 0 || routine == 0 {
        return (STATUS_INVALID_PARAMETER, 0);
    }
    let extension = read_unaligned((driver_object + WDM_X64_DRIVER_EXTENSION_OFFSET as u64) as *const u64);
    if extension == 0 {
        return (STATUS_INVALID_PARAMETER, 0);
    }
    let old_count = read_unaligned((extension + 0x10) as *const u32);
    let Some(count) = old_count.checked_add(1) else {
        return (STATUS_INVALID_PARAMETER, 0);
    };
    write_unaligned((extension + 0x10) as *mut u32, count);
    let flags = read_unaligned((driver_object + 4) as *const u32);
    write_unaligned((driver_object + 4) as *mut u32, flags & !flag);
    let jb = &mut *core::ptr::addr_of_mut!(BUGCHECK_JB);
    jb[0] = 0;
    jb[1] = 0;
    jb[2] = 0;
    let args = [driver_object, context, u64::from(count), 0, 0, 0, 0, 0, 0, 0, 0, 0];
    let boundary = read_volatile((FSD_SHARED_VADDR + SH_SEH_FOREIGN_CALL16_VA) as *const u64);
    if boundary == 0 {
        return (STATUS_INVALID_DEVICE_REQUEST, 0);
    }
    let _ = fsd_guarded_call_vector(routine, args.as_ptr(), 12, jb.as_mut_ptr(), boundary);
    let bugchecked = jb[2] != 0;
    jb[1] = 0;
    jb[2] = 0;
    if bugchecked {
        return (STATUS_UNSUCCESSFUL, 0);
    }
    (STATUS_SUCCESS, u64::from(count))
}

/// Run the exact queued callbacks after successful DriverEntry publication. A fault, uncertain
/// pump result, or count mismatch leaves its ticket Executing and blocks later replay/unload.
/// A load's pending reinitialization callbacks after one slice (#420).
pub(super) enum ReinitRun {
    Done(Result<(), nt_status::NtStatus>),
    /// A callback is still running while the load's calling lane is parked; its ticket stays
    /// Executing with the load's continuation.
    Kept(crate::driver_launch::component_scheduler::service_continuation::KeptPump, ReinitKept),
    /// A root turn owns the entered callback and its executing ticket without a parent lane.
    Pending(PendingLoadReinit),
}

#[must_use = "retain the executing callback until its exact pump returns"]
pub(crate) struct PendingLoadReinit {
    pending: PendingReinit,
    index: usize,
    caller: nt_process::native_handle::NativeHandleCaller,
}

impl PendingLoadReinit {
    pub(crate) fn is_wall(&self) -> bool { self.pending.dispatch.is_wall() }
    pub(crate) fn attach_parent(
        self,
        parent: crate::spawn_hosts::shared_ingress::owner::runtime::nested::ParkedParentHandle,
    ) -> (crate::driver_launch::component_scheduler::service_continuation::KeptPump, ReinitKept,
        Option<crate::spawn_hosts::shared_ingress::owner::runtime::nested::ParkedParentHandle>) {
        let Self { pending, index, caller } = self;
        let PendingReinit { ticket, dispatch } = pending;
        let (kept, finish, outer) = dispatch.attach_parent(parent);
        (kept, ReinitKept { index, ticket, finish, caller }, outer)
    }
    pub(crate) unsafe fn resume(self) -> ReinitRun {
        let Self { pending: PendingReinit { ticket, dispatch }, index, caller } = self;
        match dispatch.resume() {
            ProjectionControl::Done(count) => match count.and_then(|count| acknowledge(ticket, count)) {
                Ok(()) => begin_pending_for_instance(index, caller),
                Err(status) => ReinitRun::Done(Err(status)),
            },
            ProjectionControl::Pending(dispatch) => ReinitRun::Pending(Self {
                pending: PendingReinit { ticket, dispatch }, index, caller }),
        }
    }
}

#[must_use = "an executing reinitialization callback is owed its acknowledgement"]
pub(crate) struct ReinitKept {
    index: usize,
    ticket: nt_io_manager::driver_reinitialization::DriverReinitializationTicket,
    finish: crate::driver_launch::ProjectionFinish,
    caller: nt_process::native_handle::NativeHandleCaller,
}

impl ReinitKept {
    /// Acknowledge the kept callback on its true result, then run the remaining ones.
    pub(super) unsafe fn finish(self, pr: crate::spawn_hosts::PumpResult) -> ReinitRun {
        let acknowledged = self.finish.after(pr).and_then(|count| acknowledge(self.ticket, count));
        match acknowledged {
            Ok(()) => begin_pending_for_instance(self.index, self.caller),
            Err(status) => ReinitRun::Done(Err(status)),
        }
    }
}

unsafe fn acknowledge(
    ticket: nt_io_manager::driver_reinitialization::DriverReinitializationTicket, count: u64,
) -> Result<(), nt_status::NtStatus> {
    if count != u64::from(ticket.count) {
        return Err(nt_status::NtStatus::INVALID_DEVICE_REQUEST);
    }
    queue().acknowledge(ticket).map_err(|_| nt_status::NtStatus::INVALID_DEVICE_REQUEST)
}

pub(super) unsafe fn begin_pending_for_instance(
    index: usize,
    caller: nt_process::native_handle::NativeHandleCaller,
) -> ReinitRun {
    let Some(inst) = instance(index) else {
        return ReinitRun::Done(Err(nt_status::NtStatus::DEVICE_NOT_CONNECTED));
    };
    let Some(domain) = instance_domain_identity(inst) else {
        return ReinitRun::Done(Err(nt_status::NtStatus::ACCESS_DENIED));
    };
    loop {
        let Some(ticket) = queue().begin_next_for(
            inst.driver_id, domain.domain_id.raw(), domain.cookie,
        ) else {
            return ReinitRun::Done(Ok(()));
        };
        if ticket.identity.driver_object != inst.driver_object {
            // Never dispatch a retained prepublication ticket against a different published
            // DriverObject. It stays Executing and blocks retirement rather than being replayed.
            return ReinitRun::Done(Err(nt_status::NtStatus::ACCESS_DENIED));
        }
        match crate::driver_launch::begin_device_projection_control(
            index, ticket.identity.driver_object, FSD_DISPATCH_DRIVER_REINIT,
            ticket.identity.routine, ticket.identity.context, caller,
        ) {
            crate::driver_launch::ProjectionDispatch::Done(count) => {
                if let Err(status) = count.and_then(|count| acknowledge(ticket, count)) {
                    return ReinitRun::Done(Err(status));
                }
            }
            crate::driver_launch::ProjectionDispatch::Kept(kept, finish) =>
                return ReinitRun::Kept(kept, ReinitKept { index, ticket, finish, caller }),
            crate::driver_launch::ProjectionDispatch::Pending(dispatch) =>
                return ReinitRun::Pending(PendingLoadReinit {
                    pending: PendingReinit { ticket, dispatch }, index, caller,
                }),
        }
    }
}

/// The callback whose dispatch has not finished, boot or ordinary: callbacks run one at a time.
/// It stays Executing, and a later root pass continues the same pump (#420).
static mut PENDING: Option<PendingReinit> = None;

struct PendingReinit {
    ticket: nt_io_manager::driver_reinitialization::DriverReinitializationTicket,
    dispatch: PendingProjectionControl,
}

pub(super) fn callback_pending() -> bool {
    unsafe { (*core::ptr::addr_of!(PENDING)).is_some() }
}

/// Callbacks need the published DriverObject, even when no device makes the instance ready
/// for ordinary IRPs. A provisional DriverObject alone never satisfies this predicate.
pub(super) fn ticket_matches_published_instance(
    inst: DriverInstance,
    identity: nt_io_manager::driver_reinitialization::DriverReinitializationIdentity,
) -> bool {
    inst.driver_object == identity.driver_object
        && instance_domain_identity(inst).is_some_and(|domain| {
            domain.domain_id.raw() == identity.domain_id
                && domain.cookie == identity.domain_cookie
        })
}

/// Whether a callback can begin now in the published instance `identity` names. A busy driver's
/// callback stays queued.
pub(super) fn callback_admissible(
    identity: nt_io_manager::driver_reinitialization::DriverReinitializationIdentity,
) -> bool {
    instance_by_driver_id(identity.driver_id).is_some_and(|(index, inst)| {
        ticket_matches_published_instance(inst, identity)
            && unsafe { device_projection_control_admissible(index) }
    })
}

/// Begin the callback of an admitted ticket. Returns whether it is over.
pub(super) unsafe fn dispatch_ticket(
    row: &RootRow,
    ticket: nt_io_manager::driver_reinitialization::DriverReinitializationTicket,
    selector: u64,
) -> Result<bool, nt_status::NtStatus> {
    let (index, _) = instance_by_driver_id(ticket.identity.driver_id)
        .ok_or(nt_status::NtStatus::DEVICE_NOT_CONNECTED)?;
    settle_ticket(ticket, dispatch_device_projection_control_kept_at_root(
        row, index, ticket.identity.driver_object, selector, ticket.identity.routine,
        ticket.identity.context, crate::initial_system_driver_caller(),
    ))
}

/// Root boundary only: continue the unfinished callback once. It may wait for a START or a
/// relation, so nothing but its own wait decides when it goes on.
pub(super) unsafe fn redrive() -> usize {
    if RootRow::current().is_none() { return 0; }
    let ready = ready_identity().is_some();
    let Some(pending) = (&mut *core::ptr::addr_of_mut!(PENDING)).take() else { return 0; };
    settle_ticket(pending.ticket, pending.dispatch.poll())
        .expect("driver reinitialization lost its exact callback terminal");
    usize::from(ready)
}

pub(super) unsafe fn ready_identity() -> Option<u64> {
    (*core::ptr::addr_of!(PENDING)).as_ref()?.dispatch.ready_identity()
}

unsafe fn settle_ticket(
    ticket: nt_io_manager::driver_reinitialization::DriverReinitializationTicket,
    dispatched: ProjectionControl,
) -> Result<bool, nt_status::NtStatus> {
    match dispatched {
        ProjectionControl::Done(result) => acknowledge(ticket, result?).map(|()| true),
        ProjectionControl::Pending(dispatch) => {
            *core::ptr::addr_of_mut!(PENDING) = Some(PendingReinit { ticket, dispatch });
            Ok(false)
        }
    }
}

/// A boot callback can register an ordinary callback after DriverEntry's one-time drain. Claim
/// those rows only after the boot callback has acknowledged its exact terminal and Count.
pub(super) unsafe fn run_pending_ordinary_callbacks() -> Result<usize, nt_status::NtStatus> {
    if hosted_boot_driver_reinitialization::boot_drain_active()
        || ORDINARY_DRAIN_ACTIVE.swap(true, Ordering::AcqRel)
    { return Ok(0); }
    let _guard = OrdinaryDrainGuard;
    let Some(row) = RootRow::current() else { return Ok(0) };
    let mut completed = 0usize;
    while !callback_pending() {
        let Some(ticket) = queue().begin_next_ready(callback_admissible) else { break };
        completed += usize::from(dispatch_ticket(&row, ticket, FSD_DISPATCH_DRIVER_REINIT)?);
    }
    Ok(completed)
}

pub(super) fn instance_quiesced(inst: DriverInstance) -> bool {
    instance_domain_identity(inst).is_some_and(|domain| {
        queue().quiesced(inst.driver_id, domain.domain_id.raw(), domain.cookie)
    })
}

/// `LoadTail` calls this only after a completed DriverEntry cannot be published. No callback
/// drain has started yet; a surprising Executing ticket remains retained and blocks teardown.
pub(super) fn retire_unpublished(index: usize) -> Result<(), nt_status::NtStatus> {
    let inst = instance(index).ok_or(nt_status::NtStatus::DEVICE_NOT_CONNECTED)?;
    let domain = instance_domain_identity(inst).ok_or(nt_status::NtStatus::ACCESS_DENIED)?;
    if inst.provisional_driver_object == 0 {
        return Ok(());
    }
    queue().retire_unstarted_for(
        inst.driver_id, domain.domain_id.raw(), domain.cookie,
        inst.provisional_driver_object,
    ).map(|_| ()).map_err(|_| nt_status::NtStatus::DEVICE_BUSY)
}
