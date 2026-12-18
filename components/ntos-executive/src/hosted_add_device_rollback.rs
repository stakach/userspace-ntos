//! Retained ownership of an unpublished AddDevice attempt and its producer projections.
use super::*;
use crate::spawn_hosts::shared_ingress::owner::runtime;

#[derive(Clone, Copy, Eq, PartialEq)]
enum Phase {
    Preparing,
    Dispatching,
    Retiring,
    Advancing,
    ProjectionInFlight,
    Blocked,
}

#[derive(Clone, Copy)]
struct CreatedDevice {
    registration: nt_io_manager::HostedDevicePointerRegistration,
    pointer_retired: bool,
    destroyed: bool,
    projection_retired: bool,
}

struct Owner {
    id: u64,
    instance: usize,
    domain: HostedDomainIdentity,
    pdo_id: u64,
    pdo: u64,
    pdo_created: bool,
    pdo_registration: Option<nt_io_manager::HostedDevicePointerRegistration>,
    pdo_canonical_retired: bool,
    pdo_confirmed_unbound: bool,
    pdo_allocation: Option<nt_io_manager::source_irp_auxiliary::SourcePoolAllocationIdentity>,
    driver_id: u64,
    driver_object: u64,
    previous_head: u64,
    committed_fdo: Option<nt_io_manager::DeviceId>,
    phase: Phase,
    blocked_status: Option<nt_status::NtStatus>,
    created: Vec<CreatedDevice>,
    created_reserved: usize,
    channel: Option<DriverInstance>,
    registry_identity: HostedRegistryIdentityId,
    registry_shared: u64,
    provider_registry_shared: Option<u64>,
    power_prepared: bool,
    dispatch_context_held: bool,
    bank_ticket: Option<SuspendedActiveHostedIrpTransfer>,
}

static mut OWNERS: Vec<Owner> = Vec::new();
static mut NEXT_OWNER: u64 = 1;

#[must_use]
pub(super) struct Reservation(u64);

pub(super) struct CreatedReservation(u64);

/// A failed AddDevice's exact rollback row remains owned until its deferred native cleanup is
/// terminal. The id is monotonic and is never reused; absence after abort began proves that
/// `advance_inner` removed this row after its last projection and bank effect.
#[must_use = "retain until this exact rollback is retired or blocked"]
pub(super) struct AbortReceipt(Reservation);

pub(super) enum AbortProgress {
    Retired,
    Retiring(AbortReceipt),
    Blocked(AbortReceipt),
}

#[derive(Default)]
pub(crate) struct Stats {
    pub live: usize,
    pub prepared: usize,
    pub retiring: usize,
    pub blocked: usize,
    pub devices: usize,
    pub retired_devices: usize,
}

pub(crate) unsafe fn stats() -> Stats {
    let mut result = Stats::default();
    for row in owners() {
        result.live += 1;
        result.prepared += usize::from(matches!(row.phase, Phase::Preparing | Phase::Dispatching));
        result.retiring += usize::from(matches!(
            row.phase,
            Phase::Retiring | Phase::Advancing | Phase::ProjectionInFlight
        ));
        result.blocked += usize::from(row.phase == Phase::Blocked);
        result.devices += row.created.len();
        result.retired_devices += row
            .created
            .iter()
            .filter(|device| device.projection_retired)
            .count();
    }
    result
}

pub(super) unsafe fn lifetime_quiesced(
    instance: usize,
    driver_id: u64,
    domain: HostedDomainIdentity,
) -> bool {
    owners()
        .iter()
        .all(|row| row.instance != instance && row.driver_id != driver_id && row.domain != domain)
}

pub(super) unsafe fn instance_quiesced(index: usize) -> bool {
    let current = instance(index);
    owners().iter().all(|row| {
        row.instance != index
            && current.is_none_or(|current| {
                row.driver_id != current.driver_id
                    && (row.domain.domain_id.raw() != current.hosted_domain_id
                        || row.domain.cookie != current.hosted_domain_cookie)
            })
    })
}

unsafe fn owners() -> &'static mut Vec<Owner> {
    &mut *core::ptr::addr_of_mut!(OWNERS)
}

unsafe fn owner(id: u64) -> &'static mut Owner {
    owners()
        .iter_mut()
        .find(|owner| owner.id == id)
        .expect("retained AddDevice owner missing")
}

pub(super) unsafe fn reserve(
    instance: usize,
    domain: HostedDomainIdentity,
    pdo_id: u64,
    driver_id: u64,
) -> Result<Reservation, nt_status::NtStatus> {
    let _durable = crate::allocator::enter_durable();
    if owners().iter().any(|owner| {
        owner.domain == domain
            || owner.pdo_id == pdo_id
            || owner.driver_id == driver_id
            || owner.dispatch_context_held
    }) {
        return Err(nt_status::NtStatus::DEVICE_BUSY);
    }
    let id = core::ptr::addr_of!(NEXT_OWNER).read();
    let next = id
        .checked_add(1)
        .ok_or(nt_status::NtStatus::INSUFFICIENT_RESOURCES)?;
    owners()
        .try_reserve(1)
        .map_err(|_| nt_status::NtStatus::INSUFFICIENT_RESOURCES)?;
    owners().push(Owner {
        id,
        instance,
        domain,
        pdo_id,
        pdo: 0,
        pdo_created: false,
        pdo_registration: None,
        pdo_canonical_retired: false,
        pdo_confirmed_unbound: true,
        pdo_allocation: None,
        driver_id,
        driver_object: 0,
        previous_head: 0,
        committed_fdo: None,
        phase: Phase::Preparing,
        blocked_status: None,
        created: Vec::new(),
        created_reserved: 0,
        channel: None,
        registry_identity: INVALID_HOSTED_REGISTRY_IDENTITY_ID,
        registry_shared: 0,
        provider_registry_shared: None,
        power_prepared: false,
        dispatch_context_held: false,
        bank_ticket: None,
    });
    core::ptr::addr_of_mut!(NEXT_OWNER).write(next);
    Ok(Reservation(id))
}

/// Transfer the one atomic primary/provider page claim to the rollback owner before either
/// projection or AddDevice enters native code. Deferred drain keeps the same exact ticket.
pub(super) unsafe fn attach_bank_ticket(
    reservation: &Reservation,
    bank_ticket: SuspendedActiveHostedIrpTransfer,
) -> Result<(), SuspendedActiveHostedIrpTransfer> {
    let Some(row) = owners().iter_mut().find(|row| row.id == reservation.0) else {
        return Err(bank_ticket);
    };
    if row.phase != Phase::Preparing || row.bank_ticket.is_some() {
        return Err(bank_ticket);
    }
    row.bank_ticket = Some(bank_ticket);
    Ok(())
}

/// A preparing rollback owns the exact target projection and the retained primary/provider
/// bank ticket. Do not authorize a different target or reuse a retired ticket.
pub(super) unsafe fn authorizes_projection(
    reservation: &Reservation, index: usize, sh: u64,
) -> bool {
    let Some(row) = owners().iter().find(|row| row.id == reservation.0) else { return false; };
    let Some(ticket) = row.bank_ticket.as_ref() else { return false; };
    let Some((source_index, source)) = instance_by_driver_id(row.driver_id) else { return false; };
    row.phase == Phase::Preparing
        && row.instance == index
        && instance(index).and_then(instance_domain_identity) == Some(row.domain)
        && row.registry_shared == source.exec_shared_va
        && (row.registry_shared == sh || row.provider_registry_shared == Some(sh))
        && hosted_add_device_continuation::add_device_bank_authorizes(ticket, source_index, index, sh)
}

pub(super) unsafe fn record_registry(
    reservation: &Reservation,
    identity: HostedRegistryIdentityId,
    shared: u64,
    provider_shared: Option<u64>,
) {
    let row = owner(reservation.0);
    assert!(row.phase == Phase::Preparing);
    row.registry_identity = identity;
    row.registry_shared = shared;
    row.provider_registry_shared = provider_shared;
}

pub(super) unsafe fn record_power(reservation: &Reservation) {
    owner(reservation.0).power_prepared = true;
}

pub(super) unsafe fn set_pdo(
    reservation: &Reservation,
    address: u64,
    created: bool,
    registration: Option<nt_io_manager::HostedDevicePointerRegistration>,
) {
    let allocation = if created && owner(reservation.0).pdo_allocation.is_none() {
        instance(owner(reservation.0).instance)
            .and_then(|inst| hosted_device_allocations::capture_allocation(inst, address).ok())
    } else { owner(reservation.0).pdo_allocation };
    let row = owner(reservation.0);
    assert!(row.phase == Phase::Preparing && address != 0);
    row.pdo = address;
    row.pdo_created = created;
    row.pdo_registration = registration;
    if registration.is_some() { row.pdo_confirmed_unbound = false; }
    row.pdo_allocation = allocation;
}

pub(super) unsafe fn begin_dispatch(reservation: &Reservation) {
    let instance_index = owner(reservation.0).instance;
    let channel = instance(instance_index).expect("reserved AddDevice provider missing");
    let row = owner(reservation.0);
    assert!(row.phase == Phase::Preparing && row.pdo != 0);
    assert!(
        row.domain.domain_id.raw() == channel.hosted_domain_id
            && row.domain.cookie == channel.hosted_domain_cookie
    );
    row.channel = Some(channel);
    row.phase = Phase::Dispatching;
    row.dispatch_context_held = true;
}

/// The provider's nested reverse callback may refer only to the PDO owned by
/// the currently entered AddDevice attempt. This observation retains its exact
/// registration generation; callers must keep their own alias owner afterward.
pub(super) unsafe fn active_pdo_registration(
    provider_instance: usize,
    domain: HostedDomainIdentity,
    address: u64,
) -> Option<nt_io_manager::HostedDevicePointerRegistration> {
    let row = owners().iter().find(|row| {
        row.phase == Phase::Dispatching && row.dispatch_context_held
            && row.instance == provider_instance && row.domain == domain
            && row.pdo == address
    })?;
    let registration = row.pdo_registration?;
    (registration.domain() == domain
        && registration.address() == address
        && registration.device_id().raw() == row.pdo_id
        && io_manager_mut().hosted_device_pointer_registration(domain, address)
            == Some(registration))
        .then_some(registration)
}

/// The provider's active AddDevice can project its exact PDO into the dependent's
/// primary bank. This authority is tied to the retained attempt and PDO generation.
pub(super) struct DxgProjectionAuthority {
    rollback_id: u64,
    provider_instance: usize,
    provider_domain: HostedDomainIdentity,
    provider_pdo: nt_io_manager::HostedDevicePointerRegistration,
    dependent_instance: usize,
    dependent_domain: HostedDomainIdentity,
    bank_ticket: ActiveHostedIrpTransferTicket,
}

pub(super) unsafe fn capture_dxg_projection_authority(
    provider_instance: usize,
    provider_domain: HostedDomainIdentity,
    provider_pdo: nt_io_manager::HostedDevicePointerRegistration,
    dependent_instance: usize,
    dependent_domain: HostedDomainIdentity,
) -> Option<DxgProjectionAuthority> {
    let mut matches = owners().iter().filter(|row| {
        row.phase == Phase::Dispatching && row.dispatch_context_held
            && row.instance == provider_instance && row.domain == provider_domain
            && row.pdo_registration == Some(provider_pdo)
    });
    let row = matches.next()?;
    if matches.next().is_some() { return None; }
    let authority = DxgProjectionAuthority {
        rollback_id: row.id, provider_instance, provider_domain, provider_pdo,
        dependent_instance, dependent_domain, bank_ticket: row.bank_ticket.as_ref()?.ticket,
    };
    let sh = instance(dependent_instance)?.exec_shared_va;
    authorizes_dxg_projection(&authority, dependent_instance, sh).then_some(authority)
}

pub(super) unsafe fn authorizes_dxg_projection(
    authority: &DxgProjectionAuthority, index: usize, sh: u64,
) -> bool {
    let Some(row) = owners().iter().find(|row| row.id == authority.rollback_id) else {
        return false;
    };
    let Some(ticket) = row.bank_ticket.as_ref() else { return false; };
    let Some((source_index, source)) = instance_by_driver_id(row.driver_id) else { return false; };
    let Some(provider) = instance(authority.provider_instance) else { return false; };
    row.phase == Phase::Dispatching && row.dispatch_context_held
        && row.instance == authority.provider_instance && row.domain == authority.provider_domain
        && row.pdo_registration == Some(authority.provider_pdo)
        && row.pdo == authority.provider_pdo.address()
        && row.pdo_id == authority.provider_pdo.device_id().raw()
        && io_manager_mut().hosted_device_pointer_registration(row.domain, row.pdo)
            == Some(authority.provider_pdo)
        && instance_domain_identity(provider) == Some(authority.provider_domain)
        && source_index == authority.dependent_instance && index == authority.dependent_instance
        && instance_domain_identity(source) == Some(authority.dependent_domain)
        && row.registry_shared == sh && row.provider_registry_shared == Some(provider.exec_shared_va)
        && ticket.ticket == authority.bank_ticket && ticket.ticket.key().0 == sh
        && hosted_add_device_continuation::add_device_bank_authorizes(ticket, index, index, sh)
        && hosted_add_device_continuation::add_device_bank_authorizes(
            ticket, index, authority.provider_instance, provider.exec_shared_va,
        )
}

/// Validate DxgKrnl's AddDevice out cell against an FDO created by this same
/// retained attempt. The FDO publication keeps its allocation live while the
/// provider is parked in the nested callback.
pub(super) unsafe fn active_created_output(
    provider_instance: usize,
    domain: HostedDomainIdentity,
    pdo: nt_io_manager::HostedDevicePointerRegistration,
    address: u64,
) -> Option<(u64, nt_io_manager::source_irp_auxiliary::SourcePoolAllocationIdentity,
    nt_io_manager::HostedDevicePointerRegistration)> {
    if active_pdo_registration(provider_instance, domain, pdo.address()) != Some(pdo) {
        return None;
    }
    let inst = instance(provider_instance)?;
    let row = owners().iter().find(|row| {
        row.phase == Phase::Dispatching && row.instance == provider_instance
            && row.domain == domain && row.pdo_registration == Some(pdo)
    })?;
    for created in &row.created {
        let registration = created.registration;
        if created.pointer_retired || created.destroyed || created.projection_retired
            || io_manager_mut().hosted_device_pointer_registration(
                domain, registration.address()) != Some(registration)
        {
            continue;
        }
        let Ok(allocation) = hosted_device_allocations::capture_allocation(
            inst, registration.address()) else { continue; };
        let Some(offset) = address.checked_sub(registration.address()) else { continue; };
        if offset < WDM_X64_DEVICE_OBJECT_SIZE as u64
            || offset.checked_add(8).is_none_or(|end| end > allocation.capacity)
        {
            continue;
        }
        let exec = component_pool_to_exec_va(inst.exec_pool_va, address, 8)?;
        return Some((exec, allocation, registration));
    }
    None
}

pub(super) unsafe fn admit_mutation(
    domain: HostedDomainIdentity,
    ch: &crate::spawn_hosts::PumpChannel,
    reply_cap: u64,
    badge: u64,
) -> Result<(), nt_status::NtStatus> {
    let Some(row) = owners().iter().find(|owner| owner.domain == domain) else {
        return Ok(());
    };
    let exact = row.channel.is_some_and(|channel| {
        runtime::channel_route(ch)
                .ok()
                .flatten()
                .is_some_and(|route| route.badge() == badge)
            && super::instance_for_pump_channel(ch, reply_cap)
                .is_some_and(|(index, _)| index == row.instance)
            && channel.tcb == ch.tcb
            && channel.fault_ep == ch.fault_ep
            && channel.pml4 == ch.pml4
            && channel.exec_shared_va == ch.shared_va
    });
    if row.phase != Phase::Dispatching || !exact {
        return Err(nt_status::NtStatus::DEVICE_BUSY);
    }
    Ok(())
}

pub(super) unsafe fn power_report_target(
    domain: HostedDomainIdentity,
    ch: &crate::spawn_hosts::PumpChannel,
    reply_cap: u64,
    badge: u64,
    device: nt_io_manager::DeviceId,
) -> Result<Option<u64>, nt_status::NtStatus> {
    let (pdo_id, owned, live, dispatching) = {
        let Some(row) = owners().iter().find(|row| row.domain == domain) else {
            return Ok(None);
        };
        let created = row.created.iter().find(|created| {
            created.registration.domain() == domain && created.registration.device_id() == device
        });
        let is_pdo = device.raw() == row.pdo_id;
        (row.pdo_id, is_pdo || created.is_some(),
            is_pdo || created.is_some_and(|created| {
                !created.pointer_retired && !created.destroyed && !created.projection_retired
            }),
            row.phase == Phase::Dispatching && row.power_prepared && row.dispatch_context_held)
    };
    if !owned { return Ok(None); }
    admit_mutation(domain, ch, reply_cap, badge)?;
    if !live || !dispatching {
        return Err(nt_status::NtStatus::ACCESS_DENIED);
    }
    Ok(Some(pdo_id))
}

/// CREATE calls this before acquiring the canonical device or pointer registration.
pub(super) unsafe fn reserve_created(
    domain: HostedDomainIdentity,
    ch: &crate::spawn_hosts::PumpChannel,
    reply_cap: u64,
    badge: u64,
) -> Result<Option<CreatedReservation>, nt_status::NtStatus> {
    let _durable = crate::allocator::enter_durable();
    admit_mutation(domain, ch, reply_cap, badge)?;
    let Some(row) = owners().iter_mut().find(|owner| owner.domain == domain) else {
        return Ok(None);
    };
    if row.phase != Phase::Dispatching {
        return Err(nt_status::NtStatus::DEVICE_BUSY);
    }
    let pending = row
        .created_reserved
        .checked_add(1)
        .ok_or(nt_status::NtStatus::INSUFFICIENT_RESOURCES)?;
    row.created
        .try_reserve(pending)
        .map_err(|_| nt_status::NtStatus::INSUFFICIENT_RESOURCES)?;
    row.created_reserved = pending;
    Ok(Some(CreatedReservation(row.id)))
}

pub(super) unsafe fn cancel_created(reservation: Option<CreatedReservation>) {
    if let Some(reservation) = reservation {
        let row = owner(reservation.0);
        row.created_reserved = row
            .created_reserved
            .checked_sub(1)
            .expect("CREATE reservation missing");
    }
}

pub(super) unsafe fn record_created(
    reservation: Option<CreatedReservation>,
    registration: nt_io_manager::HostedDevicePointerRegistration,
) {
    let Some(reservation) = reservation else {
        return;
    };
    let row = owner(reservation.0);
    assert!(
        row.phase == Phase::Dispatching
            && row.domain == registration.domain()
            && row.created.len() < row.created.capacity()
            && row.created_reserved != 0
    );
    row.created_reserved -= 1;
    row.created.push(CreatedDevice {
        registration,
        pointer_retired: false,
        destroyed: false,
        projection_retired: false,
    });
}

/// The FDO registration minted by this exact AddDevice dispatch remains owned by this rollback
/// row until stack publication commits. A canonical lookup alone cannot establish that owner.
pub(super) unsafe fn owns_created_registration(
    reservation: &Reservation,
    registration: nt_io_manager::HostedDevicePointerRegistration,
) -> bool {
    let row = owner(reservation.0);
    row.phase == Phase::Preparing
        && row.created.iter().any(|created| {
            created.registration == registration
                && !created.pointer_retired
                && !created.destroyed
                && !created.projection_retired
        })
}

/// Prove that the active class AddDevice created one live PortDO FDO above the exact canonical
/// lower device. CONNECT is forwarded to a lower alias, while the PortDO itself is a distinct
/// class-owned object. The exact provider channel and callback phase are part of this proof.
pub(super) unsafe fn inflight_created_above_lower(
    domain: HostedDomainIdentity,
    ch: &crate::spawn_hosts::PumpChannel,
    reply_cap: u64,
    badge: u64,
    lower: nt_io_manager::DeviceId,
    class_driver: nt_io_manager::DriverId,
) -> Result<Option<nt_io_manager::HostedDevicePointerRegistration>, nt_status::NtStatus> {
    let Some((phase, dispatch_context_held)) = owners()
        .iter()
        .find(|row| row.domain == domain)
        .map(|row| (row.phase, row.dispatch_context_held))
    else {
        return Ok(None);
    };
    if phase != Phase::Dispatching || !dispatch_context_held {
        return Err(nt_status::NtStatus::DEVICE_BUSY);
    }
    admit_mutation(domain, ch, reply_cap, badge)?;
    let row = owners()
        .iter()
        .find(|row| row.domain == domain)
        .ok_or(nt_status::NtStatus::DEVICE_BUSY)?;
    if nt_io_manager::DriverId(row.driver_id) != class_driver {
        return Err(nt_status::NtStatus::INVALID_HANDLE);
    }
    let mut match_registration = None;
    for created in &row.created {
        let registration = created.registration;
        if registration.domain() != domain
            || created.pointer_retired || created.destroyed || created.projection_retired
            || io_manager_mut().hosted_device_pointer_registration(domain, registration.address())
                != Some(registration)
        {
            return Err(nt_status::NtStatus::INVALID_HANDLE);
        }
        if io_manager_mut().device(registration.device_id()).is_some_and(|canonical| {
            canonical.driver_id == class_driver && canonical.attached_to == Some(lower)
        }) {
            if match_registration.replace(registration).is_some() {
                return Err(nt_status::NtStatus::INVALID_HANDLE);
            }
        }
    }
    Ok(match_registration)
}

pub(super) unsafe fn record_retired(registration: nt_io_manager::HostedDevicePointerRegistration) {
    for row in owners() {
        if let Some(device) = row
            .created
            .iter_mut()
            .find(|device| device.registration == registration)
        {
            device.pointer_retired = true;
            device.destroyed = true;
            device.projection_retired = true;
        }
    }
}

pub(super) unsafe fn completed_dispatch(
    reservation: &Reservation,
    result: &AddDeviceDispatchResult,
) {
    let row = owner(reservation.0);
    assert!(row.phase == Phase::Dispatching && row.created_reserved == 0);
    row.driver_object = result.driver_object;
    row.previous_head = result.previous_device_head;
    row.phase = Phase::Preparing;
    row.dispatch_context_held = false;
}

pub(super) unsafe fn committed_stack(reservation: &Reservation, fdo: nt_io_manager::DeviceId) {
    owner(reservation.0).committed_fdo = Some(fdo);
}

pub(super) unsafe fn commit(reservation: Reservation) {
    let index = owners()
        .iter()
        .position(|owner| owner.id == reservation.0)
        .unwrap();
    assert!(owners()[index].phase == Phase::Preparing && owners()[index].created_reserved == 0);
    owners().swap_remove(index);
}

/// Finalize a typed AddDevice only when its exact shared-page claim can be retired. A refusal
/// leaves the committed projection owner and the bank ticket together for a no-replay retry.
pub(super) unsafe fn commit_banked(
    reservation: Reservation,
) -> Result<(), Reservation> {
    let Some(index) = owners().iter().position(|owner| owner.id == reservation.0) else {
        return Err(reservation);
    };
    if owners()[index].phase != Phase::Preparing || owners()[index].created_reserved != 0 {
        return Err(reservation);
    }
    if let Some(ticket) = owners()[index].bank_ticket.take() {
        match crate::driver_launch::hosted_add_device_continuation::retire_add_device_bank(ticket) {
            Ok(()) => {}
            Err((_, ticket)) => {
                owners()[index].bank_ticket = Some(ticket);
                return Err(reservation);
            }
        }
    }
    owners().swap_remove(index);
    Ok(())
}

pub(super) unsafe fn block(reservation: Reservation, status: nt_status::NtStatus) {
    block_id(reservation.0, status);
}

unsafe fn block_id(id: u64, status: nt_status::NtStatus) {
    let row = owner(id);
    row.phase = Phase::Blocked;
    row.blocked_status = Some(status);
}

pub(super) unsafe fn abort(reservation: Reservation) {
    owner(reservation.0).phase = Phase::Retiring;
    let _ = advance(reservation.0);
}

/// Start rollback once, retaining the exact row selector when cleanup must continue later.
/// A blocked row keeps its physical bank and cannot authorize parent-stack teardown.
pub(super) unsafe fn abort_owned(reservation: Reservation) -> AbortProgress {
    let id = reservation.0;
    let Some(row) = owners().iter_mut().find(|row| row.id == id) else {
        return AbortProgress::Blocked(AbortReceipt(reservation));
    };
    if !matches!(row.phase, Phase::Preparing | Phase::Dispatching) {
        return AbortProgress::Blocked(AbortReceipt(reservation));
    }
    row.phase = Phase::Retiring;
    let _ = advance(id);
    observe_abort(AbortReceipt(reservation))
}

/// Retry only a still-retiring row. Global rollback drain may have completed this exact id in
/// the meantime; an absent row is terminal because no other path can reuse its reservation.
pub(super) unsafe fn retry_abort_owned(receipt: AbortReceipt) -> AbortProgress {
    let id = receipt.0.0;
    let Some(row) = owners().iter().find(|row| row.id == id) else {
        return AbortProgress::Retired;
    };
    if row.phase != Phase::Retiring {
        return AbortProgress::Blocked(receipt);
    }
    let _ = advance(id);
    observe_abort(receipt)
}

unsafe fn observe_abort(receipt: AbortReceipt) -> AbortProgress {
    match owners().iter().find(|row| row.id == receipt.0.0).map(|row| row.phase) {
        None => AbortProgress::Retired,
        Some(Phase::Retiring) => AbortProgress::Retiring(receipt),
        Some(_) => AbortProgress::Blocked(receipt),
    }
}

unsafe fn advance(id: u64) -> Result<(), nt_status::NtStatus> {
    if owner(id).phase != Phase::Retiring {
        return Err(nt_status::NtStatus::DEVICE_BUSY);
    }
    owner(id).phase = Phase::Advancing;
    let result = advance_inner(id);
    if result.is_err() && owner(id).phase == Phase::Advancing {
        owner(id).phase = Phase::Retiring;
    }
    result
}

unsafe fn advance_inner(id: u64) -> Result<(), nt_status::NtStatus> {
    let (instance_index, domain) = {
        let row = owner(id);
        (row.instance, row.domain)
    };
    if !instance(instance_index).is_some_and(|current| {
        current.hosted_domain_id == domain.domain_id.raw()
            && current.hosted_domain_cookie == domain.cookie
    }) || io_manager_mut().hosted_domain_identity(domain.domain_id) != Some(domain)
    {
        block_id(id, nt_status::NtStatus::DEVICE_NOT_CONNECTED);
        return Err(nt_status::NtStatus::DEVICE_NOT_CONNECTED);
    }
    let (pdo_id, driver_id, committed) = {
        let row = owner(id);
        (row.pdo_id, row.driver_id, row.committed_fdo)
    };
    if let Some(fdo) = committed {
        if let Err(error) = hosted_pnp_manager_mut()
            .rollback_device_stack(pdo_id, fdo.raw(), driver_id)
            .map_err(hosted_pnp_status)
        {
            block_id(id, error);
            return Err(error);
        }
        owner(id).committed_fdo = None;
    }
    // Detach every owned stack member before destroying any member. Creation order need not
    // be top-of-stack order, and an upper FDO must not pin a lower FDO's cleanup indefinitely.
    for index in 0..owner(id).created.len() {
        let device = owner(id).created[index];
        if device.destroyed || device.projection_retired {
            continue;
        }
        if hosted_device_retirements_mut().iter().any(|pending| {
            pending.domain == device.registration.domain()
                && pending.device_object == device.registration.address()
                && pending.device_id == device.registration.device_id()
        }) {
            continue;
        }
        let Some(canonical) = io_manager_mut().device(device.registration.device_id()) else {
            block_id(id, nt_status::NtStatus::INVALID_DEVICE_REQUEST);
            return Err(nt_status::NtStatus::INVALID_DEVICE_REQUEST);
        };
        if canonical.attached_to.is_some() {
            io_manager_mut().detach_device_from_stack(device.registration.device_id())?;
        }
    }
    for index in 0..owner(id).created.len() {
        let device = owner(id).created[index];
        if device.projection_retired {
            continue;
        }
        if hosted_device_retirements_mut().iter().any(|pending| {
            pending.domain == device.registration.domain()
                && pending.device_object == device.registration.address()
                && pending.device_id == device.registration.device_id()
        }) {
            return Err(nt_status::NtStatus::DEVICE_BUSY);
        }
        if !device.pointer_retired {
            hosted_device_allocations::retire_canonical_pointer(io_manager_mut(), device.registration)?;
            owner(id).created[index].pointer_retired = true;
        }
        if !device.destroyed {
            match io_manager_mut().destroy_device(device.registration.device_id()) {
                Ok(_) => owner(id).created[index].destroyed = true,
                Err(nt_status::NtStatus::DELETE_PENDING) => {
                    return Err(nt_status::NtStatus::DELETE_PENDING)
                }
                Err(error) => {
                    // The object-manager port may have failed after removal of the device record.
                    // A missing record on retry cannot prove that external cleanup succeeded.
                    block_id(id, error);
                    return Err(error);
                }
            }
        }
    }
    if let Some(registration) = owner(id).pdo_registration {
        if owner(id).pdo_created && !owner(id).pdo_canonical_retired {
            hosted_device_allocations::retire_canonical_pointer(io_manager_mut(), registration)?;
            owner(id).pdo_canonical_retired = true;
        }
    }
    let (instance, driver_object, pdo, previous_head, delete_pdo) = {
        let row = owner(id);
        (
            row.instance,
            row.driver_object,
            row.pdo,
            row.previous_head,
            row.pdo_created,
        )
    };
    if pdo != 0 {
        if delete_pdo && !owner(id).pdo_canonical_retired && !owner(id).pdo_confirmed_unbound {
            return Err(nt_status::NtStatus::DEVICE_BUSY);
        }
        let inst = super::instance(instance).ok_or(nt_status::NtStatus::DEVICE_NOT_CONNECTED)?;
        let mut expected = Vec::new();
        expected.try_reserve_exact(owner(id).created.len() + usize::from(delete_pdo))
            .map_err(|_| nt_status::NtStatus::INSUFFICIENT_RESOURCES)?;
        for device in &owner(id).created {
            if !device.projection_retired { expected.push(device.registration.address()); }
        }
        if delete_pdo { expected.push(pdo); }
        if delete_pdo && !hosted_device_allocations::protects_allocation(inst, pdo) {
            let original = owner(id).pdo_allocation.ok_or(nt_status::NtStatus::INVALID_HANDLE)?;
            if original.component_address != pdo { return Err(nt_status::NtStatus::INVALID_PARAMETER); }
            hosted_device_allocations::protect_allocation_exact(inst, pdo, Some(original))?;
        }
        hosted_device_allocations::validate_rollback_allocations(inst, driver_object, pdo,
            previous_head, delete_pdo, &expected)?;
        // Check every original logical owner before any physical chain or PDO attachment effect.
        for device in &owner(id).created {
            if !device.projection_retired {
                hosted_device_retirement::validate_canonical_retirement(device.registration.address(),
                    &CanonicalRetirement::Retired { registration: device.registration })?;
            }
        }
        if delete_pdo {
            let canonical = match owner(id).pdo_registration {
                Some(registration) if owner(id).pdo_canonical_retired => CanonicalRetirement::Retired { registration },
                None if owner(id).pdo_confirmed_unbound => CanonicalRetirement::ConfirmedUnbound { domain: owner(id).domain },
                _ => return Err(nt_status::NtStatus::DEVICE_BUSY),
            };
            hosted_device_retirement::validate_canonical_retirement(pdo, &canonical)?;
        }
        owner(id).phase = Phase::ProjectionInFlight;
        for index in 0..owner(id).created.len() {
            let device = owner(id).created[index];
            if device.projection_retired { continue; }
            if let Err(error) = retire_hosted_device_projection(inst, device.registration.address(),
                CanonicalRetirement::Retired { registration: device.registration }, Some(pdo)) {
                block_id(id, error);
                return Err(error);
            }
            owner(id).created[index].projection_retired = true;
        }
        if delete_pdo {
            let canonical = match owner(id).pdo_registration {
                Some(registration) if owner(id).pdo_canonical_retired => CanonicalRetirement::Retired { registration },
                None if owner(id).pdo_confirmed_unbound => CanonicalRetirement::ConfirmedUnbound { domain: owner(id).domain },
                _ => return Err(nt_status::NtStatus::DEVICE_BUSY),
            };
            if let Err(error) = retire_hosted_device_projection(inst, pdo, canonical, None) {
                block_id(id, error);
                return Err(error);
            }
            owner(id).pdo_created = false;
        }
    }
    let (power_prepared, registry_identity, shared, provider_shared) = {
        let row = owner(id);
        (
            row.power_prepared,
            row.registry_identity,
            row.registry_shared,
            row.provider_registry_shared,
        )
    };
    if power_prepared {
        crate::power_manager::unregister_device(pdo_id);
        owner(id).power_prepared = false;
    }
    if shared != 0 {
        clear_shared_registry_identity_at(shared);
        owner(id).registry_shared = 0;
    }
    if let Some(shared) = provider_shared {
        clear_shared_registry_identity_at(shared);
        owner(id).provider_registry_shared = None;
    }
    let ticket = owner(id).bank_ticket.take();
    if let Some(ticket) = ticket {
        match crate::driver_launch::hosted_add_device_continuation::retire_add_device_bank(ticket) {
            Ok(()) => {}
            Err((status, ticket)) => {
                owner(id).bank_ticket = Some(ticket);
                return Err(status);
            }
        }
    }
    if registry_identity != INVALID_HOSTED_REGISTRY_IDENTITY_ID {
        release_hosted_registry_identity(registry_identity);
    }
    let index = owners().iter().position(|owner| owner.id == id).unwrap();
    owners().swap_remove(index);
    Ok(())
}

pub(super) unsafe fn drain() -> usize {
    let mut index = 0;
    let mut completed = 0;
    while index < owners().len() {
        let id = owners()[index].id;
        if owners()[index].phase == Phase::Retiring && advance(id).is_ok() {
            completed += 1;
        } else {
            index += 1;
        }
    }
    completed
}
