//! `IoRegisterFsRegistrationChange`: a driver learns of every file system that registers.
//!
//! Root keeps the subscriptions and the changes that a driver was not told yet. The driver's side
//! asks for them one by one and calls the routine itself: inside the registration for the file
//! systems that are already there, as in NT, and in a dispatch from root for later ones. A device
//! of another driver gets a copy in this driver's own memory first, since its real address means
//! nothing here.

use super::*;
use component_scheduler::service_continuation::RootRow;

const OP_SUBSCRIBE: u64 = 1;
const OP_UNSUBSCRIBE: u64 = 2;
/// Ends the change whose ticket is given, if any, and asks for the next one.
const OP_NEXT: u64 = 3;
const OP_BIND: u64 = 4;

const FILE_SYSTEM_NAME_MAX: usize = 260;

/// One change, as root writes it to the lane's argument page.
#[repr(C)]
#[derive(Clone, Copy)]
struct Change {
    routine: u64,
    /// This driver's pointer to the device; zero while it has none.
    device: u64,
    active: u32,
    device_type: u32,
    flags: u32,
    characteristics: u32,
    stack_size: u32,
    name_units: u32,
    /// The path of the file system's driver object.
    name: [u16; FILE_SYSTEM_NAME_MAX],
}

const _: () = assert!(core::mem::size_of::<Change>() as u64 <= FSD_ARG_BYTES);

// --- in the driver ---

/// A request whose answer does not have its shape may have changed root's records: neither
/// repeating nor ignoring it is safe.
unsafe fn call(operation: u64, a1: u64, a2: u64) -> (i32, u64) {
    let (info, status, value, _, _) = call_on4_raw(
        (FSD_SERVICE_FS_CHANGE_LABEL << 12) | 4, operation, a1, a2, 0);
    if info != 2 {
        crate::provider_bugcheck::report(0xc4, [FSD_SERVICE_FS_CHANGE_LABEL, operation, a1, info]);
    }
    (status as u32 as i32, value)
}

/// `NTSTATUS IoRegisterFsRegistrationChange(PDRIVER_OBJECT, PDRIVER_FS_NOTIFICATION)`.
unsafe extern "win64" fn register(driver: u64, routine: u64) -> i32 {
    if driver == 0 || routine == 0 {
        return STATUS_INVALID_PARAMETER;
    }
    let (status, _) = call(OP_SUBSCRIBE, driver, routine);
    if status == STATUS_SUCCESS {
        tell_driver();
    }
    status
}

/// `VOID IoUnregisterFsRegistrationChange(PDRIVER_OBJECT, PDRIVER_FS_NOTIFICATION)`.
unsafe extern "win64" fn unregister(driver: u64, routine: u64) {
    call(OP_UNSUBSCRIBE, driver, routine);
}

/// Call the routines for everything this driver was not told yet. Root answers "nothing" while
/// another thread of the driver does the same; that thread also takes what is left.
unsafe fn tell_driver() {
    let mut told = 0;
    loop {
        let (ticket, change) = {
            let _guard = component_device_reply_lock();
            let (status, ticket) = call(OP_NEXT, told, 0);
            if status != STATUS_SUCCESS || ticket == 0 {
                return;
            }
            (ticket, core::ptr::read_volatile(hosted_lane_window::component_arg() as *const Change))
        };
        told = ticket;
        let device = if change.device != 0 {
            change.device
        } else if change.active != 0 {
            project(ticket, &change)
        } else {
            0 // The driver never saw this file system come.
        };
        if device != 0 {
            call_hosted_pe(change.routine, &[device, u64::from(change.active != 0)]);
        }
    }
}

unsafe fn project(ticket: u64, change: &Change) -> u64 {
    let units = (change.name_units as usize).min(FILE_SYSTEM_NAME_MAX);
    let device = match crate::hosted_driver_projection::create_foreign_device_projection(
        change.device_type,
        change.flags,
        change.characteristics,
        change.stack_size as u8,
        &change.name[..units],
        pool_alloc,
        pool_free,
    ) {
        Ok(device) => device,
        Err(_) => return 0,
    };
    // Root may own the storage also after a refusal, so a refused copy is not freed here.
    match call(OP_BIND, ticket, device) {
        (STATUS_SUCCESS, _) => device,
        _ => 0,
    }
}

pub(super) unsafe fn component_dispatch() -> (i32, u64) {
    tell_driver();
    (STATUS_SUCCESS, 0)
}

pub(super) fn bind(reg: &mut DriverExportRegistry) {
    reg.bind("IoRegisterFsRegistrationChange", register as *const () as usize as u64);
    reg.bind("IoUnregisterFsRegistrationChange", unregister as *const () as usize as u64);
}

// --- in the executive ---

pub(crate) unsafe fn service(
    channel: &PumpChannel,
    reply_cap: u64,
    badge: u64,
    words: [u64; 4],
) -> (i32, u64) {
    match serve(channel, reply_cap, badge, words) {
        Ok(value) => (STATUS_SUCCESS, value),
        Err(status) => (status.raw(), 0),
    }
}

unsafe fn serve(
    channel: &PumpChannel,
    reply_cap: u64,
    badge: u64,
    [operation, a1, a2, a3]: [u64; 4],
) -> Result<u64, nt_status::NtStatus> {
    use nt_status::NtStatus;
    let _durable = crate::allocator::enter_durable();
    let (index, inst) = instance_for_pump_channel(channel, reply_cap)
        .ok_or(NtStatus::ACCESS_DENIED)?;
    let domain = instance_domain_identity(inst).ok_or(NtStatus::ACCESS_DENIED)?;
    if hosted_driver_caller(index, inst, badge).is_none() {
        return Err(NtStatus::ACCESS_DENIED);
    }
    if a3 != 0 {
        return Err(NtStatus::INVALID_PARAMETER);
    }
    match operation {
        OP_SUBSCRIBE | OP_UNSUBSCRIBE => {
            let image_end = inst.image_frames.checked_mul(0x1000)
                .and_then(|bytes| FSD_CODE_VA.checked_add(bytes))
                .ok_or(NtStatus::INVALID_PARAMETER)?;
            if hosted_driver_object_claim::running_identity(inst) != Some(a1)
                || !(FSD_CODE_VA..image_end).contains(&a2)
            {
                return Err(NtStatus::INVALID_PARAMETER);
            }
            if operation == OP_SUBSCRIBE {
                io_manager_mut().subscribe_file_system_changes(domain, a2)?;
            } else {
                io_manager_mut().unsubscribe_file_system_changes(domain, a2);
            }
            Ok(0)
        }
        OP_NEXT if a2 == 0 => {
            let arguments = hosted_lane_window::executive_arg(channel.shared_va, inst.exec_arg_va);
            if arguments == 0 {
                return Err(NtStatus::INVALID_PARAMETER);
            }
            let io = io_manager_mut();
            if a1 != 0 {
                io.finish_file_system_notification(domain, a1)?;
            }
            let Some(event) = io.begin_file_system_notification(domain) else { return Ok(0) };
            core::ptr::write_volatile(arguments as *mut Change, describe(domain, event)?);
            Ok(event.ticket)
        }
        OP_BIND => {
            let event = io_manager_mut().running_file_system_notification(domain)
                .filter(|event| event.ticket == a1 && event.active)
                .ok_or(NtStatus::INVALID_PARAMETER)?;
            hosted_device_publication::register_foreign_hosted_device_projection(
                inst, domain, a2, event.device,
            ).map_err(|error| error.status)?;
            Ok(0)
        }
        _ => Err(NtStatus::INVALID_PARAMETER),
    }
}

fn describe(
    domain: HostedDomainIdentity,
    event: nt_io_manager::FileSystemNotification,
) -> Result<Change, nt_status::NtStatus> {
    let io = io_manager_mut();
    let device = io.device(event.device).ok_or(nt_status::NtStatus::INVALID_HANDLE)?;
    let driver = io.driver(device.driver_id).ok_or(nt_status::NtStatus::INVALID_HANDLE)?;
    let path = driver.name.to_units();
    let mut name = [0; FILE_SYSTEM_NAME_MAX];
    let units = path.len();
    name.get_mut(..units)
        .ok_or(nt_status::NtStatus::OBJECT_NAME_INVALID)?
        .copy_from_slice(&path);
    Ok(Change {
        routine: event.routine,
        device: io.hosted_device_address_by_identity(domain, event.device).unwrap_or(0),
        active: u32::from(event.active),
        device_type: device.device_type.0,
        flags: device.flags.bits(),
        characteristics: device.characteristics.bits(),
        stack_size: u32::from(device.stack_size),
        name_units: units as u32,
        name,
    })
}

/// A dispatch that was still running when root went on: a later pass finishes it.
static mut PENDING: Option<(HostedDomainIdentity, PendingProjectionControl)> = None;

/// The oldest change for a loaded driver that can be entered now.
unsafe fn deliverable() -> Option<(HostedDomainIdentity, u64, usize)> {
    io_manager_mut().domains_with_file_system_notifications().find_map(|(domain, ticket)| {
        let index = driver_instances()?.iter().position(|inst|
            inst.used && inst.ready && inst.exec_arg_va != 0
                && instance_domain_identity(*inst) == Some(domain))?;
        device_projection_control_admissible(index).then_some((domain, ticket, index))
    })
}

/// Root boundary: continue the unfinished dispatch, or tell one driver of what it does not know.
pub(super) unsafe fn redrive() -> usize {
    let Some(row) = RootRow::current() else { return 0 };
    let (domain, dispatched) = if let Some((domain, pending)) =
        (*core::ptr::addr_of_mut!(PENDING)).take()
    {
        (domain, pending.poll())
    } else if let Some((domain, _, index)) = deliverable() {
        let driver_object = instance(index).map_or(0, |inst| inst.driver_object);
        (domain, dispatch_device_projection_control_kept_at_root(
            &row, index, driver_object, FSD_DISPATCH_FS_CHANGE, 0, 0,
            crate::initial_system_driver_caller(),
        ))
    } else {
        return 0;
    };
    match dispatched {
        ProjectionControl::Pending(pending) => {
            *core::ptr::addr_of_mut!(PENDING) = Some((domain, pending));
            0
        }
        ProjectionControl::Done(Ok(_)) => 1,
        // Nobody can say how far the driver came: it is told nothing more.
        ProjectionControl::Done(Err(status)) => {
            print_str(b"[fs-change] driver no longer told of file systems status=0x");
            print_hex_u64(u64::from(status.raw() as u32));
            print_str(b"\n");
            io_manager_mut().retire_file_system_notifications(domain);
            1
        }
    }
}

/// What [`redrive`] would do now; it changes with progress, never with a refusal.
pub(super) unsafe fn ready_identity() -> Option<u64> {
    match &*core::ptr::addr_of!(PENDING) {
        Some((_, pending)) => pending.ready_identity(),
        None => deliverable().map(|(_, ticket, _)| ticket),
    }
}
