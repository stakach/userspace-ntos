//! Callback objects: `ExCreateCallback`, `ExRegisterCallback` and `ExUnregisterCallback`.
//!
//! Root keeps the objects, the registrations and the calls that are owed. A driver has a body of
//! its own for each open, which counts its references. It asks root for its calls one by one and
//! makes them itself, as `hosted_driver_fs_change` does.
//!
//! Only the kernel notifies here. `ExNotifyCallback` is not exported, because a driver would have
//! to wait for routines in other drivers' address spaces.

use super::*;
use component_scheduler::service_continuation::RootRow;
use nt_kernel_exec::callback_object::{CallbackCall, CallbackError, CallbackObjects, POWER_STATE};
use nt_status::NtStatus;

pub(super) const LABEL: u64 = 0x7FC;

const OP_OPEN: u64 = 1;
const OP_CLOSE: u64 = 2;
const OP_REGISTER: u64 = 3;
const OP_UNREGISTER: u64 = 4;
/// Ends the call of the registration that is given, if any, and asks for the next one.
const OP_NEXT: u64 = 5;

const OPEN_CREATE: u64 = 1;
const OPEN_MULTIPLE: u64 = 2;
const OPEN_NAMED: u64 = 4;

const OBJECT_ATTRIBUTES_BYTES: u32 = 0x30;
/// One millisecond, relative.
static RUNNING_ROUTINE_POLL_100NS: i64 = -10_000;

/// What a driver has for a `CALLBACK_OBJECT`, which is opaque to it.
#[repr(C)]
struct Body {
    signature: u64,
    object: u64,
    references: AtomicU64,
}

const BODY_BYTES: u64 = core::mem::size_of::<Body>() as u64;
const SIGNATURE: u64 = u64::from_le_bytes(*b"CallObj\0");

/// One owed call, as root writes it to the lane's argument page.
#[repr(C)]
#[derive(Clone, Copy)]
struct Owed {
    routine: u64,
    context: u64,
    arguments: [u64; 2],
}

const _: () = assert!(core::mem::size_of::<Owed>() as u64 <= FSD_ARG_BYTES);

// --- in the driver ---

/// A request whose answer does not have its shape may have changed root's records: neither
/// repeating nor ignoring it is safe.
unsafe fn call(operation: u64, a1: u64, a2: u64, a3: u64) -> (i32, u64) {
    let (info, status, value, _, _) = call_on4_raw((LABEL << 12) | 4, operation, a1, a2, a3);
    if info != 2 {
        crate::provider_bugcheck::report(0xc4, [LABEL, operation, a1, info]);
    }
    (status as u32 as i32, value)
}

unsafe fn body<'a>(object: u64) -> Option<&'a Body> {
    let ours = component_pool_allocation_capacity(object)
        .is_some_and(|capacity| capacity >= BODY_BYTES)
        && read_unaligned(object as *const u64) == SIGNATURE;
    ours.then(|| &*(object as *const Body))
}

/// `NTSTATUS ExCreateCallback(PCALLBACK_OBJECT *, POBJECT_ATTRIBUTES, BOOLEAN Create,
/// BOOLEAN AllowMultipleCallbacks)`.
unsafe extern "win64" fn ex_create_callback(
    output: u64,
    attributes: u64,
    create: u8,
    multiple: u8,
) -> i32 {
    if output == 0 {
        return STATUS_ACCESS_VIOLATION;
    }
    if attributes == 0 || read_unaligned(attributes as *const u32) != OBJECT_ATTRIBUTES_BYTES {
        return STATUS_INVALID_PARAMETER;
    }
    let mut flags = u64::from(create != 0) * OPEN_CREATE + u64::from(multiple != 0) * OPEN_MULTIPLE;
    let memory = pool_alloc(BODY_BYTES);
    if memory == 0 {
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    let (status, object) = {
        let _guard = component_device_reply_lock();
        if read_unaligned((attributes + 0x10) as *const u64) != 0 {
            let name = object_attributes_root_and_name::<HOSTED_REGISTRY_PATH_MAX>(attributes)
                .filter(|(root, name)| *root == 0 && !name.is_empty());
            if !name.is_some_and(|(_, name)| write_registry_arg_ascii(
                HOSTED_REGISTRY_ARG_KEY_LEN, HOSTED_REGISTRY_ARG_KEY_OFF, &name))
            {
                pool_free(memory);
                return NtStatus::OBJECT_NAME_INVALID.raw();
            }
            flags |= OPEN_NAMED;
        }
        call(OP_OPEN, flags, 0, 0)
    };
    if status != STATUS_SUCCESS {
        pool_free(memory);
        return status;
    }
    (memory as *mut Body).write(Body {
        signature: SIGNATURE,
        object,
        references: AtomicU64::new(1),
    });
    write_unaligned(output as *mut u64, memory);
    STATUS_SUCCESS
}

/// `PVOID ExRegisterCallback(PCALLBACK_OBJECT, PCALLBACK_FUNCTION, PVOID)`: null on failure.
unsafe extern "win64" fn ex_register_callback(object: u64, routine: u64, context: u64) -> u64 {
    let Some(body) = body(object).filter(|_| routine != 0) else { return 0 };
    let (status, registration) = call(OP_REGISTER, body.object, routine, context);
    if status == STATUS_SUCCESS { registration } else { 0 }
}

/// `VOID ExUnregisterCallback(PVOID)`. The routine does not run any more when this returns.
unsafe extern "win64" fn ex_unregister_callback(registration: u64) {
    if registration == 0 {
        return;
    }
    while call(OP_UNREGISTER, registration, 0, 0).0 == NtStatus::DEVICE_BUSY.raw() {
        s_ke_delay_execution_thread(
            0, 0, core::ptr::addr_of!(RUNNING_ROUTINE_POLL_100NS) as u64);
    }
}

pub(super) unsafe fn retain_if_owned(object: u64) -> Option<u64> {
    Some(body(object)?.references.fetch_add(1, Ordering::Relaxed) + 1)
}

/// Drop a reference that is not the last one. This needs no service, so any lane can do it.
pub(super) unsafe fn release_shared(object: u64) -> Option<u64> {
    body(object)?.references
        .try_update(Ordering::AcqRel, Ordering::Acquire, |count| (count > 1).then(|| count - 1))
        .ok()
        .map(|count| count - 1)
}

/// Drop the last reference: the body goes, and root learns that the open is over.
pub(super) unsafe fn release_last(object: u64) -> Option<u64> {
    let id = body(object)?.object;
    write_unaligned(object as *mut u64, 0);
    pool_free(object);
    call(OP_CLOSE, id, 0, 0);
    Some(0)
}

/// Make every call that this driver owes. Root answers "nothing" while another thread of the
/// driver does the same; that thread also takes what is left.
pub(super) unsafe fn component_dispatch() -> (i32, u64) {
    let mut made = 0;
    loop {
        let owed = {
            let _guard = component_device_reply_lock();
            let (status, registration) = call(OP_NEXT, made, 0, 0);
            if status != STATUS_SUCCESS || registration == 0 {
                return (STATUS_SUCCESS, 0);
            }
            made = registration;
            core::ptr::read_volatile(hosted_lane_window::component_arg() as *const Owed)
        };
        call_hosted_pe(owed.routine, &[owed.context, owed.arguments[0], owed.arguments[1]]);
    }
}

pub(super) fn bind(reg: &mut DriverExportRegistry) {
    reg.bind("ExCreateCallback", ex_create_callback as *const () as usize as u64);
    reg.bind("ExRegisterCallback", ex_register_callback as *const () as usize as u64);
    reg.bind("ExUnregisterCallback", ex_unregister_callback as *const () as usize as u64);
}

// --- in the executive ---

static mut OBJECTS: CallbackObjects<HostedDomainIdentity> = CallbackObjects::new();

/// Root only.
unsafe fn objects() -> &'static mut CallbackObjects<HostedDomainIdentity> {
    &mut *core::ptr::addr_of_mut!(OBJECTS)
}

fn status_of(error: CallbackError) -> NtStatus {
    match error {
        CallbackError::NotFound => NtStatus::OBJECT_NAME_NOT_FOUND,
        CallbackError::AlreadyRegistered => NtStatus::INVALID_PARAMETER,
        CallbackError::Running => NtStatus::DEVICE_BUSY,
        CallbackError::Exhausted => NtStatus::INSUFFICIENT_RESOURCES,
    }
}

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
) -> Result<u64, NtStatus> {
    let _durable = crate::allocator::enter_durable();
    let (index, inst) = instance_for_pump_channel(channel, reply_cap)
        .ok_or(NtStatus::ACCESS_DENIED)?;
    let domain = instance_domain_identity(inst).ok_or(NtStatus::ACCESS_DENIED)?;
    if hosted_driver_caller(index, inst, badge).is_none() {
        return Err(NtStatus::ACCESS_DENIED);
    }
    let arguments = hosted_lane_window::executive_arg(channel.shared_va, inst.exec_arg_va);
    if arguments == 0 {
        return Err(NtStatus::INVALID_PARAMETER);
    }
    let objects = objects();
    objects.make_permanent().map_err(status_of)?;
    match operation {
        OP_OPEN => {
            let name = if a1 & OPEN_NAMED != 0 {
                Some(read_registry_arg_ascii_at::<HOSTED_REGISTRY_PATH_MAX>(
                    arguments, HOSTED_REGISTRY_ARG_KEY_LEN, HOSTED_REGISTRY_ARG_KEY_OFF, false,
                ).ok_or(NtStatus::OBJECT_NAME_INVALID)?)
            } else {
                None
            };
            objects.open(
                name.as_ref().map(|name| name.as_str()),
                a1 & OPEN_CREATE != 0,
                a1 & OPEN_MULTIPLE != 0,
            ).map_err(status_of)
        }
        OP_CLOSE => objects.close(a1).map(|()| 0).map_err(status_of),
        OP_REGISTER => {
            // The driver calls the routine itself, so its address gives it nothing new.
            objects.register(a1, domain, a2, a3).map_err(status_of)
        }
        OP_UNREGISTER => objects.unregister(domain, a1).map(|()| 0).map_err(status_of),
        OP_NEXT => {
            if a1 != 0 {
                objects.finish(domain, a1).map_err(status_of)?;
            }
            let Some(CallbackCall { registration, routine, context, arguments: words }) =
                objects.begin(domain) else { return Ok(0) };
            core::ptr::write_volatile(
                arguments as *mut Owed, Owed { routine, context, arguments: words });
            Ok(registration)
        }
        _ => Err(NtStatus::INVALID_PARAMETER),
    }
}

/// `PO_CB_SYSTEM_STATE_LOCK`: the system is about to leave its working state (0) or is back (1).
const PO_CB_SYSTEM_STATE_LOCK: u64 = 3;

/// Every routine of `\Callback\PowerState` is owed the news that the system goes down.
pub(crate) unsafe fn system_leaves_working_state() {
    let _durable = crate::allocator::enter_durable();
    let told = objects().make_permanent()
        .and_then(|()| objects().notify(POWER_STATE, [PO_CB_SYSTEM_STATE_LOCK, 0]));
    print_str(b"[callback] power-state routines=");
    print_u64(told.map_or(u64::MAX, |told| told as u64));
    print_str(b"\n");
}

/// Whether every routine has been called and has returned.
pub(crate) unsafe fn all_told() -> bool {
    objects().is_quiet()
}

pub(super) unsafe fn retire_domain(domain: HostedDomainIdentity) {
    objects().retire(domain);
}

/// A dispatch that was still running when root went on: a later pass finishes it.
static mut PENDING: Option<(HostedDomainIdentity, PendingProjectionControl)> = None;

/// The oldest call of a loaded driver that can be entered now.
unsafe fn deliverable() -> Option<(HostedDomainIdentity, u64, usize)> {
    objects().owing().find_map(|(domain, registration)| {
        let index = driver_instances()?.iter().position(|inst|
            inst.used && inst.ready && inst.exec_arg_va != 0
                && instance_domain_identity(*inst) == Some(domain))?;
        device_projection_control_admissible(index).then_some((domain, registration, index))
    })
}

/// Root boundary: continue the unfinished dispatch, or have one driver make its calls.
pub(super) unsafe fn redrive() -> usize {
    let Some(row) = RootRow::current() else { return 0 };
    let (domain, dispatched) = if let Some((domain, pending)) =
        (*core::ptr::addr_of_mut!(PENDING)).take()
    {
        (domain, pending.poll())
    } else if let Some((domain, _, index)) = deliverable() {
        let driver_object = instance(index).map_or(0, |inst| inst.driver_object);
        (domain, dispatch_device_projection_control_kept_at_root(
            &row, index, driver_object, FSD_DISPATCH_CALLBACK_OBJECT, 0, 0,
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
            print_str(b"[callback] driver no longer told status=0x");
            print_hex_u64(u64::from(status.raw() as u32));
            print_str(b"\n");
            objects().retire(domain);
            1
        }
    }
}

/// What [`redrive`] would do now; it changes with progress, never with a refusal.
pub(super) unsafe fn ready_identity() -> Option<u64> {
    match &*core::ptr::addr_of!(PENDING) {
        Some((_, pending)) => pending.ready_identity(),
        None => deliverable().map(|(_, registration, _)| registration),
    }
}
