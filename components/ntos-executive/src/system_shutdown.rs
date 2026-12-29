//! Takes the system down once it has been asked to, from the outer service loop.
//!
//! The drivers that asked are told before and after the registry and the volumes are written. Then
//! every started device is told that the power goes, children first; the ACPI driver hears it last
//! and switches the machine off. A device gets its request at the top of its stack, one device at a
//! time, and the next one waits for the exact completion of the last.

use super::*;
use crate::exec_handler::registry_durability::DurableRegistryRequest;
use nt_io_abi::DeviceId;
use nt_io_manager::{
    detached_file_irp::{ExternalFileIrpDispatchPolicy, ExternalFileIrpRequest},
    power_irp_request::PowerParameters,
    shutdown_notification::ShutdownStage,
    DeviceType, IoParameters, StackFlags,
};
use nt_power_manager::shutdown::{
    set_power_order, AlreadyCommitted, ShutdownAction, ShutdownStep, SystemShutdown,
};

/// How soon a step that could not go on is tried again without another event.
const RETRY_INTERVAL_100NS: u64 = 100_000;

/// What a device is told.
#[derive(Clone, Copy)]
enum Told {
    /// `IRP_MJ_SHUTDOWN`, for which it registered itself or as a file system.
    Shutdown,
    /// `IRP_MN_SET_POWER` for the system state "shutdown".
    SetPower(ShutdownAction),
}

impl Told {
    const fn major(self) -> u8 {
        match self {
            Self::Shutdown => major::IRP_MJ_SHUTDOWN,
            Self::SetPower(_) => major::IRP_MJ_POWER,
        }
    }

    fn parameters(self) -> IoParameters {
        match self {
            Self::Shutdown => IoParameters::Shutdown,
            Self::SetPower(action) => IoParameters::Power(
                PowerParameters::system(
                    nt_power_types::IRP_MN_SET_POWER,
                    nt_power_types::SystemPowerState::Shutdown as u32,
                )
                .and_then(|power| power.with_forwarded_context(0, action.power_action()))
                .expect("SET_POWER has these parameters"),
            ),
        }
    }

    const fn event(self) -> &'static [u8] {
        match self {
            Self::Shutdown => b"device-told",
            Self::SetPower(_) => b"device-power",
        }
    }
}

/// The one notification that is out.
enum Notification {
    /// Its turn has come, but no driver has seen it yet.
    Ready(DeviceId, Told),
    Entered { irp: IrpId, device: DeviceId, told: Told, requestor_tid: u64 },
    /// Its result is known, and only the acknowledgement is left to retry.
    Completed(IrpId),
}

struct Owner {
    shutdown: SystemShutdown,
    notification: Option<Notification>,
    /// The devices that this step has yet to tell, the next one at the end.
    listed: Option<Vec<DeviceId>>,
    flush: Option<DurableRegistryRequest>,
    /// The routines of `\Callback\PowerState` have been given their call.
    callbacks_owed: bool,
    /// When to look again, while a step waits.
    retry_at: Option<u64>,
    running: bool,
}

/// Root-only: requested by a system service, and driven by the service loop.
static mut OWNER: Owner = Owner {
    shutdown: SystemShutdown::new(),
    notification: None,
    listed: None,
    flush: None,
    callbacks_owed: false,
    retry_at: None,
    running: false,
};

fn owner() -> &'static mut Owner {
    unsafe { &mut *core::ptr::addr_of_mut!(OWNER) }
}

fn trace(event: &[u8], value: u64, status: u32) {
    print_str(b"[shutdown] ");
    print_str(event);
    print_str(b" value=");
    print_u64(value);
    print_str(b" status=0x");
    print_hex(status);
    print_str(b"\n");
}

/// Start taking the system down.
pub(crate) fn request(action: ShutdownAction) -> Result<(), AlreadyCommitted> {
    let owner = owner();
    owner.shutdown.request(action)?;
    owner.retry_at = Some(crate::monotonic_time_100ns());
    trace(b"requested", action as u64, 0);
    Ok(())
}

pub(crate) fn next_deadline() -> Option<u64> {
    owner().retry_at
}

/// Go as far as possible.
///
/// # Safety
/// Root only, from the outer service loop, where a driver may be entered.
pub(crate) unsafe fn drive(handler: &mut crate::ExecNtHandler) {
    let owner = owner();
    if owner.running {
        return;
    }
    owner.running = true;
    while let Some(step) = owner.shutdown.step() {
        let finished = match step {
            ShutdownStep::PowerStateCallbacks => power_state_callbacks(owner),
            ShutdownStep::FirstChance => notify(owner, |_| registered(ShutdownStage::FirstChance)),
            ShutdownStep::LastChance => notify(owner, |_| registered(ShutdownStage::LastChance)),
            ShutdownStep::FileSystems => notify_listed(owner, file_systems, Told::Shutdown),
            ShutdownStep::SetPower(action) =>
                notify_listed(owner, || powered_devices(action), Told::SetPower(action)),
            ShutdownStep::FlushRegistry =>
                flush(owner, handler, b"registry-flushed", DurableRegistryRequest::flush_all),
            ShutdownStep::FlushVolumes =>
                flush(owner, handler, b"volumes-flushed", || Ok(DurableRegistryRequest::saved())),
            ShutdownStep::Stop(action) => stop(action),
        };
        if !finished {
            owner.retry_at =
                Some(crate::monotonic_time_100ns().saturating_add(RETRY_INTERVAL_100NS));
            break;
        }
        owner.shutdown.finish_step();
    }
    owner.running = false;
}

/// The service loop delivers the calls between two looks at them.
unsafe fn power_state_callbacks(owner: &mut Owner) -> bool {
    use crate::driver_launch::hosted_driver_callback_object as callbacks;
    if !core::mem::replace(&mut owner.callbacks_owed, true) {
        callbacks::system_leaves_working_state();
    }
    callbacks::all_told()
}

unsafe fn registered(stage: ShutdownStage) -> Option<(DeviceId, Told)> {
    io_manager_mut().take_shutdown_notification(stage).map(|device| (device, Told::Shutdown))
}

/// The registered file systems, the next one at the end.
fn file_systems() -> Vec<DeviceId> {
    // SAFETY: only the root service thread uses the I/O manager.
    let mut devices = match unsafe { io_manager_mut() }.file_systems_to_shut_down() {
        Ok(devices) => devices,
        Err(status) => {
            trace(b"file-systems", 0, status.raw() as u32);
            return Vec::new();
        }
    };
    devices.reverse();
    trace(b"file-systems", devices.len() as u64, 0);
    devices
}

/// The started devices that hear that the power goes, the next one at the end.
fn powered_devices(action: ShutdownAction) -> Vec<DeviceId> {
    // SAFETY: only the root service thread uses the I/O manager.
    let manager = unsafe { io_manager_mut() };
    let mut devices = set_power_order(
        unsafe { started_pdos_children_first() }.into_iter().map(DeviceId),
        |pdo| {
            manager.top_of_device_stack(pdo).ok().and_then(|top| manager.device(top))
                .is_some_and(|top| top.device_type == DeviceType::ACPI)
        },
        action,
    );
    devices.reverse();
    trace(b"power-devices", devices.len() as u64, 0);
    devices
}

/// Tell every device that `list` names when the step begins.
unsafe fn notify_listed(
    owner: &mut Owner,
    list: impl Fn() -> Vec<DeviceId>,
    told: Told,
) -> bool {
    if owner.listed.is_none() {
        owner.listed = Some(list());
    }
    let finished = notify(owner, |owner| Some((owner.listed.as_mut()?.pop()?, told)));
    if finished {
        owner.listed = None;
    }
    finished
}

/// Tell every device that `next` names. True once all of them have answered.
unsafe fn notify(
    owner: &mut Owner,
    next: impl Fn(&mut Owner) -> Option<(DeviceId, Told)>,
) -> bool {
    loop {
        let notification = match owner.notification.take() {
            Some(notification) => notification,
            None => match next(owner) {
                Some((device, told)) => Notification::Ready(device, told),
                None => return true,
            },
        };
        let (pending, progressed) = advance(notification);
        owner.notification = pending;
        if !progressed {
            return false;
        }
    }
}

unsafe fn advance(notification: Notification) -> (Option<Notification>, bool) {
    match notification {
        Notification::Ready(device, told) => send(device, told),
        Notification::Entered { irp, device, told, requestor_tid } => {
            let Some(completion) = completed_device_irp_exact(irp.raw(), told.major(), None)
                .filter(|completion| completion.client_id == IO_MANAGER_COMPONENT_ID
                    && completion.device_id == device.raw()
                    && completion.requestor_tid == requestor_tid)
            else {
                return (Some(notification), false);
            };
            trace(told.event(), device.raw(), completion.status);
            (Some(Notification::Completed(irp)), true)
        }
        Notification::Completed(irp) => {
            if crate::completion_retry::retried(acknowledge_completed_irp_strict(irp.raw()))
                .is_err()
            {
                return (Some(notification), false);
            }
            (None, true)
        }
    }
}

unsafe fn send(device: DeviceId, told: Told) -> (Option<Notification>, bool) {
    let caller = crate::initial_system_driver_caller();
    let requestor_tid = u64::from(caller.original_thread().thread_id());
    let request = ExternalFileIrpRequest {
        client: ClientId(IO_MANAGER_COMPONENT_ID),
        device_id: device,
        file_id: None,
        user_data: 0,
        requestor_tid,
        major: told.major(),
        parameters: told.parameters(),
        stack_flags: StackFlags::empty(),
        request_flags: nt_io_manager::irp_request_flags::IrpRequestFlags::NONE,
        initial_information: 0,
    };
    match hosted_file_owners::dispatch_deferring(
        caller, request, &[], &[], ExternalFileIrpDispatchPolicy::File,
    ) {
        Ok(hosted_file_owners::DispatchResult::Returned { status, .. }) => {
            trace(told.event(), device.raw(), status.raw() as u32);
            (None, true)
        }
        Ok(hosted_file_owners::DispatchResult::Outstanding { irp_id }) =>
            (Some(Notification::Entered { irp: irp_id, device, told, requestor_tid }), true),
        // No driver has seen it.
        Err(status) if status == nt_status::NtStatus::DEVICE_BUSY
            || status == nt_status::NtStatus::INSUFFICIENT_RESOURCES =>
            (Some(Notification::Ready(device, told)), false),
        Err(status) => {
            trace(b"device-refused", device.raw(), status.raw() as u32);
            (None, true)
        }
    }
}

/// Keep one flush going until it has an outcome. True once it has.
unsafe fn flush(
    owner: &mut Owner,
    handler: &mut crate::ExecNtHandler,
    done: &[u8],
    begin: unsafe fn() -> Result<DurableRegistryRequest, u32>,
) -> bool {
    let mut request = match owner.flush.take() {
        Some(request) => request,
        None => match begin() {
            Ok(request) => request,
            Err(status) => {
                trace(done, 0, status);
                return true;
            }
        },
    };
    let status = handler.attempt_durable_registry_request(&mut request);
    if status == nt_status::NtStatus::DEVICE_BUSY.raw() as u32 {
        owner.flush = Some(request);
        return false;
    }
    handler.release_durable_registry_request(request);
    trace(done, 0, status);
    true
}

unsafe fn stop(action: ShutdownAction) -> ! {
    trace(b"stop", action as u64, 0);
    if action == ShutdownAction::Restart {
        let status = crate::acpi_platform::reset_machine();
        trace(b"restart-failed", 0, status.raw() as u32);
    }
    // The ACPI driver has the machine's power off by now, if there is one and it could. Otherwise
    // everything is written, and a person can.
    print_str(b"[shutdown] it is now safe to turn off the computer\n");
    loop {
        // Without the executive no thread gets another service.
        let _ = crate::tcb_suspend_raw_r(crate::executor::supervisor_thread::ROOT_TCB);
    }
}
