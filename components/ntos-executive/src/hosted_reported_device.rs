//! `IoReportDetectedDevice`: a driver reports a device that no bus found (#1476).
//!
//! The device gets a root-enumerated PDO and a persistent `Enum` key. The driver runs it already,
//! so it counts as started, without `AddDevice` or START. On a later boot the PnP manager starts
//! it like any other root-enumerated device.

use super::*;
use crate::acpi_platform::{encode_registry_multi_sz, encode_registry_sz};
use crate::registry_mutation_work::ProviderRegistryResult;
use nt_config_client::SystemHiveMutation;
use nt_config_manager::RegistryValueType;
use nt_status::NtStatus;

/// `NTSTATUS IoReportDetectedDevice(PDRIVER_OBJECT, INTERFACE_TYPE, ULONG BusNumber, ULONG
/// SlotNumber, PCM_RESOURCE_LIST, PIO_RESOURCE_REQUIREMENTS_LIST, BOOLEAN ResourceAssigned,
/// PDEVICE_OBJECT *)`.
#[allow(clippy::too_many_arguments)]
unsafe extern "win64" fn report_detected_device(
    driver_object: u64, interface_type: u32, _bus: u32, _slot: u32,
    resources: u64, requirements: u64, _assigned: u8, device: *mut u64,
) -> i32 {
    if device.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    if resources != 0 || requirements != 0 || device.read_unaligned() != 0 {
        // Resources would need arbitration, and a PDO of the driver's own a bus of its own.
        return STATUS_NOT_SUPPORTED;
    }
    let (status, _, _) = hosted_registry_broker_call(
        HOSTED_REGISTRY_OP_REPORT_DEVICE, driver_object, u64::from(interface_type), 0);
    if status != STATUS_SUCCESS {
        return status;
    }
    let place = hosted_lane_window::component_arg() + HOSTED_REGISTRY_ARG_KEY_OFF;
    match hosted_stack_device_copy::own_pointer(read_volatile(place as *const u64)) {
        0 => STATUS_INSUFFICIENT_RESOURCES,
        pdo => {
            device.write_unaligned(pdo);
            STATUS_SUCCESS
        }
    }
}

pub(super) fn bind(reg: &mut DriverExportRegistry) {
    reg.bind("IoReportDetectedDevice", report_detected_device as *const () as usize as u64);
}

// --- in the executive ---

/// The PDO of a reported device, and the driver that runs it.
struct Reported {
    domain: HostedDomainIdentity,
    pdo: nt_io_manager::DeviceId,
}

static mut REPORTED: Vec<Reported> = Vec::new();

fn reported() -> &'static mut Vec<Reported> {
    // Every caller runs on the serialized root owner.
    unsafe { &mut *core::ptr::addr_of_mut!(REPORTED) }
}

/// Whether a driver of `domain` reported this device.
pub(super) fn is_reported_by(domain: HostedDomainIdentity, pdo: nt_io_manager::DeviceId) -> bool {
    reported().iter().any(|row| row.domain == domain && row.pdo == pdo)
}

/// Whether `instance_path` is a device that its driver reported and runs already.
pub(crate) unsafe fn is_running(instance_path: &str) -> bool {
    hosted_pnp_manager_mut()
        .devnode_for_instance(instance_path)
        .and_then(|devnode| hosted_pnp_manager_mut().pdo(devnode))
        .is_some_and(|pdo| reported().iter().any(|row| row.pdo.raw() == pdo))
}

/// A report whose `Enum` key is being written.
pub(crate) struct DeferredReportedDevice {
    pub(crate) caller: nt_process::native_handle::NativeHandleCaller,
    pub(crate) dispatch: driver_registry_handles::RegistryPublicationDispatch,
    pub(crate) expected_generation: u64,
    pub(crate) mount: nt_config_client::SystemHiveMount,
    domain: HostedDomainIdentity,
    device: nt_root_bus::ReportedDevice,
    key: String,
    /// What the key lacks.
    values: Vec<(&'static str, u32, Vec<u8>)>,
    output_arg: u64,
}

impl DeferredReportedDevice {
    /// The key and the values. Writing one again changes nothing, so a batch that lost to another
    /// writer is simply repeated.
    pub(crate) fn mutations(&self) -> Vec<SystemHiveMutation<'_>> {
        let key = SystemHiveMutation::CreateKey { path: &self.key };
        let values = self.values.iter().map(|(name, value_type, data)| {
            SystemHiveMutation::SetValue {
                path: &self.key, name, value_type: *value_type, data,
            }
        });
        core::iter::once(key).chain(values).collect()
    }

    /// The key is durable: make the device and name it to the driver.
    pub(crate) unsafe fn publish(&mut self) -> Result<(), i32> {
        self.publish_device().map_err(NtStatus::raw)
    }

    unsafe fn publish_device(&mut self) -> Result<(), NtStatus> {
        if io_manager_mut().hosted_domain_identity(self.domain.domain_id) != Some(self.domain) {
            return Err(NtStatus::DEVICE_NOT_CONNECTED);
        }
        reported().try_reserve(1).map_err(|_| NtStatus::INSUFFICIENT_RESOURCES)?;
        let device = &self.device;
        let pdo = publish_root_pdo(
            &device.instance_path, &device.hardware_ids, &device.compatible_ids,
            HostedPdoDescription::root_enumerated(),
        )?;
        hosted_pnp_manager_mut().start_reported_device(pdo).map_err(hosted_pnp_status)?;
        let pdo = nt_io_manager::DeviceId(pdo);
        // An earlier load of the driver may have reported it: only the last one runs it.
        reported().retain(|row| row.pdo != pdo);
        reported().push(Reported { domain: self.domain, pdo });
        write_volatile((self.output_arg + HOSTED_REGISTRY_ARG_KEY_OFF) as *mut u64, pdo.raw());
        print_str(b"[pnp-reported] device=");
        print_str(device.instance_path.as_bytes());
        print_str(b" pdo=");
        print_u64(pdo.raw());
        print_str(b"\n");
        Ok(())
    }
}

/// The service of the driver object at `driver_object` in this driver's address space. A library
/// that is a driver too has an object of its own.
unsafe fn service_of(shared: u64, driver_object: u64) -> Option<&'static str> {
    let mut primary = None;
    for image in hosted_private_images::images(shared) {
        if image.driver_object.load(Ordering::Acquire) == driver_object {
            return Some(image.service.as_str());
        }
        primary = Some(image.service.as_str());
    }
    let own = read_volatile((shared + SH_DRVOBJ) as *const u64);
    primary.filter(|_| own == driver_object)
}

pub(super) unsafe fn service(
    channel: &crate::spawn_hosts::PumpChannel, driver_object: u64, interface_type: u64,
    reply: u64,
) -> ProviderRegistryResult {
    match admit(channel, driver_object, interface_type, reply) {
        // An earlier boot wrote the whole key.
        Ok(mut admission) if admission.values.is_empty() => {
            let status = admission.publish().err().unwrap_or(STATUS_SUCCESS);
            ProviderRegistryResult::Ready((status, 0, 0))
        }
        Ok(admission) => {
            crate::registry_mutation_work::submit_provider_reported_device(channel, admission)
        }
        Err(status) => ProviderRegistryResult::Ready((status, 0, 0)),
    }
}

/// The values of the device's key, without those that it has. Its description may come from an
/// INF by now, so any description stays.
unsafe fn missing_values(
    device: &nt_root_bus::ReportedDevice, service: &str, key: &str,
) -> Result<Vec<(&'static str, u32, Vec<u8>)>, NtStatus> {
    let multi = |ids: &[String]| {
        let ids: Vec<&str> = ids.iter().map(String::as_str).collect();
        encode_registry_multi_sz(&ids)
    };
    let dword = |value: u32| Vec::from(value.to_le_bytes());
    let description = nt_pnp_manager::device_text::reactos_unknown_device_description()
        .map_err(|_| NtStatus::INSUFFICIENT_RESOURCES)?;
    let mut values = Vec::from([
        ("Service", RegistryValueType::Sz as u32, encode_registry_sz(service)?),
        ("HardwareID", RegistryValueType::MultiSz as u32, multi(&device.hardware_ids)?),
        ("CompatibleIDs", RegistryValueType::MultiSz as u32, multi(&device.compatible_ids)?),
        ("Legacy", RegistryValueType::Dword as u32, dword(0)),
        ("DeviceReported", RegistryValueType::Dword as u32, dword(1)),
        (description.name, description.value_type, description.data),
    ]);
    match crate::config_manager_query_system_hive_key(key) {
        Ok(existing) => values.retain(|(name, value_type, data)| {
            !existing.values.iter().any(|value| {
                value.name.eq_ignore_ascii_case(name)
                    && (*name == description.name
                        || value.value_type == *value_type && value.data == *data)
            })
        }),
        Err(status) if status == NtStatus::OBJECT_NAME_NOT_FOUND.raw() => {}
        Err(status) => return Err(NtStatus(status)),
    }
    Ok(values)
}

unsafe fn admit(
    channel: &crate::spawn_hosts::PumpChannel, driver_object: u64, interface_type: u64,
    reply: u64,
) -> Result<DeferredReportedDevice, i32> {
    let (_, inst) = instance_for_pump_channel(channel, reply).ok_or(STATUS_ACCESS_DENIED)?;
    let domain = instance_domain_identity(inst).ok_or(STATUS_ACCESS_DENIED)?;
    let output_arg = hosted_lane_window::executive_arg(channel.shared_va, inst.exec_arg_va);
    if output_arg == 0 {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let service = service_of(inst.exec_shared_va, driver_object)
        .ok_or(STATUS_INVALID_PARAMETER)?;
    let device = u32::try_from(interface_type)
        .ok()
        .and_then(|interface_type| nt_root_bus::ReportedDevice::new(service, interface_type))
        .ok_or(STATUS_INVALID_PARAMETER)?;
    let mut key = String::from(r"\Registry\Machine\System\CurrentControlSet\Enum\");
    key.push_str(&device.instance_path);
    let expected_generation =
        crate::LIVE_CONFIG_MANAGER_SYSTEM_PUBLISHED_GENERATION.load(Ordering::Acquire);
    let values = missing_values(&device, service, &key).map_err(NtStatus::raw)?;
    Ok(DeferredReportedDevice {
        caller: crate::provider_registry_caller::resolve(channel).map_err(|status| status as i32)?,
        dispatch: driver_registry_handles::RegistryPublicationDispatch::capture(channel)
            .map_err(|status| status as i32)?,
        expected_generation,
        mount: crate::LIVE_CONFIG_MANAGER_SYSTEM_MOUNT.ok_or(STATUS_DEVICE_NOT_READY)?,
        domain,
        device,
        key,
        values,
        output_arg,
    })
}
