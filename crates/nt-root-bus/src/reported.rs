//! The identity of a device that a driver reports with `IoReportDetectedDevice` (#1476).

use alloc::format;
use alloc::string::String;

/// `InterfaceTypeUndefined`.
const UNDEFINED: u32 = u32::MAX;

/// The name of an `INTERFACE_TYPE`, as the IDs of a detected device use it.
fn interface_name(interface_type: u32) -> Option<&'static str> {
    Some(match interface_type {
        // Without a bus the device counts as one of the system board.
        UNDEFINED | 0 => "Internal",
        1 => "Isa",
        2 => "Eisa",
        3 => "MicroChannel",
        4 => "TurboChannel",
        5 => "PCIBus",
        6 => "VMEBus",
        7 => "NuBus",
        8 => "PCMCIABus",
        9 => "CBus",
        10 => "MPIBus",
        11 => "MPSABus",
        12 => "ProcessorInternal",
        13 => "InternalPowerBus",
        14 => "PNPISABus",
        15 => "PNPBus",
        16 => "Vmcs",
        17 => "ACPIBus",
        _ => return None,
    })
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReportedDevice {
    /// `<enumerator>\<device>\<instance>`, below `Enum`.
    pub instance_path: String,
    pub hardware_ids: [String; 1],
    pub compatible_ids: [String; 2],
}

impl ReportedDevice {
    /// The device of `service`. A service has one, which it finds again when it reports it again.
    /// `None` for an unknown bus or a name that no key can have.
    pub fn new(service: &str, interface_type: u32) -> Option<Self> {
        let interface = interface_name(interface_type)?;
        if service.is_empty() || service.contains(['\\', '/']) {
            return None;
        }
        Some(Self {
            instance_path: format!(r"ROOT\{service}\0000"),
            hardware_ids: [format!(r"ROOT\{service}")],
            compatible_ids: [
                format!(r"DETECTED{interface}\{service}"),
                format!(r"DETECTED\{service}"),
            ],
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_ids_name_the_bus_and_the_service() {
        let device = ReportedDevice::new("btrfs", UNDEFINED).unwrap();
        assert_eq!(device.instance_path, r"ROOT\btrfs\0000");
        assert_eq!(device.hardware_ids, [r"ROOT\btrfs"]);
        assert_eq!(
            device.compatible_ids,
            [r"DETECTEDInternal\btrfs", r"DETECTED\btrfs"]
        );
        assert_eq!(ReportedDevice::new("btrfs", 0), Some(device));
        assert!(crate::is_root_enumerated_instance(r"ROOT\btrfs\0000"));
        let isa = ReportedDevice::new("aha154x", 1).unwrap();
        assert_eq!(isa.compatible_ids[0], r"DETECTEDIsa\aha154x");
    }

    #[test]
    fn an_unknown_bus_or_an_impossible_name_is_refused() {
        // The WDK's `MaximumInterfaceType` is 18.
        assert!(ReportedDevice::new("btrfs", 17).is_some());
        assert_eq!(ReportedDevice::new("btrfs", 18), None);
        assert_eq!(ReportedDevice::new("", 0), None);
        assert_eq!(ReportedDevice::new(r"a\b", 0), None);
    }
}
