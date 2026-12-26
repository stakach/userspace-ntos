//! The requests a hosted driver can pass down to a device that another driver owns, and what
//! the lower driver's answer means for the IRP they came from.

use nt_kernel_abi::IoStackLocation;
use nt_status::NtStatus;

use crate::irp::{IoParameters, PnpParameters};
use crate::power_irp_request::PowerParameters;

/// A request without pointers into the sending driver's address space.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LowerControlRequest {
    Power(PowerParameters),
    /// `IRP_MN_QUERY_DEVICE_RELATIONS` for `BusRelations`, with the status the upper driver
    /// left in the IRP. Its list, if it made one, stays in its own IRP.
    BusRelations { initial_status: NtStatus },
    /// A stop or remove request, or one that asks for it or takes it back. It has no parameters
    /// and only a status as its result.
    Lifecycle { minor: u8, initial_status: NtStatus },
    /// `IRP_MN_QUERY_PNP_DEVICE_STATE`, with the state flags the upper driver has set so far.
    DeviceState { initial_status: NtStatus, flags: u64 },
    /// `IRP_MN_QUERY_CAPABILITIES`, with the structure as the upper driver passes it down. The
    /// lower driver changes a copy, which goes back to the upper driver's.
    Capabilities { initial_status: NtStatus, image: DeviceCapabilitiesImage },
}

/// A native x64 `DEVICE_CAPABILITIES`.
pub type DeviceCapabilitiesImage = [u8; nt_pnp_abi::DEVICE_CAPABILITIES_X64_SIZE];

/// What to store in the source IRP's `IoStatus`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LowerControlAnswer {
    pub status: NtStatus,
    /// `None` leaves the value the upper driver stored.
    pub information: Option<u64>,
}

impl LowerControlRequest {
    /// The request in the stack location an upper driver prepared for the lower one, with the
    /// status its IRP carries. A capability query also needs the structure its stack location
    /// points to. `None` for a request that is not carried here.
    pub fn from_forwarded_stack(
        stack: &IoStackLocation,
        irp_status: i32,
        irp_information: u64,
        capabilities: Option<DeviceCapabilitiesImage>,
    ) -> Option<Self> {
        let initial_status = NtStatus(irp_status);
        match (stack.major_function, stack.minor_function) {
            (nt_io_abi::major::IRP_MJ_POWER, _) => decode_power(stack).map(Self::Power),
            (nt_io_abi::major::IRP_MJ_PNP, nt_pnp_abi::IRP_MN_QUERY_DEVICE_RELATIONS)
                if stack.parameters[0] as u32 == nt_pnp_abi::BUS_RELATIONS =>
            {
                Some(Self::BusRelations { initial_status })
            }
            (nt_io_abi::major::IRP_MJ_PNP, nt_pnp_abi::IRP_MN_QUERY_PNP_DEVICE_STATE) => {
                Some(Self::DeviceState { initial_status, flags: irp_information })
            }
            (nt_io_abi::major::IRP_MJ_PNP, nt_pnp_abi::IRP_MN_QUERY_CAPABILITIES) => {
                capabilities.map(|image| Self::Capabilities { initial_status, image })
            }
            (nt_io_abi::major::IRP_MJ_PNP, minor) => PnpParameters::lifecycle(minor)
                .is_ok()
                .then_some(Self::Lifecycle { minor, initial_status }),
            _ => None,
        }
    }

    pub const fn major(self) -> u8 {
        match self {
            Self::Power(_) => nt_io_abi::major::IRP_MJ_POWER,
            Self::BusRelations { .. }
            | Self::Lifecycle { .. }
            | Self::DeviceState { .. }
            | Self::Capabilities { .. } => nt_io_abi::major::IRP_MJ_PNP,
        }
    }

    pub fn minor(self) -> u8 {
        match self {
            Self::Power(parameters) => parameters.minor(),
            Self::BusRelations { .. } => nt_pnp_abi::IRP_MN_QUERY_DEVICE_RELATIONS,
            Self::Lifecycle { minor, .. } => minor,
            Self::DeviceState { .. } => nt_pnp_abi::IRP_MN_QUERY_PNP_DEVICE_STATE,
            Self::Capabilities { .. } => nt_pnp_abi::IRP_MN_QUERY_CAPABILITIES,
        }
    }

    /// The structure the lower driver may read and change.
    pub const fn capabilities(self) -> Option<DeviceCapabilitiesImage> {
        match self {
            Self::Capabilities { image, .. } => Some(image),
            _ => None,
        }
    }

    pub fn io_parameters(self) -> IoParameters {
        match self {
            Self::Power(parameters) => IoParameters::Power(parameters),
            Self::BusRelations { initial_status } => IoParameters::Pnp(
                PnpParameters::query_device_relations(nt_pnp_abi::BUS_RELATIONS)
                    .with_initial_status(initial_status),
            ),
            Self::Lifecycle { minor, initial_status } => IoParameters::Pnp(
                PnpParameters::lifecycle(minor)
                    .expect("a lifecycle request holds a lifecycle minor")
                    .with_initial_status(initial_status),
            ),
            Self::DeviceState { initial_status, .. } => IoParameters::Pnp(
                PnpParameters::query_information(nt_pnp_abi::IRP_MN_QUERY_PNP_DEVICE_STATE)
                    .expect("the device state query is an information query")
                    .with_initial_status(initial_status),
            ),
            Self::Capabilities { initial_status, .. } => IoParameters::Pnp(
                PnpParameters::query_capabilities().with_initial_status(initial_status),
            ),
        }
    }

    /// The lower driver's result, as the source IRP sees it. The lower driver got no list, so a
    /// zero `Information` means that it added none and the upper driver's list stands. A list of
    /// its own holds device pointers of its own address space, which the source cannot use.
    pub fn answer(self, status: NtStatus, information: u64) -> Result<LowerControlAnswer, NtStatus> {
        match self {
            Self::Power(_) => Ok(LowerControlAnswer { status, information: Some(information) }),
            Self::BusRelations { .. } if information == 0 => {
                Ok(LowerControlAnswer { status, information: None })
            }
            Self::BusRelations { .. } => Err(NtStatus::NOT_SUPPORTED),
            Self::Lifecycle { .. } | Self::Capabilities { .. } => {
                Ok(LowerControlAnswer { status, information: None })
            }
            // Each driver adds its flags. The lower one started from none, so join them here.
            Self::DeviceState { flags, .. } if status.is_success() => {
                if information & !u64::from(nt_pnp_abi::PNP_DEVICE_STATE_KNOWN_MASK) != 0 {
                    return Err(NtStatus::NOT_SUPPORTED);
                }
                Ok(LowerControlAnswer { status, information: Some(flags | information) })
            }
            Self::DeviceState { .. } => Ok(LowerControlAnswer { status, information: None }),
        }
    }
}

/// Root's answer for a PnP request that arrived at the device below without a forward.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RootPdoAnswer {
    /// A root bus device that does not handle this request.
    Unhandled,
    /// A root bus device that handled it with this status.
    Handled(i32),
    /// Another driver's device.
    NotRootDevice,
}

impl RootPdoAnswer {
    pub const fn to_words(self) -> (u64, u64) {
        match self {
            Self::Unhandled => (0, 0),
            Self::Handled(status) => (status as u32 as u64, 1),
            Self::NotRootDevice => (0, 2),
        }
    }

    pub const fn from_words(status: u64, kind: u64) -> Option<Self> {
        match kind {
            0 => Some(Self::Unhandled),
            1 => Some(Self::Handled(status as u32 as i32)),
            2 => Some(Self::NotRootDevice),
            _ => None,
        }
    }

    /// What to store in the IRP before it completes. `refusal` is why the forward to another
    /// driver's device did not start, if one was tried. A device that does not handle a request
    /// completes it as it is, so `None` leaves the upper driver's result alone.
    pub const fn settle(self, refusal: Option<i32>) -> Option<LowerControlAnswer> {
        match (self, refusal) {
            (Self::Handled(status), _) => {
                Some(LowerControlAnswer { status: NtStatus(status), information: Some(0) })
            }
            (Self::NotRootDevice, Some(status)) => {
                Some(LowerControlAnswer { status: NtStatus(status), information: None })
            }
            (Self::Unhandled, _) | (Self::NotRootDevice, None) => None,
        }
    }
}

fn decode_power(stack: &IoStackLocation) -> Option<PowerParameters> {
    let state = stack.parameters[2] as u32;
    match stack.minor_function {
        nt_power_types::IRP_MN_WAIT_WAKE => {
            PowerParameters::wait_wake(stack.parameters[0] as u32).ok()
        }
        nt_power_types::IRP_MN_SET_POWER | nt_power_types::IRP_MN_QUERY_POWER => {
            match stack.parameters[1] as u32 {
                nt_power_types::POWER_STATE_TYPE_DEVICE => {
                    PowerParameters::device(stack.minor_function, state).ok()
                }
                nt_power_types::POWER_STATE_TYPE_SYSTEM => {
                    PowerParameters::system(stack.minor_function, state).ok()
                }
                _ => None,
            }
            .and_then(|parameters| {
                parameters
                    .with_forwarded_context(stack.parameters[0] as u32, stack.parameters[3] as u32)
                    .ok()
            })
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stack(major: u8, minor: u8, parameters: [u64; 4]) -> IoStackLocation {
        // SAFETY: a stack location is plain integers.
        let mut stack: IoStackLocation = unsafe { core::mem::zeroed() };
        stack.major_function = major;
        stack.minor_function = minor;
        stack.parameters = parameters;
        stack
    }

    #[test]
    fn a_bus_relations_query_keeps_the_status_of_its_irp() {
        let query = |kind| {
            stack(
                nt_io_abi::major::IRP_MJ_PNP,
                nt_pnp_abi::IRP_MN_QUERY_DEVICE_RELATIONS,
                [kind, 0, 0, 0],
            )
        };
        for status in [NtStatus::SUCCESS, NtStatus::NOT_SUPPORTED] {
            assert_eq!(
                LowerControlRequest::from_forwarded_stack(&query(0), status.raw(), 0x1000, None),
                Some(LowerControlRequest::BusRelations { initial_status: status })
            );
        }
        // The other kinds return a device of the lower driver, which is not carried here.
        assert_eq!(
            LowerControlRequest::from_forwarded_stack(
                &query(nt_pnp_abi::TARGET_DEVICE_RELATION as u64), 0, 0, None),
            None
        );
    }

    #[test]
    fn other_pnp_requests_are_not_carried() {
        for minor in [nt_pnp_abi::IRP_MN_START_DEVICE, nt_pnp_abi::IRP_MN_QUERY_CAPABILITIES] {
            let stack = stack(nt_io_abi::major::IRP_MJ_PNP, minor, [0; 4]);
            assert_eq!(LowerControlRequest::from_forwarded_stack(&stack, 0, 0, None), None);
        }
    }

    #[test]
    fn stop_and_remove_requests_are_carried_with_their_status() {
        for minor in [
            nt_pnp_abi::IRP_MN_QUERY_REMOVE_DEVICE,
            nt_pnp_abi::IRP_MN_REMOVE_DEVICE,
            nt_pnp_abi::IRP_MN_CANCEL_REMOVE_DEVICE,
            nt_pnp_abi::IRP_MN_STOP_DEVICE,
            nt_pnp_abi::IRP_MN_QUERY_STOP_DEVICE,
            nt_pnp_abi::IRP_MN_CANCEL_STOP_DEVICE,
            nt_pnp_abi::IRP_MN_SURPRISE_REMOVAL,
        ] {
            let stack = stack(nt_io_abi::major::IRP_MJ_PNP, minor, [0; 4]);
            let request = LowerControlRequest::from_forwarded_stack(&stack, 0, 0x77, None).unwrap();
            assert_eq!((request.major(), request.minor()), (nt_io_abi::major::IRP_MJ_PNP, minor));
            let IoParameters::Pnp(parameters) = request.io_parameters() else { panic!("not PnP") };
            assert_eq!((parameters.minor, parameters.initial_status()), (minor, NtStatus::SUCCESS));
            let answer = request.answer(NtStatus::UNSUCCESSFUL, 0).unwrap();
            assert_eq!((answer.status, answer.information), (NtStatus::UNSUCCESSFUL, None));
        }
    }

    /// Each driver adds its flags to `Information`, and none may clear another's.
    #[test]
    fn a_device_state_query_joins_the_flags_of_both_drivers() {
        let stack = stack(
            nt_io_abi::major::IRP_MJ_PNP, nt_pnp_abi::IRP_MN_QUERY_PNP_DEVICE_STATE, [0; 4]);
        let request = LowerControlRequest::from_forwarded_stack(&stack, 0, 0x20, None).unwrap();
        let answer = request.answer(NtStatus::SUCCESS, 0x02).unwrap();
        assert_eq!((answer.status, answer.information), (NtStatus::SUCCESS, Some(0x22)));
        let nothing_added = request.answer(NtStatus::SUCCESS, 0).unwrap();
        assert_eq!(nothing_added.information, Some(0x20));
    }

    #[test]
    fn a_request_nobody_handled_keeps_its_result() {
        const REFUSED: i32 = 0xC000_0022_u32 as i32;
        assert_eq!(RootPdoAnswer::NotRootDevice.settle(None), None);
        assert_eq!(RootPdoAnswer::Unhandled.settle(None), None);
        // The refusal says that no driver owns the root bus device; the bus has answered.
        assert_eq!(RootPdoAnswer::Unhandled.settle(Some(REFUSED)), None);
        assert_eq!(
            RootPdoAnswer::Handled(0).settle(Some(REFUSED)),
            Some(LowerControlAnswer { status: NtStatus::SUCCESS, information: Some(0) })
        );
        // The driver below should have seen this one. Its absence is not a success.
        assert_eq!(
            RootPdoAnswer::NotRootDevice.settle(Some(REFUSED)),
            Some(LowerControlAnswer { status: NtStatus(REFUSED), information: None })
        );
        for answer in
            [RootPdoAnswer::Unhandled, RootPdoAnswer::Handled(REFUSED), RootPdoAnswer::NotRootDevice]
        {
            let (status, kind) = answer.to_words();
            assert_eq!(RootPdoAnswer::from_words(status, kind), Some(answer));
        }
        assert_eq!(RootPdoAnswer::from_words(0, 3), None);
    }

    #[test]
    fn a_system_power_request_keeps_its_context_and_shutdown_action() {
        let stack = stack(
            nt_io_abi::major::IRP_MJ_POWER,
            nt_power_types::IRP_MN_SET_POWER,
            [0x55, u64::from(nt_power_types::POWER_STATE_TYPE_SYSTEM), 5, 6],
        );
        let Some(LowerControlRequest::Power(power)) =
            LowerControlRequest::from_forwarded_stack(&stack, 0, 0, None)
        else {
            panic!("not a power request")
        };
        assert_eq!((power.system_context(), power.state(), power.shutdown_type()), (0x55, 5, 6));
    }
}
