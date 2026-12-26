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
}

/// What to store in the source IRP's `IoStatus`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LowerControlAnswer {
    pub status: NtStatus,
    /// `None` leaves the value the upper driver stored.
    pub information: Option<u64>,
}

impl LowerControlRequest {
    /// The request in the stack location an upper driver prepared for the lower one, with the
    /// status its IRP carries. `None` for a request that is not carried here.
    pub fn from_forwarded_stack(stack: &IoStackLocation, irp_status: i32) -> Option<Self> {
        match (stack.major_function, stack.minor_function) {
            (nt_io_abi::major::IRP_MJ_POWER, _) => decode_power(stack).map(Self::Power),
            (nt_io_abi::major::IRP_MJ_PNP, nt_pnp_abi::IRP_MN_QUERY_DEVICE_RELATIONS)
                if stack.parameters[0] as u32 == nt_pnp_abi::BUS_RELATIONS =>
            {
                Some(Self::BusRelations { initial_status: NtStatus(irp_status) })
            }
            _ => None,
        }
    }

    pub const fn major(self) -> u8 {
        match self {
            Self::Power(_) => nt_io_abi::major::IRP_MJ_POWER,
            Self::BusRelations { .. } => nt_io_abi::major::IRP_MJ_PNP,
        }
    }

    pub fn minor(self) -> u8 {
        match self {
            Self::Power(parameters) => parameters.minor(),
            Self::BusRelations { .. } => nt_pnp_abi::IRP_MN_QUERY_DEVICE_RELATIONS,
        }
    }

    pub const fn io_parameters(self) -> IoParameters {
        match self {
            Self::Power(parameters) => IoParameters::Power(parameters),
            Self::BusRelations { initial_status } => IoParameters::Pnp(
                PnpParameters::query_device_relations(nt_pnp_abi::BUS_RELATIONS)
                    .with_initial_status(initial_status),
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
                LowerControlRequest::from_forwarded_stack(&query(0), status.raw()),
                Some(LowerControlRequest::BusRelations { initial_status: status })
            );
        }
        // The other kinds return a device of the lower driver, which is not carried here.
        assert_eq!(
            LowerControlRequest::from_forwarded_stack(
                &query(nt_pnp_abi::TARGET_DEVICE_RELATION as u64), 0),
            None
        );
    }

    #[test]
    fn other_pnp_requests_are_not_carried() {
        for minor in [nt_pnp_abi::IRP_MN_START_DEVICE, nt_pnp_abi::IRP_MN_REMOVE_DEVICE] {
            let stack = stack(nt_io_abi::major::IRP_MJ_PNP, minor, [0; 4]);
            assert_eq!(LowerControlRequest::from_forwarded_stack(&stack, 0), None);
        }
    }

    #[test]
    fn a_system_power_request_keeps_its_context_and_shutdown_action() {
        let stack = stack(
            nt_io_abi::major::IRP_MJ_POWER,
            nt_power_types::IRP_MN_SET_POWER,
            [0x55, u64::from(nt_power_types::POWER_STATE_TYPE_SYSTEM), 5, 6],
        );
        let Some(LowerControlRequest::Power(power)) =
            LowerControlRequest::from_forwarded_stack(&stack, 0)
        else {
            panic!("not a power request")
        };
        assert_eq!((power.system_context(), power.state(), power.shutdown_type()), (0x55, 5, 6));
    }
}
