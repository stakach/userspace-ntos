//! Native `NtAlpcDisconnectPort(PortHandle, Flags)` argument contract.

use crate::{STATUS_INVALID_PARAMETER, STATUS_NOT_SUPPORTED};
use nt_alpc_abi::AlpcCloseCreatedPortRequest;

/// The exact broker identity a process-published ALPC handle resolved to.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DisconnectTarget {
    /// A connection port created by `NtAlpcCreatePort`. Disconnecting it is not implemented.
    ConnectionPort,
    /// A communication port published by a checked Connect or Accept.
    CommunicationPort {
        service_handle: u64,
        owner_process: u64,
        owner_generation: u64,
        invocation: (u64, u64),
    },
}

/// Build the checked port-service request for one disconnect, before any effect. `Flags` is a
/// ULONG: no flag is defined for disconnect, so any set bit is refused.
pub fn disconnect_request(
    target: DisconnectTarget,
    flags: u64,
    thread: u64,
) -> Result<AlpcCloseCreatedPortRequest, u32> {
    if flags as u32 != 0 {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let DisconnectTarget::CommunicationPort {
        service_handle,
        owner_process,
        owner_generation,
        invocation,
    } = target
    else {
        return Err(STATUS_NOT_SUPPORTED);
    };
    Ok(AlpcCloseCreatedPortRequest {
        abi_size: core::mem::size_of::<AlpcCloseCreatedPortRequest>() as u16,
        handle: service_handle,
        owner_process,
        owner_thread: thread,
        owner_generation,
        invocation_hi: invocation.0,
        invocation_lo: invocation.1,
        ..Default::default()
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::mem::size_of;

    const PORT: DisconnectTarget = DisconnectTarget::CommunicationPort {
        service_handle: 0x44,
        owner_process: 8,
        owner_generation: 3,
        invocation: (5, 9),
    };

    #[test]
    fn communication_port_disconnect_names_its_exact_checked_endpoint() {
        let request = disconnect_request(PORT, 0xFFFF_FFFF_0000_0000, 12).unwrap();
        assert_eq!(
            request.abi_size as usize,
            size_of::<AlpcCloseCreatedPortRequest>()
        );
        assert_eq!(request.handle, 0x44);
        assert_eq!(request.owner_process, 8);
        assert_eq!(request.owner_thread, 12);
        assert_eq!(request.owner_generation, 3);
        assert_eq!((request.invocation_hi, request.invocation_lo), (5, 9));
    }

    #[test]
    fn defined_flags_and_connection_ports_are_refused_before_any_effect() {
        assert_eq!(
            disconnect_request(PORT, 1, 12),
            Err(STATUS_INVALID_PARAMETER)
        );
        assert_eq!(
            disconnect_request(DisconnectTarget::ConnectionPort, 0, 12),
            Err(STATUS_NOT_SUPPORTED)
        );
        assert_eq!(
            disconnect_request(DisconnectTarget::ConnectionPort, 1, 12),
            Err(STATUS_INVALID_PARAMETER)
        );
    }
}
