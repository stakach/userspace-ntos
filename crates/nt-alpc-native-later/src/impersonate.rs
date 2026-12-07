//! Native `NtAlpcImpersonateClientOfPort(PortHandle, Message, Flags)` decision contract.
//!
//! The executive reads the delivered `PORT_MESSAGE` identity, asks the port service for its
//! record of that held request, and reads the sender's live activations. This module decides,
//! without effects, whether the caller may impersonate that exact sender.

use crate::{STATUS_INVALID_PARAMETER, STATUS_NOT_SUPPORTED};
use nt_alpc_abi::{AlpcDeliveredSenderInfo, AlpcQueryDeliveredSenderRequest};

pub const STATUS_INVALID_CID: u32 = 0xC000_000B;
pub const STATUS_ACCESS_DENIED: u32 = 0xC000_0022;
pub const STATUS_REPLY_MESSAGE_MISMATCH: u32 = 0xC000_021F;

/// The request identity a server copied from a delivered `PORT_MESSAGE`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DeliveredIdentity {
    pub client_process: u64,
    pub client_thread: u64,
    pub message_id: u32,
}

/// The activations the sender's process and thread hold now, if both still exist.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LiveSender {
    pub process_generation: u64,
    pub thread_generation: u64,
}

/// Impersonate the sender's current effective token (dynamic tracking) at the QoS the client
/// granted when it connected.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DynamicImpersonation {
    pub impersonation_level: u32,
    pub effective_only: bool,
}

/// The read-only port-service query for one held request on `service_handle`.
pub fn sender_query(
    service_handle: u64,
    owner_process: u64,
    identity: DeliveredIdentity,
) -> AlpcQueryDeliveredSenderRequest {
    AlpcQueryDeliveredSenderRequest {
        abi_size: core::mem::size_of::<AlpcQueryDeliveredSenderRequest>() as u16,
        message_id: identity.message_id,
        port_handle: service_handle,
        owner_process,
        client_process: identity.client_process,
        client_thread: identity.client_thread,
        ..Default::default()
    }
}

/// `Flags` is reserved: no impersonation flag is implemented, so any set bit is refused.
pub fn check_flags(flags: u64) -> Result<(), u32> {
    if flags as u32 != 0 {
        return Err(STATUS_INVALID_PARAMETER);
    }
    Ok(())
}

/// Decide from the broker's record of the held request and the sender's live activations.
pub fn decide(
    identity: DeliveredIdentity,
    info: &AlpcDeliveredSenderInfo,
    live: Option<LiveSender>,
) -> Result<DynamicImpersonation, u32> {
    if info.abi_size as usize != core::mem::size_of::<AlpcDeliveredSenderInfo>()
        || info.message_id != identity.message_id
        || info.client_process != identity.client_process
        || info.client_thread != identity.client_thread
    {
        return Err(STATUS_REPLY_MESSAGE_MISMATCH);
    }
    if info.allow_impersonation != 1 {
        return Err(STATUS_ACCESS_DENIED);
    }
    // A sender recorded without exact activations (a classic-LPC sender) cannot be proven to be
    // the thread whose token would be used.
    if info.process_generation == 0 || info.thread_generation == 0 {
        return Err(STATUS_NOT_SUPPORTED);
    }
    let recorded = LiveSender {
        process_generation: info.process_generation,
        thread_generation: info.thread_generation,
    };
    if live != Some(recorded) {
        return Err(STATUS_INVALID_CID);
    }
    // Static tracking needs the token captured at connect, which ALPC connections do not
    // retain yet.
    if info.dynamic_tracking != 1 {
        return Err(STATUS_NOT_SUPPORTED);
    }
    Ok(DynamicImpersonation {
        impersonation_level: info.impersonation_level,
        effective_only: info.effective_only != 0,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::mem::size_of;

    const IDENTITY: DeliveredIdentity = DeliveredIdentity {
        client_process: 0x220,
        client_thread: 0x224,
        message_id: 9,
    };
    const LIVE: LiveSender = LiveSender {
        process_generation: 21,
        thread_generation: 23,
    };

    fn info() -> AlpcDeliveredSenderInfo {
        AlpcDeliveredSenderInfo {
            abi_size: size_of::<AlpcDeliveredSenderInfo>() as u16,
            dynamic_tracking: 1,
            effective_only: 1,
            impersonation_level: 2,
            message_id: 9,
            allow_impersonation: 1,
            connection_id: 4,
            client_process: 0x220,
            client_thread: 0x224,
            process_generation: 21,
            thread_generation: 23,
        }
    }

    #[test]
    fn the_exact_live_sender_of_a_dynamic_connection_is_impersonated() {
        assert_eq!(
            decide(IDENTITY, &info(), Some(LIVE)),
            Ok(DynamicImpersonation {
                impersonation_level: 2,
                effective_only: true
            })
        );
        let query = sender_query(0x44, 7, IDENTITY);
        assert_eq!(
            query.abi_size as usize,
            size_of::<AlpcQueryDeliveredSenderRequest>()
        );
        assert_eq!((query.port_handle, query.owner_process), (0x44, 7));
        assert_eq!(
            (query.client_process, query.client_thread, query.message_id),
            (0x220, 0x224, 9)
        );
    }

    #[test]
    fn reserved_flags_are_refused() {
        assert_eq!(check_flags(0xFFFF_FFFF_0000_0000), Ok(()));
        assert_eq!(check_flags(1), Err(STATUS_INVALID_PARAMETER));
    }

    #[test]
    fn a_port_without_allow_impersonation_is_denied() {
        let mut denied = info();
        denied.allow_impersonation = 0;
        assert_eq!(
            decide(IDENTITY, &denied, Some(LIVE)),
            Err(STATUS_ACCESS_DENIED)
        );
    }

    #[test]
    fn a_recycled_or_exited_sender_is_not_the_sender() {
        for live in [
            None,
            Some(LiveSender {
                process_generation: 22,
                ..LIVE
            }),
            Some(LiveSender {
                thread_generation: 24,
                ..LIVE
            }),
        ] {
            assert_eq!(decide(IDENTITY, &info(), live), Err(STATUS_INVALID_CID));
        }
    }

    #[test]
    fn a_record_for_another_request_is_a_mismatch() {
        for record in [
            AlpcDeliveredSenderInfo {
                abi_size: 8,
                ..info()
            },
            AlpcDeliveredSenderInfo {
                message_id: 10,
                ..info()
            },
            AlpcDeliveredSenderInfo {
                client_thread: 0x228,
                ..info()
            },
        ] {
            assert_eq!(
                decide(IDENTITY, &record, Some(LIVE)),
                Err(STATUS_REPLY_MESSAGE_MISMATCH)
            );
        }
    }

    #[test]
    fn unproven_senders_and_static_security_are_not_supported_yet() {
        let unrecorded = AlpcDeliveredSenderInfo {
            process_generation: 0,
            thread_generation: 0,
            ..info()
        };
        assert_eq!(
            decide(IDENTITY, &unrecorded, Some(LIVE)),
            Err(STATUS_NOT_SUPPORTED)
        );
        let static_qos = AlpcDeliveredSenderInfo {
            dynamic_tracking: 0,
            ..info()
        };
        assert_eq!(
            decide(IDENTITY, &static_qos, Some(LIVE)),
            Err(STATUS_NOT_SUPPORTED)
        );
    }
}
