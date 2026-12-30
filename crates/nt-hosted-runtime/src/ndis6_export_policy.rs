//! What crosses from an NDIS 6 miniport into the shared `ndis.sys`.
//!
//! NDIS 6 describes everything with structures that carry their own length, so the arguments name
//! the structure; `nt-ndis-miniport` knows what each one looks like.

use super::{
    export_policy_with_effect_and_result, void_export_policy,
    HostedProviderArgumentMarshal::*, HostedProviderExportMarshalPolicy,
    HostedProviderExportResultSemantics::{NtStatus, Void},
    HostedProviderExportSideEffect as Effect,
};

/// The NDIS 6 structure an argument points at.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Ndis6Argument {
    DriverCharacteristics,
    AdapterAttributes,
    ScatterGatherDescription,
    /// `ndis.sys` answers in it which kind of interrupt it connected.
    InterruptCharacteristics {
        context_arg: u8,
    },
    StatusIndication,
    /// The copy the miniport got of a request that `ndis.sys` owns.
    LentOidRequest,
    /// Frames the card received. They stay the miniport's.
    ReceivedLists,
    /// Where the indicating thread learns which routine takes the frames back. `ndis.sys` has no
    /// such argument.
    ReturnRoutine,
    /// The copies the miniport got of frames to send.
    LentLists,
}

/// What this system has to remember or forget about a call.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Ndis6Effect {
    DriverRegistration,
    DriverDeregistration,
    AdapterAttributesSet,
    InterruptRegistration,
    InterruptDeregistration,
    OidRequestCompletion,
    ReceiveIndication,
    SendCompletion,
}

use Ndis6Argument::*;
use Ndis6Effect::*;

pub(super) fn policy(export_name: &str) -> Option<HostedProviderExportMarshalPolicy> {
    match export_name {
        "NdisMRegisterMiniportDriver" => export_policy_with_effect_and_result(
            &[
                CallerInDriverObject,
                CallerInUnicodeString,
                CallerContext,
                Ndis6(DriverCharacteristics),
                CallerOutHandle,
            ],
            Effect::Ndis6(DriverRegistration),
            NtStatus,
        ),
        "NdisMDeregisterMiniportDriver" => export_policy_with_effect_and_result(
            &[ProviderHandle],
            Effect::Ndis6(DriverDeregistration),
            Void,
        ),
        "NdisMSetMiniportAttributes" => export_policy_with_effect_and_result(
            &[ProviderHandle, Ndis6(AdapterAttributes)],
            Effect::Ndis6(AdapterAttributesSet),
            NtStatus,
        ),
        "NdisMRegisterScatterGatherDma" => export_policy_with_effect_and_result(
            &[ProviderHandle, Ndis6(ScatterGatherDescription), CallerOutHandle],
            Effect::NdisScatterGatherDma,
            NtStatus,
        ),
        "NdisMDeregisterScatterGatherDma" => {
            export_policy_with_effect_and_result(&[ProviderHandle], Effect::NdisScatterGatherDma, Void)
        }
        "NdisMRegisterInterruptEx" => export_policy_with_effect_and_result(
            &[
                ProviderHandle,
                CallerContext,
                Ndis6(InterruptCharacteristics { context_arg: 1 }),
                CallerOutHandle,
            ],
            Effect::Ndis6(InterruptRegistration),
            NtStatus,
        ),
        "NdisMDeregisterInterruptEx" => export_policy_with_effect_and_result(
            &[ProviderHandle],
            Effect::Ndis6(InterruptDeregistration),
            Void,
        ),
        "NdisMIndicateStatusEx" => void_export_policy(&[ProviderHandle, Ndis6(StatusIndication)]),
        "NdisMOidRequestComplete" => export_policy_with_effect_and_result(
            &[ProviderHandle, Ndis6(LentOidRequest), Scalar],
            Effect::Ndis6(OidRequestCompletion),
            Void,
        ),
        // The gate of this call asks `ndis.sys` to be done with the frames when it returns.
        "NdisMIndicateReceiveNetBufferLists" => export_policy_with_effect_and_result(
            &[ProviderHandle, Ndis6(ReceivedLists), Scalar, Scalar, Scalar, Ndis6(ReturnRoutine)],
            Effect::Ndis6(ReceiveIndication),
            Void,
        ),
        "NdisMSendNetBufferListsComplete" => export_policy_with_effect_and_result(
            &[ProviderHandle, Ndis6(LentLists), Scalar],
            Effect::Ndis6(SendCompletion),
            Void,
        ),
        "NdisMPauseComplete" => void_export_policy(&[ProviderHandle]),
        "NdisMRestartComplete" => void_export_policy(&[ProviderHandle, Scalar]),
        _ => None,
    }
}
