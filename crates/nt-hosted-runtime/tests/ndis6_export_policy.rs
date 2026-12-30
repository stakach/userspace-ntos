//! What crosses from an NDIS 6 miniport into `ndis.sys` (#1164).

use nt_hosted_runtime::{
    hosted_provider_export_marshal_policy, HostedProviderArgumentMarshal::{self, *},
    HostedProviderExportResultSemantics::{self, NtStatus, Void},
    HostedProviderExportSideEffect::{self, NdisScatterGatherDma, None as NoEffect},
    Ndis6Argument::*,
    Ndis6Effect::*,
};

type Policy = (
    &'static str,
    &'static [HostedProviderArgumentMarshal],
    HostedProviderExportSideEffect,
    HostedProviderExportResultSemantics,
);

const POLICIES: &[Policy] = &[
    (
        "NdisMRegisterMiniportDriver",
        &[
            CallerInDriverObject,
            CallerInUnicodeString,
            CallerContext,
            Ndis6(DriverCharacteristics),
            CallerOutHandle,
        ],
        HostedProviderExportSideEffect::Ndis6(DriverRegistration),
        NtStatus,
    ),
    (
        "NdisMDeregisterMiniportDriver",
        &[ProviderHandle],
        HostedProviderExportSideEffect::Ndis6(DriverDeregistration),
        Void,
    ),
    (
        "NdisMSetMiniportAttributes",
        &[ProviderHandle, Ndis6(AdapterAttributes)],
        HostedProviderExportSideEffect::Ndis6(AdapterAttributesSet),
        NtStatus,
    ),
    (
        "NdisMRegisterScatterGatherDma",
        &[ProviderHandle, Ndis6(ScatterGatherDescription), CallerOutHandle],
        NdisScatterGatherDma,
        NtStatus,
    ),
    ("NdisMDeregisterScatterGatherDma", &[ProviderHandle], NdisScatterGatherDma, Void),
    (
        "NdisMRegisterInterruptEx",
        &[
            ProviderHandle,
            CallerContext,
            Ndis6(InterruptCharacteristics { context_arg: 1 }),
            CallerOutHandle,
        ],
        HostedProviderExportSideEffect::Ndis6(InterruptRegistration),
        NtStatus,
    ),
    (
        "NdisMDeregisterInterruptEx",
        &[ProviderHandle],
        HostedProviderExportSideEffect::Ndis6(InterruptDeregistration),
        Void,
    ),
    ("NdisMIndicateStatusEx", &[ProviderHandle, Ndis6(StatusIndication)], NoEffect, Void),
    (
        "NdisMOidRequestComplete",
        &[ProviderHandle, Ndis6(LentOidRequest), Scalar],
        HostedProviderExportSideEffect::Ndis6(OidRequestCompletion),
        Void,
    ),
    (
        "NdisMIndicateReceiveNetBufferLists",
        &[ProviderHandle, Ndis6(ReceivedLists), Scalar, Scalar, Scalar, Ndis6(ReturnRoutine)],
        HostedProviderExportSideEffect::Ndis6(ReceiveIndication),
        Void,
    ),
    (
        "NdisMSendNetBufferListsComplete",
        &[ProviderHandle, Ndis6(LentLists), Scalar],
        HostedProviderExportSideEffect::Ndis6(SendCompletion),
        Void,
    ),
    ("NdisMPauseComplete", &[ProviderHandle], NoEffect, Void),
    ("NdisMRestartComplete", &[ProviderHandle, Scalar], NoEffect, Void),
];

#[test]
fn each_call_says_what_crosses() {
    for &(name, arguments, effect, result) in POLICIES {
        let policy = hosted_provider_export_marshal_policy("NDIS.SYS", name).expect(name);
        assert_eq!(&policy.args[..policy.argument_count.into()], arguments, "{name}");
        assert_eq!(policy.side_effect, effect, "{name}");
        assert_eq!(policy.result_semantics, result, "{name}");
    }
}
