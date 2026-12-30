//! A driver with one unresolved import is not loaded, so every `ndis.sys` call of a card's driver
//! needs an implementation in the driver or a policy for the shared `ndis.sys` (#1444).

const RESIDENT: [&str; 3] = [
    include_str!("../../../components/ntos-executive/src/hosted_driver_net_buffers.rs"),
    include_str!("../../../components/ntos-executive/src/hosted_driver_ndis_memory.rs"),
    include_str!("../../../components/ntos-executive/src/hosted_driver_ndis_interrupt.rs"),
];

fn missing(names: &str) -> Vec<&str> {
    names
        .split_whitespace()
        .filter(|name| {
            nt_hosted_runtime::hosted_provider_export_marshal_policy("ndis.sys", name).is_none()
                && !RESIDENT.iter().any(|source| source.contains(&format!("\"{name}\" => ")))
        })
        .collect()
}

#[test]
fn pcnet_finds_every_call() {
    assert_eq!(missing(
        "NDIS_BUFFER_TO_SPAN_PAGES NdisAllocateMemoryWithTag NdisCloseConfiguration NdisFreeMemory
        NdisInitializeWrapper NdisMAllocateMapRegisters NdisMAllocateSharedMemory NdisMCancelTimer
        NdisMDeregisterAdapterShutdownHandler NdisMDeregisterInterrupt NdisMDeregisterIoPortRange
        NdisMFreeMapRegisters NdisMFreeSharedMemory NdisMInitializeTimer
        NdisMRegisterAdapterShutdownHandler NdisMRegisterInterrupt NdisMRegisterIoPortRange
        NdisMRegisterMiniport NdisMSetAttributesEx NdisMSetPeriodicTimer
        NdisMSynchronizeWithInterrupt NdisOpenConfiguration NdisReadNetworkAddress
        NdisReadPciSlotInformation NdisTerminateWrapper NdisWritePciSlotInformation",
    ), [""; 0]);
}

#[test]
fn ne2000_finds_every_call() {
    assert_eq!(missing(
        "NDIS_BUFFER_TO_SPAN_PAGES NdisAllocateMemory NdisCloseConfiguration NdisFreeMemory
        NdisInitUnicodeString NdisInitializeWrapper NdisMDeregisterAdapterShutdownHandler
        NdisMDeregisterInterrupt NdisMDeregisterIoPortRange NdisMQueryAdapterResources
        NdisMRegisterAdapterShutdownHandler NdisMRegisterInterrupt NdisMRegisterIoPortRange
        NdisMRegisterMiniport NdisMSetAttributesEx NdisOpenConfiguration NdisReadConfiguration
        NdisReadNetworkAddress NdisTerminateWrapper",
    ), [""; 0]);
}
