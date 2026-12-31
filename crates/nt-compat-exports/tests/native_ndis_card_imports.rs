//! A driver with one unresolved import is not loaded, so every `ndis.sys` call of a card's driver
//! needs an implementation in the driver or a policy for the shared `ndis.sys` (#1444).

const RESIDENT: [&str; 5] = [
    include_str!("../../../components/ntos-executive/src/hosted_driver_net_buffers.rs"),
    include_str!("../../../components/ntos-executive/src/hosted_driver_ndis_memory.rs"),
    include_str!("../../../components/ntos-executive/src/hosted_driver_ndis_interrupt.rs"),
    include_str!("../../../components/ntos-executive/src/hosted_driver_ndis_timer.rs"),
    include_str!("../../../components/ntos-executive/src/hosted_driver_ndis_library.rs"),
];

fn missing(names: &str) -> Vec<&str> {
    names
        .split_whitespace()
        .filter(|name| {
            nt_hosted_runtime::hosted_provider_export_marshal_policy("ndis.sys", name).is_none()
                && !RESIDENT.iter().flat_map(|source| source.lines()).any(|line| {
                    line.contains(" => ") && line.contains(&format!("\"{name}\""))
                })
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

#[test]
fn netkvm_finds_every_call() {
    assert_eq!(missing(
        "NDIS_BUFFER_TO_SPAN_PAGES NdisAllocateBuffer NdisAllocateBufferPool
        NdisAllocateMemoryWithTag NdisAllocatePacket NdisAllocatePacketPool NdisCancelTimer
        NdisCloseConfiguration NdisFreeBufferPool NdisFreeMemory NdisFreePacket
        NdisFreePacketPool NdisInitUnicodeString NdisInitializeEvent NdisInitializeString
        NdisInitializeTimer NdisInitializeWrapper NdisMAllocateSharedMemory
        NdisMDeregisterInterrupt NdisMDeregisterIoPortRange NdisMFreeSharedMemory
        NdisMInitializeScatterGatherDma NdisMMapIoSpace NdisMQueryAdapterResources
        NdisMRegisterInterrupt NdisMRegisterIoPortRange NdisMRegisterMiniport
        NdisMRegisterUnloadHandler NdisMSetAttributesEx NdisMSleep NdisMSynchronizeWithInterrupt
        NdisMUnmapIoSpace NdisOpenConfiguration NdisReadConfiguration NdisReadNetworkAddress
        NdisReadPciSlotInformation NdisResetEvent NdisScheduleWorkItem NdisSetEvent NdisSetTimer
        NdisTerminateWrapper NdisUnchainBufferAtFront NdisWaitEvent",
    ), [""; 0]);
}

#[test]
fn smsc95xx_finds_every_call() {
    assert_eq!(missing(
        "NdisAllocateIoWorkItem NdisAllocateNetBufferAndNetBufferList NdisAllocateNetBufferListPool
        NdisFreeIoWorkItem NdisFreeNetBufferList NdisFreeNetBufferListPool
        NdisMDeregisterMiniportDriver NdisMGetDeviceProperty NdisMIndicateReceiveNetBufferLists
        NdisMIndicateStatusEx NdisMRegisterMiniportDriver NdisMSendNetBufferListsComplete
        NdisMSetMiniportAttributes NdisMSleep NdisQueueIoWorkItem",
    ), [""; 0]);
}
