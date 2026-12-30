//! A driver that shares the one `ndis.sys` runs the net-buffer calls itself. `nt-netbuffer` tests
//! what they do; this keeps the native binding whole.

const LAUNCH: &str = include_str!("../../../components/ntos-executive/src/driver_launch.rs");
const NATIVE: &str =
    include_str!("../../../components/ntos-executive/src/hosted_driver_net_buffers.rs");

#[test]
fn the_family_netio_imports_is_resident_as_one() {
    for name in [
        "NdisAllocateNetBufferListPool",
        "NdisFreeNetBufferListPool",
        "NdisAllocateNetBufferAndNetBufferList",
        "NdisFreeNetBufferList",
        "NdisAllocateCloneNetBufferList",
        "NdisFreeCloneNetBufferList",
        "NdisGetDataBuffer",
        "NdisAdvanceNetBufferDataStart",
        "NdisRetreatNetBufferDataStart",
    ] {
        assert!(NATIVE.contains(&format!("\"{name}\" => ")), "{name}");
        assert!(
            nt_hosted_runtime::hosted_provider_export_marshal_policy("ndis.sys", name).is_none(),
            "{name} must have one implementation"
        );
    }
}

#[test]
fn only_a_driver_that_shares_ndis_takes_the_resident_calls() {
    let resolver = &LAUNCH[LAUNCH
        .find("impl DriverImportResolver for HostedProviderImportResolver")
        .unwrap()..];
    let resident = resolver.find("hosted_driver_net_buffers::export(").unwrap();
    assert!(resolver[..resident].contains("hosted_provider_is_shared(request.dll)"));
    assert!(
        resident
            < resolver
                .find("lookup_hosted_provider_singleton_export_plan(")
                .unwrap()
    );
}
