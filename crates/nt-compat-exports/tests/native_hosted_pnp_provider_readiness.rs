//! A published provider-only service may route PnP for a ready dependent without owning a
//! canonical device. KVM #590 exposed NDIS (zero devices) refusing E1000 START despite a live
//! published route and dependency.

const DRIVER: &str = include_str!("../../../components/ntos-executive/src/driver_launch.rs");

fn function(signature: &str) -> &'static str {
    let start = DRIVER.find(signature).expect("native PnP provider function");
    let end = DRIVER[start..].find("\n}\n").expect("native PnP provider function end") + start + 2;
    &DRIVER[start..end]
}

#[test]
fn published_provider_only_service_does_not_need_a_canonical_device() {
    assert!(DRIVER.contains("ready: dc.finished && driver_component_has_live_device(dc)"),
        "ordinary device readiness is derived from live canonical devices");

    let resolve = function("fn hosted_pnp_physical_provider(");
    assert!(resolve.contains("!dependent.ready"), "the dependent must be ready");
    assert!(resolve.contains("route.add_device_ready()"), "the exact AddDevice route must be published");
    assert!(resolve.contains("instance_domain_identity(storage) != Some(route.provider_domain)"),
        "the provider domain must match the published route");
    assert!(!resolve.contains("!storage.ready"),
        "a provider-only service with no canonical device must still route a ready dependent");

    let current = function("fn hosted_pnp_physical_provider_current(");
    assert!(current.contains("inst.ready"), "the dependent remains subject to device readiness");
    let storage = current.split("let storage_identity_current =").nth(1)
        .expect("provider liveness guard").split("\n    if !dependent_live").next().unwrap();
    assert!(storage.contains("instance_domain_identity(inst) == Some(provider.storage_domain)"),
        "retained PnP completion must match the provider domain");
    assert!(!storage.contains("inst.ready"),
        "a provider-only service must remain valid through terminal acknowledgement");
}
