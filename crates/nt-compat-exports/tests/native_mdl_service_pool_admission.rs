//! #1182: a thread of the driver that is stopped inside the allocator holds the driver's pool.
//! Every MDL service needs that pool, so root answers before it changes anything and the driver
//! asks again, as it does for `ExFreePool`.

const DRIVER: &str = include_str!("../../../components/ntos-executive/src/driver_launch.rs");

fn function<'a>(name: &str) -> &'a str {
    let start = DRIVER.find(&format!("\nunsafe fn {name}("))
        .unwrap_or_else(|| panic!("missing {name}")) + 1;
    &DRIVER[start..start + DRIVER[start..].find("\n}\n").unwrap()]
}

#[test]
fn a_held_pool_is_refused_before_any_mdl_service_starts() {
    let service = function("service_hosted_driver_mdl_for_instance");
    let admission = service.find("hosted_instance_pool_quiescent(inst.exec_pool_va)")
        .expect("the service asks for the caller's own pool");
    let refusal = service.find("return nt_hosted_runtime::HOSTED_POOL_BUSY;").expect("a retry");
    let operations = service.find("match operation {").unwrap();
    assert!(admission < refusal && refusal < operations);
    // An unknown caller learns nothing about the pool.
    assert!(service.find("STATUS_ACCESS_DENIED").unwrap() < admission);
}

#[test]
fn the_driver_asks_again() {
    let entry = function("hosted_mdl_service");
    assert!(entry.contains("nt_hosted_runtime::request_past_pool_holder("));
    assert!(entry.contains("crate::yield_now"));
    let request = function("hosted_mdl_request");
    assert!(request.contains("HostedIrqServiceKind::Mdl") && request.contains("FSD_SERVICE_MDL_LABEL"));
}

#[test]
fn a_free_also_ends_what_an_earlier_one_left_waiting() {
    let service = function("service_hosted_driver_mdl_for_instance");
    let free = &service[service.find("HOSTED_MDL_OP_FREE =>").unwrap()..];
    let waiting = free.find("release_waiting_hosted_provider_ndis_shadows()").unwrap();
    assert!(waiting < free.find("release_hosted_provider_ndis_buffer_shadow_by_component_mdl(").unwrap());
}

fn export<'a>(name: &str) -> &'a str {
    let start = DRIVER.find(&format!("\nextern \"win64\" fn {name}(")).unwrap();
    &DRIVER[start..start + DRIVER[start..].find("\n}\n").unwrap()]
}

/// #620: a driver allocates, builds and frees an MDL for nearly every device control. Root needs
/// to know it from the build on, so allocating one and freeing an unused one stay in the driver.
#[test]
fn root_learns_of_an_mdl_from_its_first_use() {
    let allocate = export("s_io_allocate_mdl");
    assert!(allocate.contains("pool_alloc(") && !allocate.contains("hosted_mdl_service("));
    let free = export("s_io_free_mdl");
    let private = free.find("|| pool_free_private(mdl)").expect("a block root never saw");
    assert!(private < free.find("hosted_mdl_service(HOSTED_MDL_OP_FREE").unwrap());

    let service = function("service_hosted_driver_mdl_for_instance");
    let quiescent = service.find("hosted_instance_pool_quiescent(").unwrap();
    let adopted = service.find("hosted_mdl_registration::adopt(inst, key)").unwrap();
    assert!(quiescent < adopted && adopted < service.find("match operation {").unwrap());
    // A free first gives back what a shadow of another driver's MDL holds.
    let free = &service[service.find("HOSTED_MDL_OP_FREE =>").unwrap()..];
    let shadow = free.find("release_hosted_provider_ndis_buffer_shadow_by_component_mdl(").unwrap();
    let adopted = free.find("hosted_mdl_registration::adopt(inst, key)").unwrap();
    assert!(shadow < adopted && adopted < free.find("can_free_key(key)").unwrap());
}
