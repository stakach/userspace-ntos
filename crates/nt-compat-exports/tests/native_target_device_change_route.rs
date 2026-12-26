//! A target-device report must own its source notification and PDO until every callback ends.

#[test]
fn target_device_report_has_a_real_owned_async_route() {
    let launch = include_str!("../../../components/ntos-executive/src/driver_launch.rs");
    let notification = include_str!("../../../components/ntos-executive/src/hosted_driver_pnp_notification.rs");
    assert!(launch.contains("\"IoReportTargetDeviceChangeAsynchronous\""));
    assert!(notification.contains("CustomTargetNotification::parse("));
    assert!(notification.contains("EVENT_CATEGORY_TARGET_DEVICE_CHANGE"));
    assert!(notification.contains("retain_hosted_device_projection_reference("));
    assert!(notification.contains("release_hosted_device_projection_reference("));
    assert!(notification.contains("FileReference"));
    assert!(notification.contains("HostedFilePublicationLease"));
    assert!(notification.contains("EventState::Executing"));
    assert!(notification.contains("FSD_DISPATCH_PNP_NOTIFICATION"));
}

/// The mount manager asks for the volumes that were announced before it started.
#[test]
fn a_registration_can_ask_for_the_interfaces_that_already_exist() {
    let notification = include_str!("../../../components/ntos-executive/src/hosted_driver_pnp_notification.rs");
    let register = notification.split_once("pub(super) extern \"win64\" fn register(").unwrap().1
        .split_once("\n}").unwrap().0;
    assert!(register.contains("supported_registration(category, flags)"));
    let service = notification.split_once("pub(crate) fn service(").unwrap().1
        .split_once("unsafe fn target_pdo_for_file(").unwrap().0;
    assert!(
        service.contains("hosted_driver_object_claim::running_identity(inst)"),
        "DriverEntry registers before its instance is published"
    );
    let recorded = service.find("rows.push(registration)").unwrap();
    let existing = service.find("queue_existing_interfaces(").expect("existing interfaces");
    assert!(existing < recorded, "a registration that cannot queue its arrivals must not be kept");
}
