//! The PCI power import must retain its source IRP until the real lower completion.

use nt_pe_loader::ImportRef;
use std::path::Path;

#[test]
fn pinned_pci_power_request_has_completion_owned_native_binding() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let image = root.join("rust-micro/.tmp/libernt/tree/Windows/system32/drivers/pci.sys");
    if image.is_file() {
        let bytes = std::fs::read(image).unwrap();
        let pe = nt_pe_loader::PeFile::parse(&bytes).unwrap();
        assert!(pe.imports().unwrap().into_iter()
            .filter(|dll| dll.name.eq_ignore_ascii_case("ntoskrnl.exe"))
            .flat_map(|dll| dll.functions)
            .any(|entry| matches!(entry, ImportRef::ByName { name, .. } if name == "PoRequestPowerIrp")));
    }

    let launch = include_str!("../../../components/ntos-executive/src/driver_launch.rs");
    let adapter = include_str!("../../../components/ntos-executive/src/hosted_driver_power_irp.rs");
    assert!(launch.contains("hosted_driver_power_irp::bind_power_irp_export(reg);"));
    assert!(adapter.contains("reg.bind(\"PoRequestPowerIrp\""));
    assert!(adapter.contains("s_io_get_attached_device_reference"));
    assert!(adapter.contains("s_io_allocate_irp"));
    assert!(adapter.contains("s_po_call_driver"));
    assert!(adapter.contains("s_obf_dereference_object"));
    assert!(adapter.contains("s_io_free_irp"));
    assert!(adapter.contains("STATUS_MORE_PROCESSING_REQUIRED"));
}

#[test]
fn foreign_power_publishes_exact_next_stack_target_before_capture() {
    let launch = include_str!("../../../components/ntos-executive/src/driver_launch.rs");
    let forward = launch.split("unsafe fn forward_hosted_lower_control(").nth(1).unwrap()
        .split("/// `NTSTATUS IofCallDriver").next().unwrap();
    let target_write = forward.find(
        "write_unaligned((next + WDM_X64_IO_STACK_DEVICE_OBJECT_OFFSET)"
    ).unwrap();
    let capture_call = forward.find(
        "(FSD_SERVICE_LOWER_CONTROL_FORWARD_LABEL << 12) | 4"
    ).unwrap();
    assert!(target_write < capture_call,
        "the source-domain capture must observe the exact target in the forwarded stack");
}

#[test]
fn foreign_power_keeps_system_context_and_shutdown_action_across_host_boundary() {
    let peer = include_str!("../../../components/ntos-executive/src/driver_launch.rs");
    let canonical = include_str!("../../../crates/nt-io-manager/src/driver_peer.rs");
    // These are separate x64 POWER union members, not padding: a system shutdown
    // can reach PCI with a nonzero POWER_ACTION. `lower_control_request` tests the capture.
    assert!(canonical.contains("power_system_context,"));
    assert!(canonical.contains("power_shutdown_type,"));
    assert!(peer.contains("system_context: request.power_system_context"));
    assert!(peer.contains("shutdown_type: request.power_shutdown_type"));
}

/// Both ways to a device of another driver pass a PnP request without pointers on, and what is refused
/// before entry goes on to the root's own answer.
#[test]
fn a_pnp_request_goes_down_to_another_drivers_device() {
    let launch = include_str!("../../../components/ntos-executive/src/driver_launch.rs");
    let call = launch.split("unsafe fn s_iof_call_driver_with_entry(").nth(1).unwrap()
        .split("extern \"win64\" fn s_iof_call_driver(").next().unwrap();
    assert_eq!(call.matches("if is_lower_pnp_control(major, next) {").count(), 2);
    let direct = call.rfind("if is_lower_pnp_control(major, next) {").unwrap();
    assert!(direct < call.rfind("FSD_SERVICE_ROOT_PDO_PNP_LABEL").unwrap());
    // A refused forward is a failure, unless the device turns out to be the root bus's own.
    assert!(call.contains("Err(status) => lower_refusal = Some(status)"));
    assert!(call.contains("root.settle(lower_refusal)"));
}

/// The lane of a disk is busy most of the time. A request it could not admit is sent again; only
/// a refusal with another status fails the query.
#[test]
fn a_busy_lower_lane_does_not_fail_the_request() {
    let work = include_str!("../../../components/ntos-executive/src/hosted_lower_control_work.rs");
    let settle = work.split("unsafe fn settle_dispatch(").nth(1).unwrap()
        .split("unsafe fn poll_provider(").next().unwrap();
    let busy = settle.find("Ok(nt_status::NtStatus::DEVICE_BUSY) => self.refused_busy = true").unwrap();
    assert!(busy < settle.find("Ok(status) => self.rejection").unwrap());
    assert!(work.contains("else if work.refused_busy { Outcome::Waiting }"));
}
