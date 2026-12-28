//! A caller-projected source packet must publish requestor provenance before MajorFunction.

const DRIVER: &str = include_str!("../../../components/ntos-executive/src/driver_launch.rs");
const ROOT: &str = include_str!("../../../components/ntos-executive/src/hosted_source_irp_ledger.rs");

#[test]
fn caller_packet_transport_binding_precedes_major_function() {
    let dispatch = DRIVER.split_once("unsafe fn run_irp_with_bank(")
        .expect("hosted IRP dispatch").1;
    let packet = dispatch.split_once("WdmIrpInit {").expect("provider packet constructor").1;
    assert!(packet.split_once("},").expect("packet fields").0.contains("thread: 0"),
        "provider worker thread must not impersonate the requestor");
    let bind = dispatch.find("transport.bind_packet(owner_node, canonical_irp_id, irp)")
        .expect("op6 caller packet binding");
    let major = dispatch.find("fsd_guarded_call(handler, devobj, irp")
        .expect("MajorFunction entry");
    assert!(bind < major, "the root must bind provenance before driver effects");

}

/// ntfs answers `IRP_MJ_QUERY_INFORMATION` through `Irp->UserIosb` without checking it.
#[test]
fn caller_packet_has_a_status_block_before_major_function() {
    let dispatch = DRIVER.split_once("unsafe fn run_irp_with_bank(")
        .expect("hosted IRP dispatch").1;
    let packet = dispatch.find("if write_wdm_irp(").expect("provider packet constructor");
    let status_block = dispatch.find("write_wdm_irp_own_status_block(irp_bytes, irp)")
        .expect("the packet names its own IO_STATUS_BLOCK");
    let major = dispatch.find("fsd_guarded_call(handler, devobj, irp")
        .expect("MajorFunction entry");
    assert!(packet < status_block && status_block < major);
}

#[test]
fn checked_query_accepts_the_same_caller_projection_owner() {
    let query = ROOT.split_once("pub(super) fn query_checked_requestor_process(")
        .expect("checked root query").1
        .split_once("/// Admit a DPC").expect("query boundary").0;
    assert!(query.contains("SourceIrpOwner::HostedCaller(instance_index)"),
        "the checked query must authenticate op6 caller packets as well as driver allocations");
}

#[test]
fn hosted_dispatch_requires_explicit_authenticated_caller_provenance() {
    for (name, end) in [
        ("unsafe fn dispatch_irp_for_instance_exact(",
            "/// An owned File caller's dispatch"),
        ("pub(super) unsafe fn dispatch_irp_for_instance_exact_suspend_aware(",
            "unsafe fn dispatch_irp_for_instance_exact_inner("),
        ("unsafe fn dispatch_irp_for_instance_exact_inner(",
            "    if in_data.len()"),
    ] {
        let signature = DRIVER.split_once(name).expect("hosted dispatch entry").1
            .split_once(end).expect("entry boundary").0;
        assert!(!signature.contains("caller: Option<"),
            "{name} must require authenticated caller provenance");
    }
    assert!(!DRIVER.contains("let Some(requestor_caller) = caller else"),
        "an absent caller must not silently become a failed late dispatch");
}
