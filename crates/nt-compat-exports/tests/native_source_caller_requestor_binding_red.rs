//! A caller-projected source packet must publish requestor provenance before MajorFunction.

const DRIVER: &str = include_str!("../../../components/ntos-executive/src/driver_launch.rs");
const ROOT: &str = include_str!("../../../components/ntos-executive/src/hosted_source_irp_ledger.rs");

#[test]
fn op6_binds_the_exact_caller_before_the_driver_sees_its_irp() {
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

    let op6 = ROOT.split_once("\n        6 => {").expect("caller projection registration").1
        .split_once("\n        11 => {").expect("caller projection boundary").0;
    let prepare = op6.find("prepare_projected_requestor(")
        .expect("acquire the original/attached PM owner before source and pool locks");
    let source_lock = op6.find("let _guard = lock()").expect("source lock");
    assert!(prepare < source_lock);
    let publish = op6.find("write_wdm_irp_requestor(")
        .expect("publish authenticated Thread and RequestorMode");
    let witness = op6.find("bind_reserved(")
        .expect("bind the exact generation-bearing requestor witness");
    let enter = op6.find(".source_registered = true")
        .expect("driver entry becomes possible only after source registration");
    assert!(witness < publish && publish < enter,
        "no driver entry or visible header before ownership is bound");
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
