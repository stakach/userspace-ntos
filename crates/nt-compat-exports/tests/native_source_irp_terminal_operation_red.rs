//! The post-finish source receipt has its own operation, separate from IoInitializeIrp.
//!
//! Native provider code and the root dispatcher share this contract. An alias to
//! `IoInitializeIrp` turns a completed driver-local IRP into a second packet
//! initialization, which fails after the packet has already been freed.

#[test]
fn primary_post_finish_receipt_does_not_dispatch_as_initialize() {
    use nt_io_manager::source_irp_lifecycle_operation::SourceIrpLifecycleOperation as Operation;

    let lifecycle = include_str!("../../../components/ntos-executive/src/hosted_irp_lifecycle_exports.rs");
    let driver = include_str!("../../../components/ntos-executive/src/driver_launch.rs");
    let root = include_str!("../../../components/ntos-executive/src/hosted_source_irp_ledger.rs");

    assert_ne!(Operation::Initialize.wire(), Operation::FinishLocalCompletion.wire());
    assert_eq!(Operation::from_wire(Operation::Initialize.wire()), Some(Operation::Initialize));
    assert_eq!(Operation::from_wire(Operation::FinishLocalCompletion.wire()),
        Some(Operation::FinishLocalCompletion));
    assert!(lifecycle.contains("SourceIrpLifecycleOperation::Initialize.wire()"));
    let publisher = driver.split_once("unsafe fn publish_driver_local_terminal(")
        .expect("native post-finish publisher is present").1
        .split_once("/// `void IoCompleteRequest")
        .expect("publisher ends before IoCompleteRequest").0;
    assert!(!publisher.contains("(FSD_SERVICE_SOURCE_IRP_LABEL << 12) | 4, 15, irp"),
        "the primary post-finish receipt aliases IoInitializeIrp op 15");
    assert!(publisher.contains("hosted_source_irp_ledger::FINISH_LOCAL_COMPLETION"),
        "the primary publisher must use the shared post-finish operation");

    let service = root.split_once("pub(super) fn service(")
        .expect("root source-IRP dispatcher is present").1;
    assert!(!service.contains("15 if bytes == 0 && stack_count == 0 =>"),
        "a literal op-15 finish arm is shadowed by IoInitializeIrp");
    assert!(service.contains("| FINISH_LOCAL_COMPLETION => match SourceIrpLifecycleOperation::from_wire(op)"));
    assert!(service.contains("Some(SourceIrpLifecycleOperation::FinishLocalCompletion)"),
        "the root must decode the distinct post-finish operation");
    assert!(service.contains("finish_native_local_completion(")
        && service.contains("instance_domain_identity(inst)"),
        "root finish must verify the exact registered allocation and domain");
}

#[test]
fn local_completion_publishes_only_when_free_was_deferred() {
    let driver = include_str!("../../../components/ntos-executive/src/driver_launch.rs");
    let finish = driver.split_once("unsafe fn finish_driver_local_irp(")
        .expect("driver-local terminal path is present").1
        .split_once("/// A callback may call IoFreeIrp")
        .expect("finish ends before terminal publisher").0;
    assert!(!finish.contains("s_io_free_irp(irp);\n    publish_driver_local_terminal(irp);"),
        "the native finish must not publish after IoFreeIrp physically retires storage");
    assert!(finish.contains("IrpFreeDisposition::Deferred")
        && finish.contains("publish_driver_local_terminal(irp)"),
        "only a deferred, still-owned packet may publish its post-finish receipt");

    let exported = driver.split_once("extern \"win64\" fn s_io_free_irp(")
        .expect("IoFreeIrp export is present").1
        .split_once("/// `PIRP IoBuildDeviceIoControlRequest")
        .expect("IoFreeIrp ends before the next export").0;
    assert!(exported.contains("free_irp_with_disposition(irp)"),
        "the void export and internal finish must use one retirement helper");
}
