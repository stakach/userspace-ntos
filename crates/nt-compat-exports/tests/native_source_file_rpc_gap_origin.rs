//! Guard the exact READ/WRITE origin and queued generation seam used by #476.

const HANDLER: &str = include_str!("../../../components/ntos-executive/src/exec_handler.rs");
const LAUNCH: &str = include_str!("../../../components/ntos-executive/src/driver_launch.rs");
const OWNERS: &str = include_str!("../../../components/ntos-executive/src/hosted_file_owners.rs");
const SERVICE: &str = include_str!("../../../components/ntos-executive/src/service_sec_image.rs");

#[test]
fn direct_and_queued_file_rpc_keep_the_captured_route_and_owner_generation() {
    let syscall = HANDLER.split_once("unsafe fn dispatch_hosted_file_read_write_for(")
        .unwrap().1.split_once("fn hosted_transfer_byte_offset(").unwrap().0;
    assert!(syscall.contains("process_index: self.pi, process_generation, process_id"));
    assert!(syscall.contains("file_id: route.file_id, device_id: route.device_id"));
    assert!(syscall.contains("dispatch_hosted_file_read_write_irp_result_exact_with_origin("));
    assert!(LAUNCH.contains("dispatch_deferring_queued_with_origin("));
    assert!(OWNERS.contains("gap_origin: Option<super::FileRpcOrigin>"));
    assert!(OWNERS.contains("origin.file_id == file_id && origin.device_id == device_id"));
    assert!(OWNERS.contains("GapFileRpcDispatch::Direct"));
    assert!(OWNERS.contains("GapFileRpcDispatch::QueuedRedrive"));
    assert!(OWNERS.contains("phase.invoked_at_100ns = crate::monotonic_time_100ns()"));
    assert!(OWNERS.contains("phase.returned_at_100ns = crate::monotonic_time_100ns()"));
    assert!(OWNERS.contains("GapFileRpcWallMarks"));
    assert!(SERVICE.contains("queued_hosted_redrive_origin_pi(id)"));
    assert!(SERVICE.contains("nt_handler.hosted_process_generation(pi)"));
    assert!(OWNERS.contains("queued_redrive_origin_pi(id: u64)"));
}
