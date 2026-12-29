//! The provider-facing contract is tested by nt-io-manager. These checks keep
//! its native foreign-lower entry and retained source completion wired.

use std::process::Command;

#[test]
fn foreign_lower_buffered_control_has_retained_source_route() {
    let source = include_str!("../../../components/ntos-executive/src/driver_launch.rs");
    let start = source.find("unsafe fn s_iof_call_driver_with_entry(").unwrap();
    let call = &source[start..source[start..].find("if major != IRP_MJ_PNP").unwrap() + start];
    assert!(call.contains("if major == IRP_MJ_DEVICE_CONTROL"));
    assert!(call.contains("forward_hosted_buffered_control("));
    assert!(source.contains("service_hosted_buffered_control_forward"));
    assert!(source.contains("redrive_hosted_buffered_control_forward"));

    let worker = include_str!("../../../components/ntos-executive/src/hosted_device_forward_work.rs");
    let capture = include_str!("../../../components/ntos-executive/src/hosted_buffered_control_capture.rs");
    assert!(worker.contains("BufferedDeviceControlAtDevice"));
    assert!(worker.contains("completed_device_irp_exact"));
    assert!(worker.contains("copy_completed_irp_output_exact"));
    assert!(worker.contains("self.inline_held && self.source.completion_finished()"));
    assert!(worker.contains("wake_hosted_forward_service"),
        "op1 must return its exact retained token, not a two-word QueryPath reply");
    let ingress = include_str!("../../../components/ntos-executive/src/component_ingress_services.rs");
    let reply_start = ingress.find("Self::HostedForward { disposition, token } =>").unwrap();
    let reply_end = ingress[reply_start..].find("Self::QueryPath").unwrap() + reply_start;
    assert!(ingress[reply_start..reply_end].contains("(3, [status as u32 as u64, kind, token, 0])"),
        "retained op1 reply must overwrite the caller's third register with the exact token");
    assert!(worker.contains("work.token != token"),
        "held source completion must reject a forged or stale token");
    assert!(capture.contains("pool_range_identity_unlocked"));
    assert!(capture.contains("write_refusal"));
    assert!(source.contains("HostedIrpUnwindOutcome::MoreProcessingRequired"));
    let origin_start = source.find("unsafe fn forward_hosted_fileless_device(").unwrap();
    let origin_end = source[origin_start..].find("\n///").unwrap() + origin_start;
    assert!(source[origin_start..origin_end].contains("HostedForwardDispatchReply::decode"),
        "origin must decode typed three-word reply before sending held token");
}

/// #1300: the copy of a foreign device keeps its DRIVER_OBJECT behind the device in one
/// allocation. The dispatcher must accept it there, or no request ever leaves the domain.
#[test]
fn a_device_copy_with_its_driver_object_behind_it_is_dispatched() {
    let projection = include_str!("../../../components/ntos-executive/src/hosted_driver_projection.rs");
    let copy = projection.split_once("unsafe fn create_foreign_device_projection(").unwrap().1;
    assert!(copy[..copy.find("\n}\n").unwrap()].contains("WDM_X64_DEVICE_OBJECT_EXTENSION_OFFSET) as *const u64"),
        "the driver object lies in the device's own extension");
    let source = include_str!("../../../components/ntos-executive/src/driver_launch.rs");
    let call = source.split_once("unsafe fn s_iof_call_driver_with_entry(").unwrap().1;
    let call = &call[..call.find("let handler = read_unaligned(").unwrap()];
    assert!(call.contains("!component_pool_holds(driver_object, WDM_X64_DRIVER_OBJECT_SIZE as u64)"));
    assert!(!call.contains("component_pool_allocation_capacity(driver_object)"));
}

/// #1300: a partition driver passes a file system's control on to its disk. The root built that
/// packet, so its storage is the caller's; the driver may still forward it.
#[test]
fn a_driver_forwards_a_control_it_was_sent() {
    let capture = include_str!("../../../components/ntos-executive/src/hosted_buffered_control_capture.rs");
    assert!(!capture.contains("SourceIrpOwner::HostedDriver("),
        "the ledger's pin already admits both owners of this instance");
    let finished = capture.split_once("fn completion_finished(").unwrap().1;
    assert!(finished[..finished.find("\n    }\n").unwrap()]
        .contains("hosted_file_forward_source::completion_finished(self.source, self.allocation)"),
        "a caller's packet is finished by its own terminal, not by a free request");
}

/// The READ of the same file system takes the same way, at the partition's offset.
#[test]
fn a_driver_forwards_a_read_it_was_sent() {
    let capture = include_str!("../../../components/ntos-executive/src/hosted_device_transfer_capture.rs");
    assert!(!capture.contains("SourceIrpOwner::HostedDriver("));
    assert!(capture.contains(
        "hosted_file_forward_source::completion_finished(self.ticket, self.allocation)"));
    let ledger = include_str!("../../../components/ntos-executive/src/hosted_source_irp_ledger.rs");
    let body = |name: &str| {
        let body = ledger.split_once(name).unwrap_or_else(|| panic!("missing {name}")).1;
        body[..body.find("\n}\n").unwrap()].to_string()
    };
    // The data is in the memory the capture found, checked again.
    let data = body("unsafe fn device_transfer_data_unlocked(");
    assert!(data.contains("device_transfer_buffers_unlocked("));
    assert!(data.contains("buffers != captured.buffers"));
    for user in ["fn publish_device_transfer_result(", "fn copy_device_transfer_input("] {
        assert!(body(user).contains("device_transfer_data_unlocked("), "{user}");
    }
}

/// A refused or failed forward is only a status to the driver above, which often hides it.
#[test]
fn an_unsuccessful_device_forward_is_reported() {
    let worker = include_str!("../../../components/ntos-executive/src/hosted_device_forward_work.rs");
    for owner in ["unsafe fn submit(", "unsafe fn submit_transfer(", "unsafe fn refuse_unentered(",
        "fn fail(&mut self", "unsafe fn observe_terminal("]
    {
        let body = worker.split_once(owner).unwrap_or_else(|| panic!("missing {owner}")).1;
        let end = body.find("\n}\n").unwrap().min(body.find("\n    }\n").unwrap());
        assert!(body[..end].contains("trace_unsuccessful("), "{owner}");
    }
}

#[test]
fn actual_native_source_stack_capture_rejects_stale_cursor() {
    let source = include_str!("../../../components/ntos-executive/src/hosted_buffered_control_capture.rs");
    let start = source.find("fn next_stack_address(").unwrap();
    let end = source[start..].find("\npub(super) unsafe fn capture(").unwrap() + start;
    let function = &source[start..end];
    syn::parse_str::<syn::ItemFn>(function).expect("complete native stack helper");
    let harness = format!(r#"
const WDM_X64_IO_TYPE_IRP: u16 = 6;
const WDM_X64_IRP_SIZE: usize = 0xd0;
const WDM_X64_IO_STACK_LOCATION_SIZE: usize = 0x48;
#[derive(Clone, Copy)] struct GuestAddr(u64);
#[derive(Clone, Copy)] struct Irp {{
    type_: i16, size: u16, stack_count: i8, current_location: i8,
    current_stack_location: GuestAddr,
}}
#[derive(Clone, Copy)] struct SourceIrpAllocation {{
    component_address: u64, bytes: u64, stack_count: u8,
}}
{function}
#[test] fn exact_source_stack() {{
    let allocation = SourceIrpAllocation {{ component_address: 0x1000, bytes: 0x160, stack_count: 2 }};
    let mut irp = Irp {{ type_: 6, size: 0x160, stack_count: 2, current_location: 3,
        current_stack_location: GuestAddr(0x1000 + 0xd0 + 2 * 0x48) }};
    assert_eq!(next_stack_address(allocation, &irp), Some(0x1000 + 0xd0 + 0x48));
    irp.current_stack_location = GuestAddr(0x1000 + 0xd0 + 0x48);
    assert_eq!(next_stack_address(allocation, &irp), None, "stale cursor cannot capture source stack");
    irp.current_stack_location = GuestAddr(0x1000 + 0xd0 + 2 * 0x48);
    irp.current_location = 1;
    assert_eq!(next_stack_address(allocation, &irp), None, "terminal cursor has no lower stack");
    irp.current_location = 4;
    assert_eq!(next_stack_address(allocation, &irp), None, "cursor beyond allocation");
}}
"#);
    let directory = std::env::temp_dir().join(format!("nt-buffered-control-{}", std::process::id()));
    std::fs::create_dir_all(&directory).unwrap();
    let input = directory.join("fixture.rs");
    let output = directory.join("fixture-tests");
    std::fs::write(&input, harness).unwrap();
    let compiled = Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .args(["--edition=2021", "--test"])
        .arg(&input).arg("-o").arg(&output).output().unwrap();
    assert!(compiled.status.success(), "native helper fixture compile: {}", String::from_utf8_lossy(&compiled.stderr));
    let run = Command::new(&output).output().unwrap();
    assert!(run.status.success(), "native helper behavior: {}", String::from_utf8_lossy(&run.stdout));
}
