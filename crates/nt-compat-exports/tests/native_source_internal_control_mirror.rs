const LAUNCH: &str = include_str!("../../../components/ntos-executive/src/driver_launch.rs");

#[test]
fn foreign_device_mirror_with_empty_major_function_routes_internal_control() {
    let dispatch = LAUNCH
        .split("unsafe fn s_iof_call_driver_with_entry(")
        .nth(1)
        .expect("hosted IofCallDriver");
    let empty_handler = dispatch
        .split("if handler == 0 {")
        .nth(1)
        .expect("empty consumer mirror dispatch handler")
        .split("return entry.refuse(0xC000_0010u32 as i32);\n            }\n            write_unaligned(")
        .next()
        .expect("empty handler rejection");
    assert!(
        empty_handler.contains("forward_hosted_internal_control(device, irp, next, current_location_after_forward, entry)"),
        "file-less internal control must route before the empty mirror handler rejects it"
    );
}
