#[test]
fn hosted_driver_cr8_is_emulated_from_exact_fault_source() {
    let launch = include_str!("../../../components/ntos-executive/src/driver_launch.rs");
    let pump = include_str!("../../../components/ntos-executive/src/spawn_hosts.rs");
    let fault = include_str!("../../../components/ntos-executive/src/hosted_driver_cr8_fault.rs");
    assert!(launch.contains("mod hosted_driver_cr8_fault;"));
    assert!(!launch.contains("CR8 writes are\n    // nopped"));
    assert!(!launch.contains("a KeRaise/LowerIrql write to cr8 → neutralize to nops"));
    assert!(pump.contains("hosted_driver_cr8_fault::service"));
    assert!(fault.contains("fault_source_identity")
        && fault.contains("LaneInstruction::decode(&code.bytes)")
        && fault.contains("instruction.project(&mut registers, current_irql, |address|")
        && fault.contains("hosted_current_irql")
        && fault.contains("thread_context::write"));
}

#[test]
fn per_irp_pump_cr8_uses_retained_driver_image_not_disabled_wall_extent() {
    let launch = include_str!("../../../components/ntos-executive/src/driver_launch.rs");
    let fault = include_str!("../../../components/ntos-executive/src/hosted_driver_cr8_fault.rs");
    assert!(launch.contains("image_frames: 0, // per-IRP loop"));
    assert!(fault.contains("published_image_for_callback")
        && fault.contains("ExecVaWindow::try_for_instance")
        && !fault.contains("channel.image_frames.checked_mul"),
        "the authenticated #GP code read must use the published immutable driver image, even when the per-IRP pump disables in-image wall checks");
}

#[test]
fn a_lane_with_its_interrupts_off_is_stepped_by_its_own_pump() {
    let pump = include_str!("../../../components/ntos-executive/src/spawn_hosts.rs");
    let fault = include_str!("../../../components/ntos-executive/src/hosted_driver_cr8_fault.rs");
    let body = &pump[pump.find("unsafe fn component_pump_loop(").unwrap()..];
    let step = body.find("if label == 3 || label == 4 {").expect("steps reach the driver's emulation");
    assert!(body[step..].trim_start_matches("if label == 3 || label == 4 {").trim_start()
        .starts_with("match crate::driver_launch::hosted_driver_cr8_fault::service("));
    // A step is accepted only from a lane that an earlier `cli` put into that state, and code
    // outside the driver's own image is never changed.
    assert!(fault.contains("self.kind != StopKind::Step || interrupts_off(registers)"));
    let service = &fault[fault.find("pub(crate) unsafe fn service(").unwrap()..];
    let authenticated = service.find("fault_source_identity(").unwrap();
    assert!(authenticated < service.find("decode_stepped").unwrap());
    // The flags word goes to the lane's stack before its registers move on.
    assert!(service.find("write_word(").unwrap() < service.find("thread_context::write(").unwrap());
}
