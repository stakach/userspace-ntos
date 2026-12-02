//! A parked PCI-to-ACPI START must publish the provider's terminal before testing readiness.

#[test]
fn nested_lower_pnp_start_pumps_provider_completion_before_eligibility() {
    let work = include_str!("../../../components/ntos-executive/src/hosted_lower_pnp_work.rs");
    let start = work.find("unsafe fn ready_for_nested_step(&self) -> bool {").unwrap();
    let end = work[start..].find("unsafe fn dispatch_provider(").unwrap() + start;
    let readiness = &work[start..end];

    let pump = readiness.find("pump_io_manager()").expect(
        "retained lower START must make the native provider completion visible to the I/O Manager",
    );
    let retained = readiness.find("self.retained.is_some()").unwrap();
    let completed = readiness
        .find("completed_irp(retained.provider_irp())")
        .unwrap();
    assert!(retained < pump && pump < completed);
}

/// KVM 46771955858 kept E1000 START ticket 15 after the lower provider's
/// terminal had been published. Its wait was ACKed, the next Call was held,
/// and the exact service wait was ready, yet the saved receive never resumed.
/// Before changing selection, the bounded owner receipt must identify which
/// native pump variant the ticket actually retains.
#[test]
fn kept_start_receipt_names_the_saved_pump_variant() {
    let backend = include_str!("../../../components/ntos-executive/src/hosted_backend_pumps.rs");
    let start = backend.find("fn trace_start_owners(").unwrap();
    let end = backend[start..].find("/// Read-only census of exact retained STARTs").unwrap() + start;
    let receipt = &backend[start..end];
    assert!(receipt.contains("continuation.pump_kind_for_census()"),
        "the exact kept START receipt must expose its saved native pump variant");
    assert!(receipt.contains("pump-kind"),
        "the serial field must distinguish a parked receive from an uncertain retained pump");
}

/// A zero `completed_irp` probe is ambiguous after `poll_provider` moves the
/// receipt out of `retained` and into `terminal`. The production receipt must
/// expose both fields before a scheduler fix can rely on it.
#[test]
fn lower_pnp_phase_five_receipt_distinguishes_terminal_from_retained() {
    let work = include_str!("../../../components/ntos-executive/src/hosted_lower_pnp_work.rs");
    let start = work.find("fn trace_owner(").unwrap();
    let end = work[start..].find("unsafe fn trace_wait_readiness(").unwrap() + start;
    let receipt = &work[start..end];
    assert!(receipt.contains("u64::from(work.retained.is_some())"),
        "report whether the provider IRP remains retained");
    assert!(receipt.contains("u64::from(work.terminal.is_some())"),
        "report whether its terminal was moved and published");
}

#[test]
fn phase_five_follows_published_terminal_and_precedes_source_ack() {
    let work = include_str!("../../../components/ntos-executive/src/hosted_lower_pnp_work.rs");
    let advance = work.split_once("unsafe fn advance(&mut self, handler:").unwrap().1
        .split_once("unsafe fn redrive_one(").unwrap().0;
    let terminal = advance.find("self.publish_source()").unwrap();
    let phase_five = advance[terminal..].find("self.reply_entered = true").unwrap() + terminal;
    let wake = advance[phase_five..].find("runtime::wake_query_path_service(").unwrap() + phase_five;
    assert!(terminal < phase_five && phase_five < wake);
    let ack = work.split_once("pub(super) unsafe fn acknowledge(").unwrap().1;
    assert!(ack.contains("work.terminal.is_none()"),
        "source ACK is a later authenticated Call that still needs the terminal owner");
}
