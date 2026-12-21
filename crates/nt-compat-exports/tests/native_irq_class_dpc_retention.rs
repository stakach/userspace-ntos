//! Exercise the native broker's retained ClassServiceRequest turn without a KVM pool race.

use std::process::Command;

#[test]
fn native_retained_class_dpc_reparks_and_only_finalizes_a_terminal_dispatch() {
    let source = include_str!("../../../components/ntos-executive/src/hosted_irq_broker.rs");
    let section = |start: &str, end: &str| {
        let start = source.find(start).expect("native DPC continuation start");
        let end = start + source[start..].find(end).expect("native DPC continuation end");
        &source[start..end]
    };
    let dpc_owner = section("unsafe fn dpc_session_owned(", "\n/// A fresh ISR must not enter");
    let settle = section("unsafe fn settle_dpc_dispatch(", "\nunsafe fn finish_dpc_dispatch(");
    let resume = section("unsafe fn resume_retained_class_dpc(", "\npub(super) unsafe fn drain_dpcs(");
    let poll = section("pub(super) unsafe fn poll_active_dma_gate_dpcs(", "\n/// Reconcile a bounded snapshot");
    let deadlines = section("pub(super) unsafe fn active_dma_gate_dpc_pending(", "\npub(super) unsafe fn reserve_quarantined_session(");
    let dma_resume = section("    unsafe fn resume_parked_service(", "    fn lane(");
    let match_step = section("    fn parked_root_step_matches(", "    fn has_dpc_dispatch_grant(");
    let gate = include_str!("../../nt-dma-manager/src/allocation_gate.rs");
    let gate = gate.split("\n#[cfg(test)]").next().unwrap();
    let fixture = format!("mod allocation_gate {{\n{gate}\n}}\n{SUPPORT}\nimpl HostedIrqRootSession {{\n{dma_resume}\n{match_step}\n}}\nmod broker {{\nuse super::*;\n{dpc_owner}\n{settle}\n{resume}\n{poll}\n{deadlines}\n{CASES}\n}}");
    run_fixture(fixture);
}

fn run_fixture(fixture: String) {
    let directory = std::env::temp_dir().join(format!(
        "nt-class-dpc-retention-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos(),
    ));
    std::fs::create_dir(&directory).unwrap();
    let input = directory.join("fixture.rs");
    let binary = directory.join("fixture-tests");
    std::fs::write(&input, fixture).unwrap();
    let compiled = Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .args(["--edition=2021", "--test", "-Awarnings"])
        .arg(&input)
        .arg("-o")
        .arg(&binary)
        .output()
        .unwrap();
    assert!(
        compiled.status.success(),
        "native retained DPC fixture must compile:\n{}",
        String::from_utf8_lossy(&compiled.stderr)
    );
    let result = Command::new(&binary)
        .arg("--test-threads=1")
        .output()
        .unwrap();
    let _ = std::fs::remove_dir_all(&directory);
    assert!(
        result.status.success(),
        "native retained DPC contract failed:\n{}{}",
        String::from_utf8_lossy(&result.stdout),
        String::from_utf8_lossy(&result.stderr)
    );
}

const SUPPORT: &str = include_str!("native_irq_class_dpc_retention_fixture.rs.txt");
const CASES: &str = include_str!("native_irq_class_dpc_retention_cases.rs.txt");

#[test]
fn native_retained_class_dpc_interrupt_admission_uses_exact_live_witness() {
    let source = include_str!("../../../components/ntos-executive/src/hosted_irq_broker.rs");
    let section = |start: &str, end: &str| {
        let start = source.find(start).expect("native selector start");
        let end = start + source[start..].find(end).expect("native selector end");
        &source[start..end]
    };
    let owners = section("#[derive(Clone, Copy, Eq, PartialEq)]\nstruct ClassServicePhysicalOwner", "\n// A root IRQ or DPC dispatch");
    let physical = section("unsafe fn class_service_physical_owner(", "\nunsafe fn dispatch_next_dpc(");
    let selector = section("unsafe fn dpc_session_owned(", "\n/// Route only a declared parked result");
    let match_step = section("    fn parked_root_step_matches(", "    fn push_call_frame(");
    let service_owned = section("    unsafe fn service_step_owned(", "    unsafe fn continue_service_step(");
    let continuation = include_str!("../../nt-hosted-runtime/src/hosted_irq_arena/service_continuation.rs");
    let support = include_str!("native_irq_class_dpc_selector_fixture.rs.txt");
    let fixture = format!(r#"
{support}
mod nt_hosted_runtime {{
    use super::*;
    pub type HostedIrqServiceCommand = ServiceCommand;
    pub type HostedIrqServiceCursor = Cursor;
    pub type HostedIrqServiceKind = Kind;
    pub type HostedIrqTransactionClass = TransactionClass;
    pub type HostedIrqArenaToken = Cursor;
    pub type HostedIrqGrantIdentity = Grant;
    pub type HostedIrqLaneIdentity = LaneIdentity;
    mod continuation {{
{continuation}
    }}
    pub use continuation::*;
}}
{owners}
{physical}
impl HostedIrqRootSession {{
{match_step}
{service_owned}
}}
mod broker {{
    use super::*;
{selector}
}}
"#);
    run_fixture(fixture);
}
