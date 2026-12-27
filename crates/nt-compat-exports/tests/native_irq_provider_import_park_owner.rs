//! #477: an entered provider import may retain a child frame. The provider's
//! dependency must remain held while its source service and child dispatch live.
//! Execute the actual broker import, dispatch, frame and transaction preparation,
//! and actual dependency lease. The arena and marshal calls below are controlled
//! effect boundaries. This fixture does not establish a live nested park.

use std::process::Command;
const IRQ: &str = include_str!("../../../components/ntos-executive/src/hosted_irq_broker.rs");
const DRIVER: &str = include_str!("../../../components/ntos-executive/src/driver_launch.rs");
const ARENA: &str = include_str!("../../nt-hosted-runtime/src/hosted_irq_arena.rs");
const BANK: &str = include_str!("../../nt-hosted-runtime/src/irq_target_bank.rs");
const STACK: &str = include_str!("../../nt-hosted-runtime/src/hosted_irq_call_stack.rs");

fn block<'a>(source: &'a str, marker: &str) -> &'a str {
    let start = source.find(marker).unwrap_or_else(|| panic!("missing {marker}"));
    let open = source[start..].find('{').unwrap() + start;
    let mut depth = 0usize;
    for (offset, byte) in source.as_bytes()[open..].iter().enumerate() {
        match byte {
            b'{' => depth += 1,
            b'}' => { depth -= 1; if depth == 0 { return &source[start..=open+offset]; } }
            _ => {}
        }
    }
    panic!("unterminated {marker}")
}

#[test]
fn provider_import_retains_dependency_with_its_exact_entered_child() {
    let contexts = include_str!("../../nt-hosted-runtime/src/retained_dispatch_context.rs");
    let gate = include_str!("../../nt-dma-manager/src/allocation_gate.rs");
    let gate = gate.split("\n#[cfg(test)]").next().unwrap();
    let mut fixture = format!("mod retained_dispatch_context {{\n{contexts}\n}}\nmod allocation_gate {{\n{gate}\n}}\n{SUPPORT}");
    fixture.push_str(BANK.split("#[cfg(test)]").next().unwrap());
    for marker in [
        "#[derive(Clone, Copy, Debug, Eq, PartialEq)]\npub struct HostedIrqLaneIdentity {",
        "impl HostedIrqLaneIdentity {",
        "#[derive(Clone, Copy, Debug, Eq, PartialEq)]\n#[repr(u32)]\npub enum HostedIrqLaneDirection {",
        "#[derive(Clone, Copy, Debug, Eq, PartialEq)]\n#[repr(u32)]\npub enum HostedIrqTransactionClass {",
        "#[derive(Clone, Copy, Debug, Eq, PartialEq)]\npub struct HostedIrqGrantIdentity {",
        "impl HostedIrqGrantIdentity {",
        "#[derive(Clone, Copy, Debug, Eq, PartialEq)]\npub struct HostedIrqTransaction {",
        "#[derive(Clone, Copy, Debug, Eq, PartialEq)]\npub struct HostedIrqArenaToken {",
        "impl HostedIrqArenaToken {",
        "#[derive(Clone, Copy, Debug, Eq, PartialEq)]\npub struct HostedIrqServiceCursor {",
        "impl HostedIrqServiceCursor {",
    ] {
        fixture.push_str(block(ARENA, marker)); fixture.push('\n');
    }
    for marker in [
        "#[derive(Clone, Copy, Debug, Eq, PartialEq)]\npub struct HostedIrqCallFrame {",
        "#[derive(Clone, Copy, Debug, Eq, PartialEq)]\npub enum HostedIrqCallStackError {",
        "fn token_belongs_to_lane(",
        "pub fn validate_hosted_irq_call_push(",
        "pub fn validate_hosted_irq_call_pop(",
    ] {
        fixture.push_str(block(STACK, marker)); fixture.push('\n');
    }
    for marker in [
        "#[derive(Clone, Copy)]\nstruct HostedProviderDomainDependency {",
        "#[derive(Clone, Copy)]\nstruct HostedIrqProviderExportResources {",
        "struct HostedProviderDependencyDispatchLease {",
        "impl Drop for HostedProviderDependencyDispatchLease {",
        "unsafe fn acquire_hosted_provider_dependency_dispatch_lease(",
    ] {
        fixture.push_str(block(DRIVER, marker)); fixture.push('\n');
    }
    for marker in [
        "#[derive(Clone, Copy)]\nstruct HostedIrqPreparedTarget {",
        "#[derive(Clone)]\nstruct HostedIrqServiceStep {",
        "enum HostedIrqDispatchDrive {",
        "struct IrqImportContexts {",
        "impl IrqImportContexts {",
        "struct PendingIrqProviderImport {",
        "enum IrqProviderImportProgress {",
        "enum HostedIrqServiceDrive {",
    ] {
        fixture.push_str(block(IRQ, marker)); fixture.push('\n');
    }
    fixture.push_str(block(IRQ, "pub(super) unsafe fn provider_export_resources_live(" ).trim_start_matches("pub(super) "));
    fixture.push_str(block(IRQ, "unsafe fn dpc_session_owned("));
    fixture.push_str(&block(IRQ, "unsafe fn settle_dpc_dispatch(").replace("super::HOSTED_IRQ_RETRY_", "HOSTED_IRQ_RETRY_"));
    fixture.push_str("\nimpl Session {\n");
    for marker in [
        "fn lane(&self, lane_index:",
        "fn has_dpc_dispatch_grant(",
        "fn parked_root_step_matches(",
        "unsafe fn parked_dma_step_matches(",
        "unsafe fn owned_dma_step_matches(",
        "unsafe fn import_dependency_held(",
        "unsafe fn import_dma_gate_adapter_live(",
        "unsafe fn provider_import_frame_owned(",
        "unsafe fn resume_parked_service(",
        "unsafe fn resume_parked_import_chain(",
        "unsafe fn resume_import_chain_inner(",
        "fn suspend_import_chain_contexts(",
        "unsafe fn rebind_import_chain_contexts(",
        "unsafe fn dma_service_owner_admitted(",
        "unsafe fn service_and_resume(",
        "unsafe fn service_step_owned(",
        "unsafe fn continue_service_step(",
        "unsafe fn complete_service_step(",
        "unsafe fn continue_dispatch(",
        "fn push_call_frame(",
        "fn pop_call_frame(",
        "fn active_lane_index(",
        "unsafe fn prepare_target_lane(",
        "unsafe fn finish_target_lane(",
        "unsafe fn provider_dispatch_command(",
        "unsafe fn provider_import_resource_binding(",
        "unsafe fn provider_import_service(",
        "unsafe fn finish_unpublished_import(",
        "fn suspend_provider_import(",
        "unsafe fn import_live_lane(",
        "unsafe fn provider_import_terminal_owned(",
        "unsafe fn finish_provider_import(",
        "unsafe fn acknowledge_provider_import(",
    ] {
        fixture.push_str(block(IRQ, marker)); fixture.push('\n');
    }
    fixture.push_str("}\nstruct ParkedIrq { session: Session }\nimpl ParkedIrq {\n");
    fixture.push_str(block(IRQ, "pub(super) fn references_lane(").trim_start_matches("pub(super) "));
    fixture.push_str("}\n");
    fixture.push_str(CASES);
    let retirement = block(DRIVER, "unsafe fn hosted_irq_lane_is_referenced(");
    assert!(retirement.contains("row.broker.references_lane(lane.identity)"));
    let dir = std::env::temp_dir().join(format!("nt-irq-import-park-owner-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    struct Remove(std::path::PathBuf);
    impl Drop for Remove { fn drop(&mut self) { let _ = std::fs::remove_dir_all(&self.0); } }
    let _remove = Remove(dir.clone());
    let input = dir.join("fixture.rs");
    let binary = dir.join("fixture-tests");
    std::fs::write(&input, fixture).unwrap();
    let built = Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .args(["--edition=2021", "--test", "-Awarnings"])
        .arg(&input).arg("-o").arg(&binary).output().unwrap();
    assert!(built.status.success(), "provider import owner fixture compile:\n{}", String::from_utf8_lossy(&built.stderr));
    let ran = Command::new(binary).arg("--test-threads=1").output().unwrap();
    assert!(ran.status.success(), "provider import owner fixture:\n{}{}", String::from_utf8_lossy(&ran.stdout), String::from_utf8_lossy(&ran.stderr));
}

const SUPPORT: &str = r#"
extern crate self as nt_hosted_runtime;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use allocation_gate::{AllocationGate, AllocationOwnerStamp};
static HOSTED_DMA_ALLOCATION_GATE: AllocationGate = AllocationGate::new();
static HOSTED_DMA_GATE_WAIT_NO_RELEASE_CHECKS: AtomicU64 = AtomicU64::new(0);
static HOSTED_DMA_GATE_WAIT_SERVICE_COMPLETED: AtomicU64 = AtomicU64::new(0);
const FSD_SERVICE_DMA_ADAPTER_LABEL: u64 = 53;
use nt_component_suspension::peer_registry::PeerRoute;
const HOSTED_IRQ_ARENA_DEPTH: usize = 16;
const HOSTED_IRQ_ARENA_ARGUMENT_CAP: usize = 12;
const TRANSACTION_PUBLISHING: u64 = u64::MAX;
const STATUS_SUCCESS: i32 = 0;
const STATUS_INVALID_DEVICE_REQUEST: i32 = -1;
const STATUS_POSSIBLE_DEADLOCK: i32 = -2;
mod nt_status {
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub struct NtStatus(pub i32);
    impl NtStatus {
        pub const INVALID_DEVICE_REQUEST: Self = Self(super::STATUS_INVALID_DEVICE_REQUEST);
        pub const INSUFFICIENT_RESOURCES: Self = Self(-3);
        pub const DEVICE_BUSY: Self = Self(-4);
        pub const DEVICE_NOT_READY: Self = Self(-5);
        pub const DEVICE_NOT_CONNECTED: Self = Self(-7);
        pub const UNSUCCESSFUL: Self = Self(-6);
        pub fn raw(self) -> i32 { self.0 }
    }
}
mod nt_component_suspension { pub mod peer_registry {
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub struct PeerRoute(pub u64, pub u64);
    impl PeerRoute { pub fn badge(self) -> u64 { self.0 } pub fn endpoint(self) -> u64 { self.1 } }
}}
const SOURCE_ID: HostedIrqLaneIdentity = HostedIrqLaneIdentity { domain_id: 11, domain_cookie: 13, lane_generation: 17 };
const TARGET_ID: HostedIrqLaneIdentity = HostedIrqLaneIdentity { domain_id: 19, domain_cookie: 23, lane_generation: 29 };
const SOURCE_ROUTE: PeerRoute = PeerRoute(31, 37);
const TARGET_ROUTE: PeerRoute = PeerRoute(41, 43);
const SOURCE_REPLY: u64 = 47;
const TARGET_REPLY: u64 = 53;
const SOURCE_GRANT: HostedIrqGrantIdentity = HostedIrqGrantIdentity { owner_domain_id: 11, owner_domain_cookie: 13, grant_id: 59, grant_generation: 17 };
const TARGET_GRANT: HostedIrqGrantIdentity = HostedIrqGrantIdentity { owner_domain_id: 19, owner_domain_cookie: 23, grant_id: 61, grant_generation: 29 };
const SOURCE_TX: HostedIrqTransaction = HostedIrqTransaction { lane_generation: 17, transaction: 67, class: HostedIrqTransactionClass::Dpc };
const TARGET_TX: HostedIrqTransaction = HostedIrqTransaction { lane_generation: 29, transaction: 71, class: HostedIrqTransactionClass::Dpc };
const SOURCE_DISPATCH: HostedIrqArenaToken = HostedIrqArenaToken { lane_generation: 17, transaction: 67, sequence: 73, depth: 0, direction: HostedIrqLaneDirection::Dispatch };
const SOURCE_SERVICE: HostedIrqArenaToken = HostedIrqArenaToken { lane_generation: 17, transaction: 67, sequence: 79, depth: 0, direction: HostedIrqLaneDirection::Service };
const TARGET_DISPATCH: HostedIrqArenaToken = HostedIrqArenaToken { lane_generation: 29, transaction: 71, sequence: 83, depth: 0, direction: HostedIrqLaneDirection::Dispatch };
const TARGET_SERVICE: HostedIrqArenaToken = HostedIrqArenaToken { lane_generation: 29, transaction: 71, sequence: 85, depth: 0, direction: HostedIrqLaneDirection::Service };
const COOKIE: u64 = 89;
const RVA: u64 = 0x100;
const ROUTINE: u64 = 0x1100;
static PUBLISHED: AtomicBool = AtomicBool::new(false);
static ACKED: AtomicBool = AtomicBool::new(false);
static FINISHED: AtomicU64 = AtomicU64::new(0);
static PARK: AtomicBool = AtomicBool::new(false);
static DRIVEN: AtomicU64 = AtomicU64::new(0);
static OWNERS: AtomicU64 = AtomicU64::new(0);
static ABORTS: AtomicU64 = AtomicU64::new(0);
static TAIL_FINISH: AtomicU64 = AtomicU64::new(0);
static SUSPENSIONS: AtomicU64 = AtomicU64::new(0);
static SOURCE_ACK: AtomicBool = AtomicBool::new(false);
static REFUSE_PREPARE: AtomicBool = AtomicBool::new(false);
static REFUSE_PUBLISH: AtomicBool = AtomicBool::new(false);
static REFUSE_FINISH: AtomicBool = AtomicBool::new(false);
static REFUSE_TRANSPORT: AtomicBool = AtomicBool::new(false);
static CHANGED_TARGET: AtomicBool = AtomicBool::new(false);
static CHANGED_SOURCE: AtomicBool = AtomicBool::new(false);
static FOREIGN_DISPATCH_KIND: AtomicBool = AtomicBool::new(false);
static REFUSE_SUSPEND: AtomicBool = AtomicBool::new(false);
static FENCED: AtomicU64 = AtomicU64::new(0);
static REBINDS: AtomicU64 = AtomicU64::new(0);
static PREPARES: AtomicU64 = AtomicU64::new(0);
static LEAF_EPOCH: AtomicU64 = AtomicU64::new(0);
static SOURCE_TERMINALS: AtomicU64 = AtomicU64::new(0);
static LEAF_TERMINALS: AtomicU64 = AtomicU64::new(0);
static ROOT_ACK: AtomicBool = AtomicBool::new(false);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HostedIrqDispatchKind { ProviderCallback, ProviderImport, DeferredProcedure, InterruptService }
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HostedIrqDispatchCommand {
    kind: HostedIrqDispatchKind, work_id: u64, routine: u64, object: u64, context: u64,
    entry_irql: u8, synchronize_irql: u8, grant: HostedIrqGrantIdentity, argument_count: u8,
    arguments: [u64; HOSTED_IRQ_ARENA_ARGUMENT_CAP],
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HostedIrqServiceKind { ProviderImport, DmaGateWait, ClassServiceRequest, BindProjectedIrp, ProjectedIrpGraphControl, DeferredDereference }
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HostedIrqServiceCommand {
    kind: HostedIrqServiceKind, grant: HostedIrqGrantIdentity, service_id: u64,
    authority_cookie: u64, target_domain_id: u64, target_domain_cookie: u64,
    argument_count: u8,
    arguments: [u64; HOSTED_IRQ_ARENA_ARGUMENT_CAP],
}
const LEAF_COMMAND: HostedIrqServiceCommand = HostedIrqServiceCommand {
    kind: HostedIrqServiceKind::DmaGateWait, grant: TARGET_GRANT, service_id: 53,
    authority_cookie: 0, target_domain_id: TARGET_ID.domain_id,
    target_domain_cookie: TARGET_ID.domain_cookie, argument_count: 4, arguments: [1, 0x3000, 0x4000, 0, 0, 0, 0, 0, 0, 0, 0, 0],
};
const COMMAND: HostedIrqServiceCommand = HostedIrqServiceCommand {
    kind: HostedIrqServiceKind::ProviderImport, grant: SOURCE_GRANT, service_id: RVA,
    authority_cookie: COOKIE, target_domain_id: TARGET_ID.domain_id,
    target_domain_cookie: TARGET_ID.domain_cookie, argument_count: HOSTED_IRQ_ARENA_ARGUMENT_CAP as u8, arguments: [7; HOSTED_IRQ_ARENA_ARGUMENT_CAP],
};
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HostedIrqArenaResult { status: i32, faulted: bool, value_count: u8, values: [u64; 4] }
pub enum HostedIrqFaultKind { Protocol, ServiceFault }
fn service_result(status: i32, value: Option<u64>) -> HostedIrqArenaResult {
    HostedIrqArenaResult { status, faulted: false, value_count: u8::from(value.is_some()), values: [value.unwrap_or(0), 0, 0, 0] }
}
fn fatal_service_result(status: i32) -> HostedIrqArenaResult {
    HostedIrqArenaResult { status, faulted: true, value_count: 0, values: [0; 4] }
}
fn arena_status(status: nt_status::NtStatus) -> nt_status::NtStatus { status }

#[derive(Clone, Copy)]
struct Channel { ingress_route: Option<PeerRoute>, reply_cap: u64, fault_ep: u64, tcb: u64, pml4: u64, shared_va: u64, physical_domain: HostedDomainIdentity }
#[derive(Clone, Copy)]
struct HostedIrqLaneView { identity: HostedIrqLaneIdentity, channel: Channel, projection_instance: usize, shared_va: u64, cnode: u64, arena_va: u64, badge: u64 }
const SOURCE: HostedIrqLaneView = HostedIrqLaneView { identity: SOURCE_ID, channel: Channel { ingress_route: Some(SOURCE_ROUTE), reply_cap: SOURCE_REPLY, fault_ep: SOURCE_ROUTE.1, tcb: 113, pml4: 127, shared_va: 0x3000, physical_domain: SOURCE_DOMAIN }, projection_instance: 1, shared_va: 0x3000, cnode: 101, arena_va: 0x5000, badge: SOURCE_ROUTE.0 };
const TARGET: HostedIrqLaneView = HostedIrqLaneView { identity: TARGET_ID, channel: Channel { ingress_route: Some(TARGET_ROUTE), reply_cap: TARGET_REPLY, fault_ep: TARGET_ROUTE.1, tcb: 137, pml4: 139, shared_va: 0x4000, physical_domain: TARGET_DOMAIN }, projection_instance: 2, shared_va: 0x4000, cnode: 103, arena_va: 0x6000, badge: TARGET_ROUTE.0 };
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct HostedDeviceBinding { device_id: u64, used: bool, projection_instance: usize, projection_domain: HostedDomainIdentity, pdo_device_id: u64 }
const BINDING: HostedDeviceBinding = HostedDeviceBinding { device_id: 107, used: true, projection_instance: 1, projection_domain: SOURCE_DOMAIN, pdo_device_id: 179 };
const TARGET_BINDING: HostedDeviceBinding = HostedDeviceBinding { device_id: 187, used: true, projection_instance: 2, projection_domain: TARGET_DOMAIN, pdo_device_id: 181 };
fn hosted_dpc_binding_for_driver(_: u64, _: usize) -> Option<HostedDeviceBinding> { panic!("the DPC's own lane holds its grant") }
fn hosted_dpc_binding_for_resource(resource: u64, instance: usize) -> Option<HostedDeviceBinding> {
    assert_eq!((resource, instance), (109, SOURCE.projection_instance)); Some(BINDING)
}
fn lane_has_connection_grant(_: HostedIrqLaneView, _: HostedIrqGrantIdentity) -> bool { panic!("unexpected connection grant") }
struct Connection { binding: HostedDeviceBinding }
fn connection_for_service(_: HostedIrqLaneView, _: HostedIrqServiceCommand) -> Result<Connection, nt_status::NtStatus> { panic!("unexpected connection service") }
enum HostedProjectionBindingRejection { ContextTable, Context, Changed }
fn current_hosted_device_dispatch_binding_for_projection(_: usize, _: u64) -> Result<HostedDeviceBinding, HostedProjectionBindingRejection> { panic!("unexpected inherited bank") }
struct HostedProviderMarshalWindowSource { irq_export_resources: Option<HostedIrqProviderExportResources> }
struct Control;
#[derive(Clone, Copy)] struct DispatchPage;
#[derive(Clone, Copy)] struct ServicePage;
struct Arena { control: Control, dispatch: [DispatchPage; HOSTED_IRQ_ARENA_DEPTH], service: [ServicePage; HOSTED_IRQ_ARENA_DEPTH] }
static ARENA: Arena = Arena { control: Control, dispatch: [DispatchPage; HOSTED_IRQ_ARENA_DEPTH], service: [ServicePage; HOSTED_IRQ_ARENA_DEPTH] };
impl ServicePage {
    fn root_begin(&self, _: &Control, identity: HostedIrqLaneIdentity, service: HostedIrqArenaToken) -> Result<HostedIrqServiceCommand, nt_status::NtStatus> {
        match (identity, service) {
            (SOURCE_ID, SOURCE_SERVICE) => Ok(COMMAND),
            (TARGET_ID, TARGET_SERVICE) => Ok(leaf_command()),
            _ => panic!("foreign service begin"),
        }
    }
    fn root_complete(&self, _: &Control, identity: HostedIrqLaneIdentity, token: HostedIrqArenaToken, result: HostedIrqArenaResult) -> Result<(), nt_status::NtStatus> {
        match (identity, token) {
            (TARGET_ID, TARGET_SERVICE) => {
                assert_eq!(result, service_result(STATUS_SUCCESS, None));
                LEAF_TERMINALS.fetch_add(1, Ordering::SeqCst);
            }
            (SOURCE_ID, SOURCE_SERVICE) => {
                assert_eq!(result, service_result(STATUS_SUCCESS, Some(97)));
                SOURCE_TERMINALS.fetch_add(1, Ordering::SeqCst);
            }
            _ => panic!("foreign service completion"),
        }
        Ok(())
    }
    fn root_running_command(&self, _: &Control, identity: HostedIrqLaneIdentity, service: HostedIrqArenaToken) -> Result<HostedIrqServiceCommand, nt_status::NtStatus> {
        if (identity, service) == (TARGET_ID, TARGET_SERVICE) { return Ok(leaf_command()); }
        assert_eq!((identity, service), (SOURCE_ID, SOURCE_SERVICE));
        if CHANGED_SOURCE.load(Ordering::SeqCst) { Err(nt_status::NtStatus::DEVICE_NOT_CONNECTED) } else { Ok(COMMAND) }
    }
    fn root_acknowledged(&self, identity: HostedIrqLaneIdentity, service: HostedIrqArenaToken) -> Result<bool, nt_status::NtStatus> {
        match (identity, service) {
            (SOURCE_ID, SOURCE_SERVICE) => Ok(SOURCE_ACK.load(Ordering::SeqCst)),
            (TARGET_ID, TARGET_SERVICE) => Ok(LEAF_TERMINALS.load(Ordering::SeqCst) == 1),
            _ => panic!("foreign service acknowledgement"),
        }
    }
}
impl HostedIrqLaneView { unsafe fn arena(self) -> &'static Arena { &ARENA } }
impl Control {
    fn active_transaction(&self, identity: HostedIrqLaneIdentity, transaction: u64) -> Result<HostedIrqTransaction, nt_status::NtStatus> {
        match (identity, transaction) { (SOURCE_ID, 67) => Ok(SOURCE_TX), (TARGET_ID, 71) => Ok(TARGET_TX), _ => Err(nt_status::NtStatus::DEVICE_NOT_CONNECTED) }
    }
    fn current_irql(&self, identity: HostedIrqLaneIdentity) -> Result<u8, nt_status::NtStatus> {
        assert_eq!(identity, SOURCE_ID); Ok(2)
    }
    fn root_begin_transaction(&self, identity: HostedIrqLaneIdentity, class: HostedIrqTransactionClass) -> Result<HostedIrqTransaction, nt_status::NtStatus> {
        assert_eq!((identity, class), (TARGET_ID, TARGET_TX.class)); Ok(TARGET_TX)
    }
    fn root_finish_transaction(&self, identity: HostedIrqLaneIdentity, transaction: HostedIrqTransaction) -> Result<(), nt_status::NtStatus> {
        assert_eq!((identity, transaction), (TARGET_ID, TARGET_TX));
        if PUBLISHED.load(Ordering::SeqCst) { assert!(ACKED.load(Ordering::SeqCst)); }
        FINISHED.fetch_add(1, Ordering::SeqCst);
        if REFUSE_FINISH.load(Ordering::SeqCst) { Err(nt_status::NtStatus::DEVICE_BUSY) } else { Ok(()) }
    }
}
impl DispatchPage {
    fn root_completion(&self, identity: HostedIrqLaneIdentity, token: HostedIrqArenaToken) -> Result<HostedIrqArenaResult, nt_status::NtStatus> {
        match (identity, token) {
            (TARGET_ID, TARGET_DISPATCH) => { assert_eq!(LEAF_TERMINALS.load(Ordering::SeqCst), 1); Ok(service_result(STATUS_SUCCESS, Some(97))) }
            (SOURCE_ID, SOURCE_DISPATCH) => { assert!(SOURCE_ACK.load(Ordering::SeqCst)); Ok(service_result(STATUS_SUCCESS, None)) }
            _ => panic!("foreign dispatch completion"),
        }
    }
    fn root_acknowledge(&self, _: &Control, identity: HostedIrqLaneIdentity, token: HostedIrqArenaToken) -> Result<(), nt_status::NtStatus> {
        match (identity, token) {
            (TARGET_ID, TARGET_DISPATCH) => assert!(!ACKED.swap(true, Ordering::SeqCst)),
            (SOURCE_ID, SOURCE_DISPATCH) => assert!(!ROOT_ACK.swap(true, Ordering::SeqCst)),
            _ => panic!("foreign dispatch acknowledgement"),
        }
        Ok(())
    }
    fn running_kind(&self, _: &Control, identity: HostedIrqLaneIdentity, token: HostedIrqArenaToken) -> Result<HostedIrqDispatchKind, nt_status::NtStatus> {
        if (identity, token) == (TARGET_ID, TARGET_DISPATCH) {
            return Ok(if FOREIGN_DISPATCH_KIND.load(Ordering::SeqCst) { HostedIrqDispatchKind::ProviderCallback } else { HostedIrqDispatchKind::ProviderImport });
        }
        assert_eq!((identity, token), (SOURCE_ID, SOURCE_DISPATCH)); Ok(HostedIrqDispatchKind::DeferredProcedure)
    }
    fn root_publish(&self, _: &Control, identity: HostedIrqLaneIdentity, transaction: HostedIrqTransaction,
        depth: u8, command: HostedIrqDispatchCommand) -> Result<HostedIrqArenaToken, nt_status::NtStatus> {
        assert_eq!((identity, transaction, depth), (TARGET_ID, TARGET_TX, 0));
        assert_eq!((command.kind, command.work_id, command.routine, command.grant), (HostedIrqDispatchKind::ProviderImport, RVA, ROUTINE, TARGET_GRANT));
        assert_eq!(command.arguments, COMMAND.arguments);
        assert_eq!(command.argument_count, HOSTED_IRQ_ARENA_ARGUMENT_CAP as u8);
        // Actual session insertion and both dependency dispatch leases must precede publication.
        assert_eq!(OWNERS.load(Ordering::SeqCst), 1);
        assert_eq!(unsafe { DEPENDENCIES[0].in_flight }, 2);
        if REFUSE_PUBLISH.load(Ordering::SeqCst) { return Err(nt_status::NtStatus::DEVICE_BUSY); }
        assert!(!PUBLISHED.swap(true, Ordering::SeqCst));
        Ok(TARGET_DISPATCH)
    }
}

struct HostedIrqActiveLane { lane: HostedIrqLaneView, transaction: HostedIrqTransaction, owns_transaction: bool, bank: Option<HostedDeviceBinding>, parked_services: Vec<HostedIrqArenaToken> }
struct Session {
    class_acks: Vec<ClassAck>,
    lanes: Vec<HostedIrqActiveLane>, call_frames: Vec<HostedIrqCallFrame>,
    pending_imports: PendingImports,
    dma_gate_wait: Option<HostedIrqServiceStep>, deferred_class_step: Option<HostedIrqServiceStep>, wall: Option<()>,
    dpc_grant: Option<(HostedIrqLaneIdentity, HostedIrqGrantIdentity)>,
    dpc_resource: Option<u64>,
}
impl Session {
    unsafe fn target_marshal_window(&self, source: HostedIrqLaneView, target: HostedIrqPreparedTarget, depth: u8) -> Result<HostedProviderMarshalWindowSource, nt_status::NtStatus> {
        assert_eq!(source.identity, SOURCE_ID);
        assert_eq!((target.lane_index, target.depth, target.owns_transaction, depth), (1, 0, true, 0));
        Ok(HostedProviderMarshalWindowSource { irq_export_resources: None })
    }
    unsafe fn drive_dispatch(&mut self, index: usize, token: HostedIrqArenaToken) -> Result<HostedIrqDispatchDrive, nt_status::NtStatus> {
        assert_eq!((index, token), (1, TARGET_DISPATCH));
        assert!(PUBLISHED.load(Ordering::SeqCst));
        assert_eq!(self.call_frames.as_slice(), &[HostedIrqCallFrame { source: SOURCE_ID, service: SOURCE_SERVICE, target: TARGET_ID, dispatch: TARGET_DISPATCH }]);
        assert_eq!(self.lanes[0].parked_services.as_slice(), &[SOURCE_SERVICE]);
        assert_eq!(self.lanes[0].lane.channel.ingress_route, Some(SOURCE_ROUTE));
        assert_eq!(self.lanes[0].lane.channel.reply_cap, SOURCE_REPLY);
        assert_eq!(self.lanes[1].lane.channel.ingress_route, Some(TARGET_ROUTE));
        assert_eq!(self.lanes[1].lane.channel.reply_cap, TARGET_REPLY);
        assert_eq!(DEPENDENCIES[0].in_flight, 2);
        let row = self.pending_imports.last().unwrap();
        assert_eq!((row.source.cursor.parent(), row.source.cursor.service(), row.source.route, row.source.reply),
            (SOURCE_DISPATCH, SOURCE_SERVICE, SOURCE_ROUTE, SOURCE_REPLY));
        assert_eq!((row.dispatch, row.frame), (Some(token), self.call_frames.last().copied()));
        assert!(row.prepared.is_some());
        DRIVEN.fetch_add(1, Ordering::SeqCst);
        if REFUSE_TRANSPORT.load(Ordering::SeqCst) { return Err(nt_status::NtStatus::DEVICE_BUSY); }
        if PARK.load(Ordering::SeqCst) {
            // The physical effect sink represents a worker that actually observed Busy.
            // Reuse the test's retained gate holder when supplied; otherwise hold it for
            // the initial service and release only after that service has parked.
            let physical_hold = match HOSTED_DMA_ALLOCATION_GATE.try_acquire(AllocationOwnerStamp {
                stack_page: 0x2000, source_line: 42,
            }) {
                Ok(hold) => Some(hold),
                Err(allocation_gate::AllocationGateError::Busy { .. }) => None,
                Err(error) => panic!("invalid fixture gate owner: {error:?}"),
            };
            let epoch = HOSTED_DMA_ALLOCATION_GATE.release_epoch();
            assert!(!HOSTED_DMA_ALLOCATION_GATE.release_observed_since(epoch));
            LEAF_EPOCH.store(epoch, Ordering::SeqCst);
            // Enter the exact leaf through native service admission after this physical
            // effect sink observed the published target dispatch token.
            let service = self.service_and_resume(index, token, TARGET_SERVICE)?;
            drop(physical_hold);
            match service {
                HostedIrqServiceDrive::Parked => Ok(HostedIrqDispatchDrive::Parked),
                HostedIrqServiceDrive::Message(_) => panic!("no gate release was observed"),
            }
        }
        else { ACKED.store(true, Ordering::SeqCst); Ok(HostedIrqDispatchDrive::Complete(service_result(STATUS_SUCCESS, Some(97)))) }
    }
    fn record_fault(&mut self, _: usize, _: HostedIrqArenaToken, _: HostedIrqFaultKind, _: u64, _: u64, _: u64, _: [u64;4]) { panic!("unexpected protocol fault") }
}

mod nt_io_manager { #[derive(Clone, Copy, Debug, Eq, PartialEq)] pub struct HostedDomainId(pub u64); }
#[derive(Clone, Copy, Debug, Eq, PartialEq)] struct HostedDomainIdentity { domain_id: nt_io_manager::HostedDomainId, cookie: u64 }
const SOURCE_DOMAIN: HostedDomainIdentity = HostedDomainIdentity { domain_id: nt_io_manager::HostedDomainId(SOURCE_ID.domain_id), cookie: SOURCE_ID.domain_cookie };
const TARGET_DOMAIN: HostedDomainIdentity = HostedDomainIdentity { domain_id: nt_io_manager::HostedDomainId(TARGET_ID.domain_id), cookie: TARGET_ID.domain_cookie };
fn lane_view_for_domain(instance: usize, domain: HostedDomainIdentity, generation: u64) -> Result<HostedIrqLaneView, nt_status::NtStatus> {
    match (instance, domain, generation) {
        (1, SOURCE_DOMAIN, 17) => Ok(SOURCE),
        (2, TARGET_DOMAIN, 29) if CHANGED_TARGET.load(Ordering::SeqCst) => Ok(HostedIrqLaneView { cnode: 151, ..TARGET }),
        (2, TARGET_DOMAIN, 29) => Ok(TARGET),
        _ => Err(nt_status::NtStatus::DEVICE_NOT_CONNECTED),
    }
}
mod spawn_hosts {
    use super::*;
    pub enum HostedIrqExchangeMessage { Token(HostedIrqArenaToken), Ready, Wall }
    pub(super) type PumpChannel = super::Channel;
    pub mod shared_ingress { pub mod owner { pub mod runtime {
        use crate::*;
        #[derive(Clone, Copy, Debug, Eq, PartialEq)] pub enum PhysicalDomain { Hosted(HostedDomainIdentity) }
        #[derive(Clone, Copy, Debug, Eq, PartialEq)] pub enum PhysicalSourceKind { Interrupt(HostedIrqLaneIdentity) }
        pub struct PhysicalSource { pub domain: PhysicalDomain, pub kind: PhysicalSourceKind, pub tcb: u64, pub pml4: u64 }
        pub fn current_reply(route: PeerRoute) -> Result<u64, ()> {
            match route { SOURCE_ROUTE => Ok(SOURCE_REPLY), TARGET_ROUTE => Ok(TARGET_REPLY), _ => Err(()) }
        }
        pub fn physical_source(route: PeerRoute) -> Result<PhysicalSource, ()> {
            let lane = match route { SOURCE_ROUTE => SOURCE, TARGET_ROUTE => TARGET, _ => return Err(()) };
            Ok(PhysicalSource { domain: PhysicalDomain::Hosted(lane.channel.physical_domain), kind: PhysicalSourceKind::Interrupt(lane.identity), tcb: lane.channel.tcb, pml4: lane.channel.pml4 })
        }
    } } }
}
const DEPENDENCY: HostedProviderDomainDependency = HostedProviderDomainDependency {
    present: true, retiring: false, in_flight: 0, dependent_instance: 1, provider_instance: 2,
    dependent_domain: SOURCE_DOMAIN, provider_domain: TARGET_DOMAIN,
    provider_publication_cookie: COOKIE, dependent_lane_generation: SOURCE_ID.lane_generation,
    provider_lane_generation: TARGET_ID.lane_generation, dependent_grant: SOURCE_GRANT, provider_grant: TARGET_GRANT,
};
static mut DEPENDENCIES: [HostedProviderDomainDependency; 1] = [DEPENDENCY];
unsafe fn hosted_provider_domain_dependencies_mut() -> &'static mut [HostedProviderDomainDependency] {
    &mut *core::ptr::addr_of_mut!(DEPENDENCIES)
}
fn hosted_provider_domain_dependency_is_live(row: HostedProviderDomainDependency) -> bool {
    row.present && !row.retiring && row.provider_domain == TARGET_DOMAIN && row.dependent_domain == SOURCE_DOMAIN
}
// Isolate the accepted authority boundary, retaining the actual generation-keyed dependency lease.
unsafe fn provider_import_authority(source: HostedIrqLaneView, command: HostedIrqServiceCommand, dpc: bool)
    -> Result<(HostedProviderDomainDependency, HostedIrqLaneView, HostedProviderDependencyDispatchLease), nt_status::NtStatus> {
    assert_eq!((source.identity, source.channel.ingress_route, source.channel.reply_cap), (SOURCE_ID, Some(SOURCE_ROUTE), SOURCE_REPLY));
    assert_eq!(command, COMMAND); assert!(dpc);
    let lease = acquire_hosted_provider_dependency_dispatch_lease(2, 1, COOKIE).unwrap();
    Ok((DEPENDENCY, TARGET, lease))
}
#[derive(Clone, Copy)] struct HostedProviderSingleton { instance: usize, owner_domain: HostedDomainIdentity, image_len: usize, run_va: u64 }
// Accepted preparation supplies a selected tail and second real dependency lease.
// The actual tail finish logic has its own fixture, so this sink only counts effects.
struct Guard(u64);
impl retained_dispatch_context::RetainedContextBinding for Guard {
    type Suspended = u64;
    type Error = nt_status::NtStatus;
    fn suspend(self) -> Result<u64, (nt_status::NtStatus, Self)> {
        if REFUSE_SUSPEND.load(Ordering::SeqCst) { return Err((nt_status::NtStatus::DEVICE_BUSY, self)); }
        SUSPENSIONS.fetch_add(1, Ordering::SeqCst); Ok(self.0)
    }
    fn resume(bank: u64) -> Result<Self, (nt_status::NtStatus, u64)> { REBINDS.fetch_add(1, Ordering::SeqCst); Ok(Self(bank)) }
}
impl Guard {
    unsafe fn fence(self) -> u64 { FENCED.fetch_add(1, Ordering::SeqCst); self.0 }
    fn projection_binding(&self, bank: u64) -> Result<HostedDeviceBinding, nt_status::NtStatus> {
        assert_eq!(self.0, bank); Ok(BINDING)
    }
}
type DeviceDispatchContextOwner = retained_dispatch_context::RetainedContextOwner<Guard>;
struct ResourceContexts { _target: Option<Guard>, _source: Option<Guard> }
struct Tail { singleton: HostedProviderSingleton, dependent_binding: Option<HostedDeviceBinding>, args: [u64; HOSTED_IRQ_ARENA_ARGUMENT_CAP], _device_dispatch_context: ResourceContexts, _lease: HostedProviderDependencyDispatchLease }
impl Tail {
    unsafe fn finish(self, result: Result<u64,i32>) -> u64 {
        TAIL_FINISH.fetch_add(1, Ordering::SeqCst);
        assert!(ACKED.load(Ordering::SeqCst));
        assert_eq!(DEPENDENCIES[0].in_flight, 2);
        result.unwrap_or(0)
    }
}
struct PreparedProviderExport { tail: Tail, reentrant: Option<()> }
impl PreparedProviderExport {
    unsafe fn before_entry(&self) { assert!(!PUBLISHED.load(Ordering::SeqCst)); }
    unsafe fn refuse_before_dispatch(self, _: i32) -> u64 {
        assert!(!PUBLISHED.load(Ordering::SeqCst));
        ABORTS.fetch_add(1, Ordering::SeqCst); 0
    }
}
enum ProviderExportService { Replied(u64), Fenced }
unsafe fn prepare_hosted_provider_export(channel: &Channel, rva: u64, cookie: u64, _: u64,
    arguments: [u64; HOSTED_IRQ_ARENA_ARGUMENT_CAP], window: HostedProviderMarshalWindowSource,
    worker_lane: bool, force_worker: bool) -> Result<PreparedProviderExport, ProviderExportService> {
    assert_eq!((channel.ingress_route, channel.reply_cap, rva, cookie), (Some(SOURCE_ROUTE), SOURCE_REPLY, RVA, COOKIE));
    assert!(!worker_lane && !force_worker);
    assert_eq!(OWNERS.load(Ordering::SeqCst), 1);
    let bank = window.irq_export_resources.expect("exact IRQ export resource identity");
    assert_eq!((bank.source_instance, bank.source_identity, bank.source_shared), (SOURCE.projection_instance, SOURCE_ID, SOURCE.shared_va));
    assert_eq!((bank.target_instance, bank.target_identity, bank.target_shared, bank.target_cnode), (TARGET.projection_instance, TARGET_ID, TARGET.shared_va, TARGET.cnode));
    assert_eq!(bank.binding, Some(BINDING));
    assert!(bank.target_bank.is_owned());
    PREPARES.fetch_add(1, Ordering::SeqCst);
    if REFUSE_PREPARE.load(Ordering::SeqCst) { return Err(ProviderExportService::Fenced); }
    let lease = acquire_hosted_provider_dependency_dispatch_lease(2, 1, COOKIE).unwrap();
    Ok(PreparedProviderExport { tail: Tail { singleton: HostedProviderSingleton { instance: 2, owner_domain: TARGET_DOMAIN, image_len: 0x1000, run_va: 0x1000 }, dependent_binding: Some(BINDING), args: arguments,
        _device_dispatch_context: ResourceContexts { _source: Some(Guard(SOURCE.shared_va)), _target: Some(Guard(TARGET.shared_va)) }, _lease: lease }, reentrant: None })
}
// Observe actual session insertion at the publication boundary.
#[derive(Default)] struct PendingImports(Vec<PendingIrqProviderImport>);
impl PendingImports {
    fn push(&mut self, row: PendingIrqProviderImport) {
        self.0.push(row); OWNERS.fetch_add(1, Ordering::SeqCst);
    }
    fn pop(&mut self) -> Option<PendingIrqProviderImport> {
        let row = self.0.pop(); if row.is_some() { OWNERS.fetch_sub(1, Ordering::SeqCst); } row
    }
}
impl std::ops::Deref for PendingImports { type Target = Vec<PendingIrqProviderImport>; fn deref(&self) -> &Self::Target { &self.0 } }
impl std::ops::DerefMut for PendingImports { fn deref_mut(&mut self) -> &mut Self::Target { &mut self.0 } }
impl<'a> IntoIterator for &'a mut PendingImports {
    type Item = &'a mut PendingIrqProviderImport;
    type IntoIter = std::slice::IterMut<'a, PendingIrqProviderImport>;
    fn into_iter(self) -> Self::IntoIter { self.0.iter_mut() }
}

fn leaf_command() -> HostedIrqServiceCommand {
    let mut command = LEAF_COMMAND;
    command.arguments[3] = LEAF_EPOCH.load(Ordering::SeqCst);
    command
}
struct ClassAck { lane: HostedIrqLaneIdentity, token: HostedIrqArenaToken }
enum ClassServiceOutcome { Completed(HostedIrqArenaResult), NoEffectBusy }
mod hosted_driver_event_reference {
    use super::*;
    pub fn observe_lane_acknowledgement(_: HostedIrqLaneIdentity, _: HostedIrqArenaToken, _: bool) { panic!("not deferred dereference") }
}
enum HostedIrqLaneState { Quarantined }
struct LaneRecord { identity: HostedIrqLaneIdentity, state: HostedIrqLaneState }
fn hosted_irq_lanes_mut() -> &'static mut [LaneRecord] { panic!("unexpected invalid lane") }
fn trace_hosted_irq_service_failure(_: HostedIrqLaneView, _: HostedIrqServiceCommand, _: i32) { panic!("unexpected fatal result") }
impl Session {
    fn bind_projected_irp_service(&mut self, _: HostedIrqServiceCursor, _: usize, _: HostedIrqServiceCommand) -> HostedIrqArenaResult { panic!("unexpected projected IRP") }
    fn projected_irp_graph_control_service(&mut self, _: HostedIrqServiceCursor, _: usize, _: HostedIrqServiceCommand) -> HostedIrqArenaResult { panic!("unexpected graph") }
    fn class_callback_service(&mut self, _: usize, _: HostedIrqArenaToken, _: HostedIrqServiceCommand) -> ClassServiceOutcome { panic!("unexpected class service") }
    fn execute_service(&mut self, _: usize, _: HostedIrqArenaToken, _: HostedIrqServiceCommand) -> HostedIrqArenaResult { panic!("unexpected service replay") }
    fn retire_class_ack(&mut self, _: usize, _: HostedIrqLaneView) -> Result<(), nt_status::NtStatus> { panic!("unexpected class acknowledgement") }
    fn quarantine_class_ack(&mut self, _: usize) { panic!("unexpected class quarantine") }
    unsafe fn exchange(&mut self, index: usize, token: HostedIrqArenaToken) -> Result<spawn_hosts::HostedIrqExchangeMessage, nt_status::NtStatus> {
        use spawn_hosts::HostedIrqExchangeMessage::Token;
        match (index, token) {
            (1, TARGET_SERVICE) => {
                assert_eq!(LEAF_TERMINALS.load(Ordering::SeqCst), 1);
                Ok(Token(TARGET_DISPATCH))
            }
            (0, SOURCE_SERVICE) => {
                assert_eq!(SOURCE_TERMINALS.load(Ordering::SeqCst), 1);
                assert_eq!(DEPENDENCIES[0].in_flight, 1);
                SOURCE_ACK.store(true, Ordering::SeqCst);
                Ok(Token(SOURCE_DISPATCH))
            }
            _ => panic!("unexpected physical exchange or replay"),
        }
    }
}
unsafe fn hosted_provider_domain_dependencies() -> Option<&'static [HostedProviderDomainDependency]> {
    Some(&*core::ptr::addr_of!(DEPENDENCIES))
}

const HOSTED_INTERFACE_TYPE_PCIBUS: u32 = 5;
#[derive(Clone, Copy, Debug, Eq, PartialEq)] struct DeviceId(u64);
impl DeviceId { fn raw(self) -> u64 { self.0 } }
#[derive(Clone, Copy, Debug, Eq, PartialEq)] struct PdoRegistration { domain: HostedDomainIdentity, address: u64, id: DeviceId }
impl PdoRegistration {
    fn domain(self) -> HostedDomainIdentity { self.domain }
    fn address(self) -> u64 { self.address }
    fn device_id(self) -> DeviceId { self.id }
}
const PDO_REGISTRATION: PdoRegistration = PdoRegistration { domain: TARGET_DOMAIN, address: 0x7000, id: DeviceId(181) };
#[derive(Clone, Copy)] struct DmaLease { adapter_address: Option<u64>, consumer_domain: HostedDomainIdentity, owner: u64, pdo_registration: PdoRegistration, pdo_generation: u64, grant: Option<(u64,u64,u64)> }
const GRANT: (u64,u64,u64) = (0x8000, 0x2000, 0x9000);
const DMA_LEASE: DmaLease = DmaLease { adapter_address: Some(0x3000), consumer_domain: TARGET_DOMAIN, owner: 187, pdo_registration: PDO_REGISTRATION, pdo_generation: 191, grant: Some(GRANT) };
static mut HOSTED_DMA_ADAPTER_LEASES: Option<Vec<DmaLease>> = None;
fn hosted_dma_owner(binding: HostedDeviceBinding) -> u64 { binding.device_id }
fn hosted_dma_owner_is_quarantined(_: u64) -> bool { false }
struct IoManager;
fn io_manager_mut() -> IoManager { IoManager }
impl IoManager {
    fn hosted_device_pointer_registration(&self, domain: HostedDomainIdentity, address: u64) -> Option<PdoRegistration> {
        (domain == PDO_REGISTRATION.domain && address == PDO_REGISTRATION.address).then_some(PDO_REGISTRATION)
    }
}
fn hosted_dma_pdo_generation_is_live(id: u64, generation: u64) -> bool { (id, generation) == (181, 191) }
static BINDINGS: [HostedDeviceBinding; 2] = [BINDING, TARGET_BINDING];
fn hosted_device_bindings() -> Option<&'static [HostedDeviceBinding]> { Some(&BINDINGS) }
struct ResourceState { pnp_context_lease: Option<u64>, interface_type: u32, bus_number: u32, address: u32, dma_frame_base: u64, dma_pages: u64, dma_broker_va: u64 }
fn hosted_device_resource_state_by_device_id(id: u64) -> Option<ResourceState> {
    (id == TARGET_BINDING.device_id).then_some(ResourceState { pnp_context_lease: Some(193), interface_type: HOSTED_INTERFACE_TYPE_PCIBUS, bus_number: 0, address: 0, dma_frame_base: 0xa000, dma_pages: 2, dma_broker_va: 0xb000 })
}
fn hosted_resource_binding_by_device_id(id: u64) -> Option<HostedDeviceBinding> { BINDINGS.iter().copied().find(|binding| binding.device_id == id) }
mod hosted_pnp_context {
    use super::*;
    pub struct Window { pub dma_va: u64, pub dma_len: u64, pub dma_logical: u64, pub dma_frame_base: u64, pub dma_pages: u64, pub dma_seed_va: u64 }
    impl Window { pub fn dma_grant_valid(&self) -> bool { true } }
    pub fn hosted_pnp_pci_window_by_lease(lease: u64, bus: u8, dev: u8, func: u8) -> Result<((), Window), nt_status::NtStatus> {
        assert_eq!((lease, bus, dev, func), (193, 0, 0, 0));
        Ok(((), Window { dma_va: GRANT.0, dma_len: GRANT.1, dma_logical: GRANT.2, dma_frame_base: 0xa000, dma_pages: 2, dma_seed_va: 0xb000 }))
    }
}

// The root activation table and quarantine/retention stores are isolated sinks.
// The classifier that transfers the real captured import owner is extracted above.
type HostedIrqRootSession = Session;
#[derive(Clone, Copy, Debug, Eq, PartialEq)] struct DpcOwner(u64);
#[derive(Clone, Copy, Debug, Eq, PartialEq)] struct DpcIdentity { owner: DpcOwner }
#[derive(Clone, Copy, Debug, Eq, PartialEq)] struct HostedDpcActivation { identity: DpcIdentity, sequence: u64 }
const ACTIVATION: HostedDpcActivation = HostedDpcActivation { identity: DpcIdentity { owner: DpcOwner(167) }, sequence: 173 };
#[derive(Debug, Eq, PartialEq)] enum HostedDpcRootDispatchOutcome { Completed, DeferredBusy, Parked }
struct DpcTable;
fn hosted_dpcs_mut() -> DpcTable { DpcTable }
fn hosted_dpc_activation_owned(activation: HostedDpcActivation) -> bool { DpcTable.owns_activation(activation) }
impl DpcTable { fn owns_activation(&self, activation: HostedDpcActivation) -> bool { activation == ACTIVATION } }
fn lane_view_for_dpc_owner(owner: DpcOwner) -> Result<HostedIrqLaneView, nt_status::NtStatus> {
    if owner == ACTIVATION.identity.owner { Ok(SOURCE) } else { Err(nt_status::NtStatus::DEVICE_NOT_CONNECTED) }
}
type ClassServicePhysicalOwner = u64;
struct HostedIrqServiceContinuation<W>(W);
struct Ready<W>(HostedIrqServiceContinuation<W>);
impl<W> HostedIrqServiceContinuation<W> {
    fn try_resume(self, _: HostedIrqServiceCursor, _: HostedIrqServiceCommand, _: W) -> Result<Ready<W>, Self> { panic!("not a class permit") }
    fn retain_no_effect(_: HostedIrqServiceCursor, _: HostedIrqServiceCommand, _: W) -> Option<Self> { panic!("not class service") }
}
impl<W> Ready<W> { fn defer_no_effect(self) -> HostedIrqServiceContinuation<W> { self.0 } }
struct RetainedClassDpcSession { session: Session, activation: HostedDpcActivation, dispatch: HostedIrqArenaToken, continuation: HostedIrqServiceContinuation<ClassServicePhysicalOwner> }
struct ActiveDmaGateDpc { session: Session, activation: HostedDpcActivation, dispatch: HostedIrqArenaToken, due_100ns: u64, retry_notified: bool }
static mut RETAINED_CLASS_DPCS: Vec<RetainedClassDpcSession> = Vec::new();
static mut ACTIVE_DMA_GATE_DPCS: Vec<ActiveDmaGateDpc> = Vec::new();
static mut QUARANTINED: Vec<(Session, HostedDpcActivation)> = Vec::new();
fn reserve_retained_class_dpc() -> bool { panic!("not class service") }
fn reserve_active_dma_gate_dpc() -> bool { true }
fn class_service_physical_owner(_: &HostedIrqServiceStep, _: HostedDpcActivation) -> Option<ClassServicePhysicalOwner> { panic!("not class service") }
fn trace_retained_class_dpc(_: u64, _: HostedDpcActivation, _: &HostedIrqServiceStep) { panic!("not class service") }
fn trace_hosted_dpc_owner_failure_stage(_: DpcOwner, _: &[u8], _: nt_status::NtStatus) {}
unsafe fn retain_quarantined_session(session: Session, activation: Option<HostedDpcActivation>) { QUARANTINED.push((session, activation.unwrap())); }
unsafe fn finish_dpc_dispatch(_: Session, _: HostedDpcActivation, _: Result<HostedIrqArenaResult, nt_status::NtStatus>) -> Result<HostedDpcRootDispatchOutcome, nt_status::NtStatus> { panic!("parked DPC cannot finish") }
const HOSTED_IRQ_RETRY_INTERVAL_100NS: u64 = 10;
fn monotonic_time_100ns() -> u64 { 100 }

"#;

const CASES: &str = r#"
unsafe fn setup(park: bool) -> (Session, HostedIrqServiceStep) {
    ACTIVE_DMA_GATE_DPCS.clear(); QUARANTINED.clear();
    DEPENDENCIES[0] = DEPENDENCY;
    HOSTED_DMA_ADAPTER_LEASES = Some(vec![DMA_LEASE]);
    PUBLISHED.store(false, Ordering::SeqCst); ACKED.store(false, Ordering::SeqCst);
    FINISHED.store(0, Ordering::SeqCst); DRIVEN.store(0, Ordering::SeqCst);
    OWNERS.store(0, Ordering::SeqCst); ABORTS.store(0, Ordering::SeqCst); TAIL_FINISH.store(0, Ordering::SeqCst);
    SUSPENSIONS.store(0, Ordering::SeqCst); SOURCE_ACK.store(false, Ordering::SeqCst);
    REBINDS.store(0, Ordering::SeqCst); PREPARES.store(0, Ordering::SeqCst);
    SOURCE_TERMINALS.store(0, Ordering::SeqCst); LEAF_TERMINALS.store(0, Ordering::SeqCst);
    ROOT_ACK.store(false, Ordering::SeqCst); HOSTED_DMA_GATE_WAIT_SERVICE_COMPLETED.store(0, Ordering::SeqCst);
    REFUSE_PREPARE.store(false, Ordering::SeqCst); REFUSE_PUBLISH.store(false, Ordering::SeqCst);
    REFUSE_FINISH.store(false, Ordering::SeqCst); REFUSE_TRANSPORT.store(false, Ordering::SeqCst);
    CHANGED_TARGET.store(false, Ordering::SeqCst); CHANGED_SOURCE.store(false, Ordering::SeqCst);
    FOREIGN_DISPATCH_KIND.store(false, Ordering::SeqCst);
    REFUSE_SUSPEND.store(false, Ordering::SeqCst); FENCED.store(0, Ordering::SeqCst);
    PARK.store(park, Ordering::SeqCst);
    let cursor = HostedIrqServiceCursor::new(SOURCE_ID, SOURCE_TX, SOURCE_DISPATCH, SOURCE_SERVICE).unwrap();
    (Session { class_acks: vec![], lanes: vec![HostedIrqActiveLane { lane: SOURCE, transaction: SOURCE_TX, owns_transaction: false, bank: None, parked_services: vec![SOURCE_SERVICE] }], call_frames: Vec::new(), pending_imports: PendingImports::default(), dma_gate_wait: None, deferred_class_step: None, wall: None, dpc_grant: Some((SOURCE_ID, SOURCE_GRANT)), dpc_resource: Some(109) },
     HostedIrqServiceStep { lane_index: 0, cursor, route: SOURCE_ROUTE, reply: SOURCE_REPLY, command: COMMAND })
}
#[test]
fn synchronous_import_retires_only_after_source_acknowledgement() {
    unsafe {
        let (mut session, step) = setup(false);
        let result = match session.provider_import_service(step.clone()).unwrap() {
            IrqProviderImportProgress::Entered(result) => result,
            IrqProviderImportProgress::Completed(_) | IrqProviderImportProgress::Parked => panic!("unexpected park"),
        };
        assert_eq!(result, service_result(STATUS_SUCCESS, Some(97)));
        assert!(session.call_frames.is_empty());
        assert_eq!(session.lanes.len(), 1);
        assert_eq!(FINISHED.load(Ordering::SeqCst), 1);
        assert_eq!(DRIVEN.load(Ordering::SeqCst), 1);
        assert_eq!(TAIL_FINISH.load(Ordering::SeqCst), 1);
        assert_eq!(DEPENDENCIES[0].in_flight, 1);
        assert!(session.acknowledge_provider_import(&step, SOURCE, result).is_err());
        SOURCE_ACK.store(true, Ordering::SeqCst);
        let mut stale = step.clone(); stale.reply += 1;
        assert!(session.acknowledge_provider_import(&stale, SOURCE, result).is_err());
        assert!(session.acknowledge_provider_import(&step, SOURCE, service_result(STATUS_SUCCESS, Some(99))).is_err());
        assert_eq!(DEPENDENCIES[0].in_flight, 1);
        session.acknowledge_provider_import(&step, SOURCE, result).unwrap();
        assert!(session.pending_imports.is_empty());
        assert_eq!(DEPENDENCIES[0].in_flight, 0);
    }
}
#[test]
fn parked_child_must_keep_provider_dependency_owned() {
    unsafe {
        let (mut session, step) = setup(true);
        assert!(matches!(session.provider_import_service(step.clone()), Ok(IrqProviderImportProgress::Parked)));
        assert_eq!(session.call_frames.as_slice(), &[HostedIrqCallFrame { source: SOURCE_ID, service: SOURCE_SERVICE, target: TARGET_ID, dispatch: TARGET_DISPATCH }]);
        assert_eq!(session.lanes.len(), 2);
        assert_eq!(session.lanes[0].parked_services.as_slice(), &[step.cursor.service()]);
        assert_eq!(session.lanes[0].lane.channel.ingress_route, Some(step.route));
        assert_eq!(session.lanes[0].lane.channel.reply_cap, step.reply);
        assert_eq!(session.lanes[1].transaction, TARGET_TX);
        assert!(PUBLISHED.load(Ordering::SeqCst));
        assert!(!ACKED.load(Ordering::SeqCst));
        assert_eq!(FINISHED.load(Ordering::SeqCst), 0);
        assert_eq!(DRIVEN.load(Ordering::SeqCst), 1);
        let row = session.pending_imports.last().unwrap();
        assert_eq!(row.source.cursor, step.cursor);
        assert_eq!((row.source.route, row.source.reply), (step.route, step.reply));
        assert_eq!(row.dispatch, Some(TARGET_DISPATCH));
        assert!(row.prepared.is_some() && row.terminal.is_none());
        assert!(row.contexts.as_ref().unwrap().target.as_ref().unwrap().active_ref().is_none());
        assert!(row.contexts.as_ref().unwrap().source.as_ref().unwrap().active_ref().is_none());
        assert_eq!(TAIL_FINISH.load(Ordering::SeqCst), 0);
        assert_eq!(ABORTS.load(Ordering::SeqCst), 0);
        assert_eq!(SUSPENSIONS.load(Ordering::SeqCst), 2);
        assert_eq!(DEPENDENCIES[0].in_flight, 2);
    }
}
#[test]
fn fenced_prepare_retains_target_and_authority_before_publication() {
    unsafe {
        let (mut session, step) = setup(false);
        REFUSE_PREPARE.store(true, Ordering::SeqCst);
        assert!(session.provider_import_service(step.clone()).is_err());
        let row = session.pending_imports.last().unwrap();
        assert_eq!(row.source.cursor, step.cursor);
        assert!(row.prepared.is_none() && row.dispatch.is_none());
        assert_eq!(session.lanes.len(), 2);
        assert_eq!(DEPENDENCIES[0].in_flight, 1);
        assert_eq!(FINISHED.load(Ordering::SeqCst), 0);
    }
}
#[test]
fn unpublished_refusal_aborts_once_and_refused_target_finish_keeps_authority() {
    unsafe {
        for refuse_finish in [false, true] {
            let (mut session, step) = setup(false);
            REFUSE_PUBLISH.store(true, Ordering::SeqCst);
            REFUSE_FINISH.store(refuse_finish, Ordering::SeqCst);
            let result = session.provider_import_service(step);
            assert_eq!(result.is_err(), refuse_finish);
            assert_eq!(ABORTS.load(Ordering::SeqCst), 1);
            assert_eq!(DRIVEN.load(Ordering::SeqCst), 0);
            assert_eq!(session.pending_imports.len(), usize::from(refuse_finish));
            assert_eq!(DEPENDENCIES[0].in_flight, u64::from(refuse_finish));
            assert!(!PUBLISHED.load(Ordering::SeqCst));
        }
    }
}
#[test]
fn stale_source_or_target_after_child_ack_does_not_copyout() {
    unsafe {
        for changed_target in [false, true] {
            let (mut session, step) = setup(false);
            CHANGED_SOURCE.store(!changed_target, Ordering::SeqCst);
            CHANGED_TARGET.store(changed_target, Ordering::SeqCst);
            assert!(session.provider_import_service(step).is_err());
            assert!(ACKED.load(Ordering::SeqCst));
            assert_eq!(TAIL_FINISH.load(Ordering::SeqCst), 0);
            assert_eq!(DEPENDENCIES[0].in_flight, 2);
            assert!(session.pending_imports.last().unwrap().prepared.is_some());
        }
    }
}
#[test]
fn refused_suspension_fences_both_ambient_selectors_without_retiring_import() {
    unsafe {
        let (mut session, step) = setup(true);
        REFUSE_SUSPEND.store(true, Ordering::SeqCst);
        assert!(session.provider_import_service(step).is_err());
        let row = session.pending_imports.last().unwrap();
        assert!(row.contexts.as_ref().unwrap().fenced);
        assert!(row.prepared.is_some());
        assert_eq!(FENCED.load(Ordering::SeqCst), 2);
        assert_eq!(DEPENDENCIES[0].in_flight, 2);
    }
}
#[test]
fn uncertain_exchange_is_not_a_no_entry_cleanup() {
    unsafe {
        let (mut session, step) = setup(false);
        REFUSE_TRANSPORT.store(true, Ordering::SeqCst);
        assert!(session.provider_import_service(step).is_err());
        assert_eq!(session.pending_imports.last().unwrap().dispatch, Some(TARGET_DISPATCH));
        assert_eq!(ABORTS.load(Ordering::SeqCst), 0);
        assert_eq!(TAIL_FINISH.load(Ordering::SeqCst), 0);
        assert_eq!(DEPENDENCIES[0].in_flight, 2);
    }
}
#[test]
fn entered_distinct_import_dma_leaf_must_retain_the_original_dpc_activation() {
    unsafe {
        let (mut session, step) = setup(true);
        assert!(matches!(session.provider_import_service(step.clone()), Ok(IrqProviderImportProgress::Parked)));
        let row = session.pending_imports.last().unwrap();
        assert_eq!(row.source.cursor, step.cursor);
        assert_eq!(row.dispatch, Some(TARGET_DISPATCH));
        assert!(row.prepared.is_some());
        let leaf = session.dma_gate_wait.as_ref().unwrap();
        assert_eq!((leaf.cursor.parent(), leaf.cursor.service(), leaf.route, leaf.reply),
            (TARGET_DISPATCH, TARGET_SERVICE, TARGET_ROUTE, TARGET_REPLY));
        assert_eq!(session.lanes[1].parked_services.as_slice(), &[TARGET_SERVICE]);
        assert_eq!(DEPENDENCIES[0].in_flight, 2);
        let outcome = settle_dpc_dispatch(session, ACTIVATION, SOURCE_DISPATCH, Ok(HostedIrqDispatchDrive::Parked), None);
        assert_eq!(outcome, Ok(HostedDpcRootDispatchOutcome::Parked), "owned import and exact leaf must remain retryable under the original activation");
        assert!(QUARANTINED.is_empty());
        assert_eq!(ACTIVE_DMA_GATE_DPCS.len(), 1);
        let retained = &ACTIVE_DMA_GATE_DPCS[0];
        assert_eq!(retained.due_100ns, 110);
        assert!(!retained.retry_notified);
        assert_eq!((retained.activation, retained.dispatch, retained.due_100ns), (ACTIVATION, SOURCE_DISPATCH, 110));
        assert_eq!(retained.session.pending_imports.last().unwrap().dispatch, Some(TARGET_DISPATCH));
        assert_eq!(DEPENDENCIES[0].in_flight, 2);
    }
}
#[test]
fn changed_leaf_reply_must_quarantine_without_releasing_entered_import() {
    unsafe {
        let (mut session, step) = setup(true);
        assert!(matches!(session.provider_import_service(step), Ok(IrqProviderImportProgress::Parked)));
        session.dma_gate_wait.as_mut().unwrap().reply += 1;
        assert!(settle_dpc_dispatch(session, ACTIVATION, SOURCE_DISPATCH, Ok(HostedIrqDispatchDrive::Parked), None).is_err());
        assert!(ACTIVE_DMA_GATE_DPCS.is_empty());
        assert_eq!(QUARANTINED.len(), 1);
        assert_eq!(DEPENDENCIES[0].in_flight, 2);
    }
}

#[test]
fn retained_import_reparks_while_gate_held_then_unwinds_source_once() {
    unsafe {
        let (mut session, step) = setup(true);
        let hold = HOSTED_DMA_ALLOCATION_GATE.try_acquire(AllocationOwnerStamp { stack_page: 0x1000, source_line: 41 }).unwrap();
        assert!(matches!(session.provider_import_service(step), Ok(IrqProviderImportProgress::Parked)));
        assert_eq!(settle_dpc_dispatch(session, ACTIVATION, SOURCE_DISPATCH, Ok(HostedIrqDispatchDrive::Parked), None), Ok(HostedDpcRootDispatchOutcome::Parked));
        let mut retained = ACTIVE_DMA_GATE_DPCS.pop().unwrap();
        assert!(matches!(retained.session.resume_parked_service(retained.dispatch), Ok(HostedIrqDispatchDrive::Parked)));
        assert_eq!(retained.session.dma_gate_wait.as_ref().unwrap().cursor.service(), TARGET_SERVICE);
        assert_eq!(LEAF_TERMINALS.load(Ordering::SeqCst), 0);
        assert_eq!(SOURCE_TERMINALS.load(Ordering::SeqCst), 0);
        assert_eq!(TAIL_FINISH.load(Ordering::SeqCst), 0);
        assert_eq!(REBINDS.load(Ordering::SeqCst), 2);
        assert_eq!(SUSPENSIONS.load(Ordering::SeqCst), 4);
        assert_eq!(DEPENDENCIES[0].in_flight, 2);
        drop(hold);
        assert!(matches!(retained.session.resume_parked_service(retained.dispatch), Ok(HostedIrqDispatchDrive::Complete(_))));
        assert_eq!(LEAF_TERMINALS.load(Ordering::SeqCst), 1);
        assert_eq!(HOSTED_DMA_GATE_WAIT_SERVICE_COMPLETED.load(Ordering::SeqCst), 1);
        assert_eq!(SOURCE_TERMINALS.load(Ordering::SeqCst), 1);
        assert_eq!(TAIL_FINISH.load(Ordering::SeqCst), 1);
        assert_eq!(PREPARES.load(Ordering::SeqCst), 1);
        assert_eq!(DRIVEN.load(Ordering::SeqCst), 1);
        assert_eq!(FINISHED.load(Ordering::SeqCst), 1);
        assert!(ROOT_ACK.load(Ordering::SeqCst));
        assert!(retained.session.pending_imports.is_empty());
        assert!(retained.session.call_frames.is_empty());
        assert!(retained.session.dma_gate_wait.is_none());
        assert_eq!(retained.session.lanes.len(), 1);
        assert_eq!(DEPENDENCIES[0].in_flight, 0);
    }
}
#[test]
fn changed_target_adapter_or_private_bank_refuses_nested_leaf_before_rebind() {
    unsafe {
        for changed_bank in [false, true] {
            let (mut session, step) = setup(true);
            assert!(matches!(session.provider_import_service(step), Ok(IrqProviderImportProgress::Parked)));
            if changed_bank { CHANGED_TARGET.store(true, Ordering::SeqCst); }
            else { HOSTED_DMA_ADAPTER_LEASES.as_mut().unwrap()[0].consumer_domain = SOURCE_DOMAIN; }
            assert!(session.resume_parked_service(SOURCE_DISPATCH).is_err());
            assert_eq!(REBINDS.load(Ordering::SeqCst), 0);
            assert_eq!(TAIL_FINISH.load(Ordering::SeqCst), 0);
            assert_eq!(DEPENDENCIES[0].in_flight, 2);
        }
    }
}

#[test]
fn retained_irq_session_excludes_child_lane_generation_from_retirement() {
    unsafe {
        let (mut session, step) = setup(true);
        assert!(matches!(session.provider_import_service(step), Ok(IrqProviderImportProgress::Parked)));
        let parked = ParkedIrq { session };
        assert!(parked.references_lane(SOURCE_ID));
        assert!(parked.references_lane(TARGET_ID));
        assert!(!parked.references_lane(HostedIrqLaneIdentity { lane_generation: TARGET_ID.lane_generation + 1, ..TARGET_ID }));
    }
}

#[test]
fn provider_callback_kind_cannot_retain_a_nested_dma_gate_leaf() {
    unsafe {
        let (mut session, step) = setup(true);
        assert!(matches!(session.provider_import_service(step), Ok(IrqProviderImportProgress::Parked)));
        FOREIGN_DISPATCH_KIND.store(true, Ordering::SeqCst);
        assert!(settle_dpc_dispatch(session, ACTIVATION, SOURCE_DISPATCH,
            Ok(HostedIrqDispatchDrive::Parked), None).is_err());
        assert!(ACTIVE_DMA_GATE_DPCS.is_empty());
        assert_eq!(QUARANTINED.len(), 1);
        assert_eq!(DEPENDENCIES[0].in_flight, 2);
    }
}

"#;
