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
    let mut fixture = format!("mod retained_dispatch_context {{\n{contexts}\n}}\n{SUPPORT}");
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
    fixture.push_str(block(IRQ, "unsafe fn settle_dpc_dispatch("));
    fixture.push_str("\nimpl Session {\n");
    for marker in [
        "fn lane(&self, lane_index:",
        "fn has_dpc_dispatch_grant(",
        "fn parked_root_step_matches(",
        "unsafe fn provider_import_frame_owned(",
        "fn push_call_frame(",
        "fn pop_call_frame(",
        "fn active_lane_index(",
        "unsafe fn prepare_target_lane(",
        "unsafe fn finish_target_lane(",
        "unsafe fn provider_dispatch_command(",
        "unsafe fn provider_import_resource_binding(",
        "unsafe fn provider_import_service(",
        "unsafe fn finish_unpublished_import(",
        "unsafe fn enter_target_bank(",
        "unsafe fn return_target_bank(",
        "fn suspend_provider_import(",
        "unsafe fn import_live_lane(",
        "unsafe fn provider_import_terminal_owned(",
        "unsafe fn finish_provider_import(",
        "unsafe fn acknowledge_provider_import(",
    ] {
        fixture.push_str(block(IRQ, marker)); fixture.push('\n');
    }
    fixture.push_str("}\n");
    fixture.push_str(CASES);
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
static REFUSE_SUSPEND: AtomicBool = AtomicBool::new(false);
static FENCED: AtomicU64 = AtomicU64::new(0);
static PREPARES: AtomicU64 = AtomicU64::new(0);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HostedIrqDispatchKind { ProviderCallback, ProviderImport, DeferredProcedure, InterruptService }
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HostedIrqDispatchCommand {
    kind: HostedIrqDispatchKind, work_id: u64, routine: u64, object: u64, context: u64,
    entry_irql: u8, synchronize_irql: u8, grant: HostedIrqGrantIdentity, argument_count: u8,
    arguments: [u64; HOSTED_IRQ_ARENA_ARGUMENT_CAP],
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HostedIrqServiceKind { ProviderImport, ClassServiceRequest, BindProjectedIrp, ProjectedIrpGraphControl, DeferredDereference }
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HostedIrqServiceCommand {
    kind: HostedIrqServiceKind, grant: HostedIrqGrantIdentity, service_id: u64,
    authority_cookie: u64, target_domain_id: u64, target_domain_cookie: u64,
    argument_count: u8,
    arguments: [u64; HOSTED_IRQ_ARENA_ARGUMENT_CAP],
}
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
fn hosted_dpc_binding_for_resource(resource: u64, instance: usize) -> Option<HostedDeviceBinding> {
    assert_eq!((resource, instance), (109, SOURCE.projection_instance)); Some(BINDING)
}
static mut BANK: Vec<(Option<HostedDeviceBinding>, u64, u64)> = Vec::new();
static REFUSE_BANK: AtomicBool = AtomicBool::new(false);
unsafe fn project_device_into_irq_lane(device: Option<HostedDeviceBinding>, shared: u64, cnode: u64) -> Result<(), nt_status::NtStatus> {
    BANK.push((device, shared, cnode));
    if REFUSE_BANK.load(Ordering::SeqCst) { Err(nt_status::NtStatus::DEVICE_BUSY) } else { Ok(()) }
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
    fn root_running_command(&self, _: &Control, identity: HostedIrqLaneIdentity, service: HostedIrqArenaToken) -> Result<HostedIrqServiceCommand, nt_status::NtStatus> {
        assert_eq!((identity, service), (SOURCE_ID, SOURCE_SERVICE));
        if CHANGED_SOURCE.load(Ordering::SeqCst) { Err(nt_status::NtStatus::DEVICE_NOT_CONNECTED) } else { Ok(COMMAND) }
    }
    fn root_acknowledged(&self, identity: HostedIrqLaneIdentity, service: HostedIrqArenaToken) -> Result<bool, nt_status::NtStatus> {
        assert_eq!((identity, service), (SOURCE_ID, SOURCE_SERVICE));
        Ok(SOURCE_ACK.load(Ordering::SeqCst))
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
    fn running_kind(&self, _: &Control, identity: HostedIrqLaneIdentity, token: HostedIrqArenaToken) -> Result<HostedIrqDispatchKind, nt_status::NtStatus> {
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
/// The import's lane runs where the DPC that called it runs.
unsafe fn place_hosted_irq_lane(_: &Arena, identity: HostedIrqLaneIdentity, transaction: HostedIrqTransaction, processor: u8) -> Result<(), nt_status::NtStatus> {
    assert_eq!((identity, transaction, processor), (TARGET_ID, TARGET_TX, SESSION_PROCESSOR));
    assert!(!PUBLISHED.load(Ordering::SeqCst)); Ok(())
}
const SESSION_PROCESSOR: u8 = 3;
struct Session {
    processor: u8,
    lanes: Vec<HostedIrqActiveLane>, call_frames: Vec<HostedIrqCallFrame>,
    pending_imports: PendingImports,
    deferred_class_step: Option<HostedIrqServiceStep>, wall: Option<()>,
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
            // A service of the child was not completed: its dispatch is still entered.
            Ok(HostedIrqDispatchDrive::Parked)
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
    fn resume(bank: u64) -> Result<Self, (nt_status::NtStatus, u64)> { Ok(Self(bank)) }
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
    assert_eq!(bank.target_bank, HostedIrqTargetBank::Owned);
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

static BINDINGS: [HostedDeviceBinding; 2] = [BINDING, TARGET_BINDING];
fn hosted_resource_binding_by_device_id(id: u64) -> Option<HostedDeviceBinding> { BINDINGS.iter().copied().find(|binding| binding.device_id == id) }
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
static mut RETAINED_CLASS_DPCS: Vec<RetainedClassDpcSession> = Vec::new();
static mut QUARANTINED: Vec<(Session, HostedDpcActivation)> = Vec::new();
fn reserve_retained_class_dpc() -> bool { panic!("not class service") }
fn class_service_physical_owner(_: &HostedIrqServiceStep, _: HostedDpcActivation) -> Option<ClassServicePhysicalOwner> { panic!("not class service") }
fn trace_retained_class_dpc(_: u64, _: HostedDpcActivation, _: &HostedIrqServiceStep) { panic!("not class service") }
fn trace_hosted_dpc_owner_failure_stage(_: DpcOwner, _: &[u8], _: nt_status::NtStatus) {}
unsafe fn retain_quarantined_session(session: Session, activation: Option<HostedDpcActivation>) { QUARANTINED.push((session, activation.unwrap())); }
unsafe fn finish_dpc_dispatch(_: Session, _: HostedDpcActivation, _: Result<HostedIrqArenaResult, nt_status::NtStatus>) -> Result<HostedDpcRootDispatchOutcome, nt_status::NtStatus> { panic!("parked DPC cannot finish") }

"#;

const CASES: &str = r#"
unsafe fn setup(park: bool) -> (Session, HostedIrqServiceStep) {
    QUARANTINED.clear();
    DEPENDENCIES[0] = DEPENDENCY;
    PUBLISHED.store(false, Ordering::SeqCst); ACKED.store(false, Ordering::SeqCst);
    FINISHED.store(0, Ordering::SeqCst); DRIVEN.store(0, Ordering::SeqCst);
    OWNERS.store(0, Ordering::SeqCst); ABORTS.store(0, Ordering::SeqCst); TAIL_FINISH.store(0, Ordering::SeqCst);
    SUSPENSIONS.store(0, Ordering::SeqCst); SOURCE_ACK.store(false, Ordering::SeqCst);
    PREPARES.store(0, Ordering::SeqCst);
    REFUSE_PREPARE.store(false, Ordering::SeqCst); REFUSE_PUBLISH.store(false, Ordering::SeqCst);
    REFUSE_FINISH.store(false, Ordering::SeqCst); REFUSE_TRANSPORT.store(false, Ordering::SeqCst);
    CHANGED_TARGET.store(false, Ordering::SeqCst); CHANGED_SOURCE.store(false, Ordering::SeqCst);
    REFUSE_SUSPEND.store(false, Ordering::SeqCst); FENCED.store(0, Ordering::SeqCst);
    PARK.store(park, Ordering::SeqCst);
    let cursor = HostedIrqServiceCursor::new(SOURCE_ID, SOURCE_TX, SOURCE_DISPATCH, SOURCE_SERVICE).unwrap();
    (Session { processor: SESSION_PROCESSOR, lanes: vec![HostedIrqActiveLane { lane: SOURCE, transaction: SOURCE_TX, owns_transaction: false, bank: None, parked_services: vec![SOURCE_SERVICE] }], call_frames: Vec::new(), pending_imports: PendingImports::default(), deferred_class_step: None, wall: None, dpc_grant: Some((SOURCE_ID, SOURCE_GRANT)), dpc_resource: Some(109) },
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
/// tcpip sends from its own timer DPC, which has no device. The card's driver completes the packet
/// inside its send handler, and that call is about its card.
#[test]
fn a_nested_call_lends_the_bank_and_gives_the_parents_device_back() {
    unsafe {
        for (held, device, replaces) in [(None, Some(BINDING), true), (Some(TARGET_BINDING), Some(BINDING), true),
            (Some(BINDING), Some(BINDING), false), (Some(BINDING), None, false), (None, None, false)] {
            for refused in [false, true] {
                let (mut session, _) = setup(false);
                BANK.clear(); REFUSE_BANK.store(refused, Ordering::SeqCst);
                session.lanes.push(HostedIrqActiveLane { lane: TARGET, transaction: TARGET_TX, owns_transaction: true, bank: held, parked_services: Vec::new() });
                let target = HostedIrqPreparedTarget { lane_index: 1, depth: 1, owns_transaction: false };
                let target_bank = session.enter_target_bank(target, device);
                assert_eq!(target_bank.is_prepared_by_call(), replaces);
                assert_eq!(session.lanes[1].bank, if replaces { device } else { held });
                let resources = HostedIrqProviderExportResources { source_instance: 1, source_identity: SOURCE_ID, source_shared: SOURCE.shared_va,
                    target_instance: 2, target_identity: TARGET_ID, target_shared: TARGET.shared_va, target_cnode: TARGET.cnode, target_bank, binding: device };
                let returned = session.return_target_bank(target, resources);
                if !replaces { assert!(returned.is_ok() && BANK.is_empty()); assert_eq!(session.lanes[1].bank, held); continue; }
                assert_eq!(BANK.as_slice(), &[(held, TARGET.shared_va, TARGET.cnode)]);
                assert_eq!(returned.is_err(), refused);
                assert_eq!(session.lanes[1].bank, if refused { device } else { held });
            }
        }
        REFUSE_BANK.store(false, Ordering::SeqCst);
    }
}
/// Only a root step without open imports can be tried again, so the whole session is kept.
#[test]
fn a_dpc_whose_import_parked_is_quarantined_with_every_owner() {
    unsafe {
        let (mut session, step) = setup(true);
        assert!(matches!(session.provider_import_service(step), Ok(IrqProviderImportProgress::Parked)));
        assert!(settle_dpc_dispatch(session, ACTIVATION, SOURCE_DISPATCH,
            Ok(HostedIrqDispatchDrive::Parked), None).is_err());
        assert_eq!(QUARANTINED.len(), 1);
        let (session, activation) = &QUARANTINED[0];
        assert_eq!(*activation, ACTIVATION);
        assert_eq!(session.pending_imports.last().unwrap().dispatch, Some(TARGET_DISPATCH));
        assert_eq!(session.lanes.len(), 2);
        assert_eq!(DEPENDENCIES[0].in_flight, 2);
    }
}
"#;
