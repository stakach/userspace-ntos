//! #477: an entered provider import may retain a child frame. The provider's
//! dependency must remain held while its source service and child dispatch live.
//! Execute the actual broker import, dispatch, frame and transaction preparation,
//! and actual dependency lease. The arena and marshal calls below are controlled
//! effect boundaries. This fixture does not establish a live nested park.

use std::process::Command;
const IRQ: &str = include_str!("../../../components/ntos-executive/src/hosted_irq_broker.rs");
const DRIVER: &str = include_str!("../../../components/ntos-executive/src/driver_launch.rs");
const ARENA: &str = include_str!("../../nt-hosted-runtime/src/hosted_irq_arena.rs");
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
    let mut fixture = SUPPORT.to_owned();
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
    ] {
        fixture.push_str(block(IRQ, marker)); fixture.push('\n');
    }
    fixture.push_str("impl Session {\n");
    for marker in [
        "fn lane(&self, lane_index:",
        "fn has_dpc_dispatch_grant(",
        "fn push_call_frame(",
        "fn pop_call_frame(",
        "fn active_lane_index(",
        "unsafe fn prepare_target_lane(",
        "unsafe fn finish_target_lane(",
        "unsafe fn drive_provider_dispatch(",
        "unsafe fn provider_import_resource_binding(",
        "unsafe fn provider_import_service(",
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
const COOKIE: u64 = 89;
const RVA: u64 = 0x100;
const ROUTINE: u64 = 0x1100;
static PUBLISHED: AtomicBool = AtomicBool::new(false);
static ACKED: AtomicBool = AtomicBool::new(false);
static FINISHED: AtomicU64 = AtomicU64::new(0);
static PARK: AtomicBool = AtomicBool::new(false);
static DRIVEN: AtomicU64 = AtomicU64::new(0);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HostedIrqDispatchKind { ProviderCallback }
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HostedIrqDispatchCommand {
    kind: HostedIrqDispatchKind, work_id: u64, routine: u64, object: u64, context: u64,
    entry_irql: u8, synchronize_irql: u8, grant: HostedIrqGrantIdentity, argument_count: u8,
    arguments: [u64; HOSTED_IRQ_ARENA_ARGUMENT_CAP],
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HostedIrqServiceKind { ProviderImport }
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HostedIrqServiceCommand {
    kind: HostedIrqServiceKind, grant: HostedIrqGrantIdentity, service_id: u64,
    authority_cookie: u64, target_domain_id: u64, target_domain_cookie: u64,
    arguments: [u64; HOSTED_IRQ_ARENA_ARGUMENT_CAP],
}
const COMMAND: HostedIrqServiceCommand = HostedIrqServiceCommand {
    kind: HostedIrqServiceKind::ProviderImport, grant: SOURCE_GRANT, service_id: RVA,
    authority_cookie: COOKIE, target_domain_id: TARGET_ID.domain_id,
    target_domain_cookie: TARGET_ID.domain_cookie, arguments: [7; HOSTED_IRQ_ARENA_ARGUMENT_CAP],
};
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HostedIrqArenaResult { status: i32, faulted: bool, value_count: u8, values: [u64; 4] }
pub enum HostedIrqFaultKind { Protocol }
fn service_result(status: i32, value: Option<u64>) -> HostedIrqArenaResult {
    HostedIrqArenaResult { status, faulted: false, value_count: u8::from(value.is_some()), values: [value.unwrap_or(0), 0, 0, 0] }
}
fn fatal_service_result(status: i32) -> HostedIrqArenaResult {
    HostedIrqArenaResult { status, faulted: true, value_count: 0, values: [0; 4] }
}
fn arena_status(status: nt_status::NtStatus) -> nt_status::NtStatus { status }

#[derive(Clone, Copy)]
struct Channel { ingress_route: Option<PeerRoute>, reply_cap: u64 }
#[derive(Clone, Copy)]
struct HostedIrqLaneView { identity: HostedIrqLaneIdentity, channel: Channel, projection_instance: usize, shared_va: u64, cnode: u64 }
const SOURCE: HostedIrqLaneView = HostedIrqLaneView { identity: SOURCE_ID, channel: Channel { ingress_route: Some(SOURCE_ROUTE), reply_cap: SOURCE_REPLY }, projection_instance: 1, shared_va: 0x3000, cnode: 101 };
const TARGET: HostedIrqLaneView = HostedIrqLaneView { identity: TARGET_ID, channel: Channel { ingress_route: Some(TARGET_ROUTE), reply_cap: TARGET_REPLY }, projection_instance: 2, shared_va: 0x4000, cnode: 103 };
#[derive(Clone, Copy, Debug, Eq, PartialEq)] struct HostedDeviceBinding(u64);
const BINDING: HostedDeviceBinding = HostedDeviceBinding(107);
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
struct Arena { control: Control, dispatch: [DispatchPage; HOSTED_IRQ_ARENA_DEPTH] }
static ARENA: Arena = Arena { control: Control, dispatch: [DispatchPage; HOSTED_IRQ_ARENA_DEPTH] };
impl HostedIrqLaneView { unsafe fn arena(self) -> &'static Arena { &ARENA } }
impl Control {
    fn current_irql(&self, identity: HostedIrqLaneIdentity) -> Result<u8, nt_status::NtStatus> {
        assert_eq!(identity, SOURCE_ID); Ok(2)
    }
    fn root_begin_transaction(&self, identity: HostedIrqLaneIdentity, class: HostedIrqTransactionClass) -> Result<HostedIrqTransaction, nt_status::NtStatus> {
        assert_eq!((identity, class), (TARGET_ID, TARGET_TX.class)); Ok(TARGET_TX)
    }
    fn root_finish_transaction(&self, identity: HostedIrqLaneIdentity, transaction: HostedIrqTransaction) -> Result<(), nt_status::NtStatus> {
        assert_eq!((identity, transaction), (TARGET_ID, TARGET_TX));
        assert!(ACKED.load(Ordering::SeqCst));
        FINISHED.fetch_add(1, Ordering::SeqCst); Ok(())
    }
}
impl DispatchPage {
    fn root_publish(&self, _: &Control, identity: HostedIrqLaneIdentity, transaction: HostedIrqTransaction,
        depth: u8, command: HostedIrqDispatchCommand) -> Result<HostedIrqArenaToken, nt_status::NtStatus> {
        assert_eq!((identity, transaction, depth), (TARGET_ID, TARGET_TX, 0));
        assert_eq!((command.kind, command.work_id, command.routine, command.grant), (HostedIrqDispatchKind::ProviderCallback, RVA, ROUTINE, TARGET_GRANT));
        assert_eq!(command.arguments, COMMAND.arguments);
        assert_eq!(command.argument_count, HOSTED_IRQ_ARENA_ARGUMENT_CAP as u8);
        assert!(!PUBLISHED.swap(true, Ordering::SeqCst));
        // A real dependency dispatch lease was acquired before this effect.
        assert_eq!(unsafe { DEPENDENCIES[0].in_flight }, 1);
        Ok(TARGET_DISPATCH)
    }
}

struct HostedIrqActiveLane { lane: HostedIrqLaneView, transaction: HostedIrqTransaction, owns_transaction: bool, parked_services: Vec<HostedIrqArenaToken> }
struct Session {
    lanes: Vec<HostedIrqActiveLane>, call_frames: Vec<HostedIrqCallFrame>,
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
        assert_eq!(DEPENDENCIES[0].in_flight, 1);
        DRIVEN.fetch_add(1, Ordering::SeqCst);
        if PARK.load(Ordering::SeqCst) { Ok(HostedIrqDispatchDrive::Parked) }
        else { ACKED.store(true, Ordering::SeqCst); Ok(HostedIrqDispatchDrive::Complete(service_result(STATUS_SUCCESS, Some(97)))) }
    }
    fn record_fault(&mut self, _: usize, _: HostedIrqArenaToken, _: HostedIrqFaultKind, _: u64, _: u64, _: u64, _: [u64;4]) { panic!("unexpected protocol fault") }
}

type HostedDomainIdentity = u64;
const DEPENDENCY: HostedProviderDomainDependency = HostedProviderDomainDependency {
    present: true, retiring: false, in_flight: 0, dependent_instance: 1, provider_instance: 2,
    dependent_domain: SOURCE_ID.domain_id, provider_domain: TARGET_ID.domain_id,
    provider_publication_cookie: COOKIE, dependent_lane_generation: SOURCE_ID.lane_generation,
    provider_lane_generation: TARGET_ID.lane_generation, dependent_grant: SOURCE_GRANT, provider_grant: TARGET_GRANT,
};
static mut DEPENDENCIES: [HostedProviderDomainDependency; 1] = [DEPENDENCY];
unsafe fn hosted_provider_domain_dependencies_mut() -> &'static mut [HostedProviderDomainDependency] {
    &mut *core::ptr::addr_of_mut!(DEPENDENCIES)
}
fn hosted_provider_domain_dependency_is_live(row: HostedProviderDomainDependency) -> bool {
    row.present && !row.retiring && row.provider_domain == TARGET_ID.domain_id && row.dependent_domain == SOURCE_ID.domain_id
}
// Isolate the accepted authority boundary, retaining the actual generation-keyed dependency lease.
unsafe fn provider_import_authority(source: HostedIrqLaneView, command: HostedIrqServiceCommand, dpc: bool)
    -> Result<(HostedProviderDomainDependency, HostedIrqLaneView, HostedProviderDependencyDispatchLease), nt_status::NtStatus> {
    assert_eq!((source.identity, source.channel.ingress_route, source.channel.reply_cap), (SOURCE_ID, Some(SOURCE_ROUTE), SOURCE_REPLY));
    assert_eq!(command, COMMAND); assert!(dpc);
    let lease = acquire_hosted_provider_dependency_dispatch_lease(2, 1, COOKIE).unwrap();
    Ok((DEPENDENCY, TARGET, lease))
}
#[derive(Clone, Copy)] struct HostedProviderSingleton { instance: usize, owner_domain: u64, image_len: usize, run_va: u64 }
// The selected export's marshal preparation/effect is outside this test. Deliver
// the validated routine to the *actual import callback*; do not model DMA cleanup
// or claim ownership of the actual marshal tail from this sink.
unsafe fn service_hosted_provider_export_returning<F>(channel: &Channel, rva: u64, cookie: u64, _: u64,
    arguments: [u64; HOSTED_IRQ_ARENA_ARGUMENT_CAP], window: HostedProviderMarshalWindowSource, dispatch: F) -> u64
where F: FnOnce(HostedProviderSingleton, (), u64, &[u64; HOSTED_IRQ_ARENA_ARGUMENT_CAP], u64, Option<()>) -> Result<u64,i32> {
    assert_eq!((channel.ingress_route, channel.reply_cap, rva, cookie), (Some(SOURCE_ROUTE), SOURCE_REPLY, RVA, COOKIE));
    let bank = window.irq_export_resources.expect("exact IRQ export resource identity");
    assert_eq!((bank.source_instance, bank.source_identity, bank.source_shared), (SOURCE.projection_instance, SOURCE_ID, SOURCE.shared_va));
    assert_eq!((bank.target_instance, bank.target_identity, bank.target_shared, bank.target_cnode), (TARGET.projection_instance, TARGET_ID, TARGET.shared_va, TARGET.cnode));
    assert_eq!(bank.binding, Some(BINDING));
    dispatch(HostedProviderSingleton { instance: 2, owner_domain: TARGET_ID.domain_id, image_len: 0x1000, run_va: 0x1000 }, (), 0, &arguments, 0, None).unwrap_or(0)
}
"#;

const CASES: &str = r#"
unsafe fn setup(park: bool) -> (Session, HostedIrqServiceStep) {
    DEPENDENCIES[0] = DEPENDENCY;
    PUBLISHED.store(false, Ordering::SeqCst); ACKED.store(false, Ordering::SeqCst);
    FINISHED.store(0, Ordering::SeqCst); DRIVEN.store(0, Ordering::SeqCst);
    PARK.store(park, Ordering::SeqCst);
    let cursor = HostedIrqServiceCursor::new(SOURCE_ID, SOURCE_TX, SOURCE_DISPATCH, SOURCE_SERVICE).unwrap();
    (Session { lanes: vec![HostedIrqActiveLane { lane: SOURCE, transaction: SOURCE_TX, owns_transaction: false, parked_services: vec![SOURCE_SERVICE] }], call_frames: Vec::new(), dpc_grant: Some((SOURCE_ID, SOURCE_GRANT)), dpc_resource: Some(109) },
     HostedIrqServiceStep { lane_index: 0, cursor, route: SOURCE_ROUTE, reply: SOURCE_REPLY, command: COMMAND })
}
#[test]
fn synchronous_import_retires_the_frame_and_lease() {
    unsafe {
        let (mut session, step) = setup(false);
        let result = session.provider_import_service(step.lane_index, step.cursor.service(), step.command);
        assert_eq!(result, service_result(STATUS_SUCCESS, Some(97)));
        assert!(session.call_frames.is_empty());
        assert_eq!(session.lanes.len(), 1);
        assert_eq!(session.lanes[0].parked_services.as_slice(), &[SOURCE_SERVICE]);
        assert_eq!(DEPENDENCIES[0].in_flight, 0);
        assert_eq!(FINISHED.load(Ordering::SeqCst), 1);
        assert_eq!(DRIVEN.load(Ordering::SeqCst), 1);
    }
}
#[test]
fn parked_child_must_keep_provider_dependency_owned() {
    unsafe {
        let (mut session, step) = setup(true);
        let _result = session.provider_import_service(step.lane_index, step.cursor.service(), step.command);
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
        assert_ne!(DEPENDENCIES[0].in_flight, 0, "entered child and parent service still live, but import dropped its provider dependency lease");
    }
}
"#;
