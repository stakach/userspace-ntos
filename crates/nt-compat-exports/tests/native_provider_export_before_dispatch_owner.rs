//! #477: certified provider worker refusal owns the prepared marshal until a
//! no-entry abort; a possible-entry error owns the distinct uncertainty path.
//! The production worker preflight, marshal pointer capture, ledger release,
//! context/lease guards, actual dispatch/tail arm, and failure finish are extracted.
//! This fixture does not enter a guest or establish nested IRQ park/recovery.

use std::process::Command;

const DRIVER: &str = include_str!("../../../components/ntos-executive/src/driver_launch.rs");
const WORKER: &str = include_str!("../../../components/ntos-executive/src/hosted_provider_export_lane.rs");

fn between<'a>(source: &'a str, start: &str, end: &str) -> &'a str {
    let start = source.find(start).unwrap_or_else(|| panic!("missing {start}"));
    let end = source[start..].find(end).unwrap_or_else(|| panic!("missing {end}"));
    &source[start..start + end]
}

fn block<'a>(source: &'a str, marker: &str) -> &'a str {
    let start = source.find(marker).unwrap_or_else(|| panic!("missing {marker}"));
    let open = source[start..].find('{').unwrap() + start;
    let mut depth = 0usize;
    for (offset, byte) in source.as_bytes()[open..].iter().enumerate() {
        match byte {
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 { return &source[start..=open + offset]; }
            }
            _ => {}
        }
    }
    panic!("unterminated {marker}");
}

#[test]
fn certified_worker_refusal_settles_only_the_unentered_prepared_owner() {
    let pointer = between(DRIVER,
        "#[derive(Clone, Copy)]\nstruct HostedProviderPointerAllocation {",
        "\nfn hosted_provider_object_owner_for_pair(");
    let lease = between(DRIVER, "struct HostedProviderDependencyDispatchLease {",
        "\nunsafe fn begin_hosted_provider_dependency_retirement_for_instance(");
    let guard = between(DRIVER, "#[derive(Clone, Copy)]\nstruct HostedDeviceDispatchContext {",
        "\nimpl nt_hosted_runtime::retained_dispatch_context::RetainedContextBinding");
    let guard_storage = block(DRIVER, "unsafe fn hosted_device_dispatch_contexts_mut(");
    let dependency = block(DRIVER, "#[derive(Clone, Copy)]\nstruct HostedProviderDomainDependency {");
    let tail = block(DRIVER, "struct ProviderExportTail {");
    let contexts = block(DRIVER, "struct ProviderExportResourceContexts {");
    let prepared_struct = block(DRIVER, "struct PreparedProviderExport {");
    let prepared_impl = block(DRIVER, "impl PreparedProviderExport {");
    // Only the actual error settlement prefix is exercised. Stop before unrelated success
    // copyouts; the fixture never supplies a successful provider export terminal.
    let finish = between(DRIVER, "impl ProviderExportTail {",
        "\n        let provider_inst = instance(singleton.instance).unwrap_or(provider_inst);");
    let export = between(DRIVER, "unsafe fn service_hosted_provider_export_with_dispatch<F>(",
        "\n/// How a provider-export service ended");
    let preparation = between(export, "    let _device_dispatch_context =",
        "\n/// Move-only owner of a prepared export.");
    let worker = between(WORKER, "pub(super) unsafe fn dispatch(",
        "\n    let shared = selection.executive_shared;");
    let preflight = &worker[worker.find("    let row =").unwrap()..];
    let export_dispatch = block(DRIVER, "enum ExportDispatch {");
    // Actual generation-protected context table, with only its external live-binding and
    // physical projection queries replaced by fixture boundaries.
    let crates = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    let retained_path = crates.join("nt-user-host/src/retained_owner_table.rs");
    let context_path = crates.join("nt-user-host/src/durable_context_lease.rs");
    let mut source = format!(
        "extern crate alloc;\nextern crate self as nt_user_host;\n\
         #[path={retained_path:?}] mod retained_owner_table;\n\
         #[path={context_path:?}] mod durable_context_lease;\n{SUPPORT}\n\
         {pointer}\n{lease}\n{guard}\n{guard_storage}\n{dependency}\n{contexts}\n{tail}\n{prepared_struct}\n{prepared_impl}\n\
         {export_dispatch}\n{finish}\nresult\n}}\n}}\n\
         unsafe fn refused_worker(selection: Selection) -> ExportDispatch {{\n\
         {preflight}\npanic!(\"fixture must stop before publishing a provider request\")\n}}\n"
    );
    for marker in [
        "unsafe fn hosted_provider_pointer_allocation(",
        "unsafe fn release_hosted_provider_pointer_allocation_by_dependent(",
        "unsafe fn provider_marshal_owned_allocation(",
        "fn provider_marshal_add_deferred_free(",
        "unsafe fn abort_provider_export_marshal_before_dispatch(",
        "unsafe fn abort_provider_export_marshal_after_possible_dispatch(",
    ] {
        source.push_str(block(DRIVER, marker));
        source.push('\n');
    }
    source.push_str(PREPARE_FIXTURE);
    source.push_str(preparation);
    source.push_str(CASES);

    let dir = std::env::temp_dir().join(format!("nt-provider-before-dispatch-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    struct Remove(std::path::PathBuf);
    impl Drop for Remove {
        fn drop(&mut self) { let _ = std::fs::remove_dir_all(&self.0); }
    }
    let _remove = Remove(dir.clone());
    let input = dir.join("fixture.rs");
    let binary = dir.join("fixture-tests");
    std::fs::write(&input, source).unwrap();
    let built = Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .args(["--edition=2021", "--test", "-Awarnings"])
        .arg(&input).arg("-o").arg(&binary).output().unwrap();
    assert!(built.status.success(),
        "prepared export fixture compile:\n{}", String::from_utf8_lossy(&built.stderr));
    let ran = Command::new(&binary).arg("--test-threads=1").output().unwrap();
    assert!(ran.status.success(), "prepared export fixture:\n{}{}",
        String::from_utf8_lossy(&ran.stdout), String::from_utf8_lossy(&ran.stderr));
}

#[test]
fn refused_dispatch_is_certified_before_any_worker_request_publication() {
    let worker = block(WORKER, "pub(super) unsafe fn dispatch(");
    let entered = worker.find("let shared = selection.executive_shared;").unwrap();
    let writes = worker.find("write_volatile(").unwrap();
    assert!(entered < writes);
    assert_eq!(worker[..entered].matches("ExportDispatch::Refused(").count(), 3);
    assert!(!worker[entered..].contains("ExportDispatch::Refused("));
    // Other dispatch adapters either settle an entered pump or return an in-place result.
    assert_eq!(DRIVER.matches("ExportDispatch::Refused(").count(), 1,
        "the driver service consumes the typed refusal; worker preflight is its sole producer");
}

#[test]
fn complete_owned_tail_exists_before_the_dispatch_enters() {
    let export = between(DRIVER, "unsafe fn service_hosted_provider_export_with_dispatch<F>(",
        "\n/// How a provider-export service ended");
    let tail = export.find("let tail = ProviderExportTail {").unwrap();
    let dispatch = export.find("let dispatched = dispatch(").unwrap();
    assert!(tail < dispatch, "marshal, device context and dependency must be in an owned tail before dispatch");
}

const SUPPORT: &str = r#"
use core::ptr::read_unaligned;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
const STATUS_INVALID_HANDLE: i32 = -1;
const STATUS_INVALID_DEVICE_REQUEST: i32 = -2;
const STATUS_INVALID_PARAMETER: i32 = -3;
const STATUS_DEVICE_NOT_READY: i32 = -4;
const STATUS_INSUFFICIENT_RESOURCES: i32 = -5;
const HOSTED_PROVIDER_EXPORT_ARG_CAP: usize = 8;
const PROVIDER_MARSHAL_FREE_ALWAYS: u8 = 1;
type HostedDomainIdentity = u64;
type HostedIrqGrantIdentity = u64;
type HostedProviderObjectOwner = u64;
const EMPTY_HOSTED_PROVIDER_OBJECT_OWNER: u64 = 0;
#[derive(Clone, Copy)] struct HostedProviderReleaseProgress;
impl HostedProviderReleaseProgress { const fn new(_: u64) -> Self { Self } }

mod nt_status {
    #[derive(Clone, Copy, Debug, Eq, PartialEq)] pub struct NtStatus(pub i32);
    impl NtStatus {
        pub const INVALID_PARAMETER: Self = Self(super::STATUS_INVALID_PARAMETER);
        pub const DEVICE_NOT_CONNECTED: Self = Self(-6);
        pub const DEVICE_BUSY: Self = Self(-7);
        pub const INVALID_DEVICE_REQUEST: Self = Self(super::STATUS_INVALID_DEVICE_REQUEST);
        pub const INSUFFICIENT_RESOURCES: Self = Self(super::STATUS_INSUFFICIENT_RESOURCES);
        pub const fn raw(self) -> i32 { self.0 }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct HostedDeviceBinding {
    used: bool, instance: usize, device_id: u64, driver_id: u64,
    projection_domain: u64, device_object: u64, pdo_object: u64,
}
const BINDING: HostedDeviceBinding = HostedDeviceBinding {
    used: true, instance: 3, device_id: 90, driver_id: 10,
    projection_domain: 19, device_object: 91, pdo_object: 92,
};
#[derive(Clone, Copy)]
struct DriverInstance { image_frames: u64, driver_id: u64 }
const INSTANCE: DriverInstance = DriverInstance { image_frames: 1, driver_id: BINDING.driver_id };
fn hosted_device_binding_by_device_id(id: u64) -> Option<HostedDeviceBinding> {
    (id == BINDING.device_id).then_some(BINDING)
}
fn hosted_driver_device_route_by_device_id(id: u64) -> Option<(usize, DriverInstance, u64)> {
    (id == BINDING.device_id).then_some((BINDING.instance, INSTANCE, BINDING.device_object))
}

#[derive(Clone, Copy)] struct HostedProviderSingleton { instance: usize, provider: &'static str, image_frames: u64 }
const SINGLETON: HostedProviderSingleton = HostedProviderSingleton { instance: 2, provider: "fixture", image_frames: 1 };
#[derive(Clone, Copy, PartialEq)] enum HostedProviderExportSideEffect { None, DxgVidPnMethod, NdisSendComplete }
#[derive(Clone, Copy)] struct HostedProviderExportMarshalPolicy { side_effect: HostedProviderExportSideEffect }
const POLICY: HostedProviderExportMarshalPolicy = HostedProviderExportMarshalPolicy { side_effect: HostedProviderExportSideEffect::None };
#[derive(Clone, Copy)] struct ProviderMarshalDeferredFree { dependent_instance: usize, component_va: u64, condition: u8 }
struct ProviderMarshalState {
    pointer_allocation_dependent_instance: usize,
    pointer_allocation_dependent_component_va: u64,
    pointer_allocation_provider_output_exec_va: u64,
    pointer_free_dependent_instance: usize,
    pointer_free_dependent_component_va: u64,
    pointer_free_provider_instance: usize,
    pointer_free_provider_component_va: u64,
    deferred_frees: [ProviderMarshalDeferredFree; HOSTED_PROVIDER_EXPORT_ARG_CAP],
    deferred_free_count: usize,
    miniport_interrupt_construction_index: usize,
    miniport_timer_construction_index: usize,
    ndis_work_item_construction_index: usize,
    ndis_work_item_schedule_token: Option<u64>,
    ndis_work_item_parent_constructing: bool,
    callback_parent_construction_index: usize,
    resource_projection_required: bool,
    ndis_packet_copyback_dependent_component_va: u64,
}
fn marshal_state() -> ProviderMarshalState {
    ProviderMarshalState {
        pointer_allocation_dependent_instance: usize::MAX,
        pointer_allocation_dependent_component_va: 0,
        pointer_allocation_provider_output_exec_va: 0,
        pointer_free_dependent_instance: usize::MAX,
        pointer_free_dependent_component_va: 0,
        pointer_free_provider_instance: usize::MAX,
        pointer_free_provider_component_va: 0,
        deferred_frees: [ProviderMarshalDeferredFree { dependent_instance: 0, component_va: 0, condition: 0 }; HOSTED_PROVIDER_EXPORT_ARG_CAP],
        deferred_free_count: 0,
        miniport_interrupt_construction_index: usize::MAX,
        miniport_timer_construction_index: usize::MAX,
        ndis_work_item_construction_index: usize::MAX,
        ndis_work_item_schedule_token: None,
        ndis_work_item_parent_constructing: false,
        callback_parent_construction_index: usize::MAX,
        resource_projection_required: true,
        ndis_packet_copyback_dependent_component_va: 0,
    }
}
const COOKIE: u64 = 110;
const DEPENDENT_POINTER: u64 = 0x1000;
const PROVIDER_POINTER: u64 = 0x2000;
static HOSTED_PROVIDER_POINTER_ALLOCATION_REJECTIONS: AtomicU64 = AtomicU64::new(0);
static RELEASES: AtomicU64 = AtomicU64::new(0);
static TIMER_ROLLBACK: AtomicU64 = AtomicU64::new(0);
static TIMER_UNCERTAIN: AtomicU64 = AtomicU64::new(0);
static mut RECORDS: [HostedProviderPointerAllocation; 1] = [HostedProviderPointerAllocation {
    present: true, owner: 11, release_progress: HostedProviderReleaseProgress::new(0),
    dependent_instance: 3, dependent_component_va: DEPENDENT_POINTER,
    provider_instance: 2, provider_component_va: PROVIDER_POINTER, bytes: 64,
}];
static mut DEPENDENCIES: [HostedProviderDomainDependency; 1] = [HostedProviderDomainDependency {
    present: true, retiring: false, in_flight: 0, dependent_instance: 3, provider_instance: 2,
    dependent_domain: 19, provider_domain: 18, provider_publication_cookie: COOKIE,
    dependent_lane_generation: 21, provider_lane_generation: 22, dependent_grant: 31, provider_grant: 32,
}];
unsafe fn hosted_provider_pointer_allocations() -> Option<&'static [HostedProviderPointerAllocation]> {
    Some(&*core::ptr::addr_of!(RECORDS))
}
unsafe fn hosted_provider_pointer_allocations_mut() -> &'static mut [HostedProviderPointerAllocation] {
    &mut *core::ptr::addr_of_mut!(RECORDS)
}
fn hosted_provider_object_owner_is_live(owner: u64, provider: usize, dependent: usize) -> bool {
    owner == 11 && provider == 2 && dependent == 3
}
unsafe fn release_hosted_provider_pointer_allocation_record(record: &mut HostedProviderPointerAllocation, override_va: u64) -> bool {
    assert_eq!(record.provider_component_va, PROVIDER_POINTER);
    assert_eq!(override_va, 0);
    assert_live_owners();
    RELEASES.fetch_add(1, Ordering::Relaxed);
    true
}
unsafe fn hosted_provider_domain_dependencies_mut() -> &'static mut [HostedProviderDomainDependency] {
    &mut *core::ptr::addr_of_mut!(DEPENDENCIES)
}
fn hosted_provider_domain_dependency_is_live(row: HostedProviderDomainDependency) -> bool {
    row.present && !row.retiring && row.provider_domain == 18 && row.dependent_domain == 19
}

fn retain_or_clear_failed_hosted_provider_miniport_interrupt_construction(_: usize, _: i32) { panic!("unexpected interrupt state"); }
fn retain_indeterminate_hosted_provider_miniport_interrupt_construction(_: usize) { panic!("unexpected interrupt state"); }
fn abort_hosted_provider_ndis_work_item_schedule(_: usize, _: u64, _: bool) { panic!("unexpected work item"); }
fn retain_indeterminate_hosted_provider_ndis_work_item_schedule(_: usize, _: u64) { panic!("unexpected work item"); }
fn rollback_hosted_provider_callback_parent(_: usize) { panic!("unexpected callback"); }
fn retain_indeterminate_hosted_provider_callback_parent(_: usize) { panic!("unexpected callback"); }
fn rollback_hosted_provider_miniport_timer_construction(index: usize) {
    assert_eq!(index, 7); unsafe { assert_live_owners(); } TIMER_ROLLBACK.fetch_add(1, Ordering::Relaxed);
}
fn retain_indeterminate_hosted_provider_miniport_timer_construction(index: usize) {
    assert_eq!(index, 7); unsafe { assert_live_owners(); } TIMER_UNCERTAIN.fetch_add(1, Ordering::Relaxed);
}
fn trace_hosted_provider_export_rejection(_: &str, _: u64, _: u64, _: i32, _: &[u8]) {}
fn hosted_provider_export_failure(status: i32) -> u64 { status as u32 as u64 }
fn write_refused_provider_status(_: HostedProviderExportMarshalPolicy, _: &ProviderMarshalState,
    _: usize, _: DriverInstance, _: &[u64; HOSTED_PROVIDER_EXPORT_ARG_CAP], _: i32) {}
mod hosted_ndis_send_shadow {
    pub fn complete(_: usize, _: usize, _: u64) { panic!("unexpected send completion"); }
}
mod hosted_dxg_registration { pub mod vidpn {
    pub fn retain_uncertain_method(_: &super::super::ProviderMarshalState) { panic!("unexpected VidPn state"); }
}}
fn hosted_port_projection_owner(_: u64) -> Option<()> {
    panic!("a successful resource projection cannot query an uncertain CNode")
}
mod hosted_port_projection {
    pub(super) fn retirement_allowed(_: u64, _: ()) -> bool {
        panic!("a successful resource projection cannot own an uncertain CNode")
    }
}
fn project_provider_resource_state(binding: HostedDeviceBinding, source: u64, target: u64, cnode: u64) -> Result<(), i32> {
    assert_eq!((binding, source, target, cnode), (BINDING, 0x3000, 0x4000, 80));
    unsafe { assert_live_owners(); }
    Ok(())
}

#[derive(Clone, Copy, PartialEq)] enum Phase { Ready, Entered }
#[derive(Clone, Copy)] struct Selection { index: usize, route: u64, owner: u64, publication: u64, executive_shared: u64, provider: usize }
#[derive(Clone, Copy)] struct WorkerLane { phase: Phase, route: Option<u64>, owner: u64, publication: u64, executive_shared: u64, ordinal: u64 }
static mut LANES: [WorkerLane; 1] = [WorkerLane { phase: Phase::Ready, route: Some(61), owner: 62, publication: 63, executive_shared: 0x4000, ordinal: 0 }];
const SELECTION: Selection = Selection { index: 0, route: 61, owner: 62, publication: 63, executive_shared: 0x4000, provider: 2 };
static MISSING_WORKER: AtomicBool = AtomicBool::new(false);
static REFUSED_CHANNEL: AtomicBool = AtomicBool::new(false);
fn worker(provider: usize, ordinal: u64) -> Option<()> {
    assert_eq!((provider, ordinal), (2, 0));
    (!MISSING_WORKER.load(Ordering::Relaxed)).then_some(())
}
fn channel(index: usize, _: (), _: spawn_hosts::InitialAction) -> Result<(), i32> {
    assert_eq!(index, 0);
    if REFUSED_CHANNEL.load(Ordering::Relaxed) { Err(STATUS_INVALID_HANDLE) } else { Ok(()) }
}
mod spawn_hosts { pub enum InitialAction { ReplyRequest } }
mod hosted_provider_export_lane { pub(super) type Selection = super::Selection; }
mod component_scheduler { pub mod service_continuation { pub struct RootTurnPump; } }
struct ExportFinish;
struct KeptExport;
struct PendingProviderExport { kept: KeptExport, tail: ProviderExportTail }
enum ProviderExportService {
    Replied(u64), Fenced, Kept(PendingProviderExport),
    RootTurn { finish: ExportFinish, turn: component_scheduler::service_continuation::RootTurnPump, tail: ProviderExportTail },
}
struct DependentChannel { shared_va: u64 }
fn prepare_hosted_dpc_resource_projection(_: Option<()>, _: usize, _: u64, _: u64) -> Result<(), nt_status::NtStatus> {
    panic!("resource-bearing fixture must not clear the authorized bank")
}
fn clear_provider_dma_request_state(_: u64) { panic!("resource-bearing fixture must not clear an empty bank") }

unsafe fn assert_live_owners() {
    assert_eq!((&*core::ptr::addr_of!(DEPENDENCIES))[0].in_flight, 1);
    let context = hosted_device_dispatch_contexts_mut().active().unwrap();
    assert_eq!(context.binding, BINDING);
    assert_eq!(context.projection_shared_va, Some(0x4000));
}
"#;

const PREPARE_FIXTURE: &str = r#"
unsafe fn prepare(pointer_free: bool, irq_source: bool) -> Result<PreparedProviderExport, ProviderExportService> {
    let singleton = SINGLETON;
    let provider_inst = INSTANCE;
    let dependent_index = BINDING.instance;
    let dependent_inst = INSTANCE;
    let dependent_channel = DependentChannel { shared_va: 0x3000 };
    let provider_shared = SELECTION.executive_shared;
    let dependent_shared = dependent_channel.shared_va;
    let provider_cnode = 80;
    let exec_code_va = 0x5000;
    let reentrant = Some(SELECTION);
    let dependent_binding = Some(BINDING);
    #[derive(Clone, Copy)] struct NoIrqBank;
    impl NoIrqBank { fn is_owned(&self) -> bool { unreachable!("an ordinary export has no IRQ bank") } }
    #[derive(Clone, Copy)] struct NoIrqResources { target_bank: NoIrqBank }
    let irq_resources = None::<NoIrqResources>;
    let policy = POLICY;
    let provider_publication_cookie = COOKIE;
    let provider_export_rva = 0x6000;
    let caller_rsp = 0;
    let packet_array_export = false;
    let packet_array_protocol_receive_requests_before = 0;
    let packet_array_protocol_receive_completions_before = 0;
    let packet_array_protocol_receive_packet_requests_before = 0;
    let packet_array_protocol_receive_packet_completions_before = 0;
    let mut args = [0u64; HOSTED_PROVIDER_EXPORT_ARG_CAP];
    let original_args = args;
    let _dependency_lease = acquire_hosted_provider_dependency_dispatch_lease(singleton.instance, dependent_index, COOKIE).unwrap();
    let _irq_source_context = if irq_source {
        let mut guard = HostedDeviceDispatchContextGuard::enter(BINDING.instance, BINDING).unwrap();
        guard.bind_projection_shared(dependent_shared).unwrap();
        Some(guard)
    } else { None };
    let mut marshal_state = marshal_state();
    if pointer_free {
        args[0] = provider_marshal_owned_allocation(&mut marshal_state, singleton.instance,
            dependent_index, DEPENDENT_POINTER, 16).unwrap();
        assert_eq!(args[0], PROVIDER_POINTER);
        assert_eq!(marshal_state.deferred_free_count, 1);
    } else {
        // A distinct fixture supplies the already prepared timer construction. Tests execute
        // the actual abort selection; no timer creation/native dispatch is modeled.
        marshal_state.miniport_timer_construction_index = 7;
    }
"#;

const CASES: &str = r#"
unsafe fn run<F>(pointer_free: bool, dispatch: F) -> ProviderExportService
where F: FnOnce(HostedProviderSingleton, DriverInstance, u64, &[u64; HOSTED_PROVIDER_EXPORT_ARG_CAP], u64, Option<Selection>) -> ExportDispatch {
    match prepare(pointer_free, false) {
        Ok(prepared) => prepared.dispatch(dispatch),
        Err(service) => service,
    }
}
unsafe fn reset() {
    HOSTED_DEVICE_DISPATCH_CONTEXTS = None;
    RECORDS[0] = HostedProviderPointerAllocation {
        present: true, owner: 11, release_progress: HostedProviderReleaseProgress::new(0),
        dependent_instance: 3, dependent_component_va: DEPENDENT_POINTER,
        provider_instance: 2, provider_component_va: PROVIDER_POINTER, bytes: 64,
    };
    assert_eq!(DEPENDENCIES[0].in_flight, 0);
    RELEASES.store(0, Ordering::Relaxed);
    TIMER_ROLLBACK.store(0, Ordering::Relaxed);
    TIMER_UNCERTAIN.store(0, Ordering::Relaxed);
    MISSING_WORKER.store(false, Ordering::Relaxed);
    REFUSED_CHANNEL.store(false, Ordering::Relaxed);
}
unsafe fn assert_replied(result: ProviderExportService) {
    assert!(matches!(result, ProviderExportService::Replied(value) if value == hosted_provider_export_failure(STATUS_INVALID_HANDLE)));
    assert_eq!(DEPENDENCIES[0].in_flight, 0);
    assert_eq!(hosted_device_dispatch_contexts_mut().active_len(), 0);
}
#[test]
fn all_certified_worker_refusals_preserve_the_existing_pointer_allocation() {
    unsafe {
        for reason in 0..3 {
            reset();
            let result = run(true, |_, _, _, args, _, selected| {
                assert_live_owners();
                assert_eq!(args[0], PROVIDER_POINTER);
                assert!(RECORDS[0].present);
                let mut selection = selected.unwrap();
                match reason {
                    0 => selection.route += 1,
                    1 => MISSING_WORKER.store(true, Ordering::Relaxed),
                    _ => REFUSED_CHANNEL.store(true, Ordering::Relaxed),
                }
                refused_worker(selection)
            });
            assert_replied(result);
            assert!(RECORDS[0].present, "certified refusal before request publication must not retire a live pointer");
            assert_eq!(RELEASES.load(Ordering::Relaxed), 0);
        }
    }
}
#[test]
fn certified_no_entry_refusal_rolls_back_timer_construction() {
    unsafe {
        reset();
        let result = run(false, |_, _, _, _, _, selected| {
            assert_live_owners();
            let mut selection = selected.unwrap(); selection.route += 1;
            refused_worker(selection)
        });
        assert_replied(result);
        assert_eq!(TIMER_ROLLBACK.load(Ordering::Relaxed), 1);
        assert_eq!(TIMER_UNCERTAIN.load(Ordering::Relaxed), 0);
    }
}
#[test]
fn returned_possible_entry_error_keeps_the_existing_uncertain_cleanup() {
    unsafe {
        reset();
        let returned = run(true, |_, _, _, _, _, _| {
            assert_live_owners(); ExportDispatch::Returned(Err(STATUS_INVALID_HANDLE))
        });
        assert_replied(returned);
        assert!(!RECORDS[0].present);
        assert_eq!(RELEASES.load(Ordering::Relaxed), 1);
        reset();
        let returned = run(false, |_, _, _, _, _, _| {
            assert_live_owners(); ExportDispatch::Returned(Err(STATUS_INVALID_HANDLE))
        });
        assert_replied(returned);
        assert_eq!(TIMER_UNCERTAIN.load(Ordering::Relaxed), 1);
        assert_eq!(TIMER_ROLLBACK.load(Ordering::Relaxed), 0);
    }
}
#[test]
fn prepared_owner_retains_both_irq_contexts_and_refuses_in_reverse_order() {
    unsafe {
        reset();
        let prepared = match prepare(true, true) {
            Ok(prepared) => prepared,
            Err(_) => panic!("preparation did not produce the owned tail"),
        };
        assert_live_owners();
        assert_eq!(hosted_device_dispatch_contexts_mut().active_len(), 2);
        let result = prepared.refuse_before_dispatch(STATUS_INVALID_HANDLE);
        assert_replied(ProviderExportService::Replied(result));
        assert!(RECORDS[0].present);
        assert_eq!(RELEASES.load(Ordering::Relaxed), 0);
    }
}
#[test]
fn kept_dispatch_moves_the_actual_tail_and_its_two_leases() {
    unsafe {
        reset();
        let kept = run(true, |_, _, _, _, _, _| {
            assert_live_owners(); ExportDispatch::Kept(KeptExport)
        });
        let ProviderExportService::Kept(PendingProviderExport { tail, .. }) = kept else { panic!("lost entered tail") };
        assert_live_owners();
        assert!(RECORDS[0].present);
        assert_eq!(tail.finish(Err(STATUS_INVALID_HANDLE)), hosted_provider_export_failure(STATUS_INVALID_HANDLE));
        assert_eq!(DEPENDENCIES[0].in_flight, 0);
        assert_eq!(hosted_device_dispatch_contexts_mut().active_len(), 0);
    }
}
"#;
