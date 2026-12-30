//! #477: a canonical device does not imply a resource-bearing device, and a
//! suspended IRQ lane does not own a fresh physical projection bank. Execute
//! native admission and projection selection around the marshal boundary.

use std::process::Command;

const DRIVER: &str = include_str!("../../../components/ntos-executive/src/driver_launch.rs");
const IRQ: &str = include_str!("../../../components/ntos-executive/src/hosted_irq_broker.rs");
const BANK: &str = include_str!("../../nt-hosted-runtime/src/irq_target_bank.rs");

fn between<'a>(source: &'a str, start: &str, end: &str) -> &'a str {
    let start = source.find(start).unwrap_or_else(|| panic!("missing {start}"));
    let end = source[start..].find(end).unwrap_or_else(|| panic!("missing {end}"));
    &source[start..start + end]
}

#[test]
fn private_provider_import_admission_precedes_marshal_and_projection() {
    let prepare = between(DRIVER, "unsafe fn prepare_hosted_provider_export(", "/// Move-only owner of a prepared export.");
    let admission = between(prepare, "let dependent_binding = match irq_resources", "let mut marshal_state = match prepare_provider_export_marshal(");
    let projection = between(prepare, "let _device_dispatch_context =", "let image_frames =");
    let resource_binding = between(DRIVER, "fn hosted_resource_binding_by_device_id(", "fn hosted_device_binding_by_device_object(");
    let clear = between(DRIVER, "unsafe fn prepare_hosted_dpc_resource_projection(", "unsafe fn queue_hosted_driver_dpc(");
    let dma = between(DRIVER, "unsafe fn project_provider_dma_state(", "unsafe fn project_provider_resource_state(");
    // Synthetic offsets identify each real field written by the extracted clear. The
    // write sink below records destinations and values instead of dereferencing guest memory.
    let offsets = [clear, dma].into_iter().flat_map(|source| source.split(|ch: char| !ch.is_ascii_alphanumeric() && ch != '_'))
        .filter(|word| word.starts_with("SH_"))
        .chain(["SH_DMA_REQUESTED_LEN", "SH_DMA_ALLOCATED_VA", "SH_DMA_ALLOCATED_LOGICAL", "SH_DMA_FREED_LOGICAL"])
        .collect::<std::collections::BTreeSet<_>>()
        .into_iter().enumerate().map(|(index, name)| format!("const {name}: u64 = {};\n", index * 8))
        .collect::<String>();
    let bank = BANK.split("#[cfg(test)]").next().unwrap();
    let fixture = format!("{SUPPORT}\nmod nt_hosted_runtime {{\n{bank}\n}}\nuse nt_hosted_runtime::HostedIrqTargetBank;\n{offsets}\n{resource_binding}\n{clear}\n{dma}\n\
        unsafe fn prepare(irq_resources: Option<Resources>, resource_required: bool) -> Result<(), ProviderExportService> {{\n\
        let dependent_index = 1; let dependent_shared = 0x2000; let provider_shared = 0x4000; let provider_cnode = 5;\n\
        let singleton = Singleton {{ provider: 0, instance: 2 }}; let provider_publication_cookie = 17; let provider_export_rva = 0x500;\n\
        {admission}\nPREPARES += 1; let marshal_state = MarshalState {{ resource_projection_required: resource_required }};\n\
        {projection}\nOk(())\n}}\n{CASES}");
    let dir = std::env::temp_dir().join(format!("nt-irq-provider-resource-admission-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    struct Remove(std::path::PathBuf);
    impl Drop for Remove {
        fn drop(&mut self) { let _ = std::fs::remove_dir_all(&self.0); }
    }
    let _remove = Remove(dir.clone());
    let input = dir.join("fixture.rs");
    let binary = dir.join("fixture-tests");
    std::fs::write(&input, fixture).unwrap();
    let built = Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .args(["--edition=2021", "--test", "-Awarnings"])
        .arg(&input).arg("-o").arg(&binary).output().unwrap();
    assert!(built.status.success(), "resource admission fixture compile:\n{}", String::from_utf8_lossy(&built.stderr));
    let ran = Command::new(&binary).arg("--test-threads=1").output().unwrap();
    assert!(ran.status.success(), "resource admission fixture:\n{}{}", String::from_utf8_lossy(&ran.stdout), String::from_utf8_lossy(&ran.stderr));
}

#[test]
fn irq_broker_provides_exact_transaction_bank_ownership() {
    let import = between(IRQ, "unsafe fn provider_import_service(", "unsafe fn provider_callback_service(");
    assert!(import.contains("let target_bank = self.enter_target_bank(target, resource_binding);"));
    for end in ["unsafe fn finish_unpublished_import(", "unsafe fn finish_provider_import("] {
        let end = &IRQ[IRQ.find(end).unwrap()..];
        assert!(end.find("self.return_target_bank(target, resources)?;").unwrap()
            < end.find("self.finish_target_lane(target)?;").unwrap());
    }
    // The root DPC's bank is prepared from its own resource, so that is what it lends.
    let dpc = between(IRQ, "dpc_grant: Some((lane.identity, grant))", "settle_dpc_dispatch(");
    assert!(dpc.contains("dpc_resource: activation.resource"));
    assert!(IRQ.contains("bank: activation.resource.and_then(|resource|\n            hosted_dpc_binding_for_resource(resource, lane.projection_instance))"));
}

/// NDIS runs the miniport's handler in a DPC for the miniport's device. What the handler
/// passes back to NDIS can lie in that device's common buffer.
#[test]
fn a_call_from_the_interrupting_devices_driver_carries_that_device() {
    let binding = between(IRQ, "unsafe fn provider_import_resource_binding(", "unsafe fn provider_import_service(");
    let lane = binding.find("self.active_lane_index(source.identity)").expect("the driver's own lane");
    assert!(binding[lane..].contains("self.lanes[index].bank"));
    assert!(lane < binding.find("current_hosted_device_dispatch_binding_for_projection(").unwrap());
}

const SUPPORT: &str = r#"
const STATUS_INVALID_DEVICE_REQUEST: i32 = -1;
const STATUS_POSSIBLE_DEADLOCK: i32 = -2;
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct HostedDeviceBinding { device_id: u64, instance: usize, pdo_object: u64 }
const RESOURCE_BINDING: HostedDeviceBinding = HostedDeviceBinding { device_id: 9, instance: 1, pdo_object: 0x100 };
const SCALAR_BINDING: HostedDeviceBinding = HostedDeviceBinding { pdo_object: 0, ..RESOURCE_BINDING };
#[derive(Clone, Copy)] struct Resources { binding: Option<HostedDeviceBinding>, target_bank: HostedIrqTargetBank<HostedDeviceBinding> }
#[derive(Debug, PartialEq, Eq)] enum ProviderExportService { Replied(u64), Fenced }
struct Singleton { provider: u32, instance: usize }
struct MarshalState { resource_projection_required: bool }
#[derive(Debug)] struct Status;
impl Status { fn raw(&self) -> i32 { STATUS_INVALID_DEVICE_REQUEST } }
mod nt_status {
    pub(super) type NtStatus = super::Status;
}
impl Status { const DEVICE_NOT_CONNECTED: Self = Self; }
#[derive(Clone, Copy)] struct HostedDpcResourceIdentity;
const HOSTED_INTERFACE_TYPE_INTERNAL: u32 = 0;
static mut CLEAR_FAILS: bool = false;
static mut CLEAR_ATTEMPTS: usize = 0;
static mut ADDRESS_CLEARS: usize = 0;
static mut WRITES: usize = 0;
static mut DMA_FIELDS_CLEARED: u8 = 0;
unsafe fn provider_dma_allocation_records_valid(_: HostedDeviceBinding, _: u64) -> Result<(), Status> {
    panic!("resource-free import must not access canonical DMA allocation records")
}
unsafe fn hosted_dpc_binding_for_resource(_: HostedDpcResourceIdentity, _: usize) -> Option<HostedDeviceBinding> {
    panic!("resource-free import must not resolve a DPC device")
}
static mut RESTORES: usize = 0;
/// The device's canonical record. The page of an interrupt lane has no DMA records to read.
unsafe fn restore_hosted_device_resource_state(binding: HostedDeviceBinding, shared: u64, cnode: u64, _: bool) -> Result<(), Status> {
    assert_eq!((binding, shared, cnode), (RESOURCE_BINDING, 0x4000, 5));
    RESTORES += 1;
    Ok(())
}
unsafe fn clear_hosted_io_port_caps(cnode: u64) -> Result<(), Status> {
    assert_eq!(cnode, 5); CLEAR_ATTEMPTS += 1;
    if CLEAR_FAILS { Err(Status) } else { Ok(()) }
}
unsafe fn clear_shared_address_resources(sh: u64) {
    assert_eq!(sh, 0x4000); ADDRESS_CLEARS += 1;
}
unsafe fn write_volatile<T: Into<u64>>(ptr: *mut T, value: T) {
    assert!((0x4000..0x5000).contains(&(ptr as u64)));
    assert_eq!(value.into(), 0);
    WRITES += 1;
    for (bit, offset) in [SH_DMA_REQUESTED_LEN, SH_DMA_ALLOCATED_VA, SH_DMA_ALLOCATED_LOGICAL, SH_DMA_FREED_LOGICAL].into_iter().enumerate() {
        if ptr as u64 == 0x4000 + offset { DMA_FIELDS_CLEARED |= 1 << bit; }
    }
}
unsafe fn clear_counts() -> (usize, usize, usize) { (CLEAR_ATTEMPTS, ADDRESS_CLEARS, WRITES) }
static mut CANONICAL: Option<HostedDeviceBinding> = None;
static mut RESOURCE_ROW: bool = false;
static mut AMBIENT: Option<HostedDeviceBinding> = None;
static mut PREPARES: usize = 0;
static mut GUARDS: usize = 0;
static mut PROJECTS: usize = 0;
static mut ABORTS: usize = 0;
fn hosted_device_binding_by_device_id(id: u64) -> Option<HostedDeviceBinding> {
    unsafe { CANONICAL.filter(|binding| binding.device_id == id) }
}
unsafe fn hosted_device_resource_state_by_device_id(id: u64) -> Option<()> {
    (RESOURCE_ROW && hosted_device_binding_by_device_id(id).is_some()).then_some(())
}
fn current_hosted_device_dispatch_binding(_: usize) -> Option<HostedDeviceBinding> { unsafe { AMBIENT } }
fn hosted_provider_export_failure(status: i32) -> u64 { status as u32 as u64 }
fn failure(status: i32) -> Result<(), ProviderExportService> {
    Err(ProviderExportService::Replied(hosted_provider_export_failure(status)))
}
struct HostedDeviceDispatchContextGuard;
impl HostedDeviceDispatchContextGuard {
    fn enter(instance: usize, binding: HostedDeviceBinding) -> Result<Self, Status> {
        assert_eq!(instance, binding.instance);
        assert_eq!(hosted_device_binding_by_device_id(binding.device_id), Some(binding));
        unsafe { GUARDS += 1; }
        Ok(Self)
    }
    fn bind_projection_shared(&mut self, shared: u64) -> Result<(), Status> {
        assert!(shared == 0x2000 || shared == 0x4000); Ok(())
    }
}
fn hosted_port_projection_owner(_: u64) -> Option<()> {
    panic!("a successful resource projection cannot query an uncertain CNode")
}
mod hosted_port_projection {
    pub(super) fn retirement_allowed(_: u64, _: ()) -> bool {
        panic!("a successful resource projection cannot own an uncertain CNode")
    }
}
unsafe fn project_provider_resource_state(binding: HostedDeviceBinding, source: u64, target: u64, cnode: u64) -> Result<(), i32> {
    assert_eq!(binding, RESOURCE_BINDING); assert_eq!((source, target, cnode), (0x2000, 0x4000, 5));
    PROJECTS += 1;
    Ok(())
}
static mut REJECTED: usize = 0;
unsafe fn trace_hosted_provider_export_rejection(_: &u32, _: u64, _: u64, _: i32, _: &[u8]) { REJECTED += 1; }
unsafe fn abort_provider_export_marshal_before_dispatch(_: &MarshalState) { ABORTS += 1; }
unsafe fn reset(canonical: Option<HostedDeviceBinding>, row: bool, ambient: Option<HostedDeviceBinding>) {
    CANONICAL = canonical; RESOURCE_ROW = row; AMBIENT = ambient;
    PREPARES = 0; GUARDS = 0; PROJECTS = 0; RESTORES = 0; ABORTS = 0; REJECTED = 0;
    CLEAR_FAILS = false; CLEAR_ATTEMPTS = 0; ADDRESS_CLEARS = 0; WRITES = 0; DMA_FIELDS_CLEARED = 0;
}
unsafe fn counts() -> (usize, usize, usize, usize) { (PREPARES, GUARDS, PROJECTS, ABORTS) }
fn irq(binding: Option<HostedDeviceBinding>, fresh: bool) -> Option<Resources> {
    Some(Resources { binding, target_bank: if fresh { HostedIrqTargetBank::Owned }
        else { HostedIrqTargetBank::nested(None, binding) } })
}
fn nested(binding: Option<HostedDeviceBinding>, projected: HostedDeviceBinding) -> Option<Resources> {
    Some(Resources { binding, target_bank: HostedIrqTargetBank::nested(Some(projected),
        binding.filter(|binding| binding.pdo_object != 0)) })
}
"#;

const CASES: &str = r#"
#[test]
fn canonical_resource_free_scalar_import_uses_no_resource_authority() {
    unsafe {
        for binding in [SCALAR_BINDING, RESOURCE_BINDING] {
            reset(Some(binding), false, None);
            assert_eq!(prepare(irq(Some(binding), true), false), Ok(()));
            assert_eq!(counts(), (1, 0, 0, 0));
        }
    }
}
#[test]
fn required_resource_effect_cannot_enter_without_resource_row() {
    unsafe {
        reset(Some(SCALAR_BINDING), false, None);
        assert_eq!(prepare(irq(Some(SCALAR_BINDING), true), true), failure(STATUS_INVALID_DEVICE_REQUEST));
        assert_eq!(counts(), (1, 0, 0, 1));
        assert_eq!(clear_counts(), (0, 0, 0));
    }
}
#[test]
fn nested_call_brings_its_device_into_a_bank_without_one() {
    unsafe {
        reset(Some(RESOURCE_BINDING), true, None);
        assert_eq!(prepare(irq(Some(RESOURCE_BINDING), false), false), Ok(()));
        assert_eq!(counts(), (1, 2, 0, 0));
        assert_eq!(RESTORES, 1);
    }
}
#[test]
fn resource_free_nested_call_leaves_the_parents_bank_alone() {
    unsafe {
        // The entered parent still owns the resource fields and any port capabilities.
        for binding in [Some(SCALAR_BINDING), None] {
            reset(Some(SCALAR_BINDING), false, None);
            assert_eq!(prepare(nested(binding, RESOURCE_BINDING), false), Ok(()));
            assert_eq!(counts(), (1, 0, 0, 0));
            assert_eq!(clear_counts(), (0, 0, 4), "only the request fields of a finished service");
            assert_eq!(DMA_FIELDS_CLEARED, 0b1111);
        }
    }
}
#[test]
fn nested_call_for_the_projected_device_uses_the_parents_bank() {
    unsafe {
        reset(Some(RESOURCE_BINDING), true, None);
        assert_eq!(prepare(nested(Some(RESOURCE_BINDING), RESOURCE_BINDING), true), Ok(()));
        assert_eq!(counts(), (1, 2, 0, 0), "both contexts name the device; nothing is projected again");
        assert_eq!(clear_counts(), (0, 0, 4));
    }
}
#[test]
fn nested_call_for_another_device_replaces_the_parents() {
    unsafe {
        let other = HostedDeviceBinding { device_id: 8, ..RESOURCE_BINDING };
        reset(Some(RESOURCE_BINDING), true, None);
        assert_eq!(prepare(nested(Some(RESOURCE_BINDING), other), false), Ok(()));
        assert_eq!(counts(), (1, 2, 0, 0));
        assert_eq!(RESTORES, 1);
        assert_eq!(REJECTED, 0);
    }
}
#[test]
fn nested_call_that_requires_resources_needs_a_device() {
    unsafe {
        reset(None, false, None);
        assert_eq!(prepare(nested(None, RESOURCE_BINDING), true), failure(STATUS_INVALID_DEVICE_REQUEST));
        assert_eq!(counts(), (1, 0, 0, 1));
        assert_eq!(clear_counts(), (0, 0, 0));
    }
}
#[test]
fn resource_free_exact_import_does_not_borrow_ambient_primary_authority() {
    unsafe {
        reset(Some(SCALAR_BINDING), false, Some(RESOURCE_BINDING));
        assert_eq!(prepare(irq(Some(SCALAR_BINDING), true), false), failure(STATUS_INVALID_DEVICE_REQUEST));
        assert_eq!(counts(), (0, 0, 0, 0));
    }
}
#[test]
fn stale_canonical_authority_refuses_before_marshal() {
    unsafe {
        reset(Some(RESOURCE_BINDING), true, None);
        assert_eq!(prepare(irq(Some(SCALAR_BINDING), true), false), failure(STATUS_INVALID_DEVICE_REQUEST));
        assert_eq!(counts(), (0, 0, 0, 0));
    }
}
#[test]
fn fresh_exact_resource_bank_preserves_projection() {
    unsafe {
        reset(Some(RESOURCE_BINDING), true, None);
        assert_eq!(prepare(irq(Some(RESOURCE_BINDING), true), true), Ok(()));
        assert_eq!(counts(), (1, 2, 0, 0));
        assert_eq!(RESTORES, 1);
        assert_eq!(DMA_FIELDS_CLEARED, 0b1111);
    }
}
#[test]
fn ordinary_resource_bearing_primary_export_keeps_projection() {
    unsafe {
        reset(Some(RESOURCE_BINDING), true, Some(RESOURCE_BINDING));
        assert_eq!(prepare(None, true), Ok(()));
        assert_eq!(counts(), (1, 1, 1, 0));
        assert_eq!(clear_counts(), (0, 0, 0));
    }
}
#[test]
fn fresh_resource_free_bank_clears_prior_device_before_entry() {
    unsafe {
        reset(Some(SCALAR_BINDING), false, None);
        assert_eq!(prepare(irq(Some(SCALAR_BINDING), true), false), Ok(()));
        assert_eq!(counts(), (1, 0, 0, 0));
        let (caps, addresses, writes) = clear_counts();
        assert_eq!((caps, addresses), (1, 1));
        assert!(writes >= 30, "fresh bank must clear device and transient DMA request/result fields");
        assert_eq!(DMA_FIELDS_CLEARED, 0b1111);
    }
}
#[test]
fn uncertain_physical_clear_fences_and_aborts_unentered_marshal() {
    unsafe {
        reset(Some(SCALAR_BINDING), false, None);
        CLEAR_FAILS = true;
        assert_eq!(prepare(irq(Some(SCALAR_BINDING), true), false), Err(ProviderExportService::Fenced));
        assert_eq!(counts(), (1, 0, 0, 1));
        assert_eq!(clear_counts(), (1, 0, 0));
    }
}
#[test]
fn resource_free_unspecified_irq_can_enter_without_context() {
    unsafe {
        reset(None, false, None);
        assert_eq!(prepare(irq(None, true), false), Ok(()));
        assert_eq!(counts(), (1, 0, 0, 0));
    }
}
"#;
