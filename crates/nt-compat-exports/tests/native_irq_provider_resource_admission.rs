//! #477: a canonical device does not imply a resource-bearing device, and a
//! suspended IRQ lane does not own a fresh physical projection bank. Execute
//! native admission and projection selection around the marshal boundary.

use std::process::Command;

const DRIVER: &str = include_str!("../../../components/ntos-executive/src/driver_launch.rs");
const IRQ: &str = include_str!("../../../components/ntos-executive/src/hosted_irq_broker.rs");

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
    let fixture = format!("{SUPPORT}\n{resource_binding}\n\
        unsafe fn prepare(irq_resources: Option<Resources>, resource_required: bool) -> Result<(), ProviderExportService> {{\n\
        let dependent_index = 1; let dependent_shared = 0x2000; let provider_shared = 0x4000; let provider_cnode = 5;\n\
        let singleton = Singleton {{ provider: 0 }}; let provider_publication_cookie = 17; let provider_export_rva = 0x500;\n\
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
    assert!(import.contains("target_owns_transaction: target.owns_transaction"),
        "selected lane identity alone cannot authorize replacement of a suspended projection");
}

const SUPPORT: &str = r#"
const STATUS_INVALID_DEVICE_REQUEST: i32 = -1;
const STATUS_POSSIBLE_DEADLOCK: i32 = -2;
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct HostedDeviceBinding { device_id: u64, instance: usize, pdo_object: u64 }
const RESOURCE_BINDING: HostedDeviceBinding = HostedDeviceBinding { device_id: 9, instance: 1, pdo_object: 0x100 };
const SCALAR_BINDING: HostedDeviceBinding = HostedDeviceBinding { pdo_object: 0, ..RESOURCE_BINDING };
#[derive(Clone, Copy)] struct Resources { binding: Option<HostedDeviceBinding>, target_owns_transaction: bool }
#[derive(Debug, PartialEq, Eq)] enum ProviderExportService { Replied(u64) }
struct Singleton { provider: u32 }
struct MarshalState { resource_projection_required: bool }
struct Status;
impl Status { fn raw(&self) -> i32 { STATUS_INVALID_DEVICE_REQUEST } }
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
unsafe fn project_provider_resource_state(binding: HostedDeviceBinding, source: u64, target: u64, cnode: u64) -> Result<(), i32> {
    assert_eq!(binding, RESOURCE_BINDING); assert_eq!((source, target, cnode), (0x2000, 0x4000, 5));
    PROJECTS += 1;
    Ok(())
}
fn trace_hosted_provider_export_rejection(_: &u32, _: u64, _: u64, _: i32, _: &[u8]) {}
unsafe fn abort_provider_export_marshal_before_dispatch(_: &MarshalState) { ABORTS += 1; }
unsafe fn reset(canonical: Option<HostedDeviceBinding>, row: bool, ambient: Option<HostedDeviceBinding>) {
    CANONICAL = canonical; RESOURCE_ROW = row; AMBIENT = ambient;
    PREPARES = 0; GUARDS = 0; PROJECTS = 0; ABORTS = 0;
}
unsafe fn counts() -> (usize, usize, usize, usize) { (PREPARES, GUARDS, PROJECTS, ABORTS) }
fn irq(binding: Option<HostedDeviceBinding>, fresh: bool) -> Option<Resources> {
    Some(Resources { binding, target_owns_transaction: fresh })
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
    }
}
#[test]
fn reused_physical_bank_refuses_resource_projection_before_marshal() {
    unsafe {
        reset(Some(RESOURCE_BINDING), true, None);
        assert_eq!(prepare(irq(Some(RESOURCE_BINDING), false), false), failure(STATUS_POSSIBLE_DEADLOCK));
        assert_eq!(counts(), (0, 0, 0, 0));
    }
}
#[test]
fn scalar_import_can_use_depth_local_marshal_in_reused_bank() {
    unsafe {
        reset(Some(SCALAR_BINDING), false, None);
        assert_eq!(prepare(irq(Some(SCALAR_BINDING), false), false), Ok(()));
        assert_eq!(counts(), (1, 0, 0, 0));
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
        assert_eq!(counts(), (1, 2, 1, 0));
    }
}
#[test]
fn ordinary_resource_bearing_primary_export_keeps_projection() {
    unsafe {
        reset(Some(RESOURCE_BINDING), true, Some(RESOURCE_BINDING));
        assert_eq!(prepare(None, true), Ok(()));
        assert_eq!(counts(), (1, 1, 1, 0));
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
