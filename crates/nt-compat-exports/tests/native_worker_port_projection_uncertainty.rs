//! Compile the production physical port-cap projection with uncertain native effects.

use std::process::Command;

const SOURCE: &str = include_str!("../../../components/ntos-executive/src/driver_launch.rs");
const LEDGER: &str =
    include_str!("../../../components/ntos-executive/src/driver_launch/hosted_port_projection.rs");
const PRIMARY_RETIREMENT: &str =
    include_str!("../../../components/ntos-executive/src/hosted_primary_retirement.rs");
const THREAD_RETIREMENT: &str =
    include_str!("../../../components/ntos-executive/src/hosted_thread_resources.rs");

fn section(start: &str, end: &str) -> &'static str {
    let from = SOURCE.find(start).expect("production start marker");
    let tail = &SOURCE[from..];
    &tail[..tail.find(end).expect("production end marker")]
}

#[test]
fn uncertain_native_projection_never_replays_into_the_same_physical_cnode() {
    let projection = section(
        "unsafe fn clear_hosted_io_port_caps(",
        "\nunsafe fn write_hosted_resource_state_projection(",
    );
    let restore = section(
        "unsafe fn restore_hosted_device_resource_state(",
        "\nunsafe fn project_provider_device_dispatch_state(",
    );
    let provider_projection = section(
        "unsafe fn project_provider_resource_state(",
        "\nfn provider_export_result_success(",
    );
    // Execute the actual prepare error classification around the actual resource projection.
    // Stop before any dispatch publication or unrelated success copyouts.
    let classify = section(
        "if irq_resources.is_some() {\n        // The lane's bank comes from the device's canonical record",
        "\n    let image_frames = if provider_inst.image_frames == 0 {",
    );
    let lane = section(
        "unsafe fn project_device_into_irq_lane(",
        "\nunsafe fn ",
    )
    .rsplit_once("\n}\n")
    .expect("complete lane projection")
    .0;
    // The lane's page is not under test here: its fields only need names.
    let mut fields: Vec<&str> = lane
        .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .filter(|word| word.starts_with("SH_"))
        .collect();
    fields.sort_unstable();
    fields.dedup();
    let fields: String = fields.iter().map(|name| format!("const {name}: u64 = 0;\n")).collect();
    let fixture = format!(
        "{SUPPORT}\nmod hosted_port_projection {{\n{LEDGER}\n}}\n{projection}\n{restore}\n{provider_projection}\n\
         {fields}{lane}\n}}\n\
         unsafe fn prepare_binding(binding: HostedDeviceBinding, provider_cnode: u64, private: bool) -> Result<(), ProviderExportService> {{\n\
         let dependent_binding = Some(binding); let dependent_shared = 0x2000; let provider_shared = 0x4000;\n\
         let irq_resources = private.then_some(()); let singleton = Singleton {{ provider: 0 }};\n\
         let provider_publication_cookie = 17; let provider_export_rva = 0x500; let marshal_state = ();\n\
         {classify}\nOk(())\n}}\n{CASES}"
    );
    let directory = std::env::temp_dir().join(format!(
        "nt-port-projection-uncertainty-{}",
        std::process::id()
    ));
    std::fs::create_dir_all(&directory).unwrap();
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
        "port projection fixture compile:\n{}",
        String::from_utf8_lossy(&compiled.stderr)
    );
    let result = Command::new(&binary)
        .arg("--test-threads=1")
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "port projection regression:\n{}{}",
        String::from_utf8_lossy(&result.stdout),
        String::from_utf8_lossy(&result.stderr)
    );
}

#[test]
fn physical_retirement_mismatch_cannot_panic_the_executive() {
    for source in [SOURCE, PRIMARY_RETIREMENT, THREAD_RETIREMENT] {
        assert!(
            !source.contains("assert!(hosted_port_projection::retired("),
            "physical retirement must retain a fenced failure instead of panicking"
        );
    }
}

const SUPPORT: &str = r#"
const CT_IO_PORT_BASE: u64 = 8;
const CT_IO_PORT_CAPACITY: u64 = 16;
const SH_RESOURCE_ADDRESS_KIND_PORT: u8 = 2;
mod allocator { pub fn enter_durable() {} }
#[derive(Clone, Copy)] struct DriverInstance { cnode: u64 }
#[derive(Clone, Copy)] struct SharedAddressResource {
    kind: u8, broker_va_or_root_cap: u64, component_cap: u64,
}
#[derive(Clone, Copy)] struct HostedDeviceResourceState {
    device_id: u64, driver_id: u64, instance: usize, resource: SharedAddressResource,
    projection_domain: HostedDomainIdentity, pdo_object: u64,
}
#[derive(Clone, Copy)] struct DomainId(u64);
impl DomainId { fn raw(self) -> u64 { self.0 } }
#[derive(Clone, Copy)] struct HostedDomainIdentity { domain_id: DomainId, cookie: u64 }
#[derive(Clone, Copy)] struct HostedDeviceBinding {
    device_id: u64, driver_id: u64, instance: usize,
}
fn hosted_state_address_resources(state: &HostedDeviceResourceState) -> &[SharedAddressResource] {
    core::slice::from_ref(&state.resource)
}
mod nt_status {
    #[derive(Debug)] pub enum NtStatus {
        INVALID_DEVICE_REQUEST, OBJECT_NAME_NOT_FOUND, DEVICE_NOT_CONNECTED,
        DEVICE_BUSY, INSUFFICIENT_RESOURCES,
    }
    impl NtStatus { pub fn raw(&self) -> i32 { -1 } }
}
const STATUS_INVALID_DEVICE_REQUEST: i32 = -1;
#[derive(Debug, PartialEq, Eq)] enum ProviderExportService { Replied(u64), Fenced }
struct Singleton { provider: u32 }
fn hosted_provider_export_failure(status: i32) -> u64 { status as u32 as u64 }
fn trace_hosted_provider_export_rejection(_: &u32, _: u64, _: u64, _: i32, _: &[u8]) {}
static mut MARSHAL_ABORTS: usize = 0;
static mut FAIL_DMA_REPLAY: bool = false;
fn abort_provider_export_marshal_before_dispatch(_: &()) { unsafe { MARSHAL_ABORTS += 1; } }
unsafe fn read_hosted_device_resource_state_from_shared(_: HostedDeviceBinding, _: u64) -> HostedDeviceResourceState {
    panic!("fixture uses an exact canonical resource row")
}
unsafe fn copy_provider_mmio_mapping_state(_: u64, _: u64) {}
unsafe fn copy_provider_interrupt_state(_: u64, _: u64) {}
unsafe fn replay_hosted_dma_allocation_records(_: HostedDeviceBinding, _: u64) -> Result<(), nt_status::NtStatus> {
    if FAIL_DMA_REPLAY { Err(nt_status::NtStatus::INVALID_DEVICE_REQUEST) } else { Ok(()) }
}
unsafe fn write_volatile<T>(_: *mut T, _: T) {}
const HOSTED_INTERFACE_TYPE_INTERNAL: u32 = 0;
fn clear_shared_address_resources(_: u64) {}
fn clear_provider_dma_request_state(_: u64) {}
unsafe fn project_provider_dma_state(_: HostedDeviceBinding, _: u64, _: u64) -> Result<(), i32> { Ok(()) }
fn hosted_io_port_cap_effect_pending(_: HostedDeviceBinding, _: u64) -> bool { false }
const CNODE_COUNT: usize = 16;
static mut CNODES: [[u64; 32]; CNODE_COUNT] = [[0; 32]; CNODE_COUNT];
static mut PHYSICAL_GENERATION: [u64; CNODE_COUNT] = [1; CNODE_COUNT];
static mut PHYSICAL_DOMAIN: [u64; CNODE_COUNT] = [1; CNODE_COUNT];
static mut FAIL_TARGET_CNODE: u64 = 2;
static mut DELETE_CALLS: u64 = 0;
static mut COPY_CALLS: u64 = 0;
static mut FAIL_DELETE_AFTER_EFFECT: bool = false;
static mut FAIL_COPY_AFTER_EFFECT: bool = false;
static mut PUBLISHED: u64 = 0;
fn cnode_delete_in_cnode_r(cnode: u64, slot: u64) -> u64 {
    unsafe {
        DELETE_CALLS += 1;
        CNODES[cnode as usize][slot as usize] = 0;
        if FAIL_DELETE_AFTER_EFFECT && cnode == FAIL_TARGET_CNODE {
            FAIL_DELETE_AFTER_EFFECT = false;
            return 1;
        }
    }
    0
}
fn cnode_copy_at_r(cnode: u64, slot: u64, cap: u64) -> u64 {
    unsafe {
        COPY_CALLS += 1;
        CNODES[cnode as usize][slot as usize] = cap;
        if FAIL_COPY_AFTER_EFFECT && cnode == FAIL_TARGET_CNODE {
            FAIL_COPY_AFTER_EFFECT = false;
            return 1;
        }
    }
    0
}
unsafe fn hosted_device_resource_state_by_device_id(device_id: u64) -> Option<HostedDeviceResourceState> {
    (device_id == 7 || device_id == 8).then_some(HostedDeviceResourceState {
        device_id, driver_id: 11, instance: 0, pdo_object: device_id * 10,
        projection_domain: HostedDomainIdentity {
            domain_id: DomainId(1), cookie: if device_id == 7 { 11 } else { 22 },
        },
        resource: SharedAddressResource {
            kind: SH_RESOURCE_ADDRESS_KIND_PORT,
            broker_va_or_root_cap: 0xA, component_cap: CT_IO_PORT_BASE,
        },
    })
}
fn instance_by_driver_id(driver_id: u64) -> Option<(usize, DriverInstance)> {
    (driver_id == 11).then_some((0, DriverInstance { cnode: 1 }))
}
unsafe fn hosted_port_projection_owner(cnode: u64) -> Option<hosted_port_projection::PhysicalOwner> {
    (cnode != 0 && cnode < CNODE_COUNT as u64 && PHYSICAL_GENERATION[cnode as usize] != 0).then(||
        hosted_port_projection::PhysicalOwner::Primary {
            instance: cnode as usize, domain_id: PHYSICAL_DOMAIN[cnode as usize],
            cookie: PHYSICAL_GENERATION[cnode as usize], tcb: cnode,
        })
}
unsafe fn write_hosted_resource_state_projection(_: u64, _: HostedDeviceResourceState, _: bool) {
    PUBLISHED += 1;
}
fn print_str(_: &[u8]) {}
fn print_u64(_: u64) {}
fn binding() -> HostedDeviceBinding {
    HostedDeviceBinding { device_id: 7, driver_id: 11, instance: 0 }
}
fn sibling_binding() -> HostedDeviceBinding {
    HostedDeviceBinding { device_id: 8, driver_id: 11, instance: 0 }
}
unsafe fn reset() {
    CNODES = [[0; 32]; CNODE_COUNT];
    PHYSICAL_GENERATION = [1; CNODE_COUNT];
    PHYSICAL_DOMAIN = [1; CNODE_COUNT];
    MARSHAL_ABORTS = 0;
    FAIL_DMA_REPLAY = false;
    FAIL_TARGET_CNODE = 2;
    DELETE_CALLS = 0;
    COPY_CALLS = 0;
    FAIL_DELETE_AFTER_EFFECT = false;
    FAIL_COPY_AFTER_EFFECT = false;
    PUBLISHED = 0;
}
"#;

const CASES: &str = r#"
#[test]
fn uncertain_delete_quarantines_the_exact_cnode_without_replay() {
    unsafe {
        reset();
        FAIL_TARGET_CNODE = 3;
        CNODES[3][CT_IO_PORT_BASE as usize] = 0xB;
        FAIL_DELETE_AFTER_EFFECT = true;
        assert!(restore_hosted_device_resource_state(binding(), 100, 3, false).is_err());
        assert_eq!(CNODES[3][CT_IO_PORT_BASE as usize], 0,
            "delete took effect despite the nonzero result");
        assert_eq!(PUBLISHED, 0);
        let calls = (DELETE_CALLS, COPY_CALLS);
        assert!(restore_hosted_device_resource_state(binding(), 100, 3, false).is_err());
        assert_eq!((DELETE_CALLS, COPY_CALLS), calls,
            "uncertain physical CNode delete must not be replayed");
        assert!(clear_hosted_io_port_caps(3).is_err(),
            "a DPC cleanup cannot erase an uncertain prior projection");
        assert_eq!((DELETE_CALLS, COPY_CALLS), calls);
        restore_hosted_device_resource_state(binding(), 101, 4, false).unwrap();
        assert_eq!(CNODES[4][CT_IO_PORT_BASE as usize], 0xA,
            "a distinct physical CNode remains independently usable");
    }
}
#[test]
fn uncertain_copy_retains_possible_child_cap_and_never_cleans_or_replays() {
    unsafe {
        reset();
        FAIL_COPY_AFTER_EFFECT = true;
        assert!(restore_hosted_device_resource_state(binding(), 100, 2, false).is_err());
        assert_eq!(CNODES[2][CT_IO_PORT_BASE as usize], 0xA,
            "copy may have installed the derived child cap");
        assert_eq!(DELETE_CALLS, CT_IO_PORT_CAPACITY,
            "uncertain copy must not trigger a blind cleanup pass");
        assert_eq!(PUBLISHED, 0);
        let calls = (DELETE_CALLS, COPY_CALLS);
        assert!(restore_hosted_device_resource_state(binding(), 100, 2, false).is_err());
        assert_eq!((DELETE_CALLS, COPY_CALLS), calls,
            "uncertain copy must not be overwritten by a later bank");
        assert!(clear_hosted_io_port_caps(2).is_err(),
            "a DPC cleanup cannot discard a possibly installed child cap");
        assert_eq!((DELETE_CALLS, COPY_CALLS), calls);
    }
}
#[test]
fn uncertain_old_owner_blocks_numeric_cnode_reuse_without_retirement() {
    unsafe {
        reset();
        FAIL_TARGET_CNODE = 5;
        FAIL_COPY_AFTER_EFFECT = true;
        assert!(restore_hosted_device_resource_state(binding(), 100, 5, false).is_err());
        let calls = (DELETE_CALLS, COPY_CALLS);
        // Model a new owner being assigned the same root slot without proof that the
        // previous physical CNode and its possibly installed child cap retired.
        PHYSICAL_GENERATION[5] = 2;
        CNODES[5] = [0; 32];
        assert!(restore_hosted_device_resource_state(binding(), 200, 5, false).is_err());
        assert_eq!((DELETE_CALLS, COPY_CALLS), calls,
            "a new generation cannot inherit a quarantined numeric CNode slot");
        assert_eq!(PUBLISHED, 0);
    }
}
#[test]
fn uncertain_replacement_retains_prior_and_incoming_device_generations() {
    unsafe {
        reset();
        FAIL_TARGET_CNODE = 6;
        restore_hosted_device_resource_state(binding(), 100, 6, false).unwrap();
        FAIL_DELETE_AFTER_EFFECT = true;
        assert!(restore_hosted_device_resource_state(sibling_binding(), 200, 6, false).is_err());
        assert!(hosted_port_projection::quarantines_domain(
            HostedDomainIdentity { domain_id: DomainId(1), cookie: 11 }));
        assert!(hosted_port_projection::quarantines_domain(
            HostedDomainIdentity { domain_id: DomainId(1), cookie: 22 }));
        let owner = hosted_port_projection_owner(6).unwrap();
        assert!(!hosted_port_projection::retirement_allowed(6, owner));
        assert!(!hosted_port_projection::retired(6, owner));
    }
}
#[test]
fn acknowledged_retirement_releases_a_physical_cnode_for_new_generation() {
    unsafe {
        reset();
        restore_hosted_device_resource_state(binding(), 100, 7, false).unwrap();
        let owner = hosted_port_projection_owner(7).unwrap();
        assert!(hosted_port_projection::retirement_allowed(7, owner));
        assert!(hosted_port_projection::retired(7, owner));
        PHYSICAL_GENERATION[7] = 2;
        CNODES[7] = [0; 32];
        restore_hosted_device_resource_state(binding(), 200, 7, false).unwrap();
        assert_eq!(CNODES[7][CT_IO_PORT_BASE as usize], 0xA);
    }
}
#[test]
fn provider_projection_retains_both_dependent_bank_and_physical_owner_domains() {
    unsafe {
        reset();
        PHYSICAL_DOMAIN[1] = 2;
        FAIL_TARGET_CNODE = 1;
        FAIL_COPY_AFTER_EFFECT = true;
        assert!(restore_hosted_device_resource_state(binding(), 100, 1, false).is_err());
        assert_eq!(CNODES[1][CT_IO_PORT_BASE as usize], 0xA,
            "an admitted provider may receive a dependent domain's canonical port cap");
        assert!(hosted_port_projection::quarantines_domain(
            HostedDomainIdentity { domain_id: DomainId(1), cookie: 11 }),
            "uncertain projection must fence the dependent's canonical cap lifetime");
        assert!(hosted_port_projection::quarantines_domain(
            HostedDomainIdentity { domain_id: DomainId(2), cookie: 1 }),
            "uncertain projection must fence the provider's physical owner lifetime");
        let calls = (DELETE_CALLS, COPY_CALLS);
        assert!(restore_hosted_device_resource_state(binding(), 100, 1, false).is_err());
        assert_eq!((DELETE_CALLS, COPY_CALLS), calls,
            "a cross-domain provider's uncertain native effect cannot replay");
    }
}
#[test]
fn private_irq_uncertain_delete_fences_unpublished_child() {
    unsafe {
        reset();
        FAIL_TARGET_CNODE = 9;
        CNODES[9][CT_IO_PORT_BASE as usize] = 0xB;
        FAIL_DELETE_AFTER_EFFECT = true;
        assert_eq!(prepare_binding(binding(), 9, true), Err(ProviderExportService::Fenced));
        assert_eq!(CNODES[9][CT_IO_PORT_BASE as usize], 0);
        assert_eq!((MARSHAL_ABORTS, PUBLISHED), (1, 0));
        assert!(!hosted_port_projection::retirement_allowed(9, hosted_port_projection_owner(9).unwrap()));
        let calls = (DELETE_CALLS, COPY_CALLS);
        assert_eq!(prepare_binding(binding(), 9, true), Err(ProviderExportService::Fenced));
        assert_eq!((DELETE_CALLS, COPY_CALLS), calls);
    }
}
#[test]
fn private_irq_uncertain_copy_fences_unpublished_child() {
    unsafe {
        reset();
        FAIL_TARGET_CNODE = 10;
        FAIL_COPY_AFTER_EFFECT = true;
        assert_eq!(prepare_binding(binding(), 10, true), Err(ProviderExportService::Fenced));
        assert_eq!(CNODES[10][CT_IO_PORT_BASE as usize], 0xA);
        assert_eq!((MARSHAL_ABORTS, PUBLISHED), (1, 0));
        assert!(!hosted_port_projection::retirement_allowed(10, hosted_port_projection_owner(10).unwrap()));
    }
}
#[test]
fn private_irq_definite_preflight_refusal_replies_and_leaves_no_cap() {
    unsafe {
        reset();
        let stale = HostedDeviceBinding { driver_id: 12, ..binding() };
        CNODES[11][CT_IO_PORT_BASE as usize] = 0xB;
        assert_eq!(prepare_binding(stale, 11, true), Err(ProviderExportService::Replied(hosted_provider_export_failure(-1))));
        assert_eq!(COPY_CALLS, 0);
        assert_eq!(CNODES[11][CT_IO_PORT_BASE as usize], 0, "an earlier call's port cap is gone");
        assert_eq!((MARSHAL_ABORTS, PUBLISHED), (1, 0));
        assert!(hosted_port_projection::retirement_allowed(11, hosted_port_projection_owner(11).unwrap()));
    }
}
#[test]
fn private_irq_import_does_not_read_the_callers_dma_records() {
    unsafe {
        reset();
        FAIL_DMA_REPLAY = true;
        assert_eq!(prepare_binding(binding(), 12, true), Ok(()));
        assert_eq!(CNODES[12][CT_IO_PORT_BASE as usize], 0xA);
        assert_eq!((MARSHAL_ABORTS, PUBLISHED), (0, 1));
        assert!(hosted_port_projection::retirement_allowed(12, hosted_port_projection_owner(12).unwrap()));
    }
}
#[test]
fn ordinary_projection_keeps_its_existing_preentry_reply_contract() {
    unsafe {
        reset();
        FAIL_TARGET_CNODE = 13;
        FAIL_COPY_AFTER_EFFECT = true;
        assert_eq!(prepare_binding(binding(), 13, false), Err(ProviderExportService::Replied(hosted_provider_export_failure(-1))));
        assert_eq!((MARSHAL_ABORTS, PUBLISHED), (1, 0));
        assert!(!hosted_port_projection::retirement_allowed(13, hosted_port_projection_owner(13).unwrap()));
    }
}
#[test]
fn private_irq_independent_cnode_can_still_publish() {
    unsafe {
        reset();
        FAIL_TARGET_CNODE = 15;
        FAIL_COPY_AFTER_EFFECT = true;
        assert!(restore_hosted_device_resource_state(binding(), 100, 15, false).is_err());
        assert_eq!(prepare_binding(binding(), 14, true), Ok(()));
        assert_eq!((MARSHAL_ABORTS, PUBLISHED), (0, 1));
        assert!(hosted_port_projection::retirement_allowed(14, hosted_port_projection_owner(14).unwrap()));
        assert!(!hosted_port_projection::retirement_allowed(15, hosted_port_projection_owner(15).unwrap()));
    }
}
#[test]
fn unresolved_ticket_finish_keeps_the_native_attempt_fenced_without_panic() {
    unsafe {
        reset();
        FAIL_TARGET_CNODE = 8;
        FAIL_COPY_AFTER_EFFECT = true;
        let owner = hosted_port_projection_owner(8).unwrap();
        let state = hosted_device_resource_state_by_device_id(7).unwrap();
        let ticket = hosted_port_projection::Ticket::begin(owner, 8, Some(state)).unwrap();
        assert!(ticket.copy(CT_IO_PORT_BASE, 0xA).is_err());
        let calls = (DELETE_CALLS, COPY_CALLS);
        assert!(std::panic::catch_unwind(|| ticket.finish()).is_ok(),
            "a retained native attempt must not panic the userspace executive");
        assert!(hosted_port_projection::Ticket::begin(owner, 8, Some(state)).is_err());
        assert_eq!((DELETE_CALLS, COPY_CALLS), calls,
            "the unresolved native effect must not be replayed");
    }
}
"#;
