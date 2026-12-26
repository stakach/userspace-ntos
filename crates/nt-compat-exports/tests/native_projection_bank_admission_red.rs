//! #494: projection preparation must establish exact local lane and request-bank readiness
//! before publishing any shared request words, including on a no-entry refusal.

use std::process::Command;

const DRIVER: &str = include_str!("../../../components/ntos-executive/src/driver_launch.rs");
const UPPER: &str = include_str!("../../../components/ntos-executive/src/hosted_upper_filter_add_device.rs");
const ADD_DEVICE: &str = include_str!("../../../components/ntos-executive/src/hosted_add_device_continuation.rs");
const ROLLBACK: &str = include_str!("../../../components/ntos-executive/src/hosted_add_device_rollback.rs");
const DXG: &str = include_str!("../../../components/ntos-executive/src/hosted_dxg_registration.rs");
const PREPARATION: &str = include_str!("../../../components/ntos-executive/src/hosted_add_device_continuation/preparation.rs");
const LEASES: &str = include_str!("../../nt-user-host/src/durable_context_lease.rs");
const OWNER_TABLE: &str = include_str!("../../nt-user-host/src/retained_owner_table.rs");

fn item<'a>(source: &'a str, marker: &str) -> &'a str {
    let start = source.find(marker).unwrap_or_else(|| panic!("missing {marker}"));
    let open = start + source[start..].find('{').expect("item body");
    let mut depth = 0usize;
    for (offset, byte) in source.as_bytes()[open..].iter().enumerate() {
        match byte {
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 {
                    return &source[start..=open + offset];
                }
            }
            _ => {}
        }
    }
    panic!("unterminated {marker}");
}

fn statement<'a>(source: &'a str, marker: &str) -> &'a str {
    let start = source.find(marker).unwrap_or_else(|| panic!("missing {marker}"));
    let end = start + source[start..].find(';').expect("statement boundary");
    &source[start..=end]
}

struct FixtureDirectory(std::path::PathBuf);
impl Drop for FixtureDirectory {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn actual_projection_preparation_refuses_before_overwriting_retained_bank() {
    let mut fixture = SUPPORT
        .replace("ACTUAL_ADD_DEVICE_PROJECTION", item(ADD_DEVICE, "pub(super) unsafe fn authorizes_projection("))
        .replace("ACTUAL_BANK_AUTHORITY", item(ADD_DEVICE, "pub(super) unsafe fn add_device_bank_authorizes("))
        .replace("ACTUAL_ROLLBACK_PROJECTION", item(ROLLBACK, "pub(super) unsafe fn authorizes_projection("))
        .replace("ACTUAL_DXG_AUTHORITY", item(ROLLBACK, "pub(super) struct DxgProjectionAuthority"))
        .replace("ACTUAL_DXG_CAPTURE", item(ROLLBACK, "pub(super) unsafe fn capture_dxg_projection_authority("))
        .replace("ACTUAL_DXG_CHECK", item(ROLLBACK, "pub(super) unsafe fn authorizes_dxg_projection("));
    for name in ["SH_DRVOBJ", "SH_REQ_MAJOR", "SH_REQ_MINOR", "SH_REQ_FSCTL", "SH_REQ_INLEN",
        "SH_REQ_OUTLEN", "SH_REQ_FILEID", "SH_REQ_STATUS", "SH_REQ_INFO", "FSD_DISPATCH_LABEL"]
    {
        fixture.push_str(statement(DRIVER, &format!("pub const {name}:")));
        fixture.push('\n');
    }
    fixture.push_str("extern crate alloc;\nmod retained_owner_table {\n");
    fixture.push_str(OWNER_TABLE);
    fixture.push_str("\n}\nmod durable_context_lease {\n");
    fixture.push_str(LEASES);
    fixture.push_str("\n}\n");
    fixture.push_str(&item(DRIVER, "unsafe fn retained_hosted_irp_bank_owner(")
        .replacen("retained_hosted_irp_bank_owner(", "actual_retained_hosted_irp_bank_owner(", 1));
    fixture.push('\n');
    let prepare = item(DRIVER, "unsafe fn prepare_device_projection_control_for_instance(");
    let call_tail = if prepare[..prepare.find('{').unwrap()].contains("ProjectionBankAuthority") {
        fixture.push_str(item(DRIVER, "enum ProjectionBankAuthority"));
        fixture.push('\n');
        let implementation = if DRIVER.contains("impl ProjectionBankAuthority") {
            "impl ProjectionBankAuthority"
        } else {
            "impl<'a> ProjectionBankAuthority"
        };
        fixture.push_str(item(DRIVER, implementation));
        fixture.push('\n');
        ", authority"
    } else {
        // The old preparation takes no authority. Execute the same real function
        // with the old signature, so the owned-bank controls genuinely fail.
        fixture.push_str("enum ProjectionBankAuthority<'a> { Independent, AddDevice(&'a hosted_add_device_continuation::AddDeviceBanks), Rollback(&'a hosted_add_device_rollback::Reservation) }\n");
        ""
    };
    fixture.push_str(item(DRIVER, "unsafe fn admissible_primary_route("));
    fixture.push_str(item(DRIVER, "unsafe fn admit_device_projection_control("));
    fixture.push('\n');
    fixture.push_str(prepare);
    fixture.push('\n');
    fixture.push_str(&format!(
        "fn prepare_with(authority: ProjectionBankAuthority<'_>) -> Result<(spawn_hosts::PumpChannel, u64), nt_status::NtStatus> {{\n\
         let projection = hosted_upper_filter_projection::PreparedUpperFilterProjection {{ lower_stack_size: 3, lower_object: 0x4000, lower_type: 4, lower_flags: 5, lower_characteristics: 6 }};\n\
         unsafe {{ prepare_device_projection_control_for_instance(INSTANCE, 0x3000, 0x10, 0x5000, 0x6000, false, Some(projection){call_tail}) }}\n}}\n"
    ));
    // Before the DXG callback has an authority variant, the actual independent
    // preparation refuses the dual-page AddDevice lease. Exercise that old path
    // directly on the baseline and the typed path once available.
    let dxg_call = if DRIVER.contains("DxgCallback(") {
        "ProjectionBankAuthority::DxgCallback(authority)"
    } else {
        "ProjectionBankAuthority::Independent"
    };
    fixture.push_str(&format!(
        "fn prepare_dxg(authority: &hosted_add_device_rollback::DxgProjectionAuthority) -> Result<(spawn_hosts::PumpChannel, u64), nt_status::NtStatus> {{ prepare_with({dxg_call}) }}\n"
    ));
    fixture.push_str(CASES);

    let directory = FixtureDirectory(std::env::temp_dir().join(format!(
        "nt-projection-bank-admission-{}-{}",
        std::process::id(),
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos(),
    )));
    std::fs::create_dir(&directory.0).unwrap();
    let input = directory.0.join("fixture.rs");
    let binary = directory.0.join("fixture-tests");
    std::fs::write(&input, fixture).unwrap();
    let compiled = Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .args(["--edition=2021", "--test", "-Awarnings"])
        .arg(&input)
        .arg("-o")
        .arg(&binary)
        .output()
        .unwrap();
    assert!(compiled.status.success(), "projection preparation fixture compile:\n{}",
        String::from_utf8_lossy(&compiled.stderr));
    let run = Command::new(&binary).arg("--test-threads=1").output().unwrap();
    assert!(run.status.success(), "projection preparation regression:\n{}{}",
        String::from_utf8_lossy(&run.stdout), String::from_utf8_lossy(&run.stderr));
}

const SUPPORT: &str = r#"
use std::sync::{Mutex, atomic::{AtomicBool, AtomicU64, Ordering}};

mod nt_status {
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub struct NtStatus(pub i32);
    impl NtStatus {
        pub const DEVICE_NOT_CONNECTED: Self = Self(0xc000_009du32 as i32);
        pub const INVALID_HANDLE: Self = Self(0xc000_0008u32 as i32);
        pub const INVALID_DEVICE_REQUEST: Self = Self(0xc000_0010u32 as i32);
        pub const DEVICE_BUSY: Self = Self(0x8000_0011u32 as i32);
        pub const INSUFFICIENT_RESOURCES: Self = Self(0xc000_009au32 as i32);
        pub const UNSUCCESSFUL: Self = Self(0xc000_0001u32 as i32);
    }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Lane { index: u16, generation: u64 }
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Identity { executor: u64, lane: Lane }
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Route { identity: Identity }
impl Route {
    fn identity(self) -> Identity { self.identity }
    fn badge(self) -> u64 { 1152921504606847005 }
}
const TARGET: Route = Route { identity: Identity {
    executor: TCB, lane: Lane { index: 25, generation: 1 },
} };
const INSTANCE: usize = 16;
const TCB: u64 = 258237;
const PML4: u64 = 0x3e70a;
const REPLY: u64 = 82324;
const SHARED: u64 = 0x1000;
const CODE: u64 = 0x2000;
const DOMAIN: u64 = 1099511627794;
const DRIVER_ID: u64 = 41;
const DEPENDENT_DRIVER_ID: u64 = 42;
static TARGET_DOMAIN: AtomicU64 = AtomicU64::new(DOMAIN);
static TARGET_SHARED: AtomicU64 = AtomicU64::new(SHARED);
static TARGET_FAULTED: AtomicBool = AtomicBool::new(false);
static ROUTE_EXISTS: AtomicBool = AtomicBool::new(true);
static WINDOW_EXISTS: AtomicBool = AtomicBool::new(true);
static READINESS: AtomicU64 = AtomicU64::new(0);
static ADMISSION_QUERIES: AtomicU64 = AtomicU64::new(0);

static BANK_QUERIES: AtomicU64 = AtomicU64::new(0);
static WRITES: Mutex<Vec<(u64, u64)>> = Mutex::new(Vec::new());

#[derive(Clone, Copy)] struct MapCapBank { owner: u16 }
#[derive(Clone, Copy)] struct DriverInstance {
    fault_ep: u64, pml4: u64, reply_cap: u64, tcb: u64,
    exec_shared_va: u64, map_cap_bank: MapCapBank, faulted: bool,
}
fn instance(index: usize) -> Option<DriverInstance> {
    match index {
        INSTANCE => Some(DriverInstance { fault_ep: 9, pml4: PML4,
            reply_cap: REPLY, tcb: TCB, exec_shared_va: TARGET_SHARED.load(Ordering::SeqCst),
            map_cap_bank: MapCapBank { owner: 8 }, faulted: TARGET_FAULTED.load(Ordering::SeqCst) }),
        DEPENDENT if DEPENDENT_LIVE.load(Ordering::SeqCst) => Some(DriverInstance {
            fault_ep: 10, pml4: PML4 + 1, reply_cap: REPLY + 1,
            tcb: TCB + 1, exec_shared_va: DEPENDENT_SHARED.load(Ordering::SeqCst),
            map_cap_bank: MapCapBank { owner: 9 }, faulted: DEPENDENT_FAULTED.load(Ordering::SeqCst) }),
        _ => None,
    }
}
fn instance_by_driver_id(id: u64) -> Option<(usize, DriverInstance)> {
    let index = match id {
        DRIVER_ID => INSTANCE,
        DEPENDENT_DRIVER_ID => DEPENDENT,
        _ => return None,
    };
    Some((index, instance(index)?))
}
fn instance_domain_identity(inst: DriverInstance) -> Option<u64> {
    match (inst.tcb, inst.pml4) {
        (TCB, PML4) => Some(TARGET_DOMAIN.load(Ordering::SeqCst)),
        (tcb, pml4) if tcb == TCB + 1 && pml4 == PML4 + 1 => Some(DEPENDENT_CURRENT_DOMAIN.load(Ordering::SeqCst)),
        _ => None,
    }
}
struct ExecVaWindow { code_va: u64 }
impl ExecVaWindow {
    fn try_for_instance(index: usize) -> Option<Self> {
        assert_eq!(index, INSTANCE);
        WINDOW_EXISTS.load(Ordering::SeqCst).then_some(Self { code_va: CODE })
    }
}
mod hosted_ingress_sources {
    use super::*;
    pub fn primary_route(index: usize) -> Option<Route> {
        assert_eq!(index, INSTANCE);
        ROUTE_EXISTS.load(Ordering::SeqCst).then_some(TARGET)
    }
}
mod nt_component_suspension {
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub enum AdmissionRefusal { ReplyAliased }
    pub mod peer_registry { pub type PeerRoute = crate::Route; }
}
mod spawn_hosts {
    use super::*;
    #[derive(Clone, Copy, Debug, Eq, PartialEq)] pub enum InitialAction { ReplyRequest }
    #[derive(Clone, Copy, Debug, Eq, PartialEq)] pub enum ReqKind { Irp }
    #[derive(Clone, Copy, Debug)] pub struct HostCaps { pub dispatch_server: bool, pub kind: ReqKind }
    impl Default for HostCaps {
        fn default() -> Self { Self { dispatch_server: false, kind: ReqKind::Irp } }
    }
    #[derive(Clone, Copy, Debug)] pub struct PumpChannel {
        pub fault_ep: u64, pub pml4: u64, pub physical_domain: Option<u64>,
        pub ingress_route: Option<Route>, pub code_va: u64, pub image_frames: u64,
        pub exec_code_va: u64, pub root_image_rights: u64, pub root_image_map_owner: u16,
        pub shared_va: u64, pub dispatch_label: u64, pub demand_cap: u64, pub trace_faults: bool,
        pub initial: InitialAction, pub tcb: u64, pub reply_cap: u64, pub child_work_capable: bool,
        pub client_pi: u64, pub client_generation: u64, pub logical_caller: Option<()>,
        pub kernel_caller: Option<()>, pub caps: HostCaps,
    }
    pub mod shared_ingress { pub mod owner { pub mod runtime {
        use crate::*;
        #[derive(Clone, Copy, Debug, Eq, PartialEq)]
        pub enum Error { PhysicalIdentity }
        pub unsafe fn local_admission_readiness(route: Route)
            -> Result<Result<(), nt_component_suspension::AdmissionRefusal>, Error> {
            assert_eq!(route, TARGET, "query only the exact primary route");
            assert!(WRITES.lock().unwrap().is_empty(), "readiness precedes shared writes");
            ADMISSION_QUERIES.fetch_add(1, Ordering::SeqCst);
            match READINESS.load(Ordering::SeqCst) {
                0 => Ok(Ok(())),
                1 => Ok(Err(nt_component_suspension::AdmissionRefusal::ReplyAliased)),
                _ => Err(Error::PhysicalIdentity),
            }
        }
    } } }
}
use spawn_hosts::shared_ingress::owner::runtime;

mod hosted_upper_filter_projection {
    #[derive(Clone, Copy, Debug)] pub struct PreparedUpperFilterProjection {
        pub lower_stack_size: u8, pub lower_object: u64, pub lower_type: u32,
        pub lower_flags: u32, pub lower_characteristics: u32,
    }
}
// Minimal native adapter shapes. The canonical lease table and actual bank-owner
// lookup are compiled below; the exact ticket's generation is never inferred
// from the numeric bank or transfer ID.
const DEPENDENT: usize = 17;
const DEPENDENT_BANK: u64 = 0x9000;
const DEPENDENT_DOMAIN: u64 = 1099511627795;
static DEPENDENT_LIVE: AtomicBool = AtomicBool::new(true);
static DEPENDENT_CURRENT_DOMAIN: AtomicU64 = AtomicU64::new(DEPENDENT_DOMAIN);
static DEPENDENT_SHARED: AtomicU64 = AtomicU64::new(DEPENDENT_BANK);
static DEPENDENT_FAULTED: AtomicBool = AtomicBool::new(false);
enum ProjectedRequestorProvenance { ThreadlessKernel, Caller }
struct ActiveHostedIrpTransfer {
    shared_va: u64, secondary_shared_va: Option<u64>, transfer_id: u64,
    source_instance: usize, source_domain: Option<u64>,
    requestor_provenance: ProjectedRequestorProvenance,
}
type ActiveHostedIrpTransferTicket = retained_owner_table::RetainedOwnerTicket<(u64, u64, usize)>;
type ActiveHostedIrpTransferLeases =
    durable_context_lease::DurableContextLeases<(u64, u64, usize), ActiveHostedIrpTransfer>;
static mut ACTIVE_HOSTED_IRP_TRANSFERS: Option<ActiveHostedIrpTransferLeases> = None;
struct SuspendedActiveHostedIrpTransfer { ticket: ActiveHostedIrpTransferTicket }
type HostedDomainIdentity = u64;

mod nt_io_manager {
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub struct DeviceId(pub u64);
    impl DeviceId {
        pub fn raw(self) -> u64 { self.0 }
    }
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub struct HostedDevicePointerRegistration {
        pub manager: u64,
        pub sequence: u64,
        pub domain: u64,
        pub address: u64,
        pub device: DeviceId,
    }
    impl HostedDevicePointerRegistration {
        pub fn address(self) -> u64 { self.address }
        pub fn device_id(self) -> DeviceId { self.device }
    }
}
use nt_io_manager::HostedDevicePointerRegistration;
const PROVIDER_PDO: HostedDevicePointerRegistration = HostedDevicePointerRegistration {
    manager: 1, sequence: 5, domain: DEPENDENT_DOMAIN,
    address: 0x11000, device: nt_io_manager::DeviceId(91),
};
static PDO_REGISTRATION: Mutex<Option<HostedDevicePointerRegistration>> = Mutex::new(None);
struct FixtureIoManager;
impl FixtureIoManager {
    fn hosted_device_pointer_registration(&mut self, domain: u64, address: u64)
        -> Option<HostedDevicePointerRegistration> {
        (*PDO_REGISTRATION.lock().unwrap())
            .filter(|pdo| pdo.domain == domain && pdo.address == address)
    }
}
fn io_manager_mut() -> FixtureIoManager { FixtureIoManager }
mod hosted_add_device_continuation {
    use super::*;
    pub(super) struct AddDeviceBanks { pub ticket: Option<SuspendedActiveHostedIrpTransfer> }
    impl AddDeviceBanks {
        ACTUAL_ADD_DEVICE_PROJECTION
    }
    ACTUAL_BANK_AUTHORITY
}
mod hosted_add_device_rollback {
    use super::*;
    pub(super) struct Reservation(pub u64);
    #[derive(PartialEq, Eq)]
    pub(super) enum Phase { Preparing, Dispatching }
    pub(super) struct Owner {
        pub id: u64,
        pub phase: Phase,
        pub bank_ticket: Option<SuspendedActiveHostedIrpTransfer>,
        pub driver_id: u64,
        pub instance: usize,
        pub domain: u64,
        pub registry_shared: u64,
        pub provider_registry_shared: Option<u64>,
        pub dispatch_context_held: bool,
        pub pdo_registration: Option<HostedDevicePointerRegistration>,
        pub pdo: u64,
        pub pdo_id: u64,
    }
    static mut OWNERS: Vec<Owner> = Vec::new();
    pub(super) unsafe fn owners() -> &'static mut Vec<Owner> {
        &mut *core::ptr::addr_of_mut!(OWNERS)
    }
    ACTUAL_ROLLBACK_PROJECTION
    ACTUAL_DXG_AUTHORITY
    ACTUAL_DXG_CAPTURE
    ACTUAL_DXG_CHECK
}
fn retain_bank(primary: u64, secondary: Option<u64>, source_instance: usize)
    -> ActiveHostedIrpTransferTicket {
    unsafe {
        let transfers = (*core::ptr::addr_of_mut!(ACTIVE_HOSTED_IRP_TRANSFERS)).as_mut().unwrap();
        let reservation = transfers.reserve().unwrap();
        let row = ActiveHostedIrpTransfer { shared_va: primary, secondary_shared_va: secondary,
            transfer_id: 7, source_instance,
            source_domain: instance(source_instance).and_then(instance_domain_identity),
            requestor_provenance: ProjectedRequestorProvenance::ThreadlessKernel };
        transfers.retain_exclusive_by(reservation, (primary, 7, source_instance), row,
            |held| held.shared_va == primary || held.secondary_shared_va == Some(primary)
                || secondary.is_some_and(|bank|
                    held.shared_va == bank || held.secondary_shared_va == Some(bank)))
            .map_err(|(error, _)| error).unwrap()
    }
}
fn retire_bank(ticket: ActiveHostedIrpTransferTicket) {
    unsafe {
        (*core::ptr::addr_of_mut!(ACTIVE_HOSTED_IRP_TRANSFERS))
            .as_mut().unwrap().retire(ticket).unwrap();
    }
}
fn retained_hosted_irp_bank_owner(sh: u64) -> Option<(u64, u64, usize)> {
    assert_eq!(sh, SHARED, "test exact physical shared bank, not component identity alone");
    assert!(WRITES.lock().unwrap().is_empty(), "bank proof precedes shared writes");
    BANK_QUERIES.fetch_add(1, Ordering::SeqCst);
    unsafe { actual_retained_hosted_irp_bank_owner(sh) }
}
fn retained_hosted_irp_bank_conflicts(sh: u64) -> bool {
    retained_hosted_irp_bank_owner(sh).is_some()
}
trait SharedWord { fn bits(self) -> u64; }
impl SharedWord for u64 { fn bits(self) -> u64 { self } }
impl SharedWord for i32 { fn bits(self) -> u64 { u64::from(self as u32) } }
unsafe fn write_volatile<T: SharedWord>(ptr: *mut T, value: T) {
    WRITES.lock().unwrap().push((ptr as u64, value.bits()));
}
fn reset() {
    WRITES.lock().unwrap().clear();
    ROUTE_EXISTS.store(true, Ordering::SeqCst);
    WINDOW_EXISTS.store(true, Ordering::SeqCst);
    READINESS.store(0, Ordering::SeqCst);
    ADMISSION_QUERIES.store(0, Ordering::SeqCst);
    DEPENDENT_LIVE.store(true, Ordering::SeqCst);
    DEPENDENT_CURRENT_DOMAIN.store(DEPENDENT_DOMAIN, Ordering::SeqCst);
    DEPENDENT_SHARED.store(DEPENDENT_BANK, Ordering::SeqCst);
    DEPENDENT_FAULTED.store(false, Ordering::SeqCst);
    TARGET_DOMAIN.store(DOMAIN, Ordering::SeqCst);
    TARGET_SHARED.store(SHARED, Ordering::SeqCst);
    TARGET_FAULTED.store(false, Ordering::SeqCst);
    unsafe { hosted_add_device_rollback::owners().clear(); }
    *PDO_REGISTRATION.lock().unwrap() = None;
    unsafe { *core::ptr::addr_of_mut!(ACTIVE_HOSTED_IRP_TRANSFERS)
        = Some(ActiveHostedIrpTransferLeases::new()); }
    BANK_QUERIES.store(0, Ordering::SeqCst);
}
fn prepare() -> Result<(spawn_hosts::PumpChannel, u64), nt_status::NtStatus> {
    prepare_with(ProjectionBankAuthority::Independent)
}
fn no_writes() {
    assert!(WRITES.lock().unwrap().is_empty(), "refusal must preserve the retained bank bytes");
}
"#;

const CASES: &str = r#"
use nt_status::NtStatus;

#[test]
fn lane25_reply_alias_is_refused_before_any_shared_write() {
    reset(); READINESS.store(1, Ordering::SeqCst);
    let outcome = prepare();
    no_writes();
    assert_eq!(outcome.unwrap_err(), NtStatus::DEVICE_BUSY);
    assert_eq!(ADMISSION_QUERIES.load(Ordering::SeqCst), 1);
}

#[test]
fn unresolved_route_refuses_before_any_shared_write() {
    reset(); ROUTE_EXISTS.store(false, Ordering::SeqCst);
    let outcome = prepare();
    no_writes();
    assert!(outcome.is_err());
    assert_eq!(ADMISSION_QUERIES.load(Ordering::SeqCst), 0);
}

#[test]
fn physical_query_refusal_cannot_publish_the_projection() {
    reset(); READINESS.store(2, Ordering::SeqCst);
    let outcome = prepare();
    no_writes();
    assert!(outcome.is_err());
    assert_eq!(ADMISSION_QUERIES.load(Ordering::SeqCst), 1);
}

#[test]
fn retained_start_irp_bank_blocks_otherwise_ready_route() {
    reset(); let _irp = retain_bank(SHARED, None, INSTANCE);
    let outcome = prepare();
    no_writes();
    assert_eq!(outcome.unwrap_err(), NtStatus::DEVICE_BUSY);
    assert_eq!(BANK_QUERIES.load(Ordering::SeqCst), 1);
}

#[test]
fn missing_exec_window_has_no_effect_on_shared_bank() {
    reset(); WINDOW_EXISTS.store(false, Ordering::SeqCst);
    let outcome = prepare();
    no_writes();
    assert_eq!(outcome.unwrap_err(), NtStatus::INSUFFICIENT_RESOURCES);
}

#[test]
fn ready_route_with_unrelated_bank_owner_publishes_exact_request_and_channel() {
    reset(); let _other = retain_bank(SHARED + 0x1000, None, INSTANCE);
    let (channel, shared) = prepare().unwrap();
    assert_eq!(channel.ingress_route, Some(TARGET));
    assert_eq!(channel.physical_domain, Some(DOMAIN));
    assert_eq!(channel.tcb, TCB);
    assert_eq!(channel.pml4, PML4);
    assert_eq!(channel.reply_cap, REPLY);
    assert_eq!(channel.shared_va, SHARED);
    assert_eq!(channel.exec_code_va, CODE);
    assert_eq!(shared, SHARED);
    assert_eq!(*WRITES.lock().unwrap(), vec![
        (SHARED + SH_DRVOBJ, 0x3000),
        (SHARED + SH_REQ_MAJOR, 0x10),
        (SHARED + SH_REQ_MINOR, 3),
        (SHARED + SH_REQ_FSCTL, 0x4000),
        (SHARED + SH_REQ_INLEN, 4 | (5u64 << 32)),
        (SHARED + SH_REQ_OUTLEN, 6),
        (SHARED + SH_REQ_FILEID, 0x5000),
        (SHARED + SH_REQ_STATUS, 0),
        (SHARED + SH_REQ_INFO, 0),
    ]);
}

fn own_banks(ticket: ActiveHostedIrpTransferTicket) -> hosted_add_device_continuation::AddDeviceBanks {
    hosted_add_device_continuation::AddDeviceBanks {
        ticket: Some(SuspendedActiveHostedIrpTransfer { ticket }),
    }
}
fn rollback(ticket: ActiveHostedIrpTransferTicket) -> hosted_add_device_rollback::Reservation {
    use hosted_add_device_rollback::{Owner, Phase, Reservation, owners};
    unsafe {
        let (primary, _, source) = ticket.key();
        let secondary = (*core::ptr::addr_of!(ACTIVE_HOSTED_IRP_TRANSFERS))
            .as_ref().unwrap().get(ticket).and_then(|row| row.secondary_shared_va);
        let rows = owners();
        let id = rows.len() as u64 + 1;
        rows.push(Owner {
            id, phase: Phase::Preparing,
            bank_ticket: Some(SuspendedActiveHostedIrpTransfer { ticket }),
            driver_id: if source == INSTANCE { DRIVER_ID } else { DEPENDENT_DRIVER_ID },
            instance: INSTANCE, domain: DOMAIN, registry_shared: primary,
            provider_registry_shared: secondary,
            dispatch_context_held: false, pdo_registration: None, pdo: 0, pdo_id: 0,
        });
        Reservation(id)
    }
}

#[test]
fn upper_filter_own_unbound_bank_authorizes_projection() {
    reset();
    let ticket = retain_bank(SHARED, None, INSTANCE);
    let banks = own_banks(ticket);
    let (channel, sh) = prepare_with(ProjectionBankAuthority::AddDevice(&banks)).unwrap();
    assert_eq!((channel.ingress_route, sh), (Some(TARGET), SHARED));
    assert_eq!(WRITES.lock().unwrap().len(), 9);
}

#[test]
fn rollback_own_primary_and_secondary_banks_authorize_exact_target() {
    for (primary, secondary, source) in [
        (SHARED, None, INSTANCE),
        (DEPENDENT_BANK, Some(SHARED), DEPENDENT),
    ] {
        reset();
        let ticket = retain_bank(primary, secondary, source);
        let owner = rollback(ticket);
        let (channel, sh) = prepare_with(ProjectionBankAuthority::Rollback(&owner)).unwrap();
        assert_eq!((channel.ingress_route, sh), (Some(TARGET), SHARED));
        assert_eq!(WRITES.lock().unwrap().len(), 9);
    }
}

#[test]
fn stale_generation_cannot_authorize_reused_bank_or_missing_row() {
    for reused in [false, true] {
        reset();
        let stale = retain_bank(SHARED, None, INSTANCE);
        retire_bank(stale);
        if reused { let _new = retain_bank(SHARED, None, INSTANCE); }
        let banks = own_banks(stale);
        let result = prepare_with(ProjectionBankAuthority::AddDevice(&banks));
        no_writes();
        assert!(result.is_err());

        let owner = rollback(stale);
        let result = prepare_with(ProjectionBankAuthority::Rollback(&owner));
        no_writes();
        assert!(result.is_err());
    }
}

#[test]
fn foreign_unbound_lease_does_not_grant_own_bank_authority() {
    reset();
    let _foreign_conflict = retain_bank(SHARED, None, INSTANCE);
    let other = retain_bank(DEPENDENT_BANK, None, DEPENDENT);
    let banks = own_banks(other);
    assert!(prepare_with(ProjectionBankAuthority::AddDevice(&banks)).is_err());
    no_writes();

    let owner = rollback(other);
    assert!(prepare_with(ProjectionBankAuthority::Rollback(&owner)).is_err());
    no_writes();
}

#[test]
fn upper_filter_cannot_use_a_secondary_owned_by_another_source() {
    reset();
    let other = retain_bank(DEPENDENT_BANK, Some(SHARED), DEPENDENT);
    let banks = own_banks(other);
    assert!(prepare_with(ProjectionBankAuthority::AddDevice(&banks)).is_err());
    no_writes();
}

#[test]
fn rollback_wrong_target_phase_domain_or_dead_source_refuses_without_write() {
    reset();
    let ticket = retain_bank(DEPENDENT_BANK, Some(SHARED), DEPENDENT);
    let owner = rollback(ticket);
    rollback_row(&owner).instance = DEPENDENT;
    assert!(prepare_with(ProjectionBankAuthority::Rollback(&owner)).is_err());
    no_writes();
    rollback_row(&owner).instance = INSTANCE;
    rollback_row(&owner).domain = DEPENDENT_DOMAIN;
    assert!(prepare_with(ProjectionBankAuthority::Rollback(&owner)).is_err());
    no_writes();
    rollback_row(&owner).domain = DOMAIN;
    rollback_row(&owner).phase = hosted_add_device_rollback::Phase::Dispatching;
    assert!(prepare_with(ProjectionBankAuthority::Rollback(&owner)).is_err());
    no_writes();
    rollback_row(&owner).phase = hosted_add_device_rollback::Phase::Preparing;
    DEPENDENT_LIVE.store(false, Ordering::SeqCst);
    assert!(prepare_with(ProjectionBankAuthority::Rollback(&owner)).is_err());
    no_writes();
}

fn rollback_row(owner: &hosted_add_device_rollback::Reservation)
    -> &'static mut hosted_add_device_rollback::Owner {
    unsafe { hosted_add_device_rollback::owners().iter_mut()
        .find(|row| row.id == owner.0).unwrap() }
}

fn bind_bank(ticket: ActiveHostedIrpTransferTicket) {
    unsafe { (*core::ptr::addr_of_mut!(ACTIVE_HOSTED_IRP_TRANSFERS))
        .as_mut().unwrap().bind(ticket).unwrap(); }
}

#[test]
fn actual_own_bank_authority_rejects_bound_own_and_accepts_unrelated_bound_slice() {
    for rollback_authority in [false, true] {
        for bind_own in [false, true] {
            reset();
            let own = retain_bank(SHARED, None, INSTANCE);
            let unrelated = retain_bank(DEPENDENT_BANK, None, DEPENDENT);
            if bind_own { bind_bank(own); }
            bind_bank(unrelated);
            let banks = own_banks(own);
            let owner = rollback(own);
            let authority = if rollback_authority {
                ProjectionBankAuthority::Rollback(&owner)
            } else {
                ProjectionBankAuthority::AddDevice(&banks)
            };
            let result = prepare_with(authority);
            if bind_own {
                assert!(result.is_err());
                no_writes();
            } else {
                let (channel, sh) = result.unwrap();
                assert_eq!((channel.ingress_route, sh), (Some(TARGET), SHARED));
                assert_eq!(WRITES.lock().unwrap().len(), 9);
            }
        }
    }
}

#[test]
fn actual_rollback_authority_requires_current_source_target_and_exact_bank() {
    reset();
    let ticket = retain_bank(DEPENDENT_BANK, Some(SHARED), DEPENDENT);
    let owner = rollback(ticket);
    let attempt = || prepare_with(ProjectionBankAuthority::Rollback(&owner));
    rollback_row(&owner).driver_id = DRIVER_ID;
    assert!(attempt().is_err()); no_writes();
    rollback_row(&owner).driver_id = DEPENDENT_DRIVER_ID;
    TARGET_DOMAIN.store(DOMAIN + 100, Ordering::SeqCst);
    assert!(attempt().is_err()); no_writes();
    TARGET_DOMAIN.store(DOMAIN, Ordering::SeqCst);
    DEPENDENT_CURRENT_DOMAIN.store(DEPENDENT_DOMAIN + 100, Ordering::SeqCst);
    assert!(attempt().is_err()); no_writes();
    DEPENDENT_CURRENT_DOMAIN.store(DEPENDENT_DOMAIN, Ordering::SeqCst);
    DEPENDENT_SHARED.store(DEPENDENT_BANK + 0x1000, Ordering::SeqCst);
    assert!(attempt().is_err()); no_writes();
    DEPENDENT_SHARED.store(DEPENDENT_BANK, Ordering::SeqCst);
    rollback_row(&owner).provider_registry_shared = None;
    assert!(attempt().is_err()); no_writes();
    rollback_row(&owner).provider_registry_shared = Some(SHARED);
    TARGET_SHARED.store(SHARED + 0x1000, Ordering::SeqCst);
    assert!(attempt().is_err()); no_writes();
    TARGET_SHARED.store(SHARED, Ordering::SeqCst);
    DEPENDENT_FAULTED.store(true, Ordering::SeqCst);
    assert!(attempt().is_err()); no_writes();
    DEPENDENT_FAULTED.store(false, Ordering::SeqCst);
    TARGET_FAULTED.store(true, Ordering::SeqCst);
    assert!(attempt().is_err()); no_writes();
    TARGET_FAULTED.store(false, Ordering::SeqCst);
    unsafe {
        (*core::ptr::addr_of_mut!(ACTIVE_HOSTED_IRP_TRANSFERS))
            .as_mut().unwrap().get_mut(ticket).unwrap().requestor_provenance =
                ProjectedRequestorProvenance::Caller;
    }
    assert!(attempt().is_err()); no_writes();
}

use hosted_add_device_rollback::{DxgProjectionAuthority, Reservation, Phase};

fn dxg_row(ticket: ActiveHostedIrpTransferTicket) -> Reservation {
    let owner = rollback(ticket);
    let row = rollback_row(&owner);
    row.instance = DEPENDENT;
    row.domain = DEPENDENT_DOMAIN;
    row.phase = Phase::Dispatching;
    row.dispatch_context_held = true;
    row.pdo_registration = Some(PROVIDER_PDO);
    row.pdo = PROVIDER_PDO.address;
    row.pdo_id = PROVIDER_PDO.device.0;
    *PDO_REGISTRATION.lock().unwrap() = Some(PROVIDER_PDO);
    owner
}

fn capture_dxg() -> Option<DxgProjectionAuthority> {
    unsafe { hosted_add_device_rollback::capture_dxg_projection_authority(
        DEPENDENT, DEPENDENT_DOMAIN, PROVIDER_PDO, INSTANCE, DOMAIN,
    ) }
}

#[test]
fn dxg_add_device_callback_uses_its_own_dependent_primary_bank() {
    reset();
    // The callback's target is the dependent driver's primary bank. The active
    // rollback remains the provider's transaction and owns both physical pages.
    let ticket = retain_bank(SHARED, Some(DEPENDENT_BANK), INSTANCE);
    let _owner = dxg_row(ticket);
    let authority = capture_dxg().unwrap();
    let (channel, sh) = prepare_dxg(&authority).unwrap();
    assert_eq!((channel.ingress_route, sh), (Some(TARGET), SHARED));
    assert_eq!(WRITES.lock().unwrap().len(), 9);
}

#[test]
fn stale_dxg_callback_cannot_publish_into_reused_or_absent_primary_bank() {
    for reuse in [false, true] {
        reset();
        let stale = retain_bank(SHARED, Some(DEPENDENT_BANK), INSTANCE);
        let owner = dxg_row(stale);
        let authority = capture_dxg().unwrap();
        retire_bank(stale);
        if reuse {
            let replacement = retain_bank(SHARED, Some(DEPENDENT_BANK), INSTANCE);
            rollback_row(&owner).bank_ticket = Some(SuspendedActiveHostedIrpTransfer {
                ticket: replacement,
            });
            assert!(capture_dxg().is_some(), "replacement may capture its own authority");
        } else {
            assert!(capture_dxg().is_none());
        }
        assert!(prepare_dxg(&authority).is_err());
        no_writes();
    }
}

#[test]
fn dxg_callback_requires_active_provider_target_and_exact_pdo_generation() {
    reset();
    let ticket = retain_bank(SHARED, Some(DEPENDENT_BANK), INSTANCE);
    let owner = dxg_row(ticket);
    let authority = capture_dxg().unwrap();
    let refused = || {
        assert!(capture_dxg().is_none());
        assert!(prepare_dxg(&authority).is_err());
        no_writes();
    };

    rollback_row(&owner).phase = Phase::Preparing;
    refused();
    rollback_row(&owner).phase = Phase::Dispatching;
    rollback_row(&owner).dispatch_context_held = false;
    refused();
    rollback_row(&owner).dispatch_context_held = true;

    let new_pdo = HostedDevicePointerRegistration {
        sequence: PROVIDER_PDO.sequence + 1, ..PROVIDER_PDO
    };
    *PDO_REGISTRATION.lock().unwrap() = Some(new_pdo);
    refused();
    rollback_row(&owner).pdo_registration = Some(new_pdo);
    refused();
    *PDO_REGISTRATION.lock().unwrap() = Some(PROVIDER_PDO);
    rollback_row(&owner).pdo_registration = Some(PROVIDER_PDO);
    rollback_row(&owner).pdo_id += 1;
    refused();
    rollback_row(&owner).pdo_id = PROVIDER_PDO.device.0;
    rollback_row(&owner).pdo += 0x1000;
    refused();
    rollback_row(&owner).pdo = PROVIDER_PDO.address;

    rollback_row(&owner).driver_id = DEPENDENT_DRIVER_ID;
    refused();
    rollback_row(&owner).driver_id = DRIVER_ID;
    TARGET_DOMAIN.store(DOMAIN + 10, Ordering::SeqCst);
    refused();
    TARGET_DOMAIN.store(DOMAIN, Ordering::SeqCst);
    DEPENDENT_CURRENT_DOMAIN.store(DEPENDENT_DOMAIN + 10, Ordering::SeqCst);
    refused();
    DEPENDENT_CURRENT_DOMAIN.store(DEPENDENT_DOMAIN, Ordering::SeqCst);
    DEPENDENT_SHARED.store(DEPENDENT_BANK + 0x1000, Ordering::SeqCst);
    refused();
    DEPENDENT_SHARED.store(DEPENDENT_BANK, Ordering::SeqCst);
    rollback_row(&owner).provider_registry_shared = Some(SHARED);
    refused();
    rollback_row(&owner).provider_registry_shared = Some(DEPENDENT_BANK);
    DEPENDENT_FAULTED.store(true, Ordering::SeqCst);
    refused();
    DEPENDENT_FAULTED.store(false, Ordering::SeqCst);
    DEPENDENT_LIVE.store(false, Ordering::SeqCst);
    refused();
}

#[test]
fn dxg_callback_cannot_use_an_unrelated_or_secondary_ticket() {
    reset();
    let foreign = retain_bank(DEPENDENT_BANK, Some(SHARED), DEPENDENT);
    let _owner = dxg_row(foreign);
    assert!(capture_dxg().is_none());
    no_writes();
    reset();
    let primary_only = retain_bank(SHARED, None, INSTANCE);
    let owner = dxg_row(primary_only);
    rollback_row(&owner).provider_registry_shared = Some(DEPENDENT_BANK);
    assert!(capture_dxg().is_none(), "provider page must actually be retained");
    no_writes();
}

#[test]
fn dxg_callback_requires_unique_active_attempt_and_current_attempt_id() {
    reset();
    let ticket = retain_bank(SHARED, Some(DEPENDENT_BANK), INSTANCE);
    let first = dxg_row(ticket);
    let second = dxg_row(ticket);
    assert!(capture_dxg().is_none(), "ambiguous provider PDO owner");
    rollback_row(&second).phase = Phase::Preparing;
    let authority = capture_dxg().unwrap();
    rollback_row(&first).id += 10;
    assert!(capture_dxg().is_some());
    assert!(prepare_dxg(&authority).is_err(), "old attempt id must refuse");
    no_writes();
}

#[test]
fn dxg_callback_refuses_if_own_bank_is_still_bound_after_capture() {
    reset();
    let ticket = retain_bank(SHARED, Some(DEPENDENT_BANK), INSTANCE);
    let _owner = dxg_row(ticket);
    let authority = capture_dxg().unwrap();
    bind_bank(ticket);
    assert!(capture_dxg().is_none());
    assert!(prepare_dxg(&authority).is_err());
    no_writes();
}

"#;


fn call_arguments<'a>(source: &'a str, marker: &str) -> &'a str {
    let start = source.find(marker).unwrap_or_else(|| panic!("missing {marker}"));
    let open = start + source[start..].find('(').unwrap();
    let mut depth = 0;
    for (offset, byte) in source.as_bytes()[open..].iter().enumerate() {
        match byte {
            b'(' => depth += 1,
            b')' => {
                depth -= 1;
                if depth == 0 { return &source[open..=open + offset]; }
            }
            _ => {}
        }
    }
    panic!("unterminated {marker}")
}

#[test]
fn all_three_add_device_projection_call_sites_carry_exact_bank_authority() {
    let upper_pdo = call_arguments(UPPER, "dispatch_pdo_projection_progress(");
    let upper_alias = call_arguments(UPPER, "dispatch_class_lower_alias_progress(");
    let rollback_pdo = call_arguments(PREPARATION, "dispatch_pdo_projection_progress(");
    for call in [upper_pdo, upper_alias] {
        assert!(call.contains("ProjectionBankAuthority::AddDevice(") && call.contains("&active.banks"),
            "upper-filter projection must carry its retained AddDeviceBanks: {call}");
    }
    assert!(rollback_pdo.contains("ProjectionBankAuthority::Rollback("),
        "typed AddDevice projection must carry the rollback-owned bank: {rollback_pdo}");
    for marker in ["unsafe fn dispatch_pdo_projection_progress(", "unsafe fn dispatch_class_lower_alias_progress("] {
        let function = item(ADD_DEVICE, marker);
        assert!(function[..function.find('{').unwrap()].contains("ProjectionBankAuthority"));
        let call = call_arguments(function, "prepare_device_projection_control_for_instance(");
        assert!(call.contains("bank_authority"), "exact authority must reach shared-write preparation");
    }
}


#[test]
fn dxg_projection_call_carries_active_callback_authority_into_shared_write_preparation() {
    let callback = item(DXG, "unsafe fn service_add_device_callback(");
    let capture = call_arguments(callback, "capture_dxg_projection_authority(");
    for proof in ["record.provider_instance", "record.provider_domain", "provider_pdo",
        "record.dependent_instance", "record.dependent_domain"] {
        assert!(capture.contains(proof), "callback capture requires {proof}: {capture}");
    }
    let call = call_arguments(callback, "create_hosted_pdo_projection(");
    assert!(call.contains("record.dependent_instance") && call.contains("authority"),
        "DXG callback must convey the active rollback authority to its dependent projection: {call}");
    let function = item(DRIVER, "unsafe fn create_hosted_pdo_projection(");
    let prepare = call_arguments(function, "prepare_device_projection_control_for_instance(");
    assert!(prepare.contains("ProjectionBankAuthority::DxgCallback(") || prepare.contains("bank_authority"),
        "the exact callback authority must reach shared request preparation: {prepare}");
}
