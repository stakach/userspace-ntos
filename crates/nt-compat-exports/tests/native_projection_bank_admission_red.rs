//! #494: projection preparation must establish exact local lane and request-bank readiness
//! before publishing any shared request words, including on a no-entry refusal.

use std::process::Command;

const DRIVER: &str = include_str!("../../../components/ntos-executive/src/driver_launch.rs");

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
    let mut fixture = String::from(SUPPORT);
    for name in ["SH_DRVOBJ", "SH_REQ_MAJOR", "SH_REQ_MINOR", "SH_REQ_FSCTL", "SH_REQ_INLEN",
        "SH_REQ_OUTLEN", "SH_REQ_FILEID", "SH_REQ_STATUS", "SH_REQ_INFO", "FSD_DISPATCH_LABEL"]
    {
        fixture.push_str(statement(DRIVER, &format!("pub const {name}:")));
        fixture.push('\n');
    }
    fixture.push_str(item(DRIVER, "unsafe fn prepare_device_projection_control_for_instance("));
    fixture.push('\n');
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
static ROUTE_EXISTS: AtomicBool = AtomicBool::new(true);
static WINDOW_EXISTS: AtomicBool = AtomicBool::new(true);
static READINESS: AtomicU64 = AtomicU64::new(0);
static ADMISSION_QUERIES: AtomicU64 = AtomicU64::new(0);
static BANK_OWNER: AtomicU64 = AtomicU64::new(0);
static BANK_QUERIES: AtomicU64 = AtomicU64::new(0);
static WRITES: Mutex<Vec<(u64, u64)>> = Mutex::new(Vec::new());

#[derive(Clone, Copy)] struct MapCapBank { owner: u16 }
#[derive(Clone, Copy)] struct DriverInstance {
    fault_ep: u64, pml4: u64, reply_cap: u64, tcb: u64,
    exec_shared_va: u64, map_cap_bank: MapCapBank,
}
fn instance(index: usize) -> Option<DriverInstance> {
    (index == INSTANCE).then_some(DriverInstance { fault_ep: 9, pml4: PML4,
        reply_cap: REPLY, tcb: TCB, exec_shared_va: SHARED, map_cap_bank: MapCapBank { owner: 8 } })
}
fn instance_domain_identity(inst: DriverInstance) -> Option<u64> {
    (inst.tcb == TCB && inst.pml4 == PML4).then_some(DOMAIN)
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
fn retained_hosted_irp_bank_owner(sh: u64) -> Option<(u64, u64, usize)> {
    assert_eq!(sh, SHARED, "test exact physical shared bank, not component identity alone");
    assert!(WRITES.lock().unwrap().is_empty(), "bank proof precedes shared writes");
    BANK_QUERIES.fetch_add(1, Ordering::SeqCst);
    match BANK_OWNER.load(Ordering::SeqCst) {
        bank if bank == sh => Some((bank, 7, INSTANCE)),
        _ => None,
    }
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
    BANK_OWNER.store(0, Ordering::SeqCst);
    BANK_QUERIES.store(0, Ordering::SeqCst);
}
fn prepare() -> Result<(spawn_hosts::PumpChannel, u64), nt_status::NtStatus> {
    let projection = hosted_upper_filter_projection::PreparedUpperFilterProjection {
        lower_stack_size: 3, lower_object: 0x4000, lower_type: 4, lower_flags: 5,
        lower_characteristics: 6,
    };
    unsafe { prepare_device_projection_control_for_instance(INSTANCE, 0x3000, 0x10,
        0x5000, 0x6000, false, Some(projection)) }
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
    reset(); BANK_OWNER.store(SHARED, Ordering::SeqCst);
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
    reset(); BANK_OWNER.store(SHARED + 0x1000, Ordering::SeqCst);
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
"#;
