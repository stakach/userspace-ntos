//! Execute the native primary diversion decision with an acknowledged service wait.
//!
//! A stored, exact primary wait can remain suspended after its service Reply is
//! acknowledged. Its next Call may then be ready while the primary request bank
//! remains occupied. The independent worker must be considered for that IRP.

use std::process::Command;

const RUNTIME: &str =
    include_str!("../../../components/ntos-executive/src/component_ingress_runtime.rs");
const SERVICES: &str =
    include_str!("../../../components/ntos-executive/src/component_ingress_services.rs");

#[test]
fn acknowledged_primary_wait_can_divert_to_independent_worker() {
    let start = RUNTIME
        .find("pub(crate) unsafe fn primary_dispatch_service_wait_divertible(")
        .expect("native primary service-wait predicate");
    let end = RUNTIME[start..]
        .find("\n/// Read-only admission state")
        .map(|offset| start + offset)
        .expect("native predicate boundary");
    let fixture = format!("{SUPPORT}\n{}\n{CASES}", &RUNTIME[start..end]);
    let directory = std::env::temp_dir().join(format!(
        "nt-acknowledged-primary-wait-{}-{}",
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
        "native diversion fixture compile:\n{}",
        String::from_utf8_lossy(&compiled.stderr)
    );
    let result = Command::new(&binary)
        .arg("--test-threads=1")
        .output()
        .unwrap();
    let _ = std::fs::remove_dir_all(&directory);
    assert!(
        result.status.success(),
        "acknowledged primary wait diversion:\n{}{}",
        String::from_utf8_lossy(&result.stdout),
        String::from_utf8_lossy(&result.stderr)
    );
}

#[test]
fn acknowledged_wait_requires_its_exact_physical_owner() {
    let start = SERVICES
        .find("pub(crate) unsafe fn primary_dispatch_acknowledged_wait(")
        .expect("native acknowledged-wait predicate");
    let end = SERVICES[start..]
        .find("\n/// Readiness for the exact saved wait")
        .map(|offset| start + offset)
        .expect("native predicate boundary");
    let fixture = format!("{OWNER_SUPPORT}\n{}\n{OWNER_CASES}", &SERVICES[start..end]);
    let directory = std::env::temp_dir().join(format!(
        "nt-acknowledged-primary-owner-{}-{}",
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
        "native wait-owner fixture compile:\n{}",
        String::from_utf8_lossy(&compiled.stderr)
    );
    let result = Command::new(&binary)
        .arg("--test-threads=1")
        .output()
        .unwrap();
    let _ = std::fs::remove_dir_all(&directory);
    assert!(
        result.status.success(),
        "acknowledged primary owner regression:\n{}{}",
        String::from_utf8_lossy(&result.stdout),
        String::from_utf8_lossy(&result.stderr)
    );
}

const SUPPORT: &str = r#"
#[derive(Clone, Copy)]
struct PeerRoute(u64);
static mut PARKED: bool = false;
static mut ACKNOWLEDGED: bool = false;
static mut CHILD_WORK: bool = false;
unsafe fn primary_dispatch_parked(_: PeerRoute) -> bool { PARKED }
unsafe fn primary_dispatch_acknowledged_wait(_: PeerRoute) -> bool { ACKNOWLEDGED }
mod nested {
    use super::*;
    pub unsafe fn retained_child_work_divertible(_: PeerRoute) -> bool { CHILD_WORK }
}
"#;

const CASES: &str = r#"
#[test]
fn acknowledged_wait_is_divertible_after_parked_phase() {
    unsafe {
        PARKED = false;
        ACKNOWLEDGED = true;
        CHILD_WORK = false;
        assert!(primary_dispatch_divertible(PeerRoute(14)));
    }
}

#[test]
fn no_owned_wait_does_not_divert() {
    unsafe {
        PARKED = false;
        ACKNOWLEDGED = false;
        CHILD_WORK = false;
        assert!(!primary_dispatch_divertible(PeerRoute(14)));
    }
}
"#;

const OWNER_SUPPORT: &str = r#"
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct PeerRoute(u64);
impl PeerRoute { fn identity(self) -> RouteIdentity { RouteIdentity { lane: 16 } } }
struct RouteIdentity { lane: u64 }
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum PhysicalSourceKind { Primary, SystemThread }
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum PhysicalDomain { Hosted(u64), Other }
struct PhysicalSource { kind: PhysicalSourceKind, domain: PhysicalDomain }
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum WaitKind { RetainedSemantic, Ordinary }
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum WaitPhase { Acknowledged, Parked, Resumed }
struct Wait {
    route: PeerRoute, dispatch: u64, reply: u64, token: u64,
    kind: WaitKind, phase: WaitPhase, completion: Option<u64>,
}
static mut WAITS: Vec<Wait> = Vec::new();
mod nt_component_suspension {
    use super::*;
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub enum RetainedReplyKind { Stored, CheckedOut }
    pub fn primary_dispatch_suspended_with_wait(
        lanes: &Lanes, lane: u64, current: Option<u64>,
    ) -> bool { lanes.suspended && lane == 16 && current == Some(1783) }
}
struct RetainedReplyOwner {
    kind: nt_component_suspension::RetainedReplyKind,
    route: Option<PeerRoute>, admitted: bool,
}
struct Receiver;
impl Receiver {
    fn retained_reply_owner(&self, reply: u64) -> Option<RetainedReplyOwner> {
        unsafe { (STORED && reply == 0x135bc).then_some(RetainedReplyOwner {
            kind: nt_component_suspension::RetainedReplyKind::Stored,
            route: Some(PeerRoute(14)), admitted: true,
        }) }
    }
}
struct Owner { receiver: Option<Receiver> }
struct Lanes { suspended: bool }
impl Lanes {
    fn external_top(&self, lane: u64) -> Result<Option<u64>, ()> {
        unsafe { Ok((lane == 16 && TOKEN_TOP).then_some(138)) }
    }
    fn can_resume_external(&self, lane: u64, reply: u64, token: u64)
        -> Result<bool, ()> { Ok(lane == 16 && reply == 0x135bc && token == 138) }
}
static mut OWNER: Owner = Owner { receiver: None };
static mut LANES: Lanes = Lanes { suspended: true };
static mut SOURCE_KIND: PhysicalSourceKind = PhysicalSourceKind::Primary;
static mut SOURCE_DOMAIN: PhysicalDomain = PhysicalDomain::Hosted(14);
static mut CURRENT_DISPATCH: u64 = 1783;
static mut CURRENT_REPLY: u64 = 0x135bc;
static mut STORED: bool = true;
static mut TOKEN_TOP: bool = true;
static mut NEXT_CALL: bool = true;
unsafe fn physical_source(route: PeerRoute) -> Result<PhysicalSource, ()> {
    (route == PeerRoute(14)).then_some(PhysicalSource {
        kind: SOURCE_KIND, domain: SOURCE_DOMAIN,
    }).ok_or(())
}
unsafe fn dispatch(route: PeerRoute) -> Result<u64, ()> {
    (route == PeerRoute(14)).then_some(CURRENT_DISPATCH).ok_or(())
}
unsafe fn current_reply(route: PeerRoute) -> Result<u64, ()> {
    (route == PeerRoute(14)).then_some(CURRENT_REPLY).ok_or(())
}
unsafe fn owner() -> &'static Owner { &*core::ptr::addr_of!(OWNER) }
unsafe fn lanes() -> &'static Lanes { &*core::ptr::addr_of!(LANES) }
unsafe fn next_message(_: PeerRoute) -> Result<Option<u64>, ()> {
    Ok(NEXT_CALL.then_some(1))
}
fn reset() {
    unsafe {
        SOURCE_KIND = PhysicalSourceKind::Primary;
        SOURCE_DOMAIN = PhysicalDomain::Hosted(14);
        CURRENT_DISPATCH = 1783;
        CURRENT_REPLY = 0x135bc;
        STORED = true;
        TOKEN_TOP = true;
        NEXT_CALL = true;
        LANES.suspended = true;
        OWNER.receiver = Some(Receiver);
        *core::ptr::addr_of_mut!(WAITS) = vec![Wait {
            route: PeerRoute(14), dispatch: 1783, reply: 0x135bc,
            token: 138, kind: WaitKind::RetainedSemantic,
            phase: WaitPhase::Acknowledged, completion: Some(1),
        }];
    }
}
"#;

const OWNER_CASES: &str = r#"
#[test]
fn exact_acknowledged_wait_diverts() {
    reset();
    unsafe { assert!(primary_dispatch_acknowledged_wait(PeerRoute(14))); }
}

#[test]
fn stale_or_uncertain_owner_is_excluded() {
    reset(); unsafe { assert!(!primary_dispatch_acknowledged_wait(PeerRoute(15))); }
    reset(); unsafe { CURRENT_DISPATCH = 1784; assert!(!primary_dispatch_acknowledged_wait(PeerRoute(14))); }
    reset(); unsafe { CURRENT_REPLY = 0x135bd; assert!(!primary_dispatch_acknowledged_wait(PeerRoute(14))); }
    reset(); unsafe { TOKEN_TOP = false; assert!(!primary_dispatch_acknowledged_wait(PeerRoute(14))); }
    reset(); unsafe { LANES.suspended = false; assert!(!primary_dispatch_acknowledged_wait(PeerRoute(14))); }
    reset(); unsafe { STORED = false; assert!(!primary_dispatch_acknowledged_wait(PeerRoute(14))); }
    reset(); unsafe { NEXT_CALL = false; assert!(!primary_dispatch_acknowledged_wait(PeerRoute(14))); }
    reset(); unsafe { WAITS[0].phase = WaitPhase::Resumed;
        assert!(!primary_dispatch_acknowledged_wait(PeerRoute(14))); }
    reset(); unsafe { WAITS[0].completion = None;
        assert!(!primary_dispatch_acknowledged_wait(PeerRoute(14))); }
    reset(); unsafe { SOURCE_KIND = PhysicalSourceKind::SystemThread;
        assert!(!primary_dispatch_acknowledged_wait(PeerRoute(14))); }
    reset(); unsafe { WAITS.push(Wait {
        route: PeerRoute(14), dispatch: 1783, reply: 0x135bc, token: 138,
        kind: WaitKind::RetainedSemantic, phase: WaitPhase::Acknowledged,
        completion: Some(1),
    }); assert!(!primary_dispatch_acknowledged_wait(PeerRoute(14))); }
}
"#;
