//! #589: a retained File refusal and START match the canonical ingress route while
//! validating the hosted physical domain separately. Source-registry IDs and hosted
//! domain IDs belong to different namespaces and must never be compared numerically.

use std::process::Command;

const FILE_OWNERS: &str =
    include_str!("../../../components/ntos-executive/src/hosted_file_owners.rs");
const BACKEND_PUMPS: &str =
    include_str!("../../../components/ntos-executive/src/hosted_backend_pumps.rs");

fn between<'a>(source: &'a str, first: &str, next: &str) -> &'a str {
    let start = source
        .find(first)
        .unwrap_or_else(|| panic!("missing native start {first}"));
    let end = source[start..]
        .find(next)
        .unwrap_or_else(|| panic!("missing native end {next}"))
        + start;
    source[start..end].trim_end()
}

#[test]
fn route_and_hosted_domain_namespaces_remain_distinct() {
    let source = format!(
        "{SUPPORT}\nmod native {{\nuse super::*;\n{}\n{}\n{}\n{}\n{CASES}\n}}",
        between(
            FILE_OWNERS,
            "pub(super) fn discarded_no_entry_since(",
            "fn capture_no_entry_refusal("
        ),
        between(
            FILE_OWNERS,
            "fn capture_no_entry_refusal(",
            "fn publish_discarded_no_entry_refusal("
        ),
        between(
            FILE_OWNERS,
            "fn publish_discarded_no_entry_refusal(",
            "fn certify_scsi_no_entry_refusal("
        ),
        between(
            BACKEND_PUMPS,
            "fn start_matches_route(",
            "/// Read-only exact prerequisite probe."
        ),
    );
    let directory = std::env::temp_dir().join(format!(
        "nt-refusal-route-namespace-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos(),
    ));
    std::fs::create_dir(&directory).unwrap();
    struct Remove(std::path::PathBuf);
    impl Drop for Remove {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    let _remove = Remove(directory.clone());
    let input = directory.join("fixture.rs");
    let binary = directory.join("fixture-tests");
    std::fs::write(&input, source).unwrap();
    let compiled = Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .args(["--edition=2021", "--test", "-Awarnings"])
        .arg(&input)
        .arg("-o")
        .arg(&binary)
        .output()
        .unwrap();
    assert!(
        compiled.status.success(),
        "native namespace fixture compile:\n{}",
        String::from_utf8_lossy(&compiled.stderr)
    );
    let run = Command::new(&binary)
        .arg("--test-threads=1")
        .output()
        .unwrap();
    assert!(
        run.status.success(),
        "native namespace regression:\n{}{}",
        String::from_utf8_lossy(&run.stdout),
        String::from_utf8_lossy(&run.stderr)
    );
}

const SUPPORT: &str = r#"
use std::sync::{Mutex, OnceLock};
use std::sync::atomic::{AtomicU64, Ordering};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct HostedDomainIdentity { domain_id: u64, cookie: u64 }
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct PeerIdentity { domain: u64, domain_generation: u64, executor: u64 }
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct PeerRoute { badge: u64, identity: PeerIdentity }
impl PeerRoute { fn identity(self) -> PeerIdentity { self.identity } }
mod nt_component_suspension { pub mod peer_registry { pub type PeerRoute = crate::PeerRoute; } }

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct IrpId(u64);
impl IrpId { fn raw(self) -> u64 { self.0 } }
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct DriverId(u64);
impl DriverId { fn raw(self) -> u64 { self.0 } }
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct DriverInstance { domain: HostedDomainIdentity, tcb: u64, used: bool }
fn instance_domain_identity(inst: DriverInstance) -> Option<HostedDomainIdentity> {
    inst.used.then_some(inst.domain)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Authority { instance: usize, driver_id: u64, domain: HostedDomainIdentity, tcb: u64 }
impl Authority {
    fn capture(index: usize) -> Option<Self> {
        let inst = instance(index)?;
        Some(Self { instance: index, driver_id: 7,
            domain: instance_domain_identity(inst)?, tcb: inst.tcb })
    }
    fn live(self) -> bool { Self::capture(self.instance) == Some(self) }
}

struct Row { irp_id: Option<IrpId>, primary_driver: Option<DriverId>, authorities: [Authority; 1] }
const HOSTED: HostedDomainIdentity = HostedDomainIdentity { domain_id: 1099, cookie: 22 };
const SOURCE: PeerIdentity = PeerIdentity {
    domain: 900001, domain_generation: 500001, executor: 1234,
};
const ROUTE: PeerRoute = PeerRoute { badge: 81, identity: SOURCE };
static ROW: Row = Row { irp_id: Some(IrpId(101)), primary_driver: Some(DriverId(7)),
    authorities: [Authority { instance: 14, driver_id: 7, domain: HOSTED, tcb: 1234 }] };
fn row(id: u64) -> &'static Row { assert_eq!(id, 46); &ROW }

struct State { current: DriverInstance, route: Option<PeerRoute> }
static STATE: OnceLock<Mutex<State>> = OnceLock::new();
fn state() -> &'static Mutex<State> { STATE.get_or_init(|| Mutex::new(State {
    current: DriverInstance { domain: HOSTED, tcb: 1234, used: true }, route: Some(ROUTE),
})) }
fn reset() {
    *state().lock().unwrap() = State {
        current: DriverInstance { domain: HOSTED, tcb: 1234, used: true }, route: Some(ROUTE),
    };
    DISCARDED_NO_ENTRY_SEQUENCE.store(0, Ordering::Release);
    unsafe { LAST_DISCARDED_NO_ENTRY = None; }
}
fn instance(index: usize) -> Option<DriverInstance> {
    (index == 14).then(|| state().lock().unwrap().current)
}
mod hosted_ingress_sources {
    use super::*;
    pub fn primary_route(index: usize) -> Option<PeerRoute> {
        (index == 14).then(|| state().lock().unwrap().route).flatten()
    }
}

#[derive(Clone, Copy)]
struct NoEntryWitness { irp_id: IrpId, instance: usize,
    domain: HostedDomainIdentity, route: PeerRoute }
static DISCARDED_NO_ENTRY_SEQUENCE: AtomicU64 = AtomicU64::new(0);
static mut LAST_DISCARDED_NO_ENTRY: Option<DiscardedNoEntry> = None;
#[derive(Clone, Copy)]
struct DiscardedNoEntry { first: u64, last: u64, witness: NoEntryWitness }
fn discarded_no_entry_sequence() -> u64 {
    DISCARDED_NO_ENTRY_SEQUENCE.load(Ordering::Acquire)
}
mod nt_driver_start {
    use super::PeerRoute;
    #[derive(Debug, PartialEq, Eq)]
    pub enum RefusedFileChild { NoEntry { irp_id: u64, route: PeerRoute, epoch: u64 } }
}

struct FileContinuation { ingress_route: PeerRoute, inst: usize, d: DriverInstance, ready: bool }
impl FileContinuation { fn child_work_ready(&self) -> bool { self.ready } }
enum Continuation { File(FileContinuation), Other }
struct KeptBackend { start_irp_id: Option<u64>, refused_child_epoch: Option<u64>,
    continuation: Continuation }
fn claimable_start_child(row: &KeptBackend, epoch: u64) -> bool {
    row.start_irp_id.is_some() && row.refused_child_epoch != Some(epoch)
        && matches!(&row.continuation, Continuation::File(c) if c.child_work_ready())
}
fn start() -> KeptBackend {
    KeptBackend { start_irp_id: Some(101), refused_child_epoch: None,
        continuation: Continuation::File(FileContinuation { ingress_route: ROUTE,
            inst: 14, d: DriverInstance { domain: HOSTED, tcb: 1234, used: true }, ready: true }) }
}
"#;

const CASES: &str = r#"
#[test]
fn fresh_source_ids_differ_from_hosted_ids_and_still_match() {
    reset();
    assert_ne!(SOURCE.domain, HOSTED.domain_id);
    assert_ne!(SOURCE.domain_generation, HOSTED.cookie);
    let witness = capture_no_entry_refusal(46, IrpId(101)).expect("live File route");
    assert_eq!(witness.route, ROUTE);
    assert!(start_matches_route(&start(), ROUTE, 5));
    publish_discarded_no_entry_refusal(Some(witness));
    assert_eq!(discarded_no_entry_since(0, 1, 5),
        Some(nt_driver_start::RefusedFileChild::NoEntry {
            irp_id: 101, route: ROUTE, epoch: 5,
        }));
}

#[test]
fn stale_hosted_generation_rejects_both_saved_owners() {
    reset();
    let witness = capture_no_entry_refusal(46, IrpId(101)).unwrap();
    publish_discarded_no_entry_refusal(Some(witness));
    state().lock().unwrap().current.domain.cookie += 1;
    assert!(capture_no_entry_refusal(46, IrpId(101)).is_none());
    assert!(!start_matches_route(&start(), ROUTE, 5));
    assert_eq!(discarded_no_entry_since(0, 1, 5), None);
}

#[test]
fn replaced_route_or_executor_rejects_saved_refusal_and_start() {
    reset();
    let witness = capture_no_entry_refusal(46, IrpId(101)).unwrap();
    publish_discarded_no_entry_refusal(Some(witness));
    state().lock().unwrap().route = Some(PeerRoute { badge: 82, ..ROUTE });
    assert!(!start_matches_route(&start(), ROUTE, 5));
    assert_eq!(discarded_no_entry_since(0, 1, 5), None);

    reset();
    state().lock().unwrap().route = Some(PeerRoute {
        identity: PeerIdentity { executor: 4321, ..SOURCE }, ..ROUTE
    });
    assert!(capture_no_entry_refusal(46, IrpId(101)).is_none());
    assert!(!start_matches_route(&start(), ROUTE, 5));
}

fn refuse(irp: u64, route: PeerRoute) {
    publish_discarded_no_entry_refusal(Some(NoEntryWitness {
        irp_id: IrpId(irp), instance: 14, domain: HOSTED, route,
    }));
}

/// KVM 52593095533: two requests for one disk were refused in one pass. The START that held
/// the disk driver's lane was ready, but nothing named it, and the boot stood still.
#[test]
fn several_refusals_on_one_lane_name_that_lane() {
    reset();
    refuse(101, ROUTE);
    refuse(102, ROUTE);
    refuse(103, ROUTE);
    let named = Some(nt_driver_start::RefusedFileChild::NoEntry {
        irp_id: 103, route: ROUTE, epoch: 5,
    });
    assert_eq!(discarded_no_entry_since(0, 3, 5), named);
    assert_eq!(discarded_no_entry_since(1, 2, 5), named);
    assert_eq!(discarded_no_entry_since(3, 0, 5), None, "nothing was refused in this pass");
    assert_eq!(discarded_no_entry_since(1, 3, 5), None, "one refusal is not certain");
}

#[test]
fn refusals_on_different_lanes_name_none() {
    reset();
    refuse(101, PeerRoute { badge: 82, ..ROUTE });
    refuse(102, ROUTE);
    refuse(103, ROUTE);
    assert_eq!(discarded_no_entry_since(0, 3, 5), None);
    assert!(discarded_no_entry_since(1, 2, 5).is_some(), "the other lane was an earlier pass");
}
"#;
