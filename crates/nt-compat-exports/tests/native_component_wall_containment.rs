//! Execute the native component wall handler against a stopped physical route.
//!
//! This is a RED regression for #771. A Stop ACK leaves the semantic dispatch,
//! its Reply and any nested parent owned; the root must survive while those
//! owners are settled by their own contracts. The observed KVM trace has not
//! identified the source kind, so exercise every non-system-thread kind.

use std::process::Command;

const HOSTS: &str = include_str!("../../../components/ntos-executive/src/spawn_hosts.rs");

#[test]
fn native_wall_slice_retains_dispatch_depth_before_stop() {
    let start = HOSTS.find("unsafe fn pump_finish_slice(").expect("native slice accounting");
    let end = HOSTS[start..].find("\n#[inline(never)]\nunsafe fn pump_suspend_walled_component(")
        .map(|offset| start + offset).expect("wall handler boundary");
    let slice = &HOSTS[start..end];
    assert!(slice.contains("(!outcome.completed && outcome.wall_label != 0)"),
        "a stopped component cannot release counted dispatch depth");
    assert!(slice.find("after_slice(").unwrap() < slice.find("pump_suspend_walled_component(ch, outcome)").unwrap(),
        "depth must be retained before the physical Stop boundary");
}

#[test]
fn acknowledged_wall_contains_the_route_without_panicking_root() {
    let start = HOSTS
        .find("unsafe fn pump_suspend_walled_component(")
        .expect("native wall handler");
    let end = HOSTS[start..]
        .find("\n#[inline(never)]\nunsafe fn pump_result_from_outcome(")
        .map(|offset| start + offset)
        .expect("wall handler boundary");
    let fixture = format!("{SUPPORT}\n{}\n{CASES}", &HOSTS[start..end]);
    let directory = std::env::temp_dir().join(format!(
        "nt-component-wall-{}-{}",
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
        "native wall fixture compile:\n{}",
        String::from_utf8_lossy(&compiled.stderr)
    );
    let result = Command::new(&binary)
        .arg("--test-threads=1")
        .output()
        .unwrap();
    let _ = std::fs::remove_dir_all(&directory);
    assert!(
        result.status.success(),
        "acknowledged wall must not panic root:\n{}{}",
        String::from_utf8_lossy(&result.stdout),
        String::from_utf8_lossy(&result.stderr)
    );
}

const SUPPORT: &str = r#"
use std::sync::atomic::{AtomicU64, Ordering};

static PUMP_WALL_SUSPENDS: AtomicU64 = AtomicU64::new(0);
static STOPPED_ROUTE: AtomicU64 = AtomicU64::new(0);
static SOURCE_KIND: AtomicU64 = AtomicU64::new(0);

fn print_str(_: &[u8]) {}
fn print_u64(_: u64) {}
fn print_hex(_: u32) {}
fn pump_wall_state_diag(_: &PumpChannel, _: PumpLoopOutcome) {}

struct PumpChannel;
#[derive(Clone, Copy)]
struct PumpLoopOutcome {
    completed: bool,
    callback_suspended: bool,
    provider_wait_suspended: bool,
    provider_wait_capture_refusal: Option<()>,
    lpc_wait_suspended: bool,
    scheduler_yielded: bool,
    service_wait_yield: Option<()>,
    maintenance_yield: Option<()>,
    nested_restore_yield: Option<()>,
    nested_child_work: Option<()>,
    nested_restore_quarantined: Option<()>,
    gui_copyout_reply: Option<()>,
    gui_copyout_pending: Option<()>,
    wall_label: u64,
    wall_ip: u64,
    wall_addr: u64,
    wall_exception: u64,
    wall_code: u64,
    wall_flags: u64,
}
impl PumpLoopOutcome {
    fn receive_yield(self) -> Option<()> { None }
    fn wall() -> Self {
        Self {
            completed: false, callback_suspended: false,
            provider_wait_suspended: false, provider_wait_capture_refusal: None,
            lpc_wait_suspended: false, scheduler_yielded: false,
            service_wait_yield: None, maintenance_yield: None,
            nested_restore_yield: None, nested_child_work: None,
            nested_restore_quarantined: None, gui_copyout_reply: None,
            gui_copyout_pending: None, wall_label: 4095, wall_ip: 0,
            wall_addr: 0, wall_exception: 0, wall_code: 0, wall_flags: 0,
        }
    }
}

mod driver_launch {
    use super::*;
    pub fn terminate_failed_autonomous_service(_: shared_ingress::owner::runtime::PeerRoute) -> bool {
        false
    }
}
mod nt_component_suspension {
    pub mod peer_registry {
        pub use crate::shared_ingress::owner::runtime::PeerRoute;
    }
}
mod shared_ingress {
    pub mod owner {
        pub mod runtime {
            pub type Error = ();
            use super::super::super::{SOURCE_KIND, STOPPED_ROUTE};
            use std::sync::atomic::Ordering;
            #[derive(Clone, Copy)]
            pub struct PeerRoute;
            pub struct RouteIdentity { pub executor: u64 }
            impl PeerRoute {
                pub fn badge(self) -> u64 { 0x1000_0000_0000_0019 }
                pub fn identity(self) -> RouteIdentity { RouteIdentity { executor: 243603 } }
            }
            #[derive(Clone, Copy)]
            pub struct InterruptIdentity {
                pub domain_id: u64, pub domain_cookie: u64, pub lane_generation: u64,
            }
            #[derive(Clone, Copy)]
            pub enum PhysicalSourceKind {
                Primary, DispatchWorker { ordinal: u64 },
                SystemThread { handle: u64 }, Interrupt(InterruptIdentity),
            }
            #[derive(Clone, Copy)]
            pub struct ProviderDomain { pub domain: u64, pub generation: u64 }
            #[derive(Clone, Copy)]
            pub struct HostedId(u64);
            impl HostedId { pub fn raw(self) -> u64 { self.0 } }
            #[derive(Clone, Copy)]
            pub struct HostedDomain { pub domain_id: HostedId, pub cookie: u64 }
            #[derive(Clone, Copy)]
            pub enum PhysicalDomain {
                Provider { domain: ProviderDomain, other: u64 }, Hosted(HostedDomain),
            }
            pub struct PhysicalSource {
                pub kind: PhysicalSourceKind, pub domain: PhysicalDomain, pub pml4: u64,
            }
            pub struct Lane { pub index: usize, pub generation: u64 }
            #[derive(Clone, Copy)]
            pub struct Dispatch;
            impl Dispatch {
                pub fn lane(self) -> Lane { Lane { index: 2, generation: 7 } }
                pub fn epoch(self) -> u64 { 11 }
            }
            pub fn channel_route(_: &super::super::super::PumpChannel) -> Result<Option<PeerRoute>, ()> {
                Ok(Some(PeerRoute))
            }
            pub fn physical_source(_: PeerRoute) -> Result<PhysicalSource, ()> {
                let kind = match SOURCE_KIND.load(Ordering::Relaxed) {
                    0 => PhysicalSourceKind::Primary,
                    1 => PhysicalSourceKind::DispatchWorker { ordinal: 3 },
                    _ => PhysicalSourceKind::Interrupt(InterruptIdentity {
                        domain_id: 4, domain_cookie: 5, lane_generation: 6,
                    }),
                };
                Ok(PhysicalSource {
                    kind, domain: PhysicalDomain::Provider {
                        domain: ProviderDomain { domain: 4, generation: 5 }, other: 0,
                    }, pml4: 99,
                })
            }
            pub fn dispatch(_: PeerRoute) -> Result<Dispatch, ()> { Ok(Dispatch) }
            pub fn current_reply(_: PeerRoute) -> Result<u64, ()> { Ok(101) }
            pub fn quarantine(_: PeerRoute) -> Result<(), ()> {
                STOPPED_ROUTE.fetch_add(1, Ordering::Relaxed);
                Ok(())
            }
        }
    }
}
"#;

const CASES: &str = r#"
fn assert_wall_stops_only_its_route(kind: u64) {
    SOURCE_KIND.store(kind, Ordering::Relaxed);
    STOPPED_ROUTE.store(0, Ordering::Relaxed);
    let result = std::panic::catch_unwind(|| unsafe {
        pump_suspend_walled_component(&PumpChannel, PumpLoopOutcome::wall())
    });
    assert_eq!(STOPPED_ROUTE.load(Ordering::Relaxed), 1,
        "wall must stop the exact physical route once");
    assert!(result.is_ok(), "source kind {kind} stopped, but root panicked");
}

#[test]
fn stopped_primary_source_keeps_root_running() {
    assert_wall_stops_only_its_route(0);
}

#[test]
fn stopped_dispatch_worker_keeps_root_running() {
    assert_wall_stops_only_its_route(1);
}

#[test]
fn stopped_interrupt_source_keeps_root_running() {
    assert_wall_stops_only_its_route(2);
}
"#;
