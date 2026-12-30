//! NT starts no DPC on a processor whose thread runs at DISPATCH_LEVEL (#1269). KVM 52848794044:
//! ndis.sys raises before it calls ne2000's Send and takes no lock, and its DPC read a packet
//! through the card's one data port in the middle of that Send.

mod compiled_module;

macro_rules! executive {
    ($file:literal) => {
        include_str!(concat!("../../../components/ntos-executive/src/", $file))
    };
}

fn support() -> String {
    SUPPORT.replace(
        "/* SPIN WAIT */",
        &format!(
            "#[path = {:?}] pub mod hosted_spin_wait;",
            concat!(env!("CARGO_MANIFEST_DIR"), "/../nt-kernel-exec/src/hosted_spin_wait.rs")
        ),
    )
}

#[test]
fn a_raised_lane_of_a_reached_driver_keeps_the_dpc_queued() {
    compiled_module::run("dpc-fence-irql", &[], &support(), executive!("hosted_dpc_fence.rs"), CASES);
}

/// The next DPC says where it runs before it leaves the queue.
#[test]
fn the_fence_is_asked_about_the_processor_of_the_next_dpc() {
    let broker = executive!("hosted_irq_broker.rs");
    let dispatch = &broker[broker.find("unsafe fn dispatch_next_dpc(").unwrap()..];
    let before = &dispatch[..dispatch.find("root_begin_transaction(").unwrap()];
    let processor = before.find("next_dpc_processor(owner").unwrap();
    assert!(processor < before.find("hosted_dpc_fence::may_start(").unwrap());
}

/// A worker is started while the library's own lane is raised in the call that needs the worker.
#[test]
fn a_new_worker_starts_at_passive_level() {
    let lane = executive!("hosted_provider_export_lane.rs");
    assert!(lane.contains(
        "write_volatile((bank.executive + SH_HOSTED_CURRENT_IRQL) as *mut u8, PASSIVE_LEVEL);"
    ));
}

const SUPPORT: &str = r#"
extern crate alloc;
pub use std::ptr::read_volatile;
pub use std::sync::atomic::{AtomicU64, Ordering};
use std::cell::{Cell, RefCell};
pub mod nt_kernel_exec { /* SPIN WAIT */ }
pub mod nt_io_manager { #[derive(Clone, Copy, PartialEq, Eq, Debug)] pub struct HostedDomainId(pub u64); }
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct HostedDomainIdentity { pub domain_id: nt_io_manager::HostedDomainId, pub cookie: u64 }
#[derive(Clone, Copy)] pub struct DriverInstance {
    pub used: bool, pub exec_shared_va: u64, pub exec_pool_va: u64, pub domain: u64,
}
pub const HOSTED_IRQ_LANE_PROCESSOR: u8 = 0;
pub const SH_HOSTED_SPIN_LOCKS_HELD: u64 = 0;
pub struct Dependency {
    pub present: bool, pub dependent_domain: HostedDomainIdentity, pub provider_domain: HostedDomainIdentity,
}
thread_local! {
    pub static RAISED: RefCell<Vec<usize>> = const { RefCell::new(Vec::new()) };
    pub static LOCKED: Cell<u64> = const { Cell::new(0) };
}
pub fn domain(id: u64) -> HostedDomainIdentity {
    HostedDomainIdentity { domain_id: nt_io_manager::HostedDomainId(id), cookie: 1 }
}
pub unsafe fn driver_instances() -> Option<Vec<DriverInstance>> {
    Some((1..=3).map(|domain| DriverInstance { used: true, exec_shared_va: 0, exec_pool_va: 0, domain }).collect())
}
pub fn instance_domain_identity(inst: DriverInstance) -> Option<HostedDomainIdentity> { Some(domain(inst.domain)) }
/// Driver 1 is the library, 2 its card, 3 has nothing to do with them.
pub unsafe fn hosted_provider_calls_back_into(from: HostedDomainIdentity, to: HostedDomainIdentity) -> bool {
    (from.domain_id.0, to.domain_id.0) == (1, 2)
}
pub unsafe fn hosted_provider_domain_dependencies() -> Option<Vec<Dependency>> { None }
pub unsafe fn hosted_instance_pool_quiescent(_: u64) -> bool { true }
pub unsafe fn hosted_device_reply_dpc_may_start(_: u64) -> bool { true }
pub mod hosted_class_callback_thunk {
    pub fn class_domains_entered_by(_: super::HostedDomainIdentity) -> impl Iterator<Item = super::HostedDomainIdentity> { std::iter::empty() }
}
pub mod hosted_lane_irql {
    pub unsafe fn at_dispatch_level(index: usize, _: super::DriverInstance) -> bool {
        super::RAISED.with_borrow(|raised| raised.contains(&index))
    }
}
pub fn print_str(_: &[u8]) {}
pub fn print_hex_u64(_: u64) {}
"#;

const CASES: &str = r#"
use module::may_start;

#[test]
fn only_the_same_processor_and_the_drivers_it_reaches_count() {
    unsafe {
        assert!(may_start(domain(1), 0));
        for (raised, starts) in [(0, false), (1, false), (2, true)] {
            RAISED.set(vec![raised]);
            assert_eq!(may_start(domain(1), 0), starts, "driver {raised} is raised");
            assert!(may_start(domain(1), 1), "the DPC runs on another processor");
        }
        RAISED.set(vec![0]);
        assert!(may_start(domain(3), 0));
        RAISED.set(vec![]);
        assert!(may_start(domain(1), 0), "it starts once the level is lowered");
    }
}
"#;
