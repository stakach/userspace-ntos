//! #1269: KVM 52836880504. tcpip's completion handler, called on its second lane while its main
//! lane was inside `NdisSend`, gave the packet back to `ndis.sys`. That call waited for the one
//! worker of the pair, which was inside the very `NdisSend` that had to end first.

mod compiled_module;

const LANE: &str = include_str!("../../../components/ntos-executive/src/hosted_provider_export_lane.rs");

fn between<'a>(start: &str, end: &str) -> &'a str {
    let from = LANE.find(start).unwrap_or_else(|| panic!("{start}"));
    &LANE[from..from + LANE[from..].find(end).unwrap_or_else(|| panic!("{end}"))]
}

#[test]
fn a_call_inside_another_one_gets_its_own_worker() {
    let module = format!(
        "use super::*;\nuse nt_hosted_runtime::{{ProviderWorkerChoice, ProviderWorkerUse}};\n{}{}",
        between("#[derive(Clone, Copy, Eq, PartialEq)]\nenum Phase", "pub(super) unsafe fn worker("),
        between("pub(super) unsafe fn prepare(", "/// Only the outer executor maintenance turn"))
        .replace("pub(super)", "pub")
        .replace("\nenum ", "\npub enum ")
        .replace("\nstruct ", "\npub struct ")
        .replace("\nstatic ", "\npub static ")
        .replace("\nunsafe fn ", "\npub unsafe fn ")
        .replace("    phase: Phase,", "    pub phase: Phase,")
        .replace("    route: Option<PeerRoute>,", "    pub route: Option<PeerRoute>,");
    let support = SUPPORT.replace("CHOICE", concat!(env!("CARGO_MANIFEST_DIR"),
        "/../nt-hosted-runtime/src/provider_worker_choice.rs"));
    compiled_module::run("provider-worker-choice", &[], &support, &module, CASES);
}

#[test]
fn a_ready_worker_is_the_one_that_is_selected() {
    let select = between("pub(super) unsafe fn select(", "pub(super) unsafe fn dispatch(");
    assert!(select.contains("chosen(provider, caller, owner, publication)"));
    // A queued worker is started for its own row, not for the one that calls would take now.
    let drain = between("pub(crate) unsafe fn drain_queued_startups(", "unsafe fn finish_startup(");
    assert!(drain.contains("!is_current(index)"));
}

const SUPPORT: &str = r#"
use std::sync::atomic::AtomicUsize;
pub mod nt_hosted_runtime {
    #[path = "CHOICE"] pub mod provider_worker_choice;
    pub use provider_worker_choice::*;
    pub fn hosted_provider_worker_admissible(faulted: bool, published: bool, primary: bool) -> bool {
        !faulted && published && primary
    }
}
pub mod nt_provider_wait {
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub struct ProviderDomainIdentity { pub domain: u64, pub generation: u64 }
}
pub mod nt_component_suspension { pub struct LaneDispatchIdentity; }
pub mod nt_status {
    #[derive(Clone, Copy, Debug, Eq, PartialEq)] pub struct NtStatus(pub i32);
    impl NtStatus {
        pub const DEVICE_NOT_CONNECTED: Self = Self(-1);
        pub const INVALID_HANDLE: Self = Self(-2);
        pub const INSUFFICIENT_RESOURCES: Self = Self(-3);
    }
}
pub mod runtime {
    pub mod nested { pub struct NestedRestoreTicket; }
    thread_local! { pub static SETTLING: std::cell::Cell<Option<u64>> = const { std::cell::Cell::new(None) }; }
    pub fn ready_for_admission(route: u64) -> Result<bool, ()> { Ok(SETTLING.get() != Some(route)) }
}
pub mod component_scheduler { pub struct PendingSchedulerYield; }
pub struct NestedRestoreResultKey;
pub struct NestedRestoreChain<T>(T);
pub type PeerRoute = u64;
pub struct CoalescedRetryWake;
impl CoalescedRetryWake {
    pub const fn new() -> Self { Self }
    pub fn publish(&self, _: u64) {}
}
#[derive(Clone, Copy)] pub struct RawDomain(pub u64);
impl RawDomain { pub fn raw(self) -> u64 { self.0 } }
#[derive(Clone, Copy)] pub struct HostedDomainIdentity { pub domain_id: RawDomain, pub cookie: u64 }
impl PartialEq for HostedDomainIdentity { fn eq(&self, other: &Self) -> bool { self.cookie == other.cookie } }
impl Eq for HostedDomainIdentity {}
#[derive(Clone, Copy)] pub struct DriverInstance { pub pml4: u64, pub faulted: bool, pub ready: bool }
pub unsafe fn instance(_: usize) -> Option<DriverInstance> {
    Some(DriverInstance { pml4: 8, faulted: false, ready: true })
}
pub fn instance_domain_identity(_: DriverInstance) -> Option<HostedDomainIdentity> {
    Some(HostedDomainIdentity { domain_id: RawDomain(1), cookie: 9 })
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)] pub struct HostedProviderObjectOwner(pub u64);
impl HostedProviderObjectOwner {
    pub fn provider_matches(self, _: u64, _: u64) -> bool { true }
    pub fn dependent_matches(self, _: u64, _: u64) -> bool { true }
}
pub fn hosted_provider_object_owner_is_live(_: HostedProviderObjectOwner, _: usize, _: usize) -> bool { true }
pub unsafe fn current_win32k_provider_domain() -> Option<nt_provider_wait::ProviderDomainIdentity> {
    Some(nt_provider_wait::ProviderDomainIdentity { domain: 2, generation: 1 })
}
pub struct Singleton { pub instance: usize }
pub unsafe fn find_hosted_provider_singleton_by_cookie(_: u64) -> Option<((), Singleton)> {
    Some(((), Singleton { instance: 5 }))
}
pub mod hosted_ingress_sources { pub unsafe fn primary_route(_: usize) -> Option<u64> { Some(1) } }
pub mod allocator { pub fn enter_durable() {} }
pub fn print_str(_: &[u8]) {}
pub fn print_u64(_: u64) {}
pub const ORDINAL_BIT: u64 = 1 << 62;
"#;

const CASES: &str = r#"
use module::{Caller, Phase, PrepareState::*, LANES};
const OWNER: HostedProviderObjectOwner = HostedProviderObjectOwner(4);
unsafe fn prepare(caller: Caller) -> Result<module::PrepareState, nt_status::NtStatus> {
    module::prepare(5, caller, OWNER, 6)
}
unsafe fn rows() -> &'static mut Vec<module::Lane> { &mut *core::ptr::addr_of_mut!(LANES) }
unsafe fn enter(index: usize, phase: Phase) {
    rows()[index].phase = phase;
    rows()[index].route = Some(10 + index as u64);
}

/// One test: the workers are one table.
#[test]
fn workers_of_a_pair() {
    unsafe {
        let tcpip = Caller::Hosted(14);
        assert_eq!(prepare(tcpip), Ok(Pending), "the first call starts the first worker");
        assert_eq!(prepare(tcpip), Ok(Pending));
        assert_eq!(rows().len(), 1);
        enter(0, Phase::Ready);
        assert_eq!(prepare(tcpip), Ok(Ready));

        // The send is in the worker, and its completion calls back into the library.
        enter(0, Phase::Entered);
        assert_eq!(prepare(tcpip), Ok(Pending));
        assert_eq!(rows().len(), 2, "the inner call gets a worker of its own");
        assert_eq!(prepare(tcpip), Ok(Pending));
        assert_eq!(rows().len(), 2, "which it waits for");
        enter(1, Phase::Ready);
        assert_eq!(prepare(tcpip), Ok(Ready));

        // A worker that still settles takes the next call; no other is started for it.
        runtime::SETTLING.set(Some(11));
        assert_eq!(prepare(tcpip), Ok(Pending));
        runtime::SETTLING.set(None);
        assert_eq!(rows().len(), 2);

        // A lost worker says nothing about the call that the other one serves.
        enter(1, Phase::Uncertain);
        assert_eq!(prepare(tcpip), Ok(Pending));
        enter(0, Phase::Ready);
        assert_eq!(prepare(tcpip), Ok(Ready));
        enter(0, Phase::Uncertain);
        assert_eq!(prepare(tcpip), Ok(Fenced), "none is left");
        assert_eq!(rows().len(), 2);

        // The number of a pair is bounded.
        rows().clear();
        for _ in 0..20 {
            let _ = prepare(tcpip);
            let last = rows().len() - 1;
            enter(last, Phase::Entered);
        }
        assert_eq!(rows().len(), 4);

        // dxgkrnl enters a display driver one call at a time.
        rows().clear();
        let win32k = Caller::Win32k(nt_provider_wait::ProviderDomainIdentity { domain: 2, generation: 1 });
        assert_eq!(prepare(win32k), Ok(Pending));
        enter(0, Phase::Entered);
        assert_eq!(prepare(win32k), Ok(Pending));
        assert_eq!(rows().len(), 1);
    }
}
"#;
