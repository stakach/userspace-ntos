//! #1319: a win32k thread-exit callout announced its pending IOCTL while the root drove that
//! callout. Only the root's own pass answered announcements, so the callout and the root waited
//! for each other forever. Runs the production owner of the announcement.

const ARMED: &str = include_str!(
    "../../../components/ntos-executive/src/hosted_kernel_win32k_source_armed.rs");
const SERVICE: &str = include_str!("../../../components/ntos-executive/src/service_sec_image.rs");
const SOURCE_WORK: &str = include_str!(
    "../../../components/ntos-executive/src/kernel_provider_source_work.rs");

fn body<'a>(source: &'a str, start: &str) -> &'a str {
    let source = source.split_once(start).unwrap_or_else(|| panic!("missing {start}")).1;
    source.split_once("\n}\n").expect("function end").0
}

#[test]
fn every_nested_wait_drives_an_announcement() {
    let runner = body(SERVICE, "unsafe fn redrive_nested_hosted_file_work()");
    let runner = runner.split_once("// Check each owner immediately before entry.").unwrap().1;
    assert!(runner.contains("hosted_kernel_win32k_source_armed::nested_work_ready()"));
    assert!(runner.contains("hosted_kernel_win32k_source_armed::redrive_nested()"));
    for list in ["unsafe fn nested_hosted_file_work_ready()", "unsafe fn nested_child_ready_bits()"] {
        assert!(body(SERVICE, list)
            .contains("hosted_kernel_win32k_source_armed::nested_work_ready()"), "{list}");
    }
    assert!(body(SERVICE, "unsafe fn nested_runner_deadlines()")
        .contains("hosted_kernel_win32k_source_armed::next_deadline()"));
}

#[test]
fn a_retry_does_not_receive_on_a_lane_whose_announcement_is_unanswered() {
    assert!(body(SOURCE_WORK, "unsafe fn own_source_unfinished(")
        .contains("hosted_kernel_win32k_source_armed::unanswered("));
}

#[test]
fn an_announcement_is_answered_without_the_roots_own_pass() {
    let source = format!("extern crate alloc;\nmod armed {{\nuse crate::{{nt_component_suspension, nt_io_manager, nt_process}};\n{}\n}}\n{SUPPORT}\n{CASES}",
        ARMED.replace("//!", "//"));
    let directory = std::env::temp_dir().join(format!("nt-source-armed-{}", std::process::id()));
    std::fs::create_dir_all(&directory).unwrap();
    let (input, binary) = (directory.join("fixture.rs"), directory.join("fixture"));
    std::fs::write(&input, source).unwrap();
    let compiled = std::process::Command::new(std::env::var("RUSTC").unwrap_or("rustc".into()))
        .args(["--edition=2021", "--test", "-Awarnings"]).arg(&input).arg("-o").arg(&binary)
        .output().unwrap();
    assert!(compiled.status.success(), "{}", String::from_utf8_lossy(&compiled.stderr));
    let ran = std::process::Command::new(&binary).arg("--test-threads=1").output().unwrap();
    std::fs::remove_dir_all(&directory).unwrap();
    assert!(ran.status.success(), "{}{}", String::from_utf8_lossy(&ran.stdout),
        String::from_utf8_lossy(&ran.stderr));
}

const SUPPORT: &str = r##"
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
static NOW: AtomicU64 = AtomicU64::new(0);
static BUSY: AtomicBool = AtomicBool::new(false);
static STALE: AtomicBool = AtomicBool::new(false);
static ANSWERED: AtomicU64 = AtomicU64::new(0);
static TOKEN: AtomicU64 = AtomicU64::new(0);
fn monotonic_time_100ns() -> u64 { NOW.load(Ordering::SeqCst) }
mod allocator { pub fn enter_durable() {} }
mod nt_process {
    pub const STATUS_INVALID_PARAMETER: u32 = 0xC000_000D;
    pub const STATUS_INSUFFICIENT_RESOURCES: u32 = 0xC000_009A;
}
mod nt_component_suspension {
    pub mod peer_registry { #[derive(Clone, Copy, PartialEq)] pub struct PeerRoute(pub u64); }
    #[derive(Clone, Copy, PartialEq)] pub struct LaneDispatchIdentity(pub u64);
    #[derive(Clone, Copy, PartialEq, Debug)]
    pub enum NestedChildRedrive { Progressed, Waiting, OwnedPending, Uncertain }
}
mod nt_io_manager { pub mod source_pending_armed {
    #[derive(Clone, Copy, PartialEq)] pub struct PendingArmedIdentity;
    pub const PACKET_BYTES: usize = 64;
    pub fn decode(_: &[u8]) -> Result<PendingArmedIdentity, ()> { Ok(PendingArmedIdentity) }
} }
struct Domains; impl Domains { fn identity(&self) -> Option<u64> { Some(1) } }
static mut PROVIDER_WAIT_DOMAINS: Domains = Domains;
fn win32k_provider_domain_is_current(_: u64) -> bool { !STALE.load(Ordering::SeqCst) }
mod win32k_subsystem {
    use crate::*;
    #[derive(Clone, Copy)] pub struct ProviderPoolPacketLease;
    pub enum RootPoolError { BusyNoEffect, InvalidIdentity, InsufficientResources, Indeterminate }
    pub unsafe fn try_capture_root_provider_pool_packet_by_generation(_: u64, _: usize, _: u64)
        -> Result<(ProviderPoolPacketLease, [u8; 64]), RootPoolError> {
        if BUSY.load(Ordering::SeqCst) { Err(RootPoolError::BusyNoEffect) }
        else { Ok((ProviderPoolPacketLease, [0; 64])) }
    }
    pub unsafe fn try_provider_pool_packet_lease_live(_: ProviderPoolPacketLease)
        -> Result<bool, RootPoolError> { Ok(true) }
}
mod driver_launch { pub unsafe fn arm_win32k_source_pending(
    _: crate::nt_component_suspension::peer_registry::PeerRoute,
    _: crate::nt_io_manager::source_pending_armed::PendingArmedIdentity) -> Result<(), i32> { Ok(()) } }
mod spawn_hosts { pub mod shared_ingress { pub mod owner { pub mod runtime {
    use crate::*;
    use crate::nt_component_suspension::{peer_registry::PeerRoute, LaneDispatchIdentity};
    #[derive(Clone, Copy, PartialEq)] pub enum PhysicalDomain { Provider { catalog: u64, domain: u64 }, Root }
    #[derive(Clone, Copy, PartialEq)] pub struct PhysicalSource { pub domain: PhysicalDomain }
    pub const SOURCE: PhysicalSource =
        PhysicalSource { domain: PhysicalDomain::Provider { catalog: 1, domain: 1 } };
    type D = LaneDispatchIdentity;
    pub unsafe fn next_service_wait_token() -> Result<u64, ()> { Ok(TOKEN.fetch_add(1, Ordering::SeqCst) + 1) }
    pub unsafe fn park_retained_service(_: PeerRoute, _: u64) -> Result<(), ()> { Ok(()) }
    pub unsafe fn retained_service_cancelled(_: PeerRoute, _: D, _: u64, _: u64) -> bool { false }
    pub unsafe fn acknowledge_retained_service_cancellation(_: PeerRoute, _: D, _: u64, _: u64) -> Result<(), ()> { Ok(()) }
    pub unsafe fn physical_source(_: PeerRoute) -> Result<PhysicalSource, ()> { Ok(SOURCE) }
    pub unsafe fn wake_service(_: PeerRoute, _: D, _: u64, token: u64, status: i32) -> Result<(), ()> {
        assert_eq!(status, 0); ANSWERED.store(token, Ordering::SeqCst); Ok(())
    }
    pub unsafe fn retained_service_reply_not_entered(_: PeerRoute, _: D, _: u64, _: u64) -> Result<bool, ()> { Ok(false) }
    pub unsafe fn reconcile_retained_service_reply(_: PeerRoute, _: D, _: u64, _: u64) -> Result<bool, ()> { Ok(true) }
    pub unsafe fn retire_stopped_acknowledged_retained_service(_: PeerRoute, _: D, _: u64, _: u64) -> Result<(), ()> { Ok(()) }
} } } }
"##;

const CASES: &str = r##"
use nt_component_suspension::{peer_registry::PeerRoute, LaneDispatchIdentity, NestedChildRedrive as Step};
const LANE: (PeerRoute, LaneDispatchIdentity) = (PeerRoute(1), LaneDispatchIdentity(2));
unsafe fn announce() -> u64 {
    assert_eq!(armed::submit(LANE.0, LANE.1, 3, spawn_hosts::shared_ingress::owner::runtime::SOURCE,
        0x1000, 64, 7), None);
    TOKEN.load(Ordering::SeqCst)
}
unsafe fn unanswered(token: u64) -> bool { armed::unanswered(LANE.0, LANE.1, 3, token) }

#[test]
fn a_busy_pool_is_a_wait_and_a_free_one_answers() { unsafe {
    assert!(!armed::nested_work_ready());
    BUSY.store(true, Ordering::SeqCst);
    let token = announce();
    assert!(armed::nested_work_ready() && unanswered(token) && !unanswered(token + 1));
    assert_eq!(armed::redrive_nested(), Step::Waiting, "a refusal without effect");
    assert!(!armed::nested_work_ready(), "it is asked again only when its own retry is due");
    assert!(unanswered(token));
    BUSY.store(false, Ordering::SeqCst);
    NOW.store(armed::next_deadline().unwrap(), Ordering::SeqCst);
    assert!(armed::nested_work_ready());
    assert_eq!(armed::redrive_nested(), Step::Progressed);
    assert_eq!(ANSWERED.load(Ordering::SeqCst), token);
    assert!(!unanswered(token) && !armed::has_outstanding());
} }

#[test]
fn b_an_uncertain_announcement_does_not_hold_back_the_next() { unsafe {
    STALE.store(true, Ordering::SeqCst);
    let lost = announce();
    assert_eq!(armed::redrive_nested(), Step::Uncertain);
    assert!(!armed::nested_work_ready() && unanswered(lost));
    STALE.store(false, Ordering::SeqCst);
    let token = announce();
    assert!(armed::nested_work_ready());
    assert_eq!(armed::redrive_nested(), Step::Progressed);
    assert_eq!(ANSWERED.load(Ordering::SeqCst), token);
    assert!(armed::has_outstanding(), "the uncertain one stays owned");
} }
"##;
