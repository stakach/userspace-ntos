//! Execute the native lookup of a hosted lane's IRQL byte (#1260). KVM 52071634678: the first
//! received frame made tcpip's own receive thread read `%cr8`; it matched no lane and was ended.

use std::process::Command;

const LOOKUP: &str = include_str!("../../../components/ntos-executive/src/hosted_lane_irql.rs");
const CR8: &str = include_str!("../../../components/ntos-executive/src/hosted_driver_cr8_fault.rs");
const LAUNCH: &str = include_str!("../../../components/ntos-executive/src/driver_launch.rs");
const LANES: &str = include_str!("../../nt-hosted-runtime/src/provider_export_worker.rs");

const SUPPORT: &str = r#"
#![allow(dead_code, unused_imports)]
use std::ptr::read_volatile;
pub mod spawn_hosts {
    #[derive(Clone, Copy)] pub struct Route(pub u64);
    impl Route { pub fn badge(self) -> u64 { self.0 } }
    #[derive(Clone, Copy)] pub struct PumpChannel {
        pub shared_va: u64, pub tcb: u64, pub ingress_route: Option<Route>,
    }
}
mod nt_hosted_runtime { pub use crate::lanes::*; }
mod lanes { /* NATIVE_LANES */ }
use spawn_hosts::{PumpChannel, Route};
#[derive(Clone, Copy)] pub struct DriverInstance { tcb: u64, exec_shared_va: u64 }
#[derive(Clone, Copy)] pub struct HostedDriverThreadRuntime {
    instance: usize, tcb: u64, exec_alias_slot: u64, shared_bank: Option<Bank>,
}
#[derive(Clone, Copy)] pub struct Bank { component: u64, executive: u64 }
const FSD_SHARED_VADDR: u64 = 0x5000;
pub struct HostedDriverCaller { runtime: Option<HostedDriverThreadRuntime> }
const SH_HOSTED_CURRENT_IRQL: u64 = 0x990;
const FSD_WORKER_KPCR_OFFSET: u64 = 0x1000;
static mut MEMORY: [[u8; 0x4000]; 3] = [[0; 0x4000]; 3];
fn page(n: usize) -> u64 { unsafe { std::ptr::addr_of!(MEMORY[n]) as u64 } }
fn hosted_worker_kpcr(runtime: HostedDriverThreadRuntime) -> Option<(u64, u64)> {
    (runtime.exec_alias_slot == 7).then(|| (0x7000, page(2) + FSD_WORKER_KPCR_OFFSET))
}
const DISPATCH_LEVEL: u8 = 2;
static mut HOSTED_DRIVER_THREAD_RUNTIMES: Option<Vec<HostedDriverThreadRuntime>> = None;
const THREAD: HostedDriverThreadRuntime =
    HostedDriverThreadRuntime { instance: 0, tcb: 20, exec_alias_slot: 7, shared_bank: None };
fn worker() -> HostedDriverThreadRuntime {
    let shared_bank = Some(Bank { component: 0x9000, executive: page(1) });
    HostedDriverThreadRuntime { instance: 0, tcb: 30, exec_alias_slot: 8, shared_bank }
}
fn hosted_driver_caller(_: usize, _: DriverInstance, badge: u64) -> Option<HostedDriverCaller> {
    match badge {
        10 => Some(HostedDriverCaller { runtime: None }),
        20 => Some(HostedDriverCaller { runtime: Some(THREAD) }),
        30 => Some(HostedDriverCaller { runtime: Some(worker()) }),
        _ => None,
    }
}
mod hosted_class_irp_lane {
    pub unsafe fn matches_channel(_: usize, i: super::DriverInstance, c: &super::PumpChannel) -> bool {
        c.tcb == 30 && c.shared_va != i.exec_shared_va
    }
}
mod hosted_provider_export_lane {
    pub unsafe fn matches_channel(_: usize, _: super::DriverInstance, _: &super::PumpChannel) -> bool { false }
}
mod hosted_source_completion_lane {
    pub unsafe fn matches_channel(_: usize, _: super::DriverInstance, _: &super::PumpChannel) -> bool { false }
}
mod hosted_lane_irql { /* NATIVE_LOOKUP */ }

fn main() {
    unsafe {
        let inst = DriverInstance { tcb: 10, exec_shared_va: page(0) };
        let channel = |tcb, shared_va| PumpChannel { shared_va, tcb, ingress_route: Some(Route(tcb)) };
        let at = |badge, channel: &PumpChannel|
            hosted_lane_irql::address(0, inst, &hosted_driver_caller(0, inst, badge).unwrap(), channel);
        let (primary, thread, worker) =
            (channel(10, page(0)), channel(20, page(0)), channel(30, page(1)));
        let thread_irql = page(2) + 0x1000 + 0x50;
        assert_eq!(at(10, &primary), Some(page(0) + 0x990));
        assert_eq!(at(30, &worker), Some(page(1) + 0x990));
        assert_eq!(at(20, &thread), Some(thread_irql), "the thread owns its IRQL");
        // A caller that is not the channel's own thread names no byte.
        assert_eq!(at(20, &primary), None);
        assert_eq!(at(10, &thread), None);
        assert_eq!(at(20, &worker), None);

        // The driver sees the same byte at its own address.
        let seen = |badge, channel: &PumpChannel| hosted_lane_irql::component_address(
            inst, &hosted_driver_caller(0, inst, badge).unwrap(), channel);
        assert_eq!(seen(10, &primary), Some(0x5000 + 0x990));
        assert_eq!(seen(30, &worker), Some(0x9000 + 0x990));
        assert_eq!(seen(20, &thread), Some(0x7000 + 0x50));
        assert_eq!(seen(30, &channel(30, page(0))), None, "another bank than the worker's own");

        // The thread calls back at its own IRQL, whatever the primary is doing.
        *((page(0) + 0x990) as *mut u8) = 2;
        *((page(1) + 0x990) as *mut u8) = 1;
        *(thread_irql as *mut u8) = 0;
        assert_eq!(hosted_lane_irql::provider_callback_irql(0, inst, &thread), 0);
        assert_eq!(hosted_lane_irql::provider_callback_irql(0, inst, &primary), 2);
        assert_eq!(hosted_lane_irql::provider_callback_irql(0, inst, &worker), 1);

        // Any lane of the driver at DISPATCH_LEVEL holds the processor, and no other driver's.
        HOSTED_DRIVER_THREAD_RUNTIMES = Some(vec![THREAD, crate::worker()]);
        let bytes = [page(0) + 0x990, page(1) + 0x990, thread_irql];
        for raised in bytes {
            for byte in bytes { *(byte as *mut u8) = if byte == raised { 2 } else { 1 }; }
            assert!(hosted_lane_irql::at_dispatch_level(0, inst));
            assert_eq!(hosted_lane_irql::at_dispatch_level(1, inst), raised == bytes[0]);
        }
        *(thread_irql as *mut u8) = 1;
        assert!(!hosted_lane_irql::at_dispatch_level(0, inst));
    }
}
"#;

struct FixtureDirectory(std::path::PathBuf);

impl Drop for FixtureDirectory {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn slice<'a>(source: &'a str, from: &str, to: &str) -> &'a str {
    let start = source.find(from).unwrap_or_else(|| panic!("{from}"));
    let end = source[start..].find(to).unwrap_or_else(|| panic!("{to}")) + start;
    &source[start..end]
}

fn without_module_docs(source: &str) -> String {
    source
        .lines()
        .filter(|line| !line.starts_with("//!"))
        .collect::<Vec<_>>()
        .join("\n")
}

#[test]
fn a_system_threads_irql_is_its_own() {
    let lanes = slice(
        LANES,
        "/// Which authenticated lane of a hosted instance",
        "/// The bank a lane's dispatch projects",
    );
    let program = SUPPORT
        .replace("/* NATIVE_LANES */", lanes)
        .replace("/* NATIVE_LOOKUP */", &without_module_docs(LOOKUP));
    let directory = FixtureDirectory(
        std::env::temp_dir().join(format!("system-thread-irql-{}", std::process::id())),
    );
    std::fs::create_dir_all(&directory.0).unwrap();
    let source = directory.0.join("fixture.rs");
    let binary = directory.0.join("fixture");
    std::fs::write(&source, program).unwrap();
    let compiled = Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .args(["--edition=2021", "-A", "warnings", "-o"])
        .arg(&binary)
        .arg(&source)
        .output()
        .unwrap();
    assert!(
        compiled.status.success(),
        "{}",
        String::from_utf8_lossy(&compiled.stderr)
    );
    let run = Command::new(&binary).output().unwrap();
    assert!(
        run.status.success(),
        "{}",
        String::from_utf8_lossy(&run.stderr)
    );
}

/// Every reader and writer names the byte through the same rule.
#[test]
fn every_irql_user_asks_the_calling_lane() {
    assert!(CR8.contains("hosted_lane_irql::address(index, inst, &caller, channel)"));
    // The kernel is told the byte only once root has served an access on it. An interrupt lane's
    // IRQL belongs to a transaction that root alone may change.
    let named = CR8.find("hosted_task_priority::name_byte(").unwrap();
    assert_eq!(CR8.matches("name_byte(").count(), 1);
    assert!(CR8.find("pub(crate) unsafe fn service(").unwrap() < named);
    assert!(CR8.rfind("write_volatile(irql_address").unwrap() < named);
    let interrupt = slice(
        LAUNCH,
        "pub(crate) fn service_hosted_driver_interrupt(",
        "let active_binding =",
    );
    assert!(interrupt.contains("hosted_lane_irql::address(instance_index, inst, &caller, ch)"));
    let callback = slice(
        LAUNCH,
        "unsafe fn service_hosted_provider_callback_service(",
        "let result = {",
    );
    assert!(callback.contains("hosted_lane_irql::provider_callback_irql("));
    let exports = slice(LAUNCH, "unsafe fn hosted_lane_irql_byte()", "\n}\n");
    assert!(exports.contains("kpcr != FSD_KPCR_VA => kpcr + nt_hosted_runtime::KPCR_IRQL"));
}
