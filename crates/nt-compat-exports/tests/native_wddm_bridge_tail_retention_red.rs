//! Execute the native WDDM bridge tail after a provider export has returned.
//! A busy or retired caller target cannot turn that entered result into a terminal
//! failure or release its captured owner; only a live target permits one copyout.

use std::{
    process::{Command, Stdio},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

const SOURCE: &str =
    include_str!("../../../components/ntos-executive/src/hosted_dxg_registration/wddm_bridge.rs");

fn fixture_source() -> String {
    let tail = &SOURCE[SOURCE.find("struct BridgeTail {").expect("native bridge tail")..];
    format!(
        "{MOCKS}\nmod hosted_dxg_registration {{\n\
             pub mod hosted_kernel_win32k_source_ioctl {{\n\
                 use crate::{{POOL_BUSY, GENERATION, TARGET_DROPS}};\n\
                 use std::sync::atomic::Ordering;\n\
                 pub struct Target(pub u64);\n\
                 impl Target {{\n\
                     pub unsafe fn try_address_if_live(&self, _: u64)\n\
                         -> Result<Option<u64>, crate::win32k_subsystem::RootPoolError> {{\n\
                         if POOL_BUSY.load(Ordering::Acquire) {{\n\
                             Err(crate::win32k_subsystem::RootPoolError::BusyNoEffect)\n\
                         }} else {{\n\
                             Ok((GENERATION.load(Ordering::Acquire) == 1).then_some(self.0))\n\
                         }}\n\
                     }}\n\
                 }}\n\
                 impl Drop for Target {{\n\
                     fn drop(&mut self) {{ TARGET_DROPS.fetch_add(1, Ordering::Relaxed); }}\n\
                 }}\n\
             }}\n\
             pub mod wddm_bridge {{\n\
                 use crate::*;\n\
                 enum WddmBridgeStep {{ Returned {{ result: Result<u64, i32>, tail: BridgeTail }} }}\n\
                 enum WddmBridgeProgress {{ Reply((i32, u64)), Retry(WddmBridgeStep), Fence(WddmBridgeStep) }}\n\
                 {tail}\n\
                 {CASE}\n\
             }}\n\
         }}\nfn main() {{ hosted_dxg_registration::wddm_bridge::run_case(); }}"
    )
}

struct FixtureDirectory(std::path::PathBuf);

impl Drop for FixtureDirectory {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn provider_result_and_target_survive_busy_and_stale_terminal_checks() {
    let directory = FixtureDirectory(std::env::temp_dir().join(format!(
        "nt-wddm-tail-{}-{}",
        std::process::id(),
        SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos(),
    )));
    std::fs::create_dir(&directory.0).unwrap();
    let input = directory.0.join("fixture.rs");
    let binary = directory.0.join("fixture");
    std::fs::write(&input, fixture_source()).unwrap();
    let compiled = Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .args(["--edition=2021", "-Awarnings"])
        .arg(&input)
        .arg("-o")
        .arg(&binary)
        .output()
        .unwrap();
    assert!(
        compiled.status.success(),
        "native bridge fixture compile:\n{}",
        String::from_utf8_lossy(&compiled.stderr)
    );
    for scenario in ["busy", "stale", "live", "uncertain"] {
        let mut child = Command::new(&binary).arg(scenario)
            .stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            if child.try_wait().unwrap().is_some() { break; }
            if Instant::now() >= deadline {
                child.kill().unwrap();
                let _ = child.wait();
                panic!("{scenario} root blocked after provider completion");
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        let output = child.wait_with_output().unwrap();
        assert!(
            output.status.success(),
            "{scenario} after entered provider export:\n{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }
}

const MOCKS: &str = r#"
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
const HOSTED_PROVIDER_EXPORT_ARG_CAP: usize = 4;
const STATUS_SUCCESS: i32 = 0;
const STATUS_ACCESS_VIOLATION: i32 = -1;
static POOL_BUSY: AtomicBool = AtomicBool::new(false);
static GENERATION: AtomicU64 = AtomicU64::new(1);
static TARGET_DROPS: AtomicU64 = AtomicU64::new(0);
static REJECTS: AtomicU64 = AtomicU64::new(0);
static COPYOUTS: AtomicU64 = AtomicU64::new(0);
mod win32k_subsystem {
    #[derive(Debug, Clone, Copy, Eq, PartialEq)]
    pub enum RootPoolError { BusyNoEffect, InvalidIdentity, InsufficientResources, Indeterminate }
}
mod nt_component_suspension { pub mod peer_registry { pub type PeerRoute = u64; } }
type HostedProviderExportMarshalPolicy = u64;
type ProviderMarshalState = u64;
#[derive(Clone, Copy)]
struct HostedProviderSingleton { instance: u64 }
#[derive(Clone, Copy)]
struct DriverInstance;
fn complete_provider_export_marshal(
    _: HostedProviderExportMarshalPolicy, _: &ProviderMarshalState, _: u64,
    _: &mut u64, _: bool,
) { COPYOUTS.fetch_add(1, Ordering::Relaxed); }
unsafe fn trace(_: &[u8], _: u64, _: u64, _: &[u64], _: u64) {}
unsafe fn trace_failed_request<T>(_: &T) {}
unsafe fn reject(_: &[u8], _: u64, status: i32) -> (i32, u64) {
    REJECTS.fetch_add(1, Ordering::Relaxed);
    (status, 0)
}
"#;

const CASE: &str = r#"
pub fn run_case() {
    use super::hosted_kernel_win32k_source_ioctl::Target;
    let scenario = std::env::args().nth(1).expect("scenario");
    POOL_BUSY.store(scenario == "busy", Ordering::Release);
    GENERATION.store(if scenario == "stale" { 2 } else { 1 }, Ordering::Release);
    let tail = BridgeTail {
        targets: [Some((Target(0x4000), 0x4000)), None, None, None],
        route: 11, policy: 0, state: 0,
        singleton: HostedProviderSingleton { instance: 7 }, provider_inst: DriverInstance,
        slot: 3, provider_rva: 0x100, caller_args: [0; HOSTED_PROVIDER_EXPORT_ARG_CAP],
        argument_count: 1,
    };
    let answer = unsafe { tail.try_finish(if scenario == "uncertain" { Err(-3) } else { Ok(42) }) };
    match (scenario.as_str(), answer) {
        ("busy", WddmBridgeProgress::Retry(WddmBridgeStep::Returned { result, tail })) => {
            assert_eq!(result, Ok(42), "retain the entered provider result");
            assert_eq!(REJECTS.load(Ordering::Relaxed), 0);
            assert_eq!(COPYOUTS.load(Ordering::Relaxed), 0);
            assert_eq!(TARGET_DROPS.load(Ordering::Relaxed), 0);
            POOL_BUSY.store(false, Ordering::Release);
            assert!(matches!(unsafe { tail.try_finish(result) },
                WddmBridgeProgress::Reply((STATUS_SUCCESS, 42))));
            assert_eq!(COPYOUTS.load(Ordering::Relaxed), 1);
            assert_eq!(REJECTS.load(Ordering::Relaxed), 0);
        }
        ("stale", WddmBridgeProgress::Fence(WddmBridgeStep::Returned { result, tail })) => {
            assert_eq!(result, Ok(42), "fence the entered provider result");
            assert_eq!(REJECTS.load(Ordering::Relaxed), 0);
            assert_eq!(COPYOUTS.load(Ordering::Relaxed), 0);
            assert_eq!(TARGET_DROPS.load(Ordering::Relaxed), 0);
            std::mem::forget(tail);
        }
        ("uncertain", WddmBridgeProgress::Fence(WddmBridgeStep::Returned { result, tail })) => {
            assert_eq!(result, Err(-3), "fence the uncertain provider effect");
            assert_eq!(REJECTS.load(Ordering::Relaxed), 0);
            assert_eq!(COPYOUTS.load(Ordering::Relaxed), 0);
            assert_eq!(TARGET_DROPS.load(Ordering::Relaxed), 0);
            std::mem::forget(tail);
        }
        ("live", WddmBridgeProgress::Reply((STATUS_SUCCESS, 42))) => {
            assert_eq!(REJECTS.load(Ordering::Relaxed), 0);
            assert_eq!(COPYOUTS.load(Ordering::Relaxed), 1);
        }
        _ => panic!("wrong bridge tail transition for {scenario}"),
    }
}
"#;
