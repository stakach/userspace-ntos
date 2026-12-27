//! Execute WDDM's native caller-range admission with a component-held provider-pool lock.
//! The original Call, Reply and packet must remain owned when capture has no effects.

use std::{
    process::{Command, Stdio},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

const BRIDGE: &str =
    include_str!("../../../components/ntos-executive/src/hosted_dxg_registration/wddm_bridge.rs");
const IOCTL: &str =
    include_str!("../../../components/ntos-executive/src/hosted_kernel_win32k_source_ioctl.rs");

fn method<'a>(source: &'a str, signature: &str) -> &'a str {
    let start = source.find(signature).expect("native method");
    let open = source[start..].find('{').expect("native method body") + start;
    let mut depth = 0;
    for (offset, byte) in source.as_bytes()[open..].iter().enumerate() {
        match byte {
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 { return &source[start..=open + offset]; }
            }
            _ => {}
        }
    }
    panic!("complete native method");
}

fn caller_range_admission() -> &'static str {
    let start = BRIDGE.find("        let mut captured: [Option<(Target, u64)>;")
        .expect("WDDM caller range start");
    let end = BRIDGE[start..]
        .find("        let Self { route, provider_binding: _, dependent: _,")
        .expect("WDDM caller range end") + start;
    &BRIDGE[start..end]
}

fn fixture_source() -> String {
    let lock = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../nt-hosted-runtime/src/hosted_pool_lock.rs");
    let try_capture = method(IOCTL, "    pub(super) unsafe fn try_capture(");
    let try_address = method(IOCTL, "    pub(super) unsafe fn try_address_if_live(");
    let admission = caller_range_admission();
    format!(
        "#[path = {lock:?}] mod hosted_pool_lock;\n{MOCKS}\n\
         mod hosted_dxg_registration {{\n\
             pub mod hosted_kernel_win32k_source_ioctl {{\n\
                 use crate::*;\n\
                 pub enum Target {{ None, Stack {{ va: u64, alias: u64, len: u64 }}, Stable(win32k_subsystem::file_ioctl_target::RootIoctlOutputTarget) }}\n\
                 impl Target {{\n{try_capture}\n\
{try_address}\n\
                 }}\n\
             }}\n\
             pub mod wddm_bridge {{\n\
                 use crate::*;\n\
                 pub struct WddmAdmission {{ pub route: Route, pub slot: u64, pub reply: u64, pub packet: Option<u64>, pub classified: [HostedCallerArgument; HOSTED_PROVIDER_EXPORT_ARG_CAP] }}\n\
                 pub enum WddmBridgeStep {{ Admission(WddmAdmission) }}\n\
                 pub enum WddmBridgeProgress {{ Retry(WddmBridgeStep), Fence(WddmBridgeStep), Reply((i32, u64)) }}\n\
                 impl WddmAdmission {{\n\
                     pub unsafe fn enter(self) -> WddmBridgeProgress {{\n\
                         use win32k_subsystem::RootPoolError;\n\
                         use super::hosted_kernel_win32k_source_ioctl::Target;\n\
{admission}\n\
                         let (_target, caller_exec) = captured[0].take().expect(\"caller capture\");\n\
                         assert_eq!((self.reply, self.packet), (17, Some(23)));\n\
                         DISPATCHES.fetch_add(1, Ordering::Relaxed);\n\
                         WddmBridgeProgress::Reply((STATUS_SUCCESS, caller_exec))\n\
                     }}\n\
                 }}\n\
             }}\n\
         }}\n{CASE}"
    )
}

struct FixtureDirectory(std::path::PathBuf);

impl Drop for FixtureDirectory {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn wddm_caller_range_busy_retains_exact_call_before_provider_entry() {
    let directory = FixtureDirectory(std::env::temp_dir().join(format!(
        "nt-wddm-capture-{}-{}",
        std::process::id(),
        SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos(),
    )));
    std::fs::create_dir(&directory.0).unwrap();
    let input = directory.0.join("fixture.rs");
    let binary = directory.0.join("fixture");
    std::fs::write(&input, fixture_source()).unwrap();
    let compiled = Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .args(["--edition=2021", "-Awarnings"])
        .arg(&input).arg("-o").arg(&binary).output().unwrap();
    assert!(compiled.status.success(), "native WDDM fixture compile:\n{}",
        String::from_utf8_lossy(&compiled.stderr));

    let mut child = Command::new(&binary)
        .stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        if child.try_wait().unwrap().is_some() { break; }
        if Instant::now() >= deadline {
            child.kill().unwrap();
            let _ = child.wait();
            panic!("WDDM root waited on the suspended component's pool lock");
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success(), "native WDDM caller capture:\n{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr));
}

const MOCKS: &str = r#"
use std::sync::atomic::{AtomicU64, Ordering};
type Route = u64;
const POOL_ADDRESS: u64 = 0x4000;
const STATUS_SUCCESS: i32 = 0;
const STATUS_ACCESS_VIOLATION: i32 = -1;
const STATUS_INSUFFICIENT_RESOURCES: i32 = -2;
static POOL_LOCK: AtomicU64 = AtomicU64::new(0);
static ROOT_YIELDS: AtomicU64 = AtomicU64::new(0);
static TARGET_CAPTURES: AtomicU64 = AtomicU64::new(0);
static DISPATCHES: AtomicU64 = AtomicU64::new(0);
fn yield_now() { ROOT_YIELDS.fetch_add(1, Ordering::Relaxed); panic!("root yielded on component lock") }
mod win32k_glue {
    pub fn win32k_stack_alias_for_route(_: super::Route, _: u64, _: u64) -> Option<u64> { None }
}
mod win32k_subsystem {
    use super::*;
    #[derive(Debug, Clone, Copy, Eq, PartialEq)]
    pub enum RootPoolError { BusyNoEffect, InvalidIdentity, InsufficientResources, Indeterminate }
    pub mod file_ioctl_target {
        use super::*;
        pub struct RootIoctlOutputTarget(u64);
        impl RootIoctlOutputTarget {
            pub fn address(&self) -> u64 { self.0 }
            pub fn try_is_live(&self) -> Result<bool, RootPoolError> {
                hosted_pool_lock::try_acquire_hosted_pool_lock(
                    &POOL_LOCK, hosted_pool_lock::HostedPoolLockHolder::Root,
                ).map_err(|_| RootPoolError::BusyNoEffect)?;
                hosted_pool_lock::release_hosted_pool_lock(
                    &POOL_LOCK, hosted_pool_lock::HostedPoolLockHolder::Root,
                ).unwrap();
                Ok(true)
            }
        }
        pub unsafe fn try_capture_root_output(_: u64, _: u64)
            -> Result<Option<RootIoctlOutputTarget>, RootPoolError> {
            hosted_pool_lock::try_acquire_hosted_pool_lock(
                &POOL_LOCK, hosted_pool_lock::HostedPoolLockHolder::Root,
            ).map_err(|_| RootPoolError::BusyNoEffect)?;
            TARGET_CAPTURES.fetch_add(1, Ordering::Relaxed);
            hosted_pool_lock::release_hosted_pool_lock(
                &POOL_LOCK, hosted_pool_lock::HostedPoolLockHolder::Root,
            ).unwrap();
            Ok(Some(RootIoctlOutputTarget(POOL_ADDRESS)))
        }
    }
}
const HOSTED_PROVIDER_EXPORT_ARG_CAP: usize = 1;
#[derive(Clone, Copy)]
enum HostedCallerArgument {
    Scalar(u64), Null,
    Buffer { address: u64, bytes: u64, copy_in: bool, copy_out: bool },
}
fn reject(_: &[u8], _: u64, status: i32) -> (i32, u64) { (status, 0) }
"#;

const CASE: &str = r#"
fn main() {
    use hosted_dxg_registration::wddm_bridge::{WddmAdmission, WddmBridgeProgress, WddmBridgeStep};
    let holder = hosted_pool_lock::HostedPoolLockHolder::Component { stack_pointer: 0x5300_1000 };
    let admission = WddmAdmission {
        route: 11, slot: 3, reply: 17, packet: Some(23),
        classified: [HostedCallerArgument::Buffer {
            address: POOL_ADDRESS, bytes: 16, copy_in: false, copy_out: false,
        }],
    };
    hosted_pool_lock::try_acquire_hosted_pool_lock(&POOL_LOCK, holder).unwrap();
    let retained = match unsafe { admission.enter() } {
        WddmBridgeProgress::Retry(WddmBridgeStep::Admission(admission)) => admission,
        _ => panic!("Busy must retain exact admission"),
    };
    assert_eq!((retained.route, retained.reply, retained.packet), (11, 17, Some(23)));
    assert_eq!(DISPATCHES.load(Ordering::Relaxed), 0);
    assert_eq!(TARGET_CAPTURES.load(Ordering::Relaxed), 0);
    assert_eq!(ROOT_YIELDS.load(Ordering::Relaxed), 0);
    assert_eq!(POOL_LOCK.load(Ordering::Acquire), holder.word());
    hosted_pool_lock::release_hosted_pool_lock(&POOL_LOCK, holder).unwrap();
    assert!(matches!(unsafe { retained.enter() }, WddmBridgeProgress::Reply((STATUS_SUCCESS, POOL_ADDRESS))));
    assert_eq!(DISPATCHES.load(Ordering::Relaxed), 1);
    assert_eq!(TARGET_CAPTURES.load(Ordering::Relaxed), 1);
}
"#;
