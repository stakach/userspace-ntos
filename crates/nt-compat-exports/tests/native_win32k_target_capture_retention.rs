//! Run the native root target selector while a component holds the provider pool.
//! IOCTL and FSD admission must keep the captured packet and Reply until a safe retry.

use std::{
    process::{Command, Stdio},
    time::{Duration, Instant},
};

const IOCTL: &str =
    include_str!("../../../components/ntos-executive/src/hosted_kernel_win32k_source_ioctl.rs");
const FSD: &str =
    include_str!("../../../components/ntos-executive/src/hosted_kernel_win32k_source_fsd.rs");
const TARGET: &str =
    include_str!("../../../components/ntos-executive/src/win32k_subsystem/file_ioctl_target.rs");

fn between<'a>(source: &'a str, start: &str, end: &str) -> &'a str {
    let first = source.find(start).expect("native capture start");
    let last = source[first..].find(end).expect("native capture end") + first;
    &source[first..last]
}

fn method<'a>(source: &'a str, signature: &str) -> &'a str {
    let start = source.find(signature).expect("native target method");
    let open = source[start..].find('{').expect("native target body") + start;
    let mut depth = 0;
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
    panic!("complete native target method");
}

fn fixture_source() -> String {
    let lock_module = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../nt-hosted-runtime/src/hosted_pool_lock.rs");
    let target_type = between(IOCTL, "pub(super) enum Target {", "\nimpl Target {");
    let (selector, call) = if IOCTL.contains("unsafe fn try_capture(") {
        (
            method(IOCTL, "pub(super) unsafe fn try_capture("),
            "Target::try_capture",
        )
    } else {
        (
            method(IOCTL, "pub(super) unsafe fn capture("),
            "Target::capture",
        )
    };
    let legacy = TARGET
        .contains("pub(crate) unsafe fn capture_root_output(")
        .then(|| method(TARGET, "pub(crate) unsafe fn capture_root_output("))
        .unwrap_or("");
    format!(
        "#[path = {lock_module:?}] mod hosted_pool_lock;\n{SUPPORT}\n\
         mod win32k_subsystem {{\n    use super::*;\n    pub enum RootPoolError {{ BusyNoEffect, InvalidIdentity }}\n\
         pub mod file_ioctl_target {{\n        use super::*;\n\
         #[derive(Clone, Copy)] pub struct RootIoctlOutputTarget(pub u64);\n\
         pub unsafe fn try_capture_root_output(address: u64, length: u64)\n\
             -> Result<Option<RootIoctlOutputTarget>, RootPoolError> {{\n\
             hosted_pool_lock::try_acquire_hosted_pool_lock(\n\
                 &POOL_LOCK, hosted_pool_lock::HostedPoolLockHolder::Root,\n\
             ).map_err(|_| RootPoolError::BusyNoEffect)?;\n\
             let target = (length != 0 && address == POOL_ADDRESS)\n\
                 .then_some(RootIoctlOutputTarget(address));\n\
             hosted_pool_lock::release_hosted_pool_lock(\n\
                 &POOL_LOCK, hosted_pool_lock::HostedPoolLockHolder::Root,\n\
             ).unwrap();\n\
             Ok(target)\n\
         }}\n{legacy}\n    }}\n}}\n\
         mod native {{\n    use super::*;\n{target_type}\nimpl Target {{\n{selector}\n}}\n}}\n\
         use native::Target;\n\
         fn select() -> Outcome {{ unsafe {{ {call}(ROUTE, POOL_ADDRESS, 16).outcome() }} }}\n\
         {CASE}"
    )
}

struct FixtureDirectory(std::path::PathBuf);

impl Drop for FixtureDirectory {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn retained_root_target_capture_never_waits_on_component_pool_lock() {
    let directory = FixtureDirectory(std::env::temp_dir().join(format!(
        "nt-win32k-target-retention-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos(),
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
        "native target selector fixture compile:\n{}",
        String::from_utf8_lossy(&compiled.stderr)
    );

    let mut child = Command::new(&binary)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // A wait on the lock never ends. A busy host may take long to start a new program.
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        if child.try_wait().unwrap().is_some() {
            break;
        }
        if Instant::now() >= deadline {
            child.kill().unwrap();
            let _ = child.wait();
            panic!("root waited on a component-held pool lock with a captured packet and Reply");
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "native target capture behavior:\n{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );

    for source in [IOCTL, FSD] {
        let admit = between(
            source,
            "            CapturePhase::Admit => {",
            "            CapturePhase::ReadyReply => {",
        );
        let first = admit
            .find("try_capture(")
            .expect("typed target preflight in Admit");
        let last = admit
            .find("self.packet.take()")
            .expect("retained packet transfer");
        assert!(
            first < last,
            "target Busy must be handled before packet transfer"
        );
        assert!(
            admit.matches("try_capture(").count() >= 2,
            "both output and IOSB must preflight"
        );
        let finish = between(source, "unsafe fn finish_capture(", "\nimpl CaptureWork {");
        assert!(
            !finish.lines().any(|line| {
                line.trim_start().starts_with("Target::capture(")
                    || line.contains("= Target::capture(")
            }),
            "finish_capture must not reacquire the pool"
        );
    }
}

const SUPPORT: &str = r#"
use std::sync::atomic::{AtomicU64, Ordering};

type Route = u64;
const ROUTE: Route = 11;
const POOL_ADDRESS: u64 = 0x4000;
static POOL_LOCK: AtomicU64 = AtomicU64::new(0);
static ROOT_YIELDS: AtomicU64 = AtomicU64::new(0);
fn yield_now() {
    ROOT_YIELDS.fetch_add(1, Ordering::Relaxed);
    std::thread::yield_now();
}
mod win32k_glue {
    pub fn win32k_stack_alias_for_route(_: super::Route, _: u64, _: u64) -> Option<u64> {
        None
    }
}
enum Outcome { Busy, Captured, Invalid }
trait CaptureOutcome { fn outcome(self) -> Outcome; }
impl CaptureOutcome for Option<Target> {
    fn outcome(self) -> Outcome {
        if self.is_some() { Outcome::Captured } else { Outcome::Invalid }
    }
}
impl CaptureOutcome for Result<Option<Target>, win32k_subsystem::RootPoolError> {
    fn outcome(self) -> Outcome {
        match self {
            Ok(Some(_)) => Outcome::Captured,
            Ok(None) | Err(win32k_subsystem::RootPoolError::InvalidIdentity) => Outcome::Invalid,
            Err(win32k_subsystem::RootPoolError::BusyNoEffect) => Outcome::Busy,
        }
    }
}
"#;

const CASE: &str = r#"
struct CaptureOwner { packet: Option<u64>, reply: u64, transfers: u32 }
impl CaptureOwner {
    fn step(&mut self) -> Outcome {
        match select() {
            Outcome::Busy => Outcome::Busy,
            Outcome::Invalid => Outcome::Invalid,
            Outcome::Captured => {
                assert_eq!(self.packet.take(), Some(37));
                self.transfers += 1;
                Outcome::Captured
            }
        }
    }
}
fn main() {
    let component = hosted_pool_lock::HostedPoolLockHolder::Component {
        stack_pointer: 0x53a0_1000,
    };
    hosted_pool_lock::try_acquire_hosted_pool_lock(&POOL_LOCK, component).unwrap();
    let mut owner = CaptureOwner { packet: Some(37), reply: 41, transfers: 0 };
    assert!(matches!(owner.step(), Outcome::Busy));
    assert_eq!(owner.packet, Some(37));
    assert_eq!(owner.reply, 41);
    assert_eq!(owner.transfers, 0);
    assert_eq!(ROOT_YIELDS.load(Ordering::Relaxed), 0);
    assert_eq!(POOL_LOCK.load(Ordering::Acquire), component.word());

    hosted_pool_lock::release_hosted_pool_lock(&POOL_LOCK, component).unwrap();
    assert!(matches!(owner.step(), Outcome::Captured));
    assert_eq!(owner.packet, None);
    assert_eq!(owner.reply, 41);
    assert_eq!(owner.transfers, 1);
    assert_eq!(ROOT_YIELDS.load(Ordering::Relaxed), 0);
}
"#;
