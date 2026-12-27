//! Execute the buffered IOCTL output-target gate after an exact provider completion.
//! Busy retains the token and Reply; a reused allocation fences copyout.

use std::{
    process::{Command, Stdio},
    time::{Duration, Instant},
};

const BUFFERED: &str = include_str!(
    "../../../components/ntos-executive/src/hosted_kernel_win32k_buffered_ioctl.rs"
);

fn between<'a>(source: &'a str, start: &str, end: &str) -> &'a str {
    let first = source.find(start).expect("native buffered IOCTL start");
    let last = source[first..].find(end).expect("native buffered IOCTL end") + first;
    &source[first..last]
}

fn fixture_source() -> String {
    let lock = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../nt-hosted-runtime/src/hosted_pool_lock.rs");
    let target = between(BUFFERED, "enum OutputTarget {", "\nstruct CapturedWork {");
    let terminal_gate = between(
        BUFFERED,
        "        if crate::win32k_glue::win32k_stack_alias_for_route(self.route, self.iosb_va, 16)",
        "        let bytes = self",
    );
    format!(
        "#[path = {lock:?}] mod hosted_pool_lock;\n\
         {MOCKS}\n\
         {target}\n\
         impl Work {{\n\
             unsafe fn attempt(&mut self) -> bool {{\n\
                 if self.uncertain {{ return false; }}\n\
                 {terminal_gate}\n\
                 assert_eq!(output_address, OUTPUT_ADDRESS);\n\
                 self.copyouts += 1;\n\
                 self.packet = None;\n\
                 true\n\
             }}\n\
         }}\n\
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
fn buffered_ioctl_terminal_target_retains_busy_and_quarantines_stale() {
    let directory = FixtureDirectory(std::env::temp_dir().join(format!(
        "nt-buffered-ioctl-terminal-{}-{}",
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
        "native buffered IOCTL fixture compile:\n{}",
        String::from_utf8_lossy(&compiled.stderr)
    );

    let mut child = Command::new(&binary)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        if child.try_wait().unwrap().is_some() {
            break;
        }
        if Instant::now() >= deadline {
            child.kill().unwrap();
            let _ = child.wait();
            panic!("root blocked on a component-held pool lock after provider completion");
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "native buffered IOCTL terminal behavior:\n{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

const MOCKS: &str = r#"
use std::sync::atomic::{AtomicU64, Ordering};
type Route = u64;
const OUTPUT_ADDRESS: u64 = 0x7000;
static POOL_LOCK: AtomicU64 = AtomicU64::new(0);
static GENERATION: AtomicU64 = AtomicU64::new(1);
static ROOT_YIELDS: AtomicU64 = AtomicU64::new(0);
fn yield_now() { ROOT_YIELDS.fetch_add(1, Ordering::Relaxed); panic!("root yielded on component lock") }

mod win32k_subsystem {
    use super::*;
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub enum RootPoolError { BusyNoEffect, InvalidIdentity, InsufficientResources, Indeterminate }
    pub mod file_ioctl_target {
        use super::*;
        #[derive(Clone, Copy)]
        pub enum RootIoctlOutputTarget { Pool { address: u64, generation: u64 } }
        impl RootIoctlOutputTarget {
            pub fn address(self) -> u64 {
                match self { Self::Pool { address, .. } => address }
            }
            pub unsafe fn try_is_live(self) -> Result<bool, RootPoolError> {
                hosted_pool_lock::try_acquire_hosted_pool_lock(
                    &POOL_LOCK, hosted_pool_lock::HostedPoolLockHolder::Root,
                ).map_err(|_| RootPoolError::BusyNoEffect)?;
                let live = match self {
                    Self::Pool { generation, .. } => GENERATION.load(Ordering::Acquire) == generation,
                };
                hosted_pool_lock::release_hosted_pool_lock(
                    &POOL_LOCK, hosted_pool_lock::HostedPoolLockHolder::Root,
                ).unwrap();
                Ok(live)
            }
        }
    }
}
mod win32k_glue {
    pub fn win32k_stack_alias_for_route(_: super::Route, va: u64, _: u64) -> Option<u64> { Some(va) }
}
struct Work {
    route: Route, iosb_va: u64, iosb_alias: u64, output_va: u64,
    output: Vec<u8>, target: OutputTarget, uncertain: bool,
    packet: Option<u64>, reply: u64, copyouts: u32,
}
"#;

const CASE: &str = r#"
fn work() -> Work {
    Work {
        route: 11, iosb_va: 0x6000, iosb_alias: 0x6000,
        output_va: OUTPUT_ADDRESS, output: vec![1; 16],
        target: OutputTarget::Stable(
            win32k_subsystem::file_ioctl_target::RootIoctlOutputTarget::Pool {
                address: OUTPUT_ADDRESS, generation: 1,
            },
        ),
        uncertain: false, packet: Some(37), reply: 41, copyouts: 0,
    }
}
fn main() {
    let holder = hosted_pool_lock::HostedPoolLockHolder::Component { stack_pointer: 0x5300_1000 };
    hosted_pool_lock::try_acquire_hosted_pool_lock(&POOL_LOCK, holder).unwrap();
    let mut busy = work();
    assert!(!unsafe { busy.attempt() });
    assert_eq!(busy.packet, Some(37));
    assert_eq!(busy.reply, 41);
    assert_eq!(busy.copyouts, 0);
    assert!(!busy.uncertain, "Busy has no effect and retains the exact completion");
    assert_eq!(ROOT_YIELDS.load(Ordering::Relaxed), 0);
    assert_eq!(POOL_LOCK.load(Ordering::Acquire), holder.word());
    hosted_pool_lock::release_hosted_pool_lock(&POOL_LOCK, holder).unwrap();
    assert!(unsafe { busy.attempt() });
    assert_eq!(busy.packet, None);
    assert_eq!(busy.copyouts, 1);
    GENERATION.store(2, Ordering::Release);
    let mut stale = work();
    assert!(!unsafe { stale.attempt() });
    assert!(stale.uncertain, "reused output allocation must quarantine the completed operation");
    assert_eq!(stale.packet, Some(37));
    assert_eq!(stale.reply, 41);
    assert_eq!(stale.copyouts, 0);
    let mut changed_iosb = work();
    changed_iosb.iosb_alias = 0xdead;
    assert!(!unsafe { changed_iosb.attempt() });
    assert!(changed_iosb.uncertain, "lost IOSB stack alias must quarantine completion");
    assert_eq!(changed_iosb.packet, Some(37));
    assert_eq!(changed_iosb.copyouts, 0);
    let mut changed_output = work();
    changed_output.target = OutputTarget::Stack(OUTPUT_ADDRESS + 8);
    assert!(!unsafe { changed_output.attempt() });
    assert!(changed_output.uncertain, "lost output stack alias must quarantine completion");
    assert_eq!(changed_output.packet, Some(37));
    assert_eq!(changed_output.copyouts, 0);
}
"#;
