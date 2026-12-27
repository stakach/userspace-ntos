//! Execute the root IOCTL source-liveness and pre-entry/terminal decision prefixes.
//! A component-held pool lock is Busy, while a reused address with a new generation is stale.

use std::{
    process::{Command, Stdio},
    time::{Duration, Instant},
};

const SOURCE: &str =
    include_str!("../../../components/ntos-executive/src/hosted_kernel_win32k_source_ioctl.rs");

fn between<'a>(source: &'a str, start: &str, end: &str) -> &'a str {
    let first = source.find(start).expect("native IOCTL source start");
    let last = source[first..].find(end).expect("native IOCTL source end") + first;
    &source[first..last]
}

fn optional_method(source: &str, name: &str) -> String {
    let start = ["    unsafe fn ", "    fn "]
        .into_iter()
        .find_map(|prefix| source.find(&format!("{prefix}{name}(")))
        .map_or_else(String::new, |start| {
            let open = source[start..].find('{').expect("native method body") + start;
            let mut depth = 0;
            for (offset, byte) in source.as_bytes()[open..].iter().enumerate() {
                match byte {
                    b'{' => depth += 1,
                    b'}' => {
                        depth -= 1;
                        if depth == 0 {
                            return source[start..=open + offset].to_string();
                        }
                    }
                    _ => {}
                }
            }
            panic!("complete native classifier method");
        });
    start
}

fn fixture_source() -> String {
    let lock_module = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../nt-hosted-runtime/src/hosted_pool_lock.rs");
    let root_source = between(SOURCE, "struct RootSource {", "\nenum CaptureFault");
    let classifier = optional_method(SOURCE, "retain_source_liveness");
    let advance_prefix = between(
        SOURCE,
        "    unsafe fn advance(&mut self, handler: *mut ExecNtHandler, direct: bool,\n        hold_inline_terminal: bool) -> bool {",
        "            let aperture =",
    );
    let terminal_prefix = between(
        SOURCE,
        "    unsafe fn deliver_terminal(&mut self) -> bool {",
        "            let output =",
    );
    format!(
        "#[path = {lock_module:?}] mod hosted_pool_lock;\n\
         {MOCKS}\n{root_source}\n\
         impl Work {{\n{classifier}\n\
         {advance_prefix}\n\
             self.entered = true;\n\
             return true;\n\
         }}\ntrue\n}}\n\
         {terminal_prefix}\n\
             return true;\n\
         }}\ntrue\n}}\n\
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
fn retained_ioctl_source_distinguishes_busy_from_stale() {
    let directory = FixtureDirectory(std::env::temp_dir().join(format!(
        "nt-win32k-ioctl-liveness-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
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
        "native IOCTL fixture compile:\n{}",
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
            panic!("root blocked on the suspended component's provider-pool lock");
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "retained IOCTL liveness behavior:\n{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

const MOCKS: &str = r#"
use std::sync::atomic::{AtomicU64, Ordering};

static POOL_LOCK: AtomicU64 = AtomicU64::new(0);
static GENERATIONS: [AtomicU64; 3] = [
    AtomicU64::new(1), AtomicU64::new(1), AtomicU64::new(1),
];
static ROOT_YIELDS: AtomicU64 = AtomicU64::new(0);

mod win32k_subsystem {
    use super::*;
    #[derive(Clone, Copy)]
    pub struct ProviderPoolPacketLease {
        pub pointer: u64,
        pub generation: u64,
        pub slot: usize,
    }
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub enum RootPoolError {
        BusyNoEffect, InvalidIdentity, InsufficientResources, Indeterminate,
    }
    pub unsafe fn try_provider_pool_packet_lease_live(
        lease: ProviderPoolPacketLease,
    ) -> Result<bool, RootPoolError> {
        hosted_pool_lock::try_acquire_hosted_pool_lock(
            &POOL_LOCK, hosted_pool_lock::HostedPoolLockHolder::Root,
        ).map_err(|_| RootPoolError::BusyNoEffect)?;
        let live = GENERATIONS[lease.slot].load(Ordering::Acquire) == lease.generation;
        hosted_pool_lock::release_hosted_pool_lock(
            &POOL_LOCK, hosted_pool_lock::HostedPoolLockHolder::Root,
        ).unwrap();
        Ok(live)
    }
}

#[derive(Debug, Eq, PartialEq)]
enum Observation { Live, Busy, Stale }
trait ObserveLiveness { fn observation(self) -> Observation; }
impl ObserveLiveness for bool {
    fn observation(self) -> Observation {
        if self { Observation::Live } else { Observation::Stale }
    }
}
impl ObserveLiveness for Result<bool, win32k_subsystem::RootPoolError> {
    fn observation(self) -> Observation {
        match self {
            Ok(true) => Observation::Live,
            Err(win32k_subsystem::RootPoolError::BusyNoEffect) => Observation::Busy,
            _ => Observation::Stale,
        }
    }
}

struct IoManager;
struct ExecNtHandler;
struct Target;
impl Target {
    fn device_id(&self) -> u64 { 7 }
    fn validate(&self, _: &mut IoManager) -> Result<(), ()> { Ok(()) }
}
struct OutputTarget;
impl OutputTarget {
    fn try_address_if_live(&self, _: u64)
        -> Result<Option<u64>, win32k_subsystem::RootPoolError> { Ok(Some(0x2000)) }
}
static mut IO_MANAGER: IoManager = IoManager;
unsafe fn io_manager_mut() -> &'static mut IoManager {
    &mut *core::ptr::addr_of_mut!(IO_MANAGER)
}
fn target_dispatch_ready(_: u64) -> bool { true }
mod runtime {
    pub fn retained_service_owner_stopped(_: u64, _: u64, _: u64, _: u64) -> bool { false }
}
struct Work {
    route: u64, dispatch: u64, reply: u64, token: u64,
    source: RootSource, target: Target, entered: bool, indeterminate: bool,
    irp: Option<u64>, terminal_acknowledged: bool, terminal: Option<(u32, u64)>,
    terminal_packet: Option<()>, discarding: bool, awaiting_page_handoff: bool,
    output_target: OutputTarget, iosb_target: OutputTarget,
}
impl Work {
    fn finish_stopped(&mut self, _: *mut ExecNtHandler) -> bool { false }
}
"#;

const CASE: &str = r#"
fn source() -> RootSource {
    let lease = |slot| win32k_subsystem::ProviderPoolPacketLease {
        pointer: 0x4000 + slot as u64 * 0x100,
        generation: 1,
        slot,
    };
    RootSource {
        internal: false,
        irp: lease(0),
        system_buffer: Some(lease(1)),
        mdl: Some(lease(2)),
    }
}
fn work(source: RootSource, entered: bool) -> Work {
    Work {
        route: 11, dispatch: 13, reply: 17, token: 19,
        source, target: Target, entered, indeterminate: false,
        irp: Some(23), terminal_acknowledged: false,
        terminal: Some((0, 0)), terminal_packet: None, discarding: false,
        awaiting_page_handoff: false,
        output_target: OutputTarget, iosb_target: OutputTarget,
    }
}
fn retained(work: &Work) {
    assert_eq!((work.route, work.dispatch, work.reply, work.token), (11, 13, 17, 19));
    assert_eq!(work.irp, Some(23), "canonical IRP was retired");
    assert!(!work.terminal_acknowledged);
    assert!(work.terminal_packet.is_none());
}
fn main() {
    let component = hosted_pool_lock::HostedPoolLockHolder::Component {
        stack_pointer: 0x53a0_1000,
    };
    hosted_pool_lock::try_acquire_hosted_pool_lock(&POOL_LOCK, component).unwrap();
    let mut preentry = work(source(), false);
    let mut terminal = work(source(), true);
    assert_eq!(unsafe { preentry.source.live() }.observation(), Observation::Busy,
        "a held component lock was mistaken for a stale source");
    assert!(!unsafe { preentry.advance(core::ptr::null_mut(), true, false) });
    assert!(!unsafe { terminal.deliver_terminal() });
    assert_eq!(POOL_LOCK.load(Ordering::Acquire), component.word());
    assert_eq!(ROOT_YIELDS.load(Ordering::Relaxed), 0);
    assert!(!preentry.entered && !preentry.indeterminate);
    assert!(!terminal.indeterminate);
    retained(&preentry);
    retained(&terminal);

    hosted_pool_lock::release_hosted_pool_lock(&POOL_LOCK, component).unwrap();
    assert_eq!(unsafe { preentry.source.live() }.observation(), Observation::Live);
    assert!(unsafe { preentry.advance(core::ptr::null_mut(), true, false) });
    assert!(preentry.entered && !preentry.indeterminate);
    assert!(unsafe { terminal.deliver_terminal() });
    retained(&preentry);
    retained(&terminal);

    let mut stale_preentry = work(source(), false);
    let mut stale_terminal = work(source(), true);
    let old_address = stale_preentry.source.irp.pointer;
    GENERATIONS[0].store(2, Ordering::Release);
    assert_eq!(stale_preentry.source.irp.pointer, old_address,
        "the same address must be checked with a new generation");
    assert_eq!(unsafe { stale_preentry.source.live() }.observation(), Observation::Stale);
    assert!(!unsafe { stale_preentry.advance(core::ptr::null_mut(), true, false) });
    assert!(!unsafe { stale_terminal.deliver_terminal() });
    assert!(stale_preentry.indeterminate && stale_terminal.indeterminate,
        "stale physical source must be quarantined");
    retained(&stale_preentry);
    retained(&stale_terminal);

    GENERATIONS[0].store(1, Ordering::Release);
    assert!(!unsafe { stale_preentry.advance(core::ptr::null_mut(), true, false) },
        "quarantined pre-entry work must never enter later");
    assert!(!stale_preentry.entered);
    assert_eq!(ROOT_YIELDS.load(Ordering::Relaxed), 0);
}
"#;
