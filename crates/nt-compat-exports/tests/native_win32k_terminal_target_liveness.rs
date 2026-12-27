//! Execute native output-target liveness and both terminal admission gates.
//! A held component pool lock is a retry, while a changed allocation generation fences the
//! already completed provider operation without publishing output or releasing its Reply.

use std::{
    process::{Command, Stdio},
    time::{Duration, Instant},
};

const OUTPUT: &str =
    include_str!("../../../components/ntos-executive/src/win32k_subsystem/file_ioctl_target.rs");
const IOCTL: &str =
    include_str!("../../../components/ntos-executive/src/hosted_kernel_win32k_source_ioctl.rs");
const FSD: &str =
    include_str!("../../../components/ntos-executive/src/hosted_kernel_win32k_source_fsd.rs");

fn between<'a>(source: &'a str, start: &str, end: &str) -> &'a str {
    let first = source.find(start).expect("native liveness start");
    let last = source[first..].find(end).expect("native liveness end") + first;
    &source[first..last]
}

fn method<'a>(source: &'a str, signature: &str) -> &'a str {
    let start = source.find(signature).expect("native liveness method");
    let open = source[start..].find('{').expect("native method body") + start;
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
    panic!("complete native method");
}

fn fixture_source() -> String {
    let lock = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../nt-hosted-runtime/src/hosted_pool_lock.rs");
    let output_type = between(
        OUTPUT,
        "#[derive(Clone, Copy)]\npub(crate) enum RootIoctlOutputTarget {",
        "fn writable_image_range(",
    );
    let output_address = method(OUTPUT, "pub(crate) fn address(self) -> u64 {");
    let (output_live, root_method) = if OUTPUT.contains("pub(crate) unsafe fn try_is_live(self)") {
        (method(OUTPUT, "pub(crate) unsafe fn try_is_live(self)"), "try_is_live")
    } else {
        (method(OUTPUT, "pub(crate) unsafe fn is_live(self)"), "is_live")
    };
    let target_type = between(IOCTL, "pub(super) enum Target {", "\nimpl Target {");
    let (target_live, target_method) = if IOCTL.contains("pub(super) unsafe fn try_address_if_live(") {
        (method(IOCTL, "pub(super) unsafe fn try_address_if_live("), "try_address_if_live")
    } else {
        (method(IOCTL, "pub(super) unsafe fn address_if_live("), "address_if_live")
    };
    let ioctl_delivery = &IOCTL[IOCTL.find("unsafe fn deliver_terminal(&mut self) -> bool {")
        .expect("IOCTL terminal owner")..];
    let ioctl_gate = between(
        ioctl_delivery,
        "let source_live = self.source.live();",
        "let output = self.output_slice();",
    );
    let fsd_delivery = &FSD[FSD.find("unsafe fn deliver_terminal(&mut self) -> bool {")
        .expect("FSD terminal owner")..];
    let fsd_gate = between(
        fsd_delivery,
        "match self.source.validate() {",
        "let handoff = wire::SourceFsdTerminalHandoff {",
    );
    format!(
        "#[path = {lock:?}] mod hosted_pool_lock;\n{MOCKS}\n\
         mod win32k_subsystem {{\n    use super::*;\n    #[derive(Clone, Copy, Debug, Eq, PartialEq)]\n\
             pub enum RootPoolError {{ BusyNoEffect, InvalidIdentity, InsufficientResources, Indeterminate }}\n\
             pub mod file_ioctl_target {{\n\
             use super::*;\n{output_type}\nimpl RootIoctlOutputTarget {{\n\
             {output_address}\n{output_live}\n}}\n    }}\n}}\n\
         mod native {{\n    use super::*;\n{target_type}\nimpl Target {{\n\
             {target_live}\n}}\n}}\nuse native::Target;\n\
         unsafe fn root_live(target: win32k_subsystem::file_ioctl_target::RootIoctlOutputTarget) -> Live {{\n\
             target.{root_method}().outcome(target.address())\n}}\n\
         unsafe fn target_live(target: &Target) -> Live {{ target.{target_method}(ROUTE).outcome(0) }}\n\
         impl Work {{\n    unsafe fn ioctl_gate(&mut self) -> bool {{\n{ioctl_gate}\ntrue\n}}\n\
             unsafe fn fsd_gate(&mut self) -> bool {{\nlet information = 0u64;\n{fsd_gate}\ntrue\n}}\n\
             fn retain_source_liveness(&mut self, live: Result<bool, win32k_subsystem::RootPoolError>) -> bool {{\n\
                 match live {{ Ok(true) => true, Err(win32k_subsystem::RootPoolError::BusyNoEffect) => false,\n\
                     Ok(false) | Err(_) => {{ self.indeterminate = true; false }} }}\n}}\n}}\n{CASE}"
    )
}

struct FixtureDirectory(std::path::PathBuf);

impl Drop for FixtureDirectory {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn terminal_targets_distinguish_busy_from_stale_without_copyout() {
    let directory = FixtureDirectory(std::env::temp_dir().join(format!(
        "nt-win32k-terminal-target-{}-{}",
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
        "native terminal liveness fixture compile:\n{}",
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
            panic!("root waited on a component-held pool lock after provider completion");
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "native terminal liveness behavior:\n{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

const MOCKS: &str = r#"
use std::sync::atomic::{AtomicU64, Ordering};
type Route = u64;
const ROUTE: Route = 11;
const POOL_ADDRESS: u64 = 0x4000;
const WIN32K_POOL_VADDR: u64 = 0x1000;
static POOL_LOCK: AtomicU64 = AtomicU64::new(0);
static GENERATION: AtomicU64 = AtomicU64::new(1);
static WIN32K_ROOT_IMAGE_MAP_OWNER: AtomicU64 = AtomicU64::new(1);
static ROOT_YIELDS: AtomicU64 = AtomicU64::new(0);
fn yield_now() { ROOT_YIELDS.fetch_add(1, Ordering::Relaxed); panic!("root yielded on component lock") }
fn provider_pool_ready() -> bool { true }
fn registered_provider_wait_domain() -> Option<nt_provider_wait::ProviderDomainIdentity> { Some(7) }
fn writable_image_range(_: u64, _: u64) -> bool { true }
struct ProviderPoolMemory;
struct ProviderPoolLockGuard;
impl Drop for ProviderPoolLockGuard {
    fn drop(&mut self) {
        hosted_pool_lock::release_hosted_pool_lock(
            &POOL_LOCK, hosted_pool_lock::HostedPoolLockHolder::Root,
        ).unwrap();
    }
}
fn try_provider_pool_lock() -> Option<ProviderPoolLockGuard> {
    hosted_pool_lock::try_acquire_hosted_pool_lock(
        &POOL_LOCK, hosted_pool_lock::HostedPoolLockHolder::Root,
    ).ok().map(|()| ProviderPoolLockGuard)
}
mod nt_provider_wait { pub type ProviderDomainIdentity = u64; }
mod shared_pool {
    use super::*;
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub struct AllocationIdentity(pub u64);
    pub struct Location { pub identity: AllocationIdentity }
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub enum PoolError { Stale, Corrupt }
    pub fn containing_allocation(_: &ProviderPoolMemory, _: u64, _: u64)
        -> Result<Location, PoolError> {
        let generation = GENERATION.load(Ordering::Acquire);
        if generation == 0 { return Err(PoolError::Corrupt); }
        Ok(Location { identity: AllocationIdentity(generation) })
    }
}
mod win32k_glue {
    pub fn win32k_stack_alias_for_route(_: super::Route, _: u64, _: u64) -> Option<u64> { None }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Live { Busy, Live(u64), Stale, Indeterminate }
trait LiveOutcome { fn outcome(self, address: u64) -> Live; }
impl LiveOutcome for bool {
    fn outcome(self, address: u64) -> Live { if self { Live::Live(address) } else { Live::Stale } }
}
impl LiveOutcome for Result<bool, win32k_subsystem::RootPoolError> {
    fn outcome(self, address: u64) -> Live {
        match self {
            Ok(true) => Live::Live(address), Ok(false) => Live::Stale,
            Err(win32k_subsystem::RootPoolError::BusyNoEffect) => Live::Busy,
            Err(_) => Live::Indeterminate,
        }
    }
}
impl LiveOutcome for Option<u64> {
    fn outcome(self, _: u64) -> Live { self.map_or(Live::Stale, Live::Live) }
}
impl LiveOutcome for Result<Option<u64>, win32k_subsystem::RootPoolError> {
    fn outcome(self, _: u64) -> Live {
        match self {
            Ok(Some(address)) => Live::Live(address), Ok(None) => Live::Stale,
            Err(win32k_subsystem::RootPoolError::BusyNoEffect) => Live::Busy,
            Err(_) => Live::Indeterminate,
        }
    }
}
struct Source { major: u8, output_capacity: u32, input: Vec<u8> }
impl Source {
    fn live(&self) -> Result<bool, win32k_subsystem::RootPoolError> { Ok(true) }
    fn validate(&self) -> Result<bool, win32k_subsystem::RootPoolError> { Ok(true) }
}
mod major { pub const IRP_MJ_READ: u8 = 3; }
struct Work {
    source: Source,
    route: Route,
    output_target: Target,
    iosb_target: Target,
    discarding: bool,
    indeterminate: bool,
    packet: Option<u64>,
    reply: u64,
    copyouts: u32,
}
"#;

const CASE: &str = r#"
impl Work {
    unsafe fn attempt_ioctl(&mut self) -> bool {
        if !self.ioctl_gate() { return false; }
        self.copyouts += 1;
        self.packet = None;
        true
    }
    unsafe fn attempt_fsd(&mut self) -> bool {
        if !self.fsd_gate() { return false; }
        self.copyouts += 1;
        self.packet = None;
        true
    }
}
fn work() -> Work {
    let target = || Target::Stable(win32k_subsystem::file_ioctl_target::RootIoctlOutputTarget::Pool {
        provider: 7, identity: shared_pool::AllocationIdentity(1), address: POOL_ADDRESS, length: 16,
    });
    Work {
        source: Source { major: major::IRP_MJ_READ, output_capacity: 16, input: vec![] },
        route: ROUTE, output_target: target(), iosb_target: target(), discarding: false,
        indeterminate: false, packet: Some(37), reply: 41, copyouts: 0,
    }
}
fn main() {
    let raw = win32k_subsystem::file_ioctl_target::RootIoctlOutputTarget::Pool {
        provider: 7, identity: shared_pool::AllocationIdentity(1), address: POOL_ADDRESS, length: 16,
    };
    let holder = hosted_pool_lock::HostedPoolLockHolder::Component { stack_pointer: 0x5300_1000 };
    hosted_pool_lock::try_acquire_hosted_pool_lock(&POOL_LOCK, holder).unwrap();
    let root_busy = unsafe { root_live(raw) };
    let target = Target::Stable(raw);
    let target_busy = unsafe { target_live(&target) };
    let mut ioctl = work();
    let mut fsd = work();
    assert!(!unsafe { ioctl.attempt_ioctl() });
    assert!(!unsafe { fsd.attempt_fsd() });
    for work in [&ioctl, &fsd] {
        assert_eq!(work.packet, Some(37));
        assert_eq!(work.reply, 41);
        assert_eq!(work.copyouts, 0);
        assert!(!work.indeterminate);
    }
    assert_eq!(ROOT_YIELDS.load(Ordering::Relaxed), 0);
    assert_eq!(POOL_LOCK.load(Ordering::Acquire), holder.word());
    hosted_pool_lock::release_hosted_pool_lock(&POOL_LOCK, holder).unwrap();
    assert_eq!(unsafe { root_live(raw) }, Live::Live(POOL_ADDRESS));
    assert_eq!(unsafe { target_live(&target) }, Live::Live(POOL_ADDRESS));
    assert!(unsafe { ioctl.attempt_ioctl() });
    assert!(unsafe { fsd.attempt_fsd() });
    for work in [&ioctl, &fsd] {
        assert_eq!(work.packet, None);
        assert_eq!(work.reply, 41);
        assert_eq!(work.copyouts, 1);
        assert!(!work.indeterminate);
    }
    GENERATION.store(2, Ordering::Release);
    let root_stale = unsafe { root_live(raw) };
    let target_stale = unsafe { target_live(&target) };
    let mut stale_ioctl = work();
    let mut stale_fsd = work();
    assert!(!unsafe { stale_ioctl.attempt_ioctl() });
    assert!(!unsafe { stale_fsd.attempt_fsd() });
    for work in [&stale_ioctl, &stale_fsd] {
        assert!(work.indeterminate, "stale completed target must be quarantined");
        assert_eq!(work.packet, Some(37));
        assert_eq!(work.reply, 41);
        assert_eq!(work.copyouts, 0);
    }
    assert_eq!(root_busy, Live::Busy);
    assert_eq!(target_busy, Live::Busy);
    assert_eq!(root_stale, Live::Stale);
    assert_eq!(target_stale, Live::Stale);
}
"#;
