//! #592: a queued callback's unACKed Hook wait can own a newer File row whose
//! exact class source needs an independent physical worker. Worker startup is
//! an effect of that source only after its reverse projection authenticates;
//! a retained retryable startup must change the root's one-shot poll identity.

use std::process::Command;

const HOOK: &str = include_str!("../../../components/ntos-executive/src/hosted_input_hook_live.rs");

fn item(source: &str, declaration: &str) -> String {
    let starts: Vec<_> = source.match_indices(declaration)
        .filter(|(at, _)| *at == 0 || source.as_bytes()[at - 1] == b'\n')
        .map(|(at, _)| at).collect();
    assert_eq!(starts.len(), 1, "one top-level {declaration}");
    let start = starts[0];
    let body = start + source[start..].find('{').expect("function body");
    let mut depth = 0usize;
    for (offset, byte) in source.as_bytes()[body..].iter().enumerate() {
        match byte {
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 {
                    return source[start..=body + offset]
                        .replace("pub(super) ", "pub(crate) ");
                }
            }
            _ => {}
        }
    }
    panic!("unterminated {declaration}");
}

fn run_fixture(name: &str, source: String) {
    let directory = std::env::temp_dir().join(format!(
        "nt-hook-class-wait-{name}-{}-{}", std::process::id(),
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)
            .unwrap().as_nanos(),
    ));
    std::fs::create_dir(&directory).unwrap();
    struct Remove(std::path::PathBuf);
    impl Drop for Remove {
        fn drop(&mut self) { let _ = std::fs::remove_dir_all(&self.0); }
    }
    let _remove = Remove(directory.clone());
    let input = directory.join("fixture.rs");
    let binary = directory.join("fixture-tests");
    std::fs::write(&input, source).unwrap();
    let compiled = Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .args(["--edition=2021", "--test", "-Awarnings"])
        .arg(&input).arg("-o").arg(&binary).output().unwrap();
    assert!(compiled.status.success(), "{name} fixture compile:\n{}",
        String::from_utf8_lossy(&compiled.stderr));
    let run = Command::new(&binary).arg("--test-threads=1").output().unwrap();
    assert!(run.status.success(), "{name} regression:\n{}{}",
        String::from_utf8_lossy(&run.stdout), String::from_utf8_lossy(&run.stderr));
}

#[test]
fn class_wait_worker_requires_exact_hook_projection_before_startup() {
    run_fixture("projection", format!("{}\n{}\n{}\n{}\n{}", HOOK_STUBS,
        item(HOOK, "pub(super) unsafe fn redrive_nested_class_for_parent_file_service_wait("),
        item(HOOK, "pub(super) unsafe fn nested_class_startup_retry_identity_for_parent_file("),
        HOOK_CASES, HOOK_STARTUP_CASES));
}

const HOOK_STUBS: &str = r#"
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
static VALID_OWNER: AtomicBool = AtomicBool::new(true);
static EXACT_PORT: AtomicBool = AtomicBool::new(true);
static PREPARATIONS: AtomicU64 = AtomicU64::new(0);
static READY: AtomicBool = AtomicBool::new(false);
static STARTUP_PHASE: AtomicU64 = AtomicU64::new(0);
static mut SOURCES: Vec<Box<ClassSource>> = Vec::new();

mod nt_component_suspension {
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub enum NestedChildRedrive { Progressed, Waiting, OwnedPending, Uncertain }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct DeviceId(u64);
impl DeviceId { fn raw(self) -> u64 { self.0 } }
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Registration { device: DeviceId, domain: u64, generation: u64 }
impl Registration {
    fn device_id(self) -> DeviceId { self.device }
    fn domain(self) -> u64 { self.domain }
    fn address(self) -> u64 { 0x1000_0041 }
    fn generation(self) -> u64 { self.generation }
}
struct ClassSource { parent_file_owner_row_id: u64, owner_id: u64,
    port_device: Registration, entered: bool }
fn class_sources() -> &'static mut Vec<Box<ClassSource>> {
    unsafe { &mut *core::ptr::addr_of_mut!(SOURCES) }
}
unsafe fn class_source_ready(_: &ClassSource) -> bool { true }
#[derive(Clone, Copy)]
struct DriverInstance { domain: u64 }
fn hosted_driver_device_route_by_device_id(id: u64) -> Option<(usize, DriverInstance, u64)> {
    (id == 41).then_some((0, DriverInstance { domain: 7 }, 0))
}
fn instance_domain_identity(instance: DriverInstance) -> Option<u64> { Some(instance.domain) }
mod hosted_reverse_class_projection {
    use super::*;
    pub fn validate(_: u64) -> Result<(), ()> {
        VALID_OWNER.load(Ordering::Relaxed).then_some(()).ok_or(())
    }
    pub fn port_source_for_hook(_: u64) -> Result<Registration, ()> {
        let generation = if EXACT_PORT.load(Ordering::Relaxed) { 1 } else { 2 };
        Ok(Registration { device: DeviceId(41), domain: 7, generation })
    }
}
mod hosted_class_irp_lane {
    use super::*;
    pub unsafe fn ordinary_pool_census(_: usize) -> (u64, u64, u64, u64, u64) {
        if READY.load(Ordering::Relaxed) { (2, 1, 1, 0, 0) }
        else { (1, 1, 0, 0, 0) }
    }
    pub unsafe fn prepare_available(_: usize) -> Result<(), ()> {
        PREPARATIONS.fetch_add(1, Ordering::Relaxed);
        READY.store(true, Ordering::Relaxed);
        Ok(())
    }
    pub unsafe fn startup_retry_identity(_: usize) -> Option<u64> {
        let phase = STARTUP_PHASE.load(Ordering::Relaxed);
        (phase != 0).then_some(phase)
    }
}
unsafe fn redrive_nested_class_for_parent_file(_: u64)
    -> nt_component_suspension::NestedChildRedrive {
    nt_component_suspension::NestedChildRedrive::Progressed
}
"#;

const HOOK_CASES: &str = r#"
fn reset() {
    VALID_OWNER.store(true, Ordering::Relaxed);
    EXACT_PORT.store(true, Ordering::Relaxed);
    PREPARATIONS.store(0, Ordering::Relaxed);
    READY.store(false, Ordering::Relaxed);
    STARTUP_PHASE.store(0, Ordering::Relaxed);
    class_sources().clear();
    class_sources().push(Box::new(ClassSource { parent_file_owner_row_id: 27,
        owner_id: 9, port_device: Registration { device: DeviceId(41),
            domain: 7, generation: 1 }, entered: false }));
}
#[test]
fn stale_owner_does_not_construct_a_worker() {
    reset();
    VALID_OWNER.store(false, Ordering::Relaxed);
    assert_eq!(unsafe { redrive_nested_class_for_parent_file_service_wait(27) },
        nt_component_suspension::NestedChildRedrive::Waiting);
    assert_eq!(PREPARATIONS.load(Ordering::Relaxed), 0);
}
#[test]
fn replaced_port_registration_does_not_construct_a_worker() {
    reset();
    EXACT_PORT.store(false, Ordering::Relaxed);
    assert_eq!(unsafe { redrive_nested_class_for_parent_file_service_wait(27) },
        nt_component_suspension::NestedChildRedrive::Waiting);
    assert_eq!(PREPARATIONS.load(Ordering::Relaxed), 0);
}
#[test]
fn exact_parent_and_registration_can_prepare() {
    reset();
    assert_eq!(unsafe { redrive_nested_class_for_parent_file_service_wait(27) },
        nt_component_suspension::NestedChildRedrive::Progressed);
    assert_eq!(PREPARATIONS.load(Ordering::Relaxed), 1);
}
"#;

const HOOK_STARTUP_CASES: &str = r#"
#[test]
fn startup_poll_identity_belongs_to_the_exact_file_and_phase() {
    reset();
    STARTUP_PHASE.store(1, Ordering::Relaxed);
    let service = unsafe { nested_class_startup_retry_identity_for_parent_file(27) }
        .expect("the exact File owner has a retryable class startup");
    assert_eq!(unsafe { nested_class_startup_retry_identity_for_parent_file(27) }, Some(service));
    assert_eq!(unsafe { nested_class_startup_retry_identity_for_parent_file(26) }, None,
        "an unrelated File parent cannot borrow the startup");
    STARTUP_PHASE.store(2, Ordering::Relaxed);
    assert_ne!(unsafe { nested_class_startup_retry_identity_for_parent_file(27) }, Some(service),
        "a changed Service/Restore phase gets a new poll identity");
    STARTUP_PHASE.store(0, Ordering::Relaxed);
    assert_eq!(unsafe { nested_class_startup_retry_identity_for_parent_file(27) }, None,
        "a nonretryable startup has no root poll");
}
#[test]
fn stale_class_source_does_not_publish_a_startup_poll_identity() {
    reset();
    STARTUP_PHASE.store(1, Ordering::Relaxed);
    VALID_OWNER.store(false, Ordering::Relaxed);
    assert_eq!(unsafe { nested_class_startup_retry_identity_for_parent_file(27) }, None);
    VALID_OWNER.store(true, Ordering::Relaxed);
    EXACT_PORT.store(false, Ordering::Relaxed);
    assert_eq!(unsafe { nested_class_startup_retry_identity_for_parent_file(27) }, None);
    EXACT_PORT.store(true, Ordering::Relaxed);
    class_sources()[0].port_device.domain = 8;
    assert_eq!(unsafe { nested_class_startup_retry_identity_for_parent_file(27) }, None);
}
"#;
