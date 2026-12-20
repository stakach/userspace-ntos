//! A refused parked-service wake must leave the physical route and Reply in the wall owner.

use std::process::Command;

#[test]
fn failed_wake_retains_the_exact_service_step() {
    let source = include_str!("../../../components/ntos-executive/src/hosted_irq_broker.rs");
    let start = source.find("    unsafe fn resume_parked_service(").unwrap();
    let end = source[start..].find("    fn lane(").unwrap() + start;
    let native = &source[start..end];
    let fixture = format!("{SUPPORT}\n{native}\n}}\n{CASES}");
    let directory = std::env::temp_dir().join(format!("nt-irq-service-step-{}", std::process::id()));
    std::fs::create_dir_all(&directory).unwrap();
    let input = directory.join("fixture.rs");
    let binary = directory.join("fixture-tests");
    std::fs::write(&input, fixture).unwrap();
    let compiled = Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .args(["--edition=2021", "--test", "-Awarnings"])
        .arg(&input).arg("-o").arg(&binary).output().unwrap();
    assert!(compiled.status.success(), "{}", String::from_utf8_lossy(&compiled.stderr));
    let ran = Command::new(&binary).arg("--test-threads=1").output().unwrap();
    let _ = std::fs::remove_dir_all(&directory);
    assert!(ran.status.success(), "{}{}", String::from_utf8_lossy(&ran.stdout),
        String::from_utf8_lossy(&ran.stderr));
}

const SUPPORT: &str = r#"
mod nt_hosted_runtime {
    pub type HostedIrqArenaToken = u64;
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum HostedIrqServiceKind { DmaGateWait }
}
mod nt_status {
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct NtStatus(pub i32);
    impl NtStatus { pub const INVALID_DEVICE_REQUEST: Self = Self(-1); }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Cursor(u64);
impl Cursor { fn parent(self) -> u64 { self.0 } }
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ServiceCommand { kind: nt_hosted_runtime::HostedIrqServiceKind }
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ServiceStep { lane_index: usize, cursor: Cursor, route: u64, reply: u64, command: ServiceCommand }
enum HostedIrqServiceDrive { Parked, Message(u64) }
#[derive(Debug, PartialEq, Eq)]
enum HostedIrqDispatchDrive { Parked, Complete(u64) }
struct Session { dma_gate_wait: Option<ServiceStep>, deferred_class_step: Option<ServiceStep>, fail: bool }
impl Session {
    fn lane(&self, _: usize) -> Result<u64, nt_status::NtStatus> { Ok(1) }
    fn resume_parked_import_chain(&mut self, _: u64) -> Result<HostedIrqDispatchDrive, nt_status::NtStatus> { panic!("unexpected nested import chain") }
    fn continue_service_step(&mut self, step: ServiceStep) -> Result<HostedIrqServiceDrive, nt_status::NtStatus> {
        if self.fail { Err(nt_status::NtStatus(-5)) }
        else { self.dma_gate_wait = Some(step); Ok(HostedIrqServiceDrive::Parked) }
    }
    fn continue_dispatch(&mut self, _: usize, _: u64, _: u64, message: u64)
        -> Result<HostedIrqDispatchDrive, nt_status::NtStatus> { Ok(HostedIrqDispatchDrive::Complete(message)) }
"#;

const CASES: &str = r#"
#[test]
fn refusal_keeps_same_route_reply_and_lane() {
    let step = ServiceStep { lane_index: 0, cursor: Cursor(47), route: 41, reply: 43,
        command: ServiceCommand { kind: nt_hosted_runtime::HostedIrqServiceKind::DmaGateWait } };
    let mut session = Session { dma_gate_wait: Some(step), deferred_class_step: None, fail: true };
    assert_eq!(unsafe { session.resume_parked_service(47) }, Err(nt_status::NtStatus(-5)));
    assert_eq!(session.dma_gate_wait, Some(step));
    session.fail = false;
    assert_eq!(unsafe { session.resume_parked_service(47) }, Ok(HostedIrqDispatchDrive::Parked));
    assert_eq!(session.dma_gate_wait, Some(step));
}
"#;
