//! Exercise the native broker's retained ClassServiceRequest turn without a KVM pool race.

use std::process::Command;

#[test]
fn native_retained_class_dpc_reparks_and_only_finalizes_a_terminal_dispatch() {
    let source = include_str!("../../../components/ntos-executive/src/hosted_irq_broker.rs");
    let start = source
        .find("unsafe fn resume_retained_class_dpc(\n")
        .expect("native retained class DPC function");
    let end = source[start..]
        .find("\npub(super) unsafe fn drain_dpcs(")
        .map(|offset| start + offset)
        .expect("native DPC drain after retained continuation");
    let fixture = format!("{SUPPORT}\n{}\n{CASES}", &source[start..end]);
    let directory = std::env::temp_dir().join(format!(
        "nt-class-dpc-retention-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos(),
    ));
    std::fs::create_dir(&directory).unwrap();
    let input = directory.join("fixture.rs");
    let binary = directory.join("fixture-tests");
    std::fs::write(&input, fixture).unwrap();
    let compiled = Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .args(["--edition=2021", "--test", "-Awarnings"])
        .arg(&input)
        .arg("-o")
        .arg(&binary)
        .output()
        .unwrap();
    assert!(
        compiled.status.success(),
        "native retained DPC fixture must compile:\n{}",
        String::from_utf8_lossy(&compiled.stderr)
    );
    let result = Command::new(&binary)
        .arg("--test-threads=1")
        .output()
        .unwrap();
    let _ = std::fs::remove_dir_all(&directory);
    assert!(
        result.status.success(),
        "native retained DPC contract failed:\n{}{}",
        String::from_utf8_lossy(&result.stdout),
        String::from_utf8_lossy(&result.stderr)
    );
}

const SUPPORT: &str = r#"
use std::sync::atomic::{AtomicU64, Ordering};

mod nt_status {
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub struct NtStatus(pub u32);
    impl NtStatus {
        pub const DEVICE_BUSY: Self = Self(0x8000_0011);
        pub const INVALID_DEVICE_REQUEST: Self = Self(0xc000_0010);
        pub const INSUFFICIENT_RESOURCES: Self = Self(0xc000_009a);
        pub const UNSUCCESSFUL: Self = Self(0xc000_0001);
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct HostedDpcOwner(u64);
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct HostedDpcIdentity { owner: HostedDpcOwner }
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct HostedDpcActivation { identity: HostedDpcIdentity, sequence: u64 }
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Cursor { sequence: u64 }
impl Cursor { fn service(self) -> Self { self } }
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct ServiceCommand { cookie: u64 }
struct HostedIrqServiceStep { cursor: Cursor, command: ServiceCommand }
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum HostedDpcRootDispatchOutcome { Completed, DeferredBusy }

mod spawn_hosts {
    #[derive(Clone, Copy)]
    pub enum HostedIrqExchangeMessage { Token }
}

mod nt_hosted_runtime {
    use super::{Cursor, ServiceCommand};
    pub type HostedIrqArenaResult = u64;
    pub struct HostedIrqServiceContinuation<W> {
        cursor: Cursor,
        command: ServiceCommand,
        physical: W,
    }
    pub struct Ready<W>(HostedIrqServiceContinuation<W>);
    impl<W> HostedIrqServiceContinuation<W> {
        pub fn retain_no_effect(cursor: Cursor, command: ServiceCommand, physical: W) -> Option<Self> {
            Some(Self { cursor, command, physical })
        }
    }
    impl<W: Eq> HostedIrqServiceContinuation<W> {
        pub fn try_resume(self, cursor: Cursor, command: ServiceCommand, physical: W)
            -> Result<Ready<W>, Self>
        {
            if self.cursor == cursor && self.command == command && self.physical == physical {
                Ok(Ready(self))
            } else {
                Err(self)
            }
        }
    }
    impl<W> Ready<W> {
        pub fn defer_no_effect(self) -> HostedIrqServiceContinuation<W> { self.0 }
        pub fn into_parts(self) -> (Cursor, ServiceCommand, W) {
            (self.0.cursor, self.0.command, self.0.physical)
        }
    }
}

mod allocator { pub fn enter_durable() {} }

#[derive(Clone, Copy)]
enum Plan { RefuseOnce, Terminal, EnteredBusy, DispatchUncertain }
struct HostedIrqRootSession {
    deferred_class_step: Option<HostedIrqServiceStep>,
    wall: Option<()>,
    plan: Plan,
}
static ATTEMPTS: AtomicU64 = AtomicU64::new(0);
static DISPATCHES: AtomicU64 = AtomicU64::new(0);
static FINALIZERS: AtomicU64 = AtomicU64::new(0);
static QUARANTINES: AtomicU64 = AtomicU64::new(0);
static PHYSICAL: AtomicU64 = AtomicU64::new(7);
static mut RETAINED_CLASS_DPCS: Vec<RetainedClassDpcSession> = Vec::new();
static mut QUARANTINED: Vec<(HostedIrqRootSession, HostedDpcActivation)> = Vec::new();

impl HostedIrqRootSession {
    unsafe fn continue_service_step(&mut self, step: HostedIrqServiceStep)
        -> Result<spawn_hosts::HostedIrqExchangeMessage, nt_status::NtStatus>
    {
        ATTEMPTS.fetch_add(1, Ordering::SeqCst);
        match self.plan {
            Plan::RefuseOnce => {
                self.plan = Plan::Terminal;
                self.deferred_class_step = Some(step);
                Err(nt_status::NtStatus::DEVICE_BUSY)
            }
            Plan::EnteredBusy => Err(nt_status::NtStatus::DEVICE_BUSY),
            Plan::Terminal | Plan::DispatchUncertain => Ok(spawn_hosts::HostedIrqExchangeMessage::Token),
        }
    }
    unsafe fn drive_dispatch_from(&mut self, _: usize, _: Cursor,
        _: spawn_hosts::HostedIrqExchangeMessage)
        -> Result<nt_hosted_runtime::HostedIrqArenaResult, nt_status::NtStatus>
    {
        DISPATCHES.fetch_add(1, Ordering::SeqCst);
        match self.plan {
            Plan::DispatchUncertain => Err(nt_status::NtStatus::UNSUCCESSFUL),
            _ => Ok(99),
        }
    }
}

struct RetainedClassDpcSession {
    session: HostedIrqRootSession,
    activation: HostedDpcActivation,
    dispatch: Cursor,
    continuation: nt_hosted_runtime::HostedIrqServiceContinuation<u64>,
}
fn class_service_physical_owner(_: &HostedIrqServiceStep, _: HostedDpcActivation) -> Option<u64> {
    Some(PHYSICAL.load(Ordering::SeqCst))
}
unsafe fn reserve_quarantined_session() -> bool { true }
unsafe fn reserve_retained_class_dpc() -> bool { true }
unsafe fn retain_quarantined_session(session: HostedIrqRootSession,
    activation: Option<HostedDpcActivation>)
{
    QUARANTINES.fetch_add(1, Ordering::SeqCst);
    QUARANTINED.push((session, activation.unwrap()));
}
unsafe fn finish_dpc_dispatch(session: HostedIrqRootSession,
    activation: HostedDpcActivation, result: nt_hosted_runtime::HostedIrqArenaResult)
    -> Result<HostedDpcRootDispatchOutcome, nt_status::NtStatus>
{
    assert!(session.deferred_class_step.is_none());
    assert_eq!(activation.sequence, 21115);
    assert_eq!(result, 99);
    FINALIZERS.fetch_add(1, Ordering::SeqCst);
    Ok(HostedDpcRootDispatchOutcome::Completed)
}
fn trace_retained_class_dpc(_: u64, _: HostedDpcActivation, _: &HostedIrqServiceStep) {}
fn trace_hosted_dpc_owner_failure_stage(_: HostedDpcOwner, _: &[u8], _: nt_status::NtStatus) {}
unsafe fn reset() {
    RETAINED_CLASS_DPCS.clear();
    QUARANTINED.clear();
    ATTEMPTS.store(0, Ordering::SeqCst);
    DISPATCHES.store(0, Ordering::SeqCst);
    FINALIZERS.store(0, Ordering::SeqCst);
    QUARANTINES.store(0, Ordering::SeqCst);
    PHYSICAL.store(7, Ordering::SeqCst);
}
"#;

const CASES: &str = r#"
#[test]
fn retry_reparks_the_same_entered_dpc_then_finishes_once() {
    unsafe {
        reset();
        let owner = HostedDpcOwner(24);
        let activation = HostedDpcActivation { identity: HostedDpcIdentity { owner }, sequence: 21115 };
        let cursor = Cursor { sequence: 212 };
        let command = ServiceCommand { cookie: 37 };
        let step = HostedIrqServiceStep { cursor, command };
        RETAINED_CLASS_DPCS.push(RetainedClassDpcSession {
            session: HostedIrqRootSession { deferred_class_step: Some(step), wall: None,
                plan: Plan::RefuseOnce },
            activation,
            dispatch: Cursor { sequence: 21115 },
            continuation: nt_hosted_runtime::HostedIrqServiceContinuation::retain_no_effect(
                cursor, command, 7).unwrap(),
        });
        assert_eq!(resume_retained_class_dpc(owner), Ok(Some(HostedDpcRootDispatchOutcome::DeferredBusy)));
        assert_eq!(RETAINED_CLASS_DPCS.len(), 1);
        assert_eq!(RETAINED_CLASS_DPCS[0].activation, activation);
        assert_eq!(RETAINED_CLASS_DPCS[0].session.deferred_class_step.as_ref().unwrap().cursor, cursor);
        assert_eq!(ATTEMPTS.load(Ordering::SeqCst), 1);
        assert_eq!(FINALIZERS.load(Ordering::SeqCst), 0);
        assert_eq!(QUARANTINES.load(Ordering::SeqCst), 0);
        assert_eq!(resume_retained_class_dpc(owner), Ok(Some(HostedDpcRootDispatchOutcome::Completed)));
        assert!(RETAINED_CLASS_DPCS.is_empty());
        assert_eq!(ATTEMPTS.load(Ordering::SeqCst), 2);
        assert_eq!(DISPATCHES.load(Ordering::SeqCst), 1);
        assert_eq!(FINALIZERS.load(Ordering::SeqCst), 1);
        assert_eq!(QUARANTINES.load(Ordering::SeqCst), 0);
    }
}

#[test]
fn entered_busy_or_uncertain_dispatch_quarantines_without_replay() {
    unsafe {
        reset();
        for plan in [Plan::EnteredBusy, Plan::DispatchUncertain] {
            let owner = HostedDpcOwner(25);
            let activation = HostedDpcActivation { identity: HostedDpcIdentity { owner }, sequence: 21115 };
            let cursor = Cursor { sequence: 213 };
            let command = ServiceCommand { cookie: 37 };
            RETAINED_CLASS_DPCS.push(RetainedClassDpcSession {
                session: HostedIrqRootSession { deferred_class_step: Some(HostedIrqServiceStep {
                    cursor, command }), wall: None, plan },
                activation, dispatch: Cursor { sequence: 21115 },
                continuation: nt_hosted_runtime::HostedIrqServiceContinuation::retain_no_effect(
                    cursor, command, 7).unwrap(),
            });
            let before = ATTEMPTS.load(Ordering::SeqCst);
            let completed = FINALIZERS.load(Ordering::SeqCst);
            assert_eq!(resume_retained_class_dpc(owner), Err(match plan {
                Plan::EnteredBusy => nt_status::NtStatus::DEVICE_BUSY,
                _ => nt_status::NtStatus::UNSUCCESSFUL,
            }));
            assert!(RETAINED_CLASS_DPCS.is_empty());
            assert_eq!(ATTEMPTS.load(Ordering::SeqCst), before + 1);
            assert_eq!(FINALIZERS.load(Ordering::SeqCst), completed);
            assert_eq!(QUARANTINED.last().unwrap().1, activation);
            assert!(resume_retained_class_dpc(owner).unwrap().is_none());
            assert_eq!(ATTEMPTS.load(Ordering::SeqCst), before + 1);
        }
    }
}

#[test]
fn changed_physical_owner_quarantines_before_service_entry() {
    unsafe {
        reset();
        let owner = HostedDpcOwner(26);
        let activation = HostedDpcActivation { identity: HostedDpcIdentity { owner }, sequence: 21115 };
        let cursor = Cursor { sequence: 214 };
        let command = ServiceCommand { cookie: 37 };
        RETAINED_CLASS_DPCS.push(RetainedClassDpcSession {
            session: HostedIrqRootSession { deferred_class_step: Some(HostedIrqServiceStep {
                cursor, command }), wall: None, plan: Plan::Terminal },
            activation, dispatch: Cursor { sequence: 21115 },
            continuation: nt_hosted_runtime::HostedIrqServiceContinuation::retain_no_effect(
                cursor, command, 7).unwrap(),
        });
        PHYSICAL.store(8, Ordering::SeqCst);
        let before = ATTEMPTS.load(Ordering::SeqCst);
        let completed = FINALIZERS.load(Ordering::SeqCst);
        assert_eq!(resume_retained_class_dpc(owner), Err(nt_status::NtStatus::INVALID_DEVICE_REQUEST));
        assert!(RETAINED_CLASS_DPCS.is_empty());
        assert_eq!(ATTEMPTS.load(Ordering::SeqCst), before);
        assert_eq!(FINALIZERS.load(Ordering::SeqCst), completed);
        assert_eq!(QUARANTINED.last().unwrap().1, activation);
        PHYSICAL.store(7, Ordering::SeqCst);
    }
}
"#;
