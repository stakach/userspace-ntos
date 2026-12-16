//! #775: a typed no-effect Ps PROCESS_EXIT Busy leaves the exact terminated caller's
//! retirement pending. A later attempt must not repeat a completed Win32 job removal.
//!
//! Compile the production PROCESS_EXIT block against a scripted provider. The old block
//! dispatches the job removal on every attempt, so this is an executable RED until the
//! retirement records that phase and the typed refusal's exact caller.

use std::process::Command;

const MAIN: &str = include_str!("../../../components/ntos-executive/src/main.rs");

fn process_exit_block() -> &'static str {
    let start = MAIN
        .find("    if let Some(expected) = process_win32 {")
        .expect("production Ps PROCESS_EXIT block");
    let open = start + MAIN[start..].find('{').expect("block open");
    let mut depth = 0usize;
    for (offset, byte) in MAIN.as_bytes()[open..].iter().enumerate() {
        match byte {
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 {
                    return &MAIN[start..=open + offset];
                }
            }
            _ => {}
        }
    }
    panic!("unterminated production Ps PROCESS_EXIT block");
}

#[test]
fn no_effect_busy_keeps_the_completed_membership_phase() {
    let fixture = FIXTURE.replace("/* PROCESS_EXIT */", process_exit_block());
    let directory = std::env::temp_dir().join(format!(
        "nt-ps-exit-preentry-red-{}", std::process::id()
    ));
    std::fs::create_dir_all(&directory).unwrap();
    let source = directory.join("fixture.rs");
    let binary = directory.join("fixture");
    std::fs::write(&source, fixture).unwrap();
    let compiled = Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .args(["--edition=2021", "--test", "-Awarnings"])
        .arg(&source)
        .arg("-o")
        .arg(&binary)
        .output()
        .unwrap();
    assert!(compiled.status.success(), "fixture compile:\n{}",
        String::from_utf8_lossy(&compiled.stderr));
    let run = Command::new(&binary).arg("--test-threads=1").output().unwrap();
    let _ = std::fs::remove_dir_all(&directory);
    assert!(run.status.success(), "production Ps exit regression:\n{}{}",
        String::from_utf8_lossy(&run.stdout), String::from_utf8_lossy(&run.stderr));
}

const FIXTURE: &str = r#"
use std::sync::Mutex;

const STATUS_DEVICE_NOT_READY: u32 = 0xC000_00A3;
const STATUS_DEVICE_BUSY: u32 = 0x8000_0011;
const W32PROCESS: u64 = 0x1234;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Caller { generation: u64, tid: u64, badge: u64, tcb: u64 }
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Client { generation: u64, tid: u64, badge: u64, tcb: u64,
    logical_caller: Option<Caller> }
const OWNER_CALLER: Caller = Caller { generation: 7, tid: 832, badge: 19, tcb: 0x5555 };
const OWNER: Client = Client { generation: 7, tid: 832, badge: 19, tcb: 0x5555,
    logical_caller: Some(OWNER_CALLER) };

#[derive(Clone, Copy)]
enum Effect { NoEffectBusy, NumericOnlyBusy, EnteredBusy, Returned }

struct Script {
    effects: [Effect; 4],
    next: usize,
    dispatches: usize,
}
static SCRIPT: Mutex<Script> = Mutex::new(Script {
    effects: [Effect::Returned; 4], next: 0, dispatches: 0,
});
use nt_user_host::provider_ps_exit_retry::PsExitPhase;
struct Ledger { caller: Option<Caller>, expected: u64, phase: PsExitPhase }
static LEDGER: Mutex<Ledger> = Mutex::new(Ledger {
    caller: None, expected: 0, phase: PsExitPhase::MembershipPending,
});

fn reset(effects: [Effect; 4]) {
    *SCRIPT.lock().unwrap() = Script { effects, next: 0, dispatches: 0 };
    *LEDGER.lock().unwrap() = Ledger {
        caller: None, expected: 0, phase: PsExitPhase::MembershipPending,
    };
}
fn dispatches() -> usize { SCRIPT.lock().unwrap().dispatches }

mod nt_process { pub const STATUS_PENDING: u32 = 0x103; }
mod win32k_subsystem { pub const PS_WIN32_PROVIDER_PROCESS_EXIT: u64 = 5; }
mod nt_user_host { pub mod provider_ps_exit_retry {
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub enum PsExitPhase {
        MembershipPending, MembershipNoEffectBusy, MembershipUncertain,
        ProviderReady, ProviderNoEffectBusy, ProviderEntered,
        ProviderRefused(u32), ClearProcessState,
    }
} }
mod win32k_glue {
    use super::*;
    #[derive(Clone, Copy)]
    pub struct Win32kDispatchEvidence { pub effect: Effect }
    pub enum Win32kDispatchOutcome { Known { value: u64, completed: bool } }
    pub unsafe fn win32k_dispatch_ps_provider_command(
        command: u64, expected: u64, flags: u64, client: Client,
    ) -> Win32kDispatchOutcome {
        let effect = win32k_dispatch_ps_provider_command_observed(
            command, expected, flags, client,
        ).effect;
        let (value, completed) = match effect {
            Effect::Returned => (0, true),
            Effect::NoEffectBusy | Effect::NumericOnlyBusy | Effect::EnteredBusy =>
                (u64::from(STATUS_DEVICE_BUSY), false),
        };
        Win32kDispatchOutcome::Known { value, completed }
    }
    pub unsafe fn win32k_dispatch_ps_provider_command_observed(
        command: u64, expected: u64, flags: u64, _client: Client,
    ) -> Win32kDispatchEvidence {
        assert_eq!(command, win32k_subsystem::PS_WIN32_PROVIDER_PROCESS_EXIT);
        assert_eq!(expected, W32PROCESS);
        assert_eq!(flags, 0);
        let mut script = SCRIPT.lock().unwrap();
        let effect = script.effects[script.next];
        script.next += 1;
        script.dispatches += 1;
        Win32kDispatchEvidence { effect }
    }
}
mod service_sec_image {
    pub fn component_shared_publication_is_busy() -> bool { false }
    pub mod kernel_provider_activation {
        use super::super::*;
        pub use nt_user_host::provider_ps_exit_retry::PsExitPhase;
        pub enum PsCalloutState { Absent, Pending, Returned(u32) }
        pub fn prepare_process_exit(caller: Caller, expected: u64) -> Result<PsExitPhase, ()> {
            let mut row = LEDGER.lock().unwrap();
            match row.caller {
                Some(current) if current == caller && row.expected == expected => Ok(row.phase),
                Some(_) => Err(()),
                None => {
                    row.caller = Some(caller);
                    row.expected = expected;
                    Ok(row.phase)
                }
            }
        }
        pub fn process_exit_membership_result(
            caller: Caller, expected: u64, completed: bool,
        ) -> Result<(), ()> {
            let mut row = LEDGER.lock().unwrap();
            if row.caller != Some(caller) || row.expected != expected { return Err(()); }
            row.phase = if completed { PsExitPhase::ProviderReady }
                else { PsExitPhase::MembershipUncertain };
            Ok(())
        }
        pub fn observe_process_exit_membership(
            caller: Caller, expected: u64, evidence: win32k_glue::Win32kDispatchEvidence,
        ) -> Result<PsExitPhase, ()> {
            let mut row = LEDGER.lock().unwrap();
            if row.caller != Some(caller) || row.expected != expected { return Err(()); }
            row.phase = match evidence.effect {
                Effect::Returned => PsExitPhase::ProviderReady,
                Effect::NoEffectBusy => PsExitPhase::MembershipNoEffectBusy,
                _ => PsExitPhase::MembershipUncertain,
            };
            Ok(row.phase)
        }
        pub fn observe_process_exit_dispatch(
            caller: Caller, expected: u64, evidence: win32k_glue::Win32kDispatchEvidence,
        ) -> Result<PsExitPhase, ()> {
            let mut row = LEDGER.lock().unwrap();
            if row.caller != Some(caller) || row.expected != expected { return Err(()); }
            row.phase = match evidence.effect {
                Effect::Returned => PsExitPhase::ClearProcessState,
                Effect::NoEffectBusy => PsExitPhase::ProviderNoEffectBusy,
                _ => PsExitPhase::ProviderEntered,
            };
            Ok(row.phase)
        }
        pub fn settle_ps_callout(_command: u64, _caller: Caller) -> PsCalloutState {
            PsCalloutState::Absent
        }
        pub fn process_exit_returned(
            _caller: Caller, _expected: u64, _status: u32,
        ) -> Result<PsExitPhase, ()> { Ok(PsExitPhase::ClearProcessState) }
        pub fn retire_process_exit(caller: Caller, expected: u64) -> bool {
            let mut row = LEDGER.lock().unwrap();
            if row.caller != Some(caller) || row.expected != expected { return false; }
            row.caller = None;
            true
        }
    }
}

#[derive(Default)]
struct ProcessManager { clears: usize }
impl ProcessManager {
    fn clear_process_win32_exact(&mut self, pid: u32, expected: u64) -> bool {
        assert_eq!((pid, expected), (828, W32PROCESS));
        self.clears += 1;
        true
    }
}
#[derive(Default)]
struct Handler { pm: ProcessManager, membership_removals: usize }
impl Handler {
    fn remove_process_win32_job_membership(
        &mut self, pid: u32, expected: u64,
    ) -> Result<(), u32> {
        self.remove_process_win32_job_membership_observed(pid, expected).map(|_| ())
    }
    fn remove_process_win32_job_membership_observed(
        &mut self, pid: u32, expected: u64,
    ) -> Result<Option<win32k_glue::Win32kDispatchEvidence>, u32> {
        assert_eq!((pid, expected), (828, W32PROCESS));
        self.membership_removals += 1;
        Ok(Some(win32k_glue::Win32kDispatchEvidence { effect: Effect::Returned }))
    }
}
fn trace_hosted_thread_retire_gate(_tid: u64, _stage: &[u8], _detail: u64) {}
fn print_str(_text: &[u8]) {}
fn print_u64(_value: u64) {}
fn print_hex(_value: u32) {}

unsafe fn process_exit_step(handler: &mut Handler, client: Client) -> bool {
    let tid = client.tid;
    let pid = 828u32;
    let process_win32 = Some(W32PROCESS);
    /* PROCESS_EXIT */
    true
}

#[test]
fn repeated_typed_preentry_busy_removes_job_membership_once() {
    reset([Effect::NoEffectBusy, Effect::NoEffectBusy, Effect::Returned, Effect::Returned]);
    let mut handler = Handler::default();
    assert!(!unsafe { process_exit_step(&mut handler, OWNER) });
    assert!(!unsafe { process_exit_step(&mut handler, OWNER) });
    assert!(unsafe { process_exit_step(&mut handler, OWNER) });
    assert_eq!(dispatches(), 3);
    assert_eq!(handler.membership_removals, 1,
        "a completed Win32 job removal is not replayed across typed pre-entry Busy");
    assert_eq!(handler.pm.clears, 1);
}

#[test]
fn a_replacement_caller_cannot_take_the_retained_exit() {
    for replacement in [
        Client { generation: OWNER.generation + 1,
            logical_caller: Some(Caller { generation: OWNER.generation + 1, ..OWNER_CALLER }),
            ..OWNER },
        Client { tid: OWNER.tid + 4,
            logical_caller: Some(Caller { tid: OWNER.tid + 4, ..OWNER_CALLER }), ..OWNER },
        Client { badge: OWNER.badge + 1,
            logical_caller: Some(Caller { badge: OWNER.badge + 1, ..OWNER_CALLER }), ..OWNER },
        Client { tcb: OWNER.tcb + 1,
            logical_caller: Some(Caller { tcb: OWNER.tcb + 1, ..OWNER_CALLER }), ..OWNER },
    ] {
        reset([Effect::NoEffectBusy, Effect::Returned, Effect::Returned, Effect::Returned]);
        let mut handler = Handler::default();
        assert!(!unsafe { process_exit_step(&mut handler, OWNER) });
        assert!(!unsafe { process_exit_step(&mut handler, replacement) });
        assert_eq!(dispatches(), 1);
        assert_eq!(handler.membership_removals, 1);
        assert_eq!(handler.pm.clears, 0);
    }
}

#[test]
fn numeric_only_or_entered_busy_is_not_retry_authority() {
    for first in [Effect::NumericOnlyBusy, Effect::EnteredBusy] {
        reset([first, Effect::Returned, Effect::Returned, Effect::Returned]);
        let mut handler = Handler::default();
        assert!(!unsafe { process_exit_step(&mut handler, OWNER) });
        assert!(!unsafe { process_exit_step(&mut handler, OWNER) });
        assert_eq!(dispatches(), 1);
        assert_eq!(handler.membership_removals, 1);
        assert_eq!(handler.pm.clears, 0);
    }
}
"#;
