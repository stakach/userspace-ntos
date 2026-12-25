//! #775: the root's typed pre-entry Ps exit retry must finish the same process
//! retirement tail as a returned Ps callout when its last mechanism is gone.
//!
//! Execute the actual native caller check and redrive against a scripted retained
//! ledger, live bindings and termination mechanism. Only the real retirement
//! result authorizes the final process-deletion attempt and gate refresh.

use std::process::Command;

const SOURCE: &str = include_str!("../../../components/ntos-executive/src/kernel_provider_ps_callout.rs");

#[test]
fn pre_entry_redrive_completes_the_process_retirement_tail() {
    let start = SOURCE.find("unsafe fn exact_caller_live(")
        .expect("native exact caller check");
    let end = SOURCE[start..].find("\n/// Lifecycle lines are capped")
        .expect("end of native pre-entry redrive") + start;
    let native = &SOURCE[start..end];
    let fixture = format!("{SUPPORT}\n{native}\n{CASES}");
    let directory = std::env::temp_dir().join(format!(
        "nt-ps-exit-redrive-tail-{}-{}", std::process::id(),
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)
            .unwrap().as_nanos(),
    ));
    std::fs::create_dir(&directory).unwrap();
    struct Cleanup(std::path::PathBuf);
    impl Drop for Cleanup {
        fn drop(&mut self) { let _ = std::fs::remove_dir_all(&self.0); }
    }
    let _cleanup = Cleanup(directory.clone());
    let input = directory.join("fixture.rs");
    let binary = directory.join("fixture-tests");
    std::fs::write(&input, fixture).unwrap();
    let compiled = Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .args(["--edition=2021", "--test", "-Awarnings"])
        .arg(&input).arg("-o").arg(&binary).output().unwrap();
    assert!(compiled.status.success(), "redrive fixture compile:\n{}",
        String::from_utf8_lossy(&compiled.stderr));
    let run = Command::new(&binary).arg("--test-threads=1").output().unwrap();
    assert!(run.status.success(), "native Ps exit redrive retirement tail:\n{}{}",
        String::from_utf8_lossy(&run.stdout), String::from_utf8_lossy(&run.stderr));
}

const SUPPORT: &str = r#"
use std::sync::atomic::{AtomicBool, Ordering};

const W32PROCESS: u64 = 0x1234;
const W32THREAD: u64 = 0x5678;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct ProcessIdentity { pid: u32, generation: u64 }
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct ThreadLifetime { tid: u32, pid: u32, generation: u64 }
impl ThreadLifetime { fn thread_id(self) -> u32 { self.tid } }

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Binding { pi: usize, process: ProcessIdentity, tid: u64, badge: u64, tcb: u64 }
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct ProviderLogicalCaller { binding: Binding, thread: ThreadLifetime }
impl ProviderLogicalCaller {
    fn pi(self) -> usize { self.binding.pi }
    fn process(self) -> ProcessIdentity { self.binding.process }
    fn thread(self) -> ThreadLifetime { self.thread }
    fn validate(self, current: Option<Binding>, lifetime: Option<ThreadLifetime>) -> Result<(), ()> {
        if current == Some(self.binding) && lifetime == Some(self.thread) { Ok(()) }
        else { Err(()) }
    }
}
const PROCESS: ProcessIdentity = ProcessIdentity { pid: 736, generation: 29 };
const OWNER: ProviderLogicalCaller = ProviderLogicalCaller {
    binding: Binding { pi: 28, process: PROCESS, tid: 740, badge: 0x32, tcb: 0x5555 },
    thread: ThreadLifetime { tid: 740, pid: 736, generation: 7 },
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum PsExitPhase { MembershipNoEffectBusy, ProviderNoEffectBusy, MembershipUncertain, ProviderEntered }
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct RetryRow { caller: ProviderLogicalCaller, expected_w32process: u64, phase: PsExitPhase }
struct RetryLedger { rows: Vec<RetryRow>, threads: Vec<(ProviderLogicalCaller, u64)> }
impl RetryLedger {
    fn len(&self) -> usize { self.rows.len() }
    fn nth(&self, index: usize) -> Option<RetryRow> { self.rows.get(index).copied() }
    fn nth_refused_thread(&self, index: usize) -> Option<(ProviderLogicalCaller, u64)> {
        self.threads.get(index).copied()
    }
    fn retire_thread(&mut self, caller: ProviderLogicalCaller, expected: u64) {
        self.threads.retain(|row| *row != (caller, expected));
    }
}
static mut PRE_ENTRY_EXITS: RetryLedger = RetryLedger { rows: Vec::new(), threads: Vec::new() };
unsafe fn ledger() -> &'static mut RetryLedger { &mut *std::ptr::addr_of_mut!(PRE_ENTRY_EXITS) }
unsafe fn retire_process_exit(caller: ProviderLogicalCaller, expected: u64) -> bool {
    let rows = &mut ledger().rows;
    let Some(index) = rows.iter().position(|row| row.caller == caller
        && row.expected_w32process == expected) else { return false; };
    rows.swap_remove(index);
    true
}

struct ThreadRuntime(Binding);
impl ThreadRuntime { fn binding(&self) -> Binding { self.0 } }
struct RuntimeTable { runtime: Option<ThreadRuntime> }
impl RuntimeTable {
    fn get_by_tid(&self, tid: u64) -> Option<&ThreadRuntime> {
        self.runtime.as_ref().filter(|runtime| runtime.0.tid == tid)
    }
}
struct ProcessManager { process: ProcessIdentity, w32process: Option<u64>, w32thread: Option<u64>, lifetime: Option<ThreadLifetime> }
impl ProcessManager {
    fn process_win32(&self, pid: u32) -> Option<u64> {
        (pid == self.process.pid).then_some(self.w32process).flatten()
    }
    fn thread_win32(&self, tid: u32) -> Option<u64> {
        (tid == OWNER.thread.tid).then_some(self.w32thread).flatten()
    }
    fn thread_lifetime(&self, tid: u32) -> Option<ThreadLifetime> {
        self.lifetime.filter(|lifetime| lifetime.tid == tid)
    }
}
#[derive(Debug, Eq, PartialEq)]
enum Effect { Reconcile(ProviderLogicalCaller), Delete(ProcessIdentity), RefreshGates }
struct ExecNtHandler {
    pm: ProcessManager,
    thread_runtime: RuntimeTable,
    retire_on_reconcile: bool,
    effects: std::cell::RefCell<Vec<Effect>>,
}
impl ExecNtHandler {
    fn capture_process_identity(&self, pi: usize) -> Option<ProcessIdentity> {
        (pi == OWNER.pi()).then_some(self.pm.process)
    }
    fn try_delete_hosted_process_object(&mut self, pid: u32) -> Result<(), ()> {
        assert_eq!(pid, self.pm.process.pid);
        assert!(self.thread_runtime.runtime.is_none());
        self.effects.get_mut().push(Effect::Delete(self.pm.process));
        Ok(())
    }
    fn refresh_process_manager_gates(&self) {
        self.effects.borrow_mut().push(Effect::RefreshGates);
    }
}

static SHARED_PAGE_BUSY: AtomicBool = AtomicBool::new(false);
mod service_sec_image {
    pub fn component_shared_publication_is_busy() -> bool {
        super::SHARED_PAGE_BUSY.load(super::Ordering::Relaxed)
    }
}
mod hosted_termination {
    use super::*;
    pub unsafe fn reconcile(handler: &mut ExecNtHandler, caller: ProviderLogicalCaller) -> bool {
        // Model the real provider retirement: no progress leaves the typed owner in place;
        // terminal completion consumes the exact retry row and removes its runtime binding.
        assert!(exact_caller_live(handler, caller));
        handler.effects.get_mut().push(Effect::Reconcile(caller));
        if !handler.retire_on_reconcile { return false; }
        if ledger().threads.is_empty() { assert!(retire_process_exit(caller, W32PROCESS)); }
        ledger().retire_thread(caller, W32THREAD);
        handler.thread_runtime.runtime = None;
        handler.pm.w32process = None;
        true
    }
}

fn reset(phase: PsExitPhase) -> ExecNtHandler {
    SHARED_PAGE_BUSY.store(false, Ordering::Relaxed);
    unsafe {
        ledger().rows = vec![RetryRow { caller: OWNER, expected_w32process: W32PROCESS, phase }];
        ledger().threads.clear();
    }
    ExecNtHandler {
        pm: ProcessManager { process: PROCESS, w32process: Some(W32PROCESS), w32thread: Some(W32THREAD), lifetime: Some(OWNER.thread) },
        thread_runtime: RuntimeTable { runtime: Some(ThreadRuntime(OWNER.binding)) },
        retire_on_reconcile: true,
        effects: std::cell::RefCell::new(Vec::new()),
    }
}
/// The only thing left of the exited process is a THREAD_EXIT the busy page refused (#1130).
fn reset_thread() -> ExecNtHandler {
    let handler = reset(PsExitPhase::ProviderNoEffectBusy);
    unsafe { *ledger() = RetryLedger { rows: Vec::new(), threads: vec![(OWNER, W32THREAD)] }; }
    handler
}
"#;

const CASES: &str = r#"
#[test]
fn final_typed_retry_runs_the_retirement_tail_once() {
    for phase in [PsExitPhase::MembershipNoEffectBusy, PsExitPhase::ProviderNoEffectBusy] {
        let mut handler = reset(phase);
        unsafe { redrive_pre_entry_process_exit(&mut handler); }
        assert!(unsafe { ledger().rows.is_empty() });
        assert!(handler.thread_runtime.runtime.is_none());
        assert_eq!(*handler.effects.borrow(), [
            Effect::Reconcile(OWNER), Effect::Delete(PROCESS), Effect::RefreshGates,
        ]);
        unsafe { redrive_pre_entry_process_exit(&mut handler); }
        assert_eq!(handler.effects.borrow().len(), 3, "retirement tail repeated");
    }
}

#[test]
fn pending_retry_keeps_its_owner_until_retired() {
    let mut handler = reset(PsExitPhase::ProviderNoEffectBusy);
    handler.retire_on_reconcile = false;
    unsafe { redrive_pre_entry_process_exit(&mut handler); }
    assert_eq!(unsafe { ledger().nth(0) }, Some(RetryRow {
        caller: OWNER, expected_w32process: W32PROCESS, phase: PsExitPhase::ProviderNoEffectBusy,
    }));
    assert_eq!(*handler.effects.borrow(), [Effect::Reconcile(OWNER)]);
    handler.retire_on_reconcile = true;
    unsafe { redrive_pre_entry_process_exit(&mut handler); }
    assert!(unsafe { ledger().rows.is_empty() });
    assert_eq!(*handler.effects.borrow(), [
        Effect::Reconcile(OWNER), Effect::Reconcile(OWNER), Effect::Delete(PROCESS), Effect::RefreshGates,
    ]);
}

#[test]
fn stale_process_generation_is_retired_without_touching_the_replacement() {
    let mut handler = reset(PsExitPhase::ProviderNoEffectBusy);
    handler.pm.process.generation += 1;
    handler.thread_runtime.runtime.as_mut().unwrap().0.process = handler.pm.process;
    // PID, TID, badge, TCB and W32PROCESS are unchanged. The generation is different.
    unsafe { redrive_pre_entry_process_exit(&mut handler); }
    assert!(unsafe { ledger().rows.is_empty() });
    assert!(handler.thread_runtime.runtime.is_some());
    assert!(handler.effects.borrow().is_empty());
}

#[test]
fn stale_thread_lifetime_or_win32process_never_runs_the_tail() {
    let mut handler = reset(PsExitPhase::MembershipNoEffectBusy);
    handler.pm.lifetime.as_mut().unwrap().generation += 1;
    unsafe { redrive_pre_entry_process_exit(&mut handler); }
    assert!(unsafe { ledger().rows.is_empty() });
    assert!(handler.effects.borrow().is_empty());
    let mut handler = reset(PsExitPhase::ProviderNoEffectBusy);
    handler.pm.w32process = Some(W32PROCESS + 1);
    unsafe { redrive_pre_entry_process_exit(&mut handler); }
    assert!(unsafe { ledger().rows.is_empty() });
    assert!(handler.effects.borrow().is_empty());
}

#[test]
fn nonretryable_or_still_busy_rows_do_not_start_retirement() {
    for phase in [PsExitPhase::MembershipUncertain, PsExitPhase::ProviderEntered] {
        let mut handler = reset(phase);
        unsafe { redrive_pre_entry_process_exit(&mut handler); }
        assert_eq!(unsafe { ledger().nth(0) }.unwrap().phase, phase);
        assert!(handler.effects.borrow().is_empty());
    }
    let mut handler = reset(PsExitPhase::ProviderNoEffectBusy);
    SHARED_PAGE_BUSY.store(true, Ordering::Relaxed);
    unsafe { redrive_pre_entry_process_exit(&mut handler); }
    assert_eq!(unsafe { ledger().nth(0) }.unwrap().phase, PsExitPhase::ProviderNoEffectBusy);
    assert!(handler.effects.borrow().is_empty());
}

#[test]
fn a_refused_thread_exit_waits_for_the_page_then_finishes_the_process() {
    let mut handler = reset_thread();
    SHARED_PAGE_BUSY.store(true, Ordering::Relaxed);
    unsafe { redrive_refused_thread_exit(&mut handler); }
    assert!(handler.effects.borrow().is_empty());
    assert_eq!(unsafe { ledger().threads.len() }, 1);

    SHARED_PAGE_BUSY.store(false, Ordering::Relaxed);
    unsafe { redrive_refused_thread_exit(&mut handler); }
    assert!(unsafe { ledger().threads.is_empty() });
    assert_eq!(*handler.effects.borrow(), [
        Effect::Reconcile(OWNER), Effect::Delete(PROCESS), Effect::RefreshGates,
    ]);
}

#[test]
fn a_refused_thread_exit_is_tried_once_a_pass_and_keeps_its_owner() {
    let mut handler = reset_thread();
    handler.retire_on_reconcile = false;
    unsafe { redrive_refused_thread_exit(&mut handler); }
    assert_eq!(*handler.effects.borrow(), [Effect::Reconcile(OWNER)]);
    assert_eq!(unsafe { ledger().threads.len() }, 1);
}

#[test]
fn a_replaced_thread_or_w32thread_drops_the_refused_exit() {
    for change in [
        (|handler: &mut ExecNtHandler| handler.pm.w32thread = Some(W32THREAD + 1))
            as fn(&mut ExecNtHandler),
        |handler| handler.pm.lifetime.as_mut().unwrap().generation += 1,
        |handler| handler.pm.process.generation += 1,
        |handler| handler.thread_runtime.runtime = None,
    ] {
        let mut handler = reset_thread();
        change(&mut handler);
        unsafe { redrive_refused_thread_exit(&mut handler); }
        assert!(unsafe { ledger().threads.is_empty() });
        assert!(handler.effects.borrow().is_empty());
    }
}
"#;
