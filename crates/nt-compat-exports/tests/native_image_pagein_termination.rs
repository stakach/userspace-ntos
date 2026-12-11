//! A completed routed image page-in must hand its exact caller back to termination only
//! after its queued row and executing marker stop owning that thread (#614).

use std::process::Command;

const SOURCE: &str =
    include_str!("../../../components/ntos-executive/src/native_image_pagein_work.rs");

fn function<'a>(source: &'a str, signature: &str) -> Option<&'a str> {
    let start = source.find(signature)?;
    let opening = start + source[start..].find('{')?;
    let mut depth = 0usize;
    for (offset, byte) in source.as_bytes()[opening..].iter().enumerate() {
        match byte {
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 {
                    return Some(&source[start..=opening + offset]);
                }
            }
            _ => {}
        }
    }
    None
}

fn completion_handoff() -> String {
    const SIGNATURE: &str = "unsafe fn finish_completed_row(";
    if let Some(helper) = function(SOURCE, SIGNATURE) {
        let redrive = function(SOURCE, "unsafe fn redrive_rows(")
            .expect("production image page-in redrive");
        assert!(
            redrive.contains("finish_completed_row(index, work, done, handler)"),
            "redrive must use the executed completion handoff",
        );
        return helper.to_owned();
    }

    // Before the refactor, execute the existing native tail verbatim. This baseline
    // compiles and fails because completion clears ownership without retrying termination.
    let start = SOURCE
        .find("        if !done { (&mut *core::ptr::addr_of_mut!(WORK))[index] = Some(work); }")
        .expect("production image page-in completion tail");
    let end_marker = "        EXECUTING_INDEX.store(u64::MAX, Ordering::Release);";
    let end = start
        + SOURCE[start..]
            .find(end_marker)
            .expect("production executing-index retirement")
        + end_marker.len();
    format!(
        "unsafe fn finish_completed_row(index: usize, work: Work, done: bool, \
         handler: &mut ExecNtHandler) {{\n{}\n}}",
        &SOURCE[start..end]
    )
}

#[test]
fn completed_pagein_retries_only_after_releasing_its_exact_thread_owner() {
    let gate = function(SOURCE, "pub(crate) fn has_thread(tid: u64) -> bool {")
        .expect("production image page-in thread gate");
    let fixture = format!("{SUPPORT}\n{gate}\n{}\n{CASES}", completion_handoff());
    let directory = std::env::temp_dir().join(format!(
        "nt-image-pagein-termination-{}",
        std::process::id()
    ));
    std::fs::create_dir_all(&directory).unwrap();
    let input = directory.join("fixture.rs");
    let binary = directory.join("fixture");
    std::fs::write(&input, fixture).unwrap();
    let compiled = Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .args(["--edition=2021", "-Awarnings"])
        .arg(&input)
        .arg("-o")
        .arg(&binary)
        .output()
        .unwrap();
    assert!(
        compiled.status.success(),
        "production image page-in completion fixture must compile:\n{}",
        String::from_utf8_lossy(&compiled.stderr)
    );
    let run = Command::new(&binary).output().unwrap();
    let _ = std::fs::remove_dir_all(&directory);
    assert!(
        run.status.success(),
        "completed page-in must retry exact terminal owner after clearing its gate:\n{}{}",
        String::from_utf8_lossy(&run.stdout),
        String::from_utf8_lossy(&run.stderr)
    );
}

const SUPPORT: &str = r#"
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Logical {
    pid: u32,
    process_generation: u64,
    tid: u64,
    thread_generation: u64,
}
#[derive(Clone, Copy)]
struct Thread { tid: u64, generation: u64 }
impl Thread { fn thread_id(self) -> u64 { self.tid } }
#[derive(Clone, Copy)]
struct Process { pid: u32, generation: u64 }
impl Logical {
    fn thread(self) -> Thread {
        Thread { tid: self.tid, generation: self.thread_generation }
    }
    fn process(self) -> Process {
        Process { pid: self.pid, generation: self.process_generation }
    }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Phase { ReplySent, Indeterminate }
struct Work { tid: u64, logical: Logical, phase: Phase }
struct ProcessManager { terminated: bool }
struct ExecNtHandler { pm: ProcessManager, process_generation: u64, thread_generation: u64 }
mod nt_process {
    #[derive(PartialEq)] pub enum ThreadState { Running, Terminated }
    #[derive(PartialEq)] pub enum ProcessState { Running, Terminated }
}
struct ThreadRecord { state: nt_process::ThreadState }
struct ProcessRecord { state: nt_process::ProcessState }
impl ProcessManager {
    fn thread(&self, _: u64) -> Option<ThreadRecord> {
        Some(ThreadRecord { state: if self.terminated {
            nt_process::ThreadState::Terminated
        } else { nt_process::ThreadState::Running } })
    }
    fn process(&self, _: u32) -> Option<ProcessRecord> {
        Some(ProcessRecord { state: if self.terminated {
            nt_process::ProcessState::Terminated
        } else { nt_process::ProcessState::Running } })
    }
}
struct ThreadDependencyProbe;
impl ThreadDependencyProbe {
    fn capture(_: &Work) -> Self { Self }
}
fn trace_thread_probe(_: u64, _: &[u8], _: ThreadDependencyProbe) {}

static mut WORK: Vec<Option<Work>> = Vec::new();
static mut EXECUTING_SOURCE: Option<()> = None;
static mut EXECUTING_PROBE: Option<()> = None;
static mut EXECUTING_THREAD_PROBE: Option<()> = None;
static EXECUTING_TID: AtomicU64 = AtomicU64::new(0);
static EXECUTING_PI: AtomicU64 = AtomicU64::new(u64::MAX);
static EXECUTING_CALLER_PI: AtomicU64 = AtomicU64::new(u64::MAX);
static EXECUTING_INDEX: AtomicU64 = AtomicU64::new(u64::MAX);
static TERMINAL_ROW_TRACE_COUNT: AtomicU64 = AtomicU64::new(0);
static ATTEMPTS: Mutex<Vec<(Logical, bool, bool)>> = Mutex::new(Vec::new());

mod hosted_termination {
    use super::*;
    pub unsafe fn reconcile(handler: &mut ExecNtHandler, logical: Logical) -> bool {
        let still_owned = has_thread(logical.tid);
        let same_generation = logical.process_generation == handler.process_generation
            && logical.thread_generation == handler.thread_generation;
        ATTEMPTS.lock().unwrap().push((logical, still_owned, same_generation));
        !still_owned
    }
}
"#;

const CASES: &str = r#"
fn logical(generation: u64) -> Logical {
    Logical { pid: 740, process_generation: generation, tid: 744,
        thread_generation: generation + 100 }
}
fn handler(generation: u64) -> ExecNtHandler {
    ExecNtHandler { pm: ProcessManager { terminated: true }, process_generation: generation,
        thread_generation: generation + 100 }
}
unsafe fn enter(rows: Vec<Option<Work>>, index: usize) {
    *core::ptr::addr_of_mut!(WORK) = rows;
    *core::ptr::addr_of_mut!(EXECUTING_SOURCE) = Some(());
    *core::ptr::addr_of_mut!(EXECUTING_PROBE) = Some(());
    *core::ptr::addr_of_mut!(EXECUTING_THREAD_PROBE) = Some(());
    EXECUTING_TID.store(744, Ordering::Release);
    EXECUTING_PI.store(27, Ordering::Release);
    EXECUTING_CALLER_PI.store(27, Ordering::Release);
    EXECUTING_INDEX.store(index as u64, Ordering::Release);
}
fn cleared() {
    assert_eq!(EXECUTING_TID.load(Ordering::Acquire), 0);
    assert_eq!(EXECUTING_PI.load(Ordering::Acquire), u64::MAX);
    assert_eq!(EXECUTING_CALLER_PI.load(Ordering::Acquire), u64::MAX);
    assert_eq!(EXECUTING_INDEX.load(Ordering::Acquire), u64::MAX);
    unsafe {
        assert!((*core::ptr::addr_of!(EXECUTING_SOURCE)).is_none());
        assert!((*core::ptr::addr_of!(EXECUTING_PROBE)).is_none());
        assert!((*core::ptr::addr_of!(EXECUTING_THREAD_PROBE)).is_none());
    }
}
fn main() {
    let exact = logical(28);
    let row = |phase| Work { tid: exact.tid, logical: exact, phase };

    // The active row itself was the only retirement gate.
    unsafe { enter(vec![None], 0); finish_completed_row(0, row(Phase::ReplySent), true, &mut handler(28)); }
    cleared();
    assert!(!has_thread(744));
    assert_eq!(ATTEMPTS.lock().unwrap().as_slice(), &[(exact, false, true)],
        "completion did not retry the exact terminal caller after clearing its gate");

    // A second row still owns the same thread; its later completion must retry again.
    ATTEMPTS.lock().unwrap().clear();
    unsafe { enter(vec![None, Some(row(Phase::ReplySent))], 0);
        finish_completed_row(0, row(Phase::ReplySent), true, &mut handler(28)); }
    cleared();
    assert!(has_thread(744));
    assert_eq!(ATTEMPTS.lock().unwrap().as_slice(), &[(exact, true, true)]);
    unsafe { enter(vec![None, None], 1);
        finish_completed_row(1, row(Phase::ReplySent), true, &mut handler(28)); }
    cleared();
    assert!(!has_thread(744));
    assert_eq!(ATTEMPTS.lock().unwrap().as_slice(),
        &[(exact, true, true), (exact, false, true)]);

    // An uncertain or still-pending effect remains in WORK and cannot trigger a retry.
    ATTEMPTS.lock().unwrap().clear();
    let uncertain = row(Phase::Indeterminate);
    unsafe { enter(vec![None], 0); finish_completed_row(0, uncertain, false, &mut handler(28)); }
    cleared();
    assert!(has_thread(744));
    assert!(ATTEMPTS.lock().unwrap().is_empty());
    unsafe {
        assert_eq!((&*core::ptr::addr_of!(WORK))[0].as_ref().unwrap().phase,
            Phase::Indeterminate);
    }

    // The saved generation is handed back verbatim; a recycled process cannot be retired.
    ATTEMPTS.lock().unwrap().clear();
    unsafe { enter(vec![None], 0); finish_completed_row(0, row(Phase::ReplySent), true, &mut handler(29)); }
    cleared();
    assert_eq!(ATTEMPTS.lock().unwrap().as_slice(), &[(exact, false, false)]);

    // Ordinary page-ins for live callers finish without a termination walk.
    ATTEMPTS.lock().unwrap().clear();
    let mut live = handler(28);
    live.pm.terminated = false;
    unsafe { enter(vec![None], 0); finish_completed_row(0, row(Phase::ReplySent), true, &mut live); }
    cleared();
    assert!(ATTEMPTS.lock().unwrap().is_empty());
}
"#;
