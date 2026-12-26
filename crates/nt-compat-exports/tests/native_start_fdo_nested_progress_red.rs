//! #494: a completed START FDO whose completion preparation refuses without an effect
//! must leave the nested pass available to an already ACKed, exact service wait.
//!
//! Compile the production StartFdo and input-pass runners with a scripted retained
//! work row. Selecting a row alone cannot prove progress. The exact no-entry
//! refusal must stay typed as Waiting through the enclosing pass so it can
//! restore the parked parent and reach its ACKed wait.

use std::process::Command;

const START_FDO: &str =
    include_str!("../../../components/ntos-executive/src/hosted_start_fdo_work.rs");
const SERVICE: &str =
    include_str!("../../../components/ntos-executive/src/service_sec_image.rs");

const WORK_ROWS: &str = include_str!("../../nt-hosted-runtime/src/work_rows.rs");

fn production_function(source: &'static str, signature: &str) -> &'static str {
    let start = source.find(signature).expect("production nested runner");
    let open = start + source[start..].find('{').expect("runner open");
    let mut depth = 0usize;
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
    panic!("unterminated StartFdo runner");
}

#[test]
fn refused_start_fdo_completion_does_not_starve_exact_acked_wait() {
    assert_eq!(SERVICE.matches("redrive_nested_hosted_input_pass(&mut pass)").count(), 2,
        "both service runner branches must preserve the typed StartFdo result");
    let fixture = FIXTURE
        .replace("/* START_FDO_RUNNER */", production_function(START_FDO,
            "unsafe fn redrive_one(nested_only: bool)"))
        .replace("/* INPUT_RUNNER */", production_function(SERVICE,
            "unsafe fn redrive_nested_hosted_input_work()"))
        .replace("/* INPUT_PASS */", production_function(SERVICE,
            "unsafe fn redrive_nested_hosted_input_pass("));
    let work_rows: String = WORK_ROWS.lines().filter(|line| !line.starts_with("//!"))
        .flat_map(|line| [line, "\n"]).collect();
    let fixture = format!("{fixture}\nmod nt_hosted_runtime {{\n{work_rows}}}\n");
    let directory = std::env::temp_dir().join(format!(
        "nt-start-fdo-nested-progress-{}",
        std::process::id()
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
    assert!(
        compiled.status.success(),
        "fixture compile:\n{}",
        String::from_utf8_lossy(&compiled.stderr)
    );
    let run = Command::new(&binary)
        .arg("--test-threads=1")
        .output()
        .unwrap();
    let _ = std::fs::remove_dir_all(&directory);
    assert!(
        run.status.success(),
        "production StartFdo nested progress regression:\n{}{}",
        String::from_utf8_lossy(&run.stdout),
        String::from_utf8_lossy(&run.stderr)
    );
}

const FIXTURE: &str = r#"
use std::sync::atomic::{AtomicU64, Ordering};

mod nt_component_suspension {
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub enum NestedChildRedrive { Progressed, Waiting, OwnedPending, Uncertain }
    impl From<bool> for NestedChildRedrive {
        fn from(progressed: bool) -> Self {
            if progressed { Self::Progressed } else { Self::Uncertain }
        }
    }
    pub fn fold_nested_child_redrive(
        pass: Option<NestedChildRedrive>, runner: NestedChildRedrive,
    ) -> Option<NestedChildRedrive> {
        use NestedChildRedrive::*;
        Some(match (pass, runner) {
            (Some(Progressed), _) | (_, Progressed) => Progressed,
            (Some(Uncertain), _) | (_, Uncertain) => Uncertain,
            (Some(OwnedPending), _) | (_, OwnedPending) => OwnedPending,
            _ => Waiting,
        })
    }
}

mod allocator {
    pub fn enter_durable() {}
}

#[derive(Clone, Copy)]
struct Source;
impl Source {
    fn source_irp_address(&self) -> u64 { 0x1000_e802_600 }
}

struct Work {
    source_instance: u64,
    source: Source,
    completion_ready: bool,
    prepare_refused: bool,
    ack_rejected: bool,
    retain_after_progress: bool,
    attempts: usize,
    provider_dispatches: usize,
    phase_advanced: bool,
    terminal: bool,
    nested_step: Option<nt_component_suspension::NestedChildRedrive>,
}

impl Work {
    fn progress_snapshot(&self) -> (bool, bool) {
        (self.phase_advanced, self.terminal)
    }

    unsafe fn ready_for_nested_step(&self) -> bool { self.completion_ready }

    unsafe fn advance(&mut self) -> bool {
        self.attempts += 1;
        // A completed provider IRP has already been dispatched. A no-effect
        // prepare_completion refusal restores the exact retained owner.
        if self.prepare_refused {
            self.nested_step = Some(nt_component_suspension::NestedChildRedrive::Waiting);
            return false;
        }
        if self.ack_rejected {
            self.nested_step = Some(nt_component_suspension::NestedChildRedrive::Uncertain);
            return false;
        }
        // A source publication or ACK entry can advance a phase while the
        // exact Work remains retained for its following Reply reconciliation.
        self.phase_advanced = true;
        if self.retain_after_progress {
            return false;
        }
        self.terminal = true;
        true
    }
}

static mut WORK: Vec<Option<Work>> = Vec::new();
static mut EXECUTING: Vec<(usize, u64, u64)> = Vec::new();
static CURSOR: AtomicU64 = AtomicU64::new(0);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct WaitId { route: u64, reply: u64, token: u64, generation: u64 }
const EXACT: WaitId = WaitId { route: 0x1000_0000_0000_001d,
    reply: 82035, token: 47, generation: 1 };

struct AckedWait { id: WaitId, ready: bool, resumes: usize }
static mut WAIT: Option<AckedWait> = None;

unsafe fn reset(completion_ready: bool, prepare_refused: bool, retain_after_progress: bool) {
    WORK = vec![Some(Work { source_instance: 25, source: Source,
        completion_ready, prepare_refused, ack_rejected: false, retain_after_progress, attempts: 0,
        provider_dispatches: 0, phase_advanced: false, terminal: false, nested_step: None })];
    EXECUTING.clear();
    CURSOR.store(0, Ordering::Relaxed);
    WAIT = Some(AckedWait { id: EXACT, ready: true, resumes: 0 });
}

unsafe fn resume_exact_wait(id: WaitId) -> bool {
    let Some(wait) = WAIT.as_mut() else { return false; };
    if !wait.ready || wait.id != id { return false; }
    wait.resumes += 1;
    wait.ready = false;
    true
}

// The enclosing nested pass tries a ready child before its ACKed service wait.
unsafe fn nested_pass(id: WaitId) -> (bool, bool) {
    let mut pass = None;
    if redrive_nested_hosted_input_pass(&mut pass) { return (true, false); }
    if pass == Some(nt_component_suspension::NestedChildRedrive::Uncertain) {
        return (false, false);
    }
    (false, resume_exact_wait(id))
}

/* START_FDO_RUNNER */
/* INPUT_RUNNER */
/* INPUT_PASS */

mod driver_launch {
    use super::*;
    pub unsafe fn nested_hosted_start_fdo_ready() -> bool {
        WORK.iter().any(|row| row.as_ref().is_some_and(|work| work.ready_for_nested_step()))
    }
    pub unsafe fn redrive_nested_hosted_start_fdo()
        -> Option<nt_component_suspension::NestedChildRedrive> { redrive_one(true) }
    pub unsafe fn nested_hosted_connect_forward_ready() -> bool { false }
    pub unsafe fn redrive_nested_hosted_connect_forward() -> bool { false }
    pub unsafe fn nested_hosted_hook_forward_ready() -> bool { false }
    pub unsafe fn redrive_nested_hosted_hook_forward() -> bool { false }
}

#[test]
fn no_effect_completion_refusal_is_not_reported_as_progress() {
    unsafe {
        reset(true, true, false);
        assert_eq!(redrive_one(true), Some(nt_component_suspension::NestedChildRedrive::Waiting));
        assert_eq!(redrive_one(true), Some(nt_component_suspension::NestedChildRedrive::Waiting));
        let work = WORK[0].as_ref().expect("exact retained owner");
        assert_eq!(work.attempts, 2);
        assert_eq!(work.provider_dispatches, 0, "no provider replay");
        assert!(!work.phase_advanced);
        assert!(!work.terminal);
    }
}

#[test]
fn no_effect_refusal_yields_to_exact_acked_wait_once() {
    unsafe {
        reset(true, true, false);
        assert_eq!(redrive_nested_hosted_input_work(),
            Some(nt_component_suspension::NestedChildRedrive::Waiting));
        assert_eq!(nested_pass(EXACT), (false, true));
        assert_eq!(nested_pass(EXACT), (false, false));
        assert_eq!(WAIT.as_ref().unwrap().resumes, 1);
        assert!(WORK[0].is_some(), "refused StartFdo still owns its source");
    }
}

#[test]
fn a_different_wait_identity_cannot_resume() {
    unsafe {
        for wrong in [
            WaitId { route: EXACT.route + 1, ..EXACT },
            WaitId { reply: EXACT.reply + 1, ..EXACT },
            WaitId { token: EXACT.token + 1, ..EXACT },
            WaitId { generation: EXACT.generation + 1, ..EXACT },
        ] {
            reset(true, true, false);
            assert_eq!(nested_pass(wrong), (false, false));
            assert_eq!(WAIT.as_ref().unwrap().resumes, 0);
        }
    }
}

#[test]
fn an_unready_start_fdo_does_not_preempt_the_wait() {
    unsafe {
        reset(false, true, false);
        assert_eq!(nested_pass(EXACT), (false, true));
        assert_eq!(WORK[0].as_ref().unwrap().attempts, 0);
    }
}

#[test]
fn a_terminal_start_fdo_can_report_progress() {
    unsafe {
        reset(true, false, false);
        assert_eq!(nested_pass(EXACT), (true, false));
        assert!(WORK[0].is_none());
        assert_eq!(WAIT.as_ref().unwrap().resumes, 0);
    }
}

#[test]
fn a_phase_advance_counts_even_while_start_fdo_remains_retained() {
    unsafe {
        reset(true, false, true);
        assert_eq!(redrive_nested_hosted_input_work(),
            Some(nt_component_suspension::NestedChildRedrive::Progressed));
        let work = WORK[0].as_ref().expect("advanced Work remains retained");
        assert!(work.phase_advanced);
        assert!(!work.terminal);
        assert_eq!(work.provider_dispatches, 0);
    }
}

#[test]
fn rejected_ack_is_uncertain_and_cannot_be_retried_as_no_entry() {
    unsafe {
        reset(true, false, false);
        WORK[0].as_mut().unwrap().ack_rejected = true;
        assert_eq!(redrive_nested_hosted_input_work(),
            Some(nt_component_suspension::NestedChildRedrive::Uncertain));
        assert!(WORK[0].is_some(), "rejected ACK retains the exact owner");
        assert_eq!(nested_pass(EXACT), (false, false));
        assert_eq!(WAIT.as_ref().unwrap().resumes, 0);
    }
}
"#;
