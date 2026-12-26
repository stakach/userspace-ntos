//! #809: a certified no-entry provider ACK retains its exact owner and can retry once.
//!
//! Compile the production `Work::advance` ACK-return arm with a scripted typed
//! return. The host may re-enter only after `retry` validates the exact local
//! reservation; rejected, indeterminate, and stale returns remain owned.

use std::process::Command;

const SOURCE: &str =
    include_str!("../../../components/ntos-executive/src/hosted_start_fdo_work.rs");
const ACK_ARM: &str = "if let Some(returned) = self.ack_return.take() {";

fn production_ack_arm() -> &'static str {
    let start = SOURCE.find(ACK_ARM).expect("production ACK return arm");
    let open = start + SOURCE[start..].find('{').expect("ACK arm open");
    let mut depth = 0usize;
    for (offset, byte) in SOURCE.as_bytes()[open..].iter().enumerate() {
        match byte {
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 {
                    return &SOURCE[start..=open + offset];
                }
            }
            _ => {}
        }
    }
    panic!("unterminated production ACK arm");
}

#[test]
fn certified_no_entry_retries_without_replaying_entered_or_stale_ack() {
    let fixture = FIXTURE.replace("/* ACK_ARM */", production_ack_arm());
    let directory = std::env::temp_dir().join(format!(
        "nt-start-fdo-ack-retry-{}",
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
    let run = Command::new(&binary).arg("--test-threads=1").output().unwrap();
    let _ = std::fs::remove_dir_all(&directory);
    assert!(
        run.status.success(),
        "production ACK retry regression:\n{}{}",
        String::from_utf8_lossy(&run.stdout),
        String::from_utf8_lossy(&run.stderr)
    );
}

const FIXTURE: &str = r#"
use std::sync::atomic::{AtomicUsize, Ordering};

static FOREIGN_ACKS: AtomicUsize = AtomicUsize::new(0);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Ack { Acknowledged, NotEntered, Rejected, Indeterminate }

struct Io;
static mut IO: Io = Io;
unsafe fn io_manager_mut() -> &'static mut Io { &mut IO }

struct Returned { ack: Ack, reservation_valid: bool }
struct Invocation { reservation_valid: bool }
struct Completion { id: u64 }
struct Terminal(u64);
struct Retained(u64);
enum StartFdoForwardResult {
    Terminal(Terminal), Retained(Retained), Rejected { retained: Retained, error: () },
    NotEntered { error: () },
}

impl Returned {
    fn finish(self, _io: &mut Io) -> Result<StartFdoForwardResult, ((), Self)> {
        match self.ack {
            Ack::Acknowledged => Ok(StartFdoForwardResult::Terminal(Terminal(11))),
            _ => Err(((), self)),
        }
    }
    fn retry(self, _io: &mut Io) -> Result<Invocation, ((), Self)> {
        if self.ack == Ack::NotEntered && self.reservation_valid {
            Ok(Invocation { reservation_valid: self.reservation_valid })
        } else {
            Err(((), self))
        }
    }
}

impl Invocation {
    fn completion(&self) -> Completion { Completion { id: 99 } }
    fn invoke(self, ack: impl FnOnce(&()) -> Ack) -> Returned {
        FOREIGN_ACKS.fetch_add(1, Ordering::Relaxed);
        Returned { ack: ack(&()), reservation_valid: self.reservation_valid }
    }
}

fn trace_start_fdo(_work: &Work, _phase: &[u8], _irp: u64) {}
mod hosted_file_dispatch {
    use super::Ack;
    pub fn acknowledgement_result(_result: ()) -> Ack { Ack::Acknowledged }
    pub fn control_exact_storage(
        _instance: usize, _domain: u64, _irp: u64, _operation: u64,
        _flags: u64, _output: &mut [u8],
    ) {}
}
const FSD_DISPATCH_ACK_COMPLETION: u64 = 4;

#[derive(Clone, Copy)]
struct Physical { storage_instance: usize, storage_domain: u64, current: bool }
fn hosted_pnp_physical_provider_current(physical: Physical) -> bool { physical.current }
struct Work {
    ack_return: Option<Returned>,
    terminal: Option<Terminal>,
    retained: Option<Retained>,
    physical: Physical,
    source_irp: u64,
}
impl Work {
    fn invoke_completion_ack(&self, invocation: Invocation, retry: bool) -> Returned {
        assert!(retry);
        let provider_irp = invocation.completion().id;
        invocation.invoke(|_| hosted_file_dispatch::acknowledgement_result(
            hosted_file_dispatch::control_exact_storage(
                self.physical.storage_instance,
                self.physical.storage_domain,
                provider_irp,
                FSD_DISPATCH_ACK_COMPLETION,
                0,
                &mut [],
            ),
        ))
    }
    unsafe fn step(&mut self) {
        /* ACK_ARM */
    }
}

fn work(ack: Ack, reservation_valid: bool) -> Work {
    FOREIGN_ACKS.store(0, Ordering::Relaxed);
    Work {
        ack_return: Some(Returned { ack, reservation_valid }),
        terminal: None, retained: None,
        physical: Physical { storage_instance: 25, storage_domain: 7, current: true },
        source_irp: 99,
    }
}

#[test]
fn certified_no_entry_reinvokes_once_and_finishes_on_next_step() {
    let mut work = work(Ack::NotEntered, true);
    unsafe { work.step(); }
    assert_eq!(FOREIGN_ACKS.load(Ordering::Relaxed), 1);
    assert!(work.ack_return.is_some(), "new exact ACK return is retained");
    unsafe { work.step(); }
    assert!(work.terminal.is_some(), "new acknowledged return settles");
    assert_eq!(FOREIGN_ACKS.load(Ordering::Relaxed), 1);
}

#[test]
fn entered_or_uncertain_return_is_never_reinvoked() {
    for ack in [Ack::Rejected, Ack::Indeterminate] {
        let mut work = work(ack, true);
        unsafe { work.step(); }
        assert_eq!(FOREIGN_ACKS.load(Ordering::Relaxed), 0);
        assert_eq!(work.ack_return.as_ref().unwrap().ack, ack);
        assert!(work.terminal.is_none());
    }
}

#[test]
fn stale_reservation_keeps_owner_without_foreign_effect() {
    let mut work = work(Ack::NotEntered, false);
    unsafe { work.step(); }
    assert_eq!(FOREIGN_ACKS.load(Ordering::Relaxed), 0);
    assert_eq!(work.ack_return.as_ref().unwrap().ack, Ack::NotEntered);
    assert!(work.terminal.is_none());
}

#[test]
fn stale_physical_publication_keeps_owner_without_foreign_effect() {
    let mut work = work(Ack::NotEntered, true);
    work.physical.current = false;
    unsafe { work.step(); }
    assert_eq!(FOREIGN_ACKS.load(Ordering::Relaxed), 0);
    assert_eq!(work.ack_return.as_ref().unwrap().ack, Ack::NotEntered);
    assert!(work.terminal.is_none());
}
"#;
