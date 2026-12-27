//! A process-query Reply can consume the saved physical Reply before its semantic owner
//! observes acknowledgement. Once entered, retirement uses that saved wait identity even if
//! the live lane has advanced to another dispatch and Reply.

use std::{process::{Command, Stdio}, time::{Duration, Instant}};

const SOURCE: &str = include_str!("../../../components/ntos-executive/src/process_information_native.rs");

fn native_reply_path() -> String {
    let (_, advance) = SOURCE.split_once(
        "    unsafe fn advance(&mut self, handler: &ExecNtHandler) -> Step {\n"
    ).expect("production process-query advance");
    let (prefix, _) = advance.split_once(
        "        match self.phase {\n            Phase::Capture => {"
    ).expect("production phase dispatch");
    let (_, reply) = advance.split_once("            Phase::ReplyEntered => {")
        .expect("production entered Reply arm");
    let (reply, _) = reply.split_once(
        "\n            }\n        }\n    }\n}\n\npub(crate) fn next_deadline()"
    ).expect("production Reply arm end");
    format!("{prefix}        match self.phase {{\n            Phase::ReplyEntered => {{{reply}\n            }}\n            _ => unreachable!(),\n        }}\n")
}

#[test]
fn entered_reply_retires_from_saved_wait_after_live_lane_changes() {
    let fixture = format!(
        "{MOCKS}\nimpl Work {{\n    unsafe fn cancel(&mut self) -> Step {{ panic!(\"no cancellation\") }}\n    unsafe fn advance(&mut self, handler: &ExecNtHandler) -> Step {{\n{}    }}\n}}\n{CASE}",
        native_reply_path(),
    );
    let directory = std::env::temp_dir().join(format!(
        "nt-native-process-query-reply-retirement-{}", std::process::id()
    ));
    std::fs::create_dir_all(&directory).unwrap();
    let input = directory.join("fixture.rs");
    let binary = directory.join("fixture-test");
    std::fs::write(&input, fixture).unwrap();
    let compiled = Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .args(["--edition=2021", "-Awarnings"])
        .arg(&input).arg("-o").arg(&binary).output().unwrap();
    assert!(compiled.status.success(), "native process-query Reply fixture compile:\n{}",
        String::from_utf8_lossy(&compiled.stderr));

    let mut child = Command::new(&binary)
        .stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        if child.try_wait().unwrap().is_some() { break; }
        if Instant::now() >= deadline {
            child.kill().unwrap();
            let _ = child.wait();
            panic!("entered process-query Reply could not reconcile its saved wait");
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    let output = child.wait_with_output().unwrap();
    let _ = std::fs::remove_dir_all(&directory);
    assert!(output.status.success(), "saved process-query Reply was stranded:\n{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr));
}

const MOCKS: &str = r#"
use std::sync::atomic::{AtomicU64, Ordering};

static LIVE_PROBES: AtomicU64 = AtomicU64::new(0);
static RECONCILED: AtomicU64 = AtomicU64::new(0);
static RETIRED: AtomicU64 = AtomicU64::new(0);

struct ExecNtHandler;
#[derive(Clone, Copy)]
enum Phase { Capture, Publish, Release, ReadyReply, ReplyEntered }
#[derive(Debug, PartialEq, Eq)]
enum Step { Progress, Wait, Finished }
struct Work {
    route: u64, dispatch: u64, source: u64, reply: u64, token: u64,
    phase: Phase, indeterminate: bool,
}
mod runtime {
    use super::*;
    pub fn retained_service_cancelled(_: u64, _: u64, _: u64, _: u64) -> bool { false }
    pub fn physical_source(_: u64) -> Result<u64, ()> {
        LIVE_PROBES.fetch_add(1, Ordering::SeqCst);
        Ok(101) // a newer source, no longer the saved source 11
    }
    pub fn dispatch(_: u64) -> Result<u64, ()> {
        LIVE_PROBES.fetch_add(1, Ordering::SeqCst);
        Ok(102)
    }
    pub fn current_reply(_: u64) -> Result<u64, ()> {
        LIVE_PROBES.fetch_add(1, Ordering::SeqCst);
        Ok(103)
    }
    pub fn reconcile_retained_service_reply(
        route: u64, dispatch: u64, reply: u64, token: u64,
    ) -> Result<bool, ()> {
        assert_eq!((route, dispatch, reply, token), (1, 22, 33, 44));
        RECONCILED.fetch_add(1, Ordering::SeqCst);
        Ok(true)
    }
    pub fn retire_stopped_acknowledged_retained_service(
        route: u64, dispatch: u64, reply: u64, token: u64,
    ) -> Result<(), ()> {
        assert_eq!((route, dispatch, reply, token), (1, 22, 33, 44));
        RETIRED.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
}
"#;

const CASE: &str = r#"
fn main() {
    let mut work = Work {
        route: 1, dispatch: 22, source: 11, reply: 33, token: 44,
        phase: Phase::ReplyEntered, indeterminate: false,
    };
    assert_eq!(unsafe { work.advance(&ExecNtHandler) }, Step::Finished);
    assert!(!work.indeterminate);
    assert_eq!(RECONCILED.load(Ordering::SeqCst), 1);
    assert_eq!(RETIRED.load(Ordering::SeqCst), 1);
    assert_eq!(LIVE_PROBES.load(Ordering::SeqCst), 0);
}
"#;
