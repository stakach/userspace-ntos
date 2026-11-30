//! A generic Hook File row owns its native pump across an exact service wait.
//! Before the ACK and next Call, that pump is live but not ready to retry (#494).

use std::process::Command;

const FILE_OWNERS: &str =
    include_str!("../../../components/ntos-executive/src/hosted_file_owners.rs");

struct FixtureDirectory(std::path::PathBuf);

impl Drop for FixtureDirectory {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn generic_file_retry_classifies_own_wait_as_live() {
    // Compile the production Err arm that decides whether the yielded native
    // invocation stays in its exact Hook File row. The following native match
    // retains `retryable` and quarantines a false value after suspending it.
    let body = FILE_OWNERS
        .split_once("unsafe fn resume_generic_file_pump(")
        .expect("generic File pump resume")
        .1;
    let from = body
        .find("        Err((invocation, continuation)) => {")
        .expect("native unfinished-pump classification");
    let end = body[from..]
        .find("\n        }\n    };")
        .expect("end of native unfinished-pump classification");
    let arm = &body[from..from + end + "\n        }".len()];
    let fixture = format!(
        "{SUPPORT}\nfn classify(continuation: Continuation) -> (bool, bool) {{\n\
         let selector = Selector {{ key: 7 }}; let invocation = (); let mut scheduler_yielded = false;\n\
         let (_, _, _, _, retryable) = match Err::<(), ((), Continuation)>((invocation, continuation)) {{\n{arm},\n\
         Ok(_) => unreachable!(),\n}};\n(retryable, scheduler_yielded)\n}}\n{CASES}"
    );
    let directory = FixtureDirectory(std::env::temp_dir().join(format!(
        "nt-generic-file-own-wait-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos(),
    )));
    std::fs::create_dir(&directory.0).unwrap();
    let input = directory.0.join("fixture.rs");
    let binary = directory.0.join("fixture-tests");
    std::fs::write(&input, fixture).unwrap();
    let compiled = Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .args(["--edition=2021", "--test", "-Awarnings"])
        .arg(&input).arg("-o").arg(&binary).output().unwrap();
    assert!(
        compiled.status.success(),
        "native generic File own-wait fixture compile:\n{}",
        String::from_utf8_lossy(&compiled.stderr),
    );
    let run = Command::new(&binary).arg("--test-threads=1").output().unwrap();
    assert!(
        run.status.success(),
        "generic File own-wait regression:\n{}{}",
        String::from_utf8_lossy(&run.stdout),
        String::from_utf8_lossy(&run.stderr),
    );
}

const SUPPORT: &str = r#"
#[derive(Clone, Copy)]
struct Selector { key: u64 }
#[derive(Clone, Copy)]
struct Continuation { ready: bool, own_wait: bool, scheduler_yield: bool }
impl Continuation {
    fn retry_without_new_child(&self) -> bool { self.ready }
    fn awaiting_own_wake(&self) -> bool { self.own_wait }
    fn scheduler_yield_pending(&self) -> bool { self.scheduler_yield }
}
mod nt_component_suspension {
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub enum KeptDispatchTurn { Resume, AwaitWake, Fence }
    pub const fn kept_dispatch_turn(ready: bool, awaiting_own_wake: bool) -> KeptDispatchTurn {
        if ready { KeptDispatchTurn::Resume }
        else if awaiting_own_wake { KeptDispatchTurn::AwaitWake }
        else { KeptDispatchTurn::Fence }
    }
}
fn trace_generic_file_resume(_: u64, _: Selector) {}
"#;

const CASES: &str = r#"
#[test]
fn unacknowledged_own_wait_stays_in_its_file_row() {
    let (retained, scheduler_yielded) = classify(Continuation {
        ready: false, own_wait: true, scheduler_yield: false,
    });
    assert!(retained, "an exact unready own wait must remain live until ACK and next Call");
    assert!(!scheduler_yielded);
}
#[test]
fn acknowledged_wait_with_next_call_is_retryable() {
    let (retained, scheduler_yielded) = classify(Continuation {
        ready: true, own_wait: false, scheduler_yield: false,
    });
    assert!(retained, "only the exact ready continuation may resume receive");
    assert!(!scheduler_yielded);
}
#[test]
fn unrelated_or_stale_stop_stays_fenced() {
    let (retained, scheduler_yielded) = classify(Continuation {
        ready: false, own_wait: false, scheduler_yield: false,
    });
    assert!(!retained, "a stop without an owned wait or retry authority is uncertain");
    assert!(!scheduler_yielded);
}
"#;
