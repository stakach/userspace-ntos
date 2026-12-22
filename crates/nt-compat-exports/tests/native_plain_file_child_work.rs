//! Boot 46428498421: a SCSI File IRP kept its ChildWorkReady pump while its
//! acknowledged primary wait had a next Call. Fresh SCSI requests were refused
//! at ingress for two minutes, preventing the SYSTEM WAL batch from draining.

use std::process::Command;

const FILE_OWNERS: &str =
    include_str!("../../../components/ntos-executive/src/hosted_file_owners.rs");

struct FixtureDirectory(std::path::PathBuf);

impl Drop for FixtureDirectory {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn plain_redrive_body() -> &'static str {
    FILE_OWNERS
        .split_once("pub(super) unsafe fn redrive_plain_suspended_pumps() -> usize {")
        .expect("plain File pump redrive")
        .1
        .split_once("\npub(super) fn dispatch_port_connect(")
        .expect("end of plain File pump redrive")
        .0
}

#[test]
fn acknowledged_scsi_child_work_remains_selectable_without_replaying_dispatch() {
    let body = plain_redrive_body();
    let start = body
        .find("    selected.extend(rows().iter().filter_map(|owner| {")
        .expect("production plain File owner selection");
    let end = start + body[start..]
        .find("    }));")
        .expect("end of production plain File owner selection")
        + "    }));".len();
    let selection = body[start..end].replace("rows().iter()", "rows.iter()");
    let fixture = format!(
        "{SUPPORT}\nfn select(rows: &[Row]) -> Vec<(u64, u64, u64, Option<u64>, Option<u64>)> {{\n\
         let mut selected = Vec::new();\n{selection}\nselected\n}}\n{CASES}"
    );
    let directory = FixtureDirectory(std::env::temp_dir().join(format!(
        "nt-plain-file-child-work-{}-{}",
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
        "native plain File selection fixture compile:\n{}",
        String::from_utf8_lossy(&compiled.stderr),
    );
    let run = Command::new(&binary).arg("--test-threads=1").output().unwrap();
    assert!(
        run.status.success(),
        "plain File ChildWorkReady regression:\n{}{}",
        String::from_utf8_lossy(&run.stdout),
        String::from_utf8_lossy(&run.stderr),
    );
}

#[test]
fn plain_child_observation_precedes_exact_resume_and_never_redispatches() {
    let body = plain_redrive_body();
    let child = body.find("drive_one_nested_file_child_step(")
        .expect("RED: run one child for the retained plain File pump");
    let deposit = body.find("record_suspended_pump_child_step(")
        .expect("RED: deposit the one-use child observation in the same File IRP");
    let resume = body.find("resume_suspended_port_connect_pump(")
        .expect("resume the retained File IRP");
    assert!(child < deposit && deposit < resume,
        "a plain File parent may resume only after its exact child step is retained");
    assert!(!body.contains("dispatch_with_port_connect(")
        && !body.contains("dispatch_irp_for_instance_exact("),
        "redrive must never replay the entered provider dispatch");
}

const SUPPORT: &str = r#"
#[derive(Clone, Copy, PartialEq, Eq)]
enum Flight { PumpSuspended }
struct Invocation { key: u64 }
impl Invocation { fn key(&self) -> u64 { self.key } }
struct Continuation { child_ready: bool, retryable: bool, awaiting_wake: bool }
impl Continuation {
    fn child_work_ready(&self) -> bool { self.child_ready }
    fn retry_without_new_child(&self) -> bool { self.retryable }
    fn awaiting_own_wake(&self) -> bool { self.awaiting_wake }
}
struct Suspended { invocation: Invocation, continuation: Continuation }
enum Payload { PumpSuspended(Suspended) }
mod nt_hosted_runtime {
    pub enum KeptFilePump { Suspended(u64) }
    impl KeptFilePump { pub fn resume_key(&self, key: u64) -> Option<u64> { Some(key) } }
}
use nt_hosted_runtime::KeptFilePump;
struct Row {
    id: u64,
    flight: Flight, payload: Option<Payload>, plain_pump: Option<KeptFilePump>,
    irp_id: Option<u64>, proof_scope: Option<u64>,
}
"#;

const CASES: &str = r#"
#[test]
fn retained_scsi_child_work_is_not_starved_by_its_own_busy_ingress() {
    // From exact-head KVM 46428498421: instance 14, lane 16:1, IRP 0x40000000005,
    // pump kind 4 (ChildWorkReady), primary wait phase 4/token 145, next Call retained,
    // can resume, no running lane. New SCSI admissions repeatedly returned DEVICE_BUSY.
    let (next_call, can_resume, running_lane) = (1, 1, 0);
    assert_eq!((next_call, can_resume, running_lane), (1, 1, 0));
    let rows = [Row {
        id: 682,
        flight: Flight::PumpSuspended,
        payload: Some(Payload::PumpSuspended(Suspended {
            invocation: Invocation { key: 145 },
            continuation: Continuation { child_ready: true, retryable: false, awaiting_wake: false },
        })),
        plain_pump: Some(KeptFilePump::Suspended(144)),
        irp_id: Some(0x0000_0400_0000_0005), proof_scope: None,
    }];
    for _ingress_busy in 0..3 {
        let selected = select(&rows);
        assert_eq!(selected.len(), 1,
            "the exact retained child owner must become eligible while new ingress is Busy");
        assert_eq!(selected[0].0, 682);
        assert_eq!(selected[0].1, 0x0000_0400_0000_0005);
        assert_eq!(selected[0].2, 145);
        assert_eq!(selected[0].3, Some(144), "collection retains the original caller key");
    }
    let mut held = rows;
    if let Some(Payload::PumpSuspended(pump)) = held[0].payload.as_mut() {
        pump.continuation.awaiting_wake = true;
    }
    assert!(select(&held).is_empty(), "a held physical owner is not runnable yet");
    if let Some(Payload::PumpSuspended(pump)) = held[0].payload.as_mut() {
        pump.continuation.awaiting_wake = false;
    }
    assert_eq!(select(&held).len(), 1, "the same exact child wakes without redispatch");
}
"#;
