//! Which retained registry writes wait for the snapshot reserve. A frame that holds such a write
//! may be the one that keeps the outer owner of a queued sector from running (#494).

const WORK: &str =
    include_str!("../../../components/ntos-executive/src/registry_mutation_work.rs");

fn item<'a>(source: &'a str, marker: &str) -> &'a str {
    let start = source.find(marker).unwrap_or_else(|| panic!("missing {marker}"));
    let end = source[start..].find("\n}\n").expect("unterminated item");
    &source[start..start + end + 3]
}

#[test]
fn only_a_drivers_unadmitted_write_waits_for_the_reserve() {
    let fixture = format!(
        "{MODEL}\n#[derive(Clone, Copy, Debug, Eq, PartialEq)]\n{}{}{}\n{CASES}",
        item(WORK, "enum PersistenceAdmitBoundary {"),
        item(WORK, "impl PersistenceAdmitBoundary {"),
        item(WORK, "pub(crate) fn provider_write_awaits_reserve() -> bool {"),
    );
    let dir = std::env::temp_dir().join(format!("nt-write-awaits-reserve-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    struct Remove(std::path::PathBuf);
    impl Drop for Remove {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    let _remove = Remove(dir.clone());
    let source = dir.join("fixture.rs");
    let binary = dir.join("fixture-tests");
    std::fs::write(&source, fixture).unwrap();
    let built = std::process::Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .args(["--edition=2021", "--test", "-Awarnings"])
        .arg(&source)
        .arg("-o")
        .arg(&binary)
        .output()
        .unwrap();
    assert!(built.status.success(), "{}", String::from_utf8_lossy(&built.stderr));
    let ran = std::process::Command::new(&binary).arg("--test-threads=1").output().unwrap();
    assert!(ran.status.success(), "{}", String::from_utf8_lossy(&ran.stdout));
}

const MODEL: &str = r#"
use std::sync::atomic::{AtomicBool, Ordering};
static ACTIVE: AtomicBool = AtomicBool::new(false);
enum Phase { Admit, Durable }
enum Caller { Hosted(()), Provider(()) }
struct Persistence { last_admit_boundary: PersistenceAdmitBoundary }
struct Work { phase: Phase, caller: Caller, persistence: Persistence }
static mut WORK: [Option<Work>; 2] = [None, None];
"#;

const CASES: &str = r#"
use PersistenceAdmitBoundary as Boundary;
fn with(phase: Phase, caller: Caller, last_admit_boundary: Boundary) -> bool {
    unsafe {
        WORK[1] = Some(Work { phase, caller, persistence: Persistence { last_admit_boundary } });
    }
    provider_write_awaits_reserve()
}
#[test]
fn rows() {
    assert!(!provider_write_awaits_reserve());
    // A sealed batch holds it, a full batch drains first, or a checkpoint or fold has the lease.
    for boundary in [Boundary::BatchHoldsReserve, Boundary::BatchFrameDrain,
        Boundary::NativeRecheckBegin] {
        assert!(with(Phase::Admit, Caller::Provider(()), boundary));
        assert!(!with(Phase::Admit, Caller::Hosted(()), boundary), "a process keeps no loop out");
        assert!(!with(Phase::Durable, Caller::Provider(()), boundary), "admitted since");
    }
    for boundary in [Boundary::Unobserved, Boundary::EnsureMounted, Boundary::BatchReserve,
        Boundary::MountDraining, Boundary::NativeRecheckAwait, Boundary::BatchInstall] {
        assert!(!with(Phase::Admit, Caller::Provider(()), boundary));
    }
    // The table is being worked on.
    ACTIVE.store(true, Ordering::Release);
    assert!(!with(Phase::Admit, Caller::Provider(()), Boundary::BatchHoldsReserve));
}
"#;
