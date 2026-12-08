//! A Hook File row the root can never drive again is blocked for good: its pump, IRP and Reply
//! stay in the row and nothing completes synthetically (#382 S3b). Such a row must still fence
//! every older row it is nested above, but it must not own the root: counted as unsettled, it
//! would park the root on it forever. Compile the production row predicates against controlled
//! rows.

use std::process::Command;

const OWNERS: &str = include_str!("../../../components/ntos-executive/src/hosted_file_owners.rs");

struct FixtureDirectory(std::path::PathBuf);

impl Drop for FixtureDirectory {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn between(start: &str, end: &str) -> &'static str {
    let tail = OWNERS
        .split_once(start)
        .unwrap_or_else(|| panic!("missing {start}"))
        .1;
    tail.split_once(end)
        .unwrap_or_else(|| panic!("missing {end}"))
        .0
}

fn run_fixture(name: &str, source: String) {
    let directory = FixtureDirectory(std::env::temp_dir().join(format!(
        "nt-{name}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos(),
    )));
    std::fs::create_dir(&directory.0).unwrap();
    let input = directory.0.join("fixture.rs");
    let binary = directory.0.join("fixture-tests");
    std::fs::write(&input, source).unwrap();
    let compiled = Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .args(["--edition=2021", "--test", "-Awarnings"])
        .arg(&input)
        .arg("-o")
        .arg(&binary)
        .output()
        .unwrap();
    assert!(
        compiled.status.success(),
        "{name} fixture compile:\n{}",
        String::from_utf8_lossy(&compiled.stderr)
    );
    let run = Command::new(&binary)
        .arg("--test-threads=1")
        .output()
        .unwrap();
    assert!(
        run.status.success(),
        "{name} regression:\n{}{}",
        String::from_utf8_lossy(&run.stdout),
        String::from_utf8_lossy(&run.stderr)
    );
}

#[test]
fn a_blocked_hook_file_row_fences_older_rows_but_does_not_own_the_root() {
    let predicates = between(
        "\nfn pump_occupies(",
        "\n/// Claim the most recently created ready File child.",
    )
    .replace("\nfn ", "\npub(super) fn ");
    run_fixture(
        "file-pump-quarantine",
        format!(
            "{ROWS}\nmod native {{\nuse super::*;\npub(super) fn pump_occupies({predicates}\n}}\n\
             use native::*;\n{ROW_CASES}"
        ),
    );
}

#[test]
fn a_queued_callback_waits_below_every_occupied_file_row_quarantined_or_not() {
    const QUEUE: &str =
        include_str!("../../../components/ntos-executive/src/hosted_work_queue_owner.rs");
    let resume = QUEUE
        .split_once("pub(crate) unsafe fn resume_queued_callback_after_file_settlement(")
        .expect("queued callback resume")
        .1
        .split_once("QueuedCallbackProgress::InnerFilePending")
        .expect("inner File fence")
        .0;
    assert!(
        resume.contains("generic_file_pump_fences_after(floor)")
            && !resume.contains("generic_file_pump_unsettled_after"),
        "the callback's nesting fence must count a quarantined File row above its floor"
    );
}

const ROWS: &str = r#"
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Flight { Dispatch, PumpSuspended, PumpReturned, Idle, Blocked }
struct Row { id: u64, hook_pump: Option<u64>, flight: Flight }
static mut ROWS: Vec<Row> = Vec::new();
fn rows() -> &'static mut Vec<Row> { unsafe { &mut *std::ptr::addr_of_mut!(ROWS) } }
fn hook(id: u64, flight: Flight) -> Row { Row { id, hook_pump: Some(id + 100), flight } }
fn reset(next: Vec<Row>) {
    *rows() = next;
}
"#;

const ROW_CASES: &str = r#"
/// With no row Blocked, every S3b predicate equals the one it replaced: any Hook row above the
/// floor in PumpSuspended or PumpReturned. This covers every stack of up to four rows, and
/// every floor. A healthy boot schedules the File stack exactly as before (#382 S3b).
#[test]
fn without_a_blocked_row_every_predicate_matches_the_one_it_replaced() {
    let flights = [Flight::Dispatch, Flight::PumpSuspended, Flight::PumpReturned, Flight::Idle];
    // Per row: a hook_pump or none, and each non-Blocked flight.
    let choices = 2 * flights.len();
    for count in 0..=4u32 {
        for mut code in 0..choices.pow(count) {
            let mut next = Vec::new();
            for id in 1..=u64::from(count) {
                let choice = code % choices;
                code /= choices;
                next.push(Row {
                    id,
                    hook_pump: (choice % 2 == 0).then_some(id + 100),
                    flight: flights[choice / 2],
                });
            }
            reset(next);
            for floor in 0..=5 {
                let replaced = rows().iter().any(|owner| owner.id > floor
                    && owner.hook_pump.is_some()
                    && matches!(owner.flight, Flight::PumpSuspended | Flight::PumpReturned));
                assert_eq!(generic_file_pump_unsettled_after(floor), replaced);
                assert_eq!(generic_file_pump_fences_after(floor), replaced);
                assert!(!generic_file_pump_quarantined_after(floor));
                for owner in rows().iter() {
                    assert_eq!(newer_pump_fences(owner.id), rows().iter().any(|inner|
                        inner.id > owner.id && inner.hook_pump.is_some()
                        && matches!(inner.flight, Flight::PumpSuspended | Flight::PumpReturned)));
                }
            }
        }
    }
}

#[test]
fn a_lone_blocked_row_leaves_the_root_settled() {
    reset(vec![hook(27, Flight::Blocked)]);
    assert!(!generic_file_pump_unsettled_after(0),
        "a quarantined row the root can never drive must not park the root on it");
}

#[test]
fn a_blocked_row_still_fences_the_older_row_it_is_nested_above() {
    reset(vec![hook(27, Flight::PumpSuspended), hook(28, Flight::Blocked)]);
    assert!(newer_pump_fences(27), "the older parent must not resume past its blocked child");
    assert!(!newer_pump_fences(28));
    assert!(!generic_file_pump_unsettled_after(0),
        "a parent waiting on a child that can never finish holds only its own lane");
    assert!(!generic_file_pump_unsettled_after(27),
        "above the parent only the quarantined row remains");
}

#[test]
fn an_unrelated_live_row_still_owns_the_root_while_the_parent_waits() {
    reset(vec![hook(27, Flight::PumpSuspended), hook(28, Flight::Blocked),
        hook(29, Flight::PumpSuspended)]);
    assert!(generic_file_pump_unsettled_after(0), "the live row above the quarantine is driven");
    assert!(generic_file_pump_unsettled_after(28));
    rows()[2].flight = Flight::Idle;
    assert!(!generic_file_pump_unsettled_after(0),
        "once it settles, only the waiting parent and its quarantined child remain");
}

#[test]
fn every_row_below_a_quarantined_row_waits_on_it() {
    reset(vec![hook(26, Flight::PumpReturned), hook(27, Flight::PumpSuspended),
        hook(28, Flight::Blocked)]);
    assert!(!generic_file_pump_unsettled_after(0));
    reset(vec![hook(27, Flight::PumpSuspended), hook(28, Flight::PumpSuspended)]);
    assert!(generic_file_pump_unsettled_after(0), "with no quarantine the stack owns the root");
}

#[test]
fn a_blocked_row_fences_a_queued_callback_floor_below_it() {
    reset(vec![hook(28, Flight::Blocked)]);
    assert!(generic_file_pump_fences_after(27),
        "a callback older than the quarantined row stays nested below it");
    assert!(!generic_file_pump_fences_after(28));
}

#[test]
fn live_pump_rows_still_own_the_root() {
    for flight in [Flight::PumpSuspended, Flight::PumpReturned] {
        reset(vec![hook(27, flight)]);
        assert!(generic_file_pump_unsettled_after(0), "{flight:?}");
        assert!(!generic_file_pump_unsettled_after(27), "{flight:?}");
    }
}

#[test]
fn rows_outside_the_pump_stack_neither_fence_nor_own_the_root() {
    reset(vec![hook(27, Flight::Dispatch), hook(28, Flight::Idle),
        Row { id: 29, hook_pump: None, flight: Flight::Blocked }]);
    assert!(!newer_pump_fences(0));
    assert!(!generic_file_pump_unsettled_after(0));
}
"#;

#[test]
fn every_file_row_block_names_its_cause_and_advances_the_wake_epoch() {
    let assignments: Vec<usize> = OWNERS
        .match_indices("flight = Flight::Blocked")
        .map(|(at, _)| at)
        .collect();
    assert_eq!(
        assignments.len(),
        1,
        "a row may block only through block_row, which emits its receipt and wakes parked turns"
    );
    let block_row = OWNERS
        .split_once("\nfn block_row(")
        .expect("the one File row block transition")
        .1
        .split_once("\n}\n")
        .expect("block_row boundary")
        .0;
    assert!(block_row.contains("flight = Flight::Blocked"));
    assert!(block_row.contains("FILE_ROWS_BLOCKED.fetch_add(1"));
    assert!(block_row.contains("trace_file_row_blocked(") && block_row.contains("cause"));
    const PARKED: &str =
        include_str!("../../../components/ntos-executive/src/executor/parked_turns.rs");
    let epochs = PARKED
        .split_once("unsafe fn wake_epochs()")
        .expect("parked turn wake epochs")
        .1
        .split_once("\n}\n")
        .expect("wake epochs boundary")
        .0;
    assert!(
        epochs.contains("file_blocked: crate::driver_launch::file_row_block_epoch()"),
        "a parked turn must wake when a File row blocks and stops owning the root"
    );
}

#[test]
fn no_file_pump_orphan_list_exists() {
    assert!(
        !OWNERS.contains("ORPHANED_GENERIC_FILE_PUMPS") && !OWNERS.contains("generic_orphan"),
        "a File pump orphan is a named stop, never a hidden list the root waits on"
    );
    assert!(
        !OWNERS.contains("core::mem::forget("),
        "only the shared retain_orphan forgets a value"
    );
}

#[test]
fn a_row_left_waiting_on_a_quarantined_row_leaves_a_receipt() {
    let block_row = OWNERS
        .split_once("\nfn block_row(")
        .expect("block_row")
        .1
        .split_once("\n}\n")
        .expect("block_row boundary")
        .0;
    assert!(block_row.contains("trace_rows_waiting_on_quarantined(id)"));
    let suspend = OWNERS
        .split_once("pub(super) fn suspend_dispatch_for_pump(")
        .expect("pump suspension")
        .1
        .split_once("\n}\n")
        .expect("suspension boundary")
        .0;
    assert!(
        suspend.contains("trace_row_waits_on_quarantined(id, below)"),
        "a row that suspends below a quarantined row names what it waits on"
    );
    assert!(OWNERS.contains("print_str(b\"[file-row-waits-on-quarantined] row=\");"));
}
