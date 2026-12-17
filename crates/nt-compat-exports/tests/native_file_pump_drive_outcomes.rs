//! A generic Hook File pump the root resumed ends in one of three ways (#382 S3b): it makes
//! progress, its row quarantines it for good, or the root's own records disagree and the loop
//! stops under a named fault. Before S3b each of the last two ended as `Blocked`, which stopped
//! the loop as file-pump-unsettled or start-child-file-blocked even when the row held its pump
//! for good. Compile the production resume, child-step and recorded-redrive bodies against
//! controlled rows and native outcomes.

use std::process::Command;

const OWNERS: &str = include_str!("../../../components/ntos-executive/src/hosted_file_owners.rs");

struct FixtureDirectory(std::path::PathBuf);

impl Drop for FixtureDirectory {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn a_resumed_file_pump_progresses_quarantines_or_names_its_fault() {
    let bodies = OWNERS
        .split_once("\nfn exact_generic_pump(")
        .expect("exact generic File selector")
        .1
        .split_once("\npub(super) unsafe fn redrive_suspended_generic_file_pump(")
        .expect("recorded redrive boundary")
        .0;
    let faults = OWNERS
        .split_once("\n/// A generic File pump's root bookkeeping invariant broke")
        .expect("File pump faults")
        .1
        .split_once("\n/// Capped boot probe for the exact Hook File resume.")
        .expect("File pump fault boundary")
        .0;
    let source = format!(
        "{SUPPORT}\nconst OWNERS_HAVE_ORPHAN_LIST: bool = {};\n/// {faults}\nmod native {{\nuse super::*;\npub(super) fn exact_generic_pump({}\n}}\n\
         use native::*;\n{CASES}",
        OWNERS.contains("ORPHANED_GENERIC_FILE_PUMPS"),
        bodies.replace("\nunsafe fn ", "\npub(super) unsafe fn ")
    );
    let directory = FixtureDirectory(std::env::temp_dir().join(format!(
        "nt-file-pump-drive-{}-{}",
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
        "File pump drive fixture compile:\n{}",
        String::from_utf8_lossy(&compiled.stderr)
    );
    let run = Command::new(&binary)
        .arg("--test-threads=1")
        .output()
        .unwrap();
    assert!(
        run.status.success(),
        "File pump drive regression:\n{}{}",
        String::from_utf8_lossy(&run.stdout),
        String::from_utf8_lossy(&run.stderr)
    );
}

#[test]
fn a_quarantined_file_pump_is_settlement_progress_and_a_fault_stops_by_name() {
    const SERVICE: &str =
        include_str!("../../../components/ntos-executive/src/service_sec_image.rs");
    let settle = SERVICE
        .split_once("unsafe fn settle_one_generic_file_pump_after(")
        .expect("generic File settlement")
        .1
        .split_once("\n}\n")
        .expect("settlement boundary")
        .0;
    assert!(settle.contains("Progress::Quarantined => FilePumpTurn::Progressed"));
    assert!(settle.contains("Progress::Fault(fault) => FilePumpTurn::Fault(fault.into())"));
    const FAULT: &str = include_str!("../../../components/ntos-executive/src/settlement_fault.rs");
    assert!(FAULT.contains("Self::FilePump(fault) => fault.reason()"));
}

const SUPPORT: &str = r#"
use std::cell::RefCell;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct IrpId(u64);
impl IrpId { fn raw(self) -> u64 { self.0 } }
type ExternalFileIrpPumpKey = u64;
mod nt_io_manager { pub type DeviceId = u64; }
mod nt_status {
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct NtStatus(pub i32);
    impl NtStatus {
        pub const UNSUCCESSFUL: Self = Self(0xC000_0001u32 as i32);
        pub const INVALID_HANDLE: Self = Self(0xC000_0008u32 as i32);
    }
}
mod nt_component_suspension {
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub enum KeptDispatchTurn { Resume, AwaitWake, Fence }
    pub const fn kept_dispatch_turn(ready: bool, own: bool) -> KeptDispatchTurn {
        if ready { KeptDispatchTurn::Resume } else if own { KeptDispatchTurn::AwaitWake }
        else { KeptDispatchTurn::Fence }
    }
}
mod service_sec_image {
    #[derive(Debug)]
    pub struct NestedChildStep { pub ran: bool }
    impl NestedChildStep { pub fn ran_child(&self) -> bool { self.ran } }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Flight { Dispatch, PumpSuspended, PumpReturned, Idle, Blocked }
#[derive(Clone, Copy, PartialEq, Eq)]
struct HookPumpIdentity { owner_id: u64, device: u64, initial_key: u64, current_key: u64 }
#[derive(Debug)]
struct Invocation { irp: u64, key: u64 }
impl Invocation {
    fn irp_id(&self) -> IrpId { IrpId(self.irp) }
    fn key(&self) -> u64 { self.key }
}
#[derive(Debug)]
struct Continuation { ready: bool, own_wait: bool, outcome: Option<Outcome> }
#[derive(Debug)]
enum Outcome { Returned, ReturnedRowGone, Yield(u64), Unkeyed, Stop }
#[derive(Debug)]
struct Returned { irp: u64 }
mod hosted_file_dispatch {
    pub enum InvokeResult {
        Returned(super::Returned),
        ChildWorkYield { invocation: super::Invocation, key: u64, continuation: super::Continuation },
        UnkeyedChildWorkYield { invocation: super::Invocation, continuation: super::Continuation },
    }
}
impl Continuation {
    fn retry_without_new_child(&self) -> bool { self.ready }
    fn awaiting_own_wake(&self) -> bool { self.own_wait }
    fn scheduler_yield_pending(&self) -> bool { false }
    fn resume_after_child(mut self, invocation: Invocation)
        -> Result<hosted_file_dispatch::InvokeResult, (Invocation, Continuation)>
    {
        use hosted_file_dispatch::InvokeResult as R;
        log("resume-after-child");
        match self.outcome.take().expect("one native outcome") {
            Outcome::Returned => Ok(R::Returned(Returned { irp: invocation.irp })),
            Outcome::ReturnedRowGone => {
                rows().clear();
                Ok(R::Returned(Returned { irp: invocation.irp }))
            }
            Outcome::Yield(key) => Ok(R::ChildWorkYield { invocation, key, continuation: self }),
            Outcome::Unkeyed => Ok(R::UnkeyedChildWorkYield { invocation, continuation: self }),
            Outcome::Stop => Err((invocation, self)),
        }
    }
}
struct SuspendedFilePumpOwner { invocation: Invocation, continuation: Continuation }
enum Payload {
    PumpSuspended(SuspendedFilePumpOwner),
    Unsuspended(Invocation, Continuation),
}
struct Row {
    id: u64, irp_id: Option<IrpId>, hook_pump: Option<HookPumpIdentity>,
    primary_device: Option<u64>, flight: Flight, hook_pump_claimed: bool,
    recorded_generic_child_ran: Option<bool>, payload: Option<Payload>,
}
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
struct GenericFilePumpSelector {
    row_id: u64, irp_id: IrpId, key: u64, hook_owner_id: u64, device: u64,
}
#[derive(Debug, PartialEq, Eq)]
enum GenericFilePumpDrive {
    NoWork, Returned, Pending, Yielded, AwaitingLocalChild, Retained, SchedulerYielded,
    Quarantined, Fault(FilePumpFault),
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BlockCause { ResumeRefused, Unresumable, Unsuspended }
enum DispatchResult { Outstanding { irp_id: IrpId }, Returned { irp_id: IrpId } }
struct Refusal;

#[derive(Default)]
struct World {
    log: Vec<String>,
    resume_refused: bool,
    quarantine_refuses: bool,
    suspend_refuses: bool,
    record_refuses: bool,
    returned_to: Option<Flight>,
    retained: Vec<String>,
    orphans: Vec<String>,
}
thread_local! {
    static WORLD: RefCell<World> = RefCell::new(World::default());
    static ROWS: RefCell<Vec<Row>> = RefCell::new(Vec::new());
}
fn log(event: impl Into<String>) { WORLD.with(|w| w.borrow_mut().log.push(event.into())); }
fn world<R>(f: impl FnOnce(&mut World) -> R) -> R { WORLD.with(|w| f(&mut w.borrow_mut())) }
fn rows() -> &'static mut Vec<Row> {
    ROWS.with(|rows| unsafe { &mut *rows.as_ptr() })
}
fn find(irp: IrpId) -> Option<u64> {
    rows().iter().find(|row| row.irp_id == Some(irp)).map(|row| row.id)
}
fn row(id: u64) -> &'static mut Row {
    rows().iter_mut().find(|row| row.id == id).expect("exact File row")
}
fn trace_generic_file_resume(_: u64, _: GenericFilePumpSelector) {}
fn trace_file_return_probe(_: u64, _: IrpId) {}
fn newer_pump_fences(_: u64) -> bool { false }
fn resume_dispatch_from_pump(irp: IrpId, key: u64)
    -> Result<(Invocation, Continuation), nt_status::NtStatus>
{
    log(format!("resume-dispatch:{key}"));
    if world(|w| w.resume_refused) { return Err(nt_status::NtStatus::INVALID_HANDLE); }
    let id = find(irp).expect("resumed row");
    row(id).flight = Flight::Dispatch;
    let Some(Payload::PumpSuspended(pump)) = row(id).payload.take() else {
        panic!("resumed a row with no suspended pump");
    };
    Ok((pump.invocation, pump.continuation))
}
fn quarantine_dispatch_pump(irp: IrpId, key: u64, _: nt_status::NtStatus, cause: BlockCause)
    -> Result<(), nt_status::NtStatus>
{
    log(format!("quarantine:{cause:?}"));
    if world(|w| w.quarantine_refuses) { return Err(nt_status::NtStatus::INVALID_HANDLE); }
    let id = find(irp).ok_or(nt_status::NtStatus::INVALID_HANDLE)?;
    row(id).flight = Flight::Blocked;
    Ok(())
}
fn quarantine_unsuspended_pump(
    irp: IrpId, invocation: Invocation, continuation: Continuation, cause: BlockCause,
) -> Result<(), (Invocation, Continuation)> {
    log(format!("quarantine-unsuspended:{cause:?}"));
    let Some(id) = find(irp).filter(|id| row(*id).flight == Flight::Dispatch) else {
        return Err((invocation, continuation));
    };
    row(id).payload = Some(Payload::Unsuspended(invocation, continuation));
    row(id).flight = Flight::Blocked;
    Ok(())
}
fn suspend_dispatch_for_pump(
    irp: IrpId, invocation: Invocation, key: u64, continuation: Continuation, _: Option<()>,
) -> Result<(), (nt_status::NtStatus, Invocation, Continuation)> {
    log(format!("suspend:{key}"));
    if world(|w| w.suspend_refuses) {
        return Err((nt_status::NtStatus::INVALID_HANDLE, invocation, continuation));
    }
    let id = find(irp).expect("suspended row");
    let row = row(id);
    row.flight = Flight::PumpSuspended;
    row.payload = Some(Payload::PumpSuspended(SuspendedFilePumpOwner {
        invocation: Invocation { key, ..invocation }, continuation,
    }));
    if let Some(identity) = row.hook_pump.as_mut() { identity.current_key = key; }
    Ok(())
}
fn settle_returned_dispatch(id: u64, irp: IrpId, _: Returned, _: Option<()>) -> Result<DispatchResult, Refusal> {
    log("settle-returned");
    match world(|w| w.returned_to) {
        Some(flight) => { row(id).flight = flight; Ok(DispatchResult::Outstanding { irp_id: irp }) }
        None => Err(Refusal),
    }
}
fn record_suspended_pump_child_step(
    _: IrpId, _: u64, step: service_sec_image::NestedChildStep,
) -> Result<(), service_sec_image::NestedChildStep> {
    if world(|w| w.record_refuses) { Err(step) } else { log("recorded"); Ok(()) }
}
fn retain_orphan<T>(value: T) {
    world(|w| w.retained.push(std::any::type_name::<T>().to_string()));
    std::mem::forget(value);
}
type ExternalFileIrpInvocation = Invocation;
type FileDispatchContinuation = Continuation;
use std::sync::atomic::{AtomicU64, Ordering};
fn print_str(text: &[u8]) {
    let text = String::from_utf8_lossy(text).into_owned();
    if let Some(reason) = text.strip_prefix("file-pump-") { log(format!("fault:{reason}")); }
}
fn print_u64(_: u64) {}
fn print_hex_u64(_: u64) {}
mod hosted_input_hook_live {
    pub fn with_suspended_hook_alias<R>(
        _: super::IrpId, _: u64, _: u64, _: u64, f: impl FnOnce() -> R,
    ) -> Result<R, ()> { Ok(f()) }
}
"#;

const CASES: &str = r#"
const ROW: u64 = 27;
const IRP: IrpId = IrpId(0x1027);
const KEY: u64 = 41;

fn selector() -> GenericFilePumpSelector {
    GenericFilePumpSelector { row_id: ROW, irp_id: IRP, key: KEY, hook_owner_id: 227, device: 327 }
}
fn reset(outcome: Outcome, ready: bool, own_wait: bool) {
    world(|w| *w = World::default());
    *rows() = vec![Row {
        id: ROW, irp_id: Some(IRP),
        hook_pump: Some(HookPumpIdentity {
            owner_id: 227, device: 327, initial_key: KEY, current_key: KEY,
        }),
        primary_device: Some(327), flight: Flight::PumpSuspended, hook_pump_claimed: true,
        recorded_generic_child_ran: Some(true),
        payload: Some(Payload::PumpSuspended(SuspendedFilePumpOwner {
            invocation: Invocation { irp: IRP.0, key: KEY },
            continuation: Continuation { ready, own_wait, outcome: Some(outcome) },
        })),
    }];
}
fn flight() -> Flight { row(ROW).flight }
fn faults() -> Vec<String> {
    world(|w| w.log.iter().filter(|e| e.starts_with("fault:")).cloned().collect())
}
fn no_orphan_list() {
    assert!(!OWNERS_HAVE_ORPHAN_LIST, "no File orphan is parked in a hidden list");
}

#[test]
fn a_refused_resume_quarantines_its_row_as_progress() {
    reset(Outcome::Stop, false, false);
    world(|w| w.resume_refused = true);
    assert_eq!(unsafe { resume_generic_file_pump(selector()) }, GenericFilePumpDrive::Quarantined);
    assert_eq!(flight(), Flight::Blocked);
    assert!(faults().is_empty());
}

#[test]
fn a_row_that_refuses_to_quarantine_its_pump_is_a_named_fault() {
    reset(Outcome::Stop, false, false);
    world(|w| { w.resume_refused = true; w.quarantine_refuses = true; });
    assert_eq!(unsafe { resume_generic_file_pump(selector()) },
        GenericFilePumpDrive::Fault(FilePumpFault::QuarantineRefused));
    assert_eq!(faults(), ["fault:quarantine-refused"]);
}

#[test]
fn an_unresumable_stop_quarantines_its_row_as_progress() {
    reset(Outcome::Stop, false, false);
    assert_eq!(unsafe { resume_generic_file_pump(selector()) }, GenericFilePumpDrive::Quarantined);
    assert!(world(|w| w.log.contains(&"quarantine:Unresumable".to_string())));
    assert_eq!(flight(), Flight::Blocked);
}

#[test]
fn a_live_stop_is_still_retained() {
    reset(Outcome::Stop, false, true);
    assert_eq!(unsafe { resume_generic_file_pump(selector()) }, GenericFilePumpDrive::Retained);
    assert_eq!(flight(), Flight::PumpSuspended);
}

#[test]
fn a_return_its_row_blocks_on_is_quarantined() {
    reset(Outcome::Returned, false, false);
    world(|w| w.returned_to = Some(Flight::Blocked));
    assert_eq!(unsafe { resume_generic_file_pump(selector()) }, GenericFilePumpDrive::Quarantined);
}

#[test]
fn a_return_its_row_cannot_hold_is_a_named_fault() {
    reset(Outcome::Returned, false, false);
    assert_eq!(unsafe { resume_generic_file_pump(selector()) },
        GenericFilePumpDrive::Fault(FilePumpFault::ReturnUnheld));
}

#[test]
fn a_return_and_a_pending_return_still_progress() {
    for (to, drive) in [(Flight::PumpReturned, GenericFilePumpDrive::Returned),
        (Flight::Idle, GenericFilePumpDrive::Pending)]
    {
        reset(Outcome::Returned, false, false);
        world(|w| w.returned_to = Some(to));
        assert_eq!(unsafe { resume_generic_file_pump(selector()) }, drive);
    }
}

#[test]
fn a_selector_that_no_longer_matches_its_row_is_a_named_fault() {
    reset(Outcome::Stop, false, false);
    row(ROW).hook_pump_claimed = false;
    assert_eq!(unsafe { resume_generic_file_pump(selector()) },
        GenericFilePumpDrive::Fault(FilePumpFault::SelectorDrift));
    assert!(!world(|w| w.log.iter().any(|e| e.starts_with("resume-dispatch"))),
        "a drifted selector never moves the pump");
}

fn shown(drive: GenericFilePumpDrive) -> String { format!("{drive:?}") }
fn retained() -> Vec<String> { world(|w| w.retained.clone()) }
fn step(ran: bool) -> service_sec_image::NestedChildStep { service_sec_image::NestedChildStep { ran } }

#[test]
fn an_unkeyed_yield_is_quarantined_in_its_own_row() {
    reset(Outcome::Unkeyed, false, false);
    assert_eq!(shown(unsafe { resume_generic_file_pump(selector()) }), "Quarantined");
    assert_eq!(flight(), Flight::Blocked);
    assert!(matches!(row(ROW).payload, Some(Payload::Unsuspended(..))),
        "the row keeps the pump it could not suspend");
    no_orphan_list();
}

#[test]
fn a_pump_its_row_refuses_to_suspend_is_quarantined_in_that_row() {
    reset(Outcome::Yield(42), false, false);
    world(|w| w.suspend_refuses = true);
    assert_eq!(shown(unsafe { resume_generic_file_pump(selector()) }), "Quarantined");
    assert!(world(|w| w.log.contains(&"quarantine-unsuspended:Unsuspended".to_string())));
    assert!(matches!(row(ROW).payload, Some(Payload::Unsuspended(..))));
    no_orphan_list();
}

#[test]
fn a_return_whose_row_is_gone_is_an_orphan_stop() {
    reset(Outcome::ReturnedRowGone, false, false);
    assert_eq!(shown(unsafe { resume_generic_file_pump(selector()) }), "Fault(Orphaned(Return))");
    assert_eq!(retained().len(), 1, "the return is kept for good, never dropped");
    assert_eq!(faults(), ["fault:orphaned"]);
    no_orphan_list();
}

#[test]
fn a_child_step_its_row_refuses_is_an_orphan_stop() {
    reset(Outcome::Stop, false, false);
    row(ROW).recorded_generic_child_ran = None;
    world(|w| w.record_refuses = true);
    assert_eq!(shown(record_suspended_generic_file_pump_child_step(selector(), step(true))),
        "Fault(Orphaned(ChildStep))");
    assert_eq!(row(ROW).recorded_generic_child_ran, None, "no receipt is half-recorded");
    assert_eq!(retained().len(), 1, "the one-use child observation is kept for good");
    no_orphan_list();
}

#[test]
fn a_child_step_for_a_drifted_selector_is_an_orphan_stop() {
    reset(Outcome::Stop, false, false);
    row(ROW).hook_pump_claimed = false;
    assert_eq!(shown(record_suspended_generic_file_pump_child_step(selector(), step(false))),
        "Fault(Orphaned(ChildStep))");
    assert_eq!(retained().len(), 1);
    no_orphan_list();
}

#[test]
fn a_child_step_its_row_accepts_is_sealed_in_the_row() {
    reset(Outcome::Stop, false, false);
    row(ROW).recorded_generic_child_ran = None;
    assert_eq!(shown(record_suspended_generic_file_pump_child_step(selector(), step(true))),
        "Retained");
    assert_eq!(row(ROW).recorded_generic_child_ran, Some(true));
    assert!(retained().is_empty());
    no_orphan_list();
}
"#;
