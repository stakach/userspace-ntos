//! A resumed plain (non-Hook) File pump never drops what it owns (#723). A manager return with
//! no row, an orphaned pump's invocation and continuation, and a refusal record are each kept,
//! and a return no row can hold stops the loop by name, as S3b made the Hook side do. Compile
//! the production plain-drive settlement against drop-counting owners.

use std::process::Command;

const OWNERS: &str = include_str!("../../../components/ntos-executive/src/hosted_file_owners.rs");
const SERVICE: &str = include_str!("../../../components/ntos-executive/src/service_sec_image.rs");

struct FixtureDirectory(std::path::PathBuf);

impl Drop for FixtureDirectory {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn between<'a>(text: &'a str, start: &str, end: &str) -> &'a str {
    let tail = text.split_once(start).unwrap_or_else(|| panic!("missing {start}")).1;
    tail.split_once(end).unwrap_or_else(|| panic!("missing {end}")).0
}

#[test]
fn a_resumed_plain_pump_keeps_every_owned_value() {
    let drive = between(OWNERS, "\npub(super) enum PortConnectPumpDrive {", "\n}\n");
    let faults = between(
        OWNERS,
        "\n/// A generic File pump's root bookkeeping invariant broke",
        "\n/// Bounded receipt of a File pump fault",
    );
    let orphan = between(OWNERS, "\nfn orphan_plain_pump(", "\nfn trace_plain_pump(");
    let settle = between(
        OWNERS,
        "\n/// Settle one resumed plain pump's drive.",
        "\npub(super) fn dispatch_port_connect(",
    );
    let mut support = String::from(SUPPORT);
    if OWNERS.contains("static mut ORPHANED_PLAIN_PUMPS") {
        support.push_str(
            "static mut ORPHANED_PLAIN_PUMPS: Vec<(ExternalFileIrpInvocation, \
             FileDispatchContinuation)> = Vec::new();\n",
        );
    }
    if !OWNERS.contains("fn plain_pump_fault(") {
        support.push_str("fn plain_pump_fault() -> Option<FilePumpFault> { None }\n");
    }
    let settle = settle.replace("pub(super) ", "pub ");
    let source = format!(
        "{support}\npub enum PortConnectPumpDrive {{{drive}\n}}\n/// {faults}\n\
         fn orphan_plain_pump({orphan}\n/// {settle}\n{CASES}"
    );
    let directory = FixtureDirectory(std::env::temp_dir().join(format!(
        "nt-plain-pump-retention-{}-{}",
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
        "plain pump fixture compile:\n{}",
        String::from_utf8_lossy(&compiled.stderr)
    );
    let run = Command::new(&binary).arg("--test-threads=1").output().unwrap();
    assert!(
        run.status.success(),
        "plain pump retention regression:\n{}{}",
        String::from_utf8_lossy(&run.stdout),
        String::from_utf8_lossy(&run.stderr)
    );
}

/// A refusal record's storage is reserved before the resume can produce one, so recording it
/// never fails; a latched plain fault refuses every later redrive and stops the root's File
/// settlement under its name.
#[test]
fn a_plain_refusal_is_reserved_first_and_a_plain_fault_stops_the_loop() {
    let redrive = between(
        OWNERS,
        "\npub(super) unsafe fn redrive_plain_suspended_pumps() -> usize {",
        "\n/// Settle one resumed plain pump's drive.",
    );
    let reserve = redrive
        .find("PLAIN_REFUSALS")
        .expect("the refusal record is reserved in the redrive loop");
    let resume = redrive
        .find("resume_suspended_port_connect_pump(")
        .expect("the resume");
    assert!(reserve < resume, "the refusal record is reserved before the resume");
    let guard = redrive
        .find("plain_pump_fault().is_some()")
        .expect("a latched plain fault refuses the redrive");
    assert!(guard < resume);
    let settle = between(OWNERS, "\n/// Settle one resumed plain pump's drive.", "\npub(super) fn dispatch_port_connect(");
    assert!(
        !settle.contains("try_reserve"),
        "settling a drive never allocates, so it can never drop what it holds"
    );
    let file = between(
        SERVICE,
        "unsafe fn settle_one_generic_file_pump(",
        "\nunsafe fn pending_driver_start_redrive_all",
    );
    let latched = file
        .find("plain_file_pump_fault()")
        .expect("the File settlement stops on a latched plain fault");
    assert!(latched < file.find("if crate::driver_launch::returned_hook_pump_ready()").unwrap());
}

const SUPPORT: &str = r#"
use std::cell::RefCell;
use std::sync::atomic::{AtomicU64, Ordering};

mod nt_status {
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct NtStatus(pub u32);
    impl NtStatus {
        pub const INVALID_PARAMETER: Self = Self(0xc000000d);
        pub const UNSUCCESSFUL: Self = Self(0xc0000001);
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IrpId(u64);
impl IrpId { fn raw(self) -> u64 { self.0 } }
type ExternalFileIrpPumpKey = u64;

#[derive(Default)]
struct World { dropped: Vec<&'static str>, retained: usize, log: Vec<String>, blocked: Vec<u64> }
thread_local! { static WORLD: RefCell<World> = RefCell::new(World::default()); }
fn world<R>(f: impl FnOnce(&mut World) -> R) -> R { WORLD.with(|w| f(&mut w.borrow_mut())) }

pub struct ExternalFileIrpInvocation;
pub struct FileDispatchContinuation;
pub struct ExternalFileIrpReturn;
impl Drop for ExternalFileIrpInvocation { fn drop(&mut self) { world(|w| w.dropped.push("invocation")); } }
impl Drop for FileDispatchContinuation { fn drop(&mut self) { world(|w| w.dropped.push("continuation")); } }
impl Drop for ExternalFileIrpReturn { fn drop(&mut self) { world(|w| w.dropped.push("return")); } }

pub enum DispatchResult { Outstanding { irp_id: IrpId } }

pub enum PortConnectDispatchFailure {
    Status(nt_status::NtStatus),
    UnownedYield {
        status: nt_status::NtStatus,
        invocation: ExternalFileIrpInvocation,
        continuation: FileDispatchContinuation,
    },
}

#[derive(Clone, Copy)]
enum BlockCause { PlainPumpOrphaned }
const ROW: u64 = 7;
fn find(irp: IrpId) -> Option<u64> { (irp.0 == 0x40).then_some(ROW) }
fn block_row(id: u64, _: nt_status::NtStatus, _: BlockCause) { world(|w| w.blocked.push(id)); }

fn retain_orphan<T>(value: T) {
    world(|w| w.retained += 1);
    core::mem::forget(value);
}

static mut PLAIN_REFUSALS: Vec<(IrpId, Option<ExternalFileIrpPumpKey>, nt_status::NtStatus)> = Vec::new();

fn print_str(text: &[u8]) { world(|w| w.log.push(String::from_utf8_lossy(text).into_owned())); }
fn print_u64(_: u64) {}
fn print_hex_u64(_: u64) {}

fn trace_plain_pump(stage: &[u8], _: IrpId) {
    world(|w| w.log.push(format!("plain:{}", String::from_utf8_lossy(stage))));
}
"#;

const CASES: &str = r#"
fn reset() {
    world(|w| *w = World::default());
    unsafe { (*core::ptr::addr_of_mut!(PLAIN_REFUSALS)).clear(); }
}
fn dropped() -> Vec<&'static str> { world(|w| w.dropped.clone()) }
fn retained() -> usize { world(|w| w.retained) }

#[test]
fn an_unowned_return_is_kept_and_stops_the_loop_by_name() {
    reset();
    let progressed = settle_plain_drive(IrpId(0x41), Some(17),
        PortConnectPumpDrive::UnownedReturned(ExternalFileIrpReturn));
    assert!(dropped().is_empty(), "the manager's return and its buffers are never dropped: {:?}",
        dropped());
    assert_eq!(retained(), 1, "a return with no row is kept for good");
    assert_eq!(plain_pump_fault(), Some(FilePumpFault::Orphaned(FileOrphanStage::Return)),
        "a return no row can hold is the root's broken invariant, a named stop");
    assert!(!progressed);
}

#[test]
fn an_orphaned_pump_keeps_both_owners_without_allocating() {
    reset();
    let settled = settle_plain_drive(IrpId(0x40), Some(18), PortConnectPumpDrive::UnownedYield(
        PortConnectDispatchFailure::UnownedYield {
            status: nt_status::NtStatus::INVALID_PARAMETER,
            invocation: ExternalFileIrpInvocation,
            continuation: FileDispatchContinuation,
        }));
    assert!(!settled);
    assert!(dropped().is_empty(), "the pump and its Reply are never dropped: {:?}", dropped());
    assert_eq!(retained(), 1,
        "both owners are kept through retain_orphan, which cannot fail to store them");
    assert_eq!(world(|w| w.blocked.clone()), vec![ROW], "the row is fenced");
}

#[test]
fn a_refusal_is_recorded_for_its_caller() {
    reset();
    unsafe { (*core::ptr::addr_of_mut!(PLAIN_REFUSALS)).reserve(1); }
    assert!(settle_plain_drive(IrpId(0x40), Some(19),
        PortConnectPumpDrive::Rejected(nt_status::NtStatus::UNSUCCESSFUL)));
    let refusals = unsafe { &*core::ptr::addr_of!(PLAIN_REFUSALS) };
    assert_eq!(refusals.as_slice(), &[(IrpId(0x40), Some(19), nt_status::NtStatus::UNSUCCESSFUL)]);
}
"#;
