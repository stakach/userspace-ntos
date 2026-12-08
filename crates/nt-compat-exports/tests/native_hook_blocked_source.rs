//! A Hook source whose File pump row blocked holds that row's quarantined pump (#382 S3b). No
//! redrive can advance it, so it must not report a returned pump ready: the root's File
//! settlement would return Retained for it forever and park on it with nothing to wake it.
//! Compile the production Hook readiness predicate against controlled sources.

use std::process::Command;

const HOOK: &str = include_str!("../../../components/ntos-executive/src/hosted_input_hook_live.rs");

struct FixtureDirectory(std::path::PathBuf);

impl Drop for FixtureDirectory {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn a_blocked_hook_pump_is_not_a_returned_pump_the_root_can_redrive() {
    let predicates = HOOK
        .split_once("\nfn returned_hook_state(")
        .expect("Hook pump state")
        .1
        .split_once("\n/// Advance only entered Hook work")
        .expect("Hook readiness boundary")
        .0;
    let source = format!(
        "{SUPPORT}\nmod native {{\nuse super::*;\npub(super) fn returned_hook_state({}\n}}\n\
         use native::*;\n{CASES}",
        predicates.replace("\nfn ", "\npub(super) fn ")
    );
    let directory = FixtureDirectory(std::env::temp_dir().join(format!(
        "nt-hook-blocked-source-{}-{}",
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
        "Hook readiness fixture compile:\n{}",
        String::from_utf8_lossy(&compiled.stderr)
    );
    let run = Command::new(&binary)
        .arg("--test-threads=1")
        .output()
        .unwrap();
    assert!(
        run.status.success(),
        "Hook readiness regression:\n{}{}",
        String::from_utf8_lossy(&run.stdout),
        String::from_utf8_lossy(&run.stderr)
    );
}

const SUPPORT: &str = r#"
use std::cell::RefCell;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IrpId(pub u64);
type ExternalFileIrpPumpKey = u64;
mod nt_io_manager { pub type DeviceId = u64; }
mod nt_status {
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct NtStatus(pub i32);
    impl NtStatus { pub const INVALID_HANDLE: Self = Self(0xC000_0008u32 as i32); }
}
fn print_str(_: &[u8]) {}
fn print_u64(_: u64) {}
fn print_hex64(_: u64) {}
pub mod hosted_file_owners {
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum HookPumpState { Suspended, Returned, Pending, Blocked }
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum FilePumpFault { HookRowLost }
    impl FilePumpFault {
        pub const fn reason(self) -> &'static [u8] { b"hook-pump-row-lost" }
    }
    pub fn hook_pump_state(_: super::IrpId, _: u64, _: u64, _: u64)
        -> Result<HookPumpState, super::nt_status::NtStatus>
    {
        super::STATE.with(|state| *state.borrow())
    }
}
thread_local! {
    static STATE: RefCell<Result<hosted_file_owners::HookPumpState, nt_status::NtStatus>> =
        RefCell::new(Ok(hosted_file_owners::HookPumpState::Suspended));
}
pub struct Device(pub u64);
impl Device { pub fn device_id(&self) -> u64 { self.0 } }
pub struct Registration(pub u64);
impl Registration { pub fn device_id(&self) -> u64 { self.0 } }
pub struct Source(pub u64);
impl Source { pub fn class_target_registration(&self) -> Registration { Registration(self.0) } }
pub struct ClassSource {
    pub file_owner_row_id: Option<u64>, pub unowned_yield: Option<()>,
    pub pump_return_consumed: bool, pub published: bool,
    pub pending: Option<IrpId>, pub pump_key: Option<u64>, pub owner_id: u64,
    pub port_device: Device, pub quarantine: Option<()>, pub irp: u64,
}
pub struct PortSource {
    pub file_owner_row_id: Option<u64>, pub unowned_yield: Option<()>,
    pub pump_return_consumed: bool, pub published: bool,
    pub pending: Option<IrpId>, pub pump_key: Option<u64>, pub owner_id: u64,
    pub source: Source, pub quarantine: Option<()>, pub irp: u64,
}
static mut CLASS: Vec<Box<ClassSource>> = Vec::new();
static mut PORT: Vec<Box<PortSource>> = Vec::new();
pub fn class_sources() -> &'static mut Vec<Box<ClassSource>> {
    unsafe { &mut *std::ptr::addr_of_mut!(CLASS) }
}
pub fn port_sources() -> &'static mut Vec<Box<PortSource>> {
    unsafe { &mut *std::ptr::addr_of_mut!(PORT) }
}
"#;

const CASES: &str = r#"
use hosted_file_owners::HookPumpState;

fn class(row: u64) -> Box<ClassSource> {
    Box::new(ClassSource {
        file_owner_row_id: Some(row), unowned_yield: None, pump_return_consumed: false,
        published: false, pending: Some(IrpId(0x1000 + row)), pump_key: Some(41),
        owner_id: 200 + row, port_device: Device(300 + row), quarantine: None, irp: 0x40 + row,
    })
}
fn port(row: u64) -> Box<PortSource> {
    Box::new(PortSource {
        file_owner_row_id: Some(row), unowned_yield: None, pump_return_consumed: false,
        published: false, pending: Some(IrpId(0x1000 + row)), pump_key: Some(41),
        owner_id: 200 + row, source: Source(300 + row), quarantine: None, irp: 0x40 + row,
    })
}
fn with_state(state: Result<HookPumpState, nt_status::NtStatus>) {
    STATE.with(|cell| *cell.borrow_mut() = state);
}

#[test]
fn a_blocked_class_or_port_hook_pump_is_not_ready() {
    with_state(Ok(HookPumpState::Blocked));
    *class_sources() = vec![class(27)];
    port_sources().clear();
    assert!(!returned_hook_pump_ready_after(0), "the class source's quarantined pump");
    class_sources().clear();
    *port_sources() = vec![port(27)];
    assert!(!returned_hook_pump_ready_after(0), "the port source's quarantined pump");
}

#[test]
fn a_returned_hook_pump_is_still_ready_above_its_floor_only() {
    with_state(Ok(HookPumpState::Returned));
    *class_sources() = vec![class(27)];
    port_sources().clear();
    assert!(returned_hook_pump_ready_after(0));
    assert!(returned_hook_pump_ready_after(26));
    assert!(!returned_hook_pump_ready_after(27));
}

#[test]
fn suspended_and_pending_hook_pumps_are_not_ready() {
    for state in [HookPumpState::Suspended, HookPumpState::Pending] {
        with_state(Ok(state));
        *class_sources() = vec![class(27)];
        *port_sources() = vec![port(28)];
        assert!(!returned_hook_pump_ready_after(0), "{state:?}");
    }
}

#[test]
fn a_consumed_unpublished_terminal_is_still_ready() {
    with_state(Ok(HookPumpState::Blocked));
    let mut source = class(27);
    source.pump_return_consumed = true;
    *class_sources() = vec![source];
    port_sources().clear();
    assert!(returned_hook_pump_ready_after(0));
}

#[test]
fn a_lost_hook_pump_row_is_not_a_ready_pump_the_root_waits_on() {
    with_state(Err(nt_status::NtStatus::INVALID_HANDLE));
    *class_sources() = vec![class(27)];
    port_sources().clear();
    assert!(!returned_hook_pump_ready_after(0),
        "a lost row is the root's broken invariant, a named stop, never a ready pump (#382 S3c)");
}

#[test]
fn a_lost_unconsumed_hook_pump_row_is_a_named_stop_above_its_floor_only() {
    with_state(Err(nt_status::NtStatus::INVALID_HANDLE));
    *class_sources() = vec![class(27)];
    port_sources().clear();
    assert_eq!(lost_hook_pump_after(0), Some(hosted_file_owners::FilePumpFault::HookRowLost));
    assert_eq!(lost_hook_pump_after(27), None, "below the floor it belongs to an older parent");
    class_sources().clear();
    *port_sources() = vec![port(28)];
    assert_eq!(lost_hook_pump_after(0), Some(hosted_file_owners::FilePumpFault::HookRowLost));
    port_sources()[0].pump_return_consumed = true;
    assert_eq!(lost_hook_pump_after(0), None, "a consumed return is the source's own");
    port_sources()[0].pump_return_consumed = false;
    port_sources()[0].quarantine = Some(());
    assert_eq!(lost_hook_pump_after(0), None, "a quarantined source is not lost");
    with_state(Ok(HookPumpState::Suspended));
    port_sources()[0].quarantine = None;
    assert_eq!(lost_hook_pump_after(0), None, "a live row is not lost");
}

#[test]
fn a_source_holding_an_unowned_yield_is_never_a_ready_pump() {
    // An unowned yield never suspended into a File row: the source has no pump key, so the
    // returned redrive can never select it and a ready report is Retained for good.
    with_state(Ok(HookPumpState::Suspended));
    let mut class_source = class(27);
    class_source.pump_key = None;
    class_source.unowned_yield = Some(());
    let mut port_source = port(28);
    port_source.pump_key = None;
    port_source.unowned_yield = Some(());
    assert_eq!(returned_hook_state(class_source.pending, class_source.pump_key,
        class_source.owner_id, class_source.port_device.device_id()), None,
        "no redrive can select a source without a pump key");
    *class_sources() = vec![class_source];
    *port_sources() = vec![port_source];
    assert!(!returned_hook_pump_ready_after(0),
        "an unowned yield is quarantined on its source, never a ready pump the root waits on");
    assert!(!hook_source_unsettled_after(0));
    assert_eq!(lost_hook_pump_after(0), None, "the source owns its yield: it is not lost");
}

#[test]
fn a_quarantined_consumed_source_is_neither_ready_nor_unsettled() {
    with_state(Err(nt_status::NtStatus::INVALID_HANDLE));
    let mut class_source = class(27);
    class_source.pump_return_consumed = true;
    class_source.quarantine = Some(());
    let mut port_source = port(28);
    port_source.pump_return_consumed = true;
    port_source.quarantine = Some(());
    *class_sources() = vec![class_source];
    *port_sources() = vec![port_source];
    assert!(!returned_hook_pump_ready_after(0),
        "a quarantined source holds its consumed return for good: no redrive can publish it");
    assert!(!hook_source_unsettled_after(0),
        "a quarantined source must not park the root on it");
}
"#;

#[test]
fn a_taken_hook_return_is_owned_by_its_source_before_any_check() {
    let terminal = HOOK
        .split_once("unsafe fn advance_port_terminal(")
        .expect("port terminal")
        .1
        .split_once("\nunsafe fn advance_port_source(")
        .expect("port terminal boundary")
        .0;
    let consumed = terminal
        .find("work.pump_return_consumed = true")
        .expect("the port source consumes its return");
    let recorded = terminal
        .find("record_returned_file_retirement")
        .expect("the retirement record");
    assert!(
        consumed < recorded,
        "a refused retirement record must not leave a taken return unconsumed"
    );
    const SERVICE: &str =
        include_str!("../../../components/ntos-executive/src/service_sec_image.rs");
    let settle = SERVICE
        .split_once("unsafe fn settle_one_generic_file_pump_after(")
        .expect("File settlement")
        .1
        .split_once("\nunsafe fn pending_driver_start_redrive_all")
        .expect("File settlement boundary")
        .0;
    let lost = settle
        .find("lost_hook_pump_after(floor)")
        .expect("a lost Hook pump row is a named stop");
    assert!(lost < settle.find("returned_hook_pump_ready_after(floor)").unwrap());
}

#[test]
fn an_unowned_hook_yield_quarantines_its_source() {
    let sites = HOOK.matches("work.unowned_yield = Some(failure);").count();
    assert_eq!(sites, 2, "the class and port dispatch sites");
    for (start, _) in HOOK.match_indices("work.unowned_yield = Some(failure);") {
        let tail = &HOOK[start..];
        let tail = &tail[..tail.find("return;").expect("the site returns")];
        assert!(
            tail.contains("HookSourceCause::UnownedYield"),
            "an unowned yield is quarantined on the exact source that owns it"
        );
    }
}

/// S3b dropped only `HookPumpState::Blocked` from Hook readiness, and the File owner reports
/// that state only for a row in `Flight::Blocked`. With no Blocked row, readiness is unchanged
/// from before S3b (#382 S3b).
#[test]
fn only_a_blocked_file_row_reports_a_blocked_hook_pump() {
    const OWNERS: &str =
        include_str!("../../../components/ntos-executive/src/hosted_file_owners.rs");
    let state = OWNERS
        .split_once("pub(super) fn hook_pump_state(")
        .expect("Hook pump state")
        .1
        .split_once("\n}\n")
        .expect("end of Hook pump state")
        .0;
    assert_eq!(state.matches("HookPumpState::Blocked").count(), 1, "{state}");
    assert!(state.contains("Flight::Blocked => HookPumpState::Blocked,"), "{state}");
}
