//! #1196: a reinitialization callback whose driver waits is kept by its owner and continued from
//! a later root pass, never waited for in place. Runs the real drains against the real queue.

const OWNER: &str = include_str!("../../../components/ntos-executive/src/hosted_driver_reinitialization.rs");
const BOOT: &str = include_str!("../../../components/ntos-executive/src/hosted_boot_driver_reinitialization.rs");
const DRIVER: &str = include_str!("../../../components/ntos-executive/src/driver_launch.rs");
const QUEUE: &str = include_str!("../../nt-io-manager/src/driver_reinitialization.rs");

fn item<'a>(source: &'a str, signature: &str, end: &str) -> &'a str {
    let start = source.find(signature).unwrap_or_else(|| panic!("missing {signature}"));
    let length = source[start..].find(end).unwrap_or_else(|| panic!("open {signature}"));
    &source[start..start + length + end.len()]
}

#[test]
fn a_parked_callback_is_kept_and_continued_by_the_root() {
    // The root pass continues it, and the last look before the root blocks sees it.
    assert!(item(DRIVER, "pub(crate) unsafe fn redrive_plain_file_pumps(", "\n}\n")
        .contains("hosted_driver_reinitialization::redrive()"));
    assert!(item(DRIVER, "pub(crate) unsafe fn kept_receive_ready_identity(", "\n}\n")
        .contains("hosted_driver_reinitialization::ready_identity()"));

    let queue = QUEUE.split("#[cfg(test)]").next().unwrap();
    let mut owner = String::new();
    for signature in ["static mut QUEUE:", "static ORDINARY_DRAIN_ACTIVE:", "static mut PENDING:",
        "struct OrdinaryDrainGuard;"]
    {
        owner.push_str(item(OWNER, signature, ";\n"));
    }
    for signature in ["impl Drop for OrdinaryDrainGuard", "pub(super) fn queue(",
        "unsafe fn acknowledge(", "struct PendingReinit {", "pub(super) fn callback_pending(",
        "pub(super) fn ticket_matches_published_instance(", "pub(super) fn callback_admissible(",
        "pub(super) unsafe fn dispatch_ticket(", "pub(super) unsafe fn redrive(",
        "pub(super) unsafe fn ready_identity(", "unsafe fn settle_ticket(",
        "pub(super) unsafe fn run_pending_ordinary_callbacks("]
    {
        owner.push_str(item(OWNER, signature, "\n}\n"));
    }
    let mut boot = String::from(item(BOOT, "static DRAIN_ACTIVE:", ";\n"));
    boot.push_str("struct DrainGuard;\n");
    for signature in ["pub(super) fn boot_drain_active(", "impl Drop for DrainGuard",
        "pub(crate) unsafe fn run_pending_boot_callbacks("]
    {
        boot.push_str(item(BOOT, signature, "\n}\n"));
    }
    let fixture = format!("extern crate alloc;\nmod nt_io_manager {{ pub mod driver_reinitialization {{\n\
        {}\n}} }}\n{SUPPORT}\nmod hosted_driver_reinitialization {{ use super::*;\n{owner}\n{HOLD}}}\n\
        mod hosted_boot_driver_reinitialization {{ use super::*;\n{boot}}}\n{CASES}",
        queue.replace("//! ", "// "));
    let directory = std::env::temp_dir().join(format!("ntos-reinit-parked-{}", std::process::id()));
    std::fs::create_dir_all(&directory).unwrap();
    let source = directory.join("fixture.rs");
    let binary = directory.join("fixture");
    std::fs::write(&source, fixture).unwrap();
    let compiled = std::process::Command::new(std::env::var("RUSTC").unwrap_or("rustc".into()))
        .args(["--edition=2021", "--test", "-Awarnings"]).arg(&source).arg("-o").arg(&binary)
        .output().unwrap();
    assert!(compiled.status.success(), "{}", String::from_utf8_lossy(&compiled.stderr));
    let ran = std::process::Command::new(&binary).arg("--test-threads=1").output().unwrap();
    std::fs::remove_dir_all(&directory).unwrap();
    assert!(ran.status.success(), "{}{}", String::from_utf8_lossy(&ran.stdout),
        String::from_utf8_lossy(&ran.stderr));
}

const HOLD: &str = "pub unsafe fn test_hold() { (*core::ptr::addr_of_mut!(PENDING)).as_mut().unwrap().dispatch.held = true; }\n";

const SUPPORT: &str = r#"
use core::sync::atomic::{AtomicBool, Ordering};
use nt_io_manager::driver_reinitialization::*;
const FSD_DISPATCH_DRIVER_REINIT: u64 = 1;
const FSD_DISPATCH_BOOT_DRIVER_REINIT: u64 = 2;
mod nt_status {
    #[derive(Clone, Copy, Debug, Eq, PartialEq)] pub struct NtStatus(pub i32);
    impl NtStatus {
        pub const INVALID_DEVICE_REQUEST: Self = Self(1);
        pub const DEVICE_NOT_CONNECTED: Self = Self(2);
    }
}
#[derive(Clone, Copy)] struct DriverInstance { driver_object: u64 }
struct DomainId(u64); impl DomainId { fn raw(&self) -> u64 { self.0 } }
struct Domain { domain_id: DomainId, cookie: u64 }
static mut AT_ROOT: bool = true;
static mut BUSY: Vec<usize> = Vec::new();
static mut ENTERED: Vec<(u64, u64)> = Vec::new();
struct RootRow;
impl RootRow { unsafe fn current() -> Option<Self> { AT_ROOT.then_some(Self) } }
enum ProjectionControl { Done(Result<u64, nt_status::NtStatus>), Pending(PendingProjectionControl) }
/// The waits the callback still has to pass, and whether its driver's next Call is held.
struct PendingProjectionControl { waits: usize, held: bool }
impl PendingProjectionControl {
    unsafe fn ready_identity(&self) -> Option<u64> { self.held.then_some(self.waits as u64) }
    unsafe fn poll(mut self) -> ProjectionControl {
        if self.held { self.waits -= 1; self.held = false; }
        if self.waits == 0 { ProjectionControl::Done(Ok(1)) } else { ProjectionControl::Pending(self) }
    }
}
fn instance_by_driver_id(id: u64) -> Option<(usize, DriverInstance)> {
    Some((id as usize, DriverInstance { driver_object: 50 + id }))
}
fn instance_domain_identity(_: DriverInstance) -> Option<Domain> {
    Some(Domain { domain_id: DomainId(7), cookie: 8 })
}
unsafe fn device_projection_control_admissible(index: usize) -> bool {
    !(&*core::ptr::addr_of!(BUSY)).contains(&index)
}
unsafe fn initial_system_driver_caller() {}
unsafe fn dispatch_device_projection_control_kept_at_root(_: &RootRow, _: usize, _: u64,
    selector: u64, routine: u64, _: u64, _: ()) -> ProjectionControl
{
    (&mut *core::ptr::addr_of_mut!(ENTERED)).push((selector, routine));
    // Even routines never wait; the others wait twice.
    if routine % 2 == 0 { ProjectionControl::Done(Ok(1)) }
    else { ProjectionControl::Pending(PendingProjectionControl { waits: 2, held: false }) }
}
"#;

const CASES: &str = r#"
use hosted_boot_driver_reinitialization::run_pending_boot_callbacks as boot;
use hosted_driver_reinitialization::{callback_pending, queue, ready_identity, redrive,
    run_pending_ordinary_callbacks as ordinary};
fn identity(driver_id: u64, routine: u64) -> DriverReinitializationIdentity {
    DriverReinitializationIdentity { driver_id, domain_id: 7, domain_cookie: 8,
        driver_object: 50 + driver_id, routine, context: 0 }
}
unsafe fn entered() -> Vec<u64> {
    (&*core::ptr::addr_of!(ENTERED)).iter().map(|row| row.1).collect()
}
unsafe fn reset() {
    AT_ROOT = true; BUSY = Vec::new(); ENTERED = Vec::new();
    *queue() = DriverReinitializationQueue::new();
    assert!(!callback_pending());
}
unsafe fn hold() { hosted_driver_reinitialization::test_hold(); }
#[test]
fn a_parked_callback_holds_the_next_ones_and_the_drains_never_wait() { unsafe {
    reset();
    queue().register_boot(identity(1, 101)).unwrap();
    queue().register(identity(2, 200)).unwrap();
    assert_eq!(boot().unwrap(), 0);
    assert_eq!(entered(), [101]);
    assert!(callback_pending());
    for _ in 0..3 {
        assert_eq!((boot().unwrap(), ordinary().unwrap()), (0, 0), "one callback at a time");
    }
    assert_eq!((redrive(), ready_identity()), (0, None), "its wake has not come");
    for left in [2, 1] {
        assert!(callback_pending());
        hold();
        assert_eq!(ready_identity(), Some(left));
        assert_eq!(redrive(), 1);
    }
    assert!(!callback_pending());
    assert_eq!(ordinary().unwrap(), 1);
    assert_eq!(entered(), [101, 200], "each callback is entered once");
} }
#[test]
fn a_busy_driver_keeps_its_callback_and_nothing_begins_below_the_root() { unsafe {
    reset();
    queue().register_boot(identity(1, 100)).unwrap();
    BUSY = vec![1];
    assert_eq!(boot().unwrap(), 0);
    BUSY = Vec::new(); AT_ROOT = false;
    assert_eq!((boot().unwrap(), redrive()), (0, 0));
    assert!(entered().is_empty());
    AT_ROOT = true;
    assert_eq!(boot().unwrap(), 1);
    assert_eq!(entered(), [100]);
} }
"#;
