//! #1196: a PnP notification callback may itself wait for a request that only the root's outer
//! loop can finish. Run the native delivery owner with a scripted pump.
use std::process::Command;

const OWNER: &str = include_str!(
    "../../../components/ntos-executive/src/hosted_driver_pnp_notification.rs");
const DRIVER: &str = include_str!("../../../components/ntos-executive/src/driver_launch.rs");
const BACKEND: &str = include_str!("../../../components/ntos-executive/src/hosted_backend_pumps.rs");

fn item<'a>(source: &'a str, signature: &str, end: &str) -> &'a str {
    let start = source.find(signature).unwrap_or_else(|| panic!("missing {signature}"));
    let stop = source[start..].find(end).expect(signature) + start + end.len();
    &source[start..stop]
}

#[test]
fn a_notification_leaves_its_wait_at_the_root_and_is_resumed_from_there() {
    // Every delivery lets its callback park; the owner row keeps the parked call.
    let deliveries = OWNER.matches("dispatch_device_projection_control_retained(").count();
    assert_eq!(deliveries, 3);
    assert_eq!(OWNER.matches("ParkedWait::KeptByOwner,").count(), deliveries);
    let dispatch = item(DRIVER, "pub(crate) unsafe fn dispatch_device_projection_control_retained(", "\n}\n");
    assert!(dispatch.contains("ch.caps.parked_dispatch_yield = parked == ParkedWait::KeptByOwner;"));
    // The root pass that resumes kept dispatches resumes it, and the last look before the
    // root blocks sees it.
    assert!(item(DRIVER, "pub(crate) unsafe fn redrive_plain_file_pumps(", "\n}\n")
        .contains("hosted_driver_pnp_notification::redrive_pending()"));
    assert!(item(DRIVER, "pub(crate) unsafe fn kept_receive_ready_identity(", "\n}\n")
        .contains("hosted_driver_pnp_notification::ready_receive_identity()"));
    assert!(item(BACKEND, "pub(super) unsafe fn ready_receive_identity(", "\n}\n")
        .contains("ready_service_wait"));

    let mut fixture = String::from(SUPPORT);
    for signature in ["static mut PENDING:", "static RESUMING:"] {
        fixture.push_str(item(OWNER, signature, ";\n"));
    }
    for signature in ["unsafe fn resume_pending(", "pub(super) unsafe fn redrive_pending(",
        "pub(super) unsafe fn ready_receive_identity("]
    {
        fixture.push_str(&item(OWNER, signature, "\n}\n").replace("pub(super) ", ""));
    }
    fixture.push_str(CASES);
    let directory = std::env::temp_dir().join(format!("ntos-pnp-parked-{}", std::process::id()));
    std::fs::create_dir_all(&directory).unwrap();
    let input = directory.join("fixture.rs");
    let binary = directory.join("fixture-tests");
    std::fs::write(&input, fixture).unwrap();
    let compiled = Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .args(["--edition=2021", "--test", "-Awarnings"]).arg(&input).arg("-o").arg(&binary)
        .output().unwrap();
    let ran = compiled.status.success()
        .then(|| Command::new(&binary).arg("--test-threads=1").output().unwrap());
    let _ = std::fs::remove_dir_all(&directory);
    assert!(compiled.status.success(), "{}", String::from_utf8_lossy(&compiled.stderr));
    let ran = ran.unwrap();
    assert!(ran.status.success(), "{}{}", String::from_utf8_lossy(&ran.stdout),
        String::from_utf8_lossy(&ran.stderr));
}

const SUPPORT: &str = r#"
use core::sync::atomic::{AtomicBool, Ordering};
#[derive(Clone, Copy, Debug, PartialEq)]
enum Delivery { Event { ticket: u64 } }
enum ProjectionControl { Done(Result<u64, i32>), Pending(PendingProjectionControl) }
/// The waits the callback still has to pass, and whether its next Call is held.
struct PendingProjectionControl { waits: Vec<u64>, held: bool }
static mut DONE: Vec<Delivery> = Vec::new();
static mut NESTED: Option<bool> = None;
impl PendingProjectionControl {
    unsafe fn ready_wait_identity(&self) -> Option<u64> { self.held.then(|| self.waits[0]) }
    unsafe fn poll(mut self) -> ProjectionControl {
        // A pass inside this resume must find nothing to resume or deliver.
        NESTED = Some(resume_pending());
        if self.held { self.waits.remove(0); self.held = false; }
        if self.waits.is_empty() { ProjectionControl::Done(Ok(0)) }
        else { ProjectionControl::Pending(self) }
    }
}
unsafe fn settle(delivery: Delivery, dispatched: ProjectionControl) {
    match dispatched {
        ProjectionControl::Pending(pending) => PENDING = Some((delivery, pending)),
        ProjectionControl::Done(_) => (&mut *core::ptr::addr_of_mut!(DONE)).push(delivery),
    }
}
"#;

const CASES: &str = r#"
#[test]
fn only_a_held_next_call_resumes_the_callback_and_each_wait_is_seen_once() { unsafe {
    assert_eq!(ready_receive_identity(), None);
    assert_eq!(redrive_pending(), 0);
    PENDING = Some((Delivery::Event { ticket: 5 },
        PendingProjectionControl { waits: vec![71, 72], held: false }));
    assert_eq!(ready_receive_identity(), None, "the wake has not come");
    assert_eq!(redrive_pending(), 0);
    assert!((*core::ptr::addr_of!(PENDING)).is_some(), "a waiting callback stays owned");
    let hold = || (&mut *core::ptr::addr_of_mut!(PENDING)).as_mut().unwrap().1.held = true;
    hold();
    assert_eq!(ready_receive_identity(), Some(71));
    assert_eq!(redrive_pending(), 1);
    assert_eq!(NESTED, Some(true), "a timer turn inside the resume delivers nothing else");
    assert_eq!(ready_receive_identity(), None);
    hold();
    assert_eq!(ready_receive_identity(), Some(72));
    assert_eq!(redrive_pending(), 1);
    assert_eq!(&*core::ptr::addr_of!(DONE), &[Delivery::Event { ticket: 5 }]);
    assert!((*core::ptr::addr_of!(PENDING)).is_none());
    assert!(!resume_pending(), "a finished delivery leaves the way free");
} }
"#;
