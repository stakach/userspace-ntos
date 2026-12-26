//! #1196: a PnP notification callback may itself wait for a request that only the root's outer
//! loop can finish. #1169: it was also begun inside another driver's call, where nothing could
//! keep it, and its driver was then taken for faulted. Run the native delivery owner.
use std::process::Command;

const OWNER: &str = include_str!(
    "../../../components/ntos-executive/src/hosted_driver_pnp_notification.rs");
const DRIVER: &str = include_str!("../../../components/ntos-executive/src/driver_launch.rs");

fn item<'a>(source: &'a str, signature: &str, end: &str) -> &'a str {
    let start = source.find(signature).unwrap_or_else(|| panic!("missing {signature}"));
    let stop = source[start..].find(end).expect(signature) + start + end.len();
    &source[start..stop]
}

#[test]
fn a_notification_runs_only_at_a_root_boundary_and_keeps_its_wait_there() {
    // Every delivery is kept at the root, where its callback may park.
    assert_eq!(OWNER.matches("dispatch_device_projection_control_kept_at_root(").count(), 3);
    assert!(!OWNER.contains("dispatch_device_projection_control_retained("));
    let dispatch = item(DRIVER, "unsafe fn dispatch_device_projection_control_kept_at_root(", "\n}\n");
    assert!(dispatch.contains("ch.caps.parked_dispatch_yield = true;"));
    assert!(dispatch.contains("service_continuation::keep_at_root(row, pump)"));
    // The root pass that resumes kept dispatches delivers, and the last look before the root
    // blocks sees what is left to do.
    assert!(item(DRIVER, "pub(crate) unsafe fn redrive_plain_file_pumps(", "\n}\n")
        .contains("hosted_driver_pnp_notification::redrive()"));
    assert!(item(DRIVER, "pub(crate) unsafe fn kept_receive_ready_identity(", "\n}\n")
        .contains("hosted_driver_pnp_notification::ready_identity()"));

    let mut fixture = String::from(SUPPORT);
    fixture.push_str(item(OWNER, "static mut PENDING:", ";\n"));
    fixture.push_str(item(OWNER, "static DELIVERING:", ";\n"));
    for signature in ["unsafe fn wake_due(", "unsafe fn redrive(", "unsafe fn deliver_next(",
        "unsafe fn ready_identity(",
        "unsafe fn next_event(", "unsafe fn registration_live(", "unsafe fn deliver_event("]
    {
        fixture.push_str(item(OWNER, signature, "\n}\n"));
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
use core::ptr::write_volatile;
use core::sync::atomic::{AtomicBool, Ordering};
use std::cell::UnsafeCell;
type HostedDomainIdentity = u64;
const ARG_GUID: u64 = 0; const ARG_EVENT_KIND: u64 = 32; const ARG_LINK_LEN: u64 = 36;
const ARG_LINK_BUF: u64 = 40; const FSD_DISPATCH_PNP_NOTIFICATION: u64 = 9;
#[derive(Clone, Copy, Debug, Eq, PartialEq)] enum EventState { Pending, Executing }
#[derive(Clone, Copy)] struct Link { len: usize }
impl Link { fn as_bytes(&self) -> &[u8] { &b"vol"[..self.len] } }
#[derive(Clone, Copy)] struct Event { ticket: u64, cookie: u64, domain: u64, class_guid: [u8; 16],
    link: Link, enabled: bool, state: EventState }
#[derive(Clone, Copy)] struct Registration { cookie: u64, instance: usize, driver_id: u64,
    domain: u64, driver_object: u64, callback: u64, context: u64, class_guid: [u8; 16] }
#[derive(Clone, Copy)] struct DriverInstance { ready: bool, driver_id: u64, domain: u64,
    driver_object: u64, exec_arg_va: u64 }
struct Report { ticket: u64, next: usize, state: EventState }
#[derive(Clone, Copy, Debug, PartialEq)] enum Delivery { Event { ticket: u64 } }
enum ProjectionControl { Done(Result<u64, i32>), Pending(PendingProjectionControl) }
/// The waits the callback still has to pass, and whether its driver's next Call is held.
struct PendingProjectionControl { waits: Vec<u64>, held: bool }
static mut EVENTS: Vec<Event> = Vec::new();
static mut REGISTRATIONS: Vec<Registration> = Vec::new();
static mut TARGET_REPORTS: Vec<Report> = Vec::new();
static mut AT_ROOT: bool = true;
static mut BUSY: Vec<usize> = Vec::new();
static mut ENTERED: Vec<u64> = Vec::new();
static mut ARG: [u64; 16] = [0; 16];
struct RootRow;
impl RootRow { unsafe fn current() -> Option<Self> { AT_ROOT.then_some(Self) } }
impl PendingProjectionControl {
    unsafe fn ready_identity(&self) -> Option<u64> { self.held.then(|| self.waits[0]) }
    unsafe fn poll(mut self) -> ProjectionControl {
        assert_eq!(wake_due(), 0, "root work inside a callback begins no other");
        if self.held { self.waits.remove(0); self.held = false; }
        if self.waits.is_empty() { ProjectionControl::Done(Ok(0)) }
        else { ProjectionControl::Pending(self) }
    }
}
unsafe fn instance(index: usize) -> Option<DriverInstance> {
    Some(DriverInstance { ready: true, driver_id: index as u64, domain: 7, driver_object: 8,
        exec_arg_va: core::ptr::addr_of_mut!(ARG) as u64 })
}
unsafe fn instance_domain_identity(inst: DriverInstance) -> Option<u64> { Some(inst.domain) }
unsafe fn device_projection_control_admissible(index: usize) -> bool {
    !(&*core::ptr::addr_of!(BUSY)).contains(&index)
}
unsafe fn initial_system_driver_caller() {}
unsafe fn dispatch_device_projection_control_kept_at_root(_: &RootRow, index: usize, _: u64,
    _: u64, callback: u64, _: u64, _: ()) -> ProjectionControl
{
    (&mut *core::ptr::addr_of_mut!(ENTERED)).push(callback);
    assert_eq!(wake_due(), 0, "root work inside a callback begins no other");
    ProjectionControl::Pending(PendingProjectionControl { waits: vec![callback, 72], held: false })
}
unsafe fn deliver_target(_: &RootRow) -> bool { false }
unsafe fn settle(delivery: Delivery, dispatched: ProjectionControl) {
    match (delivery, dispatched) {
        (_, ProjectionControl::Pending(pending)) => PENDING = Some((delivery, pending)),
        (Delivery::Event { ticket }, ProjectionControl::Done(_)) =>
            (&mut *core::ptr::addr_of_mut!(EVENTS)).retain(|row| row.ticket != ticket),
    }
}
"#;

const CASES: &str = r#"
unsafe fn reset() {
    let event = |ticket, cookie| Event { ticket, cookie, domain: 7, class_guid: [3; 16],
        link: Link { len: 3 }, enabled: true, state: EventState::Pending };
    let registration = |cookie, instance: usize| Registration { cookie, instance,
        driver_id: instance as u64, domain: 7, driver_object: 8, callback: 100 + instance as u64,
        context: 0, class_guid: [3; 16] };
    PENDING = None; AT_ROOT = true; BUSY = Vec::new(); ENTERED = Vec::new();
    TARGET_REPORTS = Vec::new();
    EVENTS = vec![event(1, 10), event(2, 11), event(3, 10)];
    REGISTRATIONS = vec![registration(10, 0), registration(11, 4)];
}
unsafe fn entered() -> &'static [u64] { &*core::ptr::addr_of!(ENTERED) }
unsafe fn hold() { (&mut *core::ptr::addr_of_mut!(PENDING)).as_mut().unwrap().1.held = true; }
#[test]
fn a_timer_under_another_lane_delivers_nothing_and_loses_nothing() { unsafe {
    reset(); AT_ROOT = false;
    assert_eq!(wake_due(), 0);
    assert!(entered().is_empty());
    assert!((&*core::ptr::addr_of!(EVENTS)).iter().all(|row| row.state == EventState::Pending));
    AT_ROOT = true;
    assert!(ready_identity().is_some(), "the root sees the event without a timer");
    assert_eq!(redrive(), 1);
    assert_eq!(entered(), &[100]);
    hold(); AT_ROOT = false;
    assert_eq!(wake_due(), 0, "nor is an unfinished callback continued there");
    assert!((*core::ptr::addr_of!(PENDING)).is_some());
} }
#[test]
fn a_busy_driver_keeps_its_events_in_order_and_does_not_hold_up_others() { unsafe {
    reset(); BUSY = vec![0];
    assert_eq!(redrive(), 1);
    assert_eq!(entered(), &[104]);
    hold(); redrive(); hold(); redrive();
    assert_eq!(ready_identity(), None, "a busy driver is not ready work");
    assert_eq!(redrive(), 0);
    BUSY = Vec::new();
    assert_eq!(redrive(), 1);
    assert_eq!((&*core::ptr::addr_of!(EVENTS)).iter().map(|row| (row.ticket, row.state))
        .collect::<Vec<_>>(), [(1, EventState::Executing), (3, EventState::Pending)]);
} }
#[test]
fn callbacks_run_one_at_a_time_and_each_wait_is_seen_once() { unsafe {
    reset();
    assert_eq!(redrive(), 1);
    assert_eq!(ready_identity(), None, "the wake has not come");
    assert_eq!(redrive(), 0, "a waiting callback is no progress");
    assert!((*core::ptr::addr_of!(PENDING)).is_some(), "and stays owned");
    hold(); assert_eq!(ready_identity(), Some(100));
    assert_eq!(redrive(), 1); assert_eq!(entered().len(), 1);
    hold(); assert_eq!(ready_identity(), Some(72));
    assert_eq!(redrive(), 1); assert!((*core::ptr::addr_of!(PENDING)).is_none());
    assert_eq!(redrive(), 1); assert_eq!(entered(), &[100, 104]);
} }
#[test]
fn an_event_without_a_registration_is_dropped() { unsafe {
    reset(); REGISTRATIONS = Vec::new();
    for left in [2, 1, 0] { assert_eq!(redrive(), 1); assert_eq!((*core::ptr::addr_of!(EVENTS)).len(), left); }
    assert_eq!(ready_identity(), None); assert!(entered().is_empty());
} }
"#;
