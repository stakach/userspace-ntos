//! A library that serves an interrupt or DPC calls the driver with the driver's own device (#1444).
//! A miniport that works with ports faulted there: its lane had no port range.

mod compiled_module;

const BROKER: &str = include_str!("../../../components/ntos-executive/src/hosted_irq_broker.rs");

fn method(name: &str) -> &'static str {
    let start = BROKER.find(&format!("    unsafe fn {name}(")).unwrap_or_else(|| panic!("{name}"));
    let end = BROKER[start..].find("\n    }\n").unwrap() + "\n    }\n".len();
    &BROKER[start..start + end]
}

#[test]
fn the_driver_gets_the_device_that_the_callback_is_about() {
    let module = format!(
        "use super::*;\nimpl Session {{\n{}\n}}\n",
        method("project_callback_device").replacen("unsafe fn", "pub unsafe fn", 1)
    );
    compiled_module::run("irq-callback-device", &[], SUPPORT, &module, CASES);
}

#[test]
fn the_device_is_in_the_lane_before_the_driver_runs() {
    let service = method("provider_callback_service");
    let project = service.find("self.project_callback_device(target, record.dependent_instance)").unwrap();
    assert!(project < service.find("self.drive_provider_dispatch(").unwrap());
}

const SUPPORT: &str = r#"
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct HostedDeviceBinding { pub device_id: u64 }
#[derive(Clone, Copy)]
pub struct HostedIrqLaneView { pub shared_va: u64, pub cnode: u64 }
pub struct Lane { pub lane: HostedIrqLaneView, pub bank: Option<HostedDeviceBinding> }
pub struct HostedIrqPreparedTarget { pub lane_index: usize }
pub struct Session { pub lanes: Vec<Lane> }
pub mod nt_status {
    #[derive(Debug, PartialEq)]
    pub struct NtStatus;
}
pub const DRIVER: usize = 3;
thread_local! {
    /// The device that the callback service made current, and what root put into the lane.
    pub static CURRENT: std::cell::Cell<Option<u64>> = std::cell::Cell::new(None);
    pub static PROJECTED: std::cell::RefCell<Vec<Option<u64>>> = std::cell::RefCell::new(Vec::new());
    pub static REFUSE: std::cell::Cell<bool> = std::cell::Cell::new(false);
}
pub fn current_hosted_device_dispatch_binding(driver: usize) -> Option<HostedDeviceBinding> {
    assert_eq!(driver, DRIVER);
    CURRENT.with(|current| current.get()).map(|device_id| HostedDeviceBinding { device_id })
}
/// Device 9 has no resources.
pub fn hosted_resource_binding_by_device_id(device_id: u64) -> Option<HostedDeviceBinding> {
    (device_id != 9).then_some(HostedDeviceBinding { device_id })
}
pub unsafe fn project_device_into_irq_lane(
    device: Option<HostedDeviceBinding>, shared_va: u64, cnode: u64,
) -> Result<(), nt_status::NtStatus> {
    assert_eq!((shared_va, cnode), (0x4000, 5));
    if REFUSE.with(|refuse| refuse.get()) { return Err(nt_status::NtStatus); }
    PROJECTED.with(|projected| projected.borrow_mut().push(device.map(|device| device.device_id)));
    Ok(())
}
"#;

const CASES: &str = r#"
fn call(session: &mut Session, current: Option<u64>) -> (Result<(), nt_status::NtStatus>, Vec<Option<u64>>) {
    CURRENT.with(|cell| cell.set(current));
    let target = HostedIrqPreparedTarget { lane_index: 0 };
    let result = unsafe { session.project_callback_device(target, DRIVER) };
    (result, PROJECTED.with(|projected| projected.take()))
}
fn session() -> Session {
    Session { lanes: vec![Lane { lane: HostedIrqLaneView { shared_va: 0x4000, cnode: 5 }, bank: None }] }
}

/// Whatever DPC runs: TCP/IP sends from a timer of its own, which belongs to no device.
#[test]
fn it_comes_from_the_callback() {
    let mut session = session();
    assert_eq!(call(&mut session, Some(7)), (Ok(()), vec![Some(7)]));
    assert_eq!(session.lanes[0].bank, Some(HostedDeviceBinding { device_id: 7 }));
}

#[test]
fn a_lane_that_has_a_device_keeps_it() {
    let mut session = session();
    call(&mut session, Some(7)).0.unwrap();
    assert_eq!(call(&mut session, Some(8)), (Ok(()), vec![]));
    assert_eq!(session.lanes[0].bank, Some(HostedDeviceBinding { device_id: 7 }));
}

#[test]
fn without_one_the_lane_loses_what_an_earlier_callback_left() {
    for current in [None, Some(9)] {
        let mut session = session();
        assert_eq!(call(&mut session, current), (Ok(()), vec![None]));
        assert_eq!(session.lanes[0].bank, None);
    }
}

#[test]
fn a_refused_projection_leaves_no_device() {
    let mut session = session();
    REFUSE.with(|refuse| refuse.set(true));
    assert_eq!(call(&mut session, Some(7)).0, Err(nt_status::NtStatus));
    assert_eq!(session.lanes[0].bank, None);
}
"#;
