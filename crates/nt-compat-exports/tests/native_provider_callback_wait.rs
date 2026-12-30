//! #1269: KVM 52805635755 lost the bind of a second network card. `ndis.sys` called tcpip while
//! tcpip was answering a query, the call was refused as busy, and nobody made it again.

mod compiled_module;

#[test]
fn a_library_calls_a_busy_driver_again() {
    compiled_module::run("provider-callback-wait", &[], SUPPORT,
        include_str!("../../../components/ntos-executive/src/hosted_driver_provider_callback.rs"),
        CASES);
}

#[test]
fn only_the_last_attempt_reports_the_refusal() {
    let driver = include_str!("../../../components/ntos-executive/src/driver_launch.rs");
    let service = &driver[driver.find("\nunsafe fn service_hosted_provider_callback_service(").unwrap()..];
    let busy = service.find("if keeps && !component_target_free(record.dependent_instance)").unwrap();
    let again = service.find("CallbackService::Replied(hosted_driver_provider_callback::BUSY)").unwrap();
    // The refused call leaves no trace and takes back no list while it is still to be made again.
    assert!(busy < again);
    assert!(again < service.find("trace_provider_callback_busy(record)").unwrap());
    assert!(again < service.find("hosted_ndis6::undelivered(").unwrap());
    let pump = include_str!("../../../components/ntos-executive/src/spawn_hosts.rs");
    let arm = &pump[pump.find("crate::driver_launch::service_hosted_provider_callback(").unwrap()..];
    assert!(arm[..200].contains("msg.m0, msg.m1, msg.m2 != 0"));
}

const SUPPORT: &str = r##"
pub use std::cell::{Cell, RefCell};
pub struct ProviderCallFrame { pub arguments: [u64; 12], pub caller_rsp: u64 }
pub const FSD_SERVICE_PROVIDER_CALLBACK_LABEL: u64 = 0x77b;
pub const FSD_DISPATCH_LABEL: u64 = 0x771;
thread_local! {
    pub static CAN_WAIT: Cell<bool> = const { Cell::new(true) };
    /// How often the driver is busy, the attempts root saw, and the waits in milliseconds.
    pub static BUSY_FOR: Cell<usize> = const { Cell::new(0) };
    pub static ATTEMPTS_SEEN: RefCell<Vec<(u64, u64, bool)>> = const { RefCell::new(Vec::new()) };
    pub static WAITS: RefCell<Vec<i64>> = const { RefCell::new(Vec::new()) };
}
pub fn current_lane_can_wait() -> bool { CAN_WAIT.get() }
pub fn s_ke_delay_execution_thread(_: u32, _: u8, interval: u64) -> i32 {
    WAITS.with_borrow_mut(|waits| waits.push(unsafe { *(interval as *const i64) } / -10_000));
    0
}
pub unsafe fn component_dispatch_provider_callback_wait_request() {}
/// The result after the library ran a nested request.
pub unsafe fn call_on(_: u64) -> (u64, u64, u64, u64, u64) { (0, 0x22, 0, 0, 0) }
pub unsafe fn call_on4(info: u64, cookie: u64, frame: u64, last: u64, _: u64)
    -> (u64, u64, u64, u64, u64)
{
    assert_eq!(info, 0x77b << 12 | 4);
    let first = unsafe { (*(frame as *const ProviderCallFrame)).arguments[0] };
    let seen = ATTEMPTS_SEEN.with_borrow_mut(|seen| { seen.push((cookie, first, last != 0)); seen.len() });
    let result = if seen > BUSY_FOR.get() { FSD_DISPATCH_LABEL }
        else if last != 0 { 0x8000_0011 } else { module::BUSY };
    (0, result, 0, 0, 0)
}
"##;

const CASES: &str = r##"
fn call(busy_for: usize) -> (u64, Vec<(u64, u64, bool)>, Vec<i64>) {
    BUSY_FOR.set(busy_for);
    let frame = ProviderCallFrame { arguments: [7; 12], caller_rsp: 0 };
    let result = unsafe { module::call(5, &frame) };
    (result, ATTEMPTS_SEEN.take(), WAITS.take())
}

#[test]
fn a_driver_that_is_busy_for_a_moment_gets_the_same_call_again() {
    assert_eq!(call(0), (0x22, vec![(5, 7, false)], vec![]));
    assert_eq!(call(2), (0x22, vec![(5, 7, false); 3], vec![1, 2]));
}

#[test]
fn a_driver_that_stays_busy_ends_the_call_after_two_seconds() {
    let (result, seen, waits) = call(usize::MAX);
    assert_eq!(result, 0x8000_0011);
    assert_eq!(seen.iter().filter(|attempt| attempt.2).count(), 1);
    assert!(seen.last().unwrap().2);
    assert_eq!(waits.iter().sum::<i64>(), 2047);
}

#[test]
fn a_thread_that_may_not_sleep_has_one_attempt() {
    CAN_WAIT.set(false);
    assert_eq!(call(usize::MAX), (0x8000_0011, vec![(5, 7, true)], vec![]));
}
"##;
