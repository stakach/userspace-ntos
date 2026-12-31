//! The NDIS timers, events, strings and packet buffers that a driver works on by itself (#1444).

mod compiled_module;

macro_rules! executive {
    ($file:literal) => {
        include_str!(concat!("../../../components/ntos-executive/src/", $file))
    };
}

#[test]
fn a_driver_runs_its_own_timers() {
    compiled_module::run("ndis-timer", &[], SUPPORT, executive!("hosted_driver_ndis_timer.rs"), TIMERS);
}

#[test]
fn a_driver_works_on_its_own_objects() {
    compiled_module::run("ndis-library", &[], SUPPORT, executive!("hosted_driver_ndis_library.rs"), LIBRARY);
}

#[test]
fn the_driver_takes_them_before_any_call_to_the_library() {
    let launch = executive!("driver_launch.rs");
    let resolver = &launch[launch.find("impl DriverImportResolver for HostedProviderImportResolver").unwrap()..];
    let policy = resolver.find("lookup_hosted_provider_singleton_export_plan(").unwrap();
    for module in ["hosted_driver_ndis_timer::export(", "hosted_driver_ndis_library::export("] {
        assert!(resolver.find(module).unwrap() < policy);
    }
}

const SUPPORT: &str = r#"
pub use std::ptr::{read_unaligned, read_volatile, write_unaligned};
use std::cell::{Cell, RefCell};
thread_local! {
    pub static CALLS: RefCell<Vec<(&'static str, Vec<u64>)>> = const { RefCell::new(Vec::new()) };
    pub static ANSWER: Cell<i32> = const { Cell::new(0) };
}
fn call(name: &'static str, arguments: &[u64]) {
    CALLS.with_borrow_mut(|calls| calls.push((name, arguments.to_vec())));
}
pub extern "C" fn s_ke_initialize_timer(timer: u64) { call("timer", &[timer]); }
pub extern "C" fn s_ke_initialize_dpc(dpc: u64, routine: u64, context: u64) { call("dpc", &[dpc, routine, context]); }
pub fn s_ke_set_timer_with_period(timer: u64, due: u64, period: u32, dpc: u64) -> u8 {
    call("set", &[timer, due, period.into(), dpc]);
    0
}
pub extern "C" fn s_ke_cancel_timer(timer: u64) -> u8 { call("cancel", &[timer]); ANSWER.get() as u8 }
pub extern "C" fn s_ke_initialize_event(event: u64, kind: u32, state: u8) { call("event", &[event, kind.into(), state.into()]); }
pub extern "C" fn s_ke_set_event(event: u64, _: i32, _: u8) -> i32 { call("set-event", &[event]); 0 }
pub extern "C" fn s_ke_reset_event(event: u64) -> i32 { call("reset-event", &[event]); 1 }
pub extern "C" fn s_ke_wait_for_single_object(event: u64, reason: u32, mode: u32, alertable: u8, timeout: u64) -> i32 {
    let due = if timeout == 0 { 0 } else { unsafe { *(timeout as *const u64) } };
    call("wait", &[event, reason.into(), mode.into(), alertable.into(), due]);
    ANSWER.get()
}
pub extern "C" fn s_rtl_init_ansi_string(ansi: u64, source: u64) { unsafe { *(ansi as *mut [u64; 2]) = [3, source] } }
pub extern "C" fn s_rtl_ansi_string_to_unicode_string(destination: u64, ansi: u64, allocate: u8) -> i32 {
    unsafe {
        assert_eq!((*(ansi as *const [u64; 2]), allocate), ([3, 0x77], 1));
        if ANSWER.get() == 0 { *(destination as *mut [u64; 2]) = [6, 0x5000]; }
    }
    ANSWER.get()
}
pub extern "C" fn s_ex_alloc_pool_tag(kind: u64, bytes: u64, _: u64) -> u64 {
    assert_eq!(kind, 0);
    if ANSWER.get() != 0 { return 0; }
    vec![u64::MAX; bytes as usize / 8].leak().as_ptr() as u64
}
pub extern "C" fn s_ex_free_pool_tag(address: u64, _: u64) { call("free", &[address]); }
pub extern "C" fn s_ex_queue_work_item(item: u64, queue: u32) { call("queue", &[item, queue.into()]); }
pub static DRIVER: [u64; 2] = [0, 0];
pub const SH_DRVOBJ: u64 = 0;
pub const WDM_X64_DRIVER_UNLOAD_OFFSET: usize = 0x68;
/// Not where a driver has it.
#[allow(non_upper_case_globals)] pub static mut SHARED: [u64; 1] = [0];
pub struct Shared;
impl std::ops::Add<u64> for Shared {
    type Output = u64;
    fn add(self, offset: u64) -> u64 { std::ptr::addr_of!(SHARED) as u64 + offset }
}
pub const FSD_SHARED_VADDR: Shared = Shared;
"#;

const TIMERS: &str = r#"
use module::*;

#[test]
fn one_set_serves_both_kinds() {
    let timer = [1u64; 0x14];
    let at = timer.as_ptr() as u64;
    initialize_miniport(at, 0xada, 0xf0, 0xc0);
    assert_eq!(CALLS.take(), [("timer", vec![at]), ("dpc", vec![at + 0x40, 0xf0, 0xc0])]);
    assert_eq!(timer[0x10..], [0xf0, 0xc0, 0xada, 0]);
    initialize(at, 0xf1, 0xc1);
    assert_eq!(CALLS.take(), [("timer", vec![at]), ("dpc", vec![at + 0x40, 0xf1, 0xc1])]);
    assert_eq!(timer[0x10], 0xf0, "an NDIS_TIMER ends before the function");

    set(at, 500);
    set_periodic(at, 500);
    set(at, u32::MAX);
    assert_eq!(CALLS.take(), [
        ("set", vec![at, -5_000_000i64 as u64, 0, at + 0x40]),
        ("set", vec![at, -5_000_000i64 as u64, 500, at + 0x40]),
        ("set", vec![at, (-10_000 * i64::from(u32::MAX)) as u64, 0, at + 0x40]),
    ]);
    for active in [1, 0] {
        ANSWER.set(active);
        let mut cancelled = 9;
        cancel(at, &mut cancelled);
        assert_eq!(i32::from(cancelled), active);
    }
    assert_eq!(export("NDIS.SYS", "NdisMSetTimer"), export("ndis.sys", "NdisSetTimer"));
    assert_eq!(export("ntoskrnl.exe", "NdisSetTimer"), None);
}
"#;

const LIBRARY: &str = r#"
use module::*;

#[test]
fn an_event_is_waited_for_in_milliseconds() {
    initialize_event(0x100);
    set_event(0x100);
    reset_event(0x100);
    assert_eq!(CALLS.take(), [("event", vec![0x100, 0, 0]), ("set-event", vec![0x100]), ("reset-event", vec![0x100])]);
    assert_eq!(wait_event(0x100, 0), 1);
    ANSWER.set(0x102);
    assert_eq!(wait_event(0x100, 20), 0, "it was not set in time");
    assert_eq!(CALLS.take(), [("wait", vec![0x100, 0, 0, 0, 0]), ("wait", vec![0x100, 0, 0, 0, -200_000i64 as u64])]);
}

#[test]
fn a_string_without_memory_is_empty() {
    let mut string = [1u64; 2];
    initialize_string(string.as_mut_ptr() as u64, 0x77);
    assert_eq!(string, [6, 0x5000]);
    ANSWER.set(-1);
    initialize_string(string.as_mut_ptr() as u64, 0x77);
    assert_eq!(string, [0, 0]);
}

#[test]
fn the_first_buffer_leaves_the_packet() {
    let mut second = [0u64; 2];
    let mut first = [second.as_mut_ptr() as u64, 0];
    let (one, two) = (first.as_mut_ptr() as u64, second.as_mut_ptr() as u64);
    let mut packet = [0, one, two, 0, 0, 0xff01];
    let at = packet.as_mut_ptr() as u64;
    let mut taken = 0u64;
    unchain_buffer_at_front(at, &mut taken);
    unsafe {
        assert_eq!((taken, *(one as *const u64)), (one, 0));
        assert_eq!(*(at as *const [u64; 6]), [0, two, two, 0, 0, 0xff00], "the flags stay");
        unchain_buffer_at_front(at, &mut taken);
        assert_eq!((taken, *(at as *const [u64; 6])), (two, [0, 0, 0, 0, 0, 0xff00]));
        unchain_buffer_at_front(at, &mut taken);
        assert_eq!(taken, 0);
    }
}

#[test]
fn the_unload_routine_goes_into_the_drivers_own_object() {
    let driver = [0u64; 0x2a];
    unsafe { SHARED[0] = driver.as_ptr() as u64 };
    register_unload_handler(0, 0xabc);
    assert_eq!(unsafe { std::ptr::read_volatile(&driver[0xd]) }, 0xabc);
}

/// What a worker thread does with a queued `WORK_QUEUE_ITEM`.
unsafe fn work(item: u64) {
    let [routine, parameter] = *((item + 0x10) as *const [u64; 2]);
    std::mem::transmute::<u64, unsafe extern "C" fn(u64)>(routine)(parameter);
}

#[test]
fn a_work_item_can_be_queued_again_or_freed_by_its_own_routine() {
    unsafe extern "C" fn once_more(context: u64, item: u64) {
        call("ran", &[context]);
        queue_io_work_item(item, last as *const () as u64, context + 1);
    }
    unsafe extern "C" fn last(context: u64, item: u64) {
        call("last", &[context]);
        free_io_work_item(item);
    }
    let item = allocate_io_work_item(0xada);
    assert_eq!(unsafe { *(item as *const [u64; 6]) }, [0; 6]);
    queue_io_work_item(item, once_more as *const () as u64, 7);
    unsafe { work(item); work(item) };
    assert_eq!(CALLS.take(), [("queue", vec![item, 1]), ("ran", vec![7]), ("queue", vec![item, 1]),
        ("last", vec![8]), ("free", vec![item])]);
    ANSWER.set(-1);
    assert_eq!(allocate_io_work_item(0xada), 0, "no memory");
}
"#;
