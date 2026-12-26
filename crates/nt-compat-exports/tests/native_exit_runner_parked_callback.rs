//! While a kernel job's runner owns the root, a queued callback that was already parked has no
//! other driver. The runner settles it, or the job can wait for that callback's driver forever.
#[path = "support/create_name_fixture.rs"]
mod fixture;

const KERNEL: &str =
    include_str!("../../../components/ntos-executive/src/kernel_provider_activation.rs");

fn item(signature: &str) -> &'static str {
    let start = KERNEL.find(signature).expect(signature);
    let end = KERNEL[start..].find("\n}\n").unwrap() + start + 3;
    &KERNEL[start..end]
}

#[test]
fn the_runner_settles_parked_callbacks_and_reconsiders_its_job() {
    fixture::run(&HARNESS.replace("/* settle */", item("unsafe fn settle_parked_callbacks(")));
}

#[test]
fn the_step_runs_before_the_runner_sleeps() {
    let runner = item("unsafe fn drive_kernel_job(");
    let settle = runner.find("if settle_parked_callbacks(caller)? { continue; }").unwrap();
    assert!(runner.find("redrive_nested_hosted_file_work()").unwrap() < settle);
    assert!(settle < runner.find("component_resume::prepare_receive(").unwrap());
}

const HARNESS: &str = r#"
use std::cell::Cell;
thread_local! {
    static UNSETTLED: Cell<u32> = const { Cell::new(0) };
    static STUCK: Cell<bool> = const { Cell::new(false) };
    static FAULT: Cell<bool> = const { Cell::new(false) };
    static PASSES: Cell<u32> = const { Cell::new(0) };
    static STOPS: Cell<u32> = const { Cell::new(0) };
}
#[derive(Clone, Copy)] struct KernelProviderCaller;
mod nt_process { pub const STATUS_UNSUCCESSFUL: u32 = 0xc000_0001; }
mod driver_launch {
    pub unsafe fn unsettled_queued_callback() -> bool { super::UNSETTLED.get() != 0 }
}
mod source_work {
    pub fn trace_stop(_: super::KernelProviderCaller, _: &[u8], _: u32) {
        super::STOPS.set(super::STOPS.get() + 1);
    }
}
enum ConnectPumpSettlement { Settled, Retained, Fault(u32) }
unsafe fn settle_queued_callbacks() -> ConnectPumpSettlement {
    PASSES.set(PASSES.get() + 1);
    if FAULT.get() { return ConnectPumpSettlement::Fault(1); }
    if STUCK.get() { return ConnectPumpSettlement::Retained; }
    UNSETTLED.set(0);
    ConnectPumpSettlement::Settled
}
// The activation file is a child module of the service loop's file.
mod activation {
use super::*;
pub /* settle */
}
use activation::settle_parked_callbacks;

#[test]
fn nothing_is_driven_without_a_parked_callback() {
    assert_eq!(unsafe { settle_parked_callbacks(KernelProviderCaller) }, Ok(false));
    assert_eq!(PASSES.get(), 0);
}

#[test]
fn a_settled_callback_sends_the_runner_back_to_its_job() {
    UNSETTLED.set(2);
    assert_eq!(unsafe { settle_parked_callbacks(KernelProviderCaller) }, Ok(true));
    assert_eq!(PASSES.get(), 1);
}

#[test]
fn a_callback_that_cannot_move_lets_the_runner_sleep() {
    UNSETTLED.set(1);
    STUCK.set(true);
    assert_eq!(unsafe { settle_parked_callbacks(KernelProviderCaller) }, Ok(false));
}

#[test]
fn a_broken_callback_owner_stops_the_runner() {
    UNSETTLED.set(1);
    FAULT.set(true);
    assert_eq!(unsafe { settle_parked_callbacks(KernelProviderCaller) }, Err(0xc000_0001));
    assert_eq!(STOPS.get(), 1);
}
"#;
