//! A section of a file on a driver's volume: the requests root sends for it name the thread that
//! maps the file. The driver's backend refused every request with a thread (#1404).

#[path = "../../../components/ntos-executive/src/hosted_request_caller.rs"]
mod hosted_request_caller;

use hosted_request_caller::of as caller_of;
use nt_process::{ProcessManager, ThreadId, STATUS_INVALID_HANDLE};
use nt_types::AccessMode;

fn processes() -> (ProcessManager, ThreadId, ThreadId) {
    let mut pm = ProcessManager::new();
    let system = pm.create_process("System", None, None);
    let system_thread = pm.create_thread(system, 0, 0, true).unwrap();
    pm.designate_initial_system(system, system_thread).unwrap();
    let client = pm.create_process("cmd.exe", None, None);
    let thread = pm.create_thread(client, 0, 0, false).unwrap();
    (pm, system_thread, thread)
}

#[test]
fn a_request_is_the_kernels_for_the_thread_it_names() {
    let (pm, _, thread) = processes();
    let caller = caller_of(&pm, thread.into()).unwrap();
    assert_eq!(caller.original_thread(), pm.thread_lifetime(thread).unwrap());
    assert_eq!(caller.mode(), AccessMode::KernelMode);
}

#[test]
fn a_request_without_a_thread_is_the_systems() {
    let (pm, system_thread, _) = processes();
    let caller = caller_of(&pm, 0).unwrap();
    assert_eq!(caller.original_thread(), pm.thread_lifetime(system_thread).unwrap());
    assert_eq!(caller.mode(), AccessMode::KernelMode);
}

#[test]
fn a_thread_that_is_not_there_has_no_request() {
    let (pm, _, _) = processes();
    for tid in [0x7ff0, u64::MAX] {
        assert_eq!(caller_of(&pm, tid).unwrap_err(), STATUS_INVALID_HANDLE);
    }
}

#[test]
fn the_backend_of_a_driver_admits_requests_of_threads() {
    let launch = include_str!("../../../components/ntos-executive/src/driver_launch.rs");
    let start = launch.find("impl DriverDispatchBackend for HostedDriverBackend {").unwrap();
    let dispatch = &launch[start..];
    let dispatch = &dispatch[..dispatch.find("    fn dispatch_pnp_irp(").unwrap()];
    assert!(dispatch.contains("hosted_request_caller::of(pm, irp.requestor_tid)"));
    assert!(!dispatch.contains("initial_system_driver_caller"));
}
