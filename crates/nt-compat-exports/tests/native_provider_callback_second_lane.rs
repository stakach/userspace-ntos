//! #1269: KVM 52827660767. ne2000 completes a send inside its send handler, so `ndis.sys` calls
//! tcpip's completion handler while tcpip is still parked in `NdisSend`. Every such call was
//! refused, tcpip never got its packets back, and DHCP answers were lost.

mod compiled_module;

const DRIVER: &str = include_str!("../../../components/ntos-executive/src/driver_launch.rs");
const LANE: &str = include_str!("../../../components/ntos-executive/src/hosted_provider_export_lane.rs");

fn function<'a>(source: &'a str, name: &str) -> &'a str {
    let start = source.find(&format!("unsafe fn {name}(")).unwrap_or_else(|| panic!("{name}"));
    &source[start..start + source[start..].find("\n}\n").unwrap() + 3]
}

#[test]
fn a_library_reaches_a_driver_that_waits_in_it() {
    compiled_module::run("provider-callback-lane", &[], SUPPORT,
        include_str!("../../../components/ntos-executive/src/hosted_provider_callback_lane.rs"),
        CASES);
}

#[test]
fn a_worker_is_in_use_from_the_call_until_it_ends() {
    let module = format!("use super::*;\npub {}\npub {}",
        function(LANE, "enter_callback"), function(LANE, "finish_callback"));
    compiled_module::run("provider-callback-worker", &[], WORKER_SUPPORT, &module, WORKER_CASES);
}

#[test]
fn the_lane_exists_before_the_first_call_and_only_serves_a_busy_driver() {
    let commit = DRIVER.find("commit_instance_executable_thunk(provider_instance, reservation)\n    {").unwrap();
    assert!(DRIVER[commit..commit + 700].contains("hosted_provider_callback_lane::queue(record);"));
    let service = function(DRIVER, "service_hosted_provider_callback_service");
    let at = |needle: &str| service.find(needle).unwrap_or_else(|| panic!("missing {needle}"));
    assert!(at("!component_target_free(record.dependent_instance)")
        < at("hosted_provider_callback_lane::target(record, dependent_inst)"));
    // The adapters and the IRQL of the call use the bank that was chosen.
    assert!(at("target_exact = Some(window)") < at("marshal_window_source.resolve("));
    assert!(at("marshal_window_source.is_legacy_shared_bank()") < at("target_exact = Some(window)"),
        "the call's IRQL is written for the second lane too");
    let execute = function(LANE, "execute");
    assert!(execute.contains(
        "FSD_DISPATCH_PROVIDER_CALLBACK => component_dispatch_provider_callback_with_bank(shared, jb)"));
}

const SUPPORT: &str = r#"
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct DriverInstance { pub exec_shared_va: u64, pub cnode: u64, pub pml4: u64 }
#[derive(Clone, Copy)]
pub struct HostedProviderCallbackRecord {
    pub provider_instance: usize, pub dependent_instance: usize, pub provider_publication_cookie: u64,
}
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct HostedProviderObjectOwner(pub usize, pub usize);
pub fn hosted_provider_object_owner_for_pair(library: usize, driver: usize)
    -> Option<HostedProviderObjectOwner> { (library != 0).then_some(HostedProviderObjectOwner(library, driver)) }
pub const SH_PROVIDER_EXPORT_MARSHAL_BASE: u64 = 0x800;
pub const SH_PROVIDER_EXPORT_MARSHAL_BYTES: u64 = 0x400;
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct HostedProviderMarshalWindow(pub u64, pub u64, pub u64);
impl HostedProviderMarshalWindow {
    pub fn new(component: u64, executive: u64, bytes: u64) -> Option<Self> { Some(Self(component, executive, bytes)) }
}
pub mod hosted_dxg_registration {
    use super::*;
    thread_local! { pub static IN_CALL: std::cell::Cell<bool> = const { std::cell::Cell::new(false) }; }
    pub unsafe fn adapter_in_call(_: HostedProviderCallbackRecord) -> bool { IN_CALL.get() }
}
pub mod hosted_provider_export_lane {
    use super::*;
    #[derive(Clone, Copy, Debug, PartialEq)] pub enum Caller { Library(usize) }
    #[derive(Clone, Copy, Debug, PartialEq)] pub enum PrepareState { Ready, Pending, Fenced }
    thread_local! {
        pub static STATE: std::cell::Cell<Result<PrepareState, i32>> = const { std::cell::Cell::new(Ok(PrepareState::Ready)) };
        pub static PREPARED: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    }
    pub struct Selection { pub component_shared: u64, pub executive_shared: u64, pub cnode: u64 }
    fn check(driver: usize, caller: Caller, owner: HostedProviderObjectOwner, publication: u64) {
        // The worker belongs to the driver, for calls of its library.
        assert_eq!((driver, caller, owner, publication), (14, Caller::Library(5), HostedProviderObjectOwner(5, 14), 6));
    }
    pub unsafe fn prepare(driver: usize, caller: Caller, owner: HostedProviderObjectOwner, publication: u64)
        -> Result<PrepareState, i32> {
        check(driver, caller, owner, publication);
        PREPARED.set(PREPARED.get() + 1);
        STATE.get()
    }
    pub unsafe fn select(driver: usize, caller: Caller, owner: HostedProviderObjectOwner, publication: u64)
        -> Option<Selection> {
        check(driver, caller, owner, publication);
        assert_eq!(STATE.get(), Ok(PrepareState::Ready), "only a ready lane is selected");
        Some(Selection { component_shared: 0x7000, executive_shared: 0x9000, cnode: 77 })
    }
}
"#;

const CASES: &str = r#"
use hosted_provider_export_lane::{PrepareState, PREPARED, STATE};
const RECORD: HostedProviderCallbackRecord =
    HostedProviderCallbackRecord { provider_instance: 5, dependent_instance: 14, provider_publication_cookie: 6 };
const DRIVER: DriverInstance = DriverInstance { exec_shared_va: 0x1000, cnode: 3, pml4: 8 };

#[test]
fn the_call_gets_the_bank_and_the_capabilities_of_the_second_lane() {
    let (driver, window) = unsafe { module::target(RECORD, DRIVER) }.unwrap();
    assert_eq!(driver, DriverInstance { exec_shared_va: 0x9000, cnode: 77, pml4: 8 });
    assert_eq!(window, HostedProviderMarshalWindow(0x7800, 0x9800, 0x400));
}

#[test]
fn a_lane_that_is_not_ready_serves_no_call() {
    for state in [Ok(PrepareState::Pending), Ok(PrepareState::Fenced), Err(-1)] {
        STATE.set(state);
        assert!(unsafe { module::target(RECORD, DRIVER) }.is_none());
    }
}

/// #1447: two threads of dxgkrnl ask the same miniport; the second has to try again.
#[test]
fn an_adapter_that_is_in_a_call_gets_no_second_one() {
    hosted_dxg_registration::IN_CALL.set(true);
    assert!(unsafe { module::target(RECORD, DRIVER) }.is_none());
    hosted_dxg_registration::IN_CALL.set(false);
    assert!(unsafe { module::target(RECORD, DRIVER) }.is_some());
}

#[test]
fn a_registration_queues_the_lane() {
    STATE.set(Ok(PrepareState::Pending));
    unsafe { module::queue(RECORD) };
    assert_eq!(PREPARED.get(), 1);
    // A pair that no longer exists gets none.
    unsafe { module::queue(HostedProviderCallbackRecord { provider_instance: 0, ..RECORD }) };
    assert_eq!(PREPARED.get(), 1);
}
"#;

const WORKER_SUPPORT: &str = r#"
#[derive(Clone, Copy, Debug, PartialEq)] pub enum Phase { Ready, Entered, Uncertain }
#[derive(Clone, Copy)] pub enum Caller { Hosted(usize), Library(usize) }
pub struct Lane { pub provider: usize, pub caller: Caller, pub ordinal: u64, pub executive_shared: u64, pub phase: Phase }
pub static mut LANES: Vec<Lane> = Vec::new();
pub mod spawn_hosts {
    #[derive(Debug, PartialEq)] pub enum InitialAction { ReplyRequest }
    #[derive(Default)] pub struct Caps { pub io_port_faults: bool }
    pub struct PumpChannel { pub caps: Caps, pub worker: u64 }
    pub struct PumpResult { pub completed: bool, pub status: i32, pub refused_before_entry: bool }
}
pub mod nt_hosted_runtime {
    #[derive(PartialEq)] pub enum HostedProviderExportWorkerPhase { Ready, Uncertain }
    pub enum HostedProviderExportPumpEnd { Returned { completed: bool, status: i32 } }
    pub fn hosted_provider_export_worker_phase(end: HostedProviderExportPumpEnd) -> HostedProviderExportWorkerPhase {
        let HostedProviderExportPumpEnd::Returned { completed, status } = end;
        if completed && status == 0 { HostedProviderExportWorkerPhase::Ready } else { HostedProviderExportWorkerPhase::Uncertain }
    }
}
pub unsafe fn worker(_: usize, ordinal: u64) -> Option<u64> { Some(ordinal) }
pub unsafe fn channel(_: usize, worker: u64, _: spawn_hosts::InitialAction) -> Result<spawn_hosts::PumpChannel, u32> {
    Ok(spawn_hosts::PumpChannel { caps: Default::default(), worker })
}
pub unsafe fn shared_has_port_resources(shared: u64) -> bool { shared == 0x9000 }
"#;

const WORKER_CASES: &str = r#"
use spawn_hosts::PumpResult;
fn phase(index: usize) -> Phase { unsafe { (&*core::ptr::addr_of!(LANES))[index].phase } }

/// One test: the lanes are one table.
#[test]
fn it_is_entered_once_and_freed_by_its_own_end() {
    unsafe {
        *core::ptr::addr_of_mut!(LANES) = vec![
            Lane { provider: 14, caller: Caller::Hosted(3), ordinal: 1, executive_shared: 0x8000, phase: Phase::Ready },
            Lane { provider: 14, caller: Caller::Library(5), ordinal: 2, executive_shared: 0x9000, phase: Phase::Ready },
        ];
        // The other lane of this driver serves exports.
        assert!(module::enter_callback(14, 0x8000).is_none());
        assert!(module::enter_callback(13, 0x9000).is_none());

        for (end, after) in [
            (PumpResult { completed: true, status: 0, refused_before_entry: false }, Phase::Ready),
            (PumpResult { completed: false, status: -5, refused_before_entry: true }, Phase::Ready),
            (PumpResult { completed: false, status: 0, refused_before_entry: false }, Phase::Uncertain),
        ] {
            let ch = module::enter_callback(14, 0x9000).unwrap();
            assert_eq!((ch.worker, ch.caps.io_port_faults, phase(1)), (2, true, Phase::Entered));
            assert!(module::enter_callback(14, 0x9000).is_none(), "in use");
            // The end of a call on the main lane is not this one's.
            module::finish_callback(0x1000, &end);
            assert_eq!(phase(1), Phase::Entered);
            module::finish_callback(0x9000, &end);
            assert_eq!(phase(1), after);
        }
        assert!(module::enter_callback(14, 0x9000).is_none(), "an unfinished call keeps it");
        assert_eq!(phase(0), Phase::Ready);
    }
}
"#;
