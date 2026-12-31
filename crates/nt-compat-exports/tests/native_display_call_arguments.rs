//! #1447: dxgkrnl rebuilds a display's configuration on a work item, so what it hands to the
//! miniport is on that thread's stack. Root knew the main stack only and refused those calls.

mod compiled_module;

const GUARD: &str = include_str!(
    "../../../components/ntos-executive/src/hosted_dxg_registration/output_guard.rs");
const DESCRIPTOR: &str = include_str!(
    "../../../components/ntos-executive/src/hosted_dxg_registration/device_descriptor.rs");
const BRIDGE: &str =
    include_str!("../../../components/ntos-executive/src/hosted_dxg_registration.rs");

#[test]
fn an_argument_may_be_on_the_stack_of_any_thread_of_the_library() {
    let module = format!(
        "use super::*;\npub mod output_guard {{\n{}\n}}\npub mod device_descriptor {{\n{}\n}}\n\
         pub use output_guard::*;",
        GUARD.replace("pub(super)", "pub").replace("//!", "//"),
        DESCRIPTOR.replace("pub(super)", "pub"));
    let layouts = include_str!("../../nt-hosted-runtime/src/dxg_registration.rs");
    let item = |from: &str, end: &str| {
        let start = layouts.find(from).unwrap_or_else(|| panic!("{from}"));
        &layouts[start..start + layouts[start..].find(end).unwrap() + end.len()]
    };
    let support = format!("{SUPPORT}\npub mod nt_hosted_runtime {{\n{}\n{}\n{}\n}}",
        item("#[derive(Clone, Copy, Debug, Eq, PartialEq)]\npub struct DxgDeviceDescriptorRequest", "\n}\n"),
        item("impl DxgDeviceDescriptorRequest", "\n}\n"),
        item("pub const fn dxg_query_output_regions_disjoint", "\n}\n"));
    compiled_module::run("display-call-arguments", &[], &support, &module, CASES);
}

#[test]
fn no_display_call_looks_at_the_main_stack_only() {
    for (name, source) in [
        ("registration", BRIDGE),
        ("allocation", include_str!("../../../components/ntos-executive/src/hosted_dxg_registration/allocation.rs")),
        ("context", include_str!("../../../components/ntos-executive/src/hosted_dxg_registration/device/context.rs")),
        ("device", include_str!("../../../components/ntos-executive/src/hosted_dxg_registration/device.rs")),
        ("process", include_str!("../../../components/ntos-executive/src/hosted_dxg_registration/process.rs")),
        ("recommendation", include_str!("../../../components/ntos-executive/src/hosted_dxg_registration/recommendation.rs")),
        ("vidpn", include_str!("../../../components/ntos-executive/src/hosted_dxg_registration/vidpn.rs")),
    ] {
        let compact: String = source.split_whitespace().collect();
        for only_main in ["component_to_exec_va_for_instance(record.provider_instance",
            "component_to_exec_va_for_instance(provider_instance", "FSD_STACK_VADDR"] {
            assert!(!compact.contains(only_main), "{name}: {only_main}");
        }
    }
}

const SUPPORT: &str = r#"
use std::cell::{Cell, RefCell};
use std::ptr::{read_unaligned, write_unaligned};
pub const STATUS_INVALID_PARAMETER: i32 = -1;
pub const STATUS_DEVICE_NOT_READY: i32 = -2;
pub const FSD_STACK_VADDR: u64 = 0x1_0000;
pub const FSD_STACK_BYTES: u64 = 0x1000;
pub const POOL: u64 = 0x5_0000;
pub const WORKER_STACK: u64 = 0x9_0000;
pub const PROVIDER_CALLBACK_STACK_QWORDS: usize = 8;
/// The memory of the library: its main stack, its pool and the stack of one worker of instance 26.
pub static mut MEMORY: [[u8; 0x1000]; 3] = [[0; 0x1000]; 3];
pub fn exec_base(area: usize) -> u64 { unsafe { &raw mut MEMORY[area] as u64 } }
pub type HostedDomainIdentity = u32;
pub type HostedDevicePointerRegistration = Fdo;
#[derive(Clone, Copy, PartialEq)] pub struct Fdo { pub generation: u64 }
impl Fdo { pub fn address(self) -> u64 { POOL } }
#[derive(Clone, Copy)] pub struct DriverInstance { pub exec_stack_va: u64 }
pub fn instance_domain_identity(_: DriverInstance) -> Option<u32> { Some(9) }
pub fn translate_component_range(address: u64, bytes: u64, base: u64, len: u64, exec: u64) -> Option<u64> {
    (address >= base && address + bytes <= base + len).then(|| exec + address - base)
}
thread_local! {
    /// Where root maps the worker's stack, while the worker exists.
    pub static WORKER: Cell<Option<u64>> = const { Cell::new(None) };
    pub static PINS: Cell<i32> = const { Cell::new(0) };
    /// The device object that the pool allocation is, if it is one.
    pub static DEVICE: Cell<Option<Fdo>> = const { Cell::new(None) };
}
pub fn hosted_worker_stack_exec_va(instance: usize, address: u64, bytes: u64) -> Option<u64> {
    if instance != 26 { return None; }
    translate_component_range(address, bytes, WORKER_STACK, 0x1000, WORKER.get()?)
}
pub fn component_to_exec_va_for_instance(_: usize, inst: DriverInstance, address: u64, bytes: u64) -> Option<u64> {
    translate_component_range(address, bytes, FSD_STACK_VADDR, FSD_STACK_BYTES, inst.exec_stack_va)
        .or_else(|| translate_component_range(address, bytes, POOL, 0x1000, exec_base(1)))
}
pub fn hosted_driver_component_object_exec_va(instance: usize, inst: DriverInstance, address: u64, bytes: u64) -> Option<u64> {
    component_to_exec_va_for_instance(instance, inst, address, bytes)
        .or_else(|| hosted_worker_stack_exec_va(instance, address, bytes))
}
pub unsafe fn copy_bytes(to: u64, from: u64, bytes: u64) {
    std::ptr::copy(from as *const u8, to as *mut u8, bytes as usize);
}
pub mod nt_io_manager { pub mod source_irp_auxiliary {
    #[derive(Clone, Copy, PartialEq)]
    pub struct SourcePoolAllocationIdentity { pub component_address: u64 }
} }
use nt_io_manager::source_irp_auxiliary::SourcePoolAllocationIdentity as Allocation;
pub struct Status; impl Status { pub fn raw(self) -> i32 { -3 } }
pub mod hosted_device_allocations {
    use super::*;
    pub struct TemporaryPoolPin;
    impl TemporaryPoolPin { pub fn allocation(&self) -> Allocation { Allocation { component_address: POOL } } }
    pub unsafe fn capture_range_allocation(_: DriverInstance, address: u64, bytes: u64) -> Result<Allocation, Status> {
        translate_component_range(address, bytes, POOL, 0x1000, 1).map(|_| Allocation { component_address: POOL }).ok_or(Status)
    }
    pub unsafe fn pin_temporary_pool_range(_: DriverInstance, _: u64, _: u64) -> Result<TemporaryPoolPin, Status> {
        // The memory of a device object belongs to the device.
        if DEVICE.get().is_some() { return Err(Status); }
        PINS.set(PINS.get() + 1); Ok(TemporaryPoolPin)
    }
    pub unsafe fn release_temporary_pool_pin(_: &mut TemporaryPoolPin) -> Result<(), Status> { PINS.set(PINS.get() - 1); Ok(()) }
    pub unsafe fn retire_owned_temporary_pool_allocation(_: &mut TemporaryPoolPin) -> Result<(), Status> { Ok(()) }
    pub fn retain_temporary_pool_pin_uncertain(_: &TemporaryPoolPin) {}
    pub fn temporary_pool_pin_uncertain(_: &TemporaryPoolPin) -> bool { false }
    pub unsafe fn write_temporary_pool_pin(_: &TemporaryPoolPin, offset: u64, bytes: &[u8]) -> Result<(), Status> {
        copy_bytes(exec_base(1) + offset, bytes.as_ptr() as u64, bytes.len() as u64); Ok(())
    }
}
pub struct Manager; impl Manager {
    pub fn hosted_device_pointer_registration(&self, _: u32, address: u64) -> Option<Fdo> {
        DEVICE.get().filter(|_| address == POOL)
    }
}
pub fn io_manager_mut() -> Manager { Manager }

#[derive(Clone, Copy)] pub struct HostedProviderMarshalWindow { pub exec_base: u64, pub component_base: u64, pub capacity: u64 }
#[derive(Clone, Copy)] pub struct HostedProviderCallbackRecord { pub provider_instance: usize, pub provider_domain: u32 }
pub unsafe fn provider_callback_marshal_window(window: HostedProviderMarshalWindow, bytes: u64, _: u64) -> Result<(u64, u64), i32> {
    if bytes <= window.capacity { Ok((bytes, bytes)) } else { Err(-4) }
}
pub struct Alias {
    pub blocked: bool,
    pub query_output: Option<module::DxgQueryOutputGuard>, pub query_nested: Option<module::DxgQueryOutputGuard>,
}
static mut ALIASES: Vec<Alias> = Vec::new();
pub unsafe fn pdo_aliases_mut() -> &'static mut Vec<Alias> { &mut *(&raw mut ALIASES) }
pub mod vidpn {
    pub unsafe fn admit_callback_alias(_: super::DriverInstance, _: super::HostedProviderCallbackRecord,
        _: super::DriverInstance, context: u64) -> Result<usize, i32> { if context == 0x77 { Ok(0) } else { Err(-5) } }
}
/// The miniport: it gets the arguments and answers.
pub type HostedProviderCallbackDispatcher<'a> = Box<dyn FnMut([u64; 4]) -> Result<u64, i32> + 'a>;
pub unsafe fn dispatch_dependent_provider_callback(dispatch: &mut HostedProviderCallbackDispatcher<'_>,
    _: HostedProviderCallbackRecord, _: DriverInstance, _: u64, arguments: [u64; 4], _: [u64; 8]) -> Result<u64, i32> {
    dispatch(arguments)
}
pub unsafe fn with_tail<'a>(dispatch: &mut HostedProviderCallbackDispatcher<'a>,
    call: impl FnOnce(&mut HostedProviderCallbackDispatcher<'a>) -> Result<u64, i32>,
    tail: impl FnOnce(&mut HostedProviderCallbackDispatcher<'a>, Result<u64, i32>) -> Result<u64, i32>) -> Result<u64, i32> {
    let result = call(dispatch); tail(dispatch, result)
}
"#;

const CASES: &str = r#"
const WINDOW: u64 = 0x7_0000;

/// One test: the memory is one table.
#[test]
fn a_descriptor_reaches_the_caller_on_any_of_its_stacks() { unsafe {
    let inst = DriverInstance { exec_stack_va: exec_base(0) };
    let record = HostedProviderCallbackRecord { provider_instance: 26, provider_domain: 9 };
    WORKER.set(Some(exec_base(2)));
    *pdo_aliases_mut() = vec![Alias { blocked: false, query_output: None, query_nested: None }];
    let exec = |address| hosted_driver_component_object_exec_va(26, inst, address, 1).unwrap();
    let mut room = [0u8; 256];
    let window = HostedProviderMarshalWindow { exec_base: room.as_mut_ptr() as u64, component_base: WINDOW, capacity: 256 };
    let ask = |request: u64, buffer: u64, context: u64, answer: Result<u64, i32>| {
        write_unaligned(exec(request) as *mut [u32; 2], [128, 4]);
        write_unaligned((exec(request) + 8) as *mut u64, buffer);
        copy_bytes(exec(buffer), b"old!".as_ptr() as u64, 4);
        let mut miniport: HostedProviderCallbackDispatcher = Box::new(move |arguments| {
            assert_eq!(arguments, [0x77, 5, WINDOW, 0]);
            assert_eq!(read_unaligned(window.exec_base as *const [u32; 2]), [128, 4]);
            assert_eq!(read_unaligned((window.exec_base + 8) as *const u64), WINDOW + 16);
            assert_eq!(std::slice::from_raw_parts((window.exec_base + 16) as *const u8, 4), b"old!");
            copy_bytes(window.exec_base + 16, b"EDID".as_ptr() as u64, 4);
            answer
        });
        let result = module::device_descriptor::query(&mut miniport, window, inst, record, inst, 0, context, 5, request);
        let read = std::slice::from_raw_parts(exec(buffer) as *const u8, 4).to_vec();
        assert_eq!(read_unaligned((exec(request) + 8) as *const u64), buffer, "the caller's own address stays");
        (result, read)
    };
    let main = FSD_STACK_VADDR + 0x100;
    let worker = WORKER_STACK + 0x100;
    for (request, buffer) in [(main, main + 0x40), (worker, worker + 0x40), (worker, POOL + 0x20), (main, POOL + 0x20)] {
        assert_eq!(ask(request, buffer, 0x77, Ok(0)), (Ok(0), b"EDID".to_vec()));
        assert!(!pdo_aliases_mut()[0].blocked);
        // A refusal of the miniport is the caller's answer, and nothing is written.
        assert_eq!(ask(request, buffer, 0x77, Ok(0xc01d_0001)), (Ok(0xc01d_0001), b"old!".to_vec()));
        assert!(!pdo_aliases_mut()[0].blocked);
    }
    // dxgkrnl keeps the EDID in the extension of the child's own device object.
    DEVICE.set(Some(Fdo { generation: 2 }));
    assert_eq!(ask(worker, POOL + 0x20, 0x77, Ok(0)), (Ok(0), b"EDID".to_vec()));
    DEVICE.set(None);
    assert_eq!(PINS.get(), 0);
    assert_eq!(ask(main, main, 0x77, Ok(0)).0.is_err(), true, "the buffer lies in the request");
    assert_eq!(ask(main, main + 0x40, 0x78, Ok(0)).0, Err(-5), "no such adapter");

    // The thread must still be the same one when the answer comes.
    let guard = module::DxgQueryOutputGuard::capture(26, inst, 9, worker, 4).ok().unwrap();
    assert!(guard.live(inst, 9) && !guard.live(inst, 8));
    assert!(guard.write_bytes(25, inst, 9, b"EDID").is_err());
    WORKER.set(Some(exec_base(1)));
    assert!(!guard.live(inst, 9) && guard.write_bytes(26, inst, 9, b"EDID").is_err());
    WORKER.set(None);
    assert!(!guard.live(inst, 9));
    assert!(module::DxgQueryOutputGuard::capture(26, inst, 9, worker, 4).is_err());

    // A miniport that never came back keeps the adapter.
    WORKER.set(Some(exec_base(2)));
    assert_eq!(ask(worker, POOL + 0x20, 0x77, Err(-7)), (Err(-7), b"old!".to_vec()));
    assert!(pdo_aliases_mut()[0].blocked && PINS.get() == 1);
} }
"#;
