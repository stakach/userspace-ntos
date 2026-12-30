//! The control path between `ndis.sys` and an NDIS 6 miniport (#1164): what the driver registers,
//! which device each call is about, and who owns what is passed.

mod compiled_module;

const NATIVE: &str = include_str!("../../../components/ntos-executive/src/hosted_ndis6.rs");

#[test]
fn structures_cross_and_every_call_finds_its_device() {
    compiled_module::run("ndis6-control", &["nt_ndis_miniport"], SUPPORT, NATIVE, CASES);
}

const SUPPORT: &str = r#"
use std::sync::{Mutex, MutexGuard};

pub mod nt_hosted_runtime {
    #[derive(Clone, Copy)]
    pub enum Ndis6Argument {
        DriverCharacteristics, AdapterAttributes, ScatterGatherDescription,
        InterruptCharacteristics { context_arg: u8 }, StatusIndication, LentOidRequest,
    }
}
pub mod allocator { pub fn enter_durable() {} }

pub const STATUS_SUCCESS: i32 = 0;
pub const STATUS_INVALID_PARAMETER: i32 = 0xC000_000Du32 as i32;
pub const STATUS_INVALID_DEVICE_REQUEST: i32 = 0xC000_0010u32 as i32;
pub const STATUS_DEVICE_NOT_READY: i32 = 0xC000_00A3u32 as i32;
pub const STATUS_INSUFFICIENT_RESOURCES: i32 = 0xC000_009Au32 as i32;
pub const STATUS_NOT_SUPPORTED: i32 = 0xC000_00BBu32 as i32;
pub const STATUS_DEVICE_BUSY: i32 = 0x8000_0011u32 as i32;
pub const HOSTED_PROVIDER_EXPORT_ARG_CAP: usize = 12;
pub const PROVIDER_CALLBACK_STACK_QWORDS: usize = 8;
pub const HOSTED_PROVIDER_CALLBACK_KIND_NDIS6_MINIPORT: u8 = 6;
pub const HOSTED_PROVIDER_CALLBACK_KIND_NDIS6_INTERRUPT: u8 = 7;
pub const HOSTED_PROVIDER_CALLBACK_PARENT_KIND_MINIPORT: u8 = 1;
pub const HOSTED_PROVIDER_CALLBACK_PARENT_KIND_NDIS6_INTERRUPT: u8 = 4;

/// Each driver sees 64 KiB at its own address: a window first, then what the test puts there, then
/// the pool.
pub const NDIS: usize = 1;
pub const DRIVER: usize = 2;
pub const SPAN: u64 = 0x1_0000;
pub const POOL: u64 = 0x8000;
pub fn base(instance: usize) -> u64 { instance as u64 * 0x1000_0000 }

#[derive(Clone, Copy)]
pub struct DriverInstance { pub index: usize, pub ready: bool }
#[derive(Clone, Copy)]
pub struct HostedDeviceBinding { pub device_id: u64 }
#[derive(Clone, Copy)]
pub struct HostedProviderCallbackRecord {
    pub provider_instance: usize, pub dependent_instance: usize,
    pub callback_kind: u8, pub callback_offset: u64,
}

pub struct World {
    pub memory: [Vec<u8>; 3],
    pub ready: bool,
    pub device: Option<u64>,
    pub pool: Vec<u64>,
    pub next: u64,
    pub routines: Vec<(u64, u64, u8)>,
    pub parents: Vec<(u8, usize)>,
    pub retired: Vec<(u8, u64)>,
}
pub static mut WORLD: Option<World> = None;
pub fn world() -> &'static mut World { unsafe { (*std::ptr::addr_of_mut!(WORLD)).as_mut().unwrap() } }
static LOCK: Mutex<()> = Mutex::new(());
pub fn start() -> MutexGuard<'static, ()> {
    let guard = LOCK.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    unsafe { WORLD = Some(World {
        memory: [Vec::new(), vec![0; SPAN as usize], vec![0; SPAN as usize]],
        ready: true, device: Some(7), pool: Vec::new(), next: POOL, routines: Vec::new(),
        parents: Vec::new(), retired: Vec::new(),
    }) };
    guard
}
pub fn instance(index: usize) -> Option<DriverInstance> {
    Some(DriverInstance { index, ready: index != DRIVER || world().ready })
}
pub fn component_to_exec_va_for_instance(
    instance: usize, _: DriverInstance, address: u64, bytes: u64) -> Option<u64> {
    let offset = address.checked_sub(base(instance))?;
    (offset.checked_add(bytes)? <= SPAN)
        .then(|| world().memory[instance].as_mut_ptr() as u64 + offset)
}
pub unsafe fn copy_bytes(to: u64, from: u64, bytes: u64) {
    std::ptr::copy_nonoverlapping(from as *const u8, to as *mut u8, bytes as usize)
}
pub unsafe fn hosted_instance_pool_alloc(inst: DriverInstance, bytes: u64) -> Option<u64> {
    assert_eq!(inst.index, DRIVER);
    let world = world();
    let address = base(DRIVER) + world.next;
    world.next += (bytes + 15) & !15;
    assert!(world.next <= SPAN);
    world.pool.push(address);
    Some(address)
}
pub unsafe fn hosted_instance_pool_free(_: DriverInstance, address: u64) -> bool {
    let index = world().pool.iter().position(|block| *block == address).expect("freed twice");
    world().pool.remove(index);
    true
}
pub unsafe fn current_hosted_device_dispatch_binding(_: usize) -> Option<HostedDeviceBinding> {
    world().device.map(|device_id| HostedDeviceBinding { device_id })
}
pub unsafe fn hosted_provider_device_binding(
    _: usize, _: usize, device_id: u64) -> Option<HostedDeviceBinding> {
    Some(HostedDeviceBinding { device_id })
}

#[derive(Clone, Copy)]
pub struct HostedProviderMarshalWindow { pub component_base: u64, pub exec_base: u64, pub capacity: u64 }
impl HostedProviderMarshalWindow {
    pub fn of(instance: usize) -> Self {
        Self { component_base: base(instance), exec_base: world().memory[instance].as_ptr() as u64, capacity: 0x800 }
    }
    pub fn component_to_exec(self, address: u64, bytes: u64) -> Option<u64> {
        let offset = address.checked_sub(self.component_base)?;
        (offset + bytes <= self.capacity).then_some(self.exec_base + offset)
    }
}
#[derive(Clone, Copy)]
pub struct HostedProviderMarshalWindowSource;
impl HostedProviderMarshalWindowSource {
    pub fn source_windows(self) -> [Option<HostedProviderMarshalWindow>; 2] { [None; 2] }
}
pub unsafe fn provider_callback_marshal_window(
    _: HostedProviderMarshalWindow, payload: u64, cells: u64) -> Result<(u64, u64), i32> {
    Ok((payload, cells * 8))
}
pub fn provider_marshal_align8(value: u64) -> Option<u64> { Some((value + 7) & !7) }

#[derive(Default)]
pub struct ProviderMarshalState {
    pub source_windows: [Option<HostedProviderMarshalWindow>; 2],
    pub cursor: u64,
    pub callback_parent_construction_index: usize,
    pub ndis6_context: Option<module::NamedContext>,
    pub answers: Vec<(u64, u64, u64)>,
}
pub fn provider_marshal_add_copyout(
    state: &mut ProviderMarshalState, to: u64, from: u64, bytes: u64) -> Option<()> {
    state.answers.push((to, from, bytes));
    Some(())
}
pub struct Thunk { pub binding: usize, pub run_va: u64 }
pub unsafe fn provider_marshal_emit_callback_thunk(
    _: usize, _: usize, target: u64, offset: u64, kind: u8) -> Result<Thunk, i32> {
    world().routines.push((target, offset, kind));
    Ok(Thunk { binding: 0, run_va: 0xF000_0000 + offset })
}
pub unsafe fn reserve_hosted_provider_callback_parent(_: usize, _: usize, kind: u8) -> Result<usize, i32> {
    world().parents.push((kind, 0));
    Ok(world().parents.len() - 1)
}
pub unsafe fn retain_hosted_provider_callback_parent_binding(index: usize, _: usize) -> bool {
    world().parents[index].1 += 1;
    true
}
pub unsafe fn release_instance_executable_thunk_binding(_: usize, _: bool) -> bool { true }
pub unsafe fn retire_hosted_provider_callback_parent_by_handle(
    _: usize, _: usize, kind: u8, handle: u64) -> bool {
    world().retired.push((kind, handle));
    true
}

pub type HostedProviderCallbackDispatcher<'a> = dyn FnMut([u64; 4], u64) -> Result<u64, i32> + 'a;
pub unsafe fn dispatch_dependent_provider_callback(
    dispatch: &mut HostedProviderCallbackDispatcher<'_>, _: HostedProviderCallbackRecord,
    _: DriverInstance, _: u64, args: [u64; 4], stack: [u64; PROVIDER_CALLBACK_STACK_QWORDS],
) -> Result<u64, i32> {
    dispatch(args, stack[0])
}
pub unsafe fn with_tail(
    dispatch: &mut HostedProviderCallbackDispatcher<'_>,
    body: impl FnOnce(&mut HostedProviderCallbackDispatcher<'_>) -> Result<u64, i32>,
    tail: impl FnOnce(&mut HostedProviderCallbackDispatcher<'_>, Result<u64, i32>) -> Result<u64, i32> + 'static,
) -> Result<u64, i32> {
    let result = body(dispatch);
    tail(dispatch, result)
}
"#;

const CASES: &str = r#"
use module::*;
use nt_hosted_runtime::Ndis6Argument::{self, *};
use nt_ndis_miniport::{DriverHandler, InterruptHandler};

/// Where a test puts its structures, in either memory.
const PLACE: u64 = 0x1000;

fn put(instance: usize, at: u64, bytes: &[u8]) {
    let at = (at - base(instance)) as usize;
    world().memory[instance][at..at + bytes.len()].copy_from_slice(bytes);
}
fn put_u64(instance: usize, at: u64, value: u64) { put(instance, at, &value.to_le_bytes()); }
fn put_u32(instance: usize, at: u64, value: u32) { put(instance, at, &value.to_le_bytes()); }
fn get<const N: usize>(instance: usize, at: u64) -> [u8; N] {
    let at = (at - base(instance)) as usize;
    world().memory[instance][at..at + N].try_into().unwrap()
}
fn get_u64(instance: usize, at: u64) -> u64 { u64::from_le_bytes(get(instance, at)) }
fn get_u32(instance: usize, at: u64) -> u32 { u32::from_le_bytes(get(instance, at)) }
fn object(instance: usize, kind: u8, size: u16) -> u64 {
    let at = base(instance) + PLACE;
    let [low, high] = size.to_le_bytes();
    put(instance, at, &[kind, 1, low, high]);
    at
}

fn prepare(argument: Ndis6Argument, args: &[u64], index: usize) -> (ProviderMarshalState, Result<u64, i32>) {
    let mut all = [0; HOSTED_PROVIDER_EXPORT_ARG_CAP];
    all[..args.len()].copy_from_slice(args);
    let mut state = ProviderMarshalState::default();
    let window = HostedProviderMarshalWindow::of(NDIS);
    let result = unsafe {
        prepare_argument(&mut state, argument, NDIS, DRIVER, instance(DRIVER).unwrap(), window, &all, index)
    };
    (state, result)
}
fn record(kind: u8, offset: u64) -> HostedProviderCallbackRecord {
    HostedProviderCallbackRecord {
        provider_instance: NDIS, dependent_instance: DRIVER, callback_kind: kind, callback_offset: offset }
}
fn call(
    record: HostedProviderCallbackRecord, args: [u64; 4], fifth: u64,
    mut driver: impl FnMut([u64; 4], u64) -> Result<u64, i32>,
) -> Result<u64, i32> {
    let window = HostedProviderMarshalWindow::of(DRIVER);
    let mut stack = [0; PROVIDER_CALLBACK_STACK_QWORDS];
    stack[0] = fifth;
    unsafe {
        service_callback(&mut driver, window, HostedProviderMarshalWindowSource, NDIS,
            instance(NDIS).unwrap(), record, instance(DRIVER).unwrap(), 0, args, stack)
    }
}
fn routine(handler: DriverHandler) -> HostedProviderCallbackRecord { record(6, handler.offset()) }
fn interrupt(handler: InterruptHandler) -> HostedProviderCallbackRecord { record(7, handler.offset()) }
fn device(record: HostedProviderCallbackRecord, context: u64) -> Result<u64, i32> {
    let inherited = world().device.map(|device_id| HostedDeviceBinding { device_id });
    unsafe { callback_device(record, context, inherited) }.map(|binding| binding.device_id)
}
fn begin() -> std::sync::MutexGuard<'static, ()> {
    let guard = start();
    unsafe { forget_instance(DRIVER) };
    guard
}
/// The driver names its adapter context, for the device now being started.
fn name_adapter(context: u64) {
    let attributes = object(DRIVER, 0x9E, 32);
    put_u64(DRIVER, attributes + 8, context);
    let (state, shown) = prepare(AdapterAttributes, &[0x55, attributes], 1);
    shown.unwrap();
    unsafe { attributes_set(&state) }.unwrap();
}

#[test]
fn a_registration_gives_ndis_its_own_routines() {
    let _guard = begin();
    let given = object(DRIVER, 0x8A, 136);
    put_u64(DRIVER, given + DriverHandler::Initialize.offset(), 0x1111);
    put_u64(DRIVER, given + DriverHandler::Halt.offset(), 0x2222);
    let (state, shown) = prepare(DriverCharacteristics, &[0, 0, 0, given], 3);
    let shown = shown.unwrap();
    assert_eq!(world().routines, [(0x1111, 24, 6), (0x2222, 32, 6)]);
    assert_eq!(world().parents, [(1, 2)]);
    assert_eq!(state.callback_parent_construction_index, 0);
    assert_eq!(get_u64(NDIS, shown + 24), 0xF000_0018);
    assert_eq!(get_u64(NDIS, shown + 40), 0);
    assert_eq!(get_u64(DRIVER, given + 24), 0x1111);

    put_u64(DRIVER, given + DriverHandler::SetOptions.offset(), 0x3333);
    assert_eq!(prepare(DriverCharacteristics, &[0, 0, 0, given], 3).1, Err(STATUS_NOT_SUPPORTED));
    assert_eq!(world().parents.len(), 1);
}

#[test]
fn an_adapter_context_stands_for_the_device_that_was_starting() {
    let _guard = begin();
    let attributes = object(DRIVER, 0x9E, 32);
    put_u64(DRIVER, attributes + 8, 0xC0);
    let halt = routine(DriverHandler::Halt);
    let (state, shown) = prepare(AdapterAttributes, &[0x55, attributes], 1);
    shown.unwrap();
    // `ndis.sys` has not agreed yet.
    assert_eq!(device(halt, 0xC0), Err(STATUS_INVALID_DEVICE_REQUEST));
    unsafe { attributes_set(&state) }.unwrap();
    world().device = Some(8);
    name_adapter(0xD0);
    world().device = None;
    assert_eq!(device(halt, 0xC0), Ok(7));
    assert_eq!(device(halt, 0xD0), Ok(8));
    assert_eq!(device(halt, 0xE0), Err(STATUS_INVALID_DEVICE_REQUEST));
    // Without a device nothing can be named, and `MiniportInitializeEx` has only the one started.
    assert_eq!(prepare(AdapterAttributes, &[0x55, attributes], 1).1, Err(STATUS_INVALID_DEVICE_REQUEST));
    let initialize = routine(DriverHandler::Initialize);
    assert_eq!(device(initialize, 0xC0), Err(STATUS_INVALID_DEVICE_REQUEST));
    world().device = Some(9);
    assert_eq!(device(initialize, 0xC0), Ok(9));
    assert_eq!(device(routine(DriverHandler::Pause), 0xC0), Ok(7));
}

#[test]
fn an_adapter_context_ends_with_halt_and_with_a_failed_start() {
    let _guard = begin();
    let halt = routine(DriverHandler::Halt);
    name_adapter(0xC0);
    assert_eq!(call(routine(DriverHandler::CancelSend), [0xC0, 5, 0, 0], 0, |args, _| Ok(args[1])), Ok(5));
    assert_eq!(device(halt, 0xC0), Ok(7));
    call(halt, [0xC0, 0, 0, 0], 0, |_, _| Ok(0)).unwrap();
    assert_eq!(device(halt, 0xC0), Err(STATUS_INVALID_DEVICE_REQUEST));

    let parameters = object(NDIS, 0x81, 64);
    for (answer, kept) in [(0, Ok(7)), (0xC000_009A, Err(STATUS_INVALID_DEVICE_REQUEST))] {
        let initialize = routine(DriverHandler::Initialize);
        let result = call(initialize, [0x55, 0, parameters, 0], 0, |_, _| { name_adapter(0xC1); Ok(answer) });
        assert_eq!(result, Ok(answer));
        assert_eq!(device(halt, 0xC1), kept);
    }
}

#[test]
fn an_interrupt_finds_its_device_before_the_registration_returns() {
    let _guard = begin();
    let given = object(DRIVER, 0x84, 96);
    put_u64(DRIVER, given + 8, 0x1111);
    put_u64(DRIVER, given + 16, 0x2222);
    put_u64(DRIVER, given + 88, 0xBAD);
    let args = [0x55, 0xAB, given, 0];
    let isr = interrupt(InterruptHandler::Interrupt);
    let (state, shown) = prepare(InterruptCharacteristics { context_arg: 1 }, &args, 2);
    let shown = shown.unwrap();
    assert_eq!(world().routines, [(0x1111, 8, 7), (0x2222, 16, 7)]);
    assert_eq!(world().parents, [(4, 2)]);
    assert_eq!(get_u64(DRIVER, given + 88), 0);
    world().device = None;
    assert_eq!(device(isr, 0xAB), Ok(7));
    // What kind of interrupt it became is the driver's to know.
    let exec = |instance: usize, at: u64| world().memory[instance].as_ptr() as u64 + at - base(instance);
    assert_eq!(state.answers, [(exec(DRIVER, given + 80), exec(NDIS, shown + 80), 4)]);

    // A second registration that fails leaves the first as it was.
    world().device = Some(7);
    let (again, shown) = prepare(InterruptCharacteristics { context_arg: 1 }, &args, 2);
    shown.unwrap();
    unsafe { again.ndis6_context.unwrap().withdraw() };
    assert_eq!(device(isr, 0xAB), Ok(7));
    unsafe { state.ndis6_context.unwrap().withdraw() };
    assert_eq!(device(isr, 0xAB), Err(STATUS_INVALID_DEVICE_REQUEST));

    prepare(InterruptCharacteristics { context_arg: 1 }, &args, 2).1.unwrap();
    unsafe { interrupt_deregistered(NDIS, DRIVER, 0x99) }.unwrap();
    assert_eq!(device(isr, 0xAB), Err(STATUS_INVALID_DEVICE_REQUEST));
    assert_eq!(world().retired, [(4, 0x99)]);
}

#[test]
fn an_interrupt_routine_answers_through_cells() {
    let _guard = begin();
    let at = base(NDIS) + PLACE;
    put(NDIS, at, &[0, 0xEE]);
    put_u32(NDIS, at + 8, 0);
    let result = call(interrupt(InterruptHandler::Interrupt), [0xAB, at, at + 8, 0], 0, |args, _| {
        assert_eq!(args[0], 0xAB);
        put(DRIVER, args[1], &[1]);
        put_u32(DRIVER, args[2], 3);
        Ok(1)
    });
    assert_eq!(result, Ok(1));
    assert_eq!(get::<2>(NDIS, at), [1, 0xEE]);
    assert_eq!(get_u32(NDIS, at + 8), 3);

    // The throttle of a message's DPC is the fourth argument, and there is a fifth.
    put_u32(NDIS, at, 64);
    call(interrupt(InterruptHandler::MessageInterruptDpc), [0xAB, 2, 0x77, at], 0x66, |args, fifth| {
        assert_eq!((args[0], args[1], args[2], fifth), (0xAB, 2, 0x77, 0x66));
        assert_eq!(get_u32(DRIVER, args[3]), 64);
        put_u32(DRIVER, args[3] + 4, 1);
        Ok(0)
    }).unwrap();
    assert_eq!((get_u32(NDIS, at), get_u32(NDIS, at + 4)), (64, 1));
}

#[test]
fn a_structure_is_the_drivers_to_read_until_its_routine_returns() {
    let _guard = begin();
    let parameters = object(NDIS, 0x81, 64);
    let resources = parameters + 0x100;
    put_u64(NDIS, parameters + 8, resources);
    put_u32(NDIS, resources + 4, 1);
    put_u32(NDIS, resources + 8, 0xFEED);
    let initialize = routine(DriverHandler::Initialize);
    let read = |args: [u64; 4], _| {
        assert_eq!(world().pool, [args[2]]);
        assert_eq!(get_u32(DRIVER, get_u64(DRIVER, args[2] + 8) + 8), 0xFEED);
        Ok(0)
    };
    call(initialize, [0x55, 0, parameters, 0], 0, read).unwrap();
    assert!(world().pool.is_empty());
    // The driver never ran.
    assert_eq!(call(initialize, [0x55, 0, parameters, 0], 0, |_, _| Err(STATUS_DEVICE_BUSY)), Err(STATUS_DEVICE_BUSY));
    assert!(world().pool.is_empty());
    // It stopped inside, and may still be reading.
    let stop = |_, _| { world().ready = false; Err(STATUS_DEVICE_NOT_READY) };
    call(initialize, [0x55, 0, parameters, 0], 0, stop).unwrap_err();
    assert_eq!(world().pool.len(), 1);
}

#[test]
fn routines_ndis_cannot_reach_are_refused() {
    let _guard = begin();
    for handler in [DriverHandler::Unload, DriverHandler::SendNetBufferLists, DriverHandler::DirectOidRequest] {
        assert_eq!(call(routine(handler), [0; 4], 0, |_, _| panic!()), Err(STATUS_NOT_SUPPORTED));
    }
}

/// A query for four bytes.
fn query() -> u64 {
    let request = object(NDIS, 0x96, 236);
    put_u64(NDIS, request + 40, request + 0x200);
    put_u32(NDIS, request + 48, 4);
    put_u32(NDIS, request + 0x200, 0);
    request
}
fn answer(copy: u64) {
    put_u32(DRIVER, get_u64(DRIVER, copy + 40), 0x1234);
    put_u32(DRIVER, copy + 52, 4);
}
fn answered(request: u64) -> (u32, u32) {
    (get_u32(NDIS, request + 0x200), get_u32(NDIS, request + 52))
}

#[test]
fn a_request_answered_at_once_is_taken_back() {
    let _guard = begin();
    let request = query();
    let oid = routine(DriverHandler::OidRequest);
    assert_eq!(call(oid, [0xC0, request, 0, 0], 0, |args, _| { answer(args[1]); Ok(0) }), Ok(0));
    assert_eq!(answered(request), (0x1234, 4));
    assert!(world().pool.is_empty());
}

#[test]
fn a_request_the_driver_keeps_is_answered_when_it_completes() {
    let _guard = begin();
    let request = query();
    let oid = routine(DriverHandler::OidRequest);
    let mut kept = 0;
    assert_eq!(call(oid, [0xC0, request, 0, 0], 0, |args, _| { kept = args[1]; Ok(0x103) }), Ok(0x103));
    assert_eq!(answered(request), (0, 0));
    answer(kept);
    assert_eq!(prepare(LentOidRequest, &[0x55, kept, 0], 1).1, Ok(request));
    unsafe { oid_request_completes(NDIS, DRIVER, kept) };
    assert_eq!(answered(request), (0x1234, 4));
    assert!(world().pool.is_empty());
    assert_eq!(prepare(LentOidRequest, &[0x55, kept, 0], 1).1, Err(STATUS_INVALID_PARAMETER));
}

#[test]
fn a_request_completed_inside_the_routine_is_taken_back_once() {
    let _guard = begin();
    let request = query();
    let oid = routine(DriverHandler::OidRequest);
    let complete = |args: [u64; 4], _| {
        answer(args[1]);
        unsafe { oid_request_completes(NDIS, DRIVER, args[1]) };
        Ok(0x103)
    };
    assert_eq!(call(oid, [0xC0, request, 0, 0], 0, complete), Ok(0x103));
    assert_eq!(answered(request), (0x1234, 4));
    assert!(world().pool.is_empty());
}
"#;
