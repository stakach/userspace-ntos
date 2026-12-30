//! A driver and an `ndis.sys` for the tests of the NDIS 6 bridge: two memories, their pools,
//! and the parts of the executive the bridge calls.

/// What a compiled module sees as its parent.
pub const SUPPORT: &str = r#"
use std::sync::{Mutex, MutexGuard};

pub mod nt_hosted_runtime {
    #[derive(Clone, Copy)]
    pub enum Ndis6Argument {
        DriverCharacteristics, AdapterAttributes, ScatterGatherDescription,
        InterruptCharacteristics { context_arg: u8 }, StatusIndication, LentOidRequest,
        ReceivedLists, ReturnRoutine, LentLists,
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
    pub callback_kind: u8, pub callback_offset: u64, pub target: u64, pub present: bool,
}

pub struct World {
    pub memory: [Vec<u8>; 3],
    pub ready: bool,
    pub device: Option<u64>,
    pub pool: Vec<u64>,
    pub next: u64,
    /// How many more allocations succeed.
    pub pool_left: usize,
    /// Another thread holds its lock.
    pub pool_held: bool,
    pub routines: Vec<(u64, u64, u8)>,
    pub parents: Vec<(u8, usize)>,
    pub retired: Vec<(u8, u64)>,
    pub callbacks: Vec<HostedProviderCallbackRecord>,
}
pub static mut WORLD: Option<World> = None;
pub fn world() -> &'static mut World { unsafe { (*std::ptr::addr_of_mut!(WORLD)).as_mut().unwrap() } }
static LOCK: Mutex<()> = Mutex::new(());
pub fn start() -> MutexGuard<'static, ()> {
    let guard = LOCK.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    unsafe { WORLD = Some(World {
        memory: [Vec::new(), vec![0; SPAN as usize], vec![0; SPAN as usize]],
        ready: true, device: Some(7), pool: Vec::new(), next: POOL, pool_left: usize::MAX, pool_held: false, routines: Vec::new(),
        parents: Vec::new(), retired: Vec::new(), callbacks: Vec::new(),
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
    let world = world();
    if world.pool_left == 0 { return None; }
    world.pool_left -= 1;
    let address = base(inst.index) + world.next;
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
pub unsafe fn release_hosted_instance_pool_allocation_if_live(_: DriverInstance, address: u64) -> bool {
    if world().pool_held { return false; }
    world().pool.retain(|block| *block != address);
    true
}
pub unsafe fn hosted_provider_callback_records() -> Option<&'static Vec<HostedProviderCallbackRecord>> {
    Some(&world().callbacks)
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
    pub ndis6_context: Option<hosted_ndis6::NamedContext>,
    pub ndis6_indicated: Option<hosted_ndis6_lists::Indicated>,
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

/// What the tests of that module call it with.
pub const CALLS: &str = r#"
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
        provider_instance: NDIS, dependent_instance: DRIVER, callback_kind: kind, callback_offset: offset,
        target: 0x7000 + offset, present: true }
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
"#;
