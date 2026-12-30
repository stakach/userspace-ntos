//! Frames between `ndis.sys` and an NDIS 6 miniport (#1164): who has a list, where its frames
//! lie, and when the copy ends.

mod compiled_module;
mod ndis6_world;

const CONTROL: &str = include_str!("../../../components/ntos-executive/src/hosted_ndis6.rs");
const NATIVE: &str = include_str!("../../../components/ntos-executive/src/hosted_ndis6_lists.rs");
const LAUNCH: &str = include_str!("../../../components/ntos-executive/src/driver_launch.rs");
const RECEIVE: &str =
    include_str!("../../../components/ntos-executive/src/hosted_driver_receive.rs");

#[test]
fn every_list_goes_back_to_its_owner() {
    let control = CONTROL.replace("//!", "//");
    let support =
        format!("{}{CARD}\npub mod hosted_ndis6 {{\n{control}\n}}", ndis6_world::SUPPORT);
    let cases = format!("{}{CASES}", ndis6_world::CALLS);
    compiled_module::run("ndis6-lists", &["nt_ndis_miniport"], &support, NATIVE, &cases);
}

/// The driver's own code gives the lists back, in the thread that indicated them.
#[test]
fn the_indicating_thread_returns_the_lists() {
    let support = format!("{}{GATE}", "use std::cell::RefCell;\n");
    let module = RECEIVE.replace("#[no_mangle]\nextern", "pub extern");
    compiled_module::run("ndis6-receive-gate", &[], &support, &module, GATE_CASES);
}

/// `ndis.sys` frees a completed list inside the call, so its status is there before.
#[test]
fn the_launcher_joins_both_ends() {
    let before = &LAUNCH[LAUNCH.find("unsafe fn before_entry(&self)").unwrap()..];
    let before = &before[..before.find("\n    }\n").unwrap()];
    assert!(before.contains("hosted_ndis6_lists::send_completes("));
    let abort = &LAUNCH
        [LAUNCH.find("unsafe fn abort_provider_export_marshal_before_dispatch(").unwrap()..];
    let abort = &abort[..abort.find("\n}\n").unwrap()];
    assert!(abort.contains("indicated.end()"));
    let resolver = &LAUNCH
        [LAUNCH.find("impl DriverImportResolver for HostedProviderImportResolver").unwrap()..];
    let gate = resolver.find("hosted_driver_receive::gate(").unwrap();
    assert!(gate < resolver.find("emit_provider_import(").unwrap());
}

const GATE: &str = r#"
use std::ptr::read_volatile;
macro_rules! provider_export_gate { ($gate:literal, $body:literal) => {
    mod gate { #[no_mangle] extern "C" fn hosted_driver_receive_gate() {} }
}; }
thread_local! { pub static CALLS: RefCell<Vec<Vec<u64>>> = RefCell::new(Vec::new()); }
pub fn note(call: Vec<u64>) { CALLS.with(|calls| calls.borrow_mut().push(call)); }
/// Each test's stack arguments are at `rsp`.
unsafe fn capture_hosted_provider_arguments(a: u64, b: u64, c: u64, d: u64, rsp: u64) -> [u64; 12] {
    let stack = std::slice::from_raw_parts(rsp as *const u64, 8);
    let mut all = [0; 12];
    all[..4].copy_from_slice(&[a, b, c, d]);
    all[4..].copy_from_slice(stack);
    all
}
pub static mut ROUTINE: [u64; 2] = [0; 2];
unsafe fn call_hosted_provider_export(
    rva: u64, _: u64, _: u64, _: u64, arguments: [u64; 12], _: u64) -> u64 {
    note(vec![rva, arguments[1], arguments[4], (arguments[5] != 0).into()]);
    if arguments[5] != 0 { *(arguments[5] as *mut [u64; 2]) = ROUTINE; }
    0x77
}
"#;

const GATE_CASES: &str = r#"
extern "C" fn give_back(context: u64, lists: u64, flags: u32) { note(vec![context, lists, flags.into()]); }
fn indicate(flags: u64, target: u64) -> Vec<Vec<u64>> {
    unsafe { ROUTINE = [target, 0xC0]; }
    let stack = [flags, 0xBAD, 0, 0, 0, 0, 0, 0];
    let result = module::s_hosted_driver_receive_gate_body(
        0x10, 1, 2, 3, 0x55, 0x1234, 0, 1, stack.as_ptr() as u64);
    assert_eq!(result, 0x77);
    CALLS.with(|calls| std::mem::take(&mut *calls.borrow_mut()))
}
#[test]
fn lists_go_back_once_and_only_when_ndis_would_have_kept_them() {
    let target = give_back as *const () as u64;
    assert_eq!(indicate(1, target), [vec![0x10, 0x1234, 3, 1], vec![0xC0, 0x1234, 1]]);
    assert_eq!(indicate(0, target), [vec![0x10, 0x1234, 2, 1], vec![0xC0, 0x1234, 0]]);
    assert_eq!(indicate(2, target), [vec![0x10, 0x1234, 2, 0]]);
    assert_eq!(indicate(0, 0), [vec![0x10, 0x1234, 2, 1]]);
}
"#;

const CARD: &str = r#"
pub use std::sync::atomic::{AtomicU64, Ordering};
use module as hosted_ndis6_lists;
pub fn print_str(_: &[u8]) {}
pub fn print_u64(_: u64) {}
pub fn print_hex(_: u32) {}

pub struct DomainId(u64);
impl DomainId { pub fn raw(&self) -> u64 { self.0 } }
pub struct Identity { pub domain_id: DomainId, pub cookie: u64 }
pub fn instance_domain_identity(inst: DriverInstance) -> Option<Identity> {
    Some(Identity { domain_id: DomainId(inst.index as u64), cookie: 1 })
}
pub mod nt_mdl {
    #[derive(Clone, Copy, Debug, PartialEq)] pub struct MdlKey(pub u64, pub u64);
    impl MdlKey { pub fn new(domain: u64, _: u64, address: u64) -> Option<Self> { Some(Self(domain, address)) } }
}
use nt_mdl::MdlKey;
#[derive(Default)]
pub struct Registry(pub Vec<(MdlKey, u64, u64)>);
pub static mut REGISTRY: Registry = Registry(Vec::new());
pub unsafe fn hosted_mdl_registry_mut() -> &'static mut Registry { &mut *std::ptr::addr_of_mut!(REGISTRY) }
impl Registry {
    pub fn id_for(&self, key: MdlKey) -> Option<usize> { self.0.iter().position(|row| row.0 == key) }
    pub fn can_free_key(&self, _: MdlKey) -> Result<(), ()> { Ok(()) }
    pub fn free_key(&mut self, key: MdlKey) -> Result<(), ()> { let at = self.id_for(key).ok_or(())?; self.0.remove(at); Ok(()) }
}
pub struct NtStatus(i32);
impl NtStatus { pub fn raw(&self) -> i32 { self.0 } }
pub unsafe fn register_hosted_projected_mdl(
    _: DriverInstance, key: MdlKey, data: u64, bytes: u64) -> Result<(), NtStatus> {
    hosted_mdl_registry_mut().0.push((key, data, bytes));
    Ok(())
}

/// The card's window, which only its driver sees.
pub const CARD: u64 = 0x9000_0000;
pub static mut CARD_MEMORY: [u8; 0x2000] = [0; 0x2000];
/// The slices in use, and whether there is room for more.
pub static mut SLICES: Vec<u64> = Vec::new();
pub static mut CARD_FULL: bool = false;
pub mod hosted_packet_dma {
    use super::*;
    pub const FRAME_ALIGNMENT: u64 = 64;
    pub unsafe fn card_window(driver: usize, _: DriverInstance) -> Result<HostedProviderMarshalWindow, i32> {
        assert_eq!(driver, DRIVER);
        Ok(HostedProviderMarshalWindow {
            component_base: CARD, exec_base: std::ptr::addr_of_mut!(CARD_MEMORY) as u64, capacity: 0x2000 })
    }
    pub struct PacketMemory { pub address: u64 }
    impl PacketMemory {
        pub unsafe fn take(_: usize, _: DriverInstance, bytes: u64) -> Result<Self, i32> {
            if CARD_FULL { return Err(STATUS_DEVICE_BUSY); }
            let slices = &mut *std::ptr::addr_of_mut!(SLICES);
            let address = CARD + 0x1000 + slices.len() as u64 * 0x400;
            assert!(bytes <= 0x400);
            slices.push(address);
            Ok(Self { address })
        }
        pub unsafe fn release(self) { (*std::ptr::addr_of_mut!(SLICES)).retain(|slice| *slice != self.address); }
    }
}
"#;

const CASES: &str = r#"
use hosted_ndis6::*;
use nt_ndis_miniport::Miniport;

const HANDLE: u64 = 0x55;
const CONTEXT: u64 = 0xC0;
const MINIPORT: Miniport = Miniport { ndis: NDIS, driver: DRIVER };
const NEXT: u64 = 0;
const STATUS: u64 = 140;

fn begin() -> std::sync::MutexGuard<'static, ()> {
    let guard = start();
    unsafe {
        hosted_ndis6::forget_instance(DRIVER);
        hosted_ndis6::forget_instance(NDIS);
        hosted_mdl_registry_mut().0.clear();
        SLICES = Vec::new();
        CARD_FULL = false;
    }
    let attributes = object(DRIVER, 0x9E, 32);
    put_u64(DRIVER, attributes + 8, CONTEXT);
    let (state, shown) = prepare(AdapterAttributes, &[HANDLE, attributes], 1);
    shown.unwrap();
    unsafe { attributes_set(&state) }.unwrap();
    guard
}
fn nothing_left() {
    assert_eq!(world().pool, []);
    unsafe {
        assert_eq!(hosted_mdl_registry_mut().0, []);
        assert_eq!(*std::ptr::addr_of!(SLICES), []);
    }
}
fn card(at: u64, length: usize) -> Vec<u8> {
    let at = (at - CARD) as usize;
    unsafe { (&*std::ptr::addr_of!(CARD_MEMORY))[at..at + length].to_vec() }
}
/// List `index` of `owner`: one frame of `length` bytes at `data`, linked to `next`.
fn list(owner: usize, index: u64, data: u64, length: u32, next: u64) -> u64 {
    let list = base(owner) + 0x2000 + index * 0x400;
    let (buffer, mdl) = (list + 0x180, list + 0x280);
    put(owner, list, &[0; 0x400]);
    put_u64(owner, list + NEXT, next);
    put_u64(owner, list + 8, buffer);
    put_u32(owner, list + STATUS, 0x5EC);
    put_u64(owner, buffer + 8, mdl);
    put_u64(owner, buffer + 24, length.into());
    put_u64(owner, buffer + 32, mdl);
    put(owner, mdl + 10, &[5, 0]);
    put_u64(owner, mdl + 24, data);
    put_u32(owner, mdl + 40, length);
    list
}
/// Where the first frame of `list` lies.
fn frame(owner: usize, list: u64) -> (u64, u32) {
    let buffer = get_u64(owner, list + 8);
    let mdl = get_u64(owner, buffer + 8);
    (get_u64(owner, mdl + 24), get_u32(owner, buffer + 24))
}
/// Two received frames in the card's window.
fn received() -> u64 {
    unsafe {
        let memory = &mut *std::ptr::addr_of_mut!(CARD_MEMORY);
        memory[..60].fill(0xA1);
        memory[0x100..0x100 + 61].fill(0xB2);
    }
    let second = list(DRIVER, 1, CARD + 0x100, 61, 0);
    list(DRIVER, 0, CARD, 60, second)
}
/// A frame of `ndis.sys`, all of `value`.
fn sending(index: u64, value: u8, next: u64) -> u64 {
    let data = base(NDIS) + 0x5000 + index * 0x100;
    put(NDIS, data, &[value; 60]);
    list(NDIS, index, data, 60, next)
}
fn send(first: u64, driver: impl FnMut([u64; 4], u64) -> Result<u64, i32>) -> Result<u64, i32> {
    call(routine(DriverHandler::SendNetBufferLists), [CONTEXT, first, 0, 1], 0, driver)
}
/// `NdisMSendNetBufferListsComplete`: what `ndis.sys` gets.
fn complete(first: u64) -> Vec<(u64, u32)> {
    let (_, lists) = prepare(LentLists, &[HANDLE, first, 0], 1);
    let first_original = lists.unwrap();
    unsafe { module::send_completes(MINIPORT, instance(DRIVER).unwrap(), HANDLE, first) };
    let mut lists = Vec::new();
    let mut list = first_original;
    while list != 0 {
        assert!(lists.len() < 8, "a chain without an end");
        lists.push((list, get_u32(NDIS, list + STATUS)));
        list = get_u64(NDIS, list + NEXT);
    }
    lists
}

#[test]
fn ndis_reads_received_frames_until_the_call_returns() {
    let _guard = begin();
    let (state, first) = prepare(ReceivedLists, &[HANDLE, received(), 0, 2, 3], 1);
    let first = first.unwrap();
    let (data, length) = frame(NDIS, first);
    assert_eq!((length, get::<60>(NDIS, data)), (60, [0xA1; 60]));
    let second = get_u64(NDIS, first + NEXT);
    let (data, length) = frame(NDIS, second);
    assert_eq!((length, get::<61>(NDIS, data)), (61, [0xB2; 61]));
    assert_eq!(get_u64(NDIS, second + NEXT), 0);
    // `IoBuildPartialMdl` finds both MDLs, each a block of its own.
    let mdls = unsafe { &hosted_mdl_registry_mut().0 };
    assert_eq!(mdls.len(), 2);
    assert!(mdls.iter().all(|(key, ..)| key.0 == NDIS as u64 && world().pool.contains(&key.1)));
    assert_eq!((mdls[1].1, mdls[1].2), (data, 61));
    unsafe { state.ndis6_indicated.unwrap().end() };
    nothing_left();
}

#[test]
fn frames_without_room_are_lost_and_leave_nothing() {
    let _guard = begin();
    let first = received();
    let mut left = 0;
    loop {
        world().pool_left = left;
        let (state, shown) = prepare(ReceivedLists, &[HANDLE, first, 0, 2, 3], 1);
        if let Some(indicated) = state.ndis6_indicated {
            unsafe { indicated.end() };
            break;
        }
        assert_eq!(shown, Ok(0));
        nothing_left();
        left += 1;
    }
    assert_eq!(left, 4);
    nothing_left();
    // A chain that never ends is no indication.
    put_u64(DRIVER, first + NEXT, first);
    world().pool_left = usize::MAX;
    assert_eq!(prepare(ReceivedLists, &[HANDLE, first, 0, 2, 3], 1).1, Ok(0));
    nothing_left();
}

#[test]
fn the_indicating_thread_learns_who_takes_the_lists() {
    let _guard = begin();
    let cell = base(DRIVER) + 0x7000;
    let tell = |handle: u64, cell: u64| prepare(ReturnRoutine, &[handle, 0, 0, 0, 0, cell], 5).1;
    put(DRIVER, cell, &[0; 16]);
    assert_eq!(tell(HANDLE, cell), Ok(0));
    assert_eq!(get_u64(DRIVER, cell), 0, "the driver has no such routine");
    let returns = routine(DriverHandler::ReturnNetBufferLists);
    world().callbacks = vec![routine(DriverHandler::Halt), returns];
    assert_eq!(tell(HANDLE + 1, cell), Ok(0));
    assert_eq!(get_u64(DRIVER, cell), 0, "another adapter");
    assert_eq!(tell(HANDLE, cell), Ok(0));
    assert_eq!((get_u64(DRIVER, cell), get_u64(DRIVER, cell + 8)), (returns.target, CONTEXT));
    assert_eq!(tell(HANDLE, 0), Ok(0));
}

#[test]
fn a_frame_to_send_lies_where_the_card_reaches_it() {
    let _guard = begin();
    let original = sending(0, 0xD4, 0);
    let mut lent = 0;
    send(original, |args, _| {
        assert_eq!((args[0], args[2], args[3]), (CONTEXT, 0, 1));
        lent = args[1];
        Ok(0)
    }).unwrap();
    let (data, length) = frame(DRIVER, lent);
    assert_eq!((data, length), (CARD + 0x1000, 60));
    assert_eq!(card(data, 60), [0xD4; 60]);
    put_u32(DRIVER, lent + STATUS, 0);
    assert_eq!(complete(lent), [(original, 0)]);
    nothing_left();
    // It is over: the driver cannot complete it twice.
    assert_eq!(prepare(LentLists, &[HANDLE, lent, 0], 1).1, Err(STATUS_INVALID_PARAMETER));
}

#[test]
fn lists_come_back_in_the_order_the_driver_completes_them() {
    let _guard = begin();
    let second = sending(1, 2, 0);
    let first = sending(0, 1, second);
    let mut lent = [0; 2];
    send(first, |args, _| {
        lent = [args[1], get_u64(DRIVER, args[1] + NEXT)];
        assert_eq!(get_u64(DRIVER, lent[1] + NEXT), 0);
        Ok(0)
    }).unwrap();
    for (block, status) in [(lent[0], 0xC001_0011u32), (lent[1], 0)] { put_u32(DRIVER, block + STATUS, status); }
    put_u64(DRIVER, lent[0] + NEXT, 0);
    put_u64(DRIVER, lent[1] + NEXT, lent[0]);
    assert_eq!(complete(lent[1]), [(second, 0), (first, 0xC001_0011)]);
    nothing_left();
}

#[test]
fn a_driver_may_complete_inside_the_send() {
    let _guard = begin();
    let original = sending(0, 1, 0);
    let mut done = Vec::new();
    send(original, |args, _| { done = complete(args[1]); Ok(0) }).unwrap();
    assert_eq!(done, [(original, 0x5EC)]);
    nothing_left();
    // The routine failing after that takes nothing back again.
    let failing = |args: [u64; 4], _| { complete(args[1]); Err(STATUS_DEVICE_BUSY) };
    send(original, failing).unwrap_err();
    assert_eq!(prepare(LentLists, &[HANDLE, 0, 0], 1).1, Ok(0));
}

#[test]
fn a_list_without_room_goes_back_with_the_next_completion() {
    let _guard = begin();
    let mut lent = 0;
    let sent = sending(0, 1, 0);
    send(sent, |args, _| { lent = args[1]; Ok(0) }).unwrap();
    unsafe { CARD_FULL = true };
    let refused = sending(1, 2, 0);
    assert_eq!(send(refused, |_, _| panic!("nothing to send")), Ok(0));
    assert_eq!(world().pool.len(), 2);
    put_u32(DRIVER, lent + STATUS, 0);
    assert_eq!(complete(lent), [(sent, 0), (refused, STATUS_DEVICE_BUSY as u32)]);
    nothing_left();
    // Once.
    unsafe { CARD_FULL = false };
    let sent = sending(0, 1, 0);
    send(sent, |args, _| { lent = args[1]; Ok(0) }).unwrap();
    assert_eq!(complete(lent).len(), 1);
}

#[test]
fn a_driver_that_never_ran_has_nothing_to_complete() {
    let _guard = begin();
    let original = sending(0, 1, 0);
    assert_eq!(send(original, |_, _| Err(STATUS_DEVICE_BUSY)), Err(STATUS_DEVICE_BUSY));
    nothing_left();
    let busy = STATUS_DEVICE_BUSY as u32;
    assert_eq!(complete(0), [(original, busy)]);

    let send_routine = routine(DriverHandler::SendNetBufferLists);
    let deliver = |record| unsafe {
        undelivered(record, HostedProviderMarshalWindowSource, instance(NDIS).unwrap(), CONTEXT, original,
            STATUS_DEVICE_BUSY)
    };
    deliver(send_routine);
    deliver(routine(DriverHandler::Halt));
    assert_eq!(complete(0), [(original, busy)]);

    // It stopped inside, and may still be reading.
    send(original, |_, _| { world().ready = false; Err(STATUS_DEVICE_NOT_READY) }).unwrap_err();
    assert_eq!(world().pool.len(), 2);
}

#[test]
fn a_halted_miniport_completes_nothing_more() {
    let _guard = begin();
    let (sent, refused) = (sending(0, 1, 0), sending(1, 2, 0));
    send(sent, |_, _| Ok(0)).unwrap();
    send(refused, |_, _| Err(STATUS_DEVICE_BUSY)).unwrap_err();
    call(routine(DriverHandler::Halt), [CONTEXT, 0, 0, 0], 0, |_, _| Ok(0)).unwrap();
    nothing_left();
    let attributes = object(DRIVER, 0x9E, 32);
    put_u64(DRIVER, attributes + 8, CONTEXT);
    let (state, _) = prepare(AdapterAttributes, &[HANDLE, attributes], 1);
    unsafe { attributes_set(&state) }.unwrap();
    assert_eq!(complete(0), []);
}

#[test]
fn a_held_pool_delays_the_free() {
    let _guard = begin();
    let (state, _) = prepare(ReceivedLists, &[HANDLE, received(), 0, 2, 3], 1);
    world().pool_held = true;
    unsafe { state.ndis6_indicated.unwrap().end() };
    assert_eq!(world().pool.len(), 4);
    world().pool_held = false;
    let (state, _) = prepare(ReceivedLists, &[HANDLE, received(), 0, 2, 3], 1);
    assert_eq!(world().pool.len(), 4);
    unsafe { state.ndis6_indicated.unwrap().end() };
    nothing_left();
}
"#;
