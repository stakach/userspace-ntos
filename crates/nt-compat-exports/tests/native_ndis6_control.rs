//! The control path between `ndis.sys` and an NDIS 6 miniport (#1164): what the driver registers,
//! which device each call is about, and who owns what is passed.

mod compiled_module;
mod ndis6_world;

const NATIVE: &str = include_str!("../../../components/ntos-executive/src/hosted_ndis6.rs");

#[test]
fn structures_cross_and_every_call_finds_its_device() {
    let support = format!("{}{LISTS}", ndis6_world::SUPPORT);
    let cases = format!("{}{CASES}", ndis6_world::CALLS);
    compiled_module::run("ndis6-control", &["nt_ndis_miniport"], &support, NATIVE, &cases);
}

/// No frame moves in these tests.
const LISTS: &str = r#"
use module as hosted_ndis6;
pub mod hosted_ndis6_lists {
    use super::*;
    use super::module::Memory;
    use nt_ndis_miniport::Miniport;
    #[derive(Clone, Copy)] pub struct Indicated;
    impl Indicated { pub fn first(self) -> u64 { 0 } }
    pub unsafe fn indicate(_: Miniport, _: DriverInstance, _: Memory, _: u64) -> Option<Indicated> { panic!() }
    pub unsafe fn completed_lists(_: Miniport, _: &Memory, _: u64, _: u64) -> Result<u64, i32> { panic!() }
    pub unsafe fn service_send(_: &mut HostedProviderCallbackDispatcher<'_>, _: Miniport, _: Memory,
        _: HostedProviderCallbackRecord, _: DriverInstance, _: u64, _: [u64; 4]) -> Result<u64, i32> { panic!() }
    pub unsafe fn send_undelivered(_: Miniport, _: Memory, _: u64, _: u64, _: i32) { panic!() }
    pub unsafe fn halted(_: Miniport, _: u64) {}
    pub unsafe fn forget_instance(_: usize) {}
}
"#;

const CASES: &str = r#"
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
    for handler in [DriverHandler::Unload, DriverHandler::ReturnNetBufferLists, DriverHandler::DirectOidRequest] {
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
