//! Each routine's arguments, and whose they are.

mod memory;

use memory::Space;
use nt_ndis_miniport::{
    adapter_context, carry, Argument, ContextKind::*, Contexts, DriverHandler, InterruptHandler,
    Miniport, Refusal, Shape,
};

/// `p`lain, `o`bject or the bytes of a cell.
fn text(arguments: &[Argument]) -> String {
    arguments
        .iter()
        .map(|argument| match argument {
            Argument::Plain => 'p',
            Argument::Object(_) => 'o',
            Argument::Cell(bytes) => char::from(b'0' + bytes),
        })
        .collect()
}

#[test]
fn driver_routines_take_what_the_header_says() {
    use DriverHandler::*;
    let known: Vec<_> = DriverHandler::ALL
        .iter()
        .filter_map(|handler| Some((*handler, text(handler.arguments()?))))
        .collect();
    let expected = [
        (Initialize, "ppo"),
        (Halt, "pp"),
        (Pause, "po"),
        (Restart, "po"),
        (CancelSend, "pp"),
        (CheckForHang, "p"),
        (Reset, "p1"),
        (DevicePnpEvent, "po"),
        (Shutdown, "pp"),
        (CancelOidRequest, "pp"),
    ];
    assert_eq!(known, expected.map(|(handler, text)| (handler, text.to_string())));
    let unnamed: Vec<_> =
        DriverHandler::ALL.iter().filter(|handler| !handler.names_adapter()).collect();
    assert_eq!(unnamed, [&SetOptions, &Initialize, &Unload]);
}

#[test]
fn interrupt_routines_take_what_the_header_says() {
    let all: Vec<_> =
        InterruptHandler::ALL.iter().map(|handler| text(handler.arguments())).collect();
    assert_eq!(all, ["p14", "pp8p", "p", "p", "pp14", "ppp8p", "pp", "pp"]);
}

const FIRST: Miniport = Miniport { ndis: 1, driver: 2 };
const SECOND: Miniport = Miniport { ndis: 1, driver: 3 };

#[test]
fn a_context_stands_for_one_device_of_one_driver() {
    let mut contexts = Contexts::new();
    assert_eq!(contexts.name(FIRST, Adapter, 0x10, 7, 0x57), Ok(true));
    assert_eq!(contexts.name(FIRST, Adapter, 0x10, 7, 0x57), Ok(false));
    assert_eq!(contexts.name(FIRST, Adapter, 0x10, 8, 0x58), Err(Refusal::BadObject));
    contexts.name(FIRST, Interrupt, 0x10, 8, 0x58).unwrap();
    contexts.name(SECOND, Adapter, 0x10, 9, 0x59).unwrap();
    assert_eq!(contexts.device(FIRST, Adapter, 0x10), Some(7));
    assert_eq!(contexts.device(FIRST, Interrupt, 0x10), Some(8));
    assert_eq!(contexts.device(SECOND, Adapter, 0x10), Some(9));
    assert_eq!(contexts.device(SECOND, Interrupt, 0x10), None);
    assert_eq!(contexts.adapter(FIRST, 0x57), Some((7, 0x10)));
    assert_eq!(contexts.adapter(FIRST, 0x58), None, "an interrupt's context is no adapter's");
    assert_eq!(contexts.adapter(SECOND, 0x59), Some((9, 0x10)));
    contexts.forget(FIRST, Interrupt, 0x10);
    assert_eq!(contexts.device(FIRST, Interrupt, 0x10), None);
    assert_eq!(contexts.device(FIRST, Adapter, 0x10), Some(7));
}

#[test]
fn a_context_ends_with_its_device_and_with_its_driver() {
    let mut contexts = Contexts::new();
    contexts.name(FIRST, Adapter, 0x10, 7, 0x57).unwrap();
    contexts.name(FIRST, Adapter, 0x20, 8, 0x58).unwrap();
    contexts.name(FIRST, Interrupt, 0x10, 7, 0x57).unwrap();
    contexts.name(SECOND, Adapter, 0x10, 7, 0x57).unwrap();
    contexts.forget_device(FIRST, Adapter, 7);
    assert_eq!(contexts.device(FIRST, Adapter, 0x10), None);
    assert_eq!(contexts.device(FIRST, Adapter, 0x20), Some(8));
    assert_eq!(contexts.device(FIRST, Interrupt, 0x10), Some(7));
    assert_eq!(contexts.device(SECOND, Adapter, 0x10), Some(7));
    contexts.forget_instance(2);
    assert_eq!(contexts.device(FIRST, Interrupt, 0x10), None);
    assert_eq!(contexts.device(SECOND, Adapter, 0x10), Some(7));
    contexts.forget_instance(1);
    assert_eq!(contexts.device(SECOND, Adapter, 0x10), None);
}

#[test]
fn only_registration_attributes_name_the_adapter_context() {
    let driver = Space::new(&[(0x1000, 0x100)]);
    driver.clear(0x1000, 0x100);
    driver.put(0x1000, &[0x9E, 1, 28, 0]);
    driver.put_u64(0x1008, 0xAB_CDEF);
    assert_eq!(adapter_context(&driver, 0x1000), Ok(Some(0xAB_CDEF)));
    driver.put(0x1000, &[0x9F, 1, 216, 0]);
    assert_eq!(adapter_context(&driver, 0x1000), Ok(None));
    assert_eq!(adapter_context(&driver, 0x9000), Err(Refusal::BadAddress));
}

#[test]
fn a_pnp_event_brings_its_information() {
    let ndis = Space::new(&[(0x1000, 0x100)]);
    let driver = Space::new(&[(0x8000, 0x100)]);
    ndis.clear(0x1000, 0x100);
    ndis.put(0x1000, &[0x80, 1, 48, 0]);
    ndis.put_u32(0x1008, 3);
    ndis.put_u64(0x1010, 0x1080);
    ndis.put_u32(0x1018, 4);
    ndis.put(0x1080, b"info");
    assert_eq!(carry(&Shape::PNP_EVENT, &ndis, 0x1000, &driver, 0x8000, 0x100), Ok(52));
    assert_eq!(driver.u32(0x8008), 3);
    assert_eq!(driver.u64(0x8010), 0x8030);
    assert_eq!(driver.u32(0x8030), u32::from_le_bytes(*b"info"));
}

/// `ndis.sys` would call these from places that cannot reach the driver.
#[test]
fn routines_that_cannot_be_called_are_refused() {
    let driver = Space::new(&[(0x1000, 0x100)]);
    let ndis = Space::new(&[(0x8000, 0x100)]);
    for (shape, kind, size, offsets) in
        [(&Shape::DRIVER, 0x8A, 136, &[16][..]), (&Shape::SG_DMA, 0x83, 40, &[16, 24][..])]
    {
        driver.clear(0x1000, 0x100);
        driver.object(0x1000, kind, 1, size);
        assert!(carry(shape, &driver, 0x1000, &ndis, 0x8000, 0x100).is_ok());
        for offset in offsets {
            driver.put_u64(0x1000 + offset, 0xF000);
            let refused = carry(shape, &driver, 0x1000, &ndis, 0x8000, 0x100);
            assert_eq!(refused, Err(Refusal::Unsupported));
            driver.put_u64(0x1000 + offset, 0);
        }
    }
}
