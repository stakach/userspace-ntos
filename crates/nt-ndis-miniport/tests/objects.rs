//! Structures passed to and from `ndis.sys` arrive whole, with pointers of the receiving side.

mod memory;

use memory::Space;
use nt_ndis_miniport::{adapter_attributes, carry, DriverHandler, InterruptHandler, Refusal, Shape};

const FROM: u64 = 0x1000;
const TO: u64 = 0x9_0000;
const ROOM: u64 = 0x800;

fn spaces() -> (Space, Space) {
    (Space::new(&[(FROM, 0x1000), (0x4000, 0x400)]), Space::new(&[(TO, ROOM as usize)]))
}

#[test]
fn driver_characteristics_keep_every_routine_of_their_revision() {
    // Offsets that clang gives for the WDK's `ndis.h`.
    let offsets: Vec<_> = DriverHandler::ALL.iter().map(|handler| handler.offset()).collect();
    assert_eq!(offsets, (16..=152).step_by(8).collect::<Vec<u64>>());

    for (revision, size) in [(1, 136), (2, 152), (3, 160)] {
        let (driver, ndis) = spaces();
        driver.object(FROM, 0x8A, revision, size);
        // One with a SetOptions routine, at 16, is refused.
        for offset in (24..u64::from(size)).step_by(8) {
            driver.put_u64(FROM + offset, 0xAA00 + offset);
        }
        assert_eq!(carry(&Shape::DRIVER, &driver, FROM, &ndis, TO, ROOM), Ok(160));
        assert_eq!(ndis.bytes(TO, 4), [0x8A, revision, size as u8, 0]);
        for &handler in DriverHandler::ALL {
            let given = handler.offset() < size.into() && handler != DriverHandler::SetOptions;
            let expected = if given { 0xAA00 + handler.offset() } else { 0 };
            assert_eq!(handler.get(&ndis, TO), Ok(expected), "{handler:?}");
            assert_eq!(DriverHandler::from_offset(handler.offset()), Some(handler));
        }
        DriverHandler::Halt.set(&ndis, TO, 0x77).unwrap();
        assert_eq!(ndis.u64(TO + 32), 0x77);
    }
    assert_eq!(DriverHandler::from_offset(8), None);
}

#[test]
fn a_newer_structure_is_presented_as_the_newest_known_revision() {
    let (driver, ndis) = spaces();
    driver.object(FROM, 0x8A, 9, 400);
    driver.put_u64(FROM + 152, 5);
    assert_eq!(carry(&Shape::DRIVER, &driver, FROM, &ndis, TO, ROOM), Ok(160));
    assert_eq!(ndis.bytes(TO, 4), [0x8A, 3, 160, 0]);
    assert_eq!(ndis.u64(TO + 152), 5);
}

#[test]
fn damaged_headers_are_refused() {
    let (driver, ndis) = spaces();
    let carry = |kind, revision, size| {
        driver.object(FROM, kind, revision, 200);
        driver.put(FROM + 2, &u16::to_le_bytes(size));
        carry(&Shape::DRIVER, &driver, FROM, &ndis, TO, ROOM)
    };
    assert_eq!(carry(0x80, 1, 136), Err(Refusal::BadObject));
    assert_eq!(carry(0x8A, 0, 136), Err(Refusal::BadRevision));
    assert_eq!(carry(0x8A, 1, 135), Err(Refusal::BadObject));
    assert_eq!(carry(0x8A, 2, 136), Err(Refusal::BadObject));
    assert_eq!(carry(0x8A, 1, 3), Err(Refusal::BadObject));
    assert_eq!(carry(0x8A, 1, 136), Ok(160));
}

#[test]
fn a_structure_that_leaves_its_memory_or_the_room_is_refused() {
    let (driver, ndis) = spaces();
    driver.object(0x4000 + 0x400 - 100, 0x8A, 1, 100);
    driver.put(0x4000 + 0x400 - 98, &136u16.to_le_bytes());
    let cut = 0x4000 + 0x400 - 100;
    assert_eq!(carry(&Shape::DRIVER, &driver, cut, &ndis, TO, ROOM), Err(Refusal::BadAddress));
    driver.object(FROM, 0x8A, 1, 136);
    assert_eq!(carry(&Shape::DRIVER, &driver, FROM, &ndis, TO, 159), Err(Refusal::NoRoom));
    assert_eq!(carry(&Shape::DRIVER, &driver, FROM, &ndis, u64::MAX, 1), Err(Refusal::BadAddress));
}

#[test]
fn interrupt_routines_leave_the_flags_between_them() {
    let offsets: Vec<_> = InterruptHandler::ALL.iter().map(|handler| handler.offset()).collect();
    assert_eq!(offsets, [8, 16, 24, 32, 48, 56, 64, 72]);
    let (driver, ndis) = spaces();
    driver.object(FROM, 0x84, 1, 96);
    driver.put(FROM + 40, &[1, 0]);
    assert_eq!(carry(&Shape::INTERRUPT, &driver, FROM, &ndis, TO, ROOM), Ok(96));
    assert_eq!(ndis.bytes(TO + 40, 2), [1, 0]);
}

#[test]
fn registration_attributes_may_end_before_the_padding() {
    for size in [28, 32] {
        let (driver, ndis) = spaces();
        driver.object(FROM, 0x9E, 1, size);
        driver.put_u64(FROM + 8, 0xD00D);
        driver.put_u32(FROM + 24, 5);
        let shape = adapter_attributes(&driver, FROM).unwrap();
        assert_eq!(carry(shape, &driver, FROM, &ndis, TO, ROOM), Ok(32));
        assert_eq!((ndis.u64(TO + 8), ndis.u32(TO + 24)), (0xD00D, 5));
        assert_eq!(ndis.u16(TO + 2), size);
    }
}

#[test]
fn general_attributes_bring_their_tables() {
    let (driver, ndis) = spaces();
    driver.object(FROM, 0x9F, 2, 224);
    driver.put(FROM + 94, &[2, 4, 6, 8, 10, 12]);
    driver.put_u64(FROM + 72, 0x4000);
    driver.put(0x4000, &[7; 16]);
    driver.put_u64(FROM + 160, 0x4020);
    driver.object(0x4020, 0x88, 1, 18);
    driver.put(0x4020 + 16, &[3, 4]);
    let oids: Vec<u8> = (0..36u32).flat_map(|oid| (0x0001_0100 + oid).to_le_bytes()).collect();
    driver.put_u64(FROM + 200, 0x4100);
    driver.put_u32(FROM + 208, oids.len() as u32);
    driver.put(0x4100, &oids);

    let shape = adapter_attributes(&driver, FROM).unwrap();
    // The scaling table's 18 bytes are followed by padding.
    assert_eq!(carry(shape, &driver, FROM, &ndis, TO, ROOM), Ok(224 + 16 + 24 + 144));
    assert_eq!(ndis.bytes(TO + 94, 6), [2, 4, 6, 8, 10, 12]);
    assert_eq!(ndis.bytes(ndis.u64(TO + 72), 16), [7; 16]);
    let scaling = ndis.u64(TO + 160);
    assert_eq!(scaling % 8, 0);
    assert_eq!(ndis.bytes(scaling + 16, 2), [3, 4]);
    assert_eq!(ndis.bytes(ndis.u64(TO + 200), oids.len()), oids);
    assert_eq!(ndis.u64(TO + 216), 0, "a table the driver did not give stays absent");
}

#[test]
fn a_table_that_does_not_fit_is_refused() {
    let (driver, ndis) = spaces();
    driver.object(FROM, 0x9F, 1, 216);
    driver.put_u64(FROM + 200, 0x4000);
    for length in [0x800, u32::MAX] {
        driver.put_u32(FROM + 208, length);
        let shape = adapter_attributes(&driver, FROM).unwrap();
        assert_eq!(carry(shape, &driver, FROM, &ndis, TO, ROOM), Err(Refusal::NoRoom));
    }
    driver.put_u32(FROM + 208, 0);
    let shape = adapter_attributes(&driver, FROM).unwrap();
    assert_eq!(carry(shape, &driver, FROM, &ndis, TO, ROOM), Ok(224));
    assert_eq!(ndis.u64(TO + 200), 0);
}

#[test]
fn offload_attributes_bring_all_four_tables() {
    let (driver, ndis) = spaces();
    driver.object(FROM, 0xA0, 1, 40);
    for (index, size) in [0xD8, 0xD8, 0x14, 0x14].into_iter().enumerate() {
        let table = FROM + 0x100 + 0x100 * index as u64;
        driver.object(table, 0xA7, 1, size);
        driver.put(table + u64::from(size) - 1, &[index as u8 + 1]);
        driver.put_u64(FROM + 8 + 8 * index as u64, table);
    }
    let shape = adapter_attributes(&driver, FROM).unwrap();
    assert!(carry(shape, &driver, FROM, &ndis, TO, ROOM).is_ok());
    for (index, size) in [0xD8u64, 0xD8, 0x14, 0x14].into_iter().enumerate() {
        let table = ndis.u64(TO + 8 + 8 * index as u64);
        assert_eq!(ndis.bytes(table + size - 1, 1), [index as u8 + 1]);
    }
}

#[test]
fn attributes_of_another_kind_are_not_supported() {
    let (driver, _) = spaces();
    driver.object(FROM, 0xA1, 1, 40);
    assert_eq!(adapter_attributes(&driver, FROM).err(), Some(Refusal::Unsupported));
    assert_eq!(Refusal::Unsupported.status() as u32, 0xC000_00BB);
}

#[test]
fn a_dma_description_has_room_for_what_ndis_reads_past_its_size() {
    let (driver, ndis) = spaces();
    driver.object(FROM, 0x83, 1, 36);
    driver.put_u32(FROM + 8, 0x10000);
    assert_eq!(carry(&Shape::SG_DMA, &driver, FROM, &ndis, TO, ROOM), Ok(48));
    assert_eq!(ndis.u32(TO + 8), 0x10000);
    assert_eq!(ndis.bytes(TO + 36, 12), [0; 12]);
}

#[test]
fn a_status_brings_its_buffer() {
    let (driver, ndis) = spaces();
    driver.object(FROM, 0x98, 1, 112);
    driver.put_u32(FROM + 20, 0x4001_0017);
    driver.put_u64(FROM + 48, 0x4000);
    driver.put_u32(FROM + 56, 40);
    driver.object(0x4000, 0x80, 1, 40);
    driver.put_u64(0x4000 + 16, 1_000_000_000);
    assert_eq!(carry(&Shape::STATUS, &driver, FROM, &ndis, TO, ROOM), Ok(152));
    assert_eq!(ndis.u32(TO + 20), 0x4001_0017);
    assert_eq!(ndis.u64(ndis.u64(TO + 48) + 16), 1_000_000_000);
}

#[test]
fn initialisation_brings_the_resources_and_the_port_state() {
    let (ndis, driver) = spaces();
    ndis.object(FROM, 0x81, 1, 64);
    ndis.put_u64(FROM + 24, 0xADD); // the context MiniportAddDevice gave, as it is
    ndis.put_u64(FROM + 8, 0x4000);
    ndis.put(0x4000, &[1, 0, 1, 0, 3, 0, 0, 0]);
    ndis.put(0x4008, &[9; 60]);
    ndis.put_u64(FROM + 48, 0x4100);
    ndis.object(0x4100, 0x80, 1, 20);
    ndis.put_u32(0x4110, 2);
    assert_eq!(carry(&Shape::INITIALIZE, &ndis, FROM, &driver, TO, ROOM), Ok(64 + 68 + 4 + 20));
    let resources = driver.u64(TO + 8);
    assert_eq!(driver.u32(resources + 4), 3);
    assert_eq!(driver.bytes(resources + 8, 60), [9; 60]);
    assert_eq!(driver.u32(driver.u64(TO + 48) + 16), 2);
    assert_eq!((driver.u64(TO + 24), driver.u64(TO + 56)), (0xADD, 0));
}

#[test]
fn a_restart_that_carries_attributes_is_not_passed_on_without_them() {
    let (ndis, driver) = spaces();
    ndis.object(FROM, 0x80, 1, 24);
    assert_eq!(carry(&Shape::RESTART, &ndis, FROM, &driver, TO, ROOM), Ok(24));
    ndis.put_u64(FROM + 8, 0x4000);
    let refused = carry(&Shape::RESTART, &ndis, FROM, &driver, TO, ROOM);
    assert_eq!(refused, Err(Refusal::Unsupported));
    ndis.object(FROM, 0x80, 1, 12);
    ndis.put_u32(FROM + 8, 4);
    assert_eq!(carry(&Shape::PAUSE, &ndis, FROM, &driver, TO, ROOM), Ok(12));
    assert_eq!(driver.u32(TO + 8), 4);
}
