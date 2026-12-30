//! A request reaches the miniport with its buffer, and only the answer comes back.

mod memory;

use memory::Space;
use nt_ndis_miniport::{carry_oid_request, finish_oid_request, Refusal};

const REQUEST: u64 = 0x1000;
const BUFFER: u64 = 0x2000;
const COPY: u64 = 0x9_0000;

fn request(kind: u32, length: u32) -> (Space, Space) {
    let ndis = Space::new(&[(REQUEST, 248), (BUFFER, 0x100)]);
    ndis.object(REQUEST, 0x96, 1, 236);
    ndis.put_u32(REQUEST + 4, kind);
    ndis.put_u32(REQUEST + 32, 0x0001_010E);
    ndis.put_u64(REQUEST + 40, BUFFER);
    ndis.put_u32(REQUEST + 48, length);
    ndis.put_u64(REQUEST + 72, 0x5EC); // NdisReserved
    ndis.put_u64(REQUEST + 216, 0x5EC); // SourceReserved
    ndis.put(BUFFER, &[0x11; 0x100]);
    (ndis, Space::new(&[(COPY, 0x400)]))
}

#[test]
fn a_query_returns_its_data_and_counts() {
    let (ndis, driver) = request(0, 8);
    assert_eq!(carry_oid_request(&ndis, REQUEST, &driver, COPY, 0x400), Ok(256));
    assert_eq!(driver.u32(COPY + 32), 0x0001_010E);
    assert_eq!((driver.u64(COPY + 72), driver.u64(COPY + 216)), (0, 0));
    assert_eq!(driver.u64(COPY + 40), COPY + 248);

    driver.put_u64(COPY + 248, 0xBEEF);
    driver.put_u32(COPY + 52, 8);
    driver.put_u32(COPY + 56, 8);
    // What a miniport must not do has no effect on where the answer goes.
    driver.put_u32(COPY + 48, 0x4000);
    driver.put_u64(COPY + 40, 0xBAD);
    finish_oid_request(&driver, COPY, &ndis, REQUEST).unwrap();
    assert_eq!(ndis.u64(BUFFER), 0xBEEF);
    assert_eq!(ndis.bytes(BUFFER + 8, 1), [0x11]);
    assert_eq!((ndis.u32(REQUEST + 48), ndis.u32(REQUEST + 52), ndis.u32(REQUEST + 56)), (8, 8, 8));
    assert_eq!((ndis.u64(REQUEST + 40), ndis.u64(REQUEST + 72)), (BUFFER, 0x5EC));
}

#[test]
fn a_set_does_not_write_its_buffer_back() {
    let (ndis, driver) = request(1, 4);
    ndis.put_u32(BUFFER, 0x2B);
    carry_oid_request(&ndis, REQUEST, &driver, COPY, 0x400).unwrap();
    assert_eq!(driver.u32(COPY + 248), 0x2B);
    driver.put_u32(COPY + 248, 0);
    driver.put_u32(COPY + 52, 4);
    finish_oid_request(&driver, COPY, &ndis, REQUEST).unwrap();
    assert_eq!((ndis.u32(BUFFER), ndis.u32(REQUEST + 52)), (0x2B, 4));
}

#[test]
fn a_method_uses_the_larger_of_its_two_lengths() {
    let (ndis, driver) = request(12, 4);
    ndis.put_u32(REQUEST + 52, 16);
    ndis.put_u32(REQUEST + 56, 7);
    assert_eq!(carry_oid_request(&ndis, REQUEST, &driver, COPY, 0x400), Ok(264));
    driver.put(COPY + 248, &[0x22; 16]);
    for (offset, count) in [(56, 99), (60, 16), (64, 4), (68, 0)] {
        driver.put_u32(COPY + offset, count);
    }
    finish_oid_request(&driver, COPY, &ndis, REQUEST).unwrap();
    assert_eq!(ndis.bytes(BUFFER, 17), [[0x22; 16].as_slice(), &[0x11]].concat());
    let counts = [52, 56, 60, 64].map(|offset| ndis.u32(REQUEST + offset));
    assert_eq!(counts, [16, 7, 16, 4], "the lengths and the method are the caller's");
}

#[test]
fn a_request_without_a_buffer_needs_none() {
    let (ndis, driver) = request(0, 8);
    ndis.put_u64(REQUEST + 40, 0);
    assert_eq!(carry_oid_request(&ndis, REQUEST, &driver, COPY, 248), Ok(248));
    assert_eq!(driver.u64(COPY + 40), 0);
    finish_oid_request(&driver, COPY, &ndis, REQUEST).unwrap();
}

#[test]
fn what_cannot_be_carried_is_refused() {
    let (ndis, driver) = request(0, 8);
    let carry = |room| carry_oid_request(&ndis, REQUEST, &driver, COPY, room);
    assert_eq!(carry(255), Err(Refusal::NoRoom));
    ndis.put_u32(REQUEST + 48, 0x101);
    assert_eq!(carry(0x400), Err(Refusal::BadAddress));
    ndis.put(REQUEST + 2, &235u16.to_le_bytes());
    assert_eq!(carry(0x400), Err(Refusal::BadObject));
    ndis.object(REQUEST, 0x80, 1, 236);
    assert_eq!(carry(0x400), Err(Refusal::BadObject));
}
