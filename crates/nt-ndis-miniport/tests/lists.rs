//! A list arrives with all its data, one MDL to a buffer, and none of its owner's pointers.

mod memory;

use memory::Space;
use nt_ndis_miniport::{
    buffer_lengths, carry_list, complete_list, fail_list, link_list, mdl_bytes, next_list, BufferPlace,
    Refusal, MAX_BUFFERS,
};

const LIST: u64 = 0x1000;
const BUFFER: u64 = 0x1200;
const MDL: u64 = 0x1800;
const DATA: u64 = 0x2000;
const COPY: u64 = 0x9_0000;
const PLACES: [BufferPlace; 2] =
    [BufferPlace { mdl: 0xA_0000, data: 0xB_0FF0 }, BufferPlace { mdl: 0xA_0100, data: 0xB_2000 }];

/// A list of `buffers`, each the current MDL offset, the data length and its MDLs' sizes.
fn list(buffers: &[(u32, u32, &[u32])]) -> (Space, Space) {
    let owner = Space::new(&[(LIST, 0x1000), (DATA, 0x2000)]);
    owner.clear(LIST, 0x1000);
    let (mut mdl, mut data) = (MDL, DATA);
    for index in 0..0x2000 {
        owner.put(DATA + index, &[(index % 251) as u8]);
    }
    let mut link = LIST + 8;
    for (index, &(offset, length, sizes)) in buffers.iter().enumerate() {
        let buffer = BUFFER + 176 * index as u64;
        owner.put_u64(link, buffer);
        link = buffer;
        owner.put_u64(buffer + 8, mdl);
        owner.put_u32(buffer + 16, offset);
        owner.put_u64(buffer + 24, length.into());
        for (piece, &size) in sizes.iter().enumerate() {
            owner.put_u64(mdl, if piece + 1 < sizes.len() { mdl + 64 } else { 0 });
            owner.put(mdl + 10, &[5, 0]);
            owner.put_u64(mdl + 24, data);
            owner.put_u32(mdl + 40, size);
            mdl += 64;
            data += u64::from(size);
        }
    }
    owner.put_u32(LIST + 128, 0x800);
    owner.put_u32(LIST + 140, 0x103);
    for slot in 0..29 {
        owner.put_u64(LIST + 144 + slot * 8, 0x100 + slot);
    }
    owner.put_u64(LIST + 56, 0x5EC); // NdisReserved[1]
    owner.put_u64(LIST + 120, 0x5EC); // SourceHandle
    (owner, Space::new(&[(COPY, 384 + 176 * 2), (0xA_0000, 0x200), (0xB_0000, 0x3000)]))
}

#[test]
fn data_in_pieces_becomes_one_buffer() {
    // The first MDL is skipped whole, the second in part.
    let (owner, other) = list(&[(24, 100, &[20, 14, 90, 5])]);
    let mut lengths = [0; MAX_BUFFERS];
    assert_eq!(buffer_lengths(&owner, LIST, &mut lengths), Ok(1));
    assert_eq!(lengths[0], 100);
    carry_list(&owner, LIST, &other, COPY, &PLACES[..1]).unwrap();

    let buffer = other.u64(COPY + 8);
    assert_eq!(buffer, COPY + 384);
    assert_eq!((other.u64(buffer), other.u64(buffer + 24), other.u32(buffer + 40)), (0, 100, 0));
    let mdl = other.u64(buffer + 8);
    assert_eq!((mdl, other.u64(buffer + 32), other.u32(buffer + 16)), (PLACES[0].mdl, PLACES[0].mdl, 0));
    assert_eq!(other.bytes(PLACES[0].data, 100), owner.bytes(DATA + 24, 100));

    // Two pages, so two page numbers follow the header.
    assert_eq!(mdl_bytes(100), 64);
    assert_eq!((other.u64(mdl), other.u16(mdl + 8), other.u16(mdl + 10)), (0, 64, 5));
    assert_eq!(other.u64(mdl + 24), PLACES[0].data);
    assert_eq!((other.u64(mdl + 32), other.u32(mdl + 40), other.u32(mdl + 44)), (0xB_0000, 100, 0xFF0));
}

/// Wherever the data starts in its page.
#[test]
fn an_mdl_has_room_for_every_page_its_data_may_touch() {
    for (length, pages) in [(0, 1), (1, 1), (2, 2), (0x1000, 2), (0x1001, 2), (0x1002, 3)] {
        assert_eq!(mdl_bytes(length), 48 + 8 * pages, "{length}");
    }
}

#[test]
fn values_travel_and_private_fields_stay() {
    let (owner, other) = list(&[(0, 60, &[60]), (0, 61, &[61])]);
    carry_list(&owner, LIST, &other, COPY, &PLACES).unwrap();
    assert_eq!((other.u32(COPY + 128), other.u32(COPY + 140)), (0x800, 0x103));
    for slot in 0..29 {
        let expected = if [0, 2, 4, 5, 7, 8, 9].contains(&slot) { 0x100 + slot } else { 0 };
        assert_eq!(other.u64(COPY + 144 + slot * 8), expected, "slot {slot}");
    }
    assert_eq!((other.u64(COPY), other.u64(COPY + 56), other.u64(COPY + 120)), (0, 0, 0));
    let second = other.u64(other.u64(COPY + 8));
    assert_eq!((second, other.u64(second), other.u64(second + 24)), (COPY + 560, 0, 61));
    assert_eq!(other.bytes(PLACES[1].data, 61), owner.bytes(DATA + 60, 61));

    other.put_u32(COPY + 140, 0xC000_009A);
    complete_list(&other, COPY, &owner, LIST).unwrap();
    assert_eq!((owner.u32(LIST + 140), owner.u64(LIST + 56)), (0xC000_009A, 0x5EC));
    fail_list(&owner, LIST, 0xC000_00BBu32 as i32).unwrap();
    assert_eq!((owner.u32(LIST + 140), owner.u64(LIST + 144)), (0xC000_00BB, 0x100));
}

#[test]
fn lists_are_linked_by_whoever_owns_the_copies() {
    let (owner, other) = list(&[(0, 60, &[60])]);
    owner.put_u64(LIST, 0x7777);
    assert_eq!(next_list(&owner, LIST), Ok(0x7777));
    carry_list(&owner, LIST, &other, COPY, &PLACES[..1]).unwrap();
    assert_eq!(next_list(&other, COPY), Ok(0));
    link_list(&other, COPY, 0x1234).unwrap();
    assert_eq!(next_list(&other, COPY), Ok(0x1234));
}

#[test]
fn damaged_lists_are_refused() {
    let carry = |spaces: &(Space, Space), places: &[BufferPlace]| {
        carry_list(&spaces.0, LIST, &spaces.1, COPY, places)
    };
    let short = list(&[(0, 100, &[60])]);
    assert_eq!(carry(&short, &PLACES[..1]), Err(Refusal::BadObject));
    let two = list(&[(0, 60, &[60]), (0, 60, &[60])]);
    assert_eq!(carry(&two, &PLACES[..1]), Err(Refusal::BadObject));
    let one = list(&[(0, 60, &[60])]);
    assert_eq!(carry(&one, &PLACES), Err(Refusal::BadObject));
    // Memory that only its own process maps cannot be read from here.
    one.0.put(MDL + 10, &[2, 0]);
    assert_eq!(carry(&one, &PLACES[..1]), Err(Refusal::Unsupported));

    let mut lengths = [0; MAX_BUFFERS];
    one.0.put_u64(BUFFER, BUFFER);
    assert_eq!(buffer_lengths(&one.0, LIST, &mut lengths), Err(Refusal::NoRoom));
    let looped = list(&[(0, 60, &[0])]);
    looped.0.put_u64(MDL, MDL);
    assert_eq!(carry(&looped, &PLACES[..1]), Err(Refusal::BadObject));
}

#[test]
fn an_empty_buffer_carries_nothing() {
    let (owner, other) = list(&[(0, 0, &[])]);
    owner.put_u64(BUFFER + 8, 0);
    carry_list(&owner, LIST, &other, COPY, &PLACES[..1]).unwrap();
    assert_eq!(other.u32(PLACES[0].mdl + 40), 0);
}
