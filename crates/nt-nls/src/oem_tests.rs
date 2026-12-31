use super::*;
extern crate std;
use std::vec::Vec;

/// Code page 437 in the layout of `c_437.nls`, with the few characters the tests use.
fn page() -> Vec<u16> {
    let mut table = std::vec![0u16; 13];
    (table[0], table[1], table[2], table[3], table[4]) = (13, 437, 1, 0x3f, 0x3f);
    table.push(256 + 3);
    table.extend((0..256u16).map(|byte| match byte {
        0x80 => 0xc7,
        0x81 => 0xfc,
        _ => byte,
    }));
    table.extend([0, 0, 0]);
    let mut bytes = std::vec![0x3fu8; 0x1_0000];
    for ascii in 0..0x80u8 {
        bytes[usize::from(ascii)] = ascii;
    }
    (bytes[0xc7], bytes[0xfc]) = (0x80, 0x81);
    table.extend(
        bytes
            .chunks(2)
            .map(|pair| u16::from_le_bytes([pair[0], pair[1]])),
    );
    table
}

#[test]
fn only_the_named_page_is_accepted() {
    let words = page();
    assert!(OemSbcs::from_words(&words, 437).is_some());
    assert!(OemSbcs::from_words(&words, 850).is_none());
    assert!(OemSbcs::from_words(&words[..words.len() - 1], 437).is_none());
}

#[test]
fn names_are_widened_at_any_address_and_within_the_room() {
    let words = page();
    let oem = OemSbcs::from_words(&words, 437).unwrap();
    let mut raw = [0xeeu8; 9];
    // SAFETY: the buffers have the lengths that are passed.
    let odd = unsafe { raw.as_mut_ptr().add(1) }.cast::<u16>();
    // SAFETY: as above.
    assert_eq!(
        // SAFETY: as above.
        unsafe { oem.to_unicode(odd, 7, b"A\x81BCD".as_ptr(), 5) },
        6
    );
    assert_eq!(raw, [0xee, b'A', 0, 0xfc, 0, b'B', 0, 0xee, 0xee]);
}

#[test]
fn a_character_that_the_page_lacks_is_reported() {
    let words = page();
    let oem = OemSbcs::from_words(&words, 437).unwrap();
    let narrow = |text: &str| {
        let units: Vec<u16> = text.encode_utf16().collect();
        let mut out = std::vec![0u8; units.len()];
        // SAFETY: both buffers have `units.len()` elements.
        let mapped = unsafe { oem.from_unicode(out.as_mut_ptr(), units.as_ptr(), units.len()) };
        (out, mapped)
    };
    assert_eq!(narrow("Zürich?"), (b"Z\x81rich?".to_vec(), true));
    assert_eq!(narrow("\u{4e00}x"), (b"?x".to_vec(), false));
    let mut out = [0u8; 2];
    let upcase = |unit| if unit == 0x41 { 0xfc } else { unit };
    // SAFETY: both buffers have two elements.
    assert!(unsafe { oem.from_unicode_with(out.as_mut_ptr(), [0x41, 0x42].as_ptr(), 2, upcase) });
    assert_eq!(out, *b"\x81B");
}

#[test]
fn a_counted_string_has_no_terminator() {
    let room = |length, maximum| Ok(StringRoom { length, maximum });
    assert_eq!(Destination::Allocated.counted_unicode(3), room(6, 6));
    assert_eq!(Destination::Given(6).counted_unicode(3), room(6, 6));
    assert_eq!(
        Destination::Given(5).counted_unicode(3),
        Err(STATUS_BUFFER_OVERFLOW)
    );
    assert_eq!(
        Destination::Allocated.counted_unicode(0x8000),
        Err(STATUS_INVALID_PARAMETER_2)
    );
    assert_eq!(Destination::Given(4).counted_oem(6), room(3, 4));
    assert_eq!(
        Destination::Given(2).counted_oem(6),
        Err(STATUS_BUFFER_OVERFLOW)
    );
    // The other form needs one byte more, also for an empty string.
    assert_eq!(Destination::Allocated.oem(6), room(3, 4));
    assert_eq!(Destination::Given(3).oem(6), Err(STATUS_BUFFER_OVERFLOW));
    assert_eq!(Destination::Allocated.oem(0), room(0, 1));
    assert_eq!(Destination::Allocated.unicode(3), room(6, 8));
    assert_eq!(
        Destination::Given(6).unicode(3),
        Err(STATUS_BUFFER_OVERFLOW)
    );
}
