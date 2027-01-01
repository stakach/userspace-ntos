//! Counted-string descriptors over caller memory: the lengths `RtlInit*String` sets, and the two
//! `RtlAppendUnicode*ToString` exports.

use nt_ntdll_layout::UnicodeString;

/// `Length` and `MaximumLength` in bytes for a terminated text of `units` units of `unit_size`
/// bytes. A descriptor counts in 16 bits, so a longer text is described up to the last unit that
/// leaves room for a terminator (ReactOS `RtlInitUnicodeString` and `RtlInitAnsiString`).
pub fn described_lengths(units: usize, unit_size: u16) -> (u16, u16) {
    let most = (u16::MAX / unit_size - 1) * unit_size;
    let length = units
        .saturating_mul(usize::from(unit_size))
        .min(usize::from(most)) as u16;
    (length, length + unit_size)
}

/// Append `units` units at `source`, and a terminator when there is room for one. `false`, with
/// nothing written, when they do not fit. Appending nothing touches nothing.
///
/// # Safety
/// `destination` describes a writable buffer of `maximum_length` bytes, and `source` is readable
/// for `units` units. The two may overlap.
pub unsafe fn append(destination: &mut UnicodeString, source: *const u16, units: usize) -> bool {
    if units == 0 {
        return true;
    }
    let capacity = usize::from(destination.maximum_length);
    let length = usize::from(destination.length);
    let Some(total) = units
        .checked_mul(2)
        .and_then(|bytes| bytes.checked_add(length))
        .filter(|&total| total <= capacity)
    else {
        return false;
    };
    // SAFETY: `total` lies within the buffer, and so does the terminator when it is written.
    unsafe {
        let end = (destination.buffer as *mut u16).add(length / 2);
        core::ptr::copy(source, end, units);
        if total + 2 <= capacity {
            end.add(units).write(0);
        }
    }
    destination.length = total as u16;
    true
}

/// The difference of the first two units that differ under `fold`, else of the lengths.
pub fn compare(a: &[u16], b: &[u16], fold: impl Fn(u16) -> u16) -> i32 {
    a.iter()
        .zip(b)
        .map(|(&a, &b)| i32::from(fold(a)) - i32::from(fold(b)))
        .find(|&difference| difference != 0)
        .unwrap_or_else(|| a.len() as i32 - b.len() as i32)
}

/// The body bytes `RtlUnicodeStringToAnsiString` writes before its terminator into a caller's
/// buffer of `capacity` bytes for a text of `body` bytes, and whether that is all of it. `None`
/// when there is no room even for the terminator.
pub fn terminated_body(body: usize, capacity: usize) -> Option<(usize, bool)> {
    let room = capacity.checked_sub(1)?;
    Some((body.min(room), body <= room))
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;

    fn describe(buffer: &mut [u16], length: u16, capacity: u16) -> UnicodeString {
        let mut string = UnicodeString::default();
        (string.length, string.maximum_length) = (length, capacity);
        string.buffer = buffer.as_mut_ptr() as u64;
        string
    }

    #[test]
    fn long_text_is_described_up_to_the_counter() {
        assert_eq!(described_lengths(0, 2), (0, 2));
        assert_eq!(described_lengths(5, 2), (10, 12));
        assert_eq!(described_lengths(32766, 2), (0xfffc, 0xfffe));
        assert_eq!(described_lengths(32768, 2), (0xfffc, 0xfffe));
        assert_eq!(described_lengths(40000, 2), (0xfffc, 0xfffe));
        assert_eq!(described_lengths(65535, 1), (0xfffe, 0xffff));
    }

    // Wine ntdll `app_asc2str` and `app_uni2str` rows, in units.
    #[test]
    fn append_terminates_when_there_is_room() {
        let more = [b'x' as u16, b'y' as u16];
        for (capacity, fits, expected) in [
            (10, true, [1, 2, 120, 121, 0, 9]),
            (9, true, [1, 2, 120, 121, 9, 9]),
            (8, true, [1, 2, 120, 121, 9, 9]),
            (7, false, [1, 2, 9, 9, 9, 9]),
        ] {
            let mut buffer = [1u16, 2, 9, 9, 9, 9];
            let mut string = describe(&mut buffer, 4, capacity);
            assert_eq!(unsafe { append(&mut string, more.as_ptr(), 2) }, fits);
            assert_eq!(buffer, expected, "capacity {capacity}");
            assert_eq!(string.length, if fits { 8 } else { 4 });
        }
    }

    #[test]
    fn strings_compare_by_unit_then_length() {
        let fold = |unit| if unit == 0x434 { 0x414 } else { unit };
        assert_eq!(compare(&[1, 0x434], &[1, 0x414], fold), 0);
        assert_eq!(compare(&[1, 5], &[1, 3, 9], fold), 2);
        assert_eq!(compare(&[1], &[1, 3, 9], fold), -2);
    }

    #[test]
    fn appending_nothing_needs_no_buffer() {
        let mut empty = UnicodeString::default();
        assert!(unsafe { append(&mut empty, core::ptr::null(), 0) });
        assert_eq!((empty.length, empty.buffer), (0, 0));
    }

    #[test]
    fn a_string_can_be_appended_to_itself() {
        let mut buffer = [1u16, 2, 9, 9, 9];
        let mut string = describe(&mut buffer, 4, 10);
        let source = string.buffer as *const u16;
        assert!(unsafe { append(&mut string, source, 2) });
        assert_eq!(buffer, [1, 2, 1, 2, 0]);
    }

    #[test]
    fn a_short_ansi_buffer_takes_what_fits() {
        assert_eq!(terminated_body(6, 7), Some((6, true)));
        assert_eq!(terminated_body(6, 6), Some((5, false)));
        assert_eq!(terminated_body(6, 4), Some((3, false)));
        assert_eq!(terminated_body(6, 1), Some((0, false)));
        assert_eq!(terminated_body(6, 0), None);
    }
}
