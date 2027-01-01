//! The environment block itself: `NAME=VALUE` strings ended by an empty string, in UTF-16 units.
//!
//! Everything here works on the units as they are, so a string without `=`, an unpaired surrogate
//! or a block of any length survives an edit. `fold` is the system's upper-case mapping, by which
//! names are compared and sorted.

use alloc::vec::Vec;

use super::counted_string::compare;

const EQUALS: u16 = b'=' as u16;
const PERCENT: u16 = b'%' as u16;

/// A name that is empty, or that has `=` anywhere but first (`=C:` holds a drive's directory).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidName;

/// The strings of a block, each with its offset and without its terminator.
fn strings(block: &[u16]) -> impl Iterator<Item = (usize, &[u16])> {
    let mut next = 0;
    core::iter::from_fn(move || {
        let start = next;
        let rest = &block[start..];
        let length = rest.iter().position(|&unit| unit == 0).unwrap_or(rest.len());
        next = (start + length + 1).min(block.len());
        (length != 0).then(|| (start, &rest[..length]))
    })
}

/// The name of a string: what comes before the first `=` that is not its first unit.
fn name_of(string: &[u16]) -> Option<&[u16]> {
    let equals = string.iter().skip(1).position(|&unit| unit == EQUALS)?;
    Some(&string[..equals + 1])
}

/// The value of the variable `name`.
pub fn find<'a>(block: &'a [u16], name: &[u16], fold: impl Fn(u16) -> u16) -> Option<&'a [u16]> {
    if name.is_empty() {
        return None;
    }
    strings(block).map(|(_, string)| string).find_map(|string| {
        let (start, rest) = string.split_at_checked(name.len())?;
        let value = rest.strip_prefix(&[EQUALS])?;
        (compare(start, name, &fold) == 0).then_some(value)
    })
}

/// The block with `name` set to `value`, or without it for `None`. `Ok(None)` when there is
/// nothing to change. A new variable goes before the first name that sorts after it.
pub fn set(
    block: &[u16],
    name: &[u16],
    value: Option<&[u16]>,
    fold: impl Fn(u16) -> u16,
) -> Result<Option<Vec<u16>>, InvalidName> {
    if name.is_empty() || name[1..].contains(&EQUALS) {
        return Err(InvalidName);
    }
    let mut end = 0;
    let mut place = None;
    for (start, string) in strings(block) {
        end = (start + string.len() + 1).min(block.len());
        let order = name_of(string).map_or(-1, |found| compare(found, name, &fold));
        if order == 0 {
            place = Some((start, end));
            break;
        }
        if order > 0 && place.is_none() {
            place = Some((start, start));
        }
    }
    let (start, after) = place.unwrap_or((end, end));
    if value.is_none() && start == after {
        return Ok(None);
    }
    let added = value.map_or(0, |value| name.len() + value.len() + 2);
    let mut changed = Vec::with_capacity(block.len() + added + 2);
    changed.extend_from_slice(&block[..start]);
    if let Some(value) = value {
        changed.extend_from_slice(name);
        changed.push(EQUALS);
        changed.extend_from_slice(value);
        changed.push(0);
    }
    changed.extend_from_slice(&block[after..]);
    // The empty string that ends the block; a block without variables gets two terminators.
    while !changed.ends_with(&[0, 0]) {
        changed.push(0);
    }
    Ok(Some(changed))
}

/// Replace each `%NAME%` of `source` that names a variable, into `destination`. The result is the
/// length of the whole expansion with its terminator, and whether it fitted.
///
/// What does not fit is cut as Windows cuts it (Wine ntdll `test_RtlExpandEnvironmentStrings`):
/// text up to the unit before the last, a value not at all, and nothing is written after that. A
/// terminator stands after a value, or where one was left out, until text takes its place.
pub fn expand(
    block: &[u16],
    mut source: &[u16],
    destination: &mut [u16],
    fold: impl Fn(u16) -> u16,
) -> (usize, bool) {
    let mut total = 1;
    let mut room = destination;
    while let Some(&first) = source.first() {
        let closing = source[1..].iter().position(|&unit| unit == PERCENT);
        let (length, value) = match closing {
            Some(name) if first == PERCENT => {
                (name + 2, find(block, &source[1..=name], &fold))
            }
            Some(text) => (text + 1, None),
            None => (source.len(), None),
        };
        let (text, rest) = source.split_at(length);
        source = rest;
        let piece = value.unwrap_or(text);
        total += piece.len();
        if piece.len() < room.len() {
            let (taken, left) = core::mem::take(&mut room).split_at_mut(piece.len());
            taken.copy_from_slice(piece);
            room = left;
            if value.is_some() {
                room[0] = 0;
            }
        } else if let Some(last) = room.len().checked_sub(1) {
            if value.is_none() {
                room[..last].copy_from_slice(&piece[..last]);
            } else {
                room[0] = 0;
            }
            room = &mut [];
        }
    }
    match room.first_mut() {
        Some(end) => {
            *end = 0;
            (total, true)
        }
        None => (total, false),
    }
}

/// The whole expansion of `source`, with its terminator.
pub fn expanded(block: &[u16], source: &[u16], fold: impl Fn(u16) -> u16) -> Vec<u16> {
    let (length, _) = expand(block, source, &mut [], &fold);
    let mut text = alloc::vec![0; length];
    expand(block, source, &mut text, &fold);
    text
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::super::strings::upcase_char;
    use super::*;
    use std::string::String;

    fn u(text: &str) -> Vec<u16> {
        text.encode_utf16().collect()
    }

    fn block(text: &str) -> Vec<u16> {
        u(&text.replace('|', "\0"))
    }

    fn set_text(from: &str, name: &str, value: Option<&str>) -> Option<String> {
        set(&block(from), &u(name), value.map(u).as_deref(), upcase_char)
            .unwrap()
            .map(|block| String::from_utf16(&block).unwrap().replace('\0', "|"))
    }

    // Wine ntdll `testQuery`.
    #[test]
    fn find_matches_wine_rows() {
        let small = block("foo=toto|fo=titi|fooo=tutu|sr=an=ouo|=oOH=III|nul=||");
        for (name, value) in [
            ("foo", Some("toto")),
            ("FoO", Some("toto")),
            ("foo=", None),
            ("foo ", None),
            ("fooo", Some("tutu")),
            ("f", None),
            ("sr=an", Some("ouo")),
            ("sr", Some("an=ouo")),
            ("=oOH", Some("III")),
            ("", None),
            ("nul", Some("")),
        ] {
            assert_eq!(find(&small, &u(name), upcase_char), value.map(u).as_deref(), "{name}");
        }
    }

    #[test]
    fn set_keeps_names_sorted_and_everything_else_as_it_is() {
        assert_eq!(set_text("|", "A", Some("1")).unwrap(), "A=1||");
        assert_eq!(set_text("", "A", Some("")).unwrap(), "A=||");
        assert_eq!(set_text("A=1|C=3||", "b", Some("2")).unwrap(), "A=1|b=2|C=3||");
        assert_eq!(set_text("A=1|C=3||", "D", Some("4")).unwrap(), "A=1|C=3|D=4||");
        assert_eq!(set_text("Path=x|plain|Z=1||", "PATH", Some("yy")).unwrap(), "PATH=yy|plain|Z=1||");
        // An unsorted block: the variable itself is found behind a name that sorts after it.
        assert_eq!(set_text("Z=1|A=1||", "A", Some("2")).unwrap(), "Z=1|A=2||");
        assert_eq!(set_text("=C:=C:\\a|P=1||", "=C:", Some("C:\\b")).unwrap(), "=C:=C:\\b|P=1||");
        assert_eq!(set_text("A=1|B=2||", "a", None).unwrap(), "B=2||");
        assert_eq!(set_text("A=1||", "A", None).unwrap(), "||");
        assert_eq!(set_text("A=1||", "B", None), None);
        for name in ["", "A=B", "=C:="] {
            assert_eq!(set(&block("A=1||"), &u(name), None, upcase_char), Err(InvalidName));
        }
    }

    #[test]
    fn names_compare_with_the_given_fold_and_units_survive() {
        let mut odd = u("\u{c4}=1\0");
        odd.extend([b'S' as u16, EQUALS, 0xd800, 0, 0]);
        let changed = set(&odd, &u("\u{e4}"), Some(&u("2")), upcase_char).unwrap().unwrap();
        assert_eq!(changed[..4], u("\u{e4}=2\0"));
        assert_eq!(changed[4..], odd[4..]);
    }

    #[test]
    fn a_block_has_no_length_limit() {
        let mut long = u("A=");
        long.resize(40_000, b'x' as u16);
        long.extend(u("\0Z=last\0\0"));
        assert_eq!(find(&long, &u("z"), upcase_char), Some(&u("last")[..]));
        let changed = set(&long, &u("M"), Some(&u("1")), upcase_char).unwrap().unwrap();
        assert_eq!(changed.len(), long.len() + 4);
        assert_eq!(find(&changed, &u("Z"), upcase_char), Some(&u("last")[..]));
    }

    // Wine ntdll `test_RtlExpandEnvironmentStrings`: source, buffer afterwards, its size, length.
    #[test]
    fn expand_matches_wine_rows() {
        const LONG: &str = "Long long value";
        const ONE: &str = "%TVAR% long long";
        const TWO: &str = "%TVAR%%TVAR% long";
        const APART: &str = "%TVAR% %TVAR% long";
        const UNKNOWN: &str = "%TVAR2% long long";
        const OPEN: &str = "%TVAR long long";
        const FULL: &str = "abcdefghijklmnopqrstuv";
        #[rustfmt::skip]
        let rows = [
            (LONG, FULL, 0, 16), (LONG, FULL, 1, 16), (LONG, "Lbcdefghijklmnopqrstuv", 2, 16),
            (LONG, "Locdefghijklmnopqrstuv", 3, 16), (LONG, "Long long valuopqrstuv", 15, 16),
            (LONG, LONG, 16, 16), (LONG, LONG, 17, 16),
            (ONE, FULL, 0, 15), (ONE, "", 1, 15), (ONE, "", 2, 15), (ONE, "", 4, 15),
            (ONE, "WINE", 5, 15), (ONE, "WINE fghijklmnopqrstuv", 6, 15),
            (ONE, "WINE lghijklmnopqrstuv", 7, 15), (ONE, "WINE long long", 15, 15),
            (ONE, "WINE long long", 16, 15),
            (TWO, "", 4, 14), (TWO, "WINE", 5, 14), (TWO, "WINE", 6, 14), (TWO, "WINE", 8, 14),
            (TWO, "WINEWINE", 9, 14), (TWO, "WINEWINE jklmnopqrstuv", 10, 14),
            (TWO, "WINEWINE long", 14, 14), (TWO, "WINEWINE long", 15, 14),
            (APART, "WINE", 5, 15), (APART, "WINE ", 6, 15), (APART, "WINE ", 8, 15),
            (APART, "WINE ", 9, 15), (APART, "WINE WINE", 10, 15),
            (APART, "WINE WINE klmnopqrstuv", 11, 15), (APART, "WINE WINE llmnopqrstuv", 12, 15),
            (APART, "WINE WINE lonnopqrstuv", 14, 15), (APART, "WINE WINE long", 15, 15),
            (APART, "WINE WINE long", 16, 15),
            (UNKNOWN, FULL, 1, 18), (UNKNOWN, "%bcdefghijklmnopqrstuv", 2, 18),
            (UNKNOWN, "%TVdefghijklmnopqrstuv", 4, 18), (UNKNOWN, "%TVAR2ghijklmnopqrstuv", 7, 18),
            (UNKNOWN, "%TVAR2%hijklmnopqrstuv", 8, 18), (UNKNOWN, "%TVAR2% ijklmnopqrstuv", 9, 18),
            (UNKNOWN, "%TVAR2% ljklmnopqrstuv", 10, 18), (UNKNOWN, UNKNOWN, 18, 18),
            (UNKNOWN, UNKNOWN, 19, 18),
            (OPEN, FULL, 1, 16), (OPEN, "%bcdefghijklmnopqrstuv", 2, 16),
            (OPEN, "%Tcdefghijklmnopqrstuv", 3, 16), (OPEN, "%TVAR long lonopqrstuv", 15, 16),
            (OPEN, OPEN, 16, 16), (OPEN, OPEN, 17, 16),
        ];
        let variables = block("TVAR=WINE||");
        for (row, (source, expected, size, length)) in rows.into_iter().enumerate() {
            let mut buffer = u(FULL);
            buffer.push(0);
            let result = expand(&variables, &u(source), &mut buffer[..size], upcase_char);
            assert_eq!(result, (length, size >= length), "row {row}");
            let end = buffer.iter().position(|&unit| unit == 0).unwrap();
            assert_eq!(String::from_utf16(&buffer[..end]).unwrap(), expected, "row {row}");
        }
    }

    #[test]
    fn expanded_gives_the_whole_text() {
        let variables = block("foo=toto|=oOH=III||");
        for (source, text) in [
            ("hello%foo%world", "hellototoworld"),
            ("hello%=oOH%world", "helloIIIworld"),
            ("hello%foo", "hello%foo"),
            ("hello%bar%world", "hello%bar%world"),
            ("%%foo%", "%%foo%"),
            ("", ""),
        ] {
            let mut expected = u(text);
            expected.push(0);
            assert_eq!(expanded(&variables, &u(source), upcase_char), expected, "{source}");
        }
    }
}
