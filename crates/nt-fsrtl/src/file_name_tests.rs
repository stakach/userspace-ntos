//! The cases are those of ReactOS's `FsRtlLegal.c`.

use super::*;

/// A name, whether FAT takes it, and what the caller must permit for that: wildcards, a path,
/// a leading backslash.
type Case = (&'static [u8], bool, Option<(bool, bool, bool)>);

#[rustfmt::skip]
const NAMES: &[Case] = &[
    (b"", false, None),
    (b"a", true, Some((false, false, false))),
    (b"A", true, Some((false, false, false))),
    (b".", true, Some((true, false, false))),
    (b"..", true, Some((true, false, false))),
    (b"...", false, None),
    (b"A ", false, None),
    (b" ", false, None),
    (b" A", true, Some((false, false, false))),
    (b" A ", false, None),
    (b"A.", false, None),
    (b".A", false, Some((false, false, false))),
    (b".A.", false, None),
    (b"*", true, Some((true, false, false))),
    (b"?", true, Some((true, false, false))),
    (b"????????.???", true, Some((true, false, false))),
    (b"????????????", true, Some((true, false, false))),
    (b"????????.????", true, Some((true, false, false))),
    (b"??????????????????", true, Some((true, false, false))),
    (b"?*?*?*?*?*?*?*?*?*", true, Some((true, false, false))),
    (b"ABCDEFGHIJKLMNOPQ*", true, Some((true, false, false))),
    (b"ABCDEFGHI\\*", false, Some((true, true, false))),
    (b"*\\ABCDEFGHI", false, Some((true, true, false))),
    (b"?.?.?", true, Some((true, false, false))),
    (b"?..?", true, Some((true, false, false))),
    (b"? ", true, Some((true, false, false))),
    (b" ?", true, Some((true, false, false))),
    (b"?.", true, Some((true, false, false))),
    (b".?", true, Some((true, false, false))),
    (b"? .?", true, Some((true, false, false))),
    (b"A?A", true, Some((true, false, false))),
    (b"A*A", true, Some((true, false, false))),
    (b"A<A", true, Some((true, false, false))),
    (b"A>A", true, Some((true, false, false))),
    (b"A\"A", true, Some((true, false, false))),
    (b"A'A", true, Some((false, false, false))),
    (b"A:A", false, None),
    (b"A\x1fG", false, None),
    (b"A\x01G", false, None),
    (b"A\x0aG", false, None),
    (b"A\x0dG", false, None),
    (b"\x7f", true, Some((false, false, false))),
    (b"\x80", true, Some((false, false, false))),
    (b"\xff", true, Some((false, false, false))),
    (b"ABCDEFGH.IJK", true, Some((false, false, false))),
    (b"ABCDEFGHX.IJK", false, Some((false, false, false))),
    (b"ABCDEFGHX.IJ", false, Some((false, false, false))),
    (b"ABCDEFGH.IJKX", false, Some((false, false, false))),
    (b"ABCDEFG.IJKX", false, Some((false, false, false))),
    (b"ABCDEFGH", true, Some((false, false, false))),
    (b"ABCDEFGHX", false, Some((false, false, false))),
    (b"A.B", true, Some((false, false, false))),
    (b"A..B", false, Some((false, false, false))),
    (b"A.B.", false, None),
    (b"A.B.C", false, Some((false, false, false))),
    (b"A .B", false, Some((false, false, false))),
    (b" A .B", false, Some((false, false, false))),
    (b"A. B", true, Some((false, false, false))),
    (b"A. B ", false, None),
    (b"A. B ", false, None),
    (b" A . B", false, Some((false, false, false))),
    (b" A . B ", false, None),
    (b"\\ABCDEFGH.IJK", true, Some((false, false, true))),
    (b"ABCDEFGH.IJK\\", true, Some((false, true, false))),
    (b"\\ABCDEFGH.IJK\\", true, Some((false, true, true))),
    (b"\\", true, Some((false, false, true))),
    (b"\\\\", false, None),
    (b"\\\\B", false, None),
    (b"A\\", true, Some((false, true, false))),
    (b"A\\B", true, Some((false, true, false))),
    (b"A\\\\", false, None),
    (b"A\\\\B", false, None),
    (b"0BCDEF.HI\\1BCDEF.HI\\2BCDEF.HI\\3BCDEF.HI\\4BCDEF.HI\\5BCDEF.HI\\6BCDEF.HI\\7BCDEF.HI\\8BCDEF.HI\\9BCDEF.HI\\0BCDEF.HI\\1BCDEF.HI\\2BCDEF.HI\\3BCDEF.HI\\4BCDEF.HI\\5BCDEF.HI\\6BCDEF.HI\\7BCDEF.HI\\8BCDEF.HI\\9BCDEF.HI\\0BCDEF.HI\\1BCDEF.HI\\2BCDEF.HI\\3BCDEF.HI\\4BCDEF.HI\\5BCDEF.HI\\6BCDEF.HI", true, Some((false, true, false))),
    (b"0BCDEF.HI\\1BCDEF.HI\\2BCDEF.HI\\3BCDEF.HI\\4BCDEF.HI\\5BCDEF.HI\\6BCDEF.HI\\7BCDEF.HI\\8BCDEF.HI\\9BCDEF.HI\\0BCDEF.HI\\1BCDEF.HI\\2BCDEF.HI\\3BCDEF.HI\\4BCDEF.HI\\5BCDEF.HI\\6BCDEF.HI\\7BCDEF.HI\\8BCDEF.HI\\9BCDEF.HI\\0BCDEF.HI\\1BCDEF.HI\\2BCDEF.HI\\3BCDEF.HI\\4BCDEF.HI\\5BCDEF.HI\\6BCDEF.HI\\", true, Some((false, true, false))),
    (b"0BCDEF.HI\\1BCDEF.HI\\2BCDEF.HI\\3BCDEF.HI\\4BCDEF.HI\\5BCDEF.HI\\6BCDEF.HI\\7BCDEF.HI\\8BCDEF.HI\\9BCDEF.HI\\0BCDEF.HI\\1BCDEF.HI\\2BCDEF.HI\\3BCDEF.HI\\4BCDEF.HI\\5BCDEF.HI\\6BCDEF.HI\\7BCDEF.HI\\8BCDEF.HI\\9BCDEF.HI\\0BCDEF.HI\\1BCDEF.HI\\2BCDEF.HI\\3BCDEF.HI\\4BCDEF.HI\\5BCDEF.HI\\6BCDEF.HI\\7", true, Some((false, true, false))),
];

#[test]
fn fat_names_follow_the_reference_cases() {
    for (name, legal, needs) in NAMES {
        for flags in 0..8 {
            let allowed = Allowed {
                wildcards: flags & 1 != 0,
                path: flags & 2 != 0,
                leading_backslash: flags & 4 != 0,
            };
            let permitted = needs.is_none_or(|(wildcards, path, leading)| {
                (!wildcards || allowed.wildcards)
                    && (!path || allowed.path)
                    && (!leading || allowed.leading_backslash)
            });
            assert_eq!(
                is_fat_name(name, allowed, |_| false),
                *legal && permitted,
                "{:?} {allowed:?}",
                name.escape_ascii()
            );
        }
    }
}

#[test]
fn a_double_byte_character_is_not_split_by_the_base_name_or_the_end() {
    let lead = |byte: u8| byte == 0x81;
    let none = Allowed::default();
    assert!(is_fat_name(b"ABCDEF\x81\x5c.X", none, lead));
    assert!(!is_fat_name(b"ABCDEFG\x81\x5c", none, lead));
    assert!(!is_fat_name(b"A\x81", none, lead));
    // The second byte of a character looks like a separator here.
    let path = Allowed { path: true, ..none };
    assert!(is_fat_name(b"A\x81\x5c\\B", path, lead));
}

#[test]
fn the_character_table_is_the_documented_one() {
    let with = |flags: u8| (0..128u8).filter(move |byte| LEGAL_ANSI[*byte as usize] == flags);
    assert!(with(0).eq(*b"\0/\\"));
    assert!(with(OLE).eq((1..0x20).chain(*b"|")));
    assert!(with(WILD | OLE).eq(*b"\"*<>?"));
    assert!(with(HPFS | NTFS | OLE).eq(*b"+,;=[]"));
    assert!(with(FAT | HPFS | NTFS).eq(*b"!."));
    assert!(with(NTFS).eq(*b":"));
}

#[test]
fn a_path_is_split_at_its_first_inner_backslash() {
    let split = |path: &str| {
        let units: std::vec::Vec<u16> = path.encode_utf16().collect();
        let (first, rest) = dissect(&units);
        let text =
            |part: core::ops::Range<usize>| std::string::String::from_utf16(&units[part]).unwrap();
        (text(first), rest.map(text))
    };
    let some = |text: &str| Some(std::string::String::from(text));
    assert_eq!(split(r"\A\B\C"), ("A".into(), some(r"B\C")));
    assert_eq!(split(r"A\B"), ("A".into(), some("B")));
    assert_eq!(split(r"\A"), ("A".into(), None));
    assert_eq!(split(r"A\"), ("A".into(), some("")));
    assert_eq!(split(r"\\A"), ("".into(), some("A")));
    assert_eq!(split(r"\"), ("".into(), None));
}
