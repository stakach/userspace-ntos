//! The expectations of ReactOS's kernel test `ntos_fsrtl/FsRtlExpression.c`, which hold on Windows.
//! Each row: expression, name, whether case is ignored, whether the name matches.

use super::{has_wildcards, is_name_in_expression};
use std::vec::Vec;

#[rustfmt::skip]
const EXPECTED: &[(&str, &str, bool, bool)] = &[
    ("", "", false, true),
    ("", "a", false, false),
    ("*", "a", false, true),
    ("*", "", false, false),
    ("**", "", false, false),
    ("**", "a", false, true),
    ("ntdll.dll", ".", false, false),
    ("ntdll.dll", "~1", false, false),
    ("ntdll.dll", "..", false, false),
    ("ntdll.dll", "ntdll.dll", false, true),
    ("smss.exe", ".", false, false),
    ("smss.exe", "~1", false, false),
    ("smss.exe", "..", false, false),
    ("smss.exe", "ntdll.dll", false, false),
    ("smss.exe", "NTDLL.DLL", false, false),
    ("nt??krnl.???", "ntoskrnl.exe", false, true),
    ("he*o", "hello", false, true),
    ("he*o", "helo", false, true),
    ("he*o", "hella", false, false),
    ("he*", "hello", false, true),
    ("he*", "helo", false, true),
    ("he*", "hella", false, true),
    ("*.cpl", "kdcom.dll", false, false),
    ("*.cpl", "bootvid.dll", false, false),
    ("*.cpl", "ntoskrnl.exe", false, false),
    (".", "NTDLL.DLL", false, false),
    ("F0_*.*", ".", false, false),
    ("F0_*.*", "..", false, false),
    ("F0_*.*", "SETUP.EXE", false, false),
    ("F0_*.*", "f0_", false, false),
    ("F0_*.*", "f0_", true, false),
    ("F0_*.*", "F0_", false, false),
    ("F0_*.*", "f0_.", false, false),
    ("F0_*.*", "f0_.", true, true),
    ("F0_*.*", "F0_.", false, true),
    ("F0_*.*", "F0_001", false, false),
    ("F0_*.*", "F0_001", true, false),
    ("F0_*.*", "f0_001", false, false),
    ("F0_*.*", "f0_001", true, false),
    ("F0_*.*", "F0_001.", false, true),
    ("F0_*.*", "f0_001.txt", false, false),
    ("F0_*.*", "f0_001.txt", true, true),
    ("F0_*.*", "F0_001.txt", false, true),
    ("F0_*.*", "F0_001.txt", true, true),
    ("F0_*.", ".", false, false),
    ("F0_*.", "..", false, false),
    ("F0_*.", "SETUP.EXE", false, false),
    ("F0_*.", "f0_", false, false),
    ("F0_*.", "f0_", true, false),
    ("F0_*.", "F0_", false, false),
    ("F0_*.", "f0_.", false, false),
    ("F0_*.", "f0_.", true, true),
    ("F0_*.", "F0_.", false, true),
    ("F0_*.", "F0_001", false, false),
    ("F0_*.", "F0_001", true, false),
    ("F0_*.", "f0_001", false, false),
    ("F0_*.", "f0_001", true, false),
    ("F0_*.", "F0_001.", false, true),
    ("F0_*.", "f0_001.txt", false, false),
    ("F0_*.", "f0_001.txt", true, false),
    ("F0_*.", "F0_001.txt", false, false),
    ("F0_*.", "F0_001.txt", true, false),
    ("F0_<\"*", ".", false, false),
    ("F0_<\"*", "..", false, false),
    ("F0_<\"*", "SETUP.EXE", false, false),
    ("F0_<\"*", "f0_", true, true),
    ("F0_<\"*", "F0_", false, true),
    ("F0_<\"*", "f0_.", false, false),
    ("F0_<\"*", "f0_.", true, true),
    ("F0_<\"*", "F0_.", false, true),
    ("F0_<\"*", "F0_001", false, true),
    ("F0_<\"*", "F0_001", true, true),
    ("F0_<\"*", "f0_001", false, false),
    ("F0_<\"*", "f0_001", true, true),
    ("F0_<\"*", "F0_001.", false, true),
    ("F0_<\"*", "f0_001.txt", false, false),
    ("F0_<\"*", "f0_001.txt", true, true),
    ("F0_<\"*", "F0_001.txt", false, true),
    ("F0_<\"*", "F0_001.txt", true, true),
    ("*.TTF", ".", false, false),
    ("*.TTF", "..", false, false),
    ("*.TTF", "SETUP.INI", false, false),
    ("*", ".", false, true),
    ("*", "..", false, true),
    ("*", "SETUP.INI", false, true),
    (".*", "1", false, false),
    (".*", "01", false, false),
    (".*", " ", false, false),
    (".*", "", false, false),
    (".*", ".", false, true),
    (".*", "1.txt", false, false),
    (".*", " .txt", false, false),
    (".*", ".txt", false, true),
    ("\"ntoskrnl.exe", "ntoskrnl.exe", false, false),
    ("ntoskrnl\"exe", "ntoskrnl.exe", false, true),
    ("ntoskrn\".exe", "ntoskrnl.exe", false, false),
    ("ntoskrn\"\"exe", "ntoskrnl.exe", false, false),
    ("ntoskrnl.\"exe", "ntoskrnl.exe", false, false),
    ("ntoskrnl.exe\"", "ntoskrnl.exe", false, true),
    ("ntoskrnl.exe", "ntoskrnl.exe", false, true),
    ("*.c.d", "a.b.c.d", false, true),
    ("*.?.c.d", "a.b.c.d", false, true),
    ("**.?.c.d", "a.b.c.d", false, true),
    ("a.**.c.d", "a.b.c.d", false, true),
    ("a.b.??.d", "a.b.c1.d", false, true),
    ("a.b.??.d", "a.b.c.d", false, false),
    ("a.b.*?.d", "a.b.c.d", false, true),
    ("a.b.*??.d", "a.b.ccc.d", false, true),
    ("a.b.*??.d", "a.b.cc.d", false, true),
    ("a.b.*??.d", "a.b.c.d", false, false),
    ("a.b.*?*.d", "a.b.c.d", false, true),
    ("*?", "", false, false),
    ("*?", "a", false, true),
    ("*?", "aa", false, true),
    ("*?", "aaa", false, true),
    ("?*?", "", false, false),
    ("?*?", "a", false, false),
    ("?*?", "aa", false, true),
    ("?*?", "aaa", false, true),
    ("?*?", "aaaa", false, true),
    ("C:\\ReactOS\\**", "C:\\ReactOS\\dings.bmp", false, true),
    ("C:\\ReactOS\\***", "C:\\ReactOS\\dings.bmp", false, true),
    ("C:\\Windows\\*a*", "C:\\ReactOS\\dings.bmp", false, false),
    ("C:\\ReactOS\\*.bmp", "C:\\Windows\\explorer.exe", false, false),
    ("*.bmp;*.dib", "winhlp32.exe", false, false),
    ("*.*.*.*", "127.0.0.1", false, true),
    ("*?*?*?*", "1.0.0.1", false, true),
    ("?*?*?*?", "1.0.0.1", false, true),
    ("?.?.?.?", "1.0.0.1", false, true),
    ("*a*ab*abc", "aabaabcdadabdabc", false, true),
    ("ab<exe", "abcd.exe", false, true),
    ("ab<exe", "ab.exe", false, true),
    ("ab<exe", "abcdexe", false, true),
    ("ab<exe", "acd.exe", false, false),
    ("a.b<exe", "a.bcd.exe", false, true),
    ("a<b.exe", "a.bcd.exe", false, false),
    ("a.b.exe", "a.bcd.exe", false, false),
    ("abc.exe", "abc.exe", false, true),
    ("abc.exe", "abc.exe.", false, false),
    ("abc.exe", "abc.exe.back", false, false),
    ("abc.exe", "abc.exes", false, false),
    ("a>c.exe", "abc.exe", false, true),
    ("a>c.exe", "ac.exe", false, false),
    ("a>>>exe", "abc.exe", false, false),
    ("a>>>exe", "ac.exe", false, false),
    ("<.exe", "test.exe", false, true),
    ("<.EXE", "test.exe", true, true),
    ("*_MICROSOFT.WINDOWS.COMMON-CONTROLS_6595B64144CCF1DF_6.0.*.*_*_*.MANIFEST", "X86_MICROSOFT.VC90.ATL_1FC8B3B9A1E18E3B_9.0.30729.6161_X-WW_92453BB7.CAT", false, false),
    ("FI<<<<<<<<", "FILE", false, true),
    ("<<<<<<<<<.<", ".", false, true),
    ("F<", "FILE.TXT", false, false),
];

fn units(text: &str) -> Vec<u16> {
    text.encode_utf16().collect()
}

fn upcase(unit: u16) -> u16 {
    u8::try_from(unit).map_or(unit, |byte| u16::from(byte.to_ascii_uppercase()))
}

#[test]
fn names_match_as_on_windows() {
    for &(expression, name, ignore_case, matches) in EXPECTED {
        let found = is_name_in_expression(&units(expression), &units(name), |expected, unit| {
            expected == if ignore_case { upcase(unit) } else { unit }
        });
        assert_eq!(
            found, matches,
            "{expression:?} {name:?} ignore_case={ignore_case}"
        );
    }
}

/// Every expression over a small alphabet, against a search that tries every possibility.
#[test]
fn the_match_finds_what_a_full_search_finds() {
    fn full(expression: &[u16], name: &[u16], last_dot: Option<usize>, n: usize) -> bool {
        let Some((&first, rest)) = expression.split_first() else {
            return n == name.len();
        };
        let unit = name.get(n).copied();
        let go = |rest: &[u16], n| full(rest, name, last_dot, n);
        match u8::try_from(first).unwrap() {
            b'*' => (n..=name.len()).any(|n| go(rest, n)),
            b'<' => {
                go(rest, n)
                    || (unit.is_some() && Some(n) == last_dot && go(rest, n + 1))
                    || (unit.is_some() && Some(n) != last_dot && go(expression, n + 1))
            }
            b'>' if unit.is_none() || unit == Some(super::DOT) => go(rest, n),
            b'"' if unit.is_none() => go(rest, n),
            b'"' => unit == Some(super::DOT) && go(rest, n + 1),
            b'>' | b'?' => unit.is_some() && go(rest, n + 1),
            _ => unit == Some(first) && go(rest, n + 1),
        }
    }
    fn words(alphabet: &str, longest: u32) -> Vec<Vec<u16>> {
        let alphabet = units(alphabet);
        let mut all: Vec<Vec<u16>> = std::vec![Vec::new()];
        let mut from = 0;
        for _ in 0..longest {
            let to = all.len();
            for index in from..to {
                for &unit in &alphabet {
                    let mut word = all[index].clone();
                    word.push(unit);
                    all.push(word);
                }
            }
            from = to;
        }
        all.retain(|word| !word.is_empty());
        all
    }
    let names = words("ab.", 4);
    for expression in words("a.*<>\"?", 4) {
        for name in &names {
            let last_dot = name.iter().rposition(|unit| *unit == super::DOT);
            assert_eq!(
                is_name_in_expression(&expression, name, |expected, unit| expected == unit),
                full(&expression, name, last_dot, 0),
                "{:?} {:?}",
                std::string::String::from_utf16_lossy(&expression),
                std::string::String::from_utf16_lossy(name)
            );
        }
    }
}

#[test]
fn only_the_five_special_characters_are_wildcards() {
    for text in ["*", "a?", "<.txt", "a>", "b\"c"] {
        assert!(has_wildcards(&units(text)), "{text}");
    }
    assert!(!has_wildcards(&units("plain name.txt")));
}

#[test]
fn names_in_bytes_match_the_same_way() {
    let matches =
        |expression: &[u8], name: &[u8]| is_name_in_expression(expression, name, |a, b| a == b);
    assert!(matches(b"*.TXT", b"A.B.TXT"));
    assert!(matches(b"<.TXT", b"\x9aA.TXT"));
    assert!(!matches(b"?.TXT", b"AB.TXT"));
    assert!(!matches(b"*.txt", b"A.TXT"));
}

/// Short and long expressions use sets of different sizes.
#[test]
fn an_expression_may_be_of_any_length() {
    let same = |left, right| left == right;
    for length in [62, 63, 64, 65, 127, 128, 1000] {
        let name = std::vec![u16::from(b'a'); length];
        assert!(is_name_in_expression(&name, &name, same), "{length}");
        assert!(!is_name_in_expression(&name, &name[1..], same), "{length}");
        let mut expression = name.clone();
        expression[length - 1] = u16::from(b'*');
        assert!(is_name_in_expression(&expression, &name, same), "{length}");
    }
}
