//! Rows of Wine's `test_Idn*` (`dlls/kernel32/tests/locale.c`) over the real table.

mod normalization_table;

use normalization_table::with_table;
use nt_nls::normalization::NormalizationTable;
use nt_ntdll::rtl::domain_name::{check_flags, prepare, to_ascii, to_unicode};
use nt_ntdll::rtl::normalization::{normalize, Refusal, FORM_IDNA};

const INVALID: u32 = 0xc000_0716;
const ALLOW_UNASSIGNED: u32 = 1;
const HOST_NAME_RULES: u32 = 2;

fn utf16(text: &str) -> Vec<u16> {
    text.encode_utf16().collect()
}

type Convert = fn(&NormalizationTable, u32, &[u16]) -> Result<Vec<u16>, u32>;

fn check(convert: Convert, rows: &[(&str, u32, Option<&str>)]) {
    with_table(FORM_IDNA, |table| {
        for (name, flags, result) in rows {
            assert_eq!(convert(table, *flags, &utf16(name)),
                result.map(utf16).ok_or(INVALID), "{name:?}");
        }
    });
}

const LABEL_63: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const LABEL_64: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

#[test]
fn names_are_prepared() {
    check(prepare, &[
        ("test\0", 0, Some("test\0")),
        ("test\0", 3, Some("test\0")),
        ("", 0, None),
        ("a\u{e111}z", 0, None),
        ("t\0e", 0, None),
        ("T", 0, Some("T")),
        ("\0", 0, None),
        (" -/[]\0", 0, Some(" -/[]\0")),
        ("a-a", HOST_NAME_RULES, Some("a-a")),
        ("aa-", HOST_NAME_RULES, None),
        ("T\u{df}\u{130}\u{143}\u{37a}\u{6a}\u{30c} \u{aa}\0", 0,
         Some("tssi\u{307}\u{144} \u{3b9}\u{1f0} a\0")),
        ("t\u{ad}\u{34f}\u{2066}\u{180b}\u{180c}\u{180d}\u{200b}\u{200c}\u{200d}\0", 0, None),
        ("\u{3b0}\0", 0, Some("\u{3b0}\0")),
        ("\u{380}\0", 0, None),
        ("\u{380}\0", ALLOW_UNASSIGNED, Some("\u{380}\0")),
        ("a..a\0", 0, None),
        ("a.\0", 0, Some("a.\0")),
        ("T.\u{105}.A", 0, Some("t.\u{105}.a")),
        ("T.*.A", 0, Some("T.*.A")),
        ("X\u{ff0e}.Z\0", 0, None),
        (LABEL_63, 0, Some(LABEL_63)),
        (LABEL_64, 0, None),
    ]);
    assert_eq!(check_flags(3), Ok(()));
    assert_eq!(check_flags(4), Err(0xc000_000d));
}

#[test]
fn the_form_for_names_folds_case_and_refuses_what_no_name_has() {
    with_table(FORM_IDNA, |table| {
        assert_eq!(normalize(table, &utf16("Test\0"), 64), Ok(utf16("test\0")));
        assert_eq!(normalize(table, &utf16("a\u{e111}z"), 64), Ok(utf16("a\u{e111}z")));
        assert_eq!(normalize(table, &utf16("t\u{ad}\u{34f}\u{2066}"), 64),
            Err(Refusal::NoText { at: 3 }));
        assert_eq!(normalize(table, &utf16("X\u{ff0e}.Z\0"), 64), Ok(utf16("x..z\0")));
    });
}

#[test]
fn names_get_their_ascii_form() {
    check(to_ascii, &[
        ("Test\0", 0, Some("Test\0")),
        ("Te\u{17c}st\0", 0, Some("xn--test-cbb\0")),
        ("te\u{105}st.te\u{17c}st\0", 0, Some("xn--test-cta.xn--test-cbb\0")),
        ("\u{105}.\0", 0, Some("xn--2da.\0")),
        ("http://t\u{106}\0", 0, Some("xn--http://t-78a\0")),
        ("\u{4e3a}\u{8bf4}\u{4e0d}\u{4ed6}\u{5011}\u{10d}\u{11b}\u{305c}\u{306a}\0", 0,
         Some("xn--bea2a1631avbav44tyha32b91egs2t\0")),
        ("\u{380}\0", ALLOW_UNASSIGNED, Some("xn--7va\0")),
        (LABEL_63, 0, Some(LABEL_63)),
        (LABEL_64, 0, None),
        ("\u{e4}z123456789012345678901234567890123456789012345678901234\0", 0,
         Some("xn--z123456789012345678901234567890123456789012345678901234-9te\0")),
        ("\u{10e78}\u{46b5}-\u{a861}.\u{2e87}\0", 0, Some("xn----bm3an932a1l5d.xn--xvj\0")),
        ("\u{6ef}\u{6ef}\0", 0, Some("xn--cmba\0")),
        ("-\u{7e1}\u{ff61}\u{2184}\0", 0, Some("xn----8cd.xn--r5g\0")),
        ("b\u{fc}cher.example\0", 0, Some("xn--bcher-kva.example\0")),
        ("ab--\u{fc}", 0, None),
    ]);
}

#[test]
fn names_get_their_own_characters_back() {
    check(to_unicode, &[
        ("Tes.\0", 0, Some("Tes.\0")),
        ("\u{105}\0", 0, None),
        ("xn--4dbcagdahymbxekheh6e0a7fei0b\0", 0,
         Some("\u{5dc}\u{5de}\u{5d4}\u{5d4}\u{5dd}\u{5e4}\u{5e9}\u{5d5}\u{5d8}\u{5dc}\u{5d0}\
\u{5de}\u{5d3}\u{5d1}\u{5e8}\u{5d9}\u{5dd}\u{5e2}\u{5d1}\u{5e8}\u{5d9}\u{5ea}\0")),
        ("test.xn--kda9ag5e9jnfsj.xn--pz-fna", 0,
         Some("test.\u{105}\u{119}\u{15b}\u{107}\u{142}\u{f3}\u{17c}.p\u{119}z")),
        (LABEL_63, 0, Some(LABEL_63)),
        (LABEL_64, 0, None),
        ("xn--7va\0", ALLOW_UNASSIGNED, Some("\u{380}\0")),
        ("xn--7va\0", 0, None),
        ("xn----bm3an932a1l5d.xn--xvj\0", 0, Some("\u{10e78}\u{46b5}-\u{a861}.\u{2e87}\0")),
        ("xn--z123456789012345678901234567890123456789012345678901234-9te\0", 0,
         Some("\u{e4}z123456789012345678901234567890123456789012345678901234\0")),
        ("foo.bar\0", 0, Some("foo.bar\0")),
        ("d.xn----dha\0", 0, Some("d.\u{fc}-\0")),
        ("a_b\0", HOST_NAME_RULES, None),
        ("a..b\0", 0, None),
        ("t\0e", 0, None),
        ("xn--\u{7f}\0", 0, None),
        ("xn--a-\0", 0, Some("a\0")),
        // Numbers that no code point has.
        ("xn--99999999\0", 0, None),
    ]);
}

#[test]
fn every_name_that_has_an_ascii_form_comes_back_from_it() {
    with_table(FORM_IDNA, |table| {
        let mut converted = 0;
        for character in (0x80..0x11_0000).filter_map(char::from_u32) {
            let name = utf16(&format!("a{character}z{character}"));
            let Ok(ascii) = to_ascii(table, 0, &name) else { continue };
            assert_eq!(to_unicode(table, 0, &ascii), prepare(table, 0, &name), "{character:?}");
            converted += 1;
        }
        assert!(converted > 100_000, "{converted}");
    });
}
