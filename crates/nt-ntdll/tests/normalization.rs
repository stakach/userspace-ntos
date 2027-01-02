//! Rows of Wine's `test_NormalizeString` (`dlls/kernel32/tests/locale.c`) over the real tables.

mod normalization_table;

use normalization_table::with_table;
use nt_ntdll::rtl::normalization::*;

fn utf16(text: &str) -> Vec<u16> {
    text.encode_utf16().collect()
}

const FORMS: [u32; 4] = [1, 2, 5, 6];

#[test]
fn each_form_gives_what_windows_gives() {
    // The text and its forms C, D, KC and KD. An empty one means no change.
    let rows = [
        ("\u{1e0a}", ["", "D\u{307}", "", "D\u{307}"]),
        ("D\u{323}\u{307}", ["\u{1e0c}\u{307}", "", "\u{1e0c}\u{307}", ""]),
        ("D\u{31b}\u{323}\u{307}", ["\u{1e0c}\u{31b}\u{307}", "", "\u{1e0c}\u{31b}\u{307}", ""]),
        ("\u{592}\u{5b7}\u{5bc}\u{5a5}\u{5b0}\u{5c0}\u{5c4}\u{5ad}",
         ["\u{5b0}\u{5b7}\u{5bc}\u{5a5}\u{592}\u{5c0}\u{5ad}\u{5c4}"; 4]),
        ("\u{5b8}\u{5b9}\u{5b1}\u{591}\u{5c3}\u{5b0}\u{5ac}\u{59f}",
         ["\u{5b1}\u{5b8}\u{5b9}\u{591}\u{5c3}\u{5b0}\u{5ac}\u{59f}"; 4]),
        ("\u{1e0c}", ["", "D\u{323}", "", "D\u{323}"]),
        ("\u{1e0a}\u{323}",
         ["\u{1e0c}\u{307}", "D\u{323}\u{307}", "\u{1e0c}\u{307}", "D\u{323}\u{307}"]),
        ("\u{1e0c}\u{307}", ["", "D\u{323}\u{307}", "", "D\u{323}\u{307}"]),
        ("\u{1e14}\u{304}", ["", "E\u{304}\u{300}\u{304}", "", "E\u{304}\u{300}\u{304}"]),
        ("\u{112}\u{300}", ["\u{1e14}", "E\u{304}\u{300}", "\u{1e14}", "E\u{304}\u{300}"]),
        ("\u{a8}", ["", "", " \u{308}", " \u{308}"]),
        ("\u{bc}", ["", "", "1\u{2044}4", "1\u{2044}4"]),
        ("\u{ca}", ["", "E\u{302}", "", "E\u{302}"]),
        ("\u{2e0}", ["", "", "\u{263}", "\u{263}"]),
        ("\u{400}", ["", "\u{415}\u{300}", "", "\u{415}\u{300}"]),
        ("\u{476}", ["", "\u{474}\u{30f}", "", "\u{474}\u{30f}"]),
        ("\u{fca9}", ["", "", "\u{62d}\u{62c}", "\u{62d}\u{62c}"]),
        ("\u{1f42}", ["", "\u{3bf}\u{313}\u{300}", "", "\u{3bf}\u{313}\u{300}"]),
        ("\u{2057}", ["", "", "\u{2032}\u{2032}\u{2032}\u{2032}", "\u{2032}\u{2032}\u{2032}\u{2032}"]),
        ("\u{309b}", ["", "", " \u{3099}", " \u{3099}"]),
        ("\u{212b}", ["\u{c5}", "A\u{30a}", "\u{c5}", "A\u{30a}"]),
        // Not in Wine's rows: Hangul, and characters that take two units.
        ("\u{ac01}", ["", "\u{1100}\u{1161}\u{11a8}", "", "\u{1100}\u{1161}\u{11a8}"]),
        ("\u{1100}\u{1161}\u{11a8}", ["\u{ac01}", "", "\u{ac01}", ""]),
        ("\u{1d15e}", ["\u{1d157}\u{1d165}"; 4]),
        ("\u{1d400}", ["", "", "A", "A"]),
    ];
    for (form, column) in FORMS.into_iter().zip(0..) {
        with_table(form, |table| {
            for (text, results) in &rows {
                let source = utf16(text);
                let expected = match results[column] {
                    "" => source.clone(),
                    changed => utf16(changed),
                };
                assert_eq!(normalize(table, &source, 64), Ok(expected.clone()), "{form}: {text:?}");
                assert_eq!(is_normalized(table, &source), Ok(expected == source), "{form}: {text:?}");
                assert_eq!(is_normalized(table, &expected), Ok(true), "{form}: {text:?}");
            }
        });
    }
}

#[test]
fn a_size_query_gets_an_estimate() {
    for form in FORMS {
        with_table(form, |table| {
            for length in 1..256 {
                let most = length * if form < 3 { 3 } else { 18 };
                let expected = if most > 64 { 64.max(length + length / 8) } else { most };
                assert_eq!(estimated_length(table, length), expected);
            }
        });
    }
}

#[test]
fn a_result_that_does_not_fit_tells_how_much_it_needs() {
    let composed = [0xc0; 61];
    with_table(1, |table| {
        let text = utf16("D\u{323}\u{307}\0");
        assert_eq!(normalize(table, &text, 3), Ok(utf16("\u{1e0c}\u{307}\0")));
        assert_eq!(normalize(table, &text, 1), Err(Refusal::TooSmall { needed: 3 }));
        assert_eq!(normalize(table, &composed, 68), Ok(composed.to_vec()));
    });
    with_table(2, |table| {
        assert_eq!(normalize(table, &utf16("\u{1e0a}\0"), 1), Err(Refusal::TooSmall { needed: 7 }));
        assert!(matches!(normalize(table, &composed, 68),
            Err(Refusal::TooSmall { needed }) if needed > 68));
    });
}

#[test]
fn a_lone_surrogate_is_no_text() {
    for form in FORMS {
        with_table(form, |table| {
            for (text, at) in [
                (&[0x41, 0x42, 0xd800, 0x5a, 0][..], 2),
                (&[0x41, 0x42, 0x43, 0x44, 0xdc12, 0x5a, 0], 4),
            ] {
                assert_eq!(normalize(table, text, 64), Err(Refusal::NoText { at }));
                assert_eq!(is_normalized(table, text), Err(Refusal::NoText { at }));
            }
        });
    }
    // A domain name ends at its terminator, other text can have one inside.
    with_table(FORM_IDNA, |table| {
        assert_eq!(normalize(table, &[0x54, 0, 0x45], 64), Err(Refusal::NoText { at: 1 }));
        assert_eq!(normalize(table, &[0x54, 0], 64), Ok(vec![0x74, 0]));
    });
    // What comes first decides.
    with_table(2, |table| {
        assert_eq!(is_normalized(table, &[0x1e0a, 0xd800]), Ok(false));
    });
}

#[test]
fn the_forms_are_those_with_a_table() {
    for form in 0..32 {
        let expected = match form {
            1 | 2 | 5 | 6 | 13 => Ok(form),
            0 => Err(0xc000_000d),
            _ => Err(0xc000_0034),
        };
        assert_eq!(check_form(form), expected);
    }
}

/// A file of pairs made from Python's `unicodedata`, when it is there: see the pull request.
#[test]
#[ignore = "needs NORMALIZATION_ROWS"]
fn other_implementations_agree() {
    let rows = std::fs::read_to_string(std::env::var("NORMALIZATION_ROWS").unwrap()).unwrap();
    let text = |column: &str| -> Vec<u16> {
        let mut units = Vec::new();
        for value in column.split(' ').filter(|value| !value.is_empty()) {
            let value = u32::from_str_radix(value, 16).unwrap();
            units.extend_from_slice(char::from_u32(value).unwrap().encode_utf16(&mut [0; 2]));
        }
        units
    };
    for (form, column) in FORMS.into_iter().zip(1..) {
        with_table(form, |table| {
            for row in rows.lines() {
                let columns: Vec<&str> = row.split(';').collect();
                let result = normalize(table, &text(columns[0]), usize::MAX);
                assert_eq!(result, Ok(text(columns[column])), "{form}: {row}");
            }
        });
    }
}
