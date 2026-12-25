//! `LocaleTable` on a small table, and on the shipped `locale.nls` where the references are
//! checked out. Expected values: ReactOS `apitests/ntdll/RtlLocale.c`.

use nt_nls::locale::{LocaleString, LocaleTable};

/// `(name, language, parent, neutral)`
const LOCALES: [(&str, u16, &str, bool); 6] = [
    ("", 0x7f, "", false),
    ("en", 0x09, "", true),
    ("en-US", 0x409, "en", false),
    ("quc", 0x86, "", true),
    ("zh-Hant", 0x7c04, "zh", true),
    ("zh-TW", 0x404, "zh-Hant", false),
];
const LCIDS: [(u32, u16); 6] = [
    (9, 1),
    (0x7f, 0),
    (0x86, 3),
    (0x404, 5),
    (0x409, 2),
    (0x7c04, 4),
];
/// `qut` is an alternate name of `quc`.
const NAMES: [(&str, u16, u32); 7] = [
    ("", 0, 0x7f),
    ("en", 1, 9),
    ("en-US", 2, 0x409),
    ("quc", 3, 0x86),
    ("qut", 3, 0x8000_0086),
    ("zh-Hant", 4, 0x7c04),
    ("zh-TW", 5, 0x404),
];

const LOCALE_SIZE: usize = 0x118;

fn file() -> Vec<u8> {
    let mut strings: Vec<u16> = Vec::new();
    let mut string = |text: &str| {
        let at = strings.len();
        strings.push(text.len() as u16);
        strings.extend(text.encode_utf16());
        strings.push(0);
        at
    };
    let mut table = vec![0u8; 0x48];
    let put = |table: &mut Vec<u8>, at: usize, bytes: &[u8]| {
        table[at..at + bytes.len()].copy_from_slice(bytes);
    };

    put(&mut table, 0x1e, &(LCIDS.len() as u16).to_le_bytes());
    put(&mut table, 0x20, &(LOCALES.len() as u16).to_le_bytes());
    put(&mut table, 0x22, &(LOCALE_SIZE as u16).to_le_bytes());
    put(&mut table, 0x28, &(NAMES.len() as u16).to_le_bytes());

    let start = table.len() as u32;
    put(&mut table, 0x24, &start.to_le_bytes());
    for (name, language, parent, neutral) in LOCALES {
        let mut data = vec![0u8; LOCALE_SIZE];
        put(&mut data, 0x00, &(string(name) as u32).to_le_bytes());
        put(&mut data, 0x08, &language.to_le_bytes());
        put(&mut data, 0x18, &u16::from(!neutral).to_le_bytes());
        put(&mut data, 0xb8, &(string(parent) as u32).to_le_bytes());
        table.extend(data);
    }
    let start = table.len() as u32;
    put(&mut table, 0x2c, &start.to_le_bytes());
    for (lcid, index) in LCIDS {
        table.extend(lcid.to_le_bytes());
        table.extend(index.to_le_bytes());
        table.extend((string(LOCALES[usize::from(index)].0) as u16).to_le_bytes());
    }
    let start = table.len() as u32;
    put(&mut table, 0x30, &start.to_le_bytes());
    for (name, index, lcid) in NAMES {
        table.extend((string(name) as u16).to_le_bytes());
        table.extend(index.to_le_bytes());
        table.extend(lcid.to_le_bytes());
    }
    let start = table.len() as u32;
    put(&mut table, 0x40, &start.to_le_bytes());
    table.extend(strings.iter().flat_map(|unit| unit.to_le_bytes()));

    let mut file = vec![0u8; 0x20];
    put(&mut file, 0x10, &0x20u32.to_le_bytes());
    file.extend(table);
    file
}

fn text(string: LocaleString) -> String {
    String::from_utf16(&string.units().collect::<Vec<_>>()).unwrap()
}

fn lcid_of(table: LocaleTable, name: &str) -> Option<u32> {
    Some(table.by_name(name.encode_utf16())?.lcid)
}

#[test]
fn lcids_and_names_lead_to_each_other() {
    let file = file();
    let table = LocaleTable::new(&file).unwrap();
    for (lcid, index) in LCIDS {
        let (name, language, _, neutral) = LOCALES[usize::from(index)];
        let entry = table.by_lcid(lcid).unwrap();
        assert_eq!((text(entry.name).as_str(), entry.lcid), (name, lcid));
        assert_eq!(lcid_of(table, name), Some(lcid));
        assert_eq!(table.at(entry.locale.index()), Some(entry.locale));
        assert_eq!(entry.locale.language(), Some(language));
        assert_eq!(entry.locale.is_neutral(), Some(neutral));
        assert_eq!(text(entry.locale.name().unwrap()), name);
    }
    for missing in [0, 0x400, 0x48e, 0x1000, 0x10_0409] {
        assert_eq!(table.by_lcid(missing), None);
    }
    assert_eq!(table.at(LOCALES.len() as u16), None);
}

#[test]
fn names_ignore_case_and_an_alternate_name_has_a_plain_lcid() {
    let file = file();
    let table = LocaleTable::new(&file).unwrap();
    assert_eq!(lcid_of(table, "eN_uS"), Some(0x409));
    assert_eq!(lcid_of(table, "qut"), Some(0x86));
    for missing in ["en-UX", "en-", "e", "\u{1165}n-US", "!sys-default-locale"] {
        assert_eq!(lcid_of(table, missing), None, "{missing}");
    }
}

#[test]
fn parents_end_at_a_language_or_a_missing_name() {
    let file = file();
    let table = LocaleTable::new(&file).unwrap();
    let parent = |lcid| {
        let parent = table.by_lcid(lcid).unwrap().locale.parent()?;
        Some(text(parent.name().unwrap()))
    };
    assert_eq!(parent(0x409).as_deref(), Some("en"));
    assert_eq!(parent(0x404).as_deref(), Some("zh-Hant"));
    assert_eq!(parent(0x7c04), None, "zh is not in the table");
    assert_eq!(parent(9), None);
}

#[test]
fn a_truncated_file_never_reads_outside_the_mapping() {
    let file = file();
    for length in 0..file.len() {
        let Some(table) = LocaleTable::new(&file[..length]) else {
            continue;
        };
        for (lcid, _) in LCIDS {
            if let Some(entry) = table.by_lcid(lcid) {
                let _ = (entry.locale.name(), entry.locale.parent());
            }
        }
        for (name, ..) in NAMES {
            let _ = table.by_name(name.encode_utf16());
        }
    }
}

#[test]
fn the_shipped_table_has_the_values_windows_reports() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../references/wine/nls/locale.nls"
    );
    let Ok(file) = std::fs::read(path) else {
        eprintln!("skipped: references are not checked out");
        return;
    };
    let table = LocaleTable::new(&file).unwrap();
    for (lcid, name, neutral) in [
        (0x07, "de", true),
        (0x7f, "", false),
        (0x404, "zh-TW", false),
        (0x40a, "es-ES_tradnl", false),
        (0x460, "ks-Arab", true),
        (0x7c04, "zh-Hant", true),
        (0x7804, "zh", true),
        (0xc0a, "es-ES", false),
    ] {
        let entry = table.by_lcid(lcid).unwrap();
        assert_eq!(text(entry.name), name);
        assert_eq!(entry.locale.is_neutral(), Some(neutral), "{name}");
        assert_eq!(lcid_of(table, name), Some(lcid));
    }
    assert_eq!(lcid_of(table, "qut-GT"), Some(0x486));
    assert_eq!(table.by_lcid(0x48e), None);
}
