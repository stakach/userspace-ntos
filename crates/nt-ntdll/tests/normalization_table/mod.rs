//! The normalization tables that Wine and the shipped image have.

use nt_nls::normalization::NormalizationTable;

fn file(form: u32) -> Option<Vec<u8>> {
    let name = match form {
        1 => "normnfc",
        2 => "normnfd",
        5 => "normnfkc",
        6 => "normnfkd",
        _ => "normidna",
    };
    let path = format!("{}/../../references/wine/nls/{name}.nls", env!("CARGO_MANIFEST_DIR"));
    let file = std::fs::read(path).ok();
    // CI fetches the tables, a plain checkout has none.
    assert!(file.is_some() || std::env::var_os("CI").is_none(), "{name}.nls is missing");
    file
}

pub fn with_table(form: u32, check: impl FnOnce(&NormalizationTable)) {
    if let Some(file) = file(form) {
        check(&NormalizationTable::new(&file, form as u16).unwrap());
    }
}
