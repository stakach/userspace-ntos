//! #806: bounded diagnostic fields from actual captured font records.
//!
//! This is an observation increment. Before the diagnostic is implemented, the
//! RED is the missing receipt boundary, not a reproduced font-path semantic bug.

use std::path::{Path, PathBuf};
use std::process::Command;

fn executive(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../components/ntos-executive/src")
        .join(name)
}

fn between<'a>(source: &'a str, start: &str, end: &str) -> &'a str {
    let (_, tail) = source.split_once(start).expect(start);
    tail.split_once(end).expect(end).0
}

fn ordered(body: &str, stages: &[&str]) {
    let mut tail = body;
    for stage in stages {
        let (_, after) = tail
            .split_once(stage)
            .unwrap_or_else(|| panic!("missing or out-of-order receipt boundary {stage}"));
        tail = after;
    }
}

#[test]
fn font_receipts_observe_actual_owned_boundaries() {
    let win32k = std::fs::read_to_string(executive("win32k_subsystem.rs")).unwrap();
    let query = between(
        &win32k,
        "unsafe fn service_win32k_registry_query(",
        "\n/// Service one pointer-free",
    );
    ordered(
        query,
        &[
            "driver_registry_handle_slot(",
            "query_value(",
            "font_path_receipt::root_query(",
        ],
    );

    let enumerate = between(
        &win32k,
        "WIN32K_REGISTRY_OP_ENUMERATE_VALUE => {",
        "WIN32K_REGISTRY_OP_BEGIN_SET_VALUE =>",
    );
    ordered(
        enumerate,
        &[
            "driver_registry_handle_slot(",
            "enumerate_value(",
            "font_path_receipt::root_enum(",
            "bytes.len() > WIN32K_REGISTRY_VALUE_CAP",
        ],
    );

    let query_copyout = between(
        &win32k,
        "unsafe fn query_win32k_registry_value(",
        "\n/// `NTSTATUS ZwQueryValueKey",
    );
    ordered(
        query_copyout,
        &[
            "build_registry_value_query_info(",
            "copy_registry_information(",
            "font_path_receipt::local_copyout(",
        ],
    );
    let enum_copyout = between(
        &win32k,
        "fn s_zw_enumerate_value_key(",
        "\nfn win32k_registry_value_owned(",
    );
    ordered(
        enum_copyout,
        &[
            "copy_registry_information(",
            "font_path_receipt::local_copyout(",
        ],
    );

    let create = between(&win32k, "fn s_rtl_create_unicode_string(", "\n#[cold]");
    assert!(
        create.contains("font_path_receipt::trace_create("),
        "observe existing scan/copy/descriptor and actual status"
    );
    assert!(
        !create.contains("from_raw_parts"),
        "no diagnostic source-pointer slice or second scan"
    );

    let file_open = std::fs::read_to_string(executive("win32k_subsystem/file_open.rs")).unwrap();
    let open = file_open
        .split_once("fn open(")
        .expect("actual Win32k ZwOpenFile")
        .1;
    ordered(
        open,
        &[
            "capture_nt_open_file(",
            "font_path_receipt::capture_open(",
            "dispatch(captured)",
            "font_path_receipt::finish_open(",
        ],
    );
}

#[test]
fn font_set_receipts_observe_complete_upload_and_actual_local_return() {
    let transfers = std::fs::read_to_string(executive("driver_registry_value_transfers.rs")).unwrap();
    let commit = between(&transfers, "fn commit(", "\n/// Copy a complete upload");
    ordered(
        commit,
        &[
            "index(caller, handle, token, total)",
            "complete_data()?",
            "swap_remove(index)",
            "font_path_receipt::root_set_complete(",
            "driver_registry_operations::set_value(",
        ],
    );
    let deferred = std::fs::read_to_string(executive("win32k_registry_deferred_value.rs")).unwrap();
    ordered(
        &deferred,
        &[
            "driver_registry_handle_slot(",
            "snapshot_complete(",
            "font_path_receipt::root_set_complete(",
            "ProviderValueMutation::Set {",
            "submit_provider_edit(",
            "retire_completed(",
        ],
    );
    let win32k = std::fs::read_to_string(executive("win32k_subsystem.rs")).unwrap();
    let local = between(&win32k, "fn s_zw_set_value_key(", "\n}");
    ordered(
        local,
        &[
            "read_unicode_string_utf8(",
            "WIN32K_REGISTRY_OP_BEGIN_SET_VALUE",
            "WIN32K_REGISTRY_OP_APPEND_SET_VALUE",
            "WIN32K_REGISTRY_OP_COMMIT_SET_VALUE",
            "font_path_receipt::local_set_result(&name, value_type, data_size, status)",
        ],
    );
    assert_eq!(local.matches("read_unicode_string_utf8(").count(), 1);
    assert_eq!(local.matches("font_path_receipt::local_set_result(").count(), 1);

    let receipt = std::fs::read_to_string(executive("win32k_subsystem/font_path_receipt.rs")).unwrap();
    assert!(receipt.contains("const LIMIT: u64 = 3;"));
    let root = between(&receipt, "fn root_set_complete(", "\n}");
    let local = between(&receipt, "fn local_set_result(", "\n}");
    assert!(root.contains("is_fonts_registry_key("));
    assert!(root.contains("claim(&ROOT_SET)"));
    assert!(root.contains("font_set_filename("));
    assert!(local.contains("is_likely_font_set_name("));
    assert!(local.contains("claim(&LOCAL_SET)"));
    for receipt in [root, local] {
        assert!(!receipt.contains("from_raw_parts"));
        assert!(!receipt.contains("read_volatile"));
        assert!(!receipt.contains("driver_registry_handle_slot("));
    }
}

#[test]
fn bounded_font_fields_execute_actual_diagnostic_helpers() {
    // Keep the pure field selectors/parser in a small shared module. Compile
    // its actual body, not a copied model, without hosting the native PE image.
    let fields = executive("win32k_subsystem/font_path_receipt_fields.rs");
    assert!(
        fields.is_file(),
        "bounded diagnostic field helpers are not implemented yet"
    );
    let exec = std::fs::read_to_string(executive("exec_handler.rs")).unwrap();
    let builder = between(
        &exec,
        "fn utf16le_byte_len(",
        "pub(crate) fn registry_value_query_information_size(",
    );
    let source = format!(
        "extern crate alloc;\nconst STATUS_INSUFFICIENT_RESOURCES: u32 = 0xc000009a;\nconst STATUS_INVALID_PARAMETER: u32 = 0xc000000d;\n#[path = {:?}] mod fields;\nfn utf16le_byte_len({}\n{}",
        fields, builder, CASES,
    );
    let directory =
        std::env::temp_dir().join(format!("nt-font-path-receipts-{}", std::process::id()));
    std::fs::create_dir_all(&directory).unwrap();
    let input = directory.join("fixture.rs");
    let binary = directory.join("fixture-tests");
    std::fs::write(&input, source).unwrap();
    let compiled = Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .args(["--edition=2021", "--test"])
        .arg(&input)
        .arg("-o")
        .arg(&binary)
        .output()
        .expect("compile actual observation helpers");
    assert!(
        compiled.status.success(),
        "{}",
        String::from_utf8_lossy(&compiled.stderr)
    );
    let result = Command::new(&binary)
        .arg("--test-threads=1")
        .output()
        .unwrap();
    let _ = std::fs::remove_dir_all(&directory);
    assert!(
        result.status.success(),
        "{}{}",
        String::from_utf8_lossy(&result.stdout),
        String::from_utf8_lossy(&result.stderr)
    );
}

const CASES: &str = r#"
use fields::{is_fonts_registry_key, is_systemroot_fonts_path, full_value_fields, is_likely_font_value, sample_utf16_le, is_likely_font_set_name, font_set_filename};

fn wide(s: &str) -> Vec<u16> { s.encode_utf16().collect() }
fn le(units: &[u16]) -> Vec<u8> { units.iter().flat_map(|v| v.to_le_bytes()).collect() }
fn put(bytes: &mut [u8], offset: usize, value: u32) {
    bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}
fn full_info(class: u64, name: &[u8], data: &[u8], ty: u32) -> Vec<u8> {
    // The actual executive builder supplies the representation. Poison only
    // alignment padding and capacity beyond the required record in the fixture.
    let units: Vec<u16> = name.chunks_exact(2).map(|x| u16::from_le_bytes([x[0], x[1]])).collect();
    let name = String::from_utf16(&units).unwrap();
    let (mut bytes, minimum) = build_registry_value_query_info(class, &name, ty, data).unwrap();
    assert_eq!(minimum, 20);
    if !data.is_empty() {
        let data_offset = u32::from_le_bytes(bytes[8..12].try_into().unwrap()) as usize;
        bytes[20 + units.len() * 2..data_offset].fill(0xa5);
    }
    bytes.extend([0xa5; 6]);
    bytes
}

#[test]
fn canonical_key_selector_accepts_registry_delimiters_and_case_only() {
    let path = r"\Registry\Machine\Software\Microsoft\Windows NT\CurrentVersion\Fonts";
    assert!(is_fonts_registry_key(path));
    assert!(is_fonts_registry_key(&path.to_ascii_uppercase()));
    assert!(is_fonts_registry_key(&path.replace("\\", "\\\\")));
    for non_font in [format!("{path}X"), format!("{path}\\child"),
        format!("{path}\0stale"), path.replace("Software", "System"),
        path.replace("Machine", "User")] {
        assert!(!is_fonts_registry_key(&non_font), "{non_font:?}");
    }
}

#[test]
fn counted_file_selector_preserves_malformed_suffix_and_rejects_lookalikes() {
    for path in [r"\SystemRoot\Fonts\", r"\\SystemRoot\\Fonts\\FreeSans.ttfo-Regular.ttfD", r"\SYSTEMROOT\fonts\arial.ttf"] {
        assert!(is_systemroot_fonts_path(&wide(path)), "{path:?}");
    }
    let mut embedded = wide(r"\SystemRoot\Fonts\FreeSans.ttf");
    embedded.extend([0, 0x0041, 0x0004]);
    assert!(is_systemroot_fonts_path(&embedded)); // the counted receipt must retain the suffix
    for non_font in [r"\SystemRoot\FontsX\arial.ttf", r"\Other\Fonts\x.ttf", r"\SystemRoot\Fonts", "\\SystemRoot\0\\Fonts\\x.ttf"] {
        assert!(!is_systemroot_fonts_path(&wide(non_font)), "{non_font:?}");
    }
}

#[test]
fn full_info_fields_are_counted_not_padding_or_nul_trimmed() {
    let name = le(&wide("FreeSans (TrueType)"));
    let data = le(&[0x0066, 0x0072, 0, 0x0073, 0x0004]);
    for class in [1, 3] {
        let packed = full_info(class, &name, &data, 1);
        let (ty, observed_name, observed_data) = full_value_fields(class, &packed).unwrap();
        assert_eq!(ty, 1);
        assert_eq!(observed_name, name);
        assert_eq!(observed_data, data);
    }
    assert!(full_value_fields(0, &full_info(1, &name, &data, 1)).is_none()); // Basic info contains no data descriptor
    let empty = full_info(1, &name, &[], 1);
    assert_eq!(full_value_fields(1, &empty).unwrap().2, &[]);
}

#[test]
fn invalid_or_partial_info_never_reads_an_unowned_extent() {
    let name = le(&wide("Font"));
    let data = [0x41, 0, 0xff]; // malformed odd length is still valid counted evidence
    let packed = full_info(1, &name, &data, 1);
    assert_eq!(full_value_fields(1, &packed).unwrap().2, &data);
    let required = ((20 + name.len() + 7) & !7) + data.len();
    for end in [0, 19, 20 + name.len() - 1, required - 1] {
        assert!(full_value_fields(1, &packed[..end]).is_none());
    }
    for (offset, value) in [(8, 19), (8, 22), (8, u32::MAX), (12, u32::MAX), (16, u32::MAX)] {
        let mut invalid = packed.clone();
        put(&mut invalid, offset, value);
        assert!(full_value_fields(1, &invalid).is_none(), "{offset}={value}");
    }
}

#[test]
fn local_candidate_selection_uses_counted_truetype_title_and_string_type() {
    let title = le(&wide("FreeSans (TrueType)"));
    assert!(is_likely_font_value(1, &title));
    assert!(is_likely_font_value(1, &le(&wide("freesans (truetype)"))));
    assert!(!is_likely_font_value(2, &title));
    for not_title in ["FreeSans", " (TrueType)", "FreeSans (TrueType)X", "FreeSans (TrueType)\0"] {
        assert!(!is_likely_font_value(1, &le(&wide(not_title))));
    }
    let mut odd = title;
    odd.push(0);
    assert!(!is_likely_font_value(1, &odd));
}

#[test]
fn local_set_candidate_uses_captured_utf8_title_and_string_type() {
    for title in ["FreeSans (TrueType)", "freesans (TRUETYPE)", "Font ß (TrueType)"] {
        assert!(is_likely_font_set_name(1, title.as_bytes()));
        assert!(!is_likely_font_set_name(2, title.as_bytes()));
    }
    for title in ["FreeSans", " (TrueType)", "FreeSans (TrueType)X", "FreeSans (TrueType)\0", "Font\0 (TrueType)"] {
        assert!(!is_likely_font_set_name(1, title.as_bytes()));
    }
    assert!(!is_likely_font_set_name(1, b"\xff (TrueType)"));
}

#[test]
fn root_set_filename_display_requires_complete_clean_bounded_filename() {
    for file in ["FreeSans.ttf", "UPPER.TTC", "Font Name.otf", "Font.otc", "Font.fon", "Font.fnt"] {
        let mut units = wide(file);
        units.push(0);
        let data = le(&units);
        assert_eq!(font_set_filename(&data), Some(data.as_slice()));
    }
    for units in [
        vec![], vec![0], wide("Font.ttf"),
        wide("Font.ttf\0tail\0"), wide("Font.ttf\x04\0"),
        wide("Font\x04.ttf\0"), wide("Font.ttf.exe\0"),
        wide("Folder\\Font.ttf\0"), wide("C:Font.ttf\0"),
        wide("Font?.ttf\0"), vec![0xd800, 0x002e, 0x0074, 0x0074, 0x0066, 0],
        wide(&format!("{}.ttf\0", "F".repeat(260))),
    ] {
        assert!(font_set_filename(&le(&units)).is_none());
    }
    let mut odd = le(&wide("Font.ttf\0"));
    odd.push(0);
    assert!(font_set_filename(&odd).is_none());
}

#[test]
fn wide_sample_is_bounded_and_distinguishes_no_nul_from_unobserved_nul() {
    let short = [0x41, 0, 0, 0, 0x42, 0, 0xa5];
    let (sample, first_nul) = sample_utf16_le(&short);
    assert_eq!(sample, &short[..6]);
    assert_eq!(first_nul, Some(1));
    let mut long = le(&vec![0x0041; 261]);
    long.extend([0, 0]); // NUL outside first 260 observed units
    let (sample, first_nul) = sample_utf16_le(&long);
    assert_eq!(sample.len(), 520);
    assert_eq!(first_nul, None);
    assert_eq!(sample, &long[..520]);
    let (sample, first_nul) = sample_utf16_le(&[]);
    assert!(sample.is_empty());
    assert_eq!(first_nul, None);
}
"#;
