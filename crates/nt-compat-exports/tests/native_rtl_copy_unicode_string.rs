//! #857: the hosted RtlCopyUnicodeString imports copy into caller-owned storage.

use std::mem::{offset_of, size_of};
use std::process::Command;

use nt_kernel_abi::UnicodeString;

const DRIVER: &str = include_str!("../../../components/ntos-executive/src/driver_launch.rs");
const WIN32K: &str = include_str!("../../../components/ntos-executive/src/win32k_subsystem.rs");
const WDF: &str = include_str!("../../../components/driver-host-wdf/src/main.rs");
const WDFHW: &str = include_str!("../../../components/driver-host-wdfhw/src/main.rs");
const LOADERCOMPAT: &str = include_str!("../../../components/driver-host-loadercompat/src/main.rs");
const KMDF: &str = include_str!("../../nt-wdf-kmdf/src/lib.rs");
const RTL: &str = include_str!("../src/rtl.rs");

fn item<'a>(source: &'a str, marker: &str) -> &'a str {
    let start = source.find(marker).unwrap_or_else(|| panic!("missing {marker}"));
    let open = start + source[start..].find('{').unwrap();
    let mut depth = 0;
    for (offset, byte) in source.as_bytes()[open..].iter().enumerate() {
        match byte {
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 {
                    return &source[start..=open + offset];
                }
            }
            _ => {}
        }
    }
    panic!("unterminated {marker}");
}

struct FixtureDirectory(std::path::PathBuf);
impl Drop for FixtureDirectory {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn actual_hosted_copy_imports_preserve_counted_destination_contract() {
    for source in [DRIVER, WIN32K] {
        assert!(source.contains(
            "\"RtlCopyUnicodeString\",\n        s_rtl_copy_unicode_string as *const () as usize as u64"
        ), "exercise the bound import, not a dormant helper");
    }
    let marker = "extern \"win64\" fn s_rtl_copy_unicode_string(";
    // The ARM64 host compiler cannot express win64; the function bodies are unchanged.
    let driver_copy = item(DRIVER, marker).replacen("extern \"win64\"", "extern \"C\"", 1);
    let win32k_copy = item(WIN32K, marker).replacen("extern \"win64\"", "extern \"C\"", 1);
    assert!(WIN32K.contains(
        "\"RtlAppendUnicodeStringToString\",\n        s_rtl_append_unicode_string_to_string as *const () as usize as u64"
    ), "exercise the bound Win32k append import");
    let win32k_append = item(WIN32K, "extern \"win64\" fn s_rtl_append_unicode_string_to_string(")
        .replacen("extern \"win64\"", "extern \"C\"", 1);
    let mut standalone_wrappers = String::new();
    for (module, source) in [
        ("wdf", WDF),
        ("wdfhw", WDFHW),
        ("loadercompat", LOADERCOMPAT),
        ("kmdf", KMDF),
    ] {
        assert!(
            source.contains("\"RtlCopyUnicodeString\" => ntos_rtl_copy_unicode_string as usize as u64"),
            "exercise the bound {module} import"
        );
        let copy = item(source, "extern \"win64\" fn ntos_rtl_copy_unicode_string(")
            .replacen("extern \"win64\"", "extern \"C\"", 1);
        use std::fmt::Write;
        writeln!(
            standalone_wrappers,
            "mod {module} {{
                use crate::nt_compat_exports;
                {copy}
                pub(super) fn copy(dst: *mut u8, src: *const u8) {{
                    ntos_rtl_copy_unicode_string(dst, src);
                }}
            }}"
        ).unwrap();
    }
    let shared_copy = item(RTL, "pub unsafe fn copy_unicode_string_native(");
    let fixture = format!(
        "const ABI_BYTES: usize = {};\n\
         const LENGTH_OFFSET: usize = {};\n\
         const MAXIMUM_OFFSET: usize = {};\n\
         const BUFFER_OFFSET: usize = {};\n\
         mod nt_compat_exports {{ pub mod rtl {{ {shared_copy} }} }}\n\
         mod driver {{\n\
             use crate::nt_compat_exports;\n\
             {driver_copy}\n\
             pub(super) fn copy(dst: *mut u8, src: *const u8) {{\n\
                 s_rtl_copy_unicode_string(dst as u64, src as u64);\n\
             }}\n\
         }}\n\
         mod win32k {{\n\
             use crate::nt_compat_exports;\n\
             use std::ptr::{{read_unaligned, read_volatile, write_unaligned, write_volatile}};\n\
             const STATUS_INVALID_PARAMETER_I32: i32 = 0xc000000du32 as i32;\n\
             const STATUS_BUFFER_TOO_SMALL_I32: i32 = 0xc0000023u32 as i32;\n\
             const STATUS_ACCESS_VIOLATION_I32: i32 = 0xc0000005u32 as i32;\n\
             {win32k_copy}\n\
             {win32k_append}\n\
             pub(super) fn copy(dst: *mut u8, src: *const u8) {{\n\
                 s_rtl_copy_unicode_string(dst, src);\n\
             }}\n\
             pub(super) fn append(dst: *mut u8, src: *const u8) -> i32 {{\n\
                 s_rtl_append_unicode_string_to_string(dst, src)\n\
             }}\n\
         }}\n{standalone_wrappers}\n{CASES}\n",
        size_of::<UnicodeString>(),
        offset_of!(UnicodeString, length),
        offset_of!(UnicodeString, maximum_length),
        offset_of!(UnicodeString, buffer),
    );
    let directory = FixtureDirectory(std::env::temp_dir().join(format!(
        "nt-hosted-rtl-copy-{}-{}",
        std::process::id(),
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()
    )));
    std::fs::create_dir(&directory.0).unwrap();
    let input = directory.0.join("fixture.rs");
    let binary = directory.0.join("fixture-tests");
    std::fs::write(&input, fixture).unwrap();
    let compiled = Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .args(["--edition=2021", "--test", "-Awarnings"])
        .arg(input)
        .arg("-o").arg(&binary)
        .output().unwrap();
    assert!(compiled.status.success(), "hosted copy fixture compile:\n{}",
        String::from_utf8_lossy(&compiled.stderr));
    let result = Command::new(binary).arg("--test-threads=1").output().unwrap();
    assert!(result.status.success(), "hosted copy regression:\n{}{}",
        String::from_utf8_lossy(&result.stdout), String::from_utf8_lossy(&result.stderr));
}

const CASES: &str = r#"
const SENTINEL: u16 = 0xa55a;
type Descriptor = [u8; ABI_BYTES];

fn descriptor(length: u16, maximum: u16, buffer: *const u16) -> Descriptor {
    // Padding is intentionally nonzero so accidental descriptor replacement is visible.
    let mut result = [0x6c; ABI_BYTES];
    result[LENGTH_OFFSET..LENGTH_OFFSET + 2].copy_from_slice(&length.to_ne_bytes());
    result[MAXIMUM_OFFSET..MAXIMUM_OFFSET + 2].copy_from_slice(&maximum.to_ne_bytes());
    result[BUFFER_OFFSET..BUFFER_OFFSET + 8].copy_from_slice(&(buffer as u64).to_ne_bytes());
    result
}

fn assert_length_only(before: Descriptor, after: Descriptor, length: u16) {
    let mut expected = before;
    expected[LENGTH_OFFSET..LENGTH_OFFSET + 2].copy_from_slice(&length.to_ne_bytes());
    assert_eq!(after, expected, "only the destination Length may change");
}

// #806: mirror the pinned LiberNT fallback writer's counted path construction
// and IntDuplicateUnicodeString contract using valid, fully owned buffers.
#[test]
fn fallback_font_writer_duplicate_terminates_within_declared_capacity() {
    let mut directory: Vec<u16> = r"\SystemRoot\Fonts\".encode_utf16().collect();
    let directory_length = (directory.len() * 2) as u16;
    directory.push(0);
    let directory_src = descriptor(directory_length, (directory.len() * 2) as u16, directory.as_ptr());
    let mut storage = [SENTINEL; 262];
    let mut path = descriptor(0, 520, storage[1..].as_mut_ptr());
    for file in ["LongerFontName-Regular.ttf", "Short.ttf"] {
        let file: Vec<u16> = file.encode_utf16().collect();
        let file_length = (file.len() * 2) as u16;
        let file_src = descriptor(file_length, file_length, file.as_ptr());

        // IntLoadSystemFonts reuses FileName across directory entries.
        win32k::copy(path.as_mut_ptr(), directory_src.as_ptr());
        assert_eq!(win32k::append(path.as_mut_ptr(), file_src.as_ptr()), 0);
        let length = directory_length + file_length;
        assert_eq!(path, descriptor(length, 520, storage[1..].as_ptr()));
        let mut expected = directory[..directory.len() - 1].to_vec();
        expected.extend_from_slice(&file);
        expected.push(0);
        assert_eq!(&storage[1..1 + expected.len()], expected.as_slice());
        assert_eq!((storage[0], storage[261]), (SENTINEL, SENTINEL));

        // IntGdiAddFontResourceEx hands Single the exact counted length plus
        // one WCHAR of capacity. IntDuplicateUnicodeString allocates just
        // that capacity and invokes the bound Copy import on its own buffer.
        let source = descriptor(length, length + 2, storage[1..].as_ptr());
        let mut duplicate = vec![SENTINEL; expected.len() + 2];
        let before = descriptor(0, length + 2, duplicate[1..].as_mut_ptr());
        let mut destination = before;
        win32k::copy(destination.as_mut_ptr(), source.as_ptr());
        assert_length_only(before, destination, length);
        let declared = &duplicate[1..1 + expected.len()];
        assert_eq!(declared, expected.as_slice(), "duplicate must terminate within MaximumLength");
        assert_eq!((duplicate[0], duplicate[expected.len() + 1]), (SENTINEL, SENTINEL));

        // Validate exactly the writer's filename and terminating WCHAR via
        // bounded slice operations. Never run a C-string scan past capacity.
        let end = declared.iter().position(|&unit| unit == 0).expect("bounded terminator");
        assert_eq!(end * 2, usize::from(length));
        let start = declared[..end].iter().rposition(|&unit| unit == u16::from(b'\\')).unwrap() + 1;
        assert_eq!(&declared[start..end], file.as_slice());
        assert_eq!((end - start + 1) * 2, usize::from(file_length) + 2);
    }
}

macro_rules! copy_contract {
    ($module:ident, $copy:path) => {
        mod $module {
            use super::*;

            #[test]
            fn long_then_short_terminates_without_aliasing_source_or_touching_suffix() {
                let mut storage = [SENTINEL; 6];
                let mut long = [0x0041, 0x0042, 0x0043, 0x0044];
                let long_src = descriptor(8, 8, long.as_ptr());
                let original = descriptor(0, 8, storage[1..].as_mut_ptr());
                let mut dst = original;
                $copy(dst.as_mut_ptr(), long_src.as_ptr());
                assert_eq!(storage, [SENTINEL, 0x41, 0x42, 0x43, 0x44, SENTINEL]);
                assert_length_only(original, dst, 8);
                assert_eq!(long, [0x41, 0x42, 0x43, 0x44]);
                assert_eq!(long_src, descriptor(8, 8, long.as_ptr()));

                let mut short = [0x0058, 0x0067];
                let short_src = descriptor(2, 4, short.as_ptr());
                $copy(dst.as_mut_ptr(), short_src.as_ptr());
                assert_length_only(original, dst, 2);
                assert_eq!(short, [0x58, 0x67], "copy must not alter source bytes");
                assert_eq!(short_src, descriptor(2, 4, short.as_ptr()));
                long.fill(0x1111);
                short.fill(0x2222);
                assert_eq!(storage, [SENTINEL, 0x58, 0, 0x43, 0x44, SENTINEL],
                    "must copy into caller storage, place one terminator, and preserve suffix");
            }

            #[test]
            fn null_source_resets_only_length() {
                let mut storage = [SENTINEL; 6];
                let previous = descriptor(4, 8, storage[1..].as_mut_ptr());
                let mut dst = previous;
                $copy(dst.as_mut_ptr(), std::ptr::null());
                assert_length_only(previous, dst, 0);
                assert_eq!(storage, [SENTINEL; 6], "NULL source must not clear payload");
            }

            #[test]
            fn empty_nonnull_source_writes_terminator_if_room() {
                let src_storage = [SENTINEL];
                let src = descriptor(0, 2, src_storage.as_ptr());
                let mut storage = [SENTINEL; 6];
                let previous = descriptor(4, 8, storage[1..].as_mut_ptr());
                let mut dst = previous;
                $copy(dst.as_mut_ptr(), src.as_ptr());
                assert_length_only(previous, dst, 0);
                assert_eq!(storage, [SENTINEL, 0, SENTINEL, SENTINEL, SENTINEL, SENTINEL]);
                assert_eq!(src_storage, [SENTINEL]);
            }

            #[test]
            fn empty_wdf_registry_path_preserves_the_private_destination_buffer() {
                // The real KMDF Fx stub supplies its own 0x208-byte destination
                // buffer, while the WDF hosts pass an all-zero source descriptor.
                let src = [0u8; ABI_BYTES];
                let mut storage = [SENTINEL; 0x208 / 2 + 2];
                let previous = descriptor(0, 0x208, storage[1..].as_mut_ptr());
                let mut dst = previous;
                $copy(dst.as_mut_ptr(), src.as_ptr());
                assert_eq!(dst, previous, "an empty source must not replace the driver's buffer");
                let mut expected = [SENTINEL; 0x208 / 2 + 2];
                expected[1] = 0;
                assert_eq!(storage, expected, "empty non-null descriptor must write one terminator");
                assert_eq!(src, [0u8; ABI_BYTES]);
            }

            #[test]
            fn loadercompat_registry_path_copies_into_the_private_destination_buffer() {
                // The loadercompat host supplies a real counted service RegistryPath.
                let path: Vec<u16> =
                    r"\Registry\Machine\System\CurrentControlSet\Services\KmdfLoaderCompatTest"
                        .encode_utf16().collect();
                let mut source_storage = path.clone();
                source_storage.push(0);
                let length = (path.len() * 2) as u16;
                let src = descriptor(length, length + 2, source_storage.as_ptr());
                let mut storage = [SENTINEL; 0x208 / 2 + 2];
                let previous = descriptor(0, 0x208, storage[1..].as_mut_ptr());
                let mut dst = previous;
                $copy(dst.as_mut_ptr(), src.as_ptr());
                assert_length_only(previous, dst, length);
                let mut expected_source = path.clone();
                expected_source.push(0);
                assert_eq!(source_storage, expected_source);
                assert_eq!(src, descriptor(length, length + 2, source_storage.as_ptr()));
                source_storage.fill(0x1111);
                let mut expected = [SENTINEL; 0x208 / 2 + 2];
                expected[1..1 + path.len()].copy_from_slice(&path);
                expected[1 + path.len()] = 0;
                assert_eq!(storage, expected, "the driver must own its copied RegistryPath");
            }

            #[test]
            fn exact_fit_and_truncation_do_not_write_past_capacity() {
                let data = [0x0041, 0x0042, 0x0043, SENTINEL];
                for source_len in [4, 6] {
                    let src = descriptor(source_len, 6, data.as_ptr());
                    let mut storage = [SENTINEL; 5];
                    let previous = descriptor(0, 4, storage[1..].as_mut_ptr());
                    let mut dst = previous;
                    $copy(dst.as_mut_ptr(), src.as_ptr());
                    assert_length_only(previous, dst, 4);
                    assert_eq!(storage, [SENTINEL, 0x41, 0x42, SENTINEL, SENTINEL]);
                }
                assert_eq!(data, [0x41, 0x42, 0x43, SENTINEL]);
            }

            #[test]
            fn odd_capacity_never_copies_half_a_code_unit_or_places_partial_nul() {
                let data = [0x0041, 0x0042, 0x0043];
                let src = descriptor(6, 6, data.as_ptr());
                let mut storage = [SENTINEL; 5];
                let previous = descriptor(0, 5, storage[1..].as_mut_ptr());
                let mut dst = previous;
                $copy(dst.as_mut_ptr(), src.as_ptr());
                assert_length_only(previous, dst, 4);
                assert_eq!(storage, [SENTINEL, 0x41, 0x42, SENTINEL, SENTINEL]);

                // One spare byte cannot represent a UTF-16 terminator either.
                storage.fill(SENTINEL);
                let short = descriptor(2, 6, data.as_ptr());
                let previous = descriptor(0, 3, storage[1..].as_mut_ptr());
                let mut dst = previous;
                $copy(dst.as_mut_ptr(), short.as_ptr());
                assert_length_only(previous, dst, 2);
                assert_eq!(storage, [SENTINEL, 0x41, SENTINEL, SENTINEL, SENTINEL]);
            }

            #[test]
            fn malformed_source_cannot_read_or_write_payload() {
                let source_storage = [0x0041, SENTINEL];
                for source in [
                    descriptor(4, 2, source_storage.as_ptr()),
                    descriptor(2, 2, std::ptr::null()),
                ] {
                    let mut storage = [SENTINEL; 4];
                    let previous = descriptor(2, 4, storage[1..].as_mut_ptr());
                    let mut dst = previous;
                    $copy(dst.as_mut_ptr(), source.as_ptr());
                    assert_length_only(previous, dst, 0);
                    assert_eq!(storage, [SENTINEL; 4]);
                }
                let source = descriptor(2, 2, source_storage.as_ptr());
                let previous = descriptor(2, 4, std::ptr::null());
                let mut dst = previous;
                $copy(dst.as_mut_ptr(), source.as_ptr());
                assert_length_only(previous, dst, 0);
                assert_eq!(source_storage, [0x41, SENTINEL]);
            }

            #[test]
            fn odd_source_length_copies_complete_units_and_terminates() {
                let source_storage = [0x0041, 0x0042, 0x0043];
                let source = descriptor(5, 6, source_storage.as_ptr());
                let mut storage = [SENTINEL; 6];
                let previous = descriptor(0, 8, storage[1..].as_mut_ptr());
                let mut dst = previous;
                $copy(dst.as_mut_ptr(), source.as_ptr());
                assert_length_only(previous, dst, 4);
                assert_eq!(storage, [SENTINEL, 0x41, 0x42, 0, SENTINEL, SENTINEL]);
            }

            #[test]
            fn in_place_copy_preserves_the_same_descriptor_and_terminates() {
                let mut storage = [SENTINEL, 0x0041, 0x0042, SENTINEL, SENTINEL];
                let previous = descriptor(4, 6, storage[1..].as_mut_ptr());
                let mut dst = previous;
                let address = dst.as_mut_ptr();
                $copy(address, address.cast_const());
                assert_eq!(dst, previous);
                assert_eq!(storage, [SENTINEL, 0x41, 0x42, 0, SENTINEL]);
            }

            #[test]
            fn zero_capacity_and_null_destination_are_no_effect() {
                let data = [0x0041, 0x0042];
                let src = descriptor(4, 4, data.as_ptr());
                let mut storage = [SENTINEL; 4];
                let previous = descriptor(0, 0, storage[1..].as_mut_ptr());
                let mut dst = previous;
                $copy(dst.as_mut_ptr(), src.as_ptr());
                assert_eq!(dst, previous);
                $copy(std::ptr::null_mut(), src.as_ptr());
                assert_eq!(storage, [SENTINEL; 4]);
                assert_eq!(data, [0x41, 0x42]);
            }
        }
    };
}

copy_contract!(hosted_driver, driver::copy);
copy_contract!(hosted_win32k, win32k::copy);
copy_contract!(standalone_wdf, wdf::copy);
copy_contract!(standalone_wdfhw, wdfhw::copy);
copy_contract!(standalone_loadercompat, loadercompat::copy);
copy_contract!(standalone_kmdf, kmdf::copy);
"#;
