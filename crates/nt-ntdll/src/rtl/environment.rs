//! Small rules over the process parameters: a full path name for callers without per-drive
//! directories, and the `NORMALIZED` flag.

use alloc::vec::Vec;

use nt_ntdll_layout::RTL_USER_PROC_PARAMS_NORMALIZED;

/// `RtlGetFullPathName_U` over UTF-16 units for callers without the per-drive `=X:` directories:
/// [`super::full_path::full_path_name`] with another drive's relative names resolved at its root.
/// Empty when the name has no full path.
pub fn full_path_units(name: &[u16], cwd: &[u16]) -> Vec<u16> {
    super::full_path::full_path_name(name, cwd, |_| None).map_or_else(Vec::new, |full| full.path)
}

/// `RtlNormalizeProcessParams` — set the `NORMALIZED` flag (in the real call it also rebases the
/// embedded `UNICODE_STRING` buffers from offsets to absolute pointers). Returns the new `Flags`.
pub fn normalize_flags(flags: u32) -> u32 {
    flags | RTL_USER_PROC_PARAMS_NORMALIZED
}

/// `RtlDeNormalizeProcessParams` — clear the `NORMALIZED` flag (rebase pointers back to offsets).
pub fn denormalize_flags(flags: u32) -> u32 {
    flags & !RTL_USER_PROC_PARAMS_NORMALIZED
}

/// Whether process params are normalized.
pub fn is_normalized(flags: u32) -> bool {
    flags & RTL_USER_PROC_PARAMS_NORMALIZED != 0
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use std::string::String;

    #[test]
    fn full_path_units_resolution() {
        let u = |s: &str| -> Vec<u16> { s.encode_utf16().collect() };
        let s = |v: &[u16]| -> String { String::from_utf16(v).unwrap() };
        // winlogon → services.exe: relative name resolved against C:\Windows.
        assert_eq!(
            s(&full_path_units(&u("services.exe"), &u("C:\\Windows"))),
            "C:\\Windows\\services.exe"
        );
        // Absolute passes through.
        assert_eq!(
            s(&full_path_units(&u("D:\\x\\y.exe"), &u("C:\\Windows"))),
            "D:\\x\\y.exe"
        );
        // Rooted driveless takes the cwd drive.
        assert_eq!(
            s(&full_path_units(&u("\\dir\\f"), &u("C:\\Windows"))),
            "C:\\dir\\f"
        );
        // Forward slashes normalise to backslashes.
        assert_eq!(
            s(&full_path_units(&u("sub/f.exe"), &u("C:\\Windows"))),
            "C:\\Windows\\sub\\f.exe"
        );
        assert_eq!(
            s(&full_path_units(&u("sub/../dir"), &u("C:\\Windows"))),
            "C:\\Windows\\dir"
        );
        assert_eq!(
            s(&full_path_units(&u("C:"), &u("C:\\Windows"))),
            "C:\\Windows"
        );
        assert_eq!(
            s(&full_path_units(&u("c:system32"), &u("C:\\Windows"))),
            "C:\\Windows\\system32"
        );
        assert_eq!(s(&full_path_units(&u("C:\\x"), &u("C:\\Windows"))), "C:\\x");
        assert_eq!(s(&full_path_units(&u("C:\\"), &u("C:\\Windows"))), "C:\\");
        assert_eq!(
            s(&full_path_units(
                &u("\\\\.\\pipe\\lsarpc"),
                &u("C:\\Windows")
            )),
            "\\\\.\\pipe\\lsarpc"
        );
        assert_eq!(s(&full_path_units(&u("nul"), &u("C:\\Windows"))), "\\\\.\\nul");
        assert_eq!(
            s(&full_path_units(&u("D:\\dir\\aux.log"), &u("C:\\Windows"))),
            "\\\\.\\aux"
        );
    }

    #[test]
    fn normalize_flags_roundtrip() {
        let f = normalize_flags(0);
        assert!(is_normalized(f));
        assert!(!is_normalized(denormalize_flags(f)));
    }
}
