//! `RtlGetSearchPath` / `RtlGetExePath` search strings and the `RtlSetSearchPathMode` process
//! mode, following Wine's ntdll `get_dll_load_path`, whose results Wine's
//! `kernel32/tests/path.c` pins on Windows: the image directory, then the current directory (after
//! the system directories in safe mode), the System32, System and Windows directories, then
//! `PATH`.

use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, Ordering};

pub const BASE_SEARCH_PATH_ENABLE_SAFE_SEARCHMODE: u32 = 0x0000_0001;
pub const BASE_SEARCH_PATH_DISABLE_SAFE_SEARCHMODE: u32 = 0x0001_0000;
pub const BASE_SEARCH_PATH_PERMANENT: u32 = 0x0000_8000;

const STATUS_SUCCESS: u32 = 0;
const STATUS_INVALID_PARAMETER: u32 = 0xc000_000d;
const STATUS_ACCESS_DENIED: u32 = 0xc000_0022;

const UNSAFE: u32 = 0;
const SAFE: u32 = 1;
const PERMANENTLY_SAFE: u32 = 2;

/// The process-wide `RtlSetSearchPathMode` state. Safe search mode starts enabled, the Windows
/// default when `SafeProcessSearchMode` is absent from the registry.
pub struct SearchPathMode(AtomicU32);

impl SearchPathMode {
    pub const fn new() -> Self {
        Self(AtomicU32::new(SAFE))
    }

    /// `RtlSetSearchPathMode(flags) -> NTSTATUS`.
    pub fn set(&self, flags: u32) -> u32 {
        let wanted = match flags {
            BASE_SEARCH_PATH_ENABLE_SAFE_SEARCHMODE => SAFE,
            BASE_SEARCH_PATH_DISABLE_SAFE_SEARCHMODE => UNSAFE,
            f if f == BASE_SEARCH_PATH_ENABLE_SAFE_SEARCHMODE | BASE_SEARCH_PATH_PERMANENT => {
                self.0.store(PERMANENTLY_SAFE, Ordering::Release);
                return STATUS_SUCCESS;
            }
            _ => return STATUS_INVALID_PARAMETER,
        };
        match self
            .0
            .try_update(Ordering::AcqRel, Ordering::Acquire, |current| {
                (current != PERMANENTLY_SAFE).then_some(wanted)
            }) {
            Ok(_) => STATUS_SUCCESS,
            Err(_) => STATUS_ACCESS_DENIED,
        }
    }

    /// Whether the current directory follows the system directories.
    pub fn is_safe(&self) -> bool {
        self.0.load(Ordering::Acquire) != UNSAFE
    }
}

impl Default for SearchPathMode {
    fn default() -> Self {
        Self::new()
    }
}

/// Where the current directory appears in a search path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CurrentDirectoryEntry<'a> {
    /// `.` before the system directories.
    First,
    /// `.` after the system directories (safe search mode).
    AfterSystem,
    /// This explicit directory text in place of `.` (empty omits it).
    Explicit(&'a [u16]),
}

/// The `;`-separated search path, without a terminator. `image_path` is the process image's DOS
/// path, `system_root` the Windows directory and `path_variable` the value of `PATH`.
pub fn search_path(
    image_path: &[u16],
    current_directory: CurrentDirectoryEntry<'_>,
    system_root: &[u16],
    path_variable: &[u16],
) -> Vec<u16> {
    const SEPARATOR: u16 = b';' as u16;
    let dot = [b'.' as u16];
    let mut out = Vec::new();
    let mut append = |entry: &[u16]| {
        if !entry.is_empty() {
            out.extend_from_slice(entry);
            out.push(SEPARATOR);
        }
    };
    append(&image_path[..image_directory_end(image_path)]);
    match current_directory {
        CurrentDirectoryEntry::First => append(&dot),
        CurrentDirectoryEntry::Explicit(directory) => append(directory),
        CurrentDirectoryEntry::AfterSystem => {}
    }
    for leaf in [&b"\\system32"[..], b"\\system", b""] {
        let mut directory = system_root.to_vec();
        directory.extend(leaf.iter().map(|&byte| u16::from(byte)));
        append(&directory);
    }
    if current_directory == CurrentDirectoryEntry::AfterSystem {
        append(&dot);
    }
    out.extend_from_slice(path_variable);
    out
}

/// Wine's `get_module_path_end`: the image's directory, keeping a drive root's separator.
pub(crate) fn image_directory_end(image: &[u16]) -> usize {
    let is_separator = |unit: &u16| *unit == b'\\' as u16 || *unit == b'/' as u16;
    let drive = image.get(1) == Some(&(b':' as u16));
    match image.iter().rposition(is_separator) {
        Some(2) if drive => 3,
        Some(end) => end,
        None if drive => 2,
        None => 0,
    }
}

/// `RtlGetExePath`'s current-directory entry: `.` unless `name` has no backslash and
/// `NoDefaultCurrentDirectoryInExePath` is set, as `NeedCurrentDirectoryForExePathW` decides.
pub fn exe_path_current_directory(
    name: &[u16],
    no_default_current_directory: bool,
) -> CurrentDirectoryEntry<'static> {
    if no_default_current_directory && !name.contains(&(b'\\' as u16)) {
        CurrentDirectoryEntry::Explicit(&[])
    } else {
        CurrentDirectoryEntry::First
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;
    use std::string::String;

    fn units(text: &str) -> Vec<u16> {
        text.encode_utf16().collect()
    }

    fn path(image: &str, current: CurrentDirectoryEntry<'_>, path_variable: &str) -> String {
        String::from_utf16_lossy(&search_path(
            &units(image),
            current,
            &units("C:\\Windows"),
            &units(path_variable),
        ))
    }

    /// Wine `kernel32/tests/path.c` `test_RtlGetSearchPath`/`test_RtlGetExePath`.
    #[test]
    fn search_path_orders_image_current_system_then_path() {
        assert_eq!(
            path(
                "C:\\apps\\tool.exe",
                CurrentDirectoryEntry::AfterSystem,
                "foo"
            ),
            "C:\\apps;C:\\Windows\\system32;C:\\Windows\\system;C:\\Windows;.;foo"
        );
        assert_eq!(
            path("C:\\apps\\tool.exe", CurrentDirectoryEntry::First, "foo"),
            "C:\\apps;.;C:\\Windows\\system32;C:\\Windows\\system;C:\\Windows;foo"
        );
        let empty = units("");
        assert_eq!(
            path(
                "C:\\apps\\tool.exe",
                CurrentDirectoryEntry::Explicit(&empty),
                ""
            ),
            "C:\\apps;C:\\Windows\\system32;C:\\Windows\\system;C:\\Windows;"
        );
    }

    /// Wine's `get_module_path_end`: a root-level image keeps its drive root.
    #[test]
    fn image_directory_keeps_a_drive_root() {
        assert!(path("C:\\tool.exe", CurrentDirectoryEntry::First, "").starts_with("C:\\;.;"));
        assert!(path("C:tool.exe", CurrentDirectoryEntry::First, "").starts_with("C:;.;"));
        assert!(path("tool.exe", CurrentDirectoryEntry::First, "").starts_with(".;"));
    }

    #[test]
    fn exe_path_skips_the_current_directory_only_for_bare_names_when_asked() {
        let entry = |name: &str, no_default| exe_path_current_directory(&units(name), no_default);
        assert_eq!(entry("foo", false), CurrentDirectoryEntry::First);
        assert_eq!(entry("\\foo", true), CurrentDirectoryEntry::First);
        assert_eq!(entry("foo", true), CurrentDirectoryEntry::Explicit(&[]));
    }

    /// Wine `kernel32/tests/path.c` `test_SetSearchPathMode`, pinned on Windows.
    #[test]
    fn search_path_mode_validates_flags_and_honours_permanence() {
        let mode = SearchPathMode::new();
        assert!(mode.is_safe());
        for invalid in [
            0,
            0x80,
            BASE_SEARCH_PATH_PERMANENT,
            BASE_SEARCH_PATH_DISABLE_SAFE_SEARCHMODE | BASE_SEARCH_PATH_PERMANENT,
        ] {
            assert_eq!(mode.set(invalid), STATUS_INVALID_PARAMETER, "{invalid:#x}");
        }
        assert_eq!(
            mode.set(BASE_SEARCH_PATH_DISABLE_SAFE_SEARCHMODE),
            STATUS_SUCCESS
        );
        assert!(!mode.is_safe());
        assert_eq!(
            mode.set(BASE_SEARCH_PATH_ENABLE_SAFE_SEARCHMODE),
            STATUS_SUCCESS
        );
        assert!(mode.is_safe());
        let permanent = BASE_SEARCH_PATH_ENABLE_SAFE_SEARCHMODE | BASE_SEARCH_PATH_PERMANENT;
        assert_eq!(mode.set(permanent), STATUS_SUCCESS);
        assert_eq!(
            mode.set(BASE_SEARCH_PATH_DISABLE_SAFE_SEARCHMODE),
            STATUS_ACCESS_DENIED
        );
        assert_eq!(
            mode.set(BASE_SEARCH_PATH_ENABLE_SAFE_SEARCHMODE),
            STATUS_ACCESS_DENIED
        );
        assert_eq!(mode.set(permanent), STATUS_SUCCESS);
        assert!(mode.is_safe());
    }
}
