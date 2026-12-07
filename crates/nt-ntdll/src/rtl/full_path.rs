//! `RtlGetFullPathName_U[Ex]` canonicalization over UTF-16: resolve a DOS name against the
//! current directory, collapse `.`/`..` and duplicate separators, and trim trailing dots and
//! spaces, exactly as Wine's `get_full_path_helper`/`collapse_path`, whose results Wine's
//! `ntdll/tests/path.c` pins on Windows. Reserved DOS device names become `\\.\<device>`.

use alloc::vec::Vec;

use super::path::{determine_dos_path_name_type, dos_device_name, DosPathType};

/// A resolved full DOS path.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FullPath {
    /// The path, without a terminator.
    pub path: Vec<u16>,
    /// Offset of the file part: after the last `\` at index two or later when anything follows
    /// it. A DOS device has none.
    pub file_part: Option<usize>,
}

/// The full DOS path for `name`, or `None` when `name` is empty, only spaces, or of unknown type
/// (`RtlGetFullPathName_U` then returns zero). `cwd` is `CurrentDirectory.DosPath`;
/// `drive_directory` answers the `=X:` per-drive current directory for a drive-relative name on
/// another drive, without its trailing separator.
pub fn full_path_name(
    name: &[u16],
    cwd: &[u16],
    drive_directory: impl FnOnce(u16) -> Option<Vec<u16>>,
) -> Option<FullPath> {
    if name.is_empty() {
        return None;
    }
    if let Some(span) = dos_device_name(name) {
        let start = usize::from(span.offset_bytes) / 2;
        let mut device = units(b"\\\\.\\");
        device.extend_from_slice(&name[start..start + usize::from(span.length_bytes) / 2]);
        return Some(FullPath {
            path: device,
            file_part: None,
        });
    }
    if name.iter().all(|&unit| unit == SPACE) {
        return None;
    }
    let mut cwd = cwd.to_vec();
    if cwd.last().is_some_and(|&unit| !is_separator(unit)) {
        cwd.push(BACKSLASH);
    }
    let cwd_is_drive = cwd.get(1) == Some(&COLON);
    let (prefix, skip, mark) = match determine_dos_path_name_type(name) {
        DosPathType::UncAbsolute => (Vec::new(), 0, skip_unc_prefix(name)),
        DosPathType::LocalDevice => (Vec::new(), 0, 4),
        DosPathType::DriveAbsolute => (name[..1].to_vec(), 1, 3),
        DosPathType::DriveRelative if !same_drive(name, &cwd) => {
            let mut directory =
                drive_directory(name[0]).unwrap_or_else(|| alloc::vec![name[0], COLON]);
            directory.push(BACKSLASH);
            (directory, 2, 3)
        }
        DosPathType::DriveRelative => (cwd.clone(), 2, relative_mark(&cwd)),
        DosPathType::Relative => (cwd.clone(), 0, relative_mark(&cwd)),
        DosPathType::Rooted if cwd_is_drive => (cwd[..2].to_vec(), 0, 3),
        DosPathType::Rooted => {
            let root = skip_unc_prefix(&cwd);
            (cwd[..root].to_vec(), 0, root)
        }
        DosPathType::RootLocalDevice => (units(b"\\\\.\\"), 3, 4),
        DosPathType::Unknown => return None,
    };
    let mut path = prefix;
    path.extend_from_slice(&name[skip..]);
    collapse_path(&mut path, mark);
    // A bare `X:` names the directory itself, which Windows spells without the separator.
    if name.len() == skip && path.len() > mark && path.last() == Some(&BACKSLASH) {
        path.pop();
    }
    let file_part = file_part_offset(&path);
    Some(FullPath { path, file_part })
}

const SPACE: u16 = b' ' as u16;
const DOT: u16 = b'.' as u16;
const COLON: u16 = b':' as u16;
const BACKSLASH: u16 = b'\\' as u16;

fn units(text: &[u8]) -> Vec<u16> {
    text.iter().map(|&byte| u16::from(byte)).collect()
}

fn is_separator(unit: u16) -> bool {
    unit == BACKSLASH || unit == b'/' as u16
}

fn same_drive(name: &[u16], cwd: &[u16]) -> bool {
    let fold = |unit: u16| u8::try_from(unit).map_or(unit, |byte| byte.to_ascii_lowercase().into());
    cwd.len() >= 2 && fold(name[0]) == fold(cwd[0]) && cwd[1] == COLON
}

/// Where collapsing may not climb above for a name joined to the current directory.
fn relative_mark(cwd: &[u16]) -> usize {
    if cwd.get(1) == Some(&COLON) {
        3
    } else {
        skip_unc_prefix(cwd)
    }
}

/// Skip `\\server\share\` (Wine's `skip_unc_prefix`).
fn skip_unc_prefix(path: &[u16]) -> usize {
    let mut index = 2.min(path.len());
    for _ in 0..2 {
        while index < path.len() && !is_separator(path[index]) {
            index += 1;
        }
        while index < path.len() && is_separator(path[index]) {
            index += 1;
        }
    }
    index
}

/// Wine's `collapse_path`: normalize separators, then drop `.`/`..` components, a trailing dot
/// on each directory name, and trailing dots and spaces, never climbing above `mark`.
fn collapse_path(path: &mut Vec<u16>, mark: usize) {
    for unit in path.iter_mut() {
        if *unit == b'/' as u16 {
            *unit = BACKSLASH;
        }
    }
    let keep = mark.max(1).min(path.len());
    let mut collapsed = path[..keep].to_vec();
    for &unit in &path[keep..] {
        if unit != BACKSLASH || collapsed.last() != Some(&BACKSLASH) {
            collapsed.push(unit);
        }
    }
    *path = collapsed;

    let at = |path: &Vec<u16>, index: usize| path.get(index).copied().unwrap_or(0);
    let mut p = mark.min(path.len());
    while p < path.len() {
        if path[p] == DOT {
            match at(path, p + 1) {
                BACKSLASH => {
                    path.drain(p..p + 2);
                    continue;
                }
                0 => {
                    if p > mark {
                        p -= 1;
                    }
                    path.truncate(p);
                    continue;
                }
                DOT if at(path, p + 2) == BACKSLASH => {
                    let next = p + 3;
                    p = parent_component(path, p, mark);
                    path.drain(p..next);
                    continue;
                }
                DOT if at(path, p + 2) == 0 => {
                    p = parent_component(path, p, mark);
                    if p > mark {
                        p -= 1;
                    }
                    path.truncate(p);
                    continue;
                }
                _ => {}
            }
        }
        while p < path.len() && path[p] != BACKSLASH {
            p += 1;
        }
        if p < path.len() {
            if p > mark && path[p - 1] == DOT {
                path.remove(p - 1);
            } else {
                p += 1;
            }
        }
    }
    while p > mark && matches!(path[p - 1], SPACE | DOT) {
        p -= 1;
    }
    path.truncate(p);
}

/// Start of the component before the one at `p`, not above `mark`.
fn parent_component(path: &[u16], mut p: usize, mark: usize) -> usize {
    if p > mark {
        p -= 1;
        while p > mark && path[p - 1] != BACKSLASH {
            p -= 1;
        }
    }
    p
}

fn file_part_offset(full: &[u16]) -> Option<usize> {
    let separator = full.iter().rposition(|&unit| unit == b'\\' as u16)?;
    (separator >= 2 && separator + 1 < full.len()).then_some(separator + 1)
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;
    use std::string::String;

    fn units(text: &str) -> Vec<u16> {
        text.encode_utf16().collect()
    }

    fn resolve(name: &str, cwd: &str) -> Option<(String, Option<String>)> {
        let full = full_path_name(&units(name), &units(cwd), |drive| {
            (drive == b'd' as u16 || drive == b'D' as u16).then(|| units("D:\\work"))
        })?;
        let file = full
            .file_part
            .map(|offset| String::from_utf16_lossy(&full.path[offset..]));
        Some((String::from_utf16_lossy(&full.path), file))
    }

    /// Wine `ntdll/tests/path.c` `test_RtlGetFullPathName_U`, with the current directory
    /// `C:\windows\`. Where Windows versions differ the test's newer result is used.
    #[test]
    fn full_path_matches_the_windows_table() {
        let table: &[(&str, &str, Option<&str>)] = &[
            ("c:/test", "c:\\test", Some("test")),
            ("c:/test/", "c:\\test\\", None),
            ("c:/test     ", "c:\\test", Some("test")),
            ("c:/test.", "c:\\test", Some("test")),
            ("c:/test  ....   ..   ", "c:\\test", Some("test")),
            ("c:/test/  ....   ..   ", "c:\\test\\", None),
            ("c:/test/..", "c:\\", None),
            ("c:/test/.. ", "c:\\test\\", None),
            ("c:/TEST", "c:\\TEST", Some("TEST")),
            ("c:/test/file", "c:\\test\\file", Some("file")),
            ("c:/test./file", "c:\\test\\file", Some("file")),
            ("c:/test.. /file", "c:\\test.. \\file", Some("file")),
            ("c:/test/././file", "c:\\test\\file", Some("file")),
            ("c:/test\\.\\.\\file", "c:\\test\\file", Some("file")),
            ("c:/test/\\.\\.\\file", "c:\\test\\file", Some("file")),
            ("c:/test\\\\.\\.\\file", "c:\\test\\file", Some("file")),
            (
                "c:/test\\test1\\..\\.\\file",
                "c:\\test\\file",
                Some("file"),
            ),
            ("c:///test\\.\\.\\file//", "c:\\test\\file\\", None),
            ("c:///test\\..\\file\\..\\//", "c:\\", None),
            ("c:/test../file", "c:\\test.\\file", Some("file")),
            ("c:\\test", "c:\\test", Some("test")),
            ("c:\\test\\*.", "c:\\test\\*", Some("*")),
            ("c:\\test\\a*b.*", "c:\\test\\a*b.*", Some("a*b.*")),
            ("c:\\test\\a*b*.", "c:\\test\\a*b*", Some("a*b*")),
            ("C:\\test", "C:\\test", Some("test")),
            ("c:/", "c:\\", None),
            ("c:.", "C:\\windows", Some("windows")),
            ("c:foo", "C:\\windows\\foo", Some("foo")),
            ("c:foo/bar", "C:\\windows\\foo\\bar", Some("bar")),
            ("c:./foo", "C:\\windows\\foo", Some("foo")),
            ("\\foo", "C:\\foo", Some("foo")),
            ("foo", "C:\\windows\\foo", Some("foo")),
            (".", "C:\\windows", Some("windows")),
            ("..", "C:\\", None),
            ("...", "C:\\windows\\", None),
            ("./foo", "C:\\windows\\foo", Some("foo")),
            ("foo/..", "C:\\windows", Some("windows")),
            ("\\windows\\nul", "\\\\.\\nul", None),
            ("C:\\nonexistent\\nul", "\\\\.\\nul", None),
            ("C:\\con\\con", "\\\\.\\con", None),
            ("C:NUL.", "\\\\.\\NUL", None),
            ("C:NUL", "\\\\.\\NUL", None),
            ("AUX", "\\\\.\\AUX", None),
            ("COM1", "\\\\.\\COM1", None),
            ("?<>*\"|:", "C:\\windows\\?<>*\"|:", Some("?<>*\"|:")),
            ("\\\\foo", "\\\\foo", None),
            ("//foo", "\\\\foo", None),
            ("\\/foo", "\\\\foo", None),
            ("//", "\\\\", None),
            ("//foo/", "\\\\foo\\", None),
            ("//.", "\\\\.\\", None),
            ("//./", "\\\\.\\", None),
            ("//.//", "\\\\.\\", None),
            ("//./foo", "\\\\.\\foo", Some("foo")),
            ("//./foo/", "\\\\.\\foo\\", None),
            ("//./foo/bar", "\\\\.\\foo\\bar", Some("bar")),
            ("//./foo/.", "\\\\.\\foo", Some("foo")),
            ("//./foo/..", "\\\\.\\", None),
            ("//?/", "\\\\?\\", None),
            ("//?//", "\\\\?\\", None),
            ("//?/foo", "\\\\?\\foo", Some("foo")),
            ("//?/foo/", "\\\\?\\foo\\", None),
            ("//?/foo/bar", "\\\\?\\foo\\bar", Some("bar")),
            ("//?/foo/.", "\\\\?\\foo", Some("foo")),
            ("//?/foo/..", "\\\\?\\", None),
            ("CONIN$", "C:\\windows\\CONIN$", Some("CONIN$")),
            ("\\??\\foo", "C:\\??\\foo", Some("foo")),
        ];
        let mut mismatches = Vec::new();
        for &(name, full, file) in table {
            let got = resolve(name, "C:\\windows\\");
            let expected = Some((String::from(full), file.map(String::from)));
            if got != expected {
                mismatches.push((name, got, expected));
            }
        }
        assert_eq!(mismatches, []);
    }

    /// ReactOS `RtlGetFullPathName_Ustr` apitest (run against Windows): a bare drive names that
    /// drive's directory as `GetCurrentDirectory` spells it, without a trailing separator.
    #[test]
    fn a_bare_drive_names_its_directory_without_trailing_separator() {
        assert_eq!(resolve("C:", "C:\\windows\\").unwrap().0, "C:\\windows");
        assert_eq!(resolve("d:", "C:\\windows\\").unwrap().0, "D:\\work");
        assert_eq!(resolve("e:", "C:\\windows\\").unwrap().0, "e:\\");
        assert_eq!(resolve("C:", "C:\\").unwrap().0, "C:\\");
    }

    #[test]
    fn empty_or_blank_names_have_no_full_path() {
        assert_eq!(resolve("", "C:\\windows\\"), None);
        assert_eq!(resolve("   ", "C:\\windows\\"), None);
    }

    /// Wine's drive-relative rule: another drive uses its `=X:` directory, else its root.
    #[test]
    fn drive_relative_names_on_another_drive_use_that_drive_directory() {
        assert_eq!(
            resolve("d:foo", "C:\\windows\\"),
            Some((String::from("D:\\work\\foo"), Some(String::from("foo"))))
        );
        assert_eq!(
            resolve("e:foo", "C:\\windows\\"),
            Some((String::from("e:\\foo"), Some(String::from("foo"))))
        );
    }

    /// Callers that keep the current directory without its trailing separator still resolve
    /// relative names under it.
    #[test]
    fn a_current_directory_without_trailing_separator_is_still_a_directory() {
        assert_eq!(
            resolve("services.exe", "C:\\Windows"),
            Some((
                String::from("C:\\Windows\\services.exe"),
                Some(String::from("services.exe"))
            ))
        );
        assert_eq!(
            resolve("..", "\\\\server\\share\\dir").unwrap().0,
            "\\\\server\\share\\"
        );
    }

    #[test]
    fn unc_and_local_device_prefixes_bound_collapsing() {
        let full = |name: &str| resolve(name, "C:\\").unwrap().0;
        assert_eq!(full("\\\\server\\share\\a\\..\\b"), "\\\\server\\share\\b");
        assert_eq!(
            full("\\\\.\\pipe\\.\\rpc\\..\\lsarpc"),
            "\\\\.\\pipe\\lsarpc"
        );
        assert_eq!(full("\\\\?\\C:\\a\\..\\b"), "\\\\?\\C:\\b");
        assert_eq!(full("\\\\server\\share\\..\\..\\x"), "\\\\server\\share\\x");
    }
}
