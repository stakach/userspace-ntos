//! DLL search: the process DLL-directory state behind `LdrSetDllDirectory`, `LdrAddDllDirectory`,
//! `LdrRemoveDllDirectory`, `LdrSetDefaultDllDirectories` and `LdrGetDllPath`, and the
//! [`SearchPlan`] the loader opens relative DLL names through.
//!
//! The search-path strings follow Wine's ntdll `LdrGetDllPath`/`get_dll_load_path_search_flags`,
//! whose results Wine's `kernel32/tests/{path,module}.c` pin on Windows. A plan turns such a
//! `;`-separated string into NT directory prefixes; the system directories keep the exact
//! `\SystemRoot` object names the loader has always opened, so a system DLL resolves to the same
//! file whichever spelling of its directory a caller's path used.

use alloc::{sync::Arc, vec::Vec};

use crate::rtl::full_path::full_path_name;
use crate::rtl::path::{determine_dos_path_name_type, dos_path_name_to_nt_path_name, DosPathType};
use crate::rtl::search_path::{image_directory_end, search_path, CurrentDirectoryEntry};

pub const LOAD_WITH_ALTERED_SEARCH_PATH: u32 = 0x0000_0008;
pub const LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR: u32 = 0x0000_0100;
pub const LOAD_LIBRARY_SEARCH_APPLICATION_DIR: u32 = 0x0000_0200;
pub const LOAD_LIBRARY_SEARCH_USER_DIRS: u32 = 0x0000_0400;
pub const LOAD_LIBRARY_SEARCH_SYSTEM32: u32 = 0x0000_0800;
pub const LOAD_LIBRARY_SEARCH_DEFAULT_DIRS: u32 = 0x0000_1000;

/// Every `LOAD_LIBRARY_SEARCH_*` flag.
pub const SEARCH_FLAGS: u32 = LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR
    | LOAD_LIBRARY_SEARCH_APPLICATION_DIR
    | LOAD_LIBRARY_SEARCH_USER_DIRS
    | LOAD_LIBRARY_SEARCH_SYSTEM32
    | LOAD_LIBRARY_SEARCH_DEFAULT_DIRS;

pub const STATUS_INVALID_PARAMETER: u32 = 0xc000_000d;
pub const STATUS_OBJECT_NAME_INVALID: u32 = 0xc000_0033;

/// The live process inputs a search path is built from.
#[derive(Clone, Copy, Debug)]
pub struct ProcessSearchContext<'a> {
    /// `ProcessParameters->ImagePathName`.
    pub image_path: &'a [u16],
    /// `CurrentDirectory.DosPath`.
    pub current_directory: &'a [u16],
    /// The Windows directory (`NtSystemRoot`).
    pub system_root: &'a [u16],
    /// The value of `PATH`.
    pub path_variable: &'a [u16],
}

struct UserDirectory {
    cookie: u64,
    /// The directory's full DOS path.
    directory: Vec<u16>,
}

/// The process DLL-directory state. The loader owns it under the loader lock.
pub struct DllSearchState {
    dll_directory: Vec<u16>,
    /// Newest first, as `LdrAddDllDirectory` inserts at the head.
    user_directories: Vec<UserDirectory>,
    default_flags: u32,
    issued_cookies: u64,
}

impl DllSearchState {
    pub const fn new() -> Self {
        Self {
            dll_directory: Vec::new(),
            user_directories: Vec::new(),
            default_flags: 0,
            issued_cookies: 0,
        }
    }

    /// `LdrSetDllDirectory`: `None` clears the directory.
    pub fn set_dll_directory(&mut self, directory: Option<&[u16]>) {
        self.dll_directory = directory.map_or_else(Vec::new, <[u16]>::to_vec);
    }

    /// The `LdrSetDllDirectory` directory, empty when none is set.
    pub fn dll_directory(&self) -> &[u16] {
        &self.dll_directory
    }

    /// `LdrAddDllDirectory`: an absolute directory (or file) that `query_attributes` proves
    /// present by its NT path. Returns the cookie that removes it.
    pub fn add_directory(
        &mut self,
        directory: &[u16],
        current_directory: &[u16],
        query_attributes: impl FnOnce(&[u16]) -> u32,
    ) -> Result<u64, u32> {
        if !matches!(
            determine_dos_path_name_type(directory),
            DosPathType::Rooted
                | DosPathType::DriveAbsolute
                | DosPathType::UncAbsolute
                | DosPathType::LocalDevice
        ) {
            return Err(STATUS_INVALID_PARAMETER);
        }
        let full = full_path_name(directory, current_directory, |_| None)
            .ok_or(STATUS_OBJECT_NAME_INVALID)?
            .path;
        let nt = dos_path_name_to_nt_path_name(&full).ok_or(STATUS_OBJECT_NAME_INVALID)?;
        let status = query_attributes(&nt);
        if status != 0 {
            return Err(status);
        }
        self.issued_cookies += 1;
        let cookie = opaque_cookie(self.issued_cookies);
        self.user_directories.insert(
            0,
            UserDirectory {
                cookie,
                directory: full,
            },
        );
        Ok(cookie)
    }

    /// `LdrRemoveDllDirectory`: only a live cookie this state issued removes anything.
    pub fn remove_directory(&mut self, cookie: u64) -> u32 {
        match self
            .user_directories
            .iter()
            .position(|entry| cookie != 0 && entry.cookie == cookie)
        {
            Some(index) => {
                self.user_directories.remove(index);
                0
            }
            None => STATUS_INVALID_PARAMETER,
        }
    }

    /// `LdrSetDefaultDllDirectories`.
    pub fn set_default_flags(&mut self, flags: u32) -> u32 {
        const DEFAULT_DIRECTORY_FLAGS: u32 = LOAD_LIBRARY_SEARCH_APPLICATION_DIR
            | LOAD_LIBRARY_SEARCH_USER_DIRS
            | LOAD_LIBRARY_SEARCH_SYSTEM32
            | LOAD_LIBRARY_SEARCH_DEFAULT_DIRS;
        if flags == 0 || flags & !DEFAULT_DIRECTORY_FLAGS != 0 {
            return STATUS_INVALID_PARAMETER;
        }
        self.default_flags = flags;
        0
    }

    /// `LdrGetDllPath(module, flags)`: the `;`-separated search path for a load.
    pub fn dll_path(
        &self,
        module: Option<&[u16]>,
        flags: u32,
        context: &ProcessSearchContext<'_>,
    ) -> Result<Vec<u16>, u32> {
        let mut flags = flags;
        if flags & LOAD_WITH_ALTERED_SEARCH_PATH != 0 {
            if flags & SEARCH_FLAGS != 0 {
                return Err(STATUS_INVALID_PARAMETER);
            }
            if self.default_flags != 0 {
                flags |= self.default_flags | LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR;
            }
        } else if flags & SEARCH_FLAGS == 0 {
            flags |= self.default_flags;
        }
        if flags & SEARCH_FLAGS != 0 {
            return self.search_flags_path(module, flags, context);
        }
        let application = application_image_path(context);
        let module = match module {
            Some(module)
                if flags & LOAD_WITH_ALTERED_SEARCH_PATH != 0 && module.contains(&BACKSLASH) =>
            {
                module
            }
            _ => &application,
        };
        // Safe DLL search mode, the Windows default, searches the current directory after the
        // system directories; a `LdrSetDllDirectory` directory replaces it.
        let current = if self.dll_directory.is_empty() {
            CurrentDirectoryEntry::AfterSystem
        } else {
            CurrentDirectoryEntry::Explicit(&self.dll_directory)
        };
        Ok(search_path(
            module,
            current,
            context.system_root,
            context.path_variable,
        ))
    }

    /// Wine's `get_dll_load_path_search_flags`.
    fn search_flags_path(
        &self,
        module: Option<&[u16]>,
        mut flags: u32,
        context: &ProcessSearchContext<'_>,
    ) -> Result<Vec<u16>, u32> {
        if flags & LOAD_LIBRARY_SEARCH_DEFAULT_DIRS != 0 {
            flags |= LOAD_LIBRARY_SEARCH_APPLICATION_DIR
                | LOAD_LIBRARY_SEARCH_USER_DIRS
                | LOAD_LIBRARY_SEARCH_SYSTEM32;
        }
        let mut entries: Vec<&[u16]> = Vec::new();
        if flags & LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR != 0 {
            let module = module.unwrap_or_default();
            if !matches!(
                determine_dos_path_name_type(module),
                DosPathType::DriveAbsolute
                    | DosPathType::Rooted
                    | DosPathType::LocalDevice
                    | DosPathType::UncAbsolute
            ) {
                return Err(STATUS_INVALID_PARAMETER);
            }
            entries.push(&module[..image_directory_end(module)]);
        }
        let application = application_image_path(context);
        if flags & LOAD_LIBRARY_SEARCH_APPLICATION_DIR != 0 {
            entries.push(&application[..image_directory_end(&application)]);
        }
        if flags & LOAD_LIBRARY_SEARCH_USER_DIRS != 0 {
            entries.extend(
                self.user_directories
                    .iter()
                    .map(|entry| &entry.directory[..]),
            );
            entries.push(&self.dll_directory);
        }
        let system32 = system_directory(context.system_root, b"\\system32");
        if flags & LOAD_LIBRARY_SEARCH_SYSTEM32 != 0 {
            entries.push(&system32);
        }
        let mut path = Vec::new();
        for entry in entries.into_iter().filter(|entry| !entry.is_empty()) {
            if !path.is_empty() {
                path.push(SEPARATOR);
            }
            path.extend_from_slice(entry);
        }
        Ok(path)
    }
}

/// The object name the loader opens System32 images under.
const SYSTEM32_NT: &[u8] = b"\\SystemRoot\\System32\\";
const BACKSLASH: u16 = b'\\' as u16;
const SEPARATOR: u16 = b';' as u16;

/// The process image as a DOS path. Boot images carry NT names: `\??\X:\...` is the DOS path it
/// links to, and `\SystemRoot\...` is under the Windows directory.
fn application_image_path(context: &ProcessSearchContext<'_>) -> Vec<u16> {
    let image = context.image_path;
    let strip = |prefix: &[u8]| {
        (image.len() >= prefix.len()
            && eq_ignore_ascii_case(
                &image[..prefix.len()],
                &prefix
                    .iter()
                    .map(|&byte| u16::from(byte))
                    .collect::<Vec<u16>>(),
            ))
        .then(|| &image[prefix.len()..])
    };
    if let Some(rest) = strip(b"\\??\\") {
        return rest.to_vec();
    }
    if let Some(rest) = strip(b"\\SystemRoot\\") {
        let mut path = system_directory(context.system_root, b"\\");
        path.extend_from_slice(rest);
        return path;
    }
    image.to_vec()
}

/// A cookie is the issue count mixed by an odd constant: a bijection on `u64`, so every cookie
/// is distinct and nonzero for the life of the process, and it is not a small slot index a
/// caller could guess or reuse.
fn opaque_cookie(issued: u64) -> u64 {
    issued.wrapping_mul(0x9e37_79b9_7f4a_7c15)
}

fn system_directory(system_root: &[u16], leaf: &[u8]) -> Vec<u16> {
    let mut root = system_root;
    while let Some((&last, rest)) = root.split_last() {
        if last != BACKSLASH && last != b'/' as u16 {
            break;
        }
        root = rest;
    }
    let mut directory = root.to_vec();
    directory.extend(leaf.iter().map(|&byte| u16::from(byte)));
    directory
}

fn eq_ignore_ascii_case(left: &[u16], right: &[u16]) -> bool {
    let fold = |unit: u16| u8::try_from(unit).map_or(unit, |byte| byte.to_ascii_lowercase().into());
    left.len() == right.len() && left.iter().zip(right).all(|(&l, &r)| fold(l) == fold(r))
}

impl Default for DllSearchState {
    fn default() -> Self {
        Self::new()
    }
}

/// One directory a relative DLL name is tried in.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SearchDirectory {
    /// NT object-name prefix, with a trailing separator.
    nt: Vec<u16>,
    /// Full DOS path with a trailing separator; empty for a system directory, whose images keep
    /// their `\SystemRoot` identity.
    dos: Vec<u16>,
}

impl SearchDirectory {
    pub fn nt_prefix(&self) -> &[u16] {
        &self.nt
    }

    /// The DOS directory of an image found here, or `None` for a system directory.
    pub fn dos_prefix(&self) -> Option<&[u16]> {
        (!self.dos.is_empty()).then_some(&self.dos[..])
    }
}

/// The ordered directories a load searches. Nested loads can retain the same immutable plan.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SearchPlan {
    directories: Arc<[SearchDirectory]>,
}

impl SearchPlan {
    /// Parse a `;`-separated DLL search path. Entries resolve against `current_directory`; the
    /// System32, System and Windows directories of `system_root` become their `\SystemRoot`
    /// names; a directory listed twice is searched once.
    pub fn from_dll_path(path: &[u16], current_directory: &[u16], system_root: &[u16]) -> Self {
        let system: [(Vec<u16>, &[u8]); 3] = [
            (system_directory(system_root, b"\\system32"), SYSTEM32_NT),
            (
                system_directory(system_root, b"\\system"),
                b"\\SystemRoot\\System\\",
            ),
            (system_directory(system_root, b""), b"\\SystemRoot\\"),
        ];
        let mut directories: Vec<SearchDirectory> = Vec::new();
        for entry in path
            .split(|&unit| unit == SEPARATOR)
            .filter(|entry| !entry.is_empty())
        {
            let Some(full) = full_path_name(entry, current_directory, |_| None) else {
                continue;
            };
            let mut dos = full.path;
            while dos.len() > 3 && dos.last() == Some(&BACKSLASH) {
                dos.pop();
            }
            let directory = match system.iter().find(|(directory, _)| {
                !system_root.is_empty() && eq_ignore_ascii_case(&dos, directory)
            }) {
                Some((_, nt)) => SearchDirectory {
                    nt: nt.iter().map(|&byte| u16::from(byte)).collect(),
                    dos: Vec::new(),
                },
                None => {
                    let Some(mut nt) = dos_path_name_to_nt_path_name(&dos) else {
                        continue;
                    };
                    if dos.last() != Some(&BACKSLASH) {
                        dos.push(BACKSLASH);
                    }
                    if nt.last() != Some(&BACKSLASH) {
                        nt.push(BACKSLASH);
                    }
                    SearchDirectory { nt, dos }
                }
            };
            if !directories
                .iter()
                .any(|known| eq_ignore_ascii_case(&known.nt, &directory.nt))
            {
                directories.push(directory);
            }
        }
        Self {
            directories: directories.into(),
        }
    }

    /// System32 alone: where a name redirected to a System32 image (an API-set host or a
    /// side-by-side System32 redirection) is opened, whatever the load's search path.
    pub fn system32() -> Self {
        Self {
            directories: Arc::from([SearchDirectory {
                nt: SYSTEM32_NT.iter().map(|&byte| u16::from(byte)).collect(),
                dos: Vec::new(),
            }]),
        }
    }

    pub fn directories(&self) -> &[SearchDirectory] {
        &self.directories
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;
    use crate::loader::dll_open_name::{search, OpenOutcome};
    use std::collections::BTreeSet;
    use std::string::String;

    fn units(text: &str) -> Vec<u16> {
        text.encode_utf16().collect()
    }

    fn text(units: &[u16]) -> String {
        String::from_utf16_lossy(units)
    }

    struct Process {
        image: Vec<u16>,
        cwd: Vec<u16>,
        root: Vec<u16>,
        path: Vec<u16>,
    }

    impl Process {
        fn new(image: &str) -> Self {
            Self {
                image: units(image),
                cwd: units("C:\\Windows\\system32\\"),
                root: units("C:\\Windows"),
                path: units("C:\\Windows\\system32;C:\\Windows;C:\\Windows\\System32\\Wbem"),
            }
        }

        fn context(&self) -> ProcessSearchContext<'_> {
            ProcessSearchContext {
                image_path: &self.image,
                current_directory: &self.cwd,
                system_root: &self.root,
                path_variable: &self.path,
            }
        }

        fn plan(&self, dll_path: &[u16]) -> SearchPlan {
            SearchPlan::from_dll_path(dll_path, &self.cwd, &self.root)
        }
    }

    /// Resolve `name` through `plan` over a file system holding `files` (NT names, any case).
    fn resolve(name: &str, plan: &SearchPlan, files: &BTreeSet<String>) -> Option<String> {
        search(name.as_bytes(), plan, |nt_path| {
            if files.contains(&text(nt_path).to_ascii_lowercase()) {
                OpenOutcome::Opened(text(nt_path))
            } else {
                OpenOutcome::Absent
            }
        })
        .map(|found| found.opened)
    }

    fn files(names: &[&str]) -> BTreeSet<String> {
        names.iter().map(|name| name.to_ascii_lowercase()).collect()
    }

    /// The directories the loader searched before it took a search plan.
    fn system_only(process: &Process) -> SearchPlan {
        process.plan(&units(
            "C:\\Windows\\system32;C:\\Windows\\system;C:\\Windows",
        ))
    }

    #[test]
    fn an_explicit_dll_path_finds_a_dll_outside_the_system_directories() {
        let process = Process::new("C:\\apps\\tool.exe");
        let disk = files(&[
            "\\??\\C:\\plugins\\codec.dll",
            "\\SystemRoot\\System32\\user32.dll",
        ]);
        let plan = process.plan(&units("C:\\plugins;C:\\Windows\\system32"));
        assert_eq!(
            resolve("codec.dll", &plan, &disk).as_deref(),
            Some("\\??\\C:\\plugins\\codec.dll")
        );
        assert_eq!(resolve("codec.dll", &system_only(&process), &disk), None);
        let found = search(b"codec.dll", &plan, |_| OpenOutcome::Opened(())).unwrap();
        assert_eq!(
            found.dos_path.map(|path| text(&path)).as_deref(),
            Some("C:\\plugins\\codec.dll")
        );
    }

    #[test]
    fn a_retained_search_plan_shares_its_directories_and_keeps_its_own_order() {
        let process = Process::new("C:\\apps\\tool.exe");
        let disk = files(&[
            "\\??\\C:\\plugins\\codec.dll",
            "\\??\\C:\\nested\\codec.dll",
        ]);
        let enclosing = process.plan(&units("C:\\plugins;C:\\Windows\\system32"));
        let retained = enclosing.clone();
        let nested = process.plan(&units("C:\\nested;C:\\plugins"));
        assert_eq!(
            resolve("codec.dll", &nested, &disk).as_deref(),
            Some("\\??\\C:\\nested\\codec.dll")
        );
        assert!(
            core::ptr::eq(enclosing.directories(), retained.directories()),
            "cloning the immutable load plan must share its directory storage"
        );
        let first = &enclosing.directories()[0];
        let retained_first = &retained.directories()[0];
        assert!(core::ptr::eq(first.nt_prefix(), retained_first.nt_prefix()));
        assert!(core::ptr::eq(
            first.dos_prefix().unwrap(),
            retained_first.dos_prefix().unwrap()
        ));
        drop(enclosing);
        assert_eq!(
            resolve("codec.dll", &retained, &disk).as_deref(),
            Some("\\??\\C:\\plugins\\codec.dll")
        );
        assert_eq!(retained.directories().len(), 2);
        assert!(retained.directories()[1].dos_prefix().is_none());
    }

    #[test]
    fn system_directories_keep_their_systemroot_names_in_any_spelling() {
        let process = Process::new("C:\\apps\\tool.exe");
        let plan = process.plan(&units(
            "c:/windows/SYSTEM32/;C:\\Windows\\System;c:\\windows\\;C:\\Windows\\system32",
        ));
        let prefixes: Vec<String> = plan
            .directories()
            .iter()
            .map(|d| text(d.nt_prefix()))
            .collect();
        assert_eq!(
            prefixes,
            [
                "\\SystemRoot\\System32\\",
                "\\SystemRoot\\System\\",
                "\\SystemRoot\\"
            ]
        );
        assert!(plan.directories().iter().all(|d| d.dos_prefix().is_none()));
    }

    /// Boot pin: under the default order (image directory first) and under the path the ReactOS
    /// kernel32 `LoadLibrary` passes, every representative system DLL resolves to the same
    /// `\SystemRoot` file the loader opened before it took a search plan, for an image in
    /// System32 (winlogon) and one in the Windows directory (explorer), whose directory holds
    /// only non-system DLLs in the LiberNT image.
    #[test]
    fn system_dlls_resolve_to_the_same_systemroot_file_under_the_default_order() {
        let pinned = [
            ("kernel32", "\\SystemRoot\\System32\\kernel32.dll"),
            ("user32.dll", "\\SystemRoot\\System32\\user32.dll"),
            ("GDI32.dll", "\\SystemRoot\\System32\\gdi32.dll"),
            ("ws2_32", "\\SystemRoot\\System32\\ws2_32.dll"),
            ("setupapi.dll", "\\SystemRoot\\System32\\setupapi.dll"),
            ("winspool.drv", "\\SystemRoot\\System32\\winspool.drv"),
            (
                "system32\\nfs41_np.dll",
                "\\SystemRoot\\system32\\nfs41_np.dll",
            ),
            ("rshell.dll", "\\SystemRoot\\rshell.dll"),
        ];
        let mut disk: Vec<&str> = pinned.iter().map(|(_, path)| *path).collect();
        disk.extend(["\\SystemRoot\\twain_32.dll", "\\SystemRoot\\explorer.exe"]);
        let disk = files(&disk);
        for image in [
            "C:\\Windows\\system32\\winlogon.exe",
            "C:\\Windows\\explorer.exe",
            "\\SystemRoot\\System32\\winlogon.exe",
            "\\SystemRoot\\explorer.exe",
        ] {
            let process = Process::new(image);
            let default_path = DllSearchState::new()
                .dll_path(None, 0, &process.context())
                .unwrap();
            let kernel32_path = units(&std::format!(
                "{};C:\\Windows\\system32;C:\\Windows\\system;C:\\Windows;.;{}",
                image.rsplit_once('\\').unwrap().0,
                text(&process.path)
            ));
            for dll_path in [default_path, kernel32_path] {
                let plan = process.plan(&dll_path);
                for (name, file) in pinned {
                    let resolved = resolve(name, &plan, &disk);
                    let before = resolve(name, &system_only(&process), &disk);
                    assert_eq!(
                        resolved.as_deref().map(str::to_ascii_lowercase),
                        Some(file.to_ascii_lowercase()),
                        "{image} {name}"
                    );
                    assert_eq!(resolved, before, "{image} {name}");
                }
            }
        }
    }

    /// Boot images carry NT image paths (`\\SystemRoot\\System32\\smss.exe`); their application
    /// directory is the DOS directory that NT name denotes.
    #[test]
    fn an_nt_image_path_names_its_dos_application_directory() {
        for (image, directory) in [
            ("\\SystemRoot\\System32\\smss.exe", "C:\\Windows\\System32"),
            ("\\SystemRoot\\explorer.exe", "C:\\Windows"),
            ("\\??\\D:\\apps\\tool.exe", "D:\\apps"),
            ("C:\\apps\\tool.exe", "C:\\apps"),
        ] {
            let process = Process::new(image);
            let path = DllSearchState::new()
                .dll_path(
                    None,
                    LOAD_LIBRARY_SEARCH_APPLICATION_DIR,
                    &process.context(),
                )
                .unwrap();
            assert_eq!(text(&path), directory, "{image}");
        }
        let smss = Process::new("\\SystemRoot\\System32\\smss.exe");
        let default_path = DllSearchState::new()
            .dll_path(None, 0, &smss.context())
            .unwrap();
        assert_eq!(
            text(smss.plan(&default_path).directories()[0].nt_prefix()),
            "\\SystemRoot\\System32\\"
        );
    }

    /// Wine `kernel32/tests/path.c` `test_LdrGetDllPath`.
    #[test]
    fn dll_path_matches_windows_orders_and_flags() {
        let process = Process::new("C:\\apps\\tool.exe");
        let context = process.context();
        let path = |state: &DllSearchState, module: Option<&str>, flags: u32| {
            let module = module.map(units);
            state
                .dll_path(module.as_deref(), flags, &context)
                .map(|path| text(&path))
        };
        let mut state = DllSearchState::new();
        let system = "C:\\Windows\\system32;C:\\Windows\\system;C:\\Windows";
        let path_variable = text(&process.path);
        assert_eq!(
            path(&state, None, 0).unwrap(),
            std::format!("C:\\apps;{system};.;{path_variable}")
        );
        state.set_dll_directory(Some(&units("C:\\dlls")));
        assert_eq!(
            path(&state, None, 0).unwrap(),
            std::format!("C:\\apps;C:\\dlls;{system};{path_variable}")
        );
        state.set_dll_directory(None);
        assert_eq!(
            path(&state, None, LOAD_LIBRARY_SEARCH_SYSTEM32).unwrap(),
            "C:\\Windows\\system32"
        );
        assert_eq!(
            path(&state, None, LOAD_LIBRARY_SEARCH_APPLICATION_DIR).unwrap(),
            "C:\\apps"
        );
        assert_eq!(
            path(&state, Some("foo"), LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR),
            Err(STATUS_INVALID_PARAMETER)
        );
        assert_eq!(
            path(
                &state,
                Some("\\\\?\\c:\\test.dll"),
                LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR
            )
            .unwrap(),
            "\\\\?\\c:"
        );
        assert_eq!(
            path(&state, Some("C:\\x\\foo"), LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR).unwrap(),
            "C:\\x"
        );
        let image_order = std::format!("C:\\apps;{system};.;{path_variable}");
        assert_eq!(
            path(&state, Some("foo"), LOAD_WITH_ALTERED_SEARCH_PATH).unwrap(),
            image_order
        );
        assert_eq!(
            path(&state, Some("temp/foo"), LOAD_WITH_ALTERED_SEARCH_PATH).unwrap(),
            image_order
        );
        assert_eq!(
            path(
                &state,
                Some(".\\foo\\foobar"),
                LOAD_WITH_ALTERED_SEARCH_PATH
            )
            .unwrap(),
            std::format!(".\\foo;{system};.;{path_variable}")
        );
        assert_eq!(
            path(&state, Some("c:\\temp\\foo"), LOAD_WITH_ALTERED_SEARCH_PATH).unwrap(),
            std::format!("c:\\temp;{system};.;{path_variable}")
        );
        assert_eq!(
            path(
                &state,
                Some("foo"),
                LOAD_WITH_ALTERED_SEARCH_PATH | LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR
            ),
            Err(STATUS_INVALID_PARAMETER)
        );
        let cookie = state
            .add_directory(&units("C:\\dlls"), &process.cwd, |_| 0)
            .unwrap();
        assert_eq!(
            path(&state, None, LOAD_LIBRARY_SEARCH_USER_DIRS).unwrap(),
            "C:\\dlls"
        );
        assert_eq!(state.remove_directory(cookie), 0);
        assert_eq!(state.set_default_flags(LOAD_LIBRARY_SEARCH_SYSTEM32), 0);
        assert_eq!(path(&state, None, 0).unwrap(), "C:\\Windows\\system32");
        assert_eq!(
            path(&state, Some("C:\\x\\foo"), LOAD_WITH_ALTERED_SEARCH_PATH).unwrap(),
            "C:\\x;C:\\Windows\\system32"
        );
    }

    #[test]
    fn default_directory_flags_combine_application_user_and_system32() {
        let process = Process::new("C:\\apps\\tool.exe");
        let mut state = DllSearchState::new();
        let first = state
            .add_directory(&units("D:\\one"), &process.cwd, |_| 0)
            .unwrap();
        state
            .add_directory(&units("D:\\two\\"), &process.cwd, |_| 0)
            .unwrap();
        state.set_dll_directory(Some(&units("D:\\set")));
        assert_eq!(
            text(
                &state
                    .dll_path(None, LOAD_LIBRARY_SEARCH_DEFAULT_DIRS, &process.context())
                    .unwrap()
            ),
            "C:\\apps;D:\\two\\;D:\\one;D:\\set;C:\\Windows\\system32"
        );
        assert_eq!(state.remove_directory(first), 0);
        assert_eq!(
            text(
                &state
                    .dll_path(None, LOAD_LIBRARY_SEARCH_USER_DIRS, &process.context())
                    .unwrap()
            ),
            "D:\\two\\;D:\\set"
        );
    }

    /// Wine `kernel32/tests/module.c` `test_AddDllDirectory`.
    #[test]
    fn add_dll_directory_requires_an_existing_absolute_path() {
        let cwd = units("C:\\Windows\\system32\\");
        let mut state = DllSearchState::new();
        let mut queried = Vec::new();
        let mut add = |state: &mut DllSearchState, dir: &str, status: u32| {
            state.add_directory(&units(dir), &cwd, |nt| {
                queried.push(text(nt));
                status
            })
        };
        let file = add(&mut state, "C:\\Temp\\tmp1.tmp", 0).unwrap();
        assert_eq!(state.remove_directory(file), 0);
        assert_eq!(
            add(&mut state, "C:\\Temp\\gone.tmp", 0xc000_0034),
            Err(0xc000_0034)
        );
        assert_eq!(add(&mut state, ".\\.", 0), Err(STATUS_INVALID_PARAMETER));
        assert_eq!(add(&mut state, "C:tmp", 0), Err(STATUS_INVALID_PARAMETER));
        let root = add(&mut state, "\\", 0).unwrap();
        assert_eq!(state.remove_directory(root), 0);
        let device = add(&mut state, "\\\\.\\C:\\", 0).unwrap();
        assert_eq!(state.remove_directory(device), 0);
        assert_eq!(
            queried,
            [
                "\\??\\C:\\Temp\\tmp1.tmp",
                "\\??\\C:\\Temp\\gone.tmp",
                "\\??\\C:\\",
                "\\??\\C:\\"
            ]
        );
    }

    #[test]
    fn cookies_are_opaque_unique_and_validated() {
        let cwd = units("C:\\");
        let mut state = DllSearchState::new();
        let first = state.add_directory(&units("C:\\a"), &cwd, |_| 0).unwrap();
        let second = state.add_directory(&units("C:\\b"), &cwd, |_| 0).unwrap();
        assert!(first != 0 && second != 0 && first != second);
        assert!(first > 0xffff && second > 0xffff, "not a small index");
        assert_eq!(state.remove_directory(first), 0);
        assert_eq!(
            state.remove_directory(first),
            STATUS_INVALID_PARAMETER,
            "double removal"
        );
        let third = state.add_directory(&units("C:\\c"), &cwd, |_| 0).unwrap();
        assert_ne!(third, first, "a removed cookie is never reissued");
        assert_eq!(
            state.remove_directory(first),
            STATUS_INVALID_PARAMETER,
            "stale cookie"
        );
        assert_eq!(state.remove_directory(0), STATUS_INVALID_PARAMETER);
        assert_eq!(
            state.remove_directory(second ^ 1),
            STATUS_INVALID_PARAMETER,
            "forged"
        );
        assert_eq!(state.remove_directory(second), 0);
        assert_eq!(state.remove_directory(third), 0);
    }

    /// Wine `kernel32/tests/module.c` `test_SetDefaultDllDirectories`.
    #[test]
    fn default_dll_directories_reject_invalid_flags() {
        let mut state = DllSearchState::new();
        for valid in [
            LOAD_LIBRARY_SEARCH_USER_DIRS,
            LOAD_LIBRARY_SEARCH_SYSTEM32,
            LOAD_LIBRARY_SEARCH_APPLICATION_DIR,
            LOAD_LIBRARY_SEARCH_DEFAULT_DIRS,
        ] {
            assert_eq!(state.set_default_flags(valid), 0, "{valid:#x}");
        }
        for invalid in [
            0,
            3,
            LOAD_LIBRARY_SEARCH_APPLICATION_DIR | 0x8000,
            LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR,
            LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_USER_DIRS,
        ] {
            assert_eq!(
                state.set_default_flags(invalid),
                STATUS_INVALID_PARAMETER,
                "{invalid:#x}"
            );
        }
        assert_eq!(state.default_flags, LOAD_LIBRARY_SEARCH_DEFAULT_DIRS);
    }

    #[test]
    fn a_system32_redirection_opens_only_in_system32() {
        let disk = files(&[
            "\\??\\C:\\apps\\kernelbase.dll",
            "\\SystemRoot\\System32\\kernelbase.dll",
        ]);
        assert_eq!(
            resolve("kernelbase.dll", &SearchPlan::system32(), &disk).as_deref(),
            Some("\\SystemRoot\\System32\\kernelbase.dll")
        );
        assert_eq!(
            resolve(
                "rshell.dll",
                &SearchPlan::system32(),
                &files(&["\\SystemRoot\\rshell.dll"])
            ),
            None
        );
    }

    #[test]
    fn set_dll_directory_replaces_and_clears() {
        let mut state = DllSearchState::new();
        state.set_dll_directory(Some(&units("C:\\x")));
        assert_eq!(text(state.dll_directory()), "C:\\x");
        state.set_dll_directory(None);
        assert!(state.dll_directory().is_empty());
    }
}
