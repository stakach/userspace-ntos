//! Which image file a requested DLL name loads, and which loaded module already is that image.
//!
//! ReactOS `LdrpApplyFileNameRedirection` (`dll/ntdll/rtl/libsupp.c`) rewrites a requested name
//! before the loader looks for a loaded module or opens a file: an api-set contract becomes its
//! host DLL in System32, and otherwise an activation-context DLL redirection becomes the full
//! path of the side-by-side copy. As in `LdrpCheckForLoadedDll` (`dll/ntdll/ldr/ldrutils.c`), a
//! name without a path then means the first loaded module with that base name, and a name with a
//! path only the module loaded from that file. So two images with the same base name (System32
//! `comctl32.dll` and the WinSxS 6.0 copy) are different modules.

use alloc::vec::Vec;

use super::api_set::{resolve_api_set, ApiSetEntry, ApiSetHost};
use super::dll_search::{strip_ascii_prefix, system_directory};
use crate::rtl::full_path::full_path_name;
use crate::rtl::path::{determine_dos_path_name_type, DosPathType};

pub const STATUS_INVALID_PARAMETER: u32 = 0xc000_000d;
pub const STATUS_NAME_TOO_LONG: u32 = 0xc000_0106;
pub const STATUS_DLL_NOT_FOUND: u32 = 0xc000_0135;

const BACKSLASH: u16 = b'\\' as u16;
const DOT: u16 = b'.' as u16;
/// A counted string holds at most this many units, and the names made from one need a
/// terminator.
const MAX_UNITS: usize = u16::MAX as usize / 2 - 1;

/// A DLL name as the loader uses it: the caller's spelling with backslashes. It is a name
/// without a path, a path relative to the search directories, or a full DOS path.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LoadName {
    name: Vec<u16>,
    /// The caller ended the name with a dot: it has no extension and gets none.
    no_extension: bool,
    redirected: bool,
}

/// The file name of a path with backslashes.
pub fn file_name(path: &[u16]) -> &[u16] {
    let start = path
        .iter()
        .rposition(|&unit| unit == BACKSLASH)
        .map_or(0, |index| index + 1);
    &path[start..]
}

fn with_dll(name: &[u16]) -> Vec<u16> {
    let mut file = Vec::with_capacity(name.len() + 4);
    file.extend_from_slice(name);
    file.extend(b".dll".iter().map(|&byte| u16::from(byte)));
    file
}

/// Whether two names are the same under the case table `upcase`.
pub fn same_name(left: &[u16], right: &[u16], upcase: impl Fn(u16) -> u16) -> bool {
    left.len() == right.len()
        && left
            .iter()
            .zip(right)
            .all(|(&l, &r)| l == r || upcase(l) == upcase(r))
}

fn explicit_image_extension(name: &[u16]) -> bool {
    ["dll", "drv", "ocx", "exe", "cpl", "sys", "scr", "mui"]
        .iter()
        .any(|suffix| {
            let Some(dot) = name.iter().rposition(|&unit| unit == DOT) else {
                return false;
            };
            let extension = &name[dot + 1..];
            dot != 0
                && extension.len() == suffix.len()
                && extension
                    .iter()
                    .zip(suffix.bytes())
                    .all(|(&unit, byte)| unit < 0x80 && (unit as u8).eq_ignore_ascii_case(&byte))
        })
}

impl LoadName {
    /// The caller's spelling, from a counted string or an import descriptor.
    pub fn from_requested(units: impl IntoIterator<Item = u16>) -> Result<Self, u32> {
        let mut name: Vec<u16> = units
            .into_iter()
            .map(|unit| if unit == b'/' as u16 { BACKSLASH } else { unit })
            .collect();
        if name.len() > MAX_UNITS - 4 {
            return Err(STATUS_NAME_TOO_LONG);
        }
        let no_extension = name.last() == Some(&DOT);
        if no_extension {
            name.pop();
        }
        if file_name(&name).is_empty() {
            return Err(STATUS_INVALID_PARAMETER);
        }
        Ok(Self {
            name,
            no_extension,
            redirected: false,
        })
    }

    /// Make a name that does not depend on the search directories a full DOS path. An object
    /// name (`\??\C:\...`, `\SystemRoot\...`) becomes the path it stands for.
    pub fn resolve(&mut self, current_directory: &[u16], system_root: &[u16]) {
        let mut name = if let Some(rest) = strip_ascii_prefix(&self.name, b"\\SystemRoot\\") {
            let mut path = system_directory(system_root, b"\\");
            path.extend_from_slice(rest);
            path
        } else {
            self.name.clone()
        };
        for prefix in [&b"\\??\\"[..], b"\\\\?\\"] {
            if let Some(rest) = strip_ascii_prefix(&name, prefix) {
                if determine_dos_path_name_type(rest) == DosPathType::DriveAbsolute {
                    name = rest.to_vec();
                }
            }
        }
        if matches!(
            determine_dos_path_name_type(&name),
            DosPathType::Relative | DosPathType::Unknown
        ) {
            return;
        }
        if let Some(full) = full_path_name(&name, current_directory, |_| None) {
            self.name = full.path;
        }
    }

    /// The name was found in the search directories: it is the file `path`.
    pub fn is_file(&mut self, path: Vec<u16>) {
        self.no_extension = !file_name(&path).contains(&DOT);
        self.name = path;
    }

    /// The name or path, without the default extension.
    pub fn name(&self) -> &[u16] {
        &self.name
    }

    /// A name without any directory.
    pub fn is_file_name(&self) -> bool {
        !self.name.contains(&BACKSLASH) && !self.name.contains(&(b':' as u16))
    }

    /// A path that is not looked for in the search directories.
    pub fn is_absolute(&self) -> bool {
        self.name.first() == Some(&BACKSLASH) || self.name.get(1) == Some(&(b':' as u16))
    }

    /// Whether the activation context chose the file.
    pub fn is_redirected(&self) -> bool {
        self.redirected
    }

    /// The file names to try, in this order: the name with `.dll` if it has no extension, and a
    /// dotted module name such as `windows.storage` once more with `.dll`.
    pub fn files(&self) -> impl Iterator<Item = Vec<u16>> {
        let has_extension = file_name(&self.name).contains(&DOT);
        let first = if has_extension || self.no_extension {
            self.name.clone()
        } else {
            with_dll(&self.name)
        };
        let retry = self.is_file_name()
            && has_extension
            && !self.no_extension
            && !explicit_image_extension(&self.name);
        [Some(first), retry.then(|| with_dll(&self.name))]
            .into_iter()
            .flatten()
    }

    /// First step of `LdrpApplyFileNameRedirection`: a contract of `table` that is active for
    /// `versions` is replaced by its host DLL in System32. Returns whether the name was a
    /// resolved contract.
    pub fn apply_api_set(
        &mut self,
        table: &[ApiSetEntry],
        versions: u8,
        system_root: &[u16],
    ) -> Result<bool, u32> {
        if self.name.len() < 4 || self.name[3] != b'-' as u16 {
            return Ok(false);
        }
        let Some(contract) = self
            .name
            .iter()
            .map(|&unit| u8::try_from(unit).ok().map(|byte| byte.to_ascii_lowercase()))
            .collect::<Option<Vec<u8>>>()
        else {
            return Ok(false);
        };
        let host = match resolve_api_set(table, &contract, versions) {
            ApiSetHost::NotAContract => return Ok(false),
            // ReactOS composes `System32\` plus the empty host and fails to load it.
            ApiSetHost::Unhosted => return Err(STATUS_DLL_NOT_FOUND),
            ApiSetHost::Host(host) => host,
        };
        let mut path = system_directory(system_root, b"\\System32\\");
        path.extend(host.encode_utf16());
        *self = Self {
            name: path,
            no_extension: false,
            redirected: false,
        };
        Ok(true)
    }

    /// Second step: the activation context redirected the name to `path`, a full DOS path.
    pub fn apply_redirected_path(&mut self, path: &[u16]) -> Result<(), u32> {
        *self = Self {
            redirected: true,
            ..Self::from_requested(path.iter().copied())?
        };
        Ok(())
    }

    /// The first of `modules`, each with the path it was loaded from, that is the image this name
    /// refers to. A relative path refers to none until [`Self::is_file`] made it a full one.
    pub fn find_module<'a, T>(
        &self,
        modules: impl IntoIterator<Item = (&'a [u16], T)>,
        upcase: impl Fn(u16) -> u16,
    ) -> Option<T> {
        let whole_path = self.is_absolute();
        if !whole_path && !self.is_file_name() {
            return None;
        }
        let files: Vec<_> = self.files().collect();
        modules.into_iter().find_map(|(path, module)| {
            let loaded = if whole_path { path } else { file_name(path) };
            files
                .iter()
                .any(|file| same_name(file, loaded, &upcase))
                .then_some(module)
        })
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;

    use super::*;
    use crate::loader::api_set::{APISET_WIN10, RELEASE_ROWS};
    use crate::rtl::activation_dependency::{
        resolve_activation_dependencies, ActivationManifestCatalog, ActivationManifestSource,
        ActivationResolverLimits, AssemblyRequest,
    };
    use crate::rtl::activation_redirection::compose_redirected_path;
    use crate::rtl::activation_section::{
        build_dll_redirection_section_for_assemblies, build_window_class_redirection_section,
        decode_dll_redirection, find_dll_redirection, find_window_class_redirection,
        DllRedirectAssembly, WindowClassAssembly,
    };
    use crate::NtStatus;

    fn wide(value: &str) -> Vec<u16> {
        value.encode_utf16().collect()
    }

    fn requested(name: &str) -> LoadName {
        let mut name = LoadName::from_requested(name.encode_utf16()).unwrap();
        name.resolve(&wide("C:\\work\\"), &wide(SYSTEM_ROOT));
        name
    }

    fn upcase(unit: u16) -> u16 {
        char::from_u32(unit.into())
            .and_then(|letter| letter.to_uppercase().next())
            .map_or(unit, |letter| letter as u16)
    }

    fn is(name: &LoadName, path: &str) -> bool {
        name.find_module([(&wide(path)[..], ())], upcase).is_some()
    }

    fn files(name: &LoadName) -> Vec<alloc::string::String> {
        name.files()
            .map(|file| alloc::string::String::from_utf16(&file).unwrap())
            .collect()
    }

    /// The manifest embedded in the released `explorer.exe` (resource 1).
    const EXPLORER_MANIFEST: &[u8] = br#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
<assemblyIdentity
    version="1.0.0.0"
    processorArchitecture="*"
    name="ReactOS.Explorer"
    type="win32"
/>
<description>This is ReactOS Explorer</description>
<dependency>
    <dependentAssembly>
        <assemblyIdentity
            type="win32"
            name="Microsoft.Windows.Common-Controls"
            version="6.0.0.0"
            processorArchitecture="*"
            publicKeyToken="6595b64144ccf1df"
            language="*"
        />
    </dependentAssembly>
</dependency>
<application xmlns="urn:schemas-microsoft-com:asm.v3">
    <windowsSettings>
        <dpiAware xmlns="http://schemas.microsoft.com/SMI/2005/WindowsSettings">true</dpiAware>
        <dpiAwareness xmlns="http://schemas.microsoft.com/SMI/2016/WindowsSettings">system</dpiAwareness>
    </windowsSettings>
</application>
</assembly>
"#;
    /// `WinSxS\manifests\amd64_microsoft.windows.common-controls_..._6.0.2600.2982_none_deadbeef.manifest`.
    const COMMON_CONTROLS_600: &[u8] = include_bytes!(
        "../../../../references/reactos/dll/win32/comctl32/amd64_microsoft.windows.common-controls_6595b64144ccf1df_6.0.2600.2982_none_deadbeef.manifest"
    );
    const ASSEMBLY: &str =
        "amd64_microsoft.windows.common-controls_6595b64144ccf1df_6.0.2600.2982_none_deadbeef";
    const SYSTEM_ROOT: &str = "C:\\Windows";

    struct WinSxs;

    impl ActivationManifestCatalog for WinSxs {
        fn resolve(
            &mut self,
            request: &AssemblyRequest,
        ) -> Result<Option<ActivationManifestSource>, NtStatus> {
            let name = request.identity.name.as_deref().unwrap_or(&[]);
            Ok((name == wide("Microsoft.Windows.Common-Controls")).then(|| {
                ActivationManifestSource {
                    source: wide(&alloc::format!(
                        "{SYSTEM_ROOT}\\WinSxS\\manifests\\{ASSEMBLY}.manifest"
                    )),
                    manifest_path: wide(&alloc::format!(
                        "{SYSTEM_ROOT}\\WinSxS\\manifests\\{ASSEMBLY}.manifest"
                    )),
                    assembly_directory: wide(ASSEMBLY),
                    manifest: COMMON_CONTROLS_600.to_vec(),
                    shared: true,
                }
            }))
        }
    }

    /// Explorer's process activation context, as far as DLL and window-class redirection go:
    /// the path `comctl32.dll` is redirected to, and the module the class `Static` names.
    fn explorer_redirections() -> (Vec<u16>, Vec<u16>, Vec<u16>) {
        let resolved = resolve_activation_dependencies(
            ActivationManifestSource {
                source: wide("C:\\Windows\\explorer.exe"),
                manifest_path: wide("C:\\Windows\\explorer.exe"),
                assembly_directory: Vec::new(),
                manifest: EXPLORER_MANIFEST.to_vec(),
                shared: false,
            },
            Some(&wide("amd64")),
            ActivationResolverLimits::default(),
            &mut WinSxs,
        )
        .unwrap();
        assert_eq!(resolved.assemblies.len(), 2);

        let dll_assemblies: Vec<_> = resolved
            .assemblies
            .iter()
            .map(|assembly| DllRedirectAssembly {
                redirects: &assembly.details.root.dll_redirects,
            })
            .collect();
        let dll_section = build_dll_redirection_section_for_assemblies(&dll_assemblies).unwrap();
        let lookup = wide("comctl32.dll");
        let found = find_dll_redirection(&dll_section, &lookup).unwrap().unwrap();
        let assembly = &resolved.assemblies[found.assembly_roster_index as usize - 1];
        let path = compose_redirected_path(
            &decode_dll_redirection(&dll_section, found).unwrap(),
            &assembly.source.manifest_path,
            &assembly.source.assembly_directory,
            &wide(SYSTEM_ROOT),
            &lookup,
        )
        .unwrap();

        let class_assemblies: Vec<_> = resolved
            .assemblies
            .iter()
            .map(|assembly| WindowClassAssembly {
                version: assembly.details.root.assembly_identity.version,
                files: &assembly.details.root.dll_redirects,
                classes: &assembly.details.window_classes,
            })
            .collect();
        let class_section = build_window_class_redirection_section(&class_assemblies).unwrap();
        let class = find_window_class_redirection(&class_section, 2, &wide("Static"))
            .unwrap()
            .unwrap();
        // user32 `ClassNameToVersion`: versioned name at data + name_offset, module at
        // section base + module_offset.
        let units = |offset: usize, bytes: usize| -> Vec<u16> {
            class_section[offset..offset + bytes]
                .chunks_exact(2)
                .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
                .collect()
        };
        let data = class.data_offset as usize;
        let field = |index: usize| {
            u32::from_le_bytes(class_section[data + index..data + index + 4].try_into().unwrap())
                as usize
        };
        let versioned = units(data + field(12), field(8));
        let module = units(field(20), field(16));
        (path, versioned, module)
    }

    #[test]
    fn explorer_comctl32_is_the_side_by_side_copy_not_the_loaded_system32_one() {
        let (path, versioned, module) = explorer_redirections();
        assert_eq!(versioned, wide("6.0.2600.2982!Static"));
        assert_eq!(module, wide("comctl32.dll"));
        let side_by_side = alloc::format!("{SYSTEM_ROOT}\\winsxs\\{ASSEMBLY}\\comctl32.dll");
        assert_eq!(path, wide(&side_by_side));

        // user32 `VersionRegisterClass` calls `LoadLibraryW(module)` under that context.
        let mut name = LoadName::from_requested(module.iter().copied()).unwrap();
        assert!(!name
            .apply_api_set(RELEASE_ROWS, APISET_WIN10, &wide(SYSTEM_ROOT))
            .unwrap());
        name.apply_redirected_path(&path).unwrap();
        assert!(name.is_redirected());
        assert_eq!(name.name(), path);

        // The System32 copy (5.82, no versioned classes) is a different module.
        let system = "C:\\Windows\\System32\\comctl32.dll";
        assert!(!is(&name, system));
        assert!(is(&name, &side_by_side));
        // Without a redirection the name is the first module with that base name.
        let plain = requested("comctl32.dll");
        assert!(!plain.is_redirected());
        assert!(is(&plain, system));
        assert!(is(&plain, &side_by_side));
    }

    #[test]
    fn api_set_contracts_load_their_host_from_system32() {
        let root = wide("c:\\windows\\");
        // dwm.exe's import descriptor.
        let mut dwm = requested("api-ms-win-composition-windowmanager-l1-1-0.dll");
        assert!(dwm.apply_api_set(RELEASE_ROWS, APISET_WIN10, &root).unwrap());
        assert_eq!(files(&dwm), ["c:\\windows\\System32\\udwm.dll"]);

        // `LoadLibraryExW(L"api-ms-win-core-localization-l1-2-1", ...)` has no extension.
        let mut localization = requested("api-ms-win-core-localization-l1-2-1");
        assert!(localization
            .apply_api_set(RELEASE_ROWS, APISET_WIN10, &root)
            .unwrap());
        assert!(is(&localization, "C:\\Windows\\system32\\KERNEL32.DLL"));
        assert!(!is(&localization, "C:\\app\\kernel32.dll"));

        let mut synch = requested("API-MS-Win-Core-Synch-L1-2-0");
        assert!(synch.apply_api_set(RELEASE_ROWS, APISET_WIN10, &root).unwrap());
        assert_eq!(files(&synch), ["c:\\windows\\System32\\kernelbase.dll"]);
    }

    #[test]
    fn names_that_are_not_active_contracts_are_left_alone() {
        for name in [
            "kernel32.dll",
            "api-ms-win-no-such-contract-l1-1-0.dll",
            "c:\\dir\\api-ms-win-core-synch-l1-2-0.dll",
            "apisetschema.dll",
            "api",
            "api-\u{416}",
        ] {
            let mut load = requested(name);
            let before = load.clone();
            assert!(
                !load
                    .apply_api_set(RELEASE_ROWS, APISET_WIN10, &wide(SYSTEM_ROOT))
                    .unwrap(),
                "{name}"
            );
            assert_eq!(load, before);
        }
        // A contract with no host in this release cannot be loaded.
        let mut unhosted = requested("ext-ms-win-ntos-ksr-l1-1-5.dll");
        assert_eq!(
            unhosted.apply_api_set(RELEASE_ROWS, APISET_WIN10, &wide(SYSTEM_ROOT)),
            Err(STATUS_DLL_NOT_FOUND)
        );
    }

    #[test]
    fn a_name_gets_the_default_extension_only_if_it_has_none() {
        assert_eq!(files(&requested("kernel32")), ["kernel32.dll"]);
        assert_eq!(files(&requested("winspool.drv")), ["winspool.drv"]);
        assert_eq!(files(&requested("plain.")), ["plain"]);
        assert_eq!(
            files(&requested("windows.storage")),
            ["windows.storage", "windows.storage.dll"]
        );
        assert_eq!(files(&requested("C:\\a.b\\file")), ["C:\\a.b\\file.dll"]);
        assert_eq!(files(&requested("C:\\a\\file.")), ["C:\\a\\file"]);
        assert_eq!(files(&requested("C:\\a\\file.x")), ["C:\\a\\file.x"]);
    }

    /// `LoadLibrary`: "If a path is specified and there is a redirection file... the function
    /// searches only that path"; a base name finds the module that is loaded already.
    #[test]
    fn a_path_names_one_file_and_a_base_name_the_first_module() {
        let first = "C:\\A\\\u{dc}bung.dll";
        let by_path = requested("c:/a/./x/../\u{fc}BUNG");
        assert!(is(&by_path, first));
        assert!(!is(&by_path, "C:\\B\\\u{dc}bung.dll"));
        let by_name = requested("\u{fc}bung.DLL");
        assert!(is(&by_name, first));
        assert!(is(&by_name, "C:\\B\\\u{dc}bung.dll"));
        assert!(!is(&by_name, "C:\\B\\ubung.dll"));
        assert!(is(&requested("WINSPOOL.DRV"), "C:\\Windows\\System32\\winspool.drv"));
        assert!(!is(&requested("winspool"), "C:\\Windows\\System32\\winspool.drv"));
        assert!(is(&requested("windows.storage"), "C:\\Windows\\System32\\windows.storage.dll"));
        // Only the search directories can tell which file this is.
        let mut relative = requested("sub\\x");
        assert!(!is(&relative, "C:\\work\\sub\\x.dll"));
        relative.is_file(wide("C:\\work\\sub\\x.dll"));
        assert!(is(&relative, "C:\\work\\sub\\x.dll"));
        relative.is_file(wide("C:\\work\\sub\\x"));
        assert_eq!(files(&relative), ["C:\\work\\sub\\x"]);
    }

    #[test]
    fn every_spelling_of_a_path_is_the_full_path_of_the_file() {
        for (name, full) in [
            ("C:/Windows/System32/wbem/WmiSvc.DLL", "C:\\Windows\\System32\\wbem\\WmiSvc.DLL"),
            ("\\SystemRoot\\System32\\x.dll", "C:\\Windows\\System32\\x.dll"),
            ("\\??\\D:\\a\\x.dll", "D:\\a\\x.dll"),
            ("\\\\?\\D:\\a\\x.dll", "D:\\a\\x.dll"),
            ("\\rooted\\x.dll", "C:\\rooted\\x.dll"),
            ("C:here.dll", "C:\\work\\here.dll"),
            ("\\\\server\\share\\x.dll", "\\\\server\\share\\x.dll"),
            ("sub/x.dll", "sub\\x.dll"),
            ("x.dll", "x.dll"),
        ] {
            assert_eq!(requested(name).name(), wide(full), "{name}");
        }
    }

    #[test]
    fn a_name_has_a_file_and_fits_a_counted_string() {
        for name in ["", "dir\\", "C:/", "."] {
            assert_eq!(
                LoadName::from_requested(name.encode_utf16()),
                Err(STATUS_INVALID_PARAMETER),
                "{name}"
            );
        }
        let long = |length| LoadName::from_requested(core::iter::repeat(b'a' as u16).take(length));
        assert!(long(MAX_UNITS - 4).is_ok());
        assert_eq!(long(MAX_UNITS - 3), Err(STATUS_NAME_TOO_LONG));
    }
}
