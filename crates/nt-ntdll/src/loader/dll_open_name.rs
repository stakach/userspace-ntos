//! The files a DLL name may mean, in the order the loader tries to open them.

use alloc::vec::Vec;

use super::dll_search::{object_name, SearchPlan};
use super::file_map_failure::FileMapFailureStage;
use super::file_name_redirection::LoadName;
use super::resolve::STATUS_DLL_NOT_FOUND;
use crate::rtl::full_path::full_path_name;

const STATUS_OBJECT_NAME_INVALID: u32 = 0xc000_0033;
const STATUS_OBJECT_NAME_NOT_FOUND: u32 = 0xc000_0034;
const STATUS_OBJECT_PATH_NOT_FOUND: u32 = 0xc000_003a;

/// The full DOS path of every candidate for `name` under `plan`. A full path has one; any other
/// name is tried in each directory of the plan, with every one of its [`LoadName::files`] in a
/// directory before the next.
fn candidates(name: &LoadName, plan: &SearchPlan) -> Vec<Vec<u16>> {
    let files = name.files();
    if name.is_absolute() {
        return files.collect();
    }
    let files: Vec<_> = files.collect();
    plan.directories()
        .iter()
        .flat_map(|directory| {
            files.iter().filter_map(|file| {
                let mut path = directory.clone();
                path.extend_from_slice(file);
                if name.is_file_name() {
                    Some(path)
                } else {
                    Some(full_path_name(&path, directory, |_| None)?.path)
                }
            })
        })
        .collect()
}

/// How one candidate open ended.
pub enum OpenOutcome<T> {
    Opened(T),
    /// There is no such file; the search moves on.
    Absent,
    /// Any other failure, which ends the search.
    Failed(u32),
}

impl<T> OpenOutcome<T> {
    /// What a failure to open a candidate or to make a section of it means. A file that can't be
    /// opened is absent unless `exists` finds it, as on a drive without a disc.
    pub fn of_failure(
        stage: FileMapFailureStage,
        status: u32,
        exists: impl FnOnce() -> bool,
    ) -> Self {
        let absent = matches!(stage, FileMapFailureStage::Open)
            && (matches!(
                status,
                STATUS_OBJECT_NAME_NOT_FOUND | STATUS_OBJECT_PATH_NOT_FOUND
            ) || !exists());
        if absent {
            Self::Absent
        } else {
            Self::Failed(status)
        }
    }
}

/// A file the search opened.
pub struct Found<T> {
    pub opened: T,
    /// Its full DOS path.
    pub path: Vec<u16>,
}

/// Open `name` through `plan`: each candidate in order until one opens or can't be opened although
/// it is there. `open` gets the DOS path and the object name.
pub fn search<T>(
    name: &LoadName,
    plan: &SearchPlan,
    mut open: impl FnMut(&[u16], &[u16]) -> OpenOutcome<T>,
) -> Result<Found<T>, u32> {
    for path in candidates(name, plan) {
        let object = object_name(&path, plan.system_root()).ok_or(STATUS_OBJECT_NAME_INVALID)?;
        match open(&path, &object) {
            OpenOutcome::Opened(opened) => return Ok(Found { opened, path }),
            OpenOutcome::Absent => continue,
            OpenOutcome::Failed(status) => return Err(status),
        }
    }
    Err(STATUS_DLL_NOT_FOUND)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::string::String;

    fn wide(text: &str) -> Vec<u16> {
        text.encode_utf16().collect()
    }

    /// The object names tried for `name`, and the DOS path of the last of them.
    fn tried(name: &str) -> (Vec<String>, String) {
        let root = wide("C:\\Windows");
        let cwd = wide("C:\\Windows\\system32\\");
        let plan = SearchPlan::from_dll_path(
            &wide("C:\\Windows\\system32;C:\\Windows\\system;C:\\Windows;D:\\app"),
            &cwd,
            &root,
        );
        let mut name = LoadName::from_requested(name.encode_utf16()).unwrap();
        name.resolve(&cwd, &root);
        let mut names = Vec::new();
        let mut last = String::new();
        let found = search(&name, &plan, |dos, object| {
            names.push(String::from_utf16(object).unwrap());
            last = String::from_utf16(dos).unwrap();
            OpenOutcome::<()>::Absent
        });
        assert_eq!(found.err(), Some(STATUS_DLL_NOT_FOUND));
        (names, last)
    }

    #[test]
    fn dotted_module_name_retries_with_dll_in_each_directory() {
        let (names, last) = tried("windows.storage");
        assert_eq!(
            names,
            [
                r"\SystemRoot\System32\windows.storage",
                r"\SystemRoot\System32\windows.storage.dll",
                r"\SystemRoot\System\windows.storage",
                r"\SystemRoot\System\windows.storage.dll",
                r"\SystemRoot\windows.storage",
                r"\SystemRoot\windows.storage.dll",
                r"\??\D:\app\windows.storage",
                r"\??\D:\app\windows.storage.dll",
            ]
        );
        assert_eq!(last, r"D:\app\windows.storage.dll");
    }

    #[test]
    fn a_relative_path_is_found_under_the_windows_directory() {
        // mpr loads a network provider by its registered ProviderPath, `System32\nfs41_np.dll`.
        let (names, _) = tried(r"system32\nfs41_np.dll");
        assert_eq!(names[2], r"\SystemRoot\system32\nfs41_np.dll");
        assert_eq!(names.len(), 4, "a path keeps its spelling: no .dll retry");
        // The name of an object has no `..`.
        assert_eq!(tried(r"..\lib\x").0[3], r"\??\D:\lib\x.dll");
    }

    #[test]
    fn explicit_extensions_and_full_paths_keep_their_names() {
        assert_eq!(tried("winspool.drv").0[0], r"\SystemRoot\System32\winspool.drv");
        assert!(tried("winspool.drv")
            .0
            .iter()
            .all(|path| path.ends_with("winspool.drv")));
        assert_eq!(
            tried(r"c:\windows\system32\custom.dll"),
            (
                alloc::vec![String::from(r"\SystemRoot\system32\custom.dll")],
                String::from(r"c:\windows\system32\custom.dll")
            )
        );
        assert_eq!(
            tried("D:\\\u{416}\\\u{dc}bung").0,
            ["\\??\\D:\\\u{416}\\\u{dc}bung.dll"]
        );
    }

    #[test]
    fn a_name_without_extension_is_tried_once_in_each_directory() {
        let (names, _) = tried("kernel32");
        assert_eq!(names[0], r"\SystemRoot\System32\kernel32.dll");
        assert_eq!(names.len(), 4);
    }

    fn of_failure(stage: FileMapFailureStage, status: u32, exists: bool) -> Option<u32> {
        match OpenOutcome::<()>::of_failure(stage, status, || exists) {
            OpenOutcome::Failed(status) => Some(status),
            OpenOutcome::Absent => None,
            OpenOutcome::Opened(()) => panic!("a failure"),
        }
    }

    #[test]
    fn a_file_that_is_there_and_fails_is_the_answer() {
        for status in [STATUS_OBJECT_NAME_NOT_FOUND, STATUS_OBJECT_PATH_NOT_FOUND] {
            assert_eq!(of_failure(FileMapFailureStage::Open, status, true), None);
            // A section fails because of the file, not because there is none.
            let status_of_section = of_failure(FileMapFailureStage::CreateSection, status, false);
            assert_eq!(status_of_section, Some(status));
        }
        // Access denied, sharing violation, a directory.
        for status in [0xc000_0022, 0xc000_0043, 0xc000_00ba] {
            assert_eq!(of_failure(FileMapFailureStage::Open, status, true), Some(status));
        }
        // No disc in the drive.
        assert_eq!(of_failure(FileMapFailureStage::Open, 0xc000_0013, false), None);
    }

    #[test]
    fn the_first_failure_ends_the_search() {
        let root = wide("C:\\Windows");
        let plan = SearchPlan::from_dll_path(&wide("C:\\one;C:\\two;C:\\three"), &root, &root);
        let name = LoadName::from_requested("x.dll".encode_utf16()).unwrap();
        let mut tried = 0;
        let found = search(&name, &plan, |_, _| {
            tried += 1;
            match tried {
                1 => OpenOutcome::<()>::Absent,
                _ => OpenOutcome::Failed(0xc000_007b),
            }
        });
        assert_eq!((found.err(), tried), (Some(0xc000_007b), 2));
    }
}
