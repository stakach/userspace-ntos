//! Strict build-only checks for the isolated win32k SEH probe fixtures.
mod fixture_imports;

use fixture_imports::{process_receipt_contract, registry_run_contract, ImportContract};
use std::{path::Path, process::ExitCode};

/// A program that calls win32u loads user32, whose callback table win32k needs.
fn gui_process_contract() -> ImportContract {
    let mut imports = process_receipt_contract();
    imports.insert(("ntdll.dll", "LdrLoadDll"));
    imports
}

fn contract(gui: bool) -> ImportContract {
    if !gui {
        return registry_run_contract();
    }
    let mut imports = gui_process_contract();
    imports.insert(("win32u.dll", "NtGdiCombineTransform"));
    imports
}

fn class_output_contract() -> ImportContract {
    let mut imports = gui_process_contract();
    imports.insert(("ntdll.dll", "NtDelayExecution"));
    imports.insert(("ntdll.dll", "NtQuerySystemTime"));
    imports.insert(("ntdll.dll", "NtTerminateThread"));
    imports.insert(("ntdll.dll", "RtlCreateUserThread"));
    imports.insert(("win32u.dll", "NtUserGetForegroundWindow"));
    imports.insert(("win32u.dll", "NtUserGetAncestor"));
    imports.insert(("win32u.dll", "NtUserGetClassName"));
    imports.insert(("win32u.dll", "NtUserLoadKeyboardLayoutEx"));
    imports
}

fn focus_observer_contract() -> ImportContract {
    [
        ("ntdll.dll", "NtDisplayString"),
        ("ntdll.dll", "NtQueryInformationProcess"),
        ("ntdll.dll", "NtTerminateProcess"),
        ("ntdll.dll", "NtDelayExecution"),
        ("kernel32.dll", "GetLastError"),
        ("kernel32.dll", "SetLastError"),
        ("user32.dll", "GetGUIThreadInfo"),
        ("user32.dll", "GetShellWindow"),
        ("user32.dll", "WindowFromPoint"),
        ("user32.dll", "GetWindowThreadProcessId"),
        ("user32.dll", "GetClassNameW"),
        ("user32.dll", "GetWindowRect"),
        ("user32.dll", "GetWindow"),
        ("user32.dll", "FindWindowExW"),
        ("user32.dll", "IsWindowVisible"),
        ("user32.dll", "GetWindowLongPtrW"),
        ("user32.dll", "GetLayeredWindowAttributes"),
        ("user32.dll", "GetForegroundWindow"),
        ("user32.dll", "SendMessageTimeoutW"),
    ]
    .into_iter()
    .collect()
}

fn verify(gui: bool, exe_path: &Path, dll_paths: &[(&str, &Path)]) -> Result<(), String> {
    fixture_imports::verify_fixture(
        "win32k SEH probe",
        exe_path,
        if gui { 2 } else { 1 },
        &contract(gui),
        dll_paths,
    )
}

fn main() -> ExitCode {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    if args.len() == 5 && args[0] == "focus-observer" {
        return match fixture_imports::verify_fixture(
            "focus observer",
            Path::new(&args[1]),
            2,
            &focus_observer_contract(),
            &[
                ("ntdll.dll", Path::new(&args[2])),
                ("kernel32.dll", Path::new(&args[3])),
                ("user32.dll", Path::new(&args[4])),
            ],
        ) {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("FAIL static focus observer fixture: {error}");
                ExitCode::FAILURE
            }
        };
    }
    if args.len() == 4 && args[0] == "class-output" {
        return match fixture_imports::verify_fixture(
            "class output probe",
            Path::new(&args[1]),
            2,
            &class_output_contract(),
            &[
                ("ntdll.dll", Path::new(&args[2])),
                ("win32u.dll", Path::new(&args[3])),
            ],
        ) {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("FAIL static class output probe fixture: {error}");
                ExitCode::FAILURE
            }
        };
    }
    let (gui, dlls) = if args.len() == 3 && args[0] == "setup" {
        (false, vec![("ntdll.dll", Path::new(&args[2]))])
    } else if args.len() == 4 && args[0] == "gui" {
        (
            true,
            vec![
                ("ntdll.dll", Path::new(&args[2])),
                ("win32u.dll", Path::new(&args[3])),
            ],
        )
    } else {
        eprintln!("usage: nt-win32k-seh-probe-verify setup <fixture.exe> <our-ntdll.dll> | gui <fixture.exe> <our-ntdll.dll> <released-win32u.dll> | class-output <fixture.exe> <our-ntdll.dll> <released-win32u.dll> | focus-observer <fixture.exe> <our-ntdll.dll> <released-kernel32.dll> <released-user32.dll>");
        return ExitCode::FAILURE;
    };
    match verify(gui, Path::new(&args[1]), &dlls) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("FAIL static win32k SEH probe fixture: {error}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gui_requires_released_win32u_and_setup_stays_ntdll_only() {
        let setup = contract(false);
        let gui = contract(true);
        assert_eq!(setup.len(), 7);
        assert!(setup.iter().all(|(module, _)| *module == "ntdll.dll"));
        assert_eq!(gui.len(), 5);
        assert!(gui.contains(&("win32u.dll", "NtGdiCombineTransform")));
        assert!(!gui.contains(&("ntdll.dll", "NtGdiCombineTransform")));
        assert!(!gui.contains(&("ntdll.dll", "NtCreateKey")));
    }

    #[test]
    fn class_output_requires_exact_ntdll_receipts_and_released_win32u_calls() {
        let imports = class_output_contract();
        assert_eq!(imports.len(), 12);
        assert!(process_receipt_contract().is_subset(&imports));
        assert!(imports.contains(&("win32u.dll", "NtUserGetForegroundWindow")));
        assert!(imports.contains(&("win32u.dll", "NtUserGetClassName")));
        assert!(!imports.contains(&("ntdll.dll", "NtUserGetClassName")));
    }

    #[test]
    fn focus_observer_imports_only_proven_release_apis_and_our_ntdll() {
        let imports = focus_observer_contract();
        assert_eq!(imports.len(), 19);
        assert!(process_receipt_contract().is_subset(&imports));
        assert!(imports.contains(&("ntdll.dll", "NtDelayExecution")));
        assert!(imports.contains(&("user32.dll", "GetGUIThreadInfo")));
        assert!(imports.contains(&("user32.dll", "GetShellWindow")));
        assert!(imports.contains(&("user32.dll", "GetClassNameW")));
        assert!(imports.contains(&("user32.dll", "GetWindowRect")));
        assert!(imports.contains(&("user32.dll", "GetWindow")));
        assert!(imports.contains(&("user32.dll", "FindWindowExW")));
        assert!(imports.contains(&("user32.dll", "IsWindowVisible")));
        assert!(imports.contains(&("user32.dll", "GetWindowLongPtrW")));
        assert!(imports.contains(&("user32.dll", "GetLayeredWindowAttributes")));
        assert!(imports.contains(&("user32.dll", "GetForegroundWindow")));
        assert!(imports.contains(&("user32.dll", "SendMessageTimeoutW")));
        assert!(imports.contains(&("kernel32.dll", "GetLastError")));
        assert!(imports.contains(&("kernel32.dll", "SetLastError")));
        assert!(!imports.iter().any(|(module, _)| *module == "win32u.dll"));
    }
}
