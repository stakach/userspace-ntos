//! Strict build-only checks for isolated native setup and Win32 font fixtures.
mod fixture_imports;

use fixture_imports::{process_receipt_contract, registry_run_contract, ImportContract};
use std::{path::Path, process::ExitCode};

fn contract(font: bool) -> ImportContract {
    if !font {
        return registry_run_contract();
    }
    let mut imports = process_receipt_contract();
    imports.insert(("kernel32.dll", "GetWindowsDirectoryW"));
    imports.insert(("kernel32.dll", "GetLastError"));
    imports.insert(("gdi32.dll", "AddFontResourceExW"));
    imports
}

fn verify(font: bool, exe_path: &Path, dll_paths: &[(&str, &Path)]) -> Result<(), String> {
    fixture_imports::verify_fixture(
        "font",
        exe_path,
        if font { 2 } else { 1 },
        &contract(font),
        dll_paths,
    )
}

fn main() -> ExitCode {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    let (font, dlls) = if args.len() == 3 && args[0] == "setup" {
        (false, vec![("ntdll.dll", Path::new(&args[2]))])
    } else if args.len() == 5 && args[0] == "font" {
        (
            true,
            vec![
                ("ntdll.dll", Path::new(&args[2])),
                ("kernel32.dll", Path::new(&args[3])),
                ("gdi32.dll", Path::new(&args[4])),
            ],
        )
    } else {
        eprintln!("usage: nt-font-test-verify setup <fixture.exe> <our-ntdll.dll> | font <fixture.exe> <our-ntdll.dll> <actual-kernel32.dll> <actual-gdi32.dll>");
        return ExitCode::FAILURE;
    };
    match verify(font, Path::new(&args[1]), &dlls) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("FAIL static font fixture: {error}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn setup_and_font_have_separate_exact_import_contracts() {
        assert_eq!(contract(false).len(), 7);
        assert_eq!(contract(true).len(), 6);
        assert!(contract(false)
            .iter()
            .all(|(module, _)| *module == "ntdll.dll"));
        assert!(contract(true).contains(&("gdi32.dll", "AddFontResourceExW")));
        assert!(!contract(true)
            .iter()
            .any(|(_, name)| name.contains("RemoveFont")));
        assert!(!contract(false).contains(&("ntdll.dll", "NtCreateProcess")));
    }
}
