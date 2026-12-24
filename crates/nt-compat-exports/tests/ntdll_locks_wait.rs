//! ntdll's internal locks must wait in the kernel. NT threads have fixed priorities, so a thread
//! that only spins can keep a descheduled holder off its processor for ever (#995, KVM
//! 51578047263: three workers spun on the work pool's lock and Winlogon never ran again).

use std::path::{Path, PathBuf};

/// Locks in `nt-ntdll` that still spin; #995 moves them to a waiting lock.
const STILL_SPINNING: [&str; 3] = [
    "nt-ntdll/src/rtl/dynamic_function_table.rs",
    "nt-ntdll/src/rtl/vectored_handler.rs",
    "nt-ntdll/src/rtl/wait_address.rs",
];

fn sources(directory: &Path, found: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(directory).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            sources(&path, found);
        } else if path.extension().is_some_and(|extension| extension == "rs") {
            found.push(path);
        }
    }
}

/// Whether some `spin_loop()` retries an atomic claim: `while CLAIM { spin_loop() }`, or a claim
/// and a `spin_loop()` in one `loop`.
fn spins_for_a_claim(source: &str) -> bool {
    let lines: Vec<&str> = source.lines().map(str::trim).collect();
    lines.iter().enumerate().any(|(index, line)| {
        line.contains("spin_loop()")
            && lines[index.saturating_sub(8)..index].iter().any(|line| {
                line.contains("compare_exchange") || line.contains(".swap(true")
            })
    })
}

#[test]
fn no_internal_lock_spins_without_waiting() {
    let crates = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    let mut files = Vec::new();
    for directory in ["nt-ntdll/src", "nt-ntdll-dll/src"] {
        sources(&crates.join(directory), &mut files);
    }
    assert!(files.len() > 50, "the ntdll sources moved");
    let mut spinning: Vec<String> = files
        .iter()
        .filter(|path| spins_for_a_claim(&std::fs::read_to_string(path).unwrap()))
        .map(|path| path.strip_prefix(crates).unwrap().to_str().unwrap().to_owned())
        .collect();
    spinning.sort();
    assert_eq!(spinning, STILL_SPINNING);
}

#[test]
fn the_scan_tells_a_lock_from_a_dead_end() {
    assert!(spins_for_a_claim(
        "while LOCK\n.compare_exchange_weak(false, true, Acquire, Relaxed)\n.is_err()\n{\ncore::hint::spin_loop();\n}"
    ));
    assert!(spins_for_a_claim("while self.locked.swap(true, Acquire) {\ncore::hint::spin_loop();\n}"));
    assert!(!spins_for_a_claim("exit_thread(0);\nloop {\ncore::hint::spin_loop();\n}"));
}
