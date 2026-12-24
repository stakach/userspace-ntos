//! ntdll's internal locks must wait in the kernel. NT threads have fixed priorities, so a thread
//! that only spins can keep a descheduled holder off its processor for ever (#995, KVM
//! 51578047263: three workers spun on the work pool's lock and Winlogon never ran again).

use std::path::{Path, PathBuf};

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

/// The line that opens the innermost block still open at the last line's `spin_loop()`.
fn encloser<'a>(lines: &[&'a str]) -> &'a str {
    let mut closed = 0;
    for (index, line) in lines.iter().enumerate().rev() {
        let end = if index + 1 == lines.len() { line.find("spin_loop()") } else { None };
        for brace in line[..end.unwrap_or(line.len())].chars().rev() {
            match brace {
                '}' => closed += 1,
                '{' if closed == 0 => return line,
                '{' => closed -= 1,
                _ => {}
            }
        }
    }
    ""
}

/// Whether some `spin_loop()` retries an atomic claim: `while CLAIM { spin_loop() }`, or a claim
/// and a `spin_loop()` in one `loop`. A function that only wraps `spin_loop()` counts too: it hides
/// the claim in its callers.
fn spins_for_a_claim(source: &str) -> bool {
    let lines: Vec<&str> = source.lines().map(str::trim).collect();
    lines.iter().enumerate().any(|(index, line)| {
        line.contains("spin_loop()")
            && (encloser(&lines[..=index]).contains("fn ")
                || lines[index.saturating_sub(8)..index].iter().any(|line| {
                    line.contains("compare_exchange") || line.contains(".swap(true")
                }))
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
    let spinning: Vec<String> = files
        .iter()
        .filter(|path| spins_for_a_claim(&std::fs::read_to_string(path).unwrap()))
        .map(|path| path.strip_prefix(crates).unwrap().to_str().unwrap().to_owned())
        .collect();
    assert!(spinning.is_empty(), "locks that only spin: {spinning:?}");
}

#[test]
fn the_scan_tells_a_lock_from_a_dead_end() {
    assert!(spins_for_a_claim(
        "while LOCK\n.compare_exchange_weak(false, true, Acquire, Relaxed)\n.is_err()\n{\ncore::hint::spin_loop();\n}"
    ));
    assert!(spins_for_a_claim("while self.locked.swap(true, Acquire) {\ncore::hint::spin_loop();\n}"));
    assert!(spins_for_a_claim(
        "fn pause(n: usize) {\nif n > 9 {\nfence();\n}\ncore::hint::spin_loop();\n}"
    ));
    assert!(!spins_for_a_claim("exit_thread(0);\nloop {\ncore::hint::spin_loop();\n}"));
}
