//! Execute native CREATE adapters against controlled owner and pool observations.
use std::process::Command;

pub fn run(source: &str) {
    let dir = std::env::temp_dir().join(format!(
        "nt-create-name-{}-{}",
        std::process::id(),
        std::thread::current().name().unwrap_or("fixture")
    ));
    std::fs::create_dir(&dir).unwrap();
    let input = dir.join("fixture.rs");
    let binary = dir.join("fixture-tests");
    std::fs::write(&input, source).unwrap();
    let compiled = Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .args(["--edition=2021", "--test", "-Awarnings"])
        .arg(input)
        .arg("-o")
        .arg(&binary)
        .output()
        .unwrap();
    // Each fixture models a single executive with process-global ownership tables.
    let result = if compiled.status.success() {
        Command::new(binary).arg("--test-threads=1").output().unwrap()
    } else {
        compiled
    };
    let _ = std::fs::remove_dir_all(dir);
    assert!(
        result.status.success(),
        "{}\n{}",
        String::from_utf8_lossy(&result.stdout),
        String::from_utf8_lossy(&result.stderr)
    );
}
