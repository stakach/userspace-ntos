//! Compile and run an executive module for this host: its driver entries use the `win64` calling
//! convention, which not every host has.

use std::path::Path;
use std::process::Command;

fn rustc(arguments: &[&str]) {
    let compiled = Command::new(std::env::var("RUSTC").unwrap_or("rustc".into()))
        .args(["--edition=2021", "-Awarnings"])
        .args(arguments)
        .output()
        .unwrap();
    assert!(compiled.status.success(), "{}", String::from_utf8_lossy(&compiled.stderr));
}

fn library(directory: &Path, name: &str) -> String {
    let file = directory.join(format!("lib{name}.rlib")).to_str().unwrap().to_string();
    let source = format!("{}/../{}/src/lib.rs", env!("CARGO_MANIFEST_DIR"), name.replace('_', "-"));
    rustc(&["--crate-type=rlib", "--crate-name", name, &source, "-o", &file]);
    format!("{name}={file}")
}

/// Run the tests in `cases` against `module`, which sees `support` as its parent module.
/// `crates` have no dependencies of their own.
pub fn run(name: &str, crates: &[&str], support: &str, module: &str, cases: &str) {
    let directory = std::env::temp_dir().join(format!("nt-{name}-{}", std::process::id()));
    std::fs::create_dir_all(&directory).unwrap();
    let at = |file: &str| directory.join(file).to_str().unwrap().to_string();
    let libraries: Vec<_> = crates.iter().map(|name| library(&directory, name)).collect();
    let module = module
        .replace("extern \"win64\"", "extern \"C\"")
        .replace("\nunsafe extern", "\npub unsafe extern")
        .replace("//!", "//");
    let source = format!("{support}\nmod module {{\n{module}\n}}\n{cases}");
    std::fs::write(at("fixture.rs"), source).unwrap();
    let (fixture, output) = (at("fixture.rs"), at("fixture"));
    let mut arguments = vec!["--test", &fixture, "-o", &output];
    for library in &libraries {
        arguments.extend(["--extern", library]);
    }
    rustc(&arguments);
    let ran = Command::new(output).output().unwrap();
    std::fs::remove_dir_all(&directory).unwrap();
    assert!(
        ran.status.success(),
        "{}{}",
        String::from_utf8_lossy(&ran.stdout),
        String::from_utf8_lossy(&ran.stderr)
    );
}
