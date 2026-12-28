//! #1324: the executive's object namespace mirrors Object Manager's. In both, `\??` leads to
//! `\Global??`, so that a drive letter is found under either name. Compiles the executive's own
//! bootstrap.

use std::process::Command;

const EXEC: &str = include_str!("../../../components/ntos-executive/src/exec_handler.rs");
const SECURITY: &str =
    include_str!("../../../components/ntos-executive/src/exec_directory_security.rs");

#[test]
fn the_mirror_has_one_dos_device_directory() {
    let start = EXEC.find("pub(super) fn build_initial_object_namespace()").unwrap();
    let end = start + EXEC[start..].find("\n}\n").unwrap() + 3;
    let directory = std::env::temp_dir().join(format!("nt-1324-{}", std::process::id()));
    std::fs::create_dir_all(&directory).unwrap();
    let (input, binary) = (directory.join("fixture.rs"), directory.join("fixture"));
    std::fs::write(&input, format!("{SUPPORT}\n{}\n{CASES}",
        EXEC[start..end].replace("pub(super) ", ""))).unwrap();
    let compiled = Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .args(["--edition=2021", "--test", "-Awarnings"]).arg(&input).arg("-o").arg(&binary)
        .output().unwrap();
    assert!(compiled.status.success(), "{}", String::from_utf8_lossy(&compiled.stderr));
    let ran = Command::new(&binary).output().unwrap();
    std::fs::remove_dir_all(&directory).unwrap();
    assert!(ran.status.success(), "{}", String::from_utf8_lossy(&ran.stdout));
}

#[test]
fn the_process_device_map_reads_that_directory() {
    let query = EXEC.split("nt_fs::process_device_map_from_links(").next().unwrap();
    let query = &query[query.rfind("let dos_parent").unwrap()..];
    assert!(query.contains(r#"eq_ignore_ascii_case(b"global??")"#), "{query}");
    assert!(SECURITY.contains(r#"entry.name().eq_ignore_ascii_case(b"global??")"#));
}

const SUPPORT: &str = r#"
const OBJ_PARENT_ROOT: usize = usize::MAX;
const OBJ_KIND_KEYED_EVENT: u8 = 9;
mod nt_user_host { pub mod keyed_event { pub const DEFAULT_KEYED_EVENT_LEAF: &[u8] = b"Keyed"; } }
struct Entry { name: Vec<u8>, parent: usize, target: Option<Vec<u8>>, permanent: bool }
impl Entry { fn name(&self) -> &[u8] { &self.name } }
struct ObjectNamespace(Vec<Entry>);
impl ObjectNamespace {
    fn with_capacity(_: usize) -> Self { Self(Vec::new()) }
    fn add(&mut self, name: &[u8], parent: usize, target: Option<&[u8]>, permanent: bool) -> Option<usize> {
        self.0.push(Entry { name: name.into(), parent, target: target.map(Into::into), permanent });
        Some(self.0.len() - 1)
    }
    fn push_dir(&mut self, name: &[u8], parent: usize, permanent: bool) -> Option<usize> {
        self.add(name, parent, None, permanent)
    }
    fn push_symlink(&mut self, name: &[u8], parent: usize, target: &[u8], permanent: bool) -> Option<usize> {
        self.add(name, parent, Some(target), permanent)
    }
    fn push_kind(&mut self, name: &[u8], parent: usize, _: u8, _: &[u8], permanent: bool) -> Option<usize> {
        self.add(name, parent, None, permanent)
    }
    fn iter(&self) -> std::slice::Iter<'_, Entry> { self.0.iter() }
}
"#;

const CASES: &str = r#"
/// Follow links from a name in the root directory to the entry it leads to.
fn follow(namespace: &ObjectNamespace, name: &str) -> usize {
    let index = namespace.0.iter().position(|entry| entry.parent == 0
        && entry.name.eq_ignore_ascii_case(name.as_bytes())).expect(name);
    assert!(namespace.0[index].permanent);
    match &namespace.0[index].target {
        Some(target) => follow(namespace, std::str::from_utf8(&target[1..]).unwrap()),
        None => index,
    }
}

#[test]
fn every_spelling_leads_to_one_directory() {
    let namespace = build_initial_object_namespace();
    let global = follow(&namespace, "GLOBAL??");
    assert_eq!(follow(&namespace, "??"), global);
    assert_eq!(follow(&namespace, "DosDevices"), global);
}
"#;
