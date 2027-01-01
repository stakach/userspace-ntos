//! Deleting a thread's TCB recycles its capability slot, so the runtime that names the slot has to
//! go at once. A refusal after the deletion made the retry delete whatever had moved into the slot:
//! win32k's window onto another process (#1528, #1523).

use std::path::{Path, PathBuf};

fn sources() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../components/ntos-executive/src")
}

fn read(path: impl AsRef<Path>) -> String {
    std::fs::read_to_string(sources().join(path)).unwrap()
}

fn between<'a>(source: &'a str, start: &str, end: &str) -> &'a str {
    let source = &source[source.find(start).unwrap_or_else(|| panic!("{start}"))..];
    &source[..source.find(end).unwrap_or_else(|| panic!("{end}"))]
}

/// The modules below `directory` that define `function`.
fn modules_with(directory: &Path, function: &str, found: &mut Vec<String>) {
    for entry in std::fs::read_dir(directory).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            modules_with(&path, function, found);
        } else if path.extension().is_some_and(|extension| extension == "rs")
            && std::fs::read_to_string(&path).unwrap().contains(function)
        {
            found.push(path.file_stem().unwrap().to_str().unwrap().to_string());
        }
    }
}

#[test]
fn every_owner_of_a_thread_is_asked() {
    let dependents = read("hosted_thread_dependents.rs");
    for (function, list) in [
        ("\npub(crate) fn has_thread(", between(&dependents, "fn of_thread(", "\n}\n")),
        ("\npub(crate) fn has_process(", between(&dependents, "fn of_process(", "\n}\n")),
    ] {
        let mut owners = Vec::new();
        modules_with(&sources(), function, &mut owners);
        assert!(owners.len() >= 10, "{function} {owners:?}");
        let call = &function["\npub(crate) fn ".len()..];
        for owner in owners {
            assert!(list.contains(&format!("{owner}::{call}")), "{owner}::{call} is not asked");
        }
    }
}

#[test]
fn nothing_refuses_after_the_tcb_is_deleted() {
    let main = read("main.rs");
    let thread = between(
        &main,
        "unsafe fn terminate_hosted_thread_mechanism(",
        "unsafe fn terminate_hosted_process_mechanisms(",
    );
    let delete = thread.find("cnode_delete_recycle_r(tcb)").unwrap();
    let (before, after) = thread.split_at(delete);
    let rundown = before.find("registry_notify_thread_exited(tid)").expect("notify rundown");
    let gates: Vec<_> = before.match_indices("hosted_thread_dependents::of_thread(").collect();
    assert_eq!(gates.len(), 2, "before and after win32k's part");
    assert!(rundown < gates[0].0, "the rundown can leave work that still needs the thread");
    assert!(before.contains("may_release_without_tcb(tid, tcb)"));
    let deleted = between(after, "if suspend == 0 && delete == 0 {", "} else {");
    assert!(!deleted.contains("return false"), "a deleted TCB can't be kept for a retry");
    assert!(deleted.contains(".release_hosted_thread_runtime(tid)\n            .expect("));
}

#[test]
fn a_process_runs_its_notify_requests_down_before_it_asks() {
    let main = read("main.rs");
    let process = between(
        &main,
        "unsafe fn terminate_hosted_process_mechanisms(",
        "unsafe fn teardown_job_terminated_processes(",
    );
    assert!(process.find("registry_notify_thread_exited(tid)").unwrap()
        < process.find("hosted_thread_dependents::of_process(").unwrap());
}
