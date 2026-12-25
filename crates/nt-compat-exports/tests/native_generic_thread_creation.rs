//! A thread is created the same way whichever process asks for it.
//!
//! `NtCreateThread` may look at its arguments and at the target process. It must not ask which
//! boot process is calling, and no thread role may name one of that process's threads.

use std::path::Path;

const HANDLER: &str = include_str!("../../../components/ntos-executive/src/exec_handler.rs");
const EXECUTIVE: &str = include_str!("../../../components/ntos-executive/src/main.rs");

fn between<'a>(source: &'a str, start: &str, end: &str) -> &'a str {
    let from = source.find(start).unwrap_or_else(|| panic!("missing `{start}`"));
    let length = source[from..].find(end).unwrap_or_else(|| panic!("missing `{end}`"));
    &source[from..from + length]
}

#[test]
fn thread_creation_does_not_ask_which_process_is_calling() {
    let service = between(
        HANDLER,
        "NativeService::NtCreateThread => {",
        "// NtSecureConnectPort shares",
    );
    let builder = between(HANDLER, "unsafe fn create_local_thread(", "\n    }\n");
    for body in [service, builder] {
        for question in ["current_process_is_", "HostedProcessRole", "self.pi ==", "_BADGE"] {
            assert!(!body.contains(question), "thread creation still uses `{question}`");
        }
    }
    assert_eq!(service.matches("self.create_local_thread(").count(), 1);
    assert_eq!(service.matches("self.create_foreign_thread(").count(), 1);
}

#[test]
fn thread_roles_name_no_boot_process() {
    let roles = between(EXECUTIVE, "pub(crate) enum HostedThreadRole {", "\n}\n");
    let names: Vec<_> = roles
        .lines()
        .skip(1)
        .map(|line| line.trim().trim_end_matches(','))
        .collect();
    assert_eq!(names, ["Main", "TpWorker { slot: usize }", "DbgkSelftestTarget"]);
}

#[test]
fn no_badge_or_stack_window_is_set_aside_for_a_boot_process_thread() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../components/ntos-executive/src");
    let mut pending = vec![root];
    while let Some(directory) = pending.pop() {
        for entry in std::fs::read_dir(directory).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                pending.push(path);
                continue;
            }
            if path.extension().is_none_or(|extension| extension != "rs") {
                continue;
            }
            let source = std::fs::read_to_string(&path).unwrap();
            for name in [
                "SVC_LISTENER_",
                "LSASS_LISTENER",
                "WL_LISTENER_",
                "WL_WORKER",
                "WINLOGON_WORKER",
                "HostedMultiplexedThread",
            ] {
                assert!(!source.contains(name), "{} still uses `{name}`", path.display());
            }
        }
    }
}
