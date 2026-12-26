//! Window classes belong to a process. Every process's user32 registers the built-in classes, and
//! win32k adds each one to that process's own list, so no registration may be answered from what
//! an earlier process was told.

const SYSCALL: &str =
    include_str!("../../../components/ntos-executive/src/executor/syscall_win32k.rs");
/// The chain that picks an answer for a call, up to the branch that sends it to win32k.
fn answers_without_win32k() -> &'static str {
    let start = SYSCALL
        .find("let (mut st, mut ok): (u64, bool) = if sc.wl_milestone_park {")
        .expect("answer chain");
    let end = SYSCALL[start..]
        .find("dispatch_win32k_for_client_with_completion_args(")
        .expect("the chain ends by calling win32k");
    &SYSCALL[start..start + end]
}

#[test]
fn a_later_process_registers_its_builtin_classes_with_win32k() {
    let chain = answers_without_win32k();
    assert!(chain.contains("register_class_probe_failed"));
    assert!(
        !chain.contains("class_atom"),
        "a class registration was answered without reaching win32k"
    );
}

/// win32k owns the shared cursor list and the atom table, and both change under it: a cursor can
/// be destroyed, and an unregistered class's atom reused for another name.
#[test]
fn cursor_and_atom_name_lookups_reach_win32k() {
    let chain = answers_without_win32k();
    assert!(chain.contains("find_cursor_icon_probe_failed"));
    assert!(chain.contains("get_atom_name_probe_failed"));
    for remembered in ["session_cursor_hit", "session_atom_name_chars"] {
        assert!(!chain.contains(remembered), "{remembered}");
    }
}
