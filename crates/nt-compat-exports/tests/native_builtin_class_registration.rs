//! Window classes belong to a process. Every process's user32 registers the built-in classes, and
//! win32k adds each one to that process's own list, so no registration may be answered from what
//! an earlier process was told.

const SYSCALL: &str =
    include_str!("../../../components/ntos-executive/src/executor/syscall_win32k.rs");
const SESSION: &str =
    include_str!("../../../components/ntos-executive/src/win32k_session_runtime.rs");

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

#[test]
fn the_session_keeps_no_builtin_class_answers() {
    assert!(!SESSION.contains("fn lookup_builtin_class"));
    assert!(!SESSION.contains("BuiltinClassKey"));
}
