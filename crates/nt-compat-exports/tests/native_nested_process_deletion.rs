//! Closing a process's own handles asks for its deletion again. That request must not overtake
//! the attempt that is closing them.

const HANDLER: &str = include_str!("../../../components/ntos-executive/src/exec_handler.rs");

#[test]
fn a_deletion_attempt_runs_between_its_begin_and_end() {
    let body = HANDLER
        .split("pub(crate) fn try_delete_hosted_process_object(")
        .nth(1)
        .unwrap()
        .split("fn trace_hosted_process_delete_blockers(")
        .next()
        .unwrap();
    let at = |text: &str| body.find(text).unwrap_or_else(|| panic!("missing {text}"));
    let begin = at(".begin_attempt(candidate)");
    let refused = at("Ok(false) | Err(_) => return HostedProcessDeletionOutcome::Pending(");
    let run = at("self.try_delete_hosted_process_object_exact(candidate)");
    let end = at(".end_attempt(pi, pid, candidate.generation)");
    let remove = at(".remove_exact(candidate)");
    assert!(begin < refused && refused < run && run < end && end < remove);
    assert_eq!(
        HANDLER.matches(".try_delete_hosted_process_object_exact(").count(),
        1,
        "no caller goes round the attempt"
    );
}
