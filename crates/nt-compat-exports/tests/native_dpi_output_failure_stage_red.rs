//! A retained Explorer DPI call may return without a trusted handler receipt.
//! Keep its page and Reply fenced, but name the exact first output stage that
//! refused before diagnosing a later shared-page Busy storm as its cause.

const SERVICE: &str = include_str!("../../../components/ntos-executive/src/service_sec_image.rs");
const STAGED: &str = include_str!("../../../components/ntos-executive/src/win32k_staged_output.rs");
const GLUE: &str = include_str!("../../../components/ntos-executive/src/win32k_glue.rs");
const TERMINAL: &str = include_str!("../../../components/ntos-executive/src/component_terminal.rs");
const TRACE_POLICY: &str = "trace_retained_output_failure";
const TRACE_BUDGET: &str = "allow_retained_output_failure_trace";

fn between<'a>(source: &'a str, first: &str, last: &str) -> &'a str {
    source.split_once(first).unwrap_or_else(|| panic!("missing {first}"))
        .1.split_once(last).unwrap_or_else(|| panic!("missing {last} after {first}"))
        .0
}

fn precedes(source: &str, first: &str, second: &str) -> bool {
    source.find(first).is_some_and(|at| source.find(second).is_some_and(|next| at < next))
}

#[test]
fn retained_dpi_output_refusal_names_exact_first_stage_and_return_error() {
    let policy = between(STAGED, "pub(crate) const fn trace_retained_output_failure(", "\n}");
    assert!(policy.contains("SSN_NT_USER_INITIALIZE_REAL")
        && policy.contains("0x11d9")
        && policy.contains("SSN_NT_USER_GET_THREAD_DPI_AWARENESS_CONTEXT"),
        "one pure failure-only trace policy must include the existing services and DPI");
    let budget = between(STAGED, "pub(crate) fn allow_retained_output_failure_trace(",
        "/// The shared argument frames");
    assert!(budget.contains("SSN_NT_USER_GET_THREAD_DPI_AWARENESS_CONTEXT")
        && budget.contains("return true")
        && budget.contains("fetch_add(")
        && budget.contains("FailureTraceSite")
        && budget.contains("DPI_OUTPUT_FAILURE_SAMPLES[site as usize]")
        && budget.contains("sample <= 32 || sample.is_power_of_two()")
        && precedes(budget, "return true", "fetch_add("),
        "only DPI failure receipts may consume the separate bounded native budget");

    let budget_call = format!("win32k_staged_output::{TRACE_BUDGET}(");
    assert_eq!(SERVICE.matches(&budget_call).count(), 2,
        "only the bulk-map and staged-output failure branches may consume a DPI sample");
    assert_eq!(TERMINAL.matches(&budget_call).count(), 1,
        "only the non-Settled retained terminal may consume a DPI sample");
    assert_eq!(STAGED.matches(&format!("{TRACE_BUDGET}(")).count(), 2,
        "the remaining budget use must stay in the copyback refusal closure");

    let completion = SERVICE.split_once("unsafe fn process_completed_user_callback_outer_dispatch(")
        .expect("retained win32k completion").1;
    let bulk = between(completion, "if !win32k_bulk_mapping::complete_dispatch(",
        "return CompletedEffect::Uncertain;");
    assert!(bulk.contains(&format!("win32k_staged_output::{TRACE_POLICY}(dispatch.ssn)"))
        && bulk.contains(&format!("win32k_staged_output::{TRACE_BUDGET}("))
        && bulk.contains("FailureTraceSite::BulkMap")
        && bulk.contains("stage=bulk-map-refused dispatch=")
        && bulk.contains("context.dispatch_id"),
        "DPI bulk-map refusal needs the exact dispatch-linked stage receipt");

    let staged = between(completion, "if output_effect != CompletedEffect::Settled",
        "return output_effect;");
    assert!(staged.contains(&format!("win32k_staged_output::{TRACE_POLICY}(dispatch.ssn)"))
        && staged.contains(&format!("win32k_staged_output::{TRACE_BUDGET}("))
        && staged.contains("FailureTraceSite::StagedOutput")
        && staged.contains("stage=staged-output-refused dispatch=")
        && staged.contains("context.dispatch_id"),
        "DPI staged-output refusal needs a separate exact dispatch-linked stage receipt");

    let copyback = between(STAGED, "pub(crate) unsafe fn copy_back_completed(",
        "if parked().failed_retention()");
    assert!(copyback.contains(&format!("if {TRACE_POLICY}(ssn)"))
        && copyback.contains(&format!("{TRACE_BUDGET}(ssn,"))
        && copyback.contains("FailureTraceSite::Copyback")
        && copyback.contains("stage=staged-copyback reason=")
        && copyback.contains("dispatch_id"),
        "DPI copyback must distinguish missing handler proof from failed retention or a client write");

    let terminal_output = between(TERMINAL, "let effect = match (procs.get(pi), pfilled.get_mut(pi)) {",
        "let action = nt_user_callback::decide_completed_callback(");
    assert!(terminal_output.contains("effect != nt_user_callback::CompletedEffect::Settled")
        && terminal_output.contains(&format!("win32k_staged_output::{TRACE_POLICY}(dispatch.ssn)"))
        && terminal_output.contains(&format!("win32k_staged_output::{TRACE_BUDGET}("))
        && terminal_output.contains("FailureTraceSite::Terminal")
        && terminal_output.contains("dispatch.dispatch_context.map_or(0"),
        "the retained terminal must use the same failure policy and exact dispatch");

    let returned = between(GLUE, "fn capture_win32k_dispatch_return(",
        "/// The provider writes this packed");
    assert!(returned.contains("SSN_NT_USER_GET_THREAD_DPI_AWARENESS_CONTEXT")
        && returned.contains("receipt.map(|receipt| receipt.words())")
        && returned.contains("outcome.as_ref().err()")
        && returned.contains("dispatch_id, ssn, result, completed"),
        "the physical return refusal must retain its raw receipt and authentication error");

    // The Output stage is delivered by its own function (#671 terminal delivery policy).
    let terminal = between(TERMINAL, "unsafe fn deliver_output_stage(",
        "if let Err(status) = result {");
    assert!(terminal.contains("process_output(")
        && terminal.contains("completion_effect"),
        "the terminal stage must classify the same retained output before any Reply retirement");
}
