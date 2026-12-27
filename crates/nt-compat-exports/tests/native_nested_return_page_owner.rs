//! #1279: until root has received a nested call's completion, the shared page belongs to the
//! nested call. win32k may put the waiting outer caller's execution context back before it
//! completes, but not the outer call's header: root captures the page when another lane's
//! message comes first, and refuses a page that names another call.

const SUBSYSTEM: &str = include_str!("../../../components/ntos-executive/src/win32k_subsystem.rs");
const WAIT_CONTEXT: &str =
    include_str!("../../../components/ntos-executive/src/win32k_provider_wait_context.rs");

const HEADER_RESTORE: &str = "restore_user_callback_request_context(";

/// The code between the nested call's return and its completion.
fn nested_return(site: &str) -> &'static str {
    let traced = SUBSYSTEM
        .find(&format!("b\"{site}\""))
        .unwrap_or_else(|| panic!("{site}"));
    let entered = SUBSYSTEM[..traced]
        .rfind("win32k_dispatch(&crate::spawn_hosts::DispatchReq")
        .unwrap_or_else(|| panic!("{site} dispatches"));
    let completed = SUBSYSTEM[traced..]
        .find("W32_DISPATCH_LABEL << 12")
        .unwrap_or_else(|| panic!("{site} completes"));
    &SUBSYSTEM[entered..traced + completed]
}

fn body<'a>(source: &'a str, signature: &str, end: &str) -> &'a str {
    let start = source
        .find(signature)
        .unwrap_or_else(|| panic!("{signature}"));
    let length = source[start..]
        .find(end)
        .unwrap_or_else(|| panic!("{signature} end"));
    &source[start..start + length]
}

#[test]
fn a_nested_return_leaves_its_own_header_on_the_page() {
    for (site, restore) in [
        (
            "callback-nested-return",
            "restore_user_callback_execution_context(callback_request_context, false)",
        ),
        (
            "lpc-wait-nested-return",
            "restore_user_callback_execution_context(wait_context, false)",
        ),
        (
            "provider-wait-nested-return",
            "wait_context.restore_execution()",
        ),
    ] {
        let returned = nested_return(site);
        assert!(returned.contains(restore), "{site} restores its caller");
        assert!(
            !returned.contains(HEADER_RESTORE),
            "{site} keeps the page header"
        );
        assert!(
            !returned.contains("wait_context.restore()"),
            "{site} keeps the page header"
        );
    }
    let execution = body(WAIT_CONTEXT, "unsafe fn restore_execution(self)", "\n    }\n");
    assert!(execution.contains("restore_user_callback_execution_context(context, false)"));
    assert!(!execution.contains(HEADER_RESTORE));
}

#[test]
fn a_resumed_wait_takes_the_page_header_back() {
    let resumed = |site: &str, restore: &str| {
        let traced = SUBSYSTEM.find(&format!("b\"{site}\"")).expect("resume site");
        SUBSYSTEM[traced - 400..traced].contains(restore)
    };
    assert!(resumed("lpc-wait-resume", HEADER_RESTORE));
    assert!(resumed("provider-wait-resume", "wait_context.restore()"));
    let whole = body(WAIT_CONTEXT, "unsafe fn restore(self)", "\n    }\n");
    assert!(whole.contains(HEADER_RESTORE));
}
