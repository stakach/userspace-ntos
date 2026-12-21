//! The position cutoff may report a gap only after an exact physical Reply.
//! A positioned HWND alone does not establish that the Start menu is visible.

const TRACE: &str = include_str!("../../../components/ntos-executive/src/start_menu_latency_trace.rs");

fn function<'a>(source: &'a str, signature: &str) -> &'a str {
    let after = source.split_once(signature).expect(signature).1;
    let (_, body) = after.split_once('{').expect("function body");
    let mut depth = 1;
    for (offset, byte) in body.bytes().enumerate() {
        match byte {
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 {
                    return &body[..offset];
                }
            }
            _ => {}
        }
    }
    panic!("unclosed function {signature}");
}

#[test]
fn native_position_cutoff_prints_only_the_exact_confirmed_reply_gap() {
    let cutoff = function(TRACE, "fn finish_call_timing(");
    let printed = cutoff.find("print_last_reply_to_position(").expect("cutoff print call");
    assert!(cutoff[..printed].contains("let snapshot = match snapshot"),
        "a refused owner or clock must not print a gap");
    assert!(cutoff[printed..].contains("&snapshot"),
        "the diagnostic must use the exact finished snapshot");

    let printer = function(TRACE, "fn print_last_reply_to_position(");
    assert!(printer.contains("snapshot.last_confirmed_reply_to_position"),
        "only the pure ledger's newly acknowledged exact Reply may classify the gap");
    for exact in [
        "owner.process_index", "owner.process_generation", "owner.thread_id",
        "owner.thread_generation", "badge", "request_dispatch_id",
        "positioned_hwnd", "token.ssn()", "token.ordinal()",
        "token.reply_key().admission_sequence()", "token.reply_key().reply()",
        "gap.duration_100ns()", "gap.outcome",
    ] {
        assert!(printer.contains(exact), "missing exact cutoff evidence: {exact}");
    }
    assert!(printer.contains("menu-role-verified=0")
        && printer.contains("unclassified")
        && printer.contains("snapshot.open_calls")
        && printer.contains("snapshot.coverage_lost"),
        "an unknown endpoint, open Call, or coverage loss must stay explicit");
    for effect in ["reply_hosted(", "reply_on(", "finish_acknowledged(", "settle_parked("] {
        assert!(!printer.contains(effect), "diagnostic cannot alter the guest Reply: {effect}");
    }
}


#[test]
fn native_cutoff_reports_bounded_confirmed_call_aggregates_after_exact_finish() {
    let cutoff = function(TRACE, "fn finish_call_timing(");
    let print = cutoff.find("print_confirmed_call_summary(&snapshot)").expect("summary at cutoff");
    assert!(cutoff[..print].contains("let snapshot = match snapshot"));
    let printer = function(TRACE, "fn print_confirmed_call_summary(");
    for field in ["snapshot.confirmed_calls", "snapshot.owner", "snapshot.badge",
        "snapshot.request_dispatch_id", "snapshot.coverage_lost", "snapshot.open_calls",
        "summary.overflow", "summary.top", "overlap=possible", "print_exact_line"] {
        assert!(printer.contains(field), "missing aggregate evidence: {field}");
    }
    let confirmation = function(TRACE, "pub(crate) fn entered_syscall(");
    assert!(!confirmation.contains("print_confirmed_call_summary"));
}
