//! KVM 47561996817 and 47609372806 exited at PageBusy NoProgress.
//! The sampled holder probe can miss the exact terminal ServiceWait readiness.

const RECEIVE: &str = include_str!("../../../components/ntos-executive/src/executor/receive.rs");
const HOLDER: &str = include_str!("../../../components/ntos-executive/src/component_resume_receive_page.rs");

#[test]
fn terminal_no_progress_reports_the_exact_holder_before_retaining_receive() {
    let busy = RECEIVE
        .split_once("pub(super) unsafe fn page_busy_turn(")
        .and_then(|(_, body)| body.split_once("\n}\n").map(|(body, _)| body))
        .expect("PageBusy turn");
    let observe = busy.find("receive_page_progress.observe(").expect("progress decision");
    let retry_return = busy.find("return Turn::Next;").expect("changed-page retry");
    let final_probe = busy.find("trace_receive_page_holder_final(")
        .expect("one-shot terminal witness after the progress decision");
    let retained = busy.find("exit.record_receive_stop(ReceiveStopReceipt::PageHolder")
        .expect("retained Receive exit");
    assert!(observe < retry_return && retry_return < final_probe && final_probe < retained,
        "the final witness must follow NoProgress classification and precede the retained exit");
    assert!(!busy[retry_return..retained].contains("trace_ordinal_sample("),
        "the terminal witness must not depend on the sampled probe ordinal");

    let final_trace = HOLDER
        .split_once("pub(crate) unsafe fn trace_receive_page_holder_final(")
        .and_then(|(_, body)| body.split_once("\n}\n").map(|(body, _)| body))
        .expect("read-only final holder witness");
    assert!(final_trace.contains("pass: &ReceivePageHolderPass"),
        "the terminal trace must use the exact progress pass, not a new owner guess");
    assert!(final_trace.contains("print_receive_page_holder_probe("),
        "the terminal trace must use the common read-only printer");
    assert!(!final_trace.contains("trace_ordinal_sample("),
        "the terminal path must print even when its ordinal is not sampled");

    let progress = HOLDER
        .split_once("pub(crate) unsafe fn progress_receive_page_holder(")
        .and_then(|(_, body)| body.split_once("\n}\n").map(|(body, _)| body))
        .expect("exact holder progress pass");
    assert!(progress.contains("print_receive_page_holder_probe("),
        "sampled and terminal receipts must share one printer");

    let common = HOLDER
        .split_once("fn print_receive_page_holder_probe(")
        .and_then(|(_, body)| body.split_once("\n}\n").map(|(body, _)| body))
        .expect("common read-only holder printer");
    for evidence in [
        "before.frame", "after.frame", "before.terminal", "after.terminal",
        "SharedPageCurrentHolder::Active(pass.identity)",
        "pending_is_page_holder(hosted.pending, pass.identity)",
        "SuspensionKey::service_wait(yielded.token)",
        "service_wait_page_holder_witness(",
    ] {
        assert!(common.contains(evidence), "common holder witness omits {evidence}");
    }
    for effect in ["resume_service_component_wait(", ".select(", "run_hosted("] {
        assert!(!common.contains(effect), "diagnostic must not enter {effect}");
    }
}
