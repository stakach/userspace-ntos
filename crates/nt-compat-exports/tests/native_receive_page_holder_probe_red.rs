//! KVM 47561996817: a selected Receive stopped on NoProgress immediately after
//! direct source Work restored Explorer's active page. The scalar decision did not
//! expose the exact frame, terminal, or attempted holder drive.

const HOLDER: &str = include_str!("../../../components/ntos-executive/src/component_resume_receive_page.rs");
const RECEIVE: &str = include_str!("../../../components/ntos-executive/src/executor/receive.rs");

#[test]
fn no_progress_reports_the_exact_holder_owner_and_drive_evidence() {
    let progress = HOLDER.split_once("pub(crate) unsafe fn progress_receive_page_holder(")
        .and_then(|(_, body)| body.split_once("\n}\n").map(|(body, _)| body))
        .expect("exact holder progress pass");
    assert!(progress.contains("receive_page_holder_receipt(identity)"));
    assert!(progress.contains("print_receive_page_holder_probe(&pass)"),
        "the sampled owner receipt must use the shared printer");
    let printer = HOLDER.split_once("unsafe fn print_receive_page_holder_probe(")
        .and_then(|(_, body)| body.split_once("\n}\n").map(|(body, _)| body))
        .expect("shared holder printer");
    for field in [
        "raw_top", "before.frame", "after.frame", "before.terminal", "after.terminal",
        "resume_found", "candidate_found", "run_hosted", "terminal_drained",
    ] {
        assert!(printer.contains(field) || progress.contains(field),
            "missing {field} from the owner probe");
    }
    assert!(progress.contains("trace_ordinal_sample("),
        "holder probing must stay bounded during a busy receive loop");
    let busy = RECEIVE.split_once("pub(super) unsafe fn page_busy_turn(")
        .and_then(|(_, body)| body.split_once("\n}\n").map(|(body, _)| body))
        .expect("retained Receive Busy disposition");
    assert!(busy.contains("Decision::NoProgress"));
    assert!(busy.contains("ReceiveStopReceipt::PageHolder"),
        "the probe must retain the selected child and parent on NoProgress");
}
