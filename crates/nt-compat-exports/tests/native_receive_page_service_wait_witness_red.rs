//! KVM 47609372806: an exact Explorer page holder remained Waiting/ServiceWait
//! after its source Work acknowledged. ACK alone did not prove a retained next Call.

const HOLDER: &str = include_str!("../../../components/ntos-executive/src/component_resume_receive_page.rs");
const SERVICES: &str = include_str!("../../../components/ntos-executive/src/component_ingress_services.rs");

#[test]
fn retained_page_probe_reports_exact_service_wait_readiness_without_resuming_it() {
    let progress = HOLDER.split_once("pub(crate) unsafe fn progress_receive_page_holder(")
        .and_then(|(_, body)| body.split_once("\n}\n").map(|(body, _)| body))
        .expect("exact holder progress pass");
    let printer = HOLDER.split_once("unsafe fn print_receive_page_holder_probe(")
        .and_then(|(_, body)| body.split_once("\n}\n").map(|(body, _)| body))
        .expect("shared holder printer");
    assert!(printer.contains("PendingComponentDispatch::ServiceWait(pending)"),
        "read the typed ServiceWait from the exact page-holder frame");
    assert!(printer.contains("pending_is_page_holder(hosted.pending, pass.identity)"),
        "a lane or dispatch number alone cannot authorize the witness");
    assert!(printer.contains("service_wait_page_holder_witness("));
    assert!(printer.contains("SuspensionKey::service_wait(yielded.token)"));
    assert!(printer.contains("[receive-page-service-wait] refused"),
        "a typed holder with mismatched key or route needs an explicit refusal receipt");
    for field in ["yielded.route", "yielded.dispatch", "yielded.reply", "yielded.token",
                  "phase", "next_call", "can_resume"] {
        assert!(printer.contains(field), "missing {field} from the bounded witness");
    }
    assert!(progress.contains("trace_ordinal_sample(ordinal, 8)"),
        "readiness printing must share the bounded holder probe");
    assert!(progress.contains("print_receive_page_holder_probe(&pass)"));

    let witness = SERVICES.split_once("pub(crate) unsafe fn service_wait_page_holder_witness(")
        .and_then(|(_, body)| body.split_once("\n}\n").map(|(body, _)| body))
        .expect("read-only exact ServiceWait witness");
    for field in ["wait.route == route", "wait.dispatch == expected_dispatch",
                  "wait.reply == reply", "wait.token == token", "wait_phase_receipt",
                  "can_resume_external", "next_message(route)"] {
        assert!(witness.contains(field), "missing exact readiness input {field}");
    }
    for effect in ["resume_service(", "resume_service_component_wait(", ".select(",
                   "wait.phase = WaitPhase", "next_unadmitted_mut("] {
        assert!(!witness.contains(effect), "witness must not cause {effect}");
    }
}
