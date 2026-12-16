//! Bounded receipts identify the returned maintenance pump and first owner-store guard.

const OWNER: &str = include_str!("../../../components/ntos-executive/src/root_maintenance_owner.rs");
const RECEIVE: &str = include_str!("../../../components/ntos-executive/src/win32k_receive.rs");

#[test]
fn refusal_receipt_names_typed_completion_and_first_store_guard() {
    let receipt = OWNER.split("unsafe fn refused_store_result(").nth(1)
        .expect("bounded post-receive refusal receipt")
        .split("pub(crate) unsafe fn store_result(").next().unwrap();
    for field in ["[root-store-result-refusal] guard=", "returned_kind(returned.completion)",
                  "return-validation=", "validate_root_maintenance_return_reply(",
                  "ticket.origin_reply", "ticket.root_reply", "returned.reply_cap",
                  "binding.reply_object", "lane-phase=", "depth=", "top-key=",
                  "external-top="] {
        assert!(receipt.contains(field), "refusal receipt omits {field}");
    }
    let store = OWNER.split("pub(crate) unsafe fn store_result(").nth(1)
        .expect("exact returned result store")
        .split("fn result_kind(").next().unwrap();
    for guard in ["row-identity", "state", "already-stored", "zero-reply",
                  "missing-key", "dispatch", "route", "binding-reply", "completion",
                  "row-recheck"] {
        assert!(store.contains(&format!("b\"{guard}\"")),
            "first refusing guard is not recorded: {guard}");
    }
    let raw = RECEIVE.split("pub(crate) unsafe fn resume_suspended_root_maintenance_component(")
        .nth(1).expect("effectful root maintenance receive")
        .split("pub(crate) unsafe fn resume_suspended_receive_component(").next().unwrap();
    for field in ["[root-pump-return-shape]", "pump.provider_wait_suspended()",
                  "pump.provider_wait_request().is_some()", "pump.service_wait_yield.is_some()",
                  "pump.nested_acknowledged_wait_yield", "pump.nested_restore_yield.is_some()",
                  "nested-ticket-seq=", "nested-ticket-route=", "nested-ticket-epoch=",
                  "pump.completed", "pump.status"] {
        assert!(raw.contains(field), "raw returned pump receipt omits {field}");
    }
}
