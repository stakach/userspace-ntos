//! #656 (KVM 47836735695, 47836742106): the root blocked in a parked turn's receive while work
//! was ready to run with no event to follow. The invariant: the root never blocks while work is
//! ready now. Pin that every blocking decision consults the one ready-now predicate, and that
//! the predicate reports each kind of ready work from its owner. The decision itself is tested
//! in `nt-driver-start` and the `native_parked_turn_owner` fixture.

const SOURCES: &[(&str, &str)] = &[
    ("receive.rs", include_str!("../../../components/ntos-executive/src/executor/receive.rs")),
    ("maintenance.rs",
        include_str!("../../../components/ntos-executive/src/executor/maintenance.rs")),
    ("flow.rs", include_str!("../../../components/ntos-executive/src/executor/flow.rs")),
    ("body.rs", include_str!("../../../components/ntos-executive/src/executor/body.rs")),
    ("admission.rs", include_str!("../../../components/ntos-executive/src/executor/admission.rs")),
    ("service_sec_image.rs",
        include_str!("../../../components/ntos-executive/src/service_sec_image.rs")),
];
const RECEIVE: &str = include_str!("../../../components/ntos-executive/src/executor/receive.rs");
const SERVICE: &str = include_str!("../../../components/ntos-executive/src/service_sec_image.rs");

/// One top-level function's text, from its declaration to its closing brace.
fn function(source: &str, declaration: &str) -> String {
    let start = source.find(declaration).unwrap_or_else(|| panic!("`{declaration}`"));
    let end = source[start..].find("\n}\n").expect("end of function") + start + 3;
    source[start..end].to_owned()
}

#[test]
fn every_parked_receive_decision_consults_the_ready_now_predicate() {
    let decision = function(RECEIVE, "pub(super) unsafe fn parked_receive_blocks(");
    assert!(decision.contains("root_work_ready_now(handler, &ingress.parked_turns)"));
    assert!(decision.contains(".receive_blocks(ready)"));
    for (file, source) in SOURCES {
        let direct = source.matches(".receive_blocks(").count();
        let expected = usize::from(*file == "receive.rs");
        assert_eq!(direct, expected,
            "{file}: a receive decision bypasses the ready-now predicate");
    }
    assert!(function(RECEIVE, "unsafe fn prepare_receive(")
        .contains("parked_receive_blocks(ingress, nt_handler)"));
    assert!(SOURCES.iter().any(|(file, source)| *file == "maintenance.rs"
        && source.contains("parked_receive_blocks(&mut lp.ingress, nt_handler)")));
}

#[test]
fn the_ready_now_predicate_reports_each_kind_from_its_owner() {
    let predicate = function(SERVICE, "pub(crate) unsafe fn root_work_ready_now(");
    for (field, owner) in [
        ("kept_pumps", "services.ready_identity()"),
        ("nested_runner", "nested_hosted_file_work_ready()"),
        ("add_device_child", "ParkedAddDeviceDisposition::RunChild"),
        ("deferred_start", "parked_turns::deferred_start_ready()"),
        ("queued_settlement", "queued_settlement_ready()"),
        ("kept_start_receive", "kept_start_receive_ready_identity()"),
    ] {
        assert!(predicate.contains(field), "{field} is never reported");
        assert!(predicate.contains(owner), "{field} is not read from {owner}");
    }
}
