//! #382 S4c: when no AddDevice step is selected, the parked AddDevice owner can only be absent.
//!
//! run_one_pending_add_device_child_step returns None only when no driver-start and no
//! rebalance batch is in the AddDevice wait stage. A parked owner is exactly a batch in that
//! stage, so the branch never sees one. The only stop there is lost root bookkeeping.

const MAINTENANCE: &str =
    include_str!("../../../components/ntos-executive/src/executor/maintenance.rs");
const SERVICE: &str =
    include_str!("../../../components/ntos-executive/src/service_sec_image.rs");

fn body<'a>(source: &'a str, declaration: &str) -> &'a str {
    let at = source.find(declaration).unwrap_or_else(|| panic!("`{declaration}`"));
    let end = source[at..].find("\n}\n").expect("end of item") + at;
    &source[at..end]
}

#[test]
fn an_unselected_step_stops_only_for_an_absent_owner() {
    let at = MAINTENANCE.find("            selected else {\n").expect("the unselected branch");
    let branch = &MAINTENANCE[at..at + 700];
    assert!(
        branch.contains("if !root_add_device_owner_exact_present(&nt_handler, owner) {"),
        "the branch stops only when the owner is absent:\n{branch}"
    );
    assert!(
        !branch.contains("root_add_device_still_parked("),
        "a parked owner is impossible here, so the branch must not test for one:\n{branch}"
    );
    assert!(branch.contains("b\"add-device-owner-absent\""), "the stop names an absent owner");
    assert!(!MAINTENANCE.contains("b\"add-device-owner-changed\""));
}

/// The invariant the branch relies on: no step is selected only when no batch of either kind
/// is in the AddDevice wait stage.
#[test]
fn no_step_is_selected_only_when_no_batch_waits_in_add_device() {
    let step = body(SERVICE, "unsafe fn run_one_pending_add_device_child_step(");
    // Every other `return None` is inside a scan's find_map closure, where it skips a slot.
    let mut outside = step.to_string();
    while let Some(open) = outside.find("find_map(|slot| {") {
        let close = outside[open..].find("\n        })\n").expect("end of scan") + open;
        outside.replace_range(open..close, "");
    }
    assert!(!outside.contains("return None"), "no early None from the function:\n{outside}");
    assert_eq!(step.matches("selected?;").count(), 1, "one None exit, after both scans");
    let driver_scan = step
        .find("pending.batch.wait_stage() == hosted_pnp_start::HostedPnpWaitStage::AddDevice")
        .expect("driver-start batches are selected by AddDevice stage");
    let rebalance_scan = step
        .find("batch.add_device_wait_stage().then_some(")
        .expect("rebalance batches are selected by AddDevice stage");
    let exit = step.find("selected?;").unwrap();
    assert!(driver_scan < rebalance_scan && rebalance_scan < exit);
    let parked = body(SERVICE, "fn root_add_device_still_parked(");
    assert!(
        parked.contains("pending.batch.wait_stage() == hosted_pnp_start::HostedPnpWaitStage::AddDevice")
            && parked.contains("batch.add_device_wait_stage()"),
        "a parked owner is a batch in the same AddDevice stage:\n{parked}"
    );
}
