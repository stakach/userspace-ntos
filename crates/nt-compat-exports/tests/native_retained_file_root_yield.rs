//! #382: the detached File row may keep an exact parentless scheduler restore.
//! The pure settlement policy is exercised in nt-component-suspension. These
//! source guards join that policy to the existing native owner and retention path;
//! they do not claim to execute or reproduce a native physical restore refusal.

const FILE: &str = include_str!("../../../components/ntos-executive/src/driver_launch.rs");
const SERVICE: &str = include_str!("../../../components/ntos-executive/src/hosted_service_continuation.rs");
const SCHEDULER: &str = include_str!("../../../components/ntos-executive/src/component_scheduler.rs");
const OWNERS: &str = include_str!("../../../components/ntos-executive/src/hosted_file_owners.rs");
const DISPATCH: &str = include_str!("../../../components/ntos-executive/src/hosted_file_dispatch.rs");

fn body<'a>(source: &'a str, marker: &str) -> &'a str {
    let start = source.find(marker).unwrap_or_else(|| panic!("missing {marker}"));
    let open = start + source[start..].find('{').expect("function body");
    let mut depth = 0;
    for (offset, byte) in source[open..].bytes().enumerate() {
        match byte {
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 { return &source[open..=open + offset]; }
            }
            _ => {}
        }
    }
    panic!("unclosed {marker}");
}

#[test]
fn only_explicit_retained_file_dispatch_can_supply_root_restore_witness() {
    let retained = FILE.split_once("(Some(FilePumpMode::Retained), owner) => {").unwrap().1
        .split_once("(None, Some(owner)) =>").unwrap().0;
    let call = retained.find("settle_for_retained_file_owner(").expect("explicit File root settlement adapter");
    assert!(retained.contains("entry_file_wait"));
    assert!(retained[call..].contains("entry_file_wait"),
        "the exact captured File witness, not a capability or mode alone, must reach settlement");
    assert_eq!(FILE.matches("settle_for_retained_file_owner(").count(), 1,
        "no other File dispatch route gains this handoff");

    let capture = body(OWNERS, "pub(super) fn entry_file_wait_owner(");
    assert!(capture.contains("row.caller == caller") && capture.contains("owner.matches(row)"));
    let matches = body(OWNERS, "fn matches(self, row: &Row)");
    for proof in ["row.id == self.row", "row.irp_id == Some(self.irp)", "Flight::Dispatch",
        "row.payload.is_none()", "authority.instance == self.instance", "row.live_route()"] {
        assert!(matches.contains(proof), "missing existing exact File proof: {proof}");
    }
}

#[test]
fn retained_root_restore_requires_a_current_row_and_exact_physical_restore() {
    let settle = body(SERVICE, "fn settle_for_retained_file_owner(");
    let proof = body(SERVICE, "fn retained_root_restore_exact(");
    assert!(settle.contains("retained_root_restore_exact("));
    assert!(settle.contains("settle_unfinished_with_root_retry("));
    assert!(settle.contains("settle_for_file_owner(pump)"),
        "every other pump keeps its existing wait/wall/terminal settlement");
    assert!(proof.contains("pump.retained_scheduler_restore()"));
    let restore = body(SCHEDULER, "unsafe fn retained_scheduler_restore(");
    let both = format!("{settle}
{proof}
{restore}");
    for required in [".owner.current()", ".parent.is_none()", "SchedulerYieldRetained",
        "retry_progress()", "PendingSchedulerProgress::Restore", "child_work_identity()",
        "ticket.identity().dispatch()", "restore_ready_ticket(ticket)",
        "ticket_matches_channel(", "runtime::dispatch(",
        "pending.entered.route", "runtime::channel_route(&pending.entered.channel)",
        "runtime::current_reply(", "running_lane().is_none()", "is_root_executor()",
        "dispatcher_bootstrap::is_owned()", "root_wait_may_block()", "has_outer_parent()",
        "continuing().is_some()", "component_scheduler::is_active()"] {
        assert!(both.contains(required), "missing exact asynchronous admission proof: {required}");
    }
    for effect in ["retry_child_work(", "resume_scheduler_yield(", "restore_pending_ticket(",
        "reply_parked_syscall(", "root_progress_pass("] {
        assert!(!proof.contains(effect) && !restore.contains(effect),
            "the witness must not execute the retained owner: {effect}");
    }
}

#[test]
fn returned_file_continuation_still_uses_the_existing_exact_row_and_resume_key() {
    let inner = body(FILE, "unsafe fn dispatch_irp_for_instance_exact_inner(");
    let handoff = inner.split_once("if has_child_handoff {").unwrap().1;
    let suspend = handoff.find("continuation.suspend_bindings()").unwrap();
    let deposit = handoff.find("*slot = Some(continuation)").unwrap();
    assert!(suspend < deposit);
    assert!(body(DISPATCH, "fn yielded(").contains("ExternalFileIrpPumpKey::new(&invocation, continuation.epoch())"));
    let defer = body(OWNERS, "fn dispatch_deferring_with(");
    let retain = defer.find("defer_pump(irp_id, invocation, key, continuation, scope)").unwrap();
    let outstanding = defer[retain..].find("DispatchResult::Outstanding { irp_id }").unwrap();
    assert!(outstanding > 0);
    let row = body(OWNERS, "fn defer_pump(");
    assert!(row.contains("suspend_dispatch_for_pump(irp_id, invocation, key, continuation, None)"));
    assert!(row.contains("KeptFilePump::DeferredCompletion"));
    let resume = body(OWNERS, "pub(super) fn resume_dispatch_from_pump(");
    assert!(resume.contains("Flight::PumpSuspended") && resume.contains("!live_route(id)"));
    assert!(resume.contains("invocation.resume(key)") && resume.contains("Flight::Dispatch"));
}
