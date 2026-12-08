//! #382 step 2a: every driver-turn pool member is bound to its own fault supervisor before it
//! is activated. Without one, a fault in a pump leaves root blocked in its private Call.

const WORKER: &str =
    include_str!("../../../components/ntos-executive/src/executor/native_worker.rs");
const POOL: &str =
    include_str!("../../../components/ntos-executive/src/executor/native_driver_turn_pool.rs");
const SUPERVISOR: &str =
    include_str!("../../../components/ntos-executive/src/executor/native_supervisor.rs");
const THREAD: &str =
    include_str!("../../../components/ntos-executive/src/executor/supervisor_thread.rs");

fn body_of<'a>(source: &'a str, declaration: &str) -> &'a str {
    let start = source
        .find(declaration)
        .unwrap_or_else(|| panic!("`{declaration}`"));
    let end = source[start..].find("\n    }\n").expect("end of method") + start;
    &source[start..end]
}

#[test]
fn a_pool_member_installs_its_own_supervisor_before_activation() {
    let start = body_of(WORKER, "unsafe fn start_one(");
    let member = start
        .find(
            "NativeWorkerRole::DriverTurn(_) => (\n                        &mut worker.supervisor,",
        )
        .expect("a pool member's supervisor is owned by the member");
    let built = start
        .find("NativeSupervisorProbe::try_new_boxed_for_slot(")
        .expect("built from the member cell's own supervisor pages");
    let prepared = start
        .find("supervisor.prepare(tcb, reply)")
        .expect("prepared");
    let handler = start
        .find("tcb_set_space_r(tcb, fault_endpoint, 0, 0)")
        .expect("handler");
    let activated = start
        .find("self.table.activate_unready(")
        .expect("activation");
    assert!(member < built && built < prepared && prepared < handler && handler < activated);
    assert!(
        !start.contains("NativeWorkerRole::DriverTurn(_) =>\n                    return Err"),
        "a pool member is no longer refused a supervisor"
    );
}

#[test]
fn each_member_cell_names_its_supervisor_pages() {
    assert!(POOL.contains("supervisor: Some(slot.supervisor),"));
    let new = body_of(SUPERVISOR, "pub(crate) fn try_new_boxed_for_slot(");
    assert!(new.contains("SupervisorThread::new(slot)?"));
    let thread = body_of(THREAD, "pub(super) fn new(");
    assert!(
        thread.contains("slot.stack.len != SUPERVISOR_STACK.len"),
        "a supervisor's stack rows are sized for the typed supervisors' stack"
    );
}
