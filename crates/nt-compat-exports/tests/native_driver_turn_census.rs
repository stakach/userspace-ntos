//! #382 step 2a: the first real root-owned turn on a driver-turn pool member.
//!
//! The state census runs executive code on the member: it installs the turn's client, saves
//! and scribbles a message through its seeded IPC buffer, and reads root's parked-turn
//! fences. Root binds the member's supervisor and the exact turn job before the native Call,
//! records the Call's entry first, and returns its run token only through the exact terminal.

const POOL: &str =
    include_str!("../../../components/ntos-executive/src/executor/native_driver_turn_pool.rs");

fn body_of<'a>(source: &'a str, declaration: &str) -> &'a str {
    let start = source.find(declaration).unwrap_or_else(|| panic!("`{declaration}`"));
    // An item ends at the closing brace at its own indentation.
    let indent = &declaration[..declaration.len() - declaration.trim_start().len()];
    let close = format!("\n{indent}}}\n");
    let end = source[start..].find(&close).expect("end of item") + start;
    &source[start..end]
}

fn ordered(body: &str, steps: &[&str]) {
    let mut last = 0;
    for step in steps {
        let at = body[last..]
            .find(step)
            .unwrap_or_else(|| panic!("`{step}` after its predecessor"));
        last += at + step.len();
    }
}

#[test]
fn root_binds_the_supervisor_and_exact_turn_before_the_call_and_settles_only_exactly() {
    let census = body_of(POOL, "    unsafe fn run_state_census(");
    ordered(
        census,
        &[
            "self.table.resume(token, ExecutorResume::UnroutedTo(executor))",
            "self.table.bind_fault(&run, binding)",
            "self.table.bind_turn_job(&run, endpoint_claim, RootTurn::StateCensus)",
            "self.table.mark_turn_call_entered(&run, job, endpoint_claim)",
            "private_transport::call_turn(",
            "private_transport::checked_reoffer(",
            "self.table.accept_turn_terminal(run, terminal)",
            "if result != u64::from(expected)",
        ],
    );
    assert!(
        !census.contains("accept_yield"),
        "a turn's run returns only through its terminal"
    );
    assert!(census.contains("TurnTerminal::uncertain(job, private_reply)"));
    // Every refusal after the token moved keeps the run; nothing retries.
    assert_eq!(
        census.matches("return self.retain_census_run(run,").count(),
        7
    );
    let start = body_of(POOL, "    pub(crate) unsafe fn start_driver_turn_pool(");
    ordered(
        start,
        &[
            "self.prove_idle_round_trip(index)",
            "self.run_state_census(index)",
        ],
    );
}

#[test]
fn the_member_runs_the_census_with_the_turns_own_client_and_refuses_other_requests() {
    let member = body_of(POOL, "pub(super) fn worker_loop(");
    assert!(member.contains("IDLE_REQUEST_INFO => (IDLE_YIELD_INFO, 0),"));
    assert!(member.contains("CENSUS_REQUEST_INFO => (CENSUS_YIELD_INFO,"));
    assert!(member.contains("_ => unsafe { core::arch::asm!(\"ud2\", options(noreturn)) },"));
    let census = body_of(POOL, "unsafe fn state_census(");
    ordered(
        census,
        &[
            "local.client_pi.store(client.pi, Ordering::Relaxed);",
            "local.scratch_base.store(client.scratch_base, Ordering::Relaxed);",
            "crate::ipc_message::SavedMessageBuffer::capture()",
            "word.write_volatile(!before)",
            "crate::service_sec_image::parked_turn_snapshot()",
        ],
    );
}

/// #382 step 2c: natively an executor parks only as a root turn, through `TurnParked` and its
/// `NoBatchDrive` attestation. The table's generic `ExecutorYield::Parked` is the host model of
/// job-less waiters and has no native producer.
#[test]
fn no_native_executor_parks_without_its_turn() {
    let executive = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../components/ntos-executive/src");
    let mut pending = vec![executive];
    while let Some(directory) = pending.pop() {
        for entry in std::fs::read_dir(&directory).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                pending.push(path);
            } else if path.extension().is_some_and(|extension| extension == "rs") {
                let source = std::fs::read_to_string(&path).unwrap();
                assert!(
                    !source.contains("ExecutorYield::Parked"),
                    "{} yields a generic park",
                    path.display()
                );
            }
        }
    }
}
