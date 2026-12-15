//! #714: a queued callback's retained service wait has a selectable physical identity.
//! Compile the production identity method against move-only wait stand-ins. The wake token is
//! checked by the scheduler's readiness predicate, while this selector binds the saved receive.

use std::process::Command;

const SCHEDULER: &str =
    include_str!("../../../components/ntos-executive/src/component_scheduler.rs");

fn method(source: &str, declaration: &str) -> String {
    let start = source.find(declaration).expect("production identity method");
    let open = start + source[start..].find('{').expect("method body");
    let mut depth = 0;
    for (offset, byte) in source.as_bytes()[open..].iter().enumerate() {
        match byte {
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 {
                    return source[start..=open + offset].replace("pub(super) ", "");
                }
            }
            _ => {}
        }
    }
    panic!("unterminated identity method");
}

#[test]
fn retained_wait_identity_matches_its_saved_receive() {
    let mut fixture = String::from(r#"
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Route(u64);
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Dispatch(u64);
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct ChildWorkPhysicalIdentity {
    route: Route, dispatch: Dispatch, reply_cap: u64, tcb: u64, pml4: u64, shared_va: u64,
}
#[derive(Clone, Copy)]
struct Wait { route: Route, dispatch: Dispatch, reply: u64, token: u64 }
struct Channel {
    ingress_route: Option<Route>, reply_cap: u64, tcb: u64, pml4: u64, shared_va: u64,
}
struct Result { reply_cap: u64, service_wait_yield: Option<Wait> }
impl Result {
    fn is_service_wait_yield(&self) -> bool { self.service_wait_yield.is_some() }
    fn is_nested_acknowledged_wait_yield(&self) -> bool { self.service_wait_yield.is_some() }
}
struct Entered { channel: Channel, route: Option<Route>, result: Result }
struct PendingChild { channel: Channel, dispatch: Dispatch, result: Result }
struct PendingYield { entered: Entered, dispatch: Option<Dispatch> }
struct PendingWait { entered: Entered, wait: Wait }
struct PendingNestedWait { entered: Entered, wait: Wait, retryable: bool }
enum HostedPumpRestore {
    ChildWorkReady { result: Result, channel: Channel, dispatch: Dispatch },
    ChildWorkPending(PendingChild),
    SchedulerYieldRetained(PendingYield),
    ParkedDispatchWait(PendingWait),
    NestedAcknowledgedWait(PendingNestedWait),
}
impl HostedPumpRestore {
"#);
    fixture.push_str(&method(SCHEDULER,
        "    pub(super) fn child_work_identity(&self) -> Option<ChildWorkPhysicalIdentity>"));
    fixture.push_str(r#"
}
fn entered(route: u64, ingress: u64, result_reply: u64, channel_reply: u64, wait: Wait) -> Entered {
    Entered {
        route: Some(Route(route)),
        channel: Channel { ingress_route: Some(Route(ingress)), reply_cap: channel_reply,
            tcb: 7, pml4: 8, shared_va: 9 },
        result: Result { reply_cap: result_reply, service_wait_yield: Some(wait) },
    }
}
#[test]
fn exact_ordinary_and_nested_waits_are_selectable() {
    let wait = Wait { route: Route(22), dispatch: Dispatch(641), reply: 81955, token: 35 };
    let expected = Some(ChildWorkPhysicalIdentity { route: wait.route, dispatch: wait.dispatch,
        reply_cap: wait.reply, tcb: 7, pml4: 8, shared_va: 9 });
    let ordinary = HostedPumpRestore::ParkedDispatchWait(PendingWait {
        entered: entered(22, 22, 81955, 81955, wait), wait });
    assert_eq!(ordinary.child_work_identity(), expected);
    let nested = HostedPumpRestore::NestedAcknowledgedWait(PendingNestedWait {
        entered: entered(22, 22, 81955, 81955, wait), wait, retryable: true });
    assert_eq!(nested.child_work_identity(), expected);
}
#[test]
fn mismatched_or_uncertain_waits_have_no_selector() {
    let wait = Wait { route: Route(22), dispatch: Dispatch(641), reply: 81955, token: 35 };
    for entered in [entered(23, 22, 81955, 81955, wait),
        entered(22, 23, 81955, 81955, wait),
        entered(22, 22, 81954, 81955, wait),
        entered(22, 22, 81955, 81954, wait)] {
        assert_eq!(HostedPumpRestore::ParkedDispatchWait(PendingWait { entered, wait })
            .child_work_identity(), None);
    }
    let stale = Wait { token: 34, ..wait };
    let stale_entry = entered(22, 22, 81955, 81955, stale);
    assert_eq!(HostedPumpRestore::ParkedDispatchWait(PendingWait { entered: stale_entry, wait })
        .child_work_identity(), None, "the saved result's token must match the held wait");
    let current_entry = entered(22, 22, 81955, 81955, wait);
    assert_eq!(HostedPumpRestore::NestedAcknowledgedWait(PendingNestedWait {
        entered: current_entry, wait, retryable: false }).child_work_identity(), None);
}
"#);
    let directory = std::env::temp_dir().join(format!("nt-queued-wait-identity-{}",
        std::process::id()));
    std::fs::create_dir_all(&directory).unwrap();
    struct Remove(std::path::PathBuf);
    impl Drop for Remove {
        fn drop(&mut self) { let _ = std::fs::remove_dir_all(&self.0); }
    }
    let _remove = Remove(directory.clone());
    let input = directory.join("fixture.rs");
    let binary = directory.join("fixture-tests");
    std::fs::write(&input, fixture).unwrap();
    let compiled = Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .args(["--edition=2021", "--test", "-Awarnings"])
        .arg(&input).arg("-o").arg(&binary).output().unwrap();
    assert!(compiled.status.success(), "identity fixture compile:\n{}",
        String::from_utf8_lossy(&compiled.stderr));
    let run = Command::new(&binary).output().unwrap();
    assert!(run.status.success(), "identity fixture RED:\n{}{}",
        String::from_utf8_lossy(&run.stdout), String::from_utf8_lossy(&run.stderr));
    assert!(String::from_utf8_lossy(&run.stdout).contains("2 passed"));
}
