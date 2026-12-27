//! While a completion routine runs the IRP is the routine's: it may complete it again at once, or
//! hand it to another thread. `IoCompleteRequest` gives its claim up before the call and takes it
//! back only when the routine lets completion continue.

use nt_io_manager::{CompletionClaimRelease, CompletionOwnerClaim, CompletionOwnerPhase};

const DRIVER: &str = include_str!("../../../components/ntos-executive/src/driver_launch.rs");

fn function<'a>(name: &str) -> &'a str {
    let start = DRIVER.find(&format!("unsafe fn {name}("))
        .unwrap_or_else(|| panic!("missing {name}"));
    &DRIVER[start..start + DRIVER[start..].find("\n}\n").unwrap()]
}

#[test]
fn the_claim_is_lent_around_each_routine() {
    let unwind = function("unwind_hosted_irp");
    let lend = unwind.find("park_pending_irp_completion_claim(").expect("given up");
    let call = unwind.find("call_hosted_pe(completion,").unwrap();
    let stop = unwind.find("CompletionRoutineDisposition::Stop").unwrap();
    let back = unwind.find("reclaim_pending_irp_completion(").expect("taken back");
    assert!(lend < call && call < stop && stop < back);
    // Nothing of the IRP is read between the routine's STOP and the return.
    let stopped = &unwind[stop..back];
    assert!(stopped.contains("return Ok(HostedIrpUnwindOutcome::MoreProcessingRequired);"));
    assert!(!stopped.contains("read_"), "{stopped}");
    // A stopped unwind leaves no claim for its caller to release a second time.
    let complete = function("complete_hosted_irp_with_owner");
    assert!(complete.contains("unwind_hosted_irp(irp, &mut claim)"));
    assert!(!complete.contains("park_pending_irp_completion_claim("));
}

#[test]
fn only_the_same_live_node_is_taken_back() {
    let back = function("reclaim_pending_irp_completion");
    assert!(back.contains("claim_pending_irp_completion(irp)"));
    assert!(back.contains(".node == lent.node"));
    assert!(back.contains("HOSTED_IRP_STATE_MASK"), "the generation has to match");
    assert!(back.contains("panic!("), "a routine that completes and continues is a driver bug");
}

/// The routine, or the thread it gave the IRP to, can always claim the lent IRP, and the caller
/// that started the request sees the same end as without the detour.
#[test]
fn a_lent_claim_can_be_claimed_again_from_every_origin() {
    for origin in [CompletionOwnerPhase::Dispatching, CompletionOwnerPhase::StoppedDispatch,
        CompletionOwnerPhase::Pending, CompletionOwnerPhase::CancelRoutine]
    {
        let first = CompletionOwnerClaim::begin(origin).unwrap();
        for handed_off in [false, true] {
            let lent = first.release(CompletionClaimRelease::Stop, handed_off);
            let again = CompletionOwnerClaim::begin(lent).expect("claimable while lent");
            assert_eq!(again.release(CompletionClaimRelease::Terminal, false),
                first.release(CompletionClaimRelease::Terminal, handed_off), "{origin:?}");
        }
    }
}
