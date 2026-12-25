use super::*;
use crate::process_identity::{ProcessGeneration, ProcessIdentity};
use crate::thread_binding::ThreadBinding;
use crate::win32k_dispatch_outcome::Win32kPreEntryBusyStage;
use nt_user_callback::SharedPageClientIdentity;

fn owner() -> (nt_process::ProcessManager, ThreadBinding<()>, ProviderLogicalCaller) {
    let mut pm = nt_process::ProcessManager::new();
    let pid = pm.create_process("exit.exe", None, None);
    let tid = pm.create_thread(pid, 0x1000, 0, false).unwrap();
    let binding = ThreadBinding {
        pi: 7,
        process: ProcessIdentity { pid, generation: ProcessGeneration::Hosted(13) },
        tid: u64::from(tid), badge: 51, role: (), tcb: 0x1200, reservations: None,
    };
    let caller = ProviderLogicalCaller::capture(binding, pm.thread_lifetime(tid).unwrap()).unwrap();
    (pm, binding, caller)
}

fn identity(caller: ProviderLogicalCaller, dispatch_id: u64) -> SharedPageProvisionalIdentity {
    SharedPageProvisionalIdentity {
        dispatch_id,
        client: SharedPageClientIdentity {
            pi: caller.pi() as u32,
            pid: u64::from(caller.process().pid), generation: 13,
            tid: u64::from(caller.thread().thread_id()),
            badge: caller.badge(), tcb: caller.tcb(),
        },
        request_ssn: 0, request_kind: 0x57,
    }
}

fn busy(receipt: Option<SharedPageProvisionalIdentity>) -> Win32kDispatchWithReceipt {
    Win32kDispatchWithReceipt {
        outcome: Win32kDispatchOutcome::Known {
            value: u64::from(nt_process::STATUS_DEVICE_BUSY), completed: false,
        },
        dispatch_return: None,
        pre_entry_busy: receipt.map(|identity| Win32kPreEntryBusyReceipt {
            identity, stage: Win32kPreEntryBusyStage::PageReservation,
        }),
    }
}

fn executive_job_identity(dispatch_id: u64) -> SharedPageProvisionalIdentity {
    SharedPageProvisionalIdentity {
        dispatch_id,
        client: SharedPageClientIdentity {
            pi: 7, pid: 0, generation: 0, tid: 0, badge: 0, tcb: 0,
        },
        request_ssn: 0x11bb, request_kind: 1,
    }
}

#[test]
fn job_membership_retries_only_its_own_typed_preentry_refusal() {
    let (_, _, caller) = owner();
    let mut rows = PsExitRetries::new();
    rows.prepare(caller, 0x8000).unwrap();
    let first = executive_job_identity(71);
    assert_eq!(rows.observe_membership_dispatch(caller, 0x8000, first,
        busy(Some(first)), false, false), Ok(PsExitPhase::MembershipNoEffectBusy));
    let sequence = rows.ready_identity(true);
    let second = executive_job_identity(72);
    assert_eq!(rows.observe_membership_dispatch(caller, 0x8000, second,
        busy(Some(second)), false, false), Ok(PsExitPhase::MembershipNoEffectBusy));
    assert_eq!(rows.ready_identity(true), sequence);
    let success = Win32kDispatchWithReceipt {
        outcome: Win32kDispatchOutcome::Known { value: 0, completed: true },
        dispatch_return: None, pre_entry_busy: None,
    };
    assert_eq!(rows.observe_membership_dispatch(caller, 0x8000,
        executive_job_identity(73), success, true, true), Ok(PsExitPhase::ProviderReady));
    assert_eq!(rows.ready_identity(true), None);

    let mut wrong = PsExitRetries::new();
    wrong.prepare(caller, 0x8000).unwrap();
    assert_eq!(wrong.observe_membership_dispatch(caller, 0x8000, first,
        busy(Some(second)), false, false), Ok(PsExitPhase::MembershipUncertain));
    assert_eq!(wrong.ready_identity(true), None);
}

#[test]
fn two_exact_preentry_refusals_keep_one_completed_membership_phase() {
    let (_, _, caller) = owner();
    let mut rows = PsExitRetries::new();
    assert_eq!(rows.prepare(caller, 0x8000), Ok(PsExitPhase::MembershipPending));
    assert_eq!(rows.membership_result(caller, 0x8000, true), Ok(()));
    assert_eq!(rows.prepare(caller, 0x8000), Ok(PsExitPhase::ProviderReady));
    let first = identity(caller, 101);
    assert_eq!(rows.observe_dispatch(caller, 0x8000, first,
        busy(Some(first)), false, false), Ok(PsExitPhase::ProviderNoEffectBusy));
    let sequence = rows.ready_identity(true).unwrap();
    assert_eq!(rows.ready_identity(false), None);
    assert_eq!(rows.prepare(caller, 0x8000), Ok(PsExitPhase::ProviderNoEffectBusy));
    let second = identity(caller, 102);
    assert_eq!(rows.observe_dispatch(caller, 0x8000, second,
        busy(Some(second)), false, false), Ok(PsExitPhase::ProviderNoEffectBusy));
    assert_eq!(rows.ready_identity(true), Some(sequence),
        "a repeated refusal must not create an unlimited root-poll identity");
    let returned = Win32kDispatchWithReceipt {
        outcome: Win32kDispatchOutcome::Known { value: 0, completed: true },
        dispatch_return: None, pre_entry_busy: None,
    };
    assert_eq!(rows.observe_dispatch(caller, 0x8000, identity(caller, 103),
        returned, true, true), Ok(PsExitPhase::ClearProcessState));
    assert_eq!(rows.retire(caller, 0x8000), Ok(()));
    assert_eq!(rows.ready_identity(true), None);
}

#[test]
fn wrong_receipt_numeric_only_and_entered_busy_never_authorize_retry() {
    let (_, _, caller) = owner();
    for (observed, entered) in [
        (busy(None), false),
        (busy(Some(identity(caller, 202))), false),
        (busy(Some(identity(caller, 201))), true),
    ] {
        let mut rows = PsExitRetries::new();
        rows.prepare(caller, 0x8000).unwrap();
        rows.membership_result(caller, 0x8000, true).unwrap();
        assert_eq!(rows.observe_dispatch(caller, 0x8000, identity(caller, 201),
            observed, entered, false), Ok(PsExitPhase::ProviderEntered));
        assert_eq!(rows.ready_identity(true), None);
        assert_eq!(rows.observe_dispatch(caller, 0x8000, identity(caller, 203),
            busy(Some(identity(caller, 203))), false, false), Err(PsExitError::WrongPhase));
    }
}

#[test]
fn replacement_process_thread_badge_or_tcb_cannot_claim_the_row() {
    let (mut pm, binding, caller) = owner();
    let other_tid = pm.create_thread(binding.process.pid, 0x2000, 0, false).unwrap();
    let new_generation = ProviderLogicalCaller::capture(ThreadBinding {
        process: ProcessIdentity { generation: ProcessGeneration::Hosted(14), ..binding.process },
        ..binding
    }, pm.thread_lifetime(binding.tid as u32).unwrap()).unwrap();
    let alternatives = [
        ProviderLogicalCaller::capture(ThreadBinding {
            tid: u64::from(other_tid), ..binding
        }, pm.thread_lifetime(other_tid).unwrap()).unwrap(),
        ProviderLogicalCaller::capture(ThreadBinding { badge: 52, ..binding },
            pm.thread_lifetime(binding.tid as u32).unwrap()).unwrap(),
        ProviderLogicalCaller::capture(ThreadBinding { tcb: 0x1201, ..binding },
            pm.thread_lifetime(binding.tid as u32).unwrap()).unwrap(),
    ];
    let mut rows = PsExitRetries::new();
    rows.prepare(caller, 0x8000).unwrap();
    assert_eq!(rows.exact(new_generation, 0x8000), None);
    assert_eq!(rows.prepare(new_generation, 0x8000), Ok(PsExitPhase::MembershipPending),
        "a new process generation may own only a new row, never the old one");
    assert_eq!(rows.exact(caller, 0x8000).unwrap().caller, caller);
    for replacement in alternatives {
        assert_eq!(rows.prepare(replacement, 0x8000), Err(PsExitError::ForeignCaller));
        assert_eq!(rows.exact(replacement, 0x8000), None);
    }
}

fn returned(value: u64) -> Win32kDispatchWithReceipt {
    Win32kDispatchWithReceipt {
        outcome: Win32kDispatchOutcome::Known { value, completed: true },
        dispatch_return: None, pre_entry_busy: None,
    }
}

#[test]
fn a_thread_exit_refused_before_entry_is_kept_until_it_returns() {
    let (_, _, caller) = owner();
    let mut rows = PsExitRetries::new();
    rows.prepare_thread(caller, 0x9000).unwrap();
    assert_eq!(rows.ready_identity(true), None, "nothing was refused yet");
    let first = identity(caller, 301);
    assert_eq!(rows.observe_thread_dispatch(caller, 0x9000, first,
        busy(Some(first)), false, false), Ok(PsThreadExitOutcome::NoEffectBusy));
    let sequence = rows.ready_identity(true);
    assert!(sequence.is_some());
    assert_eq!(rows.ready_identity(false), None);

    rows.prepare_thread(caller, 0x9000).unwrap();
    let second = identity(caller, 302);
    assert_eq!(rows.observe_thread_dispatch(caller, 0x9000, second,
        busy(Some(second)), false, false), Ok(PsThreadExitOutcome::NoEffectBusy));
    assert_eq!(rows.ready_identity(true), sequence,
        "a repeated refusal must not create an unlimited root-poll identity");

    rows.prepare_thread(caller, 0x9000).unwrap();
    assert_eq!(rows.observe_thread_dispatch(caller, 0x9000, identity(caller, 303),
        returned(0), true, true), Ok(PsThreadExitOutcome::Exited));
    assert!(rows.is_empty());
}

#[test]
fn an_entered_uncertain_or_refused_thread_exit_is_never_repeated() {
    let (_, _, caller) = owner();
    let named = identity(caller, 311);
    for (observed, entered, outcome) in [
        (busy(None), false, PsThreadExitOutcome::Entered),
        (busy(Some(identity(caller, 312))), false, PsThreadExitOutcome::Entered),
        (busy(Some(named)), true, PsThreadExitOutcome::Entered),
        (returned(0xc000_0001), true, PsThreadExitOutcome::Refused(0xc000_0001)),
    ] {
        let mut rows = PsExitRetries::new();
        rows.prepare_thread(caller, 0x9000).unwrap();
        assert_eq!(rows.observe_thread_dispatch(
            caller, 0x9000, named, observed, entered, false), Ok(outcome));
        assert_eq!(rows.ready_identity(true), None);
        assert!(rows.is_empty());
    }
}

#[test]
fn each_thread_of_a_process_owns_its_own_refused_exit() {
    let (mut pm, binding, caller) = owner();
    let tid = pm.create_thread(binding.process.pid, 0x2000, 0, false).unwrap();
    let peer = ProviderLogicalCaller::capture(
        ThreadBinding { tid: u64::from(tid), badge: 52, tcb: 0x1300, ..binding },
        pm.thread_lifetime(tid).unwrap(),
    ).unwrap();
    let mut rows = PsExitRetries::new();
    for (caller, expected, dispatch) in [(caller, 0x9000, 321), (peer, 0xa000, 322)] {
        rows.prepare_thread(caller, expected).unwrap();
        let named = identity(caller, dispatch);
        assert_eq!(rows.observe_thread_dispatch(caller, expected, named,
            busy(Some(named)), false, false), Ok(PsThreadExitOutcome::NoEffectBusy));
    }
    assert_eq!(rows.nth_refused_thread(0), Some((caller, 0x9000)));
    assert_eq!(rows.nth_refused_thread(1), Some((peer, 0xa000)));
    rows.retire_thread(caller, 0x9000);
    assert_eq!(rows.nth_refused_thread(0), Some((peer, 0xa000)));
    assert_eq!(rows.nth_refused_thread(1), None);
}
