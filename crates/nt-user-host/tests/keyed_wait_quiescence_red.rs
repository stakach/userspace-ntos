//! #706: every occupied keyed wait/release row retains an exact owner, including
//! phases with no timer deadline and object-pin settlement after Reply Free.

use nt_delay_execution::{Deadline, TimeSnapshot};
use nt_user_host::keyed_event::{KeyedEventRendezvous, KeyedEventSide};
use nt_user_host::keyed_wait::{
    KeyedWaitReplyOwner, KeyedWaitReplyPhase as Phase, KeyedWaiterRecord, KeyedWaiterTable,
};
use nt_user_host::process_identity::{ProcessGeneration, ProcessIdentity};

fn now() -> TimeSnapshot {
    TimeSnapshot { monotonic_100ns: 10, system_time_100ns: 10, clock_generation: 0 }
}

fn record(key: u64, identity: u64, side: KeyedEventSide) -> KeyedWaiterRecord<u64> {
    KeyedWaiterRecord {
        rendezvous: KeyedEventRendezvous::admit(71, ProcessIdentity {
            pid: 23, generation: ProcessGeneration::Hosted(73),
        }, key * 2, 3, side).unwrap(),
        reply_cap: identity + 100,
        tid: identity + 200,
        deadline: Deadline::Infinite,
        owner: KeyedWaitReplyOwner::new(identity),
        reconcile_at_100ns: 0,
    }
}

fn retained(table: &KeyedWaiterTable<u64>, phase: Phase) {
    assert_eq!(table.stats().0, 1, "the exact owner still has a root row");
    assert_eq!(table.record(0).unwrap().owner.phase(), phase);
    assert!(table.has_retained(), "{phase:?} retains its owner without requiring a deadline");
}

#[test]
fn wait_and_release_tables_retain_no_deadline_effects() {
    let mut wait = KeyedWaiterTable::new();
    let mut release = KeyedWaiterTable::new();
    assert!(!wait.has_retained());
    assert!(!release.has_retained());
    assert!(wait.park(record(1, 11, KeyedEventSide::Wait)));
    assert!(release.park(record(2, 22, KeyedEventSide::Release)));
    assert_eq!(wait.next_deadline(now()), None, "an infinite wait has no timer");
    assert_eq!(release.next_deadline(now()), None);
    retained(&wait, Phase::Parked);
    retained(&release, Phase::Parked);

    assert!(wait.begin_send(0, 11).is_some());
    retained(&wait, Phase::SendEntered);
    assert_eq!(wait.next_deadline(now()), None, "entered send is still owned");
    assert!(wait.finish_send(0, 11, false, 20).is_none());
    retained(&wait, Phase::SendUncertain);
    assert_eq!(wait.next_deadline(now()), None, "uncertain send cannot be replayed");

    assert!(release.begin_cancel(0, 22).is_some());
    retained(&release, Phase::CancelEntered);
    assert_eq!(release.next_deadline(now()), None, "entered cancel is still owned");
    assert!(release.finish_cancel(0, 22, false).is_none());
    retained(&release, Phase::CancelUncertain);
    assert_eq!(release.next_deadline(now()), None, "uncertain cancel cannot be replayed");
}

#[test]
fn acknowledged_effects_and_object_only_tails_remain_owned_until_exact_retirement() {
    let mut wait = KeyedWaiterTable::new();
    assert!(wait.park(record(3, 33, KeyedEventSide::Wait)));
    assert!(wait.begin_send(0, 33).is_some());
    assert!(wait.finish_send(0, 33, true, 20).is_some());
    retained(&wait, Phase::SendAcknowledged);
    assert!(wait.retire_acknowledged_send(0, 34).is_none(), "stale identity is not retirement");
    retained(&wait, Phase::SendAcknowledged);
    assert!(wait.retire_acknowledged_send(0, 33).is_some());
    retained(&wait, Phase::ObjectReferencePending);
    assert!(wait.begin_object_release(0, 33));
    retained(&wait, Phase::ObjectReleaseEntered);
    assert_eq!(wait.next_deadline(now()), None, "an entered decrement is not replayable");
    assert!(!wait.retire_object_reference(0, 34));
    retained(&wait, Phase::ObjectReleaseEntered);
    assert!(wait.defer_object_reference(0, 33, 25));
    retained(&wait, Phase::ObjectReferencePending);
    assert!(wait.begin_object_release(0, 33));
    assert!(wait.retire_object_reference(0, 33));
    assert_eq!(wait.stats().0, 0);
    assert!(!wait.has_retained(), "exact object retirement clears the veto");

    let mut release = KeyedWaiterTable::new();
    assert!(release.park(record(4, 44, KeyedEventSide::Release)));
    assert!(release.begin_cancel(0, 44).is_some());
    assert!(release.private_delete_no_effect(0, 44));
    retained(&release, Phase::PrivateDeleteReady);
    assert!(release.enter_private_delete(0, 44));
    retained(&release, Phase::CancelEntered);
    assert!(release.acknowledge_private_delete(0, 44, 30));
    retained(&release, Phase::PrivateDeleted);
    assert!(release.enter_private_retype(0, 44));
    retained(&release, Phase::PrivateRetypeEntered);
    assert!(release.private_retype_uncertain(0, 44));
    retained(&release, Phase::PrivateRetypeUncertain);
    assert!(release.acknowledge_private_retype(0, 44, 40));
    retained(&release, Phase::CancelAcknowledged);
    assert!(release.finish_cancel(0, 45, true).is_none(), "stale identity is not retirement");
    retained(&release, Phase::CancelAcknowledged);
    assert!(release.finish_cancel(0, 44, true).is_some());
    retained(&release, Phase::ObjectReferencePending);
    assert!(release.begin_object_release(0, 44));
    retained(&release, Phase::ObjectReleaseEntered);
    assert_eq!(release.next_deadline(now()), None);
    assert!(release.retire_object_reference(0, 44));
    assert_eq!(release.stats().0, 0);
    assert!(!release.has_retained(), "exact cancelled object retirement clears the veto");
}
