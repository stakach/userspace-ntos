//! #706: an occupied keyed wait/release row owns a Reply even if its current
//! effect has no timer deadline. The ordinary service-loop gate must retain it.

use nt_delay_execution::{Deadline, TimeSnapshot};
use nt_user_host::keyed_wait::{
    KeyedWaitReplyOwner, KeyedWaitReplyPhase as Phase, KeyedWaiterRecord, KeyedWaiterTable,
};

const FLOW: &str = include_str!("../../../components/ntos-executive/src/executor/flow.rs");
const EXECUTIVE: &str = include_str!("../../../components/ntos-executive/src/main.rs");
const TABLE: &str = include_str!("../src/keyed_wait.rs");

fn now() -> TimeSnapshot {
    TimeSnapshot { monotonic_100ns: 10, system_time_100ns: 10, clock_generation: 0 }
}

fn record(key: u64, identity: u64) -> KeyedWaiterRecord<u64> {
    KeyedWaiterRecord {
        key,
        reply_cap: identity + 100,
        tid: identity + 200,
        deadline: Deadline::Infinite,
        owner: KeyedWaitReplyOwner::new(identity),
        reconcile_at_100ns: 0,
    }
}

fn retained(table: &KeyedWaiterTable<u64>, phase: Phase) {
    assert_eq!(table.stats().0, 1, "the exact Reply still has a root row");
    assert_eq!(table.record(0).unwrap().owner.phase(), phase);
    assert!(table.has_retained_reply(), "{phase:?} retains its Reply without requiring a deadline");
}

#[test]
fn wait_and_release_tables_retain_no_deadline_effects() {
    let mut wait = KeyedWaiterTable::new();
    let mut release = KeyedWaiterTable::new();
    assert!(!wait.has_retained_reply());
    assert!(!release.has_retained_reply());
    assert!(wait.park(record(1, 11)));
    assert!(release.park(record(2, 22)));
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
fn acknowledged_effects_remain_owned_until_exact_retirement() {
    let mut wait = KeyedWaiterTable::new();
    assert!(wait.park(record(3, 33)));
    assert!(wait.begin_send(0, 33).is_some());
    assert!(wait.finish_send(0, 33, true, 20).is_some());
    retained(&wait, Phase::SendAcknowledged);
    assert!(wait.retire_acknowledged_send(0, 34).is_none(), "stale identity is not retirement");
    retained(&wait, Phase::SendAcknowledged);
    assert!(wait.retire_acknowledged_send(0, 33).is_some());
    assert_eq!(wait.stats().0, 0);
    assert!(!wait.has_retained_reply(), "exact send retirement clears the veto");

    let mut release = KeyedWaiterTable::new();
    assert!(release.park(record(4, 44)));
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
    assert_eq!(release.stats().0, 0);
    assert!(!release.has_retained_reply(), "exact cancel retirement clears the veto");
}

fn function<'a>(source: &'a str, declaration: &str) -> &'a str {
    let start = source.find(declaration).unwrap_or_else(|| panic!("missing {declaration}"));
    let open = start + source[start..].find('{').expect("function body");
    let mut depth = 0;
    for (offset, byte) in source.as_bytes()[open..].iter().enumerate() {
        match byte {
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 { return &source[start..=open + offset]; }
            }
            _ => {}
        }
    }
    panic!("unterminated {declaration}");
}

#[test]
fn ordinary_gate_checks_both_retained_reply_tables_independent_of_deadline() {
    let gate = function(FLOW, "pub(super) unsafe fn quiesce_if_all_live_parked(");
    assert!(gate.contains("&& !keyed_wait_reconciliation_outstanding()"),
        "RED: ordinary quiescence currently ignores occupied keyed Reply rows");
    let helper = function(EXECUTIVE, "fn keyed_wait_reconciliation_outstanding(");
    assert!(helper.contains("KEYED_WAITERS") && helper.contains("KEYED_RELEASE_WAITERS"),
        "wait and release sides must both veto quiescence");
    assert_eq!(helper.matches("has_retained_reply()").count(), 2,
        "the gate must inspect occupied rows, including no-deadline effects");
    assert!(TABLE.contains("pub fn has_retained_reply(&self) -> bool"),
        "the Reply owner needs a pure occupied-row query");
}
