use super::*;
use QueuedCallbackOccupancy::{Absent, Parked, Quarantined, Resuming};

/// A pump with a physical Reply and a parked parent, neither copyable.
#[derive(Debug, Eq, PartialEq)]
struct Pump {
    reply: u64,
    parent: Option<alloc::boxed::Box<u64>>,
}

/// The authenticated witness at quarantine: claim generation, lane, epoch and Reply.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Witness {
    sequence: u64,
    lane: u32,
    generation: u64,
    epoch: u64,
    reply: u64,
}

const WITNESS: Witness = Witness { sequence: 5, lane: 2, generation: 7, epoch: 41, reply: 79 };

fn pump() -> Pump { Pump { reply: 79, parent: Some(alloc::boxed::Box::new(3)) } }

fn quarantined() -> QueuedCallbackContinuation<Pump, Witness> {
    let mut row = QueuedCallbackContinuation::new();
    row.retain(pump()).unwrap();
    let resumed = row.begin_resume().expect("parked pump");
    row.quarantine_resume(resumed, WITNESS).unwrap();
    row
}

#[test]
fn quarantined_row_retains_its_pump_reply_parent_and_witness() {
    let row = quarantined();
    assert_eq!(row.occupancy(), Quarantined);
    assert_eq!(row.quarantine_witness(), Some(&WITNESS));
    match &row {
        QueuedCallbackContinuation::Quarantined { pump, witness } => {
            assert_eq!(pump.reply, 79, "the physical Reply stays with the row");
            assert_eq!(pump.parent.as_deref(), Some(&3), "the parked parent stays owned");
            assert_eq!(witness.reply, pump.reply);
        }
        other => panic!("not quarantined: {other:?}"),
    }
}

#[test]
fn quarantined_row_has_no_redispatch_retry_or_release_path() {
    let mut row = quarantined();
    assert!(row.parked().is_none(), "the root is never offered a quarantined pump");
    assert!(row.begin_resume().is_none(), "no resume or retry can take the pump");
    assert_eq!(row.occupancy(), Quarantined, "a refused resume leaves the row unchanged");
    let stale = Pump { reply: 80, parent: None };
    assert_eq!(row.retain(stale), Err(Pump { reply: 80, parent: None }),
        "a second callback entry cannot replace the retained pump");
    assert!(row.settle_resume(Pump { reply: 81, parent: None }).is_err());
    let foreign = Witness { sequence: 6, ..WITNESS };
    assert!(row.quarantine_resume(Pump { reply: 82, parent: None }, foreign).is_err(),
        "a foreign generation cannot overwrite the recorded witness");
    assert_eq!(row.quarantine_witness(), Some(&WITNESS));
    assert!(!row.is_resuming());
}

#[test]
fn only_a_resuming_row_can_enter_quarantine() {
    let mut absent: QueuedCallbackContinuation<Pump, Witness> = QueuedCallbackContinuation::new();
    assert!(absent.quarantine_resume(pump(), WITNESS).is_err(), "nothing was entered");
    let mut parked = QueuedCallbackContinuation::new();
    parked.retain(pump()).unwrap();
    assert!(parked.quarantine_resume(Pump { reply: 1, parent: None }, WITNESS).is_err(),
        "a parked row's pump is not the resume's result");
    assert_eq!(parked.parked().map(|pump| pump.reply), Some(79));
}

/// #382 S3a: a first entry that stopped on a pump the root can never drive is quarantined from
/// the entering row, with the same permanence as a resume's.
#[test]
fn an_undrivable_first_entry_is_quarantined_from_the_entering_row() {
    let mut row: QueuedCallbackContinuation<Pump, Witness> = QueuedCallbackContinuation::new();
    row.quarantine_entry(pump(), WITNESS).unwrap();
    assert_eq!(row.occupancy(), Quarantined);
    assert_eq!(row.quarantine_witness(), Some(&WITNESS));
    assert!(row.parked().is_none() && row.begin_resume().is_none());
    assert_eq!(row.occupancy(), Quarantined);
    assert!(row.quarantine_entry(Pump { reply: 1, parent: None }, WITNESS).is_err(),
        "a quarantined row keeps its pump");
    let mut parked = QueuedCallbackContinuation::new();
    parked.retain(pump()).unwrap();
    assert!(parked.quarantine_entry(Pump { reply: 2, parent: None }, WITNESS).is_err(),
        "a parked row's pump is not this entry's");
    let mut resuming = QueuedCallbackContinuation::new();
    resuming.retain(pump()).unwrap();
    let _resumed = resuming.begin_resume().unwrap();
    assert!(resuming.quarantine_entry(Pump { reply: 3, parent: None }, WITNESS).is_err(),
        "only the resume's own result comes back to a resuming row");
}

#[test]
fn quarantined_row_leaves_lifo_selection() {
    // Index, sequence, occupancy.
    assert_eq!(select_queued_callback_row([(2, 5, Quarantined)]), None);
    assert_eq!(
        select_queued_callback_row([(2, 5, Quarantined), (4, 9, Parked)]),
        Some(4),
        "a newer callback on another lane is driven while the quarantined row stays retained"
    );
    assert_eq!(select_queued_callback_row([(2, 5, Quarantined), (4, 9, Resuming)]), None);
    assert_eq!(select_queued_callback_row([(4, 9, Parked), (1, 3, Absent)]), Some(4));
}

#[test]
fn quarantined_row_fences_only_older_rows() {
    let rows = [(3, Parked), (5, Quarantined), (9, Parked)];
    assert!(queued_callback_row_fenced(rows, 3), "an older row is physically beneath it");
    assert!(!queued_callback_row_fenced(rows, 9), "a newer row is not ordered behind it");
    assert_eq!(
        select_queued_callback_row([(1, 3, Parked), (2, 5, Quarantined)]),
        None,
        "an older row cannot overtake the quarantined newer one"
    );
    assert!(!queued_callback_row_fenced([(5, Quarantined), (3, Absent)], 5),
        "the quarantined row itself has nothing newer");
}

#[test]
fn quarantined_row_is_excluded_from_the_unsettled_predicate() {
    assert!(!queued_callback_rows_unsettled([(5, Quarantined), (3, Absent)], |_| false),
        "a quarantined row no longer owns the root");
    assert!(queued_callback_rows_unsettled([(3, Quarantined), (5, Parked)], |_| false),
        "a parked row above a quarantined one still owns the root");
    assert!(queued_callback_rows_unsettled([(1, Resuming)], |_| false));
    assert!(!queued_callback_rows_unsettled([(1, Absent)], |_| false));
}

#[test]
fn a_parked_row_below_a_quarantined_row_waits_lane_local() {
    let rows = [(3, Parked), (5, Quarantined)];
    assert!(queued_callback_row_waits_on_quarantined(rows, 3));
    assert!(!queued_callback_row_waits_on_quarantined(rows, 5));
    assert!(!queued_callback_rows_unsettled(rows, |_| false),
        "a parent waiting on a child that can never finish does not own the root");
    assert!(queued_callback_rows_unsettled([(3, Parked), (5, Quarantined), (9, Parked)], |_| false),
        "a live row above the quarantine still owns the root");
    assert!(!queued_callback_row_waits_on_quarantined([(3, Parked), (5, Parked)], 3),
        "a live newer row is not a quarantine");
    assert!(!queued_callback_rows_unsettled([(3, Parked)], |sequence| sequence == 3),
        "a parked row waiting on another owner's quarantine does not own the root");
    assert!(queued_callback_rows_unsettled([(3, Resuming)], |_| true),
        "only a parked row waits");
    assert_eq!(queued_callback_lane_admission(Some(Parked), true),
        QueuedCallbackLaneAdmission::Fenced);
    assert_eq!(queued_callback_lane_admission(Some(Resuming), true),
        QueuedCallbackLaneAdmission::SettleFirst, "only a parked row waits");
}

#[test]
fn quarantined_lane_is_fenced_without_suspending_other_lanes() {
    assert_eq!(queued_callback_lane_admission(None, false), QueuedCallbackLaneAdmission::Admit);
    assert_eq!(queued_callback_lane_admission(Some(Quarantined), false), QueuedCallbackLaneAdmission::Fenced,
        "its own provider claims nothing new, but the drain continues to other lanes");
    for owner in [Absent, Parked, Resuming] {
        assert_eq!(queued_callback_lane_admission(Some(owner), false),
            QueuedCallbackLaneAdmission::SettleFirst);
    }
}

/// With no row Quarantined and no other owner's quarantine, the S3b predicates equal the ones
/// they replaced: a row owns the root when Parked or Resuming, and a lane with a row settles
/// first. This covers every set of up to four rows (#382 S3b).
#[test]
fn without_a_quarantine_every_predicate_matches_the_one_it_replaced() {
    let states = [Absent, Parked, Resuming];
    for count in 0..=4u32 {
        for mut code in 0..states.len().pow(count) {
            let mut rows = alloc::vec::Vec::new();
            for sequence in 1..=u64::from(count) {
                rows.push((sequence, states[code % states.len()]));
                code /= states.len();
            }
            let replaced = rows.iter().any(|(_, occupancy)| matches!(occupancy, Parked | Resuming));
            assert_eq!(queued_callback_rows_unsettled(rows.iter().copied(), |_| false), replaced);
            for &(sequence, occupancy) in &rows {
                assert!(!queued_callback_row_waits_on_quarantined(rows.iter().copied(), sequence));
                assert_eq!(queued_callback_lane_admission(Some(occupancy), false),
                    QueuedCallbackLaneAdmission::SettleFirst);
            }
        }
    }
}

#[test]
fn first_empty_completed_service_releases_one_yield_but_not_a_repeat() {
    assert!(queued_callback_service_epoch_advances(true, false, false, true));
    assert!(!queued_callback_service_epoch_advances(true, false, false, false));
    assert!(queued_callback_service_epoch_advances(true, true, false, false));
    assert!(queued_callback_service_epoch_advances(true, false, true, false));
    for (event, worked, first) in [(false, false, true), (true, false, false), (false, true, false)] {
        assert!(!queued_callback_service_epoch_advances(false, event, worked, first),
            "a refused service cannot satisfy a member's owed service");
    }
}

#[test]
fn pre_serviced_notification_credits_only_one_completed_service_of_its_exact_claim() {
    let exact = WITNESS;
    let other_claim = Witness { sequence: exact.sequence + 1, ..exact };
    let foreign = Witness { lane: exact.lane + 1, ..exact };
    let stale = Witness { generation: exact.generation + 1, ..exact };
    let other_dispatch = Witness { epoch: exact.epoch + 1, ..exact };
    let reused_reply = Witness { reply: exact.reply + 1, ..exact };
    let mut pending = Some(exact);
    for wrong in [other_claim, foreign, stale, other_dispatch, reused_reply] {
        assert!(!take_queued_callback_notification_credit(&mut pending, &wrong, true));
        assert!(!queued_callback_service_epoch_advances(true, false, false, false));
        assert_eq!(pending, Some(exact), "a different claim cannot consume the event");
    }
    assert!(!take_queued_callback_notification_credit(&mut pending, &exact, false));
    assert_eq!(pending, Some(exact), "refused service leaves the exact credit pending");
    let credited = take_queued_callback_notification_credit(&mut pending, &exact, true);
    assert!(credited);
    assert!(queued_callback_service_epoch_advances(true, credited, false, false));
    assert_eq!(pending, None);
    assert!(!take_queued_callback_notification_credit(&mut pending, &exact, true));
    assert!(!queued_callback_service_epoch_advances(true, false, false, false),
        "a retry cannot advance on the same notification again");
}

#[test]
fn due_wait_selection_requires_the_exact_route_dispatch_and_reply() {
    #[derive(Clone, Copy, Eq, PartialEq)]
    struct Route { badge: u64, generation: u64 }
    let owner = (Route { badge: 20, generation: 2 }, 7u64, 45u64);
    let stale = (Route { badge: 20, generation: 1 }, 7, 45);
    let foreign_dispatch = (owner.0, 8, 45);
    let foreign_reply = (owner.0, 7, 46);
    let rows = [
        (stale, 1, true, 1), (foreign_dispatch, 2, true, 2),
        (foreign_reply, 3, true, 3), (owner, 4, false, 0),
        (owner, 6, true, 6), (owner, 5, true, 5),
    ];
    assert_eq!(oldest_due_owned_wait(Some(owner), rows), Some(5));
    assert_eq!(oldest_due_owned_wait(None, rows), Some(1));
    assert_eq!(oldest_due_owned_wait(Some(owner),
        [(stale, 1, true, 1), (owner, 2, false, 0)]), None);
}
