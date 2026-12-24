use super::*;

const NOTHING: PagerWork = PagerWork { standby: false, writing: false, modified: false, room: false };
const SHORT: u64 = FAULT_RESERVE_PAGES - 1;

#[test]
fn a_fault_waits_only_below_the_reserve() {
    let reclaim = Reclaim::new();
    let work = PagerWork { standby: true, ..NOTHING };
    assert!(reclaim.fault_must_wait(SHORT, work));
    assert!(reclaim.fault_must_wait(0, work));
    assert!(!reclaim.fault_must_wait(FAULT_RESERVE_PAGES, work));
}

#[test]
fn a_fault_never_waits_for_a_pager_that_can_free_nothing() {
    let reclaim = Reclaim::new();
    assert!(!reclaim.fault_must_wait(0, NOTHING), "no paging file");
    // Unwritten pages have nowhere to go.
    assert!(!reclaim.fault_must_wait(0, PagerWork { modified: true, ..NOTHING }));
    for work in [
        PagerWork { standby: true, ..NOTHING },
        PagerWork { writing: true, ..NOTHING },
        PagerWork { modified: true, room: true, ..NOTHING },
        PagerWork { room: true, ..NOTHING },
    ] {
        assert!(reclaim.fault_must_wait(0, work), "{work:?}");
    }
}

#[test]
fn trims_take_turns() {
    let mut reclaim = Reclaim::new();
    assert_eq!(reclaim.last_trimmed(), u64::MAX, "the search starts over at the first owner");
    reclaim.trimmed(4, 64);
    assert_eq!(reclaim.last_trimmed(), 4);
}

/// The first round may have started in the middle, so only a second one has asked every owner.
#[test]
fn trimming_is_exhausted_once_a_whole_round_took_nothing() {
    let room = PagerWork { room: true, ..NOTHING };
    let mut reclaim = Reclaim::new();
    reclaim.trimmed(3, 64);
    for owner in [5, 1, 3, 5] {
        reclaim.trimmed(owner, 0);
        assert!(reclaim.fault_must_wait(0, room), "owner {owner}");
    }
    reclaim.trimmed(1, 0);
    assert!(!reclaim.fault_must_wait(0, room));
    assert!(reclaim.fault_must_wait(0, PagerWork { modified: true, ..room }), "still to be written");
    reclaim.trimmed(3, 1);
    assert!(reclaim.fault_must_wait(0, room), "a page was taken again");
}

#[test]
fn one_owner_alone_is_asked_again_before_giving_up() {
    let room = PagerWork { room: true, ..NOTHING };
    let mut reclaim = Reclaim::new();
    for _ in 0..2 {
        reclaim.trimmed(1, 0);
        assert!(reclaim.fault_must_wait(0, room));
    }
    reclaim.trimmed(1, 0);
    assert!(!reclaim.fault_must_wait(0, room));
}

/// A full disk or a failing device is tried again, but no thread waits for that.
#[test]
fn a_failed_write_ends_the_wait_until_one_succeeds() {
    let work = PagerWork { writing: true, modified: true, room: true, standby: false };
    let mut reclaim = Reclaim::new();
    reclaim.wrote(false);
    assert!(!reclaim.fault_must_wait(0, work));
    assert!(reclaim.fault_must_wait(0, PagerWork { standby: true, ..work }), "already written");
    reclaim.wrote(true);
    assert!(reclaim.fault_must_wait(0, work));
}
