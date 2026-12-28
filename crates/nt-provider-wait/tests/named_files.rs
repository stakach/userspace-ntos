use nt_provider_wait::{NamedFiles, ProviderWaitObject, ProviderWaitObjectType};

fn file(id: u64) -> ProviderWaitObject {
    ProviderWaitObject::new(ProviderWaitObjectType::File, id, 1)
}

#[test]
fn a_thread_that_waits_again_needs_no_second_name() {
    let mut files = NamedFiles::<2>::new();
    assert!(files.acquire(0x1098).is_none());
    let first = files.keep(0x1098, file(7), 70).unwrap();
    assert_eq!(files.release(first), Ok(None));
    for _ in 0..3 {
        let (object, used) = files.acquire(0x1098).unwrap();
        assert_eq!(object, file(7));
        assert_eq!(files.release(used), Ok(None));
    }
    assert_eq!(files.give_up(0x1098), Some(70));
    assert!(files.acquire(0x1098).is_none());
}

#[test]
fn a_dropped_reference_lets_the_running_waits_end_first() {
    let mut files = NamedFiles::<2>::new();
    let first = files.keep(0x1098, file(7), 70).unwrap();
    let (_, second) = files.acquire(0x1098).unwrap();
    assert_eq!(files.give_up(0x1098), None);
    // Nobody uses the old name again, and a new one can stand beside it.
    assert!(files.acquire(0x1098).is_none());
    let new = files.keep(0x1098, file(8), 80).unwrap();
    assert_eq!(files.release(first), Ok(None));
    assert_eq!(files.release(second), Ok(Some(70)));
    assert_eq!(files.release(new), Ok(None));
    assert_eq!(files.acquire(0x1098).unwrap().0, file(8));
}

#[test]
fn a_lease_that_cannot_be_kept_stays_with_its_wait() {
    let mut files = NamedFiles::<1>::new();
    assert!(files.keep(0x1098, file(7), 0).is_none());
    files.keep(0x1098, file(7), 70).unwrap();
    assert!(files.keep(0x1098, file(7), 71).is_none(), "another thread was first");
    assert!(files.keep(0x2098, file(9), 90).is_none(), "no row is free");
}

#[test]
fn a_use_ends_once() {
    let mut files = NamedFiles::<1>::new();
    let used = files.keep(0x1098, file(7), 70).unwrap();
    assert_eq!(files.release(used), Ok(None));
    assert_eq!(files.release(used), Err(()));
    assert_eq!(files.give_up(0x1098), Some(70));
    assert_eq!(files.release(used), Err(()));
    files.keep(0x1098, file(8), 80).unwrap();
    assert_eq!(files.release(used), Err(()), "the row belongs to another lease");
}
