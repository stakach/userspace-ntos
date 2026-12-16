use nt_driver_start::{PendingOperationTable, PendingOperationTableError};
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc,
};

#[derive(Debug)]
struct EnteredOwner(Arc<AtomicUsize>);

impl Drop for EnteredOwner {
    fn drop(&mut self) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

#[test]
fn stale_publish_returns_entered_owner_without_dropping_it() {
    let drops = Arc::new(AtomicUsize::new(0));
    let mut table = PendingOperationTable::with_capacity(1);
    let stale = table.reserve().unwrap();
    table.cancel(stale).unwrap();
    let current = table.reserve().unwrap();

    let entered = EnteredOwner(drops.clone());
    let (error, retained) = table.publish_retained(stale, entered).err().unwrap();
    assert_eq!(error, PendingOperationTableError::StaleReservation);
    assert_eq!(drops.load(Ordering::SeqCst), 0);
    assert!(table.get_exact(current).is_none());

    // The caller can keep the native owner while the new generation occupies its slot.
    let _ = table
        .publish_retained(current, EnteredOwner(drops.clone()))
        .unwrap();
    assert_eq!(drops.load(Ordering::SeqCst), 0);
    drop(retained);
    assert_eq!(drops.load(Ordering::SeqCst), 1);
}

#[test]
fn borrowed_publication_leaves_entered_owner_in_place_on_refusal() {
    let drops = Arc::new(AtomicUsize::new(0));
    let mut table = PendingOperationTable::with_capacity(1);
    let stale = table.reserve().unwrap();
    table.cancel(stale).unwrap();
    let current = table.reserve().unwrap();
    let mut owner = Some(EnteredOwner(drops.clone()));

    assert_eq!(
        table.publish_from(stale, &mut owner),
        Err(PendingOperationTableError::StaleReservation)
    );
    assert!(owner.is_some());
    assert_eq!(drops.load(Ordering::SeqCst), 0);
    assert!(table.get_exact(current).is_none());

    let mut missing = None;
    assert_eq!(
        table.publish_from(current, &mut missing),
        Err(PendingOperationTableError::MissingOwner)
    );
    assert!(table.get_exact(current).is_none());

    assert_eq!(table.publish_from(current, &mut owner), Ok(current.slot()));
    assert!(owner.is_none());
    assert_eq!(drops.load(Ordering::SeqCst), 0);
}
