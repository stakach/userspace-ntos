//! A devnode whose bus no longer reports it must not hold back its siblings (#1153).
//!
//! The registry keeps the devnode of removed hardware. On the next boot it heads the START batch
//! of its driver, and the present devnodes of the same driver stood behind it for good.

use nt_driver_start::{AddDeviceReadiness, BatchError, BatchPhase, DriverStartBatch};

fn reported(present: &'static [usize]) -> impl Fn(usize) -> AddDeviceReadiness {
    move |devnode| AddDeviceReadiness::for_unentered_devnode(true, present.contains(&devnode))
}

#[test]
fn present_siblings_start_in_order_past_an_absent_devnode() {
    let mut batch = DriverStartBatch::new(7, 4);
    for expected in [1, 2, 3] {
        let (devnode, readiness) = batch.next_admissible(reported(&[1, 2, 3])).unwrap();
        assert_eq!((devnode, readiness), (expected, AddDeviceReadiness::Ready));
        batch.bring_forward(devnode).unwrap();
        assert_eq!(batch.next_devnode(), expected);
        let token = batch.begin_next().unwrap();
        assert_eq!(token.devnode_index(), expected);
        batch.dispatch_terminal(token).unwrap();
    }
    // The absent devnode keeps the batch open until its bus reports it.
    assert_eq!(batch.phase(), BatchPhase::Ready);
    assert_eq!(
        batch.next_admissible(reported(&[1, 2, 3])),
        Some((0, AddDeviceReadiness::AwaitingBusPdo))
    );
    let (devnode, _) = batch.next_admissible(reported(&[0])).unwrap();
    batch.bring_forward(devnode).unwrap();
    let token = batch.begin_next().unwrap();
    assert_eq!(token.devnode_index(), 0);
    batch.dispatch_terminal(token).unwrap();
    assert_eq!(batch.phase(), BatchPhase::Complete);
    assert_eq!(batch.next_devnode(), 4);
}

#[test]
fn a_reported_devnode_is_never_reordered() {
    let batch = DriverStartBatch::new(7, 3);
    assert_eq!(
        batch.next_admissible(reported(&[0, 1, 2])),
        Some((0, AddDeviceReadiness::Ready))
    );
}

#[test]
fn an_entered_or_finished_devnode_cannot_be_brought_forward() {
    let mut batch = DriverStartBatch::new(7, 3);
    let token = batch.begin_next().unwrap();
    assert_eq!(batch.bring_forward(1), Err(BatchError::WrongPhase));
    assert_eq!(batch.next_admissible(reported(&[1])), None);
    batch.dispatch_pending(token, 41).unwrap();
    assert_eq!(batch.bring_forward(1), Err(BatchError::WrongPhase));
    batch.observe_terminal(41).unwrap();
    assert_eq!(batch.bring_forward(0), Err(BatchError::WrongDevnode));
    assert_eq!(batch.bring_forward(3), Err(BatchError::WrongDevnode));
    batch.bring_forward(2).unwrap();
    assert_eq!(batch.next_devnode(), 2);
    assert_eq!(batch.fail_entered_add_device(9), Ok(()));
    assert_eq!(batch.bring_forward(1), Err(BatchError::OwnershipLost));
}
