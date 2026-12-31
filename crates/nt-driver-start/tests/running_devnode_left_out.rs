//! #1476: a driver that was loaded for the device it once reported reports it again in its
//! `DriverEntry`. That device runs then, so the batch passes it over.

use nt_driver_start::{BatchPhase, DriverStartBatch};

#[test]
fn the_other_devnodes_keep_their_indices() {
    let mut batch = DriverStartBatch::new_without(7, 3, |index| index == 1);
    assert_eq!(batch.devnode_count(), 3);
    for index in [0, 2] {
        assert_eq!(batch.phase(), BatchPhase::Ready);
        let token = batch.begin_next().unwrap();
        assert_eq!(token.devnode_index(), index);
        batch.dispatch_terminal(token).unwrap();
    }
    assert_eq!(batch.phase(), BatchPhase::Complete);
    assert_eq!(
        batch.next_devnode(),
        3,
        "no index of a devnode stands for the end"
    );
}

#[test]
fn a_batch_of_running_devnodes_is_complete() {
    let mut batch = DriverStartBatch::new_without(7, 1, |_| true);
    assert_eq!(batch.phase(), BatchPhase::Complete);
    assert_eq!(batch.next_devnode(), 1);
    assert_eq!(batch.stop(), Ok(()));
}
