//! How much of the root stack is left, and whether more work may be nested on it (#1192).

use nt_stack_diagnostics::root_stack::{RootStack, PAGE};
use nt_stack_diagnostics::stack_room::{StackRoom, LOW_STEP, NESTED_WORK_ROOM};

const IMAGE_END: u64 = 0x0000_0100_019b_7368;
const IPC_BUFFER: u64 = 0x0000_0100_019b_8000 + PAGE + 512 * PAGE + PAGE;

fn bounds() -> (u64, u64) {
    let stack = RootStack::from_boot(IMAGE_END, IPC_BUFFER).unwrap().stack();
    (stack.start, stack.end)
}

fn room() -> StackRoom {
    let room = StackRoom::unpublished();
    room.publish(&RootStack::from_boot(IMAGE_END, IPC_BUFFER).unwrap());
    room
}

#[test]
fn nested_work_starts_only_while_its_room_is_left() {
    let (bottom, top) = bounds();
    let room = room();
    assert!(room.admits_nested_work(top - 64));
    assert!(room.admits_nested_work(bottom + NESTED_WORK_ROOM));
    assert!(!room.admits_nested_work(bottom + NESTED_WORK_ROOM - 8));
    assert!(!room.admits_nested_work(bottom));
}

#[test]
fn another_stack_is_not_limited_and_not_recorded() {
    let (bottom, top) = bounds();
    let room = room();
    for elsewhere in [bottom - PAGE, top, top + PAGE] {
        assert!(room.admits_nested_work(elsewhere));
        assert_eq!(room.note(elsewhere), None);
    }
    let unpublished = StackRoom::unpublished();
    assert!(unpublished.admits_nested_work(bottom));
    assert_eq!(unpublished.note(bottom), None);
}

#[test]
fn a_new_low_is_reported_once_for_each_step() {
    let (bottom, top) = bounds();
    let room = room();
    let first = top - LOW_STEP;
    assert_eq!(room.note(top - 8), None);
    assert_eq!(room.note(first), Some(first - bottom));
    assert_eq!(room.note(first), None);
    assert_eq!(room.note(first - LOW_STEP + 8), None);
    assert_eq!(room.note(top - 8), None);
    // A deep call may pass several steps; it is one report, and the next step counts from it.
    let deep = first - 3 * LOW_STEP - 16;
    assert_eq!(room.note(deep), Some(deep - bottom));
    assert_eq!(room.note(deep - LOW_STEP + 8), None);
    assert_eq!(room.note(deep - LOW_STEP), Some(deep - LOW_STEP - bottom));
}

#[test]
fn a_nested_level_fits_in_the_room_that_admits_it() {
    // KVM 51944421610: one level took about 130 KiB.
    const { assert!(NESTED_WORK_ROOM >= 130 * 1024 * 3 / 2) };
}
