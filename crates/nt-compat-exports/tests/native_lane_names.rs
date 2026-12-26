//! #1169: a worker lane's `IoCreateSymbolicLink` staged its names in the main lane's window, and
//! root, which reads the caller's, found none.

use std::cell::Cell;

#[path = "../../../components/ntos-executive/src/hosted_lane_names.rs"]
mod hosted_lane_names;

const LENGTH: u64 = 0x2;
const BUFFER: u64 = 0x10;

thread_local!(static LANE_WINDOW: Cell<u64> = const { Cell::new(0) });

unsafe fn hosted_component_resource_shared_va() -> u64 {
    LANE_WINDOW.get()
}

#[repr(align(8))]
struct Window([u8; 64]);

fn name(window: &Window) -> &[u8] {
    let window = &window.0;
    let length = u16::from_le_bytes([window[LENGTH as usize], window[LENGTH as usize + 1]]);
    &window[BUFFER as usize..][..usize::from(length)]
}

#[test]
fn each_lane_hands_over_its_own_name() {
    let mut main = Window([0xcc; 64]);
    let mut worker = Window([0xcc; 64]);
    let (main_window, worker_window) = (&raw mut main as u64, &raw mut worker as u64);
    let stage = |window, text: &[u8]| unsafe {
        LANE_WINDOW.set(window);
        hosted_lane_names::clear(LENGTH);
        hosted_lane_names::stage(text.as_ptr() as u64, text.len() as u16, LENGTH, BUFFER);
    };
    stage(main_window, b"Partition1");
    stage(worker_window, b"Partition2..");
    assert_eq!((name(&main), name(&worker)), (&b"Partition1"[..], &b"Partition2.."[..]));

    unsafe { hosted_lane_names::clear(LENGTH) };
    assert_eq!((name(&main), name(&worker)), (&b"Partition1"[..], &b""[..]));
}
