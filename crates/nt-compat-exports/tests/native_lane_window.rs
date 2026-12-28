//! #1169: two worker lanes of a driver ran `IoCreateSymbolicLink` and `IoRegisterDeviceInterface`
//! at the same time. The names went to the main lane's window, where root does not look for a
//! worker's, and one answer overwrote the other.

use std::cell::Cell;

#[path = "../../../components/ntos-executive/src/hosted_lane_window.rs"]
mod hosted_lane_window;

const LENGTH: u64 = 0x2;
const BUFFER: u64 = 0x10;
const FSD_ARG_VADDR: u64 = 0x1000;
const FSD_SHARED_VADDR: u64 = 0x100;

thread_local! {
    static LANE_WINDOW: Cell<u64> = const { Cell::new(0) };
    static EXPORT_LANE: Cell<bool> = const { Cell::new(false) };
    static CLASS_LANE: Cell<bool> = const { Cell::new(false) };
}

unsafe fn hosted_component_resource_shared_va() -> u64 {
    LANE_WINDOW.get()
}

mod hosted_provider_export_lane {
    pub fn current_component_arg() -> Option<u64> {
        super::EXPORT_LANE.get().then_some(0x2000)
    }
    pub unsafe fn executive_arg_for_shared(shared: u64) -> Option<u64> {
        (shared == 0x20).then_some(0x20_000)
    }
}

mod hosted_class_irp_lane {
    pub fn current_component_bank() -> Option<u64> {
        super::CLASS_LANE.get().then_some(0x30)
    }
    pub fn current_component_arg() -> Option<u64> {
        super::CLASS_LANE.get().then_some(0x3000)
    }
    pub unsafe fn executive_arg_for_shared(shared: u64) -> Option<u64> {
        (shared == 0x30).then_some(0x30_000)
    }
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
        hosted_lane_window::clear_name(LENGTH);
        hosted_lane_window::stage_name(text.as_ptr() as u64, text.len() as u16, LENGTH, BUFFER);
    };
    stage(main_window, b"Partition1");
    stage(worker_window, b"Partition2..");
    assert_eq!((name(&main), name(&worker)), (&b"Partition1"[..], &b"Partition2.."[..]));

    unsafe { hosted_lane_window::clear_name(LENGTH) };
    assert_eq!((name(&main), name(&worker)), (&b"Partition1"[..], &b""[..]));
}

#[test]
fn a_request_runs_in_its_worker_s_window_or_the_main_one() {
    assert_eq!(hosted_lane_window::component_window(), 0x100);
    CLASS_LANE.set(true);
    assert_eq!(hosted_lane_window::component_window(), 0x30);
    CLASS_LANE.set(false);
}

#[test]
fn both_sides_find_the_argument_page_of_the_calling_lane() {
    let root = |shared| unsafe { hosted_lane_window::executive_arg(shared, 0x10_000) };
    assert_eq!((hosted_lane_window::component_arg(), root(0x10)), (0x1000, 0x10_000));
    EXPORT_LANE.set(true);
    assert_eq!((hosted_lane_window::component_arg(), root(0x20)), (0x2000, 0x20_000));
    EXPORT_LANE.set(false);
    CLASS_LANE.set(true);
    assert_eq!((hosted_lane_window::component_arg(), root(0x30)), (0x3000, 0x30_000));
}
