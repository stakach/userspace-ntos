//! A small input travels to the driver with its request, and a small output comes back with its
//! answer, through the lane's own window (#620). The module under test runs on both sides here.
#[path = "../../../components/ntos-executive/src/hosted_small_payloads.rs"]
mod hosted_small_payloads;

use hosted_small_payloads::{
    collect_output, leave_output, stage, take_input, take_seed, Staged, CAPACITY,
};

const SH_SMALL_PAYLOADS: u64 = 0x40;

struct Window(Vec<u64>);

impl Window {
    fn new() -> Self {
        Self(vec![
            u64::MAX;
            (SH_SMALL_PAYLOADS + hosted_small_payloads::BYTES)
                as usize
                / 8
                + 1
        ])
    }
    fn base(&self) -> u64 {
        self.0.as_ptr() as u64
    }
    fn untouched_around(&self) -> bool {
        self.0[..SH_SMALL_PAYLOADS as usize / 8]
            .iter()
            .all(|word| *word == u64::MAX)
            && *self.0.last().unwrap() == u64::MAX
    }
}

fn bytes(length: usize, first: u8) -> Vec<u8> {
    (0..length)
        .map(|index| first.wrapping_add(index as u8))
        .collect()
}

fn take(
    taker: unsafe fn(u64, u64, u64) -> bool,
    window: &Window,
    length: usize,
) -> Option<Vec<u8>> {
    let mut taken = vec![0u8; length];
    unsafe { taker(window.base(), taken.as_mut_ptr() as u64, length as u64) }.then_some(taken)
}

#[test]
fn a_small_input_and_the_first_output_bytes_arrive_with_the_request() {
    let window = Window::new();
    let (input, seed) = (bytes(37, 1), bytes(100, 90));
    let staged = unsafe { stage(window.base(), &input, Some(&seed)) };
    assert_eq!(
        staged,
        Staged {
            input: true,
            seed: true
        }
    );
    assert_eq!(take(take_input, &window, 37), Some(input));
    assert_eq!(take(take_seed, &window, 100), Some(seed));
    assert!(window.untouched_around());
}

#[test]
fn what_does_not_fit_is_left_to_messages() {
    let window = Window::new();
    let whole = bytes(CAPACITY, 3);
    let staged = unsafe { stage(window.base(), &whole, Some(&[1])) };
    assert_eq!(
        staged,
        Staged {
            input: true,
            seed: false
        }
    );
    assert_eq!(take(take_input, &window, CAPACITY), Some(whole));
    assert_eq!(take(take_seed, &window, 1), None);

    let staged = unsafe { stage(window.base(), &bytes(CAPACITY + 1, 0), Some(&[7, 8])) };
    assert_eq!(
        staged,
        Staged {
            input: false,
            seed: true
        }
    );
    assert_eq!(take(take_input, &window, CAPACITY + 1), None);
    assert_eq!(take(take_seed, &window, 2), Some(vec![7, 8]));
    assert!(window.untouched_around());
}

#[test]
fn a_request_without_payload_hides_the_one_before() {
    let window = Window::new();
    unsafe {
        stage(window.base(), &[1, 2, 3], Some(&[4]));
        assert!(leave_output(window.base(), [9u8, 9].as_ptr() as u64, 2));
        assert_eq!(
            stage(window.base(), &[], None),
            Staged {
                input: false,
                seed: false
            }
        );
    }
    assert_eq!(take(take_input, &window, 3), None);
    assert_eq!(take(take_seed, &window, 1), None);
    let mut output = [5u8; 4];
    assert_eq!(unsafe { collect_output(window.base(), &mut output) }, Ok(0));
    assert_eq!(output, [5; 4]);
}

#[test]
fn a_small_output_comes_back_and_leaves_the_rest_of_the_buffer() {
    let window = Window::new();
    let mut output = [0xeeu8; 8];
    unsafe {
        stage(window.base(), &[1, 2, 3], None);
        assert!(leave_output(window.base(), [6u8, 7, 8].as_ptr() as u64, 3));
        assert_eq!(collect_output(window.base(), &mut output), Ok(3));
    }
    assert_eq!(output, [6, 7, 8, 0xee, 0xee, 0xee, 0xee, 0xee]);
    assert!(!unsafe { leave_output(window.base(), output.as_ptr() as u64, CAPACITY as u64 + 1) });
    assert!(window.untouched_around());
}

#[test]
fn an_output_longer_than_the_buffer_is_refused_without_effect() {
    let window = Window::new();
    let mut output = [1u8; 2];
    unsafe {
        stage(window.base(), &[], None);
        assert!(leave_output(window.base(), [6u8, 7, 8].as_ptr() as u64, 3));
        assert_eq!(collect_output(window.base(), &mut output), Err(()));
        // The driver can write any length into its own window.
        ((window.base() + SH_SMALL_PAYLOADS + 8) as *mut u32).write(u32::MAX);
        assert_eq!(
            collect_output(window.base(), &mut [0u8; CAPACITY + 64]),
            Err(())
        );
    }
    assert_eq!(output, [1, 1]);
}

/// The lane window's two users must agree, and only root's completed pump may be believed.
#[test]
fn root_stages_before_the_pump_and_collects_only_a_completed_answer() {
    let driver = include_str!("../../../components/ntos-executive/src/driver_launch.rs");
    let stage = driver
        .find("stage_small_payloads(sh, canonical_irp_id,")
        .expect("root stages");
    let pump = stage
        + driver[stage..]
            .find("component_scheduler::hosted_component_pump")
            .unwrap();
    assert!(stage < pump);
    let finish = driver
        .split("unsafe fn finish(self, out: &mut [u8]) -> HostedIrpTransportResult {")
        .nth(1)
        .unwrap();
    let guard = finish
        .find("if pr.completed && !guarded_abort\n        && !collect_small_output(")
        .expect("guarded collection");
    assert!(guard < finish.find("transfer_guard.copy_output_to(out)").unwrap());
    assert!(guard < finish.find("hosted_class_irp_lane::finish(").unwrap());
}
