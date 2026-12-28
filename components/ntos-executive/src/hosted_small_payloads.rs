//! Small request payloads that travel with the request and its answer.
//!
//! A lane's window holds one request at a time, and only that lane and root use it. Root puts a
//! small input, and the output's first contents where the driver needs them, there before the
//! lane runs. The driver leaves a small output there before it answers. What does not fit goes
//! through the argument page, one message for each part.

use super::SH_SMALL_PAYLOADS;
use core::ptr::{copy_nonoverlapping, read_volatile, write_volatile};

/// The bytes a request can carry, for the input and the first output contents together.
pub(super) const CAPACITY: usize = 1024;
/// Three `u32` lengths, zero for nothing carried, and a pad in front of the bytes.
const HEADER: u64 = 16;
const INPUT_LENGTH: u64 = 0;
const SEED_LENGTH: u64 = 4;
const OUTPUT_LENGTH: u64 = 8;
pub(super) const BYTES: u64 = HEADER + CAPACITY as u64;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(super) struct Staged {
    pub input: bool,
    pub seed: bool,
}

unsafe fn length(window: u64, field: u64) -> u32 {
    read_volatile((window + SH_SMALL_PAYLOADS + field) as *const u32)
}

unsafe fn set_length(window: u64, field: u64, length: usize) {
    write_volatile(
        (window + SH_SMALL_PAYLOADS + field) as *mut u32,
        length as u32,
    );
}

fn data(window: u64) -> u64 {
    window + SH_SMALL_PAYLOADS + HEADER
}

const fn seed_offset(input_length: usize) -> usize {
    (input_length + 7) & !7
}

/// Root: put what fits into the lane's window, and forget everything of the request before.
pub(super) unsafe fn stage(window: u64, input: &[u8], seed: Option<&[u8]>) -> Staged {
    let mut staged = Staged::default();
    let mut used = 0;
    if !input.is_empty() && input.len() <= CAPACITY {
        copy_nonoverlapping(input.as_ptr(), data(window) as *mut u8, input.len());
        used = input.len();
        staged.input = true;
    }
    let mut seed_bytes = 0;
    if let Some(seed) = seed
        .filter(|seed| !seed.is_empty() && seed.len() <= CAPACITY.saturating_sub(seed_offset(used)))
    {
        let place = data(window) + seed_offset(used) as u64;
        copy_nonoverlapping(seed.as_ptr(), place as *mut u8, seed.len());
        seed_bytes = seed.len();
        staged.seed = true;
    }
    set_length(window, INPUT_LENGTH, used);
    set_length(window, SEED_LENGTH, seed_bytes);
    set_length(window, OUTPUT_LENGTH, 0);
    staged
}

/// Driver: copy the input out of the window. False means that it did not travel with the request.
pub(super) unsafe fn take_input(window: u64, destination: u64, bytes: u64) -> bool {
    if bytes == 0 || u64::from(length(window, INPUT_LENGTH)) != bytes {
        return false;
    }
    copy_nonoverlapping(
        data(window) as *const u8,
        destination as *mut u8,
        bytes as usize,
    );
    true
}

/// Driver: the same for the first contents of the output.
pub(super) unsafe fn take_seed(window: u64, destination: u64, bytes: u64) -> bool {
    if bytes == 0 || u64::from(length(window, SEED_LENGTH)) != bytes {
        return false;
    }
    let place = data(window) + seed_offset(length(window, INPUT_LENGTH) as usize) as u64;
    copy_nonoverlapping(place as *const u8, destination as *mut u8, bytes as usize);
    true
}

/// Driver: leave the output for root to find with the answer. False means that it does not fit.
pub(super) unsafe fn leave_output(window: u64, source: u64, bytes: u64) -> bool {
    if bytes > CAPACITY as u64 {
        return false;
    }
    copy_nonoverlapping(source as *const u8, data(window) as *mut u8, bytes as usize);
    set_length(window, OUTPUT_LENGTH, bytes as usize);
    true
}

/// Root: copy what the driver left to the front of `output` and return its length. The driver
/// can write the length, so one that does not fit is refused.
pub(super) unsafe fn collect_output(window: u64, output: &mut [u8]) -> Result<usize, ()> {
    let bytes = length(window, OUTPUT_LENGTH) as usize;
    if bytes > CAPACITY {
        return Err(());
    }
    let destination = output.get_mut(..bytes).ok_or(())?;
    copy_nonoverlapping(data(window) as *const u8, destination.as_mut_ptr(), bytes);
    Ok(bytes)
}
