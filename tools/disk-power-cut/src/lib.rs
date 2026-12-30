//! What a power cut would have left of a disk whose writes and flushes were recorded.
//!
//! A flush makes everything written before it permanent. What is written after it may reach the
//! disk whole, in part, or not at all, in any order, one sector at a time. So a cut is a flush and
//! a choice of the sectors written since.

mod check;
mod disk;
mod recording;
mod tear;

pub use check::{check, smallest_system_hive, Failure, Report};
pub use disk::{CutDisk, SECTOR};
pub use recording::{Epoch, Recording, RecordingError, Write};
pub use tear::{tear, Torn};

/// A small fixed generator: a cut must be the same in every run of the tool.
pub struct Choice(u64);

impl Choice {
    pub fn new(seed: u64) -> Self {
        Self(seed ^ 0x9e37_79b9_7f4a_7c15)
    }

    pub fn below(&mut self, bound: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 % bound.max(1) as u64) as usize
    }

    pub fn coin(&mut self) -> bool {
        self.below(1 << 16) & 0x80 != 0
    }
}
