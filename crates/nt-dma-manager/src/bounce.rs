//! Which bytes of a bounce buffer a device wrote.
//!
//! A driver may answer a read itself: it writes to the caller's buffer and never starts the
//! device. A bounce buffer that was copied back whole would destroy that answer. So a buffer that
//! the device is to fill starts out with a pattern, and only what differs from it is copied back.
//! A device that stops early leaves the rest of the caller's buffer alone in the same way.

use core::ptr::{copy_nonoverlapping, read_unaligned, write_unaligned};
use core::sync::atomic::{fence, Ordering};

const WORD: usize = 8;
const HALF: usize = WORD / 2;

/// What a buffer holds until the device writes it. The seed is a secret of the domain that maps
/// the buffer: what is stored on a medium must not be able to pass for an untouched buffer.
/// Other data equals a word of it with a probability of 2^-64.
#[derive(Clone, Copy)]
pub struct Pattern(u64);

impl Pattern {
    pub const fn new(seed: u64) -> Self {
        Self(seed)
    }

    const fn aligned(self, index: usize) -> u64 {
        // SplitMix64.
        let step = (index as u64)
            .wrapping_add(1)
            .wrapping_mul(0x9e37_79b9_7f4a_7c15);
        let mut word = self.0.wrapping_add(step);
        word = (word ^ (word >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        word = (word ^ (word >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        word ^ (word >> 31)
    }

    /// The eight bytes at `offset`, which need not be aligned.
    const fn at(self, offset: usize) -> u64 {
        let index = offset / WORD;
        let shift = (offset % WORD * 8) as u32;
        if shift == 0 {
            self.aligned(index)
        } else {
            (self.aligned(index) >> shift) | (self.aligned(index + 1) << (64 - shift))
        }
    }

    /// Prepare a bounce buffer for the device to fill. One of less than eight bytes is too short
    /// to tell; it starts with the caller's bytes and is always copied back.
    ///
    /// # Safety
    /// `bounce` has `length` writable bytes and `source` as many readable ones. The device does
    /// not have the buffer yet.
    pub unsafe fn prepare(self, bounce: *mut u8, source: *const u8, length: usize) {
        if length < WORD {
            copy_nonoverlapping(source, bounce, length);
        } else {
            for offset in words(length) {
                write_unaligned(bounce.add(offset).cast::<u64>(), self.at(offset));
            }
        }
        fence(Ordering::SeqCst);
    }

    /// Copy back what the device wrote.
    ///
    /// # Safety
    /// `source` has `length` writable bytes and `bounce` as many readable ones, which `prepare`
    /// has filled for at least this length. The device is done with the buffer.
    pub unsafe fn collect(self, source: *mut u8, bounce: *const u8, length: usize) {
        fence(Ordering::SeqCst);
        if length < WORD {
            copy_nonoverlapping(bounce, source, length);
            return;
        }
        let read = |offset: usize| read_unaligned(bounce.add(offset).cast::<u64>());
        for offset in words(length) {
            let word = read(offset);
            let untouched = self.at(offset);
            if word == untouched {
                continue;
            }
            // A transfer can end in the middle of a word; the next one is then untouched.
            let next = offset + WORD;
            let ends_here = word >> 32 == untouched >> 32
                && next + WORD <= length
                && read(next) == self.at(next);
            let count = if ends_here { HALF } else { WORD };
            copy_nonoverlapping(bounce.add(offset), source.add(offset), count);
        }
    }
}

/// Where the words of a buffer start. The last one may overlap the one before it, so that every
/// byte is judged by eight.
fn words(length: usize) -> impl Iterator<Item = usize> {
    let tail = (length % WORD != 0).then(|| length - WORD);
    (0..length / WORD).map(|index| index * WORD).chain(tail)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;
    use alloc::vec::Vec;

    const PATTERN: Pattern = Pattern::new(0x7b1d_c93e_5a40_f682);

    /// Lengths around the word size, an INQUIRY's 36 bytes, and a sector.
    const LENGTHS: [usize; 9] = [0, 1, 7, 8, 9, 15, 16, 36, 512];

    fn transfer(length: usize, act: impl FnOnce(&mut [u8], &mut [u8])) -> Vec<u8> {
        let mut source: Vec<u8> = (0..length).map(|index| index as u8 | 0x80).collect();
        let mut bounce = vec![0xee; length];
        unsafe { PATTERN.prepare(bounce.as_mut_ptr(), source.as_ptr(), length) };
        act(&mut source, &mut bounce);
        unsafe { PATTERN.collect(source.as_mut_ptr(), bounce.as_ptr(), length) };
        source
    }

    #[test]
    fn a_whole_transfer_arrives_even_when_it_is_all_zero() {
        for length in LENGTHS {
            for value in [0, 0xff, 0x5a] {
                let read = transfer(length, |_, bounce| bounce.fill(value));
                assert_eq!(read, vec![value; length], "{length} bytes of {value:#x}");
            }
        }
    }

    #[test]
    fn a_buffer_the_device_left_alone_keeps_what_the_driver_wrote() {
        for length in LENGTHS.into_iter().filter(|length| *length >= WORD) {
            let read = transfer(length, |source, _| source.fill(b'A'));
            assert_eq!(read, vec![b'A'; length], "{length} bytes");
        }
    }

    #[test]
    fn a_short_transfer_leaves_the_rest_alone() {
        // An INQUIRY answer has 36 bytes.
        for end in [8, 24, 36] {
            let read = transfer(64, |_, bounce| bounce[..end].fill(1));
            assert_eq!(read[..end], vec![1; end]);
            assert!((end..64).all(|index| read[index] == index as u8 | 0x80));
        }
    }

    #[test]
    fn a_device_can_write_only_the_last_byte_of_an_odd_buffer() {
        for length in [9, 15, 36, 513] {
            let read = transfer(length, |_, bounce| {
                let value = !bounce[length - 1];
                bounce.fill(7);
                bounce[length - 1] = value;
            });
            assert_eq!(read[..length - 1], vec![7; length - 1]);
        }
    }

    #[test]
    fn a_part_of_the_mapping_can_be_collected() {
        let mut source = [0u8; 64];
        let mut bounce = [0u8; 64];
        unsafe {
            PATTERN.prepare(bounce.as_mut_ptr(), source.as_ptr(), 64);
            bounce[..32].fill(3);
            PATTERN.collect(source.as_mut_ptr(), bounce.as_ptr(), 32);
        }
        assert_eq!((&source[..32], &source[32..]), (&[3; 32][..], &[0; 32][..]));
    }
}
