//! Which image holds an address.
//!
//! The exception dispatcher asks this on any thread and must not wait for the loader lock: the
//! owner of that lock can be what it waits for. The loader changes the list under its lock. A
//! range never moves, and its memory is never freed.

use alloc::{boxed::Box, vec::Vec};
use core::sync::atomic::{AtomicPtr, AtomicU64, Ordering};

const BLOCK: usize = 64;

/// A free range starts at zero.
struct Range {
    start: AtomicU64,
    end: AtomicU64,
}

impl Range {
    const FREE: Self = Self {
        start: AtomicU64::new(0),
        end: AtomicU64::new(0),
    };

    /// The start of the image, if it holds `address`.
    fn holds(&self, address: u64) -> Option<u64> {
        let start = self.start.load(Ordering::Acquire);
        let end = self.end.load(Ordering::Acquire);
        // A range that is free or changed meanwhile has another start.
        (start != 0
            && (start..end).contains(&address)
            && self.start.load(Ordering::Relaxed) == start)
            .then_some(start)
    }
}

pub struct ImageRanges {
    ranges: [Range; BLOCK],
    next: AtomicPtr<ImageRanges>,
}

impl ImageRanges {
    pub const fn new() -> Self {
        Self {
            ranges: [Range::FREE; BLOCK],
            next: AtomicPtr::new(core::ptr::null_mut()),
        }
    }

    fn blocks(&self) -> impl Iterator<Item = &Self> {
        // SAFETY: a block is complete before it joins the chain, and it is never freed.
        core::iter::successors(Some(self), |block| unsafe {
            block.next.load(Ordering::Acquire).as_ref()
        })
    }

    fn ranges(&self) -> impl Iterator<Item = &Range> {
        self.blocks().flat_map(|block| &block.ranges)
    }

    /// Enter the image at `start`. The caller holds the loader lock. False without memory.
    pub fn add(&self, start: u64, size: u64) -> bool {
        let end = start.saturating_add(size);
        let free = self
            .ranges()
            .find(|range| range.start.load(Ordering::Relaxed) == 0);
        let Some(range) = free.or_else(|| self.grow()) else {
            return false;
        };
        range.end.store(end, Ordering::Release);
        range.start.store(start, Ordering::Release);
        true
    }

    fn grow(&self) -> Option<&Range> {
        let mut block = Vec::new();
        block.try_reserve_exact(1).ok()?;
        block.push(Self::new());
        let block: &'static mut [Self] = Box::leak(block.into_boxed_slice());
        self.blocks()
            .last()?
            .next
            .store(block.as_mut_ptr(), Ordering::Release);
        self.blocks().last()?.ranges.first()
    }

    /// Forget the image at `start`. The caller holds the loader lock.
    pub fn remove(&self, start: u64) {
        for range in self.ranges() {
            if range.start.load(Ordering::Relaxed) == start {
                range.start.store(0, Ordering::Release);
            }
        }
    }

    /// The start of the image that holds `address`.
    pub fn find(&self, address: u64) -> Option<u64> {
        self.ranges().find_map(|range| range.holds(address))
    }
}

impl Default for ImageRanges {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;

    #[test]
    fn an_address_finds_the_image_around_it() {
        let images = ImageRanges::new();
        for image in 1..=300 {
            assert!(images.add(image << 20, 0x1000));
        }
        for image in 1..=300 {
            let start = image << 20;
            assert_eq!(images.find(start), Some(start));
            assert_eq!(images.find(start + 0xfff), Some(start));
            assert_eq!(images.find(start + 0x1000), None);
            assert_eq!(images.find(start - 1), None);
        }
        images.remove(7 << 20);
        assert_eq!(images.find(7 << 20), None);
        assert!(images.add(9 << 30, 0x2000));
        assert_eq!(images.find((9 << 30) + 0x1fff), Some(9 << 30));
        assert_eq!(images.find(0), None);
    }

    #[test]
    fn a_lookup_never_misses_an_image_while_others_come_and_go() {
        const KEPT: u64 = 5 << 30;
        static IMAGES: ImageRanges = ImageRanges::new();
        assert!(IMAGES.add(1 << 20, 0x1000));
        assert!(IMAGES.add(KEPT, 0x1000));
        let reader = std::thread::spawn(|| {
            for _ in 0..200_000 {
                assert_eq!(IMAGES.find(KEPT + 8), Some(KEPT));
                // The image at 2 MiB is one page, the one at 3 MiB two pages, in the same place.
                assert_eq!(IMAGES.find((2 << 20) + 0x1800), None);
                assert!(matches!(IMAGES.find(3 << 20), None | Some(0x30_0000)));
            }
        });
        while !reader.is_finished() {
            for (start, size) in [(2 << 20, 0x1000), (3 << 20, 0x2000)] {
                IMAGES.add(start, size);
                IMAGES.remove(start);
            }
        }
        reader.join().unwrap();
    }
}
