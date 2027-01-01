//! How much durable heap an allocation above the bump mark can still be given.
//!
//! The root heap commits pages on demand, so the mapped end trails the reservation. Headroom
//! measured to the mapped end reads as exhaustion a few megabytes after every commitment step;
//! headroom measured to the reservation end promises pages that Untyped memory may not have.

/// One durable heap's three ends, as addresses or as offsets from one base.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DurableExtent {
    /// End of the highest live durable allocation.
    pub bump_end: usize,
    /// End of the pages mapped now.
    pub committed_end: usize,
    /// End of what the heap may ever commit. Equal to `committed_end` for a heap mapped whole.
    pub reservation_end: usize,
    /// Physical memory still available to back uncommitted pages. A reservation is address
    /// space; only this much of it can become storage.
    pub backing_free: usize,
}

impl DurableExtent {
    /// Mapped bytes above the bump mark.
    pub fn committed_free(&self) -> usize {
        self.committed_end.saturating_sub(self.bump_end)
    }

    /// Reserved bytes not mapped yet that physical memory can still back.
    pub fn growable(&self) -> usize {
        self.reservation_end.saturating_sub(self.committed_end).min(self.backing_free)
    }

    /// Bytes an allocation above the bump mark can obtain: mapped and free, plus growable.
    pub fn obtainable(&self) -> usize {
        self.committed_free().saturating_add(self.growable())
    }
}

/// The fewest committed frames that cover `requested_bytes` of heap, when that is more than
/// `current_frames` and no more than `reserved_frames`. Commitment normally advances in larger
/// steps; this is what is left to try when a whole step cannot be backed.
pub fn commit_floor(current_frames: u64, requested_bytes: usize, reserved_frames: u64) -> Option<u64> {
    let requested_frames = (requested_bytes as u64).div_ceil(0x1000);
    (requested_frames > current_frames && requested_frames <= reserved_frames)
        .then_some(requested_frames)
}

/// Memory that heap growth leaves for page tables, reply objects and the like. It is small: a
/// refused allocation can stop the system too, for example one that a registry write needs.
const KERNEL_OBJECT_BYTES: u64 = 1 << 20;

/// How much of the free Untyped memory one growth may take. Its frames are made in batches, and
/// each has to fit in one block: what is scattered over other blocks does not count.
pub fn backing_for_heap(untyped_free: u64, largest_block_free: u64) -> usize {
    let available = untyped_free.saturating_sub(KERNEL_OBJECT_BYTES).min(largest_block_free);
    usize::try_from(available).unwrap_or(usize::MAX)
}

/// The committed frames to grow to: the whole step, or else the `floor`, whichever `backing`
/// bytes cover. This has to be known beforehand, because the kernel does not take back the
/// memory of a growth that fails halfway.
pub fn commit_target_within(
    current_frames: u64,
    step: u64,
    floor: Option<u64>,
    backing: usize,
) -> Option<u64> {
    let covered = |&target: &u64| (target - current_frames) * 0x1000 <= backing as u64;
    Some(step).filter(covered).or(floor.filter(covered))
}

/// How far past the bump mark a component with a reserved heap keeps its pages mapped. It has to
/// cover the largest table that grows inside a lock; all of win32k's heap is about 1.5 MiB in a
/// desktop.
pub const TOUCH_AHEAD: usize = 2 << 20;
/// The most one entry touches. Every page is a fault that root serves.
pub const TOUCH_STEP: usize = 128 * 0x1000;

/// The heap bytes to touch now, as offsets from the heap's start. Everything below
/// `touched_end` has been touched; the bytes up to `bump_end` may not have been.
pub fn pages_ahead(
    bump_end: usize,
    touched_end: usize,
    reservation_end: usize,
) -> core::ops::Range<usize> {
    let wanted = (bump_end + TOUCH_AHEAD).next_multiple_of(0x1000).min(reservation_end);
    touched_end..wanted.min(touched_end + TOUCH_STEP).max(touched_end)
}
