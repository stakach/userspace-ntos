//! How much of the root boot stack is left.
//!
//! While root waits in place for a driver it runs other ready work, and that work can wait in
//! place again. Nothing else bounds how deep this goes, so such optional work starts only
//! while [`NESTED_WORK_ROOM`] is left. The lowest point seen is reported as it falls.

use core::sync::atomic::{AtomicU64, Ordering};

use crate::root_stack::RootStack;

/// Stack that must be left before optional work may be nested. A measured level takes about
/// 130 KiB (KVM 51944421610); this leaves room for one level and its deepest leaf calls.
pub const NESTED_WORK_ROOM: u64 = 256 * 1024;

/// How far the stack must fall below the last report before it is reported again.
pub const LOW_STEP: u64 = 64 * 1024;

/// The bounds are zero until published. A stack pointer outside them is on another stack,
/// which this does not limit.
pub struct StackRoom {
    bottom: AtomicU64,
    top: AtomicU64,
    reported: AtomicU64,
}

impl StackRoom {
    pub const fn unpublished() -> Self {
        Self {
            bottom: AtomicU64::new(0),
            top: AtomicU64::new(0),
            reported: AtomicU64::new(0),
        }
    }

    pub fn publish(&self, stack: &RootStack) {
        let range = stack.stack();
        self.bottom.store(range.start, Ordering::Relaxed);
        self.reported.store(range.end, Ordering::Relaxed);
        self.top.store(range.end, Ordering::Release);
    }

    /// Bytes left below `stack_pointer`, when it is on this stack.
    fn left(&self, stack_pointer: u64) -> Option<u64> {
        let top = self.top.load(Ordering::Acquire);
        let bottom = self.bottom.load(Ordering::Relaxed);
        (bottom..top)
            .contains(&stack_pointer)
            .then(|| stack_pointer - bottom)
    }

    pub fn admits_nested_work(&self, stack_pointer: u64) -> bool {
        self.left(stack_pointer)
            .is_none_or(|left| left >= NESTED_WORK_ROOM)
    }

    /// The bytes left, when `stack_pointer` is at least one step below the last report.
    pub fn note(&self, stack_pointer: u64) -> Option<u64> {
        let left = self.left(stack_pointer)?;
        let reported = self.reported.load(Ordering::Relaxed);
        if stack_pointer.saturating_add(LOW_STEP) > reported {
            return None;
        }
        self.reported.store(stack_pointer, Ordering::Relaxed);
        Some(left)
    }
}
