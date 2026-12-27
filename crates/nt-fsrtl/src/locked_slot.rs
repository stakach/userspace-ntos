//! A pointer that is its own lock, for a list that must be found, locked and freed through one
//! word of somebody else's structure.

use core::sync::atomic::{AtomicU64, Ordering};

/// No pointer in the slot has this bit, because every block in it is aligned.
const LOCKED: u64 = 1;

/// Run `work` on the slot's pointer while no other caller has it. `work` may replace the pointer,
/// also by zero after it freed the block. It must be short: other callers repeat `wait` meanwhile.
pub fn with_locked_slot<T>(
    slot: &AtomicU64,
    mut wait: impl FnMut(),
    work: impl FnOnce(&mut u64) -> T,
) -> T {
    let mut pointer = loop {
        let seen = slot.load(Ordering::Relaxed) & !LOCKED;
        let taken =
            slot.compare_exchange_weak(seen, seen | LOCKED, Ordering::Acquire, Ordering::Relaxed);
        if taken.is_ok() {
            break seen;
        }
        wait();
    };
    let result = work(&mut pointer);
    debug_assert!(pointer & LOCKED == 0);
    slot.store(pointer, Ordering::Release);
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn work_sees_and_replaces_the_pointer_without_the_lock_bit() {
        let slot = AtomicU64::new(0);
        with_locked_slot(
            &slot,
            || unreachable!(),
            |pointer| {
                assert_eq!(*pointer, 0);
                assert_eq!(slot.load(Ordering::Relaxed), LOCKED);
                *pointer = 0x1000;
            },
        );
        assert_eq!(slot.load(Ordering::Relaxed), 0x1000);
        assert_eq!(
            with_locked_slot(&slot, || unreachable!(), |pointer| *pointer),
            0x1000
        );
    }

    #[test]
    fn callers_take_turns() {
        let slot = AtomicU64::new(0);
        std::thread::scope(|scope| {
            for _ in 0..4 {
                scope.spawn(|| {
                    for _ in 0..1000 {
                        with_locked_slot(&slot, std::thread::yield_now, |pointer| {
                            let seen = *pointer;
                            std::hint::spin_loop();
                            *pointer = seen + 2;
                        });
                    }
                });
            }
        });
        assert_eq!(slot.load(Ordering::Relaxed), 8000);
    }
}
