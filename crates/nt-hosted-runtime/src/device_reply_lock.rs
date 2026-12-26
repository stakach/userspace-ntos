//! The component device-reply lock word, and DPC admission over it (#420).
//!
//! A hosted driver's PASSIVE lanes serialize their device-service root Calls (device
//! properties, contiguous RAM, PnP notifications, ...) on one word in the component's pool page,
//! and hold it across the Call.
//!
//! The root may need another lane of the driver before it can answer that Call, and it does not
//! get past a running lane. So a lane that finds the word held marks it `WAKE_OWED` and parks
//! until the word changes; it never spins (#1225, KVM 52005745393).
//!
//! A DPC that reaches the same word (MmGetPhysicalAddress,
//! MmUnmapIoSpace, IoReportTargetDeviceChangeAsynchronous) while a lane holds it can only spin:
//! the root cannot answer the holder's Call while it drives the DPC (boot 44963863150).
//!
//! The domain is one NT processor, so the root does not start a DPC over a holder. Admission
//! marks the word `WAKE_OWED` too; the holder's release then reports that it must wake the root,
//! which resumes the parked lanes and whose next DPC pass delivers the still-queued DPC.
//!
//! Word: `0` free, else `HELD | WAKE_OWED? | stack pointer` (the holder lane, for diagnostics
//! and exact release).

use core::sync::atomic::{AtomicU64, Ordering};

const HELD: u64 = 1 << 62;
const WAKE_OWED: u64 = 1 << 61;
const STACK_MASK: u64 = WAKE_OWED - 1;
/// Admission retries only a word that changed under its compare-exchange.
const ADMISSION_ATTEMPTS: usize = 4;

fn held_word(stack_pointer: u64) -> u64 {
    HELD | (stack_pointer & STACK_MASK)
}

/// The holder lane recorded in a held word.
pub fn device_reply_holder(word: u64) -> Option<u64> {
    (word & HELD != 0).then_some(word & STACK_MASK)
}

/// What an acquisition by one lane came to.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DeviceReplyAcquire {
    Acquired,
    /// Held. The holder's release now owes a wake: park until the word is not `observed`.
    Park { observed: u64, holder_stack_pointer: u64 },
}

/// Take the free word for the lane running on `stack_pointer`, or register the lane's wait.
pub fn acquire_device_reply_lock(word: &AtomicU64, stack_pointer: u64) -> DeviceReplyAcquire {
    loop {
        let Err(held) = word.compare_exchange(0, held_word(stack_pointer), Ordering::Acquire,
            Ordering::Relaxed) else { return DeviceReplyAcquire::Acquired; };
        let observed = held | WAKE_OWED;
        if held == observed
            || word.compare_exchange(held, observed, Ordering::Relaxed, Ordering::Relaxed).is_ok()
        {
            return DeviceReplyAcquire::Park {
                observed, holder_stack_pointer: observed & STACK_MASK,
            };
        }
    }
}

/// What the releasing lane owes after its release.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DeviceReplyRelease {
    Released,
    /// A lane parked on this hold, or the root deferred a DPC over it: wake the root.
    WakeRoot,
}

/// Release by the exact holder. `Err` is the observed word, left unchanged.
pub fn release_device_reply_lock(
    word: &AtomicU64,
    stack_pointer: u64,
) -> Result<DeviceReplyRelease, u64> {
    let held = held_word(stack_pointer);
    let mut observed = word.load(Ordering::Acquire);
    // Only the holder clears the word and everyone else only adds WAKE_OWED, so this retries at
    // most once, after a concurrent mark.
    loop {
        if observed & !WAKE_OWED != held {
            return Err(observed);
        }
        match word.compare_exchange(observed, 0, Ordering::Release, Ordering::Acquire) {
            Ok(_) if observed & WAKE_OWED != 0 => return Ok(DeviceReplyRelease::WakeRoot),
            Ok(_) => return Ok(DeviceReplyRelease::Released),
            Err(actual) => observed = actual,
        }
    }
}

/// Root's DPC admission for the domain that owns `word`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DeviceReplyDpcAdmission {
    Start,
    /// A lane holds the word; the DPC stays queued and the holder's release wakes the root.
    Deferred { holder_stack_pointer: u64 },
}

/// Never waits. A held word is marked so its release wakes the root.
pub fn admit_dpc_over_device_reply_lock(word: &AtomicU64) -> DeviceReplyDpcAdmission {
    let mut observed = word.load(Ordering::Acquire);
    for _ in 0..ADMISSION_ATTEMPTS {
        if observed == 0 {
            return DeviceReplyDpcAdmission::Start;
        }
        match word.compare_exchange(observed, observed | WAKE_OWED, Ordering::AcqRel,
            Ordering::Acquire)
        {
            Ok(_) => return DeviceReplyDpcAdmission::Deferred {
                holder_stack_pointer: observed & STACK_MASK,
            },
            Err(actual) => observed = actual,
        }
    }
    // Still changing: defer without the mark. The changing word belongs to a running lane,
    // whose next root event opens another DPC pass.
    DeviceReplyDpcAdmission::Deferred { holder_stack_pointer: observed & STACK_MASK }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PRIMARY: u64 = 0x1000_f01f_800;
    const WORKER: u64 = 0x1001_121f_000;

    fn acquired(word: &AtomicU64, lane: u64) {
        assert_eq!(acquire_device_reply_lock(word, lane), DeviceReplyAcquire::Acquired);
    }

    #[test]
    fn a_dpc_never_starts_over_a_holder_and_its_release_wakes_the_root() {
        let word = AtomicU64::new(0);
        assert_eq!(admit_dpc_over_device_reply_lock(&word), DeviceReplyDpcAdmission::Start);

        acquired(&word, PRIMARY);
        assert_eq!(admit_dpc_over_device_reply_lock(&word),
            DeviceReplyDpcAdmission::Deferred { holder_stack_pointer: PRIMARY },
            "a DPC started over the holder could only spin on it");
        assert_eq!(device_reply_holder(word.load(Ordering::Relaxed)), Some(PRIMARY));
        assert!(matches!(acquire_device_reply_lock(&word, WORKER),
            DeviceReplyAcquire::Park { .. }), "the deferral mark does not free the word");

        assert_eq!(release_device_reply_lock(&word, PRIMARY), Ok(DeviceReplyRelease::WakeRoot),
            "the deferred DPC is delivered by an explicit wake, not by an unrelated event");
        assert_eq!(admit_dpc_over_device_reply_lock(&word), DeviceReplyDpcAdmission::Start);
    }

    #[test]
    fn a_contended_lane_parks_until_the_holder_wakes_it() {
        const OTHER_WORKER: u64 = 0x1001_122f_000;
        let word = AtomicU64::new(0);
        acquired(&word, PRIMARY);
        let parked = acquire_device_reply_lock(&word, WORKER);
        let DeviceReplyAcquire::Park { observed, holder_stack_pointer } = parked else {
            panic!("the word is held");
        };
        assert_eq!(holder_stack_pointer, PRIMARY);
        assert_eq!(word.load(Ordering::Relaxed), observed, "the lane parks on the marked word");
        assert_eq!(acquire_device_reply_lock(&word, OTHER_WORKER), parked,
            "every waiter parks on the same value");

        assert_eq!(release_device_reply_lock(&word, PRIMARY), Ok(DeviceReplyRelease::WakeRoot));
        assert_ne!(word.load(Ordering::Relaxed), observed, "the parked lanes are ready");
        acquired(&word, WORKER);
        // The lane that lost the race waits for the new holder.
        assert!(matches!(acquire_device_reply_lock(&word, OTHER_WORKER),
            DeviceReplyAcquire::Park { holder_stack_pointer: WORKER, .. }));
        assert_eq!(release_device_reply_lock(&word, WORKER), Ok(DeviceReplyRelease::WakeRoot));
    }

    #[test]
    fn a_release_nobody_waits_for_owes_no_wake() {
        let word = AtomicU64::new(0);
        acquired(&word, PRIMARY);
        assert_eq!(release_device_reply_lock(&word, PRIMARY), Ok(DeviceReplyRelease::Released));
        assert_eq!(word.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn only_the_exact_holder_releases() {
        let word = AtomicU64::new(0);
        acquired(&word, PRIMARY);
        let _ = admit_dpc_over_device_reply_lock(&word);
        assert!(release_device_reply_lock(&word, WORKER).is_err());
        assert_eq!(device_reply_holder(word.load(Ordering::Relaxed)), Some(PRIMARY));
        assert_eq!(release_device_reply_lock(&word, PRIMARY), Ok(DeviceReplyRelease::WakeRoot));
        assert!(release_device_reply_lock(&word, PRIMARY).is_err(), "a free word has no holder");
    }
}
