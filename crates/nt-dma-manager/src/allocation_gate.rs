//! Admission for one local DMA allocation record transition.

use core::sync::atomic::{AtomicU64, Ordering};

const PAGE_SIZE: u64 = 4096;
const LOW_CANONICAL_LIMIT: u64 = 1 << 47;
const SOURCE_LINE_BITS: u32 = 28;
const MAX_SOURCE_LINE: u32 = (1 << SOURCE_LINE_BITS) - 1;

/// Diagnostic identity of the code and stack that entered the allocation gate.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AllocationOwnerStamp {
    pub stack_page: u64,
    pub source_line: u32,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AllocationGateError {
    InvalidOwner,
    Busy { holder: AllocationOwnerStamp },
}

pub struct AllocationGate {
    // Zero is free; a held gate contains the complete owner in one atomic word.
    owner: AtomicU64,
    // Registration and release use the same sequential order. A release before registration
    // changes the epoch seen by the postcheck; a release after registration sees a waiter.
    release_epoch: AtomicU64,
    waiters: AtomicU64,
}

pub struct AllocationGuard<'a> {
    gate: &'a AllocationGate,
}

/// A release observation is a scheduling hint. It never owns a DMA record or authorizes retrying
/// an entered PutSG effect; the native continuation retains and validates that authority.
#[must_use = "retain the exact pending operation until its gate wait is resolved"]
pub struct AllocationWaiter<'a> {
    gate: &'a AllocationGate,
    observed_epoch: u64,
    released_at_registration: bool,
}

#[must_use = "a rejected gate admission owns a registered wait ticket"]
pub enum AllocationWaitAdmission<'a> {
    Acquired(AllocationGuard<'a>),
    Busy {
        holder: AllocationOwnerStamp,
        waiter: AllocationWaiter<'a>,
    },
    InvalidOwner,
}

impl AllocationGate {
    pub const fn new() -> Self {
        Self {
            owner: AtomicU64::new(0),
            release_epoch: AtomicU64::new(0),
            waiters: AtomicU64::new(0),
        }
    }

    pub fn try_acquire(
        &self,
        owner: AllocationOwnerStamp,
    ) -> Result<AllocationGuard<'_>, AllocationGateError> {
        let encoded = encode(owner).ok_or(AllocationGateError::InvalidOwner)?;
        self.owner
            .compare_exchange(0, encoded, Ordering::Acquire, Ordering::Acquire)
            .map(|_| AllocationGuard { gate: self })
            .map_err(|held| AllocationGateError::Busy {
                holder: decode(held),
            })
    }

    /// Snapshot before admission, then register on Busy. This order closes the gap where the
    /// worker releases the gate after Busy but before the IRQ continuation can register.
    pub fn try_acquire_or_register(
        &self,
        owner: AllocationOwnerStamp,
    ) -> AllocationWaitAdmission<'_> {
        let observed_epoch = self.release_epoch();
        match self.try_acquire(owner) {
            Ok(guard) => AllocationWaitAdmission::Acquired(guard),
            Err(AllocationGateError::Busy { holder }) => AllocationWaitAdmission::Busy {
                holder,
                waiter: self.register_after_busy(observed_epoch),
            },
            Err(AllocationGateError::InvalidOwner) => AllocationWaitAdmission::InvalidOwner,
        }
    }

    pub fn release_epoch(&self) -> u64 {
        self.release_epoch.load(Ordering::SeqCst)
    }

    /// Root uses this only to schedule an entered waiter. The worker must still retry the gate
    /// CAS before touching any local record, since another owner may have acquired it meanwhile.
    pub fn release_observed_since(&self, observed_epoch: u64) -> bool {
        self.release_epoch() != observed_epoch || self.owner.load(Ordering::Acquire) == 0
    }

    fn register_after_busy(&self, observed_epoch: u64) -> AllocationWaiter<'_> {
        self.waiters.fetch_add(1, Ordering::SeqCst);
        let released_at_registration =
            self.release_epoch() != observed_epoch || self.owner.load(Ordering::Acquire) == 0;
        AllocationWaiter {
            gate: self,
            observed_epoch,
            released_at_registration,
        }
    }

    /// Advisory wake census only: it does not authorize a DMA record or provider effect. The
    /// worker may use it to decide whether root needs a wake signal. If registration follows
    /// release, the ticket's postcheck observes that release instead.
    pub fn registered_waiters(&self) -> u64 {
        self.waiters.load(Ordering::SeqCst)
    }
}

impl<'a> AllocationWaiter<'a> {
    pub fn observed_epoch(&self) -> u64 {
        self.observed_epoch
    }

    pub fn release_observed(&self) -> bool {
        self.released_at_registration
            || self.gate.release_observed_since(self.observed_epoch)
    }

    /// Retry only a local gate admission. A release notification is advisory: another
    /// owner may have acquired the gate before this waiter runs again.
    pub fn try_acquire(
        &self,
        owner: AllocationOwnerStamp,
    ) -> Result<AllocationGuard<'a>, AllocationGateError> {
        self.gate.try_acquire(owner)
    }
}

impl Drop for AllocationWaiter<'_> {
    fn drop(&mut self) {
        let previous = self.gate.waiters.fetch_sub(1, Ordering::SeqCst);
        debug_assert!(previous > 0, "DMA gate waiter count underflow");
    }
}

fn encode(owner: AllocationOwnerStamp) -> Option<u64> {
    if owner.stack_page == 0
        || owner.stack_page >= LOW_CANONICAL_LIMIT
        || owner.stack_page % PAGE_SIZE != 0
        || owner.source_line == 0
        || owner.source_line > MAX_SOURCE_LINE
    {
        return None;
    }
    Some(((owner.stack_page / PAGE_SIZE) << SOURCE_LINE_BITS) | u64::from(owner.source_line))
}

fn decode(encoded: u64) -> AllocationOwnerStamp {
    debug_assert_ne!(encoded, 0);
    AllocationOwnerStamp {
        stack_page: (encoded >> SOURCE_LINE_BITS) * PAGE_SIZE,
        source_line: (encoded as u32) & MAX_SOURCE_LINE,
    }
}

impl Drop for AllocationGuard<'_> {
    fn drop(&mut self) {
        self.gate.owner.store(0, Ordering::Release);
        self.gate.release_epoch.fetch_add(1, Ordering::SeqCst);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn contender_sees_exact_holder_and_cannot_clear_it() {
        let gate = AllocationGate::new();
        let holder_stamp = AllocationOwnerStamp {
            stack_page: 0x1001_1000,
            source_line: 12620,
        };
        let contender_stamp = AllocationOwnerStamp {
            stack_page: 0x1001_2000,
            source_line: 13444,
        };

        let holder = gate
            .try_acquire(holder_stamp)
            .ok()
            .expect("initial owner acquires");
        let busy = gate
            .try_acquire(contender_stamp)
            .err()
            .expect("contender cannot acquire");
        assert!(
            gate.try_acquire(contender_stamp).is_err(),
            "a rejected contender cannot clear the held gate"
        );
        drop(holder);
        let _next = gate
            .try_acquire(contender_stamp)
            .ok()
            .expect("contender acquires after the exact holder releases");
        assert_eq!(
            busy,
            AllocationGateError::Busy {
                holder: holder_stamp
            },
            "contention must identify the exact held stack page and source line"
        );
    }

    #[test]
    fn invalid_stamps_never_acquire_or_replace_a_holder() {
        let gate = AllocationGate::new();
        let holder_stamp = AllocationOwnerStamp {
            stack_page: 0x1001_1000,
            source_line: 12620,
        };
        let invalid = [
            AllocationOwnerStamp {
                stack_page: 0,
                source_line: 1,
            },
            AllocationOwnerStamp {
                stack_page: 0x1001_1001,
                source_line: 1,
            },
            AllocationOwnerStamp {
                stack_page: LOW_CANONICAL_LIMIT,
                source_line: 1,
            },
            AllocationOwnerStamp {
                stack_page: 0x1001_1000,
                source_line: 0,
            },
            AllocationOwnerStamp {
                stack_page: 0x1001_1000,
                source_line: MAX_SOURCE_LINE + 1,
            },
        ];

        for stamp in invalid {
            assert!(matches!(
                gate.try_acquire(stamp),
                Err(AllocationGateError::InvalidOwner)
            ));
            assert!(matches!(
                gate.try_acquire_or_register(stamp),
                AllocationWaitAdmission::InvalidOwner
            ));
            assert_eq!(gate.registered_waiters(), 0);
        }
        let holder = gate
            .try_acquire(holder_stamp)
            .ok()
            .expect("valid owner acquires");
        for stamp in invalid {
            assert!(matches!(
                gate.try_acquire(stamp),
                Err(AllocationGateError::InvalidOwner)
            ));
            assert!(matches!(
                gate.try_acquire_or_register(stamp),
                AllocationWaitAdmission::InvalidOwner
            ));
            assert_eq!(gate.registered_waiters(), 0);
            assert_eq!(
                gate.try_acquire(holder_stamp).err(),
                Some(AllocationGateError::Busy {
                    holder: holder_stamp
                })
            );
        }
        drop(holder);
        assert!(gate.try_acquire(holder_stamp).is_ok());
    }

    #[test]
    fn high_valid_page_and_line_keep_their_full_identity() {
        let gate = AllocationGate::new();
        let stamp = AllocationOwnerStamp {
            stack_page: LOW_CANONICAL_LIMIT - PAGE_SIZE,
            source_line: MAX_SOURCE_LINE,
        };
        let holder = gate
            .try_acquire(stamp)
            .ok()
            .expect("boundary owner acquires");
        let contender = AllocationOwnerStamp {
            stack_page: stamp.stack_page - PAGE_SIZE,
            source_line: stamp.source_line - 1,
        };
        assert_eq!(
            gate.try_acquire(contender).err(),
            Some(AllocationGateError::Busy { holder: stamp })
        );
        drop(holder);
        assert!(gate.try_acquire(contender).is_ok());
    }

    fn wait_on<'a>(gate: &'a AllocationGate, stamp: AllocationOwnerStamp) -> AllocationWaiter<'a> {
        match gate.try_acquire_or_register(stamp) {
            AllocationWaitAdmission::Busy { waiter, .. } => waiter,
            _ => panic!("held gate must register a waiter"),
        }
    }

    #[test]
    fn registered_waiter_observes_release_without_claiming_the_record() {
        let gate = AllocationGate::new();
        let holder = gate
            .try_acquire(AllocationOwnerStamp {
                stack_page: 0x1001_1000,
                source_line: 12620,
            })
            .unwrap();
        let contender = AllocationOwnerStamp {
            stack_page: 0x1001_2000,
            source_line: 13444,
        };
        let waiter = wait_on(&gate, contender);
        assert_eq!(gate.registered_waiters(), 1);
        assert!(!waiter.release_observed());
        drop(holder);
        assert!(waiter.release_observed());
        assert_eq!(gate.registered_waiters(), 1);
        drop(waiter);
        assert_eq!(gate.registered_waiters(), 0);
        assert!(gate.try_acquire(contender).is_ok());
    }

    #[test]
    fn root_release_hint_covers_pre_service_release_and_recontended_wake() {
        let gate = AllocationGate::new();
        let first_stamp = AllocationOwnerStamp { stack_page: 0x1001_1000, source_line: 12620 };
        let waiter_stamp = AllocationOwnerStamp { stack_page: 0x1001_2000, source_line: 13444 };
        let next_stamp = AllocationOwnerStamp { stack_page: 0x1001_3000, source_line: 13445 };
        let first = gate.try_acquire(first_stamp).unwrap();
        let waiter = wait_on(&gate, waiter_stamp);
        let observed = waiter.observed_epoch();
        assert!(!gate.release_observed_since(observed));
        drop(first);
        let next = gate.try_acquire(next_stamp).unwrap();
        assert!(gate.release_observed_since(observed),
            "root must find a release that preceded the wait service");
        assert!(matches!(waiter.try_acquire(waiter_stamp),
            Err(AllocationGateError::Busy { holder }) if holder == next_stamp),
            "the release hint cannot confer admission past a new holder");
        drop(next);
        assert!(waiter.try_acquire(waiter_stamp).is_ok());
    }

    #[test]
    fn release_between_busy_and_registration_is_found_by_the_postcheck() {
        let gate = AllocationGate::new();
        let first = gate
            .try_acquire(AllocationOwnerStamp {
                stack_page: 0x1001_1000,
                source_line: 12620,
            })
            .unwrap();
        let observed = gate.release_epoch();
        assert!(matches!(
            gate.try_acquire(AllocationOwnerStamp {
                stack_page: 0x1001_2000,
                source_line: 13444,
            }),
            Err(AllocationGateError::Busy { .. })
        ));
        drop(first);
        let second = gate
            .try_acquire(AllocationOwnerStamp {
                stack_page: 0x1001_3000,
                source_line: 13445,
            })
            .unwrap();
        let waiter = gate.register_after_busy(observed);
        assert!(
            waiter.release_observed(),
            "the old holder released even though another holder acquired before registration"
        );
        assert_eq!(gate.registered_waiters(), 1);
        drop(waiter);
        assert!(
            matches!(
                gate.try_acquire(AllocationOwnerStamp {
                    stack_page: 0x1001_2000,
                    source_line: 13444,
                }),
                Err(AllocationGateError::Busy { .. })
            ),
            "an observed release is only a retry hint, not allocation authority"
        );
        drop(second);
    }

    #[test]
    fn one_release_is_observed_by_each_registered_waiter() {
        let gate = AllocationGate::new();
        let holder = gate
            .try_acquire(AllocationOwnerStamp {
                stack_page: 0x1001_1000,
                source_line: 12620,
            })
            .unwrap();
        let first = wait_on(
            &gate,
            AllocationOwnerStamp {
                stack_page: 0x1001_2000,
                source_line: 13444,
            },
        );
        let second = wait_on(
            &gate,
            AllocationOwnerStamp {
                stack_page: 0x1001_3000,
                source_line: 13445,
            },
        );
        assert_eq!(gate.registered_waiters(), 2);
        drop(holder);
        assert!(first.release_observed());
        assert!(second.release_observed());
        drop(first);
        assert_eq!(gate.registered_waiters(), 1);
        drop(second);
        assert_eq!(gate.registered_waiters(), 0);
    }

    #[test]
    fn stale_waiter_cannot_clear_or_authorize_a_later_holder() {
        let gate = AllocationGate::new();
        let first = gate
            .try_acquire(AllocationOwnerStamp {
                stack_page: 0x1001_1000,
                source_line: 12620,
            })
            .unwrap();
        let stale = wait_on(
            &gate,
            AllocationOwnerStamp {
                stack_page: 0x1001_2000,
                source_line: 13444,
            },
        );
        drop(first);
        let later_stamp = AllocationOwnerStamp {
            stack_page: 0x1001_3000,
            source_line: 13445,
        };
        let later = gate.try_acquire(later_stamp).unwrap();
        assert!(stale.release_observed());
        let fresh = wait_on(
            &gate,
            AllocationOwnerStamp {
                stack_page: 0x1001_4000,
                source_line: 13446,
            },
        );
        assert!(
            !fresh.release_observed(),
            "a new wait must observe the later holder's own release epoch"
        );
        drop(stale);
        assert_eq!(gate.registered_waiters(), 1);
        assert_eq!(
            gate.try_acquire(later_stamp).err(),
            Some(AllocationGateError::Busy {
                holder: later_stamp
            })
        );
        drop(later);
        assert!(fresh.release_observed());
    }
}
