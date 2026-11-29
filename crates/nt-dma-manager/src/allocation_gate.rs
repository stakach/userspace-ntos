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
}

pub struct AllocationGuard<'a> {
    gate: &'a AllocationGate,
}

impl AllocationGate {
    pub const fn new() -> Self {
        Self {
            owner: AtomicU64::new(0),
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
}
