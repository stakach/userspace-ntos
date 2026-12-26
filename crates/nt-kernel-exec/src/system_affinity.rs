//! `KeSetSystemAffinityThreadEx` and `KeRevertToUserAffinityThreadEx`: which processor a kernel
//! thread runs on while it restricts itself.

/// A thread's system affinity and the processor it runs on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SystemAffinity {
    /// Zero while the thread follows its user affinity.
    pub mask: u64,
    pub processor: u8,
}

impl SystemAffinity {
    /// A thread that has not restricted itself runs on `home`.
    pub const fn unrestricted(home: u8) -> Self {
        Self { mask: 0, processor: home }
    }

    /// The state after a request for `mask`. A thread that may stay where it is does not move.
    /// Zero returns to the user affinity and `home`. `None` if `mask` names no active processor,
    /// which is a caller error.
    pub const fn request(self, mask: u64, active: u64, home: u8) -> Option<Self> {
        if mask == 0 {
            return Some(Self::unrestricted(home));
        }
        let allowed = mask & active;
        if allowed == 0 {
            return None;
        }
        let stays = (allowed >> self.processor) & 1 != 0;
        let processor = if stays { self.processor } else { allowed.trailing_zeros() as u8 };
        Some(Self { mask, processor })
    }
}

#[cfg(test)]
mod tests {
    use super::SystemAffinity;

    const ACTIVE: u64 = 0b1111;

    #[test]
    fn a_thread_visits_each_processor_and_returns_home() {
        let home = SystemAffinity::unrestricted(0);
        for processor in 0..4u8 {
            let there = home.request(1 << processor, ACTIVE, 0).unwrap();
            assert_eq!(there, SystemAffinity { mask: 1 << processor, processor });
            assert_eq!(there.request(home.mask, ACTIVE, 0), Some(home));
        }
    }

    #[test]
    fn nested_requests_restore_the_outer_one() {
        let outer = SystemAffinity::unrestricted(0).request(0b0100, ACTIVE, 0).unwrap();
        let inner = outer.request(0b1000, ACTIVE, 0).unwrap();
        assert_eq!(inner.processor, 3);
        assert_eq!(inner.request(outer.mask, ACTIVE, 0), Some(outer));
    }

    #[test]
    fn a_thread_stays_where_it_is_when_it_may() {
        let there = SystemAffinity::unrestricted(0).request(0b1100, ACTIVE, 0).unwrap();
        assert_eq!(there.processor, 2);
        assert_eq!(there.request(0b1110, ACTIVE, 0).unwrap().processor, 2);
    }

    #[test]
    fn an_affinity_without_an_active_processor_is_refused() {
        assert_eq!(SystemAffinity::unrestricted(0).request(1 << 4, ACTIVE, 0), None);
        let partly = SystemAffinity::unrestricted(0).request(0b1_0010, ACTIVE, 0).unwrap();
        assert_eq!((partly.mask, partly.processor), (0b1_0010, 1));
    }
}
