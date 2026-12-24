//! The caller's array of handles for a wait on several objects.
//!
//! `NtWaitForMultipleObjects` takes `HANDLE` entries. `NtWaitForMultipleObjects32` takes
//! `LONG` entries, which are half as wide and widen to a handle with their sign, so that a
//! pseudo-handle such as -1 keeps its meaning.

/// The declared width of one array entry.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WaitHandleWidth {
    /// `HANDLE`.
    Handle,
    /// `LONG`.
    Long,
}

impl WaitHandleWidth {
    const fn bytes(self) -> u64 {
        match self {
            Self::Handle => 8,
            Self::Long => 4,
        }
    }

    /// Whether the array starts at the natural alignment of its entries.
    pub const fn aligned(self, array: u64) -> bool {
        array % self.bytes() == 0
    }

    /// The address of entry `index`, unless it lies beyond the address space.
    pub const fn entry(self, array: u64, index: usize) -> Option<u64> {
        match (index as u64).checked_mul(self.bytes()) {
            Some(offset) => array.checked_add(offset),
            None => None,
        }
    }
}

/// `LongToHandle`.
pub const fn long_to_handle(entry: u32) -> u64 {
    entry as i32 as i64 as u64
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn long_entries_are_packed_and_need_only_their_own_alignment() {
        assert_eq!(WaitHandleWidth::Long.entry(0x1004, 3), Some(0x1010));
        assert_eq!(WaitHandleWidth::Handle.entry(0x1000, 3), Some(0x1018));
        assert!(WaitHandleWidth::Long.aligned(0x1004));
        assert!(!WaitHandleWidth::Long.aligned(0x1002));
        assert!(!WaitHandleWidth::Handle.aligned(0x1004));
    }

    #[test]
    fn a_long_widens_to_a_handle_with_its_sign() {
        assert_eq!(long_to_handle(0x2c), 0x2c);
        // The current process and thread pseudo-handles.
        assert_eq!(long_to_handle(0xffff_ffff), u64::MAX);
        assert_eq!(long_to_handle(0xffff_fffe), u64::MAX - 1);
    }

    #[test]
    fn an_entry_beyond_the_address_space_has_no_address() {
        assert_eq!(WaitHandleWidth::Long.entry(u64::MAX - 3, 1), None);
        assert_eq!(WaitHandleWidth::Handle.entry(u64::MAX - 7, 1), None);
    }
}
