//! Buffer layout of `NtQueryMultipleValueKey`.

/// `KEY_VALUE_ENTRY` on x64: the name pointer, then DataLength, DataOffset and Type.
pub const ENTRY_BYTES: u64 = 24;
/// Where DataLength, DataOffset and Type start in an entry.
pub const ENTRY_RESULT_OFFSET: u64 = 8;
/// More values than this are refused before any entry is read.
pub const MAXIMUM_VALUES: u32 = 0x1_0000;

/// Values are packed at 4-byte boundaries until one does not fit. The rest only add to the length
/// the caller needs.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MultipleValueLayout {
    capacity: u32,
    used: u32,
    required: u32,
    overflowed: bool,
}

impl MultipleValueLayout {
    pub const fn new(capacity: u32) -> Self {
        Self {
            capacity,
            used: 0,
            required: 0,
            overflowed: false,
        }
    }

    /// Place the next value. The outer `None` is a length no buffer could have; the inner one is
    /// a value that is not returned.
    pub fn place(&mut self, data_length: u32) -> Option<Option<u32>> {
        self.required = self
            .required
            .checked_next_multiple_of(4)?
            .checked_add(data_length)?;
        // Until a value is left out, both lengths agree.
        self.overflowed |= self.required > self.capacity;
        if self.overflowed {
            return Some(None);
        }
        self.used = self.required;
        Some(Some(self.used - data_length))
    }

    pub const fn used(&self) -> u32 {
        self.used
    }

    pub const fn required(&self) -> u32 {
        self.required
    }

    pub const fn overflowed(&self) -> bool {
        self.overflowed
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn values_are_packed_at_four_byte_boundaries() {
        let mut layout = MultipleValueLayout::new(16);
        assert_eq!(layout.place(6), Some(Some(0)));
        assert_eq!(layout.place(4), Some(Some(8)));
        assert_eq!(layout.place(0), Some(Some(12)));
        assert_eq!(
            (layout.used(), layout.required(), layout.overflowed()),
            (12, 12, false)
        );
    }

    #[test]
    fn nothing_follows_a_value_that_does_not_fit() {
        let mut layout = MultipleValueLayout::new(8);
        assert_eq!(layout.place(4), Some(Some(0)));
        assert_eq!(layout.place(6), Some(None));
        assert_eq!(layout.place(1), Some(None));
        assert_eq!(
            (layout.used(), layout.required(), layout.overflowed()),
            (4, 13, true)
        );
    }

    #[test]
    fn a_length_past_ulong_is_refused() {
        let mut layout = MultipleValueLayout::new(8);
        assert_eq!(layout.place(u32::MAX - 3), Some(None));
        assert_eq!(layout.place(4), None);
    }
}
