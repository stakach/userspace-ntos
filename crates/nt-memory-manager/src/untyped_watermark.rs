//! What is left of the boot Untyped.
//!
//! The kernel carves objects upward from a watermark. While the Untyped has any child the mark
//! never moves back, so neither a deleted object nor alignment padding can be used again.

/// The mark after `count` objects of `object_bytes` (a power of two), or `None` when they do not
/// fit in `total` and the kernel refuses them.
pub fn after_retype(mark: u64, total: u64, object_bytes: u64, count: u64) -> Option<u64> {
    mark.checked_next_multiple_of(object_bytes)?
        .checked_add(object_bytes.checked_mul(count)?)
        .filter(|&end| end <= total)
}

#[cfg(test)]
mod tests {
    use super::after_retype;

    const PAGE: u64 = 0x1000;
    const TOTAL: u64 = 1 << 30;

    #[test]
    fn objects_are_packed_from_the_mark() {
        assert_eq!(after_retype(0, TOTAL, PAGE, 3), Some(3 * PAGE));
        assert_eq!(after_retype(3 * PAGE, TOTAL, 16, 1), Some(3 * PAGE + 16));
    }

    #[test]
    fn alignment_padding_is_spent() {
        let block = 64 << 20;
        assert_eq!(after_retype(PAGE, TOTAL, block, 1), Some(2 * block));
        assert_eq!(after_retype(16, TOTAL, PAGE, 1), Some(2 * PAGE));
    }

    #[test]
    fn what_does_not_fit_is_refused() {
        assert_eq!(after_retype(TOTAL - PAGE, TOTAL, PAGE, 1), Some(TOTAL));
        assert_eq!(after_retype(TOTAL - PAGE, TOTAL, PAGE, 2), None);
        assert_eq!(after_retype(TOTAL - PAGE + 16, TOTAL, PAGE, 1), None);
        assert_eq!(after_retype(u64::MAX, TOTAL, PAGE, 1), None);
    }
}
