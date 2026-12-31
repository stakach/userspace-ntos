//! The descriptors a debugger sees for the selectors of a 32-bit thread.

/// Present, ring 3, 32-bit.
const USER_SEGMENT: u64 = 1 << 47 | 3 << 45 | 1 << 54;
/// The type field with the bit that says code or data.
const CODE: u64 = 0x1B << 40;
const DATA: u64 = 0x13 << 40;
/// A limit of `0xFFFFF` pages.
const FLAT: u64 = 0xFFFF | 0xF << 48 | 1 << 55;

/// The selectors a thread runs with.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ThreadSelectors {
    pub code: u32,
    pub data: u32,
    pub teb: u32,
}

/// The `LDT_ENTRY` of `selector`, zero for the null selector, `None` for one the thread does not
/// have. `teb32` is the address of its 32-bit TEB.
pub fn descriptor(selector: u32, thread: ThreadSelectors, teb32: u32) -> Option<u64> {
    let selector = selector | 3;
    let base = u64::from(teb32);
    if selector == 3 {
        Some(0)
    } else if selector == thread.code {
        Some(USER_SEGMENT | CODE | FLAT)
    } else if selector == thread.data {
        Some(USER_SEGMENT | DATA | FLAT)
    } else if selector == thread.teb {
        Some(USER_SEGMENT | DATA | 0xFFF | (base & 0xFF_FFFF) << 16 | (base >> 24) << 56)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const THREAD: ThreadSelectors = ThreadSelectors {
        code: 0x23,
        data: 0x2B,
        teb: 0x53,
    };

    #[test]
    fn each_selector_has_its_descriptor() {
        let entry = |selector| descriptor(selector, THREAD, 0x7FFD_D000);
        assert_eq!(entry(0), Some(0));
        assert_eq!(entry(0x23), Some(0x00CF_FB00_0000_FFFF));
        assert_eq!(entry(0x2B), Some(0x00CF_F300_0000_FFFF));
        assert_eq!(entry(0x53), Some(0x7F40_F3FD_D000_0FFF));
        // The privilege level of the question does not matter.
        assert_eq!(entry(0x20), entry(0x23));
        assert_eq!(entry(0x33), None);
    }
}
