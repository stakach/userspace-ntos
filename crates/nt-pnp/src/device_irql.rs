//! The IRQL of a device's interrupt.
//!
//! The platform numbers its interrupt vectors from 1, so a vector is not an IRQL by itself: 1 and
//! 2 are the levels of APCs and DPCs, and what is above the device levels belongs to the clock,
//! to interprocessor interrupts and to HIGH_LEVEL.

use nt_cm_resources::InterruptDescriptor;

/// The device levels of an x64 system.
const LOWEST: u32 = 3;
const HIGHEST: u32 = 12;

/// The IRQL at which the interrupt routine of `vector` runs.
pub const fn device_irql(vector: u32) -> u8 {
    if vector < LOWEST {
        LOWEST as u8
    } else if vector > HIGHEST {
        HIGHEST as u8
    } else {
        vector as u8
    }
}

/// The translated descriptor of an interrupt: `Level` is its IRQL.
pub fn translated_interrupt_descriptor(
    vector: u32,
    affinity: u64,
    flags: u16,
    share: u8,
) -> InterruptDescriptor {
    InterruptDescriptor {
        level: device_irql(vector).into(),
        vector,
        affinity,
        flags,
        share,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_vector_interrupts_a_dpc_and_none_the_clock() {
        for vector in 1..=255 {
            assert!((3..=12).contains(&device_irql(vector)), "vector {vector}");
        }
    }

    #[test]
    fn a_higher_vector_never_has_a_lower_irql() {
        for vector in 1..255 {
            assert!(device_irql(vector) <= device_irql(vector + 1));
        }
    }

    #[test]
    fn the_translated_level_is_the_irql_and_the_vector_stays() {
        let low = translated_interrupt_descriptor(1, 1, 0, 3);
        assert_eq!((low.level, low.vector), (3, 1));
        let high = translated_interrupt_descriptor(14, 1, 0, 3);
        assert_eq!((high.level, high.vector), (12, 14));
    }
}
