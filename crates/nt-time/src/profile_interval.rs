//! How often a profile source samples (`KeSetIntervalProfile`, `HalSetProfileInterval`).

const PROFILE_TIME: u32 = 0;
const PROFILE_ALIGNMENT_FIXUP: u32 = 1;

/// The intervals of the two sources the kernel itself knows, in 100 ns units for time.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ProfileIntervals {
    time: u32,
    alignment_fixup: u32,
}

impl ProfileIntervals {
    /// 7.8 ms, and no alignment interval.
    pub const fn new() -> Self {
        Self {
            time: 78_125,
            alignment_fixup: 0,
        }
    }

    /// A source the HAL does not support has no interval.
    pub const fn get(&self, source: u32) -> u32 {
        match source {
            PROFILE_TIME => self.time,
            PROFILE_ALIGNMENT_FIXUP => self.alignment_fixup,
            _ => 0,
        }
    }

    /// Setting the interval of any other source does nothing.
    pub fn set(&mut self, source: u32, interval: u32) {
        match source {
            PROFILE_TIME => self.time = clock_interval(interval),
            PROFILE_ALIGNMENT_FIXUP => self.alignment_fixup = interval,
            _ => {}
        }
    }
}

impl Default for ProfileIntervals {
    fn default() -> Self {
        Self::new()
    }
}

/// The nearest interval the real-time clock can give: 500 ms halved up to twelve times.
fn clock_interval(interval: u32) -> u32 {
    let interval = (interval & !(1 << 31)).max(1221);
    let mut current: u32 = 5_000_000;
    loop {
        let next = current.div_ceil(2);
        if interval > current - next / 2 {
            return current;
        }
        current = next;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_clock_rounds_to_a_rate_it_has() {
        let mut intervals = ProfileIntervals::new();
        assert_eq!(intervals.get(PROFILE_TIME), 78_125);
        for (asked, given) in [
            (0, 1221),
            (1221, 1221),
            (10_000, 9766),
            (78_125, 78_125),
            (4_000_000, 5_000_000),
            (u32::MAX, 5_000_000),
        ] {
            intervals.set(PROFILE_TIME, asked);
            assert_eq!(intervals.get(PROFILE_TIME), given, "{asked}");
        }
    }

    #[test]
    fn only_the_kernels_own_sources_keep_an_interval() {
        let mut intervals = ProfileIntervals::new();
        intervals.set(PROFILE_ALIGNMENT_FIXUP, 7);
        intervals.set(2, 9);
        assert_eq!(intervals.get(PROFILE_ALIGNMENT_FIXUP), 7);
        assert_eq!(intervals.get(2), 0);
    }
}
