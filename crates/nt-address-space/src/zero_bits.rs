//! The x64 `ZeroBits` argument of `NtAllocateVirtualMemory` and `NtMapViewOfSection`.

use crate::extended_allocation::VmPlacement;

/// A 32-bit address keeps at least its 11 low bits.
const MAX_COUNT: u64 = 21;
const LOWEST_CEILING: u64 = u64::MAX >> (32 + MAX_COUNT);

/// The highest address `raw` allows, or `None` for a value neither service takes. Below 32 it is
/// how many upper bits of a 32-bit address must be zero; from 32 on it is an address mask, of
/// which only the leading zeroes matter.
pub fn highest_address(raw: u64) -> Option<u64> {
    match raw {
        0 => Some(u64::MAX),
        1..=MAX_COUNT => Some(u64::MAX >> (32 + raw)),
        22..32 => None,
        mask => Some(u64::MAX >> mask.leading_zeros()).filter(|highest| *highest >= LOWEST_CEILING),
    }
}

/// Where below `limit` an allocation or view may go. `ZeroBits` limits only an address the system
/// chooses, which `base` zero asks for.
pub fn placement(raw: u64, base: u64, limit: u64) -> Option<VmPlacement> {
    let highest = highest_address(raw)?;
    Some(VmPlacement::below(if base == 0 {
        limit.min(highest.saturating_add(1))
    } else {
        limit
    }))
}
