//! NT5 x64 image view placement values, independent of PE bytes and native mapping effects.

use crate::{ALLOCATION_GRANULARITY, PAGE_SIZE, STATUS_CONFLICTING_ADDRESSES,
    STATUS_INVALID_PARAMETER_4};

const IMAGE_NOT_AT_BASE: u32 = 0x4000_0003;
const IMAGE_MACHINE_TYPE_MISMATCH: u32 = 0x4000_000e;
const NATIVE_MACHINE: u16 = 0x8664;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ImageViewPlacementRequest {
    pub preferred_base: u64,
    pub requested_base: Option<u64>,
    /// Candidate supplied by the target's genuine VAD allocator; this is not mapping authority.
    pub alternate_base: Option<u64>,
    pub image_size: u64,
    pub highest_admitted_address: u64,
    /// Raw NtMapViewOfSection x64 ZeroBits; see [`crate::zero_bits`].
    pub zero_bits: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ImageViewPlacement {
    pub base: u64,
    pub size: u64,
    pub status: u32,
}

impl ImageViewPlacement {
    /// What `NtMapViewOfSection` reports for this view in a process that runs `process_machine`'s
    /// code. The view of another machine's code stays mapped; the loader decides what to do with
    /// it. A 32-bit process also has native images.
    pub fn status_in(self, process_machine: u16, image_machine: u16, contains_code: bool) -> u32 {
        if contains_code && image_machine != process_machine && image_machine != NATIVE_MACHINE {
            IMAGE_MACHINE_TYPE_MISMATCH
        } else {
            self.status
        }
    }
}

/// `available` is an already serialized target VAD conflict query, not a physical capability or
/// permission token. The caller must retain exact target ownership through native publication.
pub fn plan_image_view_placement(
    request: ImageViewPlacementRequest,
    mut available: impl FnMut(u64, u64) -> bool,
) -> Result<ImageViewPlacement, u32> {
    let highest = crate::zero_bits::highest_address(request.zero_bits)
        .ok_or(STATUS_INVALID_PARAMETER_4)?;
    let size = request.image_size.checked_add(PAGE_SIZE - 1)
        .map(|size| size & !(PAGE_SIZE - 1)).filter(|size| *size != 0)
        .ok_or(STATUS_CONFLICTING_ADDRESSES)?;
    let valid = |base: u64, constrained: bool| {
        let ceiling = if constrained {
            request.highest_admitted_address.min(highest)
        } else { request.highest_admitted_address };
        base >= ALLOCATION_GRANULARITY && base.checked_add(size - 1).is_some_and(|end| end <= ceiling)
    };
    let plan = |base| ImageViewPlacement {
        base, size,
        status: if base == request.preferred_base { 0 } else { IMAGE_NOT_AT_BASE },
    };
    if let Some(base) = request.requested_base.filter(|base| *base != 0) {
        if highest != u64::MAX && base.checked_add(size).is_none_or(|end| end > highest)
        {
            return Err(STATUS_INVALID_PARAMETER_4);
        }
        let base = base & !(ALLOCATION_GRANULARITY - 1);
        return if valid(base, false) && available(base, size) { Ok(plan(base)) }
            else { Err(STATUS_CONFLICTING_ADDRESSES) };
    }
    let preferred = request.preferred_base & !(ALLOCATION_GRANULARITY - 1);
    if valid(preferred, true) && available(preferred, size) { return Ok(plan(preferred)); }
    if let Some(base) = request.alternate_base {
        if base & (ALLOCATION_GRANULARITY - 1) == 0 && valid(base, true) && available(base, size) {
            return Ok(plan(base));
        }
    }
    Err(STATUS_CONFLICTING_ADDRESSES)
}
