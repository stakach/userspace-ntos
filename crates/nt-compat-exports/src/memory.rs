//! Allocation-free address translation records for isolated kernel components.

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PhysicalMapping {
    pub virtual_start: u64,
    pub physical_start: u64,
    pub length: u64,
}

/// Highest address accepted by NT's user-buffer probe helpers on this x64 target.
pub const MM_USER_PROBE_ADDRESS: u64 = 0x0000_7fff_ffff_0000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UserProbeError {
    InvalidAlignment,
    DatatypeMisalignment,
    AccessViolation,
}

/// Validate the address, length, and alignment portion of `ProbeForRead`/`ProbeForWrite`.
/// A zero-length probe succeeds without inspecting either pointer or alignment, matching NT.
pub fn validate_user_probe(
    address: u64,
    length: u64,
    alignment: u64,
) -> Result<(), UserProbeError> {
    if length == 0 {
        return Ok(());
    }
    if !matches!(alignment, 1 | 2 | 4 | 8 | 16) {
        return Err(UserProbeError::InvalidAlignment);
    }
    if address & (alignment - 1) != 0 {
        return Err(UserProbeError::DatatypeMisalignment);
    }
    let last = address
        .checked_add(length - 1)
        .ok_or(UserProbeError::AccessViolation)?;
    if last >= MM_USER_PROBE_ADDRESS {
        return Err(UserProbeError::AccessViolation);
    }
    Ok(())
}

/// Resolve an address to the owning primary or repeated-lane stack interval.
pub fn component_stack_limits(
    address: u64,
    primary_base: u64,
    primary_bytes: u64,
    lane_base: u64,
    lane_stride: u64,
    lane_stack_bytes: u64,
    lane_count: usize,
) -> Option<(u64, u64)> {
    let primary_end = primary_base.checked_add(primary_bytes)?;
    if (primary_base..primary_end).contains(&address) {
        return Some((primary_base, primary_end));
    }
    if lane_stride == 0 || lane_stack_bytes == 0 || lane_stack_bytes > lane_stride {
        return None;
    }
    let lane_offset = address.checked_sub(lane_base)?;
    let lane = lane_offset / lane_stride;
    if lane >= lane_count as u64 || lane_offset % lane_stride >= lane_stack_bytes {
        return None;
    }
    let low = lane_base.checked_add(lane.checked_mul(lane_stride)?)?;
    Some((low, low.checked_add(lane_stack_bytes)?))
}

/// Append one mapped page, coalescing it with the preceding record only when both the virtual and
/// physical addresses are contiguous. Returns the new record count, or `None` when the fixed table
/// is full or the input is invalid.
pub fn append_physical_page(
    mappings: &mut [PhysicalMapping],
    count: usize,
    virtual_start: u64,
    physical_start: u64,
    page_size: u64,
) -> Option<usize> {
    if count > mappings.len()
        || page_size == 0
        || virtual_start & (page_size - 1) != 0
        || physical_start & (page_size - 1) != 0
        || !page_size.is_power_of_two()
    {
        return None;
    }
    if count != 0 {
        let previous = &mut mappings[count - 1];
        if previous.virtual_start.checked_add(previous.length) == Some(virtual_start)
            && previous.physical_start.checked_add(previous.length) == Some(physical_start)
        {
            previous.length = previous.length.checked_add(page_size)?;
            return Some(count);
        }
    }
    let record = mappings.get_mut(count)?;
    *record = PhysicalMapping {
        virtual_start,
        physical_start,
        length: page_size,
    };
    Some(count + 1)
}

/// Record a window that a device reaches at `physical_start`, in place of any earlier window at
/// the same virtual addresses. Returns the new record count, or `None` for an invalid window or a
/// full table.
pub fn publish_device_window(
    mappings: &mut [PhysicalMapping],
    count: usize,
    window: PhysicalMapping,
) -> Option<usize> {
    let end = window.virtual_start.checked_add(window.length)?;
    window.physical_start.checked_add(window.length)?;
    if window.length == 0 || count > mappings.len() {
        return None;
    }
    let overlaps = |row: &PhysicalMapping| {
        row.virtual_start < end && window.virtual_start < row.virtual_start + row.length
    };
    if let Some(row) = mappings[..count].iter_mut().find(|row| overlaps(row)) {
        *row = window;
        return Some(count);
    }
    *mappings.get_mut(count)? = window;
    Some(count + 1)
}

/// Translate a byte address through a set of non-overlapping physical mapping records.
pub fn physical_address(mappings: &[PhysicalMapping], virtual_address: u64) -> Option<u64> {
    mappings.iter().find_map(|mapping| {
        let offset = virtual_address.checked_sub(mapping.virtual_start)?;
        (offset < mapping.length)
            .then(|| mapping.physical_start.checked_add(offset))
            .flatten()
    })
}

/// Resolve a physical byte range to an existing virtual mapping. The requested range must fit in a
/// single record; callers that need a new cross-record mapping must ask the memory manager to build
/// one instead of receiving a partial alias.
pub fn virtual_address(
    mappings: &[PhysicalMapping],
    physical_address: u64,
    length: u64,
) -> Option<u64> {
    if length == 0 {
        return None;
    }
    mappings.iter().find_map(|mapping| {
        let offset = physical_address.checked_sub(mapping.physical_start)?;
        let end = offset.checked_add(length)?;
        (end <= mapping.length)
            .then(|| mapping.virtual_start.checked_add(offset))
            .flatten()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn contiguous_pages_coalesce_and_translate_offsets() {
        let mut mappings = [PhysicalMapping::default(); 4];
        let count = append_physical_page(&mut mappings, 0, 0x1000, 0x9000, 0x1000).unwrap();
        let count = append_physical_page(&mut mappings, count, 0x2000, 0xa000, 0x1000).unwrap();
        assert_eq!(count, 1);
        assert_eq!(mappings[0].length, 0x2000);
        assert_eq!(physical_address(&mappings[..count], 0x2345), Some(0xa345));
        assert_eq!(physical_address(&mappings[..count], 0x3000), None);
        assert_eq!(
            virtual_address(&mappings[..count], 0x9345, 0x20),
            Some(0x1345)
        );
        assert_eq!(virtual_address(&mappings[..count], 0xaff0, 0x20), None);
        assert_eq!(virtual_address(&mappings[..count], 0x9000, 0), None);
    }

    #[test]
    fn physical_discontinuity_starts_a_new_extent() {
        let mut mappings = [PhysicalMapping::default(); 2];
        let count = append_physical_page(&mut mappings, 0, 0x4000, 0x10000, 0x1000).unwrap();
        let count = append_physical_page(&mut mappings, count, 0x5000, 0x14000, 0x1000).unwrap();
        assert_eq!(count, 2);
        assert_eq!(physical_address(&mappings[..count], 0x5008), Some(0x14008));
        assert_eq!(
            append_physical_page(&mut mappings, count, 0x6000, 0x15000, 0x1000),
            Some(2)
        );
        assert!(append_physical_page(&mut mappings, count, 0x7000, 0x18000, 0x1000).is_none());
    }

    #[test]
    fn a_device_window_translates_to_the_address_its_device_uses() {
        let window = |virtual_start, physical_start| PhysicalMapping {
            virtual_start, physical_start, length: 0x4000,
        };
        let mut mappings = [PhysicalMapping::default(); 3];
        let count = append_physical_page(&mut mappings, 0, 0x1000, 0x9000, 0x1000).unwrap();
        let count = publish_device_window(&mut mappings, count, window(0x10_0000, 0x5000)).unwrap();
        assert_eq!(count, 2);
        assert_eq!(physical_address(&mappings[..count], 0x10_2010), Some(0x7010));
        assert_eq!(physical_address(&mappings[..count], 0x1010), Some(0x9010));
        // A restarted device may get the same addresses again with another device view.
        let count = publish_device_window(&mut mappings, count, window(0x10_0000, 0x8000)).unwrap();
        assert_eq!(count, 2);
        assert_eq!(physical_address(&mappings[..count], 0x10_2010), Some(0xa010));
        // A second controller of the same driver has its own window.
        let count = publish_device_window(&mut mappings, count, window(0x20_0000, 0x5000)).unwrap();
        assert_eq!(count, 3);
        assert_eq!(physical_address(&mappings[..count], 0x20_0000), Some(0x5000));
        assert_eq!(publish_device_window(&mut mappings, count, window(0x30_0000, 0x1000)), None);
        assert_eq!(publish_device_window(&mut mappings, 1,
            PhysicalMapping { length: 0, ..window(0x30_0000, 0x1000) }), None);
        assert_eq!(publish_device_window(&mut mappings, 1, window(u64::MAX - 1, 0x1000)), None);
    }

    #[test]
    fn invalid_page_geometry_is_rejected() {
        let mut mappings = [PhysicalMapping::default(); 1];
        assert!(append_physical_page(&mut mappings, 0, 0x1001, 0x2000, 0x1000).is_none());
        assert!(append_physical_page(&mut mappings, 0, 0x1000, 0x2000, 0x1800).is_none());
    }

    #[test]
    fn user_probe_matches_nt_range_and_alignment_rules() {
        assert_eq!(validate_user_probe(0, 0, 0), Ok(()));
        assert_eq!(validate_user_probe(0x1000, 8, 8), Ok(()));
        assert_eq!(
            validate_user_probe(0x1001, 8, 8),
            Err(UserProbeError::DatatypeMisalignment)
        );
        assert_eq!(
            validate_user_probe(0x1000, 8, 3),
            Err(UserProbeError::InvalidAlignment)
        );
        assert_eq!(
            validate_user_probe(MM_USER_PROBE_ADDRESS - 1, 2, 1),
            Err(UserProbeError::AccessViolation)
        );
        assert_eq!(
            validate_user_probe(u64::MAX - 3, 8, 1),
            Err(UserProbeError::AccessViolation)
        );
    }

    #[test]
    fn component_stack_limits_reject_gaps_and_resolve_each_lane() {
        assert_eq!(
            component_stack_limits(0x1080, 0x1000, 0x100, 0x2000, 0x400, 0x200, 3),
            Some((0x1000, 0x1100))
        );
        assert_eq!(
            component_stack_limits(0x2450, 0x1000, 0x100, 0x2000, 0x400, 0x200, 3),
            Some((0x2400, 0x2600))
        );
        assert_eq!(
            component_stack_limits(0x2650, 0x1000, 0x100, 0x2000, 0x400, 0x200, 3),
            None
        );
        assert_eq!(
            component_stack_limits(0x2c00, 0x1000, 0x100, 0x2000, 0x400, 0x200, 3),
            None
        );
        assert_eq!(
            component_stack_limits(0x1000, u64::MAX, 2, 0, 1, 1, 1),
            None
        );
    }
}
