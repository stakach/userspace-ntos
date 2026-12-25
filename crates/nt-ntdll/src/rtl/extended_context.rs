//! `CONTEXT_EX` layout, copying and extended-feature lookup for AMD64 and i386 contexts.
//!
//! The rules follow the `XSTATE_CONFIGURATION` the kernel publishes, so a context has an
//! extended area exactly when some feature is enabled.

use core::ptr;

const STATUS_BUFFER_OVERFLOW: u32 = 0x8000_0005;
const STATUS_INVALID_PARAMETER: u32 = 0xc000_000d;
const STATUS_NOT_SUPPORTED: u32 = 0xc000_00bb;

pub const CONTEXT_I386: u32 = 0x0001_0000;
pub const CONTEXT_AMD64: u32 = 0x0010_0000;
pub const CONTEXT_XSTATE: u32 = 0x40;
const CONTEXT_EXTENDED_REGISTERS: u32 = 0x20;
/// Request and report bits that select no register group.
const CONTEXT_STATE_BITS: u32 = 0xd800_0000;

/// Features 0 and 1 are the x87 and SSE state the legacy area holds.
const LEGACY_FEATURES: u64 = 3;
const FIRST_EXTENDED_FEATURE: u32 = 2;
const FEATURE_COUNT: u32 = 64;
const COMPACTED: u64 = 1 << 63;
const XSAVE_FORMAT_SIZE: u32 = 512;
const XSAVE_HEADER_SIZE: u32 = 64;
const XSTATE_ALIGNMENT: usize = 64;
/// Windows reports this offset for a context that has no extended area.
const ABSENT_XSTATE_OFFSET: i32 = 25;
const CONTROL_COMPACTION_ENABLED: u32 = 2;

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct XstateFeature {
    pub offset: u32,
    pub size: u32,
}

/// The leading fields of `XSTATE_CONFIGURATION`, as `KUSER_SHARED_DATA.XState` holds them.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct XstateConfiguration {
    pub enabled_features: u64,
    pub enabled_volatile_features: u64,
    pub size: u32,
    pub control_flags: u32,
    pub features: [XstateFeature; FEATURE_COUNT as usize],
    pub enabled_supervisor_features: u64,
    pub aligned_features: u64,
}

const _: () = {
    assert!(core::mem::offset_of!(XstateConfiguration, features) == 0x18);
    assert!(core::mem::offset_of!(XstateConfiguration, aligned_features) == 0x220);
};

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ContextChunk {
    pub offset: i32,
    pub length: u32,
}

/// `CONTEXT_EX`. The AMD64 record has eight more bytes, which nobody writes.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ContextEx {
    pub all: ContextChunk,
    pub legacy: ContextChunk,
    pub xstate: ContextChunk,
}

#[repr(C)]
struct XsaveHeader {
    mask: u64,
    compaction_mask: u64,
    reserved: [u64; 6],
}

const _: () = assert!(core::mem::size_of::<XsaveHeader>() == XSAVE_HEADER_SIZE as usize);

/// One architecture's `CONTEXT`. Each register group ends where the next one starts.
struct Layout {
    arch: u32,
    groups: u32,
    size: usize,
    legacy_size: usize,
    extended_record_size: usize,
    alignment: usize,
    size_slack: usize,
    flags_offset: usize,
    ranges: &'static [(usize, u32)],
}

const LAYOUTS: [Layout; 2] = [
    Layout {
        arch: CONTEXT_AMD64,
        groups: 0x1f,
        size: 0x4d0,
        legacy_size: 0x4d0,
        extended_record_size: 0x20,
        alignment: 16,
        size_slack: 7,
        flags_offset: 0x30,
        ranges: &[
            (0x38, 0x1),
            (0x3a, 0x4),
            (0x42, 0x1),
            (0x48, 0x10),
            (0x78, 0x2),
            (0x98, 0x1),
            (0xa0, 0x2),
            (0xf8, 0x1),
            (0x100, 0x8),
            (0x2a0, 0),
            (0x4b0, 0x10),
            (0x4d0, 0),
        ],
    },
    Layout {
        arch: CONTEXT_I386,
        groups: 0x3f,
        size: 0x2cc,
        legacy_size: 0xcc,
        extended_record_size: 0x18,
        alignment: 4,
        size_slack: 3,
        flags_offset: 0,
        ranges: &[
            (0x4, 0x10),
            (0x1c, 0x8),
            (0x8c, 0x4),
            (0x9c, 0x2),
            (0xb4, 0x1),
            (0xcc, 0x20),
            (0x1ec, 0),
            (0x2cc, 0),
        ],
    },
];

impl Layout {
    fn of(flags: u32) -> Option<&'static Self> {
        let layout = LAYOUTS.iter().find(|layout| flags & layout.arch != 0)?;
        let supported = CONTEXT_STATE_BITS | layout.arch | layout.groups | CONTEXT_XSTATE;
        (flags & !supported == 0).then_some(layout)
    }

    unsafe fn flags(&self, context: *const u8) -> u32 {
        unsafe { ptr::read_unaligned(context.add(self.flags_offset).cast()) }
    }

    unsafe fn copy_groups(&self, destination: *mut u8, flags: u32, source: *const u8) {
        unsafe {
            let marked = self.flags(destination) | flags;
            ptr::write_unaligned(destination.add(self.flags_offset).cast(), marked);
            for pair in self.ranges.windows(2) {
                let ((start, group), (end, _)) = (pair[0], pair[1]);
                if flags & group != 0 {
                    ptr::copy(source.add(start), destination.add(start), end - start);
                }
            }
        }
    }
}

impl XstateConfiguration {
    fn compacts(&self) -> bool {
        self.control_flags & CONTROL_COMPACTION_ENABLED != 0
    }

    fn feature(&self, id: u32) -> XstateFeature {
        self.features[id as usize]
    }

    /// Where `id` starts, counted from the XSAVE header.
    fn feature_offset(&self, compaction_mask: u64, id: u32) -> u32 {
        if !self.compacts() {
            return self.feature(id).offset.saturating_sub(XSAVE_FORMAT_SIZE);
        }
        (FIRST_EXTENDED_FEATURE..id).fold(XSAVE_HEADER_SIZE, |offset, earlier| {
            let end = if compaction_mask & 1 << earlier != 0 {
                offset.saturating_add(self.feature(earlier).size)
            } else {
                offset
            };
            if self.aligned_features & 1 << (earlier + 1) != 0 {
                end.saturating_add(63) & !63
            } else {
                end
            }
        })
    }

    /// Bytes an extended area needs for `mask`, counted from the XSAVE header.
    fn area_size(&self, mask: u64) -> u32 {
        match (mask & !LEGACY_FEATURES).checked_ilog2() {
            None => XSAVE_HEADER_SIZE,
            Some(last) => self
                .feature_offset(mask, last)
                .saturating_add(self.feature(last).size),
        }
    }
}

/// The layout for `flags`, and the enabled features when an extended area is requested.
fn requested(
    flags: u32,
    configuration: &XstateConfiguration,
) -> Result<(&'static Layout, Option<u64>), u32> {
    let layout = Layout::of(flags).ok_or(STATUS_INVALID_PARAMETER)?;
    if flags & CONTEXT_XSTATE == 0 {
        return Ok((layout, None));
    }
    match configuration.enabled_features {
        0 => Err(STATUS_NOT_SUPPORTED),
        enabled => Ok((layout, Some(enabled))),
    }
}

/// `RtlGetExtendedContextLength2`: the buffer a caller must supply for `flags`.
pub fn extended_context_length(
    flags: u32,
    compaction_mask: u64,
    configuration: &XstateConfiguration,
) -> Result<u32, u32> {
    let (layout, enabled) = requested(flags, configuration)?;
    let records = (layout.size + layout.extended_record_size) as u32;
    Ok(match enabled {
        None => records + layout.size_slack as u32,
        Some(enabled) => (records + XSTATE_ALIGNMENT as u32 - 1)
            .saturating_add(configuration.area_size(compaction_mask & enabled)),
    })
}

/// `RtlInitializeExtendedContext2`: lay the records out in `buffer` and return the `CONTEXT_EX`.
///
/// # Safety
/// `buffer` is writable for [`extended_context_length`] bytes with the same arguments.
pub unsafe fn initialize_extended_context(
    buffer: *mut u8,
    flags: u32,
    compaction_mask: u64,
    configuration: &XstateConfiguration,
) -> Result<*mut ContextEx, u32> {
    let (layout, enabled) = requested(flags, configuration)?;
    unsafe {
        let context = buffer.add(buffer.align_offset(layout.alignment));
        ptr::write_unaligned(context.add(layout.flags_offset).cast(), flags);
        let record = context.add(layout.size);
        let to_context = -(layout.size as i32);
        let legacy_length = if flags & CONTEXT_EXTENDED_REGISTERS != 0 {
            layout.size
        } else {
            layout.legacy_size
        };
        let (xstate, end) = match enabled {
            None => (
                ContextChunk {
                    offset: ABSENT_XSTATE_OFFSET,
                    length: 0,
                },
                core::mem::size_of::<ContextEx>() as u32,
            ),
            Some(enabled) => {
                let after = record.add(layout.extended_record_size);
                let area = after.add(after.align_offset(XSTATE_ALIGNMENT));
                let offset = area.offset_from(record) as u32;
                let features = compaction_mask & enabled;
                let length = configuration.area_size(features);
                ptr::write_bytes(area, 0, length as usize);
                if configuration.compacts() {
                    let header = area.cast::<XsaveHeader>();
                    (*header).compaction_mask = COMPACTED | features;
                }
                (
                    ContextChunk {
                        offset: offset as i32,
                        length,
                    },
                    offset + length,
                )
            }
        };
        let record = record.cast::<ContextEx>();
        ptr::write_unaligned(
            record,
            ContextEx {
                all: ContextChunk {
                    offset: to_context,
                    length: layout.size as u32 + end,
                },
                legacy: ContextChunk {
                    offset: to_context,
                    length: legacy_length as u32,
                },
                xstate,
            },
        );
        Ok(record)
    }
}

/// `RtlLocateLegacyContext`: the `CONTEXT` and its length.
///
/// # Safety
/// `record` is a readable `CONTEXT_EX` with its context.
pub unsafe fn legacy_context(record: *const ContextEx) -> (*mut u8, u32) {
    unsafe {
        let legacy = ptr::read_unaligned(record).legacy;
        let context = record.cast::<u8>().offset(legacy.offset as isize);
        (context.cast_mut(), legacy.length)
    }
}

/// The extended area and its length, when it can hold an XSAVE header.
unsafe fn extended_area(record: *const ContextEx) -> Option<(*mut u8, u32)> {
    unsafe {
        let xstate = ptr::read_unaligned(record).xstate;
        let area = record.cast::<u8>().offset(xstate.offset as isize);
        (xstate.length >= XSAVE_HEADER_SIZE).then_some((area.cast_mut(), xstate.length))
    }
}

/// `RtlGetExtendedFeaturesMask`: the extended features the context holds.
///
/// # Safety
/// `record` is a readable `CONTEXT_EX` with its extended area.
pub unsafe fn extended_features_mask(record: *const ContextEx) -> u64 {
    unsafe {
        extended_area(record).map_or(0, |(area, _)| {
            ptr::read_unaligned(area.cast::<u64>()) & !LEGACY_FEATURES
        })
    }
}

/// `RtlSetExtendedFeaturesMask`: keep only the enabled extended features of `mask`.
///
/// # Safety
/// `record` is a readable `CONTEXT_EX` with a writable extended area.
pub unsafe fn set_extended_features_mask(
    record: *const ContextEx,
    mask: u64,
    configuration: &XstateConfiguration,
) {
    unsafe {
        if let Some((area, _)) = extended_area(record) {
            let kept = mask & configuration.enabled_features & !LEGACY_FEATURES;
            ptr::write_unaligned(area.cast(), kept);
        }
    }
}

/// `RtlLocateExtendedFeature2`: the feature's size, and its address if the context holds it.
/// `None` is not an extended feature at all.
///
/// # Safety
/// `record` is a readable `CONTEXT_EX` with its extended area.
pub unsafe fn locate_extended_feature(
    record: *const ContextEx,
    id: u32,
    configuration: &XstateConfiguration,
) -> Option<(u32, *mut u8)> {
    if !(FIRST_EXTENDED_FEATURE..FEATURE_COUNT).contains(&id) {
        return None;
    }
    let size = configuration.feature(id).size;
    let address = (|| unsafe {
        let (area, length) = extended_area(record)?;
        let header = ptr::read_unaligned(area.cast::<XsaveHeader>());
        let present = if configuration.compacts() {
            header.compaction_mask
        } else {
            configuration.enabled_features
        };
        if present & 1 << id == 0 {
            return None;
        }
        let offset = configuration.feature_offset(header.compaction_mask, id);
        (offset.checked_add(size)? <= length).then(|| area.add(offset as usize))
    })();
    Some((size, address.unwrap_or(ptr::null_mut())))
}

/// `RtlCopyExtendedContext`: copy the requested register groups and extended features.
///
/// # Safety
/// Both are valid `CONTEXT_EX` records with their contexts; the destination is writable.
pub unsafe fn copy_extended_context(
    destination: *mut ContextEx,
    flags: u32,
    source: *const ContextEx,
    configuration: &XstateConfiguration,
) -> Result<(), u32> {
    let (layout, enabled) = requested(flags, configuration)?;
    unsafe {
        layout.copy_groups(
            legacy_context(destination).0,
            flags,
            legacy_context(source).0,
        );
        let Some(enabled) = enabled else {
            return Ok(());
        };
        let (to, to_length) = extended_area(destination).ok_or(STATUS_BUFFER_OVERFLOW)?;
        let (from, from_length) = extended_area(source).ok_or(STATUS_BUFFER_OVERFLOW)?;
        let held = ptr::read_unaligned(from.cast::<XsaveHeader>());
        let compaction_mask = if configuration.compacts() {
            COMPACTED | held.compaction_mask & enabled
        } else {
            0
        };
        let mask = held.mask & enabled & !LEGACY_FEATURES;
        ptr::write_unaligned(
            to.cast(),
            XsaveHeader {
                mask,
                compaction_mask,
                reserved: [0; 6],
            },
        );
        for id in (FIRST_EXTENDED_FEATURE..FEATURE_COUNT).filter(|id| mask & 1 << id != 0) {
            let offset = configuration.feature_offset(compaction_mask, id);
            let size = configuration.feature(id).size;
            // An area that ends before a feature holds none of the later ones either.
            if offset.saturating_add(size) > from_length.min(to_length) {
                break;
            }
            let (offset, size) = (offset as usize, size as usize);
            ptr::copy(from.add(offset), to.add(offset), size);
        }
    }
    Ok(())
}

/// `RtlCopyContext`: copy the requested register groups the source holds.
///
/// # Safety
/// Both are valid contexts of the architecture in `flags`. One whose flags include
/// `CONTEXT_XSTATE` is followed by its `CONTEXT_EX`. The destination is writable.
pub unsafe fn copy_context(
    destination: *mut u8,
    flags: u32,
    source: *const u8,
    configuration: &XstateConfiguration,
) -> Result<(), u32> {
    const ARCHITECTURES: u32 = CONTEXT_AMD64 | CONTEXT_I386;
    if flags & CONTEXT_XSTATE != 0 && configuration.enabled_features == 0 {
        return Err(STATUS_NOT_SUPPORTED);
    }
    let arch = flags & ARCHITECTURES;
    let layout = LAYOUTS
        .iter()
        .find(|layout| layout.arch == arch)
        .ok_or(STATUS_INVALID_PARAMETER)?;
    unsafe {
        let (held, room) = (layout.flags(source), layout.flags(destination));
        if held & ARCHITECTURES != arch || room & ARCHITECTURES != arch {
            return Err(STATUS_INVALID_PARAMETER);
        }
        let flags = flags & held;
        if flags & !room & CONTEXT_XSTATE != 0 {
            return Err(STATUS_BUFFER_OVERFLOW);
        }
        if flags & CONTEXT_XSTATE != 0 {
            return copy_extended_context(
                destination.add(layout.size).cast(),
                flags,
                source.add(layout.size).cast(),
                configuration,
            );
        }
        Layout::of(flags)
            .ok_or(STATUS_INVALID_PARAMETER)?
            .copy_groups(destination, flags, source);
    }
    Ok(())
}

#[cfg(test)]
#[path = "extended_context_tests.rs"]
mod tests;
