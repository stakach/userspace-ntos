//! Expected values are those Wine's exception tests check on Windows.

use super::*;
use alloc::vec::Vec;

const AMD64_FULL: u32 = CONTEXT_AMD64 | 0xb;
const AMD64_ALL: u32 = CONTEXT_AMD64 | 0x1f;
const I386_ALL: u32 = CONTEXT_I386 | 0x3f;
const AVX: u32 = 2;

#[repr(align(64))]
struct Buffer([u8; 0x1000]);

const fn configuration(enabled: u64, compacts: bool) -> XstateConfiguration {
    let mut features = [XstateFeature { offset: 0, size: 0 }; 64];
    features[2] = XstateFeature {
        offset: 576,
        size: 256,
    };
    features[5] = XstateFeature {
        offset: 1088,
        size: 64,
    };
    features[6] = XstateFeature {
        offset: 1152,
        size: 512,
    };
    XstateConfiguration {
        enabled_features: enabled,
        enabled_volatile_features: enabled,
        size: 1664,
        control_flags: if compacts { 2 } else { 0 },
        features,
        enabled_supervisor_features: 0,
        aligned_features: 1 << 6,
    }
}

static NONE: XstateConfiguration = configuration(0, false);

/// Initialise `buffer` for `flags` and return its record with the context's address.
fn initialize(
    buffer: &mut Buffer,
    flags: u32,
    configuration: &XstateConfiguration,
) -> (*mut ContextEx, *mut u8) {
    let base = buffer.0.as_mut_ptr();
    let record = unsafe { initialize_extended_context(base, flags, !0, configuration) }
        .expect("initialised");
    (record, unsafe { legacy_context(record) }.0)
}

fn chunks(record: *const ContextEx) -> ContextEx {
    unsafe { ptr::read_unaligned(record) }
}

#[test]
fn lengths_follow_the_architecture_and_the_enabled_features() {
    let avx = configuration(0b111, false);
    let compacted = configuration(0b111, true);
    let length = |flags, configuration: &_| extended_context_length(flags, !0, configuration);
    assert_eq!(length(AMD64_FULL, &NONE), Ok(0x4f7));
    assert_eq!(length(I386_ALL, &NONE), Ok(0x2cc + 0x18 + 3));
    // The extended area is the header plus the 256 bytes of AVX state.
    assert_eq!(
        length(AMD64_FULL | CONTEXT_XSTATE, &avx),
        Ok(0x4f0 + 63 + 320)
    );
    assert_eq!(
        length(I386_ALL | CONTEXT_XSTATE, &compacted),
        Ok(0x2e4 + 63 + 320)
    );
    assert_eq!(
        extended_context_length(AMD64_FULL | CONTEXT_XSTATE, 3, &avx),
        Ok(0x4f0 + 63 + 64)
    );
    assert_eq!(
        length(AMD64_FULL | CONTEXT_XSTATE, &NONE),
        Err(STATUS_NOT_SUPPORTED)
    );
    for refused in [
        0xb,
        AMD64_FULL | 0x20,
        CONTEXT_I386 | 0x80,
        AMD64_FULL | CONTEXT_I386,
    ] {
        assert_eq!(
            length(refused, &avx),
            Err(STATUS_INVALID_PARAMETER),
            "{refused:#x}"
        );
    }
}

#[test]
fn a_context_without_an_extended_area_has_the_windows_chunks() {
    let mut buffer = Buffer([0xcc; 0x1000]);
    let (record, context) = initialize(&mut buffer, AMD64_FULL, &NONE);
    assert_eq!(context, buffer.0.as_mut_ptr());
    assert_eq!(
        chunks(record),
        ContextEx {
            all: ContextChunk {
                offset: -0x4d0,
                length: 0x4d0 + 24
            },
            legacy: ContextChunk {
                offset: -0x4d0,
                length: 0x4d0
            },
            xstate: ContextChunk {
                offset: 25,
                length: 0
            },
        }
    );
    assert_eq!(
        buffer.0[0x4d0 + 24],
        0xcc,
        "the reserved bytes stay as they were"
    );

    for (flags, legacy) in [(CONTEXT_I386 | 7, 0xcc), (I386_ALL, 0x2cc)] {
        let (record, _) = initialize(&mut buffer, flags, &NONE);
        assert_eq!(
            chunks(record).legacy,
            ContextChunk {
                offset: -0x2cc,
                length: legacy
            }
        );
        assert_eq!(chunks(record).all.length, 0x2cc + 24);
    }
}

#[test]
fn a_misaligned_buffer_still_yields_aligned_records() {
    let avx = configuration(0b111, false);
    let flags = AMD64_ALL | CONTEXT_XSTATE;
    let mut buffer = Buffer([0xcc; 0x1000]);
    let base = unsafe { buffer.0.as_mut_ptr().add(8) };
    let record = unsafe { initialize_extended_context(base, flags, !0, &avx) }.unwrap();
    let area = unsafe {
        record
            .cast::<u8>()
            .offset(chunks(record).xstate.offset as isize)
    };
    assert_eq!(unsafe { legacy_context(record) }.0 as usize % 16, 0);
    assert_eq!(area as usize % 64, 0);
    let end = area as usize + chunks(record).xstate.length as usize;
    let length = extended_context_length(flags, !0, &avx).unwrap() as usize;
    // The slack covers any buffer aligned to 8 bytes, as the callers' allocations are.
    assert!(end <= base as usize + length);
    assert_eq!(
        chunks(record).all.length as usize,
        end - unsafe { legacy_context(record) }.0 as usize
    );
}

#[test]
fn features_are_located_in_both_layouts() {
    for compacts in [false, true] {
        let all = configuration(0b110_0111, compacts);
        let mut buffer = Buffer([0xcc; 0x1000]);
        let (record, _) = initialize(&mut buffer, AMD64_ALL | CONTEXT_XSTATE, &all);
        let area = unsafe {
            record
                .cast::<u8>()
                .offset(chunks(record).xstate.offset as isize)
        };
        let at = |id| {
            let (size, address) = unsafe { locate_extended_feature(record, id, &all) }.unwrap();
            assert!(!address.is_null(), "feature {id}");
            (size, unsafe { address.offset_from(area) })
        };
        // Compacted, feature 5 follows AVX directly and feature 6 is aligned to 64 bytes.
        let expected = if compacts {
            [64, 320, 384]
        } else {
            [64, 576, 640]
        };
        assert_eq!(
            [at(2), at(5), at(6)],
            [(256, expected[0]), (64, expected[1]), (512, expected[2])]
        );
        for id in [0, 1, 64] {
            assert_eq!(
                unsafe { locate_extended_feature(record, id, &all) },
                None,
                "{id}"
            );
        }
    }
}

#[test]
fn a_feature_the_context_lacks_reports_only_its_size() {
    let avx = configuration(0b111, false);
    let mut buffer = Buffer([0xcc; 0x1000]);
    let (record, _) = initialize(&mut buffer, AMD64_ALL, &avx);
    assert_eq!(
        unsafe { locate_extended_feature(record, AVX, &avx) },
        Some((256, ptr::null_mut()))
    );
    let (record, _) = initialize(&mut buffer, AMD64_ALL | CONTEXT_XSTATE, &avx);
    assert_eq!(
        unsafe { locate_extended_feature(record, 5, &avx) },
        Some((64, ptr::null_mut()))
    );
}

#[test]
fn the_feature_mask_keeps_only_enabled_extended_features() {
    let avx = configuration(0b111, false);
    let mut buffer = Buffer([0xcc; 0x1000]);
    let (record, _) = initialize(&mut buffer, AMD64_ALL | CONTEXT_XSTATE, &avx);
    unsafe {
        assert_eq!(extended_features_mask(record), 0);
        set_extended_features_mask(record, !0, &avx);
        assert_eq!(extended_features_mask(record), 0b100);
    }
    let (record, _) = initialize(&mut buffer, AMD64_ALL, &avx);
    let before = buffer.0;
    unsafe { set_extended_features_mask(record, !0, &avx) };
    assert!(before == buffer.0, "there is no area to write");
}

/// The first byte of each register group and the flag that selects it.
fn copied_groups(context: *const u8, layout: &Layout) -> Vec<(usize, bool)> {
    layout.ranges[..layout.ranges.len() - 1]
        .iter()
        .map(|&(start, _)| (start, unsafe { *context.add(start) } == 0xcc))
        .collect()
}

#[test]
fn copying_moves_exactly_the_requested_groups_and_marks_them() {
    for layout in &LAYOUTS {
        for group in [0, 1, 2, 4, 8, 0x10, 0x20, 0x1f] {
            if group & !layout.groups != 0 {
                continue;
            }
            let flags = layout.arch | group;
            let expected: Vec<_> = layout.ranges[..layout.ranges.len() - 1]
                .iter()
                .map(|&(start, flag)| (start, group & flag != 0))
                .collect();
            let (mut from, mut to) = (Buffer([0xcc; 0x1000]), Buffer([0xdd; 0x1000]));
            let (source, _) = initialize(&mut from, flags, &NONE);
            let (destination, context) = initialize(&mut to, layout.arch, &NONE);
            unsafe { copy_extended_context(destination, flags, source, &NONE) }.unwrap();
            assert_eq!(
                copied_groups(context, layout),
                expected,
                "extended {flags:#x}"
            );
            assert_eq!(unsafe { layout.flags(context) }, flags);

            let (mut from, mut to) = (Buffer([0xcc; 0x1000]), Buffer([0xdd; 0x1000]));
            let (_, source) = initialize(&mut from, flags, &NONE);
            let (_, context) = initialize(&mut to, layout.arch, &NONE);
            let requested = layout.arch | 0x1f;
            unsafe { copy_context(context, requested, source, &NONE) }.unwrap();
            let held = if group == 0x20 { layout.arch } else { flags };
            assert_eq!(
                unsafe { layout.flags(context) },
                held,
                "the source holds {flags:#x}"
            );
        }
    }
}

#[test]
fn copying_a_context_checks_both_records_first() {
    let avx = configuration(0b111, false);
    let flags = AMD64_ALL | CONTEXT_XSTATE;
    let (mut from, mut to) = (Buffer([0xcc; 0x1000]), Buffer([0xdd; 0x1000]));
    let (_, source) = initialize(&mut from, flags, &avx);
    let (_, context) = initialize(&mut to, AMD64_ALL, &avx);
    let copy =
        |flags, configuration| unsafe { copy_context(context, flags, source, configuration) };
    assert_eq!(copy(flags, &NONE), Err(STATUS_NOT_SUPPORTED));
    assert_eq!(copy(flags, &avx), Err(STATUS_BUFFER_OVERFLOW));
    assert_eq!(copy(0x1f, &avx), Err(STATUS_INVALID_PARAMETER));
    assert_eq!(copy(I386_ALL, &avx), Err(STATUS_INVALID_PARAMETER));
    assert_eq!(to.0[0x38], 0xdd, "a refused copy changes nothing");
}

#[test]
fn extended_features_are_copied_with_their_masks() {
    for compacts in [false, true] {
        let avx = configuration(0b111, compacts);
        let flags = AMD64_ALL | CONTEXT_XSTATE;
        for holds in [false, true] {
            let (mut from, mut to) = (Buffer([0; 0x1000]), Buffer([0; 0x1000]));
            let (source, source_context) = initialize(&mut from, flags, &avx);
            let (destination, context) = initialize(&mut to, flags, &avx);
            unsafe {
                let (size, state) = locate_extended_feature(source, AVX, &avx).unwrap();
                ptr::write_bytes(state, 0xab, size as usize);
                set_extended_features_mask(source, if holds { 4 } else { 0 }, &avx);
                copy_context(context, flags, source_context, &avx).unwrap();
                assert_eq!(
                    extended_features_mask(destination),
                    if holds { 4 } else { 0 }
                );
                let (size, state) = locate_extended_feature(destination, AVX, &avx).unwrap();
                let copied = core::slice::from_raw_parts(state, size as usize);
                assert!(copied
                    .iter()
                    .all(|&byte| byte == if holds { 0xab } else { 0 }));
            }
        }
    }
}

#[test]
fn a_destination_without_an_extended_area_is_too_small() {
    let avx = configuration(0b111, false);
    let (mut from, mut to) = (Buffer([0; 0x1000]), Buffer([0; 0x1000]));
    let (source, _) = initialize(&mut from, AMD64_ALL | CONTEXT_XSTATE, &avx);
    let (destination, _) = initialize(&mut to, AMD64_ALL, &avx);
    assert_eq!(
        unsafe { copy_extended_context(destination, AMD64_ALL | CONTEXT_XSTATE, source, &avx) },
        Err(STATUS_BUFFER_OVERFLOW)
    );
}
