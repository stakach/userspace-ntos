//! The status an image section gives for a file that isn't a PE image. The rows are those of
//! Wine's `test_section_access`/`test_image_mapping` (`dlls/kernel32/tests/{loader,virtual}.c`)
//! and the order of its checks in `server/mapping.c`.
use super::*;
use nt_pe_loader::{capture_image_layout, ImageHeaderCaptureError};

const INVALID_FILE_FOR_SECTION: u32 = 0xc000_0020;
const INVALID_IMAGE_FORMAT: u32 = 0xc000_007b;
const NE_FORMAT: u32 = 0xc000_011b;
const NOT_MZ: u32 = 0xc000_012f;
const PROTECT: u32 = 0xc000_0130;
const WIN_16: u32 = 0xc000_0131;

/// The status of `file`, which must not depend on how its headers were read.
#[track_caller]
fn status(file: &[u8]) -> u32 {
    let whole = PeFile::parse(file)
        .map(|_| 0)
        .unwrap_or_else(PeError::section_status);
    let read = capture_image_layout(file.len() as u64, |offset, output: &mut [u8]| {
        output.copy_from_slice(&file[offset as usize..offset as usize + output.len()]);
        Ok::<_, u32>(output.len())
    });
    let windows = match read {
        Ok(_) => 0,
        Err(ImageHeaderCaptureError::Parse(error)) => error.section_status(),
        Err(error) => panic!("{error:?}"),
    };
    assert_eq!(whole, windows, "whole file and windows disagree");
    whole
}

/// A DOS header that points at `at`, and `headers` there.
fn dos_file(at: usize, headers: &[u8]) -> Vec<u8> {
    let mut file = vec![0; at];
    put_u16(&mut file, 0, 0x5a4d);
    put_u32(&mut file, 0x3c, at as u32);
    file.extend_from_slice(headers);
    file
}

/// An `IMAGE_OS2_HEADER` with `ne_exetyp`.
fn ne_header(target: u8) -> Vec<u8> {
    let mut header = vec![0; 0x40];
    header[..2].copy_from_slice(b"NE");
    header[0x36] = target;
    header
}

#[test]
fn a_file_without_a_dos_header_is_not_mz() {
    assert_eq!(status(b""), INVALID_FILE_FOR_SECTION);
    assert_eq!(status(b"M"), NOT_MZ);
    assert_eq!(status(b"@echo off\r\n"), NOT_MZ);
    assert_eq!(status(&[0; 0x3000]), NOT_MZ);
    assert_eq!(status(&dos_file(0x40, &[])[..0x3f]), NOT_MZ);
}

#[test]
fn a_dos_program_is_image_protect() {
    for at in [0x40, 0xfe0, 0x1000, 0x2ffc] {
        assert_eq!(status(&dos_file(at, &[])), PROTECT, "nothing at {at:#x}");
        assert_eq!(status(&dos_file(at, b"PE\0\0")), PROTECT, "cut at {at:#x}");
        assert_eq!(
            status(&dos_file(at, &[0xef; 0x40])),
            PROTECT,
            "code at {at:#x}"
        );
    }
    let mut outside = dos_file(0x40, &[0; 0x200]);
    put_u32(&mut outside, 0x3c, 0x9876_0000);
    assert_eq!(status(&outside), PROTECT);
}

#[test]
fn a_sixteen_bit_program_is_told_by_its_target() {
    for at in [0x40, 0xfe0, 0x1000, 0x2ffc] {
        for target in 0..16 {
            let expected = match target {
                2 => WIN_16,
                5 => PROTECT,
                _ => NE_FORMAT,
            };
            assert_eq!(
                status(&dos_file(at, &ne_header(target))),
                expected,
                "{target} at {at:#x}"
            );
        }
        // The file ends before the target.
        assert_eq!(status(&dos_file(at, &ne_header(2)[..0x20])), NE_FORMAT);
    }
}

#[test]
fn what_is_wrong_after_the_pe_signature_is_the_format() {
    let image = build_pe(
        BASE,
        0x1000,
        0x2000,
        &[text_section(0x1000, vec![0xc3])],
        &[],
    );
    assert_eq!(status(&image), 0);
    for (offset, value) in [(NT_OFF + 4, 0xdead), (NT_OFF + 4, 0), (OPT_OFF, 0xdead)] {
        let mut bad = image.clone();
        put_u16(&mut bad, offset, value);
        assert_eq!(
            status(&bad),
            INVALID_IMAGE_FORMAT,
            "{value:#x} at {offset:#x}"
        );
    }
    assert_eq!(status(&image[..NT_OFF + 24]), INVALID_IMAGE_FORMAT);
    assert_eq!(status(&image[..SECTION_TABLE + 8]), INVALID_IMAGE_FORMAT);
}
