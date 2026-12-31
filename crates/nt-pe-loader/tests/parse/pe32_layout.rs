//! i386 images: an image Section takes them, the kernel-image loader does not.

use super::*;
use nt_pe_loader::{capture_image_layout, PeLayout};

const OPTIONAL: usize = 224;

/// Turn a PE32+ image from [`build_pe`] into the PE32 image with the same sections. The optional
/// header keeps its declared 240 bytes, so the section table stays where it is.
fn into_pe32(mut bytes: Vec<u8>, image_base: u32) -> Vec<u8> {
    let directories = bytes[OPT_OFF + 112..OPT_OFF + 240].to_vec();
    put_u16(&mut bytes, NT_OFF + 4, 0x014c);
    put_u16(&mut bytes, NT_OFF + 22, 0x0102); // EXECUTABLE_IMAGE | 32BIT_MACHINE
    put_u16(&mut bytes, OPT_OFF, 0x010b);
    put_u32(&mut bytes, OPT_OFF + 24, 0x2000); // BaseOfData
    put_u32(&mut bytes, OPT_OFF + 28, image_base);
    put_u32(&mut bytes, OPT_OFF + 72, 0x0010_0000); // SizeOfStackReserve
    put_u32(&mut bytes, OPT_OFF + 76, 0x0000_1000); // SizeOfStackCommit
    put_u32(&mut bytes, OPT_OFF + 80, 0x0020_0000); // SizeOfHeapReserve
    put_u32(&mut bytes, OPT_OFF + 84, 0x0000_2000); // SizeOfHeapCommit
    put_u32(&mut bytes, OPT_OFF + 92, 16); // NumberOfRvaAndSizes
    bytes[OPT_OFF + 96..OPT_OFF + 96 + 128].copy_from_slice(&directories);
    bytes[OPT_OFF + OPTIONAL..OPT_OFF + 240].fill(0);
    bytes
}

fn image() -> Vec<u8> {
    into_pe32(
        build_pe(
            0,
            0x1000,
            0x4000,
            &[
                text_section(0x1000, vec![0xcc; 0x300]),
                Sec {
                    name: *b".reloc\0\0",
                    va: 0x3000,
                    chars: 0x4200_0040,
                    data: vec![0; 0x20],
                },
            ],
            &[(2, 0x1100, 0x40), (5, 0x3000, 0x0c)],
        ),
        0x7d00_0000,
    )
}

#[test]
fn an_i386_image_has_a_layout() {
    let bytes = image();
    let layout = PeLayout::parse(&bytes).unwrap();
    let headers = layout.headers();
    assert_eq!((headers.machine, headers.magic), (0x014c, 0x010b));
    assert_eq!(headers.image_base, 0x7d00_0000);
    assert_eq!(headers.entry_point_rva, 0x1000);
    assert_eq!(
        (headers.size_of_stack_reserve, headers.size_of_stack_commit),
        (0x10_0000, 0x1000)
    );
    let resources = headers.data_directory(2);
    assert_eq!((resources.virtual_address, resources.size), (0x1100, 0x40));
    let relocations = headers.data_directory(5);
    assert_eq!(
        (relocations.virtual_address, relocations.size),
        (0x3000, 0x0c)
    );
    assert_eq!(layout.sections().len(), 2);
    assert_eq!(
        layout.image_protection_at(0x1000),
        ImageProtection::ExecuteWriteCopy
    );
    layout
        .image_page_fill_plan(0x1000, bytes.len() as u64)
        .unwrap();
}

#[test]
fn a_file_read_in_windows_gives_the_same_layout() {
    let bytes = image();
    let layout = capture_image_layout(bytes.len() as u64, |offset, output: &mut [u8]| {
        let start = offset as usize;
        output.copy_from_slice(&bytes[start..start + output.len()]);
        Ok::<usize, ()>(output.len())
    })
    .unwrap();
    assert_eq!(layout.headers().image_base, 0x7d00_0000);
    assert_eq!(layout.sections().len(), 2);
}

#[test]
fn the_kernel_image_loader_refuses_an_i386_image() {
    assert_eq!(
        PeFile::parse(&image()).unwrap_err(),
        PeError::UnsupportedMachine(0x014c)
    );
}

#[test]
fn the_machine_decides_which_optional_header_is_read() {
    let mut bytes = image();
    put_u16(&mut bytes, OPT_OFF, 0x020b);
    assert_eq!(
        PeLayout::parse(&bytes).unwrap_err(),
        PeError::NotPe32(0x020b)
    );
    let mut bytes = image();
    put_u16(&mut bytes, NT_OFF + 4, 0x8664);
    assert_eq!(
        PeLayout::parse(&bytes).unwrap_err(),
        PeError::NotPe32Plus(0x010b)
    );
    let mut bytes = image();
    put_u16(&mut bytes, NT_OFF + 4, 0xaa64);
    assert_eq!(
        PeLayout::parse(&bytes).unwrap_err(),
        PeError::UnsupportedMachine(0xaa64)
    );
}

#[test]
fn a_pe32_optional_header_is_complete_at_96_bytes() {
    let mut bytes = image();
    put_u32(&mut bytes, OPT_OFF + 92, 0);
    put_u16(&mut bytes, NT_OFF + 6, 0);
    put_u16(&mut bytes, NT_OFF + 20, 96);
    PeLayout::parse(&bytes[..OPT_OFF + 96]).unwrap();
    put_u16(&mut bytes, NT_OFF + 20, 95);
    assert_eq!(PeLayout::parse(&bytes).unwrap_err(), PeError::Truncated);
    // The directories the header claims must lie inside it.
    put_u16(&mut bytes, NT_OFF + 20, 96 + 8);
    put_u32(&mut bytes, OPT_OFF + 92, 2);
    assert_eq!(PeLayout::parse(&bytes).unwrap_err(), PeError::Truncated);
}

#[test]
fn an_image_with_only_resources_contains_no_code() {
    let mut bytes = image();
    assert!(PeLayout::parse(&bytes).unwrap().headers().contains_code());
    put_u32(&mut bytes, OPT_OFF + 16, 0);
    assert!(!PeLayout::parse(&bytes).unwrap().headers().contains_code());
    put_u32(&mut bytes, OPT_OFF + 4, 0x200);
    assert!(PeLayout::parse(&bytes).unwrap().headers().contains_code());
}

#[test]
fn directory_lookup_reads_both_kinds_of_image() {
    let bytes = image();
    assert_eq!(image_nt_header_offset(&bytes), Ok(NT_OFF));
    let raw = PeLayout::parse(&bytes).unwrap().sections()[0].pointer_to_raw_data as usize;
    assert_eq!(
        image_directory_entry(&bytes, false, 2),
        Ok(Some((raw + 0x100, 0x40)))
    );
}

/// A program with one DLL imported by name and by ordinal, a stack cookie and a TLS index.
fn program() -> Vec<u8> {
    const BASE32: u32 = 0x0040_0000;
    let mut data = vec![0; 0x400];
    // Import descriptor, then the lookup table at 0x40, the hint/name at 0x60, the DLL at 0x80.
    put_u32(&mut data, 0x00, 0x2040);
    put_u32(&mut data, 0x0c, 0x2080);
    put_u32(&mut data, 0x10, 0x3000);
    put_u32(&mut data, 0x40, 0x2060);
    put_u32(&mut data, 0x44, 0x8000_0007);
    data[0x62..0x6d].copy_from_slice(b"ExitProcess");
    data[0x80..0x8c].copy_from_slice(b"KERNEL32.dll");
    // IMAGE_LOAD_CONFIG_DIRECTORY32 at 0x100, IMAGE_TLS_DIRECTORY32 at 0x200.
    put_u32(&mut data, 0x100 + 60, BASE32 + 0x4010);
    put_u32(&mut data, 0x200 + 8, BASE32 + 0x5020);
    into_pe32(
        build_pe(
            0,
            0x1000,
            0x6000,
            &[
                text_section(0x1000, vec![0xcc; 0x10]),
                Sec {
                    name: *b".rdata\0\0",
                    va: 0x2000,
                    chars: 0x4000_0040,
                    data,
                },
            ],
            &[(1, 0x2000, 0x28), (9, 0x2200, 0x18), (10, 0x2100, 0x40)],
        ),
        BASE32,
    )
}

#[test]
fn a_program_image_may_be_i386() {
    let bytes = program();
    let pe = PeFile::parse_program(&bytes).unwrap();
    assert_eq!(pe.headers().machine, 0x014c);
    let imports = pe.imports().unwrap();
    assert_eq!(imports.len(), 1);
    assert_eq!(imports[0].name, "KERNEL32.dll");
    assert_eq!(
        imports[0].functions,
        [
            ImportRef::ByName {
                name: "ExitProcess".into(),
                hint: 0,
                iat_slot_rva: 0x3000
            },
            ImportRef::ByOrdinal {
                ordinal: 7,
                iat_slot_rva: 0x3004
            },
        ]
    );
}

#[test]
fn the_pages_an_i386_loader_writes_are_found() {
    let bytes = program();
    let pe = PeFile::parse_program(&bytes).unwrap();
    assert_eq!(pe.security_cookie_rva(), Some(0x4010));
    assert_eq!(pe.tls_index_rva(), Ok(Some(0x5020)));
    for (page, state) in [
        (0x1000, LoaderWritablePageState::Clean),
        (0x3000, LoaderWritablePageState::Iat),
        (0x4000, LoaderWritablePageState::SecurityCookie),
        (0x5000, LoaderWritablePageState::TlsIndex),
    ] {
        assert_eq!(
            pe.loader_writable_page_state(page),
            Ok(state),
            "page {page:#x}"
        );
    }
}
