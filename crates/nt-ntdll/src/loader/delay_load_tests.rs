use super::*;
use alloc::vec::Vec;
use core::ffi::CStr;
use core::mem::offset_of;

const NOT_FOUND: u32 = 0xc000_0135;
const NO_ENTRY: u32 = 0xc000_0139;
const MODULE: u64 = 0x1_8000_0000;
const DLL: usize = 0x40;
const HINT: usize = 0x60;
const SLOT: usize = 0x80;
const ADDRESSES: usize = 0x90;
const NAMES: usize = 0xb0;
const STUB: u64 = 0x1a00;

/// One image with three delay imports from one DLL: a name, ordinal 5 and ordinal 999.
struct Image {
    bytes: Vec<u64>,
    descriptor: DelayLoadDescriptor,
}

impl Image {
    fn new() -> Self {
        let mut image = Self {
            bytes: alloc::vec![0; 32],
            descriptor: DelayLoadDescriptor {
                attributes: 1,
                dll_name_rva: DLL as u32,
                module_handle_rva: SLOT as u32,
                import_address_table_rva: ADDRESSES as u32,
                import_name_table_rva: NAMES as u32,
                ..Default::default()
            },
        };
        image.text(DLL, b"secur32.dll");
        image.text(HINT + 2, b"SealMessage");
        for (index, entry) in [HINT as u64, 1 << 63 | 5, 1 << 63 | 999].into_iter().enumerate() {
            image.bytes[NAMES / 8 + index] = entry;
            image.bytes[ADDRESSES / 8 + index] = STUB;
        }
        image
    }

    fn base(&mut self) -> *mut u8 {
        self.bytes.as_mut_ptr().cast()
    }

    fn text(&mut self, at: usize, text: &[u8]) {
        // SAFETY: the tests only place short strings inside the image.
        unsafe { self.base().add(at).copy_from(text.as_ptr(), text.len()) }
    }

    fn resolve(&mut self, loader: &mut Loader, index: usize) -> Result<u64, DelayLoadInfo> {
        let base = self.base();
        // SAFETY: the descriptor and thunk belong to this image.
        unsafe {
            let thunk = base.add(ADDRESSES).cast::<u64>().add(index);
            resolve(loader, base, &self.descriptor, thunk)
        }
    }

    fn thunk(&self, index: usize) -> u64 {
        self.bytes[ADDRESSES / 8 + index]
    }
}

#[derive(Default)]
struct Loader {
    missing: bool,
    loads: usize,
}

impl DelayLoadOps for Loader {
    fn load(&mut self, dll_name: *const u8) -> Result<u64, u32> {
        self.loads += 1;
        // SAFETY: the image's string is NUL-terminated.
        assert_eq!(unsafe { CStr::from_ptr(dll_name.cast()) }, c"secur32.dll");
        if self.missing { Err(NOT_FOUND) } else { Ok(MODULE) }
    }

    fn procedure(&mut self, module: u64, import: DelayImport) -> Result<u64, u32> {
        assert_eq!(module, MODULE);
        match import {
            DelayImport::Ordinal(5) => Ok(MODULE + 0x500),
            DelayImport::Ordinal(_) => Err(NO_ENTRY),
            DelayImport::Name(name) => {
                // SAFETY: as above.
                assert_eq!(unsafe { CStr::from_ptr(name.cast()) }, c"SealMessage");
                Ok(MODULE + 0x100)
            }
        }
    }
}

#[test]
fn an_import_is_resolved_into_its_thunk_and_the_dll_is_loaded_once() {
    let (mut image, mut loader) = (Image::new(), Loader::default());
    assert_eq!(image.resolve(&mut loader, 0), Ok(MODULE + 0x100));
    assert_eq!(image.resolve(&mut loader, 1), Ok(MODULE + 0x500));
    assert_eq!([image.thunk(0), image.thunk(1), image.thunk(2)],
        [MODULE + 0x100, MODULE + 0x500, STUB]);
    assert_eq!(image.bytes[SLOT / 8], MODULE);
    assert_eq!(loader.loads, 1);
}

#[test]
fn a_missing_function_describes_itself_and_leaves_the_thunk() {
    let (mut image, mut loader) = (Image::new(), Loader::default());
    let info = image.resolve(&mut loader, 2).unwrap_err();
    assert_eq!((info.size, info.import_described_by_name, info.import), (72, 0, 999));
    assert_eq!((info.module, info.last_error), (MODULE, NO_ENTRY));
    assert_eq!(info.descriptor, &raw const image.descriptor);
    assert_eq!(image.thunk(2), STUB);
}

#[test]
fn a_missing_dll_reports_no_module_and_is_tried_again() {
    let (mut image, mut loader) = (Image::new(), Loader { missing: true, loads: 0 });
    let info = image.resolve(&mut loader, 0).unwrap_err();
    assert_eq!((info.module, info.last_error), (0, NOT_FOUND));
    assert_eq!(info.import_described_by_name, 1);
    let name = image.base() as u64 + HINT as u64 + 2;
    assert_eq!(info.import, name);
    loader.missing = false;
    assert_eq!(image.resolve(&mut loader, 0), Ok(MODULE + 0x100));
    assert_eq!(loader.loads, 2);
}

#[test]
fn the_failure_record_has_the_windows_layout() {
    assert_eq!(offset_of!(DelayLoadInfo, thunk), 16);
    assert_eq!(offset_of!(DelayLoadInfo, import_described_by_name), 32);
    assert_eq!(offset_of!(DelayLoadInfo, import), 40);
    assert_eq!(offset_of!(DelayLoadInfo, module), 48);
    assert_eq!(offset_of!(DelayLoadInfo, last_error), 64);
    assert_eq!(core::mem::size_of::<DelayLoadDescriptor>(), 32);
}
