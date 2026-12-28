//! #1300: a driver that is told of another driver's file system gets a copy of its device.

#[allow(dead_code)]
#[path = "../../../components/ntos-executive/src/hosted_driver_projection.rs"]
mod projection;

use std::alloc::{alloc, dealloc, Layout};

unsafe fn allocate(bytes: u64) -> u64 {
    // The pool does not clear what it hands out.
    let block = alloc(Layout::from_size_align(bytes as usize + 16, 16).unwrap());
    (block as *mut u64).write(bytes);
    core::ptr::write_bytes(block.add(16), 0xA5, bytes as usize);
    block as u64 + 16
}

unsafe fn free(address: u64) {
    let block = (address - 16) as *mut u8;
    let bytes = (block as *const u64).read();
    dealloc(block, Layout::from_size_align(bytes as usize + 16, 16).unwrap());
}

#[test]
fn the_copy_names_its_owner_and_is_on_no_device_list() {
    let name: Vec<u16> = "\\FileSystem\\Mup".encode_utf16().collect();
    unsafe {
        let device =
            projection::create_foreign_device_projection(0x14, 0x40, 0x10, 3, &name, allocate, free)
                .unwrap();
        let word = |address: u64| (address as *const u64).read_unaligned();
        assert_eq!((device as *const u16).read(), 3, "IO_TYPE_DEVICE");
        assert_eq!(word(device + 0x10), 0, "NextDevice");
        assert_eq!(word(device + 0x18), 0, "AttachedDevice");
        assert_eq!(word(device + 0x40), 0, "the owner's extension is not visible");
        assert_eq!(((device + 0x48) as *const u32).read(), 0x14, "DeviceType");
        assert_eq!(((device + 0x4c) as *const u8).read(), 3, "StackSize");

        let driver = word(device + 0x08);
        assert_eq!((driver as *const [u16; 2]).read(), [projection::IO_TYPE_DRIVER, 0x150]);
        for offset in (0x08..0x38).chain(0x48..0x150).step_by(8) {
            assert_eq!(word(driver + offset), 0, "driver object +{offset:#x}");
        }
        let unicode = driver + projection::WDM_X64_DRIVER_OBJECT_NAME_OFFSET;
        assert_eq!((unicode as *const [u16; 2]).read(), [(name.len() * 2) as u16; 2]);
        let path = std::slice::from_raw_parts(word(unicode + 8) as *const u16, name.len());
        assert_eq!(path, name);
        free(device);
    }
}
