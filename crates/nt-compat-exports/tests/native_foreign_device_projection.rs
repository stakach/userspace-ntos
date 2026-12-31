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
            projection::create_foreign_device_projection(0x14, 0x40, 0x10, 3, &name, &[], allocate, free)
                .unwrap();
        let word = |address: u64| (address as *const u64).read_unaligned();
        assert_eq!((device as *const u16).read(), 3, "IO_TYPE_DEVICE");
        assert_eq!(word(device + 0x10), 0, "NextDevice");
        assert_eq!(word(device + 0x18), 0, "AttachedDevice");
        assert_eq!(word(device + 0x40), 0, "the owner's extension is not visible");
        assert_eq!(((device + 0x48) as *const u32).read(), 0x14, "DeviceType");
        assert_eq!(((device + 0x4c) as *const u8).read(), 3, "StackSize");
        assert_eq!(word(device + 0x110), 0, "no SecurityDescriptor was given");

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

/// fastfat.sys checks the caller of a volume open against the security of the volume's device.
#[test]
fn the_copy_holds_the_security_of_the_device_and_follows_it() {
    let name: Vec<u16> = "\\Driver\\volmgr".encode_utf16().collect();
    let word = |address: u64| unsafe { (address as *const u64).read_unaligned() };
    let bytes = |address: u64, length: usize| unsafe {
        std::slice::from_raw_parts(address as *const u8, length).to_vec()
    };
    unsafe {
        let device = projection::create_foreign_device_projection(
            7, 0, 0, 1, &name, &[1; 100], allocate, free,
        )
        .unwrap();
        let first = word(device + 0x110);
        assert_eq!(bytes(first, 100), [1; 100]);
        let unicode = word(device + 8) + projection::WDM_X64_DRIVER_OBJECT_NAME_OFFSET;
        let path = std::slice::from_raw_parts(word(unicode + 8) as *const u16, name.len());
        assert_eq!(path, name);

        // Root sees the same memory at another address. The old bytes stay for who reads them.
        let size = projection::FOREIGN_DEVICE_FIXED_BYTES as usize;
        let mut view = bytes(device, size);
        let seen = view.as_mut_ptr() as u64;
        projection::write_foreign_security(seen, device, &[2; 512]);
        let second = word(seen + 0x110);
        assert!((device..device + size as u64).contains(&second) && second != first);
        assert_eq!(bytes(seen + (second - device), 512), [2; 512]);
        assert_eq!(bytes(seen + (first - device), 100), [1; 100]);
        projection::write_foreign_security(seen, device, &[3; 8]);
        assert_eq!(word(seen + 0x110), first);

        // What does not fit is not cut: a check without a descriptor is refused.
        projection::write_foreign_security(seen, device, &[4; 513]);
        assert_eq!(word(seen + 0x110), 0);
        free(device);
    }
}

#[test]
fn a_change_of_the_security_reaches_the_copies() {
    let launch = include_str!("../../../components/ntos-executive/src/driver_launch.rs");
    let set = launch.split_once("pub(crate) fn set_device_security(").unwrap().1;
    let set = &set[..set.find("\n}\n").unwrap()];
    assert!(set.find(".set_device_security(").unwrap()
        < set.find("hosted_foreign_device::refresh_security(").expect("the copies follow"));
    // Drivers that share the owner's domain see the device itself, which has no room for this.
    let refresh = include_str!("../../../components/ntos-executive/src/hosted_foreign_device.rs")
        .split_once("unsafe fn refresh_security(").unwrap().1;
    assert!(refresh.find("Some(*domain) != owner").unwrap()
        < refresh.find("write_foreign_security(view").unwrap());
}
