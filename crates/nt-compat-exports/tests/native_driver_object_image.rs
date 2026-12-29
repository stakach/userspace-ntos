//! The image, name and service that a DRIVER_OBJECT names (#1382). The driver framework looks for
//! its client's image with `DriverStart`.

mod compiled_module;

const MODULE: &str =
    include_str!("../../../components/ntos-executive/src/hosted_driver_object_image.rs");
const LAUNCH: &str = include_str!("../../../components/ntos-executive/src/driver_launch.rs");

const SUPPORT: &str = r#"
use std::cell::RefCell;
use std::ptr::{read_unaligned, write_unaligned};
const STATUS_INSUFFICIENT_RESOURCES: i32 = 0xC000_009A_u32 as i32;
const WDM_X64_DRIVER_EXTENSION_OFFSET: usize = 0x30;
thread_local! {
    static LIVE: RefCell<Vec<u64>> = const { RefCell::new(Vec::new()) };
    static LEFT: RefCell<u32> = const { RefCell::new(100) };
}
unsafe fn pool_alloc() -> u64 {
    if LEFT.with(|left| { let now = *left.borrow(); *left.borrow_mut() = now.saturating_sub(1); now == 0 }) {
        return 0;
    }
    let address = Box::leak(Box::new([0u64; 64])).as_ptr() as u64;
    LIVE.with(|live| live.borrow_mut().push(address));
    address
}
unsafe fn pool_free(address: u64) {
    LIVE.with(|live| {
        let mut live = live.borrow_mut();
        let index = live.iter().position(|own| *own == address).expect("not an allocation");
        live.remove(index);
    });
}
pub struct Text(pub &'static str);
impl Text { pub fn as_str(&self) -> &str { self.0 } }
mod hosted_private_images {
    use super::*;
    pub struct PrivateImage {
        pub base: u64, pub size: u32, pub entry: u64, pub service: Text, pub object_name: Text,
    }
    pub static IMAGE: PrivateImage = PrivateImage {
        base: 0x10_0000, size: 0x5_2000, entry: 0x12_60a0, service: Text("cdrom"),
        object_name: Text("\\Driver\\cdrom"),
    };
    pub unsafe fn primary() -> Option<&'static PrivateImage> { Some(&IMAGE) }
}
mod hosted_dependency_initialize {
    use super::*;
    pub unsafe fn pool_unicode_string(text: impl Iterator<Item = u16> + Clone) -> u64 {
        let string = pool_alloc();
        if string == 0 { return 0; }
        let bytes = text.clone().count() as u16 * 2;
        for (index, unit) in text.enumerate() {
            write_unaligned((string + 0x10 + index as u64 * 2) as *mut u16, unit);
        }
        write_unaligned(string as *mut u16, bytes);
        write_unaligned((string + 2) as *mut u16, bytes + 2);
        write_unaligned((string + 8) as *mut u64, string + 0x10);
        string
    }
}
mod hosted_driver_object_claim {
    pub unsafe fn claim_before_entry(_: u64, driver: u64) -> i32 { (driver != 0) as i32 * 7 }
}
"#;

const CASES: &str = r#"
#[cfg(test)]
mod cases {
    use super::*;

    unsafe fn driver_object() -> u64 {
        let driver = pool_alloc();
        write_unaligned((driver + 0x30) as *mut u64, pool_alloc());
        driver
    }
    unsafe fn word(address: u64) -> u64 { read_unaligned(address as *const u64) }
    unsafe fn text(field: u64) -> String {
        let units = read_unaligned(field as *const u16) as usize / 2;
        String::from_utf16(std::slice::from_raw_parts(word(field + 8) as *const u16, units)).unwrap()
    }
    fn live() -> usize { LIVE.with(|live| live.borrow().len()) }

    #[test]
    fn the_fields_name_image_object_and_service() {
        unsafe {
            let driver = driver_object();
            assert_eq!(module::before_entry(0, driver), 7);
            assert_eq!((word(driver + 0x18), word(driver + 0x20) as u32), (0x10_0000, 0x5_2000));
            assert_eq!(word(driver + 0x58), 0x12_60a0);
            assert_eq!(text(driver + 0x38), "\\Driver\\cdrom");
            let extension = word(driver + 0x30);
            assert_eq!(word(extension), driver);
            assert_eq!(text(extension + 0x18), "cdrom");
            module::free(driver);
            assert_eq!(live(), 0);
        }
    }

    #[test]
    fn a_name_without_memory_leaves_an_object_that_can_be_freed() {
        for names in 0..2 {
            unsafe {
                let driver = driver_object();
                LEFT.with(|left| *left.borrow_mut() = names);
                assert_eq!(module::before_entry(0, driver), STATUS_INSUFFICIENT_RESOURCES);
                LEFT.with(|left| *left.borrow_mut() = 100);
                module::free(driver);
                assert_eq!(live(), 0);
            }
        }
    }
}
"#;

#[test]
fn a_driver_object_names_its_image_and_service() {
    let module = MODULE.lines().filter(|line| !line.starts_with("//!")).collect::<Vec<_>>().join("\n")
        .replace("pub(super)", "pub");
    let module = module.replace("use hosted_", "use super::hosted_");
    compiled_module::run("driver-object-image", &[], SUPPORT, &module, CASES);
    assert!(LAUNCH.contains("pre_driver_entry: Some(hosted_driver_object_image::before_entry)"));
}
