//! `VideoPortSetRegistryParameters` writes the value while the driver waits (#1384). It used to be
//! noted for the root, which wrote it after the driver's open had already ended.

mod compiled_module;

const MODULE: &str =
    include_str!("../../../components/ntos-executive/src/hosted_video_port_registry.rs");
const LAUNCH: &str = include_str!("../../../components/ntos-executive/src/driver_launch.rs");
const DISPATCH: &str =
    include_str!("../../../components/ntos-executive/src/hosted_file_dispatch.rs");

const SUPPORT: &str = r#"
use std::cell::RefCell;
const HOSTED_REGISTRY_PATH_MAX: usize = 64;
const VP_NO_ERROR: u32 = 0;
const VP_ERROR_INVALID_PARAMETER: u32 = 87;
const VP_ERROR_DEV_NOT_EXIST: u32 = 55;
const REG_BINARY: u32 = 3;
#[derive(Clone, Copy)]
pub struct HostedAscii<const N: usize>([u8; N], usize);
impl<const N: usize> HostedAscii<N> {
    pub fn empty() -> Self { Self([0; N], 0) }
    pub fn push_str(&mut self, text: &str) -> bool { text.bytes().all(|byte| self.push_byte(byte)) }
    pub fn push_byte(&mut self, byte: u8) -> bool {
        if self.1 == N { return false; }
        self.0[self.1] = byte;
        self.1 += 1;
        true
    }
    pub fn is_empty(&self) -> bool { self.1 == 0 }
    pub fn as_str(&self) -> &str { std::str::from_utf8(&self.0[..self.1]).unwrap() }
    pub fn as_bytes(&self) -> &[u8] { &self.0[..self.1] }
}
fn hosted_ascii_push_decimal_u32<const N: usize>(path: &mut HostedAscii<N>, value: u32) -> bool {
    path.push_str(&value.to_string())
}
#[derive(Clone, Copy)]
pub struct Data { starting_device_number: u32 }
#[derive(Clone, Copy)]
pub struct HostedVideoPortInitialization {
    registry_path_ascii: HostedAscii<HOSTED_REGISTRY_PATH_MAX>,
    data: Data,
}
thread_local! {
    static WRITES: RefCell<Vec<(u32, String, String, u32, Vec<u8>)>> = const { RefCell::new(Vec::new()) };
    static STATUS: RefCell<i32> = const { RefCell::new(0) };
}
static mut HOSTED_VIDEO_PORT_INITIALIZATION: Option<HostedVideoPortInitialization> = None;
unsafe fn wide(mut address: u64) -> String {
    let mut units = Vec::new();
    while *(address as *const u16) != 0 { units.push(*(address as *const u16)); address += 2; }
    String::from_utf16(&units).unwrap()
}
mod hosted_rtl_registry_write {
    use super::*;
    pub fn write_registry_value(relative: u32, path: u64, name: u64, kind: u32, data: u64, length: u32) -> i32 {
        let data = if length == 0 { Vec::new() } else {
            unsafe { std::slice::from_raw_parts(data as *const u8, length as usize) }.to_vec()
        };
        let row = unsafe { (relative, wide(path), wide(name), kind, data) };
        WRITES.with(|writes| writes.borrow_mut().push(row));
        STATUS.with(|status| *status.borrow())
    }
}
"#;

const CASES: &str = r#"
#[cfg(test)]
mod cases {
    use super::*;

    fn initialize(path: &str, number: u32) {
        let mut registry_path_ascii = HostedAscii::empty();
        assert!(registry_path_ascii.push_str(path));
        unsafe {
            HOSTED_VIDEO_PORT_INITIALIZATION = Some(HostedVideoPortInitialization {
                registry_path_ascii, data: Data { starting_device_number: number },
            });
        }
    }
    fn set(name: &str, data: &[u8]) -> u32 {
        let name: Vec<u16> = name.encode_utf16().chain([0]).collect();
        module::set_registry_parameters(0, name.as_ptr() as u64, data.as_ptr() as u64, data.len() as u32)
    }

    // One test: the initialization is one static.
    #[test]
    fn a_value_is_written_before_the_call_returns() {
        assert_eq!(set("Early", &[1]), VP_ERROR_DEV_NOT_EXIST);
        initialize("\\Registry\\Services\\bochsmp", 2);
        assert_eq!(set("HardwareInformation.MemorySize", &[0, 0, 0, 1]), VP_NO_ERROR);
        let row = WRITES.with(|writes| writes.borrow_mut().pop()).unwrap();
        assert_eq!(row, (0, "\\Registry\\Services\\bochsmp\\Device2".into(),
            "HardwareInformation.MemorySize".into(), 3, vec![0, 0, 0, 1]));

        STATUS.with(|status| *status.borrow_mut() = 0xC000_0022_u32 as i32);
        assert_eq!(set("Refused", &[1]), VP_ERROR_INVALID_PARAMETER);
        STATUS.with(|status| *status.borrow_mut() = 0);

        WRITES.with(|writes| writes.borrow_mut().clear());
        assert_eq!(module::set_registry_parameters(0, 0, 0, 0), VP_ERROR_INVALID_PARAMETER);
        initialize("", 0);
        assert_eq!(set("Nowhere", &[1]), VP_ERROR_DEV_NOT_EXIST);
        initialize(&"x".repeat(HOSTED_REGISTRY_PATH_MAX - 7), 0);
        assert_eq!(set("NoRoomForTheEnd", &[1]), VP_ERROR_DEV_NOT_EXIST);
        assert!(WRITES.with(|writes| writes.borrow().is_empty()));
    }
}
"#;

#[test]
fn a_registry_parameter_is_written_in_the_call() {
    let module = MODULE.lines().filter(|line| !line.starts_with("//!")).collect::<Vec<_>>().join("\n")
        .replace("pub(super)", "pub");
    compiled_module::run("video-port-registry", &[], SUPPORT, &module, CASES);
}

#[test]
fn a_finished_open_does_not_depend_on_a_later_write() {
    assert!(LAUNCH.contains("hosted_video_port_registry::set_registry_parameters"));
    assert!(!LAUNCH.contains("SH_VIDEO_REGISTRY_SET_CALLS"));
    assert!(!DISPATCH.contains("commit_video_registry_parameters"));
}
