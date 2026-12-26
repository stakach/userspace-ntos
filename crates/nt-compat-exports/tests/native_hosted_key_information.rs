//! A driver's `ZwEnumerateKey` and `ZwQueryKey` describe keys in NT's record layout: UTF-16
//! names, and the truncation rules drivers size their buffers with.
#[path = "support/create_name_fixture.rs"]
mod fixture;

const SERVICE: &str =
    include_str!("../../../components/ntos-executive/src/hosted_zw_key_information.rs");
const HANDLER: &str = include_str!("../../../components/ntos-executive/src/exec_handler.rs");

fn item(signature: &str) -> &'static str {
    let start = HANDLER.find(signature).unwrap_or_else(|| panic!("missing {signature}"));
    let end = HANDLER[start..].find("\n}\n").unwrap() + 3;
    &HANDLER[start..start + end]
}

#[test]
fn a_driver_reads_the_names_of_the_subkeys_it_enumerates() {
    let encoder = [
        "fn utf16le_byte_len(",
        "fn append_utf16le(",
        "fn registry_query_leaf_name(",
        "pub(crate) fn build_registry_key_query_info(",
    ]
    .map(item)
    .join("\n");
    // The host has no win64 ABI on every architecture; the calling convention is not under test.
    let service = SERVICE
        .replace("extern \"win64\"", "extern \"C\"")
        .lines()
        .filter(|line| !line.starts_with("//!") && *line != "use super::*;")
        .collect::<Vec<_>>()
        .join("\n");
    fixture::run(&HARNESS.replace("/* encoder */", &encoder).replace("/* service */", &service));
}

const HARNESS: &str = r#"
extern crate alloc;
use core::ptr::{write_unaligned, write_volatile};
use std::sync::Mutex;

const STATUS_INSUFFICIENT_RESOURCES: u32 = 0xc000_009a;
#[derive(Clone, Copy, Default)]
struct RegistryKeyStats {
    subkeys: u32, max_subkey_name_bytes: u32, max_subkey_class_bytes: u32,
    values: u32, max_value_name_bytes: u32, max_value_data_bytes: u32, last_write_time: u64,
}
/* encoder */

mod service {
use super::*;
const STATUS_SUCCESS: i32 = 0;
const STATUS_INVALID_PARAMETER: i32 = 0xc000_000du32 as i32;
const STATUS_INVALID_HANDLE: i32 = 0xc000_0008u32 as i32;
const STATUS_ACCESS_VIOLATION: i32 = 0xc000_0005u32 as i32;
const STATUS_BUFFER_TOO_SMALL: i32 = 0xc000_0023u32 as i32;
const STATUS_BUFFER_OVERFLOW: u32 = 0x8000_0005;
const HOSTED_REGISTRY_VALUE_SCRATCH_MAX: usize = 1024;
const HOSTED_REGISTRY_ARG_DATA_LEN: u64 = 12;
const HOSTED_REGISTRY_ARG_DATA_OFF: u64 = 32;
const HOSTED_REGISTRY_OP_QUERY_KEY: u64 = 1;
const HOSTED_REGISTRY_OP_ENUMERATE_KEY: u64 = 2;
const HANDLE: u64 = 0x44;

pub mod nt_process { pub mod native_handle { pub struct NativeHandleCaller; } }
struct Slot { target: u32 }
fn driver_registry_handle_slot(
    _: nt_process::native_handle::NativeHandleCaller, handle: u64, access: u32,
) -> Result<Slot, i32> {
    if handle == HANDLE { Ok(Slot { target: access }) } else { Err(-1) }
}
mod driver_registry_operations {
    use super::super::*;
    pub fn query_key(access: u32, class: u32) -> Result<(Vec<u8>, usize), i32> {
        assert_eq!(access, 1, "KEY_QUERY_VALUE");
        describe("\\Registry\\Machine\\SYSTEM\\Class", class)
    }
    pub fn enumerate_key(access: u32, index: u32, class: u32) -> Result<(Vec<u8>, usize), i32> {
        assert_eq!(access, 8, "KEY_ENUMERATE_SUB_KEYS");
        if index > 1 { return Err(0x8000_001au32 as i32); }
        describe(["0000", "0001"][index as usize], class)
    }
    fn describe(name: &str, class: u32) -> Result<(Vec<u8>, usize), i32> {
        let stats = RegistryKeyStats { last_write_time: 77, subkeys: 5, ..Default::default() };
        build_registry_key_query_info(class, name, stats, None).map_err(|status| status as i32)
    }
}
#[repr(align(8))]
struct Arg([u8; 2048]);
static mut ARG: Arg = Arg([0; 2048]);
fn arg() -> u64 { core::ptr::addr_of_mut!(ARG) as u64 }
unsafe fn registry_arg_data_slice(len: u32) -> &'static [u8] {
    core::slice::from_raw_parts((arg() + HOSTED_REGISTRY_ARG_DATA_OFF) as *const u8, len as usize)
}
unsafe fn hosted_registry_broker_call(op: u64, a1: u64, a2: u64, a3: u64) -> (i32, u64, u64) {
    let caller = nt_process::native_handle::NativeHandleCaller;
    match op {
        HOSTED_REGISTRY_OP_QUERY_KEY => service_query(caller, arg(), a1, a2),
        HOSTED_REGISTRY_OP_ENUMERATE_KEY => service_enumerate(caller, arg(), a1, a2, a3),
        _ => unreachable!(),
    }
}
/* service */

static SERIAL: Mutex<()> = Mutex::new(());
fn enumerate(index: u32, class: u32, out: &mut [u8]) -> (u32, u32) {
    let mut length = 0xffff_ffffu32;
    let status = s_zw_enumerate_key(
        HANDLE, index, class, out.as_mut_ptr() as u64, out.len() as u32,
        &mut length as *mut u32 as u64,
    );
    (status as u32, length)
}
fn name(record: &[u8], offset: usize) -> String {
    let length = u32::from_le_bytes(record[offset - 4..offset].try_into().unwrap()) as usize;
    String::from_utf16(&record[offset..offset + length].chunks_exact(2)
        .map(|unit| u16::from_le_bytes([unit[0], unit[1]])).collect::<Vec<_>>()).unwrap()
}

#[test]
fn each_child_is_named_in_utf16_until_none_is_left() {
    let _serial = SERIAL.lock().unwrap();
    // sizeof(KEY_BASIC_INFORMATION) is 24, the buffer a driver starts with; "0000" just fits.
    for (index, expected) in ["0000", "0001"].into_iter().enumerate() {
        let mut out = [0xaau8; 24];
        assert_eq!(enumerate(index as u32, 0, &mut out), (0, 24));
        assert_eq!(name(&out, 16), expected);
        assert_eq!(u64::from_le_bytes(out[..8].try_into().unwrap()), 77);
    }
    assert_eq!(enumerate(2, 0, &mut [0; 24]), (0x8000_001a, 0));
}

#[test]
fn a_short_buffer_reports_the_size_it_needs() {
    let _serial = SERIAL.lock().unwrap();
    let mut out = [0xaau8; 20];
    assert_eq!(enumerate(0, 0, &mut out), (0x8000_0005, 24));
    assert_eq!(&out[16..], &[b'0', 0, b'0', 0]);
    let mut out = [0xaau8; 15];
    assert_eq!(enumerate(0, 0, &mut out), (0xc000_0023, 24));
    assert_eq!(out, [0xaa; 15]);
}

#[test]
fn enumeration_takes_the_three_enumerable_classes_and_a_query_takes_the_open_key() {
    let _serial = SERIAL.lock().unwrap();
    let mut out = [0u8; 64];
    assert_eq!(enumerate(0, 1, &mut out).0, 0);
    assert_eq!(name(&out, 24), "0000");
    assert_eq!(enumerate(0, 2, &mut out).0, 0);
    assert_eq!(enumerate(0, 3, &mut out), (0xc000_000d, 0));
    let mut length = 0u32;
    assert_eq!(s_zw_query_key(HANDLE, 0, out.as_mut_ptr() as u64, 64, &mut length as *mut u32 as u64), 0);
    assert_eq!(name(&out, 16), "Class");
    assert_eq!(s_zw_enumerate_key(HANDLE + 4, 0, 0, out.as_mut_ptr() as u64, 64,
        &mut length as *mut u32 as u64) as u32, 0xc000_0008);
}
}
"#;
