//! `RtlQueryRegistryValues` of a driver reads the keys that are there. The driver framework gives
//! an open key in place of a path; that used to be read as a string.

mod compiled_module;

const MODULE: &str =
    include_str!("../../../components/ntos-executive/src/hosted_rtl_registry_query.rs");

const SUPPORT: &str = r#"
extern crate alloc;
use std::cell::RefCell;
use std::ptr::{read_unaligned, write_unaligned};
const HOSTED_REGISTRY_PATH_MAX: usize = 384;
const STATUS_SUCCESS: i32 = 0;
const STATUS_INVALID_PARAMETER: i32 = 0xC000_000D_u32 as i32;
const STATUS_INSUFFICIENT_RESOURCES: i32 = 0xC000_009A_u32 as i32;
const STATUS_NOT_SUPPORTED: i32 = 0xC000_00BB_u32 as i32;
const STATUS_BUFFER_TOO_SMALL: i32 = 0xC000_0023_u32 as i32;
const STATUS_BUFFER_OVERFLOW: u32 = 0x8000_0005;
const STATUS_OBJECT_NAME_NOT_FOUND: i32 = 0xC000_0034_u32 as i32;
const STATUS_NO_MORE_ENTRIES: i32 = 0x8000_001A_u32 as i32;
mod nt_config_client {
    pub enum RtlRegistryDeleteTarget { BorrowedHandle, CreateKey(String) }
    pub fn plan_rtl_registry_delete(relative: u32, path: Option<&str>)
        -> Result<RtlRegistryDeleteTarget, i32> {
        if relative & 0x4000_0000 != 0 { return Ok(RtlRegistryDeleteTarget::BorrowedHandle); }
        assert_eq!(relative, 1);
        Ok(RtlRegistryDeleteTarget::CreateKey(format!("\\Services\\{}", path.unwrap())))
    }
}
pub struct HostedAscii<const N: usize>(String);
impl<const N: usize> HostedAscii<N> { pub fn as_str(&self) -> &str { &self.0 } }
unsafe fn wide_cstr_to_hosted_ascii<const N: usize>(mut at: u64) -> Option<HostedAscii<N>> {
    let mut units = Vec::new();
    while *(at as *const u16) != 0 { units.push(*(at as *const u16)); at += 2; }
    Some(HostedAscii(String::from_utf16(&units).unwrap()))
}
unsafe fn name_of(string: u64) -> String {
    let string = *(string as *const [u64; 2]);
    let units = std::slice::from_raw_parts(string[1] as *const u16, (string[0] & 0xffff) as usize / 2);
    String::from_utf16(units).unwrap()
}
thread_local! {
    static OPEN: RefCell<Vec<u64>> = const { RefCell::new(Vec::new()) };
    static CALLS: RefCell<Vec<(String, u64, usize)>> = const { RefCell::new(Vec::new()) };
}
fn values(key: u64) -> Vec<(&'static str, u32, Vec<u8>)> {
    match key {
        10 => vec![("Number", 4, vec![5, 0, 0, 0]), ("Long", 3, vec![7; 1000]), ("Empty", 3, vec![])],
        11 => vec![("Below", 4, vec![6, 0, 0, 0])],
        _ => panic!("read of key {key}"),
    }
}
unsafe fn s_zw_open_key(out: u64, _access: u32, attributes: u64) -> i32 {
    let attributes = *(attributes as *const [u64; 6]);
    let key = match (attributes[1], name_of(attributes[2]).as_str()) {
        (0, "\\Services\\cdrom") => 10,
        (10, "Parameters") => 11,
        _ => return STATUS_OBJECT_NAME_NOT_FOUND,
    };
    *(out as *mut u64) = key;
    OPEN.with(|open| open.borrow_mut().push(key));
    STATUS_SUCCESS
}
fn s_zw_close(key: u64) -> i32 {
    OPEN.with(|open| open.borrow_mut().retain(|open| *open != key));
    STATUS_SUCCESS
}
unsafe fn full(value: &(&str, u32, Vec<u8>), buffer: u64, length: u32, required: u64) -> i32 {
    let name: Vec<u8> = value.0.encode_utf16().flat_map(|unit| unit.to_le_bytes()).collect();
    let at = (20 + name.len()).next_multiple_of(8);
    let mut all = Vec::new();
    for field in [0, value.1, at as u32, value.2.len() as u32, name.len() as u32] {
        all.extend(field.to_le_bytes());
    }
    all.extend(name);
    if !value.2.is_empty() { all.resize(at, 0); all.extend(&value.2); }
    *(required as *mut u32) = all.len() as u32;
    if (length as usize) < all.len() { return STATUS_BUFFER_TOO_SMALL; }
    std::ptr::copy_nonoverlapping(all.as_ptr(), buffer as *mut u8, all.len());
    STATUS_SUCCESS
}
unsafe fn s_zw_query_value_key(key: u64, name: u64, class: u32, buffer: u64, length: u32, required: u64) -> i32 {
    assert_eq!(class, 1);
    let name = name_of(name);
    match values(key).iter().find(|value| value.0 == name) {
        Some(value) => full(value, buffer, length, required),
        None => STATUS_OBJECT_NAME_NOT_FOUND,
    }
}
fn s_zw_delete_value_key(_key: u64, _name: u64) -> i32 { unreachable!() }
mod hosted_zw_enumerate_value_key {
    use super::*;
    pub unsafe fn s_zw_enumerate_value_key(key: u64, index: u32, class: u32, buffer: u64, length: u32, required: u64) -> i32 {
        assert_eq!(class, 1);
        match values(key).get(index as usize) {
            Some(value) => full(value, buffer, length, required),
            None => STATUS_NO_MORE_ENTRIES,
        }
    }
}
unsafe fn pool_alloc(_bytes: u64) -> u64 { unreachable!() }
unsafe fn call_hosted_pe(routine: u64, arguments: &[u64]) -> u64 {
    assert_eq!((routine, arguments.len()), (0x77, 6));
    let name = wide_cstr_to_hosted_ascii::<384>(arguments[0]).unwrap().0;
    CALLS.with(|calls| calls.borrow_mut().push((name, arguments[1], arguments[3] as usize)));
    0
}
"#;

const CASES: &str = r#"
#[cfg(test)]
mod cases {
    use super::*;
    fn wide(text: &str) -> Vec<u16> { text.encode_utf16().chain([0]).collect() }
    fn query(relative: u32, path: u64, table: &[[u64; 7]]) -> i32 {
        module::query_registry_values_export(relative, path, table.as_ptr() as u64, 0, 0)
    }

    #[test]
    fn an_open_key_is_used_and_stays_open() {
        OPEN.with(|open| open.borrow_mut().push(10));
        let name = wide("Number");
        let mut number = 0u32;
        let table = [[0, 0x20, name.as_ptr() as u64, &raw mut number as u64, 0, 0, 0], [0; 7]];
        assert_eq!(query(0xC000_0000, 10, &table), STATUS_SUCCESS);
        assert_eq!(number, 5);
        assert_eq!(OPEN.with(|open| open.borrow().clone()), [10]);
    }

    #[test]
    fn every_value_of_a_path_and_of_its_subkey_is_delivered() {
        let (path, sub) = (wide("cdrom"), wide("Parameters"));
        let table = [[0x77, 0, 0, 0, 0, 0, 0], [0x77, 1, sub.as_ptr() as u64, 0, 0, 0, 0], [0; 7]];
        assert_eq!(query(1, path.as_ptr() as u64, &table), STATUS_SUCCESS);
        let expected = [("Number", 4, 4), ("Long", 3, 1000), ("Empty", 3, 0), ("Below", 4, 4)]
            .map(|(name, kind, length)| (name.to_string(), kind, length));
        assert_eq!(CALLS.with(|calls| calls.borrow().clone()), expected);
        assert!(OPEN.with(|open| open.borrow().is_empty()));
        let missing = wide("nothing");
        assert_eq!(query(1, missing.as_ptr() as u64, &table), STATUS_OBJECT_NAME_NOT_FOUND);
    }
}
"#;

#[test]
fn a_drivers_query_reads_the_registry() {
    let module = MODULE
        .replace("pub(super)", "pub")
        .replace("use nt_config_client", "use super::nt_config_client");
    compiled_module::run("rtl-registry-query", &["nt_rtl"], SUPPORT, &module, CASES);
}
