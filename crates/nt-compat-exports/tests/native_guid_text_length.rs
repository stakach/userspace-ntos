//! Both `RtlGUIDFromString` exports leave the length of the text to the shared parser (#1553).

const NTDLL: &str = include_str!("../../nt-ntdll-dll/src/exports.rs");
const DRIVER: &str = include_str!("../../../components/ntos-executive/src/hosted_driver_guid.rs");

#[test]
fn neither_export_asks_for_an_exact_length() {
    let start = NTDLL.find("pub unsafe extern \"system\" fn rtl_guid_from_string(").unwrap();
    let ntdll = &NTDLL[start..][..NTDLL[start..].find("\n}\n").unwrap()];
    for (export, units) in [
        (ntdll, "core::slice::from_raw_parts(buffer as *const u16, usize::from(length / 2))"),
        (DRIVER, "core::slice::from_raw_parts(buffer as *const u16, usize::from(length / 2))"),
    ] {
        assert!(export.contains(units), "the parser gets the whole text");
        assert!(!export.contains("38") && !export.contains("76"), "no length rule of its own");
    }
}
