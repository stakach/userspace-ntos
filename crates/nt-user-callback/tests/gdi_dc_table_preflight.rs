use nt_user_callback::{gdi_dc_table_entry_offset, preflight_gdi_dc_table_entry,
    GdiDcTablePreflight as Result,
    GDI_DC_TABLE_ENTRY_BYTES, GDI_DC_TABLE_MAX_BYTES, GDI_DC_TABLE_MIN_BYTES};

const PID: u32 = 632;
const HANDLE: u64 = 0x0000_0000_0301_01f0;

fn entry(unique: u16, object_type: u8, owner: u32) -> [u8; GDI_DC_TABLE_ENTRY_BYTES] {
    let mut bytes = [0; GDI_DC_TABLE_ENTRY_BYTES];
    bytes[0..8].copy_from_slice(&0x1234u64.to_le_bytes());
    bytes[8..12].copy_from_slice(&owner.to_le_bytes());
    bytes[12..14].copy_from_slice(&unique.to_le_bytes());
    bytes[14] = object_type;
    bytes[16..24].copy_from_slice(&0x5678u64.to_le_bytes());
    bytes
}

fn check(handle: u64, first: [u8; GDI_DC_TABLE_ENTRY_BYTES],
         second: [u8; GDI_DC_TABLE_ENTRY_BYTES]) -> Result {
    preflight_gdi_dc_table_entry(handle, PID, GDI_DC_TABLE_MIN_BYTES,
        Some(first), Some(second))
}

#[test]
fn exact_dc_checks_full_unique_type_and_owner_not_just_index() {
    let live = entry(0x0301, 1, PID);
    assert_eq!(check(HANDLE, live, live), Result::Owned);
    assert_eq!(check(0xffff_ffff_0301_01f0, live, live), Result::Owned);
    assert_eq!(check(HANDLE, entry(0x0401, 1, PID), entry(0x0401, 1, PID)),
        Result::StaleUnique);
    assert_eq!(check(HANDLE, entry(0x0301, 5, PID), entry(0x0301, 5, PID)),
        Result::WrongType);
    assert_eq!(check(0x0305_01f0, entry(0x0305, 5, PID), entry(0x0305, 5, PID)),
        Result::WrongType);
    assert_eq!(check(HANDLE, entry(0x0301, 1, PID + 4),
        entry(0x0301, 1, PID + 4)), Result::WrongOwner);
    assert_eq!(check(HANDLE, entry(0x0301, 1, PID | 1),
        entry(0x0301, 1, PID | 1)), Result::Owned);
}

#[test]
fn public_and_stock_dc_entries_are_distinguished() {
    let public = entry(0x0301, 1, 0);
    assert_eq!(check(HANDLE, public, public), Result::Public);
    let stock = entry(0x0381, 1, 0);
    assert_eq!(check(0x0381_01f0, stock, stock), Result::Stock);
    assert_eq!(check(0x0381_01f0, entry(0x0381, 1, PID),
        entry(0x0381, 1, PID)), Result::WrongOwner);
}

#[test]
fn bounded_and_changed_snapshot_refuses_a_positive_preflight() {
    let live = entry(0x0301, 1, PID);
    assert_eq!(preflight_gdi_dc_table_entry(HANDLE, PID,
        GDI_DC_TABLE_MIN_BYTES - 1, Some(live), Some(live)), Result::Unavailable);
    assert_eq!(preflight_gdi_dc_table_entry(HANDLE, PID,
        GDI_DC_TABLE_MAX_BYTES + 1, Some(live), Some(live)), Result::Unavailable);
    assert_eq!(preflight_gdi_dc_table_entry(HANDLE, PID,
        GDI_DC_TABLE_MIN_BYTES, None, Some(live)), Result::Unavailable);
    assert_eq!(check(0x0301_0000, live, live), Result::Unavailable);
    assert_eq!(gdi_dc_table_entry_offset(0x0301_0155, GDI_DC_TABLE_MIN_BYTES),
        Some(0x1ff8), "the 24-byte entry crosses a page and needs two frame reads");
    assert_eq!(check(HANDLE, live, entry(0x0401, 1, PID)), Result::Changed);
    let mut empty = live;
    empty[0..8].fill(0);
    assert_eq!(check(HANDLE, empty, empty), Result::MissingKernelData);
    let mut no_client_attr = live;
    no_client_attr[16..24].fill(0);
    assert_eq!(check(HANDLE, no_client_attr, no_client_attr), Result::MissingClientAttr);
}
