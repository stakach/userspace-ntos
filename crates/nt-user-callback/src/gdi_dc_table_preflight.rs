//! Read-only preflight of a shared GDI DC handle-table entry.

pub const GDI_DC_TABLE_ENTRY_BYTES: usize = 0x18;
pub const GDI_DC_TABLE_MIN_BYTES: u64 = 0x1_0000 * GDI_DC_TABLE_ENTRY_BYTES as u64;
pub const GDI_DC_TABLE_MAX_BYTES: u64 = 0x20_0000;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GdiDcTablePreflight {
    Unavailable,
    Changed,
    StaleUnique,
    WrongType,
    WrongOwner,
    MissingKernelData,
    MissingClientAttr,
    Owned,
    Public,
    Stock,
}

impl GdiDcTablePreflight {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unavailable => "unavailable",
            Self::Changed => "changed",
            Self::StaleUnique => "stale-unique",
            Self::WrongType => "wrong-type",
            Self::WrongOwner => "wrong-owner",
            Self::MissingKernelData => "missing-kernel-data",
            Self::MissingClientAttr => "missing-client-attr",
            Self::Owned => "owned",
            Self::Public => "public",
            Self::Stock => "stock",
        }
    }
}

/// Byte offset of this handle's slot in a complete ReactOS GDI shared table.
pub fn gdi_dc_table_entry_offset(handle: u64, table_bytes: u64) -> Option<u64> {
    let index = handle as u16 as u64;
    let offset = index.checked_mul(GDI_DC_TABLE_ENTRY_BYTES as u64)?;
    let end = offset.checked_add(GDI_DC_TABLE_ENTRY_BYTES as u64)?;
    (index != 0
        && (GDI_DC_TABLE_MIN_BYTES..=GDI_DC_TABLE_MAX_BYTES).contains(&table_bytes)
        && end <= table_bytes).then_some(offset)
}

/// Match only a stable, bounded shared entry. This is a diagnostic preflight:
/// it does not acquire the private GDI reference or DC lock and proves no pixels.
/// ReactOS `ntgdihdl.h` places ProcessId at +8, FullUnique at +12,
/// ObjectType at +14 and UserData at +16 in each 24-byte entry.
pub fn preflight_gdi_dc_table_entry(
    handle: u64,
    caller_pid: u32,
    table_bytes: u64,
    first: Option<[u8; GDI_DC_TABLE_ENTRY_BYTES]>,
    second: Option<[u8; GDI_DC_TABLE_ENTRY_BYTES]>,
) -> GdiDcTablePreflight {
    if gdi_dc_table_entry_offset(handle, table_bytes).is_none() {
        return GdiDcTablePreflight::Unavailable;
    }
    let (Some(first), Some(second)) = (first, second) else {
        return GdiDcTablePreflight::Unavailable;
    };
    if first != second { return GdiDcTablePreflight::Changed; }

    let unique = u16::from_le_bytes([first[12], first[13]]);
    if unique != ((handle as u32 >> 16) as u16) {
        return GdiDcTablePreflight::StaleUnique;
    }
    // FullUnique contains the full type, stock bit and reuse count. The separate
    // ObjectType byte is the kernel entry's base type, not a replacement for it.
    const DC_TYPE: u16 = 1;
    const STOCK_BIT: u16 = 0x80;
    if unique & 0x7f != DC_TYPE || first[14] != DC_TYPE as u8 {
        return GdiDcTablePreflight::WrongType;
    }
    let owner = u32::from_le_bytes(first[8..12].try_into().unwrap()) & !1;
    let stock = unique & STOCK_BIT != 0;
    if owner != 0 && owner != caller_pid || stock && owner != 0 {
        return GdiDcTablePreflight::WrongOwner;
    }
    let kernel_data = u64::from_le_bytes(first[0..8].try_into().unwrap());
    let user_data = u64::from_le_bytes(first[16..24].try_into().unwrap());
    if kernel_data == 0 { return GdiDcTablePreflight::MissingKernelData; }
    // DC UserData is used by the client-side GDI path, but a null pointer alone
    // does not prove the kernel handle is invalid or that the private DC lock fails.
    if user_data == 0 { return GdiDcTablePreflight::MissingClientAttr; }
    if stock { GdiDcTablePreflight::Stock }
    else if owner == 0 { GdiDcTablePreflight::Public }
    else { GdiDcTablePreflight::Owned }
}
