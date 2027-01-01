//! `SystemFirmwareTableInformation`: the tables of the firmware, by provider and table ID.

use super::put_u32;
use alloc::vec::Vec;

pub const SYSTEM_FIRMWARE_TABLE_INFORMATION_CLASS: u32 = 76;
/// `SYSTEM_FIRMWARE_TABLE_INFORMATION` up to its `TableBuffer`.
pub const FIRMWARE_TABLE_HEADER_SIZE: usize = 0x10;

const STATUS_NOT_IMPLEMENTED: u32 = 0xC000_0002;
const STATUS_INFO_LENGTH_MISMATCH: u32 = 0xC000_0004;
const STATUS_BUFFER_TOO_SMALL: u32 = 0xC000_0023;
const STATUS_NOT_FOUND: u32 = 0xC000_0225;

/// Providers are written as four-character constants, so the first letter is the highest byte.
const ACPI: u32 = u32::from_be_bytes(*b"ACPI");
const RSMB: u32 = u32::from_be_bytes(*b"RSMB");
const ENUMERATE: u32 = 0;
const GET: u32 = 1;

#[derive(Debug, Default, PartialEq, Eq)]
pub struct FirmwareTableAnswer {
    pub status: u32,
    /// What the query needs in all; zero if there is no such data.
    pub return_length: u32,
    /// The new head of the caller's buffer.
    pub output: Vec<u8>,
}

impl FirmwareTableAnswer {
    fn refused(status: u32) -> Self {
        Self { status, ..Self::default() }
    }
}

/// `RawSMBIOSData`: the SMBIOS structure `table` behind its version and length.
pub fn raw_smbios_data(major: u8, minor: u8, dmi_revision: u8, table: &[u8]) -> Vec<u8> {
    // The first byte would say that the table was read by the calls of SMBIOS 2.0.
    let mut data = Vec::with_capacity(8 + table.len());
    data.extend([0, major, minor, dmi_revision]);
    data.extend((table.len() as u32).to_le_bytes());
    data.extend(table);
    data
}

/// Answer the request at the start of a buffer of `length` bytes from the ACPI `tables` and the
/// `RawSMBIOSData` in `smbios`. An ACPI table starts with its signature, and those four bytes are
/// its ID. Of several tables with one signature the first is found. The SMBIOS table is the only
/// one of its provider: its ID is listed as zero, and a request's ID doesn't matter.
pub fn query_firmware_table<'a>(
    request: &[u8; FIRMWARE_TABLE_HEADER_SIZE],
    length: usize,
    tables: impl Iterator<Item = &'a [u8]>,
    smbios: Option<&[u8]>,
) -> FirmwareTableAnswer {
    let word = |at: usize| u32::from_le_bytes(request[at..at + 4].try_into().unwrap());
    let (provider, action, table_id) = (word(0), word(4), word(8));
    if length < FIRMWARE_TABLE_HEADER_SIZE {
        return FirmwareTableAnswer {
            return_length: FIRMWARE_TABLE_HEADER_SIZE as u32,
            ..FirmwareTableAnswer::refused(STATUS_INFO_LENGTH_MISMATCH)
        };
    }
    let mut tables = tables.filter(|table| table.len() >= 4);
    let found = match (provider, action) {
        (ACPI, ENUMERATE) => Some(tables.flat_map(|table| table[..4].iter().copied()).collect()),
        (ACPI, GET) => {
            tables.find(|table| table[..4] == table_id.to_le_bytes()).map(<[u8]>::to_vec)
        }
        (RSMB, ENUMERATE) => smbios.map(|_| [0; 4].to_vec()),
        (RSMB, GET) => smbios.map(<[u8]>::to_vec),
        _ => return FirmwareTableAnswer::refused(STATUS_NOT_IMPLEMENTED),
    };
    let Some(data) = found else {
        return FirmwareTableAnswer::refused(STATUS_NOT_FOUND);
    };
    let mut output = request.to_vec();
    put_u32(&mut output, 0x0c, data.len() as u32);
    let return_length = (FIRMWARE_TABLE_HEADER_SIZE + data.len()) as u32;
    if return_length as usize > length {
        return FirmwareTableAnswer { status: STATUS_BUFFER_TOO_SMALL, return_length, output };
    }
    output.extend(data);
    FirmwareTableAnswer { status: 0, return_length, output }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TABLES: [&[u8]; 4] = [b"FACP-one", b"SSDT-a", b"SSDT-longer", b"DSDT"];

    fn query(provider: &[u8; 4], action: u32, id: &[u8; 4], length: usize) -> FirmwareTableAnswer {
        let mut request = [0u8; 16];
        request[..4].copy_from_slice(&u32::from_be_bytes(*provider).to_le_bytes());
        put_u32(&mut request, 4, action);
        request[8..12].copy_from_slice(id);
        put_u32(&mut request, 12, 0xdead_beef);
        let smbios = raw_smbios_data(2, 8, 0x28, b"structures");
        query_firmware_table(&request, length, TABLES.into_iter(), Some(&smbios))
    }

    #[test]
    fn the_acpi_tables_are_listed_by_their_signatures() {
        let answer = query(b"ACPI", 0, &[0; 4], 32);
        assert_eq!((answer.status, answer.return_length), (0, 32));
        assert_eq!(answer.output[12..16], [16, 0, 0, 0]);
        assert_eq!(&answer.output[16..], b"FACPSSDTSSDTDSDT");
    }

    #[test]
    fn a_table_is_found_by_its_signature() {
        let answer = query(b"ACPI", 1, b"SSDT", 0x100);
        assert_eq!((answer.status, answer.return_length), (0, 22));
        assert_eq!(&answer.output[..4], b"IPCA");
        assert_eq!(&answer.output[8..16], b"SSDT\x06\0\0\0");
        assert_eq!(&answer.output[16..], b"SSDT-a");
        assert_eq!(query(b"ACPI", 1, b"NONE", 0x100), FirmwareTableAnswer::refused(STATUS_NOT_FOUND));
    }

    #[test]
    fn the_smbios_table_follows_its_version_and_length() {
        let answer = query(b"RSMB", 0, &[0; 4], 20);
        assert_eq!((answer.status, answer.return_length), (0, 20));
        assert_eq!(answer.output[12..], [4, 0, 0, 0, 0, 0, 0, 0]);
        for id in [b"\0\0\0\0", b"any "] {
            let answer = query(b"RSMB", 1, id, 0x100);
            assert_eq!((answer.status, answer.return_length), (0, 34));
            assert_eq!(&answer.output[12..], b"\x12\0\0\0\0\x02\x08\x28\x0a\0\0\0structures");
        }
        assert_eq!(query(b"RSMB", 1, &[0; 4], 33).status, STATUS_BUFFER_TOO_SMALL);
    }

    #[test]
    fn a_machine_may_have_no_smbios_table() {
        for action in [ENUMERATE, GET] {
            let mut request = [0u8; 16];
            put_u32(&mut request, 0, RSMB);
            put_u32(&mut request, 4, action);
            assert_eq!(
                query_firmware_table(&request, 64, TABLES.into_iter(), None),
                FirmwareTableAnswer::refused(STATUS_NOT_FOUND)
            );
        }
    }

    #[test]
    fn a_short_buffer_learns_the_size_and_gets_no_data() {
        let answer = query(b"ACPI", 1, b"FACP", 23);
        assert_eq!((answer.status, answer.return_length), (STATUS_BUFFER_TOO_SMALL, 24));
        assert_eq!(&answer.output[12..], [8, 0, 0, 0]);
        let answer = query(b"ACPI", 1, b"FACP", 15);
        assert_eq!((answer.status, answer.return_length), (STATUS_INFO_LENGTH_MISMATCH, 16));
        assert!(answer.output.is_empty());
    }

    #[test]
    fn other_providers_and_actions_are_not_there() {
        for answer in [query(b"RSMB", 2, &[0; 4], 64), query(b"FIRM", 0, &[0; 4], 64),
            query(b"IPCA", 0, &[0; 4], 64), query(b"ACPI", 2, &[0; 4], 64)]
        {
            assert_eq!(answer, FirmwareTableAnswer::refused(STATUS_NOT_IMPLEMENTED));
        }
    }
}
