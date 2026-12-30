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

/// Answer the request at the start of a buffer of `length` bytes from the ACPI `tables`. A table
/// starts with its signature, and those four bytes are its ID. Of several tables with one
/// signature the first is found.
pub fn query_firmware_table<'a>(
    request: &[u8; FIRMWARE_TABLE_HEADER_SIZE],
    length: usize,
    tables: impl Iterator<Item = &'a [u8]>,
) -> FirmwareTableAnswer {
    let word = |at: usize| u32::from_le_bytes(request[at..at + 4].try_into().unwrap());
    let (provider, action, table_id) = (word(0), word(4), word(8));
    if length < FIRMWARE_TABLE_HEADER_SIZE {
        return FirmwareTableAnswer {
            return_length: FIRMWARE_TABLE_HEADER_SIZE as u32,
            ..FirmwareTableAnswer::refused(STATUS_INFO_LENGTH_MISMATCH)
        };
    }
    if provider != ACPI {
        return FirmwareTableAnswer::refused(STATUS_NOT_IMPLEMENTED);
    }
    let mut tables = tables.filter(|table| table.len() >= 4);
    let data = match action {
        ENUMERATE => tables.flat_map(|table| table[..4].iter().copied()).collect(),
        GET => match tables.find(|table| table[..4] == table_id.to_le_bytes()) {
            Some(table) => table.to_vec(),
            None => return FirmwareTableAnswer::refused(STATUS_NOT_FOUND),
        },
        _ => return FirmwareTableAnswer::refused(STATUS_NOT_IMPLEMENTED),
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
        query_firmware_table(&request, length, TABLES.into_iter())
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
        for answer in [query(b"RSMB", 1, &[0; 4], 64), query(b"FIRM", 0, &[0; 4], 64),
            query(b"IPCA", 0, &[0; 4], 64), query(b"ACPI", 2, &[0; 4], 64)]
        {
            assert_eq!(answer, FirmwareTableAnswer::refused(STATUS_NOT_IMPLEMENTED));
        }
    }
}
