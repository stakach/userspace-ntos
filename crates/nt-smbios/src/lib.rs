//! What NT publishes of the firmware's SMBIOS structure table.
#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::string::String;
use alloc::vec::Vec;

/// The bytes of `RawSMBIOSData` in front of the table.
const RAW_HEADER: usize = 8;

/// `RawSMBIOSData`: the structure `table` behind its version and length.
pub fn raw_smbios_data(major: u8, minor: u8, dmi_revision: u8, table: &[u8]) -> Vec<u8> {
    // The first byte would say that the table was read by the calls of SMBIOS 2.0.
    let mut data = Vec::with_capacity(RAW_HEADER + table.len());
    data.extend([0, major, minor, dmi_revision]);
    data.extend((table.len() as u32).to_le_bytes());
    data.extend(table);
    data
}

const FIRMWARE: u8 = 0;
const SYSTEM: u8 = 1;
const BASE_BOARD: u8 = 2;
const ENCLOSURE: u8 = 3;
const END_OF_TABLE: u8 = 127;

/// One structure: its formatted part, and the strings that the formatted part names by number.
struct Structure<'a> {
    formatted: &'a [u8],
    strings: &'a [u8],
}

impl Structure<'_> {
    fn kind(&self) -> u8 {
        self.formatted[0]
    }

    fn byte(&self, offset: usize) -> Option<u8> {
        self.formatted.get(offset).copied()
    }

    /// The string whose number is at `offset`. Number zero means that there is none.
    fn string(&self, offset: usize) -> Option<String> {
        let number = usize::from(self.byte(offset)?).checked_sub(1)?;
        let text = self.strings.split(|byte| *byte == 0).nth(number)?;
        (!text.is_empty()).then(|| text.iter().copied().map(char::from).collect())
    }
}

/// The structures up to the end mark, or up to the first one that the table doesn't hold in full.
struct Structures<'a> {
    rest: &'a [u8],
}

impl<'a> Iterator for Structures<'a> {
    type Item = Structure<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        let length = usize::from(*self.rest.get(1)?);
        if length < 4 || self.rest[0] == END_OF_TABLE {
            return None;
        }
        let (formatted, rest) = self.rest.split_at_checked(length)?;
        let end = rest.windows(2).position(|pair| pair == [0, 0])?;
        self.rest = &rest[end + 2..];
        Some(Structure {
            formatted,
            strings: &rest[..end],
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RegistryValue {
    Text(String),
    Number(u32),
}

/// A value's name, and where its structure has it.
enum Source {
    Text(usize),
    Number(usize),
}

const VALUES: [(u8, &str, Source); 15] = [
    (FIRMWARE, "BIOSVendor", Source::Text(0x04)),
    (FIRMWARE, "BIOSVersion", Source::Text(0x05)),
    (FIRMWARE, "BIOSReleaseDate", Source::Text(0x08)),
    (FIRMWARE, "BiosMajorRelease", Source::Number(0x14)),
    (FIRMWARE, "BiosMinorRelease", Source::Number(0x15)),
    (FIRMWARE, "ECFirmwareMajorRelease", Source::Number(0x16)),
    (FIRMWARE, "ECFirmwareMinorRelease", Source::Number(0x17)),
    (SYSTEM, "SystemManufacturer", Source::Text(0x04)),
    (SYSTEM, "SystemProductName", Source::Text(0x05)),
    (SYSTEM, "SystemVersion", Source::Text(0x06)),
    (SYSTEM, "SystemSKU", Source::Text(0x19)),
    (SYSTEM, "SystemFamily", Source::Text(0x1A)),
    (BASE_BOARD, "BaseBoardManufacturer", Source::Text(0x04)),
    (BASE_BOARD, "BaseBoardProduct", Source::Text(0x05)),
    (BASE_BOARD, "BaseBoardVersion", Source::Text(0x06)),
];

/// The values of `HARDWARE\DESCRIPTION\System\BIOS` that a `RawSMBIOSData` has. Of several
/// structures of one kind the first counts. What the firmware leaves out gets no value.
pub fn bios_registry_values(raw: &[u8]) -> Vec<(&'static str, RegistryValue)> {
    let table = raw.get(RAW_HEADER..).unwrap_or_default();
    let structures: Vec<_> = Structures { rest: table }.collect();
    let first = |kind| structures.iter().find(|structure| structure.kind() == kind);
    let mut values: Vec<_> = VALUES
        .iter()
        .filter_map(|(kind, name, source)| {
            let structure = first(*kind)?;
            let value = match *source {
                Source::Text(offset) => RegistryValue::Text(structure.string(offset)?),
                Source::Number(offset) => RegistryValue::Number(structure.byte(offset)?.into()),
            };
            Some((*name, value))
        })
        .collect();
    // The top bit says that the enclosure has a lock.
    if let Some(kind) = first(ENCLOSURE).and_then(|enclosure| enclosure.byte(5)) {
        values.push(("EnclosureType", RegistryValue::Number((kind & 0x7F).into())));
    }
    values
}

#[cfg(test)]
mod tests {
    use super::*;

    fn structure(table: &mut Vec<u8>, kind: u8, fields: &[u8], strings: &[&str]) {
        table.extend([kind, 4 + fields.len() as u8, 0, kind]);
        table.extend(fields);
        for string in strings {
            table.extend(string.as_bytes());
            table.push(0);
        }
        table.extend(if strings.is_empty() {
            &[0, 0][..]
        } else {
            &[0]
        });
    }

    fn machine() -> Vec<u8> {
        let mut table = Vec::new();
        let mut firmware = [0u8; 20];
        firmware[..5].copy_from_slice(&[1, 2, 0, 0, 3]);
        firmware[16..].copy_from_slice(&[4, 1, 0xFF, 0xFE]);
        structure(&mut table, 0, &firmware, &["Maker", "1.02", "02/06/2026"]);
        let mut system = [0u8; 23];
        system[..4].copy_from_slice(&[2, 1, 0, 0]);
        system[21..].copy_from_slice(&[9, 3]);
        structure(&mut table, 1, &system, &["Model", "Vendor", "Family"]);
        structure(&mut table, 3, &[1, 0x83], &["Vendor"]);
        structure(&mut table, 1, &[1, 1], &["second"]);
        structure(&mut table, 127, &[], &[]);
        structure(&mut table, 2, &[1, 1, 1], &["behind the end"]);
        table
    }

    fn text(text: &str) -> RegistryValue {
        RegistryValue::Text(text.into())
    }

    #[test]
    fn the_raw_data_is_the_table_behind_its_version_and_length() {
        assert_eq!(
            raw_smbios_data(2, 8, 0x28, b"table"),
            b"\0\x02\x08\x28\x05\0\0\0table"
        );
    }

    #[test]
    fn the_registry_gets_what_the_firmware_says() {
        let values = bios_registry_values(&raw_smbios_data(2, 8, 0x28, &machine()));
        let number = RegistryValue::Number;
        assert_eq!(
            values,
            [
                ("BIOSVendor", text("Maker")),
                ("BIOSVersion", text("1.02")),
                ("BIOSReleaseDate", text("02/06/2026")),
                ("BiosMajorRelease", number(4)),
                ("BiosMinorRelease", number(1)),
                ("ECFirmwareMajorRelease", number(0xFF)),
                ("ECFirmwareMinorRelease", number(0xFE)),
                ("SystemManufacturer", text("Vendor")),
                ("SystemProductName", text("Model")),
                ("SystemFamily", text("Family")),
                ("EnclosureType", number(3)),
            ]
        );
    }

    #[test]
    fn a_table_cut_short_gives_the_structures_it_holds() {
        let table = machine();
        for length in 0..table.len() {
            let values = bios_registry_values(&raw_smbios_data(2, 8, 0x28, &table[..length]));
            assert!(values
                .iter()
                .all(|(_, value)| *value != text("behind the end")));
            assert!(
                length > 42 || values.is_empty() || values.len() == 7,
                "{length}"
            );
        }
        assert!(bios_registry_values(&[]).is_empty());
    }
}
