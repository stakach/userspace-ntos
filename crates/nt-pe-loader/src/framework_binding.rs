//! Which driver framework libraries an image binds to.
//!
//! A driver written against the Windows Driver Framework does not import the framework. It has a
//! `WDF_BIND_INFO` record in its data, with the name and the version of the component, and hands
//! that to the loader library when it starts. Nothing in the headers points to the record. The
//! loader needs the libraries before the driver runs, so the record is looked for.

use alloc::{string::String, vec::Vec};

use crate::PeFile;

/// `sizeof(WDF_BIND_INFO)` on x64, which is also its first field.
const RECORD: usize = 0x30;
const COMPONENT: usize = 0x08;
const MAJOR: usize = 0x10;
const MINOR: usize = 0x14;
const FUNCTION_COUNT: usize = 0x1c;
const FUNCTION_TABLE: usize = 0x20;
/// The loader builds a registry path with the name in a buffer of 256 bytes.
const MAX_COMPONENT: usize = 64;
const EXECUTE: u32 = 0x2000_0000;

/// One component that an image asks the framework loader for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FrameworkBinding {
    pub component: String,
    pub major: u32,
    pub minor: u32,
}

/// The framework components that `pe` binds to, without repetition.
pub fn framework_bindings(pe: &PeFile<'_>) -> Vec<FrameworkBinding> {
    let mut found = Vec::new();
    for section in pe.sections() {
        if section.characteristics & EXECUTE != 0 {
            continue;
        }
        let stored = section.size_of_raw_data.min(section.virtual_size);
        let Some(data) = pe.bytes_at_rva(section.virtual_address, stored as usize) else {
            continue;
        };
        // Sections begin on a page and the record is aligned to its pointers.
        for start in (0..data.len()).step_by(8) {
            let Some(record) = data.get(start..start + RECORD) else {
                break;
            };
            if let Some(binding) = binding(pe, record) {
                if !found.contains(&binding) {
                    found.push(binding);
                }
            }
        }
    }
    found
}

fn binding(pe: &PeFile<'_>, record: &[u8]) -> Option<FrameworkBinding> {
    let dword = |at: usize| u32::from_le_bytes(record[at..at + 4].try_into().unwrap());
    let pointer = |at: usize| {
        let address = u64::from_le_bytes(record[at..at + 8].try_into().unwrap());
        let rva = u32::try_from(address.checked_sub(pe.image_base())?).ok()?;
        (rva != 0 && rva < pe.size_of_image()).then_some(rva)
    };
    if dword(0) as usize != RECORD || dword(MAJOR) == 0 || dword(FUNCTION_COUNT) == 0 {
        return None;
    }
    pointer(FUNCTION_TABLE)?;
    Some(FrameworkBinding {
        component: component(pe, pointer(COMPONENT)?)?,
        major: dword(MAJOR),
        minor: dword(MINOR),
    })
}

/// A component is a registry key, so its name has no separator in it.
fn component(pe: &PeFile<'_>, rva: u32) -> Option<String> {
    let mut name = String::new();
    for index in 0..=MAX_COMPONENT as u32 {
        let unit = pe.bytes_at_rva(rva.checked_add(index * 2)?, 2)?;
        match u16::from_le_bytes([unit[0], unit[1]]) {
            0 => return (!name.is_empty()).then_some(name),
            unit @ 0x21..=0x7e if unit != u16::from(b'\\') => name.push(char::from(unit as u8)),
            _ => return None,
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    const BASE: u64 = 0x1_4000_0000;
    const DATA: u32 = 0x1000;
    const FILE: usize = 0x400;
    const SIZE: usize = 0x400;

    /// An image with one section of `data`.
    fn image(characteristics: u32, data: &[u8]) -> Vec<u8> {
        let mut image = vec![0; FILE + SIZE];
        let mut put = |at: usize, bytes: &[u8]| image[at..at + bytes.len()].copy_from_slice(bytes);
        put(0, b"MZ");
        put(0x3c, &0x80u32.to_le_bytes());
        put(0x80, b"PE\0\0");
        put(0x84, &0x8664u16.to_le_bytes());
        put(0x86, &1u16.to_le_bytes());
        put(0x94, &0xf0u16.to_le_bytes());
        put(0x96, &0x22u16.to_le_bytes());
        let optional = 0x98;
        put(optional, &0x20bu16.to_le_bytes());
        put(optional + 24, &BASE.to_le_bytes());
        put(optional + 32, &0x1000u32.to_le_bytes());
        put(optional + 36, &0x200u32.to_le_bytes());
        put(optional + 56, &0x2000u32.to_le_bytes());
        put(optional + 60, &0x400u32.to_le_bytes());
        put(optional + 68, &1u16.to_le_bytes());
        put(optional + 108, &16u32.to_le_bytes());
        let section = optional + 0xf0;
        put(section, b".data");
        put(section + 8, &(SIZE as u32).to_le_bytes());
        put(section + 12, &DATA.to_le_bytes());
        put(section + 16, &(SIZE as u32).to_le_bytes());
        put(section + 20, &(FILE as u32).to_le_bytes());
        put(section + 36, &characteristics.to_le_bytes());
        put(FILE, data);
        image
    }

    /// Records from offset 0 on, with their names at 0x200, 0x280 and so on.
    fn data(records: &[(&str, u32, u32)]) -> Vec<u8> {
        let mut data = vec![0; SIZE];
        for (index, (name, major, minor)) in records.iter().enumerate() {
            let at = index * RECORD;
            let name_at = 0x200 + index * 0x80;
            data[at..at + 4].copy_from_slice(&(RECORD as u32).to_le_bytes());
            let pointer = BASE + u64::from(DATA) + name_at as u64;
            data[at + COMPONENT..at + COMPONENT + 8].copy_from_slice(&pointer.to_le_bytes());
            data[at + MAJOR..at + MAJOR + 4].copy_from_slice(&major.to_le_bytes());
            data[at + MINOR..at + MINOR + 4].copy_from_slice(&minor.to_le_bytes());
            data[at + FUNCTION_COUNT..at + FUNCTION_COUNT + 4]
                .copy_from_slice(&444u32.to_le_bytes());
            let table = BASE + u64::from(DATA) + 0x3f0;
            data[at + FUNCTION_TABLE..at + FUNCTION_TABLE + 8]
                .copy_from_slice(&table.to_le_bytes());
            for (index, unit) in name.encode_utf16().enumerate() {
                data[name_at + index * 2..name_at + index * 2 + 2]
                    .copy_from_slice(&unit.to_le_bytes());
            }
        }
        data
    }

    fn bindings(characteristics: u32, data: &[u8]) -> Vec<FrameworkBinding> {
        let image = image(characteristics, data);
        framework_bindings(&PeFile::parse(&image).unwrap())
    }

    const READ_WRITE: u32 = 0xc000_0040;

    #[test]
    fn every_component_is_found_once() {
        let records = [
            ("KmdfLibrary", 1, 17),
            ("GPIOClx", 1, 1),
            ("KmdfLibrary", 1, 17),
        ];
        let expected = |component: &str, major, minor| FrameworkBinding {
            component: component.into(),
            major,
            minor,
        };
        assert_eq!(
            bindings(READ_WRITE, &data(&records)),
            [expected("KmdfLibrary", 1, 17), expected("GPIOClx", 1, 1)]
        );
    }

    #[test]
    fn an_image_without_a_record_binds_nothing() {
        assert!(bindings(READ_WRITE, &[]).is_empty());
        assert!(bindings(READ_WRITE | EXECUTE, &data(&[("KmdfLibrary", 1, 17)])).is_empty());
    }

    #[test]
    fn data_that_only_begins_like_a_record_is_not_one() {
        let good = data(&[("KmdfLibrary", 1, 17)]);
        for (at, bytes) in [
            (0, &0x28u32.to_le_bytes()[..]),
            (COMPONENT, &0u64.to_le_bytes()),
            (COMPONENT, &(BASE + 0x2000).to_le_bytes()),
            (MAJOR, &0u32.to_le_bytes()),
            (FUNCTION_COUNT, &0u32.to_le_bytes()),
            (FUNCTION_TABLE, &0x1234u64.to_le_bytes()),
            (0x200, &0u16.to_le_bytes()),
            (0x202, &0x5cu16.to_le_bytes()),
            (0x202, &0x3042u16.to_le_bytes()),
        ] {
            let mut data = good.clone();
            data[at..at + bytes.len()].copy_from_slice(bytes);
            assert!(bindings(READ_WRITE, &data).is_empty(), "{at:#x}");
        }
        assert!(bindings(READ_WRITE, &data(&[(&"x".repeat(MAX_COMPONENT + 1), 1, 0)])).is_empty());
    }
}
