//! `ProductPolicy`, the registry value that holds every license value `NtQueryLicenseValue` reads.
//!
//! A 20-byte header (total size, size of the entries, then three words no reader needs) is
//! followed by the entries. An entry is 16 bytes (its size, the name's size, the value type and
//! the data's size as `u16`, then two words), its UTF-16 name, its data and padding.

const HEADER_BYTES: usize = 20;
const ENTRY_HEADER_BYTES: usize = 16;

/// One license value: its registry type and its data.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LicenseValue<'a> {
    pub value_type: u32,
    pub data: &'a [u8],
}

fn word(bytes: &[u8], offset: usize) -> Option<usize> {
    let bytes = bytes.get(offset..offset + 2)?;
    Some(usize::from(u16::from_le_bytes([bytes[0], bytes[1]])))
}

fn same_name(stored: &[u8], name: &[u16]) -> bool {
    let units = stored
        .as_chunks::<2>()
        .0
        .iter()
        .map(|unit| u16::from_le_bytes(*unit));
    let fold = |unit: u16| match u8::try_from(unit) {
        Ok(byte) => u16::from(byte.to_ascii_lowercase()),
        Err(_) => unit,
    };
    stored.len() == name.len() * 2 && units.map(fold).eq(name.iter().copied().map(fold))
}

/// The value called `name`. A policy that is cut short or malformed has no values from there on.
pub fn license_value<'a>(policy: &'a [u8], name: &[u16]) -> Option<LicenseValue<'a>> {
    let size = policy.get(4..8)?;
    let size = u32::from_le_bytes([size[0], size[1], size[2], size[3]]) as usize;
    let mut entries = policy.get(HEADER_BYTES..HEADER_BYTES.checked_add(size)?)?;
    while !entries.is_empty() {
        let entry = entries.get(..word(entries, 0)?)?;
        let data = ENTRY_HEADER_BYTES + word(entry, 2)?;
        let value = LicenseValue {
            value_type: word(entry, 4)? as u32,
            data: entry.get(data..data + word(entry, 6)?)?,
        };
        if same_name(entry.get(ENTRY_HEADER_BYTES..data)?, name) {
            return Some(value);
        }
        entries = &entries[entry.len()..];
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    extern crate alloc;
    use alloc::vec::Vec;

    fn units(name: &str) -> Vec<u16> {
        name.encode_utf16().collect()
    }

    fn policy(values: &[(&str, u16, &[u8])]) -> Vec<u8> {
        let mut entries = Vec::new();
        for (name, value_type, data) in values {
            let name: Vec<u8> = units(name).iter().flat_map(|u| u.to_le_bytes()).collect();
            let size = (ENTRY_HEADER_BYTES + name.len() + data.len()).next_multiple_of(4);
            let start = entries.len();
            for field in [size, name.len(), usize::from(*value_type), data.len()] {
                entries.extend((field as u16).to_le_bytes());
            }
            entries.extend([0; 8]);
            entries.extend(name);
            entries.extend(*data);
            entries.resize(start + size, 0);
        }
        let mut policy = Vec::new();
        policy.extend((entries.len() as u32 + 24).to_le_bytes());
        policy.extend((entries.len() as u32).to_le_bytes());
        policy.extend([4, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0]);
        policy.extend(entries);
        policy.extend([0x45, 0, 0, 0]);
        policy
    }

    #[test]
    fn a_value_is_found_by_name_whatever_its_case() {
        let policy = policy(&[
            ("Kernel-MUI-Language-Allowed", 1, &[0, 0]),
            ("Kernel-MUI-Number-Allowed", 4, &[2, 0, 0, 0]),
        ]);
        let found = license_value(&policy, &units("kernel-mui-number-allowed")).unwrap();
        assert_eq!((found.value_type, found.data), (4, &[2u8, 0, 0, 0][..]));
        let found = license_value(&policy, &units("Kernel-MUI-Language-Allowed")).unwrap();
        assert_eq!((found.value_type, found.data), (1, &[0u8, 0][..]));
        assert_eq!(license_value(&policy, &units("Kernel-MUI")), None);
        assert_eq!(
            license_value(&policy, &units("Nonexistent-License-Value")),
            None
        );
    }

    #[test]
    fn a_malformed_policy_has_no_values() {
        let good = policy(&[("Name", 4, &[1, 0, 0, 0])]);
        assert!(license_value(&good, &units("Name")).is_some());
        for end in 0..good.len() - 4 {
            assert_eq!(license_value(&good[..end], &units("Name")), None, "{end}");
        }
        // An entry that claims no size would never let the search move on.
        let mut empty = good.clone();
        empty[HEADER_BYTES] = 0;
        assert_eq!(license_value(&empty, &units("Other")), None);
        let mut long = good;
        long[HEADER_BYTES + 6] = 0xff;
        assert_eq!(license_value(&long, &units("Name")), None);
    }
}
