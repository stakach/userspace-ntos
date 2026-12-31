use super::*;
use alloc::vec;

const ADMINISTRATORS: [u8; 16] = [1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 0x20, 2, 0, 0];
const EVERYONE: [u8; 12] = [1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0];
const MEDIUM: [u8; 12] = [1, 1, 0, 0, 0, 0, 0, 16, 0, 0x20, 0, 0];

fn descriptor(flags: u32, entries: &[(u32, &[u8])]) -> Vec<u8> {
    let mut bytes = vec![0; HEADER_BYTES];
    for (kind, data) in entries {
        let padded = data.len().next_multiple_of(4);
        bytes.extend_from_slice(&kind.to_le_bytes());
        bytes.extend_from_slice(&((ENTRY_BYTES + padded) as u32).to_le_bytes());
        bytes.extend_from_slice(data);
        bytes.resize(bytes.len() + padded - data.len(), 0);
    }
    let words = [VERSION, entries.len() as u32, bytes.len() as u32, flags];
    for (index, word) in words.into_iter().enumerate() {
        bytes[index * 4..][..4].copy_from_slice(&word.to_le_bytes());
    }
    bytes
}

fn name(text: &str) -> Vec<u8> {
    text.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

fn boundary(text: &str, sids: &[&[u8]]) -> Boundary {
    let name = name(text);
    let mut entries: Vec<(u32, &[u8])> = vec![(ENTRY_NAME, &name)];
    entries.extend(sids.iter().map(|sid| (ENTRY_SID, *sid)));
    Boundary::from_captured(descriptor(0, &entries)).unwrap()
}

#[test]
fn a_descriptor_gives_its_sids_and_its_label() {
    let name = name("abc");
    let entries: [(u32, &[u8]); 4] = [
        (ENTRY_NAME, &name),
        (ENTRY_SID, &ADMINISTRATORS),
        (ENTRY_INTEGRITY_LABEL, &MEDIUM),
        (ENTRY_SID, &EVERYONE),
    ];
    let boundary = Boundary::from_captured(descriptor(0, &entries)).unwrap();
    let sids: Vec<&[u8]> = boundary.sids().collect();
    assert_eq!(sids, [&ADMINISTRATORS[..], &EVERYONE[..]]);
    assert_eq!(boundary.integrity_level(), Some(0x2000));
    assert!(!boundary.adds_package());
}

#[test]
fn a_damaged_descriptor_is_refused() {
    let name = name("ab");
    let good = descriptor(0, &[(ENTRY_NAME, &name), (ENTRY_SID, &EVERYONE)]);
    assert!(Boundary::from_captured(good.clone()).is_ok());
    let edit = |offset: usize, value: u32| {
        let mut bytes = good.clone();
        bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
        Boundary::from_captured(bytes)
    };
    let second = HEADER_BYTES + ENTRY_BYTES + name.len();
    for (offset, value) in [
        (0, 2),                      // version
        (4, 1),                      // too few items
        (4, 3),                      // too many items
        (8, good.len() as u32 + 4),  // size of something else
        (12, 2),                     // unknown flag
        (16, 4),                     // unknown entry
        (20, 0),                     // an entry that never ends
        (20, 7),                     // not a multiple of four
        (20, u32::MAX - 3),          // past the end
        (second + 4, 12),            // a SID cut short
        (second + 8, 0x0101_0102),   // SID revision 2
        (second, ENTRY_INTEGRITY_LABEL), // Everyone is no label
    ] {
        assert_eq!(edit(offset, value), Err(BoundaryError::Invalid), "{offset}={value:#x}");
    }
    assert_eq!(Boundary::from_captured(good[..12].to_vec()), Err(BoundaryError::Invalid));
}

#[test]
fn a_namespace_has_one_name_and_at_most_one_label() {
    let name = name("ab");
    for entries in [
        &[(ENTRY_SID, &EVERYONE[..])][..],
        &[(ENTRY_NAME, &name[..]), (ENTRY_NAME, &name[..])],
        &[(ENTRY_NAME, &[][..])],
        &[
            (ENTRY_NAME, &name[..]),
            (ENTRY_INTEGRITY_LABEL, &MEDIUM[..]),
            (ENTRY_INTEGRITY_LABEL, &MEDIUM[..]),
        ],
    ] {
        assert_eq!(Boundary::from_captured(descriptor(0, entries)), Err(BoundaryError::Invalid));
    }
}

#[test]
fn the_header_bounds_what_is_captured() {
    let header = |total: u32| {
        let mut bytes = [0; HEADER_BYTES];
        bytes[8..12].copy_from_slice(&total.to_le_bytes());
        boundary_bytes(&bytes)
    };
    assert_eq!(header(16), Ok(16));
    assert_eq!(header(15), Err(BoundaryError::Invalid));
    assert_eq!(header(MAX_BOUNDARY_BYTES as u32 + 1), Err(BoundaryError::Invalid));
}

#[test]
fn a_package_becomes_part_of_the_boundary() {
    let name = name("ab");
    let bytes = descriptor(ADD_APPCONTAINER_SID, &[(ENTRY_NAME, &name)]);
    let mut first = Boundary::from_captured(bytes.clone()).unwrap();
    let second = Boundary::from_captured(bytes).unwrap();
    assert!(first.adds_package());
    first.add_package(&EVERYONE).unwrap();
    assert_ne!(first, second);
    // The result is a descriptor like any other.
    assert_eq!(Boundary::from_captured(first.0.clone()).unwrap(), first);
    assert_eq!(first.sids().next(), Some(&EVERYONE[..]));
    assert_eq!(first.add_package(&EVERYONE[..8]), Err(BoundaryError::Invalid));
}

#[test]
fn a_boundary_leads_to_one_directory_until_it_is_freed() {
    let mut table = PrivateNamespaces::new();
    table.try_reserve().unwrap();
    assert!(table.insert(boundary("one", &[&EVERYONE]), 7));
    assert!(!table.insert(boundary("one", &[&EVERYONE]), 8));
    // Another name, or the same name with other SIDs, is another namespace.
    assert!(table.insert(boundary("two", &[&EVERYONE]), 8));
    assert!(table.insert(boundary("one", &[&ADMINISTRATORS]), 9));
    assert_eq!(table.find(&boundary("one", &[&EVERYONE])), Some(7));
    assert!(table.remove(7));
    assert!(!table.remove(7));
    assert_eq!(table.find(&boundary("one", &[&EVERYONE])), None);
    assert_eq!(table.find(&boundary("one", &[&ADMINISTRATORS])), Some(9));
    assert!(table.insert(boundary("one", &[&EVERYONE]), 10));
}
