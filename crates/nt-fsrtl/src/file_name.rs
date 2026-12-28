//! Which characters and names a file system takes, and how a path splits.

use core::ops::Range;

pub const FAT: u8 = 0x01;
pub const HPFS: u8 = 0x02;
pub const NTFS: u8 = 0x04;
pub const WILD: u8 = 0x08;
pub const OLE: u8 = 0x10;

/// `FsRtlLegalAnsiCharacterArray`: the uses of each 7-bit character.
pub static LEGAL_ANSI: [u8; 128] = {
    let mut table = [0; 128];
    let mut byte = 0;
    while byte < 128 {
        table[byte] = match byte as u8 {
            0 | b'/' | b'\\' => 0,
            1..=0x1F | b'|' => OLE,
            b'"' | b'*' | b'<' | b'>' | b'?' => WILD | OLE,
            b'+' | b',' | b';' | b'=' | b'[' | b']' => HPFS | NTFS | OLE,
            b'!' | b'.' => FAT | HPFS | NTFS,
            b':' => NTFS,
            _ => FAT | HPFS | NTFS | OLE,
        };
        byte += 1;
    }
    table
};

#[derive(Clone, Copy, Debug, Default)]
pub struct Allowed {
    pub wildcards: bool,
    pub path: bool,
    pub leading_backslash: bool,
}

const BASE_NAME: usize = 8;
const EXTENSION: usize = 3;

fn is_wild(byte: u8) -> bool {
    byte < 128 && LEGAL_ANSI[byte as usize] & WILD != 0
}

/// The characters of a name in an OEM code page. `None` is one whose second byte is missing.
fn characters<'a>(
    name: &'a [u8],
    is_lead: impl Fn(u8) -> bool + 'a,
) -> impl Iterator<Item = Option<&'a [u8]>> + 'a {
    let mut rest = name;
    core::iter::from_fn(move || {
        let length = if is_lead(*rest.first()?) { 2 } else { 1 };
        if rest.len() < length {
            rest = &[];
            return Some(None);
        }
        let (character, tail) = rest.split_at(length);
        rest = tail;
        Some(Some(character))
    })
}

/// `FsRtlIsFatDbcsLegal`: whether a FAT volume can hold a file or path of this 8.3 name, or, with
/// wildcards, whether it can be searched for.
pub fn is_fat_name(name: &[u8], allowed: Allowed, is_lead: impl Fn(u8) -> bool) -> bool {
    let name = match name {
        [] => return false,
        b"." | b".." if allowed.wildcards => return true,
        [b'\\', rest @ ..] if allowed.leading_backslash => rest,
        [b'\\', ..] => return false,
        name => name,
    };
    if !allowed.path {
        // Only the leading backslash was there: the root directory.
        return name.is_empty() || is_fat_component(name, allowed.wildcards, is_lead);
    }
    let (mut start, mut at) = (0, 0);
    for character in characters(name, &is_lead) {
        let Some(character) = character else {
            return false;
        };
        if character == b"\\" {
            if !is_fat_component(&name[start..at], allowed.wildcards, &is_lead) {
                return false;
            }
            start = at + 1;
        }
        at += character.len();
    }
    // One backslash may end the path.
    start == name.len() || is_fat_component(&name[start..], allowed.wildcards, is_lead)
}

fn is_fat_component(name: &[u8], wildcards: bool, is_lead: impl Fn(u8) -> bool) -> bool {
    if wildcards && matches!(name, b"." | b"..") {
        return true;
    }
    let legal = FAT | if wildcards { WILD } else { 0 };
    let mut wild = false;
    // The bytes of the part so far, whether it is the extension, and whether a blank ends it.
    let (mut length, mut extension, mut blank, mut fits) = (0, false, false, !name.is_empty());
    for character in characters(name, is_lead) {
        let Some(character) = character else {
            return false;
        };
        let byte = character[0];
        if character.len() == 1 && byte < 128 && LEGAL_ANSI[byte as usize] & legal == 0 {
            return false;
        }
        wild |= character.len() == 1 && is_wild(byte);
        if character == b"." {
            fits &= !extension && length != 0 && !blank;
            (length, extension, blank) = (0, true, false);
            continue;
        }
        length += character.len();
        blank = character == b" ";
        fits &= length <= if extension { EXTENSION } else { BASE_NAME };
    }
    wild || fits && length != 0 && !blank
}

/// `FsRtlDissectName`: the first component of a path and what follows its backslash. A leading
/// backslash belongs to neither.
pub fn dissect(path: &[u16]) -> (Range<usize>, Option<Range<usize>>) {
    const BACKSLASH: u16 = b'\\' as u16;
    let start = usize::from(path.first() == Some(&BACKSLASH));
    match path[start..].iter().position(|unit| *unit == BACKSLASH) {
        Some(length) => (start..start + length, Some(start + length + 1..path.len())),
        None => (start..path.len(), None),
    }
}

#[cfg(test)]
#[path = "file_name_tests.rs"]
mod tests;
