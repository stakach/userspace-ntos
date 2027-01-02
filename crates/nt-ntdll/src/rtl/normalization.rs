//! Unicode normalization of UTF-16 text (`RtlNormalizeString`, `RtlIsNormalizedString`).

extern crate alloc;
use alloc::vec::Vec;
use nt_nls::normalization::NormalizationTable;

/// `NormalizationC` and its relatives (`winnls.h`), and the form for domain names.
pub const FORM_IDNA: u32 = 13;

const STATUS_INVALID_PARAMETER: u32 = 0xc000_000d;
const STATUS_OBJECT_NAME_NOT_FOUND: u32 = 0xc000_0034;

/// Why text was not normalized.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// The units before this one are text, this one is not.
    NoText { at: usize },
    /// The result may need this many units.
    TooSmall { needed: usize },
}

/// Accept only a form that has a table.
pub fn check_form(form: u32) -> Result<u32, u32> {
    match form {
        1 | 2 | 5 | 6 | FORM_IDNA => Ok(form),
        0 => Err(STATUS_INVALID_PARAMETER),
        _ => Err(STATUS_OBJECT_NAME_NOT_FOUND),
    }
}

/// The size a caller should try for `length` units, which can be too small.
pub fn estimated_length(table: &NormalizationTable, length: usize) -> usize {
    let most = length * table.length_factor();
    if most > 64 {
        64.max(length + length / 8)
    } else {
        most
    }
}

/// The code point at the start of `text` and its number of units. `None` for a lone surrogate.
pub(super) fn first_character(text: &[u16]) -> Option<(u32, usize)> {
    let character = char::decode_utf16(text.iter().copied()).next()?.ok()?;
    Some((u32::from(character), character.len_utf16()))
}

/// A code point as UTF-16. A table that holds a lone surrogate gets it back.
pub(super) fn push_character(text: &mut Vec<u16>, character: u32) {
    match char::from_u32(character) {
        Some(character) => text.extend_from_slice(character.encode_utf16(&mut [0; 2])),
        None => text.push(character as u16),
    }
}

/// Normalize `source` if the result fits in `capacity` units.
pub fn normalize(
    table: &NormalizationTable,
    source: &[u16],
    capacity: usize,
) -> Result<Vec<u16>, Refusal> {
    let mut characters = decompose(table, source, capacity)?;
    put_marks_in_order(table, &mut characters);
    if table.composes() {
        compose(table, &mut characters);
    }
    let mut result = Vec::with_capacity(characters.len());
    for character in characters {
        push_character(&mut result, character);
    }
    if result.len() > capacity {
        return Err(Refusal::TooSmall { needed: result.len() });
    }
    Ok(result)
}

fn decompose(
    table: &NormalizationTable,
    source: &[u16],
    capacity: usize,
) -> Result<Vec<u32>, Refusal> {
    let mut characters = Vec::with_capacity(source.len());
    let mut units = 0;
    let mut at = 0;
    while at < source.len() {
        let (character, length) = first_character(&source[at..]).ok_or(Refusal::NoText { at })?;
        let before = characters.len();
        if !table.decompose(character, |part| characters.push(part)) {
            // A terminator is no text, but the last unit can be one.
            if character != 0 || at + 1 != source.len() {
                return Err(Refusal::NoText { at });
            }
            characters.push(0);
        }
        units += characters[before..].iter().map(|part| 1 + usize::from(*part > 0xffff)).sum::<usize>();
        // Joining characters makes the text shorter again, so only its end counts there.
        if units > capacity && !table.composes() {
            let needed = capacity + (source.len() - at) * table.length_factor();
            return Err(Refusal::TooSmall { needed });
        }
        at += length;
    }
    Ok(characters)
}

/// Sort each run of combining marks by class and leave those of one class as they are.
fn put_marks_in_order(table: &NormalizationTable, characters: &mut [u32]) {
    for run in characters.split_mut(|character| table.combining_class(*character) == 0) {
        run.sort_by_key(|mark| table.combining_class(*mark));
    }
}

/// Join each character with the marks behind it, as far as no other mark stands between.
fn compose(table: &NormalizationTable, characters: &mut Vec<u32>) {
    let mut kept = 0;
    let mut starter = None;
    let mut previous_class = 0;
    for at in 0..characters.len() {
        let character = characters[at];
        let class = table.combining_class(character);
        let adjacent = previous_class == 0 || previous_class < class;
        let whole = starter.filter(|_| adjacent)
            .and_then(|starter: usize| Some((starter, table.compose(characters[starter], character)?)));
        if let Some((starter, whole)) = whole {
            characters[starter] = whole;
            continue;
        }
        if class == 0 {
            starter = Some(kept);
        }
        previous_class = class;
        characters[kept] = character;
        kept += 1;
    }
    characters.truncate(kept);
}

/// Whether `text` would stay as it is.
pub fn is_normalized(table: &NormalizationTable, text: &[u16]) -> Result<bool, Refusal> {
    match normalize(table, text, usize::MAX) {
        Ok(result) => Ok(result == text),
        // Text that needs a change is not normalized, whatever follows it.
        Err(Refusal::NoText { at }) if is_normalized(table, &text[..at]) == Ok(false) => Ok(false),
        Err(refusal) => Err(refusal),
    }
}
