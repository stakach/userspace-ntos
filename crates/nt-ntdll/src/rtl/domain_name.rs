//! International domain names: Nameprep and Punycode (`RtlIdnTo*`, RFC 3490 to 3492).

extern crate alloc;
use super::normalization::{first_character, normalize, push_character, Refusal};
use alloc::vec::Vec;
use nt_nls::normalization::{Kind, NormalizationTable};

/// `IDN_ALLOW_UNASSIGNED` and `IDN_USE_STD3_ASCII_RULES` (`winnls.h`).
const ALLOW_UNASSIGNED: u32 = 1;
const HOST_NAME_RULES: u32 = 2;

const STATUS_INVALID_PARAMETER: u32 = 0xc000_000d;
const STATUS_BUFFER_TOO_SMALL: u32 = 0xc000_0023;
const STATUS_INVALID_IDN_NORMALIZATION: u32 = 0xc000_0716;

/// The most units of a label, and of a name that is prepared.
const LABEL: usize = 63;
const NAME: usize = 256;
const DOT: u16 = b'.' as u16;
const HYPHEN: u32 = b'-' as u32;
const PREFIX: [u8; 4] = *b"xn--";

fn require(condition: bool) -> Result<(), u32> {
    condition.then_some(()).ok_or(STATUS_INVALID_IDN_NORMALIZATION)
}

/// Refuse unknown flags. `RtlIdnToUnicode` alone accepts them.
pub fn check_flags(flags: u32) -> Result<(), u32> {
    (flags & !(ALLOW_UNASSIGNED | HOST_NAME_RULES) == 0)
        .then_some(())
        .ok_or(STATUS_INVALID_PARAMETER)
}

fn is_host_name_character(character: u32) -> bool {
    u8::try_from(character).is_ok_and(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
}

/// The name without its terminator, and whether it has one.
fn without_terminator(name: &[u16]) -> (&[u16], bool) {
    match name.iter().position(|unit| *unit == 0) {
        Some(end) => (&name[..end], true),
        None => (name, false),
    }
}

fn characters(mut text: &[u16]) -> Result<Vec<u32>, u32> {
    let mut characters = Vec::with_capacity(text.len());
    while !text.is_empty() {
        let (character, length) = first_character(text).ok_or(STATUS_INVALID_IDN_NORMALIZATION)?;
        characters.push(character);
        text = &text[length..];
    }
    Ok(characters)
}

/// `RtlIdnToNameprepUnicode`: bring a name into the form that two spellings of it share.
///
/// A name of plain ASCII stays as it is. Each label has 1 to 63 units, only the last can be empty.
pub fn prepare(table: &NormalizationTable, flags: u32, source: &[u16]) -> Result<Vec<u16>, u32> {
    let plain = source.iter().position(|unit| !(0x20..0x7f).contains(unit));
    let name = if plain.is_none_or(|end| end + 1 == source.len() && source[end] == 0) {
        require(source.len() <= NAME)?;
        source.to_vec()
    } else {
        normalize(table, source, NAME).map_err(|refusal| match refusal {
            Refusal::NoText { .. } => STATUS_INVALID_IDN_NORMALIZATION,
            Refusal::TooSmall { .. } => STATUS_BUFFER_TOO_SMALL,
        })?
    };
    let (labels, _) = without_terminator(&name);
    require(!labels.is_empty())?;
    let mut rest = labels.split(|unit| *unit == DOT).peekable();
    while let Some(label) = rest.next() {
        require(label.len() <= LABEL && (!label.is_empty() || rest.peek().is_none()))?;
        let label = characters(label)?;
        if flags & HOST_NAME_RULES != 0 {
            require(label.iter().all(|character| is_host_name_character(*character)))?;
            require(!has_outer_hyphen(&label))?;
        } else if flags & ALLOW_UNASSIGNED == 0 {
            require(label.iter().all(|character| table.kind(*character) != Kind::Unassigned))?;
        }
    }
    Ok(name)
}

fn has_outer_hyphen(label: &[u32]) -> bool {
    label.first() == Some(&HYPHEN) || label.last() == Some(&HYPHEN)
}

/// Whether a label that is not ASCII can be part of a name.
fn is_valid(table: &NormalizationTable, flags: u32, label: &[u32]) -> bool {
    /// A joiner is only allowed after a character of this class, a virama.
    const VIRAMA: u8 = 9;
    let strict = flags & HOST_NAME_RULES != 0;
    !(strict && has_outer_hyphen(label))
        && label.iter().enumerate().all(|(at, character)| {
            let allowed = match character {
                0x200c | 0x200d => at != 0 && table.combining_class(label[at - 1]) == VIRAMA,
                // Not equal, not less and not greater hold an ASCII sign that no host name has.
                0x2260 | 0x226e | 0x226f => !strict,
                _ => true,
            };
            allowed && match table.kind(*character) {
                Kind::Plain => true,
                Kind::Unassigned => flags & ALLOW_UNASSIGNED != 0,
                Kind::Replaced => false,
                Kind::InvalidOrHangul => (0xac00..0xd800).contains(character),
            }
        })
}

/// `RtlIdnToAscii`: prepare a name and write each label that needs it in Punycode.
pub fn to_ascii(table: &NormalizationTable, flags: u32, source: &[u16]) -> Result<Vec<u16>, u32> {
    let name = prepare(table, flags, source)?;
    let (labels, terminated) = without_terminator(&name);
    let mut result = Vec::with_capacity(name.len());
    for (index, label) in labels.split(|unit| *unit == DOT).enumerate() {
        if index != 0 {
            result.push(DOT);
        }
        if label.iter().all(|unit| *unit < 0x80) {
            result.extend_from_slice(label);
            continue;
        }
        let label = characters(label)?;
        // "??--" is for prefixes like the one of Punycode.
        require(label.get(2..4) != Some(&[HYPHEN; 2][..]) && is_valid(table, flags, &label))?;
        let encoded = punycode::encode(&label).ok_or(STATUS_INVALID_IDN_NORMALIZATION)?;
        require(PREFIX.len() + encoded.len() <= LABEL)?;
        result.extend(PREFIX.iter().chain(&encoded).map(|byte| u16::from(*byte)));
    }
    if terminated {
        result.push(0);
    }
    require(result.len() <= NAME)?;
    Ok(result)
}

/// `RtlIdnToUnicode`: write each label of Punycode in its own characters.
pub fn to_unicode(table: &NormalizationTable, flags: u32, source: &[u16]) -> Result<Vec<u16>, u32> {
    let (labels, terminated) = match source.split_last() {
        Some((0, labels)) => (labels, true),
        _ => (source, false),
    };
    let mut result = Vec::with_capacity(source.len());
    // A terminator alone is a name here, and nothing at all is one too.
    let mut rest = labels.split(|unit| *unit == DOT).enumerate().peekable();
    while let Some((index, label)) = rest.next() {
        if index != 0 {
            result.push(DOT);
        }
        require(label.iter().all(|unit| (1..0x80).contains(unit)))?;
        require(!label.is_empty() || rest.peek().is_none())?;
        if flags & HOST_NAME_RULES != 0 {
            require(label.iter().all(|unit| is_host_name_character(u32::from(*unit))))?;
        }
        let prefixed = label.len() >= PREFIX.len()
            && label.iter().zip(PREFIX)
                .all(|(unit, byte)| (*unit as u8).eq_ignore_ascii_case(&byte));
        if !prefixed {
            require(label.len() <= LABEL)?;
            require(flags & HOST_NAME_RULES == 0 || !has_outer_hyphen(&characters(label)?))?;
            result.extend_from_slice(label);
            continue;
        }
        let encoded: Vec<u8> = label[PREFIX.len()..].iter().map(|unit| *unit as u8).collect();
        let decoded = punycode::decode(&encoded).ok_or(STATUS_INVALID_IDN_NORMALIZATION)?;
        require(is_valid(table, flags, &decoded))?;
        let start = result.len();
        for character in decoded {
            push_character(&mut result, character);
        }
        require(result.len() - start <= LABEL)?;
    }
    if terminated {
        result.push(0);
    }
    Ok(result)
}

/// Punycode, RFC 3492.
mod punycode {
    use super::{Vec, HYPHEN, LABEL};

    const BASE: u32 = 36;
    const FIRST: u32 = 1;
    const LAST: u32 = 26;
    const SKEW: u32 = 38;
    const DAMP: u32 = 700;
    const FIRST_CODE_POINT: u32 = 0x80;
    const FIRST_BIAS: u32 = 72;

    /// How much a digit at `position` counts before the next one is needed.
    fn threshold(position: u32, bias: u32) -> u32 {
        (position * BASE).saturating_sub(bias).clamp(FIRST, LAST)
    }

    fn adapt(delta: u32, length: u32, first: bool) -> u32 {
        let mut delta = delta / if first { DAMP } else { 2 };
        delta += delta / length;
        let mut steps = 0;
        while delta > (BASE - FIRST) * LAST / 2 {
            delta /= BASE - FIRST;
            steps += BASE;
        }
        steps + (BASE - FIRST + 1) * delta / (delta + SKEW)
    }

    fn digit(value: u32) -> u8 {
        b"abcdefghijklmnopqrstuvwxyz0123456789"[value as usize]
    }

    fn value(digit: u8) -> Option<u32> {
        match digit {
            b'a'..=b'z' => Some(u32::from(digit - b'a')),
            b'A'..=b'Z' => Some(u32::from(digit - b'A')),
            b'0'..=b'9' => Some(u32::from(digit - b'0') + 26),
            _ => None,
        }
    }

    pub fn encode(label: &[u32]) -> Option<Vec<u8>> {
        let mut result: Vec<u8> = label.iter().filter(|character| **character < 0x80)
            .map(|character| *character as u8).collect();
        let plain = result.len() as u32;
        let mut done = plain;
        if plain != 0 {
            result.push(HYPHEN as u8);
        }
        let (mut next, mut bias, mut delta) = (FIRST_CODE_POINT, FIRST_BIAS, 0u32);
        while let Some(lowest) = label.iter().copied().filter(|character| *character >= next).min() {
            delta = delta.checked_add((lowest - next).checked_mul(done + 1)?)?;
            next = lowest;
            for &character in label {
                if character < next {
                    delta = delta.checked_add(1)?;
                } else if character == next {
                    let mut rest = delta;
                    for position in 1.. {
                        let threshold = threshold(position, bias);
                        if rest < threshold {
                            break;
                        }
                        rest -= threshold;
                        result.push(digit(threshold + rest % (BASE - threshold)));
                        rest /= BASE - threshold;
                    }
                    result.push(digit(rest));
                    bias = adapt(delta, done + 1, done == plain);
                    delta = 0;
                    done += 1;
                }
            }
            delta = delta.checked_add(1)?;
            next += 1;
        }
        Some(result)
    }

    pub fn decode(label: &[u8]) -> Option<Vec<u32>> {
        // A hyphen that nothing stands before is no delimiter.
        let delimiter = label.iter().rposition(|byte| u32::from(*byte) == HYPHEN)
            .filter(|at| *at != 0);
        let (plain, encoded) = delimiter.map_or((&label[..0], label),
            |at| (&label[..at], &label[at + 1..]));
        let mut result: Vec<u32> = plain.iter().map(|byte| u32::from(*byte)).collect();
        let (mut next, mut bias, mut index) = (FIRST_CODE_POINT, FIRST_BIAS, 0u32);
        let mut digits = encoded.iter().peekable();
        while digits.peek().is_some() {
            let before = index;
            let mut weight = 1u32;
            for position in 1.. {
                let value = value(*digits.next()?)?;
                index = index.checked_add(value.checked_mul(weight)?)?;
                let threshold = threshold(position, bias);
                if value < threshold {
                    break;
                }
                weight = weight.checked_mul(BASE - threshold)?;
            }
            let length = result.len() as u32 + 1;
            bias = adapt(index - before, length, before == 0);
            next = next.checked_add(index / length)?;
            index %= length;
            if result.len() >= LABEL {
                return None;
            }
            result.insert(index as usize, u32::from(char::from_u32(next)?));
            index += 1;
        }
        Some(result)
    }
}
