//! The case pairs of names that are compared before an NLS table is mapped.
//!
//! The kernel opens files before it can read `l_intl.nls` from one. NT pairs two UTF-16 units
//! when each is the other's only case mapping, so a letter whose uppercase is a string (`ß`)
//! has no pair, and a letter outside the first 65,536 characters has none either.

/// The Greek letters with an iota subscript. Unicode also maps them to two capital letters.
const GREEK_EXTENDED: core::ops::RangeInclusive<u32> = 0x1f80..=0x1fff;

/// The one UTF-16 unit that `mapping` consists of.
fn single_unit(mut mapping: impl Iterator<Item = char>) -> Option<char> {
    let first = mapping.next()?;
    (mapping.next().is_none() && first.len_utf16() == 1).then_some(first)
}

/// The lowercase letter of a case pair, and every other character unchanged.
pub fn fold_char(character: char) -> char {
    if character.is_ascii() {
        return character.to_ascii_lowercase();
    }
    if character.len_utf16() != 1 {
        return character;
    }
    let Some(lower) = single_unit(character.to_lowercase()) else {
        return character;
    };
    let paired = match single_unit(lower.to_uppercase()) {
        Some(upper) => upper == character,
        None => GREEK_EXTENDED.contains(&u32::from(character)),
    };
    if paired {
        lower
    } else {
        character
    }
}

/// [`fold_char`] for one UTF-16 unit. A surrogate is its own name.
pub fn fold_unit(unit: u16) -> u16 {
    char::from_u32(u32::from(unit)).map_or(unit, |character| fold_char(character) as u16)
}

/// Two names that differ only in case.
pub fn eq_folded(left: &str, right: &str) -> bool {
    if left.is_ascii() && right.is_ascii() {
        return left.eq_ignore_ascii_case(right);
    }
    left.chars().map(fold_char).eq(right.chars().map(fold_char))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn letters_fold_to_the_lowercase_of_their_pair() {
        for (upper, lower) in [
            ('A', 'a'),
            ('Ä', 'ä'),
            ('Þ', 'þ'),
            ('Ÿ', 'ÿ'),
            ('Ж', 'ж'),
            ('Σ', 'σ'),
            ('Ł', 'ł'),
            ('Ⴀ', 'ⴀ'),
            ('Ａ', 'ａ'),
            ('ᾈ', 'ᾀ'),
            ('ᾼ', 'ᾳ'),
        ] {
            assert_eq!(fold_char(upper), lower, "{upper}");
            assert_eq!(fold_char(lower), lower, "{lower}");
            assert_eq!(fold_unit(upper as u16), lower as u16);
        }
    }

    #[test]
    fn characters_without_a_pair_stay() {
        // The Kelvin sign and the dotted capital I have a lowercase that belongs to K and i. The
        // capital sharp s has one whose uppercase is SS. Deseret lies outside the first plane.
        for alone in [
            'ß', 'ẞ', '\u{212a}', 'İ', 'ı', 'ς', '日', '×', '÷', '𐐀', '😀',
        ] {
            assert_eq!(fold_char(alone), alone);
        }
        for surrogate in [0xd800, 0xdbff, 0xdc00, 0xdfff] {
            assert_eq!(fold_unit(surrogate), surrogate);
        }
    }

    #[test]
    fn folding_twice_changes_nothing() {
        let pairs = (0..=u16::MAX).filter(|&unit| {
            let folded = fold_unit(unit);
            assert_eq!(fold_unit(folded), folded);
            folded != unit
        });
        assert!(pairs.count() > 1100);
    }

    #[test]
    fn names_compare_without_case() {
        assert!(eq_folded("Ärger.TXT", "ÄRGER.txt"));
        assert!(eq_folded("README", "readme"));
        assert!(!eq_folded("Ärger", "Arger"));
        assert!(!eq_folded("a", "ab"));
    }
}
